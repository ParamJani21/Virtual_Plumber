"""
Vulnerability management: follows each finding over time.

After every completed branch scan, `record_scan` adds new findings, updates
known ones and marks those that are gone as fixed. A finding only counts as
fixed if every tool that reported it ran successfully and no longer does, so a
failed or partial scan never closes anything. Pull request scans are not
recorded: their code is not part of a branch yet.
"""

import hashlib
import json
import logging
import threading
from collections import Counter
from datetime import date, datetime, timedelta

from models.database import AppSetting, User, db
from models.false_positive import FalsePositiveRecord
from models.vulnerability import Vulnerability, VulnerabilityEvent
from modules import exploits
from modules.access import can_see, visible_filter
from modules.findings import SEVERITIES, count_by_severity, normalize_severity, novelty_key, version_key
from modules.fp_manager import PENDING, is_suppressed, load_suppressions
from modules.history import get_scan_history, read_result, repository_name
from utils.fingerprint import finding_fingerprint, legacy_fingerprint
from validators.input_validators import InputError

logger = logging.getLogger(__name__)

ACTIVE = ('open', 'in_progress')
STATUSES = ACTIVE + ('accepted', 'false_positive', 'fixed')
DEFAULT_FIX_DAYS = {'CRITICAL': 7, 'HIGH': 30, 'MEDIUM': 90, 'LOW': 180}
MAX_ACCEPT_DAYS = 366
MAX_SELECTED = 5000
PER_PAGE = 50
MAX_ITEMS_PER_GROUP = 200
_FIX_DAYS_KEY, _IMPORTED_KEY = 'fix_days', 'vulnerabilities_imported'
_lock = threading.Lock()  # scans of two branches may finish together


class NotFound(Exception):
    pass


# ---------------------------------------------------------- Recording scans

def _key(finding, repo):
    """Snyk's code findings contain the line in their fingerprint, so they get another key."""
    key = novelty_key(finding)
    if isinstance(key, tuple):
        return hashlib.sha256('\x1f'.join(map(str, key)).encode('utf-8', 'replace')).hexdigest()
    return finding_fingerprint(finding, repo)


def _describe(row, finding, repo, count):
    package = next((d for d in (finding.get('details') or {}).values()
                    if isinstance(d, dict) and d.get('package')), {})
    row.repository = repo
    row.fingerprint, row.old_fingerprint = finding_fingerprint(finding, repo), legacy_fingerprint(finding)
    row.severity = normalize_severity(finding.get('severity'))
    row.category = finding.get('category') or 'code'
    row.title, row.file, row.line = finding.get('title') or 'Finding', finding.get('file') or '', finding.get('line') or 0
    row.count = count
    row.package, row.installed = package.get('package'), package.get('installed')
    row.fixed, row.advisory, row.dev = package.get('fixed'), package.get('cve'), bool(package.get('dev'))
    row.use, row.used_in = package.get('use'), package.get('used_in') or None
    row.data = json.dumps({k: finding.get(k) for k in ('type', 'message', 'cwe', 'sources', 'snippet', 'details')})


def _event(row, action, text='', user=None, at=None):
    db.session.add(VulnerabilityEvent(vulnerability_id=row.id, user_id=user.id if user else None, action=action,
                                      text=text, created_at=at or datetime.utcnow()))


def _time(value):
    try:
        return datetime.fromisoformat(str(value).replace('Z', '')).replace(tzinfo=None)
    except ValueError:
        return datetime.utcnow()


def record_scan(result):
    """Bring the list up to date with a completed scan of a branch."""
    if result.get('is_pr_scan'):
        return
    repo = repository_name(result.get('repo_owner'), result.get('repo_name'))
    branch, at = result.get('repo_branch') or '', _time(result.get('timestamp'))
    commit = str(result.get('commit') or '')
    ran = lambda *states: {t for t, info in (result.get('tools') or {}).items() if info.get('status') in states}
    complete, nearly = ran('completed'), ran('completed', 'partial')  # partial: only Maven projects are uncertain
    found = {}
    for finding in result.get('findings') or []:
        if isinstance(finding, dict):
            found.setdefault(_key(finding, repo), []).append(finding)

    with _lock:
        rows = Vulnerability.query.filter_by(repo_key=repo.lower()).all()
        known = {alias: v for v in rows for alias in json.loads(v.aliases or '[]')}
        known.update({v.key: v for v in rows})
        seen = set()
        for key, same in found.items():
            keys = [key, *(same[0].get('other_fingerprints') or [])]
            row = next((known[k] for k in keys if k in known), None)
            if row is None:
                row = Vulnerability(repo_key=repo.lower(), key=key, state='open', branches='{}', aliases='[]', present=True,
                                    first_seen=at, opened_at=at)
                action = 'found'
            else:
                action = None if row.present else 'reopened'
            silent = set()  # tools that reported it before but did not run this time
            if row.data:
                silent = set(json.loads(row.data).get('sources') or []) - nearly - set(same[0].get('sources') or [])
            if not silent:
                _describe(row, same[0], repo, len(same))
            row.aliases = json.dumps(sorted({*json.loads(row.aliases), *keys} - {row.key}))
            known.update(dict.fromkeys(keys, row))
            seen.add(row.key)
            row.branches = json.dumps({**json.loads(row.branches), branch: True})
            row.last_seen, row.scan_id, row.commit_sha = at, result.get('scan_id'), commit
            if action == 'reopened':
                row.present, row.fixed_at, row.opened_at = True, None, at
                row.state = 'accepted' if row.state == 'accepted' else 'open'
            if action:
                db.session.add(row)
                db.session.flush()
                _event(row, action, f'{branch} {commit[:10]}'.strip(), at=at)
        for row in rows:
            if row.key in seen or not json.loads(row.branches).get(branch):
                continue
            sources = set(json.loads(row.data).get('sources') or ['unknown'])
            if not sources <= (complete if row.file.endswith('pom.xml') else nearly):
                continue
            _gone(row, branch, at, f'{branch} {commit[:10]}'.strip())
        db.session.commit()


def _gone(row, branch, at, text):
    branches = {**json.loads(row.branches), branch: False}
    row.branches = json.dumps(branches)
    if row.present and not any(branches.values()):
        row.present, row.fixed_at = False, at
        _event(row, 'fixed', text, at=at)


def forget_branch(repo, branch):
    """After the last scan of a branch was deleted: drop what is only known from there."""
    with _lock:
        for row in Vulnerability.query.filter_by(repo_key=repo.lower()).all():
            branches = json.loads(row.branches)
            if branches.pop(branch, None) is None:
                continue
            if branches:
                row.branches = json.dumps(branches)
                if row.present and not any(branches.values()):
                    row.present, row.fixed_at = False, row.last_seen
            else:
                VulnerabilityEvent.query.filter_by(vulnerability_id=row.id).delete()
                db.session.delete(row)
        db.session.commit()


def import_stored_scans():
    """Startup, once: build the list from scans made before it existed."""
    if db.session.get(AppSetting, _IMPORTED_KEY):
        return
    scans = [s for s in get_scan_history() if s['scan_status'] == 'completed' and not s['is_pr_scan']]
    for scan in reversed(scans):  # oldest first, so that dates and fixes are right
        record_scan(read_result(scan['scan_id']))
    db.session.add(AppSetting(key=_IMPORTED_KEY, value=datetime.utcnow().isoformat()))
    db.session.commit()
    if scans:
        logger.info('Built the vulnerability list from %d stored scan(s)', len(scans))


# ---------------------------------------------------------------- Deadlines

def get_fix_days():
    row = db.session.get(AppSetting, _FIX_DAYS_KEY)
    return {**DEFAULT_FIX_DAYS, **(json.loads(row.value) if row else {})}


def save_fix_days(value):
    if not isinstance(value, dict) or set(value) != set(SEVERITIES) \
            or any(type(d) is not int or not 0 <= d <= 3650 for d in value.values()):
        raise InputError('Enter a number of days between 0 and 3650 for each severity')
    row = db.session.get(AppSetting, _FIX_DAYS_KEY)
    if row is None:
        db.session.add(AppSetting(key=_FIX_DAYS_KEY, value=json.dumps(value)))
    else:
        row.value = json.dumps(value)
    db.session.commit()


# ------------------------------------------------------------------ Reading

_COLUMNS = ('id', 'repository', 'fingerprint', 'old_fingerprint', 'aliases', 'severity', 'category', 'title', 'file',
            'line', 'count', 'package', 'installed', 'fixed', 'advisory', 'dev', 'use', 'used_in', 'branches', 'present', 'first_seen',
            'opened_at', 'fixed_at', 'state', 'accepted_until', 'assignee_id')


def _status(row, suppressions):
    if any(is_suppressed(suppressions, row.repository, f, row.old_fingerprint)
           for f in (row.fingerprint, *json.loads(row.aliases or '[]'))):
        return 'false_positive'
    if not row.present:
        return 'fixed'
    if row.state == 'accepted':
        return 'accepted' if row.accepted_until and row.accepted_until >= date.today() else 'open'
    return row.state


def _items(user, *conditions):
    """Everything the user may see (all without a user), as dictionaries."""
    visible = visible_filter(user) if user else lambda repository: True
    suppressions, days = load_suppressions(), get_fix_days()
    pending = {f for (f,) in db.session.query(FalsePositiveRecord.fingerprint).filter(
        FalsePositiveRecord.status.in_(PENDING))}
    names = dict(db.session.query(User.id, User.username).all())
    today, output = date.today(), []
    rows = [r for r in db.session.query(*(getattr(Vulnerability, c) for c in _COLUMNS)).filter(*conditions) if visible(r.repository)]
    attacks = exploits.lookup(r.advisory for r in rows)
    for row in rows:
        attack = attacks.get(row.advisory) or {}
        status = _status(row, suppressions)
        due = None
        if status in ACTIVE and days[row.severity]:
            due = row.opened_at.date() + timedelta(days=days[row.severity])
        branches = json.loads(row.branches)
        output.append({
            'id': row.id, 'repository': row.repository, 'severity': row.severity, 'category': row.category,
            'title': row.title, 'file': row.file, 'line': row.line, 'count': row.count, 'package': row.package,
            'installed': row.installed, 'fixed': row.fixed, 'advisory': row.advisory, 'dev': bool(row.dev),
            'use': (row.use or 'unknown') if row.package else None, 'used_in': row.used_in,
            'exploited': attack.get('exploited'), 'ransomware': attack.get('ransomware', False), 'epss': attack.get('epss'),
            'branches': sorted(b for b, there in branches.items() if there),
            'status': status, 'fp_pending': row.fingerprint in pending,
            'first_seen': row.first_seen.isoformat(), 'opened_at': row.opened_at.isoformat(),
            'fixed_at': row.fixed_at.isoformat() if row.fixed_at else None,
            'due': due.isoformat() if due else None, 'overdue': bool(due and due < today),
            'accepted_until': row.accepted_until.isoformat() if status == 'accepted' else None,
            'assignee_id': row.assignee_id, 'assignee': names.get(row.assignee_id),
        })
    return output


def active_items(user):
    return [i for i in _items(user, Vulnerability.present.is_(True)) if i['status'] in ACTIVE]


def _matches(item, filters, user):
    status, assigned = filters.get('status') or 'active', filters.get('assigned')
    if status == 'active':
        wanted = item['status'] in ACTIVE
    elif status == 'overdue':
        wanted = item['overdue']
    else:
        wanted = status == 'all' or item['status'] == status
    text = ' '.join(str(item[k] or '') for k in ('title', 'file', 'package', 'advisory', 'repository')).lower()
    return (wanted
            and (not filters.get('severity') or item['severity'] == filters['severity'])
            and (not filters.get('category') or item['category'] == filters['category'])
            and (not filters.get('repository') or item['repository'].lower() == filters['repository'].lower())
            and (not assigned or item['assignee_id'] == (user.id if assigned == 'me' else None))
            and not (filters.get('scope') == 'production' and item['dev'])
            and (not filters.get('use') or item['use'] == filters['use'] or filters['use'] == 'possible' and item['use'] != 'not_found')
            and (not filters.get('attacked') or item['exploited'] or filters['attacked'] == 'likely' and (item['epss'] or 0) >= exploits.LIKELY)
            and (filters.get('q') or '').lower() in text)


def _order(item):
    return (not item['exploited'], SEVERITIES.index(item['severity']), item['dev'], item['use'] == 'not_found', item['due'] or '9999', item['repository'].lower(),
            item['file'], item['line'], item['id'])


def search(user, filters):
    return sorted((i for i in _items(user) if _matches(i, filters, user)), key=_order)


def _major(version):
    return (version_key(version)[0] or (0,))[0]


def _summary(items):
    now = datetime.utcnow()
    active = [i for i in items if i['status'] in ACTIVE]
    fixed = [i for i in items if i['status'] == 'fixed' and i['fixed_at']]
    since = lambda days: (now - timedelta(days=days)).isoformat()
    times = [(datetime.fromisoformat(i['fixed_at']) - datetime.fromisoformat(i['opened_at'])).total_seconds() / 86400
             for i in fixed if i['fixed_at'] >= since(90)]
    return {
        'severity': count_by_severity(active), 'active': len(active),
        'overdue': sum(i['overdue'] for i in active),
        'exploited': sum(bool(i['exploited']) for i in active),
        'not_used': sum(i['use'] == 'not_found' for i in active),
        'unassigned': sum(i['assignee_id'] is None for i in active),
        'fixed_30_days': sum(i['fixed_at'] >= since(30) for i in fixed),
        'days_to_fix': round(sum(times) / len(times), 1) if times else None,
    }


def _groups(items):
    """Combine what one change fixes.

    Dependencies: all advisories of a package in one file. Code and secrets:
    the same problem in several places, where the reports of several rules
    about one line are a single problem.
    """
    place = lambda i: (i['repository'].lower(), i['category'], i['file'], i['line'])
    frequency = Counter((i['repository'].lower(), i['title']) for i in items)
    names = {}
    for item in items:
        rank = (SEVERITIES.index(item['severity']), -frequency[item['repository'].lower(), item['title']], item['title'])
        names[place(item)] = min(names.get(place(item), rank), rank)
    groups = {}
    for item in items:
        if item['category'] == 'dependencies' and item['package']:
            key = (item['repository'].lower(), 'package', item['file'], item['package'])
        else:
            key = (item['repository'].lower(), item['category'], names[place(item)][2])
        groups.setdefault(key, []).append(item)
    return [_group(members, key[2]) for key, members in groups.items()]


def _group(items, title):
    """One piece of work: an upgrade, or the same problem in several places."""
    first = items[0]
    active = [i for i in items if i['status'] in ACTIVE]
    best = min(items, key=lambda i: ('used', 'unknown', 'not_found', None).index(i['use']))
    group = {
        'repository': first['repository'], 'category': first['category'], 'title': title,
        'severity': min((i['severity'] for i in items), key=SEVERITIES.index), 'counts': count_by_severity(items), 'size': len(items),
        'dev': all(i['dev'] for i in items), 'use': best['use'], 'used_in': best['used_in'],
        'exploited': min((i['exploited'] for i in items if i['exploited']), default=None),
        'ransomware': any(i['ransomware'] for i in items), 'epss': max((i['epss'] for i in items if i['epss'] is not None), default=None),
        'file': first['file'] if len({i['file'] for i in items}) == 1 else None,
        'files': len({i['file'] for i in items}), 'due': min((i['due'] for i in active if i['due']), default=None),
        'overdue': any(i['overdue'] for i in items), 'assignees': sorted({i['assignee'] for i in items if i['assignee']}),
        'statuses': sorted({i['status'] for i in items}, key=STATUSES.index),
        'ids': [i['id'] for i in items], 'items': items[:MAX_ITEMS_PER_GROUP], 'package': None,
    }
    if first['category'] == 'dependencies' and first['package']:
        fixes = [i['fixed'] for i in items if i['fixed']]
        installed = sorted({v for i in items for v in (i['installed'] or '').split(', ') if v}, key=version_key)
        target = max(fixes, key=version_key) if fixes else None
        group.update(package=first['package'], installed=installed, target=target, without_fix=len(items) - len(fixes),
                     major=bool(target and installed and _major(target) != _major(installed[-1])))
    return group


def list_vulnerabilities(user, filters, grouped=True, page=1):
    everything = _items(user)
    repositories = sorted({i['repository'] for i in everything}, key=str.lower)
    chosen = (filters.get('repository') or '').lower()
    items = sorted((i for i in everything if _matches(i, filters, user)), key=_order)
    if grouped:
        rows = sorted(_groups(items), key=lambda g: (
            not g['exploited'], SEVERITIES.index(g['severity']), g['dev'], g['use'] == 'not_found', *(-g['counts'][s] for s in SEVERITIES), g['repository'].lower()))
    else:
        rows = items
    pages = max(1, -(-len(rows) // PER_PAGE))
    page = max(1, min(page, pages))
    return {
        'summary': _summary([i for i in everything if not chosen or i['repository'].lower() == chosen]),
        'repositories': repositories, 'total': len(items), 'rows': len(rows), 'page': page, 'pages': pages,
        'groups' if grouped else 'items': rows[(page - 1) * PER_PAGE:page * PER_PAGE],
    }


def _get(user, vulnerability_id):
    row = db.session.get(Vulnerability, vulnerability_id)
    if row is None or not can_see(user, row.repository):
        raise NotFound
    return row


def _update_to(row):
    """The version without any of the known problems of this package in this file."""
    if not row.package or not row.present:
        return None
    fixes = [f for (f,) in db.session.query(Vulnerability.fixed).filter_by(
        repo_key=row.repo_key, file=row.file, package=row.package, present=True) if f]
    return max(fixes, key=version_key) if fixes else None


def get_details(user, vulnerability_id):
    from modules import assistant, inventory
    row = _get(user, vulnerability_id)
    [item] = _items(user, Vulnerability.id == row.id)
    events = VulnerabilityEvent.query.filter_by(vulnerability_id=row.id).order_by(
        VulnerabilityEvent.created_at, VulnerabilityEvent.id).all()
    names = dict(db.session.query(User.id, User.username).filter(User.id.in_({e.user_id for e in events if e.user_id})).all())
    details = {**item, **json.loads(row.data), 'introduced_by': inventory.introduced_by(user, item) if row.package else [],
               'update_to': _update_to(row)}
    return {
        **details, 'ai': assistant.stored(row, details), 'commit': row.commit_sha, 'last_seen': row.last_seen.isoformat(),
        'scan_id': row.scan_id if inventory.scan_exists(row.scan_id) else None,
        'events': [{'action': e.action, 'text': e.text, 'at': e.created_at.isoformat(),
                    'by': (names.get(e.user_id) or 'deleted user') if e.user_id else None} for e in events],
    }


def as_finding(user, vulnerability_id):
    """(scan, finding) for a false positive request, from stored data only."""
    row = _get(user, vulnerability_id)
    owner, _, name = row.repository.rpartition('/')
    branches = [b for b, there in json.loads(row.branches).items() if there] or ['']
    scan = {'repo_owner': owner, 'repo_name': name, 'repo_branch': branches[0], 'commit': row.commit_sha}
    return scan, {**json.loads(row.data), 'fingerprint': row.fingerprint, 'title': row.title, 'severity': row.severity,
                  'file': row.file, 'line': row.line}


# ----------------------------------------------------------------- Changing

def _in_scope(user):
    """People this user may assign work to."""
    query = User.query.filter(User.account_status != 'disabled')
    if user.role != 'admin':
        query = query.filter(db.or_(User.role == 'admin', User.id == user.id,
                                    db.and_(User.role == 'viewer', User.created_by_id == user.id)))
    return query.order_by(User.username)


def assignable_users(user):
    return [{'id': u.id, 'username': u.username} for u in _in_scope(user)] if user.role != 'viewer' else []


def parse_ids(value):
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_SELECTED or any(type(i) is not int for i in value):
        raise InputError(f'Select between 1 and {MAX_SELECTED} vulnerabilities')
    return list(dict.fromkeys(value))


def _parse_until(value):
    try:
        until = date.fromisoformat(value)
    except (TypeError, ValueError):
        raise InputError('Choose until when the risk is accepted') from None
    if not date.today() < until <= date.today() + timedelta(days=MAX_ACCEPT_DAYS):
        raise InputError('Choose a date within the next year')
    return until


def update(user, ids, changes, comment=''):
    """Change state or assignee, or add a comment. Returns (changed, skipped).

    Viewers can only comment. Accepting a risk takes the vulnerability out of
    the counts, so only admins can do it or undo it.
    """
    if user.role == 'viewer' and changes:
        raise PermissionError
    state = changes.get('state')
    until = None
    if 'state' in changes:
        if state not in ACTIVE + ('accepted',):
            raise InputError('Unknown state')
        if state == 'accepted':
            if user.role != 'admin':
                raise PermissionError
            until = _parse_until(changes.get('until'))
            if len(comment) < 10:
                raise InputError('Explain in at least 10 characters why the risk is acceptable')
    if not changes and not comment:
        raise InputError('Nothing to change')
    assignee = None
    if changes.get('assignee_id') is not None:
        if type(changes['assignee_id']) is not int:
            raise InputError('Unknown user')
        assignee = _in_scope(user).filter(User.id == changes['assignee_id']).first()
        if assignee is None:
            raise InputError('Unknown user')

    rows = []
    for start in range(0, len(ids), 500):
        rows += Vulnerability.query.filter(Vulnerability.id.in_(ids[start:start + 500])).all()
    visible = visible_filter(user)
    if len(rows) != len(ids) or not all(visible(r.repository) for r in rows):
        raise NotFound
    if assignee:
        reach = visible_filter(assignee)
        if not all(reach(r.repository) for r in rows):
            raise InputError(f'{assignee.username} cannot see every selected repository')

    suppressions, changed, skipped = load_suppressions(), 0, 0
    for row in rows:
        now = _status(row, suppressions)
        touched = bool(comment) and not changes
        if state and now in ('fixed', 'false_positive'):
            skipped += 1
            continue
        if state and now == 'accepted' and user.role != 'admin':
            skipped += 1
            continue
        if state and (state != now or state == 'accepted'):
            row.state, row.accepted_until = state, until
            _event(row, state, comment + (f'\nUntil {until.isoformat()}' if until else ''), user)
            touched = True
        elif comment:
            _event(row, 'comment', comment, user)
            touched = True
        if 'assignee_id' in changes and row.assignee_id != changes['assignee_id']:
            row.assignee_id = changes['assignee_id']
            _event(row, 'assigned', assignee.username if assignee else '', user)
            touched = True
        changed += touched
    db.session.commit()
    return changed, skipped


def user_deleted(user_id):
    """The caller commits."""
    Vulnerability.query.filter_by(assignee_id=user_id).update({'assignee_id': None})
    VulnerabilityEvent.query.filter_by(user_id=user_id).update({'user_id': None})
