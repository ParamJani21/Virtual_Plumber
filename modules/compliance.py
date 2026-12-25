"""
Evidence for audits: what this app recorded, sorted by the controls it supports.

Covers controls of SOC 2 (Trust Services Criteria) and ISO/IEC 27001:2022
(Annex A). Everything is taken from stored records. The report never says that
a control is met: that is for the auditor to judge.
"""

import json
from collections import Counter
from datetime import date, datetime, timedelta

from models.database import AuditLog, User, db
from models.false_positive import FalsePositiveRecord
from models.vulnerability import Vulnerability, VulnerabilityEvent
from modules import backup, inventory, sample, scheduler
from modules.access import granted, sees_everything
from modules.findings import SEVERITIES
from modules.history import get_scan_history
from modules.repos import GitHubError, get_repositories
from modules.settings import get_pr_policy
from modules.vulnerabilities import _items, active_items, get_fix_days
from validators.input_validators import InputError

MAX_ROWS = 500
MAX_DAYS = 1100
UNUSED_DAYS = 90
_ACCESS_ACTIONS = {
    'USER_CREATED': 'Account created', 'USER_UPDATED': 'Account changed', 'USER_DELETED': 'Account deleted'}
_SETTING_ACTIONS = {
    'PR_SETTINGS_UPDATED': 'Pull request policy changed', 'SCHEDULE_UPDATED': 'Schedule changed', 'DEADLINES_UPDATED': 'Deadlines changed',
    'GITHUB_SETTINGS_UPDATED': 'GitHub settings changed', 'NETWORK_ACCESS_UPDATED': 'Office network changed',
    'SCANS_DELETED': 'Scans deleted', 'AI_SETTINGS_UPDATED': 'AI assistant changed'}


def parse_period(start, end):
    try:
        start, end = date.fromisoformat(start), date.fromisoformat(end)
    except (TypeError, ValueError):
        raise InputError('Choose the first and the last day of the period') from None
    if not start <= end <= datetime.utcnow().date() + timedelta(days=1):
        raise InputError('The period must end today or earlier, and not before it starts')
    if (end - start).days > MAX_DAYS:
        raise InputError('Choose a period of at most three years')
    return start, end


def _count(n, one, many=None):
    return f'{n} {one if n == 1 else many or one + "s"}'


def _names(values, limit=10):
    values = list(values)
    return ', '.join(values[:limit]) + (f' and {len(values) - limit} more' if len(values) > limit else '')


def build(start, end, repository='', use_sample=False):
    """Everything the page and the report show."""
    wanted = repository.lower()
    ours = lambda name: sample.is_sample(name) == use_sample and (not wanted or (name or '').lower() == wanted)
    first, last = datetime.combine(start, datetime.min.time()), datetime.combine(end + timedelta(days=1), datetime.min.time())
    inside = lambda moment: bool(moment) and first <= moment < last
    moment = lambda text: datetime.fromisoformat(text.replace('Z', '')) if text else None

    # ------------------------------------------------------------- Scans
    scans = [s for s in get_scan_history() if ours(s['repository'])]
    in_period = [s for s in scans if inside(moment(s['timestamp']))]
    branch_scans = [s for s in in_period if not s['is_pr_scan'] and s['scan_status'] == 'completed']
    pr_scans = [s for s in in_period if s['is_pr_scan'] and s['scan_status'] == 'completed']
    failed = [s for s in in_period if s['scan_status'] == 'failed']
    connected, unknown_repositories = {}, None
    if use_sample:
        connected = {r['full_name'].lower(): r['full_name'] for r in sample.repositories() if ours(r['full_name'])}
    else:
        try:
            connected = {r['full_name'].lower(): r['full_name'] for r in get_repositories() if ours(r['full_name'])}
        except GitHubError as e:
            unknown_repositories = str(e)
    names = {**{s['repository'].lower(): s['repository'] for s in in_period}, **connected}
    repositories = []
    for key, name in sorted(names.items()):
        mine = [s for s in branch_scans if s['repository'].lower() == key]
        repositories.append({
            'name': name, 'scans': len(mine), 'incomplete': sum(s['incomplete'] for s in mine),
            'failed': sum(s['repository'].lower() == key for s in failed),
            'pull_requests': sum(s['repository'].lower() == key for s in pr_scans),
            'first': min((s['timestamp'] for s in mine), default=None), 'last': max((s['timestamp'] for s in mine), default=None)})
    unscanned = [r['name'] for r in repositories if not r['scans']]

    # --------------------------------------------------- Vulnerabilities
    fix_days = get_fix_days()
    items = [i for i in _items(None) if ours(i['repository'])]
    known = {i['id']: i for i in items}
    events = [e for e in db.session.query(VulnerabilityEvent).filter(
        VulnerabilityEvent.created_at >= first, VulnerabilityEvent.created_at < last) if e.vulnerability_id in known]
    happened = Counter(e.action for e in events)
    fixed = []
    for item in items:
        if item['status'] == 'fixed' and inside(moment(item['fixed_at'])) and fix_days[item['severity']]:
            taken = (moment(item['fixed_at']).date() - moment(item['opened_at']).date()).days
            fixed.append({**item, 'days': taken, 'in_time': taken <= fix_days[item['severity']]})
    in_time = sum(f['in_time'] for f in fixed)
    active = [i for i in active_items(None) if ours(i['repository'])]
    overdue = sorted((i for i in active if i['overdue']), key=lambda i: (SEVERITIES.index(i['severity']), i['due']))

    # ------------------------------------------------------- Decisions
    people = {u.id: u for u in User.query}
    person = lambda user_id: people[user_id].username if user_id in people else 'deleted user'
    accepted_now = {i['id'] for i in items if i['status'] == 'accepted'}
    risks = []
    for event in VulnerabilityEvent.query.filter_by(action='accepted').order_by(VulnerabilityEvent.created_at.desc()):
        if event.vulnerability_id in known and (event.vulnerability_id in accepted_now or inside(event.created_at)):
            item = known[event.vulnerability_id]
            risks.append({'repository': item['repository'], 'title': item['title'], 'severity': item['severity'], 'package': item['package'],
                          'by': person(event.user_id), 'at': event.created_at.isoformat(), 'reason': event.text or '', 'status': item['status']})
    false_positives = [{
        'repository': r.repo_name, 'title': (r.finding_type or 'finding').replace('_', ' '), 'file': r.file_path, 'severity': r.severity,
        'reason': r.viewer_reason or '', 'requested_by': person(r.created_by_viewer_id),
        'approved_by': person(r.approved_by_admin_id), 'at': r.approved_at.isoformat(),
    } for r in FalsePositiveRecord.query.filter_by(status='APPROVED_FP').order_by(FalsePositiveRecord.approved_at.desc())
        if ours(r.repo_name) and inside(r.approved_at)]

    # -------------------------------------------------------- Inventory
    packages, listed, unlisted = 0, [], []
    for scan, data in inventory._current(None)[0]:
        if ours(scan['repository']):
            packages += len({(p['ecosystem'], p['name'], p['version']) for p in data['packages']})
            listed.append({'repository': scan['repository'], 'branch': scan['branch'], 'at': scan['timestamp'], 'packages': len(data['packages'])})
            unlisted += [f"{scan['repository']}: {note['file']}" for note in data.get('unlisted', [])]

    # ----------------------------------------------- Access and records
    log = AuditLog.query.filter(AuditLog.created_at >= first, AuditLog.created_at < last)
    actions = Counter(dict(log.with_entities(AuditLog.action, db.func.count()).group_by(AuditLog.action).all()))
    changes = [{'at': e.created_at.isoformat(), 'by': e.username or 'System', 'what': {**_ACCESS_ACTIONS, **_SETTING_ACTIONS}[e.action],
                'subject': _subject(e)} for e in log.filter(AuditLog.action.in_([*_ACCESS_ACTIONS, *_SETTING_ACTIONS])).order_by(
                    AuditLog.created_at.desc()).limit(MAX_ROWS + 1)]
    users = [{'username': u.username, 'role': u.role, 'active': u.account_status != 'disabled',
              'access': 'all repositories' if sees_everything(u) else _count(len(granted(u)), 'repository', 'repositories'),
              'last_login': u.last_login.isoformat() if u.last_login else None}
             for u in sorted(people.values(), key=lambda u: u.username.lower())]
    recent = datetime.utcnow() - timedelta(days=UNUSED_DAYS)
    unused = [u.username for u in people.values() if u.account_status != 'disabled' and (u.last_login or u.created_at or recent) < recent]
    oldest = db.session.query(db.func.min(AuditLog.created_at)).scalar()
    backups, schedule, policy = backup.public_info(), scheduler.get_schedule(), get_pr_policy()
    newest_backup = moment(backups['latest'])
    fresh = newest_backup is not None and datetime.utcnow() - newest_backup < timedelta(days=2)

    def control(key, title, soc2, iso, facts, problems, nothing=False):
        return {'key': key, 'title': title, 'soc2': soc2, 'iso': iso, 'facts': [f for f in facts if f],
                'problems': [p for p in problems if p], 'state': 'none' if nothing else 'attention' if any(problems) else 'evidence'}
    often = {'off': 'Scheduled scans are off', 'daily': f"All repositories are scanned every day at {schedule['time']}",
             'weekly': f"All repositories are scanned every week at {schedule['time']}"}[schedule['frequency']]
    controls = [
        control('scanning', 'Finding vulnerabilities', ['CC7.1'], ['A.8.8'], [
            f"{_count(len(branch_scans), 'completed scan')} of {_count(len(repositories) - len(unscanned), 'repository', 'repositories')}",
            often + '.' if schedule['frequency'] != 'off' else None], [
            f'{_count(len(unscanned), "repository was", "repositories were")} not scanned in this period: {_names(unscanned)}' if unscanned else None,
            f'{_count(len(failed), "scan")} failed' if failed else None,
            f"{_count(sum(s['incomplete'] for s in branch_scans), 'scan was', 'scans were')} incomplete" if any(s['incomplete'] for s in branch_scans) else None,
            f'It is not known whether all repositories are covered: {unknown_repositories}' if unknown_repositories else None,
            often if schedule['frequency'] == 'off' else None], nothing=not branch_scans),
        control('fixing', 'Fixing vulnerabilities in time', ['CC7.1', 'CC7.4'], ['A.8.8'], [
            f"{happened['found']} found, {happened['reopened']} came back and {happened['fixed']} fixed in this period",
            f'{in_time} of {len(fixed)} fixed within their deadline ({round(100 * in_time / len(fixed))}%)' if fixed else None,
            'Deadlines in days: ' + ', '.join(f'{s.lower()} {fix_days[s] or "none"}' for s in SEVERITIES),
            f'{len(active)} open now'], [
            f'{len(overdue)} open now are past their deadline' if overdue else None], nothing=not items),
        control('development', 'Security tests before code is merged', ['CC8.1'], ['A.8.25', 'A.8.28', 'A.8.29'], [
            f"{_count(len(pr_scans), 'pull request scan')} in this period",
            f"{sum(s['total_findings'] > 0 for s in pr_scans)} of them reported findings" if pr_scans else None,
            ('New critical' if policy['pr_new_only'] else 'Critical') + ' or high findings fail the check on GitHub' if policy['pr_scan_enabled'] else None], [
            None if policy['pr_scan_enabled'] else 'Automatic pull request scans are off'], nothing=not pr_scans),
        control('decisions', 'Decisions about risks', ['CC3.2', 'CC9.1'], ['Clause 6.1.3'], [
            f"{_count(len(accepted_now), 'accepted risk')} now, each with a reason, an approver and an end date",
            f"{_count(len(false_positives), 'false positive')} approved by an administrator in this period"], [],
            nothing=not risks and not false_positives),
        control('inventory', 'Inventory of third-party software', ['CC6.1'], ['A.5.9', 'A.5.21'], [
            f"{_count(packages, 'package version')} listed for {_count(len(listed), 'branch', 'branches')}" if listed else None], [
            f'{_count(len(unlisted), "file")} could not be listed completely: {_names(unlisted, 5)}' if unlisted else None], nothing=not listed),
        control('access', 'Access to this dashboard', ['CC6.1', 'CC6.2', 'CC6.3'], ['A.5.15', 'A.5.18', 'A.8.2'], [
            ', '.join(_count(sum(u['role'] == r and u['active'] for u in users), r) for r in ('admin', 'operator', 'viewer')) + ' with an active account',
            f'{sum(actions[a] for a in _ACCESS_ACTIONS)} changes to accounts in this period',
            f"{actions['LOGIN_FAILED']} failed sign-ins and {actions['ACCESS_DENIED']} refused requests",
            'Accounts sign in with a password. There is no second factor.'], [
            f'{_count(len(unused), "account")} not used for {UNUSED_DAYS} days: {_names(unused)}' if unused else None]),
        control('records', 'Record of activities', ['CC7.2'], ['A.8.15'], [
            f'{_count(sum(actions.values()), "recorded activity", "recorded activities")} in this period',
            f'Records go back to {oldest:%Y-%m-%d}' if oldest else None], [
            'The records start after the first day of this period' if oldest and oldest.date() > start else None], nothing=not actions),
        control('backups', 'Backups of this dashboard', ['A1.2'], ['A.8.13'], [
            f"{_count(backups['count'], 'backup')} kept, the latest from {newest_backup:%Y-%m-%d %H:%M} UTC" if newest_backup else None], [
            None if fresh else 'There is no backup from the last two days'], nothing=not newest_backup),
    ]
    return {
        'start': start.isoformat(), 'end': end.isoformat(), 'repository': repository, 'sample': use_sample,
        'generated': datetime.utcnow().isoformat(timespec='seconds'), 'controls': controls, 'repositories': repositories,
        'overdue': overdue, 'late': [f for f in fixed if not f['in_time']], 'risks': risks, 'false_positives': false_positives,
        'inventory': listed, 'users': users, 'changes': changes, 'deleted_scans': actions['SCANS_DELETED'], 'max_rows': MAX_ROWS,
        'fix_days': fix_days,
    }


def _subject(entry):
    """What was changed, without technical details."""
    try:
        values = [json.loads(v) for v in (entry.new_value, entry.old_value) if v]
    except ValueError:
        values = []
    for value in values:
        if isinstance(value, dict):
            if value.get('username'):
                return str(value['username'])
            if entry.action == 'SCANS_DELETED':
                return _count(value.get('count') or 0, 'scan')
    return ''


def choices():
    """Repositories to choose from on the page."""
    names = {s['repository'] for s in get_scan_history()}
    names |= {r for (r,) in db.session.query(Vulnerability.repository).distinct()}
    return sorted((n for n in names if not sample.is_sample(n)), key=str.lower)
