"""
Sample data: a pretend company to try the dashboard without connecting GitHub.

sample/data.json.gz holds results of the real scanners for a test repository
with weak code (see scripts/build_sample.py). They are stored like ordinary
scans, dated back from today. The owner name marks them: GitHub does not allow
two hyphens in a row, so it can never be a real repository.
"""

import copy
import gzip
import json
import logging
import os
import re
import secrets
import threading
from datetime import date, datetime, timedelta

from models.database import RepositoryAccess, db
from models.false_positive import FalsePositiveRecord
from models.vulnerability import Vulnerability
from modules import control_apis, inventory, paths, vulnerabilities
from modules.findings import count_by_severity
from modules.history import get_scan_history
from utils.fingerprint import make_fingerprint

logger = logging.getLogger(__name__)

OWNER = 'sample--company'
_DATA = os.path.join(paths.ROOT_DIR, 'sample', 'data.json.gz')
_lock = threading.Lock()


class SampleError(Exception):
    """The message is safe to show."""


def is_sample(repository):
    return (repository or '').lower().startswith(f'{OWNER}/')


def _scans():
    return [s for s in get_scan_history() if is_sample(s['repository'])]


def loaded():
    """Cheap enough for every page: looks at the names of the result folders only."""
    try:
        return any(name.startswith('sample-') for name in os.listdir(paths.SCANS_DIR))
    except OSError:
        return False


def repositories():
    """Entries for the repository page. They cannot be scanned."""
    if not loaded():
        return []
    names = sorted({s['repository'] for s in _scans()})
    return [{'id': f'sample-{n}', 'name': n.split('/')[1], 'owner': OWNER, 'full_name': n, 'branch': 'main',
             'private': True, 'sample': True} for n in names]


def _store(repository, scan, now):
    """One stored scan, as control_apis.run_scan() would have written it."""
    name, days = repository['name'], scan['days']
    findings = []
    for finding in repository['findings']:
        first, last = finding['days']
        if first < days or last is not None and last >= days or finding.get('pr_only') and not scan.get('pr'):
            continue
        finding = {k: copy.deepcopy(v) for k, v in finding.items() if k not in ('days', 'pr_only')}
        finding['fingerprint'] = make_fingerprint(f'{OWNER}/{name}', 'sample', finding['title'], finding['file'], finding['fingerprint'])
        finding['id'] = str(len(findings) + 1)
        if scan.get('pr'):
            finding['new'] = finding.get('new', False)
        findings.append(finding)
    at = now - timedelta(days=days, minutes=7 * len(name))
    scan_id = f"sample-{at:%Y%m%d}-{secrets.token_hex(4)}"
    categories = {c: sum(f['category'] == c for f in findings) for c in ('secrets', 'code', 'dependencies')}
    tools = {t: {'status': 'completed', 'findings': sum(t in f['sources'] for f in findings)} for t in ('opengrep', 'trivy', 'trufflehog')}
    pr = scan.get('pr') or {}
    result = {
        'scan_id': scan_id, 'timestamp': at.isoformat(timespec='seconds') + 'Z', 'repo_name': name, 'repo_owner': OWNER,
        'repo_branch': pr.get('branch', 'main'), 'commit': secrets.token_hex(20), 'scan_source': 'sample', 'is_pr_scan': bool(pr),
        'pr_number': pr.get('number'), 'pr_title': pr.get('title'), 'scan_types': ['sats', 'sbom', 'secret'], 'tools': tools,
        'baseline': secrets.token_hex(20) if pr else None,
        'summary': {'total_unique': len(findings), 'by_severity': count_by_severity(findings), 'by_category': categories,
                    'tool_breakdown': {t: i['findings'] for t, i in tools.items()}},
        'findings': findings,
    }
    directory = control_apis.scan_directory(scan_id)
    paths.ensure_private_dir(paths.SCANS_DIR)
    paths.ensure_private_dir(directory)
    if not pr and days == min(s['days'] for s in repository['scans'] if not s.get('pr')):
        inventory.save(directory, repository['inventory'])
        result['packages'] = len(repository['inventory']['packages'])
    control_apis._save(directory, result)
    return result


def load(user):
    with _lock:
        if loaded():
            raise SampleError('The sample data is already loaded')
        try:
            with gzip.open(_DATA, 'rt', encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            raise SampleError('The file with the sample data is missing or damaged') from e
        now = datetime.utcnow()
        try:
            for repository in data['repositories']:
                for scan in sorted(repository['scans'], key=lambda s: -s['days']):
                    vulnerabilities.record_scan(_store(repository, scan, now))
            _pretend_work(user, data['work'])
        except Exception:
            db.session.rollback()
            _remove()
            raise
    logger.info('Loaded the sample data')


def _pretend_work(user, work):
    """Some tasks are in progress and one risk is accepted, so every state can be seen."""
    for step in work:
        ids = [v.id for v in Vulnerability.query.filter_by(repo_key=f"{OWNER}/{step['repository']}", package=step['package'], present=True)]
        if not ids:
            continue
        changes = {'state': step['state']}
        if step['state'] == 'accepted':
            changes['until'] = (date.today() + timedelta(days=60)).isoformat()
        else:
            changes['assignee_id'] = user.id
        vulnerabilities.update(user, ids, changes, step['comment'])


def _remove():
    names = {s['repository'].lower() for s in _scans()}
    for entry in os.listdir(paths.SCANS_DIR):
        if re.fullmatch(r'sample-\d{8}-[0-9a-f]{8}', entry):
            control_apis.delete_scan(entry)
    for row in Vulnerability.query.filter(Vulnerability.repo_key.startswith(f'{OWNER}/', autoescape=True)):
        names.add(row.repo_key)
    for name in names:  # what is left after an interrupted start
        for (branches,) in db.session.query(Vulnerability.branches).filter_by(repo_key=name).distinct().all():
            for branch in json.loads(branches):
                vulnerabilities.forget_branch(name, branch)
    RepositoryAccess.query.filter(RepositoryAccess.repository.startswith(f'{OWNER}/', autoescape=True)).delete(synchronize_session=False)
    FalsePositiveRecord.query.filter(FalsePositiveRecord.repo_name.ilike(f'{OWNER}/%')).delete(synchronize_session=False)
    db.session.commit()


def remove():
    with _lock:
        if not loaded():
            raise SampleError('There is no sample data')
        _remove()
    logger.info('Removed the sample data')
