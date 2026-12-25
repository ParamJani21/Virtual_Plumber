"""
Scan workflow: queue -> checkout -> scan -> merge -> save -> clean up.

Scans run on a small pool of background threads, so neither web requests nor
webhooks wait for them and the machine cannot be overloaded.
"""

import json
import logging
import os
import secrets
import shutil
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from models.database import ScanHistory, db
from modules import inventory, paths, vulnerabilities
from modules.env_config import env_config
from modules.github_status import set_commit_status
from modules.history import get_scan_history, read_result, repository_name
from modules.findings import count_by_severity, mark_new, merge_findings
from modules.repos import GitHubError, get_merge_base, get_repo_token
from modules.settings import get_pr_policy
from modules.scanners import SCANNERS, ScannerError, ScannerMissing, checkout, stop_all
from validators.input_validators import (
    is_valid_branch, is_valid_owner, is_valid_repo, is_valid_scan_id, is_valid_sha,
)

logger = logging.getLogger(__name__)

ACTIVE_STATES = ('pending', 'running')
MAX_QUEUED = 500
_executor = None
_executor_lock = threading.Lock()


class ScanRejected(Exception):
    """The scan was not queued; the message is safe to show."""


def _pool():
    global _executor
    with _executor_lock:
        if _executor is None:
            _executor = ThreadPoolExecutor(
                max_workers=env_config.get_int('MAX_CONCURRENT_SCANS', 2, 1, 16),
                thread_name_prefix='scan')
        return _executor


def shutdown():
    """Drop queued scans and end the running ones."""
    with _executor_lock:
        if _executor is not None:
            _executor.shutdown(wait=False, cancel_futures=True)
    stop_all()


def scan_directory(scan_id):
    """Result directory of a scan. Rejects anything that is not a scan id."""
    if not is_valid_scan_id(scan_id):
        raise ValueError('Invalid scan id')
    return os.path.join(paths.SCANS_DIR, scan_id)


def queue_scan(app, user_id, repo, branch, scan_types, pr=None):
    """Create a scan and queue it. `pr` comes from parse_pull_request()."""
    if not is_valid_owner(repo['owner']) or not is_valid_repo(repo['name']):
        raise ScanRejected('Invalid repository')
    if not is_valid_branch(branch):
        raise ScanRejected('Invalid branch name')
    if pr and not (is_valid_sha(pr['sha']) and is_valid_sha(pr['base'])):
        raise ScanRejected('Invalid commit')

    active = ScanHistory.query.filter(ScanHistory.scan_status.in_(ACTIVE_STATES))
    if active.count() >= MAX_QUEUED:
        raise ScanRejected('Too many scans are queued. Try again later.')
    if not pr and active.filter_by(repo_owner=repo['owner'], repo_name=repo['name'],
                                   repo_branch=branch, is_pr_scan=False).first():
        raise ScanRejected('This branch is already being scanned')

    stamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
    prefix = f"pr-{pr['number']}" if pr else 'scan'
    scan = ScanHistory(
        user_id=user_id,
        scan_id=f'{prefix}-{stamp}-{secrets.token_hex(4)}',
        repo_id=str(repo.get('id', '')),
        repo_name=repo['name'],
        repo_owner=repo['owner'],
        repo_branch=branch,
        is_pr_scan=bool(pr),
        pr_number=pr['number'] if pr else None,
        pr_title=pr['title'][:500] if pr else None,
        pr_head_ref=f"refs/pull/{pr['number']}/head" if pr else None,
        pr_base_ref=pr['base_ref'] if pr else None,
        commit_sha=pr['sha'] if pr else None,
        scan_types=json.dumps(scan_types),
        scan_status='pending',
    )
    db.session.add(scan)
    db.session.commit()
    scan_id = scan.scan_id
    _pool().submit(_run_job, app, scan_id, pr)
    logger.info('Queued %s for %s/%s (%s)', scan_id, repo['owner'], repo['name'], branch)
    return scan_id


def queue_repositories(app, user_id, repos, scan_types):
    """Queue the default branch of each repository. Returns (scan ids, skipped)."""
    queued, skipped = [], 0
    for repo in repos:
        try:
            queued.append(queue_scan(app, user_id, repo, repo['branch'], scan_types))
        except ScanRejected:
            skipped += 1
    return queued, skipped


def _run_job(app, scan_id, pr):
    with app.app_context():
        result, error = None, None
        try:
            scan = ScanHistory.query.filter_by(scan_id=scan_id).first()
            if scan is None:
                return
            scan.scan_status = 'running'
            scan.started_at = datetime.utcnow()
            db.session.commit()
            if pr:
                set_commit_status(scan.repo_owner, scan.repo_name, pr['sha'], 'pending', 'scan in progress')
            result = run_scan(
                scan_id, scan.repo_owner, scan.repo_name, scan.repo_branch,
                json.loads(scan.scan_types), pr=pr)
        except (ScannerError, GitHubError) as e:
            error = str(e)
            logger.error('Scan %s failed: %s', scan_id, e)
        except Exception:
            error = 'Unexpected error, see the application log'
            logger.exception('Scan %s failed', scan_id)
        try:
            _finish(scan_id, result, error)
        except Exception:
            db.session.rollback()
            logger.exception('Could not record the outcome of %s', scan_id)
        if result and not pr:
            try:
                vulnerabilities.record_scan(result)
                inventory.trim_cache()
            except Exception:
                db.session.rollback()
                logger.exception('Could not update the vulnerability list from %s', scan_id)
        if pr:
            from modules.pr_scan_handler import report_pr_result
            try:
                report_pr_result(scan_id, pr, result, error)
            except Exception:
                logger.exception('Could not report %s to GitHub', scan_id)


def _finish(scan_id, result, error):
    db.session.rollback()
    scan = ScanHistory.query.filter_by(scan_id=scan_id).first()
    if scan is None:
        return
    scan.completed_at = datetime.utcnow()
    if scan.started_at:
        scan.duration_seconds = int((scan.completed_at - scan.started_at).total_seconds())
    scan.scan_status = 'completed' if result else 'failed'
    if result:
        scan.commit_sha = result['commit']
    scan.summary = json.dumps(result['summary'] if result else {'error': error})
    db.session.commit()


def _run_scanners(scan_id, workdir, scan_types):
    """Returns ({tool: raw findings}, {tool: state})."""
    raw, tools = {}, {}
    for scan_type in scan_types:
        tool, runner = SCANNERS[scan_type]
        try:
            raw[tool] = runner(workdir)
            tools[tool] = {'status': 'completed', 'findings': len(raw[tool])}
            if getattr(raw[tool], 'problem', None):
                tools[tool].update(status='partial', error=raw[tool].problem)
        except ScannerMissing as e:
            tools[tool] = {'status': 'skipped', 'findings': 0, 'error': str(e)}
            logger.warning('%s: %s', scan_id, e)
        except ScannerError as e:
            tools[tool] = {'status': 'failed', 'findings': 0, 'error': str(e)}
            logger.error('%s: %s', scan_id, e)
        except Exception:
            tools[tool] = {'status': 'failed', 'findings': 0, 'error': 'Unexpected error'}
            logger.exception('%s: %s crashed', scan_id, tool)
    return raw, tools


def _compare_with_target(scan_id, owner, name, pr, scan_types, findings):
    """Mark which findings the pull request adds. Returns the compared commit.

    The commit it branched off is scanned with the same tools. If that is not
    possible, or a tool fails there, its findings all count as new.
    """
    workdir = tempfile.mkdtemp(prefix='scan-', dir=paths.TMP_DIR)
    try:
        base = get_merge_base(owner, name, pr['base'], pr['sha'])
        checkout(owner, name, base, get_repo_token(owner, name), workdir, expected_sha=base)
        raw, _ = _run_scanners(f'{scan_id} (baseline)', workdir, scan_types)
        mark_new(findings, merge_findings(f'{owner}/{name}', raw))
        return base
    except (ScannerError, GitHubError) as e:
        logger.warning('%s: no comparison with the target branch: %s', scan_id, e)
        return None
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def run_scan(scan_id, owner, name, branch, scan_types, pr=None):
    """Scan one commit and store the result. Raises if nothing could be scanned."""
    final_dir = scan_directory(scan_id)
    paths.ensure_private_dir(paths.TMP_DIR)
    workdir = tempfile.mkdtemp(prefix='scan-', dir=paths.TMP_DIR)
    try:
        ref = f"refs/pull/{pr['number']}/head" if pr else f'refs/heads/{branch}'
        sha = checkout(owner, name, ref, get_repo_token(owner, name), workdir,
                       expected_sha=pr['sha'] if pr else None)

        raw, tools = _run_scanners(scan_id, workdir, scan_types)
        if not raw:
            raise ScannerError('No scanner could run: ' + '; '.join(t['error'] for t in tools.values()))

        findings = merge_findings(f'{owner}/{name}', raw)
        baseline = None
        if pr and findings and get_pr_policy()['pr_new_only']:
            baseline = _compare_with_target(scan_id, owner, name, pr, scan_types, findings)
        categories = {'secrets': 0, 'code': 0, 'dependencies': 0, 'config': 0}
        for finding in findings:
            categories[finding['category']] += 1
        result = {
            'scan_id': scan_id,
            'timestamp': datetime.utcnow().isoformat(timespec='seconds') + 'Z',
            'repo_name': name,
            'repo_owner': owner,
            'repo_branch': branch,
            'commit': sha,
            'scan_source': 'pr_webhook' if pr else 'manual',
            'is_pr_scan': bool(pr),
            'pr_number': pr['number'] if pr else None,
            'pr_title': pr['title'] if pr else None,
            'scan_types': scan_types,
            'tools': tools,
            'baseline': baseline,
            'summary': {
                'total_unique': len(findings),
                'by_severity': count_by_severity(findings),
                'by_category': categories,
                'tool_breakdown': {t: info['findings'] for t, info in tools.items()},
                # Worth another try. A tool that is not installed is not.
                'retry': any(info['status'] in ('failed', 'partial') for info in tools.values()),
            },
            'findings': findings,
        }
        packages = getattr(raw.get('trivy'), 'inventory', None)
        if packages and not pr:
            result['packages'] = len(packages['packages'])
            paths.ensure_private_dir(paths.SCANS_DIR)
            inventory.save(paths.ensure_private_dir(final_dir), packages)
        _save(final_dir, result)
        logger.info('%s finished: %d findings', scan_id, len(findings))
        return result
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _save(directory, result):
    paths.ensure_private_dir(paths.SCANS_DIR)
    paths.ensure_private_dir(directory)
    temporary = os.path.join(directory, '.merged.json.tmp')
    with open(temporary, 'w', encoding='utf-8') as f:
        json.dump(result, f, indent=1)
    os.replace(temporary, os.path.join(directory, 'merged.json'))


def recover_after_restart():
    """Startup only: close scans that were interrupted and drop their files."""
    interrupted = ScanHistory.query.filter(
        ScanHistory.scan_status.in_(ACTIVE_STATES + ('in_progress',))).all()
    for scan in interrupted:
        scan.scan_status = 'failed'
        scan.completed_at = scan.completed_at or datetime.utcnow()
        scan.summary = json.dumps({'error': 'Interrupted by a restart'})
    db.session.commit()
    if interrupted:
        logger.warning('Marked %d interrupted scan(s) as failed. Pull requests among them keep '
                       'a pending status until they are scanned again.', len(interrupted))
    if os.path.isdir(paths.TMP_DIR):
        for entry in os.scandir(paths.TMP_DIR):
            if entry.name.startswith('scan-') and entry.is_dir(follow_symlinks=False):
                shutil.rmtree(entry.path, ignore_errors=True)


def delete_scan(scan_id):
    """Remove a finished scan's results and history row.

    Of a pull request scan, the commit is remembered (status "deleted").
    Otherwise it would look unscanned and be scanned again.
    """
    directory = scan_directory(scan_id)
    scan = ScanHistory.query.filter_by(scan_id=scan_id).first()
    if scan is not None and scan.scan_status in ACTIVE_STATES:
        return False
    found = scan is not None and scan.scan_status != 'deleted'
    if found:
        if scan.is_pr_scan:
            scan.scan_status, scan.pr_title, scan.summary = 'deleted', None, None
        else:
            db.session.delete(scan)
        db.session.commit()
    if os.path.isdir(directory) and not os.path.islink(directory):
        stored = read_result(scan_id) or {}
        shutil.rmtree(directory)
        found = True
        if stored and not stored.get('is_pr_scan'):
            _forget_unscanned_branch(stored)
    return found


def _forget_unscanned_branch(result):
    repo, branch = repository_name(result.get('repo_owner'), result.get('repo_name')), result.get('repo_branch') or ''
    if not any(s['repository'].lower() == repo.lower() and s['branch'] == branch and not s['is_pr_scan']
               and s['scan_status'] == 'completed' for s in get_scan_history()):
        vulnerabilities.forget_branch(repo, branch)
