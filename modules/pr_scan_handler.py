"""Pull request scans: starting them, and reporting the result to GitHub."""

import logging

from flask import current_app

from auth.utils import log_audit_event
from models.database import ScanHistory, User
from modules.control_apis import ACTIVE_STATES, ScanRejected, queue_scan
from modules.findings import SEVERITIES, count_by_severity
from modules.fp_manager import apply_suppressions
from modules.github_status import set_commit_status
from modules.pr_comment import build_summary_comment, post_pr_comment
from modules.repos import GitHubError, repo_request
from modules.scanners import snyk_token
from modules.settings import get_pr_policy

logger = logging.getLogger(__name__)

SCANNED_ACTIONS = ('opened', 'reopened', 'synchronize')


def handle_pull_request(repo, pr, action):
    """Queue a scan for a pull request event. Returns the scan id or None."""
    label = f"{repo['owner']}/{repo['name']}#{pr['number']}"
    log_audit_event(action='PR_WEBHOOK_RECEIVED', resource_type='pull_request', resource_id=label,
                    new_value={'action': action, 'pr_title': pr['title'][:200]})
    if not get_pr_policy()['pr_scan_enabled']:
        logger.info('Pull request scans are disabled, ignoring %s', label)
        return None

    # GitHub redelivers events; scan each commit once at a time.
    pending = ScanHistory.query.filter(
        ScanHistory.scan_status.in_(ACTIVE_STATES), ScanHistory.is_pr_scan.is_(True),
        ScanHistory.repo_owner == repo['owner'], ScanHistory.repo_name == repo['name'],
        ScanHistory.pr_number == pr['number'], ScanHistory.commit_sha == pr['sha']).first()
    if pending:
        return pending.scan_id

    admin = User.query.filter_by(role='admin').order_by(User.id).first()
    if admin is None:
        raise ScanRejected('No administrator exists yet')
    scan_types = ['sats', 'sbom', 'secret'] + (['snyk'] if snyk_token() else [])
    app = current_app._get_current_object()
    return queue_scan(app, admin.id, repo, pr['branch'], scan_types, pr=pr)


def decide(counts, tools):
    """Commit status for a finished scan: (state, description)."""
    parts = [f'{counts[s]} {s.lower()}' for s in SEVERITIES if counts[s]]
    found = ', '.join(parts) if parts else 'no findings'
    if counts['CRITICAL'] or counts['HIGH']:
        return 'failure', found
    broken = [tool for tool, info in tools.items() if info['status'] != 'completed']
    if broken:
        # Never report a clean result for checks that did not run.
        return 'error', f'scan incomplete, {" and ".join(broken)} did not run'
    return 'success', found


def exceeds_threshold(counts, severity):
    blocking = SEVERITIES[:SEVERITIES.index(severity) + 1]
    return any(counts[s] for s in blocking)


def report_pr_result(scan_id, pr, result, error):
    scan = ScanHistory.query.filter_by(scan_id=scan_id).first()
    if scan is None:
        return
    owner, name, number = scan.repo_owner, scan.repo_name, pr['number']
    if result is None:
        set_commit_status(owner, name, pr['sha'], 'error', f'scan failed ({error})')
        return

    findings = apply_suppressions(result['findings'], f'{owner}/{name}')
    counts = count_by_severity(findings)
    state, description = decide(counts, result['tools'])
    set_commit_status(owner, name, pr['sha'], state, description)

    policy = get_pr_policy()
    blocked = policy['pr_block_enabled'] and exceeds_threshold(counts, policy['pr_block_severity'])
    if blocked:
        try:
            response = repo_request('PATCH', owner, name, f'/pulls/{int(number)}', json={'state': 'closed'})
            blocked = response.status_code == 200
        except GitHubError as e:
            logger.error('Could not close %s/%s#%s: %s', owner, name, number, e)
            blocked = False
        log_audit_event(action='PR_BLOCKED', resource_type='pull_request',
                        resource_id=f'{owner}/{name}#{number}',
                        status='success' if blocked else 'failure',
                        new_value={'scan_id': scan_id, 'counts': counts})
    post_pr_comment(owner, name, number,
                    build_summary_comment(counts, result['tools'], scan_id, pr['sha'], blocked))
