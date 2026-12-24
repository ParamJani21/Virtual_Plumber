"""Pull request comments.

Comments carry counts only: file names and scanner messages could reveal
secrets to anyone who can read the pull request.
"""

import logging

from modules.branding import company_name, markdown_safe
from modules.repos import GitHubError, repo_request

logger = logging.getLogger(__name__)

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')


def publish_pr_comment(owner, name, pr_number, body, comment_id=None):
    """Update our earlier comment, or add one. Returns its id, or None."""
    attempts = [('POST', f'/issues/{int(pr_number)}/comments', 201)]
    if comment_id:  # someone may have deleted it on GitHub
        attempts.insert(0, ('PATCH', f'/issues/comments/{int(comment_id)}', 200))
    status = None
    for method, path, expected in attempts:
        try:
            response = repo_request(method, owner, name, path, json={'body': body})
        except GitHubError as e:
            logger.error('Could not comment on %s/%s#%s: %s', owner, name, pr_number, e)
            return None
        status = response.status_code
        if status == expected:
            new_id = response.json().get('id')
            return new_id if type(new_id) is int else comment_id
        if status != 404:
            break
    logger.error('GitHub rejected the comment on %s/%s#%s: %s', owner, name, pr_number, status)
    return None


def build_summary_comment(counts, tool_status, scan_id, sha, blocked=False, existing=0, compared=False):
    lines = [f'## {markdown_safe(company_name())} security scan', '']
    if blocked:
        lines += ['**This pull request was closed because it exceeds the allowed severity threshold.**', '']
    if sum(counts.values()):
        lines += [f"| Severity | {'New findings' if compared else 'Findings'} |", '|:--|--:|']
        lines += [f'| {s.title()} | {counts[s]} |' for s in SEVERITIES if counts[s]]
    else:
        lines.append('No new security issues.' if compared and existing else 'No security issues found.')
    if existing:
        lines += ['', f'{existing} finding(s) were already in the target branch and do not count here.']
    not_run = [f'{tool} ({info["status"]})' for tool, info in tool_status.items()
               if info['status'] != 'completed']
    if not_run:
        lines += ['', f'Not complete: {", ".join(not_run)}. This result does not fully cover these checks.']
    lines += ['', f'<sub>Commit `{sha[:7]}` · Scan `{scan_id}` · Details are in the security dashboard.</sub>']
    return '\n'.join(lines)
