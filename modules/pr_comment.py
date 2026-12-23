"""Pull request comments.

Comments carry counts only: file names and scanner messages could reveal
secrets to anyone who can read the pull request.
"""

import logging

from modules.branding import company_name, markdown_safe
from modules.repos import GitHubError, repo_request

logger = logging.getLogger(__name__)

SEVERITIES = ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW')


def post_pr_comment(owner, name, pr_number, body):
    try:
        response = repo_request('POST', owner, name, f'/issues/{int(pr_number)}/comments',
                                json={'body': body})
    except GitHubError as e:
        logger.error('Could not comment on %s/%s#%s: %s', owner, name, pr_number, e)
        return False
    if response.status_code != 201:
        logger.error('GitHub rejected comment on %s/%s#%s: %s', owner, name, pr_number, response.status_code)
        return False
    return True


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
        lines += ['', f'Not run: {", ".join(not_run)}. These checks are not covered by this result.']
    lines += ['', f'<sub>Commit `{sha[:7]}` · Scan `{scan_id}` · Details are in the security dashboard.</sub>']
    return '\n'.join(lines)
