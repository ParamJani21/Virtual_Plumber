"""Commit statuses on GitHub."""

import logging

from modules.branding import company_name
from modules.repos import GitHubError, repo_request
from validators.input_validators import is_valid_sha

logger = logging.getLogger(__name__)

# Branch protection rules refer to this name, so it does not follow COMPANY_NAME.
STATUS_CONTEXT = 'virtual_plumber/scan'
VALID_STATES = ('pending', 'success', 'failure', 'error')


def set_commit_status(owner, name, sha, state, description):
    """Set the status check of a commit. Returns whether GitHub accepted it."""
    if state not in VALID_STATES or not is_valid_sha(sha):
        logger.error('Refusing invalid commit status %r for %r', state, sha)
        return False
    try:
        response = repo_request('POST', owner, name, f'/statuses/{sha}', json={
            'state': state,
            'context': STATUS_CONTEXT,
            'description': f'{company_name()}: {description}'[:140],
        })
    except GitHubError as e:
        logger.error('Could not set status on %s/%s@%s: %s', owner, name, sha[:7], e)
        return False
    if response.status_code != 201:
        logger.error('GitHub rejected status on %s/%s@%s: %s', owner, name, sha[:7], response.status_code)
        return False
    return True
