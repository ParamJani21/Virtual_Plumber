"""
Finds new and updated pull requests by asking GitHub.

Only outgoing connections are made, so the dashboard can stay on a private
network: no webhook, public address or tunnel is needed.
"""

import logging
import threading
from datetime import datetime

from models.database import AppSetting, ScanHistory, db
from modules.env_config import env_config
from modules.pr_scan_handler import handle_pull_request, parse_pull_request
from modules.repos import GitHubError, get_repositories, repo_request
from modules.control_apis import ACTIVE_STATES, ScanRejected
from modules.settings import get_pr_policy

logger = logging.getLogger(__name__)

MAX_ATTEMPTS = 3
_SINCE_KEY = 'pr_watch_since'
_etags = {}  # repository -> (etag, pull requests); unchanged lists are free
_stop = threading.Event()


def interval():
    seconds = env_config.get_int('PR_CHECK_SECONDS', 120, 0, 86400)
    return max(30, seconds) if seconds else 0


def _watch_since():
    """Pull requests untouched since the first check are left alone."""
    row = db.session.get(AppSetting, _SINCE_KEY)
    if row is None:
        row = AppSetting(key=_SINCE_KEY, value=datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%SZ'))
        db.session.add(row)
        db.session.commit()
    return row.value


def _open_pull_requests(repo):
    known = _etags.get(repo['full_name'])
    response = repo_request(
        'GET', repo['owner'], repo['name'], '/pulls', etag=known[0] if known else None,
        params={'state': 'open', 'sort': 'updated', 'direction': 'desc', 'per_page': 100})
    if response.status_code == 304 and known:
        return known[1]
    if response.status_code != 200:
        raise GitHubError(f'GitHub returned {response.status_code}')
    pulls = response.json()
    if response.headers.get('ETag'):
        _etags[repo['full_name']] = (response.headers['ETag'], pulls)
    return pulls


def _needs_scan(repo, pr):
    states = [s for (s,) in db.session.query(ScanHistory.scan_status).filter(
        ScanHistory.is_pr_scan.is_(True), ScanHistory.repo_owner == repo['owner'],
        ScanHistory.repo_name == repo['name'], ScanHistory.pr_number == pr['number'],
        ScanHistory.commit_sha == pr['sha'],
        # A new target branch changes which findings are new.
        ScanHistory.pr_base_ref == pr['base_ref'])]
    if any(s in ('completed', 'deleted') or s in ACTIVE_STATES for s in states):
        return False
    return len(states) < MAX_ATTEMPTS  # retry failures, but not forever


def check_once():
    """Queue a scan for every pull request commit and target that has none."""
    if not get_pr_policy()['pr_scan_enabled']:
        return 0
    since, queued = _watch_since(), 0
    for repo in get_repositories():
        if _stop.is_set():
            break
        try:
            for item in _open_pull_requests(repo):
                if str(item.get('updated_at') or '') < since:
                    continue
                pr = parse_pull_request(item)
                if pr is None:
                    logger.warning('Ignoring malformed pull request in %s', repo['full_name'])
                elif _needs_scan(repo, pr) and handle_pull_request(repo, pr, 'found'):
                    queued += 1
        except GitHubError as e:
            logger.warning('Could not check pull requests of %s: %s', repo['full_name'], e)
    return queued


def _run(app):
    configured = True
    while not _stop.is_set():
        try:
            with app.app_context():
                check_once()
            configured = True
        except (GitHubError, ScanRejected) as e:
            if configured:  # say it once, not on every round
                logger.warning('Pull request check paused: %s', e)
            configured = False
        except Exception:
            logger.exception('Pull request check failed')
        _stop.wait(interval() or 60)


def start(app):
    if interval():
        threading.Thread(target=_run, args=(app,), name='pr-watcher', daemon=True).start()


def stop():
    _stop.set()
