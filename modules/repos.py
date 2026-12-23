"""
GitHub App client: authentication, repositories and branches.

All requests verify TLS, and every owner/repository name is validated before
it is placed in a URL.
"""

import logging
import threading
import time

import jwt
import requests

from modules.settings import get_github_app_credentials
from utils.crypto_utils import CredentialError
from validators.input_validators import is_valid_owner, is_valid_repo, is_valid_sha

logger = logging.getLogger(__name__)

API = 'https://api.github.com'
REPO_CACHE_SECONDS = 60
MAX_PAGES = 50

_lock = threading.RLock()
_token_cache = {}   # installation id -> (token, monotonic expiry)
_installations = {}  # owner/name -> installation id, filled by get_repositories()
_repo_cache = {'repos': None, 'at': 0.0}


class GitHubError(Exception):
    """GitHub could not be reached or refused the request."""


def clear_caches():
    with _lock:
        _token_cache.clear()
        _installations.clear()
        _repo_cache.update(repos=None, at=0.0)


def _request(method, path, token, scheme='token', etag=None, **kwargs):
    try:
        return requests.request(
            method, API + path, timeout=15, allow_redirects=False,
            headers={
                'Authorization': f'{scheme} {token}',
                'Accept': 'application/vnd.github+json',
                'X-GitHub-Api-Version': '2022-11-28',
                'User-Agent': 'virtual-plumber',
                **({'If-None-Match': etag} if etag else {}),
            }, **kwargs)
    except requests.RequestException as e:
        raise GitHubError(f'GitHub request failed: {type(e).__name__}') from e


def _app_token():
    try:
        app_id, private_key = get_github_app_credentials()
    except CredentialError as e:
        raise GitHubError(str(e)) from e
    if not app_id:
        raise GitHubError('The GitHub App is not configured')
    now = int(time.time())
    try:
        return jwt.encode({'iat': now - 60, 'exp': now + 300, 'iss': str(app_id)},
                          private_key, algorithm='RS256')
    except (ValueError, TypeError, jwt.PyJWTError) as e:
        raise GitHubError('The GitHub App private key is not valid') from e


def _paginate(path, token, scheme='token', key=None):
    items = []
    for page in range(1, MAX_PAGES + 1):
        response = _request('GET', path, token, scheme, params={'per_page': 100, 'page': page})
        if response.status_code != 200:
            raise GitHubError(f'GitHub returned {response.status_code}')
        data = response.json()
        batch = data.get(key, []) if key else data
        items.extend(batch)
        if len(batch) < 100:
            break
    return items


def _installation_token(installation_id):
    with _lock:
        cached = _token_cache.get(installation_id)
        if cached and cached[1] > time.monotonic():
            return cached[0]
    response = _request('POST', f'/app/installations/{int(installation_id)}/access_tokens',
                        _app_token(), 'Bearer')
    if response.status_code != 201:
        raise GitHubError(f'GitHub returned {response.status_code} for an installation token')
    token = response.json()['token']
    with _lock:
        # Tokens last an hour; renew early enough to cover a long scan.
        _token_cache[installation_id] = (token, time.monotonic() + 40 * 60)
    return token


def get_repo_token(owner, name):
    """Access token of the installation that covers this repository."""
    if not is_valid_owner(owner) or not is_valid_repo(name):
        raise GitHubError('Invalid repository name')
    with _lock:
        known = _installations.get(f'{owner}/{name}'.lower())
    if known:
        return _installation_token(known)
    response = _request('GET', f'/repos/{owner}/{name}/installation', _app_token(), 'Bearer')
    if response.status_code != 200:
        raise GitHubError(f'The GitHub App is not installed on {owner}/{name}')
    return _installation_token(response.json()['id'])


def get_merge_base(owner, name, base, head):
    """Commit at which a pull request branched off its target."""
    response = repo_request('GET', owner, name, f'/compare/{base}...{head}', params={'per_page': 1})
    sha = (response.json().get('merge_base_commit') or {}).get('sha') if response.status_code == 200 else None
    if not is_valid_sha(sha):
        raise GitHubError('GitHub did not report the starting point of the pull request')
    return sha


def repo_request(method, owner, name, path, **kwargs):
    """Call the API for one repository. `path` is relative to the repository."""
    return _request(method, f'/repos/{owner}/{name}{path}', get_repo_token(owner, name), **kwargs)


def get_repositories(refresh=False):
    """Every repository the App is installed on. Raises GitHubError."""
    with _lock:
        if (not refresh and _repo_cache['repos'] is not None
                and time.monotonic() - _repo_cache['at'] < REPO_CACHE_SECONDS):
            return list(_repo_cache['repos'])

    repositories, installations = [], {}
    for installation in _paginate('/app/installations', _app_token(), 'Bearer'):
        if installation.get('suspended_at'):
            continue
        token = _installation_token(installation['id'])
        for repo in _paginate('/installation/repositories', token, key='repositories'):
            owner = (repo.get('owner') or {}).get('login')
            if not is_valid_owner(owner) or not is_valid_repo(repo.get('name')):
                continue
            installations[f"{owner}/{repo['name']}".lower()] = installation['id']
            repositories.append({
                'id': repo['id'],
                'name': repo['name'],
                'owner': owner,
                'full_name': f"{owner}/{repo['name']}",
                'branch': repo.get('default_branch') or 'main',
                'private': bool(repo.get('private')),
            })
    repositories.sort(key=lambda r: r['full_name'].lower())
    with _lock:
        _repo_cache.update(repos=repositories, at=time.monotonic())
        _installations.clear()
        _installations.update(installations)
    return list(repositories)


def find_repository(repo_id=None, owner=None, name=None):
    """Look a repository up among those the App can access, or None.

    Scans only ever run on the result of this, never on client-supplied names.
    """
    for repo in get_repositories():
        if repo_id is not None and str(repo['id']) == str(repo_id):
            return repo
        if owner and name and repo['full_name'].lower() == f'{owner}/{name}'.lower():
            return repo
    return None


def get_repository_branches(repo):
    token = get_repo_token(repo['owner'], repo['name'])
    return [b['name'] for b in _paginate(f"/repos/{repo['owner']}/{repo['name']}/branches", token)]


def get_repository_stats(repos):
    """Repositories by the result of their latest completed scan."""
    from modules.history import get_scan_history

    latest = {}
    for scan in get_scan_history():  # newest first
        if scan['scan_status'] == 'completed' and not scan['is_pr_scan']:
            latest.setdefault(scan['repository'].lower(), scan)

    stats = {'total': len(repos), 'passed': 0, 'failed': 0, 'warning': 0, 'unscanned': 0}
    for repo in repos:
        scan = latest.get(repo['full_name'].lower())
        if scan is None:
            status = 'unscanned'
        elif scan['severity']['CRITICAL']:
            status = 'failed'
        elif scan['severity']['HIGH'] or scan['incomplete']:
            status = 'warning'
        else:
            status = 'passed'
        repo['status'] = status
        repo['last_scan'] = scan['timestamp'] if scan else None
        stats[status] += 1
    return stats
