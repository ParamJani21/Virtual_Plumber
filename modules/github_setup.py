"""
Creates the GitHub App with one click.

GitHub offers this as "app manifest": the browser takes the wanted permissions
to GitHub, the person confirms there, and GitHub sends the browser back with a
code. The app exchanges it once for the App ID and private key. Only outgoing
connections are made, so it works on a private network.
"""

import re
import secrets

import requests

from modules.branding import company_name
from modules.repos import API, GitHubError
from modules.settings import save_github_app_slug, save_github_settings
from validators.input_validators import InputError, is_valid_owner

PERMISSIONS = {'contents': 'read', 'statuses': 'write', 'pull_requests': 'write'}
HOMEPAGE = 'https://github.com/ParamJani21/Virtual_Plumber'
MAX_APP_NAME = 34
VALID_SECONDS = 3600  # GitHub's codes expire after an hour, too
_CODE_RE = re.compile(r'[A-Za-z0-9_-]{8,200}')
_SLUG_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]{0,99}')


def form(base_url, organisation, state):
    """What the browser has to send to GitHub: (address, manifest)."""
    if organisation and not is_valid_owner(organisation):
        raise InputError('This is not a valid organisation name')
    ending = f' {secrets.token_hex(3)}'  # names are unique on all of GitHub
    manifest = {
        'name': company_name()[:MAX_APP_NAME - len(ending)].strip() + ending,
        'url': HOMEPAGE,
        'redirect_url': f'{base_url}/github/app-created',
        'setup_url': f'{base_url}/github/app-installed',
        'public': False,
        'default_permissions': PERMISSIONS,
    }
    owner = f'organizations/{organisation}/' if organisation else ''
    return f'https://github.com/{owner}settings/apps/new?state={state}', manifest


def install_url(slug):
    return f'https://github.com/apps/{slug}/installations/new'


def finish(code):
    """Fetch and store the credentials of the new App. Returns its slug."""
    if not _CODE_RE.fullmatch(code):
        raise GitHubError('GitHub sent an invalid code')
    try:
        response = requests.request('POST', f'{API}/app-manifests/{code}/conversions', timeout=15, allow_redirects=False,
                                    headers={'Accept': 'application/vnd.github+json', 'User-Agent': 'virtual-plumber'})
        data = response.json() if response.status_code == 201 else None
    except (requests.RequestException, ValueError) as e:
        raise GitHubError(f'GitHub request failed: {type(e).__name__}') from e
    if not isinstance(data, dict):
        raise GitHubError(f'GitHub returned {response.status_code}. The code may have expired')
    app_id, key, slug = str(data.get('id') or ''), data.get('pem'), str(data.get('slug') or '')
    if not app_id or not isinstance(key, str) or not _SLUG_RE.fullmatch(slug):
        raise GitHubError('GitHub sent an incomplete answer')
    save_github_settings(app_id=app_id, app_name=str(data.get('name') or slug)[:100], private_key=key)
    save_github_app_slug(slug)
    return slug
