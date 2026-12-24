import os
import re
import stat
import subprocess
import sys
import tempfile

import pytest

# Must be set before the application is imported: tests never touch real data.
os.environ['VP_DATA_DIR'] = tempfile.mkdtemp(prefix='vp-tests-')
for name in ('SNYK_TOKEN', 'COMPANY_NAME', 'GITHUB_WEBHOOK_SECRET', 'OPENGREP_RULES_DIR'):
    os.environ.pop(name, None)
os.environ['SCANNER_SANDBOX'] = 'off'  # stand-in tools; tests/test_sandbox.py covers isolation
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import auth_routes, create_app, routes  # noqa: E402
from auth.utils import end_all_sessions  # noqa: E402
from models.database import AppSetting, RepositoryAccess, ScanHistory, User, UserPreferences, db  # noqa: E402
from models.false_positive import FalsePositiveRecord  # noqa: E402
from models.vulnerability import Vulnerability, VulnerabilityEvent  # noqa: E402
from modules import paths, repos, scanners  # noqa: E402

PASSWORD = 'Correct-Horse-9-Battery'
PASSWORD_HASH = User.hash_password(PASSWORD)


@pytest.fixture(scope='session')
def app():
    return create_app({'TESTING': True, 'PROPAGATE_EXCEPTIONS': False})


@pytest.fixture(autouse=True)
def clean(app, monkeypatch):
    def no_network(*args, **kwargs):
        pytest.fail(f'A test tried to contact GitHub: {args}')
    monkeypatch.setattr(repos.requests, 'request', no_network)
    for limiter in (auth_routes.login_failures, auth_routes.password_attempts, routes.webhook_failures):
        limiter.reset()
    with app.app_context():
        for user in User.query.all():
            end_all_sessions(user.id)
        FalsePositiveRecord.query.delete()
        VulnerabilityEvent.query.delete()
        Vulnerability.query.delete()
        ScanHistory.query.delete()
        RepositoryAccess.query.delete()
        UserPreferences.query.delete()
        AppSetting.query.delete()
        User.query.delete()
        ids = {}
        for name, role, parent in (('root', 'admin', None), ('op1', 'operator', 'root'), ('op2', 'operator', 'root'),
                                   ('view1', 'viewer', 'op1'), ('view2', 'viewer', 'op2')):
            user = User(username=name, role=role, password_hash=PASSWORD_HASH, is_first_login=False,
                        account_status='active', created_by_id=ids.get(parent), all_repositories=True)
            db.session.add(user)
            db.session.flush()
            ids[name] = user.id
        db.session.commit()
    app.ids = ids
    subprocess.run(['rm', '-rf', paths.SCANS_DIR], check=True)
    yield


class Client:
    """Test client that behaves like the frontend: sends the page's CSRF token."""

    def __init__(self, app):
        self.http = app.test_client()
        self.token = None

    def refresh(self, page='/auth/login'):
        html = self.http.get(page, follow_redirects=True).get_data(as_text=True)
        self.token = re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)

    def login(self, username, password=PASSWORD):
        self.refresh()
        response = self.post('/auth/login', {'username': username, 'password': password})
        if response.status_code == 200:
            self.refresh('/dashboard')
        return response

    def get(self, path, **kw):
        return self.http.get(path, **kw)

    def send(self, method, path, body=None):
        return self.http.open(path, method=method, json=body, headers={'X-CSRF-Token': self.token or ''})

    def post(self, path, body=None):
        return self.send('POST', path, body if body is not None else {})


@pytest.fixture
def login(app):
    def _login(username):
        client = Client(app)
        assert client.login(username).status_code == 200
        return client
    return _login


@pytest.fixture
def anonymous(app):
    client = Client(app)
    client.refresh()
    return client


@pytest.fixture
def github(monkeypatch):
    """Replaces GitHub. Records every API call the app makes."""
    calls = []
    repo = {'id': 7, 'name': 'shop', 'owner': 'acme', 'full_name': 'acme/shop', 'branch': 'main', 'private': True}

    class Response:
        status_code = 200

        def json(self):
            return {'id': 900 + sum(1 for m, p, _ in calls if m == 'POST' and p.endswith('/comments'))}

    def request(method, owner, name, path, **kw):
        calls.append((method, f'{owner}/{name}{path}', kw.get('json')))
        response = Response()
        response.status_code = 201 if method == 'POST' else 200
        return response

    from modules import control_apis, github_status, pr_comment, pr_scan_handler
    for module in (github_status, pr_comment, pr_scan_handler):
        monkeypatch.setattr(module, 'repo_request', request)
    monkeypatch.setattr(control_apis, 'get_merge_base', lambda owner, name, base, head: base)
    monkeypatch.setattr(control_apis, 'get_repo_token', lambda *a: 'ghs_testtoken1234567890')
    monkeypatch.setattr(repos, 'get_repositories', lambda refresh=False: [dict(repo)])
    monkeypatch.setattr(routes, 'get_repositories', lambda refresh=False: [dict(repo)])
    return calls


@pytest.fixture
def origin(tmp_path, monkeypatch):
    """A local git server directory with acme/shop.git."""
    bare = tmp_path / 'remote' / 'acme' / 'shop.git'
    bare.mkdir(parents=True)
    work = tmp_path / 'work'
    work.mkdir()

    def git(*args, cwd=work):
        return subprocess.run(
            ['git', '-c', 'user.name=t', '-c', 'user.email=t@example.com', '-c', 'commit.gpgsign=false', *args],
            cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()

    git('init', '-q', '--bare', '-b', 'main', cwd=bare)
    git('init', '-q', '-b', 'main')
    monkeypatch.setattr(scanners, 'GIT_BASE_URL', f'file://{tmp_path}/remote')
    monkeypatch.setattr(scanners, 'GIT_PROTOCOL', 'file')

    def commit(files, ref='refs/heads/main'):
        for name, content in files.items():
            path = work / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        git('add', '-A', '-f')
        git('commit', '-q', '--allow-empty', '-m', 'change')
        git('push', '-q', '-f', str(bare), f'HEAD:{ref}')
        return git('rev-parse', 'HEAD')
    commit.work, commit.git = work, git
    return commit


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """Installs stand-in scanners. tools(name, script) defines one."""
    directory = tmp_path / 'bin'
    directory.mkdir()
    rules = tmp_path / 'rules' / 'python'
    rules.mkdir(parents=True)
    os.symlink(subprocess.check_output(['which', 'git'], text=True).strip(), directory / 'git')
    monkeypatch.setattr(scanners, '_tool_path', lambda: f'{directory}:/usr/bin:/bin')
    monkeypatch.setattr(scanners, 'find_tool',
                        lambda n: str(directory / n) if (directory / n).exists() else None)
    monkeypatch.setenv('OPENGREP_RULES_DIR', str(tmp_path / 'rules'))

    def define(name, script):
        path = directory / name
        path.write_text('#!/bin/sh\n' + script)
        path.chmod(path.stat().st_mode | stat.S_IXUSR)
    define('opengrep', 'echo \'{"results": []}\'')
    define('trivy', 'echo \'{"Results": []}\'')
    define('trufflehog', 'true')
    return define


@pytest.fixture
def inline_jobs(monkeypatch):
    """Runs queued scans immediately instead of in the background."""
    from modules import control_apis

    class Pool:
        def submit(self, function, *args):
            function(*args)
    monkeypatch.setattr(control_apis, '_pool', Pool)
