import json
import os

import pytest
from modules import branding, paths
from modules.control_apis import scan_directory
from modules.env_config import EnvConfigManager, env_config
from modules.log_safety import SafeFormatter
from validators.input_validators import is_valid_branch, is_valid_owner, is_valid_repo, is_valid_scan_id

XSS = '<img src=x onerror=alert(1)>"\'</script><script>alert(1)</script>'


@pytest.mark.parametrize('value', ['..', '../x', 'a/../../b', '/etc', 'a\0b', '', '.', '-x', 'a;b', '$(id)', None, 5, 'x' * 300, 'a\n'])
def test_unsafe_names_are_rejected(value):
    assert not is_valid_scan_id(value)
    assert not is_valid_owner(value)
    if value != '-x':
        assert not is_valid_repo(value)
    with pytest.raises(ValueError):
        scan_directory(value)


@pytest.mark.parametrize('name,ok', [('main', True), ('feature/a-1', True), ('--upload-pack=x', False), ('a..b', False),
                                     ('a b', False), ('a\n', False), ('x:y', False), ('a.lock', False), ('+x', True)])
def test_branch_names(name, ok):
    assert is_valid_branch(name) is ok


def test_delete_cannot_leave_the_results_directory(login):
    canary = os.path.join(paths.DATA_DIR, 'canary')
    os.makedirs(canary, exist_ok=True)
    admin = login('root')
    for bad in ('../canary', '..', '../../canary', canary):
        assert admin.post('/api/history/delete', {'scan_ids': [bad]}).status_code == 400
    assert os.path.isdir(canary)
    for path in ('/api/history/..%2f..%2f.env', '/api/export-report?scan_id=../../x', '/scan-detail/..'):
        assert login('view1').get(path).status_code == 404


def test_scan_request_uses_only_known_repositories(login, github):
    client = login('op1')
    for body, status in (({'repo_id': 999}, 404), ({'repo_id': 7, 'branch': '--upload-pack=touch x'}, 400),
                         ({'repo_id': 7, 'scan_types': ['sats; id']}, 400), ({'repo_name': 'x'}, 400), ([], 400)):
        assert client.post('/api/repos/scan', body).status_code == status


def test_env_injection(tmp_path):
    env = EnvConfigManager(str(tmp_path / '.env'))
    (tmp_path / '.env').write_text('# note\nKEEP=1\n')
    for value in ('a\nADMIN=1', 'a\r\nADMIN=1', '"\nADMIN=1\n"', "x' # ADMIN=1", 'back\\slash'):
        env.update({'NAME': value})
        parsed = env.read_env()
        assert set(parsed) == {'KEEP', 'NAME'}
    for bad in ('a\rADMIN=1', 'a\0b', 'a\u2028b'):
        with pytest.raises(ValueError):
            env.update({'NAME': bad})
    text = (tmp_path / '.env').read_text()
    assert text.startswith('# note\n')
    assert os.stat(tmp_path / '.env').st_mode & 0o077 == 0


def test_log_records_cannot_be_forged_and_are_redacted():
    import logging
    formatter = SafeFormatter('%(message)s')
    record = logging.LogRecord('x', 20, 'f', 1, 'user %s', ('a\n[2026] INFO admin ok ghs_abcdefghijklmnop1234',), None)
    line = formatter.format(record)
    assert '\n' not in line and 'ghs_abcdefgh' not in line


def write_scan(scan_id='scan-1', **changes):
    finding = {'id': '1', 'file': XSS, 'line': 3, 'type': 'code_issue', 'title': XSS, 'message': XSS, 'severity': 'HIGH',
               'category': 'code', 'cwe': [XSS], 'sources': [XSS], 'snippet': XSS,
               'details': {'trivy': {'package': XSS, 'installed': XSS, 'fixed': XSS, 'cve': XSS}}}
    data = {'scan_id': scan_id, 'timestamp': '2026-01-01T00:00:00Z', 'repo_owner': 'acme', 'repo_name': 'shop',
            'repo_branch': XSS, 'findings': [finding], 'tools': {'opengrep': {'status': 'completed', 'findings': 1}}, **changes}
    os.makedirs(os.path.join(paths.SCANS_DIR, scan_id))
    with open(os.path.join(paths.SCANS_DIR, scan_id, 'merged.json'), 'w') as f:
        json.dump(data, f)
    return data


def test_report_escapes_everything(login):
    write_scan()
    env_config.save_setting('COMPANY_NAME', XSS)
    try:
        client = login('view1')
        html = client.get('/api/export-report?scan_id=scan-1').get_data(as_text=True)
        assert '<img' not in html and '<script' not in html
        for page in ('/dashboard', '/scan-detail/scan-1', '/auth/change-password'):
            assert '<img' not in client.get(page).get_data(as_text=True)
    finally:
        env_config.save_setting('COMPANY_NAME', '')


def test_raw_scanner_output_is_not_served(login):
    write_scan()
    with open(os.path.join(paths.SCANS_DIR, 'scan-1', 'truffle.json'), 'w') as f:
        f.write('{"Raw": "TOPSECRET"}')
    body = login('view1').get('/api/history/scan-1').get_data(as_text=True)
    assert 'TOPSECRET' not in body


def test_company_name_applies_without_restart(login, anonymous):
    try:
        for name in ('Acme Corp', 'Other & Sons'):
            env_config.save_setting('COMPANY_NAME', name)
            assert name.replace('&', '&amp;') in anonymous.get('/auth/login').get_data(as_text=True)
        assert branding.company_initials() == 'OS'
    finally:
        env_config.save_setting('COMPANY_NAME', '')
    assert branding.company_name() == branding.DEFAULT_COMPANY


def test_security_headers(app, anonymous):
    response = anonymous.get('/auth/login')
    policy = response.headers['Content-Security-Policy']
    assert "default-src 'none'" in policy and 'unsafe' not in policy
    assert response.headers['X-Frame-Options'] == 'DENY'
    assert response.headers['Cache-Control'] == 'no-store'
    cookie = app.test_client().get('/auth/login', base_url='https://localhost').headers['Set-Cookie']
    assert 'Secure' in cookie and 'HttpOnly' in cookie and 'SameSite=Lax' in cookie


def test_errors_do_not_leak(app, login, monkeypatch):
    from app import routes
    monkeypatch.setattr(routes, 'get_overview_data', lambda: 1 / 0)
    response = login('view1').get('/api/overview')
    assert response.status_code == 500
    assert 'division' not in response.get_data(as_text=True)
