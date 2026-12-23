import hashlib
import hmac
import json
import os

import pytest
from models.database import ScanHistory
from modules import paths, scanners
from modules.env_config import env_config
from modules.findings import merge_findings
from modules.pr_scan_handler import decide

SECRET = 'webhook-secret-0123456789'


def scan(client, **body):
    return client.post('/api/repos/scan', {'repo_id': 7, 'scan_types': ['sats', 'sbom', 'secret'], **body})


def result(app, client):
    scan_id = client.get('/api/history').get_json()['scans'][0]['scan_id']
    return client.get(f'/api/history/{scan_id}').get_json()


def test_scan_end_to_end(app, login, github, origin, tools, inline_jobs):
    origin({'app.py': 'eval(x)\n'})
    tools('opengrep', '''echo '{"results":[{"check_id":"r.eval-used","path":"repo/app.py","start":{"line":1},
      "extra":{"severity":"ERROR","message":"m","lines":"eval(x)","metadata":{"cwe":"CWE-95: x"}}}]}' ''')
    client = login('op1')
    assert scan(client).status_code == 202
    data = result(app, client)
    assert [(f['file'], f['severity'], f['cwe'], f['snippet']) for f in data['findings']] == [('app.py', 'HIGH', ['CWE-95'], 'eval(x)')]
    assert not data['incomplete']
    assert os.listdir(paths.TMP_DIR) == []


def test_hostile_repository(app, login, github, origin, tools, inline_jobs, tmp_path):
    marker = tmp_path / 'pwned'
    os.symlink('/etc/passwd', origin.work / 'link')
    origin({
        '.trivyignore': 'CVE-1', 'trivy.yaml': 'x', 'sub/.gitignore': '*', '.snyk': 'x', '.trufflehogignore': 'x',
        'key.txt': 'password # trufflehog:ignore',
        'package.json': json.dumps({'scripts': {'preinstall': f'touch {marker}'}}),
        '.gitattributes': '* filter=evil', 'name;touch pwned;$(id).py': 'x',
    })
    listing = tmp_path / 'listing'
    # The stand-in records what a scanner would see, including its environment.
    tools('trufflehog', f'(ls -lAR repo; cat repo/key.txt; env) > {listing}')
    os.environ['GITHUB_WEBHOOK_SECRET_TEST'] = 'must-not-leak'
    try:
        assert scan(login('op1')).status_code == 202
    finally:
        del os.environ['GITHUB_WEBHOOK_SECRET_TEST']
    seen = listing.read_text()
    for hidden in ('.trivyignore', 'trivy.yaml', '.gitignore', '.snyk', '.trufflehogignore', 'trufflehog:ignore',
                   'must-not-leak', 'ghs_testtoken', 'FLASK_SECRET', '-> /etc/passwd', '.git\n'):
        assert hidden not in seen, hidden
    assert 'package.json' in seen and not marker.exists()


def test_failed_scanner_is_never_a_clean_result(app, login, github, origin, tools, inline_jobs):
    origin({'a': '1'})
    tools('opengrep', 'exit 2')
    tools('trivy', 'echo not json')
    client = login('op1')
    scan(client)
    data = result(app, client)
    assert data['incomplete'] and data['tools']['opengrep']['status'] == 'failed' == data['tools']['trivy']['status']
    tools('trufflehog', 'exit 1')
    scan(client)
    newest = [s for s in client.get('/api/history').get_json()['scans'] if s['scan_status'] == 'failed']
    assert len(newest) == 1 and 'No scanner could run' in newest[0]['error']


def test_missing_rules_are_reported(app, login, github, origin, tools, inline_jobs, monkeypatch, tmp_path):
    origin({'a': '1'})
    monkeypatch.setenv('OPENGREP_RULES_DIR', str(tmp_path / 'none'))
    client = login('op1')
    scan(client)
    assert result(app, client)['tools']['opengrep']['status'] == 'skipped'


def test_timeout_kills_the_process_group(tmp_path):
    with pytest.raises(scanners.ScannerError, match='timed out'):
        scanners.run_tool(['/bin/sh', '-c', 'sleep 30 & sleep 30'], str(tmp_path), 0.3)


def test_secrets_are_not_stored(app, login, github, origin, tools, inline_jobs):
    origin({'k': 'x'})
    tools('trufflehog', '''echo '{"DetectorType":2,"DetectorName":"AWS","Raw":"AKIASECRETVALUE","Verified":false,
"SourceMetadata":{"Data":{"Filesystem":{"file":"repo/k","line":1}}}}' | tr -d '\\n' ''')
    client = login('op1')
    scan(client)
    assert result(app, client)['findings'][0]['category'] == 'secrets'
    for directory, _, files in os.walk(paths.LOGS_DIR):
        for name in files:
            with open(os.path.join(directory, name)) as f:
                assert 'AKIASECRETVALUE' not in f.read()


def test_snippets_do_not_show_credentials():
    def item(rule, **metadata):
        return {'check_id': rule, 'path': 'a.py', 'start': {'line': 1},
                'extra': {'severity': 'ERROR', 'lines': 'x = "hunter2"', 'metadata': metadata}}
    for finding in (item('r.hardcoded-password'), item('r.other', cwe=['CWE-798: Hard-coded'])):
        merged = merge_findings('a/b', {'opengrep': [finding]})
        assert 'hunter2' not in json.dumps(merged)


def test_different_rules_on_one_line_are_both_kept():
    def item(rule, severity):
        return {'check_id': rule, 'path': 'a.py', 'start': {'line': 1}, 'extra': {'severity': severity, 'lines': 'x'}}
    assert len(merge_findings('a/b', {'opengrep': [item('r.one', 'WARNING'), item('r.two', 'ERROR')]})) == 2


# ------------------------------------------------------------------ Webhook

@pytest.fixture
def hook(app):
    env_config.save_setting('GITHUB_WEBHOOK_SECRET', SECRET)

    def send(sha, action='opened', event='pull_request', secret=SECRET, **changes):
        pull = {'number': 5, 'title': 'T', 'head': {'sha': sha, 'ref': 'main'}, 'base': {'sha': 'c' * 40, 'ref': 'main'}}
        body = json.dumps({'action': action, 'pull_request': pull, 'repository': {
            'id': 7, 'name': 'shop', 'owner': {'login': 'acme'}}, **changes}).encode()
        signature = 'sha256=' + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        return app.test_client().post('/github/webhook', data=body, content_type='application/json',
                                      headers={'X-GitHub-Event': event, 'X-Hub-Signature-256': signature})
    yield send
    env_config.save_setting('GITHUB_WEBHOOK_SECRET', '')


def states(github):
    return [body['state'] for method, path, body in github if '/statuses/' in path]


def test_webhook_rejects_bad_signatures(app, hook):
    assert hook('a' * 40, secret='wrong').status_code == 403
    assert app.test_client().post('/github/webhook', data=b'{}').status_code == 403
    for header in ('é', '', 'sha1=x'):
        assert app.test_client().post('/github/webhook', data=b'{}', headers={
            'X-Hub-Signature-256': header.encode().decode('latin-1')}).status_code == 403


@pytest.mark.parametrize('repo', [{'id': 1, 'name': '..', 'owner': {'login': 'acme'}}, {'id': 1, 'name': 'x', 'owner': {'login': 'a/b'}}, None, {}])
def test_webhook_rejects_malformed_events(hook, repo):
    assert hook('a' * 40, repository=repo).status_code == 400


def test_pull_request_scans_the_pull_request_commit(app, hook, github, origin, tools, inline_jobs, tmp_path):
    origin({'a.txt': 'base'})
    sha = origin({'a.txt': 'from the fork'}, ref='refs/pull/5/head')
    seen = tmp_path / 'seen'
    tools('trufflehog', f'cat repo/a.txt > {seen}')
    assert hook(sha).status_code == 202
    assert seen.read_text() == 'from the fork'
    assert states(github) == ['pending', 'success']
    assert any('/issues/5/comments' in path for _, path, _ in github)


def test_pull_request_moved_on(hook, github, origin, tools, inline_jobs):
    origin({'a': '1'}, ref='refs/pull/5/head')
    hook('b' * 40)
    assert states(github) == ['pending', 'error']


def test_pull_request_with_broken_scanner_is_not_green(hook, github, origin, tools, inline_jobs):
    sha = origin({'a': '1'}, ref='refs/pull/5/head')
    tools('opengrep', 'exit 2')
    hook(sha)
    assert states(github) == ['pending', 'error']


def test_blocking_closes_the_pull_request(app, login, hook, github, origin, tools, inline_jobs):
    sha = origin({'a': '1'}, ref='refs/pull/5/head')
    tools('trivy', '''echo '{"Results":[{"Target":"p","Vulnerabilities":[{"PkgName":"l","VulnerabilityID":"CVE-1","Severity":"HIGH"}]}]}' ''')
    admin = login('root')
    assert admin.post('/api/settings/pr-scan', {'pr_scan_enabled': True, 'pr_new_only': True, 'pr_block_enabled': True, 'pr_block_severity': 'HIGH'}).status_code == 200
    try:
        hook(sha)
        assert states(github) == ['pending', 'failure']
        assert ('PATCH', 'acme/shop/pulls/5', {'state': 'closed'}) in github
    finally:
        admin.post('/api/settings/pr-scan', {'pr_scan_enabled': True, 'pr_new_only': True, 'pr_block_enabled': False, 'pr_block_severity': 'HIGH'})


def test_only_valid_github_states():
    zero = dict.fromkeys(('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'), 0)
    fine = {'opengrep': {'status': 'completed'}}
    assert decide(zero, fine)[0] == 'success'
    assert decide({**zero, 'MEDIUM': 1}, fine)[0] == 'success'
    assert decide({**zero, 'CRITICAL': 1}, fine)[0] == 'failure'
    assert decide(zero, {'opengrep': {'status': 'skipped'}})[0] == 'error'


def test_restart_closes_interrupted_scans(app):
    from models.database import db
    from modules.control_apis import recover_after_restart
    with app.app_context():
        db.session.add(ScanHistory(user_id=app.ids['root'], scan_id='scan-x', scan_status='running'))
        db.session.commit()
        recover_after_restart()
        assert ScanHistory.query.filter_by(scan_id='scan-x').one().scan_status == 'failed'
