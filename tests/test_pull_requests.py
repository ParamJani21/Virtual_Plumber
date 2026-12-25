from datetime import datetime, timedelta

import pytest
from models.database import AppSetting, ScanHistory, db
from modules import pr_watcher
from modules.findings import mark_new
from test_scan import states

# Reports one HIGH finding for every line containing "eval"
EVAL = r'''grep -rn eval repo | awk -F: 'BEGIN{printf "{\"results\":["} {gsub(/"/,"",$3); printf "%s{\"check_id\":\"r.eval\",\"path\":\"%s\",\"start\":{\"line\":%s},\"extra\":{\"severity\":\"ERROR\",\"message\":\"m\",\"lines\":\"%s\",\"metadata\":{}}}", (NR>1?",":""), $1, $2, $3} END{print "]}"}' '''


@pytest.fixture
def watch(app, github, monkeypatch):
    """watch(*pull requests) runs one check against a stand-in GitHub."""
    pr_watcher._etags.clear()
    requests = []

    class Response:
        headers = {'ETag': 'v1'}

    def _watch(*pulls, status=200):
        def request(method, owner, name, path, etag=None, **kw):
            requests.append((method, path, etag))
            response = Response()
            response.status_code, response.json = status, lambda: list(pulls)
            return response
        monkeypatch.setattr(pr_watcher, 'repo_request', request)
        monkeypatch.setattr(pr_watcher, 'get_repositories', lambda: [
            {'id': 7, 'name': 'shop', 'owner': 'acme', 'full_name': 'acme/shop'}])
        with app.app_context():
            return pr_watcher.check_once()
    _watch.requests = requests
    yield _watch
    with app.app_context():
        AppSetting.query.filter_by(key='pr_watch_since').delete()
        db.session.commit()


def pull(sha, base='c' * 40, base_ref='main', updated='2999-01-01T00:00:00Z', **changes):
    return {'number': 5, 'title': 'T', 'updated_at': updated, 'head': {'sha': sha, 'ref': 'topic'},
            'base': {'sha': base, 'ref': base_ref}, **changes}


def comment(github):
    return [body['body'] for _, path, body in github if path.endswith('/comments')][-1]


def test_each_commit_is_scanned_once(watch, github, origin, tools, inline_jobs):
    base = origin({'a.py': 'x\n'})
    sha = origin({'a.py': 'y\n'}, ref='refs/pull/5/head')
    assert watch(pull(sha, base)) == 1
    assert states(github) == ['pending', 'success']
    assert watch(pull(sha, base)) == 0
    assert watch.requests[-1][2] == 'v1'  # asks only whether something changed
    assert watch(status=304) == 0
    sha = origin({'a.py': 'z\n'}, ref='refs/pull/5/head')
    assert watch(pull(sha, base)) == 1


def test_old_and_malformed_pull_requests_are_ignored(watch, github):
    assert watch(pull('a' * 40, updated='2020-01-01T00:00:00Z'), pull('nope'), {}, pull('a' * 40, base='--x'),
                 pull('a' * 40, number='5; rm')) == 0


def test_failures_are_retried_but_not_forever(watch, github, origin, tools, inline_jobs):
    origin({'a': '1'}, ref='refs/pull/5/head')
    assert [watch(pull('b' * 40)) for _ in range(5)] == [1, 1, 1, 0, 0]


def test_incomplete_scans_are_repeated_later(app, watch, github, origin, tools, inline_jobs):
    base = origin({'a': 'x'})
    sha = origin({'a': '1'}, ref='refs/pull/5/head')
    tools('trivy', 'exit 1')

    def wait():
        with app.app_context():
            ScanHistory.query.update({'completed_at': datetime.utcnow() - pr_watcher.RETRY_AFTER - timedelta(minutes=1)})
            db.session.commit()
    assert watch(pull(sha, base)) == 1 and states(github)[-1] == 'error'
    assert watch(pull(sha, base)) == 0  # the block may not be over yet
    wait()
    tools('trivy', 'echo \'{"Results": []}\'')
    assert watch(pull(sha, base)) == 1 and states(github)[-1] == 'success'
    wait()
    assert watch(pull(sha, base)) == 0


def test_incomplete_scans_are_not_repeated_forever(app, watch, github, origin, tools, inline_jobs, monkeypatch):
    base = origin({'a': 'x'})
    sha = origin({'a': '1'}, ref='refs/pull/5/head')
    tools('trivy', 'exit 1')
    monkeypatch.setattr(pr_watcher, 'RETRY_AFTER', timedelta(0))
    assert [watch(pull(sha, base)) for _ in range(5)] == [1, 1, 1, 0, 0]


def test_existing_findings_do_not_fail_the_pull_request(app, login, watch, github, origin, tools, inline_jobs):
    tools('opengrep', EVAL)
    base = origin({'old.py': 'eval(old)\n'})
    sha = origin({'old.py': '# moved\neval(old)\n', 'b.py': 'fine\n'}, ref='refs/pull/5/head')
    watch(pull(sha, base))
    assert states(github) == ['pending', 'success']
    assert '1 finding(s) were already in the target branch' in comment(github)
    sha = origin({'new.py': 'eval(new)\n'}, ref='refs/pull/5/head')
    watch(pull(sha, base))
    assert states(github)[-1] == 'failure'
    client = login('view1')
    data = client.get('/api/history/' + client.get('/api/history').get_json()['scans'][0]['scan_id']).get_json()
    assert data['baseline'] == base
    assert {f['file']: f['new'] for f in data['findings']} == {'old.py': False, 'new.py': True}


def test_without_comparison_everything_counts(watch, github, origin, tools, inline_jobs):
    tools('opengrep', EVAL)
    sha = origin({'old.py': 'eval(old)\n'}, ref='refs/pull/5/head')
    watch(pull(sha, 'd' * 40))  # this base does not exist
    assert states(github)[-1] == 'failure'


def test_scanner_failing_on_the_base_hides_nothing(watch, github, origin, tools, inline_jobs):
    tools('opengrep', 'test -f repo/base-only && exit 2\n' + EVAL)
    base = origin({'old.py': 'eval(old)\n', 'base-only': '1'})
    origin.git('rm', '-q', 'base-only')
    sha = origin({'x': '1'}, ref='refs/pull/5/head')
    watch(pull(sha, base))
    assert states(github)[-1] == 'failure'


def test_new_target_branch_is_scanned_again(watch, github, origin, tools, inline_jobs):
    tools('opengrep', EVAL)
    clean = origin({'a.py': 'x\n'})
    bad = origin({'a.py': 'eval(x)\n'}, ref='refs/heads/feature')
    sha = origin({'b.py': 'y\n'}, ref='refs/pull/5/head')
    watch(pull(sha, bad, 'feature'))
    assert states(github)[-1] == 'success'
    assert watch(pull(sha, clean, 'main')) == 1
    assert states(github)[-1] == 'failure'


def test_second_copy_of_a_known_problem_is_new():
    def finding(fingerprint='f'):
        return {'fingerprint': fingerprint, 'sources': ['opengrep'], 'category': 'code'}
    findings = [finding(), finding(), finding('g')]
    mark_new(findings, [finding()])
    assert [f['new'] for f in findings] == [False, True, True]


def test_one_comment_is_kept_up_to_date(watch, github, origin, tools, inline_jobs):
    base = origin({'a.py': 'x\n'})
    for content in 'yzw':
        sha = origin({'a.py': content}, ref='refs/pull/5/head')
        watch(pull(sha, base))
    assert [(m, p) for m, p, _ in github if 'comments' in p] == [
        ('POST', 'acme/shop/issues/5/comments'),
        ('PATCH', 'acme/shop/issues/comments/901'), ('PATCH', 'acme/shop/issues/comments/901')]


def test_comment_deleted_on_github_is_replaced(monkeypatch):
    from modules import pr_comment
    calls = []

    class Response:
        def __init__(self, status):
            self.status_code = status

        def json(self):
            return {'id': 77}

    def request(method, owner, name, path, **kw):
        calls.append(method)
        return Response(404 if method == 'PATCH' else 201)
    monkeypatch.setattr(pr_comment, 'repo_request', request)
    assert pr_comment.publish_pr_comment('acme', 'shop', 5, 'text', 12) == 77
    assert calls == ['PATCH', 'POST']


def test_deleted_scan_does_not_come_back(login, watch, github, origin, tools, inline_jobs):
    base = origin({'a.py': 'x\n'})
    sha = origin({'a.py': 'y\n'}, ref='refs/pull/5/head')
    watch(pull(sha, base))
    admin = login('root')
    [scan] = admin.get('/api/history').get_json()['scans']
    assert admin.post('/api/history/delete', {'scan_ids': [scan['scan_id']]}).get_json()['deleted'] == 1
    assert admin.post('/api/history/delete', {'scan_ids': [scan['scan_id']]}).get_json()['deleted'] == 0
    assert admin.get('/api/history').get_json()['scans'] == []
    assert watch(pull(sha, base)) == 0
    sha = origin({'a.py': 'z\n'}, ref='refs/pull/5/head')
    assert watch(pull(sha, base)) == 1
