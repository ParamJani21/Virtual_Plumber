import json
import os

import pytest
from modules import paths
from utils.fingerprint import legacy_fingerprint

REASON = {'reason': 'This is only used in tests'}


def store(scan_id, repo='shop', **finding):
    base = {'id': '1', 'file': 'a.py', 'line': 1, 'type': 'code_issue', 'title': 'Eval', 'message': 'm', 'severity': 'HIGH',
            'category': 'code', 'sources': ['opengrep'], 'details': {}, **finding}
    os.makedirs(os.path.join(paths.SCANS_DIR, scan_id))
    with open(os.path.join(paths.SCANS_DIR, scan_id, 'merged.json'), 'w') as f:
        json.dump({'timestamp': '2026-01-01T00:00:00Z', 'repo_owner': 'acme', 'repo_name': repo, 'repo_branch': 'main', 'findings': [base]}, f)
    return base


@pytest.fixture
def submit(login):
    def _submit(user, scan_id='s1'):
        client = login(user)
        response = client.post('/api/fp/requests', {'scan_id': scan_id, 'finding_ids': ['1'], **REASON})
        items = client.get('/api/fp/requests?view=mine').get_json()['requests']
        return response, items[0]['id'] if items else None
    return _submit


def queue(client):
    return [r['id'] for r in client.get('/api/fp/requests?view=queue').get_json()['requests']]


def test_viewer_request_goes_through_both_reviewers(login, submit):
    store('s1')
    response, rid = submit('view1')
    assert response.status_code == 201
    parent, other, admin = login('op1'), login('op2'), login('root')
    assert queue(parent) == [rid] and queue(other) == [] and queue(admin) == []
    assert other.post(f'/api/fp/requests/{rid}/approve').status_code == 404
    assert admin.post(f'/api/fp/requests/{rid}/approve').status_code == 409
    assert parent.post(f'/api/fp/requests/{rid}/approve').status_code == 200
    assert parent.post(f'/api/fp/requests/{rid}/approve').status_code == 409
    assert admin.get('/api/history').get_json()['scans'][0]['severity']['HIGH'] == 1
    assert admin.post(f'/api/fp/requests/{rid}/approve').status_code == 200
    scan = admin.get('/api/history').get_json()['scans'][0]
    assert scan['severity']['HIGH'] == 0 and scan['suppressed'] == 1
    assert parent.post(f'/api/fp/requests/{rid}/revert').status_code == 403
    assert admin.post(f'/api/fp/requests/{rid}/revert').status_code == 200
    assert admin.get('/api/history').get_json()['scans'][0]['severity']['HIGH'] == 1


def test_requests_are_private(login, submit):
    store('s1')
    _, rid = submit('view1')
    for stranger in ('view2', 'op2'):
        client = login(stranger)
        assert client.get(f'/api/fp/requests/{rid}').status_code == 404
        for query in ('', '?view=all', '?view=all&status=active', '?status=PENDING_OPERATOR'):
            assert client.get(f'/api/fp/requests{query}').get_json()['total'] == 0
    assert login('view1').get('/api/fp/requests?view=queue').status_code == 403
    assert login('view1').get('/api/fp/requests?view=team').status_code == 400


def test_operator_cannot_approve_own_request(login, submit):
    store('s1')
    _, rid = submit('op1')
    operator = login('op1')
    assert operator.post(f'/api/fp/requests/{rid}/approve').status_code == 403
    assert queue(login('root')) == [rid]


def test_finding_comes_from_the_server(login):
    store('s1')
    client = login('view1')
    body = {'scan_id': 's1', 'finding_ids': ['1'], 'finding': {'title': 'harmless'}, **REASON}
    client.post('/api/fp/requests', body)
    assert client.get('/api/fp/requests').get_json()['requests'][0]['title'] == 'Eval'
    for bad in ({'finding_ids': ['9']}, {'finding_ids': []}, {'finding_ids': '1'}, {'reason': 'x'}, {'reason': None}):
        assert client.post('/api/fp/requests', {**body, **bad}).status_code == 400
    assert client.post('/api/fp/requests', {**body, 'scan_id': '../s1'}).status_code == 404


def test_approval_does_not_cross_repositories(login, submit):
    store('s1')
    store('s2', repo='bank')
    assert submit('root')[0].status_code == 201
    scans = {s['scan_id']: s['suppressed'] for s in login('root').get('/api/history').get_json()['scans']}
    assert scans == {'s1': 1, 's2': 0}


def test_approvals_from_earlier_versions_still_apply(app, login):
    from models.database import db
    from models.false_positive import FalsePositiveRecord
    old = store('s1')
    store('s2', repo='bank')
    with app.app_context():
        db.session.add(FalsePositiveRecord(fingerprint=legacy_fingerprint(old), repo_name='acme/shop', status='APPROVED_FP'))
        db.session.commit()
    scans = {s['scan_id']: s['suppressed'] for s in login('root').get('/api/history').get_json()['scans']}
    assert scans == {'s1': 1, 's2': 0}


def test_rejection_and_resubmission(app, login, submit):
    store('s1')
    _, rid = submit('view1')
    operator = login('op1')
    assert operator.post(f'/api/fp/requests/{rid}/reject', {'message': ''}).status_code == 400
    assert operator.post(f'/api/fp/requests/{rid}/reject', {'message': 'real'}).status_code == 200
    assert submit('view1')[0].status_code == 201
    assert queue(operator) == [rid]
    assert submit('view1')[0].status_code == 409


def test_deleted_account_leaves_nothing_to_inherit(app, login, submit):
    store('s1')
    _, rid = submit('view2')
    admin = login('root')
    assert admin.send('DELETE', f"/api/users/{app.ids['view2']}").status_code == 200
    new = admin.post('/api/users', {'username': 'later', 'password': 'Correct-Horse-9-Battery', 'role': 'viewer'}).get_json()
    assert new['id'] == app.ids['view2']  # SQLite reuses the id
    detail = admin.get(f'/api/fp/requests/{rid}').get_json()
    assert detail['submitter'] == 'deleted user'


def test_requests_without_operator_reach_an_admin(app, login, submit):
    store('s1')
    _, rid = submit('view1')
    admin = login('root')
    admin.send('DELETE', f"/api/users/{app.ids['op1']}")
    assert queue(admin) == [rid]
