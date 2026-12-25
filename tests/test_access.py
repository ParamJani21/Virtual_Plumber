import json

import pytest
from conftest import PASSWORD, Client
from models.database import Session, User, UserPreferences, db
from modules import settings
from modules.env_config import env_config

READ_ALL = ['/api/vulnerabilities', '/api/vulnerabilities/export', '/api/sbom', '/api/sbom/export?format=csv',
            '/api/me', '/api/overview', '/api/repos', '/api/history', '/api/fp/requests', '/api/fp/pending-count', '/dashboard']
ADMIN_ONLY = [
    ('GET', '/api/compliance'), ('GET', '/api/compliance/report'), ('POST', '/api/sample-data'), ('POST', '/api/settings/ai'), ('POST', '/api/settings/exploits'),
    ('GET', '/api/settings/ai/models'),
    ('POST', '/api/settings/deadlines'), ('POST', '/api/settings/network'), ('GET', '/api/settings/network/certificate'),
    ('GET', '/api/settings'), ('POST', '/api/settings/github'), ('POST', '/api/settings/github/app'), ('GET', '/github/app-created'), ('POST', '/api/settings/pr-scan'),
    ('POST', '/api/settings/schedule'), ('POST', '/api/backup'), ('GET', '/api/activity'), ('GET', '/api/activity/users'),
    ('POST', '/api/history/delete'), ('POST', '/api/fp/requests/1/revert'),
]
NOT_VIEWER = [
    ('POST', '/api/repos/scan'), ('POST', '/api/repos/scan-all'), ('GET', '/api/branches/7'), ('GET', '/api/users'),
    ('POST', '/api/users'), ('PUT', '/api/users/1'), ('DELETE', '/api/users/1'),
    ('POST', '/api/fp/requests/1/approve'), ('POST', '/api/fp/requests/1/reject'),
]


def test_every_route_needs_a_session(app, anonymous):
    public = {'static', 'auth.login', 'auth.login_page', 'main.index', 'main.login_alias', 'main.github_webhook'}
    for rule in app.url_map.iter_rules():
        if rule.endpoint in public:
            continue
        path = rule.rule.replace('<int:repo_id>', '1').replace('<int:user_id>', '1').replace(
            '<int:request_id>', '1').replace('<int:vulnerability_id>', '1').replace('<scan_id>', 'x')
        for method in rule.methods - {'HEAD', 'OPTIONS'}:
            status = anonymous.send(method, path).status_code
            assert status in (302, 401), (method, path, status)


@pytest.mark.parametrize('user', ['view1', 'op1'])
def test_admin_routes(login, user):
    client = login(user)
    for method, path in ADMIN_ONLY:
        assert client.send(method, path, {}).status_code == 403, path


def test_viewer_is_read_only(login):
    client = login('view1')
    for method, path in NOT_VIEWER:
        assert client.send(method, path, {}).status_code == 403, path
    for path in READ_ALL:
        assert client.get(path).status_code == 200, path


def test_csrf(app, login):
    client = login('root')
    assert client.http.post('/api/settings/github', json={'github_app_name': 'x'}).status_code == 403
    client.token = 'wrong'
    for method, path in (('POST', '/api/users'), ('POST', '/auth/logout'), ('POST', '/auth/change-password'),
                         ('DELETE', '/api/users/2')):
        assert client.send(method, path, {}).status_code == 403, path
    assert Client(app).http.post('/auth/login', json={'username': 'root', 'password': PASSWORD}).status_code == 403


def test_logout_needs_post(login):
    assert login('root').get('/auth/logout').status_code == 405


def test_session_is_renewed_and_revoked(app, login):
    client = Client(app)
    client.refresh()
    before = client.http.get_cookie('vp_session').value
    client.login('view1')
    stolen = client.http.get_cookie('vp_session').value
    assert stolen != before
    client.post('/auth/logout')
    client.http.set_cookie('vp_session', stolen)
    assert client.get('/api/me').status_code == 401


def test_session_token_is_hashed(app, login):
    client = login('view1')
    with client.http.session_transaction() as cookie:
        token = cookie['token']
    with app.app_context():
        assert token not in [s.session_token for s in Session.query]


def test_first_login_is_enforced(app, login):
    with app.app_context():
        User.query.filter_by(username='root').update({'is_first_login': True})
        db.session.commit()
    client = Client(app)
    client.login('root')
    assert client.get('/api/me').get_json()['code'] == 'PASSWORD_CHANGE_REQUIRED'
    assert client.get('/dashboard').headers['Location'].endswith('/auth/change-password')
    client.refresh('/auth/change-password')
    new = 'Another-Strong-1-Password'
    wrong = client.post('/auth/change-password', {'current_password': 'x', 'new_password': new, 'confirm_password': new})
    assert wrong.status_code == 400
    ok = client.post('/auth/change-password', {'current_password': PASSWORD, 'new_password': new, 'confirm_password': new})
    assert ok.status_code == 200
    assert client.get('/api/me').status_code == 200


def test_password_change_signs_out_other_devices(login):
    here, there = login('view1'), login('view1')
    new = 'Another-Strong-1-Password'
    assert here.post('/auth/change-password', {
        'current_password': PASSWORD, 'new_password': new, 'confirm_password': new}).status_code == 200
    assert here.get('/api/me').status_code == 200
    assert there.get('/api/me').status_code == 401


def test_lockout_gives_no_hint_and_expires(app):
    client = Client(app)
    unknown = client.login('nobody', 'x').get_json()
    for _ in range(5):
        wrong = client.login('view1', 'x')
    locked = client.login('view1')
    assert locked.status_code == 401
    assert unknown == wrong.get_json() == locked.get_json()
    with app.app_context():
        user = User.query.filter_by(username='view1').one()
        user.locked_until = user.created_at.replace(year=2020)
        db.session.commit()
    assert client.login('view1').status_code == 200


def test_login_rate_limit(app):
    client = Client(app)
    client.refresh()
    codes = [client.post('/auth/login', {'username': f'u{i}', 'password': 'x'}).status_code for i in range(21)]
    assert codes[:20] == [401] * 20 and codes[20] == 429


def test_operator_cannot_escalate(app, login):
    operator, ids = login('op1'), app.ids
    assert operator.send('PUT', f"/api/users/{ids['view1']}", {'role': 'admin'}).status_code == 400
    assert operator.send('PUT', f"/api/users/{ids['view1']}", {'role': 'operator'}).status_code == 400
    assert operator.post('/api/users', {'username': 'newop', 'password': PASSWORD, 'role': 'operator'}).status_code == 400
    for other in ('view2', 'op1', 'op2', 'root'):
        assert operator.send('PUT', f'/api/users/{ids[other]}', {'full_name': 'x'}).status_code == 404
        assert operator.send('DELETE', f'/api/users/{ids[other]}').status_code == 404
    listed = {u['username'] for u in operator.get('/api/users').get_json()['users']}
    assert listed == {'root', 'op1', 'view1'}
    assert operator.post('/api/users', {'username': 'fresh', 'password': PASSWORD, 'role': 'viewer'}).status_code == 201


def test_role_change_disable_and_delete_end_sessions(app, login):
    admin, ids = login('root'), app.ids
    for name, method, body in (('op1', 'PUT', {'role': 'viewer'}), ('op2', 'PUT', {'active': False}), ('view1', 'DELETE', None)):
        victim = login(name)
        assert admin.send(method, f'/api/users/{ids[name]}', body).status_code == 200
        assert victim.get('/api/me').status_code == 401
    assert Client(app).login('op2').status_code == 401


def test_last_admin_is_protected(app, login):
    admin, root = login('root'), app.ids['root']
    assert admin.send('DELETE', f'/api/users/{root}').status_code == 400
    assert admin.send('PUT', f'/api/users/{root}', {'role': 'viewer'}).status_code == 400
    assert admin.send('PUT', f'/api/users/{root}', {'active': False}).status_code == 400


def test_settings_never_return_secrets(app, login):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    pem = rsa.generate_private_key(65537, 2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()
    admin = login('root')
    body = {'github_app_id': '123', 'github_private_key': pem, 'webhook_secret': 'whsec-0123456789abcdef',
            'snyk_token': 'snyk-secret-token'}
    assert admin.post('/api/settings/github', body).status_code == 200
    text = admin.get('/api/settings').get_data(as_text=True)
    assert json.loads(text)['private_key_set'] is True
    assert json.loads(text)['snyk_token_set'] is True
    for secret in ('PRIVATE KEY', 'whsec-', 'snyk-secret', pem.splitlines()[1]):
        assert secret not in text
    assert admin.post('/api/settings/github', {'webhook_secret': 'back\\nslash-0123456789'}).status_code == 400
    env_config.save_setting('SNYK_TOKEN', '')
    # Saving one field must not wipe the others
    assert admin.post('/api/settings/github', {'github_app_name': 'n'}).status_code == 200
    with app.app_context():
        assert settings.get_github_app_credentials() == ('123', pem)


@pytest.mark.parametrize('body', [None, [], 'x', 1, {'username': {'$ne': 1}, 'password': ['x']}, {'username': 'root', 'password': 5}])
def test_login_survives_odd_bodies(anonymous, body):
    assert anonymous.send('POST', '/auth/login', body).status_code in (400, 401, 415)


def test_deleted_user_leaves_nothing_for_the_next_account(app, login):
    admin = login('root')
    new = {'username': 'fresh', 'role': 'viewer', 'password': PASSWORD + '1'}
    first = admin.post('/api/users', new).get_json()['id']
    assert admin.send('DELETE', f'/api/users/{first}').status_code == 200
    with app.app_context():
        assert UserPreferences.query.filter_by(user_id=first).count() == 0
    again = admin.post('/api/users', new)
    assert again.status_code == 201
    assert again.get_json()['id'] == first  # SQLite reuses the id
