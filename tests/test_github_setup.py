"""Creating the GitHub App with one click."""

import json
import time

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from modules import github_setup, settings

PEM = rsa.generate_private_key(65537, 2048).private_bytes(
    serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()


@pytest.fixture
def github_answer(monkeypatch):
    """GitHub's answer to the code. Records the requests."""
    answer = {'status': 201, 'data': {'id': 42, 'slug': 'acme-app', 'name': 'Acme app', 'pem': PEM}, 'asked': []}

    class Response:
        status_code = property(lambda self: answer['status'])

        def json(self):
            return answer['data']

    def request(method, url, **kw):
        answer['asked'].append((method, url))
        return Response()
    monkeypatch.setattr(github_setup.requests, 'request', request)
    return answer


def begin(client, organisation=''):
    data = client.post('/api/settings/github/app', {'organisation': organisation}).get_json()
    return data['action'], json.loads(data['manifest']), data['action'].split('state=')[1]


def test_github_app_is_created_and_connected(app, login, github_answer):
    admin = login('root')
    action, manifest, state = begin(admin)
    assert action.startswith('https://github.com/settings/apps/new?state=')
    assert manifest['default_permissions'] == {'contents': 'read', 'statuses': 'write', 'pull_requests': 'write'}
    assert manifest['public'] is False and 'hook_attributes' not in manifest and len(manifest['name']) <= 34
    assert manifest['redirect_url'] == 'http://localhost/github/app-created'
    response = admin.get(f'/github/app-created?code=abcdef123456&state={state}')
    assert response.headers['Location'] == 'https://github.com/apps/acme-app/installations/new'
    assert github_answer['asked'] == [('POST', 'https://api.github.com/app-manifests/abcdef123456/conversions')]
    with app.app_context():
        assert settings.get_github_app_credentials() == ('42', PEM)
    page = admin.get('/api/settings')
    assert page.get_json()['connected'] and page.get_json()['github_app_slug'] == 'acme-app' and 'PRIVATE KEY' not in page.get_data(as_text=True)
    # A connected App is never replaced by this.
    assert admin.post('/api/settings/github/app', {}).status_code == 409


def test_organisation(login):
    admin = login('root')
    assert begin(admin, 'acme')[0].startswith('https://github.com/organizations/acme/settings/apps/new?state=')
    for name in ('../x', 'a/b', 'a?b', 'a b'):
        assert admin.post('/api/settings/github/app', {'organisation': name}).status_code == 400


def refused(app, github_answer):
    with app.app_context():
        return github_answer['asked'] == [] and not settings.github_connected()


def test_only_the_browser_that_asked_can_finish(app, login, github_answer):
    admin, other = login('root'), login('root')
    state = begin(admin)[2]
    for client, query in ((other, f'state={state}'), (admin, 'state=wrong'), (admin, f'state={state}')):  # used up by the wrong one
        assert 'github=expired' in client.get(f'/github/app-created?code=abcdef123456&{query}').headers['Location']
    assert 'github=expired' in admin.get('/github/app-created').headers['Location']
    assert refused(app, github_answer)


def test_an_old_request_is_refused(app, login, github_answer, monkeypatch):
    admin = login('root')
    state, now = begin(admin)[2], time.time()
    monkeypatch.setattr(github_setup, 'VALID_SECONDS', -1)
    assert now and 'github=expired' in admin.get(f'/github/app-created?code=abcdef123456&state={state}').headers['Location']
    assert refused(app, github_answer)


@pytest.mark.parametrize('code,status,data', [
    ('../../user', 201, None), ('abcdef123456', 404, {}), ('abcdef123456', 201, []), ('abcdef123456', 201, {'id': 1}),
    ('abcdef123456', 201, {'id': 1, 'slug': '../evil', 'pem': PEM}), ('abcdef123456', 201, {'id': 1, 'slug': 'a', 'pem': 'no key'})])
def test_bad_answers_change_nothing(app, login, github_answer, code, status, data):
    github_answer.update(status=status, data=data)
    admin = login('root')
    state = begin(admin)[2]
    response = admin.get('/github/app-created', query_string={'code': code, 'state': state})
    assert 'github=failed' in response.headers['Location']
    with app.app_context():
        assert not settings.github_connected()
