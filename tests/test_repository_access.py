import pytest
from conftest import PASSWORD
from models.database import RepositoryAccess, ScanHistory, User, db
from test_false_positives import REASON, queue, store


@pytest.fixture
def grant(app):
    def _grant(username, *repositories):
        with app.app_context():
            user = User.query.filter_by(username=username).one()
            user.all_repositories = False
            RepositoryAccess.query.filter_by(user_id=user.id).delete()
            for name in repositories:
                db.session.add(RepositoryAccess(user_id=user.id, repository=name))
            db.session.commit()
    return _grant


def test_other_repositories_are_invisible(app, login, grant, github):
    store('s-shop')
    store('s-bank', repo='bank')
    with app.app_context():
        db.session.add(ScanHistory(user_id=app.ids['root'], scan_id='s-row', scan_status='failed', repo_owner='acme', repo_name='bank'))
        db.session.commit()
    grant('op1', 'acme/bank')
    client = login('op1')
    assert {s['scan_id'] for s in client.get('/api/history').get_json()['scans']} == {'s-bank', 's-row'}
    assert client.get('/api/history/s-bank').status_code == 200
    assert client.get('/api/history/s-shop').status_code == 404
    assert client.get('/api/export-report?scan_id=s-shop&categories=code').status_code == 404
    assert client.post('/api/fp/requests', {'scan_id': 's-shop', 'finding_ids': ['1'], **REASON}).status_code == 404
    assert client.get('/api/overview').get_json()['repositories_scanned'] == 1
    # The only repository on GitHub is acme/shop
    assert client.get('/api/repos').get_json()['repos'] == []
    assert client.get('/api/branches/7').status_code == 404
    assert client.post('/api/repos/scan', {'repo_id': 7, 'scan_types': ['sats']}).status_code == 404
    client.post('/api/repos/scan-all', {'scan_types': ['sats']})
    with app.app_context():
        assert ScanHistory.query.filter_by(repo_name='shop').count() == 0


def test_nothing_granted_means_nothing_visible(login, grant):
    store('s-shop')
    grant('view1')
    client = login('view1')
    assert client.get('/api/history').get_json()['scans'] == []
    assert client.get('/api/history/s-shop').status_code == 404


def test_owner_is_part_of_the_name_and_case_is_not(login, grant):
    store('s-shop')
    grant('view1', 'evil/shop')
    assert login('view1').get('/api/history/s-shop').status_code == 404
    grant('view1', 'acme/shop')
    assert login('view1').get('/api/history/s-shop').status_code == 200


def test_access_change_applies_to_open_sessions(login, grant):
    store('s-shop')
    client = login('view1')
    assert client.get('/api/history/s-shop').status_code == 200
    grant('view1')
    assert client.get('/api/history/s-shop').status_code == 404


def test_false_positives_follow_access(login, grant):
    store('s-shop')
    viewer = login('view1')
    viewer.post('/api/fp/requests', {'scan_id': 's-shop', 'finding_ids': ['1'], **REASON})
    operator, admin = login('op1'), login('root')
    [request_id] = queue(operator)
    assert queue(admin) == []
    grant('op1', 'acme/bank')
    assert queue(operator) == []
    assert operator.get(f'/api/fp/requests/{request_id}').status_code == 404
    assert operator.post(f'/api/fp/requests/{request_id}/approve', {'comment': 'fine'}).status_code == 404
    assert queue(admin) == [request_id]  # it must not get stuck
    grant('view1')
    assert viewer.get('/api/fp/requests?view=mine').get_json()['requests'] == []


def test_operator_grants_only_what_they_see(app, login, grant):
    grant('op1', 'acme/shop')
    grant('view1', 'acme/bank')
    client, url = login('op1'), f"/api/users/{app.ids['view1']}"

    def grants():
        with app.app_context():
            return {r.repository for r in RepositoryAccess.query.filter_by(user_id=app.ids['view1'])}
    assert client.send('PUT', url, {'all_repositories': True, 'repositories': []}).status_code == 400
    assert client.send('PUT', url, {'all_repositories': False, 'repositories': ['acme/secret']}).status_code == 400
    assert grants() == {'acme/bank'}
    assert client.send('PUT', url, {'all_repositories': False, 'repositories': ['Acme/Shop']}).status_code == 200
    assert grants() == {'acme/shop', 'acme/bank'}  # what they cannot see stays
    # Nobody widens their own access
    own = f"/api/users/{app.ids['op1']}"
    client.send('PUT', own, {'all_repositories': True, 'repositories': ['acme/bank']})
    with app.app_context():
        assert not db.session.get(User, app.ids['op1']).all_repositories
    new = {'username': 'fresh', 'role': 'viewer', 'password': PASSWORD + '1'}
    assert client.post('/api/users', {**new, 'all_repositories': True, 'repositories': []}).status_code == 400
    assert client.post('/api/users', new).status_code == 201
    with app.app_context():
        fresh = User.query.filter_by(username='fresh').one()
        assert not fresh.all_repositories


@pytest.mark.parametrize('value', ['acme/shop', [1], ['shop'], ['a/b/c'], ['../x'], None])
def test_malformed_grants(app, login, value):
    url = f"/api/users/{app.ids['view1']}"
    assert login('root').send('PUT', url, {'all_repositories': False, 'repositories': value}).status_code == 400


def test_deleted_user_leaves_no_grants(app, login, grant):
    grant('view1', 'acme/shop')
    assert login('root').send('DELETE', f"/api/users/{app.ids['view1']}").status_code == 200
    with app.app_context():
        assert RepositoryAccess.query.count() == 0


def test_upgrade_keeps_existing_access(app):
    from modules.access import migrate_existing_users
    with app.app_context():
        User.query.filter_by(username='view1').update({'all_repositories': None})
        User.query.filter_by(username='view2').update({'all_repositories': False})
        db.session.commit()
        migrate_existing_users()
        assert User.query.filter_by(username='view1').one().all_repositories is True
        assert User.query.filter_by(username='view2').one().all_repositories is False
