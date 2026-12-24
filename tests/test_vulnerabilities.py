import json
from datetime import date, datetime, timedelta

import pytest
from models.database import AppSetting, User, db
from models.false_positive import FalsePositiveRecord
from models.vulnerability import Vulnerability, VulnerabilityEvent
from modules import inventory, vulnerabilities
from modules.findings import _best_fix, merge_findings

ALL = ['sats', 'sbom', 'secret']
EVAL = '''echo '{"results":[{"check_id":"r.eval-used","path":"repo/app.py","start":{"line":1},
  "extra":{"severity":"ERROR","message":"m","lines":"eval(x)","metadata":{"cwe":"CWE-95: x"}}}]}' '''
CLEAN = '''echo '{"results": []}' '''


def package(name, version, **extra):
    return {'ID': f'{name}@{version}', 'Name': name, 'Version': version, 'Identifier': {'PURL': f'pkg:npm/{name}@{version}'}, **extra}


def vulnerability(name, version, cve, fixed='', severity='HIGH'):
    return {'PkgName': name, 'InstalledVersion': version, 'VulnerabilityID': cve, 'FixedVersion': fixed,
            'Severity': severity, 'Title': f'{name} {cve}'}


def report(packages=(), found=(), target='package-lock.json'):
    return json.dumps({'Results': [{'Target': f'repo/{target}', 'Type': 'npm', 'Packages': list(packages),
                                    'Vulnerabilities': list(found)}]})


WEB = report(
    [package('express', '4.16.0', Relationship='direct', DependsOn=['qs@6.5.1'], Licenses=['MIT']),
     package('qs', '6.5.1', Relationship='indirect'), package('mocha', '7.0.0', Relationship='direct', Dev=True)],
    [vulnerability('qs', '6.5.1', 'CVE-1', '6.5.3, 6.9.7', 'CRITICAL'), vulnerability('qs', '6.5.1', 'CVE-2', '6.14.1'),
     vulnerability('mocha', '7.0.0', 'CVE-3')])


@pytest.fixture
def trivy(tools, tmp_path):
    def answer(text):
        (tmp_path / 'trivy.json').write_text(text)
        tools('trivy', f'cat {tmp_path}/trivy.json')
    return answer


@pytest.fixture
def scan(app, login, github, origin, tools, inline_jobs):
    origin({'app.py': 'eval(x)\n'})
    client = login('root')

    def run(types=ALL, branch='main'):
        response = client.post('/api/repos/scan', {'repo_id': 7, 'scan_types': types, 'branch': branch})
        assert response.status_code == 202, response.get_json()
        return response.get_json()['scan_id']
    run.client, run.origin = client, origin
    return run


def listing(client, **query):
    response = client.get('/api/vulnerabilities', query_string={'group': '0', **query})
    assert response.status_code == 200
    return response.get_json()


def states(client):
    return {i['title']: i['status'] for i in listing(client, status='all')['items']}


# ---------------------------------------------------------------- Life cycle

def test_found_fixed_and_back(scan, tools):
    tools('opengrep', EVAL)
    scan()
    [item] = listing(scan.client)['items']
    tools('opengrep', CLEAN)
    scan(['secret'])
    assert states(scan.client) == {'Eval Used': 'open'}  # the tool that found it did not run
    tools('opengrep', 'exit 2')
    scan()
    assert states(scan.client) == {'Eval Used': 'open'}  # it failed
    tools('opengrep', CLEAN)
    scan()
    assert states(scan.client) == {'Eval Used': 'fixed'}
    assert listing(scan.client)['summary']['fixed_30_days'] == 1
    tools('opengrep', EVAL)
    scan()
    details = scan.client.get(f"/api/vulnerabilities/{item['id']}").get_json()
    assert details['status'] == 'open' and [e['action'] for e in details['events']] == ['found', 'fixed', 'reopened']
    assert details['snippet'] == 'eval(x)' and details['scan_id']


def test_fixed_only_when_gone_from_every_branch(scan, tools):
    scan.origin({'a': '1'}, ref='refs/heads/develop')
    tools('opengrep', EVAL)
    scan()
    scan(branch='develop')
    [item] = listing(scan.client)['items']
    assert item['branches'] == ['develop', 'main']
    tools('opengrep', CLEAN)
    scan()
    assert states(scan.client) == {'Eval Used': 'open'}
    scan(branch='develop')
    assert states(scan.client) == {'Eval Used': 'fixed'}


def test_deleting_the_last_scan_of_a_branch(scan, tools, app):
    tools('opengrep', EVAL)
    ids = [scan(), scan()]
    scan.client.post('/api/history/delete', {'scan_ids': ids[:1]})
    assert states(scan.client) == {'Eval Used': 'open'}
    scan.client.post('/api/history/delete', {'scan_ids': ids[1:]})
    assert states(scan.client) == {}
    with app.app_context():
        assert VulnerabilityEvent.query.count() == 0


def test_stored_scans_are_imported_once(scan, tools, app):
    tools('opengrep', EVAL)
    scan()
    tools('opengrep', CLEAN)
    scan()
    def start_with_empty_list():
        with app.app_context():
            VulnerabilityEvent.query.delete()
            Vulnerability.query.delete()
            db.session.commit()
            vulnerabilities.import_stored_scans()
    start_with_empty_list()
    assert states(scan.client) == {'Eval Used': 'fixed'}
    start_with_empty_list()  # a later start does not import again
    assert states(scan.client) == {}


# ------------------------------------------------------------------ Grouping

def test_one_task_per_upgrade(scan, trivy):
    trivy(WEB)
    scan()
    data = listing(scan.client, group='1')
    assert data['total'] == 3 and data['rows'] == 2
    first, second = data['groups']
    assert (first['package'], first['target'], first['size'], first['severity'], first['major']) == ('qs', '6.14.1', 2, 'CRITICAL', False)
    assert (second['package'], second['target'], second['without_fix'], second['dev']) == ('mocha', None, 1, True)
    assert listing(scan.client, scope='production')['total'] == 2
    details = scan.client.get(f"/api/vulnerabilities/{first['ids'][0]}").get_json()
    assert details['introduced_by'] == ['express 4.16.0', 'qs 6.5.1']


def test_rules_about_one_line_are_one_task(scan, tools):
    result = lambda rule, line: {'check_id': rule, 'path': 'repo/app.py', 'start': {'line': line},
                                 'extra': {'severity': 'ERROR', 'message': 'm', 'lines': f'x{line}'}}
    tools('opengrep', "echo '%s'" % json.dumps({'results': [result('b', 1), result('a', 1), result('b', 5), result('c', 9)]}))
    scan()
    assert [(g['title'], g['size']) for g in listing(scan.client, group='1')['groups']] == [('B', 3), ('C', 1)]


@pytest.mark.parametrize('installed, fixed, best', [
    ('4.16.0', '4.19.2, 5.0.0-beta.3', '4.19.2'), ('1.2.0', '0.2.4, 1.2.6', '1.2.6'), ('2.0.6', '~> 2.2.26, >= 3.0.0', '2.2.26'),
    ('1.0', '', ''), ('v0.3.5', '0.3.8', '0.3.8'), ('2.9.8', '2.9.10.8, 2.12.6.1', '2.9.10.8'), ('1.9', '1.10', '1.10')])
def test_nearest_fix(installed, fixed, best):
    assert _best_fix(installed, fixed) == best


def test_two_versions_of_a_package():
    item = lambda version: {'file': 'l', 'package': 'p', 'installed': version, 'fixed': '1.5, 2.5', 'severity': 'HIGH',
                            'title': 't', 'description': '', 'cve': 'CVE-1', 'cwe': []}
    [finding] = merge_findings('a/b', {'trivy': [item('2.1'), item('1.1')]})
    assert finding['details']['trivy'] == {'package': 'p', 'installed': '1.1, 2.1', 'fixed': '2.5', 'cve': 'CVE-1'}


# --------------------------------------------------------------------- Triage

def test_who_may_change_what(scan, tools, login, app):
    tools('opengrep', EVAL)
    scan()
    [item] = listing(scan.client)['items']
    change = lambda client, **body: client.post('/api/vulnerabilities/update', {'ids': [item['id']], **body}).status_code
    viewer, operator = login('view1'), login('op1')
    until = (date.today() + timedelta(days=30)).isoformat()
    accept = {'state': 'accepted', 'until': until, 'comment': 'Internal tool only'}
    assert change(viewer, comment='Looking at it') == 200
    assert change(viewer, state='in_progress') == change(viewer, assignee_id=None) == 403
    assert change(operator, state='in_progress', assignee_id=app.ids['view1']) == 200
    assert change(operator, assignee_id=app.ids['view2']) == 400  # not one of theirs
    assert change(operator, **accept) == 403
    assert listing(viewer, assigned='me')['total'] == 1 and listing(operator, assigned='me')['total'] == 0
    assert change(scan.client, **{**accept, 'comment': 'short'}) == 400
    assert change(scan.client, **{**accept, 'until': '2020-01-01'}) == change(scan.client, **{**accept, 'until': '2999-01-01'}) == 400
    assert change(scan.client, **accept) == 200
    assert listing(operator)['total'] == 0 and operator.get('/api/overview').get_json()['open_findings'] == 0
    assert change(operator, state='open') == 200 and states(operator) == {'Eval Used': 'accepted'}
    with app.app_context():  # an acceptance ends by itself
        Vulnerability.query.update({'accepted_until': date.today() - timedelta(days=1)})
        db.session.commit()
    assert states(operator) == {'Eval Used': 'open'}
    assert login('root').send('DELETE', f"/api/users/{app.ids['view1']}").status_code == 200
    assert listing(operator)['items'][0]['assignee_id'] is None


@pytest.mark.parametrize('body', [{}, {'ids': []}, {'ids': ['1']}, {'ids': [True]}, {'ids': [1]}, {'ids': [1], 'state': 'fixed'},
                                  {'ids': [1], 'assignee_id': 'x'}, {'ids': [1], 'comment': ['x']}])
def test_bad_changes_are_refused(login, body):
    assert login('root').post('/api/vulnerabilities/update', body).status_code in (400, 404)


def test_other_repositories_stay_hidden(scan, trivy, login, app):
    trivy(WEB)
    scan()
    identifier = listing(scan.client)['items'][0]['id']
    with app.app_context():
        db.session.get(User, app.ids['view1']).all_repositories = False
        db.session.commit()
    viewer = login('view1')
    data = listing(viewer, status='all')
    assert data['total'] == 0 and data['repositories'] == [] and data['summary']['active'] == 0
    assert viewer.get(f'/api/vulnerabilities/{identifier}').status_code == 404
    assert viewer.post('/api/vulnerabilities/update', {'ids': [identifier], 'comment': 'x'}).status_code == 404
    assert viewer.post('/api/fp/requests', {'vulnerability_ids': [identifier], 'reason': 'not a problem'}).status_code == 404
    packages = viewer.get('/api/sbom').get_json()
    assert packages['packages'] == packages['sources'] == packages['without_inventory'] == []
    assert viewer.get('/api/sbom/package?ecosystem=npm&name=qs').status_code == 404
    assert viewer.get('/api/sbom/export?format=cyclonedx&repository=acme/shop&branch=main').status_code == 404
    assert 'qs' not in viewer.get('/api/sbom/export?format=csv').get_data(as_text=True)
    assert 'qs' not in viewer.get('/api/vulnerabilities/export?status=all').get_data(as_text=True)


def test_false_positive_from_the_list(scan, tools, login, app):
    tools('opengrep', EVAL)
    scan()
    [item] = listing(scan.client)['items']
    viewer = login('view1')
    body = {'vulnerability_ids': [item['id']], 'reason': 'Input is a constant'}
    assert viewer.post('/api/fp/requests', body).status_code == 201
    assert listing(viewer)['items'][0]['fp_pending']
    with app.app_context():
        record = FalsePositiveRecord.query.one()
        assert (record.repo_name, record.file_path, record.matched_code) == ('acme/shop', 'app.py', 'eval(x)')
        FalsePositiveRecord.query.delete()
        db.session.commit()
    assert scan.client.post('/api/fp/requests', body).status_code == 201
    assert states(scan.client) == {'Eval Used': 'false_positive'}
    assert listing(scan.client)['summary']['active'] == 0


def test_deadlines(scan, tools, app, login):
    tools('opengrep', EVAL)
    scan()
    with app.app_context():
        Vulnerability.query.update({'opened_at': datetime.utcnow() - timedelta(days=20)})
        db.session.commit()
    assert not listing(scan.client)['items'][0]['overdue']
    days = {'CRITICAL': 1, 'HIGH': 10, 'MEDIUM': 0, 'LOW': 0}
    assert login('op1').post('/api/settings/deadlines', {'days': days}).status_code == 403
    for bad in ({}, {**days, 'HIGH': -1}, {**days, 'HIGH': '5'}, {**days, 'HIGH': True}, {**days, 'X': 1}):
        assert scan.client.post('/api/settings/deadlines', {'days': bad}).status_code == 400
    assert scan.client.post('/api/settings/deadlines', {'days': days}).status_code == 200
    assert listing(scan.client, status='overdue')['total'] == 1 == scan.client.get('/api/overview').get_json()['overdue']
    with app.app_context():
        db.session.delete(db.session.get(AppSetting, 'fix_days'))
        db.session.commit()


# ----------------------------------------------------------------------- SBOM

def test_inventory(scan, trivy):
    assert scan.client.get('/api/sbom').get_json()['sources'] == []
    trivy(WEB)
    scan_id = scan()
    assert scan.client.get(f'/api/history/{scan_id}').get_json()['packages'] == 3
    data = scan.client.get('/api/sbom').get_json()
    assert data['summary'] == {'packages': 3, 'versions': 3, 'direct': 2, 'dev': 1, 'vulnerable': 2}
    rows = {p['name']: p for p in data['packages']}
    assert rows['qs']['update_to'] == '6.14.1' and rows['qs']['vulnerabilities'] == 2 and rows['qs']['direct'] is False
    assert rows['express']['licenses'] == ['MIT'] and rows['mocha']['dev']
    [use] = scan.client.get('/api/sbom/package?ecosystem=npm&name=qs').get_json()['uses']
    assert use['via'] == ['express 4.16.0', 'qs 6.5.1'] and len(use['vulnerabilities']) == 2
    for show, names in (('vulnerable', {'qs', 'mocha'}), ('direct', {'express', 'mocha'}), ('dev', {'mocha'}), ('no-license', {'qs', 'mocha'})):
        assert {p['name'] for p in scan.client.get(f'/api/sbom?show={show}').get_json()['packages']} == names
    scan(['secret'])  # does not look at packages, so the last list stays
    assert scan.client.get('/api/sbom').get_json()['summary']['packages'] == 3
    trivy(report([package('express', '5.0.0')]))
    scan()
    assert [p['versions'] for p in scan.client.get('/api/sbom').get_json()['packages']] == [['5.0.0']]


def test_cyclonedx(scan, trivy):
    trivy(WEB)
    scan()
    document = scan.client.get('/api/sbom/export?format=cyclonedx&repository=acme/shop&branch=main').get_json(force=True)
    assert document['bomFormat'] == 'CycloneDX' and len(document['components']) == 3
    edges = {d['ref']: d['dependsOn'] for d in document['dependencies']}
    assert edges['pkg:npm/express@4.16.0'] == ['pkg:npm/qs@6.5.1']
    assert {c['name']: c['scope'] for c in document['components']} == {'express': 'required', 'qs': 'required', 'mocha': 'optional'}


def test_exports_cannot_contain_formulas(scan, trivy):
    trivy(report([package('=HYPERLINK("http://x")', '1')], [vulnerability('@SUM(1)', '1', 'CVE-1')]))
    scan()
    for path in ('/api/sbom/export?format=csv', '/api/vulnerabilities/export'):
        text = scan.client.get(path).get_data(as_text=True)
        assert ',=' not in text and '\n=' not in text and '\n"=' not in text and ',@' not in text


def test_incomplete_package_lists_are_reported(tmp_path):
    for name, content in {'web/package.json': '{"dependencies": {"a": "1"}}', 'ok/package.json': '{"dependencies": {"a": "1"}}',
                          'ok/yarn.lock': '', 'ok/sub/package.json': '{"dependencies": {"a": "1"}}', 'empty/package.json': '{"name": "x"}',
                          'api/requirements.txt': 'a==1\nb>=2\n# c\n-r x\n', 'api/requirements-dev.txt': 'a==1',
                          'node_modules/x/package.json': '{"dependencies": {}}'}.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    assert {n['file']: n['reason'] for n in inventory.find_unlisted(tmp_path)} == {
        'web/package.json': 'package-lock.json is missing',
        'api/requirements.txt': '1 of its packages have no exact version (==)',
        'api/requirements-dev.txt': 'Only a file named requirements.txt is read'}


def test_blocked_by_maven_central(scan, trivy, tools, tmp_path):
    java = json.loads(report([], [vulnerability('g:indirect', '1', 'CVE-9')], 'billing/pom.xml'))
    trivy(json.dumps({'Results': json.loads(WEB)['Results'] + java['Results']}))
    scan()
    (tmp_path / 'partial.json').write_text(report([package('express', '4.16.0')]))
    tools('trivy', f'''case "$*" in *--offline-scan*) cat {tmp_path}/partial.json ;;
      *) echo "remote Maven repositories returned 429 Too Many Requests" >&2; exit 1 ;; esac''')
    details = scan.client.get(f'/api/history/{scan()}').get_json()
    assert details['tools']['trivy']['status'] == 'partial' and details['incomplete']
    assert listing(scan.client)['total'] == 1  # only the Maven project is uncertain
    assert scan.client.get('/api/sbom').get_json()['unlisted'][0]['file'] == 'Java projects'
    tools('trivy', 'echo other problem >&2; exit 1')
    assert scan.client.get(f'/api/history/{scan()}').get_json()['tools']['trivy']['status'] == 'failed'


def test_one_secret_seen_by_two_tools(scan, tools, app):
    key = json.dumps({'results': [{'check_id': 'r.detected-private-key', 'path': 'repo/k', 'start': {'line': 1},
                                   'extra': {'severity': 'ERROR', 'message': 'm', 'lines': 'KEY'}}]})
    hog = json.dumps({'DetectorType': 1, 'DetectorName': 'PrivateKey', 'Raw': 'KEY',
                      'SourceMetadata': {'Data': {'Filesystem': {'file': 'repo/k', 'line': 1}}}})
    tools('opengrep', f"echo '{key}'")
    tools('trufflehog', f"echo '{hog}'")
    for types in (['secret'], ALL, ['secret'], ['sats'], ALL):
        scan(types)
        data = listing(scan.client, status='all')
        assert [i['status'] for i in data['items']] == ['open'] and data['total'] == 1, types
    tools('trufflehog', 'true')
    scan(['secret'])
    assert listing(scan.client)['total'] == 1  # OpenGrep still reported it
    tools('opengrep', CLEAN)
    scan()
    assert listing(scan.client)['total'] == 0
    assert [e['action'] for e in scan.client.get(f"/api/vulnerabilities/{data['items'][0]['id']}").get_json()['events']] == ['found', 'fixed']
