"""Configuration checks and attack data."""

import gzip
import json
import os
import time

import pytest
from models.database import AppSetting, db
from modules import exploits, scanners, scheduler
from modules.findings import mark_new, merge_findings
from test_features import finding


def problem(**extra):
    return {'file': 'main.tf', 'line': 3, 'kind': 'terraform', 'rule': 'AWS-0107', 'title': 'Open to the internet',
            'message': 'Port 22 is open', 'description': 'Everyone can connect.', 'resolution': 'Limit the addresses',
            'resource': 'aws_security_group.g', 'severity': 'CRITICAL', 'code': 'cidr_blocks = ["0.0.0.0/0"]', **extra}


# ------------------------------------------------------------ Configuration

def test_configuration_findings():
    [f] = merge_findings('a/b', {'trivy-config': [problem()]})
    assert (f['category'], f['severity'], f['line'], f['sources']) == ('config', 'CRITICAL', 3, ['trivy-config'])
    assert 'Fix: Limit the addresses' in f['message'] and '0.0.0.0/0' in f['snippet']
    [moved] = merge_findings('a/b', {'trivy-config': [problem(line=30)]})
    assert moved['fingerprint'] == f['fingerprint']  # still the same problem
    second = merge_findings('a/b', {'trivy-config': [problem(), problem(resource='aws_security_group.other')]})
    mark_new(second, [f])
    assert [x['new'] for x in second] == [False, True]


@pytest.mark.parametrize('extra', [{'code': 'password = "hunter2"'}, {'title': 'Secrets in build arguments', 'code': 'ARG X=hunter2'}])
def test_configuration_findings_never_show_passwords(extra):
    assert 'hunter2' not in json.dumps(merge_findings('a/b', {'trivy-config': [problem(**extra)]}))


def test_configuration_scan(app, login, github, origin, tools, inline_jobs, tmp_path, monkeypatch):
    origin({'main.tf': 'x # trivy:ignore:AWS-0107\ny #tfsec:ignore:*\n'})
    report = {'Results': [{'Target': 'repo/main.tf', 'Type': 'terraform', 'Misconfigurations': [
        {'ID': 'AWS-0107', 'Title': 'Open', 'Message': 'm', 'Severity': 'HIGH', 'Status': 'FAIL', 'CauseMetadata': {'StartLine': 1}},
        {'ID': 'AWS-1', 'Title': 'Good', 'Status': 'PASS'}]}]}
    (tmp_path / 'report.json').write_text(json.dumps(report))
    tools('trivy', f'(echo "$*"; cat repo/main.tf) > {tmp_path}/seen; cat {tmp_path}/report.json')
    networks, original = [], scanners.run_scanner
    monkeypatch.setattr(scanners, 'run_scanner', lambda *a, **k: networks.append(k.get('network', False)) or original(*a, **k))
    client = login('op1')
    assert client.post('/api/repos/scan', {'repo_id': 7, 'scan_types': ['config']}).status_code == 202
    [item] = client.get('/api/vulnerabilities?group=0&category=config').get_json()['items']
    assert (item['file'], item['line'], item['title']) == ('main.tf', 1, 'Open')
    seen = (tmp_path / 'seen').read_text()
    # A repository can neither hide a finding nor make Trivy download modules.
    assert networks == [False] and ':ignore' not in seen and '--skip-check-update' in seen


def test_failed_configuration_scan_fixes_nothing(app, login, github, origin, tools, inline_jobs):
    origin({'main.tf': 'x'})
    tools('trivy', '''echo '{"Results":[{"Target":"repo/main.tf","Misconfigurations":[{"ID":"A","Title":"T","Severity":"LOW"}]}]}' ''')
    client = login('op1')
    client.post('/api/repos/scan', {'repo_id': 7, 'scan_types': ['config', 'sats']})
    tools('trivy', 'exit 1')
    client.post('/api/repos/scan', {'repo_id': 7, 'scan_types': ['config', 'sats']})
    assert client.get('/api/vulnerabilities').get_json()['summary']['active'] == 1


# ------------------------------------------------------------- Attack data

KEV = {'vulnerabilities': [{'cveID': 'CVE-2021-44228', 'dateAdded': '2021-12-10', 'knownRansomwareCampaignUse': 'Known'},
                           {'cveID': 'CVE-2020-0001', 'dateAdded': '2022-01-02', 'knownRansomwareCampaignUse': 'Unknown'}]}
EPSS = '#model_version:v1\ncve,epss,percentile\nCVE-2021-44228,0.97,0.99\nCVE-2020-0002,0.35,0.9\nCVE-2020-0003,0.0001,0.1\n'


class Answer:
    status_code = 200

    def __init__(self, url, content):
        self.url, self.content = url, content

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def iter_content(self, size):
        yield self.content


@pytest.fixture
def lists(app, monkeypatch, tmp_path):
    """The two public lists. Change `content` to simulate other answers."""
    content = {exploits.KEV_URL: json.dumps(KEV).encode(), exploits.EPSS_URL: gzip.compress(EPSS.encode())}
    monkeypatch.setattr(exploits, 'MIN_KEV', 2)
    monkeypatch.setattr(exploits, 'MIN_EPSS', 3)
    monkeypatch.setattr(exploits.paths, 'EXPLOITS_PATH', str(tmp_path / 'exploits.db'))
    monkeypatch.setattr(exploits.requests, 'get', lambda url, **k: Answer(url, content[url]))
    return content


def test_attacked_vulnerabilities_come_first(app, login, lists):
    with app.app_context():
        exploits.update()
    add = lambda n, cve, severity: finding(app, 'dependencies', package=f'p{n}', advisory=cve, severity=severity, key=str(n), fingerprint=str(n))
    low, likely, high = add(1, 'CVE-2020-0001', 'LOW'), add(2, 'CVE-2020-0002', 'MEDIUM'), add(3, 'CVE-2020-0003', 'CRITICAL')
    client = login('root')
    ids = lambda query: [i['id'] for i in client.get(f'/api/vulnerabilities?group=0{query}').get_json()['items']]
    assert ids('') == [low, high, likely]
    assert ids('&attacked=known') == [low] and ids('&attacked=likely') == [low, likely]
    groups = client.get('/api/vulnerabilities').get_json()
    assert groups['summary']['exploited'] == 1 and groups['groups'][0]['exploited'] == '2022-01-02'
    assert groups['groups'][0]['severity'] == 'LOW'  # the order changes, not the severity
    assert client.get(f'/api/vulnerabilities/{likely}').get_json()['epss'] == 0.35
    assert '2022-01-02' in client.get('/api/vulnerabilities/export').get_data(as_text=True)
    with app.app_context():
        exploits.set_enabled(False)
    assert ids('') == [high, likely, low]


@pytest.mark.parametrize('url,answer', [
    (exploits.KEV_URL, b'<html>maintenance</html>'), (exploits.KEV_URL, b'{"vulnerabilities": []}'), (exploits.KEV_URL, b'[]'),
    (exploits.EPSS_URL, b'not gzip'), (exploits.EPSS_URL, gzip.compress(b'cve,epss\nCVE-2020-0002,7\n' * 5)),
    (exploits.EPSS_URL, gzip.compress(b'a,b\n1,2\n'))])
def test_broken_lists_keep_the_old_ones(app, lists, url, answer):
    with app.app_context():
        exploits.update()
        lists[url] = answer
        with pytest.raises(exploits.ExploitDataError):
            exploits.update()
        assert exploits.lookup(['CVE-2021-44228'])['CVE-2021-44228'] == {'exploited': '2021-12-10', 'ransomware': True, 'epss': 0.97}


def test_large_downloads_are_refused(app, lists, monkeypatch):
    monkeypatch.setattr(exploits, 'MAX_DOWNLOAD', 10)
    with app.app_context(), pytest.raises(exploits.ExploitDataError, match='too large'):
        exploits.update()


def test_attack_data_is_updated_once_a_day(app, lists):
    with app.app_context():
        assert exploits.due()
        exploits.update()
        assert not exploits.due()
        old = time.time() - exploits.MAX_AGE_SECONDS - 60
        os.utime(exploits.paths.EXPLOITS_PATH, (old, old))
        assert exploits.due()
        exploits.set_enabled(False)
        assert not exploits.due()


def test_attack_data_settings(app, login, lists):
    admin = login('root')
    assert admin.post('/api/settings/exploits', {'enabled': True}).status_code == 200
    assert admin.get('/api/settings').get_json()['exploits']['exploited'] == 2
    lists[exploits.KEV_URL] = b'x'
    assert admin.post('/api/settings/exploits', {'enabled': True}).status_code == 502
    assert admin.post('/api/settings/exploits', {'enabled': False}).status_code == 200
    assert not admin.get('/api/settings').get_json()['exploits']['enabled']


def test_damaged_attack_data_is_ignored(app, login, lists):
    with open(exploits.paths.EXPLOITS_PATH, 'w') as f:
        f.write('damaged' * 1000)
    number = finding(app, 'dependencies', package='p', advisory='CVE-2020-0001')
    assert login('root').get(f'/api/vulnerabilities/{number}').get_json()['exploited'] is None


def test_new_installations_check_configuration(app):
    with app.app_context():
        assert 'config' in scheduler.get_schedule()['scan_types']
        assert db.session.get(AppSetting, 'exploit_data') is None and exploits.enabled()
