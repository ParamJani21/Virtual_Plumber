import os
import sqlite3
import stat
import subprocess
import sys
from datetime import datetime

import pytest
from models.database import AppSetting, ScanHistory, db
from modules import backup, https, paths, scheduler
from modules.repos import GitHubError
from modules.settings import _get


@pytest.fixture
def folder(tmp_path, monkeypatch):
    monkeypatch.setenv('BACKUP_DIR', str(tmp_path / 'backups'))
    return tmp_path / 'backups'


# ------------------------------------------------------------------ Backups

def test_backup_and_restore(app, login, folder, tmp_path):
    response = login('root').post('/api/backup')
    assert response.status_code == 200
    [entry] = backup.list_backups()
    archive = folder / entry['name']
    assert stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert os.listdir(folder) == [entry['name']]
    data = tmp_path / 'data'
    data.mkdir()
    (data / '.env').write_text('OLD=1\n')
    command = [sys.executable, os.path.join(paths.ROOT_DIR, 'scripts', 'restore_backup.py'), str(archive)]
    env = {**os.environ, 'VP_DATA_DIR': str(data)}
    assert subprocess.run(command, env=env).returncode == 0
    assert (data / '.env').read_bytes() == open(paths.ENV_PATH, 'rb').read()
    assert (data / '.env.before-restore').read_text() == 'OLD=1\n'
    restored = sqlite3.connect(data / 'virtual_plumber.db')
    assert restored.execute("SELECT count(*) FROM users WHERE username='root'").fetchone() == (1,)
    assert restored.execute('SELECT count(*) FROM sessions').fetchone() == (0,)


def test_damaged_backup_changes_nothing(folder, tmp_path):
    bad = tmp_path / 'bad.tar.gz'
    bad.write_bytes(b'nonsense')
    data = tmp_path / 'data'
    data.mkdir()
    (data / '.env').write_text('OLD=1\n')
    result = subprocess.run([sys.executable, os.path.join(paths.ROOT_DIR, 'scripts', 'restore_backup.py'), str(bad)],
                            env={**os.environ, 'VP_DATA_DIR': str(data)}, capture_output=True, text=True)
    assert result.returncode == 1 and 'cannot be used' in result.stderr
    assert (data / '.env').read_text() == 'OLD=1\n'


def test_old_backups_are_removed_but_nothing_else(app, folder, monkeypatch):
    monkeypatch.setenv('BACKUP_KEEP', '2')
    folder.mkdir()
    for day in '123':
        (folder / f'backup-2020010{day}-000000.tar.gz').write_text('x')
    (folder / 'my-own-file.tar.gz').write_text('x')
    assert backup.backup_due() is False  # the files were written just now
    backup.create_backup()
    names = [b['name'] for b in backup.list_backups()]
    assert len(names) == 2 and names[1] == 'backup-20200103-000000.tar.gz'
    assert (folder / 'my-own-file.tar.gz').exists()
    os.utime(folder / names[0], (0, 0))
    assert backup.backup_due() is True


# ---------------------------------------------------------- Scheduled scans

def test_latest_slot():
    now = datetime(2026, 12, 23, 10, 0)  # a Wednesday
    slot = lambda frequency, at, day=0: scheduler.latest_slot({'frequency': frequency, 'time': at, 'weekday': day}, now)
    assert slot('daily', '09:00') == datetime(2026, 12, 23, 9)
    assert slot('daily', '11:00') == datetime(2026, 12, 22, 11)
    assert slot('weekly', '09:00', 2) == datetime(2026, 12, 23, 9)
    assert slot('weekly', '11:00', 2) == datetime(2026, 12, 16, 11)
    assert slot('weekly', '09:00', 6) == datetime(2026, 12, 20, 9)


def test_schedule_runs_once_per_slot(app, login, github, origin, tools, inline_jobs, monkeypatch):
    monkeypatch.setattr(scheduler, 'github_connected', lambda: True)
    origin({'a': '1'})
    admin = login('root')
    body = {'frequency': 'daily', 'time': '02:00', 'weekday': 0, 'scan_types': ['secret']}
    assert admin.post('/api/settings/schedule', body).status_code == 200
    monkeypatch.setattr(scheduler, 'get_repositories', lambda: [
        {'id': 7, 'name': 'shop', 'owner': 'acme', 'full_name': 'acme/shop', 'branch': 'main'}])
    with app.app_context():
        assert scheduler.run_due_scans(app) == 0  # saving does not start anything
        db.session.get(AppSetting, 'scan_schedule_last').value = '2026-01-01T03:00:00'
        db.session.commit()

        def offline():
            raise GitHubError('offline')
        with monkeypatch.context() as m:
            m.setattr(scheduler, 'get_repositories', offline)
            with pytest.raises(GitHubError):
                scheduler.run_due_scans(app, datetime(2026, 1, 5, 9))
        assert scheduler.run_due_scans(app, datetime(2026, 1, 5, 9)) == 1  # missed days are made up for once
        assert scheduler.run_due_scans(app, datetime(2026, 1, 5, 23)) == 0
        assert scheduler.run_due_scans(app, datetime(2026, 1, 6, 1, 59)) == 0
        assert scheduler.run_due_scans(app, datetime(2026, 1, 6, 2, 0)) == 1
        assert {s.scan_types for s in ScanHistory.query.all()} == {'["secret"]'}
        assert _get('scan_schedule_last').startswith('2026-01-06')
    assert admin.post('/api/settings/schedule', {**body, 'frequency': 'off'}).status_code == 200


@pytest.mark.parametrize('change', [{'frequency': 'hourly'}, {'time': '25:00'}, {'time': '2:00'}, {'weekday': 7}, {'weekday': True},
                                    {'scan_types': []}, {'scan_types': ['x']}])
def test_schedule_is_validated(login, change):
    body = {'frequency': 'daily', 'time': '02:00', 'weekday': 0, 'scan_types': ['secret'], **change}
    assert login('root').post('/api/settings/schedule', body).status_code == 400


# -------------------------------------------------------------------- HTTPS

@pytest.mark.parametrize('value', ['a b', 'x{', 'x;y', '-x', 'a..b', 'a\nb', 'http://x', '*'])
def test_network_names_cannot_inject_configuration(monkeypatch, value):
    monkeypatch.setenv('LAN_HOST', value)
    with pytest.raises(https.HttpsError):
        https.configuration(5000)


def test_own_certificate_must_exist(monkeypatch, tmp_path):
    monkeypatch.setenv('LAN_HOST', 'security.example.lan')
    assert 'tls internal' in https.configuration(5000)
    monkeypatch.setenv('HTTPS_CERT', str(tmp_path / 'missing.pem'))
    with pytest.raises(https.HttpsError):
        https.configuration(5000)


def test_unknown_host_names_are_refused(app, monkeypatch):
    monkeypatch.setitem(app.config, 'TRUSTED_HOSTS', ['security.example.lan'])
    client = app.test_client()
    for path in ('/dashboard', '/auth/login', '/api/me'):
        assert client.get(path, headers={'Host': 'evil.example'}).status_code == 400
    assert client.get('/auth/login', headers={'Host': 'security.example.lan:8443'}).status_code == 200


def test_network_access_setting(app, login, monkeypatch):
    started = []
    monkeypatch.setattr(https, '_listen', lambda app: 'unix//x')
    monkeypatch.setattr(https, '_start_caddy', started.append)
    admin = login('root')
    assert login('op1').post('/api/settings/network', {'hosts': 'a.lan'}).status_code == 403
    assert admin.post('/api/settings/network', {'hosts': 'x{ y'}).status_code == 400
    assert admin.post('/api/settings/network', {'hosts': 'Security.lan, 10.0.0.5'}).status_code == 200
    assert admin.get('/api/settings').get_json()['https']['addresses'] == ['https://security.lan:8443', 'https://10.0.0.5:8443']

    def fail(_):
        raise https.HttpsError('port in use')
    monkeypatch.setattr(https, '_start_caddy', fail)
    assert admin.post('/api/settings/network', {'hosts': 'other.lan'}).status_code == 400
    assert https.hosts() == ['security.lan', '10.0.0.5']  # the old setting is kept
    assert admin.post('/api/settings/network', {'hosts': ''}).status_code == 200
    assert https.hosts() == [] and len(started) == 1
    monkeypatch.setenv('LAN_HOST', 'fixed.lan')
    assert admin.post('/api/settings/network', {'hosts': 'x.lan'}).status_code == 400


def test_only_known_names_and_the_real_address_arrive_from_the_network(app, monkeypatch):
    monkeypatch.setenv('LAN_HOST', 'security.lan')
    from werkzeug.test import Client as Raw
    client = Raw(https._network_app(app))
    assert client.get('/auth/login', headers={'Host': 'evil.lan'}).status_code == 400
    response = client.get('/auth/login', headers={'Host': 'security.lan:8443', 'X-Forwarded-Proto': 'https', 'X-Forwarded-For': '10.0.0.9'})
    assert response.status_code == 200 and 'Strict-Transport-Security' in response.headers
    assert 'Secure' in response.headers['Set-Cookie']
    direct = app.test_client().get('/auth/login', headers={'X-Forwarded-Proto': 'https'})
    assert 'Strict-Transport-Security' not in direct.headers


def test_first_start_does_not_scan_at_once(app, monkeypatch):
    with app.app_context():
        AppSetting.query.filter(AppSetting.key.in_(['scan_schedule', 'scan_schedule_last'])).delete(synchronize_session=False)
        db.session.commit()
        assert scheduler.get_schedule()['frequency'] == 'daily'
        assert scheduler.run_due_scans(app, datetime(2026, 1, 5, 9)) == 0
        assert _get('scan_schedule_last') == '2026-01-05T09:00:00'
        assert scheduler.run_due_scans(app, datetime(2026, 1, 6, 9)) == 0  # GitHub is not connected
        assert _get('scan_schedule_last') == '2026-01-05T09:00:00'
