import os
import socket
import subprocess
import sys

import pytest
from modules import paths, sandbox, scanners


@pytest.fixture(params=['full', 'partial'])
def isolated(request, monkeypatch, tmp_path):
    """Runs a shell script as a scanner, once with each kind of isolation."""
    wrapper = {'full': sandbox._bubblewrap, 'partial': sandbox._landlock}[request.param]
    if not sandbox._works(wrapper):
        pytest.skip(f'{request.param} isolation does not work on this machine')
    monkeypatch.setenv('SCANNER_SANDBOX', 'auto')
    monkeypatch.setattr(sandbox, '_level', request.param)
    work = tmp_path / 'work'
    (work / 'repo').mkdir(parents=True)
    (work / 'repo' / 'a.txt').write_text('content')

    def run(script, **kw):
        return scanners.run_scanner(['/bin/sh', '-c', script], str(work), 30, ok_codes=range(256), **kw)
    run.kind, run.work, run.outside = request.param, work, tmp_path
    return run


def test_sees_the_checkout_but_cannot_change_it(isolated):
    assert isolated('cat repo/a.txt') == 'content'
    isolated('echo x > repo/a.txt; rm repo/a.txt; touch repo/new')
    assert os.listdir(isolated.work / 'repo') == ['a.txt']
    assert (isolated.work / 'repo' / 'a.txt').read_text() == 'content'
    assert isolated('echo ok > $HOME/f; cat $HOME/f; echo ok > $TMPDIR/g; cat $TMPDIR/g') == 'ok\nok\n'


def test_app_files_are_out_of_reach(isolated):
    secret = isolated.outside / 'secret'
    secret.write_text('TOP-SECRET')
    assert os.path.exists(paths.ENV_PATH)
    output = isolated(f'cat {secret} {paths.ENV_PATH} {paths.DB_PATH} /etc/shadow; ls {paths.DATA_DIR} {os.path.expanduser("~")}; '
                      f'echo x > {isolated.outside}/new; ln -s {secret} $HOME/l; cat $HOME/l')
    assert output == ''
    assert not (isolated.outside / 'new').exists()


def test_other_processes_are_protected(isolated):
    env = {**os.environ, 'MARKER': 'TOP-SECRET'}
    victim = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'], env=env)
    try:
        assert 'TOP-SECRET' not in isolated(f"tr '\\0' '\\n' < /proc/{victim.pid}/environ; cat /proc/{victim.pid}/maps")
        if isolated.kind == 'full':
            isolated(f'kill -9 {victim.pid}')
            assert victim.poll() is None
    finally:
        victim.kill()
        victim.wait()


def test_no_network_unless_needed(isolated):
    with socket.create_server(('127.0.0.1', 0)) as server:
        connect = f'{sys.executable if sys.executable.startswith("/usr") else "/usr/bin/python3"} -c "import socket; ' \
                  f'socket.create_connection((\'127.0.0.1\', {server.getsockname()[1]}), 2); print(\'connected\')"'
        assert isolated(connect, network=True) == 'connected\n'
        assert isolated(connect) == ''


def test_required_isolation(monkeypatch, tmp_path):
    monkeypatch.setenv('SCANNER_SANDBOX', 'required')
    monkeypatch.setattr(sandbox, '_level', 'none')
    with pytest.raises(scanners.ScannerError):
        scanners.run_scanner(['/bin/true'], str(tmp_path), 5)
