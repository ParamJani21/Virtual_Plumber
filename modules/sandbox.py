"""
Isolates the scanners from the app and the rest of the machine.

A scanner reads hostile files, so a flaw in one must not expose the app. It
sees the system's programs, the checkout (read-only) and its own scratch
folder, but not .env, the database, home folders or other scans.

  full     bubblewrap: private files, processes and (where possible) no network
  partial  Landlock: the same limits on files; processes and local services
           are not completely hidden. Used where bubblewrap cannot run.
  none     neither works on this system

SCANNER_SANDBOX in .env: auto (default), required (refuse to scan without
isolation) or off.
"""

import json
import logging
import os
import shutil
import subprocess
import sys
import threading

from modules.env_config import env_config

logger = logging.getLogger(__name__)

_SYSTEM = ('/usr', '/bin', '/sbin', '/lib', '/lib32', '/lib64', '/nix/store')
_ETC = ('ssl', 'pki', 'ca-certificates', 'crypto-policies', 'resolv.conf', 'hosts', 'nsswitch.conf',
        'passwd', 'group', 'ld.so.cache', 'ld.so.conf', 'ld.so.conf.d', 'alternatives', 'localtime')
_LANDLOCK = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'landlock_exec.py')
_level = None
_lock = threading.Lock()


def _readable():
    certificates = [os.environ[n] for n in ('SSL_CERT_FILE', 'SSL_CERT_DIR') if os.environ.get(n)]
    return [p for p in (*_SYSTEM, *(f'/etc/{name}' for name in _ETC), *certificates) if os.path.exists(p)]


def _bubblewrap(argv, cwd, read, write, network):
    command = [shutil.which('bwrap'), '--unshare-all', '--die-with-parent', '--cap-drop', 'ALL',
               '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp']
    if network:
        command.append('--share-net')
    for path in _readable() + read:
        command += ['--ro-bind', path, path]
    for path in write:
        command += ['--bind', path, path]
    return [*command, '--chdir', cwd, '--', *argv]


def _landlock(argv, cwd, read, write, network):
    policy = {'read': [os.path.realpath(p) for p in _readable() + read] + ['/proc'], 'write': write, 'network': network}
    return [sys.executable, '-I', _LANDLOCK, json.dumps(policy), *argv]


def _works(wrapper):
    try:
        return subprocess.run(wrapper(['/bin/sh', '-c', 'exit 42'], '/', [], [], False), capture_output=True,
                              stdin=subprocess.DEVNULL, timeout=15).returncode == 42
    except (OSError, TypeError, subprocess.TimeoutExpired):
        return False


def level():
    """full, partial, none or off."""
    global _level
    if env_config.get_setting('SCANNER_SANDBOX', 'auto').lower() == 'off':
        return 'off'
    with _lock:
        if _level is None:
            _level = 'full' if _works(_bubblewrap) else 'partial' if _works(_landlock) else 'none'
            if _level != 'full':
                logger.warning('Scanner isolation is "%s": bubblewrap is missing or not allowed here', _level)
        return _level


def required():
    return env_config.get_setting('SCANNER_SANDBOX', 'auto').lower() == 'required'


def wrap(argv, cwd, read=(), write=(), network=False):
    """The command that runs argv in isolation. argv[0] must be a full path."""
    kind = level()
    if kind in ('none', 'off'):
        return argv
    program = os.path.realpath(argv[0])
    wrapper = _bubblewrap if kind == 'full' else _landlock
    return wrapper([program, *argv[1:]], cwd, [*read, program], list(write), network)
