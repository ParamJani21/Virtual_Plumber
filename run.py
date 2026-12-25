#!/usr/bin/env python3
"""
Starts the dashboard and checks GitHub for pull requests.

Everything runs on this machine: only outgoing connections are made.

Settings are read from .env (see .env.example). Questions are only asked when
started from a terminal, so the app also runs unattended.
"""

import os
import signal
import socket
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from waitress import serve  # noqa: E402

from app import create_app, initial_password_path  # noqa: E402
from modules import https, pr_watcher, scheduler  # noqa: E402
from modules.branding import company_name  # noqa: E402
from modules.control_apis import shutdown  # noqa: E402
from modules.env_config import env_config  # noqa: E402
from modules.instance import AlreadyRunning, lock_instance  # noqa: E402
from modules.scanners import tool_availability  # noqa: E402
from modules.settings import github_connected  # noqa: E402

REPO_DIR = os.path.dirname(os.path.abspath(__file__))
UPDATE_URL = 'https://github.com/ParamJani21/Virtual_Plumber.git'
INTERACTIVE = sys.stdin.isatty() and sys.stdout.isatty()


def ask(question, default=''):
    if not INTERACTIVE:
        return default
    try:
        return input(f'{question} ').strip() or default
    except EOFError:
        return default


# ------------------------------------------------------------------ Updates

def _git(*args, timeout=30):
    env = {**os.environ, 'GIT_TERMINAL_PROMPT': '0', 'GIT_ASKPASS': '/bin/true'}
    return subprocess.run(['git', '-C', REPO_DIR, *args], capture_output=True, text=True,
                          timeout=timeout, env=env)


def check_for_updates():
    """Offer to fast-forward to the latest release. Never discards local work."""
    if not INTERACTIVE:
        return False
    try:
        if _git('fetch', '--quiet', UPDATE_URL, 'main').returncode != 0:
            print('Update check skipped (no network or repository not reachable)')
            return False
        behind = _git('rev-list', '--count', 'HEAD..FETCH_HEAD').stdout.strip()
        if not behind.isdigit() or int(behind) == 0:
            return False
        if ask(f'{behind} update(s) available. Install now? [y/N]').lower() not in ('y', 'yes'):
            return False
        result = _git('merge', '--ff-only', 'FETCH_HEAD')
        if result.returncode != 0:
            print('Not updated: this copy has local changes. Merge them manually with git.')
            return False
        print('Updated. If the start fails, run ./setup.sh to refresh the dependencies.')
        return True
    except (OSError, subprocess.TimeoutExpired):
        print('Update check skipped')
        return False


# ------------------------------------------------------------ Configuration

def port_is_free(host, port):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            s.bind((host, port))
            return True
        except OSError:
            return False


def choose_port(host):
    port = env_config.get_int('FLASK_PORT', 5000, 1, 65535)
    while not port_is_free(host, port):
        answer = ask(f'Port {port} is in use. Enter another port (1024-65535):')
        if not answer:
            sys.exit(f'Port {port} is in use. Set FLASK_PORT in .env.')
        if answer.isdigit() and 1024 <= int(answer) <= 65535:
            port = int(answer)
            env_config.save_setting('FLASK_PORT', str(port))
    return port


def main():
    if os.name == 'nt':
        sys.exit('Run this inside WSL or on Linux: the scanners need a Linux environment.')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    if check_for_updates():
        os.execv(sys.executable, [sys.executable, *sys.argv])

    host = env_config.get_setting('HOST', '127.0.0.1')
    try:
        instance = lock_instance()  # noqa: F841 (held until the process ends)
        port = choose_port(host)
        app = create_app()
        try:
            https.start(app)
        except https.HttpsError as e:
            if https.fixed_in_env():
                raise
            print(f'\nNot reachable from the network: {e}')

        print(f'\n{company_name()} security dashboard')
        print(f'  Local:    http://localhost:{port}')
        for address in https.addresses() if https.running() else []:
            print(f'  Network:  {address}')
        if host not in ('127.0.0.1', 'localhost', '::1'):
            print(f'  Listening on {host}: put an HTTPS reverse proxy in front of it.')
        if os.path.exists(initial_password_path()):
            print(f'\n  First login: user "admin", one-time password in\n  {initial_password_path()}')
        with app.app_context():
            if not github_connected():
                print('\n  Next step: sign in and select "Connect GitHub". It creates the GitHub App for you.')
        missing = [t for t, ready in tool_availability().items() if not ready and t != 'snyk']
        if missing:
            print(f"  Missing scanners: {', '.join(missing)}. Run ./setup.sh to install them.")
        print('\nPress Ctrl+C to stop\n')
        pr_watcher.start(app)
        scheduler.start(app)
        # The proxy's headers (client address, https) are only kept when there is one.
        proxied = env_config.get_int('TRUSTED_PROXY_COUNT', 0, 0, 5) > 0
        serve(app, host=host, port=port, threads=8, ident=None, clear_untrusted_proxy_headers=not proxied,
              max_request_body_size=25 * 1024 * 1024)
    except KeyboardInterrupt:
        pass
    except (AlreadyRunning, https.HttpsError) as e:
        sys.exit(str(e))
    finally:
        pr_watcher.stop()
        scheduler.stop()
        https.stop()
        shutdown()


if __name__ == '__main__':
    main()
