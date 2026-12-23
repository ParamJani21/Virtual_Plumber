#!/usr/bin/env python3
"""
Starts the dashboard, and optionally an ngrok tunnel for GitHub webhooks.

Settings are read from .env (see .env.example). Questions are only asked when
started from a terminal, so the app also runs unattended.
"""

import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import requests  # noqa: E402
from waitress import serve  # noqa: E402

from app import create_app, initial_password_path  # noqa: E402
from modules.branding import company_name  # noqa: E402
from modules.control_apis import shutdown  # noqa: E402
from modules.env_config import env_config  # noqa: E402

REPO_DIR = os.path.dirname(os.path.abspath(__file__))
UPDATE_URL = 'https://github.com/ParamJani21/Virtual_Plumber.git'
INTERACTIVE = sys.stdin.isatty() and sys.stdout.isatty()

ngrok_process = None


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


def ask_snyk():
    if env_config.get_setting('SNYK_TOKEN') or not INTERACTIVE:
        return
    token = ask('Snyk API token (optional, Enter to skip):')
    # "skip" is remembered so the question is not repeated on every start.
    env_config.save_setting('SNYK_TOKEN', token or 'skip')


# ------------------------------------------------------------------- Tunnel

def start_ngrok(port):
    """Start the tunnel if a token is configured. Returns the public URL."""
    global ngrok_process
    token = env_config.get_setting('NGROK_OAUTH_TOKEN')
    if not token:
        return None
    if not shutil.which('ngrok'):
        print('ngrok is not installed, continuing without a tunnel')
        return None
    command = ['ngrok', 'http', str(port), '--log=stderr', '--log-level=error']
    subdomain = env_config.get_setting('NGROK_SUBDOMAIN')
    if subdomain and re.fullmatch(r'[a-z0-9-]{1,63}', subdomain):
        command.append(f'--url={subdomain}.ngrok-free.dev')
    # The token goes through the environment, not the visible command line.
    ngrok_process = subprocess.Popen(
        command, env={**os.environ, 'NGROK_AUTHTOKEN': token},
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(20):
        time.sleep(0.5)
        if ngrok_process.poll() is not None:
            print('ngrok stopped. Check the token and subdomain in Settings.')
            ngrok_process = None
            return None
        try:
            tunnels = requests.get('http://127.0.0.1:4040/api/tunnels', timeout=2).json()['tunnels']
            for tunnel in tunnels:
                if tunnel.get('proto') == 'https':
                    return tunnel['public_url']
        except (requests.RequestException, ValueError, KeyError):
            continue
    print('The tunnel is running but its address is not known yet')
    return None


def stop_ngrok():
    global ngrok_process
    process, ngrok_process = ngrok_process, None
    if process is not None:
        process.terminate()
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            process.kill()


def main():
    if os.name == 'nt':
        sys.exit('Run this inside WSL or on Linux: the scanners need a Linux environment.')
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    if check_for_updates():
        os.execv(sys.executable, [sys.executable, *sys.argv])

    host = env_config.get_setting('HOST', '127.0.0.1')
    port = choose_port(host)
    ask_snyk()
    try:
        public_url = start_ngrok(port)
        if ngrok_process is not None and not env_config.get_setting('TRUSTED_PROXY_COUNT'):
            os.environ['TRUSTED_PROXY_COUNT'] = '1'
        app = create_app()

        print(f'\n{company_name()} security dashboard')
        print(f'  Local:    http://localhost:{port}')
        if public_url:
            print(f'  Public:   {public_url}')
            print(f'  Webhook:  {public_url}/github/webhook')
        if host not in ('127.0.0.1', 'localhost', '::1'):
            print(f'  Listening on {host}: put an HTTPS reverse proxy in front of it.')
        if os.path.exists(initial_password_path()):
            print(f'\n  First login: user "admin", one-time password in\n  {initial_password_path()}')
        print('\nPress Ctrl+C to stop\n')
        serve(app, host=host, port=port, threads=8, ident=None,
              max_request_body_size=25 * 1024 * 1024)
    except KeyboardInterrupt:
        pass
    finally:
        shutdown()
        stop_ngrok()


if __name__ == '__main__':
    main()
