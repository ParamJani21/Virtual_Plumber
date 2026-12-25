"""
HTTPS for the office network.

When turned on in Settings (or with LAN_HOST in .env), Caddy accepts encrypted
connections and passes them on through a private socket. The app's own port
stays reachable from this machine only, and only what arrives through that
socket may state the client's address. Certificates come from HTTPS_CERT and
HTTPS_KEY, or from a private authority that Caddy creates here; nothing is
requested from the internet.
"""

import ctypes
import json
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time

from waitress import create_server
from werkzeug.middleware.proxy_fix import ProxyFix

from models.database import AppSetting, db
from modules import paths
from modules.env_config import env_config

logger = logging.getLogger(__name__)

_HOST_RE = re.compile(r'(?!-)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})*')
_KEY = 'lan_host'
_process = None
_saved = ''  # addresses entered in Settings
_socket_dir = None
_lock = threading.Lock()


class HttpsError(Exception):
    pass


def _folder():
    return os.path.join(paths.DATA_DIR, '.https')


def _parse(value):
    names = [h.strip().lower() for h in value.split(',') if h.strip()]
    for name in names:
        if len(name) > 253 or not _HOST_RE.fullmatch(name):
            raise HttpsError(f'Not a valid name or address: {name!r}')
    return names


def fixed_in_env():
    return bool(env_config.get_setting('LAN_HOST'))


def hosts():
    return _parse(env_config.get_setting('LAN_HOST') or _saved)


def suggestion():
    """This machine's address on the network."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(('192.0.2.1', 9))  # only selects a network card, nothing is sent
            return s.getsockname()[0]
        except OSError:
            return socket.gethostname().lower()


def port():
    return env_config.get_int('HTTPS_PORT', 8443, 1, 65535)


def addresses():
    suffix = '' if port() == 443 else f':{port()}'
    return [f'https://{name}{suffix}' for name in hosts()]


def own_certificate():
    return bool(env_config.get_setting('HTTPS_CERT'))


def authority_certificate():
    """File colleagues' devices must trust, unless the company supplies one."""
    return os.path.join(_folder(), 'pki', 'authorities', 'local', 'root.crt')


def configuration(upstream):
    names = hosts()
    tls = 'tls internal'
    if own_certificate():
        files = [env_config.get_setting('HTTPS_CERT'), env_config.get_setting('HTTPS_KEY')]
        for path in files:
            if not os.path.isfile(path):
                raise HttpsError('HTTPS_CERT and HTTPS_KEY must both name an existing file')
        tls = 'tls ' + ' '.join(json.dumps(os.path.abspath(p)) for p in files)
    return f'''{{
	admin off
	persist_config off
	auto_https disable_redirects
	skip_install_trust
	storage file_system {json.dumps(_folder())}
	default_sni {names[0]}
}}
{", ".join(f"https://{name}:{port()}" for name in names)} {{
	{tls}
	request_body {{
		max_size 25MB
	}}
	reverse_proxy {upstream}
}}
'''


def _network_app(app):
    """What colleagues reach: Caddy states the client's address and that it used HTTPS."""
    inner = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    def application(environ, start_response):
        name = environ.get('HTTP_HOST', '').rsplit(':', 1)[0].lower()
        if name not in hosts():
            start_response('400 Bad Request', [('Content-Type', 'text/plain')])
            return [b'Unknown host name']
        return inner(environ, start_response)
    return application


def _listen(app):
    """Serve the app on a socket that only this user can open. Stays open until the app ends."""
    global _socket_dir
    path = os.path.join(_socket_dir or tempfile.mkdtemp(prefix='vp-https-'), 'app')
    if _socket_dir is None:
        server = create_server(_network_app(app), unix_socket=path, unix_socket_perms='600', threads=8, ident=None,
                               clear_untrusted_proxy_headers=False, max_request_body_size=25 * 1024 * 1024)
        threading.Thread(target=server.run, name='https', daemon=True).start()
        _socket_dir = os.path.dirname(path)
    return f'unix/{path}'


def _start_caddy(upstream):
    global _process
    caddy = os.path.join(paths.TOOLS_DIR, 'caddy')
    if not os.path.isfile(caddy):
        raise HttpsError('The HTTPS server is not installed. Run ./setup.sh on the server.')
    folder = paths.ensure_private_dir(_folder())
    file = os.path.join(folder, 'Caddyfile')
    with open(file, 'w', encoding='utf-8') as f:
        f.write(configuration(upstream))
    libc = ctypes.CDLL(None)
    parent = os.getpid()

    def end_with_app():
        libc.prctl(1, signal.SIGTERM)
        if os.getppid() != parent:
            os._exit(1)
    with open(os.path.join(paths.ensure_private_dir(paths.LOGS_DIR), 'https.log'), 'w') as log:
        _process = subprocess.Popen(
            [caddy, 'run', '--config', file, '--adapter', 'caddyfile'], cwd=folder, stdin=subprocess.DEVNULL,
            stdout=log, stderr=log, env={'HOME': folder, 'PATH': os.defpath}, preexec_fn=end_with_app)
    try:
        _process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return
    raise HttpsError(f'HTTPS could not start on port {port()}, see logs/https.log')


def start(app):
    """Startup, and after the setting changed."""
    global _saved
    with app.app_context():
        row = db.session.get(AppSetting, _KEY)
        _saved = row.value if row else ''
    if hosts():
        trusted = app.config.get('TRUSTED_HOSTS')
        if trusted:
            app.config['TRUSTED_HOSTS'] = sorted({*trusted, *hosts()})
        _start_caddy(_listen(app))


def configure(app, value):
    """Turn network access on for these names, or off with an empty value."""
    if fixed_in_env():
        raise HttpsError('LAN_HOST in .env decides this. Remove it there to use this setting.')
    names = ','.join(_parse(value))
    with _lock:
        row = db.session.get(AppSetting, _KEY)
        before = row.value if row else ''
        if row is None:
            row = AppSetting(key=_KEY)
            db.session.add(row)
        row.value = names
        db.session.commit()
        stop_server()
        try:
            start(app)
        except HttpsError:
            row = db.session.get(AppSetting, _KEY)
            row.value = before
            db.session.commit()
            try:
                start(app)
            except HttpsError:
                logger.error('HTTPS is off: the previous setting does not work either')
            raise


def read_authority_certificate(wait=5):
    """The certificate itself. Caddy creates it shortly after its first start."""
    end = time.monotonic() + wait
    while not os.path.isfile(authority_certificate()):
        if time.monotonic() > end:
            return None
        time.sleep(0.2)
    with open(authority_certificate(), 'rb') as f:
        return f.read()


def running():
    return _process is not None and _process.poll() is None


def stop_server():
    if running():
        _process.terminate()
        try:
            _process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _process.kill()
            _process.wait()


def stop():
    stop_server()
    if _socket_dir:
        shutil.rmtree(_socket_dir, ignore_errors=True)
