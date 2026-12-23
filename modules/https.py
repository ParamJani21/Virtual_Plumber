"""
HTTPS for the office network.

With LAN_HOST set, Caddy accepts encrypted connections and passes them to the
app, which itself stays reachable from this machine only. Certificates come
from HTTPS_CERT and HTTPS_KEY, or from a private authority that Caddy creates
here; nothing is requested from the internet.
"""

import ctypes
import json
import logging
import os
import re
import signal
import subprocess

from modules import paths
from modules.env_config import env_config

logger = logging.getLogger(__name__)

_HOST_RE = re.compile(r'(?!-)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{1,63})*')
_process = None


class HttpsError(Exception):
    pass


def _folder():
    return os.path.join(paths.DATA_DIR, '.https')


def hosts():
    names = [h.strip().lower() for h in env_config.get_setting('LAN_HOST').split(',') if h.strip()]
    for name in names:
        if len(name) > 253 or not _HOST_RE.fullmatch(name):
            raise HttpsError(f'LAN_HOST contains an invalid name: {name!r}')
    return names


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


def configuration(app_port):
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
	reverse_proxy 127.0.0.1:{app_port}
}}
'''


def prepare():
    """Before the app is created: trust the proxy and only known names."""
    if not hosts():
        return
    os.environ.setdefault('TRUSTED_PROXY_COUNT', '1')
    if not env_config.get_setting('ALLOWED_HOSTS'):
        os.environ['ALLOWED_HOSTS'] = ','.join([*hosts(), 'localhost', '127.0.0.1'])


def start(app_port):
    global _process
    if not hosts():
        return
    caddy = os.path.join(paths.TOOLS_DIR, 'caddy')
    if not os.path.isfile(caddy):
        raise HttpsError('The HTTPS server is not installed. Run ./setup.sh.')
    folder = paths.ensure_private_dir(_folder())
    file = os.path.join(folder, 'Caddyfile')
    with open(file, 'w', encoding='utf-8') as f:
        f.write(configuration(app_port))
    libc = ctypes.CDLL(None)
    with open(os.path.join(paths.ensure_private_dir(paths.LOGS_DIR), 'https.log'), 'w') as log:
        _process = subprocess.Popen(
            [caddy, 'run', '--config', file, '--adapter', 'caddyfile'], cwd=folder, stdin=subprocess.DEVNULL,
            stdout=log, stderr=log, env={'HOME': folder, 'PATH': os.defpath},
            preexec_fn=lambda: libc.prctl(1, signal.SIGTERM))  # ends with the app, even if that is killed
    try:
        _process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        return
    raise HttpsError(f'HTTPS could not start on port {port()}, see logs/https.log')


def stop():
    if _process and _process.poll() is None:
        _process.terminate()
        try:
            _process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            _process.kill()
