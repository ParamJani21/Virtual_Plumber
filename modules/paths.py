"""Filesystem locations used by the application.

Everything the app writes lives under DATA_DIR. It defaults to the project
root and can be moved with the VP_DATA_DIR environment variable.
"""

import os

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA_DIR = os.path.abspath(os.environ.get('VP_DATA_DIR') or ROOT_DIR)

ENV_PATH = os.path.join(DATA_DIR, '.env')
DB_PATH = os.path.join(DATA_DIR, 'virtual_plumber.db')
EXPLOITS_PATH = os.path.join(DATA_DIR, 'exploits.db')  # downloaded again at any time, not backed up
LOGS_DIR = os.path.join(DATA_DIR, 'logs')
SCANS_DIR = os.path.join(LOGS_DIR, 'tool-output')
TMP_DIR = os.path.join(DATA_DIR, 'tmp')
SCANNER_HOME = os.path.join(DATA_DIR, '.scanner-home')
TOOLS_DIR = os.path.join(ROOT_DIR, '.tools', 'bin')
RULES_DIR = os.path.join(ROOT_DIR, 'rules')


def ensure_private_dir(path):
    """Create a directory readable only by the service account."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    try:
        os.chmod(path, 0o700)
    except OSError:
        pass  # e.g. Windows-mounted drives without POSIX permissions
    return path
