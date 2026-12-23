"""
Daily local backups of what cannot be recreated: .env and the database.

They belong together: the key in .env decrypts the credentials in the
database. That also makes every backup as sensitive as the originals.
Restore one with scripts/restore_backup.py.
"""

import io
import logging
import os
import re
import sqlite3
import tarfile
import tempfile
import threading
import time
from datetime import datetime

from modules import paths
from modules.env_config import env_config

logger = logging.getLogger(__name__)

DATABASE, ENVIRONMENT = 'virtual_plumber.db', 'env'
_NAME_RE = re.compile(r'backup-\d{8}-\d{6}\.tar\.gz')
_lock = threading.Lock()


class BackupError(Exception):
    """Safe to show to administrators."""


def directory():
    return os.path.abspath(os.path.join(paths.DATA_DIR, env_config.get_setting('BACKUP_DIR') or 'backups'))


def keep():
    """Number of backups to keep. 0 turns automatic backups off."""
    return env_config.get_int('BACKUP_KEEP', 14, 0, 3650)


def list_backups():
    """Existing backups, newest first."""
    try:
        entries = [e for e in os.scandir(directory()) if _NAME_RE.fullmatch(e.name) and e.is_file(follow_symlinks=False)]
    except OSError:
        return []
    return [{'name': e.name, 'size': e.stat().st_size, 'time': e.stat().st_mtime}
            for e in sorted(entries, key=lambda e: e.name, reverse=True)]


def check_database(path):
    connection = sqlite3.connect(f'file:{path}?mode=ro', uri=True)
    try:
        if connection.execute('PRAGMA integrity_check').fetchone()[0] != 'ok':
            raise BackupError('The database copy is damaged')
        connection.execute('SELECT count(*) FROM users')
    except sqlite3.DatabaseError as e:
        raise BackupError('The database copy is not usable') from e
    finally:
        connection.close()


def create_backup():
    """Write a new backup and remove the oldest ones. Returns its name."""
    target = directory()
    with _lock:
        copy = archive = None
        try:
            if not os.path.isdir(target):
                paths.ensure_private_dir(target)
            handle, copy = tempfile.mkstemp(prefix='.database-', dir=target)
            os.close(handle)
            # SQLite's own copy is consistent even while the app is writing.
            source, destination = sqlite3.connect(paths.DB_PATH, timeout=30), sqlite3.connect(copy)
            try:
                source.backup(destination)
                destination.execute('PRAGMA journal_mode=DELETE')
            finally:
                source.close()
                destination.close()
            check_database(copy)
            handle, archive = tempfile.mkstemp(prefix='.archive-', dir=target)
            with os.fdopen(handle, 'wb') as f:
                with tarfile.open(fileobj=f, mode='w:gz') as tar:
                    tar.add(copy, arcname=DATABASE)
                    with open(paths.ENV_PATH, 'rb') as env:
                        content = env.read()
                    info = tarfile.TarInfo(ENVIRONMENT)
                    info.size, info.mode = len(content), 0o600
                    tar.addfile(info, io.BytesIO(content))
                f.flush()
                os.fsync(f.fileno())
            name = f'backup-{datetime.now():%Y%m%d-%H%M%S}.tar.gz'
            os.replace(archive, os.path.join(target, name))
        except (OSError, sqlite3.Error) as e:
            logger.exception('Backup failed')
            raise BackupError(f'The backup could not be written to {target}') from e
        finally:
            for leftover in (copy, archive):
                if leftover and os.path.exists(leftover):
                    os.unlink(leftover)
        for old in list_backups()[max(keep(), 1):]:
            os.unlink(os.path.join(target, old['name']))
    logger.info('Created %s', name)
    return name


def backup_due():
    if not keep():
        return False
    existing = list_backups()
    return not existing or time.time() - existing[0]['time'] >= 24 * 3600


def public_info():
    existing = list_backups()
    return {'folder': directory(), 'keep': keep(), 'count': len(existing),
            'latest': datetime.utcfromtimestamp(existing[0]['time']).isoformat(timespec='seconds') + 'Z' if existing else None}
