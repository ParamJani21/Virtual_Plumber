#!/usr/bin/env python3
"""Restore .env and the database from a backup. Stop the dashboard first.

    venv/bin/python scripts/restore_backup.py backups/backup-YYYYMMDD-HHMMSS.tar.gz

The current files are kept next to the restored ones as *.before-restore.
"""

import os
import sqlite3
import sys
import tarfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from modules import paths  # noqa: E402
from modules.backup import DATABASE, ENVIRONMENT, BackupError, check_database  # noqa: E402
from modules.instance import AlreadyRunning, lock_instance  # noqa: E402


def restore(archive):
    os.umask(0o077)
    new = {ENVIRONMENT: paths.ENV_PATH + '.restoring', DATABASE: paths.DB_PATH + '.restoring'}
    try:
        with tarfile.open(archive, 'r:gz') as tar:
            for name, path in new.items():
                member = tar.getmember(name)
                if not member.isfile():
                    raise BackupError('This is not a backup of the dashboard')
                with open(path, 'wb') as f:
                    f.write(tar.extractfile(member).read())
        check_database(new[DATABASE])
        # Old sign-ins must not come back to life.
        connection = sqlite3.connect(new[DATABASE])
        connection.execute('DELETE FROM sessions')
        connection.commit()
        connection.close()
    except (OSError, KeyError, tarfile.TarError, sqlite3.Error) as e:
        raise BackupError(f'This backup cannot be used: {e}') from e
    else:
        for path in (paths.ENV_PATH, paths.DB_PATH, paths.DB_PATH + '-wal', paths.DB_PATH + '-shm'):
            if os.path.exists(path):
                os.replace(path, path + '.before-restore')
        os.replace(new[ENVIRONMENT], paths.ENV_PATH)
        os.replace(new[DATABASE], paths.DB_PATH)
    finally:
        for path in new.values():
            if os.path.exists(path):
                os.unlink(path)


if __name__ == '__main__':
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    try:
        lock = lock_instance()
        restore(sys.argv[1])
    except (AlreadyRunning, BackupError) as error:
        sys.exit(str(error))
    print('Restored. Start the dashboard with ./start.sh')
