"""Makes sure only one dashboard uses a data directory."""

import fcntl
import os

from modules import paths


class AlreadyRunning(Exception):
    pass


def lock_instance():
    """Hold the returned file open for as long as the data is in use."""
    handle = open(os.path.join(paths.DATA_DIR, '.lock'), 'w')
    try:
        fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as e:
        handle.close()
        raise AlreadyRunning('The dashboard is already running. Stop it first.') from e
    return handle
