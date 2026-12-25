"""
Limits this process with Landlock, then becomes the given program.

Usage: landlock_exec.py '{"read": [...], "write": [...], "network": false}' program args...

Only uses the standard library: it runs on its own, not as part of the app.
"""

import ctypes
import json
import os
import stat
import sys

CREATE, ADD_RULE, RESTRICT = 444, 445, 446  # the same on x86-64 and ARM64
PR_SET_NO_NEW_PRIVS = 38
# Access rights, in bit order
EXECUTE, WRITE_FILE, READ_FILE, READ_DIR = 1, 2, 4, 8
TRUNCATE, IOCTL_DEV = 1 << 14, 1 << 15
FILE_ONLY = EXECUTE | WRITE_FILE | READ_FILE | TRUNCATE | IOCTL_DEV

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


class Ruleset(ctypes.Structure):
    _fields_ = [('fs', ctypes.c_uint64), ('net', ctypes.c_uint64), ('scoped', ctypes.c_uint64)]


class PathRule(ctypes.Structure):
    _pack_ = 1
    _layout_ = 'ms'
    _fields_ = [('allowed', ctypes.c_uint64), ('fd', ctypes.c_int32)]


def call(number, *args):
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0:
        sys.exit(f'Landlock is not available: {os.strerror(ctypes.get_errno())}')
    return result


def main():
    policy, argv = json.loads(sys.argv[1]), sys.argv[2:]
    version = call(CREATE, None, ctypes.c_size_t(0), ctypes.c_uint32(1))
    rights = (1 << (13 if version < 2 else 14 if version < 3 else 15 if version < 5 else 16)) - 1
    rules = Ruleset(rights, 3 if version >= 4 and not policy['network'] else 0, 3 if version >= 6 else 0)
    size = 8 if version < 4 else 16 if version < 6 else 24
    ruleset = call(CREATE, ctypes.byref(rules), ctypes.c_size_t(size), ctypes.c_uint32(0))

    read = EXECUTE | READ_FILE | READ_DIR
    devices = ['/dev/null', '/dev/zero', '/dev/random', '/dev/urandom']
    for path, allowed in [(p, read) for p in policy['read']] + [(p, rights) for p in policy['write'] + devices]:
        try:
            fd = os.open(path, os.O_PATH | os.O_CLOEXEC)
        except FileNotFoundError:
            continue
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            allowed &= FILE_ONLY
        rule = PathRule(allowed & rights, fd)
        call(ADD_RULE, ctypes.c_int(ruleset), ctypes.c_int(1), ctypes.byref(rule), ctypes.c_uint32(0))
        os.close(fd)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        sys.exit('no_new_privs was refused')
    call(RESTRICT, ctypes.c_int(ruleset), ctypes.c_uint32(0))
    os.execv(argv[0], argv)


main()
