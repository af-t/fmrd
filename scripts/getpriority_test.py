import ctypes
import os
import sys
import time

SYS_getpriority = 141
SYS_getuid = 174
SYS_setgid = 144
SYS_setuid = 146
PRIO_USER = 2
CALLER_UID = 10273
TARGET_UID = 10298

libc = ctypes.CDLL(None, use_errno=True)
libc.syscall.restype = ctypes.c_long


def raw(nr, *args):
    ctypes.set_errno(0)
    value = libc.syscall(nr, *args)
    return value, ctypes.get_errno()


def die(message):
    sys.exit("gp_test: " + message)


def drop_to(uid):
    value, error = raw(SYS_setgid, uid)
    if value != 0:
        die("setgid(%d) errno=%d (must run as root)" % (uid, error))
    value, error = raw(SYS_setuid, uid)
    if value != 0:
        die("setuid(%d) errno=%d (must run as root)" % (uid, error))
    value, _ = raw(SYS_getuid)
    if value != uid:
        die("uid is %d after drop" % value)


def module_loaded():
    try:
        with open("/proc/modules") as handle:
            return any(line.startswith("fmrd ") for line in handle)
    except OSError:
        return False


child = os.fork()
if child == 0:
    drop_to(TARGET_UID)
    time.sleep(15)
    os._exit(0)

drop_to(CALLER_UID)
time.sleep(1.0)

print("fmrd loaded: %s" % module_loaded())
print("caller uid=%d, target child uid=%d pid=%d" % (
    raw(SYS_getuid)[0], TARGET_UID, child))
value, error = raw(SYS_getpriority, PRIO_USER, TARGET_UID)
print("foreign query who=%d -> value=%d errno=%d %s" % (
    TARGET_UID, value, error,
    "SUPPRESSED" if value == -1 and error == 3 else "visible"))
value, error = raw(SYS_getpriority, PRIO_USER, CALLER_UID)
print("self    query who=%d -> value=%d errno=%d %s" % (
    CALLER_UID, value, error, "visible" if value >= 1 else "suppressed"))
os._exit(0)
