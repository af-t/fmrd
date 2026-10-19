import ctypes
import os
import sys

SYS_setgid = 144
SYS_setuid = 146
APP_UID = 10273

CANDIDATE_DIRS = [
    "/data/data/com.eltavine.duckdetector",
    "/data/user/0/com.eltavine.duckdetector",
    "/sdcard/Android/data/com.eltavine.duckdetector",
]

if os.getuid() != 0:
    sys.exit("Must run as root (needs chown & uid drop)")

target_dir = None
for d in CANDIDATE_DIRS:
    if os.path.isdir(d):
        target_dir = d
        break

if not target_dir:
    sys.exit("Duck Detector directory not found at: " + ", ".join(CANDIDATE_DIRS))

test_file = os.path.join(target_dir, "test file with space.txt")

try:
    with open(test_file, "w") as f:
        f.write("FMRD_SPACE_TEST\n")
    os.chown(test_file, APP_UID, APP_UID)
    os.chmod(test_file, 0o666)
except Exception as e:
    sys.exit("Failed to create test file at %s: %s" % (test_file, e))

print("Created test file: %s" % test_file)

pid = os.fork()
if pid == 0:
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall(SYS_setgid, APP_UID)
    libc.syscall(SYS_setuid, APP_UID)

    try:
        with open(test_file, "r") as f:
            content = f.read()
        print("[SUCCESS] UID %d read the file! (content: %s)" % (APP_UID, content.strip()))
    except OSError as err:
        print("[BUG REPRODUCED!] UID %d failed to open file: errno=%d (%s)" % (APP_UID, err.errno, err.strerror))
        print("-> File exists on disk, but the old kprobe returned -ENOENT because of the space!")

    os._exit(0)

os.waitpid(pid, 0)

try:
    os.remove(test_file)
except OSError:
    pass
