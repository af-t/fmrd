#!/usr/bin/env python3
"""Device-side TracerPid filter test for fmrd."""

import ctypes
import errno
import os
import re
import signal
import sys
import time

NODE = "/proc/sys/kernel/fmrd_tracer_pids"
DEFAULT = "1,zygote"
UNTRUSTED_UID = 10273
PR_SET_NAME = 15
PR_SET_DUMPABLE = 4
PTRACE_TRACEME = 0
TRACERPID_RE = re.compile(r"^TracerPid:\s*(\d+)$", re.M)

libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
libc.ptrace.restype = ctypes.c_long
libc.prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
libc.prctl.restype = ctypes.c_int
libc.setgid.argtypes = [ctypes.c_uint]
libc.setgid.restype = ctypes.c_int
libc.setuid.argtypes = [ctypes.c_uint]
libc.setuid.restype = ctypes.c_int
libc.getuid.restype = ctypes.c_uint
libc.geteuid.restype = ctypes.c_uint

passed = 0
failed = 0


def fail(message):
    sys.exit("tracer_test: " + message)


def module_loaded():
    try:
        with open("/proc/modules") as handle:
            return any(line.startswith("fmrd ") for line in handle)
    except OSError:
        return False


def read_node():
    with open(NODE) as handle:
        return handle.read().strip()


def write_node(value):
    with open(NODE, "w") as handle:
        handle.write(value + "\n")


def read_tracerpid(pid):
    with open("/proc/%d/status" % pid) as handle:
        text = handle.read()
    match = TRACERPID_RE.search(text)
    if not match:
        raise OSError(errno.ENOENT, "TracerPid not found", pid)
    return int(match.group(1))


def drop_to(uid):
    if libc.setgid(uid) != 0:
        raise OSError(ctypes.get_errno(), "setgid failed")
    if libc.setuid(uid) != 0:
        raise OSError(ctypes.get_errno(), "setuid failed")
    if libc.getuid() != uid or libc.geteuid() != uid:
        raise OSError(errno.EPERM, "uid drop failed")


def set_name(name):
    buf = ctypes.create_string_buffer(name.encode("ascii"))
    if libc.prctl(PR_SET_NAME, ctypes.addressof(buf), 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NAME failed")


def set_dumpable():
    if libc.prctl(PR_SET_DUMPABLE, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_DUMPABLE failed")


def spawn_target(name):
    pid = os.fork()
    if pid == 0:
        try:
            set_name(name)
            if libc.ptrace(PTRACE_TRACEME, 0, None, None) != 0:
                raise OSError(ctypes.get_errno(), "PTRACE_TRACEME failed")
            drop_to(UNTRUSTED_UID)
            set_dumpable()
            os.kill(os.getpid(), signal.SIGSTOP)
            time.sleep(30)
        except BaseException as exc:
            sys.stderr.write("tracer_test: target %s setup failed: %r\n" % (name, exc))
            sys.stderr.flush()
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, os.WUNTRACED)
    if not os.WIFSTOPPED(status):
        fail("target %s did not stop (status=0x%x)" % (name, status))
    return pid


def read_as_untrusted(pid):
    read_fd, write_fd = os.pipe()
    child = os.fork()
    if child == 0:
        os.close(read_fd)
        try:
            drop_to(UNTRUSTED_UID)
            value = read_tracerpid(pid)
            os.write(write_fd, str(value).encode("ascii"))
        except BaseException as exc:
            os.write(write_fd, ("ERR:%s" % exc).encode("ascii", "replace"))
        finally:
            os.close(write_fd)
        os._exit(0)
    os.close(write_fd)
    data = b""
    while True:
        chunk = os.read(read_fd, 64)
        if not chunk:
            break
        data += chunk
    os.close(read_fd)
    os.waitpid(child, 0)
    text = data.decode("ascii", "replace")
    if text.startswith("ERR:"):
        raise RuntimeError("untrusted read of pid %d failed: %s" % (pid, text[4:]))
    if not text:
        raise RuntimeError("untrusted read of pid %d returned no data" % pid)
    try:
        return int(text)
    except ValueError:
        raise RuntimeError("untrusted read of pid %d returned %r" % (pid, text))


def check(description, actual, expected):
    global passed, failed
    if actual == expected:
        print("[PASS] %s: %s" % (description, actual))
        passed += 1
    else:
        print("[FAIL] %s: got %s, expected %s" % (description, actual, expected))
        failed += 1


def main():
    global failed

    if os.geteuid() != 0:
        fail("must run as root")
    if not os.path.exists(NODE):
        fail("%s missing; load fmrd first" % NODE)

    original = read_node()
    print("fmrd loaded: %s" % module_loaded())
    print("node: %s" % original)

    targets = []
    try:
        write_node(DEFAULT)
        normal = spawn_target("tracer-target")
        targets.append(normal)
        zygote = spawn_target("zygote-test")
        targets.append(zygote)

        real_normal = read_tracerpid(normal)
        real_zygote = read_tracerpid(zygote)
        print("targets: normal=%d real=%d, zygote=%d real=%d" % (
            normal, real_normal, zygote, real_zygote))
        if real_normal == 0 or real_zygote == 0:
            fail("targets are not traced")

        try:
            check("default normal visible", read_as_untrusted(normal), real_normal)
            check("default zygote hidden", read_as_untrusted(zygote), 0)

            write_node("zygote")
            check("zygote-only normal visible", read_as_untrusted(normal), real_normal)
            check("zygote-only target hidden", read_as_untrusted(zygote), 0)

            write_node("1")
            check("pid 1 normal visible", read_as_untrusted(normal), real_normal)
            check("pid 1 zygote visible", read_as_untrusted(zygote), real_zygote)

            write_node(str(normal))
            check("selected pid hidden", read_as_untrusted(normal), 0)
            check("unselected zygote visible", read_as_untrusted(zygote), real_zygote)

            write_node("0")
            check("all normal hidden", read_as_untrusted(normal), 0)
            check("all zygote hidden", read_as_untrusted(zygote), 0)
            check("root unaffected by all", read_tracerpid(normal), real_normal)

            write_node("-1")
            check("disabled normal visible", read_as_untrusted(normal), real_normal)
            check("disabled zygote visible", read_as_untrusted(zygote), real_zygote)

            try:
                write_node("foo")
            except OSError as exc:
                check("invalid rejected", exc.errno, errno.EINVAL)
            else:
                check("invalid rejected", "accepted", errno.EINVAL)
            check("invalid keeps disabled", read_node(), "-1")
            check("invalid keeps normal visible", read_as_untrusted(normal), real_normal)

            write_node("1,zygote,%d" % normal)
            check("combined normal hidden", read_as_untrusted(normal), 0)
            check("combined zygote hidden", read_as_untrusted(zygote), 0)
        except RuntimeError as exc:
            print("[FAIL] %s" % exc)
            failed += 1
    finally:
        try:
            write_node(original)
        except OSError as exc:
            print("[WARN] cannot restore node %r: %s" % (original, exc))
        for pid in targets:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            try:
                os.waitpid(pid, 0)
            except OSError:
                pass

    print("Summary: %d passed, %d failed" % (passed, failed))
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
