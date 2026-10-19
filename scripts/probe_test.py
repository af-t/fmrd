#!/usr/bin/env python3
"""
Automated probe test suite for fmrd LKM.
Tests all detection vectors, oracle leaks, traversal tricks, and false positive checks.
Run directly in Termux as untrusted user (UID >= 10000).
"""
import os
import sys
import errno
import shutil

RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
RESET = "\033[0m"

passed = 0
failed = 0

def check(description, func, expected_errno=None, should_succeed=False):
    global passed, failed
    try:
        func()
        if should_succeed:
            print(f"[{GREEN}PASS{RESET}] {description}")
            passed += 1
        else:
            print(f"[{RED}FAIL{RESET}] {description} (unexpected success, expected errno {expected_errno})")
            failed += 1
    except OSError as e:
        actual_errno = e.errno
        if should_succeed:
            print(f"[{RED}FAIL{RESET}] {description} (failed with errno {actual_errno}: {os.strerror(actual_errno)})")
            failed += 1
        elif expected_errno is not None and actual_errno == expected_errno:
            print(f"[{GREEN}PASS{RESET}] {description} (errno {actual_errno}: {os.strerror(actual_errno)})")
            passed += 1
        else:
            print(f"[{RED}FAIL{RESET}] {description} (got errno {actual_errno}: {os.strerror(actual_errno)}, expected {expected_errno})")
            failed += 1
    except Exception as e:
        print(f"[{RED}FAIL{RESET}] {description} (unexpected exception: {e})")
        failed += 1

print(f"{YELLOW}=== Starting fmrd Probe Test Suite (UID {os.getuid()}) ==={RESET}\n")

# 1. Absolute & Normalized lookups on /data/adb (must return ENOENT)
print(f"{YELLOW}--- 1. Read / Stat Isolation ---{RESET}")
check("stat('/data/adb')", lambda: os.stat("/data/adb"), errno.ENOENT)
check("stat('/data/./adb')", lambda: os.stat("/data/./adb"), errno.ENOENT)
check("stat('/data/././adb')", lambda: os.stat("/data/././adb"), errno.ENOENT)
check("stat('/data/data/../adb')", lambda: os.stat("/data/data/../adb"), errno.ENOENT)
check("stat('/data/adb/foo')", lambda: os.stat("/data/adb/foo"), errno.ENOENT)
check("open('/data/adb')", lambda: os.open("/data/adb", os.O_RDONLY), errno.ENOENT)
check("open('/data/./adb')", lambda: os.open("/data/./adb", os.O_RDONLY), errno.ENOENT)
check("open('/data/data/../adb')", lambda: os.open("/data/data/../adb", os.O_RDONLY), errno.ENOENT)

# 2. Directory Creation (/data/adb must be EACCES; subpaths must be ENOENT)
print(f"\n{YELLOW}--- 2. Directory Creation (mkdir / touch) Oracle Defense ---{RESET}")
check("mkdir('/data/adb')", lambda: os.mkdir("/data/adb"), errno.EACCES)
check("mkdir('/data/./adb')", lambda: os.mkdir("/data/./adb"), errno.EACCES)
check("mkdir('/data/././adb')", lambda: os.mkdir("/data/././adb"), errno.EACCES)
check("mkdir('/data/data/../adb')", lambda: os.mkdir("/data/data/../adb"), errno.EACCES)
check("mkdir('/data/adb/foo')", lambda: os.mkdir("/data/adb/foo"), errno.ENOENT)
check("mkdir('/data/./adb/foo')", lambda: os.mkdir("/data/./adb/foo"), errno.ENOENT)
check("touch('/data/adb')", lambda: os.close(os.open("/data/adb", os.O_WRONLY | os.O_CREAT, 0o666)), errno.EACCES)
check("touch('/data/./adb')", lambda: os.close(os.open("/data/./adb", os.O_WRONLY | os.O_CREAT, 0o666)), errno.EACCES)
check("touch('/data/adb/foo')", lambda: os.close(os.open("/data/adb/foo", os.O_WRONLY | os.O_CREAT, 0o666)), errno.ENOENT)

# 3. Directory Removal (rmdir must return ENOENT, not EACCES)
print(f"\n{YELLOW}--- 3. Directory Deletion (rmdir) Oracle Defense ---{RESET}")
check("rmdir('/data/adb')", lambda: os.rmdir("/data/adb"), errno.ENOENT)
check("rmdir('/data/./adb')", lambda: os.rmdir("/data/./adb"), errno.ENOENT)
check("rmdir('/data/data/../adb')", lambda: os.rmdir("/data/data/../adb"), errno.ENOENT)

# 4. Traversal from inside /data (if accessible)
print(f"\n{YELLOW}--- 4. Relative Traversal in /data ---{RESET}")
orig_cwd = os.getcwd()
try:
    os.chdir("/data")
    check("chdir(/data) -> stat('adb')", lambda: os.stat("adb"), errno.ENOENT)
    check("chdir(/data) -> stat('./adb/.')", lambda: os.stat("./adb/."), errno.ENOENT)
    check("chdir(/data) -> stat('adb/foo')", lambda: os.stat("adb/foo"), errno.ENOENT)
    check("chdir(/data) -> mkdir('adb')", lambda: os.mkdir("adb"), errno.EACCES)
    check("chdir(/data) -> mkdir('./adb')", lambda: os.mkdir("./adb"), errno.EACCES)
    check("chdir(/data) -> rmdir('adb')", lambda: os.rmdir("adb"), errno.ENOENT)
    check("chdir(/data) -> touch('adb')", lambda: os.close(os.open("adb", os.O_WRONLY | os.O_CREAT, 0o666)), errno.EACCES)
except PermissionError:
    print(f"[{YELLOW}SKIP{RESET}] Cannot chdir into /data from this process context")
finally:
    os.chdir(orig_cwd)

# 5. Legitimate App Folders in $HOME (must succeed with zero interference)
print(f"\n{YELLOW}--- 5. False Positive Checks in $HOME ---{RESET}")
home = os.path.expanduser("~")
test_home_adb = os.path.join(home, "test_adb_dir")
test_home_data = os.path.join(home, "data")
test_home_data_adb = os.path.join(test_home_data, "adb")

def test_home_creation():
    shutil.rmtree(test_home_adb, ignore_errors=True)
    shutil.rmtree(test_home_data, ignore_errors=True)
    os.makedirs(os.path.join(test_home_adb, "foo", "bar"), exist_ok=True)
    with open(os.path.join(test_home_adb, "foo", "test.txt"), "w") as f:
        f.write("hello")
    os.makedirs(test_home_data_adb, exist_ok=True)
    with open(os.path.join(test_home_data_adb, "file.txt"), "w") as f:
        f.write("data_adb")
    shutil.rmtree(test_home_adb)
    shutil.rmtree(test_home_data)

check("Create & delete ~/adb and ~/data/adb structures", test_home_creation, should_succeed=True)

# 6. Legitimate App Folders in /sdcard
print(f"\n{YELLOW}--- 6. False Positive Checks in /sdcard ---{RESET}")
sdcard = "/sdcard"
test_sd_adb = os.path.join(sdcard, "test_adb_dir")
test_sd_data = os.path.join(sdcard, "test_data_dir")
test_sd_data_adb = os.path.join(test_sd_data, "adb")

def test_sdcard_creation():
    shutil.rmtree(test_sd_adb, ignore_errors=True)
    shutil.rmtree(test_sd_data, ignore_errors=True)
    os.makedirs(os.path.join(test_sd_adb, "nested"), exist_ok=True)
    os.makedirs(test_sd_data_adb, exist_ok=True)
    shutil.rmtree(test_sd_adb)
    shutil.rmtree(test_sd_data)

if os.path.exists(sdcard):
    check("Create & delete /sdcard/adb and /sdcard/data/adb", test_sdcard_creation, should_succeed=True)
else:
    print(f"[{YELLOW}SKIP{RESET}] /sdcard does not exist")

# 7. ZWC Traversal Bypass Check
print(f"\n{YELLOW}--- 7. Dynamic ZWT Scoping ---{RESET}")
zwc_path = "/sdcard/Android/data/com.termux/../com.termux\u200b"
check(f"ZWC lookup ('{zwc_path}')", lambda: os.stat(zwc_path), errno.ENOENT)

print(f"\n{YELLOW}========================================{RESET}")
print(f"Summary: {GREEN}{passed} passed{RESET}, {RED if failed else GREEN}{failed} failed{RESET}")
print(f"{YELLOW}========================================{RESET}")
sys.exit(0 if failed == 0 else 1)
