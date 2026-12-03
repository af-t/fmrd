# fmrd - Fix My Root Detection

An arm64 GKI (Android 16, kernel 6.12) loadable kernel module that closes the
leaks root-hiding detection apps rely on. Loaded as device root, it answers
detection probes from untrusted apps (UID >= 10000) the way a clean, unrooted
device would, while UIDs below 10000 (system, root) pass through untouched.

## What it does

Hiding root still leaves kernel-level traces that detector apps probe for. The
module attaches kprobes to a handful of filesystem and syscall paths and makes
those traces invisible to untrusted callers, with no package whitelist and no
per-app configuration.

## Leaks fixed today

- **FUSE package path isolation:** lookups under
  `Android/data|obb|media/<pkg>` return `-ENOENT` instead of `-EACCES` when
  any segment up through `<pkg>` carries zero-width or non-ASCII bytes. Blocks
  the Unicode-ZWC `EACCES` vs `ENOENT` oracle and directory-level FUSE bypasses.
  `/data/data/<pkg>` and `/data/user/<n>/<pkg>` are not filtered: Android 16
  isolates app data with per-app mountpoints, and the ZWC ambiguity is
  FUSE-specific.
- **`/data/adb` residue isolation:** read, create, traversal, and getattr on
  `/data/adb` are intercepted across `filename_lookup`, `do_filp_open`,
  `filename_create`, `lookup_one_qstr_excl`, `complete_walk`,
  `inode_permission`, and `vfs_getattr`. Untrusted reads return `-ENOENT` and
  exact creates return `-EACCES`, which also removes the SELinux audit AVC
  denial leak.
- **Devpts root PTY spoofing:** `getattr` on root-owned devpts PTYs reports
  uid/gid 1000 to untrusted callers, hiding the "found root PTY" signal and its
  AVC leak.
- **Task visibility:** `getpriority(PRIO_USER, <uid>)`,
  `setpriority(PRIO_USER, <uid>)`, `ioprio_get(IOPRIO_WHO_USER, <uid>)`, and
  `ioprio_set(IOPRIO_WHO_USER, <uid>)` for a foreign app-range uid return
  `-ESRCH`, and `kill(pid, 0)` probing on foreign non-init processes returns
  `-ESRCH` instead of `-EPERM`, so hidden apps are not revealed through
  cross-UID task visibility checks.
- **TracerPid isolation:** `/proc/<pid>/status` reports `TracerPid: 0` to
  untrusted readers for selected processes. Defaults to PID 1 and `zygote*`.
  Configure with `/proc/sys/kernel/fmrd_tracer_pids`: `0` selects all
  processes, a negative value disables filtering, and a comma-separated list
  of PIDs or `zygote` selects targets.

## Verification

With the module loaded, run as device root:

```sh
python3 scripts/tracer_test.py
```

The script starts traced helper processes, checks default `1,zygote`,
zygote-only, explicit PID, `0`, `-1`, combined, and invalid writes, then
restores the previous node value.
