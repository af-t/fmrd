#!/system/bin/sh
set -eu

KO_DIR=$(dirname "$0")
KO="$KO_DIR/fmrd.ko"
[ -f "$KO" ] || KO="$KO_DIR/../src/fmrd.ko"
KPTR=/proc/sys/kernel/kptr_restrict

valid_addr() {
	[ -n "$1" ] && [ "$1" != "0x0000000000000000" ]
}

[ "$(id -u)" = "0" ] || { echo "must run as root" >&2; exit 1; }
[ -f "$KO" ] || { echo "$KO not found" >&2; exit 1; }

kptr_old=$(cat "$KPTR")
restore_kptr() {
	echo "$kptr_old" > "$KPTR"
}
trap restore_kptr EXIT INT TERM

echo 0 > "$KPTR"
filename_lookup=$(awk '$3 == "filename_lookup" { print "0x" $1; exit }' /proc/kallsyms)
do_filp_open=$(awk '$3 == "do_filp_open" { print "0x" $1; exit }' /proc/kallsyms)
filename_create=$(awk '$3 == "filename_create" { print "0x" $1; exit }' /proc/kallsyms)
lookup_one_qstr_excl=$(awk '$3 == "lookup_one_qstr_excl" { print "0x" $1; exit }' /proc/kallsyms)
complete_walk=$(awk '$3 == "complete_walk" { print "0x" $1; exit }' /proc/kallsyms)
link_path_walk=$(awk '$3 == "link_path_walk" { print "0x" $1; exit }' /proc/kallsyms)
fuse_lookup=$(awk '$3 == "fuse_lookup" { print "0x" $1; exit }' /proc/kallsyms)
fuse_atomic_open=$(awk '$3 == "fuse_atomic_open" { print "0x" $1; exit }' /proc/kallsyms)
proc_pid_status=$(awk '$3 == "proc_pid_status" { print "0x" $1; exit }' /proc/kallsyms)
seq_put_decimal_ull=$(awk '$3 == "seq_put_decimal_ull" { print "0x" $1; exit }' /proc/kallsyms)
vfs_getattr=$(awk '$3 == "vfs_getattr" { print "0x" $1; exit }' /proc/kallsyms)
vfs_getattr_nosec=$(awk '$3 == "vfs_getattr_nosec" { print "0x" $1; exit }' /proc/kallsyms)
inode_permission=$(awk '$3 == "inode_permission" { print "0x" $1; exit }' /proc/kallsyms)
getpriority=$(awk '$3 == "__arm64_sys_getpriority" { print "0x" $1; exit }' /proc/kallsyms)
setpriority=$(awk '$3 == "__arm64_sys_setpriority" { print "0x" $1; exit }' /proc/kallsyms)
ioprio_set=$(awk '$3 == "__arm64_sys_ioprio_set" { print "0x" $1; exit }' /proc/kallsyms)
ioprio_get=$(awk '$3 == "__arm64_sys_ioprio_get" { print "0x" $1; exit }' /proc/kallsyms)
check_kill_permission=$(awk '$3 == "check_kill_permission" { print "0x" $1; exit }' /proc/kallsyms)
getuid=$(awk '$3 == "__arm64_sys_getuid" { print "0x" $1; exit }' /proc/kallsyms)
data_adb_ino=$(stat -c %i /data/adb 2>/dev/null || echo 0)
restore_kptr
trap - EXIT INT TERM

valid_addr "$filename_lookup" || { echo "cannot resolve filename_lookup" >&2; exit 1; }
valid_addr "$getuid" || { echo "cannot resolve __arm64_sys_getuid" >&2; exit 1; }

rmmod fmrd 2>/dev/null || true

set -- "$KO" "filename_lookup_addr=$filename_lookup" "getuid_addr=$getuid"
valid_addr "$do_filp_open" && set -- "$@" "do_filp_open_addr=$do_filp_open"
valid_addr "$filename_create" && set -- "$@" "filename_create_addr=$filename_create"
valid_addr "$lookup_one_qstr_excl" && set -- "$@" "lookup_one_qstr_excl_addr=$lookup_one_qstr_excl"
valid_addr "$complete_walk" && set -- "$@" "complete_walk_addr=$complete_walk"
valid_addr "$link_path_walk" && set -- "$@" "link_path_walk_addr=$link_path_walk"
if valid_addr "$fuse_lookup"; then
	set -- "$@" "fuse_lookup_addr=$fuse_lookup"
else
	echo "warning: fuse_lookup not found; symlink ZWC protection disabled" >&2
fi
if valid_addr "$fuse_atomic_open"; then
	set -- "$@" "fuse_atomic_open_addr=$fuse_atomic_open"
else
	echo "warning: fuse_atomic_open not found; cached FUSE atomic_open guard disabled" >&2
fi
valid_addr "$vfs_getattr" && set -- "$@" "vfs_getattr_addr=$vfs_getattr"
valid_addr "$vfs_getattr_nosec" && set -- "$@" "vfs_getattr_nosec_addr=$vfs_getattr_nosec"
valid_addr "$inode_permission" && set -- "$@" "inode_permission_addr=$inode_permission"
[ "$data_adb_ino" != "0" ] && set -- "$@" "data_adb_ino=$data_adb_ino"
valid_addr "$getpriority" && set -- "$@" "getpriority_addr=$getpriority"
valid_addr "$setpriority" && set -- "$@" "setpriority_addr=$setpriority"
valid_addr "$ioprio_set" && set -- "$@" "ioprio_set_addr=$ioprio_set"
valid_addr "$ioprio_get" && set -- "$@" "ioprio_get_addr=$ioprio_get"
valid_addr "$check_kill_permission" && set -- "$@" "check_kill_permission_addr=$check_kill_permission"
if valid_addr "$proc_pid_status" && valid_addr "$seq_put_decimal_ull"; then
	set -- "$@" "proc_pid_status_addr=$proc_pid_status" \
		"seq_put_decimal_ull_addr=$seq_put_decimal_ull"
else
	echo "warning: tracer hooks disabled (symbols not found)" >&2
fi

btf_offsets=""
if [ -r /sys/kernel/btf/vmlinux ] && command -v python3 >/dev/null 2>&1; then
	btf_offsets=$(python3 -c '
import struct
try:
    data = open("/sys/kernel/btf/vmlinux", "rb").read()
    magic, ver, flags, hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from("<HBBIIIII", data, 0)
    if magic != 0xEB9F: raise SystemExit(0)
    blob = data[hdr_len + type_off:hdr_len + type_off + type_len]
    strings = data[hdr_len + str_off:hdr_len + str_off + str_len]
    def s(o): return strings[o:strings.find(b"\x00", o)].decode("utf-8", "replace")
    off = 0
    out = {}
    while off < len(blob):
        name_off, info, size = struct.unpack_from("<III", blob, off)
        off += 12
        kind, kflag, vlen = (info >> 24) & 0x1F, info >> 31, info & 0xFFFF
        if kind in (4, 5) and s(name_off) in ("nameidata", "cred"):
            sname = s(name_off)
            for _ in range(vlen):
                m_name, _, m_off = struct.unpack_from("<III", blob, off)
                off += 12
                m = s(m_name)
                val = hex((m_off & 0xFFFFFF if kflag else m_off) // 8)
                if sname == "nameidata" and m == "flags":
                    out.setdefault("nameidata_flags_off", val)
                elif sname == "cred" and m in ("uid", "suid", "euid"):
                    out.setdefault("cred_" + m + "_off", val)
            if len(out) == 4:
                break
        elif kind in (4, 5): off += 12 * vlen
        elif kind in (1, 14, 17): off += 4
        elif kind == 3: off += 12
        elif kind in (6, 13): off += 8 * vlen
        elif kind in (15, 19): off += 12 * vlen
    for k, v in out.items():
        print(f"{k}={v}")
except Exception: pass
' 2>/dev/null || true)
fi
if [ -n "${NAMEIDATA_FLAGS_OFF:-}" ]; then
	set -- "$@" "nameidata_flags_off=$NAMEIDATA_FLAGS_OFF"
fi
for kv in $btf_offsets; do
	case "$kv" in
		nameidata_flags_off=*) [ -z "${NAMEIDATA_FLAGS_OFF:-}" ] && set -- "$@" "$kv" ;;
		*) set -- "$@" "$kv" ;;
	esac
done
[ -n "${NAMEIDATA_DENTRY_OFF:-}" ] && set -- "$@" "nameidata_dentry_off=$NAMEIDATA_DENTRY_OFF"

insmod "$@"
echo "fmrd loaded: dynamic ZWT + /data/adb + devpts + task visibility + TracerPid isolation active"
