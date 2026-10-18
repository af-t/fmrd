#!/usr/bin/env python3
# Dump offsets of selected struct members from a raw BTF blob.
import argparse
import struct
import sys

KIND_STRUCT, KIND_UNION = 4, 5
KIND_INT, KIND_ARRAY, KIND_ENUM, KIND_FUNC_PROTO = 1, 3, 6, 13
KIND_VAR, KIND_DATASEC = 14, 15
KIND_DECL_TAG, KIND_ENUM64 = 17, 19

TARGETS = {
    "task_struct": ["cred", "real_cred", "stack_canary", "comm"],
    "cred": ["usage", "uid", "euid", "fsuid"],
    "filename": ["name", "uptr", "refcnt", "aname"],
    "nameidata": ["path", "flags"],
}


def parse(data):
    magic, _ver, _flags, hdr_len, type_off, type_len, str_off, str_len = \
        struct.unpack_from("<HBBIIIII", data, 0)
    if magic != 0xEB9F:
        sys.exit("not a raw BTF blob (bad magic)")
    blob = data[hdr_len + type_off:hdr_len + type_off + type_len]
    strings = data[hdr_len + str_off:hdr_len + str_off + str_len]

    def s(off):
        end = strings.find(b"\x00", off)
        return strings[off:end].decode("utf-8", "replace")

    types = [None]
    off = 0
    while off < len(blob):
        name_off, info, size = struct.unpack_from("<III", blob, off)
        off += 12
        kind = (info >> 24) & 0x1F
        kflag = info >> 31
        vlen = info & 0xFFFF
        members = []
        if kind in (KIND_STRUCT, KIND_UNION):
            for _ in range(vlen):
                m_name, _m_type, m_off = struct.unpack_from("<III", blob, off)
                off += 12
                bit_off = (m_off & 0xFFFFFF) if kflag else m_off
                members.append((s(m_name), bit_off // 8))
        elif kind == KIND_INT:
            off += 4
        elif kind == KIND_ARRAY:
            off += 12
        elif kind == KIND_ENUM:
            off += 8 * vlen
        elif kind == KIND_FUNC_PROTO:
            off += 8 * vlen
        elif kind == KIND_VAR:
            off += 4
        elif kind == KIND_DATASEC:
            off += 12 * vlen
        elif kind == KIND_DECL_TAG:
            off += 4
        elif kind == KIND_ENUM64:
            off += 12 * vlen
        types.append((s(name_off), kind, size, members))
    return types


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("btf", help="raw BTF blob, e.g. /sys/kernel/btf/vmlinux")
    args = ap.parse_args()
    with open(args.btf, "rb") as f:
        types = parse(f.read())
    seen = set()
    for _tid, entry in enumerate(types):
        if entry is None:
            continue
        name, kind, size, members = entry
        if name in TARGETS and kind in (KIND_STRUCT, KIND_UNION) and name not in seen:
            seen.add(name)
            wanted = TARGETS[name]
            print(f"struct {name} (size 0x{size:x}):")
            found = dict(members)
            for field in wanted:
                if field in found:
                    print(f"  {field:<12} @ 0x{found[field]:x}")
    if not seen:
        print("none of the target structs found")


if __name__ == "__main__":
    main()
