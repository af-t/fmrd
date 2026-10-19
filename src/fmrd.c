// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/module.h>
#include <linux/resource.h>
#include <linux/stat.h>
#include <linux/string.h>

#define UNTRUSTED_UID_MIN 10000
#define KERNEL_PTR_MIN 0xffff000000000000UL
#define SPOOFED_DEV_UID 1000
#define SPOOFED_DEV_GID 1000
#define SANITIZED_PATH_MAX 256
#define RAW_PATH_SCAN_MAX 4096
#define MAX_PATH_COMPONENTS 128

struct open_flags {
    int open_flag;
};

enum blocked_type {
    NOT_BLOCKED = 0,
    BLOCKED_EXACT_DATA_ADB = 1,
    BLOCKED_SUBPATH_OR_ZWC = 2,
};

static unsigned long filename_lookup_addr;
static unsigned long do_filp_open_addr;
static unsigned long vfs_getattr_addr;
static unsigned long vfs_getattr_nosec_addr;
static unsigned long getpriority_addr;
static unsigned long getuid_addr;
static unsigned long inode_permission_addr;
static unsigned long filename_create_addr;
static unsigned long lookup_one_qstr_excl_addr;
static unsigned long complete_walk_addr;
static unsigned long data_adb_ino;
static unsigned long nameidata_dentry_off = 8;
static unsigned long nameidata_flags_off = 0x38;

module_param(filename_lookup_addr, ulong, 0000);
module_param(do_filp_open_addr, ulong, 0000);
module_param(vfs_getattr_addr, ulong, 0000);
module_param(vfs_getattr_nosec_addr, ulong, 0000);
module_param(getpriority_addr, ulong, 0000);
module_param(getuid_addr, ulong, 0000);
module_param(inode_permission_addr, ulong, 0000);
module_param(filename_create_addr, ulong, 0000);
module_param(lookup_one_qstr_excl_addr, ulong, 0000);
module_param(complete_walk_addr, ulong, 0000);
module_param(data_adb_ino, ulong, 0000);
module_param(nameidata_dentry_off, ulong, 0000);
module_param(nameidata_flags_off, ulong, 0000);

/* KCFI requires exact prototype match; regs->pc jumps straight into these. */
static noinline __nocfi int stub_filename_lookup(int dfd, struct filename* name, unsigned int flags,
                                                 struct path* path, struct path* root) {
    return -ENOENT;
}

static noinline __nocfi struct file* stub_do_filp_open(int dfd, struct filename* pathname,
                                                       const struct open_flags* op) {
    return ERR_PTR(-ENOENT);
}

static noinline __nocfi struct dentry* stub_filename_create(int dfd, struct filename* name,
                                                            struct path* path,
                                                            unsigned int lookup_flags) {
    return ERR_PTR(-EACCES);
}

static noinline __nocfi struct dentry* stub_filename_create_enoent(int dfd, struct filename* name,
                                                                   struct path* path,
                                                                   unsigned int lookup_flags) {
    return ERR_PTR(-ENOENT);
}

static noinline __nocfi struct dentry* stub_lookup_one_qstr_excl(const struct qstr* name,
                                                                 struct dentry* base,
                                                                 unsigned int flags) {
    return ERR_PTR(-EACCES);
}

static noinline __nocfi struct dentry* stub_lookup_one_qstr_excl_enoent(const struct qstr* name,
                                                                        struct dentry* base,
                                                                        unsigned int flags) {
    return ERR_PTR(-ENOENT);
}

static noinline __nocfi int stub_inode_permission(struct mnt_idmap* idmap, struct inode* inode,
                                                  int mask) {
    return -ENOENT;
}

static noinline __nocfi int stub_inode_permission_eacces(struct mnt_idmap* idmap,
                                                         struct inode* inode, int mask) {
    return -EACCES;
}

static noinline __nocfi int stub_complete_walk_eacces(void* nd) { return -EACCES; }

static noinline __nocfi int stub_complete_walk_enoent(void* nd) { return -ENOENT; }

static noinline __nocfi int stub_vfs_getattr(const struct path* path, struct kstat* stat,
                                             u32 request_mask, unsigned int query_flags) {
    return 0;
}

static noinline __nocfi int stub_vfs_getattr_enoent(const struct path* path, struct kstat* stat,
                                                    u32 request_mask, unsigned int query_flags) {
    return -ENOENT;
}

static noinline __nocfi long stub_getpriority(const struct pt_regs* regs) { return -ESRCH; }

static bool path_has_non_ascii_or_control(const char* raw) {
    size_t i;

    for (i = 0; i < RAW_PATH_SCAN_MAX && raw[i]; i++) {
        unsigned char c = (unsigned char)raw[i];

        if (c < 0x20 || c > 0x7E) return true;
    }
    return false;
}

struct path_component {
    unsigned short offset;
    unsigned short length;
    unsigned short raw_offset;
    unsigned short raw_length;
};

static bool component_eq(const char* path, const struct path_component* c, const char* lit,
                         bool case_insensitive) {
    size_t i;
    size_t lit_len = strlen(lit);

    if (c->length != lit_len) return false;
    for (i = 0; i < lit_len; i++) {
        char a = path[c->offset + i];

        if (case_insensitive && a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (a != lit[i]) return false;
    }
    return true;
}

static bool component_digits(const char* path, const struct path_component* c) {
    size_t i;

    if (!c->length) return false;
    for (i = 0; i < c->length; i++) {
        char a = path[c->offset + i];

        if (a < '0' || a > '9') return false;
    }
    return true;
}

static bool component_has_zwc(const char* start, size_t len) {
    size_t i;

    if (!start || !len) return false;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)start[i];

        if (c <= 0x20 || c > 0x7E) return true;
    }
    return false;
}

static bool str_contains_adb(const char* s) {
    size_t i;

    for (i = 0; i < RAW_PATH_SCAN_MAX - 3 && s[i]; i++) {
        if (!s[i + 1] || !s[i + 2]) break;

        if ((s[i] == 'a' || s[i] == 'A') && (s[i + 1] == 'd' || s[i + 1] == 'D') &&
            (s[i + 2] == 'b' || s[i + 2] == 'B')) {
            if ((i == 0 || s[i - 1] == '/') &&
                (s[i + 3] == '\0' || s[i + 3] == '/' || (unsigned char)s[i + 3] <= 0x20 ||
                 (unsigned char)s[i + 3] > 0x7E))
                return true;
        }
    }
    return false;
}

static int parse_path_components(const char* raw_path, char* path, struct path_component* comps,
                                 int max_comps, bool* saw_root_data_adb) {
    const char* p = raw_path;
    size_t di = 0;
    int n = 0;

    if (saw_root_data_adb) *saw_root_data_adb = false;

    if (!raw_path || !raw_path[0]) return 0;

    while (*p) {
        const char* raw_start;
        size_t raw_len;
        size_t comp_start_di;
        size_t i;

        while (*p == '/') p++;
        if (!*p) break;

        raw_start = p;
        while (*p && *p != '/') p++;
        raw_len = (size_t)(p - raw_start);

        if (raw_len == 1 && raw_start[0] == '.') continue;
        if (raw_len == 2 && raw_start[0] == '.' && raw_start[1] == '.') {
            if (n > 0) {
                n--;
                di = comps[n].offset;
                path[di] = '\0';
            }
            continue;
        }

        if (n >= max_comps) return n;

        comp_start_di = di;
        for (i = 0; i < raw_len; i++) {
            unsigned char c = (unsigned char)raw_start[i];

            if (c < 0x20 || c > 0x7E) continue;
            if (di + 1 >= SANITIZED_PATH_MAX) break;
            path[di++] = (char)c;
        }
        path[di] = '\0';

        comps[n].offset = (unsigned short)comp_start_di;
        comps[n].length = (unsigned short)(di - comp_start_di);
        comps[n].raw_offset = (unsigned short)(raw_start - raw_path);
        comps[n].raw_length = (unsigned short)raw_len;

        /* Track /data/adb before any trailing '..' can collapse it */
        if (raw_path[0] == '/' && n == 1 && saw_root_data_adb) {
            if (component_eq(path, &comps[0], "data", false) &&
                component_eq(path, &comps[1], "adb", true))
                *saw_root_data_adb = true;
        }

        n++;
    }

    if (raw_path[0] == '/' && n >= 2 && saw_root_data_adb) {
        if (component_eq(path, &comps[0], "data", false) &&
            component_eq(path, &comps[1], "adb", true))
            *saw_root_data_adb = true;
    }

    return n;
}

static enum blocked_type get_blocked_type_for_untrusted(const char* raw_path) {
    char path[SANITIZED_PATH_MAX];
    struct path_component comps[MAX_PATH_COMPONENTS];
    bool saw_root_data_adb = false;
    int n;
    int i;
    bool has_zwc;

    if (!raw_path || !raw_path[0]) return NOT_BLOCKED;

    has_zwc = path_has_non_ascii_or_control(raw_path);
    if (!has_zwc && !str_contains_adb(raw_path)) return NOT_BLOCKED;

    n = parse_path_components(raw_path, path, comps, MAX_PATH_COMPONENTS, &saw_root_data_adb);
    if (n <= 0) return NOT_BLOCKED;

    /* Untrusted apps must never observe /data/adb (anchored at root). */
    if (raw_path[0] == '/' && n >= 2 && component_eq(path, &comps[0], "data", false) &&
        component_eq(path, &comps[1], "adb", true)) {
        if (n == 2) return BLOCKED_EXACT_DATA_ADB;
        return BLOCKED_SUBPATH_OR_ZWC;
    }

    if (saw_root_data_adb) return BLOCKED_SUBPATH_OR_ZWC;

    if (!has_zwc) return NOT_BLOCKED;

    for (i = 0; i < n; i++) {
        int start_idx = -1;
        int max_idx = -1;

        if (component_eq(path, &comps[i], "android", true) && i + 1 < n &&
            (component_eq(path, &comps[i + 1], "data", true) ||
             component_eq(path, &comps[i + 1], "obb", true) ||
             component_eq(path, &comps[i + 1], "media", true))) {
            start_idx = i;
            max_idx = (i + 2 < n) ? i + 2 : n - 1;
        } else if (component_eq(path, &comps[i], "data", false) && i + 1 < n &&
                   component_eq(path, &comps[i + 1], "data", false)) {
            start_idx = i;
            max_idx = (i + 2 < n) ? i + 2 : n - 1;
        } else if (component_eq(path, &comps[i], "data", false) && i + 2 < n &&
                   component_eq(path, &comps[i + 1], "user", false) &&
                   component_digits(path, &comps[i + 2])) {
            start_idx = i;
            max_idx = (i + 3 < n) ? i + 3 : n - 1;
        }

        if (start_idx >= 0) {
            int k;

            for (k = start_idx; k <= max_idx; k++) {
                if (component_has_zwc(raw_path + comps[k].raw_offset, comps[k].raw_length))
                    return BLOCKED_SUBPATH_OR_ZWC;
            }
        }
    }

    return NOT_BLOCKED;
}

/* Calls __arm64_sys_getuid so task_struct/cred offsets never enter this module. */
static noinline __nocfi unsigned int kernel_getuid(const struct pt_regs* regs) {
    long (*fn)(const struct pt_regs*) = (void*)getuid_addr;

    return (unsigned int)fn(regs);
}

static enum blocked_type name_get_blocked_type(const struct filename* name,
                                               const struct pt_regs* regs) {
    if (!name || IS_ERR(name) || !name->name || !name->name[0]) return NOT_BLOCKED;

    /* Ultra-fast path: if path has no ZWC and does not touch 'adb', exit without getuid */
    if (!path_has_non_ascii_or_control(name->name) && !str_contains_adb(name->name))
        return NOT_BLOCKED;

    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return NOT_BLOCKED;

    return get_blocked_type_for_untrusted(name->name);
}

static bool name_is_blocked(const struct filename* name, const struct pt_regs* regs) {
    return name_get_blocked_type(name, regs) != NOT_BLOCKED;
}

static int hijack_call(struct pt_regs* regs, unsigned long stub) {
    regs->pc = stub;
    regs->pstate &= ~PSR_BTYPE_MASK;
    return 1;
}

static int pre_filename_lookup(struct kprobe* p, struct pt_regs* regs) {
    if (name_is_blocked((struct filename*)regs->regs[1], regs))
        return hijack_call(regs, (unsigned long)stub_filename_lookup);
    return 0;
}

static int pre_do_filp_open(struct kprobe* p, struct pt_regs* regs) {
    enum blocked_type btype = name_get_blocked_type((struct filename*)regs->regs[1], regs);

    if (btype != NOT_BLOCKED) {
        const struct open_flags* op = (const struct open_flags*)regs->regs[2];

        if (btype == BLOCKED_EXACT_DATA_ADB && op && (op->open_flag & O_CREAT))
            return hijack_call(regs, (unsigned long)stub_filename_create);
        return hijack_call(regs, (unsigned long)stub_do_filp_open);
    }
    return 0;
}

static noinline __nocfi int call_getattr_nosec(const struct path* path, struct kstat* stat,
                                               u32 request_mask, unsigned int query_flags) {
    int (*fn)(const struct path*, struct kstat*, u32, unsigned int) = (void*)vfs_getattr_nosec_addr;

    return fn(path, stat, request_mask, query_flags);
}

static bool is_data_root_dentry(struct dentry* base) {
    struct super_block* sb;
    struct dentry* parent;

    if (!base || IS_ERR(base)) return false;

    sb = base->d_sb;
    if (!sb || IS_ERR(sb)) return false;

    if (sb->s_magic != F2FS_SUPER_MAGIC && sb->s_magic != EXT4_SUPER_MAGIC) return false;

    /* Case 1: base is the root of mounted filesystem (e.g. /data mount root "/") */
    if (base->d_parent == base) return true;

    /* Case 2: base is named "data" whose parent is mount root */
    parent = base->d_parent;
    if (parent && parent->d_parent == parent && base->d_name.len == 4 &&
        ((base->d_name.name[0] | 0x20) == 'd') && ((base->d_name.name[1] | 0x20) == 'a') &&
        ((base->d_name.name[2] | 0x20) == 't') && ((base->d_name.name[3] | 0x20) == 'a'))
        return true;

    return false;
}

static bool is_data_adb_path(const struct path* path) {
    struct dentry* dentry;

    if (!path || IS_ERR(path)) return false;

    dentry = path->dentry;
    if (!dentry || IS_ERR(dentry)) return false;

    if (dentry->d_name.len != 3 || ((dentry->d_name.name[0] | 0x20) != 'a') ||
        ((dentry->d_name.name[1] | 0x20) != 'd') || ((dentry->d_name.name[2] | 0x20) != 'b'))
        return false;

    if (is_data_root_dentry(dentry->d_parent)) {
        if (dentry->d_inode && !data_adb_ino) data_adb_ino = dentry->d_inode->i_ino;
        return true;
    }

    return false;
}

static int pre_vfs_getattr(struct kprobe* p, struct pt_regs* regs) {
    const struct path* path = (const struct path*)regs->regs[0];
    struct kstat* stat = (struct kstat*)regs->regs[1];
    u32 request_mask = (u32)regs->regs[2];
    unsigned int query_flags = (unsigned int)regs->regs[3];
    struct dentry* dentry;
    struct super_block* sb;
    struct inode* inode;
    unsigned int uid;

    if (!path || IS_ERR(path)) return 0;

    /* Untrusted callers must never stat /data/adb (kills AVC denial leak). */
    if (is_data_adb_path(path)) {
        uid = kernel_getuid(regs);
        if (uid >= UNTRUSTED_UID_MIN)
            return hijack_call(regs, (unsigned long)stub_vfs_getattr_enoent);
        return 0;
    }

    if (!vfs_getattr_nosec_addr) return 0;

    dentry = path->dentry;
    if (!dentry || IS_ERR(dentry)) return 0;

    sb = dentry->d_sb;
    if (!sb || IS_ERR(sb) || sb->s_magic != DEVPTS_SUPER_MAGIC) return 0;

    inode = d_backing_inode(dentry);
    if (!inode || IS_ERR(inode)) return 0;

    if (inode->i_uid.val != 0 && inode->i_gid.val != 0) return 0;

    uid = kernel_getuid(regs);
    if (uid < UNTRUSTED_UID_MIN) return 0;

    if (call_getattr_nosec(path, stat, request_mask, query_flags)) return 0;

    if (stat->uid.val == 0) stat->uid.val = SPOOFED_DEV_UID;
    if (stat->gid.val == 0) stat->gid.val = SPOOFED_DEV_GID;

    return hijack_call(regs, (unsigned long)stub_vfs_getattr);
}

/* Foreign uids must not expose their live tasks through PRIO_USER queries. */
static int pre_getpriority(struct kprobe* p, struct pt_regs* regs) {
    const struct pt_regs* in = (const struct pt_regs*)regs->regs[0];
    int which;
    int who;
    unsigned int uid;

    if ((unsigned long)in < KERNEL_PTR_MIN) return 0;

    which = (int)in->regs[0];
    who = (int)in->regs[1];

    if (which != PRIO_USER || who < UNTRUSTED_UID_MIN) return 0;

    uid = kernel_getuid(regs);
    if (uid < UNTRUSTED_UID_MIN || who == (int)uid || ((unsigned int)who % 100000 == uid % 100000))
        return 0;

    return hijack_call(regs, (unsigned long)stub_getpriority);
}

static int pre_filename_create(struct kprobe* p, struct pt_regs* regs) {
    enum blocked_type btype = name_get_blocked_type((struct filename*)regs->regs[1], regs);

    if (btype != NOT_BLOCKED) {
        if (btype == BLOCKED_EXACT_DATA_ADB)
            return hijack_call(regs, (unsigned long)stub_filename_create);
        return hijack_call(regs, (unsigned long)stub_filename_create_enoent);
    }
    return 0;
}

static int pre_inode_permission(struct kprobe* p, struct pt_regs* regs) {
    struct inode* inode;

    if (!data_adb_ino) return 0;

    inode = (struct inode*)regs->regs[1];
    if (!inode || IS_ERR(inode)) return 0;

    if (inode->i_ino != data_adb_ino) return 0;

    if (!inode->i_sb ||
        (inode->i_sb->s_magic != F2FS_SUPER_MAGIC && inode->i_sb->s_magic != EXT4_SUPER_MAGIC))
        return 0;

    if (kernel_getuid(regs) >= UNTRUSTED_UID_MIN) {
        int mask = (int)regs->regs[2];

        if (mask & 0x00000002) /* MAY_WRITE */
            return hijack_call(regs, (unsigned long)stub_inode_permission_eacces);
        return hijack_call(regs, (unsigned long)stub_inode_permission);
    }

    return 0;
}

#ifndef LOOKUP_CREATE
#define LOOKUP_CREATE 0x0200
#endif

static int pre_lookup_one_qstr_excl(struct kprobe* p, struct pt_regs* regs) {
    const struct qstr* name = (const struct qstr*)regs->regs[0];
    struct dentry* base = (struct dentry*)regs->regs[1];
    unsigned int flags = (unsigned int)regs->regs[2];

    if (!name || IS_ERR(name) || !name->name || !base || IS_ERR(base)) return 0;

    if (name->len == 3 && ((name->name[0] | 0x20) == 'a') && ((name->name[1] | 0x20) == 'd') &&
        ((name->name[2] | 0x20) == 'b')) {
        if (is_data_root_dentry(base) && kernel_getuid(regs) >= UNTRUSTED_UID_MIN) {
            if (flags & LOOKUP_CREATE)
                return hijack_call(regs, (unsigned long)stub_lookup_one_qstr_excl);
            return hijack_call(regs, (unsigned long)stub_lookup_one_qstr_excl_enoent);
        }
    }

    return 0;
}

static int pre_complete_walk(struct kprobe* p, struct pt_regs* regs) {
    void* nd = (void*)regs->regs[0];
    struct dentry* dentry;
    unsigned int flags;

    if (!nd || (unsigned long)nd < KERNEL_PTR_MIN) return 0;

    dentry = *(struct dentry**)((char*)nd + nameidata_dentry_off);
    if (!dentry || IS_ERR(dentry)) return 0;

    if (dentry->d_name.len != 3 || ((dentry->d_name.name[0] | 0x20) != 'a') ||
        ((dentry->d_name.name[1] | 0x20) != 'd') || ((dentry->d_name.name[2] | 0x20) != 'b'))
        return 0;

    if (!is_data_root_dentry(dentry->d_parent)) return 0;

    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return 0;

    flags = *(unsigned int*)((char*)nd + nameidata_flags_off);
    if (flags & LOOKUP_CREATE) return hijack_call(regs, (unsigned long)stub_complete_walk_eacces);
    return hijack_call(regs, (unsigned long)stub_complete_walk_enoent);
}

static struct kprobe kp_filename_lookup = {
    .pre_handler = pre_filename_lookup,
};

static struct kprobe kp_do_filp_open = {
    .pre_handler = pre_do_filp_open,
};

static struct kprobe kp_filename_create = {
    .pre_handler = pre_filename_create,
};

static struct kprobe kp_lookup_one_qstr_excl = {
    .pre_handler = pre_lookup_one_qstr_excl,
};

static struct kprobe kp_complete_walk = {
    .pre_handler = pre_complete_walk,
};

static struct kprobe kp_vfs_getattr = {
    .pre_handler = pre_vfs_getattr,
};

static struct kprobe kp_inode_permission = {
    .pre_handler = pre_inode_permission,
};

static struct kprobe kp_getpriority = {
    .pre_handler = pre_getpriority,
};

static int register_addr_probe(struct kprobe* kp, unsigned long addr, const char* name) {
    int ret;

    kp->addr = (kprobe_opcode_t*)addr;
    ret = register_kprobe(kp);
    if (ret == -EINVAL) {
        pr_info("%s probe retrying at %s+4\n", name, name);
        kp->addr = (kprobe_opcode_t*)(addr + 4);
        ret = register_kprobe(kp);
    }
    if (ret) {
        pr_err("%s probe registration failed: %d\n", name, ret);
        return ret;
    }
    pr_info("%s probe registered\n", name);
    return 0;
}

static int __init fmrd_init(void) {
    int ret;

    pr_info("dynamic ZWT isolation active\n");

    if (!filename_lookup_addr || !getuid_addr) {
        pr_err("filename_lookup_addr/getuid_addr parameters are required\n");
        return -EINVAL;
    }

    ret = register_addr_probe(&kp_filename_lookup, filename_lookup_addr, "filename_lookup");
    if (ret) return ret;

    if (do_filp_open_addr) {
        ret = register_addr_probe(&kp_do_filp_open, do_filp_open_addr, "do_filp_open");
        if (ret) goto err_do_filp_open;
    }

    if (filename_create_addr) {
        ret = register_addr_probe(&kp_filename_create, filename_create_addr, "filename_create");
        if (ret) goto err_filename_create;
    }

    if (lookup_one_qstr_excl_addr) {
        ret = register_addr_probe(&kp_lookup_one_qstr_excl, lookup_one_qstr_excl_addr,
                                  "lookup_one_qstr_excl");
        if (ret) goto err_lookup_one_qstr_excl;
    }

    if (complete_walk_addr) {
        ret = register_addr_probe(&kp_complete_walk, complete_walk_addr, "complete_walk");
        if (ret) goto err_complete_walk;
    }

    if (vfs_getattr_addr && vfs_getattr_nosec_addr) {
        ret = register_addr_probe(&kp_vfs_getattr, vfs_getattr_addr, "vfs_getattr");
        if (ret) goto err_vfs_getattr;
    }

    if (inode_permission_addr) {
        ret = register_addr_probe(&kp_inode_permission, inode_permission_addr, "inode_permission");
        if (ret) goto err_inode_permission;
    }

    if (getpriority_addr) {
        ret = register_addr_probe(&kp_getpriority, getpriority_addr, "getpriority");
        if (ret) goto err_getpriority;
    }

    return 0;

err_getpriority:
    if (inode_permission_addr) unregister_kprobe(&kp_inode_permission);
err_inode_permission:
    if (vfs_getattr_addr && vfs_getattr_nosec_addr) unregister_kprobe(&kp_vfs_getattr);
err_vfs_getattr:
    if (complete_walk_addr) unregister_kprobe(&kp_complete_walk);
err_complete_walk:
    if (lookup_one_qstr_excl_addr) unregister_kprobe(&kp_lookup_one_qstr_excl);
err_lookup_one_qstr_excl:
    if (filename_create_addr) unregister_kprobe(&kp_filename_create);
err_filename_create:
    if (do_filp_open_addr) unregister_kprobe(&kp_do_filp_open);
err_do_filp_open:
    unregister_kprobe(&kp_filename_lookup);
    return ret;
}

static void __exit fmrd_exit(void) {
    if (getpriority_addr) unregister_kprobe(&kp_getpriority);
    if (inode_permission_addr) unregister_kprobe(&kp_inode_permission);
    if (vfs_getattr_addr && vfs_getattr_nosec_addr) unregister_kprobe(&kp_vfs_getattr);
    if (complete_walk_addr) unregister_kprobe(&kp_complete_walk);
    if (lookup_one_qstr_excl_addr) unregister_kprobe(&kp_lookup_one_qstr_excl);
    if (filename_create_addr) unregister_kprobe(&kp_filename_create);
    if (do_filp_open_addr) unregister_kprobe(&kp_do_filp_open);
    unregister_kprobe(&kp_filename_lookup);
}

module_init(fmrd_init);
module_exit(fmrd_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION(
    "Hide protected lookups, devpts metadata and task visibility from untrusted uids");
