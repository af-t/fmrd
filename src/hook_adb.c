// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/namei.h>

#include "common.h"

unsigned long data_adb_ino;
struct super_block* data_sb;
struct super_block* data_adb_sb;
unsigned long nameidata_dentry_off = 8;
unsigned long nameidata_flags_off = 0x38;

void hook_adb_init_sb(void) {
    struct path p;

    if (kern_path("/data", 0, &p) == 0) {
        if (p.dentry && !IS_ERR(p.dentry)) WRITE_ONCE(data_sb, p.dentry->d_sb);
        path_put(&p);
    }

    if (kern_path("/data/adb", 0, &p) == 0) {
        if (p.dentry && !IS_ERR(p.dentry)) {
            WRITE_ONCE(data_adb_sb, p.dentry->d_sb);
            if (p.dentry->d_inode && !READ_ONCE(data_adb_ino))
                WRITE_ONCE(data_adb_ino, p.dentry->d_inode->i_ino);
        }
        path_put(&p);
    }
}

/* Stubs */
static noinline __nocfi int stub_filename_lookup(int dfd, struct filename* name, unsigned int flags,
                                                 struct path* path, struct path* root) {
    return -ENOENT;
}

static noinline __nocfi struct file* stub_do_filp_open(int dfd, struct filename* pathname,
                                                       const struct open_flags* op) {
    return ERR_PTR(-ENOENT);
}

static noinline __nocfi struct file* stub_do_filp_open_eacces(int dfd, struct filename* pathname,
                                                              const struct open_flags* op) {
    return ERR_PTR(-EACCES);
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

static noinline __nocfi int stub_link_path_walk(const char* name, void* nd) { return -ENOENT; }

static noinline __nocfi struct dentry* stub_fuse_lookup(struct inode* dir, struct dentry* entry,
                                                        unsigned int flags) {
    return ERR_PTR(-ENOENT);
}

static noinline __nocfi int stub_fuse_atomic_open(struct inode* dir, struct dentry* entry,
                                                  struct file* file, unsigned int flags,
                                                  umode_t mode) {
    return -ENOENT;
}

/* Dentry helpers */
bool is_data_root_dentry(struct dentry* base) {
    struct super_block* sb;
    struct super_block* expected_sb;
    struct dentry* parent;

    if (!base || IS_ERR(base)) return false;

    sb = base->d_sb;
    if (!sb || IS_ERR(sb)) return false;

    expected_sb = READ_ONCE(data_sb);
    if (expected_sb) {
        if (sb != expected_sb) return false;
    } else if (sb->s_magic != F2FS_SUPER_MAGIC && sb->s_magic != EXT4_SUPER_MAGIC) {
        return false;
    }

    parent = READ_ONCE(base->d_parent);
    if (parent == base) return true;

    if (parent && READ_ONCE(parent->d_parent) == parent && base->d_name.len == 4 &&
        ((base->d_name.name[0] | 0x20) == 'd') && ((base->d_name.name[1] | 0x20) == 'a') &&
        ((base->d_name.name[2] | 0x20) == 't') && ((base->d_name.name[3] | 0x20) == 'a'))
        return true;

    return false;
}

bool is_data_adb_path(const struct path* path) {
    struct dentry* dentry;
    struct inode* inode;

    if (!path || IS_ERR(path)) return false;

    dentry = path->dentry;
    if (!dentry || IS_ERR(dentry)) return false;

    if (dentry->d_name.len != 3 || ((dentry->d_name.name[0] | 0x20) != 'a') ||
        ((dentry->d_name.name[1] | 0x20) != 'd') || ((dentry->d_name.name[2] | 0x20) != 'b'))
        return false;

    if (is_data_root_dentry(READ_ONCE(dentry->d_parent))) {
        inode = READ_ONCE(dentry->d_inode);
        if (inode && !READ_ONCE(data_adb_ino)) WRITE_ONCE(data_adb_ino, inode->i_ino);
        if (!READ_ONCE(data_adb_sb) && dentry->d_sb && !IS_ERR(dentry->d_sb))
            WRITE_ONCE(data_adb_sb, dentry->d_sb);
        return true;
    }

    return false;
}

/* Handlers */
static int pre_filename_lookup(struct kprobe* p, struct pt_regs* regs) {
    const struct filename* name = (const struct filename*)regs->regs[1];
    enum blocked_type btype;

    if (name && !IS_ERR(name) && name->name && name->name[0] == '/' &&
        ((name->name[1] == 'A' && name->name[2] == 'A') ||
         (strnlen(name->name + 1, 65) >= 64 && !strchr(name->name + 1, '/')))) {
        if (kernel_getuid(regs) >= UNTRUSTED_UID_MIN)
            return hijack_call(regs, (unsigned long)stub_filename_lookup);
    }

    btype = adb_path_blocked_type(name);
    if (btype != NOT_BLOCKED) {
        if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return 0;
        return hijack_call(regs, (unsigned long)stub_filename_lookup);
    }
    if (fuse_zwc_check(name, regs) != NOT_BLOCKED)
        return hijack_call(regs, (unsigned long)stub_filename_lookup);
    return 0;
}

static int pre_do_filp_open(struct kprobe* p, struct pt_regs* regs) {
    const struct filename* name = (const struct filename*)regs->regs[1];
    enum blocked_type btype = adb_path_blocked_type(name);

    if (btype == NOT_BLOCKED) {
        if (fuse_zwc_check(name, regs) != NOT_BLOCKED)
            return hijack_call(regs, (unsigned long)stub_do_filp_open);
        return 0;
    }
    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return 0;
    if (btype == BLOCKED_EXACT_DATA_ADB) {
        const struct open_flags* op = (const struct open_flags*)regs->regs[2];

        if (op && (unsigned long)op >= KERNEL_PTR_MIN && (op->open_flag & O_CREAT))
            return hijack_call(regs, (unsigned long)stub_do_filp_open_eacces);
    }
    return hijack_call(regs, (unsigned long)stub_do_filp_open);
}

static int pre_filename_create(struct kprobe* p, struct pt_regs* regs) {
    enum blocked_type btype = adb_path_blocked_type((struct filename*)regs->regs[1]);

    if (btype == NOT_BLOCKED) return 0;
    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return 0;
    if (btype == BLOCKED_EXACT_DATA_ADB)
        return hijack_call(regs, (unsigned long)stub_filename_create);
    return hijack_call(regs, (unsigned long)stub_filename_create_enoent);
}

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
    struct inode* inode;
    unsigned int flags;

    if (!nd || (unsigned long)nd < KERNEL_PTR_MIN) return 0;

    dentry = *(struct dentry**)((char*)nd + nameidata_dentry_off);
    if (!dentry || IS_ERR(dentry)) return 0;

    if (fuse_zwc_check_dentry(dentry, regs))
        return hijack_call(regs, (unsigned long)stub_complete_walk_enoent);

    if (dentry->d_name.len != 3 || ((dentry->d_name.name[0] | 0x20) != 'a') ||
        ((dentry->d_name.name[1] | 0x20) != 'd') || ((dentry->d_name.name[2] | 0x20) != 'b'))
        return 0;

    if (!is_data_root_dentry(READ_ONCE(dentry->d_parent))) return 0;

    inode = READ_ONCE(dentry->d_inode);
    if (inode && !READ_ONCE(data_adb_ino)) WRITE_ONCE(data_adb_ino, inode->i_ino);
    if (!READ_ONCE(data_adb_sb) && dentry->d_sb && !IS_ERR(dentry->d_sb))
        WRITE_ONCE(data_adb_sb, dentry->d_sb);

    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return 0;

    flags = *(unsigned int*)((char*)nd + nameidata_flags_off);
    if (flags & LOOKUP_CREATE) return hijack_call(regs, (unsigned long)stub_complete_walk_eacces);
    return hijack_call(regs, (unsigned long)stub_complete_walk_enoent);
}

static int pre_link_path_walk(struct kprobe* p, struct pt_regs* regs) {
    const char* name = (const char*)regs->regs[0];
    void* nd = (void*)regs->regs[1];
    const struct path* base = NULL;
    bool force_base = false;

    if (!name || IS_ERR(name) || (unsigned long)name < KERNEL_PTR_MIN || !name[0]) return 0;

    if (nd && (unsigned long)nd >= KERNEL_PTR_MIN && nameidata_dentry_off >= sizeof(void*)) {
        unsigned int flags = *(unsigned int*)((const char*)nd + nameidata_flags_off);

        base = (const struct path*)((const char*)nd + nameidata_dentry_off - sizeof(void*));
        force_base = (flags & LOOKUP_IN_ROOT) != 0;
    }

    if (fuse_zwc_check_with_base(name, base, force_base, regs) != NOT_BLOCKED)
        return hijack_call(regs, (unsigned long)stub_link_path_walk);

    return 0;
}

static int pre_fuse_lookup(struct kprobe* p, struct pt_regs* regs) {
    struct dentry* entry = (struct dentry*)regs->regs[1];

    if (fuse_zwc_check_dentry(entry, regs))
        return hijack_call(regs, (unsigned long)stub_fuse_lookup);

    return 0;
}

static int pre_fuse_atomic_open(struct kprobe* p, struct pt_regs* regs) {
    struct dentry* entry = (struct dentry*)regs->regs[1];

    if (fuse_zwc_check_dentry(entry, regs))
        return hijack_call(regs, (unsigned long)stub_fuse_atomic_open);

    return 0;
}

static int pre_inode_permission(struct kprobe* p, struct pt_regs* regs) {
    struct inode* inode;
    struct super_block* expected_sb;
    unsigned long ino = READ_ONCE(data_adb_ino);

    if (!ino) return 0;

    inode = (struct inode*)regs->regs[1];
    if (!inode || IS_ERR(inode)) return 0;

    if (inode->i_ino != ino) return 0;

    if (!inode->i_sb || IS_ERR(inode->i_sb)) return 0;

    expected_sb = READ_ONCE(data_adb_sb);
    if (!expected_sb) expected_sb = READ_ONCE(data_sb);

    if (expected_sb) {
        if (inode->i_sb != expected_sb) return 0;
    } else if (inode->i_sb->s_magic != F2FS_SUPER_MAGIC &&
               inode->i_sb->s_magic != EXT4_SUPER_MAGIC) {
        return 0;
    }

    if (kernel_getuid(regs) >= UNTRUSTED_UID_MIN) {
        int mask = (int)regs->regs[2];

        if (mask & 0x00000002) /* MAY_WRITE */
            return hijack_call(regs, (unsigned long)stub_inode_permission_eacces);
        return hijack_call(regs, (unsigned long)stub_inode_permission);
    }

    return 0;
}

/* kprobe structs */
struct kprobe kp_filename_lookup = {.pre_handler = pre_filename_lookup};
struct kprobe kp_do_filp_open = {.pre_handler = pre_do_filp_open};
struct kprobe kp_filename_create = {.pre_handler = pre_filename_create};
struct kprobe kp_lookup_one_qstr_excl = {.pre_handler = pre_lookup_one_qstr_excl};
struct kprobe kp_complete_walk = {.pre_handler = pre_complete_walk};
struct kprobe kp_link_path_walk = {.pre_handler = pre_link_path_walk};
struct kprobe kp_fuse_lookup = {.pre_handler = pre_fuse_lookup};
struct kprobe kp_fuse_atomic_open = {.pre_handler = pre_fuse_atomic_open};
struct kprobe kp_inode_permission = {.pre_handler = pre_inode_permission};
