// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/magic.h>
#include <linux/stat.h>

#include "common.h"

unsigned long vfs_getattr_nosec_addr;

static noinline __nocfi int call_getattr_nosec(const struct path* path, struct kstat* stat,
                                               u32 request_mask, unsigned int query_flags) {
    int (*fn)(const struct path*, struct kstat*, u32, unsigned int) = (void*)vfs_getattr_nosec_addr;

    return fn(path, stat, request_mask, query_flags);
}

static noinline __nocfi int stub_vfs_getattr(const struct path* path, struct kstat* stat,
                                             u32 request_mask, unsigned int query_flags) {
    return 0;
}

static noinline __nocfi int stub_vfs_getattr_enoent(const struct path* path, struct kstat* stat,
                                                    u32 request_mask, unsigned int query_flags) {
    return -ENOENT;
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

    if (!path || IS_ERR(path) || (unsigned long)path < KERNEL_PTR_MIN) return 0;

    /* adb branch first: untrusted callers must never stat /data/adb */
    if (is_data_adb_path(path)) {
        uid = kernel_getuid(regs);
        if (uid >= UNTRUSTED_UID_MIN)
            return hijack_call(regs, (unsigned long)stub_vfs_getattr_enoent);
        return 0;
    }

    /* devpts branch: spoof root-owned PTY uid/gid for untrusted callers */
    if (!vfs_getattr_nosec_addr) return 0;
    if (!stat || IS_ERR(stat) || (unsigned long)stat < KERNEL_PTR_MIN) return 0;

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

struct kprobe kp_vfs_getattr = {.pre_handler = pre_vfs_getattr};
