// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/module.h>

#include "common.h"

static unsigned long filename_lookup_addr;
static unsigned long do_filp_open_addr;
static unsigned long getpriority_addr;
static unsigned long setpriority_addr;
static unsigned long ioprio_set_addr;
static unsigned long ioprio_get_addr;
static unsigned long check_kill_permission_addr;
static unsigned long getuid_addr;
static unsigned long inode_permission_addr;
static unsigned long filename_create_addr;
static unsigned long lookup_one_qstr_excl_addr;
static unsigned long complete_walk_addr;
static unsigned long link_path_walk_addr;
static unsigned long fuse_lookup_addr;
static unsigned long fuse_atomic_open_addr;
static unsigned long vfs_getattr_addr;
static unsigned long proc_pid_status_addr;
static unsigned long seq_put_decimal_ull_addr;

module_param(filename_lookup_addr, ulong, 0000);
module_param(do_filp_open_addr, ulong, 0000);
module_param(vfs_getattr_addr, ulong, 0000);
module_param(vfs_getattr_nosec_addr, ulong, 0000);
module_param(getpriority_addr, ulong, 0000);
module_param(setpriority_addr, ulong, 0000);
module_param(ioprio_set_addr, ulong, 0000);
module_param(ioprio_get_addr, ulong, 0000);
module_param(check_kill_permission_addr, ulong, 0000);
module_param(getuid_addr, ulong, 0000);
module_param(inode_permission_addr, ulong, 0000);
module_param(filename_create_addr, ulong, 0000);
module_param(lookup_one_qstr_excl_addr, ulong, 0000);
module_param(complete_walk_addr, ulong, 0000);
module_param(link_path_walk_addr, ulong, 0000);
module_param(fuse_lookup_addr, ulong, 0000);
module_param(fuse_atomic_open_addr, ulong, 0000);
module_param(proc_pid_status_addr, ulong, 0000);
module_param(seq_put_decimal_ull_addr, ulong, 0000);
module_param(data_adb_ino, ulong, 0000);
module_param(nameidata_dentry_off, ulong, 0000);
module_param(nameidata_flags_off, ulong, 0000);
module_param(cred_uid_off, ulong, 0000);
module_param(cred_suid_off, ulong, 0000);
module_param(cred_euid_off, ulong, 0000);

noinline __nocfi unsigned int kernel_getuid(const struct pt_regs* regs) {
    long (*fn)(const struct pt_regs*) = (void*)getuid_addr;

    return (unsigned int)fn(regs);
}

int hijack_call(struct pt_regs* regs, unsigned long stub) {
    regs->pc = stub;
    regs->pstate &= ~PSR_BTYPE_MASK;
    return 1;
}

static bool is_bti_landing_pad(unsigned long addr) {
    u32 insn;

    if (addr < KERNEL_PTR_MIN) return false;
    insn = le32_to_cpu(*(const __le32*)addr);
    return (insn & 0xffffff3fU) == 0xd503241fU;
}

static int register_addr_probe(struct kprobe* kp, unsigned long addr, const char* name) {
    int ret;

    kp->addr = (kprobe_opcode_t*)addr;
    ret = register_kprobe(kp);
    if (ret == -EINVAL && is_bti_landing_pad(addr)) {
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

    hook_adb_init_sb();

    ret = tracer_sysctl_init();
    if (ret) return ret;

    ret = register_addr_probe(&kp_filename_lookup, filename_lookup_addr, "filename_lookup");
    if (ret) goto err_filename_lookup;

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

    if (link_path_walk_addr) {
        ret = register_addr_probe(&kp_link_path_walk, link_path_walk_addr, "link_path_walk");
        if (ret) goto err_link_path_walk;
    }

    if (fuse_lookup_addr) {
        ret = register_addr_probe(&kp_fuse_lookup, fuse_lookup_addr, "fuse_lookup");
        if (ret) goto err_fuse_lookup;
    }

    if (fuse_atomic_open_addr) {
        ret = register_addr_probe(&kp_fuse_atomic_open, fuse_atomic_open_addr, "fuse_atomic_open");
        if (ret) goto err_fuse_atomic_open;
    }

    if (vfs_getattr_addr) {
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

    if (setpriority_addr) {
        ret = register_addr_probe(&kp_setpriority, setpriority_addr, "setpriority");
        if (ret) goto err_setpriority;
    }

    if (ioprio_set_addr) {
        ret = register_addr_probe(&kp_ioprio_set, ioprio_set_addr, "ioprio_set");
        if (ret) goto err_ioprio_set;
    }

    if (ioprio_get_addr) {
        ret = register_addr_probe(&kp_ioprio_get, ioprio_get_addr, "ioprio_get");
        if (ret) goto err_ioprio_get;
    }

    if (check_kill_permission_addr) {
        ret = register_addr_probe(&kp_check_kill_permission, check_kill_permission_addr,
                                  "check_kill_permission");
        if (ret) goto err_check_kill_permission;
    }

    if (proc_pid_status_addr && seq_put_decimal_ull_addr) {
        ret = register_addr_probe(&kp_proc_pid_status, proc_pid_status_addr, "proc_pid_status");
        if (ret) goto err_proc_pid_status;

        ret = register_addr_probe(&kp_seq_put_decimal_ull, seq_put_decimal_ull_addr,
                                  "seq_put_decimal_ull");
        if (ret) goto err_seq_put_decimal_ull;
    } else if (proc_pid_status_addr || seq_put_decimal_ull_addr) {
        pr_warn("tracer hooks need both proc_pid_status_addr and seq_put_decimal_ull_addr\n");
    }

    return 0;

err_seq_put_decimal_ull:
    unregister_kprobe(&kp_proc_pid_status);
err_proc_pid_status:
    if (check_kill_permission_addr) unregister_kprobe(&kp_check_kill_permission);
err_check_kill_permission:
    if (ioprio_get_addr) unregister_kprobe(&kp_ioprio_get);
err_ioprio_get:
    if (ioprio_set_addr) unregister_kprobe(&kp_ioprio_set);
err_ioprio_set:
    if (setpriority_addr) unregister_kprobe(&kp_setpriority);
err_setpriority:
    if (getpriority_addr) unregister_kprobe(&kp_getpriority);
err_getpriority:
    if (inode_permission_addr) unregister_kprobe(&kp_inode_permission);
err_inode_permission:
    if (vfs_getattr_addr) unregister_kprobe(&kp_vfs_getattr);
err_vfs_getattr:
    if (fuse_atomic_open_addr) unregister_kprobe(&kp_fuse_atomic_open);
err_fuse_atomic_open:
    if (fuse_lookup_addr) unregister_kprobe(&kp_fuse_lookup);
err_fuse_lookup:
    if (link_path_walk_addr) unregister_kprobe(&kp_link_path_walk);
err_link_path_walk:
    if (complete_walk_addr) unregister_kprobe(&kp_complete_walk);
err_complete_walk:
    if (lookup_one_qstr_excl_addr) unregister_kprobe(&kp_lookup_one_qstr_excl);
err_lookup_one_qstr_excl:
    if (filename_create_addr) unregister_kprobe(&kp_filename_create);
err_filename_create:
    if (do_filp_open_addr) unregister_kprobe(&kp_do_filp_open);
err_do_filp_open:
    unregister_kprobe(&kp_filename_lookup);
err_filename_lookup:
    tracer_sysctl_exit();
    return ret;
}

static void __exit fmrd_exit(void) {
    if (proc_pid_status_addr && seq_put_decimal_ull_addr) {
        unregister_kprobe(&kp_seq_put_decimal_ull);
        unregister_kprobe(&kp_proc_pid_status);
    }
    if (check_kill_permission_addr) unregister_kprobe(&kp_check_kill_permission);
    if (ioprio_get_addr) unregister_kprobe(&kp_ioprio_get);
    if (ioprio_set_addr) unregister_kprobe(&kp_ioprio_set);
    if (setpriority_addr) unregister_kprobe(&kp_setpriority);
    if (getpriority_addr) unregister_kprobe(&kp_getpriority);
    if (inode_permission_addr) unregister_kprobe(&kp_inode_permission);
    if (vfs_getattr_addr) unregister_kprobe(&kp_vfs_getattr);
    if (fuse_atomic_open_addr) unregister_kprobe(&kp_fuse_atomic_open);
    if (fuse_lookup_addr) unregister_kprobe(&kp_fuse_lookup);
    if (link_path_walk_addr) unregister_kprobe(&kp_link_path_walk);
    if (complete_walk_addr) unregister_kprobe(&kp_complete_walk);
    if (lookup_one_qstr_excl_addr) unregister_kprobe(&kp_lookup_one_qstr_excl);
    if (filename_create_addr) unregister_kprobe(&kp_filename_create);
    if (do_filp_open_addr) unregister_kprobe(&kp_do_filp_open);
    unregister_kprobe(&kp_filename_lookup);
    tracer_sysctl_exit();
}

module_init(fmrd_init);
module_exit(fmrd_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION(
    "Hide protected lookups, devpts metadata and task visibility from untrusted uids");
