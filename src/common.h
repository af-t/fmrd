/* SPDX-License-Identifier: GPL-2.0 */
#ifndef FMRD_COMMON_H
#define FMRD_COMMON_H

#include <asm/ptrace.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/stat.h>
#include <linux/string.h>

#define UNTRUSTED_UID_MIN 10000
#define KERNEL_PTR_MIN 0xffff000000000000UL
#define SPOOFED_DEV_UID 1000
#define SPOOFED_DEV_GID 1000
#define SANITIZED_PATH_MAX 1032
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

struct path_component {
    unsigned short offset;
    unsigned char length;
    unsigned char has_zwc;
};

#ifndef LOOKUP_CREATE
#define LOOKUP_CREATE 0x0200
#endif

#ifndef LOOKUP_IN_ROOT
#define LOOKUP_IN_ROOT 0x100000
#endif

/* Defined in fmrd_main.c */
__nocfi unsigned int kernel_getuid(const struct pt_regs* regs);
int hijack_call(struct pt_regs* regs, unsigned long stub);

/* Defined in fuse_zwtfix.c */
enum blocked_type adb_path_blocked_type(const struct filename* name);
enum blocked_type fuse_zwc_check(const struct filename* name, const struct pt_regs* regs);
enum blocked_type fuse_zwc_check_with_base(const char* raw_path, const struct path* base,
                                           bool force_base, const struct pt_regs* regs);
bool fuse_zwc_check_dentry(struct dentry* dentry, const struct pt_regs* regs);

/* Defined in hook_adb.c */
extern unsigned long data_adb_ino;
extern struct super_block* data_sb;
extern struct super_block* data_adb_sb;
extern unsigned long nameidata_dentry_off;
extern unsigned long nameidata_flags_off;
void hook_adb_init_sb(void);
bool is_data_root_dentry(struct dentry* base);
bool is_data_adb_path(const struct path* path);

/* Defined in hook_devpts.c */
extern unsigned long vfs_getattr_nosec_addr;

/* Defined in hook_getprio.c */
extern unsigned long cred_uid_off;
extern unsigned long cred_suid_off;
extern unsigned long cred_euid_off;

/* kprobe structs: defined in feature files, registered in fmrd_main.c */
extern struct kprobe kp_filename_lookup;
extern struct kprobe kp_do_filp_open;
extern struct kprobe kp_filename_create;
extern struct kprobe kp_lookup_one_qstr_excl;
extern struct kprobe kp_complete_walk;
extern struct kprobe kp_link_path_walk;
extern struct kprobe kp_fuse_lookup;
extern struct kprobe kp_fuse_atomic_open;
extern struct kprobe kp_vfs_getattr;
extern struct kprobe kp_inode_permission;
extern struct kprobe kp_getpriority;
extern struct kprobe kp_setpriority;
extern struct kprobe kp_ioprio_set;
extern struct kprobe kp_ioprio_get;
extern struct kprobe kp_check_kill_permission;
extern struct kprobe kp_proc_pid_status;
extern struct kprobe kp_seq_put_decimal_ull;

/* Defined in hook_tracer.c */
int tracer_sysctl_init(void);
void tracer_sysctl_exit(void);

#endif /* FMRD_COMMON_H */
