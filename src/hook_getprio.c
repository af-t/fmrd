// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/cred.h>
#include <linux/ioprio.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/resource.h>
#include <linux/sched/signal.h>
#include <linux/uidgid.h>

#include "common.h"

unsigned long cred_uid_off = 0x8;
unsigned long cred_suid_off = 0x10;
unsigned long cred_euid_off = 0x18;

static noinline __nocfi long stub_prio_esrch(const struct pt_regs* regs) { return -ESRCH; }

static noinline __nocfi int stub_check_kill_permission(int sig, struct kernel_siginfo* info,
                                                       struct task_struct* t) {
    return -ESRCH;
}

static int pre_prio_user_check(struct pt_regs* regs, int target_which) {
    const struct pt_regs* in = (const struct pt_regs*)regs->regs[0];
    int which;
    int who;
    unsigned int uid;

    if ((unsigned long)in < KERNEL_PTR_MIN) return 0;

    which = (int)in->regs[0];
    who = (int)in->regs[1];

    if (which != target_which || who < UNTRUSTED_UID_MIN) return 0;

    uid = kernel_getuid(regs);
    if (uid < UNTRUSTED_UID_MIN || who == (int)uid || ((unsigned int)who % 100000 == uid % 100000))
        return 0;

    return hijack_call(regs, (unsigned long)stub_prio_esrch);
}

static int pre_getpriority(struct kprobe* p, struct pt_regs* regs) {
    return pre_prio_user_check(regs, PRIO_USER);
}

static int pre_setpriority(struct kprobe* p, struct pt_regs* regs) {
    return pre_prio_user_check(regs, PRIO_USER);
}

static int pre_ioprio_set(struct kprobe* p, struct pt_regs* regs) {
    return pre_prio_user_check(regs, IOPRIO_WHO_USER);
}

static int pre_ioprio_get(struct kprobe* p, struct pt_regs* regs) {
    return pre_prio_user_check(regs, IOPRIO_WHO_USER);
}

static unsigned int read_cred_uid(const struct cred* cred, unsigned long off) {
    kuid_t kuid = *(const kuid_t*)((const char*)cred + off);

    return from_kuid(&init_user_ns, kuid);
}

static int pre_check_kill_permission(struct kprobe* p, struct pt_regs* regs) {
    int sig = (int)regs->regs[0];
    const struct kernel_siginfo* info = (const struct kernel_siginfo*)regs->regs[1];
    struct task_struct* t = (struct task_struct*)regs->regs[2];
    const struct cred* tcred;
    unsigned int caller_uid;
    unsigned int t_uid;
    unsigned int t_suid;
    unsigned int t_euid;

    if (sig != 0) return 0;
    if (info != SEND_SIG_NOINFO && ((unsigned long)info < KERNEL_PTR_MIN || !SI_FROMUSER(info)))
        return 0;
    if (!t || IS_ERR(t) || (unsigned long)t < KERNEL_PTR_MIN) return 0;

    caller_uid = kernel_getuid(regs);
    if (caller_uid < UNTRUSTED_UID_MIN) return 0;

    if (__task_pid_nr_ns(t, PIDTYPE_TGID, &init_pid_ns) == 1) return 0;

    tcred = get_task_cred(t);
    if (!tcred || IS_ERR(tcred)) return 0;

    t_uid = read_cred_uid(tcred, cred_uid_off);
    t_suid = read_cred_uid(tcred, cred_suid_off);
    t_euid = read_cred_uid(tcred, cred_euid_off);
    put_cred(tcred);

    if (t_uid == caller_uid || t_suid == caller_uid || t_euid == caller_uid) return 0;

    return hijack_call(regs, (unsigned long)stub_check_kill_permission);
}

struct kprobe kp_getpriority = {.pre_handler = pre_getpriority};
struct kprobe kp_setpriority = {.pre_handler = pre_setpriority};
struct kprobe kp_ioprio_set = {.pre_handler = pre_ioprio_set};
struct kprobe kp_ioprio_get = {.pre_handler = pre_ioprio_get};
struct kprobe kp_check_kill_permission = {.pre_handler = pre_check_kill_permission};
