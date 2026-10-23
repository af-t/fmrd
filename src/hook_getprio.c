// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/resource.h>

#include "common.h"

static noinline __nocfi long stub_getpriority(const struct pt_regs* regs) { return -ESRCH; }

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

struct kprobe kp_getpriority = {.pre_handler = pre_getpriority};
