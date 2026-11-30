// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <asm/ptrace.h>
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/kstrtox.h>
#include <linux/pid.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysctl.h>

#include "common.h"

#define TRACER_PIDS_BUF_LEN 128
#define TRACER_PIDS_MAX 32
#define TRACER_SLOTS 32

struct tracer_config {
    bool all;
    bool disabled;
    bool zygote;
    unsigned int pids[TRACER_PIDS_MAX];
    unsigned int nr_pids;
};

struct tracer_slot {
    struct seq_file* seq;
    bool hide;
};

static struct tracer_config tracer_cfg = {
    .zygote = true,
    .pids = {1},
    .nr_pids = 1,
};
static DEFINE_SPINLOCK(tracer_cfg_lock);

static struct tracer_slot tracer_slots[TRACER_SLOTS];
static DEFINE_SPINLOCK(tracer_slots_lock);

static char tracer_pids_buf[TRACER_PIDS_BUF_LEN] = "1,zygote";
static struct ctl_table_header* tracer_sysctl_header;

static void tracer_trim_buf(char* buf) {
    size_t len = strlen(buf);

    while (len && (buf[len - 1] == '\r' || buf[len - 1] == '\n' || buf[len - 1] == ' ' ||
                   buf[len - 1] == '\t'))
        buf[--len] = '\0';
}

static int tracer_parse(const char* input, struct tracer_config* cfg) {
    const char* p = input;
    bool saw_token = false;

    memset(cfg, 0, sizeof(*cfg));

    while (*p) {
        const char* start;
        const char* end;
        char token[16];
        size_t len;
        int value;

        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',') p++;
        if (!*p) break;

        start = p;
        while (*p && *p != ',') p++;
        end = p;
        while (end > start &&
               (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n'))
            end--;

        len = (size_t)(end - start);
        if (len == 0 || len >= sizeof(token)) return -EINVAL;

        memcpy(token, start, len);
        token[len] = '\0';
        saw_token = true;

        if (!strcmp(token, "zygote")) {
            cfg->zygote = true;
            continue;
        }

        if (kstrtoint(token, 10, &value)) return -EINVAL;

        if (value < 0) {
            cfg->disabled = true;
        } else if (value == 0) {
            cfg->all = true;
        } else {
            if (cfg->nr_pids >= TRACER_PIDS_MAX) return -EINVAL;
            cfg->pids[cfg->nr_pids++] = (unsigned int)value;
        }
    }

    return saw_token ? 0 : -EINVAL;
}

static int tracer_pids_handler(const struct ctl_table* table, int write, void* buffer, size_t* lenp,
                               loff_t* ppos) {
    struct tracer_config new_cfg;
    char old[TRACER_PIDS_BUF_LEN];
    unsigned long flags;
    size_t input_len;
    bool has_newline;
    int ret;

    if (!write) return proc_dostring(table, write, buffer, lenp, ppos);

    input_len = *lenp;
    has_newline = input_len && ((const char*)buffer)[input_len - 1] == '\n';
    if (input_len > (has_newline ? sizeof(tracer_pids_buf) : sizeof(tracer_pids_buf) - 1))
        return -EINVAL;

    memcpy(old, tracer_pids_buf, sizeof(old));

    ret = proc_dostring(table, write, buffer, lenp, ppos);
    if (ret) return ret;

    tracer_trim_buf(tracer_pids_buf);
    ret = tracer_parse(tracer_pids_buf, &new_cfg);
    if (ret) {
        memcpy(tracer_pids_buf, old, sizeof(old));
        return ret;
    }

    spin_lock_irqsave(&tracer_cfg_lock, flags);
    tracer_cfg = new_cfg;
    spin_unlock_irqrestore(&tracer_cfg_lock, flags);

    return 0;
}

static bool tracer_pid_selected(struct pid* pid, struct pid_namespace* ns,
                                struct task_struct* task) {
    struct tracer_config cfg;
    unsigned long flags;
    int nr;
    int i;

    spin_lock_irqsave(&tracer_cfg_lock, flags);
    cfg = tracer_cfg;
    spin_unlock_irqrestore(&tracer_cfg_lock, flags);

    if (cfg.disabled) return false;
    if (cfg.all) return true;

    nr = pid_nr_ns(pid, ns);
    if (nr <= 0) return false;

    for (i = 0; i < cfg.nr_pids; i++) {
        if (cfg.pids[i] == (unsigned int)nr) return true;
    }

    if (cfg.zygote) {
        char comm[TASK_COMM_LEN];

        get_task_comm(comm, task);
        if (!strncmp(comm, "zygote", 6)) return true;
    }

    return false;
}

static void tracer_slot_set(struct seq_file* seq, bool hide) {
    unsigned long flags;
    int free_slot = -1;
    int i;

    spin_lock_irqsave(&tracer_slots_lock, flags);

    for (i = 0; i < TRACER_SLOTS; i++) {
        if (tracer_slots[i].seq == seq) {
            if (hide) {
                tracer_slots[i].hide = true;
            } else {
                tracer_slots[i].seq = NULL;
            }
            spin_unlock_irqrestore(&tracer_slots_lock, flags);
            return;
        }
        if (!tracer_slots[i].seq && free_slot < 0) free_slot = i;
    }

    if (hide && free_slot >= 0) {
        tracer_slots[free_slot].seq = seq;
        tracer_slots[free_slot].hide = true;
    }

    spin_unlock_irqrestore(&tracer_slots_lock, flags);
}

static bool tracer_slot_take(struct seq_file* seq) {
    unsigned long flags;
    bool hide = false;
    int i;

    spin_lock_irqsave(&tracer_slots_lock, flags);

    for (i = 0; i < TRACER_SLOTS; i++) {
        if (tracer_slots[i].seq == seq) {
            hide = tracer_slots[i].hide;
            tracer_slots[i].seq = NULL;
            break;
        }
    }

    spin_unlock_irqrestore(&tracer_slots_lock, flags);
    return hide;
}

static bool is_tracer_delimiter(const char* delim) {
    return delim[0] == '\n' && delim[1] == 'T' && delim[2] == 'r' && delim[3] == 'a' &&
           delim[4] == 'c' && delim[5] == 'e' && delim[6] == 'r' && delim[7] == 'P' &&
           delim[8] == 'i' && delim[9] == 'd' && delim[10] == ':' && delim[11] == '\t' &&
           delim[12] == '\0';
}

static int pre_proc_pid_status(struct kprobe* p, struct pt_regs* regs) {
    struct seq_file* seq = (struct seq_file*)regs->regs[0];
    struct pid_namespace* ns = (struct pid_namespace*)regs->regs[1];
    struct pid* pid = (struct pid*)regs->regs[2];
    struct task_struct* task = (struct task_struct*)regs->regs[3];
    bool hide = false;

    if (!seq || !ns || !pid || !task) return 0;
    if ((unsigned long)seq < KERNEL_PTR_MIN) return 0;

    if (kernel_getuid(regs) >= UNTRUSTED_UID_MIN) hide = tracer_pid_selected(pid, ns, task);

    tracer_slot_set(seq, hide);
    return 0;
}

static int pre_seq_put_decimal_ull(struct kprobe* p, struct pt_regs* regs) {
    struct seq_file* seq = (struct seq_file*)regs->regs[0];
    const char* delim = (const char*)regs->regs[1];

    if (!seq || (unsigned long)seq < KERNEL_PTR_MIN) return 0;
    if (!delim || (unsigned long)delim < KERNEL_PTR_MIN) return 0;
    if (!is_tracer_delimiter(delim)) return 0;
    if (!tracer_slot_take(seq)) return 0;

    regs->regs[2] = 0;
    return 0;
}

struct kprobe kp_proc_pid_status = {.pre_handler = pre_proc_pid_status};
struct kprobe kp_seq_put_decimal_ull = {.pre_handler = pre_seq_put_decimal_ull};

static struct ctl_table tracer_sysctl_table[] = {
    {
        .procname = "frmd_tracer_pids",
        .data = tracer_pids_buf,
        .maxlen = (int)sizeof(tracer_pids_buf),
        .mode = 0644,
        .proc_handler = tracer_pids_handler,
    },
};

int tracer_sysctl_init(void) {
    tracer_sysctl_header = register_sysctl("kernel", tracer_sysctl_table);
    if (!tracer_sysctl_header) {
        pr_err("cannot register /proc/sys/kernel/frmd_tracer_pids\n");
        return -ENOMEM;
    }

    pr_info("tracer filter registered: /proc/sys/kernel/frmd_tracer_pids\n");
    return 0;
}

void tracer_sysctl_exit(void) {
    if (!tracer_sysctl_header) return;

    unregister_sysctl_table(tracer_sysctl_header);
    tracer_sysctl_header = NULL;
}
