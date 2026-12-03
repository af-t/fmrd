// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/dcache.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/magic.h>
#include <linux/rcupdate.h>
#include <linux/string.h>

#include "common.h"

#define COMP_STORE_MAX 8
#define FUSE_ZWC_SCAN_MAX 1024

struct dentry_comp {
    char buf[COMP_STORE_MAX];
    unsigned char len;
    unsigned char zwc;
};

struct parsed_path {
    char path[SANITIZED_PATH_MAX];
    struct path_component comps[MAX_PATH_COMPONENTS];
    size_t di;
    int n;
    int extra_depth;
    bool root_anchored;
    bool saw_root_data_adb;
};

static bool path_has_non_ascii_or_control(const char* raw) {
    size_t i;

    for (i = 0; i < RAW_PATH_SCAN_MAX && raw[i]; i++) {
        unsigned char c = (unsigned char)raw[i];

        if (c < 0x20 || c > 0x7E) return true;
    }
    return false;
}

static bool str_contains_adb(const char* s) {
    size_t i;

    for (i = 0; i + 2 < RAW_PATH_SCAN_MAX && s[i] && s[i + 1] && s[i + 2]; i++) {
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

static void parse_append_path(struct parsed_path* st, const char* raw_path, bool check_root_adb) {
    const char* p = raw_path;
    size_t scanned = 0;

    if (!raw_path || !raw_path[0]) return;
    if (raw_path[0] == '/') st->root_anchored = true;

    while (*p && scanned < RAW_PATH_SCAN_MAX) {
        const char* raw_start;
        size_t raw_len;
        size_t comp_start_di;
        size_t stored = 0;
        size_t i;
        bool zwc = false;

        while (*p == '/' && scanned < RAW_PATH_SCAN_MAX) {
            p++;
            scanned++;
        }
        if (!*p || scanned >= RAW_PATH_SCAN_MAX) break;

        raw_start = p;
        while (*p && *p != '/' && scanned < RAW_PATH_SCAN_MAX) {
            p++;
            scanned++;
        }
        raw_len = (size_t)(p - raw_start);

        if (raw_len == 1 && raw_start[0] == '.') continue;
        if (raw_len == 2 && raw_start[0] == '.' && raw_start[1] == '.') {
            if (st->extra_depth > 0) {
                st->extra_depth--;
            } else if (st->n > 0) {
                st->n--;
                st->di = st->comps[st->n].offset;
                st->path[st->di] = '\0';
            }
            continue;
        }

        if (st->n >= MAX_PATH_COMPONENTS || st->di + COMP_STORE_MAX + 1 >= SANITIZED_PATH_MAX) {
            st->extra_depth++;
            continue;
        }

        comp_start_di = st->di;
        for (i = 0; i < raw_len; i++) {
            unsigned char c = (unsigned char)raw_start[i];

            if (c < 0x20 || c > 0x7E) {
                zwc = true;
                continue;
            }
            if (stored < COMP_STORE_MAX) {
                st->path[st->di++] = (char)c;
                stored++;
            }
        }
        st->path[st->di] = '\0';

        st->comps[st->n].offset = (unsigned short)comp_start_di;
        st->comps[st->n].length = (unsigned char)(st->di - comp_start_di);
        st->comps[st->n].has_zwc = zwc ? 1 : 0;

        if (check_root_adb && st->root_anchored && st->n == 1 &&
            component_eq(st->path, &st->comps[0], "data", false) &&
            component_eq(st->path, &st->comps[1], "adb", true))
            st->saw_root_data_adb = true;

        st->n++;
    }
}

static void parsed_path_init(struct parsed_path* st) {
    st->di = 0;
    st->n = 0;
    st->extra_depth = 0;
    st->root_anchored = false;
    st->saw_root_data_adb = false;
    st->path[0] = '\0';
}

enum blocked_type adb_path_blocked_type(const struct filename* name) {
    struct parsed_path st;

    if (!name || IS_ERR(name) || !name->name || name->name[0] != '/') return NOT_BLOCKED;
    if (!path_has_non_ascii_or_control(name->name) && !str_contains_adb(name->name))
        return NOT_BLOCKED;

    parsed_path_init(&st);
    parse_append_path(&st, name->name, true);
    if (st.n <= 0) return NOT_BLOCKED;

    if (st.n >= 2 && component_eq(st.path, &st.comps[0], "data", false) &&
        component_eq(st.path, &st.comps[1], "adb", true)) {
        if (st.n == 2) return BLOCKED_EXACT_DATA_ADB;
        return BLOCKED_SUBPATH_OR_ZWC;
    }

    if (st.saw_root_data_adb) return BLOCKED_SUBPATH_OR_ZWC;

    return NOT_BLOCKED;
}

static int collect_dentry_chain(struct dentry* dentry, struct dentry_comp* rev, int max_comps,
                                bool* any_zwc, bool* truncated) {
    struct dentry* d = dentry;
    int count = 0;

    if (any_zwc) *any_zwc = false;
    if (truncated) *truncated = false;

    rcu_read_lock();
    while (count < max_comps) {
        struct name_snapshot snap;
        struct dentry* parent;
        unsigned int len;
        unsigned int i;
        unsigned char stored = 0;
        unsigned char zwc = 0;

        take_dentry_name_snapshot(&snap, d);
        len = snap.name.len;
        if (len > FUSE_ZWC_SCAN_MAX) len = FUSE_ZWC_SCAN_MAX;
        for (i = 0; i < len; i++) {
            unsigned char c = snap.name.name[i];

            if (c < 0x20 || c > 0x7E) {
                zwc = 1;
                continue;
            }
            if (stored < COMP_STORE_MAX) rev[count].buf[stored++] = (char)c;
        }
        rev[count].len = stored;
        rev[count].zwc = zwc;
        if (zwc && any_zwc) *any_zwc = true;
        release_dentry_name_snapshot(&snap);
        count++;

        parent = rcu_dereference(d->d_parent);
        if (!parent || IS_ERR(parent) || (unsigned long)parent < KERNEL_PTR_MIN || parent == d) {
            d = NULL;
            break;
        }
        d = parent;
    }
    if (d && count >= max_comps && truncated) *truncated = true;
    rcu_read_unlock();

    return count;
}

static noinline bool append_base_dentry_chain(struct parsed_path* st, struct dentry* dentry) {
    struct dentry_comp rev[MAX_PATH_COMPONENTS];
    bool truncated = false;
    int count;
    int k;

    if (!dentry || IS_ERR(dentry) || (unsigned long)dentry < KERNEL_PTR_MIN) return false;

    count = collect_dentry_chain(dentry, rev, MAX_PATH_COMPONENTS, NULL, &truncated);
    if (truncated) return false;

    for (k = count - 1; k >= 0; k--) {
        if (rev[k].len == 1 && rev[k].buf[0] == '/' && !rev[k].zwc) continue;
        if (rev[k].len == 0 && !rev[k].zwc) continue;
        if (st->n >= MAX_PATH_COMPONENTS || st->di + COMP_STORE_MAX + 1 >= SANITIZED_PATH_MAX)
            return false;
        memcpy(st->path + st->di, rev[k].buf, rev[k].len);
        st->comps[st->n].offset = (unsigned short)st->di;
        st->comps[st->n].length = rev[k].len;
        st->comps[st->n].has_zwc = rev[k].zwc;
        st->di += rev[k].len;
        st->path[st->di] = '\0';
        st->n++;
    }
    st->root_anchored = true;
    return true;
}

static noinline bool append_base_path(struct parsed_path* st, const struct path* base) {
    char dir_buf[1536];
    char* dir;
    struct dentry* d;

    if (!base || IS_ERR(base) || (unsigned long)base < KERNEL_PTR_MIN) return false;
    if (!base->mnt || IS_ERR(base->mnt)) return false;

    d = READ_ONCE(base->dentry);
    if (!d || IS_ERR(d) || (unsigned long)d < KERNEL_PTR_MIN) return false;

    dir = d_path(base, dir_buf, sizeof(dir_buf));
    if (!IS_ERR(dir) && dir[0] == '/') {
        parse_append_path(st, dir, false);
        return true;
    }

    return append_base_dentry_chain(st, d);
}

/* FUSE-only: check ZWC in Android/{data,obb,media}/<pkg> path segments only. */
static enum blocked_type check_zwc_parsed(const struct parsed_path* st) {
    int i;

    for (i = 0; i < st->n; i++) {
        if (component_eq(st->path, &st->comps[i], "android", true) && i + 1 < st->n &&
            (component_eq(st->path, &st->comps[i + 1], "data", true) ||
             component_eq(st->path, &st->comps[i + 1], "obb", true) ||
             component_eq(st->path, &st->comps[i + 1], "media", true))) {
            int max_idx = (i + 2 < st->n) ? i + 2 : st->n - 1;
            int k;

            for (k = i; k <= max_idx; k++) {
                if (st->comps[k].has_zwc) return BLOCKED_SUBPATH_OR_ZWC;
            }
        }
    }

    return NOT_BLOCKED;
}

static bool dentry_has_non_ascii(struct dentry* d) {
    struct name_snapshot snap;
    unsigned int len;
    unsigned int i;
    bool found = false;

    take_dentry_name_snapshot(&snap, d);
    len = snap.name.len;
    if (len > FUSE_ZWC_SCAN_MAX) len = FUSE_ZWC_SCAN_MAX;
    for (i = 0; i < len; i++) {
        unsigned char c = snap.name.name[i];

        if (c < 0x20 || c > 0x7E) {
            found = true;
            break;
        }
    }
    release_dentry_name_snapshot(&snap);
    return found;
}

static bool is_fuse_dentry(struct dentry* dentry) {
    struct super_block* sb;

    if (!dentry || IS_ERR(dentry) || (unsigned long)dentry < KERNEL_PTR_MIN) return false;
    sb = READ_ONCE(dentry->d_sb);
    return sb && !IS_ERR(sb) && (unsigned long)sb >= KERNEL_PTR_MIN &&
           sb->s_magic == FUSE_SUPER_MAGIC;
}

static bool dentry_chain_has_non_ascii(struct dentry* dentry) {
    struct dentry* d;
    bool found = false;
    int depth;

    if (!is_fuse_dentry(dentry)) return false;

    rcu_read_lock();
    d = dentry;
    for (depth = 0; depth < MAX_PATH_COMPONENTS; depth++) {
        struct dentry* parent;

        if (dentry_has_non_ascii(d)) {
            found = true;
            break;
        }

        parent = rcu_dereference(d->d_parent);
        if (!parent || IS_ERR(parent) || (unsigned long)parent < KERNEL_PTR_MIN || parent == d) {
            d = NULL;
            break;
        }
        d = parent;
    }
    if (!found && d && depth >= MAX_PATH_COMPONENTS) found = true;
    rcu_read_unlock();

    return found;
}

static bool dentry_comp_eq(const struct dentry_comp* c, const char* lit) {
    size_t lit_len = strlen(lit);
    size_t i;

    if (c->len != lit_len) return false;
    for (i = 0; i < lit_len; i++) {
        char a = c->buf[i];

        if (a >= 'A' && a <= 'Z') a += 'a' - 'A';
        if (a != lit[i]) return false;
    }
    return true;
}

static noinline bool check_fuse_dentry_chain(struct dentry* dentry) {
    struct dentry_comp rev[MAX_PATH_COMPONENTS];
    bool any_zwc = false;
    bool truncated = false;
    int count;
    int k;

    count = collect_dentry_chain(dentry, rev, MAX_PATH_COMPONENTS, &any_zwc, &truncated);
    if (truncated) return true;
    if (!any_zwc) return false;

    for (k = count - 1; k >= 1; k--) {
        if (dentry_comp_eq(&rev[k], "android") &&
            (dentry_comp_eq(&rev[k - 1], "data") || dentry_comp_eq(&rev[k - 1], "obb") ||
             dentry_comp_eq(&rev[k - 1], "media"))) {
            int min_idx = (k >= 2) ? k - 2 : 0;
            int m;

            for (m = k; m >= min_idx; m--) {
                if (rev[m].zwc) return true;
            }
        }
    }

    return false;
}

bool fuse_zwc_check_dentry(struct dentry* dentry, const struct pt_regs* regs) {
    if (!is_fuse_dentry(dentry)) return false;
    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return false;
    return check_fuse_dentry_chain(dentry);
}

enum blocked_type fuse_zwc_check_with_base(const char* raw_path, const struct path* base,
                                           bool force_base, const struct pt_regs* regs) {
    struct parsed_path st;
    bool use_base;
    bool uid_checked = false;

    if (!raw_path || IS_ERR(raw_path) || (unsigned long)raw_path < KERNEL_PTR_MIN || !raw_path[0])
        return NOT_BLOCKED;

    use_base = base && (raw_path[0] != '/' || force_base);
    if (!path_has_non_ascii_or_control(raw_path)) {
        struct dentry* base_d;

        if (!use_base || IS_ERR(base) || (unsigned long)base < KERNEL_PTR_MIN) return NOT_BLOCKED;
        base_d = READ_ONCE(base->dentry);
        if (!is_fuse_dentry(base_d)) return NOT_BLOCKED;
        if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return NOT_BLOCKED;
        uid_checked = true;
        if (!dentry_chain_has_non_ascii(base_d)) return NOT_BLOCKED;
    }

    if (!uid_checked && kernel_getuid(regs) < UNTRUSTED_UID_MIN) return NOT_BLOCKED;

    parsed_path_init(&st);
    if (use_base && !append_base_path(&st, base)) return BLOCKED_SUBPATH_OR_ZWC;
    parse_append_path(&st, raw_path, false);
    if (st.n <= 0) return NOT_BLOCKED;

    return check_zwc_parsed(&st);
}

enum blocked_type fuse_zwc_check(const struct filename* name, const struct pt_regs* regs) {
    if (!name || IS_ERR(name) || !name->name || !name->name[0]) return NOT_BLOCKED;
    return fuse_zwc_check_with_base(name->name, NULL, false, regs);
}
