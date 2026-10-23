// SPDX-License-Identifier: GPL-2.0
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/string.h>

#include "common.h"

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

static bool component_has_zwc(const char* start, size_t len) {
    size_t i;

    if (!start || !len) return false;
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)start[i];

        if (c <= 0x20 || c > 0x7E) return true;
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

        if (saw_root_data_adb && raw_path[0] == '/' && n == 1 &&
            component_eq(path, &comps[0], "data", false) &&
            component_eq(path, &comps[1], "adb", true))
            *saw_root_data_adb = true;

        n++;
    }

    if (saw_root_data_adb && raw_path[0] == '/' && n >= 2 &&
        component_eq(path, &comps[0], "data", false) && component_eq(path, &comps[1], "adb", true))
        *saw_root_data_adb = true;

    return n;
}

enum blocked_type adb_path_blocked_type(const struct filename* name) {
    char path[SANITIZED_PATH_MAX];
    struct path_component comps[MAX_PATH_COMPONENTS];
    bool saw_root_data_adb = false;
    int n;

    if (!name || IS_ERR(name) || !name->name || name->name[0] != '/') return NOT_BLOCKED;
    if (!path_has_non_ascii_or_control(name->name) && !str_contains_adb(name->name))
        return NOT_BLOCKED;

    n = parse_path_components(name->name, path, comps, MAX_PATH_COMPONENTS, &saw_root_data_adb);
    if (n <= 0) return NOT_BLOCKED;

    if (n >= 2 && component_eq(path, &comps[0], "data", false) &&
        component_eq(path, &comps[1], "adb", true)) {
        if (n == 2) return BLOCKED_EXACT_DATA_ADB;
        return BLOCKED_SUBPATH_OR_ZWC;
    }

    if (saw_root_data_adb) return BLOCKED_SUBPATH_OR_ZWC;

    return NOT_BLOCKED;
}

/* FUSE-only: check ZWC in Android/{data,obb,media}/<pkg> path segments only. */
static enum blocked_type get_blocked_type_for_untrusted(const char* raw_path) {
    char path[SANITIZED_PATH_MAX];
    struct path_component comps[MAX_PATH_COMPONENTS];
    int n;
    int i;

    if (!raw_path || !raw_path[0]) return NOT_BLOCKED;
    if (!path_has_non_ascii_or_control(raw_path)) return NOT_BLOCKED;

    n = parse_path_components(raw_path, path, comps, MAX_PATH_COMPONENTS, NULL);
    if (n <= 0) return NOT_BLOCKED;

    for (i = 0; i < n; i++) {
        if (component_eq(path, &comps[i], "android", true) && i + 1 < n &&
            (component_eq(path, &comps[i + 1], "data", true) ||
             component_eq(path, &comps[i + 1], "obb", true) ||
             component_eq(path, &comps[i + 1], "media", true))) {
            int start_idx = i;
            int max_idx = (i + 2 < n) ? i + 2 : n - 1;
            int k;

            for (k = start_idx; k <= max_idx; k++) {
                if (component_has_zwc(raw_path + comps[k].raw_offset, comps[k].raw_length))
                    return BLOCKED_SUBPATH_OR_ZWC;
            }
        }
    }

    return NOT_BLOCKED;
}

enum blocked_type fuse_zwc_check(const struct filename* name, const struct pt_regs* regs) {
    if (!name || IS_ERR(name) || !name->name || !name->name[0]) return NOT_BLOCKED;
    if (!path_has_non_ascii_or_control(name->name)) return NOT_BLOCKED;
    if (kernel_getuid(regs) < UNTRUSTED_UID_MIN) return NOT_BLOCKED;
    return get_blocked_type_for_untrusted(name->name);
}
