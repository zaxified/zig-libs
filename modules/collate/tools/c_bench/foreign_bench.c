// SPDX-License-Identifier: MIT
//
// C side of `zig build bench-collate` (modules/collate/tools/bench.zig): times
// ICU4C's collator over the corpora the Zig program writes into the directory
// given as the first argument, for the workload named by the second:
//   c_<w>   ucol_strcollUTF8 over the 512 pairs (string 2j, string 2j+1) of
//           workload <w>; count = sum of (result + 1), which must agree
//   x_<w>   diagnostic: the result (-1, 0, 1) of every pair, one per line
//   k_<w>   UTF-8 -> UTF-16 (u_strFromUTF8, as PostgreSQL's pg_strxfrm_icu
//           does) + ucol_getSortKey over the 1024 strings; count = strings
//           (the key formats differ, so key bytes cannot be compared)
// `manifest.tsv` in the directory: `<w> TAB <ICU locale> TAB <corpus file>`.
// Prints one line: name, ns/op, user-mode cycles/op (0 without a counter),
// count. The banner (stderr) names the ICU version.
// Build: zig cc -O3 -march=native foreign_bench.c libicui18n.so libicuuc.so
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <unicode/ucol.h>
#include <unicode/ustring.h>
#include <unicode/uversion.h>

// ---- shared harness (same in every module's c_bench) ----
static const char *dir;
static int cyc_fd = -1;
static volatile size_t sink;
static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}
static void cycles_open(void) {
    struct perf_event_attr a;
    memset(&a, 0, sizeof a);
    a.type = PERF_TYPE_HARDWARE;
    a.size = sizeof a;
    a.config = PERF_COUNT_HW_CPU_CYCLES;
    a.exclude_kernel = 1;
    a.exclude_hv = 1;
    cyc_fd = (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
}
static unsigned long long cycles_read(void) {
    unsigned long long v = 0;
    if (cyc_fd < 0 || read(cyc_fd, &v, sizeof v) != sizeof v) return 0;
    return v;
}
static void bench(const char *name, size_t (*f)(void)) {
    size_t n = 1;
    for (;;) {
        double t = now_ns();
        for (size_t i = 0; i < n; i++) sink += f();
        if (now_ns() - t > 1e8) break;
        n *= 2;
    }
    double best = 1e300, bestc = 1e300;
    size_t count = 0;
    for (int k = 0; k < 5; k++) {
        double t = now_ns();
        unsigned long long c0 = cycles_read();
        for (size_t i = 0; i < n; i++) count = f();
        double c = (double)(cycles_read() - c0);
        double d = now_ns() - t;
        if (d < best) best = d;
        if (c < bestc) bestc = c;
    }
    printf("%s\t%.1f\t%.1f\t%zu\n", name, best / (double)n, cyc_fd < 0 ? 0.0 : bestc / (double)n, count);
}
// ---- end shared harness ----

#define MAXS 4096
static char *str[MAXS];
static int len[MAXS];
static int nstr;
static UCollator *coll;
static UChar *u16;
static uint8_t *keybuf;

static void load(const char *file) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, file);
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, f)) > 0) {
        if (line[n - 1] == '\n') line[--n] = 0;
        if (nstr >= MAXS) { fprintf(stderr, "too many strings\n"); exit(1); }
        str[nstr] = strdup(line);
        len[nstr++] = (int)n;
    }
    fclose(f);
}

static size_t cmp_all(void) {
    size_t acc = 0;
    for (int j = 0; j + 1 < nstr; j += 2) {
        UErrorCode st = U_ZERO_ERROR;
        UCollationResult r = ucol_strcollUTF8(coll, str[j], len[j], str[j + 1], len[j + 1], &st);
        acc += (size_t)(r + 1);
    }
    return acc;
}
static size_t key_all(void) {
    size_t bytes = 0;
    for (int j = 0; j < nstr; j++) {
        UErrorCode st = U_ZERO_ERROR;
        int32_t ulen = 0;
        u_strFromUTF8(u16, 1024, &ulen, str[j], len[j], &st);
        bytes += (size_t)ucol_getSortKey(coll, u16, ulen, keybuf, 4096);
    }
    sink += bytes;
    return (size_t)nstr;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: foreign_bench <work dir> <workload>\n"); return 2; }
    dir = argv[1];
    const char *w = argv[2];
    UVersionInfo uv, cv;
    char vs[U_MAX_VERSION_STRING_LENGTH], cs[U_MAX_VERSION_STRING_LENGTH];
    u_getVersion(uv);
    u_versionToString(uv, vs);
    UErrorCode st = U_ZERO_ERROR;
    coll = ucol_open("", &st);
    ucol_getVersion(coll, cv);
    u_versionToString(cv, cs);
    ucol_close(coll);
    fprintf(stderr, "ICU4C %s (collator data %s)\n", vs, cs);
    if (w[1] != '_' || (w[0] != 'c' && w[0] != 'k' && w[0] != 'x')) { fprintf(stderr, "bad workload %s\n", w); return 2; }
    // manifest
    char path[4096], row[512], loc[64] = "", file[128] = "";
    snprintf(path, sizeof path, "%s/manifest.tsv", dir);
    FILE *m = fopen(path, "r");
    if (!m) { perror(path); return 1; }
    int found = 0;
    while (fgets(row, sizeof row, m)) {
        char name[128];
        char *t1 = strchr(row, '\t');
        if (!t1) continue;
        *t1 = 0;
        snprintf(name, sizeof name, "%s", row);
        char *t2 = strchr(t1 + 1, '\t');
        if (!t2) continue;
        *t2 = 0;
        char *nl = strchr(t2 + 1, '\n');
        if (nl) *nl = 0;
        if (strcmp(name, w + 2) == 0) {
            snprintf(loc, sizeof loc, "%s", t1 + 1);
            snprintf(file, sizeof file, "%s", t2 + 1);
            found = 1;
        }
    }
    fclose(m);
    if (!found) { fprintf(stderr, "workload %s not in the manifest\n", w); return 2; }
    st = U_ZERO_ERROR;
    coll = ucol_open(loc, &st);
    if (U_FAILURE(st)) { fprintf(stderr, "ucol_open(%s): %s\n", loc, u_errorName(st)); return 1; }
    load(file);
    u16 = malloc(1024 * sizeof(UChar));
    keybuf = malloc(4096);
    if (w[0] == 'x') { // diagnostic: one result per pair, no timing
        for (int j = 0; j + 1 < nstr; j += 2) {
            UErrorCode e = U_ZERO_ERROR;
            printf("%d\n", (int)ucol_strcollUTF8(coll, str[j], len[j], str[j + 1], len[j + 1], &e));
        }
        return 0;
    }
    cycles_open();
    bench(w, w[0] == 'c' ? cmp_all : key_all);
    return 0;
}
