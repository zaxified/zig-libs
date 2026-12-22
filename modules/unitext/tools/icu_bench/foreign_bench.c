// SPDX-License-Identifier: MIT
//
// Field side of the `fold_*` rows of `zig build bench-unitext`
// (modules/unitext/tools/bench.zig): ICU's `usearch` with the root collator at
// primary strength (case- and accent-insensitive), the relative of
// `findFolded` named in SPEC.md. Reads the corpus the Zig program writes into
// the directory given as the first argument and counts every match of the
// workload's needle, each search starting where the previous match ended.
// Prints one line: name, ns/op, matches (the count the Zig side must agree
// on). The UTF-8 corpus is converted to UTF-16 once, outside the timing: ICU
// searches UTF-16, `findFolded` reads the UTF-8 itself.
//
// ICU's headers are not installed on every host, so the few prototypes used
// are declared here (the C API, stable since ICU 4.x). ICU exports them with
// the major version as a suffix (`usearch_first_78`): `-DICU_MAJOR=N`.
// Timing matches the other sides: double the batch until it takes over
// 100 ms, then keep the best of five.
//
//   fold_cs     needle "kotouc" over corpus_cs.txt (Czech)
//   fold_mixed  needle "creme"  over corpus.txt (the mixed-script corpus)
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef ICU_MAJOR
#define ICU_MAJOR 78
#endif
#define ICU_CAT2(a, b) a##_##b
#define ICU_CAT(a, b) ICU_CAT2(a, b)
#define ICU(f) ICU_CAT(f, ICU_MAJOR)
#define ICU_STR2(x) #x
#define ICU_STR(x) ICU_STR2(x)

typedef uint16_t UChar;
typedef int UErrorCode; // U_ZERO_ERROR = 0, a failure is > 0
typedef struct UCollator UCollator;
typedef struct UStringSearch UStringSearch;
typedef struct UBreakIterator UBreakIterator;

UChar *ICU(u_strFromUTF8)(UChar *dest, int32_t cap, int32_t *len, const char *src, int32_t src_len, UErrorCode *err);
const char *ICU(u_errorName)(UErrorCode err);
UCollator *ICU(ucol_open)(const char *loc, UErrorCode *err);
void ICU(ucol_setStrength)(UCollator *c, int strength); // UCOL_PRIMARY = 0
UStringSearch *ICU(usearch_openFromCollator)(const UChar *pat, int32_t pat_len, const UChar *text, int32_t text_len,
                                             const UCollator *c, UBreakIterator *bi, UErrorCode *err);
int32_t ICU(usearch_first)(UStringSearch *s, UErrorCode *err);
int32_t ICU(usearch_next)(UStringSearch *s, UErrorCode *err);

static void check(UErrorCode e, const char *what) {
    if (e > 0) {
        fprintf(stderr, "%s: %s\n", what, ICU(u_errorName)(e));
        exit(1);
    }
}

static UChar *utf16(const char *s, int32_t n, int32_t *len) {
    UErrorCode e = 0;
    ICU(u_strFromUTF8)(NULL, 0, len, s, n, &e); // preflight: U_BUFFER_OVERFLOW_ERROR
    UChar *u = malloc(sizeof(UChar) * (size_t)(*len + 1));
    if (!u) exit(1);
    e = 0;
    ICU(u_strFromUTF8)(u, *len + 1, len, s, n, &e);
    check(e, "u_strFromUTF8");
    return u;
}

static uint64_t count(UStringSearch *s) {
    UErrorCode e = 0;
    uint64_t n = 0;
    for (int32_t p = ICU(usearch_first)(s, &e); p != -1; p = ICU(usearch_next)(s, &e)) {
        check(e, "usearch");
        n++;
    }
    check(e, "usearch");
    return n;
}

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: foreign_bench <dir> <workload>\n");
        return 2;
    }
    const char *file, *needle;
    if (strcmp(argv[2], "fold_cs") == 0) {
        file = "corpus_cs.txt";
        needle = "kotouc";
    } else if (strcmp(argv[2], "fold_mixed") == 0) {
        file = "corpus.txt";
        needle = "creme";
    } else {
        fprintf(stderr, "unknown workload %s\n", argv[2]);
        return 2;
    }
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", argv[1], file);
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return 1;
    }
    fseek(f, 0, SEEK_END);
    long size = ftell(f);
    fseek(f, 0, SEEK_SET);
    char *buf = malloc((size_t)size);
    if (!buf || fread(buf, 1, (size_t)size, f) != (size_t)size) return 1;
    fclose(f);
    int32_t text_len, pat_len;
    UChar *text = utf16(buf, (int32_t)size, &text_len);
    UChar *pat = utf16(needle, (int32_t)strlen(needle), &pat_len);
    UErrorCode e = 0;
    UCollator *coll = ICU(ucol_open)("", &e);
    check(e, "ucol_open");
    ICU(ucol_setStrength)(coll, 0);
    UStringSearch *s = ICU(usearch_openFromCollator)(pat, pat_len, text, text_len, coll, NULL, &e);
    check(e, "usearch_openFromCollator");
    fprintf(stderr, "ICU %s usearch, root collator, primary strength\n", ICU_STR(ICU_MAJOR));

    uint64_t n = 1, c = 0;
    for (;;) {
        double t = now();
        for (uint64_t i = 0; i < n; i++) c = count(s);
        if (now() - t > 100e6) break;
        n *= 2;
    }
    double best = 1e300;
    for (int r = 0; r < 5; r++) {
        double t = now();
        for (uint64_t i = 0; i < n; i++) c = count(s);
        double d = now() - t;
        if (d < best) best = d;
    }
    printf("%s\t%.3f\t%llu\n", argv[2], best / (double)n, (unsigned long long)c);
    return 0;
}
