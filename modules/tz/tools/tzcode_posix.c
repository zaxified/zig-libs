// SPDX-License-Identifier: MIT

// The deciding oracle of gen_posix_kat.py: IANA tzcode (localtime.c, public
// domain, not in this repository) evaluating POSIX TZ strings through
// tzalloc/localtime_rz. Same interface as go_posix/main.go: one string per
// line on stdin; per string one JSON object with the offset at argv[1] and
// every change before argv[2]. gen_posix_kat.py builds and runs it.

#include "private.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct off {
    long off;
    int dst;
};

static struct off at(timezone_t z, int64_t u) {
    time_t t = (time_t)u;
    struct tm tm;
    if (localtime_rz(z, &t, &tm) == NULL) {
        fprintf(stderr, "localtime_rz failed at %" PRId64 "\n", u);
        exit(1);
    }
    return (struct off){tm.tm_gmtoff, tm.tm_isdst > 0};
}

static int same(struct off a, struct off b) { return a.off == b.off && a.dst == b.dst; }

static const char *yes(int b) { return b ? "true" : "false"; }

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    const int64_t lo = strtoll(argv[1], NULL, 10), hi = strtoll(argv[2], NULL, 10);
    char s[256];
    while (fgets(s, sizeof s, stdin)) {
        s[strcspn(s, "\n")] = 0;
        timezone_t z = tzalloc(s);
        if (z == NULL) {
            fprintf(stderr, "tzalloc refused %s\n", s);
            return 1;
        }
        struct off o = at(z, lo);
        printf("{\"s\":\"%s\",\"first\":{\"off\":%ld,\"dst\":%s},\"changes\":[", s, o.off, yes(o.dst));
        const char *sep = "";
        for (int64_t u = lo; u < hi;) {
            const int64_t v = u + 3600 < hi ? u + 3600 : hi;
            if (same(at(z, v), o)) {
                u = v;
                continue;
            }
            int64_t a = u, b = v;
            while (b - a > 1) {
                const int64_t m = a + (b - a) / 2;
                if (same(at(z, m), o)) a = m;
                else b = m;
            }
            o = at(z, b);
            u = b;
            printf("%s[%" PRId64 ",%ld,%s]", sep, b, o.off, yes(o.dst));
            sep = ",";
        }
        printf("]}\n");
        tzfree(z);
    }
    return 0;
}
