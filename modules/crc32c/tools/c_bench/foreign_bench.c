// SPDX-License-Identifier: MIT
//
// C/C++ sides of `zig build bench-crc32c` (modules/crc32c/tools/bench.zig), the
// second argument naming which: `google` times google/crc32c 1.1.2's C API
// `crc32c_value` from a shared library built from source with `-march=native`
// (GOOGLE_CRC32C_SO; recipe in tools/bench.zig), `absl` times
// Abseil's CRC-32C engine (`absl::crc_internal::ExtendCrc32cInternal`, the code
// behind `absl::ComputeCrc32c`; on x86-64 it runs `crc32q` streams and PCLMULQDQ
// folding side by side, the successor of google/crc32c) over the buffer that
// program writes. One line per workload: name, ns/op, the CRC. Timing matches
// the Zig and Go sides: double the batch until it takes over 100 ms, then keep
// the best of five.
//
// No headers: the library is loaded with dlopen (ABSL_CRC32C_SO, default the
// Debian/Ubuntu path) and the engine looked up by its mangled name
// (ABSL_CRC32C_SYM; the default carries Debian's inline namespace `debian9`).
// ABI, x86-64 SysV: `crc32c_t` is a trivially copyable 32-bit class (edi), the
// `std::string_view` is libstdc++'s { size_t len; const char *ptr } by value
// (rsi, rdx); the finished CRC comes back in eax. `ComputeCrc32c(buf)` is
// `ExtendCrc32c(crc32c_t{0}, buf)`, which for buffers over 64 bytes is exactly
// this call (64 bytes and less take an inline path in the header; this program
// calls the engine for every size).
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

typedef uint32_t (*extend_fn)(uint32_t crc, size_t len, const char *ptr);
typedef uint32_t (*value_fn)(const char *ptr, size_t len);

static extend_fn extend;
static value_fn value;

static uint32_t run(const char *p, size_t n) { return value ? value(p, n) : extend(0, n, p); }

static const char *default_so = "/usr/lib/x86_64-linux-gnu/libabsl_crc32c.so.20260107";
static const char *default_sym =
    "_ZN4absl7debian912crc_internal20ExtendCrc32cInternalENS0_8crc32c_tESt17basic_string_viewIcSt11char_traitsIcEE";

static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

volatile uint32_t sink;

int main(int argc, char **argv) {
    if (argc != 3) {
        fprintf(stderr, "usage: foreign_bench <work dir> google|absl\n");
        return 2;
    }
    int google = argv[2][0] == 'g';
    const char *so = getenv(google ? "GOOGLE_CRC32C_SO" : "ABSL_CRC32C_SO");
    const char *sym = google ? "crc32c_value" : getenv("ABSL_CRC32C_SYM");
    if (google && !so) {
        fprintf(stderr, "GOOGLE_CRC32C_SO is not set\n");
        return 2;
    }
    void *h = dlopen(so ? so : default_so, RTLD_NOW);
    if (!h) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        return 1;
    }
    void *fp = dlsym(h, sym ? sym : default_sym);
    if (!fp) {
        fprintf(stderr, "dlsym: %s\n", dlerror());
        return 1;
    }
    if (google) value = (value_fn)fp; else extend = (extend_fn)fp;
    char path[4096];
    snprintf(path, sizeof path, "%s/data.bin", argv[1]);
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return 1;
    }
    static char data[1 << 20];
    if (fread(data, 1, sizeof data, f) != sizeof data) {
        fprintf(stderr, "%s: short read\n", path);
        return 1;
    }
    fclose(f);

    static const char *names[] = {"crc_5", "crc_16", "crc_31", "crc_64", "crc_1k", "crc_64k", "crc_1m"};
    static const size_t sizes[] = {5, 16, 31, 64, 1024, 65536, 1 << 20};
    for (int w = 0; w < 7; w++) {
        size_t n = 1;
        for (;;) {
            double t = now_ns();
            for (size_t i = 0; i < n; i++) sink += run(data, sizes[w]);
            if (now_ns() - t > 1e8) break;
            n *= 2;
        }
        double best = 1e300;
        uint32_t crc = 0;
        for (int k = 0; k < 5; k++) {
            double t = now_ns();
            for (size_t i = 0; i < n; i++) {
                crc = run(data, sizes[w]);
                sink = crc;
            }
            double d = now_ns() - t;
            if (d < best) best = d;
        }
        printf("%s\t%.1f\t%u\n", names[w], best / (double)n, crc);
    }
    return 0;
}
