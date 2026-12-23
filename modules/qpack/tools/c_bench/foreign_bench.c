// SPDX-License-Identifier: MIT
//
// C side of `zig build bench-qpack` (modules/qpack/tools/bench.zig): times
// ls-qpack (https://github.com/litespeedtech/ls-qpack, MIT) over the field
// sections the Zig program writes into the directory given as the first
// argument, for the workload named by the second. Prints one line: name,
// ns/op, user-mode cycles/op (0 without a cycle counter), count. `interop`
// instead writes `ref_sizes.txt`, the octets ls-qpack sends per encode
// workload.
//
// One op is a whole connection: a fresh encoder or decoder and every section
// of the input. An encode op counts fields; a decode op counts the octets of
// names and values it produced.
//
// Inputs:
//   <set>.bin       per section: u32 field count, then per field u16 name
//                   length, u16 value length (little-endian), name, value
//   <set>.<t>.enc   the offline-interop blocks: stream id u64 BE (0 = encoder
//                   stream), length u32 BE, octets
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "lsqpack.h"
#include "lsxpack_header.h"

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
static unsigned char *slurp(const char *name, size_t *len) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    fseek(f, 0, SEEK_END);
    long n = ftell(f);
    fseek(f, 0, SEEK_SET);
    unsigned char *b = malloc(n > 0 ? (size_t)n : 1);
    if (fread(b, 1, (size_t)n, f) != (size_t)n) { fprintf(stderr, "short %s\n", path); exit(1); }
    fclose(f);
    if (len) *len = (size_t)n;
    return b;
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

#define CAPACITY 4096
#define BLOCKED 100

struct section { struct lsxpack_header *fields; unsigned n; };
static struct section *sections;
static size_t n_sections;
static unsigned char *blocks;
static size_t blocks_len;
static unsigned capacity;
static size_t sent;

static void die(const char *what) {
    fprintf(stderr, "%s failed\n", what);
    exit(1);
}

static void load_sections(const char *file) {
    size_t len, at = 0, cap = 0;
    unsigned char *b = slurp(file, &len);
    while (at < len) {
        uint32_t n;
        memcpy(&n, b + at, 4);
        at += 4;
        if (n_sections == cap) {
            cap = cap ? 2 * cap : 256;
            sections = realloc(sections, cap * sizeof *sections);
        }
        struct section *s = &sections[n_sections++];
        s->n = n;
        s->fields = calloc(n ? n : 1, sizeof *s->fields);
        for (unsigned i = 0; i < n; i++) {
            uint16_t nl, vl;
            memcpy(&nl, b + at, 2);
            memcpy(&vl, b + at + 2, 2);
            at += 4;
            lsxpack_header_set_offset2(&s->fields[i], (char *)b + at, 0, nl, nl, vl);
            at += (size_t)nl + vl;
        }
    }
}

// An acknowledgment for every section that references the dynamic table (its
// Required Insert Count is not zero), as a peer with no delay would send.
static void acknowledge(struct lsqpack_enc *enc, uint64_t stream_id) {
    unsigned char b[12];
    size_t n = 0;
    if (stream_id < 127) b[n++] = 0x80 | (unsigned char)stream_id;
    else {
        uint64_t v = stream_id - 127;
        b[n++] = 0xff;
        while (v >= 128) { b[n++] = 0x80 | (v & 127); v >>= 7; }
        b[n++] = (unsigned char)v;
    }
    if (lsqpack_enc_decoder_in(enc, b, n) != 0) die("acknowledgment");
}

static size_t enc(void) {
    static unsigned char ins[1 << 16], sec[1 << 16], pref[64], sdtc[64];
    struct lsqpack_enc e;
    size_t sdtc_sz = sizeof sdtc, fields = 0;
    if (lsqpack_enc_init(&e, NULL, capacity, capacity, capacity ? BLOCKED : 0, (enum lsqpack_enc_opts)0,
                         sdtc, &sdtc_sz) != 0) die("enc_init");
    sent = capacity ? sdtc_sz : 0;
    for (size_t s = 0; s < n_sections; s++) {
        size_t ins_off = 0, sec_off = 0;
        if (lsqpack_enc_start_header(&e, s + 1, 0) != 0) die("start_header");
        for (unsigned i = 0; i < sections[s].n; i++) {
            size_t ins_sz = sizeof ins - ins_off, sec_sz = sizeof sec - sec_off;
            if (lsqpack_enc_encode(&e, ins + ins_off, &ins_sz, sec + sec_off, &sec_sz, &sections[s].fields[i],
                                   (enum lsqpack_enc_flags)0) != LQES_OK) die("encode");
            ins_off += ins_sz;
            sec_off += sec_sz;
        }
        ssize_t p = lsqpack_enc_end_header(&e, pref, sizeof pref, NULL);
        if (p <= 0) die("end_header");
        sent += ins_off + (size_t)p + sec_off;
        fields += sections[s].n;
        sink += ins[0] + sec[0];
        if (pref[0] != 0) acknowledge(&e, s + 1);
    }
    lsqpack_enc_cleanup(&e);
    return fields;
}

static size_t produced;
static char field_buf[LSXPACK_MAX_STRLEN];
static struct lsxpack_header xhdr;
static void unblocked(void *ctx) { (void)ctx; die("unexpected blocked section"); }
static struct lsxpack_header *prepare(void *ctx, struct lsxpack_header *x, size_t space) {
    (void)ctx;
    if (space > sizeof field_buf) return NULL;
    if (x) { x->val_len = (lsxpack_strlen_t)space; return x; }
    lsxpack_header_prepare_decode(&xhdr, field_buf, 0, space);
    return &xhdr;
}
static int process(void *ctx, struct lsxpack_header *x) {
    (void)ctx;
    produced += (size_t)x->name_len + x->val_len;
    sink += (unsigned char)field_buf[0];
    return 0;
}
static const struct lsqpack_dec_hset_if hset = {
    .dhi_unblocked = unblocked,
    .dhi_prepare_decode = prepare,
    .dhi_process_header = process,
};

static size_t dec(void) {
    struct lsqpack_dec d;
    size_t at = 0;
    produced = 0;
    lsqpack_dec_init(&d, NULL, capacity, BLOCKED, &hset, (enum lsqpack_dec_opts)0);
    while (at + 12 <= blocks_len) {
        uint64_t id = 0;
        uint32_t len = 0;
        for (int i = 0; i < 8; i++) id = id << 8 | blocks[at + i];
        for (int i = 8; i < 12; i++) len = len << 8 | blocks[at + i];
        at += 12;
        if (id == 0) {
            if (lsqpack_dec_enc_in(&d, blocks + at, len) != 0) die("enc_in");
        } else {
            const unsigned char *p = blocks + at;
            unsigned char ack[LSQPACK_LONGEST_HEADER_ACK];
            size_t ack_sz = sizeof ack;
            if (lsqpack_dec_header_in(&d, &d, id, len, &p, len, ack, &ack_sz) != LQRHS_DONE) die("header_in");
        }
        at += len;
    }
    lsqpack_dec_cleanup(&d);
    return produced;
}

// `enc_static_req`, `dec_dyn_resp`, ...: direction, table, set.
static size_t (*load(const char *name))(void) {
    char kind[8], table[8], set[8], file[64];
    if (sscanf(name, "%7[^_]_%7[^_]_%7s", kind, table, set) != 3) die("workload name");
    capacity = strcmp(table, "dyn") == 0 ? CAPACITY : 0;
    if (strcmp(kind, "enc") == 0) {
        n_sections = 0;
        snprintf(file, sizeof file, "%s.bin", set);
        load_sections(file);
        return enc;
    }
    snprintf(file, sizeof file, "%s.%u.enc", set, capacity);
    blocks = slurp(file, &blocks_len);
    return dec;
}

int main(int argc, char **argv) {
    if (argc != 3) die("usage: foreign_bench DIR WORKLOAD");
    dir = argv[1];
    fprintf(stderr, "ls-qpack %d.%d.%d\n", LSQPACK_MAJOR_VERSION, LSQPACK_MINOR_VERSION, LSQPACK_PATCH_VERSION);
    if (strcmp(argv[2], "interop") == 0) {
        static const char *names[] = {"enc_static_req", "enc_static_resp", "enc_dyn_req", "enc_dyn_resp"};
        char path[4096];
        snprintf(path, sizeof path, "%s/ref_sizes.txt", dir);
        FILE *f = fopen(path, "w");
        if (!f) die("ref_sizes.txt");
        for (size_t i = 0; i < 4; i++) {
            size_t (*op)(void) = load(names[i]);
            op();
            fprintf(f, "%s %zu\n", names[i], sent);
        }
        fclose(f);
        return 0;
    }
    cycles_open();
    bench(argv[2], load(argv[2]));
    return 0;
}
