// SPDX-License-Identifier: MIT
//
// C side of `zig build bench-k256` (modules/k256/tools/bench.zig): times
// libsecp256k1 v0.8.0 (the reference), compiled from its own sources together
// with this file (never via its build system; see bench.zig), for the one
// workload named by the second argument, over the inputs the Zig program writes
// into the directory given as the first (sk.bin, peer_sk.bin, hash.bin):
//   secp.pubkey    ec_pubkey_create + ec_pubkey_serialize (compressed)
//   secp.sign      ecdsa_sign_recoverable (RFC 6979) + serialize_compact
//   secp.verify    ecdsa_verify, key and signature parsed once beforehand
//   secp.verify33  ec_pubkey_parse (33-byte compressed) + ecdsa_verify
//   secp.recover   ecdsa_recover (+ serialize compressed)
//   secp.ecdh      ecdh with a hash function that copies x (the secret
//                  variable-base multiply + affine conversion)
// Prints one line: name, ns/op, user-mode cycles/op (0 without a counter),
// bytes per op. The run named `interop` writes this side's compressed public
// key, recoverable signature (r || s || recid) over hash.bin and the ECDH x
// with peer_pk.bin (pk.c.bin, sig.c.bin, ecdh.c.bin), and checks that the Zig
// side's signature (sig.zig.bin) verifies and recovers here.
// Timing matches the Zig side: double the batch until it takes over 100 ms,
// then keep the best of five.
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "secp256k1.h"
#include "secp256k1_ecdh.h"
#include "secp256k1_recovery.h"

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
static void spit(const char *name, const void *b, size_t n) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(b, 1, n, f) != n) { perror(path); exit(1); }
    fclose(f);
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

static void die(const char *what) {
    fprintf(stderr, "%s failed\n", what);
    exit(1);
}

static secp256k1_context *ctx;
static unsigned char *sk, *hash;
static unsigned char pk33[33];
static secp256k1_pubkey pk, peer;
static secp256k1_ecdsa_signature sig;
static secp256k1_ecdsa_recoverable_signature rsig;

static int copy_x(unsigned char *out, const unsigned char *x32, const unsigned char *y32, void *data) {
    (void)y32;
    (void)data;
    memcpy(out, x32, 32);
    return 1;
}

static size_t op_pubkey(void) {
    secp256k1_pubkey p;
    unsigned char out[33];
    size_t l = sizeof out;
    if (!secp256k1_ec_pubkey_create(ctx, &p, sk)) die("pubkey");
    secp256k1_ec_pubkey_serialize(ctx, out, &l, &p, SECP256K1_EC_COMPRESSED);
    sink += out[1];
    return l;
}
static size_t op_sign(void) {
    secp256k1_ecdsa_recoverable_signature s;
    unsigned char out[64];
    int recid;
    if (!secp256k1_ecdsa_sign_recoverable(ctx, &s, hash, sk, NULL, NULL)) die("sign");
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, out, &recid, &s);
    sink += out[0];
    return 64;
}
static size_t op_verify(void) {
    if (!secp256k1_ecdsa_verify(ctx, &sig, hash, &pk)) die("verify");
    return 1;
}
static size_t op_verify33(void) {
    secp256k1_pubkey p;
    if (!secp256k1_ec_pubkey_parse(ctx, &p, pk33, 33)) die("parse");
    if (!secp256k1_ecdsa_verify(ctx, &sig, hash, &p)) die("verify33");
    return 1;
}
static size_t op_recover(void) {
    secp256k1_pubkey p;
    unsigned char out[33];
    size_t l = sizeof out;
    if (!secp256k1_ecdsa_recover(ctx, &p, &rsig, hash)) die("recover");
    secp256k1_ec_pubkey_serialize(ctx, out, &l, &p, SECP256K1_EC_COMPRESSED);
    sink += out[1];
    return l;
}
static size_t op_ecdh(void) {
    unsigned char out[32];
    if (!secp256k1_ecdh(ctx, out, &peer, sk, copy_x, NULL)) die("ecdh");
    sink += out[0];
    return 32;
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: secp_bench <work dir> <workload>\n"); return 2; }
    dir = argv[1];
    const char *w = argv[2];
    fprintf(stderr, "libsecp256k1 v0.8.0 (compiled from source, zig cc -O3 -march=native, x86-64 asm)\n");
    ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (!ctx) return 1;
    sk = slurp("sk.bin", NULL);
    hash = slurp("hash.bin", NULL);
    unsigned char *peer_sk = slurp("peer_sk.bin", NULL);
    if (!secp256k1_ec_pubkey_create(ctx, &pk, sk)) die("pk");
    if (!secp256k1_ec_pubkey_create(ctx, &peer, peer_sk)) die("peer");
    size_t l = 33;
    secp256k1_ec_pubkey_serialize(ctx, pk33, &l, &pk, SECP256K1_EC_COMPRESSED);
    if (!secp256k1_ecdsa_sign_recoverable(ctx, &rsig, hash, sk, NULL, NULL)) die("sign");
    secp256k1_ecdsa_recoverable_signature_convert(ctx, &sig, &rsig);
    cycles_open();
    if (strcmp(w, "interop") == 0) {
        unsigned char out[65];
        int recid;
        spit("pk.c.bin", pk33, 33);
        secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, out, &recid, &rsig);
        out[64] = (unsigned char)recid;
        spit("sig.c.bin", out, 65);
        unsigned char x[32];
        if (!secp256k1_ecdh(ctx, x, &peer, sk, copy_x, NULL)) die("ecdh");
        spit("ecdh.c.bin", x, 32);
        // The Zig side's recoverable signature must verify and recover here.
        unsigned char *z = slurp("sig.zig.bin", NULL);
        secp256k1_ecdsa_recoverable_signature zr;
        secp256k1_ecdsa_signature zs;
        secp256k1_pubkey rec;
        if (!secp256k1_ecdsa_recoverable_signature_parse_compact(ctx, &zr, z, z[64])) die("parse zig signature");
        secp256k1_ecdsa_recoverable_signature_convert(ctx, &zs, &zr);
        if (!secp256k1_ecdsa_verify(ctx, &zs, hash, &pk)) {
            fprintf(stderr, "INTEROP FAILED: libsecp256k1 rejects the Zig module's signature\n");
            return 1;
        }
        unsigned char rec33[33];
        l = 33;
        if (!secp256k1_ecdsa_recover(ctx, &rec, &zr, hash)) die("recover zig signature");
        secp256k1_ec_pubkey_serialize(ctx, rec33, &l, &rec, SECP256K1_EC_COMPRESSED);
        if (memcmp(rec33, pk33, 33) != 0) {
            fprintf(stderr, "INTEROP FAILED: the Zig module's signature recovers another key\n");
            return 1;
        }
        return 0;
    }
    static const struct { const char *name; size_t (*f)(void); } ops[] = {
        {"secp.pubkey", op_pubkey}, {"secp.sign", op_sign},       {"secp.verify", op_verify},
        {"secp.verify33", op_verify33}, {"secp.recover", op_recover}, {"secp.ecdh", op_ecdh},
    };
    for (size_t i = 0; i < sizeof ops / sizeof ops[0]; i++)
        if (strcmp(w, ops[i].name) == 0) { bench(w, ops[i].f); return 0; }
    fprintf(stderr, "unknown workload %s\n", w);
    return 2;
}
