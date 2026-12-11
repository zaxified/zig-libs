// SPDX-License-Identifier: MIT
//
// C side of `zig build bench-falcon` (modules/falcon/tools/bench.zig): times
// the Falcon Round-3 reference implementation (falcon-sign.info,
// Falcon-impl-20211101, MIT) through its public API (`falcon.h`), compiled
// with the reference's own sources by `zig cc` (never via its Makefile).
// The FP lane is chosen at compile time by the Zig program: FALCON_FPEMU
// (integer-emulated FP, as this module) or FALCON_FPNATIVE (+ AVX2/FMA).
//
// Arguments: <dir> <logn>. Reads from <dir> the key pair the Zig side
// generated (sk_<logn>.bin, pk_<logn>.bin), msg.bin, and the Zig side's
// signature in the reference's compressed format (sig_zig_<logn>.bin); exits
// non-zero unless it verifies here. Writes sig_c_<logn>.bin (a compressed
// signature of msg.bin by `falcon_sign_dyn`) for the Zig side to verify.
// One line per workload on stdout: name, ns/op, ops per call. Timing matches
// the Zig side: double the batch until it takes over 100 ms, then keep the
// best of five.
#define _POSIX_C_SOURCE 199309L // clock_gettime
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "falcon.h"

static double now_ns(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

static size_t slurp(const char *dir, const char *name, unsigned char *b, size_t cap) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "rb");
    if (!f) { perror(path); exit(1); }
    size_t n = fread(b, 1, cap, f);
    fclose(f);
    return n;
}

static void spit(const char *dir, const char *name, const unsigned char *b, size_t len) {
    char path[4096];
    snprintf(path, sizeof path, "%s/%s", dir, name);
    FILE *f = fopen(path, "wb");
    if (!f || fwrite(b, 1, len, f) != len) { perror(path); exit(1); }
    fclose(f);
}

#define MAXLOGN 10
static unsigned logn;
static unsigned char sk[FALCON_PRIVKEY_SIZE(MAXLOGN)];
static unsigned char pk[FALCON_PUBKEY_SIZE(MAXLOGN)];
static unsigned char sig[FALCON_SIG_COMPRESSED_MAXSIZE(MAXLOGN)];
static size_t sig_len;
static unsigned char msg[64];
static size_t msg_len;
static unsigned char *ek;
static unsigned char *tmp;
static size_t tmp_len;
static shake256_context rng;
static volatile int sink;

static int op_keygen(void) {
    unsigned char s[FALCON_PRIVKEY_SIZE(MAXLOGN)], p[FALCON_PUBKEY_SIZE(MAXLOGN)];
    return falcon_keygen_make(&rng, logn, s, FALCON_PRIVKEY_SIZE(logn), p, FALCON_PUBKEY_SIZE(logn), tmp, tmp_len);
}
static int op_sign(void) {
    unsigned char s[FALCON_SIG_COMPRESSED_MAXSIZE(MAXLOGN)];
    size_t len = sizeof s;
    return falcon_sign_dyn(&rng, s, &len, FALCON_SIG_COMPRESSED, sk, FALCON_PRIVKEY_SIZE(logn), msg, msg_len, tmp, tmp_len);
}
static int op_expand(void) {
    return falcon_expand_privkey(ek, FALCON_EXPANDEDKEY_SIZE(logn), sk, FALCON_PRIVKEY_SIZE(logn), tmp, tmp_len);
}
static int op_sign_tree(void) {
    unsigned char s[FALCON_SIG_COMPRESSED_MAXSIZE(MAXLOGN)];
    size_t len = sizeof s;
    return falcon_sign_tree(&rng, s, &len, FALCON_SIG_COMPRESSED, ek, msg, msg_len, tmp, tmp_len);
}
static int op_verify(void) {
    return falcon_verify(sig, sig_len, FALCON_SIG_COMPRESSED, pk, FALCON_PUBKEY_SIZE(logn), msg, msg_len, tmp, tmp_len);
}

static void bench(const char *name, int (*op)(void)) {
    size_t n = 1;
    for (;;) {
        double t = now_ns();
        for (size_t i = 0; i < n; i++) sink += op();
        if (now_ns() - t > 1e8) break;
        n *= 2;
    }
    double best = 1e300;
    for (int k = 0; k < 5; k++) {
        double t = now_ns();
        for (size_t i = 0; i < n; i++)
            if (op() != 0) { fprintf(stderr, "%s failed\n", name); exit(1); }
        double d = now_ns() - t;
        if (d < best) best = d;
    }
    printf("%s\t%.1f\t1\n", name, best / (double)n);
    fflush(stdout);
}

int main(int argc, char **argv) {
    if (argc != 3) { fprintf(stderr, "usage: %s <dir> <logn>\n", argv[0]); return 2; }
    const char *dir = argv[1];
    logn = (unsigned)atoi(argv[2]);
    if (logn != 9 && logn != 10) { fprintf(stderr, "logn must be 9 or 10\n"); return 2; }

    char name[64];
    snprintf(name, sizeof name, "sk_%u.bin", logn);
    if (slurp(dir, name, sk, sizeof sk) != FALCON_PRIVKEY_SIZE(logn)) { fprintf(stderr, "bad %s\n", name); return 1; }
    snprintf(name, sizeof name, "pk_%u.bin", logn);
    if (slurp(dir, name, pk, sizeof pk) != FALCON_PUBKEY_SIZE(logn)) { fprintf(stderr, "bad %s\n", name); return 1; }
    msg_len = slurp(dir, "msg.bin", msg, sizeof msg);

    size_t t1 = FALCON_TMPSIZE_KEYGEN(logn), t2 = FALCON_TMPSIZE_SIGNDYN(logn), t3 = FALCON_TMPSIZE_SIGNTREE(logn);
    size_t t4 = FALCON_TMPSIZE_EXPANDPRIV(logn), t5 = FALCON_TMPSIZE_VERIFY(logn);
    tmp_len = t1;
    if (t2 > tmp_len) tmp_len = t2;
    if (t3 > tmp_len) tmp_len = t3;
    if (t4 > tmp_len) tmp_len = t4;
    if (t5 > tmp_len) tmp_len = t5;
    tmp = malloc(tmp_len);
    ek = malloc(FALCON_EXPANDEDKEY_SIZE(logn));
    if (!tmp || !ek) { fprintf(stderr, "out of memory\n"); return 1; }

    static const unsigned char seed[] = "zig-libs bench-falcon";
    shake256_init_prng_from_seed(&rng, seed, sizeof seed - 1);

    // Interop: the Zig side's signature must verify here.
    unsigned char zsig[FALCON_SIG_COMPRESSED_MAXSIZE(MAXLOGN)];
    snprintf(name, sizeof name, "sig_zig_%u.bin", logn);
    size_t zlen = slurp(dir, name, zsig, sizeof zsig);
    if (falcon_verify(zsig, zlen, FALCON_SIG_COMPRESSED, pk, FALCON_PUBKEY_SIZE(logn), msg, msg_len, tmp, tmp_len) != 0) {
        fprintf(stderr, "the Zig module's signature does not verify under the reference\n");
        return 1;
    }
    // And ours for the Zig side; the expanded key must sign too.
    sig_len = sizeof sig;
    if (falcon_sign_dyn(&rng, sig, &sig_len, FALCON_SIG_COMPRESSED, sk, FALCON_PRIVKEY_SIZE(logn), msg, msg_len, tmp, tmp_len) != 0) {
        fprintf(stderr, "falcon_sign_dyn failed\n");
        return 1;
    }
    snprintf(name, sizeof name, "sig_c_%u.bin", logn);
    spit(dir, name, sig, sig_len);
    if (op_expand() != 0 || op_sign_tree() != 0) { fprintf(stderr, "expanded-key signing failed\n"); return 1; }

#if defined(FALCON_FPEMU) && FALCON_FPEMU
    fprintf(stderr, "Falcon Round-3 reference (Falcon-impl-20211101), FALCON_FPEMU, zig cc -O3\n");
#else
    fprintf(stderr, "Falcon Round-3 reference (Falcon-impl-20211101), FALCON_FPNATIVE + AVX2/FMA, zig cc -O3\n");
#endif
    bench("keygen", op_keygen);
    bench("sign", op_sign);
    bench("expand", op_expand);
    bench("sign_expanded", op_sign_tree);
    bench("verify", op_verify);
    return 0;
}
