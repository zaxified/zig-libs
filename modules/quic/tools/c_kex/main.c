// SPDX-License-Identifier: MIT
//
// One TLS 1.3 handshake, each side on a thread of its own, joined by memory: the loop of `../kex_audit.zig` over the
// system OpenSSL 3 (no headers needed; prototypes as in tlsserver's c_bench). Same arguments and output; tcp only,
// full and resumed only.
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

typedef void SSL, SSL_CTX, SSL_METHOD, SSL_SESSION, BIO, BIO_METHOD, X509_VERIFY_PARAM;
const SSL_METHOD *TLS_server_method(void);
const SSL_METHOD *TLS_client_method(void);
SSL_CTX *SSL_CTX_new(const SSL_METHOD *m);
long SSL_CTX_ctrl(SSL_CTX *, int, long, void *);
int SSL_CTX_set_ciphersuites(SSL_CTX *, const char *);
int SSL_CTX_set_num_tickets(SSL_CTX *, size_t);
int SSL_CTX_use_certificate_chain_file(SSL_CTX *, const char *);
int SSL_CTX_use_PrivateKey_file(SSL_CTX *, const char *, int);
int SSL_CTX_load_verify_locations(SSL_CTX *, const char *, const char *);
void SSL_CTX_set_verify(SSL_CTX *, int, void *);
void SSL_CTX_sess_set_new_cb(SSL_CTX *, int (*)(SSL *, SSL_SESSION *));
SSL *SSL_new(SSL_CTX *);
void SSL_free(SSL *);
void SSL_set_shutdown(SSL *, int);
long SSL_ctrl(SSL *, int, long, void *);
int SSL_set1_host(SSL *, const char *);
void SSL_set_bio(SSL *, BIO *, BIO *);
void SSL_set_accept_state(SSL *);
void SSL_set_connect_state(SSL *);
int SSL_do_handshake(SSL *);
int SSL_get_error(const SSL *, int);
int SSL_read(SSL *, void *, int);
int SSL_is_init_finished(const SSL *);
int SSL_set_session(SSL *, SSL_SESSION *);
void SSL_SESSION_free(SSL_SESSION *);
int SSL_session_reused(const SSL *);
BIO *BIO_new(const BIO_METHOD *);
const BIO_METHOD *BIO_s_mem(void);
int BIO_read(BIO *, void *, int);
int BIO_write(BIO *, const void *, int);
void ERR_print_errors_fp(FILE *);
int CRYPTO_set_mem_functions(void *(*)(size_t, const char *, int), void *(*)(void *, size_t, const char *, int), void (*)(void *, const char *, int));

#define BATCH 64
static int profile, secs = 1, resumed;
static const char *args[8];
static SSL_CTX *sctx, *cctx;
static SSL_SESSION *session;
static struct { _Atomic unsigned turn; int over, stop; size_t len[2]; unsigned char buf[2][65536]; } l;
static __thread unsigned long heap_n, heap_b;

static void *m_alloc(size_t n, const char *f, int x) { (void)f; (void)x; heap_n++; heap_b += n; return malloc(n); }
static void *m_realloc(void *p, size_t n, const char *f, int x) { (void)f; (void)x; heap_n++; heap_b += n; return realloc(p, n); }
static void m_free(void *p, const char *f, int x) { (void)f; (void)x; free(p); }

__attribute__((noinline)) void wait_turn(unsigned me) { while (atomic_load_explicit(&l.turn, memory_order_acquire) != me) __builtin_ia32_pause(); }
static void give(unsigned me) { atomic_store_explicit(&l.turn, 1 - me, memory_order_release); }
static void die(const char *s) { fprintf(stderr, "%s\n", s); ERR_print_errors_fp(stderr); exit(1); }

struct meter { int fd; double t0; unsigned long c0, ops, n0, b0, n, b; double ns, cyc; double rows[2][1 << 16]; int count; };
static struct meter meters[2];
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * 1e9 + t.tv_nsec; }
static unsigned long cycles(struct meter *m) { unsigned long v = 0; if (read(m->fd, &v, 8) != 8) return 0; return v; }
static void begin(struct meter *m, const char *name, int cpu) {
    prctl(PR_SET_NAME, name, 0, 0, 0);
    cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu, &s); sched_setaffinity(0, sizeof s, &s);
    struct perf_event_attr a; memset(&a, 0, sizeof a);
    a.type = PERF_TYPE_HARDWARE; a.size = sizeof a; a.config = PERF_COUNT_HW_CPU_CYCLES; a.exclude_kernel = 1; a.exclude_hv = 1;
    m->fd = syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
}
static void start(struct meter *m) { if (profile) return; m->n0 = heap_n; m->b0 = heap_b; m->c0 = cycles(m); m->t0 = now(); }
static void stop(struct meter *m) { if (profile) return; double t = now(); m->cyc += cycles(m) - m->c0; m->ns += t - m->t0; m->n += heap_n - m->n0; m->b += heap_b - m->b0; }
static void next(struct meter *m) {
    if (++m->ops % BATCH) return;
    m->rows[0][m->count] = m->ns / BATCH; m->rows[1][m->count++] = m->cyc / BATCH; m->ns = m->cyc = 0;
}
static int cmp(const void *a, const void *b) { double x = *(double *)a, y = *(double *)b; return (x > y) - (x < y); }
static double median(struct meter *m, int i) { qsort(m->rows[i], m->count, 8, cmp); return m->rows[i][m->count / 2]; }

static int on_session(SSL *s, SSL_SESSION *x) { (void)s; if (session) SSL_SESSION_free(session); session = x; return 1; }

// Takes what came, goes on, puts what is to be sent into `buf[me]`.
static void turn(SSL *s, BIO *in, BIO *out, int me) {
    if (l.len[1 - me]) BIO_write(in, l.buf[1 - me], l.len[1 - me]);
    if (!SSL_is_init_finished(s)) {
        int r = SSL_do_handshake(s);
        if (r != 1 && SSL_get_error(s, r) != 2) die("handshake");
    }
    if (SSL_is_init_finished(s)) { char b[16]; if (SSL_read(s, b, sizeof b) > 0) die("data"); }
    int n = BIO_read(out, l.buf[me], sizeof l.buf[me]);
    l.len[me] = n > 0 ? n : 0;
}

static void *server(void *x) {
    (void)x; struct meter *m = &meters[1]; begin(m, "kx-server", 0);
    for (;;) {
        wait_turn(1);
        if (l.stop) return 0;
        start(m);
        SSL *s = SSL_new(sctx); BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
        SSL_set_bio(s, in, out); SSL_set_accept_state(s);
        while (!l.over) { turn(s, in, out, 1); stop(m); give(1); wait_turn(1); start(m); }
        if (!SSL_is_init_finished(s)) die("server not done");
        if (m->ops > BATCH && SSL_session_reused(s) != resumed) die("server: resumption");
        SSL_set_shutdown(s, 3); SSL_free(s);
        stop(m); l.over = 0; give(1); next(m);
    }
}
static void *client(void *x) {
    (void)x; struct meter *m = &meters[0]; begin(m, "kx-client", 1);
    double since = now();
    while (m->ops % BATCH || now() - since < secs * 1e9) {
        start(m);
        SSL *s = SSL_new(cctx); BIO *in = BIO_new(BIO_s_mem()), *out = BIO_new(BIO_s_mem());
        SSL_set_bio(s, in, out); SSL_set_connect_state(s);
        SSL_ctrl(s, 55, 0, "bench.example.test"); SSL_set1_host(s, "bench.example.test");
        if (resumed && session) SSL_set_session(s, session);
        l.len[1] = 0;
        for (;;) { turn(s, in, out, 0); if (!l.len[0]) break; stop(m); give(0); wait_turn(0); start(m); }
        if (!SSL_is_init_finished(s)) die("client not done");
        SSL_set_shutdown(s, 3); SSL_free(s);
        stop(m); l.over = 1; give(0); wait_turn(0); next(m);
    }
    l.stop = 1; give(0);
    return 0;
}

static SSL_CTX *ctx(int srv) {
    SSL_CTX *c = SSL_CTX_new(srv ? TLS_server_method() : TLS_client_method());
    SSL_CTX_ctrl(c, 123, 0x0304, 0);
    if (SSL_CTX_set_ciphersuites(c, strcmp(args[6], "128") ? "TLS_AES_256_GCM_SHA384" : "TLS_AES_128_GCM_SHA256") != 1) die("suite");
    const char *g = args[5];
    if (!strcmp(g, "x25519") && SSL_CTX_ctrl(c, 92, 0, "X25519") != 1) die("group");
    // `*`: a key share is sent for both, as browsers do.
    if (!strcmp(g, "hybrid") && SSL_CTX_ctrl(c, 92, 0, srv ? "X25519MLKEM768:X25519" : "*X25519MLKEM768:*X25519") != 1) die("group");
    return c;
}
int main(int argc, char **argv) {
    if (argc < 7 || strcmp(argv[2], "tcp") || !strcmp(argv[3], "early")) return 2;
    for (int i = 0; i < argc && i < 8; i++) args[i] = argv[i];
    if (argc > 7) secs = atoi(argv[7]);
    profile = getenv("KEX_PROFILE") != 0;
    CRYPTO_set_mem_functions(m_alloc, m_realloc, m_free);
    resumed = !strcmp(argv[3], "resumed");
    char p[512];
    sctx = ctx(1); cctx = ctx(0);
    snprintf(p, sizeof p, "%s/%s-chain.pem", argv[1], argv[4]);
    if (SSL_CTX_use_certificate_chain_file(sctx, p) != 1) die("chain");
    snprintf(p, sizeof p, "%s/%s-leaf.key", argv[1], argv[4]);
    if (SSL_CTX_use_PrivateKey_file(sctx, p, 1) != 1) die("key");
    SSL_CTX_ctrl(sctx, 44, 0, 0); // no server cache: stateless tickets
    SSL_CTX_set_num_tickets(sctx, 1);
    snprintf(p, sizeof p, "%s/%s-root.pem", argv[1], argv[4]);
    if (SSL_CTX_load_verify_locations(cctx, p, 0) != 1) die("root");
    SSL_CTX_set_verify(cctx, 1, 0);
    if (resumed) { SSL_CTX_ctrl(cctx, 44, 1 | 0x300, 0); SSL_CTX_sess_set_new_cb(cctx, on_session); }
    pthread_t a, b;
    pthread_create(&a, 0, server, 0); pthread_create(&b, 0, client, 0);
    pthread_join(b, 0); pthread_join(a, 0);
    if (profile) { fprintf(stderr, "ops %lu\n", meters[0].ops); return 0; }
    for (int i = 0; i < 2; i++) {
        struct meter *m = &meters[i];
        printf("openssl\t%s\t%s\t%s\t%s\t%s\t%s\t%lu\t%.0f\t%.0f\t%.1f\t%.0f\n", argv[2], argv[3], argv[4], argv[5], argv[6], i ? "server" : "client", m->ops,
               median(m, 0), median(m, 1), (double)m->n / m->ops, (double)m->b / m->ops);
    }
}
