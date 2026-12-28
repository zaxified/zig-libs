// SPDX-License-Identifier: MIT
//
// C side of `zig build bench-http3` (modules/http3/tools/bench.zig): times the
// server side of nghttp3 (https://github.com/ngtcp2/nghttp3, MIT) over the
// client's octets the Zig program writes into the directory given as the first
// argument, for the workload named by the second. Prints one line: name, ns/op,
// user-mode cycles/op (0 without a cycle counter), count. `interop` instead
// writes `ref_sizes.txt` (octets one op sends) and `ref_memory.txt`.
//
// What the peer does not do for itself, this program does as the Zig side does:
// it hands the octets of the prepared streams in, copies every vector that
// `nghttp3_conn_writev_stream` gives into one buffer per stream (the transport's
// send buffer), says that all of it was written and acknowledged, closes the
// stream, and answers a response section that referred to the dynamic table with
// a Section Acknowledgment. Request body octets are copied once, as
// `Session.readBody` does on the Zig side.
//
// Input `wire.bin`: for the static and then the dynamic mode, five blobs of
// u32 length (little-endian) and octets: the client's control, QPACK encoder and
// QPACK decoder streams, a GET request stream, a POST request stream.
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <nghttp3/nghttp3.h>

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

#define CAPACITY 4096
#define BLOCKED 100
#define SLOTS 8
#define OUT_CAP (72 * 1024)

static void die(const char *what) {
    fprintf(stderr, "%s failed\n", what);
    exit(1);
}

struct blob { const uint8_t *p; size_t n; };
static struct { struct blob ctrl, enc, dec, get, post; } wire[2];

struct slot { int64_t id; size_t len; int answered, fin; };
static struct slot slots[SLOTS];
static uint8_t out[SLOTS][OUT_CAP];
static uint8_t uni_out[OUT_CAP];
static size_t uni_len, sent_total;
static uint8_t body_in[16 * 1024];
static uint8_t body_out[64 * 1024];

static nghttp3_conn *conn;
static int dyn, is_post;
static size_t requests, resp_len, fields_in, body_in_len, settings_in;
static int64_t next_id;
static uint64_t ts;
static char resp_len_text[16];
static nghttp3_nv resp[8];

// ---- live heap octets of the library ----
static size_t live;
static void *m_alloc(size_t n, void *u) {
    size_t *p = malloc(n + 16);
    if (!p) return NULL;
    p[0] = n;
    live += n;
    return p + 2;
}
static void m_free(void *m, void *u) {
    if (!m) return;
    size_t *p = (size_t *)m - 2;
    live -= p[0];
    free(p);
}
static void *m_calloc(size_t a, size_t b, void *u) {
    void *p = m_alloc(a * b, u);
    if (p) memset(p, 0, a * b);
    return p;
}
static void *m_realloc(void *m, size_t n, void *u) {
    if (!m) return m_alloc(n, u);
    size_t *p = (size_t *)m - 2;
    size_t old = p[0];
    p = realloc(p, n + 16);
    if (!p) return NULL;
    p[0] = n;
    live += n - old;
    return p + 2;
}
static nghttp3_mem counting = {NULL, m_alloc, m_free, m_calloc, m_realloc};
static const nghttp3_mem *mem; // null: the library's default (malloc)

static struct slot *slot_of(int64_t id) { return &slots[(id >> 2) % SLOTS]; }

static nghttp3_ssize read_body(nghttp3_conn *c, int64_t id, nghttp3_vec *vec, size_t veccnt,
                               uint32_t *flags, void *u, void *su) {
    vec[0].base = body_out;
    vec[0].len = resp_len;
    *flags |= NGHTTP3_DATA_FLAG_EOF;
    return 1;
}

static void answer(int64_t id) {
    nghttp3_data_reader dr = {read_body};
    if (nghttp3_conn_submit_response(conn, id, resp, 8, &dr) != 0) die("submit_response");
    slot_of(id)->answered = 1;
}

static int on_header(nghttp3_conn *c, int64_t id, int32_t token, nghttp3_rcbuf *name,
                     nghttp3_rcbuf *value, uint8_t flags, void *u, void *su) {
    fields_in++;
    return 0;
}
static int on_data(nghttp3_conn *c, int64_t id, const uint8_t *data, size_t len, void *u, void *su) {
    memcpy(body_in, data, len);
    body_in_len += len;
    return 0;
}
static int on_end_stream(nghttp3_conn *c, int64_t id, void *u, void *su) {
    answer(id);
    return 0;
}
static int on_settings(nghttp3_conn *c, const nghttp3_proto_settings *s, void *u) {
    settings_in++;
    return 0;
}

static void feed(int64_t id, const uint8_t *p, size_t n, int fin) {
    if (nghttp3_conn_read_stream2(conn, id, p, n, fin, ++ts) < 0) die("read_stream");
}

/// A Section Acknowledgment (RFC 9204 4.4.1) for a response that referred to the
/// dynamic table, on the client's decoder stream.
static void acknowledge(struct slot *s) {
    const uint8_t *p = out[(s->id >> 2) % SLOTS];
    if (!dyn || s->len < 3 || p[0] != 1) return;
    size_t at = 1 + ((size_t)1 << (p[1] >> 6));
    if (p[at] == 0) return;
    uint8_t buf[12];
    uint64_t v = (uint64_t)s->id;
    size_t n = 1;
    if (v < 127) {
        buf[0] = 0x80 | (uint8_t)v;
    } else {
        buf[0] = 0xff;
        v -= 127;
        while (v >= 128) {
            buf[n++] = 0x80 | (uint8_t)v;
            v >>= 7;
        }
        buf[n++] = (uint8_t)v;
    }
    feed(10, buf, n, 0);
}

/// Everything the connection wants to send.
static void flush(void) {
    nghttp3_vec vec[16];
    for (;;) {
        int64_t id = -1;
        int fin = 0;
        nghttp3_ssize n = nghttp3_conn_writev_stream(conn, &id, &fin, vec, 16);
        if (n < 0) die("writev_stream");
        if (id < 0) break;
        size_t total = 0;
        if ((id & 3) == 0) {
            struct slot *s = slot_of(id);
            for (nghttp3_ssize i = 0; i < n; i++) {
                memcpy(out[(id >> 2) % SLOTS] + s->len, vec[i].base, vec[i].len);
                s->len += vec[i].len;
                total += vec[i].len;
            }
            s->fin |= fin;
        } else {
            for (nghttp3_ssize i = 0; i < n; i++) {
                if (uni_len + vec[i].len > OUT_CAP) uni_len = 0;
                memcpy(uni_out + uni_len, vec[i].base, vec[i].len);
                uni_len += vec[i].len;
                total += vec[i].len;
            }
        }
        sent_total += total;
        if (nghttp3_conn_add_write_offset(conn, id, total) != 0) die("add_write_offset");
        if (total && nghttp3_conn_add_ack_offset(conn, id, total) != 0) die("add_ack_offset");
    }
}

static void conn_new(void) {
    static const nghttp3_callbacks cb = {
        .recv_header = on_header,
        .recv_data = on_data,
        .end_stream = on_end_stream,
        .recv_settings2 = on_settings,
    };
    nghttp3_settings st;
    nghttp3_settings_default(&st);
    if (dyn) {
        st.qpack_max_dtable_capacity = CAPACITY;
        st.qpack_encoder_max_dtable_capacity = CAPACITY;
        st.qpack_blocked_streams = BLOCKED;
    }
    st.max_field_section_size = 16 * 1024;
    if (nghttp3_conn_server_new(&conn, &cb, &st, mem, NULL) != 0) die("server_new");
    nghttp3_conn_set_max_client_streams_bidi(conn, (uint64_t)1 << 60);
    if (nghttp3_conn_bind_control_stream(conn, 3) != 0) die("bind_control");
    if (nghttp3_conn_bind_qpack_streams(conn, 7, 11) != 0) die("bind_qpack");
    feed(2, wire[dyn].ctrl.p, wire[dyn].ctrl.n, 0);
    feed(6, wire[dyn].enc.p, wire[dyn].enc.n, 0);
    feed(10, wire[dyn].dec.p, wire[dyn].dec.n, 0);
    flush();
    next_id = 0;
}

static size_t op_start(void) {
    settings_in = 0;
    conn_new();
    nghttp3_conn_del(conn);
    conn = NULL;
    return settings_in;
}

static size_t op_requests(void) {
    struct blob req = is_post ? wire[dyn].post : wire[dyn].get;
    fields_in = 0;
    body_in_len = 0;
    for (size_t i = 0; i < requests; i++) {
        struct slot *s = slot_of(next_id);
        *s = (struct slot){.id = next_id};
        next_id += 4;
        feed(s->id, req.p, req.n, 1);
    }
    flush();
    size_t sent_body = 0;
    for (size_t i = 0; i < requests; i++) {
        int64_t id = next_id - 4 * (int64_t)(requests - i);
        struct slot *s = slot_of(id);
        if (!s->answered || !s->fin || s->len <= resp_len) die("response");
        sent_body += resp_len;
        acknowledge(s);
        if (nghttp3_conn_close_stream(conn, id, NGHTTP3_H3_NO_ERROR) != 0) die("close_stream");
    }
    // What the acknowledgments and the request sections made it owe.
    if (dyn) flush();
    return fields_in + body_in_len + sent_body;
}

static void set_nv(nghttp3_nv *nv, const char *name, const char *value) {
    *nv = (nghttp3_nv){(const uint8_t *)name, (const uint8_t *)value, strlen(name), strlen(value), NGHTTP3_NV_FLAG_NONE};
}

/// Sets up the workload `<kind>_<st|dyn>` and returns its op.
static size_t (*setup(const char *name))(void) {
    const char *mode = strrchr(name, '_');
    if (!mode) die("workload name");
    dyn = strcmp(mode, "_dyn") == 0;
    requests = 1;
    resp_len = 100;
    is_post = 0;
    size_t (*f)(void) = op_requests;
    if (!strncmp(name, "get100_", 7)) {
    } else if (!strncmp(name, "get1k_", 6)) {
        resp_len = 1024;
    } else if (!strncmp(name, "get64k_", 7)) {
        resp_len = 64 * 1024;
    } else if (!strncmp(name, "post1k_", 7)) {
        is_post = 1;
    } else if (!strncmp(name, "conc8_", 6)) {
        requests = 8;
        resp_len = 16 * 1024;
    } else if (!strncmp(name, "start_", 6)) {
        f = op_start;
    } else {
        die("unknown workload");
    }
    snprintf(resp_len_text, sizeof resp_len_text, "%zu", resp_len);
    set_nv(&resp[0], ":status", "200");
    set_nv(&resp[1], "content-type", "application/json");
    set_nv(&resp[2], "content-length", resp_len_text);
    set_nv(&resp[3], "cache-control", "no-store");
    set_nv(&resp[4], "server", "bench/1.0");
    set_nv(&resp[5], "date", "Sun, 27 Dec 2026 12:00:00 GMT");
    set_nv(&resp[6], "etag", "\"33a64df551425fcc\"");
    set_nv(&resp[7], "x-request-id", "5f0c1a7e-93b2-4d8e-a1c4-7e2b9d6f0a11");
    return f;
}

static void load(void) {
    char path[4096];
    snprintf(path, sizeof path, "%s/wire.bin", dir);
    FILE *f = fopen(path, "rb");
    if (!f) die("open wire.bin");
    static uint8_t b[16 * 1024];
    size_t n = fread(b, 1, sizeof b, f), at = 0;
    fclose(f);
    for (int m = 0; m < 2; m++) {
        struct blob *blobs[] = {&wire[m].ctrl, &wire[m].enc, &wire[m].dec, &wire[m].get, &wire[m].post};
        for (int i = 0; i < 5; i++) {
            uint32_t len;
            if (at + 4 > n) die("short wire.bin");
            memcpy(&len, b + at, 4);
            at += 4;
            *blobs[i] = (struct blob){b + at, len};
            at += len;
        }
    }
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    dir = argv[1];
    load();
    memset(body_out, 'b', sizeof body_out);
    fprintf(stderr, "nghttp3 %s\n", nghttp3_version(0)->version_str);
    if (!strcmp(argv[2], "interop")) {
        static const char *names[] = {"get100", "get1k", "get64k", "post1k", "conc8"};
        char path[4096];
        snprintf(path, sizeof path, "%s/ref_sizes.txt", dir);
        FILE *o = fopen(path, "w");
        if (!o) die("ref_sizes.txt");
        for (int m = 0; m < 2; m++) {
            for (int i = 0; i < 5; i++) {
                char name[32];
                snprintf(name, sizeof name, "%s_%s", names[i], m ? "dyn" : "st");
                size_t (*f)(void) = setup(name);
                conn_new();
                for (int k = 0; k < 200; k++) f();
                sent_total = 0;
                size_t count = f();
                fprintf(o, "%s %zu %zu\n", name, sent_total, count);
                nghttp3_conn_del(conn);
            }
        }
        fclose(o);
        snprintf(path, sizeof path, "%s/ref_memory.txt", dir);
        o = fopen(path, "w");
        if (!o) die("ref_memory.txt");
        mem = &counting;
        for (int m = 0; m < 2; m++) {
            dyn = m;
            setup(m ? "get100_dyn" : "get100_st");
            conn_new();
            size_t idle = live;
            // One request whose stream the client has not ended.
            feed(0, wire[dyn].get.p, wire[dyn].get.n, 0);
            flush();
            fprintf(o, "%s %zu %zu\n", m ? "dyn" : "st", idle, live);
            nghttp3_conn_del(conn);
        }
        fclose(o);
        return 0;
    }
    size_t (*f)(void) = setup(argv[2]);
    if (f == op_requests) conn_new();
    cycles_open();
    bench(argv[2], f);
    return 0;
}
