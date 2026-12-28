// SPDX-License-Identifier: MIT
//
// ngtcp2 side of `zig build bench-quic` (the `cmp_*` rows; our side and the
// list of differences are in `../bench_compare.zig`). ngtcp2 with its
// BoringSSL crypto helper over AWS-LC; `../peers.sh` pins and builds both.
//
// Two connections joined by a buffer, no sockets, time handed in as an
// argument. `<exe> <dir> <workload>` prints `name \t ns/op \t cycles/op \t
// count`; `<exe> <dir> stat` prints datagrams per operation.

#include <arpa/inet.h>
#include <linux/perf_event.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/ssl.h>
#include <openssl/x509_vfy.h>

#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_boringssl.h>

// ---- settings, the same as `bench_compare.zig` ----
#define STREAM_WINDOW (1u << 20)
#define CONN_WINDOW (4u << 20)
#define BATCH 16
#define STEP_NS (100 * NGTCP2_MICROSECONDS)
#define BULK (16u << 20)
#define REQUESTS 1000
#define REQUEST 100
#define AT_ONCE 8
#define CHUNK (64u << 10)
// The verification time our side passes (seconds since the epoch).
#define CERT_TIME 1797984000

static uint8_t DATA[CHUNK];

#define CHECK(x)                                                               \
  do {                                                                         \
    if (!(x)) {                                                                \
      fprintf(stderr, "ngtcp2 bench: %s:%d: %s (%s)\n", __FILE__, __LINE__,    \
              #x, ERR_error_string(ERR_get_error(), NULL));                    \
      exit(1);                                                                 \
    }                                                                          \
  } while (0)

// ---- the test certificate of tlsserver (published fixtures), read from its
// source ----
static size_t fixture(const char *src, const char *name, uint8_t *out,
                      size_t cap) {
  char key[64];
  snprintf(key, sizeof(key), "pub const %s = hx(", name);
  const char *p = strstr(src, key);
  CHECK(p != NULL);
  const char *end = strstr(p, ");");
  CHECK(end != NULL);
  size_t n = 0;
  int quoted = 0, hi = -1;
  for (p += strlen(key); p < end; ++p) {
    if (*p == '"') {
      quoted = !quoted;
      continue;
    }
    if (!quoted) {
      continue;
    }
    int v = *p <= '9' ? *p - '0' : (*p | 0x20) - 'a' + 10;
    CHECK(v >= 0 && v < 16);
    if (hi < 0) {
      hi = v;
    } else {
      CHECK(n < cap);
      out[n++] = (uint8_t)(hi << 4 | v);
      hi = -1;
    }
  }
  return n;
}

static SSL_CTX *client_ctx;
static SSL_CTX *server_ctx;

static int select_alpn(SSL *ssl, const uint8_t **out, uint8_t *outlen,
                       const uint8_t *in, unsigned inlen, void *arg) {
  (void)ssl;
  (void)arg;
  if (inlen != 2 || in[0] != 1 || in[1] != 'b') {
    return SSL_TLSEXT_ERR_ALERT_FATAL;
  }
  *out = in + 1;
  *outlen = 1;
  return SSL_TLSEXT_ERR_OK;
}

static void tls_setup(const char *dir) {
  char path[4096];
  snprintf(path, sizeof(path), "%s/modules/tlsserver/src/test_certs.zig", dir);
  FILE *f = fopen(path, "rb");
  CHECK(f != NULL);
  static char src[1 << 20];
  size_t len = fread(src, 1, sizeof(src) - 1, f);
  src[len] = 0;
  fclose(f);

  uint8_t der[4096], scalar[32];
  size_t derlen = fixture(src, "p256_cert", der, sizeof(der));
  CHECK(fixture(src, "p256_scalar", scalar, sizeof(scalar)) == 32);
  const uint8_t *p = der;
  X509 *cert = d2i_X509(NULL, &p, (long)derlen);
  CHECK(cert != NULL);

  EC_KEY *ec = EC_KEY_new_by_curve_name(NID_X9_62_prime256v1);
  BIGNUM *d = BN_bin2bn(scalar, 32, NULL);
  CHECK(ec && d && EC_KEY_set_private_key(ec, d));
  const EC_GROUP *group = EC_KEY_get0_group(ec);
  EC_POINT *pub = EC_POINT_new(group);
  CHECK(pub && EC_POINT_mul(group, pub, d, NULL, NULL, NULL));
  CHECK(EC_KEY_set_public_key(ec, pub));
  EVP_PKEY *pkey = EVP_PKEY_new();
  CHECK(pkey && EVP_PKEY_assign_EC_KEY(pkey, ec));

  client_ctx = SSL_CTX_new(TLS_method());
  server_ctx = SSL_CTX_new(TLS_method());
  CHECK(client_ctx && server_ctx);
  CHECK(ngtcp2_crypto_boringssl_configure_client_context(client_ctx) == 0);
  CHECK(ngtcp2_crypto_boringssl_configure_server_context(server_ctx) == 0);
  SSL_CTX *both[2] = {client_ctx, server_ctx};
  for (int i = 0; i < 2; ++i) {
    CHECK(SSL_CTX_set_ciphersuites(both[i], "TLS_AES_128_GCM_SHA256"));
    CHECK(SSL_CTX_set1_groups_list(both[i], "X25519"));
    SSL_CTX_set_session_cache_mode(both[i], SSL_SESS_CACHE_OFF);
    SSL_CTX_set_options(both[i], SSL_OP_NO_TICKET);
  }
  CHECK(SSL_CTX_use_certificate(server_ctx, cert));
  CHECK(SSL_CTX_use_PrivateKey(server_ctx, pkey));
  SSL_CTX_set_alpn_select_cb(server_ctx, select_alpn, NULL);
  CHECK(X509_STORE_add_cert(SSL_CTX_get_cert_store(client_ctx), cert));
  SSL_CTX_set_verify(client_ctx, SSL_VERIFY_PEER, NULL);
  X509_VERIFY_PARAM_set_time_posix(SSL_CTX_get0_param(client_ctx), CERT_TIME);
}

// ---- streams ----
//
// ngtcp2 does not take a copy of what is sent: the application keeps it until
// it is acknowledged. So each stream that sends has a ring of the stream window
// and `stream_write` copies into it, as `write` of the other two sides does.
typedef struct {
  int64_t id;  // -1: free
  int64_t tag; // the id of the last stream in the slot, kept after its close
  uint8_t *ring;
  uint64_t written, sent, acked;
  int fin, fin_sent, blocked;
  // the application's own state
  size_t got;  // octets read
  size_t left; // answer still to write
  int recv_fin, done;
} stream;

#define STREAMS 128

typedef struct {
  ngtcp2_conn *conn;
  SSL *ssl;
  ngtcp2_crypto_conn_ref ref;
  stream streams[STREAMS];
  size_t high;     // slots ever used
  size_t unacked;  // over all streams, at most CONN_WINDOW
  int confirmed;
} end;

typedef struct {
  end ends[2];
  uint16_t mtu;
  ngtcp2_tstamp now;
  uint64_t datagrams;
  uint8_t buf[BATCH * 1452];
} pair;

static struct sockaddr_in addrs[2];

static stream *stream_find(end *e, int64_t id) {
  for (size_t i = 0; i < e->high; ++i) {
    if (e->streams[i].id == id) {
      return &e->streams[i];
    }
  }
  return NULL;
}

static stream *stream_add(end *e, int64_t id) {
  size_t i = 0;
  while (i < e->high && e->streams[i].id >= 0) {
    ++i;
  }
  CHECK(i < STREAMS);
  if (i == e->high) {
    ++e->high;
  }
  stream *s = &e->streams[i];
  uint8_t *ring = s->ring; // kept from the stream before
  *s = (stream){.id = id, .tag = id, .ring = ring};
  return s;
}

// Copy at most `n` octets of DATA into the stream; how many were taken.
static size_t stream_write(end *e, stream *s, size_t n) {
  size_t room = STREAM_WINDOW - (size_t)(s->written - s->acked);
  size_t croom = CONN_WINDOW - e->unacked;
  if (n > room) {
    n = room;
  }
  if (n > croom) {
    n = croom;
  }
  if (n > CHUNK) {
    n = CHUNK;
  }
  if (n == 0) {
    return 0;
  }
  if (s->ring == NULL) {
    s->ring = malloc(STREAM_WINDOW);
    CHECK(s->ring != NULL);
  }
  size_t at = (size_t)(s->written % STREAM_WINDOW);
  size_t first = STREAM_WINDOW - at < n ? STREAM_WINDOW - at : n;
  memcpy(s->ring + at, DATA, first);
  memcpy(s->ring, DATA + first, n - first);
  s->written += n;
  e->unacked += n;
  return n;
}

// Write at most `left` octets; what is still left. Finishes at 0.
static size_t stream_write_all(end *e, stream *s, size_t left) {
  while (left > 0) {
    size_t n = stream_write(e, s, left);
    if (n == 0) {
      return left;
    }
    left -= n;
  }
  s->fin = 1;
  return 0;
}

// ---- callbacks ----
static void rand_cb(uint8_t *dest, size_t destlen,
                    const ngtcp2_rand_ctx *rand_ctx) {
  (void)rand_ctx;
  CHECK(RAND_bytes(dest, destlen) == 1);
}

static int new_cid_cb(ngtcp2_conn *conn, ngtcp2_cid *cid,
                      ngtcp2_stateless_reset_token *token, size_t cidlen,
                      void *user_data) {
  (void)conn;
  (void)user_data;
  CHECK(RAND_bytes(cid->data, cidlen) == 1);
  cid->datalen = cidlen;
  CHECK(RAND_bytes(token->data, sizeof(token->data)) == 1);
  return 0;
}

static int stream_open_cb(ngtcp2_conn *conn, int64_t id, void *user_data) {
  (void)conn;
  end *e = user_data;
  stream_add(e, id);
  return 0;
}

static int recv_stream_data_cb(ngtcp2_conn *conn, uint32_t flags, int64_t id,
                               uint64_t offset, const uint8_t *data,
                               size_t datalen, void *user_data,
                               void *stream_user_data) {
  (void)offset;
  (void)stream_user_data;
  end *e = user_data;
  stream *s = stream_find(e, id);
  CHECK(s != NULL);
  __asm__ volatile("" : : "r"(data) : "memory");
  s->got += datalen;
  if (flags & NGTCP2_STREAM_DATA_FLAG_FIN) {
    s->recv_fin = 1;
  }
  CHECK(ngtcp2_conn_extend_max_stream_offset(conn, id, datalen) == 0);
  ngtcp2_conn_extend_max_offset(conn, datalen);
  return 0;
}

static int acked_cb(ngtcp2_conn *conn, int64_t id, uint64_t offset,
                    uint64_t datalen, void *user_data, void *stream_user_data) {
  (void)conn;
  (void)stream_user_data;
  end *e = user_data;
  stream *s = stream_find(e, id);
  CHECK(s != NULL);
  e->unacked -= (size_t)(offset + datalen - s->acked);
  s->acked = offset + datalen;
  return 0;
}

static int stream_close_cb(ngtcp2_conn *conn, uint32_t flags, int64_t id,
                           uint64_t app_error_code, void *user_data,
                           void *stream_user_data) {
  (void)flags;
  (void)app_error_code;
  (void)stream_user_data;
  end *e = user_data;
  stream *s = stream_find(e, id);
  CHECK(s != NULL);
  e->unacked -= (size_t)(s->written - s->acked);
  s->id = -1;
  // A stream of the peer: it may open another.
  if (!ngtcp2_conn_is_local_stream(conn, id)) {
    if ((id & 2) == 0) {
      ngtcp2_conn_extend_max_streams_bidi(conn, 1);
    } else {
      ngtcp2_conn_extend_max_streams_uni(conn, 1);
    }
  }
  return 0;
}

static int handshake_completed_cb(ngtcp2_conn *conn, void *user_data) {
  end *e = user_data;
  // The server's handshake is confirmed when it is complete.
  if (ngtcp2_conn_is_server(conn)) {
    e->confirmed = 1;
  }
  return 0;
}

static int handshake_confirmed_cb(ngtcp2_conn *conn, void *user_data) {
  (void)conn;
  end *e = user_data;
  e->confirmed = 1;
  return 0;
}

static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *ref) {
  return ((end *)ref->user_data)->conn;
}

static const ngtcp2_callbacks callbacks = {
    .client_initial = ngtcp2_crypto_client_initial_cb,
    .recv_client_initial = ngtcp2_crypto_recv_client_initial_cb,
    .recv_crypto_data = ngtcp2_crypto_recv_crypto_data_cb,
    .handshake_completed = handshake_completed_cb,
    .handshake_confirmed = handshake_confirmed_cb,
    .encrypt = ngtcp2_crypto_encrypt_cb,
    .decrypt = ngtcp2_crypto_decrypt_cb,
    .hp_mask = ngtcp2_crypto_hp_mask_cb,
    .recv_stream_data = recv_stream_data_cb,
    .acked_stream_data_offset = acked_cb,
    .stream_open = stream_open_cb,
    .stream_close = stream_close_cb,
    .recv_retry = ngtcp2_crypto_recv_retry_cb,
    .rand = rand_cb,
    .get_new_connection_id2 = new_cid_cb,
    .update_key = ngtcp2_crypto_update_key_cb,
    .delete_crypto_aead_ctx = ngtcp2_crypto_delete_crypto_aead_ctx_cb,
    .delete_crypto_cipher_ctx = ngtcp2_crypto_delete_crypto_cipher_ctx_cb,
    .get_path_challenge_data2 = ngtcp2_crypto_get_path_challenge_data2_cb,
    .version_negotiation = ngtcp2_crypto_version_negotiation_cb,
};

// ---- two connections ----
static ngtcp2_path path_of(int i) {
  return (ngtcp2_path){
      .local = {(ngtcp2_sockaddr *)&addrs[i], sizeof(addrs[i])},
      .remote = {(ngtcp2_sockaddr *)&addrs[1 - i], sizeof(addrs[0])},
  };
}

static void settings_of(const pair *p, ngtcp2_settings *settings,
                        ngtcp2_transport_params *params) {
  ngtcp2_settings_default(settings);
  settings->initial_ts = p->now;
  settings->cc_algo = NGTCP2_CC_ALGO_CUBIC;
  // The datagram size is told, not searched for; fixed windows.
  settings->max_tx_udp_payload_size = p->mtu;
  settings->no_tx_udp_payload_size_shaping = 1;
  settings->no_pmtud = 1;
  settings->max_window = 0;
  settings->max_stream_window = 0;

  ngtcp2_transport_params_default(params);
  params->initial_max_stream_data_bidi_local = STREAM_WINDOW;
  params->initial_max_stream_data_bidi_remote = STREAM_WINDOW;
  params->initial_max_stream_data_uni = STREAM_WINDOW;
  params->initial_max_data = CONN_WINDOW;
  params->initial_max_streams_bidi = 100;
  params->initial_max_streams_uni = 3;
  params->max_ack_delay = 25 * NGTCP2_MILLISECONDS;
}

static void tls_new(end *e, int server) {
  e->ssl = SSL_new(server ? server_ctx : client_ctx);
  CHECK(e->ssl != NULL);
  e->ref = (ngtcp2_crypto_conn_ref){get_conn, e};
  SSL_set_app_data(e->ssl, &e->ref);
  if (server) {
    SSL_set_accept_state(e->ssl);
  } else {
    SSL_set_connect_state(e->ssl);
    CHECK(SSL_set_alpn_protos(e->ssl, (const uint8_t *)"\1b", 2) == 0);
    CHECK(SSL_set_tlsext_host_name(e->ssl, "localhost"));
    CHECK(SSL_set1_host(e->ssl, "localhost"));
  }
}

static ngtcp2_cid cid_of(const char *s) {
  ngtcp2_cid c;
  ngtcp2_cid_init(&c, (const uint8_t *)s, 8);
  return c;
}

static void client_new(pair *p) {
  end *e = &p->ends[0];
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  settings_of(p, &settings, &params);
  ngtcp2_cid dcid = cid_of("original"), scid = cid_of("client01");
  ngtcp2_path path = path_of(0);
  CHECK(ngtcp2_conn_client_new(&e->conn, &dcid, &scid, &path,
                               NGTCP2_PROTO_VER_V1, &callbacks, &settings,
                               &params, NULL, e) == 0);
  tls_new(e, 0);
  ngtcp2_conn_set_tls_native_handle(e->conn, e->ssl);
}

// The server is made from the first datagram, which it then reads.
static void server_new(pair *p, const uint8_t *pkt, size_t len) {
  end *e = &p->ends[1];
  ngtcp2_pkt_hd hd;
  CHECK(ngtcp2_accept(&hd, pkt, len) == 0);
  ngtcp2_settings settings;
  ngtcp2_transport_params params;
  settings_of(p, &settings, &params);
  params.original_dcid = hd.dcid;
  params.original_dcid_present = 1;
  ngtcp2_cid scid = cid_of("server01");
  ngtcp2_path path = path_of(1);
  CHECK(ngtcp2_conn_server_new(&e->conn, &hd.scid, &scid, &path, hd.version,
                               &callbacks, &settings, &params, NULL, e) == 0);
  tls_new(e, 1);
  ngtcp2_conn_set_tls_native_handle(e->conn, e->ssl);
}

static void deliver(pair *p, int to, const uint8_t *pkt, size_t len,
                    const ngtcp2_pkt_info *pi) {
  if (p->ends[to].conn == NULL) {
    server_new(p, pkt, len);
  }
  ngtcp2_path path = path_of(to);
  int rv = ngtcp2_conn_read_pkt(p->ends[to].conn, &path, pi, pkt, len, p->now);
  if (rv != 0) {
    fprintf(stderr, "ngtcp2 bench: read_pkt: %s\n", ngtcp2_strerror(rv));
    exit(1);
  }
  p->datagrams++;
}

// One datagram: what is due of acknowledgements and the like, and as much
// stream data of as many streams as fit.
static ngtcp2_ssize write_pkt(ngtcp2_conn *conn, ngtcp2_path *path,
                              ngtcp2_pkt_info *pi, uint8_t *dest,
                              size_t destlen, ngtcp2_tstamp ts,
                              void *user_data) {
  end *e = user_data;
  size_t i = 0;
  for (;;) {
    stream *s = NULL;
    for (; i < e->high; ++i) {
      stream *x = &e->streams[i];
      if (x->id >= 0 && !x->blocked &&
          (x->sent < x->written || (x->fin && !x->fin_sent))) {
        s = x;
        break;
      }
    }
    ngtcp2_vec v[2];
    size_t cnt = 0;
    uint32_t flags = NGTCP2_WRITE_STREAM_FLAG_NONE;
    int64_t id = -1;
    if (s != NULL) {
      id = s->id;
      size_t n = (size_t)(s->written - s->sent);
      if (n > 0) {
        size_t at = (size_t)(s->sent % STREAM_WINDOW);
        size_t first = STREAM_WINDOW - at < n ? STREAM_WINDOW - at : n;
        v[cnt++] = (ngtcp2_vec){s->ring + at, first};
        if (n > first) {
          v[cnt++] = (ngtcp2_vec){s->ring, n - first};
        }
      }
      flags = NGTCP2_WRITE_STREAM_FLAG_MORE;
      if (s->fin) {
        flags |= NGTCP2_WRITE_STREAM_FLAG_FIN;
      }
    }
    ngtcp2_ssize wrote = -1;
    ngtcp2_ssize n = ngtcp2_conn_writev_stream(conn, path, pi, dest, destlen,
                                               &wrote, flags, id, v, cnt, ts);
    if (n == NGTCP2_ERR_STREAM_DATA_BLOCKED) {
      ++i; // the next stream
      continue;
    }
    if (n == NGTCP2_ERR_STREAM_SHUT_WR || n == NGTCP2_ERR_STREAM_NOT_FOUND) {
      s->blocked = 1;
      continue;
    }
    if (s != NULL && wrote >= 0) {
      s->sent += (uint64_t)wrote;
      if (s->fin && s->sent == s->written) {
        s->fin_sent = 1;
      }
    }
    if (n == NGTCP2_ERR_WRITE_MORE) {
      continue;
    }
    if (n < 0) {
      fprintf(stderr, "ngtcp2 bench: writev_stream: %s\n",
              ngtcp2_strerror((int)n));
      exit(1);
    }
    return n;
  }
}

// Everything both have to send now, and the timers a tenth of a millisecond
// later.
static void turn(pair *p) {
  static const int order[2] = {1, 0};
  for (int k = 0; k < 2; ++k) {
    int i = order[k];
    end *e = &p->ends[i];
    // Aggregates until it has nothing more or the burst the pacer allows at
    // one time (`send_quantum`) is out; the pacer is told once, after them.
    size_t quantum =
        e->conn != NULL ? ngtcp2_conn_get_send_quantum(e->conn) : 0;
    size_t sent = 0;
    while (e->conn != NULL && sent < quantum) {
      ngtcp2_path_storage ps;
      ngtcp2_path_storage_zero(&ps);
      ngtcp2_pkt_info pi = {0};
      size_t gso = 0;
      ngtcp2_ssize n = ngtcp2_conn_write_aggregate_pkt2(
          e->conn, &ps.path, &pi, p->buf, (size_t)BATCH * p->mtu, &gso,
          write_pkt, BATCH, p->now);
      CHECK(n >= 0);
      if (n == 0) {
        break;
      }
      for (size_t at = 0; at < (size_t)n; at += gso) {
        size_t len = (size_t)n - at < gso ? (size_t)n - at : gso;
        deliver(p, 1 - i, p->buf + at, len, &pi);
      }
      sent += (size_t)n;
    }
    if (sent > 0) {
      ngtcp2_conn_update_pkt_tx_time(e->conn, p->now);
    }
  }
  p->now += STEP_NS;
  for (int i = 0; i < 2; ++i) {
    ngtcp2_conn *c = p->ends[i].conn;
    if (c != NULL && ngtcp2_conn_get_expiry(c) <= p->now) {
      CHECK(ngtcp2_conn_handle_expiry(c, p->now) == 0);
    }
  }
}

// Handshake, until both are confirmed and neither has anything to send.
static void pair_connect(pair *p) {
  client_new(p);
  for (int k = 0; k < 20; ++k) {
    uint64_t before = p->datagrams;
    turn(p);
    if (p->ends[0].confirmed && p->ends[1].confirmed &&
        p->datagrams == before) {
      CHECK(strcmp(SSL_get_cipher_name(p->ends[0].ssl),
                   "TLS_AES_128_GCM_SHA256") == 0);
      CHECK(SSL_get_verify_result(p->ends[0].ssl) == X509_V_OK);
      return;
    }
  }
  CHECK(!"no handshake");
}

static void pair_drop(pair *p) {
  for (int i = 0; i < 2; ++i) {
    end *e = &p->ends[i];
    ngtcp2_conn_del(e->conn);
    SSL_free(e->ssl);
    e->conn = NULL;
    e->ssl = NULL;
    e->confirmed = 0;
    e->unacked = 0;
    for (size_t k = 0; k < e->high; ++k) {
      e->streams[k].id = -1;
    }
  }
}

static pair *pair_new(uint16_t mtu) {
  pair *p = calloc(1, sizeof(*p));
  CHECK(p != NULL);
  p->mtu = mtu;
  p->now = NGTCP2_SECONDS;
  return p;
}

// ---- workloads ----

// One unidirectional stream of 16 MiB, client to server.
static size_t bulk(pair *p) {
  end *c = &p->ends[0], *server = &p->ends[1];
  int64_t id;
  while (ngtcp2_conn_open_uni_stream(c->conn, &id, NULL) != 0) {
    turn(p);
  }
  stream *s = stream_add(c, id);
  size_t left = BULK;
  for (;;) {
    if (left > 0) {
      left = stream_write_all(c, s, left);
    }
    turn(p);
    // The server's side of a unidirectional stream may close in the turn its
    // FIN arrives: the slot keeps what was read.
    for (size_t i = 0; i < server->high; ++i) {
      stream *r = &server->streams[i];
      if (r->tag == id && r->recv_fin) {
        CHECK(r->got == BULK);
        return r->got;
      }
    }
  }
}

// 1000 requests of 100 octets, one bidirectional stream each, 8 at a time.
static size_t requests(pair *p, size_t answer) {
  end *c = &p->ends[0], *s = &p->ends[1];
  int64_t open[AT_ONCE];
  size_t nopen = 0, opened = 0, done = 0, got = 0;
  while (done < REQUESTS) {
    while (nopen < AT_ONCE && opened < REQUESTS) {
      int64_t id;
      if (ngtcp2_conn_open_bidi_stream(c->conn, &id, NULL) != 0) {
        break;
      }
      stream *x = stream_add(c, id);
      CHECK(stream_write(c, x, REQUEST) == REQUEST);
      x->fin = 1;
      open[nopen++] = id;
      ++opened;
    }
    turn(p);
    for (size_t i = 0; i < s->high; ++i) {
      stream *x = &s->streams[i];
      if (x->id < 0 || !x->recv_fin) {
        continue;
      }
      if (!x->done) {
        CHECK(x->got == REQUEST);
        x->done = 1;
        x->left = answer;
      }
      if (x->left > 0) {
        x->left = stream_write_all(s, x, x->left);
      }
    }
    turn(p);
    for (size_t k = 0; k < nopen;) {
      // A stream that closed within the turn keeps its counts in its slot:
      // nothing was opened since.
      stream *x = NULL;
      for (size_t i = 0; i < c->high; ++i) {
        if (c->streams[i].tag == open[k]) {
          x = &c->streams[i];
          break;
        }
      }
      CHECK(x != NULL);
      if (!x->recv_fin) {
        ++k;
        continue;
      }
      CHECK(x->got == answer);
      got += x->got;
      ++done;
      open[k] = open[--nopen];
    }
  }
  return got;
}

typedef enum { BULK_OP, REQ_OP, HANDSHAKE_OP } kind;

typedef struct {
  kind k;
  size_t answer;
  uint16_t mtu;
  pair *p;
} work;

static size_t operate(work *w) {
  switch (w->k) {
  case BULK_OP:
    return bulk(w->p);
  case REQ_OP:
    return requests(w->p, w->answer);
  default:
    pair_connect(w->p);
    pair_drop(w->p);
    return 1;
  }
}

// The operation of one workload, warmed up.
static work prepare(const char *name) {
  work w = {0};
  if (strcmp(name, "cmp_handshake") == 0) {
    w.k = HANDSHAKE_OP;
    w.mtu = 1200;
  } else if (strncmp(name, "cmp_bulk_", 9) == 0) {
    w.k = BULK_OP;
    w.mtu = (uint16_t)atoi(name + 9);
  } else if (strncmp(name, "cmp_req1k_", 10) == 0) {
    w.k = REQ_OP;
    w.answer = 1 << 10;
    w.mtu = (uint16_t)atoi(name + 10);
  } else if (strncmp(name, "cmp_req64k_", 11) == 0) {
    w.k = REQ_OP;
    w.answer = 64 << 10;
    w.mtu = (uint16_t)atoi(name + 11);
  } else {
    CHECK(!"unknown workload");
  }
  w.p = pair_new(w.mtu);
  if (w.k != HANDSHAKE_OP) {
    pair_connect(w.p);
    operate(&w);
    operate(&w);
  }
  return w;
}

// ---- timing: user mode cycles; double the batch until it takes over 100 ms,
// keep the best of five ----
static int perf_open(void) {
  struct perf_event_attr a = {0};
  a.type = PERF_TYPE_HARDWARE;
  a.size = sizeof(a);
  a.config = PERF_COUNT_HW_CPU_CYCLES;
  a.exclude_kernel = 1;
  a.exclude_hv = 1;
  return (int)syscall(SYS_perf_event_open, &a, 0, -1, -1, 0);
}

static uint64_t cycles(int fd) {
  uint64_t v = 0;
  if (fd < 0 || read(fd, &v, sizeof(v)) != sizeof(v)) {
    return 0;
  }
  return v;
}

static double ns_now(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC, &t);
  return (double)t.tv_sec * 1e9 + (double)t.tv_nsec;
}

static void bench(const char *name, work *w) {
  int fd = perf_open();
  uint64_t n = 1;
  for (;;) {
    double t = ns_now();
    for (uint64_t i = 0; i < n; ++i) {
      operate(w);
    }
    if (ns_now() - t > 1e8) {
      break;
    }
    n *= 2;
  }
  double best = 1e30, bestc = 1e30;
  size_t count = 0;
  for (int r = 0; r < 5; ++r) {
    double t = ns_now();
    uint64_t c0 = cycles(fd);
    for (uint64_t i = 0; i < n; ++i) {
      count = operate(w);
    }
    double c = (double)(cycles(fd) - c0);
    t = ns_now() - t;
    bestc = c < bestc ? c : bestc;
    best = t < best ? t : best;
  }
  printf("%s\t%.1f\t%.1f\t%zu\n", name, best / (double)n,
         fd >= 0 ? bestc / (double)n : 0.0, count);
}

// Datagrams of one operation, and octets it delivered.
static void stat_line(const char *name) {
  work w = prepare(name);
  if (w.k == HANDSHAKE_OP) {
    operate(&w);
  }
  uint64_t before = w.p->datagrams;
  size_t count = operate(&w);
  printf("%s\t%llu\t%zu\n", name,
         (unsigned long long)(w.p->datagrams - before), count);
}

int main(int argc, char **argv) {
  CHECK(argc >= 3);
  memset(DATA, 0x5a, sizeof(DATA));
  for (int i = 0; i < 2; ++i) {
    addrs[i].sin_family = AF_INET;
    addrs[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addrs[i].sin_port = htons(i == 0 ? 50000 : 443);
  }
  tls_setup(argv[1]);
  fprintf(stderr, "ngtcp2 %s, AWS-LC %s\n", ngtcp2_version(0)->version_str,
          AWSLC_VERSION_NUMBER_STRING);
  if (strcmp(argv[2], "stat") == 0) {
    static const char *const names[] = {
        "cmp_bulk_1200",  "cmp_req1k_1200",  "cmp_req64k_1200", "cmp_bulk_1452",
        "cmp_req1k_1452", "cmp_req64k_1452", "cmp_handshake"};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
      stat_line(names[i]);
    }
  } else {
    work w = prepare(argv[2]);
    bench(argv[2], &w);
  }
  return 0;
}
