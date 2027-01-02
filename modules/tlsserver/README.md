# tlsserver

A TLS 1.3 server (RFC 8446) for the collection: a buffer-driven (sans-I/O) core with a blocking
wrapper on top, built on the `tls13` handshake building blocks and the `aesgcm` / `chachapoly`
AEADs. At rustls's server scope: a full (EC)DHE handshake with
a certificate — TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384, TLS_CHACHA20_POLY1305_SHA256;
X25519MLKEM768, X25519, secp256r1, secp384r1 (and ML-KEM-1024 when enabled); ECDSA
P-256/P-384/P-521, Ed25519, RSA-PSS and ML-DSA-44/65/87 certificates or RFC 7250 raw public
keys; SNI certificate selection; ALPN; HelloRetryRequest; KeyUpdate both ways; session tickets
(stateless over a STEK ring, or stateful over a session cache) with PSK resumption and 0-RTT
behind a mandatory replay guard; client certificates or raw public keys (`Config.client_auth`);
OCSP and SCT stapling; RFC 8879 certificate compression (precompressed by the caller); the
RFC 8446 §7.5 exporter; kTLS secret hand-over (`extractSecrets`); and a QUIC mode (RFC 9001,
`Config.quic`: CRYPTO data and traffic secrets per encryption level). Sans-I/O (`Server`) or
blocking (`Connection`), certificate and key from PEM (`keys`). The rustls parity gate runs
with BoGo: every TLS 1.3 server test rustls passes that applies passes here, with no gap (the
rest are disabled with a reason; `SPEC.md`).

- **Status:** the collection's TLS 1.3 server (with `tlsclient` and `dtls`); the web-server consumer runs it behind
  `-Dtls-engine=tlsserver` while its fork of a third-party server is still the default.
- **Model after:** RFC 8446; rustls `ServerConnection` for scope and the buffer-driven split.
- **Platform:** any (pure computation; `Connection` uses std.Io). **Role:** server.
  **Concurrency:** single owner; with a `Connection.Guard`, one reader and serialised writers on
  fibers of one thread, or on threads if they write with `append`, `flush` and `writeAll` instead of `writer()`
  (`src/connection.zig`). **Deps:** `tls13`, `aesgcm`,
  `chachapoly`, `netaddr`, `x509`, `rsa`, `keycodec`, `tlsresume`, `p256`, `p384`,
  `p521`, `hpke`.

## Usage

```zig
const tlsserver = @import("tlsserver");
const entropy = @import("entropy"); // a module of its own: add it to your imports

var pair: tlsserver.CertKeyPair = undefined;
try pair.fromPem(gpa, chain_pem, key_pem); // KeyMismatch if the key is not the leaf's
defer pair.deinit(gpa);
const ck = pair.certifiedKey();

var source: entropy.SecureSource = .{ .io = io }; // must outlive `config`
const config: tlsserver.Config = .{
    .certificate = .{ .fixed = &ck },
    .alpn_protocols = &.{ "h2", "http/1.1" },
    .random = source.interface(), // MUST be a CSPRNG; see "Randomness" below
};
try config.check(); // what every handshake would refuse with internal_error, once, up front

// Session tickets and resumption (optional): a STEK ring the application
// rotates (`ring.maybeRotate(policy, &fresh_key, now_s)`, never while a
// connection reads it), a wall clock in milliseconds.
var ring: tlsresume.stek.StekRing(tlsresume.depthFor(.{})) = .init();
ring.rotate(1, &first_key, now_s);
const stek: tlsserver.StekTicketer(@TypeOf(ring)) = .{ .ring = &ring };
const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .now_ms = wallMs } };
// config.tickets = &tickets;  — 2 tickets per handshake, 12 h lifetime (rustls)

// Certificate compression (RFC 8879, optional): compress the Certificate
// message once, when the certificate is loaded, with any compressor —
// here zlib from std (algorithm 1). One entry per algorithm and per set of
// staples sent (`.{ .ocsp = true }` for clients that ask for the staple).
const body = try ck.uncompressedCertificate(&body_buf, .{});
const zlib_data = try zlibCompress(gpa, body); // e.g. std.compress.flate, `.zlib`
var compressed_ck = ck;
compressed_ck.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = @intCast(body.len), .data = zlib_data }};
try compressed_ck.check(); // compress again whenever the chain or a staple is replaced;
                           // an entry's `.digest` makes check() refuse a stale one of the same length

// Per connection: a joiner, a reader whose buffer holds one whole record
// (`record.max_record_len`), and a stream writer (a socket's) whose buffer
// holds the first flight (`Server.minOutputLen`): records are sealed in it.
var conn: tlsserver.Connection = .init(&config, reader, writer, joiner_buf);
defer conn.deinit();
try conn.handshake();
while (try conn.read()) |data| try conn.writeAll(data); // echo until close_notify
try conn.close();
```

**Randomness.** `Config.random` draws the server random, the ephemeral key-exchange secret and
signing randomness, and every connection built on that `Config` calls it. `entropy.SecureSource`
keeps no state besides the `Io`, so connection threads can share it; each draw is a system call,
and it panics rather than return weak bytes. A `std.Random.DefaultCsprng` has unsynchronised state:
give one to a `Config` only if a single thread uses it, for example a copy of the `Config` per
connection with its own generator seeded from `io.randomSecure` (what `http`'s TLS listener does).

**Cipher suite order.** By default the client's order decides. `.server_suite_order = true` takes
the first of `cipher_suites` the client offers instead; `.prioritize_chacha = true` does that too,
but gives a client that puts ChaCha20-Poly1305 first (no AES hardware) its ChaCha20 — with
`.cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }` every
other client gets AES-128. `.server_order = true` applies the server's order to the groups as well.

**Key-exchange group.** An enabled hybrid post-quantum group the client sent a share for is taken first, whatever the client's
order (`.prefer_hybrid = false` turns that off); otherwise the client's order decides. It never costs a HelloRetryRequest.
Where that order leads to X25519 or P-256, a P-384 share of the client is taken instead (`.prefer_p384 = false` turns that
off), at no extra round trip either. Most clients without a hybrid send an X25519 share alone and still get X25519. To serve
no 256-bit curve at all, set `.groups` to the hybrid and P-384: such a client then pays a HelloRetryRequest, and a client
without P-384 is refused. The hybrid `X25519MLKEM768` rests on ML-KEM-768 when X25519 falls.

**QUIC.** With `Config.quic` set, a QUIC stack drives a `Server` directly: `setQuicTransportParameters` (this connection's
own parameters, before the first `quicFeed`), `quicFeed(level, crypto_data)`, `quicOutput` / `discardOutput`, and
`quicSecret(direction, level)` after each call; packet keys come from `quic-crypto`. After `handshake_done`, with the output
taken, the server can be released: `SPEC.md`, "Releasing a QUIC server", lists what to copy out first.

**Key log (SSLKEYLOGFILE).** `.key_log = .{ .ctx = …, .log = … }` hands the caller every secret as it is derived
(`KeyLog.formatLine` makes the line), so that a capture of TLS or QUIC can be decrypted: **these are the connection's keys**;
off by default, and never turned on by an environment variable (`SPEC.md`, "Key log").

The record layer alone (`tlsserver.record.Protection`: `init` from a traffic secret, `seal` and
`open` in place) is shown in `example/main.zig`.

A failed `open` (`BadRecordMac`, …) leaves the sequence number unchanged and the ciphertext
zeroed; the engine answers it with the matching alert.

**Stack:** `fromPem` wants ~110 KiB (more for RSA, up to 0.8 MiB for ML-DSA keys) and a handshake
with ML-KEM-1024 or an ML-DSA-87 signature up to 256 / 352 KiB under the zeroing burns, so size a
small-stack thread or fiber for the keys and groups it enables (`SPEC.md` § Limits and refusals).

## Tests

`zig build test-tlsserver`. Anchors (`SPEC.md` § Anchoring): RFC 8448's records, ClientHellos
and server messages byte-exact; OpenSSL 3.5 `s_client` and Go 1.26 crypto/tls client sessions
(`zig build interop-tlsserver`, replayed byte-exact in the tests); BoringSSL's BoGo suite
(`-- --bogo`, with the rustls parity report); tlsfuzzer's TLS 1.3 scripts
(`-- --tlsfuzzer DIR`, a checkout such as the web-server consumer's `scripts/tools/tlsfuzzer`; counts held in
`tools/tlsfuzzer/baseline.tsv`); handshakes against Zig std's
client and the collection's `tlsclient`; keys in every PEM form
the OpenSSL command line writes (`tools/key_vectors.py`). Fuzz: `TLSSERVER_FUZZ=<runs>` drives
the `tlsserver-record`, `-inbound`, `-hello`, `-keys`, `-server`, `-keyupdate`,
`-clientauth`, `-ech` and `-quic` harnesses (`SPEC.md` § Fuzzing). Dead
stack: `src/stackprobe_test.zig` (ReleaseFast). Example: `zig build run-example-tlsserver`.

Provenance: clean-room from RFC 8446 (a public standard), no third-party source ported or
studied, so the module has no `NOTICE` entry. The test vectors
are RFC 8448's and OpenSSL's output (via Python `cryptography`). tlsfuzzer (GPL-2.0) is only
run against the server as an external oracle, never copied or linked.

## Not provided

TLS 1.2 and earlier and DTLS (the `dtls` module), kTLS itself (the record keys can be handed over),
post-handshake client authentication, PSK without (EC)DHE and external PSKs, the early exporter,
compressed client certificates and a built-in certificate compressor, ECH split mode, encrypted private keys (decrypt with `keycodec` first): see `SPEC.md`
under *What is deliberately not done* and *Backlog / deferred*.
