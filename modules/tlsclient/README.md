# tlsclient

std's TLS client (TLS 1.3 and 1.2), made into a client a Go programmer
recognises: Go `crypto/tls`'s defaults and options (S2 parity),
on top of the fix it was forked for. The fix: the certificate chain a
server sends is verified by RFC 5280 path validation (`x509.verifyChain`), not
link by link. Zig 0.16's `std.crypto.tls.Client` (the copy builds on 0.16 and 0.17; std's file is not re-diffed on 0.17) checks the issuer name, the
validity and the signature of each link and nothing else -- no
basicConstraints, pathLenConstraint or keyUsage (ziglang/zig #35877) -- so
anyone holding one valid certificate for any name can sign a leaf for any
other name with its key, put it in front of its own chain, and std's client
accepts it. This module refuses that chain, and parses no peer certificate
before `x509.safe` has proven its DER in bounds. It also fixes five
server-triggerable crashes and a KeyUpdate desynchronisation found in std's
code (SPEC.md).

**Status:** gap -- a fork of one std file, to be retired when std fixes
#35877. `interop_test.zig` carries a tripwire: the same forged chain offered
to std's client must still be ACCEPTED; the day that test goes red, std has
the fix and this module goes.

**Model after:** Zig 0.16.0 `std.crypto.tls.Client` (the code itself, copied)
+ RFC 5280 §6.1 via this collection's `x509`.

## Use

The API is std's, with the additional optional `Options` fields described below. Swap the import:

```zig
const tls = @import("tlsclient"); // was: std.crypto.tls
var client = try tls.Client.init(&net_reader.interface, &net_writer.interface, .{
    .host = .{ .explicit = "example.com" },
    .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .lock = &lock, .bundle = &bundle } },
    .read_buffer = &tls_in,
    .write_buffer = &tls_out,
    .entropy = &entropy,
    .realtime_now = std.Io.Clock.real.now(io),
});
```

`Client.initInto(&client, reader, writer, options)` is the same handshake
writing the session to `client` in place: `init`'s by-value return leaves a
copy of the application traffic keys on the dead stack, `initInto` does not.

What changes for a caller: a chain std would have accepted is refused with
`error.TlsCertificateNotVerified` when an issuer in it is not a CA, a
pathLen/keyUsage/nameConstraints rule is broken, or the leaf's extKeyUsage
excludes serverAuth. `http.Client` uses this module for every https dial.

## Go's defaults, and the options beyond std's

With no extra options the handshake is Go's client's (Go 1.26.12): groups
X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, P-384, P-521, X25519,
P-256 with shares for X25519MLKEM768 and P-384 (a server wanting another asks
with a HelloRetryRequest), OCSP and SCTs requested, TLS 1.2
extended master secret and renegotiation_info offered, host names matched
against SANs only (RFC 9525; an IP host against iPAddress SANs, sent without
SNI), a server's request for a client certificate answered with an empty
Certificate when none is configured (std fails the handshake), and server
keys on P-256, P-384 and P-521 verified with any ECDSA hash in TLS 1.2.
std's ClientHello stays reachable: `.groups = &tls.Client.std_groups,
.key_share_groups = &tls.Client.std_groups` plus the four request flags off
(it differs from std's only by the three ECDHE_ECDSA suites and
ecdsa_secp521r1_sha512).

The behaviour is checked live against Go's: `zig build interop-tlsclient`
runs 112 cases against Go's crypto/tls server and compares with Go's client.

```zig
var storage: [16 * 1024]u8 = undefined;
var info: tls.Client.ConnectionInfo = .init(&storage);
var entries: [8]tls.Client.ClientSession = undefined;
var cache: tls.Client.SessionCache = .init(&entries, null); // shared: pass a std.Io.Mutex
const key: tls.Client.ClientAuth.PrivateKey = .{ .ecdsa_secp256r1_sha256 = scalar }; // or P-384, .ed25519, .rsa = &rsa_pair
var client = try tls.Client.init(&r.interface, &w.interface, .{
    // ... std's options ...
    .min_version = .tls_1_3,                            // Go MinVersion / MaxVersion
    .groups = &.{ .x25519, .secp256r1 },                // Go CurvePreferences
    .key_share_groups = &.{.x25519},
    .alpn_protocols = &.{ "h2", "http/1.1" },          // RFC 7301 offer
    .client_auth = .{ .certificate_chain = &.{ leaf_der, intermediate_der }, .key = &key },
    // or .client_auth_select = .{ .context = ctx, .select = pick }  (Go GetClientCertificate)
    // info.certificate_authorities holds at most 64 CA names; more set `..._truncated`.
    .connection_info = &info,                           // Go ConnectionState
    .verify_connection = .{ .context = ctx, .verify = check }, // Go VerifyConnection
    .session_cache = &cache,                            // TLS 1.3 and 1.2 resumption (Go ClientSessionCache)
    .ech_config_list = ech_configs,                     // RFC 9849 ECH (Go EncryptedClientHelloConfigList)
});
const proto = client.alpn_protocol;                     // ?[]const u8, one of ours
var km: [32]u8 = undefined;
try client.exportKeyingMaterial("EXPERIMENTAL-my-proto", null, &km); // RFC 8446 §7.5 / RFC 5705
```

- **ConnectionInfo:** version, suite, group, ALPN, HRR, resumption, EMS, the
  peer's certificates, the verified path to the bundle's root (`verifiedChain`),
  the stapled OCSP response and the SCTs, copied into
  your storage (`ConnectionInfoTooSmall` rather than truncation). The client
  chain you sent is `localCertificates()` (null if it did not fit; the
  handshake does not fail for that one).
- **Long certificate chains** (ML-DSA, SLH-DSA): a Certificate message over
  2^14 octets needs `Options.handshake_buffer`, sized for the chain.
- **verify_connection** runs once the server is authenticated (also on a
  resumed session, with the chain kept from the first one), before the
  client Finished; an error is `TlsConnectionRejected`.
- **Client certificates** in TLS 1.3 and 1.2: ECDSA P-256/P-384, Ed25519 (1.3
  only) and RSA (PSS in 1.3; PKCS#1 v1.5 or PSS in 1.2), the scheme picked
  from the server's list. With no acceptable key an empty Certificate is sent
  (RFC 8446 §4.4.2.3) and the server decides.
- **A client key held elsewhere** (a TPM, a PKCS#11 token, an agent, a KMS),
  TLS 1.3 and QUIC: `.key = &.{ .external = &signer }`, where
  `ClientAuth.Signer` names the schemes the key can make and a `sign`
  function that gets the content to sign and returns the signature. The
  handshake call waits for it. The signature is checked under the leaf's key
  before it is sent (`Signer.verify`, on by default); a signer that fails is
  `error.ClientSignerFailed`. A TLS 1.2 server gets an empty Certificate.
- **Early data** (0-RTT): `early_data = .{ .context = ctx, .give = give }`
  beside a `session_cache`. When a session is offered whose ticket takes early
  data, `give` is asked for octets to send with the ClientHello (told the
  session's protocol and the most it may be), and `client.early_data` says what
  became of them: `.accepted`, `.rejected` (send them again, in the protocol
  negotiated now) or `.not_sent`. **Whoever records early data can replay it**:
  give only what may arrive twice. A ticket is used for it once, so a
  connection that fails on it is made again without.
- **Resumption:** TLS 1.3 tickets, psk_dhe_ke (a fresh ECDHE still runs); and
  TLS 1.2 tickets (RFC 5077), as Go's client does them: the same
  `session_cache` (one entry per server name) offers the cached ticket in the
  SessionTicket extension, an echoed session_id means the abbreviated handshake
  (server Finished first), `did_resume` is true and `verify_connection` runs;
  a full handshake's NewSessionTicket replaces the entry, an empty one (a
  withdrawal) or any failure after a session was offered drops it. Not by
  server-assigned session IDs (Go does not either). Tickets over 2 KiB are not
  cached. Before an offer the kept chain is judged under the anchors and clock
  of now; its signatures are verified again only when an anchor has changed.
  `cache.offer_once = true` lets a TLS 1.3 ticket into one ClientHello only
  (RFC 8446 appendix C.4), so two connections cannot be linked by it.
- **KeyUpdate:** answered when the server asks, and sent on our own after
  2^23 records.
- **Encrypted Client Hello** (RFC 9849, as Go's client): `ech_config_list` is
  the `ECHConfigList` from the server's DNS HTTPS record. The real hello
  (with `host`) is sealed to the first usable config (DHKEM X25519,
  HKDF-SHA256, AES-128/256-GCM or ChaCha20-Poly1305) inside an outer hello
  naming the config's public name; only TLS 1.3 is offered.
  `ConnectionInfo.ech_accepted` says whether the server took it. A server that
  declines is authenticated against the public name, then `init` sends
  `ech_required` and fails with `error.EchRejected`, the server's
  `retry_configs` in `ConnectionInfo.ech_retry_configs` (connect again with
  them; Go `ECHRejectionError`). `verify_connection` does not run on a
  declined offer.

## Over QUIC

`QuicClient` is the TLS 1.3 handshake as RFC 9001 has it: handshake octets in and out per encryption level, traffic
secrets per direction and level, transport parameters both ways. It does no I/O and allocates nothing; packets, streams and
timers are the QUIC stack's (`Conn` below). The peer is `tlsserver`'s QUIC mode or any other server (tested live
against Go's `tls.QUICServer`).

```zig
const tls = @import("tlsclient");
const quic = tls.quic;
const QuicClient = tls.QuicClient;

const options: quic.Options = .{
    .host = .{ .explicit = "example.com" },
    .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .lock = &lock, .bundle = &bundle } },
    .alpn_protocols = &.{"h3"}, // mandatory
    .transport_parameters = my_parameters, // encoded by the QUIC stack
    .session_cache = &cache, // resumption, kept apart from TCP's sessions
    .early_data = true, // 0-RTT when the cached session allows it: c.earlyOffer()
    .entropy = &entropy,
    .realtime_now = std.Io.Clock.real.now(io),
};
var in: [quic.default_input_len]u8 = undefined;
const out = try gpa.alloc(u8, QuicClient.outputLen(&options));

fn handshake(c: *QuicClient, conn: *Conn, options: *const quic.Options, in: []u8, out: []u8) !void {
    try c.initInto(options, .{ .in = in, .out = out }); // makes the ClientHello
    errdefer c.deinit();
    while (true) {
        while (c.output()) |o| { // for CRYPTO frames in packets of o.level
            try conn.sendCrypto(o.level, o.data);
            c.discardOutput(o.data.len);
        }
        if (c.secret(.read, .application) != null) return; // done, the Finished is sent
        const got = try conn.recvCrypto(); // in order, each octet once
        const r = c.feed(got.level, got.data) catch |err| {
            conn.close(c.errorCode().?);
            return err;
        };
        // Packet keys come from the secrets: take each as soon as it is there.
        const level: quic.Level = if (r.handshake_done) .application else .handshake;
        if (c.secret(.read, level)) |read| try conn.installKeys(level, c.cipherSuite().?, read, c.secret(.write, level).?);
        if (r.transport_parameters) |tp| try conn.applyPeerParameters(tp);
    }
}
```

- **Errors:** `feed`'s error stays, every secret is wiped, and `errorCode()` is the number for the CONNECTION_CLOSE frame.
- **0-RTT:** `earlyOffer()` after `initInto` says under which suite, protocol and server limits; `secret(.write, .early)`
  protects it; `Result.early_data` is the server's answer. Data sent in 0-RTT can be replayed.
- **Tickets** arrive at the application level after the handshake: go on feeding it if a session cache is set. `SPEC.md`,
  *QUIC*, has the table of what to copy before the object is released.
- **What is lent** (`Options`) can go at `handshake_done`, but for the session cache and the two buffers, which stay until `deinit`.
- The stack needs some 400 KiB while a certificate chain is verified (`initInto`).
- **The chain's check on another thread** (`Options.chain_elsewhere`), for a thread that drives many connections:
  `feed` returns `Result.chain_needed` at the server's Finished, with nothing sent for it yet;
  `quic.checkChain(&c.chainRequest().?)` judges the path to a root on any thread, and `c.provideChain(&verdict)`
  goes on, or fails as `feed` would have. `SPEC.md`, *QUIC*, says where it does not apply and what a checker that
  outlives the connection copies.

## Not provided

Revocation checking (OCSP/CRL) and certificate-transparency verification, TLS 1.2 CBC suites, client
renegotiation, and Ed25519 client keys in TLS 1.2. SPEC.md has the reasons (*What is deliberately not done*) and the open items (*Backlog / deferred*).

Provenance: Zig 0.16.0 `lib/std/crypto/tls/Client.zig` copied under the MIT
license (see ./NOTICE); the change is this collection's.
