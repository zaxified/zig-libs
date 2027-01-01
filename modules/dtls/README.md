# dtls

DTLS 1.3 (RFC 9147) and DTLS 1.2 (RFC 6347 — see
"DTLS 1.2 and version negotiation" below). Two key-exchange modes (`Config.key_exchange`): `.psk`
(default, pre-shared-key, no (EC)DHE) with an additive X.509
Certificate/CertificateVerify/CertificateRequest authentication layer on top,
and `.cert_dhe` (PSK-less ephemeral key exchange — X25519, secp256r1, or the
post-quantum hybrid X25519MLKEM768 — the standard TLS-1.3-style
certificate handshake). Secure-UDP transport, intended primarily for the
`coap` module's IoT/SCADA fleet-management use case (CoAP-over-DTLS is
RFC 7925's constrained-device profile).

**Status: crypto core + handshake flight engine both implemented and
validated, including live interop against a third-party stack (wolfSSL
5.9.1) in both roles.**

Implemented and validated:
- **PSK key schedule** (`src/keyschedule.zig`) — early/binder/handshake/
  master/application secrets, PSK binder, Finished verify-data (constant-time
  compare), traffic key+IV, DTLS sequence-number key. Uses the RFC 9147 §5.9
  `"dtls13"` label prefix (the one difference from TLS 1.3's `"tls13 "`).
  Validated byte-for-byte against RFC 8448 §3/§4 and an independent Python
  `hmac`/`hashlib` reimplementation.
- **AEAD record protection** (`src/aead.zig`) — the RFC 9147 §4.2.2 per-record
  nonce, seal/open over the unified header, and §4.2.3 sequence-number
  encryption (AES-ECB and ChaCha20 masks). Suites `aes_128_gcm_sha256`,
  `aes_256_gcm_sha384` and `chacha20_poly1305_sha256`. Validated byte-for-byte against OpenSSL.
- **Handshake flight engine** (`src/Connection.zig`'s `startHandshake` /
  `handleFlight` / `poll`) — a real RFC 9147 §5 PSK client+server handshake
  (ClientHello with a real PSK binder → ServerHello → EncryptedExtensions +
  Finished → client Finished → application keys installed), plus the
  additive certificate-mode messages and the `.cert_dhe` ephemeral-(EC)DHE
  mode — X25519 (validated against RFC 8448 §3's external ECDHE vector),
  secp256r1 (against a Python-`cryptography`/OpenSSL vector), and the
  X25519MLKEM768 PQ hybrid (both halves pinned against their primitives,
  and the whole thing against wolfSSL — see the post-quantum section).
  Proven by an
  in-memory client↔server interop suite: all three wired suites
  (AES-128-GCM-SHA256, AES-256-GCM-SHA384 with its SHA-384 key schedule —
  `Config.psk_hash` for a SHA-384 PSK — and ChaCha20-Poly1305-SHA256) reach
  `.connected` with byte-identical derived keys, a real `send`/`recv`
  round trip, caller-clocked retransmission on a dropped ClientHello, and
  typed-error (never panic) rejection of a wrong PSK, mismatched PSK
  identity, corrupted ServerHello, and a malformed HelloRetryRequest — and
  additionally against a live wolfSSL peer (see "Third-party interop").
- **Application-data path** (`src/Connection.zig`) — `installApplicationKeys`
  + `send`/`recv` do real record protection, proven by client↔server
  self-consistency (round-trip both directions, tamper→`DecryptionFailed`).
- **Certificate mode** (RFC 8446 §4.4, additive) — real
  Certificate/CertificateVerify/CertificateRequest, `signature_algorithms`
  negotiation with a downgrade guard, and a minimal one-hop
  leaf-to-trust-anchor check (`certauth.zig`) that routes PEER-supplied DER
  through the `x509` module's bounds-checked `spkiOf`/`safeCertificate`
  bridge rather than `std.crypto.Certificate.parse` directly (that std path
  was confirmed by fuzzing to crash on adversarial DER in Zig 0.16 (reader unchanged in 0.17.0) — closed
  here, see `certauth.zig`'s "CLOSED GAP" note).

Real framing (as before): unified + legacy record headers, handshake
fragmentation/reassembly, RFC 9147 §7 ACK + retransmission timer + flight
bookkeeping, and the handshake message bodies incl. the PSK and cert-mode
extensions.

**Third-party interop — taken live, replayed hermetically.** The module
itself ships no foreign source and needs no C compiler. Twenty-two real DTLS 1.3
handshakes against **wolfSSL 5.9.1** over a loopback UDP socket, each followed
by an application-data round trip, are run by `tools/interop.zig` — a
standalone program *outside* the module (`zig build interop-dtls`, needs
`sudo apt install libwolfssl-dev`). What it records into
`src/testdata/wolfssl_transcript.txt` — every datagram in both directions, the
seed, the configuration and the post-handshake assertions — is replayed
byte-for-byte by `src/wolfssl_replay.zig` in `zig build test-dtls`, in pure
Zig, with no wolfSSL, no C compiler, no child process and no socket. The
replay is what runs per commit; the live program is the pre-release check and
the only thing that can find a NEW divergence. Four of them run the
PSK handshake under AES-256-GCM-SHA384 with a SHA-384 PSK, with and without a
HelloRetryRequest, in both roles; four more cover ALPN in both roles and a
KeyUpdate from each side. Covered live, and in the recording:

- **PSK, both roles** — our client against its server, our server against
  its client;
- **HelloRetryRequest, both roles** (see below);
- **Certificate mode** — our `.cert_dhe` client (PSK-less X25519 (EC)DHE +
  ECDSA P-256) against a wolfSSL certificate server, verifying its chain
  against this repo's own trust anchor;
- **the same certificate handshake at a 256-byte peer MTU**, where wolfSSL
  must split its Certificate across datagrams, so it only completes if the
  reassembly above is real;
- **HelloRetryRequest in certificate mode, all three shapes** — cookie only,
  a group change only (wolfSSL restricted to secp256r1, so the retry's sole
  content is the group and the handshake then runs on P-256 ECDHE), and both
  in one retry;
- **mutual authentication** — a wolfSSL server with
  `VERIFY_PEER | FAIL_IF_NO_PEER_CERT` and our anchor as its only CA
  verifying OUR client certificate;
- **our server's chain, verified by a third party** — a real wolfSSL
  certificate client checking what we present;
- **the X25519MLKEM768 hybrid, three shapes** — our client offering it, our
  client retried UP to it from a classical offer, and a wolfSSL client's
  hybrid share answered by our server (see the post-quantum section).

That test found four defects that self-interop is structurally incapable of
finding, because both sides of a self-interop suite make the same mistake
together:

- the ClientHello omitted DTLS's `legacy_cookie` field entirely (RFC 9147
  §5.3) — the peer answered `alert(decode_error)`;
- the PSK binder was computed over a transcript two bytes too long: RFC 8446
  §4.2.11.2 truncates the ClientHello before the binders **list**, and the
  list's own 2-byte length prefix was being left in;
- neither Hello carried `supported_versions`, so nothing on the wire ever
  said DTLS 1.3 (every version field reads 1.2);
- the server never sent the RFC 9147 §7 ACK for the client's final flight —
  the one flight the spec explicitly excludes from implicit acknowledgement
  — so a conforming client waited forever.

Extending it to certificate mode found a fifth of exactly the same shape:
the `.cert_dhe` ClientHello carried no `supported_versions` at all, so a real
DTLS 1.3 server negotiated 1.2 and the handshake died on the first record.
Self-interop never noticed, because this module's own server did not look.

Extending it to MUTUAL auth found a sixth: the client decoded a
CertificateRequest's `signature_algorithms` into a fixed `[8]u16`, so a real
peer's list (wolfSSL sends 16) came back `TooManyExtensions` → `Malformed`.
The ClientHello path had already been fixed the same way against the same
peer; this one survived because only our own server — whose list is short —
had ever sent a CertificateRequest.

**HelloRetryRequest / the stateless-cookie exchange** (RFC 9147 §5.1, RFC
8446 §4.1.4/§4.2.2) is implemented in **both roles**, each proven against
wolfSSL playing the other.

*Client:* always answers one — the posture a stock DTLS 1.3 server ships
with, so without it this module could not talk to a default-configured peer
at all. It applies whichever of §4.1.2's permitted changes the retry asked
for: echo the **cookie**, and — in `.cert_dhe` — generate a fresh
**`key_share` in the group the retry named** (§4.1.4's (EC)DHE half, which
is what makes `secp256r1` real here rather than merely advertised).
Everything else in ClientHello2 is ClientHello1 verbatim, including the
`random` and, for a cookie-only retry, the key share itself. Retries that
must be REFUSED — a second one, a group we never advertised
(`error.UnsupportedGroup`), a group we already offered a share in
(`error.IllegalHelloRetryRequest`, the peer-driven retry loop), one with
nothing to change, and a ServerHello that switches cipher suite after the
retry committed to one — have no live counterpart, since no conforming
server sends them, and are covered by unit tests instead.

*Server:* opt in with `Config.hello_retry`. A cookie-less ClientHello is
answered with a HelloRetryRequest and **nothing is kept** — no transcript, no
state transition, no cached flight, and not even a PSK-binder check, because
the whole point is that an unverified (possibly spoofed) address costs the
server one HMAC rather than a flight. Everything needed to continue is in the
cookie, so a *brand-new* `Connection` finishes the handshake from
ClientHello2; that is how the live test is written, which makes statelessness
structural rather than asserted. RFC 8446 §4.4.1's `message_hash` transcript
rewrite is what makes it possible. A ClientHello in fragments is refused
(`error.FragmentedClientHello`), in DTLS 1.3 and 1.2: putting it together
would cost a connection kept for an address that has proved nothing. Such a
server never answers `need_more_data` to its first datagram, so a server
that gets an error from a fresh connection can forget it.
`HelloRetryConfig.refuse_fragmented_client_hello = false` takes clients whose
hello does not fit one datagram, at that price.

The cookie is `HMAC-SHA256(cookie_secret, label || peer_binding ||
version || cipher_suite || Hash(ClientHello1))`, the hash under the
suite's own hash (32 or 48 bytes). `peer_binding` is
**caller-supplied** — typically the peer's packed address and port. It has to
be: this module never touches a socket (the caller owns the datagram I/O), so
the peer's address is an input in the same way the clock (`Config.now_sec`)
and randomness (the `Entropy` arguments) are. A cookie that is not bound to an
address is not a return-routability check, so an empty `peer_binding` is a
config error rather than a documented footgun.

Off by default, which is *not* what RFC 9147 §5.1 recommends ("The default
SHOULD be that the exchange is performed") — the default is chosen for source
compatibility. A server reachable from the open internet that leaves it off
is an amplifier: a spoofed ClientHello makes it spray a much larger flight at
the victim. What is bounded without cookies is only the timer's part: `poll`
sends one handshake flight again `Config.max_flight_retransmissions` times (6
by default, 1 to 63 s after the flight) and then answers
`error.HandshakeTimedOut`, in both roles and both versions; the caller drops
the connection. A flight the peer asks for again is not counted. The same
error ends a handshake that waits and sends nothing: a DTLS 1.3 peer that
ACKed our flight and never sent its own, at the time the count would have
run out.

## Reassembly across datagrams (RFC 9147 §5.2)

A flight need not arrive in one datagram, and neither does a single handshake
message — a certificate chain routinely exceeds the path MTU, so a real peer
fragments it. `handleFlight` therefore buffers a flight's datagrams and
reassembles by `fragment_offset` (never by arrival order), tolerating
out-of-order and duplicate fragments. While a flight is incomplete it returns
`HandshakeResult.need_more_data` and the connection **rolled back** to its
pre-call state (`out` is empty, except for an RFC 9147 §7 ACK a server sends
for the part of the client's final flight that arrived, and the re-sent rest
of our own flight after an ACK that named only part of it), so a half-processed flight
never leaves the state machine, transcript, key schedule or anti-replay
windows half-advanced.

Because those buffered bytes are not authenticated yet, every dimension is
capped: 5632 bytes per flight (`max_flight_bytes`) (`error.FlightTooLarge` past that, buffer
dropped), exactly one in-progress message (`error.InterleavedFragments` for a
fragment of a later one), and a fragment that re-covers already-received
bytes with *different* content is `error.OverlappingFragment` — byte-identical
re-delivery is fine, contradiction is not, because "last writer wins" would
let an off-path attacker steer what ends up in the transcript hash.

Both engines split what they send when `Config.max_datagram_len` is set (see
*Small MTUs* below). A lost 1.3 flight is re-sent in new records (RFC 9147
§5.2), without the records a peer ACK already named (§7.2). And what the accumulator tolerates is a
peer that *fragments*, not one that retransmits a whole flight verbatim into
the middle of an incomplete one — see `handleFlight`'s "KNOWN LIMIT".

## Resumption, 0-RTT, OCSP stapling

```zig
// Server: tickets sealed under a tlsresume STEK ring the caller rotates.
var ring: tlsresume.stek.DefaultRing = .init();
ring.rotate(1, &stek_key, now_s);
const tkr: dtls.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
server_cfg.tickets = .{ .ticketer = tkr.ticketer() }; // + .max_early_data / .replay for 0-RTT
server_cfg.now_sec = now_s;
server_cfg.cert.?.ocsp_response = staple_der; // sent to clients that ask

// Client, DTLS 1.3 certificate mode: keep the ticket, offer it next time.
var t = conn.sessionTicket().?.*; // after recv reported the NewSessionTicket
next_cfg.resumption = &t;         // psk_dhe_ke, no certificate; conn.resumed()
next_cfg.early_data = "0-RTT";    // optional; conn.earlyDataAccepted()
next_cfg.request_ocsp = true;     // conn.peerOcspResponse(): raw DER, verify it (e.g. the ocsp module)
// DTLS 1.2: Config.session_tickets12 / Config.resumption12, Connection12.sessionTicket().
```

Session tickets in both engines (1.3: `psk_dhe_ke` in the certificate modes; 1.2: RFC 5077 with the abbreviated
handshake), 0-RTT early data in 1.3 (single use through `Tickets.replay`), OCSP stapling and SCTs in both engines.
Resumption and stapling are live-checked against wolfSSL 5.9.1; 0-RTT is self-interop only (Debian's wolfSSL has no
early data). Details: [SPEC.md](SPEC.md) *Session resumption, 0-RTT, OCSP stapling*.

## Not provided

DTLS 1.2 CBC suites, static-RSA key exchange, compression, renegotiation and DTLS 1.0 are refused on purpose (RFC 5280
path building is `PeerVerify.chain`; `.trust_anchor` stays one-hop). See [SPEC.md](SPEC.md) *Backlog / deferred* and
*What is deliberately not done*.

## DTLS 1.2 and version negotiation

`Config.versions` picks the protocol: `{.dtls13}` (the default — the 1.3
`Connection`, unchanged), `{.dtls12}` (`Connection12`), or both, through
`Endpoint`, which starts in 1.3 and hands over to the 1.2 engine when the
peer only speaks 1.2 (with RFC 8446 §4.1.3's downgrade sentinel enforced by
both sides).

```zig
const dtls = @import("dtls");

var client = try dtls.Endpoint.clientInit(.{
    .role = .client,
    .versions = &.{ .dtls13, .dtls12 },
    .key_exchange = .cert_dhe,
    .peer_verify = .{ .trust_anchor = anchor_der },
    .expected_peer_name = "device.example",
    .now_sec = now,
});
const hello = try client.startHandshake(.{ .csprng = rng }, now_ms, &out);
// ... client.handleFlight(datagram, .{ .csprng = rng }, now_ms, &out) until
// isConnected(); then send / recv; client.version() says which one won.
```

1.2 suites (`Config.cipher_suites12`, pion/dtls's order): ECDHE_ECDSA and
ECDHE_RSA with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; PSK with
AES-128-GCM and ECDHE_PSK with ChaCha20-Poly1305 (`.psk` mode). Groups
X25519, secp256r1, secp384r1. RSA-PSS preferred, PKCS#1 v1.5 accepted for
1.2 peers that offer nothing else. HelloVerifyRequest cookies (stateless,
via `Config.hello_retry`), retransmission, mutual authentication, the RFC
5705 exporter and ALPN. Extended master secret (RFC 7627) is required from
the peer by default; a client requires RFC 5746 `renegotiation_info` from the
server, a server answers it when offered and, since it never renegotiates,
also serves a client that does not offer it (as OpenSSL, wolfSSL and mbedTLS
servers do). Renegotiation, CBC suites, static-RSA key exchange and
compression are deliberately absent; resumption is not built.

**Small MTUs.** `Config.max_datagram_len` (default 0 = off) splits every
handshake message whose record would exceed it into fragments (RFC 6347
§4.2.3, RFC 9147 §5.5; both engines); the bytes a call returns are then several datagrams, which
`dtls.record.nextDatagram` cuts:

```zig
var rest = result.out;
while (rest.len > 0) {
    const d = dtls.record.nextDatagram(rest, config.max_datagram_len);
    try socket.send(d.datagram);
    rest = d.rest;
}
```

Incoming fragments may arrive in any order and duplicated; fragments of a
later message are queued (bounded) rather than dropped.

**Live peer.** `zig build interop-dtls -- --version 12` runs fifteen DTLS 1.2
cases against wolfSSL 5.9.1 (`wolfDTLSv1_2_*_method`), both roles: ECDHE_PSK,
ECDHE_ECDSA with all three AEADs and on secp256r1, ECDHE_RSA, mutual
authentication both ways, wolfSSL's HelloVerifyRequest and ours (stateless),
wolfSSL fragmenting at a 256-byte MTU, and our side fragmenting at 200 bytes.
Two more run plain PSK (`psk_with_aes_128_gcm_sha256`, which Debian's wolfSSL
lacks) against OpenSSL 3.5's `s_server -listen` and `s_client`, both roles.
Eleven more run against a second independent stack, Mbed TLS 3.6.7 (`ssl_server2` /
`ssl_client2`, fetched, hash-checked and built by `tools/mbedtls.sh`), both roles:
ECDHE_PSK, plain PSK and ECDHE_ECDSA with AES-128-CCM_8, ECDHE_ECDSA with AES-128-GCM,
and the RFC 9146 connection ID — both CIDs non-empty, and a zero-length CID on
either side.
`src/wolfssl12_replay.zig` replays the recording on every test run.

## Import

```zig
const dtls = @import("dtls");
```

## API surface (real framing, real crypto, real flight engine)

```zig
const cfg = dtls.Config{
    .role = .client,
    .psk_identity = "device-042",
    .psk = "a-real-pre-shared-key",
};
var conn = try dtls.Connection.clientInit(cfg); // real, validated, no panic

// The handshake flight engine drives a real RFC 9147 §5 PSK handshake:
var out: [1500]u8 = undefined;
// The entropy source is NAMED at the call site — see "Randomness" below.
var csprng = std.Random.DefaultCsprng.init(seed_from_getrandom);
const client_hello = try conn.startHandshake(.{ .csprng = csprng.random() }, now_ms, &out);
// send client_hello to the peer, feed its reply to conn.handleFlight(...);
// see Connection.zig's tests for a full client<->server loopback.

// The application-data record path IS real. Given the traffic secrets a
// completed handshake produces (dtls.keyschedule.deriveApplicationTrafficSecrets):
try conn.installApplicationKeys(.aes_128_gcm_sha256, &client_ap_secret, &server_ap_secret);
const record = try conn.send("hello", &out);   // AEAD + seq-number encryption
// peer:  const msg = try peer.recv(record, &buf);
```


## Randomness — a choice the caller names

`startHandshake` and `handleFlight` take a `dtls.Entropy`, a two-armed tagged
union:

```zig
pub const Entropy = union(enum) {
    csprng: std.Random,          // production
    seeded_for_test: std.Random, // reproducible handshakes, tests only
};
```

The production arm **MUST be a cryptographically secure source**
(`std.Random.DefaultCsprng` seeded from real OS entropy); std 0.16 removed
`std.crypto.random`, so this module has no hidden RNG and cannot obtain one —
the same caller-injected seam the `jwt`/`jwe` siblings use. What changed is that
supplying a seeded generator is no longer something that can happen by reflex:
the weak path is a variant the caller has to name.

This is not a style note. In `.cert_dhe` mode those two calls draw the
**ephemeral private key** (the x25519 / secp256r1 scalar; for the hybrid
also the ML-KEM-768 keygen and encapsulation seeds). Under a seeded PRNG a passive
eavesdropper who learns the seed derives that key, recomputes the (EC)DHE
shared secret and decrypts every recorded session from that peer,
**retroactively** — including traffic captured long before the seed leaked.
Forward secrecy, the reason the handshake generates an ephemeral key at all,
is what is lost. Lesser but real: the ClientHello/ServerHello 32-byte `random`
becomes constant (every handshake byte-identical and linkable), and the
RSA-PSS CertificateVerify salt repeats.

`std.Random` is a vtable, so a seeded generator and `getrandom(2)` are still
indistinguishable INSIDE either arm — **this module cannot judge the quality of
what it is handed, and does not try to.** Naming `.csprng` is an assertion the
caller makes, not one the code checks; what the type removes is the accident,
not the possibility. `Connection.zig` carries a test that demonstrates the cost
of the wrong choice (two connections from the same seed derive the identical
ephemeral private key), so the warning above is measured rather than asserted.

The `io: std.Io` arm the sibling `coconut`/`bbs`/`ibe` modules use is
deliberately absent here: `Connection` is a sans-I/O state machine (no socket,
no clock, no allocator — every external fact arrives as an input value, see the
HelloRetryRequest section), and `handleFlight` is the only way to drive it, so
taking a capability handle per datagram would hand a protocol engine the socket
authority this design exists to withhold. A tagged union is a value, so it costs
that invariant nothing — and, unlike a `…ForTest` twin entry point, it does not
push all of the module's tests onto a seeded path and leave production untested.

The `dtls.keyschedule` and `dtls.aead` modules are the KAT-validated crypto
core; `dtls.record`/`handshake`/`flight`/`messages` are the pure framing
layer — all usable standalone.

## Post-quantum: the X25519MLKEM768 hybrid, wired in both roles

A `.cert_dhe` client speaks four groups: secp384r1, X25519, secp256r1, and the post-quantum
hybrid `X25519MLKEM768` (`0x11ec`, draft-ietf-tls-ecdhe-mlkem — the group
TLS deployments ship). The **server** side needs no configuration: a client
that offers the 1216-byte hybrid share gets the 1120-byte ciphertext-form
answer and a 64-byte `ss_MLKEM ‖ ss_X25519` secret into the same key
schedule, unconditionally. The **client** offers its fresh share in
`Config.key_share_group` — default `.x25519` (matching the DTLS field, where
every stack ships the hybrid opt-in; the collection's TLS/SSH siblings
default to the hybrid because it costs no round trip THERE, while a DTLS
client offering it against a classical-only server pays one
HelloRetryRequest). Set `.x25519_ml_kem768` to offer it first; either way
every group is always advertised in `supported_groups`, so a
preference-honoring server can retry a classical offer up to the hybrid on
its own — that path is live-tested too.

All three hybrid shapes are proven against wolfSSL, not just against this
module's own mirror image: our client offering the hybrid, our client
upgraded to it by a HelloRetryRequest, and a wolfSSL client's hybrid share
answered by our server's encapsulation path. The construction is the draft's
bare concatenation — deliberately NOT `std.crypto.kem.hybrid.MlKem768X25519`,
which has the SAME share sizes but is X-Wing (a SHA3 combiner), and not
`ssh`'s `SHA256(ss_M ‖ ss_X)` either; identical wire sizes, three mutually
non-interoperable secrets. Two field lessons live in the wolfSSL harness:
wolfSSL only generates a PQ share after `wolfSSL_UseKeyShare`, and its
`WOLFSSL_DTLS_CH_FRAG` build silently EMPTIES the key share when
ClientHello1 would exceed the MTU — an interop failure that looks like a
missing extension until you know to look.

## Verify

```sh
zig build test-dtls        # includes the hermetic wolfSSL replay; needs nothing external
zig build check-interop    # compiles the live interop program without running it
zig build interop-dtls     # runs the live wolfSSL handshakes (needs libwolfssl-dev + cc)
zig build interop-dtls -- --capture   # ...and re-records src/testdata/wolfssl_transcript.txt
modules/dtls/tools/mbedtls.sh         # fetches + builds the Mbed TLS peer the 1.2 table also needs
```

## Provenance

Clean-room from RFC 9147 (DTLS 1.3) and RFC 8446 (TLS 1.3, shared key
schedule/handshake shapes only — see `NOTICE`). The key schedule uses its own
`expandLabel` (parameterized on the RFC 9147 §5.9 `"dtls13"` prefix), NOT
std's `"tls13 "`-hardcoded `hkdfExpandLabel`; `hello_retry_request_sequence`
is reused from `std.crypto.tls` as a spec-mandated public constant. See
`NOTICE` for the full statement.
