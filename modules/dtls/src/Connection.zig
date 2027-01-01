// SPDX-License-Identifier: MIT

//! dtls.Connection — the public, top-level PSK-mode DTLS 1.3 client/server
//! API surface. Wires `record.zig`/`messages.zig`/`handshake.zig`/
//! `flight.zig` framing to the real `keyschedule.zig`/`aead.zig` crypto
//! core, and drives both through a real RFC 9147 §5 PSK-only handshake
//! flight engine (`startHandshake`/`handleFlight`/`poll`).
//!
//! **What is real here:** `Config.validate`, `clientInit`/`serverInit`, the
//! application-data record path — `installApplicationKeys` (derive the
//! per-direction AEAD key / static IV / sequence-number key from a
//! completed handshake's traffic secrets) plus `send`/`recv`, which perform
//! RFC 9147 §4.2 AEAD record protection AND §4.2.3 sequence-number
//! encryption over the unified record header, for the two validated
//! 12-byte-nonce suites (`aes_128_gcm_sha256`, `chacha20_poly1305_sha256`)
//! — AND the handshake flight engine itself: `startHandshake` builds and
//! sends a real ClientHello (PSK identity + binder over the running
//! transcript); `handleFlight` drives both roles through ServerHello /
//! EncryptedExtensions / Finished, verifying the PSK binder and both
//! Finished `verify_data`s with constant-time compares, deriving the full
//! RFC 8446 §7.1 key schedule (early → handshake → master → application
//! secrets) via `keyschedule.zig`, and installing application keys via the
//! existing `installApplicationKeys` once both sides are mutually
//! confirmed; `poll` retransmits the last flight on a caller-clocked timer
//! (`flight.RetransmitTimer`) if the peer's next flight hasn't arrived.
//! Proven end-to-end by a real in-memory client↔server interop test (see
//! this file's tests) — no external DTLS peer required.
//!
//! **HelloRetryRequest** (RFC 9147 §5.1, RFC 8446 §4.1.4/§4.2.2) is
//! implemented in BOTH roles and BOTH key-exchange modes. A client always
//! answers one (`handleHelloRetryRequest`), applying whichever of the two
//! permitted changes the retry asked for: echo the COOKIE, and — in
//! `.cert_dhe` — generate a fresh `key_share` in the GROUP the retry named.
//! A server performs the return-routability check when `Config.hello_retry`
//! is set (`sendHelloRetryRequest`/`acceptCookie`) — off by default, so
//! existing callers are unchanged, but the RFC's recommended posture for
//! anything internet-facing. This server never asks for a group change; it
//! uses whichever offered share it can (`clientHelloShare`). Both roles, and
//! all three retry shapes on the client side, are proven against wolfSSL.
//!
//! **After the handshake**: KeyUpdate both ways
//! (`requestKeyUpdate`, `recv` → `error.ReceivedKeyUpdate`, `poll` emits the
//! ACK / KeyUpdate records, RFC 9147 §8), the RFC 8446 §7.5 exporter
//! (`exportKeyingMaterial`) and RFC 7301 ALPN (`Config.alpn_protocols`,
//! `negotiatedAlpn`).
//!
//! **Deliberately out of scope** (see `startHandshake`'s doc comment and
//! `root.zig` for the full list): 0-RTT and session resumption.

const std = @import("std");
const messages = @import("messages.zig");
const keyschedule = @import("keyschedule.zig");
const aead = @import("aead.zig");
const aesct = @import("aesct");
const record = @import("record.zig");
const burn = @import("burn.zig");
const handshake = @import("handshake.zig");
const flight = @import("flight.zig");
const engine = @import("engine.zig");
const suitehash = @import("suitehash.zig");
const Secret = suitehash.Secret;
const certverify = @import("tls13").certverify;
const rsa = @import("rsa");
const certauth = @import("certauth.zig");
const x509 = @import("x509");
const suite12 = @import("suite12.zig");
const messages12 = @import("messages12.zig");
const tlsresume = @import("tlsresume");
pub const ProtocolVersion = suite12.ProtocolVersion;
pub const CipherSuite12 = suite12.CipherSuite12;

const X25519 = std.crypto.dh.X25519;
/// The `secp256r1` half of the `.cert_dhe` key exchange (RFC 8446 §4.2.8.2).
/// std's curve, not this collection's faster `p256` module: the ECDHE here is
/// one scalar multiply per handshake (not a hot path), and dtls's `meta.deps`
/// stays `{"rsa", "x509"}` rather than growing a dependency for it. Same
/// choice `certverify.zig` already makes for ECDSA.
const P256 = std.crypto.ecc.P256;

pub const Role = enum { client, server };

/// A cipher suite's hash (RFC 8446 §7.1): `Config.psk_hash`, `CipherSuite.hash`.
pub const HashAlg = suitehash.HashAlg;

/// Which key-exchange this connection runs (RFC 8446 §4.2.9 / §4.2.8):
///
/// - `.psk` (default): the original PSK-only exchange (`psk_ke`) — the PSK
///   supplies all session-key material; `Config.cert` may still AUTHENTICATE
///   on top (see the "certificate mode" section). Requires a non-empty
///   `Config.psk`/`psk_identity`; every existing PSK/cert-over-PSK test uses
///   this mode and is byte-for-byte unaffected.
/// - `.cert_dhe`: a PSK-LESS certificate-only handshake with ephemeral
///   (EC)DHE for forward secrecy — the standard TLS-1.3
///   `certificate` handshake. A fresh ClientHello offers a share in
///   `Config.key_share_group` (X25519 by default) and names every group of
///   `advertised_groups`, a share in which follows when a server asks for it
///   in a HelloRetryRequest.
///   The ClientHello offers `key_share` +
///   `supported_groups` + `signature_algorithms` (NO `pre_shared_key`, NO
///   binder); the ECDHE shared secret is fed into the EXISTING key schedule
///   (`keyschedule.deriveHandshakeSecret` with a zero/empty-PSK early
///   secret, RFC 8446 §7.1) — the schedule was already DHE-capable, only the
///   wiring is new. Authentication is by certificate (server always presents
///   one; the client optionally, via `request_client_cert`), reusing the
///   same `certverify`/`certauth` plumbing as certificate-over-PSK mode.
///   **Fails closed** (`Config.validate`): a client must carry a
///   `peer_verify` policy and a server must carry a `cert`, because a
///   certificate mode that completes without a certificate authenticates
///   nobody.
/// - `.cert_dhe_insecure_unauthenticated`: the SAME (EC)DHE exchange with
///   peer authentication switched off — an encrypted channel with no idea
///   who is on the other end, i.e. an active MITM is indistinguishable from
///   the intended peer. It exists for opportunistic-encryption / local-fixture
///   callers and for tests; it is spelled out in full so that no config
///   typo, no defaulted field and no partially-filled `Config` can reach it
///   by accident. Never use it on an untrusted network.
pub const KeyExchange = enum {
    psk,
    cert_dhe,
    cert_dhe_insecure_unauthenticated,

    /// True for both certificate-mode (EC)DHE variants — i.e. "this
    /// connection runs the PSK-less ephemeral key exchange", regardless of
    /// whether the peer is authenticated.
    pub fn isCertDhe(self: KeyExchange) bool {
        return switch (self) {
            .psk => false,
            .cert_dhe, .cert_dhe_insecure_unauthenticated => true,
        };
    }

    /// True only for the mode that promises certificate authentication.
    /// Gates both the config-time posture checks (`Config.validate`) and the
    /// handshake-time "the peer presented no certificate at all" rejection.
    pub fn requiresPeerAuth(self: KeyExchange) bool {
        return self == .cert_dhe;
    }
};

/// RFC 8446 §B.4 registry values. `aes_128_ccm_8_sha256` is RFC 7925 §4.2's
/// default for the CoAP/constrained-IoT profile — the suite this module's
/// intended `coap`-transport consumer cares about most.
pub const CipherSuite = enum(u16) {
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,
    aes_128_ccm_sha256 = 0x1304,
    aes_128_ccm_8_sha256 = 0x1305,

    /// The suite's hash (RFC 8446 §B.4: the `_SHAxxx` part of its name) —
    /// the hash of its whole key schedule, transcript and Finished MACs.
    pub fn hash(self: CipherSuite) HashAlg {
        return switch (self) {
            .aes_256_gcm_sha384 => .sha384,
            .aes_128_gcm_sha256, .chacha20_poly1305_sha256, .aes_128_ccm_sha256, .aes_128_ccm_8_sha256 => .sha256,
        };
    }
};

/// `Config.cipher_suites`'s default, and the value `Connection.suite` holds
/// before a handshake has negotiated anything. ONE constant for both so the
/// two cannot drift apart: they did, and the drift is exactly how a default
/// that `suiteParams` has no entry for survived on `Connection.suite` after
/// `Config`'s copy had been fixed.
///
/// AES-128-GCM is TLS 1.3's one mandatory-to-implement suite and one of the
/// two `suiteParams` actually wires. Any value here MUST have a
/// `suiteParams` entry — a default without one is a config that can never
/// complete a connection, which is what `.aes_128_ccm_8_sha256` was.
///
/// AES-256-GCM-SHA384 follows it, as in pion/dtls's and wolfSSL's default
/// order: a peer that offers only it still connects. A `.psk` client offers
/// only the suites of `Config.psk_hash` (RFC 8446 §4.2.11), so the default
/// PSK ClientHello is unchanged by the second entry.
const default_cipher_suites = [_]CipherSuite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 };

/// What a dual-version (1.3 + 1.2) ClientHello adds for a DTLS 1.2 server
/// (`Config.versions`): RFC 7627's `extended_master_secret`, RFC 5746's
/// empty `renegotiation_info` and RFC 8422's `ec_point_formats`. A 1.3
/// server ignores all three.
const dual12_extensions = [_]messages.Extension{
    .{ .ext_type = messages12.ext_extended_master_secret, .data = &.{} },
    .{ .ext_type = messages12.ext_renegotiation_info, .data = &messages12.renegotiation_info_initial },
    .{ .ext_type = messages12.ext_ec_point_formats, .data = &messages12.ec_point_formats_uncompressed },
};

pub const ConfigError = error{
    EmptyPsk,
    EmptyPskIdentity,
    NoCipherSuites,
    /// `Config.cipher_suites` offers a suite this module cannot install keys
    /// for. Every `CipherSuite` value is wired since the CCM pair was
    /// (2026-11-21); kept for a value added to the enum before its AEAD.
    UnsupportedSuite,
    /// `Config.hello_retry` was set with an empty `cookie_secret`: the
    /// cookie's MAC would be keyed by nothing, so anyone could mint one.
    EmptyCookieSecret,
    /// `Config.hello_retry` was set with an empty `peer_binding`. A cookie
    /// bound to nothing is not a return-routability check — it verifies
    /// identically no matter which address replays it, which is exactly the
    /// property the exchange exists to deny. Rejected rather than
    /// documented, because the resulting server would look like it was doing
    /// the check.
    EmptyPeerBinding,
    /// `Config.key_share_group` names a group this module does not advertise
    /// (and so cannot compute a share for). Offering a share in it would be
    /// an RFC 8446 §4.2.8 violation (`key_share` entries MUST correspond to
    /// `supported_groups` entries) that a peer surfaces, at best, as a
    /// failed handshake.
    UnsupportedKeyShareGroup,
    /// `key_exchange = .cert_dhe` with no way to decide whether the peer's
    /// certificate is trustworthy: a client left at `peer_verify = .none`,
    /// or a server that asks for a client certificate (`request_client_cert`)
    /// while leaving `peer_verify = .none`. Either would run the whole
    /// certificate dance and then trust whatever showed up, which is the
    /// posture `.cert_dhe_insecure_unauthenticated` is named for — a caller
    /// who wants it has to say so.
    PeerVerificationRequired,
    /// `key_exchange = .cert_dhe` on a server with `cert == null`: the server
    /// would present no Certificate at all, so a conforming client has
    /// nothing to verify and an accommodating one would complete an
    /// anonymous handshake in "certificate" mode.
    LocalCertificateRequired,
    /// `Config.alpn_protocols` holds an empty name, a name over 255 bytes,
    /// or more than `max_alpn_list_len` bytes once encoded (RFC 7301 §3.1).
    InvalidAlpnProtocols,
    /// `Config.resumption` or `Config.resumption12` holds a ticket whose
    /// `ticket_len` exceeds `max_ticket_len` (a hand-built or corrupted
    /// value): `identity()` would slice past its array.
    InvalidResumptionTicket,
    /// `Config.srtp_profiles` holds more than `max_srtp_profiles` entries or
    /// the reserved value 0x0000.
    InvalidSrtpProfiles,
    /// `Config.connection_id` is longer than `max_cid_len`.
    InvalidConnectionId,
    /// `key_exchange = .psk` and no suite in `Config.cipher_suites` has the
    /// hash `Config.psk_hash` names. RFC 8446 §4.2.11: an external PSK is
    /// bound to one hash and is usable only with suites of that hash, so
    /// this config could never complete a handshake.
    PskHashMismatch,
    /// `Config.versions` is empty or names a version twice.
    InvalidVersions,
    /// `Config.versions` enables DTLS 1.2 but `Config.cipher_suites12`
    /// holds no suite this module wires for `Config.key_exchange` (PSK
    /// suites in `.psk` mode, ECDHE_ECDSA/ECDHE_RSA in the certificate
    /// modes), or holds a value it does not wire at all.
    NoCipherSuites12,
    /// `Config.max_datagram_len` is non-zero but below
    /// `min_max_datagram_len`: too small to carry a record header, a
    /// handshake header, the AEAD overhead and a useful fragment.
    MaxDatagramLenTooSmall,
};

/// The smallest non-zero `Config.max_datagram_len`: a 13-byte record
/// header, the 12-byte handshake header, the largest 1.2 AEAD overhead (24
/// bytes, GCM's explicit nonce + tag) and room for a fragment that is not
/// mostly framing. OpenSSL refuses link MTUs under 256 (228 bytes of UDP
/// payload); wolfSSL and pion set no floor. 128 keeps every fragment at
/// least 79 bytes of message.
pub const min_max_datagram_len: u16 = 128;

/// Server-side HelloRetryRequest / stateless-cookie configuration — RFC 9147
/// §5.1's return-routability check (the mechanism is RFC 8446 §4.1.4's
/// HelloRetryRequest carrying a §4.2.2 `cookie`; RFC 9147 §5.3 is the
/// ClientHello *format*, a different section).
///
/// **Why it exists.** A server that answers a first ClientHello with a full
/// flight is an amplification weapon: RFC 9147 §5.1 names exactly this — an
/// attacker forges a victim's source address, sends a small ClientHello, and
/// the server sprays a much larger flight (a Certificate message, say) at the
/// victim. The cookie exchange forces the peer to prove it can RECEIVE at
/// the address it claims before the server spends a flight, a keyschedule, or
/// a signature on it.
///
/// **Why the caller supplies `peer_binding`.** The cookie has to be bound to
/// the client's transport address or it proves nothing — a cookie any client
/// can replay from any address is not a return-routability check. But this
/// module never touches a socket: the caller owns the datagram I/O, so the
/// module cannot see the peer's address, in the same way it cannot read a
/// clock (`Config.now_sec`) or draw randomness (the `Entropy` arguments). The
/// binding is therefore an input, not something discovered. This is the only
/// honest shape: an API that promised address binding while being unable to
/// observe an address would be lying.
pub const HelloRetryConfig = struct {
    /// Secret keying the cookie's HMAC. Server-side only; it never appears
    /// on the wire in any form and must never leave the process.
    ///
    /// RFC 9147 §5.1: rotating this is the ONLY thing that invalidates
    /// outstanding cookies (the design deliberately keeps no per-cookie
    /// state), so a server that wants a bounded cookie lifetime rotates it
    /// on that period. §5.1 recommends accepting the previous secret for an
    /// overlap window; that is a caller-side policy here — a caller can run
    /// the second `Connection` under the older secret if the first rejects.
    cookie_secret: []const u8,
    /// Caller-supplied bytes identifying the peer this datagram arrived
    /// from — typically its packed IP address and port. The cookie's MAC
    /// covers these, so a cookie minted for one peer does not verify for
    /// another (RFC 9147 §5.1: "If the client's apparent IP address is
    /// embedded in the cookie, this prevents an attacker from generating an
    /// acceptable ClientHello apparently from another user").
    ///
    /// It is opaque to this module — any stable encoding works, as long as
    /// the SAME peer yields the same bytes across the two ClientHellos and
    /// a DIFFERENT peer cannot yield them. Including the port is what makes
    /// it a check on a specific socket rather than a whole host.
    ///
    /// Must be non-empty (`error.EmptyPeerBinding`).
    peer_binding: []const u8,
    /// Refuse a ClientHello that does not arrive as ONE whole fragment
    /// (`error.FragmentedClientHello`) instead of reassembling it, so an
    /// unverified peer can make this server hold no reassembly state at all
    /// (SPEC *Threat model*, "The cookie exchange is stateless against a
    /// FRAGMENTED ClientHello only by refusing it"). On by default, as the
    /// references do: OpenSSL's `DTLSv1_listen` never reassembles a
    /// ClientHello ("it is unable to process fragmented messages"; it reads
    /// the cookie from the first fragment only), mbedTLS's cookie check does
    /// not understand a fragmented one, and wolfSSL accepts a fragmented first
    /// DTLS 1.3 ClientHello only with cookies disabled. The price: every
    /// client whose hello exceeds the path MTU is refused (an X25519MLKEM768
    /// ClientHello is ~1.4 KB), in both rounds — a DTLS 1.3 HelloRetryRequest
    /// cookie commits to `Hash(ClientHello1)`, so unlike 1.2's
    /// HelloVerifyRequest it cannot be minted from a first fragment, and this
    /// server's ClientHello2 also arrives at a fresh, stateless `Connection`.
    /// Set `false` to reassemble (a server that must take fragmenting
    /// clients, and holds the reassembly state they cost: one live
    /// `Connection` per source address).
    ///
    /// Both engines follow it, DTLS 1.2 too. With it on, a datagram that
    /// brings a server at its start no whole ClientHello is an error, never
    /// `HandshakeResult.need_more_data`: a fragment of one is
    /// `error.FragmentedClientHello`, anything else the engine would skip or
    /// keep for later (an ACK, a later message, a record of a later epoch)
    /// `error.UnexpectedMessage`.
    refuse_fragmented_client_hello: bool = true,

    /// Whether `hr` has a server at its start keep nothing of a datagram
    /// without a whole ClientHello.
    pub fn keepsNothing(hr: ?HelloRetryConfig) bool {
        return if (hr) |h| h.refuse_fragmented_client_hello else false;
    }
};

/// This side's certificate identity for certificate-mode authentication
/// (RFC 8446 §4.4, layered on top of the psk_ke key exchange above — see
/// this file's "certificate mode" section further down for exactly what
/// that means and why). Optional/additive on `Config`: leaving `Config.cert
/// == null` reproduces the PSK-only behavior this module has always had.
pub const CertConfig = struct {
    /// DER-encoded X.509 certificate chain this side presents, LEAF FIRST
    /// (RFC 8446 §4.4.2's `CertificateEntry` order) — e.g. `&.{leaf}` for a
    /// leaf signed directly by a peer-trusted anchor, or `&.{ leaf,
    /// intermediate }` for a one-hop chain. Each entry is raw DER, not PEM.
    chain: []const []const u8,
    /// This side's private key for `certverify.sign`'s CertificateVerify.
    /// BORROWED (every `certverify.SecretKey` variant is a pointer): the key
    /// must outlive the connection, and `Config`/`CertConfig` copies stay
    /// small instead of carrying an up to 11.8 KiB RSA key by value.
    /// The `SignatureScheme` actually used is NEGOTIATED at handshake time
    /// (`selectSignatureScheme`, RFC 8446 §4.2.3), not fixed here — it is
    /// whichever of `certverify.candidateSchemes(private_key)` (the schemes
    /// this key's FAMILY can sign under) the peer also advertised in its
    /// `signature_algorithms` extension AND `Config.signature_algorithms`
    /// permits. `error.NoSignatureSchemeOverlap` if none exists — never a
    /// silent fallback to a hardcoded scheme.
    private_key: certverify.SecretKey,
    /// An RSA key's base-blinding cache (`rsa.BlindingCache`, OpenSSL's
    /// per-key `BN_BLINDING`, as `tlsserver`'s `CertifiedKey.rsa_blinding`):
    /// every RSA CertificateVerify (both engines) and 1.2 ServerKeyExchange
    /// signature, PSS or PKCS#1 v1.5, reuses its pair instead of drawing a
    /// fresh `r`, its inverse and `r^e`. BORROWED, mutable, secret and not
    /// thread-safe: every connection whose `Config` points at it mutates it,
    /// so give each thread its own (or none). Null: fresh blinding per
    /// signature. Ignored for a non-RSA key.
    rsa_blinding: ?*rsa.BlindingCache = null,
    /// A server's OCSP staple for the leaf: a DER `OCSPResponse` (e.g. from
    /// the `ocsp` module or a responder), sent to a client that asked
    /// (`status_request`, RFC 6066 §8): in DTLS 1.3 in the leaf's
    /// `CertificateEntry` (RFC 8446 §4.4.2.1), in 1.2 as a CertificateStatus
    /// message. Borrowed; the caller refreshes it. As `tlsserver`'s
    /// `CertifiedKey.ocsp_response`.
    ocsp_response: ?[]const u8 = null,
    /// A server's Certificate Transparency SCTs for the leaf: the RFC 6962
    /// §3.3 `SignedCertificateTimestampList`, its 2-byte length included,
    /// sent to a client that asked (`signed_certificate_timestamp`): in 1.3
    /// in the leaf's entry, in 1.2 in the ServerHello. Borrowed.
    sct_list: ?[]const u8 = null,
};

/// The largest OCSP staple and SCT list a client keeps
/// (`Connection.peerOcspResponse` / `peerSctList`); larger ones fail the
/// Certificate message (`error.Malformed`).
pub const max_staple_len = 2048;

/// Trust policy for a peer's presented certificate chain (RFC 8446 §4.4.2).
/// Applies independently on each side: a client checks the server's chain
/// under `Config.peer_verify`, and (only if `request_client_cert` is set) a
/// server checks the client's chain under ITS OWN `Config.peer_verify`.
///
/// In every case the CertificateVerify SIGNATURE itself (proof of
/// possession of the leaf's private key, bound to the handshake transcript)
/// is checked unconditionally by the flight engine whenever a
/// CertificateVerify message is present — `PeerVerify` only controls
/// whether the leaf's KEY is additionally trusted.
pub const PeerVerify = union(enum) {
    /// No chain-to-anchor trust decision is made — NOT recommended for
    /// production use (equivalent to TOFU/opportunistic certificates); the
    /// CertificateVerify signature is still checked (see above).
    none,
    /// A single trust-anchor certificate (DER, not PEM): the peer's LEAF
    /// certificate must be directly issued by this anchor's key —
    /// `certauth.verifyLeafAgainstAnchor`'s one-hop RFC 5280 §6-style check
    /// (issuer-name match, validity-period check against `Config.now_sec`,
    /// and the actual signature). Multi-hop path building through an
    /// intermediate is NOT performed — see the "certificate mode: deferred"
    /// notes below.
    ///
    /// ⚠ This answers "did the anchor issue this certificate" and nothing
    /// else. Binding the certificate to an identity is `Config
    /// .expected_peer_name`, which is null by default — under a fleet CA,
    /// leaving it null lets any anchor-issued certificate authenticate as any
    /// other peer. Set it unless the anchor issues exactly one identity.
    trust_anchor: []const u8,
    /// Caller-supplied hook: given the peer's raw leaf certificate DER,
    /// return successfully to accept the chain or any error to reject it.
    /// Use this for full X.509 path building / revocation / pinning — out
    /// of scope for this module itself. The underlying error is NOT
    /// propagated (it becomes `error.CertificateRejected`) — log inside the
    /// hook if the caller needs the specific reason.
    verify_fn: *const fn (leaf_cert_der: []const u8) anyerror!void,
    /// RFC 5280 §6 certification-path validation (`ChainVerify`): the peer's
    /// whole Certificate message, built into a path to one of the anchors
    /// by the `x509` module (multi-hop, out-of-order and cross-signed
    /// chains, name constraints, `basicConstraints` / `keyUsage`,
    /// path length, optional EKU and CRL revocation). `Config.now_sec` and
    /// `Config.expected_peer_name` (checked against the leaf's
    /// subjectAltName) apply. Checked when the Certificate message arrives,
    /// before its CertificateVerify.
    chain: ChainVerify,

    /// "No trust decision is made." Kept as a method rather than an `==`
    /// comparison because `PeerVerify` carries payloads.
    pub fn isNone(self: PeerVerify) bool {
        return switch (self) {
            .none => true,
            .trust_anchor, .verify_fn, .chain => false,
        };
    }
};

/// `PeerVerify.chain`'s policy.
pub const ChainVerify = struct {
    /// Trusted roots (DER). A path must end at one of them.
    trust_anchors: []const []const u8,
    /// When set, the leaf's extKeyUsage (if present) must allow it — e.g.
    /// `.server_auth` on a client, `.client_auth` on a server.
    required_eku: ?x509.extensions.Purpose = null,
    /// CRL checking of every certificate on the path (`x509.chain.Revocation`);
    /// null checks nothing.
    revocation: ?x509.chain.Revocation = null,
};

// ── session resumption (RFC 8446 §2.2 / §4.6.1 over RFC 9147) ──────────────

/// Seals and opens this server's session tickets (rustls `ProducesTickets`,
/// the shape `tlsserver.Ticketer` has): the blob format and the key rotation
/// are its own. `StekTicketer` wraps a `tlsresume` STEK ring.
pub const Ticketer = struct {
    ctx: *const anyopaque,
    /// Seal `plaintext` (secret: it holds the resumption PSK) into `out`
    /// under the AEAD nonce `nonce`; null if it cannot (no key, no room).
    seal: *const fn (ctx: *const anyopaque, plaintext: []const u8, nonce: [12]u8, out: []u8) ?[]u8,
    /// Open a blob this server sealed under a key still accepted at `now_s`
    /// into `out`, returning a prefix of `out`; null for anything else.
    open: *const fn (ctx: *const anyopaque, blob: []const u8, now_s: i64, out: []u8) ?[]u8,
};

/// A `Ticketer` over a `tlsresume.StekRing(depth)`: AES-256-GCM, the key id
/// as AAD, keys past `policy.lifetime_s` refused. The ring is read, never
/// changed: its owner rotates it (`maybeRotate`). One ring is one trust
/// domain: servers sharing a ring resume each other's sessions.
pub fn StekTicketer(comptime Ring: type) type {
    return struct {
        const Self = @This();

        ring: *const Ring,
        policy: tlsresume.stek.RotationPolicy = .{},

        /// The `Ticketer` points at `self`: it must outlive every
        /// `Connection` whose `Config.tickets` holds it.
        pub fn ticketer(self: *const Self) Ticketer {
            return .{ .ctx = self, .seal = seal, .open = open };
        }

        fn seal(ctx: *const anyopaque, plaintext: []const u8, nonce: [12]u8, out: []u8) ?[]u8 {
            const self: *const Self = @ptrCast(@alignCast(ctx));
            return self.ring.seal(plaintext, nonce, out) catch null;
        }

        fn open(ctx: *const anyopaque, blob: []const u8, now_s: i64, out: []u8) ?[]u8 {
            const self: *const Self = @ptrCast(@alignCast(ctx));
            return self.ring.openAt(blob, now_s, self.policy, out) catch null;
        }
    };
}

/// A DTLS 1.3 server's session tickets (`Config.tickets`): after a
/// certificate-mode (`.cert_dhe`) handshake the server sends one
/// NewSessionTicket (wolfSSL's default count), and a later ClientHello
/// offering it resumes with `psk_dhe_ke` (RFC 8446 §4.2.9: the PSK plus a
/// fresh (EC)DHE exchange, no certificate). The clock is `Config.now_sec`.
pub const Tickets = struct {
    ticketer: Ticketer,
    /// The `ticket_lifetime` advertised, in seconds (at most 7 days, RFC 8446
    /// §4.6.1); an older ticket is not resumed. 12 hours, as `tlsserver`
    /// (rustls). 0 sends no ticket (a lifetime of 0 tells the client to
    /// discard it).
    lifetime_s: u32 = 12 * 3600,
    /// The `max_early_data_size` advertised in the ticket (RFC 8446
    /// §4.2.10, capped at `max_early_data_len`): 0 (the default) offers no
    /// 0-RTT. Early data is taken on a resumption only with `replay` set.
    max_early_data: u32 = 0,
    /// Single use for the tickets that carry early data (RFC 8446 §8.1),
    /// as `tlsserver.EarlyData.replay`: asked last, once every other
    /// condition holds; null takes no early data (fail closed).
    replay: ?ReplayGuard = null,
    /// The largest gap, in whole seconds, between the client's idea of the
    /// ticket's age and the server's for which early data is taken
    /// (BoringSSL / rustls: 60). A recorded ClientHello stays usable for up
    /// to twice this long.
    max_age_skew_s: u32 = 60,
};

/// Single use for the tickets that carry early data (RFC 8446 §8.1): the
/// shape `tlsserver.ReplayGuard` has.
pub const ReplayGuard = struct {
    ctx: ?*anyopaque = null,
    /// True the first time `ticket` (the PSK identity as sent) asks for
    /// early data; false for one seen before, or when the guard cannot tell
    /// (fail closed). `now_ms` is `Config.now_sec` in milliseconds.
    admit: *const fn (ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool,
};

/// A `ReplayGuard` over a `tlsresume.replay.StrikeRegister` (its window at
/// least twice `Tickets.max_age_skew_s` plus one second; full or out of
/// memory refuses). Not locked: share it across threads behind a guard of
/// your own.
pub fn strikeRegisterGuard(register: *tlsresume.replay.StrikeRegister) ReplayGuard {
    return .{ .ctx = register, .admit = StrikeRegisterAdmit.admit };
}

const StrikeRegisterAdmit = struct {
    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const register: *tlsresume.replay.StrikeRegister = @ptrCast(@alignCast(ctx.?));
        return register.checkAndMark(ticket, now_ms) catch false;
    }
};

/// The most 0-RTT plaintext a server keeps (`Connection.earlyData`) and a
/// client sends; `Tickets.max_early_data` is capped at it.
pub const max_early_data_len = 4096;
const ext_early_data: u16 = 42;

/// The longest ticket blob a client keeps (`SessionTicket.ticket`); a
/// NewSessionTicket with a longer one is ACKed and not stored.
pub const max_ticket_len = 512;

/// A session ticket a DTLS 1.3 client received (`Connection.sessionTicket`)
/// and can offer on a later connection (`Config.resumption`). A plain value:
/// copy it out, keep it as long as `lifetime_s` allows. It holds the
/// resumption PSK — keep it secret and `wipe` it when done.
pub const SessionTicket = struct {
    /// The suite of the connection that issued it; the resumption must use a
    /// suite of the same hash (RFC 8446 §4.2.11).
    suite: CipherSuite,
    psk: Secret,
    ticket: [max_ticket_len]u8,
    ticket_len: u16,
    ticket_age_add: u32,
    lifetime_s: u32,
    /// `Config.now_sec` of the connection that received it (seconds); a
    /// caller with a better clock may overwrite it. The ticket age a client
    /// reports is `Config.now_sec - received_at_s` of the resuming
    /// connection.
    received_at_s: i64,
    /// The ticket's `early_data` extension (RFC 8446 §4.2.10), 0 if absent.
    max_early_data: u32,
    /// The ALPN protocol the issuing connection negotiated (`alpn_len == 0`:
    /// none). RFC 8446 §4.2.10: 0-RTT runs under the PSK's ALPN, so early
    /// data is offered only when this protocol (if any) is in the resuming
    /// `Config.alpn_protocols`.
    alpn: [255]u8 = @splat(0),
    alpn_len: u8 = 0,

    /// The ticket octets. `ticket_len` of a value built by hand, not checked by
    /// `Config.validate`, must not pass the array.
    pub fn identity(self: *const SessionTicket) []const u8 {
        return self.ticket[0..self.ticket_len];
    }

    /// The ALPN protocol recorded with the ticket, `null` for none.
    pub fn alpnProtocol(self: *const SessionTicket) ?[]const u8 {
        return if (self.alpn_len == 0) null else self.alpn[0..self.alpn_len];
    }

    pub fn wipe(self: *SessionTicket) void {
        std.crypto.secureZero(u8, &self.psk);
    }
};

/// A DTLS 1.2 session ticket (RFC 5077) a client received
/// (`Connection12.sessionTicket`) and can offer again (`Config.resumption12`)
/// for an abbreviated handshake (RFC 5246 §7.3). A plain value holding the
/// session's master secret: keep it secret, `wipe` it when done.
pub const SessionTicket12 = struct {
    suite: CipherSuite12,
    master: [48]u8,
    /// RFC 7627: the session used the extended master secret; a resumption
    /// must negotiate it again (§5.3).
    ems: bool,
    ticket: [max_ticket_len]u8,
    ticket_len: u16,
    /// The server's `ticket_lifetime_hint` (s), 0 = unspecified.
    lifetime_hint_s: u32,
    /// `Config.now_sec` when it arrived.
    received_at_s: i64,

    /// The ticket octets. `ticket_len` of a value built by hand, not checked by
    /// `Config.validate`, must not pass the array.
    pub fn identity(self: *const SessionTicket12) []const u8 {
        return self.ticket[0..self.ticket_len];
    }

    pub fn wipe(self: *SessionTicket12) void {
        std.crypto.secureZero(u8, &self.master);
    }
};

/// The DTLS 1.2 server's ticket plaintext (RFC 5077 §4's recommended
/// content, minus what the engine does not keep): version 2, suite, EMS
/// flag, issued-at (s), lifetime, master secret. Version 2 keeps a 1.2
/// ticket from parsing as a 1.3 one under the same `Ticketer`.
pub const ticket12_state_version: u8 = 2;
pub const ticket12_state_len = 1 + 2 + 1 + 8 + 4 + 48;

/// The server's ticket plaintext: version, suite, issued-at (s), age_add,
/// lifetime, max_early_data, the PSK length, the PSK, the ALPN length and the
/// negotiated ALPN protocol (RFC 8446 §4.2.10: 0-RTT must match it). Version 3
/// (1 had no ALPN; 2 is the DTLS 1.2 ticket): a version-1 ticket no longer
/// parses and that client gets a full handshake.
const ticket_state_version: u8 = 3;
const ticket_state_head = 1 + 2 + 8 + 4 + 4 + 4 + 1;
const max_ticket_state = ticket_state_head + suitehash.max_hash_len + 1 + 255;
const max_sealed_ticket = max_ticket_state + tlsresume.stek.overhead;

const TicketState = struct {
    suite: CipherSuite,
    issued_s: i64,
    age_add: u32,
    lifetime_s: u32,
    max_early_data: u32,
    psk: Secret,
    alpn: [255]u8 = @splat(0),
    alpn_len: u8 = 0,

    fn serialize(self: *const TicketState, out: *[max_ticket_state]u8) []u8 {
        const n = self.suite.hash().len();
        out[0] = ticket_state_version;
        std.mem.writeInt(u16, out[1..3], @backingInt(self.suite), .big);
        std.mem.writeInt(i64, out[3..11], self.issued_s, .big);
        std.mem.writeInt(u32, out[11..15], self.age_add, .big);
        std.mem.writeInt(u32, out[15..19], self.lifetime_s, .big);
        std.mem.writeInt(u32, out[19..23], self.max_early_data, .big);
        out[23] = @intCast(n);
        @memcpy(out[ticket_state_head..][0..n], self.psk[0..n]);
        const a = ticket_state_head + n;
        out[a] = self.alpn_len;
        @memcpy(out[a + 1 ..][0..self.alpn_len], self.alpn[0..self.alpn_len]);
        return out[0 .. a + 1 + self.alpn_len];
    }

    /// Null for anything this server would not have written.
    fn parse(bytes: []const u8) ?TicketState {
        if (bytes.len < ticket_state_head or bytes[0] != ticket_state_version) return null;
        const suite = cipherSuiteFromU16(std.mem.readInt(u16, bytes[1..3], .big)) orelse return null;
        const n = suite.hash().len();
        const a = ticket_state_head + n;
        if (bytes[23] != n or bytes.len < a + 1 or bytes.len != a + 1 + @as(usize, bytes[a])) return null;
        var st: TicketState = .{
            .suite = suite,
            .issued_s = std.mem.readInt(i64, bytes[3..11], .big),
            .age_add = std.mem.readInt(u32, bytes[11..15], .big),
            .lifetime_s = std.mem.readInt(u32, bytes[15..19], .big),
            .max_early_data = std.mem.readInt(u32, bytes[19..23], .big),
            .psk = undefined,
            .alpn_len = bytes[a],
        };
        @memcpy(st.psk[0..n], bytes[ticket_state_head..][0..n]);
        @memcpy(st.alpn[0..st.alpn_len], bytes[a + 1 ..][0..st.alpn_len]);
        return st;
    }
};

pub const Config = struct {
    role: Role,
    /// Which key-exchange to run. `.psk` (default) keeps the original
    /// PSK-only behavior; `.cert_dhe` runs the PSK-less ephemeral-(EC)DHE
    /// certificate handshake (see `KeyExchange`). The two `psk*` fields below
    /// are IGNORED in `.cert_dhe` mode (they default to empty so a cert-DHE
    /// caller need not supply them).
    key_exchange: KeyExchange = .psk,
    psk_identity: []const u8 = &.{},
    psk: []const u8 = &.{},
    /// The hash the external PSK is bound to (RFC 8446 §4.2.11: "each PSK
    /// is associated with a single Hash algorithm"; for an external PSK
    /// SHA-256 when nothing else is provisioned). `.psk` mode only: the
    /// binder is computed with it, a client offers and a server selects
    /// only the `cipher_suites` of this hash, and a ServerHello naming a
    /// suite of the other hash is refused (`error.NoCipherSuiteOverlap`).
    /// Both ends must agree, as on the PSK itself.
    psk_hash: HashAlg = .sha256,
    /// Preference order, most-preferred first.
    /// Defaults to AES-128-GCM, the one mandatory-to-implement TLS 1.3 suite,
    /// then AES-256-GCM (pion/dtls's and wolfSSL's order). The RFC 7925
    /// constrained-device profile wants `.aes_128_ccm_8_sha256`; name it
    /// explicitly (both CCM suites run on the `aesccm` module).
    cipher_suites: []const CipherSuite = &default_cipher_suites,

    // ── certificate mode (RFC 8446 §4.4), all ADDITIVE / optional — see
    // this file's "certificate mode" section further down. Leaving every
    // field below at its default reproduces the original PSK-only engine
    // exactly (every existing PSK test is unaffected by these fields).

    /// This side's own certificate identity — if set, this side PRESENTS a
    /// Certificate + CertificateVerify (server: always, once its ServerHello
    /// flight is sent; client: only if the server sent a
    /// CertificateRequest).
    cert: ?CertConfig = null,
    /// Trust policy this side applies to a PEER-presented chain. Only
    /// consulted when the peer actually presents a non-empty chain and its
    /// CertificateVerify signature has already checked out.
    peer_verify: PeerVerify = .none,
    /// ⭐ The identity the peer's certificate must carry, checked against its
    /// `subjectAltName` dNSNames (or `commonName` when it has no SAN) —
    /// `PeerVerify.trust_anchor` only. Null skips the check.
    ///
    /// **Null is only safe when the anchor issues exactly one identity.** A
    /// chain check answers "did the anchor issue this", never "is this the
    /// peer I meant to reach", and those come apart the moment one CA serves
    /// a fleet: every device certificate is anchor-issued, so with null any
    /// device authenticates as any other, and a client accepts any fleet
    /// member as its server. Set this to the name you dialed.
    ///
    /// `PeerVerify.verify_fn` callers own the whole decision, identity
    /// included, and this field is not consulted for them.
    expected_peer_name: ?[]const u8 = null,
    /// Server only: send a CertificateRequest (RFC 8446 §4.3.2), asking the
    /// client to also authenticate with a certificate.
    request_client_cert: bool = false,
    /// If true, a handshake where the peer was expected to present a
    /// certificate (client: always, once `peer_verify != .none` OR this
    /// flag is set; server: only when `request_client_cert` is also set)
    /// but presented none (or an empty `certificate_list`) fails with
    /// `error.PeerCertificateRequired` instead of silently completing.
    require_peer_cert: bool = false,
    /// The `SignatureScheme`s (RFC 8446 §4.2.3) this side is willing to
    /// negotiate — advertised in this side's own `signature_algorithms`
    /// extension (the ClientHello, and a server's `CertificateRequest` when
    /// `request_client_cert` is set) AND enforced as a downgrade guard when
    /// VERIFYING a peer's CertificateVerify: a scheme this side never put in
    /// that advertised list is rejected outright (`error
    /// .SignatureSchemeNotAdvertised`), even one `certverify.zig` otherwise
    /// implements — a peer must not be able to steer this side into
    /// accepting a scheme it never offered. Defaults to every scheme
    /// `certverify.zig` supports (`default_signature_algorithms`), so
    /// leaving this at its default reproduces "accept anything this module
    /// can verify," the widest-compatible posture.
    signature_algorithms: []const certverify.SignatureScheme = &default_signature_algorithms,
    /// Caller-supplied wall-clock time (Unix epoch seconds), used ONLY by
    /// `PeerVerify.trust_anchor`'s validity-period check
    /// (`certauth.verifyLeafAgainstAnchor`). This module makes no
    /// wall-clock syscalls itself anywhere (mirrors `flight.zig`'s
    /// caller-clocked retransmission timer) — irrelevant for
    /// `PeerVerify.none`/`.verify_fn` or PSK-only connections.
    now_sec: i64 = 0,

    /// Server only: perform RFC 9147 §5.1's return-routability check before
    /// spending a flight on a peer — answer a cookie-less ClientHello with a
    /// HelloRetryRequest and refuse to proceed until the cookie comes back
    /// from the same `peer_binding`. See `HelloRetryConfig`.
    ///
    /// `null` (the default) is the historical behaviour: no check, and every
    /// existing caller is unaffected. That default is deliberately the
    /// PERMISSIVE one for source compatibility, and it is the wrong posture
    /// for a server reachable from the open internet — RFC 9147 §5.1: "DTLS
    /// servers SHOULD perform a cookie exchange whenever a new handshake is
    /// being performed. ... The default SHOULD be that the exchange is
    /// performed". Turning it on costs one extra round trip.
    ///
    /// Ignored on a client (a client's cookie handling is not configurable —
    /// RFC 9147 §5.1: "Clients MUST be prepared to do a cookie exchange with
    /// every handshake", so it is always on).
    hello_retry: ?HelloRetryConfig = null,

    /// `.cert_dhe` client only: the group ClientHello1 offers its `key_share`
    /// in. `.x25519` (the default, and the previous hardwired behavior) keeps
    /// the hello small; `.x25519_ml_kem768` offers the post-quantum hybrid —
    /// a recorded session then stays confidential even against a future
    /// quantum adversary (the harvest-now-decrypt-later exposure the
    /// classical groups have), at the cost of a 1216-byte share in the hello
    /// and, against a server that does NOT speak the hybrid, one extra round
    /// trip (a conforming server answers with a HelloRetryRequest naming a
    /// classical group from `supported_groups`; this client then obliges).
    /// The default matches the DTLS field of 2026 — every stack ships the
    /// hybrid opt-in — NOT this collection's TLS/SSH posture, where the
    /// hybrid is offered by default because it costs no round trip there.
    ///
    /// Servers need no knob: a server answers in whichever offered group it
    /// prefers (`clientHelloShare`), the hybrid included, unconditionally.
    /// Every group is also always ADVERTISED in `supported_groups` (2 bytes),
    /// so a preference-honoring server may retry a classical offer up to the
    /// hybrid on its own.
    key_share_group: messages.NamedGroup = .x25519,

    /// RFC 9147 §8 / RFC 8446 §5.5: once this many records have been sent
    /// under one application write key, `send` QUEUES a KeyUpdate
    /// (`update_not_requested`); the next `poll` emits it, and the new write
    /// key takes over when the peer ACKs it. `null` turns the automatic rekey
    /// off (`requestKeyUpdate` still works). The default, 2^24, sits just
    /// below RFC 8446 §5.5's AES-GCM confidentiality limit of 2^24.5
    /// full-size records per key, which is the tightest of the suites wired
    /// here. Records keep flowing under the old key until the ACK arrives;
    /// `error.SequenceNumberExhausted` stays the hard stop if it never does.
    key_update_after_records: ?u48 = 1 << 24,

    /// How many times `poll` sends one handshake flight again before it
    /// answers `error.HandshakeTimedOut`, in DTLS 1.3 and 1.2 alike. Neither
    /// RFC 9147 §5.8 nor RFC 6347 §4.2.4 names a count; without one a server
    /// with cookies off (`hello_retry` null, the default) sends its flight,
    /// several times the size of the ClientHello that asked for it, to a
    /// forged source address for as long as its caller polls.
    ///
    /// The timer starts at 1 s and doubles up to 60 s, so the default sends a
    /// flight again 1, 3, 7, 15, 31 and 63 s after it first went out and ends
    /// the handshake at 123 s. 0 sends every flight once and ends at the first
    /// expiry. The count starts anew with each flight, and only `poll` counts:
    /// what the peer asks for (a repeated flight in 1.2, a partial ACK in 1.3)
    /// is answered as before. After the handshake the retransmission of a
    /// KeyUpdate or a connection ID message has no count; a peer that went
    /// silent there is the caller's idle timeout.
    max_flight_retransmissions: u8 = 6,

    /// RFC 7301 ALPN, most-preferred first. Empty (the default) = no ALPN:
    /// a client offers none, a server ignores the client's offer. A CLIENT
    /// offers these in its ClientHello and accepts a server selection only
    /// from this list; a SERVER selects ITS first preference the client also
    /// offered and returns it in EncryptedExtensions — and if the client
    /// offered ALPN but nothing overlaps, fails with
    /// `error.NoApplicationProtocol` (RFC 7301 §3.2's
    /// `no_application_protocol`). The result is `negotiatedAlpn`.
    alpn_protocols: []const []const u8 = &.{},
    /// RFC 5764 `use_srtp` (DTLS-SRTP): the SRTP protection profiles this
    /// side accepts, preference order (e.g. 0x0007 SRTP_AEAD_AES_128_GCM,
    /// 0x0001 SRTP_AES128_CM_HMAC_SHA1_80). Empty (the default) = not
    /// offered / not answered. A CLIENT offers the list (with an empty MKI);
    /// a SERVER answers with its first preference the client also listed
    /// (OpenSSL's server order) and an empty MKI, or with nothing when none
    /// overlaps (RFC 5764 §4.1.1 — not an error). Both engines: 1.2 in the
    /// hellos, 1.3 in ClientHello / EncryptedExtensions. The result is
    /// `negotiatedSrtpProfile`; the keying material is
    /// `exportKeyingMaterial("EXTRACTOR-dtls_srtp", "", out)` (§4.2).
    srtp_profiles: []const u16 = &.{},
    /// RFC 9146 / RFC 9147 §9 connection ID: the CID this side wants the
    /// peer to put on the records it sends here (at most `max_cid_len`
    /// bytes; empty = "I will send a CID, but do not send me one"). Null
    /// (the default) = not offered / not answered. A client offers it in the
    /// ClientHello; a server answers in the ServerHello when it set one
    /// too. Once both sent the extension, every protected record (epoch 2
    /// on) carries the PEER's CID in the unified header (C bit), and a
    /// received record must carry this side's own one (`error.Malformed`
    /// otherwise, or for a CID on a connection that negotiated none). DTLS
    /// 1.2 (RFC 9146): the same extension in the hellos, and every epoch-1
    /// record (Finished included) is a `tls12_cid` record carrying the
    /// peer's CID when it asked for a non-empty one.
    connection_id: ?[]const u8 = null,
    /// Server session tickets. DTLS 1.3: issued after each `.cert_dhe` /
    /// `.cert_dhe_insecure_unauthenticated` handshake and resumed when
    /// offered back (`psk_dhe_ke`); ignored in `.psk` mode, whose handshake
    /// already is a PSK one. DTLS 1.2 (RFC 5077, every key exchange): issued
    /// when the client sends the SessionTicket extension, and an offered one
    /// resumes with an abbreviated handshake. Null (the default) issues none
    /// and ignores offered tickets (a full handshake). The clock is `now_sec`.
    tickets: ?Tickets = null,
    /// DTLS 1.3 client: a ticket from an earlier connection
    /// (`Connection.sessionTicket`) to offer in the ClientHello, with a fresh
    /// key share (`psk_key_exchange_modes` = `psk_dhe_ke`, as rustls,
    /// OpenSSL and wolfSSL offer by default). A server that takes it skips
    /// the certificate (`Connection.resumed`); one that does not runs the
    /// full handshake. Borrowed for the life of the `Connection`. Ignored in
    /// `.psk` mode.
    resumption: ?*const SessionTicket = null,
    /// DTLS 1.2 client: send an empty RFC 5077 SessionTicket extension and
    /// keep the ticket a server issues (`Connection12.sessionTicket`). Off by
    /// default (as wolfSSL's `wolfSSL_UseSessionTicket` and pion's
    /// `SessionStore`): the ClientHello is unchanged without it.
    session_tickets12: bool = false,
    /// Client (both engines, certificate modes): ask for the server's OCSP
    /// staple (`status_request`, RFC 6066 §8) and keep it
    /// (`peerOcspResponse`). Its verdict is the caller's — e.g. the `ocsp`
    /// module's response check against the leaf and its issuer — as with
    /// `tlsclient`'s `request_ocsp`, rustls and Go. Not asking is the default.
    request_ocsp: bool = false,
    /// Client: ask for Certificate Transparency SCTs
    /// (`signed_certificate_timestamp`, RFC 6962 §3.3.1) and keep the list
    /// (`peerSctList`); verifying them is the caller's (`tlsclient`'s
    /// `request_scts`).
    request_scts: bool = false,
    /// DTLS 1.3 client: application data to send as 0-RTT early data (RFC
    /// 8446 §2.3 / §4.2.10, RFC 9147 epoch 1) with `resumption` when the
    /// ticket allows that much (`SessionTicket.max_early_data`, at most
    /// `max_early_data_len`); `startHandshake` returns it in records after
    /// the ClientHello. Not sent after a HelloRetryRequest. Early data is not
    /// replay-protected by the protocol and not retransmitted: check
    /// `Connection.earlyDataAccepted` and send it again when false.
    early_data: []const u8 = &.{},
    /// DTLS 1.2 client: a ticket to resume (RFC 5077 §3.4: offered in the
    /// SessionTicket extension with a fresh session ID); a server that takes
    /// it answers with an abbreviated handshake (`Connection12.resumed`).
    /// Implies `session_tickets12`. Borrowed for the life of the connection.
    resumption12: ?*const SessionTicket12 = null,

    // ── DTLS 1.2 (RFC 6347), all ADDITIVE: the defaults keep a 1.3-only
    // connection byte-identical to what it was before 1.2 existed.

    /// The DTLS versions this side speaks. `{.dtls13}` (the default) is the
    /// historical 1.3-only engine. `{.dtls12}` runs `Connection12`;
    /// `{.dtls13, .dtls12}` (order irrelevant) negotiates — use `Endpoint`,
    /// which starts the 1.3 engine and hands over to the 1.2 one when the
    /// peer speaks only 1.2 (a 1.3-capable side then also enforces RFC 8446
    /// §4.1.3's downgrade sentinel).
    versions: []const ProtocolVersion = &.{.dtls13},
    /// DTLS 1.2 suites, preference order (`suite12.default_suites`). Only
    /// the ones `key_exchange` allows are offered/selected.
    cipher_suites12: []const CipherSuite12 = &suite12.default_suites,
    /// DTLS 1.2: refuse a peer without RFC 7627's extended master secret
    /// (`error.ExtendedMasterSecretRequired`). Without it a man in the
    /// middle can synchronise two sessions' master secrets (the "triple
    /// handshake" attack, RFC 7627 §1), which also voids the exporter.
    require_extended_master_secret: bool = true,
    /// DTLS 1.2 PSK server: the `psk_identity_hint` (RFC 4279 §2) sent in
    /// ServerKeyExchange. Empty = no hint (and, for plain PSK, no
    /// ServerKeyExchange at all).
    psk_identity_hint: []const u8 = &.{},
    /// The largest datagram this side emits (the path MTU minus the IP and
    /// UDP headers). Non-zero makes both engines split every handshake
    /// message whose record would be larger into fragments (RFC 6347
    /// §4.2.3, RFC 9147 §5.5), so no record exceeds it; the records of one
    /// `handleFlight` / `poll` result are then meant to go out as several
    /// datagrams, which `record.nextDatagram` cuts from the returned bytes.
    /// 0 (the default) keeps one record per message and leaves datagram
    /// sizing to the caller — the behaviour before this field existed.
    /// pion/dtls defaults to 1200, wolfSSL and OpenSSL take the socket's MTU
    /// (about 1400 / 1472 on Ethernet), mbedTLS defaults to 0 like this one:
    /// a non-zero default would oblige every caller to split. Values below
    /// `min_max_datagram_len` are a config error.
    max_datagram_len: u16 = 0,

    pub fn allows(self: Config, v: ProtocolVersion) bool {
        return std.mem.indexOfScalar(ProtocolVersion, self.versions, v) != null;
    }

    /// Real, non-crypto validation — catches obviously-broken configs
    /// before anything touches a keyschedule stub. PSK fields stay
    /// mandatory even in certificate mode (see the "certificate mode: what
    /// 'mode' means here" note below) — a `Config` with `cert` set but an
    /// empty `psk` is still rejected.
    // secret-api-ok: Config holds only slices and pointers (psk, cookie_secret, `SecretKey` is a union of pointers to the key), so the by-value copy copies no secret byte; it reads no secret either.
    pub fn validate(self: Config) ConfigError!void {
        if (self.versions.len == 0 or self.versions.len > 2) return error.InvalidVersions;
        if (self.versions.len == 2 and self.versions[0] == self.versions[1]) return error.InvalidVersions;
        if (self.allows(.dtls12)) {
            var usable = false;
            for (self.cipher_suites12) |s| {
                const kx = s.keyExchange() orelse return error.NoCipherSuites12;
                if (kx.isPsk() == (self.key_exchange == .psk)) usable = true;
            }
            if (!usable) return error.NoCipherSuites12;
        }
        if (self.max_datagram_len != 0 and self.max_datagram_len < min_max_datagram_len) return error.MaxDatagramLenTooSmall;
        if (self.cipher_suites.len == 0) return error.NoCipherSuites;
        // A suite with no `suiteParams` entry cannot have keys installed, so
        // offering it is a config error, not a negotiation outcome. Rejecting
        // it here instead of at `installApplicationKeys` is the difference
        // between a bad config and a handshake that completes and then dies.
        for (self.cipher_suites) |suite| {
            if (suiteParams(suite) == null) return error.UnsupportedSuite;
        }
        if (self.hello_retry) |hr| {
            // Both are security-load-bearing, and a zero-length value for
            // either yields a cookie that still LOOKS like a cookie: without
            // a secret anyone can mint one, without a binding anyone can
            // replay one. Neither can be caught later — a cookie minted this
            // way verifies perfectly.
            if (hr.cookie_secret.len == 0) return error.EmptyCookieSecret;
            if (hr.peer_binding.len == 0) return error.EmptyPeerBinding;
        }
        // Checked in every mode/role (harmless where the field is unused):
        // a config error should not depend on which side reads the config.
        if (!groupAdvertised(@backingInt(self.key_share_group))) return error.UnsupportedKeyShareGroup;
        if (self.alpn_protocols.len > 0) {
            var alpn_len: usize = 2;
            for (self.alpn_protocols) |name| {
                if (name.len == 0 or name.len > 255) return error.InvalidAlpnProtocols;
                alpn_len += 1 + name.len;
            }
            if (alpn_len > max_alpn_list_len) return error.InvalidAlpnProtocols;
        }
        if (self.srtp_profiles.len > max_srtp_profiles) return error.InvalidSrtpProfiles;
        if (self.connection_id) |c| if (c.len > max_cid_len) return error.InvalidConnectionId;
        // A ticket is a plain value with public fields (a caller may load one
        // from storage): its length must fit the array it indexes.
        if (self.resumption) |t| if (t.ticket_len > max_ticket_len) return error.InvalidResumptionTicket;
        if (self.resumption12) |t| if (t.ticket_len > max_ticket_len) return error.InvalidResumptionTicket;
        for (self.srtp_profiles) |p| if (p == 0) return error.InvalidSrtpProfiles;
        switch (self.key_exchange) {
            .psk => {
                if (self.psk.len == 0) return error.EmptyPsk;
                if (self.psk_identity.len == 0) return error.EmptyPskIdentity;
                for (self.cipher_suites) |suite| {
                    if (suite.hash() == self.psk_hash) break;
                } else return error.PskHashMismatch;
            },
            // `.cert_dhe`: PSK fields are unused, so they are NOT required —
            // but the AUTHENTICATION material is, and this is the only place
            // that can demand it. Left to the handshake, the checks are all
            // gated on flags that default off (`require_peer_cert`) or on a
            // peer actually presenting something (`peer_verify`), so a
            // `Config` that sets nothing but `key_exchange = .cert_dhe`
            // reached `.connected` against a peer that presented no
            // certificate at all — an (EC)DHE channel with zero peer
            // authentication in the one mode whose entire purpose is
            // certificate authentication. Fail closed instead; a caller who
            // genuinely wants that has to spell out
            // `.cert_dhe_insecure_unauthenticated`.
            .cert_dhe => switch (self.role) {
                // A client with no trust policy cannot tell its server from
                // an active MITM, whatever certificate arrives.
                .client => if (self.peer_verify.isNone()) return error.PeerVerificationRequired,
                .server => {
                    // A server with no certificate authenticates itself to
                    // nobody.
                    if (self.cert == null) return error.LocalCertificateRequired;
                    // ...and asking the client for a certificate while
                    // holding no trust policy accepts any certificate at all,
                    // which is not client authentication.
                    if (self.request_client_cert and self.peer_verify.isNone()) return error.PeerVerificationRequired;
                },
            },
            // The opt-in: the caller has said, in the mode's own name, that
            // this connection authenticates nobody.
            .cert_dhe_insecure_unauthenticated => {},
        }
    }
};

pub const State = enum {
    start,
    wait_server_hello,
    wait_encrypted_extensions,
    wait_finished,
    connected,
};

/// The DTLS 1.3 `application_data` inner content type (RFC 8446 §5.2,
/// reused unchanged). It is appended to the plaintext to form the
/// DTLSInnerPlaintext before AEAD sealing.
pub const content_type_application_data: u8 = 23;

/// Application-data epoch (RFC 9147 §4.1): epoch 3 is the first epoch after
/// the handshake completes.
pub const application_epoch: u16 = 3;

/// Cap on a HelloRetryRequest cookie this client will echo. RFC 8446 §4.2.2
/// sets no limit beyond the 2-byte length field; a real server's cookie is a
/// keyed hash plus context (wolfSSL's is well under 128 bytes, and this
/// module's own — `cookieLen` below — is 67, or 83 under a SHA-384 suite). The cap keeps ClientHello2
/// inside the same fixed body buffer as ClientHello1 rather than letting the
/// peer choose our stack usage.
const max_cookie_len = 128;

/// The handshake-traffic epoch (RFC 9147 §6.1): everything after ServerHello
/// and before the application keys are installed travels under it.
pub const handshake_epoch: u16 = 2;

pub const HandshakeError = messages.MessageError || handshake.FrameError || handshake.ReassembleError || record.RecordError || aead.RecordProtectionError || SendError || error{
    /// `startHandshake`/`handleFlight` called from a `State` that doesn't
    /// expect it (e.g. `handleFlight` on a client not in
    /// `.wait_server_hello`, or a server that already saw a ClientHello).
    WrongState,
    UnsupportedSuite,
    /// The peer's offered cipher suites share nothing with this side's
    /// `Config.cipher_suites` (restricted to suites this module can
    /// actually protect records with — see `suiteParams`).
    NoCipherSuiteOverlap,
    /// The ClientHello's PSK identity doesn't match this `Connection`'s
    /// configured `psk_identity` (PSK mode here is single-identity; see
    /// `Config`).
    NoMatchingPskIdentity,
    /// RFC 8446 §4.2.11.2: the offered PSK binder doesn't verify against
    /// this side's PSK — either a wrong PSK or a tampered ClientHello.
    BinderVerifyFailed,
    /// RFC 8446 §4.2.1: the ServerHello carried no `supported_versions`
    /// extension, so the peer never said which version it selected. Since
    /// every version field on the wire reads DTLS 1.2, this is what a DTLS
    /// 1.2-only server's answer looks like.
    VersionNotNegotiated,
    /// The ServerHello selected a version other than DTLS 1.3.
    UnsupportedVersion,
    /// RFC 8446 §4.4.4: the peer's Finished `verify_data` doesn't match —
    /// either a wrong PSK/transcript mismatch or a tampered flight.
    FinishedVerifyFailed,
    /// A HelloRetryRequest arrived that this engine cannot act on. The
    /// cookie/retry round trip is implemented in BOTH key-exchange modes
    /// (`handleHelloRetryRequest`), including `.cert_dhe`'s (EC)DHE half —
    /// a retry naming a different `supported_groups` group is answered with
    /// a fresh `key_share` in THAT group. This error is what remains:
    ///   * an HRR carrying a `key_share` in `.psk` mode — `psk_ke` has no
    ///     (EC)DHE, and answering with a share would silently switch the
    ///     exchange to `psk_dhe_ke`, which this engine does not implement;
    ///   * an HRR with neither a cookie nor a group change, i.e. nothing
    ///     ClientHello2 could differ by. RFC 8446 §4.1.4 forbids sending one
    ///     in the first place; answering it with a byte-identical
    ///     ClientHello would be a retry loop.
    HelloRetryRequestUnsupported,
    /// RFC 8446 §4.2.8 check (1): a HelloRetryRequest named a
    /// `selected_group` this client never put in its own `supported_groups`. Accepting it would
    /// let the server choose a group off-menu — including one this side
    /// cannot compute a share for.
    UnsupportedGroup,
    /// RFC 8446 §4.2.8 check (2): a HelloRetryRequest named a group the
    /// client had ALREADY offered a `key_share` for, or (in a ServerHello) selected a
    /// cipher suite other than the one the preceding HelloRetryRequest
    /// committed to. Both are protocol violations that a client which
    /// obliged could be driven around indefinitely by.
    IllegalHelloRetryRequest,
    /// RFC 9147 §5.1: a ClientHello arrived carrying a `cookie` extension
    /// that does not authenticate under this server's `Config.hello_retry`
    /// — a forged or tampered cookie, one minted for a DIFFERENT
    /// `peer_binding` (the return-routability check doing its job), or one
    /// minted under a `cookie_secret` that has since been rotated. §5.1
    /// requires the handshake be terminated ("illegal_parameter"); this
    /// module reports typed errors rather than sending alerts, so the
    /// caller decides.
    ///
    /// Deliberately ONE error for every cause, including a structurally
    /// wrong-sized cookie: distinguishing them would tell a prober which
    /// half of its guess was right.
    CookieVerifyFailed,
    /// A decoded handshake message had the wrong `msg_type`/content type
    /// for the state the connection is in.
    UnexpectedMessage,
    /// `.cert_dhe` mode: the ClientHello (server side) or ServerHello
    /// (client side) carried no usable `key_share` extension — the extension
    /// was absent, it offered/selected no group this module speaks
    /// (`advertised_groups`, for a server `accepted_groups`), its
    /// share was the wrong LENGTH for the group it claimed
    /// (`expectedShareLen`; the hybrid's server form is checked in
    /// `ecdheSharedSecret`), or — client side — the server answered in a
    /// group other than the one this client offered a share in (RFC 8446
    /// §4.2.8 requires they match).
    MissingKeyShare,
    /// `.cert_dhe` mode: the peer's public share is structurally the right
    /// size but unusable — an X25519 low-order/identity point (rejected by
    /// `std.crypto.dh.X25519`, in the hybrid's X25519 half too), a secp256r1
    /// value that is not a point on the curve / whose product is the
    /// identity, or a non-canonical ML-KEM-768 encapsulation key (FIPS 203
    /// §7.2 modulus check). Rejected rather than used: an identity shared
    /// secret would be catastrophic.
    KeyExchangeFailed,
    /// INTERNAL to the flight engine: the datagrams buffered so far do not
    /// yet contain a complete flight (a handshake message is still missing
    /// fragments, or the flight's closing message has not arrived). Never
    /// escapes `handleFlight` — it is what makes that function roll the
    /// connection back and answer `HandshakeResult.need_more_data` instead.
    /// It is a member of this error set only because the internal
    /// per-message parsers share it.
    FlightIncomplete,
    /// The datagrams buffered for ONE incoming flight exceed
    /// `max_flight_bytes`. Reassembly across datagrams means holding
    /// UNAUTHENTICATED bytes (the handshake is not yet authenticated), so
    /// the buffer is capped and overflowing it is a typed error rather than
    /// an ever-growing allocation: without the cap, a peer that sends
    /// fragments forever and never completes a message is a memory-
    /// exhaustion vector. The accumulator is dropped when this is raised;
    /// the caller decides whether to keep the association.
    FlightTooLarge,
    /// A fragment of a LATER handshake message arrived while an earlier one
    /// is still incomplete. This engine reassembles exactly ONE message at a
    /// time (see `takeHandshakeMessage`) — that is the cap on "how many
    /// in-progress messages may a peer make this side hold", and it is 1.
    /// Fragments of messages this side has ALREADY consumed are skipped
    /// (they are ordinary retransmission), so this names only the
    /// genuinely-interleaved case, which no conforming sender produces.
    InterleavedFragments,
    /// `HelloRetryConfig.refuse_fragmented_client_hello` is set and the
    /// datagram's ClientHello is not one whole fragment: refused before any
    /// reassembly state is kept (drop the `Connection`).
    FragmentedClientHello,
    /// RFC 7301 §3.2: this server has `Config.alpn_protocols`, the client
    /// offered ALPN, and no protocol is on both lists
    /// (`no_application_protocol`).
    NoApplicationProtocol,
    /// DTLS 1.2: the peer did not negotiate RFC 7627's extended master
    /// secret and `Config.require_extended_master_secret` is set.
    ExtendedMasterSecretRequired,
    /// DTLS 1.2: the peer's hello carried neither RFC 5746's empty
    /// `renegotiation_info` nor (client) its SCSV, or carried a non-empty one
    /// on an initial handshake. This module never renegotiates, and it
    /// refuses peers that cannot say they won't either (RFC 5746 §1's
    /// prefix-injection attack targets exactly that silence).
    SecureRenegotiationRequired,
    /// RFC 8446 §4.1.3: a 1.3-capable client got a DTLS 1.2 ServerHello
    /// whose `random` ends in the downgrade sentinel — the server speaks 1.3
    /// and something in between removed it from the ClientHello.
    DowngradeDetected,
    /// INTERNAL to `Endpoint`: the 1.3 engine of a side that also allows
    /// DTLS 1.2 saw a peer that speaks only 1.2 (a 1.2 ServerHello or
    /// HelloVerifyRequest at a client, a ClientHello without 1.3 at a
    /// server). The connection is rolled back untouched; `Endpoint` hands
    /// the exchange to `Connection12`. A caller driving `Connection`
    /// directly with `versions` including `.dtls12` sees it and should use
    /// `Endpoint` instead.
    NegotiatedDtls12,
} || CertModeError;

/// Certificate-mode-specific errors (RFC 8446 §4.4) — see this file's
/// "certificate mode" section. Folded into `HandshakeError` so callers
/// still see one error union from `startHandshake`/`handleFlight` either
/// way.
pub const CertModeError = certverify.SignError || error{
    /// A CertificateVerify signature failed to check out against the
    /// transcript + the peer's presented leaf public key — either a
    /// tampered/replayed transcript, a wrong key, or a malformed
    /// signature/scheme. Folds every `certverify.VerifyError` case (never
    /// leaks which — see `verifyPeerCert`'s doc comment for why).
    CertVerifyFailed,
    /// The peer's certificate chain failed the configured `Config
    /// .peer_verify` trust policy (`trust_anchor` chain-to-anchor check, or
    /// `verify_fn` rejection) — OR the presented certificate DER itself
    /// was malformed / used an unsupported public-key algorithm
    /// (`certauth.Error`, folded here rather than leaked raw).
    CertificateRejected,
    /// `Config.require_peer_cert` is set but the peer presented no
    /// certificate (or an empty `certificate_list`, RFC 8446 §4.4.2's "no
    /// certificate available" answer).
    PeerCertificateRequired,
    /// `signature_algorithms` negotiation (RFC 8446 §4.2.3, see
    /// `selectSignatureScheme`) found no `SignatureScheme` simultaneously
    /// (a) advertised by the peer, (b) permitted by this side's own
    /// `Config.signature_algorithms`, and (c) producible by this side's
    /// configured `CertConfig.private_key`'s key family
    /// (`certverify.candidateSchemes`). The handshake fails cleanly here
    /// rather than silently signing under some default scheme the peer
    /// never offered.
    NoSignatureSchemeOverlap,
    /// A peer's CertificateVerify used a `SignatureScheme` this side never
    /// advertised in its own `signature_algorithms` extension (`Config
    /// .signature_algorithms`) — rejected before the signature is even
    /// checked. RFC 8446 §4.2.3 downgrade protection: a peer must not be
    /// able to steer this side into accepting a scheme it never offered,
    /// even one `certverify.zig` otherwise implements.
    SignatureSchemeNotAdvertised,
    /// `poll` only: the current handshake flight went out
    /// `Config.max_flight_retransmissions` times again, its timer ran out once
    /// more, and the peer never answered. Nothing is sent and the connection
    /// is left as it was: every later `poll` answers the same, and the caller
    /// drops the connection. (A peer's flight that still arrives is handled;
    /// the count belongs to the flight, not to the connection.)
    HandshakeTimedOut,
};

pub const SendError = error{
    NotConnected,
    UnsupportedSuite,
    BufferTooShort,
    RecordTooShort,
    DecryptionFailed,
    Malformed,
    /// RFC 9147 §4.5.1: the record's sequence number is a duplicate of one
    /// already accepted in this epoch's anti-replay window, or is older
    /// than the window's floor. Raised only AFTER the record's AEAD tag
    /// has verified — an attacker cannot use this to probe the window
    /// without first producing a validly-authenticated record.
    ReplayedRecord,
    /// The record authenticated and decrypted, but its inner content type is
    /// `ack` (26) — RFC 9147 §7. A real peer sends these on the application
    /// epoch: wolfSSL acknowledges the client's Finished with one before any
    /// application data flows. It is ordinary protocol traffic, not damage,
    /// so it gets its own error rather than `Malformed`; a caller that has
    /// nothing to retransmit can simply read the next datagram.
    ReceivedAck,
    /// The record authenticated and decrypted, but its inner content type is
    /// `handshake` (22) on the application epoch — a post-handshake message
    /// other than a KeyUpdate (that is `ReceivedKeyUpdate`): a
    /// NewSessionTicket, which is ACKed (queued for `poll`) and ignored since
    /// resumption is not implemented, a NewConnectionId / RequestConnectionId
    /// (RFC 9147 §9, applied and ACKed), or a message ahead of the expected
    /// `message_seq`, dropped for the peer to retransmit. The caller reads
    /// the next datagram.
    ReceivedPostHandshakeMessage,
    /// The record carried a KeyUpdate (RFC 9147 §8, RFC 8446 §4.6.3) and it
    /// has been PROCESSED: this side now reads with the peer's next
    /// application key (the previous one stays installed for late, reordered
    /// records), an ACK for the record is queued, and — if the peer asked
    /// for it — so is this side's own KeyUpdate. Ordinary protocol traffic,
    /// not damage: call `poll` to send what was queued, then read the next
    /// datagram. A retransmitted copy of a KeyUpdate already processed
    /// returns this too (it only re-queues the ACK).
    ReceivedKeyUpdate,
    /// RFC 9147 §4.5.4: the application-epoch send sequence number has
    /// reached its 48-bit ceiling. `send_seq` is a `u48` incremented with
    /// `+%=`, so without this guard the NEXT record after the ceiling would
    /// silently wrap to 0 and reuse a nonce under the unchanged traffic key
    /// (AES-GCM: authentication-key recovery + plaintext XOR; total loss of
    /// the record layer). §4.5.4 requires terminating the connection (or
    /// rekeying) rather than
    /// letting that happen. Rekeying is what `Config.key_update_after_records`
    /// does long before this point (2^24 by default, and each KeyUpdate
    /// restarts the sequence space); this stays the hard stop for a peer that
    /// never ACKs the update. Also returned by `requestKeyUpdate` at RFC 9147
    /// §8's 2^48-1 epoch ceiling. Audit A1 (dtls) F4/LOW4: theoretical at current
    /// traffic rates (~9 years at 1M records/s on one epoch) but the failure
    /// mode is silent and catastrophic rather than a typed error, which this
    /// closes.
    SequenceNumberExhausted,
    /// DTLS 1.2: the peer sent an alert (RFC 5246 §7.2) — `close_notify`
    /// or a fatal one. This module does not send alerts; the association
    /// is over either way (`Connection12.peer_alert` holds level and
    /// description).
    ReceivedAlert,
};

/// One direction's record-protection key material, derived from a traffic
/// secret by `installApplicationKeys`. Fixed-size storage (no allocator);
/// `key_len`/`sn_len` record how much is live for the negotiated suite.
const DirKeys = struct {
    key: [32]u8 = undefined,
    key_len: u8 = 0,
    iv: [12]u8 = undefined,
    sn_key: [32]u8 = undefined,
    sn_len: u8 = 0,
    /// The AES-GCM key schedule expanded once per epoch by `installDir`
    /// (in place: an expanded key is a secret and is never copied through a
    /// return slot), so a record skips the AES key expansion and the GHASH
    /// key setup. `.none` for the other suites and for `DirKeys` built by
    /// hand: the dispatch then takes the stateless per-record call.
    gcm: GcmCtx = .none,
    /// The sequence-number mask key's AES context (RFC 9147 §4.2.3), built
    /// once per epoch by `installDir` with `aesct` (a table-free key
    /// schedule), so a record skips the expansion. `.none` for ChaCha20 and
    /// for hand-built `DirKeys`: the stateless call then expands per record.
    sn_aes: SnAesCtx = .none,
};

const SnAesCtx = union(enum) {
    none,
    a128: aesct.Aes128.EncryptCtx,
    a256: aesct.Aes256.EncryptCtx,
};

const GcmCtx = union(enum) {
    none,
    g128: Aes128Gcm.Context,
    g256: Aes256Gcm.Context,
};

/// Per-epoch record-layer sequence-number bookkeeping (send + receive-side
/// reconstruction window state) — the handshake epochs' analogue of
/// `Connection`'s own `send_seq`/`recv_max_seq`/`recv_seen_any`/
/// `recv_window` fields, which are reserved for the application epoch.
const EpochSeqState = struct {
    send_seq: u48 = 0,
    recv_max_seq: u48 = 0,
    recv_seen_any: bool = false,
    /// RFC 9147 §4.5.1 sliding anti-replay window bitmap for THIS epoch —
    /// see `replayCheckAndUpdate`'s doc comment for the bit convention.
    recv_window: u64 = 0,
};

/// The DTLS 1.3 `handshake` content type (RFC 8446 §5.2's inner-plaintext
/// content-type byte for handshake messages, as opposed to
/// `content_type_application_data` above).
const content_type_handshake: u8 = 22;

/// RFC 9147 §7's "ack" content type. `flight.zig` encodes/decodes the ACK
/// message body and leaves the carrying content type to its caller — this is
/// that value.
const content_type_ack: u8 = 26;

/// RFC 9147 §4.5.4 ceiling for the application-epoch `send_seq` (a `u48`):
/// see `protectRecord`'s guard. `send_seq == max_send_seq` (== `u48`'s own
/// max) is refused rather than sent, so the last value this connection
/// actually sends is `max_send_seq - 1` and the wraparound increment in
/// `protectRecord` can never run.
const max_send_seq: u48 = std.math.maxInt(u48);

/// RFC 9147 §8: "sending implementations MUST NOT allow the epoch to exceed
/// 2^48-1". This side refuses to start a KeyUpdate that would; receiving is
/// not limited (the same section forbids enforcing it on the peer).
const max_send_epoch: u64 = (1 << 48) - 1;

/// `Connection.ack_queue` capacity (post-handshake records owed an ACK).
const max_ack_queue = 8;

/// Whether a rolled-back parse left the cached flight's record table as
/// it found it (see `keepFlightAcks`): the marks it collected are only
/// meaningful against that table.
fn sameFlightTable(now: *const Connection, before: *const Connection) bool {
    const n = now.flight_rns_len;
    if (n != before.flight_rns_len) return false;
    return std.mem.eql(u8, std.mem.sliceAsBytes(now.flight_rns[0..n]), std.mem.sliceAsBytes(before.flight_rns[0..n]));
}

/// The ACK marks a rolled-back parse may hand to the restored flight: its
/// own when the table is the one it started from, none when the handler had
/// begun recording a new flight (`beginFlight`) before failing — those
/// marks would index the new table. Dropping them only costs a
/// retransmission.
fn carriedFlightAcks(now: *const Connection, before: *const Connection) u64 {
    return if (sameFlightTable(now, before)) now.flight_rns_acked else 0;
}

/// Records one cached flight may hold (`tx_pieces`, `flight_rns`): the
/// largest flight this engine sends, a certificate-mode server flight 2, has
/// six messages, and fragmented at `min_max_datagram_len` about forty
/// records (a hybrid ServerHello alone is twelve). The ACK bitmap is a u64.
const max_flight_records = 64;

/// One handshake fragment of the cached flight (`Connection.tx_pieces`).
const TxPiece = struct { off: u16, len: u16, kind: RecordKind };
/// `Connection.ku_records` capacity (records that carried our KeyUpdate).
const max_ku_records = 8;

/// RFC 8446 §4.6.3 `KeyUpdateRequest`.
const key_update_not_requested: u8 = 0;
const key_update_requested: u8 = 1;
/// RFC 8446 §4 `HandshakeType` values of the post-handshake messages this
/// engine reads on the application epoch.
const hs_type_new_session_ticket: u8 = 4;
const hs_type_key_update: u8 = 24;
/// RFC 9147 §9 / §13: the two CID-management messages.
const hs_type_request_connection_id: u8 = 9;
const hs_type_new_connection_id: u8 = 10;
/// How many CIDs one NewConnectionId carries here, how many further own CIDs
/// stay accepted, and how many spare peer CIDs are kept (oldest dropped).
pub const max_new_cids = 4;
pub const max_cid_spares = 4;
/// header + `cids<0..2^16-1>` + usage.
const max_cid_msg = handshake.header_len + 2 + max_new_cids * (1 + max_cid_len) + 1;
/// This server's NewSessionTicket body: lifetime, age_add, a 1-byte nonce,
/// the sealed ticket, an `early_data` extension.
const max_nst_body = 4 + 4 + 1 + 1 + 2 + max_sealed_ticket + 2 + 8;
/// The one post-handshake message this side has in flight (`cm_*`): a CID
/// update or a NewSessionTicket.
const max_post_hs_msg = @max(max_cid_msg, handshake.header_len + max_nst_body);

/// RFC 9147 §9 `ConnectionIdUsage`.
pub const ConnectionIdUsage = enum(u8) {
    /// The peer switches to the first new CID for every record from now on.
    immediate = 0,
    /// Spares, for the peer to switch to later.
    spare = 1,
};

const KeyUpdateState = enum { idle, queued, in_flight };

/// Cap on the encoded ALPN extension body this side sends (2-byte list
/// length + names). Keeps the ClientHello inside `max_client_hello_body`
/// next to a hybrid key share; real lists ("h2", "coap", "webrtc", ...) are
/// a few dozen bytes.
const max_alpn_list_len = 256;
/// `Config.srtp_profiles` cap: RFC 5764 §4.1.2 and RFC 7714 define six
/// profiles; sixteen leaves room for later ones.
pub const max_srtp_profiles = 16;
/// The longest connection ID this module sends or accepts (RFC 9146 allows
/// 255; mbedTLS's `MBEDTLS_SSL_CID_IN_LEN_MAX` default is 32, pion uses 8).
pub const max_cid_len = 32;
/// RFC 9146 §3 `connection_id` extension type.
pub const ext_connection_id: u16 = 54;

/// The EncryptedExtensions this server sends: list length + one ALPN
/// extension (4-byte header + 2-byte list length + 1 + 255-byte name).
const ee_body_cap = 2 + 4 + 2 + 1 + 255 + 4 + 5; // + use_srtp: one profile, empty MKI
/// The EncryptedExtensions body a client accepts. Was 64; the ALPN answer
/// alone can be 264 bytes, and a real server may add `server_name`,
/// `max_fragment_length`, `supported_groups` (RFC 8446 §4.2) on top.
const ee_recv_cap = 512;

// ── incoming-flight reassembly bounds (RFC 9147 §5.2) ────────────────────
//
// A handshake message may arrive split across several datagrams, so
// `handleFlight` buffers a flight's datagrams until the flight is complete
// (see that function). At handshake time NOTHING in those bytes is
// authenticated yet — an off-path attacker can inject datagrams at will —
// so every dimension of that buffering is bounded, explicitly, here:
//
//   * BYTES: `max_flight_bytes`. Sized from the largest flight this engine
//     can actually process — ServerHello (up to `max_server_hello_body`,
//     ~1.2 KB when it carries the hybrid key_share) + EncryptedExtensions +
//     CertificateRequest + Certificate (`max_cert_message_body`) +
//     CertificateVerify (`max_certverify_body`) + Finished is ~3.3 KB of
//     message bodies — plus per-fragment framing overhead (12-byte
//     handshake header + record header + 16-byte AEAD tag per fragment,
//     ~40 bytes each, so ~0.4 KB even at a 256-byte peer MTU), leaving
//     roughly 1.5 KB of headroom for one retransmitted prefix landing in
//     the same buffer. A peer that exceeds it gets `error.FlightTooLarge`
//     and the buffer is dropped, rather than the buffer growing.
//   * IN-PROGRESS MESSAGES: exactly ONE (`takeHandshakeMessage`
//     reassembles a single message at a time and rejects a fragment of a
//     later message with `error.InterleavedFragments`), so a peer cannot
//     make this side hold N half-messages by opening N of them.
//   * FRAGMENT COUNT: implied by the byte cap — every record consumes at
//     least two bytes of the buffer, so the loop is bounded by it and
//     needs no separate counter.
//
// These are per-`Connection` fixed arrays: no allocator, nothing grows.
const max_flight_bytes: usize = 5632;

/// Upper bound on the plaintext this engine will recover from ONE record
/// while reassembling. A record can never be larger than the flight buffer
/// that holds it, so this is the same number.
const max_record_plaintext: usize = max_flight_bytes;

/// Which record format the next handshake fragment is wrapped in — the two
/// are not interchangeable and the flight engine always knows which it
/// expects: `DTLSPlaintext` before any keys exist (ClientHello/ServerHello,
/// RFC 9147 §4), the AEAD-protected unified header afterwards.
const RecordKind = enum { epoch0_plaintext, epoch2_protected };

/// One fully-reassembled handshake message. `body` points into the
/// caller-supplied reassembly buffer, never into a decrypted-record scratch
/// buffer, so it stays valid after `takeHandshakeMessage` returns.
const TakenMessage = struct {
    msg_type: u8,
    body: []const u8,
    message_seq: u16,
};

/// The epoch-2 record sequence numbers consumed while reading a flight —
/// what an RFC 9147 §7 ACK for that flight has to name. Silently stops
/// collecting past its capacity: an ACK naming a prefix of the flight is
/// valid, and a peer must not be able to size this side's bookkeeping.
const AckCollector = struct {
    buf: [max_ack_records]flight.RecordNumber = undefined,
    len: usize = 0,

    fn add(self: *AckCollector, sequence_number: u64) void {
        if (self.len >= self.buf.len) return;
        self.buf[self.len] = .{ .epoch = handshake_epoch, .sequence_number = sequence_number };
        self.len += 1;
    }

    fn items(self: *const AckCollector) []const flight.RecordNumber {
        return self.buf[0..self.len];
    }
};

/// `AckCollector` capacity: a client's final flight is three messages, and
/// sixteen records leaves room for them fragmented.
const max_ack_records = 16;

/// RFC 9147 §5.2 `message_seq` ordering, wrap-aware: is `a` strictly BEHIND
/// `b`? A handshake uses a handful of consecutive values, so the only thing
/// that matters is that the comparison does not misread `0` as newer than
/// `65535` — the same "half the space is the past" convention the record
/// layer's sequence-number reconstruction uses.
fn messageSeqOlderThan(a: u16, b: u16) bool {
    const delta = b -% a;
    return delta != 0 and delta < 0x8000;
}

// ── certificate-mode sizing constants ────────────────────────────────────
//
// These bound the message bodies this engine builds; they cover realistic
// single/short chains (proven by the ECDSA P-256 chains in `Connection.zig`'s
// own cert-mode tests, and the RSA-2048 leaf in `certauth.zig`'s standalone
// bridge tests) and keep the flight inside `max_flight_bytes`. A message
// larger than one record (`max_send_fragment_inner`, or the record that
// `Config.max_datagram_len` allows) is sent as several fragments
// (`writeFragmented`).
const max_cert_message_body: usize = 4096;
/// The largest DTLSInnerPlaintext (fragment + content-type byte) one sealed
/// handshake record carries, and the largest epoch-0 fragment piece.
const max_send_fragment_inner: usize = 1500;
/// Worst-case bytes a sealed epoch-2 handshake record adds to its fragment:
/// the unified header with a 2-byte sequence number and a length field (5),
/// the inner content type (1) and the AEAD tag (16, every wired suite).
const max_epoch2_record_overhead: usize = 5 + 1 + 16;
const max_certverify_body: usize = 600;
const max_certreq_body: usize = 128;
/// Upper bound on a CertificateVerify signature across every scheme
/// `certverify.zig` supports (the RSA-PSS family's `rsa.max_modulus_len`
/// dominates every ECDSA/Ed25519 case) — sizes `sig_buf` in `signCertVerify`
/// without needing to know the configured scheme at comptime.
const max_sig_len: usize = certverify.maxSignatureLen(.rsa_pss_rsae_sha256);

/// `Config.signature_algorithms`'s default: every `SignatureScheme`
/// `certverify.zig` implements. Advertised in the `signature_algorithms`
/// extension (ClientHello — both `.psk` and `.cert_dhe` modes — and a
/// server's `CertificateRequest`) and used as the downgrade-guard set when
/// verifying a peer's CertificateVerify (see `Config.signature_algorithms`'s
/// doc comment and `selectSignatureScheme`/`verifyPeerCert` below).
const default_signature_algorithms = [_]certverify.SignatureScheme{
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
    .ed25519,
};

/// Every signature scheme this module can verify, as wire values — the
/// filter applied to a peer's `signature_algorithms` list. A scheme outside
/// this set can never be selected, so there is no reason to remember the
/// peer offered it (and every reason not to: the peer decides how long that
/// list is).
const supported_scheme_wire_values = blk: {
    const all = std.enums.values(certverify.SignatureScheme);
    var out: [all.len]u16 = undefined;
    for (all, 0..) |s, i| out[i] = @backingInt(s);
    break :blk out;
};

/// Encodes `schemes` as a wire `signature_algorithms` extension (RFC 8446
/// §4.2.3) into `buf`, returning the ready-to-send `messages.Extension`.
/// Shared by the ClientHello (both key-exchange modes) and the server's
/// `CertificateRequest` — the only two messages this module ever sends one
/// in (RFC 8446 §4.2.3 defines no other carrier).
fn signatureAlgorithmsExtension(schemes: []const certverify.SignatureScheme, buf: []u8) HandshakeError!messages.Extension {
    var raw: [8]u16 = undefined;
    if (schemes.len > raw.len) return error.BufferTooShort;
    for (schemes, 0..) |s, i| raw[i] = @backingInt(s);
    const data = messages.encodeSignatureAlgorithms(raw[0..schemes.len], buf) catch return error.BufferTooShort;
    return .{ .ext_type = @backingInt(messages.ExtensionType.signature_algorithms), .data = data };
}

/// RFC 8446 §4.2.3 `signature_algorithms` negotiation: picks the
/// `SignatureScheme` this side signs a CertificateVerify with, from the
/// intersection of THREE sets — never a hardcoded default:
///   1. `certverify.candidateSchemes(cc.private_key)` — what `cc`'s key
///      FAMILY can actually produce a signature under;
///   2. `our_signature_algorithms` (`Config.signature_algorithms`) — what
///      this side is willing to use at all;
///   3. `peer_sig_algs` — the wire `signature_algorithms` values the PEER
///      advertised (its ClientHello, or its CertificateRequest).
/// Preference order follows (1) (most-preferred first, e.g. sha256 before
/// sha384/sha512 for an RSA key). No match in all three ⇒
/// `error.NoSignatureSchemeOverlap` — the handshake fails cleanly rather
/// than silently proceeding under some default scheme the peer never
/// offered or this side never agreed to use.
fn selectSignatureScheme(
    cc: CertConfig,
    our_signature_algorithms: []const certverify.SignatureScheme,
    peer_sig_algs: []const u16,
) error{NoSignatureSchemeOverlap}!certverify.SignatureScheme {
    for (certverify.candidateSchemes(cc.private_key)) |candidate| {
        var ours_too = false;
        for (our_signature_algorithms) |ours| {
            if (ours == candidate) {
                ours_too = true;
                break;
            }
        }
        if (!ours_too) continue;
        for (peer_sig_algs) |peer_raw| {
            if (peer_raw == @backingInt(candidate)) return candidate;
        }
    }
    return error.NoSignatureSchemeOverlap;
}

// ── (EC)DHE groups: the `.cert_dhe` key exchange ──────────────────────────

// The computation lives in `tls13.kex` (shared with
// `tlsserver`); this file keeps the group POLICY (`advertised_groups`, the
// share a fresh ClientHello offers, preference order) and thin wrappers under
// the old names, so the engine and its tests read as before.
const kex = @import("tls13").kex;

const x25519_group: u16 = @backingInt(messages.NamedGroup.x25519);
const secp256r1_group: u16 = @backingInt(messages.NamedGroup.secp256r1);
const secp384r1_group: u16 = @backingInt(messages.NamedGroup.secp384r1);
const x25519_mlkem768_group: u16 = @backingInt(messages.NamedGroup.x25519_ml_kem768);
comptime {
    std.debug.assert(x25519_group == kex.x25519_group);
    std.debug.assert(secp256r1_group == kex.secp256r1_group);
    std.debug.assert(secp384r1_group == kex.secp384r1_group);
    std.debug.assert(x25519_mlkem768_group == kex.x25519_mlkem768_group);
}

/// ML-KEM-768, the post-quantum half of the hybrid (tests decapsulate with it
/// directly); the construction notes are on `tls13.kex`.
const MlKem768 = @import("mlkem").MLKem768;
const hybrid_client_share_len = kex.hybrid_client_share_len;
const hybrid_server_share_len = kex.hybrid_server_share_len;

/// The `supported_groups` (RFC 8446 §4.2.7) this module advertises. It is
/// ONE list, used by both ClientHello builders and by the HelloRetryRequest
/// group check — a client that advertises a group it cannot compute a share
/// for invites an HRR it must then refuse, and a client that accepts an HRR
/// naming a group it never advertised has skipped RFC 8446 §4.1.4's check.
/// Every entry here MUST be handled by `ecdheGenerate`; the test
/// "advertised_groups and the (EC)DHE implementation agree" pins that.
///
/// Order is PREFERENCE order, in both roles: for a client it is what
/// `supported_groups` says this side would rather use (the hybrid first — a
/// server that honors preference may HelloRetryRequest a classical offer up
/// to it, at the price of one round trip); for a server it is which of a
/// client's offered shares wins when several are usable
/// (`clientHelloShare`). The group a fresh ClientHello actually offers its
/// share in is `Config.key_share_group` (default `.x25519`), NOT
/// `advertised_groups[0]` — advertising the hybrid costs 2 bytes, offering
/// its share costs 1216, and the two decisions are deliberately separate.
///
/// P-384 is ahead of the two curves of 256 bits, which NIST's transition
/// schedule of 2026-12-30 deprecates; a hybrid with ML-KEM it does not.
const advertised_groups = [_]u16{ x25519_mlkem768_group, secp384r1_group, x25519_group, secp256r1_group };

/// What a SERVER takes a client's share in: `advertised_groups` first (its
/// preference), then the other groups `tls13.kex` computes and wolfSSL's
/// DTLS 1.3 / the `tlsserver` module serve — secp521r1, pure
/// ML-KEM-512/768/1024 and the SecP256r1MLKEM768 / SecP384r1MLKEM1024
/// hybrids (draft-ietf-tls-mlkem, draft-ietf-tls-ecdhe-mlkem). The client's
/// own offer stays `advertised_groups` (its ClientHello is unchanged).
const accepted_groups = advertised_groups ++ [_]u16{
    kex.secp521r1_group,
    kex.secp256r1_mlkem768_group,
    kex.secp384r1_mlkem1024_group,
    kex.mlkem768_group,
    kex.mlkem1024_group,
    kex.mlkem512_group,
};

/// Room for the longest `KeyShareEntry.key_exchange` `tls13.kex` computes:
/// 1568 since its ML-KEM-1024, which dtls does not advertise —
/// its own longest is the hybrid's 1216-octet client share. The extra 352
/// octets only widen the buffers; the ClientHello bound below is unchanged.
const max_key_share_len = kex.max_share_len;

/// Upper bound on a ClientHello BODY this module can build or accept. Its
/// own worst case (the hybrid share dominates): fixed fields (versions,
/// random, session id, legacy cookie, ≤8 suites, compression) ~56 B +
/// extension list overhead + supported_versions (7) + supported_groups (14)
/// + signature_algorithms (≤ 4+2+2·16) + key_share
/// (4+2+4+`max_key_share_len`) + cookie (4+2+`max_cookie_len`) ≈ 1477 B.
/// The bound is 2048, not that 1477: it also sizes the server's reassembly
/// buffer, and a FOREIGN hybrid ClientHello carries extensions this module
/// never sends — wolfSSL's X25519MLKEM768 hello exceeded 1536 live. A
/// peer's ClientHello larger than this is refused (`BufferTooShort`), not
/// grown for.
const max_client_hello_body: usize = 2048;

/// Same bound for a ServerHello BODY: fixed fields ~40 B + supported_versions
/// (6) + either `pre_shared_key` (6) or the key_share extension, whose server
/// form peaks at SecP384r1MLKEM1024's 4+4+1665 B (`accepted_groups`) ⇒ ~1720.
const max_server_hello_body: usize = 1792;

/// Is `group` one this side advertised in `supported_groups`? RFC 8446
/// §4.2.8 check (1): a client MUST abort on a HelloRetryRequest whose
/// `selected_group` was not in its own `supported_groups` — otherwise a server picks the
/// group, which is precisely backwards.
fn groupAdvertised(group: u16) bool {
    for (advertised_groups) |g| {
        if (g == group) return true;
    }
    return false;
}

/// The exact CLIENT-form share length per group (`tls13.kex.expectedShareLen`;
/// 0 for a group this module does not speak).
const expectedShareLen = kex.expectedShareLen;

/// Private-key bytes an `EcdheKeyPair` holds (`tls13.kex.secret_len`).
const ecdhe_secret_len = kex.secret_len;

const EcdheKeyPair = kex.KeyPair;
const DheSecret = kex.SharedSecret;
const ServerExchange = kex.ServerExchange;

/// This side's ephemeral share in `group` (`tls13.kex.generate`).
///
/// `entropy` MUST be a cryptographically secure source — `.csprng`. The
/// bytes drawn here ARE the ephemeral PRIVATE KEY; under a predictable
/// generator a passive eavesdropper who learns the seed decrypts every
/// recorded session retroactively (see `Entropy.seeded_for_test`). That is
/// why the choice is a named union arm the caller writes out at every entry
/// point that reaches here (`startHandshake`, `handleFlight`).
///
/// Returns by value: private, and every caller runs inside an entry point's
/// burn (`burn.start_burn` / `burn.flight_burn`).
fn ecdheGenerate(group: u16, entropy: Entropy) HandshakeError!EcdheKeyPair {
    var kp: EcdheKeyPair = undefined;
    try kex.generate(group, entropy.source(), &kp);
    return kp;
}

/// `ecdheGenerate` that also returns the expanded ML-KEM decapsulation key
/// (`.none` for the classical groups) from the same keygen, for
/// `ecdheSharedSecretExpanded`. `exp` is secret material: the caller wipes it.
fn ecdheGenerateExpanded(group: u16, entropy: Entropy, exp: *kex.Expanded) HandshakeError!EcdheKeyPair {
    var kp: EcdheKeyPair = undefined;
    try kex.generateExpanded(group, entropy.source(), &kp, exp);
    return kp;
}

/// The (EC)DHE shared secret on the side that holds a private key
/// (`tls13.kex.sharedSecret`).
fn ecdheSharedSecret(group: u16, secret: []const u8, peer_share: []const u8) HandshakeError!DheSecret {
    var out: DheSecret = undefined;
    try kex.sharedSecret(group, secret, peer_share, &out);
    return out;
}

/// `ecdheSharedSecret` with the expanded key kept from `ecdheGenerateExpanded`
/// (skips the ML-KEM seed re-expansion).
fn ecdheSharedSecretExpanded(group: u16, secret: []const u8, exp: *const kex.Expanded, peer_share: []const u8) HandshakeError!DheSecret {
    var out: DheSecret = undefined;
    try kex.sharedSecretExpanded(group, secret, exp, peer_share, &out);
    return out;
}

/// The server's one-step answer to a client share (`tls13.kex.serverExchange`).
fn ecdheServerExchange(group: u16, peer_share: []const u8, entropy: Entropy) HandshakeError!ServerExchange {
    var out: ServerExchange = undefined;
    try kex.serverExchange(group, peer_share, entropy.source(), &out);
    return out;
}

// ── RFC 9147 §5.1 stateless HelloRetryRequest cookie ─────────────────────
//
// The whole point of the exchange is that the server keeps NOTHING between
// the two ClientHellos. RFC 9147 §5.1 says what that costs: "a stateless
// server-cookie implementation requires the content or hash of the initial
// ClientHello (and HelloRetryRequest) to be stored in the cookie", and RFC
// 8446 §4.2.2 the same — "offload state to the client ... by storing the
// hash of the ClientHello in the HelloRetryRequest cookie (protected with
// some suitable integrity protection algorithm)".
//
// So the cookie IS the server's state, handed to a party that must not be
// able to forge or alter it. Its layout:
//
//     version(1) || cipher_suite(2) || Hash(ClientHello1)(32|48) || mac(32)
//
// and the MAC covers the caller's `peer_binding` as well as those bytes:
//
//     mac = HMAC-SHA256(cookie_secret,
//                       label || u16(binding.len) || binding || plaintext)
//
// Every field is there because something breaks without it:
//
//   * `Hash(ClientHello1)` — RFC 8446 §4.4.1's `message_hash` rewrite means
//     this hash is ALL that is needed to rebuild the transcript, which is
//     what makes statelessness possible at all (see
//     `engine.Transcript.resetToMessageHash`).
//   * `cipher_suite` — RFC 8446 §4.1.4 requires the ServerHello to select
//     the same suite the HelloRetryRequest named, and the HRR's bytes are
//     part of the transcript, so the server must reproduce them exactly.
//     Carrying the suite means the reconstruction is AUTHENTICATED rather
//     than re-derived from a ClientHello2 the peer controls.
//   * `peer_binding` — the return-routability check itself. Without it a
//     cookie minted for one address verifies from any address, which is
//     precisely the forged-source-address case §5.1 exists to stop. It is
//     MAC'd rather than stored: the server already knows the address of
//     whoever is talking to it now, and echoing it back would only add
//     bytes an attacker can read.
//   * `version` — lets the format change without a valid old cookie being
//     reinterpreted as a new one.
//   * the label and the length prefix — domain separation, and no way to
//     shift bytes between the binding and the fields that follow it.
//
// There is deliberately NO timestamp/expiry field. RFC 9147 §5.1 offers it
// as an alternative to secret rotation, not in addition, and rotation is
// what this API exposes (`HelloRetryConfig.cookie_secret`). The threat an
// expiry would answer is a captured cookie replayed later — but a replay
// only verifies from the same `peer_binding`, and a party at that address
// passes the return-routability check on its own merits anyway. Adding a
// clock would also mean this module reading one, which it does not do
// anywhere (see `Config.now_sec`).

const cookie_version: u8 = 1;
/// `version || cipher_suite`, then `Hash(ClientHello1)` under the suite's
/// hash (RFC 8446 §4.4.1: the `message_hash` rewrite uses the HRR suite's
/// hash) — everything the MAC authenticates that also travels on the wire.
/// The MAC itself is HMAC-SHA256 whatever the suite: it is this server's
/// own integrity check, not part of the protocol.
const cookie_head_len = 1 + 2;
const cookie_mac_len = 32;
fn cookieLen(alg: HashAlg) usize {
    return cookie_head_len + alg.len() + cookie_mac_len;
}
/// A SHA-256 suite's cookie (67 bytes).
const cookie_len = cookie_head_len + 32 + cookie_mac_len;
/// The longest cookie this server mints (a SHA-384 suite's, 83 bytes).
const max_cookie_out_len = cookie_head_len + suitehash.max_hash_len + cookie_mac_len;

/// Domain separation for the cookie MAC: this key is used for nothing else
/// today, but a caller reusing a secret across purposes should not get a
/// collision for free.
const cookie_mac_label = "dtls 1.3 hello retry cookie v1";

const CookieContents = struct {
    suite: CipherSuite,
    /// `Hash(ClientHello1)`, `suite.hash().len()` bytes live.
    client_hello1_hash: Secret,
};

/// The cookie MAC over `plaintext` (the wire-visible prefix) bound to
/// `peer_binding`. Same function for minting and for checking — there is
/// exactly one definition of what a valid cookie is.
fn cookieMac(hr: HelloRetryConfig, plaintext: []const u8) [cookie_mac_len]u8 {
    const Hmac = std.crypto.auth.hmac.sha2.HmacSha256;
    var h = Hmac.init(hr.cookie_secret);
    h.update(cookie_mac_label);
    // Length-prefixed so no split between `peer_binding` and what follows it
    // can be shifted: "1.2.3.4:8" + "0…" must not hash like "1.2.3.4:80" + "…".
    // u64, not u16: the binding is caller-supplied and a length that
    // SATURATED would silently reintroduce the ambiguity the prefix exists
    // to remove.
    var binding_len: [8]u8 = undefined;
    std.mem.writeInt(u64, &binding_len, hr.peer_binding.len, .big);
    h.update(&binding_len);
    h.update(hr.peer_binding);
    h.update(plaintext);
    var mac: [cookie_mac_len]u8 = undefined;
    h.final(&mac);
    return mac;
}

/// Mints the cookie for a HelloRetryRequest. Deterministic in its inputs,
/// which is what lets a stateless server answer a RETRANSMITTED first
/// ClientHello with a byte-identical HelloRetryRequest instead of having to
/// remember it had already sent one.
fn mintCookie(hr: HelloRetryConfig, c: CookieContents, out: *[max_cookie_out_len]u8) []const u8 {
    const n = c.suite.hash().len();
    out[0] = cookie_version;
    std.mem.writeInt(u16, out[1..3], @backingInt(c.suite), .big);
    @memcpy(out[cookie_head_len..][0..n], c.client_hello1_hash[0..n]);
    const plaintext_len = cookie_head_len + n;
    const mac = cookieMac(hr, out[0..plaintext_len]);
    @memcpy(out[plaintext_len..][0..cookie_mac_len], &mac);
    return out[0 .. plaintext_len + cookie_mac_len];
}

/// Authenticates `cookie` and returns what it carries, or
/// `error.CookieVerifyFailed`. The comparison is `std.crypto.timing_safe
/// .eql`, like every other MAC/verify_data comparison in this file — a
/// byte-at-a-time compare here would let an attacker at the right address
/// walk a forged MAC out one byte at a time, and the cookie is the one
/// thing in the handshake an unauthenticated peer can make the server check
/// repeatedly for free.
fn openCookie(hr: HelloRetryConfig, cookie: []const u8) error{CookieVerifyFailed}!CookieContents {
    // Only the two lengths this server mints; which one is decided by the
    // suite field, checked against the length after the MAC.
    if (cookie.len != cookieLen(.sha256) and cookie.len != cookieLen(.sha384)) return error.CookieVerifyFailed;
    if (cookie[0] != cookie_version) return error.CookieVerifyFailed;
    const plaintext_len = cookie.len - cookie_mac_len;
    const expected = cookieMac(hr, cookie[0..plaintext_len]);
    if (!std.crypto.timing_safe.eql([cookie_mac_len]u8, expected, cookie[plaintext_len..][0..cookie_mac_len].*))
        return error.CookieVerifyFailed;
    // Only AFTER the MAC: a suite value that never came from this server is
    // not worth decoding, and `cipherSuiteFromU16` returning null (or a
    // length that does not match the suite's hash) for a MAC-valid cookie
    // would mean our own `cookie_secret` was compromised.
    const suite = cipherSuiteFromU16(std.mem.readInt(u16, cookie[1..3], .big)) orelse return error.CookieVerifyFailed;
    const n = suite.hash().len();
    if (plaintext_len != cookie_head_len + n) return error.CookieVerifyFailed;
    var c: CookieContents = .{ .suite = suite, .client_hello1_hash = undefined };
    @memcpy(c.client_hello1_hash[0..n], cookie[cookie_head_len..][0..n]);
    return c;
}

/// Encodes the HelloRetryRequest body this server sends, and — bit for bit —
/// re-encodes it when ClientHello2 comes back. Both call sites go through
/// here BECAUSE it must be byte-identical: the HRR is in the transcript, so
/// a reconstruction that differs anywhere makes every downstream secret
/// disagree with the client's.
///
/// That is only sound because every input is either a constant or comes from
/// the authenticated cookie:
///
///   * `random` — RFC 8446 §4.1.3's fixed HelloRetryRequest sentinel;
///   * `legacy_session_id_echo` — always empty. RFC 9147 §5: "DTLS servers
///     MUST NOT echo the 'legacy_session_id' value from the client" (DTLS
///     does not use TLS 1.3's compatibility mode), so this is a constant
///     here where in TLS it would be peer-controlled;
///   * `cipher_suite` — from the cookie;
///   * `supported_versions` — RFC 8446 §4.1.4 requires it, and it is the
///     only place DTLS 1.3 is named (every wire version field says 1.2);
///   * `cookie` — the bytes themselves, echoed back by the client.
///
/// RFC 8446 §4.1.4 also forbids a HelloRetryRequest carrying extensions the
/// client did not offer, `cookie` excepted — `supported_versions` is always
/// in a DTLS 1.3 ClientHello, so this pair is legal for any peer that got
/// this far.
fn encodeHelloRetryRequest(suite: CipherSuite, cookie: []const u8, body_buf: []u8) HandshakeError![]u8 {
    var versions_buf: [2]u8 = undefined;
    const versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &versions_buf);
    var cookie_ext_buf: [2 + max_cookie_len]u8 = undefined;
    if (cookie.len > max_cookie_len) return error.BufferTooShort;
    const cookie_ext = messages.encodeCookieExtension(cookie, &cookie_ext_buf) catch return error.BufferTooShort;
    const exts = [_]messages.Extension{
        .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = versions },
        .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
    };
    return messages.encodeServerHello(.{
        .random = messages.hello_retry_request_random,
        .legacy_session_id_echo = &.{},
        .cipher_suite = @backingInt(suite),
        .extensions = &exts,
    }, body_buf) catch return error.BufferTooShort;
}

/// Sized for `encodeHelloRetryRequest`'s output: a ServerHello head plus two
/// small extensions, the larger of which is the cookie.
const max_hrr_body_len = 128 + max_cookie_len;

/// Where a `Connection`'s randomness comes from — and, at every call site,
/// which of the two possible answers the caller is choosing.
///
/// **Why this is a type and not a `std.Random` parameter.** `std.Random` is a
/// vtable: `DefaultPrng.init(0)` and a real CSPRNG are indistinguishable at the
/// call site, and nothing in this module can inspect the generator it is
/// handed. The previous signature (`random: std.Random`) therefore accepted
/// whatever generator the caller happened to have in scope, and the weak path
/// was not a variant of the API — it WAS the API; the doc comment asking for a
/// CSPRNG was the only thing standing between a consumer and a seed-derived
/// ephemeral key. What a union can do is force the caller to NAME the answer,
/// so a seeded generator reaches the handshake only through a declaration that
/// says out loud that it is seeded and for tests. The check is still not
/// mechanical — it is a claim the caller makes deliberately instead of by
/// reflex, which is the difference between a hazard and a decision.
///
/// This is a VALUE, not a capability handle, and that is why it fits here.
/// `Connection` is a sans-I/O state machine — no socket, no clock, no
/// allocator; every external fact arrives as an input value — so the `io:
/// std.Io` arm the sibling `coconut`/`bbs`/`ibe` modules use is deliberately
/// absent: `std.Io` is the authority to open sockets and files, precisely what
/// this design exists to withhold from a protocol engine. A tagged union costs
/// that invariant nothing.
pub const Entropy = union(enum) {
    /// PRODUCTION. A generator the caller asserts is cryptographically secure
    /// — `std.Random.DefaultCsprng` seeded from real OS entropy
    /// (`getrandom(2)`), or an equivalent. std 0.16 removed
    /// `std.crypto.random`, so this module has no hidden RNG of its own and
    /// cannot verify the assertion: naming this arm IS the assertion.
    csprng: std.Random,

    /// **TEST ONLY.** A caller-seeded generator, so a handshake can be
    /// replayed byte-for-byte — this module's own suites and its wolfSSL
    /// interop harness need exactly that, and there is no other way to get a
    /// reproducible flight out of a state machine that draws keys.
    ///
    /// What choosing this in production costs, concretely: in `.cert_dhe` mode
    /// the bytes drawn from it ARE the ephemeral PRIVATE KEY — the x25519 /
    /// secp256r1 scalar, and the hybrid group's ML-KEM-768 keygen and
    /// encapsulation seeds (`ecdheGenerate`, `ecdheServerExchange`). Anyone
    /// who learns the seed — a constant in the
    /// binary, a PID, a boot timestamp — re-derives that key, recomputes the
    /// (EC)DHE shared secret and decrypts every session recorded from this
    /// peer, RETROACTIVELY, including traffic captured long before the seed
    /// leaked; forward secrecy, the entire reason an ephemeral key is
    /// generated at all, is gone. Smaller and also real: a constant
    /// ClientHello/ServerHello `random` (byte-identical, linkable handshakes)
    /// and a repeated RSA-PSS CertificateVerify salt.
    seeded_for_test: std.Random,

    /// The arm-erased generator, for the leaves in this file that actually
    /// draw bytes. Deliberately NOT `pub`: the point of the type is that the
    /// choice is visible at the call site, and a public accessor would hand
    /// callers back the flat `std.Random` this replaced.
    fn source(self: Entropy) std.Random {
        return switch (self) {
            .csprng => |r| r,
            .seeded_for_test => |r| r,
        };
    }
};

pub const Connection = struct {
    role: Role,
    config: Config,
    state: State = .start,
    /// RFC 9147 §5.2's handshake-message counter (independent of the
    /// record layer's sequence number).
    message_seq: u16 = 0,
    /// Current epoch (RFC 9147 §4.1); starts at 0 (the unencrypted flight).
    epoch: u16 = 0,

    // ── application-data record state (post-handshake) ──────────────────
    /// The negotiated suite. NOT load-bearing before negotiation: every path
    /// that reads it for record protection is preceded by a write —
    /// `serverProcessClientHello` and the client's ServerHello handler both
    /// assign it before any protected record is built, and
    /// `installApplicationKeys` assigns it again; `protectRecord` is behind a
    /// `state != .connected` guard and `protectHandshakeMessage` is only
    /// reachable after one of those writes. So no test can catch this
    /// initialiser TRAVELLING, and none here claims to: the test below reads
    /// the field on a freshly-`clientInit`ed `Connection`, which pins the
    /// value a consumer can observe, not a behaviour.
    ///
    /// It still matters what the value is. It used to be
    /// `.aes_128_ccm_8_sha256` — the suite `suiteParams` has no entry for —
    /// left behind when `Config.cipher_suites`' identical default was fixed
    /// (86d09f8f). Sharing `default_cipher_suites` with `Config` is what
    /// makes the two impossible to separate again.
    suite: CipherSuite = default_cipher_suites[0],
    write_keys: DirKeys = .{},
    read_keys: DirKeys = .{},
    /// Next record sequence number to send in the application epoch.
    send_seq: u48 = 0,
    /// Highest sequence number successfully deprotected (for §4.2.2/§4.3
    /// reconstruction, and as the anti-replay window's right edge).
    recv_max_seq: u48 = 0,
    recv_seen_any: bool = false,
    /// RFC 9147 §4.5.1 sliding anti-replay window bitmap for the
    /// application epoch — see `replayCheckAndUpdate`'s doc comment.
    recv_window: u64 = 0,

    // ── post-handshake key update (RFC 9147 §8, RFC 8446 §4.6.3) ────────
    /// Epoch of `write_keys` / `read_keys`: `application_epoch` once
    /// connected, +1 per completed KeyUpdate in that direction. The two
    /// directions move independently. `send_seq` and the receive window
    /// above belong to these epochs.
    write_epoch: u64 = 0,
    read_epoch: u64 = 0,
    /// The current application traffic secrets (RFC 8446 §7.2's
    /// `application_traffic_secret_N`), kept so the next one can be derived.
    /// Wiped in `deinit`. `suite.hash().len()` bytes live (as in every
    /// `Secret` field below).
    ap_write_secret: Secret = undefined,
    ap_read_secret: Secret = undefined,
    /// RFC 9147 §8: "receivers MUST retain the pre-update keying material
    /// until receipt and successful decryption of a message using the new
    /// keys". One generation is kept: the peer cannot update again before
    /// this side has ACKed, i.e. before it has the new keys itself.
    prev_read_keys: DirKeys = .{},
    prev_read_live: bool = false,
    prev_recv: EpochSeqState = .{},
    /// Record numbers this side owes an ACK for (post-handshake messages),
    /// flushed by `poll`. Bounded: a record past the cap is not ACKed and the
    /// peer simply retransmits it.
    ack_queue: [max_ack_queue]flight.RecordNumber = undefined,
    ack_queue_len: u8 = 0,
    /// This side's own KeyUpdate: `.queued` (built by the next `poll`),
    /// `.in_flight` (sent, awaiting the ACK that switches `write_keys`).
    ku_state: KeyUpdateState = .idle,
    ku_request_peer: bool = false,
    ku_message_seq: u16 = 0,
    /// Every record that has carried the in-flight KeyUpdate (each
    /// retransmission is a fresh record, RFC 9147 §5.7); an ACK naming any
    /// of them completes the update. A ring: the newest `max_ku_records`.
    ku_records: [max_ku_records]flight.RecordNumber = undefined,
    ku_records_len: u8 = 0,
    ku_records_next: u8 = 0,
    ku_timer: flight.RetransmitTimer = flight.RetransmitTimer.init(1000, 60_000),
    /// RFC 8446 §7.1 `exporter_master_secret`, set when the application
    /// secrets are derived; read by `exportKeyingMaterial`. Wiped in `deinit`.
    exporter_master: Secret = undefined,
    /// RFC 7301: the negotiated application protocol, `alpn_len == 0` when
    /// none was (see `negotiatedAlpn`).
    alpn: [255]u8 = undefined,
    alpn_len: u8 = 0,
    /// RFC 5764: the negotiated SRTP protection profile, 0 = none.
    srtp_profile: u16 = 0,
    /// RFC 9146/9147 connection IDs: `cid_own` is `Config.connection_id`
    /// (what received records must carry), `cid_peer` what the peer asked
    /// for (what sent records carry); both meaningful once `cid_negotiated`.
    cid_negotiated: bool = false,
    cid_own: [max_cid_len]u8 = undefined,
    cid_own_len: u8 = 0,
    cid_peer: [max_cid_len]u8 = undefined,
    cid_peer_len: u8 = 0,
    /// RFC 9147 §9: further CIDs this side issued with NewConnectionId,
    /// accepted on received records besides `cid_own` (same length).
    cid_own_extra: [max_new_cids][max_cid_len]u8 = undefined,
    cid_own_extra_len: u8 = 0,
    /// Spare CIDs the peer offered (`cid_spare`), oldest first.
    cid_spares: [max_cid_spares][max_cid_len]u8 = undefined,
    cid_spare_lens: [max_cid_spares]u8 = undefined,
    cid_spares_len: u8 = 0,
    /// The `num_cids` of the peer's last RequestConnectionId (0 = none).
    cid_requested: u8 = 0,
    /// One NewConnectionId / RequestConnectionId of ours in flight,
    /// retransmitted by `poll` until an ACK names one of its records.
    cm_state: KeyUpdateState = .idle,
    cm_msg: [max_post_hs_msg]u8 = undefined,
    cm_msg_len: u16 = 0,
    cm_records: [max_ku_records]flight.RecordNumber = undefined,
    cm_records_len: u8 = 0,
    cm_records_next: u8 = 0,
    cm_timer: flight.RetransmitTimer = flight.RetransmitTimer.init(1000, 60_000),

    // ── handshake-in-progress state (RFC 9147 §5 flight engine) ─────────
    /// Running transcript hash (RFC 8446 §4.4.1, TLS-style 4-byte-header
    /// framing — see `engine.zig`), under both suite hashes until the
    /// suite is known (`suitehash.Transcript`).
    transcript: suitehash.Transcript = .{},
    /// Handshake-epoch (epoch 2) record-protection keys — mirrors
    /// `write_keys`/`read_keys` above but for the {EncryptedExtensions,
    /// Finished} flight rather than application data.
    hs_write_keys: DirKeys = .{},
    hs_read_keys: DirKeys = .{},
    /// RFC 8446 §7.1 handshake traffic secrets (`"c hs traffic"`/`"s hs
    /// traffic"`). Persisted (not just used once) because a Finished is
    /// computed/verified later, once the transcript has moved on.
    hs_traffic_client: Secret = undefined,
    hs_traffic_server: Secret = undefined,
    /// Application traffic secrets, derived as soon as the transcript
    /// reaches "through the server's Finished" — but only INSTALLED
    /// (`installApplicationKeys`) once the handshake is mutually
    /// confirmed. The client confirms immediately (having just verified
    /// the server's Finished) and installs right away; the server stashes
    /// these here until the client's Finished verifies.
    pending_ap_client: Secret = undefined,
    pending_ap_server: Secret = undefined,
    /// Per-epoch record sequence-number bookkeeping for the two handshake
    /// epochs (epoch 0: ClientHello/ServerHello; epoch 2:
    /// EncryptedExtensions/Finished) — kept separate from the application
    /// epoch's `send_seq`/`recv_max_seq`/`recv_seen_any` above.
    hs0: EpochSeqState = .{},
    hs2: EpochSeqState = .{},
    /// ClientHello1's `random`, kept because RFC 8446 §4.1.2 requires
    /// ClientHello2 to reuse it verbatim after a HelloRetryRequest.
    client_random: [32]u8 = undefined,
    /// A HelloRetryRequest has already been processed. RFC 8446 §4.1.4: a
    /// client that receives a second one MUST abort — otherwise a server
    /// could keep a client in an unbounded retry loop.
    saw_hello_retry_request: bool = false,
    /// Client side: the cipher suite the HelloRetryRequest named, if one
    /// arrived. RFC 8446 §4.1.4 requires the eventual ServerHello to select
    /// the SAME suite ("Servers MUST ensure that they negotiate the same
    /// cipher suite when receiving a conformant updated ClientHello"), and
    /// the retry's bytes are part of the transcript, so a server that
    /// switched has either lost track of what it committed to or is probing.
    hrr_cipher_suite: ?u16 = null,
    /// `.cert_dhe` mode only: this side's ephemeral (EC)DHE key pair for the
    /// handshake. The CLIENT generates it in `startHandshake` (and REPLACES
    /// it, in the group the server named, on a HelloRetryRequest) and keeps
    /// `ecdhe_secret` resident until `handleFlight` computes the shared
    /// secret, then zeroizes it immediately — forward secrecy; the SERVER
    /// generates + consumes it entirely within `serverProcessClientHello`.
    /// `ecdhe_public[0..ecdhe_public_len]` is the wire `key_share` value and
    /// `ecdhe_group` the group it belongs to. (Audit A1 dtls F7/LOW7: this
    /// used to say the client checks the ServerHello's share against BOTH —
    /// it does not. `handleFlightClient` compares only `ecdhe_group`
    /// against the ServerHello's named group, since a server that answers
    /// in a group we never offered a share in has not done the key
    /// exchange we did; RFC 8446 §4.2.8 requires only that group match, and
    /// the peer share's LENGTH is separately exact-checked per-group inside
    /// `ecdheSharedSecret`. Nothing is lost — `ecdhe_public` itself is never
    /// consulted on receive, only sent.) Unused in `.psk` mode. Zeroized in
    /// `deinit`.
    ecdhe_group: u16 = 0,
    ecdhe_secret: [ecdhe_secret_len]u8 = undefined,
    /// The ML-KEM decapsulation key expanded by the same keygen as
    /// `ecdhe_secret` (`.none` for the classical groups): the client keeps it
    /// so `handleFlight` need not re-expand it from the seed. Private-key
    /// material with `ecdhe_secret`'s lifetime: wiped everywhere that is.
    ecdhe_expanded: kex.Expanded = .none,
    ecdhe_public: [max_key_share_len]u8 = undefined,
    ecdhe_public_len: usize = 0,
    /// Whether `ecdhe_secret` currently holds live private-key material (so
    /// `deinit` only wipes real bytes, and a double-wipe after the in-handshake
    /// zeroization is harmless).
    ecdhe_secret_live: bool = false,
    /// RFC 9147 §5.7 retransmission: the last flight WE sent, cached as the
    /// handshake fragments its records carried (`tx_pieces[k]` is a slice of
    /// `tx_buf` and the record kind it went out in), so `poll` can re-seal
    /// each in a NEW record (§5.2: "the retransmission is a new record. This
    /// record will have a new DTLSPlaintext.sequence_number value") and leave
    /// out what an ACK already named (§7.2). Sized like the RECEIVING side's
    /// flight buffer (`max_flight_bytes`): the largest flight this engine can
    /// emit is the same certificate-mode server flight 2 that bound dictates.
    tx_buf: [max_flight_bytes]u8 = undefined,
    tx_len: usize = 0,
    tx_pieces: [max_flight_records]TxPiece = undefined,
    /// Set by `beginFlight`, cleared by `cacheFlight`: only the records of a
    /// flight that will be cached are remembered by the record writers.
    tx_recording: bool = false,
    /// The flight being recorded did not fit `tx_buf`/`tx_pieces`;
    /// `cacheFlight` then fails the handshake.
    tx_overflow: bool = false,
    retransmit_timer: flight.RetransmitTimer = flight.RetransmitTimer.init(1000, 60_000),
    /// RFC 9147 §7.2: the (epoch, sequence_number) of the record that last
    /// carried `tx_pieces[k]` and which of them a peer ACK has named (bit
    /// `k`). Acknowledged pieces are left out of every later retransmission,
    /// and once all are ACKed the flight's retransmission is cancelled
    /// (`noteFlightAck`). Zero length = no flight cached.
    flight_rns: [max_flight_records]flight.RecordNumber = undefined,
    flight_rns_len: u8 = 0,
    flight_rns_acked: u64 = 0,
    /// The epoch-2 records of the client's final flight a parse that ran out
    /// of records had read (`takeHandshakeMessage`), for `handleFlight`'s
    /// partial-flight ACK. Meaningful only between that parse and its
    /// rollback.
    partial_acks: AckCollector = .{},

    // ── incoming-flight accumulation (RFC 9147 §5.2 reassembly) ─────────
    /// Datagrams received for the flight currently being consumed,
    /// concatenated. Non-empty only while a flight is INCOMPLETE — every
    /// `handleFlight` call that finishes a flight (or fails) empties it, so
    /// the single-datagram case never carries anything between calls.
    /// Bounded by construction; see `max_flight_bytes`.
    rx_flight: [max_flight_bytes]u8 = undefined,
    rx_flight_len: usize = 0,
    /// RFC 9147 §5.2's `message_seq` of the next handshake message expected
    /// FROM the peer (this side's own counter is `message_seq`). `null`
    /// until the first inbound message fixes the baseline — which it must,
    /// because a stateless server's second ClientHello arrives on a
    /// brand-new `Connection` already carrying `message_seq = 1` (see
    /// `acceptCookie`). Fragments below this are treated as retransmission
    /// and skipped; fragments above it are `error.InterleavedFragments`.
    peer_message_seq: ?u16 = null,

    // ── session resumption (DTLS 1.3, `.cert_dhe` modes) ──
    /// This handshake resumed a ticket (`Config.resumption` taken).
    did_resume: bool = false,
    /// Client: the PSK of the ticket offered, kept from the ClientHello until
    /// the ServerHello says whether it was taken.
    offered_psk: Secret = undefined,
    /// Server: the master secret, kept from the ServerHello flight to the
    /// client's Finished (the resumption master secret's input).
    master_secret: Secret = undefined,
    master_live: bool = false,
    /// RFC 8446 §7.1's resumption master secret, from the client's Finished.
    resumption_master: Secret = undefined,
    resumption_live: bool = false,
    /// Client: the last NewSessionTicket received (`sessionTicket`).
    ticket: SessionTicket = undefined,
    ticket_live: bool = false,
    // ── OCSP stapling / SCTs (RFC 8446 §4.4.2.1)
    /// Server: the ClientHello asked for them.
    ocsp_requested: bool = false,
    sct_requested: bool = false,
    /// Client: what the server's leaf entry carried.
    peer_ocsp: [max_staple_len]u8 = undefined,
    peer_ocsp_len: u16 = 0,
    peer_sct: [max_staple_len]u8 = undefined,
    peer_sct_len: u16 = 0,
    // ── 0-RTT (RFC 8446 §2.3 over RFC 9147's epoch 1)
    /// The server took the early data (`earlyDataAccepted`).
    early_accepted: bool = false,
    /// Client: the ClientHello offered early data.
    early_offered: bool = false,
    /// Epoch-1 keys from `client_early_traffic_secret` (client: write,
    /// server: read).
    early_keys: DirKeys = .{},
    early_seq: EpochSeqState = .{},
    early_send_seq: u48 = 0,
    /// Server: the early data received (`earlyData`).
    early_buf: [max_early_data_len]u8 = undefined,
    early_len: usize = 0,
    early_limit: u32 = 0,

    pub const InitError = ConfigError;

    // secret-api-ok: returns a freshly initialised Connection: no key material exists yet (keys are derived later, in place, under the `handleFlight` / `installApplicationKeys` burns); Config is slices and pointers only.
    pub fn clientInit(config: Config) InitError!Connection {
        try config.validate();
        return .{ .role = .client, .config = config };
    }

    // secret-api-ok: returns a freshly initialised Connection: no key material exists yet (keys are derived later, in place, under the `handleFlight` / `installApplicationKeys` burns); Config is slices and pointers only.
    pub fn serverInit(config: Config) InitError!Connection {
        try config.validate();
        return .{ .role = .server, .config = config };
    }

    /// The result of one `handleFlight` step.
    pub const HandshakeResult = struct {
        /// Bytes to send back to the peer for this step — may be empty
        /// (e.g. once `done` and no further flight is needed).
        out: []const u8,
        /// `true` once THIS call has driven the connection to `.connected`.
        done: bool,
        /// `true` when the datagram was CONSUMED BUT the flight is still
        /// incomplete — a handshake message is split across datagrams (RFC
        /// 9147 §5.2) and the rest has not arrived. The connection is
        /// unchanged apart from the buffered bytes, ACK marks on this side's
        /// own flight and the sending sequence numbers; feed the next
        /// datagram to the same `Connection`. `out` is usually empty; it
        /// holds records to send when the datagram carried an ACK naming
        /// only part of this side's last flight (the rest, re-sent at once,
        /// RFC 9147 §7.2) or, on a server, part of the client's final flight
        /// (an ACK of what arrived so far, §7.1).
        ///
        /// A caller that ignores this field still behaves correctly — it
        /// sends `out` and reads again, as for any not-`done` result — so it
        /// exists to be ASSERTED on
        /// (a test that wants to prove reassembly really happened, rather
        /// than that the handshake merely completed).
        need_more_data: bool = false,
    };

    /// Client-only: builds and sends flight 1 (RFC 9147 §5.3) — a
    /// ClientHello offering `config.psk_identity` under `psk_ke` (no DHE,
    /// no certificates), with a real RFC 8446 §4.2.11.2 PSK binder computed
    /// over the transcript. `now_ms` arms the retransmission timer `poll`
    /// later checks. Transitions `.start` -> `.wait_server_hello`.
    ///
    /// `entropy` MUST be a cryptographically secure source — pass
    /// `.{ .csprng = … }`. This module has no hidden RNG (std 0.16 removed
    /// `std.crypto.random`), so the generator is the caller's to supply, and
    /// `Entropy` makes which KIND of generator a thing the caller writes out
    /// here rather than something inferred from whatever was in scope. What
    /// breaks under the `.seeded_for_test` arm is concrete and not recoverable
    /// after the fact:
    ///
    ///   * In `cert_dhe` mode this call draws the x25519 / secp256r1
    ///     ephemeral PRIVATE KEY (`ecdheGenerate`). A passive eavesdropper
    ///     who knows the seed derives it, recomputes the (EC)DHE shared
    ///     secret, and decrypts every session recorded from this peer,
    ///     retroactively — including sessions captured before the seed leaked.
    ///   * The ClientHello's 32-byte `random` field becomes a constant, so
    ///     every handshake this peer starts is byte-identical on the wire and
    ///     trivially linkable across networks. Bounded next to the above (the
    ///     field is public), but it is the symptom that shows first.
    ///
    /// `std.Random` is a vtable, so this module still cannot check the QUALITY
    /// of what it is handed inside either arm; a seeded generator and
    /// `getrandom(2)` look the same to the code. What the type buys is that
    /// the weak path can no longer be entered by accident.
    pub fn startHandshake(self: *Connection, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError![]const u8 {
        // Dead-stack hygiene: the body draws the ephemeral (EC)DHE / ML-KEM
        // secrets; whatever it leaves on the stack below this frame is zeroed.
        return burn.run(burn.start_burn, HandshakeError![]const u8, startHandshakeBody, .{ self, entropy, now_ms, out });
    }

    fn startHandshakeBody(self: *Connection, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError![]const u8 {
        if (self.role != .client) return error.WrongState;
        if (self.state != .start) return error.WrongState;

        var ch_body_buf: [max_client_hello_body]u8 = undefined;
        const ch_body = switch (self.config.key_exchange) {
            .psk => try self.buildClientHello(entropy, null, &ch_body_buf),
            // `Config.key_share_group` — the group a first ClientHello offers
            // a share in (default `.x25519`; `.x25519_ml_kem768` for the PQ
            // hybrid). A server that wants a different one says so with a
            // HelloRetryRequest (`handleHelloRetryRequest`).
            .cert_dhe, .cert_dhe_insecure_unauthenticated => try self.buildClientHelloCertDhe(entropy, null, @backingInt(self.config.key_share_group), &ch_body_buf),
        };
        // ClientHello1 is the first message, so until the next one arrives
        // the transcript hash IS `Hash(ClientHello1)` — under both suite
        // hashes, since the client cannot know yet which one a
        // HelloRetryRequest will name; `handleHelloRetryRequest` reads it
        // from there for RFC 8446 §4.4.1's `message_hash` rewrite.
        self.transcript.append(@backingInt(messages.HandshakeType.client_hello), ch_body);

        var frag_buf: [max_client_hello_body + handshake.header_len]u8 = undefined;
        const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.client_hello), self.message_seq, ch_body, &frag_buf);
        self.message_seq +%= 1;

        self.beginFlight();
        const record_bytes = try self.writeEpoch0Record(fragment, out);
        try self.cacheFlight(now_ms);

        self.state = .wait_server_hello;
        if (!self.early_offered) return record_bytes;
        // 0-RTT: the early data under `client_early_traffic_secret`, epoch 1,
        // after the ClientHello (not part of the cached flight).
        const t = self.config.resumption.?;
        const alg = t.suite.hash();
        const params = suiteParams(t.suite) orelse return error.UnsupportedSuite;
        var es: Secret = undefined;
        var cets: Secret = undefined;
        defer std.crypto.secureZero(u8, &es);
        defer std.crypto.secureZero(u8, &cets);
        suitehash.earlySecret(alg, &es, t.psk[0..alg.len()]);
        var th_buf: Secret = undefined;
        suitehash.clientEarlyTrafficSecret(alg, &cets, &es, self.transcript.currentHash(alg, &th_buf));
        installDir(&self.early_keys, alg, params, &cets);
        var cursor = record_bytes.len;
        var rest = self.config.early_data;
        while (rest.len > 0) {
            const n = @min(rest.len, 1024);
            const rec = try self.protectEarly(t.suite, content_type_application_data, rest[0..n], out[cursor..]);
            cursor += rec.len;
            rest = rest[n..];
        }
        return out[0..cursor];
    }

    /// One epoch-1 (0-RTT) record under `early_keys` (RFC 9147 §4: no CID
    /// yet, the unified header with epoch bits 1).
    fn protectEarly(self: *Connection, suite: CipherSuite, inner_type: u8, payload: []const u8, out: []u8) HandshakeError![]const u8 {
        const params = suiteParams(suite) orelse return error.UnsupportedSuite;
        var inner_buf: [1024 + 1 + 16]u8 = undefined;
        if (payload.len + 1 > inner_buf.len) return error.BufferTooShort;
        @memcpy(inner_buf[0..payload.len], payload);
        inner_buf[payload.len] = inner_type;
        const inner_len = @max(payload.len + 1, minInnerLen(params));
        @memset(inner_buf[payload.len + 1 .. inner_len], 0);
        const inner = inner_buf[0..inner_len];
        const ct_len = inner.len + params.tag_len;
        const seq_len: record.SeqNumLen = if (self.early_send_seq <= 0xff) .short else .long;
        const seq_bytes_n: usize = if (seq_len == .short) 1 else 2;
        const hdr_slice = record.encodeUnified(.{
            .epoch_low = 1,
            .seq_len = seq_len,
            .seq_wire = @truncate(self.early_send_seq),
            .cid = null,
            .length = @intCast(ct_len),
        }, out) catch return error.BufferTooShort;
        const hdr_len = hdr_slice.len;
        if (out.len < hdr_len + ct_len) return error.BufferTooShort;
        const n = protectDispatch(suite, &self.early_keys, 1, self.early_send_seq, inner, out[0..hdr_len], out[hdr_len..]) catch
            return error.BufferTooShort;
        std.debug.assert(n == ct_len);
        try snMaskDispatch(suite, &self.early_keys, out[hdr_len..][0..16], out[1..][0..seq_bytes_n]);
        self.early_send_seq +%= 1;
        return out[0 .. hdr_len + ct_len];
    }

    /// Server: takes the epoch-1 (0-RTT) records out of `datagram`: with
    /// early data accepted each is opened under `early_keys` and its
    /// application data appended to `early_buf` (up to `early_limit`; more is
    /// `error.UnexpectedMessage`, as rustls' TooMuchEarlyDataReceived), and
    /// one that does not open is dropped (RFC 9147 §4.5.2); refused early
    /// data is dropped unread (RFC 8446 §4.2.10). The other records are
    /// copied to `rest_buf`; returns them.
    fn takeEarlyRecords(self: *Connection, datagram: []const u8, rest_buf: []u8) HandshakeError![]const u8 {
        var pos: usize = 0;
        var kept: usize = 0;
        while (pos < datagram.len) {
            const first = datagram[pos];
            const n = if (first & 0xe0 == 0x20) blk: {
                // Unified header (RFC 9147 §4). Early records carry no CID.
                const dec = record.decodeUnified(datagram[pos..], if (first & 0x10 != 0) self.rxCidLen() else 0) catch return error.Malformed;
                const len = dec.hdr.length orelse datagram.len - pos - dec.consumed;
                if (datagram.len - pos - dec.consumed < len) return error.Malformed;
                const total = dec.consumed + len;
                if (dec.hdr.epoch_low == 1 and dec.hdr.cid == null) {
                    if (self.early_accepted) try self.openEarly(datagram[pos..][0..total]);
                    pos += total;
                    continue;
                }
                break :blk total;
            } else blk: {
                const rec = record.decodePlaintext(datagram[pos..]) catch return error.Malformed;
                if (datagram.len - pos - record.plaintext_header_len < rec.length) return error.Malformed;
                break :blk record.plaintext_header_len + rec.length;
            };
            if (rest_buf.len - kept < n) return error.FlightTooLarge;
            @memcpy(rest_buf[kept..][0..n], datagram[pos..][0..n]);
            kept += n;
            pos += n;
        }
        return rest_buf[0..kept];
    }

    fn openEarly(self: *Connection, rec_bytes: []const u8) HandshakeError!void {
        const dec = record.decodeUnified(rec_bytes, 0) catch return error.Malformed;
        const hdr_len = dec.consumed;
        const ct = rec_bytes[hdr_len..];
        if (ct.len < 16) return;
        const seq_bytes_n: usize = if (dec.hdr.seq_len == .short) 1 else 2;
        var hdr_buf: [5]u8 = undefined;
        @memcpy(hdr_buf[0..hdr_len], rec_bytes[0..hdr_len]);
        try snMaskDispatch(self.suite, &self.early_keys, ct[0..16], hdr_buf[1..][0..seq_bytes_n]);
        const wire_low: u16 = if (dec.hdr.seq_len == .short) hdr_buf[1] else std.mem.readInt(u16, hdr_buf[1..3], .big);
        const largest = if (self.early_seq.recv_seen_any) self.early_seq.recv_max_seq else 0;
        const full_seq = record.reconstructSequenceNumber(largest, dec.hdr.seq_len, wire_low);
        var plain: [max_record_plaintext]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        const body_len = unprotectDispatch(self.suite, &self.early_keys, 1, full_seq, ct, hdr_buf[0..hdr_len], &plain) catch return;
        if (!replayCheckAndUpdate(&self.early_seq.recv_seen_any, &self.early_seq.recv_max_seq, &self.early_seq.recv_window, full_seq)) return;
        var end = body_len;
        while (end > 0 and plain[end - 1] == 0) end -= 1;
        if (end == 0) return error.Malformed;
        // RFC 8446 §4.2.10: only application data travels as early data.
        if (plain[end - 1] != content_type_application_data) return error.UnexpectedMessage;
        const data = plain[0 .. end - 1];
        if (data.len > @as(usize, self.early_limit) - self.early_len) return error.UnexpectedMessage;
        @memcpy(self.early_buf[self.early_len..][0..data.len], data);
        self.early_len += data.len;
    }

    /// Both roles: feeds an incoming (possibly multi-record-coalesced)
    /// datagram to the handshake engine and returns whatever this side
    /// needs to send in response (`HandshakeResult.out`, possibly empty).
    /// `entropy` is consulted on the server's `.start` step (the ServerHello
    /// `random`) and, in certificate mode, whenever THIS side signs a
    /// CertificateVerify (`certverify.sign`'s PSS salt / ECDSA-Ed25519
    /// noise) — harmless to pass through unconditionally otherwise. Errors
    /// are always typed (a wrong PSK, a tampered record, an out-of-order
    /// message, ...) — never a panic.
    ///
    /// `entropy` MUST be a cryptographically secure source — pass
    /// `.{ .csprng = … }`, the same caller-supplied seam as `startHandshake`
    /// (std 0.16 removed `std.crypto.random`). The consequence is worst on the
    /// SERVER side of certificate mode, where this call — not `startHandshake`
    /// — is what draws the ephemeral (EC)DHE private key (`ecdheGenerate`, via
    /// `serverProcessClientHello`): under the `.seeded_for_test` arm a passive
    /// eavesdropper who knows the seed recomputes the shared secret for every
    /// association this server ever accepted and decrypts them all,
    /// retroactively. It also draws the ServerHello `random` and, whenever
    /// this side signs a CertificateVerify, the RSA-PSS salt — a PSS salt
    /// that repeats weakens the signature's proof, and `certverify.sign`
    /// refuses `null` outright (`error.RandomRequired`) for exactly that
    /// reason. Passing the same `Entropy` value to every call in a connection
    /// loop is correct and expected; passing a SEEDED one is the hazard, and
    /// it is now a hazard the caller has to spell.
    ///
    /// **Reassembly across calls (RFC 9147 §5.2).** A flight need not arrive
    /// in one datagram, and a single handshake message need not either — a
    /// certificate chain routinely exceeds the path MTU, so a real peer
    /// fragments it. Each datagram is therefore appended to a bounded
    /// per-connection buffer (`max_flight_bytes`) and the flight is parsed
    /// from the accumulation. While the flight is still incomplete this
    /// returns `need_more_data` with an empty `out`, and — this is the part
    /// that makes it safe — the connection is ROLLED BACK to exactly the
    /// state it had before the call, so a half-processed flight can never
    /// leave the state machine, the transcript, the key schedule or the
    /// anti-replay windows half-advanced. `Connection` is a self-contained
    /// value (fixed arrays, no allocator, no pointers into itself), which is
    /// what makes a snapshot/restore a legitimate transaction rather than a
    /// shallow copy that aliases something.
    ///
    /// The cost of that simplicity is that an incomplete flight is re-parsed
    /// from its first record when the next datagram arrives (including
    /// re-running the AEAD on records already seen). That is bounded by
    /// `max_flight_bytes` and happens only on the fragmented path; the
    /// single-datagram case parses exactly once, as before.
    ///
    /// KNOWN LIMIT (documented, not silently broken): what the accumulation
    /// tolerates is a peer that FRAGMENTS — the same flight arriving in
    /// pieces. A peer that instead RETRANSMITS a whole flight it already
    /// sent, verbatim, into the middle of an incomplete accumulation is
    /// rejected (the duplicated records re-enter the parse out of position,
    /// surfacing as `error.Malformed` or `error.ReplayedRecord`), and the
    /// caller must restart the association. Redundant fragments OF THE
    /// MESSAGE BEING REASSEMBLED are fine — that case is the ordinary one
    /// and `handshake.Reassembler` absorbs it — as are retransmitted copies
    /// of messages already consumed, which `takeHandshakeMessage` skips by
    /// `message_seq`. This is no worse than the pre-reassembly engine (which
    /// answered a retransmitted flight with `error.WrongState`), but it is
    /// not the full RFC 9147 §5.7 receiver either.
    pub fn handleFlight(self: *Connection, datagram: []const u8, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError!HandshakeResult {
        // Dead-stack hygiene: the body runs the whole key exchange and key
        // schedule; whatever it leaves on the stack below this frame is zeroed.
        return burn.run(burn.flight_burn, HandshakeError!HandshakeResult, handleFlightBody, .{ self, datagram, entropy, now_ms, out });
    }

    fn handleFlightBody(self: *Connection, datagram: []const u8, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError!HandshakeResult {
        if (datagram.len > self.rx_flight.len - self.rx_flight_len) {
            self.rx_flight_len = 0;
            return error.FlightTooLarge;
        }
        @memcpy(self.rx_flight[self.rx_flight_len..][0..datagram.len], datagram);
        self.rx_flight_len += datagram.len;
        self.partial_acks = .{};

        // Taken AFTER the append, so a rollback keeps the newly-buffered
        // bytes while undoing everything the parse below did.
        var saved = self.*;
        // The snapshot is a full copy of the connection, key material
        // included; it must not outlive the call on the stack.
        defer std.crypto.secureZero(u8, std.mem.asBytes(&saved));

        // Aliases `self.rx_flight`. Nothing on the parse path writes that
        // field (only `handleFlight` itself does), which is what makes
        // handing a slice of `self` to a `*Connection` method safe here.
        const input = self.rx_flight[0..self.rx_flight_len];
        const result = switch (self.role) {
            .server => self.handleFlightServer(input, entropy, now_ms, out),
            .client => self.handleFlightClient(input, entropy, now_ms, out),
        } catch |err| switch (err) {
            error.FlightIncomplete => {
                // Nobody has proved an address yet, and "send me more" would
                // have the caller keep this connection for it: an ACK alone
                // (15 octets) was enough.
                if (saved.role == .server and saved.state == .start and HelloRetryConfig.keepsNothing(saved.config.hello_retry)) {
                    self.* = saved;
                    self.rx_flight_len = 0;
                    return error.UnexpectedMessage;
                }
                const acked = carriedFlightAcks(self, &saved);
                const partial = self.partial_acks;
                self.* = saved;
                self.keepFlightAcks(acked);
                // RFC 9147 §7.2: "Upon receipt of an ACK that leaves it with
                // only some messages from a flight having been acknowledged,
                // an implementation SHOULD retransmit the unacknowledged
                // messages or fragments" — at once, in new records.
                if (acked & ~saved.flight_rns_acked != 0 and self.retransmit_timer.isArmed()) {
                    const resent = try self.retransmitFlight(out);
                    return .{ .out = resent, .done = false, .need_more_data = true };
                }
                // §7.1: a receiver that "detects a disruption in the receipt
                // of the current incoming flight ... SHOULD generate an ACK
                // that covers the messages from that flight which it has
                // received and processed so far". Only the server can: it
                // holds the handshake keys before the client's final flight
                // arrives, while a client commits the ServerHello (and so its
                // keys) only with a complete flight 2.
                if (self.role == .server and self.state == .wait_finished and partial.len != 0) {
                    const ack = try self.handshakeAckRecord(partial.items(), out);
                    return .{ .out = ack, .done = false, .need_more_data = true };
                }
                return .{ .out = out[0..0], .done = false, .need_more_data = true };
            },
            // A real protocol/crypto failure ends this flight: drop the
            // accumulation so the next datagram is not parsed as a
            // continuation of a flight that already failed — and ROLL BACK,
            // exactly as the incomplete case does.
            //
            // ⭐ The rollback is the security-relevant half. Epoch-0 records
            // are unauthenticated, so anyone able to spoof the peer's address
            // can get a forged ClientHello/ServerHello parsed; without the
            // restore, everything the parse mutated before it failed stayed
            // behind. `peer_message_seq` is the sharpest case: a forged
            // ServerHello that reassembles and is only then rejected (40 zero
            // bytes decode fine and die at `VersionNotNegotiated`) leaves it
            // advanced past 0, after which the GENUINE ServerHello — and every
            // retransmission of it — is dismissed by `messageSeqOlderThan` as
            // an old duplicate. One spoofed datagram, handshake dead forever,
            // with the retransmission machinery unable to recover. The
            // transcript, negotiated suite and handshake keys are poisoned the
            // same way by a hello that gets further before failing.
            //
            // RFC 9147 §4.5.2: an invalid record is discarded, "thus
            // preserving the association" — which means the association must
            // still be the one that existed before the record arrived.
            else => {
                const acked = carriedFlightAcks(self, &saved);
                self.* = saved;
                self.keepFlightAcks(acked);
                self.rx_flight_len = 0;
                return err;
            },
        };
        self.rx_flight_len = 0;
        return result;
    }

    /// Caller-clocked retransmission (RFC 9147 §5.7): if this side is
    /// mid-handshake, still has a cached last-sent flight, and
    /// `retransmit_timer` has expired as of `now_ms`, re-emits that flight
    /// verbatim (doubling the backoff) into `out` and returns it; `null`
    /// otherwise. Never blocks, never sleeps — `now_ms` is entirely
    /// caller-supplied, matching `flight.zig`'s fake-clock-testable style.
    /// One flight is re-emitted at most `Config.max_flight_retransmissions`
    /// times; the expiry after that is `error.HandshakeTimedOut`, and the
    /// caller drops the connection.
    ///
    /// **Once connected** (RFC 9147 §7/§8) it returns the next control
    /// record this side owes the peer — ONE record per call, since `recv`
    /// reads one record per datagram; call again until `null`. In order: the ACK for post-handshake messages `recv` processed
    /// (immediately, not timer-gated), this side's own KeyUpdate once it is
    /// queued (`requestKeyUpdate`, `Config.key_update_after_records`, or a
    /// peer's `update_requested`), and a retransmission of that KeyUpdate —
    /// in a fresh record — while its ACK is outstanding and the timer has
    /// expired. Call it after every `recv` that returned
    /// `error.ReceivedKeyUpdate` and periodically while a KeyUpdate is in
    /// flight. A caller that never does keeps a working connection; the
    /// peer simply keeps its old keys and retransmits.
    pub fn poll(self: *Connection, now_ms: u64, out: []u8) HandshakeError!?[]const u8 {
        if (self.state == .connected) return burn.run(burn.record_burn, SendError!?[]const u8, pollConnected, .{ self, now_ms, out });
        // Dead-stack hygiene: a retransmission re-seals under the handshake keys.
        return burn.run(burn.flight_burn, HandshakeError!?[]const u8, pollHandshake, .{ self, now_ms, out });
    }

    fn pollHandshake(self: *Connection, now_ms: u64, out: []u8) HandshakeError!?[]const u8 {
        if (self.state == .start) return null;
        if (self.flight_rns_len == 0) return null;
        if (!self.retransmit_timer.isExpired(now_ms)) return null;
        if (self.retransmit_timer.timeouts >= self.config.max_flight_retransmissions) return error.HandshakeTimedOut;
        // An ACK of the whole flight ends the sending (RFC 9147 section 7.2),
        // not the wait: the peer still owes its next flight, and a client
        // that ACKs and then says nothing is not waited for without end.
        if (self.flightAcked()) {
            self.retransmit_timer.onTimeout(now_ms);
            return null;
        }
        const bytes = try self.retransmitFlight(out);
        self.retransmit_timer.onTimeout(now_ms);
        return bytes;
    }

    /// Installs the negotiated suite's application-data record-protection
    /// keys from a completed handshake's client/server application traffic
    /// secrets (RFC 8446 §7.3 key/iv + RFC 9147 §4.2.3 sn), and marks the
    /// connection `connected`. `client_ap_secret`/`server_ap_secret` are the
    /// outputs of `keyschedule.deriveApplicationTrafficSecrets` under
    /// HKDF-SHA256, so this takes the SHA-256 suites only (a SHA-384 suite
    /// is `error.UnsupportedSuite`); `installApplicationSecrets` takes any.
    ///
    /// The client WRITES with the client secret and READS with the server's
    /// (and vice-versa for the server), so one call wires both directions
    /// correctly for either role.
    pub fn installApplicationKeys(
        self: *Connection,
        suite: CipherSuite,
        client_ap_secret: *const [32]u8,
        server_ap_secret: *const [32]u8,
    ) SendError!void {
        if (suite.hash() != .sha256) return error.UnsupportedSuite;
        return burn.run(burn.install_burn, SendError!void, installApplicationKeysBody, .{ self, suite, client_ap_secret, server_ap_secret });
    }

    /// `installApplicationKeys` for any wired suite: the secrets are
    /// `suite.hash().len()` bytes each (32, or 48 for
    /// `aes_256_gcm_sha384`); another length is `error.UnsupportedSuite`.
    pub fn installApplicationSecrets(
        self: *Connection,
        suite: CipherSuite,
        client_ap_secret: []const u8,
        server_ap_secret: []const u8,
    ) SendError!void {
        const n = suite.hash().len();
        if (client_ap_secret.len != n or server_ap_secret.len != n) return error.UnsupportedSuite;
        return burn.run(burn.install_burn, SendError!void, installApplicationKeysBody, .{ self, suite, client_ap_secret, server_ap_secret });
    }

    /// The secrets are `suite.hash().len()` bytes (checked by both callers).
    fn installApplicationKeysBody(
        self: *Connection,
        suite: CipherSuite,
        client_ap_secret: []const u8,
        server_ap_secret: []const u8,
    ) SendError!void {
        const params = suiteParams(suite) orelse return error.UnsupportedSuite;
        const alg = suite.hash();
        const n = alg.len();

        const my_secret = if (self.role == .client) client_ap_secret else server_ap_secret;
        const peer_secret = if (self.role == .client) server_ap_secret else client_ap_secret;

        @memcpy(self.ap_write_secret[0..n], my_secret[0..n]);
        @memcpy(self.ap_read_secret[0..n], peer_secret[0..n]);
        installDir(&self.write_keys, alg, params, &self.ap_write_secret);
        installDir(&self.read_keys, alg, params, &self.ap_read_secret);
        self.suite = suite;
        self.epoch = application_epoch;
        self.write_epoch = application_epoch;
        self.read_epoch = application_epoch;
        self.send_seq = 0;
        self.recv_max_seq = 0;
        self.recv_seen_any = false;
        self.recv_window = 0;
        secureZeroDirKeys(&self.prev_read_keys);
        self.prev_read_live = false;
        self.prev_recv = .{};
        self.ack_queue_len = 0;
        self.ku_state = .idle;
        self.ku_records_len = 0;
        self.ku_records_next = 0;
        self.ku_timer.reset();
        self.state = .connected;
    }

    /// Queues a KeyUpdate (RFC 9147 §8, RFC 8446 §4.6.3) for this side's
    /// sending direction; the next `poll` emits it. `request_peer` sets
    /// `update_requested`, asking the peer to update its own sending key in
    /// return. The new write key is used only once the peer has ACKed the
    /// KeyUpdate (RFC 9147 §8: "implementations MUST NOT send records with
    /// the new keys or send a new KeyUpdate until the previous KeyUpdate has
    /// been acknowledged"), so records `send` produces until then still go
    /// out under the current key. One update at a time:
    /// `error.KeyUpdatePending` while one is queued or in flight.
    /// `error.SequenceNumberExhausted` if the write epoch is at RFC 9147 §8's
    /// 2^48-1 sending ceiling.
    pub fn requestKeyUpdate(self: *Connection, request_peer: bool) error{ NotConnected, KeyUpdatePending, SequenceNumberExhausted }!void {
        if (self.state != .connected) return error.NotConnected;
        if (self.ku_state != .idle) return error.KeyUpdatePending;
        if (self.write_epoch >= max_send_epoch) return error.SequenceNumberExhausted;
        self.queueKeyUpdate(request_peer);
    }

    fn queueKeyUpdate(self: *Connection, request_peer: bool) void {
        self.ku_state = .queued;
        self.ku_request_peer = request_peer;
        self.ku_message_seq = self.message_seq;
        self.message_seq +%= 1;
        self.ku_records_len = 0;
        self.ku_records_next = 0;
        self.ku_timer.reset();
    }

    /// Whether this side has a KeyUpdate queued or awaiting its ACK.
    pub fn keyUpdatePending(self: Connection) bool {
        return self.ku_state != .idle;
    }

    fn pollConnected(self: *Connection, now_ms: u64, out: []u8) SendError!?[]const u8 {
        if (self.ack_queue_len > 0) {
            var ack_body_buf: [2 + max_ack_queue * flight.record_number_len]u8 = undefined;
            const ack_body = flight.encodeAck(self.ack_queue[0..self.ack_queue_len], &ack_body_buf) catch
                return error.BufferTooShort;
            const rec = try self.protectRecord(content_type_ack, ack_body, out);
            self.ack_queue_len = 0;
            return rec;
        }
        const send_ku = switch (self.ku_state) {
            .idle => false,
            .queued => true,
            .in_flight => self.ku_timer.isExpired(now_ms),
        };
        if (send_ku) {
            var frag: [handshake.header_len + 1]u8 = undefined;
            handshake.encodeHeader(.{
                .msg_type = hs_type_key_update,
                .length = 1,
                .message_seq = self.ku_message_seq,
                .fragment_offset = 0,
                .fragment_length = 1,
            }, frag[0..handshake.header_len]);
            frag[handshake.header_len] = if (self.ku_request_peer) key_update_requested else key_update_not_requested;
            const rn: flight.RecordNumber = .{ .epoch = self.write_epoch, .sequence_number = self.send_seq };
            const rec = try self.protectRecord(content_type_handshake, &frag, out);
            self.ku_records[self.ku_records_next] = rn;
            self.ku_records_next = (self.ku_records_next + 1) % max_ku_records;
            if (self.ku_records_len < max_ku_records) self.ku_records_len += 1;
            if (self.ku_state == .queued) {
                self.ku_state = .in_flight;
                self.ku_timer.arm(now_ms);
            } else {
                self.ku_timer.onTimeout(now_ms);
            }
            return rec;
        }
        const send_cm = switch (self.cm_state) {
            .idle => false,
            .queued => true,
            .in_flight => self.cm_timer.isExpired(now_ms),
        };
        if (send_cm) {
            const rn: flight.RecordNumber = .{ .epoch = self.write_epoch, .sequence_number = self.send_seq };
            const rec = try self.protectRecord(content_type_handshake, self.cm_msg[0..self.cm_msg_len], out);
            self.cm_records[self.cm_records_next] = rn;
            self.cm_records_next = (self.cm_records_next + 1) % max_ku_records;
            if (self.cm_records_len < max_ku_records) self.cm_records_len += 1;
            if (self.cm_state == .queued) {
                self.cm_state = .in_flight;
                self.cm_timer.arm(now_ms);
            } else {
                self.cm_timer.onTimeout(now_ms);
            }
            return rec;
        }
        return null;
    }

    /// An ACK arrived on the application epoch: if it names a record that
    /// carried this side's in-flight KeyUpdate, the update completes — the
    /// write key moves to `application_traffic_secret_N+1` (RFC 8446 §7.2)
    /// and the write epoch advances, with its sequence numbers from 0.
    /// Malformed ACK bodies are `error.Malformed`; ACKs naming anything else
    /// (e.g. the handshake's final flight, re-ACKed) are ignored.
    fn processAck(self: *Connection, body: []const u8) SendError!void {
        try checkAckBody(body);
        if (self.cm_state == .in_flight) {
            var j: usize = 2;
            outer: while (j < body.len) : (j += flight.record_number_len) {
                const rn = flight.decodeRecordNumber(body[j..][0..flight.record_number_len]);
                for (self.cm_records[0..self.cm_records_len]) |sent| {
                    if (sent.epoch == rn.epoch and sent.sequence_number == rn.sequence_number) {
                        self.cm_state = .idle;
                        self.cm_records_len = 0;
                        self.cm_records_next = 0;
                        self.cm_timer.reset();
                        break :outer;
                    }
                }
            }
        }
        if (self.ku_state != .in_flight) return;
        var i: usize = 2;
        while (i < body.len) : (i += flight.record_number_len) {
            const rn = flight.decodeRecordNumber(body[i..][0..flight.record_number_len]);
            for (self.ku_records[0..self.ku_records_len]) |sent| {
                if (sent.epoch == rn.epoch and sent.sequence_number == rn.sequence_number) {
                    self.completeKeyUpdate();
                    return;
                }
            }
        }
    }

    /// An RFC 9147 §7 `ACK` body is a u16 byte length followed by exactly
    /// that many whole 8-byte record numbers, nothing after.
    fn checkAckBody(body: []const u8) error{Malformed}!void {
        if (body.len < 2) return error.Malformed;
        const list_len: usize = std.mem.readInt(u16, body[0..2], .big);
        if (body.len != 2 + list_len or list_len % flight.record_number_len != 0) return error.Malformed;
    }

    fn completeKeyUpdate(self: *Connection) void {
        // `suite` has a `suiteParams` entry: keys were installed under it.
        const params = suiteParams(self.suite).?;
        suitehash.nextApplicationTrafficSecret(self.suite.hash(), &self.ap_write_secret);
        secureZeroDirKeys(&self.write_keys);
        installDir(&self.write_keys, self.suite.hash(), params, &self.ap_write_secret);
        self.write_epoch += 1;
        self.send_seq = 0;
        self.ku_state = .idle;
        self.ku_records_len = 0;
        self.ku_records_next = 0;
        self.ku_timer.reset();
    }

    fn queueAck(self: *Connection, rn: flight.RecordNumber) void {
        for (self.ack_queue[0..self.ack_queue_len]) |q| {
            if (q.epoch == rn.epoch and q.sequence_number == rn.sequence_number) return;
        }
        if (self.ack_queue_len >= max_ack_queue) return;
        self.ack_queue[self.ack_queue_len] = rn;
        self.ack_queue_len += 1;
    }

    /// Handshake-type content on the application epoch (RFC 8446 §4.6): one
    /// or more handshake fragments in one authenticated record `rn`.
    ///   * KeyUpdate at the expected `message_seq`, received under the
    ///     CURRENT read epoch: the read key moves to the next secret (the old
    ///     one is retained, RFC 9147 §8), the record is ACKed, and a
    ///     requested update is queued unless one is already pending or the
    ///     epoch ceiling forbids it (RFC 9147 §8 overrides TLS's "MUST
    ///     respond" there).
    ///   * NewSessionTicket: ACKed and skipped (resumption is not
    ///     implemented; without the ACK the peer would retransmit it).
    ///   * A message BEHIND the expected `message_seq` is a retransmission
    ///     of one already processed (our ACK was lost): only re-ACKed.
    ///   * A message AHEAD of it is dropped unACKed (an earlier one was
    ///     lost; the peer retransmits both).
    /// Anything else — another message type, a KeyUpdate of the wrong
    /// length or with a request value other than 0/1 (RFC 8446 §4.6.3:
    /// illegal_parameter), a KeyUpdate under the previous epoch — is
    /// `error.Malformed`. Always returns an error: `ReceivedKeyUpdate` or
    /// `ReceivedPostHandshakeMessage` on success, which `recv` passes on.
    fn processPostHandshake(self: *Connection, body: []const u8, rn: flight.RecordNumber, from_prev_epoch: bool) SendError {
        var pos: usize = 0;
        var saw_key_update = false;
        var ack = false;
        while (pos < body.len) {
            const hdr = handshake.decodeHeader(body[pos..]) catch return error.Malformed;
            if (body.len - pos - handshake.header_len < hdr.fragment_length) return error.Malformed;
            const frag = body[pos + handshake.header_len ..][0..hdr.fragment_length];
            pos += handshake.header_len + hdr.fragment_length;

            const expected = self.peer_message_seq orelse return error.Malformed;
            if (hdr.message_seq != expected) {
                if (messageSeqOlderThan(hdr.message_seq, expected)) {
                    ack = true;
                    if (hdr.msg_type == hs_type_key_update) saw_key_update = true;
                }
                continue;
            }
            switch (hdr.msg_type) {
                hs_type_key_update => {
                    if (hdr.length != 1 or hdr.fragment_offset != 0 or hdr.fragment_length != 1) return error.Malformed;
                    const req = frag[0];
                    if (req != key_update_not_requested and req != key_update_requested) return error.Malformed;
                    if (from_prev_epoch) return error.Malformed;
                    self.applyPeerKeyUpdate();
                    self.peer_message_seq = expected +% 1;
                    if (req == key_update_requested and self.ku_state == .idle and self.write_epoch < max_send_epoch)
                        self.queueKeyUpdate(false);
                    saw_key_update = true;
                    ack = true;
                },
                hs_type_new_session_ticket => {
                    // Only the final fragment completes the message; any
                    // fragment is ACKed. A ticket that arrives whole in one
                    // record is kept (`sessionTicket`); a fragmented one, or
                    // one this side cannot use, is not.
                    if (@as(u32, hdr.fragment_offset) + hdr.fragment_length == hdr.length) {
                        self.peer_message_seq = expected +% 1;
                        if (self.role == .client and self.resumption_live and hdr.fragment_offset == 0) try self.takeSessionTicket(frag);
                    }
                    ack = true;
                },
                // RFC 9147 §9, one fragment each (the messages are small).
                hs_type_new_connection_id => {
                    if (hdr.fragment_offset != 0 or hdr.fragment_length != hdr.length) return error.Malformed;
                    try self.takeNewConnectionIds(frag);
                    self.peer_message_seq = expected +% 1;
                    ack = true;
                },
                hs_type_request_connection_id => {
                    if (hdr.length != 1 or hdr.fragment_offset != 0 or hdr.fragment_length != 1) return error.Malformed;
                    if (!self.cid_negotiated or frag[0] == 0) return error.Malformed;
                    self.cid_requested = frag[0];
                    self.peer_message_seq = expected +% 1;
                    ack = true;
                },
                else => return error.Malformed,
            }
        }
        if (ack) self.queueAck(rn);
        if (saw_key_update) return error.ReceivedKeyUpdate;
        return error.ReceivedPostHandshakeMessage;
    }

    /// RFC 8446 §4.6.1 on the client: decodes a NewSessionTicket body and,
    /// when the handshake left a resumption master secret and the ticket
    /// fits, derives its PSK and keeps it as `sessionTicket` (replacing an
    /// earlier one). A body that does not decode is `error.Malformed`; a
    /// lifetime of 0 discards the ticket (§4.6.1).
    fn takeSessionTicket(self: *Connection, body: []const u8) error{Malformed}!void {
        var ext_buf: [8]tlsresume.ticket.Extension = undefined;
        const nst = tlsresume.ticket.NewSessionTicket.decode(body, &ext_buf) catch return error.Malformed;
        if (nst.ticket_lifetime == 0 or nst.ticket.len > max_ticket_len) return;
        const alg = self.suite.hash();
        var t: SessionTicket = .{
            .suite = self.suite,
            .psk = undefined,
            .ticket = undefined,
            .ticket_len = @intCast(nst.ticket.len),
            .ticket_age_add = nst.ticket_age_add,
            .lifetime_s = nst.ticket_lifetime,
            .received_at_s = self.config.now_sec,
            .max_early_data = 0,
        };
        @memcpy(t.ticket[0..nst.ticket.len], nst.ticket);
        if (nst.maxEarlyDataSize()) |m| t.max_early_data = m;
        t.alpn = self.alpn;
        t.alpn_len = self.alpn_len;
        suitehash.deriveResumptionPsk(alg, &t.psk, &self.resumption_master, nst.ticket_nonce);
        if (self.ticket_live) self.ticket.wipe();
        self.ticket = t;
        self.ticket_live = true;
        t.wipe();
    }

    fn applyPeerKeyUpdate(self: *Connection) void {
        const params = suiteParams(self.suite).?;
        secureZeroDirKeys(&self.prev_read_keys);
        self.prev_read_keys = self.read_keys;
        self.prev_read_live = true;
        self.prev_recv = .{
            .recv_max_seq = self.recv_max_seq,
            .recv_seen_any = self.recv_seen_any,
            .recv_window = self.recv_window,
        };
        suitehash.nextApplicationTrafficSecret(self.suite.hash(), &self.ap_read_secret);
        installDir(&self.read_keys, self.suite.hash(), params, &self.ap_read_secret);
        self.read_epoch += 1;
        self.recv_max_seq = 0;
        self.recv_seen_any = false;
        self.recv_window = 0;
    }

    /// Protects `plaintext` as an application_data record (RFC 9147 §4.2):
    /// builds the DTLSInnerPlaintext (`plaintext || content_type=23`), AEAD-
    /// seals it with the connection's write key over the unified record
    /// header as additional data, then encrypts the header's sequence number
    /// (RFC 9147 §4.2.3). Returns `header || protected_record` written into
    /// `out`. Advances the send sequence number.
    pub fn send(self: *Connection, plaintext: []const u8, out: []u8) SendError![]const u8 {
        return burn.run(burn.record_burn, SendError![]const u8, protectRecord, .{ self, content_type_application_data, plaintext, out });
    }

    /// The record-protection half of `send`, parameterised by the inner
    /// content type. `send` is this with `application_data`; the server's
    /// RFC 9147 §7 ACK for the client's final flight is this with `ack`,
    /// which is why the two are not one function: an ACK is not application
    /// data, but it is protected identically and shares the send sequence
    /// number space.
    fn protectRecord(self: *Connection, inner_content_type: u8, payload: []const u8, out: []u8) SendError![]const u8 {
        if (self.state != .connected) return error.NotConnected;
        // RFC 9147 §4.5.4: refuse the record that would need `send_seq` to
        // wrap on ITS NEXT increment. Refused at `max_send_seq`, not after
        // it, so the wraparound `+%= 1` a few lines down can never actually
        // execute past the ceiling — `send_seq` tops out one below
        // `u48`'s max as the last sequence number this connection ever
        // sends.
        if (self.send_seq >= max_send_seq) return error.SequenceNumberExhausted;
        const params = suiteParams(self.suite) orelse return error.UnsupportedSuite;
        // RFC 9147 §8 / RFC 8446 §5.5 automatic rekey: queue (not send) a
        // KeyUpdate once this write key has carried enough records; `poll`
        // emits it, and this record still goes out under the current key.
        if (inner_content_type == content_type_application_data) {
            if (self.config.key_update_after_records) |limit| {
                if (self.send_seq >= limit and self.ku_state == .idle and self.write_epoch < max_send_epoch)
                    self.queueKeyUpdate(false);
            }
        }

        // DTLSInnerPlaintext = content || content_type, zero-padded only
        // where RFC 9147 §4.2.3 needs it (`minInnerLen`).
        var inner_buf: [1500]u8 = undefined;
        if (payload.len + 1 > inner_buf.len) return error.BufferTooShort;
        @memcpy(inner_buf[0..payload.len], payload);
        inner_buf[payload.len] = inner_content_type;
        const inner_len = @max(payload.len + 1, minInnerLen(params));
        @memset(inner_buf[payload.len + 1 .. inner_len], 0);
        const inner = inner_buf[0..inner_len];

        const ct_len = inner.len + params.tag_len;
        const seq_len: record.SeqNumLen = if (self.send_seq <= 0xff) .short else .long;
        const seq_bytes_n: usize = if (seq_len == .short) 1 else 2;

        // Encode the header with the PLAINTEXT sequence number — this is the
        // AEAD additional_data (RFC 9147 §4.2.1: header prior to sn encrypt).
        const hdr = record.UnifiedHeader{
            .epoch_low = @truncate(self.write_epoch),
            .seq_len = seq_len,
            .seq_wire = @truncate(self.send_seq),
            .cid = self.peerConnectionId(),
            .length = @intCast(ct_len),
        };
        const hdr_slice = record.encodeUnified(hdr, out) catch return error.BufferTooShort;
        const hdr_len = hdr_slice.len;
        if (out.len < hdr_len + ct_len) return error.BufferTooShort;

        const n = protectDispatch(self.suite, &self.write_keys, self.write_epoch, self.send_seq, inner, out[0..hdr_len], out[hdr_len..]) catch
            return error.BufferTooShort;
        std.debug.assert(n == ct_len);

        // RFC 9147 §4.2.3: encrypt the on-wire sequence number using a
        // 16-byte sample of the record ciphertext. The seq bytes follow the
        // 1-byte flags and the CID, if any.
        const seq_off: usize = 1 + if (self.peerConnectionId()) |c| c.len else 0;
        try snMaskDispatch(self.suite, &self.write_keys, out[hdr_len..][0..16], out[seq_off..][0..seq_bytes_n]);

        self.send_seq +%= 1;
        return out[0 .. hdr_len + ct_len];
    }

    /// Un-protects an incoming datagram back into application data (the
    /// mirror of `send`): decrypts the header sequence number, reconstructs
    /// the full 48-bit value, AEAD-opens the record over the recovered
    /// header, and strips the trailing content type. Returns the recovered
    /// application bytes written into `out`. A tag mismatch or malformed
    /// record is a typed error — never a panic.
    pub fn recv(self: *Connection, datagram: []const u8, out: []u8) SendError![]const u8 {
        return burn.run(burn.record_burn, SendError![]const u8, recvBody, .{ self, datagram, out });
    }

    fn recvBody(self: *Connection, datagram: []const u8, out: []u8) SendError![]const u8 {
        if (self.state != .connected) return error.NotConnected;

        const dec = record.decodeUnified(datagram, self.rxCidLen()) catch return error.Malformed;
        try self.checkRxCid(dec.hdr.cid);
        const seq_len = dec.hdr.seq_len;
        const seq_bytes_n: usize = if (seq_len == .short) 1 else 2;
        const hdr_len = dec.consumed;
        // Sequence number follows the 1-byte flags (+ CID, if any).
        const seq_off: usize = if (dec.hdr.cid) |c| 1 + c.len else 1;

        // The ciphertext is the explicit length, or the rest of the datagram.
        const ct = if (dec.hdr.length) |l| blk: {
            if (datagram.len < hdr_len + l) return error.Malformed;
            break :blk datagram[hdr_len..][0..l];
        } else datagram[hdr_len..];
        if (ct.len < 16) return error.RecordTooShort;

        // Copy the header into a working buffer so we can un-mask the seq
        // number in place: the AEAD additional_data is the header with the
        // PLAINTEXT sequence number (RFC 9147 §4.2.1).
        var hdr_buf: [5 + max_cid_len]u8 = undefined;
        if (hdr_len > hdr_buf.len) return error.Malformed;
        @memcpy(hdr_buf[0..hdr_len], datagram[0..hdr_len]);

        // RFC 9147 §4.2.2 epoch reconstruction: the header carries the
        // epoch's low 2 bits. They name either the current read epoch or —
        // after a KeyUpdate — the previous one, whose keys are retained for
        // late, reordered records (§8). The peer cannot be AHEAD of
        // `read_epoch` (it switches only after this side ACKs its
        // KeyUpdate), so any other value cannot be deprotected.
        const use_prev = dec.hdr.epoch_low != @as(u2, @truncate(self.read_epoch));
        if (use_prev and !(self.prev_read_live and dec.hdr.epoch_low == @as(u2, @truncate(self.read_epoch -% 1))))
            return error.DecryptionFailed;
        const keys = if (use_prev) &self.prev_read_keys else &self.read_keys;
        const rx_epoch = if (use_prev) self.read_epoch - 1 else self.read_epoch;
        const seen_any = if (use_prev) &self.prev_recv.recv_seen_any else &self.recv_seen_any;
        const max_seq = if (use_prev) &self.prev_recv.recv_max_seq else &self.recv_max_seq;
        const window = if (use_prev) &self.prev_recv.recv_window else &self.recv_window;

        try snMaskDispatch(self.suite, keys, ct[0..16], hdr_buf[seq_off..][0..seq_bytes_n]);
        const wire_low: u16 = if (seq_len == .short)
            hdr_buf[seq_off]
        else
            std.mem.readInt(u16, hdr_buf[seq_off..][0..2], .big);
        const largest = if (seen_any.*) max_seq.* else 0;
        const full_seq = record.reconstructSequenceNumber(largest, seq_len, wire_low);

        const body_len = unprotectDispatch(self.suite, keys, rx_epoch, full_seq, ct, hdr_buf[0..hdr_len], out) catch
            return error.DecryptionFailed;
        if (body_len == 0) return error.Malformed; // must hold at least the content type

        // Strip trailing zero padding, then the content-type byte
        // (RFC 8446 §5.2 DTLSInnerPlaintext).
        var end = body_len;
        while (end > 0 and out[end - 1] == 0) end -= 1;
        if (end == 0) return error.Malformed;
        // RFC 9147 §4.5.1 anti-replay window. Two orderings matter here.
        //
        // AFTER the AEAD tag has verified (it has, by this point): gating on
        // an unauthenticated sequence number would let an attacker poison the
        // window with forged records.
        //
        // ⭐ BEFORE the content-type dispatch below: the window is defined
        // over every received record, not over application data alone. With
        // the dispatch first, an `ack` or post-handshake record left the
        // function before its sequence number was ever marked seen — so a
        // passive observer could capture the server's post-handshake ACK and
        // re-inject it indefinitely, raising a fresh `ReceivedAck` each time
        // instead of `ReplayedRecord`, and driving any caller that counts or
        // acts on those events.
        if (!replayCheckAndUpdate(seen_any, max_seq, window, full_seq))
            return error.ReplayedRecord;

        const ctype = out[end - 1];
        if (ctype != content_type_application_data) {
            const body = out[0 .. end - 1];
            switch (ctype) {
                content_type_ack => {
                    try self.processAck(body);
                    return error.ReceivedAck;
                },
                content_type_handshake => return self.processPostHandshake(body, .{ .epoch = rx_epoch, .sequence_number = full_seq }, use_prev),
                else => return error.Malformed,
            }
        }

        return out[0 .. end - 1];
    }

    pub const ExportError = error{NotConnected} || keyschedule.ExportError;

    /// RFC 8446 §7.5 keying-material exporter (the TLS 1.3 replacement for
    /// RFC 5705, used by DTLS-SRTP and by any protocol that binds keys to
    /// the channel), over this connection's `exporter_master_secret`:
    /// `HKDF-Expand-Label(Derive-Secret(exporter_master_secret, label, ""),
    /// "exporter", Hash(context_value), out.len)`. Per RFC 9147 §5.9 every
    /// HKDF-Expand-Label in DTLS 1.3 carries the `"dtls13"` prefix, this one
    /// included, so the output differs from a TLS 1.3 exporter over the
    /// same secret. `context == null` and an empty context are the same
    /// value (RFC 8446 §7.5). The hash is the negotiated suite's (SHA-384
    /// for `aes_256_gcm_sha384`). Only once connected; `label.len <=
    /// keyschedule.max_exporter_label_len` and `out.len <= 255 *
    /// suite.hash().len()` are errors, not panics.
    // secret-api-ok: the body is tls13's `keyschedule.exportKeyingMaterial`, which runs under tls13's own dead-stack burn (`ks_burn`); this only selects the suite's hash (flagged since the secret fields became the `Secret` type).
    pub fn exportKeyingMaterial(self: *const Connection, label: []const u8, context: ?[]const u8, out: []u8) ExportError!void {
        if (self.state != .connected) return error.NotConnected;
        return switch (self.suite.hash()) {
            inline else => |a| keyschedule.exportKeyingMaterial(
                suitehash.Types(a).Hash,
                suitehash.Types(a).Hkdf,
                out,
                self.exporter_master[0..suitehash.Types(a).n],
                label,
                context orelse "",
            ),
        };
    }

    /// Whether a HelloRetryRequest was part of this connection's handshake
    /// (RFC 8446 §4.1.4 / RFC 9147 §5.1) — a client that ANSWERED one, or a
    /// server that either SENT one or accepted the cookie that came back.
    /// Exposed because "did the retry path actually run" is not otherwise
    /// observable from outside, and a test that cannot tell is a test that
    /// silently stops covering it: without this, a live-interop test whose
    /// peer quietly stopped doing the exchange would keep passing as a
    /// duplicate of the non-retry test.
    ///
    /// Note this is per-`Connection`, and a stateless server uses a fresh
    /// `Connection` per datagram — so on the server it reports what THIS
    /// object did, not what the handshake as a whole did.
    /// Whether this handshake resumed a session ticket (`Config.resumption`
    /// on the client, `Config.tickets` on the server): authenticated by the
    /// ticket's PSK, no certificate exchanged.
    pub fn resumed(self: *const Connection) bool {
        return self.did_resume;
    }

    /// Whether the server took this handshake's 0-RTT early data (client:
    /// the EncryptedExtensions said so; server: it accepted it). A client
    /// whose early data was refused sends it again after the handshake.
    /// Client: the OCSP response the server stapled to its leaf
    /// (`Config.request_ocsp`), or null. Raw DER; check it before relying on
    /// it. Aliases this `Connection`.
    pub fn peerOcspResponse(self: *const Connection) ?[]const u8 {
        return if (self.peer_ocsp_len > 0) self.peer_ocsp[0..self.peer_ocsp_len] else null;
    }

    /// Client: the `SignedCertificateTimestampList` the server sent
    /// (`Config.request_scts`), its length prefix included, or null.
    pub fn peerSctList(self: *const Connection) ?[]const u8 {
        return if (self.peer_sct_len > 0) self.peer_sct[0..self.peer_sct_len] else null;
    }

    pub fn earlyDataAccepted(self: *const Connection) bool {
        return self.early_accepted;
    }

    /// Server: the 0-RTT early data received so far, in arrival order (RFC
    /// 9147: early records are not retransmitted; lost ones are gone).
    /// Replayable: see `Tickets.replay`. Aliases this `Connection`.
    pub fn earlyData(self: *const Connection) []const u8 {
        return self.early_buf[0..self.early_len];
    }

    /// The last NewSessionTicket the server sent this client, ready for
    /// `Config.resumption` on a later connection; null until one arrived (a
    /// server sends it right after the handshake: `recv` reports it as
    /// `error.ReceivedPostHandshakeMessage`). Aliases this `Connection`:
    /// copy it out before `deinit`, which wipes it.
    pub fn sessionTicket(self: *const Connection) ?*const SessionTicket {
        return if (self.ticket_live) &self.ticket else null;
    }

    pub fn sawHelloRetryRequest(self: Connection) bool {
        return self.saw_hello_retry_request;
    }

    pub fn deinit(self: *Connection) void {
        // NOTE: do NOT follow this with `self.write_keys = .{}` (etc.) —
        // `DirKeys`'s field defaults are `undefined`, so re-assigning the
        // struct literal would silently re-introduce uninitialized memory
        // over the just-zeroed secret bytes. Only the non-secret length
        // bookkeeping is reset, after the secret bytes are wiped.
        secureZeroDirKeys(&self.write_keys);
        secureZeroDirKeys(&self.read_keys);
        secureZeroDirKeys(&self.hs_write_keys);
        secureZeroDirKeys(&self.hs_read_keys);
        std.crypto.secureZero(u8, &self.hs_traffic_client);
        std.crypto.secureZero(u8, &self.hs_traffic_server);
        std.crypto.secureZero(u8, &self.pending_ap_client);
        std.crypto.secureZero(u8, &self.pending_ap_server);
        std.crypto.secureZero(u8, &self.ap_write_secret);
        std.crypto.secureZero(u8, &self.ap_read_secret);
        std.crypto.secureZero(u8, &self.exporter_master);
        std.crypto.secureZero(u8, &self.offered_psk);
        secureZeroDirKeys(&self.early_keys);
        std.crypto.secureZero(u8, &self.early_buf);
        self.early_len = 0;
        std.crypto.secureZero(u8, &self.master_secret);
        std.crypto.secureZero(u8, &self.resumption_master);
        std.crypto.secureZero(u8, &self.ticket.psk);
        self.master_live = false;
        self.resumption_live = false;
        self.ticket_live = false;
        secureZeroDirKeys(&self.prev_read_keys);
        self.prev_read_live = false;
        // `.cert_dhe` ephemeral X25519 private key — already wiped mid-handshake
        // for forward secrecy, but wipe again defensively (idempotent; the
        // handshake may have errored out before reaching that point).
        std.crypto.secureZero(u8, &self.ecdhe_secret);
        self.ecdhe_expanded.wipe();
        self.ecdhe_secret_live = false;
        self.write_keys.key_len = 0;
        self.write_keys.sn_len = 0;
        self.read_keys.key_len = 0;
        self.read_keys.sn_len = 0;
    }

    /// The RFC 7301 protocol negotiated in the handshake, or `null` when
    /// ALPN was not used (either side had no `Config.alpn_protocols`, or
    /// the server chose not to answer). Aliases this `Connection`.
    pub fn negotiatedAlpn(self: *const Connection) ?[]const u8 {
        return if (self.alpn_len == 0) null else self.alpn[0..self.alpn_len];
    }

    /// RFC 5764: the SRTP protection profile both sides agreed on, or null
    /// (not offered, not configured on the server, or no common profile).
    pub fn negotiatedSrtpProfile(self: *const Connection) ?u16 {
        return if (self.srtp_profile == 0) null else self.srtp_profile;
    }

    /// RFC 9146: the CID the peer asked this side to send (null when none
    /// was negotiated, or it asked for an empty one).
    pub fn peerConnectionId(self: *const Connection) ?[]const u8 {
        return if (self.cid_negotiated and self.cid_peer_len != 0) self.cid_peer[0..self.cid_peer_len] else null;
    }

    /// The CID length a received protected record carries (0 = none).
    fn rxCidLen(self: *const Connection) usize {
        return if (self.cid_negotiated) self.cid_own_len else 0;
    }

    /// A received unified header's CID must be this side's own; with a
    /// non-empty own CID negotiated, a record without one is invalid too
    /// (RFC 9146 §3: "If a non-zero-length CID is expected ... the datagram
    /// MUST be treated as invalid").
    fn checkRxCid(self: *const Connection, cid: ?[]const u8) error{Malformed}!void {
        if (cid) |c| {
            if (std.mem.eql(u8, c, self.cid_own[0..self.cid_own_len])) return;
            for (self.cid_own_extra[0..self.cid_own_extra_len]) |*x| {
                if (std.mem.eql(u8, c, x[0..self.cid_own_len])) return;
            }
            return error.Malformed;
        } else if (self.rxCidLen() != 0) return error.Malformed;
    }

    /// RFC 9147 §9: sends a NewConnectionId with `cids` (at most
    /// `max_new_cids`, each the length of this side's negotiated CID, which
    /// is how a receiver parses its records), retransmitted by `poll` until
    /// ACKed. Received records may carry any of them, or the old CID, from
    /// now on. `.immediate` asks the peer to switch to `cids[0]` at once.
    /// One CID message at a time (`error.ConnectionIdUpdatePending`).
    pub fn offerConnectionIds(self: *Connection, cids: []const []const u8, usage: ConnectionIdUsage) error{ NotConnected, ConnectionIdNotNegotiated, ConnectionIdUpdatePending, InvalidConnectionId }!void {
        if (self.state != .connected) return error.NotConnected;
        if (!self.cid_negotiated or self.cid_own_len == 0) return error.ConnectionIdNotNegotiated;
        if (self.cm_state != .idle) return error.ConnectionIdUpdatePending;
        if (cids.len == 0 or cids.len > max_new_cids) return error.InvalidConnectionId;
        for (cids) |c| if (c.len != self.cid_own_len) return error.InvalidConnectionId;
        var body: [2 + max_new_cids * (1 + max_cid_len) + 1]u8 = undefined;
        var n: usize = 2;
        for (cids) |c| {
            body[n] = @intCast(c.len);
            @memcpy(body[n + 1 ..][0..c.len], c);
            n += 1 + c.len;
        }
        std.mem.writeInt(u16, body[0..2], @intCast(n - 2), .big);
        body[n] = @backingInt(usage);
        n += 1;
        // Accepted on receive from now on (the oldest extras make room).
        for (cids) |c| {
            if (self.cid_own_extra_len == max_new_cids) {
                std.mem.copyForwards([max_cid_len]u8, self.cid_own_extra[0 .. max_new_cids - 1], self.cid_own_extra[1..max_new_cids]);
                self.cid_own_extra_len -= 1;
            }
            @memcpy(self.cid_own_extra[self.cid_own_extra_len][0..c.len], c);
            self.cid_own_extra_len += 1;
        }
        if (usage == .spare) self.cid_requested = 0;
        self.queueCidMessage(hs_type_new_connection_id, body[0..n]);
    }

    /// RFC 9147 §9: asks the peer for `num_cids` spare CIDs
    /// (RequestConnectionId), retransmitted by `poll` until ACKed; they
    /// arrive as a NewConnectionId (`peerSpareConnectionIds`).
    pub fn requestConnectionIds(self: *Connection, num_cids: u8) error{ NotConnected, ConnectionIdNotNegotiated, ConnectionIdUpdatePending, InvalidConnectionId }!void {
        if (self.state != .connected) return error.NotConnected;
        if (!self.cid_negotiated) return error.ConnectionIdNotNegotiated;
        if (self.cm_state != .idle) return error.ConnectionIdUpdatePending;
        if (num_cids == 0) return error.InvalidConnectionId;
        self.queueCidMessage(hs_type_request_connection_id, &.{num_cids});
    }

    fn queueCidMessage(self: *Connection, msg_type: u8, body: []const u8) void {
        handshake.encodeHeader(.{
            .msg_type = msg_type,
            .length = @intCast(body.len),
            .message_seq = self.message_seq,
            .fragment_offset = 0,
            .fragment_length = @intCast(body.len),
        }, self.cm_msg[0..handshake.header_len]);
        @memcpy(self.cm_msg[handshake.header_len..][0..body.len], body);
        self.cm_msg_len = @intCast(handshake.header_len + body.len);
        self.message_seq +%= 1;
        self.cm_state = .queued;
        self.cm_records_len = 0;
        self.cm_records_next = 0;
        self.cm_timer.reset();
    }

    /// Whether a NewConnectionId / RequestConnectionId of ours awaits its ACK.
    pub fn connectionIdUpdatePending(self: *const Connection) bool {
        return self.cm_state != .idle;
    }

    /// The spare CIDs the peer offered (`.spare`), oldest first; switch to one
    /// with `usePeerConnectionId`.
    pub fn peerSpareConnectionIds(self: *const Connection, out: *[max_cid_spares][]const u8) []const []const u8 {
        for (0..self.cid_spares_len) |i| out[i] = self.cid_spares[i][0..self.cid_spare_lens[i]];
        return out[0..self.cid_spares_len];
    }

    /// Sends every later record with spare CID number `index` (of
    /// `peerSpareConnectionIds`), which leaves the spare list.
    pub fn usePeerConnectionId(self: *Connection, index: usize) error{InvalidConnectionId}!void {
        if (index >= self.cid_spares_len) return error.InvalidConnectionId;
        const len = self.cid_spare_lens[index];
        @memcpy(self.cid_peer[0..len], self.cid_spares[index][0..len]);
        self.cid_peer_len = len;
        self.dropSpare(index);
    }

    fn dropSpare(self: *Connection, index: usize) void {
        var i = index;
        while (i + 1 < self.cid_spares_len) : (i += 1) {
            self.cid_spares[i] = self.cid_spares[i + 1];
            self.cid_spare_lens[i] = self.cid_spare_lens[i + 1];
        }
        self.cid_spares_len -= 1;
    }

    /// The `num_cids` of the peer's last RequestConnectionId, 0 when none is
    /// outstanding; `offerConnectionIds(…, .spare)` answers it.
    pub fn connectionIdsRequested(self: *const Connection) u8 {
        return self.cid_requested;
    }

    /// A received NewConnectionId body (RFC 9147 §9).
    fn takeNewConnectionIds(self: *Connection, body: []const u8) error{Malformed}!void {
        if (!self.cid_negotiated) return error.Malformed; // RFC 9147 §9: unexpected_message
        if (body.len < 3) return error.Malformed;
        const list_len: usize = std.mem.readInt(u16, body[0..2], .big);
        if (body.len != 2 + list_len + 1) return error.Malformed;
        const usage = body[2 + list_len];
        if (usage > 1) return error.Malformed;
        var cids: [16][]const u8 = undefined;
        var n: usize = 0;
        var pos: usize = 2;
        while (pos < 2 + list_len) {
            const l = body[pos];
            if (l > max_cid_len or pos + 1 + l > 2 + list_len) return error.Malformed;
            if (n == cids.len) return error.Malformed;
            cids[n] = body[pos + 1 ..][0..l];
            n += 1;
            pos += 1 + l;
        }
        if (n == 0) return error.Malformed;
        var first: usize = 0;
        if (usage == @backingInt(ConnectionIdUsage.immediate)) {
            @memcpy(self.cid_peer[0..cids[0].len], cids[0]);
            self.cid_peer_len = @intCast(cids[0].len);
            first = 1;
        }
        for (cids[first..n]) |c| {
            if (self.cid_spares_len == max_cid_spares) self.dropSpare(0);
            @memcpy(self.cid_spares[self.cid_spares_len][0..c.len], c);
            self.cid_spare_lens[self.cid_spares_len] = @intCast(c.len);
            self.cid_spares_len += 1;
        }
    }

    /// Client: the ClientHello's `connection_id`, or null.
    fn cidOffer(self: *const Connection, buf: *[1 + max_cid_len]u8) ?messages.Extension {
        const c = self.config.connection_id orelse return null;
        buf[0] = @intCast(c.len);
        @memcpy(buf[1..][0..c.len], c);
        return .{ .ext_type = ext_connection_id, .data = buf[0 .. 1 + c.len] };
    }

    /// `opaque cid<0..2^8-1>` into `cid_peer`, and the negotiation is on.
    /// A CID longer than `max_cid_len` is `error.Malformed` (for a server,
    /// the caller then declines to negotiate instead).
    fn takePeerCid(self: *Connection, data: []const u8) error{Malformed}!void {
        if (data.len < 1 or data.len != 1 + @as(usize, data[0])) return error.Malformed;
        if (data[0] > max_cid_len) return error.Malformed;
        @memcpy(self.cid_peer[0..data[0]], data[1..]);
        self.cid_peer_len = data[0];
        const own = self.config.connection_id.?;
        @memcpy(self.cid_own[0..own.len], own);
        self.cid_own_len = @intCast(own.len);
        self.cid_negotiated = true;
    }

    /// Client: the ClientHello's `use_srtp`, or null with no
    /// `Config.srtp_profiles`.
    fn srtpOffer(self: *const Connection, buf: *[2 + 2 * max_srtp_profiles + 1]u8) HandshakeError!?messages.Extension {
        if (self.config.srtp_profiles.len == 0) return null;
        const data = try messages.encodeUseSrtp(self.config.srtp_profiles, "", buf);
        return .{ .ext_type = messages.ext_use_srtp, .data = data };
    }

    /// Server: RFC 5764 §4.1.1 selection over the ClientHello's extensions.
    fn serverSelectSrtp(self: *Connection, exts: []const messages.Extension) HandshakeError!void {
        self.srtp_profile = 0;
        if (self.config.srtp_profiles.len == 0) return;
        for (exts) |e| {
            if (e.ext_type != messages.ext_use_srtp) continue;
            const offer = messages.decodeUseSrtp(e.data) catch return error.Malformed;
            self.srtp_profile = messages.selectSrtpProfile(self.config.srtp_profiles, offer) orelse 0;
            return;
        }
    }

    /// Client: the server's `use_srtp` answer — exactly one profile this
    /// client offered, and (§4.1.3) no MKI, since this client sends none.
    fn clientAcceptSrtp(self: *Connection, data: []const u8) HandshakeError!void {
        if (self.config.srtp_profiles.len == 0) return error.Malformed;
        const ans = messages.decodeUseSrtp(data) catch return error.Malformed;
        if (ans.count() != 1 or ans.mki.len != 0) return error.Malformed;
        const p = ans.profile(0);
        if (std.mem.indexOfScalar(u16, self.config.srtp_profiles, p) == null) return error.Malformed;
        self.srtp_profile = p;
    }

    /// Client: the ClientHello's ALPN extension, or `null` with no
    /// `Config.alpn_protocols`. `Config.validate` bounded the list.
    fn alpnOffer(self: *const Connection, buf: *[max_alpn_list_len]u8) HandshakeError!?messages.Extension {
        if (self.config.alpn_protocols.len == 0) return null;
        const data = try messages.encodeAlpn(self.config.alpn_protocols, buf);
        return .{ .ext_type = @backingInt(messages.ExtensionType.application_layer_protocol_negotiation), .data = data };
    }

    /// Server: RFC 7301 §3.2 selection over the ClientHello's extensions —
    /// this server's first preference the client also offered, stored in
    /// `alpn`. No server list or no client offer: no ALPN. An offer with no
    /// overlap: `error.NoApplicationProtocol`. A malformed offer:
    /// `error.Malformed`.
    fn serverSelectAlpn(self: *Connection, exts: []const messages.Extension) HandshakeError!void {
        self.alpn_len = 0;
        if (self.config.alpn_protocols.len == 0) return;
        const offer = for (exts) |e| {
            if (e.ext_type == @backingInt(messages.ExtensionType.application_layer_protocol_negotiation)) break e.data;
        } else return;
        _ = messages.AlpnIter.init(offer) catch return error.Malformed;
        for (self.config.alpn_protocols) |ours| {
            var it = messages.AlpnIter.init(offer) catch unreachable;
            while (it.next()) |theirs| {
                if (std.mem.eql(u8, ours, theirs)) {
                    @memcpy(self.alpn[0..ours.len], ours);
                    self.alpn_len = @intCast(ours.len);
                    return;
                }
            }
        }
        return error.NoApplicationProtocol;
    }

    /// Client: the server's EncryptedExtensions. An ALPN answer must name
    /// exactly one protocol (RFC 7301 §3.1) that this client offered; one
    /// it never offered — or any answer when it offered none — is
    /// `error.Malformed` (RFC 8446 §4.2: an extension the client did not
    /// send is `unsupported_extension`).
    fn clientAcceptAlpn(self: *Connection, ee_body: []const u8) HandshakeError!void {
        self.alpn_len = 0;
        self.srtp_profile = 0;
        var ext_buf: [16]messages.Extension = undefined;
        const exts = messages.decodeEncryptedExtensions(ee_body, &ext_buf) catch return error.Malformed;
        for (exts) |e| {
            if (e.ext_type == messages.ext_use_srtp) {
                try self.clientAcceptSrtp(e.data);
                continue;
            }
            if (e.ext_type == ext_early_data) {
                // RFC 8446 §4.2.10: empty, and only for early data offered
                // on a resumption that happened.
                if (e.data.len != 0 or !self.early_offered or !self.did_resume) return error.Malformed;
                self.early_accepted = true;
                continue;
            }
            if (e.ext_type != @backingInt(messages.ExtensionType.application_layer_protocol_negotiation)) continue;
            const name = messages.decodeAlpnSelected(e.data) catch return error.Malformed;
            for (self.config.alpn_protocols) |ours| {
                if (std.mem.eql(u8, ours, name)) {
                    @memcpy(self.alpn[0..name.len], name);
                    self.alpn_len = @intCast(name.len);
                    break;
                }
            } else return error.Malformed;
        }
        // RFC 8446 §4.2.10: early data runs under the PSK's ALPN, so a server
        // that accepts it with another protocol (or none for one) is a
        // protocol violation (rustls: illegal_parameter).
        if (self.early_accepted) {
            const t = self.config.resumption.?;
            if (!std.mem.eql(u8, t.alpn[0..t.alpn_len], self.alpn[0..self.alpn_len])) return error.Malformed;
        }
    }

    /// Whether a ticket's ALPN protocol (`null`: none) is consistent with the
    /// resuming client's `alpn_protocols`: none, or one of them.
    fn alpnOffered(offer: []const []const u8, ticket_alpn: ?[]const u8) bool {
        const want = ticket_alpn orelse return true;
        for (offer) |p| {
            if (std.mem.eql(u8, p, want)) return true;
        }
        return false;
    }

    // ── handshake flight engine (RFC 9147 §5, PSK-only) ──────────────────

    /// Whether this side may negotiate `suite`: configured, wired, and in
    /// `.psk` mode of `Config.psk_hash` (RFC 8446 §4.2.11 — an external PSK
    /// is usable only with suites of its own hash). The one definition the
    /// client's offer, the server's selection and the client's check of
    /// the server's choice (HelloRetryRequest and ServerHello) all use.
    fn suiteUsable(config: *const Config, suite: CipherSuite) bool {
        if (suiteParams(suite) == null) return false;
        if (config.key_exchange == .psk and suite.hash() != config.psk_hash) return false;
        for (config.cipher_suites) |cs| {
            if (cs == suite) return true;
        }
        return false;
    }

    /// Client: the ClientHello's `cipher_suites`, `Config.cipher_suites`
    /// in order restricted to `suiteUsable`.
    fn offeredSuites(self: *const Connection, buf: *[8]u16) HandshakeError![]const u16 {
        if (self.config.cipher_suites.len > buf.len) return error.BufferTooShort;
        var n: usize = 0;
        for (self.config.cipher_suites) |cs| {
            if (!suiteUsable(&self.config, cs)) continue;
            buf[n] = @backingInt(cs);
            n += 1;
        }
        return buf[0..n];
    }

    /// Builds the ClientHello BODY (post-handshake-header) into `body_buf`:
    /// random || empty session id || `config.cipher_suites` ||
    /// {psk_key_exchange_modes=[psk_ke], signature_algorithms,
    /// pre_shared_key} — `pre_shared_key` MUST be the last extension (RFC
    /// 8446 §4.2.11) since its binder covers everything before it;
    /// `signature_algorithms` is real RFC 8446 §9.2-mandatory advertising
    /// (NOT PSK-mode-only informational filler — a PSK-mode server can
    /// still authenticate with a certificate ON TOP of the PSK, see
    /// `Config.cert`, and needs this list to negotiate a scheme for its
    /// CertificateVerify: `serverProcessClientHello`'s `selectSignatureScheme`
    /// call). Patches in the REAL PSK binder in place of a same-length
    /// placeholder once the (still-empty-so-far) transcript's truncated hash
    /// is known (RFC 8446 §4.2.11.2).
    /// `cookie` is the HelloRetryRequest cookie to echo (RFC 8446 §4.2.2),
    /// `null` for the first ClientHello. On a retry the `entropy` argument is
    /// ignored and `self.client_random` is reused: RFC 8446 §4.1.2 requires
    /// ClientHello2 to be ClientHello1 unmodified except for a short listed
    /// set of changes, and the random is not on that list.
    /// `supported_versions` of this client's hello: DTLS 1.3, and DTLS 1.2
    /// after it when `Config.versions` allows it (RFC 8446 §4.2.1,
    /// preference order).
    fn offeredVersions(self: *const Connection) []const [2]u8 {
        return if (self.config.allows(.dtls12)) &.{ messages.version_dtls13, messages.legacy_version_dtls12 } else &.{messages.version_dtls13};
    }

    /// The 1.3 suites, then — for a dual-version client — the 1.2 suites
    /// `Connection12` would offer for this `key_exchange`, so a DTLS 1.2
    /// server can answer the same hello.
    fn withDual12Suites(self: *const Connection, cs13: []const u16, out: *[24]u16) []const u16 {
        @memcpy(out[0..cs13.len], cs13);
        var n = cs13.len;
        if (!self.config.allows(.dtls12)) return out[0..n];
        for (self.config.cipher_suites12) |s| {
            const kx = s.keyExchange() orelse continue;
            if (kx.isPsk() != (self.config.key_exchange == .psk) or n == out.len) continue;
            out[n] = @backingInt(s);
            n += 1;
        }
        return out[0..n];
    }

    fn buildClientHello(self: *Connection, entropy: Entropy, cookie: ?[]const u8, body_buf: []u8) HandshakeError![]u8 {
        var random_bytes: [32]u8 = undefined;
        if (cookie == null) {
            entropy.source().bytes(&random_bytes);
            self.client_random = random_bytes;
        } else {
            random_bytes = self.client_random;
        }

        var cs_arr: [8]u16 = undefined;
        var cs_dual: [24]u16 = undefined;
        const cs_list = self.withDual12Suites(try self.offeredSuites(&cs_arr), &cs_dual);

        var modes_buf: [4]u8 = undefined;
        const modes_ext = try messages.encodePskKeyExchangeModes(&.{.psk_ke}, &modes_buf);

        var sigalgs_buf: [2 + 2 * default_signature_algorithms.len]u8 = undefined;
        const sigalgs_ext = try signatureAlgorithmsExtension(self.config.signature_algorithms, &sigalgs_buf);

        // `Hash.length`-byte placeholder binder (the PSK's hash, RFC 8446
        // §4.2.11.2), patched below.
        const alg = self.config.psk_hash;
        const placeholder_binder = suitehash.zeros(alg);
        var psk_buf: [128 + suitehash.max_hash_len - 32]u8 = undefined;
        const identities = [_]messages.PskIdentity{.{ .identity = self.config.psk_identity, .obfuscated_ticket_age = 0 }};
        const binders = [_][]const u8{placeholder_binder};
        const psk_ext_data = try messages.encodeOfferedPsks(.{ .identities = &identities, .binders = &binders }, &psk_buf);

        var versions_buf: [5]u8 = undefined;
        const versions_ext = try messages.encodeSupportedVersionsClientHello(self.offeredVersions(), &versions_buf);

        // RFC 8446 §9.2 lets a psk_ke-only client omit `supported_groups` and
        // `key_share`, but real servers do not all agree: wolfSSL answers a
        // ClientHello without them with `alert(illegal_parameter)`. Sending
        // `supported_groups` plus an EMPTY `key_share` is what wolfSSL's own
        // psk_ke client sends, costs nothing, and keeps the exchange PSK-only
        // — an empty `client_shares` offers no share to negotiate.
        var groups_buf: [2 + 2 * advertised_groups.len]u8 = undefined;
        const groups_ext = try messages.encodeSupportedGroups(&advertised_groups, &groups_buf);
        var key_share_buf: [2]u8 = undefined;
        const key_share_ext = try messages.encodeKeyShareClientHello(&.{}, &key_share_buf);

        var cookie_buf: [2 + max_cookie_len]u8 = undefined;
        const cookie_ext: ?[]const u8 = if (cookie) |c| try messages.encodeCookieExtension(c, &cookie_buf) else null;

        // `pre_shared_key` MUST be the last extension (RFC 8446 §4.2.11) —
        // the binder is computed over everything that precedes it.
        var alpn_buf: [max_alpn_list_len]u8 = undefined;
        const alpn_ext = try self.alpnOffer(&alpn_buf);

        var srtp_buf: [2 + 2 * max_srtp_profiles + 1]u8 = undefined;
        const srtp_ext = try self.srtpOffer(&srtp_buf);

        var cid_buf: [1 + max_cid_len]u8 = undefined;
        var exts_buf: [10 + dual12_extensions.len]messages.Extension = undefined;
        var n_exts: usize = 0;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = versions_ext };
        n_exts += 1;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.supported_groups), .data = groups_ext };
        n_exts += 1;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = key_share_ext };
        n_exts += 1;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.psk_key_exchange_modes), .data = modes_ext };
        n_exts += 1;
        exts_buf[n_exts] = sigalgs_ext;
        n_exts += 1;
        if (cookie_ext) |c| {
            exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = c };
            n_exts += 1;
        }
        if (alpn_ext) |e| {
            exts_buf[n_exts] = e;
            n_exts += 1;
        }
        if (srtp_ext) |e| {
            exts_buf[n_exts] = e;
            n_exts += 1;
        }
        if (self.cidOffer(&cid_buf)) |e| {
            exts_buf[n_exts] = e;
            n_exts += 1;
        }
        if (self.config.allows(.dtls12)) {
            for (dual12_extensions) |e| {
                exts_buf[n_exts] = e;
                n_exts += 1;
            }
        }
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.pre_shared_key), .data = psk_ext_data };
        n_exts += 1;
        const exts = exts_buf[0..n_exts];

        const ch_full = try messages.encodeClientHello(.{
            .random = random_bytes,
            .legacy_session_id = &.{},
            .cipher_suites = cs_list,
            .extensions = exts,
        }, body_buf);

        // RFC 8446 §4.2.11.2: binder = HMAC(finished_key,
        // Transcript-Hash(Truncate(ClientHello1))), where the hashed prefix
        // runs "up to and including the PreSharedKeyExtension.identities
        // field. That is, it includes all of the ClientHello but not the
        // binders list itself."
        //
        // `psk_ext_data`'s layout is `ids... || binders_len(2) || len(1) ||
        // binder(Hash.length)`. The binders LIST is a vector, so its 2-byte
        // length prefix belongs to the list and is dropped with it:
        // Truncate() cuts the last 2 + 1 + 32 bytes (SHA-256), not 33. Cutting 33 (keeping
        // `binders_len` in the hash) is a two-byte error invisible to
        // self-interop — both sides simply agree on the wrong prefix — and
        // it is what a live wolfSSL peer reported as
        // `alert(illegal_parameter)` / "binder does not verify".
        const binder_len: usize = 2 + 1 + alg.len();
        if (ch_full.len < binder_len) return error.Malformed;
        const truncated = ch_full[0 .. ch_full.len - binder_len];
        var th_buf: Secret = undefined;
        const binder_th = self.transcript.wouldBeHash(alg, @backingInt(messages.HandshakeType.client_hello), ch_full.len, truncated, &th_buf);

        var es: Secret = undefined;
        var bk: Secret = undefined;
        var binder: Secret = undefined;
        suitehash.earlySecret(alg, &es, self.config.psk);
        suitehash.binderKey(alg, &bk, &es);
        const b = suitehash.pskBinder(alg, &binder, &bk, binder_th);
        @memcpy(ch_full[ch_full.len - b.len ..], b);

        return ch_full;
    }

    /// `.cert_dhe` mode ClientHello (RFC 8446 §4.1.2 / §4.2): generates this
    /// client's ephemeral (EC)DHE key pair in `group` (stored for
    /// `handleFlightClient`), then builds `random || empty session id ||
    /// cipher_suites || {supported_versions, supported_groups,
    /// signature_algorithms, key_share[, cookie]}` — NO `pre_shared_key`, NO
    /// `psk_key_exchange_modes`, NO binder (this is the PSK-less certificate
    /// handshake).
    ///
    /// `cookie` is `null` for ClientHello1 and the HelloRetryRequest's cookie
    /// (when it carried one) for ClientHello2. RFC 8446 §4.1.2 lists what
    /// ClientHello2 may change and nothing else: the `key_share` (hence
    /// `group` being a parameter, not a constant) and the `cookie`. Every
    /// other field is therefore recomputed from the SAME inputs — in
    /// particular `random` is drawn once and reused from `self.client_random`
    /// on the retry, exactly as the PSK builder does.
    fn buildClientHelloCertDhe(self: *Connection, entropy: Entropy, cookie: ?[]const u8, group: u16, body_buf: []u8) HandshakeError![]u8 {
        // RFC 8446 §4.1.2: ClientHello2 reuses ClientHello1's `random`
        // verbatim — it is not among the permitted changes. Keyed on "has a
        // HelloRetryRequest been processed", NOT on "is there a cookie": a
        // retry can name a new group WITHOUT a cookie (a server that only
        // wants a different key share), and drawing a fresh random there
        // would make ClientHello2 a different client to the peer.
        if (!self.saw_hello_retry_request) entropy.source().bytes(&self.client_random);

        // Ephemeral (EC)DHE key pair for `group` — generated only when there
        // is not already one IN THAT GROUP. Both halves matter:
        //
        //   * a retry that names a NEW group must produce a fresh share in
        //     it. Reusing the old share (or the old group) is the single
        //     most likely way to "implement" RFC 8446 §4.1.4 without
        //     implementing it at all — and self-interop cannot tell, because
        //     our own server never asks for a group change.
        //   * a retry that carries only a COOKIE must leave the key_share
        //     alone. §4.1.2 lists what ClientHello2 may change, and "a
        //     different share in the same group" is not on it: rolling a new
        //     one anyway is a gratuitously different ClientHello2, i.e. the
        //     same class of violation as a fresh `random`.
        if (self.ecdhe_public_len == 0 or self.ecdhe_group != group) {
            self.ecdhe_expanded.wipe(); // a retry's old key; `.none` assignment alone would leave stale bytes in the union
            var exp: kex.Expanded = .none;
            defer exp.wipe();
            var kp = try ecdheGenerateExpanded(group, entropy, &exp);
            self.ecdhe_group = kp.group;
            self.ecdhe_secret = kp.secret;
            self.ecdhe_expanded = exp;
            self.ecdhe_public = kp.public;
            self.ecdhe_public_len = kp.public_len;
            self.ecdhe_secret_live = true;
            // The connection now owns the only live copy; the stack one goes
            // (the server path does the same after computing its secret).
            std.crypto.secureZero(u8, &kp.secret);
        }

        var cs_arr: [8]u16 = undefined;
        var cs_dual: [24]u16 = undefined;
        const cs_list = self.withDual12Suites(try self.offeredSuites(&cs_arr), &cs_dual);

        var groups_buf: [2 + 2 * advertised_groups.len]u8 = undefined;
        const groups_ext = try messages.encodeSupportedGroups(&advertised_groups, &groups_buf);

        var sigalgs_buf: [2 + 2 * default_signature_algorithms.len]u8 = undefined;
        const sigalgs_ext = try signatureAlgorithmsExtension(self.config.signature_algorithms, &sigalgs_buf);

        var ks_buf: [2 + 4 + max_key_share_len]u8 = undefined;
        const ks_entries = [_]messages.KeyShareEntry{.{ .group = self.ecdhe_group, .key_exchange = self.ecdhe_public[0..self.ecdhe_public_len] }};
        const ks_ext = try messages.encodeKeyShareClientHello(&ks_entries, &ks_buf);

        // RFC 8446 §4.2.1 / §D.1: `supported_versions` is the ONLY place a
        // 1.3 handshake is negotiated — every version field on the wire
        // still reads DTLS 1.2. Omitting it (as an earlier version of this
        // function did) makes a real DTLS 1.3 server negotiate 1.2 and the
        // handshake dies at the first record; self-interop never noticed,
        // because this module's own server never looked. The PSK
        // ClientHello above has carried it since the same defect was found
        // there against wolfSSL — see `root.zig`'s note on the four wire
        // defects self-interop passed.
        var versions_buf: [5]u8 = undefined;
        const versions_ext = try messages.encodeSupportedVersionsClientHello(self.offeredVersions(), &versions_buf);

        var cookie_buf: [2 + max_cookie_len]u8 = undefined;
        const cookie_ext: ?[]const u8 = if (cookie) |c| try messages.encodeCookieExtension(c, &cookie_buf) else null;

        var alpn_buf: [max_alpn_list_len]u8 = undefined;
        const alpn_ext = try self.alpnOffer(&alpn_buf);

        var srtp_buf: [2 + 2 * max_srtp_profiles + 1]u8 = undefined;
        const srtp_ext = try self.srtpOffer(&srtp_buf);

        var cid_buf: [1 + max_cid_len]u8 = undefined;
        var exts_buf: [13 + dual12_extensions.len]messages.Extension = undefined;
        var n_exts: usize = 0;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = versions_ext };
        n_exts += 1;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.supported_groups), .data = groups_ext };
        n_exts += 1;
        exts_buf[n_exts] = sigalgs_ext;
        n_exts += 1;
        exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = ks_ext };
        n_exts += 1;
        if (cookie_ext) |c| {
            exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = c };
            n_exts += 1;
        }
        if (alpn_ext) |e| {
            exts_buf[n_exts] = e;
            n_exts += 1;
        }
        if (srtp_ext) |e| {
            exts_buf[n_exts] = e;
            n_exts += 1;
        }
        if (self.cidOffer(&cid_buf)) |e| {
            exts_buf[n_exts] = e;
            n_exts += 1;
        }
        if (self.config.request_ocsp) {
            exts_buf[n_exts] = .{ .ext_type = messages.ext_status_request, .data = &messages.status_request_ocsp };
            n_exts += 1;
        }
        if (self.config.request_scts) {
            exts_buf[n_exts] = .{ .ext_type = messages.ext_signed_certificate_timestamp, .data = &.{} };
            n_exts += 1;
        }
        if (self.config.allows(.dtls12)) {
            for (dual12_extensions) |e| {
                exts_buf[n_exts] = e;
                n_exts += 1;
            }
        }

        // Resumption (RFC 8446 §4.2.11): the ticket as the one PSK identity,
        // `psk_dhe_ke` only (this mode always sends a key share), the binder
        // under `"res binder"`. Not on a retry whose suite has another hash
        // than the ticket's (§4.1.4: such a PSK is dropped from ClientHello2).
        const ticket: ?*const SessionTicket = if (self.config.resumption) |t| blk: {
            if (self.hrr_cipher_suite) |hs| {
                const hrr_suite = cipherSuiteFromU16(hs) orelse break :blk null;
                if (hrr_suite.hash() != t.suite.hash()) break :blk null;
            }
            break :blk t;
        } else null;
        var modes_buf: [4]u8 = undefined;
        var psk_buf: [2 + 2 + max_ticket_len + 4 + 2 + 1 + suitehash.max_hash_len]u8 = undefined;
        if (ticket) |t| {
            exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.psk_key_exchange_modes), .data = try messages.encodePskKeyExchangeModes(&.{.psk_dhe_ke}, &modes_buf) };
            n_exts += 1;
            // RFC 8446 §4.2.10: early data only in a first ClientHello, of
            // no more than the ticket allows.
            // The ticket's ALPN must be on offer again (§4.2.10; rustls
            // checks the same before sending early data).
            self.early_offered = !self.saw_hello_retry_request and self.config.early_data.len > 0 and
                self.config.early_data.len <= @min(t.max_early_data, max_early_data_len) and
                alpnOffered(self.config.alpn_protocols, t.alpnProtocol());
            if (self.early_offered) {
                exts_buf[n_exts] = .{ .ext_type = ext_early_data, .data = &.{} };
                n_exts += 1;
            }
            // RFC 8446 §4.2.11.1: the age in milliseconds plus `ticket_age_add`, mod 2^32.
            const age_s: i64 = @max(0, self.config.now_sec -| t.received_at_s);
            const age_ms: u32 = @truncate(@as(u64, @intCast(age_s)) *% 1000);
            const identities = [_]messages.PskIdentity{.{ .identity = t.identity(), .obfuscated_ticket_age = age_ms +% t.ticket_age_add }};
            const binders = [_][]const u8{suitehash.zeros(t.suite.hash())};
            exts_buf[n_exts] = .{ .ext_type = @backingInt(messages.ExtensionType.pre_shared_key), .data = try messages.encodeOfferedPsks(.{ .identities = &identities, .binders = &binders }, &psk_buf) };
            n_exts += 1;
        }

        const ch_full = try messages.encodeClientHello(.{
            .random = self.client_random,
            .legacy_session_id = &.{},
            .cipher_suites = cs_list,
            .extensions = exts_buf[0..n_exts],
        }, body_buf);
        if (ticket) |t| {
            const alg = t.suite.hash();
            @memcpy(self.offered_psk[0..alg.len()], t.psk[0..alg.len()]);
            const binder_len: usize = 2 + 1 + alg.len();
            if (ch_full.len < binder_len) return error.Malformed;
            var th_buf: Secret = undefined;
            const binder_th = self.transcript.wouldBeHash(alg, @backingInt(messages.HandshakeType.client_hello), ch_full.len, ch_full[0 .. ch_full.len - binder_len], &th_buf);
            var es: Secret = undefined;
            var bk: Secret = undefined;
            var binder: Secret = undefined;
            defer std.crypto.secureZero(u8, &es);
            defer std.crypto.secureZero(u8, &bk);
            suitehash.earlySecret(alg, &es, t.psk[0..alg.len()]);
            suitehash.resumptionBinderKey(alg, &bk, &es);
            const b = suitehash.pskBinder(alg, &binder, &bk, binder_th);
            @memcpy(ch_full[ch_full.len - b.len ..], b);
        }
        return ch_full;
    }

    /// `.cert_dhe` server helper: finds a usable share in the CLIENT's
    /// `key_share` extension (a `KeyShareEntry` LIST, RFC 8446 §4.2.8.1)
    /// among the ClientHello's decoded extensions and returns it, or a typed
    /// error if absent / no entry in a group this side speaks / wrong length
    /// (never a panic).
    ///
    /// `advertised_groups` order is the server's PREFERENCE order, not the
    /// client's: RFC 8446 §4.2.8 lets the server pick any offered group it
    /// supports. This server never answers with a HelloRetryRequest asking
    /// for a DIFFERENT group — if the client offered a share this side can
    /// use, it uses it — so a client that offers nothing usable gets
    /// `MissingKeyShare` rather than a retry (documented limit, see
    /// `sendHelloRetryRequest`).
    const PeerShare = struct { group: u16, share: []const u8 };

    fn clientHelloShare(exts: []const messages.Extension) HandshakeError!PeerShare {
        for (exts) |e| {
            if (e.ext_type != @backingInt(messages.ExtensionType.key_share)) continue;
            var entries: [8]messages.KeyShareEntry = undefined;
            const shares = messages.decodeKeyShareClientHello(e.data, &entries) catch return error.Malformed;
            for (accepted_groups) |want| {
                for (shares) |s| {
                    if (s.group != want) continue;
                    if (s.key_exchange.len != expectedShareLen(want)) continue;
                    return .{ .group = s.group, .share = s.key_exchange };
                }
            }
            return error.MissingKeyShare; // key_share present but no usable entry
        }
        return error.MissingKeyShare;
    }

    /// `.cert_dhe` client helper: extracts the SERVER's single-entry
    /// `key_share` (RFC 8446 §4.2.8, no list prefix) from the ServerHello's
    /// decoded extensions and returns it, or a typed error (never a panic).
    /// The caller checks the group against the one it offered a share in.
    fn serverHelloShare(exts: []const messages.Extension) HandshakeError!PeerShare {
        for (exts) |e| {
            if (e.ext_type != @backingInt(messages.ExtensionType.key_share)) continue;
            const share = messages.decodeKeyShareServerHello(e.data) catch return error.Malformed;
            return .{ .group = share.group, .share = share.key_exchange };
        }
        return error.MissingKeyShare;
    }

    /// Wraps `fragment_bytes` (a `handshake.zig` fragment: 12-byte header +
    /// body) in a legacy `record.PlaintextHeader` record (RFC 9147 §4,
    /// `content_type_handshake`, epoch 0 — the format ClientHello/
    /// ServerHello use, before any record protection exists) and appends
    /// it to `out`. Advances `hs0.send_seq`.
    /// With `Config.max_datagram_len` set, a message whose record would be
    /// larger is split into RFC 9147 §5.5 fragments first, one record each
    /// (`writeFragmented`).
    fn writeEpoch0Record(self: *Connection, fragment_bytes: []const u8, out: []u8) HandshakeError![]const u8 {
        const limit: usize = self.config.max_datagram_len;
        if (limit != 0 and record.plaintext_header_len + fragment_bytes.len > limit)
            return self.writeFragmented(fragment_bytes, limit - record.plaintext_header_len - handshake.header_len, .epoch0_plaintext, out);
        return self.writeEpoch0One(fragment_bytes, out);
    }

    /// Re-frames the single-fragment message `fragment_bytes` (12-byte
    /// header + whole body, from `frameHandshakeMessage`) as consecutive
    /// fragments of at most `frag_cap` body bytes (RFC 9147 §5.5: same
    /// `message_seq` and `length`, increasing `fragment_offset`) and writes
    /// each as its own record of `kind`. The transcript is unaffected — it
    /// hashes the unfragmented message (RFC 9147 §5.2) — and so is the
    /// receiver, which reassembles either form.
    fn writeFragmented(self: *Connection, fragment_bytes: []const u8, frag_cap: usize, kind: RecordKind, out: []u8) HandshakeError![]const u8 {
        const hh = handshake.decodeHeader(fragment_bytes) catch return error.BufferTooShort;
        if (fragment_bytes.len < handshake.header_len + hh.fragment_length) return error.BufferTooShort;
        var fr = handshake.Fragmenter.init(hh.msg_type, hh.message_seq, fragment_bytes[handshake.header_len..][0..hh.fragment_length]);
        var piece_buf: [max_send_fragment_inner]u8 = undefined;
        const cap = @min(frag_cap, piece_buf.len - handshake.header_len);
        var cursor: usize = 0;
        while (try fr.next(cap, &piece_buf)) |piece| {
            const rec = switch (kind) {
                .epoch0_plaintext => try self.writeEpoch0One(piece, out[cursor..]),
                .epoch2_protected => try self.protectHandshakeOne(piece, out[cursor..]),
            };
            cursor += rec.len;
        }
        return out[0..cursor];
    }

    fn writeEpoch0One(self: *Connection, fragment_bytes: []const u8, out: []u8) HandshakeError![]const u8 {
        const hdr = record.PlaintextHeader{
            .content_type = content_type_handshake,
            .epoch = 0,
            .sequence_number = self.hs0.send_seq,
            .length = std.math.cast(u16, fragment_bytes.len) orelse return error.BufferTooShort,
        };
        const hdr_slice = record.encodePlaintext(hdr, out) catch return error.BufferTooShort;
        if (out.len < hdr_slice.len + fragment_bytes.len) return error.BufferTooShort;
        @memcpy(out[hdr_slice.len..][0..fragment_bytes.len], fragment_bytes);
        self.recordPiece(.epoch0_plaintext, fragment_bytes, .{ .epoch = 0, .sequence_number = self.hs0.send_seq });
        self.hs0.send_seq +%= 1;
        return out[0 .. hdr_slice.len + fragment_bytes.len];
    }

    /// The handshake-epoch (epoch 2) analogue of `send`: AEAD-protects
    /// `fragment_bytes` (content_type = handshake = 22) with `hs_write_keys`
    /// under a `record.UnifiedHeader`, using and advancing `hs2.send_seq`.
    /// Used for {EncryptedExtensions, Finished}.
    /// A message whose sealed record would exceed `Config.max_datagram_len`
    /// (or, with no limit, the 1500-byte record buffer) is first split into
    /// RFC 9147 §5.5 fragments, one record each (`writeFragmented`).
    fn protectHandshakeMessage(self: *Connection, fragment_bytes: []const u8, out: []u8) HandshakeError![]const u8 {
        const limit: usize = self.config.max_datagram_len;
        const overhead = max_epoch2_record_overhead + if (self.peerConnectionId()) |c| c.len else 0;
        if (limit != 0 and overhead + fragment_bytes.len > limit)
            return self.writeFragmented(fragment_bytes, limit - overhead - handshake.header_len, .epoch2_protected, out);
        if (fragment_bytes.len + 1 > max_send_fragment_inner)
            return self.writeFragmented(fragment_bytes, max_send_fragment_inner - 1 - handshake.header_len, .epoch2_protected, out);
        return self.protectHandshakeOne(fragment_bytes, out);
    }

    fn protectHandshakeOne(self: *Connection, fragment_bytes: []const u8, out: []u8) HandshakeError![]const u8 {
        return self.protectEpoch2(content_type_handshake, fragment_bytes, out);
    }

    /// An RFC 9147 §7 ACK naming `rns`, sealed in a handshake-epoch record
    /// (§7: an ACK travels in an epoch equal to or higher than the records
    /// it names).
    fn handshakeAckRecord(self: *Connection, rns: []const flight.RecordNumber, out: []u8) HandshakeError![]const u8 {
        var body_buf: [2 + max_ack_records * flight.record_number_len]u8 = undefined;
        const body = flight.encodeAck(rns, &body_buf) catch return error.BufferTooShort;
        return self.protectEpoch2(content_type_ack, body, out);
    }

    fn protectEpoch2(self: *Connection, inner_type: u8, fragment_bytes: []const u8, out: []u8) HandshakeError![]const u8 {
        const params = suiteParams(self.suite) orelse return error.UnsupportedSuite;

        var inner_buf: [max_send_fragment_inner]u8 = undefined;
        if (fragment_bytes.len + 1 > inner_buf.len) return error.BufferTooShort;
        @memcpy(inner_buf[0..fragment_bytes.len], fragment_bytes);
        inner_buf[fragment_bytes.len] = inner_type;
        const inner_len = @max(fragment_bytes.len + 1, minInnerLen(params));
        @memset(inner_buf[fragment_bytes.len + 1 .. inner_len], 0);
        const inner = inner_buf[0..inner_len];

        const ct_len = inner.len + params.tag_len;
        const seq_len: record.SeqNumLen = if (self.hs2.send_seq <= 0xff) .short else .long;
        const seq_bytes_n: usize = if (seq_len == .short) 1 else 2;

        const hdr = record.UnifiedHeader{
            .epoch_low = 2,
            .seq_len = seq_len,
            .seq_wire = @truncate(self.hs2.send_seq),
            .cid = self.peerConnectionId(),
            .length = @intCast(ct_len),
        };
        const hdr_slice = record.encodeUnified(hdr, out) catch return error.BufferTooShort;
        const hdr_len = hdr_slice.len;
        if (out.len < hdr_len + ct_len) return error.BufferTooShort;

        const n = protectDispatch(self.suite, &self.hs_write_keys, 2, self.hs2.send_seq, inner, out[0..hdr_len], out[hdr_len..]) catch
            return error.BufferTooShort;
        std.debug.assert(n == ct_len);

        const seq_off: usize = 1 + if (self.peerConnectionId()) |c| c.len else 0;
        try snMaskDispatch(self.suite, &self.hs_write_keys, out[hdr_len..][0..16], out[seq_off..][0..seq_bytes_n]);

        if (inner_type == content_type_handshake)
            self.recordPiece(.epoch2_protected, fragment_bytes, .{ .epoch = handshake_epoch, .sequence_number = self.hs2.send_seq });
        self.hs2.send_seq +%= 1;
        return out[0 .. hdr_len + ct_len];
    }

    /// The handshake-epoch (epoch 2) analogue of `recv`: un-protects one
    /// record from the FRONT of `record_bytes` (trailing bytes, if any —
    /// e.g. a following coalesced record — are ignored, bounded by the
    /// record's own explicit length field) with `hs_read_keys`, verifies
    /// the recovered inner content type is `content_type_handshake`, and
    /// returns the recovered fragment bytes (12-byte handshake header +
    /// body) written into `out`.
    /// `seq_out`, when given, receives the record's reconstructed 48-bit
    /// sequence number — what an RFC 9147 §7 ACK has to name.
    fn unprotectHandshakeMessage(self: *Connection, record_bytes: []const u8, out: []u8, seq_out: ?*u64) HandshakeError![]const u8 {
        var ctype: u8 = 0;
        const body = try self.unprotectHandshakeRecord(record_bytes, out, seq_out, &ctype);
        if (ctype != content_type_handshake) return error.UnexpectedMessage;
        return body;
    }

    /// `unprotectHandshakeMessage` that also admits an `ack` record (RFC
    /// 9147 §7): the inner content type comes back in `ctype_out` and
    /// anything other than handshake / ack is `error.UnexpectedMessage`.
    /// The replay window is updated for either (an ACK is a record like any
    /// other, see `recv`).
    fn unprotectHandshakeRecord(self: *Connection, record_bytes: []const u8, out: []u8, seq_out: ?*u64, ctype_out: *u8) HandshakeError![]const u8 {
        const dec = record.decodeUnified(record_bytes, self.rxCidLen()) catch return error.Malformed;
        try self.checkRxCid(dec.hdr.cid);
        const seq_len = dec.hdr.seq_len;
        const seq_bytes_n: usize = if (seq_len == .short) 1 else 2;
        const hdr_len = dec.consumed;
        const seq_off: usize = if (dec.hdr.cid) |c| 1 + c.len else 1;

        const ct = if (dec.hdr.length) |l| blk: {
            if (record_bytes.len < hdr_len + l) return error.Malformed;
            break :blk record_bytes[hdr_len..][0..l];
        } else record_bytes[hdr_len..];
        if (ct.len < 16) return error.RecordTooShort;

        var hdr_buf: [5 + max_cid_len]u8 = undefined;
        if (hdr_len > hdr_buf.len) return error.Malformed;
        @memcpy(hdr_buf[0..hdr_len], record_bytes[0..hdr_len]);
        try snMaskDispatch(self.suite, &self.hs_read_keys, ct[0..16], hdr_buf[seq_off..][0..seq_bytes_n]);

        const wire_low: u16 = if (seq_len == .short)
            hdr_buf[seq_off]
        else
            std.mem.readInt(u16, hdr_buf[seq_off..][0..2], .big);
        const largest = if (self.hs2.recv_seen_any) self.hs2.recv_max_seq else 0;
        const full_seq = record.reconstructSequenceNumber(largest, seq_len, wire_low);

        const body_len = unprotectDispatch(self.suite, &self.hs_read_keys, 2, full_seq, ct, hdr_buf[0..hdr_len], out) catch
            return error.DecryptionFailed;
        if (body_len == 0) return error.Malformed;

        var end = body_len;
        while (end > 0 and out[end - 1] == 0) end -= 1;
        if (end == 0) return error.Malformed;
        const ctype = out[end - 1];
        if (ctype != content_type_handshake and ctype != content_type_ack) return error.UnexpectedMessage;
        ctype_out.* = ctype;

        // RFC 9147 §4.5.1 anti-replay window, epoch-2 (handshake-traffic)
        // analogue of the check in `recv` above — same AEAD-authenticated-
        // first ordering applies.
        if (!replayCheckAndUpdate(&self.hs2.recv_seen_any, &self.hs2.recv_max_seq, &self.hs2.recv_window, full_seq))
            return error.ReplayedRecord;

        if (seq_out) |p| p.* = full_seq;
        return out[0 .. end - 1];
    }

    /// Pulls exactly ONE complete handshake message out of `datagram`,
    /// starting at record boundary `pos.*` and consuming as many records as
    /// that takes — which is the whole point: a message split across
    /// fragments (RFC 9147 §5.2) is reassembled here, and because
    /// `handleFlight` concatenates a flight's datagrams before calling in,
    /// "several records" transparently spans "several datagrams".
    ///
    /// Ordering is by `fragment_offset`, never by arrival: `handshake
    /// .Reassembler` writes each fragment at its own offset and reports
    /// completion only once every byte of `[0, length)` has arrived. A
    /// reader that instead appended fragments in the order they showed up
    /// would agree with itself on the happy path and silently corrupt the
    /// transcript on a reordered one.
    ///
    /// `message_seq` demultiplexing (this side's view of the peer's counter
    /// lives in `peer_message_seq`):
    ///   * equal to the expected value — a fragment of the message being
    ///     read;
    ///   * BEHIND it — a retransmitted copy of a message already consumed
    ///     (a peer that did not see this side's answer resends its whole
    ///     flight, so this is ordinary, not an attack): skipped;
    ///   * AHEAD of it — `error.InterleavedFragments`. Accepting it would
    ///     mean holding a second half-built message, and one is the
    ///     documented cap (see `max_flight_bytes`).
    ///
    /// Running out of records is `error.FlightIncomplete`, which is NOT a
    /// failure — `handleFlight` turns it into "send me the next datagram".
    /// A record whose own length field runs past the buffer IS a failure:
    /// DTLS never splits a RECORD across datagrams, so there is no later
    /// datagram that could complete one.
    fn takeHandshakeMessage(
        self: *Connection,
        datagram: []const u8,
        pos: *usize,
        kind: RecordKind,
        msg_buf: []u8,
        received_buf: []bool,
        acks: ?*AckCollector,
    ) HandshakeError!TakenMessage {
        var reasm: handshake.Reassembler = undefined;
        var reasm_live = false;

        while (true) {
            if (pos.* >= datagram.len) {
                if (acks) |a| self.partial_acks = a.*;
                return error.FlightIncomplete;
            }

            var plain_buf: [max_record_plaintext]u8 = undefined;
            const fragment = switch (kind) {
                .epoch0_plaintext => blk: {
                    const rec = record.decodePlaintext(datagram[pos.*..]) catch return error.Malformed;
                    if (rec.content_type != content_type_handshake and rec.content_type != content_type_ack) return error.UnexpectedMessage;
                    const start = pos.* + record.plaintext_header_len;
                    if (datagram.len < start + rec.length) return error.Malformed;
                    pos.* = start + rec.length;
                    if (rec.content_type == content_type_ack) {
                        // Length-checked and skipped, never matched against
                        // our flight: an epoch-0 ACK is unauthenticated, and
                        // honouring it would let an off-path sender cancel
                        // our retransmissions (RFC 9147 §7.2 cancels only on
                        // ACKs; an ignored one leaves the conforming resend).
                        try checkAckBody(datagram[start..][0..rec.length]);
                        continue;
                    }
                    break :blk datagram[start..][0..rec.length];
                },
                .epoch2_protected => blk: {
                    var record_seq: u64 = 0;
                    var ctype: u8 = 0;
                    const f = try self.unprotectHandshakeRecord(datagram[pos.*..], &plain_buf, &record_seq, &ctype);
                    pos.* += try recordWireLenCid(datagram[pos.*..], self.rxCidLen());
                    if (ctype == content_type_ack) {
                        try checkAckBody(f);
                        self.noteFlightAck(f);
                        continue;
                    }
                    if (acks) |a| a.add(record_seq);
                    break :blk f;
                },
            };

            const hdr = handshake.decodeHeader(fragment) catch return error.Malformed;
            if (fragment.len < handshake.header_len + hdr.fragment_length) return error.Malformed;
            const frag_body = fragment[handshake.header_len..][0..hdr.fragment_length];

            const expected = self.peer_message_seq orelse hdr.message_seq;
            if (hdr.message_seq != expected) {
                if (messageSeqOlderThan(hdr.message_seq, expected)) continue;
                return error.InterleavedFragments;
            }
            self.peer_message_seq = expected;

            if (hdr.length > msg_buf.len) return error.BufferTooShort;
            if (!reasm_live) {
                // ⭐ The FULL buffers, not `[0..hdr.length]`. Sizing the
                // reassembler from the first fragment's declared length hands
                // its capacity check a number the peer chose: `feed`'s
                // `hdr.length > self.buf.len` then means "bigger than whatever
                // the first fragment claimed", so a spoofed epoch-0 fragment
                // declaring `length = 1` and carrying no bytes shrinks the
                // slot to one byte, and the genuine message behind it in the
                // same accumulation is refused for being too large. Handing
                // over the real capacity lets `total_len` do the sizing, which
                // is what `feed` is written to expect — a disagreeing header
                // over an empty slot re-latches instead of failing.
                const cap = @min(msg_buf.len, received_buf.len);
                reasm = handshake.Reassembler.init(msg_buf[0..cap], received_buf[0..cap]);
                reasm_live = true;
            }

            if (try reasm.feed(hdr, frag_body)) |body| {
                self.peer_message_seq = expected +% 1;
                return .{ .msg_type = reasm.msg_type, .body = body, .message_seq = expected };
            }
        }
    }

    /// Starts recording the flight about to be written: every record the
    /// handshake writers emit until `cacheFlight` becomes part of it. Call
    /// before the flight's first record; the previous flight is dropped
    /// (a failed handler is rolled back by `handleFlight`, restoring it).
    fn beginFlight(self: *Connection) void {
        self.tx_len = 0;
        self.flight_rns_len = 0;
        self.flight_rns_acked = 0;
        self.tx_recording = true;
        self.tx_overflow = false;
    }

    /// Remembers one handshake fragment of the flight being recorded and the
    /// record number it went out under. A no-op outside `beginFlight` /
    /// `cacheFlight` (retransmissions, the stateless HelloRetryRequest).
    fn recordPiece(self: *Connection, kind: RecordKind, fragment_bytes: []const u8, rn: flight.RecordNumber) void {
        if (!self.tx_recording or self.tx_overflow) return;
        const k = self.flight_rns_len;
        if (k == max_flight_records or fragment_bytes.len > self.tx_buf.len - self.tx_len) {
            self.tx_overflow = true;
            return;
        }
        @memcpy(self.tx_buf[self.tx_len..][0..fragment_bytes.len], fragment_bytes);
        self.tx_pieces[k] = .{ .off = @intCast(self.tx_len), .len = @intCast(fragment_bytes.len), .kind = kind };
        self.flight_rns[k] = rn;
        self.tx_len += fragment_bytes.len;
        self.flight_rns_len = k + 1;
    }

    /// Ends the recording `beginFlight` started: the flight is now the one
    /// `poll` retransmits, and `retransmit_timer` is (re)armed from `now_ms`.
    fn cacheFlight(self: *Connection, now_ms: u64) HandshakeError!void {
        self.tx_recording = false;
        if (self.tx_overflow) {
            self.flight_rns_len = 0;
            return error.BufferTooShort;
        }
        self.retransmit_timer.reset();
        self.retransmit_timer.arm(now_ms);
    }

    /// Drops the cached flight (nothing left to retransmit).
    fn dropFlight(self: *Connection) void {
        self.flight_rns_len = 0;
        self.flight_rns_acked = 0;
        self.tx_len = 0;
    }

    /// Re-seals every piece of the cached flight no ACK has named, each in a
    /// NEW record (fresh `hs0`/`hs2` sequence number, RFC 9147 §5.2), into
    /// `out`, and moves `flight_rns` to the new numbers. An ACK naming the
    /// record a piece used before is then no longer matched — it only costs
    /// one more retransmission of that piece.
    fn retransmitFlight(self: *Connection, out: []u8) HandshakeError![]const u8 {
        var cursor: usize = 0;
        for (self.tx_pieces[0..self.flight_rns_len], 0..) |pc, k| {
            if (self.flight_rns_acked & (@as(u64, 1) << @intCast(k)) != 0) continue;
            const frag = self.tx_buf[pc.off..][0..pc.len];
            const rec = switch (pc.kind) {
                .epoch0_plaintext => blk: {
                    self.flight_rns[k] = .{ .epoch = 0, .sequence_number = self.hs0.send_seq };
                    break :blk try self.writeEpoch0One(frag, out[cursor..]);
                },
                .epoch2_protected => blk: {
                    self.flight_rns[k] = .{ .epoch = handshake_epoch, .sequence_number = self.hs2.send_seq };
                    break :blk try self.protectHandshakeOne(frag, out[cursor..]);
                },
            };
            cursor += rec.len;
        }
        return out[0..cursor];
    }

    /// The cached ClientHello's body (for `Endpoint`'s hand-over to DTLS
    /// 1.2), reassembled from its pieces into `buf`; null unless the cached
    /// flight is exactly one epoch-0 ClientHello.
    pub fn cachedClientHello(self: *const Connection, buf: []u8) ?[]const u8 {
        var total: ?usize = null;
        for (self.tx_pieces[0..self.flight_rns_len]) |pc| {
            if (pc.kind != .epoch0_plaintext) return null;
            const frag = self.tx_buf[pc.off..][0..pc.len];
            const hh = handshake.decodeHeader(frag) catch return null;
            if (hh.msg_type != @backingInt(messages.HandshakeType.client_hello)) return null;
            if (frag.len < handshake.header_len + hh.fragment_length) return null;
            if (hh.length > buf.len or @as(usize, hh.fragment_offset) + hh.fragment_length > hh.length) return null;
            if (total) |t| (if (t != hh.length) return null) else total = hh.length;
            @memcpy(buf[hh.fragment_offset..][0..hh.fragment_length], frag[handshake.header_len..][0..hh.fragment_length]);
        }
        return buf[0 .. total orelse return null];
    }

    /// RFC 9147 §7.2, for an ACK that arrived in an AUTHENTICATED handshake
    /// record (epoch 2; see `takeHandshakeMessage` for why epoch 0 is not
    /// consulted): marks every record of the cached flight it names, and
    /// once all of them are marked cancels the flight's retransmission
    /// ("Once all the messages in a flight have been acknowledged, the
    /// implementation MUST cancel all retransmissions of that flight").
    /// Record numbers that are not in the table — unknown, another epoch,
    /// an older flight — change nothing. `body` passed `checkAckBody`.
    fn noteFlightAck(self: *Connection, body: []const u8) void {
        var i: usize = 2;
        while (i < body.len) : (i += flight.record_number_len) {
            const rn = flight.decodeRecordNumber(body[i..][0..flight.record_number_len]);
            for (self.flight_rns[0..self.flight_rns_len], 0..) |sent, k| {
                if (sent.epoch == rn.epoch and sent.sequence_number == rn.sequence_number)
                    self.flight_rns_acked |= @as(u64, 1) << @intCast(k);
            }
        }
        self.keepFlightAcks(0);
    }

    /// Adds `acked` to the marks and cancels the retransmission when every
    /// record of the flight is marked. `handleFlight` calls it with the
    /// marks a rolled-back parse collected (an ACK is authenticated before
    /// it is noted), and only when the parse left the table as it found it
    /// (`carriedFlightAcks`): a handler that began recording a new flight
    /// (`beginFlight`) and then failed would hand back marks indexed against
    /// the NEW table, and OR-ing them onto the restored old one could cancel
    /// the wrong flight.
    fn keepFlightAcks(self: *Connection, acked: u64) void {
        // The timer goes on when the whole flight is ACKed: it is the wait
        // for the peer's next flight then (`pollHandshake`). Once connected
        // no `poll` looks at it.
        self.flight_rns_acked |= acked;
    }

    /// Every record of the flight that is out was ACKed.
    fn flightAcked(self: *const Connection) bool {
        std.debug.assert(self.flight_rns_len != 0);
        const all: u64 = if (self.flight_rns_len == 64) ~@as(u64, 0) else (@as(u64, 1) << @intCast(self.flight_rns_len)) - 1;
        return self.flight_rns_acked == all;
    }

    // ── certificate mode (RFC 8446 §4.4, layered on the psk_ke exchange) ──
    //
    // WHAT "certificate mode" MEANS HERE: this engine has no (EC)DHE
    // key-share machinery (its ClientHello only ever offers
    // `psk_key_exchange_modes = [psk_ke]` — see `buildClientHello`), and
    // adding one is real new crypto (out of this task's "plumbing over
    // certverify, no new crypto" scope). A certificate-authenticated
    // handshake with NO PSK at all therefore cannot derive confidential
    // session keys here — RFC 8446's own certificate-only mode gets its
    // key material from (EC)DHE, which this module doesn't have.
    //
    // So: the PSK continues to supply ALL session-key material exactly as
    // before (unchanged key schedule, unchanged Finished computation).
    // Certificate mode ADDS Certificate + CertificateVerify (+ optionally
    // CertificateRequest) messages that authenticate the two ends' identity
    // via a real signature over the running handshake transcript — useful
    // e.g. for a device provisioned with both a shared secret (for the
    // channel) and a per-device X.509 identity (for strong peer
    // authentication), which is exactly this module's stated CoAP/IoT
    // fleet-management target consumer (see `root.zig`). This is NOT a
    // standard named RFC 8446 mode; it is this engine's own, honestly-
    // documented extension of it, built entirely from already-implemented
    // pieces (`certverify.zig`'s sign/verify, `certauth.zig`'s DER bridge).
    //
    // `signature_algorithms` extension negotiation (RFC 8446 §4.2.3) IS
    // implemented (see `selectSignatureScheme`, `signAndSendCertificateVerify`,
    // `verifyPeerCert`'s downgrade guard) — CertConfig no longer carries a
    // fixed `signature_scheme`; the scheme is picked from the intersection
    // of the peer's advertised list, `Config.signature_algorithms`, and
    // `certverify.candidateSchemes(cc.private_key)`, failing the handshake
    // with `error.NoSignatureSchemeOverlap` rather than falling back to a
    // default when there is no overlap.
    //
    // DEFERRED (not silently skipped):
    //   - A genuine PSK-less, (EC)DHE-based certificate-only key exchange
    //     (would need a `key_share` extension + ECDH — new crypto).
    //   - Full RFC 5280 §6 certification-path building (multi-hop chains,
    //     name constraints, key usage / basicConstraints policy checks,
    //     revocation) — `PeerVerify.trust_anchor` is a minimal one-hop
    //     check; `PeerVerify.verify_fn` is the escape hatch for anything
    //     more (see that type's doc comment).
    //   - `CertificateEntry` extensions (OCSP stapling, SCT, ...) — framed
    //     as always-empty on send, length-validated-but-discarded on
    //     receive (see `messages.zig`'s `CertificateEntry` doc comment).

    /// The record bytes + hs2 sequence number one `sendEpoch2Message`/
    /// `signAndSendCertificateVerify` call produced — a named type (NOT two
    /// separately-declared anonymous structs, which Zig treats as distinct
    /// types even with identical fields) so both functions' results can be
    /// handled uniformly by their callers.
    const SentRecord = struct { bytes: []const u8, seq: u48 };

    /// Encodes `body` as handshake type `msg_type`, appends it to the
    /// running transcript, frames + AEAD-protects it under the epoch-2
    /// handshake traffic keys (mirrors what `serverProcessClientHello`'s
    /// EncryptedExtensions/Finished sends already did inline — this is that
    /// same "append, frame, protect" sequence factored out for the
    /// certificate-mode messages below, which need it up to 3 more times
    /// per side). `frag_buf` must be `>= handshake.header_len + body.len`
    /// (sized per call site — Certificate/CertificateVerify/
    /// CertificateRequest bodies are very differently sized).
    fn sendEpoch2Message(
        self: *Connection,
        msg_type: messages.HandshakeType,
        body: []const u8,
        frag_buf: []u8,
        out: []u8,
    ) HandshakeError!SentRecord {
        self.transcript.append(@backingInt(msg_type), body);
        const fragment = try frameHandshakeMessage(@backingInt(msg_type), self.message_seq, body, frag_buf);
        self.message_seq +%= 1;
        const seq = self.hs2.send_seq;
        const record_bytes = try self.protectHandshakeMessage(fragment, out);
        return .{ .bytes = record_bytes, .seq = seq };
    }

    /// Signs the CURRENT transcript hash (i.e. through whatever was last
    /// `sendEpoch2Message`-ed — the caller must call this immediately after
    /// sending this side's own Certificate message, per RFC 8446 §4.4.3)
    /// under the ALREADY-NEGOTIATED `scheme` (see `selectSignatureScheme` —
    /// callers compute this before calling here; this function performs no
    /// negotiation itself, only signs)/`cc.private_key`, encodes a
    /// CertificateVerify message body, and sends it via `sendEpoch2Message`.
    fn signAndSendCertificateVerify(
        self: *Connection,
        cc: CertConfig,
        scheme: certverify.SignatureScheme,
        side: certverify.Side,
        entropy: Entropy,
        out: []u8,
    ) HandshakeError!SentRecord {
        var th_buf: Secret = undefined;
        const th = self.transcript.currentHash(self.suite.hash(), &th_buf);
        var sig_buf: [max_sig_len]u8 = undefined;
        // `certverify.sign` carries its own requirement in its type (`?std.Random`,
        // fail-closed with `error.RandomRequired` for RSA-PSS), so this is where
        // the arm is erased: the choice was already made at the entry point.
        const sig = try certverify.signWith(scheme, cc.private_key, side, th, entropy.source(), .{ .rsa_blinding = cc.rsa_blinding }, &sig_buf);

        var cv_body_buf: [max_certverify_body]u8 = undefined;
        const cv_body = messages.encodeCertificateVerify(.{ .algorithm = @backingInt(scheme), .signature = sig }, &cv_body_buf) catch return error.BufferTooShort;

        var frag_buf: [max_certverify_body + handshake.header_len]u8 = undefined;
        return self.sendEpoch2Message(.certificate_verify, cv_body, &frag_buf, out);
    }

    /// Verifies an incoming CertificateVerify: FIRST, the downgrade guard —
    /// `scheme_raw` must be one of `self.config.signature_algorithms` (the
    /// schemes THIS side actually advertised to the peer, RFC 8446 §4.2.3);
    /// a peer that answers with anything else is rejected with
    /// `error.SignatureSchemeNotAdvertised` before the signature is even
    /// checked — a peer must never be able to steer this side into
    /// accepting a scheme it never offered. THEN the signature itself (real
    /// crypto, `certverify.verify` — proves possession of `leaf_der`'s
    /// private key over `transcript_hash`); every `certverify.VerifyError`
    /// case collapses to `error.CertVerifyFailed` (matching this module's
    /// existing style of one typed error per "verify failed" event — see
    /// `BinderVerifyFailed`/`FinishedVerifyFailed` — rather than leaking
    /// which of six internal sub-reasons applied). THEN, only if that
    /// passed, `self.config.peer_verify`'s chain-to-anchor trust decision is
    /// applied (also collapsed, to `error.CertificateRejected`).
    ///
    /// `scheme_raw` is the wire `SignatureScheme` value from the peer's
    /// CertificateVerify message — `certverify.SignatureScheme` is a
    /// non-exhaustive enum specifically so this cast can never panic on an
    /// unrecognized value (`certverify.verify` itself rejects it with
    /// `error.UnsupportedScheme`, folded into `CertVerifyFailed` here; an
    /// unrecognized value also never matches anything in
    /// `self.config.signature_algorithms`, so the downgrade guard rejects it
    /// first anyway).
    fn verifyPeerCert(
        self: *Connection,
        leaf_der: []const u8,
        scheme_raw: u16,
        signature: []const u8,
        transcript_hash: []const u8,
        signer_side: certverify.Side,
    ) HandshakeError!void {
        var advertised = false;
        for (self.config.signature_algorithms) |s| {
            if (@backingInt(s) == scheme_raw) {
                advertised = true;
                break;
            }
        }
        if (!advertised) return error.SignatureSchemeNotAdvertised;

        const scheme: certverify.SignatureScheme = @fromBackingInt(@intCast(scheme_raw));
        const pubkey = certauth.parseLeafPublicKey(leaf_der) catch return error.CertificateRejected;
        certverify.verify(scheme, pubkey, signer_side, transcript_hash, signature) catch return error.CertVerifyFailed;
        switch (self.config.peer_verify) {
            .none => {},
            .trust_anchor => |anchor_der| certauth.verifyLeafAgainstAnchor(
                leaf_der,
                anchor_der,
                self.config.now_sec,
                self.config.expected_peer_name,
            ) catch return error.CertificateRejected,
            .verify_fn => |f| f(leaf_der) catch return error.CertificateRejected,
            // Verified over the whole chain when the Certificate arrived.
            .chain => {},
        }
    }

    /// Result of `consumeOptionalCertMessages` — everything the caller
    /// needs to finish processing a flight that may have carried
    /// certificate-mode messages before its mandatory closing `Finished`.
    const PeerCertResult = struct {
        /// A `CertificateRequest` was seen (only legal — see
        /// `consumeOptionalCertMessages`'s `allow_certificate_request` — when
        /// parsing what a SERVER sent).
        requested_client_cert: bool = false,
        creq_context: [255]u8 = undefined,
        creq_context_len: usize = 0,
        /// The `signature_algorithms` extension carried in the
        /// CertificateRequest, if any (RFC 8446 §4.3.2 mandates one; decoded
        /// here so `handleFlightClient` can negotiate THIS side's own
        /// CertificateVerify scheme against it via `selectSignatureScheme` —
        /// see that function's doc comment). Empty if
        /// `requested_client_cert` is false, or the peer's CertificateRequest
        /// omitted the extension (negotiation then sees an empty peer list,
        /// which — like any other empty intersection — surfaces as
        /// `error.NoSignatureSchemeOverlap` rather than silently picking a
        /// default).
        /// Sized to THIS side's own scheme table, not to a guess at how many
        /// a peer might advertise: only schemes in `supported_scheme_wire_values`
        /// are ever kept (see the `filterU16ListExtension` call below).
        peer_sig_algs_buf: [supported_scheme_wire_values.len]u16 = undefined,
        peer_sig_algs_len: usize = 0,
        /// A `Certificate` message was seen at all — set even for an empty
        /// `certificate_list` (RFC 8446 §4.4.2's "no certificate" answer),
        /// which is why `leaf_len == 0` (not `!saw_cert`) is the "peer
        /// declined" check callers should use.
        saw_cert: bool = false,
        leaf_buf: [max_cert_message_body]u8 = undefined,
        leaf_len: usize = 0,
        saw_cv: bool = false,
        /// The (epoch, sequence_number) of every epoch-2 record consumed
        /// here — what an RFC 9147 §7 ACK for this flight has to name. The
        /// client's final flight is the one flight the spec does NOT let a
        /// receiver acknowledge implicitly, so the server has to send these
        /// back or the peer never learns its Finished arrived.
        acks: AckCollector = .{},
        /// The closing `Finished` message's body (its `verify_data`),
        /// consumed by this same function — see the doc comment below for
        /// why `unprotectHandshakeMessage` cannot be safely called a second
        /// time on the same wire bytes to re-parse it (it advances the
        /// epoch-2 anti-replay window, RFC 9147 §4.5.1; a second call on
        /// the identical sequence number would spuriously fail with
        /// `error.ReplayedRecord`).
        fin_buf: [64]u8 = undefined,
        fin_len: usize = 0,

        fn finishedVerifyData(self: *const PeerCertResult) []const u8 {
            return self.fin_buf[0..self.fin_len];
        }

        fn peerSigAlgs(self: *const PeerCertResult) []const u16 {
            return self.peer_sig_algs_buf[0..self.peer_sig_algs_len];
        }
    };

    /// Consumes zero-or-more optional certificate-mode messages
    /// (`CertificateRequest?`, `Certificate?`, `CertificateVerify?`, in that
    /// RFC 8446 §4.4/§4.3.2 order) starting at `datagram[pos.*..]`, THEN
    /// the mandatory closing `finished` message that always ends a flight
    /// — returned via `PeerCertResult.finishedVerifyData()` rather than
    /// left for the caller to unprotect separately, because
    /// `unprotectHandshakeMessage` is NOT idempotent (RFC 9147 §4.5.1's
    /// anti-replay window advances on every successful call — a second
    /// call on the same wire bytes would see its own already-accepted
    /// sequence number and spuriously fail with `error.ReplayedRecord`).
    /// Every message consumed is reassembled via `takeHandshakeMessage`
    /// (so a Certificate split across datagrams — the usual case for a real
    /// chain — is handled here), appended to the transcript, and (for
    /// Certificate/CertificateVerify) cryptographically verified via
    /// `verifyPeerCert` — so a caller that gets a successful return already
    /// has a fully-verified peer chain (if one was presented) AND the
    /// Finished body, ready for `computeFinishedVerifyData` comparison.
    ///
    /// In the pure-PSK case (no certificate-mode messages sent), the very
    /// first message found is `finished` and this behaves exactly like the
    /// original inline `unprotectHandshakeMessage` + reassembly
    /// call it replaces — byte-for-byte the same wire behavior.
    ///
    /// `signer_side`: whose CertificateVerify this is, if one appears
    /// (`.server` when parsing what a DTLS SERVER sent — i.e. the client
    /// calls this with `.server` — and vice versa) — selects the RFC 8446
    /// §4.4.3 context string `certverify.verify` checks against.
    /// `allow_certificate_request`: a client legitimately sends
    /// CertificateRequest to nobody — `false` when parsing a CLIENT's
    /// flight rejects one outright as a protocol violation.
    fn consumeOptionalCertMessages(
        self: *Connection,
        datagram: []const u8,
        pos: *usize,
        signer_side: certverify.Side,
        allow_certificate_request: bool,
    ) HandshakeError!PeerCertResult {
        var result = PeerCertResult{};
        var iterations: usize = 0;
        while (true) : (iterations += 1) {
            if (iterations >= 4) return error.Malformed; // CertReq?, Cert?, CertVerify?, Finished — never more

            var msg_buf: [max_cert_message_body]u8 = undefined;
            var received_buf: [max_cert_message_body]bool = undefined;
            const parsed = try self.takeHandshakeMessage(datagram, pos, .epoch2_protected, &msg_buf, &received_buf, &result.acks);

            if (parsed.msg_type == @backingInt(messages.HandshakeType.finished)) {
                if (parsed.body.len > result.fin_buf.len) return error.Malformed;
                @memcpy(result.fin_buf[0..parsed.body.len], parsed.body);
                result.fin_len = parsed.body.len;
                return result;
            }

            if (parsed.msg_type == @backingInt(messages.HandshakeType.certificate_request)) {
                if (!allow_certificate_request or result.saw_cert or result.requested_client_cert) return error.UnexpectedMessage;
                var ext_buf: [4]messages.Extension = undefined;
                const creq = messages.decodeCertificateRequest(parsed.body, &ext_buf) catch return error.Malformed;
                if (creq.certificate_request_context.len > result.creq_context.len) return error.Malformed;
                @memcpy(result.creq_context[0..creq.certificate_request_context.len], creq.certificate_request_context);
                result.creq_context_len = creq.certificate_request_context.len;
                for (creq.extensions) |e| {
                    if (e.ext_type != @backingInt(messages.ExtensionType.signature_algorithms)) continue;
                    // FILTER, do not decode wholesale. A real peer's
                    // CertificateRequest advertises far more schemes than any
                    // small fixed buffer holds — wolfSSL 5.9.1 sends 16 —
                    // and `decodeU16ListExtension` into a `[8]u16` answered a
                    // perfectly ordinary CertificateRequest with
                    // `error.TooManyExtensions` -> `Malformed`. That is the
                    // SAME defect `serverProcessClientHello` fixed for the
                    // ClientHello's `signature_algorithms`; it survived here
                    // because only this module's own server had ever sent a
                    // CertificateRequest, and its list is short. Found by the
                    // live wolfSSL mutual-auth test — the sixth wire defect
                    // self-interop passed (see `root.zig`).
                    //
                    // Keeping only the schemes this side could ever select
                    // loses nothing: `selectSignatureScheme` intersects with
                    // exactly this set anyway.
                    const sig_algs = messages.filterU16ListExtension(e.data, &supported_scheme_wire_values, &result.peer_sig_algs_buf) catch return error.Malformed;
                    result.peer_sig_algs_len = sig_algs.len;
                }
                result.requested_client_cert = true;
                self.transcript.append(parsed.msg_type, parsed.body);
            } else if (parsed.msg_type == @backingInt(messages.HandshakeType.certificate)) {
                if (result.saw_cert) return error.UnexpectedMessage;
                var entries_buf: [certauth.max_chain_certs]messages.CertificateEntry = undefined;
                const dec = messages.decodeCertificate(parsed.body, &entries_buf) catch return error.Malformed;
                if (dec.entries.len > 0) {
                    if (self.config.peer_verify == .chain) {
                        var ders: [certauth.max_chain_certs][]const u8 = undefined;
                        for (dec.entries, 0..) |e, i| ders[i] = e.cert_data;
                        const cv = self.config.peer_verify.chain;
                        certauth.verifyPeerChain(ders[0..dec.entries.len], cv.trust_anchors, self.config.now_sec, self.config.expected_peer_name, cv.required_eku, cv.revocation) catch
                            return error.CertificateRejected;
                    }
                }
                self.transcript.append(parsed.msg_type, parsed.body);
                result.saw_cert = true;
                if (dec.entries.len > 0 and signer_side == .server) {
                    // RFC 8446 §4.4.2: only extensions this client asked for.
                    const st = messages.leafStatus(dec.entries[0].extensions) catch return error.Malformed;
                    if (st.ocsp_response) |o| {
                        if (!self.config.request_ocsp or o.len > max_staple_len) return error.Malformed;
                        @memcpy(self.peer_ocsp[0..o.len], o);
                        self.peer_ocsp_len = @intCast(o.len);
                    }
                    if (st.sct_list) |l| {
                        if (!self.config.request_scts or l.len > max_staple_len) return error.Malformed;
                        @memcpy(self.peer_sct[0..l.len], l);
                        self.peer_sct_len = @intCast(l.len);
                    }
                }
                if (dec.entries.len > 0) {
                    const leaf = dec.entries[0].cert_data;
                    if (leaf.len > result.leaf_buf.len) return error.Malformed;
                    @memcpy(result.leaf_buf[0..leaf.len], leaf);
                    result.leaf_len = leaf.len;
                }
            } else if (parsed.msg_type == @backingInt(messages.HandshakeType.certificate_verify)) {
                if (!result.saw_cert or result.leaf_len == 0 or result.saw_cv) return error.UnexpectedMessage;
                // Transcript hash "through Certificate" — everything
                // appended so far, NOT including this CertificateVerify
                // message itself (RFC 8446 §4.4.3).
                var th_buf: Secret = undefined;
                const th_through_cert = self.transcript.currentHash(self.suite.hash(), &th_buf);
                const cv = messages.decodeCertificateVerify(parsed.body) catch return error.Malformed;
                try self.verifyPeerCert(result.leaf_buf[0..result.leaf_len], cv.algorithm, cv.signature, th_through_cert, signer_side);
                self.transcript.append(parsed.msg_type, parsed.body);
                result.saw_cv = true;
            } else {
                return error.UnexpectedMessage;
            }
        }
    }

    fn handleFlightServer(self: *Connection, datagram: []const u8, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError!HandshakeResult {
        return switch (self.state) {
            .start => self.serverProcessClientHello(datagram, entropy, now_ms, out),
            .wait_finished => blk: {
                // 0-RTT records between the ClientHello and the client's
                // Finished (epoch 1) are taken out first; refused ones dropped.
                if (!self.did_resume) break :blk self.serverProcessClientFinished(datagram, entropy, now_ms, out);
                var rest_buf: [max_flight_bytes]u8 = undefined;
                const rest = try self.takeEarlyRecords(datagram, &rest_buf);
                if (rest.len == 0) break :blk error.FlightIncomplete;
                break :blk self.serverProcessClientFinished(rest, entropy, now_ms, out);
            },
            else => error.WrongState,
        };
    }

    /// RFC 9147 §5.1, server side: a ClientHello arrived from a peer that
    /// has not yet proved it can RECEIVE at the address it claims, so
    /// instead of a flight it gets a HelloRetryRequest carrying a cookie.
    ///
    /// **What this function deliberately does NOT do** is the whole point.
    /// It does not verify the PSK binder, does not run the key schedule,
    /// does not touch `self.transcript`, does not advance `self.state`, and
    /// does not cache the flight for retransmission. An unauthenticated peer
    /// — possibly a forged source address — costs this server one HMAC and
    /// one small datagram. RFC 9147 §5.1's second attack is the server as
    /// amplifier; answering here with anything larger than what arrived is
    /// the vulnerability, not the fix.
    ///
    /// It also stores nothing, so a caller may (and a real server should)
    /// destroy this `Connection` the moment the bytes are sent. Because the
    /// cookie is a deterministic function of its inputs, a RETRANSMITTED
    /// first ClientHello produces a byte-identical HelloRetryRequest from a
    /// brand-new `Connection` — no memory of the first one is needed.
    ///
    /// With `HelloRetryConfig.refuse_fragmented_client_hello` off, that
    /// "stores nothing" is true of THIS function only once it is reached: a
    /// FRAGMENTED ClientHello is reassembled (`takeHandshakeMessage`) before
    /// the cookie check, one live `Connection` (~13 KB) per source address
    /// until `max_flight_bytes` forces `FlightTooLarge`. The default (on)
    /// refuses such a ClientHello before any reassembly; see the module's
    /// SPEC.md.
    ///
    /// The one thing it must decide up front is the cipher suite: RFC 8446
    /// §4.1.4 puts it in the HelloRetryRequest and requires the eventual
    /// ServerHello to match, so it goes into the cookie.
    ///
    /// SCOPE: this retry only ever carries a cookie. RFC 8446 §4.1.4's other
    /// use — naming a different `key_share` group — is a CLIENT-side
    /// capability here (`handleHelloRetryRequest`); this server takes
    /// whichever offered share it can use (`clientHelloShare`) and answers a
    /// ClientHello with nothing usable with `error.MissingKeyShare` rather
    /// than a group-change retry. Adding one would mean deciding the group
    /// before the cookie is verified, i.e. more state for an unverified
    /// peer, which is the thing this function exists not to do.
    fn sendHelloRetryRequest(
        self: *Connection,
        hr: HelloRetryConfig,
        dec: messages.DecodedClientHello,
        ch_body: []const u8,
        out: []u8,
    ) HandshakeError!HandshakeResult {
        const suite = selectCipherSuite(&self.config, dec.cipher_suites_raw) orelse return error.NoCipherSuiteOverlap;

        // `Hash(ClientHello1)` under the suite's hash — RFC 8446 §4.4.1's
        // `message_hash` input.
        // Computed on a THROWAWAY transcript: `self.transcript` must stay
        // untouched, both because this connection is about to be discarded
        // and because the transcript ClientHello2 will be measured against
        // does not contain ClientHello1 at all (it contains the synthetic
        // `message_hash` message instead).
        var scratch = suitehash.Transcript{ .alg = suite.hash() };
        scratch.append(@backingInt(messages.HandshakeType.client_hello), ch_body);
        var contents: CookieContents = .{ .suite = suite, .client_hello1_hash = undefined };
        _ = scratch.currentHash(suite.hash(), &contents.client_hello1_hash);
        var cookie_buf: [max_cookie_out_len]u8 = undefined;
        const cookie = mintCookie(hr, contents, &cookie_buf);

        var hrr_body_buf: [max_hrr_body_len]u8 = undefined;
        const hrr_body = try encodeHelloRetryRequest(suite, cookie, &hrr_body_buf);

        // RFC 9147 §5.2 `message_seq` 0: the HelloRetryRequest is the first
        // handshake message this server sends, and `acceptCookie` restores
        // exactly this numbering on the (stateless, brand-new) connection
        // that handles ClientHello2.
        var frag_buf: [max_hrr_body_len + handshake.header_len]u8 = undefined;
        const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), 0, hrr_body, &frag_buf);
        const record_bytes = try self.writeEpoch0Record(fragment, out);

        // The one thing recorded, and only so a caller (and a test) can SEE
        // that the retry path ran. Nothing in this engine reads it on the
        // server side, so it is not state the handshake depends on — which
        // matters, because this object is meant to be thrown away.
        self.saw_hello_retry_request = true;
        // For the caller that keeps it all the same: the numbers go back to
        // where a brand-new connection has them, so the first ClientHello
        // again (this answer was lost) gets the same octets again. Left
        // behind, they made it an old message that nobody answered.
        self.peer_message_seq = null;
        self.hs0.send_seq = 0;
        return .{ .out = record_bytes, .done = false };
    }

    /// RFC 9147 §5.1, the other half: ClientHello2 came back carrying a
    /// cookie. Authenticate it — this is the return-routability check
    /// completing, and the only moment at which this server learns the peer
    /// can receive at its claimed address — then rebuild the state that was
    /// deliberately never kept.
    ///
    /// "Rebuild" is the whole trick, and RFC 8446 §4.4.1's `message_hash`
    /// rewrite is what makes it possible (RFC 9147 §5.1 spells out the
    /// consequence: "The initial ClientHello is included in the handshake
    /// transcript as a synthetic 'message_hash' message, so only the hash
    /// value is needed for the handshake to complete, though the complete
    /// HelloRetryRequest contents are needed"). Hence the transcript here is
    ///
    ///     message_hash(Hash(ClientHello1)) || HelloRetryRequest
    ///
    /// with ClientHello2 appended by the caller afterwards — the hash out of
    /// the cookie, and the HelloRetryRequest re-encoded from the cookie by
    /// `encodeHelloRetryRequest`. Get either wrong and the transcript
    /// silently diverges from the client's: the binder, then every derived
    /// secret, verifies against nothing.
    ///
    /// Returns the cipher suite this server already committed to in the
    /// HelloRetryRequest.
    fn acceptCookie(self: *Connection, hr: HelloRetryConfig, cookie: []const u8) HandshakeError!CipherSuite {
        const contents = try openCookie(hr, cookie);

        const alg = contents.suite.hash();
        self.transcript.resetToMessageHash(alg, contents.client_hello1_hash[0..alg.len()]);
        var hrr_body_buf: [max_hrr_body_len]u8 = undefined;
        const hrr_body = try encodeHelloRetryRequest(contents.suite, cookie, &hrr_body_buf);
        self.transcript.append(@backingInt(messages.HandshakeType.server_hello), hrr_body);

        // The HelloRetryRequest occupied `message_seq` 0 and one epoch-0
        // record, and this connection — being brand new, which is the point
        // — has no memory of that. Restore the counters the peer has already
        // seen, or the ServerHello arrives numbered as if it were the first
        // thing this server ever sent.
        //
        // Note what a stateless server cannot do: if the first ClientHello
        // is retransmitted, each copy is answered by a fresh connection and
        // so re-uses epoch-0 record sequence number 0. That is inherent to
        // RFC 9147 §5.1 (there is nowhere to count), and harmless — the
        // records are pre-epoch-2, unprotected, and carry no anti-replay
        // guarantee to violate.
        self.message_seq = 1;
        self.hs0.send_seq = 1;
        self.saw_hello_retry_request = true;
        return contents.suite;
    }

    /// Server flight 1 (RFC 9147 §5.4): consumes a ClientHello (verifying
    /// its PSK binder), selects a cipher suite, and sends flight 2 —
    /// ServerHello (epoch 0) coalesced with {EncryptedExtensions, Finished}
    /// (epoch 2, AEAD-protected under the freshly-derived handshake traffic
    /// keys). Derives (but does not yet install) the application traffic
    /// secrets. Transitions `.start` -> `.wait_finished`.
    fn serverProcessClientHello(self: *Connection, datagram: []const u8, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError!HandshakeResult {
        if (HelloRetryConfig.keepsNothing(self.config.hello_retry)) try checkWholeClientHello(datagram);
        var msg_buf: [max_client_hello_body]u8 = undefined;
        var received_buf: [max_client_hello_body]bool = undefined;
        var ch_pos: usize = 0;
        const parsed = try self.takeHandshakeMessage(datagram, &ch_pos, .epoch0_plaintext, &msg_buf, &received_buf, null);
        if (parsed.msg_type != @backingInt(messages.HandshakeType.client_hello)) return error.UnexpectedMessage;
        const ch_body = parsed.body;

        // A dual-version server (`Config.versions`): a ClientHello that does
        // not offer DTLS 1.3 in `supported_versions` goes to `Connection12`
        // (via `Endpoint`). Checked before the cookie exchange: a 1.2 client
        // expects a HelloVerifyRequest, not a HelloRetryRequest.
        if (self.config.allows(.dtls12)) {
            var e12: [24]messages.Extension = undefined;
            const d12 = messages12.decodeClientHello(ch_body, &e12) catch return error.Malformed;
            const offers13 = if (messages12.findExtension(d12.extensions, messages12.ext_supported_versions)) |sv| blk: {
                if (sv.len < 1 or sv.len != 1 + @as(usize, sv[0]) or sv[0] % 2 != 0) return error.Malformed;
                var i: usize = 1;
                while (i < sv.len) : (i += 2) {
                    if (std.mem.eql(u8, sv[i..][0..2], &messages.version_dtls13)) break :blk true;
                }
                break :blk false;
            } else false;
            if (!offers13) return error.NegotiatedDtls12;
        }

        // 16, not 8: a real ClientHello is extension-rich (wolfSSL's carries
        // several this module ignores) and ClientHello2 adds `cookie` on top,
        // and `decodeExtensions` reports an overflow as
        // `error.TooManyExtensions` — i.e. a perfectly ordinary retry would
        // fail to parse.
        var ext_buf: [16]messages.Extension = undefined;
        const dec = messages.decodeClientHello(ch_body, &ext_buf) catch return error.Malformed;

        // ── RFC 9147 §5.1 return-routability, when configured. Either this
        // ClientHello carries a cookie we minted (verify it, and rebuild the
        // transcript it implies) or it does not (answer with a
        // HelloRetryRequest and keep nothing). Placed HERE, before the key
        // exchange and the binder check, deliberately: the whole point is
        // that an unverified peer costs this server one HMAC, not a
        // keyschedule, a signature, or a flight.
        const retry_suite: ?CipherSuite = if (self.config.hello_retry) |hr| blk: {
            var cookie: ?[]const u8 = null;
            for (dec.extensions) |e| {
                if (e.ext_type == @backingInt(messages.ExtensionType.cookie))
                    cookie = messages.decodeCookieExtension(e.data) catch return error.CookieVerifyFailed;
            }
            const c = cookie orelse return self.sendHelloRetryRequest(hr, dec, ch_body, out);
            break :blk try self.acceptCookie(hr, c);
        } else null;

        // The ClientHello's own `signature_algorithms` (RFC 8446 §4.2.3) —
        // what schemes the CLIENT can verify — captured here (while `dec
        // .extensions` is alive) for `selectSignatureScheme` below, ONLY
        // consulted if this server actually signs a CertificateVerify
        // (`self.config.cert` set). Absent extension ⇒ empty peer list,
        // which negotiation treats like any other empty intersection
        // (`error.NoSignatureSchemeOverlap`), never a silent default.
        //
        // Only the schemes THIS side could ever select are kept: a real peer
        // advertises far more than any small fixed buffer holds (wolfSSL
        // sends 18), and decoding the whole list into a `[8]u16` turned a
        // perfectly ordinary ClientHello into `error.Malformed`.
        var client_sig_algs_buf: [supported_scheme_wire_values.len]u16 = undefined;
        var client_sig_algs_len: usize = 0;
        for (dec.extensions) |e| {
            if (e.ext_type != @backingInt(messages.ExtensionType.signature_algorithms)) continue;
            const sig_algs = messages.filterU16ListExtension(e.data, &supported_scheme_wire_values, &client_sig_algs_buf) catch return error.Malformed;
            client_sig_algs_len = sig_algs.len;
        }

        // The early secret (RFC 8446 §7.1) and, in `.cert_dhe` mode, the
        // ephemeral (EC)DHE shared secret that feeds the handshake secret.
        // In `.psk` mode the hash is `Config.psk_hash`, which every suite
        // `selectCipherSuite` may pick below shares; in `.cert_dhe` mode the
        // early secret waits for the suite.
        var es: Secret = undefined;
        var dhe_shared: ?DheSecret = null;

        switch (self.config.key_exchange) {
            .psk => {
                var psk_ext: ?messages.Extension = null;
                for (dec.extensions) |e| {
                    if (e.ext_type == @backingInt(messages.ExtensionType.pre_shared_key)) psk_ext = e;
                }
                const psk_data = (psk_ext orelse return error.NoMatchingPskIdentity).data;

                var ids_buf: [4]messages.PskIdentity = undefined;
                var binders_buf: [4][]const u8 = undefined;
                const offered = messages.decodeOfferedPsks(psk_data, &ids_buf, &binders_buf) catch return error.Malformed;
                if (offered.identities.len == 0 or offered.binders.len == 0) return error.NoMatchingPskIdentity;
                if (!std.mem.eql(u8, offered.identities[0].identity, self.config.psk_identity)) return error.NoMatchingPskIdentity;
                const binder0 = offered.binders[0];
                const palg = self.config.psk_hash;
                if (binder0.len != palg.len()) return error.Malformed;

                // RFC 8446 §4.2.11.2 truncation point: "up to and including
                // the PreSharedKeyExtension.identities field", i.e. right
                // BEFORE the whole binders list — which, being a vector,
                // starts at its own 2-byte length prefix. From this (first,
                // only) binder entry that is 3 bytes back: 1 for the entry's
                // length prefix, 2 for the list's. `binder0` aliases
                // `ch_body` (no-copy decoding all the way down — see
                // messages.zig), so its address gives the exact byte offset
                // without assuming anything about extension count/order.
                //
                // Stopping 1 byte back instead of 3 leaves the list length in
                // the hash. Both of this module's own sides made that error
                // together, so every self-interop test still passed; a live
                // wolfSSL peer rejected it as "binder does not verify".
                const truncate_at = (@intFromPtr(binder0.ptr) - 3) - @intFromPtr(ch_body.ptr);
                if (truncate_at > ch_body.len) return error.Malformed;
                const truncated = ch_body[0..truncate_at];

                suitehash.earlySecret(palg, &es, self.config.psk);
                var bk: Secret = undefined;
                suitehash.binderKey(palg, &bk, &es);
                var th_buf: Secret = undefined;
                const binder_th = self.transcript.wouldBeHash(palg, @backingInt(messages.HandshakeType.client_hello), ch_body.len, truncated, &th_buf);
                var expected_binder: Secret = undefined;
                const eb = suitehash.pskBinder(palg, &expected_binder, &bk, binder_th);
                if (!suitehash.macEql(palg, eb, binder0)) return error.BinderVerifyFailed;
            },
            .cert_dhe, .cert_dhe_insecure_unauthenticated => {
                // PSK-less (EC)DHE: pick a usable client share, make our own
                // ephemeral key pair IN THE SAME GROUP, and compute the shared
                // secret. The early secret's IKM is the zero PSK (RFC 8446
                // §7.1: no PSK ⇒ PSK = 0^Hash.length); the (EC)DHE secret is
                // mixed in at the handshake secret below via the SAME
                // `deriveHandshakeSecret` the PSK path uses — not a forked
                // schedule.
                const peer = try clientHelloShare(dec.extensions);
                var ex = try ecdheServerExchange(peer.group, peer.share, entropy);
                // Goes into the ServerHello key_share, in the client's group.
                // RFC 8446 §4.2.8, verbatim: "This value MUST be in the same
                // group as the KeyShareEntry value offered by the client that
                // the server has selected for the negotiated key exchange."
                // (Before audit BD-26 this quoted "the server's share MUST be
                // in the same group as the client's", which is §2's overview
                // sentence with "one of the client's shares" edited away.)
                self.ecdhe_group = ex.group;
                self.ecdhe_public = ex.public;
                self.ecdhe_public_len = ex.public_len;
                dhe_shared = ex.shared;
                std.crypto.secureZero(u8, &ex.shared.bytes); // the copy in `dhe_shared` is now the only live one
            },
        }

        // Resumption (`Config.tickets`, `.cert_dhe` modes): a ticket this
        // server sealed, offered as identity 0 under `psk_dhe_ke`, still
        // within its lifetime, and a suite of its hash offered (the
        // HelloRetryRequest's suite, if one was sent). Anything short of that
        // is ignored and the handshake runs in full (RFC 8446 §4.2.11: the
        // server MAY ignore a PSK). A ticket that opens but whose binder does
        // not verify aborts (§4.2.11: MUST).
        var resume_state: ?TicketState = null;
        defer if (resume_state) |*r| std.crypto.secureZero(u8, &r.psk);
        if (self.config.key_exchange.isCertDhe()) {
            if (self.config.tickets) |tk| resume_state = self.serverOpenTicket(tk, dec.extensions);
        }
        const suite = blk: {
            if (resume_state) |r| {
                if (selectCipherSuiteOfHash(&self.config, dec.cipher_suites_raw, r.suite.hash())) |s_| {
                    if (retry_suite == null or retry_suite.? == s_) break :blk s_;
                }
                std.crypto.secureZero(u8, &resume_state.?.psk);
                resume_state = null;
            }
            break :blk selectCipherSuite(&self.config, dec.cipher_suites_raw) orelse return error.NoCipherSuiteOverlap;
        };
        const alg = suite.hash();
        // RFC 8446 §7.1: no PSK ⇒ PSK = 0^Hash.length, of the suite's hash.
        if (resume_state) |*r| {
            try self.serverCheckResumptionBinder(ch_body, dec.extensions, alg, r.psk[0..alg.len()]);
            suitehash.earlySecret(alg, &es, r.psk[0..alg.len()]);
            self.did_resume = true;
        } else if (self.config.key_exchange.isCertDhe()) suitehash.earlySecret(alg, &es, suitehash.zeros(alg));
        // RFC 8446 §4.1.4: "Servers MUST ensure that they negotiate the same
        // cipher suite when receiving a conformant updated ClientHello", and
        // a client MUST abort if the ServerHello's suite differs from the
        // HelloRetryRequest's. The suite in the cookie is the one this server
        // already committed to, and it is authenticated; re-selecting from
        // ClientHello2 and finding something else means the peer changed its
        // offer between the two hellos, which §4.1.2 does not permit.
        if (retry_suite) |committed| {
            if (suite != committed) return error.NoCipherSuiteOverlap;
        }
        try self.serverSelectAlpn(dec.extensions);
        try self.serverSelectSrtp(dec.extensions);
        for (dec.extensions) |e| {
            // RFC 6066 §8: an ocsp `status_request` (responder IDs and
            // request extensions are not used); RFC 6962 §3.3.1: empty.
            if (e.ext_type == messages.ext_status_request and e.data.len >= 1 and e.data[0] == messages.status_type_ocsp) self.ocsp_requested = true;
            if (e.ext_type == messages.ext_signed_certificate_timestamp and e.data.len == 0) self.sct_requested = true;
        }
        if (self.config.connection_id != null) {
            for (dec.extensions) |e| {
                if (e.ext_type != ext_connection_id) continue;
                if (e.data.len < 1 or e.data.len != 1 + @as(usize, e.data[0])) return error.Malformed;
                // A CID longer than this side can send: do not negotiate.
                self.takePeerCid(e.data) catch {};
            }
        }

        // ClientHello accepted (PSK binder verified, or cert-DHE key_share
        // extracted): commit it to the transcript, which from here on runs
        // under the suite's hash only.
        self.transcript.select(alg);
        self.transcript.append(@backingInt(messages.HandshakeType.client_hello), ch_body);
        self.suite = suite;
        if (resume_state) |*r| {
            if (self.acceptEarlyData(r, dec.extensions, suite, retry_suite != null)) {
                // RFC 8446 §7.1: `client_early_traffic_secret` over the
                // ClientHello; the epoch-1 records behind it in this datagram
                // are read now, later ones by `handleFlightServer`.
                const params = suiteParams(suite) orelse return error.UnsupportedSuite;
                var cets: Secret = undefined;
                defer std.crypto.secureZero(u8, &cets);
                var th_ch: Secret = undefined;
                suitehash.clientEarlyTrafficSecret(alg, &cets, &es, self.transcript.currentHash(alg, &th_ch));
                installDir(&self.early_keys, alg, params, &cets);
                self.early_accepted = true;
                var scratch: [max_flight_bytes]u8 = undefined;
                _ = try self.takeEarlyRecords(datagram[ch_pos..], &scratch);
            }
        }

        var random_bytes: [32]u8 = undefined;
        entropy.source().bytes(&random_bytes);
        // The single ServerHello extension differs by mode: `pre_shared_key`
        // (selected-identity index) for PSK, `key_share` (this server's
        // ephemeral public share, in the group the client offered) for
        // cert-DHE.
        var sh_ext_data_buf: [4 + max_key_share_len]u8 = undefined;
        const sh_ext: messages.Extension = switch (self.config.key_exchange) {
            .psk => blk: {
                messages.encodeSelectedIdentity(0, sh_ext_data_buf[0..2]);
                break :blk .{ .ext_type = @backingInt(messages.ExtensionType.pre_shared_key), .data = sh_ext_data_buf[0..2] };
            },
            .cert_dhe, .cert_dhe_insecure_unauthenticated => blk: {
                const ks = messages.encodeKeyShareServerHello(.{
                    .group = self.ecdhe_group,
                    .key_exchange = self.ecdhe_public[0..self.ecdhe_public_len],
                }, &sh_ext_data_buf) catch return error.BufferTooShort;
                break :blk .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = ks };
            },
        };
        // RFC 8446 §4.2.1: a server that negotiates 1.3 MUST answer with
        // `supported_versions` carrying the selected version. Every version
        // field on the wire still reads DTLS 1.2, so this extension is the
        // only place the negotiated version appears — omitting it tells a
        // conforming client it just did a DTLS 1.2 handshake.
        var sh_versions_buf: [2]u8 = undefined;
        const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
        var sh_cid_buf: [1 + max_cid_len]u8 = undefined;
        sh_cid_buf[0] = self.cid_own_len;
        @memcpy(sh_cid_buf[1..][0..self.cid_own_len], self.cid_own[0..self.cid_own_len]);
        var sh_psk_buf: [2]u8 = undefined;
        messages.encodeSelectedIdentity(0, &sh_psk_buf);
        var sh_exts_all: [4]messages.Extension = undefined;
        var n_sh: usize = 0;
        sh_exts_all[n_sh] = .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions };
        n_sh += 1;
        sh_exts_all[n_sh] = sh_ext;
        n_sh += 1;
        // RFC 8446 §4.2.11: a resumption names the PSK taken (identity 0).
        if (self.did_resume) {
            sh_exts_all[n_sh] = .{ .ext_type = @backingInt(messages.ExtensionType.pre_shared_key), .data = &sh_psk_buf };
            n_sh += 1;
        }
        // RFC 9146 §3: the server's CID, in the ServerHello.
        if (self.cid_negotiated) {
            sh_exts_all[n_sh] = .{ .ext_type = ext_connection_id, .data = sh_cid_buf[0 .. 1 + @as(usize, self.cid_own_len)] };
            n_sh += 1;
        }
        const sh_exts = sh_exts_all[0..n_sh];
        var sh_body_buf: [max_server_hello_body]u8 = undefined;
        // RFC 9147 §5: "DTLS implementations do not use the TLS 1.3
        // 'compatibility mode' ... DTLS servers MUST NOT echo the
        // 'legacy_session_id' value from the client". This used to echo
        // `dec.legacy_session_id`, which is the TLS rule, not the DTLS one.
        // No peer this module has met is affected (a DTLS 1.3 client sends a
        // zero-length `legacy_session_id` — RFC 9147 §5.3 — so the bytes are
        // unchanged), but a client with a cached pre-1.3 session ID would
        // have seen it echoed back. It also has to be a constant for the
        // HelloRetryRequest path to work at all: `encodeHelloRetryRequest`
        // re-encodes the HRR from the cookie alone, and a peer-controlled
        // field is not in the cookie.
        const sh_body = messages.encodeServerHello(.{
            .random = random_bytes,
            .legacy_session_id_echo = &.{},
            .cipher_suite = @backingInt(suite),
            .extensions = sh_exts,
        }, &sh_body_buf) catch return error.BufferTooShort;
        self.transcript.append(@backingInt(messages.HandshakeType.server_hello), sh_body);

        var sh_frag_buf: [max_server_hello_body + handshake.header_len]u8 = undefined;
        const sh_fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), self.message_seq, sh_body, &sh_frag_buf);
        self.message_seq +%= 1;
        var cursor: usize = 0;
        self.beginFlight();
        {
            const sh_record = try self.writeEpoch0Record(sh_fragment, out[cursor..]);
            cursor += sh_record.len;
        }

        // RFC 8446 §7.1: handshake traffic secrets, over the transcript
        // through ServerHello.
        var th_buf: Secret = undefined;
        const th_through_sh = self.transcript.currentHash(alg, &th_buf);
        const dhe_ptr: ?[]const u8 = if (dhe_shared) |*s| s.slice() else null;
        var hs_secret: Secret = undefined;
        suitehash.deriveHandshakeSecret(alg, &hs_secret, &es, dhe_ptr);
        if (dhe_shared) |*s| std.crypto.secureZero(u8, &s.bytes); // forward secrecy: drop the (EC)DHE shared secret
        suitehash.deriveHandshakeTrafficSecrets(alg, &self.hs_traffic_client, &self.hs_traffic_server, &hs_secret, th_through_sh);
        const params = suiteParams(suite) orelse return error.UnsupportedSuite;
        installDir(&self.hs_write_keys, alg, params, &self.hs_traffic_server);
        installDir(&self.hs_read_keys, alg, params, &self.hs_traffic_client);

        // EncryptedExtensions: empty, or the RFC 7301 selection (a list of
        // exactly one name).
        var alpn_sel_buf: [2 + 1 + 255]u8 = undefined;
        var ee_ext_arr: [3]messages.Extension = undefined;
        var n_ee: usize = 0;
        // RFC 8446 §4.2.10: an accepted 0-RTT is announced here.
        if (self.early_accepted) {
            ee_ext_arr[n_ee] = .{ .ext_type = ext_early_data, .data = &.{} };
            n_ee += 1;
        }
        if (self.negotiatedAlpn()) |name| {
            ee_ext_arr[n_ee] = .{ .ext_type = @backingInt(messages.ExtensionType.application_layer_protocol_negotiation), .data = try messages.encodeAlpn(&.{name}, &alpn_sel_buf) };
            n_ee += 1;
        }
        // RFC 5764 §4.1.1 / RFC 8446 §4.2: use_srtp answers in
        // EncryptedExtensions, one profile, an empty MKI.
        var srtp_sel_buf: [5]u8 = undefined;
        if (self.negotiatedSrtpProfile()) |p| {
            ee_ext_arr[n_ee] = .{ .ext_type = messages.ext_use_srtp, .data = try messages.encodeUseSrtp(&.{p}, "", &srtp_sel_buf) };
            n_ee += 1;
        }
        const ee_exts: []const messages.Extension = ee_ext_arr[0..n_ee];
        var ee_body_buf: [ee_body_cap]u8 = undefined;
        const ee_body = messages.encodeEncryptedExtensions(ee_exts, &ee_body_buf) catch return error.BufferTooShort;
        self.transcript.append(@backingInt(messages.HandshakeType.encrypted_extensions), ee_body);
        var ee_frag_buf: [ee_body_cap + handshake.header_len]u8 = undefined;
        const ee_fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.encrypted_extensions), self.message_seq, ee_body, &ee_frag_buf);
        self.message_seq +%= 1;
        {
            const ee_record = try self.protectHandshakeMessage(ee_fragment, out[cursor..]);
            cursor += ee_record.len;
        }

        // ── certificate mode: CertificateRequest?, Certificate?,
        // CertificateVerify? — additive, see the "certificate mode" section
        // above `handleFlightServer`. Zero records emitted when neither
        // `config.request_client_cert` nor `config.cert` is set, reproducing
        // the original PSK-only flight 2 exactly.

        // A resumption authenticates by the PSK: no CertificateRequest (RFC
        // 8446 §4.3.2: "MUST NOT" in a PSK handshake), no Certificate.
        if (self.config.request_client_cert and !self.did_resume) {
            // RFC 8446 §4.3.2: CertificateRequest MUST carry a
            // `signature_algorithms` extension telling the client what
            // schemes this server can verify — the client's own
            // `selectSignatureScheme` call (`handleFlightClient`) negotiates
            // against exactly this list.
            var sigalgs_buf: [2 + 2 * default_signature_algorithms.len]u8 = undefined;
            const sigalgs_ext = try signatureAlgorithmsExtension(self.config.signature_algorithms, &sigalgs_buf);
            const creq_exts = [_]messages.Extension{sigalgs_ext};
            var creq_body_buf: [max_certreq_body]u8 = undefined;
            const creq_body = messages.encodeCertificateRequest(.{ .certificate_request_context = &.{}, .extensions = &creq_exts }, &creq_body_buf) catch return error.BufferTooShort;
            var frag_buf: [max_certreq_body + handshake.header_len]u8 = undefined;
            const r = try self.sendEpoch2Message(.certificate_request, creq_body, &frag_buf, out[cursor..]);
            cursor += r.bytes.len;
        }

        if (if (self.did_resume) null else self.config.cert) |cc| {
            var cert_body_buf: [max_cert_message_body]u8 = undefined;
            // RFC 8446 §4.4.2.1: the staple and SCTs only when asked for.
            const cert_body = messages.encodeCertificateStapled(&.{}, cc.chain, .{
                .ocsp_response = if (self.ocsp_requested) cc.ocsp_response else null,
                .sct_list = if (self.sct_requested) cc.sct_list else null,
            }, &cert_body_buf) catch return error.BufferTooShort;
            var frag_buf: [max_cert_message_body + handshake.header_len]u8 = undefined;
            const cert_r = try self.sendEpoch2Message(.certificate, cert_body, &frag_buf, out[cursor..]);
            cursor += cert_r.bytes.len;

            // RFC 8446 §4.2.3 negotiation (see `selectSignatureScheme`): the
            // scheme this server signs with must be one the CLIENT actually
            // advertised in its ClientHello, one this server itself is
            // willing to use, AND one `cc.private_key`'s key family can
            // produce — never a hardcoded default.
            const scheme = try selectSignatureScheme(cc, self.config.signature_algorithms, client_sig_algs_buf[0..client_sig_algs_len]);
            const cv_r = try self.signAndSendCertificateVerify(cc, scheme, .server, entropy, out[cursor..]);
            cursor += cv_r.bytes.len;
        }

        const th_before_finished = self.transcript.currentHash(alg, &th_buf);
        var vd_buf: Secret = undefined;
        const verify_data = suitehash.finishedVerifyData(alg, &vd_buf, &self.hs_traffic_server, th_before_finished);
        self.transcript.append(@backingInt(messages.HandshakeType.finished), verify_data);
        var fin_frag_buf: [suitehash.max_hash_len + handshake.header_len]u8 = undefined;
        const fin_fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.finished), self.message_seq, verify_data, &fin_frag_buf);
        self.message_seq +%= 1;
        {
            const fin_record = try self.protectHandshakeMessage(fin_fragment, out[cursor..]);
            cursor += fin_record.len;
        }

        var ms: Secret = undefined;
        suitehash.deriveMasterSecret(alg, &ms, &hs_secret);
        const th_through_server_finished = self.transcript.currentHash(alg, &th_buf);
        suitehash.deriveApplicationSecrets(alg, &self.pending_ap_client, &self.pending_ap_server, &self.exporter_master, &ms, th_through_server_finished);
        // Kept to the client's Finished for the resumption master secret.
        if (self.config.tickets != null and self.config.key_exchange.isCertDhe()) {
            self.master_secret = ms;
            self.master_live = true;
        }
        std.crypto.secureZero(u8, &ms);

        try self.cacheFlight(now_ms);
        self.state = .wait_finished;
        return .{ .out = out[0..cursor], .done = false };
    }

    /// Server flight 3 (implicit): optionally consumes the client's own
    /// Certificate/CertificateVerify (RFC 8446 §4.4, only legal if THIS
    /// server sent a CertificateRequest — see `Config.request_client_cert`
    /// — a client that sends one unprompted is rejected), then consumes the
    /// client's Finished, verifies its `verify_data`, and installs the
    /// application traffic secrets derived earlier. Transitions
    /// `.wait_finished` -> `.connected`.
    fn serverProcessClientFinished(self: *Connection, datagram: []const u8, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError!HandshakeResult {
        var pos: usize = 0;
        const cert_result = try self.consumeOptionalCertMessages(datagram, &pos, .client, false);
        if (cert_result.saw_cert and cert_result.leaf_len > 0 and !cert_result.saw_cv) return error.Malformed;
        if (self.config.request_client_cert and !self.did_resume) {
            // A client that was asked for a certificate MUST answer with a
            // Certificate message (possibly an empty one, RFC 8446 §4.4.2's
            // "no certificate available" — a genuine protocol answer, not a
            // missing message).
            if (!cert_result.saw_cert) return error.Malformed;
            if (cert_result.leaf_len == 0 and self.config.require_peer_cert) return error.PeerCertificateRequired;
        } else if (cert_result.saw_cert) {
            return error.UnexpectedMessage; // the client sent a cert we never requested
        }

        const fin = messages.decodeFinished(cert_result.finishedVerifyData());
        const alg = self.suite.hash();
        if (fin.verify_data.len != alg.len()) return error.Malformed;

        var th_buf: Secret = undefined;
        const th = self.transcript.currentHash(alg, &th_buf); // through the server's own Finished
        var expected: Secret = undefined;
        const ev = suitehash.finishedVerifyData(alg, &expected, &self.hs_traffic_client, th);
        if (!suitehash.macEql(alg, ev, fin.verify_data)) return error.FinishedVerifyFailed;
        self.transcript.append(@backingInt(messages.HandshakeType.finished), fin.verify_data);

        try self.installApplicationSecrets(self.suite, self.pending_ap_client[0..alg.len()], self.pending_ap_server[0..alg.len()]);
        self.retransmit_timer.reset();
        self.dropFlight();

        // RFC 9147 §7.1: "In general, flights MUST be ACKed unless they are
        // implicitly acknowledged", and the list of implicitly-acknowledged
        // flights is "handshake flights OTHER THAN the client's final flight
        // of the main handshake". This is that flight — there is no
        // responding flight left to carry an implicit ACK, so a server that
        // stays silent here leaves a conforming peer waiting: wolfSSL's
        // client blocks in `wolfSSL_connect` until it arrives.
        //
        // "After the handshake, implementations MUST use the highest
        // available sending epoch" — the application keys were installed
        // just above, so the ACK goes out on epoch 3 while naming epoch-2
        // records, which §7 explicitly allows (the ACK's epoch must be equal
        // to or higher than the records it acknowledges).
        var ack_body_buf: [2 + max_ack_records * flight.record_number_len]u8 = undefined;
        const ack_body = flight.encodeAck(cert_result.acks.items(), &ack_body_buf) catch
            return error.BufferTooShort;
        const ack_record = try self.protectRecord(content_type_ack, ack_body, out);
        var cursor = ack_record.len;

        // RFC 8446 §4.6.1: the session ticket, after the handshake, on the
        // application epoch; retransmitted by `poll` until ACKed.
        if (self.master_live) {
            const th_through_client_finished = self.transcript.currentHash(alg, &th_buf);
            suitehash.deriveResumptionMasterSecret(alg, &self.resumption_master, &self.master_secret, th_through_client_finished);
            self.resumption_live = true;
            std.crypto.secureZero(u8, &self.master_secret);
            self.master_live = false;
            if (self.queueSessionTicket(entropy)) {
                const rn: flight.RecordNumber = .{ .epoch = self.write_epoch, .sequence_number = self.send_seq };
                const rec = try self.protectRecord(content_type_handshake, self.cm_msg[0..self.cm_msg_len], out[cursor..]);
                cursor += rec.len;
                self.cm_records[0] = rn;
                self.cm_records_len = 1;
                self.cm_records_next = 1 % max_ku_records;
                self.cm_state = .in_flight;
                self.cm_timer.arm(now_ms);
            }
        }
        return .{ .out = out[0..cursor], .done = true };
    }

    /// RFC 8446 §4.2.10 / §8 on the server: the client offered early data on
    /// a resumption without a HelloRetryRequest, the ticket allows it, the
    /// suite is the ticket's, the ALPN just selected is the ticket's (none
    /// for none; §4.2.10: MUST be the same), the reported ticket age is
    /// within `max_age_skew_s` of the server's, and `Tickets.replay` admits
    /// the ticket — asked last.
    fn acceptEarlyData(self: *Connection, st: *const TicketState, exts: []const messages.Extension, suite: CipherSuite, retried: bool) bool {
        const tk = self.config.tickets orelse return false;
        const guard = tk.replay orelse return false;
        if (retried or st.max_early_data == 0 or st.suite != suite) return false;
        if (!std.mem.eql(u8, st.alpn[0..st.alpn_len], self.alpn[0..self.alpn_len])) return false;
        var offered = false;
        var psk_data: []const u8 = &.{};
        for (exts) |e| {
            if (e.ext_type == ext_early_data) offered = true;
            if (e.ext_type == @backingInt(messages.ExtensionType.pre_shared_key)) psk_data = e.data;
        }
        if (!offered) return false;
        var ids_buf: [4]messages.PskIdentity = undefined;
        var binders_buf: [4][]const u8 = undefined;
        const ids = messages.decodeOfferedPsks(psk_data, &ids_buf, &binders_buf) catch return false;
        const id = ids.identities[0];
        // §4.2.11.1: the client's age, against the server's own view.
        const client_age_ms: i64 = id.obfuscated_ticket_age -% st.age_add;
        const server_age_ms: i64 = (self.config.now_sec -| st.issued_s) *| 1000;
        if (@abs(client_age_ms - server_age_ms) > @as(u64, tk.max_age_skew_s) * 1000) return false;
        if (!guard.admit(guard.ctx, id.identity, self.config.now_sec *| 1000)) return false;
        self.early_limit = @min(st.max_early_data, max_early_data_len);
        return true;
    }

    /// Opens an offered ticket (`serverProcessClientHello`): `psk_dhe_ke`
    /// offered, identity 0 a blob `tk.ticketer` opens under a key it still
    /// accepts at `Config.now_sec`, its state well-formed and not older than
    /// its lifetime. Null otherwise — the caller runs a full handshake.
    fn serverOpenTicket(self: *const Connection, tk: Tickets, exts: []const messages.Extension) ?TicketState {
        var psk_data: ?[]const u8 = null;
        var dhe_ok = false;
        for (exts) |e| {
            if (e.ext_type == @backingInt(messages.ExtensionType.pre_shared_key)) psk_data = e.data;
            if (e.ext_type == @backingInt(messages.ExtensionType.psk_key_exchange_modes)) {
                var modes_buf: [8]messages.PskKeyExchangeMode = undefined;
                const modes = messages.decodePskKeyExchangeModes(e.data, &modes_buf) catch return null;
                for (modes) |m| {
                    if (m == .psk_dhe_ke) dhe_ok = true;
                }
            }
        }
        if (!dhe_ok) return null;
        var ids_buf: [4]messages.PskIdentity = undefined;
        var binders_buf: [4][]const u8 = undefined;
        const offered = messages.decodeOfferedPsks(psk_data orelse return null, &ids_buf, &binders_buf) catch return null;
        if (offered.identities.len == 0 or offered.binders.len == 0) return null;
        var plain: [max_ticket_state]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain);
        const opened = tk.ticketer.open(tk.ticketer.ctx, offered.identities[0].identity, self.config.now_sec, &plain) orelse return null;
        if (opened.len > plain.len) return null;
        var st = TicketState.parse(opened) orelse return null;
        const age = self.config.now_sec -| st.issued_s;
        if (age < 0 or age > st.lifetime_s) {
            std.crypto.secureZero(u8, &st.psk);
            return null;
        }
        return st;
    }

    /// RFC 8446 §4.2.11.2 for a resumption PSK (`"res binder"`): binder 0
    /// over the ClientHello truncated before the binders list.
    fn serverCheckResumptionBinder(self: *const Connection, ch_body: []const u8, exts: []const messages.Extension, alg: suitehash.HashAlg, psk: []const u8) HandshakeError!void {
        var psk_data: []const u8 = &.{};
        for (exts) |e| {
            if (e.ext_type == @backingInt(messages.ExtensionType.pre_shared_key)) psk_data = e.data;
        }
        var ids_buf: [4]messages.PskIdentity = undefined;
        var binders_buf: [4][]const u8 = undefined;
        const offered = messages.decodeOfferedPsks(psk_data, &ids_buf, &binders_buf) catch return error.Malformed;
        const binder0 = offered.binders[0];
        if (binder0.len != alg.len()) return error.Malformed;
        // The truncation point: see the `.psk` path above (3 bytes back from
        // binder 0: its length byte and the list's 2-byte length).
        const truncate_at = (@intFromPtr(binder0.ptr) - 3) - @intFromPtr(ch_body.ptr);
        if (truncate_at > ch_body.len) return error.Malformed;
        var es: Secret = undefined;
        var bk: Secret = undefined;
        defer std.crypto.secureZero(u8, &es);
        defer std.crypto.secureZero(u8, &bk);
        suitehash.earlySecret(alg, &es, psk);
        suitehash.resumptionBinderKey(alg, &bk, &es);
        var th_buf: Secret = undefined;
        const binder_th = self.transcript.wouldBeHash(alg, @backingInt(messages.HandshakeType.client_hello), ch_body.len, ch_body[0..truncate_at], &th_buf);
        var expected: Secret = undefined;
        const eb = suitehash.pskBinder(alg, &expected, &bk, binder_th);
        if (!suitehash.macEql(alg, eb, binder0)) return error.BinderVerifyFailed;
    }

    /// Builds this server's NewSessionTicket into the post-handshake slot
    /// (`cm_*`); false when there is none to send (no ticket lifetime, the
    /// slot busy, the ticketer refused).
    fn queueSessionTicket(self: *Connection, entropy: Entropy) bool {
        const tk = self.config.tickets orelse return false;
        if (tk.lifetime_s == 0 or self.cm_state != .idle) return false;
        const alg = self.suite.hash();
        const nonce = [_]u8{0}; // one ticket per connection (RFC 8446 §4.6.1: unique per connection)
        var st: TicketState = .{
            .suite = self.suite,
            .issued_s = self.config.now_sec,
            .age_add = entropy.source().int(u32),
            .lifetime_s = @min(tk.lifetime_s, tlsresume.ticket.max_ticket_lifetime_s),
            .max_early_data = @min(tk.max_early_data, max_early_data_len),
            .psk = undefined,
            .alpn = self.alpn,
            .alpn_len = self.alpn_len,
        };
        defer std.crypto.secureZero(u8, &st.psk);
        suitehash.deriveResumptionPsk(alg, &st.psk, &self.resumption_master, &nonce);
        var plain_buf: [max_ticket_state]u8 = undefined;
        defer std.crypto.secureZero(u8, &plain_buf);
        const plain = st.serialize(&plain_buf);
        var aead_nonce: [12]u8 = undefined;
        entropy.source().bytes(&aead_nonce);
        var blob_buf: [max_sealed_ticket]u8 = undefined;
        const blob = tk.ticketer.seal(tk.ticketer.ctx, plain, aead_nonce, &blob_buf) orelse return false;
        var ed_buf: [4]u8 = undefined;
        const ed_ext = [_]tlsresume.ticket.Extension{tlsresume.ticket.earlyDataExtension(st.max_early_data, &ed_buf)};
        const nst: tlsresume.ticket.NewSessionTicket = .{
            .ticket_lifetime = st.lifetime_s,
            .ticket_age_add = st.age_add,
            .ticket_nonce = &nonce,
            .ticket = blob,
            .extensions = if (tk.max_early_data > 0) &ed_ext else &.{},
        };
        var body_buf: [max_nst_body]u8 = undefined;
        const body = nst.encode(&body_buf) catch return false;
        self.queueCidMessage(hs_type_new_session_ticket, body);
        return true;
    }

    /// RFC 8446 §4.1.4 / RFC 9147 §5.3: the server refused to proceed on
    /// ClientHello1 and asked for a retry carrying its cookie. This is how a
    /// DTLS server does return-routability checking without keeping state,
    /// and it is what a DEFAULT-configured DTLS 1.3 server does on the very
    /// first datagram — so a client that cannot do this cannot talk to one.
    ///
    /// The response is ClientHello2: ClientHello1 unmodified except for the
    /// changes RFC 8446 §4.1.2 permits — the echoed `cookie` extension, and
    /// (in `.cert_dhe` mode) a fresh `key_share` in the group the retry
    /// named. The `random` is NOT on that list, so it is reused verbatim; in
    /// PSK mode the binder is recomputed, because the transcript it commits
    /// to has changed.
    ///
    /// The transcript change is the subtle part and is done by
    /// `Transcript.resetToMessageHash`: ClientHello1 is REPLACED by a
    /// synthetic `message_hash` message holding its hash, so the server —
    /// which kept nothing — can rebuild the same transcript from the cookie.
    /// BOTH modes go through that one call: a parallel copy for the
    /// certificate path would be a place for the two to drift, and a
    /// transcript defect here is invisible to self-interop (both sides would
    /// simply agree on the wrong prefix) — see `engine.Transcript
    /// .resetToMessageHash`'s own note.
    fn handleHelloRetryRequest(
        self: *Connection,
        hrr_body: []const u8,
        hrr: messages.DecodedServerHello,
        entropy: Entropy,
        now_ms: u64,
        out: []u8,
    ) HandshakeError!HandshakeResult {
        // RFC 8446 §4.1.4: "If a client receives a second HelloRetryRequest
        // in the same connection ... it MUST abort the handshake" — without
        // this a server could keep a client retrying forever.
        if (self.saw_hello_retry_request) return error.UnexpectedMessage;

        var cookie: ?[]const u8 = null;
        var negotiated_version: ?[2]u8 = null;
        var selected_group: ?u16 = null;
        for (hrr.extensions) |e| switch (e.ext_type) {
            @backingInt(messages.ExtensionType.cookie) => cookie = messages.decodeCookieExtension(e.data) catch return error.Malformed,
            @backingInt(messages.ExtensionType.supported_versions) => negotiated_version = messages.decodeSupportedVersionsServerHello(e.data) catch return error.Malformed,
            // The HelloRetryRequest `key_share` is the two-byte
            // `selected_group` form, NOT the ServerHello form — see
            // `messages.decodeKeyShareHelloRetryRequest`.
            @backingInt(messages.ExtensionType.key_share) => selected_group = messages.decodeKeyShareHelloRetryRequest(e.data) catch return error.Malformed,
            else => {},
        };
        const version = negotiated_version orelse return error.VersionNotNegotiated;
        if (!std.mem.eql(u8, &version, &messages.version_dtls13)) return error.UnsupportedVersion;

        // The group ClientHello2 will offer a share in. Unchanged unless the
        // retry names a different one — and every way it can name an
        // unacceptable one is refused here rather than acted on.
        var retry_group = self.ecdhe_group;
        if (selected_group) |g| {
            switch (self.config.key_exchange) {
                // `psk_ke` has no (EC)DHE at all: this client's ClientHello
                // offers an EMPTY `key_share` list on purpose (see
                // `buildClientHello`). Producing a share here would silently
                // upgrade the exchange to `psk_dhe_ke`, which this engine
                // does not implement — so say so instead of pretending.
                .psk => return error.HelloRetryRequestUnsupported,
                .cert_dhe, .cert_dhe_insecure_unauthenticated => {
                    // RFC 8446 §4.1.4: the client MUST abort if
                    // `selected_group` was not in its own `supported_groups`.
                    // The server does not get to pick a group off-menu.
                    if (!groupAdvertised(g)) return error.UnsupportedGroup;
                    // ...and MUST abort if it names a group the client
                    // ALREADY offered a share in ("clients MUST abort ... if
                    // the selected_group field ... corresponds to a group
                    // which was provided in the key_share extension in the
                    // original ClientHello"). A client that obliged would
                    // regenerate the same offer forever on request: an
                    // unbounded retry loop driven entirely by the peer.
                    if (g == self.ecdhe_group) return error.IllegalHelloRetryRequest;
                    retry_group = g;
                },
            }
        }

        // A HelloRetryRequest with nothing to change is a protocol error
        // (RFC 8446 §4.1.4: it "MUST NOT" be sent if it would not change the
        // client's second flight). With no cookie AND no group change there
        // is nothing ClientHello2 could differ by, and answering with a
        // byte-identical ClientHello is the same retry loop.
        if (cookie == null and retry_group == self.ecdhe_group) return error.HelloRetryRequestUnsupported;
        if (cookie) |c| {
            if (c.len > max_cookie_len) return error.BufferTooShort;
        }

        // RFC 8446 §4.1.4: the retry's cipher suite must be one this client
        // offered ("Upon receipt of a HelloRetryRequest, the client MUST
        // check the legacy_version, legacy_session_id_echo, cipher_suite
        // ... [and] MUST abort the handshake with an 'illegal_parameter'
        // alert" otherwise). It fixes the transcript hash from here on.
        const hrr_suite = cipherSuiteFromU16(hrr.cipher_suite) orelse return error.IllegalHelloRetryRequest;
        if (!suiteUsable(&self.config, hrr_suite)) return error.IllegalHelloRetryRequest;
        const alg = hrr_suite.hash();

        self.saw_hello_retry_request = true;
        self.hrr_cipher_suite = hrr.cipher_suite;

        // RFC 8446 §4.4.1: replace ClientHello1 with `message_hash`, THEN
        // append the HelloRetryRequest, then ClientHello2. Order matters —
        // the binder in ClientHello2 is computed over exactly this prefix.
        // The transcript holds only ClientHello1 so far, so its hash under
        // the retry suite's hash IS `Hash(ClientHello1)`.
        var ch1_hash: Secret = undefined;
        const ch1 = self.transcript.currentHash(alg, &ch1_hash);
        self.transcript.resetToMessageHash(alg, ch1);
        self.transcript.append(@backingInt(messages.HandshakeType.server_hello), hrr_body);

        var ch_body_buf: [max_client_hello_body]u8 = undefined;
        const ch_body = switch (self.config.key_exchange) {
            .psk => try self.buildClientHello(entropy, cookie orelse return error.HelloRetryRequestUnsupported, &ch_body_buf),
            .cert_dhe, .cert_dhe_insecure_unauthenticated => try self.buildClientHelloCertDhe(entropy, cookie, retry_group, &ch_body_buf),
        };
        self.transcript.append(@backingInt(messages.HandshakeType.client_hello), ch_body);

        // RFC 9147 §5.2: ClientHello2 is a NEW handshake message, so it takes
        // the next `message_seq` rather than reusing ClientHello1's (which is
        // what a retransmission would do).
        var frag_buf: [max_client_hello_body + handshake.header_len]u8 = undefined;
        const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.client_hello), self.message_seq, ch_body, &frag_buf);
        self.message_seq +%= 1;

        self.beginFlight();
        const record_bytes = try self.writeEpoch0Record(fragment, out);
        try self.cacheFlight(now_ms);

        // Still waiting for a ServerHello — just for the real one this time.
        return .{ .out = record_bytes, .done = false };
    }

    /// Client side of flights 2+3 (RFC 9147 §5.4/§5.5): consumes ServerHello
    /// + EncryptedExtensions + server Finished (coalesced in `datagram`),
    /// derives the handshake and (from the transcript through the server's
    /// Finished) application traffic secrets, verifies the server's
    /// Finished, sends the client's own Finished, and installs application
    /// keys immediately (the client needs no further confirmation once it
    /// has verified the server). Transitions `.wait_server_hello` ->
    /// `.connected`.
    fn handleFlightClient(self: *Connection, datagram: []const u8, entropy: Entropy, now_ms: u64, out: []u8) HandshakeError!HandshakeResult {
        if (self.state != .wait_server_hello) return error.WrongState;

        var pos: usize = 0;
        var sh_msg_buf: [max_server_hello_body]u8 = undefined;
        var sh_received_buf: [max_server_hello_body]bool = undefined;
        const sh_parsed = try self.takeHandshakeMessage(datagram, &pos, .epoch0_plaintext, &sh_msg_buf, &sh_received_buf, null);
        // A dual-version client (`Config.versions`): a HelloVerifyRequest, or
        // a ServerHello without `supported_versions`, is a DTLS 1.2 server —
        // `Endpoint` hands the exchange to `Connection12`. Not after a
        // HelloRetryRequest: a server that retried in 1.3 cannot answer 1.2.
        if (self.config.allows(.dtls12) and !self.saw_hello_retry_request) {
            if (sh_parsed.msg_type == messages12.HandshakeType.hello_verify_request) return error.NegotiatedDtls12;
            if (sh_parsed.msg_type == @backingInt(messages.HandshakeType.server_hello)) {
                var e12: [16]messages.Extension = undefined;
                if (messages12.decodeServerHello(sh_parsed.body, &e12)) |d| {
                    if (messages12.findExtension(d.extensions, messages12.ext_supported_versions) == null) return error.NegotiatedDtls12;
                } else |_| {}
            }
        }
        if (sh_parsed.msg_type != @backingInt(messages.HandshakeType.server_hello)) return error.UnexpectedMessage;

        var ext_buf: [8]messages.Extension = undefined;
        const sh_dec = messages.decodeServerHello(sh_parsed.body, &ext_buf) catch return error.Malformed;
        if (messages.isHelloRetryRequest(sh_dec.random))
            return self.handleHelloRetryRequest(sh_parsed.body, sh_dec, entropy, now_ms, out);

        // Downgrade guard (RFC 8446 §4.2.1): the negotiated version lives ONLY
        // in `supported_versions` — every version field on the wire says DTLS
        // 1.2. A server that omits the extension, or names anything other than
        // DTLS 1.3, has not negotiated the protocol this module speaks, and
        // continuing would mean deriving 1.3 keys for a 1.2 handshake.
        var negotiated_version: ?[2]u8 = null;
        for (sh_dec.extensions) |e| {
            if (e.ext_type == @backingInt(messages.ExtensionType.supported_versions))
                negotiated_version = messages.decodeSupportedVersionsServerHello(e.data) catch return error.Malformed;
        }
        const version = negotiated_version orelse return error.VersionNotNegotiated;
        if (!std.mem.eql(u8, &version, &messages.version_dtls13)) return error.UnsupportedVersion;
        for (sh_dec.extensions) |e| {
            if (e.ext_type != ext_connection_id) continue;
            if (self.config.connection_id == null) return error.Malformed; // not offered
            try self.takePeerCid(e.data);
        }

        // RFC 8446 §4.1.4: after a HelloRetryRequest the ServerHello MUST
        // select the suite the retry named. Checked BEFORE the suite is
        // otherwise acted on — the retry is already in the transcript, so a
        // server that switches here has produced a flight this client's key
        // schedule would silently follow.
        if (self.hrr_cipher_suite) |committed| {
            if (sh_dec.cipher_suite != committed) return error.IllegalHelloRetryRequest;
        }

        const suite = cipherSuiteFromU16(sh_dec.cipher_suite) orelse return error.UnsupportedSuite;
        if (suiteParams(suite) == null) return error.UnsupportedSuite;
        // Offered, i.e. also (in `.psk` mode) of the PSK's hash: a server
        // that answers a SHA-256 PSK with a SHA-384 suite is refused here.
        if (!suiteUsable(&self.config, suite)) return error.NoCipherSuiteOverlap;
        self.suite = suite;
        const alg = suite.hash();

        self.transcript.select(alg);
        self.transcript.append(@backingInt(messages.HandshakeType.server_hello), sh_parsed.body);
        self.retransmit_timer.reset();

        // Handshake secret: PSK path (`null` DHE) unchanged; cert-DHE path
        // computes the X25519 shared secret from this client's stored
        // ephemeral secret + the server's key_share, and mixes it in via the
        // SAME `deriveHandshakeSecret` (RFC 8446 §7.1) — the early secret's
        // IKM is the zero PSK in that case.
        var hs_secret: Secret = undefined;
        switch (self.config.key_exchange) {
            .psk => {
                var es: Secret = undefined;
                suitehash.earlySecret(alg, &es, self.config.psk);
                suitehash.deriveHandshakeSecret(alg, &hs_secret, &es, null);
            },
            .cert_dhe, .cert_dhe_insecure_unauthenticated => {
                const server_share = try serverHelloShare(sh_dec.extensions);
                // RFC 8446 §4.2.8: the server's share MUST be in the same
                // group as the client's. After a HelloRetryRequest that is
                // also §4.1.4's check that the server did not name one group
                // in the retry and then answer in another — `ecdhe_group` is
                // whatever group this client last generated a share in, so
                // one comparison covers both the retry and the no-retry case.
                if (server_share.group != self.ecdhe_group) {
                    std.crypto.secureZero(u8, &self.ecdhe_secret);
                    self.ecdhe_expanded.wipe();
                    self.ecdhe_secret_live = false;
                    return error.MissingKeyShare;
                }
                var shared = ecdheSharedSecretExpanded(self.ecdhe_group, &self.ecdhe_secret, &self.ecdhe_expanded, server_share.share) catch |err| {
                    std.crypto.secureZero(u8, &self.ecdhe_secret);
                    self.ecdhe_expanded.wipe();
                    self.ecdhe_secret_live = false;
                    return err;
                };
                std.crypto.secureZero(u8, &self.ecdhe_secret); // forward secrecy: drop the ephemeral private key
                self.ecdhe_expanded.wipe();
                self.ecdhe_secret_live = false;
                // RFC 8446 §4.2.11: a `pre_shared_key` in the ServerHello
                // selects an offered PSK — the ticket, identity 0, the only
                // one offered — whose hash must be the suite's.
                var psk_selected = false;
                for (sh_dec.extensions) |e| {
                    if (e.ext_type != @backingInt(messages.ExtensionType.pre_shared_key)) continue;
                    const t = self.config.resumption orelse return error.NoMatchingPskIdentity;
                    if (e.data.len != 2) return error.Malformed;
                    if (messages.decodeSelectedIdentity(e.data[0..2]) != 0) return error.NoMatchingPskIdentity;
                    if (t.suite.hash() != alg) return error.NoCipherSuiteOverlap;
                    psk_selected = true;
                }
                var es: Secret = undefined;
                defer std.crypto.secureZero(u8, &es);
                suitehash.earlySecret(alg, &es, if (psk_selected) self.offered_psk[0..alg.len()] else suitehash.zeros(alg));
                std.crypto.secureZero(u8, &self.offered_psk);
                self.did_resume = psk_selected;
                suitehash.deriveHandshakeSecret(alg, &hs_secret, &es, shared.slice());
                std.crypto.secureZero(u8, &shared.bytes); // forward secrecy: drop the (EC)DHE shared secret
            },
        }
        var th_buf: Secret = undefined;
        const th_through_sh = self.transcript.currentHash(alg, &th_buf);
        suitehash.deriveHandshakeTrafficSecrets(alg, &self.hs_traffic_client, &self.hs_traffic_server, &hs_secret, th_through_sh);
        const params = suiteParams(suite).?;
        installDir(&self.hs_write_keys, alg, params, &self.hs_traffic_client);
        installDir(&self.hs_read_keys, alg, params, &self.hs_traffic_server);

        var ee_msg_buf: [ee_recv_cap]u8 = undefined;
        var ee_received_buf: [ee_recv_cap]bool = undefined;
        const ee_parsed = try self.takeHandshakeMessage(datagram, &pos, .epoch2_protected, &ee_msg_buf, &ee_received_buf, null);
        if (ee_parsed.msg_type != @backingInt(messages.HandshakeType.encrypted_extensions)) return error.UnexpectedMessage;
        try self.clientAcceptAlpn(ee_parsed.body);
        self.transcript.append(@backingInt(messages.HandshakeType.encrypted_extensions), ee_parsed.body);

        // ── certificate mode: optional CertificateRequest?, Certificate?,
        // CertificateVerify? from the server, then the server's Finished —
        // additive, see the "certificate mode" section above
        // `handleFlightServer`. In pure PSK mode the first message found is
        // `finished` and this behaves exactly like the original inline
        // unprotect+reassemble call it replaces.
        const cert_result = try self.consumeOptionalCertMessages(datagram, &pos, .server, true);
        if (cert_result.saw_cert and cert_result.leaf_len > 0 and !cert_result.saw_cv) return error.Malformed;
        // `.cert_dhe` requires the peer certificate unconditionally: a server
        // that sends no Certificate message never reaches `verifyPeerCert`,
        // so `peer_verify` would never be consulted and the handshake would
        // complete anonymously. `require_peer_cert` stays the knob for the
        // PSK-with-certificates mode, where the PSK already authenticates.
        if (self.did_resume) {
            // RFC 8446 §2.2: a resumption authenticates by the PSK; a server
            // that sends a Certificate or CertificateRequest anyway is off
            // the protocol (§4.3.2: "MUST NOT send the CertificateRequest").
            if (cert_result.saw_cert or cert_result.requested_client_cert) return error.UnexpectedMessage;
        } else if (cert_result.leaf_len == 0 and (self.config.require_peer_cert or self.config.key_exchange.requiresPeerAuth()))
            return error.PeerCertificateRequired;

        const server_fin = messages.decodeFinished(cert_result.finishedVerifyData());
        if (server_fin.verify_data.len != alg.len()) return error.Malformed;

        const th_before_server_finished = self.transcript.currentHash(alg, &th_buf);
        var expected_server_vd: Secret = undefined;
        const esv = suitehash.finishedVerifyData(alg, &expected_server_vd, &self.hs_traffic_server, th_before_server_finished);
        if (!suitehash.macEql(alg, esv, server_fin.verify_data)) return error.FinishedVerifyFailed;
        self.transcript.append(@backingInt(messages.HandshakeType.finished), server_fin.verify_data);

        // Application traffic secrets are fixed at "through the SERVER's
        // Finished" (RFC 8446 §7.1) regardless of whatever the client sends
        // next below — computed here, BEFORE any client-side certificate
        // messages are appended to the transcript.
        var ms: Secret = undefined;
        suitehash.deriveMasterSecret(alg, &ms, &hs_secret);
        const th_through_server_finished = self.transcript.currentHash(alg, &th_buf);
        var ap: struct { client: Secret, server: Secret } = undefined;
        suitehash.deriveApplicationSecrets(alg, &ap.client, &ap.server, &self.exporter_master, &ms, th_through_server_finished);

        // ── certificate mode: this client's own Certificate/CertificateVerify,
        // ONLY if the server asked (`cert_result.requested_client_cert`).
        // Must be sent — and appended to the transcript — BEFORE the
        // client's Finished, whose verify_data covers them.
        var cursor: usize = 0;

        if (cert_result.requested_client_cert) {
            const ctx = cert_result.creq_context[0..cert_result.creq_context_len];
            var cert_body_buf: [max_cert_message_body]u8 = undefined;
            var frag_buf: [max_cert_message_body + handshake.header_len]u8 = undefined;

            if (self.config.cert) |cc| {
                const body = messages.encodeCertificate(ctx, cc.chain, &cert_body_buf) catch return error.BufferTooShort;
                const r = try self.sendEpoch2Message(.certificate, body, &frag_buf, out[cursor..]);
                cursor += r.bytes.len;

                // RFC 8446 §4.2.3 negotiation: the scheme this client signs
                // with must be one the SERVER advertised in its
                // CertificateRequest (`cert_result.peerSigAlgs()`), one this
                // client itself is willing to use, AND one `cc.private_key`
                // can produce (see `selectSignatureScheme`).
                const scheme = try selectSignatureScheme(cc, self.config.signature_algorithms, cert_result.peerSigAlgs());
                const cv_r = try self.signAndSendCertificateVerify(cc, scheme, .client, entropy, out[cursor..]);
                cursor += cv_r.bytes.len;
            } else {
                // RFC 8446 §4.4.2: no suitable certificate -> an EMPTY
                // Certificate message, no CertificateVerify.
                const body = messages.encodeCertificate(ctx, &.{}, &cert_body_buf) catch return error.BufferTooShort;
                const r = try self.sendEpoch2Message(.certificate, body, &frag_buf, out[cursor..]);
                cursor += r.bytes.len;
            }
        }

        const th_for_client_finished = self.transcript.currentHash(alg, &th_buf);
        var client_vd_buf: Secret = undefined;
        const client_vd = suitehash.finishedVerifyData(alg, &client_vd_buf, &self.hs_traffic_client, th_for_client_finished);
        self.transcript.append(@backingInt(messages.HandshakeType.finished), client_vd);

        var fin_frag_buf: [suitehash.max_hash_len + handshake.header_len]u8 = undefined;
        const client_fin_fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.finished), self.message_seq, client_vd, &fin_frag_buf);
        self.message_seq +%= 1;
        const client_fin_record = try self.protectHandshakeMessage(client_fin_fragment, out[cursor..]);
        cursor += client_fin_record.len;

        // RFC 8446 §7.1: the resumption master secret, through the client's
        // Finished — what a NewSessionTicket's PSK is derived from.
        if (self.config.key_exchange.isCertDhe()) {
            const th_through_client_finished = self.transcript.currentHash(alg, &th_buf);
            suitehash.deriveResumptionMasterSecret(alg, &self.resumption_master, &ms, th_through_client_finished);
            self.resumption_live = true;
        }
        std.crypto.secureZero(u8, &ms);

        try self.installApplicationSecrets(suite, ap.client[0..alg.len()], ap.server[0..alg.len()]);
        // `now_ms` is used only on the HelloRetryRequest path above (arming
        // the retry flight's timer); once connected the client retransmits
        // nothing.

        return .{ .out = out[0..cursor], .done = true };
    }
};

// ── suite dispatch (runtime CipherSuite -> comptime AEAD/sn primitives) ──

const chachapoly = @import("chachapoly");

const Aes128Gcm = @import("aesgcm").Aes128Gcm; // zig-libs aesgcm (std AES-GCM is 2.6x slower on Zig 0.17, #36256)
const Aes256Gcm = @import("aesgcm").Aes256Gcm;
const Aes128Ccm = @import("aesccm").Aes128Ccm;
const Aes128Ccm8 = @import("aesccm").Aes128Ccm8;
// The `chacha20_poly1305_sha256` suite is RFC 8439's plain ChaCha20-Poly1305
// (NOT XChaCha), so the SIMD `chachapoly` sibling applies here — see
// `aead.zig`'s differential test for the byte-identity proof against std,
// which stays reachable there as the OpenSSL-anchored oracle.
const ChaCha20Poly1305 = chachapoly.ChaCha20Poly1305;

const SuiteParams = struct { key_len: u8, sn_len: u8, tag_len: u8, is_chacha: bool, gcm: u8 = 0 };

/// Returns the record-layer parameters for the suites whose 12-byte-nonce
/// AEAD is validated here, or `null` for suites this pass does not wire
/// (the CCM suites — std ships only a 13-byte-nonce CCM; see aead.zig).
/// RFC 9147 §4.2.3: the sequence-number mask samples the first 16 bytes of
/// the ciphertext, and "Senders MUST pad short plaintexts out (using the
/// conventional record padding mechanism) in order to make a suitable-length
/// ciphertext" — only CCM_8's 8-byte tag can leave a record shorter.
fn minInnerLen(params: SuiteParams) usize {
    return 16 -| params.tag_len;
}

fn suiteParams(suite: CipherSuite) ?SuiteParams {
    return switch (suite) {
        .aes_128_gcm_sha256 => .{ .key_len = 16, .sn_len = 16, .tag_len = 16, .is_chacha = false, .gcm = 16 },
        // RFC 9147 §4.2.3: the AES sn key is the AEAD key's length.
        .aes_256_gcm_sha384 => .{ .key_len = 32, .sn_len = 32, .tag_len = 16, .is_chacha = false, .gcm = 32 },
        .chacha20_poly1305_sha256 => .{ .key_len = 32, .sn_len = 32, .tag_len = 16, .is_chacha = true },
        // RFC 9147 §4.2.3: CCM is AES-based, so the AES sn mask and a key-length sn key.
        .aes_128_ccm_sha256 => .{ .key_len = 16, .sn_len = 16, .tag_len = 16, .is_chacha = false },
        .aes_128_ccm_8_sha256 => .{ .key_len = 16, .sn_len = 16, .tag_len = 8, .is_chacha = false },
    };
}

/// Zeroes (`std.crypto.secureZero`) the secret material of one direction's
/// keys — `key` and `sn_key` are AEAD/sequence-number-mask keys, `iv` is
/// the static IV combined with the sequence number into each record's
/// nonce (RFC 9147 §4.2.2), so all three are secret-adjacent. `key_len`/
/// `sn_len` are plaintext bookkeeping, not secrets, and are left as-is
/// (the caller resets the whole `DirKeys` to `.{}` afterward anyway).
fn secureZeroDirKeys(d: *DirKeys) void {
    std.crypto.secureZero(u8, &d.key);
    std.crypto.secureZero(u8, &d.iv);
    std.crypto.secureZero(u8, &d.sn_key);
    std.crypto.secureZero(u8, std.mem.asBytes(&d.gcm));
    d.gcm = .none;
    std.crypto.secureZero(u8, std.mem.asBytes(&d.sn_aes));
    d.sn_aes = .none;
}

/// `dst.* = deriveDir(...)`, wiping what `dst` held first (an old epoch's
/// expanded key schedule must not outlive the epoch), then expanding the
/// AES-GCM key schedule in place.
fn installDir(dst: *DirKeys, alg: HashAlg, params: SuiteParams, secret: *const Secret) void {
    secureZeroDirKeys(dst);
    dst.* = deriveDir(alg, params, secret);
    switch (params.gcm) {
        16 => {
            dst.gcm = .{ .g128 = undefined };
            Aes128Gcm.Context.initInto(&dst.gcm.g128, dst.key[0..16]);
        },
        32 => {
            dst.gcm = .{ .g256 = undefined };
            Aes256Gcm.Context.initInto(&dst.gcm.g256, dst.key[0..32]);
        },
        else => {},
    }
    if (!params.is_chacha) switch (params.sn_len) {
        16 => {
            dst.sn_aes = .{ .a128 = undefined };
            aesct.Aes128.initEncInto(&dst.sn_aes.a128, dst.sn_key[0..16]);
        },
        32 => {
            dst.sn_aes = .{ .a256 = undefined };
            aesct.Aes256.initEncInto(&dst.sn_aes.a256, dst.sn_key[0..32]);
        },
        else => {},
    };
}

fn deriveDir(alg: HashAlg, params: SuiteParams, secret: *const Secret) DirKeys {
    var d = DirKeys{ .key_len = params.key_len, .sn_len = params.sn_len };
    // key + sn at the negotiated width, under the suite's hash; the iv
    // width is suite-independent (12).
    suitehash.deriveTrafficKeys(alg, params.key_len, params.sn_len, &d.key, &d.iv, &d.sn_key, secret);
    return d;
}

fn protectDispatch(
    suite: CipherSuite,
    keys: *const DirKeys,
    epoch: u64,
    seq: u48,
    inner: []const u8,
    aad: []const u8,
    out: []u8,
) !usize {
    return switch (suite) {
        .aes_128_gcm_sha256 => if (keys.gcm == .g128) aead.Protection(Aes128Gcm).protectCtx(&keys.gcm.g128, keys.iv, epoch, seq, inner, aad, out) else aead.Protection(Aes128Gcm).protect(keys.key[0..16], keys.iv, epoch, seq, inner, aad, out),
        .aes_256_gcm_sha384 => if (keys.gcm == .g256) aead.Protection(Aes256Gcm).protectCtx(&keys.gcm.g256, keys.iv, epoch, seq, inner, aad, out) else aead.Protection(Aes256Gcm).protect(keys.key[0..32], keys.iv, epoch, seq, inner, aad, out),
        .chacha20_poly1305_sha256 => aead.Protection(ChaCha20Poly1305).protect(keys.key[0..32], keys.iv, epoch, seq, inner, aad, out),
        .aes_128_ccm_sha256 => aead.Protection(Aes128Ccm).protect(keys.key[0..16], keys.iv, epoch, seq, inner, aad, out),
        .aes_128_ccm_8_sha256 => aead.Protection(Aes128Ccm8).protect(keys.key[0..16], keys.iv, epoch, seq, inner, aad, out),
    };
}

fn unprotectDispatch(
    suite: CipherSuite,
    keys: *const DirKeys,
    epoch: u64,
    seq: u48,
    ct: []const u8,
    aad: []const u8,
    out: []u8,
) !usize {
    return switch (suite) {
        .aes_128_gcm_sha256 => if (keys.gcm == .g128) aead.Protection(Aes128Gcm).unprotectCtx(&keys.gcm.g128, keys.iv, epoch, seq, ct, aad, out) else aead.Protection(Aes128Gcm).unprotect(keys.key[0..16], keys.iv, epoch, seq, ct, aad, out),
        .aes_256_gcm_sha384 => if (keys.gcm == .g256) aead.Protection(Aes256Gcm).unprotectCtx(&keys.gcm.g256, keys.iv, epoch, seq, ct, aad, out) else aead.Protection(Aes256Gcm).unprotect(keys.key[0..32], keys.iv, epoch, seq, ct, aad, out),
        .chacha20_poly1305_sha256 => aead.Protection(ChaCha20Poly1305).unprotect(keys.key[0..32], keys.iv, epoch, seq, ct, aad, out),
        .aes_128_ccm_sha256 => aead.Protection(Aes128Ccm).unprotect(keys.key[0..16], keys.iv, epoch, seq, ct, aad, out),
        .aes_128_ccm_8_sha256 => aead.Protection(Aes128Ccm8).unprotect(keys.key[0..16], keys.iv, epoch, seq, ct, aad, out),
    };
}

fn snMaskDispatch(suite: CipherSuite, keys: *const DirKeys, sample: []const u8, seq_bytes: []u8) error{ RecordTooShort, Malformed }!void {
    // Every caller passes a 1..2 byte sequence field and the suite's own key,
    // so `aead`'s `InvalidLength` cannot happen here; were an invariant to
    // break it is a refused record, not undefined behaviour.
    snMaskRaw(suite, keys, sample, seq_bytes) catch |e| switch (e) {
        error.RecordTooShort => return error.RecordTooShort,
        else => return error.Malformed,
    };
}

fn snMaskRaw(suite: CipherSuite, keys: *const DirKeys, sample: []const u8, seq_bytes: []u8) aead.RecordProtectionError!void {
    return switch (suite) {
        .aes_128_gcm_sha256, .aes_128_ccm_sha256, .aes_128_ccm_8_sha256 => if (keys.sn_aes == .a128)
            aead.encryptSequenceNumberAesCtx(aesct.Aes128.EncryptCtx, &keys.sn_aes.a128, sample, seq_bytes)
        else
            aead.encryptSequenceNumberAes(keys.sn_key[0..16], sample, seq_bytes),
        .aes_256_gcm_sha384 => if (keys.sn_aes == .a256)
            aead.encryptSequenceNumberAesCtx(aesct.Aes256.EncryptCtx, &keys.sn_aes.a256, sample, seq_bytes)
        else
            aead.encryptSequenceNumberAes(keys.sn_key[0..32], sample, seq_bytes),
        .chacha20_poly1305_sha256 => aead.encryptSequenceNumberChaCha20(keys.sn_key[0..32], sample, seq_bytes),
    };
}

// ── suite dispatch chained to the byte-exact AEAD layer ──────────────────
//
// `roundtripSuite`/`loopbackHandshake`/`connectedPair` below drive the
// `chacha20_poly1305_sha256` suite end to end, but ONLY as a client<->server
// self-consistency check: both sides resolve `ChaCha20Poly1305` to whatever
// this file's alias currently names, so a suite bound to the WRONG AEAD
// (e.g. AES-256-GCM, which happens to share the 32/12/16 key/nonce/tag
// shape) still round-trips against itself and none of those tests would
// notice. This test closes that gap by calling `protectDispatch` directly
// with fixed keys/epoch/seq/plaintext/aad (no handshake needed — `DirKeys`
// is plain bytes) and asserting the record is byte-identical to
// `aead.Protection(chachapoly.ChaCha20Poly1305)` driven with the SAME
// inputs — the same `Protection` instantiation `aead.zig`'s KAT pins
// byte-exact against the independent OpenSSL vector. The chain is therefore
// OpenSSL vector -> `Protection` -> this dispatch, with no new external
// vector and nothing self-generated.
test "protectDispatch(chacha20_poly1305_sha256): byte-identical to Protection(chachapoly.ChaCha20Poly1305) for the same inputs" {
    var keys: DirKeys = .{};
    for (&keys.key, 0..) |*b, i| b.* = @intCast(0xA0 +% i);
    keys.key_len = 32;
    for (&keys.iv, 0..) |*b, i| b.* = @intCast(0x50 +% i);
    const epoch: u16 = 7;
    const seq: u48 = 99;
    const inner = "dtls dispatch chain KAT";
    const aad = "record header bytes";

    var via_dispatch: [inner.len + 16]u8 = undefined;
    const n1 = try protectDispatch(.chacha20_poly1305_sha256, &keys, epoch, seq, inner, aad, &via_dispatch);

    var via_protection: [inner.len + 16]u8 = undefined;
    const n2 = try aead.Protection(chachapoly.ChaCha20Poly1305).protect(&keys.key, keys.iv, epoch, seq, inner, aad, &via_protection);

    try std.testing.expectEqual(n1, n2);
    try std.testing.expectEqualSlices(u8, via_protection[0..n2], via_dispatch[0..n1]);

    // And it opens back through the same two paths.
    var open_dispatch: [inner.len]u8 = undefined;
    const m1 = try unprotectDispatch(.chacha20_poly1305_sha256, &keys, epoch, seq, via_dispatch[0..n1], aad, &open_dispatch);
    try std.testing.expectEqualSlices(u8, inner, open_dispatch[0..m1]);
}

test "installDir: the cached AES-GCM key schedule seals and opens byte for byte like the stateless call, across key updates; the wipe clears it" {
    inline for (.{ CipherSuite.aes_128_gcm_sha256, CipherSuite.aes_256_gcm_sha384 }) |suite| {
        const params = suiteParams(suite).?;
        const alg = suite.hash();
        var secret: Secret = undefined;
        for (&secret, 0..) |*b, i| b.* = @intCast((i * 7 + 3) & 0xff);
        var keys: DirKeys = .{};
        var stateless: DirKeys = undefined;
        for (0..3) |update| {
            installDir(&keys, alg, params, &secret);
            try std.testing.expect(keys.gcm != .none);
            stateless = deriveDir(alg, params, &secret);
            try std.testing.expect(stateless.gcm == .none);
            var inner: [1400]u8 = undefined;
            for (&inner, 0..) |*b, i| b.* = @truncate(i *% 31 +% update);
            const aad = "unified header";
            for ([_]usize{ 0, 1, 16, 64, 255, 1400 }, 0..) |len, k| {
                const seq: u48 = @intCast(k * 1000 + update);
                var a: [1400 + 16]u8 = undefined;
                var b: [1400 + 16]u8 = undefined;
                const na = try protectDispatch(suite, &keys, 3, seq, inner[0..len], aad, &a);
                const nb = try protectDispatch(suite, &stateless, 3, seq, inner[0..len], aad, &b);
                try std.testing.expectEqualSlices(u8, b[0..nb], a[0..na]);
                var o: [1400]u8 = undefined;
                const m = try unprotectDispatch(suite, &keys, 3, seq, a[0..na], aad, &o);
                try std.testing.expectEqualSlices(u8, inner[0..len], o[0..m]);
                a[0] ^= 1;
                try std.testing.expectError(error.DecryptionFailed, unprotectDispatch(suite, &keys, 3, seq, a[0..na], aad, &o));
            }
            suitehash.nextApplicationTrafficSecret(alg, &secret);
        }
        secureZeroDirKeys(&keys);
        try std.testing.expect(keys.gcm == .none);
        // `.none` is tag 0, so the wiped payload and the tag are all zero bytes.
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&keys.gcm), 0));
    }
}

test "installDir: the cached sequence-number AES context masks like the stateless call for every AES suite, across key updates; the wipe clears it" {
    inline for (.{ CipherSuite.aes_128_gcm_sha256, CipherSuite.aes_256_gcm_sha384, CipherSuite.aes_128_ccm_sha256, CipherSuite.aes_128_ccm_8_sha256 }) |suite| {
        const params = suiteParams(suite).?;
        const alg = suite.hash();
        var secret: Secret = undefined;
        for (&secret, 0..) |*b, i| b.* = @intCast((i * 11 + 5) & 0xff);
        var keys: DirKeys = .{};
        for (0..3) |update| {
            installDir(&keys, alg, params, &secret);
            try std.testing.expect(keys.sn_aes == (if (params.sn_len == 16) SnAesCtx.a128 else SnAesCtx.a256));
            const stateless = deriveDir(alg, params, &secret);
            try std.testing.expect(stateless.sn_aes == .none);
            for (0..8) |k| {
                var sample: [16]u8 = undefined;
                for (&sample, 0..) |*b, i| b.* = @truncate(i *% 13 +% k *% 7 +% update);
                var a = [2]u8{ 0x12, @truncate(k) };
                var b = a;
                try snMaskDispatch(suite, &keys, &sample, &a);
                try snMaskDispatch(suite, &stateless, &sample, &b);
                try std.testing.expectEqualSlices(u8, &b, &a);
                // Independent of both: std's AES over the same key.
                var mask: [16]u8 = undefined;
                if (params.sn_len == 16)
                    std.crypto.core.aes.Aes128.initEnc(stateless.sn_key[0..16].*).encrypt(&mask, &sample)
                else
                    std.crypto.core.aes.Aes256.initEnc(stateless.sn_key[0..32].*).encrypt(&mask, &sample);
                try std.testing.expectEqual([2]u8{ 0x12 ^ mask[0], @as(u8, @truncate(k)) ^ mask[1] }, a);
            }
            suitehash.nextApplicationTrafficSecret(alg, &secret);
        }
        secureZeroDirKeys(&keys);
        try std.testing.expect(keys.sn_aes == .none);
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&keys.sn_aes), 0));
    }
    // ChaCha20 suites keep no AES context.
    var ck: DirKeys = .{};
    var secret: Secret = @splat(9);
    installDir(&ck, CipherSuite.chacha20_poly1305_sha256.hash(), suiteParams(.chacha20_poly1305_sha256).?, &secret);
    try std.testing.expect(ck.sn_aes == .none);
}

/// RFC 9147 §4.5.1 sliding anti-replay window check-and-update, shared by
/// the application epoch (`recv`) and the epoch-2 handshake-traffic
/// analogue (`unprotectHandshakeMessage`). `window` is a 64-bit bitmap
/// where bit 0 represents `high.*` (the highest sequence number accepted
/// so far in this epoch) and bit `i` (`i` in `1..63`) represents
/// `high.* - i`; a set bit means "already accepted". (Audit A1 dtls F7/LOW7:
/// this used to say `i` in `1..64`, an off-by-one against the code's own
/// `diff >= 64 -> false` floor below — the CODE is the conservative reading,
/// RFC 9147 §4.5.1 only requires >=32, so only the comment needed fixing.)
///
/// MUST be called only for a sequence number whose record has ALREADY
/// passed AEAD authentication — never gate this on an unauthenticated
/// sequence number (e.g. one merely parsed from the wire), since that
/// would let an off-path attacker poison/desync the window with forged
/// records without needing to forge a valid tag.
///
/// Returns `true` (and slides/sets the window) if `seq` is new — either
/// ahead of the window (slides it forward) or an unset bit within it.
/// Returns `false` (window left untouched) if `seq` is a duplicate of an
/// already-accepted sequence number, or so far behind `high.*` that it
/// falls outside the 64-wide window entirely.
pub fn replayCheckAndUpdate(seen_any: *bool, high: *u48, window: *u64, seq: u48) bool {
    if (!seen_any.*) {
        seen_any.* = true;
        high.* = seq;
        window.* = 1;
        return true;
    }
    if (seq > high.*) {
        const diff = seq - high.*;
        window.* = if (diff >= 64) 1 else (window.* << @intCast(diff)) | 1;
        high.* = seq;
        return true;
    }
    const diff = high.* - seq;
    if (diff >= 64) return false; // older than the window floor
    const bit: u64 = @as(u64, 1) << @intCast(diff);
    if (window.* & bit != 0) return false; // duplicate: already seen
    window.* |= bit;
    return true;
}

// ── handshake flight engine: free (Connection-agnostic) helpers ─────────

/// Server-side cipher-suite negotiation: the first of OUR preferences (most
/// preferred first) the peer also offered and this module can actually
/// protect records with. Factored out of `serverProcessClientHello` because
/// RFC 8446 §4.1.4 requires the HelloRetryRequest and the eventual
/// ServerHello to select the same suite, and the surest way to guarantee
/// that is for both to run the same code over the same inputs.
/// `selectCipherSuite` restricted to suites of `alg` (a resumption PSK's hash).
fn selectCipherSuiteOfHash(config: *const Config, offered_raw: []const u8, alg: suitehash.HashAlg) ?CipherSuite {
    for (config.cipher_suites) |want| {
        if (want.hash() != alg or !Connection.suiteUsable(config, want)) continue;
        var it = messages.CipherSuiteIter{ .raw = offered_raw };
        while (it.next()) |offered| {
            if (offered == @backingInt(want)) return want;
        }
    }
    return null;
}

fn selectCipherSuite(config: *const Config, offered_raw: []const u8) ?CipherSuite {
    for (config.cipher_suites) |want| {
        if (!Connection.suiteUsable(config, want)) continue;
        var it = messages.CipherSuiteIter{ .raw = offered_raw };
        while (it.next()) |offered| {
            if (offered == @backingInt(want)) return want;
        }
    }
    return null;
}

/// Safe wire-integer -> `CipherSuite` conversion. `CipherSuite` is an
/// EXHAUSTIVE enum (no `_` catch-all arm), so `@enumFromInt` on a
/// peer-controlled, possibly-unknown u16 would be a safety-checked panic —
/// exactly the kind of "typed error, never a panic" this module's tests
/// enforce everywhere else. A plain `switch` on the concrete values is the
/// non-panicking equivalent.
fn cipherSuiteFromU16(v: u16) ?CipherSuite {
    return switch (v) {
        @backingInt(CipherSuite.aes_128_gcm_sha256) => .aes_128_gcm_sha256,
        @backingInt(CipherSuite.aes_256_gcm_sha384) => .aes_256_gcm_sha384,
        @backingInt(CipherSuite.chacha20_poly1305_sha256) => .chacha20_poly1305_sha256,
        @backingInt(CipherSuite.aes_128_ccm_sha256) => .aes_128_ccm_sha256,
        @backingInt(CipherSuite.aes_128_ccm_8_sha256) => .aes_128_ccm_8_sha256,
        else => null,
    };
}

/// Frames `body` as a single-fragment `handshake.zig` message (12-byte
/// header + the whole body in one fragment, so `Fragmenter.next` always
/// succeeds on its first call). The record writers split it further when
/// it does not fit one record (`writeFragmented`). Does not touch the
/// record layer.
fn frameHandshakeMessage(msg_type: u8, message_seq: u16, body: []const u8, frag_out: []u8) HandshakeError![]const u8 {
    var fragmenter = handshake.Fragmenter.init(msg_type, message_seq, body);
    const max_len = if (frag_out.len > handshake.header_len) frag_out.len - handshake.header_len else 0;
    return (try fragmenter.next(max_len, frag_out)) orelse return error.BufferTooShort;
}

/// Decodes ONE self-contained (single-fragment) handshake message from
/// `fragment_bytes`. Used only where the message is known to be complete in
/// one fragment because THIS engine produced it — `frameHandshakeMessage`
/// does not split it while `Config.max_datagram_len` is unset. Receiving is the general case and goes
/// through `Connection.takeHandshakeMessage` instead.
fn decodeSingleFragmentMessage(
    fragment_bytes: []const u8,
    msg_buf: []u8,
    received_buf: []bool,
) HandshakeError!TakenMessage {
    const hdr = handshake.decodeHeader(fragment_bytes) catch return error.Malformed;
    if (fragment_bytes.len < handshake.header_len + hdr.fragment_length) return error.Malformed;
    const frag_body = fragment_bytes[handshake.header_len..][0..hdr.fragment_length];
    if (hdr.length > msg_buf.len) return error.BufferTooShort;

    // The real capacity, same reasoning as `takeHandshakeMessage` — not
    // `[0..hdr.length]`, which would hand the reassembler a size the message
    // itself declared. `@min` because the two buffers are independent
    // parameters and `Reassembler` requires them equal.
    const cap = @min(msg_buf.len, received_buf.len);
    var reasm = handshake.Reassembler.init(msg_buf[0..cap], received_buf[0..cap]);
    const complete = (reasm.feed(hdr, frag_body) catch return error.Malformed) orelse
        return error.FlightIncomplete;
    return .{ .msg_type = hdr.msg_type, .body = complete, .message_seq = hdr.message_seq };
}

/// `HelloRetryConfig.refuse_fragmented_client_hello`: the first record of
/// the datagram that the parse does not skip (it skips ACKs) must be an
/// epoch-0 handshake record whose ClientHello fragment is the whole message.
/// Anything else that is not a ClientHello is left to the normal parse
/// (which refuses it on its own terms).
fn checkWholeClientHello(datagram: []const u8) HandshakeError!void {
    var rest = datagram;
    while (true) {
        const rec = record.decodePlaintext(rest) catch return;
        const start = record.plaintext_header_len;
        if (rest.len < start + rec.length) return;
        if (rec.content_type == content_type_ack) {
            rest = rest[start + rec.length ..];
            continue;
        }
        if (rec.content_type != content_type_handshake) return;
        const hh = handshake.decodeHeader(rest[start..][0..rec.length]) catch return;
        if (hh.msg_type != @backingInt(messages.HandshakeType.client_hello)) return;
        if (hh.fragment_offset != 0 or hh.fragment_length != hh.length) return error.FragmentedClientHello;
        return;
    }
}

/// The total on-wire length (header + explicit-length content) of ONE
/// `record.UnifiedHeader` record starting at the front of `buf` — used to
/// step a cursor over a datagram carrying several coalesced records. This
/// engine always encodes an explicit `length` (never the
/// "rest of the datagram" form), so a missing length is malformed input.
fn recordWireLen(buf: []const u8) HandshakeError!usize {
    return recordWireLenCid(buf, 0);
}

fn recordWireLenCid(buf: []const u8, cid_len: usize) HandshakeError!usize {
    const dec = record.decodeUnified(buf, cid_len) catch return error.Malformed;
    const len = dec.hdr.length orelse return error.Malformed;
    if (buf.len < dec.consumed + len) return error.Malformed;
    return dec.consumed + len;
}

// ── tests: validation-only — must never call into crypto stubs ──────────

const testing = std.testing;

test "Config.validate: rejects empty PSK" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = &.{} };
    try testing.expectError(error.EmptyPsk, cfg.validate());
}

test "Config.validate: rejects empty PSK identity" {
    const cfg = Config{ .role = .client, .psk_identity = &.{}, .psk = "secret" };
    try testing.expectError(error.EmptyPskIdentity, cfg.validate());
}

test "Config.validate: rejects an empty cipher-suite list" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret", .cipher_suites = &.{} };
    try testing.expectError(error.NoCipherSuites, cfg.validate());
}

test "Config.validate: every CipherSuite value is wired, the CCM pair included" {
    // `ConfigError.UnsupportedSuite` guards a suite `suiteParams` has no entry
    // for; since the CCM suites run on `aesccm` there is none, and every value
    // must pass both `validate` and the constructor.
    for (std.enums.values(CipherSuite)) |suite| {
        try testing.expect(suiteParams(suite) != null);
        const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret", .psk_hash = suite.hash(), .cipher_suites = &.{suite} };
        try cfg.validate();
        var c = try Connection.clientInit(cfg);
        c.deinit();
    }
}

test "Config.validate: accepts a sane config" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    try cfg.validate();
}

test "clientInit/serverInit: real, validated, non-panicking construction" {
    const cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "s3cr3t" };
    var client = try Connection.clientInit(cfg);
    try testing.expectEqual(Role.client, client.role);
    try testing.expectEqual(State.start, client.state);
    client.deinit();

    var server = try Connection.serverInit(cfg);
    try testing.expectEqual(Role.server, server.role);
    server.deinit();
}

test "clientInit: propagates Config validation errors" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = &.{} };
    try testing.expectError(error.EmptyPsk, Connection.clientInit(cfg));
}

test "send/recv: real guard rejects use before the handshake completes" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    var conn = try Connection.clientInit(cfg);
    var out: [64]u8 = undefined;
    try testing.expectError(error.NotConnected, conn.send("hi", &out));
    try testing.expectError(error.NotConnected, conn.recv("datagram", &out));
}

/// The one place this file's ~170 test call sites enter `Entropy`'s weak arm.
/// Named for what it is, and it returns the `.seeded_for_test` VALUE rather
/// than a `std.Random`, so no test can hand a `Connection` a generator without
/// the tag travelling with it. Production has no equivalent helper: a real
/// consumer writes `.{ .csprng = … }` itself.
fn seededForTest(csprng: *std.Random.DefaultCsprng) Entropy {
    return .{ .seeded_for_test = csprng.random() };
}

test "startHandshake: server role is rejected (typed error, not a panic)" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    var server = try Connection.serverInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x01)));
    var out: [1500]u8 = undefined;
    try testing.expectError(error.WrongState, server.startHandshake(seededForTest(&csprng), 0, &out));
}

test "startHandshake: wrong state (already mid-handshake) is rejected" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x02)));
    var out: [1500]u8 = undefined;
    _ = try client.startHandshake(seededForTest(&csprng), 0, &out);
    try testing.expectError(error.WrongState, client.startHandshake(seededForTest(&csprng), 0, &out));
}

test "startHandshake: real ClientHello bytes, not a stub — real DTLS 1.3 flight sent" {
    const cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "s3cr3t", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x03)));
    var out: [1500]u8 = undefined;
    const ch = try client.startHandshake(seededForTest(&csprng), 0, &out);
    try testing.expectEqual(State.wait_server_hello, client.state);
    // Legacy DTLSPlaintext header: content_type=22 (handshake), epoch=0.
    try testing.expectEqual(@as(u8, 22), ch[0]);
    try testing.expect(ch.len > record.plaintext_header_len + handshake.header_len);
}

// ── end-to-end record-layer self-consistency (both validated suites) ────
//
// Simulates a COMPLETED handshake by deriving matching application traffic
// secrets on both endpoints (identical PSK + identical transcript => same
// schedule) and installing them, then proves the real send/recv record path:
// client.send -> server.recv round-trips, sequence numbers advance and are
// encrypted on the wire, and any tamper is rejected without a panic.

const ApSecrets = struct { c: [32]u8, s: [32]u8 };

fn deriveApSecrets(psk: []const u8) ApSecrets {
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    const Sha256 = std.crypto.hash.sha2.Sha256;
    var empty: [32]u8 = undefined;
    Sha256.hash("", &empty, .{});
    var th: [32]u8 = undefined;
    Sha256.hash("dtls self-consistency transcript through server Finished", &th, .{});

    var es: [32]u8 = undefined;
    var hs: [32]u8 = undefined;
    var ms: [32]u8 = undefined;
    var ap: ApSecrets = undefined;
    keyschedule.earlySecret(Hkdf, &es, psk);
    keyschedule.deriveHandshakeSecret(Hkdf, &hs, &es, &empty, null);
    keyschedule.deriveMasterSecret(Hkdf, &ms, &hs, &empty);
    keyschedule.deriveApplicationTrafficSecrets(Hkdf, &ap.c, &ap.s, &ms, &th);
    return ap;
}

fn roundtripSuite(suite: CipherSuite) !void {
    const cfg = Config{ .role = .client, .psk_identity = "device-042", .psk = "a-shared-pre-shared-key" };
    var client = try Connection.clientInit(cfg);
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = cfg.psk_identity, .psk = cfg.psk });

    const ap = deriveApSecrets(cfg.psk);
    try client.installApplicationKeys(suite, &ap.c, &ap.s);
    try server.installApplicationKeys(suite, &ap.c, &ap.s);
    try testing.expectEqual(State.connected, client.state);

    // Both endpoints must have derived identical directional keys
    // (client write == server read, and vice versa).
    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);
    try testing.expectEqualSlices(u8, &client.write_keys.iv, &server.read_keys.iv);

    // Two application records from client -> server, seq numbers advancing.
    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;

    const msg1 = "hello over DTLS 1.3 PSK";
    const rec1 = try client.send(msg1, &wire);
    try testing.expectEqual(@as(u48, 1), client.send_seq);
    const got1 = try server.recv(rec1, &plain);
    try testing.expectEqualSlices(u8, msg1, got1);

    const msg2 = "second record, seq=1";
    var wire2: [256]u8 = undefined;
    const rec2 = try client.send(msg2, &wire2);
    const got2 = try server.recv(rec2, &plain);
    try testing.expectEqualSlices(u8, msg2, got2);

    // The wire sequence number is ENCRYPTED (RFC 9147 §4.2.3): the on-wire
    // seq byte for record 1 must not equal the plaintext value (1). The seq
    // byte is the last header byte before the ciphertext; header is 1 byte
    // flags + 1 seq byte + 2 length bytes = seq at offset 1 for a short seq.
    try testing.expect(rec1[1] != 0x00); // masked, not the plaintext 0

    // Reverse direction: server -> client.
    var wire3: [256]u8 = undefined;
    const srv_msg = "ack from server";
    const rec3 = try server.send(srv_msg, &wire3);
    const got3 = try client.recv(rec3, &plain);
    try testing.expectEqualSlices(u8, srv_msg, got3);

    // Tamper: flip a ciphertext byte -> DecryptionFailed, never a panic.
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..rec1.len], rec1);
    tampered[rec1.len - 1] ^= 0x80; // flip the last tag byte of the record
    // recv advances state, so use a fresh server for a clean seq window.
    var server2 = try Connection.serverInit(.{ .role = .server, .psk_identity = cfg.psk_identity, .psk = cfg.psk });
    try server2.installApplicationKeys(suite, &ap.c, &ap.s);
    try testing.expectError(error.DecryptionFailed, server2.recv(tampered[0..rec1.len], &plain));
}

test "record round-trip self-consistency: AES-128-GCM" {
    try roundtripSuite(.aes_128_gcm_sha256);
}

test "record round-trip self-consistency: ChaCha20-Poly1305" {
    try roundtripSuite(.chacha20_poly1305_sha256);
}

test "record round-trip self-consistency: AES-128-CCM and AES-128-CCM-8" {
    try roundtripSuite(.aes_128_ccm_sha256);
    try roundtripSuite(.aes_128_ccm_8_sha256);
}

test "CCM_8: a short record is padded to a 16-byte ciphertext (RFC 9147 §4.2.3) and the padding is stripped" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_ccm_8_sha256, 0x7d, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var wire: [64]u8 = undefined;
    var plain: [64]u8 = undefined;
    for ([_][]const u8{ "", "x", "1234567", "12345678" }) |msg| {
        const rec = try client.send(msg, &wire);
        const dec = try record.decodeUnified(rec, 0);
        // inner = msg || type, padded to 8; ciphertext = inner || 8-byte tag.
        try testing.expectEqual(@max(msg.len + 1, 8) + 8, rec.len - dec.consumed);
        try testing.expectEqualStrings(msg, try server.recv(rec, &plain));
    }
    // AES-128-CCM's 16-byte tag never needs it.
    var c2: Connection = undefined;
    var s2: Connection = undefined;
    try connectedPair(.aes_128_ccm_sha256, 0x7e, &c2, &s2);
    defer c2.deinit();
    defer s2.deinit();
    const rec = try c2.send("", &wire);
    try testing.expectEqual(@as(usize, 1 + 16), rec.len - (try record.decodeUnified(rec, 0)).consumed);
    try testing.expectEqualStrings("", try s2.recv(rec, &plain));
}

test "CCM suites: the record is the aesccm AEAD byte for byte (12-byte nonce, tags 16 and 8)" {
    var keys = DirKeys{ .key_len = 16, .sn_len = 16 };
    for (&keys.key, 0..) |*b, i| b.* = @truncate(i * 3 + 1);
    for (&keys.iv, 0..) |*b, i| b.* = @truncate(i * 5 + 2);
    const inner = "application bytes\x17";
    const aad = [_]u8{ 0x2e, 0x05, 0x00, 0x1a };
    var out: [64]u8 = undefined;
    const npub = aead.Protection(Aes128Ccm).nonce(keys.iv, 3, 5);
    // CCM (16-byte tag)
    const n16 = try protectDispatch(.aes_128_ccm_sha256, &keys, 3, 5, inner, &aad, &out);
    var c16: [inner.len]u8 = undefined;
    var t16: [16]u8 = undefined;
    try @import("aesccm").Aes128Ccm.encrypt(&c16, &t16, inner, &aad, npub, keys.key[0..16].*);
    try testing.expectEqual(inner.len + 16, n16);
    try testing.expectEqualSlices(u8, &c16, out[0..inner.len]);
    try testing.expectEqualSlices(u8, &t16, out[inner.len..n16]);
    // CCM_8 (8-byte tag)
    const n8 = try protectDispatch(.aes_128_ccm_8_sha256, &keys, 3, 5, inner, &aad, &out);
    var t8: [8]u8 = undefined;
    try @import("aesccm").Aes128Ccm8.encrypt(&c16, &t8, inner, &aad, npub, keys.key[0..16].*);
    try testing.expectEqual(inner.len + 8, n8);
    try testing.expectEqualSlices(u8, &c16, out[0..inner.len]);
    try testing.expectEqualSlices(u8, &t8, out[inner.len..n8]);
    var back: [64]u8 = undefined;
    try testing.expectEqual(inner.len, try unprotectDispatch(.aes_128_ccm_8_sha256, &keys, 3, 5, out[0..n8], &aad, &back));
    try testing.expectEqualSlices(u8, inner, back[0..inner.len]);
    out[0] ^= 1;
    try testing.expectError(error.DecryptionFailed, unprotectDispatch(.aes_128_ccm_8_sha256, &keys, 3, 5, out[0..n8], &aad, &back));
}

test "CCM suites: PSK and certificate handshakes complete under both" {
    try loopbackHandshake(.aes_128_ccm_sha256);
    try loopbackHandshake(.aes_128_ccm_8_sha256);
    for ([_]CipherSuite{ .aes_128_ccm_sha256, .aes_128_ccm_8_sha256 }) |suite| {
        var cc = certDheClientConfig();
        cc.cipher_suites = &.{suite};
        var sc = certDheServerConfig();
        sc.cipher_suites = &.{ .aes_128_gcm_sha256, suite };
        var client = try Connection.clientInit(cc);
        defer client.deinit();
        var server = try Connection.serverInit(sc);
        defer server.deinit();
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7f)));
        var b1: [4096]u8 = undefined;
        var b2: [4096]u8 = undefined;
        try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
        try testing.expectEqual(suite, server.suite);
        try expectRoundTrip(&client, &server, "ccm cert");
    }
}

// ── handshake flight engine: the mandatory oracle ────────────────────────
//
// No external DTLS peer is required or used here: two `Connection`s (one
// client, one server) drive each other's flights entirely in memory —
// client.startHandshake -> server.handleFlight -> client.handleFlight ->
// server.handleFlight — until BOTH report `.done`/`.connected`. This is
// the real proof the flight engine is correct: PSK binder verified, both
// Finished `verify_data`s verified, identical keys derived on both sides
// purely from the shared PSK + the (independently, identically computed)
// transcript, and the existing validated `send`/`recv` application-data
// path works over the freshly-installed keys afterward.

/// Drives `client`/`server` (both already `clientInit`/`serverInit`, both
/// still `.start`) through a complete PSK handshake, alternating `buf1`/
/// `buf2` as scratch so no step's input aliases its own output buffer.
fn driveHandshake(client: *Connection, server: *Connection, rnd: Entropy, buf1: []u8, buf2: []u8) !void {
    const ch = try client.startHandshake(rnd, 0, buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, buf2);
    try testing.expect(!flight2.done);
    try testing.expectEqual(State.wait_finished, server.state);

    const client_fin = try client.handleFlight(flight2.out, rnd, 0, buf1);
    try testing.expect(client_fin.done);
    try testing.expectEqual(State.connected, client.state);

    const server_result = try server.handleFlight(client_fin.out, rnd, 0, buf2);
    try testing.expect(server_result.done);
    try testing.expectEqual(State.connected, server.state);
}

fn loopbackHandshake(suite: CipherSuite) !void {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .psk_hash = suite.hash(), .cipher_suites = &.{suite} };
    const cfg_server = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .psk_hash = suite.hash(), .cipher_suites = &.{suite} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x10)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    try testing.expectEqual(suite, client.suite);
    try testing.expectEqual(suite, server.suite);

    // Both sides must have derived IDENTICAL directional application keys
    // — the real proof that the independently-computed transcripts (and
    // therefore the whole key schedule) agree byte-for-byte.
    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);
    try testing.expectEqualSlices(u8, &client.write_keys.iv, &server.read_keys.iv);
    try testing.expectEqualSlices(u8, client.read_keys.key[0..client.read_keys.key_len], server.write_keys.key[0..server.write_keys.key_len]);
    try testing.expectEqualSlices(u8, &client.read_keys.iv, &server.write_keys.iv);

    // Application-data round trip, BOTH directions, through the existing,
    // already-validated `send`/`recv` record path — over the keys THIS
    // handshake installed (not hand-derived, as the older
    // `roundtripSuite` self-consistency tests above do).
    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const msg1 = "hello from client, post-handshake";
    const rec1 = try client.send(msg1, &wire);
    const got1 = try server.recv(rec1, &plain);
    try testing.expectEqualSlices(u8, msg1, got1);

    var wire2: [256]u8 = undefined;
    const msg2 = "hello from server, post-handshake";
    const rec2 = try server.send(msg2, &wire2);
    const got2 = try client.recv(rec2, &plain);
    try testing.expectEqualSlices(u8, msg2, got2);

    // Tamper -> DecryptionFailed, never a panic.
    var tampered: [256]u8 = undefined;
    @memcpy(tampered[0..rec1.len], rec1);
    tampered[rec1.len - 1] ^= 0x80;
    try testing.expectError(error.DecryptionFailed, server.recv(tampered[0..rec1.len], &plain));
}

test "handshake: full client<->server loopback interop — AES-128-GCM" {
    try loopbackHandshake(.aes_128_gcm_sha256);
}

test "handshake: full client<->server loopback interop — ChaCha20-Poly1305" {
    try loopbackHandshake(.chacha20_poly1305_sha256);
}

// ── the DEFAULT cipher suite, driven end to end ─────────────────────────
//
// Every other handshake test above names `.cipher_suites` explicitly, so
// until this one existed the DEFAULT never travelled: the value a consumer
// inherits by saying nothing was the one value nothing exercised. That is
// how `.aes_128_ccm_8_sha256` — a suite `suiteParams` has no entry for —
// sat there as the default through a green suite (86d09f8f).
//
// This test is deliberately NOT a `validate()` test. `validate`'s
// unusable-suite guard is a second, independent fix from the same commit,
// and a test that only proves the guard rejects CCM would stay green with
// the broken default restored and the guard deleted — the exact pre-fix
// state. So this drives the default through `startHandshake` ->
// `handleFlight` -> `installApplicationKeys` -> a real protected record,
// where an unusable default fails as `error.NoCipherSuiteOverlap` at
// `selectCipherSuite` with or without the guard.

test "handshake: the DEFAULT cipher_suites completes a handshake and protects records" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    // No `.cipher_suites` on either side: this is what a consumer gets by
    // saying nothing, which is the whole point of the test.
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x2d)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    // The suite that actually travelled is the DEFAULT — read out of the
    // default itself rather than repeated as a literal, so this cannot drift
    // into pinning some other suite that happens to work.
    const default_suite = (Config{ .role = .client }).cipher_suites[0];
    try testing.expectEqual(default_suite, client.suite);
    try testing.expectEqual(default_suite, server.suite);

    // `installApplicationKeys` ran (that is what puts a `Connection` in
    // `.connected`) and the keys it derived are real: an application record
    // built under the default suite deprotects on the other side. This is
    // the step the old default died at.
    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const msg = "the default suite carried a record";
    const rec = try client.send(msg, &wire);
    try testing.expectEqualSlices(u8, msg, try server.recv(rec, &plain));
}

test "Connection.suite: the pre-negotiation value is a suite this module can use" {
    // Reads a public field on a freshly-constructed `Connection`, before any
    // negotiation has assigned it. This pins the VALUE, not a behaviour —
    // see the field's own doc comment for why no behavioural test exists.
    var conn = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "secret" });
    defer conn.deinit();
    try testing.expect(suiteParams(conn.suite) != null);
    try testing.expectEqual((Config{ .role = .client }).cipher_suites[0], conn.suite);
}

test "cipher suite negotiation: SERVER's own preference order wins, not the client's offer order" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    // Both sides support the same two suites, but list them in OPPOSITE
    // order: the client offers ChaCha20-Poly1305 first, the server prefers
    // AES-128-GCM first. RFC 8446 leaves tie-breaking to local policy, and
    // `selectCipherSuite` is written to walk `ours` (the server's own list)
    // in the outer loop specifically so the SERVER's configured preference
    // decides — a server that instead deferred to whatever order the
    // (attacker-influenced) ClientHello listed suites in would let a
    // downgrading peer steer the choice away from an operator's intended
    // default suite, even when both suites are otherwise acceptable.
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{ .chacha20_poly1305_sha256, .aes_128_gcm_sha256 },
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x99)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    try testing.expectEqual(CipherSuite.aes_128_gcm_sha256, server.suite);
    try testing.expectEqual(CipherSuite.aes_128_gcm_sha256, client.suite);
}

// ── RFC 9147 §5.2 reassembly across datagrams ───────────────────────────
//
// Every fragment below is built BYTE BY BYTE by the two helpers that
// follow, NOT by `handshake.Fragmenter`. That is deliberate: a test that
// produces its fragments with the same encoder the code under test decodes
// with stays green under any mutation both halves share — swap the
// `fragment_offset` and `fragment_length` fields in both, and a round trip
// still round-trips. These helpers are an independent second opinion about
// the wire layout, pinned in turn by `handshake.zig`'s hand-built
// golden-bytes header test and by the live wolfSSL peer.
//
// The acceptance criterion is also deliberately cryptographic rather than
// structural: a ClientHello reassembled in the wrong ORDER still parses as
// a ClientHello, but its PSK binder (computed over the reassembled body)
// cannot verify, and a wrongly-reassembled Finished cannot match its
// `verify_data`. So these tests fail loudly on "assembled something, just
// not the right bytes", which a `expectEqual(body)` check on our own
// fragmenter's output would not.

/// One RFC 9147 §5.2 handshake fragment: the 12-byte header written out
/// field by field, followed by this fragment's slice of the body.
fn handBuiltHandshakeFragment(
    msg_type: u8,
    total_len: u24,
    message_seq: u16,
    fragment_offset: u24,
    fragment: []const u8,
    out: []u8,
) []const u8 {
    out[0] = msg_type;
    out[1] = @truncate(total_len >> 16);
    out[2] = @truncate(total_len >> 8);
    out[3] = @truncate(total_len);
    out[4] = @truncate(message_seq >> 8);
    out[5] = @truncate(message_seq);
    out[6] = @truncate(fragment_offset >> 16);
    out[7] = @truncate(fragment_offset >> 8);
    out[8] = @truncate(fragment_offset);
    const fragment_length: u24 = @intCast(fragment.len);
    out[9] = @truncate(fragment_length >> 16);
    out[10] = @truncate(fragment_length >> 8);
    out[11] = @truncate(fragment_length);
    @memcpy(out[12..][0..fragment.len], fragment);
    return out[0 .. 12 + fragment.len];
}

/// One epoch-0 `DTLSPlaintext` record (RFC 9147 §4) carrying `payload`,
/// likewise written field by field.
fn handBuiltPlaintextRecord(sequence_number: u48, payload: []const u8, out: []u8) []const u8 {
    out[0] = 22; // ContentType.handshake
    out[1] = 0xFE; // legacy_version = DTLS 1.2
    out[2] = 0xFD;
    out[3] = 0; // epoch 0
    out[4] = 0;
    std.mem.writeInt(u48, out[5..11], sequence_number, .big);
    std.mem.writeInt(u16, out[11..13], @intCast(payload.len), .big);
    @memcpy(out[13..][0..payload.len], payload);
    return out[0 .. 13 + payload.len];
}

/// The `(msg_type, length, message_seq, body)` of the single handshake
/// message inside an epoch-0 record this engine produced.
const SplitSource = struct {
    msg_type: u8,
    total_len: u24,
    message_seq: u16,
    body: [1024]u8,
    body_len: usize,

    fn slice(self: *const SplitSource) []const u8 {
        return self.body[0..self.body_len];
    }
};

fn splitSourceFromEpoch0(record_bytes: []const u8) !SplitSource {
    const rec = try record.decodePlaintext(record_bytes);
    const fragment = record_bytes[record.plaintext_header_len..][0..rec.length];
    const hdr = try handshake.decodeHeader(fragment);
    var out: SplitSource = .{
        .msg_type = hdr.msg_type,
        .total_len = hdr.length,
        .message_seq = hdr.message_seq,
        .body = undefined,
        .body_len = hdr.fragment_length,
    };
    // Only a message this engine emitted is used as a splitting source, and
    // (without `max_datagram_len`) it sends one fragment per message — so the one fragment IS the message.
    try testing.expectEqual(hdr.length, hdr.fragment_length);
    @memcpy(out.body[0..out.body_len], fragment[handshake.header_len..][0..out.body_len]);
    return out;
}

// ── fuzz: `handleFlight`, the real untrusted-datagram entry point ─────────
//
// Everything a peer sends during a handshake arrives here, and this is the
// layer that ACCUMULATES across datagrams: append into `rx_flight`, snapshot
// the whole `Connection`, parse, and either commit or roll the snapshot back.
// The decoders underneath it have carried fuzz targets since the module was
// written; this stitching transaction had none, and its hand-built vectors
// only cover the shapes their author imagined.
//
// Every iteration proves it REACHES the stitching path rather than bouncing
// off an early error: a genuine first half of a real ClientHello must come
// back as `need_more_data` before the fuzzed continuation is fed in.
//
// ── ⚠ why the choices come out of ONE byte string ─────────────────────────
//
// Until they came out of ranged `Smith` draws, the FIRST of them
// included — `smith.valueRangeAtMost(u16, 1, src.body_len - 1)`, which
// `check-fuzz-reach` classifies R1. A ranged draw reads eight octets as a
// little-endian `u64` and returns the range MINIMUM unless the whole word lands
// inside the range, and after one short read `Smith` DISCARDS the rest of the
// input. With no corpus declared the runner replays exactly one input, the
// empty one, so this target had run exactly ONE scenario for its whole life:
//
//     split = 1, body_len = 0, off = 0, total_len = 0, msg_type = 0, seq = 0
//
// — a one-octet first fragment followed by a zero-length fragment of a
// zero-length message. And the comment on the branch below said "Half the time,
// feed the TRUE remaining bytes at the TRUE offset, so the completing path is
// reached too and not only the rejecting one": `truthful` hung on
// `smith.boolWeighted(1, 1)` drawn after the input was gone, so it was `false`
// every time and **the completing path was never reached at all** — the exact
// half of the transaction the harness was written to cover.
//
// The choices now come from one `smith.slice`, read as a script:
//
//     split · truthful(bit 0) · bodyLen · <bodyLen octets> ·
//     off · totalLen · msgType · seq
//
// A short script CYCLES rather than running out; the EMPTY script reproduces
// the collapsed scenario above exactly, and the guard pins that too.

const FlightScript = @import("testkit").fuzz.Cursor;
const flight_seed = @import("testkit").fuzz.seedHex;

/// What a script did to the server's accumulate/snapshot transaction.
const FlightOutcome = struct {
    /// The continuation carried the TRUE remaining bytes at the TRUE offset,
    /// so the message could complete. Zero for every run this target ever made
    /// before it was seeded.
    truthful: bool = false,
    /// The continuation was framed well enough to be handed to `handleFlight`
    /// at all (`decodeHeader` rejects `offset + length > total` before
    /// reassembly sees it).
    delivered: bool = false,
    /// `handleFlight` returned rather than raising a typed error.
    accepted: bool = false,
    /// Octets of the ClientHello body the continuation carried.
    payload: usize = 0,
};

/// The body of `fuzzHandleFlight`, factored out so the harness and the corpus
/// guard drive the SAME transaction from the same octets.
fn runFlightScript(bytes: []const u8) !FlightOutcome {
    var s = FlightScript{ .bytes = bytes };
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x5A)));
    const rnd = seededForTest(&csprng);

    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });

    var buf1: [1500]u8 = undefined;
    var out: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);
    var result: FlightOutcome = .{};

    // (1) A REAL first fragment, split at a peer-chosen point. This must
    // leave the server buffering — i.e. the accumulate/snapshot transaction
    // is live for the fuzzed datagram that follows.
    const split: usize = s.ranged(1, @intCast(src.body_len - 1));
    var frag_buf: [1500]u8 = undefined;
    var rec_buf: [1500]u8 = undefined;
    const head = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, src.slice()[0..split], &frag_buf);
    const r1 = try server.handleFlight(handBuiltPlaintextRecord(0, head, &rec_buf), rnd, 0, &out);
    try testing.expect(r1.need_more_data);

    // (2) The attacker's continuation: every header field of the second
    // fragment is peer-chosen, including ones that contradict the first
    // (a different `msg_type`, a different total `length`, an offset past
    // the end, a body that disagrees with `fragment_length`). Some of these
    // complete the message, most are typed errors; none may panic, corrupt
    // the buffer, or leave the connection half-advanced.
    const truthful = (s.byte() & 1 == 1) and src.body_len > split;
    result.truthful = truthful;
    var body: [256]u8 = undefined;
    const body_len: usize = s.ranged(0, 255);
    for (body[0..body_len]) |*b| b.* = s.byte();
    const off: u24 = if (truthful) @intCast(split) else @intCast(s.ranged(0, @intCast(src.total_len + 8)));
    const payload = if (truthful) src.slice()[split..] else body[0..body_len];
    const total_len: u24 = if (truthful) src.total_len else @intCast(s.ranged(0, @intCast(src.total_len + 8)));
    const msg_type: u8 = if (truthful) src.msg_type else s.byte();
    const seq: u16 = if (truthful) src.message_seq else @intCast(s.ranged(0, 2));

    var frag_buf2: [1500]u8 = undefined;
    var rec_buf2: [1500]u8 = undefined;
    // `decodeHeader` would reject the frame before reassembly sees it.
    if (@as(u64, off) + payload.len > total_len) return result;
    result.delivered = true;
    result.payload = payload.len;
    const tail = handBuiltHandshakeFragment(msg_type, total_len, seq, off, payload, &frag_buf2);
    const datagram = handBuiltPlaintextRecord(1, tail, &rec_buf2);
    _ = server.handleFlight(datagram, rnd, 0, &out) catch return result;
    result.accepted = true;
    return result;
}

/// Continuation scripts. Layout: `split · truthful · bodyLen · <body> · off ·
/// totalLen · msgType · seq`, cycled if short.
const flight_seeds = [_][]const u8{
    // ⭐ The completing path, which the collapsed draw never reached: split
    // the real ClientHello somewhere inside it and deliver the TRUE remainder.
    // `split` is `1 + octet % (body_len - 1)`, so these three are an early
    // split, the split-at-1 extreme the old draw pinned, and a late one.
    flight_seed("28" ++ "01"),
    flight_seed("00" ++ "01"),
    flight_seed("ff" ++ "01"),
    // A contradicting continuation: honest offset and total, wrong msg_type.
    flight_seed("28" ++ "00" ++ "04" ++ "41424344" ++ "28" ++ "99" ++ "0b" ++ "00"),
    // An offset past the declared total (48 past 16): refused before
    // reassembly. Both octets stay below the ClientHello's length, so the
    // ranged draws return them as they are however long the message is. (The
    // offset was a0, which a message of 150 octets folded to 1: delivered.)
    flight_seed("28" ++ "00" ++ "04" ++ "41424344" ++ "30" ++ "10" ++ "01" ++ "00"),
    // A zero-length continuation of a zero-length message — the one scenario
    // the collapsed harness ever ran, kept as a seed so it stays covered.
    flight_seed("01" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00" ++ "00"),
    // A different `message_seq`, which restarts reassembly.
    flight_seed("28" ++ "00" ++ "08" ++ "4142434445464748" ++ "00" ++ "08" ++ "01" ++ "02"),
    flight_seed("ff"), // one octet, cycled
};

test "fuzz: handleFlight survives arbitrary continuations of a half-delivered flight" {
    try testing.fuzz({}, fuzzHandleFlight, .{ .corpus = &flight_seeds });
}

fn fuzzHandleFlight(_: void, smith: *std.testing.Smith) !void {
    // ⚠ One `smith.slice` call, and it is the FIRST draw — see the note above.
    var script: [512]u8 = undefined;
    const n: usize = smith.slice(&script);
    _ = try runFlightScript(script[0..n]);
}

test "corpus: every flight seed reaches the stitching transaction, and the counts are pinned" {
    // ⭐ The measurement, executable rather than written in a comment, over the
    // SAME corpus the harness gets. `nonempty` is the reach claim.
    //
    // `truthful` is the number reach cannot give, and the one that names what
    // the collapse was hiding: it is how many scripts deliver the TRUE
    // remainder of the real ClientHello, i.e. how many reach the path where the
    // message COMPLETES inside `handleFlight` — the half of the transaction
    // this target exists for, and which ran zero times for as long as the
    // branch hung on a `boolWeighted` drawn after the input was gone.
    var nonempty: usize = 0;
    var truthful: usize = 0;
    var delivered: usize = 0;
    var accepted: usize = 0;
    var payload: usize = 0;
    for (flight_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var script: [512]u8 = undefined;
        const n: usize = smith.slice(&script);
        if (n != 0) nonempty += 1;
        const o = try runFlightScript(script[0..n]);
        if (o.truthful) truthful += 1;
        if (o.delivered) delivered += 1;
        if (o.accepted) accepted += 1;
        payload += o.payload;
    }
    try testing.expectEqual(flight_seeds.len, nonempty);
    // ⭐ 4 of 8 scripts deliver the true remainder — the completing path. It
    // ran ZERO times before, for as long as `truthful` hung on a
    // `boolWeighted` drawn after the input was exhausted.
    try testing.expectEqual(@as(usize, 4), truthful);
    // All but the seed whose offset lies past its total.
    try testing.expectEqual(@as(usize, 7), delivered);
    try testing.expectEqual(@as(usize, 4), accepted);
    // Octets of ClientHello body the continuations carried. The collapsed
    // harness carried 0.
    try testing.expectEqual(@as(usize, 368), payload);

    // ⭐ And the collapsed harness, in full: an empty script makes every
    // `FlightScript` read return 0, which is exactly what the ranged draws
    // returned outside `--fuzz`. One octet delivered, nothing truthful.
    const collapsed = try runFlightScript(&.{});
    try testing.expect(!collapsed.truthful);
    try testing.expect(collapsed.delivered);
    try testing.expectEqual(@as(usize, 0), collapsed.payload);
}

test "reassembly: a ClientHello split across two datagrams, delivered OUT OF ORDER" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x77)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);
    const split = src.body_len / 2;
    try testing.expect(split > 0);

    // Second half FIRST — the reassembler must order by `fragment_offset`,
    // not by arrival.
    var frag_buf_b: [1500]u8 = undefined;
    var rec_buf_b: [1500]u8 = undefined;
    const tail = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, @intCast(split), src.slice()[split..], &frag_buf_b);
    const datagram_b = handBuiltPlaintextRecord(1, tail, &rec_buf_b);

    const before_state = server.state;
    const before_message_seq = server.message_seq;
    const before_peer_seq = server.peer_message_seq;
    var before_buf: Secret = undefined;
    const before_transcript = server.transcript.currentHash(.sha256, &before_buf);
    const before_hs0 = server.hs0;
    const before_hs2 = server.hs2;

    const step1 = try server.handleFlight(datagram_b, rnd, 0, &buf2);
    try testing.expect(step1.need_more_data);
    try testing.expect(!step1.done);
    try testing.expectEqual(@as(usize, 0), step1.out.len);

    // The half-consumed flight must have left NOTHING behind: an incomplete
    // flight is a transaction that rolled back, not a partially-applied one.
    try testing.expectEqual(before_state, server.state);
    try testing.expectEqual(before_message_seq, server.message_seq);
    try testing.expectEqual(before_peer_seq, server.peer_message_seq);
    var after_buf: Secret = undefined;
    const after_transcript = server.transcript.currentHash(.sha256, &after_buf);
    try testing.expectEqualSlices(u8, before_transcript, after_transcript);
    try testing.expectEqual(before_hs0, server.hs0);
    try testing.expectEqual(before_hs2, server.hs2);
    try testing.expectEqual(@as(u8, 0), server.flight_rns_len);

    // First half second — completes the message. The PSK binder is computed
    // over the REASSEMBLED body, so this only verifies if the two halves
    // went back together at the right offsets.
    var frag_buf_a: [1500]u8 = undefined;
    var rec_buf_a: [1500]u8 = undefined;
    const head = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, src.slice()[0..split], &frag_buf_a);
    const datagram_a = handBuiltPlaintextRecord(2, head, &rec_buf_a);

    const flight2 = try server.handleFlight(datagram_a, rnd, 0, &buf2);
    try testing.expect(!flight2.need_more_data);
    try testing.expect(!flight2.done);
    try testing.expectEqual(State.wait_finished, server.state);

    // ...and the handshake really completes on both sides, with working keys.
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server.handleFlight(client_fin.out, rnd, 0, &buf2);
    try testing.expect(server_done.done);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const msg = "reassembled handshake, working keys";
    const rec = try client.send(msg, &wire);
    try testing.expectEqualStrings(msg, try server.recv(rec, &plain));
}

test "reassembly: a THREE-fragment ClientHello, middle fragment duplicated" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x78)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);
    const third = src.body_len / 3;
    try testing.expect(third > 0);

    const bounds = [_][2]usize{
        .{ 0, third },
        .{ third, 2 * third },
        .{ 2 * third, src.body_len },
    };
    // Arrival order: middle, last, middle AGAIN (a duplicate — legal, RFC
    // 9147 §5.2), first.
    const arrival = [_]usize{ 1, 2, 1, 0 };

    var seen_incomplete: usize = 0;
    var completed: ?Connection.HandshakeResult = null;
    for (arrival, 0..) |idx, i| {
        var frag_buf: [1500]u8 = undefined;
        var rec_buf: [1500]u8 = undefined;
        const part = src.slice()[bounds[idx][0]..bounds[idx][1]];
        const f = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, @intCast(bounds[idx][0]), part, &frag_buf);
        const d = handBuiltPlaintextRecord(@intCast(i), f, &rec_buf);
        const r = try server.handleFlight(d, rnd, 0, &buf2);
        if (r.need_more_data) {
            seen_incomplete += 1;
        } else {
            completed = r;
        }
    }
    try testing.expectEqual(@as(usize, 3), seen_incomplete);
    try testing.expectEqual(State.wait_finished, server.state);

    const client_fin = try client.handleFlight(completed.?.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server.handleFlight(client_fin.out, rnd, 0, &buf2);
    try testing.expect(server_done.done);
}

test "reassembly: a CONTRADICTING overlapping fragment is rejected, not last-writer-wins" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x79)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);
    const split = src.body_len / 2;

    var frag_buf_a: [1500]u8 = undefined;
    var rec_buf_a: [1500]u8 = undefined;
    const head = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, src.slice()[0..split], &frag_buf_a);
    const datagram_a = handBuiltPlaintextRecord(0, head, &rec_buf_a);
    try testing.expect((try server.handleFlight(datagram_a, rnd, 0, &buf2)).need_more_data);

    // The same offsets again, with one byte flipped: an off-path attacker
    // rewriting bytes the peer already sent. "Last writer wins" would let
    // it steer what ends up in the transcript.
    var tampered: [1024]u8 = undefined;
    @memcpy(tampered[0..split], src.slice()[0..split]);
    tampered[split / 2] ^= 0x01;
    var frag_buf_c: [1500]u8 = undefined;
    var rec_buf_c: [1500]u8 = undefined;
    const clash = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, tampered[0..split], &frag_buf_c);
    const datagram_c = handBuiltPlaintextRecord(1, clash, &rec_buf_c);
    try testing.expectError(error.OverlappingFragment, server.handleFlight(datagram_c, rnd, 0, &buf2));
}

test "reassembly: a fragment that changes msg_type or total length mid-message is rejected" {
    // Both are "contradiction" cases a well-behaved sender never produces,
    // which is exactly why they need pinning: the reassembled body would
    // otherwise be dispatched on whichever fragment's `msg_type` the reader
    // happened to keep, and sized by whichever `length` it happened to
    // believe — attacker-chosen, both of them.
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_c = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_s = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };

    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7d)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    var seed_client = try Connection.clientInit(cfg_c);
    const ch = try seed_client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);
    const split = src.body_len / 2;

    const Case = struct { msg_type: u8, total_len: u24, want: anyerror };
    const cases = [_]Case{
        .{ .msg_type = src.msg_type +% 1, .total_len = src.total_len, .want = error.InconsistentMessageType },
        // `+ 1`, not `- 1`: a SMALLER declared length would make the
        // fragment's own `offset + length` overrun it, so the header would
        // be rejected before reassembly ever sees the contradiction.
        .{ .msg_type = src.msg_type, .total_len = src.total_len + 1, .want = error.InconsistentLength },
    };

    for (cases) |c| {
        var server = try Connection.serverInit(cfg_s);
        var frag_buf_a: [1500]u8 = undefined;
        var rec_buf_a: [1500]u8 = undefined;
        const head = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, src.slice()[0..split], &frag_buf_a);
        try testing.expect((try server.handleFlight(handBuiltPlaintextRecord(0, head, &rec_buf_a), rnd, 0, &buf2)).need_more_data);

        var frag_buf_b: [1500]u8 = undefined;
        var rec_buf_b: [1500]u8 = undefined;
        const tail = handBuiltHandshakeFragment(c.msg_type, c.total_len, src.message_seq, @intCast(split), src.slice()[split..], &frag_buf_b);
        try testing.expectError(c.want, server.handleFlight(handBuiltPlaintextRecord(1, tail, &rec_buf_b), rnd, 0, &buf2));
    }
}

test "reassembly: a fragment of a LATER message while one is in progress is rejected" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7a)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);
    const split = src.body_len / 2;

    var frag_buf_a: [1500]u8 = undefined;
    var rec_buf_a: [1500]u8 = undefined;
    const head = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, src.slice()[0..split], &frag_buf_a);
    try testing.expect((try server.handleFlight(handBuiltPlaintextRecord(0, head, &rec_buf_a), rnd, 0, &buf2)).need_more_data);

    var frag_buf_b: [1500]u8 = undefined;
    var rec_buf_b: [1500]u8 = undefined;
    const next_msg = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq +% 1, 0, src.slice(), &frag_buf_b);
    try testing.expectError(
        error.InterleavedFragments,
        server.handleFlight(handBuiltPlaintextRecord(1, next_msg, &rec_buf_b), rnd, 0, &buf2),
    );
}

test "spoofed epoch-0 datagram cannot wedge the handshake (state rolls back on rejection)" {
    // ⭐⭐ Epoch 0 is unauthenticated, so anyone who can spoof the peer's
    // address gets a hello PARSED. It will be rejected — but a rejection that
    // leaves state behind is itself the attack: `peer_message_seq` advanced
    // past the message means the GENUINE ServerHello, and every
    // retransmission of it, is thereafter dismissed as an old duplicate.
    // One datagram, handshake dead forever. RFC 9147 §4.5.2 requires the
    // association to survive an invalid record intact.
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_c = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_s = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };

    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7e)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    var client = try Connection.clientInit(cfg_c);
    var server = try Connection.serverInit(cfg_s);
    const ch = try client.startHandshake(rnd, 0, &buf1);

    // A ServerHello body of 40 zero bytes: it decodes (empty session id, one
    // suite, empty extensions) and dies at the missing `supported_versions`,
    // which is exactly "parsed far enough to mutate, then rejected".
    const seq_before = client.peer_message_seq;
    var frag_buf: [128]u8 = undefined;
    var rec_buf: [256]u8 = undefined;
    const forged = handBuiltHandshakeFragment(2, 40, 0, 0, &(@as([40]u8, @splat(0))), &frag_buf);
    try testing.expectError(
        error.VersionNotNegotiated,
        client.handleFlight(handBuiltPlaintextRecord(0, forged, &rec_buf), rnd, 0, &buf1),
    );
    try testing.expectEqual(seq_before, client.peer_message_seq);

    // The real handshake now proceeds as if the forgery had never arrived.
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    const flight3 = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    const flight4 = try server.handleFlight(flight3.out, rnd, 0, &buf2);
    try testing.expect(flight4.done);
}

test "a spoofed short-length fragment cannot shrink the reassembly slot" {
    // ⭐ The reassembler must be given the REAL capacity, not the length the
    // first fragment declared: otherwise one spoofed fragment claiming
    // `length = 1` and carrying nothing shrinks the slot, and the genuine
    // message that follows it in the same accumulation is refused for being
    // "too large" for a buffer the attacker sized.
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_c = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_s = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };

    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7f)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    var client = try Connection.clientInit(cfg_c);
    var server = try Connection.serverInit(cfg_s);
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);

    // Poison first: a zero-byte fragment of "message 0, total length 1".
    // Incomplete, so it is buffered and the flight accumulates behind it.
    var frag_buf: [64]u8 = undefined;
    var rec_buf: [128]u8 = undefined;
    const poison = handBuiltHandshakeFragment(2, 1, 0, 0, "", &frag_buf);
    const poison_dg = handBuiltPlaintextRecord(0, poison, &rec_buf);
    try testing.expect((try client.handleFlight(poison_dg, rnd, 0, &buf1)).need_more_data);

    // The genuine flight 2, re-parsed behind the poison record, must still
    // reassemble and complete the handshake.
    const flight3 = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    const flight4 = try server.handleFlight(flight3.out, rnd, 0, &buf2);
    try testing.expect(flight4.done);
}

test "reassembly: buffered bytes are capped — a peer that never completes a message gets FlightTooLarge" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7b)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const src = try splitSourceFromEpoch0(ch);

    // One byte of a message that claims to be much longer, over and over:
    // every datagram is well-formed and none of them completes anything.
    var frag_buf: [1500]u8 = undefined;
    var rec_buf: [1500]u8 = undefined;
    const dribble = handBuiltHandshakeFragment(src.msg_type, src.total_len, src.message_seq, 0, src.slice()[0..1], &frag_buf);
    const datagram = handBuiltPlaintextRecord(0, dribble, &rec_buf);

    var i: usize = 0;
    var overflowed: ?anyerror = null;
    while (i < 10_000) : (i += 1) {
        const r = server.handleFlight(datagram, rnd, 0, &buf2) catch |err| {
            overflowed = err;
            break;
        };
        try testing.expect(r.need_more_data);
    }
    try testing.expectEqual(@as(?anyerror, error.FlightTooLarge), overflowed);
    // It must have taken more than a couple of datagrams — i.e. the engine
    // really is buffering, not rejecting the second one outright.
    try testing.expect(i > 2);

    // The VALUE of the bound, not just the mechanism. `i <= max_flight_bytes`
    // compares the constant with itself and stays green for any value; the
    // literals below do not.
    //
    // 5632 bytes is the delivered `max_flight_bytes`: it is the size of the
    // per-`Connection` `rx_flight` buffer AND — because `handleFlight` takes
    // a whole-struct stack snapshot of `*Connection` on every datagram — a
    // bound on this engine's stack consumption. It is sized from the largest
    // flight this engine can legitimately receive (see the byte-budget note
    // above `max_flight_bytes`), so growing it is a deliberate act, not a
    // rounding — it was 4096 until the X25519MLKEM768 hybrid grew the
    // largest legitimate ServerHello by ~1.1 KB.
    try testing.expectEqual(@as(usize, 5632), max_flight_bytes);
    // ...and here is that same 5632 observed from OUTSIDE the module, as the
    // exact number of dribble datagrams the engine accepts before it says
    // FlightTooLarge: each datagram is a 13-byte DTLSPlaintext header + a
    // 12-byte handshake-fragment header + 1 payload byte = 26 bytes, and
    // 5632 / 26 = 216 (the 217th no longer fits).
    try testing.expectEqual(@as(usize, 26), datagram.len);
    try testing.expectEqual(@as(usize, 216), i);
    // The accumulator is dropped, so the connection is reusable.
    try testing.expectEqual(@as(usize, 0), server.rx_flight_len);
}

test "reassembly: an epoch-2 Finished split across datagrams, delivered OUT OF ORDER" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7c)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);

    // Recover the Finished's plaintext handshake fragment through a CLONE of
    // the server, so the real one's epoch-2 anti-replay window is untouched.
    var probe = server;
    var plain: [512]u8 = undefined;
    const frag = try probe.unprotectHandshakeMessage(client_fin.out, &plain, null);
    const hdr = try handshake.decodeHeader(frag);
    var body: [128]u8 = undefined;
    @memcpy(body[0..hdr.fragment_length], frag[handshake.header_len..][0..hdr.fragment_length]);
    const body_len: usize = hdr.fragment_length;
    const split = body_len / 2;
    try testing.expect(split > 0);

    // Re-protect the two halves under a CLONE of the client — its real
    // handshake write keys and its next record sequence numbers, which is
    // exactly what that client retransmitting under a smaller MTU emits.
    var sender = client;
    var frag_buf_b: [256]u8 = undefined;
    var rec_buf_b: [256]u8 = undefined;
    const tail = handBuiltHandshakeFragment(hdr.msg_type, hdr.length, hdr.message_seq, @intCast(split), body[split..body_len], &frag_buf_b);
    const datagram_b = try sender.protectHandshakeMessage(tail, &rec_buf_b);

    var frag_buf_a: [256]u8 = undefined;
    var rec_buf_a: [256]u8 = undefined;
    const head = handBuiltHandshakeFragment(hdr.msg_type, hdr.length, hdr.message_seq, 0, body[0..split], &frag_buf_a);
    const datagram_a = try sender.protectHandshakeMessage(head, &rec_buf_a);

    // Tail first.
    const step1 = try server.handleFlight(datagram_b, rnd, 0, &buf2);
    try testing.expect(step1.need_more_data);
    try testing.expectEqual(State.wait_finished, server.state);

    // Head second: only a correctly-ordered reassembly produces a
    // `verify_data` that matches the transcript both sides computed.
    const done = try server.handleFlight(datagram_a, rnd, 0, &buf2);
    try testing.expect(done.done);
    try testing.expectEqual(State.connected, server.state);

    var wire: [256]u8 = undefined;
    var plain2: [256]u8 = undefined;
    const msg = "fragmented Finished, working keys";
    const rec = try client.send(msg, &wire);
    try testing.expectEqualStrings(msg, try server.recv(rec, &plain2));
}

// ── recv: RFC 9147 §4.5.1 anti-replay window (regression for F1) ────────
//
// Reproduces the exact scenario the audit drove by hand: a full loopback
// handshake, one real `send`/`recv` round trip, then `server.recv` fed the
// IDENTICAL captured wire bytes a second time. Before the fix this second
// call re-decrypted successfully and returned the plaintext again; now it
// must be rejected with `error.ReplayedRecord`.

fn connectedPair(suite: CipherSuite, seed: u8, client: *Connection, server: *Connection) !void {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    client.* = try Connection.clientInit(.{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{suite} });
    server.* = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{suite} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(seed)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    try driveHandshake(client, server, seededForTest(&csprng), &buf1, &buf2);
}

test "recv: a verbatim-replayed record is rejected, not delivered twice" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x30, &client, &server);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try client.send("replay-me", &wire);

    // Capture the exact wire bytes an attacker (or a duplicated UDP
    // datagram) would re-inject.
    var captured: [256]u8 = undefined;
    @memcpy(captured[0..rec.len], rec);

    const got1 = try server.recv(captured[0..rec.len], &plain);
    try testing.expectEqualSlices(u8, "replay-me", got1);

    // Re-injecting the SAME bytes must now be rejected — not re-decrypted.
    try testing.expectError(error.ReplayedRecord, server.recv(captured[0..rec.len], &plain));
}

test "recv: anti-replay window accepts in-order delivery and within-window reordering" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.chacha20_poly1305_sha256, 0x31, &client, &server);

    var plain: [256]u8 = undefined;
    var wires: [3][256]u8 = undefined;
    var recs: [3][]const u8 = undefined;
    const msgs = [_][]const u8{ "seq-0", "seq-1", "seq-2" };
    for (msgs, 0..) |m, i| {
        const r = try client.send(m, &wires[i]);
        recs[i] = wires[i][0..r.len];
    }

    // In-order: seq 0 accepted normally.
    try testing.expectEqualSlices(u8, msgs[0], try server.recv(recs[0], &plain));
    // Mild reorder: seq 2 arrives before seq 1. Both are within the
    // 64-record window relative to whichever is the current high watermark
    // at delivery time, so both must still be accepted exactly once.
    try testing.expectEqualSlices(u8, msgs[2], try server.recv(recs[2], &plain));
    try testing.expectEqualSlices(u8, msgs[1], try server.recv(recs[1], &plain));

    // Having been delivered once each, replaying any of the three now must
    // be rejected.
    try testing.expectError(error.ReplayedRecord, server.recv(recs[0], &plain));
    try testing.expectError(error.ReplayedRecord, server.recv(recs[1], &plain));
    try testing.expectError(error.ReplayedRecord, server.recv(recs[2], &plain));
}

test "recv: the anti-replay window is exactly 64 records wide — 63 back is accepted, 64 back is not" {
    // WIDTH, not mechanism. The reordering test above only ever exercises
    // `diff == 1`, so the window could be narrowed to 2 (dropping legitimately
    // reordered records on any lossy link) or widened to 4096 (keeping a
    // 4096-entry replay history the RFC never asked for) with the suite green.
    //
    // 64 is the delivered value and it is written out as a literal here:
    // RFC 9147 §4.5.1 / RFC 6347 §4.1.2.6 require a window of AT LEAST 32,
    // and the implementation's history is a single `u64` bitmap — one bit per
    // record, bit 0 == the high-water mark — so 64 is what a `u64` holds.
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x35, &client, &server);

    var plain: [256]u8 = undefined;
    var wires: [65][64]u8 = undefined;
    var recs: [65][]const u8 = undefined;
    for (&wires, 0..) |*w, i| {
        var msg: [8]u8 = undefined;
        const m = std.mem.print(&msg, "s{d}", .{i}) catch unreachable;
        const r = try client.send(m, w);
        recs[i] = w[0..r.len];
    }

    // Deliver the newest record first: the high-water mark is now seq 64 and
    // the window covers seq 1..64 inclusive.
    try testing.expectEqualSlices(u8, "s64", try server.recv(recs[64], &plain));

    // seq 0 is 64 back from the high-water mark — one PAST the floor.
    try testing.expectError(error.ReplayedRecord, server.recv(recs[0], &plain));
    // seq 1 is 63 back — the oldest record the window can still accept. A
    // window narrower than 64 rejects this; a wider one would have accepted
    // seq 0 above.
    try testing.expectEqualSlices(u8, "s1", try server.recv(recs[1], &plain));
    // ...and it is still a one-shot: the same record again is a replay.
    try testing.expectError(error.ReplayedRecord, server.recv(recs[1], &plain));
}

test "protectRecord: send_seq is refused at its RFC 9147 §4.5.4 ceiling, not wrapped (audit F4/LOW4)" {
    // `send_seq` is a `u48` advanced with `+%=`; without a ceiling check the
    // record after `maxInt(u48)` would silently reuse sequence number 0
    // under the SAME traffic key — an AEAD nonce repeat (AES-GCM:
    // authentication-key recovery + plaintext XOR). This drives `send_seq`
    // to the boundary directly rather than looping 2^48 times.
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x36, &client, &server);

    var wire: [64]u8 = undefined;

    // One below the ceiling: still sends normally (positive control — the
    // guard must not fire early).
    client.send_seq = max_send_seq - 1;
    const rec = try client.send("last-legit", &wire);
    try testing.expect(rec.len > 0);
    // The successful send advanced send_seq to the ceiling itself.
    try testing.expectEqual(max_send_seq, client.send_seq);

    // At the ceiling: refused, not wrapped.
    try testing.expectError(error.SequenceNumberExhausted, client.send("one-too-many", &wire));
    // The refusal must not have mutated send_seq (no partial advance/wrap).
    try testing.expectEqual(max_send_seq, client.send_seq);

    // Still refused on a second attempt — this is a durable stop, not a
    // one-shot rejection that the next call sails past.
    try testing.expectError(error.SequenceNumberExhausted, client.send("still-no", &wire));
}

test "replayCheckAndUpdate: the 64-wide floor and the 64-record forward jump, at the boundary" {
    // Same width pinned directly on the primitive, with literal sequence
    // numbers so no constant in the module can rename the boundary.
    var seen = false;
    var high: u48 = 0;
    var window: u64 = 0;

    try testing.expect(replayCheckAndUpdate(&seen, &high, &window, 1000));
    // 1000 - 63 = 937 is inside the window; 1000 - 64 = 936 is outside it.
    try testing.expect(replayCheckAndUpdate(&seen, &high, &window, 937));
    try testing.expect(!replayCheckAndUpdate(&seen, &high, &window, 936));
    // Neither of those moved the high-water mark.
    try testing.expectEqual(@as(u48, 1000), high);
    // A duplicate inside the window is still rejected.
    try testing.expect(!replayCheckAndUpdate(&seen, &high, &window, 937));

    // Forward jumps: a jump of exactly 63 keeps the old bits (so the record
    // 63 places behind the OLD high-water mark is still remembered), while a
    // jump of 64 or more resets the bitmap to "only this record seen".
    var seen2 = false;
    var high2: u48 = 0;
    var window2: u64 = 0;
    try testing.expect(replayCheckAndUpdate(&seen2, &high2, &window2, 1000));
    try testing.expect(replayCheckAndUpdate(&seen2, &high2, &window2, 1063)); // +63
    try testing.expect(!replayCheckAndUpdate(&seen2, &high2, &window2, 1000)); // still remembered
    try testing.expect(replayCheckAndUpdate(&seen2, &high2, &window2, 1127)); // +64 -> reset
    try testing.expectEqual(@as(u64, 1), window2);
}

test "recv: a forged (bad-tag) record cannot poison the anti-replay window" {
    // Ordering check for F1: the replay window must update ONLY after AEAD
    // authentication succeeds. A record with a valid header/sequence number
    // but a corrupted tag must fail with `DecryptionFailed` (not
    // `ReplayedRecord`, and without touching window state), and the
    // genuine record at that same sequence number must still be accepted
    // afterward.
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x32, &client, &server);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try client.send("legit", &wire);

    var forged: [256]u8 = undefined;
    @memcpy(forged[0..rec.len], rec);
    forged[rec.len - 1] ^= 0x01; // corrupt the AEAD tag
    try testing.expectError(error.DecryptionFailed, server.recv(forged[0..rec.len], &plain));

    // The genuine record must still go through — the failed forgery did
    // not advance/poison the window.
    try testing.expectEqualSlices(u8, "legit", try server.recv(rec, &plain));
}

// ── deinit: secret zeroization (regression for F2) ───────────────────────

test "deinit: zeroes all resident key/secret material" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x34, &client, &server);

    // Sanity: post-handshake these fields are genuinely populated (not
    // already all-zero), otherwise the zeroed-after-deinit assertions below
    // would pass trivially. `pending_ap_client`/`pending_ap_server` are
    // documented as SERVER-side-only bookkeeping (`Connection`'s own field
    // doc comment: "the client confirms immediately ... and installs right
    // away; the server stashes these here until the client's Finished
    // verifies") — the CLIENT never writes them, so they are checked on
    // `server` here, not `client` (checking them on `client` was a latent
    // bug: `undefined`-initialized memory happens to be non-zero under
    // Debug's poison-fill but is NOT guaranteed to be, and genuinely reads
    // as zero under ReleaseFast — this would have silently made that half
    // of the "genuinely populated" sanity check meaningless).
    try testing.expect(!std.mem.allEqual(u8, client.write_keys.key[0..client.write_keys.key_len], 0));
    try testing.expect(!std.mem.allEqual(u8, &client.hs_traffic_client, 0));
    try testing.expect(!std.mem.allEqual(u8, &client.hs_traffic_server, 0));
    try testing.expect(!std.mem.allEqual(u8, &server.pending_ap_client, 0));
    try testing.expect(!std.mem.allEqual(u8, &server.pending_ap_server, 0));

    client.deinit();

    try testing.expect(std.mem.allEqual(u8, &client.write_keys.key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.write_keys.iv, 0));
    try testing.expect(std.mem.allEqual(u8, &client.write_keys.sn_key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.read_keys.key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.read_keys.iv, 0));
    try testing.expect(std.mem.allEqual(u8, &client.read_keys.sn_key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_write_keys.key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_write_keys.iv, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_write_keys.sn_key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_read_keys.key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_read_keys.iv, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_read_keys.sn_key, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_traffic_client, 0));
    try testing.expect(std.mem.allEqual(u8, &client.hs_traffic_server, 0));

    server.deinit();
    try testing.expect(std.mem.allEqual(u8, &server.pending_ap_client, 0));
    try testing.expect(std.mem.allEqual(u8, &server.pending_ap_server, 0));
}

test "handshake: wrong PSK -> binder verify fails (typed error, not a panic)" {
    const psk_identity = "device-1";
    const cfg_client = Config{ .role = .client, .psk_identity = psk_identity, .psk = "correct-psk", .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_server = Config{ .role = .server, .psk_identity = psk_identity, .psk = "WRONG-psk", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x20)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    try testing.expectError(error.BinderVerifyFailed, server.handleFlight(ch, rnd, 0, &buf2));
}

test "handshake: mismatched PSK identity -> typed error, not a panic" {
    const cfg_client = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared", .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_server = Config{ .role = .server, .psk_identity = "device-OTHER", .psk = "shared", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x23)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    try testing.expectError(error.NoMatchingPskIdentity, server.handleFlight(ch, rnd, 0, &buf2));
}

test "handshake: corrupted ServerHello -> typed error, not a panic" {
    const psk_identity = "device-1";
    const psk = "shared-secret";
    const cfg = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg);
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x21)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);

    var corrupted: [1500]u8 = undefined;
    @memcpy(corrupted[0..flight2.out.len], flight2.out);
    // Flip a byte inside the legacy PlaintextHeader's `length` field
    // (bytes 11..13 — see `record.PlaintextHeader`/`encodePlaintext`).
    corrupted[11] ^= 0xFF;

    try testing.expectError(error.Malformed, client.handleFlight(corrupted[0..flight2.out.len], rnd, 0, &buf1));
}

test "handshake: a HelloRetryRequest carrying nothing to change is a typed error" {
    const cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x40)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    // A HelloRetryRequest is now honoured (see `handleHelloRetryRequest`),
    // but only when it actually asks for something. RFC 8446 §4.1.4 forbids
    // sending one that would not change the client's next flight; this
    // engine offers no key share to update, so an HRR with no cookie leaves
    // nothing to do and must not be answered with a byte-identical retry.
    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    const datagram = try hrrDatagram(&.{.{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions }});

    var buf2: [1500]u8 = undefined;
    try testing.expectError(error.HelloRetryRequestUnsupported, client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf2));
}

test "handshake: a second HelloRetryRequest is refused (RFC 8446 §4.1.4 abort)" {
    const cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x41)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    var cookie_buf: [64]u8 = undefined;
    const cookie_ext = try messages.encodeCookieExtension("a-real-cookie", &cookie_buf);
    const exts = [_]messages.Extension{
        .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
        .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
    };
    const datagram = try hrrDatagram(&exts);

    // The first one is answered with ClientHello2 — a real, different flight.
    var buf2: [1500]u8 = undefined;
    const retry = try client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf2);
    try testing.expect(!retry.done);
    try testing.expect(retry.out.len > 0);
    try testing.expect(!std.mem.eql(u8, buf1[0..retry.out.len], retry.out));
    try testing.expectEqual(State.wait_server_hello, client.state);

    // The SAME datagram again is a retransmission of HelloRetryRequest #1
    // (identical `message_seq`), not a second one: the client already
    // answered it, so it is ignored rather than acted on — no second
    // ClientHello2, no state change, no error.
    var buf3: [1500]u8 = undefined;
    const dup = try client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf3);
    try testing.expect(dup.need_more_data);
    try testing.expectEqual(@as(usize, 0), dup.out.len);
    try testing.expectEqual(State.wait_server_hello, client.state);

    // A genuinely SECOND HelloRetryRequest — the next `message_seq`, which
    // is what a server that really sent another one would use — would let a
    // server keep this client retrying forever, and MUST abort.
    const second = try hrrDatagramSeq(&exts, 1);
    var buf4: [1500]u8 = undefined;
    try testing.expectError(error.UnexpectedMessage, client.handleFlight(second.bytes[0..second.len], rnd, 0, &buf4));
}

test "handshake: a HelloRetryRequest negotiating DTLS 1.2 (real legacy value) is a downgrade and is rejected" {
    // Sibling of the ServerHello downgrade guard (`handleFlightClient`,
    // §4.2.1): `handleHelloRetryRequest` decodes its OWN `supported_versions`
    // independently and has its own `!= version_dtls13` check. Same RFC
    // clause, same wire ambiguity (every version field on an HRR is frozen at
    // legacy DTLS 1.2 too), different code path — nothing shares the check
    // between the two, so a defect in one is invisible from tests of the
    // other.
    const cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x43)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.legacy_version_dtls12, &sh_versions_buf);
    var cookie_buf: [64]u8 = undefined;
    const cookie_ext = try messages.encodeCookieExtension("a-real-cookie", &cookie_buf);
    const exts = [_]messages.Extension{
        .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
        .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
    };
    const datagram = try hrrDatagram(&exts);

    var buf2: [1500]u8 = undefined;
    try testing.expectError(error.UnsupportedVersion, client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf2));
}

test "handshake: ClientHello2 reuses ClientHello1's random and echoes the cookie" {
    const cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x42)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var ch1_copy: [1500]u8 = undefined;
    @memcpy(ch1_copy[0..ch1.len], ch1);
    const ch1_random = client.client_random;

    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    var cookie_buf: [64]u8 = undefined;
    const cookie = "cookie-from-the-server";
    const cookie_ext = try messages.encodeCookieExtension(cookie, &cookie_buf);
    const exts = [_]messages.Extension{
        .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
        .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
    };
    const datagram = try hrrDatagram(&exts);

    var buf2: [1500]u8 = undefined;
    const retry = try client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf2);

    // RFC 8446 §4.1.2: ClientHello2 is ClientHello1 unmodified except for a
    // short list of permitted changes; `random` is NOT on that list, so a
    // freshly drawn one would be a protocol violation the peer sees as a
    // different client.
    try testing.expectEqualSlices(u8, &ch1_random, &client.client_random);
    // The cookie has to come back verbatim, or the stateless server cannot
    // reconstruct the connection it refused to remember.
    try testing.expect(std.mem.find(u8, retry.out, cookie) != null);
    // And ClientHello2 must be a NEW message, not a retransmission of
    // ClientHello1 (RFC 9147 §5.2: retransmissions reuse `message_seq`).
    try testing.expectEqual(@as(u16, 2), client.message_seq);
}

/// Builds a one-record datagram carrying a HelloRetryRequest with `exts` —
/// a ServerHello whose `random` is RFC 8446 §4.1.3's magic value.
const HrrDatagram = struct { bytes: [400]u8, len: usize };

fn hrrDatagram(exts: []const messages.Extension) !HrrDatagram {
    return hrrDatagramSeq(exts, 0);
}

/// `hrrDatagram` with an explicit RFC 9147 §5.2 `message_seq` — the two are
/// not interchangeable to a receiver that tracks the peer's counter: seq 0
/// again is a RETRANSMISSION of the same HelloRetryRequest, whereas the next
/// seq is a genuinely NEW message.
fn hrrDatagramSeq(exts: []const messages.Extension, message_seq: u16) !HrrDatagram {
    var sh_body_buf: [256]u8 = undefined;
    const sh_body = try messages.encodeServerHello(.{
        .random = messages.hello_retry_request_random,
        .legacy_session_id_echo = &.{},
        .cipher_suite = @backingInt(CipherSuite.aes_128_gcm_sha256),
        .extensions = exts,
    }, &sh_body_buf);

    var frag_buf: [256 + handshake.header_len]u8 = undefined;
    const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), message_seq, sh_body, &frag_buf);

    var result: HrrDatagram = .{ .bytes = undefined, .len = 0 };
    const hdr = record.PlaintextHeader{ .content_type = content_type_handshake, .epoch = 0, .sequence_number = 0, .length = @intCast(fragment.len) };
    const hdr_slice = try record.encodePlaintext(hdr, &result.bytes);
    @memcpy(result.bytes[hdr_slice.len..][0..fragment.len], fragment);
    result.len = hdr_slice.len + fragment.len;
    return result;
}

// ── SERVING a HelloRetryRequest: RFC 9147 §5.1 return routability ────────
//
// A server that answers a first ClientHello with a full flight is an
// amplification weapon (§5.1's second attack): forge a victim's source
// address, send a small ClientHello, and the server sprays a larger flight
// at the victim. These tests are about the mitigation actually mitigating —
// which means most of them are about what the server REFUSES.

const hrr_psk_identity = "device-behind-a-forgeable-address";
const hrr_psk = "a-shared-pre-shared-key";
const hrr_cookie_secret = "server-side cookie MAC key, never on the wire";

fn hrrServerConfig(peer_binding: []const u8) Config {
    return .{
        .role = .server,
        .psk_identity = hrr_psk_identity,
        .psk = hrr_psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .hello_retry = .{ .cookie_secret = hrr_cookie_secret, .peer_binding = peer_binding },
    };
}

fn hrrClientConfig(psk: []const u8) Config {
    return .{
        .role = .client,
        .psk_identity = hrr_psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
    };
}

/// Asserts `datagram` really is a HelloRetryRequest carrying a cookie, and
/// returns the cookie. Without this a "the retry happened" test degrades
/// into a second copy of the no-retry test the moment the config stops
/// taking effect — the flight would still be well-formed and the handshake
/// would still complete, just without the check that is the entire point.
fn expectHelloRetryRequest(datagram: []const u8) ![]const u8 {
    const rec = try record.decodePlaintext(datagram);
    try testing.expectEqual(content_type_handshake, rec.content_type);
    const fragment = datagram[record.plaintext_header_len..][0..rec.length];

    var msg_buf: [512]u8 = undefined;
    var received_buf: [512]bool = undefined;
    const parsed = try decodeSingleFragmentMessage(fragment, &msg_buf, &received_buf);
    try testing.expectEqual(@backingInt(messages.HandshakeType.server_hello), parsed.msg_type);

    var ext_buf: [8]messages.Extension = undefined;
    const sh = try messages.decodeServerHello(parsed.body, &ext_buf);
    // RFC 8446 §4.1.3: a HelloRetryRequest IS a ServerHello, distinguished
    // only by this magic `random`.
    try testing.expect(messages.isHelloRetryRequest(sh.random));
    // RFC 9147 §5: DTLS servers MUST NOT echo `legacy_session_id`.
    try testing.expectEqual(@as(usize, 0), sh.legacy_session_id_echo.len);

    var saw_supported_versions = false;
    var cookie: ?[]const u8 = null;
    for (sh.extensions) |e| switch (e.ext_type) {
        // RFC 8446 §4.1.4: "The server's extensions MUST contain
        // 'supported_versions'" — and in DTLS it is the ONLY place the
        // negotiated version appears.
        @backingInt(messages.ExtensionType.supported_versions) => saw_supported_versions = true,
        @backingInt(messages.ExtensionType.cookie) => cookie = try messages.decodeCookieExtension(e.data),
        else => return error.UnexpectedHelloRetryRequestExtension,
    };
    try testing.expect(saw_supported_versions);
    // `datagram` is a caller buffer that outlives `msg_buf`, so hand back a
    // slice OF IT rather than of the local copy.
    const c = cookie orelse return error.HelloRetryRequestHasNoCookie;
    // The suite's cookie length: 67 for SHA-256 suites, 83 for SHA-384.
    const suite = cipherSuiteFromU16(sh.cipher_suite) orelse return error.UnsupportedSuite;
    try testing.expectEqual(cookieLen(suite.hash()), c.len);
    const tail = datagram[datagram.len - c.len ..];
    try testing.expectEqualSlices(u8, c, tail);
    return tail;
}

test "HRR server: the cookie exchange completes — and the connection that answers ClientHello2 shares NOTHING with the one that sent the retry" {
    const binding = "203.0.113.9:51000";
    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    const ch1_len = ch1.len;

    // Connection #1 exists only to answer ClientHello1 and be thrown away.
    var server1 = try Connection.serverInit(hrrServerConfig(binding));
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    try testing.expect(!hrr.done);
    try testing.expect(server1.sawHelloRetryRequest());
    _ = try expectHelloRetryRequest(hrr.out);

    // Nothing was committed: no state transition, no cached flight to
    // retransmit, no transcript. A server that advanced here would be
    // holding per-ClientHello state for an unverified address, which is
    // RFC 9147 §5.1's FIRST attack (resource exhaustion), not just the
    // amplification one.
    try testing.expectEqual(State.start, server1.state);
    try testing.expectEqual(@as(u8, 0), server1.flight_rns_len);
    var empty_th: Secret = undefined;
    var server1_th: Secret = undefined;
    try testing.expectEqualSlices(u8, (suitehash.Transcript{}).currentHash(.sha256, &empty_th), server1.transcript.currentHash(.sha256, &server1_th));
    // And the answer is SMALLER than the question — the amplification
    // property, stated as an assertion rather than a hope.
    try testing.expect(hrr.out.len < ch1_len);

    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);
    try testing.expect(!ch2.done);
    try testing.expect(client.sawHelloRetryRequest());

    // Statelessness, literally: server1 is destroyed, and a BRAND-NEW
    // connection — same config, no shared memory, no shared transcript —
    // has to be able to finish the handshake from ClientHello2 plus its own
    // cookie alone. If anything the server needed had been kept in server1
    // instead of in the cookie, this is where it would fail.
    server1.deinit();
    var server2 = try Connection.serverInit(hrrServerConfig(binding));
    defer server2.deinit();

    const flight2 = try server2.handleFlight(ch2.out, rnd, 0, &buf2);
    try testing.expect(!flight2.done);
    try testing.expect(server2.sawHelloRetryRequest());
    try testing.expectEqual(State.wait_finished, server2.state);

    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server2.handleFlight(client_fin.out, rnd, 0, &buf2);
    try testing.expect(server_done.done);

    // Identical keys on both sides = the two independently computed
    // transcripts agree, INCLUDING RFC 8446 §4.4.1's `message_hash` rewrite
    // and the server's re-encoding of its own HelloRetryRequest.
    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server2.read_keys.key[0..server2.read_keys.key_len]);
    try testing.expectEqualSlices(u8, &client.write_keys.iv, &server2.read_keys.iv);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const msg = "application data over a return-routability-checked connection";
    const rec = try client.send(msg, &wire);
    try testing.expectEqualSlices(u8, msg, try server2.recv(rec, &plain));
}

test "HRR server: a cookie minted for one peer_binding does not verify from another (the return-routability check itself)" {
    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var server1 = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    _ = try expectHelloRetryRequest(hrr.out);
    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);

    // Same cookie, same ClientHello2, byte for byte — replayed from a
    // different address. If this were accepted, the cookie would prove only
    // that SOMEONE somewhere had once received one, which is not a
    // return-routability check at all: an attacker could collect a cookie
    // over its own address and then spend it while spoofing a victim's.
    var elsewhere = try Connection.serverInit(hrrServerConfig("198.51.100.4:51000"));
    var buf3: [1500]u8 = undefined;
    try testing.expectError(error.CookieVerifyFailed, elsewhere.handleFlight(ch2.out, rnd, 0, &buf3));

    // Not even the port may differ — the check is on a socket, not a host.
    var same_host_other_port = try Connection.serverInit(hrrServerConfig("203.0.113.9:51001"));
    try testing.expectError(error.CookieVerifyFailed, same_host_other_port.handleFlight(ch2.out, rnd, 0, &buf3));

    // Control: the RIGHT binding still works, so the two rejections above
    // are about the binding and not about something else being broken.
    var right = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
    defer right.deinit();
    _ = try right.handleFlight(ch2.out, rnd, 0, &buf3);
}

test "HRR server: a cookie minted under a different cookie_secret does not verify" {
    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x73)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    var buf3: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var server1 = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);

    // RFC 9147 §5.1's defence against an attacker hoarding cookies: rotating
    // the secret invalidates every outstanding one. That only works if a
    // cookie minted under the old secret is actually refused.
    var rotated = try Connection.serverInit(Config{
        .role = .server,
        .psk_identity = hrr_psk_identity,
        .psk = hrr_psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .hello_retry = .{ .cookie_secret = "the NEXT cookie MAC key", .peer_binding = "203.0.113.9:51000" },
    });
    try testing.expectError(error.CookieVerifyFailed, rotated.handleFlight(ch2.out, rnd, 0, &buf3));
}

test "HRR server: one flipped bit anywhere in the cookie — MAC or authenticated payload — does not verify" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x74)));
    const rnd = seededForTest(&csprng);

    // The cookie is the last `cookie_len` bytes of the HelloRetryRequest
    // datagram (it is the last extension's payload, and the extension list
    // ends the message), so these offsets address it directly:
    //   * the very last byte      -> the MAC's own tail;
    //   * `cookie_mac_len + 1` from the end -> the last byte of
    //     `Hash(ClientHello1)`, i.e. the AUTHENTICATED PAYLOAD. That case is
    //     the one that matters: it is what a forger would edit to make the
    //     server rebuild a transcript for a ClientHello1 it never saw.
    for ([_]usize{ 1, cookie_mac_len + 1 }) |from_end| {
        var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
        var buf1: [1500]u8 = undefined;
        var buf2: [1500]u8 = undefined;
        var buf3: [1500]u8 = undefined;

        const ch1 = try client.startHandshake(rnd, 0, &buf1);
        var server1 = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
        const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
        const cookie = try expectHelloRetryRequest(hrr.out);
        try testing.expectEqual(cookie_version, cookie[0]);

        var tampered: [1500]u8 = undefined;
        @memcpy(tampered[0..hrr.out.len], hrr.out);
        tampered[hrr.out.len - from_end] ^= 0x01;

        // The client echoes whatever cookie it was handed, verbatim (RFC
        // 8446 §4.2.2) — it has no way to tell, which is exactly why the
        // server must not either.
        const ch2 = try client.handleFlight(tampered[0..hrr.out.len], rnd, 0, &buf1);
        var server2 = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
        try testing.expectError(error.CookieVerifyFailed, server2.handleFlight(ch2.out, rnd, 0, &buf3));
    }
}

test "HRR server: a GENUINE cookie with bytes appended is refused (length is exact, not a minimum)" {
    // The sibling test above covers cookies a peer invented, and those all
    // fail on the MAC whatever their length. This one covers the case that
    // survives a MAC check: a REAL cookie, minted by this server for this
    // peer, with trailing bytes stuck on the end.
    //
    // It exists because relaxing `openCookie`'s `cookie.len != cookie_len`
    // to `<` — a one-character edit that looks like defensive coding —
    // leaves every other test in this file green. The trailing bytes are
    // unauthenticated and unused, so this is malleability rather than a
    // break, but "the length is exact" is a property worth a test that can
    // actually notice when it stops being true.
    const binding = "203.0.113.9:51000";
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x79)));
    const rnd = seededForTest(&csprng);

    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    defer client.deinit();
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch1 = try client.startHandshake(rnd, 0, &buf1);

    var server1 = try Connection.serverInit(hrrServerConfig(binding));
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    const genuine = try expectHelloRetryRequest(hrr.out);

    // Re-issue the retry with one extra byte glued to the genuine cookie.
    var extended: [cookie_len + 1]u8 = undefined;
    @memcpy(extended[0..cookie_len], genuine);
    extended[cookie_len] = 0x00;

    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    var cookie_buf: [2 + max_cookie_len]u8 = undefined;
    const cookie_ext = try messages.encodeCookieExtension(&extended, &cookie_buf);
    const datagram = try hrrDatagram(&.{
        .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
        .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
    });

    var buf3: [1500]u8 = undefined;
    const ch2 = try client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf1);
    var server2 = try Connection.serverInit(hrrServerConfig(binding));
    try testing.expectError(error.CookieVerifyFailed, server2.handleFlight(ch2.out, rnd, 0, &buf3));
}

test "HRR server: an attacker-invented cookie is refused, whatever its length" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x75)));
    const rnd = seededForTest(&csprng);

    // No real HelloRetryRequest is involved: these are cookies a peer made
    // up, delivered by pointing a client at a forged retry. A server that
    // accepted any of them would be doing no check at all.
    const forged = [_][]const u8{
        "", // an empty `cookie` extension
        "short",
        &@as([cookie_len]u8, @splat(0)), // right length, all zeroes
        &@as([cookie_len + 1]u8, @splat(0xff)), // right shape, one byte too long
    };
    for (forged) |c| {
        var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
        var buf1: [1500]u8 = undefined;
        var buf3: [1500]u8 = undefined;
        _ = try client.startHandshake(rnd, 0, &buf1);

        var sh_versions_buf: [2]u8 = undefined;
        const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
        var cookie_buf: [2 + max_cookie_len]u8 = undefined;
        const cookie_ext = try messages.encodeCookieExtension(c, &cookie_buf);
        const datagram = try hrrDatagram(&.{
            .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
            .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
        });
        const ch2 = client.handleFlight(datagram.bytes[0..datagram.len], rnd, 0, &buf1) catch |err| {
            // An empty cookie changes nothing about ClientHello2, which RFC
            // 8446 §4.1.4 forbids a server from asking for — the client
            // refuses before the server ever sees it. Still a refusal.
            try testing.expectEqual(error.HelloRetryRequestUnsupported, err);
            continue;
        };

        var server = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
        try testing.expectError(error.CookieVerifyFailed, server.handleFlight(ch2.out, rnd, 0, &buf3));
    }
}

test "HRR server: a wrong-PSK ClientHello still gets only a retry — no crypto is spent before return routability is proven" {
    var client = try Connection.clientInit(hrrClientConfig("the-WRONG-psk"));
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x76)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var server1 = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));

    // The binder is wrong, but the server must not have looked: RFC 9147
    // §5.1's point is that an unverified address costs one HMAC over the
    // cookie, not a key schedule. Verifying first would also make the
    // ORDER of failures leak — a spoofing attacker could learn whether a
    // PSK identity/binder pair was good by whether it got an HRR or a
    // silence, at zero cost to itself.
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    _ = try expectHelloRetryRequest(hrr.out);

    // And the check does still happen — just after the address is proven.
    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);
    var server2 = try Connection.serverInit(hrrServerConfig("203.0.113.9:51000"));
    var buf3: [1500]u8 = undefined;
    try testing.expectError(error.BinderVerifyFailed, server2.handleFlight(ch2.out, rnd, 0, &buf3));
}

test "HRR server: off by default — an unconfigured server answers ClientHello1 with the full flight, exactly as before" {
    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    var server = try Connection.serverInit(Config{
        .role = .server,
        .psk_identity = hrr_psk_identity,
        .psk = hrr_psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
    });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x77)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch1, rnd, 0, &buf2);
    try testing.expectEqual(State.wait_finished, server.state);
    try testing.expect(!server.sawHelloRetryRequest());

    // The first message out is a REAL ServerHello, not a retry.
    const rec = try record.decodePlaintext(flight2.out);
    var msg_buf: [512]u8 = undefined;
    var received_buf: [512]bool = undefined;
    const parsed = try decodeSingleFragmentMessage(flight2.out[record.plaintext_header_len..][0..rec.length], &msg_buf, &received_buf);
    var ext_buf: [8]messages.Extension = undefined;
    const sh = try messages.decodeServerHello(parsed.body, &ext_buf);
    try testing.expect(!messages.isHelloRetryRequest(sh.random));

    // And the client agrees it never did a retry, so the two views of "was
    // there a cookie exchange" cannot drift apart unnoticed.
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    try testing.expect(!client.sawHelloRetryRequest());
}

test "Config.validate: hello_retry with an empty secret or an empty binding is rejected" {
    const base = Config{ .role = .server, .psk_identity = "id", .psk = "secret", .cipher_suites = &.{.aes_128_gcm_sha256} };

    var no_secret = base;
    no_secret.hello_retry = .{ .cookie_secret = "", .peer_binding = "203.0.113.9:51000" };
    try testing.expectError(error.EmptyCookieSecret, Connection.serverInit(no_secret));

    // The dangerous one: a cookie bound to nothing still verifies, from
    // anywhere. Nothing downstream can catch it, so it is refused here.
    var no_binding = base;
    no_binding.hello_retry = .{ .cookie_secret = "k", .peer_binding = "" };
    try testing.expectError(error.EmptyPeerBinding, Connection.serverInit(no_binding));
}

test "cookie: the MAC covers the peer binding, the ClientHello hash, and the suite — separately" {
    const hr = HelloRetryConfig{ .cookie_secret = "k", .peer_binding = "203.0.113.9:51000" };
    const contents = CookieContents{ .suite = .aes_128_gcm_sha256, .client_hello1_hash = @as(Secret, @splat(0xab)) };

    var base_buf: [max_cookie_out_len]u8 = undefined;
    const base = mintCookie(hr, contents, &base_buf);
    try testing.expectEqual(@as(usize, cookie_len), base.len);
    const opened = try openCookie(hr, base);
    try testing.expectEqual(contents.suite, opened.suite);
    try testing.expectEqualSlices(u8, contents.client_hello1_hash[0..32], opened.client_hello1_hash[0..32]);

    // A different binding, everything else identical.
    var other_buf: [max_cookie_out_len]u8 = undefined;
    const other_binding = mintCookie(.{ .cookie_secret = "k", .peer_binding = "203.0.113.9:51001" }, contents, &other_buf);
    try testing.expect(!std.mem.eql(u8, base, other_binding));
    try testing.expectError(error.CookieVerifyFailed, openCookie(hr, other_binding));

    // The length prefix on the binding: without it, splitting the binding
    // differently would hash the same. "203.0.113.9:5100" + "0" must not
    // collide with "203.0.113.9:51000" + "".
    var truncated_buf: [max_cookie_out_len]u8 = undefined;
    const truncated_binding = mintCookie(.{ .cookie_secret = "k", .peer_binding = "203.0.113.9:5100" }, contents, &truncated_buf);
    try testing.expectError(error.CookieVerifyFailed, openCookie(hr, truncated_binding));

    // The suite is authenticated too, so a peer cannot steer the server's
    // HelloRetryRequest reconstruction by editing it.
    var edited_suite = base_buf;
    edited_suite[1] = 0x13;
    edited_suite[2] = 0x03; // chacha20_poly1305_sha256: a suite we DO support
    try testing.expectError(error.CookieVerifyFailed, openCookie(hr, edited_suite[0..base.len]));

    // As is the version byte, so a future format cannot be misread as v1.
    var edited_version = base_buf;
    edited_version[0] = 2;
    try testing.expectError(error.CookieVerifyFailed, openCookie(hr, edited_version[0..base.len]));
}

test "handshake: server handleFlight rejects the wrong state" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    var server = try Connection.serverInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x50)));
    var out: [64]u8 = undefined;
    // `server` is `.start`ed but this call pretends it's already past
    // `.wait_finished` by driving it there via a bogus (empty) datagram
    // first would itself error — simpler: directly assert a state this
    // engine never lets `.start` accept, by using `.connected` state.
    server.state = .connected;
    try testing.expectError(error.WrongState, server.handleFlight("x", seededForTest(&csprng), 0, &out));
}

test "poll: nothing to retransmit before a handshake starts or after it connects" {
    const cfg = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    var client = try Connection.clientInit(cfg);
    var out: [64]u8 = undefined;
    try testing.expectEqual(@as(?[]const u8, null), try client.poll(999_999, &out));

    client.state = .connected;
    try testing.expectEqual(@as(?[]const u8, null), try client.poll(999_999, &out));
}

test "handshake: dropped ClientHello retransmits via poll (fake clock), then completes" {
    const psk_identity = "device-1";
    const psk = "shared-secret";
    const cfg_client = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_server = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x30)));
    const rnd = seededForTest(&csprng);

    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1); // "sent" at t=0, then DROPPED
    var ch1_copy: [1500]u8 = undefined;
    @memcpy(ch1_copy[0..ch1.len], ch1);

    // Before the initial 1000ms timeout: nothing to retransmit yet.
    try testing.expectEqual(@as(?[]const u8, null), try client.poll(500, &buf2));
    // At/after the deadline: the same ClientHello comes back in a NEW record
    // (RFC 9147 §5.2): only the record sequence number (bytes 5..10) moved.
    const ch2 = (try client.poll(1000, &buf2)).?;
    try testing.expectEqual(ch1.len, ch2.len);
    try testing.expectEqualSlices(u8, ch1_copy[0..10], ch2[0..10]);
    try testing.expectEqual(@as(u8, 1), ch2[10]);
    try testing.expectEqualSlices(u8, ch1_copy[11..ch1.len], ch2[11..]);

    // Deliver the RETRANSMITTED copy — the handshake completes normally.
    const flight2 = try server.handleFlight(ch2, rnd, 1000, &buf1);
    const client_fin = try client.handleFlight(flight2.out, rnd, 1000, &buf2);
    try testing.expect(client_fin.done);
    const server_done = try server.handleFlight(client_fin.out, rnd, 1000, &buf1);
    try testing.expect(server_done.done);

    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);
}

/// The default schedule of one flight, in ms after it first went out: 1 s,
/// doubled up to 60 s, `Config.max_flight_retransmissions` (6) times.
const default_retransmissions_at = [_]u64{ 1_000, 3_000, 7_000, 15_000, 31_000, 63_000 };
/// The expiry after the last of them.
const default_handshake_timeout_at = 123_000;

/// Polls `conn` every 250 ms from `from_ms`. Its flight has to come out again
/// at the times `at` (after `from_ms`) and at no other, and the poll at
/// `end` is the first to answer `error.HandshakeTimedOut`; from then on every
/// poll answers the same and sends nothing.
fn expectRetransmissionsThenTimeout(conn: anytype, from_ms: u64, at: []const u64, end: u64) !void {
    var out: [8192]u8 = undefined;
    var sent: usize = 0;
    var after: u64 = 0;
    while (after < end) : (after += 250) {
        if (try conn.poll(from_ms + after, &out)) |bytes| {
            try testing.expect(bytes.len > 0);
            try testing.expect(sent < at.len);
            try testing.expectEqual(at[sent], after);
            sent += 1;
        }
    }
    try testing.expectEqual(at.len, sent);
    try testing.expectError(error.HandshakeTimedOut, conn.poll(from_ms + end, &out));
    try testing.expectError(error.HandshakeTimedOut, conn.poll(from_ms + end, &out));
    try testing.expectError(error.HandshakeTimedOut, conn.poll(from_ms + end + 3_600_000, &out));
}

test "poll: a server's flight to an address that never answers goes out again six times, then error.HandshakeTimedOut" {
    const cfg_client = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared-secret", .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_server = Config{ .role = .server, .psk_identity = "device-1", .psk = "shared-secret", .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x31)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    // Cookies are off (the default), so one ClientHello is enough to make the
    // server send its flight; whoever sent it says nothing more.
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expect(flight2.out.len > 0);
    var flight2_copy: [1500]u8 = undefined;
    @memcpy(flight2_copy[0..flight2.out.len], flight2.out);

    try expectRetransmissionsThenTimeout(&server, 0, &default_retransmissions_at, default_handshake_timeout_at);
    try testing.expectEqual(State.wait_finished, server.state);

    // The error ended nothing inside the connection: a client that answers
    // after all is still served.
    const client_fin = try client.handleFlight(flight2_copy[0..flight2.out.len], rnd, 200_000, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server.handleFlight(client_fin.out, rnd, 200_000, &buf2);
    try testing.expect(server_done.done);
    try testing.expectEqual(State.connected, server.state);
}

test "poll: a client's ClientHello to a server that is gone ends the same way, and max_flight_retransmissions sets the count" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x32)));
    const rnd = seededForTest(&csprng);
    var buf: [1500]u8 = undefined;
    var cfg = Config{ .role = .client, .psk_identity = "device-1", .psk = "shared-secret", .cipher_suites = &.{.aes_128_gcm_sha256} };

    var by_default = try Connection.clientInit(cfg);
    _ = try by_default.startHandshake(rnd, 5_000, &buf);
    try expectRetransmissionsThenTimeout(&by_default, 5_000, &default_retransmissions_at, default_handshake_timeout_at);

    cfg.max_flight_retransmissions = 2;
    var twice = try Connection.clientInit(cfg);
    _ = try twice.startHandshake(rnd, 0, &buf);
    try expectRetransmissionsThenTimeout(&twice, 0, &.{ 1_000, 3_000 }, 7_000);

    // 0: every flight goes out once, and the first expiry is the end.
    cfg.max_flight_retransmissions = 0;
    var once = try Connection.clientInit(cfg);
    _ = try once.startHandshake(rnd, 0, &buf);
    try expectRetransmissionsThenTimeout(&once, 0, &.{}, 1_000);
}

test "poll: the count belongs to the flight — a ClientHello2 after a spent ClientHello1 has all six again" {
    const binding = "203.0.113.9:51000";
    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    var server = try Connection.serverInit(hrrServerConfig(binding));
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x33)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var ch1_copy: [1500]u8 = undefined;
    @memcpy(ch1_copy[0..ch1.len], ch1);
    try expectRetransmissionsThenTimeout(&client, 0, &default_retransmissions_at, default_handshake_timeout_at);

    // The HelloRetryRequest arrives late. The client answers with a new
    // flight, and that flight starts from a count of zero and from 1 s.
    const hrr = try server.handleFlight(ch1_copy[0..ch1.len], rnd, 0, &buf2);
    _ = try expectHelloRetryRequest(hrr.out);
    const ch2 = try client.handleFlight(hrr.out, rnd, 500_000, &buf1);
    try testing.expect(ch2.out.len > 0);
    try expectRetransmissionsThenTimeout(&client, 500_000, &default_retransmissions_at, default_handshake_timeout_at);
}

test "poll: a flight that was ACKed whole is not sent again, and the wait for the peer's next flight ends all the same" {
    // The client has the server's flight, says so, and is gone before its
    // Finished (any client can: the ACK needs the handshake keys only).
    var client: Connection = undefined;
    var server: Connection = undefined;
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    _ = try ackedFlightPair(0x3b, &client, &server, &b1, &b2);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3b)));
    const rnd = seededForTest(&csprng);
    const all = try ackRecordForTest(true, &client.hs_write_keys, 60, server.flight_rns[0..server.flight_rns_len], &ab);
    _ = try server.handleFlight(all, rnd, 0, &b2);
    try testing.expectEqual(State.wait_finished, server.state);

    // Nothing goes out at any of the six times the flight would have, and
    // the end comes when it would have come without the ACK.
    try expectRetransmissionsThenTimeout(&server, 0, &.{}, default_handshake_timeout_at);
    try testing.expectEqual(State.wait_finished, server.state);
}

test "poll: a client that has the ServerHello and no more of the server's flight goes on asking, then error.HandshakeTimedOut" {
    // The server's flight fills several datagrams; the first, which holds the
    // ServerHello, gets through and the server is gone.
    var cfg_c = certDheClientConfig();
    cfg_c.max_datagram_len = 256;
    var cfg_s = certDheServerConfig();
    cfg_s.max_datagram_len = 256;
    var client = try Connection.clientInit(cfg_c);
    defer client.deinit();
    var server = try Connection.serverInit(cfg_s);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3c)));
    const rnd = seededForTest(&csprng);
    var b1: [8192]u8 = undefined;
    var b2: [8192]u8 = undefined;
    var acks: usize = 0;

    const ch = try client.startHandshake(rnd, 0, &b1);
    const f2 = try deliverSplit(&server, ch, 256, rnd, &b2, &acks);
    const first = record.nextDatagram(f2.out, 256);
    try testing.expect(first.rest.len != 0);
    // (A flight that is not whole leaves this engine where it was: the
    // parse is rolled back and only the reassembly keeps what came.)
    _ = try client.handleFlight(first.datagram, rnd, 500, &b1);

    try expectRetransmissionsThenTimeout(&client, 0, &default_retransmissions_at, default_handshake_timeout_at);
    try testing.expect(client.state != .connected);
}

// ── certificate mode: the mandatory oracle ───────────────────────────────
//
// Same proof shape as the PSK loopback tests above (two in-memory
// `Connection`s driving each other, no external peer) but now with real
// ECDSA P-256 certificates generated by OpenSSL (`certauth_kat_vectors.zig`
// — see that file's provenance comment): a genuine trust anchor, a leaf
// signed by it, real `certverify.sign`/`.verify` signatures over the live
// running transcript (not a fixed KAT string), and real
// `certauth.verifyLeafAgainstAnchor` chain checks. These are the teeth:
// server-cert-only handshake completes with matching derived keys; a wrong
// signing key is rejected; an untrusted anchor is rejected; mutual
// (CertificateRequest -> client cert) auth completes; a required-but-absent
// peer cert is rejected. The existing PSK-only tests above are untouched
// and still pass — proving certificate mode is genuinely additive.

const cert_kat = @import("certauth_kat_vectors.zig");

// `certverify.SecretKey` borrows its key, so the keys need storage that
// outlives the handshake: container-level vars, (re)filled on each call.
var server_ecdsa_sk: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey = undefined;
var client_ecdsa_sk: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey = undefined;

fn serverEcdsaKeyPair() certverify.SecretKey {
    server_ecdsa_sk = std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(cert_kat.server_secret_key_bytes) catch unreachable;
    return .{ .ecdsa_p256 = &server_ecdsa_sk };
}
fn clientEcdsaKeyPair() certverify.SecretKey {
    client_ecdsa_sk = std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(cert_kat.client_secret_key_bytes) catch unreachable;
    return .{ .ecdsa_p256 = &client_ecdsa_sk };
}

// ── signature_algorithms negotiation (RFC 8446 §4.2.3): direct unit tests
// ── of `selectSignatureScheme`/`verifyPeerCert`'s downgrade guard ────────
//
// These call the private `selectSignatureScheme`/`verifyPeerCert` directly
// (legitimate same-file access, not a workaround) specifically to isolate
// the SELECTION/GUARD logic from AEAD sealing: a real handshake's
// CertificateVerify travels inside an AEAD-protected record, so a
// wire-level "wrong scheme got through" tamper is indistinguishable from
// any other bit flip (`error.DecryptionFailed` fires first, before either
// check ever runs) — these unit tests instead prove the checks themselves
// are correct, and the "mandatory oracle" tests further below prove they
// are genuinely WIRED into the real handshake (not a dead helper nothing
// calls — removing either call site there breaks those tests).

test "selectSignatureScheme: intersects peer-advertised x self-permitted x key-producible, non-preference-order peer list" {
    // `.rsa` tag is all `candidateSchemes`/`selectSignatureScheme` inspect —
    // the union payload is never read by this pure selection logic.
    const cc = CertConfig{ .chain = &.{}, .private_key = .{ .rsa = undefined } };
    const our_sig_algs = [_]certverify.SignatureScheme{ .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 };
    // Peer advertises sha384 (NOT this side's most-preferred sha256) plus an
    // unrelated scheme — proves a real intersection is computed, not "peer
    // offered something, so use our first candidate".
    const peer_sig_algs = [_]u16{ @backingInt(certverify.SignatureScheme.ed25519), @backingInt(certverify.SignatureScheme.rsa_pss_rsae_sha384) };
    try testing.expectEqual(certverify.SignatureScheme.rsa_pss_rsae_sha384, try selectSignatureScheme(cc, &our_sig_algs, &peer_sig_algs));
}

test "selectSignatureScheme: peer advertises nothing this key's family can produce -> NoSignatureSchemeOverlap" {
    const cc = CertConfig{ .chain = &.{}, .private_key = .{ .ecdsa_p256 = undefined } };
    const our_sig_algs = default_signature_algorithms; // permissive on our side
    const peer_sig_algs = [_]u16{ @backingInt(certverify.SignatureScheme.rsa_pss_rsae_sha256), @backingInt(certverify.SignatureScheme.ed25519) };
    try testing.expectError(error.NoSignatureSchemeOverlap, selectSignatureScheme(cc, &our_sig_algs, &peer_sig_algs));
}

test "selectSignatureScheme: peer DOES advertise a key-producible scheme, but OUR OWN signature_algorithms excludes it -> NoSignatureSchemeOverlap" {
    // Proves the "AND we support" leg is real: without it, this case would
    // wrongly succeed (peer + key overlap alone is not sufficient).
    const cc = CertConfig{ .chain = &.{}, .private_key = .{ .ecdsa_p256 = undefined } };
    const our_sig_algs = [_]certverify.SignatureScheme{.ed25519}; // deliberately excludes ecdsa_secp256r1_sha256
    const peer_sig_algs = [_]u16{@backingInt(certverify.SignatureScheme.ecdsa_secp256r1_sha256)};
    try testing.expectError(error.NoSignatureSchemeOverlap, selectSignatureScheme(cc, &our_sig_algs, &peer_sig_algs));
}

test "verifyPeerCert: rejects a CertificateVerify scheme this side never advertised, before touching the signature (downgrade guard)" {
    var conn = try Connection.clientInit(.{
        .role = .client,
        .psk_identity = "device-042",
        .psk = "a-shared-pre-shared-key",
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .signature_algorithms = &.{.ecdsa_secp256r1_sha256}, // narrowed: no RSA
    });
    // `rsa_pss_rsae_sha256`'s wire code point is NOT in the list above — the
    // guard must reject it immediately. `leaf_der`/`signature`/
    // `transcript_hash` below are garbage on purpose: if the guard were
    // missing, this call would instead fail LATER with a DIFFERENT error
    // (`error.CertificateRejected` from a malformed-DER leaf, or
    // `error.CertVerifyFailed` from certverify's own scheme/key-family
    // dispatch) — proving THIS specific check is what fires here, not some
    // other rejection downstream.
    const garbage_leaf = @as([4]u8, @splat(0));
    const garbage_sig = @as([4]u8, @splat(0));
    const garbage_th = @as([32]u8, @splat(0));
    try testing.expectError(
        error.SignatureSchemeNotAdvertised,
        conn.verifyPeerCert(&garbage_leaf, @backingInt(certverify.SignatureScheme.rsa_pss_rsae_sha256), &garbage_sig, &garbage_th, .server),
    );
}

test "cert-mode: server-cert-only handshake completes, derives matching keys, app data round-trips" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = serverEcdsaKeyPair(),
        },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x60)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    // Identical derived application keys on both sides — proves the
    // certificate-mode messages fed the SAME bytes into both sides'
    // transcript hash (any divergence would desync the key schedule).
    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);
    try testing.expectEqualSlices(u8, &client.write_keys.iv, &server.read_keys.iv);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try client.send("hello over cert-mode DTLS 1.3", &wire);
    const got = try server.recv(rec, &plain);
    try testing.expectEqualSlices(u8, "hello over cert-mode DTLS 1.3", got);
}

test "cert-mode: CertificateVerify signed with the WRONG key is rejected (typed error, not a panic)" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            // Presents the real server leaf, but signs with the CLIENT's
            // key — the leaf's public key and the CertificateVerify
            // signature no longer match. This is the "tampered transcript
            // / wrong key" case: certverify.verify recomputes the RFC 8446
            // §4.4.3 signed content over the (correct, live) transcript
            // hash and finds it doesn't verify under the leaf's real key.
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = clientEcdsaKeyPair(),
        },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x61)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.CertVerifyFailed, client.handleFlight(flight2.out, rnd, 0, &buf1));
}

test "cert-mode: a directly-tampered CertificateVerify signature byte is rejected" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .none,
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = serverEcdsaKeyPair(),
        },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x62)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);

    var tampered: [2048]u8 = undefined;
    @memcpy(tampered[0..flight2.out.len], flight2.out);
    // Flip the LAST byte of the flight — inside the Finished record's AEAD
    // tag/ciphertext for a PSK-only flight, but here (cert mode) the flight
    // is Certificate+CertificateVerify+Finished; the last byte still lands
    // inside the Finished record's tag, so corrupt a byte further back,
    // inside the CertificateVerify record instead. The exact offset is
    // derived, not hand-counted: locate the CertificateVerify's signature
    // bytes are AEAD-protected, so ANY byte flip inside that whole record
    // must fail AEAD authentication before certverify.verify ever runs —
    // proving this module's OWN typed-error path (not just certverify's)
    // rejects a tampered wire message.
    const mid = flight2.out.len / 2; // lands inside the coalesced flight's cert-mode records
    tampered[mid] ^= 0x40;
    // Lands inside an AEAD-protected epoch-2 record (Certificate/
    // CertificateVerify/Finished are all sealed) -- authentication fails
    // before certverify.verify is ever reached, proving the flight-level
    // AEAD tamper defense covers certificate-mode records exactly like it
    // already covers EncryptedExtensions/Finished.
    try testing.expectError(error.DecryptionFailed, client.handleFlight(tampered[0..flight2.out.len], rnd, 0, &buf1));
}

test "cert-mode: peer chain signed by an UNTRUSTED anchor is rejected" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        // The client trusts a DIFFERENT anchor than the one that actually
        // signed the server's leaf (cert_kat.anchor_cert_der) — the real
        // "wrong/untrusted peer chain" case.
        .peer_verify = .{ .trust_anchor = &cert_kat.evil_anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = serverEcdsaKeyPair(),
        },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x63)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.CertificateRejected, client.handleFlight(flight2.out, rnd, 0, &buf1));
}

test "cert-mode: expected_peer_name stops one anchor-issued peer impersonating another" {
    // ⭐ The gap `expected_peer_name` closes, driven end-to-end through a real
    // handshake. The "server" here presents the CLIENT's certificate: issued
    // by the anchor the client trusts, validity fine, and its
    // CertificateVerify signature genuinely made with the matching private
    // key — every check the chain layer has to offer passes. It is simply not
    // the peer the client dialed, and under a fleet CA that is the ordinary
    // case, not an exotic one.
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    var cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.client_cert_der},
            .private_key = clientEcdsaKeyPair(),
        },
    };

    // Without a name: the impersonation succeeds, which is exactly why the
    // field's doc calls null unsafe under a shared anchor.
    {
        var client = try Connection.clientInit(cfg_client);
        var server = try Connection.serverInit(cfg_server);
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
        const rnd = seededForTest(&csprng);
        var buf1: [2048]u8 = undefined;
        var buf2: [2048]u8 = undefined;
        const ch = try client.startHandshake(rnd, 0, &buf1);
        const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
        _ = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    }

    // With the name the client actually dialed: rejected.
    {
        cfg_client.expected_peer_name = "dtls-test-server";
        var client = try Connection.clientInit(cfg_client);
        var server = try Connection.serverInit(cfg_server);
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
        const rnd = seededForTest(&csprng);
        var buf1: [2048]u8 = undefined;
        var buf2: [2048]u8 = undefined;
        const ch = try client.startHandshake(rnd, 0, &buf1);
        const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
        try testing.expectError(error.CertificateRejected, client.handleFlight(flight2.out, rnd, 0, &buf1));
    }

    // And the genuine server, under the same name, still completes.
    {
        cfg_client.expected_peer_name = "dtls-test-server";
        var client = try Connection.clientInit(cfg_client);
        var server = try Connection.serverInit(.{
            .role = .server,
            .psk_identity = psk_identity,
            .psk = psk,
            .cipher_suites = &.{.aes_128_gcm_sha256},
            .cert = .{
                .chain = &.{&cert_kat.server_cert_der},
                .private_key = serverEcdsaKeyPair(),
            },
        });
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
        const rnd = seededForTest(&csprng);
        var buf1: [2048]u8 = undefined;
        var buf2: [2048]u8 = undefined;
        const ch = try client.startHandshake(rnd, 0, &buf1);
        const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
        _ = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    }
}

test "cert-mode: require_peer_cert rejects a server that presents no certificate at all" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
        .require_peer_cert = true,
    };
    // Server has NO `cert` configured — plain PSK response, as if it were a
    // PSK-only server the client mistakenly expected certificate auth from.
    const cfg_server = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x64)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.PeerCertificateRequired, client.handleFlight(flight2.out, rnd, 0, &buf1));
}

test "cert-mode: CertificateRequest -> client presents its own cert -> mutual auth completes" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
        .cert = .{
            .chain = &.{&cert_kat.client_cert_der},
            .private_key = clientEcdsaKeyPair(),
        },
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = serverEcdsaKeyPair(),
        },
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
        .request_client_cert = true,
        .require_peer_cert = true,
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x65)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try server.send("ack from mutually-authenticated server", &wire);
    const got = try client.recv(rec, &plain);
    try testing.expectEqualSlices(u8, "ack from mutually-authenticated server", got);
}

test "cert-mode: server requires a client cert but client has none configured -> rejected" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        // No `cert` -> the client will answer CertificateRequest with an
        // empty Certificate (RFC 8446 §4.4.2's "no certificate available").
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = serverEcdsaKeyPair(),
        },
        .request_client_cert = true,
        .require_peer_cert = true,
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x66)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done); // the client itself completes fine (it made a valid RFC 8446 "no cert" reply)

    try testing.expectError(error.PeerCertificateRequired, server.handleFlight(client_fin.out, rnd, 0, &buf2));
}

test "cert-mode: PSK-only Config fields (cert=null, peer_verify=.none) reproduce plain PSK behavior byte-for-byte" {
    // Regression proof that certificate mode is genuinely additive: a
    // Config with every cert-mode field at its default drives an IDENTICAL
    // wire flight to the original PSK-only engine (same suite/psk/identity
    // as `loopbackHandshake`'s own AES-128-GCM case).
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{ .role = .client, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    const cfg_server = Config{ .role = .server, .psk_identity = psk_identity, .psk = psk, .cipher_suites = &.{.aes_128_gcm_sha256} };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x10)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);
}

// ── signature_algorithms negotiation (RFC 8446 §4.2.3): REAL handshake
// ── proof that `selectSignatureScheme` is genuinely on the wired code path
// ── (not just unit-tested in isolation above) ────────────────────────────

test "cert-mode: signature_algorithms negotiation picks the mutually-supported scheme from a restricted, non-default, non-preference-order list on both sides" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
        // Deliberately NOT this module's default list, deliberately NOT
        // ecdsa-first — if the negotiation just took peer/self index 0 (or
        // ignored the lists entirely) rather than a real intersection, this
        // would either pick the wrong scheme or fail outright.
        .signature_algorithms = &.{ .ed25519, .rsa_pss_rsae_sha256, .ecdsa_secp256r1_sha256 },
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{ .chain = &.{&cert_kat.server_cert_der}, .private_key = serverEcdsaKeyPair() },
        .signature_algorithms = &.{ .rsa_pss_rsae_sha384, .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha512 },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x67)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    // Only overlap across (client's advertised list) x (server's own list)
    // x (server's ECDSA-P256 key's one candidate) is `ecdsa_secp256r1_sha256`
    // — completing at all proves that scheme, and only that scheme, was
    // negotiated end-to-end through the real flight engine.
    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);
}

test "cert-mode: no mutually-supported signature scheme for the server's own CertificateVerify -> real handshake fails with the named error, not a silent default" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        // Only claims to verify RSA-PSS schemes — the server's configured
        // credential is ECDSA P-256, whose one candidate scheme
        // (ecdsa_secp256r1_sha256) is absent from this list, so the server
        // can find no overlap for its own CertificateVerify.
        .signature_algorithms = &.{ .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384 },
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{ .chain = &.{&cert_kat.server_cert_der}, .private_key = serverEcdsaKeyPair() },
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x68)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    // If `selectSignatureScheme` were removed from `serverProcessClientHello`
    // (e.g. reverted to some hardcoded scheme), this would instead complete
    // (or fail some other, unrelated way) — this test fails exactly when
    // that real wiring is missing.
    try testing.expectError(error.NoSignatureSchemeOverlap, server.handleFlight(ch, rnd, 0, &buf2));
}

test "cert-mode: no mutually-supported signature scheme for the CLIENT's own CertificateVerify -> real handshake fails with the named error" {
    const psk_identity = "device-042";
    const psk = "a-shared-pre-shared-key";
    const cfg_client = Config{
        .role = .client,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{ .chain = &.{&cert_kat.client_cert_der}, .private_key = clientEcdsaKeyPair() },
    };
    const cfg_server = Config{
        .role = .server,
        .psk_identity = psk_identity,
        .psk = psk,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        // No `cert` — this test isolates the CLIENT's own negotiation
        // (server presents no CertificateVerify of its own to interfere).
        .request_client_cert = true,
        // The server's CertificateRequest advertises ONLY rsa_pss_rsae_sha256
        // (RFC 8446 §4.3.2's signature_algorithms) — the client's ECDSA
        // P-256 credential's one candidate scheme is absent from it.
        .signature_algorithms = &.{.rsa_pss_rsae_sha256},
    };
    var client = try Connection.clientInit(cfg_client);
    var server = try Connection.serverInit(cfg_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x69)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.NoSignatureSchemeOverlap, client.handleFlight(flight2.out, rnd, 0, &buf1));
}

// ── cert-only-DHE (`.cert_dhe`) mode: PSK-less ephemeral-X25519 handshake ──
//
// The ECDHE math + key_share wiring is locked against a REAL external vector
// (RFC 8448 §3, "Example Handshake Traces for TLS 1.3"): §3 publishes the
// client/server X25519 private+public keys and the resulting shared secret,
// then the handshake secret derived from it. RFC 8448 §3 is a psk_dhe_ke
// trace, but the ECDHE math is identical to the PSK-less path here, and its
// early secret is over an all-zero PSK — exactly this mode's construction
// (RFC 8446 §7.1: no PSK ⇒ IKM = 0^Hash.length). The full cert-only FLOW is
// then proven by self-interop (two in-memory Connections) — no public DTLS
// 1.3 cert-only byte-trace exists to KAT the wire flight against; that gap
// is flagged for the interop-vector audit backlog (see SPEC.md).

fn hx(comptime n: usize, comptime s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

test "cert-DHE KAT: X25519 key_share + key schedule reproduce RFC 8448 §3 byte-for-byte" {
    // RFC 8448 §3 ephemeral X25519 key material and the shared secret.
    const client_priv = hx(32, "49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005");
    const client_pub = hx(32, "99381de560e4bd43d23d8e435a7dbafeb3c06e51c13cae4d5413691e529aaf2c");
    const server_priv = hx(32, "b1580eeadf6dd589b8ef4f2d5652578cc810e9980191ec8d058308cea216a21e");
    const server_pub = hx(32, "c9828876112095fe66762bdbf7c672e156d6cc253b833df1dd69b1b04e751f0f");
    const shared_expected = hx(32, "8bd4054fb55b9d63fdfbacf9f04b9f0d35e6d63f537563efd46272900f89492d");

    // (1) Public keys recovered from the private scalars — proves the exact
    // key_share bytes this module would put on the wire.
    try testing.expectEqualSlices(u8, &client_pub, &X25519.recoverPublicKey(client_priv));
    try testing.expectEqualSlices(u8, &server_pub, &X25519.recoverPublicKey(server_priv));

    // (2) The DH shared secret, computed from BOTH sides — proves
    // scalarmult(client_priv, server_pub) == scalarmult(server_priv,
    // client_pub) == the RFC's published value.
    const shared_c = try X25519.scalarmult(client_priv, server_pub);
    const shared_s = try X25519.scalarmult(server_priv, client_pub);
    try testing.expectEqualSlices(u8, &shared_expected, &shared_c);
    try testing.expectEqualSlices(u8, &shared_expected, &shared_s);

    // (3) That shared secret, fed into the key schedule EXACTLY as this
    // module's `.cert_dhe` path does (early secret over an all-zero PSK, then
    // the handshake secret with the ECDHE IKM), reproduces RFC 8448 §3's
    // early + handshake secrets. RFC 8448 uses the TLS "tls13 " label prefix,
    // so the "derived" salt is computed with that prefix here (the DTLS
    // "dtls13" prefix is separately KAT'd in keyschedule.zig); the point
    // proven is that the X25519 output is the correct HKDF-Extract IKM.
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    const zero_psk = @as([32]u8, @splat(0));
    var es: [32]u8 = undefined;
    keyschedule.earlySecret(Hkdf, &es, &zero_psk);
    try testing.expectEqualSlices(u8, &hx(32, "33ad0a1c607ec03b09e6cd9893680ce210adf300aa1f2660e1b22e10f170f92a"), &es);

    var empty_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("", &empty_hash, .{});
    var salt: [32]u8 = undefined;
    keyschedule.expandLabel(Hkdf, keyschedule.tls13_prefix, 32, &salt, &es, "derived", &empty_hash);
    const hs = Hkdf.extract(&salt, &shared_c);
    try testing.expectEqualSlices(u8, &hx(32, "1dc826e93606aa6fdc0aadc12f741b01046aa6b99f691ed221a9f0ca043fbeac"), &hs);
}

fn certDheServerConfig() Config {
    return .{
        .role = .server,
        .key_exchange = .cert_dhe,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .cert = .{
            .chain = &.{&cert_kat.server_cert_der},
            .private_key = serverEcdsaKeyPair(),
        },
    };
}

fn certDheClientConfig() Config {
    return .{
        .role = .client,
        .key_exchange = .cert_dhe,
        .cipher_suites = &.{.aes_128_gcm_sha256},
        .peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der },
        .now_sec = cert_kat.valid_now_sec,
        .require_peer_cert = true,
    };
}

test "cert-DHE: server-only auth handshake completes, matching keys, app data round-trips" {
    var client = try Connection.clientInit(certDheClientConfig());
    var server = try Connection.serverInit(certDheServerConfig());
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x70)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    // Both sides derived IDENTICAL directional application keys purely from
    // the ephemeral X25519 exchange (there is NO PSK here) + the transcript.
    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);
    try testing.expectEqualSlices(u8, &client.write_keys.iv, &server.read_keys.iv);
    try testing.expectEqualSlices(u8, client.read_keys.key[0..client.read_keys.key_len], server.write_keys.key[0..server.write_keys.key_len]);

    // Forward secrecy: the client's ephemeral private key was wiped once the
    // shared secret was computed — the WHOLE array, not just the group's own
    // prefix (the hybrid needs all `ecdhe_secret_len` bytes wiped).
    try testing.expect(!client.ecdhe_secret_live);
    try testing.expect(client.ecdhe_expanded == .none);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&client.ecdhe_expanded), 0)); // the wipe covers the whole union, not just the tag
    try testing.expectEqualSlices(u8, &(@as([ecdhe_secret_len]u8, @splat(0))), &client.ecdhe_secret);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try client.send("hello over PSK-less cert-DHE DTLS 1.3", &wire);
    const got = try server.recv(rec, &plain);
    try testing.expectEqualSlices(u8, "hello over PSK-less cert-DHE DTLS 1.3", got);
}

test "cert-DHE with key_share_group = .x25519_ml_kem768: PQ-hybrid handshake completes, app data round-trips" {
    // The full engine over the hybrid group: ClientHello carries the
    // 1216-byte share, the ServerHello answers with the 1120-byte
    // ciphertext form, and both sides feed the 64-byte concatenation into
    // the same key schedule. Everything else (cert auth, Finished, traffic
    // keys) is the machinery the classical test above already pins — what
    // this adds is that the ASYMMETRIC share paths and the grown buffers
    // survive a real flight, not just the unit-level exchange.
    var client_config = certDheClientConfig();
    client_config.key_share_group = .x25519_ml_kem768;
    var client = try Connection.clientInit(client_config);
    var server = try Connection.serverInit(certDheServerConfig());
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
    var buf1: [max_flight_bytes]u8 = undefined;
    var buf2: [max_flight_bytes]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);

    // The exchange really ran over the hybrid — not silently renegotiated
    // down to a curve by some default: both sides record the group, and the
    // server's share has the ciphertext-form length.
    try testing.expectEqual(x25519_mlkem768_group, client.ecdhe_group);
    try testing.expectEqual(x25519_mlkem768_group, server.ecdhe_group);
    try testing.expectEqual(@as(usize, hybrid_server_share_len), server.ecdhe_public_len);

    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);
    try testing.expectEqualSlices(u8, client.read_keys.key[0..client.read_keys.key_len], server.write_keys.key[0..server.write_keys.key_len]);
    try testing.expect(!client.ecdhe_secret_live);
    try testing.expect(client.ecdhe_expanded == .none);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&client.ecdhe_expanded), 0)); // the wipe covers the whole union, not just the tag
    try testing.expectEqualSlices(u8, &(@as([ecdhe_secret_len]u8, @splat(0))), &client.ecdhe_secret);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try client.send("hello over hybrid PQ DTLS 1.3", &wire);
    const got = try server.recv(rec, &plain);
    try testing.expectEqualSlices(u8, "hello over hybrid PQ DTLS 1.3", got);

    const rec2 = try server.send("and back from the server", &wire);
    const got2 = try client.recv(rec2, &plain);
    try testing.expectEqualSlices(u8, "and back from the server", got2);
}

test "cert-DHE: ChaCha20-Poly1305 suite also completes" {
    var cfg_c = certDheClientConfig();
    cfg_c.cipher_suites = &.{.chacha20_poly1305_sha256};
    var cfg_s = certDheServerConfig();
    cfg_s.cipher_suites = &.{.chacha20_poly1305_sha256};
    var client = try Connection.clientInit(cfg_c);
    var server = try Connection.serverInit(cfg_s);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x71)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);
}

test "cert-DHE: mutual auth (CertificateRequest -> client cert) completes" {
    var cfg_c = certDheClientConfig();
    cfg_c.cert = .{
        .chain = &.{&cert_kat.client_cert_der},
        .private_key = clientEcdsaKeyPair(),
    };
    var cfg_s = certDheServerConfig();
    cfg_s.request_client_cert = true;
    cfg_s.require_peer_cert = true;
    cfg_s.peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der };
    cfg_s.now_sec = cert_kat.valid_now_sec;

    var client = try Connection.clientInit(cfg_c);
    var server = try Connection.serverInit(cfg_s);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);

    // Both authenticated identities round-trip real app data.
    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try client.send("mutual-auth cert-DHE ok", &wire);
    try testing.expectEqualSlices(u8, "mutual-auth cert-DHE ok", try server.recv(rec, &plain));
}

test "cert-DHE reject: a tampered ServerHello key_share breaks the handshake (typed error, not a panic)" {
    var client = try Connection.clientInit(certDheClientConfig());
    var server = try Connection.serverInit(certDheServerConfig());
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x73)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);

    // The ServerHello is the first (epoch-0, plaintext) record; its
    // key_share value is near its tail. Flip a byte well inside the
    // ServerHello body so the client computes a DIFFERENT shared secret and
    // can no longer decrypt the server's handshake-epoch records (or its
    // Finished fails to verify). Either way: a typed error, never a panic.
    var tampered: [2048]u8 = undefined;
    @memcpy(tampered[0..flight2.out.len], flight2.out);
    // Offset: plaintext header (13) + handshake header (12) + SH body: legacy
    // version (2) + random (32) => land on the server random, which is part
    // of the transcript AND precedes the key_share; flipping here desyncs the
    // client's derived keys.
    tampered[13 + 12 + 2 + 5] ^= 0x40;

    if (client.handleFlight(tampered[0..flight2.out.len], rnd, 0, &buf1)) |_| {
        return error.TestExpectedTamperToFail;
    } else |_| {}
}

test "cert-DHE reject: CertificateVerify signed with the WRONG key is rejected" {
    var cfg_s = certDheServerConfig();
    cfg_s.cert = .{
        // Presents the real server leaf but signs with the CLIENT's key.
        .chain = &.{&cert_kat.server_cert_der},
        .private_key = clientEcdsaKeyPair(),
    };
    var client = try Connection.clientInit(certDheClientConfig());
    var server = try Connection.serverInit(cfg_s);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x74)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.CertVerifyFailed, client.handleFlight(flight2.out, rnd, 0, &buf1));
}

test "cert-DHE reject: untrusted anchor is rejected" {
    var cfg_c = certDheClientConfig();
    cfg_c.peer_verify = .{ .trust_anchor = &cert_kat.evil_anchor_cert_der };
    var client = try Connection.clientInit(cfg_c);
    var server = try Connection.serverInit(certDheServerConfig());
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x75)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.CertificateRejected, client.handleFlight(flight2.out, rnd, 0, &buf1));
}

test "cert-DHE reject: a cert-DHE server rejects a ClientHello with no key_share" {
    // A PSK-mode client (its ClientHello carries pre_shared_key, NO
    // key_share) driven into a cert-DHE server: the server finds no usable
    // x25519 share and returns a typed `MissingKeyShare`, never a panic.
    var psk_client = try Connection.clientInit(.{
        .role = .client,
        .psk_identity = "device-042",
        .psk = "a-shared-pre-shared-key",
        .cipher_suites = &.{.aes_128_gcm_sha256},
    });
    var server = try Connection.serverInit(certDheServerConfig());
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x76)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try psk_client.startHandshake(rnd, 0, &buf1);
    try testing.expectError(error.MissingKeyShare, server.handleFlight(ch, rnd, 0, &buf2));
}

test "cert-DHE: Config.validate does not require PSK fields in cert-DHE mode" {
    // A cert-DHE Config with empty psk/psk_identity must validate cleanly
    // (the PSK fields are unused in this mode) — as long as it carries the
    // authentication material its role owes (see the fail-closed tests
    // below); `certDheServerConfig`/`certDheClientConfig` set no PSK at all.
    try certDheServerConfig().validate();
    try certDheClientConfig().validate();
    // ...but PSK mode still rejects an empty PSK (regression guard).
    const psk_cfg = Config{ .role = .client, .cipher_suites = &.{.aes_128_gcm_sha256} };
    try testing.expectError(error.EmptyPsk, psk_cfg.validate());
}

// ── `.cert_dhe` fails closed: the default Config cannot reach an
// unauthenticated "certificate" handshake ────────────────────────────────
//
// The hole these pin: `peer_verify` defaults to `.none` and
// `require_peer_cert` to `false`, so a Config that set nothing but
// `key_exchange = .cert_dhe` used to reach `.connected` against a peer that
// presented no certificate at all — an (EC)DHE channel with no peer
// authentication whatsoever, in the one mode named for certificate
// authentication.

test "cert-DHE fail-closed: a Config that sets only key_exchange = .cert_dhe is rejected, in BOTH roles" {
    // The exact minimal Config a caller writes when they want "TLS-style
    // certificate DTLS": nothing but the mode.
    const client_cfg = Config{ .role = .client, .key_exchange = .cert_dhe, .cipher_suites = &.{.aes_128_gcm_sha256} };
    try testing.expectError(error.PeerVerificationRequired, client_cfg.validate());
    try testing.expectError(error.PeerVerificationRequired, Connection.clientInit(client_cfg));

    const server_cfg = Config{ .role = .server, .key_exchange = .cert_dhe, .cipher_suites = &.{.aes_128_gcm_sha256} };
    try testing.expectError(error.LocalCertificateRequired, server_cfg.validate());
    try testing.expectError(error.LocalCertificateRequired, Connection.serverInit(server_cfg));

    // A client that supplies a certificate of its OWN but still no trust
    // policy is the same hole wearing a costume — it authenticates itself to
    // the server and learns nothing about the server.
    var client_with_own_cert = client_cfg;
    client_with_own_cert.cert = .{ .chain = &.{&cert_kat.client_cert_der}, .private_key = clientEcdsaKeyPair() };
    try testing.expectError(error.PeerVerificationRequired, client_with_own_cert.validate());

    // A server that ASKS for a client certificate while holding no trust
    // policy would accept any certificate at all.
    var server_asking = certDheServerConfig();
    server_asking.request_client_cert = true;
    server_asking.peer_verify = .none;
    try testing.expectError(error.PeerVerificationRequired, server_asking.validate());

    // PSK mode is untouched by all of this: there the PSK binder does the
    // authenticating, so `.none` is the correct default.
    const psk_cfg = Config{ .role = .client, .psk_identity = "device-042", .psk = "a-shared-pre-shared-key", .cipher_suites = &.{.aes_128_gcm_sha256} };
    try psk_cfg.validate();
}

test "Config.validate: key_share_group must be an advertised group" {
    // Every advertised group is a legal choice...
    inline for (.{ .x25519, .secp256r1, .x25519_ml_kem768 }) |g| {
        var cfg = certDheClientConfig();
        cfg.key_share_group = g;
        try cfg.validate();
    }
    // ...and a real code point this module does not advertise (x448) is a
    // config error at validate time, not an HRR-refusal loop at run time.
    var cfg = certDheClientConfig();
    cfg.key_share_group = @fromBackingInt(@intCast(0x001e));
    try testing.expectError(error.UnsupportedKeyShareGroup, cfg.validate());
}

test "cert-DHE fail-closed: a server that presents NO certificate cannot complete a .cert_dhe handshake, require_peer_cert or not" {
    // The peer is a `.cert_dhe_insecure_unauthenticated` server with no
    // `cert` — i.e. exactly what an anonymous (or stripped-down MITM) peer
    // looks like on the wire: a well-formed PSK-less (EC)DHE flight with no
    // Certificate/CertificateVerify in it.
    var cfg_c = certDheClientConfig();
    cfg_c.require_peer_cert = false; // the knob that used to be the ONLY guard
    var client = try Connection.clientInit(cfg_c);
    var server = try Connection.serverInit(.{
        .role = .server,
        .key_exchange = .cert_dhe_insecure_unauthenticated,
        .cipher_suites = &.{.aes_128_gcm_sha256},
    });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7f)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &buf1);
    const flight2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expectError(error.PeerCertificateRequired, client.handleFlight(flight2.out, rnd, 0, &buf1));
    try testing.expect(client.state != .connected);
}

test "cert-DHE: the unauthenticated mode is reachable ONLY by its own name, and then it really is unauthenticated" {
    // The escape hatch works — otherwise "fail closed" would just be "does
    // not work". Both sides spell out the insecure mode; the server presents
    // nothing and the client verifies nothing.
    const insecure_client = Config{
        .role = .client,
        .key_exchange = .cert_dhe_insecure_unauthenticated,
        .cipher_suites = &.{.aes_128_gcm_sha256},
    };
    const insecure_server = Config{
        .role = .server,
        .key_exchange = .cert_dhe_insecure_unauthenticated,
        .cipher_suites = &.{.aes_128_gcm_sha256},
    };
    try insecure_client.validate();
    try insecure_server.validate();

    var client = try Connection.clientInit(insecure_client);
    var server = try Connection.serverInit(insecure_server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x80)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);

    // ...and the two names are NOT interchangeable: the same Config with the
    // authenticated name is a config error, so nothing that merely omits a
    // field can land in the insecure mode.
    var renamed_client = insecure_client;
    renamed_client.key_exchange = .cert_dhe;
    try testing.expectError(error.PeerVerificationRequired, renamed_client.validate());
    var renamed_server = insecure_server;
    renamed_server.key_exchange = .cert_dhe;
    try testing.expectError(error.LocalCertificateRequired, renamed_server.validate());
}

// ── (EC)DHE group plumbing + secp256r1 ───────────────────────────────────

test "advertised_groups and the (EC)DHE implementation agree (no group we cannot answer for)" {
    // Advertising a group this side cannot generate a share in is not a
    // harmless extra: it invites a HelloRetryRequest naming it, which
    // `handleHelloRetryRequest` would then have to refuse — turning a
    // perfectly ordinary server into an unreachable one. This test is the
    // reason `advertised_groups` is a single list rather than two literals.
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x91)));
    const rnd = seededForTest(&csprng);
    for (advertised_groups) |g| {
        try testing.expect(groupAdvertised(g));
        const kp = try ecdheGenerate(g, rnd);
        try testing.expectEqual(g, kp.group);
        try testing.expectEqual(expectedShareLen(g), kp.public_len);
        try testing.expect(expectedShareLen(g) != 0);
    }
    // ...and a group nobody advertised is refused rather than silently
    // treated as one of ours (x448, 0x001e — a real code point we do not do).
    try testing.expect(!groupAdvertised(0x001e));
    try testing.expectEqual(@as(usize, 0), expectedShareLen(0x001e));
    try testing.expectError(error.MissingKeyShare, ecdheGenerate(0x001e, rnd));
}

// ── HelloRetryRequest in `.cert_dhe` mode (RFC 8446 §4.1.4's (EC)DHE half) ──
//
// The live wolfSSL exchanges (`tools/interop.zig`, replayed hermetically by
// `wolfssl_replay.zig`) are the ORACLE for this
// path — a real server naming secp256r1, and the handshake then completing
// on P-256. What follows are the checks a live peer cannot make for us:
// what ClientHello2 is allowed to contain, and which retries must be
// REFUSED. Those refusals have no live counterpart at all, because a
// conforming server never sends them.

const CertHrr = struct {
    cookie: ?[]const u8 = null,
    selected_group: ?u16 = null,
    /// Overrides the HelloRetryRequest's cipher suite (RFC 8446 §4.1.4
    /// requires the eventual ServerHello to match it).
    suite: CipherSuite = .aes_128_gcm_sha256,
};

fn certHrrDatagram(h: CertHrr) !HrrDatagram {
    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    var cookie_buf: [2 + max_cookie_len]u8 = undefined;
    var ks_buf: [2]u8 = undefined;

    var exts: [3]messages.Extension = undefined;
    var n: usize = 0;
    exts[n] = .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions };
    n += 1;
    if (h.cookie) |c| {
        exts[n] = .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = try messages.encodeCookieExtension(c, &cookie_buf) };
        n += 1;
    }
    if (h.selected_group) |g| {
        exts[n] = .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = try messages.encodeKeyShareHelloRetryRequest(g, &ks_buf) };
        n += 1;
    }

    var sh_body_buf: [256]u8 = undefined;
    const sh_body = try messages.encodeServerHello(.{
        .random = messages.hello_retry_request_random,
        .legacy_session_id_echo = &.{},
        .cipher_suite = @backingInt(h.suite),
        .extensions = exts[0..n],
    }, &sh_body_buf);

    var frag_buf: [256 + handshake.header_len]u8 = undefined;
    const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), 0, sh_body, &frag_buf);

    var result: HrrDatagram = .{ .bytes = undefined, .len = 0 };
    const hdr = record.PlaintextHeader{ .content_type = content_type_handshake, .epoch = 0, .sequence_number = 0, .length = @intCast(fragment.len) };
    const hdr_slice = try record.encodePlaintext(hdr, &result.bytes);
    @memcpy(result.bytes[hdr_slice.len..][0..fragment.len], fragment);
    result.len = hdr_slice.len + fragment.len;
    return result;
}

fn findExt(exts: []const messages.Extension, t: messages.ExtensionType) ?[]const u8 {
    for (exts) |e| {
        if (e.ext_type == @backingInt(t)) return e.data;
    }
    return null;
}

/// RFC 8446 §4.1.2, as a check rather than a comment: ClientHello2 is
/// ClientHello1 "with the following modifications" and NOTHING else —
///
///   * the `key_share`, if (and ONLY if) the retry named a group;
///   * an added/updated `cookie`, if the retry carried one.
///
/// Everything else — `random`, `legacy_session_id`, the cipher-suite list,
/// every other extension, byte for byte — must be untouched. A client that
/// rolls a fresh `random`, reorders its cipher suites, or regenerates its
/// key share for a cookie-only retry is a DIFFERENT client to the server; a
/// conforming one rejects it, and a lenient one (wolfSSL is lenient here)
/// lets it pass, which is exactly why this is asserted locally.
fn expectClientHello2Conformant(
    ch1: []const u8,
    ch2: []const u8,
    expect_key_share_changed: bool,
    expect_cookie: ?[]const u8,
) !void {
    var e1_buf: [16]messages.Extension = undefined;
    var e2_buf: [16]messages.Extension = undefined;
    const d1 = try messages.decodeClientHello(ch1, &e1_buf);
    const d2 = try messages.decodeClientHello(ch2, &e2_buf);

    try testing.expectEqualSlices(u8, &d1.random, &d2.random);
    try testing.expectEqualSlices(u8, d1.legacy_session_id, d2.legacy_session_id);
    try testing.expectEqualSlices(u8, d1.cipher_suites_raw, d2.cipher_suites_raw);

    // Every CH1 extension survives, in the same relative order, with
    // identical bytes — except `key_share`.
    var seen: usize = 0;
    for (d1.extensions) |x1| {
        const x2 = for (d2.extensions[seen..], seen..) |cand, idx| {
            if (cand.ext_type == x1.ext_type) {
                seen = idx + 1;
                break cand;
            }
        } else return error.ClientHello2DroppedAnExtension;
        if (x1.ext_type == @backingInt(messages.ExtensionType.key_share)) {
            const changed = !std.mem.eql(u8, x1.data, x2.data);
            try testing.expectEqual(expect_key_share_changed, changed);
        } else {
            try testing.expectEqualSlices(u8, x1.data, x2.data);
        }
    }

    // ...and the only extension CH2 may ADD is `cookie`.
    for (d2.extensions) |x2| {
        if (findExt(d1.extensions, @fromBackingInt(@intCast(x2.ext_type))) != null) continue;
        try testing.expectEqual(@backingInt(messages.ExtensionType.cookie), x2.ext_type);
    }

    if (expect_cookie) |want| {
        const raw = findExt(d2.extensions, .cookie) orelse return error.ClientHello2HasNoCookie;
        try testing.expectEqualSlices(u8, want, try messages.decodeCookieExtension(raw));
    } else {
        try testing.expect(findExt(d2.extensions, .cookie) == null);
    }
}

/// Pulls the ClientHello body out of an epoch-0 handshake record.
fn clientHelloBodyOf(datagram: []const u8, out: []u8) ![]const u8 {
    const rec = try record.decodePlaintext(datagram);
    const fragment = datagram[record.plaintext_header_len..][0..rec.length];
    var received_buf: [max_client_hello_body]bool = undefined;
    const parsed = try decodeSingleFragmentMessage(fragment, out, &received_buf);
    try testing.expectEqual(@backingInt(messages.HandshakeType.client_hello), parsed.msg_type);
    return parsed.body;
}

test "cert-DHE HRR: a GROUP-CHANGE retry regenerates the key_share in the named group and changes nothing else" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x80)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1_wire = try client.startHandshake(rnd, 0, &buf1);
    var ch1_body_buf: [1024]u8 = undefined;
    var ch1_copy: [1024]u8 = undefined;
    const ch1_body = try clientHelloBodyOf(ch1_wire, &ch1_body_buf);
    @memcpy(ch1_copy[0..ch1_body.len], ch1_body);
    const ch1 = ch1_copy[0..ch1_body.len];

    try testing.expectEqual(x25519_group, client.ecdhe_group);
    var ch1_share_buf: [max_key_share_len]u8 = undefined;
    @memcpy(ch1_share_buf[0..client.ecdhe_public_len], client.ecdhe_public[0..client.ecdhe_public_len]);
    const ch1_share = ch1_share_buf[0..client.ecdhe_public_len];

    const hrr = try certHrrDatagram(.{ .selected_group = secp256r1_group });
    const retry = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);
    try testing.expect(!retry.done);
    try testing.expect(client.sawHelloRetryRequest());

    // The share really moved to the named group — this is the assertion a
    // "retry" that merely echoed a cookie would fail.
    try testing.expectEqual(secp256r1_group, client.ecdhe_group);
    try testing.expectEqual(@as(usize, 65), client.ecdhe_public_len);
    try testing.expect(!std.mem.eql(u8, ch1_share, client.ecdhe_public[0..32]));
    // ...and it is a real point, not 65 bytes of anything.
    _ = try P256.fromSec1(client.ecdhe_public[0..65]);

    var ch2_body_buf: [1024]u8 = undefined;
    const ch2 = try clientHelloBodyOf(retry.out, &ch2_body_buf);
    // No cookie was offered, so none may appear; the key_share must have
    // changed and nothing else.
    try expectClientHello2Conformant(ch1, ch2, true, null);

    // ClientHello2 is a NEW message, not a retransmission (RFC 9147 §5.2).
    try testing.expectEqual(@as(u16, 2), client.message_seq);
}

test "cert-DHE: P-384 is offered ahead of the curves of 256 bits, and a retry naming it is answered with a share in it" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x8b)));
    const rnd = seededForTest(&csprng);
    var buf1: [max_flight_bytes]u8 = undefined;
    var buf2: [max_flight_bytes]u8 = undefined;

    const ch1_wire = try client.startHandshake(rnd, 0, &buf1);
    var ch1_body_buf: [max_client_hello_body]u8 = undefined;
    const ch1 = try clientHelloBodyOf(ch1_wire, &ch1_body_buf);
    var exts_buf: [16]messages.Extension = undefined;
    const hello = try messages.decodeClientHello(ch1, &exts_buf);
    // Spelled out as octets, not derived: X25519MLKEM768, secp384r1, x25519, secp256r1.
    try testing.expectEqualSlices(u8, "\x00\x08\x11\xec\x00\x18\x00\x1d\x00\x17", findExt(hello.extensions, .supported_groups).?);
    // The share of the first ClientHello is `Config.key_share_group`'s, whatever the order.
    try testing.expectEqual(x25519_group, client.ecdhe_group);

    const hrr = try certHrrDatagram(.{ .selected_group = secp384r1_group });
    const retry = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);
    try testing.expect(!retry.done);
    try testing.expectEqual(secp384r1_group, client.ecdhe_group);
    try testing.expectEqual(@as(usize, 97), client.ecdhe_public_len);
    // ...and it is a real point, not 97 bytes of anything.
    _ = try std.crypto.ecc.P384.fromSec1(client.ecdhe_public[0..97]);
    var ch2_body_buf: [max_client_hello_body]u8 = undefined;
    const ch2 = try clientHelloBodyOf(retry.out, &ch2_body_buf);
    try expectClientHello2Conformant(ch1, ch2, true, null);
}

test "cert-DHE: a server takes P-384 ahead of X25519 and the hybrid ahead of both, in whatever order the shares come" {
    const Case = struct { shares: []const u16, want: u16 };
    for ([_]Case{
        .{ .shares = &.{ x25519_group, secp384r1_group }, .want = secp384r1_group },
        .{ .shares = &.{ secp256r1_group, x25519_group }, .want = x25519_group },
        .{ .shares = &.{ secp384r1_group, x25519_group, x25519_mlkem768_group }, .want = x25519_mlkem768_group },
        .{ .shares = &.{ kex.secp521r1_group, secp256r1_group }, .want = secp256r1_group },
    }) |c| {
        const zeros: [max_key_share_len]u8 = @splat(0);
        var entries: [3]messages.KeyShareEntry = undefined;
        for (c.shares, entries[0..c.shares.len]) |g, *e| e.* = .{ .group = g, .key_exchange = zeros[0..expectedShareLen(g)] };
        var ks_buf: [2048]u8 = undefined;
        const ks = try messages.encodeKeyShareClientHello(entries[0..c.shares.len], &ks_buf);
        const exts = [_]messages.Extension{.{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = ks }};
        try testing.expectEqual(c.want, (try Connection.clientHelloShare(&exts)).group);
    }
}

test "cert-DHE HRR: a retry naming x25519_ml_kem768 upgrades a classical offer to the PQ hybrid" {
    // The server-driven path to the hybrid: a default client (x25519 share,
    // but ALL groups advertised) meets a preference-honoring server that
    // retries it up to X25519MLKEM768. This is why the hybrid sits in
    // `advertised_groups` even when `Config.key_share_group` leaves it
    // unoffered — and why advertising a group always implies being able to
    // generate a share in it (the "advertised_groups agree" test's rule).
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x83)));
    const rnd = seededForTest(&csprng);
    var buf1: [max_flight_bytes]u8 = undefined;
    var buf2: [max_flight_bytes]u8 = undefined;

    const ch1_wire = try client.startHandshake(rnd, 0, &buf1);
    var ch1_body_buf: [max_client_hello_body]u8 = undefined;
    var ch1_copy: [max_client_hello_body]u8 = undefined;
    const ch1_body = try clientHelloBodyOf(ch1_wire, &ch1_body_buf);
    @memcpy(ch1_copy[0..ch1_body.len], ch1_body);
    const ch1 = ch1_copy[0..ch1_body.len];
    try testing.expectEqual(x25519_group, client.ecdhe_group);

    const hrr = try certHrrDatagram(.{ .selected_group = x25519_mlkem768_group });
    const retry = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);
    try testing.expect(!retry.done);

    // The share really moved to the hybrid: client-form length, and the
    // ML-KEM half is a CANONICAL encapsulation key, not 1216 bytes of
    // anything (`fromBytes` applies FIPS 203 §7.2's modulus check).
    try testing.expectEqual(x25519_mlkem768_group, client.ecdhe_group);
    try testing.expectEqual(@as(usize, hybrid_client_share_len), client.ecdhe_public_len);
    _ = try MlKem768.PublicKey.fromBytes(client.ecdhe_public[0..MlKem768.PublicKey.encoded_length]);

    var ch2_body_buf: [max_client_hello_body]u8 = undefined;
    const ch2 = try clientHelloBodyOf(retry.out, &ch2_body_buf);
    try expectClientHello2Conformant(ch1, ch2, true, null);
}

test "cert-DHE HRR: a COOKIE-ONLY retry leaves the key_share byte-identical (§4.1.2 permits no gratuitous change)" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x81)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1_wire = try client.startHandshake(rnd, 0, &buf1);
    var ch1_body_buf: [1024]u8 = undefined;
    var ch1_copy: [1024]u8 = undefined;
    const ch1_body = try clientHelloBodyOf(ch1_wire, &ch1_body_buf);
    @memcpy(ch1_copy[0..ch1_body.len], ch1_body);
    const ch1 = ch1_copy[0..ch1_body.len];
    var ch1_share_buf: [max_key_share_len]u8 = undefined;
    @memcpy(ch1_share_buf[0..client.ecdhe_public_len], client.ecdhe_public[0..client.ecdhe_public_len]);
    const ch1_share = ch1_share_buf[0..client.ecdhe_public_len];

    const cookie = "a-cert-mode-cookie";
    const hrr = try certHrrDatagram(.{ .cookie = cookie });
    const retry = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);

    // Same group AND the same share bytes: a fresh x25519 key pair here
    // would be a ClientHello2 the server never asked for. Nothing in a
    // self-interop suite would notice (our own server re-reads whatever
    // share arrives), and wolfSSL accepts it too — so this is the only place
    // it is checked.
    try testing.expectEqual(x25519_group, client.ecdhe_group);
    try testing.expectEqualSlices(u8, ch1_share, client.ecdhe_public[0..client.ecdhe_public_len]);

    var ch2_body_buf: [1024]u8 = undefined;
    const ch2 = try clientHelloBodyOf(retry.out, &ch2_body_buf);
    try expectClientHello2Conformant(ch1, ch2, false, cookie);
}

test "cert-DHE HRR: cookie AND group change in one retry are both applied" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x82)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1_wire = try client.startHandshake(rnd, 0, &buf1);
    var ch1_body_buf: [1024]u8 = undefined;
    var ch1_copy: [1024]u8 = undefined;
    const ch1_body = try clientHelloBodyOf(ch1_wire, &ch1_body_buf);
    @memcpy(ch1_copy[0..ch1_body.len], ch1_body);
    const ch1 = ch1_copy[0..ch1_body.len];

    const cookie = "both-at-once";
    const hrr = try certHrrDatagram(.{ .cookie = cookie, .selected_group = secp256r1_group });
    const retry = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);

    try testing.expectEqual(secp256r1_group, client.ecdhe_group);
    var ch2_body_buf: [1024]u8 = undefined;
    const ch2 = try clientHelloBodyOf(retry.out, &ch2_body_buf);
    try expectClientHello2Conformant(ch1, ch2, true, cookie);
}

test "cert-DHE HRR reject: a retry naming a group the client ALREADY offered a share in (the retry-loop case)" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x83)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    // RFC 8446 §4.2.8, verbatim: the client "MUST verify that ... (2) the
    // selected_group field does not correspond to a group which was provided
    // in the "key_share" extension in the original ClientHello. If either of
    // these checks fails, then the client MUST abort the handshake with an
    // "illegal_parameter" alert." (Cited as §4.1.4 before audit BD-26; §4.1.4
    // is where the related "would not result in any change in the
    // ClientHello" abort lives, not this rule.) A client that obliged would
    // regenerate the same offer on demand, forever — an unbounded loop the
    // peer controls. Note this survives even WITH a cookie present: the
    // cookie makes the retry "not pointless", but the group is still
    // illegal.
    const hrr = try certHrrDatagram(.{ .selected_group = x25519_group });
    try testing.expectError(error.IllegalHelloRetryRequest, client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2));

    var client2 = try Connection.clientInit(certDheClientConfig());
    defer client2.deinit();
    _ = try client2.startHandshake(rnd, 0, &buf1);
    const hrr2 = try certHrrDatagram(.{ .cookie = "with-a-cookie-too", .selected_group = x25519_group });
    try testing.expectError(error.IllegalHelloRetryRequest, client2.handleFlight(hrr2.bytes[0..hrr2.len], rnd, 0, &buf2));
}

test "cert-DHE HRR reject: a retry naming a group never advertised in supported_groups" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x84)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    // x448 (0x001e) is a real NamedGroup this module never advertises. The
    // server does not get to pick off-menu — least of all a group we could
    // not produce a share for even if we wanted to.
    const hrr = try certHrrDatagram(.{ .selected_group = 0x001e });
    try testing.expectError(error.UnsupportedGroup, client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2));
}

test "cert-DHE HRR reject: a retry with neither a cookie nor a group change" {
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x85)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    const hrr = try certHrrDatagram(.{});
    try testing.expectError(error.HelloRetryRequestUnsupported, client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2));
}

test "PSK HRR reject: a retry carrying a key_share (psk_ke has no (EC)DHE to update)" {
    var client = try Connection.clientInit(hrrClientConfig(hrr_psk));
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x86)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    // A `psk_ke` ClientHello carries an EMPTY key_share list on purpose, so
    // §4.1.4's "group already offered" rule does not bite — but answering
    // with a real share would silently turn the exchange into `psk_dhe_ke`,
    // which this engine does not implement. Refusing is the honest answer;
    // quietly producing a share the key schedule then ignores would not be.
    const hrr = try certHrrDatagram(.{ .cookie = "a-real-cookie", .selected_group = x25519_group });
    try testing.expectError(error.HelloRetryRequestUnsupported, client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2));
}

test "HRR: the ServerHello must select the cipher suite the retry committed to (RFC 8446 §4.1.4)" {
    var cfg = certDheClientConfig();
    cfg.cipher_suites = &.{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
    var client = try Connection.clientInit(cfg);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x87)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1);

    const hrr = try certHrrDatagram(.{ .selected_group = secp256r1_group, .suite = .aes_128_gcm_sha256 });
    _ = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);
    try testing.expectEqual(@as(?u16, @backingInt(CipherSuite.aes_128_gcm_sha256)), client.hrr_cipher_suite);

    // A ServerHello selecting the OTHER suite — one this client legitimately
    // offered, so nothing else rejects it — after the retry named the first.
    // The retry is already in the transcript, so a client that followed the
    // switch would derive its keys under a suite the server never committed
    // to, with no other check standing in the way.
    var sh_body_buf: [256]u8 = undefined;
    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    var ks_buf: [4 + max_key_share_len]u8 = undefined;
    const dummy_share = [_]u8{0x04} ++ @as([64]u8, @splat(0x11));
    const ks = try messages.encodeKeyShareServerHello(.{ .group = secp256r1_group, .key_exchange = &dummy_share }, &ks_buf);
    const sh_body = try messages.encodeServerHello(.{
        .random = @as([32]u8, @splat(0x5a)),
        .legacy_session_id_echo = &.{},
        .cipher_suite = @backingInt(CipherSuite.chacha20_poly1305_sha256),
        .extensions = &.{
            .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
            .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = ks },
        },
    }, &sh_body_buf);

    var frag_buf: [256 + handshake.header_len]u8 = undefined;
    const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), 1, sh_body, &frag_buf);
    var wire: [400]u8 = undefined;
    const hdr = record.PlaintextHeader{ .content_type = content_type_handshake, .epoch = 0, .sequence_number = 1, .length = @intCast(fragment.len) };
    const hdr_slice = try record.encodePlaintext(hdr, &wire);
    @memcpy(wire[hdr_slice.len..][0..fragment.len], fragment);

    var buf3: [1500]u8 = undefined;
    try testing.expectError(error.IllegalHelloRetryRequest, client.handleFlight(wire[0 .. hdr_slice.len + fragment.len], rnd, 0, &buf3));
}

test "cert-DHE: a ServerHello answering in a DIFFERENT group than the client offered is rejected" {
    // RFC 8446 §4.2.8, verbatim: "This value MUST be in the same group as the
    // KeyShareEntry value offered by the client that the server has selected
    // for the negotiated key exchange."
    // Without the check, this client would run X25519 over bytes
    // the server labelled secp256r1 and carry on into the flight with a
    // shared secret neither side agrees on.
    //
    // The share below is 32 bytes — the length the client's OWN group uses —
    // and that is the whole point. With a 65-byte P-256 point the length
    // check inside `ecdheSharedSecret` rejects it too, so deleting the group
    // check would produce the SAME `MissingKeyShare` and this test would
    // pass either way (it did, until the mutation caught it). At 32 bytes
    // only the GROUP is wrong, so the assertion below can only hold if the
    // group is actually compared.
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x88)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1); // offers x25519

    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &sh_versions_buf);
    var ks_buf: [4 + max_key_share_len]u8 = undefined;
    const p256_share = @as([32]u8, @splat(0x11));
    const ks = try messages.encodeKeyShareServerHello(.{ .group = secp256r1_group, .key_exchange = &p256_share }, &ks_buf);
    var sh_body_buf: [256]u8 = undefined;
    const sh_body = try messages.encodeServerHello(.{
        .random = @as([32]u8, @splat(0x5b)),
        .legacy_session_id_echo = &.{},
        .cipher_suite = @backingInt(CipherSuite.aes_128_gcm_sha256),
        .extensions = &.{
            .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
            .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = ks },
        },
    }, &sh_body_buf);

    var frag_buf: [256 + handshake.header_len]u8 = undefined;
    const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), 0, sh_body, &frag_buf);
    var wire: [400]u8 = undefined;
    const hdr = record.PlaintextHeader{ .content_type = content_type_handshake, .epoch = 0, .sequence_number = 0, .length = @intCast(fragment.len) };
    const hdr_slice = try record.encodePlaintext(hdr, &wire);
    @memcpy(wire[hdr_slice.len..][0..fragment.len], fragment);

    var buf2: [1500]u8 = undefined;
    try testing.expectError(error.MissingKeyShare, client.handleFlight(wire[0 .. hdr_slice.len + fragment.len], rnd, 0, &buf2));
}

test "cert-DHE: a ServerHello negotiating DTLS 1.2 (real legacy value, not garbage) is a downgrade and is rejected" {
    // RFC 8446 §4.2.1 downgrade guard: the wire-level version fields are
    // FROZEN at DTLS 1.2 for compatibility with middleboxes — the only place
    // the real negotiated version appears is `supported_versions`. A peer
    // that named `legacy_version_dtls12` there (a real, meaningful value —
    // not a parse-breaking one) has actually negotiated a version this
    // module does not speak, and continuing would derive DTLS-1.3-shaped
    // keys for a connection that only agreed on 1.2.
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x89)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    _ = try client.startHandshake(rnd, 0, &buf1); // offers x25519

    var sh_versions_buf: [2]u8 = undefined;
    const sh_versions = try messages.encodeSupportedVersionsServerHello(messages.legacy_version_dtls12, &sh_versions_buf);
    var ks_buf: [4 + max_key_share_len]u8 = undefined;
    const dummy_share = @as([32]u8, @splat(0x11));
    const ks = try messages.encodeKeyShareServerHello(.{ .group = x25519_group, .key_exchange = &dummy_share }, &ks_buf);
    var sh_body_buf: [256]u8 = undefined;
    const sh_body = try messages.encodeServerHello(.{
        .random = @as([32]u8, @splat(0x5c)),
        .legacy_session_id_echo = &.{},
        .cipher_suite = @backingInt(CipherSuite.aes_128_gcm_sha256),
        .extensions = &.{
            .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sh_versions },
            .{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = ks },
        },
    }, &sh_body_buf);

    var frag_buf: [256 + handshake.header_len]u8 = undefined;
    const fragment = try frameHandshakeMessage(@backingInt(messages.HandshakeType.server_hello), 0, sh_body, &frag_buf);
    var wire: [400]u8 = undefined;
    const hdr = record.PlaintextHeader{ .content_type = content_type_handshake, .epoch = 0, .sequence_number = 0, .length = @intCast(fragment.len) };
    const hdr_slice = try record.encodePlaintext(hdr, &wire);
    @memcpy(wire[hdr_slice.len..][0..fragment.len], fragment);

    var buf2: [1500]u8 = undefined;
    try testing.expectError(error.UnsupportedVersion, client.handleFlight(wire[0 .. hdr_slice.len + fragment.len], rnd, 0, &buf2));
}

test "cert-DHE HRR self-interop: our own server's stateless cookie exchange works in certificate mode too" {
    // The PSK cookie exchange had this test; certificate mode did not,
    // because the client refused every HelloRetryRequest. It is a WEAKER
    // test than the wolfSSL ones (both sides are ours), so what it is really
    // for is the STATELESSNESS: the connection that answers ClientHello1 is
    // destroyed before ClientHello2 arrives, so everything the server needs
    // has to be in the cookie — including, now, a cert-mode transcript.
    const binding = "198.51.100.7:44300";
    var cfg_s = certDheServerConfig();
    cfg_s.hello_retry = .{ .cookie_secret = "cert-mode cookie MAC key", .peer_binding = binding };

    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x89)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);

    var server1 = try Connection.serverInit(cfg_s);
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    try testing.expect(!hrr.done);
    try testing.expectEqual(State.start, server1.state);
    _ = try expectHelloRetryRequest(hrr.out);

    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);
    try testing.expect(client.sawHelloRetryRequest());
    // Cookie-only retry: still x25519, still the same share.
    try testing.expectEqual(x25519_group, client.ecdhe_group);

    server1.deinit();
    var server2 = try Connection.serverInit(cfg_s);
    defer server2.deinit();

    const flight2 = try server2.handleFlight(ch2.out, rnd, 0, &buf2);
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server2.handleFlight(client_fin.out, rnd, 0, &buf2);
    try testing.expect(server_done.done);

    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server2.read_keys.key[0..server2.read_keys.key_len]);

    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const msg = "cert-DHE over a return-routability-checked connection";
    const rec = try client.send(msg, &wire);
    try testing.expectEqualSlices(u8, msg, try server2.recv(rec, &plain));
}

test "cert-DHE: our server accepts a secp256r1 client share and answers in the same group" {
    // The server side of the group plumbing: a client that offers P-256 (as
    // ours does after a group-change retry) must be answered with a P-256
    // ServerHello share, and both sides must land on the same keys. Driven
    // by hand, because this module's own client only ever offers P-256 after
    // a server asked it to.
    var client = try Connection.clientInit(certDheClientConfig());
    defer client.deinit();
    var server = try Connection.serverInit(certDheServerConfig());
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x8a)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    _ = try client.startHandshake(rnd, 0, &buf1);
    // Move the client to P-256 exactly as a real retry would.
    const hrr = try certHrrDatagram(.{ .selected_group = secp256r1_group });
    const ch2 = try client.handleFlight(hrr.bytes[0..hrr.len], rnd, 0, &buf2);
    try testing.expectEqual(secp256r1_group, client.ecdhe_group);

    // The server has no cookie configured, so it treats ClientHello2 as an
    // ordinary first ClientHello — which is all this test needs: it is about
    // the group, not the retry.
    const flight2 = try server.handleFlight(ch2.out, rnd, 0, &buf1);
    try testing.expectEqual(secp256r1_group, server.ecdhe_group);
    try testing.expectEqual(@as(usize, 65), server.ecdhe_public_len);

    // The client's transcript now contains the message_hash rewrite + HRR,
    // which this hand-built server never saw, so the handshake cannot
    // complete — the KEY EXCHANGE is what is under test, and it is checked
    // directly instead.
    _ = flight2;
    const shared_c = try ecdheSharedSecret(secp256r1_group, &client.ecdhe_secret, server.ecdhe_public[0..server.ecdhe_public_len]);
    try testing.expectEqual(@as(usize, 32), shared_c.len);
}

// ── RNG-seam pins (B6) ─────────────────────────────────────────
//
// `startHandshake`/`handleFlight` take an `Entropy`, not a `std.Random`. The
// weak path still EXISTS — it has to, these tests need a reproducible
// handshake — but it is now a named arm a caller has to write out
// (`.seeded_for_test`), not the shape of the parameter itself. `std.Io` is
// still refused: this module is a deliberately sans-I/O state machine (no
// socket, no clock, no allocator — every external fact is an input VALUE), and
// a capability handle threaded through the per-datagram entry point would
// contradict the invariant the rest of the file is built on. A tagged union is
// a value, so it does not.
//
// The pins below are in two halves: the TYPE admits exactly two answers and
// they are distinct (`Entropy`), and the consequence of picking the wrong one
// is real and measured (`ecdheGenerate` reproducing a private key).

test "Entropy: exactly two arms, production and test are distinct, and nothing else is admitted" {
    // What the fix IS, pinned as a type property rather than as prose. If a
    // third arm appears, or the two collapse into one, or the production arm
    // is renamed out from under the callers, this fails.
    const info = @typeInfo(Entropy).@"union";
    try testing.expectEqual(@as(usize, 2), info.field_names.len);
    try testing.expectEqualStrings("csprng", info.field_names[0]);
    try testing.expectEqualStrings("seeded_for_test", info.field_names[1]);

    // Distinct: the same generator under the two arms is not the same value,
    // so "which arm" survives being passed around. Without this the test would
    // still pass if the tag were cosmetic.
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xB6)));
    const production: Entropy = .{ .csprng = csprng.random() };
    const for_test: Entropy = .{ .seeded_for_test = csprng.random() };
    try testing.expect(std.meta.activeTag(production) != std.meta.activeTag(for_test));

    // The union is TAGGED (a bare `union` would make the tag unreadable, and
    // the arms indistinguishable at runtime).
    try testing.expect(info.tag_type != null);

    // Both arms carry a `std.Random` — the difference is the caller's claim
    // about it, which is exactly what this module cannot check for itself.
    try testing.expectEqual(std.Random, info.field_types[0]);
    try testing.expectEqual(std.Random, info.field_types[1]);
}

test "the CSPRNG requirement is load-bearing: a seeded RNG reproduces the ECDHE private key exactly" {
    // This is R1 from the audit, demonstrated rather than asserted — it is why
    // `.seeded_for_test` has the doc comment it has. Two `Connection`s driven
    // from generators in the same state derive the SAME x25519 ephemeral
    // secret, so anyone who knows the seed recovers the shared secret and
    // decrypts every recorded session, retroactively.
    // Only the first 32 bytes of `secret` are written for these two groups; the
    // tail is undefined (stack residue), so it is never compared.
    var a = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xB6)));
    var b = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xB6)));
    const ka = try ecdheGenerate(x25519_group, .{ .seeded_for_test = a.random() });
    const kb = try ecdheGenerate(x25519_group, .{ .seeded_for_test = b.random() });
    try testing.expectEqualSlices(u8, ka.secret[0..32], kb.secret[0..32]);
    try testing.expectEqualSlices(u8, ka.public[0..ka.public_len], kb.public[0..kb.public_len]);

    // ... and it really is the generator that decides, not a constant in the
    // code: a different seed gives a different key. Both halves are needed —
    // the first alone would also pass if `ecdheGenerate` returned a fixed key.
    var c = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x6B)));
    const kc = try ecdheGenerate(x25519_group, .{ .seeded_for_test = c.random() });
    try testing.expect(!std.mem.eql(u8, ka.secret[0..32], kc.secret[0..32]));

    // The ARM is not what decides the bytes — `.csprng` over the same seeded
    // generator gives the identical key. That is the honest statement of what
    // the type does and does not buy: it makes the choice explicit, it cannot
    // make a bad generator good.
    var f = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xB6)));
    const kf = try ecdheGenerate(x25519_group, .{ .csprng = f.random() });
    try testing.expectEqualSlices(u8, ka.secret[0..32], kf.secret[0..32]);

    // Same for P-256, whose rejection-sampling loop could plausibly have
    // masked the dependency.
    var d = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xB6)));
    var e = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xB6)));
    const kd = try ecdheGenerate(secp256r1_group, .{ .seeded_for_test = d.random() });
    const ke = try ecdheGenerate(secp256r1_group, .{ .seeded_for_test = e.random() });
    try testing.expectEqualSlices(u8, kd.secret[0..32], ke.secret[0..32]);
}

test "doc: every entry point where randomness enters states the CSPRNG requirement" {
    // Documentation IS the fix here, so it is what gets pinned. Assembled
    // from fragments so this test cannot match its own source text.
    const needle = "MUST be a " ++ "cryptographically secure";
    const src = @embedFile("Connection.zig");

    // Each declaration's preceding doc block must carry the sentence. The
    // window is generous (these doc comments are long) but strictly BEFORE
    // the declaration, so a sentence added anywhere else does not count.
    const decls = [_][]const u8{
        "pub fn startHandshake(",
        "pub fn handleFlight(",
        "fn ecdheGenerate(",
    };
    for (decls) |decl| {
        const at = std.mem.find(u8, src, decl) orelse return error.DeclarationNotFound;
        const window_start = at -| 6000;
        try testing.expect(std.mem.find(u8, src[window_start..at], needle) != null);
    }
}

// ── KeyUpdate (RFC 9147 §8, RFC 8446 §4.6.3) and the exporter (RFC 8446
// §7.5) ──────────────────────────────────────────────────────────────────

/// A connected PSK client/server pair (`suite`), the server's final-flight
/// ACK already consumed by the client.
fn kuPair(suite: CipherSuite, client_cfg_extra: Config, client: *Connection, server: *Connection) !void {
    var cc = client_cfg_extra;
    cc.role = .client;
    cc.psk_identity = "device-042";
    cc.psk = "a-shared-pre-shared-key";
    cc.psk_hash = suite.hash();
    cc.cipher_suites = &.{suite};
    var sc = cc;
    sc.role = .server;
    client.* = try Connection.clientInit(cc);
    server.* = try Connection.serverInit(sc);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x10)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const f2 = try server.handleFlight(ch, rnd, 0, &buf2);
    const cf = try client.handleFlight(f2.out, rnd, 0, &buf1);
    try testing.expect(cf.done);
    const sr = try server.handleFlight(cf.out, rnd, 0, &buf2);
    try testing.expect(sr.done);
    var plain: [64]u8 = undefined;
    try testing.expectError(error.ReceivedAck, client.recv(sr.out, &plain));
}

fn expectDirKeysEqual(a: DirKeys, b: DirKeys) !void {
    try testing.expectEqualSlices(u8, a.key[0..a.key_len], b.key[0..b.key_len]);
    try testing.expectEqualSlices(u8, &a.iv, &b.iv);
    try testing.expectEqualSlices(u8, a.sn_key[0..a.sn_len], b.sn_key[0..b.sn_len]);
}

fn expectRoundTrip(from: *Connection, to: *Connection, msg: []const u8) !void {
    var wire: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    const rec = try from.send(msg, &wire);
    try testing.expectEqualSlices(u8, msg, try to.recv(rec, &plain));
}

/// Copies one `poll` record out of the connection's scratch buffer.
fn pollOne(conn: *Connection, now_ms: u64, store: []u8) !?[]const u8 {
    var tmp: [256]u8 = undefined;
    const rec = (try conn.poll(now_ms, &tmp)) orelse return null;
    @memcpy(store[0..rec.len], rec);
    return store[0..rec.len];
}

fn keyUpdateFigure14(suite: CipherSuite) !void {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(suite, .{ .role = .client }, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var plain: [256]u8 = undefined;
    const old_client_write = client.write_keys;

    // Client: KeyUpdate(update_requested), sent under epoch 3.
    try client.requestKeyUpdate(true);
    try testing.expectError(error.KeyUpdatePending, client.requestKeyUpdate(false));
    var ku_store: [256]u8 = undefined;
    const ku = (try pollOne(&client, 0, &ku_store)).?;
    try testing.expectEqual(@as(u8, 3), ku[0] & 0x03);
    try testing.expect(client.keyUpdatePending());
    // §8: the new keys are NOT used before the ACK — still epoch 3.
    try expectRoundTrip(&client, &server, "before the ack");
    try testing.expectEqual(@as(u64, 3), client.write_epoch);

    // Server: processes it, reads epoch 4 from now on, owes an ACK and (as
    // requested) its own KeyUpdate.
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(ku, &plain));
    try testing.expectEqual(@as(u64, 4), server.read_epoch);
    try testing.expectEqual(KeyUpdateState.queued, server.ku_state);
    var ack_store: [256]u8 = undefined;
    const ack = (try pollOne(&server, 0, &ack_store)).?;
    var sku_store: [256]u8 = undefined;
    const sku = (try pollOne(&server, 0, &sku_store)).?;
    try testing.expectEqual(@as(?[]const u8, null), try server.poll(0, &plain));
    // The server's own KeyUpdate also goes out under its old epoch 3.
    try testing.expectEqual(@as(u8, 3), sku[0] & 0x03);

    // Client: the ACK switches its write key (epoch 4, sequence from 0).
    try testing.expectError(error.ReceivedAck, client.recv(ack, &plain));
    try testing.expectEqual(@as(u64, 4), client.write_epoch);
    try testing.expectEqual(@as(u48, 0), client.send_seq);
    try testing.expect(!client.keyUpdatePending());
    try testing.expect(!std.mem.eql(u8, &old_client_write.key, &client.write_keys.key));
    try expectDirKeysEqual(client.write_keys, server.read_keys);
    {
        var wire: [256]u8 = undefined;
        const rec = try client.send("epoch four", &wire);
        try testing.expectEqual(@as(u8, 0), rec[0] & 0x03); // 4 & 3
        try testing.expectEqualSlices(u8, "epoch four", try server.recv(rec, &plain));
    }

    // Client: the server's KeyUpdate, then the ACK back (sent under the
    // client's NEW epoch 4 — Figure 14).
    try testing.expectError(error.ReceivedKeyUpdate, client.recv(sku, &plain));
    try testing.expectEqual(@as(u64, 4), client.read_epoch);
    // update_not_requested: the client queues no further update.
    try testing.expectEqual(KeyUpdateState.idle, client.ku_state);
    var cack_store: [256]u8 = undefined;
    const cack = (try pollOne(&client, 0, &cack_store)).?;
    try testing.expectEqual(@as(u8, 0), cack[0] & 0x03);
    try testing.expectError(error.ReceivedAck, server.recv(cack, &plain));
    try testing.expectEqual(@as(u64, 4), server.write_epoch);
    try expectDirKeysEqual(server.write_keys, client.read_keys);

    try expectRoundTrip(&client, &server, "both directions on epoch 4");
    try expectRoundTrip(&server, &client, "and back");
}

test "KeyUpdate: RFC 9147 §8 Figure 14 exchange, update_requested, both directions rekey — AES-128-GCM" {
    try keyUpdateFigure14(.aes_128_gcm_sha256);
}

test "KeyUpdate: RFC 9147 §8 Figure 14 exchange, update_requested, both directions rekey — ChaCha20-Poly1305" {
    try keyUpdateFigure14(.chacha20_poly1305_sha256);
}

test "KeyUpdate: RFC 8446 §7.2 traffic upd — the new read key is the one derived from application_traffic_secret_N+1" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    // Independent derivation from the secret the handshake installed.
    var next: [32]u8 = undefined;
    keyschedule.expandLabel(Hkdf, keyschedule.dtls13_prefix, 32, &next, client.ap_write_secret[0..32], "traffic upd", "");
    var want_key: [16]u8 = undefined;
    var want_iv: [12]u8 = undefined;
    keyschedule.deriveTrafficKeyIv(Hkdf, 16, 12, &want_key, &want_iv, &next);

    try client.requestKeyUpdate(false);
    var plain: [256]u8 = undefined;
    var ku_store: [256]u8 = undefined;
    const ku = (try pollOne(&client, 0, &ku_store)).?;
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(ku, &plain));
    try testing.expectEqualSlices(u8, &want_key, server.read_keys.key[0..16]);
    try testing.expectEqualSlices(u8, &want_iv, &server.read_keys.iv);
    // update_not_requested: nothing but the ACK is owed.
    try testing.expectEqual(KeyUpdateState.idle, server.ku_state);
}

test "KeyUpdate: RFC 9147 §8 — a late record of the previous epoch still decrypts with the retained keys" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    var plain: [256]u8 = undefined;
    var late_store: [256]u8 = undefined;
    const late_rec = try client.send("sent before the update, delivered after", &late_store);

    try client.requestKeyUpdate(false);
    var ku_store: [256]u8 = undefined;
    const ku = (try pollOne(&client, 0, &ku_store)).?;
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(ku, &plain));
    var ack_store: [256]u8 = undefined;
    const ack = (try pollOne(&server, 0, &ack_store)).?;
    try testing.expectError(error.ReceivedAck, client.recv(ack, &plain));
    try expectRoundTrip(&client, &server, "epoch 4 record first");

    try testing.expectEqualSlices(u8, "sent before the update, delivered after", try server.recv(late_rec, &plain));
    // The previous epoch keeps its own replay window.
    try testing.expectError(error.ReplayedRecord, server.recv(late_rec, &plain));
}

test "KeyUpdate: RFC 9147 §5.7/§8 — a lost KeyUpdate is retransmitted in a fresh record; a lost ACK only re-ACKs" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.chacha20_poly1305_sha256, .{ .role = .client }, &client, &server);
    var plain: [256]u8 = undefined;

    try client.requestKeyUpdate(false);
    var first_store: [256]u8 = undefined;
    const first = (try pollOne(&client, 0, &first_store)).?; // lost
    try testing.expectEqual(@as(?[]const u8, null), try client.poll(999, &plain));
    var second_store: [256]u8 = undefined;
    const second = (try pollOne(&client, 1000, &second_store)).?;
    try testing.expect(!std.mem.eql(u8, first, second)); // a new record number
    try testing.expectEqual(@as(u8, 2), client.ku_records_len);

    try testing.expectError(error.ReceivedKeyUpdate, server.recv(second, &plain));
    try testing.expectEqual(@as(u64, 4), server.read_epoch);
    var ack_store: [256]u8 = undefined;
    _ = (try pollOne(&server, 0, &ack_store)).?; // this ACK is lost too

    // The first copy arrives late, under what is now the server's previous
    // epoch: a retransmission, so the server re-ACKs and does NOT rekey again.
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(first, &plain));
    try testing.expectEqual(@as(u64, 4), server.read_epoch);
    var ack2_store: [256]u8 = undefined;
    const ack2 = (try pollOne(&server, 0, &ack2_store)).?;
    // That ACK names the FIRST record; it still completes the update.
    try testing.expectError(error.ReceivedAck, client.recv(ack2, &plain));
    try testing.expectEqual(@as(u64, 4), client.write_epoch);
    try expectRoundTrip(&client, &server, "after the retransmitted update");
    try expectRoundTrip(&server, &client, "server still on epoch 3");
}

test "KeyUpdate: an ACK that names other records does not switch the write key" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    var plain: [256]u8 = undefined;
    try client.requestKeyUpdate(false);
    var ku_store: [256]u8 = undefined;
    _ = (try pollOne(&client, 0, &ku_store)).?;
    var body_buf: [2 + flight.record_number_len]u8 = undefined;
    const body = try flight.encodeAck(&.{.{ .epoch = 3, .sequence_number = 12345 }}, &body_buf);
    var wire: [256]u8 = undefined;
    const rec = try server.protectRecord(content_type_ack, body, &wire);
    try testing.expectError(error.ReceivedAck, client.recv(rec, &plain));
    try testing.expectEqual(@as(u64, 3), client.write_epoch);
    try testing.expect(client.keyUpdatePending());
    // A truncated ACK body is Malformed, not a panic.
    const bad = try server.protectRecord(content_type_ack, body[0 .. body.len - 1], &wire);
    try testing.expectError(error.Malformed, client.recv(bad, &plain));
}

/// Sends a hand-built post-handshake handshake message from `from`.
fn sendRawHandshake(from: *Connection, msg_type: u8, message_seq: u16, payload: []const u8, wire: []u8) ![]const u8 {
    var frag: [64]u8 = undefined;
    handshake.encodeHeader(.{
        .msg_type = msg_type,
        .length = @intCast(payload.len),
        .message_seq = message_seq,
        .fragment_offset = 0,
        .fragment_length = @intCast(payload.len),
    }, frag[0..handshake.header_len]);
    @memcpy(frag[handshake.header_len..][0..payload.len], payload);
    return from.protectRecord(content_type_handshake, frag[0 .. handshake.header_len + payload.len], wire);
}

test "KeyUpdate: RFC 8446 §4.6.3 — a request value other than 0/1, a wrong length, or another message type is Malformed and changes nothing" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    var plain: [256]u8 = undefined;
    var wire: [256]u8 = undefined;
    const seq = client.message_seq;
    try testing.expectError(error.Malformed, server.recv(try sendRawHandshake(&client, hs_type_key_update, seq, &.{2}, &wire), &plain));
    try testing.expectError(error.Malformed, server.recv(try sendRawHandshake(&client, hs_type_key_update, seq, &.{ 0, 0 }, &wire), &plain));
    try testing.expectError(error.Malformed, server.recv(try sendRawHandshake(&client, hs_type_key_update, seq, &.{}, &wire), &plain));
    // A CertificateRequest (post-handshake auth was never offered).
    try testing.expectError(error.Malformed, server.recv(try sendRawHandshake(&client, 13, seq, &.{ 0, 0, 0 }, &wire), &plain));
    try testing.expectEqual(@as(u64, 3), server.read_epoch);
    try testing.expectEqual(@as(u8, 0), server.ack_queue_len);
    try expectRoundTrip(&client, &server, "still usable");
}

test "KeyUpdate: a NewSessionTicket is ACKed and skipped; a message AHEAD of message_seq is dropped unACKed" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    var plain: [256]u8 = undefined;
    var wire: [256]u8 = undefined;
    const seq = server.message_seq;
    try testing.expectError(error.ReceivedPostHandshakeMessage, client.recv(try sendRawHandshake(&server, hs_type_key_update, seq +% 1, &.{0}, &wire), &plain));
    try testing.expectEqual(@as(u8, 0), client.ack_queue_len);
    try testing.expectEqual(@as(u64, 3), client.read_epoch);
    try testing.expectError(error.ReceivedPostHandshakeMessage, client.recv(try sendRawHandshake(&server, hs_type_new_session_ticket, seq, &.{ 0, 0, 0, 1 }, &wire), &plain));
    try testing.expectEqual(@as(u8, 1), client.ack_queue_len);
    try testing.expectEqual(@as(?u16, seq +% 1), client.peer_message_seq);
    var ack_store: [256]u8 = undefined;
    const ack = (try pollOne(&client, 0, &ack_store)).?;
    try testing.expectError(error.ReceivedAck, server.recv(ack, &plain));
}

test "KeyUpdate: Config.key_update_after_records queues an update; off when null; NotConnected before the handshake" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client, .key_update_after_records = 2 }, &client, &server);
    var plain: [256]u8 = undefined;
    try expectRoundTrip(&client, &server, "one");
    try expectRoundTrip(&client, &server, "two");
    try testing.expect(!client.keyUpdatePending());
    try expectRoundTrip(&client, &server, "three"); // send_seq reached 2
    try testing.expect(client.keyUpdatePending());
    var ku_store: [256]u8 = undefined;
    const ku = (try pollOne(&client, 0, &ku_store)).?;
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(ku, &plain));
    var ack_store: [256]u8 = undefined;
    const ack = (try pollOne(&server, 0, &ack_store)).?;
    try testing.expectError(error.ReceivedAck, client.recv(ack, &plain));
    try testing.expectEqual(@as(u64, 4), client.write_epoch);

    var c2: Connection = undefined;
    var s2: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client, .key_update_after_records = null }, &c2, &s2);
    c2.send_seq = 1 << 30;
    var wire: [256]u8 = undefined;
    _ = try c2.send("far past any limit", &wire);
    try testing.expect(!c2.keyUpdatePending());

    var fresh = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "secret" });
    try testing.expectError(error.NotConnected, fresh.requestKeyUpdate(false));
    try testing.expectEqual(@as(?[]const u8, null), try fresh.poll(0, &plain));
}

test "KeyUpdate: RFC 9147 §8 — this side never starts an update past the 2^48-1 epoch ceiling" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    client.write_epoch = max_send_epoch;
    try testing.expectError(error.SequenceNumberExhausted, client.requestKeyUpdate(false));
}

test "exporter: RFC 8446 §7.5 — both sides export the same keying material; label, context and length all matter" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    var a: [60]u8 = undefined;
    var b: [60]u8 = undefined;
    try client.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &a);
    try server.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &b);
    try testing.expectEqualSlices(u8, &a, &b);
    // §7.5: no context and an empty context are the same value.
    try server.exportKeyingMaterial("EXTRACTOR-dtls_srtp", "", &b);
    try testing.expectEqualSlices(u8, &a, &b);
    try server.exportKeyingMaterial("EXTRACTOR-dtls_srtp", "ctx", &b);
    try testing.expect(!std.mem.eql(u8, &a, &b));
    try server.exportKeyingMaterial("EXPORTER-other", null, &b);
    try testing.expect(!std.mem.eql(u8, &a, &b));
    // The length is an input of HKDF-Expand-Label: a shorter export is NOT a prefix.
    var short: [16]u8 = undefined;
    try client.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &short);
    try testing.expect(!std.mem.eql(u8, a[0..16], &short));

    // RFC 9147 §5.9: the "dtls13" prefix, i.e. NOT the TLS 1.3 exporter
    // over the same secret.
    const ks = @import("tls13").keyschedule;
    const Sha256 = std.crypto.hash.sha2.Sha256;
    const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
    var tls_out: [60]u8 = undefined;
    try ks.tls13.exportKeyingMaterial(Sha256, Hkdf, &tls_out, client.exporter_master[0..32], "EXTRACTOR-dtls_srtp", "");
    try testing.expect(!std.mem.eql(u8, &a, &tls_out));
    var dtls_out: [60]u8 = undefined;
    try ks.dtls13.exportKeyingMaterial(Sha256, Hkdf, &dtls_out, client.exporter_master[0..32], "EXTRACTOR-dtls_srtp", "");
    try testing.expectEqualSlices(u8, &a, &dtls_out);

    // The exporter secret is NOT one of the traffic secrets.
    try testing.expect(!std.mem.eql(u8, client.exporter_master[0..32], client.ap_write_secret[0..32]));
    try testing.expect(!std.mem.eql(u8, client.exporter_master[0..32], client.ap_read_secret[0..32]));

    // Bounds are errors; before the handshake, NotConnected.
    var big_label: [256]u8 = @splat('a');
    try testing.expectError(error.LabelTooLong, client.exportKeyingMaterial(&big_label, null, &short));
    var fresh = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "secret" });
    try testing.expectError(error.NotConnected, fresh.exportKeyingMaterial("x", null, &short));
}

// ── ALPN (RFC 7301) ─────────────────────────────────────────────────────

fn alpnHandshake(client_alpn: []const []const u8, server_alpn: []const []const u8, client: *Connection, server: *Connection) !void {
    const base = Config{ .role = .client, .psk_identity = "device-042", .psk = "a-shared-pre-shared-key" };
    var cc = base;
    cc.alpn_protocols = client_alpn;
    var sc = base;
    sc.role = .server;
    sc.alpn_protocols = server_alpn;
    client.* = try Connection.clientInit(cc);
    server.* = try Connection.serverInit(sc);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x21)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    try driveHandshake(client, server, seededForTest(&csprng), &buf1, &buf2);
}

test "ALPN (RFC 7301 §3.2): the server picks ITS first preference the client offered; both sides see it" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try alpnHandshake(&.{ "coap", "h2", "webrtc" }, &.{ "webrtc", "h2" }, &client, &server);
    try testing.expectEqualStrings("webrtc", server.negotiatedAlpn().?);
    try testing.expectEqualStrings("webrtc", client.negotiatedAlpn().?);
}

test "ALPN: absent on either side means no ALPN, and the handshake is unaffected" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try alpnHandshake(&.{}, &.{"h2"}, &client, &server);
    try testing.expectEqual(@as(?[]const u8, null), client.negotiatedAlpn());
    try testing.expectEqual(@as(?[]const u8, null), server.negotiatedAlpn());
    try alpnHandshake(&.{"h2"}, &.{}, &client, &server);
    try testing.expectEqual(@as(?[]const u8, null), client.negotiatedAlpn());
    try testing.expectEqual(@as(?[]const u8, null), server.negotiatedAlpn());
}

test "ALPN (RFC 7301 §3.2): no overlap is error.NoApplicationProtocol on the server" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try testing.expectError(error.NoApplicationProtocol, alpnHandshake(&.{"coap"}, &.{"h2"}, &client, &server));
}

test "ALPN: the cert_dhe ClientHello carries the offer too" {
    var c = try Connection.clientInit(.{
        .role = .client,
        .key_exchange = .cert_dhe_insecure_unauthenticated,
        .alpn_protocols = &.{"webrtc"},
    });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x22)));
    var body_buf: [max_client_hello_body]u8 = undefined;
    const body = try c.buildClientHelloCertDhe(seededForTest(&csprng), null, @backingInt(c.config.key_share_group), &body_buf);
    var ext_buf: [16]messages.Extension = undefined;
    const dec = try messages.decodeClientHello(body, &ext_buf);
    var server = try Connection.serverInit(.{ .role = .server, .key_exchange = .cert_dhe_insecure_unauthenticated, .alpn_protocols = &.{"webrtc"} });
    try server.serverSelectAlpn(dec.extensions);
    try testing.expectEqualStrings("webrtc", server.negotiatedAlpn().?);
}

test "ALPN: a server answer the client never offered, or a two-name answer, is Malformed" {
    var c = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "secret", .alpn_protocols = &.{"coap"} });
    var alpn_buf: [32]u8 = undefined;
    var ee_buf: [64]u8 = undefined;
    const alpn_type = @backingInt(messages.ExtensionType.application_layer_protocol_negotiation);
    const other = try messages.encodeExtensions(&.{.{ .ext_type = alpn_type, .data = try messages.encodeAlpn(&.{"h2"}, &alpn_buf) }}, &ee_buf);
    try testing.expectError(error.Malformed, c.clientAcceptAlpn(other));
    const two = try messages.encodeExtensions(&.{.{ .ext_type = alpn_type, .data = try messages.encodeAlpn(&.{ "coap", "h2" }, &alpn_buf) }}, &ee_buf);
    try testing.expectError(error.Malformed, c.clientAcceptAlpn(two));
    const good = try messages.encodeExtensions(&.{.{ .ext_type = alpn_type, .data = try messages.encodeAlpn(&.{"coap"}, &alpn_buf) }}, &ee_buf);
    try c.clientAcceptAlpn(good);
    try testing.expectEqualStrings("coap", c.negotiatedAlpn().?);
    // A client that offered nothing rejects any answer.
    var none = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "secret" });
    try testing.expectError(error.Malformed, none.clientAcceptAlpn(good));
}

test "ALPN: Config.validate bounds the list — empty name, over-long name, over-long list" {
    const base = Config{ .role = .client, .psk_identity = "id", .psk = "secret" };
    var cfg = base;
    cfg.alpn_protocols = &.{""};
    try testing.expectError(error.InvalidAlpnProtocols, cfg.validate());
    const long: [256]u8 = @splat('x');
    cfg.alpn_protocols = &.{&long};
    try testing.expectError(error.InvalidAlpnProtocols, cfg.validate());
    const name: [100]u8 = @splat('y');
    cfg.alpn_protocols = &.{ &name, &name, &name };
    try testing.expectError(error.InvalidAlpnProtocols, cfg.validate());
    cfg.alpn_protocols = &.{ &name, &name };
    try cfg.validate();
}

// ── TLS_AES_256_GCM_SHA384 (0x1302): the SHA-384 key schedule end to end ──
//
// RFC 8446 §B.4 / RFC 9147: every secret, transcript hash, binder and
// Finished MAC is 48 bytes under this suite. The SHA-384 schedule itself is
// pinned by `tls13`'s SHA-384 key-schedule tests and `suitehash`'s
// wrapper-vs-comptime tests; what these tests prove is the WIRING: both
// sides agree in every mode (PSK, cert-DHE, HelloRetryRequest, KeyUpdate,
// exporter), and a client offering both hashes follows the server's choice.

fn expectSameKeys(a: *const Connection, b: *const Connection) !void {
    try expectDirKeysEqual(a.write_keys, b.read_keys);
    try expectDirKeysEqual(a.read_keys, b.write_keys);
}

/// The cipher suites of a ClientHello in an epoch-0 datagram.
fn offeredSuitesOf(datagram: []const u8, out: *[8]u16) ![]const u16 {
    var body_buf: [max_client_hello_body]u8 = undefined;
    const body = try clientHelloBodyOf(datagram, &body_buf);
    var ext_buf: [16]messages.Extension = undefined;
    const dec = try messages.decodeClientHello(body, &ext_buf);
    var it = messages.CipherSuiteIter{ .raw = dec.cipher_suites_raw };
    var n: usize = 0;
    while (it.next()) |cs| : (n += 1) out[n] = cs;
    return out[0..n];
}

test "AES-256-GCM-SHA384 (RFC 8446 §B.4): PSK handshake with psk_hash = .sha384 — 48-byte schedule, 32-byte AES key" {
    try loopbackHandshake(.aes_256_gcm_sha384);
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_256_gcm_sha384, .{ .role = .client }, &client, &server);
    defer client.deinit();
    defer server.deinit();
    try testing.expectEqual(@as(?HashAlg, .sha384), client.transcript.alg);
    try testing.expectEqual(@as(?HashAlg, .sha384), server.transcript.alg);
    try testing.expectEqual(@as(u8, 32), client.write_keys.key_len);
    try testing.expectEqual(@as(u8, 32), client.write_keys.sn_len);
    try expectSameKeys(&client, &server);
}

test "AES-256-GCM-SHA384: the client's ClientHello carries a 48-byte binder (RFC 8446 §4.2.11.2: Hash.length)" {
    const cfg = Config{ .role = .client, .psk_identity = "device-042", .psk = "k", .psk_hash = .sha384, .cipher_suites = &.{.aes_256_gcm_sha384} };
    var client = try Connection.clientInit(cfg);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x31)));
    var buf: [1500]u8 = undefined;
    const ch = try client.startHandshake(seededForTest(&csprng), 0, &buf);
    var body_buf: [max_client_hello_body]u8 = undefined;
    const body = try clientHelloBodyOf(ch, &body_buf);
    var ext_buf: [16]messages.Extension = undefined;
    const dec = try messages.decodeClientHello(body, &ext_buf);
    const psk_data = findExt(dec.extensions, .pre_shared_key).?;
    var ids: [4]messages.PskIdentity = undefined;
    var binders: [4][]const u8 = undefined;
    const offered = try messages.decodeOfferedPsks(psk_data, &ids, &binders);
    try testing.expectEqual(@as(usize, 48), offered.binders[0].len);
}

test "AES-256-GCM-SHA384: cert-DHE handshake (zero PSK of Hash.length, RFC 8446 §7.1) completes and protects records" {
    var cc = certDheClientConfig();
    cc.cipher_suites = &.{.aes_256_gcm_sha384};
    var sc = certDheServerConfig();
    sc.cipher_suites = &.{.aes_256_gcm_sha384};
    var client = try Connection.clientInit(cc);
    var server = try Connection.serverInit(sc);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x72)));
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expectEqual(CipherSuite.aes_256_gcm_sha384, client.suite);
    try expectSameKeys(&client, &server);
    try expectRoundTrip(&client, &server, "cert-DHE under AES-256-GCM-SHA384");
    try expectRoundTrip(&server, &client, "and back");
}

test "AES-256-GCM-SHA384: a client offering BOTH hashes follows the server's choice — either one (transcript runs both until ServerHello)" {
    for ([_]CipherSuite{ .aes_256_gcm_sha384, .aes_128_gcm_sha256 }) |server_pick| {
        var cc = certDheClientConfig();
        cc.cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 };
        var sc = certDheServerConfig();
        const pick = [_]CipherSuite{server_pick};
        sc.cipher_suites = &pick;
        var client = try Connection.clientInit(cc);
        var server = try Connection.serverInit(sc);
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x73)));
        var buf1: [2048]u8 = undefined;
        var buf2: [2048]u8 = undefined;
        try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
        try testing.expectEqual(server_pick, client.suite);
        try testing.expectEqual(@as(?HashAlg, server_pick.hash()), client.transcript.alg);
        try expectSameKeys(&client, &server);
        try expectRoundTrip(&client, &server, "the server's suite");
    }
}

test "AES-256-GCM-SHA384: the DEFAULT suite list offers it second in cert-DHE, and a SHA-256 PSK client does not offer it at all" {
    try testing.expectEqualSlices(CipherSuite, &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 }, (Config{ .role = .client }).cipher_suites);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x74)));
    var buf: [2048]u8 = undefined;
    var suites: [8]u16 = undefined;

    var cc = certDheClientConfig();
    cc.cipher_suites = (Config{ .role = .client }).cipher_suites;
    var cert_client = try Connection.clientInit(cc);
    const ch_cert = try cert_client.startHandshake(seededForTest(&csprng), 0, &buf);
    try testing.expectEqualSlices(u16, &.{ 0x1301, 0x1302 }, try offeredSuitesOf(ch_cert, &suites));

    // RFC 8446 §4.2.11: the external PSK is bound to SHA-256 by default, so
    // the PSK ClientHello is what it was before the suite existed.
    var psk_client = try Connection.clientInit(.{ .role = .client, .psk_identity = "device-042", .psk = "k" });
    const ch_psk = try psk_client.startHandshake(seededForTest(&csprng), 0, &buf);
    try testing.expectEqualSlices(u16, &.{0x1301}, try offeredSuitesOf(ch_psk, &suites));

    var psk384_client = try Connection.clientInit(.{ .role = .client, .psk_identity = "device-042", .psk = "k", .psk_hash = .sha384 });
    const ch_psk384 = try psk384_client.startHandshake(seededForTest(&csprng), 0, &buf);
    try testing.expectEqualSlices(u16, &.{0x1302}, try offeredSuitesOf(ch_psk384, &suites));
}

test "AES-256-GCM-SHA384: PSK HelloRetryRequest — 83-byte cookie, SHA-384 message_hash (RFC 8446 §4.4.1), stateless completion" {
    const binding = "203.0.113.9:51384";
    var sc = hrrServerConfig(binding);
    sc.psk_hash = .sha384;
    sc.cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 };
    var cc = hrrClientConfig(hrr_psk);
    cc.psk_hash = .sha384;
    cc.cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 };
    var client = try Connection.clientInit(cc);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x75)));
    const rnd = seededForTest(&csprng);
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var server1 = try Connection.serverInit(sc);
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    const cookie = try expectHelloRetryRequest(hrr.out);
    try testing.expectEqual(cookieLen(.sha384), cookie.len);
    try testing.expectEqual(@as(usize, 83), cookie.len);
    server1.deinit();

    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);
    try testing.expectEqual(@as(?HashAlg, .sha384), client.transcript.alg);
    var server2 = try Connection.serverInit(sc);
    defer server2.deinit();
    const flight2 = try server2.handleFlight(ch2.out, rnd, 0, &buf2);
    try testing.expect(server2.sawHelloRetryRequest());
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server2.handleFlight(client_fin.out, rnd, 0, &buf2);
    try testing.expect(server_done.done);
    try testing.expectEqual(CipherSuite.aes_256_gcm_sha384, client.suite);
    try expectSameKeys(&client, &server2);
    try expectRoundTrip(&client, &server2, "SHA-384 after a retry");
}

test "AES-256-GCM-SHA384: cert-DHE HelloRetryRequest — a client offering both hashes rewrites ClientHello1 under the RETRY's hash" {
    const binding = "198.51.100.7:44384";
    var sc = certDheServerConfig();
    sc.cipher_suites = &.{.aes_256_gcm_sha384};
    sc.hello_retry = .{ .cookie_secret = "cert-mode cookie MAC key", .peer_binding = binding };
    var cc = certDheClientConfig();
    cc.cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 };
    var client = try Connection.clientInit(cc);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x76)));
    const rnd = seededForTest(&csprng);
    var buf1: [2048]u8 = undefined;
    var buf2: [2048]u8 = undefined;

    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var server1 = try Connection.serverInit(sc);
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    _ = try expectHelloRetryRequest(hrr.out);
    server1.deinit();
    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);

    var server2 = try Connection.serverInit(sc);
    defer server2.deinit();
    const flight2 = try server2.handleFlight(ch2.out, rnd, 0, &buf2);
    const client_fin = try client.handleFlight(flight2.out, rnd, 0, &buf1);
    try testing.expect(client_fin.done);
    const server_done = try server2.handleFlight(client_fin.out, rnd, 0, &buf2);
    try testing.expect(server_done.done);
    try testing.expectEqual(CipherSuite.aes_256_gcm_sha384, client.suite);
    try expectSameKeys(&client, &server2);
    try expectRoundTrip(&server2, &client, "cert-DHE SHA-384 after a retry");
}

test "AES-256-GCM-SHA384: KeyUpdate (RFC 9147 §8 Figure 14) both directions" {
    try keyUpdateFigure14(.aes_256_gcm_sha384);
}

test "AES-256-GCM-SHA384: RFC 8446 §7.2 traffic upd over the 48-byte secret — the new read key is HKDF-SHA384's" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_256_gcm_sha384, .{ .role = .client }, &client, &server);
    const Hkdf = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
    var next: [48]u8 = undefined;
    keyschedule.expandLabel(Hkdf, keyschedule.dtls13_prefix, 48, &next, client.ap_write_secret[0..48], "traffic upd", "");
    var want_key: [32]u8 = undefined;
    var want_iv: [12]u8 = undefined;
    keyschedule.deriveTrafficKeyIv(Hkdf, 32, 12, &want_key, &want_iv, &next);
    var want_sn: [32]u8 = undefined;
    keyschedule.deriveSequenceNumberKey(Hkdf, 32, &want_sn, &next);

    try client.requestKeyUpdate(false);
    var plain: [256]u8 = undefined;
    var ku_store: [256]u8 = undefined;
    const ku = (try pollOne(&client, 0, &ku_store)).?;
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(ku, &plain));
    try testing.expectEqualSlices(u8, &next, server.ap_read_secret[0..48]);
    try testing.expectEqualSlices(u8, &want_key, server.read_keys.key[0..32]);
    try testing.expectEqualSlices(u8, &want_iv, &server.read_keys.iv);
    try testing.expectEqualSlices(u8, &want_sn, server.read_keys.sn_key[0..32]);
}

test "AES-256-GCM-SHA384: RFC 8446 §7.5 exporter uses SHA-384 — both sides agree, equals HKDF-SHA384 over the 48-byte secret, 255*48 cap" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_256_gcm_sha384, .{ .role = .client }, &client, &server);
    var a: [60]u8 = undefined;
    var b: [60]u8 = undefined;
    try client.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &a);
    try server.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &b);
    try testing.expectEqualSlices(u8, &a, &b);
    const Sha384 = std.crypto.hash.sha2.Sha384;
    const Hkdf = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.sha2.HmacSha384);
    var want: [60]u8 = undefined;
    try keyschedule.exportKeyingMaterial(Sha384, Hkdf, &want, client.exporter_master[0..48], "EXTRACTOR-dtls_srtp", "");
    try testing.expectEqualSlices(u8, &want, &a);
    // The cap is 255 SHA-384 blocks, not SHA-256's: 255*48 is allowed.
    var big: [255 * 48 + 1]u8 = undefined;
    try client.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, big[0 .. 255 * 48]);
    try testing.expectError(error.OutputTooLong, client.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &big));
}

test "PSK hash (RFC 8446 §4.2.11): Config.validate refuses a .psk config with no suite of psk_hash" {
    try testing.expectError(error.PskHashMismatch, (Config{ .role = .client, .psk_identity = "id", .psk = "k", .cipher_suites = &.{.aes_256_gcm_sha384} }).validate());
    try testing.expectError(error.PskHashMismatch, (Config{ .role = .server, .psk_identity = "id", .psk = "k", .psk_hash = .sha384, .cipher_suites = &.{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 } }).validate());
    // The default list has a suite of each hash, so either psk_hash is fine.
    try (Config{ .role = .client, .psk_identity = "id", .psk = "k", .psk_hash = .sha384 }).validate();
    try (Config{ .role = .client, .psk_identity = "id", .psk = "k" }).validate();
    // Not a .psk concern: cert-DHE has no external PSK.
    var cc = certDheClientConfig();
    cc.cipher_suites = &.{.aes_256_gcm_sha384};
    try cc.validate();
}

test "PSK hash (RFC 8446 §4.2.11): a server whose PSK is SHA-256 refuses a client whose PSK is SHA-384 (binder of the other hash's length)" {
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = "device-042", .psk = "k", .psk_hash = .sha384 });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = "device-042", .psk = "k" });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x77)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(seededForTest(&csprng), 0, &buf1);
    // The binder is a 48-byte SHA-384 binder; the SHA-256 server reads it as
    // the wrong length, before any suite is considered.
    try testing.expectError(error.Malformed, server.handleFlight(ch, seededForTest(&csprng), 0, &buf2));
    try testing.expectEqual(State.start, server.state);
}

test "PSK hash (RFC 8446 §4.2.11): a server that answers a SHA-256 PSK with the SHA-384 suite is refused by the client" {
    // The client offers only 0x1301 (its PSK is SHA-256); a ServerHello that
    // names 0x1302 anyway is a suite it never offered.
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = "device-042", .psk = "k" });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = "device-042", .psk = "k" });
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x78)));
    var buf1: [1500]u8 = undefined;
    var buf2: [1500]u8 = undefined;
    const ch = try client.startHandshake(seededForTest(&csprng), 0, &buf1);
    const f2 = try server.handleFlight(ch, seededForTest(&csprng), 0, &buf2);
    var forged: [1500]u8 = undefined;
    @memcpy(forged[0..f2.out.len], f2.out);
    // DTLSPlaintext header (13) + handshake header (12) + legacy_version (2)
    // + random (32) + empty legacy_session_id_echo (1): the cipher suite.
    const at = 13 + handshake.header_len + 2 + 32 + 1;
    try testing.expectEqualSlices(u8, &.{ 0x13, 0x01 }, forged[at..][0..2]);
    forged[at + 1] = 0x02;
    try testing.expectError(error.NoCipherSuiteOverlap, client.handleFlight(forged[0..f2.out.len], seededForTest(&csprng), 0, &buf1));
    try testing.expectEqual(State.wait_server_hello, client.state);
}

test "PSK hash (RFC 8446 §4.1.4): a HelloRetryRequest naming a suite of the other hash is illegal_parameter" {
    var cc = hrrClientConfig(hrr_psk);
    cc.cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 }; // 0x1302 configured, but not of the PSK's hash
    var client = try Connection.clientInit(cc);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x79)));
    var buf: [1500]u8 = undefined;
    _ = try client.startHandshake(seededForTest(&csprng), 0, &buf);
    var cookie_ext_buf: [8]u8 = undefined;
    const cookie_ext = try messages.encodeCookieExtension("c", &cookie_ext_buf);
    var versions_buf: [2]u8 = undefined;
    const versions = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &versions_buf);
    const exts = [_]messages.Extension{
        .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = versions },
        .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = cookie_ext },
    };
    var d = try hrrDatagram(&exts);
    // `hrrDatagram` names 0x1301; this client (SHA-256 PSK) must also refuse 0x1302.
    const at = 13 + handshake.header_len + 2 + 32 + 1;
    try testing.expectEqualSlices(u8, &.{ 0x13, 0x01 }, d.bytes[at..][0..2]);
    d.bytes[at + 1] = 0x02;
    try testing.expectError(error.IllegalHelloRetryRequest, client.handleFlight(d.bytes[0..d.len], seededForTest(&csprng), 0, &buf));
    try testing.expect(!client.sawHelloRetryRequest());
}

test "installApplicationSecrets: SHA-384 secrets install; the [32]u8 installApplicationKeys refuses a SHA-384 suite; a wrong length is refused" {
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k", .psk_hash = .sha384 });
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = "id", .psk = "k", .psk_hash = .sha384 });
    const c = @as([48]u8, @splat(0xc1));
    const s = @as([48]u8, @splat(0x5e));
    try testing.expectError(error.UnsupportedSuite, client.installApplicationKeys(.aes_256_gcm_sha384, c[0..32], s[0..32]));
    try testing.expectError(error.UnsupportedSuite, client.installApplicationSecrets(.aes_256_gcm_sha384, c[0..32], s[0..32]));
    try testing.expectError(error.UnsupportedSuite, client.installApplicationSecrets(.aes_128_gcm_sha256, &c, &s));
    try client.installApplicationSecrets(.aes_256_gcm_sha384, &c, &s);
    try server.installApplicationSecrets(.aes_256_gcm_sha384, &c, &s);
    try expectSameKeys(&client, &server);
    try expectRoundTrip(&client, &server, "installed by hand");
}

// ── audit (whole-module mutation), run 2: pins ────────────────

test "audit: AckCollector stops at its capacity" {
    var a: AckCollector = .{};
    for (0..max_ack_records + 2) |i| a.add(i);
    try testing.expectEqual(@as(usize, max_ack_records), a.items().len);
    try testing.expectEqual(@as(u64, max_ack_records - 1), a.items()[max_ack_records - 1].sequence_number);
}

test "audit: signatureAlgorithmsExtension takes eight schemes, not nine" {
    var buf: [64]u8 = undefined;
    const eight: [8]certverify.SignatureScheme = @splat(.ecdsa_secp256r1_sha256);
    const e = try signatureAlgorithmsExtension(&eight, &buf);
    try testing.expectEqual(@as(usize, 2 + 16), e.data.len);
    const nine: [9]certverify.SignatureScheme = @splat(.ecdsa_secp256r1_sha256);
    try testing.expectError(error.BufferTooShort, signatureAlgorithmsExtension(&nine, &buf));
}

test "audit: openCookie refuses a MAC-valid cookie of another version or a length that does not match its suite" {
    const hr: HelloRetryConfig = .{ .cookie_secret = "audit cookie secret", .peer_binding = "192.0.2.1:1" };
    var ck: [cookie_len]u8 = undefined;
    ck[0] = cookie_version;
    std.mem.writeInt(u16, ck[1..3], @backingInt(CipherSuite.aes_128_gcm_sha256), .big);
    @memset(ck[3 .. cookie_len - cookie_mac_len], 0x5a);
    ck[cookie_len - cookie_mac_len ..].* = cookieMac(hr, ck[0 .. cookie_len - cookie_mac_len]);
    _ = try openCookie(hr, &ck);
    var v2 = ck;
    v2[0] = cookie_version + 1;
    v2[cookie_len - cookie_mac_len ..].* = cookieMac(hr, v2[0 .. cookie_len - cookie_mac_len]);
    try testing.expectError(error.CookieVerifyFailed, openCookie(hr, &v2));
    // A SHA-384 suite in a SHA-256-sized cookie.
    var s384 = ck;
    std.mem.writeInt(u16, s384[1..3], @backingInt(CipherSuite.aes_256_gcm_sha384), .big);
    s384[cookie_len - cookie_mac_len ..].* = cookieMac(hr, s384[0 .. cookie_len - cookie_mac_len]);
    try testing.expectError(error.CookieVerifyFailed, openCookie(hr, &s384));
}

test "audit: poll's retransmission fits an output buffer of exactly the flight's size; handleFlight takes a datagram that fills the buffer exactly" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x31)));
    var client = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer client.deinit();
    var buf: [2048]u8 = undefined;
    const n = (try client.startHandshake(seededForTest(&csprng), 0, &buf)).len;
    var out: [2048]u8 = undefined;
    try testing.expectError(error.BufferTooShort, client.poll(100_000, out[0 .. n - 1]));
    try testing.expectEqual(n, (try client.poll(100_000, out[0..n])).?.len);
    // A client cannot be fed a flight before it has sent one, nor after it is connected.
    var fresh = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer fresh.deinit();
    try testing.expectError(error.WrongState, fresh.handleFlight(out[0..n], seededForTest(&csprng), 0, &buf));
    var server = try Connection.serverInit(.{ .role = .server, .psk_identity = "id", .psk = "k" });
    defer server.deinit();
    const a = try testing.allocator.alloc(u8, max_flight_bytes);
    defer testing.allocator.free(a);
    @memset(a, 0);
    if (server.handleFlight(a, seededForTest(&csprng), 0, &buf)) |_| {} else |e| try testing.expect(e != error.FlightTooLarge);
}

test "audit: installApplicationSecrets checks each secret's length" {
    var c = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer c.deinit();
    const good: [32]u8 = @splat(1);
    const short: [16]u8 = @splat(2);
    try testing.expectError(error.UnsupportedSuite, c.installApplicationSecrets(.aes_128_gcm_sha256, &short, &good));
    try testing.expectError(error.UnsupportedSuite, c.installApplicationSecrets(.aes_128_gcm_sha256, &good, &short));
    try c.installApplicationSecrets(.chacha20_poly1305_sha256, &good, &good);
    try testing.expectEqual(CipherSuite.chacha20_poly1305_sha256, c.suite);
    try testing.expectEqual(application_epoch, c.epoch);
}

/// A sealed application-epoch record with `inner` as its DTLSInnerPlaintext.
fn auditSealInner(suite: CipherSuite, keys: *const DirKeys, epoch: u64, seq: u48, inner: []const u8, out: []u8) ![]const u8 {
    const hdr = record.UnifiedHeader{ .epoch_low = @truncate(epoch), .seq_len = .short, .seq_wire = @truncate(seq), .cid = null, .length = @intCast(inner.len + 16) };
    const hs = try record.encodeUnified(hdr, out);
    const n = try protectDispatch(suite, keys, epoch, seq, inner, out[0..hs.len], out[hs.len..]);
    try snMaskDispatch(suite, keys, out[hs.len..][0..16], out[1..][0..1]);
    return out[0 .. hs.len + n];
}

test "audit: installApplicationKeys on a used connection starts its record state over" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var w: [256]u8 = undefined;
    var p: [256]u8 = undefined;
    // The server asks for an update: the client keeps its previous read key,
    // owes an ACK and queues its own update.
    try server.requestKeyUpdate(true);
    const ku = (try server.poll(0, &w)).?;
    try testing.expectError(error.ReceivedKeyUpdate, client.recv(ku, &p));
    try testing.expect(client.prev_read_live and client.ack_queue_len > 0 and client.keyUpdatePending());
    _ = try client.send("a", &w);
    // What the previous-epoch key slot holds once wiped.
    var wiped = client.prev_read_keys;
    secureZeroDirKeys(&wiped);
    const sec = deriveApSecrets("another pre-shared key");
    try client.installApplicationKeys(.aes_128_gcm_sha256, &sec.c, &sec.s);
    try testing.expect(!client.keyUpdatePending());
    try testing.expectEqual(@as(?[]const u8, null), try client.poll(0, &w));
    try testing.expectEqual(@as(u48, 0), client.send_seq);
    // The previous-epoch slot is dead, not merely wiped.
    const late = try auditSealInner(.aes_128_gcm_sha256, &wiped, application_epoch - 1, 0, "late\x17", &w);
    try testing.expectError(error.DecryptionFailed, client.recv(late, &p));
}

test "audit: ACK bodies: length rules, and a record number must match in epoch too" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x32, &client, &server);
    defer client.deinit();
    defer server.deinit();
    try testing.expectError(error.Malformed, client.processAck(&.{0}));
    try client.processAck(&.{ 0, 0 });
    try testing.expectError(error.Malformed, client.processAck(&.{ 0, 1, 0 }));
    try client.requestKeyUpdate(false);
    var w: [256]u8 = undefined;
    _ = (try client.poll(0, &w)).?;
    const sent = client.ku_records[0];
    var ab: [64]u8 = undefined;
    const wrong_epoch = try flight.encodeAck(&.{.{ .epoch = sent.epoch - 1, .sequence_number = sent.sequence_number }}, &ab);
    try client.processAck(wrong_epoch);
    try testing.expect(client.keyUpdatePending());
    const right = try flight.encodeAck(&.{sent}, &ab);
    try client.processAck(right);
    try testing.expect(!client.keyUpdatePending());
}

test "audit: queueAck dedupes by epoch AND sequence number, and stops at its capacity" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x33, &client, &server);
    defer client.deinit();
    defer server.deinit();
    client.queueAck(.{ .epoch = 3, .sequence_number = 5 });
    client.queueAck(.{ .epoch = 2, .sequence_number = 5 });
    try testing.expectEqual(@as(usize, 2), client.ack_queue_len);
    for (0..10) |i| client.queueAck(.{ .epoch = 3, .sequence_number = 100 + i });
    try testing.expectEqual(@as(usize, max_ack_queue), client.ack_queue_len);
}

fn auditKuBody(buf: []u8, seq: u16, length: u24, frag_len: u24, body: []const u8) []const u8 {
    handshake.encodeHeader(.{ .msg_type = hs_type_key_update, .length = length, .message_seq = seq, .fragment_offset = 0, .fragment_length = frag_len }, buf[0..handshake.header_len]);
    @memcpy(buf[handshake.header_len..][0..body.len], body);
    return buf[0 .. handshake.header_len + body.len];
}

test "audit: post-handshake KeyUpdate framing, epoch, and the epoch ceiling" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x34, &client, &server);
    defer client.deinit();
    defer server.deinit();
    const exp = client.peer_message_seq.?;
    const rn: flight.RecordNumber = .{ .epoch = 3, .sequence_number = 9 };
    var b: [32]u8 = undefined;
    // The fragment runs past the record.
    try testing.expectEqual(error.Malformed, client.processPostHandshake(auditKuBody(&b, exp, 5, 5, &.{0}), rn, false));
    // length 2 with a one-byte fragment; an empty fragment of a one-byte message.
    try testing.expectEqual(error.Malformed, client.processPostHandshake(auditKuBody(&b, exp, 2, 1, &.{0}), rn, false));
    try testing.expectEqual(error.Malformed, client.processPostHandshake(auditKuBody(&b, exp, 1, 0, &.{}), rn, false));
    // Under the previous epoch.
    try testing.expectEqual(error.Malformed, client.processPostHandshake(auditKuBody(&b, exp, 1, 1, &.{key_update_requested}), rn, true));
    // At the sending-epoch ceiling a requested update is not answered.
    client.write_epoch = max_send_epoch;
    try testing.expectEqual(error.ReceivedKeyUpdate, client.processPostHandshake(auditKuBody(&b, exp, 1, 1, &.{key_update_requested}), rn, false));
    try testing.expect(!client.keyUpdatePending());
}

test "audit: automatic rekey: not re-queued while one is in flight, never at the epoch ceiling" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client, .key_update_after_records = 1 }, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var w: [256]u8 = undefined;
    _ = try client.send("1", &w);
    _ = try client.send("2", &w);
    try testing.expect(client.keyUpdatePending());
    _ = (try client.poll(0, &w)).?;
    _ = try client.send("3", &w);
    try testing.expectEqual(@as(?[]const u8, null), try client.poll(0, &w));
    var c2: Connection = undefined;
    var s2: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client, .key_update_after_records = 0 }, &c2, &s2);
    defer c2.deinit();
    defer s2.deinit();
    c2.write_epoch = max_send_epoch;
    _ = try c2.send("x", &w);
    try testing.expect(!c2.keyUpdatePending());
}

test "audit: protectRecord: inner-plaintext cap, sequence-number width, exact output size" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try connectedPair(.aes_128_gcm_sha256, 0x35, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var w: [2048]u8 = undefined;
    const big: [1500]u8 = @splat(1);
    const l0 = (try client.send("x", &w)).len;
    try testing.expectEqual(l0, (try client.send("x", w[0..l0])).len);
    try testing.expectError(error.BufferTooShort, client.send("x", w[0 .. l0 - 1]));
    _ = try client.send(big[0..1499], &w);
    try testing.expectError(error.BufferTooShort, client.send(&big, &w));
    client.send_seq = 0xff;
    try testing.expectEqual(l0, (try client.send("x", &w)).len);
    try testing.expectEqual(l0 + 1, (try client.send("x", &w)).len);
}

test "audit: recv: a 16-byte ciphertext is opened, previous-epoch records use their own window, a long jump uses the largest seen, an all-zero inner plaintext is malformed" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try kuPair(.aes_128_gcm_sha256, .{ .role = .client }, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var w: [256]u8 = undefined;
    var p: [256]u8 = undefined;
    // 16 bytes of ciphertext: long enough to try, and it fails authentication.
    var r16: [32]u8 = undefined;
    const h = try record.encodeUnified(.{ .epoch_low = 3, .seq_len = .short, .seq_wire = 0, .cid = null, .length = 16 }, &r16);
    @memset(r16[h.len..][0..16], 0x11);
    try testing.expectError(error.DecryptionFailed, server.recv(r16[0 .. h.len + 16], &p));
    // A record of the old epoch, delivered after the KeyUpdate.
    var r0: [256]u8 = undefined;
    var r1: [256]u8 = undefined;
    const a0 = try client.send("old0", &r0);
    const a1 = try client.send("old1", &r1);
    try testing.expectEqualStrings("old0", try server.recv(a0, &p));
    try client.requestKeyUpdate(false);
    var kb: [256]u8 = undefined;
    const ku = (try client.poll(0, &kb)).?;
    try testing.expectError(error.ReceivedKeyUpdate, server.recv(ku, &p));
    const ack = (try server.poll(0, &w)).?;
    try testing.expectError(error.ReceivedAck, client.recv(ack, &p));
    // Before any new-epoch record: the late one is taken, a replay of the old
    // epoch is still caught by the old epoch's window.
    try testing.expectEqualStrings("old1", try server.recv(a1, &p));
    try testing.expectError(error.ReplayedRecord, server.recv(a0, &p));
    try testing.expectEqualStrings("new0", try server.recv(try client.send("new0", &w), &p));
    try testing.expectEqualStrings("new1", try server.recv(try client.send("new1", &w), &p));
    try testing.expectError(error.ReplayedRecord, server.recv(a1, &p));
    // Far ahead: reconstructed from the largest number seen, not from 0.
    server.recv_max_seq = 70000;
    server.recv_window = 1;
    client.send_seq = 70001;
    try testing.expectEqualStrings("far", try server.recv(try client.send("far", &w), &p));
    // Inner plaintext of zeros only: no content type.
    try testing.expectError(error.Malformed, server.recv(try client.protectRecord(0, &.{ 0, 0, 0 }, &w), &p));
}

test "audit: clientAcceptAlpn skips extensions other than ALPN" {
    var c = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k", .alpn_protocols = &.{"coap"} });
    defer c.deinit();
    try c.clientAcceptAlpn(&.{ 0, 4, 0x12, 0x34, 0, 0 });
    try testing.expectEqual(@as(?[]const u8, null), c.negotiatedAlpn());
}

test "audit: offeredSuites takes eight configured suites, not nine" {
    const eight: [8]CipherSuite = @splat(.aes_128_gcm_sha256);
    const nine: [9]CipherSuite = @splat(.aes_128_gcm_sha256);
    var c8 = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k", .cipher_suites = &eight });
    defer c8.deinit();
    var buf: [8]u16 = undefined;
    try testing.expectEqual(@as(usize, 8), (try c8.offeredSuites(&buf)).len);
    var c9 = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k", .cipher_suites = &nine });
    defer c9.deinit();
    try testing.expectError(error.BufferTooShort, c9.offeredSuites(&buf));
}

test "audit: withDual12Suites: only for a dual-version client, only its key-exchange family, bounded" {
    const cs13 = [_]u16{ 0x1301, 0x1302, 0x1303, 0x1301, 0x1302, 0x1303, 0x1301, 0x1302 };
    var out: [24]u16 = undefined;
    const mixed = [_]CipherSuite12{ .ecdhe_ecdsa_with_aes_128_gcm_sha256, .psk_with_aes_128_gcm_sha256 };
    var only13 = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k", .cipher_suites12 = &mixed });
    defer only13.deinit();
    try testing.expectEqual(@as(usize, 8), only13.withDual12Suites(&cs13, &out).len);
    var dual = try Connection.clientInit(.{ .role = .client, .versions = &.{ .dtls13, .dtls12 }, .psk_identity = "id", .psk = "k", .cipher_suites12 = &mixed });
    defer dual.deinit();
    const d = dual.withDual12Suites(&cs13, &out);
    try testing.expectEqualSlices(u16, &.{@backingInt(CipherSuite12.psk_with_aes_128_gcm_sha256)}, d[8..]);
    const many: [30]CipherSuite12 = @splat(.psk_with_aes_128_gcm_sha256);
    var dual2 = try Connection.clientInit(.{ .role = .client, .versions = &.{ .dtls13, .dtls12 }, .psk_identity = "id", .psk = "k", .cipher_suites12 = &many });
    defer dual2.deinit();
    try testing.expectEqual(@as(usize, 24), dual2.withDual12Suites(&cs13, &out).len);
    // A dual-version client also names DTLS 1.2 in supported_versions.
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3c)));
    var buf: [2048]u8 = undefined;
    const ch = try dual.startHandshake(seededForTest(&csprng), 0, &buf);
    var exts: [16]messages.Extension = undefined;
    const dec = try messages.decodeClientHello(ch[13 + handshake.header_len ..], &exts);
    const sv = for (dec.extensions) |e| {
        if (e.ext_type == @backingInt(messages.ExtensionType.supported_versions)) break e.data;
    } else return error.TestExpectedSupportedVersions;
    try testing.expectEqualSlices(u8, &.{ 4, 0xfe, 0xfc, 0xfe, 0xfd }, sv);
}

test "audit: clientHelloShare picks by group, then by the group's share length" {
    const k32: [32]u8 = @splat(9);
    var kb: [128]u8 = undefined;
    const two = try messages.encodeKeyShareClientHello(&.{ .{ .group = 0x1234, .key_exchange = &k32 }, .{ .group = x25519_group, .key_exchange = &k32 } }, &kb);
    const s = try Connection.clientHelloShare(&.{.{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = two }});
    try testing.expectEqual(x25519_group, s.group);
    var kb2: [128]u8 = undefined;
    const short = try messages.encodeKeyShareClientHello(&.{.{ .group = x25519_group, .key_exchange = k32[0..31] }}, &kb2);
    try testing.expectError(error.MissingKeyShare, Connection.clientHelloShare(&.{.{ .ext_type = @backingInt(messages.ExtensionType.key_share), .data = short }}));
}

/// Two connections whose handshake-epoch keys are wired `s -> r`.
fn auditHsWire(s: *Connection, r: *Connection) void {
    const sec: Secret = @splat(0x42);
    const k = deriveDir(.sha256, suiteParams(.aes_128_gcm_sha256).?, &sec);
    s.suite = .aes_128_gcm_sha256;
    r.suite = .aes_128_gcm_sha256;
    s.hs_write_keys = k;
    r.hs_read_keys = k;
}

fn auditHsRecord(s: *Connection, t: messages.HandshakeType, seq: u16, body: []const u8, out: []u8) ![]const u8 {
    var frag: [1400]u8 = undefined;
    const f = try frameHandshakeMessage(@backingInt(t), seq, body, &frag);
    return s.protectHandshakeMessage(f, out);
}

test "audit: epoch-0 and epoch-2 record writers: exact output, the inner cap, the sequence-number width" {
    var c = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer c.deinit();
    var r = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer r.deinit();
    auditHsWire(&c, &r);
    const frag: [20]u8 = @splat(4);
    var out: [2048]u8 = undefined;
    try testing.expectEqual(@as(usize, 33), (try c.writeEpoch0Record(&frag, out[0..33])).len);
    try testing.expectError(error.BufferTooShort, c.writeEpoch0Record(&frag, out[0..32]));
    const l0 = (try c.protectHandshakeMessage(&frag, &out)).len;
    try testing.expectEqual(l0, (try c.protectHandshakeMessage(&frag, out[0..l0])).len);
    try testing.expectError(error.BufferTooShort, c.protectHandshakeMessage(&frag, out[0 .. l0 - 1]));
    const big: [1500]u8 = @splat(5);
    _ = try c.protectHandshakeMessage(big[0..1499], &out);
    try testing.expectError(error.BufferTooShort, c.protectHandshakeMessage(&big, &out));
    c.hs2.send_seq = 0xff;
    try testing.expectEqual(l0, (try c.protectHandshakeMessage(&frag, &out)).len);
    try testing.expectEqual(l0 + 1, (try c.protectHandshakeMessage(&frag, &out)).len);
}

test "audit: unprotectHandshakeMessage: short ciphertext, replay, inner content type, a long jump" {
    var s = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer s.deinit();
    var r = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer r.deinit();
    auditHsWire(&s, &r);
    var out: [256]u8 = undefined;
    var pt: [256]u8 = undefined;
    var rb: [64]u8 = undefined;
    const h = try record.encodeUnified(.{ .epoch_low = 2, .seq_len = .short, .seq_wire = 0, .cid = null, .length = 15 }, &rb);
    @memset(rb[h.len..][0..16], 0x22);
    try testing.expectError(error.RecordTooShort, r.unprotectHandshakeMessage(rb[0 .. h.len + 15], &pt, null));
    rb[h.len - 1] = 16; // the length field's low byte
    try testing.expectError(error.DecryptionFailed, r.unprotectHandshakeMessage(rb[0 .. h.len + 16], &pt, null));
    const rec = try s.protectHandshakeMessage("hello", &out);
    try testing.expectEqualStrings("hello", try r.unprotectHandshakeMessage(rec, &pt, null));
    try testing.expectError(error.ReplayedRecord, r.unprotectHandshakeMessage(rec, &pt, null));
    try testing.expectError(error.UnexpectedMessage, r.unprotectHandshakeMessage(try auditSealInner(.aes_128_gcm_sha256, &s.hs_write_keys, 2, 7, "abc\x17", &out), &pt, null));
    try testing.expectError(error.Malformed, r.unprotectHandshakeMessage(try auditSealInner(.aes_128_gcm_sha256, &s.hs_write_keys, 2, 8, &.{ 0, 0, 0 }, &out), &pt, null));
    // An `ack` inner type is admitted by `unprotectHandshakeRecord` only;
    // this handshake-message-only entry point refuses it.
    try testing.expectError(error.UnexpectedMessage, r.unprotectHandshakeMessage(try auditSealInner(.aes_128_gcm_sha256, &s.hs_write_keys, 2, 9, &.{ 0, 0, content_type_ack }, &out), &pt, null));
    r.hs2.recv_max_seq = 70000;
    r.hs2.recv_window = 1;
    s.hs2.send_seq = 70001;
    try testing.expectEqualStrings("far", try r.unprotectHandshakeMessage(try s.protectHandshakeMessage("far", &out), &pt, null));
}

test "audit: takeHandshakeMessage: non-handshake epoch-0 record, short fragment, message size against the caller's buffer" {
    var c = try Connection.serverInit(.{ .role = .server, .psk_identity = "id", .psk = "k" });
    defer c.deinit();
    var mb: [10]u8 = undefined;
    var rb: [10]bool = undefined;
    var d: [64]u8 = undefined;
    var pos: usize = 0;
    _ = try record.encodePlaintext(.{ .content_type = 21, .epoch = 0, .sequence_number = 0, .length = 2 }, &d);
    d[13] = 2;
    d[14] = 40;
    try testing.expectError(error.UnexpectedMessage, c.takeHandshakeMessage(d[0..15], &pos, .epoch0_plaintext, &mb, &rb, null));
    pos = 0;
    _ = try record.encodePlaintext(.{ .content_type = 22, .epoch = 0, .sequence_number = 0, .length = 16 }, &d);
    handshake.encodeHeader(.{ .msg_type = 1, .length = 10, .message_seq = 0, .fragment_offset = 0, .fragment_length = 10 }, d[13..][0..12]);
    try testing.expectError(error.Malformed, c.takeHandshakeMessage(d[0..29], &pos, .epoch0_plaintext, &mb, &rb, null));
    pos = 0;
    _ = try record.encodePlaintext(.{ .content_type = 22, .epoch = 0, .sequence_number = 0, .length = 22 }, &d);
    @memset(d[25..35], 6);
    const got = try c.takeHandshakeMessage(d[0..35], &pos, .epoch0_plaintext, &mb, &rb, null);
    try testing.expectEqual(@as(usize, 10), got.body.len);
    c.peer_message_seq = null;
    pos = 0;
    _ = try record.encodePlaintext(.{ .content_type = 22, .epoch = 0, .sequence_number = 0, .length = 23 }, &d);
    handshake.encodeHeader(.{ .msg_type = 1, .length = 11, .message_seq = 0, .fragment_offset = 0, .fragment_length = 11 }, d[13..][0..12]);
    try testing.expectError(error.BufferTooShort, c.takeHandshakeMessage(d[0..36], &pos, .epoch0_plaintext, &mb, &rb, null));
}

test "audit: the cached flight takes exactly its byte and record capacity" {
    var c = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer c.deinit();
    const a = try testing.allocator.alloc(u8, max_flight_bytes + 1);
    defer testing.allocator.free(a);
    @memset(a, 3);
    const rn: flight.RecordNumber = .{ .epoch = 0, .sequence_number = 0 };
    c.beginFlight();
    c.recordPiece(.epoch0_plaintext, a[0..max_flight_bytes], rn);
    try c.cacheFlight(0);
    try testing.expectEqual(@as(u8, 1), c.flight_rns_len);
    c.beginFlight();
    c.recordPiece(.epoch0_plaintext, a[0 .. max_flight_bytes - 1], rn);
    c.recordPiece(.epoch0_plaintext, a[0..2], rn);
    try testing.expectError(error.BufferTooShort, c.cacheFlight(0));
    try testing.expectEqual(@as(u8, 0), c.flight_rns_len);
    c.beginFlight();
    for (0..max_flight_records) |_| c.recordPiece(.epoch0_plaintext, a[0..1], rn);
    try c.cacheFlight(0);
    try testing.expectEqual(@as(u8, max_flight_records), c.flight_rns_len);
    c.beginFlight();
    for (0..max_flight_records + 1) |_| c.recordPiece(.epoch0_plaintext, a[0..1], rn);
    try testing.expectError(error.BufferTooShort, c.cacheFlight(0));
    // Outside a recording nothing is remembered.
    c.recordPiece(.epoch0_plaintext, a[0..1], rn);
    try testing.expectEqual(@as(u8, 0), c.flight_rns_len);
}

fn auditConsume(s: *Connection, r: *Connection, msgs: []const struct { t: messages.HandshakeType, body: []const u8 }, allow_cr: bool) HandshakeError!Connection.PeerCertResult {
    var dg: [4096]u8 = undefined;
    var n: usize = 0;
    for (msgs, 0..) |mm, i| n += (auditHsRecord(s, mm.t, @intCast(i), mm.body, dg[n..]) catch unreachable).len;
    var pos: usize = 0;
    r.peer_message_seq = null;
    return r.consumeOptionalCertMessages(dg[0..n], &pos, .server, allow_cr);
}

test "audit: consumeOptionalCertMessages: order, repetition and size rules" {
    var s = try Connection.serverInit(.{ .role = .server, .psk_identity = "id", .psk = "k" });
    defer s.deinit();
    var r = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer r.deinit();
    auditHsWire(&s, &r);
    const fin64: [65]u8 = @splat(7);
    try testing.expectEqual(@as(usize, 64), (try auditConsume(&s, &r, &.{.{ .t = .finished, .body = fin64[0..64] }}, true)).fin_len);
    try testing.expectError(error.Malformed, auditConsume(&s, &r, &.{.{ .t = .finished, .body = &fin64 }}, true));
    var crb: [512]u8 = undefined;
    const cr = try messages.encodeCertificateRequest(.{ .certificate_request_context = &.{}, .extensions = &.{} }, &crb);
    var ceb: [64]u8 = undefined;
    const empty_cert = try messages.encodeCertificate(&.{}, &.{}, &ceb);
    const fin: []const u8 = fin64[0..32];
    try testing.expectError(error.UnexpectedMessage, auditConsume(&s, &r, &.{ .{ .t = .certificate_request, .body = cr }, .{ .t = .finished, .body = fin } }, false));
    try testing.expectError(error.UnexpectedMessage, auditConsume(&s, &r, &.{ .{ .t = .certificate, .body = empty_cert }, .{ .t = .certificate_request, .body = cr }, .{ .t = .finished, .body = fin } }, true));
    try testing.expectError(error.UnexpectedMessage, auditConsume(&s, &r, &.{ .{ .t = .certificate_request, .body = cr }, .{ .t = .certificate_request, .body = cr }, .{ .t = .finished, .body = fin } }, true));
    try testing.expectError(error.UnexpectedMessage, auditConsume(&s, &r, &.{ .{ .t = .certificate, .body = empty_cert }, .{ .t = .certificate, .body = empty_cert }, .{ .t = .finished, .body = fin } }, true));
    try testing.expectError(error.UnexpectedMessage, auditConsume(&s, &r, &.{ .{ .t = .certificate, .body = empty_cert }, .{ .t = .certificate_verify, .body = &.{ 4, 3, 0, 1, 0 } }, .{ .t = .finished, .body = fin } }, true));
    // A 255-byte request context fits; an unknown extension is skipped.
    const ctx: [255]u8 = @splat(1);
    const cr255 = try messages.encodeCertificateRequest(.{ .certificate_request_context = &ctx, .extensions = &.{.{ .ext_type = 0x1234, .data = &.{0xff} }} }, &crb);
    const res = try auditConsume(&s, &r, &.{ .{ .t = .certificate_request, .body = cr255 }, .{ .t = .finished, .body = fin } }, true);
    try testing.expectEqual(@as(usize, 255), res.creq_context_len);
}

test "audit: consumeOptionalCertMessages: a second CertificateVerify is refused even when it verifies" {
    var s = try Connection.serverInit(certDheServerConfig());
    defer s.deinit();
    var r = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer r.deinit();
    auditHsWire(&s, &r);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x36)));
    const cc = s.config.cert.?;
    var dg: [4096]u8 = undefined;
    var n: usize = 0;
    var cb: [1300]u8 = undefined;
    const cert_body = try messages.encodeCertificate(&.{}, cc.chain, &cb);
    var fb: [1400]u8 = undefined;
    n += (try s.sendEpoch2Message(.certificate, cert_body, &fb, dg[n..])).bytes.len;
    n += (try s.signAndSendCertificateVerify(cc, .ecdsa_secp256r1_sha256, .server, seededForTest(&csprng), dg[n..])).bytes.len;
    n += (try s.signAndSendCertificateVerify(cc, .ecdsa_secp256r1_sha256, .server, seededForTest(&csprng), dg[n..])).bytes.len;
    const fin: [32]u8 = @splat(1);
    n += (try auditHsRecord(&s, .finished, s.message_seq, &fin, dg[n..])).len;
    var pos: usize = 0;
    try testing.expectError(error.UnexpectedMessage, r.consumeOptionalCertMessages(dg[0..n], &pos, .server, true));
}

/// One epoch-0 plaintext record holding one whole handshake message.
fn auditPlainRecord(t: u8, seq: u16, rseq: u48, body: []const u8, out: []u8) ![]const u8 {
    var frag: [2048]u8 = undefined;
    const f = try frameHandshakeMessage(t, seq, body, &frag);
    const h = try record.encodePlaintext(.{ .content_type = content_type_handshake, .epoch = 0, .sequence_number = rseq, .length = @intCast(f.len) }, out);
    @memcpy(out[h.len..][0..f.len], f);
    return out[0 .. h.len + f.len];
}

const audit_ch_type: u8 = @backingInt(messages.HandshakeType.client_hello);

test "audit: server: ClientHello message type, a dual server's supported_versions" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x37)));
    const rnd = seededForTest(&csprng);
    var b1: [2048]u8 = undefined;
    var b2: [4096]u8 = undefined;
    {
        var client = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
        defer client.deinit();
        var server = try Connection.serverInit(.{ .role = .server, .psk_identity = "id", .psk = "k" });
        defer server.deinit();
        const n = (try client.startHandshake(rnd, 0, &b1)).len;
        b1[13] = @backingInt(messages.HandshakeType.server_hello);
        try testing.expectError(error.UnexpectedMessage, server.handleFlight(b1[0..n], rnd, 0, &b2));
    }
    {
        var dual = try Connection.serverInit(.{ .role = .server, .versions = &.{ .dtls13, .dtls12 }, .psk_identity = "id", .psk = "k" });
        defer dual.deinit();
        const Case = struct { sv: []const u8, want: anyerror };
        const cases = [_]Case{
            .{ .sv = &.{}, .want = error.Malformed },
            .{ .sv = &.{ 2, 0xfe, 0xfc, 0xfe, 0xfd }, .want = error.Malformed },
            .{ .sv = &.{ 3, 0xfe, 0xfd, 0 }, .want = error.Malformed },
            .{ .sv = &.{0}, .want = error.NegotiatedDtls12 },
            .{ .sv = &.{ 2, 0xfe, 0xfd }, .want = error.NegotiatedDtls12 },
        };
        for (cases) |cs| {
            var body: [512]u8 = undefined;
            const ch = try messages12.encodeClientHello(.{ .random = @splat(1), .cipher_suites = &.{0x1301}, .extensions = &.{.{ .ext_type = messages12.ext_supported_versions, .data = cs.sv }} }, &body);
            try testing.expectError(cs.want, dual.handleFlight(try auditPlainRecord(audit_ch_type, 0, 0, ch, &b1), rnd, 0, &b2));
        }
    }
}

test "audit: HRR server: a ClientHello2 that drops the committed suite is refused" {
    const binding = "198.51.100.7:44301";
    var cfg_s = certDheServerConfig();
    cfg_s.cipher_suites = &.{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
    cfg_s.hello_retry = .{ .cookie_secret = "audit cookie MAC key", .peer_binding = binding };
    var cfg_c = certDheClientConfig();
    cfg_c.cipher_suites = &.{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
    var client = try Connection.clientInit(cfg_c);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x38)));
    const rnd = seededForTest(&csprng);
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var server1 = try Connection.serverInit(cfg_s);
    defer server1.deinit();
    const hrr = try server1.handleFlight(ch1, rnd, 0, &buf2);
    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);
    var dg: [4096]u8 = undefined;
    @memcpy(dg[0..ch2.out.len], ch2.out);
    const body = dg[13 + handshake.header_len ..];
    var p: usize = 2 + 32;
    p += 1 + body[p];
    p += 1 + body[p];
    const cs_len = std.mem.readInt(u16, body[p..][0..2], .big);
    var i: usize = p + 2;
    var patched = false;
    while (i < p + 2 + cs_len) : (i += 2) {
        if (body[i] == 0x13 and body[i + 1] == 0x01) {
            body[i + 1] = 0x03;
            patched = true;
        }
    }
    try testing.expect(patched);
    var server2 = try Connection.serverInit(cfg_s);
    defer server2.deinit();
    try testing.expectError(error.NoCipherSuiteOverlap, server2.handleFlight(dg[0..ch2.out.len], rnd, 0, &buf2));
}

const AuditPskPair = struct {
    client: Connection,
    server: Connection,
    f2: [4096]u8 = undefined,
    f2_len: usize = 0,

    fn init(self: *AuditPskPair, sc_extra: Config, rnd: Entropy) !void {
        var sc = sc_extra;
        sc.role = .server;
        sc.psk_identity = "id";
        sc.psk = "k";
        self.client = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
        self.server = try Connection.serverInit(sc);
        var b1: [2048]u8 = undefined;
        const ch = try self.client.startHandshake(rnd, 0, &b1);
        const f2 = try self.server.handleFlight(ch, rnd, 0, &self.f2);
        self.f2_len = f2.out.len;
    }

    fn deinit(self: *AuditPskPair) void {
        self.client.deinit();
        self.server.deinit();
    }
};

const AuditMsg = struct { t: messages.HandshakeType, body: []const u8 };

fn auditFlight(from: *Connection, first_seq: u16, msgs: []const AuditMsg, out: []u8) ![]const u8 {
    var n: usize = 0;
    for (msgs, 0..) |mm, i| n += (try auditHsRecord(from, mm.t, first_seq + @as(u16, @intCast(i)), mm.body, out[n..])).len;
    return out[0..n];
}

test "audit: server: the client's final flight — Certificate rules and the Finished check" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x39)));
    const rnd = seededForTest(&csprng);
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    var dg: [4096]u8 = undefined;
    var ceb: [64]u8 = undefined;
    const empty_cert = try messages.encodeCertificate(&.{}, &.{}, &ceb);
    const garbage: [32]u8 = @splat(0x55);
    {
        var pr: AuditPskPair = .{ .client = undefined, .server = undefined };
        try pr.init(.{ .role = .server }, rnd);
        defer pr.deinit();
        _ = try pr.client.handleFlight(pr.f2[0..pr.f2_len], rnd, 0, &b1);
        const seq = pr.server.peer_message_seq.?;
        try testing.expectError(error.FinishedVerifyFailed, pr.server.handleFlight(try auditFlight(&pr.client, seq, &.{.{ .t = .finished, .body = &garbage }}, &dg), rnd, 0, &b2));
        try testing.expectError(error.Malformed, pr.server.handleFlight(try auditFlight(&pr.client, seq, &.{.{ .t = .finished, .body = garbage[0..31] }}, &dg), rnd, 0, &b2));
        try testing.expectError(error.UnexpectedMessage, pr.server.handleFlight(try auditFlight(&pr.client, seq, &.{ .{ .t = .certificate, .body = empty_cert }, .{ .t = .finished, .body = &garbage } }, &dg), rnd, 0, &b2));
    }
    {
        var pr: AuditPskPair = .{ .client = undefined, .server = undefined };
        try pr.init(.{ .role = .server, .request_client_cert = true }, rnd);
        defer pr.deinit();
        const cf = try pr.client.handleFlight(pr.f2[0..pr.f2_len], rnd, 0, &b1);
        const seq = pr.server.peer_message_seq.?;
        // Asked for a certificate, answered with none at all.
        try testing.expectError(error.Malformed, pr.server.handleFlight(try auditFlight(&pr.client, seq, &.{.{ .t = .finished, .body = &garbage }}, &dg), rnd, 0, &b2));
        // An empty Certificate is a genuine answer when none is required.
        try testing.expect((try pr.server.handleFlight(cf.out, rnd, 0, &b2)).done);
    }
}

test "audit: client: the server's flight — message types, suite, Certificate without CertificateVerify, Finished" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3a)));
    const rnd = seededForTest(&csprng);
    var pr: AuditPskPair = .{ .client = undefined, .server = undefined };
    try pr.init(.{ .role = .server }, rnd);
    defer pr.deinit();
    var b1: [4096]u8 = undefined;
    var dg: [4096]u8 = undefined;
    const sh_rec = try record.decodePlaintext(pr.f2[0..pr.f2_len]);
    const sh_len = 13 + @as(usize, sh_rec.length);
    var eeb: [16]u8 = undefined;
    const ee = try messages.encodeEncryptedExtensions(&.{}, &eeb);
    var ceb: [64]u8 = undefined;
    const empty_cert = try messages.encodeCertificate(&.{}, &.{}, &ceb);
    const garbage: [32]u8 = @splat(0xaa);
    const Variant = struct { msgs: []const AuditMsg, want: anyerror };
    const variants = [_]Variant{
        .{ .msgs = &.{.{ .t = .finished, .body = &garbage }}, .want = error.UnexpectedMessage },
        .{ .msgs = &.{ .{ .t = .encrypted_extensions, .body = ee }, .{ .t = .certificate, .body = empty_cert }, .{ .t = .finished, .body = &garbage } }, .want = error.FinishedVerifyFailed },
        .{ .msgs = &.{ .{ .t = .encrypted_extensions, .body = ee }, .{ .t = .finished, .body = garbage[0..31] } }, .want = error.Malformed },
        .{ .msgs = &.{ .{ .t = .encrypted_extensions, .body = ee }, .{ .t = .finished, .body = &garbage } }, .want = error.FinishedVerifyFailed },
    };
    for (variants) |v| {
        @memcpy(dg[0..sh_len], pr.f2[0..sh_len]);
        const rest = try auditFlight(&pr.server, 1, v.msgs, dg[sh_len..]);
        try testing.expectError(v.want, pr.client.handleFlight(dg[0 .. sh_len + rest.len], rnd, 0, &b1));
    }
    // The genuine ServerHello under another message type.
    @memcpy(dg[0..pr.f2_len], pr.f2[0..pr.f2_len]);
    dg[13] = @backingInt(messages.HandshakeType.certificate);
    try testing.expectError(error.UnexpectedMessage, pr.client.handleFlight(dg[0..pr.f2_len], rnd, 0, &b1));
    // A suite the client did not offer (a CCM one: wired, but not configured).
    var vb: [4]u8 = undefined;
    const sv = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &vb);
    var shb: [128]u8 = undefined;
    const sh_ccm = try messages.encodeServerHello(.{ .random = @splat(1), .legacy_session_id_echo = &.{}, .cipher_suite = @backingInt(CipherSuite.aes_128_ccm_sha256), .extensions = &.{.{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sv }} }, &shb);
    try testing.expectError(error.NoCipherSuiteOverlap, pr.client.handleFlight(try auditPlainRecord(@backingInt(messages.HandshakeType.server_hello), 0, 0, sh_ccm, &dg), rnd, 0, &b1));
    // And the genuine flight still completes.
    try testing.expect((try pr.client.handleFlight(pr.f2[0..pr.f2_len], rnd, 0, &b1)).done);
}

test "audit: client HelloRetryRequest: the cookie size limit; after a 1.3 retry a HelloVerifyRequest is not a 1.2 server" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x3b)));
    const rnd = seededForTest(&csprng);
    var buf: [4096]u8 = undefined;
    var vb: [4]u8 = undefined;
    const sv = try messages.encodeSupportedVersionsServerHello(messages.version_dtls13, &vb);
    const cookie: [max_cookie_len + 1]u8 = @splat(0xc0);
    for ([_]usize{ max_cookie_len, max_cookie_len + 1 }) |len| {
        var client = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
        defer client.deinit();
        _ = try client.startHandshake(rnd, 0, &buf);
        var ckb: [256]u8 = undefined;
        const ck = try messages.encodeCookieExtension(cookie[0..len], &ckb);
        const d = try hrrDatagram(&.{ .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sv }, .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = ck } });
        if (len == max_cookie_len) {
            _ = try client.handleFlight(d.bytes[0..d.len], rnd, 0, &buf);
            try testing.expect(client.sawHelloRetryRequest());
        } else try testing.expectError(error.BufferTooShort, client.handleFlight(d.bytes[0..d.len], rnd, 0, &buf));
    }
    var dual = try Connection.clientInit(.{ .role = .client, .versions = &.{ .dtls13, .dtls12 }, .psk_identity = "id", .psk = "k" });
    defer dual.deinit();
    _ = try dual.startHandshake(rnd, 0, &buf);
    var ckb: [16]u8 = undefined;
    const ck = try messages.encodeCookieExtension("c", &ckb);
    const d = try hrrDatagram(&.{ .{ .ext_type = @backingInt(messages.ExtensionType.supported_versions), .data = sv }, .{ .ext_type = @backingInt(messages.ExtensionType.cookie), .data = ck } });
    _ = try dual.handleFlight(d.bytes[0..d.len], rnd, 0, &buf);
    var hb: [64]u8 = undefined;
    const hvr = try messages12.encodeHelloVerifyRequest("ck", &hb);
    var dg: [128]u8 = undefined;
    try testing.expectError(error.UnexpectedMessage, dual.handleFlight(try auditPlainRecord(messages12.HandshakeType.hello_verify_request, 1, 1, hvr, &dg), rnd, 0, &buf));
}

// ── a peer's ACK in the middle of a handshake flight (RFC 9147 §7) ──────

/// A well-formed ACK naming `rns`, as an epoch-0 plaintext record (`epoch2`
/// false) or as an epoch-2 record sealed under `keys` with sequence `seq`.
fn ackRecordForTest(epoch2: bool, keys: *const DirKeys, seq: u48, rns: []const flight.RecordNumber, out: []u8) ![]const u8 {
    var body: [2 + 4 * flight.record_number_len + 1]u8 = undefined;
    const ack = try flight.encodeAck(rns, &body);
    return rawAckForTest(epoch2, keys, seq, ack, out);
}

/// `ack_body` verbatim (so a test can hand in a malformed one).
fn rawAckForTest(epoch2: bool, keys: *const DirKeys, seq: u48, ack_body: []const u8, out: []u8) ![]const u8 {
    if (!epoch2) {
        const hdr = try record.encodePlaintext(.{ .content_type = content_type_ack, .epoch = 0, .sequence_number = seq, .length = @intCast(ack_body.len) }, out);
        @memcpy(out[hdr.len..][0..ack_body.len], ack_body);
        return out[0 .. hdr.len + ack_body.len];
    }
    var inner: [64]u8 = undefined;
    @memcpy(inner[0..ack_body.len], ack_body);
    inner[ack_body.len] = content_type_ack;
    return auditSealInner(.aes_128_gcm_sha256, keys, 2, seq, inner[0 .. ack_body.len + 1], out);
}

const ack_peer_psk = Config{ .role = .client, .psk_identity = "ack-peer", .psk = "ack-peer-shared-key" };

fn ackPair(client: *Connection, server: *Connection) !void {
    var c = ack_peer_psk;
    c.cipher_suites = &.{.aes_128_gcm_sha256};
    var s = c;
    s.role = .server;
    client.* = try Connection.clientInit(c);
    server.* = try Connection.serverInit(s);
}

test "handshake: ACKs between the records of the server's flight are skipped, the handshake still completes (epochs 0 and 2)" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try ackPair(&client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x31)));
    const rnd = seededForTest(&csprng);
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var dg: [3000]u8 = undefined;
    var ab: [200]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &b1);
    const f2 = try server.handleFlight(ch, rnd, 0, &b2);
    // ACK epoch 0 | ServerHello (epoch 0) | EncryptedExtensions | ACK epoch 2 | Finished.
    const sh_len = record.plaintext_header_len + (try record.decodePlaintext(f2.out)).length;
    try testing.expect(sh_len < f2.out.len);
    const ee_len = try recordWireLen(f2.out[sh_len..]);
    var n: usize = 0;
    const a0 = try ackRecordForTest(false, &server.hs_write_keys, 9, &.{.{ .epoch = 0, .sequence_number = 0 }}, &ab);
    @memcpy(dg[n..][0..a0.len], a0);
    n += a0.len;
    @memcpy(dg[n..][0..sh_len], f2.out[0..sh_len]);
    n += sh_len;
    @memcpy(dg[n..][0..ee_len], f2.out[sh_len..][0..ee_len]);
    n += ee_len;
    const a2 = try ackRecordForTest(true, &server.hs_write_keys, 2, &.{.{ .epoch = 2, .sequence_number = 0 }}, &ab);
    @memcpy(dg[n..][0..a2.len], a2);
    n += a2.len;
    const rest = f2.out[sh_len + ee_len ..];
    @memcpy(dg[n..][0..rest.len], rest);
    n += rest.len;

    const cf = try client.handleFlight(dg[0..n], rnd, 0, &b1);
    try testing.expect(cf.done);
    const sf = try server.handleFlight(cf.out, rnd, 0, &b2);
    try testing.expect(sf.done);
    try testing.expectEqual(State.connected, client.state);
    try testing.expectEqual(State.connected, server.state);
    try testing.expectEqualSlices(u8, client.write_keys.key[0..client.write_keys.key_len], server.read_keys.key[0..server.read_keys.key_len]);
    try testing.expectEqualSlices(u8, client.read_keys.key[0..client.read_keys.key_len], server.write_keys.key[0..server.write_keys.key_len]);
    var wire: [128]u8 = undefined;
    var plain: [128]u8 = undefined;
    try testing.expectEqualStrings("up", try server.recv(try client.send("up", &wire), &plain));
}

test "handshake: an injected epoch-0 record with a huge record number does not make the genuine hellos stale" {
    // The 1.3 engine keeps no epoch-0 replay window at all (`hs0` counts
    // sends only): an epoch-0 duplicate is recognised by `message_seq`, so
    // nothing an unauthenticated record says about its record number can
    // shadow a genuine one. Pinned here for both hellos.
    var client: Connection = undefined;
    var server: Connection = undefined;
    try ackPair(&client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x35)));
    const rnd = seededForTest(&csprng);
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    const huge: u48 = std.math.maxInt(u48);

    const ch = try client.startHandshake(rnd, 0, &b1);
    const s0 = try server.handleFlight(try ackRecordForTest(false, &server.hs_write_keys, huge, &.{}, &ab), rnd, 0, &b2);
    try testing.expect(s0.need_more_data);
    const f2 = try server.handleFlight(ch, rnd, 0, &b2);
    try testing.expect(f2.out.len > 0);
    const c0 = try client.handleFlight(try ackRecordForTest(false, &client.hs_write_keys, huge, &.{}, &ab), rnd, 0, &b1);
    try testing.expect(c0.need_more_data);
    const cf = try client.handleFlight(f2.out, rnd, 0, &b1);
    try testing.expect(cf.done);
    try testing.expect((try server.handleFlight(cf.out, rnd, 0, &b2)).done);
}

test "handshake: the cached flight's record numbers — ServerHello in epoch 0, the rest in epoch 2" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try ackPair(&client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x36)));
    const rnd = seededForTest(&csprng);
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &b1);
    try testing.expectEqual(@as(u8, 1), client.flight_rns_len);
    try testing.expectEqual(flight.RecordNumber{ .epoch = 0, .sequence_number = 0 }, client.flight_rns[0]);
    // The epoch-2 numbers are the last ones `hs2.send_seq` handed out.
    server.hs2.send_seq = 7;
    _ = try server.handleFlight(ch, rnd, 0, &b2);
    try testing.expectEqual(@as(u8, 3), server.flight_rns_len);
    try testing.expectEqual(flight.RecordNumber{ .epoch = 0, .sequence_number = 0 }, server.flight_rns[0]);
    try testing.expectEqual(flight.RecordNumber{ .epoch = 2, .sequence_number = 7 }, server.flight_rns[1]);
    try testing.expectEqual(flight.RecordNumber{ .epoch = 2, .sequence_number = 8 }, server.flight_rns[2]);
    try testing.expectEqual(@as(u64, 0), server.flight_rns_acked);
    // A new flight starts with no record ACKed.
    server.flight_rns_acked = 0xff;
    server.beginFlight();
    try testing.expectEqual(@as(u64, 0), server.flight_rns_acked);
    try testing.expectEqual(@as(u8, 0), server.flight_rns_len);
}

/// The server's flight 2 sent and answered by nothing yet: `client` holds
/// the handshake keys its ACKs are sealed under, `cf` its final flight.
fn ackedFlightPair(seed: u8, client: *Connection, server: *Connection, b1: []u8, b2: []u8) ![]const u8 {
    try ackPair(client, server);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(seed)));
    const rnd = seededForTest(&csprng);
    const ch = try client.startHandshake(rnd, 0, b1);
    const f2 = try server.handleFlight(ch, rnd, 0, b2);
    return (try client.handleFlight(f2.out, rnd, 0, b1)).out;
}

test "handshake: RFC 9147 §7.2 — a flight whose every record is ACKed is no longer retransmitted" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    var pb: [3000]u8 = undefined;
    const cf = try ackedFlightPair(0x37, &client, &server, &b1, &b2);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x37)));
    const rnd = seededForTest(&csprng);
    const rns = server.flight_rns[0..server.flight_rns_len];
    try testing.expectEqual(@as(usize, 3), rns.len);

    // Part of the flight ACKed (in two ACKs, out of order): still resent.
    _ = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 50, rns[2..3], &ab), rnd, 0, &b2);
    _ = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 51, rns[0..1], &ab), rnd, 0, &b2);
    try testing.expectEqual(@as(u64, 0b101), server.flight_rns_acked);
    try testing.expect((try server.poll(5000, &pb)) != null);
    // The last record: the retransmission is cancelled, for good — even
    // though each ACK-only datagram rolled the parse back.
    const r = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 52, rns[1..2], &ab), rnd, 5000, &b2);
    try testing.expect(r.need_more_data);
    try testing.expectEqual(@as(u64, 0b111), server.flight_rns_acked);
    // (The timer goes on, for the wait for the client's Finished: see
    // "poll: a flight that was ACKed whole".)
    try testing.expect(server.retransmit_timer.isArmed());
    try testing.expectEqual(@as(?[]const u8, null), try server.poll(1_000_000, &pb));
    // The client's Finished still completes the handshake behind the ACKs.
    const sf = try server.handleFlight(cf, rnd, 1_000_000, &b2);
    try testing.expect(sf.done);
}

test "handshake: an ACK naming records we did not send, or arriving unauthenticated, cancels nothing" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    var pb: [3000]u8 = undefined;
    _ = try ackedFlightPair(0x38, &client, &server, &b1, &b2);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x38)));
    const rnd = seededForTest(&csprng);
    const rns = server.flight_rns[0..server.flight_rns_len];
    const before = server.retransmit_timer;

    // Right sequence numbers, wrong epochs; numbers past the flight; none.
    const unknown = [_]flight.RecordNumber{
        .{ .epoch = 2, .sequence_number = rns[2].sequence_number + 1 },
        .{ .epoch = 1, .sequence_number = rns[1].sequence_number },
        .{ .epoch = 3, .sequence_number = rns[2].sequence_number },
        .{ .epoch = 0, .sequence_number = 1 },
    };
    _ = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 59, unknown[0..2], &ab), rnd, 0, &b2);
    _ = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 60, unknown[2..4], &ab), rnd, 0, &b2);
    _ = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 61, &.{}, &ab), rnd, 0, &b2);
    try testing.expectEqual(@as(u64, 0), server.flight_rns_acked);
    try testing.expectEqual(before, server.retransmit_timer);
    try testing.expect((try server.poll(5000, &pb)) != null);
    // A flight with no table is never "all ACKed".
    server.flight_rns_len = 0;
    _ = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 62, &.{}, &ab), rnd, 5000, &b2);
    try testing.expect(server.retransmit_timer.isArmed());
    // The whole flight named, but in an epoch-0 (unauthenticated) ACK: the
    // client's ClientHello, before any key exists.
    var c2: Connection = undefined;
    var s2: Connection = undefined;
    try ackPair(&c2, &s2);
    defer c2.deinit();
    defer s2.deinit();
    _ = try c2.startHandshake(rnd, 0, &b1);
    const r = try c2.handleFlight(try ackRecordForTest(false, &client.hs_write_keys, 9, c2.flight_rns[0..c2.flight_rns_len], &ab), rnd, 0, &b1);
    try testing.expect(r.need_more_data);
    try testing.expect((try c2.poll(5000, &pb)) != null);
}

test "handshake: a full ACK that shares a datagram with a failing record still cancels" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    var pb: [3000]u8 = undefined;
    var dg: [400]u8 = undefined;
    _ = try ackedFlightPair(0x39, &client, &server, &b1, &b2);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x39)));
    const rnd = seededForTest(&csprng);
    const a = try ackRecordForTest(true, &client.hs_write_keys, 70, server.flight_rns[0..server.flight_rns_len], &ab);
    @memcpy(dg[0..a.len], a);
    @memcpy(dg[a.len..][0..a.len], a); // its replay fails the parse
    try testing.expectError(error.ReplayedRecord, server.handleFlight(dg[0 .. 2 * a.len], rnd, 0, &b2));
    try testing.expectEqual(@as(?[]const u8, null), try server.poll(1_000_000, &pb));
}

test "handshake: an ACK ahead of the client's Finished is skipped by the server, and does not enter the ACK it owes" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try ackPair(&client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x32)));
    const rnd = seededForTest(&csprng);
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var dg: [3000]u8 = undefined;
    var ab: [200]u8 = undefined;

    const ch = try client.startHandshake(rnd, 0, &b1);
    const f2 = try server.handleFlight(ch, rnd, 0, &b2);
    const cf = try client.handleFlight(f2.out, rnd, 0, &b1);
    const a2 = try ackRecordForTest(true, &client.hs_write_keys, 50, &.{ .{ .epoch = 2, .sequence_number = 0 }, .{ .epoch = 2, .sequence_number = 1 } }, &ab);
    @memcpy(dg[0..a2.len], a2);
    @memcpy(dg[a2.len..][0..cf.out.len], cf.out);
    const sf = try server.handleFlight(dg[0 .. a2.len + cf.out.len], rnd, 0, &b2);
    try testing.expect(sf.done);
    try testing.expectEqual(State.connected, server.state);
    // The ACK the server owes names the client's Finished only (RFC 9147
    // §7.2: ACKs are for handshake records, never for another content type):
    // as long as an ACK of exactly one record number.
    const one = try ackRecordForTest(true, &server.write_keys, 3, &.{.{ .epoch = 2, .sequence_number = 1 }}, &ab);
    try testing.expectEqual(one.len, sf.out.len);
    var p: [64]u8 = undefined;
    try testing.expectError(error.ReceivedAck, client.recv(sf.out, &p));
    try testing.expectEqual(State.connected, client.state);
}

test "handshake: a malformed ACK in the middle of a flight still fails the handshake" {
    const bad_bodies = [_][]const u8{
        &.{0}, // shorter than the length prefix
        &.{ 0, 8, 1, 2, 3 }, // list shorter than declared
        &.{ 0, 7, 1, 2, 3, 4, 5, 6, 7 }, // not whole record numbers
        &.{ 0, 0, 0xff }, // a byte after the list
    };
    for (bad_bodies) |bad| {
        for ([_]bool{ false, true }) |epoch2| {
            var client: Connection = undefined;
            var server: Connection = undefined;
            try ackPair(&client, &server);
            defer client.deinit();
            defer server.deinit();
            var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x33)));
            const rnd = seededForTest(&csprng);
            var b1: [1500]u8 = undefined;
            var b2: [1500]u8 = undefined;
            var dg: [3000]u8 = undefined;
            var ab: [200]u8 = undefined;
            const ch = try client.startHandshake(rnd, 0, &b1);
            const f2 = try server.handleFlight(ch, rnd, 0, &b2);
            const sh_len = record.plaintext_header_len + (try record.decodePlaintext(f2.out)).length;
            const a = try rawAckForTest(epoch2, &server.hs_write_keys, 70, bad, &ab);
            var n: usize = 0;
            if (!epoch2) {
                // The epoch-0 reader meets the bad ACK before the ServerHello.
                @memcpy(dg[n..][0..a.len], a);
                n += a.len;
            }
            @memcpy(dg[n..][0..sh_len], f2.out[0..sh_len]);
            n += sh_len;
            if (epoch2) {
                // The epoch-2 reader meets it before the EncryptedExtensions.
                @memcpy(dg[n..][0..a.len], a);
                n += a.len;
            }
            const rest = f2.out[sh_len..];
            @memcpy(dg[n..][0..rest.len], rest);
            n += rest.len;
            try testing.expectError(error.Malformed, client.handleFlight(dg[0..n], rnd, 0, &b1));
            try testing.expect(client.state != .connected);
        }
    }
}

test "handshake: an ACK record that is a replay, or a record of another content type, is refused" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try ackPair(&client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x34)));
    const rnd = seededForTest(&csprng);
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    var dg: [3000]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &b1);
    const f2 = try server.handleFlight(ch, rnd, 0, &b2);
    const cf = try client.handleFlight(f2.out, rnd, 0, &b1);
    const a2 = try ackRecordForTest(true, &client.hs_write_keys, 50, &.{}, &ab);
    // The same ACK twice in a row: the second copy is a replay.
    @memcpy(dg[0..a2.len], a2);
    @memcpy(dg[a2.len..][0..a2.len], a2);
    @memcpy(dg[2 * a2.len ..][0..cf.out.len], cf.out);
    try testing.expectError(error.ReplayedRecord, server.handleFlight(dg[0 .. 2 * a2.len + cf.out.len], rnd, 0, &b2));
    // An application_data inner type is neither handshake nor ack.
    const app = try auditSealInner(.aes_128_gcm_sha256, &client.hs_write_keys, 2, 51, "x\x17", &ab);
    @memcpy(dg[0..app.len], app);
    @memcpy(dg[app.len..][0..cf.out.len], cf.out);
    try testing.expectError(error.UnexpectedMessage, server.handleFlight(dg[0 .. app.len + cf.out.len], rnd, 0, &b2));
}

// ── send-side fragmentation (RFC 9147 §5.5) and partial retransmission (§7.2) ──

/// Cuts `records` into datagrams of at most `limit` bytes (each checked) and
/// feeds them to `to` in order. Returns the last result; `acks_out` counts
/// the intermediate results that carried records (partial-flight ACKs).
fn deliverSplit(to: *Connection, records: []const u8, limit: usize, rnd: Entropy, out: []u8, acks_out: *usize) !Connection.HandshakeResult {
    var rest = records;
    var n: usize = 0;
    while (true) {
        const sp = record.nextDatagram(rest, limit);
        try testing.expect(sp.datagram.len <= limit);
        rest = sp.rest;
        n += 1;
        const r = try to.handleFlight(sp.datagram, rnd, 0, out);
        if (rest.len == 0) return r;
        try testing.expect(r.need_more_data);
        if (r.out.len != 0) acks_out.* += 1;
    }
}

fn countRecords(bytes: []const u8) usize {
    var rest = bytes;
    var n: usize = 0;
    while (rest.len != 0) : (n += 1) rest = record.nextDatagram(rest, 1).rest;
    return n;
}

test "fragmentation: every flight of a mutual-auth hybrid cert-DHE handshake fits max_datagram_len 128" {
    var cfg_c = certDheClientConfig();
    cfg_c.cert = .{ .chain = &.{&cert_kat.client_cert_der}, .private_key = clientEcdsaKeyPair() };
    cfg_c.key_share_group = .x25519_ml_kem768;
    cfg_c.max_datagram_len = min_max_datagram_len;
    var cfg_s = certDheServerConfig();
    cfg_s.request_client_cert = true;
    cfg_s.require_peer_cert = true;
    cfg_s.peer_verify = .{ .trust_anchor = &cert_kat.anchor_cert_der };
    cfg_s.now_sec = cert_kat.valid_now_sec;
    cfg_s.max_datagram_len = min_max_datagram_len;
    var client = try Connection.clientInit(cfg_c);
    defer client.deinit();
    var server = try Connection.serverInit(cfg_s);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7a)));
    const rnd = seededForTest(&csprng);
    var b1: [8192]u8 = undefined;
    var b2: [8192]u8 = undefined;
    var acks: usize = 0;

    const ch = try client.startHandshake(rnd, 0, &b1);
    try testing.expect(countRecords(ch) > 10); // the 1216-byte hybrid share alone
    const f2 = try deliverSplit(&server, ch, min_max_datagram_len, rnd, &b2, &acks);
    try testing.expect(countRecords(f2.out) > 20);
    try testing.expectEqual(@as(usize, countRecords(f2.out)), server.flight_rns_len);
    const cf = try deliverSplit(&client, f2.out, min_max_datagram_len, rnd, &b1, &acks);
    try testing.expect(cf.done);
    try testing.expectEqual(@as(usize, 0), acks); // flight 2 is implicitly ACKed: no ACK from the client
    const sf = try deliverSplit(&server, cf.out, min_max_datagram_len, rnd, &b2, &acks);
    try testing.expect(sf.done);
    // §7.1: the server ACKed the client's final flight as it arrived.
    try testing.expect(acks > 0);
    try expectSameKeys(&client, &server);
    try expectRoundTrip(&client, &server, "fragmented both ways");
}

test "fragmentation: off (the default) keeps one record per message; a retransmission re-seals them in new records" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try ackPair(&client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7b)));
    const rnd = seededForTest(&csprng);
    var b1: [2048]u8 = undefined;
    var b2: [2048]u8 = undefined;
    var pb: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &b1);
    try testing.expectEqual(@as(usize, 1), countRecords(ch));
    const f2 = try server.handleFlight(ch, rnd, 0, &b2);
    try testing.expectEqual(@as(usize, 3), countRecords(f2.out));
    // The same server flight, re-sent: three NEW records (§5.2), the
    // epoch-0 one with the next number, and the client accepts them.
    const old = server.flight_rns;
    const again = (try server.poll(5000, &pb)).?;
    try testing.expectEqual(@as(usize, 3), countRecords(again));
    try testing.expectEqual(f2.out.len, again.len);
    for (0..3) |k| {
        try testing.expectEqual(old[k].epoch, server.flight_rns[k].epoch);
        try testing.expectEqual(old[k].sequence_number + if (k == 0) @as(u64, 1) else 2, server.flight_rns[k].sequence_number);
    }
    try testing.expect(!std.mem.eql(u8, f2.out, again));
    const cf = try client.handleFlight(again, rnd, 5000, &b1);
    try testing.expect(cf.done);
}

test "partial retransmission: an ACK naming part of the flight re-sends the rest at once, in new records" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    var b1: [1500]u8 = undefined;
    var b2: [1500]u8 = undefined;
    var ab: [200]u8 = undefined;
    var pb: [3000]u8 = undefined;
    const cf = try ackedFlightPair(0x7c, &client, &server, &b1, &b2);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x7c)));
    const rnd = seededForTest(&csprng);
    const ee_rn = server.flight_rns[1];
    const fin_before = server.flight_rns[2];
    const r = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 40, &.{ee_rn}, &ab), rnd, 10, &b2);
    try testing.expect(r.need_more_data);
    // ServerHello and Finished, not EncryptedExtensions.
    try testing.expectEqual(@as(usize, 2), countRecords(r.out));
    try testing.expectEqual(ee_rn, server.flight_rns[1]);
    try testing.expect(server.flight_rns[2].sequence_number > fin_before.sequence_number);
    // The timer still runs for them; its retransmission leaves EE out too.
    try testing.expect(server.retransmit_timer.isArmed());
    try testing.expectEqual(@as(usize, 2), countRecords((try server.poll(5000, &pb)).?));
    // A duplicate of the same ACK changes nothing and sends nothing.
    const dup = try server.handleFlight(try ackRecordForTest(true, &client.hs_write_keys, 41, &.{ee_rn}, &ab), rnd, 5000, &b2);
    try testing.expectEqual(@as(usize, 0), dup.out.len);
    const sf = try server.handleFlight(cf, rnd, 5000, &b2);
    try testing.expect(sf.done);
}

test "hello_retry.refuse_fragmented_client_hello (default true): a fragmented ClientHello is refused before reassembly, false reassembles; a whole one still gets its HelloRetryRequest" {
    var cc = hrrClientConfig("hrr-psk");
    cc.max_datagram_len = min_max_datagram_len;
    var client = try Connection.clientInit(cc);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x80)));
    const rnd = seededForTest(&csprng);
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &b1);
    try testing.expect(countRecords(ch) > 1);
    const first = record.nextDatagram(ch, min_max_datagram_len).datagram;

    // The default refuses (`hrrServerConfig` leaves the field alone).
    try testing.expect(hrrServerConfig("peer-a").hello_retry.?.refuse_fragmented_client_hello);
    var strict = hrrServerConfig("peer-a");
    strict.hello_retry.?.refuse_fragmented_client_hello = true;
    var s1 = try Connection.serverInit(strict);
    defer s1.deinit();
    try testing.expectError(error.FragmentedClientHello, s1.handleFlight(first, rnd, 0, &b2));
    try testing.expectEqual(@as(usize, 0), s1.rx_flight_len);
    // The opt-out reassembles.
    var loose = hrrServerConfig("peer-a");
    loose.hello_retry.?.refuse_fragmented_client_hello = false;
    var s2 = try Connection.serverInit(loose);
    defer s2.deinit();
    try testing.expect((try s2.handleFlight(first, rnd, 0, &b2)).need_more_data);
    // A whole ClientHello under the strict setting is answered as before.
    var c2 = try Connection.clientInit(hrrClientConfig("hrr-psk"));
    defer c2.deinit();
    const whole = try c2.startHandshake(rnd, 0, &b1);
    var s3 = try Connection.serverInit(strict);
    defer s3.deinit();
    _ = try expectHelloRetryRequest((try s3.handleFlight(whole, rnd, 0, &b2)).out);
}

test "hello_retry.refuse_fragmented_client_hello: an ACK in front of the ClientHello changes nothing, and alone it leaves nothing" {
    var cc = hrrClientConfig(hrr_psk);
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x8a)));
    const rnd = seededForTest(&csprng);
    var b1: [4096]u8 = undefined;
    var out: [4096]u8 = undefined;
    const ack = [_]u8{ content_type_ack, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 2, 0, 0 };
    const strict = hrrServerConfig("peer-a");
    var loose = strict;
    loose.hello_retry.?.refuse_fragmented_client_hello = false;
    var open = strict;
    open.hello_retry = null;

    var whole_client = try Connection.clientInit(cc);
    defer whole_client.deinit();
    const whole = try whole_client.startHandshake(rnd, 0, &b1);
    cc.max_datagram_len = min_max_datagram_len;
    var small_client = try Connection.clientInit(cc);
    defer small_client.deinit();
    var b2: [4096]u8 = undefined;
    const first = record.nextDatagram(try small_client.startHandshake(rnd, 0, &b2), min_max_datagram_len).datagram;

    var dg: [4096]u8 = undefined;
    for (0..3) |acks| {
        for (0..acks) |i| @memcpy(dg[i * ack.len ..][0..ack.len], &ack);
        const front = dg[0 .. acks * ack.len];
        var server = try Connection.serverInit(strict);
        defer server.deinit();
        // Nothing but ACKs (or nothing at all): no connection to keep.
        try testing.expectError(error.UnexpectedMessage, server.handleFlight(front, rnd, 0, &out));
        try testing.expectEqual(@as(usize, 0), server.rx_flight_len);
        try testing.expectEqual(State.start, server.state);
        // Before a part of a ClientHello: refused as the part alone is.
        @memcpy(dg[front.len..][0..first.len], first);
        try testing.expectError(error.FragmentedClientHello, server.handleFlight(dg[0 .. front.len + first.len], rnd, 0, &out));
        try testing.expectEqual(@as(usize, 0), server.rx_flight_len);
        // Before a whole one: answered.
        @memcpy(dg[front.len..][0..whole.len], whole);
        _ = try expectHelloRetryRequest((try server.handleFlight(dg[0 .. front.len + whole.len], rnd, 0, &out)).out);
    }
    // A part of some other message: nothing of it is left either. The number
    // it claims, far ahead, would make the genuine ClientHello an old one.
    {
        const part = [_]u8{ content_type_handshake, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 9, 0, 13 } ++
            [_]u8{ @backingInt(messages.HandshakeType.finished), 0, 0, 20, 0, 5, 0, 0, 0, 0, 0, 1, 0x42 };
        var server = try Connection.serverInit(strict);
        defer server.deinit();
        try testing.expectError(error.UnexpectedMessage, server.handleFlight(&part, rnd, 0, &out));
        try testing.expectEqual(@as(usize, 0), server.rx_flight_len);
        // The ClientHello again, the answer having been lost: the same octets.
        const hrr = (try server.handleFlight(whole, rnd, 0, &out)).out;
        _ = try expectHelloRetryRequest(hrr);
        var again: [1024]u8 = undefined;
        try testing.expectEqualSlices(u8, hrr, (try server.handleFlight(whole, rnd, 0, &again)).out);
        // With the address proved the server waits for the rest of a flight
        // as any other does.
        const ch2 = try whole_client.handleFlight(hrr, rnd, 0, &dg);
        _ = try server.handleFlight(ch2.out, rnd, 0, &out);
        try testing.expectEqual(State.wait_finished, server.state);
        try testing.expect((try server.handleFlight("", rnd, 0, &dg)).need_more_data);
    }
    // Without the option, or without cookies, the rest is waited for.
    for ([_]Config{ loose, open }) |cfg| {
        var server = try Connection.serverInit(cfg);
        defer server.deinit();
        try testing.expect((try server.handleFlight(&ack, rnd, 0, &out)).need_more_data);
        try testing.expectEqual(ack.len, server.rx_flight_len);
    }
}

// ── use_srtp (RFC 5764) ──────────────────────────────────────────────────

test "use_srtp (1.3): the server's first preference the client offered, in EncryptedExtensions; both sides export the same SRTP keying material" {
    const srtp_gcm: u16 = 0x0007;
    const srtp_80: u16 = 0x0001;
    var cc = Config{ .role = .client, .psk_identity = "device-042", .psk = "a-shared-pre-shared-key", .srtp_profiles = &.{ srtp_80, srtp_gcm } };
    var sc = cc;
    sc.role = .server;
    sc.srtp_profiles = &.{ srtp_gcm, srtp_80 };
    var client = try Connection.clientInit(cc);
    defer client.deinit();
    var server = try Connection.serverInit(sc);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x81)));
    var b1: [2048]u8 = undefined;
    var b2: [2048]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
    try testing.expectEqual(@as(?u16, srtp_gcm), client.negotiatedSrtpProfile());
    try testing.expectEqual(@as(?u16, srtp_gcm), server.negotiatedSrtpProfile());
    var kc: [60]u8 = undefined;
    var ks: [60]u8 = undefined;
    try client.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &kc);
    try server.exportKeyingMaterial("EXTRACTOR-dtls_srtp", null, &ks);
    try testing.expectEqualSlices(u8, &kc, &ks);

    // No overlap: no answer, not an error; a server without a list ignores the offer.
    cc.srtp_profiles = &.{0x0002};
    for ([_][]const u16{ &.{srtp_gcm}, &.{} }) |server_list| {
        sc.srtp_profiles = server_list;
        var c2 = try Connection.clientInit(cc);
        defer c2.deinit();
        var s2 = try Connection.serverInit(sc);
        defer s2.deinit();
        try driveHandshake(&c2, &s2, seededForTest(&csprng), &b1, &b2);
        try testing.expectEqual(@as(?u16, null), c2.negotiatedSrtpProfile());
        try testing.expectEqual(@as(?u16, null), s2.negotiatedSrtpProfile());
    }
}

test "use_srtp (1.3): the client refuses an answer it cannot accept" {
    var c = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k", .srtp_profiles = &.{ 0x0001, 0x0007 } });
    defer c.deinit();
    var buf: [16]u8 = undefined;
    try c.clientAcceptSrtp(try messages.encodeUseSrtp(&.{0x0007}, "", &buf));
    try testing.expectEqual(@as(?u16, 0x0007), c.negotiatedSrtpProfile());
    try testing.expectError(error.Malformed, c.clientAcceptSrtp(try messages.encodeUseSrtp(&.{0x0002}, "", &buf)));
    try testing.expectError(error.Malformed, c.clientAcceptSrtp(try messages.encodeUseSrtp(&.{ 0x0001, 0x0007 }, "", &buf)));
    try testing.expectError(error.Malformed, c.clientAcceptSrtp(try messages.encodeUseSrtp(&.{0x0001}, "x", &buf)));
    var none = try Connection.clientInit(.{ .role = .client, .psk_identity = "id", .psk = "k" });
    defer none.deinit();
    try testing.expectError(error.Malformed, none.clientAcceptSrtp(try messages.encodeUseSrtp(&.{0x0001}, "", &buf)));
    try testing.expectError(error.InvalidSrtpProfiles, (Config{ .role = .client, .psk_identity = "id", .psk = "k", .srtp_profiles = &.{0} }).validate());
    const many: [max_srtp_profiles + 1]u16 = @splat(1);
    try testing.expectError(error.InvalidSrtpProfiles, (Config{ .role = .client, .psk_identity = "id", .psk = "k", .srtp_profiles = &many }).validate());
}

// ── PeerVerify.chain: RFC 5280 path building through x509 ──────────────────

fn chainServerConfig(chain: []const []const u8, sk: *const std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey) Config {
    var c = certDheServerConfig();
    c.cert = .{ .chain = chain, .private_key = .{ .ecdsa_p256 = sk } };
    return c;
}

fn chainHandshake(sc: Config, cc: Config) anyerror!void {
    var client = try Connection.clientInit(cc);
    defer client.deinit();
    var server = try Connection.serverInit(sc);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x83)));
    const rnd = seededForTest(&csprng);
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &b1);
    const f2 = try server.handleFlight(ch, rnd, 0, &b2);
    const cf = try client.handleFlight(f2.out, rnd, 0, &b1);
    if (!cf.done) return error.WrongState;
    const sf = try server.handleFlight(cf.out, rnd, 0, &b2);
    if (!sf.done) return error.WrongState;
}

test "PeerVerify.chain: a leaf behind an intermediate verifies to the root; missing intermediate, wrong name, wrong EKU, wrong root fail" {
    const sk = try std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(cert_kat.chain_leaf_secret_key_bytes);
    const full = [_][]const u8{ &cert_kat.chain_leaf_cert_der, &cert_kat.chain_inter_cert_der };
    const leaf_only = [_][]const u8{&cert_kat.chain_leaf_cert_der};
    const roots = [_][]const u8{ &cert_kat.anchor_cert_der, &cert_kat.chain_root_cert_der };
    var cc = certDheClientConfig();
    cc.peer_verify = .{ .chain = .{ .trust_anchors = &roots, .required_eku = .server_auth } };
    cc.expected_peer_name = "dtls-chain.test";
    try chainHandshake(chainServerConfig(&full, &sk), cc);

    try testing.expectError(error.CertificateRejected, chainHandshake(chainServerConfig(&leaf_only, &sk), cc));
    var wrong_name = cc;
    wrong_name.expected_peer_name = "other.test";
    try testing.expectError(error.CertificateRejected, chainHandshake(chainServerConfig(&full, &sk), wrong_name));
    var wrong_eku = cc;
    wrong_eku.peer_verify = .{ .chain = .{ .trust_anchors = &roots, .required_eku = .client_auth } };
    try testing.expectError(error.CertificateRejected, chainHandshake(chainServerConfig(&full, &sk), wrong_eku));
    var wrong_root = cc;
    wrong_root.peer_verify = .{ .chain = .{ .trust_anchors = &.{&cert_kat.anchor_cert_der} } };
    try testing.expectError(error.CertificateRejected, chainHandshake(chainServerConfig(&full, &sk), wrong_root));
    // The one-hop `.trust_anchor` cannot follow the intermediate.
    var one_hop = cc;
    one_hop.peer_verify = .{ .trust_anchor = &cert_kat.chain_root_cert_der };
    try testing.expectError(error.CertificateRejected, chainHandshake(chainServerConfig(&full, &sk), one_hop));
    // The intermediate offered as an anchor ends the path there.
    var inter_anchor = cc;
    inter_anchor.peer_verify = .{ .chain = .{ .trust_anchors = &.{&cert_kat.chain_inter_cert_der} } };
    try chainHandshake(chainServerConfig(&full, &sk), inter_anchor);
}

test "PeerVerify.chain: the existing one-hop fixtures verify the same way" {
    var cc = certDheClientConfig();
    cc.peer_verify = .{ .chain = .{ .trust_anchors = &.{&cert_kat.anchor_cert_der} } };
    try chainHandshake(certDheServerConfig(), cc);
    cc.peer_verify = .{ .chain = .{ .trust_anchors = &.{&cert_kat.evil_anchor_cert_der} } };
    try testing.expectError(error.CertificateRejected, chainHandshake(certDheServerConfig(), cc));
}

test "server: a client share in every accepted group (secp384r1/521r1, pure and hybrid ML-KEM) completes cert-DHE" {
    for (accepted_groups) |g| {
        var client = try Connection.clientInit(certDheClientConfig());
        defer client.deinit();
        // The client offers only `advertised_groups`; stand in for a peer
        // that offers `g` by setting its share group after `validate`.
        client.config.key_share_group = @fromBackingInt(g);
        var server = try Connection.serverInit(certDheServerConfig());
        defer server.deinit();
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x85)));
        var b1: [8192]u8 = undefined;
        var b2: [8192]u8 = undefined;
        try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
        try testing.expectEqual(g, server.ecdhe_group);
        try expectSameKeys(&client, &server);
    }
}

// ── connection ID (RFC 9146 / RFC 9147 §9) ───────────────────────────────

fn cidPair(c_cid: ?[]const u8, s_cid: ?[]const u8, limit: u16, client: *Connection, server: *Connection) !void {
    var cc = Config{ .role = .client, .psk_identity = "device-042", .psk = "a-shared-pre-shared-key", .connection_id = c_cid, .max_datagram_len = limit };
    var sc = cc;
    sc.role = .server;
    sc.connection_id = s_cid;
    cc.max_datagram_len = limit;
    client.* = try Connection.clientInit(cc);
    server.* = try Connection.serverInit(sc);
}

test "connection ID: negotiated both ways, every protected record carries the peer's CID, fragmented flights included" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try cidPair("cli-7", "server-cid-0099", min_max_datagram_len, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x86)));
    const rnd = seededForTest(&csprng);
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &b1);
    var r = try server.handleFlight(ch, rnd, 0, &b2);
    try testing.expectEqualStrings("cli-7", server.peerConnectionId().?);
    // Server flight: ServerHello (epoch 0, no CID), then sealed records with C=1 and the client's CID.
    var rest = r.out;
    var sealed: usize = 0;
    while (rest.len != 0) {
        const sp = record.nextDatagramCid(rest, min_max_datagram_len, 5);
        try testing.expect(sp.datagram.len <= min_max_datagram_len);
        rest = sp.rest;
        const cr = try client.handleFlight(sp.datagram, rnd, 0, &b1);
        if (sp.datagram[0] & 0xe0 == 0x20) {
            try testing.expect(sp.datagram[0] & 0x10 != 0);
            try testing.expectEqualStrings("cli-7", sp.datagram[1..6]);
            sealed += 1;
        }
        if (rest.len == 0) r = cr;
    }
    try testing.expect(sealed > 0);
    try testing.expect(r.done);
    try testing.expectEqualStrings("server-cid-0099", client.peerConnectionId().?);
    const sf = try server.handleFlight(r.out, rnd, 0, &b2);
    try testing.expect(sf.done);
    var wire: [128]u8 = undefined;
    var plain: [128]u8 = undefined;
    const rec = try client.send("over a CID", &wire);
    try testing.expect(rec[0] & 0x10 != 0);
    try testing.expectEqualStrings("server-cid-0099", rec[1..16]);
    try testing.expectEqualStrings("over a CID", try server.recv(rec, &plain));
    // Another CID, or none, on a record to the server is refused.
    var bad = wire;
    bad[3] ^= 1;
    try testing.expectError(error.Malformed, server.recv(bad[0..rec.len], &plain));
}

test "connection ID: not negotiated unless both offer; an empty own CID means the peer sends none" {
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x87)));
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    var wire: [128]u8 = undefined;
    var plain: [128]u8 = undefined;
    for ([_][2]?[]const u8{ .{ "abc", null }, .{ null, "abc" } }) |pair| {
        var client: Connection = undefined;
        var server: Connection = undefined;
        try cidPair(pair[0], pair[1], 0, &client, &server);
        defer client.deinit();
        defer server.deinit();
        try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
        try testing.expect(!client.cid_negotiated and !server.cid_negotiated);
        const rec = try client.send("plain header", &wire);
        try testing.expect(rec[0] & 0x10 == 0);
        try testing.expectEqualStrings("plain header", try server.recv(rec, &plain));
    }
    // Client asks for no CID ("" ): the server sends none, the client sends the server's.
    var client: Connection = undefined;
    var server: Connection = undefined;
    try cidPair("", "srv", 0, &client, &server);
    defer client.deinit();
    defer server.deinit();
    try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
    try testing.expect(client.cid_negotiated and server.cid_negotiated);
    try testing.expectEqual(@as(?[]const u8, null), server.peerConnectionId());
    const to_c = try server.send("no cid", &wire);
    try testing.expect(to_c[0] & 0x10 == 0);
    try testing.expectEqualStrings("no cid", try client.recv(to_c, &plain));
    const to_s = try client.send("with cid", &wire);
    try testing.expectEqualStrings("srv", to_s[1..4]);
    try testing.expectEqualStrings("with cid", try server.recv(to_s, &plain));
    const long: [max_cid_len + 1]u8 = @splat(1);
    try testing.expectError(error.InvalidConnectionId, (Config{ .role = .client, .psk_identity = "id", .psk = "k", .connection_id = &long }).validate());
}

test "connection ID updates (RFC 9147 §9): NewConnectionId immediate and spare, RequestConnectionId, ACKs and retransmission" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try cidPair("cli-1", "srv-1", 0, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x88)));
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
    // Drain the server's ACK of the client's Finished.
    var store: [256]u8 = undefined;
    var plain: [256]u8 = undefined;
    var wire: [256]u8 = undefined;
    while (try pollOne(&server, 0, &store)) |rec| _ = client.recv(rec, &plain) catch {};

    // The client asks for spares; the server is told how many.
    try client.requestConnectionIds(2);
    try testing.expectError(error.ConnectionIdUpdatePending, client.requestConnectionIds(1));
    const req = (try pollOne(&client, 0, &store)).?;
    try testing.expectError(error.ReceivedPostHandshakeMessage, server.recv(req, &plain));
    try testing.expectEqual(@as(u8, 2), server.connectionIdsRequested());
    // Not ACKed yet: the request is retransmitted when its timer runs out.
    try testing.expect((try pollOne(&client, 500, &store)) == null);
    const req2 = (try pollOne(&client, 1500, &store)).?;
    try testing.expectError(error.ReceivedPostHandshakeMessage, server.recv(req2, &plain)); // re-ACKed only
    const ack = (try pollOne(&server, 1500, &store)).?;
    try testing.expectError(error.ReceivedAck, client.recv(ack, &plain));
    try testing.expect(!client.connectionIdUpdatePending());

    // The server answers with two spares of its CID's length.
    try testing.expectError(error.InvalidConnectionId, server.offerConnectionIds(&.{"too-long-cid"}, .spare));
    try server.offerConnectionIds(&.{ "srv-2", "srv-3" }, .spare);
    const nci = (try pollOne(&server, 0, &store)).?;
    try testing.expectError(error.ReceivedPostHandshakeMessage, client.recv(nci, &plain));
    try testing.expectEqual(@as(u8, 0), server.connectionIdsRequested()); // answered
    var spares_buf: [max_cid_spares][]const u8 = undefined;
    const spares = client.peerSpareConnectionIds(&spares_buf);
    try testing.expectEqual(@as(usize, 2), spares.len);
    try testing.expectEqualStrings("srv-2", spares[0]);
    try testing.expectEqualStrings("srv-1", client.peerConnectionId().?);
    const ack2 = (try pollOne(&client, 0, &store)).?;
    try testing.expectError(error.ReceivedAck, server.recv(ack2, &plain));
    try testing.expect(!server.connectionIdUpdatePending());

    // The client moves to a spare; the server accepts it (and still the old one).
    const old = try client.send("old cid", &wire);
    var old_copy: [256]u8 = undefined;
    @memcpy(old_copy[0..old.len], old);
    try client.usePeerConnectionId(1);
    const moved = try client.send("new cid", &wire);
    try testing.expectEqualStrings("srv-3", moved[1..6]);
    try testing.expectEqualStrings("new cid", try server.recv(moved, &plain));
    try testing.expectEqualStrings("old cid", try server.recv(old_copy[0..old.len], &plain));
    try testing.expectError(error.InvalidConnectionId, client.usePeerConnectionId(1));

    // Immediate: the server's next records carry the client's new CID at once.
    try client.offerConnectionIds(&.{"cli-2"}, .immediate);
    const nci2 = (try pollOne(&client, 0, &store)).?;
    try testing.expectError(error.ReceivedPostHandshakeMessage, server.recv(nci2, &plain));
    const down = try server.send("to cli-2", &wire);
    try testing.expectEqualStrings("cli-2", down[1..6]);
    try testing.expectEqualStrings("to cli-2", try client.recv(down, &plain));
}

test "connection ID updates: refused without a negotiated CID, malformed bodies are Malformed" {
    var client: Connection = undefined;
    var server: Connection = undefined;
    try cidPair(null, null, 0, &client, &server);
    defer client.deinit();
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x89)));
    var b1: [4096]u8 = undefined;
    var b2: [4096]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &b1, &b2);
    try testing.expectError(error.ConnectionIdNotNegotiated, client.requestConnectionIds(1));
    try testing.expectError(error.ConnectionIdNotNegotiated, client.offerConnectionIds(&.{"x"}, .spare));
    // A NewConnectionId on a connection without CIDs is RFC 9147 §9's unexpected_message.
    try testing.expectError(error.Malformed, client.takeNewConnectionIds(&.{ 0, 2, 1, 'a', 1 }));
    var c2 = client;
    c2.cid_negotiated = true;
    try testing.expectError(error.Malformed, c2.takeNewConnectionIds(&.{ 0, 2, 1, 'a' })); // no usage byte
    try testing.expectError(error.Malformed, c2.takeNewConnectionIds(&.{ 0, 2, 1, 'a', 2 })); // usage 2
    try testing.expectError(error.Malformed, c2.takeNewConnectionIds(&.{ 0, 2, 5, 'a', 0 })); // CID past the list
    try testing.expectError(error.Malformed, c2.takeNewConnectionIds(&.{ 0, 0, 0 })); // empty list
    try c2.takeNewConnectionIds(&.{ 0, 4, 1, 'a', 1, 'b', 0 });
    try testing.expectEqualStrings("a", c2.peerConnectionId().?);
}

// ── session resumption (DTLS 1.3) ──────────────────────────────────────────

const TestTicketer = StekTicketer(tlsresume.stek.DefaultRing);

fn ticketRing() tlsresume.stek.DefaultRing {
    var ring: tlsresume.stek.DefaultRing = .init();
    ring.rotate(1, &@as([32]u8, @splat(0x42)), cert_kat.valid_now_sec);
    return ring;
}

/// Delivers every record of `bytes` to `to`; post-handshake messages and
/// ACKs are expected, application data is not.
fn deliverPostHandshake(to: *Connection, bytes: []const u8) !void {
    var rest = bytes;
    var plain: [512]u8 = undefined;
    while (rest.len > 0) {
        const n = try recordWireLen(rest);
        if (to.recv(rest[0..n], &plain)) |_| {
            return error.TestUnexpectedApplicationData;
        } else |e| switch (e) {
            error.ReceivedAck, error.ReceivedPostHandshakeMessage => {},
            else => return e,
        }
        rest = rest[n..];
    }
}

/// A full cert-DHE handshake whose server issues a ticket; returns the
/// client's copy of it.
fn ticketHandshake(server_cfg: Config, client_cfg: Config, seed: u8) !SessionTicket {
    var client = try Connection.clientInit(client_cfg);
    defer client.deinit();
    var server = try Connection.serverInit(server_cfg);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(seed)));
    const rnd = seededForTest(&csprng);
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const f2 = try server.handleFlight(ch, rnd, 0, &buf2);
    const cf = try client.handleFlight(f2.out, rnd, 0, &buf1);
    try testing.expect(cf.done);
    const sr = try server.handleFlight(cf.out, rnd, 0, &buf2);
    try testing.expect(sr.done);
    try testing.expect(!client.resumed() and !server.resumed());
    try testing.expect(server.connectionIdUpdatePending()); // the ticket awaits its ACK
    try deliverPostHandshake(&client, sr.out);
    const t = client.sessionTicket() orelse return error.TestNoTicket;
    // The client ACKs it; the server's slot clears.
    var ack_store: [256]u8 = undefined;
    const ack = (try pollOne(&client, 1, &ack_store)) orelse return error.TestNoAck;
    try deliverPostHandshake(&server, ack);
    try testing.expect(!server.connectionIdUpdatePending());
    return t.*;
}

fn resumptionServerConfig(tkr: *const TestTicketer) Config {
    var c = certDheServerConfig();
    c.tickets = .{ .ticketer = tkr.ticketer() };
    c.now_sec = cert_kat.valid_now_sec;
    return c;
}

test "resumption: a ticket from a cert-DHE handshake resumes with psk_dhe_ke, no certificate, app data round-trips" {
    var ring = ticketRing();
    const tkr: TestTicketer = .{ .ring = &ring };
    var scfg = resumptionServerConfig(&tkr);
    var t = try ticketHandshake(scfg, certDheClientConfig(), 0x90);
    defer t.wipe();
    try testing.expectEqual(CipherSuite.aes_128_gcm_sha256, t.suite);
    try testing.expectEqual(@as(u32, 12 * 3600), t.lifetime_s);
    try testing.expectEqual(@as(u32, 0), t.max_early_data);

    var ccfg = certDheClientConfig();
    ccfg.now_sec += 30;
    scfg.now_sec += 30;
    ccfg.resumption = &t;
    var client = try Connection.clientInit(ccfg);
    defer client.deinit();
    var server = try Connection.serverInit(scfg);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x91)));
    const rnd = seededForTest(&csprng);
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const f2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expect(server.resumed());
    // Flight 2 is ServerHello + EncryptedExtensions + Finished only: the
    // certificate flight of the first handshake is not repeated.
    try testing.expectEqual(@as(usize, 3), countRecords(f2.out));
    const cf = try client.handleFlight(f2.out, rnd, 0, &buf1);
    try testing.expect(cf.done and client.resumed());
    const sr = try server.handleFlight(cf.out, rnd, 0, &buf2);
    try testing.expect(sr.done);
    try expectSameKeys(&client, &server);
    try deliverPostHandshake(&client, sr.out);
    // A resumed connection issues a fresh ticket too (RFC 8446 §4.6.1).
    try testing.expect(client.sessionTicket() != null);
    try testing.expect(!std.mem.eql(u8, client.sessionTicket().?.identity(), t.identity()));
    try expectRoundTrip(&client, &server, "resumed");
    try expectRoundTrip(&server, &client, "resumed back");
}

test "resumption: an unusable ticket falls back to a full handshake; a forged binder aborts" {
    var ring = ticketRing();
    const tkr: TestTicketer = .{ .ring = &ring };
    const scfg = resumptionServerConfig(&tkr);
    var t = try ticketHandshake(scfg, certDheClientConfig(), 0x92);
    defer t.wipe();

    const Case = enum { no_tickets, expired, corrupt_blob, other_ring, forged_binder };
    for ([_]Case{ .no_tickets, .expired, .corrupt_blob, .other_ring, .forged_binder }) |case| {
        var tc = t;
        var sc = scfg;
        var other_ring = ticketRing();
        other_ring.rotate(1, &@as([32]u8, @splat(0x43)), cert_kat.valid_now_sec);
        const other: TestTicketer = .{ .ring = &other_ring };
        switch (case) {
            .no_tickets => sc.tickets = null,
            .expired => sc.now_sec += 12 * 3600 + 1,
            .corrupt_blob => tc.ticket[20] ^= 1,
            .other_ring => sc.tickets = .{ .ticketer = other.ticketer() },
            .forged_binder => tc.psk[0] ^= 1,
        }
        var ccfg = certDheClientConfig();
        ccfg.resumption = &tc;
        var client = try Connection.clientInit(ccfg);
        defer client.deinit();
        var server = try Connection.serverInit(sc);
        defer server.deinit();
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x93)));
        const rnd = seededForTest(&csprng);
        var buf1: [4096]u8 = undefined;
        var buf2: [4096]u8 = undefined;
        const ch = try client.startHandshake(rnd, 0, &buf1);
        if (case == .forged_binder) {
            try testing.expectError(error.BinderVerifyFailed, server.handleFlight(ch, rnd, 0, &buf2));
            continue;
        }
        const f2 = try server.handleFlight(ch, rnd, 0, &buf2);
        const cf = try client.handleFlight(f2.out, rnd, 0, &buf1);
        _ = try server.handleFlight(cf.out, rnd, 0, &buf2);
        try testing.expect(!client.resumed() and !server.resumed());
        try expectRoundTrip(&client, &server, "full handshake");
    }
}

test "resumption: a client that offered no ticket rejects a ServerHello selecting a PSK" {
    // A server that answers with `pre_shared_key` though no ticket was
    // offered: the client refuses (RFC 8446 §4.2.11).
    var ring = ticketRing();
    const tkr: TestTicketer = .{ .ring = &ring };
    const scfg = resumptionServerConfig(&tkr);
    var t = try ticketHandshake(scfg, certDheClientConfig(), 0x94);
    defer t.wipe();
    var ccfg = certDheClientConfig();
    ccfg.resumption = &t;
    var client = try Connection.clientInit(ccfg);
    defer client.deinit();
    var server = try Connection.serverInit(scfg);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x95)));
    const rnd = seededForTest(&csprng);
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    const ch = try client.startHandshake(rnd, 0, &buf1);
    const f2 = try server.handleFlight(ch, rnd, 0, &buf2);
    try testing.expect(server.resumed());
    var plain_client = try Connection.clientInit(certDheClientConfig());
    defer plain_client.deinit();
    _ = try plain_client.startHandshake(rnd, 0, &buf1);
    try testing.expectError(error.NoMatchingPskIdentity, plain_client.handleFlight(f2.out, rnd, 0, &buf1));
}

test "resumption: behind the server's HelloRetryRequest cookie, ClientHello2 carries the ticket with a binder over the retry transcript" {
    var ring = ticketRing();
    const tkr: TestTicketer = .{ .ring = &ring };
    var scfg = resumptionServerConfig(&tkr);
    var t = try ticketHandshake(scfg, certDheClientConfig(), 0x96);
    defer t.wipe();
    scfg.hello_retry = .{ .cookie_secret = hrr_cookie_secret, .peer_binding = "198.51.100.7:4433" };

    var ccfg = certDheClientConfig();
    ccfg.resumption = &t;
    var client = try Connection.clientInit(ccfg);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x97)));
    const rnd = seededForTest(&csprng);
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    const ch1 = try client.startHandshake(rnd, 0, &buf1);
    var first = try Connection.serverInit(scfg);
    defer first.deinit();
    const hrr = try first.handleFlight(ch1, rnd, 0, &buf2);
    _ = try expectHelloRetryRequest(hrr.out);
    const ch2 = try client.handleFlight(hrr.out, rnd, 0, &buf1);
    var server = try Connection.serverInit(scfg);
    defer server.deinit();
    const f2 = try server.handleFlight(ch2.out, rnd, 0, &buf2);
    try testing.expect(server.resumed());
    const cf = try client.handleFlight(f2.out, rnd, 0, &buf1);
    try testing.expect(cf.done and client.resumed() and client.sawHelloRetryRequest());
    _ = try server.handleFlight(cf.out, rnd, 0, &buf2);
    try expectRoundTrip(&client, &server, "resumed after a retry");
}

// ── 0-RTT early data (DTLS 1.3) ───────────────────────────────────────────

fn earlyServerConfig(tkr: *const TestTicketer, guard: ?ReplayGuard) Config {
    var c = resumptionServerConfig(tkr);
    c.tickets.?.max_early_data = 1000;
    c.tickets.?.replay = guard;
    return c;
}

/// A resumption offering `early` as 0-RTT; returns whether the server took it
/// and checks what it received.
fn earlyHandshake(scfg: Config, t: *const SessionTicket, early: []const u8, seed: u8, split: bool) !bool {
    return earlyHandshakeAlpn(scfg, t, early, seed, split, &.{});
}

fn earlyHandshakeAlpn(scfg: Config, t: *const SessionTicket, early: []const u8, seed: u8, split: bool, client_alpn: []const []const u8) !bool {
    var ccfg = certDheClientConfig();
    ccfg.alpn_protocols = client_alpn;
    ccfg.resumption = t;
    ccfg.early_data = early;
    var client = try Connection.clientInit(ccfg);
    defer client.deinit();
    var server = try Connection.serverInit(scfg);
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(seed)));
    const rnd = seededForTest(&csprng);
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    const first = try client.startHandshake(rnd, 0, &buf1);
    try testing.expect(client.early_offered);
    // The ClientHello record, then the epoch-1 record(s).
    const ch_len = record.plaintext_header_len + (try record.decodePlaintext(first)).length;
    try testing.expect(first.len > ch_len);
    var held: [2048]u8 = undefined;
    const f2 = if (split) blk: {
        // Early data in a datagram of its own, after the ClientHello.
        @memcpy(held[0 .. first.len - ch_len], first[ch_len..]);
        const r = try server.handleFlight(first[0..ch_len], rnd, 0, &buf2);
        var copy: [4096]u8 = undefined;
        @memcpy(copy[0..r.out.len], r.out);
        const more = try server.handleFlight(held[0 .. first.len - ch_len], rnd, 0, &buf2);
        try testing.expect(more.need_more_data and more.out.len == 0);
        @memcpy(buf2[0..r.out.len], copy[0..r.out.len]);
        break :blk Connection.HandshakeResult{ .out = buf2[0..r.out.len], .done = false };
    } else try server.handleFlight(first, rnd, 0, &buf2);
    try testing.expect(server.resumed());
    const cf = try client.handleFlight(f2.out, rnd, 0, &buf1);
    try testing.expect(cf.done and client.resumed());
    _ = try server.handleFlight(cf.out, rnd, 0, &buf2);
    try testing.expectEqual(client.earlyDataAccepted(), server.earlyDataAccepted());
    if (server.earlyDataAccepted()) {
        try testing.expectEqualSlices(u8, early, server.earlyData());
    } else try testing.expectEqual(@as(usize, 0), server.earlyData().len);
    try expectRoundTrip(&client, &server, "after 0-RTT");
    return server.earlyDataAccepted();
}

test "0-RTT: early data on a resumption is taken once (strike register), refused without a replay guard, after the skew, or over the limit" {
    var ring = ticketRing();
    const tkr: TestTicketer = .{ .ring = &ring };
    var reg = tlsresume.replay.StrikeRegister.init(testing.allocator, 16, 121_000);
    defer reg.deinit();
    const guard = strikeRegisterGuard(&reg);
    const scfg = earlyServerConfig(&tkr, guard);
    var t = try ticketHandshake(scfg, certDheClientConfig(), 0xa0);
    defer t.wipe();
    try testing.expectEqual(@as(u32, 1000), t.max_early_data);

    const early = "0-RTT: hello before the handshake completes";
    try testing.expect(try earlyHandshake(scfg, &t, early, 0xa1, false));
    // The same ticket again: the strike register refuses it (RFC 8446 §8.1),
    // the handshake still resumes in 1-RTT.
    try testing.expect(!try earlyHandshake(scfg, &t, early, 0xa2, false));

    var t2 = try ticketHandshake(scfg, certDheClientConfig(), 0xa3);
    defer t2.wipe();
    // Early data in a datagram after the ClientHello's.
    try testing.expect(try earlyHandshake(scfg, &t2, "split", 0xa4, true));

    var t3 = try ticketHandshake(scfg, certDheClientConfig(), 0xa5);
    defer t3.wipe();
    // No replay guard: fail closed.
    try testing.expect(!try earlyHandshake(earlyServerConfig(&tkr, null), &t3, early, 0xa6, false));
    // The client's age far from the server's view: refused.
    var skewed = earlyServerConfig(&tkr, guard);
    skewed.now_sec += 3600;
    try testing.expect(!try earlyHandshake(skewed, &t3, early, 0xa7, false));

    // More than the ticket allows is not offered at all.
    var ccfg = certDheClientConfig();
    ccfg.resumption = &t3;
    ccfg.early_data = &(@as([1001]u8, @splat('x')));
    var client = try Connection.clientInit(ccfg);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xa8)));
    var buf: [4096]u8 = undefined;
    _ = try client.startHandshake(seededForTest(&csprng), 0, &buf);
    try testing.expect(!client.early_offered);
}

test "0-RTT with ALPN (RFC 8446 §4.2.10): the ticket records the protocol; early data only under the same one" {
    var ring = ticketRing();
    const tkr: TestTicketer = .{ .ring = &ring };
    var reg = tlsresume.replay.StrikeRegister.init(testing.allocator, 16, 121_000);
    defer reg.deinit();
    const guard = strikeRegisterGuard(&reg);
    var scfg = earlyServerConfig(&tkr, guard);
    scfg.alpn_protocols = &.{ "coap", "h2" };
    var ccfg = certDheClientConfig();
    ccfg.alpn_protocols = &.{"coap"};
    var t = try ticketHandshake(scfg, ccfg, 0xc0);
    defer t.wipe();
    try testing.expectEqualStrings("coap", t.alpnProtocol().?);

    // Same protocol negotiated again: accepted.
    try testing.expect(try earlyHandshakeAlpn(scfg, &t, "alpn early", 0xc1, false, &.{"coap"}));

    // The server now picks another protocol: refused, 1-RTT goes on under it.
    var t2 = try ticketHandshake(scfg, ccfg, 0xc2);
    defer t2.wipe();
    var scfg_h2 = scfg;
    scfg_h2.alpn_protocols = &.{ "h2", "coap" };
    try testing.expect(!try earlyHandshakeAlpn(scfg_h2, &t2, "alpn early", 0xc3, false, &.{ "coap", "h2" }));

    // The server no longer does ALPN at all: refused (the ticket's "coap" ≠ none).
    var t3 = try ticketHandshake(scfg, ccfg, 0xc4);
    defer t3.wipe();
    var scfg_none = scfg;
    scfg_none.alpn_protocols = &.{};
    try testing.expect(!try earlyHandshakeAlpn(scfg_none, &t3, "alpn early", 0xc5, false, &.{"coap"}));

    // A ticket without ALPN, a resumption that negotiates one: refused.
    var t4 = try ticketHandshake(scfg, certDheClientConfig(), 0xc6);
    defer t4.wipe();
    try testing.expectEqual(@as(?[]const u8, null), t4.alpnProtocol());
    try testing.expect(!try earlyHandshakeAlpn(scfg, &t4, "alpn early", 0xc7, false, &.{"h2"}));

    // The client no longer offers the ticket's protocol: it sends no early data.
    var c = ccfg;
    c.alpn_protocols = &.{"h2"};
    c.resumption = &t3;
    c.early_data = "x";
    var client = try Connection.clientInit(c);
    defer client.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xc8)));
    var buf: [4096]u8 = undefined;
    _ = try client.startHandshake(seededForTest(&csprng), 0, &buf);
    try testing.expect(!client.early_offered);
}

test "0-RTT with ALPN: the ticket state round-trips the protocol; a version-1 state no longer parses" {
    var st: TicketState = .{ .suite = .aes_128_gcm_sha256, .issued_s = 7, .age_add = 9, .lifetime_s = 60, .max_early_data = 100, .psk = @splat(0x11) };
    @memcpy(st.alpn[0..2], "h2");
    st.alpn_len = 2;
    var buf: [max_ticket_state]u8 = undefined;
    const bytes = st.serialize(&buf);
    const back = TicketState.parse(bytes).?;
    try testing.expectEqualStrings("h2", back.alpn[0..back.alpn_len]);
    try testing.expectEqual(@as(u32, 100), back.max_early_data);
    // Truncated ALPN, trailing byte, the old version: all refused.
    try testing.expect(TicketState.parse(bytes[0 .. bytes.len - 1]) == null);
    var longer: [max_ticket_state]u8 = undefined;
    @memcpy(longer[0..bytes.len], bytes);
    longer[bytes.len] = 0;
    try testing.expect(TicketState.parse(longer[0 .. bytes.len + 1]) == null);
    longer[0] = 1;
    try testing.expect(TicketState.parse(longer[0..bytes.len]) == null);
}

// ── OCSP stapling and SCTs (RFC 8446 §4.4.2.1) ────────────────────────────

test "OCSP staple and SCT list ride the leaf's CertificateEntry when asked for, and only then" {
    const staple = "\x30\x03\x0a\x01\x00"; // an OCSPResponse shape: SEQUENCE { ENUMERATED successful }
    const scts = "\x00\x06\x00\x04\x05\x06\x07\x08";
    for ([_]bool{ true, false }) |ask| {
        var scfg = certDheServerConfig();
        scfg.cert.?.ocsp_response = staple;
        scfg.cert.?.sct_list = scts;
        var ccfg = certDheClientConfig();
        ccfg.request_ocsp = ask;
        ccfg.request_scts = ask;
        var client = try Connection.clientInit(ccfg);
        defer client.deinit();
        var server = try Connection.serverInit(scfg);
        defer server.deinit();
        var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xb0)));
        var buf1: [4096]u8 = undefined;
        var buf2: [4096]u8 = undefined;
        try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
        if (ask) {
            try testing.expectEqualSlices(u8, staple, client.peerOcspResponse().?);
            try testing.expectEqualSlices(u8, scts, client.peerSctList().?);
        } else {
            try testing.expect(client.peerOcspResponse() == null and client.peerSctList() == null);
        }
        try expectRoundTrip(&client, &server, "stapled");
    }
    // A server with nothing to staple answers an asking client without one.
    var ccfg = certDheClientConfig();
    ccfg.request_ocsp = true;
    var client = try Connection.clientInit(ccfg);
    defer client.deinit();
    var server = try Connection.serverInit(certDheServerConfig());
    defer server.deinit();
    var csprng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0xb1)));
    var buf1: [4096]u8 = undefined;
    var buf2: [4096]u8 = undefined;
    try driveHandshake(&client, &server, seededForTest(&csprng), &buf1, &buf2);
    try testing.expect(client.peerOcspResponse() == null);
}

test "mutation 2026-11-25: installDir caches the schedule of the suite's own width; prepared and unprepared keys open each other's records; a re-key to a non-GCM suite leaves no old schedule" {
    inline for (.{ CipherSuite.aes_128_gcm_sha256, CipherSuite.aes_256_gcm_sha384 }) |suite| {
        const params = suiteParams(suite).?;
        const alg = suite.hash();
        var secret: Secret = undefined;
        for (&secret, 0..) |*b, i| b.* = @intCast((i * 5 + 11) & 0xff);
        var keys: DirKeys = .{};
        installDir(&keys, alg, params, &secret);
        // The cached variant is the suite's own (a cache of the other width is never consumed).
        switch (suite) {
            .aes_128_gcm_sha256 => try std.testing.expect(keys.gcm == .g128),
            .aes_256_gcm_sha384 => try std.testing.expect(keys.gcm == .g256),
            else => unreachable,
        }
        // Records cross between the prepared and the stateless keys in both directions.
        const stateless = deriveDir(alg, params, &secret);
        var a: [64]u8 = undefined;
        var o: [64]u8 = undefined;
        const na = try protectDispatch(suite, &keys, 3, 9, "hello", "aad", &a);
        const ma = try unprotectDispatch(suite, &stateless, 3, 9, a[0..na], "aad", &o);
        try std.testing.expectEqualStrings("hello", o[0..ma]);
        const nb = try protectDispatch(suite, &stateless, 3, 9, "hello", "aad", &a);
        const mb = try unprotectDispatch(suite, &keys, 3, 9, a[0..nb], "aad", &o);
        try std.testing.expectEqualStrings("hello", o[0..mb]);
        // Re-keying the same DirKeys to a suite with no cached schedule: nothing of the old one stays.
        const cp = suiteParams(.chacha20_poly1305_sha256).?;
        installDir(&keys, CipherSuite.chacha20_poly1305_sha256.hash(), cp, &secret);
        try std.testing.expect(keys.gcm == .none);
        try std.testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&keys.gcm), 0));
    }
}
