// SPDX-License-Identifier: MIT

//! tlsserver.server — the sans-I/O TLS 1.3 server: a full (EC)DHE handshake
//! with a certificate (RFC 8446 §2, Figure 1), then application data.
//!
//! The caller owns the I/O. It hands received octets to `feed`, which says
//! how many it is done with and what happened; whatever the server wants to
//! send accumulates in `pendingOutput` until the caller writes it out and
//! `discardOutput`s it. Two buffers come from the caller: the handshake
//! joiner (`inbound.Joiner.bufferLen`) and the output buffer, which must
//! hold the server's whole first flight (`minOutputLen`).
//!
//! Negotiation follows rustls 0.23 (the scope reference):
//!
//! - **version** TLS 1.3 only — no `supported_versions` with 0x0304, or a
//!   `legacy_version` below 0x0301, is `protocol_version`, checked before
//!   anything else;
//! - **certificate** fixed, or chosen by a callback from the SNI and the
//!   ClientHello (none chosen: `access_denied`); the signature scheme is
//!   the key's first candidate (or `CertifiedKey.signature_schemes` entry)
//!   the client offers and the key can produce
//!   (`certverify.canSign`: a 1024-bit RSA key has no `rsa_pss_rsae_sha512`;
//!   `handshake_failure` if none, or no `signature_algorithms` at all);
//! - **cipher suite** the client's first that the server enables
//!   (`Config.server_suite_order`, `Config.server_order` or
//!   `Config.prioritize_chacha`: the server's
//!   first that the client offers);
//! - **group** an enabled hybrid the client sent a share for
//!   (`Config.prefer_hybrid`), else the client's first `supported_groups`
//!   entry the server enables, or a P-384 share of the client where that is a
//!   256-bit curve (`Config.prefer_p384`; `Config.server_order`: the server's
//!   first the client supports; no `supported_groups` or no `key_share` at all is
//!   `missing_extension`, RFC 8446 §9.2); without a share for it the
//!   server sends a HelloRetryRequest naming it (no cookie, RFC 8446
//!   §4.1.4); a key_share entry for a group the client does not list, or
//!   for an obsolete one (RFC 8446 §4.2.7), is `illegal_parameter`;
//! - **second ClientHello** (after a HelloRetryRequest) must carry a share
//!   for the group asked for, still offer the suite named, the same SNI and
//!   no `early_data` (`illegal_parameter` otherwise; rustls re-chooses suite
//!   and group, RFC 8446 §4.1.4/§4.2.8 bind them); the transcript starts
//!   with `message_hash` (RFC 8446 §4.4.1). A ClientHello that triggers the
//!   retry must end its record flight (`unexpected_message`);
//! - **ALPN** the server's first protocol the client offers; none in
//!   common while the server has some is `no_application_protocol`;
//! - a compatibility `change_cipher_spec` follows the first ServerHello
//!   or HelloRetryRequest (one per connection, as rustls); the
//!   EncryptedExtensions acknowledge a DNS-name SNI with an empty
//!   `server_name` and carry the ALPN choice; an OCSP response is stapled
//!   to the leaf if the client asked for one.
//!
//!
//! With `Config.tickets` set, the server resumes sessions (RFC 8446 §2.2),
//! as rustls:
//!
//! - **tickets** `Tickets.count` NewSessionTickets follow the client's
//!   Finished in one record (none if the client does not offer
//!   `psk_dhe_ke`), each with a GREASE extension (RFC 8701); each is a
//!   `tlsresume.select.SessionState` sealed by the `Ticketer`, with this
//!   server's fields behind it (SNI, ALPN, suite);
//! - **resumption** the first offered identity that opens, has the
//!   negotiated suite and the same SNI and is younger than
//!   `Tickets.lifetime_s` is the PSK (`tlsresume.select.selectPsk`); its
//!   binder not verifying is `decrypt_error` (RFC 8446 §4.2.11). Only
//!   `psk_dhe_ke`: a fresh (EC)DHE runs on every resumption. The reported
//!   ticket age is not checked (no early data is taken). A resumed handshake
//!   sends no Certificate or CertificateVerify and no SNI acknowledgement.
//!
//! After the handshake (RFC 8446 §4.6.3) a client KeyUpdate turns the receive
//! key over; `update_requested` is answered with the server's own KeyUpdate
//! (one, however many requests arrive before it goes out — rustls). At most
//! `max_key_updates` KeyUpdates may come between two application-data
//! records (rustls, BoringSSL `kMaxKeyUpdates`). The server turns its send
//! key over by itself at `max_records_per_key`, asking the client to do the
//! same (rustls `refresh_traffic_keys`), or when the caller asks
//! (`keyUpdate`).
//!
//! With `Config.client_auth` set, a full handshake asks for a client
//! certificate (RFC 8446 §4.3.2), as rustls:
//!
//! - **request** a CertificateRequest follows the EncryptedExtensions, with
//!   an empty context, `ClientAuth.schemes` and the CA names given; none on
//!   a resumption;
//! - **chain** an empty one is `certificate_required` when the
//!   certificate is mandatory, otherwise the client goes on unauthenticated;
//!   a non-empty one's leaf must have a key the server verifies and, if it
//!   has a `keyUsage`, `digitalSignature` (BoringSSL; `unsupported_certificate`),
//!   then the chain goes to the `ClientCertVerifier` (its refusal is its
//!   alert), then the CertificateVerify over the transcript through it must
//!   use a scheme of `ClientAuth.schemes` that TLS 1.3 allows (no RSA PKCS#1
//!   v1.5, RFC 8446 §4.4.3) and suits the leaf's key (`illegal_parameter`
//!   otherwise) and verify (`decrypt_error`);
//! - **identity** the leaf is `peerCertificate` once its CertificateVerify
//!   verified; tickets carry it, so a resumption is as authenticated as
//!   the handshake that issued the ticket (rustls keeps the whole chain;
//!   here only the leaf is kept). With a mandatory certificate, a ticket
//!   without one is not resumed (stricter than rustls, which resumes it).
//!
//! With `Config.early_data` set (and tickets), a resumption takes 0-RTT
//! early data (RFC 8446 §2.3, §4.2.10), as BoringSSL decides it
//! (`EarlyDataReason`): the first identity offered, resumed with the
//! ticket's ALPN protocol, a ticket issued with `max_early_data_size`, a
//! reported age within `EarlyData.max_age_skew_s`, no HelloRetryRequest —
//! and then the `ReplayGuard` admitting the ticket (single use, RFC 8446
//! §8.1). The EncryptedExtensions acknowledge it; `early_data` events carry
//! up to the ticket's `max_early_data_size` octets until the client's
//! EndOfEarlyData, and the server may write half-RTT data meanwhile
//! (`canWrite`). Early data not taken is skipped
//! (`inbound.Inbound.skip_early`, 2^14 octets or `max_size`).

const std = @import("std");
const sha2 = @import("sha2");
const tls13 = @import("tls13");
const rsa = @import("rsa");
const record = @import("record.zig");
const alert = @import("alert.zig");
const inbound = @import("inbound.zig");
const outbound = @import("outbound.zig");
const hello = @import("hello.zig");
const messages = @import("messages.zig");
const burn = @import("burn.zig");
const zeroize = @import("zeroize.zig").zeroize;
const clientauth = @import("clientauth.zig");
const fingerprint = @import("fingerprint.zig");
pub const delegated = @import("delegated.zig");
pub const ech = @import("ech.zig");
const tlsresume = @import("tlsresume");
const aesgcm = @import("aesgcm");

const certverify = tls13.certverify;
const kex = tls13.kex;
const ks = tls13.keyschedule.tls13;
const Sha256 = sha2.Sha256;
const Sha384 = sha2.Sha384;
const HmacSha256 = std.crypto.auth.hmac.Hmac(sha2.Sha256);
const HmacSha384 = std.crypto.auth.hmac.Hmac(sha2.Sha384);

/// A certificate chain (DER, leaf first) and the leaf's signing key.
/// RFC 7250 `CertificateType` values (IANA TLS Certificate Types).
pub const cert_type_x509: u8 = 0;
pub const cert_type_raw_public_key: u8 = 2;

pub const CertifiedKey = struct {
    /// The X.509 chain, leaf first — or, with `raw_public_key`, one entry:
    /// the DER SubjectPublicKeyInfo of `key`.
    chain: []const []const u8,
    /// RFC 7250: the server authenticates with the bare public key
    /// (`chain[0]`), not a certificate (rustls `only_raw_public_keys`). Only
    /// a client that offers RawPublicKey in `server_certificate_type` is
    /// taken (others get `handshake_failure`); no OCSP staple or SCT list
    /// is sent.
    raw_public_key: bool = false,
    /// Borrowed (`certverify.SecretKey` holds pointers): must outlive the
    /// connections that use it. Null exactly when `offload` is set.
    key: ?certverify.SecretKey,
    /// The key lives elsewhere — an HSM, a KMS, a signing service, another
    /// thread (BoringSSL `SSL_PRIVATE_KEY_METHOD`, s2n async pkey, picotls
    /// async sign; rustls signs synchronously in the handshake): `feed`
    /// stops with `signature_needed` after queueing the Certificate, the
    /// caller signs `Server.signatureRequest` and hands the signature to
    /// `Server.provideSignature`, and the handshake goes on.
    offload: ?Offload = null,
    /// RFC 9345: this is a delegated credential — `chain` is the issuing
    /// certificate's (whose leaf carries DelegationUsage), `key` (or
    /// `offload`) the credential's key, and this the `DelegatedCredential`
    /// the leaf's key signed (`delegated.issue`). Used only with a client
    /// whose `delegated_credential` offers its scheme and whose
    /// `signature_algorithms` offer the leaf's signature over it (BoringSSL's
    /// credential rules; `firstUsableKey` then moves on to the next key). It
    /// travels as the leaf's `delegated_credential` extension; the
    /// CertificateVerify is the credential key's. Call `checkDelegated` once
    /// when loading it (signature, key, DelegationUsage); `check` only parses.
    delegated_credential: ?[]const u8 = null,
    /// A DER OCSPResponse to staple on the leaf when the client asks
    /// (RFC 8446 §4.4.2.1). Empty counts as none (rustls). The module does
    /// not parse it: refreshing it before it expires is the caller's job.
    ocsp_response: ?[]const u8 = null,
    /// A `SignedCertificateTimestampList` (RFC 6962 §3.3, with its 2-octet
    /// length) to send on the leaf when the client asks (§3.3.1). Empty
    /// counts as none.
    sct_list: ?[]const u8 = null,
    /// The CertificateVerify schemes this key may sign with, most
    /// preferred first (BoringSSL `SSL_CREDENTIAL_set1_signing_algorithm_prefs`,
    /// rustls `SigningKey::choose_scheme`); null: every scheme the key can
    /// produce, in `certverify.candidateSchemes` order. Schemes the key
    /// cannot produce and the ones TLS 1.3 forbids (RSA PKCS#1 v1.5,
    /// SHA-1) are skipped.
    signature_schemes: ?[]const u16 = null,
    /// An RSA key's base-blinding cache (`certverify.SignOptions.rsa_blinding`,
    /// OpenSSL's per-key `BN_BLINDING`): each RSA-PSS CertificateVerify
    /// reuses its pair instead of a fresh `r`, its inverse and `r^e` (~5 %
    /// of an RSA-2048 signature, 2026-11-21). Mutable, secret and not
    /// thread-safe: every connection signing with this `CertifiedKey` uses
    /// it, so give each thread its own `CertifiedKey` (and cache), or none.
    /// Null: a fresh blinding per signature.
    rsa_blinding: ?*rsa.BlindingCache = null,
    /// The Certificate message compressed ahead of time (RFC 8879), in the
    /// server's order of preference: the first one whose algorithm the
    /// client's `compress_certificate` offers and whose staples are the ones
    /// this handshake sends goes as a CompressedCertificate; with none, the
    /// Certificate goes uncompressed. Each is `uncompressedCertificate`'s
    /// output for its `staples`, compressed by the caller (rustls compresses
    /// per handshake behind a cache; here no compressor runs in the
    /// handshake). Replacing the chain, the OCSP staple or the SCT list
    /// means compressing again: give each entry its `digest` and `check`
    /// refuses one that no longer matches. Without it `check` sees only a
    /// length that changed, so a same-length replacement (a refreshed
    /// staple usually is one) left uncompressed would reach compressing
    /// clients stale.
    compressed_certificates: []const CompressedCertificate = &.{},

    /// What the leaf carries in a Certificate message: the OCSP staple and
    /// the SCT list go only to a client that asked for them.
    pub const Staples = struct {
        ocsp: bool = false,
        sct: bool = false,
    };

    pub const Offload = struct {
        /// The CertificateVerify schemes the key behind the signer can make,
        /// most preferred first; those of `certverify.SignatureScheme` only
        /// (others are skipped). It replaces `signature_schemes`.
        schemes: []const u16,
        /// Check every signature against the leaf's public key before it
        /// goes out (s2n `S2N_ASYNC_PKEY_VALIDATION_STRICT`): a signer that
        /// answers for the wrong key or garbles the signature fails the
        /// handshake here with `internal_error`, not at the client as
        /// `decrypt_error`. A verification costs about as much as a
        /// signature for ECDSA, a few percent of one for RSA.
        verify: bool = true,

        /// The longest signature of `schemes` (0: none known).
        fn maxSignatureLen(self: Offload) usize {
            var n: usize = 0;
            for (self.schemes) |s| n = @max(n, certverify.maxSignatureLen(@fromBackingInt(s)));
            return n;
        }
    };

    pub const CompressedCertificate = struct {
        /// `CertificateCompressionAlgorithm` (zlib 1, brotli 2, zstd 3).
        algorithm: u16,
        /// The staples in the compressed message (a staple the key does not
        /// hold cannot be in it).
        staples: Staples = .{},
        /// `uncompressedCertificate(…, staples).len`.
        uncompressed_len: u24,
        /// SHA-256 of `uncompressedCertificate(…, staples)` (or
        /// `certificateDigest(staples)`), compared by `check`; null: only
        /// the length is.
        digest: ?[32]u8 = null,
        /// `opaque compressed_certificate_message<1..2^24-1>`.
        data: []const u8,
    };

    pub const CheckError = error{
        /// No certificate, or more than `max_chain_len`.
        ChainLength,
        /// An empty certificate or one over 2^24-1 octets.
        CertificateLength,
        /// The Certificate message over its 2^24-1 octets.
        ChainTooLong,
        /// Not a well-formed `SignedCertificateTimestampList`: a length
        /// that does not add up, an empty list or an empty SCT.
        InvalidSctList,
        /// The leaf's OCSP staple and SCT list together overflow its
        /// `extensions<0..2^16-1>`.
        LeafExtensionsTooLong,
        /// `raw_public_key`, and `chain[0]` is not a DER
        /// SubjectPublicKeyInfo (or there is more than one entry:
        /// `ChainLength`).
        InvalidRawPublicKey,
        /// A compressed certificate that is empty or longer than a
        /// CompressedCertificate's 2^24-1 octets hold, or under the
        /// reserved algorithm 0.
        CompressedLength,
        /// Neither `key` nor `offload`, or both; or `offload` with no
        /// scheme `certverify` knows.
        SigningKey,
        /// `delegated_credential` malformed, valid over 7 days, of a scheme
        /// other than ECDSA or Ed25519, or beside a raw public key.
        DelegatedCredential,
        /// A compressed certificate whose `uncompressed_len` (or `digest`)
        /// is not the message it stands for (compressed before the chain
        /// or the staples changed), or with a staple the key does not hold.
        CompressedStale,
    };

    pub const max_chain_len = 16;

    /// What the handshake would refuse with `internal_error`, reported
    /// up front: call it when loading the certificate (a `select`
    /// callback's keys are checked again at every handshake).
    /// secret-api-ok: tests whether `key` is null (the union holds pointers), never reads key bytes.
    pub fn check(self: *const CertifiedKey) CheckError!void {
        if (self.chain.len == 0 or self.chain.len > max_chain_len) return error.ChainLength;
        if ((self.key == null) == (self.offload == null)) return error.SigningKey;
        if (self.offload) |o| if (o.maxSignatureLen() == 0) return error.SigningKey;
        if (self.delegated_credential) |dc| {
            const c = delegated.parse(dc) catch return error.DelegatedCredential;
            if (c.valid_time > delegated.max_valid_time_s or !delegated.schemeAllowed(c.scheme) or self.raw_public_key)
                return error.DelegatedCredential;
        }
        if (self.raw_public_key) {
            if (self.chain.len != 1) return error.ChainLength;
            _ = x509.parseSpki(self.chain[0]) catch return error.InvalidRawPublicKey;
        }
        // `certificate_request_context` (1) ‖ `certificate_list<0..2^24-1>`.
        var body: usize = 1 + 3;
        for (self.chain) |c| {
            if (c.len == 0 or c.len > std.math.maxInt(u24)) return error.CertificateLength;
            body += 3 + c.len + 2;
        }
        var exts: usize = 0;
        if (self.delegated_credential) |dc| exts += 4 + dc.len;
        if (self.ocspStaple()) |o| exts += 4 + 1 + 3 + o.len;
        if (self.sctList()) |l| {
            if (!validSctList(l)) return error.InvalidSctList;
            exts += 4 + l.len;
        }
        if (exts > std.math.maxInt(u16)) return error.LeafExtensionsTooLong;
        if (body + exts > std.math.maxInt(u24)) return error.ChainTooLong;
        for (self.compressed_certificates) |c| {
            if (c.algorithm == 0 or c.data.len == 0 or c.data.len > std.math.maxInt(u24) - (2 + 3 + 3)) return error.CompressedLength;
            const len = self.certificateBodyLen(c.staples) orelse return error.CompressedStale;
            if (c.uncompressed_len != len) return error.CompressedStale;
            if (c.digest) |d| if (!std.mem.eql(u8, &d, &(self.certificateDigest(c.staples) orelse return error.CompressedStale))) return error.CompressedStale;
        }
    }

    pub const DelegatedError = delegated.Error || error{
        /// No `delegated_credential`.
        NotDelegated,
        /// `key` is not the credential's key.
        KeyMismatch,
    };

    /// RFC 9345, once when loading: the credential's own checks
    /// (`delegated.check`: valid at most 7 days, an allowed scheme, the
    /// leaf's signature over it; DelegationUsage is the client's to check,
    /// `delegated.hasDelegationUsage`) and that
    /// `key` is the credential's (a signature made with it verifies under the
    /// credential's public key; an `offload` key is the signer's to keep).
    pub fn checkDelegated(self: *const CertifiedKey) DelegatedError!void {
        const dc = self.delegated_credential orelse return error.NotDelegated;
        _ = try delegated.check(dc, self.chain[0]);
        try self.checkDelegatedKey();
    }

    /// `checkDelegated` without the leaf's signature over the credential:
    /// parses, at most 7 days, an allowed scheme, `key` the credential's.
    // secret-api-ok: signs a fixed public message with `key` (the union holds pointers; `certverify.signContent` burns its frames).
    pub fn checkDelegatedKey(self: *const CertifiedKey) DelegatedError!void {
        const dc = self.delegated_credential orelse return error.NotDelegated;
        const c = try delegated.parse(dc);
        if (c.valid_time > delegated.max_valid_time_s) return error.ValidTooLong;
        if (!delegated.schemeAllowed(c.scheme)) return error.UnsupportedAlgorithm;
        const key = self.key orelse return;
        const scheme: certverify.SignatureScheme = @fromBackingInt(c.scheme);
        if (!certverify.canSign(key, scheme)) return error.KeyMismatch;
        const probe = "tlsserver: the delegated credential's key";
        var sig_buf: [certverify.max_signature_len]u8 = undefined;
        const sig = certverify.signContent(scheme, key, probe, null, &sig_buf) catch return error.KeyMismatch;
        const public = clientauth.rawPublicKey(c.spki) catch return error.KeyMismatch;
        certverify.verifyContent(scheme, public, probe, sig) catch return error.KeyMismatch;
    }

    /// SHA-256 of `uncompressedCertificate(…, staples)` without the buffer:
    /// for `CompressedCertificate.digest`. Null: a staple the key does not
    /// hold, or a length that does not fit its wire field (what `check`
    /// refuses; total without it).
    pub fn certificateDigest(self: *const CertifiedKey, staples: Staples) ?[32]u8 {
        const body = self.certificateBodyLen(staples) orelse return null;
        var h: Sha256 = .init(.{});
        var be: [4]u8 = undefined;
        h.update(&.{0}); // certificate_request_context: empty
        std.mem.writeInt(u24, be[0..3], std.math.cast(u24, body - 1 - 3) orelse return null, .big);
        h.update(be[0..3]);
        for (self.chain, 0..) |der, i| {
            std.mem.writeInt(u24, be[0..3], std.math.cast(u24, der.len) orelse return null, .big);
            h.update(be[0..3]);
            h.update(der);
            const ocsp = if (i == 0 and staples.ocsp) self.ocspStaple().? else null;
            const sct = if (i == 0 and staples.sct) self.sctList().? else null;
            const dc = if (i == 0) self.delegated_credential else null;
            var exts: usize = 0;
            if (dc) |d| exts += 4 + d.len;
            if (ocsp) |o| exts += 4 + 1 + 3 + o.len;
            if (sct) |l| exts += 4 + l.len;
            std.mem.writeInt(u16, be[0..2], std.math.cast(u16, exts) orelse return null, .big);
            h.update(be[0..2]);
            if (dc) |d| {
                std.mem.writeInt(u16, be[0..2], delegated.ext_delegated_credential, .big);
                h.update(be[0..2]);
                std.mem.writeInt(u16, be[0..2], std.math.cast(u16, d.len) orelse return null, .big);
                h.update(be[0..2]);
                h.update(d);
            }
            if (ocsp) |o| {
                std.mem.writeInt(u16, be[0..2], 5, .big); // status_request
                h.update(be[0..2]);
                std.mem.writeInt(u16, be[0..2], std.math.cast(u16, 1 + 3 + o.len) orelse return null, .big);
                h.update(be[0..2]);
                h.update(&.{1}); // ocsp
                std.mem.writeInt(u24, be[0..3], std.math.cast(u24, o.len) orelse return null, .big);
                h.update(be[0..3]);
                h.update(o);
            }
            if (sct) |l| {
                std.mem.writeInt(u16, be[0..2], 18, .big); // signed_certificate_timestamp
                h.update(be[0..2]);
                std.mem.writeInt(u16, be[0..2], std.math.cast(u16, l.len) orelse return null, .big);
                h.update(be[0..2]);
                h.update(l);
            }
        }
        return h.finalResult();
    }

    /// The length of the Certificate message body with `staples` (null: a
    /// staple the key does not hold). `check` bounded it.
    fn certificateBodyLen(self: *const CertifiedKey, staples: Staples) ?usize {
        var body: usize = 1 + 3;
        for (self.chain) |c| body += 3 + c.len + 2;
        if (self.delegated_credential) |dc| body += 4 + dc.len;
        if (staples.ocsp) body += 4 + 1 + 3 + (self.ocspStaple() orelse return null).len;
        if (staples.sct) body += 4 + (self.sctList() orelse return null).len;
        return body;
    }

    /// The Certificate message body (without its 4-octet header) the
    /// handshake sends with `staples`: what RFC 8879 compresses, for
    /// `compressed_certificates`. Call `check` first.
    /// `InvalidChain`: what `check` refuses about the chain.
    pub fn uncompressedCertificate(self: *const CertifiedKey, out: []u8, staples: Staples) error{ BufferTooSmall, InvalidStaples, InvalidChain }![]u8 {
        if (out.len < 4) return error.BufferTooSmall;
        var entries: [max_chain_len]messages.CertificateEntry = undefined;
        const m = self.certificateMessage(out, &entries, staples) catch |err| return switch (err) {
            error.BufferTooSmall => error.BufferTooSmall,
            error.InvalidStaples => error.InvalidStaples,
            error.FieldTooLong => error.InvalidChain,
        };
        return m[4..];
    }

    /// The Certificate message (header ‖ body) with `staples`.
    fn certificateMessage(self: *const CertifiedKey, out: []u8, entries: *[max_chain_len]messages.CertificateEntry, staples: Staples) (messages.Error || error{InvalidStaples})![]u8 {
        if (self.chain.len == 0 or self.chain.len > max_chain_len) return error.FieldTooLong;
        for (self.chain, 0..) |der, i| entries[i] = .{ .cert_data = der };
        const dc_ext = [1]messages.Extension{.{ .type = delegated.ext_delegated_credential, .data = self.delegated_credential orelse "" }};
        if (self.delegated_credential != null) entries[0].extensions = &dc_ext;
        if (staples.ocsp) entries[0].ocsp_response = self.ocspStaple() orelse return error.InvalidStaples;
        if (staples.sct) entries[0].sct_list = self.sctList() orelse return error.InvalidStaples;
        return messages.certificate(out, "", entries[0..self.chain.len]);
    }

    /// The staples a ClientHello gets: the ones it asks for that the key
    /// holds.
    fn staplesFor(self: *const CertifiedKey, ch: *const hello.ClientHello) Staples {
        // RFC 7250 §4.2: certificate status is not for a raw public key.
        if (self.raw_public_key) return .{};
        return .{
            .ocsp = ch.ocsp_requested and self.ocspStaple() != null,
            .sct = ch.sct_requested and self.sctList() != null,
        };
    }

    /// The first compressed certificate for these staples in an algorithm
    /// the client offers.
    fn compressedFor(self: *const CertifiedKey, ch: *const hello.ClientHello, staples: Staples) ?*const CompressedCertificate {
        const offered = ch.compressCertificate() orelse return null;
        for (self.compressed_certificates) |*c| {
            if (c.staples.ocsp == staples.ocsp and c.staples.sct == staples.sct and offered.contains(c.algorithm)) return c;
        }
        return null;
    }

    fn ocspStaple(self: *const CertifiedKey) ?[]const u8 {
        const o = self.ocsp_response orelse return null;
        return if (o.len == 0) null else o;
    }

    fn sctList(self: *const CertifiedKey) ?[]const u8 {
        const l = self.sct_list orelse return null;
        return if (l.len == 0) null else l;
    }
};

/// `SerializedSCT sct_list<1..2^16-1>`, each `opaque SerializedSCT<1..2^16-1>`.
fn validSctList(l: []const u8) bool {
    if (l.len < 2 or std.mem.readInt(u16, l[0..2], .big) != l.len - 2 or l.len == 2) return false;
    var i: usize = 2;
    while (i < l.len) {
        if (l.len - i < 2) return false;
        const n = std.mem.readInt(u16, l[i..][0..2], .big);
        if (n == 0 or n > l.len - i - 2) return false;
        i += 2 + n;
    }
    return true;
}

/// Chooses the certificate for a ClientHello. `sni` is the requested DNS
/// name (null when the client sent none or an IP literal); `ch` is valid
/// only during the call. Null refuses the connection (`access_denied`).
pub const CertificateSelector = struct {
    ctx: ?*anyopaque = null,
    select: *const fn (ctx: ?*anyopaque, sni: ?[]const u8, ch: *const hello.ClientHello) ?*const CertifiedKey,
};

/// For a `CertificateSelector` serving several keys (RSA, ECDSA, Ed25519)
/// under one name: the first of `keys`, in the server's order, that can
/// sign a CertificateVerify in a scheme the client offers (BoringSSL's
/// credential list). None can: `keys[0]`, so the handshake refuses with
/// `handshake_failure` as for a single key; null only for an empty list.
pub fn firstUsableKey(keys: []const CertifiedKey, ch: *const hello.ClientHello) ?*const CertifiedKey {
    if (keys.len == 0) return null;
    const offered = ch.signatureAlgorithms() orelse return &keys[0];
    for (keys) |*k| if (Server.chooseScheme(k, &offered, ch) != null) return k;
    return &keys[0];
}

pub const Config = struct {
    certificate: union(enum) {
        fixed: *const CertifiedKey,
        select: CertificateSelector,
    },
    /// The suites the server enables (the client's order decides, unless
    /// `server_order`).
    cipher_suites: []const record.CipherSuite = &default_cipher_suites,
    /// The groups the server enables, any of `supported_groups` (the
    /// client's order decides, unless `prefer_hybrid`, `prefer_p384` or
    /// `server_order`).
    groups: []const u16 = &default_groups,
    /// Take an enabled hybrid post-quantum group (`hybrid_groups`) the
    /// client sent a share for ahead of the client's own order, so a client
    /// that lists X25519 first and still sends an X25519MLKEM768 share gets
    /// the hybrid. Never asks for a share, so it costs no
    /// HelloRetryRequest. `false`: the client's order alone. `server_order`
    /// goes before it.
    prefer_hybrid: bool = true,
    /// When the client's order leads to X25519 or P-256, take an enabled group
    /// of `large_curve_groups` (P-384 in the defaults) the client sent a share
    /// for instead: NIST deprecated the curves below 384 bits on 2026-12-30.
    /// Never asks for a share, so it costs no HelloRetryRequest; a client with
    /// an X25519 share alone still gets X25519. To serve no 256-bit curve at
    /// all leave them out of `groups`. `server_order` goes before it.
    prefer_p384: bool = true,
    /// Choose the cipher suite and the group in the order of
    /// `cipher_suites` and `groups` instead of the client's (BoringSSL
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE`, which covers both; rustls
    /// `ignore_client_order`, suites only). A preferred group the client
    /// supports without a share costs a HelloRetryRequest. Implies
    /// `server_suite_order`.
    server_order: bool = false,
    /// Choose only the cipher suite in the order of `cipher_suites`
    /// (rustls `ignore_client_order`, Go's suite preference); the group
    /// still follows the client unless `server_order`, so no needless
    /// HelloRetryRequest. `server_order` implies it.
    server_suite_order: bool = false,
    /// `server_suite_order`, except that a client whose own first suite is
    /// a ChaCha20-Poly1305 one gets TLS_CHACHA20_POLY1305_SHA256 (when
    /// `cipher_suites` has it, wherever in it): such a client has no AES
    /// hardware, and AES-GCM in software would cost it several times as
    /// much (OpenSSL `SSL_OP_PRIORITIZE_CHACHA` beside
    /// `SSL_OP_CIPHER_SERVER_PREFERENCE`; Go and BoringSSL judge the client
    /// by its order too). Implies `server_suite_order`, so every other
    /// client gets the server's order; beside `server_order` the group
    /// still follows `groups`.
    prioritize_chacha: bool = false,
    /// Seal and open every record under the dead-stack burn
    /// (2.5 KiB of zeroing per AES-GCM record, 1 KiB per ChaCha20-Poly1305
    /// record besides that AEAD's own; `burn.zig`). It
    /// protects against the AES key schedule and GHASH residue the AEAD
    /// leaves in the dead stack below the caller between records. A caller
    /// that scrubs the whole stack itself, e.g. at connection close, may turn
    /// it off: the residue then lives until that scrub. Handshake steps
    /// always burn. Default on.
    record_burn: bool = true,
    /// The largest record content sent, in [`outbound.min_fragment`, 2^14]
    /// (rustls `max_fragment_size`, BoringSSL `SSL_set_max_send_fragment`);
    /// out of range is clamped. Records received may still be 2^14.
    max_fragment_len: u16 = record.max_plaintext_len,
    /// In the server's order of preference.
    alpn_protocols: []const []const u8 = &.{},
    /// MUST be a cryptographically secure source: it draws the server
    /// random, the ephemeral key-exchange secret and signing randomness.
    random: std.Random,
    /// Session tickets and resumption with them; null: neither (a
    /// `pre_shared_key` offer gets a full handshake).
    tickets: ?*const Tickets = null,
    /// Client certificates; null: none is asked for.
    client_auth: ?*const ClientAuth = null,
    /// 0-RTT early data on resumptions (with `tickets`); null: none is
    /// taken, and what a client sends is skipped.
    early_data: ?*const EarlyData = null,
    /// `Server.extractSecrets` may hand the record keys out (rustls
    /// `enable_secret_extraction`, for kTLS); false refuses it.
    enable_secret_extraction: bool = false,
    /// QUIC (RFC 9001; rustls `quic::ServerConnection`, Go `QUICServer`):
    /// no record layer — handshake messages go in and out per encryption
    /// level (`quicFeed`, `quicOutput`) and the QUIC stack takes each
    /// level's traffic secret (`quicSecret`) to protect its packets
    /// (zig-libs `quic-crypto`). Null: TLS over a byte stream.
    quic: ?*const Quic = null,
    /// Application data records start at one TCP segment and grow, so the
    /// first octets of a response can be decrypted before a whole 16 KiB
    /// record has arrived (Go `crypto/tls`, on by default there; s2n
    /// `s2n_connection_set_dynamic_record_threshold`; rustls has none).
    /// Null: every record up to `max_fragment_len`.
    dynamic_records: ?DynamicRecords = null,
    /// Keep the JA4 fingerprint of the (first) ClientHello for `ja4()`
    /// (`fingerprint.ja4`; a `CertificateSelector` can compute it itself, to
    /// refuse a client before anything is sent).
    ja4: bool = false,
    /// TLS Encrypted Client Hello (RFC 9849; Go `EncryptedClientHelloKeys`,
    /// BoringSSL `SSL_CTX_set1_ech_keys`; rustls serves none): a client's
    /// encrypted inner ClientHello is decrypted with these keys and the
    /// handshake is the inner one's (its SNI, ALPN, tickets); a declined
    /// offer gets `retry_configs`. Needs `Server.setEchBuffer`.
    ech: ?*const ech.Ech = null,
    /// HANDS OUT THE CONNECTION'S KEYS: every traffic and exporter secret,
    /// for an SSLKEYLOGFILE (RFC 9850) that lets the server's operator
    /// decrypt a capture — see `KeyLog`. For TLS records and `quic` alike.
    /// Null (the default): no secret leaves the module this way. Only the
    /// caller sets it; the module reads no environment variable.
    key_log: ?KeyLog = null,
    /// Keys of these kinds that a `CertifiedKey` holds (`key`) sign as an
    /// offloaded key does: the flight stops with `signature_needed`, and
    /// `SignatureRequest.key` names the key, for a caller that computes the
    /// signature on another thread (`certverify.signContent`) and answers
    /// with `provideSignature`. Nothing is copied: the key is read where it
    /// lies, so it outlives every signature that is on its way, also one
    /// whose connection has gone. Such a signature is not verified here
    /// (`Offload.verify` is for a key somebody else holds). The default
    /// takes none: every key the server holds signs inside `feed`.
    sign_elsewhere: SignElsewhere = .{},

    pub const SignElsewhere = struct {
        rsa: bool = false,
        ecdsa: bool = false,
        ed25519: bool = false,
        mldsa: bool = false,

        pub const all: SignElsewhere = .{ .rsa = true, .ecdsa = true, .ed25519 = true, .mldsa = true };

        // secret-api-ok: reads the union's tag, never the key it points to.
        pub fn takes(self: SignElsewhere, key: certverify.SecretKey) bool {
            return switch (key) {
                .rsa => self.rsa,
                .ecdsa_p256, .ecdsa_p384, .ecdsa_p521 => self.ecdsa,
                .ed25519, .ed25519_prepared => self.ed25519,
                .mldsa44, .mldsa65, .mldsa87 => self.mldsa,
            };
        }
    };

    pub const CheckError = CertifiedKey.CheckError || ech.Ech.CheckError || error{
        /// `cipher_suites` is empty (rustls's provider check: "no usable
        /// cipher suites configured").
        NoCipherSuites,
        /// `groups` is empty (rustls: "no kx groups configured").
        NoGroups,
        /// A group in `groups` that `kex` does not compute: a client
        /// choosing it would get a HelloRetryRequest and then
        /// `internal_error`.
        UnsupportedGroup,
        /// An ALPN protocol that is empty or over 255 octets (RFC 7301
        /// §3.1: `ProtocolName<1..2^8-1>`).
        InvalidAlpnProtocol,
        /// `ClientAuth.schemes` names no TLS 1.3 CertificateVerify scheme
        /// (empty, or RSA PKCS#1 v1.5 / SHA-1 only), or more than
        /// `signature_algorithms<2..2^16-2>` holds.
        ClientAuthSchemes,
        /// An empty DistinguishedName in `ClientAuth.authorities`, or the
        /// CertificateRequest's extensions over 2^16-1 octets.
        ClientAuthAuthorities,
        /// `Quic.transport_parameters` over the extension's 2^16-1 octets.
        QuicTransportParameters,
    };

    /// What every handshake would refuse with `internal_error`, reported
    /// once, up front (rustls refuses an inconsistent `ServerConfig` when
    /// it is built; OpenSSL `SSL_CTX_check_private_key`): call it after
    /// building the configuration. Checks the suites, the groups, the ALPN
    /// list, client authentication's schemes and authorities, the QUIC
    /// transport parameters, a `fixed` certificate (`CertifiedKey.check`,
    /// RFC 8879 compressed copies included) and the ECH keys
    /// (`ech.Ech.check`). A `select` callback's keys are checked at every
    /// handshake (`CertifiedKey.check`). `Server.init` does not call it.
    /// secret-api-ok: reads lengths, code points and the certificate's shape; the ECH keys' public halves are derived by `ech.Ech.check`.
    pub fn check(self: *const Config) CheckError!void {
        if (self.cipher_suites.len == 0) return error.NoCipherSuites;
        if (self.groups.len == 0) return error.NoGroups;
        for (self.groups) |g| if (kex.expectedShareLen(g) == 0) return error.UnsupportedGroup;
        for (self.alpn_protocols) |p| if (p.len == 0 or p.len > 255) return error.InvalidAlpnProtocol;
        if (self.client_auth) |ca| {
            var any = false;
            for (ca.schemes) |s| any = any or certverify.maxSignatureLen(@fromBackingInt(s)) != 0;
            if (!any or ca.schemes.len > (std.math.maxInt(u16) - 1) / 2) return error.ClientAuthSchemes;
            // signature_algorithms (type, length, list length, list) and
            // certificate_authorities (type, length, list length, names).
            var exts: usize = 4 + 2 + 2 * ca.schemes.len;
            if (ca.authorities.len != 0) {
                exts += 4 + 2;
                for (ca.authorities) |dn| {
                    if (dn.len == 0) return error.ClientAuthAuthorities;
                    exts += 2 + dn.len;
                }
            }
            if (exts > std.math.maxInt(u16)) return error.ClientAuthAuthorities;
        }
        if (self.quic) |q| if (q.transport_parameters.len > std.math.maxInt(u16)) return error.QuicTransportParameters;
        switch (self.certificate) {
            .fixed => |k| try k.check(),
            .select => {},
        }
        if (self.ech) |e| try e.check();
    }
};

/// Whoever holds what this is given can decrypt the connection, recorded
/// traffic included, and on a live one forge records (RFC 9850 §3; its §1.1
/// keeps the format to systems whose data may be read). `log` is called once
/// per secret as the schedule derives it, inside the handshake step
/// (`feed`, `quicFeed`, `provideSignature`), so it must not call back into
/// the `Server`. The module does no I/O and allocates nothing for it;
/// `formatLine` makes the file's line.
///
/// `secret` points into the server's own memory: it is valid during the call
/// only, and `log` must not keep the slice. What `log` copies (a line, a
/// write buffer) is the caller's to wipe.
///
/// Not logged: the generations after a KeyUpdate (the format names none;
/// readers derive them from `_0`), an early exporter (the server has none),
/// RFC 9850 §2.3's ECH secrets, and nothing from `deserialize` (the handshake
/// logged them).
pub const KeyLog = struct {
    ctx: ?*anyopaque = null,
    /// `client_random` is the file's key for the connection: the Random of
    /// the ClientHello the handshake is made with (RFC 9850 §2.1: the inner
    /// one with ECH accepted, the outer one otherwise).
    log: *const fn (ctx: ?*anyopaque, label: Label, client_random: *const [32]u8, secret: []const u8) void,

    /// The labels of RFC 9850 §2.1, spelled as in the file (`@tagName`).
    pub const Label = enum {
        /// 0-RTT taken only.
        CLIENT_EARLY_TRAFFIC_SECRET,
        CLIENT_HANDSHAKE_TRAFFIC_SECRET,
        SERVER_HANDSHAKE_TRAFFIC_SECRET,
        CLIENT_TRAFFIC_SECRET_0,
        SERVER_TRAFFIC_SECRET_0,
        EXPORTER_SECRET,
    };

    /// The longest line `formatLine` writes: label, random, a SHA-384
    /// secret, two spaces and the newline.
    pub const max_line_len = "CLIENT_HANDSHAKE_TRAFFIC_SECRET".len + 1 + 2 * 32 + 1 + 2 * 48 + 1;

    /// `LABEL <client_random> <secret>\n` in `out` (RFC 9850 §2; lower-case
    /// hex), the part of `out` written. `max_line_len` octets always suffice
    /// for what `log` is given. The line holds the secret: wipe `out`.
    /// secret-api-ok: writes hex into the caller's buffer, no copy and no table indexed by the secret.
    pub fn formatLine(out: []u8, label: Label, client_random: *const [32]u8, secret: []const u8) error{NoSpaceLeft}![]u8 {
        const name = @tagName(label);
        const len = name.len + 1 + 2 * client_random.len + 1 + 2 * secret.len + 1;
        if (out.len < len) return error.NoSpaceLeft;
        @memcpy(out[0..name.len], name);
        out[name.len] = ' ';
        const at = name.len + 1;
        hexInto(out[at..], client_random);
        out[at + 64] = ' ';
        hexInto(out[at + 65 ..], secret);
        out[len - 1] = '\n';
        return out[0..len];
    }

    /// Two lower-case hex digits per octet, by arithmetic.
    fn hexInto(out: []u8, bytes: []const u8) void {
        for (bytes, 0..) |b, i| {
            for ([2]u8{ b >> 4, b & 15 }, 0..) |n, j| out[2 * i + j] = '0' + n + ((9 -% n) >> 7) * ('a' - '0' - 10);
        }
    }
};

/// Go's progression: record k (from 0) of a burst carries at most
/// `segment_len × (k + 1)` octets, up to `max_fragment_len`, and once
/// `boost_after` octets went out, every record is full; with a `clock`, a
/// writer idle for `idle_reset_ms` starts small again (s2n's timeout:
/// the congestion window shrinks while a connection idles).
pub const DynamicRecords = struct {
    /// Content of the first record: Go's 1208-octet TCP segment estimate
    /// less a TLS 1.3 record's header, type octet and tag.
    segment_len: u16 = 1208 - record.header_len - 1 - record.tag_len,
    boost_after: u32 = 128 * 1024,
    clock: ?Clock = null,
    idle_reset_ms: u32 = 1000,
};

/// QUIC encryption levels (RFC 9001 §4.1.4): which packet space handshake
/// data travels in, and which keys protect it.
pub const QuicLevel = enum(u2) { initial = 0, early = 1, handshake = 2, application = 3 };

pub const Quic = struct {
    /// This server's transport parameters (RFC 9000 §18, encoded by the
    /// QUIC stack), sent as `quic_transport_parameters` in its
    /// EncryptedExtensions. The client must send its own, and an ALPN
    /// protocol must be agreed (RFC 9001 §8.1-8.2). The same for every
    /// connection; a connection with its own (a QUIC server's carry the
    /// connection IDs of that connection, RFC 9000 §7.3) gives them with
    /// `Server.setQuicTransportParameters`, and these are then not read.
    transport_parameters: []const u8,
    /// 0-RTT on a resumption only if this accepts the resumption data the
    /// ticket carries (`Server.setQuicResumptionData` at issue; RFC 9001
    /// §4.6.2: the transport parameters remembered must still allow what
    /// the client may send early). Null: the ticket's data is not checked.
    /// Asked before `EarlyData.replay`.
    accept_early: ?EarlyCheck = null,

    pub const EarlyCheck = struct {
        ctx: ?*anyopaque = null,
        accept: *const fn (ctx: ?*anyopaque, resumption_data: []const u8) bool,
    };
};

/// Client authentication (RFC 8446 §4.3.2, §4.4.2; rustls
/// `ClientCertVerifier`).
pub const ClientAuth = struct {
    verifier: clientauth.ClientCertVerifier,
    /// A client without a certificate is refused (`certificate_required`);
    /// false lets it on unauthenticated (rustls `allow_unauthenticated`).
    mandatory: bool = true,
    /// The CertificateRequest's `signature_algorithms`, most preferred
    /// first: for the client's CertificateVerify and its chain. Must name
    /// at least one TLS 1.3 CertificateVerify scheme (an empty list is
    /// `InternalError` at the first handshake; RSA PKCS#1 v1.5 alone leaves
    /// a client nothing to sign with; `Config.check` reports both).
    schemes: []const u16 = &default_client_auth_schemes,
    /// DER DistinguishedNames sent as `certificate_authorities` (rustls
    /// `root_hint_subjects`); empty: not sent.
    authorities: []const []const u8 = &.{},
    /// The verifier's time.
    clock: Clock,
    /// The longest client leaf taken (`bad_certificate` past it). Each
    /// `Server` keeps the leaf in a buffer of `peerBufferLen(max_leaf_len)`
    /// octets its caller gives it (`Server.setPeerBuffer`; a smaller one, or
    /// none, is `InternalError` at the ClientHello), so a larger cap costs
    /// only the connections of this configuration. ML-DSA-65/87 leaves are
    /// 5.5-7.5 KB. Past about 64 KB less 0.6 KB the tickets no longer fit
    /// their 16-bit length: none is issued.
    max_leaf_len: u16 = clientauth.default_max_leaf_len,
    /// RFC 7250: the client authenticates with a raw public key, judged by
    /// this verifier instead of `verifier` (rustls's verifier with
    /// `requires_raw_public_keys`); only a client that offers RawPublicKey
    /// in `client_certificate_type` is taken. `peerCertificate` is then the
    /// key's DER SubjectPublicKeyInfo (`peerRawPublicKey` true).
    raw_public_keys: ?clientauth.RawKeyVerifier = null,
};

/// rustls's (ring provider) `supported_verify_schemes`: ECDSA P-384 and
/// P-256, Ed25519, RSA-PSS, then RSA PKCS#1 v1.5 — for certificates only,
/// never a TLS 1.3 CertificateVerify.
/// P-521 (0x0603) and ML-DSA (0x0904-0x0906) client keys verify too, but
/// only when listed in `ClientAuth.schemes` (rustls's default leaves them
/// out as well; an ML-DSA-65/87 leaf also needs a larger `max_leaf_len`).
pub const default_client_auth_schemes = [_]u16{ 0x0503, 0x0403, 0x0807, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401 };

/// Session tickets (RFC 8446 §4.6.1).
pub const Tickets = struct {
    ticketer: Ticketer,
    clock: Clock,
    /// NewSessionTickets after each handshake (rustls `send_tls13_tickets`)
    /// for a client that sends no RFC 9149 `ticket_request`.
    count: u8 = 2,
    /// The most NewSessionTickets a client's RFC 9149 `ticket_request` gets
    /// (its `new_session_count`, or `resumption_count` on a resumption,
    /// capped here; rustls `Tls13Tickets::max`, default 2 as there). The
    /// count is echoed in the EncryptedExtensions' `ticket_request`.
    max_requested: u8 = 2,
    /// The `ticket_lifetime` advertised, in seconds (at most 7 days, RFC
    /// 8446 §4.6.1); an older ticket is not resumed. rustls: 12 hours. 0
    /// issues no tickets (a lifetime of 0 tells the client to discard it).
    lifetime_s: u32 = 12 * 3600,
};

/// 0-RTT early data (RFC 8446 §2.3, §4.2.10), taken on a resumption with
/// `Config.tickets` (rustls `max_early_data_size`, BoringSSL
/// `SSL_set_early_data_enabled`). Early data is not replay-protected by
/// TLS: the server answers it before the client's Finished, so a ClientHello
/// recorded on the wire can be sent again. `replay` stops the same ticket
/// from carrying early data twice (RFC 8446 §8.1), and the reported ticket
/// age bounds how long a recording stays usable (§8.3); what early data may
/// do is still the application's call (RFC 8470 for HTTP). The identity a
/// resumed ticket carries (`Server.peerCertificate`) is not proved before
/// the client's Finished: authorize nothing in early data by it.
pub const EarlyData = struct {
    /// The `max_early_data_size` advertised in each NewSessionTicket and the
    /// most early plaintext taken (more is `unexpected_message`, rustls
    /// `TooMuchEarlyDataReceived`). BoringSSL: 14336. 0 takes none.
    max_size: u32 = 14336,
    /// Asked last, once every other condition holds: true lets this ticket
    /// carry early data, false refuses it (the handshake goes on in 1-RTT).
    replay: ReplayGuard,
    /// The largest gap, in whole seconds, between the client's idea of the
    /// ticket's age and the server's (`Server.ticketAgeSkew`) for which
    /// early data is taken (BoringSSL `kMaxTicketAgeSkewSeconds`, rustls
    /// `MAX_FRESHNESS_SKEW_MS`: 60). A recorded ClientHello stays within it
    /// for up to twice this long after it was sent.
    max_age_skew_s: u32 = 60,
};

/// Single use for the tickets that carry early data (RFC 8446 §8.1).
pub const ReplayGuard = struct {
    ctx: ?*anyopaque = null,
    /// True the first time `ticket` (the PSK identity, the ticket blob as
    /// sent; valid during the call) asks for early data; false for a ticket
    /// seen before, or when the guard cannot tell (fail closed). `now_ms`
    /// is `Tickets.clock`'s reading. It must remember a ticket for at least
    /// twice `EarlyData.max_age_skew_s` plus one second (ages are compared
    /// in whole seconds; a recording replayed later is refused by its age).
    /// Its memory is its scope: a guard per process lets a recording through
    /// on another instance, or after a restart within that window; a clock
    /// stepped back re-arms what it forgot.
    admit: *const fn (ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool,
};

/// A `ReplayGuard` over a `tlsresume.replay.StrikeRegister` (its window at
/// least twice `EarlyData.max_age_skew_s` plus one second; full or out of
/// memory refuses).
/// The register is not locked: servers on several threads sharing it need
/// a guard of their own that takes a lock around `checkAndMark`.
pub fn strikeRegisterGuard(register: *tlsresume.replay.StrikeRegister) ReplayGuard {
    return .{ .ctx = register, .admit = StrikeRegisterAdmit.admit };
}

const StrikeRegisterAdmit = struct {
    fn admit(ctx: ?*anyopaque, ticket: []const u8, now_ms: i64) bool {
        const register: *tlsresume.replay.StrikeRegister = @ptrCast(@alignCast(ctx.?));
        return register.checkAndMark(ticket, now_ms) catch false;
    }
};

/// Why early data was or was not taken (BoringSSL `ssl_early_data_reason_t`,
/// whose names `name` gives).
pub const EarlyDataReason = enum {
    /// `Config.early_data` is null (or takes none), or there are no tickets.
    disabled,
    accepted,
    /// The client offered no early data.
    peer_declined,
    /// The client offered no ticket.
    no_session_offered,
    /// The client's tickets were not resumed.
    session_not_resumed,
    /// The ticket resumed was issued without early data.
    unsupported_for_session,
    /// A HelloRetryRequest was sent (RFC 8446 §4.2.10).
    hello_retry_request,
    /// The protocol negotiated is not the ticket's (RFC 8446 §4.2.10).
    alpn_mismatch,
    /// The reported ticket age is off by more than `max_age_skew_s`.
    ticket_age_skew,
    /// The ticket resumed is not the first one offered (RFC 8446 §4.2.10).
    not_first_identity,
    /// `ReplayGuard.admit` refused the ticket.
    replayed,
    /// QUIC: `Quic.accept_early` refused the ticket's resumption data
    /// (RFC 9001 §4.6.2; BoringSSL's name).
    quic_parameter_mismatch,

    /// BoringSSL's `SSL_early_data_reason_string` (this module's own two
    /// reasons have names of their own).
    pub fn name(r: EarlyDataReason) []const u8 {
        return switch (r) {
            .accepted => "accept",
            else => @tagName(r),
        };
    }
};

/// The wall clock, milliseconds since the Unix epoch.
pub const Clock = struct {
    ctx: ?*anyopaque = null,
    now_ms: *const fn (ctx: ?*anyopaque) i64,
};

/// Seals and opens session tickets (rustls `ProducesTickets`): the blob
/// format and the key rotation are its own. `StekTicketer` wraps a
/// `tlsresume.StekRing`.
pub const Ticketer = struct {
    ctx: *const anyopaque,
    /// Seal `plaintext` (secret: it holds the resumption master secret)
    /// into `out` under the AEAD nonce `nonce`; null if it cannot (no key,
    /// no room).
    seal: *const fn (ctx: *const anyopaque, plaintext: []const u8, nonce: [12]u8, out: []u8) ?[]u8,
    /// Open a blob this server sealed under a key still accepted at `now_s`
    /// into `out`, returning a prefix of `out` (the server wipes the secret
    /// there by its position); null for anything else.
    open: *const fn (ctx: *const anyopaque, blob: []const u8, now_s: i64, out: []u8) ?[]u8,
};

/// A `Ticketer` over a `tlsresume.StekRing(depth)`: AES-256-GCM, the key id
/// as AAD, keys past `policy.lifetime_s` refused. The ring is read, never
/// changed: its owner rotates it (`maybeRotate`) — sealing does not look at
/// the policy, so an overdue active key issues tickets nothing will open —
/// and must keep connections on other threads from reading it meanwhile.
/// One ring is one trust domain: a ticket names only SNI and suite, so
/// servers sharing a ring resume each other's sessions (rustls likewise).
pub fn StekTicketer(comptime Ring: type) type {
    return struct {
        const Self = @This();

        ring: *const Ring,
        policy: tlsresume.RotationPolicy = .{},

        /// The `Ticketer` points at `self` (and `self` at the ring): both
        /// must outlive every `Server` whose `Config.tickets` holds it —
        /// never call this on a temporary.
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

/// The identity a `CacheTicketer` issues: random octets naming the session
/// kept server-side (rustls `ServerSessionMemoryCache`, 32 as rustls).
pub const cache_id_len = 32;

/// The longest ticket plaintext under a `ClientAuth.max_leaf_len` of
/// `max_leaf_len` (0 without client authentication): the state a
/// `CacheTicketer`'s cache keeps per session.
pub fn ticketStateLen(max_leaf_len: u16) usize {
    return ticket_head_len + @as(usize, max_leaf_len) + TicketFields.tail_len;
}

/// The cache a `CacheTicketer` keeps the sessions of a configuration with
/// that `max_leaf_len` in: entries of `ticketStateLen(max_leaf_len)`
/// octets each, allocated at `init` (with its capacity and timeout).
pub fn SessionCache(comptime max_leaf_len: u16) type {
    return tlsresume.SessionCache(cache_id_len, ticketStateLen(max_leaf_len));
}

/// A stateful `Ticketer` (rustls's default server `session_storage`, RFC
/// 8446 §2.2's "database lookup"): the session stays in `cache` and the
/// client gets a random id for it. Opening a ticket takes it out of the
/// cache, so each resumes at most once (rustls `take`), whether its binder,
/// SNI or suite then match or not — so anyone who saw a ClientHello (the
/// id is sent in the clear) can spend its ticket with a bad binder, and the
/// client's next connection is a full handshake (rustls likewise; a
/// `StekTicketer` has no such effect). A session evicted (oldest first: a
/// flood of full handshakes pushes out real ones) or past the cache's
/// timeout gets a full handshake too.
/// Sizing: `Cache` is `SessionCache(m)` with `m` the configuration's
/// `ClientAuth.max_leaf_len` (0 without client authentication; a smaller
/// one issues no ticket to a client with a longer leaf), each entry costs
/// `ticketStateLen(m)` octets whether used or not, and every lookup scans
/// all of them, up to 32 times per ClientHello (one per identity offered):
/// keep the capacity modest. Set the cache's timeout to at least
/// `Tickets.lifetime_s`, and `clock` to `Tickets.clock` (the cache dates its
/// entries by `clock`, the server opens them by `Tickets.clock`).
/// Unlike a `StekTicketer`, a ticket is good only where its cache is: one
/// cache per process means no resumption on another instance or after a
/// restart.
/// The cache is not locked: servers on several threads sharing it need a
/// `Ticketer` of their own that takes a lock around `seal` and `open`.
pub fn CacheTicketer(comptime Cache: type) type {
    return struct {
        const Self = @This();

        cache: *Cache,
        /// The time a session is stored at (`seal` is not given one).
        clock: Clock,
        /// The ids' source: a CSPRNG, as `Config.random`. The id is no
        /// secret (it crosses the wire in the clear); it must not be
        /// guessable, or a guessed id resumes nothing but spends another
        /// client's ticket, and two equal ids overwrite a session.
        random: std.Random,

        /// A `ReplayGuard` for `EarlyData.replay` alongside `self.ticketer()`:
        /// a ticket is taken from the cache when it is opened, so a recorded
        /// ClientHello sent again finds no session and resumes nothing —
        /// the guard need not remember anything (rustls takes 0-RTT only
        /// from a stateful cache, for this reason). With any other
        /// `Tickets.ticketer` (a `StekTicketer`, or a wrapper whose `open`
        /// does not take) it lets every replay through: never mix them.
        pub fn replayGuard(self: *const Self) ReplayGuard {
            return .{ .ctx = @constCast(self), .admit = admitTaken };
        }

        /// The `Ticketer` points at `self` (and `self` at the cache): both
        /// must outlive every `Server` whose `Config.tickets` holds it —
        /// never call this on a temporary.
        pub fn ticketer(self: *const Self) Ticketer {
            return .{ .ctx = self, .seal = seal, .open = open };
        }

        fn seal(ctx: *const anyopaque, plaintext: []const u8, _: [12]u8, out: []u8) ?[]u8 {
            const self: *const Self = @ptrCast(@alignCast(ctx));
            if (out.len < cache_id_len) return null;
            const id = out[0..cache_id_len];
            self.random.bytes(id);
            const now_s = @divFloor(self.clock.now_ms(self.clock.ctx), 1000);
            self.cache.put(id, plaintext, now_s) catch return null;
            return id;
        }

        fn open(ctx: *const anyopaque, blob: []const u8, now_s: i64, out: []u8) ?[]u8 {
            const self: *const Self = @ptrCast(@alignCast(ctx));
            if (blob.len != cache_id_len) return null;
            return self.cache.take(blob, now_s, out);
        }

        fn admitTaken(_: ?*anyopaque, _: []const u8, _: i64) bool {
            return true;
        }
    };
}

/// A ticket's plaintext is built around the client's leaf where it lies in
/// the peer buffer (`Server.setPeerBuffer`), and opened there: the
/// `SessionState` prefix (a SHA-384 secret, a 1-octet nonce) and the
/// `TicketFields` before the leaf end at `ticket_head_len`, the fields after
/// it follow it.
const ticket_head_len = tlsresume.select.SessionState(48).wireLen(1) + TicketFields.head_max;

/// Room after the leaf: the ticket's last fields, and `x509.safe`'s
/// zero padding behind the copy `clientauth.checkLeafKeyUsage` reads.
const leaf_tail_room = @max(TicketFields.tail_len, x509_parse_slack);
const x509 = @import("x509");
const x509_parse_slack = x509.safe.parse_slack;

/// What a `Ticketer` may add to the plaintext (a `StekRing` adds 29).
const ticket_seal_overhead = 128;

/// The peer buffer a `Server` needs under a `ClientAuth.max_leaf_len` of
/// `max_leaf_len` (`Server.setPeerBuffer`).
pub fn peerBufferLen(max_leaf_len: u16) usize {
    return ticket_head_len + @as(usize, max_leaf_len) + leaf_tail_room;
}

/// The longest ticket blob this configuration issues.
fn maxTicketLen(cfg: *const Config) usize {
    const leaf: usize = if (cfg.client_auth) |ca| ca.max_leaf_len else 0;
    return @min(ticket_head_len + leaf + TicketFields.tail_len + ticket_seal_overhead, std.math.maxInt(u16));
}

/// PSK identities looked at in one ClientHello; later ones are ignored.
const max_psk_identities = 32;

/// The ticket `choosePsk` resumed, for the early-data decision.
const PskTaken = struct {
    /// Its place among the offered identities.
    index: u16 = 0,
    /// The identity as sent (a slice of the ClientHello).
    identity: []const u8 = "",
    /// The ALPN protocol it was issued under.
    alpn_buf: [255]u8 = undefined,
    alpn_len: ?u8 = null,
    /// A QUIC ticket's resumption data (copied out: the ticket's scratch is
    /// wiped).
    app_buf: [255]u8 = undefined,
    app_len: ?u8 = null,
    /// Its `max_early_data_size` (0: it allows no early data).
    max_early_data: u32 = 0,

    fn alpn(t: *const PskTaken) ?[]const u8 {
        return if (t.alpn_len) |n| t.alpn_buf[0..n] else null;
    }

    fn app(t: *const PskTaken) []const u8 {
        return if (t.app_len) |n| t.app_buf[0..n] else "";
    }
};

/// The `notAfter` of a certificate `x509.safe` has vetted, seconds since the
/// epoch; 0 (long past) when it cannot be read.
fn notAfterSeconds(der: []const u8) i64 {
    const v = x509.chain.certValidity(der) catch return 0;
    return std.math.cast(i64, v.not_after) orelse std.math.maxInt(i64);
}

/// The earliest `notAfter` among the certificates a client sent after its
/// leaf, seconds since the epoch: `maxInt` with none, 0 (long past) when one
/// of them cannot be read. Every certificate sent counts, also one the
/// verifier built no path through: which ones it used is not known here, and
/// the early end costs a full handshake, nothing else. These octets came off
/// the wire and the verifier need not have parsed them, so each is checked
/// as `x509.verifyChain` checks its input before the walk reads it.
fn chainNotAfterSeconds(rest: []const []const u8) i64 {
    var earliest: i64 = std.math.maxInt(i64);
    for (rest) |der| {
        x509.safe.validateForStdParse(der) catch return 0;
        earliest = @min(earliest, notAfterSeconds(der));
    }
    return earliest;
}

/// What this server appends to the `SessionState` in a ticket. The suite is
/// last, so it is read from the same place whichever hash length the prefix
/// was parsed with: a ticket of the other hash never matches the suite.
const TicketFields = struct {
    sni: ?[]const u8,
    alpn: ?[]const u8,
    /// The client's certificate (DER leaf), if it authenticated, and the
    /// scheme of its CertificateVerify (0 without one).
    peer: ?[]const u8,
    /// `peer` is an RFC 7250 raw public key (written as format
    /// `format_raw`, so tickets from before stay readable).
    peer_raw: bool = false,
    peer_scheme: u16 = 0,
    /// When the client proved that certificate (the full handshake's time,
    /// carried across resumptions), ms since the epoch.
    peer_auth_ms: i64 = 0,
    /// The earliest `notAfter` of the chain the client sent (leaf and what
    /// followed it), seconds since the epoch: past it the ticket is not
    /// resumed. `maxInt` for a raw public key, 0 when the validity of one
    /// of them could not be read. Tickets from before 2026-12-30 carry the
    /// leaf's alone.
    peer_not_after: i64 = 0,
    /// The `max_early_data_size` the ticket was issued with (0: none).
    max_early_data: u32 = 0,
    suite: u16,
    /// Issued over QUIC (formats `format_quic`/`format_quic_raw`): resumed
    /// over QUIC only, and with `app`, the QUIC stack's resumption data
    /// (`Server.setQuicResumptionData`, at most 255 octets).
    quic: bool = false,
    app: ?[]const u8 = null,

    const format: u8 = 3;
    const format_raw: u8 = 4;
    const format_quic: u8 = 5;
    const format_quic_raw: u8 = 6;
    /// The two with `peer_not_after`, written for an X.509 leaf only. A
    /// leaf in format 3 or 5 (from before the field) is not parsed: its
    /// ticket resumes nothing.
    const format_leaf: u8 = 7;
    const format_quic_leaf: u8 = 8;
    /// The longest run before the leaf, and the run after it.
    const head_max = 1 + 1 + 255 + 1 + 255 + 1 + 255 + 2;
    const short_tail_len = 2 + 8 + 4 + 2;
    /// With `peer_not_after`, the longest run after the leaf.
    const tail_len = short_tail_len + 8;

    /// Writes the fields around a leaf that is already at `buf[leaf_at..]`
    /// (`f.peer`, if any, is that very slice): the run before it ends at
    /// `leaf_at` (which must leave `head_max` octets), the run after it
    /// follows it. Returns the fields' extent in `buf`.
    fn writeAround(f: TicketFields, buf: []u8, leaf_at: usize) []u8 {
        const p = f.peer orelse "";
        if (f.peer) |leaf| std.debug.assert(leaf.ptr == buf[leaf_at..].ptr);
        const sni = f.sni orelse "";
        const alpn = f.alpn orelse "";
        const app = f.app orelse "";
        std.debug.assert(f.quic or app.len == 0);
        const app_field: usize = if (f.quic) 1 + app.len else 0;
        const start = leaf_at - (1 + 1 + sni.len + 1 + alpn.len + app_field + 2);
        var n = start;
        const raw = f.peer_raw and f.peer != null;
        const leaf = f.peer != null and !raw;
        buf[n] = if (leaf)
            (if (f.quic) format_quic_leaf else format_leaf)
        else if (f.quic) (if (raw) format_quic_raw else format_quic) else if (raw) format_raw else format;
        n += 1;
        for ([_][]const u8{ sni, alpn, app }, 0..) |b, i| {
            if (i == 2 and !f.quic) break;
            buf[n] = @intCast(b.len);
            @memcpy(buf[n + 1 ..][0..b.len], b);
            n += 1 + b.len;
        }
        std.mem.writeInt(u16, buf[n..][0..2], @intCast(p.len), .big);
        n += 2 + p.len;
        std.mem.writeInt(u16, buf[n..][0..2], f.peer_scheme, .big);
        std.mem.writeInt(i64, buf[n + 2 ..][0..8], f.peer_auth_ms, .big);
        var at = n + 10;
        if (leaf) {
            std.mem.writeInt(i64, buf[at..][0..8], f.peer_not_after, .big);
            at += 8;
        }
        std.mem.writeInt(u32, buf[at..][0..4], f.max_early_data, .big);
        std.mem.writeInt(u16, buf[at + 4 ..][0..2], f.suite, .big);
        return buf[start .. at + 6];
    }

    /// Null for anything this server did not write (another format), or
    /// with a leaf over `max_peer` octets.
    fn parse(tail: []const u8, max_peer: usize) ?TicketFields {
        if (tail.len < 7 or tail[0] < format or tail[0] > format_quic_leaf) return null;
        const leaf = tail[0] >= format_leaf;
        const quic = tail[0] == format_quic or tail[0] == format_quic_raw or tail[0] == format_quic_leaf;
        const raw = tail[0] == format_raw or tail[0] == format_quic_raw;
        var at: usize = 1;
        var v: [3]?[]const u8 = @splat(null);
        for (v[0..if (quic) 3 else 2]) |*x| {
            if (at >= tail.len) return null;
            const n: usize = tail[at]; // not u8: `1 + n` overflows at 255
            if (tail.len - at - 1 < n) return null;
            x.* = if (n == 0) null else tail[at + 1 ..][0..n];
            at += 1 + n;
        }
        if (tail.len - at < 2) return null;
        const n: usize = std.mem.readInt(u16, tail[at..][0..2], .big);
        at += 2;
        if (tail.len - at < n or n > max_peer) return null;
        const peer: ?[]const u8 = if (n == 0) null else tail[at..][0..n];
        at += n;
        if (tail.len - at != @as(usize, if (leaf) tail_len else short_tail_len)) return null;
        if (raw and peer == null) return null;
        // A leaf has its notAfter, and only a leaf has one.
        if ((peer != null and !raw) != leaf) return null;
        return .{
            .sni = v[0],
            .alpn = v[1],
            .quic = quic,
            .app = v[2],
            .peer = peer,
            .peer_raw = raw,
            .peer_scheme = std.mem.readInt(u16, tail[at..][0..2], .big),
            .peer_auth_ms = std.mem.readInt(i64, tail[at + 2 ..][0..8], .big),
            .peer_not_after = if (leaf) std.mem.readInt(i64, tail[at + 10 ..][0..8], .big) else if (raw) std.math.maxInt(i64) else 0,
            .max_early_data = std.mem.readInt(u32, tail[tail.len - 6 ..][0..4], .big),
            .suite = std.mem.readInt(u16, tail[tail.len - 2 ..][0..2], .big),
        };
    }
};

/// Which of this server's tickets a ClientHello may resume (rustls
/// `can_resume`: the suite negotiated, the same SNI; younger than the
/// configured lifetime; with a mandatory client certificate, one the ticket
/// carries). A client certificate is good for the lifetime from the full
/// handshake that proved it, however many resumptions re-issued it
/// (stricter than rustls, whose re-issued tickets keep a certificate alive
/// indefinitely — past revocation), and never past the earliest
/// `notAfter` of the chain it came with.
const Resumable = struct {
    suite: u16,
    sni: ?[]const u8,
    lifetime_ms: i64,
    now_ms: i64 = 0,
    need_peer: bool = false,
    /// A client certificate in the ticket must be of this type (a raw
    /// public key or X.509), the one negotiated for this hello.
    peer_raw: bool = false,
    /// This connection runs over QUIC: only a QUIC ticket resumes (and a
    /// TLS one only over TLS).
    quic: bool = false,
    /// Out: the QUIC ticket's resumption data (a slice of the scratch).
    app: ?[]const u8 = null,
    /// The longest leaf a ticket may carry (this connection's cap; 0
    /// without client authentication).
    max_peer: usize = 0,
    /// Out: the client certificate of the last ticket accepted (the one
    /// `selectPsk` took, if it took one), a slice of its scratch, and the
    /// scheme it signed with.
    peer: ?[]const u8 = null,
    peer_scheme: u16 = 0,
    peer_auth_ms: i64 = 0,
    peer_not_after: i64 = 0,
    /// Out: that ticket's ALPN protocol, a slice of the scratch too, and
    /// its `max_early_data_size`.
    alpn: ?[]const u8 = null,
    max_early_data: u32 = 0,

    fn accepts(w: *Resumable, tail: []const u8, age_ms: i64) bool {
        const f = TicketFields.parse(tail, w.max_peer) orelse return false;
        if (f.suite != w.suite or !Server.optEql(f.sni, w.sni) or age_ms > w.lifetime_ms) return false;
        if (w.need_peer and f.peer == null) return false;
        if (f.peer != null and f.peer_raw != w.peer_raw) return false;
        if (f.quic != w.quic) return false;
        if (f.peer != null and (f.peer_auth_ms > w.now_ms or w.now_ms -| f.peer_auth_ms > w.lifetime_ms)) return false;
        // As `x509.verifyChain` reads it: valid through `notAfter` itself.
        if (f.peer != null and @divFloor(w.now_ms, 1000) > f.peer_not_after) return false;
        w.peer = f.peer;
        w.peer_scheme = f.peer_scheme;
        w.peer_auth_ms = f.peer_auth_ms;
        w.peer_not_after = f.peer_not_after;
        w.alpn = f.alpn;
        w.app = f.app;
        w.max_early_data = f.max_early_data;
        return true;
    }

    /// `tlsresume.select.Filter.accept`.
    fn accept(ctx: ?*anyopaque, tail: []const u8, age_ms: i64) bool {
        const w: *Resumable = @ptrCast(@alignCast(ctx.?));
        return w.accepts(tail, age_ms);
    }
};

/// `selectPsk`'s ring: the configured `Ticketer`.
const TicketerRing = struct {
    t: Ticketer,

    pub fn openAt(self: *const TicketerRing, blob: []const u8, now_s: i64, _: tlsresume.RotationPolicy, out: []u8) tlsresume.stek.OpenError![]u8 {
        return self.t.open(self.t.ctx, blob, now_s, out) orelse error.DecryptionFailed;
    }
};

/// Records sealed under one send key before the server turns it over with
/// a KeyUpdate (RFC 8446 §5.5: AES-GCM's limit is 2^24.5 full records; the web-server consumer
/// rekeys at 2^23).
pub const max_records_per_key: u64 = 1 << 23;

/// KeyUpdates accepted between two application-data records (rustls
/// `INITIAL_KEY_UPDATE_REQUESTS`, BoringSSL `kMaxKeyUpdates`).
pub const max_key_updates: u8 = 32;

/// `KeyUpdate.request_update` (RFC 8446 §4.6.3).
pub const KeyUpdateRequest = enum(u8) {
    update_not_requested = 0,
    update_requested = 1,
};

/// RFC 8446 §4.6.1: a ticket lives at most 7 days.
pub const max_ticket_lifetime_s: u32 = 604_800;

/// `psk_key_exchange_modes`: PSK with (EC)DHE, the only mode served.
const psk_dhe_ke: u8 = 1;

pub const default_cipher_suites = [_]record.CipherSuite{ .aes_256_gcm_sha384, .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
pub const default_groups = [_]u16{ kex.x25519_mlkem768_group, kex.x25519_group, kex.secp256r1_group, kex.secp384r1_group };
/// Every group `Config.groups` may enable: the defaults, `extra_groups` and
/// the RFC 7919 finite-field groups ffdhe2048..ffdhe8192 (`kex.ffdhe*_group`;
/// OpenSSL, GnuTLS, NSS and wolfSSL have them, most TLS stacks leave them out
/// of the defaults; each costs a 2048..8192-bit modular exponentiation per
/// handshake).
pub const supported_groups = default_groups ++ extra_groups ++ ffdhe_groups;
/// The other groups `kex` computes, none in `default_groups`: standalone
/// ML-KEM-1024, -768 and -512 (draft-ietf-tls-mlkem; OpenSSL 3.5 serves
/// all three, rustls and BoringSSL leave them out of their defaults — an
/// ML-KEM-1024 share is 1568 octets each way), secp521r1 (Go, OpenSSL,
/// BoringSSL) and the NIST hybrids SecP256r1MLKEM768 and SecP384r1MLKEM1024
/// (draft-ietf-tls-ecdhe-mlkem; Go 1.26 and OpenSSL 3.5).
pub const extra_groups = [_]u16{ kex.mlkem1024_group, kex.secp521r1_group, kex.secp256r1_mlkem768_group, kex.secp384r1_mlkem1024_group, kex.mlkem768_group, kex.mlkem512_group };
/// The groups that pair a classical exchange with ML-KEM: what
/// `Config.prefer_hybrid` looks for among the client's shares.
pub const hybrid_groups = [_]u16{ kex.x25519_mlkem768_group, kex.secp256r1_mlkem768_group, kex.secp384r1_mlkem1024_group };
/// The curves of 384 bits and more, without a hybrid: what
/// `Config.prefer_p384` looks for among the client's shares.
pub const large_curve_groups = [_]u16{ kex.secp384r1_group, kex.secp521r1_group };
/// The RFC 7919 groups, smallest first. Not in `default_groups`.
pub const ffdhe_groups = [_]u16{ kex.ffdhe2048_group, kex.ffdhe3072_group, kex.ffdhe4096_group, kex.ffdhe6144_group, kex.ffdhe8192_group };

pub const Error = inbound.Error || clientauth.VerifyError || error{
    /// A mandatory client certificate was not sent.
    CertificateRequired,
    /// A client certificate entry with an extension.
    UnsupportedExtension,
    HandshakeFailure,
    ProtocolVersion,
    MissingExtension,
    DecryptError,
    AccessDenied,
    NoApplicationProtocol,
    /// A certificate or signature the server cannot encode or produce (a
    /// configuration problem), or a signing fault.
    InternalError,
    /// The output buffer cannot take the records: drain it, or size it
    /// with `minOutputLen`.
    OutputFull,
    /// The connection failed or was closed; nothing more can be done.
    Closed,
    /// Application data before the handshake completed.
    NotConnected,
    /// More early data than `EarlyData.max_size` (`unexpected_message`,
    /// rustls `TooMuchEarlyDataReceived`).
    TooMuchEarlyData,
    /// More than `max_key_updates` KeyUpdates without application data
    /// between them (`unexpected_message`, as BoringSSL; rustls closes
    /// without an alert).
    TooManyKeyUpdates,
    /// A record-layer call (`feed`, `write`, `keyUpdate`, `close`…) on a
    /// QUIC connection, or a `quic…` call on a TLS one.
    WrongTransport,
    /// `provideSignature` while no offloaded signature is awaited.
    NoSignatureRequested,
    /// RFC 9849 (`illegal_parameter` unless said): the inner hello lacks its
    /// inner offer or offers TLS 1.2 or older; a bad `ech_outer_extensions`
    /// reference; non-zero padding; the second offer changed; the second
    /// payload did not open (`decrypt_error`).
    EchInvalidInner,
    EchInvalidOuterExtension,
    EchInvalidPadding,
    EchOfferChanged,
    EchDecryptionFailed,
};

/// The alert a failure sends (null: none — the peer aborted, or the
/// output is the problem).
pub fn alertFor(err: Error) ?alert.Description {
    return switch (err) {
        error.HandshakeFailure => .handshake_failure,
        error.ProtocolVersion => .protocol_version,
        error.MissingExtension => .missing_extension,
        error.DecryptError => .decrypt_error,
        error.AccessDenied => .access_denied,
        error.NoApplicationProtocol => .no_application_protocol,
        error.InternalError => .internal_error,
        error.OutputFull, error.Closed, error.NotConnected, error.WrongTransport, error.NoSignatureRequested => null,
        error.TooManyKeyUpdates, error.TooMuchEarlyData => .unexpected_message,
        error.CertificateRequired => .certificate_required,
        error.EchInvalidInner, error.EchInvalidOuterExtension, error.EchInvalidPadding, error.EchOfferChanged => .illegal_parameter,
        error.EchDecryptionFailed => .decrypt_error,
        error.UnsupportedExtension => .unsupported_extension,
        error.BadCertificate => .bad_certificate,
        error.UnsupportedCertificate => .unsupported_certificate,
        error.CertificateRevoked => .certificate_revoked,
        error.CertificateExpired => .certificate_expired,
        error.UnknownCa => .unknown_ca,
        error.CertificateUnknown => .certificate_unknown,
        else => |e| inbound.alertFor(@errorCast(e)),
    };
}

/// An output that takes a full 2^14 application data record when empty
/// (with the alert reserve): below it `write` sends shorter records.
pub const full_record_output_len = record.max_record_len + outbound.alert_reserve;

/// An output buffer that holds the first flight for `ck` under `cfg`:
/// ServerHello (with the largest share), CCS, EncryptedExtensions (ALPN), a
/// CertificateRequest, the chain with an OCSP staple, CertificateVerify,
/// Finished, each record's overhead, plus one alert — and a
/// HelloRetryRequest with its CCS, should the caller not drain the output
/// between the two ClientHellos. It also holds the NewSessionTickets after
/// the client's Finished (with the longest client leaf they may carry).
/// secret-api-ok: reads the chain's lengths and the key's tag (its signature schemes), never the key bytes.
pub fn minOutputLen(cfg: *const Config, ck: *const CertifiedKey) usize {
    var request: usize = 0;
    if (cfg.client_auth) |ca| {
        request = 4 + 1 + 2 + 6 + 2 * ca.schemes.len + 6;
        for (ca.authorities) |dn| request += 2 + dn.len;
    }
    if (cfg.quic) |q| request += 4 + q.transport_parameters.len; // in the EncryptedExtensions
    // A client's `record_size_limit` may bring records down to 63 octets.
    const frag: usize = @min(fragmentLen(cfg), min_record_size_limit - 1);
    var tickets: usize = 0;
    if (cfg.tickets) |tk| {
        const one = 4 + 4 + 4 + 1 + 1 + 2 + maxTicketLen(cfg) + 2 + 4 + @as(usize, if (cfg.early_data != null) 8 else 0);
        tickets = @as(usize, @max(tk.count, tk.max_requested)) * one;
        tickets += (tickets / frag + 1) * (record.header_len + 1 + record.tag_len);
    }
    // The request may add a record when fragments are small.
    request += (request / frag + 1) * (record.header_len + 1 + record.tag_len);
    return @max(firstFlightLen(ck, frag) + request, tickets + outbound.alert_reserve + 64);
}

/// RFC 8449 §4: the smallest `record_size_limit` a client may send.
pub const min_record_size_limit = 64;

/// `Config.max_fragment_len`, clamped.
fn fragmentLen(cfg: *const Config) u16 {
    return std.math.clamp(cfg.max_fragment_len, outbound.min_fragment, record.max_plaintext_len);
}

fn firstFlightLen(ck: *const CertifiedKey, frag: usize) usize {
    var chain: usize = 3;
    for (ck.chain) |c| chain += 3 + c.len + 2;
    if (ck.ocspStaple()) |o| chain += 4 + 4 + o.len;
    if (ck.sctList()) |l| chain += 4 + l.len;
    if (ck.delegated_credential) |dc| chain += 4 + dc.len;
    // A compressed one may be the longer: algorithm, two lengths and the
    // data, against the context octet and `chain` counted below.
    for (ck.compressed_certificates) |c| chain = @max(chain, 2 + 3 + 3 + c.data.len - 1);
    const sig = if (ck.key) |k| for (certverify.candidateSchemes(k)) |s| {
        break certverify.maxSignatureLen(s);
    } else 0 else if (ck.offload) |o| o.maxSignatureLen() else 0;
    const hrr: usize = record.header_len + (4 + 2 + 32 + 33 + 3 + 2 + 6 + 6) + 6;
    const flight = hrr + (4 + 2 + 32 + 33 + 3 + 2 + 8 + kex.max_server_share_len + 6) + // ServerHello
        6 + // CCS
        (4 + 2 + 4 + 2 + 1 + 255 + 4 + 4 + 5 + 6) + // EncryptedExtensions
        (4 + 1 + chain) + (4 + 4 + sig) + (4 + 48);
    // Each message may end a record of its own: one more than the content
    // needs per message (HRR, SH, CCS ×2, EE, Certificate, CV, Finished).
    const records = flight / frag + 8;
    return flight + records * (record.header_len + 1 + record.tag_len) + outbound.alert_reserve + 64;
}

pub const Event = union(enum) {
    /// Everything buffered was used: read more and feed again.
    need_more,
    /// The client's Finished verified: the connection is up.
    handshake_done,
    /// The ClientHello's early data is taken (`Config.early_data`): the
    /// server's flight is queued, `early_data` events follow until the
    /// client's EndOfEarlyData, then `handshake_done`. The server may write
    /// from here on (half-RTT data, before the client is authenticated).
    early_data_accepted,
    /// 0-RTT application data, which a recorded ClientHello can replay (RFC
    /// 8446 §8): a slice as for `app_data`.
    early_data: []u8,
    /// Application data, a slice of the buffer given to `feed` (inside
    /// `consumed`: use it before discarding those octets).
    app_data: []u8,
    /// The client sent close_notify. It may still be written to.
    peer_closed,
    /// The certificate's key is offloaded (`CertifiedKey.offload`): the
    /// flight up to the Certificate is queued (send it now), and the
    /// handshake waits for `provideSignature` over `signatureRequest`.
    /// `feed` takes nothing until then and says this again.
    signature_needed,
};

pub const Result = struct {
    event: Event,
    consumed: usize,
};

const State = enum { client_hello, client_hello_retry, server_signature, early_data, client_certificate, client_certificate_verify, client_finished, connected, failed };

/// What an offloaded key signs (`Server.signatureRequest`).
pub const SignatureRequest = struct {
    /// A `certverify.SignatureScheme` of `CertifiedKey.Offload.schemes`.
    scheme: u16,
    /// RFC 8446 §4.4.3's content — 64 spaces, the server's context string,
    /// a zero octet, the transcript hash — to sign as the scheme says (the
    /// signer hashes it: it is not a digest). Valid until
    /// `provideSignature` or `deinit`.
    message: []const u8,
    /// With `Config.sign_elsewhere`: the key the server holds and did not
    /// sign with, borrowed as `CertifiedKey.key` is. Null: the key is
    /// offloaded (`CertifiedKey.offload`), and the signer has it.
    key: ?certverify.SecretKey = null,
};

/// A signer for an offloaded key that answers at once (`Connection`'s):
/// the signature of `message` under `scheme`, in `out`
/// (`certverify.max_signature_len` octets).
pub const Signer = struct {
    ctx: ?*anyopaque = null,
    sign: *const fn (ctx: ?*anyopaque, scheme: u16, message: []const u8, out: []u8) error{SigningFailed}![]const u8,
};

const Transcript = union(enum) {
    sha256: tls13.transcript.Transcript(Sha256),
    sha384: tls13.transcript.Transcript(Sha384),
};

fn HashSuite(comptime H: type, comptime M: type) type {
    return struct {
        const Hash = H;
        const Hmac = M;
        const Hkdf = std.crypto.kdf.hkdf.Hkdf(M);
        const len = H.digest_length;

        fn transcript(t: *Transcript) *tls13.transcript.Transcript(H) {
            return if (H == Sha256) &t.sha256 else &t.sha384;
        }
    };
}
const S256 = HashSuite(Sha256, HmacSha256);
const S384 = HashSuite(Sha384, HmacSha384);

pub const Server = struct {
    config: *const Config,
    inbound: inbound.Inbound,
    out: outbound.Outbound,
    state: State = .client_hello,
    suite: record.CipherSuite = undefined,
    /// `suite` has been chosen (the ClientHello got that far).
    has_suite: bool = false,
    /// close_notify sent: no more writes, reading goes on.
    write_closed: bool = false,
    transcript: Transcript = undefined,
    /// Secrets of the schedule, `suite.hashLen()` octets each. The
    /// handshake ones are wiped once the client's Finished is verified.
    handshake_secret: [48]u8 = @splat(0),
    client_handshake_secret: [48]u8 = @splat(0),
    master_secret: [48]u8 = @splat(0),
    client_application_secret: [48]u8 = @splat(0),
    server_application_secret: [48]u8 = @splat(0),
    /// RFC 8446 §7.5's base, kept for the connection's life
    /// (`exportKeyingMaterial`).
    exporter_master_secret: [48]u8 = @splat(0),
    /// The Random of the ClientHello the handshake is made with (the inner
    /// one with ECH accepted): `Config.key_log`'s key for the connection.
    client_random: [32]u8 = @splat(0),
    /// The negotiated ALPN protocol (one of `config.alpn_protocols`).
    alpn: ?[]const u8 = null,
    /// The negotiated key-exchange group (0: not chosen yet).
    group: u16 = 0,
    sni_buf: [253]u8 = undefined,
    sni_len: ?u8 = null,
    peer_closed: bool = false,
    /// KeyUpdates the client may still send before its next application
    /// data.
    key_updates_left: u8 = max_key_updates,
    /// The server's own KeyUpdate, due but not yet in the output (it had no
    /// room): it goes out before any further record.
    tx_update: ?KeyUpdateRequest = null,
    /// NewSessionTickets to send after the client's Finished.
    tickets_due: u8 = 0,
    /// The output octets the last `writeSlot` gave, [start, end), until
    /// `commitWrite` or `abandonWrite` (end 0: none open). `deinit` wipes
    /// them even if never committed.
    write_slot_start: usize = 0,
    write_slot_end: usize = 0,
    /// The handshake resumed a session (a ticket's PSK was accepted).
    resumed: bool = false,
    /// A HelloRetryRequest was sent.
    retried: bool = false,
    /// On a resumption: the client's reported ticket age less the server's,
    /// in whole seconds (BoringSSL `SSL_get_ticket_age_skew`).
    age_skew_s: i64 = 0,
    /// The caller's (`setPeerBuffer`): the client's certificate (DER leaf),
    /// `peer_len` octets at `ticket_head_len`, from its Certificate or the
    /// ticket resumed; the tickets are sealed and opened around it.
    peer_buf: []u8 = &.{},
    peer_len: u16 = 0,
    /// The caller's (`setPeerChainBuffer`): the certificates the client
    /// sent after its leaf, `u24` length ‖ DER each, `peer_chain_len`
    /// octets, from a full handshake's Certificate (tickets do not carry
    /// them).
    peer_chain_buf: []u8 = &.{},
    peer_chain_len: u32 = 0,
    /// The client proved it holds the key of the leaf (its
    /// CertificateVerify verified, or the ticket was issued after one).
    peer_authenticated: bool = false,
    /// The scheme of the client's CertificateVerify (0: none), from the
    /// ticket on a resumption.
    peer_scheme: u16 = 0,
    /// When the client proved the leaf (`TicketFields.peer_auth_ms`).
    peer_auth_ms: i64 = 0,
    /// The earliest `notAfter` of the client's chain
    /// (`TicketFields.peer_not_after`), only for the tickets this
    /// connection issues.
    peer_not_after: i64 = 0,
    /// RFC 7250 at the last ClientHello: the `server_certificate_type` and
    /// `client_certificate_type` chosen (null: the client sent none).
    server_cert_type: ?u8 = null,
    client_cert_type: ?u8 = null,
    /// The client's leaf is a raw public key (a SubjectPublicKeyInfo).
    peer_raw: bool = false,
    /// QUIC: the server's handshake traffic secret and the client's early
    /// one (the record layer keeps neither: the QUIC stack takes them from
    /// `quicSecret`); wiped with the other handshake secrets.
    quic_server_hs: [48]u8 = @splat(0),
    quic_client_early: [48]u8 = @splat(0),
    /// QUIC: the client's 0-RTT is taken.
    quic_early: bool = false,
    /// QUIC: the alert a failure calls for, for the QUIC stack to send as
    /// CRYPTO_ERROR 0x100 + the description (RFC 9001 §4.8).
    quic_alert: ?alert.Description = null,
    /// QUIC: this connection's own transport parameters
    /// (`setQuicTransportParameters`; null: the configured ones), and
    /// whether `quicFeed` was called (they are then settled).
    quic_params: ?[]const u8 = null,
    quic_fed: bool = false,
    /// QUIC: the last ClientHello's transport parameters (in the joiner).
    quic_peer_params: ?[]const u8 = null,
    /// QUIC: what the tickets issued carry (`setQuicResumptionData`), and
    /// what the resumed one carried (null: not resumed).
    quic_resumption_data: []const u8 = "",
    quic_received: [255]u8 = undefined,
    quic_received_len: ?u8 = null,
    /// What became of the client's early data (set at the last ClientHello).
    early_reason: EarlyDataReason = .disabled,
    /// The first ClientHello offered early data, and a HelloRetryRequest
    /// answered it.
    early_hrr: bool = false,
    /// Early plaintext the client may still send (`EarlyData.max_size`).
    early_left: u32 = 0,
    /// An offloaded signature awaited (`server_signature`): the content to
    /// sign, its scheme, the key it is for, the server's handshake traffic
    /// secret the Finished is made with (wiped with the other handshake
    /// secrets), and the state the client's flight then starts in.
    sign_content: [certverify.max_signed_content_len]u8 = undefined,
    sign_len: u8 = 0,
    sign_scheme: u16 = 0,
    sign_cert: ?*const CertifiedKey = null,
    sign_server_hs: [48]u8 = @splat(0),
    after_signature: State = .failed,
    /// RFC 8449: the client's `record_size_limit` (null: none sent).
    peer_record_limit: ?u16 = null,
    /// SHA-256 over the first ClientHello's fields and extensions except
    /// those RFC 8446 §4.1.2 lets the second one change (`helloDigest`).
    first_hello_digest: [32]u8 = @splat(0),
    /// `Config.dynamic_records`: application data octets and records sent
    /// since the last reset, and when the last one was written.
    dyn_sent: u64 = 0,
    dyn_records: u32 = 0,
    dyn_last_ms: i64 = 0,
    /// `Config.ech`: the caller's buffer (`setEchBuffer`), what became of
    /// the first hello's offer, whether a hello offered at all (for
    /// `retry_configs`), the accepted offer and its HPKE context (a key:
    /// wiped with the handshake secrets).
    ech_buf: []u8 = &.{},
    ech_state: enum { none, accepted, rejected, backend } = .none,
    ech_offered: bool = false,
    ech_first: ech.Offer = undefined,
    ech_opener: ech.Opener = .{ .aes128 = undefined },
    /// `Config.ja4`: the first ClientHello's fingerprint.
    ja4_buf: [fingerprint.ja4_len]u8 = undefined,
    has_ja4: bool = false,

    /// secret-api-ok: returns the initial state; every secret field is zero until `feed` runs a handshake step (under `burn.handshake_burn`).
    pub fn init(config: *const Config, joiner_buf: []u8, output_buf: []u8) Server {
        var out: outbound.Outbound = .init(output_buf);
        out.max_fragment = fragmentLen(config);
        out.quic = config.quic != null;
        out.record_burn = config.record_burn;
        var in: inbound.Inbound = .init(joiner_buf);
        in.quic = config.quic != null;
        in.record_burn = config.record_burn;
        return .{
            .config = config,
            .inbound = in,
            .out = out,
        };
    }

    /// With `Config.client_auth`: the buffer the client's leaf is kept in,
    /// at least `peerBufferLen(ClientAuth.max_leaf_len)` octets, owned by the
    /// caller until `deinit` (like the joiner's). Set before the first
    /// `feed`. Tickets are sealed and opened in it; their secrets are wiped
    /// as soon as that is done, the leaf (not a secret) stays — also after
    /// `deinit`: a pooled buffer holds the last client's certificate.
    /// Call before the first `feed`: calling it later is a programmer error
    /// and panics (checked, in every build mode).
    pub fn setPeerBuffer(self: *Server, buf: []u8) void {
        if (self.state != .client_hello) @panic("tlsserver: setPeerBuffer after the first feed");
        self.peer_buf = buf;
    }

    /// With `Config.client_auth`: a buffer for the rest of the client's
    /// chain (the certificates after the leaf), so that `peerCertificates`
    /// hands the application the whole chain the client sent, as rustls
    /// `peer_certificates` and Go `PeerCertificates` do. Without it only the
    /// leaf is kept. A chain whose other certificates do not fit is refused
    /// (`bad_certificate`): the joiner's message cap
    /// (`inbound.default_max_message` by default) always fits. Owned by the
    /// caller until `deinit`; not a secret. Set before the first `feed`:
    /// calling it later is a programmer error and panics (checked, in every
    /// build mode).
    pub fn setPeerChainBuffer(self: *Server, buf: []u8) void {
        if (self.state != .client_hello) @panic("tlsserver: setPeerChainBuffer after the first feed");
        self.peer_chain_buf = buf;
    }

    /// With `Config.ech`: the buffer a client's encrypted ClientHello is
    /// decrypted and rebuilt in, `ech.bufferLen(Ech.max_client_hello_len)`
    /// octets, the caller's until `deinit` (it holds the inner ClientHello,
    /// not a secret). Without it every offer is declined. Set before the
    /// first `feed`: calling it later is a programmer error and panics
    /// (checked, in every build mode).
    pub fn setEchBuffer(self: *Server, buf: []u8) void {
        if (self.state != .client_hello) @panic("tlsserver: setEchBuffer after the first feed");
        self.ech_buf = buf;
    }

    /// RFC 9849: the client's encrypted ClientHello was decrypted and the
    /// handshake is the inner one's.
    pub fn echAccepted(self: *const Server) bool {
        return self.ech_state == .accepted;
    }

    fn peerLeaf(self: *const Server) []u8 {
        return if (self.peer_len == 0) self.peer_buf[0..0] else self.peer_buf[ticket_head_len..][0..self.peer_len];
    }

    /// Wipe every secret and both buffers.
    pub fn deinit(self: *Server) void {
        // The decrypted inner ClientHello (the real SNI, PSK identities): not
        // a key, but what ECH hides.
        if (self.ech_state != .none) zeroize(self.ech_buf);
        self.out.touch(self.write_slot_end);
        self.inbound.wipe();
        self.out.wipe();
        self.wipeHandshakeSecrets();
        std.crypto.secureZero(u8, &self.master_secret);
        std.crypto.secureZero(u8, &self.client_application_secret);
        std.crypto.secureZero(u8, &self.server_application_secret);
        std.crypto.secureZero(u8, &self.exporter_master_secret);
        self.state = .failed;
    }

    fn wipeHandshakeSecrets(self: *Server) void {
        std.crypto.secureZero(u8, &self.handshake_secret);
        std.crypto.secureZero(u8, &self.client_handshake_secret);
        std.crypto.secureZero(u8, &self.quic_server_hs);
        std.crypto.secureZero(u8, &self.quic_client_early);
        std.crypto.secureZero(u8, &self.sign_server_hs);
        self.ech_opener.wipe();
    }

    pub fn isConnected(self: *const Server) bool {
        return self.state == .connected;
    }

    /// The DNS name the client asked for, if any (valid while `self` is).
    pub fn serverName(self: *const Server) ?[]const u8 {
        return if (self.sni_len) |n| self.sni_buf[0..n] else null;
    }

    pub fn cipherSuite(self: *const Server) ?record.CipherSuite {
        return if (self.has_suite) self.suite else null;
    }

    /// The key-exchange group of the handshake (IANA code point), once the
    /// ClientHello was accepted.
    pub fn negotiatedGroup(self: *const Server) ?u16 {
        return if (self.group != 0) self.group else null;
    }

    /// The ALPN protocol chosen (one of `Config.alpn_protocols`), if any.
    pub fn alpnProtocol(self: *const Server) ?[]const u8 {
        return self.alpn;
    }

    /// The handshake resumed a session from a ticket (no certificate was
    /// sent).
    pub fn isResumed(self: *const Server) bool {
        return self.resumed;
    }

    /// The server sent a HelloRetryRequest (BoringSSL
    /// `SSL_used_hello_retry_request`).
    pub fn usedHelloRetryRequest(self: *const Server) bool {
        return self.retried;
    }

    /// The JA4 fingerprint of the client's first ClientHello (`Config.ja4`;
    /// null without it, before a ClientHello, or for one with more than
    /// `fingerprint.max_entries` suites or extensions).
    pub fn ja4(self: *const Server) ?*const [fingerprint.ja4_len]u8 {
        return if (self.has_ja4) &self.ja4_buf else null;
    }

    /// The client's RFC 8449 `record_size_limit`, if it sent one: the
    /// server's protected records stay within it (`write` included).
    pub fn peerRecordSizeLimit(self: *const Server) ?u16 {
        return self.peer_record_limit;
    }

    /// On a resumption, how far the client's idea of the ticket's age is
    /// ahead of the server's (negative: behind), in seconds — each age
    /// truncated to whole seconds first, as BoringSSL
    /// `SSL_get_ticket_age_skew`. Null without a resumption. It decides
    /// only whether early data is taken (`EarlyData.max_age_skew_s`): a
    /// resumption without early data gains a replayer nothing (RFC 8446 §8).
    pub fn ticketAgeSkew(self: *const Server) ?i64 {
        return if (self.resumed) self.age_skew_s else null;
    }

    /// The client's certificate (DER, the leaf of the chain the
    /// `ClientCertVerifier` accepted), once the client proved it holds its
    /// key; null without client authentication. On a resumption, the one
    /// of the handshake that issued the ticket. Valid while `self` is.
    /// While `inEarlyData()` (and until the client's Finished) that identity
    /// is only claimed: a replayed ClientHello carries the same ticket, so
    /// early data attributed to it may come from a replayer (RFC 8446 §8).
    pub fn peerCertificate(self: *const Server) ?[]const u8 {
        return if (self.peer_authenticated) self.peerLeaf() else null;
    }

    /// The client's chain as it sent it, leaf first (rustls
    /// `peer_certificates`, Go `ConnectionState.PeerCertificates`): the
    /// leaf (`peerCertificate`) and, with `setPeerChainBuffer`, the
    /// certificates that followed it in its Certificate message. Those are
    /// not carried by tickets or `serialize`: on a resumption or a
    /// deserialized connection only the leaf. Null without client
    /// authentication. Valid while `self` is.
    pub fn peerCertificates(self: *const Server) ?PeerCertificates {
        const leaf = self.peerCertificate() orelse return null;
        return .{ .leaf = leaf, .rest = self.peer_chain_buf[0..self.peer_chain_len] };
    }

    pub const PeerCertificates = struct {
        leaf: ?[]const u8,
        rest: []const u8,

        /// The next certificate (DER), leaf first; null after the last.
        pub fn next(it: *PeerCertificates) ?[]const u8 {
            if (it.leaf) |l| {
                it.leaf = null;
                return l;
            }
            if (it.rest.len < 3) return null;
            const n = std.mem.readInt(u24, it.rest[0..3], .big);
            const der = it.rest[3..][0..n];
            it.rest = it.rest[3 + n ..];
            return der;
        }
    };

    /// `peerCertificate` is an RFC 7250 raw public key: a DER
    /// SubjectPublicKeyInfo, not a certificate (`ClientAuth.raw_public_keys`).
    /// Check it before parsing `peerCertificate` as X.509 (`x509.parseSpki`
    /// for the key, `x509.spkiOf` for a certificate).
    pub fn peerRawPublicKey(self: *const Server) bool {
        return self.peer_authenticated and self.peer_raw;
    }

    /// The signature scheme of the client's CertificateVerify (null: no
    /// client certificate). On a resumption, the one of the handshake that
    /// issued the ticket (BoringSSL `SSL_get_peer_signature_algorithm`).
    pub fn peerSignatureScheme(self: *const Server) ?u16 {
        return if (self.peer_authenticated and self.peer_scheme != 0) self.peer_scheme else null;
    }

    /// The client's early data was taken (BoringSSL `SSL_early_data_accepted`).
    pub fn earlyDataAccepted(self: *const Server) bool {
        return self.early_reason == .accepted;
    }

    /// Why the client's early data was or was not taken (BoringSSL
    /// `SSL_get_early_data_reason`); meaningful once the ClientHello was
    /// accepted.
    pub fn earlyDataReason(self: *const Server) EarlyDataReason {
        return self.early_reason;
    }

    /// Early data was taken and the client's EndOfEarlyData has not come
    /// yet: application data received now is 0-RTT (BoringSSL
    /// `SSL_in_early_data`).
    pub fn inEarlyData(self: *const Server) bool {
        return self.state == .early_data;
    }

    /// Application data may be written: the handshake completed, or the
    /// server's flight is out after taking early data (half-RTT).
    pub fn canWrite(self: *const Server) bool {
        return switch (self.state) {
            .connected => true,
            .early_data, .client_finished => self.early_reason == .accepted,
            else => false,
        };
    }

    /// The signature an offloaded key owes (`signature_needed`), or null.
    /// secret-api-ok: the request names the key by a pointer (`certverify.SecretKey` is a union of pointers to the key the configuration holds); no octet of a key is copied into the result or this frame.
    pub fn signatureRequest(self: *const Server) ?SignatureRequest {
        if (self.state != .server_signature) return null;
        return .{ .scheme = self.sign_scheme, .message = self.sign_content[0..self.sign_len], .key = if (self.sign_cert) |ck| ck.key else null };
    }

    /// The `CertifiedKey` the handshake chose is read again here: it must
    /// outlive the wait (as every key outlives its connections).
    /// The offloaded key's signature over `signatureRequest().message`: the
    /// CertificateVerify and the Finished are queued, and `feed` goes on.
    /// With `Offload.verify` a signature that does not verify under the
    /// leaf's key fails the handshake (`InternalError`). Not awaiting one:
    /// `error.NoSignatureRequested`, and nothing changes.
    pub fn provideSignature(self: *Server, signature: []const u8) Error!void {
        if (self.state != .server_signature) return if (self.state == .failed) error.Closed else error.NoSignatureRequested;
        // `close` while the key signed: the flight is not finished in the
        // clear after the send key was wiped.
        if (self.write_closed) return self.fail(error.Closed);
        burn.run(burn.handshake_burn, Error!void, completeSignature, .{ self, signature }) catch |err| return self.fail(err);
    }

    /// The signer could not sign: the handshake fails with `internal_error`
    /// (queued for the caller to send).
    pub fn signatureFailed(self: *Server) void {
        if (self.state != .server_signature) return;
        std.debug.assert(self.fail(error.InternalError) == error.InternalError);
    }

    fn completeSignature(self: *Server, signature: []const u8) Error!void {
        const ck = self.sign_cert.?;
        const scheme: certverify.SignatureScheme = @fromBackingInt(self.sign_scheme);
        if (signature.len == 0 or signature.len > certverify.maxSignatureLen(scheme)) return error.InternalError;
        // A key held here (`Config.sign_elsewhere`) signed as it does inside `feed`: not verified.
        if (if (ck.offload) |o| o.verify else false) {
            const leaf = ck.chain[0];
            // A delegated credential's key signs, not the leaf's.
            const public = (if (ck.delegated_credential) |dc|
                clientauth.rawPublicKey((delegated.parse(dc) catch return error.InternalError).spki)
            else if (ck.raw_public_key)
                clientauth.rawPublicKey(leaf)
            else
                clientauth.leafPublicKey(leaf)) catch return error.InternalError;
            const L = self.suite.hashLen().?;
            const th = self.sign_content[self.sign_len - L .. self.sign_len];
            certverify.verify(scheme, public, .server, th, signature) catch return error.InternalError;
        }
        switch (self.suite) {
            .aes_256_gcm_sha384 => try self.sendSignature(S384, signature),
            else => try self.sendSignature(S256, signature),
        }
        std.crypto.secureZero(u8, &self.sign_server_hs);
        self.sign_cert = null;
        self.state = self.after_signature;
    }

    fn sendSignature(self: *Server, comptime H: type, signature: []const u8) Error!void {
        try self.send(H, try encoded(messages.certificateVerify(self.out.slot(), self.sign_scheme, signature)));
        try self.finishFlight(H, self.sign_server_hs[0..H.len]);
    }

    pub const ExportError = error{
        /// Neither complete nor writing half-RTT data (`canWrite`).
        HandshakeNotComplete,
        /// Over `max_exporter_label_len` octets.
        LabelTooLong,
        /// Over `maxExporterLen` octets for the suite's hash.
        OutputTooLong,
    };

    /// The longest exporter label (RFC 8446 §7.1 `HkdfLabel`).
    pub const max_exporter_label_len = ks.max_exporter_label_len;

    /// The longest exporter output under `suite`: 255 HKDF blocks (8160
    /// octets with SHA-256, 12240 with SHA-384).
    pub fn maxExporterLen(suite: record.CipherSuite) usize {
        return switch (suite) {
            .aes_256_gcm_sha384 => ks.maxExporterLen(S384.Hkdf),
            else => ks.maxExporterLen(S256.Hkdf),
        };
    }

    /// One direction's record protection as a record layer outside this
    /// module needs it (kTLS `tls12_crypto_info_*`, which TLS 1.3 uses
    /// too): key, static IV and the next record's sequence number.
    pub const ExtractedDirection = struct {
        key: [32]u8,
        /// 16 (AES-128-GCM) or 32.
        key_len: u8,
        iv: [record.nonce_len]u8,
        seq: u64,
    };

    /// rustls `ExtractedSecrets`. Holds secrets: `wipe` it once installed.
    pub const ExtractedSecrets = struct {
        suite: record.CipherSuite,
        /// Server to client.
        tx: ExtractedDirection,
        /// Client to server.
        rx: ExtractedDirection,

        pub fn wipe(self: *ExtractedSecrets) void {
            std.crypto.secureZero(u8, std.mem.asBytes(self));
        }
    };

    pub const ExtractError = error{
        /// `Config.enable_secret_extraction` is off.
        SecretExtractionDisabled,
        /// The handshake is not complete (early data included), or the
        /// connection failed or was closed.
        NotConnected,
        /// Records are still queued (`pendingOutput`), a KeyUpdate is due
        /// or the send key is at its record limit (`keyUpdate`, send it,
        /// then hand over), a write slot is open, or a handshake message is
        /// half received.
        NotQuiescent,
        /// A QUIC connection: its keys are `quicSecret`'s.
        WrongTransport,
    };

    /// Hand the record protection over (rustls `dangerous_extract_secrets`):
    /// both directions' keys, IVs and sequence numbers, after which this
    /// server is finished — every secret wiped (the exporter's included),
    /// every call `Closed`, and `peerCertificate`/`peerSignatureScheme`
    /// null: read the identity, ALPN, SNI and exported keying material
    /// first. The caller must have sent `pendingOutput` and fed every
    /// octet received so far, and must hold none unconsumed after the last
    /// `feed` (the server cannot see a partial record in the caller's
    /// buffer; under `Connection`, its reader's buffer must be empty); what
    /// arrives next is the new record layer's. As in rustls, the result has
    /// no traffic secrets: a KeyUpdate after the hand-over cannot be
    /// followed.
    pub fn extractSecrets(self: *Server, out: *ExtractedSecrets) ExtractError!void {
        if (self.config.quic != null) return error.WrongTransport;
        if (!self.config.enable_secret_extraction) return error.SecretExtractionDisabled;
        if (self.state != .connected or self.write_closed or self.peer_closed) return error.NotConnected;
        if (self.pendingOutput().len != 0 or self.tx_update != null or !self.inbound.joiner.isEmpty() or self.write_slot_end != 0)
            return error.NotQuiescent;
        if (self.out.tx.seq >= max_records_per_key) return error.NotQuiescent;
        const L = self.suite.hashLen().?;
        out.* = std.mem.zeroes(ExtractedSecrets);
        out.suite = self.suite;
        out.tx.key_len = @intCast(record.Protection.trafficKeyIv(self.suite, self.server_application_secret[0..L], &out.tx.key, &out.tx.iv) catch unreachable);
        out.tx.seq = self.out.tx.seq;
        out.rx.key_len = @intCast(record.Protection.trafficKeyIv(self.suite, self.client_application_secret[0..L], &out.rx.key, &out.rx.iv) catch unreachable);
        out.rx.seq = self.inbound.rx.seq;
        // `fail`'s wipe, without an alert (`Closed` calls for none).
        const e = self.fail(error.Closed);
        std.debug.assert(e == error.Closed);
    }

    pub const SerializeError = error{
        /// `Config.enable_secret_extraction` is off: the blob carries the
        /// traffic secrets, as `extractSecrets`'s result does.
        SecretExtractionDisabled,
        /// `context` over `max_blob_context_len` octets.
        ContextTooLong,
        /// The handshake is not complete, or the connection failed or was
        /// closed (either way).
        NotConnected,
        /// As for `extractSecrets`: output queued, a KeyUpdate due, the send
        /// key at its limit, a write slot open, a handshake message half
        /// received.
        NotQuiescent,
        /// A QUIC connection.
        WrongTransport,
        /// `out` is shorter than `blobLen()`.
        BufferTooSmall,
    };

    pub const DeserializeError = error{
        /// Not a blob of this version, sealed under `key` for `context`,
        /// intact.
        BadBlob,
        /// The blob's ALPN protocol is not among `config.alpn_protocols`, its
        /// client certificate does not fit the peer buffer, or `config` is
        /// QUIC.
        ConfigMismatch,
    };

    /// The version octet a blob starts with.
    pub const blob_version: u8 = 1;
    const blob_ad = "tlsserver connection v1";
    /// The longest `context` a blob is bound to.
    pub const max_blob_context_len = 255;

    /// The blob's AAD: the label, the version, the caller's context.
    fn blobAd(buf: *[blob_ad.len + 1 + max_blob_context_len]u8, context: []const u8) []const u8 {
        @memcpy(buf[0..blob_ad.len], blob_ad);
        buf[blob_ad.len] = blob_version;
        @memcpy(buf[blob_ad.len + 1 ..][0..context.len], context);
        return buf[0 .. blob_ad.len + 1 + context.len];
    }
    /// version ‖ nonce ‖ ciphertext ‖ tag; the plaintext's fixed part.
    const blob_overhead = 1 + 12 + 16;
    const blob_fixed = 2 + 2 + 3 * 48 + 8 + 8 + 1 + 1 + 1 + 255 + 1 + 253 + 1 + 8 + 2 + 1 + 2 + 8 + 1 + 1 + 3 + 1 + 1 + fingerprint.ja4_len + 1 + 2;

    /// The length of the blob `serialize` writes for a client leaf of
    /// `peer` octets (0 without one; `blobLen` for this connection's).
    pub fn serializedLen(peer: usize) usize {
        return blob_overhead + blob_fixed + peer;
    }

    /// `serializedLen` for this connection.
    pub fn blobLen(self: *const Server) usize {
        return serializedLen(self.peer_len);
    }

    /// The connection, sealed under `key` (AES-256-GCM, a random nonce), to
    /// go on in another process or after a restart (`deserialize`) without
    /// the client noticing (s2n `s2n_connection_serialize`, whose blob is
    /// plaintext for the caller to protect; rustls has none). Needs
    /// `Config.enable_secret_extraction` (the blob carries the traffic
    /// secrets). `context` (at most 255 octets) is bound into the seal:
    /// `deserialize` must get the same — make it name this connection and
    /// this hand-over (an id and a generation counter), so a blob cannot
    /// be resumed for another connection or twice: **a blob is single-use.**
    /// Two live copies seal different records under one key and one
    /// sequence number (AES-GCM nonce reuse): the caller keeps the blob
    /// from being resumed twice or rolled back. `config.random` must be a
    /// CSPRNG (it draws the nonce). It holds the
    /// application traffic secrets and the exporter's, both sequence
    /// numbers, the negotiated parameters (suite, group, ALPN, SNI, the
    /// client's certificate and how it was proved, resumption, early data,
    /// ECH, the record size limit, JA4). Conditions are `extractSecrets`'s:
    /// output sent, every octet received fed (octets the caller holds
    /// unconsumed go along with the blob), no KeyUpdate due. Afterwards this
    /// server is finished, as after `extractSecrets`: one live copy of the
    /// keys, so the record nonces never repeat. Rotate `key` as a STEK.
    pub fn serialize(self: *Server, out: []u8, key: *const [32]u8, context: []const u8) SerializeError![]u8 {
        if (self.config.quic != null) return error.WrongTransport;
        if (!self.config.enable_secret_extraction) return error.SecretExtractionDisabled;
        if (context.len > max_blob_context_len) return error.ContextTooLong;
        if (self.state != .connected or self.write_closed or self.peer_closed) return error.NotConnected;
        if (self.pendingOutput().len != 0 or self.tx_update != null or !self.inbound.joiner.isEmpty() or self.write_slot_end != 0)
            return error.NotQuiescent;
        if (self.out.tx.seq >= max_records_per_key) return error.NotQuiescent;
        if (out.len < serializedLen(self.peer_len)) return error.BufferTooSmall;
        burn.run(burn.handshake_burn, void, serializeBody, .{ self, out, key, context });
        const n = serializedLen(self.peer_len);
        // `fail`'s wipe, without an alert (`Closed` calls for none).
        const e = self.fail(error.Closed);
        std.debug.assert(e == error.Closed);
        return out[0..n];
    }

    fn serializeBody(self: *Server, out: []u8, key: *const [32]u8, context: []const u8) void {
        const pt = out[13..][0 .. blob_fixed + self.peer_len];
        @memset(pt, 0);
        var w: std.Io.Writer = .fixed(pt);
        const put = struct {
            fn int(wr: *std.Io.Writer, comptime T: type, v: T) void {
                wr.writeInt(T, v, .big) catch unreachable;
            }
            fn bytes(wr: *std.Io.Writer, b: []const u8) void {
                wr.writeAll(b) catch unreachable;
            }
        };
        put.int(&w, u16, @backingInt(self.suite));
        put.int(&w, u16, self.group);
        put.bytes(&w, &self.client_application_secret);
        put.bytes(&w, &self.server_application_secret);
        put.bytes(&w, &self.exporter_master_secret);
        put.int(&w, u64, self.out.tx.seq);
        put.int(&w, u64, self.inbound.rx.seq);
        put.int(&w, u8, self.key_updates_left);
        const alpn = self.alpn orelse "";
        put.int(&w, u8, @intFromBool(self.alpn != null));
        put.int(&w, u8, @intCast(alpn.len));
        var pad: [255]u8 = @splat(0);
        @memcpy(pad[0..alpn.len], alpn);
        put.bytes(&w, &pad);
        put.int(&w, u8, @intFromBool(self.sni_len != null));
        @memset(&pad, 0);
        if (self.sni_len) |n| @memcpy(pad[0..n], self.sni_buf[0..n]);
        put.bytes(&w, pad[0..253]);
        put.int(&w, u8, self.sni_len orelse 0);
        put.int(&w, i64, self.age_skew_s);
        put.int(&w, u16, self.peer_scheme);
        put.int(&w, u8, @as(u8, @intFromBool(self.resumed)) | @as(u8, @intFromBool(self.retried)) << 1 | @as(u8, @intFromBool(self.peer_authenticated)) << 2 | @as(u8, @intFromBool(self.peer_raw)) << 3 | @as(u8, @intFromBool(self.ech_state == .accepted)) << 4 | @as(u8, @intFromBool(self.has_ja4)) << 5);
        put.int(&w, u16, self.peer_len);
        put.int(&w, i64, self.peer_auth_ms);
        put.int(&w, u8, self.server_cert_type orelse 0xff);
        put.int(&w, u8, self.client_cert_type orelse 0xff);
        put.int(&w, u24, if (self.peer_record_limit) |l| l else 0);
        put.int(&w, u8, @backingInt(self.early_reason));
        put.int(&w, u8, @intFromBool(self.dyn_sent >= (if (self.config.dynamic_records) |d| d.boost_after else 0)));
        put.bytes(&w, if (self.has_ja4) &self.ja4_buf else &@as([fingerprint.ja4_len]u8, @splat(0)));
        put.int(&w, u8, 0); // reserved
        put.int(&w, u16, 0); // reserved
        std.debug.assert(w.end == blob_fixed);
        put.bytes(&w, self.peerLeaf());
        out[0] = blob_version;
        self.config.random.bytes(out[1..13]);
        const tag = out[13 + pt.len ..][0..16];
        var ad: [blob_ad.len + 1 + max_blob_context_len]u8 = undefined;
        aesgcm.Aes256Gcm.encryptInto(pt, tag, pt, blobAd(&ad, context), out[1..13].*, key);
    }

    /// The connection `serialize` sealed, resumed into `out` over `config`
    /// with fresh buffers (as for `init`; `peer_buf` as for `setPeerBuffer`,
    /// needed only for a blob with a client certificate): connected, every
    /// parameter as it was. Feed it the octets received after the blob was
    /// made (and any the old one left unconsumed). The configuration must
    /// offer the same ALPN protocol (`ConfigMismatch`); the rest of it
    /// (tickets, KeyUpdate limits, dynamic records) is the new one's.
    /// `blob` is decrypted in place and consumed: its secrets are wiped,
    /// so a failed attempt (`ConfigMismatch`) cannot be retried with it.
    /// `out` must hold no live server (it is overwritten); on an error it is
    /// a failed one (`deinit` it as any). `context` is `serialize`'s.
    pub fn deserialize(out: *Server, config: *const Config, joiner_buf: []u8, output_buf: []u8, peer_buf: []u8, blob: []u8, key: *const [32]u8, context: []const u8) DeserializeError!void {
        out.* = .init(config, joiner_buf, output_buf);
        out.peer_buf = peer_buf;
        errdefer out.deinit();
        if (config.quic != null) return error.ConfigMismatch;
        if (context.len > max_blob_context_len) return error.BadBlob;
        if (blob.len < blob_overhead + blob_fixed or blob.len > serializedLen(std.math.maxInt(u16)) or blob[0] != blob_version) return error.BadBlob;
        try burn.run(burn.handshake_burn, DeserializeError!void, deserializeBody, .{ out, blob, key, context });
    }

    fn deserializeBody(s: *Server, blob: []u8, key: *const [32]u8, context: []const u8) DeserializeError!void {
        const pt = blob[13 .. blob.len - 16];
        defer std.crypto.secureZero(u8, pt[0..@min(pt.len, 2 + 2 + 3 * 48)]);
        var ad: [blob_ad.len + 1 + max_blob_context_len]u8 = undefined;
        aesgcm.Aes256Gcm.decryptInto(pt, pt, blob[blob.len - 16 ..][0..16].*, blobAd(&ad, context), blob[1..13].*, key) catch return error.BadBlob;
        var r: std.Io.Reader = .fixed(pt);
        const get = struct {
            fn int(rd: *std.Io.Reader, comptime T: type) T {
                return rd.takeInt(T, .big) catch unreachable;
            }
            fn bytes(rd: *std.Io.Reader, n: usize) []u8 {
                return rd.take(n) catch unreachable;
            }
        };
        const suite: record.CipherSuite = @fromBackingInt(get.int(&r, u16));
        const L = suite.hashLen() orelse return error.BadBlob;
        s.suite = suite;
        s.has_suite = true;
        s.group = get.int(&r, u16);
        @memcpy(&s.client_application_secret, get.bytes(&r, 48));
        @memcpy(&s.server_application_secret, get.bytes(&r, 48));
        @memcpy(&s.exporter_master_secret, get.bytes(&r, 48));
        const tx_seq = get.int(&r, u64);
        const rx_seq = get.int(&r, u64);
        s.key_updates_left = get.int(&r, u8);
        const has_alpn = get.int(&r, u8) != 0;
        const alpn_len = get.int(&r, u8);
        const alpn = get.bytes(&r, 255)[0..alpn_len];
        if (has_alpn) {
            s.alpn = for (s.config.alpn_protocols) |p| {
                if (std.mem.eql(u8, p, alpn)) break p;
            } else return error.ConfigMismatch;
        }
        const has_sni = get.int(&r, u8) != 0;
        const sni = get.bytes(&r, 253);
        const sni_len = get.int(&r, u8);
        if (has_sni) {
            if (sni_len > 253) return error.BadBlob;
            s.setServerName(sni[0..sni_len]);
        }
        s.age_skew_s = get.int(&r, i64);
        s.peer_scheme = get.int(&r, u16);
        const flags = get.int(&r, u8);
        s.resumed = flags & 1 != 0;
        s.retried = flags & 2 != 0;
        s.peer_authenticated = flags & 4 != 0;
        s.peer_raw = flags & 8 != 0;
        if (flags & 16 != 0) s.ech_state = .accepted;
        s.has_ja4 = flags & 32 != 0;
        const peer_len = get.int(&r, u16);
        s.peer_auth_ms = get.int(&r, i64);
        const sct = get.int(&r, u8);
        const cct = get.int(&r, u8);
        s.server_cert_type = if (sct == 0xff) null else sct;
        s.client_cert_type = if (cct == 0xff) null else cct;
        const limit = get.int(&r, u24);
        // `serialize` writes 0 or a limit a client may send (RFC 8449: 64..65535).
        s.peer_record_limit = if (limit == 0) null else blk: {
            if (limit < min_record_size_limit) return error.BadBlob;
            break :blk std.math.cast(u16, limit) orelse return error.BadBlob;
        };
        s.early_reason = std.enums.fromInt(EarlyDataReason, get.int(&r, u8)) orelse return error.BadBlob;
        if (get.int(&r, u8) != 0) if (s.config.dynamic_records) |d| {
            s.dyn_sent = d.boost_after;
        };
        @memcpy(&s.ja4_buf, get.bytes(&r, fingerprint.ja4_len));
        _ = get.int(&r, u8);
        _ = get.int(&r, u16);
        if (r.bufferedLen() != peer_len) return error.BadBlob;
        if (peer_len != 0) {
            if (s.peer_buf.len < ticket_head_len + peer_len) return error.ConfigMismatch;
            @memcpy(s.peer_buf[ticket_head_len..][0..peer_len], get.bytes(&r, peer_len));
        }
        s.peer_len = peer_len;
        // The record layer, where the old one stopped.
        s.out.installTx(suite, s.server_application_secret[0..L]) catch return error.BadBlob;
        s.out.tx.seq = tx_seq;
        if (s.peer_record_limit) |l| s.out.max_fragment = @min(s.out.max_fragment, @min(l, record.max_plaintext_len + 1) - 1);
        s.inbound.installRx(suite, s.client_application_secret[0..L]) catch return error.BadBlob;
        s.inbound.rx.seq = rx_seq;
        s.inbound.handshake_seen = true;
        s.inbound.decrypted_any = true;
        s.inbound.app_data_ok = true;
        s.inbound.ccs_left = 0;
        s.state = .connected;
    }

    pub const QuicResult = struct {
        /// `handshake_done` (the client's Finished verified),
        /// `early_data_accepted` (its 0-RTT is taken: `quicSecret(.read,
        /// .early)`) or `signature_needed` (an offloaded key: answer with
        /// `provideSignature`, then send `quicOutput`); null: nothing to
        /// report.
        event: ?Event = null,
        /// The client's transport parameters, when this call took its
        /// ClientHello (the second one after a HelloRetryRequest): opaque
        /// RFC 9000 §18 octets, valid until the next `quicFeed`.
        transport_parameters: ?[]const u8 = null,
    };

    /// QUIC: handshake octets the client sent in CRYPTO frames at `level`,
    /// in order (RFC 9001 §4.1.3). Data at a level the handshake is not at
    /// (Initial for the ClientHello, Handshake for the client's flight; 0-RTT
    /// packets carry none), or data past a message that changes the level,
    /// is `unexpected_message`. After each call: send `quicOutput`, and
    /// install every `quicSecret` that became available. On an error the
    /// handshake is dead: close with CRYPTO_ERROR for `quicAlert`.
    ///
    /// `handshake_done` is the last event. The server may be released
    /// (`deinit`, then its buffers) once the output of that call is taken
    /// (the tickets are in it) and the application secrets with it; the
    /// list of what else to copy first is in `SPEC.md`, "Releasing a QUIC
    /// server".
    pub fn quicFeed(self: *Server, level: QuicLevel, data: []const u8) Error!QuicResult {
        if (self.config.quic == null) return error.WrongTransport;
        if (self.state == .failed) return error.Closed;
        self.quic_fed = true;
        var res: QuicResult = .{};
        var at: usize = 0;
        while (at < data.len) {
            if (level != self.quicReadLevel()) return self.fail(error.UnexpectedMessage);
            const n = @min(data.len - at, self.inbound.joiner.fragment_room);
            self.inbound.joiner.push(data[at..][0..n]) catch |err| return self.fail(err);
            at += n;
            while (self.inbound.joiner.next() catch |err| return self.fail(err)) |m| {
                const is_hello = m.msg_type == @backingInt(messages.HandshakeType.client_hello);
                if (self.onHandshake(m) catch |err| return self.fail(err)) |e| res.event = e;
                if (is_hello) res.transport_parameters = self.quic_peer_params;
            }
            // A message that moved the level ended this level's data: what
            // is left in the joiner `installRx` refused, the next chunk the
            // level check above refuses.
        }
        return res;
    }

    /// The level the client's next CRYPTO data must come at.
    fn quicReadLevel(self: *const Server) QuicLevel {
        return switch (self.state) {
            .client_hello, .client_hello_retry => .initial,
            .connected, .failed => .application,
            else => .handshake,
        };
    }

    /// QUIC: the handshake octets to send next, at their level (lowest
    /// level first); `discardOutput` what went into CRYPTO frames.
    pub fn quicOutput(self: *const Server) ?struct { level: QuicLevel, data: []const u8 } {
        // After a failure a flight may be cut short: nothing goes out (the
        // QUIC stack closes with `quicAlert`).
        if (self.state == .failed) return null;
        const p = self.out.quicPending() orelse return null;
        return .{ .level = @fromBackingInt(@intCast(p.level)), .data = p.data };
    }

    pub const QuicDirection = enum { read, write };

    /// QUIC: the traffic secret protecting `level` in `direction` (the QUIC
    /// stack derives its packet keys with `quic-crypto`, the hash being
    /// `cipherSuite()`'s), or null while there is none — Initial keys come
    /// from the connection ID (`quic-crypto` `deriveInitialSecrets`). The
    /// handshake (and early) secrets are wiped once the client's Finished
    /// is verified, the application ones at `deinit`: take them after the
    /// `quicFeed` that made them available.
    /// secret-api-ok: returns a slice of the server's own secret fields; nothing is derived or copied in this frame.
    pub fn quicSecret(self: *const Server, direction: QuicDirection, level: QuicLevel) ?[]const u8 {
        if (self.config.quic == null or !self.has_suite) return null;
        const L = self.suite.hashLen().?;
        const handshaking = switch (self.state) {
            .server_signature, .client_certificate, .client_certificate_verify, .client_finished => true,
            else => false,
        };
        return switch (direction) {
            .write => switch (level) {
                .handshake => if (handshaking) self.quic_server_hs[0..L] else null,
                .application => if (self.out.quic_level == 3 and self.state != .failed) self.server_application_secret[0..L] else null,
                .initial, .early => null,
            },
            .read => switch (level) {
                .early => if (self.quic_early and handshaking) self.quic_client_early[0..L] else null,
                .handshake => if (handshaking) self.client_handshake_secret[0..L] else null,
                .application => if (self.state == .connected) self.client_application_secret[0..L] else null,
                .initial => null,
            },
        };
    }

    pub const QuicParametersError = error{
        /// The server is not a QUIC one (`Config.quic` is null).
        WrongTransport,
        /// Over 65535 octets, the length field of the extension.
        TransportParametersTooLong,
        /// `quicFeed` was called before, or the connection is over.
        TransportParametersTooLate,
    };

    /// QUIC: this connection's transport parameters (RFC 9000 §18, encoded
    /// by the QUIC stack), sent instead of `Quic.transport_parameters`. Set
    /// before the first `quicFeed`; a second call before it replaces the
    /// first. On an error the ones set before stay.
    ///
    /// `bytes` is borrowed, not copied: it must stay unchanged until the
    /// `quicFeed` that answers the ClientHello has returned, which is when
    /// `quicSecret(.write, .handshake)` is there (a HelloRetryRequest does
    /// not send them yet), or until a `quicFeed` failed or `deinit`. They go
    /// out in the server's first flight: when they are longer than the
    /// configured ones, the output buffer must be longer than `minOutputLen`
    /// by the difference.
    pub fn setQuicTransportParameters(self: *Server, bytes: []const u8) QuicParametersError!void {
        if (self.config.quic == null) return error.WrongTransport;
        if (self.quic_fed or self.state == .failed) return error.TransportParametersTooLate;
        if (bytes.len > std.math.maxInt(u16)) return error.TransportParametersTooLong;
        self.quic_params = bytes;
    }

    /// QUIC: `quicFeed` takes its input apart into pieces of at most
    /// `octets` (1 to 2^14, a value outside becomes the nearest), so that the
    /// joiner's buffer needs room for one piece beside the longest message
    /// and not for a whole TLS record, which QUIC does not have:
    /// `inbound.Joiner.bufferLenFor(max_message, octets)`. A client may cut
    /// its messages as it likes whatever this is. Set before the first
    /// `quicFeed`; without the call a buffer of `Joiner.bufferLen` is needed.
    pub fn setQuicFragmentRoom(self: *Server, octets: usize) error{WrongTransport}!void {
        if (self.config.quic == null) return error.WrongTransport;
        self.inbound.joiner.fragment_room = std.math.clamp(octets, 1, record.max_plaintext_len);
    }

    /// QUIC: the data each NewSessionTicket carries for the QUIC stack (at
    /// most 255 octets; rustls `set_resumption_data`), typically the
    /// transport parameters 0-RTT must be checked against. Set before the
    /// client's Finished (the tickets are issued then); borrowed until.
    /// `error.ResumptionDataTooLong` for more than 255 octets (nothing set).
    pub fn setQuicResumptionData(self: *Server, data: []const u8) error{ResumptionDataTooLong}!void {
        if (data.len > 255) return error.ResumptionDataTooLong;
        self.quic_resumption_data = data;
    }

    /// QUIC: the resumption data of the ticket this connection resumed
    /// (rustls `received_resumption_data`); null on a full handshake.
    pub fn quicResumptionData(self: *const Server) ?[]const u8 {
        return if (self.quic_received_len) |n| self.quic_received[0..n] else null;
    }

    /// QUIC: the alert behind the last failure, for CRYPTO_ERROR 0x100 +
    /// its code (RFC 9001 §4.8); null: none to send (the peer aborted, or a
    /// misuse such as `WrongTransport`) — close with INTERNAL_ERROR.
    pub fn quicAlert(self: *const Server) ?alert.Description {
        return self.quic_alert;
    }

    /// RFC 8446 §7.5 (RFC 5705's interface): `out.len` octets of keying
    /// material for `label` and `context` from the exporter master secret.
    /// No context and an empty one give the same value in TLS 1.3, so
    /// there is no "no context" form. Available once `canWrite()` holds:
    /// the handshake completed, or early data was taken and the server is
    /// writing half-RTT data (BoringSSL; the client's Finished, and its
    /// certificate, are then still to come). Not the early exporter
    /// (`early_exporter_master_secret`). The secret lives until `deinit`
    /// or a failure.
    pub fn exportKeyingMaterial(self: *const Server, out: []u8, label: []const u8, context: []const u8) ExportError!void {
        if (!self.canWrite()) return error.HandshakeNotComplete;
        if (label.len > max_exporter_label_len) return error.LabelTooLong;
        if (out.len > maxExporterLen(self.suite)) return error.OutputTooLong;
        switch (self.suite) {
            .aes_256_gcm_sha384 => try ks.exportKeyingMaterial(S384.Hash, S384.Hkdf, out, &self.exporter_master_secret, label, context),
            else => try ks.exportKeyingMaterial(S256.Hash, S256.Hkdf, out, self.exporter_master_secret[0..32], label, context),
        }
    }

    /// secret-api-ok: reads `config`'s flags (quic, dynamic_records) only; the ECH private keys behind `config.ech` are never followed here, and records are sealed under `Outbound`'s own burns.
    pub fn pendingOutput(self: *const Server) []const u8 {
        // QUIC: one level at a time (`quicOutput` names it); the levels'
        // octets must never go out together.
        if (self.config.quic != null) return if (self.quicOutput()) |o| o.data else "";
        return self.out.pending();
    }

    pub fn discardOutput(self: *Server, n: usize) void {
        self.out.discard(n);
    }

    /// Process received octets (`buf`: everything received and not yet
    /// consumed) up to the next event. On an error the connection is dead:
    /// the alert it calls for (if any) is already in `pendingOutput` —
    /// send it, then close.
    // burn-arms-ok: the app_data arm hands out an already-decrypted record (the record layer burns with record_burn); it computes nothing secret.
    pub fn feed(self: *Server, buf: []u8) Error!Result {
        if (self.config.quic != null) return error.WrongTransport;
        if (self.state == .failed) return error.Closed;
        if (self.state == .server_signature) return .{ .event = .signature_needed, .consumed = 0 };
        self.flushKeyUpdate() catch |err| return self.fail(err);
        var at: usize = 0;
        while (true) {
            const r = self.inbound.next(buf[at..]) catch |err| return self.fail(err);
            at += r.consumed;
            switch (r.event) {
                .need_more => return .{ .event = .need_more, .consumed = at },
                .app_data => |d| {
                    if (self.state == .early_data) {
                        // RFC 8446 §4.2.10: no more than max_early_data_size.
                        if (d.len > self.early_left) return self.fail(error.TooMuchEarlyData);
                        self.early_left -= @intCast(d.len);
                        return .{ .event = .{ .early_data = d }, .consumed = at };
                    }
                    // Only a record that carries data refills the KeyUpdate
                    // budget (BoringSSL `kMaxKeyUpdates`): empty records
                    // between KeyUpdates would make the cap moot.
                    if (d.len != 0) self.key_updates_left = max_key_updates;
                    return .{ .event = .{ .app_data = d }, .consumed = at };
                },
                .peer_closed => {
                    self.peer_closed = true;
                    return .{ .event = .peer_closed, .consumed = at };
                },
                .handshake => |m| {
                    // Out of line: inlined, the handshake's dispatch made
                    // the caller's frame (`Connection.step`) ~18 KiB, on
                    // the path of every read and below which a connection
                    // parks between requests.
                    const ev = @call(.never_inline, onHandshake, .{ self, m }) catch |err| return self.fail(err);
                    if (ev) |e| return .{ .event = e, .consumed = at };
                },
            }
        }
    }

    /// Seal application data into the output, as much as fits (at least
    /// one octet unless the output is full). Returns how much was taken.
    /// A record is not cut short to fit behind output still pending: send
    /// that first (`error.OutputFull` when nothing was taken). An output
    /// smaller than `full_record_output_len` cuts records to what it holds.
    /// secret-api-ok: reads `config`'s flags (quic, dynamic_records) only; the ECH private keys behind `config.ech` are never followed here, and records are sealed under `Outbound`'s own burns.
    pub fn write(self: *Server, data: []const u8) Error!usize {
        if (self.config.quic != null) return error.WrongTransport;
        try self.checkWritable();
        var done: usize = 0;
        while (done < data.len) {
            const s = try self.writeSlot();
            // A record cut short only because earlier records still wait
            // in the buffer goes out whole after the caller sends them
            // (record boundaries follow the data, not the buffer's fill).
            const want = @min(data.len - done, self.recordLen());
            if (s.len == 0 or (s.len < want and self.out.len != 0)) break;
            const n = @min(s.len, want);
            @memcpy(s[0..n], data[done..][0..n]);
            try self.commitWrite(n);
            done += n;
        }
        if (done == 0 and data.len != 0) return error.OutputFull;
        return done;
    }

    /// Where application data can be written in place, inside the record
    /// it will be sealed in (no copy): at most one record's content
    /// (`Config.max_fragment_len`), less when output still pending leaves
    /// less room. Write up to its length, then `commitWrite` — with no other
    /// call on the server in between (each may queue records over it). Empty:
    /// send the pending output first. A KeyUpdate that is due goes out
    /// before the slot is given.
    /// secret-api-ok: reads `config`'s flags (quic, dynamic_records) only; the ECH private keys behind `config.ech` are never followed here, and records are sealed under `Outbound`'s own burns.
    pub fn writeSlot(self: *Server) Error![]u8 {
        if (self.config.quic != null) return error.WrongTransport;
        try self.checkWritable();
        // RFC 8446 §5.5: retire the key well before its usage limit.
        if (self.out.tx.seq >= max_records_per_key and self.tx_update == null)
            self.tx_update = .update_requested;
        self.flushKeyUpdate() catch |err| return self.fail(err);
        if (self.tx_update != null) return self.out.buf[0..0];
        const s = self.out.slot();
        const w = s[0..@min(s.len, self.recordLen())];
        if (w.len != 0) {
            self.write_slot_start = @intFromPtr(w.ptr) - @intFromPtr(self.out.buf.ptr);
            self.write_slot_end = self.write_slot_start + w.len;
        }
        return w;
    }

    /// Seal the first `n` octets of the last `writeSlot` as one application
    /// data record (`n` at most its length; 0 seals nothing). `n` is what
    /// was written: octets of the slot past it must not hold data.
    /// secret-api-ok: reads `config`'s flags (quic, dynamic_records) only; the ECH private keys behind `config.ech` are never followed here, and records are sealed under `Outbound`'s own burns.
    pub fn commitWrite(self: *Server, n: usize) Error!void {
        if (self.config.quic != null) return error.WrongTransport;
        // `n` past the slot (or the record limit) seals nothing: the slot is
        // closed whole (its octets are wiped by `deinit`), the call fails.
        const fits = self.closeWriteSlot(n);
        if (n == 0) return;
        if (!self.canWrite() or self.write_closed) return error.Closed;
        if (!fits or n > self.out.max_fragment) return error.OutputFull;
        self.out.commit(.application_data, n) catch |err| {
            // Not sealed: the plaintext does not wait for `deinit` to go.
            zeroize(self.out.buf[self.out.len..]);
            return self.fail(err);
        };
        if (self.config.dynamic_records) |d| {
            self.dyn_sent +|= n;
            self.dyn_records +|= 1;
            if (d.clock) |c| self.dyn_last_ms = c.now_ms(c.ctx);
        }
    }

    /// The content of the next application data record, at most: the
    /// configured fragment, or less while `Config.dynamic_records` is
    /// ramping up (a writer that fills `writeSlot` sends records this long).
    pub fn recordLen(self: *Server) u16 {
        const max = self.out.max_fragment;
        const d = self.config.dynamic_records orelse return max;
        // Idle since the last record written (`commitWrite` stamps it).
        if (d.clock) |c| if (self.dyn_records != 0 and c.now_ms(c.ctx) -| self.dyn_last_ms >= d.idle_reset_ms) {
            self.dyn_sent = 0;
            self.dyn_records = 0;
        };
        if (self.dyn_sent >= d.boost_after) return max;
        const n = @as(u64, @max(d.segment_len, 1)) * (@as(u64, self.dyn_records) + 1);
        return @intCast(@min(n, max));
    }

    fn checkWritable(self: *const Server) Error!void {
        if (self.state == .failed or self.write_closed) return error.Closed;
        if (!self.canWrite()) return error.NotConnected;
    }

    /// Give up the last `writeSlot` after writing its first `n` octets
    /// (`Connection` closing with a partial record): nothing is sealed, and
    /// `deinit` wipes just those `n`.
    /// secret-api-ok: reads `config`'s flags (quic, dynamic_records) only; the ECH private keys behind `config.ech` are never followed here, and records are sealed under `Outbound`'s own burns.
    pub fn abandonWrite(self: *Server, n: usize) void {
        if (self.config.quic != null) return;
        // An `n` past the slot is clamped to it: nothing is sealed, `deinit`
        // wipes at most the slot.
        _ = self.closeWriteSlot(n);
    }

    /// The open slot's first `n` octets hold data; it is closed. False when
    /// `n` exceeds the slot: the whole slot is then marked as written (so
    /// `deinit` wipes it) and the caller must not seal it.
    fn closeWriteSlot(self: *Server, n: usize) bool {
        if (self.write_slot_end == 0) return true;
        const room = self.write_slot_end - self.write_slot_start;
        self.out.touch(self.write_slot_start + @min(n, room));
        self.write_slot_end = 0;
        return n <= room;
    }

    /// Turn the send key over now (RFC 8446 §4.6.3), asking the client to
    /// turn its own over too when `request` is `update_requested`. The
    /// KeyUpdate goes out before any later record — at once if the output
    /// has room. A KeyUpdate already due is not repeated, but one due
    /// without a request is turned into `update_requested` if that is asked.
    /// secret-api-ok: reads `config`'s flags (quic, dynamic_records) only; the ECH private keys behind `config.ech` are never followed here, and records are sealed under `Outbound`'s own burns.
    pub fn keyUpdate(self: *Server, request: KeyUpdateRequest) Error!void {
        if (self.config.quic != null) return error.WrongTransport;
        switch (self.state) {
            .connected => {},
            .failed => return error.Closed,
            else => return error.NotConnected,
        }
        if (self.write_closed) return error.Closed;
        if (self.tx_update == null or request == .update_requested) self.tx_update = request;
        self.flushKeyUpdate() catch |err| return self.fail(err);
    }

    /// Send the due KeyUpdate, if the output has room: sealed under the old
    /// key, everything after it under the next one.
    fn flushKeyUpdate(self: *Server) Error!void {
        const request = self.tx_update orelse return;
        if (self.write_closed) {
            self.tx_update = null;
            return;
        }
        const msg = [_]u8{ @backingInt(messages.HandshakeType.key_update), 0, 0, 1, @backingInt(request) };
        self.out.write(.handshake, &msg) catch |err| switch (err) {
            error.OutputFull => return,
            else => |e| return e,
        };
        self.tx_update = null;
        const secret = self.nextSecret(&self.server_application_secret);
        self.out.installTx(self.suite, secret) catch return error.InternalError;
    }

    /// `secret` ← application_traffic_secret_N+1 (RFC 8446 §7.2), in place.
    fn nextSecret(self: *const Server, secret: *[48]u8) []const u8 {
        switch (self.suite) {
            .aes_256_gcm_sha384 => {
                ks.nextApplicationTrafficSecret(S384.Hkdf, secret, secret);
                return secret;
            },
            else => {
                ks.nextApplicationTrafficSecret(S256.Hkdf, secret[0..32], secret[0..32]);
                return secret[0..32];
            },
        }
    }

    /// Queue close_notify. Nothing more can be written afterwards; the
    /// client's remaining data and its close_notify can still be read.
    /// secret-api-ok: seals one alert (`record` burns its own frame) and zeroes the send secret; no secret is copied into this frame.
    pub fn close(self: *Server) Error!void {
        if (self.config.quic != null) return error.WrongTransport;
        if (self.state == .failed or self.write_closed) return error.Closed;
        self.out.write(.alert, &alert.Alert.close_notify.encode()) catch {};
        self.write_closed = true;
        self.out.wipeKey();
        // Nothing more is sealed: the send secret is dead.
        std.crypto.secureZero(u8, &self.server_application_secret);
    }

    /// Queue the error's alert, then wipe every key and secret (the queued
    /// records stay for the caller to send).
    fn fail(self: *Server, err: anyerror) Error {
        const e: Error = @errorCast(err);
        if (self.state != .failed) {
            // QUIC: our own output failing is an internal error too.
            if (self.config.quic != null) self.quic_alert = if (e == error.OutputFull) .internal_error else alertFor(e);
            if (!self.write_closed) if (alertFor(e)) |d| {
                const a: alert.Alert = if (d == .close_notify) .close_notify else .fatal(d);
                self.out.write(.alert, &a.encode()) catch {};
            };
            self.state = .failed;
            // An encoder that ran out of room or refused a field left a
            // partial message in the slot, past what `Outbound` saw.
            if (e == error.OutputFull or e == error.InternalError) self.out.touch(self.out.buf.len);
            // A failed handshake reports no identity.
            self.peer_authenticated = false;
            self.out.wipeKey();
            self.inbound.wipe();
            self.wipeHandshakeSecrets();
            std.crypto.secureZero(u8, &self.master_secret);
            std.crypto.secureZero(u8, &self.client_application_secret);
            std.crypto.secureZero(u8, &self.server_application_secret);
            std.crypto.secureZero(u8, &self.exporter_master_secret);
        }
        return e;
    }

    /// The event a handshake message ends with, if any.
    fn onHandshake(self: *Server, m: inbound.HandshakeMessage) Error!?Event {
        const t: messages.HandshakeType = @fromBackingInt(m.msg_type);
        switch (self.state) {
            .client_hello, .client_hello_retry => {
                if (t != .client_hello) return error.UnexpectedMessage;
                try burn.run(burn.handshake_burn, Error!void, onClientHello, .{ self, m });
                if (self.state == .server_signature) return .signature_needed;
                return if (self.state == .early_data or self.quic_early) .early_data_accepted else null;
            },
            // The client has nothing to send before the server's Finished
            // (QUIC: `feed` takes nothing in this state).
            .server_signature => return error.UnexpectedMessage,
            .early_data => {
                if (t != .end_of_early_data) return error.UnexpectedMessage;
                try self.onEndOfEarlyData(m);
                return null;
            },
            // No secret is touched: the chain and the signature are public.
            .client_certificate => {
                if (t != .certificate) return error.UnexpectedMessage;
                try self.onClientCertificate(m);
                return null;
            },
            .client_certificate_verify => {
                if (t != .certificate_verify) return error.UnexpectedMessage;
                try self.onClientCertificateVerify(m);
                return null;
            },
            .client_finished => {
                if (t != .finished) return error.UnexpectedMessage;
                try burn.run(burn.handshake_burn, Error!void, onClientFinished, .{ self, m });
                return .handshake_done;
            },
            // Of the post-handshake messages a client sends only KeyUpdate
            // (no post-handshake authentication is requested).
            .connected => {
                // RFC 9001 §6: QUIC updates its keys itself; a TLS KeyUpdate
                // is a connection error.
                if (t != .key_update or self.config.quic != null) return error.UnexpectedMessage;
                try self.onKeyUpdate(m);
                return null;
            },
            .failed => unreachable,
        }
    }

    /// RFC 8446 §4.5: the early data ends; the client's next messages come
    /// under its handshake secret. It must end its record (`installRx`
    /// refuses held octets: BoGo `PartialEndOfEarlyDataWithClientHello`).
    /// No secret is derived: the handshake secret is installed as is.
    fn onEndOfEarlyData(self: *Server, m: inbound.HandshakeMessage) Error!void {
        if (m.body.len != 0) return error.DecodeError;
        self.appendTranscript(m);
        const L = self.suite.hashLen() orelse unreachable;
        self.inbound.installRx(self.suite, self.client_handshake_secret[0..L]) catch |err| return switch (err) {
            error.UnexpectedMessage => error.UnexpectedMessage,
            else => error.InternalError,
        };
        self.inbound.early_data_ok = false;
        self.state = .client_finished;
    }

    /// RFC 8446 §4.6.3: the client's next messages come under its next
    /// application secret. It must end its record (rustls
    /// `check_aligned_handshake`; `installRx` refuses held octets).
    fn onKeyUpdate(self: *Server, m: inbound.HandshakeMessage) Error!void {
        if (m.body.len != 1) return error.DecodeError;
        if (self.key_updates_left == 0) return error.TooManyKeyUpdates;
        self.key_updates_left -= 1;
        const request = std.enums.fromInt(KeyUpdateRequest, m.body[0]) orelse return error.IllegalParameter;
        const secret = self.nextSecret(&self.client_application_secret);
        self.inbound.installRx(self.suite, secret) catch |err| return switch (err) {
            error.UnexpectedMessage => error.UnexpectedMessage,
            else => error.InternalError,
        };
        // After close_notify nothing is sent, a KeyUpdate included.
        if (request == .update_requested and self.tx_update == null and !self.write_closed) {
            self.tx_update = .update_not_requested;
            try self.flushKeyUpdate();
        }
    }

    /// The client's share for `group`, if any, after checking every share:
    /// one per group, each for a group in supported_groups. Out of line:
    /// its two 8 KiB bitsets (groups seen, groups listed) (any u16 may come) would deepen
    /// `onClientHello`'s frame, and every secret-holding frame below it,
    /// past `burn.handshake_burn` (stack probe, 2026-10-21). Public data
    /// only, so its own frame needs no burn.
    noinline fn findShare(shares_in: hello.KeyShareIter, gs: hello.U16Iter, group: u16) Error!?[]const u8 {
        var shares = shares_in;
        var seen: std.StaticBitSet(1 << 16) = .empty;
        // One pass over supported_groups, then O(1) per share (a per-share
        // scan of the list was O(shares x groups) per hello).
        var listed: std.StaticBitSet(1 << 16) = .empty;
        var gi = gs;
        while (gi.next()) |g| listed.set(g);
        var share: ?[]const u8 = null;
        while (shares.next()) |e| {
            if (seen.isSet(e.group)) return error.IllegalParameter;
            seen.set(e.group);
            // RFC 8446 §4.2.8: a share only for a group in supported_groups
            // (the server MAY check; rustls does not), and never for an
            // obsolete_RESERVED one (§4.2.7: "MUST NOT be offered or
            // negotiated by TLS 1.3 implementations"). Obsolete groups in
            // supported_groups alone are let through: JDK 11 lists sect*
            // and secp256k1 beside TLS 1.3 (BoGo `Server-JDK11-*`), so the
            // stricter tlsfuzzer `test-tls13-obsolete-curves` would cut it off.
            if (!listed.isSet(e.group) or isObsoleteGroup(e.group)) return error.IllegalParameter;
            if (e.group == group) share = e.key_exchange;
        }
        return share;
    }

    fn onClientHello(self: *Server, m_wire: inbound.HandshakeMessage) Error!void {
        const cfg = self.config;
        const retried = self.state == .client_hello_retry;
        // Out of line, as `findShare`: the parse keeps an 8 KiB bitset of
        // the extension types seen, which inlined here put every frame
        // below this one (kex, signing, the key schedule) 8 KiB deeper.
        const outer = @call(.never_inline, hello.parseClientHello, .{m_wire.body}) catch |err| return switch (err) {
            error.DecodeError => error.DecodeError,
            error.IllegalParameter => error.IllegalParameter,
        };
        // RFC 9849: with ECH accepted the handshake is the inner hello's,
        // rebuilt in the ECH buffer; the outer one is gone from here on.
        var m = m_wire;
        var ch = outer;
        if (cfg.ech) |e| if (try @call(.never_inline, echInner, .{ self, e, &outer, m_wire.body, retried })) |inner| {
            m = .{ .msg_type = inner[0], .body = inner[4..], .raw = inner };
            ch = @call(.never_inline, hello.parseClientHello, .{m.body}) catch |err| return switch (err) {
                error.DecodeError => error.DecodeError,
                error.IllegalParameter => error.IllegalParameter,
            };
            try checkInner(&ch);
        };
        // RFC 9849 §7.2: as a backend server (split mode: a client-facing
        // server decrypted the hello and passed the inner one on), a hello
        // with an inner offer gets the confirmation (BoringSSL always). Only
        // without ECH keys: a client-facing server refused it above.
        if (!retried and cfg.ech == null) if (ch.ech_raw) |data| {
            if (data.len != 0 and data[0] == 1) {
                _ = try echOffer(data);
                self.ech_state = .backend;
            }
        };
        if (std.mem.indexOfScalar(u8, ch.legacy_compression_methods, 0) == null) return error.IllegalParameter;
        var sni: ?[]const u8 = null;
        if (ch.server_name) |sn| switch (sn) {
            .dns_name => |n| sni = n,
            .ip_address => {},
            .invalid => return error.IllegalParameter,
        };
        // rustls `ServerNameDifferedOnRetry`.
        if (retried and !optEql(sni, self.serverName())) return error.IllegalParameter;
        // RFC 8449: the client's record size limit (not in QUIC, which has
        // no records). A second hello repeats the first's (RFC 8446 §4.1.2:
        // only the listed changes; tlsfuzzer `test-record-size-limit`).
        const record_limit: ?u16 = if (cfg.quic != null) null else ch.record_size_limit;
        if (retried and !std.meta.eql(record_limit, self.peer_record_limit)) return error.IllegalParameter;
        self.peer_record_limit = record_limit;
        // RFC 8446 §4.1.2: the second hello is the first but for the listed
        // changes (Go `illegalClientHelloChange`, which compares the fields;
        // here their octets and order, tlsfuzzer
        // `test-tls13-shuffled-extentions`). rustls compares only the SNI and
        // the suite's hash.
        if (retried and !std.mem.eql(u8, &helloDigest(&ch), &self.first_hello_digest)) return error.IllegalParameter;
        // JA4 of the first hello only (the one a client's software chose).
        if (cfg.ja4 and !retried) {
            // Out of line: its 2 KiB of sort buffers would deepen this frame
            // and every secret-holding one below it (as `findShare`).
            self.has_ja4 = if (@call(.never_inline, fingerprint.ja4, .{ &outer, if (cfg.quic != null) fingerprint.Transport.quic else .tcp, &self.ja4_buf })) true else |_| false;
        }
        // The version first: a TLS 1.2 (or older) client gets
        // `protocol_version` whatever else its hello lacks (rustls order).
        // A legacy_version below TLS 1.0 (SSL 3.0, or not a version at all)
        // is refused even beside 0x0304 (RFC 8446 §D.5, RFC 7568; OpenSSL,
        // tlsfuzzer `test-tls13-legacy-version`; rustls ignores it).
        if (ch.legacy_version < 0x0301) return error.ProtocolVersion;
        const versions = ch.supportedVersions() orelse return error.ProtocolVersion;
        if (!versions.contains(messages.tls13_version)) return error.ProtocolVersion;
        const sig_algs = ch.signatureAlgorithms() orelse return error.HandshakeFailure;

        const ck: *const CertifiedKey = switch (cfg.certificate) {
            .fixed => |k| k,
            .select => |s| s.select(s.ctx, sni, &ch) orelse return error.AccessDenied,
        };
        ck.check() catch return error.InternalError;
        if (cfg.client_auth) |ca| if (self.peer_buf.len < peerBufferLen(ca.max_leaf_len)) return error.InternalError;
        // RFC 7250, in rustls's terms: each side's type is the one this
        // server requires, if the client can do it. On every hello, a
        // resuming one included (rustls too): a client resuming with a
        // raw-key server must offer RawPublicKey again.
        self.server_cert_type = try negotiateCertType(ck.raw_public_key, ch.server_certificate_types);
        self.client_cert_type = try negotiateCertType(if (cfg.client_auth) |ca| ca.raw_public_keys != null else false, ch.client_certificate_types);
        if (cfg.quic != null) {
            // RFC 9001 §8.2: transport parameters are mandatory; §8.4: no
            // middlebox compatibility mode (rustls: illegal_parameter).
            if (ch.quic_transport_parameters == null) return error.MissingExtension;
            if (ch.legacy_session_id.len != 0) return error.IllegalParameter;
            self.quic_peer_params = ch.quic_transport_parameters;
        }
        const scheme = chooseScheme(ck, &sig_algs, &ch) orelse return error.HandshakeFailure;

        var suite: record.CipherSuite = chooseSuite(cfg, &ch) orelse return error.HandshakeFailure;
        // RFC 8446 §4.1.4: the ServerHello repeats the HelloRetryRequest's
        // suite, so the second hello must still offer it (stricter than
        // rustls, which re-chooses and compares only the hash: a client
        // would abort on the change anyway).
        if (retried) {
            if (!ch.cipherSuites().contains(@backingInt(self.suite))) return error.IllegalParameter;
            suite = self.suite;
        }
        // RFC 8446 §9.2: supported_groups and key_share come together.
        const gs = ch.supportedGroups() orelse return error.MissingExtension;
        var group: u16 = chooseGroup(cfg, gs, ch.keyShares()) orelse return error.HandshakeFailure;
        // RFC 8446 §4.2.8: the second hello's share is for the group asked
        // for, whatever its supported_groups now prefer (rustls re-chooses).
        if (retried) group = self.group;

        if (ch.legacy_compression_methods.len != 1) return error.IllegalParameter;
        const shares = ch.keyShares() orelse return error.MissingExtension;
        const share = try findShare(shares, gs, group);
        // RFC 8446 §4.2.10: no early data after a HelloRetryRequest.
        if (retried and ch.early_data) return error.IllegalParameter;
        const client_share = share orelse {
            // rustls `RefusedToFollowHelloRetryRequest`.
            if (retried) return error.IllegalParameter;
            return self.helloRetry(m.raw, &ch, suite, group, sni);
        };
        // RFC 8446 §4.2.9.
        if (ch.pre_shared_key != null and ch.psk_key_exchange_modes == null) return error.MissingExtension;
        if (!retried) self.startTranscript(suite);

        // A ticket's PSK (rustls: before ALPN, so a bad binder is
        // decrypt_error whatever else fails). Without psk_dhe_ke neither
        // resumption nor tickets (the only mode served).
        var psk_buf: [48]u8 = undefined;
        defer std.crypto.secureZero(u8, &psk_buf);
        var psk: ?[]const u8 = null;
        var selected: ?u16 = null;
        var taken: PskTaken = .{};
        if (cfg.tickets) |tk| {
            if (ch.pre_shared_key) |offer| {
                const took = switch (suite) {
                    .aes_256_gcm_sha384 => try self.choosePsk(S384, tk, m.body, offer, suite, sni, &psk_buf, &taken),
                    else => try self.choosePsk(S256, tk, m.body, offer, suite, sni, &psk_buf, &taken),
                };
                if (took) selected = taken.index;
            }
            const modes = ch.psk_key_exchange_modes orelse "";
            if (std.mem.indexOfScalar(u8, modes, psk_dhe_ke) != null) {
                // RFC 9149 §4: the client's wish, within the server's cap
                // (rustls `Tls13Tickets::resolve`).
                const want: u8 = if (ch.ticket_request) |r|
                    @min(if (selected != null) r.resumption_count else r.new_session_count, tk.max_requested)
                else
                    tk.count;
                self.tickets_due = if (tk.lifetime_s == 0) 0 else want;
                if (selected != null) psk = psk_buf[0 .. suite.hashLen() orelse unreachable];
            } else selected = null;
        }
        self.resumed = selected != null;
        if (!self.resumed) {
            self.peer_len = 0;
            self.peer_scheme = 0;
            self.peer_auth_ms = 0;
            self.peer_not_after = 0;
        }
        self.peer_authenticated = self.peer_len != 0;

        if (ch.alpn()) |theirs| {
            for (cfg.alpn_protocols) |ours| {
                var it = theirs;
                while (it.next()) |p| if (std.mem.eql(u8, p, ours)) {
                    self.alpn = ours;
                    break;
                };
                if (self.alpn != null) break;
            }
            if (self.alpn == null and (cfg.alpn_protocols.len != 0 or cfg.quic != null)) return error.NoApplicationProtocol;
        }
        // RFC 9001 §8.1: QUIC agrees on an application protocol, or fails
        // (rustls `NoApplicationProtocol` too).
        if (cfg.quic != null and self.alpn == null) return error.NoApplicationProtocol;
        self.setServerName(sni);

        var ex: kex.ServerExchange = undefined;
        defer std.crypto.secureZero(u8, &ex.shared.bytes);
        // A share that does not exchange (wrong length, low order, off the
        // curve) is the peer's fault; a group this build cannot compute
        // being enabled is the configuration's.
        kex.serverExchange(group, client_share, cfg.random, &ex) catch |err| return switch (err) {
            error.KeyExchangeFailed => error.IllegalParameter,
            error.MissingKeyShare => if (kex.expectedShareLen(group) != 0) error.IllegalParameter else error.InternalError,
        };
        // After the exchange: a share refused does not spend the ticket's
        // single use in the replay guard (a `CacheTicketer`'s ticket was
        // spent when `choosePsk` opened it).
        // A QUIC resumption: the stack's data from the ticket.
        self.quic_received_len = if (selected != null and cfg.quic != null) taken.app_len orelse 0 else null;
        if (self.quic_received_len) |n| @memcpy(self.quic_received[0..n], taken.app_buf[0..n]);
        self.early_reason = self.decideEarlyData(&ch, selected != null, &taken);
        const early = self.early_reason == .accepted;

        self.suite = suite;
        self.has_suite = true;
        self.group = group;
        switch (suite) {
            .aes_256_gcm_sha384 => try self.serverFlight(S384, m.raw, &ch, ck, scheme, group, &ex, !retried, psk, selected, early),
            else => try self.serverFlight(S256, m.raw, &ch, ck, scheme, group, &ex, !retried, psk, selected, early),
        }
        // RFC 9849: the HPKE context is for a second ClientHello only.
        self.ech_opener.wipe();
        // An offloaded signature (a full handshake: never with early data).
        const next: State = if (cfg.client_auth != null and psk == null) .client_certificate else .client_finished;
        if (self.sign_cert != null) {
            std.debug.assert(!early);
            self.inbound.skip_early = if (ch.early_data) skipBudget(cfg) else 0;
            self.after_signature = next;
            self.state = .server_signature;
            return;
        }
        if (early and cfg.quic != null) {
            // RFC 9001 §8.3: no EndOfEarlyData; 0-RTT packets are the QUIC
            // stack's, under `quicSecret(.read, .early)`.
            self.quic_early = true;
        } else if (early) {
            self.inbound.early_data_ok = true;
            // The ticket's promise, or less if the server now takes less.
            self.early_left = @min(cfg.early_data.?.max_size, taken.max_early_data);
            self.state = .early_data;
            return;
        }
        // Early data the client may have sent under a PSK we did not take
        // (never after a retry: refused above).
        self.inbound.skip_early = if (ch.early_data) skipBudget(cfg) else 0;
        self.state = next;
    }

    /// RFC 9849 §7.1: the inner hello of an accepted offer (null: ECH not
    /// offered, or declined — the outer hello goes on). A declined offer
    /// is not an error: it may be GREASE.
    fn echInner(self: *Server, e: *const ech.Ech, outer: *const hello.ClientHello, body: []const u8, retried: bool) Error!?[]const u8 {
        if (!retried) {
            self.ech_state = .none;
            self.ech_offered = false;
            const data = outer.ech_raw orelse return null;
            const offer = switch (try echOffer(data)) {
                // RFC 9849 §7: a client-facing server refuses an inner offer
                // (the backend's part, below, is only a server without keys).
                .inner => return error.IllegalParameter,
                .outer => |o| o,
            };
            self.ech_offered = true;
            const inner = ech.openFirst(e, outer, body, &offer, self.ech_buf, &self.ech_opener) catch |err| return echError(err);
            if (inner) |i| {
                self.ech_state = .accepted;
                self.ech_first = .{ .kdf = offer.kdf, .aead = offer.aead, .config_id = offer.config_id, .enc = "", .payload = "" };
                return i;
            }
            self.ech_state = .rejected;
            return null;
        }
        // §7.1.1: declined (or not offered) on the first hello, the second
        // is not decrypted either.
        if (self.ech_state != .accepted) {
            // `retry_configs` answers an outer offer only (§5).
            if (outer.ech_raw) |data| if (try echOffer(data) == .outer) {
                self.ech_offered = true;
            };
            return null;
        }
        const data = outer.ech_raw orelse return error.MissingExtension;
        const offer = switch (try echOffer(data)) {
            .inner => return error.IllegalParameter,
            .outer => |o| o,
        };
        return ech.openSecond(&self.ech_first, &self.ech_opener, outer, body, &offer, self.ech_buf) catch |err| echError(err);
    }

    fn echOffer(data: []const u8) Error!ech.OfferKind {
        return ech.parseOffer(data) catch |err| echError(err);
    }

    fn echError(err: ech.Error) Error {
        return switch (err) {
            error.DecodeError => error.DecodeError,
            error.IllegalParameter => error.IllegalParameter,
            error.InvalidOuterExtension => error.EchInvalidOuterExtension,
            error.InvalidPadding => error.EchInvalidPadding,
            error.OfferChanged => error.EchOfferChanged,
            error.DecryptError => error.EchDecryptionFailed,
        };
    }

    /// RFC 9849 §7.1: the inner hello carries an inner offer and offers
    /// nothing below TLS 1.3 (`illegal_parameter`).
    fn checkInner(ch: *const hello.ClientHello) Error!void {
        const data = ch.ech_raw orelse return error.EchInvalidInner;
        if ((ech.parseOffer(data) catch return error.EchInvalidInner) != .inner) return error.EchInvalidInner;
        var versions = ch.supportedVersions() orelse return error.EchInvalidInner;
        while (versions.next()) |v| {
            if (v < messages.tls13_version and !fingerprint.isGrease(v)) return error.EchInvalidInner;
        }
    }

    /// Early data refused is skipped up to 2^14 octets of ciphertext, or
    /// `EarlyData.max_size` if that is more (rustls skips the configured
    /// size, 2^14 without one; BoringSSL always 2^14). Ciphertext: a client
    /// sending its `max_size` in many small records can run past it (each
    /// costs 17 octets more) and is then refused, as with rustls.
    fn skipBudget(cfg: *const Config) usize {
        const max: usize = if (cfg.early_data) |ed| ed.max_size else 0;
        return @max(record.max_plaintext_len, max);
    }

    /// RFC 8446 §4.2.10 and §8, in BoringSSL's order of reasons: early data
    /// is taken on a resumption of the first identity offered, with the
    /// ticket's ALPN protocol, a fresh reported age and no HelloRetryRequest
    /// (the suite and the version are the ticket's already: `Resumable`) —
    /// then the replay guard is asked, and only then (it remembers).
    fn decideEarlyData(self: *Server, ch: *const hello.ClientHello, resumed: bool, taken: *const PskTaken) EarlyDataReason {
        const cfg = self.config;
        const ed = cfg.early_data orelse return .disabled;
        const tk = cfg.tickets orelse return .disabled;
        if (ed.max_size == 0) return .disabled;
        if (ch.pre_shared_key == null) return .no_session_offered;
        if (!resumed) return .session_not_resumed;
        // BoringSSL decides on the first ClientHello, which the retry answered.
        if (self.early_hrr) return .hello_retry_request;
        if (!ch.early_data) return .peer_declined;
        if (taken.max_early_data == 0) return .unsupported_for_session;
        if (taken.index != 0) return .not_first_identity;
        if (!optEql(taken.alpn(), self.alpn)) return .alpn_mismatch;
        if (@abs(self.age_skew_s) > ed.max_age_skew_s) return .ticket_age_skew;
        // RFC 9001 §4.6.2: 0-RTT only where the transport parameters the
        // ticket remembers still hold — the QUIC stack's call.
        if (cfg.quic) |q| if (q.accept_early) |a| if (!a.accept(a.ctx, taken.app())) return .quic_parameter_mismatch;
        if (!ed.replay.admit(ed.replay.ctx, taken.identity, tk.clock.now_ms(tk.clock.ctx))) return .replayed;
        return .accepted;
    }

    /// RFC 8446 §4.2.11 through `tlsresume.select.selectPsk`: whether a
    /// ticket was taken; its PSK in `psk_out`, the rest in `taken`.
    fn choosePsk(
        self: *Server,
        comptime H: type,
        tk: *const Tickets,
        body: []const u8,
        offer: hello.PreSharedKey,
        suite: record.CipherSuite,
        sni: ?[]const u8,
        psk_out: *[48]u8,
        taken: *PskTaken,
    ) Error!bool {
        const L = H.len;
        var ids: [max_psk_identities]tlsresume.select.OfferedIdentity = undefined;
        var binders: [max_psk_identities][L]u8 = undefined;
        var n: usize = 0;
        var it = offer.identities();
        var bt = offer.binders();
        while (n < max_psk_identities) : (n += 1) {
            const id = it.next() orelse break;
            // As many binders as identities (`hello` checked it). A binder
            // of the wrong length never verifies: for a ticket we would
            // take, that is decrypt_error (rustls).
            const b = bt.next().?;
            ids[n] = .{ .ticket = id.identity, .obfuscated_ticket_age = id.obfuscated_ticket_age };
            binders[n] = if (b.len == L) b[0..L].* else @splat(0);
        }
        // §4.2.11.2: the transcript through the ClientHello up to its
        // binders (after a HelloRetryRequest, message_hash and the HRR too).
        const th = H.transcript(&self.transcript).wouldBeHash(@backingInt(messages.HandshakeType.client_hello), body.len, body[0..offer.binders_offset]);
        const empty_hash = tls13.keyschedule.emptyTranscriptHash(H.Hash);

        const now_ms = tk.clock.now_ms(tk.clock.ctx);
        var want: Resumable = .{
            .suite = @backingInt(suite),
            .sni = sni,
            .lifetime_ms = @as(i64, @min(tk.lifetime_s, max_ticket_lifetime_s)) * 1000,
            .now_ms = now_ms,
            .need_peer = if (self.config.client_auth) |ca| ca.mandatory else false,
            .peer_raw = self.client_cert_type == cert_type_raw_public_key,
            .quic = self.config.quic != null,
            .max_peer = if (self.config.client_auth) |ca| ca.max_leaf_len else 0,
        };
        const ring: TicketerRing = .{ .t = tk.ticketer };
        // Opened in the peer buffer (no leaf there yet): the taken ticket's
        // leaf is then moved to its place. Every ticket's secret lies before
        // `ticket_head_len`.
        var no_peer: [ticket_head_len + TicketFields.tail_len]u8 = undefined;
        const scratch: []u8 = if (self.peer_buf.len >= no_peer.len) self.peer_buf else &no_peer;
        defer zeroize(scratch[0..ticket_head_len]);
        var sel: tlsresume.select.Selection(L) = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&sel));
        tlsresume.select.selectPsk(H.Hkdf, H.Hmac, TicketerRing, &sel, &ring, .{}, ids[0..n], binders[0..n], empty_hash, &th, now_ms, null, null, .{ .ctx = &want, .accept = Resumable.accept }, scratch) catch |err| return switch (err) {
            error.NoAcceptableIdentity => false,
            error.BinderMismatch => error.DecryptError,
        };
        taken.index = @intCast(sel.selected_index);
        taken.identity = ids[sel.selected_index].ticket;
        taken.alpn_len = null;
        taken.max_early_data = want.max_early_data;
        if (want.alpn) |p| {
            @memcpy(taken.alpn_buf[0..p.len], p);
            taken.alpn_len = @intCast(p.len);
        }
        taken.app_len = null;
        if (want.app) |a| {
            @memcpy(taken.app_buf[0..a.len], a);
            taken.app_len = @intCast(a.len);
        }
        @memcpy(psk_out[0..L], &sel.psk);
        const reported_ms = ids[sel.selected_index].obfuscated_ticket_age -% sel.session.ticket_age_add;
        self.age_skew_s = @as(i64, reported_ms / 1000) - @divTrunc(now_ms -| sel.session.issued_at_ms, 1000);
        // The ticket's client certificate (in `scratch`, which `selectPsk`
        // last opened the taken ticket into). Kept even if the psk modes
        // then refuse the resumption: `peer_authenticated` decides.
        if (want.peer) |p| {
            // `parse` bounded it by the cap, which the buffer holds.
            const dst = self.peer_buf[ticket_head_len..][0..p.len];
            if (@intFromPtr(dst.ptr) > @intFromPtr(p.ptr)) std.mem.copyBackwards(u8, dst, p) else std.mem.copyForwards(u8, dst, p);
            self.peer_len = @intCast(p.len);
            self.peer_raw = want.peer_raw;
            self.peer_scheme = want.peer_scheme;
            self.peer_auth_ms = want.peer_auth_ms;
            self.peer_not_after = want.peer_not_after;
        }
        return true;
    }

    /// RFC 7250 §4.2 as rustls decides it: RawPublicKey when this server
    /// requires it and the client offers it, X.509 when it does not require
    /// it and the client offers X.509; null when the client sent no list
    /// (X.509, nothing echoed); anything else `handshake_failure`.
    fn negotiateCertType(requires_raw: bool, offered: ?[]const u8) Error!?u8 {
        const list = offered orelse return if (requires_raw) error.HandshakeFailure else null;
        const raw = std.mem.indexOfScalar(u8, list, cert_type_raw_public_key) != null;
        const x = std.mem.indexOfScalar(u8, list, cert_type_x509) != null;
        if (requires_raw) return if (raw) cert_type_raw_public_key else error.HandshakeFailure;
        return if (x) cert_type_x509 else error.HandshakeFailure;
    }

    /// The key's first allowed scheme (`CertifiedKey.signature_schemes`
    /// order, else its candidates') that the client offers and it can sign.
    fn chooseScheme(ck: *const CertifiedKey, offered: *const hello.U16Iter, ch: *const hello.ClientHello) ?certverify.SignatureScheme {
        if (ck.delegated_credential) |dc| {
            // RFC 9345 §4.1.1: the client's `delegated_credential` takes the
            // credential's scheme, its `signature_algorithms` the leaf's
            // signature over it; the CertificateVerify is the credential's.
            const c = delegated.parse(dc) catch return null;
            const takes = ch.delegatedCredentialSchemes() orelse return null;
            if (!takes.contains(c.scheme) or !offered.contains(c.algorithm)) return null;
            const s: certverify.SignatureScheme = @fromBackingInt(c.scheme);
            if (ck.key) |k| return if (certverify.canSign(k, s)) s else null;
            const o = ck.offload orelse return null;
            return if (std.mem.indexOfScalar(u16, o.schemes, c.scheme) != null) s else null;
        }
        const key = ck.key orelse {
            // Offloaded: the signer's list, of the schemes `certverify` knows.
            const o = ck.offload orelse return null;
            for (o.schemes) |p| if (offered.contains(p) and certverify.maxSignatureLen(@fromBackingInt(p)) != 0) return @fromBackingInt(p);
            return null;
        };
        const candidates = certverify.candidateSchemes(key);
        if (ck.signature_schemes) |prefs| {
            for (prefs) |p| for (candidates) |s| {
                if (@backingInt(s) == p and offered.contains(p) and certverify.canSign(key, s)) return s;
            };
            return null;
        }
        for (candidates) |s| if (offered.contains(@backingInt(s)) and certverify.canSign(key, s)) return s;
        return null;
    }

    /// The first suite in the deciding order that both sides enable.
    fn chooseSuite(cfg: *const Config, ch: *const hello.ClientHello) ?record.CipherSuite {
        if (cfg.server_order or cfg.server_suite_order or cfg.prioritize_chacha) {
            const chacha: record.CipherSuite = .chacha20_poly1305_sha256;
            if (cfg.prioritize_chacha and prefersChacha(ch) and
                std.mem.indexOfScalar(record.CipherSuite, cfg.cipher_suites, chacha) != null and
                ch.cipherSuites().contains(@backingInt(chacha))) return chacha;
            // An unknown enabled suite (the enum is open) is never chosen.
            for (cfg.cipher_suites) |c| if (c.hashLen() != null and ch.cipherSuites().contains(@backingInt(c))) return c;
            return null;
        }
        var cs = ch.cipherSuites();
        while (cs.next()) |c| {
            const cand: record.CipherSuite = @fromBackingInt(c);
            if (cand.hashLen() != null and std.mem.indexOfScalar(record.CipherSuite, cfg.cipher_suites, cand) != null) return cand;
        }
        return null;
    }

    /// Whether the client's most preferred suite is a ChaCha20-Poly1305 one,
    /// of TLS 1.3 or (a client that lists those first) RFC 7905's TLS 1.2
    /// ones, as OpenSSL judges it. GREASE and the two signalling values
    /// (RFC 5746, RFC 7507) are no preference. An unknown suite is one:
    /// OpenSSL skips it, but what precedes ChaCha20 there is AES-based
    /// (AEGIS, CCM) or tells nothing.
    fn prefersChacha(ch: *const hello.ClientHello) bool {
        var cs = ch.cipherSuites();
        while (cs.next()) |c| switch (c) {
            0x00ff, 0x5600 => {},
            0x1303, 0xcca8...0xccae => return true,
            else => if (!fingerprint.isGrease(c)) return false,
        };
        return false;
    }

    /// The first group in the deciding order that both sides support.
    /// RFC 8446 §4.2.7 `obsolete_RESERVED`: the TLS 1.2 binary and prime
    /// curves (0x0001–0x0016), brainpool r1 (0x001A–0x001C) and the
    /// explicit-curve codes (0xFF01, 0xFF02).
    fn isObsoleteGroup(g: u16) bool {
        return (g >= 0x0001 and g <= 0x0016) or (g >= 0x001a and g <= 0x001c) or g == 0xff01 or g == 0xff02;
    }

    fn chooseGroup(cfg: *const Config, theirs: hello.U16Iter, shares: ?hello.KeyShareIter) ?u16 {
        if (cfg.server_order) {
            for (cfg.groups) |g| if (theirs.contains(g)) return g;
            return null;
        }
        // Among several hybrid shares the client's first one. A share for a
        // group the client does not list is refused by `findShare`, whatever
        // is chosen here.
        if (cfg.prefer_hybrid) if (enabledShare(cfg, shares, &hybrid_groups)) |g| return g;
        var it = theirs;
        const first = while (it.next()) |g| {
            if (std.mem.indexOfScalar(u16, cfg.groups, g) != null) break g;
        } else return null;
        if (cfg.prefer_p384 and (first == kex.x25519_group or first == kex.secp256r1_group))
            return enabledShare(cfg, shares, &large_curve_groups) orelse first;
        return first;
    }

    /// The client's first share for an enabled group of `wanted`.
    fn enabledShare(cfg: *const Config, shares: ?hello.KeyShareIter, wanted: []const u16) ?u16 {
        var it = shares orelse return null;
        while (it.next()) |e| {
            if (std.mem.indexOfScalar(u16, wanted, e.group) != null and
                std.mem.indexOfScalar(u16, cfg.groups, e.group) != null) return e.group;
        }
        return null;
    }

    /// SHA-256 of a ClientHello's version, random, session id, suites,
    /// compression methods and its extensions in order, except the ones a
    /// second hello may change (RFC 8446 §4.1.2): `key_share`,
    /// `early_data` (removed), `cookie` (added), `pre_shared_key`
    /// (updated), `padding` (RFC 7685) and `encrypted_client_hello`
    /// (re-encrypted; the inner hello is the one compared). The hello was
    /// parsed, so its extension block is well formed.
    fn helloDigest(ch: *const hello.ClientHello) [32]u8 {
        var h: Sha256 = .init(.{});
        var be: [2]u8 = undefined;
        std.mem.writeInt(u16, &be, ch.legacy_version, .big);
        h.update(&be);
        h.update(ch.random);
        h.update(&.{@intCast(ch.legacy_session_id.len)});
        h.update(ch.legacy_session_id);
        std.mem.writeInt(u16, &be, @intCast(ch.cipher_suites_raw.len), .big);
        h.update(&be);
        h.update(ch.cipher_suites_raw);
        h.update(&.{@intCast(ch.legacy_compression_methods.len)});
        h.update(ch.legacy_compression_methods);
        const e = ch.extensions_raw;
        var i: usize = 0;
        while (e.len - i >= 4) {
            const t = std.mem.readInt(u16, e[i..][0..2], .big);
            const n = std.mem.readInt(u16, e[i + 2 ..][0..2], .big);
            const end = @min(e.len, i + 4 + n);
            switch (t) {
                @backingInt(hello.ExtensionType.key_share),
                @backingInt(hello.ExtensionType.early_data),
                @backingInt(hello.ExtensionType.cookie),
                @backingInt(hello.ExtensionType.pre_shared_key),
                @backingInt(hello.ExtensionType.encrypted_client_hello),
                21, // padding
                => {},
                else => h.update(e[i..end]),
            }
            i = end;
        }
        return h.finalResult();
    }

    fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
        if (a == null or b == null) return a == null and b == null;
        return std.mem.eql(u8, a.?, b.?);
    }

    fn setServerName(self: *Server, sni: ?[]const u8) void {
        if (sni) |n| {
            @memcpy(self.sni_buf[0..n.len], n);
            self.sni_len = @intCast(n.len);
        } else self.sni_len = null;
    }

    fn startTranscript(self: *Server, suite: record.CipherSuite) void {
        self.transcript = switch (suite) {
            .aes_256_gcm_sha384 => .{ .sha384 = .{} },
            else => .{ .sha256 = .{} },
        };
    }

    /// RFC 8446 §4.1.4: ask for a share of `group`. The transcript becomes
    /// `message_hash(Hash(ClientHello1)) ‖ HelloRetryRequest` (§4.4.1).
    fn helloRetry(
        self: *Server,
        client_hello_raw: []const u8,
        ch: *const hello.ClientHello,
        suite: record.CipherSuite,
        group: u16,
        sni: ?[]const u8,
    ) Error!void {
        // rustls `check_aligned_handshake`: nothing of the next flight may
        // ride with the first ClientHello.
        if (!self.inbound.joiner.isEmpty()) return error.UnexpectedMessage;
        self.startTranscript(suite);
        self.suite = suite;
        self.has_suite = true;
        self.group = group;
        self.retried = true;
        self.early_hrr = ch.early_data;
        self.first_hello_digest = helloDigest(ch);
        self.setServerName(sni);
        switch (suite) {
            .aes_256_gcm_sha384 => try self.sendRetry(S384, client_hello_raw, ch),
            else => try self.sendRetry(S256, client_hello_raw, ch),
        }
        try self.out.write(.change_cipher_spec, &.{1});
        // One compatibility CCS per ClientHello (rustls).
        self.inbound.ccs_left += 1;
        // RFC 8446 §4.2.10: the client's early data is skipped up to the
        // budget (rustls: 16 KiB when the server takes none).
        self.inbound.skip_early = if (ch.early_data) skipBudget(self.config) else 0;
        self.state = .client_hello_retry;
    }

    fn sendRetry(self: *Server, comptime H: type, client_hello_raw: []const u8, ch: *const hello.ClientHello) Error!void {
        const t = H.transcript(&self.transcript);
        t.append(client_hello_raw[0], client_hello_raw[4..]);
        t.resetToMessageHash(t.currentHash());
        const ech_accepted = self.ech_state == .accepted or self.ech_state == .backend;
        const zeros: [8]u8 = @splat(0);
        const hrr = try encoded(messages.helloRetryRequest(self.out.slot(), .{
            .legacy_session_id_echo = ch.legacy_session_id,
            .cipher_suite = @backingInt(self.suite),
            .selected_group = self.group,
            .ech_confirmation = if (ech_accepted) &zeros else null,
        }));
        if (ech_accepted) {
            // RFC 9849 §7.2.1, over message_hash(inner hello 1) and this
            // HelloRetryRequest with the payload zero.
            const th = t.wouldBeHash(hrr[0], hrr.len - 4, hrr[4..]);
            hrr[hrr.len - 8 ..][0..8].* = ech.confirmation(H.Hkdf, ch.random, "hrr ech accept confirmation", &th);
        }
        try self.send(H, hrr);
    }

    /// Frame the message just encoded at the start of the output slot and
    /// add it to the transcript.
    fn send(self: *Server, comptime H: type, msg: []const u8) Error!void {
        H.transcript(&self.transcript).append(msg[0], msg[4..]);
        try self.out.commit(.handshake, msg.len);
    }

    fn encoded(r: messages.Error![]u8) Error![]u8 {
        return r catch |err| switch (err) {
            error.BufferTooSmall => error.OutputFull,
            error.FieldTooLong => error.InternalError,
        };
    }

    fn serverFlight(
        self: *Server,
        comptime H: type,
        client_hello_raw: []const u8,
        ch: *const hello.ClientHello,
        ck: *const CertifiedKey,
        scheme: certverify.SignatureScheme,
        group: u16,
        ex: *const kex.ServerExchange,
        /// The compatibility CCS, unless it followed a HelloRetryRequest.
        ccs: bool,
        /// A resumption: the PSK and the identity it came from.
        psk: ?[]const u8,
        selected_identity: ?u16,
        /// The client's early data is taken (`decideEarlyData`).
        early: bool,
    ) Error!void {
        const cfg = self.config;
        const t = H.transcript(&self.transcript);
        t.append(client_hello_raw[0], client_hello_raw[4..]);
        self.client_random = ch.random.*;
        // RFC 8446 §7.1: client_early_traffic_secret over the ClientHello.
        const ch_hash = if (early) t.currentHash() else undefined;

        var random: [32]u8 = undefined;
        cfg.random.bytes(&random);
        const ech_accepted = self.ech_state == .accepted or self.ech_state == .backend;
        if (ech_accepted) @memset(random[24..], 0);
        const sh = try encoded(messages.serverHello(self.out.slot(), .{
            .random = &random,
            .legacy_session_id_echo = ch.legacy_session_id,
            .cipher_suite = @backingInt(self.suite),
            .key_share = .{ .group = group, .key_exchange = ex.public[0..ex.public_len] },
            .selected_identity = selected_identity,
        }));
        if (ech_accepted) {
            // RFC 9849 §7.2: the last 8 random octets confirm ECH, over the
            // inner hello's transcript through this ServerHello with them zero.
            const th = t.wouldBeHash(sh[0], sh.len - 4, sh[4..]);
            sh[4 + 2 + 24 ..][0..8].* = ech.confirmation(H.Hkdf, ch.random, "ech accept confirmation", &th);
        }
        try self.send(H, sh);
        if (ccs) try self.out.write(.change_cipher_spec, &.{1});

        // RFC 8446 §7.1: the PSK, or zeros (whose early secret's salt is a
        // constant).
        const L = H.len;
        const empty_hash = tls13.keyschedule.emptyTranscriptHash(H.Hash);
        var early_secret: [L]u8 = undefined;
        defer std.crypto.secureZero(u8, &early_secret);
        const hs = self.handshake_secret[0..L];
        if (psk) |k| {
            tls13.keyschedule.earlySecret(H.Hkdf, &early_secret, k);
            ks.deriveHandshakeSecret(H.Hkdf, hs, &early_secret, empty_hash, ex.shared.slice());
        } else {
            ks.deriveHandshakeSecretNoPsk(H.Hkdf, hs, ex.shared.slice());
        }
        var server_hs: [L]u8 = undefined;
        defer std.crypto.secureZero(u8, &server_hs);
        var th = t.currentHash();
        ks.deriveHandshakeTrafficSecrets(H.Hkdf, self.client_handshake_secret[0..L], &server_hs, hs, &th);
        self.out.installTx(self.suite, &server_hs) catch return error.InternalError;
        // RFC 8449 §4: every protected record within the client's limit,
        // which counts the content type octet in TLS 1.3 (2^14 + 1 at most).
        if (self.peer_record_limit) |l| self.out.max_fragment = @min(self.out.max_fragment, @min(l, record.max_plaintext_len + 1) - 1);
        // The client goes on under its early secret until EndOfEarlyData
        // (`onEndOfEarlyData` installs the handshake one), or at once under
        // its handshake secret.
        var client_early: [L]u8 = undefined;
        defer std.crypto.secureZero(u8, &client_early);
        if (early) {
            ks.deriveSecret(H.Hkdf, &client_early, &early_secret, "c e traffic", &ch_hash);
            self.logSecret(.CLIENT_EARLY_TRAFFIC_SECRET, &client_early);
        }
        self.logSecret(.CLIENT_HANDSHAKE_TRAFFIC_SECRET, self.client_handshake_secret[0..L]);
        self.logSecret(.SERVER_HANDSHAKE_TRAFFIC_SECRET, &server_hs);
        if (self.config.quic != null) {
            @memcpy(self.quic_server_hs[0..L], &server_hs);
            if (early) @memcpy(self.quic_client_early[0..L], &client_early);
        }
        const rx: []const u8 = if (early and self.config.quic == null) &client_early else self.client_handshake_secret[0..L];
        self.inbound.installRx(self.suite, rx) catch |err| return switch (err) {
            error.UnexpectedMessage => error.UnexpectedMessage,
            else => error.InternalError,
        };

        // EncryptedExtensions.
        var alpn_body: [2 + 1 + 255]u8 = undefined;
        var exts: [9]messages.Extension = undefined;
        var n_exts: usize = 0;
        // RFC 9849 §7.1: an offer declined (or a second hello's offer after
        // none on the first) gets the retry configs.
        if (cfg.ech) |e| if (self.ech_state != .accepted and self.ech_offered) {
            const list = ech.retryConfigs(self.ech_buf, e) catch "";
            if (list.len > 2) {
                exts[n_exts] = .{ .type = ech.ext_encrypted_client_hello, .data = list };
                n_exts += 1;
            }
        };
        // RFC 8449 §4: what this server takes, 2^14 + 1 in TLS 1.3.
        const own_limit = comptime std.mem.toBytes(std.mem.nativeToBig(u16, record.max_plaintext_len + 1));
        if (self.peer_record_limit != null) {
            exts[n_exts] = .{ .type = @backingInt(hello.ExtensionType.record_size_limit), .data = &own_limit };
            n_exts += 1;
        }
        if (cfg.quic) |q| {
            exts[n_exts] = .{ .type = @backingInt(hello.ExtensionType.quic_transport_parameters), .data = self.quic_params orelse q.transport_parameters };
            n_exts += 1;
        }
        // RFC 7250 §4.2: each type only with the message it governs — the
        // server's with its Certificate, the client's with the
        // CertificateRequest.
        var server_type: [1]u8 = undefined;
        var client_type: [1]u8 = undefined;
        if (psk == null) {
            if (self.server_cert_type) |st| {
                server_type[0] = st;
                exts[n_exts] = .{ .type = @backingInt(hello.ExtensionType.server_certificate_type), .data = &server_type };
                n_exts += 1;
            }
            if (cfg.client_auth != null) if (self.client_cert_type) |ct| {
                client_type[0] = ct;
                exts[n_exts] = .{ .type = @backingInt(hello.ExtensionType.client_certificate_type), .data = &client_type };
                n_exts += 1;
            };
        }
        if (self.alpn) |p| {
            exts[n_exts] = .{ .type = 16, .data = try encoded(messages.alpnData(&alpn_body, p)) };
            n_exts += 1;
        }
        // RFC 6066 §3: not when resuming (rustls).
        if (self.sni_len != null and psk == null) {
            exts[n_exts] = .{ .type = 0, .data = "" };
            n_exts += 1;
        }
        // RFC 9149 §3: a server that uses the client's ticket_request says
        // how many tickets to expect (rustls sends it whenever asked).
        var expected_count: [1]u8 = undefined;
        if (cfg.tickets != null and ch.ticket_request != null) {
            expected_count[0] = self.tickets_due;
            exts[n_exts] = .{ .type = @backingInt(hello.ExtensionType.ticket_request), .data = &expected_count };
            n_exts += 1;
        }
        // RFC 8446 §4.2.10: the early data is taken.
        if (early) {
            exts[n_exts] = .{ .type = @backingInt(hello.ExtensionType.early_data), .data = "" };
            n_exts += 1;
        }
        try self.send(H, try encoded(messages.encryptedExtensions(self.out.slot(), exts[0..n_exts])));

        // A resumption authenticates with the PSK (RFC 8446 §2.2).
        if (psk == null) {
            if (cfg.client_auth) |ca| try self.send(H, try encoded(messages.certificateRequest(self.out.slot(), .{
                .signature_algorithms = ca.schemes,
                .authorities = ca.authorities,
            })));

            // Certificate, with the OCSP staple and the SCT list on the
            // leaf if the client asked (`check` bounded the chain), or the
            // same compressed (RFC 8879: the CompressedCertificate is what
            // the transcript hashes).
            const staples = ck.staplesFor(ch);
            if (ck.compressedFor(ch, staples)) |c| {
                try self.send(H, try encoded(messages.compressedCertificate(self.out.slot(), c.algorithm, c.uncompressed_len, c.data)));
            } else {
                var entries: [CertifiedKey.max_chain_len]messages.CertificateEntry = undefined;
                const m = ck.certificateMessage(self.out.slot(), &entries, staples) catch |err| return switch (err) {
                    error.BufferTooSmall => error.OutputFull,
                    error.FieldTooLong, error.InvalidStaples => error.InternalError,
                };
                try self.send(H, m);
            }

            // CertificateVerify over the transcript through Certificate.
            th = t.currentHash();
            const here: ?certverify.SecretKey = if (ck.key) |k| (if (cfg.sign_elsewhere.takes(k)) null else k) else null;
            const key = here orelse {
                // Offloaded, or signed elsewhere: the rest waits for `provideSignature`.
                const content = certverify.buildSignedContent(.server, &th, &self.sign_content) catch unreachable;
                self.sign_len = @intCast(content.len);
                self.sign_scheme = @backingInt(scheme);
                self.sign_cert = ck;
                @memcpy(self.sign_server_hs[0..L], &server_hs);
                return;
            };
            var sig_buf: [certverify.max_signature_len]u8 = undefined;
            const sig = certverify.signWith(scheme, key, .server, &th, cfg.random, .{ .rsa_blinding = ck.rsa_blinding }, &sig_buf) catch return error.InternalError;
            try self.send(H, try encoded(messages.certificateVerify(self.out.slot(), @backingInt(scheme), sig)));
        }
        try self.finishFlight(H, &server_hs);
    }

    /// The server's Finished, then the application secrets over the
    /// transcript through it; the server sends under its application key
    /// from here.
    fn finishFlight(self: *Server, comptime H: type, server_hs: *const [H.len]u8) Error!void {
        const L = H.len;
        const t = H.transcript(&self.transcript);
        const empty_hash = tls13.keyschedule.emptyTranscriptHash(H.Hash);
        const hs = self.handshake_secret[0..L];
        var th = t.currentHash();
        var finished_key: [L]u8 = undefined;
        defer std.crypto.secureZero(u8, &finished_key);
        ks.deriveFinishedKey(H.Hkdf, L, &finished_key, server_hs);
        var verify_data: [L]u8 = undefined;
        tls13.keyschedule.computeFinishedVerifyData(H.Hmac, &verify_data, &finished_key, &th);
        try self.send(H, try encoded(messages.finished(self.out.slot(), &verify_data)));

        // Application secrets over the transcript through the server's
        // Finished; the server sends under its application key from here.
        const ms = self.master_secret[0..L];
        ks.deriveMasterSecret(H.Hkdf, ms, hs, empty_hash);
        th = t.currentHash();
        ks.deriveApplicationSecrets(H.Hkdf, self.client_application_secret[0..L], self.server_application_secret[0..L], self.exporter_master_secret[0..L], ms, &th);
        self.out.installTx(self.suite, self.server_application_secret[0..L]) catch return error.InternalError;
        self.logSecret(.CLIENT_TRAFFIC_SECRET_0, self.client_application_secret[0..L]);
        self.logSecret(.SERVER_TRAFFIC_SECRET_0, self.server_application_secret[0..L]);
        self.logSecret(.EXPORTER_SECRET, self.exporter_master_secret[0..L]);
    }

    /// `secret` to `Config.key_log`, where there is one: the schedule's own
    /// octets, not a copy.
    fn logSecret(self: *const Server, label: KeyLog.Label, secret: []const u8) void {
        if (self.config.key_log) |k| k.log(k.ctx, label, &self.client_random, secret);
    }

    fn appendTranscript(self: *Server, m: inbound.HandshakeMessage) void {
        switch (self.transcript) {
            inline else => |*t| t.append(m.msg_type, m.body),
        }
    }

    /// RFC 8446 §4.4.2.4: the client's chain, to the verifier. Its leaf is
    /// kept for the CertificateVerify and `peerCertificate`.
    fn onClientCertificate(self: *Server, m: inbound.HandshakeMessage) Error!void {
        const ca = self.config.client_auth.?;
        const c = clientauth.parseCertificate(m.body, "") catch |err| return switch (err) {
            error.DecodeError => error.DecodeError,
            error.IllegalParameter => error.IllegalParameter,
            error.UnsupportedExtension => error.UnsupportedExtension,
        };
        if (c.isEmpty()) {
            if (ca.mandatory) return error.CertificateRequired;
            self.appendTranscript(m);
            self.state = .client_finished;
            return;
        }
        var chain: [clientauth.max_chain_len][]const u8 = undefined;
        var n: usize = 0;
        var it = c.certificates();
        while (it.next()) |der| : (n += 1) {
            if (n == chain.len) return error.BadCertificate;
            chain[n] = der;
        }
        if (chain[0].len > ca.max_leaf_len) return error.BadCertificate;
        if (self.client_cert_type == cert_type_raw_public_key) {
            // RFC 7250 §3: one entry, the SubjectPublicKeyInfo, judged by
            // the raw-key verifier alone.
            if (n != 1) return error.BadCertificate;
            _ = try clientauth.rawPublicKey(chain[0]);
            try ca.raw_public_keys.?.verify(ca.raw_public_keys.?.ctx, chain[0]);
            @memcpy(self.peer_buf[ticket_head_len..][0..chain[0].len], chain[0]);
            self.peer_len = @intCast(chain[0].len);
            self.peer_raw = true;
            self.peer_not_after = std.math.maxInt(i64); // a key does not expire
            self.appendTranscript(m);
            self.state = .client_certificate_verify;
            return;
        }
        // The leaf must be able to sign the CertificateVerify, whatever
        // the verifier says (BoringSSL checks both here, before it). The
        // keyUsage check copies it to its place in the peer buffer.
        _ = try clientauth.leafPublicKey(chain[0]);
        try clientauth.checkLeafKeyUsage(chain[0], self.peer_buf[ticket_head_len..]);
        // Read from the vetted copy that check left there. An unreadable
        // one is no reason to refuse what the verifier takes, only to
        // issue tickets that resume nothing.
        self.peer_not_after = notAfterSeconds(self.peer_buf[ticket_head_len..][0..chain[0].len]);
        const now_s = @divFloor(ca.clock.now_ms(ca.clock.ctx), 1000);
        try ca.verifier.verify(ca.verifier.ctx, chain[0..n], now_s);
        // The tickets of this handshake end with the first certificate of
        // the chain to end, not with the leaf alone: a resumption verifies
        // nothing again, so it must not outlive an intermediate either.
        self.peer_not_after = @min(self.peer_not_after, chainNotAfterSeconds(chain[1..n]));
        self.peer_len = @intCast(chain[0].len);
        if (self.peer_chain_buf.len != 0) {
            var at: usize = 0;
            for (chain[1..n]) |der| {
                if (self.peer_chain_buf.len - at < 3 + der.len) return error.BadCertificate;
                std.mem.writeInt(u24, self.peer_chain_buf[at..][0..3], @intCast(der.len), .big);
                @memcpy(self.peer_chain_buf[at + 3 ..][0..der.len], der);
                at += 3 + der.len;
            }
            self.peer_chain_len = @intCast(at);
        }
        self.appendTranscript(m);
        self.state = .client_certificate_verify;
    }

    /// RFC 8446 §4.4.3: the client's signature over the transcript through
    /// its Certificate, under a scheme the server asked for.
    fn onClientCertificateVerify(self: *Server, m: inbound.HandshakeMessage) Error!void {
        const ca = self.config.client_auth.?;
        const cv = clientauth.parseCertificateVerify(m.body) catch return error.DecodeError;
        // rustls `SignedHandshakeWithUnadvertisedSigScheme`.
        if (std.mem.indexOfScalar(u16, ca.schemes, cv.scheme) == null) return error.IllegalParameter;
        const key = try if (self.peer_raw) clientauth.rawPublicKey(self.peerLeaf()) else clientauth.leafPublicKey(self.peerLeaf());
        const scheme: certverify.SignatureScheme = @fromBackingInt(cv.scheme);
        var th_buf: [48]u8 = undefined;
        const th: []const u8 = switch (self.transcript) {
            .sha256 => |*t| blk: {
                th_buf[0..32].* = t.currentHash();
                break :blk th_buf[0..32];
            },
            .sha384 => |*t| blk: {
                th_buf = t.currentHash();
                break :blk &th_buf;
            },
        };
        certverify.verify(scheme, key, .client, th, cv.signature) catch |err| return switch (err) {
            // RSA PKCS#1 v1.5 (offered for the chain only) and any scheme
            // that does not suit the key.
            error.UnsupportedScheme, error.KeyMismatch => error.IllegalParameter,
            error.InvalidSignature => error.DecryptError,
            else => error.InternalError,
        };
        self.peer_authenticated = true;
        self.peer_scheme = cv.scheme;
        if (self.config.tickets) |tk| self.peer_auth_ms = tk.clock.now_ms(tk.clock.ctx);
        self.appendTranscript(m);
        self.state = .client_finished;
    }

    fn onClientFinished(self: *Server, m: inbound.HandshakeMessage) Error!void {
        switch (self.suite) {
            .aes_256_gcm_sha384 => try self.clientFinished(S384, m),
            else => try self.clientFinished(S256, m),
        }
        self.wipeHandshakeSecrets();
        // The tickets are out: nothing needs the master secret any more (it
        // would give every ticket's PSK away).
        std.crypto.secureZero(u8, &self.master_secret);
        self.inbound.app_data_ok = true;
        self.state = .connected;
    }

    fn clientFinished(self: *Server, comptime H: type, m: inbound.HandshakeMessage) Error!void {
        const L = H.len;
        const t = H.transcript(&self.transcript);
        const th = t.currentHash();
        var finished_key: [L]u8 = undefined;
        defer std.crypto.secureZero(u8, &finished_key);
        ks.deriveFinishedKey(H.Hkdf, L, &finished_key, self.client_handshake_secret[0..L]);
        var expected: [L]u8 = undefined;
        defer std.crypto.secureZero(u8, &expected);
        tls13.keyschedule.computeFinishedVerifyData(H.Hmac, &expected, &finished_key, &th);
        // A verify_data of another length is decrypt_error too (BoringSSL,
        // rustls; BoGo `TrailingMessageData-TLS13-ClientFinished-TLS`).
        // OpenSSL and tlsfuzzer `test-tls13-finished` want decode_error.
        if (m.body.len != L or !std.crypto.timing_safe.eql([L]u8, expected, m.body[0..L].*)) return error.DecryptError;
        t.append(m.msg_type, m.body);
        self.inbound.installRx(self.suite, self.client_application_secret[0..L]) catch |err| return switch (err) {
            error.UnexpectedMessage => error.UnexpectedMessage,
            else => error.InternalError,
        };
        // Nothing is sent after close_notify, which a server writing
        // half-RTT data may have sent before this Finished: the send key is
        // gone, and a ticket would go out in the clear.
        if (self.tickets_due != 0 and !self.write_closed) {
            const through_finished = t.currentHash();
            self.issueTickets(H, &through_finished);
        }
    }

    /// RFC 8446 §4.6.1: `tickets_due` NewSessionTickets, each for its own
    /// PSK (nonce = its index), packed into one flight (BoringSSL; the
    /// runner's `ExpectPackedEncryptedHandshake`), each with an empty GREASE
    /// extension (RFC 8701 §3.2, as BoringSSL). One that cannot be sealed
    /// or has no room is not sent, nor are the rest (rustls sends none it
    /// cannot store).
    fn issueTickets(self: *Server, comptime H: type, th: *const [H.len]u8) void {
        const L = H.len;
        const tk = self.config.tickets.?;
        const Session = tlsresume.select.SessionState(L);
        var state: Session = .{
            .resumption_master_secret = undefined,
            .ticket_nonce = undefined,
            .issued_at_ms = tk.clock.now_ms(tk.clock.ctx),
            .ticket_age_add = undefined,
        };
        defer std.crypto.secureZero(u8, &state.resumption_master_secret);
        ks.deriveResumptionMasterSecret(H.Hkdf, &state.resumption_master_secret, self.master_secret[0..L], th);
        // The plaintext is built around the leaf in the peer buffer; the
        // blob is sealed straight into its place in the output.
        var no_peer: [ticket_head_len + TicketFields.tail_len]u8 = undefined;
        const buf: []u8 = if (self.peer_buf.len >= no_peer.len) self.peer_buf else &no_peer;
        defer zeroize(buf[0..ticket_head_len]);
        const early_ext: usize = if (self.config.early_data) |ed| (if (ed.max_size != 0) 8 else 0) else 0;
        const fields: TicketFields = .{
            .sni = self.serverName(),
            .alpn = self.alpn,
            .peer = self.peerCertificate(),
            .peer_raw = self.peerRawPublicKey(),
            .peer_scheme = self.peerSignatureScheme() orelse 0,
            .peer_auth_ms = self.peer_auth_ms,
            .peer_not_after = self.peer_not_after,
            .max_early_data = if (early_ext != 0) self.config.early_data.?.max_size else 0,
            .suite = @backingInt(self.suite),
            .quic = self.config.quic != null,
            .app = if (self.config.quic != null) self.quic_resumption_data else null,
        };
        const prefix_len = Session.wireLen(1);
        const slot = self.out.slot();
        var used: usize = 0;
        for (0..self.tickets_due) |i| {
            const nonce = [1]u8{@intCast(i)};
            state.ticket_nonce = &nonce;
            state.ticket_age_add = self.config.random.int(u32);
            const after = fields.writeAround(buf, ticket_head_len);
            const start = after.ptr - buf.ptr - prefix_len;
            _ = state.serialize(buf[start..][0..prefix_len]) catch unreachable; // sized for it
            const plain = buf[start .. start + prefix_len + after.len];
            var aead_nonce: [12]u8 = undefined;
            self.config.random.bytes(&aead_nonce);
            // NewSessionTicket (RFC 8446 §4.6.1): type, length, lifetime,
            // age_add, nonce<1>, ticket<2>, then early_data (§4.2.10) when
            // early data is taken, and one empty GREASE extension.
            const head = 4 + 4 + 4 + 1 + nonce.len + 2;
            const ext = 2 + early_ext + 4;
            if (slot.len - used < head + 1 + ext) break;
            const room = slot[used + head ..][0..@min(slot.len - used - head - ext, std.math.maxInt(u16))];
            const ticket = tk.ticketer.seal(tk.ticketer.ctx, plain, aead_nonce, room) orelse break;
            if (ticket.len == 0 or ticket.len > room.len) break;
            if (ticket.ptr != room.ptr) std.mem.copyForwards(u8, room[0..ticket.len], ticket);
            const m = slot[used..][0 .. head + ticket.len + ext];
            m[0] = @backingInt(messages.HandshakeType.new_session_ticket);
            std.mem.writeInt(u24, m[1..4], @intCast(m.len - 4), .big);
            std.mem.writeInt(u32, m[4..8], @min(tk.lifetime_s, max_ticket_lifetime_s), .big);
            std.mem.writeInt(u32, m[8..12], state.ticket_age_add, .big);
            m[12] = nonce.len;
            m[13] = nonce[0];
            std.mem.writeInt(u16, m[14..16], @intCast(ticket.len), .big);
            const g: u16 = self.config.random.int(u4);
            var e = m[head + ticket.len ..];
            std.mem.writeInt(u16, e[0..2], @intCast(early_ext + 4), .big);
            e = e[2..];
            if (early_ext != 0) {
                std.mem.writeInt(u16, e[0..2], @backingInt(hello.ExtensionType.early_data), .big);
                std.mem.writeInt(u16, e[2..4], 4, .big);
                // RFC 9001 §4.6.1: over QUIC the field only says "0-RTT
                // allowed" and MUST be 0xffffffff.
                std.mem.writeInt(u32, e[4..8], if (self.config.quic != null) 0xffff_ffff else self.config.early_data.?.max_size, .big);
                e = e[8..];
            }
            std.mem.writeInt(u16, e[0..2], (g << 12) | (g << 4) | 0x0a0a, .big);
            std.mem.writeInt(u16, e[2..4], 0, .big);
            used += m.len;
        }
        // `slot` leaves room for the records' overhead.
        if (used != 0) self.out.commit(.handshake, used) catch unreachable;
        self.tickets_due = 0;
    }
};

// ── tests ────────────────────────────────────────────────────────────────
//
// Negotiation refusals, each with the alert it sends: a ClientHello built
// field by field, fed as one plaintext record. Whole handshakes against an
// independent client are in `handshake_test.zig`.

const testing = std.testing;
const certs = @import("test_certs.zig");

const Hello = struct {
    versions: ?[]const u16 = &.{0x0304},
    legacy_version: u16 = 0x0303,
    sig_algs: ?[]const u16 = &.{0x0403},
    suites: []const u16 = &.{0x1301},
    groups: ?[]const u16 = &.{0x001d},
    /// Key shares (group, key); a real key is filled in for 0x001d and
    /// 0x0017 entries with an empty key.
    shares: ?[]const struct { u16, []const u8 } = &.{.{ 0x001d, "" }},
    compression: []const u8 = &.{0},
    sni: ?[]const u8 = null,
    alpn: ?[]const []const u8 = null,
    psk_without_modes: bool = false,
    /// `psk_key_exchange_modes`.
    psk_modes: ?[]const u8 = null,
    early_data: bool = false,
    /// `status_request` (ocsp), `signed_certificate_timestamp`.
    ocsp: bool = false,
    sct: bool = false,
    /// RFC 8879 `compress_certificate` algorithms.
    compress_certificate: ?[]const u16 = null,
    /// RFC 7250 `server_certificate_type` / `client_certificate_type` lists.
    server_cert_types: ?[]const u8 = null,
    client_cert_types: ?[]const u8 = null,
    /// RFC 9001 `quic_transport_parameters`, and a legacy_session_id.
    quic_tp: ?[]const u8 = null,
    session_id: []const u8 = "",
    /// A padding extension (RFC 7685) making the message this many octets,
    /// header included (0: none).
    pad_to: usize = 0,
    /// Octets of a next handshake message in the same record.
    trailing: []const u8 = "",
    /// RFC 8449 `record_size_limit`.
    record_size_limit: ?u16 = null,
    /// RFC 9345 `delegated_credential` schemes.
    dc_schemes: ?[]const u16 = null,
    /// RFC 9849 `encrypted_client_hello`, as is.
    ech: ?[]const u8 = null,
    /// More extensions, as is (before `pre_shared_key`).
    extra: []const struct { u16, []const u8 } = &.{},
    /// A `pre_shared_key` offer of these identities (obfuscated age
    /// `psk_age`), each with a zero binder of 32 octets (`patchBinder`).
    psk_ids: []const []const u8 = &.{},
    psk_age: u32 = 0,
};

fn buildRecord(gpa: std.mem.Allocator, h: Hello) ![]u8 {
    var b: std.ArrayList(u8) = .empty;
    errdefer b.deinit(gpa);
    const W = struct {
        fn u16be(l: *std.ArrayList(u8), a: std.mem.Allocator, v: usize) !void {
            try l.appendSlice(a, &.{ @truncate(v >> 8), @truncate(v) });
        }
        fn ext(l: *std.ArrayList(u8), a: std.mem.Allocator, t: u16, data: []const u8) !void {
            try u16be(l, a, t);
            try u16be(l, a, data.len);
            try l.appendSlice(a, data);
        }
        fn list16(a: std.mem.Allocator, comptime prefix: type, vals: []const u16) ![]u8 {
            var l: std.ArrayList(u8) = .empty;
            const n = vals.len * 2;
            if (prefix == u8) try l.append(a, @intCast(n)) else try u16be(&l, a, n);
            for (vals) |v| try u16be(&l, a, v);
            return l.toOwnedSlice(a);
        }
    };
    // Record header and handshake header, lengths patched at the end.
    try b.appendSlice(gpa, &.{ 22, 3, 1, 0, 0, 1, 0, 0, 0 });
    try W.u16be(&b, gpa, h.legacy_version);
    try b.appendNTimes(gpa, 0x42, 32);
    try b.append(gpa, @intCast(h.session_id.len));
    try b.appendSlice(gpa, h.session_id);
    try W.u16be(&b, gpa, h.suites.len * 2);
    for (h.suites) |s| try W.u16be(&b, gpa, s);
    try b.append(gpa, @intCast(h.compression.len));
    try b.appendSlice(gpa, h.compression);
    var e: std.ArrayList(u8) = .empty;
    defer e.deinit(gpa);
    if (h.versions) |v| {
        const d = try W.list16(gpa, u8, v);
        defer gpa.free(d);
        try W.ext(&e, gpa, 43, d);
    }
    if (h.sig_algs) |v| {
        const d = try W.list16(gpa, u16, v);
        defer gpa.free(d);
        try W.ext(&e, gpa, 13, d);
    }
    if (h.groups) |v| {
        const d = try W.list16(gpa, u16, v);
        defer gpa.free(d);
        try W.ext(&e, gpa, 10, d);
    }
    if (h.shares) |shares| {
        var d: std.ArrayList(u8) = .empty;
        defer d.deinit(gpa);
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        for (shares) |sh| {
            var key: []const u8 = sh[1];
            var x: [32]u8 = undefined;
            var p: [65]u8 = undefined;
            if (sh[0] == 0x001d and key.len == 0) {
                const kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(7));
                x = kp.public_key;
                key = &x;
            } else if (sh[0] == 0x0017 and key.len == 0) {
                const kp = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@splat(7)) catch unreachable;
                p = kp.public_key.toUncompressedSec1();
                key = &p;
            }
            try W.u16be(&body, gpa, sh[0]);
            try W.u16be(&body, gpa, key.len);
            try body.appendSlice(gpa, key);
        }
        try W.u16be(&d, gpa, body.items.len);
        try d.appendSlice(gpa, body.items);
        try W.ext(&e, gpa, 51, d.items);
    }
    if (h.sni) |n| {
        var d: std.ArrayList(u8) = .empty;
        defer d.deinit(gpa);
        try W.u16be(&d, gpa, n.len + 3);
        try d.append(gpa, 0);
        try W.u16be(&d, gpa, n.len);
        try d.appendSlice(gpa, n);
        try W.ext(&e, gpa, 0, d.items);
    }
    if (h.alpn) |names| {
        var d: std.ArrayList(u8) = .empty;
        defer d.deinit(gpa);
        var total: usize = 0;
        for (names) |n| total += 1 + n.len;
        try W.u16be(&d, gpa, total);
        for (names) |n| {
            try d.append(gpa, @intCast(n.len));
            try d.appendSlice(gpa, n);
        }
        try W.ext(&e, gpa, 16, d.items);
    }
    if (h.ocsp) try W.ext(&e, gpa, 5, &.{ 1, 0, 0, 0, 0 });
    if (h.sct) try W.ext(&e, gpa, 18, "");
    for ([_]struct { u16, ?[]const u8 }{ .{ 20, h.server_cert_types }, .{ 19, h.client_cert_types } }) |ct| if (ct[1]) |types| {
        var d: [256]u8 = undefined;
        d[0] = @intCast(types.len);
        @memcpy(d[1..][0..types.len], types);
        try W.ext(&e, gpa, ct[0], d[0 .. 1 + types.len]);
    };
    if (h.quic_tp) |tp| try W.ext(&e, gpa, 57, tp);
    if (h.compress_certificate) |algs| {
        const d = try W.list16(gpa, u8, algs);
        defer gpa.free(d);
        try W.ext(&e, gpa, 27, d);
    }
    if (h.psk_modes) |m| {
        var d: [8]u8 = undefined;
        d[0] = @intCast(m.len);
        @memcpy(d[1..][0..m.len], m);
        try W.ext(&e, gpa, 45, d[0 .. 1 + m.len]);
    }
    if (h.early_data) try W.ext(&e, gpa, 42, "");
    if (h.record_size_limit) |l| try W.ext(&e, gpa, 28, &.{ @truncate(l >> 8), @truncate(l) });
    if (h.ech) |d| try W.ext(&e, gpa, 0xfe0d, d);
    if (h.dc_schemes) |v| {
        const d = try W.list16(gpa, u16, v);
        defer gpa.free(d);
        try W.ext(&e, gpa, 34, d);
    }
    for (h.extra) |x| try W.ext(&e, gpa, x[0], x[1]);
    // pre_shared_key last (RFC 8446 §4.2.11).
    if (h.psk_ids.len != 0) {
        var d: std.ArrayList(u8) = .empty;
        defer d.deinit(gpa);
        var ids_len: usize = 0;
        for (h.psk_ids) |id| ids_len += 2 + id.len + 4;
        try W.u16be(&d, gpa, ids_len);
        for (h.psk_ids) |id| {
            try W.u16be(&d, gpa, id.len);
            try d.appendSlice(gpa, id);
            try d.appendSlice(gpa, &.{ @truncate(h.psk_age >> 24), @truncate(h.psk_age >> 16), @truncate(h.psk_age >> 8), @truncate(h.psk_age) });
        }
        try W.u16be(&d, gpa, h.psk_ids.len * 33);
        for (h.psk_ids) |_| {
            try d.append(gpa, 32);
            try d.appendNTimes(gpa, 0, 32);
        }
        try W.ext(&e, gpa, 41, d.items);
    }
    if (h.psk_without_modes) {
        const psk = [_]u8{ 0, 7, 0, 1, 0xaa, 0, 0, 0, 0, 0, 33, 32 } ++ @as([32]u8, @splat(0x55));
        try W.ext(&e, gpa, 41, &psk);
    }
    if (h.pad_to != 0) {
        // Message so far: what `b` holds after the record header, the
        // extensions' length, the extensions, a padding header.
        const so_far = (b.items.len - 5) + 2 + e.items.len + 4;
        const pad = try gpa.alloc(u8, h.pad_to - so_far);
        defer gpa.free(pad);
        @memset(pad, 0);
        try W.ext(&e, gpa, 21, pad);
    }
    try W.u16be(&b, gpa, e.items.len);
    try b.appendSlice(gpa, e.items);
    const body_len = b.items.len - 9;
    std.mem.writeInt(u24, b.items[6..9], @intCast(body_len), .big);
    try b.appendSlice(gpa, h.trailing);
    std.mem.writeInt(u16, b.items[3..5], @intCast(b.items.len - 5), .big);
    return b.toOwnedSlice(gpa);
}

var test_p256: ?std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey = null;
const test_chain = [_][]const u8{&certs.p256_cert};

fn testKey() *const CertifiedKey {
    if (test_p256 == null) test_p256 = std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(certs.p256_scalar) catch unreachable;
    const S = struct {
        var ck: CertifiedKey = undefined;
    };
    S.ck = .{ .chain = &test_chain, .key = .{ .ecdsa_p256 = &test_p256.? } };
    return &S.ck;
}

/// Feed `h` to a fresh server; return its error and the alert it queued.
fn refuse(h: Hello, config_override: ?Config) !struct { err: Error, alert: ?[2]u8 } {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = config_override orelse .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    const joiner = try testing.allocator.alloc(u8, inbound.Joiner.bufferLen(inbound.default_max_message));
    defer testing.allocator.free(joiner);
    const out = try testing.allocator.alloc(u8, 32 * 1024);
    defer testing.allocator.free(out);
    var s: Server = .init(&cfg, joiner, out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, h);
    defer testing.allocator.free(rec);
    if (s.feed(rec)) |r| {
        std.debug.print("accepted: {t}\n", .{r.event});
        return error.HelloAccepted;
    } else |err| {
        const p = s.pendingOutput();
        // A plaintext alert record, the last thing queued.
        const a: ?[2]u8 = if (p.len >= 7 and p[p.len - 7] == 21) p[p.len - 2 ..][0..2].* else null;
        return .{ .err = err, .alert = a };
    }
}

fn expectRefusal(h: Hello, want: Error, want_alert: ?alert.Description) !void {
    const r = try refuse(h, null);
    try testing.expectEqual(want, r.err);
    if (want_alert) |d| {
        try testing.expectEqualSlices(u8, &.{ 2, @backingInt(d) }, &(r.alert orelse return error.NoAlertSent));
    } else try testing.expect(r.alert == null);
}

test "a well-formed hello gets a first flight (the builder works)" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .sni = "example.com" });
    defer testing.allocator.free(rec);
    const r = try s.feed(rec);
    try testing.expect(r.event == .need_more);
    try testing.expectEqual(rec.len, r.consumed);
    try testing.expectEqualStrings("example.com", s.serverName().?);
    // ServerHello in the clear, then the CCS, then protected records.
    const p = s.pendingOutput();
    try testing.expectEqual(@as(u8, 22), p[0]);
    const sh_len = std.mem.readInt(u16, p[3..5], .big);
    try testing.expectEqualSlices(u8, &.{ 20, 3, 3, 0, 1, 1 }, p[5 + sh_len ..][0..6]);
    try testing.expectEqual(@as(u8, 23), p[5 + sh_len + 6]);
}

fn offloadedTestKey(verify: bool) CertifiedKey {
    return .{ .chain = &test_chain, .key = null, .offload = .{ .schemes = &.{ 0x0804, 0x0403 }, .verify = verify } };
}

/// A server fed one ClientHello for an offloaded key: it waits for the signature.
const OffloadRun = struct {
    prng: std.Random.DefaultPrng,
    ck: CertifiedKey,
    cfg: Config,
    joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8,
    out: [32 * 1024]u8,
    s: Server,

    fn start(r: *OffloadRun, verify: bool) !void {
        r.prng = .init(1);
        r.ck = offloadedTestKey(verify);
        r.cfg = .{ .certificate = .{ .fixed = &r.ck }, .random = r.prng.random() };
        r.s = .init(&r.cfg, &r.joiner, &r.out);
        const rec = try buildRecord(testing.allocator, .{});
        defer testing.allocator.free(rec);
        const res = try r.s.feed(rec);
        try testing.expect(res.event == .signature_needed);
        try testing.expectEqual(rec.len, res.consumed);
    }

    fn sign(_: *OffloadRun, message: []const u8, buf: []u8) ![]const u8 {
        return certverify.signContent(.ecdsa_secp256r1_sha256, testKey().key.?, message, null, buf);
    }
};

test "offloaded key: the flight stops after the Certificate until the signature comes, then goes on" {
    var r: OffloadRun = undefined;
    try r.start(true);
    defer r.s.deinit();
    // ServerHello, CCS, EncryptedExtensions and Certificate are queued.
    const before = r.s.pendingOutput().len;
    try testing.expect(before > 0);
    // Nothing is taken meanwhile; the event repeats.
    var more = [_]u8{ 20, 3, 3, 0, 1, 1 };
    const again = try r.s.feed(&more);
    try testing.expect(again.event == .signature_needed);
    try testing.expectEqual(@as(usize, 0), again.consumed);
    try testing.expect(!r.s.canWrite());
    // The client offers ecdsa_secp256r1_sha256 but not RSA-PSS: the
    // signer's first scheme the client offers.
    const req = r.s.signatureRequest().?;
    try testing.expectEqual(@as(u16, 0x0403), req.scheme);
    try testing.expectEqualSlices(u8, &@as([64]u8, @splat(0x20)), req.message[0..64]);
    try testing.expectEqualStrings(certverify.server_context_string ++ "\x00", req.message[64..][0 .. certverify.server_context_string.len + 1]);
    try testing.expectEqual(@as(usize, 64 + certverify.server_context_string.len + 1 + 32), req.message.len);
    var buf: [certverify.max_signature_len]u8 = undefined;
    try r.s.provideSignature(try r.sign(req.message, &buf));
    // CertificateVerify and Finished follow; the client's flight is next.
    try testing.expect(r.s.pendingOutput().len > before);
    try testing.expectEqual(State.client_finished, r.s.state);
    try testing.expectEqual(null, r.s.signatureRequest());
    try testing.expectError(error.NoSignatureRequested, r.s.provideSignature("x"));
    try testing.expectEqualSlices(u8, &@as([48]u8, @splat(0)), &r.s.sign_server_hs);
}

test "offloaded key: a signature that does not verify, an empty one, or the signer's failure is internal_error" {
    var buf: [certverify.max_signature_len]u8 = undefined;
    for (0..3) |case| {
        var r: OffloadRun = undefined;
        try r.start(true);
        defer r.s.deinit();
        const req = r.s.signatureRequest().?;
        switch (case) {
            0 => {
                // Signed over other content (a stale transcript).
                var other: [certverify.max_signed_content_len]u8 = undefined;
                @memcpy(other[0..req.message.len], req.message);
                other[req.message.len - 1] ^= 1;
                try testing.expectError(error.InternalError, r.s.provideSignature(try r.sign(other[0..req.message.len], &buf)));
            },
            1 => try testing.expectError(error.InternalError, r.s.provideSignature("")),
            else => r.s.signatureFailed(),
        }
        const p = r.s.pendingOutput();
        // The fatal alert is the last record queued (under the handshake key).
        try testing.expectEqual(@as(u8, 23), p[p.len - (5 + 2 + 1 + record.tag_len)]);
        try testing.expectEqual(State.failed, r.s.state);
        try testing.expectEqualSlices(u8, &@as([48]u8, @splat(0)), &r.s.sign_server_hs);
        try testing.expectError(error.Closed, r.s.feed(&.{}));
        try testing.expectError(error.Closed, r.s.provideSignature("x"));
    }
    // Without `verify` the signature goes out as given.
    var r: OffloadRun = undefined;
    try r.start(false);
    defer r.s.deinit();
    try r.s.provideSignature("not a signature");
    try testing.expectEqual(State.client_finished, r.s.state);
}

test "sign_elsewhere: off by default, a key the server holds signs inside feed and never asks for a signature" {
    var prng: std.Random.DefaultPrng = .init(1);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    const rec = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(rec);
    const default: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    try testing.expectEqual(Config.SignElsewhere{}, default.sign_elsewhere);
    // The test key is ECDSA P-256: the default, and every other kind taken, sign in `feed`.
    for ([_]Config.SignElsewhere{ .{}, .{ .rsa = true, .ed25519 = true, .mldsa = true } }) |elsewhere| {
        var cfg = default;
        cfg.sign_elsewhere = elsewhere;
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const res = try s.feed(rec);
        try testing.expect(res.event != .signature_needed);
        try testing.expectEqual(State.client_finished, s.state);
        try testing.expectEqual(null, s.signatureRequest());
        try testing.expectError(error.NoSignatureRequested, s.provideSignature("x"));
    }
}

test "sign_elsewhere: a key the server holds waits for its signature and names itself" {
    var prng: std.Random.DefaultPrng = .init(1);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    const rec = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(rec);
    var cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .sign_elsewhere = .{ .ecdsa = true } };
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const res = try s.feed(rec);
        try testing.expect(res.event == .signature_needed);
        try testing.expectEqual(rec.len, res.consumed);
        const before = s.pendingOutput().len;
        const req = s.signatureRequest().?;
        try testing.expectEqual(@as(u16, 0x0403), req.scheme);
        // The key of the `CertifiedKey`, where it lies.
        try testing.expect(req.key.?.ecdsa_p256 == testKey().key.?.ecdsa_p256);
        var buf: [certverify.max_signature_len]u8 = undefined;
        try s.provideSignature(try certverify.signContent(@fromBackingInt(req.scheme), req.key.?, req.message, null, &buf));
        try testing.expect(s.pendingOutput().len > before);
        try testing.expectEqual(State.client_finished, s.state);
        try testing.expectEqualSlices(u8, &@as([48]u8, @splat(0)), &s.sign_server_hs);
    }
    // Not verified here: what the caller's signer made goes out, as with `Offload.verify` off.
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        try testing.expect((try s.feed(rec)).event == .signature_needed);
        try s.provideSignature("not a signature");
        try testing.expectEqual(State.client_finished, s.state);
    }
    // The signer's failure ends this handshake.
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        try testing.expect((try s.feed(rec)).event == .signature_needed);
        s.signatureFailed();
        try testing.expectEqual(State.failed, s.state);
    }
    // An offloaded key has nothing to name.
    var r: OffloadRun = undefined;
    try r.start(true);
    defer r.s.deinit();
    try testing.expect(r.s.signatureRequest().?.key == null);
}

test "sign_elsewhere: each kind of key is taken by its own member and by no other" {
    const E = Config.SignElsewhere;
    const families = [_][]const u8{ "rsa", "ecdsa", "ed25519", "mldsa" };
    const kinds = .{
        .{ "rsa", "rsa" },
        .{ "ecdsa_p256", "ecdsa" },
        .{ "ecdsa_p384", "ecdsa" },
        .{ "ecdsa_p521", "ecdsa" },
        .{ "ed25519", "ed25519" },
        .{ "ed25519_prepared", "ed25519" },
        .{ "mldsa44", "mldsa" },
        .{ "mldsa65", "mldsa" },
        .{ "mldsa87", "mldsa" },
    };
    inline for (kinds) |kind| {
        // Only the tag is read.
        const key = @unionInit(certverify.SecretKey, kind[0], undefined);
        inline for (families) |family| {
            var only: E = .{};
            @field(only, family) = true;
            try testing.expectEqual(comptime std.mem.eql(u8, family, kind[1]), only.takes(key));
        }
        try testing.expect(E.all.takes(key));
        try testing.expect(!(E{}).takes(key));
    }
}

test "offloaded key: check, scheme choice and the output it needs" {
    var ck = offloadedTestKey(true);
    try ck.check();
    // Neither, both, or only schemes certverify does not know.
    ck.offload = null;
    try testing.expectError(error.SigningKey, ck.check());
    ck = testKey().*;
    ck.offload = offloadedTestKey(true).offload;
    try testing.expectError(error.SigningKey, ck.check());
    ck = offloadedTestKey(true);
    ck.offload.?.schemes = &.{ 0x0401, 0x0201 };
    try testing.expectError(error.SigningKey, ck.check());
    // None of the signer's schemes offered: handshake_failure.
    var prng = std.Random.DefaultPrng.init(1);
    const off = offloadedTestKey(true);
    const cfg: Config = .{ .certificate = .{ .fixed = &off }, .random = prng.random() };
    const r = try refuse(.{ .sig_algs = &.{0x0807} }, cfg);
    try testing.expectEqual(error.HandshakeFailure, r.err);
    // RSA-PSS among the schemes: room for a 4096-bit signature.
    try testing.expect(minOutputLen(&cfg, &off) > minOutputLen(&cfg, testKey()) + 400);
}

test "Config.ja4: the first ClientHello's fingerprint is kept" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .ja4 = true };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    try testing.expectEqual(null, s.ja4());
    const rec = try buildRecord(testing.allocator, .{ .sni = "example.com", .alpn = &.{"h2"} });
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    // One suite; supported_versions, signature_algorithms, supported_groups,
    // key_share, server_name, ALPN.
    try testing.expectEqualStrings("t13d0106h2_", s.ja4().?[0..11]);
    var joiner2: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out2: [32 * 1024]u8 = undefined;
    var off: Server = .init(&.{ .certificate = .{ .fixed = testKey() }, .random = prng.random() }, &joiner2, &out2);
    defer off.deinit();
    _ = try off.feed(rec);
    try testing.expectEqual(null, off.ja4());
}

/// A delegated credential for `test_chain`'s P-256 leaf: an Ed25519 key,
/// signed by the leaf's key (ECDSA P-256), valid a day.
const TestDc = struct {
    ed: std.crypto.sign.Ed25519.KeyPair,
    spki: [44]u8,
    raw: [600]u8,
    dc: []const u8,

    fn init(t: *TestDc) !void {
        t.ed = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x33)) catch unreachable;
        const spki = delegated.spkiEd25519(&t.spki, &t.ed.public_key.bytes);
        t.dc = try delegated.issue(&t.raw, test_chain[0], testKey().key.?, 0x0403, spki, 0x0807, 86400, null);
    }

    fn certifiedKey(t: *const TestDc) CertifiedKey {
        return .{ .chain = &test_chain, .key = .{ .ed25519 = &t.ed.secret_key }, .delegated_credential = t.dc };
    }
};

test "RFC 9345: a delegated credential checks, and is used only when the client takes it" {
    var t: TestDc = undefined;
    try t.init();
    const ck = t.certifiedKey();
    try ck.check();
    try ck.checkDelegated();
    // The credential travels on the leaf.
    var buf: [4096]u8 = undefined;
    const body = try ck.uncompressedCertificate(&buf, .{});
    try testing.expect(std.mem.indexOf(u8, body, t.dc) != null);
    try testing.expectEqual(ck.certificateDigest(.{}).?, blk: {
        var h: Sha256 = .init(.{});
        h.update(body);
        break :blk h.finalResult();
    });
    // The client must take the credential's scheme (Ed25519) and offer the
    // leaf's signature over it (ECDSA P-256) in signature_algorithms.
    const plain = testKey().*;
    const keys = [_]CertifiedKey{ ck, plain };
    // (hello, the credential usable, the key `firstUsableKey` picks: none
    // usable falls back to the first).
    for ([_]struct { Hello, bool, usize }{
        .{ .{ .dc_schemes = &.{0x0807}, .sig_algs = &.{0x0403} }, true, 0 },
        .{ .{ .dc_schemes = &.{0x0403}, .sig_algs = &.{0x0403} }, false, 1 },
        .{ .{ .dc_schemes = &.{0x0807}, .sig_algs = &.{0x0804} }, false, 0 },
        .{ .{ .sig_algs = &.{ 0x0403, 0x0807 } }, false, 1 },
    }) |c| {
        const rec = try buildRecord(testing.allocator, c[0]);
        defer testing.allocator.free(rec);
        const ch = try hello.parseClientHello(rec[5 + 4 ..]);
        const offered = ch.signatureAlgorithms().?;
        try testing.expectEqual(c[1], Server.chooseScheme(&ck, &offered, &ch) == .ed25519);
        try testing.expectEqual(&keys[c[2]], firstUsableKey(&keys, &ch).?);
    }
    // A handshake with it: the Certificate carries it, the CertificateVerify
    // is Ed25519.
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .dc_schemes = &.{0x0807} });
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    try testing.expectEqual(State.client_finished, s.state);
    // Without the client's extension it cannot be used: handshake_failure.
    const r = try refuse(.{}, cfg);
    try testing.expectEqual(error.HandshakeFailure, r.err);
}

test "RFC 9345: checkDelegated refuses another key, a broken signature, RSA, over 7 days" {
    var t: TestDc = undefined;
    try t.init();
    var ck = t.certifiedKey();
    // Another key than the credential's.
    const other = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(@splat(0x44)) catch unreachable;
    ck.key = .{ .ed25519 = &other.secret_key };
    try testing.expectError(error.KeyMismatch, ck.checkDelegated());
    ck = t.certifiedKey();
    // The leaf's signature over another credential (one octet of valid_time).
    var bad: [600]u8 = undefined;
    @memcpy(bad[0..t.dc.len], t.dc);
    bad[3] ^= 1;
    ck.delegated_credential = bad[0..t.dc.len];
    try testing.expectError(error.BadSignature, ck.checkDelegated());
    try ck.checkDelegatedKey();
    // Over 7 days, and an RSA scheme: refused by `check` already.
    var long: [600]u8 = undefined;
    const spki = delegated.spkiEd25519(&t.spki, &t.ed.public_key.bytes);
    ck.delegated_credential = try delegated.issue(&long, test_chain[0], testKey().key.?, 0x0403, spki, 0x0807, delegated.max_valid_time_s + 1, null);
    try testing.expectError(error.DelegatedCredential, ck.check());
    try testing.expectError(error.ValidTooLong, ck.checkDelegated());
    ck.delegated_credential = try delegated.issue(&long, test_chain[0], testKey().key.?, 0x0403, spki, 0x0804, 60, null);
    try testing.expectError(error.DelegatedCredential, ck.check());
    try testing.expectError(error.UnsupportedAlgorithm, ck.checkDelegated());
    try testing.expect(!delegated.hasDelegationUsage(test_chain[0]));
}

test "review fixes: close() while a signature is awaited; offload with a delegated credential and verify" {
    // close() first: the signature that comes later is refused, nothing goes
    // out in the clear.
    var r: OffloadRun = undefined;
    try r.start(true);
    defer r.s.deinit();
    try r.s.close();
    const before = r.s.pendingOutput().len;
    var buf: [certverify.max_signature_len]u8 = undefined;
    const req = r.s.signatureRequest().?;
    try testing.expectError(error.Closed, r.s.provideSignature(try r.sign(req.message, &buf)));
    try testing.expectEqual(before, r.s.pendingOutput().len);
    try testing.expectEqual(State.failed, r.s.state);

    // An offloaded delegated credential: verified under the credential's key.
    var t: TestDc = undefined;
    try t.init();
    var ck = t.certifiedKey();
    ck.key = null;
    ck.offload = .{ .schemes = &.{0x0807} };
    try ck.check();
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .dc_schemes = &.{0x0807} });
    defer testing.allocator.free(rec);
    try testing.expect((try s.feed(rec)).event == .signature_needed);
    const dreq = s.signatureRequest().?;
    try testing.expectEqual(@as(u16, 0x0807), dreq.scheme);
    const sig = try certverify.signContent(.ed25519, .{ .ed25519 = &t.ed.secret_key }, dreq.message, null, &buf);
    try s.provideSignature(sig);
    try testing.expectEqual(State.client_finished, s.state);
}

test "review fixes: ECH — an inner offer refused when keys are set; a key with a short public key never panics" {
    const kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(3));
    var cbuf: [256]u8 = undefined;
    const config = try ech.makeConfig(&cbuf, 9, &kp.public_key, "public.example", 0);
    var prng = std.Random.DefaultPrng.init(1);
    const keys = [_]ech.Key{.{ .config = config, .private_key = &kp.secret_key }};
    const e: ech.Ech = .{ .keys = &keys };
    var cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .ech = &e };
    var r = try refuse(.{ .ech = &.{1} }, cfg);
    try testing.expectEqual(error.IllegalParameter, r.err);
    // A config whose public key is 31 octets (never `check`ed): an offer for
    // it is declined, not a panic.
    var short: [256]u8 = undefined;
    @memcpy(short[0..config.len], config);
    short[4 + 1 + 2 + 1] = 31; // the public key's length octet
    const bad = [_]ech.Key{.{ .config = short[0..config.len], .private_key = &kp.secret_key }};
    const e2: ech.Ech = .{ .keys = &bad };
    try testing.expectError(error.InvalidConfig, e2.check());
    cfg.ech = &e2;
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    const ebuf = try testing.allocator.alloc(u8, ech.bufferLen(e2.max_client_hello_len));
    defer testing.allocator.free(ebuf);
    var s: Server = .init(&cfg, &joiner, &out);
    s.setEchBuffer(ebuf);
    defer s.deinit();
    const offer = [_]u8{ 0, 0, 1, 0, 1, 9, 0, 32 } ++ @as([32]u8, @splat(9)) ++ [_]u8{ 0, 20 } ++ @as([20]u8, @splat(1));
    const rec = try buildRecord(testing.allocator, .{ .ech = &offer });
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    try testing.expect(!s.echAccepted());
    _ = &r;
}

test "obsolete groups in supported_groups alone are served (JDK 11 lists them)" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .groups = &.{ 0x001d, 0x0009, 0x0016, 0x0017 } });
    defer testing.allocator.free(rec);
    const r = try s.feed(rec);
    try testing.expect(r.event == .need_more);
    try testing.expectEqual(@as(?u16, 0x001d), s.negotiatedGroup());
}

test "refusals and their alerts" {
    // Not TLS 1.3.
    try expectRefusal(.{ .versions = null }, error.ProtocolVersion, .protocol_version);
    try expectRefusal(.{ .versions = &.{ 0x0303, 0x0302 } }, error.ProtocolVersion, .protocol_version);
    // SSL 3.0 or garbage as legacy_version, even beside 0x0304.
    try expectRefusal(.{ .legacy_version = 0x0300 }, error.ProtocolVersion, .protocol_version);
    try expectRefusal(.{ .legacy_version = 0x0002 }, error.ProtocolVersion, .protocol_version);
    // Nothing to sign with, nothing in common.
    try expectRefusal(.{ .sig_algs = null }, error.HandshakeFailure, .handshake_failure);
    try expectRefusal(.{ .sig_algs = &.{ 0x0807, 0x0804 } }, error.HandshakeFailure, .handshake_failure);
    try expectRefusal(.{ .suites = &.{ 0xc02f, 0x1304 } }, error.HandshakeFailure, .handshake_failure);
    try expectRefusal(.{ .groups = null }, error.MissingExtension, .missing_extension);
    // The version is checked before anything else the hello lacks.
    try expectRefusal(.{ .versions = null, .sig_algs = null, .groups = null }, error.ProtocolVersion, .protocol_version);
    try expectRefusal(.{ .groups = &.{ 0x0019, 0x0100 } }, error.HandshakeFailure, .handshake_failure);
    // A share for an obsolete group (RFC 8446 §4.2.7), even beside a good
    // one, at either end of each range; a share for a group the client
    // does not list.
    for ([_]u16{ 0x0001, 0x0016, 0x001a, 0x001c, 0xff01, 0xff02 }) |g| {
        try expectRefusal(.{ .groups = &.{ 0x001d, g }, .shares = &.{ .{ 0x001d, "" }, .{ g, &@as([32]u8, @splat(0xab)) } } }, error.IllegalParameter, .illegal_parameter);
    }
    try expectRefusal(.{ .groups = &.{0x0017}, .shares = &.{.{ 0x001d, "" }} }, error.IllegalParameter, .illegal_parameter);
    try expectRefusal(.{ .shares = null }, error.MissingExtension, .missing_extension);
    // Malformed or forbidden.
    try expectRefusal(.{ .shares = &.{ .{ 0x001d, "" }, .{ 0x001d, "" } } }, error.IllegalParameter, .illegal_parameter);
    try expectRefusal(.{ .shares = &.{.{ 0x001d, &@as([31]u8, @splat(9)) }} }, error.IllegalParameter, .illegal_parameter);
    try expectRefusal(.{ .shares = &.{.{ 0x001d, &@as([32]u8, @splat(0)) }} }, error.IllegalParameter, .illegal_parameter); // low-order point
    try expectRefusal(.{ .compression = &.{ 1, 0 } }, error.IllegalParameter, .illegal_parameter);
    try expectRefusal(.{ .compression = &.{1} }, error.IllegalParameter, .illegal_parameter);
    try expectRefusal(.{ .sni = "not a name" }, error.IllegalParameter, .illegal_parameter);
    try expectRefusal(.{ .psk_without_modes = true }, error.MissingExtension, .missing_extension);
}

test "ALPN: the server's first protocol the client offers; none in common is refused" {
    var prng = std.Random.DefaultPrng.init(1);
    var cfg: Config = .{
        .certificate = .{ .fixed = testKey() },
        .random = prng.random(),
        .alpn_protocols = &.{ "h2", "http/1.1" },
    };
    const r = try refuse(.{ .alpn = &.{ "spdy/3", "acme-tls/1" } }, cfg);
    try testing.expectEqual(error.NoApplicationProtocol, r.err);
    try testing.expectEqualSlices(u8, &.{ 2, 120 }, &r.alert.?);

    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .alpn = &.{ "http/1.1", "h2" } });
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    try testing.expectEqualStrings("h2", s.alpn.?);
    // A client without ALPN is served without it.
    cfg.alpn_protocols = &.{"h2"};
    var s2: Server = .init(&cfg, &joiner, &out);
    defer s2.deinit();
    const rec2 = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(rec2);
    _ = try s2.feed(rec2);
    try testing.expect(s2.alpn == null);
}

test "certificate selector: sees the SNI, null is access_denied" {
    var prng = std.Random.DefaultPrng.init(1);
    const Sel = struct {
        var seen: [64]u8 = undefined;
        var seen_len: usize = 0;
        fn select(_: ?*anyopaque, sni: ?[]const u8, _: *const hello.ClientHello) ?*const CertifiedKey {
            const n = sni orelse return null;
            @memcpy(seen[0..n.len], n);
            seen_len = n.len;
            return if (std.mem.eql(u8, n, "known.example")) testKey() else null;
        }
    };
    const cfg: Config = .{ .certificate = .{ .select = .{ .select = Sel.select } }, .random = prng.random() };
    const r = try refuse(.{ .sni = "unknown.example" }, cfg);
    try testing.expectEqual(error.AccessDenied, r.err);
    try testing.expectEqualSlices(u8, &.{ 2, 49 }, &r.alert.?);
    try testing.expectEqualStrings("unknown.example", Sel.seen[0..Sel.seen_len]);
    // An IP literal is no SNI.
    const r2 = try refuse(.{ .sni = "192.0.2.1" }, cfg);
    try testing.expectEqual(error.AccessDenied, r2.err);
}

test "firstUsableKey: the first key the client's schemes allow, else the first key" {
    const ed = try std.crypto.sign.Ed25519.SecretKey.fromBytes(certs.ed25519_secret);
    const ed_chain = [_][]const u8{&certs.ed25519_cert};
    const keys = [_]CertifiedKey{ testKey().*, .{ .chain = &ed_chain, .key = .{ .ed25519 = &ed } } };
    var random: [32]u8 = @splat(0);
    var ch: hello.ClientHello = .{ .legacy_version = 0x0303, .random = &random, .legacy_session_id = "", .cipher_suites_raw = &.{ 0x13, 0x01 }, .legacy_compression_methods = &.{0} };
    // The server's order decides when the client allows both.
    ch.signature_algorithms_raw = &.{ 0x08, 0x07, 0x04, 0x03 };
    try testing.expectEqual(&keys[0], firstUsableKey(&keys, &ch).?);
    ch.signature_algorithms_raw = &.{ 0x08, 0x07 };
    try testing.expectEqual(&keys[1], firstUsableKey(&keys, &ch).?);
    // Nothing usable, or no signature_algorithms: the first key (the
    // handshake then refuses as for one key).
    ch.signature_algorithms_raw = &.{ 0x08, 0x04 };
    try testing.expectEqual(&keys[0], firstUsableKey(&keys, &ch).?);
    ch.signature_algorithms_raw = null;
    try testing.expectEqual(&keys[0], firstUsableKey(&keys, &ch).?);
    try testing.expect(firstUsableKey(&.{}, &ch) == null);
}

test "CertifiedKey.check: chain, SCT list, leaf extensions; a selected key that fails it is internal_error" {
    const k = testKey();
    const leaf = k.chain[0];
    try k.check();
    var ck: CertifiedKey = k.*;
    ck.chain = &.{};
    try testing.expectError(error.ChainLength, ck.check());
    const many: [CertifiedKey.max_chain_len + 1][]const u8 = @splat(leaf);
    ck.chain = &many;
    try testing.expectError(error.ChainLength, ck.check());
    ck.chain = many[0..CertifiedKey.max_chain_len];
    try ck.check();
    ck.chain = &.{ leaf, "" };
    try testing.expectError(error.CertificateLength, ck.check());
    // Lengths only: `check` never reads the octets.
    // One entry: 1 + 3 + (3 + L + 2) = 2^24 - 1 at L = 2^24 - 10.
    const huge: [*]const u8 = leaf.ptr;
    ck.chain = &.{huge[0 .. (1 << 24) - 10]};
    try ck.check();
    ck.chain = &.{huge[0 .. (1 << 24) - 9]};
    try testing.expectError(error.ChainTooLong, ck.check());
    // The leaf's extensions count too.
    ck.chain = &.{huge[0 .. (1 << 24) - 10 - 9]};
    ck.sct_list = "\x00\x03\x00\x01x";
    try ck.check();
    ck.chain = &.{huge[0 .. (1 << 24) - 10 - 8]};
    try testing.expectError(error.ChainTooLong, ck.check());
    ck.sct_list = null;
    ck.chain = k.chain;
    // SignedCertificateTimestampList: BoGo's well-formed one, then broken.
    for ([_][]const u8{ "", "\x00\x06\x00\x04\x05\x06\x07\x08", "\x00\x03\x00\x01x" }) |l| {
        ck.sct_list = l;
        try ck.check();
    }
    for ([_][]const u8{ "\x00", "\x00\x00", "\x00\x02\x00\x00", "\x00\x03\x00\x02x", "\x00\x04\x00\x01xy", "\x00\x07\x00\x01x\x00", "\x00\x06\x00\x04\x05\x06\x07", "\x00\x09\x00\x01x" }) |l| {
        ck.sct_list = l;
        testing.expectError(error.InvalidSctList, ck.check()) catch |e| {
            std.debug.print("sct list {x}\n", .{l});
            return e;
        };
    }
    ck.sct_list = null;
    // OCSP staple + SCT list over the leaf's extensions<0..2^16-1>.
    const big = try testing.allocator.alloc(u8, 65535 - 8);
    defer testing.allocator.free(big);
    @memset(big, 0x30);
    ck.ocsp_response = big[0 .. 65535 - 8];
    try ck.check();
    ck.ocsp_response = big[0 .. 65535 - 8 - 9];
    ck.sct_list = "\x00\x03\x00\x01x";
    try ck.check();
    ck.ocsp_response = big[0 .. 65535 - 8 - 8];
    try testing.expectError(error.LeafExtensionsTooLong, ck.check());

    // A selector handing out such a key: refused at the handshake.
    var prng = std.Random.DefaultPrng.init(1);
    const Sel = struct {
        var key: CertifiedKey = undefined;
        fn select(_: ?*anyopaque, _: ?[]const u8, _: *const hello.ClientHello) ?*const CertifiedKey {
            return &key;
        }
    };
    Sel.key = k.*;
    Sel.key.sct_list = "\x00\x00";
    const cfg: Config = .{ .certificate = .{ .select = .{ .select = Sel.select } }, .random = prng.random() };
    const r = try refuse(.{}, cfg);
    try testing.expectEqual(error.InternalError, r.err);
    try testing.expectEqualSlices(u8, &.{ 2, 80 }, &r.alert.?);
}

test "first message not a ClientHello; a second ClientHello; a bad client Finished" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        var rec = [_]u8{ 22, 3, 3, 0, 8, 20, 0, 0, 4, 1, 2, 3, 4 };
        try testing.expectError(error.UnexpectedMessage, s.feed(&rec));
        try testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 10 }, s.pendingOutput());
        try testing.expectError(error.Closed, s.feed(&rec));
    }
    {
        // Two ClientHellos in one record: the second is data across the key
        // change.
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const one = try buildRecord(testing.allocator, .{});
        defer testing.allocator.free(one);
        var two: std.ArrayList(u8) = .empty;
        defer two.deinit(testing.allocator);
        try two.appendSlice(testing.allocator, one);
        try two.appendSlice(testing.allocator, one[5..]);
        std.mem.writeInt(u16, two.items[3..5], @intCast(two.items.len - 5), .big);
        try testing.expectError(error.UnexpectedMessage, s.feed(two.items));
    }
    {
        // A client Finished that does not verify: decrypt_error, sealed
        // under the server's key (so not readable here as plaintext).
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{});
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        const flight = s.pendingOutput().len;
        // Seal a wrong Finished under the client's handshake key.
        var tx: record.Protection = undefined;
        try tx.init(.aes_128_gcm_sha256, s.client_handshake_secret[0..32]);
        var buf: [128]u8 = undefined;
        const fin = [_]u8{ 20, 0, 0, 32 } ++ @as([32]u8, @splat(0xee));
        @memcpy(buf[5..][0..fin.len], &fin);
        const sealed = try tx.seal(&buf, fin.len, .handshake, 0);
        try testing.expectError(error.DecryptError, s.feed(sealed));
        // One more record went out: the protected alert.
        try testing.expectEqual(flight + 5 + 2 + 1 + 16, s.pendingOutput().len);
    }
    // A Finished one octet short or long: decrypt_error as well (BoGo).
    for ([_]usize{ 31, 33 }) |n| {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{});
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        var tx: record.Protection = undefined;
        try tx.init(.aes_128_gcm_sha256, s.client_handshake_secret[0..32]);
        var buf: [128]u8 = undefined;
        buf[5..9].* = .{ 20, 0, 0, @intCast(n) };
        @memset(buf[9..][0..n], 0xee);
        const sealed = try tx.seal(&buf, 4 + n, .handshake, 0);
        try testing.expectError(error.DecryptError, s.feed(sealed));
    }
}

test "application data is refused before the handshake completes" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    try testing.expectError(error.NotConnected, s.write("x"));
    try testing.expectEqual(@as(?record.CipherSuite, null), s.cipherSuite());
}

test "alertFor covers every error" {
    inline for (@typeInfo(Error).error_set.error_names.?) |name| {
        _ = alertFor(@field(anyerror, name));
    }
}

test "after a refusal every secret is wiped; the suite is unknown if it was not chosen" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .groups = &.{0x0100} });
    defer testing.allocator.free(rec);
    try testing.expectError(error.HandshakeFailure, s.feed(rec));
    try testing.expectEqual(@as(?record.CipherSuite, null), s.cipherSuite());

    // Refused after the keys exist: a bad Finished.
    var s2: Server = .init(&cfg, &joiner, &out);
    defer s2.deinit();
    const ok = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(ok);
    _ = try s2.feed(ok);
    var tx: record.Protection = undefined;
    try tx.init(.aes_128_gcm_sha256, s2.client_handshake_secret[0..32]);
    var buf: [128]u8 = undefined;
    const fin = [_]u8{ 20, 0, 0, 32 } ++ @as([32]u8, @splat(0xee));
    @memcpy(buf[5..][0..fin.len], &fin);
    try testing.expectError(error.DecryptError, s2.feed(try tx.seal(&buf, fin.len, .handshake, 0)));
    for ([_][]const u8{ &s2.handshake_secret, &s2.client_handshake_secret, &s2.master_secret, &s2.client_application_secret, &s2.server_application_secret, &s2.exporter_master_secret }) |sec|
        for (sec) |b| try testing.expectEqual(@as(u8, 0), b);
    try testing.expect(!s2.out.protected and !s2.inbound.protected);
    try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, s2.cipherSuite().?);
}

/// Feed `first` (which must get a HelloRetryRequest) and then `second` to a
/// fresh server; `between` goes between them. Returns the second feed's
/// outcome and the server's output.
const RetryOutcome = struct { err: ?Error, out: [4096]u8, out_len: usize };

fn retry(first: Hello, between: []const u8, second: Hello) !RetryOutcome {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const r1 = try buildRecord(testing.allocator, first);
    defer testing.allocator.free(r1);
    const r = try s.feed(r1);
    try testing.expect(r.event == .need_more);
    try testing.expectEqual(State.client_hello_retry, s.state);
    var stream: std.ArrayList(u8) = .empty;
    defer stream.deinit(testing.allocator);
    try stream.appendSlice(testing.allocator, between);
    const r2 = try buildRecord(testing.allocator, second);
    defer testing.allocator.free(r2);
    try stream.appendSlice(testing.allocator, r2);
    var res: RetryOutcome = .{ .err = null, .out = undefined, .out_len = 0 };
    if (s.feed(stream.items)) |f| {
        try testing.expect(f.event == .need_more);
        try testing.expectEqual(stream.items.len, f.consumed);
        try testing.expectEqual(State.client_finished, s.state);
        try testing.expect(s.usedHelloRetryRequest());
    } else |err| res.err = err;
    const p = s.pendingOutput();
    res.out_len = @min(p.len, res.out.len);
    @memcpy(res.out[0..res.out_len], p[0..res.out_len]);
    return res;
}

const p256_only: Hello = .{ .groups = &.{ 0x0017, 0x001d }, .shares = &.{.{ 0x0017, "" }} };
const x25519_share_first: Hello = .{ .groups = &.{ 0x0017, 0x001d }, .shares = &.{.{ 0x001d, "" }} };

/// Feed `h` to a server under `cfg`; the server, with its first flight
/// pending.
fn accept(s: *Server, cfg: *const Config, joiner: []u8, out: []u8, h: Hello) !void {
    s.* = .init(cfg, joiner, out);
    const rec = try buildRecord(testing.allocator, h);
    defer testing.allocator.free(rec);
    const r = try s.feed(rec);
    try testing.expect(r.event == .need_more);
}

test "server_order: the suite and the group in the server's order, else the client's" {
    const h: Hello = .{
        .suites = &.{ 0x1301, 0x1302 },
        .groups = &.{ 0x001d, 0x0017 },
        .shares = &.{ .{ 0x001d, "" }, .{ 0x0017, "" } },
    };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for ([_]bool{ false, true }) |server_order| {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{
            .certificate = .{ .fixed = testKey() },
            .cipher_suites = &.{ .aes_256_gcm_sha384, .aes_128_gcm_sha256 },
            .groups = &.{ 0x0017, 0x001d },
            .server_order = server_order,
            .random = prng.random(),
        };
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, h);
        defer s.deinit();
        try testing.expectEqual(if (server_order) record.CipherSuite.aes_256_gcm_sha384 else .aes_128_gcm_sha256, s.cipherSuite().?);
        try testing.expectEqual(@as(u16, if (server_order) 0x0017 else 0x001d), s.negotiatedGroup().?);
        try testing.expect(!s.usedHelloRetryRequest());
    }
    // An unknown suite the configuration enables is never chosen, even
    // first in the server's order and offered by the client.
    {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{
            .certificate = .{ .fixed = testKey() },
            .cipher_suites = &.{ @fromBackingInt(0x00ff), .aes_128_gcm_sha256 },
            .server_order = true,
            .random = prng.random(),
        };
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, .{ .suites = &.{ 0x00ff, 0x1301 } });
        defer s.deinit();
        try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, s.cipherSuite().?);
    }
    // The server's first group without a share is asked for.
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .groups = &.{ 0x0017, 0x001d }, .server_order = true, .random = prng.random() };
    var s: Server = undefined;
    try accept(&s, &cfg, &joiner, &out, .{ .groups = &.{ 0x001d, 0x0017 }, .shares = &.{.{ 0x001d, "" }} });
    defer s.deinit();
    try testing.expectEqual(State.client_hello_retry, s.state);
    try testing.expectEqual(@as(u16, 0x0017), s.group);
    try testing.expect(s.usedHelloRetryRequest());
}

test "prefer_hybrid: a hybrid the client sent a share for goes before the client's order, and never costs a HelloRetryRequest" {
    const x25519 = kex.x25519_group;
    const hybrid = kex.x25519_mlkem768_group;
    var prng = std.Random.DefaultPrng.init(1);
    var kp: kex.KeyPair = undefined;
    try kex.generate(hybrid, prng.random(), &kp);
    const hybrid_share = kp.public[0..kp.public_len];
    const all = [_]u16{ x25519, hybrid };
    const Case = struct { cfg: Config, h: Hello, group: u16, hrr: bool = false };
    const base: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var off = base;
    off.prefer_hybrid = false;
    var classical = base;
    classical.groups = &.{ x25519, kex.secp256r1_group };
    var ordered = base;
    ordered.groups = &all;
    ordered.server_order = true;
    const both: Hello = .{ .groups = &all, .shares = &.{ .{ x25519, "" }, .{ hybrid, hybrid_share } } };
    for ([_]Case{
        .{ .cfg = base, .h = both, .group = hybrid },
        .{ .cfg = off, .h = both, .group = x25519 },
        // Not enabled by the server.
        .{ .cfg = classical, .h = both, .group = x25519 },
        // The server's own order goes first.
        .{ .cfg = ordered, .h = both, .group = x25519 },
        // Listed without a share: not asked for.
        .{ .cfg = base, .h = .{ .groups = &all }, .group = x25519 },
        // The client's first group has no share, its hybrid has one.
        .{ .cfg = base, .h = .{ .groups = &all, .shares = &.{.{ hybrid, hybrid_share }} }, .group = hybrid },
        .{ .cfg = off, .h = .{ .groups = &all, .shares = &.{.{ hybrid, hybrid_share }} }, .group = x25519, .hrr = true },
    }) |c| {
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = undefined;
        try accept(&s, &c.cfg, &joiner, &out, c.h);
        defer s.deinit();
        try testing.expectEqual(c.group, s.group);
        try testing.expectEqual(c.hrr, s.usedHelloRetryRequest());
    }
    // A hybrid share for a group the client does not list is still refused.
    const r = try refuse(.{ .groups = &.{x25519}, .shares = &.{ .{ x25519, "" }, .{ hybrid, hybrid_share } } }, base);
    try testing.expectEqual(error.IllegalParameter, r.err);
}

test "prefer_p384: a P-384 share goes before X25519 and P-256, and never costs a HelloRetryRequest" {
    const x25519 = kex.x25519_group;
    const p256 = kex.secp256r1_group;
    const p384 = kex.secp384r1_group;
    const p521 = kex.secp521r1_group;
    const hybrid = kex.x25519_mlkem768_group;
    const mlkem = kex.mlkem768_group;
    var prng = std.Random.DefaultPrng.init(1);
    var kps: [4]kex.KeyPair = undefined;
    for (&kps, [_]u16{ p384, p521, hybrid, mlkem }) |*kp, g| try kex.generate(g, prng.random(), kp);
    const s384 = .{ p384, kps[0].public[0..kps[0].public_len] };
    const s521 = .{ p521, kps[1].public[0..kps[1].public_len] };
    const s_hybrid = .{ hybrid, kps[2].public[0..kps[2].public_len] };
    const s_mlkem = .{ mlkem, kps[3].public[0..kps[3].public_len] };

    const Case = struct { cfg: Config, h: Hello, group: u16, hrr: bool = false };
    const base: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var off = base;
    off.prefer_p384 = false;
    var without = base;
    without.groups = &.{ x25519, p256 };
    var ordered = base;
    ordered.groups = &.{ x25519, p384 };
    ordered.server_order = true;
    var every = base;
    every.groups = &supported_groups;
    var classical = base;
    classical.prefer_hybrid = false;
    const both: Hello = .{ .groups = &.{ x25519, p256, p384 }, .shares = &.{ .{ x25519, "" }, s384 } };
    for ([_]Case{
        .{ .cfg = base, .h = both, .group = p384 },
        .{ .cfg = base, .h = .{ .groups = &.{ p256, p384 }, .shares = &.{ .{ p256, "" }, s384 } }, .group = p384 },
        .{ .cfg = off, .h = both, .group = x25519 },
        // Not enabled by the server; the server's own order goes first.
        .{ .cfg = without, .h = both, .group = x25519 },
        .{ .cfg = ordered, .h = both, .group = x25519 },
        // Listed without a share: not asked for.
        .{ .cfg = base, .h = .{ .groups = &.{ x25519, p384 } }, .group = x25519 },
        // The client's first group has no share, P-384 has one.
        .{ .cfg = base, .h = .{ .groups = &.{ x25519, p384 }, .shares = &.{s384} }, .group = p384 },
        .{ .cfg = off, .h = .{ .groups = &.{ x25519, p384 }, .shares = &.{s384} }, .group = x25519, .hrr = true },
        // P-521 counts when the server enables it, which the defaults do not.
        .{ .cfg = every, .h = .{ .groups = &.{ x25519, p521 }, .shares = &.{ .{ x25519, "" }, s521 } }, .group = p521 },
        .{ .cfg = base, .h = .{ .groups = &.{ x25519, p521 }, .shares = &.{ .{ x25519, "" }, s521 } }, .group = x25519 },
        // Ahead of 256-bit curves only: not of a hybrid, nor of ML-KEM alone.
        .{ .cfg = base, .h = .{ .groups = &.{ x25519, p384, hybrid }, .shares = &.{ s384, s_hybrid } }, .group = hybrid },
        .{ .cfg = classical, .h = .{ .groups = &.{ hybrid, p384 }, .shares = &.{ s384, s_hybrid } }, .group = hybrid },
        .{ .cfg = every, .h = .{ .groups = &.{ mlkem, p384 }, .shares = &.{ s384, s_mlkem } }, .group = mlkem },
    }, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = undefined;
        try accept(&s, &c.cfg, &joiner, &out, c.h);
        defer s.deinit();
        try testing.expectEqual(c.group, s.group);
        try testing.expectEqual(c.hrr, s.usedHelloRetryRequest());
    }
    // A P-384 share for a group the client does not list is still refused.
    const r = try refuse(.{ .groups = &.{x25519}, .shares = &.{ .{ x25519, "" }, s384 } }, base);
    try testing.expectEqual(error.IllegalParameter, r.err);
}

test "server_order: no group in common is a handshake_failure, never a HelloRetryRequest" {
    // RFC 8446 §4.1.1 / §4.2.7: a HelloRetryRequest only names a group the
    // client lists; with none in common the server aborts, in either order.
    for ([_]bool{ false, true }) |server_order| {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{
            .certificate = .{ .fixed = testKey() },
            .groups = &.{ 0x0017, 0x0018 },
            .server_order = server_order,
            .random = prng.random(),
        };
        const r = try refuse(.{ .groups = &.{ 0x001d, 0x0100 }, .shares = &.{.{ 0x001d, "" }} }, cfg);
        try testing.expectEqual(error.HandshakeFailure, r.err);
        try testing.expectEqual(@as(u8, 40), r.alert.?[1]);
    }
}

test "server_suite_order: the suite in the server's order, the group in the client's, no HelloRetryRequest" {
    const h: Hello = .{
        .suites = &.{ 0x1301, 0x1302 },
        .groups = &.{ 0x001d, 0x0017 },
        .shares = &.{.{ 0x001d, "" }},
    };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for ([_]bool{ false, true }) |suite_order| {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{
            .certificate = .{ .fixed = testKey() },
            .cipher_suites = &.{ .aes_256_gcm_sha384, .aes_128_gcm_sha256 },
            .groups = &.{ 0x0017, 0x001d },
            .server_suite_order = suite_order,
            .random = prng.random(),
        };
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, h);
        defer s.deinit();
        try testing.expectEqual(if (suite_order) record.CipherSuite.aes_256_gcm_sha384 else .aes_128_gcm_sha256, s.cipherSuite().?);
        // The group follows the client either way: its first, with a share.
        try testing.expectEqual(@as(u16, 0x001d), s.negotiatedGroup().?);
        try testing.expect(!s.usedHelloRetryRequest());
    }
}

test "prioritize_chacha: ChaCha20 for a client that puts it first, the server's suite order for the others" {
    const Suite = record.CipherSuite;
    const aes_first: []const Suite = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 };
    const no_chacha: []const Suite = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384 };
    const Case = struct { offer: []const u16, enabled: []const Suite = aes_first, want: Suite };
    const cases = [_]Case{
        // The client's first suite decides, ChaCha20 or not.
        .{ .offer = &.{ 0x1303, 0x1302, 0x1301 }, .want = .chacha20_poly1305_sha256 },
        .{ .offer = &.{ 0x1302, 0x1303, 0x1301 }, .want = .aes_128_gcm_sha256 },
        .{ .offer = &.{ 0x1302, 0x1303 }, .want = .aes_256_gcm_sha384 },
        // GREASE and the signalling values say nothing about the client.
        .{ .offer = &.{ 0x3a3a, 0x00ff, 0x5600, 0x1303, 0x1301 }, .want = .chacha20_poly1305_sha256 },
        .{ .offer = &.{ 0x3a3a, 0x1301, 0x1303 }, .want = .aes_128_gcm_sha256 },
        .{ .offer = &.{ 0xfafa, 0x1302, 0x1303 }, .want = .aes_256_gcm_sha384 },
        // AEGIS (0x1307), AES-CCM (0x1304): AES hardware, served or not.
        .{ .offer = &.{ 0x1307, 0x1303, 0x1301 }, .want = .aes_128_gcm_sha256 },
        .{ .offer = &.{ 0x1304, 0x1303, 0x1301 }, .want = .aes_128_gcm_sha256 },
        // TLS 1.2's ChaCha20 suites first: the same client (RFC 7905).
        .{ .offer = &.{ 0xcca8, 0xc02f, 0x1301, 0x1303 }, .want = .chacha20_poly1305_sha256 },
        .{ .offer = &.{ 0xccae, 0x1301, 0x1303 }, .want = .chacha20_poly1305_sha256 },
        .{ .offer = &.{ 0xcca7, 0x1301, 0x1303 }, .want = .aes_128_gcm_sha256 },
        .{ .offer = &.{ 0xccaf, 0x1301, 0x1303 }, .want = .aes_128_gcm_sha256 },
        // No ChaCha20 for TLS 1.3 on one side: the server's order.
        .{ .offer = &.{ 0xcca8, 0x1302, 0x1301 }, .want = .aes_128_gcm_sha256 },
        .{ .offer = &.{ 0x1303, 0x1302, 0x1301 }, .enabled = no_chacha, .want = .aes_128_gcm_sha256 },
    };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for (cases, 0..) |c, i| for ([_]bool{ false, true }) |suite_order| {
        errdefer std.debug.print("case {d}\n", .{i});
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{
            .certificate = .{ .fixed = testKey() },
            .cipher_suites = c.enabled,
            .groups = &.{ 0x0017, 0x001d },
            .server_suite_order = suite_order,
            .prioritize_chacha = true,
            .random = prng.random(),
        };
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, .{ .suites = c.offer, .groups = &.{ 0x001d, 0x0017 }, .shares = &.{.{ 0x001d, "" }} });
        defer s.deinit();
        try testing.expectEqual(c.want, s.cipherSuite().?);
        // Only the suite: the group still follows the client.
        try testing.expectEqual(@as(u16, 0x001d), s.negotiatedGroup().?);
        try testing.expect(!s.usedHelloRetryRequest());
    };
    // Off (the default), `server_suite_order` does not look at the client,
    // and the client's order alone is the client's order.
    for ([_]struct { bool, Suite }{ .{ true, .aes_128_gcm_sha256 }, .{ false, .chacha20_poly1305_sha256 } }) |c| {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .cipher_suites = aes_first, .server_suite_order = c[0], .random = prng.random() };
        try testing.expect(!cfg.prioritize_chacha);
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, .{ .suites = &.{ 0x1303, 0x1301 } });
        defer s.deinit();
        try testing.expectEqual(c[1], s.cipherSuite().?);
    }
}

/// A `Ticketer` with one ticket, `id`: the state of a session under `suite`
/// (issued at time 0, age_add 0, no client certificate, SNI or ALPN).
const OneTicket = struct {
    const id = "one ticket";
    const nonce = "\x05";
    suite: record.CipherSuite,

    fn rms(comptime L: usize) [L]u8 {
        return @splat(0x6d);
    }

    fn seal(_: *const anyopaque, _: []const u8, _: [12]u8, _: []u8) ?[]u8 {
        return null;
    }

    fn open(ctx: *const anyopaque, blob: []const u8, _: i64, out: []u8) ?[]u8 {
        const t: *const OneTicket = @ptrCast(@alignCast(ctx));
        if (!std.mem.eql(u8, blob, id)) return null;
        return switch (t.suite) {
            .aes_256_gcm_sha384 => t.state(48, out),
            else => t.state(32, out),
        };
    }

    fn state(t: *const OneTicket, comptime L: usize, out: []u8) []u8 {
        const S = tlsresume.select.SessionState(L);
        const head = S.wireLen(nonce.len);
        const st: S = .{ .resumption_master_secret = rms(L), .ticket_nonce = nonce, .issued_at_ms = 0, .ticket_age_add = 0 };
        _ = st.serialize(out[0..head]) catch unreachable;
        var buf: [TicketFields.head_max + TicketFields.tail_len]u8 = undefined;
        const tail = (TicketFields{ .sni = null, .alpn = null, .peer = null, .suite = @backingInt(t.suite) }).writeAround(&buf, TicketFields.head_max);
        @memcpy(out[head..][0..tail.len], tail);
        return out[0 .. head + tail.len];
    }

    fn tickets(t: *const OneTicket) Tickets {
        return .{ .ticketer = .{ .ctx = t, .seal = seal, .open = open }, .clock = .{ .now_ms = NoTickets.now }, .count = 0 };
    }

    /// `rec` (a `buildRecord` hello offering `id` alone) with its binder,
    /// for a SHA-256 ticket, after the messages `before` hashed.
    fn bind(rec: []u8, before: std.crypto.hash.sha2.Sha256) void {
        const H = std.crypto.hash.sha2.Sha256;
        const Hkdf = std.crypto.kdf.hkdf.HkdfSha256;
        var h = before;
        h.update(rec[5 .. rec.len - 35]); // less the binders list: u16, u8, 32 octets
        // With std's HKDF-Expand-Label, not this module's.
        const expand = std.crypto.tls.hkdfExpandLabel;
        const psk = expand(Hkdf, rms(32), "resumption", nonce, 32);
        const early = Hkdf.extract(&@as([32]u8, @splat(0)), &psk);
        var empty: [32]u8 = undefined;
        H.hash("", &empty, .{});
        const key = expand(Hkdf, early, "res binder", &empty, 32);
        const fin = expand(Hkdf, key, "finished", "", 32);
        std.crypto.auth.hmac.sha2.HmacSha256.create(rec[rec.len - 32 ..][0..32], &h.finalResult(), &fin);
    }
};

test "prioritize_chacha: the HelloRetryRequest's suite holds for the second hello, and a ticket resumes only under it" {
    const cha: record.CipherSuite = .chacha20_poly1305_sha256;
    const Case = struct { offer: []const u16, ticket: record.CipherSuite, want: record.CipherSuite, resumed: bool };
    const cases = [_]Case{
        .{ .offer = &.{ 0x1303, 0x1302, 0x1301 }, .ticket = cha, .want = cha, .resumed = true },
        // The same client with AES back in front: the server's order again,
        // and the ChaCha20 ticket, though of the same hash, is left.
        .{ .offer = &.{ 0x1302, 0x1303, 0x1301 }, .ticket = cha, .want = .aes_128_gcm_sha256, .resumed = false },
        // Tickets of AES suites, of this hash and of the other, once
        // ChaCha20 is chosen: a full handshake, no binder checked.
        .{ .offer = &.{ 0x1303, 0x1302, 0x1301 }, .ticket = .aes_128_gcm_sha256, .want = cha, .resumed = false },
        .{ .offer = &.{ 0x1303, 0x1302, 0x1301 }, .ticket = .aes_256_gcm_sha384, .want = cha, .resumed = false },
    };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for (cases, 0..) |c, i| for ([_]bool{ false, true }) |hrr| {
        errdefer std.debug.print("case {d}, retry {}\n", .{ i, hrr });
        const one: OneTicket = .{ .suite = c.ticket };
        const tickets = one.tickets();
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{
            .certificate = .{ .fixed = testKey() },
            .cipher_suites = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, cha },
            .groups = &.{0x0017},
            .prioritize_chacha = true,
            .random = prng.random(),
            .tickets = &tickets,
        };
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        var h: Hello = .{ .suites = c.offer, .groups = &.{ 0x001d, 0x0017 }, .shares = &.{.{ 0x001d, "" }}, .psk_modes = &.{psk_dhe_ke}, .psk_ids = &.{OneTicket.id} };
        var th: std.crypto.hash.sha2.Sha256 = .init(.{});
        if (hrr) {
            const rec = try buildRecord(testing.allocator, h);
            defer testing.allocator.free(rec);
            OneTicket.bind(rec, th);
            try testing.expect((try s.feed(rec)).event == .need_more);
            try testing.expectEqual(State.client_hello_retry, s.state);
            try testing.expectEqual(c.want, s.suite);
            // RFC 8446 §4.4.1: message_hash, then the HelloRetryRequest —
            // the suite is the last octets before its compression method.
            const p = s.pendingOutput();
            const msg = p[5..][0..std.mem.readInt(u16, p[3..5], .big)];
            try testing.expectEqual(@backingInt(c.want), std.mem.readInt(u16, msg[4 + 2 + 32 + 1 ..][0..2], .big));
            var first: [32]u8 = undefined;
            std.crypto.hash.sha2.Sha256.hash(rec[5..], &first, .{});
            th.update(&.{ 254, 0, 0, 32 });
            th.update(&first);
            th.update(msg);
            s.discardOutput(p.len);
        }
        h.shares = &.{.{ 0x0017, "" }};
        const rec = try buildRecord(testing.allocator, h);
        defer testing.allocator.free(rec);
        OneTicket.bind(rec, th);
        try testing.expect((try s.feed(rec)).event == .need_more);
        try testing.expectEqual(State.client_finished, s.state);
        try testing.expectEqual(c.want, s.cipherSuite().?);
        try testing.expectEqual(c.resumed, s.isResumed());
        // The ServerHello's suite, with a HelloRetryRequest the one it named.
        const sh = s.pendingOutput();
        const at: usize = if (sh[0] == 20) 6 else 0; // the CCS after the HRR
        try testing.expectEqual(@backingInt(c.want), std.mem.readInt(u16, sh[at + 5 + 4 + 2 + 32 + 1 ..][0..2], .big));
    };
}

test "record_burn: Config reaches both directions' protections, default on" {
    const h: Hello = .{};
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for ([_]bool{ true, false }) |burn_on| {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .record_burn = burn_on, .random = prng.random() };
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, h);
        defer s.deinit();
        try testing.expect(s.out.protected and s.inbound.protected);
        try testing.expectEqual(burn_on, s.out.tx.burn_records);
        try testing.expectEqual(burn_on, s.inbound.rx.burn_records);
    }
    const dflt: Config = .{ .certificate = .{ .fixed = testKey() }, .random = undefined };
    try testing.expect(dflt.record_burn and !dflt.server_suite_order);
}

test "CertifiedKey.signature_schemes restricts and orders the key's schemes" {
    var prng = std.Random.DefaultPrng.init(1);
    var ck = testKey().*;
    // A scheme the key cannot make is skipped; the next one serves.
    ck.signature_schemes = &.{ 0x0804, 0x0403 };
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = undefined;
    try accept(&s, &cfg, &joiner, &out, .{ .sig_algs = &.{ 0x0804, 0x0403 } });
    s.deinit();
    // None left that the key can make, or none the client offers.
    for ([_][]const u16{ &.{0x0804}, &.{}, &.{ 0x0401, 0x0201 } }) |prefs| {
        ck.signature_schemes = prefs;
        const r = try refuse(.{ .sig_algs = &.{ 0x0403, 0x0804, 0x0401 } }, cfg);
        try testing.expectEqual(error.HandshakeFailure, r.err);
    }
    ck.signature_schemes = &.{0x0403};
    try testing.expectEqual(error.HandshakeFailure, (try refuse(.{ .sig_algs = &.{0x0503} }, cfg)).err);
}

test "max_fragment_len: no record of the first flight carries more; minOutputLen holds it" {
    var prng = std.Random.DefaultPrng.init(1);
    // A 64 KiB Certificate message (the server never parses its own
    // chain): over a hundred small fragments, far more overhead than the
    // worst-case slack elsewhere in `minOutputLen` (shares, ALPN) covers.
    const blob: [4096]u8 = @splat(0xab);
    const chain: [CertifiedKey.max_chain_len][]const u8 = @splat(&blob);
    var ck = testKey().*;
    ck.chain = &chain;
    var records: [3]usize = undefined;
    for ([_]u16{ outbound.min_fragment, 600, 1 }, &records) |frag, *n_records| {
        const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .max_fragment_len = frag, .random = prng.random() };
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        const out = try testing.allocator.alloc(u8, minOutputLen(&cfg, &ck));
        defer testing.allocator.free(out);
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, out, .{});
        defer s.deinit();
        const limit: usize = @max(frag, outbound.min_fragment); // clamped
        const p = s.pendingOutput();
        var at: usize = 0;
        var protected: usize = 0;
        while (at < p.len) {
            const h = record.parseHeader(p[at..][0..5]);
            // Protected records hold the inner type and the tag besides.
            const content = if (h.content_type == .application_data) h.length - 1 - record.tag_len else h.length;
            try testing.expect(content <= limit);
            if (h.content_type == .application_data) protected += 1;
            at += 5 + h.length;
        }
        try testing.expectEqual(p.len, at);
        // EncryptedExtensions, CertificateVerify, Finished and the
        // Certificate's fragments.
        try testing.expect(protected >= 3 + chain.len * blob.len / limit);
        n_records.* = protected;
    }
    // Below the floor is the floor.
    try testing.expectEqual(records[0], records[2]);
}

/// The first flight to the ClientHello record `rec` (AES-128-GCM-SHA256,
/// no HelloRetryRequest), opened: the protected handshake messages,
/// joined, in `msgs`; returns their length. The server's handshake key
/// comes from its handshake secret and the transcript through the
/// ServerHello.
fn openFirstFlight(s: *Server, rec: []u8, msgs: []u8) !usize {
    const r = try s.feed(rec);
    try testing.expect(r.event == .need_more);
    const p = s.pendingOutput();
    const sh_len = std.mem.readInt(u16, p[3..5], .big);
    var th: [32]u8 = undefined;
    var hash = Sha256.init(.{});
    hash.update(rec[5..]);
    hash.update(p[5..][0..sh_len]);
    hash.final(&th);
    var c_hs: [32]u8 = undefined;
    var s_hs: [32]u8 = undefined;
    ks.deriveHandshakeTrafficSecrets(S256.Hkdf, &c_hs, &s_hs, s.handshake_secret[0..32], &th);
    var rx: record.Protection = undefined;
    try rx.init(.aes_128_gcm_sha256, &s_hs);
    var buf: [32 * 1024]u8 = undefined;
    @memcpy(buf[0..p.len], p);
    var at: usize = 5 + sh_len + 6; // the ServerHello, the CCS
    var n: usize = 0;
    while (at < p.len) {
        const hd = record.parseHeader(buf[at..][0..5]);
        const o = try rx.open(buf[at..][0 .. 5 + hd.length]);
        try testing.expectEqual(record.ContentType.handshake, o.content_type);
        @memcpy(msgs[n..][0..o.content.len], o.content);
        n += o.content.len;
        at += 5 + hd.length;
    }
    return n;
}

/// The handshake message after EncryptedExtensions in a joined flight.
fn certificateMessageOf(msgs: []const u8) []const u8 {
    const ee_len = std.mem.readInt(u24, msgs[1..4], .big);
    const m = msgs[4 + ee_len ..];
    return m[0 .. 4 + std.mem.readInt(u24, m[1..4], .big)];
}

test "RFC 8879: a compressed certificate for the staples sent, first in the server's order; the transcript hashes it" {
    const gpa = testing.allocator;
    var ck = testKey().*;
    ck.ocsp_response = "\x30\x03\x0a\x01\x00";
    ck.sct_list = "\x00\x03\x00\x01x";
    // The server never decompresses: a marker octet before the body stands
    // in for a compressor.
    var bodies: [2][]u8 = undefined;
    var datas: [3][]u8 = undefined;
    var scratch: [4096]u8 = undefined;
    for ([_]bool{ false, true }, &bodies) |ocsp, *b| b.* = try gpa.dupe(u8, try ck.uncompressedCertificate(&scratch, .{ .ocsp = ocsp }));
    defer for (bodies) |b| gpa.free(b);
    for ([_]u8{ 'E', 'S', 'O' }, [_]usize{ 0, 0, 1 }, &datas) |mark, i, *d| d.* = try std.mem.concat(gpa, u8, &.{ &.{mark}, bodies[i] });
    defer for (datas) |d| gpa.free(d);
    const compressed = [_]CertifiedKey.CompressedCertificate{
        .{ .algorithm = 0xff02, .uncompressed_len = @intCast(bodies[0].len), .data = datas[0] },
        .{ .algorithm = 0xff01, .uncompressed_len = @intCast(bodies[0].len), .data = datas[1] },
        .{ .algorithm = 0xff01, .staples = .{ .ocsp = true }, .uncompressed_len = @intCast(bodies[1].len), .data = datas[2] },
    };
    ck.compressed_certificates = &compressed;
    try ck.check();

    const Case = struct { algs: ?[]const u16, ocsp: bool = false, sct: bool = false, want: ?u8 };
    const cases = [_]Case{
        .{ .algs = null, .want = null },
        .{ .algs = &.{0x0001}, .want = null }, // no common algorithm
        .{ .algs = &.{0xff01}, .want = 'S' },
        .{ .algs = &.{ 0xff01, 0xff02 }, .want = 'E' }, // the server's order
        .{ .algs = &.{0xff01}, .ocsp = true, .want = 'O' },
        .{ .algs = &.{0xff02}, .ocsp = true, .want = null }, // none with the staple
        .{ .algs = &.{ 0xff01, 0xff02 }, .sct = true, .want = null }, // nor with the SCTs
    };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var msgs: [32 * 1024]u8 = undefined;
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(gpa, .{ .compress_certificate = c.algs, .ocsp = c.ocsp, .sct = c.sct });
        defer gpa.free(rec);
        const n = try openFirstFlight(&s, rec, &msgs);
        const m = certificateMessageOf(msgs[0..n]);
        if (c.want) |mark| {
            const cc = for (&compressed) |*x| {
                if (x.data[0] == mark) break x;
            } else unreachable;
            var want: [4096]u8 = undefined;
            try testing.expectEqualSlices(u8, try messages.compressedCertificate(&want, cc.algorithm, cc.uncompressed_len, cc.data), m);
        } else {
            try testing.expectEqual(@as(u8, 11), m[0]);
            try testing.expectEqualSlices(u8, try ck.uncompressedCertificate(&scratch, .{ .ocsp = c.ocsp, .sct = c.sct }), m[4..]);
        }

        // The client's Finished over the transcript as sent.
        var t = Sha256.init(.{});
        const p = s.pendingOutput();
        t.update(rec[5..]);
        t.update(p[5..][0..std.mem.readInt(u16, p[3..5], .big)]);
        t.update(msgs[0..n]);
        var th: [32]u8 = undefined;
        t.final(&th);
        var fk: [32]u8 = undefined;
        ks.deriveFinishedKey(S256.Hkdf, 32, &fk, s.client_handshake_secret[0..32]);
        var fin: [5 + 36 + 1 + record.tag_len]u8 = undefined;
        fin[5..][0..4].* = .{ 20, 0, 0, 32 };
        tls13.keyschedule.computeFinishedVerifyData(S256.Hmac, fin[9..41], &fk, &th);
        var tx: record.Protection = undefined;
        try tx.init(.aes_128_gcm_sha256, s.client_handshake_secret[0..32]);
        const r = try s.feed(try tx.seal(&fin, 36, .handshake, 0));
        try testing.expect(r.event == .handshake_done);
    }
}

test "CertifiedKey.check: compressed certificates must match the message they stand for" {
    var ck = testKey().*;
    var scratch: [4096]u8 = undefined;
    const body = try ck.uncompressedCertificate(&scratch, .{});
    const len: u24 = @intCast(body.len);
    ck.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = len, .data = "x" }};
    try ck.check();
    ck.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = len, .data = "" }};
    try testing.expectError(error.CompressedLength, ck.check());
    ck.compressed_certificates = &.{.{ .algorithm = 0, .uncompressed_len = len, .data = "x" }};
    try testing.expectError(error.CompressedLength, ck.check());
    // The message's own u24 length holds the algorithm and two lengths too
    // (lengths only: `check` never reads the octets).
    const huge: [*]const u8 = ck.chain[0].ptr;
    ck.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = len, .data = huge[0 .. (1 << 24) - 1 - 8] }};
    try ck.check();
    ck.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = len, .data = huge[0 .. (1 << 24) - 8] }};
    try testing.expectError(error.CompressedLength, ck.check());
    ck.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = len + 1, .data = "x" }};
    try testing.expectError(error.CompressedStale, ck.check());
    // A staple the key does not hold, then one it holds (the length
    // follows it).
    ck.compressed_certificates = &.{.{ .algorithm = 1, .staples = .{ .sct = true }, .uncompressed_len = len, .data = "x" }};
    try testing.expectError(error.CompressedStale, ck.check());
    try testing.expectError(error.InvalidStaples, ck.uncompressedCertificate(&scratch, .{ .sct = true }));
    ck.sct_list = "\x00\x03\x00\x01x";
    try testing.expectError(error.CompressedStale, ck.check());
    ck.compressed_certificates = &.{.{ .algorithm = 1, .staples = .{ .sct = true }, .uncompressed_len = len + 4 + 5, .data = "x" }};
    try ck.check();
    try testing.expectEqual(@as(usize, len + 4 + 5), (try ck.uncompressedCertificate(&scratch, .{ .sct = true })).len);
    try testing.expectError(error.BufferTooSmall, ck.uncompressedCertificate(scratch[0..8], .{}));
}

test "CertifiedKey.certificateDigest is the hash of the message, and catches a same-length staple" {
    // Two certificates, so the entries after the leaf (no staples) count too.
    const chain = [_][]const u8{ &certs.p256_cert, &certs.p256_cert };
    var ck = testKey().*;
    ck.chain = &chain;
    ck.ocsp_response = "\x30\x03\x0a\x01\x00";
    ck.sct_list = "\x00\x03\x00\x01x";
    var scratch: [8192]u8 = undefined;
    for ([_]CertifiedKey.Staples{ .{}, .{ .ocsp = true }, .{ .sct = true }, .{ .ocsp = true, .sct = true } }) |st| {
        var want: [32]u8 = undefined;
        Sha256.hash(try ck.uncompressedCertificate(&scratch, st), &want, .{});
        try testing.expectEqualSlices(u8, &want, &ck.certificateDigest(st).?);
    }
    try testing.expectEqual(null, (CertifiedKey{ .chain = &chain, .key = ck.key }).certificateDigest(.{ .ocsp = true }));

    const st: CertifiedKey.Staples = .{ .ocsp = true };
    const len: u24 = @intCast((try ck.uncompressedCertificate(&scratch, st)).len);
    ck.compressed_certificates = &.{.{ .algorithm = 1, .staples = st, .uncompressed_len = len, .digest = ck.certificateDigest(st).?, .data = "x" }};
    try ck.check();
    // A refreshed staple of the same length: the length cannot tell, the
    // digest can.
    ck.ocsp_response = "\x30\x03\x0a\x01\x01";
    try testing.expectError(error.CompressedStale, ck.check());
    ck.compressed_certificates = &.{.{ .algorithm = 1, .staples = st, .uncompressed_len = len, .data = "x" }};
    try ck.check(); // without a digest, as before
}

test "minOutputLen holds a compressed certificate longer than the chain" {
    var ck = testKey().*;
    const big: [8000]u8 = @splat(0xcd);
    var scratch: [4096]u8 = undefined;
    const len: u24 = @intCast((try ck.uncompressedCertificate(&scratch, .{})).len);
    ck.compressed_certificates = &.{.{ .algorithm = 2, .uncompressed_len = len, .data = &big }};
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    const out = try testing.allocator.alloc(u8, minOutputLen(&cfg, &ck));
    defer testing.allocator.free(out);
    var s: Server = undefined;
    try accept(&s, &cfg, &joiner, out, .{ .compress_certificate = &.{2} });
    defer s.deinit();
}

test "HelloRetryRequest: for the first common group, then one first flight without a second CCS" {
    const r = try retry(x25519_share_first, "", p256_only);
    try testing.expect(r.err == null);
    const p = r.out[0..r.out_len];
    // HRR: a ServerHello with the special random, selected_group P-256.
    try testing.expectEqual(@as(u8, 22), p[0]);
    try testing.expectEqual(@as(u8, 2), p[5]);
    try testing.expectEqualSlices(u8, &messages.hello_retry_request_random, p[11..43]);
    const hrr_len = std.mem.readInt(u16, p[3..5], .big);
    const hrr = p[5..][0..hrr_len];
    try testing.expect(std.mem.indexOf(u8, hrr, &.{ 0, 51, 0, 2, 0, 0x17 }) != null);
    // The CCS, the real ServerHello, then protected records only.
    var at: usize = 5 + hrr_len;
    try testing.expectEqualSlices(u8, &.{ 20, 3, 3, 0, 1, 1 }, p[at..][0..6]);
    at += 6;
    try testing.expectEqual(@as(u8, 22), p[at]);
    try testing.expect(!std.mem.eql(u8, p[at + 11 ..][0..32], &messages.hello_retry_request_random));
    at += 5 + std.mem.readInt(u16, p[at + 3 ..][0..2], .big);
    try testing.expectEqual(@as(u8, 23), p[at]);
}

test "HelloRetryRequest: early data of the first hello is skipped, plaintext and within the budget" {
    var first = x25519_share_first;
    first.early_data = true;
    const early = [_]u8{ 23, 3, 3, 0, 4, 1, 2, 3, 4 };
    const r = try retry(first, &(early ++ early), p256_only);
    try testing.expect(r.err == null);
}

test "HelloRetryRequest: second-hello refusals (rustls)" {
    const Case = struct { second: Hello, err: Error };
    var early = p256_only;
    early.early_data = true;
    var sni = p256_only;
    sni.sni = "other.example";
    var sha384 = p256_only;
    sha384.suites = &.{0x1302};
    const cases = [_]Case{
        // Still no share for the group asked for.
        .{ .second = x25519_share_first, .err = error.IllegalParameter },
        .{ .second = early, .err = error.IllegalParameter },
        .{ .second = sni, .err = error.IllegalParameter },
        // The transcript hash would change.
        .{ .second = sha384, .err = error.IllegalParameter },
    };
    for (cases) |c| {
        const r = try retry(x25519_share_first, "", c.second);
        try testing.expectEqual(c.err, r.err.?);
        // The alert goes out in the clear (no keys yet).
        try testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, @backingInt(alertFor(c.err).?) }, r.out[r.out_len - 7 .. r.out_len]);
    }
    // The suite and group the HelloRetryRequest named are kept, even where
    // rustls would re-choose: another suite with the same hash, or a share
    // for the client's new first group.
    var chacha = p256_only;
    chacha.suites = &.{0x1303};
    try testing.expectEqual(error.IllegalParameter, (try retry(x25519_share_first, "", chacha)).err.?);
    var regrouped = x25519_share_first;
    regrouped.groups = &.{ 0x001d, 0x0017 };
    try testing.expectEqual(error.IllegalParameter, (try retry(x25519_share_first, "", regrouped)).err.?);
    // A share for a hybrid the client lists, not for the group asked for:
    // `prefer_hybrid` looks at the shares, the second hello must not.
    var prng = std.Random.DefaultPrng.init(1);
    var kp: kex.KeyPair = undefined;
    try kex.generate(kex.x25519_mlkem768_group, prng.random(), &kp);
    const listed: []const u16 = &.{ kex.x25519_group, kex.x25519_mlkem768_group };
    const unshared: Hello = .{ .groups = listed, .shares = &.{} };
    const other: Hello = .{ .groups = listed, .shares = &.{.{ kex.x25519_mlkem768_group, kp.public[0..kp.public_len] }} };
    try testing.expectEqual(error.IllegalParameter, (try retry(unshared, "", other)).err.?);
    // Reordered suites: not the same hello (RFC 8446 §4.1.2, Go).
    var reordered = p256_only;
    reordered.suites = &.{ 0x1303, 0x1301 };
    var first_two = x25519_share_first;
    first_two.suites = &.{ 0x1301, 0x1303 };
    try testing.expectEqual(error.IllegalParameter, (try retry(first_two, "", reordered)).err.?);
    // Kept in the same order: the ServerHello says the HRR's 0x1301.
    var kept = p256_only;
    kept.suites = first_two.suites;
    const r = try retry(first_two, "", kept);
    try testing.expect(r.err == null);
    const sh = 5 + std.mem.readInt(u16, r.out[3..5], .big) + 6;
    try testing.expectEqualSlices(u8, &.{ 0x13, 0x01 }, r.out[sh + 5 + 4 + 2 + 32 + 1 ..][0..2]);
}

test "HelloRetryRequest: the second hello is the first but for RFC 8446 §4.1.2's changes (tlsfuzzer shuffled extensions, Go)" {
    // Allowed: another share, early_data removed, padding changed.
    var first = x25519_share_first;
    first.early_data = true;
    first.pad_to = 512;
    first.alpn = &.{ "h2", "http/1.1" };
    var second = p256_only;
    second.pad_to = 600;
    second.alpn = first.alpn;
    try testing.expect((try retry(first, "", second)).err == null);
    second.pad_to = 0;
    try testing.expect((try retry(first, "", second)).err == null);

    const Case = struct { []const u8, Hello };
    var alpn = second;
    alpn.alpn = &.{ "http/1.1", "h2" };
    var no_alpn = second;
    no_alpn.alpn = null;
    var sid = second;
    sid.session_id = &(@as([32]u8, @splat(7)));
    var version = second;
    version.legacy_version = 0x0301;
    var extra = second;
    extra.extra = &.{.{ 0x1234, "x" }};
    var ocsp = second;
    ocsp.ocsp = true;
    var sigs = second;
    sigs.sig_algs = &.{ 0x0403, 0x0804 };
    // The same extensions in another order (`extra` puts them last).
    var shuffled = second;
    shuffled.versions = null;
    shuffled.extra = &.{.{ 43, &.{ 2, 3, 4 } }};
    const cases = [_]Case{
        .{ "ALPN reordered", alpn },
        .{ "ALPN dropped", no_alpn },
        .{ "legacy_session_id changed", sid },
        .{ "legacy_version changed", version },
        .{ "an extension added", extra },
        .{ "status_request added", ocsp },
        .{ "signature_algorithms changed", sigs },
        .{ "supported_versions moved", shuffled },
    };
    for (cases) |c| {
        const r = try retry(first, "", c[1]);
        if (r.err == null or r.err.? != error.IllegalParameter) {
            std.debug.print("case: {s}\n", .{c[0]});
            return error.TestUnexpectedResult;
        }
    }
}

test "RFC 8449: protected records within the client's record_size_limit; the second hello must repeat it" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    for ([_]u16{ 64, 100, 16385, 0xffff }) |limit| {
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        const out = try testing.allocator.alloc(u8, minOutputLen(&cfg, testKey()));
        defer testing.allocator.free(out);
        var s: Server = .init(&cfg, &joiner, out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .record_size_limit = limit, .sni = "example.com" });
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        try testing.expectEqual(@as(?u16, limit), s.peerRecordSizeLimit());
        // ServerHello and CCS in the clear, as they are; then sealed
        // records of at most `limit` octets of TLSInnerPlaintext.
        const p = s.pendingOutput();
        var at: usize = 5 + std.mem.readInt(u16, p[3..5], .big) + 6;
        var records: usize = 0;
        while (at < p.len) : (records += 1) {
            const n = std.mem.readInt(u16, p[at + 3 ..][0..2], .big);
            try testing.expectEqual(@as(u8, 23), p[at]);
            try testing.expect(n - record.tag_len <= @min(limit, 16385));
            at += 5 + n;
        }
        try testing.expectEqual(p.len, at);
        if (limit == 64) try testing.expect(records > 4);
    }
    // A HelloRetryRequest: the second hello must carry the same limit.
    var a = p256_only;
    a.record_size_limit = 1000;
    var b = a;
    b.record_size_limit = 999;
    var first = x25519_share_first;
    first.record_size_limit = 1000;
    try testing.expectEqual(error.IllegalParameter, (try retry(first, "", b)).err.?);
    try testing.expectEqual(error.IllegalParameter, (try retry(first, "", p256_only)).err.?);
    try testing.expectEqual(error.IllegalParameter, (try retry(x25519_share_first, "", a)).err.?);
    try testing.expect((try retry(first, "", a)).err == null);
}

test "minOutputLen holds a HelloRetryRequest and the first flight undrained" {
    var prng = std.Random.DefaultPrng.init(1);
    const ck = testKey();
    const cfg: Config = .{ .certificate = .{ .fixed = ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    const out = try testing.allocator.alloc(u8, minOutputLen(&cfg, ck));
    defer testing.allocator.free(out);
    var s: Server = .init(&cfg, &joiner, out);
    defer s.deinit();
    const r1 = try buildRecord(testing.allocator, x25519_share_first);
    defer testing.allocator.free(r1);
    _ = try s.feed(r1);
    const r2 = try buildRecord(testing.allocator, p256_only);
    defer testing.allocator.free(r2);
    _ = try s.feed(r2);
    try testing.expectEqual(State.client_finished, s.state);
}

test "HelloRetryRequest: a first hello sharing its record with the next message is unexpected" {
    var first = x25519_share_first;
    first.trailing = &.{ 1, 0, 0 };
    try expectRefusal(first, error.UnexpectedMessage, .unexpected_message);
}

/// A server past the client's Finished, built white-box (the Finished comes
/// from the server's own secrets), with the client's side of the
/// application keys: `tx` seals what the client sends, `rx` opens what the
/// server sends, each following the KeyUpdates.
const Peer = struct {
    prng: std.Random.DefaultPrng,
    cfg: Config,
    joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8,
    out: [32 * 1024]u8,
    in: [record.max_record_len]u8,
    s: Server,
    tx: record.Protection,
    rx: record.Protection,
    tx_secret: [32]u8,
    rx_secret: [32]u8,

    fn create() !*Peer {
        const p = try testing.allocator.create(Peer);
        errdefer testing.allocator.destroy(p);
        p.prng = .init(1);
        p.cfg = .{ .certificate = .{ .fixed = testKey() }, .random = p.prng.random() };
        p.s = .init(&p.cfg, &p.joiner, &p.out);
        const rec = try buildRecord(testing.allocator, .{});
        defer testing.allocator.free(rec);
        _ = try p.s.feed(rec);
        const th = p.s.transcript.sha256.currentHash();
        var fk: [32]u8 = undefined;
        ks.deriveFinishedKey(S256.Hkdf, 32, &fk, p.s.client_handshake_secret[0..32]);
        var fin: [36]u8 = undefined;
        fin[0..4].* = .{ 20, 0, 0, 32 };
        tls13.keyschedule.computeFinishedVerifyData(S256.Hmac, fin[4..36], &fk, &th);
        var hs: record.Protection = undefined;
        try hs.init(.aes_128_gcm_sha256, p.s.client_handshake_secret[0..32]);
        @memcpy(p.in[5..][0..fin.len], &fin);
        const r = try p.s.feed(try hs.seal(&p.in, fin.len, .handshake, 0));
        try testing.expect(r.event == .handshake_done);
        p.tx_secret = p.s.client_application_secret[0..32].*;
        p.rx_secret = p.s.server_application_secret[0..32].*;
        try p.tx.init(.aes_128_gcm_sha256, &p.tx_secret);
        try p.rx.init(.aes_128_gcm_sha256, &p.rx_secret);
        // The first flight went out under the handshake keys.
        p.s.discardOutput(p.s.pendingOutput().len);
        return p;
    }

    fn destroy(p: *Peer) void {
        p.s.deinit();
        testing.allocator.destroy(p);
    }

    /// Seal `content` as one client record and feed it.
    fn send(p: *Peer, ct: record.ContentType, content: []const u8) Error!Result {
        @memcpy(p.in[5..][0..content.len], content);
        const sealed = p.tx.seal(&p.in, content.len, ct, 0) catch unreachable;
        return p.s.feed(sealed);
    }

    /// The client turns its key over after sending this record.
    fn sendKeyUpdate(p: *Peer, request: u8) Error!Result {
        const r = p.send(.handshake, &.{ 24, 0, 0, 1, request });
        ks.nextApplicationTrafficSecret(S256.Hkdf, &p.tx_secret, &p.tx_secret);
        p.tx.init(.aes_128_gcm_sha256, &p.tx_secret) catch unreachable;
        return r;
    }

    const Drained = struct {
        /// The request octet of each KeyUpdate, in order.
        updates: [8]u8 = undefined,
        n_updates: usize = 0,
        app: [256]u8 = undefined,
        app_len: usize = 0,
        alerts: usize = 0,
    };

    /// Open everything the server queued, following its KeyUpdates.
    fn drain(p: *Peer) !Drained {
        var d: Drained = .{};
        var buf: [32 * 1024]u8 = undefined;
        const pending = p.s.pendingOutput();
        @memcpy(buf[0..pending.len], pending);
        p.s.discardOutput(pending.len);
        var at: usize = 0;
        while (at < pending.len) {
            const h = record.parseHeader(buf[at..][0..5]);
            const o = try p.rx.open(buf[at..][0 .. 5 + h.length]);
            at += 5 + h.length;
            switch (o.content_type) {
                .handshake => {
                    try testing.expectEqualSlices(u8, &.{ 24, 0, 0, 1 }, o.content[0..4]);
                    try testing.expectEqual(@as(usize, 5), o.content.len);
                    d.updates[d.n_updates] = o.content[4];
                    d.n_updates += 1;
                    ks.nextApplicationTrafficSecret(S256.Hkdf, &p.rx_secret, &p.rx_secret);
                    try p.rx.init(.aes_128_gcm_sha256, &p.rx_secret);
                },
                .application_data => {
                    const n = @min(o.content.len, d.app.len - d.app_len);
                    @memcpy(d.app[d.app_len..][0..n], o.content[0..n]);
                    d.app_len += n;
                },
                .alert => d.alerts += 1,
                else => return error.UnexpectedRecord,
            }
        }
        return d;
    }
};

test "KeyUpdate from the client: update_not_requested turns only the receive key" {
    const p = try Peer.create();
    defer p.destroy();
    for (0..3) |_| {
        try testing.expect((try p.sendKeyUpdate(0)).event == .need_more);
        const r = try p.send(.application_data, "ping");
        try testing.expectEqualStrings("ping", r.event.app_data);
    }
    // Nothing went back; the server still sends under its first key.
    try testing.expectEqual(@as(usize, 0), p.s.pendingOutput().len);
    _ = try p.s.write("pong");
    const d = try p.drain();
    try testing.expectEqual(@as(usize, 0), d.n_updates);
    try testing.expectEqualStrings("pong", d.app[0..d.app_len]);
}

test "deinit wipes the output a handshake and records wrote, and an open slot's data, committed or not" {
    for ([_]?usize{ null, 10 }) |abandon| {
        const p = try Peer.create();
        defer testing.allocator.destroy(p);
        // Past the mark nothing was written (the buffer started undefined).
        @memset(p.out[p.s.out.dirty..], 0);
        _ = try p.s.write("sealed");
        const slot = try p.s.writeSlot();
        @memset(slot[0..100], 0xee);
        const flight = p.s.out.dirty;
        if (abandon) |n| p.s.abandonWrite(n);
        // Abandoned after 10 octets: the 90 past them count as never written.
        const end = @intFromPtr(slot.ptr) - @intFromPtr(&p.out) + (abandon orelse 100);
        if (abandon != null) try testing.expectEqual(@max(flight, end), p.s.out.dirty);
        p.s.deinit();
        for (p.out[0..end]) |x| try testing.expectEqual(@as(u8, 0), x);
    }
}

test "KeyUpdate from the client: update_requested is answered once, before the next record" {
    const p = try Peer.create();
    defer p.destroy();
    _ = try p.sendKeyUpdate(1);
    // The reply is queued at once: sealed under the old key.
    try testing.expect(p.s.pendingOutput().len != 0);
    try testing.expect(p.s.tx_update == null);
    _ = try p.s.write("a");
    var d = try p.drain();
    try testing.expectEqual(@as(usize, 1), d.n_updates);
    try testing.expectEqual(@as(u8, 0), d.updates[0]);
    try testing.expectEqualStrings("a", d.app[0..d.app_len]);

    // Several requests before the reply can go out (the output is full):
    // one reply.
    // Whole records while one fits, then single octets to the brim.
    while (p.s.out.slot().len > 64) _ = p.s.write(&@as([1024]u8, @splat('x'))) catch break;
    while (p.s.out.slot().len > 0) _ = p.s.write("y") catch break;
    for (0..3) |_| _ = try p.sendKeyUpdate(1);
    try testing.expectEqual(KeyUpdateRequest.update_not_requested, p.s.tx_update.?);
    try testing.expectError(error.OutputFull, p.s.write("z"));
    _ = try p.drain();
    _ = try p.s.write("z");
    d = try p.drain();
    try testing.expectEqual(@as(usize, 1), d.n_updates);
    try testing.expectEqualStrings("z", d.app[0..d.app_len]);
    // The client's data still opens under its third next key.
    try testing.expectEqualStrings("q", (try p.send(.application_data, "q")).event.app_data);
}

test "KeyUpdate from the client: a due reply also goes out from feed once there is room" {
    const p = try Peer.create();
    defer p.destroy();
    // Whole records while one fits, then single octets to the brim.
    while (p.s.out.slot().len > 64) _ = p.s.write(&@as([1024]u8, @splat('x'))) catch break;
    while (p.s.out.slot().len > 0) _ = p.s.write("y") catch break;
    _ = try p.sendKeyUpdate(1);
    try testing.expect(p.s.tx_update != null);
    _ = try p.drain();
    var empty: [0]u8 = .{};
    _ = try p.s.feed(&empty);
    try testing.expect(p.s.tx_update == null);
    try testing.expectEqual(@as(usize, 1), (try p.drain()).n_updates);
}

test "extractSecrets: the record keys and sequence numbers a kTLS socket continues with" {
    const p = try Peer.create();
    defer p.destroy();
    var x: Server.ExtractedSecrets = undefined;
    try testing.expectError(error.SecretExtractionDisabled, p.s.extractSecrets(&x));
    p.cfg.enable_secret_extraction = true;
    // Traffic both ways, a client KeyUpdate: neither sequence is 0, the
    // receive key is the second one.
    _ = try p.send(.application_data, "a");
    _ = try p.sendKeyUpdate(0);
    _ = try p.send(.application_data, "b");
    try testing.expectEqual(@as(usize, 1), try p.s.write("c"));
    try testing.expectError(error.NotQuiescent, p.s.extractSecrets(&x));
    {
        const sent = p.s.pendingOutput();
        @memcpy(p.in[0..sent.len], sent);
        try testing.expectEqualStrings("c", (try p.rx.open(p.in[0..sent.len])).content);
        p.s.discardOutput(sent.len);
    }
    // A send key at its record limit is not handed over: KeyUpdate first.
    {
        const seq = p.s.out.tx.seq;
        p.s.out.tx.seq = max_records_per_key;
        try testing.expectError(error.NotQuiescent, p.s.extractSecrets(&x));
        p.s.out.tx.seq = seq;
    }
    try p.s.extractSecrets(&x);
    defer x.wipe();
    try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, x.suite);
    try testing.expectEqual(@as(u8, 16), x.tx.key_len);
    try testing.expectEqual(@as(u64, 1), x.tx.seq);
    try testing.expectEqual(@as(u64, 1), x.rx.seq);
    // The server's side, continued outside: its next record opens at the
    // client; the client's next record opens under the extracted key.
    var tx: record.Protection = undefined;
    try tx.initKeyIv(x.suite, x.tx.key[0..x.tx.key_len], &x.tx.iv);
    tx.seq = x.tx.seq;
    var buf: [64]u8 = undefined;
    @memcpy(buf[5..][0..1], "d");
    const r1 = try tx.seal(&buf, 1, .application_data, 0);
    try testing.expectEqualStrings("d", (try p.rx.open(r1)).content);
    var rx: record.Protection = undefined;
    try rx.initKeyIv(x.suite, x.rx.key[0..x.rx.key_len], &x.rx.iv);
    rx.seq = x.rx.seq;
    @memcpy(p.in[5..][0..1], "e");
    const r2 = try p.tx.seal(&p.in, 1, .application_data, 0);
    try testing.expectEqualStrings("e", (try rx.open(r2)).content);
    // The server is done with: every secret gone, nothing more works.
    try testing.expect(!p.s.isConnected());
    try testing.expectError(error.Closed, p.s.write("f"));
    try testing.expect(std.mem.allEqual(u8, &p.s.server_application_secret, 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.client_application_secret, 0));
    try testing.expectError(error.NotConnected, p.s.extractSecrets(&x));
}

test "KeyUpdate refusals: request octet, length, alignment, too many" {
    {
        const p = try Peer.create();
        defer p.destroy();
        try testing.expectError(error.IllegalParameter, p.sendKeyUpdate(2));
    }
    for ([_][]const u8{ &.{ 24, 0, 0, 2, 0, 0 }, &.{ 24, 0, 0, 0 } }) |msg| {
        const p = try Peer.create();
        defer p.destroy();
        try testing.expectError(error.DecodeError, p.send(.handshake, msg));
    }
    {
        // A KeyUpdate must end its record: the next message's start would
        // be read under the new key (RFC 8446 §5.1).
        const p = try Peer.create();
        defer p.destroy();
        try testing.expectError(error.UnexpectedMessage, p.send(.handshake, &.{ 24, 0, 0, 1, 0, 24, 0 }));
        // Each alert went out sealed (under the key in force).
        try testing.expectEqual(@as(usize, 1), (try p.drain()).alerts);
    }
    {
        // max_key_updates in a row are fine; one more is not.
        const p = try Peer.create();
        defer p.destroy();
        for (0..max_key_updates) |_| _ = try p.sendKeyUpdate(0);
        try testing.expectEqualStrings("x", (try p.send(.application_data, "x")).event.app_data);
        // Application data resets the count.
        for (0..max_key_updates) |_| _ = try p.sendKeyUpdate(0);
        try testing.expectError(error.TooManyKeyUpdates, p.sendKeyUpdate(0));
        const d = try p.drain();
        try testing.expectEqual(@as(usize, 1), d.alerts);
    }
    {
        // An empty application_data record does not reset it: KeyUpdates
        // interleaved with empty records still hit the cap.
        const p = try Peer.create();
        defer p.destroy();
        for (0..max_key_updates) |_| _ = try p.sendKeyUpdate(0);
        try testing.expectEqual(@as(usize, 0), (try p.send(.application_data, "")).event.app_data.len);
        try testing.expectError(error.TooManyKeyUpdates, p.sendKeyUpdate(0));
    }
    {
        // Other post-handshake messages: NewSessionTicket from a client.
        const p = try Peer.create();
        defer p.destroy();
        try testing.expectError(error.UnexpectedMessage, p.send(.handshake, &.{ 4, 0, 0, 0 }));
    }
}

test "the server turns its own key over: on request, and at max_records_per_key" {
    const p = try Peer.create();
    defer p.destroy();
    try p.s.keyUpdate(.update_not_requested);
    _ = try p.s.write("1");
    var d = try p.drain();
    try testing.expectEqual(@as(usize, 1), d.n_updates);
    try testing.expectEqual(@as(u8, 0), d.updates[0]);
    try testing.expectEqualStrings("1", d.app[0..d.app_len]);

    // At the limit the next record is preceded by update_requested; the
    // sequence restarts under the new key.
    p.s.out.tx.seq = max_records_per_key - 1;
    p.rx.seq = max_records_per_key - 1;
    _ = try p.s.write("2");
    _ = try p.s.write("3");
    d = try p.drain();
    try testing.expectEqual(@as(usize, 1), d.n_updates);
    try testing.expectEqual(@as(u8, 1), d.updates[0]);
    try testing.expectEqualStrings("23", d.app[0..d.app_len]);
    try testing.expectEqual(@as(u64, 1), p.s.out.tx.seq);
    // The client answers; its data still opens.
    _ = try p.sendKeyUpdate(0);
    try testing.expectEqualStrings("ok", (try p.send(.application_data, "ok")).event.app_data);
}

test "after close_notify a requested KeyUpdate is not answered, and keyUpdate is refused" {
    const p = try Peer.create();
    defer p.destroy();
    try p.s.close();
    _ = try p.sendKeyUpdate(1);
    try testing.expect(p.s.tx_update == null);
    try testing.expectError(error.Closed, p.s.keyUpdate(.update_requested));
    // Only the close_notify went out.
    const d = try p.drain();
    try testing.expectEqual(@as(usize, 0), d.n_updates);
    try testing.expectEqual(@as(usize, 1), d.alerts);
}

test "keyUpdate before the handshake completes is NotConnected" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [4096]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    try testing.expectError(error.NotConnected, s.keyUpdate(.update_requested));
}

test "a full output still takes the fatal alert, or close_notify" {
    {
        const p = try Peer.create();
        defer p.destroy();
        while (true) _ = p.s.write(&@as([1024]u8, @splat('x'))) catch break;
        try testing.expectError(error.IllegalParameter, p.sendKeyUpdate(7));
        const d = try p.drain();
        try testing.expectEqual(@as(usize, 1), d.alerts);
    }
    {
        const p = try Peer.create();
        defer p.destroy();
        while (true) _ = p.s.write(&@as([1024]u8, @splat('x'))) catch break;
        try p.s.close();
        try testing.expectEqual(@as(usize, 1), (try p.drain()).alerts);
    }
}

/// `f` written as `issueTickets` does: its peer copied to its place first.
fn testTicketFields(buf: []u8, f: TicketFields) []u8 {
    var g = f;
    if (f.peer) |p| {
        @memcpy(buf[TicketFields.head_max..][0..p.len], p);
        g.peer = buf[TicketFields.head_max..][0..p.len];
    }
    return g.writeAround(buf, TicketFields.head_max);
}

test "ticket fields: a leaf whose validity cannot be read is long past" {
    // A verifier of the caller's may take a leaf whose dates we cannot; its tickets then resume nothing.
    try testing.expectEqual(@as(i64, 0), notAfterSeconds(&.{ 0x30, 0x00 }));
}

test "ticket fields: round trip, and what a ClientHello may resume" {
    const cap = 8192;
    var buf: [TicketFields.head_max + cap + 1 + TicketFields.tail_len]u8 = undefined;
    const long_alpn: [255]u8 = @splat('a');
    const long_sni: [253]u8 = @splat('b');
    const long_peer: [cap]u8 = @splat('c');
    for ([_]TicketFields{
        .{ .sni = "example.com", .alpn = "h2", .peer = null, .suite = 0x1302 },
        .{ .sni = null, .alpn = null, .peer = "LEAF", .peer_scheme = 0x0804, .suite = 0x1301 },
        .{ .sni = null, .alpn = null, .peer = "SPKI", .peer_raw = true, .peer_scheme = 0x0403, .suite = 0x1301 },
        // A raw-key flag without a key is not written (format 3).
        .{ .sni = "x", .alpn = null, .peer = null, .peer_raw = true, .suite = 0x1301 },
        // QUIC (formats 5, 6): with the stack's resumption data, empty or not.
        .{ .sni = "x", .alpn = "h3", .peer = null, .quic = true, .app = "TP", .suite = 0x1301 },
        .{ .sni = null, .alpn = "h3", .peer = "SPKI", .peer_raw = true, .quic = true, .suite = 0x1302 },
        // QUIC with an X.509 leaf (format 8).
        .{ .sni = null, .alpn = "h3", .peer = "LEAF", .quic = true, .app = "TP", .peer_not_after = 9, .suite = 0x1301 },
        .{ .sni = &long_sni, .alpn = &long_alpn, .peer = &long_peer, .peer_scheme = 0x0403, .peer_auth_ms = -2, .peer_not_after = -3, .max_early_data = 0xfedc_ba98, .suite = 0x1303 },
    }) |f| {
        const w = testTicketFields(&buf, f);
        const n = w.len;
        const back = TicketFields.parse(w, cap).?;
        try testing.expect(Server.optEql(f.sni, back.sni) and Server.optEql(f.alpn, back.alpn) and
            Server.optEql(f.peer, back.peer) and f.peer_scheme == back.peer_scheme and f.suite == back.suite);
        try testing.expectEqual(f.peer_raw and f.peer != null, back.peer_raw);
        try testing.expectEqual(f.quic, back.quic);
        // An empty field reads back as none.
        try testing.expect(Server.optEql(if (f.quic and (f.app orelse @as([]const u8, "")).len != 0) f.app else null, back.app));
        try testing.expectEqual(f.peer_auth_ms, back.peer_auth_ms);
        const want_not_after: i64 = if (f.peer == null) 0 else if (f.peer_raw) std.math.maxInt(i64) else f.peer_not_after;
        try testing.expectEqual(want_not_after, back.peer_not_after);
        try testing.expectEqual(f.max_early_data, back.max_early_data);
        // Every truncation, an extra octet and another format are refused.
        for (0..n) |cut| try testing.expect(TicketFields.parse(w[0..cut], cap) == null);
        const start = w.ptr - &buf;
        if (start + n < buf.len) {
            buf[start + n] = 0;
            try testing.expect(TicketFields.parse(buf[start..][0 .. n + 1], cap) == null);
        }
        w[0] ^= 1;
        try testing.expect(TicketFields.parse(w, cap) == null);
    }
    // A format after the last one is another's, however like ours the rest reads.
    const later = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .suite = 0x1301 });
    later[0] = TicketFields.format_quic_leaf + 1;
    try testing.expect(TicketFields.parse(later, cap) == null);
    // A peer longer than the cap is not this server's.
    const too_long: [cap + 1]u8 = @splat('d');
    try testing.expect(TicketFields.parse(testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = &too_long, .suite = 0x1301 }), cap) == null);
    try testing.expect(TicketFields.parse(testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .suite = 0x1301 }), 3) == null);

    const tail = testTicketFields(&buf, .{ .sni = "example.com", .alpn = null, .peer = null, .suite = 0x1301 });
    var want: Resumable = .{ .suite = 0x1301, .sni = "example.com", .lifetime_ms = 1000 };
    try testing.expect(want.accepts(tail, 0));
    try testing.expect(want.accepts(tail, 1000));
    try testing.expect(!want.accepts(tail, 1001));
    var other = want;
    other.suite = 0x1303; // same hash, another suite
    try testing.expect(!other.accepts(tail, 0));
    other = want;
    other.sni = "example.org";
    try testing.expect(!other.accepts(tail, 0));
    other.sni = null;
    try testing.expect(!other.accepts(tail, 0));
    const t2 = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = null, .suite = 0x1301 });
    try testing.expect(other.accepts(t2, 0));
    try testing.expect(!want.accepts(t2, 0));

    // A mandatory client certificate: only a ticket that carries one, which
    // is handed out.
    var need: Resumable = .{ .suite = 0x1301, .sni = null, .lifetime_ms = 1000, .need_peer = true, .max_peer = cap };
    try testing.expect(!need.accepts(t2, 0));
    try testing.expectEqual(null, need.peer);
    const t3 = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .peer_scheme = 0x0807, .suite = 0x1301 });
    try testing.expect(need.accepts(t3, 0));
    try testing.expectEqualStrings("LEAF", need.peer.?);
    try testing.expectEqual(@as(u16, 0x0807), need.peer_scheme);
    // RFC 7250: a client key resumes only as the type negotiated now — a
    // raw public key never as a certificate, nor the other way round; a
    // format-4 ticket without a key is not this server's.
    {
        var raw = need;
        raw.peer_raw = true;
        try testing.expect(!raw.accepts(t3, 0));
        const t_raw = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "SPKI", .peer_raw = true, .suite = 0x1301 });
        try testing.expect(raw.accepts(t_raw, 0));
        try testing.expect(!need.accepts(t_raw, 0));
        // A ticket resumes only on the transport it was issued over.
        var over_quic = raw;
        over_quic.quic = true;
        try testing.expect(!over_quic.accepts(t_raw, 0));
        const t_quic = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "SPKI", .peer_raw = true, .quic = true, .app = "TP", .suite = 0x1301 });
        try testing.expect(!raw.accepts(t_quic, 0));
        try testing.expect(over_quic.accepts(t_quic, 0));
        try testing.expectEqualStrings("TP", over_quic.app.?);
        var no_key = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = null, .suite = 0x1301 });
        no_key[0] = TicketFields.format_raw;
        try testing.expect(TicketFields.parse(no_key, cap) == null);
    }
    // The certificate is good for the lifetime from its proof, whatever
    // the ticket's own age (a re-issued ticket is young).
    const t4 = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .peer_auth_ms = 5_000, .peer_not_after = 100, .suite = 0x1301 });
    need.now_ms = 6_000;
    try testing.expect(need.accepts(t4, 0));
    try testing.expectEqual(@as(i64, 5_000), need.peer_auth_ms);
    need.now_ms = 6_001;
    try testing.expect(!need.accepts(t4, 0));
    need.now_ms = 4_999; // proved in the future
    try testing.expect(!need.accepts(t4, 0));
    // Nor past the leaf's notAfter (seconds, the last one included).
    const t5 = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .peer_auth_ms = 5_000, .peer_not_after = 5, .suite = 0x1301 });
    need.now_ms = 5_999;
    try testing.expect(need.accepts(t5, 0));
    try testing.expectEqual(@as(i64, 5), need.peer_not_after);
    need.now_ms = 6_000;
    try testing.expect(!need.accepts(t5, 0));
    // A leaf in the format from before the field (3, the suite four octets
    // after `peer_auth_ms`) resumes nothing; without a leaf it still does.
    var old: [128]u8 = undefined;
    const new = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .suite = 0x1301 });
    const cut = new.len - TicketFields.tail_len + 10; // where notAfter starts
    @memcpy(old[0..cut], new[0..cut]);
    @memcpy(old[cut..][0 .. new.len - cut - 8], new[cut + 8 ..]);
    old[0] = TicketFields.format;
    try testing.expect(TicketFields.parse(old[0 .. new.len - 8], 8192) == null);
    // Without client authentication (no cap) a ticket with a leaf is not resumed.
    var anon: Resumable = .{ .suite = 0x1301, .sni = null, .lifetime_ms = 1000 };
    try testing.expect(!anon.accepts(testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .suite = 0x1301 }), 0));
    try testing.expect(anon.accepts(testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = null, .suite = 0x1301 }), 0));
}

test "CacheTicketer: a random id for the cached state, opened once" {
    const Cache = SessionCache(0);
    var cache: Cache = try .init(testing.allocator, 2, 100);
    defer cache.deinit();
    const Fixed = struct {
        fn now(_: ?*anyopaque) i64 {
            return 50_999;
        }
    };
    var prng = std.Random.DefaultPrng.init(3);
    const ct: CacheTicketer(Cache) = .{ .cache = &cache, .clock = .{ .now_ms = Fixed.now }, .random = prng.random() };
    const t = ct.ticketer();
    var room: [64]u8 = undefined;
    // Too little room for the id: nothing is stored.
    try testing.expect(t.seal(t.ctx, "state", @splat(0), room[0 .. cache_id_len - 1]) == null);
    try testing.expectEqual(@as(usize, 0), cache.count());
    var id_a: [cache_id_len]u8 = undefined;
    @memcpy(&id_a, t.seal(t.ctx, "state-a", @splat(0), &room).?);
    var id_b: [cache_id_len]u8 = undefined;
    @memcpy(&id_b, t.seal(t.ctx, "state-b", @splat(0), &room).?);
    try testing.expect(!std.mem.eql(u8, &id_a, &id_b));
    // A plaintext over the cache's entries is not sealed.
    const big: [ticketStateLen(0) + 1]u8 = @splat(1);
    try testing.expect(t.seal(t.ctx, &big, @splat(0), &room) == null);

    var out: [ticketStateLen(0)]u8 = undefined;
    // Not an id: wrong length, or a prefix of one.
    try testing.expect(t.open(t.ctx, id_a[0 .. cache_id_len - 1], 50, &out) == null);
    try testing.expectEqualStrings("state-a", t.open(t.ctx, &id_a, 50, &out).?);
    try testing.expect(t.open(t.ctx, &id_a, 50, &out) == null); // taken
    // Stored at second 50 (the clock's, floored): gone at the timeout.
    try testing.expect(t.open(t.ctx, &id_b, 150, &out) == null);
    try testing.expectEqual(@as(usize, 0), cache.count());
    const guard = ct.replayGuard();
    try testing.expect(guard.admit(guard.ctx, &id_a, 0));
}

test "tickets only for a client that offers psk_dhe_ke (rustls)" {
    const T = struct {
        fn seal(_: *const anyopaque, _: []const u8, _: [12]u8, _: []u8) ?[]u8 {
            return null;
        }
        fn open(_: *const anyopaque, _: []const u8, _: i64, _: []u8) ?[]u8 {
            return null;
        }
        fn now(_: ?*anyopaque) i64 {
            return 0;
        }
    };
    const none: u8 = 0;
    const tickets: Tickets = .{ .ticketer = .{ .ctx = &none, .seal = T.seal, .open = T.open }, .clock = .{ .now_ms = T.now }, .count = 3 };
    for ([_]struct { ?[]const u8, u8 }{ .{ null, 0 }, .{ &.{0}, 0 }, .{ &.{ 0, 2 }, 0 }, .{ &.{1}, 3 }, .{ &.{ 0, 1 }, 3 } }) |c| {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &tickets };
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .psk_modes = c[0] });
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        try testing.expectEqual(c[1], s.tickets_due);
        try testing.expect(!s.isResumed());
    } // A lifetime of 0 issues none (RFC 8446 §4.6.1: 0 = discard it).
    var zero = tickets;
    zero.lifetime_s = 0;
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &zero };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .psk_modes = &.{1} });
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    try testing.expectEqual(@as(u8, 0), s.tickets_due);
}

// ── 0-RTT ────────────────────────────────────────────────────────────────

const NoTickets = struct {
    fn seal(_: *const anyopaque, _: []const u8, _: [12]u8, _: []u8) ?[]u8 {
        return null;
    }
    fn open(_: *const anyopaque, _: []const u8, _: i64, _: []u8) ?[]u8 {
        return null;
    }
    fn now(_: ?*anyopaque) i64 {
        return 0;
    }
    const none: u8 = 0;
    const tickets: Tickets = .{ .ticketer = .{ .ctx = &none, .seal = seal, .open = open }, .clock = .{ .now_ms = now } };
};

/// Counts its calls; admits while `answer`.
const CountingGuard = struct {
    asked: usize = 0,
    answer: bool = true,

    fn guard(g: *CountingGuard) ReplayGuard {
        return .{ .ctx = g, .admit = admit };
    }

    fn admit(ctx: ?*anyopaque, ticket: []const u8, _: i64) bool {
        const g: *CountingGuard = @ptrCast(@alignCast(ctx.?));
        std.debug.assert(std.mem.eql(u8, ticket, "TICKET"));
        g.asked += 1;
        return g.answer;
    }
};

test "early data: BoringSSL's order of reasons, the replay guard asked last" {
    var g: CountingGuard = .{};
    var early: EarlyData = .{ .replay = g.guard() };
    var prng = std.Random.DefaultPrng.init(1);
    var cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &NoTickets.tickets, .early_data = &early };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const Parsed = struct {
        rec: []u8,
        ch: hello.ClientHello,
        fn of(h: Hello) !@This() {
            const rec = try buildRecord(testing.allocator, h);
            errdefer testing.allocator.free(rec);
            return .{ .rec = rec, .ch = try hello.parseClientHello(rec[5 + 4 ..]) };
        }
    };
    const offer = try Parsed.of(.{ .psk_without_modes = true, .early_data = true });
    defer testing.allocator.free(offer.rec);
    const no_early = try Parsed.of(.{ .psk_without_modes = true });
    defer testing.allocator.free(no_early.rec);
    const no_psk = try Parsed.of(.{ .early_data = true });
    defer testing.allocator.free(no_psk.rec);
    var taken: PskTaken = .{ .identity = "TICKET", .max_early_data = 14336 };
    taken.alpn_buf[0..2].* = "h2".*;

    // What is checked before the ticket.
    try testing.expectEqual(EarlyDataReason.accepted, s.decideEarlyData(&offer.ch, true, &taken));
    try testing.expectEqual(@as(usize, 1), g.asked);
    cfg.early_data = null;
    try testing.expectEqual(EarlyDataReason.disabled, s.decideEarlyData(&offer.ch, true, &taken));
    cfg.early_data = &early;
    cfg.tickets = null;
    try testing.expectEqual(EarlyDataReason.disabled, s.decideEarlyData(&offer.ch, true, &taken));
    cfg.tickets = &NoTickets.tickets;
    early.max_size = 0;
    try testing.expectEqual(EarlyDataReason.disabled, s.decideEarlyData(&offer.ch, true, &taken));
    early.max_size = 14336;
    try testing.expectEqual(EarlyDataReason.no_session_offered, s.decideEarlyData(&no_psk.ch, true, &taken));
    try testing.expectEqual(EarlyDataReason.session_not_resumed, s.decideEarlyData(&offer.ch, false, &taken));
    s.early_hrr = true;
    try testing.expectEqual(EarlyDataReason.hello_retry_request, s.decideEarlyData(&offer.ch, true, &taken));
    s.early_hrr = false;
    try testing.expectEqual(EarlyDataReason.peer_declined, s.decideEarlyData(&no_early.ch, true, &taken));

    // What the ticket must match (RFC 8446 §4.2.10).
    var t = taken;
    t.max_early_data = 0;
    try testing.expectEqual(EarlyDataReason.unsupported_for_session, s.decideEarlyData(&offer.ch, true, &t));
    t = taken;
    t.index = 1;
    try testing.expectEqual(EarlyDataReason.not_first_identity, s.decideEarlyData(&offer.ch, true, &t));
    t = taken;
    t.alpn_len = 2;
    try testing.expectEqual(EarlyDataReason.alpn_mismatch, s.decideEarlyData(&offer.ch, true, &t));
    s.alpn = "h2";
    try testing.expectEqual(EarlyDataReason.alpn_mismatch, s.decideEarlyData(&offer.ch, true, &taken));
    try testing.expectEqual(EarlyDataReason.accepted, s.decideEarlyData(&offer.ch, true, &t));
    s.alpn = null;
    for ([_]struct { i64, EarlyDataReason }{ .{ 60, .accepted }, .{ -60, .accepted }, .{ 61, .ticket_age_skew }, .{ -61, .ticket_age_skew } }) |c| {
        s.age_skew_s = c[0];
        try testing.expectEqual(c[1], s.decideEarlyData(&offer.ch, true, &taken));
    }
    s.age_skew_s = 0;
    try testing.expectEqual(@as(usize, 4), g.asked);

    // The guard, last: its refusal is the reason.
    g.answer = false;
    try testing.expectEqual(EarlyDataReason.replayed, s.decideEarlyData(&offer.ch, true, &taken));
    try testing.expectEqual(@as(usize, 5), g.asked);
    try testing.expectEqualStrings("accept", EarlyDataReason.accepted.name());
    try testing.expectEqualStrings("ticket_age_skew", EarlyDataReason.ticket_age_skew.name());
}

/// A server white-box in the early-data state: the client's early secret
/// (`early_secret`) installed, its handshake secret all `0x22`.
fn earlyServer(s: *Server, early_secret: []const u8) !void {
    s.suite = .aes_128_gcm_sha256;
    s.has_suite = true;
    s.startTranscript(s.suite);
    s.early_reason = .accepted;
    s.client_handshake_secret = @splat(0x22);
    try s.inbound.installRx(s.suite, early_secret);
    s.inbound.handshake_seen = true;
    s.inbound.early_data_ok = true;
    s.early_left = 4;
    s.state = .early_data;
}

test "early data: EndOfEarlyData (empty, a message of its own) switches to the handshake secret" {
    var g: CountingGuard = .{};
    const early: EarlyData = .{ .replay = g.guard() };
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &NoTickets.tickets, .early_data = &early };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    const secret: [32]u8 = @splat(0x11);
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        try earlyServer(&s, &secret);
        try testing.expect(s.inEarlyData() and s.canWrite() and !s.isConnected());
        try testing.expectError(error.DecodeError, s.onHandshake(handshakeMessage(&.{ 5, 0, 0, 1, 0 })));
    }
    for ([_]u8{ 0, 1, 15, 20, 24 }) |t| {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        try earlyServer(&s, &secret);
        try testing.expectError(error.UnexpectedMessage, s.onHandshake(handshakeMessage(&.{ t, 0, 0, 0 })));
    }
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    try earlyServer(&s, &secret);
    try testing.expect(try s.onHandshake(handshakeMessage(&.{ 5, 0, 0, 0 })) == null);
    try testing.expectEqual(State.client_finished, s.state);
    try testing.expect(!s.inEarlyData() and !s.inbound.early_data_ok and s.canWrite());
    // Records now open under the handshake secret, not the early one.
    var tx: record.Protection = undefined;
    try tx.init(.aes_128_gcm_sha256, &(@as([32]u8, @splat(0x22))));
    defer tx.wipe();
    var rec: [64]u8 = undefined;
    const fin = [_]u8{ 20, 0, 0, 32 } ++ @as([32]u8, @splat(0));
    @memcpy(rec[record.header_len..][0..fin.len], &fin);
    const r = try tx.seal(&rec, fin.len, .handshake, 0);
    try testing.expectError(error.DecryptError, s.feed(rec[0..r.len]));

    // Application data under the handshake secret, after EndOfEarlyData
    // and before the Finished, is no early data any more.
    var s2: Server = .init(&cfg, &joiner, &out);
    defer s2.deinit();
    try earlyServer(&s2, &secret);
    _ = try s2.onHandshake(handshakeMessage(&.{ 5, 0, 0, 0 }));
    var tx2: record.Protection = undefined;
    try tx2.init(.aes_128_gcm_sha256, &(@as([32]u8, @splat(0x22))));
    defer tx2.wipe();
    @memcpy(rec[record.header_len..][0..2], "hi");
    const r2 = try tx2.seal(&rec, 2, .application_data, 0);
    try testing.expectError(error.UnexpectedMessage, s2.feed(rec[0..r2.len]));
}

test "early data: max_size is a budget of plaintext octets, more is unexpected_message" {
    var g: CountingGuard = .{};
    const early: EarlyData = .{ .replay = g.guard() };
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &NoTickets.tickets, .early_data = &early };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    const secret: [32]u8 = @splat(0x11);
    var tx: record.Protection = undefined;
    try tx.init(.aes_128_gcm_sha256, &secret);
    defer tx.wipe();
    var recs: [128]u8 = undefined;
    var n: usize = 0;
    for ([_][]const u8{ "abc", "d", "e" }) |d| {
        @memcpy(recs[n + record.header_len ..][0..d.len], d);
        n += (try tx.seal(recs[n..], d.len, .application_data, 0)).len;
    }
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    try earlyServer(&s, &secret);
    var at: usize = 0;
    for ([_][]const u8{ "abc", "d" }) |want| {
        const r = try s.feed(recs[at..n]);
        try testing.expectEqualStrings(want, r.event.early_data);
        at += r.consumed;
    }
    try testing.expectEqual(@as(u32, 0), s.early_left);
    try testing.expectError(error.TooMuchEarlyData, s.feed(recs[at..n]));
    try testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 10 }, s.pendingOutput());
}

test "early data: tickets advertise max_early_data_size; after a half-RTT close_notify none go out" {
    var ring: tlsresume.stek.DefaultRing = .init();
    ring.rotate(1, &(@as([32]u8, @splat(7))), 0);
    const stek: StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
    const tickets: Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .now_ms = NoTickets.now }, .count = 1 };
    var g: CountingGuard = .{};
    const early: EarlyData = .{ .max_size = 0x01020304, .replay = g.guard() };
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &tickets, .early_data = &early };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    s.suite = .aes_128_gcm_sha256;
    s.has_suite = true;
    s.tickets_due = 1;
    try s.out.installTx(s.suite, &(@as([32]u8, @splat(0x33))));
    var th: [32]u8 = @splat(0);
    s.issueTickets(S256, &th);
    // Open the record: NewSessionTicket ‖ extensions early_data(42, 4) then GREASE.
    var rx: record.Protection = undefined;
    try rx.init(s.suite, &(@as([32]u8, @splat(0x33))));
    defer rx.wipe();
    const sealed = try testing.allocator.dupe(u8, s.pendingOutput());
    defer testing.allocator.free(sealed);
    const o = try rx.open(sealed);
    const m = o.content;
    try testing.expectEqual(@as(u8, 4), m[0]);
    const tlen = std.mem.readInt(u16, m[14..16], .big);
    const exts = m[16 + tlen ..];
    try testing.expectEqualSlices(u8, &.{ 0, 12, 0, 42, 0, 4, 1, 2, 3, 4 }, exts[0..10]);
    try testing.expectEqual(@as(usize, 2 + 8 + 4), exts.len);

    // close_notify sent (half-RTT) before the client's Finished: the
    // Finished still completes the handshake, but no ticket follows the
    // close_notify (the send key is gone: it would go out in the clear).
    s.discardOutput(s.pendingOutput().len);
    s.startTranscript(s.suite);
    s.early_reason = .accepted;
    s.state = .client_finished;
    s.client_handshake_secret = @splat(0x22);
    try s.close();
    const closed_len = s.pendingOutput().len;
    s.tickets_due = 1;
    var finished_key: [32]u8 = undefined;
    ks.deriveFinishedKey(S256.Hkdf, 32, &finished_key, s.client_handshake_secret[0..32]);
    const th0 = s.transcript.sha256.currentHash();
    var fin = [_]u8{ 20, 0, 0, 32 } ++ @as([32]u8, undefined);
    tls13.keyschedule.computeFinishedVerifyData(S256.Hmac, fin[4..36], &finished_key, &th0);
    try testing.expect((try s.onHandshake(handshakeMessage(&fin))).? == .handshake_done);
    try testing.expect(s.isConnected());
    try testing.expectEqual(closed_len, s.pendingOutput().len);
}

// ── client certificates (RFC 8448 §6) ────────────────────────────────────

const AcceptAny = struct {
    fn verify(_: ?*const anyopaque, chain: []const []const u8, _: i64) clientauth.VerifyError!void {
        if (chain.len == 0) return error.BadCertificate;
    }
    fn clock(_: ?*anyopaque) i64 {
        return 0;
    }
};

fn handshakeMessage(raw: []const u8) inbound.HandshakeMessage {
    return .{ .msg_type = raw[0], .body = raw[4..], .raw = raw };
}

/// A server white-box at the client's second flight of RFC 8448 §6: the
/// transcript through the server's Finished.
fn rfc8448S6Server(cfg: *const Config, joiner: []u8, out: []u8, peer: []u8) Server {
    const kat = @import("message_kat_vectors.zig");
    var s: Server = .init(cfg, joiner, out);
    s.setPeerBuffer(peer);
    s.suite = .aes_128_gcm_sha256;
    s.has_suite = true;
    s.startTranscript(.aes_128_gcm_sha256);
    for ([_][]const u8{
        &kat.rfc8448_s6,                     &kat.rfc8448_s6_server_hello, &kat.rfc8448_s6_encrypted_extensions,
        &kat.rfc8448_s6_certificate_request, &kat.rfc8448_s6_certificate,  &kat.rfc8448_s6_certificate_verify,
        &kat.rfc8448_s6_server_finished,
    }) |m| s.transcript.sha256.append(m[0], m[4..]);
    s.state = .client_certificate;
    return s;
}

test "QUIC: what RFC 9001 requires of a ClientHello, levels, and the record-layer calls refused" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "TP" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [8192]u8 = undefined;
    const good: Hello = .{ .alpn = &.{"h3"}, .quic_tp = "client" };
    const Run = struct {
        fn hello(s: *Server, cfg_: *const Config, j: []u8, o: []u8, h: Hello, level: QuicLevel) !Server.QuicResult {
            s.* = .init(cfg_, j, o);
            const rec = try buildRecord(testing.allocator, h);
            defer testing.allocator.free(rec);
            return s.quicFeed(level, rec[5..]);
        }
    };
    var s: Server = undefined;
    {
        const r = try Run.hello(&s, &cfg, &joiner, &out, good, .initial);
        try testing.expectEqualStrings("client", r.transport_parameters.?);
        // ServerHello at Initial, the rest of the flight at Handshake; the
        // keys for both directions of the Handshake level and for sending
        // at the Application level.
        const o = s.quicOutput().?;
        try testing.expectEqual(QuicLevel.initial, o.level);
        // Two levels pending, `pendingOutput` gives one at a time.
        try testing.expectEqual(o.data.len, s.pendingOutput().len);
        try testing.expectEqual(@as(u8, 2), o.data[0]); // server_hello
        s.discardOutput(o.data.len);
        const o2 = s.quicOutput().?;
        try testing.expectEqual(QuicLevel.handshake, o2.level);
        try testing.expectEqual(@as(u8, 8), o2.data[0]); // encrypted_extensions
        try testing.expect(std.mem.indexOf(u8, o2.data, &.{ 0, 57, 0, 2, 'T', 'P' }) != null);
        for ([_]struct { Server.QuicDirection, QuicLevel }{ .{ .read, .handshake }, .{ .write, .handshake }, .{ .write, .application } }) |k|
            try testing.expect(s.quicSecret(k[0], k[1]) != null);
        try testing.expect(s.quicSecret(.read, .application) == null and s.quicSecret(.read, .early) == null);
        // The record layer is not there.
        var buf: [8]u8 = undefined;
        try testing.expectError(error.WrongTransport, s.feed(&buf));
        try testing.expectError(error.WrongTransport, s.write("x"));
        try testing.expectError(error.WrongTransport, s.keyUpdate(.update_not_requested));
        try testing.expectError(error.WrongTransport, s.close());
        // Handshake data at the Initial level now: unexpected_message.
        try testing.expectError(error.UnexpectedMessage, s.quicFeed(.initial, &.{ 20, 0, 0, 0 }));
        try testing.expectEqual(alert.Description.unexpected_message, s.quicAlert().?);
        // The flight left unsent is not sent after the failure.
        try testing.expectEqual(null, s.quicOutput());
    }
    // RFC 9001 §8.2: no transport parameters; §8.4: a legacy_session_id;
    // §8.1: no ALPN protocol agreed.
    for ([_]struct { Hello, Error }{
        .{ .{ .alpn = &.{"h3"} }, error.MissingExtension },
        .{ .{ .alpn = &.{"h3"}, .quic_tp = "c", .session_id = "abcd" }, error.IllegalParameter },
        .{ .{ .alpn = &.{"h2"}, .quic_tp = "c" }, error.NoApplicationProtocol },
        .{ .{ .quic_tp = "c" }, error.NoApplicationProtocol },
    }) |c| {
        try testing.expectError(c[1], Run.hello(&s, &cfg, &joiner, &out, c[0], .initial));
        try testing.expectEqual(alertFor(c[1]).?, s.quicAlert().?);
    }
    // The ClientHello at the wrong level, or with more data behind it — in
    // the same chunk, or in the next one after a hello that fills one
    // exactly (the joiner is then empty: only the level check sees it).
    try testing.expectError(error.UnexpectedMessage, Run.hello(&s, &cfg, &joiner, &out, good, .handshake));
    try testing.expectError(error.UnexpectedMessage, Run.hello(&s, &cfg, &joiner, &out, .{ .alpn = &.{"h3"}, .quic_tp = "c", .trailing = &.{ 20, 0, 0, 0 } }, .initial));
    try testing.expectError(error.UnexpectedMessage, Run.hello(&s, &cfg, &joiner, &out, .{ .alpn = &.{"h3"}, .quic_tp = "c", .pad_to = record.max_plaintext_len, .trailing = &.{ 20, 0, 0, 0 } }, .initial));
    _ = try Run.hello(&s, &cfg, &joiner, &out, .{ .alpn = &.{"h3"}, .quic_tp = "c", .pad_to = record.max_plaintext_len }, .initial);
    // A TLS server takes no QUIC calls.
    const tls_cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    s = .init(&tls_cfg, &joiner, &out);
    try testing.expectError(error.WrongTransport, s.quicFeed(.initial, "x"));
}

/// The `quic_transport_parameters` in the flight `s` has ready (`want`: the
/// ServerHello at Initial, then the EncryptedExtensions at Handshake).
fn expectQuicParameters(s: *Server, want: []const u8) !void {
    try testing.expectEqual(QuicLevel.initial, s.quicOutput().?.level);
    s.discardOutput(s.quicOutput().?.data.len);
    const o = s.quicOutput().?;
    try testing.expectEqual(QuicLevel.handshake, o.level);
    try testing.expectEqual(@as(u8, 8), o.data[0]); // encrypted_extensions
    const ee = o.data[4..][0..std.mem.readInt(u24, o.data[1..4], .big)];
    var exts = ee[2..];
    while (exts.len != 0) {
        const n = std.mem.readInt(u16, exts[2..4], .big);
        if (std.mem.readInt(u16, exts[0..2], .big) == 57) return testing.expectEqualSlices(u8, want, exts[4..][0..n]);
        exts = exts[4 + n ..];
    }
    return error.NoTransportParameters;
}

test "QUIC: connections over one Config send their own transport parameters" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "configured" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    const rec = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "client" });
    defer testing.allocator.free(rec);
    var joiners: [3][inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var outs: [3][8192]u8 = undefined;
    var servers: [3]Server = undefined;
    for (&servers, &joiners, &outs) |*s, *j, *o| s.* = .init(&cfg, j, o);
    // The first two get their own, the third keeps the configured ones; a
    // second call replaces the first.
    var own = "first connection".*;
    try servers[0].setQuicTransportParameters("replaced");
    try servers[0].setQuicTransportParameters(&own);
    try servers[1].setQuicTransportParameters("2nd");
    for (&servers) |*s| {
        const r = try s.quicFeed(.initial, rec[5..]);
        try testing.expectEqualStrings("client", r.transport_parameters.?);
        try testing.expect(s.quicSecret(.write, .handshake) != null);
    }
    // They are borrowed no longer than that `quicFeed`.
    @memset(&own, 0xaa);
    try expectQuicParameters(&servers[0], "first connection");
    try expectQuicParameters(&servers[1], "2nd");
    try expectQuicParameters(&servers[2], "configured");
}

test "QUIC: transport parameters too late, too long, or on a TLS server are errors" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "configured" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    const rec = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "client" });
    defer testing.allocator.free(rec);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    const out = try testing.allocator.alloc(u8, 80 * 1024);
    defer testing.allocator.free(out);
    const long = try testing.allocator.alloc(u8, 65536);
    defer testing.allocator.free(long);
    @memset(long, 0x5a);

    // Too long: the ones set before stay.
    var s: Server = .init(&cfg, &joiner, out);
    try s.setQuicTransportParameters("own");
    try testing.expectError(error.TransportParametersTooLong, s.setQuicTransportParameters(long));
    // Half a ClientHello: nothing is sent yet, and yet it is too late (the
    // rule does not depend on how the client cut its hello).
    _ = try s.quicFeed(.initial, rec[5..50]);
    try testing.expectError(error.TransportParametersTooLate, s.setQuicTransportParameters("late"));
    _ = try s.quicFeed(.initial, rec[50..]);
    try testing.expectError(error.TransportParametersTooLate, s.setQuicTransportParameters("late"));
    try expectQuicParameters(&s, "own");
    s.deinit();
    try testing.expectError(error.TransportParametersTooLate, s.setQuicTransportParameters("late"));

    // Over before it began.
    s = .init(&cfg, &joiner, out);
    s.deinit();
    try testing.expectError(error.TransportParametersTooLate, s.setQuicTransportParameters("late"));

    // None at all is a value too.
    s = .init(&cfg, &joiner, out);
    try s.setQuicTransportParameters("");
    _ = try s.quicFeed(.initial, rec[5..]);
    try expectQuicParameters(&s, "");

    // As long as one extension can be: taken, but with the ALPN beside it
    // the extensions are over their own 2^16-1 octets, which fails the
    // handshake. A flight over the output buffer does too.
    s = .init(&cfg, &joiner, out);
    try s.setQuicTransportParameters(long[0..65535]);
    try testing.expectError(error.InternalError, s.quicFeed(.initial, rec[5..]));
    try testing.expectEqual(alert.Description.internal_error, s.quicAlert().?);
    s = .init(&cfg, &joiner, out);
    try s.setQuicTransportParameters(long[0..60000]);
    _ = try s.quicFeed(.initial, rec[5..]);
    try expectQuicParameters(&s, long[0..60000]);
    s = .init(&cfg, &joiner, out[0..8192]);
    try s.setQuicTransportParameters(long[0..60000]);
    try testing.expectError(error.OutputFull, s.quicFeed(.initial, rec[5..]));

    const tls_cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    s = .init(&tls_cfg, &joiner, out);
    try testing.expectError(error.WrongTransport, s.setQuicTransportParameters("x"));
    try testing.expectEqual(null, s.quic_params);
}

test "QUIC: a small fragment room bounds the joiner, not the client's cuts" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "TP" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    const max = 8192;
    const room = 1024;
    var joiner: [inbound.Joiner.bufferLenFor(max, room)]u8 = undefined;
    var out: [8192]u8 = undefined;
    const fits = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "client", .pad_to = 4 + max });
    defer testing.allocator.free(fits);
    const over = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "client", .pad_to = 4 + max + 1 });
    defer testing.allocator.free(over);
    try testing.expectEqual(@as(usize, 5 + 4 + max), fits.len);

    // The longest hello whole, and in pieces longer and shorter than the room.
    for ([_]usize{ 4 + max, 5000, room, 7 }) |cut| {
        var s: Server = .init(&cfg, &joiner, &out);
        try s.setQuicFragmentRoom(room);
        var at: usize = 5;
        while (at < fits.len) : (at += cut) {
            const last = at + cut >= fits.len;
            const r = try s.quicFeed(.initial, fits[at..@min(fits.len, at + cut)]);
            try testing.expectEqual(last, r.transport_parameters != null);
        }
        try expectQuicParameters(&s, "TP");
    }
    var s: Server = .init(&cfg, &joiner, &out);
    try s.setQuicFragmentRoom(room);
    // More than the room behind an almost complete hello: it is what follows
    // the hello that is refused, not its length.
    _ = try s.quicFeed(.initial, fits[5 .. fits.len - 1]);
    var rest: [3 * room]u8 = @splat(0);
    rest[0] = fits[fits.len - 1];
    try testing.expectError(error.UnexpectedMessage, s.quicFeed(.initial, &rest));
    // One octet more is refused, from its header alone.
    s = .init(&cfg, &joiner, &out);
    try s.setQuicFragmentRoom(room);
    try testing.expectError(error.HandshakeTooLarge, s.quicFeed(.initial, over[5..9]));
    // Without the call this buffer is too small for any.
    s = .init(&cfg, &joiner, &out);
    try testing.expectError(error.HandshakeTooLarge, s.quicFeed(.initial, fits[5..]));
    // The nearest value that makes sense.
    try s.setQuicFragmentRoom(0);
    try testing.expectEqual(@as(usize, 1), s.inbound.joiner.fragment_room);
    try s.setQuicFragmentRoom(1 << 20);
    try testing.expectEqual(@as(usize, 1 << 14), s.inbound.joiner.fragment_room);

    const tls_cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    s = .init(&tls_cfg, &joiner, &out);
    try testing.expectError(error.WrongTransport, s.setQuicFragmentRoom(room));
    try testing.expectEqual(@as(usize, 1 << 14), s.inbound.joiner.fragment_room);
}

test "minOutputLen counts the configured QUIC transport parameters" {
    var prng = std.Random.DefaultPrng.init(1);
    const long: [9000]u8 = @splat(0x5a);
    const quic: Quic = .{ .transport_parameters = &long };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    const rec = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "client" });
    defer testing.allocator.free(rec);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    const out = try testing.allocator.alloc(u8, minOutputLen(&cfg, testKey()));
    defer testing.allocator.free(out);
    var s: Server = .init(&cfg, &joiner, out);
    _ = try s.quicFeed(.initial, rec[5..]);
    s.discardOutput(s.quicOutput().?.data.len);
    try testing.expect(std.mem.indexOf(u8, s.quicOutput().?.data, &([_]u8{ 0, 57, 9000 >> 8, 9000 & 0xff } ++ long)) != null);
}

test "RFC 7250: certificate types as rustls negotiates them; refusals are handshake_failure" {
    // (requires a raw key, the client's list) → the type echoed, or refused.
    try testing.expectEqual(@as(?u8, null), try Server.negotiateCertType(false, null));
    try testing.expectError(error.HandshakeFailure, Server.negotiateCertType(true, null));
    try testing.expectEqual(@as(?u8, 0), try Server.negotiateCertType(false, &.{ 2, 0 }));
    try testing.expectError(error.HandshakeFailure, Server.negotiateCertType(false, &.{2}));
    try testing.expectEqual(@as(?u8, 2), try Server.negotiateCertType(true, &.{ 0, 2 }));
    try testing.expectError(error.HandshakeFailure, Server.negotiateCertType(true, &.{0}));
    try testing.expectError(error.HandshakeFailure, Server.negotiateCertType(true, &.{ 1, 3, 255 }));

    var prng = std.Random.DefaultPrng.init(1);
    const spki = (try x509.spkiOf(&certs.p256_cert)).der;
    var raw_chain = [1][]const u8{spki};
    var ck: CertifiedKey = .{ .chain = &raw_chain, .key = testKey().key, .raw_public_key = true };
    try ck.check();
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [8192]u8 = undefined;
    var s: Server = undefined;
    try accept(&s, &cfg, &joiner, &out, .{ .server_cert_types = &.{ 0, 2 } });
    try testing.expectEqual(@as(?u8, 2), s.server_cert_type);
    try testing.expectEqual(@as(?u8, null), s.client_cert_type);
    // A client that cannot take a raw key, or says nothing.
    for ([_]?[]const u8{ null, &.{0} }) |types| {
        s = .init(&cfg, &joiner, &out);
        const rec = try buildRecord(testing.allocator, .{ .server_cert_types = types });
        defer testing.allocator.free(rec);
        try testing.expectError(error.HandshakeFailure, s.feed(rec));
    }
    // An X.509 server: a client that only takes raw keys, or only sends one
    // (no client authentication asks for it), is refused as rustls does.
    const x_cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    for ([_]Hello{ .{ .server_cert_types = &.{2} }, .{ .client_cert_types = &.{2} } }) |h| {
        s = .init(&x_cfg, &joiner, &out);
        const rec = try buildRecord(testing.allocator, h);
        defer testing.allocator.free(rec);
        try testing.expectError(error.HandshakeFailure, s.feed(rec));
    }
    try accept(&s, &x_cfg, &joiner, &out, .{ .server_cert_types = &.{ 2, 0 }, .client_cert_types = &.{0} });
    try testing.expectEqual(@as(?u8, 0), s.server_cert_type);
    // `check`: one SubjectPublicKeyInfo, nothing else.
    var two = [2][]const u8{ spki, spki };
    try testing.expectError(error.ChainLength, (CertifiedKey{ .chain = &two, .key = testKey().key, .raw_public_key = true }).check());
    var cert_chain = [1][]const u8{&certs.p256_cert};
    try testing.expectError(error.InvalidRawPublicKey, (CertifiedKey{ .chain = &cert_chain, .key = testKey().key, .raw_public_key = true }).check());
}

test "RFC 7250: a client's raw public key — one entry, the allowlist's call, its key for the CertificateVerify" {
    const kat = @import("message_kat_vectors.zig");
    var prng = std.Random.DefaultPrng.init(1);
    // The RFC's client leaf, sent as its SubjectPublicKeyInfo.
    const cert_msg = &kat.rfc8448_s6_client_certificate;
    const leaf = cert_msg[11..][0..std.mem.readInt(u24, cert_msg[8..11], .big)];
    const spki = (try x509.spkiOf(leaf)).der;
    var allowed = [1][]const u8{spki};
    var allow: clientauth.RawKeyAllowlist = .{ .keys = &allowed };
    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock }, .raw_public_keys = allow.verifier() };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .client_auth = &auth };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [4096]u8 = undefined;
    var peer: [peerBufferLen(clientauth.default_max_leaf_len)]u8 = undefined;
    var msg_buf: [1024]u8 = undefined;
    const Msg = struct {
        /// Certificate { context "", entries each `spki` } with no extensions.
        fn build(buf: []u8, key: []const u8, n: usize) []const u8 {
            buf[0] = 11;
            buf[4] = 0;
            var at: usize = 8;
            for (0..n) |_| {
                std.mem.writeInt(u24, buf[at..][0..3], @intCast(key.len), .big);
                @memcpy(buf[at + 3 ..][0..key.len], key);
                at += 3 + key.len;
                buf[at] = 0;
                buf[at + 1] = 0;
                at += 2;
            }
            std.mem.writeInt(u24, buf[5..8], @intCast(at - 8), .big);
            std.mem.writeInt(u24, buf[1..4], @intCast(at - 4), .big);
            return buf[0..at];
        }
    };
    {
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        s.client_cert_type = cert_type_raw_public_key;
        try testing.expect(try s.onHandshake(handshakeMessage(Msg.build(&msg_buf, spki, 1))) == null);
        try testing.expectEqual(State.client_certificate_verify, s.state);
        try testing.expectEqualSlices(u8, spki, s.peerLeaf());
        try testing.expect(s.peer_raw);
        // The RFC's CertificateVerify signed a transcript with the X.509
        // Certificate in it: under the raw key it is a signature that does
        // not verify (decrypt_error) — the key itself was taken.
        try testing.expectError(error.DecryptError, s.onHandshake(handshakeMessage(&kat.rfc8448_s6_client_certificate_verify)));
    }
    {
        // Two entries.
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        s.client_cert_type = cert_type_raw_public_key;
        try testing.expectError(error.BadCertificate, s.onHandshake(handshakeMessage(Msg.build(&msg_buf, spki, 2))));
    }
    {
        // A key the allowlist does not hold; a certificate where the key
        // belongs.
        allowed[0] = (try x509.spkiOf(&certs.p256_cert)).der;
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        s.client_cert_type = cert_type_raw_public_key;
        try testing.expectError(error.AccessDenied, s.onHandshake(handshakeMessage(Msg.build(&msg_buf, spki, 1))));
        s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        s.client_cert_type = cert_type_raw_public_key;
        try testing.expectError(error.BadCertificate, s.onHandshake(handshakeMessage(cert_msg)));
    }
}

test "RFC 8448 §6: the client's Certificate and CertificateVerify (RSA-PSS) verify" {
    const kat = @import("message_kat_vectors.zig");
    var prng = std.Random.DefaultPrng.init(1);
    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock } };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .client_auth = &auth };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [4096]u8 = undefined;
    var peer: [peerBufferLen(clientauth.default_max_leaf_len)]u8 = undefined;
    // The leaf: certificate_list at 4 + 1 + 3, its cert_data length first.
    const cert_msg = &kat.rfc8448_s6_client_certificate;
    const leaf = cert_msg[11..][0..std.mem.readInt(u24, cert_msg[8..11], .big)];
    {
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        try testing.expect(try s.onHandshake(handshakeMessage(cert_msg)) == null);
        try testing.expectEqual(null, s.peerCertificate()); // not before its CertificateVerify
        try testing.expect(try s.onHandshake(handshakeMessage(&kat.rfc8448_s6_client_certificate_verify)) == null);
        try testing.expectEqual(State.client_finished, s.state);
        try testing.expectEqualSlices(u8, leaf, s.peerCertificate().?);
        // The client's Finished, over the transcript through its
        // CertificateVerify, under the RFC's client handshake secret.
        s.client_handshake_secret[0..32].* = kat.rfc8448_s6_client_handshake_secret;
        try testing.expect((try s.onHandshake(handshakeMessage(&kat.rfc8448_s6_client_finished))).? == .handshake_done);
        try testing.expect(s.isConnected());
    }
    // One signature octet off: decrypt_error.
    {
        var cv = kat.rfc8448_s6_client_certificate_verify;
        cv[cv.len - 1] ^= 1;
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        _ = try s.onHandshake(handshakeMessage(cert_msg));
        try testing.expectError(error.DecryptError, s.onHandshake(handshakeMessage(&cv)));
    }
    // A scheme the server did not ask for, and RSA PKCS#1 v1.5 (asked for,
    // for certificates only): illegal_parameter.
    for ([_]struct { []const u16, u16 }{ .{ &.{0x0403}, 0x0804 }, .{ &.{ 0x0804, 0x0401 }, 0x0401 } }) |c| {
        auth.schemes = c[0];
        var cv = kat.rfc8448_s6_client_certificate_verify;
        std.mem.writeInt(u16, cv[4..6], c[1], .big);
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        _ = try s.onHandshake(handshakeMessage(cert_msg));
        try testing.expectError(error.IllegalParameter, s.onHandshake(handshakeMessage(&cv)));
    }
    auth.schemes = &default_client_auth_schemes;
    // A leaf whose keyUsage does not allow signing (the client CA's:
    // keyCertSign, cRLSign), whatever the verifier says.
    {
        const client_certs = @import("client_certs.zig");
        const ca = &client_certs.ca_cert;
        var msg: [4 + 1 + 3 + 3 + ca.len + 2]u8 = undefined;
        msg[0] = 11;
        std.mem.writeInt(u24, msg[1..4], msg.len - 4, .big);
        msg[4] = 0;
        std.mem.writeInt(u24, msg[5..8], 3 + ca.len + 2, .big);
        std.mem.writeInt(u24, msg[8..11], ca.len, .big);
        @memcpy(msg[11..][0..ca.len], ca);
        msg[msg.len - 2] = 0;
        msg[msg.len - 1] = 0;
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        try testing.expectError(error.UnsupportedCertificate, s.onHandshake(handshakeMessage(&msg)));
        try testing.expectEqual(alert.Description.unsupported_certificate, alertFor(error.UnsupportedCertificate).?);
    }
    // Out of order: a Finished where the Certificate belongs, and where
    // the CertificateVerify belongs.
    {
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        try testing.expectError(error.UnexpectedMessage, s.onHandshake(handshakeMessage(&kat.rfc8448_s6_client_finished)));
    }
    {
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        _ = try s.onHandshake(handshakeMessage(cert_msg));
        try testing.expectError(error.UnexpectedMessage, s.onHandshake(handshakeMessage(&kat.rfc8448_s6_client_finished)));
    }
}

test "an ML-DSA-65 client leaf: over the default cap, taken under a larger ClientAuth.max_leaf_len" {
    const gpa = testing.allocator;
    const v = @import("root.zig").testKeyVector("mldsa65-seed");
    var pair: @import("keys.zig").CertKeyPair = undefined;
    try pair.fromPem(gpa, v.cert_pem, v.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    const leaf = ck.chain[0];
    try testing.expect(leaf.len > clientauth.default_max_leaf_len);
    const msg = try gpa.alloc(u8, 4 + 1 + 3 + 3 + leaf.len + 2);
    defer gpa.free(msg);
    msg[0] = 11;
    std.mem.writeInt(u24, msg[1..4], @intCast(msg.len - 4), .big);
    msg[4] = 0;
    std.mem.writeInt(u24, msg[5..8], @intCast(3 + leaf.len + 2), .big);
    std.mem.writeInt(u24, msg[8..11], @intCast(leaf.len), .big);
    @memcpy(msg[11..][0..leaf.len], leaf);
    @memset(msg[msg.len - 2 ..], 0);

    var prng = std.Random.DefaultPrng.init(3);
    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock }, .schemes = &.{0x0905} };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .client_auth = &auth };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [4096]u8 = undefined;
    const peer = try gpa.alloc(u8, peerBufferLen(8192));
    defer gpa.free(peer);
    {
        var s = rfc8448S6Server(&cfg, &joiner, &out, peer);
        try testing.expectError(error.BadCertificate, s.onHandshake(handshakeMessage(msg)));
    }
    auth.max_leaf_len = 8192;
    var s = rfc8448S6Server(&cfg, &joiner, &out, peer);
    try testing.expect(try s.onHandshake(handshakeMessage(msg)) == null);
    const th = s.transcript.sha256.currentHash();
    var cv: [4 + 4 + certverify.max_signature_len]u8 = undefined;
    const sig = try certverify.sign(.mldsa65, ck.key.?, .client, &th, prng.random(), cv[8..]);
    cv[0] = 15;
    std.mem.writeInt(u24, cv[1..4], @intCast(4 + sig.len), .big);
    std.mem.writeInt(u16, cv[4..6], 0x0905, .big);
    std.mem.writeInt(u16, cv[6..8], @intCast(sig.len), .big);
    try testing.expect(try s.onHandshake(handshakeMessage(cv[0 .. 8 + sig.len])) == null);
    try testing.expectEqualSlices(u8, leaf, s.peerCertificate().?);
    try testing.expectEqual(@as(?u16, 0x0905), s.peerSignatureScheme());
}

test "client authentication without a large enough peer buffer: internal_error at the ClientHello" {
    var prng = std.Random.DefaultPrng.init(4);
    const auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock } };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .client_auth = &auth };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [16384]u8 = undefined;
    var peer: [peerBufferLen(clientauth.default_max_leaf_len)]u8 = undefined;
    const rec = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(rec);
    for ([_][]u8{ &.{}, peer[0 .. peer.len - 1], &peer }) |buf| {
        var s: Server = .init(&cfg, &joiner, &out);
        s.setPeerBuffer(buf);
        defer s.deinit();
        if (buf.len == peer.len) {
            try testing.expect((try s.feed(rec)).event == .need_more);
        } else try testing.expectError(error.InternalError, s.feed(rec));
    }
}

test "minOutputLen covers the largest first flight: ML-KEM-1024's share, an ML-DSA-87 leaf, a 255-octet ALPN name" {
    const gpa = testing.allocator;
    const v = @import("root.zig").testKeyVector("mldsa87-seed");
    var pair: @import("keys.zig").CertKeyPair = undefined;
    try pair.fromPem(gpa, v.cert_pem, v.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    var prng = std.Random.DefaultPrng.init(7);
    const proto: [255]u8 = @splat('a');
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .groups = &.{kex.mlkem1024_group}, .alpn_protocols = &.{&proto}, .random = prng.random() };
    var kp: kex.KeyPair = undefined;
    try kex.generate(kex.mlkem1024_group, prng.random(), &kp);
    const joiner = try gpa.alloc(u8, inbound.Joiner.bufferLen(inbound.default_max_message));
    defer gpa.free(joiner);
    const out = try gpa.alloc(u8, minOutputLen(&cfg, &ck));
    defer gpa.free(out);
    var s: Server = undefined;
    try accept(&s, &cfg, joiner, out, .{ .groups = &.{kex.mlkem1024_group}, .shares = &.{.{ kex.mlkem1024_group, kp.public[0..kp.public_len] }}, .sig_algs = &.{0x0906}, .alpn = &.{&proto} });
    defer s.deinit();
}

// ── tests added for the 2026-10 mutation run (appended: the mutation inserter is line-anchored) ──

const hpke = @import("hpke");

/// A `Peer` whose first hello and configuration are the caller's.
const PeerOpts = struct {
    hello: Hello = .{},
    extract: bool = false,
    ja4: bool = false,
    dynamic: ?DynamicRecords = null,
};

fn createPeerWith(o: PeerOpts) !*Peer {
    const p = try testing.allocator.create(Peer);
    errdefer testing.allocator.destroy(p);
    p.prng = .init(1);
    p.cfg = .{ .certificate = .{ .fixed = testKey() }, .random = p.prng.random(), .enable_secret_extraction = o.extract, .ja4 = o.ja4, .dynamic_records = o.dynamic };
    p.s = .init(&p.cfg, &p.joiner, &p.out);
    p.s.setPeerBuffer(&test_peer_buf);
    const rec = try buildRecord(testing.allocator, o.hello);
    defer testing.allocator.free(rec);
    _ = try p.s.feed(rec);
    const th = p.s.transcript.sha256.currentHash();
    var fk: [32]u8 = undefined;
    ks.deriveFinishedKey(S256.Hkdf, 32, &fk, p.s.client_handshake_secret[0..32]);
    var fin: [36]u8 = undefined;
    fin[0..4].* = .{ 20, 0, 0, 32 };
    tls13.keyschedule.computeFinishedVerifyData(S256.Hmac, fin[4..36], &fk, &th);
    var hs: record.Protection = undefined;
    try hs.init(.aes_128_gcm_sha256, p.s.client_handshake_secret[0..32]);
    @memcpy(p.in[5..][0..fin.len], &fin);
    const r = try p.s.feed(try hs.seal(&p.in, fin.len, .handshake, 0));
    try testing.expect(r.event == .handshake_done);
    p.tx_secret = p.s.client_application_secret[0..32].*;
    p.rx_secret = p.s.server_application_secret[0..32].*;
    try p.tx.init(.aes_128_gcm_sha256, &p.tx_secret);
    try p.rx.init(.aes_128_gcm_sha256, &p.rx_secret);
    p.s.discardOutput(p.s.pendingOutput().len);
    return p;
}

/// The extension `ext_type` of the EncryptedExtensions in the server's
/// queued first flight (null: it carries none). The flight is opened with
/// the server's handshake key: `prefix` is the transcript before the
/// ServerHello (the ClientHello message, AES-128-GCM-SHA256 and no
/// HelloRetryRequest), the ServerHello the last plaintext handshake record.
fn eeExtension(s: *Server, prefix: []const u8, ext_type: u16, buf: []u8) !?[]const u8 {
    const p = s.pendingOutput();
    @memcpy(buf[0..p.len], p);
    var hash = Sha256.init(.{});
    hash.update(prefix);
    var at: usize = 0;
    while (at < p.len) {
        const h = record.parseHeader(buf[at..][0..5]);
        if (h.content_type == .handshake) hash.update(buf[at + 5 ..][0..h.length]);
        at += 5 + h.length;
    }
    const th = hash.finalResult();
    var c_hs: [32]u8 = undefined;
    var s_hs: [32]u8 = undefined;
    ks.deriveHandshakeTrafficSecrets(S256.Hkdf, &c_hs, &s_hs, s.handshake_secret[0..32], &th);
    var rx: record.Protection = undefined;
    try rx.init(.aes_128_gcm_sha256, &s_hs);
    at = 0;
    while (at < p.len) {
        const h = record.parseHeader(buf[at..][0..5]);
        const start = at;
        at += 5 + h.length;
        if (h.content_type != .application_data) continue;
        // The first protected record opens with the EncryptedExtensions.
        const o = try rx.open(buf[start..at]);
        try testing.expectEqual(@as(u8, 8), o.content[0]);
        var ex = o.content[4..];
        ex = ex[2..][0..std.mem.readInt(u16, ex[0..2], .big)];
        while (ex.len >= 4) {
            const t = std.mem.readInt(u16, ex[0..2], .big);
            const n = std.mem.readInt(u16, ex[2..4], .big);
            if (t == ext_type) return ex[4..][0..n];
            ex = ex[4 + n ..];
        }
        return null;
    }
    return error.NoEncryptedExtensions;
}

/// `Server.setPeerBuffer`'s: serialize reads `peerLeaf` even without a client certificate.
var test_peer_buf: [ticket_head_len]u8 = undefined;

const move_key: [32]u8 = @splat(0x61);

/// A server resumed from a blob.
const Moved = struct {
    joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8,
    out: [32 * 1024]u8,
    peer: [64]u8,
    s: Server,

    fn destroy(m: *Moved) void {
        m.s.deinit();
        testing.allocator.destroy(m);
    }
};

/// `p` serialized and resumed in a new server over the same configuration.
fn moveServer(p: *Peer, context: []const u8) !*Moved {
    const m = try testing.allocator.create(Moved);
    errdefer testing.allocator.destroy(m);
    var blob: [Server.serializedLen(0)]u8 = undefined;
    const sealed = try p.s.serialize(&blob, &move_key, context);
    try testing.expectEqual(blob.len, sealed.len);
    try Server.deserialize(&m.s, &p.cfg, &m.joiner, &m.out, &m.peer, sealed, &move_key, context);
    return m;
}

test "serialize: not before the handshake, after a close, with output or input pending, a KeyUpdate due, a slot open, nor on QUIC" {
    var blob: [Server.serializedLen(0)]u8 = undefined;
    // The handshake is under way (its flight queued).
    {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .enable_secret_extraction = true };
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = undefined;
        try accept(&s, &cfg, &joiner, &out, .{});
        defer s.deinit();
        try testing.expectError(error.NotConnected, s.serialize(&blob, &move_key, ""));
    }
    const Case = enum { quic, closed, peer_closed, pending, key_update, half_message, open_slot, context };
    const quic: Quic = .{ .transport_parameters = "TP" };
    const long_context: [Server.max_blob_context_len + 1]u8 = @splat('c');
    for ([_]Case{ .quic, .closed, .peer_closed, .pending, .key_update, .half_message, .open_slot, .context }) |c| {
        const p = try createPeerWith(.{ .extract = true });
        defer p.destroy();
        var want: Server.SerializeError = error.NotQuiescent;
        var context: []const u8 = "";
        switch (c) {
            .quic => {
                p.cfg.quic = &quic;
                want = error.WrongTransport;
            },
            .closed => {
                try p.s.close();
                p.s.discardOutput(p.s.pendingOutput().len);
                want = error.NotConnected;
            },
            .peer_closed => {
                try testing.expect((try p.send(.alert, &.{ 1, 0 })).event == .peer_closed);
                p.s.discardOutput(p.s.pendingOutput().len);
                want = error.NotConnected;
            },
            .pending => _ = try p.s.write("x"),
            .key_update => p.s.tx_update = .update_not_requested,
            // A KeyUpdate whose body has not arrived.
            .half_message => try testing.expect((try p.send(.handshake, &.{ 24, 0, 0, 1 })).event == .need_more),
            .open_slot => _ = try p.s.writeSlot(),
            .context => {
                context = &long_context;
                want = error.ContextTooLong;
            },
        }
        try testing.expectError(want, p.s.serialize(&blob, &move_key, context));
    }
}

test "deserialize: a QUIC configuration is refused; a blob with no client certificate and a 255-octet context goes through, a longer context does not" {
    const p = try createPeerWith(.{ .extract = true });
    defer p.destroy();
    var context: [Server.max_blob_context_len + 1]u8 = @splat('c');
    var blob: [Server.serializedLen(0)]u8 = undefined;
    const sealed = try p.s.serialize(&blob, &move_key, context[0..Server.max_blob_context_len]);
    // No client certificate: the fixed part and nothing behind it.
    try testing.expectEqual(Server.serializedLen(0), sealed.len);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var peer: [64]u8 = undefined;
    var copy = blob;
    var scratch: Server = undefined;
    const quic: Quic = .{ .transport_parameters = "TP" };
    var quic_cfg = p.cfg;
    quic_cfg.quic = &quic;
    try testing.expectError(error.ConfigMismatch, Server.deserialize(&scratch, &quic_cfg, &joiner, &out, &peer, &copy, &move_key, context[0..Server.max_blob_context_len]));
    copy = blob;
    try testing.expectError(error.BadBlob, Server.deserialize(&scratch, &p.cfg, &joiner, &out, &peer, &copy, &move_key, &context));
    copy = blob;
    var moved: Server = undefined;
    try Server.deserialize(&moved, &p.cfg, &joiner, &out, &peer, &copy, &move_key, context[0..Server.max_blob_context_len]);
    defer moved.deinit();
    try testing.expect(moved.isConnected());
}

test "serialize round trip: ECH accepted, JA4, the client's record_size_limit and the dynamic-record ramp go along" {
    // ECH (the state a full exchange leaves; the exchange is tested below).
    {
        const p = try createPeerWith(.{ .extract = true });
        defer p.destroy();
        try testing.expect(!p.s.echAccepted());
        p.s.ech_state = .accepted;
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expect(m.s.echAccepted());
    }
    {
        const p = try createPeerWith(.{ .extract = true, .ja4 = true, .hello = .{ .sni = "example.com", .alpn = &.{"h2"} } });
        defer p.destroy();
        const before = p.s.ja4().?.*;
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expectEqualSlices(u8, &before, m.s.ja4().?);
    }
    // RFC 8449: records within the limit, before and after the move.
    {
        const p = try createPeerWith(.{ .extract = true, .hello = .{ .record_size_limit = 1000 } });
        defer p.destroy();
        try testing.expectEqual(@as(u16, 999), p.s.recordLen());
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expectEqual(@as(?u16, 1000), m.s.peerRecordSizeLimit());
        try testing.expectEqual(@as(u16, 999), m.s.recordLen());
    }
    // A connection past `boost_after` stays at full records (also with a
    // clock far past the last write: no record was written since the move);
    // a fresh one stays small.
    const FarClock = struct {
        fn now(_: ?*anyopaque) i64 {
            return 1_000_000;
        }
    };
    const dyn: DynamicRecords = .{ .segment_len = 100, .boost_after = 250, .clock = .{ .now_ms = FarClock.now } };
    {
        const p = try createPeerWith(.{ .extract = true, .dynamic = dyn });
        defer p.destroy();
        try testing.expectEqual(@as(u16, 100), p.s.recordLen());
        p.s.dyn_sent = dyn.boost_after;
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expectEqual(@as(u16, record.max_plaintext_len), m.s.recordLen());
    }
    {
        const p = try createPeerWith(.{ .extract = true, .dynamic = dyn });
        defer p.destroy();
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expectEqual(@as(u16, 100), m.s.recordLen());
    }
}

test "deserialize: the peer buffer must hold the head and the client's certificate, which the blob must carry whole" {
    const p = try createPeerWith(.{ .extract = true });
    defer p.destroy();
    var blob: [Server.serializedLen(0)]u8 = undefined;
    const context = "ctx";
    const sealed = try p.s.serialize(&blob, &move_key, context);
    // The same blob declaring a client leaf of `declared` octets and carrying
    // `carried`: open it, change the length and the tail, seal it again (the
    // format is `serializeBody`'s).
    const Craft = struct {
        fn make(out: []u8, sealed_: []const u8, declared: u16, carried: usize) ![]u8 {
            @memcpy(out[0..sealed_.len], sealed_);
            var ad: [Server.blob_ad.len + 1 + Server.max_blob_context_len]u8 = undefined;
            const old_pt = out[13 .. sealed_.len - 16];
            try aesgcm.Aes256Gcm.decryptInto(old_pt, old_pt, sealed_[sealed_.len - 16 ..][0..16].*, Server.blobAd(&ad, context), sealed_[1..13].*, &move_key);
            const pt = out[13..][0 .. Server.blob_fixed + carried];
            // The tail of the fixed part holds peer_auth_ms, the two
            // certificate types, the limit, the early-data reason, the dynamic
            // flag, the JA4 and the reserved octets: 54 octets behind peer_len.
            const peer_len_at = Server.blob_fixed - 54 - 2;
            std.mem.writeInt(u16, pt[peer_len_at..][0..2], declared, .big);
            @memset(pt[Server.blob_fixed..], 0xcc);
            aesgcm.Aes256Gcm.encryptInto(pt, out[13 + pt.len ..][0..16], pt, Server.blobAd(&ad, context), out[1..13].*, &move_key);
            return out[0 .. 13 + pt.len + 16];
        }
    };
    var big: [Server.serializedLen(11)]u8 = undefined;
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var peer: [ticket_head_len + 10]u8 = undefined;
    var s: Server = undefined;
    // One octet short of the head and the leaf.
    var crafted = try Craft.make(&big, sealed, 10, 10);
    try testing.expectError(error.ConfigMismatch, Server.deserialize(&s, &p.cfg, &joiner, &out, peer[0 .. peer.len - 1], crafted, &move_key, context));
    // A leaf shorter or longer than the length says.
    for ([_]usize{ 9, 11 }) |carried| {
        crafted = try Craft.make(&big, sealed, 10, carried);
        try testing.expectError(error.BadBlob, Server.deserialize(&s, &p.cfg, &joiner, &out, &peer, crafted, &move_key, context));
    }
    crafted = try Craft.make(&big, sealed, 10, 10);
    try Server.deserialize(&s, &p.cfg, &joiner, &out, &peer, crafted, &move_key, context);
    defer s.deinit();
    try testing.expectEqual(@as(u16, 10), s.peer_len);
    try testing.expect(s.isConnected());
}

test "findShare: many shares and groups pick the same share; duplicates, unlisted and obsolete groups are refused" {
    const be = std.mem.nativeToBig;
    var groups: [400]u16 = undefined;
    var gbuf: [800]u8 = undefined;
    var sbuf: [400 * 5]u8 = undefined;
    // Groups 0x4000.. listed in reverse; shares for all of them, 1 octet each.
    for (&groups, 0..) |*g, i| g.* = @intCast(0x4000 + (399 - i));
    for (groups, 0..) |g, i| std.mem.writeInt(u16, gbuf[i * 2 ..][0..2], g, .big);
    var at: usize = 0;
    for (0..400) |i| {
        const g: u16 = @intCast(0x4000 + i);
        sbuf[at..][0..2].* = std.mem.toBytes(be(u16, g));
        sbuf[at + 2 ..][0..2].* = std.mem.toBytes(be(u16, 1));
        sbuf[at + 4] = @truncate(i);
        at += 5;
    }
    const gs: hello.U16Iter = .{ .rest = &gbuf };
    const shares: hello.KeyShareIter = .{ .rest = sbuf[0..at] };
    const got = (try Server.findShare(shares, gs, 0x4000 + 123)).?;
    try testing.expectEqualSlices(u8, &.{123}, got);
    try testing.expectEqual(@as(?[]const u8, null), try Server.findShare(shares, gs, 0x5000));
    // Duplicate group, one share for a group not listed, an obsolete one.
    const dup = [_]u8{ 0x40, 0x00, 0, 1, 1, 0x40, 0x00, 0, 1, 2 };
    try testing.expectError(error.IllegalParameter, Server.findShare(.{ .rest = &dup }, gs, 0x4000));
    const unlisted = [_]u8{ 0x60, 0x00, 0, 1, 1 };
    try testing.expectError(error.IllegalParameter, Server.findShare(.{ .rest = &unlisted }, gs, 0x4000));
    const obsolete = [_]u8{ 0x00, 0x05, 0, 1, 1 };
    const og = [_]u8{ 0x00, 0x05 };
    try testing.expectError(error.IllegalParameter, Server.findShare(.{ .rest = &obsolete }, .{ .rest = &og }, 0x4000));
}

test "setQuicResumptionData: 255 octets are accepted, 256 are an error" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "TP" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [8192]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const data: [256]u8 = @splat(7);
    try s.setQuicResumptionData(data[0..255]);
    try testing.expectEqual(@as(usize, 255), s.quic_resumption_data.len);
    try testing.expectError(error.ResumptionDataTooLong, s.setQuicResumptionData(&data));
    try testing.expectEqual(@as(usize, 255), s.quic_resumption_data.len);
}

test "commitWrite past the slot is OutputFull and seals nothing; abandonWrite clamps" {
    const p = try createPeerWith(.{});
    defer p.destroy();
    const slot = try p.s.writeSlot();
    @memset(slot, 'x');
    try testing.expectError(error.OutputFull, p.s.commitWrite(slot.len + 1));
    try testing.expectEqual(@as(usize, 0), p.s.pendingOutput().len);
    // The slot is closed; a fresh one can be taken and given up with a huge n.
    _ = try p.s.writeSlot();
    p.s.abandonWrite(std.math.maxInt(usize));
    try testing.expectEqual(@as(usize, 0), p.s.pendingOutput().len);
    const again = try p.s.writeSlot();
    @memset(again, 'y');
    try p.s.commitWrite(1);
    try testing.expect(p.s.pendingOutput().len > 0);
}

test "dynamic records: full once boost_after octets are out (exactly boost_after included); a zero segment_len still moves" {
    const p = try createPeerWith(.{ .dynamic = .{ .segment_len = 100, .boost_after = 250 } });
    defer p.destroy();
    const full = p.s.out.max_fragment;
    // 100, then 200 octets; 300 octets are out by then, past 250.
    for ([_]u16{ 100, 200 }) |want| {
        try testing.expectEqual(want, p.s.recordLen());
        const slot = try p.s.writeSlot();
        try testing.expectEqual(@as(usize, want), slot.len);
        @memset(slot, 'x');
        try p.s.commitWrite(slot.len);
        p.s.discardOutput(p.s.pendingOutput().len);
    }
    try testing.expectEqual(full, p.s.recordLen());
    // Exactly boost_after octets sent.
    const q = try createPeerWith(.{ .dynamic = .{ .segment_len = 100, .boost_after = 100 } });
    defer q.destroy();
    const slot = try q.s.writeSlot();
    try testing.expectEqual(@as(usize, 100), slot.len);
    @memset(slot, 'x');
    try q.s.commitWrite(100);
    try testing.expectEqual(full, q.s.recordLen());
    // No segment: one octet, then two.
    const z = try createPeerWith(.{ .dynamic = .{ .segment_len = 0, .boost_after = 1_000_000 } });
    defer z.destroy();
    try testing.expectEqual(@as(u16, 1), z.s.recordLen());
    const one = try z.s.writeSlot();
    try testing.expectEqual(@as(usize, 1), one.len);
    one[0] = 'x';
    try z.s.commitWrite(1);
    try testing.expectEqual(@as(u16, 2), z.s.recordLen());
}

test "RFC 8449: the server's records stay within the client's limit (2^14 + 1 at most, the type octet counted); QUIC takes none" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    // (the client's limit, the content of a full record)
    for ([_][2]u16{ .{ 64, 63 }, .{ 100, 99 }, .{ 16384, 16383 }, .{ 16385, 16384 }, .{ 0xffff, 16384 } }) |c| {
        var s: Server = undefined;
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        const out = try testing.allocator.alloc(u8, 64 * 1024);
        defer testing.allocator.free(out);
        try accept(&s, &cfg, &joiner, out, .{ .record_size_limit = c[0] });
        defer s.deinit();
        try testing.expectEqual(c[1], s.recordLen());
    }
    // The extension is echoed (2^14 + 1) to a client that sent one only.
    for ([_]?u16{ 1000, null }) |limit| {
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .record_size_limit = limit });
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        var buf: [32 * 1024]u8 = undefined;
        const echoed = try eeExtension(&s, rec[5..], 28, &buf);
        if (limit != null) {
            try testing.expectEqualSlices(u8, &.{ 0x40, 0x01 }, echoed.?);
        } else try testing.expect(echoed == null);
    }
    // QUIC has no records: the client's limit is not kept, not echoed.
    const quic: Quic = .{ .transport_parameters = "TP" };
    const qcfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&qcfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "client", .record_size_limit = 1000 });
    defer testing.allocator.free(rec);
    _ = try s.quicFeed(.initial, rec[5..]);
    try testing.expectEqual(@as(?u16, null), s.peerRecordSizeLimit());
    s.discardOutput(s.quicOutput().?.data.len);
    try testing.expect(std.mem.indexOf(u8, s.quicOutput().?.data, &.{ 0, 28, 0, 2 }) == null);
}

test "minOutputLen counts the records of the smallest record_size_limit for a long chain" {
    var prng = std.Random.DefaultPrng.init(1);
    const blob: [4096]u8 = @splat(0xab);
    const chain: [3][]const u8 = @splat(&blob);
    var ck = testKey().*;
    ck.chain = &chain;
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    // Without client authentication or tickets: the flight, and the one
    // record the request's slot adds.
    try testing.expect(minOutputLen(&cfg, &ck) >= firstFlightLen(&ck, min_record_size_limit - 1) + record.header_len + 1 + record.tag_len);
}

test "offloaded key: signatureFailed outside a wait changes nothing; an empty signature is refused even unverified" {
    var prng = std.Random.DefaultPrng.init(1);
    // Before any hello.
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        s.signatureFailed();
        try testing.expectEqual(State.client_hello, s.state);
        try testing.expectEqual(@as(usize, 0), s.pendingOutput().len);
    }
    // Connected.
    {
        const p = try Peer.create();
        defer p.destroy();
        p.s.signatureFailed();
        try testing.expect(p.s.isConnected());
        try testing.expectEqual(@as(usize, 0), p.s.pendingOutput().len);
    }
    // Failed already: no second alert.
    {
        var r: OffloadRun = undefined;
        try r.start(true);
        defer r.s.deinit();
        r.s.signatureFailed();
        const queued = r.s.pendingOutput().len;
        r.s.signatureFailed();
        try testing.expectEqual(State.failed, r.s.state);
        try testing.expectEqual(queued, r.s.pendingOutput().len);
    }
    // Not verifying does not mean taking nothing.
    {
        var r: OffloadRun = undefined;
        try r.start(false);
        defer r.s.deinit();
        try testing.expectError(error.InternalError, r.s.provideSignature(""));
        try testing.expectEqual(State.failed, r.s.state);
    }
}

test "offloaded key: a raw public key leaf is verified as the SubjectPublicKeyInfo it is" {
    const spki = (try x509.spkiOf(&certs.p256_cert)).der;
    const chain = [1][]const u8{spki};
    const ck: CertifiedKey = .{ .chain = &chain, .key = null, .raw_public_key = true, .offload = .{ .schemes = &.{0x0403}, .verify = true } };
    try ck.check();
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .server_cert_types = &.{ 0, 2 } });
    defer testing.allocator.free(rec);
    try testing.expect((try s.feed(rec)).event == .signature_needed);
    const req = s.signatureRequest().?;
    var buf: [certverify.max_signature_len]u8 = undefined;
    const sig = try certverify.signContent(.ecdsa_secp256r1_sha256, testKey().key.?, req.message, null, &buf);
    try s.provideSignature(sig);
    try testing.expectEqual(State.client_finished, s.state);
}

test "offloaded key: the signer's first scheme that certverify knows and the client offers" {
    // 0x0401 (RSA PKCS#1) is the client's and the signer's, and no scheme of ours.
    const off: CertifiedKey = .{ .chain = &test_chain, .key = null, .offload = .{ .schemes = &.{ 0x0401, 0x0403 } } };
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &off }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .sig_algs = &.{ 0x0401, 0x0403 } });
    defer testing.allocator.free(rec);
    try testing.expect((try s.feed(rec)).event == .signature_needed);
    try testing.expectEqual(@as(u16, 0x0403), s.signatureRequest().?.scheme);
}

test "RFC 9345: the credential's scheme needs a key, or a signer, that makes it" {
    var t: TestDc = undefined;
    try t.init();
    var prng = std.Random.DefaultPrng.init(1);
    const h: Hello = .{ .dc_schemes = &.{0x0807}, .sig_algs = &.{0x0403} };
    // The leaf's P-256 key beside an Ed25519 credential.
    var ck = t.certifiedKey();
    ck.key = testKey().key;
    var r = try refuse(h, .{ .certificate = .{ .fixed = &ck }, .random = prng.random() });
    try testing.expectEqual(error.HandshakeFailure, r.err);
    // A signer that makes ECDSA only.
    ck = t.certifiedKey();
    ck.key = null;
    ck.offload = .{ .schemes = &.{0x0403} };
    try ck.check();
    r = try refuse(h, .{ .certificate = .{ .fixed = &ck }, .random = prng.random() });
    try testing.expectEqual(error.HandshakeFailure, r.err);
}

test "CertifiedKey.check: a delegated credential valid exactly 7 days is taken; beside a raw public key, or with extensions past their length, it is not" {
    var t: TestDc = undefined;
    try t.init();
    var raw: [600]u8 = undefined;
    const spki = delegated.spkiEd25519(&t.spki, &t.ed.public_key.bytes);
    var ck = t.certifiedKey();
    ck.delegated_credential = try delegated.issue(&raw, test_chain[0], testKey().key.?, 0x0403, spki, 0x0807, delegated.max_valid_time_s, null);
    try ck.check();
    try ck.checkDelegatedKey();
    ck.delegated_credential = try delegated.issue(&raw, test_chain[0], testKey().key.?, 0x0403, spki, 0x0807, delegated.max_valid_time_s + 1, null);
    try testing.expectError(error.DelegatedCredential, ck.check());
    try testing.expectError(error.ValidTooLong, ck.checkDelegatedKey());
    // RFC 9345 §4.1: the credential goes in an X.509 leaf's extensions.
    const raw_chain = [1][]const u8{(try x509.spkiOf(&certs.p256_cert)).der};
    ck = t.certifiedKey();
    ck.chain = &raw_chain;
    ck.raw_public_key = true;
    try testing.expectError(error.DelegatedCredential, ck.check());
    // The extension's header counts: 4 + 65533 octets do not fit 2^16 - 1.
    const dc = try testing.allocator.alloc(u8, 65533);
    defer testing.allocator.free(dc);
    @memset(dc, 0xaa);
    std.mem.writeInt(u32, dc[0..4], 60, .big);
    std.mem.writeInt(u16, dc[4..6], 0x0403, .big);
    std.mem.writeInt(u24, dc[6..9], 65519, .big);
    std.mem.writeInt(u16, dc[9 + 65519 ..][0..2], 0x0403, .big);
    std.mem.writeInt(u16, dc[9 + 65519 + 2 ..][0..2], 1, .big);
    ck = t.certifiedKey();
    ck.delegated_credential = dc;
    try testing.expectError(error.LeafExtensionsTooLong, ck.check());
}

// ── ECH (RFC 9849) from the client's side ──

/// The server with an ECH key, and an HPKE sender to it.
const EchTest = struct {
    prng: std.Random.DefaultPrng,
    kp: std.crypto.dh.X25519.KeyPair,
    config_buf: [1100]u8,
    config: []u8,
    keys: [1]ech.Key,
    keys_cfg: ech.Ech,
    cfg: Config,
    joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8,
    out: [32 * 1024]u8,
    ebuf: []u8,
    s: Server,
    sender: hpke.Setup(hpke.X25519Kem, aesgcm.Aes128Gcm, 32),
    sender256: hpke.Setup(hpke.X25519Kem, aesgcm.Aes256Gcm, 32),
    sender_chacha: hpke.Setup(hpke.X25519Kem, @import("chachapoly").ChaCha20Poly1305, 32),

    const Opts = struct {
        /// The config's (KDF, AEAD) list, raw (default: HKDF-SHA256 with the three AEADs).
        suites: ?[12]u8 = null,
        retry: bool = true,
        max_len: u16 = 8192,
        ja4: bool = false,
        /// The config's KEM id (the KEM stays X25519: only the config's claim changes).
        kem_id: u16 = ech.kem_x25519,
        /// Pad the config with extensions to this many octets in all.
        config_len: ?usize = null,
    };

    fn create(o: Opts) !*EchTest {
        const t = try testing.allocator.create(EchTest);
        errdefer testing.allocator.destroy(t);
        t.prng = .init(1);
        t.kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(3));
        t.config = try ech.makeConfig(&t.config_buf, 9, &t.kp.public_key, "public.example", 0);
        // version, length, config_id, KEM, public key (length, 32), then the suites' length.
        if (o.suites) |suites| @memcpy(t.config[4 + 1 + 2 + 2 + 32 + 2 ..][0..12], &suites);
        if (o.kem_id != ech.kem_x25519) std.mem.writeInt(u16, t.config[4 + 1 ..][0..2], o.kem_id, .big);
        if (o.config_len) |total| {
            const cur = t.config.len;
            std.mem.writeInt(u16, t.config[2..4], @intCast(total - 4), .big);
            std.mem.writeInt(u16, t.config[cur - 2 ..][0..2], @intCast(total - cur), .big);
            @memset(t.config_buf[cur..total], 0);
            t.config = t.config_buf[0..total];
        }
        t.keys = .{.{ .config = t.config, .private_key = &t.kp.secret_key, .retry = o.retry }};
        t.keys_cfg = .{ .keys = &t.keys, .max_client_hello_len = o.max_len };
        t.cfg = .{ .certificate = .{ .fixed = testKey() }, .random = t.prng.random(), .ech = &t.keys_cfg, .ja4 = o.ja4 };
        t.ebuf = try testing.allocator.alloc(u8, ech.bufferLen(o.max_len));
        errdefer testing.allocator.free(t.ebuf);
        t.s = .init(&t.cfg, &t.joiner, &t.out);
        t.s.setEchBuffer(t.ebuf);
        var info: [8 + 1100]u8 = undefined;
        @memcpy(info[0..8], "tls ech\x00");
        @memcpy(info[8..][0..t.config.len], t.config);
        const eph = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(0x55));
        try hpke.schedule.setupBaseSDeterministic(hpke.X25519Kem, aesgcm.Aes128Gcm, 32, &t.sender, t.kp.public_key, &eph, info[0 .. 8 + t.config.len]);
        try hpke.schedule.setupBaseSDeterministic(hpke.X25519Kem, aesgcm.Aes256Gcm, 32, &t.sender256, t.kp.public_key, &eph, info[0 .. 8 + t.config.len]);
        try hpke.schedule.setupBaseSDeterministic(hpke.X25519Kem, @import("chachapoly").ChaCha20Poly1305, 32, &t.sender_chacha, t.kp.public_key, &eph, info[0 .. 8 + t.config.len]);
        return t;
    }

    fn destroy(t: *EchTest) void {
        t.s.deinit();
        testing.allocator.free(t.ebuf);
        testing.allocator.destroy(t);
    }

    /// The ClientHelloOuter record around the sealed `inner`.
    fn clientHello(t: *EchTest, outer: Hello, inner: Hello, o: EchOffer) ![]u8 {
        const gpa = testing.allocator;
        var ih = inner;
        ih.ech = o.inner_ech;
        ih.session_id = "";
        const irec = try buildRecord(gpa, ih);
        defer gpa.free(irec);
        // EncodedClientHelloInner: the body of the inner hello (no session id).
        const plain = o.plaintext orelse irec[9..];
        const payload_len = plain.len + 16;
        const enc: []const u8 = o.enc orelse if (o.second) "" else &t.sender.enc;
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(gpa);
        try data.append(gpa, 0); // outer
        try data.appendSlice(gpa, &.{ @truncate(o.kdf >> 8), @truncate(o.kdf), @truncate(o.aead >> 8), @truncate(o.aead), o.config_id });
        try data.appendSlice(gpa, &.{ @truncate(enc.len >> 8), @truncate(enc.len) });
        try data.appendSlice(gpa, enc);
        try data.appendSlice(gpa, &.{ @truncate(payload_len >> 8), @truncate(payload_len) });
        try data.appendNTimes(gpa, 0, payload_len);
        var oh = outer;
        oh.ech = data.items;
        const rec = try buildRecord(gpa, oh);
        errdefer gpa.free(rec);
        // The payload is the last thing in the record; the AAD is the body
        // with it zero.
        const sealed = try gpa.alloc(u8, payload_len);
        defer gpa.free(sealed);
        switch (o.seal_aead) {
            ech.aead_aes128_gcm => try t.sender.context.seal(rec[9..], plain, sealed),
            ech.aead_aes256_gcm => try t.sender256.context.seal(rec[9..], plain, sealed),
            else => try t.sender_chacha.context.seal(rec[9..], plain, sealed),
        }
        @memcpy(rec[rec.len - payload_len ..], sealed);
        return rec;
    }
};

/// What an ECH offer varies.
const EchOffer = struct {
    kdf: u16 = 1,
    aead: u16 = 1,
    /// The AEAD the payload is really sealed with (the header's `aead` is what it claims).
    seal_aead: u16 = 1,
    config_id: u8 = 9,
    /// Null: the sender's `enc` in a first hello, none in a second.
    enc: ?[]const u8 = null,
    second: bool = false,
    /// Sealed instead of the encoded inner hello.
    plaintext: ?[]const u8 = null,
    /// The inner hello's own `encrypted_client_hello`.
    inner_ech: ?[]const u8 = &.{1},
};

fn echFeed(t: *EchTest, h: Hello) !Error!Result {
    const rec = try buildRecord(testing.allocator, h);
    defer testing.allocator.free(rec);
    return t.s.feed(rec);
}

/// A first hello that asks for P-256 with an X25519 share: ECH accepted, a HelloRetryRequest sent.
fn echFirstWithRetry(t: *EchTest) !void {
    var outer = x25519_share_first;
    outer.sni = "public.example";
    const rec = try t.clientHello(outer, x25519_share_first, .{});
    defer testing.allocator.free(rec);
    const r = try t.s.feed(rec);
    try testing.expect(r.event == .need_more);
    try testing.expectEqual(State.client_hello_retry, t.s.state);
    try testing.expect(t.s.echAccepted());
}

fn echSecondHello(t: *EchTest, o: EchOffer) !Error!Result {
    var offer = o;
    offer.second = true;
    var outer = p256_only;
    outer.sni = "public.example";
    const rec = try t.clientHello(outer, p256_only, offer);
    defer testing.allocator.free(rec);
    return t.s.feed(rec);
}

test "ECH: the offer is opened by the key of its config_id, KDF and AEAD, within max_client_hello_len; else it is declined" {
    const outer: Hello = .{ .sni = "public.example" };
    const inner: Hello = .{ .sni = "secret.example" };
    var body_len: usize = 0;
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(outer, inner, .{});
        defer testing.allocator.free(rec);
        body_len = rec.len - 9;
        _ = try t.s.feed(rec);
        try testing.expect(t.s.echAccepted());
        try testing.expectEqualStrings("secret.example", t.s.serverName().?);
    }
    // An outer hello of exactly max_client_hello_len octets is opened.
    {
        const t = try EchTest.create(.{ .max_len = @intCast(body_len) });
        defer t.destroy();
        const rec = try t.clientHello(outer, inner, .{});
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(t.s.echAccepted());
    }
    const EchCase = struct { opts: EchTest.Opts = .{}, offer: EchOffer = .{} };
    const cases = [_]EchCase{
        // One octet over max_client_hello_len.
        .{ .opts = .{ .max_len = @intCast(body_len - 1) } },
        // Another config_id, though sealed to our key.
        .{ .offer = .{ .config_id = 10 } },
        // A config without AES-128-GCM; with another KDF.
        .{ .opts = .{ .suites = .{ 0, 1, 0, 2, 0, 1, 0, 3, 0, 1, 0, 3 } } },
        .{ .opts = .{ .suites = .{ 0, 2, 0, 1, 0, 2, 0, 2, 0, 2, 0, 3 } } },
        // A KDF this server does not serve (listed by the config, offered).
        .{ .opts = .{ .suites = .{ 0, 2, 0, 1, 0, 2, 0, 2, 0, 2, 0, 3 } }, .offer = .{ .kdf = 2 } },
        // A payload of the tag alone (no encoded hello): declined unopened.
        .{ .offer = .{ .plaintext = "" } },
    };
    for (cases) |c| {
        const t = try EchTest.create(c.opts);
        defer t.destroy();
        const rec = try t.clientHello(outer, inner, c.offer);
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(!t.s.echAccepted());
        // The outer hello goes on, its SNI.
        try testing.expectEqualStrings("public.example", t.s.serverName().?);
    }
}

test "ECH: the second hello after a HelloRetryRequest keeps the suite, config_id and no enc, and opens under the same context" {
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        try echFirstWithRetry(t);
        const r = try echSecondHello(t, .{});
        _ = try r;
        try testing.expectEqual(State.client_finished, t.s.state);
        try testing.expect(t.s.echAccepted());
    }
    const changed = [_]EchOffer{ .{ .kdf = 2 }, .{ .aead = 2 }, .{ .config_id = 10 }, .{ .enc = "e" } };
    for (changed) |o| {
        const t = try EchTest.create(.{});
        defer t.destroy();
        try echFirstWithRetry(t);
        try testing.expectError(error.EchOfferChanged, try echSecondHello(t, o));
    }
    // A payload of the tag alone does not open to anything: decrypt_error.
    const t = try EchTest.create(.{});
    defer t.destroy();
    try echFirstWithRetry(t);
    try testing.expectError(error.EchDecryptionFailed, try echSecondHello(t, .{ .plaintext = "" }));
}

test "ECH: a second hello must carry the outer offer when the first was accepted" {
    // (The first hello's inner one had no SNI; a changed one is refused on its own.)
    const no_ech = p256_only;
    var inner_offer = no_ech;
    inner_offer.ech = &.{1};
    for ([_]struct { Hello, Error }{ .{ no_ech, error.MissingExtension }, .{ inner_offer, error.IllegalParameter } }) |c| {
        const t = try EchTest.create(.{});
        defer t.destroy();
        try echFirstWithRetry(t);
        try testing.expectError(c[1], try echFeed(t, c[0]));
    }
}

test "ECH: retry_configs go in the EncryptedExtensions of a declined offer, and only then" {
    var buf: [32 * 1024]u8 = undefined;
    var want: [512]u8 = undefined;
    // An offer for another config_id: the retry configs of the keys marked so.
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{}, .{ .config_id = 10 });
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(!t.s.echAccepted());
        const list = try ech.retryConfigs(&want, &t.keys_cfg);
        try testing.expectEqualSlices(u8, list, (try eeExtension(&t.s, rec[5..], ech.ext_encrypted_client_hello, &buf)).?);
    }
    // No offer at all.
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try buildRecord(testing.allocator, .{ .sni = "public.example" });
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect((try eeExtension(&t.s, rec[5..], ech.ext_encrypted_client_hello, &buf)) == null);
    }
    // An offer, but no key is marked for retry: no empty list.
    {
        const t = try EchTest.create(.{ .retry = false });
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{}, .{ .config_id = 10 });
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect((try eeExtension(&t.s, rec[5..], ech.ext_encrypted_client_hello, &buf)) == null);
    }
    // No ECH on the first hello: an inner offer on the second asks for no
    // retry_configs (it is no offer to this server); an outer one does.
    const outer_offer = [_]u8{ 0, 0, 1, 0, 1, 9, 0, 0, 0, 17 } ++ @as([17]u8, @splat(7));
    for ([_]struct { []const u8, bool }{ .{ &.{1}, false }, .{ &outer_offer, true } }) |c| {
        const t = try EchTest.create(.{});
        defer t.destroy();
        var first = x25519_share_first;
        first.sni = "public.example";
        var second = p256_only;
        second.sni = "public.example";
        second.ech = c[0];
        _ = try (try echFeed(t, first));
        try testing.expectEqual(State.client_hello_retry, t.s.state);
        _ = try (try echFeed(t, second));
        try testing.expectEqual(State.client_finished, t.s.state);
        try testing.expectEqual(c[1], t.s.ech_offered);
    }
}

test "ECH: the inner hello carries an inner offer and nothing below TLS 1.3 (GREASE versions aside)" {
    const outer_offer = [_]u8{ 0, 0, 1, 0, 1, 9, 0, 0, 0, 1, 0xaa };
    const bad = [_]EchOffer{ .{ .inner_ech = null }, .{ .inner_ech = &outer_offer } };
    for (bad) |o| {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{}, o);
        defer testing.allocator.free(rec);
        try testing.expectError(error.EchInvalidInner, t.s.feed(rec));
    }
    const t = try EchTest.create(.{});
    defer t.destroy();
    const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .versions = &.{ 0x0a0a, 0x0304 } }, .{});
    defer testing.allocator.free(rec);
    _ = try t.s.feed(rec);
    try testing.expect(t.s.echAccepted());
}

test "RFC 9849 §7.2: a backend server (no ECH keys) confirms an inner offer in the ServerHello and the HelloRetryRequest" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    const inner_random: [32]u8 = @splat(0x42);
    // ServerHello: the last 8 octets of its random, over the hello and the
    // ServerHello with them zero.
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .ech = &.{1} });
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        const p = s.pendingOutput();
        const sh_len = std.mem.readInt(u16, p[3..5], .big);
        var sh: [256]u8 = undefined;
        @memcpy(sh[0..sh_len], p[5..][0..sh_len]);
        const got = sh[30..38].*;
        @memset(sh[30..38], 0);
        var h = Sha256.init(.{});
        h.update(rec[5..]);
        h.update(sh[0..sh_len]);
        const th = h.finalResult();
        try testing.expectEqualSlices(u8, &ech.confirmation(S256.Hkdf, &inner_random, "ech accept confirmation", &th), &got);
    }
    // HelloRetryRequest: its last 8 octets, over message_hash(hello) and the
    // HelloRetryRequest with them zero.
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        var first = x25519_share_first;
        first.ech = &.{1};
        const rec = try buildRecord(testing.allocator, first);
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        const p = s.pendingOutput();
        const hrr_len = std.mem.readInt(u16, p[3..5], .big);
        var hrr: [256]u8 = undefined;
        @memcpy(hrr[0..hrr_len], p[5..][0..hrr_len]);
        const got = hrr[hrr_len - 8 ..][0..8].*;
        @memset(hrr[hrr_len - 8 .. hrr_len], 0);
        var h = Sha256.init(.{});
        h.update(rec[5..]);
        const ch_hash = h.finalResult();
        h = Sha256.init(.{});
        h.update(&.{ 254, 0, 0, 32 });
        h.update(&ch_hash);
        h.update(hrr[0..hrr_len]);
        const th = h.finalResult();
        try testing.expectEqualSlices(u8, &ech.confirmation(S256.Hkdf, &inner_random, "hrr ech accept confirmation", &th), &got);
    }
}

test "Config.ja4 with ECH accepted: the fingerprint is the outer hello's" {
    const t = try EchTest.create(.{ .ja4 = true });
    defer t.destroy();
    const rec = try t.clientHello(.{ .sni = "public.example", .suites = &.{0x1301} }, .{ .sni = "secret.example", .suites = &.{ 0x1301, 0x1302 } }, .{});
    defer testing.allocator.free(rec);
    _ = try t.s.feed(rec);
    try testing.expect(t.s.echAccepted());
    const outer = try hello.parseClientHello(rec[9..]);
    var want: [fingerprint.ja4_len]u8 = undefined;
    try fingerprint.ja4(&outer, .tcp, &want);
    try testing.expectEqualSlices(u8, &want, t.s.ja4().?);
}

test "Config.ja4: after a HelloRetryRequest the fingerprint is still the first hello's" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .ja4 = true };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const first = try buildRecord(testing.allocator, x25519_share_first);
    defer testing.allocator.free(first);
    _ = try s.feed(first);
    const want = s.ja4().?.*;
    // A padding extension added: allowed on the second hello (RFC 8446
    // §4.1.2), and a fingerprint of its own (JA4 counts the extension).
    var again = p256_only;
    again.pad_to = 512;
    const second = try buildRecord(testing.allocator, again);
    defer testing.allocator.free(second);
    _ = try s.feed(second);
    try testing.expectEqual(State.client_finished, s.state);
    try testing.expectEqualSlices(u8, &want, s.ja4().?);
}

test "serialize without a peer buffer (no client authentication): no client leaf to carry" {
    // `setPeerBuffer` is for client authentication; a server without one
    // serialized (2026-10-22: `peerLeaf` sliced past an empty buffer).
    const p = try createPeerWith(.{ .extract = true });
    defer p.destroy();
    p.s.peer_buf = &.{};
    var blob: [Server.serializedLen(0)]u8 = undefined;
    const sealed = try p.s.serialize(&blob, &move_key, "no-peer");
    try testing.expectEqual(blob.len, sealed.len);
    var m: Server = undefined;
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    try Server.deserialize(&m, &p.cfg, &joiner, &out, &.{}, sealed, &move_key, "no-peer");
    defer m.deinit();
    try testing.expect(m.isConnected());
    try testing.expectEqual(null, m.peerCertificate());
}

test "re-audit 2026-10-28: certificateDigest is null, not a cast panic, for lengths past their wire fields" {
    // A delegated credential of 65535 octets: the leaf's extensions (4 + 65535) overflow a u16.
    const dc = try testing.allocator.alloc(u8, std.math.maxInt(u16));
    defer testing.allocator.free(dc);
    @memset(dc, 0);
    var ck = testKey().*;
    ck.delegated_credential = dc;
    try testing.expectEqual(null, ck.certificateDigest(.{}));
    // A DER that fits a u24 on its own but whose body (+ 5 octets of framing) does not.
    const der = try testing.allocator.alloc(u8, (1 << 24) - 3);
    defer testing.allocator.free(der);
    @memset(der, 0);
    var ck2 = testKey().*;
    ck2.chain = &.{der};
    try testing.expectEqual(null, ck2.certificateDigest(.{}));
}

test "re-audit 2026-10-28: Resumable.accepts: a client proof in the far past saturates instead of overflowing" {
    var buf: [TicketFields.head_max + 8192 + 1 + TicketFields.tail_len]u8 = undefined;
    var need: Resumable = .{ .suite = 0x1301, .sni = null, .lifetime_ms = 1000, .need_peer = true, .max_peer = 8192 };
    const t = testTicketFields(&buf, .{ .sni = null, .alpn = null, .peer = "LEAF", .peer_auth_ms = -1, .suite = 0x1301 });
    need.now_ms = std.math.maxInt(i64);
    try testing.expect(!need.accepts(t, 0));
}

test "re-audit 2026-10-28: deserialize: the client's record limit must be 64..65535" {
    const p = try createPeerWith(.{ .extract = true });
    defer p.destroy();
    var blob: [Server.serializedLen(0)]u8 = undefined;
    const context = "ctx";
    const sealed = try p.s.serialize(&blob, &move_key, context);
    const limit_at = Server.blob_fixed - 5 - fingerprint.ja4_len - 3;
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var peer: [64]u8 = undefined;
    for ([_]struct { limit: u24, ok: bool }{
        .{ .limit = 63, .ok = false },
        .{ .limit = 64, .ok = true },
        .{ .limit = 65535, .ok = true },
        .{ .limit = 65536, .ok = false },
        .{ .limit = 0xffffff, .ok = false },
    }) |c| {
        var copy: [Server.serializedLen(0)]u8 = undefined;
        @memcpy(&copy, sealed);
        var ad: [Server.blob_ad.len + 1 + Server.max_blob_context_len]u8 = undefined;
        const pt = copy[13 .. copy.len - 16];
        try aesgcm.Aes256Gcm.decryptInto(pt, pt, sealed[sealed.len - 16 ..][0..16].*, Server.blobAd(&ad, context), sealed[1..13].*, &move_key);
        std.mem.writeInt(u24, pt[limit_at..][0..3], c.limit, .big);
        aesgcm.Aes256Gcm.encryptInto(pt, copy[13 + pt.len ..][0..16], pt, Server.blobAd(&ad, context), copy[1..13].*, &move_key);
        var s: Server = undefined;
        if (c.ok) {
            try Server.deserialize(&s, &p.cfg, &joiner, &out, &peer, &copy, &move_key, context);
            defer s.deinit();
            try testing.expectEqual(@as(?u16, @intCast(c.limit)), s.peer_record_limit);
        } else {
            try testing.expectError(error.BadBlob, Server.deserialize(&s, &p.cfg, &joiner, &out, &peer, &copy, &move_key, context));
        }
    }
}

test "re-audit 2026-10-28: commitWrite: past a dynamic-record slot, and without a slot" {
    // The slot is 100 octets while the record limit is the full fragment: 150 is past the slot only.
    const p = try createPeerWith(.{ .dynamic = .{ .segment_len = 100, .boost_after = 1_000_000 } });
    defer p.destroy();
    const slot = try p.s.writeSlot();
    try testing.expectEqual(@as(usize, 100), slot.len);
    @memset(slot, 'x');
    try testing.expectError(error.OutputFull, p.s.commitWrite(150));
    try testing.expectEqual(@as(usize, 0), p.s.pendingOutput().len);

    const q = try createPeerWith(.{});
    defer q.destroy();
    const s = try q.s.writeSlot();
    @memset(s, 'x');
    try q.s.commitWrite(1);
    const one = q.s.pendingOutput().len;
    // No slot open: nothing to be past, a short commit goes through ...
    try q.s.commitWrite(1);
    try testing.expectEqual(one * 2, q.s.pendingOutput().len);
    // ... and one past the record limit is OutputFull, sealing nothing.
    try testing.expectError(error.OutputFull, q.s.commitWrite(@as(usize, q.s.out.max_fragment) + 1));
    try testing.expectEqual(one * 2, q.s.pendingOutput().len);
}

test "FFDHE: ffdhe2048 is refused by default and served when Config.groups enables it" {
    var prng = std.Random.DefaultPrng.init(0x7919);
    var kp: kex.KeyPair = undefined;
    try kex.generate(kex.ffdhe2048_group, prng.random(), &kp);
    const ch_ffdhe: Hello = .{ .groups = &.{kex.ffdhe2048_group}, .shares = &.{.{ kex.ffdhe2048_group, kp.public[0..kp.public_len] }} };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;

    // Default groups: no group in common.
    const off: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var s0: Server = .init(&off, &joiner, &out);
    defer s0.deinit();
    const rec = try buildRecord(testing.allocator, ch_ffdhe);
    defer testing.allocator.free(rec);
    try testing.expectError(error.HandshakeFailure, s0.feed(rec));

    // Enabled: the exchange completes and the flight (ServerHello .. Finished) is produced.
    const on: Config = .{ .certificate = .{ .fixed = testKey() }, .groups = &ffdhe_groups, .random = prng.random() };
    var s: Server = undefined;
    try accept(&s, &on, &joiner, &out, ch_ffdhe);
    defer s.deinit();
    try testing.expectEqual(@as(?u16, kex.ffdhe2048_group), s.negotiatedGroup());
    for (ffdhe_groups) |g| try testing.expect(std.mem.indexOfScalar(u16, &supported_groups, g) != null);
    for (ffdhe_groups) |g| try testing.expect(std.mem.indexOfScalar(u16, &default_groups, g) == null);
}

test "FFDHE: ffdhe_groups are exactly the five RFC 7919 code points in order, supported_groups is defaults ++ extra ++ ffdhe" {
    try testing.expectEqualSlices(u16, &.{ 0x0100, 0x0101, 0x0102, 0x0103, 0x0104 }, &ffdhe_groups);
    try testing.expectEqualSlices(u16, &.{ 0x0202, 0x0019, 0x11eb, 0x11ed, 0x0201, 0x0200 }, &extra_groups);
    try testing.expectEqualSlices(u16, &default_groups ++ [_]u16{ 0x0202, 0x0019, 0x11eb, 0x11ed, 0x0201, 0x0200 } ++ [_]u16{ 0x0100, 0x0101, 0x0102, 0x0103, 0x0104 }, &supported_groups);
    // No group twice: a duplicate would also hide a missing one.
    for (supported_groups, 0..) |g, i| try testing.expect(std.mem.indexOfScalar(u16, supported_groups[i + 1 ..], g) == null);
}

test "FFDHE: every group in ffdhe_groups is negotiated and served alone, and refused by the defaults" {
    var prng = std.Random.DefaultPrng.init(0x7920);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for (ffdhe_groups) |g| {
        // Debug-mode 6144 / 8192-bit exponentiations are slow; the optimized lanes cover them.
        if (@import("builtin").mode == .debug and g >= kex.ffdhe6144_group) continue;
        errdefer std.debug.print("group 0x{x}\n", .{g});
        var kp: kex.KeyPair = undefined;
        try kex.generate(g, prng.random(), &kp);
        const ch: Hello = .{ .groups = &.{g}, .shares = &.{.{ g, kp.public[0..kp.public_len] }} };
        const on: Config = .{ .certificate = .{ .fixed = testKey() }, .groups = &.{g}, .random = prng.random() };
        var s: Server = undefined;
        try accept(&s, &on, &joiner, &out, ch);
        defer s.deinit();
        try testing.expectEqual(@as(?u16, g), s.negotiatedGroup());
        // The same hello against the default groups: nothing in common.
        const off: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
        var s0: Server = .init(&off, &joiner, &out);
        defer s0.deinit();
        const rec = try buildRecord(testing.allocator, ch);
        defer testing.allocator.free(rec);
        try testing.expectError(error.HandshakeFailure, s0.feed(rec));
    }
}

// ── mutation run 2026-11-06: secrets, accessors and the extract/serialize guards ──

const MutRig = struct {
    prng: std.Random.DefaultPrng,
    cfg: Config,
    joiner: []u8,
    out: []u8,
    s: Server,

    fn create(extraction: bool) !*MutRig {
        const r = try testing.allocator.create(MutRig);
        r.prng = .init(1);
        r.cfg = .{ .certificate = .{ .fixed = testKey() }, .random = r.prng.random(), .enable_secret_extraction = extraction };
        r.joiner = try testing.allocator.alloc(u8, inbound.Joiner.bufferLen(inbound.default_max_message));
        r.out = try testing.allocator.alloc(u8, 32 * 1024);
        r.s = .init(&r.cfg, r.joiner, r.out);
        return r;
    }

    fn destroy(r: *MutRig) void {
        r.s.deinit();
        testing.allocator.free(r.joiner);
        testing.allocator.free(r.out);
        testing.allocator.destroy(r);
    }

    fn connected(r: *MutRig) void {
        const s = &r.s;
        s.state = .connected;
        s.suite = .aes_128_gcm_sha256;
        s.has_suite = true;
        @memset(&s.client_application_secret, 0x11);
        @memset(&s.server_application_secret, 0x22);
        s.out.tx.seq = 7;
        s.inbound.rx.seq = 9;
    }
};

fn mutAllZero(b: []const u8) bool {
    for (b) |c| if (c != 0) return false;
    return true;
}

test "mutation: deinit and a failure wipe every secret; close wipes the send secret and is final" {
    inline for (.{ "deinit", "fail" }) |how| {
        const r = try MutRig.create(false);
        defer r.destroy();
        const s = &r.s;
        s.state = .connected;
        @memset(&s.master_secret, 0xaa);
        @memset(&s.client_application_secret, 0xaa);
        @memset(&s.server_application_secret, 0xaa);
        @memset(&s.exporter_master_secret, 0xaa);
        @memset(&s.handshake_secret, 0xaa);
        @memset(&s.client_handshake_secret, 0xaa);
        @memset(&s.quic_server_hs, 0xaa);
        @memset(&s.quic_client_early, 0xaa);
        @memset(&s.sign_server_hs, 0xaa);
        @memset(std.mem.asBytes(&s.ech_opener), 0xaa);
        s.peer_authenticated = true;
        if (comptime std.mem.eql(u8, how, "deinit")) s.deinit() else std.debug.assert(s.fail(error.InternalError) == error.InternalError);
        try testing.expect(s.state == .failed);
        try testing.expect(mutAllZero(&s.master_secret));
        try testing.expect(mutAllZero(&s.client_application_secret));
        try testing.expect(mutAllZero(&s.server_application_secret));
        try testing.expect(mutAllZero(&s.exporter_master_secret));
        try testing.expect(mutAllZero(&s.handshake_secret));
        try testing.expect(mutAllZero(&s.client_handshake_secret));
        try testing.expect(mutAllZero(&s.quic_server_hs));
        try testing.expect(mutAllZero(&s.quic_client_early));
        try testing.expect(mutAllZero(&s.sign_server_hs));
        try testing.expect(mutAllZero(std.mem.asBytes(&s.ech_opener)));
        if (comptime std.mem.eql(u8, how, "fail")) {
            try testing.expect(!s.peer_authenticated);
            // The fatal alert is queued.
            try testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 2, 80 }, s.pendingOutput());
        }
    }
    const r = try MutRig.create(false);
    defer r.destroy();
    const s = &r.s;
    @memset(&s.server_application_secret, 0xaa);
    try s.close();
    try testing.expect(s.write_closed);
    try testing.expect(mutAllZero(&s.server_application_secret));
    try testing.expectEqualSlices(u8, &.{ 21, 3, 3, 0, 2, 1, 0 }, s.pendingOutput());
    try testing.expectError(error.Closed, s.close());
}

test "mutation: accessors report nothing they have not got" {
    const r = try MutRig.create(false);
    defer r.destroy();
    const s = &r.s;
    try testing.expect(s.negotiatedGroup() == null);
    s.peer_authenticated = false;
    s.peer_scheme = 5;
    try testing.expect(s.peerSignatureScheme() == null);
    try testing.expect(s.peerCertificate() == null);
    s.peer_authenticated = true;
    s.peer_scheme = 0;
    try testing.expect(s.peerSignatureScheme() == null);
    s.peer_authenticated = false;
    s.peer_raw = true;
    try testing.expect(!s.peerRawPublicKey());
    s.setServerName("a.example");
    try testing.expectEqualStrings("a.example", s.serverName().?);
    s.setServerName(null);
    try testing.expect(s.serverName() == null);
}

test "mutation: extractSecrets and serialize refuse unless connected and quiescent, with the right error" {
    const Case = enum { closed, peer_closed, tx_update, joiner, slot, seq_at_limit };
    const key: [32]u8 = @splat(9);
    var blob: [2048]u8 = undefined;
    var ex: Server.ExtractedSecrets = undefined;
    {
        const r = try MutRig.create(false);
        defer r.destroy();
        r.connected();
        try testing.expectError(error.SecretExtractionDisabled, r.s.extractSecrets(&ex));
        try testing.expectError(error.SecretExtractionDisabled, r.s.serialize(&blob, &key, ""));
    }
    {
        const r = try MutRig.create(true);
        defer r.destroy();
        const q: Quic = .{ .transport_parameters = "" };
        r.cfg.quic = &q;
        r.connected();
        try testing.expectError(error.WrongTransport, r.s.extractSecrets(&ex));
        try testing.expectError(error.WrongTransport, r.s.serialize(&blob, &key, ""));
    }
    inline for (comptime std.enums.values(Case)) |c| {
        const r = try MutRig.create(true);
        defer r.destroy();
        r.connected();
        const s = &r.s;
        var want: anyerror = error.NotQuiescent;
        switch (c) {
            .closed => {
                s.write_closed = true;
                want = error.NotConnected;
            },
            .peer_closed => {
                s.peer_closed = true;
                want = error.NotConnected;
            },
            .tx_update => s.tx_update = .update_requested,
            .joiner => try s.inbound.joiner.push(&.{ 1, 0, 0, 9, 1 }),
            .slot => s.write_slot_end = 5,
            .seq_at_limit => s.out.tx.seq = max_records_per_key,
        }
        try testing.expectError(want, s.extractSecrets(&ex));
        try testing.expectError(want, s.serialize(&blob, &key, ""));
    }
    {
        const r = try MutRig.create(true);
        defer r.destroy();
        r.connected();
        const ctx: [256]u8 = @splat(1);
        try testing.expectError(error.ContextTooLong, r.s.serialize(&blob, &key, &ctx));
        try testing.expectError(error.BufferTooSmall, r.s.serialize(blob[0..10], &key, ""));
    }
    {
        const r = try MutRig.create(true);
        defer r.destroy();
        r.connected();
        @memset(std.mem.asBytes(&ex), 0xff);
        try r.s.extractSecrets(&ex);
        try testing.expect(r.s.state == .failed);
        try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, ex.suite);
        try testing.expectEqual(@as(u8, 16), ex.tx.key_len);
        try testing.expectEqual(@as(u8, 16), ex.rx.key_len);
        try testing.expectEqual(@as(u64, 7), ex.tx.seq);
        try testing.expectEqual(@as(u64, 9), ex.rx.seq);
        try testing.expect(mutAllZero(ex.tx.key[16..]));
        try testing.expect(mutAllZero(ex.rx.key[16..]));
    }
}

test "wave 2: serialize round trip carries every parameter of the connection, set and unset" {
    var sni: [253]u8 = @splat('a');
    sni[63] = '.';
    sni[127] = '.';
    sni[191] = '.';
    {
        const p = try createPeerWith(.{ .extract = true, .hello = .{ .sni = &sni } });
        defer p.destroy();
        p.s.key_updates_left = 3;
        p.s.age_skew_s = -123456;
        p.s.peer_scheme = 0x0807;
        p.s.resumed = true;
        p.s.retried = true;
        p.s.peer_raw = true;
        p.s.peer_auth_ms = 987654321;
        p.s.server_cert_type = 1;
        p.s.client_cert_type = 2;
        p.s.early_reason = .session_not_resumed;
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expectEqualStrings(&sni, m.s.serverName().?);
        try testing.expectEqual(@as(u8, 3), m.s.key_updates_left);
        try testing.expectEqual(@as(i64, -123456), m.s.age_skew_s);
        try testing.expectEqual(@as(u16, 0x0807), m.s.peer_scheme);
        try testing.expect(m.s.resumed and m.s.retried and m.s.peer_raw);
        try testing.expectEqual(@as(i64, 987654321), m.s.peer_auth_ms);
        try testing.expectEqual(@as(?u8, 1), m.s.server_cert_type);
        try testing.expectEqual(@as(?u8, 2), m.s.client_cert_type);
        try testing.expectEqual(EarlyDataReason.session_not_resumed, m.s.early_reason);
        try testing.expect(m.s.inbound.handshake_seen and m.s.inbound.decrypted_any and m.s.inbound.app_data_ok);
    }
    {
        const p = try createPeerWith(.{ .extract = true });
        defer p.destroy();
        const m = try moveServer(p, "ctx");
        defer m.destroy();
        try testing.expect(!m.s.resumed and !m.s.retried and !m.s.peer_raw);
        try testing.expectEqual(@as(?u8, null), m.s.server_cert_type);
        try testing.expectEqual(@as(?u8, null), m.s.client_cert_type);
        try testing.expectEqual(@as(u16, 0), m.s.peer_scheme);
        try testing.expectEqual(@as(i64, 0), m.s.peer_auth_ms);
        try testing.expectEqual(@as(i64, 0), m.s.age_skew_s);
        try testing.expectEqual(EarlyDataReason.disabled, m.s.early_reason);
        try testing.expectEqual(max_key_updates, m.s.key_updates_left);
    }
}

test "wave 2: deserialize refuses a blob shorter than its fixed part and wipes the plaintext secrets of one it takes" {
    const p = try createPeerWith(.{ .extract = true });
    defer p.destroy();
    var blob: [Server.serializedLen(0)]u8 = undefined;
    const sealed = try p.s.serialize(&blob, &move_key, "ctx");
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var peer: [64]u8 = undefined;
    var scratch: Server = undefined;
    var copy = blob;
    for ([_]usize{ 0, 1, 13, 29, 100 }) |n| {
        copy = blob;
        try testing.expectError(error.BadBlob, Server.deserialize(&scratch, &p.cfg, &joiner, &out, &peer, copy[0..n], &move_key, "ctx"));
    }
    copy = blob;
    var moved: Server = undefined;
    try Server.deserialize(&moved, &p.cfg, &joiner, &out, &peer, copy[0..sealed.len], &move_key, "ctx");
    defer moved.deinit();
    // The three 48-octet secrets, the suite and the group lie at the front of the plaintext.
    try testing.expect(std.mem.allEqual(u8, copy[13..][0 .. 2 + 2 + 3 * 48], 0));
}

test "wave 2: write, writeSlot, commitWrite, keyUpdate and close in every state" {
    // Not connected yet: even an empty write is refused.
    {
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
        var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
        var out: [32 * 1024]u8 = undefined;
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        try testing.expectError(error.NotConnected, s.write(&.{}));
        try testing.expectError(error.NotConnected, s.writeSlot());
        try testing.expectError(error.NotConnected, s.keyUpdate(.update_not_requested));
    }
    const p = try createPeerWith(.{});
    defer p.destroy();
    const data: [100]u8 = @splat('x');
    try testing.expectEqual(@as(usize, 0), try p.s.write(&.{}));
    // One record carries all 100 octets.
    try testing.expectEqual(@as(usize, 100), try p.s.write(&data));
    try testing.expectEqual(@as(usize, 5 + 100 + 1 + 16), p.s.pendingOutput().len);
    p.s.discardOutput(p.s.pendingOutput().len);
    // A KeyUpdate that fits goes out at once and is no longer due.
    try p.s.keyUpdate(.update_not_requested);
    try testing.expect(p.s.tx_update == null);
    p.s.discardOutput(p.s.pendingOutput().len);
    // Closed: nothing more is written, the send key is gone; a client KeyUpdate is not answered.
    try p.s.close();
    try testing.expect(!p.s.out.protected);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&p.s.out.tx), 0));
    try testing.expectError(error.Closed, p.s.write("x"));
    try testing.expectError(error.Closed, p.s.writeSlot());
    try testing.expectError(error.Closed, p.s.commitWrite(1));
    try testing.expectError(error.Closed, p.s.close());
    _ = try p.sendKeyUpdate(1);
    try testing.expect(p.s.tx_update == null);
    // A KeyUpdate due when the write side is closed is dropped.
    p.s.tx_update = .update_requested;
    try p.s.flushKeyUpdate();
    try testing.expect(p.s.tx_update == null);
}

test "wave 2: a failed server answers Closed; a QUIC one refuses the record API" {
    {
        const p = try createPeerWith(.{});
        defer p.destroy();
        p.s.deinit();
        try testing.expectError(error.Closed, p.s.write("x"));
        try testing.expectError(error.Closed, p.s.commitWrite(1));
        try testing.expectError(error.Closed, p.s.keyUpdate(.update_not_requested));
        try testing.expectError(error.Closed, p.s.close());
    }
    {
        const p = try createPeerWith(.{});
        defer p.destroy();
        const quic: Quic = .{ .transport_parameters = "TP" };
        p.cfg.quic = &quic;
        try testing.expectError(error.WrongTransport, p.s.write("x"));
        try testing.expectError(error.WrongTransport, p.s.writeSlot());
        try testing.expectError(error.WrongTransport, p.s.commitWrite(1));
        try testing.expectError(error.WrongTransport, p.s.keyUpdate(.update_not_requested));
        try testing.expectError(error.WrongTransport, p.s.close());
        p.cfg.quic = null;
    }
    // QUIC: the record layers are told at init.
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "TP" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .quic = &quic };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    try testing.expect(s.inbound.quic and s.out.quic);
}

test "wave 2: deinit wipes the receive key, every secret and the open write slot" {
    const p = try createPeerWith(.{});
    defer p.destroy();
    @memset(p.out[20000..20100], 0xaa);
    p.s.write_slot_start = 20000;
    p.s.write_slot_end = 20100;
    p.s.deinit();
    try testing.expect(std.mem.allEqual(u8, p.out[20000..20100], 0));
    try testing.expect(!p.s.inbound.protected);
    try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&p.s.inbound.rx), 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.master_secret, 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.client_application_secret, 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.server_application_secret, 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.exporter_master_secret, 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.handshake_secret, 0));
    try testing.expect(std.mem.allEqual(u8, &p.s.client_handshake_secret, 0));
    try testing.expectEqual(State.failed, p.s.state);
}

test "wave 2: two serializations of one state differ in their nonce" {
    const a = try createPeerWith(.{ .extract = true });
    defer a.destroy();
    const b = try createPeerWith(.{ .extract = true });
    defer b.destroy();
    // The same state; b's random source is one draw ahead.
    _ = b.prng.random().int(u64);
    var blob_a: [Server.serializedLen(0)]u8 = @splat(0);
    var blob_b: [Server.serializedLen(0)]u8 = @splat(0);
    _ = try a.s.serialize(&blob_a, &move_key, "ctx");
    _ = try b.s.serialize(&blob_b, &move_key, "ctx");
    try testing.expect(!std.mem.allEqual(u8, blob_a[1..13], 0));
    try testing.expect(!std.mem.eql(u8, blob_a[1..13], blob_b[1..13]));
}

test "wave 2: exporter bounds are exact" {
    const p = try createPeerWith(.{});
    defer p.destroy();
    const label: [Server.max_exporter_label_len + 1]u8 = @splat('l');
    var out: [64]u8 = undefined;
    try p.s.exportKeyingMaterial(&out, label[0..Server.max_exporter_label_len], "");
    try testing.expectError(error.LabelTooLong, p.s.exportKeyingMaterial(&out, &label, ""));
    const max = Server.maxExporterLen(p.s.suite);
    const big = try testing.allocator.alloc(u8, max + 1);
    defer testing.allocator.free(big);
    try p.s.exportKeyingMaterial(big[0..max], "x", "");
    try testing.expectError(error.OutputTooLong, p.s.exportKeyingMaterial(big, "x", ""));
}

test "wave 2: CertifiedKey refuses a certificate of 2^24 octets and a chain of 0 or 17 certificates" {
    const huge = try testing.allocator.alloc(u8, 1 << 24);
    defer testing.allocator.free(huge);
    @memset(huge, 0);
    const base = testKey().*;
    var ck = base;
    const one = [_][]const u8{huge};
    ck.chain = &one;
    try testing.expectError(error.CertificateLength, ck.check());
    var out: [256]u8 = undefined;
    ck = base;
    ck.chain = &.{};
    try testing.expectError(error.InvalidChain, ck.uncompressedCertificate(&out, .{}));
    var many: [CertifiedKey.max_chain_len + 1][]const u8 = undefined;
    for (&many) |*m| m.* = base.chain[0];
    ck.chain = &many;
    try testing.expectError(error.InvalidChain, ck.uncompressedCertificate(&out, .{}));
}

/// An ECH offer sealed by `EchTest`, taken apart for `ech.openFirst` called directly.
const EchDirect = struct {
    rec: []u8,
    body: []const u8,
    ch: hello.ClientHello,
    offer: ech.Offer,

    fn init(t: *EchTest) !EchDirect {
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example" }, .{});
        errdefer testing.allocator.free(rec);
        const body = rec[9..];
        const ch = try hello.parseClientHello(body);
        const offer = (try ech.parseOffer(ch.ech_raw.?)).outer;
        return .{ .rec = rec, .body = body, .ch = ch, .offer = offer };
    }

    fn deinit(d: *EchDirect) void {
        testing.allocator.free(d.rec);
    }

    /// Whether `openFirst` opens the offer with `e` and a buffer of `buf_len` octets.
    fn opens(d: *const EchDirect, e: *const ech.Ech, buf_len: usize) !bool {
        const buf = try testing.allocator.alloc(u8, buf_len);
        defer testing.allocator.free(buf);
        var opener: ech.Opener = .{ .aes128 = undefined };
        defer opener.wipe();
        return (try ech.openFirst(e, &d.ch, d.body, &d.offer, buf, &opener)) != null;
    }
};

test "wave 2: ech.openFirst takes an outer hello of exactly max_client_hello_len and a buffer of exactly bufferLen" {
    const t = try EchTest.create(.{});
    defer t.destroy();
    var d = try EchDirect.init(t);
    defer d.deinit();
    var e = t.keys_cfg;
    const n = d.body.len;
    e.max_client_hello_len = @intCast(n);
    try testing.expect(try d.opens(&e, ech.bufferLen(n)));
    try testing.expect(!try d.opens(&e, ech.bufferLen(n) - 1));
    e.max_client_hello_len = @intCast(n - 1);
    try testing.expect(!try d.opens(&e, ech.bufferLen(n)));
}

test "wave 2: ech.openFirst serves X25519 configs only, and configs up to max_config_len octets" {
    {
        const t = try EchTest.create(.{ .kem_id = 0x0021 });
        defer t.destroy();
        var d = try EchDirect.init(t);
        defer d.deinit();
        try testing.expect(!try d.opens(&t.keys_cfg, ech.bufferLen(d.body.len)));
    }
    {
        const t = try EchTest.create(.{ .config_len = ech.max_config_len });
        defer t.destroy();
        try testing.expectEqual(@as(usize, ech.max_config_len), t.config.len);
        try t.keys_cfg.check();
        var d = try EchDirect.init(t);
        defer d.deinit();
        try testing.expect(try d.opens(&t.keys_cfg, ech.bufferLen(d.body.len)));
    }
    {
        const t = try EchTest.create(.{ .config_len = ech.max_config_len + 1 });
        defer t.destroy();
        try testing.expectError(error.Unsupported, t.keys_cfg.check());
        var d = try EchDirect.init(t);
        defer d.deinit();
        try testing.expect(!try d.opens(&t.keys_cfg, ech.bufferLen(d.body.len)));
    }
}

test "wave 2: CacheTicketer opens an id of exactly cache_id_len octets, not one with an octet more" {
    const Cache = SessionCache(0);
    var cache: Cache = try .init(testing.allocator, 2, 100);
    defer cache.deinit();
    const Fixed = struct {
        fn now(_: ?*anyopaque) i64 {
            return 50_999;
        }
    };
    var prng = std.Random.DefaultPrng.init(3);
    const ct: CacheTicketer(Cache) = .{ .cache = &cache, .clock = .{ .now_ms = Fixed.now }, .random = prng.random() };
    const t = ct.ticketer();
    var room: [64]u8 = undefined;
    var id: [cache_id_len + 1]u8 = @splat(0);
    @memcpy(id[0..cache_id_len], t.seal(t.ctx, "state-a", @splat(0), &room).?);
    var out: [ticketStateLen(0)]u8 = undefined;
    try testing.expect(t.open(t.ctx, &id, 50, &out) == null);
    try testing.expectEqualStrings("state-a", t.open(t.ctx, id[0..cache_id_len], 50, &out).?);
}

test "wave 2: QUIC — a failed server refuses CRYPTO data" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "TP" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .quic = &quic };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    s.deinit();
    try testing.expectError(error.Closed, s.quicFeed(.initial, "x"));
}

test "wave 2: an abandoned write slot is wiped from where the slot began; a failure that ran out of room wipes the whole output" {
    {
        const p = try createPeerWith(.{});
        defer p.destroy();
        const big = try testing.allocator.alloc(u8, 10_000);
        defer testing.allocator.free(big);
        @memset(big, 'x');
        _ = try p.s.write(big);
        const slot = try p.s.writeSlot();
        @memset(slot[0..50], 'S');
        const start = @intFromPtr(slot.ptr) - @intFromPtr(&p.out);
        try testing.expect(start > 0);
        p.s.abandonWrite(50);
        p.s.deinit();
        try testing.expect(std.mem.allEqual(u8, p.out[start..][0..50], 0));
    }
    for ([_]Error{ error.OutputFull, error.InternalError }) |e| {
        const p = try createPeerWith(.{});
        defer p.destroy();
        @memset(p.out[20000..20100], 0xaa);
        try testing.expectEqual(e, p.s.fail(e));
        p.s.deinit();
        try testing.expect(std.mem.allEqual(u8, p.out[20000..20100], 0));
    }
}

test "wave 2: a KeyUpdate followed by half a handshake message is unexpected_message, not internal_error" {
    const p = try createPeerWith(.{});
    defer p.destroy();
    try testing.expectError(error.UnexpectedMessage, p.send(.handshake, &.{ 24, 0, 0, 1, 0, 8, 0, 0, 4, 1 }));
}

test "wave 2: ECH — an offer of an unknown type is illegal_parameter, a padded inner hello is its own error" {
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try buildRecord(testing.allocator, .{ .sni = "public.example", .ech = &.{2} });
        defer testing.allocator.free(rec);
        try testing.expectError(error.IllegalParameter, t.s.feed(rec));
    }
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const irec = try buildRecord(testing.allocator, .{ .sni = "secret.example", .ech = &.{1}, .session_id = "" });
        defer testing.allocator.free(irec);
        const padded = try testing.allocator.alloc(u8, irec.len - 9 + 1);
        defer testing.allocator.free(padded);
        @memcpy(padded[0 .. irec.len - 9], irec[9..]);
        padded[padded.len - 1] = 1; // non-zero padding
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example" }, .{ .plaintext = padded });
        defer testing.allocator.free(rec);
        try testing.expectError(error.EchInvalidPadding, t.s.feed(rec));
    }
}

test "wave 2: a server that serves only AES-256 refuses a client that offers only AES-128" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .cipher_suites = &.{.aes_256_gcm_sha384} };
    const r = try refuse(.{ .suites = &.{0x1301} }, cfg);
    try testing.expectEqual(error.HandshakeFailure, r.err);
}

test "wave 2: offloaded key: a signature longer than the scheme's longest is internal_error even when it is not verified" {
    var r: OffloadRun = undefined;
    try r.start(false);
    defer r.s.deinit();
    const big: [certverify.max_signature_len]u8 = @splat(1);
    try testing.expectError(error.InternalError, r.s.provideSignature(&big));
}

test "wave 2: Resumable accepts a ticket without a client certificate whatever the raw-key flag" {
    var buf: [TicketFields.head_max + TicketFields.tail_len]u8 = undefined;
    const f: TicketFields = .{ .sni = "a.example", .alpn = null, .peer = null, .suite = 0x1301 };
    const tail = f.writeAround(&buf, TicketFields.head_max);
    var w: Resumable = .{ .suite = 0x1301, .sni = "a.example", .lifetime_ms = 1000, .peer_raw = true };
    try testing.expect(w.accepts(tail, 0));
    w.peer_raw = false;
    try testing.expect(w.accepts(tail, 0));
}

test "wave 2: minOutputLen grows by exactly what each part of the flight adds" {
    // Every part below adds 126 = 2 * 63 octets, and the estimate counts one record overhead
    // (22 octets) per 63 octets (the smallest fragment a client may ask for): +126 +44.
    const want: usize = 126 + 2 * 22;
    var prng = std.Random.DefaultPrng.init(1);
    var cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    const ck0 = testKey().*;
    const m0 = minOutputLen(&cfg, &ck0);
    const dummy: [124]u8 = @splat(1);
    // A second certificate of 121 octets: its DER, a 3-octet length and a 2-octet extensions length.
    const chain2 = [_][]const u8{ ck0.chain[0], dummy[0..121] };
    var ck1 = ck0;
    ck1.chain = &chain2;
    try testing.expectEqual(m0 + want, minOutputLen(&cfg, &ck1));
    // An SCT list and a delegated credential of 122 octets: a 4-octet header each.
    var ck2 = ck0;
    ck2.sct_list = dummy[0..122];
    try testing.expectEqual(m0 + want, minOutputLen(&cfg, &ck2));
    var ck3 = ck0;
    ck3.delegated_credential = dummy[0..122];
    try testing.expectEqual(m0 + want, minOutputLen(&cfg, &ck3));
    // A CertificateRequest: 2 octets per signature scheme, 2 + the name per authority.
    const Fixed = struct {
        fn now(_: ?*anyopaque) i64 {
            return 0;
        }
        fn verify(_: ?*const anyopaque, _: []const []const u8, _: i64) clientauth.VerifyError!void {}
    };
    var ca: ClientAuth = .{ .verifier = .{ .verify = Fixed.verify }, .clock = .{ .now_ms = Fixed.now }, .schemes = &.{0x0403} };
    cfg.client_auth = &ca;
    const m1 = minOutputLen(&cfg, &ck0);
    const many: [64]u16 = @splat(0x0403);
    ca.schemes = &many;
    try testing.expectEqual(m1 + want, minOutputLen(&cfg, &ck0));
    ca.schemes = &.{0x0403};
    ca.authorities = &.{&dummy};
    try testing.expectEqual(m1 + want, minOutputLen(&cfg, &ck0));
}

test "wave 2: a KeyUpdate that does not fit stays due, and a request for an answer upgrades it but is never downgraded" {
    const p = try createPeerWith(.{});
    defer p.destroy();
    // Fill the output with one-octet records until nothing more fits.
    while (true) _ = p.s.write("x") catch break;
    try p.s.keyUpdate(.update_not_requested);
    try testing.expectEqual(@as(?KeyUpdateRequest, .update_not_requested), p.s.tx_update);
    try p.s.keyUpdate(.update_requested);
    try testing.expectEqual(@as(?KeyUpdateRequest, .update_requested), p.s.tx_update);
    try p.s.keyUpdate(.update_not_requested);
    try testing.expectEqual(@as(?KeyUpdateRequest, .update_requested), p.s.tx_update);
}

test "wave 2: checkDelegatedKey refuses a credential scheme that is not ECDSA or Ed25519 before it looks at the key" {
    var ck = testKey().*;
    // valid_time 60, scheme rsa_pss_rsae_sha256 (0x0804), a 2-octet SPKI, algorithm 0x0403, a 1-octet signature.
    const raw = [_]u8{ 0, 0, 0, 60, 0x08, 0x04, 0, 0, 2, 0xaa, 0xbb, 0x04, 0x03, 0, 1, 0xcc };
    ck.delegated_credential = &raw;
    try testing.expectError(error.UnsupportedAlgorithm, ck.checkDelegatedKey());
}

// ── wave 3 of the whole-module mutation run, 2026-11-07 ─────────────────
// A scripted client (`W3Script`): ClientHello records from `buildRecord`, the
// client's handshake messages sealed under the secrets the server derived,
// its Certificate, CertificateVerify and Finished; plaintext tickets
// (`W3Plain`), so a resumption ClientHello can carry a binder of its own.

var w3_verify_calls: usize = 0;

fn w3AcceptAll(_: ?*const anyopaque, _: []const []const u8, _: i64) clientauth.VerifyError!void {
    w3_verify_calls += 1;
}

fn w3Clock(_: ?*anyopaque) i64 {
    return 1_900_000_000_000;
}

/// The "sealed" ticket is the plaintext itself.
const W3Plain = struct {
    const dummy: u8 = 0;
    fn seal(_: *const anyopaque, plain: []const u8, _: [12]u8, out: []u8) ?[]u8 {
        if (out.len < plain.len) return null;
        @memcpy(out[0..plain.len], plain);
        return out[0..plain.len];
    }
    fn open(_: *const anyopaque, blob: []const u8, _: i64, out: []u8) ?[]u8 {
        if (out.len < blob.len) return null;
        @memcpy(out[0..blob.len], blob);
        return out[0..blob.len];
    }
    const ticketer: Ticketer = .{ .ctx = &dummy, .seal = seal, .open = open };
};

/// Ticketers that misbehave in one way each (they never open).
const W3Sealers = struct {
    const dummy: u8 = 0;
    var long_buf: [40000]u8 = @splat('L');
    var foreign_buf: [14]u8 = "FOREIGN-TICKET".*;
    fn none(_: *const anyopaque, _: []const u8, _: i64, _: []u8) ?[]u8 {
        return null;
    }
    fn empty(_: *const anyopaque, _: []const u8, _: [12]u8, out: []u8) ?[]u8 {
        return out[0..0];
    }
    fn one(_: *const anyopaque, _: []const u8, _: [12]u8, out: []u8) ?[]u8 {
        if (out.len < 1) return null;
        out[0] = 'T';
        return out[0..1];
    }
    fn long(_: *const anyopaque, _: []const u8, _: [12]u8, _: []u8) ?[]u8 {
        return &long_buf;
    }
    fn foreign(_: *const anyopaque, _: []const u8, _: [12]u8, _: []u8) ?[]u8 {
        return &foreign_buf;
    }
    fn of(comptime f: anytype) Ticketer {
        return .{ .ctx = &dummy, .seal = f, .open = none };
    }
};

const W3Script = struct {
    prng: std.Random.DefaultPrng,
    auth: ClientAuth,
    tickets: Tickets,
    early: EarlyData,
    cfg: Config,
    joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8,
    out: [32 * 1024]u8,
    in: [record.max_record_len]u8,
    peer: [peerBufferLen(clientauth.default_max_leaf_len)]u8,
    s: Server,
    hs: record.Protection,

    const Opts = struct {
        client_auth: bool = false,
        /// Tickets through this ticketer (null: none).
        ticketer: ?Ticketer = null,
        count: u8 = 1,
        /// Early data, its replay guard over this register.
        strikes: ?*tlsresume.replay.StrikeRegister = null,
        groups: ?[]const u16 = null,
    };

    fn create(o: Opts) !*W3Script {
        const r = try testing.allocator.create(W3Script);
        errdefer testing.allocator.destroy(r);
        r.prng = .init(1);
        r.auth = .{ .verifier = .{ .verify = w3AcceptAll }, .clock = .{ .now_ms = w3Clock } };
        r.tickets = .{ .ticketer = o.ticketer orelse W3Plain.ticketer, .clock = .{ .now_ms = w3Clock }, .count = o.count };
        if (o.strikes) |st| r.early = .{ .replay = strikeRegisterGuard(st) };
        r.cfg = .{
            .certificate = .{ .fixed = testKey() },
            .random = r.prng.random(),
            .client_auth = if (o.client_auth) &r.auth else null,
            .tickets = if (o.ticketer != null) &r.tickets else null,
            .early_data = if (o.strikes != null) &r.early else null,
        };
        if (o.groups) |g| r.cfg.groups = g;
        r.s = .init(&r.cfg, &r.joiner, &r.out);
        r.s.setPeerBuffer(&r.peer);
        return r;
    }

    fn destroy(r: *W3Script) void {
        r.s.deinit();
        testing.allocator.destroy(r);
    }

    /// Feed a ClientHello record; with a handshake key derived, take it.
    fn hello(r: *W3Script, rec: []const u8) !Result {
        @memcpy(r.in[0..rec.len], rec);
        const res = try r.s.feed(r.in[0..rec.len]);
        if (r.s.state != .client_hello_retry and r.s.state != .failed)
            try r.hs.init(.aes_128_gcm_sha256, r.s.client_handshake_secret[0..32]);
        return res;
    }

    fn send(r: *W3Script, content: []const u8) Error!Result {
        @memcpy(r.in[5..][0..content.len], content);
        return r.s.feed(r.hs.seal(&r.in, content.len, .handshake, 0) catch unreachable);
    }

    fn certificate(r: *W3Script, ctx: []const u8, chain: []const []const u8, ext: []const u8) Error!Result {
        var m: [8192]u8 = undefined;
        var n: usize = 4;
        m[n] = @intCast(ctx.len);
        @memcpy(m[n + 1 ..][0..ctx.len], ctx);
        n += 1 + ctx.len;
        const list_at = n;
        n += 3;
        for (chain) |c| {
            std.mem.writeInt(u24, m[n..][0..3], @intCast(c.len), .big);
            @memcpy(m[n + 3 ..][0..c.len], c);
            n += 3 + c.len;
            std.mem.writeInt(u16, m[n..][0..2], @intCast(ext.len), .big);
            @memcpy(m[n + 2 ..][0..ext.len], ext);
            n += 2 + ext.len;
        }
        std.mem.writeInt(u24, m[list_at..][0..3], @intCast(n - list_at - 3), .big);
        m[0] = 11;
        std.mem.writeInt(u24, m[1..4], @intCast(n - 4), .big);
        return r.send(m[0..n]);
    }

    /// The client's CertificateVerify by `client_certs.p256_scalar`'s key.
    fn certificateVerify(r: *W3Script) !Result {
        const client_certs = @import("client_certs.zig");
        const th = r.s.transcript.sha256.currentHash();
        const key = try std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey.fromBytes(client_certs.p256_scalar);
        var sig_buf: [certverify.max_signature_len]u8 = undefined;
        const sig = try certverify.sign(.ecdsa_secp256r1_sha256, .{ .ecdsa_p256 = &key }, .client, &th, null, &sig_buf);
        var m: [8 + 128]u8 = undefined;
        m[0] = 15;
        std.mem.writeInt(u24, m[1..4], @intCast(4 + sig.len), .big);
        m[4..6].* = .{ 0x04, 0x03 };
        std.mem.writeInt(u16, m[6..8], @intCast(sig.len), .big);
        @memcpy(m[8..][0..sig.len], sig);
        return r.send(m[0 .. 8 + sig.len]);
    }

    fn finished(r: *W3Script) !Result {
        const th = r.s.transcript.sha256.currentHash();
        var fk: [32]u8 = undefined;
        ks.deriveFinishedKey(S256.Hkdf, 32, &fk, r.s.client_handshake_secret[0..32]);
        var fin: [36]u8 = undefined;
        fin[0..4].* = .{ 20, 0, 0, 32 };
        tls13.keyschedule.computeFinishedVerifyData(S256.Hmac, fin[4..36], &fk, &th);
        return r.send(&fin);
    }

    /// The tickets of the NewSessionTickets queued (opened in `buf`).
    fn ticketsOut(r: *W3Script, buf: []u8, out: [][]const u8) !usize {
        const p = r.s.pendingOutput();
        @memcpy(buf[0..p.len], p);
        var rx: record.Protection = undefined;
        try rx.init(.aes_128_gcm_sha256, r.s.server_application_secret[0..32]);
        var n: usize = 0;
        var at: usize = 0;
        while (at < p.len) {
            const h = record.parseHeader(buf[at..][0..5]);
            const o = try rx.open(buf[at..][0 .. 5 + h.length]);
            at += 5 + h.length;
            if (o.content_type != .handshake) continue;
            var c = o.content;
            while (c.len >= 4) {
                const len = std.mem.readInt(u24, c[1..4], .big);
                const m = c[4..][0..len];
                if (c[0] == 4) {
                    const nl = m[8];
                    const tl = std.mem.readInt(u16, m[9 + nl ..][0..2], .big);
                    out[n] = m[11 + nl ..][0..tl];
                    n += 1;
                }
                c = c[4 + len ..];
            }
        }
        return n;
    }

    /// A full handshake that ends with `count` plaintext tickets, copied to `out`.
    fn issue(r: *W3Script, with_cert: bool, store: [][1024]u8, out: [][]const u8) !void {
        const client_certs = @import("client_certs.zig");
        const rec = try buildRecord(testing.allocator, .{ .psk_modes = &.{1} });
        defer testing.allocator.free(rec);
        _ = try r.hello(rec);
        r.s.discardOutput(r.s.pendingOutput().len);
        if (with_cert) {
            _ = try r.certificate("", &.{&client_certs.p256_cert}, "");
            _ = try r.certificateVerify();
        }
        try testing.expect((try r.finished()).event == .handshake_done);
        var buf: [8192]u8 = undefined;
        var t: [4][]const u8 = undefined;
        try testing.expectEqual(out.len, try r.ticketsOut(&buf, &t));
        for (out, 0..) |*o, i| {
            @memcpy(store[i][0..t[i].len], t[i]);
            o.* = store[i][0..t[i].len];
        }
    }
};

/// A resumption ClientHello: `h` offering `ids`, the binder of `ids[index]`
/// (a `W3Plain` ticket) computed over `prefix` (the transcript before it:
/// empty, or message_hash and the HelloRetryRequest) and the truncated hello.
fn w3PskHello(h: Hello, ids: []const []const u8, index: usize, prefix: []const u8) ![]u8 {
    const State32 = tlsresume.select.SessionState(32);
    const ticket = ids[index];
    const st = try State32.parse(ticket[0..State32.wireLen(1)]);
    var hh = h;
    hh.psk_ids = ids;
    hh.psk_age = st.ticket_age_add;
    const rec = try buildRecord(testing.allocator, hh);
    errdefer testing.allocator.free(rec);
    var psk: [32]u8 = undefined;
    tlsresume.psk.derivePsk(S256.Hkdf, 32, &psk, &st.resumption_master_secret, st.ticket_nonce);
    var es: [32]u8 = undefined;
    tlsresume.psk.earlySecret(S256.Hkdf, &es, &psk);
    var bk: [32]u8 = undefined;
    const empty = tls13.keyschedule.emptyTranscriptHash(Sha256);
    tlsresume.psk.binderKey(S256.Hkdf, &bk, &es, empty);
    const binders_len = 2 + ids.len * 33;
    var hash = Sha256.init(.{});
    hash.update(prefix);
    hash.update(rec[5 .. rec.len - binders_len]);
    var th: [32]u8 = undefined;
    hash.final(&th);
    var binder: [32]u8 = undefined;
    tlsresume.psk.computeBinder(S256.Hkdf, S256.Hmac, &binder, &bk, &th);
    @memcpy(rec[rec.len - binders_len + 2 + index * 33 + 1 ..][0..32], &binder);
    return rec;
}

test "wave 3: psk_ke alone takes no resumption, even with a ticket and binder that verify" {
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
    defer r.destroy();
    var store: [1][1024]u8 = undefined;
    var t: [1][]const u8 = undefined;
    try r.issue(false, &store, &t);
    for ([_]u8{ 0, 1 }) |mode| {
        const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
        defer r2.destroy();
        const rec = try w3PskHello(.{ .psk_modes = &.{mode} }, &t, 0, "");
        defer testing.allocator.free(rec);
        _ = try r2.hello(rec);
        try testing.expectEqual(mode == 1, r2.s.isResumed());
    }
}

test "wave 3: a ticket's client identity is dropped when the resumption is not taken" {
    const client_certs = @import("client_certs.zig");
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .client_auth = true });
    defer r.destroy();
    var store: [1][1024]u8 = undefined;
    var t: [1][]const u8 = undefined;
    try r.issue(true, &store, &t);
    {
        // psk_ke alone: a full handshake, nothing of the ticket's identity left.
        const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .client_auth = true });
        defer r2.destroy();
        const rec = try w3PskHello(.{ .psk_modes = &.{0} }, &t, 0, "");
        defer testing.allocator.free(rec);
        _ = try r2.hello(rec);
        try testing.expect(!r2.s.isResumed());
        try testing.expectEqual(null, r2.s.peerCertificate());
        try testing.expectEqual(@as(u16, 0), r2.s.peer_len);
        try testing.expectEqual(@as(u16, 0), r2.s.peer_scheme);
        try testing.expectEqual(@as(i64, 0), r2.s.peer_auth_ms);
    }
    {
        // Resumed: the ticket's identity is the connection's.
        const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .client_auth = true });
        defer r2.destroy();
        const rec = try w3PskHello(.{ .psk_modes = &.{1} }, &t, 0, "");
        defer testing.allocator.free(rec);
        _ = try r2.hello(rec);
        try testing.expect(r2.s.isResumed());
        try testing.expectEqualSlices(u8, &client_certs.p256_cert, r2.s.peerCertificate().?);
        try testing.expectEqual(@as(u16, 0x0403), r2.s.peer_scheme);
    }
}

test "wave 3: the ServerHello selects the identity the ticket was found at" {
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
    defer r.destroy();
    var store: [1][1024]u8 = undefined;
    var t: [1][]const u8 = undefined;
    try r.issue(false, &store, &t);
    const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
    defer r2.destroy();
    const rec = try w3PskHello(.{ .psk_modes = &.{1} }, &.{ "not a ticket", t[0] }, 1, "");
    defer testing.allocator.free(rec);
    _ = try r2.hello(rec);
    try testing.expect(r2.s.isResumed());
    // pre_shared_key, 2 octets, selected_identity 1.
    try testing.expect(std.mem.indexOf(u8, r2.s.pendingOutput(), &.{ 0, 41, 0, 2, 0, 1 }) != null);
}

test "wave 3: early data offered on the first ClientHello is refused for the retry, whose resumption is taken" {
    var strikes: tlsresume.replay.StrikeRegister = .init(testing.allocator, 4, 3600 * 1000);
    defer strikes.deinit();
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .strikes = &strikes });
    defer r.destroy();
    var store: [1][1024]u8 = undefined;
    var t: [1][]const u8 = undefined;
    try r.issue(false, &store, &t);
    const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .strikes = &strikes, .groups = &.{0x0017} });
    defer r2.destroy();
    var first = x25519_share_first;
    first.early_data = true;
    first.psk_modes = &.{1};
    const ch1 = try buildRecord(testing.allocator, first);
    defer testing.allocator.free(ch1);
    _ = try r2.hello(ch1);
    try testing.expectEqual(State.client_hello_retry, r2.s.state);
    // message_hash(ClientHello1) ‖ HelloRetryRequest.
    var prefix: [4 + 32 + 512]u8 = undefined;
    prefix[0..4].* = .{ 254, 0, 0, 32 };
    Sha256.hash(ch1[5..], prefix[4..36], .{});
    const out = r2.s.pendingOutput();
    const hrr_len = record.parseHeader(out[0..5]).length;
    @memcpy(prefix[36..][0..hrr_len], out[5..][0..hrr_len]);
    r2.s.discardOutput(out.len);
    var second = p256_only;
    second.psk_modes = &.{1};
    const ch2 = try w3PskHello(second, &t, 0, prefix[0 .. 36 + hrr_len]);
    defer testing.allocator.free(ch2);
    _ = try r2.hello(ch2);
    try testing.expect(r2.s.isResumed());
    try testing.expectEqual(EarlyDataReason.hello_retry_request, r2.s.earlyDataReason());
}

test "wave 3: the replay guard remembers each ticket by its own identity" {
    var strikes: tlsresume.replay.StrikeRegister = .init(testing.allocator, 4, 3600 * 1000);
    defer strikes.deinit();
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .strikes = &strikes, .count = 2 });
    defer r.destroy();
    var store: [2][1024]u8 = undefined;
    var t: [2][]const u8 = undefined;
    try r.issue(false, &store, &t);
    for (0..2) |i| {
        const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .strikes = &strikes });
        defer r2.destroy();
        const rec = try w3PskHello(.{ .psk_modes = &.{1}, .early_data = true }, t[i .. i + 1], 0, "");
        defer testing.allocator.free(rec);
        _ = try r2.hello(rec);
        try testing.expectEqual(EarlyDataReason.accepted, r2.s.earlyDataReason());
    }
}

/// `issue` up to the client's Finished, the first flight discarded.
fn w3BeforeFinished(r: *W3Script) !void {
    const rec = try buildRecord(testing.allocator, .{ .psk_modes = &.{1} });
    defer testing.allocator.free(rec);
    _ = try r.hello(rec);
    r.s.discardOutput(r.s.pendingOutput().len);
}

test "wave 3: issueTickets — an empty, oversized or foreign ticket from the ticketer, no room at all" {
    {
        const r = try W3Script.create(.{ .ticketer = W3Sealers.of(W3Sealers.empty) });
        defer r.destroy();
        try w3BeforeFinished(r);
        try testing.expect((try r.finished()).event == .handshake_done);
        try testing.expectEqual(@as(usize, 0), r.s.pendingOutput().len);
    }
    {
        const r = try W3Script.create(.{ .ticketer = W3Sealers.of(W3Sealers.long) });
        defer r.destroy();
        try w3BeforeFinished(r);
        try testing.expect((try r.finished()).event == .handshake_done);
        try testing.expectEqual(@as(usize, 0), r.s.pendingOutput().len);
    }
    {
        // Sealed elsewhere: copied into its place.
        const r = try W3Script.create(.{ .ticketer = W3Sealers.of(W3Sealers.foreign) });
        defer r.destroy();
        try w3BeforeFinished(r);
        try testing.expect((try r.finished()).event == .handshake_done);
        var buf: [4096]u8 = undefined;
        var t: [4][]const u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try r.ticketsOut(&buf, &t));
        try testing.expectEqualStrings("FOREIGN-TICKET", t[0]);
    }
    {
        // No output room: no ticket, and no arithmetic under zero.
        const r = try W3Script.create(.{ .ticketer = W3Sealers.of(W3Sealers.one) });
        defer r.destroy();
        try w3BeforeFinished(r);
        const full = r.s.out.buf;
        defer r.s.out.buf = full;
        r.s.out.buf = full[0..0];
        try testing.expect((try r.finished()).event == .handshake_done);
        try testing.expectEqual(@as(usize, 0), r.s.out.len);
    }
    {
        // Room for the message around a 1-octet ticket, to the octet.
        const r = try W3Script.create(.{ .ticketer = W3Sealers.of(W3Sealers.one) });
        defer r.destroy();
        try w3BeforeFinished(r);
        const full = r.s.out.buf;
        defer r.s.out.buf = full;
        var l: usize = 0;
        while (l < 512) : (l += 1) {
            r.s.out.buf = full[0..l];
            if (r.s.out.slot().len == 16 + 1 + 6) break;
        } else return error.NoSuchLength;
        try testing.expect((try r.finished()).event == .handshake_done);
        var buf: [4096]u8 = undefined;
        var t: [4][]const u8 = undefined;
        try testing.expectEqual(@as(usize, 1), try r.ticketsOut(&buf, &t));
        try testing.expectEqualStrings("T", t[0]);
    }
}

test "wave 3: client Certificate refusals — an extension, another context, too many, an unusable key" {
    const client_certs = @import("client_certs.zig");
    {
        const r = try W3Script.create(.{ .client_auth = true });
        defer r.destroy();
        try w3BeforeFinished(r);
        try testing.expectError(error.UnsupportedExtension, r.certificate("", &.{&client_certs.p256_cert}, &.{ 0, 5, 0, 0 }));
    }
    {
        const r = try W3Script.create(.{ .client_auth = true });
        defer r.destroy();
        try w3BeforeFinished(r);
        try testing.expectError(error.IllegalParameter, r.certificate("x", &.{&client_certs.p256_cert}, ""));
    }
    {
        const r = try W3Script.create(.{ .client_auth = true });
        defer r.destroy();
        try w3BeforeFinished(r);
        const one: []const u8 = &.{1};
        const many: [clientauth.max_chain_len + 1][]const u8 = @splat(one);
        try testing.expectError(error.BadCertificate, r.certificate("", &many, ""));
    }
    {
        // A curve no one knows in the leaf's key: refused before the verifier is asked.
        const r = try W3Script.create(.{ .client_auth = true });
        defer r.destroy();
        try w3BeforeFinished(r);
        var leaf = client_certs.p256_cert;
        const oid = [_]u8{ 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 };
        const at = std.mem.indexOf(u8, &leaf, &oid).?;
        leaf[at + oid.len - 1] = 0x08;
        w3_verify_calls = 0;
        try testing.expectError(error.UnsupportedCertificate, r.certificate("", &.{&leaf}, ""));
        try testing.expectEqual(@as(usize, 0), w3_verify_calls);
    }
    {
        // A CertificateVerify that does not parse is decode_error.
        const r = try W3Script.create(.{ .client_auth = true });
        defer r.destroy();
        try w3BeforeFinished(r);
        _ = try r.certificate("", &.{&client_certs.p256_cert}, "");
        try testing.expectError(error.DecodeError, r.send(&.{ 15, 0, 0, 1, 4 }));
    }
}

test "wave 3: write fills an output smaller than a record when nothing waits in it" {
    const p = try Peer.create();
    defer p.destroy();
    const full = p.s.out.buf;
    defer p.s.out.buf = full;
    p.s.out.buf = full[0..2000];
    const data: [5000]u8 = @splat('d');
    const n = try p.s.write(&data);
    try testing.expect(n > 0 and n < data.len);
}

test "wave 3: at max_records_per_key a KeyUpdate already due keeps its own request" {
    const p = try Peer.create();
    defer p.destroy();
    p.s.tx_update = .update_not_requested;
    p.s.out.tx.seq = max_records_per_key;
    p.rx.seq = max_records_per_key;
    _ = try p.s.writeSlot();
    try p.s.commitWrite(0);
    const d = try p.drain();
    try testing.expectEqual(@as(usize, 1), d.n_updates);
    try testing.expectEqual(@as(u8, 0), d.updates[0]);
}

test "wave 3: a write slot whose record cannot be sealed is wiped at once" {
    const p = try Peer.create();
    defer p.destroy();
    const slot = try p.s.writeSlot();
    @memcpy(slot[0..10], "SECRETDATA");
    const at = @intFromPtr(slot.ptr) - @intFromPtr(p.s.out.buf.ptr);
    p.s.out.tx.seq = std.math.maxInt(u64);
    try testing.expect(std.meta.isError(p.s.commitWrite(10)));
    // The failure's alert may lie over the first two octets; nothing of the data after.
    try testing.expect(std.mem.allEqual(u8, p.out[at + 2 ..][0..8], 0));
}

test "wave 3: a client's KeyUpdate request does not turn a requested KeyUpdate still due into a reply" {
    const p = try Peer.create();
    defer p.destroy();
    while (p.s.out.slot().len > 64) _ = p.s.write(&@as([1024]u8, @splat('x'))) catch break;
    while (p.s.out.slot().len > 0) _ = p.s.write("y") catch break;
    try p.s.keyUpdate(.update_requested);
    try testing.expectEqual(KeyUpdateRequest.update_requested, p.s.tx_update.?);
    _ = try p.sendKeyUpdate(1);
    try testing.expectEqual(KeyUpdateRequest.update_requested, p.s.tx_update.?);
}

test "wave 3: a client Finished with the next message's start in its record is unexpected_message" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var in: [record.max_record_len]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    const th = s.transcript.sha256.currentHash();
    var fk: [32]u8 = undefined;
    ks.deriveFinishedKey(S256.Hkdf, 32, &fk, s.client_handshake_secret[0..32]);
    var fin: [37]u8 = undefined;
    fin[0..4].* = .{ 20, 0, 0, 32 };
    tls13.keyschedule.computeFinishedVerifyData(S256.Hmac, fin[4..36], &fk, &th);
    fin[36] = 24;
    var hs: record.Protection = undefined;
    try hs.init(.aes_128_gcm_sha256, s.client_handshake_secret[0..32]);
    @memcpy(in[5..][0..fin.len], &fin);
    try testing.expectError(error.UnexpectedMessage, s.feed(try hs.seal(&in, fin.len, .handshake, 0)));
}

/// A server under `cfg` fed `h`: its error, or its state.
fn w3Feed(cfg: *const Config, h: Hello, out_len: usize) !struct { s: *Server, err: ?Error, mem: []u8 } {
    const gpa = testing.allocator;
    const mem = try gpa.alloc(u8, inbound.Joiner.bufferLen(inbound.default_max_message) + out_len + @sizeOf(Server) + 64);
    errdefer gpa.free(mem);
    const joiner = mem[0..inbound.Joiner.bufferLen(inbound.default_max_message)];
    const out = mem[joiner.len..][0..out_len];
    const s = try gpa.create(Server);
    s.* = .init(cfg, joiner, out);
    const rec = try buildRecord(gpa, h);
    defer gpa.free(rec);
    var err: ?Error = null;
    _ = s.feed(rec) catch |e| {
        err = e;
    };
    return .{ .s = s, .err = err, .mem = mem };
}

fn w3Done(r: anytype) void {
    r.s.deinit();
    testing.allocator.destroy(r.s);
    testing.allocator.free(r.mem);
}

test "wave 3: negotiation — server order needs the client's suite and group, an unknown suite is skipped, a retry has its suite" {
    var prng = std.Random.DefaultPrng.init(1);
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .server_order = true, .cipher_suites = &.{ .aes_256_gcm_sha384, .aes_128_gcm_sha256 } };
        const r = try w3Feed(&cfg, .{ .suites = &.{0x1301} }, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(null, r.err);
        try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, r.s.cipherSuite().?);
    }
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .cipher_suites = &.{ @fromBackingInt(0x1399), .aes_128_gcm_sha256 } };
        const r = try w3Feed(&cfg, .{ .suites = &.{ 0x1399, 0x1301 } }, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(null, r.err);
        try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, r.s.cipherSuite().?);
    }
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .server_order = true, .groups = &.{ 0x0017, 0x001d } };
        const r = try w3Feed(&cfg, .{}, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(null, r.err);
        try testing.expectEqual(@as(u16, 0x001d), r.s.negotiatedGroup().?);
        try testing.expect(r.s.state != .client_hello_retry);
    }
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .groups = &.{0x0017} };
        const r = try w3Feed(&cfg, x25519_share_first, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(State.client_hello_retry, r.s.state);
        try testing.expectEqual(record.CipherSuite.aes_128_gcm_sha256, r.s.cipherSuite().?);
    }
}

test "wave 3: a group enabled that this build cannot compute is internal_error; an output too small for the ServerHello is OutputFull" {
    var prng = std.Random.DefaultPrng.init(1);
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .groups = &.{0x1234} };
        const r = try w3Feed(&cfg, .{ .groups = &.{0x1234}, .shares = &.{.{ 0x1234, "abcd" }} }, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(@as(?Error, error.InternalError), r.err);
    }
    {
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
        const r = try w3Feed(&cfg, .{}, 64);
        defer w3Done(r);
        try testing.expectEqual(@as(?Error, error.OutputFull), r.err);
    }
}

test "wave 3: an offloaded signature's flight still skips the early data the client sent" {
    const off: CertifiedKey = .{ .chain = &test_chain, .key = null, .offload = .{ .schemes = &.{0x0403} } };
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &off }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .early_data = true });
    defer testing.allocator.free(rec);
    try testing.expect((try s.feed(rec)).event == .signature_needed);
    var buf: [certverify.max_signature_len]u8 = undefined;
    const sig = try certverify.signContent(.ecdsa_secp256r1_sha256, testKey().key.?, s.signatureRequest().?.message, null, &buf);
    try s.provideSignature(sig);
    // A record that does not open under the handshake key: early data, skipped.
    var junk = [_]u8{ 0x17, 3, 3, 0, 32 } ++ @as([32]u8, @splat(0x5a));
    const r = try s.feed(&junk);
    try testing.expect(r.event == .need_more);
    try testing.expectEqual(junk.len, r.consumed);
}

test "wave 3: ECH — the opener is wiped after the flight; a declined offer's buffer at deinit; errors by name" {
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example" }, .{});
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(t.s.echAccepted());
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&t.s.ech_opener), 0));
    }
    {
        const t = try EchTest.create(.{});
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example" }, .{ .config_id = 10 });
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(!t.s.echAccepted());
        try testing.expect(!std.mem.allEqual(u8, t.ebuf, 0));
        t.s.deinit();
        try testing.expect(std.mem.allEqual(u8, t.ebuf, 0));
        testing.allocator.free(t.ebuf);
        testing.allocator.destroy(t);
    }
    {
        // ech_outer_extensions naming one the outer hello does not carry.
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example", .extra = &.{.{ 0xfd00, &.{ 2, 0x00, 0x05 } }} }, .{});
        defer testing.allocator.free(rec);
        try testing.expectError(error.EchInvalidOuterExtension, t.s.feed(rec));
    }
    {
        // TLS 1.2 in the inner hello's versions; GREASE there is fine.
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example", .versions = &.{ 0x0303, 0x0304 } }, .{});
        defer testing.allocator.free(rec);
        try testing.expectError(error.EchInvalidInner, t.s.feed(rec));
    }
    {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(.{ .sni = "public.example" }, .{ .sni = "secret.example", .versions = &.{ 0x0a0a, 0x0304 } }, .{});
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(t.s.echAccepted());
    }
}

test "wave 3: CertifiedKey — a delegated credential 4 + 65532 octets is past 2^16 - 1; the digest is the message's" {
    var t: TestDc = undefined;
    try t.init();
    {
        const dc = try testing.allocator.alloc(u8, 65532);
        defer testing.allocator.free(dc);
        @memset(dc, 0xaa);
        std.mem.writeInt(u32, dc[0..4], 60, .big);
        std.mem.writeInt(u16, dc[4..6], 0x0403, .big);
        std.mem.writeInt(u24, dc[6..9], 65518, .big);
        std.mem.writeInt(u16, dc[9 + 65518 ..][0..2], 0x0403, .big);
        std.mem.writeInt(u16, dc[9 + 65518 + 2 ..][0..2], 1, .big);
        var ck = t.certifiedKey();
        ck.delegated_credential = dc;
        try testing.expectError(error.LeafExtensionsTooLong, ck.check());
    }
    {
        // Two certificates and a credential: the credential is the leaf's alone.
        const chain2 = [_][]const u8{ test_chain[0], &certs.p384_cert };
        var ck = t.certifiedKey();
        ck.chain = &chain2;
        var entries: [CertifiedKey.max_chain_len]messages.CertificateEntry = undefined;
        var buf: [8192]u8 = undefined;
        const m = try ck.certificateMessage(&buf, &entries, .{});
        var want: [32]u8 = undefined;
        Sha256.hash(m[4..], &want, .{});
        try testing.expectEqualSlices(u8, &want, &ck.certificateDigest(.{}).?);
    }
}

test "wave 3: delegated.check over a leaf of 16384 octets verifies; one octet more is BadSignature" {
    var t: TestDc = undefined;
    try t.init();
    // The test leaf, its signature BIT STRING padded so the whole is 16384 octets
    // (`check` reads the leaf's key; its own signature is the client's to check).
    const src = &certs.p256_cert;
    const tbs_len = 4 + std.mem.readInt(u16, src[6..8], .big);
    const alg_len = 2 + @as(usize, src[4 + tbs_len + 1]);
    const bs_at = 4 + tbs_len + alg_len;
    std.debug.assert(src[bs_at] == 0x03 and src[bs_at + 1] < 0x80);
    const bs = src[bs_at + 2 ..][0..src[bs_at + 1]];
    var leaf: [delegated.max_leaf_len + 1]u8 = @splat(0);
    const want = delegated.max_leaf_len;
    leaf[0..2].* = .{ 0x30, 0x82 };
    std.mem.writeInt(u16, leaf[2..4], want - 4, .big);
    @memcpy(leaf[4..][0 .. tbs_len + alg_len], src[4..][0 .. tbs_len + alg_len]);
    const content_len = want - bs_at - 4;
    leaf[bs_at..][0..2].* = .{ 0x03, 0x82 };
    std.mem.writeInt(u16, leaf[bs_at + 2 ..][0..2], @intCast(content_len), .big);
    @memcpy(leaf[bs_at + 4 ..][0..bs.len], bs);
    var raw: [600]u8 = undefined;
    const spki = delegated.spkiEd25519(&t.spki, &t.ed.public_key.bytes);
    const dc = try delegated.issue(&raw, leaf[0..want], testKey().key.?, 0x0403, spki, 0x0807, 60, null);
    _ = try delegated.check(dc, leaf[0..want]);
    // A leaf over the limit, whatever it holds.
    const small = [_]u8{ 0, 0, 0, 60, 0x04, 0x03, 0, 0, 2, 0xaa, 0xbb, 0x04, 0x03, 0, 1, 0xcc };
    try testing.expectError(error.BadSignature, delegated.check(&small, &leaf));
}

test "STACKPROBE: wave 3 — no ECH private key residue after ech.openFirst called directly" {
    const sp = @import("testkit").stackprobe;
    try sp.skipUnlessOptimized();
    const P = sp.Probe(.{ .window = 128 * 1024 });
    const t = try EchTest.create(.{});
    defer t.destroy();
    // EchTest's key is 32 equal octets, which no needle window can see: a
    // key of distinct octets, its config and the sender to it, instead.
    var seed: [32]u8 = undefined;
    Sha256.hash("wave 3 ech probe key", &seed, .{});
    t.kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(seed);
    t.config = try ech.makeConfig(&t.config_buf, 9, &t.kp.public_key, "public.example", 0);
    t.keys = .{.{ .config = t.config, .private_key = &t.kp.secret_key }};
    t.keys_cfg.keys = &t.keys;
    var info: [8 + 1100]u8 = undefined;
    @memcpy(info[0..8], "tls ech\x00");
    @memcpy(info[8..][0..t.config.len], t.config);
    const eph = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(0x55));
    try hpke.schedule.setupBaseSDeterministic(hpke.X25519Kem, aesgcm.Aes128Gcm, 32, &t.sender, t.kp.public_key, &eph, info[0 .. 8 + t.config.len]);
    var d = try EchDirect.init(t);
    defer d.deinit();
    const buf = try testing.allocator.alloc(u8, ech.bufferLen(d.body.len));
    defer testing.allocator.free(buf);
    var opener: ech.Opener = .{ .aes128 = undefined };
    defer opener.wipe();
    // hpke's decapsulation burns its own frames; `openFirst` has no burn: needles only.
    _ = try P.run("openFirst", ech.openFirst, .{ &t.keys_cfg, &d.ch, d.body, &d.offer, buf, &opener }, &[_][]const u8{&t.kp.secret_key}, .{ .residue = false });
    // It opened: the opener holds a context.
    try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&opener), 0));
}

test "wave 3: an RSA key too short for PSS-SHA-512 does not get that scheme; a CRT fault while signing is internal_error" {
    var prng = std.Random.DefaultPrng.init(0x5a);
    const kp = try testing.allocator.create(rsa.KeyPair);
    defer testing.allocator.destroy(kp);
    try rsa.generate(kp, prng.random(), 1024, 65537);
    const chain = [_][]const u8{&certs.rsa2048_cert};
    {
        // The client takes PSS-SHA-512 only: no scheme.
        const ck: CertifiedKey = .{ .chain = &chain, .key = .{ .rsa = &kp.secret_key } };
        const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
        const r = try w3Feed(&cfg, .{ .sig_algs = &.{0x0806} }, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(@as(?Error, error.HandshakeFailure), r.err);
    }
    {
        // Preferred SHA-512 is passed over for the next one the key can make.
        const ck: CertifiedKey = .{ .chain = &chain, .key = .{ .rsa = &kp.secret_key }, .signature_schemes = &.{ 0x0806, 0x0804 } };
        const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
        const r = try w3Feed(&cfg, .{ .sig_algs = &.{ 0x0806, 0x0804 } }, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(null, r.err);
        try testing.expectEqual(State.client_finished, r.s.state);
    }
    {
        // A corrupted CRT exponent: the fault check refuses the signature.
        const bad = try testing.allocator.create(rsa.SecretKey);
        defer testing.allocator.destroy(bad);
        try rsa.SecretKey.fromDer(bad, &certs.rsa2048_pkcs1);
        std.mem.asBytes(&bad.dp)[0] ^= 1;
        const ck: CertifiedKey = .{ .chain = &chain, .key = .{ .rsa = bad } };
        const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
        const r = try w3Feed(&cfg, .{ .sig_algs = &.{0x0804} }, 32 * 1024);
        defer w3Done(r);
        try testing.expectEqual(@as(?Error, error.InternalError), r.err);
    }
}

test "wave 3: minOutputLen counts each ticket's early_data extension" {
    var strikes: tlsresume.replay.StrikeRegister = .init(testing.allocator, 4, 3600 * 1000);
    defer strikes.deinit();
    var used: [2]usize = undefined;
    var bound: [2]usize = undefined;
    for (0..2) |i| {
        const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .count = 40, .strikes = if (i == 1) &strikes else null });
        defer r.destroy();
        bound[i] = minOutputLen(&r.cfg, testKey());
        try w3BeforeFinished(r);
        try testing.expect((try r.finished()).event == .handshake_done);
        used[i] = r.s.pendingOutput().len;
    }
    // 40 tickets, 8 octets of early_data each on the wire; the bound grows at least as much.
    try testing.expect(used[1] >= used[0] + 40 * 8);
    try testing.expect(bound[1] - bound[0] >= used[1] - used[0]);
}

test "wave 3: delegated.check refuses a leaf one octet over max_leaf_len beside the longest credential body" {
    // A credential body of 9 + 1024 octets (the most `check` takes) leaves no
    // room in its buffer for a longer leaf: the leaf check must come first.
    var dc: [9 + 1024 + 2 + 2 + 1]u8 = @splat(0xaa);
    std.mem.writeInt(u32, dc[0..4], 60, .big);
    std.mem.writeInt(u16, dc[4..6], 0x0403, .big);
    std.mem.writeInt(u24, dc[6..9], 1024, .big);
    std.mem.writeInt(u16, dc[9 + 1024 ..][0..2], 0x0403, .big);
    std.mem.writeInt(u16, dc[9 + 1024 + 2 ..][0..2], 1, .big);
    const leaf: [delegated.max_leaf_len + 1]u8 = @splat(0x30);
    try testing.expectError(error.BadSignature, delegated.check(&dc, &leaf));
}

test "wave 3: the worst first flight — a retry, the longest share, a 255-octet protocol, 64-octet records — fits minOutputLen with room to spare" {
    const gpa = testing.allocator;
    var prng = std.Random.DefaultPrng.init(1);
    const proto: [255]u8 = @splat('p');
    const protos = [_][]const u8{&proto};
    const group = kex.secp384r1_mlkem1024_group;
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .groups = &.{group}, .alpn_protocols = &protos };
    const n = minOutputLen(&cfg, testKey());
    const first: Hello = .{ .groups = &.{ group, 0x001d }, .alpn = &protos, .record_size_limit = 64, .sni = "localhost" };
    const r = try w3Feed(&cfg, first, n);
    defer w3Done(r);
    try testing.expectEqual(null, r.err);
    try testing.expectEqual(State.client_hello_retry, r.s.state);
    const kp = try gpa.create(kex.KeyPair);
    defer gpa.destroy(kp);
    try kex.generate(group, prng.random(), kp);
    var second = first;
    second.shares = &.{.{ group, kp.public[0..kp.public_len] }};
    const rec = try buildRecord(gpa, second);
    defer gpa.free(rec);
    _ = try r.s.feed(rec);
    try testing.expectEqual(State.client_finished, r.s.state);
    // The HelloRetryRequest and the whole flight, undrained: the bound has
    // more spare than its per-record terms (8 records, 176 octets) and the
    // margin together — the ServerHello goes out in one plaintext record,
    // which the bound counts as 63-octet protected ones.
    const used = r.s.pendingOutput().len;
    try testing.expect(n >= used + outbound.alert_reserve + 176 + 64);
}

// ---- Wave 4 (2026-11-12 whole-module re-run): guards the 2026-11 schemata never reached.

test "wave 4: a strike register that cannot remember a ticket refuses it (fail closed)" {
    var fa = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = 0 });
    var reg = tlsresume.replay.StrikeRegister.init(fa.allocator(), 4, 60_000);
    defer reg.deinit();
    const g = strikeRegisterGuard(&reg);
    try testing.expect(!g.admit(g.ctx, "ticket", 0));
    // With memory the same ticket is admitted once, then refused.
    var ok = tlsresume.replay.StrikeRegister.init(testing.allocator, 4, 60_000);
    defer ok.deinit();
    const g2 = strikeRegisterGuard(&ok);
    try testing.expect(g2.admit(g2.ctx, "ticket", 0));
    try testing.expect(!g2.admit(g2.ctx, "ticket", 1));
}

test "wave 4: CacheTicketer seals into room of exactly cache_id_len octets" {
    const Cache = SessionCache(0);
    var cache: Cache = try .init(testing.allocator, 2, 100);
    defer cache.deinit();
    const Fixed = struct {
        fn now(_: ?*anyopaque) i64 {
            return 50_999;
        }
    };
    var prng = std.Random.DefaultPrng.init(3);
    const ct: CacheTicketer(Cache) = .{ .cache = &cache, .clock = .{ .now_ms = Fixed.now }, .random = prng.random() };
    const t = ct.ticketer();
    var room: [64]u8 = undefined;
    const id = t.seal(t.ctx, "state", @splat(0), room[0..cache_id_len]) orelse return error.TestUnexpectedResult;
    try testing.expectEqual(@as(usize, cache_id_len), id.len);
    var out: [ticketStateLen(0)]u8 = undefined;
    try testing.expectEqualStrings("state", t.open(t.ctx, id, 50, &out).?);
}

test "wave 4: minOutputLen counts the client leaf each ticket may carry" {
    const plain = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .count = 4 });
    defer plain.destroy();
    const auth = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .count = 4, .client_auth = true });
    defer auth.destroy();
    // Four tickets, each with a leaf of up to `default_max_leaf_len`.
    try testing.expect(minOutputLen(&auth.cfg, testKey()) >= 4 * clientauth.default_max_leaf_len);
    try testing.expect(minOutputLen(&auth.cfg, testKey()) > minOutputLen(&plain.cfg, testKey()));
}

test "wave 4: only the first max_psk_identities identities of a hello are looked at" {
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
    defer r.destroy();
    var store: [1][1024]u8 = undefined;
    var t: [1][]const u8 = undefined;
    try r.issue(false, &store, &t);
    // The ticket as the last identity looked at resumes; as the one after, it is not seen.
    for ([_]usize{ max_psk_identities - 1, max_psk_identities }) |at| {
        var ids: [max_psk_identities + 1][]const u8 = undefined;
        for (&ids) |*id| id.* = "not a ticket";
        ids[at] = t[0];
        const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
        defer r2.destroy();
        const rec = try w3PskHello(.{ .psk_modes = &.{1} }, &ids, at, "");
        defer testing.allocator.free(rec);
        _ = try r2.hello(rec);
        try testing.expectEqual(at == max_psk_identities - 1, r2.s.isResumed());
    }
}

test "wave 4: a ClientHello that does not parse: decode_error when malformed, illegal_parameter for a repeated extension" {
    try expectRefusal(.{ .extra = &.{.{ 18, "x" }} }, error.DecodeError, .decode_error);
    try expectRefusal(.{ .extra = &.{ .{ 0x7777, "" }, .{ 0x7777, "" } } }, error.IllegalParameter, .illegal_parameter);
}

test "wave 4: an inner hello that does not parse after decryption is refused with the parse's own error" {
    const outer: Hello = .{ .sni = "public.example" };
    const bad = [_]struct { Hello, Error }{
        .{ .{ .sni = "secret.example", .extra = &.{.{ 18, "x" }} }, error.DecodeError },
        .{ .{ .sni = "secret.example", .extra = &.{ .{ 0x7777, "" }, .{ 0x7777, "" } } }, error.IllegalParameter },
    };
    for (bad) |c| {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(outer, c[0], .{});
        defer testing.allocator.free(rec);
        try testing.expectError(c[1], t.s.feed(rec));
    }
}

test "wave 4: an ECH offer sealed with AES-256-GCM or ChaCha20-Poly1305 is opened, as one with AES-128-GCM" {
    const outer: Hello = .{ .sni = "public.example" };
    const inner: Hello = .{ .sni = "secret.example" };
    for ([_]u16{ ech.aead_aes128_gcm, ech.aead_aes256_gcm, ech.aead_chacha20_poly1305 }) |a| {
        const t = try EchTest.create(.{});
        defer t.destroy();
        const rec = try t.clientHello(outer, inner, .{ .aead = a, .seal_aead = a });
        defer testing.allocator.free(rec);
        _ = try t.s.feed(rec);
        try testing.expect(t.s.echAccepted());
        try testing.expectEqualStrings("secret.example", t.s.serverName().?);
    }
}

test "wave 4: a backend server takes an inner offer in the first hello only, and a malformed one is refused" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    {
        // An inner offer that first shows in the second hello is not confirmed.
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const r1 = try buildRecord(testing.allocator, x25519_share_first);
        defer testing.allocator.free(r1);
        try testing.expect((try s.feed(r1)).event == .need_more);
        var second = p256_only;
        second.ech = &.{1};
        const r2 = try buildRecord(testing.allocator, second);
        defer testing.allocator.free(r2);
        _ = try s.feed(r2);
        try testing.expect(s.ech_state == .none);
    }
    {
        // An outer offer is no business of a server without keys: not looked at.
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .ech = &.{0} });
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        try testing.expect(s.ech_state == .none);
    }
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .ech = &.{1} });
        defer testing.allocator.free(rec);
        _ = try s.feed(rec);
        try testing.expect(s.ech_state == .backend);
    }
    try expectRefusal(.{ .ech = &.{ 1, 0xff } }, error.DecodeError, .decode_error);
}

test "wave 4: legacy_version of exactly TLS 1.0 is let through" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .legacy_version = 0x0301 });
    defer testing.allocator.free(rec);
    _ = try s.feed(rec);
    try testing.expect(s.pendingOutput().len != 0);
}

test "wave 4: QUIC — a one-octet legacy_session_id is refused, and the JA4 of a QUIC hello says so" {
    var prng = std.Random.DefaultPrng.init(1);
    const quic: Quic = .{ .transport_parameters = "TP" };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .alpn_protocols = &.{"h3"}, .quic = &quic, .ja4 = true };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [8192]u8 = undefined;
    {
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const rec = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "c", .session_id = "a" });
        defer testing.allocator.free(rec);
        try testing.expectError(error.IllegalParameter, s.quicFeed(.initial, rec[5..]));
    }
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{ .alpn = &.{"h3"}, .quic_tp = "c" });
    defer testing.allocator.free(rec);
    _ = try s.quicFeed(.initial, rec[5..]);
    try testing.expectEqual(@as(u8, 'q'), s.ja4().?[0]);
}

test "wave 4: an ECHConfig with octets after its extensions is not a config" {
    const kp = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(3));
    var buf: [256]u8 = undefined;
    const good = try ech.makeConfig(&buf, 9, &kp.public_key, "public.example", 0);
    _ = try ech.parseConfig(good);
    var longer: [257]u8 = undefined;
    @memcpy(longer[0..good.len], good);
    longer[good.len] = 0xaa;
    std.mem.writeInt(u16, longer[2..4], @intCast(good.len - 4 + 1), .big);
    try testing.expectError(error.InvalidConfig, ech.parseConfig(longer[0 .. good.len + 1]));
}

test "wave 4: a HelloRetryRequest allows a second compatibility CCS, and no third" {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const r1 = try buildRecord(testing.allocator, x25519_share_first);
    defer testing.allocator.free(r1);
    try testing.expect((try s.feed(r1)).event == .need_more);
    try testing.expectEqual(State.client_hello_retry, s.state);
    const ccs = [_]u8{ 20, 3, 3, 0, 1, 1 };
    var c1 = ccs;
    _ = try s.feed(&c1);
    var c2 = ccs;
    _ = try s.feed(&c2);
    var c3 = ccs;
    try testing.expectError(error.UnexpectedMessage, s.feed(&c3));
}

/// The octets a server queues for the client's Finished: its tickets.
fn w4TicketBytes(r: *W3Script) !usize {
    const rec = try buildRecord(testing.allocator, .{ .psk_modes = &.{1} });
    defer testing.allocator.free(rec);
    _ = try r.hello(rec);
    r.s.discardOutput(r.s.pendingOutput().len);
    try testing.expect((try r.finished()).event == .handshake_done);
    return r.s.pendingOutput().len;
}

test "wave 4: a ticket carries the early_data extension only when early data has a size" {
    var strikes = tlsresume.replay.StrikeRegister.init(testing.allocator, 8, 60_000);
    defer strikes.deinit();
    const none = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
    defer none.destroy();
    const zero = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .strikes = &strikes });
    defer zero.destroy();
    zero.early.max_size = 0;
    const some = try W3Script.create(.{ .ticketer = W3Plain.ticketer, .strikes = &strikes });
    defer some.destroy();
    const n_none = try w4TicketBytes(none);
    try testing.expectEqual(n_none, try w4TicketBytes(zero));
    try testing.expect(try w4TicketBytes(some) > n_none);
}

test "wave 5: a Certificate that does not fit the output is OutputFull at every size, never internal_error" {
    // Sizes from the ServerHello alone upward: somewhere in the climb the
    // output holds the EncryptedExtensions but not the Certificate that
    // follows, and `certificateMessage`'s BufferTooSmall is OutputFull there.
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var failed: usize = 0;
    var out_len: usize = 64;
    while (out_len <= 8192) : (out_len += 16) {
        const r = try w3Feed(&cfg, .{}, out_len);
        defer w3Done(r);
        if (r.err == null) break;
        try testing.expectEqual(@as(?Error, error.OutputFull), r.err);
        failed += 1;
    } else return error.NeverFit;
    try testing.expect(failed > 10);
}

test "wave 5: a certificate chain that bypassed check is internal_error at the ClientHello, not OutputFull" {
    // The ClientHello step runs `check` on the key it picked, so
    // `certificateMessage`'s FieldTooLong and InvalidStaples are unreachable
    // (the mapping to InternalError there is defensive; the mutant that
    // maps them to OutputFull is equivalent). An empty chain, which `check`
    // refuses, fails here instead, as the server's own fault.
    var prng = std.Random.DefaultPrng.init(1);
    var ck = testKey().*;
    ck.chain = &.{};
    const cfg: Config = .{ .certificate = .{ .fixed = &ck }, .random = prng.random() };
    const r = try w3Feed(&cfg, .{}, 32 * 1024);
    defer w3Done(r);
    try testing.expectEqual(@as(?Error, error.InternalError), r.err);
}

/// Two steps run under `burn.handshake_burn`: the offloaded signature
/// finishing the flight (Finished, the application secrets) and the blob
/// seal. ReleaseFast only; a build without the burn leaves the keys in the
/// dead stack below the call.
const wave5_sp = @import("testkit").stackprobe;
const Wave5Probe = wave5_sp.Probe(.{ .window = 320 * 1024, .repeats = 1 });

test "STACKPROBE: wave 5 — no secret residue after provideSignature" {
    try wave5_sp.skipUnlessOptimized();
    const off: CertifiedKey = .{ .chain = &test_chain, .key = null, .offload = .{ .schemes = &.{0x0403} } };
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = &off }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const rec = try buildRecord(testing.allocator, .{});
    defer testing.allocator.free(rec);
    try testing.expect((try s.feed(rec)).event == .signature_needed);
    var buf: [certverify.max_signature_len]u8 = undefined;
    const sig = try certverify.signContent(.ecdsa_secp256r1_sha256, testKey().key.?, s.signatureRequest().?.message, null, &buf);
    // The steps past the burn (the transcript, the record layer) leave public
    // data, which reaches below the burn's 16 KiB: needles only.
    _ = try Wave5Probe.run("provideSignature", Server.provideSignature, .{ &s, sig }, &[_][]const u8{
        s.client_handshake_secret[0..32], s.client_application_secret[0..32], s.server_application_secret[0..32], s.exporter_master_secret[0..32],
    }, .{ .residue = false });
    try testing.expect(s.state == .client_finished);
}

test "STACKPROBE: wave 5 — no secret residue after serialize" {
    try wave5_sp.skipUnlessOptimized();
    const p = try createPeerWith(.{ .extract = true });
    defer p.destroy();
    // `serialize` wipes the live ones: the needles are copies.
    var secrets: [3][32]u8 = .{ p.s.client_application_secret[0..32].*, p.s.server_application_secret[0..32].*, p.s.exporter_master_secret[0..32].* };
    defer std.crypto.secureZero(u8, std.mem.asBytes(&secrets));
    var blob: [8192]u8 = undefined;
    // Distinct octets: the blob key's AEAD state in `serializeBody` starts with
    // the key itself, a needle the probe can see (32 equal octets it cannot).
    var key: [32]u8 = undefined;
    Sha256.hash("wave 5 serialize probe key", &key, .{});
    defer std.crypto.secureZero(u8, &key);
    const key_needle = key;
    _ = try Wave5Probe.run("serialize", Server.serialize, .{ &p.s, &blob, &key, "" }, &[_][]const u8{ &secrets[0], &secrets[1], &secrets[2], &key_needle }, .{});
}

test "Config.check: what every handshake would refuse with internal_error is refused up front" {
    var prng = std.Random.DefaultPrng.init(1);
    const base: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    try base.check();
    var all = base;
    all.groups = &supported_groups;
    try all.check();

    var c = base;
    c.cipher_suites = &.{};
    try testing.expectError(error.NoCipherSuites, c.check());
    c = base;
    c.groups = &.{};
    try testing.expectError(error.NoGroups, c.check());
    c.groups = &.{ kex.x25519_group, 0x0042 };
    try testing.expectError(error.UnsupportedGroup, c.check());
    c = base;
    c.alpn_protocols = &.{ "h2", "" };
    try testing.expectError(error.InvalidAlpnProtocol, c.check());
    const long: [256]u8 = @splat('x');
    c.alpn_protocols = &.{&long};
    try testing.expectError(error.InvalidAlpnProtocol, c.check());
    c.alpn_protocols = &.{long[0..255]};
    try c.check();

    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock } };
    c = base;
    c.client_auth = &auth;
    try c.check();
    auth.schemes = &.{};
    try testing.expectError(error.ClientAuthSchemes, c.check());
    auth.schemes = &.{ 0x0401, 0x0201 }; // RSA PKCS#1 v1.5 only
    try testing.expectError(error.ClientAuthSchemes, c.check());
    auth.schemes = &.{ 0x0401, 0x0403 };
    try c.check();
    auth.authorities = &.{ "dn", "" };
    try testing.expectError(error.ClientAuthAuthorities, c.check());
    const big: [40000]u8 = @splat(0x30);
    auth.authorities = &.{ &big, &big };
    try testing.expectError(error.ClientAuthAuthorities, c.check());
    auth.authorities = &.{&big};
    try c.check();

    const tp: [65536]u8 = @splat(0);
    var quic: Quic = .{ .transport_parameters = &tp };
    c = base;
    c.quic = &quic;
    try testing.expectError(error.QuicTransportParameters, c.check());
    quic.transport_parameters = tp[0..65535];
    try c.check();

    // The fixed certificate's own check, RFC 8879 copies included.
    var stale = testKey().*;
    stale.compressed_certificates = &.{.{ .algorithm = 1, .uncompressed_len = 1, .data = "z" }};
    c = base;
    c.certificate = .{ .fixed = &stale };
    try testing.expectError(error.CompressedStale, c.check());
    const empty_chain: CertifiedKey = .{ .chain = &.{}, .key = testKey().key };
    c.certificate = .{ .fixed = &empty_chain };
    try testing.expectError(error.ChainLength, c.check());

    // The ECH keys' own check.
    const no_keys: ech.Ech = .{ .keys = &.{} };
    c = base;
    c.ech = &no_keys;
    try testing.expectError(error.Unsupported, c.check());
}

test "peerCertificates: the whole chain the client sent with setPeerChainBuffer, the leaf alone without" {
    const chain_certs = @import("client_chain_certs.zig");
    var prng = std.Random.DefaultPrng.init(1);
    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock } };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .client_auth = &auth };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [4096]u8 = undefined;
    var peer: [peerBufferLen(clientauth.default_max_leaf_len)]u8 = undefined;
    // Certificate: context, certificate_list of leaf and intermediate.
    const certs_in = [_][]const u8{ &chain_certs.leaf_cert, &chain_certs.inter_cert };
    var msg: [4 + 1 + 3 + 2 * (3 + 2) + chain_certs.leaf_cert.len + chain_certs.inter_cert.len]u8 = undefined;
    msg[0] = 11;
    std.mem.writeInt(u24, msg[1..4], msg.len - 4, .big);
    msg[4] = 0;
    std.mem.writeInt(u24, msg[5..8], msg.len - 8, .big);
    var at: usize = 8;
    for (certs_in) |der| {
        std.mem.writeInt(u24, msg[at..][0..3], @intCast(der.len), .big);
        @memcpy(msg[at + 3 ..][0..der.len], der);
        std.mem.writeInt(u16, msg[at + 3 + der.len ..][0..2], 0, .big);
        at += 3 + der.len + 2;
    }
    var chain_buf: [1024]u8 = undefined;
    for ([_]bool{ true, false }) |with_buf| {
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        if (with_buf) s.peer_chain_buf = &chain_buf;
        try testing.expect(try s.onHandshake(handshakeMessage(&msg)) == null);
        try testing.expectEqual(null, s.peerCertificates()); // not before its CertificateVerify
        s.peer_authenticated = true; // as the CertificateVerify would
        var it = s.peerCertificates().?;
        try testing.expectEqualSlices(u8, &chain_certs.leaf_cert, it.next().?);
        if (with_buf) try testing.expectEqualSlices(u8, &chain_certs.inter_cert, it.next().?);
        try testing.expectEqual(null, it.next());
        try testing.expectEqual(null, it.next());
    }
    // An intermediate that does not fit the caller's buffer: bad_certificate.
    var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
    s.peer_chain_buf = chain_buf[0 .. 3 + chain_certs.inter_cert.len - 1];
    try testing.expectError(error.BadCertificate, s.onHandshake(handshakeMessage(&msg)));
    s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
    s.peer_chain_buf = chain_buf[0 .. 3 + chain_certs.inter_cert.len];
    try testing.expect(try s.onHandshake(handshakeMessage(&msg)) == null);
    try testing.expectEqual(@as(u32, 3 + chain_certs.inter_cert.len), s.peer_chain_len);
}

test "a ticket's limit is the earliest notAfter of the chain the client sent, wherever in it; 0 when one cannot be read" {
    const chain_certs = @import("client_chain_certs.zig");
    const expiring = @import("client_expiring_chain_certs.zig");
    var prng = std.Random.DefaultPrng.init(1);
    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock } };
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .client_auth = &auth };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [4096]u8 = undefined;
    var peer: [peerBufferLen(clientauth.default_max_leaf_len)]u8 = undefined;
    // `chain_certs` and the expiring chain's leaf end in 2046, its
    // intermediate in 2036.
    const end_2046 = notAfterSeconds(&chain_certs.leaf_cert);
    try testing.expectEqual(@as(i64, 2_398_377_600), end_2046);
    try testing.expectEqual(end_2046, notAfterSeconds(&chain_certs.inter_cert));
    try testing.expectEqual(expiring.inter_not_after, notAfterSeconds(&expiring.inter_cert));
    const cut = expiring.inter_cert[0 .. expiring.inter_cert.len - 1];
    // A certificate whose date the walk still reads, and which is not one:
    // the SET inside its issuer ends an octet before its content does. The
    // walk takes a name whole; only the check before it looks inside
    // (mutation 2026-12-30: without that check the date was believed).
    var bent: [expiring.inter_cert.len]u8 = expiring.inter_cert;
    const ecdsa_with_sha256 = [_]u8{ 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02 };
    const issuer = std.mem.find(u8, &bent, &ecdsa_with_sha256).? + ecdsa_with_sha256.len;
    try testing.expectEqual(@as(u8, 0x30), bent[issuer]); // Name
    try testing.expectEqual(@as(u8, 0x31), bent[issuer + 2]); // its first SET
    bent[issuer + 3] -= 1;
    try testing.expectEqual(expiring.inter_not_after, notAfterSeconds(&bent));
    if (x509.safe.validateForStdParse(&bent)) |_| return error.TestUnexpectedResult else |_| {}
    const Case = struct { certs: []const []const u8, want: i64 };
    for ([_]Case{
        .{ .certs = &.{&chain_certs.leaf_cert}, .want = end_2046 },
        .{ .certs = &.{ &chain_certs.leaf_cert, &chain_certs.inter_cert }, .want = end_2046 },
        .{ .certs = &.{ &chain_certs.leaf_cert, &expiring.inter_cert }, .want = expiring.inter_not_after },
        // Not the first after the leaf alone, nor the last alone.
        .{ .certs = &.{ &chain_certs.leaf_cert, &expiring.inter_cert, &chain_certs.inter_cert }, .want = expiring.inter_not_after },
        .{ .certs = &.{ &chain_certs.leaf_cert, &chain_certs.inter_cert, &expiring.inter_cert }, .want = expiring.inter_not_after },
        // What the verifier took and nobody can read ends at once: an
        // empty SEQUENCE, a certificate short of its last octet.
        .{ .certs = &.{ &chain_certs.leaf_cert, &.{ 0x30, 0x00 } }, .want = 0 },
        .{ .certs = &.{ &chain_certs.leaf_cert, &chain_certs.inter_cert, cut }, .want = 0 },
        .{ .certs = &.{ &chain_certs.leaf_cert, &bent }, .want = 0 },
    }) |case| {
        var msg: [4096]u8 = undefined;
        var at: usize = 8;
        for (case.certs) |der| {
            std.mem.writeInt(u24, msg[at..][0..3], @intCast(der.len), .big);
            @memcpy(msg[at + 3 ..][0..der.len], der);
            std.mem.writeInt(u16, msg[at + 3 + der.len ..][0..2], 0, .big);
            at += 3 + der.len + 2;
        }
        msg[0] = 11;
        std.mem.writeInt(u24, msg[1..4], @intCast(at - 4), .big);
        msg[4] = 0;
        std.mem.writeInt(u24, msg[5..8], @intCast(at - 8), .big);
        var s = rfc8448S6Server(&cfg, &joiner, &out, &peer);
        try testing.expect(try s.onHandshake(handshakeMessage(msg[0..at])) == null);
        try testing.expectEqual(case.want, s.peer_not_after);
    }
}

test "RFC 9149: ticket_request picks the ticket count within max_requested, echoed in the EncryptedExtensions (rustls)" {
    const none: u8 = 0;
    var tickets: Tickets = .{ .ticketer = .{ .ctx = &none, .seal = NoTickets.seal, .open = NoTickets.open }, .clock = .{ .now_ms = NoTickets.now }, .count = 3 };
    const Case = struct { req: ?[2]u8, max: u8, due: u8 };
    const cases = [_]Case{
        .{ .req = null, .max = 2, .due = 3 }, // none asked: `count`
        .{ .req = .{ 1, 0 }, .max = 2, .due = 1 },
        .{ .req = .{ 0, 4 }, .max = 2, .due = 0 }, // a full handshake reads new_session_count
        .{ .req = .{ 5, 1 }, .max = 2, .due = 2 }, // capped
        .{ .req = .{ 5, 1 }, .max = 8, .due = 5 },
    };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var msgs: [32 * 1024]u8 = undefined;
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        tickets.max_requested = c.max;
        var prng = std.Random.DefaultPrng.init(1);
        const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &tickets };
        var s: Server = .init(&cfg, &joiner, &out);
        defer s.deinit();
        const extra = [_]struct { u16, []const u8 }{.{ 58, if (c.req) |*r| r else "" }};
        const rec = try buildRecord(testing.allocator, .{ .psk_modes = &.{1}, .extra = if (c.req != null) &extra else &.{} });
        defer testing.allocator.free(rec);
        const n = try openFirstFlight(&s, rec, &msgs);
        try testing.expectEqual(c.due, s.tickets_due);
        const ee = msgs[0 .. 4 + std.mem.readInt(u24, msgs[1..4], .big)];
        const echoed = std.mem.indexOf(u8, ee, &.{ 0, 58, 0, 1, c.due }) != null;
        try testing.expectEqual(c.req != null, echoed);
        try testing.expect(n > ee.len);
    }
    // A request of the wrong length is decode_error.
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random(), .tickets = &tickets };
    const r = try refuse(.{ .psk_modes = &.{1}, .extra = &.{.{ 58, &.{1} }} }, cfg);
    try testing.expectEqual(error.DecodeError, r.err);
}

test "RFC 9149: a resumption takes resumption_count" {
    const r = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
    defer r.destroy();
    var store: [1][1024]u8 = undefined;
    var t: [1][]const u8 = undefined;
    try r.issue(false, &store, &t);
    for ([_][2]u8{ .{ 2, 1 }, .{ 0, 2 }, .{ 1, 0 } }) |req| {
        const r2 = try W3Script.create(.{ .ticketer = W3Plain.ticketer });
        defer r2.destroy();
        const rec = try w3PskHello(.{ .psk_modes = &.{1}, .extra = &.{.{ 58, &req }} }, &t, 0, "");
        defer testing.allocator.free(rec);
        _ = try r2.hello(rec);
        try testing.expect(r2.s.isResumed());
        try testing.expectEqual(req[1], r2.s.tickets_due);
    }
}

test "extra_groups: each is negotiated and served alone when Config.groups enables it, refused by the defaults" {
    var prng = std.Random.DefaultPrng.init(0x0521);
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    for (extra_groups) |g| {
        errdefer std.debug.print("group 0x{x}\n", .{g});
        var kp: kex.KeyPair = undefined;
        try kex.generate(g, prng.random(), &kp);
        const ch: Hello = .{ .groups = &.{g}, .shares = &.{.{ g, kp.public[0..kp.public_len] }} };
        const on: Config = .{ .certificate = .{ .fixed = testKey() }, .groups = &.{g}, .random = prng.random() };
        try on.check();
        var s: Server = undefined;
        try accept(&s, &on, &joiner, &out, ch);
        defer s.deinit();
        try testing.expectEqual(@as(?u16, g), s.negotiatedGroup());
        const off: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
        var s0: Server = .init(&off, &joiner, &out);
        defer s0.deinit();
        const rec = try buildRecord(testing.allocator, ch);
        defer testing.allocator.free(rec);
        try testing.expectError(error.HandshakeFailure, s0.feed(rec));
    }
}

// ── delta mutation run 2026-11-25 ───────────────────────────────────────────

fn retryPatched(first: Hello, second: Hello, flip: usize) !?Error {
    var prng = std.Random.DefaultPrng.init(1);
    const cfg: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var joiner: [inbound.Joiner.bufferLen(inbound.default_max_message)]u8 = undefined;
    var out: [32 * 1024]u8 = undefined;
    var s: Server = .init(&cfg, &joiner, &out);
    defer s.deinit();
    const r1 = try buildRecord(testing.allocator, first);
    defer testing.allocator.free(r1);
    _ = try s.feed(r1);
    try testing.expectEqual(State.client_hello_retry, s.state);
    const r2 = try buildRecord(testing.allocator, second);
    defer testing.allocator.free(r2);
    if (flip < r2.len) r2[flip] ^= 1;
    if (s.feed(r2)) |_| return null else |err| return @as(?Error, err);
}

test "mutation 2026-11-25: the second hello must repeat the random, the session id octets and a final empty extension" {
    // random: record header 5 + handshake header 4 + legacy_version 2
    try testing.expectEqual(@as(?Error, error.IllegalParameter), try retryPatched(x25519_share_first, p256_only, 11));
    try testing.expectEqual(@as(?Error, null), try retryPatched(x25519_share_first, p256_only, std.math.maxInt(usize)));
    var sid1 = x25519_share_first;
    sid1.session_id = &(@as([32]u8, @splat(6)));
    var sid2 = p256_only;
    sid2.session_id = &(@as([32]u8, @splat(7)));
    try testing.expectEqual(error.IllegalParameter, (try retry(sid1, "", sid2)).err.?);
    var empty_ext = p256_only;
    empty_ext.extra = &.{.{ 0x7f7f, "" }};
    try testing.expectEqual(error.IllegalParameter, (try retry(x25519_share_first, "", empty_ext)).err.?);
}

test "mutation 2026-11-25: Config.check sizes the client-auth extensions exactly, ticket requests size the output" {
    var prng = std.Random.DefaultPrng.init(1);
    const base: Config = .{ .certificate = .{ .fixed = testKey() }, .random = prng.random() };
    var auth: ClientAuth = .{ .verifier = .{ .verify = AcceptAny.verify }, .clock = .{ .now_ms = AcceptAny.clock } };
    var c = base;
    c.client_auth = &auth;
    // 32767 schemes pass the count guard but their extension is over 65535 octets
    const many = try testing.allocator.alloc(u16, 32767);
    defer testing.allocator.free(many);
    @memset(many, 0x0403);
    auth.schemes = many;
    try testing.expectError(error.ClientAuthAuthorities, c.check());
    const too_many = try testing.allocator.alloc(u16, 32768);
    defer testing.allocator.free(too_many);
    @memset(too_many, 0x0403);
    auth.schemes = too_many;
    try testing.expectError(error.ClientAuthSchemes, c.check());
    // one scheme (8 octets), the authorities header (6) and one name (2 + len): 65535 is the last that fits
    auth.schemes = &.{0x0403};
    const dn = try testing.allocator.alloc(u8, 65520);
    defer testing.allocator.free(dn);
    @memset(dn, 0x30);
    auth.authorities = &.{dn[0..65519]};
    try c.check();
    auth.authorities = &.{dn[0..65520]};
    try testing.expectError(error.ClientAuthAuthorities, c.check());

    var small_t = NoTickets.tickets;
    small_t.count = 1;
    small_t.max_requested = 1;
    var big_t = small_t;
    big_t.max_requested = 200;
    var small_cfg = base;
    small_cfg.tickets = &small_t;
    var big_cfg = base;
    big_cfg.tickets = &big_t;
    try testing.expect(minOutputLen(&big_cfg, testKey()) > minOutputLen(&small_cfg, testKey()) + 10000);
}
