// SPDX-License-Identifier: MIT

//! Interop: OpenSSL's `s_client` and Go's crypto/tls client
//! (`tools/go_client/main.go`) — two foreign TLS 1.3 clients — against
//! `tlsserver.Server` over loopback TCP, one connection per case.
//!
//!     zig build interop-tlsserver                     # run every case
//!     zig build interop-tlsserver -- --case p256-aes128
//!     zig build interop-tlsserver -- --capture        # also rewrite
//!                                                     # src/interop_vectors.zig
//!     zig build interop-tlsserver -- --tlsfuzzer DIR  # tlsfuzzer's scripts
//!                                                     # (tlsfuzzer.zig)
//!
//! Each case: the server (a seeded CSPRNG, so its output is a function of
//! what it receives) completes the handshake, receives "ping\n", answers
//! "pong\n" and sends close_notify. A case passes when the client exits 0,
//! verified our certificate against the test CA file and SNI `localhost`,
//! printed what the case expects (suite, group, signature type, ALPN) and
//! received "pong" (the Go client also requires the close_notify). With `--capture` every octet each side sent is written
//! to `src/interop_vectors.zig`; the module's hermetic test
//! (`interop_replay_test.zig`) feeds the client's octets to a server with
//! the same seed through `Connection` and requires the same octets back —
//! so "OpenSSL / Go accepted it" keeps being checked in every test lane,
//! with neither there.
//!
//! Needs `openssl` (3.x) and `go` on PATH; the Go client is built into
//! `.zig-cache/tlsserver-interop` first, with Go `go_toolchain` (1.26.12: a
//! P-384 share beside X25519MLKEM768), fetched once into the module cache. Run from the repository root (`zig build`
//! does) or pass `--repo-root <path>`.

const std = @import("std");
const net = std.Io.net;
const tlsserver = @import("tlsserver");
const rsa = @import("rsa");
const x509 = @import("x509");
const tlsresume = @import("tlsresume");
const bogo_shim = @import("bogo_shim.zig");
const tlsfuzzer = @import("tlsfuzzer.zig");
const certs = tlsserver.test_fixtures;
const client_certs = tlsserver.test_client_fixtures;

const Server = tlsserver.Server;
const record = tlsserver.record;

const usage =
    \\usage: interop-tlsserver [--case NAME]... [--capture] [--list] [--repo-root PATH]
    \\       interop-tlsserver --bogo [--bogo-update] [--bogo-test GLOB] [--bogo-arg RUNNER-ARG]... [--bogo-src DIR] [--repo-root PATH]
    \\       interop-tlsserver --tlsfuzzer DIR [--tlsfuzzer-python PATH] [--tlsfuzzer-script [LISTENER:]NAME]... [--tlsfuzzer-update] [--repo-root PATH]
    \\
;

pub const CertKind = enum { p256, p384, ed25519, rsa2048, p521, mldsa65 };

/// The client's certificate (`tlsserver.test_client_fixtures`).
pub const ClientCertKind = enum { none, p256, rsa2048, ed25519 };

/// `Config.client_auth`: none, or the test client CA through `x509`.
pub const ClientAuthMode = enum { off, mandatory, optional };

/// `go_quic`: Go's `tls.QUICClient` over framed TCP (`tools/go_quic_client`),
/// against `Config.quic`.
const Peer = enum { openssl, go, go_quic };

const Case = struct {
    name: []const u8,
    client: Peer = .openssl,
    why: []const u8,
    cert: CertKind = .p256,
    seed: u8,
    suites: []const record.CipherSuite = &tlsserver.server.default_cipher_suites,
    groups: []const u16 = &tlsserver.server.default_groups,
    /// `Config.prioritize_chacha`.
    prioritize_chacha: bool = false,
    /// Run live only, never written by `--capture` (the replay does not
    /// know its configuration).
    live_only: bool = false,
    /// The Go client runs with `GODEBUG=tlsdemote256ecc=0`: the group order
    /// and key shares Go sent before 1.26.12 (X25519MLKEM768 + X25519; P-384
    /// behind X25519 and P-256), which these cases were recorded with.
    go_pre_1_26_12_shares: bool = false,
    alpn: []const []const u8 = &.{},
    /// Extra client arguments (`s_client`'s, or go-client's flags).
    args: []const []const u8 = &.{},
    /// Substrings the client must print (its stdout or stderr).
    expect: []const []const u8 = &.{},
    /// `-brief` (a summary on stderr); without it the full session report
    /// goes to stdout — the only place s_client names the ALPN protocol.
    brief: bool = true,
    /// The server answers "ping\n" with a KeyUpdate asking for one back,
    /// then "pong\n", and sends close_notify once the client's KeyUpdate
    /// arrived. Go answers at once; s_client only before its next
    /// application data (not before close_notify), so it is handed
    /// "again\n" to send.
    key_update: bool = false,
    /// The server issues tickets and resumes them (`interop_stek_key` and
    /// `interop_clock_ms`: constants, so a capture replays).
    tickets: bool = false,
    /// The server must have resumed a session.
    resumed: bool = false,
    client_auth: ClientAuthMode = .off,
    /// The certificate the client presents; the server must end up with it
    /// as `peerCertificate` (from the ticket, on a resumption).
    client_cert: ClientCertKind = .none,
    /// The leaf carries `interop_ocsp_response` and `interop_sct_list`.
    staple: bool = false,
    /// The Certificate (without staples) is also there zlib-compressed
    /// (RFC 8879), by std's deflate.
    cert_comp: bool = false,
    /// The server takes early data (`interop_max_early_data`, a fresh
    /// replay register per case).
    early_data: bool = false,
    /// The server must have taken the client's early data ("ping\n" in
    /// `early.txt`; its stdin is then left empty).
    early_accepted: bool = false,
    /// The client prints `interop_exporter_len` octets exported for
    /// `interop_exporter_label` (no context); the server's must match.
    exporter: bool = false,
    /// RFC 7250: the server authenticates with its key's bare
    /// SubjectPublicKeyInfo (`CertifiedKey.raw_public_key`).
    raw_server: bool = false,
    /// RFC 7250: the client authenticates with a raw public key, the
    /// `client_cert`'s SPKI, taken by an allowlist of that one key.
    raw_client: bool = false,
    /// QUIC: `Quic.accept_early` refuses the ticket's resumption data (the
    /// server's transport parameters, `setQuicResumptionData`): 0-RTT is
    /// declined though everything else allows it.
    quic_veto: bool = false,
    /// QUIC: the `Config` has other transport parameters and the connection
    /// gets `interop_server_tp` by `setQuicTransportParameters`; the `Server`
    /// and its buffers are released once `handshake_done` was reported and
    /// the output sent, and the client's secrets and ticket are checked after.
    quic_own_params: bool = false,
    /// RFC 9849: the server holds `interop_ech_key` (config id 7, public
    /// name "public.example") and the Go client encrypts its ClientHello to
    /// it; the server must have accepted.
    ech: bool = false,
};

/// The ECH key of the `ech` cases.
pub const interop_ech_key: [32]u8 = @splat(0x45);

/// The `ECHConfigList` of `interop_ech_key`, base64 for go-client's `-ech`.
fn interopEchConfig(buf: []u8) []u8 {
    const public = std.crypto.dh.X25519.recoverPublicKey(interop_ech_key);
    return tlsserver.ech.makeConfig(buf, 7, &public, "public.example", 0) catch unreachable;
}

/// `Quic.accept_early` of the QUIC cases: the ticket must carry
/// `interop_server_tp`, and `ctx` (a bool) must not veto.
fn quicAcceptEarly(ctx: ?*anyopaque, data: []const u8) bool {
    const veto: *const bool = @ptrCast(@alignCast(ctx.?));
    return !veto.* and std.mem.eql(u8, data, &interop_server_tp);
}

/// The exporter label and length of the `exporter` cases.
pub const interop_exporter_label = "EXPERIMENTAL-tlsserver-interop";
pub const interop_exporter_len = 48;

/// The OCSP staple and SCT list of every `staple` case: an OCSPResponse of
/// status malformedRequest(1) (DER-valid, no signed body to verify) and a
/// SignedCertificateTimestampList of two SCTs, "SCT-one" and "SCT-2".
pub const interop_ocsp_response = [_]u8{ 0x30, 0x03, 0x0a, 0x01, 0x01 };
pub const interop_sct_list = [_]u8{ 0x00, 0x10, 0x00, 0x07 } ++ "SCT-one".* ++ [_]u8{ 0x00, 0x05 } ++ "SCT-2".*;

/// `EarlyData.max_size` of the `early_data` cases.
pub const interop_max_early_data: u32 = 16384;

/// The ticket key and clock of every `tickets` case (and of the replay).
pub const interop_stek_key: [32]u8 = @splat(0x5e);
pub const interop_clock_ms: i64 = 1_800_000_000_000;

/// The QUIC cases' transport parameters (opaque to the TLS layer; RFC 9000
/// §18 encodings: initial_max_data 1 MiB, initial_source_connection_id).
pub const interop_server_tp = [_]u8{ 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x0f, 0x04, 0x53, 0x52, 0x56, 0x31 };
pub const interop_client_tp = [_]u8{ 0x04, 0x04, 0x80, 0x08, 0x00, 0x00, 0x0f, 0x04, 0x43, 0x4c, 0x49, 0x31 };

const cases = [_]Case{
    .{ .name = "p256-default", .why = "OpenSSL's defaults: its first group (X25519MLKEM768) and suite", .seed = 1, .expect = &.{ "Protocol version: TLSv1.3", "Ciphersuite: TLS_AES_256_GCM_SHA384", "Verification: OK", "Negotiated TLS1.3 group: X25519MLKEM768" } },
    .{ .name = "p256-aes128", .why = "TLS_AES_128_GCM_SHA256 over X25519", .seed = 2, .args = &.{ "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-groups", "X25519" }, .expect = &.{ "Ciphersuite: TLS_AES_128_GCM_SHA256", "Peer Temp Key: X25519" } },
    .{ .name = "p256-chacha", .why = "TLS_CHACHA20_POLY1305_SHA256 over secp256r1", .seed = 3, .args = &.{ "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256", "-groups", "P-256" }, .expect = &.{ "Ciphersuite: TLS_CHACHA20_POLY1305_SHA256", "Peer Temp Key: ECDH, prime256v1" } },
    .{ .name = "p256-aes256-x25519", .why = "a P-256 certificate under the SHA-384 suite (the transcript hash is not the scheme's)", .seed = 4, .args = &.{ "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-groups", "X25519" }, .expect = &.{ "Ciphersuite: TLS_AES_256_GCM_SHA384", "Signature type: ecdsa_secp256r1_sha256" } },
    .{ .name = "p256-p384group", .why = "TLS_AES_256_GCM_SHA384 over secp384r1", .seed = 9, .args = &.{ "-groups", "P-384" }, .expect = &.{ "Ciphersuite: TLS_AES_256_GCM_SHA384", "Peer Temp Key: ECDH, secp384r1" } },
    .{ .name = "p384", .why = "an ECDSA P-384 certificate over secp384r1", .cert = .p384, .seed = 10, .args = &.{ "-groups", "P-384:X25519" }, .expect = &.{ "Signature type: ecdsa_secp384r1_sha384", "Peer Temp Key: ECDH, secp384r1", "Verification: OK" } },
    .{ .name = "p521", .why = "an ECDSA P-521 certificate (ecdsa_secp521r1_sha512, `p521`)", .cert = .p521, .seed = 70, .args = &.{ "-groups", "X25519" }, .expect = &.{ "Signature type: ecdsa_secp521r1_sha512", "Verification: OK" } },
    .{ .name = "mldsa65-mlkem1024", .why = "an ML-DSA-65 certificate over standalone ML-KEM-1024", .cert = .mldsa65, .seed = 71, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "MLKEM1024" }, .expect = &.{ "Signature type: mldsa65", "MLKEM1024", "Verification: OK" } },
    .{ .name = "p521group", .why = "secp521r1 (`extra_groups`)", .seed = 110, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "P-521" }, .expect = &.{ "secp521r1", "Verification: OK" } },
    .{ .name = "secp256r1mlkem768", .why = "the NIST hybrid SecP256r1MLKEM768 (`extra_groups`)", .seed = 111, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "SecP256r1MLKEM768" }, .expect = &.{ "SecP256r1MLKEM768", "Verification: OK" } },
    .{ .name = "secp384r1mlkem1024", .why = "the NIST hybrid SecP384r1MLKEM1024 (`extra_groups`)", .seed = 112, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "SecP384r1MLKEM1024" }, .expect = &.{ "SecP384r1MLKEM1024", "Verification: OK" } },
    .{ .name = "mlkem768", .why = "standalone ML-KEM-768 (`extra_groups`)", .seed = 113, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "MLKEM768" }, .expect = &.{ "MLKEM768", "Verification: OK" } },
    .{ .name = "mlkem512", .why = "standalone ML-KEM-512 (`extra_groups`)", .seed = 114, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "MLKEM512" }, .expect = &.{ "MLKEM512", "Verification: OK" } },
    .{ .name = "ed25519", .why = "an Ed25519 certificate (std's client cannot check one)", .cert = .ed25519, .seed = 5, .expect = &.{ "Signature type: ed25519", "Verification: OK" } },
    .{ .name = "rsa2048-pss", .why = "an RSA certificate signed with RSA-PSS", .cert = .rsa2048, .seed = 6, .expect = &.{ "Signature type: rsa_pss_rsae_sha256", "Verification: OK" } },
    .{ .name = "alpn-h2", .why = "ALPN: the server's choice among the client's offers", .seed = 7, .alpn = &.{ "h2", "http/1.1" }, .args = &.{ "-alpn", "http/1.1,h2" }, .brief = false, .expect = &.{"ALPN protocol: h2"} },
    .{ .name = "no-sni", .why = "a client that sends no server_name", .seed = 8, .args = &.{"-noservername"}, .expect = &.{"Verification: OK"} },
    .{ .name = "hrr-p256", .why = "HelloRetryRequest: s_client's lone X25519 share, a server with only secp256r1 (SHA-384 transcript)", .seed = 11, .groups = &.{tlsserver.server.default_groups[2]}, .args = &.{ "-groups", "X25519:P-256" }, .expect = &.{ "Ciphersuite: TLS_AES_256_GCM_SHA384", "Peer Temp Key: ECDH, prime256v1", "Verification: OK" } },
    .{ .name = "keyupdate", .why = "KeyUpdate: the server asks (update_requested), s_client answers; SHA-384 suite", .seed = 13, .key_update = true, .expect = &.{"Ciphersuite: TLS_AES_256_GCM_SHA384"} },
    .{ .name = "keyupdate-chacha", .why = "KeyUpdate under TLS_CHACHA20_POLY1305_SHA256", .seed = 14, .key_update = true, .args = &.{ "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256" }, .expect = &.{"Ciphersuite: TLS_CHACHA20_POLY1305_SHA256"} },
    .{ .name = "hrr-p384-aes128", .why = "HelloRetryRequest for secp384r1 under TLS_AES_128_GCM_SHA256", .seed = 12, .groups = &.{tlsserver.server.default_groups[3]}, .args = &.{ "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-groups", "X25519:P-384" }, .expect = &.{ "Ciphersuite: TLS_AES_128_GCM_SHA256", "Peer Temp Key: ECDH, secp384r1" } },
    // Resumption: a session saved by one case, resumed by the next ones.
    .{ .name = "resume-new", .why = "tickets: s_client saves the session (SHA-384 suite)", .seed = 15, .tickets = true, .brief = false, .args = &.{ "-sess_out", "openssl.sess" }, .expect = &.{"New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"} },
    .{ .name = "resume", .why = "resumption: s_client offers the saved ticket (psk_dhe_ke, no Certificate)", .seed = 16, .tickets = true, .resumed = true, .brief = false, .args = &.{ "-sess_in", "openssl.sess" }, .expect = &.{"Reused, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"} },
    .{ .name = "resume-hrr", .why = "resumption after a HelloRetryRequest (the binder over message_hash and the HRR)", .seed = 17, .tickets = true, .resumed = true, .brief = false, .groups = &.{tlsserver.server.default_groups[2]}, .args = &.{ "-sess_in", "openssl.sess", "-groups", "X25519:P-256" }, .expect = &.{ "Reused, TLSv1.3", "Peer Temp Key: ECDH, prime256v1" } },
    .{ .name = "resume-aes128-new", .why = "tickets under TLS_AES_128_GCM_SHA256", .seed = 18, .tickets = true, .brief = false, .args = &.{ "-sess_out", "openssl-aes128.sess", "-ciphersuites", "TLS_AES_128_GCM_SHA256" }, .expect = &.{"New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256"} },
    .{ .name = "resume-aes128", .why = "resumption under TLS_AES_128_GCM_SHA256", .seed = 19, .tickets = true, .resumed = true, .brief = false, .args = &.{ "-sess_in", "openssl-aes128.sess", "-ciphersuites", "TLS_AES_128_GCM_SHA256" }, .expect = &.{"Reused, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256"} },
    // The server's AES-128 first, but for a client with ChaCha20 in front:
    // its ticket, a retry, the ticket of the other hash, AES in front again.
    .{ .name = "chacha-first-new", .why = "prioritize_chacha: s_client puts ChaCha20 first and saves the session", .seed = 120, .suites = aes_then_chacha, .prioritize_chacha = true, .live_only = true, .tickets = true, .brief = false, .args = &.{ "-sess_out", "openssl-chacha.sess", "-ciphersuites", chacha_first }, .expect = &.{"New, TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256"} },
    .{ .name = "chacha-first-resume", .why = "prioritize_chacha: the ChaCha20 ticket resumes", .seed = 121, .suites = aes_then_chacha, .prioritize_chacha = true, .live_only = true, .tickets = true, .resumed = true, .brief = false, .args = &.{ "-sess_in", "openssl-chacha.sess", "-ciphersuites", chacha_first }, .expect = &.{"Reused, TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256"} },
    .{ .name = "chacha-first-resume-hrr", .why = "prioritize_chacha: the same after a HelloRetryRequest (the suite it named, the binder over it)", .seed = 122, .suites = aes_then_chacha, .prioritize_chacha = true, .live_only = true, .tickets = true, .resumed = true, .brief = false, .groups = &.{tlsserver.server.default_groups[2]}, .args = &.{ "-sess_in", "openssl-chacha.sess", "-ciphersuites", chacha_first, "-groups", "X25519:P-256" }, .expect = &.{ "Reused, TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256", "Peer Temp Key: ECDH, prime256v1" } },
    .{ .name = "chacha-first-sha384-ticket", .why = "prioritize_chacha: a SHA-384 ticket from a client now with ChaCha20 first gets a full handshake", .seed = 123, .suites = aes_then_chacha, .prioritize_chacha = true, .live_only = true, .tickets = true, .brief = false, .args = &.{ "-sess_in", "openssl.sess", "-ciphersuites", chacha_first }, .expect = &.{"New, TLSv1.3, Cipher is TLS_CHACHA20_POLY1305_SHA256"} },
    .{ .name = "aes-first-prioritize", .why = "prioritize_chacha: s_client's own order (AES-256 first) gets the server's first suite", .seed = 124, .suites = aes_then_chacha, .prioritize_chacha = true, .live_only = true, .expect = &.{"Ciphersuite: TLS_AES_128_GCM_SHA256"} },
    // 0-RTT: a ticket that allows early data, then s_client's early data
    // taken (answered half-RTT), then refused by a server that takes none.
    .{ .name = "early-new", .why = "tickets with early_data (max_early_data_size)", .seed = 72, .tickets = true, .early_data = true, .brief = false, .args = &.{ "-sess_out", "openssl-early.sess" }, .expect = &.{ "New, TLSv1.3", "Max Early Data: 16384" } },
    .{ .name = "early", .why = "0-RTT: s_client's early data taken under the ticket's PSK, pong as half-RTT data, EndOfEarlyData", .seed = 73, .tickets = true, .early_data = true, .resumed = true, .early_accepted = true, .brief = false, .args = &.{ "-sess_in", "openssl-early.sess", "-early_data", "early.txt" }, .expect = &.{ "Reused, TLSv1.3", "Early data was accepted" } },
    .{ .name = "early-refused", .why = "0-RTT offered to a server that takes none: resumed, the early data skipped", .seed = 74, .tickets = true, .resumed = true, .brief = false, .args = &.{ "-sess_in", "openssl-early.sess", "-early_data", "early.txt" }, .expect = &.{ "Reused, TLSv1.3", "Early data was rejected" } },
    .{ .name = "exporter", .why = "RFC 8446 §7.5 keying material: s_client's (-keymatexport) is the server's (SHA-384 suite)", .seed = 75, .exporter = true, .brief = false, .expect = &.{"Cipher is TLS_AES_256_GCM_SHA384"} },
    .{ .name = "exporter-chacha", .why = "the exporter under TLS_CHACHA20_POLY1305_SHA256 (SHA-256)", .seed = 76, .exporter = true, .brief = false, .args = &.{ "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256" }, .expect = &.{"Cipher is TLS_CHACHA20_POLY1305_SHA256"} },
    .{ .name = "staple", .why = "an OCSP staple (s_client -status; its -ct needs a CT log list, so the SCTs are Go's to check)", .seed = 60, .staple = true, .brief = false, .args = &.{"-status"}, .expect = &.{"OCSP Response Status: malformedrequest (0x1)"} },
    .{ .name = "cert-comp-zlib", .why = "RFC 8879: the Certificate zlib-compressed (s_client offers zlib and zstd)", .seed = 63, .cert_comp = true, .brief = false, .args = &.{"-msg"}, .expect = &.{ "], CompressedCertificate", "Verification: OK" } },
    .{ .name = "staple-not-asked", .why = "a staple configured, s_client without -status (no status_request): the handshake still completes (absence of the staple: handshake_test.zig)", .seed = 61, .staple = true },
    .{ .name = "mtls-p256", .why = "a client certificate (ECDSA P-256) the server requires, verified by x509", .seed = 40, .client_auth = .mandatory, .client_cert = .p256, .expect = &.{"Verification: OK"} },
    .{ .name = "mtls-rsa2048", .why = "an RSA client certificate: CertificateVerify in RSA-PSS (SHA-384 suite)", .seed = 41, .client_auth = .mandatory, .client_cert = .rsa2048, .expect = &.{"Ciphersuite: TLS_AES_256_GCM_SHA384"} },
    .{ .name = "mtls-ed25519", .why = "an Ed25519 client certificate under TLS_CHACHA20_POLY1305_SHA256", .seed = 42, .client_auth = .mandatory, .client_cert = .ed25519, .args = &.{ "-ciphersuites", "TLS_CHACHA20_POLY1305_SHA256" }, .expect = &.{"Ciphersuite: TLS_CHACHA20_POLY1305_SHA256"} },
    .{ .name = "mtls-optional-none", .why = "an optional client certificate, none sent (an empty Certificate)", .seed = 43, .client_auth = .optional, .expect = &.{"Verification: OK"} },
    .{ .name = "mtls-resume-new", .why = "tickets after client authentication: they carry the client certificate", .seed = 44, .tickets = true, .brief = false, .client_auth = .mandatory, .client_cert = .p256, .args = &.{ "-sess_out", "openssl-mtls.sess" }, .expect = &.{"New, TLSv1.3"} },
    .{ .name = "mtls-resume", .why = "resumption with a mandatory client certificate: no CertificateRequest, the ticket's identity", .seed = 45, .tickets = true, .resumed = true, .brief = false, .client_auth = .mandatory, .client_cert = .p256, .args = &.{ "-sess_in", "openssl-mtls.sess" }, .expect = &.{"Reused, TLSv1.3"} },
    .{ .name = "rpk-server", .why = "RFC 7250: the server's raw public key (s_client -enable_server_rpk)", .seed = 70, .raw_server = true, .brief = false, .args = &.{"-enable_server_rpk"}, .expect = &.{"Server raw public key"} },
    .{ .name = "rpk-mutual", .why = "RFC 7250 both ways: raw public keys for the server and the client", .seed = 71, .raw_server = true, .raw_client = true, .client_auth = .mandatory, .client_cert = .p256, .brief = false, .args = &.{ "-enable_server_rpk", "-enable_client_rpk" }, .expect = &.{"Server raw public key"} },
    .{ .name = "rpk-client", .why = "RFC 7250: a client raw public key to an X.509 server", .seed = 72, .raw_client = true, .client_auth = .mandatory, .client_cert = .p256, .args = &.{"-enable_client_rpk"}, .expect = &.{"Verification: OK"} },
    .{ .name = "rpk-server-status", .why = "RFC 7250 §4.2: a raw-key server staples nothing, though the client asks (s_client -status)", .seed = 75, .raw_server = true, .staple = true, .brief = false, .args = &.{ "-enable_server_rpk", "-status" }, .expect = &.{ "Server raw public key", "OCSP response: no response sent" } },
    .{ .name = "rpk-client-unasked", .why = "RFC 7250 §4.2: a client offering a raw key to a server that asks for no certificate: no client_certificate_type back", .seed = 76, .args = &.{"-enable_client_rpk"}, .expect = &.{"Verification: OK"} },
    .{ .name = "rpk-resume-new", .why = "tickets after raw-public-key client authentication: they carry the key (ticket format 4)", .seed = 73, .tickets = true, .raw_client = true, .client_auth = .mandatory, .client_cert = .p256, .brief = false, .args = &.{ "-enable_client_rpk", "-sess_out", "openssl-rpk.sess" }, .expect = &.{"New, TLSv1.3"} },
    .{ .name = "rpk-resume", .why = "resumption of a raw-public-key client: the ticket's key", .seed = 74, .tickets = true, .resumed = true, .raw_client = true, .client_auth = .mandatory, .client_cert = .p256, .brief = false, .args = &.{ "-enable_client_rpk", "-sess_in", "openssl-rpk.sess" }, .expect = &.{"Reused, TLSv1.3"} },
    // Go: its suite order (AES-128 first on AES hardware) is not
    // configurable in TLS 1.3, so the server's list picks the suite.
    .{ .name = "go-default", .client = .go, .why = "Go's defaults: X25519MLKEM768, its first suite", .seed = 21, .expect = &.{ "version: TLS 1.3", "suite: TLS_AES_128_GCM_SHA256", "group: X25519MLKEM768", "peer_certs: 1" } },
    .{ .name = "go-aes256", .client = .go, .why = "TLS_AES_256_GCM_SHA384 (the server enables only it)", .seed = 22, .suites = &.{.aes_256_gcm_sha384}, .expect = &.{"suite: TLS_AES_256_GCM_SHA384"} },
    .{ .name = "go-chacha", .client = .go, .why = "TLS_CHACHA20_POLY1305_SHA256 over X25519", .seed = 23, .suites = &.{.chacha20_poly1305_sha256}, .args = &.{ "-groups", "X25519" }, .expect = &.{ "suite: TLS_CHACHA20_POLY1305_SHA256", "group: X25519\n" } },
    .{ .name = "go-p256group", .client = .go, .why = "secp256r1 as Go's only group", .seed = 24, .args = &.{ "-groups", "P-256" }, .expect = &.{"group: CurveP256"} },
    .{ .name = "go-p384", .client = .go, .why = "an ECDSA P-384 certificate over secp384r1", .cert = .p384, .seed = 25, .args = &.{ "-groups", "P-384" }, .expect = &.{"group: CurveP384"} },
    .{ .name = "go-p521group", .client = .go, .why = "secp521r1 as Go's only group (`extra_groups`)", .seed = 115, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "P-521" }, .expect = &.{"group: CurveP521"} },
    .{ .name = "go-secp256r1mlkem768", .client = .go, .why = "the NIST hybrid SecP256r1MLKEM768 (Go 1.26, `extra_groups`)", .seed = 116, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "SecP256r1MLKEM768" }, .expect = &.{"group: SecP256r1MLKEM768"} },
    .{ .name = "go-secp384r1mlkem1024", .client = .go, .why = "the NIST hybrid SecP384r1MLKEM1024 (Go 1.26, `extra_groups`)", .seed = 117, .groups = &tlsserver.server.supported_groups, .args = &.{ "-groups", "SecP384r1MLKEM1024" }, .expect = &.{"group: SecP384r1MLKEM1024"} },
    .{ .name = "go-ed25519", .client = .go, .why = "an Ed25519 certificate", .cert = .ed25519, .seed = 26, .expect = &.{"peer_certs: 1"} },
    .{ .name = "go-rsa2048-pss", .client = .go, .why = "an RSA certificate signed with RSA-PSS", .cert = .rsa2048, .seed = 27, .expect = &.{"peer_certs: 1"} },
    .{ .name = "go-alpn-h2", .client = .go, .why = "ALPN: the server's choice among Go's offers", .seed = 28, .alpn = &.{ "h2", "http/1.1" }, .args = &.{ "-alpn", "http/1.1,h2" }, .expect = &.{"alpn: h2"} },
    .{ .name = "go-no-sni", .client = .go, .why = "Go without server_name (verified by hand)", .seed = 29, .args = &.{"-nosni"}, .expect = &.{"peer_certs: 1"} },
    .{ .name = "go-no-hybrid", .client = .go, .why = "a server without X25519MLKEM768: Go's X25519 share, no retry", .seed = 30, .go_pre_1_26_12_shares = true, .groups = &.{ tlsserver.server.default_groups[1], tlsserver.server.default_groups[2] }, .expect = &.{"group: X25519\n"} },
    .{ .name = "go-hrr-p256", .client = .go, .why = "HelloRetryRequest: Go's X25519MLKEM768 + P-384 shares, a server with only secp256r1", .seed = 31, .groups = &.{tlsserver.server.default_groups[2]}, .expect = &.{ "group: CurveP256", "hrr: true" } },
    .{ .name = "go-p384-share", .client = .go, .why = "Go 1.26.12's default shares: a server with only secp384r1 takes Go's P-384 share, no retry", .seed = 37, .groups = &.{tlsserver.server.default_groups[3]}, .expect = &.{ "group: CurveP384", "hrr: false" } },
    .{ .name = "go-keyupdate", .client = .go, .why = "KeyUpdate: the server asks (update_requested), Go answers", .seed = 33, .key_update = true, .expect = &.{"suite: TLS_AES_128_GCM_SHA256"} },
    .{ .name = "go-hrr-p384-aes256", .client = .go, .why = "HelloRetryRequest for secp384r1 under TLS_AES_256_GCM_SHA384", .seed = 32, .go_pre_1_26_12_shares = true, .suites = &.{.aes_256_gcm_sha384}, .groups = &.{tlsserver.server.default_groups[3]}, .expect = &.{ "group: CurveP384", "suite: TLS_AES_256_GCM_SHA384", "hrr: true" } },
    .{ .name = "go-resume-new", .client = .go, .why = "tickets: Go saves the session", .seed = 34, .tickets = true, .args = &.{ "-sess-out", "go.sess" }, .expect = &.{ "resumed: false", "saved: true" } },
    .{ .name = "go-resume", .client = .go, .why = "resumption: Go offers the saved ticket", .seed = 35, .tickets = true, .resumed = true, .args = &.{ "-sess-in", "go.sess" }, .expect = &.{"resumed: true"} },
    .{ .name = "go-resume-hrr", .client = .go, .why = "resumption after a HelloRetryRequest", .seed = 36, .tickets = true, .resumed = true, .groups = &.{tlsserver.server.default_groups[2]}, .args = &.{ "-sess-in", "go.sess" }, .expect = &.{ "resumed: true", "hrr: true" } },
    .{ .name = "go-staple", .client = .go, .why = "the OCSP staple and the SCT list, octet for octet (Go always asks for both)", .seed = 62, .staple = true, .expect = &.{ "ocsp: 30030a0101\n", "scts: 5343542d6f6e65,5343542d32\n" } },
    .{ .name = "quic-basic", .client = .go_quic, .why = "QUIC (RFC 9001): Go's QUICClient, secrets per level and transport parameters both ways", .seed = 80, .alpn = &.{"h3"}, .expect = &.{ "alpn: h3", "peer_tp: " ++ std.fmt.comptimePrint("{x}", .{&interop_server_tp}) } },
    .{ .name = "quic-hrr", .client = .go_quic, .why = "QUIC with a HelloRetryRequest (the client's share X25519, the server wants P-256)", .seed = 81, .alpn = &.{"h3"}, .groups = &.{0x0017}, .expect = &.{"alpn: h3"} },
    .{ .name = "quic-resume-new", .client = .go_quic, .why = "QUIC: tickets at the application level (max_early_data 0xffffffff)", .seed = 82, .alpn = &.{"h3"}, .tickets = true, .early_data = true, .args = &.{ "-sess-out", "go-quic.sess" }, .expect = &.{"saved: true"} },
    .{ .name = "quic-resume", .client = .go_quic, .why = "QUIC resumption", .seed = 83, .alpn = &.{"h3"}, .tickets = true, .resumed = true, .args = &.{ "-sess-in", "go-quic.sess" }, .expect = &.{"resumed: true"} },
    .{ .name = "quic-early-vetoed", .client = .go_quic, .why = "QUIC 0-RTT declined by Quic.accept_early (RFC 9001 §4.6.2): resumed, early data rejected", .seed = 86, .alpn = &.{"h3"}, .tickets = true, .resumed = true, .early_data = true, .quic_veto = true, .args = &.{ "-sess-in", "go-quic.sess", "-early" }, .expect = &.{ "resumed: true", "early_rejected: true" } },
    .{ .name = "quic-mtls", .client = .go_quic, .why = "QUIC with a client certificate (ECDSA P-256): Certificate and CertificateVerify at the Handshake level", .seed = 85, .alpn = &.{"h3"}, .client_auth = .mandatory, .client_cert = .p256, .expect = &.{"alpn: h3"} },
    .{ .name = "quic-early", .client = .go_quic, .why = "QUIC 0-RTT taken: the client's early secret, no EndOfEarlyData (RFC 9001 §8.3)", .seed = 84, .alpn = &.{"h3"}, .tickets = true, .resumed = true, .early_data = true, .early_accepted = true, .args = &.{ "-sess-in", "go-quic.sess", "-early" }, .expect = &.{"resumed: true"} },
    .{ .name = "quic-own-params", .client = .go_quic, .live_only = true, .why = "QUIC: the connection's own transport parameters, the Server released at handshake_done, its ticket taken", .seed = 87, .alpn = &.{"h3"}, .tickets = true, .quic_own_params = true, .args = &.{ "-sess-out", "go-quic-own.sess" }, .expect = &.{ "saved: true", "alpn: h3", "peer_tp: " ++ std.fmt.comptimePrint("{x}", .{&interop_server_tp}) } },
    .{ .name = "quic-own-params-resume", .client = .go_quic, .live_only = true, .why = "QUIC: resumption with the ticket of a Server that was released", .seed = 88, .alpn = &.{"h3"}, .tickets = true, .resumed = true, .quic_own_params = true, .args = &.{ "-sess-in", "go-quic-own.sess" }, .expect = &.{ "resumed: true", "peer_tp: " ++ std.fmt.comptimePrint("{x}", .{&interop_server_tp}) } },
    .{ .name = "go-mtls-p256", .client = .go, .why = "a client certificate (ECDSA P-256) the server requires", .seed = 50, .client_auth = .mandatory, .client_cert = .p256, .expect = &.{"peer_certs: 1"} },
    .{ .name = "go-mtls-rsa2048", .client = .go, .why = "an RSA client certificate (RSA-PSS CertificateVerify)", .seed = 51, .client_auth = .mandatory, .client_cert = .rsa2048, .expect = &.{"peer_certs: 1"} },
    .{ .name = "go-mtls-ed25519", .client = .go, .why = "an Ed25519 client certificate", .seed = 52, .client_auth = .mandatory, .client_cert = .ed25519, .expect = &.{"peer_certs: 1"} },
    .{ .name = "go-mtls-resume-new", .client = .go, .why = "tickets after client authentication", .seed = 53, .tickets = true, .client_auth = .mandatory, .client_cert = .p256, .args = &.{ "-sess-out", "go-mtls.sess" }, .expect = &.{ "resumed: false", "saved: true" } },
    .{ .name = "go-exporter", .client = .go, .why = "the exporter: Go's ExportKeyingMaterial is the server's (TLS_AES_128_GCM_SHA256)", .seed = 77, .exporter = true, .expect = &.{"suite: TLS_AES_128_GCM_SHA256"} },
    .{ .name = "go-ech", .client = .go, .why = "Encrypted Client Hello (RFC 9849): Go's inner hello decrypted, the confirmation in the ServerHello", .seed = 90, .ech = true, .expect = &.{ "ech: true", "peer_certs: 1" } },
    .{ .name = "go-ech-hrr", .client = .go, .why = "ECH with a HelloRetryRequest (only secp256r1): the second inner hello under the same HPKE context, the HRR confirmation", .seed = 91, .ech = true, .groups = &.{tlsserver.server.default_groups[2]}, .expect = &.{ "ech: true", "hrr: true" } },
    .{ .name = "go-ech-resume-new", .client = .go, .why = "ECH with tickets", .seed = 92, .ech = true, .tickets = true, .args = &.{ "-sess-out", "go-ech.sess" }, .expect = &.{ "ech: true", "saved: true" } },
    .{ .name = "go-ech-resume", .client = .go, .why = "resumption inside the encrypted inner hello", .seed = 93, .ech = true, .tickets = true, .resumed = true, .args = &.{ "-sess-in", "go-ech.sess" }, .expect = &.{ "ech: true", "resumed: true" } },
    .{ .name = "go-mtls-resume", .client = .go, .why = "resumption with a mandatory client certificate: the ticket's identity", .seed = 54, .tickets = true, .resumed = true, .client_auth = .mandatory, .client_cert = .p256, .args = &.{ "-sess-in", "go-mtls.sess" }, .expect = &.{"resumed: true"} },
};

const aes_then_chacha: []const record.CipherSuite = &.{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 };
const chacha_first = "TLS_CHACHA20_POLY1305_SHA256:TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256";

fn interopNow(_: ?*anyopaque) i64 {
    return interop_clock_ms;
}

var child_env: ?*const std.process.Environ.Map = null;

const Keys = struct {
    p256: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey,
    p384: std.crypto.sign.ecdsa.EcdsaP384Sha384.SecretKey,
    ed25519: std.crypto.sign.Ed25519.SecretKey,
    rsa2048: rsa.SecretKey,
    /// From `tlsserver.test_key_vectors` (OpenSSL-made) through `keys`.
    p521: tlsserver.keys.CertKeyPair,
    mldsa65: tlsserver.keys.CertKeyPair,
};

const p521_vector = tlsserver.testKeyVector("p521-pkcs8");
const mldsa65_vector = tlsserver.testKeyVector("mldsa65-both");

fn certifiedKey(keys: *const Keys, kind: CertKind, chain: *[1][]const u8) tlsserver.CertifiedKey {
    return switch (kind) {
        .p256 => blk: {
            chain[0] = &certs.p256_cert;
            break :blk .{ .chain = chain, .key = .{ .ecdsa_p256 = &keys.p256 } };
        },
        .p384 => blk: {
            chain[0] = &certs.p384_cert;
            break :blk .{ .chain = chain, .key = .{ .ecdsa_p384 = &keys.p384 } };
        },
        .ed25519 => blk: {
            chain[0] = &certs.ed25519_cert;
            break :blk .{ .chain = chain, .key = .{ .ed25519 = &keys.ed25519 } };
        },
        .rsa2048 => blk: {
            chain[0] = &certs.rsa2048_cert;
            break :blk .{ .chain = chain, .key = .{ .rsa = &keys.rsa2048 } };
        },
        .p521 => keys.p521.certifiedKey(),
        .mldsa65 => keys.mldsa65.certifiedKey(),
    };
}

fn pem(gpa: std.mem.Allocator, der: []const u8) ![]u8 {
    return pemLabel(gpa, "CERTIFICATE", der);
}

fn pemLabel(gpa: std.mem.Allocator, label: []const u8, der: []const u8) ![]u8 {
    const Enc = std.base64.standard.Encoder;
    var out: std.ArrayList(u8) = .empty;
    try out.print(gpa, "-----BEGIN {s}-----\n", .{label});
    var b64: [1024 * 2]u8 = undefined;
    const s = Enc.encode(&b64, der);
    var i: usize = 0;
    while (i < s.len) : (i += 64) {
        try out.appendSlice(gpa, s[i..@min(s.len, i + 64)]);
        try out.append(gpa, '\n');
    }
    try out.print(gpa, "-----END {s}-----\n", .{label});
    return out.toOwnedSlice(gpa);
}

const Recorded = struct {
    client: std.ArrayList(u8) = .empty,
    server: std.ArrayList(u8) = .empty,
    /// A `cert_comp` case's compressed certificate.
    compressed: ?tlsserver.CertifiedKey.CompressedCertificate = null,
    /// An `exporter` case's keying material.
    exported: ?[interop_exporter_len]u8 = null,
    /// A QUIC case's server handshake traffic secret (the client's read one).
    quic_server_hs: ?[]const u8 = null,
};

/// `ck`'s Certificate without staples, zlib-compressed (RFC 8879
/// algorithm 1).
fn zlibCertificate(gpa: std.mem.Allocator, ck: *const tlsserver.CertifiedKey) !tlsserver.CertifiedKey.CompressedCertificate {
    const body_buf = try gpa.alloc(u8, 1 << 16);
    defer gpa.free(body_buf);
    const body = try ck.uncompressedCertificate(body_buf, .{});
    var out: std.Io.Writer.Allocating = try .initCapacity(gpa, 4096);
    errdefer out.deinit();
    const window = try gpa.alloc(u8, std.compress.flate.max_window_len);
    defer gpa.free(window);
    var z = try std.compress.flate.Compress.init(&out.writer, window, .zlib, .default);
    try z.writer.writeAll(body);
    try z.finish();
    return .{ .algorithm = 1, .uncompressed_len = @intCast(body.len), .data = try out.toOwnedSlice() };
}

/// Serve one connection by hand, recording every octet both ways. The
/// application protocol: receive "ping\n", answer "pong\n", close_notify,
/// then read until the client closes. With `key_update` a KeyUpdate asking
/// for one back goes before "pong\n", `poke` (s_client's stdin, if any)
/// gets "again\n", and close_notify waits for the client's KeyUpdate.
fn serve(gpa: std.mem.Allocator, io: std.Io, stream: net.Stream, server: *Server, rec: *Recorded, key_update: bool, poke: ?*std.Io.Writer) !void {
    var rbuf: [8192]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var wbuf: [8192]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    var in: [2 * record.max_record_len]u8 = undefined;
    var have: usize = 0;
    var app: std.ArrayList(u8) = .empty;
    defer app.deinit(gpa);
    var answered = false;
    // The client's send key when the server asked: a KeyUpdate changes it.
    var asked_secret: [48]u8 = undefined;
    while (true) {
        const r = server.feed(in[0..have]) catch |err| {
            try flushOut(server, &sw.interface, rec, gpa);
            return err;
        };
        switch (r.event) {
            .need_more, .handshake_done, .early_data_accepted => {},
            .signature_needed => return error.UnexpectedSignatureRequest,
            // Answered as it comes (half-RTT), like application data.
            .app_data, .early_data => |d| {
                try app.appendSlice(gpa, d);
                if (!answered and std.mem.endsWith(u8, app.items, "ping\n")) {
                    if (key_update) {
                        asked_secret = server.client_application_secret;
                        try server.keyUpdate(.update_requested);
                    }
                    _ = try server.write("pong\n");
                    if (!key_update) try server.close();
                    answered = true;
                    if (poke) |w| {
                        try flushOut(server, &sw.interface, rec, gpa);
                        try w.writeAll("again\n");
                        try w.flush();
                    }
                }
            },
            .peer_closed => {},
        }
        if (key_update and answered and !server.write_closed and
            !std.mem.eql(u8, &asked_secret, &server.client_application_secret)) try server.close();
        std.mem.copyForwards(u8, in[0 .. have - r.consumed], in[r.consumed..have]);
        have -= r.consumed;
        try flushOut(server, &sw.interface, rec, gpa);
        if (r.event == .peer_closed) return;
        if (r.event != .need_more) continue;
        sr.interface.fillMore() catch |err| switch (err) {
            error.EndOfStream => return if (answered) {} else error.ClientLeft,
            else => return err,
        };
        const b = sr.interface.buffered();
        @memcpy(in[have..][0..b.len], b);
        have += b.len;
        try rec.client.appendSlice(gpa, b);
        sr.interface.toss(b.len);
    }
}

/// The traffic secrets the server made available, by direction (0 read,
/// 1 write) and level, as `quicSecret` gave them.
const QuicSecrets = struct {
    s: [2][4][48]u8 = undefined,
    len: [2][4]usize = @splat(@splat(0)),

    fn take(q: *QuicSecrets, server: *const Server) void {
        for ([_]Server.QuicDirection{ .read, .write }, 0..) |d, di| {
            for (std.enums.values(tlsserver.server.QuicLevel)) |l| {
                const sec = server.quicSecret(d, l) orelse continue;
                @memcpy(q.s[di][@backingInt(l)][0..sec.len], sec);
                q.len[di][@backingInt(l)] = sec.len;
            }
        }
    }
};

/// One frame of the QUIC cases' TCP framing: level, 4-octet length, data.
fn writeQuicFrame(w: *std.Io.Writer, rec: *std.ArrayList(u8), gpa: std.mem.Allocator, level: u8, data: []const u8) !void {
    var h: [5]u8 = undefined;
    h[0] = level;
    std.mem.writeInt(u32, h[1..5], @intCast(data.len), .big);
    try w.writeAll(&h);
    try w.writeAll(data);
    try rec.appendSlice(gpa, &h);
    try rec.appendSlice(gpa, data);
}

/// The QUIC handshake over the framing: each client frame to `quicFeed`,
/// every secret that appears kept, the server's output framed back; done
/// once the client's Finished verified and the tickets went out.
fn serveQuic(gpa: std.mem.Allocator, io: std.Io, stream: net.Stream, server: *Server, rec: *Recorded, seen: *QuicSecrets) !void {
    var rbuf: [8192]u8 = undefined;
    var sr = stream.reader(io, &rbuf);
    var wbuf: [8192]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    while (true) {
        var h: [5]u8 = undefined;
        try sr.interface.readSliceAll(&h);
        const n = std.mem.readInt(u32, h[1..5], .big);
        if (n > 1 << 20 or h[0] > 3) return error.BadFrame;
        try data.resize(gpa, n);
        try sr.interface.readSliceAll(data.items);
        try rec.client.appendSlice(gpa, &h);
        try rec.client.appendSlice(gpa, data.items);
        const r = server.quicFeed(@fromBackingInt(@intCast(h[0])), data.items) catch |err| {
            std.debug.print("  server alert: {?t}\n", .{server.quicAlert()});
            return err;
        };
        if (r.transport_parameters) |tp| if (!std.mem.eql(u8, tp, &interop_client_tp)) return error.TransportParametersMismatch;
        seen.take(server);
        while (server.quicOutput()) |o| {
            try writeQuicFrame(&sw.interface, &rec.server, gpa, @backingInt(o.level), o.data);
            server.discardOutput(o.data.len);
        }
        if (r.event) |e| if (e == .handshake_done) {
            // The end of the exchange (not recorded): the client stops
            // reading.
            try sw.interface.writeAll(&.{ 0xff, 0, 0, 0, 0 });
            try sw.interface.flush();
            return;
        };
        try sw.interface.flush();
    }
}

/// Every secret the client installed must be the server's for the other
/// direction at that level (the Initial ones are the QUIC stack's).
fn checkQuicSecrets(gpa: std.mem.Allocator, stdout: []const u8, seen: *const QuicSecrets) !void {
    var matched: usize = 0;
    var lines = std.mem.splitScalar(u8, stdout, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, "secret: ")) continue;
        var f = std.mem.tokenizeScalar(u8, line["secret: ".len..], ' ');
        const dir = f.next() orelse return error.BadSecretLine;
        const level = std.meta.stringToEnum(tlsserver.server.QuicLevel, f.next() orelse return error.BadSecretLine) orelse return error.BadSecretLine;
        _ = f.next(); // suite
        const hex = f.next() orelse return error.BadSecretLine;
        if (level == .initial) continue;
        // A client offering 0-RTT installs its early key before it learns
        // the server declined: then the server has none.
        if (level == .early and std.mem.indexOf(u8, stdout, "early_rejected: true") != null) continue;
        const want = try gpa.alloc(u8, hex.len / 2);
        defer gpa.free(want);
        _ = try std.fmt.hexToBytes(want, hex);
        // The client's write secret is the server's read one.
        const di: usize = if (std.mem.eql(u8, dir, "write")) 0 else 1;
        const got = seen.s[di][@backingInt(level)][0..seen.len[di][@backingInt(level)]];
        if (!std.mem.eql(u8, want, got)) {
            std.debug.print("  {s} {t}: client {s}, server {x}\n", .{ dir, level, hex, got });
            return error.QuicSecretMismatch;
        }
        matched += 1;
    }
    // Handshake and application, both directions.
    if (matched < 4) return error.QuicSecretsMissing;
}

fn flushOut(server: *Server, w: *std.Io.Writer, rec: *Recorded, gpa: std.mem.Allocator) !void {
    const p = server.pendingOutput();
    if (p.len == 0) return;
    try rec.server.appendSlice(gpa, p);
    try w.writeAll(p);
    try w.flush();
    server.discardOutput(p.len);
}

fn runCase(gpa: std.mem.Allocator, io: std.Io, work: std.Io.Dir, keys: *const Keys, c: Case, rec: *Recorded) !void {
    const local: net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = try local.listen(io, .{ .reuse_address = true });
    defer listener.deinit(io);
    var port_buf: [32]u8 = undefined;
    const target = try std.mem.print(&port_buf, "127.0.0.1:{d}", .{listener.socket.address.getPort()});

    var argv: std.ArrayList([]const u8) = .empty;
    defer argv.deinit(gpa);
    const ca_file: []const u8 = switch (c.cert) {
        .p256 => "p256.pem",
        .p384 => "p384.pem",
        .ed25519 => "ed25519.pem",
        .rsa2048 => "rsa2048.pem",
        .p521 => "p521.pem",
        .mldsa65 => "mldsa65.pem",
    };
    var no_sni = false;
    for (c.args) |a| if (std.mem.eql(u8, a, "-noservername") or std.mem.eql(u8, a, "-nosni")) {
        no_sni = true;
    };
    switch (c.client) {
        .openssl => {
            try argv.appendSlice(gpa, &.{
                "openssl",                                                "s_client", "-connect", target,             "-tls1_3",   if (c.brief) "-brief" else "-ign_eof", "-ign_eof",
                // A raw public key cannot chain to the CA, and s_client 3.5
                // has no `-expected-rpks`: it reports the key unverified and
                // goes on (the `expect` lines check what it printed).
                if (c.raw_server) "-ign_eof" else "-verify_return_error", "-CAfile",  ca_file,    "-verify_hostname", "localhost",
            });
            if (!no_sni) try argv.appendSlice(gpa, &.{ "-servername", "localhost" });
        },
        .go => try argv.appendSlice(gpa, &.{ "./go-client", "-addr", target, "-ca", ca_file, "-servername", "localhost" }),
        .go_quic => try argv.appendSlice(gpa, &.{ "./go-quic-client", "-addr", target, "-ca", ca_file, "-servername", "localhost", "-tp", std.fmt.comptimePrint("{x}", .{&interop_client_tp}) }),
    }
    if (c.client_cert != .none) {
        const files = clientCertFiles(c.client_cert);
        try argv.appendSlice(gpa, &.{ "-cert", files[0], "-key", files[1] });
    }
    try argv.appendSlice(gpa, c.args);
    var ech_b64: [256]u8 = undefined;
    if (c.ech) {
        var cb: [128]u8 = undefined;
        var lb: [160]u8 = undefined;
        const list = try tlsserver.ech.configList(&lb, &.{interopEchConfig(&cb)});
        try argv.appendSlice(gpa, &.{ "-ech", std.base64.standard.Encoder.encode(&ech_b64, list) });
    }
    if (c.exporter) try argv.appendSlice(gpa, switch (c.client) {
        .openssl => &.{ "-keymatexport", interop_exporter_label, "-keymatexportlen", std.fmt.comptimePrint("{d}", .{interop_exporter_len}) },
        .go => &.{ "-export", interop_exporter_label },
        .go_quic => unreachable, // no exporter case over QUIC
    });

    var go_env: std.process.Environ.Map = undefined;
    if (c.go_pre_1_26_12_shares) {
        go_env = try child_env.?.clone(gpa);
        try go_env.put("GODEBUG", "tlsdemote256ecc=0");
    }
    var child = try std.process.spawn(io, .{
        .argv = argv.items,
        .cwd = .{ .dir = work },
        .environ_map = if (c.go_pre_1_26_12_shares) &go_env else child_env,
        .stdin = .pipe,
        .stdout = .pipe,
        .stderr = .pipe,
    });
    var waited = false;
    defer if (!waited) child.kill(io);
    var stdin_buf: [16]u8 = undefined;
    var stdin_w = child.stdin.?.writer(io, &stdin_buf);
    // With its early data taken the client has said it all.
    if (!c.early_accepted) {
        try stdin_w.interface.writeAll("ping\n");
        try stdin_w.interface.flush();
    }

    const stream = try listener.accept(io);
    defer stream.close(io);

    var chain: [1][]const u8 = undefined;
    var ck = certifiedKey(keys, c.cert, &chain);
    if (c.raw_server) {
        chain[0] = (try x509.spkiOf(chain[0])).der;
        ck.raw_public_key = true;
    }
    if (c.staple) {
        ck.ocsp_response = &interop_ocsp_response;
        ck.sct_list = &interop_sct_list;
    }
    if (c.cert_comp) {
        rec.compressed = try zlibCertificate(gpa, &ck);
        ck.compressed_certificates = (&rec.compressed.?)[0..1];
    }
    const seed: [32]u8 = @splat(c.seed);
    var csprng = std.Random.DefaultCsprng.init(seed);
    var ring: tlsresume.stek.DefaultRing = .init();
    ring.rotate(1, &interop_stek_key, @divFloor(interop_clock_ms, 1000));
    const stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
    const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .now_ms = interopNow } };
    const verifier: tlsserver.X509Verifier = .{ .gpa = gpa, .anchors = &.{&client_certs.ca_cert} };
    const allowed = [1][]const u8{clientPeerDer(c) orelse ""};
    const allow: tlsserver.clientauth.RawKeyAllowlist = .{ .keys = &allowed };
    const client_auth: tlsserver.ClientAuth = .{
        .verifier = verifier.verifier(),
        .mandatory = c.client_auth == .mandatory,
        .clock = .{ .now_ms = interopNow },
        .raw_public_keys = if (c.raw_client) allow.verifier() else null,
    };
    var strikes: tlsresume.replay.StrikeRegister = .init(gpa, 16, 3600 * 1000);
    defer strikes.deinit();
    var ech_config_buf: [128]u8 = undefined;
    const ech_cfg: tlsserver.ech.Ech = .{ .keys = &.{.{ .config = interopEchConfig(&ech_config_buf), .private_key = &interop_ech_key }} };
    var ech_buf: [tlsserver.ech.bufferLen(8192)]u8 = undefined;
    var veto = c.quic_veto;
    const quic_cfg: tlsserver.server.Quic = .{ .transport_parameters = if (c.quic_own_params) "not these" else &interop_server_tp, .accept_early = .{ .ctx = &veto, .accept = quicAcceptEarly } };
    const early: tlsserver.server.EarlyData = .{ .max_size = interop_max_early_data, .replay = tlsserver.server.strikeRegisterGuard(&strikes) };
    const cfg: tlsserver.Config = .{
        .certificate = .{ .fixed = &ck },
        .cipher_suites = c.suites,
        .groups = c.groups,
        .prioritize_chacha = c.prioritize_chacha,
        .alpn_protocols = c.alpn,
        .random = csprng.random(),
        .tickets = if (c.tickets) &tickets else null,
        .client_auth = if (c.client_auth != .off) &client_auth else null,
        .early_data = if (c.early_data) &early else null,
        .quic = if (c.client == .go_quic) &quic_cfg else null,
        .ech = if (c.ech) &ech_cfg else null,
    };
    const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
    defer gpa.free(joiner);
    const out = try gpa.alloc(u8, tlsserver.server.minOutputLen(&cfg, &ck) + 4096);
    defer gpa.free(out);
    var peer: [tlsserver.server.peerBufferLen(tlsserver.clientauth.default_max_leaf_len)]u8 = undefined;
    var server: Server = .init(&cfg, joiner, out);
    server.setPeerBuffer(&peer);
    if (c.ech) server.setEchBuffer(&ech_buf);
    if (c.client == .go_quic) try server.setQuicResumptionData(&interop_server_tp);
    if (c.quic_own_params) try server.setQuicTransportParameters(&interop_server_tp);
    defer server.deinit();

    const poke: ?*std.Io.Writer = if (c.key_update and c.client == .openssl) &stdin_w.interface else null;
    var seen: QuicSecrets = .{};
    const served = if (c.client == .go_quic) serveQuic(gpa, io, stream, &server, rec, &seen) else serve(gpa, io, stream, &server, rec, c.key_update, poke);
    if (c.quic_own_params) {
        // Only plain values are read from it below.
        server.deinit();
        @memset(joiner, 0xaa);
        @memset(out, 0xaa);
    }
    child.stdin.?.close(io);
    child.stdin = null;

    var ob: [4096]u8 = undefined;
    var or_ = child.stdout.?.reader(io, &ob);
    const stdout = try or_.interface.allocRemaining(gpa, .unlimited);
    var eb: [4096]u8 = undefined;
    var er = child.stderr.?.reader(io, &eb);
    const stderr = try er.interface.allocRemaining(gpa, .unlimited);
    const term = try child.wait(io);
    waited = true;

    served catch |err| {
        std.debug.print("  server: {t}\n  client said:\n{s}\n", .{ err, stderr });
        return err;
    };
    switch (term) {
        .exited => |code| if (code != 0) {
            std.debug.print("  client exited {d}:\n{s}\n", .{ code, stderr });
            return error.ClientFailed;
        },
        else => {
            std.debug.print("  client ended {any}\n", .{term});
            return error.ClientFailed;
        },
    }
    if (c.client == .go_quic) {
        try checkQuicSecrets(gpa, stdout, &seen);
        rec.quic_server_hs = try gpa.dupe(u8, seen.s[1][2][0..seen.len[1][2]]);
        if (std.mem.indexOf(u8, stdout, "done: true") == null) return error.QuicNotDone;
    } else if (std.mem.indexOf(u8, stdout, "pong") == null) {
        std.debug.print("  client did not receive pong; stdout: {s}\n", .{stdout});
        return error.NoPong;
    }
    for (c.expect) |e| if (std.mem.indexOf(u8, stderr, e) == null and std.mem.indexOf(u8, stdout, e) == null) {
        std.debug.print("  client lacks \"{s}\":\n{s}\n--- stdout\n{s}\n", .{ e, stderr, stdout });
        return error.ExpectationMissing;
    };
    if (no_sni and server.serverName() != null) return error.SniFromNowhere;
    // serve's close_notify waited for the client's KeyUpdate.
    if (c.key_update and !server.write_closed) return error.NoClientKeyUpdate;
    if (server.isResumed() != c.resumed) return error.ResumptionMismatch;
    if (c.exporter) {
        var km: [interop_exporter_len]u8 = undefined;
        try server.exportKeyingMaterial(&km, interop_exporter_label, "");
        // s_client prints upper-case hex, the Go client lower-case.
        var line_buf: [64 + 2 * interop_exporter_len]u8 = undefined;
        const line = switch (c.client) {
            .openssl => try std.mem.print(&line_buf, "Keying material: {X}", .{&km}),
            .go => try std.mem.print(&line_buf, "exported: {x}", .{&km}),
            .go_quic => unreachable,
        };
        if (std.mem.indexOf(u8, stdout, line) == null) {
            std.debug.print("  the client's keying material is not the server's ({s}):\n{s}\n", .{ line, stdout });
            return error.ExporterMismatch;
        }
        rec.exported = km;
    }
    if (server.earlyDataAccepted() != c.early_accepted) {
        std.debug.print("  early data: {s}\n", .{server.earlyDataReason().name()});
        return error.EarlyDataMismatch;
    }
    const want_peer: ?[]const u8 = clientPeerDer(c);
    const got_peer = server.peerCertificate();
    if ((want_peer == null) != (got_peer == null) or
        (want_peer != null and !std.mem.eql(u8, want_peer.?, got_peer.?))) return error.PeerCertificateMismatch;
}

/// The PEM files `main` writes for a client certificate kind.
fn clientCertFiles(k: ClientCertKind) [2][]const u8 {
    return switch (k) {
        .none => unreachable,
        .p256 => .{ "client-p256.pem", "client-p256.key" },
        .rsa2048 => .{ "client-rsa2048.pem", "client-rsa2048.key" },
        .ed25519 => .{ "client-ed25519.pem", "client-ed25519.key" },
    };
}

/// What the server must end up with as `peerCertificate`: the client
/// certificate, or its SPKI when it went as a raw public key.
fn clientPeerDer(c: Case) ?[]const u8 {
    const der = clientCertDer(c.client_cert) orelse return null;
    return if (c.raw_client) (x509.spkiOf(der) catch unreachable).der else der;
}

pub fn clientCertDer(k: ClientCertKind) ?[]const u8 {
    return switch (k) {
        .none => null,
        .p256 => &client_certs.p256_cert,
        .rsa2048 => &client_certs.rsa2048_cert,
        .ed25519 => &client_certs.ed25519_cert,
    };
}

fn writeVectors(gpa: std.mem.Allocator, io: std.Io, root: std.Io.Dir, done: []const struct { Case, Recorded }) !void {
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll(
        \\// SPDX-License-Identifier: MIT
        \\
        \\//! Recorded OpenSSL `s_client` and Go crypto/tls client sessions against
        \\//! `Server`, written by `tools/interop.zig --capture` (OpenSSL 3.5, Go
        \\//! 1.26). Each case: the server's
        \\//! configuration and seed, every octet the client sent, every octet the
        \\//! server sent. Replayed by `interop_replay_test.zig`. Do not edit by hand.
        \\
        \\pub const CertKind = enum { p256, p384, ed25519, rsa2048, p521, mldsa65 };
        \\pub const ClientCertKind = enum { none, p256, rsa2048, ed25519 };
        \\pub const ClientAuthMode = enum { off, mandatory, optional };
        \\
    );
    try w.print("/// The ticket key and the clock of the `tickets` cases.\npub const stek_key: [32]u8 = @splat(0x{x:0>2});\npub const clock_ms: i64 = {d};\n", .{ interop_stek_key[0], interop_clock_ms });
    try w.print("/// `EarlyData.max_size` of the `early_data` cases.\npub const max_early_data: u32 = {d};\n", .{interop_max_early_data});
    try w.print("/// The QUIC cases' transport parameters, the server's and the client's.\npub const quic_server_tp = hx({d}, \"{x}\");\npub const quic_client_tp = hx({d}, \"{x}\");\n", .{ interop_server_tp.len, &interop_server_tp, interop_client_tp.len, &interop_client_tp });
    try w.print("/// The exporter label and length of the cases with `exported`.\npub const exporter_label = \"{s}\";\npub const exporter_len = {d};\n", .{ interop_exporter_label, interop_exporter_len });
    try w.print("/// The ECH private key of the `ech` cases.\npub const ech_key: [32]u8 = @splat(0x{x:0>2});\n", .{interop_ech_key[0]});
    try w.print("/// The leaf's OCSP staple and SCT list in the `staple` cases.\npub const ocsp_response = hx({d}, \"{x}\");\npub const sct_list = hx({d}, \"{x}\");\n\n", .{ interop_ocsp_response.len, &interop_ocsp_response, interop_sct_list.len, &interop_sct_list });
    try w.writeAll(
        \\pub const Case = struct {
        \\    name: []const u8,
        \\    cert: CertKind,
        \\    seed: u8,
        \\    suites: []const u16,
        \\    groups: []const u16,
        \\    alpn: []const []const u8,
        \\    /// The server sent KeyUpdate(update_requested) before "pong\n".
        \\    key_update: bool = false,
        \\    /// Tickets under `stek_key` (id 1) with the clock at `clock_ms`.
        \\    tickets: bool = false,
        \\    /// The server resumed a session.
        \\    resumed: bool = false,
        \\    /// Client certificates through the test client CA (`client_certs.zig`).
        \\    client_auth: ClientAuthMode = .off,
        \\    /// The server's `peerCertificate` at the end.
        \\    client_cert: ClientCertKind = .none,
        \\    /// RFC 7250: the server's key went as its bare SubjectPublicKeyInfo.
        \\    raw_server: bool = false,
        \\    /// RFC 7250: the client's `client_cert` went as its SPKI, taken by an
        \\    /// allowlist of that key.
        \\    raw_client: bool = false,
        \\    /// QUIC (`Config.quic`, `quic_server_tp`): `client` and `server` are
        \\    /// frames of a level octet, a 4-octet big-endian length and the
        \\    /// handshake data at that level.
        \\    quic: bool = false,
        \\    /// QUIC: `Quic.accept_early` vetoed the ticket's resumption data (the
        \\    /// tickets carry `quic_server_tp`).
        \\    quic_veto: bool = false,
        \\    /// QUIC: the server's handshake traffic secret (`quicSecret(.write,
        \\    /// .handshake)`), as the client installed it to read.
        \\    quic_server_hs: ?[]const u8 = null,
        \\    /// The leaf carried `ocsp_response` and `sct_list`.
        \\    staple: bool = false,
        \\    /// The leaf's Certificate (no staples) also went as this
        \\    /// CompressedCertificate to a client that offered its algorithm.
        \\    compressed: ?Compressed = null,
        \\    /// The server took early data (`max_early_data`).
        \\    early_data: bool = false,
        \\    /// It took the client's ("ping\\n").
        \\    early_accepted: bool = false,
        \\    /// The server's keying material for `exporter_label` (no context),
        \\    /// which the client printed too.
        \\    exported: ?[exporter_len]u8 = null,
        \\    /// RFC 9849: the server held `ech_key` (config id 7, public name
        \\    /// "public.example") and accepted the client's encrypted hello.
        \\    ech: bool = false,
        \\    client: []const u8,
        \\    server: []const u8,
        \\};
        \\
        \\pub const Compressed = struct { algorithm: u16, uncompressed_len: u24, data: []const u8 };
        \\
        \\pub const cases = [_]Case{
        \\
    );
    for (done) |d| {
        const c = d[0];
        try w.print("    .{{\n        .name = \"{s}\",\n        .cert = .{t},\n        .seed = {d},\n        .suites = &.{{", .{ c.name, c.cert, c.seed });
        // zig fmt's spacing: `&.{}`, `&.{x}`, `&.{ x, y }`.
        for (c.suites, 0..) |s, i| try w.print("{s}0x{x:0>4}", .{ listSep(i, c.suites.len), @backingInt(s) });
        try w.print("{s}}},\n        .groups = &.{{", .{listEnd(c.suites.len)});
        for (c.groups, 0..) |g, i| try w.print("{s}0x{x:0>4}", .{ listSep(i, c.groups.len), g });
        try w.print("{s}}},\n        .alpn = &.{{", .{listEnd(c.groups.len)});
        for (c.alpn, 0..) |a, i| try w.print("{s}\"{s}\"", .{ listSep(i, c.alpn.len), a });
        try w.print("{s}}},\n", .{listEnd(c.alpn.len)});
        if (c.key_update) try w.writeAll("        .key_update = true,\n");
        if (c.tickets) try w.writeAll("        .tickets = true,\n");
        if (c.resumed) try w.writeAll("        .resumed = true,\n");
        if (c.client_auth != .off) try w.print("        .client_auth = .{t},\n", .{c.client_auth});
        if (c.client_cert != .none) try w.print("        .client_cert = .{t},\n", .{c.client_cert});
        if (c.staple) try w.writeAll("        .staple = true,\n");
        if (c.early_data) try w.writeAll("        .early_data = true,\n");
        if (c.early_accepted) try w.writeAll("        .early_accepted = true,\n");
        if (c.raw_server) try w.writeAll("        .raw_server = true,\n");
        if (c.raw_client) try w.writeAll("        .raw_client = true,\n");
        if (c.client == .go_quic) try w.writeAll("        .quic = true,\n");
        if (c.quic_veto) try w.writeAll("        .quic_veto = true,\n");
        if (c.ech) try w.writeAll("        .ech = true,\n");
        if (d[1].compressed) |cc| {
            try w.print("        .compressed = .{{\n            .algorithm = {d},\n            .uncompressed_len = {d},\n", .{ cc.algorithm, cc.uncompressed_len });
            try hexFieldAt(w, "            ", "data", cc.data);
            try w.writeAll("        },\n");
        }
        if (d[1].exported) |km| try w.print("        .exported = hx({d}, \"{x}\"),\n", .{ km.len, &km });
        if (d[1].quic_server_hs) |s| try w.print("        .quic_server_hs = &hx({d}, \"{x}\"),\n", .{ s.len, s });
        try hexField(w, "client", d[1].client.items);
        try hexField(w, "server", d[1].server.items);
        try w.writeAll("    },\n");
    }
    try w.writeAll(
        \\};
        \\
        \\fn hx(comptime n: usize, comptime hex: []const u8) [n]u8 {
        \\    @setEvalBranchQuota(10_000_000);
        \\    var out: [n]u8 = undefined;
        \\    _ = @import("std").fmt.hexToBytes(&out, hex) catch unreachable;
        \\    return out;
        \\}
        \\
    );
    try root.writeFile(io, .{ .sub_path = "modules/tlsserver/src/interop_vectors.zig", .data = out.written() });
}

fn listSep(i: usize, len: usize) []const u8 {
    return if (i != 0) ", " else if (len == 1) "" else " ";
}

fn listEnd(len: usize) []const u8 {
    return if (len <= 1) "" else " ";
}

fn hexField(w: *std.Io.Writer, name: []const u8, data: []const u8) !void {
    return hexFieldAt(w, "        ", name, data);
}

fn hexFieldAt(w: *std.Io.Writer, indent: []const u8, name: []const u8, data: []const u8) !void {
    try w.print("{s}.{s} = &hx({d}, \"\"", .{ indent, name, data.len });
    var i: usize = 0;
    while (i < data.len) : (i += 48) {
        try w.print(" ++\n{s}    \"{x}\"", .{ indent, data[i..@min(data.len, i + 48)] });
    }
    try w.writeAll("),\n");
}

// ── BoGo ─────────────────────────────────────────────────────────────────

/// The BoringSSL commit whose runner was reviewed (`tools/bogo/MANIFEST`).
const bogo_commit = "784fcafc464b219638e1e7dcad923d7476093ab0";

/// Every file `tools/bogo/MANIFEST` lists, in `src`, with its git blob
/// hash: the runner that is built is the one that was read.
fn verifyBogoSource(gpa: std.mem.Allocator, io: std.Io, root: std.Io.Dir, src: std.Io.Dir) !void {
    const manifest = try root.readFileAlloc(io, "modules/tlsserver/tools/bogo/MANIFEST", gpa, .limited(1 << 20));
    var lines = std.mem.splitScalar(u8, manifest, '\n');
    var n: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.tokenizeScalar(u8, line, ' ');
        const path = f.next() orelse return error.BadManifest;
        _ = f.next() orelse return error.BadManifest;
        const want = f.next() orelse return error.BadManifest;
        const data = src.readFileAlloc(io, path, gpa, .limited(1 << 24)) catch |err| {
            std.debug.print("bogo source: {s}: {t}\n", .{ path, err });
            return error.BogoSourceIncomplete;
        };
        var h = std.crypto.hash.Sha1.init(.{});
        var hdr: [32]u8 = undefined;
        h.update(try std.mem.print(&hdr, "blob {d}\x00", .{data.len}));
        h.update(data);
        var got: [20]u8 = undefined;
        h.final(&got);
        var hex: [40]u8 = undefined;
        _ = try std.mem.print(&hex, "{x}", .{&got});
        if (!std.mem.eql(u8, &hex, want)) {
            std.debug.print("bogo source: {s} differs from the reviewed blob {s}\n", .{ path, want });
            return error.BogoSourceChanged;
        }
        n += 1;
    }
    std.debug.print("bogo source: {d} files match the reviewed manifest\n", .{n});
}

fn runChild(io: std.Io, cwd: std.Io.Dir, argv: []const []const u8, env: *const std.process.Environ.Map) !void {
    var child = try std.process.spawn(io, .{ .argv = argv, .cwd = .{ .dir = cwd }, .environ_map = env });
    const term = try child.wait(io);
    if (term != .exited or term.exited != 0) {
        std.debug.print("{s} ended {any}\n", .{ argv[0], term });
        return error.ChildFailed;
    }
}

/// Build BoringSSL's runner from the reviewed source (offline: modules
/// from `.zig-cache/bogo-gomod`, checked against its go.sum) and run it
/// with this executable as the shim. The runner's own exit status is not
/// the verdict yet (most tests are unimplemented, exit 89, `-allow-
/// unimplemented`); the summary counts are.
fn runBogo(gpa: std.mem.Allocator, io: std.Io, root: std.Io.Dir, src_path: []const u8, test_glob: ?[]const u8, extra: []const []const u8, update: bool) !u8 {
    var src = root.openDir(io, src_path, .{}) catch {
        std.debug.print("no BoGo source at {s}: fetch BoringSSL {s} (the files in tools/bogo/MANIFEST)\n", .{ src_path, bogo_commit });
        return 2;
    };
    defer src.close(io);
    try verifyBogoSource(gpa, io, root, src);

    const abs_root = try root.realPathFileAlloc(io, ".", gpa);
    var env = try child_env.?.clone(gpa);
    try env.put("GOTOOLCHAIN", "local");
    try env.put("GOFLAGS", "-mod=readonly");
    try env.put("CGO_ENABLED", "0");
    try env.put("GOMODCACHE", try std.fs.path.join(gpa, &.{ abs_root, ".zig-cache/bogo-gomod" }));
    const work_abs = try std.fs.path.join(gpa, &.{ abs_root, ".zig-cache/tlsserver-interop" });
    // The runner writes its test keys under TMPDIR: not tmpfs.
    const tmp = try std.fs.path.join(gpa, &.{ work_abs, "bogo-tmp" });
    try root.createDirPath(io, ".zig-cache/tlsserver-interop/bogo-tmp");
    try env.put("TMPDIR", tmp);
    // One file per skipped shim run, naming the flag (`bogo_shim.zig`).
    const log_rel = ".zig-cache/tlsserver-interop/bogo-unimplemented";
    root.deleteTree(io, log_rel) catch {};
    try root.createDirPath(io, log_rel);
    try env.put("TLSSERVER_BOGO_LOG", try std.fs.path.join(gpa, &.{ abs_root, log_rel }));
    const runner = try std.fs.path.join(gpa, &.{ work_abs, "bogo-runner" });
    // The runner is a test package: `runner_test.go`'s TestAll calls main().
    try runChild(io, src, &.{ "go", "test", "-c", "-tags", "purego", "-trimpath", "-o", runner, "./ssl/test/runner" }, &env);

    const self = try std.process.executablePathAlloc(io, gpa);
    const config = try std.fs.path.join(gpa, &.{ abs_root, "modules/tlsserver/tools/bogo/config.json" });
    const json_out = try std.fs.path.join(gpa, &.{ work_abs, "bogo-results.json" });
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(gpa, &.{ runner, "-test.run", "^TestAll$", "-shim-path", self, "-shim-config", config, "-allow-unimplemented", "-pipe", "-json-output", json_out, "-num-workers", "4" });
    if (test_glob) |g| try argv.appendSlice(gpa, &.{ "-test", g });
    try argv.appendSlice(gpa, extra);
    var runner_dir = try src.openDir(io, "ssl/test/runner", .{});
    defer runner_dir.close(io);
    runChild(io, runner_dir, argv.items, &env) catch |err| std.debug.print("runner: {t} (unexpected results; summary below)\n", .{err});
    const full = test_glob == null and extra.len == 0;
    return summarizeBogo(gpa, io, json_out, root, log_rel, full, full and update);
}

const passing_path = "modules/tlsserver/tools/bogo/passing.txt";

fn summarizeBogo(gpa: std.mem.Allocator, io: std.Io, json_path: []const u8, root: std.Io.Dir, log_rel: []const u8, full: bool, update: bool) !u8 {
    // Skips by the flag that caused them, most frequent first.
    var by_flag: std.StringArrayHashMapUnmanaged(usize) = .empty;
    {
        var d = try root.openDir(io, log_rel, .{ .iterate = true });
        defer d.close(io);
        var it = d.iterate();
        while (try it.next(io)) |e| {
            const flag = try d.readFileAlloc(io, e.name, gpa, .limited(256));
            const gop = try by_flag.getOrPut(gpa, flag);
            if (!gop.found_existing) gop.value_ptr.* = 0;
            gop.value_ptr.* += 1;
        }
    }
    const Ctx = struct {
        v: []const usize,
        pub fn lessThan(c: @This(), a: usize, b: usize) bool {
            return c.v[a] > c.v[b];
        }
    };
    by_flag.sort(Ctx{ .v = by_flag.values() });
    for (by_flag.keys(), by_flag.values()) |k, v| std.debug.print("SKIP {d:>5} {s}\n", .{ v, k });

    const data = std.Io.Dir.cwd().readFileAlloc(io, json_path, gpa, .limited(1 << 26)) catch |err| {
        std.debug.print("bogo: no results ({s}: {t}) — the runner stopped before any test\n", .{ json_path, err });
        return 1;
    };
    const parsed = try std.json.parseFromSliceLeaky(std.json.Value, gpa, data, .{});
    const tests = parsed.object.get("tests") orelse return error.BadResults;
    var pass: usize = 0;
    var fail: usize = 0;
    var skip: usize = 0;
    var failed: std.ArrayList([]const u8) = .empty;
    var passed: std.ArrayList([]const u8) = .empty;
    var it = tests.object.iterator();
    while (it.next()) |e| {
        const actual = (e.value_ptr.object.get("actual") orelse continue).string;
        if (std.mem.eql(u8, actual, "PASS")) {
            pass += 1;
            try passed.append(gpa, e.key_ptr.*);
        } else if (std.mem.eql(u8, actual, "SKIP")) {
            skip += 1;
        } else {
            fail += 1;
            try failed.append(gpa, e.key_ptr.*);
        }
    }
    const lt = struct {
        fn lt(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.lessThan(u8, a, b);
        }
    }.lt;
    std.mem.sort([]const u8, failed.items, {}, lt);
    std.mem.sort([]const u8, passed.items, {}, lt);
    for (failed.items) |n| std.debug.print("FAIL {s}\n", .{n});

    // The ratchet: every test `passing.txt` names must still pass (a filtered
    // run checks only the tests it ran).
    var lost: usize = 0;
    const known = root.readFileAlloc(io, passing_path, gpa, .limited(1 << 22)) catch "";
    var known_set: std.StringHashMapUnmanaged(void) = .empty;
    var lines = std.mem.tokenizeScalar(u8, known, '\n');
    while (lines.next()) |l| {
        if (l[0] == '#') continue;
        try known_set.put(gpa, l, {});
        const r = tests.object.get(l) orelse {
            // Only a full run ran everything: there a missing name is a
            // test that disappeared (renamed upstream, or newly disabled).
            if (full) {
                std.debug.print("LOST {s} (not run; listed in {s})\n", .{ l, passing_path });
                lost += 1;
            }
            continue;
        };
        const a = (r.object.get("actual") orelse continue).string;
        if (!std.mem.eql(u8, a, "PASS")) {
            std.debug.print("LOST {s} ({s}; listed in {s})\n", .{ l, a, passing_path });
            lost += 1;
        }
    }
    var new: usize = 0;
    for (passed.items) |n| if (!known_set.contains(n)) {
        new += 1;
    };
    if (update) {
        var out: std.Io.Writer.Allocating = .init(gpa);
        try out.writer.writeAll("# BoGo tests tlsserver passes (tools/interop.zig --bogo --bogo-update rewrites this;\n# a listed test that stops passing fails --bogo).\n");
        for (passed.items) |n| try out.writer.print("{s}\n", .{n});
        try root.writeFile(io, .{ .sub_path = passing_path, .data = out.written() });
        std.debug.print("wrote {s} ({d} tests)\n", .{ passing_path, passed.items.len });
    } else if (new != 0) std.debug.print("{d} test(s) pass that {s} does not list (--bogo-update)\n", .{ new, passing_path });
    if (full) try reportParity(gpa, io, root, tests);
    std.debug.print("bogo: {d} pass, {d} fail, {d} skip (unimplemented: by flag above); results in {s}\n", .{ pass, fail, skip, json_path });
    return if (fail == 0 and lost == 0) 0 else 1;
}

const owed_path = "modules/tlsserver/tools/bogo/rustls-owed.txt";

/// The rustls parity gate (`tools/bogo/rustls_parity.py`): of the tests
/// rustls passes, those tlsserver passes, disables in `config.json` (each
/// with its reason: TLS 1.2, a deliberate divergence) and still lacks
/// (`GAP`, with the flag that stopped the shim in the SKIP tally above).
fn reportParity(gpa: std.mem.Allocator, io: std.Io, root: std.Io.Dir, tests: std.json.Value) !void {
    const owed = root.readFileAlloc(io, owed_path, gpa, .limited(1 << 22)) catch |err| {
        std.debug.print("rustls parity: no {s} ({t})\n", .{ owed_path, err });
        return;
    };
    var n: usize = 0;
    var ok: usize = 0;
    var disabled: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, owed, '\n');
    while (lines.next()) |l| {
        if (l[0] == '#') continue;
        n += 1;
        // A full run lists every test it did not disable.
        const r = tests.object.get(l) orelse {
            disabled += 1;
            continue;
        };
        const a = (r.object.get("actual") orelse continue).string;
        if (std.mem.eql(u8, a, "PASS")) {
            ok += 1;
        } else std.debug.print("GAP  {s} ({s})\n", .{ l, a });
    }
    std.debug.print("rustls parity: {d} of {d} owed tests pass, {d} disabled with a reason ({s}), {d} gaps\n", .{ ok, n, disabled, "tools/bogo/config.json", n - ok - disabled });
}

fn isSelected(selected: []const []const u8, c: Case) bool {
    if (selected.len == 0) return true;
    for (selected) |s| if (std.mem.eql(u8, s, c.name)) return true;
    return false;
}

/// `go build` the Go client into the work directory (Go's build cache makes
/// a repeat cheap). The work directory is `<root>/.zig-cache/tlsserver-interop`.
fn buildGoClient(io: std.Io, work: std.Io.Dir) !void {
    var child = try std.process.spawn(io, .{
        .argv = &.{ "go", "build", "-o", "go-client", "../../modules/tlsserver/tools/go_client/main.go" },
        .cwd = .{ .dir = work },
        .environ_map = child_env,
    });
    const term = try child.wait(io);
    if (term != .exited or term.exited != 0) {
        std.debug.print("go build of tools/go_client failed: {any}\n", .{term});
        return error.GoBuildFailed;
    }
    var quic_child = try std.process.spawn(io, .{
        .argv = &.{ "go", "build", "-o", "go-quic-client", "../../modules/tlsserver/tools/go_quic_client/main.go" },
        .cwd = .{ .dir = work },
        .environ_map = child_env,
    });
    const quic_term = try quic_child.wait(io);
    if (quic_term != .exited or quic_term.exited != 0) {
        std.debug.print("go build of tools/go_quic_client failed: {any}\n", .{quic_term});
        return error.GoBuildFailed;
    }
}

/// The Go release the Go client is built with.
const go_toolchain = "go1.26.12";

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer _ = da.deinit();
    var arena: std.heap.ArenaAllocator = .init(da.allocator());
    defer arena.deinit();
    const gpa = arena.allocator();

    var threaded: std.Io.Threaded = .init(gpa, .{ .environ = init.environ });
    defer threaded.deinit();
    const io = threaded.io();

    var env_map: std.process.Environ.Map = .init(gpa);
    try env_map.putPosixBlock(init.environ.block.view());
    {
        // The BoGo runner starts this same executable as its shim.
        var probe = init.args.iterate();
        _ = probe.next();
        if (bogo_shim.isShimInvocation(probe.next())) {
            var shim_args = init.args.iterate();
            _ = shim_args.next();
            return bogo_shim.run(gpa, io, &env_map, &shim_args);
        }
    }
    // The Go client is built with one pinned Go release: its default key
    // shares move between patch releases (1.26.12 sends P-384 where 1.26.11
    // sent X25519, 2026-12), which decides the HelloRetryRequest cases. The
    // BoGo runner below sets its own (local) toolchain.
    try env_map.put("GOTOOLCHAIN", go_toolchain);
    child_env = &env_map;

    var capture = false;
    var bogo = false;
    var bogo_test: ?[]const u8 = null;
    var bogo_args: std.ArrayList([]const u8) = .empty;
    var bogo_update = false;
    var bogo_src: []const u8 = ".zig-cache/bogo-src/" ++ bogo_commit;
    var tlsfuzzer_dir: ?[]const u8 = null;
    var tlsfuzzer_python: ?[]const u8 = null;
    var tlsfuzzer_scripts: std.ArrayList([]const u8) = .empty;
    var tlsfuzzer_update = false;
    var repo_root: []const u8 = ".";
    var selected: std.ArrayList([]const u8) = .empty;
    var args = init.args.iterate();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--capture")) {
            capture = true;
        } else if (std.mem.eql(u8, arg, "--list")) {
            for (cases) |c| std.debug.print("{s}\t{s}\n", .{ c.name, c.why });
            return 0;
        } else if (std.mem.eql(u8, arg, "--case")) {
            try selected.append(gpa, args.next() orelse {
                std.debug.print("{s}", .{usage});
                return 2;
            });
        } else if (std.mem.eql(u8, arg, "--bogo")) {
            bogo = true;
        } else if (std.mem.eql(u8, arg, "--bogo-test")) {
            bogo_test = args.next() orelse return 2;
        } else if (std.mem.eql(u8, arg, "--bogo-update")) {
            bogo_update = true;
        } else if (std.mem.eql(u8, arg, "--bogo-arg")) {
            try bogo_args.append(gpa, args.next() orelse return 2);
        } else if (std.mem.eql(u8, arg, "--bogo-src")) {
            bogo_src = args.next() orelse return 2;
        } else if (std.mem.eql(u8, arg, "--tlsfuzzer")) {
            tlsfuzzer_dir = args.next() orelse return 2;
        } else if (std.mem.eql(u8, arg, "--tlsfuzzer-python")) {
            tlsfuzzer_python = args.next() orelse return 2;
        } else if (std.mem.eql(u8, arg, "--tlsfuzzer-update")) {
            tlsfuzzer_update = true;
        } else if (std.mem.eql(u8, arg, "--tlsfuzzer-script")) {
            try tlsfuzzer_scripts.append(gpa, args.next() orelse return 2);
        } else if (std.mem.eql(u8, arg, "--repo-root")) {
            repo_root = args.next() orelse return 2;
        } else {
            std.debug.print("unknown argument \"{s}\"\n{s}", .{ arg, usage });
            return 2;
        }
    }
    if (capture and selected.items.len != 0) {
        std.debug.print("--capture rewrites every case: run it without --case\n", .{});
        return 2;
    }

    var root = std.Io.Dir.cwd().openDir(io, repo_root, .{}) catch {
        std.debug.print("cannot open repository root \"{s}\"\n", .{repo_root});
        return 2;
    };
    defer root.close(io);
    try root.createDirPath(io, ".zig-cache/tlsserver-interop");
    var work = try root.openDir(io, ".zig-cache/tlsserver-interop", .{});
    defer work.close(io);
    if (tlsfuzzer_dir) |d| return tlsfuzzer.run(gpa, io, root, d, tlsfuzzer_python, tlsfuzzer_scripts.items, tlsfuzzer_update, &env_map);
    if (bogo) return runBogo(gpa, io, root, bogo_src, bogo_test, bogo_args.items, bogo_update);
    try work.writeFile(io, .{ .sub_path = "p256.pem", .data = try pem(gpa, &certs.p256_cert) });
    // s_client's `-early_data` file.
    try work.writeFile(io, .{ .sub_path = "early.txt", .data = "ping\n" });
    try work.writeFile(io, .{ .sub_path = "p384.pem", .data = try pem(gpa, &certs.p384_cert) });
    try work.writeFile(io, .{ .sub_path = "ed25519.pem", .data = try pem(gpa, &certs.ed25519_cert) });
    try work.writeFile(io, .{ .sub_path = "rsa2048.pem", .data = try pem(gpa, &certs.rsa2048_cert) });
    try work.writeFile(io, .{ .sub_path = "p521.pem", .data = p521_vector.cert_pem });
    try work.writeFile(io, .{ .sub_path = "mldsa65.pem", .data = mldsa65_vector.cert_pem });
    for ([_]struct { ClientCertKind, []const u8, []const u8 }{
        .{ .p256, &client_certs.p256_cert, &client_certs.p256_pkcs8 },
        .{ .rsa2048, &client_certs.rsa2048_cert, &client_certs.rsa2048_pkcs8 },
        .{ .ed25519, &client_certs.ed25519_cert, &client_certs.ed25519_pkcs8 },
    }) |cc| {
        const files = clientCertFiles(cc[0]);
        try work.writeFile(io, .{ .sub_path = files[0], .data = try pem(gpa, cc[1]) });
        try work.writeFile(io, .{ .sub_path = files[1], .data = try pemLabel(gpa, "PRIVATE KEY", cc[2]) });
    }

    var keys: Keys = undefined;
    keys.p256 = try .fromBytes(certs.p256_scalar);
    keys.p384 = try .fromBytes(certs.p384_scalar);
    keys.ed25519 = try .fromBytes(certs.ed25519_secret);
    try rsa.SecretKey.fromDer(&keys.rsa2048, &certs.rsa2048_pkcs1);
    try keys.p521.fromPem(gpa, p521_vector.cert_pem, p521_vector.key_pem);
    try keys.mldsa65.fromPem(gpa, mldsa65_vector.cert_pem, mldsa65_vector.key_pem);

    for (cases) |c| {
        if (c.client == .openssl or !isSelected(selected.items, c)) continue;
        try buildGoClient(io, work);
        break;
    }

    var done: std.ArrayList(struct { Case, Recorded }) = .empty;
    var failed: usize = 0;
    for (cases) |c| {
        if (!isSelected(selected.items, c)) continue;
        std.debug.print("{s}: {s}\n", .{ c.name, c.why });
        var rec: Recorded = .{};
        runCase(gpa, io, work, &keys, c, &rec) catch |err| {
            std.debug.print("  FAIL {t}\n", .{err});
            failed += 1;
            continue;
        };
        std.debug.print("  ok (client {d} octets, server {d})\n", .{ rec.client.items.len, rec.server.items.len });
        if (!c.live_only) try done.append(gpa, .{ c, rec });
    }
    if (failed != 0) {
        std.debug.print("{d} case(s) failed\n", .{failed});
        return 1;
    }
    if (capture) {
        try writeVectors(gpa, io, root, done.items);
        std.debug.print("wrote modules/tlsserver/src/interop_vectors.zig ({d} cases)\n", .{done.items.len});
    }
    return 0;
}
