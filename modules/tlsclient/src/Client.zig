// SPDX-License-Identifier: MIT
// Copyright (c) Zig contributors -- a copy of Zig 0.16.0's
// lib/std/crypto/tls/Client.zig; see ../NOTICE. Changed by zig-libs: the
// std import, the server Certificate message handler, and two additions
// that are off by default -- ALPN (RFC 7301) and TLS 1.3 client
// certificates (RFC 8446 §4.4.2-4.4.3). Every change is marked
// "zig-libs tlsclient". Everything else is Zig's.

const builtin = @import("builtin");
const native_endian = builtin.cpu.arch.endian();

const std = @import("std");
const sha2 = @import("sha2");
const verify = @import("verify.zig");
const x509 = @import("x509");
const p256 = @import("p256");
const p384 = @import("p384");
const p521 = @import("p521");
const ct25519 = @import("ct25519");
const mlkem = @import("mlkem");
const tls13 = @import("tls13");
const hello = @import("hello.zig");
// zig-libs tlsclient: Encrypted Client Hello (RFC 9849).
const ech = @import("ech.zig");
const session = @import("session.zig");
const tlsresume = @import("tlsresume");
const keygen = @import("keygen.zig");
/// The in-repo RSA module, re-exported so a caller can name `rsa.KeyPair`
/// for `ClientAuth.PrivateKey.rsa`.
pub const rsa = @import("rsa");
// zig-libs tlsclient: dead-stack burn around the client-certificate signature.
const burn = @import("burn.zig");
const early_mod = @import("early.zig");
const Early = early_mod.Early;
const tls = std.crypto.tls;
/// AES-GCM record protection from zig-libs `aesgcm` (std's shape; `cipher.zig`).
const cipher = @import("cipher.zig");
/// The application traffic state (`application_cipher`): std's
/// `tls.ApplicationCipher` with zig-libs AES-GCM.
pub const ApplicationCipher = cipher.ApplicationCipher;
const Client = @This();
const mem = std.mem;
const crypto = std.crypto;
const assert = std.debug.assert;
const Certificate = std.crypto.Certificate;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

const max_ciphertext_len = tls.max_ciphertext_len;
/// RFC 8446 §5.1, RFC 5246 §6.2.1. In TLS 1.3 the content type (§5.2) comes on top.
const max_plaintext_len = 1 << 14;
/// Handshake octets `init` holds at once: one record, or what is left of a
/// message with the next record behind it.
const CleartextBuf = [max_plaintext_len + 1]u8;
/// zig-libs tlsclient: consecutive non-advancing records `init` accepts
/// during the handshake (Go `crypto/tls` conn.go `maxUselessRecords`).
const max_useless_records = 16;
const hmacExpandLabel = tls.hmacExpandLabel;
/// The RFC 8446 §7.1 key schedule with `"tls13 "` labels, shared with
/// tlsserver and dtls.
const KS = tls13.keyschedule.tls13;
const int = tls.int;
const array = tls.array;

/// The encrypted stream from the server to the client. Bytes are pulled from
/// here via `reader`.
///
/// Its buffer must hold at least `min_buffer_len` bytes (`init`:
/// `error.BufferTooSmall`).
input: *Reader,
/// Decrypted stream from the server to the client.
reader: Reader,

/// The encrypted stream from the client to the server. Bytes are pushed here
/// via `writer`.
///
/// Its buffer must hold at least `min_buffer_len` bytes, or grow to it on
/// rebase as `Writer.Allocating` does (`init`: `error.BufferTooSmall`).
output: *Writer,
/// The plaintext stream from the client to the server.
writer: Writer,

/// Populated when `error.TlsAlert` is returned.
alert: ?tls.Alert = null,
read_err: ?ReadError = null,
/// Why `writer` or `end` returned `error.WriteFailed`, when the reason is
/// ours and not `output`'s (null then). TLS 1.3 has no such end: the client
/// updates its key instead (`key_update_after`).
write_err: ?WriteError = null,
tls_version: tls.ProtocolVersion,
read_seq: u64,
write_seq: u64,
/// When this is true, the stream may still not be at the end because there
/// may be data in the input buffer.
received_close_notify: bool,
allow_truncation_attacks: bool,
application_cipher: cipher.ApplicationCipher,

/// If non-null, ssl secrets are logged to a stream. Creating such a log file
/// allows other programs with access to that file to decrypt all traffic over
/// this connection.
ssl_key_log: ?*SslKeyLog,

// zig-libs tlsclient: ALPN. The protocol the server selected, borrowed from
// `Options.alpn_protocols` (null: none offered, or the server chose none).
alpn_protocol: ?[]const u8 = null,
// zig-libs tlsclient: the session view (Go `ConnectionState`).
/// The key-exchange group the handshake used.
negotiated_group: ?tls.NamedGroup = null,
/// Whether the server sent a HelloRetryRequest.
hello_retry_request: bool = false,
/// The negotiated cipher suite.
cipher_suite: tls.CipherSuite = @fromBackingInt(@intCast(0)),
/// The keying-material exporter's secret (`exportKeyingMaterial`).
exporter: Exporter = .none,
/// zig-libs tlsclient: TLS 1.3 resumption -- whether this session resumed,
/// and the cache entry its NewSessionTickets go to.
did_resume: bool = false,
session_cache: ?*SessionCache = null,
session_entry: ?*ClientSession = null,
session_generation: u64 = 0,
/// What became of `Options.early_data`.
early_data: EarlyDataStatus = .not_sent,
/// The wall clock at `init` (ms); a ticket's age counts from it.
handshake_time_ms: i64 = 0,
/// zig-libs tlsclient: a KeyUpdate of ours is due before the next record --
/// the server asked (update_requested) or `write_seq` reached
/// `key_update_after`. Atomic: on a connection shared by two threads the
/// reading one sets it while the writing one seals.
key_update_pending: std.atomic.Value(bool) = .init(false),

pub const ReadError = error{
    /// The alert description will be stored in `alert`.
    TlsAlert,
    TlsBadLength,
    TlsBadRecordMac,
    TlsConnectionTruncated,
    TlsDecodeError,
    TlsRecordOverflow,
    TlsUnexpectedMessage,
    TlsIllegalParameter,
    TlsSequenceOverflow,
};

pub const WriteError = error{
    /// TLS 1.2 with AES-GCM: `tls12_record_limit` was reached. Application
    /// data stops there; what `writer` still holds was not sent. `end` sends
    /// close_notify all the same.
    RecordLimit,
};

pub const SslKeyLog = struct {
    client_key_seq: u64,
    server_key_seq: u64,
    client_random: [32]u8,
    writer: *Writer,

    fn clientCounter(key_log: *@This()) u64 {
        defer key_log.client_key_seq += 1;
        return key_log.client_key_seq;
    }

    fn serverCounter(key_log: *@This()) u64 {
        defer key_log.server_key_seq += 1;
        return key_log.server_key_seq;
    }
};

/// The `Reader` supplied to `init` requires a buffer capacity
/// at least this amount.
pub const min_buffer_len = tls.max_ciphertext_record_len;

/// zig-libs tlsclient: records sent under one TLS 1.3 key before the client
/// updates it on its own -- well inside RFC 8446 §5.5's AES-GCM limit of
/// 2^24.5 records.
pub const key_update_after: u64 = 1 << 23;

/// Records under one TLS 1.2 AES-GCM key, after which no more application
/// data is sealed (rustls 0.23 `confidentiality_limit`; RFC 8446 §5.5 puts
/// the bound near 2^24.5 full records). TLS 1.2 has no key update, so the
/// connection is at its end: close it and open another. ChaCha20-Poly1305
/// has no such limit.
pub const tls12_record_limit: u64 = 1 << 24;

pub const Options = struct {
    /// How to perform host verification of server certificates.
    host: union(enum) {
        /// No host verification is performed, which prevents a trusted connection from
        /// being established.
        no_verification,
        /// Verify that the server certificate was issued for a given host.
        explicit: []const u8,
    },
    /// How to verify the authenticity of server certificates.
    ca: union(enum) {
        /// No ca verification is performed, which prevents a trusted connection from
        /// being established.
        no_verification,
        /// Verify that the server certificate is a valid self-signed certificate.
        /// This provides no authorization guarantees, as anyone can create a
        /// self-signed certificate.
        self_signed,
        /// Verify that the server certificate is authorized by a given ca bundle.
        bundle: struct {
            gpa: std.mem.Allocator,
            io: std.Io,
            lock: *std.Io.RwLock,
            bundle: *Certificate.Bundle,
        },
    },
    /// Plaintext buffered before it is sealed into records (any size).
    write_buffer: []u8,
    /// Decrypted plaintext: at least `tls.max_ciphertext_len` bytes, so the
    /// largest record fits (`init`: `error.BufferTooSmall`). A `peek`/`fill`
    /// of more than `read_buffer.len - tls.max_ciphertext_len` bytes may meet
    /// a record with no room left: `error.ReadFailed`, `read_err`
    /// `TlsRecordOverflow`.
    read_buffer: []u8,
    /// Room for a Certificate or CertificateRequest message over 2^14 octets
    /// (post-quantum chains). Empty, the default: such a message is
    /// `error.TlsRecordOverflow` once it no longer fits the 2^14 + 1 octets
    /// `init` joins a split message in, and so is one little shorter whose
    /// last record goes on with the next message. Lent: a split one, its
    /// four-octet header included, is put together here, and one of over
    /// 2^14 octets that is longer than this buffer is
    /// `error.TlsRecordOverflow` as soon as its header is read. No other
    /// message uses it. Borrowed until `init`
    /// returns: `connection_info` and the session cache copy the chain.
    /// Those copies have their own bounds: a `ConnectionInfo.storage` too
    /// small for the server's chain is `error.ConnectionInfoTooSmall`, over
    /// `verify.max_chain_len` certificates is
    /// `error.TlsCertificateNotVerified`, and a session cache entry that
    /// cannot take the chain keeps no session. `QuicClient` has
    /// `Buffers.in` for this instead.
    handshake_buffer: []u8 = &.{},
    /// Cryptographically secure random bytes. The pointer is not captured; data is only
    /// read during `init`.
    entropy: *const [entropy_len]u8,
    /// Current time according to the wall clock / calendar.
    realtime_now: std.Io.Timestamp,

    /// If non-null, ssl secrets are logged to this stream. Creating such a log file allows
    /// other programs with access to that file to decrypt all traffic over this connection.
    ///
    /// Only the `writer` field is observed during the handshake (`init`).
    /// After that, the other fields are populated.
    ssl_key_log: ?*SslKeyLog = null,
    /// By default, reaching the end-of-stream when reading from the server will
    /// cause `error.TlsConnectionTruncated` to be returned, unless a close_notify
    /// message has been received. By setting this flag to `true`, instead, the
    /// end-of-stream will be forwarded to the application layer above TLS.
    ///
    /// This makes the application vulnerable to truncation attacks unless the
    /// application layer itself verifies that the amount of data received equals
    /// the amount of data expected, such as HTTP with the Content-Length header.
    allow_truncation_attacks: bool = false,
    /// Populated when `error.TlsAlert` is returned from `init`.
    alert: ?*tls.Alert = null,

    // zig-libs tlsclient: additions. Both default to off, and with the
    // defaults the handshake is byte-for-byte std's.

    /// ALPN (RFC 7301): the application protocols to offer, most preferred
    /// first (e.g. `&.{ "h2", "http/1.1" }`). Empty (the default): no
    /// extension is sent and a server's ALPN reply is ignored, as in std.
    /// Each name is 1..255 bytes; the list at most `max_alpn_len` bytes on
    /// the wire. The server's choice is `Client.alpn_protocol`; a choice not
    /// offered is `error.TlsIllegalParameter`. Borrowed for the connection.
    alpn_protocols: []const []const u8 = &.{},
    /// A client certificate for a server that sends a CertificateRequest
    /// (TLS 1.3 and 1.2). Null (the default): an empty Certificate is sent
    /// and the server decides, as Go's client does (std's, and this
    /// module's before 2026-10-26, failed with `error.TlsUnexpectedMessage`).
    /// Set: the chain is sent and signed for with `key`; when the request's
    /// signature_algorithms (or, in TLS 1.2, its certificate_types) do not
    /// fit `key`, an empty Certificate is sent (RFC 8446 §4.4.2.3) and the
    /// server decides.
    client_auth: ?ClientAuth = null,
    /// Choose the client certificate per request (Go `GetClientCertificate`):
    /// called with the request's signature schemes and acceptable CA names;
    /// null means "none" (an empty Certificate). Overrides `client_auth`.
    client_auth_select: ?ClientAuthSelect = null,

    // zig-libs tlsclient: Go-shaped options (S2 survey 2026-10-13). The
    // defaults are Go's `crypto/tls` client's.

    /// Lowest and highest protocol version, TLS 1.2 or 1.3 (Go `MinVersion`
    /// / `MaxVersion`). A server choosing outside them is
    /// `error.TlsIllegalParameter`.
    min_version: tls.ProtocolVersion = .tls_1_2,
    max_version: tls.ProtocolVersion = .tls_1_3,
    /// Key-exchange groups offered in supported_groups, most preferred first
    /// (Go `CurvePreferences`); each one of `supported_groups`. Borrowed
    /// during `init`.
    groups: []const tls.NamedGroup = &default_groups,
    /// The groups of `groups` that get a key share in the first ClientHello.
    /// A TLS 1.3 server that wants another of `groups` asks for it with a
    /// HelloRetryRequest, answered with a second ClientHello. Left at this
    /// default, the shares are Go's (1.26.12, `clientKeyShares`):
    /// X25519MLKEM768 and P-384 with the default `groups`; with other
    /// `groups`, the first of them, and a hybrid's ECDH half when its curve
    /// is listed too. std sent a share for every group (`std_groups`, 4
    /// shares).
    key_share_groups: []const tls.NamedGroup = &default_key_share_groups,
    /// The handshake signature schemes offered in signature_algorithms, most
    /// preferred first (OpenSSL `-sigalgs`, rustls's `CryptoProvider`; Go
    /// has no option): any of `hello.signature_algorithms`, the default,
    /// which puts ML-DSA-65/87/44 first as OpenSSL 3.5 does. The server's
    /// CertificateVerify (TLS 1.2: its ServerKeyExchange) must be signed
    /// with one of them (RFC 8446 §4.4.3), else `error.TlsBadSignatureScheme`
    /// -- so `&.{ hello.mldsa65, hello.mldsa87, hello.mldsa44 }` admits only
    /// a server holding an ML-DSA key. The signatures inside the certificate
    /// chain are `ca`'s (x509) business, not this list's. Borrowed during
    /// `init`.
    signature_algorithms: []const tls.SignatureScheme = &hello.signature_algorithms,
    /// Trust anchors (DER certificates) next to `ca.bundle`'s, under
    /// `ca = .bundle` (ignored otherwise): for roots std's `Bundle` cannot
    /// hold -- it silently drops every certificate std's parser does not
    /// read, so an ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) root never
    /// anchors through it. `x509.verifyChain` reads and verifies these
    /// itself. With an empty bundle they are the whole trust store, e.g. a
    /// private post-quantum PKI. At most `verify.max_extra_anchors`
    /// (`error.AnchorsInvalid`). Borrowed for the connection (an offer
    /// to resume looks the session's own anchor up among them, and verifies
    /// the kept chain against them when that or the clock fails).
    anchors: []const []const u8 = &.{},
    /// Ask for a stapled OCSP response (status_request, RFC 6066 §8) and for
    /// the certificate's SCTs (RFC 6962 §3.3.1), as Go does. Neither is
    /// verified (Go verifies neither); with `connection_info` the bytes are
    /// kept.
    request_ocsp: bool = true,
    request_scts: bool = true,
    /// TLS 1.2: offer the extended master secret (RFC 7627), as Go does; it
    /// is used when the server agrees, and the keying-material exporter needs
    /// it in TLS 1.2.
    extended_master_secret: bool = true,
    /// TLS 1.2: signal secure renegotiation (RFC 5746, an empty
    /// renegotiation_info), as Go does. This client never renegotiates.
    renegotiation_info: bool = true,
    /// Where the session view goes (Go `ConnectionState`): version, suite,
    /// group, the peer's certificates, OCSP response and SCTs. The bytes are
    /// copied into `ConnectionInfo.storage`. Null: not kept.
    connection_info: ?*ConnectionInfo = null,
    /// Called once the server is authenticated (its chain checked per `ca`,
    /// its signature verified), before the client Finished -- Go
    /// `VerifyConnection` (and `VerifyPeerCertificate`, the chain being in
    /// the view). An error aborts with `error.TlsConnectionRejected`.
    /// Requires `connection_info`.
    verify_connection: ?VerifyConnection = null,
    /// TLS 1.3 and TLS 1.2 session resumption (Go `ClientSessionCache`, also
    /// opt-in there): tickets from this server name are kept here and offered
    /// back -- in TLS 1.3 as a PSK (psk_dhe_ke: a fresh ECDHE still runs; 0-RTT
    /// only with `early_data`), in TLS 1.2 in the SessionTicket extension (RFC 5077; the
    /// abbreviated handshake, the cached master secret). Needs
    /// `host = .explicit` (the cache key). A resumed handshake has no
    /// Certificate message; the session view shows the chain kept with the
    /// ticket. Borrowed for the connection: the cache must outlive every
    /// `Client` made with it (NewSessionTickets are stored into it while
    /// reading), and clients on several threads need its `lock`.
    session_cache: ?*SessionCache = null,
    /// 0-RTT (RFC 8446 §2.3): application data sent with the ClientHello of a
    /// resumed TLS 1.3 connection, a round trip sooner than any other. Asked
    /// for when a session of `session_cache` is offered whose ticket takes
    /// early data; never together with `ech_config_list`.
    ///
    /// **Whoever sees such data on the wire can send it to the server again,**
    /// and the server may take it each time (RFC 8446 §8, appendix E.5): give
    /// only what does no harm when it is done twice (HTTP: a safe method, RFC
    /// 8470 §4). It has no forward secrecy either: the key comes from the
    /// ticket's. And it leaves before the server has shown that it is the one
    /// the session was made with; only that one can read it.
    ///
    /// The server may refuse it (`Client.early_data` says so after `init`):
    /// then nothing of it was processed, and the caller sends it again, as
    /// what it is under the protocol the connection has now. `init` does not.
    ///
    /// The octets count as the stream's first: what `writer` sends goes after
    /// them when they were accepted.
    early_data: ?EarlyData = null,
    /// Encrypted Client Hello (RFC 9849; Go
    /// `EncryptedClientHelloConfigList`): an `ECHConfigList` as a DNS HTTPS
    /// record's `ech` parameter carries it. Set, the real ClientHello (the
    /// "inner", naming `host`) is sealed to the first usable config's key
    /// inside an "outer" one naming the config's public name; only TLS 1.3
    /// is offered (as Go: `max_version` 1.2 is `error.VersionsInvalid`, a
    /// `min_version` of 1.2 is raised). A server that declines is
    /// authenticated against the public name, the handshake completes, an
    /// `ech_required` alert is sent and `init` fails with
    /// `error.EchRejected`; the server's retry configs, if any, are in
    /// `ConnectionInfo.ech_retry_configs` (Go `ECHRejectionError`). Usable
    /// configs: DHKEM(X25519, HKDF-SHA256) with HKDF-SHA256 and AES-128-GCM,
    /// AES-256-GCM or ChaCha20-Poly1305. Borrowed during `init`.
    ech_config_list: ?[]const u8 = null,
    /// The name sent in SNI when `host` is `.no_verification` (Go:
    /// `ServerName` with `InsecureSkipVerify` and a `VerifyConnection` of the
    /// caller's own). It is sent, never checked here: for a protocol whose
    /// host-name rules are not RFC 9525's (libpq's commonName fallback, for
    /// one), the check goes in `verify_connection`. It is not a session-cache
    /// key, so with `.no_verification` nothing is cached or resumed, as
    /// before. An IP literal sends no SNI, as for `host`. Empty (the
    /// default): no SNI unless `host` names one. Set with `host = .explicit`,
    /// or longer than 255 bytes: `error.HostNameInvalid`.
    server_name: []const u8 = "",

    pub const entropy_len = 240;
};

/// The source of the early data (`Options.early_data`).
pub const EarlyData = struct {
    context: ?*anyopaque = null,
    /// Called at most once, before anything is sent: the octets for `offer`,
    /// or "" for none. They must stay until `init` returns. More than
    /// `offer.max_len` are not sent, as if there were none. Octets returned
    /// may also stay unsent, when another connection used the ticket for early
    /// data in the meantime, or the cache has another ticket or server in its
    /// place by now (`Client.early_data` is `.not_sent` then): with one ticket
    /// they are sent once.
    give: *const fn (context: ?*anyopaque, offer: Offer) []const u8,

    pub const Offer = struct {
        /// The protocol of the session, one of `Options.alpn_protocols` (null:
        /// it had none, and none is offered now). Data is accepted only under
        /// this one.
        alpn_protocol: ?[]const u8,
        /// The most octets the server takes (the ticket's `max_early_data_size`).
        max_len: u32,
    };
};

/// What became of the early data (`Client.early_data`).
pub const EarlyDataStatus = enum {
    /// None went out: no session to offer, none that takes it, or nothing given.
    not_sent,
    /// The server did not take it; nothing of it was processed.
    rejected,
    /// The server has it, as the first octets of the connection.
    accepted,
};

// zig-libs tlsclient: the session view and the verification hook.

/// TLS 1.3 and 1.2 resumption (Go `ClientSessionCache`): pass a cache as
/// `Options.session_cache`; see `session.zig`.
pub const SessionCache = session.SessionCache;
pub const ClientSession = session.ClientSession;

/// The session as Go's `ConnectionState` shows it, filled during `init` when
/// passed as `Options.connection_info`. Byte fields are copies in `storage`,
/// so they outlive the handshake's buffers; a `storage` too small for them is
/// `error.ConnectionInfoTooSmall`. Real chains with OCSP and SCTs take a few
/// KiB; 16 KiB is ample.
pub const ConnectionInfo = struct {
    storage: []u8,
    used: usize = 0,
    version: tls.ProtocolVersion = .tls_1_3,
    cipher_suite: tls.CipherSuite = @fromBackingInt(@intCast(0)),
    negotiated_group: ?tls.NamedGroup = null,
    /// Over QUIC a copy in `storage`; over TCP the caller's own slice, one of
    /// `Options.alpn_protocols`.
    alpn_protocol: ?[]const u8 = null,
    hello_retry_request: bool = false,
    did_resume: bool = false,
    /// TLS 1.2: the server agreed to the extended master secret.
    extended_master_secret: bool = false,
    /// ECH was offered and the server accepted it (Go
    /// `ConnectionState.ECHAccepted`).
    ech_accepted: bool = false,
    /// ECH declined (`error.EchRejected`): the server's `retry_configs`, an
    /// `ECHConfigList` to connect again with, or empty (Go
    /// `ECHRejectionError.RetryConfigList`).
    ech_retry_configs: []const u8 = "",
    peer_certificates_buf: [verify.max_chain_len][]const u8 = undefined,
    peer_certificates_len: usize = 0,
    verified_chain_buf: [verify.max_path_len][]const u8 = undefined,
    verified_chain_len: usize = 0,
    /// The stapled OCSP response (DER), or empty.
    ocsp_response: []const u8 = "",
    scts_buf: [max_scts][]const u8 = undefined,
    scts_len: usize = 0,
    local_certificates_buf: [verify.max_chain_len][]const u8 = undefined,
    /// Null: a chain was sent and there was no room to keep it.
    local_certificates_len: ?usize = 0,
    /// The certificates of the session on offer (`hold`), one after the other
    /// at the end of `storage`; null when they do not fit there. For the
    /// handshake only.
    held_chain: ?[]const u8 = null,
    held_lens: [session.max_chain_len]u16 = undefined,
    held_count: usize = 0,
    /// The path the session's chain is verified along: places in the chain,
    /// its length standing for the trust anchor, whose octets are held behind
    /// the chain.
    held_path: [verify.max_path_len]u8 = undefined,
    held_path_len: usize = 0,

    pub const max_scts = 16;

    pub fn init(storage: []u8) ConnectionInfo {
        return .{ .storage = storage };
    }

    /// The server's certificates as sent, leaf first (DER).
    pub fn peerCertificates(ci: *const ConnectionInfo) []const []const u8 {
        return ci.peer_certificates_buf[0..ci.peer_certificates_len];
    }

    /// The path the chain was verified along, leaf first, the trust anchor
    /// from the bundle last (Go `ConnectionState.VerifiedChains`, its first
    /// chain: `x509.verifyChainPath` builds one). Empty without `.bundle`
    /// verification. On a resumption, the path the kept chain was verified
    /// along, its anchor still trusted when the session was offered.
    pub fn verifiedChain(ci: *const ConnectionInfo) []const []const u8 {
        return ci.verified_chain_buf[0..ci.verified_chain_len];
    }

    /// Records a verified path whose certificates are `peerCertificates`
    /// entries (pointer-equal to `sent`'s, already kept) or bundle bytes
    /// (kept now).
    fn keepPath(ci: *ConnectionInfo, path: []const []const u8, sent: []const []const u8) error{ConnectionInfoTooSmall}!void {
        ci.verified_chain_len = 0;
        for (path) |der| {
            const kept = for (sent, 0..) |s, i| {
                if (s.ptr == der.ptr and s.len == der.len and i < ci.peer_certificates_len) break ci.peer_certificates_buf[i];
            } else try ci.keep(der);
            ci.verified_chain_buf[ci.verified_chain_len] = kept;
            ci.verified_chain_len += 1;
        }
    }

    /// The SignedCertificateTimestamps, each one SCT as RFC 6962 encodes it.
    pub fn signedCertificateTimestamps(ci: *const ConnectionInfo) []const []const u8 {
        return ci.scts_buf[0..ci.scts_len];
    }

    /// The client chain sent to the server, leaf first (DER; Go
    /// `ConnectionState.LocalCertificate`). Empty when none was sent: no
    /// CertificateRequest, an empty Certificate, or a resumption. Null when a
    /// chain was sent but has more than `verify.max_chain_len` entries or
    /// does not fit what is left of `storage`; the handshake does not fail
    /// for it. Sent after the server is verified, so still empty inside
    /// `Options.verify_connection`.
    pub fn localCertificates(ci: *const ConnectionInfo) ?[]const []const u8 {
        const n = ci.local_certificates_len orelse return null;
        return ci.local_certificates_buf[0..n];
    }

    /// Records the chain the answer to `req` sends.
    fn keepLocal(ci: *ConnectionInfo, req: *const CertRequest) void {
        const chain: []const []const u8 = if (req.scheme_ok) req.auth.?.certificate_chain else &.{};
        var total: usize = 0;
        for (chain) |der| total += der.len;
        if (chain.len > ci.local_certificates_buf.len or total > ci.storage.len - ci.used) {
            ci.local_certificates_len = null;
            return;
        }
        for (chain, ci.local_certificates_buf[0..chain.len]) |der, *kept| {
            kept.* = ci.keep(der) catch unreachable; // `total` fits
        }
        ci.local_certificates_len = chain.len;
    }

    fn keep(ci: *ConnectionInfo, bytes: []const u8) error{ConnectionInfoTooSmall}![]const u8 {
        const room = ci.storage.len - ci.used;
        if (room < bytes.len) return error.ConnectionInfoTooSmall;
        // What is held gives way: whether it is needed is not known yet.
        if (ci.held_chain) |h| if (room - bytes.len < h.len) {
            ci.held_chain = null;
        };
        const out = ci.storage[ci.used..][0..bytes.len];
        @memcpy(out, bytes);
        ci.used += bytes.len;
        return out;
    }

    /// The chain kept with `e`, the session about to be offered, and `path`,
    /// along which it is verified (slices of the entry's chain, the trust
    /// anchor last; empty without one), copied while the caller holds the cache
    /// lock and the bundle's: by the time the server accepts, another
    /// connection may have the entry, and the bundle may be another.
    fn hold(ci: *ConnectionInfo, e: *const ClientSession, path: []const []const u8) void {
        var buf: [session.max_chain_len][]const u8 = undefined;
        const chain = e.chain(&buf);
        var n: usize = 0;
        for (chain, ci.held_lens[0..chain.len]) |der, *len| {
            len.* = @intCast(der.len);
            n += der.len;
        }
        ci.held_count = chain.len;
        ci.held_chain = null;
        const anchor: []const u8 = if (path.len != 0) path[path.len - 1] else "";
        for (path, ci.held_path[0..path.len]) |der, *i| i.* = verify.indexIn(chain, der) orelse @intCast(chain.len);
        ci.held_path_len = path.len;
        if (n + anchor.len > ci.storage.len - ci.used) return;
        const at = ci.storage[ci.storage.len - n - anchor.len ..];
        @memcpy(at[0..n], e.chain_buf[0..n]);
        @memcpy(at[n..], anchor);
        ci.held_chain = at;
    }

    /// The server accepted the session on offer: what was held becomes
    /// `peerCertificates` and `verifiedChain`.
    fn takeHeld(ci: *ConnectionInfo) error{ConnectionInfoTooSmall}!void {
        const held = ci.held_chain orelse return error.ConnectionInfoTooSmall;
        var rest = ci.storage[ci.used..][0..held.len];
        @memmove(rest, held);
        ci.used += held.len;
        for (ci.held_lens[0..ci.held_count], ci.peer_certificates_buf[0..ci.held_count]) |n, *der| {
            der.* = rest[0..n];
            rest = rest[n..];
        }
        ci.peer_certificates_len = ci.held_count;
        for (ci.held_path[0..ci.held_path_len], ci.verified_chain_buf[0..ci.held_path_len]) |i, *der| {
            der.* = if (i < ci.held_count) ci.peer_certificates_buf[i] else rest;
        }
        ci.verified_chain_len = ci.held_path_len;
    }

    fn reset(ci: *ConnectionInfo) void {
        ci.* = .{ .storage = ci.storage };
    }
};

/// `Options.verify_connection`: `verify(context, info)`; an error refuses
/// the server.
pub const VerifyConnection = struct {
    context: ?*anyopaque = null,
    verify: *const fn (context: ?*anyopaque, info: *const ConnectionInfo) anyerror!void,
};

/// The keying-material exporter's state (RFC 8446 §7.5; RFC 5705 for TLS
/// 1.2, available only with the extended master secret, as in Go).
pub const Exporter = union(enum) {
    none,
    tls13: struct { hash: HashKind, secret: [64]u8 },
    tls12: struct { hash: HashKind, master: [48]u8, randoms: [64]u8 },
};
pub const HashKind = session.HashKind;

fn hashKind(comptime digest_len: usize) HashKind {
    return switch (digest_len) {
        32 => .sha256,
        48 => .sha384,
        64 => .sha512,
        else => @compileError("hash"),
    };
}

fn HashOf(comptime k: HashKind) type {
    return switch (k) {
        .sha256 => sha2.Sha256,
        .sha384 => sha2.Sha384,
        .sha512 => sha2.Sha512,
    };
}

/// The hash of a signature. By std's names: `rsa`, `p256`, `p384` and `p521`
/// know a hash (its DigestInfo) by its type.
fn SignatureHashOf(comptime k: HashKind) type {
    return switch (k) {
        .sha256 => crypto.hash.sha2.Sha256,
        .sha384 => crypto.hash.sha2.Sha384,
        .sha512 => crypto.hash.sha2.Sha512,
    };
}

pub const ExportError = error{
    /// TLS 1.2 without the extended master secret (Go refuses it too).
    ExporterUnavailable,
    /// A TLS 1.2 label the PRF itself uses (RFC 5705 §4).
    ExporterLabelReserved,
    /// Longer than the KDF can give, or a label/context over its field.
    ExporterLengthInvalid,
};

/// Keying material exported from the session into `out` (Go
/// `ConnectionState.ExportKeyingMaterial`). TLS 1.3: RFC 8446 §7.5, where
/// no context and an empty one are the same. TLS 1.2: RFC 5705, only with
/// the extended master secret.
pub fn exportKeyingMaterial(c: *const Client, label: []const u8, context: ?[]const u8, out: []u8) ExportError!void {
    switch (c.exporter) {
        .none => return error.ExporterUnavailable,
        .tls13 => |*e| switch (e.hash) {
            inline else => |k| {
                const H = HashOf(k);
                const Hkdf = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(H));
                tls13.keyschedule.tls13.exportKeyingMaterial(H, Hkdf, out, e.secret[0..H.digest_length], label, context orelse "") catch |err| return switch (err) {
                    error.LabelTooLong, error.OutputTooLong => error.ExporterLengthInvalid,
                };
            },
        },
        .tls12 => |*e| {
            const alg: tls13.prf12.HashAlg = switch (e.hash) {
                .sha256 => .sha256,
                .sha384 => .sha384,
                .sha512 => unreachable, // no TLS 1.2 suite here uses SHA-512
            };
            // RFC 5705 §4 through the shared TLS 1.2 PRF (P_hash temporaries
            // wiped); it refuses the PRF's own labels first, then a context
            // over its u16 length field.
            tls13.prf12.exportKeyingMaterial(alg, &e.master, e.randoms[0..32], e.randoms[32..64], label, context, out) catch |err| return switch (err) {
                error.ReservedLabel => error.ExporterLabelReserved,
                error.ContextTooLong => error.ExporterLengthInvalid,
            };
        },
    }
}

fn fillInfo(ci: *ConnectionInfo, version: tls.ProtocolVersion, suite: tls.CipherSuite, group: ?tls.NamedGroup, alpn: ?[]const u8, hrr: bool, ems: bool) void {
    ci.version = version;
    ci.cipher_suite = suite;
    ci.negotiated_group = group;
    ci.alpn_protocol = alpn;
    ci.hello_retry_request = hrr;
    ci.extended_master_secret = ems;
}

/// CertificateStatus (RFC 6066 §8): status_type ocsp(1), then the response
/// as opaque<1..2^24-1>, nothing after.
fn parseCertificateStatus(body: []const u8) error{TlsDecodeError}![]const u8 {
    if (body.len < 4 or body[0] != 1) return error.TlsDecodeError;
    const len = mem.readInt(u24, body[1..4], .big);
    if (len == 0 or len != body.len - 4) return error.TlsDecodeError;
    return body[4..];
}

/// SignedCertificateTimestampList (RFC 6962 §3.3): u16 total, then SCTs as
/// opaque<1..2^16-1>; each kept in `ci`.
fn keepScts(ci: *ConnectionInfo, list: []const u8) error{ TlsDecodeError, ConnectionInfoTooSmall }!void {
    if (list.len < 2 or mem.readInt(u16, list[0..2], .big) != list.len - 2) return error.TlsDecodeError;
    var i: usize = 2;
    while (i < list.len) {
        if (list.len - i < 2) return error.TlsDecodeError;
        const n = mem.readInt(u16, list[i..][0..2], .big);
        i += 2;
        if (n == 0 or list.len - i < n) return error.TlsDecodeError;
        if (ci.scts_len == ConnectionInfo.max_scts) return error.ConnectionInfoTooSmall;
        ci.scts_buf[ci.scts_len] = try ci.keep(list[i..][0..n]);
        ci.scts_len += 1;
        i += n;
    }
}

/// The extensions of a CertificateEntry in TLS 1.3: status_request holds a
/// CertificateStatus, signed_certificate_timestamp an SCT list, each once and
/// only if the ClientHello asked (RFC 8446 §4.2, §4.4.2). `keep`: the leaf's
/// go there.
fn entryExtensions(keep: ?*ConnectionInfo, exts: tls.Decoder, want_ocsp: bool, want_scts: bool) !void {
    var ocsp_seen = false;
    var scts_seen = false;
    var d = exts;
    while (!d.eof()) {
        try d.ensure(4);
        const et = d.decode(tls.ExtensionType);
        const n = d.decode(u16);
        const ed = try d.sub(n);
        switch (et) {
            .status_request => {
                if (!want_ocsp) return error.TlsUnsupportedExtension;
                if (ocsp_seen) return error.TlsIllegalParameter;
                ocsp_seen = true;
                if (keep) |ci| ci.ocsp_response = try ci.keep(try parseCertificateStatus(ed.rest()));
            },
            .signed_certificate_timestamp => {
                if (!want_scts) return error.TlsUnsupportedExtension;
                if (scts_seen) return error.TlsIllegalParameter;
                scts_seen = true;
                if (keep) |ci| try keepScts(ci, ed.rest());
            },
            // Known, so in the wrong message; anything else was not asked for.
            else => return if (hello.known(@backingInt(et))) error.TlsIllegalParameter else error.TlsUnsupportedExtension,
        }
    }
}

// zig-libs tlsclient: ALPN and client-certificate types.

/// Longest ALPN extension payload offered (the protocol_name_list).
pub const max_alpn_len = 512;
/// Most bytes of client Certificate + CertificateVerify messages: 32 KiB
/// since 2026-12-03 (16 before), room for an ML-DSA-87 leaf (~7.5 KiB) and
/// intermediate plus its 4627-octet signature.
pub const max_client_auth_len = 32 * 1024;

pub const ClientAuth = struct {
    /// DER certificates, leaf first. Borrowed during `init`.
    certificate_chain: []const []const u8,
    /// The leaf's private key, borrowed for the connection: the caller owns
    /// (and wipes) it. A pointer, so `Options` copies never carry the key.
    key: *const PrivateKey,

    pub const PrivateKey = union(enum) {
        /// P-256 scalar, big-endian (SEC1). Signs `ecdsa_secp256r1_sha256`.
        ecdsa_secp256r1_sha256: [32]u8,
        /// P-384 scalar, big-endian. Signs `ecdsa_secp384r1_sha384`.
        ecdsa_secp384r1_sha384: [48]u8,
        /// Ed25519 seed (RFC 8032 private key). Signs `ed25519` -- TLS 1.3
        /// only: a TLS 1.2 CertificateVerify signs a hash of the messages,
        /// which PureEdDSA cannot.
        ed25519: [32]u8,
        /// An RSA key pair (the `rsa` module's), borrowed. TLS 1.3 signs
        /// RSA-PSS (rsa_pss_rsae_*); TLS 1.2 PKCS#1 v1.5 or PSS -- the first
        /// of the server's schemes that fits.
        rsa: *const rsa.KeyPair,
        /// An ML-DSA (FIPS 204) secret key, std's expanded form, borrowed
        /// (2026-12-03). Signs its own parameter set's scheme (mldsa44 /
        /// 65 / 87, draft-ietf-tls-mldsa), TLS 1.3 only, hedged with the
        /// handshake's CSPRNG, through `tls13.certverify` under its burn:
        /// up to `tls13.certverify.signStackRequirement` (416 KiB for
        /// ML-DSA-87) of stack below the handshake.
        mldsa44: *const x509.MlDsa.Impl(.ml_dsa_44).SecretKey,
        mldsa65: *const x509.MlDsa.Impl(.ml_dsa_65).SecretKey,
        mldsa87: *const x509.MlDsa.Impl(.ml_dsa_87).SecretKey,
        /// A key this process does not hold (a TPM, a PKCS#11 token, an
        /// agent, a KMS; 2026-12-30): `Signer.sign` makes the
        /// CertificateVerify signature. TLS 1.3 only: a TLS 1.2
        /// CertificateVerify signs a hash of the handshake messages, which
        /// the signer is not given, so a TLS 1.2 server gets an empty
        /// Certificate (as from an Ed25519 or ML-DSA key).
        external: *const Signer,

        /// secret-api-ok: reads only the union's tag and a signer's scheme list (public), never key bytes.
        /// The TLS 1.3 scheme a key signs with by default (`external`: the
        /// first of the signer's list that counts; a list with none gives
        /// the value 0, which is no scheme).
        pub fn scheme(k: *const PrivateKey) tls.SignatureScheme {
            return switch (k.*) {
                .ecdsa_secp256r1_sha256 => .ecdsa_secp256r1_sha256,
                .ecdsa_secp384r1_sha384 => .ecdsa_secp384r1_sha384,
                .ed25519 => .ed25519,
                .rsa => .rsa_pss_rsae_sha256,
                .mldsa44 => hello.mldsa44,
                .mldsa65 => hello.mldsa65,
                .mldsa87 => hello.mldsa87,
                .external => |signer| for (signer.schemes) |s| {
                    if (k.fits(s, .tls_1_3)) break s;
                } else @fromBackingInt(0),
            };
        }

        /// secret-api-ok: reads only the union's tag (which key TYPE this is), never the key bytes.
        /// Whether this key can sign `s` in `version` (RFC 8446 §4.2.3 binds
        /// ECDSA curves to schemes in TLS 1.3; TLS 1.2 schemes name the hash
        /// only).
        pub fn fits(k: *const PrivateKey, s: tls.SignatureScheme, version: tls.ProtocolVersion) bool {
            const ecdsa_any = s == .ecdsa_secp256r1_sha256 or s == .ecdsa_secp384r1_sha384 or s == .ecdsa_secp521r1_sha512;
            const pss = s == .rsa_pss_rsae_sha256 or s == .rsa_pss_rsae_sha384 or s == .rsa_pss_rsae_sha512;
            const pkcs1 = s == .rsa_pkcs1_sha256 or s == .rsa_pkcs1_sha384 or s == .rsa_pkcs1_sha512;
            return switch (k.*) {
                .ecdsa_secp256r1_sha256 => if (version == .tls_1_3) s == .ecdsa_secp256r1_sha256 else ecdsa_any,
                .ecdsa_secp384r1_sha384 => if (version == .tls_1_3) s == .ecdsa_secp384r1_sha384 else ecdsa_any,
                .ed25519 => version == .tls_1_3 and s == .ed25519,
                .rsa => pss or (version == .tls_1_2 and pkcs1),
                .mldsa44 => version == .tls_1_3 and s == hello.mldsa44,
                .mldsa65 => version == .tls_1_3 and s == hello.mldsa65,
                .mldsa87 => version == .tls_1_3 and s == hello.mldsa87,
                .external => |signer| version == .tls_1_3 and
                    tls13.certverify.maxSignatureLen(@fromBackingInt(@backingInt(s))) != 0 and
                    mem.findScalar(tls.SignatureScheme, signer.schemes, s) != null,
            };
        }
    };

    /// Signs for a key held elsewhere (`PrivateKey.external`). Borrowed for
    /// the connection, like a key.
    pub const Signer = struct {
        context: ?*anyopaque = null,
        /// The TLS 1.3 CertificateVerify schemes the key can make. The
        /// handshake uses the first scheme of the server's list that is among
        /// them (as for a key held here), so their order here does not
        /// matter. Only schemes `tls13.certverify.SignatureScheme` names
        /// count (ECDSA P-256 / P-384 / P-521, `rsa_pss_rsae_*`, Ed25519,
        /// ML-DSA); `rsa_pkcs1_*` is not a TLS 1.3 handshake signature (RFC
        /// 8446 §4.2.3) and `rsa_pss_pss_*` is not implemented.
        schemes: []const tls.SignatureScheme,
        /// Sign `message` in `scheme` (one of `schemes`) and return the
        /// signature, written into `out` (`max_signature_len` octets) or kept
        /// by the signer until the handshake call returns. `message` is the
        /// whole RFC 8446 §4.4.3 content (64 spaces, "TLS 1.3, client
        /// CertificateVerify", a zero octet, the transcript hash; at most
        /// `tls13.certverify.max_signed_content_len` octets): the signer
        /// hashes it as the scheme says and signs, it adds nothing. The
        /// signature is in TLS's form: ECDSA as DER, RSA-PSS with a salt as
        /// long as the hash, Ed25519 as 64 octets, ML-DSA pure with an empty
        /// context.
        ///
        /// Called at most once per handshake (not at all when the server asks
        /// for no certificate or for no scheme of `schemes`, on a resumption,
        /// or in TLS 1.2), on the thread that runs `Client.init`
        /// (`QuicClient.feed` for QUIC), which waits for it: a signer that
        /// asks a person for a touch or a PIN holds the handshake that long.
        /// `error.SigningFailed` ends the handshake with
        /// `error.ClientSignerFailed`.
        sign: *const fn (context: ?*anyopaque, scheme: tls.SignatureScheme, message: []const u8, out: []u8) error{SigningFailed}![]const u8,
        /// Check the signature against the leaf certificate's public key
        /// before it is sent (as `tlsserver`'s `Offload.verify`): a signer
        /// that answers for another key, or garbles the signature, fails the
        /// handshake here with `error.ClientSignerFailed` and not at the
        /// server as a `decrypt_error` alert. A verification costs about as
        /// much as a signature for ECDSA, a few percent of one for RSA; turning
        /// it off saves that and nothing else. With it on, a leaf whose key
        /// `tls13.certverify` cannot read fails the same way, before the
        /// signer is asked.
        verify: bool = true,
    };
};

/// What a CertificateRequest asked for (Go `CertificateRequestInfo`).
pub const CertificateRequestInfo = struct {
    version: tls.ProtocolVersion,
    signature_schemes: []const tls.SignatureScheme,
    /// The DER DistinguishedNames of the CAs the server accepts (empty:
    /// any). Valid during the callback only. At most `max_cas` (64) names:
    /// when the server listed more, these are the first of them and
    /// `certificate_authorities_truncated` is set.
    certificate_authorities: []const []const u8,
    /// The server named more CAs than `certificate_authorities` holds. A
    /// CA that is not in the list may still be accepted: a chooser that
    /// finds no certificate for the listed names must not conclude that none
    /// fits.
    certificate_authorities_truncated: bool = false,
};

/// `Options.client_auth_select`.
pub const ClientAuthSelect = struct {
    context: ?*anyopaque = null,
    select: *const fn (context: ?*anyopaque, info: *const CertificateRequestInfo) ?ClientAuth,
};

/// The longest signature `signCertificateVerify` writes: ML-DSA-87's 4627
/// octets (RSA-4096's 512 before 2026-12-03).
pub const max_signature_len = tls13.certverify.max_signature_len;

pub const InitError = error{
    InsufficientEntropy,
    DiskQuota,
    LockViolation,
    NotOpenForWriting,
    /// The alert description will be stored in `alert`.
    TlsAlert,
    TlsUnexpectedMessage,
    TlsIllegalParameter,
    TlsDecryptFailure,
    TlsRecordOverflow,
    TlsBadRecordMac,
    CertificateFieldHasInvalidLength,
    CertificateHostMismatch,
    CertificatePublicKeyInvalid,
    CertificateExpired,
    CertificateFieldHasWrongDataType,
    CertificateIssuerMismatch,
    CertificateNotYetValid,
    CertificateSignatureAlgorithmMismatch,
    CertificateSignatureAlgorithmUnsupported,
    CertificateSignatureInvalid,
    CertificateSignatureInvalidLength,
    CertificateSignatureNamedCurveUnsupported,
    CertificateSignatureUnsupportedBitCount,
    TlsCertificateNotVerified,
    TlsBadSignatureScheme,
    TlsBadRsaSignatureBitCount,
    InvalidEncoding,
    IdentityElement,
    SignatureVerificationFailed,
    TlsDecryptError,
    TlsConnectionTruncated,
    TlsDecodeError,
    UnsupportedCertificateVersion,
    CertificateTimeInvalid,
    CertificateHasUnrecognizedObjectId,
    CertificateHasInvalidBitString,
    MessageTooLong,
    NegativeIntoUnsigned,
    TargetTooSmall,
    BufferTooSmall,
    InvalidSignature,
    NotSquare,
    NonCanonical,
    WeakPublicKey,
    // zig-libs tlsclient: additions, reachable only through the new options.
    /// An empty or over-255-byte name, or a list over `max_alpn_len`.
    AlpnProtocolsInvalid,
    /// The client chain does not fit `max_client_auth_len`, or is empty.
    ClientCertificateTooLarge,
    /// `ClientAuth.key` is not a valid key for its curve.
    ClientKeyInvalid,
    /// The signer of a key held elsewhere (`ClientAuth.Signer`) failed, or
    /// returned no signature, one longer than its scheme allows, or (with
    /// `Signer.verify`) one that does not verify under the leaf's key; or,
    /// with `Signer.verify`, the leaf's key could not be read for the check.
    ClientSignerFailed,
    /// A certificate came with an extension the ClientHello did not offer.
    TlsUnsupportedExtension,
    /// A CertificateRequest listing more signature schemes than this client
    /// keeps (`CertRequest.max_schemes`). More CA names than are kept are not
    /// an error (`CertificateRequestInfo.certificate_authorities_truncated`).
    TlsCertificateRequestTooLarge,
    /// `min_version` above `max_version`, or either not TLS 1.2 / 1.3.
    VersionsInvalid,
    /// `groups` empty, a group not in `supported_groups` or listed twice, or
    /// a `key_share_groups` entry not in `groups`.
    GroupsInvalid,
    /// `signature_algorithms` empty, a scheme not in
    /// `hello.signature_algorithms` or listed twice.
    SignatureSchemesInvalid,
    /// More `anchors` than `verify.max_extra_anchors`.
    AnchorsInvalid,
    /// The ClientHello (shares, host, ALPN, a cookie, tickets) would exceed
    /// `hello.max_len`.
    ClientHelloTooLarge,
    /// Not returned since 2026-12-23 (before: another connection had taken
    /// the cache entry this one resumed): the session view's certificates are
    /// copied with the ticket.
    SessionReplaced,
    /// `host` over 255 bytes (RFC 6066 §3: a HostName is at most 2^8 - 1
    /// in practice, DNS names 253): it would not fit the ClientHello.
    HostNameInvalid,
    /// `connection_info.storage` cannot hold the peer's certificates, OCSP
    /// response and SCTs.
    ConnectionInfoTooSmall,
    /// `verify_connection` without `connection_info`.
    ConnectionInfoRequired,
    /// `verify_connection` refused the server.
    TlsConnectionRejected,
    /// `realtime_now` past what an i64 of milliseconds holds (about 292
    /// million years either side of 1970).
    RealtimeInvalid,
    /// `ech_config_list` is not a well-formed `ECHConfigList`.
    EchConfigInvalid,
    /// `ech_config_list` holds no config this client can use.
    EchConfigUnsupported,
    /// The server declined ECH (`Options.ech_config_list`); the handshake
    /// with the public name completed and `ech_required` was sent.
    EchRejected,
} || std.Io.Writer.Error || std.Io.Reader.ShortError || std.Io.Cancelable;

/// Initiates a TLS handshake and establishes a TLSv1.2 or TLSv1.3 session.
///
/// `host` is only borrowed during this function call.
///
/// `input` and `output` need buffer capacity of at least `min_buffer_len`
/// (see the fields); a smaller one is `error.BufferTooSmall`.
///
/// Stack: the handshake runs about 302 KiB deep (TLS 1.2 resumption added ~6 KiB, 2026-11-13, estimated from the new locals: ticket and master-secret copies, not measured; ECH adds about 34 KiB, estimated from the outer-hello buffers, not measured) and the dead-stack burn then
/// zeroes 384 KiB below the caller (`burn.init_burn`), so the calling thread
/// needs roughly 400 KiB of free stack; a smaller one (a fibre, a thread
/// spawned with a small `stack_size`) overflows it. A server signing with
/// ML-DSA (offered by default) adds `tls13.certverify.verifyStackRequirement`
/// -- up to 560 KiB for ML-DSA-87, about 1 MiB in all; a caller on less
/// leaves ML-DSA out of `Options.signature_algorithms`.
///
/// std's shape, kept for drop-in use. The returned `Client` holds the
/// application traffic secrets and keys, and returning it by value leaves a
/// copy in this function's dead frame and in the caller's temporaries; use
/// `initInto` to have the handshake write it straight to its final place.
pub fn init(input: *Reader, output: *Writer, options: Options) InitError!Client {
    // zig-libs tlsclient: dead-stack burn. The ECDHE secrets and the key
    // schedule live in `initBody`'s frame and in std's callee frames (X25519,
    // ML-KEM, P-256/P-384, HKDF); the body runs one frame down and the burn
    // zeroes everything it dirtied (see `burn.init_burn`). `options` is copied
    // into the argument tuple: pointers and public values only.
    return burn.run(burn.init_burn, InitError!Client, initBody, .{ input, output, options });
}

/// `init`, with the established session written to `out` (zig-libs
/// tlsclient). The application traffic secrets and keys are copied only
/// inside the burned call tree, so no copy is left on the dead stack, in this
/// frame or the caller's. `out` is left untouched on error.
pub fn initInto(out: *Client, input: *Reader, output: *Writer, options: Options) InitError!void {
    return burn.run(burn.init_burn, InitError!void, initIntoBody, .{ out, input, output, options });
}

fn initIntoBody(out: *Client, input: *Reader, output: *Writer, options: Options) InitError!void {
    out.* = try initBody(input, output, options);
}

/// zig-libs tlsclient: what the handshake keeps of the server's Certificate message
/// (`acceptServerCertificate`).
const ServerCertificate = struct {
    /// The leaf's key, for the CertificateVerify (TLS 1.2: the
    /// ServerKeyExchange) signature.
    public_key: CertificatePublicKey = undefined,
    /// The certificates as sent, leaf first: slices into the message.
    chain: [verify.max_chain_len][]const u8 = undefined,
    chain_len: usize = 0,
    /// The leaf's notAfter (seconds).
    not_after: i64 = std.math.maxInt(i64),
    /// How the chain was verified, for the session cache.
    path: session.VerifiedPath = .{},

    pub fn certificates(sc: *const ServerCertificate) []const []const u8 {
        return sc.chain[0..sc.chain_len];
    }
};

/// zig-libs tlsclient: the server's Certificate message judged: every certificate well-formed,
/// the leaf for `cert_host`, the chain per `options.ca`; the session view
/// (`options.connection_info`) gets the chain, the path and the leaf's
/// OCSP response and SCTs. `hsd`: the message body. `ech_rejected`:
/// `cert_host` is the ECH public name, checked whatever `options.host` says.
/// Returns the certificate_list. The one place a server's chain is accepted,
/// for every transport. With `path` `.later` everything but the path to a
/// trust anchor is judged here (`checkServerPath`, which the caller owes
/// before it believes the server); `options.connection_info` must be null then.
fn acceptServerCertificate(out: *ServerCertificate, options: *const Options, version: tls.ProtocolVersion, hsd: *tls.Decoder, cert_host: []const u8, ech_rejected: bool, now_sec: i64, path: PathCheck) InitError!tls.Decoder {
    const info = options.connection_info;
    switch (version) {
        .tls_1_3 => {
            try hsd.ensure(1 + 3);
            const cert_req_ctx_len = hsd.decode(u8);
            if (cert_req_ctx_len != 0) return error.TlsIllegalParameter;
        },
        .tls_1_2 => try hsd.ensure(3),
        else => unreachable,
    }
    const certs_size = hsd.decode(u24);
    const certs = try hsd.sub(certs_size);

    const peer_chain = &out.chain;
    var peer_chain_len: usize = 0;
    var cert_index: usize = 0;
    var leaf_expiry: u64 = 0;
    var certs_decoder = certs;
    while (!certs_decoder.eof()) {
        try certs_decoder.ensure(3);
        const cert_size = certs_decoder.decode(u24);
        const certd = try certs_decoder.sub(cert_size);

        if (version == .tls_1_3) {
            try certs_decoder.ensure(2);
            const total_ext_size = certs_decoder.decode(u16);
            const all_extd = try certs_decoder.sub(total_ext_size);
            // zig-libs tlsclient: the leaf's OCSP response and
            // SCTs ride in its entry (RFC 8446 §4.4.2.1).
            try entryExtensions(if (cert_index == 0) info else null, all_extd, options.request_ocsp, options.request_scts);
        }

        // zig-libs tlsclient: every certificate is proven
        // well-formed before std's parser sees it, and the
        // chain is judged whole after this loop -- see
        // verify.zig. (std: parse bare, verify link by link.)
        const der = certd.rest();
        try verify.checkWellFormed(der);
        if (peer_chain_len == verify.max_chain_len) return error.TlsCertificateNotVerified;
        peer_chain[peer_chain_len] = der;
        peer_chain_len += 1;

        if (cert_index == 0) {
            // zig-libs tlsclient: std's parser refuses a
            // certificate signed with RSASSA-PSS (an OID it
            // does not know); its key and expiry are read
            // with x509 then, whose chain check handles PSS.
            const parsed: ?Certificate.Parsed = (Certificate{ .buffer = der, .index = 0 }).parse() catch |e| switch (e) {
                error.CertificateHasUnrecognizedObjectId => null,
                else => return e,
            };
            // (`parsed` is null when std cannot read the leaf, a certificate
            // whose own signature is RSASSA-PSS: key and expiry come from
            // x509 then.)
            // Verify the host on the first certificate.
            // zig-libs tlsclient: Go's rules via `x509.hostname`
            // (RFC 9525): SAN only -- no commonName fallback,
            // which std's `verifyHostName` still had -- and IP
            // hosts against iPAddress entries, which std could
            // not match at all.
            switch (options.host) {
                .no_verification => {},
                .explicit => x509.hostname.verify(der, cert_host) catch |e| return switch (e) {
                    error.CertificateHostMismatch => error.CertificateHostMismatch,
                    else => error.TlsCertificateNotVerified,
                },
            }
            // zig-libs tlsclient: ECH declined -- the public
            // name is checked even without host verification
            // (Go checks it whatever InsecureSkipVerify says).
            if (ech_rejected and options.host == .no_verification) x509.hostname.verify(der, cert_host) catch |e| return switch (e) {
                error.CertificateHostMismatch => error.CertificateHostMismatch,
                else => error.TlsCertificateNotVerified,
            };

            // Keep track of the public key for the
            // certificate_verify message later.
            if (parsed) |subject| {
                try out.public_key.init(.ofStd(subject.pub_key_algo), subject.pubKey());
                leaf_expiry = subject.validity.not_after;
            } else {
                // zig-libs tlsclient (2026-12-03): an ML-DSA
                // leaf, which std's parser does not know, too.
                const spki = x509.spkiOf(der) catch return error.TlsCertificateNotVerified;
                const algo = KeyAlgo.ofSpki(spki) orelse return error.TlsCertificateNotVerified;
                try out.public_key.init(algo, spki.key_bits);
                leaf_expiry = (x509.chain.certValidity(der) catch return error.TlsCertificateNotVerified).not_after;
            }
        }
        cert_index += 1;
    }

    // An empty list: nothing to trust (std left the state
    // at .certificate and failed on the next message).
    if (peer_chain_len == 0) return error.TlsCertificateNotVerified;
    out.chain_len = peer_chain_len;
    out.not_after = std.math.cast(i64, leaf_expiry) orelse std.math.maxInt(i64);
    // zig-libs tlsclient: the session view keeps the chain.
    if (info) |ci| for (peer_chain[0..peer_chain_len]) |der| {
        ci.peer_certificates_buf[ci.peer_certificates_len] = try ci.keep(der);
        ci.peer_certificates_len += 1;
    };
    switch (path) {
        .here => try checkServerPath(&out.path, peer_chain[0..peer_chain_len], options.ca, options.anchors, now_sec, info, options.session_cache != null),
        // The session view would want the path now: the caller's rule, and
        // closed if it is broken.
        .later => if (info != null) return error.TlsCertificateNotVerified,
    }
    return certs;
}

/// zig-libs tlsclient: where the path of a server's chain to a trust anchor is
/// judged (`acceptServerCertificate`).
const PathCheck = enum { here, later };

/// zig-libs tlsclient: the path of `sent` (the server's certificates, leaf
/// first, each through `verify.checkWellFormed`) to what `ca` trusts, at
/// `now_sec`. The expensive half of accepting a server's chain, and the one
/// that needs nothing of the connection: `acceptServerCertificate` calls it
/// where it stands, `quic.checkChain` on whatever thread its caller chose.
/// `record`: leave in `out` what a session cache keeps of the path. `info`:
/// the session view takes the path.
fn checkServerPath(out: *session.VerifiedPath, sent: []const []const u8, ca: @FieldType(Options, "ca"), anchors: []const []const u8, now_sec: i64, info: ?*ConnectionInfo, record: bool) InitError!void {
    switch (ca) {
        .no_verification => {},
        .self_signed => {
            // The leaf against its own key. A certificate
            // std cannot read is checked by x509 when it
            // is ML-DSA, and refused otherwise (RSASSA-PSS).
            const parsed: ?Certificate.Parsed = (Certificate{ .buffer = sent[0], .index = 0 }).parse() catch |e| switch (e) {
                error.CertificateHasUnrecognizedObjectId => null,
                else => return e,
            };
            try verify.verifySelfSigned(sent[0], parsed, now_sec);
            if (record) out.* = verify.recordSelfSigned(sent[0]);
        },
        .bundle => |b| {
            try b.lock.lockShared(b.io);
            defer b.lock.unlockShared(b.io);
            var path_buf: [verify.max_path_len][]const u8 = undefined;
            const path = try verify.verifyPathWith(sent, b.bundle, anchors, now_sec, if (info != null or record) &path_buf else null);
            if (info) |ci| try ci.keepPath(path, sent);
            if (record) out.* = verify.recordPath(sent, path);
        },
    }
}

/// zig-libs tlsclient: TLS 1.2 resumption -- as Go does, a handshake that
/// fails after a cached session was loaded (or a half-made entry reserved)
/// throws that entry away: a ticket the server mishandles must not be
/// offered again (RFC 5077 §3.2).
fn initBody(input: *Reader, output: *Writer, options: Options) InitError!Client {
    var track: u64 = 0;
    return initBodyImpl(input, output, options, &track) catch |e| {
        if (track != 0) if (options.session_cache) |cache| switch (options.host) {
            .no_verification => {},
            .explicit => |host| {
                cache.acquire();
                defer cache.release();
                if (cache.find(host)) |en| if (en.generation == track) {
                    _ = cache.drop(host);
                };
            },
        };
        return e;
    };
}

fn initBodyImpl(input: *Reader, output: *Writer, options: Options, track: *u64) InitError!Client {
    // zig-libs tlsclient: the handshake's `inline else` arms over the five
    // ciphers outgrew the default comptime branch quota (TLS 1.2 resumption).
    @setEvalBranchQuota(100_000);
    // zig-libs tlsclient: std asserted the input capacity (UB in
    // ReleaseFast) and met a too-small output only at the first record
    // (no-panic sweep 2026-10-28).
    if (input.buffer.len < min_buffer_len or outputTooSmall(output)) return error.BufferTooSmall;
    // A record's plaintext is decrypted into `read_buffer`: one that cannot
    // hold the largest failed every big enough record with TlsRecordOverflow,
    // an empty one also tripped std Reader asserts (sweep 2026-10-28, F6).
    if (options.read_buffer.len < max_ciphertext_len) return error.BufferTooSmall;
    const host = switch (options.host) {
        .no_verification => "",
        .explicit => |host| host,
    };
    // zig-libs tlsclient: a caller-supplied name too long for the hello
    // reached `catch unreachable` / an `@intCast` (review F5, 2026-10-26).
    if (host.len > 255) return error.HostNameInvalid;
    // zig-libs tlsclient: `server_name` only names an unverified host.
    if (options.server_name.len > 255 or (options.server_name.len != 0 and options.host == .explicit)) return error.HostNameInvalid;
    const sni_name = if (options.host == .no_verification) options.server_name else host;

    const client_hello_rand = options.entropy[0..32].*;
    var key_seq: u64 = 0;
    var server_hello_rand: [32]u8 = undefined;
    const legacy_session_id = options.entropy[32..64].*;

    // zig-libs tlsclient: the ClientHello is built at run time (hello.zig)
    // from the options; std's comptime shape is `std_groups` with every addition off.
    try checkVersions(options.min_version, options.max_version);
    var go_shares_buf: [2]tls.NamedGroup = undefined;
    const key_share_groups = keyShareGroups(options.groups, options.key_share_groups, &go_shares_buf);
    try checkGroups(options.groups, key_share_groups);
    try checkSchemes(options.signature_algorithms);
    if (options.anchors.len > verify.max_extra_anchors) return error.AnchorsInvalid;
    // zig-libs tlsclient: ECH (RFC 9849) forces TLS 1.3, as Go's client does.
    if (options.ech_config_list != null and options.max_version != .tls_1_3) return error.VersionsInvalid;
    const min_version: tls.ProtocolVersion = if (options.ech_config_list != null) .tls_1_3 else options.min_version;
    var ech_picked: ?ech.Picked = null;
    var ech_sealer: ech.Sealer = undefined;
    defer if (ech_picked != null) ech_sealer.wipe();
    var ech_outer_random: [32]u8 = undefined;
    if (options.ech_config_list) |list| {
        ech_picked = try ech.pick(list);
        // The outer random and the HPKE ephemeral key from the secret part
        // of the entropy (as the client-auth CSPRNG below).
        const Hkdf = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(sha2.Sha256));
        var prk = Hkdf.extract("zig-libs tlsclient ech", options.entropy[64..240]);
        defer crypto.secureZero(u8, &prk);
        var ikm: [32]u8 = undefined;
        defer crypto.secureZero(u8, &ikm);
        Hkdf.expand(&ech_outer_random, "outer random", prk);
        Hkdf.expand(&ikm, "hpke ephemeral", prk);
        try ech_sealer.setup(&ech_picked.?, &ikm);
    }
    // ECH state: decided at the HelloRetryRequest or the ServerHello.
    var ech_accepted = false;
    var ech_rejected = false;
    var ech_outer_buf: [hello.max_len]u8 = undefined;
    var ech_outer_msg: []const u8 = "";
    if (options.verify_connection != null and options.connection_info == null) return error.ConnectionInfoRequired;
    const info: ?*ConnectionInfo = options.connection_info;
    if (info) |ci| ci.reset();
    const offer_12 = min_version == .tls_1_2;
    var key_share = KeyShare.init(options.entropy[64..240]);
    var versions_buf: [2]tls.ProtocolVersion = undefined;
    const versions = offeredVersions(&versions_buf, min_version, options.max_version);
    var alpn_ext_buf: [4 + 2 + max_alpn_len]u8 = undefined;
    const alpn_ext = try alpnExtension(&alpn_ext_buf, options.alpn_protocols);
    // zig-libs tlsclient: an IP literal is not a server name -- RFC 6066 §3
    // forbids it in SNI (Go sends none); it is checked against iPAddress SANs.
    const host_is_ip = if (x509.hostname.parseHost(sni_name)) |h| h != .dns else false;
    var hello_params: hello.Params = .{
        .random = &client_hello_rand,
        .session_id = &legacy_session_id,
        .cipher_suites = &cipher_suites,
        .host = if (host_is_ip) "" else sni_name,
        .versions = versions,
        .groups = options.groups,
        .shares = &.{},
        .signature_algorithms = options.signature_algorithms,
        .alpn_ext = alpn_ext,
        .status_request = options.request_ocsp,
        .signed_certificate_timestamp = options.request_scts,
        .extended_master_secret = options.extended_master_secret and offer_12,
        .renegotiation_info = options.renegotiation_info and offer_12,
    };
    // zig-libs tlsclient: TLS 1.3 resumption -- a fresh ticket for this
    // host is offered as a PSK (copied out under the cache lock).
    // zig-libs tlsclient: a caller's clock outside i64 milliseconds failed
    // this cast, and std's `Timestamp.toSeconds` in the chain checks
    // (no-panic sweep 2026-10-28).
    const now_ms: i64 = std.math.cast(i64, @divFloor(options.realtime_now.nanoseconds, std.time.ns_per_ms)) orelse return error.RealtimeInvalid;
    var offer: ?ResumeOffer = null;
    var early: ?Early = null;
    if (options.session_cache) |cache| if (host.len != 0 and options.max_version == .tls_1_3) {
        cache.acquire();
        defer cache.release();
        // zig-libs tlsclient: a session is resumed only under the
        // verification it was made with, or with none now -- one made with
        // `.no_verification` or `.self_signed` is not resumed under a bundle
        // (Go: a session without verified chains is not resumed by a verifying
        // config). A cache shared by different bundles is still one trust
        // domain (review F2, 2026-10-26; see SessionCache).
        if (cache.find(host)) |e| if (e.fresh(now_ms) and resumableUnder(e, options.ca)) {
            if (!storedChainValid(e, &options, host, @divFloor(now_ms, 1000))) {
                _ = cache.drop(host);
            } else {
                offer = .{ .entry = e, .generation = e.generation, .hash = e.hash, .psk = e.psk, .ticket_len = e.ticket_len, .age = tlsresume.replay.obfuscateAge(e.ageMs(now_ms), e.ticket_age_add) };
                @memcpy(offer.?.ticket_buf[0..e.ticket_len], e.ticket());
                if (cache.offer_once) e.usable = false;
                // With ECH the outer hello would have to carry the extension
                // too (as `QuicClient`: not together).
                if (options.early_data != null and ech_picked == null and suiteOffered(e.suite13) and hashKindOf(@fromBackingInt(e.suite13)) == e.hash) {
                    early = .of(e, options.alpn_protocols);
                }
            }
        };
    };
    defer if (offer) |*o| crypto.secureZero(u8, &o.psk);
    defer if (early) |*y| y.wipe();
    // zig-libs tlsclient: 0-RTT -- the caller's octets, asked for with no lock
    // held, and the ticket's one use for them taken.
    var early_octets: []const u8 = "";
    if (early) |*y| {
        const ed = options.early_data.?;
        early_octets = ed.give(ed.context, .{ .alpn_protocol = y.alpn_protocol, .max_len = y.max_len });
        if (early_octets.len == 0 or early_octets.len > y.max_len or !takeEarly(options.session_cache.?, &offer.?)) early = null;
    }
    hello_params.early_data = early != null;
    if (offer) |*o| hello_params.psk = .{ .identity = o.ticket(), .obfuscated_ticket_age = o.age, .binder_len = @intCast(o.hashLen()) };
    // zig-libs tlsclient: TLS 1.2 resumption (Go `loadSession`): with a cache
    // and TLS 1.2 on offer the SessionTicket extension is always sent -- the
    // cached ticket when a session of this host is fresh and its suite is
    // still offered, else empty ("I accept tickets") -- and the random
    // session_id doubles as the marker a resuming server echoes (RFC 5077
    // §3.4). An entry past its leaf's expiry is deleted.
    const ticket_offered = options.session_cache != null and host.len != 0 and offer_12;
    var offer12: ?ResumeOffer12 = null;
    if (ticket_offered) {
        const cache = options.session_cache.?;
        cache.acquire();
        defer cache.release();
        if (cache.find(host)) |e| if (e.version12 and e.usable) {
            if (!e.fresh12(now_ms)) {
                _ = cache.drop(host);
            } else if (resumableUnder(e, options.ca) and suiteOffered(e.suite12) and e.ems12 == options.extended_master_secret) {
                // (An entry whose extended-master-secret use differs from this
                // hello's is not offered: the server's answer could only
                // mismatch.) Go's loadSession then re-checks the stored chain.
                if (!storedChainValid(e, &options, host, @divFloor(now_ms, 1000))) {
                    _ = cache.drop(host);
                } else {
                    offer12 = .{ .entry = e, .generation = e.generation, .ticket_len = e.ticket_len, .suite = e.suite12, .ems = e.ems12, .group = e.group12 };
                    @memcpy(offer12.?.master[0..], e.resumption_secret[0..48]);
                    @memcpy(offer12.?.ticket_buf[0..e.ticket_len], e.ticket());
                    track.* = e.generation;
                }
            }
        };
    }
    defer if (offer12) |*o| crypto.secureZero(u8, &o.master);
    if (ticket_offered) hello_params.session_ticket = if (offer12) |*o| o.ticket() else "";
    var shares_buf: [supported_groups.len]hello.Share = undefined;
    // In TLS 1.2 only, no key_share is sent (RFC 8446 §4.2.8 is TLS 1.3's).
    const share_groups = if (options.max_version == .tls_1_3) key_share_groups else &.{};
    for (share_groups, 0..) |g, i| {
        key_share.ensure(g) catch return error.InsufficientEntropy; // only an all-zero seed fails
        shares_buf[i] = .{ .group = g, .key = key_share.publicKey(g) };
    }
    hello_params.shares = shares_buf[0..share_groups.len];
    // zig-libs tlsclient: with ECH these are the inner hello's parameters.
    if (ech_picked != null) hello_params.ech_ext = &ech.inner_ext;
    var hello_buf: [hello.max_len]u8 = undefined;
    var hello_msg: []const u8 = hello.write(&hello_buf, hello_params) catch return error.ClientHelloTooLarge;
    // RFC 8446 §4.2.11.2: the binder over the ClientHello truncated before
    // the binders list.
    if (offer) |*o| switch (o.hash) {
        inline else => |k| fillBinder(HashOf(k), hello_buf[0..hello_msg.len], &o.psk, &HashOf(k).init(.{})),
    };
    // zig-libs tlsclient: ECH -- the outer hello goes on the wire.
    if (ech_picked) |*pk| ech_outer_msg = try echOuter(&ech_outer_buf, hello_msg, &hello_params, pk, &ech_sealer, &ech_outer_random, true);
    try writeHelloRecord(output, .tls_1_0, if (ech_picked != null) ech_outer_msg else hello_msg);
    // zig-libs tlsclient: 0-RTT -- right behind the hello the compatibility
    // ChangeCipherSpec (RFC 8446 appendix D.4: then, and not again before the
    // second flight) and the data.
    if (early) |*y| {
        y.setSecret(&offer.?.psk, hello_msg);
        if (options.ssl_key_log) |key_log| logSecrets(key_log.writer, .{ .client_random = &client_hello_rand }, .{ .CLIENT_EARLY_TRAFFIC_SECRET = y.trafficSecret() });
        try output.writeAll(&client_change_cipher_spec_msg);
        try y.write(output, .application_data, early_octets);
    }
    try output.flush();
    // The name the certificate is checked against: the public name once ECH
    // is declined (RFC 9849 §6.1.6).
    var cert_host: []const u8 = host;
    // zig-libs tlsclient: client authentication -- RSA-PSS salts and the
    // `rsa` module's blinding come from a CSPRNG keyed from the secret part
    // of the entropy; TLS 1.2's CertificateVerify needs the messages' hashes.
    const auth_configured = options.client_auth != null or options.client_auth_select != null;
    var auth_csprng = std.Random.DefaultCsprng.init(crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(sha2.Sha256)).extract("zig-libs tlsclient client auth", options.entropy[64..240]));
    defer crypto.secureZero(u8, mem.asBytes(&auth_csprng));
    var cv12: ?Cv12Hashes = if (auth_configured and offer_12) .{} else null;
    if (cv12) |*h| h.update(hello_msg);
    // zig-libs tlsclient: HelloRetryRequest state (RFC 8446 §4.1.4).
    var hrr_seen = false;
    var hrr_suite: tls.CipherSuite = undefined;
    var hrr_group: ?tls.NamedGroup = null;
    var cookie_buf: [hello.max_cookie_len]u8 = undefined;
    // zig-libs tlsclient: client authentication -- the server's
    // CertificateRequest, when one came.
    var cert_request: ?CertRequest = null;
    // zig-libs tlsclient: the client-authentication buffers, once for every
    // suite and both versions (TLS 1.2 and 1.3 never meet in one handshake).
    // Declared inside the per-suite `inline else` arms they were one copy per
    // suite in this frame: with ML-DSA's sizes (2026-12-03) that was +205 KiB,
    // past the dead-stack burn (ReleaseFast stack probe).
    var auth_buf: [max_client_auth_len]u8 = undefined;
    var cv12_buf: [8 + max_signature_len]u8 = undefined;
    var sig12_buf: [max_signature_len]u8 = undefined;

    // zig-libs tlsclient: defined until the ServerHello sets it (std left it
    // undefined and compared it in several message handlers before then; a
    // version no ServerHello can negotiate here keeps those checks honest).
    var tls_version: tls.ProtocolVersion = .tls_1_0;
    var chain: Certificate.Chain = if (Certificate.Chain != void) .empty;
    defer if (Certificate.Chain != void) chain.deinit();
    // Flip back and forth between the two cleartext buffers in order to keep
    // the certificates in memory (`server_cert.chain`) until `init` returns.
    var cert_buf_index: usize = 0;
    var write_seq: u64 = 0;
    var read_seq: u64 = 0;
    const CipherState = enum {
        /// No cipher is in use
        cleartext,
        /// Handshake cipher is in use
        handshake,
        /// Application cipher is in use
        application,
    };
    var pending_cipher_state: CipherState = .cleartext;
    var cipher_state = pending_cipher_state;
    const HandshakeState = enum {
        /// In this state we expect only a server hello message.
        hello,
        /// In this state we expect only an encrypted_extensions message.
        encrypted_extensions,
        /// In this state we expect certificate handshake messages.
        certificate,
        /// In this state we expect certificate or certificate_verify messages.
        /// certificate messages are ignored since the trust chain is already
        /// established.
        trust_chain_established,
        /// In this state, we expect only the server_hello_done handshake message.
        server_hello_done,
        /// In this state, we expect only the finished handshake message.
        finished,
    };
    var handshake_state: HandshakeState = .hello;
    // zig-libs tlsclient: ALPN -- the server's choice, one of ours.
    var alpn_selected: ?[]const u8 = null;
    var handshake_cipher: cipher.HandshakeCipher = undefined;
    // zig-libs tlsclient: the leaf's key, the chain and the leaf's expiry
    // (resumption keeps the last two); the slices stay valid until `init`
    // returns (the record buffers flip only per Certificate).
    var server_cert: ServerCertificate = .{};
    var tls12_negotiated_group: ?tls.NamedGroup = null;
    // zig-libs tlsclient: session view.
    var negotiated_group: ?tls.NamedGroup = null;
    var negotiated_suite: tls.CipherSuite = undefined;
    // zig-libs tlsclient: TLS 1.2 ServerHello answers (RFC 6066, 7627).
    var ocsp_promised = false;
    var ems_negotiated = false;
    var tls12_master: [48]u8 = undefined;
    defer crypto.secureZero(u8, &tls12_master);
    var exporter: Exporter = .none;
    var session_entry: ?*ClientSession = null;
    var session_generation: u64 = 0;
    // zig-libs tlsclient: resumption state.
    var psk_accepted = false;
    // zig-libs tlsclient: TLS 1.2 resumption state (RFC 5077): the server
    // answered with a SessionTicket extension; the session was resumed
    // (abbreviated handshake); its NewSessionTicket, copied out of the record
    // buffer; the entry made at Certificate time for the new session.
    var server_ticket_ext = false;
    var resumed12 = false;
    var ticket12_seen = false;
    var ticket12_buf: [session.max_ticket_len]u8 = undefined;
    var ticket12_len: usize = 0;
    var ticket12_hint: u32 = 0;
    var ticket12_stored = false;
    var ticket12_withdrawn = false;
    var ticket12_toolong = false;
    var entry12: ?*ClientSession = null;
    var entry12_gen: u64 = 0;
    const now_sec = options.realtime_now.toSeconds();

    var cleartext_fragment_start: usize = 0;
    var cleartext_fragment_end: usize = 0;
    var cleartext_bufs: [2]CleartextBuf = undefined;
    // zig-libs tlsclient: a handshake message split across records is joined
    // in `cleartext_bufs[frag_buf][cleartext_fragment_start..end]` (std lost
    // a cleartext first fragment, and read a protected one from the wrong
    // buffer once the Certificate had flipped them). `frag_cipher`: the
    // cipher state of the records it came in; a message may not span a key
    // change (RFC 8446 §5.1).
    var frag_buf: usize = 0;
    var frag_cipher: CipherState = .cleartext;
    // A Certificate or CertificateRequest too long for that, put together
    // in `options.handshake_buffer` instead: `long_len` of `long_total`
    // octets are there (0: none under way).
    var long_len: usize = 0;
    var long_total: usize = 0;
    // zig-libs tlsclient: consecutive records that neither carry handshake
    // bytes nor change the cipher state (a TLS 1.3 CCS, an empty record).
    var useless_records: usize = 0;
    fragment: while (true) {
        const fragment_end_before = cleartext_fragment_end;
        const record_cipher = cipher_state;
        // Ensure the input buffer pointer is stable in this scope.
        input.rebase(tls.max_ciphertext_record_len) catch |err| switch (err) {
            error.EndOfStream => {}, // We have assurance the remainder of stream can be buffered.
            error.ReadFailed => |e| return e,
        };
        const record_header = input.peek(tls.record_header_len) catch |err| switch (err) {
            error.EndOfStream => return error.TlsConnectionTruncated,
            error.ReadFailed => |e| return e,
        };
        const record_ct = input.takeEnumNonexhaustive(tls.ContentType, .big) catch unreachable; // already peeked
        input.toss(2); // legacy_version
        const record_len = input.takeInt(u16, .big) catch unreachable; // already peeked
        if (record_len > tls.max_ciphertext_len) return error.TlsRecordOverflow;
        const record_buffer = input.take(record_len) catch |err| switch (err) {
            error.EndOfStream => return error.TlsConnectionTruncated,
            error.ReadFailed => return error.ReadFailed,
        };
        var record_decoder: tls.Decoder = .fromTheirSlice(record_buffer);
        // zig-libs tlsclient: a partial handshake message waits for the rest
        // in the next record: of the same content type and cipher state
        // (RFC 8446 §5.1: no interleaving, no spanning a key change). A
        // Certificate flipped the buffers meanwhile: move it over.
        if (cleartext_fragment_end > cleartext_fragment_start or long_len != 0) {
            const continues = cipher_state == frag_cipher and switch (cipher_state) {
                .cleartext => record_ct == .handshake,
                .handshake => record_ct == .application_data,
                .application => record_ct == .handshake,
            };
            if (!continues) return error.TlsUnexpectedMessage;
        }
        {
            const cur = cert_buf_index % 2;
            if (frag_buf != cur) {
                const n = cleartext_fragment_end - cleartext_fragment_start;
                @memcpy(cleartext_bufs[cur][0..n], cleartext_bufs[frag_buf][cleartext_fragment_start..cleartext_fragment_end]);
                cleartext_fragment_start = 0;
                cleartext_fragment_end = n;
                frag_buf = cur;
            }
        }
        var ctd, const ct = content: switch (cipher_state) {
            .cleartext => {
                if (record_len > max_plaintext_len) return error.TlsRecordOverflow;
                if (cleartext_fragment_end == 0) break :content .{ record_decoder, record_ct };
                // zig-libs tlsclient: the rest of a split message.
                const cleartext_buf = &cleartext_bufs[frag_buf];
                if (record_len > cleartext_buf.len - cleartext_fragment_end) return error.TlsRecordOverflow;
                @memcpy(cleartext_buf[cleartext_fragment_end..][0..record_len], record_buffer);
                cleartext_fragment_end += record_len;
                break :content .{ joined(cleartext_buf[0..cleartext_fragment_end], cleartext_fragment_start), record_ct };
            },
            .handshake => {
                assert(tls_version == .tls_1_3);
                // zig-libs tlsclient: the middlebox-compatibility CCS stays
                // cleartext (RFC 8446 §5, D.4) and is ignored below.
                if (record_ct == .change_cipher_spec) break :content .{ record_decoder, record_ct };
                if (record_ct != .application_data) return error.TlsUnexpectedMessage;
                try record_decoder.ensure(record_len);
                const cleartext_buf = &cleartext_bufs[cert_buf_index % 2];
                const record_start = cleartext_fragment_end;
                switch (handshake_cipher) {
                    inline else => |*p| {
                        const pv = &p.version.tls_1_3;
                        const P = @TypeOf(p.*).A;
                        if (record_len < P.AEAD.tag_length) return error.TlsRecordOverflow;
                        const ciphertext = record_decoder.slice(record_len - P.AEAD.tag_length);
                        if (ciphertext.len > max_plaintext_len + 1) return error.TlsRecordOverflow;
                        const cleartext_fragment_buf = cleartext_buf[cleartext_fragment_end..];
                        if (ciphertext.len > cleartext_fragment_buf.len) return error.TlsRecordOverflow;
                        const cleartext = cleartext_fragment_buf[0..ciphertext.len];
                        const auth_tag = record_decoder.array(P.AEAD.tag_length).*;
                        const nonce = nonce: {
                            const V = @Vector(P.AEAD.nonce_length, u8);
                            const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                            const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(read_seq)));
                            break :nonce @as(V, pv.server_handshake_iv) ^ operand;
                        };
                        P.AEAD.decrypt(cleartext, ciphertext, auth_tag, record_header, nonce, pv.server_handshake_key) catch
                            return error.TlsBadRecordMac;
                        // TODO use scalar, non-slice version
                        const inner = mem.trimEnd(u8, cleartext, "\x00");
                        // zig-libs tlsclient: RFC 8446 §5.4 -- an all-zero
                        // plaintext has no content type; std underflowed
                        // `cleartext_fragment_end` below.
                        if (inner.len == 0) return error.TlsUnexpectedMessage;
                        cleartext_fragment_end += inner.len;
                    },
                }
                read_seq += 1;
                cleartext_fragment_end -= 1;
                const ct: tls.ContentType = @fromBackingInt(@intCast(cleartext_buf[cleartext_fragment_end]));
                // zig-libs tlsclient: an alert under the handshake key (a
                // server refusing after its ServerHello, RFC 8446 §6) is
                // `TlsAlert` with its description; std called it an
                // unexpected message. Only this record's octets: a partial
                // handshake message may precede them in the buffer.
                if (ct == .alert) {
                    const a = cleartext_buf[record_start..cleartext_fragment_end];
                    cleartext_fragment_end = record_start;
                    break :content .{ tls.Decoder.fromTheirSlice(@constCast(a)), ct };
                }
                if (ct != .handshake) return error.TlsUnexpectedMessage;
                break :content .{ joined(cleartext_buf[0..cleartext_fragment_end], cleartext_fragment_start), ct };
            },
            .application => {
                assert(tls_version == .tls_1_2);
                if (record_ct != .handshake) return error.TlsUnexpectedMessage;
                try record_decoder.ensure(record_len);
                const cleartext_buf = &cleartext_bufs[cert_buf_index % 2];
                switch (handshake_cipher) {
                    inline else => |*p| {
                        const pv = &p.version.tls_1_2;
                        const P = @TypeOf(p.*).A;
                        if (record_len < P.record_iv_length + P.mac_length) return error.TlsRecordOverflow;
                        const message_len: u16 = record_len - @as(u16, P.record_iv_length + P.mac_length);
                        if (message_len > max_plaintext_len) return error.TlsRecordOverflow;
                        const cleartext_fragment_buf = cleartext_buf[cleartext_fragment_end..];
                        if (message_len > cleartext_fragment_buf.len) return error.TlsRecordOverflow;
                        const cleartext = cleartext_fragment_buf[0..message_len];
                        const ad = mem.toBytes(big(read_seq)) ++
                            record_header[0 .. 1 + 2] ++
                            mem.toBytes(big(message_len));
                        const record_iv = record_decoder.array(P.record_iv_length).*;
                        const masked_read_seq = read_seq &
                            comptime std.math.shl(u64, std.math.maxInt(u64), 8 * P.record_iv_length);
                        const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                            const V = @Vector(P.AEAD.nonce_length, u8);
                            const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                            const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(masked_read_seq)));
                            break :nonce @as(V, pv.app_cipher.server_write_IV ++ record_iv) ^ operand;
                        };
                        const ciphertext = record_decoder.slice(message_len);
                        const auth_tag = record_decoder.array(P.mac_length);
                        P.AEAD.decrypt(cleartext, ciphertext, auth_tag.*, ad, nonce, pv.app_cipher.server_write_key) catch return error.TlsBadRecordMac;
                        cleartext_fragment_end += message_len;
                    },
                }
                read_seq += 1;
                break :content .{ joined(cleartext_buf[0..cleartext_fragment_end], cleartext_fragment_start), record_ct };
            },
        };
        // zig-libs tlsclient: handshake budget, as Go's `crypto/tls`
        // (conn.go: `maxUselessRecords` = 16, `retryReadRecord`): a server
        // trickling ChangeCipherSpecs or empty records gets 16 of them in a
        // row, then `TlsUnexpectedMessage` (Go: "too many ignored records",
        // alert unexpected_message). A record with handshake bytes resets the
        // count, as Go's does; a CCS that switches the cipher state (TLS 1.2)
        // is progress.
        {
            const new_len: usize = if (cipher_state == .cleartext or ct == .change_cipher_spec)
                record_len
            else
                cleartext_fragment_end -| fragment_end_before;
            if (ct == .handshake and new_len > 0) {
                useless_records = 0;
            } else if (new_len == 0 or (ct == .change_cipher_spec and pending_cipher_state == cipher_state)) {
                useless_records += 1;
                if (useless_records > max_useless_records) return error.TlsUnexpectedMessage;
            }
        }
        // The record's octets behind a message read from `handshake_buffer`.
        var rest: ?tls.Decoder = null;
        if (ct == .handshake and long_len != 0) {
            const take = @min(long_total - long_len, ctd.their_end - ctd.idx);
            @memcpy(options.handshake_buffer[long_len..][0..take], ctd.buf[ctd.idx..][0..take]);
            long_len += take;
            if (long_len < long_total) {
                cleartext_fragment_start = 0;
                cleartext_fragment_end = 0;
                continue :fragment;
            }
            if (ctd.idx + take < ctd.their_end) rest = joined(ctd.buf[0..ctd.their_end], ctd.idx + take);
            ctd = joined(options.handshake_buffer[0..long_total], 0);
            long_len = 0;
        }
        switch (ct) {
            .alert => {
                ctd.ensure(2) catch continue :fragment;
                if (options.alert) |a| a.* = .{
                    .level = ctd.decode(tls.Alert.Level),
                    .description = ctd.decode(tls.Alert.Description),
                };
                return error.TlsAlert;
            },
            .change_cipher_spec => {
                ctd.ensure(1) catch continue :fragment;
                if (ctd.decode(tls.ChangeCipherSpecType) != .change_cipher_spec) return error.TlsIllegalParameter;
                // zig-libs tlsclient: a server that announced a SessionTicket
                // must send its NewSessionTicket first (RFC 5077 §3.3; Go
                // reads it before the ChangeCipherSpec and fails otherwise).
                if (tls_version == .tls_1_2 and server_ticket_ext and !ticket12_seen and pending_cipher_state == .application)
                    return error.TlsUnexpectedMessage;
                cipher_state = pending_cipher_state;
            },
            .handshake => while (true) {
                const msg_at = ctd.idx;
                ctd.ensure(4) catch {
                    try keepPartial(&cleartext_bufs, cert_buf_index % 2, ctd.buf[msg_at..ctd.their_end], &cleartext_fragment_start, &cleartext_fragment_end, &frag_buf);
                    frag_cipher = record_cipher;
                    continue :fragment;
                };
                const handshake_type = ctd.decode(tls.HandshakeType);
                const handshake_len = ctd.decode(u24);
                var hsd = ctd.sub(handshake_len) catch {
                    const whole = 4 + @as(usize, handshake_len);
                    const lent = options.handshake_buffer;
                    if ((handshake_type == .certificate or handshake_type == .certificate_request) and
                        lent.len != 0 and (whole <= lent.len or whole > max_plaintext_len))
                    {
                        // Before an octet is copied.
                        if (whole > lent.len) return error.TlsRecordOverflow;
                        const partial = ctd.buf[msg_at..ctd.their_end];
                        @memcpy(lent[0..partial.len], partial);
                        long_len = partial.len;
                        long_total = whole;
                        frag_cipher = record_cipher;
                        cleartext_fragment_start = 0;
                        cleartext_fragment_end = 0;
                        continue :fragment;
                    }
                    try keepPartial(&cleartext_bufs, cert_buf_index % 2, ctd.buf[msg_at..ctd.their_end], &cleartext_fragment_start, &cleartext_fragment_end, &frag_buf);
                    frag_cipher = record_cipher;
                    continue :fragment;
                };
                const wrapped_handshake = ctd.buf[ctd.idx - handshake_len - 4 .. ctd.idx];
                // zig-libs tlsclient: TLS 1.2 handshake messages are cleartext
                // up to the server's Finished; TLS 1.3 never reads these hashes.
                if (cv12) |*h| if (cipher_state == .cleartext) h.update(wrapped_handshake);
                switch (handshake_type) {
                    .server_hello => {
                        if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                        if (handshake_state != .hello) return error.TlsUnexpectedMessage;
                        try hsd.ensure(2 + 32 + 1);
                        const legacy_version = hsd.decode(u16);
                        @memcpy(&server_hello_rand, hsd.array(32));
                        // zig-libs tlsclient: a HelloRetryRequest (RFC 8446
                        // §4.1.4) is answered with a second ClientHello; std
                        // aborted on any.
                        const is_hrr = mem.eql(u8, &server_hello_rand, &tls.hello_retry_request_sequence);
                        if (is_hrr and hrr_seen) return error.TlsUnexpectedMessage; // a second HRR
                        const legacy_session_id_echo_len = hsd.decode(u8);
                        // zig-libs tlsclient: widened -- std summed in u8, so an echo length of
                        // 253..255 overflowed (a remote panic in safe modes, a short check
                        // in ReleaseFast). Found by TLSCLIENT_FUZZ, 2026-10-13.
                        try hsd.ensure(@as(usize, legacy_session_id_echo_len) + 2 + 1);
                        const legacy_session_id_echo = hsd.slice(legacy_session_id_echo_len);
                        const cipher_suite_tag = hsd.decode(tls.CipherSuite);
                        if (hsd.decode(u8) != 0) return error.TlsIllegalParameter; // legacy_compression_method
                        var supported_version: ?u16 = null;
                        // zig-libs tlsclient: ALPN.
                        var alpn_seen = false;
                        // zig-libs tlsclient: HRR fields, and the ServerHello's group.
                        var hrr_selected: ?tls.NamedGroup = null;
                        var hrr_cookie: ?[]const u8 = null;
                        var sh_group: ?tls.NamedGroup = null;
                        var tls12_only_ext = false;
                        // zig-libs tlsclient: ECH -- the HelloRetryRequest's confirmation.
                        var sh_ech: ?[]const u8 = null;
                        if (!hsd.eof()) {
                            try hsd.ensure(2);
                            const extensions_size = hsd.decode(u16);
                            var all_extd = try hsd.sub(extensions_size);
                            while (!all_extd.eof()) {
                                try all_extd.ensure(2 + 2);
                                const et = all_extd.decode(tls.ExtensionType);
                                const ext_size = all_extd.decode(u16);
                                var extd = try all_extd.sub(ext_size);
                                // Extensions only a TLS 1.2 ServerHello may carry; refused
                                // below once the version is 1.3 (as Go 1.26's
                                // checkServerHelloOrHRR: "a ServerHello extension
                                // forbidden in TLS 1.3"), whether or not we asked for them.
                                const etv = @backingInt(et);
                                if (et == .application_layer_protocol_negotiation or et == .status_request or
                                    et == .signed_certificate_timestamp or etv == hello.ext_extended_master_secret or
                                    etv == hello.ext_session_ticket or etv == hello.ext_renegotiation_info)
                                    tls12_only_ext = true;
                                switch (et) {
                                    .supported_versions => {
                                        if (supported_version) |_| return error.TlsIllegalParameter;
                                        try extd.ensure(2);
                                        supported_version = extd.decode(u16);
                                    },
                                    .key_share => if (is_hrr) {
                                        // HRR: only the selected group.
                                        if (hrr_selected != null) return error.TlsIllegalParameter;
                                        try extd.ensure(2);
                                        hrr_selected = extd.decode(tls.NamedGroup);
                                    } else {
                                        if (key_share.getSharedSecret()) |_| return error.TlsIllegalParameter;
                                        try extd.ensure(4);
                                        const named_group = extd.decode(tls.NamedGroup);
                                        const key_size = extd.decode(u16);
                                        try extd.ensure(key_size);
                                        // After an HRR the server must use the group it asked for.
                                        if (hrr_group) |g| if (g != named_group) return error.TlsIllegalParameter;
                                        // zig-libs tlsclient: otherwise one we sent a share for
                                        // (RFC 8446 §4.2.8) -- the X25519 key pair also exists for
                                        // the hybrid share, so `exchange` alone accepted an
                                        // unoffered X25519 (review F4, 2026-10-26).
                                        if (hrr_group == null and mem.findScalar(tls.NamedGroup, share_groups, named_group) == null)
                                            return error.TlsIllegalParameter;
                                        try key_share.exchange(named_group, extd.slice(key_size));
                                        sh_group = named_group;
                                    },
                                    .pre_shared_key => if (!is_hrr) {
                                        // RFC 8446 §4.2.11: the one identity we offered.
                                        if (offer == null or psk_accepted) return error.TlsIllegalParameter;
                                        try extd.ensure(2);
                                        if (extd.decode(u16) != 0) return error.TlsIllegalParameter;
                                        psk_accepted = true;
                                    } else return error.TlsIllegalParameter,
                                    .cookie => if (is_hrr) {
                                        if (hrr_cookie != null) return error.TlsIllegalParameter;
                                        try extd.ensure(2);
                                        const len = extd.decode(u16);
                                        if (len == 0 or len > hello.max_cookie_len) return error.TlsIllegalParameter;
                                        try extd.ensure(len);
                                        hrr_cookie = extd.slice(len);
                                    } else return error.TlsIllegalParameter,
                                    // zig-libs tlsclient: ALPN (TLS 1.2 answers in ServerHello).
                                    .application_layer_protocol_negotiation => if (options.alpn_protocols.len != 0) {
                                        if (is_hrr) return error.TlsIllegalParameter;
                                        if (alpn_seen) return error.TlsIllegalParameter;
                                        alpn_seen = true;
                                        alpn_selected = try alpnSelected(options.alpn_protocols, extd.rest());
                                    },
                                    // zig-libs tlsclient: TLS 1.2 answers to what we asked for
                                    // (a TLS 1.3 server sends these elsewhere; ignored here).
                                    .status_request => if (!is_hrr and options.request_ocsp) {
                                        if (ext_size != 0) return error.TlsDecodeError;
                                        ocsp_promised = true;
                                    },
                                    .signed_certificate_timestamp => if (!is_hrr and options.request_scts) {
                                        if (info) |ci| try keepScts(ci, extd.rest());
                                    },
                                    else => switch (@backingInt(et)) {
                                        hello.ext_extended_master_secret => if (!is_hrr and options.extended_master_secret) {
                                            if (ext_size != 0) return error.TlsDecodeError;
                                            ems_negotiated = true;
                                        },
                                        // RFC 5077 §3.2: the server will send a NewSessionTicket.
                                        hello.ext_session_ticket => if (!is_hrr) {
                                            server_ticket_ext = true;
                                        },
                                        // RFC 5746 §3.4: on an initial handshake it must be empty.
                                        hello.ext_renegotiation_info => if (!is_hrr and options.renegotiation_info) {
                                            if (ext_size != 1 or extd.rest()[0] != 0) return error.TlsIllegalParameter;
                                        },
                                        ech.ext_encrypted_client_hello => if (ech_picked != null) {
                                            if (sh_ech != null) return error.TlsIllegalParameter;
                                            sh_ech = extd.rest();
                                        },
                                        else => {},
                                    },
                                }
                            }
                        }

                        // zig-libs tlsclient: TLS 1.3 is chosen by supported_versions
                        // alone, beside legacy_version 0x0303; an older version by
                        // legacy_version, and then neither it nor a key_share may be
                        // there (RFC 8446 §4.1.3, §4.2.1). std took whichever came.
                        if (supported_version) |v| {
                            if (v != @backingInt(tls.ProtocolVersion.tls_1_3) or legacy_version != @backingInt(tls.ProtocolVersion.tls_1_2))
                                return error.TlsIllegalParameter;
                        } else if (legacy_version == @backingInt(tls.ProtocolVersion.tls_1_3) or key_share.getSharedSecret() != null)
                            return error.TlsIllegalParameter;
                        tls_version = @fromBackingInt(@intCast(supported_version orelse legacy_version));
                        // zig-libs tlsclient: the version must be one we offered.
                        if (!versionOffered(versions, tls_version)) return error.TlsIllegalParameter;
                        switch (tls_version) {
                            .tls_1_3 => if (!mem.eql(u8, legacy_session_id_echo, &legacy_session_id) or tls12_only_ext) return error.TlsIllegalParameter,
                            // RFC 8446 §4.1.3: a client that offered TLS 1.3
                            // refuses either downgrade sentinel; one that did
                            // not (max_version 1.2) only the TLS 1.1 one.
                            .tls_1_2 => if (mem.eql(u8, server_hello_rand[24..31], "DOWNGRD") and
                                (server_hello_rand[31] == 0x00 or
                                    (server_hello_rand[31] == 0x01 and options.max_version == .tls_1_3))) return error.TlsIllegalParameter,
                            else => return error.TlsIllegalParameter,
                        }

                        if (psk_accepted and (tls_version != .tls_1_3 or hashKindOf(cipher_suite_tag) != offer.?.hash)) return error.TlsIllegalParameter;
                        if (is_hrr) {
                            // zig-libs tlsclient: RFC 8446 §4.1.4.
                            if (tls_version != .tls_1_3) return error.TlsIllegalParameter;
                            switch (cipher_suite_tag) {
                                .AES_128_GCM_SHA256, .AES_256_GCM_SHA384, .CHACHA20_POLY1305_SHA256, .AEGIS_256_SHA512, .AEGIS_128L_SHA256 => {},
                                else => return error.TlsIllegalParameter,
                            }
                            if (hrr_selected) |g| {
                                // A group we offered, holding no share yet.
                                if (mem.findScalar(tls.NamedGroup, options.groups, g) == null) return error.TlsIllegalParameter;
                                for (hello_params.shares) |sh| if (sh.group == g) return error.TlsIllegalParameter;
                            } else if (hrr_cookie == null) return error.TlsIllegalParameter; // "would not result in any change"
                            try initHandshakeCipher(&handshake_cipher, cipher_suite_tag);
                            // zig-libs tlsclient: ECH (RFC 9849 §6.1.5) -- the
                            // HelloRetryRequest confirms acceptance in its
                            // extension; without one, ECH is declined.
                            if (ech_picked != null) {
                                if (sh_ech) |conf| {
                                    if (conf.len != 8) return error.TlsDecodeError;
                                    ech_accepted = switch (handshake_cipher) {
                                        inline else => |*p| echHrrConfirmed(@TypeOf(p.*).A, p.transcript_hash, hello_msg, wrapped_handshake, conf, &client_hello_rand),
                                    };
                                }
                                if (!ech_accepted) {
                                    ech_rejected = true;
                                    hello_msg = ech_outer_msg;
                                }
                            }
                            switch (handshake_cipher) {
                                inline else => |*p| {
                                    // Transcript: message_hash(Hash(ClientHello1)), HRR
                                    // (RFC 8446 §4.4.1, `tls13.transcript`).
                                    const H = @TypeOf(p.transcript_hash);
                                    var h1: [H.digest_length]u8 = undefined;
                                    H.hash(hello_msg, &h1, .{});
                                    var t: tls13.transcript.Transcript(H) = .{};
                                    t.resetToMessageHash(h1);
                                    p.transcript_hash = t.hasher;
                                    p.transcript_hash.update(wrapped_handshake);
                                },
                            }
                            if (hrr_selected) |g| {
                                key_share.ensure(g) catch return error.InsufficientEntropy;
                                shares_buf[0] = .{ .group = g, .key = key_share.publicKey(g) };
                                hello_params.shares = shares_buf[0..1];
                                hrr_group = g;
                            }
                            if (hrr_cookie) |c| {
                                @memcpy(cookie_buf[0..c.len], c);
                                hello_params.cookie = cookie_buf[0..c.len];
                            }
                            // A PSK whose hash is not the HRR suite's is dropped
                            // (RFC 8446 §4.1.4); one that fits is re-bound.
                            if (offer) |*o| if (hashKindOf(cipher_suite_tag) != o.hash) {
                                crypto.secureZero(u8, &o.psk);
                                offer = null;
                                hello_params.psk = null;
                            };
                            // zig-libs tlsclient: a HelloRetryRequest refuses the early
                            // data, and the second hello does not offer it
                            // (RFC 8446 §4.1.2, §4.2.10).
                            if (early) |*y| y.accepted = false;
                            hello_params.early_data = false;
                            hello_msg = hello.write(&hello_buf, hello_params) catch return error.ClientHelloTooLarge;
                            if (offer) |*o| switch (handshake_cipher) {
                                inline else => |*p| fillBinder(@TypeOf(p.transcript_hash), hello_buf[0..hello_msg.len], &o.psk, &p.transcript_hash),
                            };
                            // zig-libs tlsclient: ECH -- the second outer hello,
                            // sealed under the same context with an empty enc
                            // (§6.1.5); the transcript follows the hello chosen.
                            var wire_msg = hello_msg;
                            if (ech_picked) |*pk| {
                                ech_outer_msg = try echOuter(&ech_outer_buf, hello_msg, &hello_params, pk, &ech_sealer, &ech_outer_random, false);
                                wire_msg = ech_outer_msg;
                                if (!ech_accepted) hello_msg = ech_outer_msg;
                            }
                            switch (handshake_cipher) {
                                inline else => |*p| p.transcript_hash.update(hello_msg),
                            }
                            try writeHelloRecord(output, .tls_1_2, wire_msg);
                            try output.flush();
                            hrr_seen = true;
                            hrr_suite = cipher_suite_tag;
                        } else {
                            if (hrr_seen) {
                                // The ServerHello after an HRR keeps its suite and version.
                                if (tls_version != .tls_1_3 or cipher_suite_tag != hrr_suite) return error.TlsIllegalParameter;
                                // zig-libs tlsclient: ECH accepted at the HRR -- the
                                // ServerHello must confirm it too (RFC 9849 §6.1.5).
                                if (ech_accepted) {
                                    const ok = switch (handshake_cipher) {
                                        inline else => |*p| echShConfirmed(@TypeOf(p.*).A, p.transcript_hash, "", wrapped_handshake, &client_hello_rand),
                                    };
                                    if (!ok) return error.TlsIllegalParameter;
                                }
                            } else {
                                switch (cipher_suite_tag) {
                                    .AES_128_GCM_SHA256,
                                    .AES_256_GCM_SHA384,
                                    .CHACHA20_POLY1305_SHA256,
                                    .AEGIS_256_SHA512,
                                    .AEGIS_128L_SHA256,
                                    .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                    .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                    .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                                    .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                    .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                    .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                                    => {},
                                    else => return error.TlsIllegalParameter,
                                }
                                try initHandshakeCipher(&handshake_cipher, cipher_suite_tag);
                                // zig-libs tlsclient: ECH (RFC 9849 §6.1.4) -- the
                                // last 8 random octets confirm acceptance over the
                                // inner hello; otherwise the outer one is the
                                // transcript's.
                                if (ech_picked != null) {
                                    ech_accepted = switch (handshake_cipher) {
                                        inline else => |*p| echShConfirmed(@TypeOf(p.*).A, p.transcript_hash, hello_msg, wrapped_handshake, &client_hello_rand),
                                    };
                                    if (!ech_accepted) {
                                        ech_rejected = true;
                                        hello_msg = ech_outer_msg;
                                    }
                                }
                                switch (handshake_cipher) {
                                    inline else => |*p| p.transcript_hash.update(hello_msg),
                                }
                            }
                            if (ech_picked != null) {
                                // Accepted: no ECH extension in the ServerHello
                                // (Go: unsupported_extension). Declined: the outer
                                // hello carried no PSK, and the certificate is the
                                // public name's.
                                if (ech_accepted and sh_ech != null) return error.TlsIllegalParameter;
                                if (ech_rejected) {
                                    if (psk_accepted) return error.TlsIllegalParameter;
                                    cert_host = ech_picked.?.public_name;
                                }
                                if (info) |ci| ci.ech_accepted = ech_accepted;
                            }
                            switch (handshake_cipher) {
                                inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                            }
                            negotiated_group = sh_group;
                            negotiated_suite = cipher_suite_tag;
                            if (tls_version == .tls_1_3) {
                                ocsp_promised = false;
                                ems_negotiated = false;
                            }
                        }
                        if (!is_hrr) switch (tls_version) {
                            .tls_1_3 => {
                                switch (cipher_suite_tag) {
                                    inline .AES_128_GCM_SHA256,
                                    .AES_256_GCM_SHA384,
                                    .CHACHA20_POLY1305_SHA256,
                                    .AEGIS_256_SHA512,
                                    .AEGIS_128L_SHA256,
                                    => |tag| {
                                        const sk = key_share.getSharedSecret() orelse return error.TlsIllegalParameter;
                                        const p = &@field(handshake_cipher, @tagName(tag.with()));
                                        const P = @TypeOf(p.*).A;
                                        const hello_hash = p.transcript_hash.peek();
                                        const L = P.Hash.digest_length;
                                        const empty_hash = tls.emptyHash(P.Hash);
                                        p.version = .{ .tls_1_3 = undefined };
                                        const pv = &p.version.tls_1_3;
                                        // RFC 8446 §7.1 through the shared schedule
                                        // (`tls13.keyschedule`). zig-libs tlsclient: a
                                        // resumption PSK keys the early secret.
                                        if (L <= 48 and !psk_accepted) {
                                            // No PSK: the "derived" salt is a constant
                                            // of the hash (SHA-256 / SHA-384 only; `L` is
                                            // comptime, so SHA-512 never instantiates it).
                                            KS.deriveHandshakeSecretNoPsk(P.Hkdf, &pv.handshake_secret, sk);
                                        } else {
                                            const zeroes = @as([L]u8, @splat(0));
                                            var early_secret: [L]u8 = undefined;
                                            defer crypto.secureZero(u8, &early_secret);
                                            KS.earlySecret(P.Hkdf, &early_secret, if (psk_accepted) offer.?.psk[0..L] else &zeroes);
                                            KS.deriveHandshakeSecret(P.Hkdf, &pv.handshake_secret, &early_secret, &empty_hash, sk);
                                        }
                                        KS.deriveMasterSecret(P.Hkdf, &pv.master_secret, &pv.handshake_secret, &empty_hash);
                                        var client_secret: [L]u8 = undefined;
                                        defer crypto.secureZero(u8, &client_secret);
                                        var server_secret: [L]u8 = undefined;
                                        defer crypto.secureZero(u8, &server_secret);
                                        KS.deriveHandshakeTrafficSecrets(P.Hkdf, &client_secret, &server_secret, &pv.handshake_secret, &hello_hash);
                                        if (options.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                                            .client_random = if (ech_rejected) &ech_outer_random else &client_hello_rand,
                                        }, .{
                                            .SERVER_HANDSHAKE_TRAFFIC_SECRET = &server_secret,
                                            .CLIENT_HANDSHAKE_TRAFFIC_SECRET = &client_secret,
                                        });
                                        KS.deriveFinishedKey(P.Hkdf, P.Hmac.key_length, &pv.client_finished_key, &client_secret);
                                        KS.deriveFinishedKey(P.Hkdf, P.Hmac.key_length, &pv.server_finished_key, &server_secret);
                                        KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &pv.client_handshake_key, &pv.client_handshake_iv, &client_secret);
                                        KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &pv.server_handshake_key, &pv.server_handshake_iv, &server_secret);
                                    },
                                    else => return error.TlsIllegalParameter,
                                }
                                pending_cipher_state = .handshake;
                                // zig-libs tlsclient: TLS 1.3 encrypts from the
                                // record after ServerHello whether or not a
                                // ChangeCipherSpec came (RFC 8446 §5: CCS is
                                // ignored). std waited for one, and after an HRR
                                // the server's only CCS precedes this ServerHello.
                                cipher_state = .handshake;
                                handshake_state = .encrypted_extensions;
                            },
                            .tls_1_2 => {
                                // zig-libs tlsclient: a server of TLS 1.2 cannot read
                                // past the early data behind the hello; the
                                // connection fails (RFC 8446 appendix D.3). The next
                                // one sends none with this ticket.
                                if (early != null) return error.TlsIllegalParameter;
                                // zig-libs tlsclient: Go's checks (handshake_client.go):
                                // the server echoes the session_id only to resume a
                                // session we offered -- our random id was never
                                // anyone's (RFC 5077 §3.4) -- and a ticket it was
                                // not asked for is refused.
                                const echoed = mem.eql(u8, legacy_session_id_echo, &legacy_session_id);
                                if (echoed and offer12 == null) return error.TlsIllegalParameter;
                                if (server_ticket_ext and !ticket_offered) return error.TlsIllegalParameter;
                                if (echoed) {
                                    // Abbreviated handshake (RFC 5246 §7.3): the cached
                                    // master secret keys the connection; same suite and
                                    // the same extended-master-secret answer as the
                                    // session's (RFC 7627 §5.3) or the server is wrong.
                                    const o = &offer12.?;
                                    if (@backingInt(cipher_suite_tag) != o.suite) return error.TlsIllegalParameter;
                                    if (o.ems != ems_negotiated) return error.TlsIllegalParameter;
                                    tls12_master = o.master;
                                    if (o.group != 0) negotiated_group = @as(tls.NamedGroup, @fromBackingInt(o.group));
                                    switch (handshake_cipher) {
                                        inline else => |*p| {
                                            const P = @TypeOf(p.*).A;
                                            var key_block = hmacExpandLabel(
                                                P.Hmac,
                                                &o.master,
                                                &.{ "key expansion", &server_hello_rand, &client_hello_rand },
                                                @sizeOf(P.Tls_1_2),
                                            );
                                            defer crypto.secureZero(u8, &key_block);
                                            p.version = .{ .tls_1_2 = .{
                                                .expected_server_verify_data = hmacExpandLabel(
                                                    P.Hmac,
                                                    &o.master,
                                                    &.{ "server finished", &p.transcript_hash.peek() },
                                                    P.verify_data_length,
                                                ),
                                                .app_cipher = mem.bytesToValue(P.Tls_1_2, &key_block),
                                            } };
                                            if (ems_negotiated) exporter = .{ .tls12 = .{
                                                .hash = hashKind(P.Hmac.mac_length),
                                                .master = o.master,
                                                .randoms = client_hello_rand ++ server_hello_rand,
                                            } };
                                        },
                                    }
                                    resumed12 = true;
                                    pending_cipher_state = .application;
                                    handshake_state = .finished;
                                } else switch (cipher_suite_tag) {
                                    .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                    .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
                                    .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
                                    .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                                    .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                                    .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                                    => handshake_state = .certificate,
                                    else => return error.TlsIllegalParameter,
                                }
                            },
                            else => return error.TlsIllegalParameter,
                        };
                    },
                    .encrypted_extensions => {
                        if (tls_version != .tls_1_3) return error.TlsUnexpectedMessage;
                        if (cipher_state != .handshake) return error.TlsUnexpectedMessage;
                        if (handshake_state != .encrypted_extensions) return error.TlsUnexpectedMessage;
                        switch (handshake_cipher) {
                            inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                        }
                        try hsd.ensure(2);
                        const total_ext_size = hsd.decode(u16);
                        var all_extd = try hsd.sub(total_ext_size);
                        // zig-libs tlsclient: ECH (RFC 9849 §6.1.6) -- retry
                        // configs come only with a declined offer.
                        if (ech_picked != null) if (try encryptedExtensionsEch(all_extd)) |retry| {
                            if (ech_accepted) return error.TlsIllegalParameter;
                            if (info) |ci| ci.ech_retry_configs = try ci.keep(retry);
                        };
                        const early_taken = try early_mod.answered(all_extd);
                        // zig-libs tlsclient: ALPN (TLS 1.3 answers in
                        // EncryptedExtensions); std's loop read nothing.
                        if (try encryptedExtensionsAlpn(&all_extd, options.alpn_protocols)) |sel| {
                            if (alpn_selected != null) return error.TlsIllegalParameter;
                            alpn_selected = sel;
                        }
                        // zig-libs tlsclient: the answer to the early data; one to
                        // a hello that offered none is no answer.
                        if (early) |*y| {
                            try y.settle(early_taken, psk_accepted, negotiated_suite, alpn_selected);
                        } else if (early_taken) return error.TlsUnsupportedExtension;
                        handshake_state = .certificate;
                        // zig-libs tlsclient: a resumed handshake authenticates
                        // by the PSK -- no Certificate, CertificateVerify or
                        // CertificateRequest follow (RFC 8446 §2.2). The view
                        // shows the chain kept with the ticket; the hook runs.
                        if (psk_accepted) {
                            handshake_state = .finished;
                            if (info) |ci| {
                                try ci.takeHeld();
                                fillInfo(ci, tls_version, negotiated_suite, negotiated_group, alpn_selected, hrr_seen, false);
                                ci.did_resume = true;
                                if (options.verify_connection) |vc| vc.verify(vc.context, ci) catch return error.TlsConnectionRejected;
                            }
                        }
                    },
                    .certificate => cert: {
                        if (cipher_state == .application) return error.TlsUnexpectedMessage;
                        switch (handshake_state) {
                            .certificate => {},
                            .trust_chain_established => break :cert,
                            else => return error.TlsUnexpectedMessage,
                        }
                        switch (handshake_cipher) {
                            inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                        }

                        const certs = try acceptServerCertificate(&server_cert, &options, tls_version, &hsd, cert_host, ech_rejected, now_sec, .here);
                        handshake_state = .trust_chain_established;

                        // zig-libs tlsclient: a server that will issue a TLS 1.2
                        // ticket (it announced the extension): the entry for it
                        // is made now, while the certificates' bytes still exist
                        // (the plaintext records they sit in are overwritten by
                        // the next reads); it becomes usable at the end of the
                        // handshake, once the ticket is in.
                        if (tls_version == .tls_1_2 and server_ticket_ext and ticket_offered) {
                            const cache = options.session_cache.?;
                            cache.acquire();
                            defer cache.release();
                            if (cache.reserve(host)) |e| {
                                e.wipe();
                                e.leaf_not_after_s = server_cert.not_after;
                                e.verification = verificationOf(options.ca);
                                _ = e.setVerifiedChain(server_cert.certificates(), &server_cert.path);
                                entry12 = e;
                                entry12_gen = e.generation;
                                track.* = e.generation;
                            }
                        }

                        if (Certificate.Chain != void) {
                            var certs_decoder = certs;
                            while (!certs_decoder.eof()) {
                                try certs_decoder.ensure(3);
                                const cert_size = certs_decoder.decode(u24);
                                const certd = try certs_decoder.sub(cert_size);
                                chain.addCert(certd.rest()) catch |err| switch (err) {
                                    error.Unexpected => return error.TlsCertificateNotVerified,
                                };
                                if (tls_version == .tls_1_3) {
                                    try certs_decoder.ensure(2);
                                    const total_ext_size = certs_decoder.decode(u16);
                                    const all_extd = try certs_decoder.sub(total_ext_size);
                                    _ = all_extd;
                                }
                            }
                        }

                        cert_buf_index += 1;
                    },
                    // zig-libs tlsclient: client authentication. Without a
                    // credential the answer is an empty Certificate (`choose`
                    // picks none), as Go's client sends -- std (and this
                    // client until 2026-10-26) failed the handshake with
                    // TlsUnexpectedMessage, so a server that only REQUESTS a
                    // certificate was unreachable (`tools/interop.zig`).
                    .certificate_request => {
                        if (cert_request != null) return error.TlsUnexpectedMessage;
                        switch (tls_version) {
                            .tls_1_3 => if (cipher_state != .handshake or handshake_state != .certificate) return error.TlsUnexpectedMessage,
                            // TLS 1.2: after ServerKeyExchange, before ServerHelloDone.
                            .tls_1_2 => if (cipher_state != .cleartext or handshake_state != .server_hello_done) return error.TlsUnexpectedMessage,
                            else => return error.TlsUnexpectedMessage, // before any ServerHello
                        }
                        switch (handshake_cipher) {
                            inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                        }
                        var cas: [CertRequest.max_cas][]const u8 = undefined;
                        var cas_len: usize = 0;
                        var req = if (tls_version == .tls_1_3)
                            try parseCertRequest(&hsd, &cas, &cas_len)
                        else
                            try parseCertRequest12(&hsd, &cas, &cas_len);
                        req.choose(&options, tls_version, cas[0..cas_len]);
                        // zig-libs tlsclient: ECH declined -- an empty
                        // Certificate (RFC 9849 §6.1.6, Go).
                        if (ech_rejected) {
                            req.auth = null;
                            req.scheme_ok = false;
                        }
                        cert_request = req;
                    },
                    // zig-libs tlsclient: TLS 1.2 stapled OCSP (RFC 6066 §8),
                    // only after the server promised it in ServerHello.
                    @as(tls.HandshakeType, @fromBackingInt(@intCast(hello.hs_certificate_status))) => {
                        if (tls_version != .tls_1_2 or !ocsp_promised) return error.TlsUnexpectedMessage;
                        if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                        if (handshake_state != .trust_chain_established) return error.TlsUnexpectedMessage;
                        switch (handshake_cipher) {
                            inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                        }
                        const ocsp = try parseCertificateStatus(hsd.rest());
                        if (info) |ci| ci.ocsp_response = try ci.keep(ocsp);
                        ocsp_promised = false; // once
                    },
                    .server_key_exchange => {
                        if (tls_version != .tls_1_2) return error.TlsUnexpectedMessage;
                        if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                        switch (handshake_state) {
                            .trust_chain_established => {},
                            .certificate => try tryDownloadRootCert(&chain, &options),
                            else => return error.TlsUnexpectedMessage,
                        }

                        switch (handshake_cipher) {
                            inline else => |*p| p.transcript_hash.update(wrapped_handshake),
                        }
                        try hsd.ensure(1 + 2 + 1);
                        const curve_type = hsd.decode(u8);
                        if (curve_type != 0x03) return error.TlsIllegalParameter; // named_curve
                        const named_group = hsd.decode(tls.NamedGroup);
                        tls12_negotiated_group = named_group;
                        negotiated_group = named_group;
                        const key_size = hsd.decode(u8);
                        try hsd.ensure(key_size);
                        const server_pub_key = hsd.slice(key_size);
                        // zig-libs tlsclient: the suite names the certificate's
                        // key type (RFC 5246 §7.4.2, RFC 8422 §5.3).
                        const ecdsa_suite = switch (negotiated_suite) {
                            .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                            .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                            .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                            => true,
                            else => false,
                        };
                        const key_ok = if (ecdsa_suite)
                            server_cert.public_key.algo == .X9_62_id_ecPublicKey or server_cert.public_key.algo == .curveEd25519
                        else
                            server_cert.public_key.algo == .rsaEncryption or server_cert.public_key.algo == .rsassa_pss;
                        if (!key_ok) return error.TlsBadSignatureScheme;
                        try server_cert.public_key.verifySignature(.tls_1_2, &hsd, &.{ &client_hello_rand, &server_hello_rand, hsd.buf[0..hsd.idx] }, options.signature_algorithms);
                        // zig-libs tlsclient: one of our groups (and not the
                        // TLS 1.3-only ML-KEM groups); its key pair is made now.
                        if (named_group == .x25519_ml_kem768 or named_group == secp256r1_mlkem768 or named_group == secp384r1_mlkem1024 or named_group == mlkem1024 or
                            mem.findScalar(tls.NamedGroup, options.groups, named_group) == null) return error.TlsIllegalParameter;
                        key_share.ensure(named_group) catch return error.InsufficientEntropy;
                        try key_share.exchange(named_group, server_pub_key);
                        handshake_state = .server_hello_done;
                    },
                    .server_hello_done => {
                        if (tls_version != .tls_1_2) return error.TlsUnexpectedMessage;
                        if (cipher_state != .cleartext) return error.TlsUnexpectedMessage;
                        if (handshake_state != .server_hello_done) return error.TlsUnexpectedMessage;
                        // zig-libs tlsclient: the server is authenticated
                        // (chain + ServerKeyExchange signature): the hook runs
                        // before anything of ours that depends on it is sent.
                        if (info) |ci| {
                            fillInfo(ci, tls_version, negotiated_suite, negotiated_group, alpn_selected, hrr_seen, ems_negotiated);
                            if (options.verify_connection) |vc| vc.verify(vc.context, ci) catch return error.TlsConnectionRejected;
                        }

                        // zig-libs tlsclient: the group's key, made at ServerKeyExchange.
                        const group = tls12_negotiated_group orelse return error.TlsUnexpectedMessage;
                        if (!key_share.has(group)) return error.TlsIllegalParameter;
                        const public_key_bytes: []const u8 = key_share.publicKey(group);

                        const client_key_exchange_prefix = .{@backingInt(tls.ContentType.handshake)} ++
                            int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                            int(u16, @intCast(public_key_bytes.len + 5)) ++ // record length
                            .{@backingInt(tls.HandshakeType.client_key_exchange)} ++
                            int(u24, @intCast(public_key_bytes.len + 1)) ++ // handshake message length
                            .{@as(u8, @intCast(public_key_bytes.len))}; // public key length
                        const pre_master_secret = key_share.getSharedSecret().?;
                        switch (handshake_cipher) {
                            inline else => |*p| {
                                const P = @TypeOf(p.*).A;
                                p.transcript_hash.update(wrapped_handshake);
                                // zig-libs tlsclient: TLS 1.2 client authentication
                                // (RFC 5246 §7.4.6, §7.4.8): Certificate before
                                // ClientKeyExchange, CertificateVerify after it.
                                const cert12: []const u8 = if (cert_request) |*req| try clientCertificate12(&auth_buf, req) else "";
                                if (info) |ci| if (cert_request) |*req| ci.keepLocal(req);
                                p.transcript_hash.update(cert12);
                                if (cv12) |*h| h.update(cert12);
                                p.transcript_hash.update(client_key_exchange_prefix[tls.record_header_len..]);
                                p.transcript_hash.update(public_key_bytes);
                                if (cv12) |*h| {
                                    h.update(client_key_exchange_prefix[tls.record_header_len..]);
                                    h.update(public_key_bytes);
                                }
                                // zig-libs tlsclient: RFC 7627 §4 -- with the
                                // extended master secret the seed is the session
                                // hash through ClientKeyExchange.
                                const master_secret = if (ems_negotiated)
                                    hmacExpandLabel(P.Hmac, pre_master_secret, &.{
                                        "extended master secret",
                                        &p.transcript_hash.peek(),
                                    }, 48)
                                else
                                    hmacExpandLabel(P.Hmac, pre_master_secret, &.{
                                        "master secret",
                                        &client_hello_rand,
                                        &server_hello_rand,
                                    }, 48);
                                tls12_master = master_secret;
                                if (ems_negotiated) {
                                    exporter = .{ .tls12 = .{
                                        .hash = hashKind(P.Hmac.mac_length),
                                        .master = master_secret,
                                        .randoms = client_hello_rand ++ server_hello_rand,
                                    } };
                                }
                                if (options.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                                    .client_random = if (ech_rejected) &ech_outer_random else &client_hello_rand,
                                }, .{
                                    .CLIENT_RANDOM = &master_secret,
                                });
                                const key_block = hmacExpandLabel(
                                    P.Hmac,
                                    &master_secret,
                                    &.{ "key expansion", &server_hello_rand, &client_hello_rand },
                                    @sizeOf(P.Tls_1_2),
                                );
                                const cv12_msg: []const u8 = if (cert_request) |*req| cv: {
                                    if (!req.scheme_ok) break :cv "";
                                    var dig: [64]u8 = undefined;
                                    const dlen = cv12.?.digest(req.scheme, &dig);
                                    const sig = try signCertificateVerify(&sig12_buf, req.auth.?.key, req.scheme, .{ .digest = dig[0..dlen] }, auth_csprng.random());
                                    var cw: Writer = .fixed(&cv12_buf);
                                    try writeCertificateVerify(&cw, req.scheme, sig);
                                    break :cv cw.buffered();
                                } else "";
                                p.transcript_hash.update(cv12_msg);
                                const client_verify_cleartext = .{@backingInt(tls.HandshakeType.finished)} ++
                                    array(u24, u8, hmacExpandLabel(
                                        P.Hmac,
                                        &master_secret,
                                        &.{ "client finished", &p.transcript_hash.peek() },
                                        P.verify_data_length,
                                    ));
                                p.transcript_hash.update(&client_verify_cleartext);
                                p.version = .{ .tls_1_2 = .{
                                    .expected_server_verify_data = hmacExpandLabel(
                                        P.Hmac,
                                        &master_secret,
                                        &.{ "server finished", &p.transcript_hash.peek() },
                                        P.verify_data_length,
                                    ),
                                    .app_cipher = mem.bytesToValue(P.Tls_1_2, &key_block),
                                } };
                                const pv = &p.version.tls_1_2;
                                const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                                    const V = @Vector(P.AEAD.nonce_length, u8);
                                    const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                                    const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(write_seq)));
                                    break :nonce @as(V, pv.app_cipher.client_write_IV ++ pv.app_cipher.client_salt) ^ operand;
                                };
                                var client_verify_msg = .{@backingInt(tls.ContentType.handshake)} ++
                                    int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                    array(u16, u8, nonce[P.fixed_iv_length..].* ++
                                        @as([client_verify_cleartext.len + P.mac_length]u8, undefined));
                                P.AEAD.encrypt(
                                    client_verify_msg[client_verify_msg.len - P.mac_length -
                                        client_verify_cleartext.len ..][0..client_verify_cleartext.len],
                                    client_verify_msg[client_verify_msg.len - P.mac_length ..][0..P.mac_length],
                                    &client_verify_cleartext,
                                    mem.toBytes(big(write_seq)) ++ client_verify_msg[0 .. 1 + 2] ++ int(u16, client_verify_cleartext.len),
                                    nonce,
                                    pv.app_cipher.client_write_key,
                                );
                                if (cert12.len != 0) try writePlainHandshake(output, cert12);
                                var cke_vec = [_][]const u8{ &client_key_exchange_prefix, public_key_bytes };
                                try output.writeVecAll(&cke_vec);
                                if (cv12_msg.len != 0) try writePlainHandshake(output, cv12_msg);
                                var fin_vec = [_][]const u8{ &client_change_cipher_spec_msg, &client_verify_msg };
                                try output.writeVecAll(&fin_vec);
                                try output.flush();
                            },
                        }
                        write_seq += 1;
                        pending_cipher_state = .application;
                        handshake_state = .finished;
                    },
                    // zig-libs tlsclient: TLS 1.2 NewSessionTicket (RFC 5077 §3.3),
                    // after our Finished (a full handshake) or after the
                    // ServerHello (a resumption), before the server's
                    // ChangeCipherSpec, only when its ServerHello announced one.
                    .new_session_ticket => {
                        if (tls_version != .tls_1_2 or cipher_state != .cleartext or handshake_state != .finished) return error.TlsUnexpectedMessage;
                        if (!server_ticket_ext or ticket12_seen) return error.TlsUnexpectedMessage;
                        const t = tlsresume.ticket12.NewSessionTicket12.decode(hsd.rest()) catch return error.TlsDecodeError;
                        ticket12_seen = true;
                        ticket12_hint = t.lifetime_hint_s;
                        if (t.isWithdrawal()) {
                            ticket12_withdrawn = true;
                        } else if (t.ticket.len <= session.max_ticket_len) {
                            @memcpy(ticket12_buf[0..t.ticket.len], t.ticket);
                            ticket12_len = t.ticket.len;
                            ticket12_stored = true;
                        } else {
                            ticket12_toolong = true;
                        }
                        // The server's Finished covers this message.
                        switch (handshake_cipher) {
                            inline else => |*p| {
                                const P = @TypeOf(p.*).A;
                                p.transcript_hash.update(wrapped_handshake);
                                p.version.tls_1_2.expected_server_verify_data = hmacExpandLabel(
                                    P.Hmac,
                                    &tls12_master,
                                    &.{ "server finished", &p.transcript_hash.peek() },
                                    P.verify_data_length,
                                );
                            },
                        }
                    },
                    .certificate_verify => {
                        if (tls_version != .tls_1_3) return error.TlsUnexpectedMessage;
                        if (cipher_state != .handshake) return error.TlsUnexpectedMessage;
                        switch (handshake_state) {
                            .trust_chain_established => {},
                            .certificate => try tryDownloadRootCert(&chain, &options),
                            else => return error.TlsUnexpectedMessage,
                        }
                        switch (handshake_cipher) {
                            inline else => |*p| {
                                // RFC 8446 §4.4.3 signed content (`tls13.certverify`):
                                // the buffer holds the widest, a suite hash is at most
                                // 64 octets, so it cannot fail.
                                var cv_content: [tls13.certverify.max_signed_content_len]u8 = undefined;
                                const content = tls13.certverify.buildSignedContent(.server, &p.transcript_hash.peek(), &cv_content) catch unreachable;
                                try server_cert.public_key.verifySignature(.tls_1_3, &hsd, &.{content}, options.signature_algorithms);
                                p.transcript_hash.update(wrapped_handshake);
                            },
                        }
                        handshake_state = .finished;
                        // zig-libs tlsclient: authenticated -- the hook (not
                        // for a declined ECH offer's public name, as Go).
                        if (info) |ci| {
                            fillInfo(ci, tls_version, negotiated_suite, negotiated_group, alpn_selected, hrr_seen, false);
                            if (!ech_rejected) if (options.verify_connection) |vc| vc.verify(vc.context, ci) catch return error.TlsConnectionRejected;
                        }
                    },
                    .finished => {
                        if (cipher_state == .cleartext) return error.TlsUnexpectedMessage;
                        if (handshake_state != .finished) return error.TlsUnexpectedMessage;
                        const app_cipher = app_cipher: switch (handshake_cipher) {
                            inline else => |*p, tag| switch (tls_version) {
                                .tls_1_3 => {
                                    const pv = &p.version.tls_1_3;
                                    const P = @TypeOf(p.*).A;
                                    try hsd.ensure(P.Hmac.mac_length);
                                    const finished_digest = p.transcript_hash.peek();
                                    p.transcript_hash.update(wrapped_handshake);
                                    if (!KS.verifyFinished(P.Hmac, &pv.server_finished_key, &finished_digest, hsd.array(P.Hmac.mac_length))) return error.TlsDecryptError;
                                    // zig-libs tlsclient: `peek`, not std's
                                    // `finalResult` (the same digest) -- client
                                    // authentication extends the transcript.
                                    const handshake_hash = p.transcript_hash.peek();
                                    // zig-libs tlsclient: client authentication.
                                    // The application secrets stay on the
                                    // transcript through the server Finished;
                                    // the client Finished covers our
                                    // Certificate and CertificateVerify too.
                                    const auth_msgs: []const u8 = if (cert_request) |*req|
                                        try clientAuthMessages(&auth_buf, req, &p.transcript_hash, auth_csprng.random())
                                    else
                                        "";
                                    if (info) |ci| if (cert_request) |*req| ci.keepLocal(req);
                                    // zig-libs tlsclient: EndOfEarlyData, the last record
                                    // under the early key and the first message of
                                    // this flight (RFC 8446 §4.5, §4.4.1); only
                                    // when the data was taken.
                                    if (early) |*y| if (y.accepted.?) {
                                        p.transcript_hash.update(&early_mod.end_of_early_data);
                                        try y.write(output, .handshake, &early_mod.end_of_early_data);
                                    };
                                    var verify_data: [P.Hmac.mac_length]u8 = undefined;
                                    KS.computeFinishedVerifyData(P.Hmac, &verify_data, &pv.client_finished_key, &p.transcript_hash.peek());
                                    const out_cleartext = .{@backingInt(tls.HandshakeType.finished)} ++
                                        array(u24, u8, verify_data) ++
                                        .{@backingInt(tls.ContentType.handshake)};

                                    const wrapped_len = out_cleartext.len + P.AEAD.tag_length;

                                    var finished_msg = .{@backingInt(tls.ContentType.application_data)} ++
                                        int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                                        array(u16, u8, @as([wrapped_len]u8, undefined));

                                    const ad = finished_msg[0..tls.record_header_len];
                                    const ciphertext = finished_msg[tls.record_header_len..][0..out_cleartext.len];
                                    const auth_tag = finished_msg[finished_msg.len - P.AEAD.tag_length ..];
                                    const nonce = pv.client_handshake_iv;
                                    P.AEAD.encrypt(ciphertext, auth_tag, &out_cleartext, ad, nonce, pv.client_handshake_key);

                                    if (auth_msgs.len == 0) {
                                        var all_msgs_vec: [2][]const u8 = .{
                                            &client_change_cipher_spec_msg,
                                            &finished_msg,
                                        };
                                        // With early data the first went behind the ClientHello.
                                        try output.writeVecAll(all_msgs_vec[@intFromBool(early != null)..]);
                                        try output.flush();
                                    } else {
                                        // zig-libs tlsclient: client authentication --
                                        // Certificate, CertificateVerify and Finished
                                        // under the handshake key, sequence 0, 1, ….
                                        if (early == null) try output.writeAll(&client_change_cipher_spec_msg);
                                        try writeHandshakeRecords(P, output, &.{ auth_msgs, out_cleartext[0 .. out_cleartext.len - 1] }, pv.client_handshake_key, pv.client_handshake_iv);
                                        try output.flush();
                                    }

                                    // RFC 8446 §7.1: the application traffic secrets and
                                    // (zig-libs tlsclient) the RFC 8446 §7.5
                                    // exporter_master_secret, one pass over the master
                                    // secret's HMAC pads (`tls13.keyschedule`).
                                    var client_secret: [P.Hash.digest_length]u8 = undefined;
                                    defer crypto.secureZero(u8, &client_secret);
                                    var server_secret: [P.Hash.digest_length]u8 = undefined;
                                    defer crypto.secureZero(u8, &server_secret);
                                    {
                                        var exp: [P.Hash.digest_length]u8 = undefined;
                                        defer crypto.secureZero(u8, &exp);
                                        KS.deriveApplicationSecrets(P.Hkdf, &client_secret, &server_secret, &exp, &pv.master_secret, &handshake_hash);
                                        exporter = .{ .tls13 = .{ .hash = hashKind(P.Hash.digest_length), .secret = undefined } };
                                        @memcpy(exporter.tls13.secret[0..exp.len], &exp);
                                    }
                                    // zig-libs tlsclient: the resumption master secret
                                    // (RFC 8446 §7.1, transcript through the client
                                    // Finished) goes into the cache entry the
                                    // NewSessionTickets will fill.
                                    if (options.session_cache) |cache| if (host.len != 0 and !ech_rejected) {
                                        var t = p.transcript_hash;
                                        t.update(out_cleartext[0 .. out_cleartext.len - 1]);
                                        var res: [P.Hash.digest_length]u8 = undefined;
                                        KS.deriveResumptionMasterSecret(P.Hkdf, &res, &pv.master_secret, &t.peek());
                                        defer crypto.secureZero(u8, &res);
                                        cache.acquire();
                                        defer cache.release();
                                        const reuse = psk_accepted and offer.?.entry.generation == offer.?.generation;
                                        // zig-libs tlsclient: a new generation on reuse too: this
                                        // connection's secret replaces the entry's, so tickets an
                                        // older connection on the same entry receives later would
                                        // be derived from the wrong secret (review F3, 2026-10-26).
                                        // zig-libs tlsclient: none when the entry this connection
                                        // resumed is another's since: that session is the newer
                                        // one, and there is no chain here to keep with this one's.
                                        const slot = if (psk_accepted and !reuse) null else cache.reserve(host);
                                        if (slot) |e| {
                                            // zig-libs tlsclient: a TLS 1.2 session of this host
                                            // (its master secret) is replaced by this one.
                                            if (!reuse) e.wipe();
                                            e.hash = hashKind(P.Hash.digest_length);
                                            @memcpy(e.resumption_secret[0..res.len], &res);
                                            if (!reuse) {
                                                // A full handshake: the old ticket (another secret) is gone.
                                                e.usable = false;
                                                e.ticket_len = 0;
                                                e.leaf_not_after_s = server_cert.not_after;
                                                e.verification = verificationOf(options.ca);
                                                _ = e.setVerifiedChain(server_cert.certificates(), &server_cert.path);
                                            }
                                            session_entry = e;
                                            session_generation = e.generation;
                                        }
                                    };
                                    if (options.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                                        .counter = key_seq,
                                        .client_random = if (ech_rejected) &ech_outer_random else &client_hello_rand,
                                    }, .{
                                        .SERVER_TRAFFIC_SECRET = &server_secret,
                                        .CLIENT_TRAFFIC_SECRET = &client_secret,
                                    });
                                    key_seq += 1;
                                    var ap: P.Tls_1_3 = .{
                                        .client_secret = client_secret,
                                        .server_secret = server_secret,
                                        .client_key = undefined,
                                        .server_key = undefined,
                                        .client_iv = undefined,
                                        .server_iv = undefined,
                                    };
                                    KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &ap.client_key, &ap.client_iv, &client_secret);
                                    KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &ap.server_key, &ap.server_iv, &server_secret);
                                    defer crypto.secureZero(u8, mem.asBytes(&ap));
                                    break :app_cipher @unionInit(cipher.ApplicationCipher, @tagName(tag), .{ .tls_1_3 = ap });
                                },
                                .tls_1_2 => {
                                    const pv = &p.version.tls_1_2;
                                    const P = @TypeOf(p.*).A;
                                    try hsd.ensure(P.verify_data_length);
                                    const got_verify = hsd.array(P.verify_data_length).*;
                                    // RFC 5246 §7.4.9: exactly verify_data_length octets.
                                    if (!hsd.eof()) return error.TlsDecodeError;
                                    if (!std.crypto.timing_safe.eql([P.verify_data_length]u8, pv.expected_server_verify_data, got_verify)) return error.TlsDecryptError;
                                    if (resumed12) {
                                        // zig-libs tlsclient: abbreviated handshake (RFC 5246
                                        // §7.3): the server spoke first; now the view and the
                                        // hook (Go's VerifyConnection runs on a resumption too),
                                        // then our ChangeCipherSpec + Finished over the
                                        // transcript through the server's.
                                        p.transcript_hash.update(wrapped_handshake);
                                        if (info) |ci| {
                                            try ci.takeHeld();
                                            fillInfo(ci, tls_version, negotiated_suite, negotiated_group, alpn_selected, hrr_seen, ems_negotiated);
                                            ci.did_resume = true;
                                            if (options.verify_connection) |vc| vc.verify(vc.context, ci) catch return error.TlsConnectionRejected;
                                        }
                                        const verify_data = hmacExpandLabel(
                                            P.Hmac,
                                            &tls12_master,
                                            &.{ "client finished", &p.transcript_hash.peek() },
                                            P.verify_data_length,
                                        );
                                        const fin_record = finished12Record(P, pv, write_seq, &verify_data);
                                        var fin_vec = [_][]const u8{ &client_change_cipher_spec_msg, &fin_record };
                                        try output.writeVecAll(&fin_vec);
                                        try output.flush();
                                        write_seq += 1;
                                    }
                                    break :app_cipher @unionInit(cipher.ApplicationCipher, @tagName(tag), .{ .tls_1_2 = pv.app_cipher });
                                },
                                else => unreachable,
                            },
                        };
                        if (info) |ci| {
                            fillInfo(ci, tls_version, negotiated_suite, negotiated_group, alpn_selected, hrr_seen, ems_negotiated);
                            ci.did_resume = psk_accepted or resumed12;
                        }
                        // zig-libs tlsclient: the TLS 1.2 session goes into the cache
                        // (Go `saveSessionTicket`): a ticket seen, kept in the entry
                        // made at Certificate time (full handshake) or in place
                        // (resumption: same chain, new ticket, same master secret);
                        // a withdrawal (RFC 5077 §3.3: empty ticket) removes the
                        // entry. No NewSessionTicket: the cache is left alone.
                        if (tls_version == .tls_1_2 and ticket_offered and ticket12_seen) {
                            const cache = options.session_cache.?;
                            cache.acquire();
                            defer cache.release();
                            const target: ?*ClientSession = if (resumed12) blk: {
                                const o = &offer12.?;
                                break :blk if (o.entry.generation == o.generation) o.entry else null;
                            } else if (entry12) |e| (if (e.generation == entry12_gen) e else null) else null;
                            if (ticket12_stored and target != null) {
                                const e = target.?;
                                @memset(e.resumption_secret[0..], 0);
                                @memcpy(e.resumption_secret[0..48], &tls12_master);
                                @memcpy(e.ticket_buf[0..ticket12_len], ticket12_buf[0..ticket12_len]);
                                e.ticket_len = @intCast(ticket12_len);
                                e.ticket_lifetime_s = ticket12_hint;
                                e.received_ms = now_ms;
                                e.version12 = true;
                                e.suite12 = @backingInt(negotiated_suite);
                                e.ems12 = ems_negotiated;
                                e.group12 = if (negotiated_group) |g| @backingInt(g) else 0;
                                e.usable = true;
                            } else if (ticket12_withdrawn or ticket12_toolong or (!resumed12 and !ticket12_stored)) {
                                _ = cache.drop(host);
                            }
                        }
                        if (options.ssl_key_log) |ssl_key_log| ssl_key_log.* = .{
                            .client_key_seq = key_seq,
                            .server_key_seq = key_seq,
                            .client_random = client_hello_rand,
                            .writer = ssl_key_log.writer,
                        };
                        var result: Client = .{
                            .input = input,
                            .reader = .{
                                .buffer = options.read_buffer,
                                .vtable = &.{
                                    .stream = stream,
                                    .readVec = readVec,
                                },
                                .seek = 0,
                                .end = 0,
                            },
                            .output = output,
                            .writer = .{
                                .buffer = options.write_buffer,
                                .vtable = &.{
                                    .drain = drain,
                                    .flush = flush,
                                },
                            },
                            .tls_version = tls_version,
                            .read_seq = switch (tls_version) {
                                .tls_1_3 => 0,
                                .tls_1_2 => read_seq,
                                else => unreachable,
                            },
                            .write_seq = switch (tls_version) {
                                .tls_1_3 => 0,
                                .tls_1_2 => write_seq,
                                else => unreachable,
                            },
                            .received_close_notify = false,
                            .allow_truncation_attacks = options.allow_truncation_attacks,
                            .application_cipher = app_cipher,
                            .ssl_key_log = options.ssl_key_log,
                            .alpn_protocol = alpn_selected, // zig-libs tlsclient: ALPN
                            .negotiated_group = negotiated_group,
                            .hello_retry_request = hrr_seen,
                            .cipher_suite = negotiated_suite,
                            .exporter = exporter,
                            .did_resume = psk_accepted or resumed12,
                            .session_cache = options.session_cache,
                            .session_entry = session_entry,
                            .session_generation = session_generation,
                            .early_data = if (early) |*y| (if (y.accepted.?) .accepted else .rejected) else .not_sent,
                            .handshake_time_ms = now_ms,
                        };
                        // zig-libs tlsclient: ECH declined (RFC 9849 §6.1.6):
                        // the handshake is complete, then `ech_required`
                        // (Go: `ECHRejectionError` after the client Finished).
                        if (ech_rejected) {
                            defer crypto.secureZero(u8, mem.asBytes(&result.application_cipher));
                            const buf = try outputSlice(output);
                            const prepared = prepareCiphertextRecord(&result, buf, &.{ 2, ech_required_alert }, .alert);
                            output.advance(prepared.ciphertext_end);
                            try output.flush();
                            return error.EchRejected;
                        }
                        return result;
                    },
                    else => return error.TlsUnexpectedMessage,
                }
                if (ctd.eof()) {
                    ctd = rest orelse break;
                    rest = null;
                }
                cleartext_fragment_start = ctd.idx;
            },
            else => return error.TlsUnexpectedMessage,
        }
        cleartext_fragment_start = 0;
        cleartext_fragment_end = 0;
    }
}

// ── zig-libs tlsclient: handshake message reassembly ───────────────────────

/// A decoder over `buf` (a cleartext buffer, from its start) reading from
/// `start`, so that its `idx` is an offset into the buffer.
fn joined(buf: []u8, start: usize) tls.Decoder {
    var d: tls.Decoder = .fromTheirSlice(buf);
    d.idx = start;
    d.our_end = start;
    return d;
}

/// Keep `partial` (a handshake message's first part, at the end of the
/// record) for the next record to complete: where it already lies when it
/// is in a cleartext buffer, else (a cleartext record, read in place) copied
/// to the start of buffer `cur`.
fn keepPartial(
    bufs: *[2]CleartextBuf,
    cur: usize,
    partial: []const u8,
    frag_start: *usize,
    frag_end: *usize,
    frag_buf: *usize,
) error{TlsRecordOverflow}!void {
    for (bufs, 0..) |*b, i| {
        const lo = @intFromPtr(b);
        if (@intFromPtr(partial.ptr) >= lo and @intFromPtr(partial.ptr) <= lo + b.len) {
            frag_start.* = @intFromPtr(partial.ptr) - lo;
            frag_end.* = frag_start.* + partial.len;
            frag_buf.* = i;
            return;
        }
    }
    if (partial.len > bufs[cur].len) return error.TlsRecordOverflow;
    @memcpy(bufs[cur][0..partial.len], partial);
    frag_start.* = 0;
    frag_end.* = partial.len;
    frag_buf.* = cur;
}

// ── zig-libs tlsclient: ClientHello helpers ──────────────────────────────

fn checkVersions(min: tls.ProtocolVersion, max: tls.ProtocolVersion) error{VersionsInvalid}!void {
    const ok = (min == .tls_1_2 or min == .tls_1_3) and (max == .tls_1_2 or max == .tls_1_3);
    if (!ok or @backingInt(min) > @backingInt(max)) return error.VersionsInvalid;
}

/// The groups that get a share in the first ClientHello. `key_share_groups`
/// set by the caller is used as given. Left at its default, Go's rule
/// (1.26.12 `clientKeyShares`): the default pair with the default `groups`;
/// otherwise the first of `groups`, with a hybrid's ECDH half when that
/// curve is in `groups` too.
fn keyShareGroups(groups: []const tls.NamedGroup, key_share_groups: []const tls.NamedGroup, buf: *[2]tls.NamedGroup) []const tls.NamedGroup {
    if (!mem.eql(tls.NamedGroup, key_share_groups, &default_key_share_groups)) return key_share_groups;
    if (groups.len == 0 or mem.eql(tls.NamedGroup, groups, &default_groups)) return key_share_groups;
    buf[0] = groups[0];
    const half: ?tls.NamedGroup = if (groups[0] == .x25519_ml_kem768)
        .x25519
    else if (groups[0] == secp256r1_mlkem768)
        .secp256r1
    else if (groups[0] == secp384r1_mlkem1024)
        .secp384r1
    else
        null;
    if (half) |h| if (mem.findScalar(tls.NamedGroup, groups, h) != null) {
        buf[1] = h;
        return buf[0..2];
    };
    return buf[0..1];
}

fn checkGroups(groups: []const tls.NamedGroup, shares: []const tls.NamedGroup) error{GroupsInvalid}!void {
    if (groups.len == 0 or groups.len > supported_groups.len) return error.GroupsInvalid;
    for (groups, 0..) |g, i| {
        if (!groupSupported(g)) return error.GroupsInvalid;
        if (mem.findScalar(tls.NamedGroup, groups[0..i], g) != null) return error.GroupsInvalid;
    }
    for (shares, 0..) |g, i| {
        if (mem.findScalar(tls.NamedGroup, groups, g) == null) return error.GroupsInvalid;
        if (mem.findScalar(tls.NamedGroup, shares[0..i], g) != null) return error.GroupsInvalid;
    }
}

fn checkSchemes(schemes: []const tls.SignatureScheme) error{SignatureSchemesInvalid}!void {
    if (schemes.len == 0) return error.SignatureSchemesInvalid;
    for (schemes, 0..) |s, i| {
        if (mem.findScalar(tls.SignatureScheme, &hello.signature_algorithms, s) == null) return error.SignatureSchemesInvalid;
        if (mem.findScalar(tls.SignatureScheme, schemes[0..i], s) != null) return error.SignatureSchemesInvalid;
    }
}

/// supported_versions, newest first.
fn offeredVersions(buf: *[2]tls.ProtocolVersion, min: tls.ProtocolVersion, max: tls.ProtocolVersion) []const tls.ProtocolVersion {
    var n: usize = 0;
    if (max == .tls_1_3) {
        buf[n] = .tls_1_3;
        n += 1;
    }
    if (min == .tls_1_2) {
        buf[n] = .tls_1_2;
        n += 1;
    }
    return buf[0..n];
}

fn versionOffered(versions: []const tls.ProtocolVersion, v: tls.ProtocolVersion) bool {
    return mem.findScalar(tls.ProtocolVersion, versions, v) != null;
}

/// One handshake record holding `msg`. RFC 8446 §5.1: legacy_record_version
/// 0x0301 is allowed for the first ClientHello only; std uses it there. Does
/// not flush.
fn writeHelloRecord(output: *Writer, record_version: tls.ProtocolVersion, msg: []const u8) Writer.Error!void {
    const header = [_]u8{@backingInt(tls.ContentType.handshake)} ++ int(u16, @backingInt(record_version));
    var len: [2]u8 = undefined;
    mem.writeInt(u16, &len, @intCast(msg.len), .big);
    var iovecs = [_][]const u8{ &header, &len, msg };
    try output.writeVecAll(&iovecs);
}

/// The client's ChangeCipherSpec record. In TLS 1.3 it is there to trick buggy
/// proxies into behaving correctly.
const client_change_cipher_spec_msg = [_]u8{@backingInt(tls.ContentType.change_cipher_spec)} ++
    int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
    array(u16, tls.ChangeCipherSpecType, .{.change_cipher_spec});

/// A fresh transcript for `suite` (std's ServerHello code, factored out so
/// a HelloRetryRequest can start it).
fn initHandshakeCipher(hc: *cipher.HandshakeCipher, suite: tls.CipherSuite) error{TlsIllegalParameter}!void {
    switch (suite) {
        inline .AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        .AEGIS_256_SHA512,
        .AEGIS_128L_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        => |tag| hc.* = @unionInit(cipher.HandshakeCipher, @tagName(tag.with()), .{
            .transcript_hash = .init(.{}),
            .version = undefined,
        }),
        else => return error.TlsIllegalParameter,
    }
}

/// zig-libs tlsclient: what `quic.zig` (the handshake over QUIC) shares with
/// this handshake, so that neither has a copy of its own. NOT an API: it
/// changes without a CHANGELOG entry.
pub const internal = struct {
    pub const KeyShare = Client.KeyShare;
    pub const CertRequest = Client.CertRequest;
    pub const ServerCertificate = Client.ServerCertificate;
    pub const ResumeOffer = Client.ResumeOffer;
    pub const acceptServerCertificate = Client.acceptServerCertificate;
    pub const checkServerPath = Client.checkServerPath;
    pub const readCertRequest = Client.readCertRequest;
    pub const clientAuthMessages = Client.clientAuthMessages;
    pub const resetInfo = ConnectionInfo.reset;
    pub const keepInInfo = ConnectionInfo.keep;
    pub const keepLocalInInfo = ConnectionInfo.keepLocal;
    pub const takeHeldInInfo = ConnectionInfo.takeHeld;
    pub const fillInfo = Client.fillInfo;
    pub const alpnExtension = Client.alpnExtension;
    pub const alpnSelected = Client.alpnSelected;
    pub const keyShareGroups = Client.keyShareGroups;
    pub const checkGroups = Client.checkGroups;
    pub const checkSchemes = Client.checkSchemes;
    pub const fillBinder = Client.fillBinder;
    pub const hashKindOf = Client.hashKindOf;
    pub const HashOf = Client.HashOf;
    pub const storedChainValid = Client.storedChainValid;
    pub const resumableUnder = Client.resumableUnder;
    pub const verificationOf = Client.verificationOf;
    pub const keepTicket = Client.keepTicket;
    pub const echOuter = Client.echOuter;
    pub const echShConfirmed = Client.echShConfirmed;
    pub const echHrrConfirmed = Client.echHrrConfirmed;
    pub const ech_required_alert = Client.ech_required_alert;
};

// ── zig-libs tlsclient: TLS 1.3 resumption helpers ───────────────────────

/// A cached ticket copied out for one handshake.
const ResumeOffer = struct {
    entry: *ClientSession,
    generation: u64,
    hash: HashKind,
    psk: [64]u8,
    ticket_buf: [session.max_ticket_len]u8 = undefined,
    ticket_len: u16,
    age: u32,

    pub fn ticket(o: *const ResumeOffer) []const u8 {
        return o.ticket_buf[0..o.ticket_len];
    }
    pub fn hashLen(o: *const ResumeOffer) usize {
        return switch (o.hash) {
            .sha256 => 32,
            .sha384 => 48,
            .sha512 => 64,
        };
    }
};

// ── zig-libs tlsclient: TLS 1.2 resumption helpers ───────────────────────

/// A cached TLS 1.2 session copied out for one handshake (the master secret
/// is a secret: zeroed when `init` ends).
const ResumeOffer12 = struct {
    entry: *ClientSession,
    generation: u64,
    master: [48]u8 = undefined,
    ticket_buf: [session.max_ticket_len]u8 = undefined,
    ticket_len: u16,
    suite: u16,
    ems: bool,
    group: u16,

    fn ticket(o: *const ResumeOffer12) []const u8 {
        return o.ticket_buf[0..o.ticket_len];
    }
};

/// Whether `suite` is in the ClientHello's cipher_suites (Go
/// `mutualCipherSuite(hello.cipherSuites, session.cipherSuite)`).
fn suiteOffered(suite: u16) bool {
    var i: usize = 2; // past the u16 length
    while (i + 2 <= cipher_suites.len) : (i += 2) {
        if (mem.readInt(u16, cipher_suites[i..][0..2], .big) == suite) return true;
    }
    return false;
}

/// Our TLS 1.2 Finished record, encrypted under the connection's keys with
/// sequence number `seq` (RFC 5246 §7.4.9, RFC 5288 §3 explicit nonce).
fn finished12Record(comptime P: type, pv: anytype, seq: u64, verify_data: *const [P.verify_data_length]u8) [tls.record_header_len + P.record_iv_length + 4 + P.verify_data_length + P.mac_length]u8 {
    var cleartext: [4 + P.verify_data_length]u8 = undefined;
    cleartext[0] = @backingInt(tls.HandshakeType.finished);
    mem.writeInt(u24, cleartext[1..4], P.verify_data_length, .big);
    @memcpy(cleartext[4..], verify_data);
    const nonce: [P.AEAD.nonce_length]u8 = nonce: {
        const V = @Vector(P.AEAD.nonce_length, u8);
        const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
        const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(seq)));
        break :nonce @as(V, pv.app_cipher.client_write_IV ++ pv.app_cipher.client_salt) ^ operand;
    };
    var rec: [tls.record_header_len + P.record_iv_length + 4 + P.verify_data_length + P.mac_length]u8 = undefined;
    rec[0] = @backingInt(tls.ContentType.handshake);
    mem.writeInt(u16, rec[1..3], @backingInt(tls.ProtocolVersion.tls_1_2), .big);
    mem.writeInt(u16, rec[3..5], rec.len - tls.record_header_len, .big);
    @memcpy(rec[5..][0..P.record_iv_length], nonce[P.fixed_iv_length..]);
    const body = 5 + P.record_iv_length;
    var ad: [13]u8 = undefined;
    mem.writeInt(u64, ad[0..8], seq, .big);
    @memcpy(ad[8..11], rec[0..3]);
    mem.writeInt(u16, ad[11..13], cleartext.len, .big);
    P.AEAD.encrypt(
        rec[body..][0..cleartext.len],
        rec[rec.len - P.mac_length ..][0..P.mac_length],
        &cleartext,
        &ad,
        nonce,
        pv.app_cipher.client_write_key,
    );
    return rec;
}

fn hashKindOf(suite: tls.CipherSuite) HashKind {
    return switch (suite) {
        .AES_256_GCM_SHA384 => .sha384,
        .AEGIS_256_SHA512 => .sha512,
        else => .sha256,
    };
}

/// Write the PSK binder (RFC 8446 §4.2.11.2) into the last `H.digest_length`
/// bytes of `msg`: HMAC under the "res binder" finished key over `prefix`
/// (the transcript so far: empty, or message_hash + HelloRetryRequest)
/// continued with `msg` minus its binders list.
fn fillBinder(comptime H: type, msg: []u8, psk: *const [64]u8, prefix: *const H) void {
    const Hmac = crypto.auth.hmac.Hmac(H);
    const Hkdf = crypto.kdf.hkdf.Hkdf(Hmac);
    const n = H.digest_length;
    var t = prefix.*;
    t.update(msg[0 .. msg.len - (2 + 1 + n)]);
    const th = t.finalResult();
    var early: [n]u8 = undefined;
    defer crypto.secureZero(u8, &early);
    tlsresume.psk.earlySecret(Hkdf, &early, psk[0..n]);
    var empty: [n]u8 = undefined;
    H.hash("", &empty, .{});
    var bk: [n]u8 = undefined;
    defer crypto.secureZero(u8, &bk);
    tlsresume.psk.binderKey(Hkdf, &bk, &early, &empty);
    tlsresume.psk.computeBinder(Hkdf, Hmac, msg[msg.len - n ..][0..n], &bk, &th);
}

/// Go's `loadSession` checks at offer time over the chain kept with the
/// session (`e`, caller holds the cache lock): the host name still matches the
/// leaf, and the chain still verifies under the CURRENT roots and clock
/// (`anyValidVerifiedChain`) -- a CA removed from the bundle, or a certificate
/// expired since, ends the session. `.no_verification` sessions are resumed
/// only without verification (`resumableUnder`): nothing is re-checked for
/// them.
///
/// The signatures are not verified when the entry says along which path they
/// were (`ClientSession.path`) and that path still holds
/// (`verify.recordedPath`); else the chain is verified in full, and the path
/// recorded.
///
/// True: the session may be offered, and `options.connection_info` holds its
/// chain and path for when the server accepts it. Over QUIC the ticket itself
/// is copied later (`QuicClient.loadSession`), if the entry is still of the
/// same generation: then it has the same chain.
fn storedChainValid(e: *ClientSession, options: *const Options, host: []const u8, now_s: i64) bool {
    const info = options.connection_info;
    if (options.ca == .no_verification) {
        if (info) |ci| ci.hold(e, &.{});
        return true;
    }
    var buf: [session.max_chain_len][]const u8 = undefined;
    const chain = e.chain(&buf);
    if (chain.len == 0) return false;
    x509.hostname.verify(chain[0], host) catch return false;
    switch (options.ca) {
        .no_verification => unreachable,
        .self_signed => {
            if (!verify.recordValidAt(&e.path, now_s)) {
                const parsed: ?Certificate.Parsed = (Certificate{ .buffer = chain[0], .index = 0 }).parse() catch |perr| switch (perr) {
                    error.CertificateHasUnrecognizedObjectId => null,
                    else => return false,
                };
                verify.verifySelfSigned(chain[0], parsed, now_s) catch return false;
                e.path = verify.recordSelfSigned(chain[0]);
            }
            if (info) |ci| ci.hold(e, &.{});
            return true;
        },
        .bundle => |ca| {
            ca.lock.lockShared(ca.io) catch return false;
            defer ca.lock.unlockShared(ca.io);
            var path_buf: [verify.max_path_len][]const u8 = undefined;
            const path = verify.recordedPath(chain, &e.path, ca.bundle, options.anchors, now_s, &path_buf) orelse full: {
                const p = verify.verifyPathWith(chain, ca.bundle, options.anchors, now_s, &path_buf) catch return false;
                e.path = verify.recordPath(chain, p);
                break :full p;
            };
            if (info) |ci| ci.hold(e, path);
            return true;
        },
    }
}

/// Whether `e`, made under its own verification, may be resumed by a
/// connection verifying with `ca` (review F2, 2026-10-26).
fn resumableUnder(e: *const ClientSession, ca: @FieldType(Options, "ca")) bool {
    return ca == .no_verification or e.verification == verificationOf(ca);
}

test "resumableUnder: a session made without verification is not resumed under a bundle (Go's rule)" {
    var lock: std.Io.RwLock = .init;
    var bundle: Certificate.Bundle = .empty;
    const with_bundle: @FieldType(Options, "ca") = .{ .bundle = .{ .gpa = std.testing.allocator, .io = std.testing.io, .lock = &lock, .bundle = &bundle } };
    var e: ClientSession = .{};
    e.verification = .no_verification;
    try std.testing.expect(!resumableUnder(&e, with_bundle));
    try std.testing.expect(!resumableUnder(&e, .self_signed));
    try std.testing.expect(resumableUnder(&e, .no_verification));
    e.verification = .self_signed;
    try std.testing.expect(!resumableUnder(&e, with_bundle));
    try std.testing.expect(resumableUnder(&e, .self_signed));
    e.verification = .bundle;
    try std.testing.expect(resumableUnder(&e, with_bundle));
    try std.testing.expect(!resumableUnder(&e, .self_signed));
    try std.testing.expect(resumableUnder(&e, .no_verification));
}

fn verificationOf(ca: @FieldType(Options, "ca")) session.Verification {
    return switch (ca) {
        .no_verification => .no_verification,
        .self_signed => .self_signed,
        .bundle => .bundle,
    };
}

/// A NewSessionTicket (RFC 8446 §4.6.1) into the cache entry this
/// connection reserved, with its PSK derived; ignored without one, or when
/// the entry has been taken over since, or the ticket is unusable here.
fn storeTicket(c: *Client, msg: []const u8) void {
    const cache = c.session_cache orelse return;
    const entry = c.session_entry orelse return;
    var exts: [8]tlsresume.ticket.Extension = undefined;
    const t = tlsresume.ticket.NewSessionTicket.decode(msg, &exts) catch return;
    if (t.ticket_lifetime == 0 or t.ticket.len > session.max_ticket_len) return;
    cache.acquire();
    defer cache.release();
    if (entry.generation != c.session_generation) return;
    keepTicket(entry, &t, c.handshake_time_ms);
    _ = entry.setEarly(@backingInt(c.cipher_suite), t.maxEarlyDataSize() orelse 0, c.alpn_protocol orelse "");
}

/// zig-libs tlsclient: take the one use for early data of the ticket in `o`:
/// false when another connection had it, or when the entry has another ticket
/// by now (whether this one was used is not known then). A server that guards
/// against replays takes a ticket's early data once; and a server that fails
/// at early data is met without it the next time.
fn takeEarly(cache: *SessionCache, o: *const ResumeOffer) bool {
    cache.acquire();
    defer cache.release();
    const e = o.entry;
    if (e.generation != o.generation or e.max_early_data == 0 or !mem.eql(u8, e.ticket(), o.ticket())) return false;
    e.max_early_data = 0;
    return true;
}

/// `t` (at most `session.max_ticket_len` octets of ticket) and the PSK
/// derived from it into `entry`, whose resumption secret is the
/// connection's. The caller holds the cache lock.
fn keepTicket(entry: *ClientSession, t: *const tlsresume.ticket.NewSessionTicket, received_ms: i64) void {
    switch (entry.hash) {
        inline else => |k| {
            const H = HashOf(k);
            const Hkdf = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(H));
            tlsresume.psk.derivePsk(Hkdf, H.digest_length, entry.psk[0..H.digest_length], entry.resumption_secret[0..H.digest_length], t.ticket_nonce);
        },
    }
    @memcpy(entry.ticket_buf[0..t.ticket.len], t.ticket);
    entry.ticket_len = @intCast(t.ticket.len);
    entry.ticket_age_add = t.ticket_age_add;
    entry.ticket_lifetime_s = @min(t.ticket_lifetime, session.max_lifetime_s);
    entry.received_ms = received_ms;
    entry.usable = true;
}

// ── zig-libs tlsclient: ALPN and client-certificate helpers ──────────────

/// The ALPN extension (type, length, protocol_name_list) for `protocols`,
/// or "" when there are none.
fn alpnExtension(buf: *[4 + 2 + max_alpn_len]u8, protocols: []const []const u8) error{AlpnProtocolsInvalid}![]const u8 {
    if (protocols.len == 0) return "";
    var n: usize = 6;
    for (protocols) |p| {
        if (p.len == 0 or p.len > 255 or n + 1 + p.len > buf.len) return error.AlpnProtocolsInvalid;
        buf[n] = @intCast(p.len);
        @memcpy(buf[n + 1 ..][0..p.len], p);
        n += 1 + p.len;
    }
    mem.writeInt(u16, buf[0..2], @backingInt(tls.ExtensionType.application_layer_protocol_negotiation), .big);
    mem.writeInt(u16, buf[2..4], @intCast(n - 4), .big);
    mem.writeInt(u16, buf[4..6], @intCast(n - 6), .big);
    return buf[0..n];
}

/// The ALPN choice in an EncryptedExtensions block (null: none, or none
/// offered -- then a server's answer is ignored, as std ignores it). The
/// extension twice is `TlsIllegalParameter` (RFC 8446 §4.2).
/// zig-libs tlsclient: the `ech_required` alert (RFC 9849 §11.2).
const ech_required_alert: u8 = 121;

/// zig-libs tlsclient: ECH -- the outer ClientHello for the inner one
/// (`inner_msg`, written from `inner`) into `out`: the public name, the
/// outer random, no PSK, and the `encrypted_client_hello` extension whose
/// payload is the sealed `EncodedClientHelloInner` (RFC 9849 §6.1.1), the
/// additional data being the outer hello with the payload zero (§5.2).
/// `first`: the first hello carries the HPKE `enc`; the second (after a
/// HelloRetryRequest) an empty one.
fn echOuter(out: []u8, inner_msg: []const u8, inner: *const hello.Params, p: *const ech.Picked, sealer: *ech.Sealer, outer_random: *const [32]u8, first: bool) InitError![]const u8 {
    var enc_buf: [hello.max_len + 512]u8 = undefined;
    const encoded = ech.encodeInner(&enc_buf, inner_msg, inner.host.len, p.maximum_name_length) catch return error.ClientHelloTooLarge;
    const payload_len = encoded.len + ech.tag_len;
    var ext_buf: [hello.max_len + 600]u8 = undefined;
    const ext = ech.outerExt(&ext_buf, p, if (first) sealer.enc() else "", payload_len) catch return error.ClientHelloTooLarge;
    var params = inner.*;
    params.random = outer_random;
    params.host = p.public_name;
    params.psk = null;
    params.ech_ext = ext;
    const msg = hello.write(out, params) catch return error.ClientHelloTooLarge;
    const data = ech.findExt(msg, ech.ext_encrypted_client_hello) orelse return error.ClientHelloTooLarge;
    const at = @intFromPtr(data.ptr) - @intFromPtr(msg.ptr) + data.len - payload_len;
    var ct_buf: [hello.max_len + 512]u8 = undefined;
    sealer.seal(msg[4..], encoded, ct_buf[0..payload_len]) catch return error.ClientHelloTooLarge;
    @memcpy(msg[at..][0..payload_len], ct_buf[0..payload_len]);
    return msg;
}

/// zig-libs tlsclient: ECH -- whether the ServerHello `sh` (a whole
/// message) confirms acceptance (RFC 9849 §7.2): its last 8 random octets
/// over `transcript` (empty, or through the second ClientHelloInner),
/// `inner` and `sh` with those octets zero.
fn echShConfirmed(comptime P: type, transcript: P.Hash, inner: []const u8, sh: []const u8, inner_random: *const [32]u8) bool {
    if (sh.len < 4 + 2 + 32) return false;
    var t = transcript;
    t.update(inner);
    t.update(sh[0 .. 4 + 2 + 24]);
    t.update(&@as([8]u8, @splat(0)));
    t.update(sh[4 + 2 + 32 ..]);
    const want = ech.confirmation(P.Hkdf, inner_random, "ech accept confirmation", &t.peek());
    return crypto.timing_safe.eql([8]u8, want, sh[4 + 2 + 24 ..][0..8].*);
}

/// zig-libs tlsclient: ECH -- whether the HelloRetryRequest `hrr` confirms
/// acceptance (RFC 9849 §7.2.1): `conf` (8 octets inside `hrr`) over
/// message_hash(ClientHelloInner1) and `hrr` with `conf` zero.
fn echHrrConfirmed(comptime P: type, fresh: P.Hash, inner1: []const u8, hrr: []const u8, conf: []const u8, inner_random: *const [32]u8) bool {
    const H = P.Hash;
    var h1: [H.digest_length]u8 = undefined;
    H.hash(inner1, &h1, .{});
    var t = fresh;
    t.update(&.{ @backingInt(tls.HandshakeType.message_hash), 0, 0, H.digest_length });
    t.update(&h1);
    const at = @intFromPtr(conf.ptr) - @intFromPtr(hrr.ptr);
    t.update(hrr[0..at]);
    t.update(&@as([8]u8, @splat(0)));
    t.update(hrr[at + 8 ..]);
    const want = ech.confirmation(P.Hkdf, inner_random, "hrr ech accept confirmation", &t.peek());
    return crypto.timing_safe.eql([8]u8, want, conf[0..8].*);
}

/// zig-libs tlsclient: ECH -- the `encrypted_client_hello` extension's
/// data in EncryptedExtensions (the `retry_configs`), or null.
fn encryptedExtensionsEch(exts: tls.Decoder) !?[]const u8 {
    var all_extd = exts;
    var found: ?[]const u8 = null;
    while (!all_extd.eof()) {
        try all_extd.ensure(4);
        const et = all_extd.decode(u16);
        const ext_size = all_extd.decode(u16);
        const extd = try all_extd.sub(ext_size);
        if (et != ech.ext_encrypted_client_hello) continue;
        if (found != null) return error.TlsIllegalParameter;
        found = extd.rest();
    }
    return found;
}

fn encryptedExtensionsAlpn(all_extd: *tls.Decoder, offered: []const []const u8) !?[]const u8 {
    var selected: ?[]const u8 = null;
    while (!all_extd.eof()) {
        try all_extd.ensure(4);
        const et = all_extd.decode(tls.ExtensionType);
        const ext_size = all_extd.decode(u16);
        const extd = try all_extd.sub(ext_size);
        if (et != .application_layer_protocol_negotiation or offered.len == 0) continue;
        if (selected != null) return error.TlsIllegalParameter;
        selected = try alpnSelected(offered, extd.rest());
    }
    return selected;
}

/// The server's ALPN answer (RFC 7301 §3.1: a protocol_name_list holding
/// exactly one name) resolved to the offered entry it names. Anything else
/// -- a list of zero or several names, trailing bytes, a name we did not
/// offer -- is `TlsIllegalParameter` (§3.2's illegal_parameter).
fn alpnSelected(offered: []const []const u8, ext: []const u8) error{TlsIllegalParameter}![]const u8 {
    if (ext.len < 3) return error.TlsIllegalParameter;
    const list_len = mem.readInt(u16, ext[0..2], .big);
    if (list_len != ext.len - 2) return error.TlsIllegalParameter;
    // An empty name cannot match: every offered one is 1..255 bytes.
    if (3 + @as(usize, ext[2]) != ext.len) return error.TlsIllegalParameter;
    const name = ext[3..];
    for (offered) |o| if (mem.eql(u8, o, name)) return o;
    return error.TlsIllegalParameter;
}

/// A CertificateRequest as received (TLS 1.3 §4.3.2 or TLS 1.2 RFC 5246
/// §7.4.4) and what this client answers with.
const CertRequest = struct {
    context: [255]u8 = undefined,
    context_len: u8 = 0,
    schemes: [max_schemes]tls.SignatureScheme = undefined,
    schemes_len: usize = 0,
    /// TLS 1.2 certificate_types: rsa_sign(1) / ecdsa_sign(64) listed.
    rsa_ok: bool = true,
    ecdsa_ok: bool = true,
    /// The request named more CAs than `max_cas`; the first are kept.
    cas_truncated: bool = false,
    // The answer (`choose`): the credential and the scheme it signs with.
    auth: ?ClientAuth = null,
    scheme_ok: bool = false,
    scheme: tls.SignatureScheme = .ed25519,

    const max_schemes = 64;
    pub const max_cas = 64;

    fn offered(req: *const CertRequest) []const tls.SignatureScheme {
        return req.schemes[0..req.schemes_len];
    }

    /// Pick the credential (the callback's, else `client_auth`) and the
    /// first of the server's schemes it fits; no fit: an empty Certificate.
    /// secret-api-ok: picks by the key's type and the server's schemes; the key's octets are not read.
    pub fn choose(req: *CertRequest, options: *const Options, version: tls.ProtocolVersion, cas: []const []const u8) void {
        req.auth = if (options.client_auth_select) |sel| blk: {
            const info: CertificateRequestInfo = .{ .version = version, .signature_schemes = req.offered(), .certificate_authorities = cas, .certificate_authorities_truncated = req.cas_truncated };
            break :blk sel.select(sel.context, &info);
        } else options.client_auth;
        const auth = req.auth orelse return;
        if (auth.certificate_chain.len == 0) return;
        if (version == .tls_1_2) {
            const type_ok = switch (auth.key.*) {
                .rsa => req.rsa_ok,
                .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => req.ecdsa_ok,
                .ed25519, .mldsa44, .mldsa65, .mldsa87, .external => false,
            };
            if (!type_ok) return;
        }
        for (req.offered()) |s| if (auth.key.fits(s, version)) {
            req.scheme = s;
            req.scheme_ok = true;
            return;
        };
    }
};

fn readSchemes(req: *CertRequest, d: *tls.Decoder) !void {
    try d.ensure(2);
    const list_len = d.decode(u16);
    if (list_len % 2 != 0 or list_len == 0) return error.TlsDecodeError;
    try d.ensure(list_len);
    var i: usize = 0;
    while (i < list_len) : (i += 2) {
        const sc = d.decode(tls.SignatureScheme);
        if (req.schemes_len == CertRequest.max_schemes) return error.TlsCertificateRequestTooLarge;
        req.schemes[req.schemes_len] = sc;
        req.schemes_len += 1;
    }
}

/// certificate_authorities: DistinguishedName<1..2^16-1> each, in a
/// u16-length list (RFC 8446 §4.2.4, RFC 5246 §7.4.4). The names are a hint
/// (Go and rustls keep every one): the first `max_cas` are kept, the rest
/// are read and checked the same and `truncated` is set.
fn readCas(cas: *[CertRequest.max_cas][]const u8, d: *tls.Decoder, truncated: *bool) !usize {
    try d.ensure(2);
    const total = d.decode(u16);
    var ld = try d.sub(total);
    var n: usize = 0;
    while (!ld.eof()) {
        try ld.ensure(2);
        const len = ld.decode(u16);
        if (len == 0) return error.TlsDecodeError;
        try ld.ensure(len);
        const name = ld.slice(len);
        if (n == CertRequest.max_cas) {
            truncated.* = true;
            continue;
        }
        cas[n] = name;
        n += 1;
    }
    return n;
}

/// `readCertRequest` with the one error `InitError` has for a request this
/// client cannot use: over TCP no alert tells the server which it was.
fn parseCertRequest(hsd: *tls.Decoder, cas: *[CertRequest.max_cas][]const u8, cas_len: *usize) !CertRequest {
    return readCertRequest(hsd, cas, cas_len) catch |e| return switch (e) {
        error.TlsMissingExtension => error.TlsIllegalParameter,
        else => |x| x,
    };
}

/// A TLS 1.3 CertificateRequest (RFC 8446 §4.3.2): the context, the
/// signature_algorithms (mandatory, once) and certificate_authorities.
fn readCertRequest(hsd: *tls.Decoder, cas: *[CertRequest.max_cas][]const u8, cas_len: *usize) !CertRequest {
    var req: CertRequest = .{};
    try hsd.ensure(1);
    req.context_len = hsd.decode(u8);
    try hsd.ensure(@as(usize, req.context_len) + 2);
    @memcpy(req.context[0..req.context_len], hsd.slice(req.context_len));
    const ext_len = hsd.decode(u16);
    var all_extd = try hsd.sub(ext_len);
    var seen = false;
    cas_len.* = 0;
    while (!all_extd.eof()) {
        try all_extd.ensure(4);
        const et = all_extd.decode(tls.ExtensionType);
        const size = all_extd.decode(u16);
        var extd = try all_extd.sub(size);
        switch (et) {
            .signature_algorithms => {
                if (seen) return error.TlsIllegalParameter;
                seen = true;
                try readSchemes(&req, &extd);
                if (!extd.eof()) return error.TlsDecodeError;
            },
            .certificate_authorities => {
                cas_len.* = try readCas(cas, &extd, &req.cas_truncated);
                if (!extd.eof()) return error.TlsDecodeError;
            },
            else => {},
        }
    }
    if (!seen) return error.TlsMissingExtension; // RFC 8446 §9.2
    return req;
}

/// A TLS 1.2 CertificateRequest (RFC 5246 §7.4.4): certificate_types,
/// supported_signature_algorithms, certificate_authorities.
fn parseCertRequest12(hsd: *tls.Decoder, cas: *[CertRequest.max_cas][]const u8, cas_len: *usize) !CertRequest {
    var req: CertRequest = .{ .rsa_ok = false, .ecdsa_ok = false };
    try hsd.ensure(1);
    const types_len = hsd.decode(u8);
    if (types_len == 0) return error.TlsDecodeError;
    try hsd.ensure(types_len);
    for (hsd.slice(types_len)) |t| switch (t) {
        1 => req.rsa_ok = true, // rsa_sign
        64 => req.ecdsa_ok = true, // ecdsa_sign
        else => {},
    };
    try readSchemes(&req, hsd);
    cas_len.* = try readCas(cas, hsd, &req.cas_truncated);
    if (!hsd.eof()) return error.TlsDecodeError;
    return req;
}

/// The client's Certificate (and, when a scheme fits, a CertificateVerify)
/// into `buf`, each mixed into `transcript` as written. RFC 8446 §4.4.2.3:
/// with no acceptable certificate the client sends an empty Certificate and
/// no CertificateVerify -- the server then decides (openssl `-verify`
/// proceeds, `-Verify` aborts with certificate_required).
/// `noinline`: one instance per suite's transcript type, each with a
/// signature buffer, would otherwise sit side by side in `init`'s frame.
noinline fn clientAuthMessages(buf: []u8, req: *const CertRequest, transcript: anytype, random: std.Random) ![]const u8 {
    var w: Writer = .fixed(buf);
    const send_chain = req.scheme_ok;
    const chain: []const []const u8 = if (send_chain) req.auth.?.certificate_chain else &.{};
    // Certificate (§4.4.2).
    var list_len: usize = 0;
    for (chain) |der| {
        if (der.len == 0) return error.ClientCertificateTooLarge;
        list_len += 3 + der.len + 2;
    }
    const cert_body = 1 + @as(usize, req.context_len) + 3 + list_len;
    if (4 + cert_body > buf.len) return error.ClientCertificateTooLarge;
    w.writeByte(@backingInt(tls.HandshakeType.certificate)) catch unreachable;
    w.writeInt(u24, @intCast(cert_body), .big) catch unreachable;
    w.writeByte(req.context_len) catch unreachable;
    w.writeAll(req.context[0..req.context_len]) catch unreachable;
    w.writeInt(u24, @intCast(list_len), .big) catch unreachable;
    for (chain) |der| {
        w.writeInt(u24, @intCast(der.len), .big) catch unreachable;
        w.writeAll(der) catch unreachable;
        w.writeInt(u16, 0, .big) catch unreachable; // no CertificateEntry extensions
    }
    transcript.update(w.buffered());
    if (!send_chain) return w.buffered();

    // CertificateVerify (§4.4.3): the signature covers 64 spaces, the
    // context string, a zero byte and the transcript hash through our
    // Certificate.
    const cv_start = w.end;
    var msg: [tls13.certverify.max_signed_content_len]u8 = undefined;
    const th = transcript.peek();
    // A suite hash is at most 64 octets and `msg` holds the widest content.
    const signed = tls13.certverify.buildSignedContent(.client, &th, &msg) catch unreachable;
    var sig_buf: [max_signature_len]u8 = undefined;
    const key = req.auth.?.key;
    const sig = switch (key.*) {
        .external => |signer| try signExternal(signer, req.scheme, signed, chain[0], &sig_buf),
        else => try signCertificateVerify(&sig_buf, key, req.scheme, .{ .message = signed }, random),
    };
    try writeCertificateVerify(&w, req.scheme, sig);
    transcript.update(w.buffered()[cv_start..]);
    return w.buffered();
}

/// The CertificateVerify signature of a key held elsewhere: the signer's
/// answer, bounded by its scheme's longest signature and (with
/// `Signer.verify`) checked under `leaf`'s public key. No burn: no key
/// material passes through this process.
noinline fn signExternal(signer: *const ClientAuth.Signer, scheme: tls.SignatureScheme, content: []const u8, leaf: []const u8, out: *[max_signature_len]u8) error{ClientSignerFailed}![]const u8 {
    const cv_scheme: tls13.certverify.SignatureScheme = @fromBackingInt(@backingInt(scheme));
    // The leaf's key first: a leaf that cannot be checked fails before the
    // signer (and whoever has to touch a token) is asked.
    const public: ?tls13.certverify.PublicKey = if (signer.verify)
        tls13.certverify.publicKeyFromCert(leaf) catch return error.ClientSignerFailed
    else
        null;
    // Zeroed: a signer that returns more of `out` than it wrote must not send
    // this stack's old contents to the server.
    @memset(out, 0);
    const sig = signer.sign(signer.context, scheme, content, out) catch return error.ClientSignerFailed;
    if (sig.len == 0 or sig.len > tls13.certverify.maxSignatureLen(cv_scheme)) return error.ClientSignerFailed;
    if (public) |key| tls13.certverify.verifyContent(cv_scheme, key, content, sig) catch return error.ClientSignerFailed;
    return sig;
}

fn writeCertificateVerify(w: *Writer, scheme: tls.SignatureScheme, sig: []const u8) error{ClientCertificateTooLarge}!void {
    if (w.buffer.len - w.end < 4 + 4 + sig.len) return error.ClientCertificateTooLarge;
    w.writeByte(@backingInt(tls.HandshakeType.certificate_verify)) catch unreachable;
    w.writeInt(u24, @intCast(4 + sig.len), .big) catch unreachable;
    w.writeInt(u16, @backingInt(scheme), .big) catch unreachable;
    w.writeInt(u16, @intCast(sig.len), .big) catch unreachable;
    w.writeAll(sig) catch unreachable;
}

/// TLS 1.2 client Certificate (RFC 5246 §7.4.6): the chain, or an empty
/// list when nothing fits.
fn clientCertificate12(buf: *[max_client_auth_len]u8, req: *const CertRequest) error{ClientCertificateTooLarge}![]const u8 {
    const chain: []const []const u8 = if (req.scheme_ok) req.auth.?.certificate_chain else &.{};
    var list_len: usize = 0;
    for (chain) |der| {
        if (der.len == 0) return error.ClientCertificateTooLarge;
        list_len += 3 + der.len;
    }
    if (4 + 3 + list_len > buf.len) return error.ClientCertificateTooLarge;
    var w: Writer = .fixed(buf);
    w.writeByte(@backingInt(tls.HandshakeType.certificate)) catch unreachable;
    w.writeInt(u24, @intCast(3 + list_len), .big) catch unreachable;
    w.writeInt(u24, @intCast(list_len), .big) catch unreachable;
    for (chain) |der| {
        w.writeInt(u24, @intCast(der.len), .big) catch unreachable;
        w.writeAll(der) catch unreachable;
    }
    return w.buffered();
}

/// Running SHA-2 hashes of the TLS 1.2 handshake messages, kept only when
/// client authentication is configured: the TLS 1.2 CertificateVerify signs
/// `handshake_messages` with its scheme's hash (RFC 5246 §7.4.8), which need
/// not be the suite's.
const Cv12Hashes = struct {
    s256: sha2.Sha256 = .init(.{}),
    s384: sha2.Sha384 = .init(.{}),
    s512: sha2.Sha512 = .init(.{}),

    fn update(h: *Cv12Hashes, bytes: []const u8) void {
        h.s256.update(bytes);
        h.s384.update(bytes);
        h.s512.update(bytes);
    }

    /// The digest for `scheme`'s hash into `out`; its length.
    fn digest(h: *const Cv12Hashes, scheme: tls.SignatureScheme, out: *[64]u8) usize {
        switch (schemeHash(scheme)) {
            inline else => |k| {
                var c = @field(h, switch (k) {
                    .sha256 => "s256",
                    .sha384 => "s384",
                    .sha512 => "s512",
                });
                const d = c.finalResult();
                @memcpy(out[0..d.len], &d);
                return d.len;
            },
        }
    }
};

fn schemeHash(s: tls.SignatureScheme) HashKind {
    return switch (s) {
        .ecdsa_secp384r1_sha384, .rsa_pkcs1_sha384, .rsa_pss_rsae_sha384 => .sha384,
        .ecdsa_secp521r1_sha512, .rsa_pkcs1_sha512, .rsa_pss_rsae_sha512 => .sha512,
        else => .sha256,
    };
}

/// What a CertificateVerify signature covers: the TLS 1.3 content as a
/// message, or the TLS 1.2 handshake-messages hash already taken.
pub const SignInput = union(enum) {
    message: []const u8,
    digest: []const u8,
};

/// Sign with the client key in `scheme`. ECDSA is RFC 6979 deterministic (no
/// noise), DER-encoded as TLS wants; Ed25519 is RFC 8032; RSA-PSS draws its
/// salt (and the `rsa` module its blinding) from `random`. The body runs one
/// frame down and the stack it dirtied is zeroed after it: the
/// `secureZero`s below wipe this frame's copies, but std's signers leave the
/// key and the nonce in their own frames (2026-10-09 stack probe). `pub`
/// for `stackprobe_test.zig`.
pub fn signCertificateVerify(out: *[max_signature_len]u8, key: *const ClientAuth.PrivateKey, scheme: tls.SignatureScheme, input: SignInput, random: std.Random) error{ClientKeyInvalid}![]const u8 {
    return burn.run(burn.sign_burn, error{ClientKeyInvalid}![]const u8, signCertificateVerifyBody, .{ out, key, scheme, input, random });
}

fn signCertificateVerifyBody(out: *[max_signature_len]u8, key: *const ClientAuth.PrivateKey, scheme: tls.SignatureScheme, input: SignInput, random: std.Random) error{ClientKeyInvalid}![]const u8 {
    switch (key.*) {
        inline .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384 => |*raw, tag| switch (schemeHash(scheme)) {
            inline else => |hk| {
                const H = SignatureHashOf(hk);
                // Not std's: its base-point multiplication can branch on the secret.
                const E = if (tag == .ecdsa_secp256r1_sha256) p256.sign.Ecdsa(H) else p384.Ecdsa(H);
                var sk = E.SecretKey.fromBytes(raw.*) catch return error.ClientKeyInvalid;
                defer crypto.secureZero(u8, mem.asBytes(&sk));
                var kp = E.KeyPair.fromSecretKey(sk) catch return error.ClientKeyInvalid;
                defer crypto.secureZero(u8, mem.asBytes(&kp));
                const sig = switch (input) {
                    .message => |m| kp.sign(m, null),
                    .digest => |d| blk: {
                        if (d.len != H.digest_length) return error.ClientKeyInvalid;
                        break :blk kp.signPrehashed(d[0..H.digest_length].*, null);
                    },
                } catch return error.ClientKeyInvalid;
                var der: [E.Signature.der_encoded_length_max]u8 = undefined;
                const d = sig.toDer(&der);
                @memcpy(out[0..d.len], d);
                return out[0..d.len];
            },
        },
        .ed25519 => |*seed| {
            const m = switch (input) {
                .message => |m| m,
                .digest => return error.ClientKeyInvalid, // PureEdDSA signs messages
            };
            var kp = crypto.sign.Ed25519.KeyPair.generateDeterministic(seed.*) catch return error.ClientKeyInvalid;
            defer crypto.secureZero(u8, mem.asBytes(&kp));
            const sig = (kp.sign(m, null) catch return error.ClientKeyInvalid).toBytes();
            @memcpy(out[0..64], &sig);
            return out[0..64];
        },
        .rsa => |kp| switch (schemeHash(scheme)) {
            inline else => |hk| {
                const H = SignatureHashOf(hk);
                const pss = scheme == .rsa_pss_rsae_sha256 or scheme == .rsa_pss_rsae_sha384 or scheme == .rsa_pss_rsae_sha512;
                const r = switch (input) {
                    .message => |m| if (pss)
                        rsa.signPss(&kp.secret_key, H, random, m, H.digest_length, out)
                    else
                        rsa.signPkcs1v15(&kp.secret_key, H, m, out),
                    .digest => |d| blk: {
                        if (d.len != H.digest_length) return error.ClientKeyInvalid;
                        break :blk if (pss)
                            rsa.signPssPrehashed(&kp.secret_key, H, random, d[0..H.digest_length], H.digest_length, out)
                        else
                            rsa.signPkcs1v15Prehashed(&kp.secret_key, H, d[0..H.digest_length], out);
                    },
                };
                return r catch error.ClientKeyInvalid;
            },
        },
        // zig-libs tlsclient (2026-12-03): ML-DSA through tls13.certverify
        // (pure ML-DSA, empty context, hedged; its own burn). A message only:
        // TLS 1.2 (`.digest`) never selects these keys (`fits`).
        inline .mldsa44, .mldsa65, .mldsa87 => |sk, tag| {
            const m = switch (input) {
                .message => |m| m,
                .digest => return error.ClientKeyInvalid,
            };
            const want = @field(hello, @tagName(tag));
            if (scheme != want) return error.ClientKeyInvalid;
            const sig = tls13.certverify.signContent(@field(tls13.certverify.SignatureScheme, @tagName(tag)), @unionInit(tls13.certverify.SecretKey, @tagName(tag), sk), m, random, out) catch
                return error.ClientKeyInvalid;
            return sig;
        },
        // A key held elsewhere is signed for by `signExternal` (TLS 1.3's
        // `clientAuthMessages`), which also checks the answer; TLS 1.2 never
        // selects it (`fits`).
        .external => return error.ClientKeyInvalid,
    }
}

/// TLS 1.2 cleartext handshake records holding `msg`, fragmented at 2^14
/// bytes (RFC 5246 §6.2.1).
fn writePlainHandshake(output: *Writer, msg: []const u8) Writer.Error!void {
    var off: usize = 0;
    while (off < msg.len) {
        const n = @min(msg.len - off, tls.max_ciphertext_inner_record_len);
        const header = [_]u8{@backingInt(tls.ContentType.handshake)} ++ int(u16, @backingInt(tls.ProtocolVersion.tls_1_2));
        var len: [2]u8 = undefined;
        mem.writeInt(u16, &len, @intCast(n), .big);
        var vec = [_][]const u8{ &header, &len, msg[off..][0..n] };
        try output.writeVecAll(&vec);
        off += n;
    }
}

/// Encrypt the concatenated handshake `parts` into TLS 1.3 records of at
/// most 2^14 plaintext bytes each, sequence numbers from 0 (RFC 8446 §5.2).
/// `noinline` for the same reason (one instance per suite, a
/// `max_client_auth_len` buffer each); its frame stays within `init`'s burn.
noinline fn writeHandshakeRecords(comptime P: type, output: *Writer, parts: []const []const u8, key: [P.AEAD.key_length]u8, iv: [P.AEAD.nonce_length]u8) Writer.Error!void {
    var all: [max_client_auth_len + 4 + 64]u8 = undefined;
    var n: usize = 0;
    for (parts) |part| {
        @memcpy(all[n..][0..part.len], part);
        n += part.len;
    }
    var seq: u64 = 0;
    var off: usize = 0;
    while (off < n) : (seq += 1) {
        const chunk = all[off..@min(n, off + tls.max_ciphertext_inner_record_len - 1)];
        off += chunk.len;
        var inner: [tls.max_ciphertext_inner_record_len]u8 = undefined;
        @memcpy(inner[0..chunk.len], chunk);
        inner[chunk.len] = @backingInt(tls.ContentType.handshake);
        const pt = inner[0 .. chunk.len + 1];
        var rec: [@as(usize, tls.record_header_len) + tls.max_ciphertext_inner_record_len + P.AEAD.tag_length]u8 = undefined;
        rec[0] = @backingInt(tls.ContentType.application_data);
        mem.writeInt(u16, rec[1..3], @backingInt(tls.ProtocolVersion.tls_1_2), .big);
        mem.writeInt(u16, rec[3..5], @intCast(pt.len + P.AEAD.tag_length), .big);
        const nonce = nonce: {
            const V = @Vector(P.AEAD.nonce_length, u8);
            const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
            const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(seq)));
            break :nonce @as(V, iv) ^ operand;
        };
        P.AEAD.encrypt(rec[5..][0..pt.len], rec[5 + pt.len ..][0..P.AEAD.tag_length], pt, rec[0..5], nonce, key);
        try output.writeAll(rec[0 .. 5 + pt.len + P.AEAD.tag_length]);
    }
    crypto.secureZero(u8, all[0..n]);
}

/// zig-libs tlsclient: room in `output` for at least one full record. std's
/// `writableSliceGreedy` asserts the capacity after a rebase that cannot grow
/// the buffer (`defaultRebase`, e.g. a socket writer), so an `output` with a
/// buffer under `min_buffer_len` was a panic, UB in ReleaseFast; it is
/// `error.WriteFailed` here (`init` refuses it up front as BufferTooSmall).
fn outputSlice(output: *Writer) Writer.Error![]u8 {
    if (outputTooSmall(output)) return error.WriteFailed;
    return output.writableSliceGreedy(min_buffer_len);
}

/// An `output` whose buffer can never hold a full record: too small and not
/// grown by its rebase (a growing writer, `Writer.Allocating`, is fine).
fn outputTooSmall(output: *const Writer) bool {
    return output.buffer.len < min_buffer_len and output.vtable.rebase == &Writer.defaultRebase;
}

fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
    const c: *Client = @alignCast(@fieldParentPtr("writer", w));
    const output = c.output;
    const ciphertext_buf = try outputSlice(output);
    var ciphertext_end: usize = 0;
    var total_clear: usize = 0;
    var short = false;
    done: {
        {
            const buf = w.buffered();
            const prepared = prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
            total_clear += prepared.cleartext_len;
            ciphertext_end += prepared.ciphertext_end;
            if (prepared.cleartext_len < buf.len) {
                short = true;
                break :done;
            }
        }
        for (data[0 .. data.len - 1]) |buf| {
            const prepared = prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
            total_clear += prepared.cleartext_len;
            ciphertext_end += prepared.ciphertext_end;
            if (prepared.cleartext_len < buf.len) {
                short = true;
                break :done;
            }
        }
        const buf = data[data.len - 1];
        for (0..splat) |_| {
            const prepared = prepareCiphertextRecord(c, ciphertext_buf[ciphertext_end..], buf, .application_data);
            total_clear += prepared.cleartext_len;
            ciphertext_end += prepared.ciphertext_end;
            if (prepared.cleartext_len < buf.len) {
                short = true;
                break :done;
            }
        }
    }
    output.advance(ciphertext_end);
    const consumed = w.consume(total_clear);
    if (short and recordLimitReached(c)) {
        // What did go out has left the buffer; the rest never will.
        c.write_err = error.RecordLimit;
        return error.WriteFailed;
    }
    return consumed;
}

fn flush(w: *Writer) Writer.Error!void {
    // zig-libs tlsclient: every buffered byte, record by record. std sealed
    // what fit `output`'s free space once and then cleared the buffer, so a
    // `write_buffer` larger than that lost the rest without an error (no-panic
    // sweep 2026-10-28).
    while (w.end != 0) _ = try drain(w, &.{""}, 1);
}

/// Sends a `close_notify` alert, which is necessary for the server to
/// distinguish between a properly finished TLS session, or a truncation
/// attack.
pub fn end(c: *Client) Writer.Error!void {
    var unsent: Writer.Error!void = {};
    flush(&c.writer) catch |err| {
        // At the record limit the alert still goes out, and the caller
        // still hears that data did not.
        if (c.write_err == null) return err;
        unsent = err;
    };
    const output = c.output;
    const ciphertext_buf = try outputSlice(output);
    const prepared = prepareCiphertextRecord(c, ciphertext_buf, &tls.close_notify_alert, .alert);
    output.advance(prepared.ciphertext_end);
    return unsent;
}

/// Whether application data has stopped for good (`tls12_record_limit`).
fn recordLimitReached(c: *const Client) bool {
    if (c.tls_version != .tls_1_2 or c.write_seq < tls12_record_limit) return false;
    return switch (c.application_cipher) {
        inline else => |*p| @TypeOf(p.*).AEAD != crypto.aead.chacha_poly.ChaCha20Poly1305,
    };
}

fn prepareCiphertextRecord(
    c: *Client,
    ciphertext_buf: []u8,
    bytes: []const u8,
    inner_content_type: tls.ContentType,
) struct {
    ciphertext_end: usize,
    cleartext_len: usize,
} {
    // Due to the trailing inner content type byte in the ciphertext, we need
    // an additional buffer for storing the cleartext into before encrypting.
    var cleartext_buf: [max_ciphertext_len]u8 = undefined;
    var ciphertext_end: usize = 0;
    var bytes_i: usize = 0;
    switch (c.application_cipher) {
        inline else => |*p| switch (c.tls_version) {
            .tls_1_3 => {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);
                const overhead_len = tls.record_header_len + P.AEAD.tag_length + 1;
                while (true) {
                    const encrypted_content_len: u16 = @min(
                        bytes.len - bytes_i,
                        tls.max_ciphertext_inner_record_len,
                        ciphertext_buf.len -| (overhead_len + ciphertext_end),
                    );
                    if (encrypted_content_len == 0) return .{
                        .ciphertext_end = ciphertext_end,
                        .cleartext_len = bytes_i,
                    };
                    // zig-libs tlsclient: a due KeyUpdate goes first, under
                    // the current key; the record after it uses the next.
                    // The request is taken BEFORE the KeyUpdate is sealed: one
                    // that arrives meanwhile stays set and is answered by
                    // the next record.
                    const asked = c.key_update_pending.swap(false, .acq_rel);
                    if (asked or c.write_seq >= key_update_after) {
                        const ku_len = tls.record_header_len + 4 + 1 + 1 + P.AEAD.tag_length;
                        if (ciphertext_buf.len - ciphertext_end < ku_len + overhead_len + 1) {
                            // Not sent: still due.
                            c.key_update_pending.store(true, .release);
                            return .{
                                .ciphertext_end = ciphertext_end,
                                .cleartext_len = bytes_i,
                            };
                        }
                        ciphertext_end += sealRecord13(P, pv, c.write_seq, ciphertext_buf[ciphertext_end..], &.{ @backingInt(tls.HandshakeType.key_update), 0, 0, 1, @backingInt(tls.KeyUpdateRequest.update_not_requested) }, .handshake);
                        // RFC 8446 §7.2 (`tls13.keyschedule`, in place).
                        KS.nextApplicationTrafficSecret(P.Hkdf, &pv.client_secret, &pv.client_secret);
                        if (c.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                            .counter = key_log.clientCounter(),
                            .client_random = &key_log.client_random,
                        }, .{
                            .CLIENT_TRAFFIC_SECRET = &pv.client_secret,
                        });
                        KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &pv.client_key, &pv.client_iv, &pv.client_secret);
                        c.write_seq = 0;
                        continue; // re-size the content against the space left
                    }

                    @memcpy(cleartext_buf[0..encrypted_content_len], bytes[bytes_i..][0..encrypted_content_len]);
                    cleartext_buf[encrypted_content_len] = @backingInt(inner_content_type);
                    bytes_i += encrypted_content_len;
                    const ciphertext_len = encrypted_content_len + 1;
                    const cleartext = cleartext_buf[0..ciphertext_len];

                    const ad = ciphertext_buf[ciphertext_end..][0..tls.record_header_len];
                    ad.* = .{@backingInt(tls.ContentType.application_data)} ++
                        int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                        int(u16, @intCast(ciphertext_len + P.AEAD.tag_length));
                    ciphertext_end += ad.len;
                    const ciphertext = ciphertext_buf[ciphertext_end..][0..ciphertext_len];
                    ciphertext_end += ciphertext_len;
                    const auth_tag = ciphertext_buf[ciphertext_end..][0..P.AEAD.tag_length];
                    ciphertext_end += auth_tag.len;
                    const nonce = nonce: {
                        const V = @Vector(P.AEAD.nonce_length, u8);
                        const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                        const operand: V = pad ++ mem.toBytes(big(c.write_seq));
                        break :nonce @as(V, pv.client_iv) ^ operand;
                    };
                    P.AEAD.encrypt(ciphertext, auth_tag, cleartext, ad, nonce, pv.client_key);
                    c.write_seq += 1; // zig-libs tlsclient: a KeyUpdate is due at key_update_after (above)
                }
            },
            .tls_1_2 => {
                const pv = &p.tls_1_2;
                const P = @TypeOf(p.*);
                const overhead_len = tls.record_header_len + P.record_iv_length + P.mac_length;
                while (true) {
                    const message_len: u16 = @min(
                        bytes.len - bytes_i,
                        tls.max_ciphertext_inner_record_len,
                        ciphertext_buf.len -| (overhead_len + ciphertext_end),
                    );
                    if (message_len == 0) return .{
                        .ciphertext_end = ciphertext_end,
                        .cleartext_len = bytes_i,
                    };
                    // zig-libs tlsclient: application data stops at the
                    // record limit; an alert goes out whatever the count.
                    if (inner_content_type == .application_data and recordLimitReached(c)) return .{
                        .ciphertext_end = ciphertext_end,
                        .cleartext_len = bytes_i,
                    };

                    @memcpy(cleartext_buf[0..message_len], bytes[bytes_i..][0..message_len]);
                    bytes_i += message_len;
                    const cleartext = cleartext_buf[0..message_len];

                    const record_header = ciphertext_buf[ciphertext_end..][0..tls.record_header_len];
                    ciphertext_end += tls.record_header_len;
                    record_header.* = .{@backingInt(inner_content_type)} ++
                        int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
                        int(u16, @intCast(P.record_iv_length + message_len + P.mac_length));
                    const ad = mem.toBytes(big(c.write_seq)) ++ record_header[0 .. 1 + 2] ++ int(u16, message_len);
                    const record_iv = ciphertext_buf[ciphertext_end..][0..P.record_iv_length];
                    ciphertext_end += P.record_iv_length;
                    const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                        const V = @Vector(P.AEAD.nonce_length, u8);
                        const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                        const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(c.write_seq)));
                        break :nonce @as(V, pv.client_write_IV ++ pv.client_salt) ^ operand;
                    };
                    record_iv.* = nonce[P.fixed_iv_length..].*;
                    const ciphertext = ciphertext_buf[ciphertext_end..][0..message_len];
                    ciphertext_end += message_len;
                    const auth_tag = ciphertext_buf[ciphertext_end..][0..P.mac_length];
                    ciphertext_end += P.mac_length;
                    P.AEAD.encrypt(ciphertext, auth_tag, cleartext, ad, nonce, pv.client_write_key);
                    c.write_seq += 1; // TLS 1.2 has no key update: `tls12_record_limit`
                }
            },
            else => unreachable,
        },
    }
}

/// zig-libs tlsclient: one TLS 1.3 record holding `content` of type `ct`,
/// sealed with sequence number `seq`; returns the bytes written.
fn sealRecord13(comptime P: type, pv: anytype, seq: u64, out: []u8, content: []const u8, ct: tls.ContentType) usize {
    var clear: [16]u8 = undefined;
    @memcpy(clear[0..content.len], content);
    clear[content.len] = @backingInt(ct);
    const clen = content.len + 1;
    const ad = out[0..tls.record_header_len];
    ad.* = .{@backingInt(tls.ContentType.application_data)} ++
        int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)) ++
        int(u16, @intCast(clen + P.AEAD.tag_length));
    const nonce = nonce: {
        const V = @Vector(P.AEAD.nonce_length, u8);
        const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
        const operand: V = pad ++ mem.toBytes(big(seq));
        break :nonce @as(V, pv.client_iv) ^ operand;
    };
    P.AEAD.encrypt(out[ad.len..][0..clen], out[ad.len + clen ..][0..P.AEAD.tag_length], clear[0..clen], ad, nonce, pv.client_key);
    return ad.len + clen + P.AEAD.tag_length;
}

pub fn eof(c: Client) bool {
    return c.received_close_notify;
}

fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
    // This function writes exclusively to the buffer.
    _ = w;
    _ = limit;
    const c: *Client = @alignCast(@fieldParentPtr("reader", r));
    return readIndirect(c);
}

fn readVec(r: *Reader, data: [][]u8) Reader.Error!usize {
    // This function writes exclusively to the buffer.
    _ = data;
    const c: *Client = @alignCast(@fieldParentPtr("reader", r));
    return readIndirect(c);
}

fn readIndirect(c: *Client) Reader.Error!usize {
    const r = &c.reader;
    if (c.eof()) return error.EndOfStream;
    const input = c.input;
    // If at least one full encrypted record is not buffered, read once.
    const record_header = input.peek(tls.record_header_len) catch |err| switch (err) {
        error.EndOfStream => {
            // This is either a truncation attack, a bug in the server, or an
            // intentional omission of the close_notify message due to truncation
            // detection handled above the TLS layer.
            if (c.allow_truncation_attacks) {
                c.received_close_notify = true;
                return error.EndOfStream;
            } else {
                return failRead(c, error.TlsConnectionTruncated);
            }
        },
        error.ReadFailed => return error.ReadFailed,
    };
    const ct: tls.ContentType = @fromBackingInt(@intCast(record_header[0]));
    const legacy_version = mem.readInt(u16, record_header[1..][0..2], .big);
    _ = legacy_version;
    const record_len = mem.readInt(u16, record_header[3..][0..2], .big);
    if (record_len > max_ciphertext_len) return failRead(c, error.TlsRecordOverflow);
    const record_end = 5 + record_len;
    if (record_end > input.buffered().len) {
        input.fillMore() catch |err| switch (err) {
            error.EndOfStream => return failRead(c, error.TlsConnectionTruncated),
            error.ReadFailed => return error.ReadFailed,
        };
        if (record_end > input.buffered().len) return 0;
    }

    const cleartext_len, const inner_ct: tls.ContentType = cleartext: switch (c.application_cipher) {
        inline else => |*p| switch (c.tls_version) {
            .tls_1_3 => {
                const pv = &p.tls_1_3;
                const P = @TypeOf(p.*);
                // zig-libs tlsclient: std subtracted unchecked -- a record
                // shorter than the tag underflowed (TLSCLIENT_FUZZ, 2026-10-13).
                if (record_len < P.AEAD.tag_length) return failRead(c, error.TlsBadLength);
                const ad = input.take(tls.record_header_len) catch unreachable; // already peeked
                const ciphertext_len = record_len - P.AEAD.tag_length;
                if (ciphertext_len > max_plaintext_len + 1) return failRead(c, error.TlsRecordOverflow);
                const ciphertext = input.take(ciphertext_len) catch unreachable; // already peeked
                const auth_tag = (input.takeArray(P.AEAD.tag_length) catch unreachable).*; // already peeked
                const nonce = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                    const operand: V = pad ++ mem.toBytes(big(c.read_seq));
                    break :nonce @as(V, pv.server_iv) ^ operand;
                };
                if (!rebase(r, ciphertext.len)) return failRead(c, error.TlsRecordOverflow);
                const cleartext = r.buffer[r.end..][0..ciphertext.len];
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.server_key) catch
                    return failRead(c, error.TlsBadRecordMac);
                // TODO use scalar, non-slice version
                const msg = mem.trimEnd(u8, cleartext, "\x00");
                // zig-libs tlsclient: RFC 8446 §5.4 -- no non-zero octet (no
                // content type) is unexpected_message; std indexed msg[-1].
                if (msg.len == 0) return failRead(c, error.TlsUnexpectedMessage);
                break :cleartext .{ msg.len - 1, @fromBackingInt(@intCast(msg[msg.len - 1])) };
            },
            .tls_1_2 => {
                const pv = &p.tls_1_2;
                const P = @TypeOf(p.*);
                // zig-libs tlsclient: checked, as the handshake path already was.
                if (record_len < P.record_iv_length + P.mac_length) return failRead(c, error.TlsBadLength);
                const message_len: u16 = record_len - @as(u16, P.record_iv_length + P.mac_length);
                if (message_len > max_plaintext_len) return failRead(c, error.TlsRecordOverflow);
                const ad_header = input.take(tls.record_header_len) catch unreachable; // already peeked
                const ad = mem.toBytes(big(c.read_seq)) ++
                    ad_header[0 .. 1 + 2] ++
                    mem.toBytes(big(message_len));
                const record_iv = (input.takeArray(P.record_iv_length) catch unreachable).*; // already peeked
                const masked_read_seq = c.read_seq &
                    comptime std.math.shl(u64, std.math.maxInt(u64), 8 * P.record_iv_length);
                const nonce: [P.AEAD.nonce_length]u8 = nonce: {
                    const V = @Vector(P.AEAD.nonce_length, u8);
                    const pad = @as([P.AEAD.nonce_length - 8]u8, @splat(0));
                    const operand: V = pad ++ @as([8]u8, @bitCast(@byteSwap(masked_read_seq)));
                    break :nonce @as(V, pv.server_write_IV ++ record_iv) ^ operand;
                };
                const ciphertext = input.take(message_len) catch unreachable; // already peeked
                const auth_tag = (input.takeArray(P.mac_length) catch unreachable).*; // already peeked
                if (!rebase(r, ciphertext.len)) return failRead(c, error.TlsRecordOverflow);
                const cleartext = r.buffer[r.end..][0..ciphertext.len];
                P.AEAD.decrypt(cleartext, ciphertext, auth_tag, ad, nonce, pv.server_write_key) catch
                    return failRead(c, error.TlsBadRecordMac);
                break :cleartext .{ cleartext.len, ct };
            },
            else => unreachable,
        },
    };
    const cleartext = r.buffer[r.end..][0..cleartext_len];
    c.read_seq = std.math.add(u64, c.read_seq, 1) catch return failRead(c, error.TlsSequenceOverflow);
    switch (inner_ct) {
        .alert => {
            if (cleartext.len != 2) return failRead(c, error.TlsDecodeError);
            const alert: tls.Alert = .{
                .level = @fromBackingInt(@intCast(cleartext[0])),
                .description = @fromBackingInt(@intCast(cleartext[1])),
            };
            switch (alert.description) {
                .close_notify => {
                    c.received_close_notify = true;
                    return 0;
                },
                .user_canceled => {
                    // TODO: handle server-side closures
                    return failRead(c, error.TlsUnexpectedMessage);
                },
                else => {
                    c.alert = alert;
                    return failRead(c, error.TlsAlert);
                },
            }
        },
        .handshake => {
            var ct_i: usize = 0;
            while (true) {
                // zig-libs tlsclient: a handshake message needs its 4-octet
                // header; std indexed an empty or short fragment unchecked
                // (RFC 8446 §6.2: decode_error).
                if (cleartext.len - ct_i < 4) return failRead(c, error.TlsDecodeError);
                const handshake_type: tls.HandshakeType = @fromBackingInt(@intCast(cleartext[ct_i]));
                ct_i += 1;
                const handshake_len = mem.readInt(u24, cleartext[ct_i..][0..3], .big);
                ct_i += 3;
                const next_handshake_i = ct_i + handshake_len;
                if (next_handshake_i > cleartext.len) return failRead(c, error.TlsBadLength);
                const handshake = cleartext[ct_i..next_handshake_i];
                switch (handshake_type) {
                    // zig-libs tlsclient: kept for resumption when a cache is
                    // configured (std ignored them).
                    .new_session_ticket => c.storeTicket(handshake),
                    .key_update => {
                        // zig-libs tlsclient: RFC 8446 §4.6.3 -- KeyUpdate exists in
                        // TLS 1.3 only (std touched the inactive `tls_1_3` union field
                        // on a 1.2 connection: unexpected_message) and its body is
                        // exactly one octet (decode_error; std 0.17 has this check).
                        // Both before any key or sequence number is switched.
                        if (c.tls_version != .tls_1_3) return failRead(c, error.TlsUnexpectedMessage);
                        if (handshake.len != 1) return failRead(c, error.TlsDecodeError);
                        // zig-libs tlsclient: RFC 8446 §5.1 -- handshake messages
                        // MUST NOT span a key change, so a KeyUpdate ends its
                        // record (unexpected_message; Go refuses it too). It
                        // also bounds the work: a 16 KiB record held ~3,270
                        // KeyUpdates, three HKDF expansions each (sweep F8).
                        if (next_handshake_i != cleartext.len) return failRead(c, error.TlsUnexpectedMessage);
                        switch (c.application_cipher) {
                            inline else => |*p| {
                                const pv = &p.tls_1_3;
                                const P = @TypeOf(p.*);
                                // RFC 8446 §7.2 (`tls13.keyschedule`, in place).
                                KS.nextApplicationTrafficSecret(P.Hkdf, &pv.server_secret, &pv.server_secret);
                                if (c.ssl_key_log) |key_log| logSecrets(key_log.writer, .{
                                    .counter = key_log.serverCounter(),
                                    .client_random = &key_log.client_random,
                                }, .{
                                    .SERVER_TRAFFIC_SECRET = &pv.server_secret,
                                });
                                KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &pv.server_key, &pv.server_iv, &pv.server_secret);
                            },
                        }
                        c.read_seq = 0;

                        switch (@as(tls.KeyUpdateRequest, @fromBackingInt(@intCast(handshake[0])))) {
                            // zig-libs tlsclient: RFC 8446 §4.6.3 -- answer with a
                            // KeyUpdate of our own before our next record, and
                            // switch keys only then. std switched at once and sent
                            // nothing, so the server kept our old key and refused
                            // our next record (bad_record_mac).
                            .update_requested => c.key_update_pending.store(true, .release),
                            .update_not_requested => {},
                            _ => return failRead(c, error.TlsIllegalParameter),
                        }
                    },
                    else => return failRead(c, error.TlsUnexpectedMessage),
                }
                ct_i = next_handshake_i;
                if (ct_i >= cleartext.len) break;
            }
            return 0;
        },
        .application_data => {
            r.end += cleartext.len;
            return 0;
        },
        else => return failRead(c, error.TlsUnexpectedMessage),
    }
}

/// Room for `capacity` octets after the plaintext the caller still has
/// buffered. zig-libs tlsclient: false when there is none, and the caller
/// fails the read (record_overflow). std asserted it: a `peek`/`fill` of
/// more than is buffered, with over `min_buffer_len - capacity` octets still
/// buffered, met by a full-size record, panicked in safe builds and wrote
/// the plaintext past `read_buffer` in ReleaseFast (audit 2026-10-19).
fn rebase(r: *Reader, capacity: usize) bool {
    if (r.buffer.len - r.end >= capacity) return true;
    const data = r.buffer[r.seek..r.end];
    if (r.buffer.len - data.len < capacity) return false;
    @memmove(r.buffer[0..data.len], data);
    r.seek = 0;
    r.end = data.len;
    return true;
}

fn failRead(c: *Client, err: ReadError) error{ReadFailed} {
    c.read_err = err;
    return error.ReadFailed;
}

fn logSecrets(w: *Writer, context: anytype, secrets: anytype) void {
    inline for (@typeInfo(@TypeOf(secrets)).@"struct".field_names) |field_name| w.print("{s}" ++
        (if (@hasField(@TypeOf(context), "counter")) "_{d}" else "") ++ " {x} {x}\n", .{field_name} ++
        (if (@hasField(@TypeOf(context), "counter")) .{context.counter} else .{}) ++ .{
        context.client_random,
        @field(secrets, field_name),
    }) catch {};
}

fn big(x: anytype) @TypeOf(x) {
    return switch (native_endian) {
        .big => x,
        .little => @byteSwap(x),
    };
}

/// zig-libs tlsclient: Go's `defaultCurvePreferences` (1.26.12, Go
/// `CurvePreferences`): the ML-KEM hybrids first, then P-384 and P-521 ahead
/// of X25519 and P-256 (Go 1.28, backported to 1.26.12: a contingency after
/// the NSA advisory of 2026-12-02). Every group listed, key shares for the
/// two Go sends; the others are reached through a HelloRetryRequest.
pub const default_groups = [_]tls.NamedGroup{ .x25519_ml_kem768, secp256r1_mlkem768, secp384r1_mlkem1024, .secp384r1, .secp521r1, .x25519, .secp256r1 };
/// The groups this client can do ECDHE/KEM with: the defaults and, on
/// request, standalone ML-KEM-1024 (2026-12-03; OpenSSL 3.5 serves it, Go,
/// rustls and BoringSSL do not list it by default -- a 1568-octet share each
/// way), CNSA 2.0's key establishment: `.groups = &.{tlsclient.Client.mlkem1024}`
/// leaves no elliptic curve in the key exchange.
pub const supported_groups = default_groups ++ [_]tls.NamedGroup{mlkem1024};
/// draft-ietf-tls-mlkem: ML-KEM-1024 alone (std has no name for it).
pub const mlkem1024: tls.NamedGroup = @fromBackingInt(0x0202);
/// draft-ietf-tls-ecdhe-mlkem: P-256 + ML-KEM-768 and P-384 + ML-KEM-1024,
/// the ECDH share first (std names 0x11EB `secp256r1_ml_kem256`).
pub const secp256r1_mlkem768: tls.NamedGroup = @fromBackingInt(0x11eb);
pub const secp384r1_mlkem1024: tls.NamedGroup = @fromBackingInt(0x11ed);
/// Go 1.26.12's initial shares with its default groups: X25519MLKEM768 and a
/// standalone P-384 (no standalone X25519 any more).
pub const default_key_share_groups = [_]tls.NamedGroup{ .x25519_ml_kem768, .secp384r1 };
/// std's ClientHello shape: these groups, a share for each.
pub const std_groups = [_]tls.NamedGroup{ .x25519_ml_kem768, .secp256r1, .secp384r1, .x25519 };

fn groupSupported(g: tls.NamedGroup) bool {
    return mem.findScalar(tls.NamedGroup, &supported_groups, g) != null;
}

const KeyShare = struct {
    /// The decapsulation key of the ML-KEM share made last: 8 KiB (768) or 12
    /// KiB (1024) with its expanded matrix, so there is room for one. A hello
    /// with shares of both sizes and a server that picks the other one cost a
    /// second key generation (`kem768`, `kem1024`). With a whole key pair for
    /// each size a `QuicClient` was 52 KiB, over what an allocator serves
    /// without `mmap` (`std.heap.smp_allocator`: 32 KiB).
    kem: union(enum) {
        none,
        mlkem768: mlkem.MLKem768.SecretKey,
        mlkem1024: mlkem.MLKem1024.SecretKey,
    },
    secp256r1_kp: crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair,
    secp384r1_kp: p384.EcdsaP384Sha384.KeyPair,
    secp521r1_kp: p521.EcdsaP521Sha512.KeyPair,
    /// zig-libs tlsclient: `ct25519`'s X25519 (std's bytes and shape): the
    /// public key from a fixed-base comb, the shared secret on a MULX/ADX
    /// ladder -- std's two Montgomery ladders were ~18 % of the client's CPU.
    x25519_kp: ct25519.X25519.KeyPair,
    /// zig-libs tlsclient: each share's wire encoding, made once at
    /// generation. The ClientHello (and a TLS 1.2 ClientKeyExchange) used to
    /// re-encode the NIST keys, a field inversion each -- on std's slow P-256
    /// `divstep` for P-256. The lone groups and the hybrids share theirs: a
    /// hybrid's share is its two parts one after the other.
    shares768: extern struct {
        p256: [65]u8,
        ml_kem: [mlkem.MLKem768.PublicKey.encoded_length]u8,
        x25519: [crypto.dh.X25519.public_length]u8,
    },
    shares1024: extern struct {
        p384: [97]u8,
        ml_kem: [mlkem.MLKem1024.PublicKey.encoded_length]u8,
    },
    secp521r1_sec1: [133]u8,
    /// zig-libs tlsclient: which key pairs exist. A pair is generated when a
    /// share is offered or a server picks its group (HelloRetryRequest, TLS
    /// 1.2 ServerKeyExchange), so a handshake pays only for what it uses.
    have_ml_kem: bool = false,
    have_ml_kem768: bool = false,
    have_ml_kem1024: bool = false,
    have_p256_hybrid: bool = false,
    have_p384_hybrid: bool = false,
    have_x25519: bool = false,
    have_p256: bool = false,
    have_p384: bool = false,
    have_p521: bool = false,
    /// `Options.entropy[64..240]`; read only during `init` (over QUIC until the
    /// ServerHello), by `ensure` and `exchange`.
    seed: *const [176]u8,
    sk_buf: [sk_max_len]u8,
    sk_len: std.math.IntFittingRange(0, sk_max_len),

    const sk_max_len = @max(
        crypto.dh.X25519.shared_length + mlkem.MLKem768.shared_length,
        48 + mlkem.MLKem1024.shared_length, // SecP384r1MLKEM1024
        crypto.ecc.P256.scalar.encoded_length,
        crypto.ecc.P384.scalar.encoded_length,
        66, // P-521 x
        crypto.dh.X25519.shared_length,
    );

    pub fn init(seed: *const [176]u8) KeyShare {
        return .{
            .kem = .none,
            .secp256r1_kp = undefined,
            .secp384r1_kp = undefined,
            .secp521r1_kp = undefined,
            .x25519_kp = undefined,
            .shares768 = undefined,
            .shares1024 = undefined,
            .secp521r1_sec1 = undefined,
            .seed = seed,
            .sk_buf = undefined,
            .sk_len = 0,
        };
    }

    /// Generate the key pair(s) `group` needs, once. The seeds are std's
    /// (ML-KEM 0..64, P-256 64..96, P-384 96..144, X25519 144..176), so a
    /// std-shaped hello carries std's keys; P-521, which std lacks, takes an
    /// HKDF expansion of the whole seed.
    // burn-arms-ok: not for callers of the module (`internal`): `init` and `QuicClient` run it under their burn.
    pub fn ensure(ks: *KeyShare, group: tls.NamedGroup) error{ IdentityElement, TlsIllegalParameter }!void {
        switch (group) {
            .x25519_ml_kem768 => {
                try ks.ensure(.x25519);
                if (ks.have_ml_kem) return;
                ks.ensureMlKem768();
                ks.shares768.x25519 = ks.x25519_kp.public_key;
                ks.have_ml_kem = true;
            },
            // zig-libs tlsclient: Go 1.26's NIST hybrids, the ECDH share
            // first; the ECDH and ML-KEM-768 key pairs are the ones the
            // lone groups use (as Go shares the X25519 key between
            // X25519MLKEM768 and X25519).
            secp256r1_mlkem768 => {
                try ks.ensure(.secp256r1);
                if (ks.have_p256_hybrid) return;
                ks.ensureMlKem768();
                ks.have_p256_hybrid = true;
            },
            secp384r1_mlkem1024 => {
                try ks.ensure(.secp384r1);
                if (ks.have_p384_hybrid) return;
                ks.ensureMlKem1024();
                ks.have_p384_hybrid = true;
            },
            // The same ML-KEM-1024 key pair as SecP384r1MLKEM1024's.
            mlkem1024 => ks.ensureMlKem1024(),
            .x25519 => if (!ks.have_x25519) {
                try ct25519.X25519.KeyPair.generateDeterministicInto(&ks.x25519_kp, ks.seed[144..176]);
                ks.have_x25519 = true;
            },
            // zig-libs tlsclient: std's key pairs, byte for byte, with the
            // public keys from fixed-base combs (keygen.zig: p256's, p384's) —
            // std's `basePoint.mul` for these two was ~2/3 of the client's CPU.
            .secp256r1 => if (!ks.have_p256) {
                ks.secp256r1_kp = try keygen.keyPairP256(ks.seed[64..96].*, &ks.shares768.p256);
                ks.have_p256 = true;
            },
            .secp384r1 => if (!ks.have_p384) {
                ks.secp384r1_kp = try keygen.keyPairP384(ks.seed[96..144].*);
                ks.shares1024.p384 = ks.secp384r1_kp.public_key.toUncompressedSec1();
                ks.have_p384 = true;
            },
            .secp521r1 => if (!ks.have_p521) {
                const Hkdf = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(sha2.Sha512));
                var prk = Hkdf.extract("zig-libs tlsclient P-521 key share", ks.seed);
                defer crypto.secureZero(u8, &prk);
                var s: [p521.EcdsaP521Sha512.KeyPair.seed_length]u8 = undefined;
                defer crypto.secureZero(u8, &s);
                Hkdf.expand(&s, "", prk);
                p521.EcdsaP521Sha512.KeyPair.generateDeterministicInto(&ks.secp521r1_kp, &s) catch return error.IdentityElement;
                ks.secp521r1_sec1 = ks.secp521r1_kp.public_key.toUncompressedSec1();
                ks.have_p521 = true;
            },
            else => return error.TlsIllegalParameter,
        }
    }

    /// The ML-KEM-768 key pair, once.
    fn ensureMlKem768(ks: *KeyShare) void {
        if (ks.have_ml_kem768) return;
        ks.makeMlKem768();
        ks.have_ml_kem768 = true;
    }

    /// The ML-KEM-1024 key pair, once.
    fn ensureMlKem1024(ks: *KeyShare) void {
        if (ks.have_ml_kem1024) return;
        ks.makeMlKem1024();
        ks.have_ml_kem1024 = true;
    }

    /// The decapsulation key of the share sent, made again if the other size
    /// has taken its place.
    fn kem768(ks: *KeyShare) *const mlkem.MLKem768.SecretKey {
        if (ks.kem != .mlkem768) ks.makeMlKem768();
        return &ks.kem.mlkem768;
    }

    fn kem1024(ks: *KeyShare) *const mlkem.MLKem1024.SecretKey {
        if (ks.kem != .mlkem1024) ks.makeMlKem1024();
        return &ks.kem.mlkem1024;
    }

    /// `kem` and the encoded public key, from std's seed 0..64.
    fn makeMlKem768(ks: *KeyShare) void {
        ks.kem = .{ .mlkem768 = undefined };
        makeMlKem(mlkem.MLKem768, &ks.kem.mlkem768, &ks.shares768.ml_kem, ks.seed[0..64]);
    }

    /// As `makeMlKem768`; std's seed layout has no place for this one, so an
    /// HKDF expansion of the whole seed, as P-521's.
    fn makeMlKem1024(ks: *KeyShare) void {
        const Hkdf = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(sha2.Sha512));
        var prk = Hkdf.extract("zig-libs tlsclient ML-KEM-1024 key share", ks.seed);
        defer crypto.secureZero(u8, &prk);
        var s: [64]u8 = undefined;
        defer crypto.secureZero(u8, &s);
        Hkdf.expand(&s, "", prk);
        ks.kem = .{ .mlkem1024 = undefined };
        makeMlKem(mlkem.MLKem1024, &ks.kem.mlkem1024, &ks.shares1024.ml_kem, &s);
    }

    /// The pair is as large as the two keys kept of it and the matrix twice:
    /// a frame of its own.
    noinline fn makeMlKem(comptime K: type, sk: *K.SecretKey, public: *[K.PublicKey.encoded_length]u8, seed: *const [64]u8) void {
        var kp: K.KeyPair = undefined;
        defer crypto.secureZero(u8, mem.asBytes(&kp.secret_key));
        K.KeyPair.generateDeterministicInto(&kp, seed);
        public.* = kp.public_key.toBytes();
        sk.* = kp.secret_key;
    }

    fn has(ks: *const KeyShare, group: tls.NamedGroup) bool {
        return switch (group) {
            .x25519_ml_kem768 => ks.have_ml_kem,
            secp256r1_mlkem768 => ks.have_p256_hybrid,
            secp384r1_mlkem1024 => ks.have_p384_hybrid,
            mlkem1024 => ks.have_ml_kem1024,
            .x25519 => ks.have_x25519,
            .secp256r1 => ks.have_p256,
            .secp384r1 => ks.have_p384,
            .secp521r1 => ks.have_p521,
            else => false,
        };
    }

    /// The key_share / ClientKeyExchange bytes of a generated group.
    /// secret-api-ok: a borrowed view of a public key.
    pub fn publicKey(ks: *const KeyShare, group: tls.NamedGroup) []const u8 {
        assert(ks.has(group));
        return switch (group) {
            .x25519_ml_kem768 => mem.asBytes(&ks.shares768)[65..],
            secp256r1_mlkem768 => mem.asBytes(&ks.shares768)[0 .. 65 + mlkem.MLKem768.PublicKey.encoded_length],
            secp384r1_mlkem1024 => mem.asBytes(&ks.shares1024),
            mlkem1024 => &ks.shares1024.ml_kem,
            .x25519 => &ks.x25519_kp.public_key,
            .secp256r1 => &ks.shares768.p256,
            .secp384r1 => &ks.shares1024.p384,
            .secp521r1 => &ks.secp521r1_sec1,
            else => unreachable,
        };
    }

    // burn-arms-ok: as `ensure`.
    pub fn exchange(
        ks: *KeyShare,
        named_group: tls.NamedGroup,
        server_pub_key: []const u8,
    ) error{ TlsIllegalParameter, TlsDecryptFailure }!void {
        // zig-libs tlsclient: a group we hold no key for (no share offered,
        // none generated) is the server's error.
        if (!ks.has(named_group)) return error.TlsIllegalParameter;
        switch (named_group) {
            .x25519_ml_kem768 => {
                const hksl = mlkem.MLKem768.ciphertext_length;
                const xksl = hksl + crypto.dh.X25519.public_length;
                if (server_pub_key.len != xksl) return error.TlsIllegalParameter;

                // mlkem's decaps is infallible (implicit rejection), so no error to map.
                ks.kem768().decapsInto(server_pub_key[0..hksl], ks.sk_buf[0..32]);
                const xsk = ct25519.X25519.scalarmult(ks.x25519_kp.secret_key, server_pub_key[hksl..xksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(ks.sk_buf[32..][0..xsk.len], &xsk);
                ks.sk_len = 32 + xsk.len;
            },
            secp256r1_mlkem768 => {
                // ECDH share (65) ‖ ML-KEM-768 ciphertext; secret ECDH x ‖ ML-KEM.
                const ct_len = mlkem.MLKem768.ciphertext_length;
                if (server_pub_key.len != 65 + ct_len) return error.TlsIllegalParameter;
                try ks.exchange(.secp256r1, server_pub_key[0..65]);
                ks.kem768().decapsInto(server_pub_key[65..][0..ct_len], ks.sk_buf[32..][0..32]);
                ks.sk_len = 32 + 32;
            },
            secp384r1_mlkem1024 => {
                const ct_len = mlkem.MLKem1024.ciphertext_length;
                if (server_pub_key.len != 97 + ct_len) return error.TlsIllegalParameter;
                try ks.exchange(.secp384r1, server_pub_key[0..97]);
                ks.kem1024().decapsInto(server_pub_key[97..][0..ct_len], ks.sk_buf[48..][0..32]);
                ks.sk_len = 48 + 32;
            },
            mlkem1024 => {
                // The ML-KEM-1024 ciphertext; the secret is ML-KEM's 32 octets.
                const ct_len = mlkem.MLKem1024.ciphertext_length;
                if (server_pub_key.len != ct_len) return error.TlsIllegalParameter;
                ks.kem1024().decapsInto(server_pub_key[0..ct_len], ks.sk_buf[0..32]);
                ks.sk_len = 32;
            },
            .secp256r1 => {
                const PublicKey = crypto.sign.ecdsa.EcdsaP256Sha256.PublicKey;
                const pk = PublicKey.fromSec1(server_pub_key) catch return error.TlsDecryptFailure;
                // zig-libs tlsclient: `mul`, not std's `mulPublic` — that one is
                // variable-time ("for a *PUBLIC* scalar") and this scalar is our
                // ephemeral ECDHE secret.
                const mul = pk.p.mul(ks.secp256r1_kp.secret_key.bytes, .big) catch
                    return error.TlsDecryptFailure;
                const sk = mul.affineCoordinates().x.toBytes(.big);
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            .secp384r1 => {
                // zig-libs tlsclient: the `p384` module's ECDH — constant time
                // in our ephemeral secret, burned, shared x into `sk_buf`
                // directly. Refuses what std's `fromSec1` + `mul` refused (an
                // off-curve or identity point, an identity product).
                p384.ecdhInto(ks.sk_buf[0..48], &ks.secp384r1_kp.secret_key.bytes, server_pub_key) catch
                    return error.TlsDecryptFailure;
                ks.sk_len = 48;
            },
            .secp521r1 => {
                // zig-libs tlsclient: P-521 (std has none) through `p521`.
                p521.ecdhInto(ks.sk_buf[0..66], &ks.secp521r1_kp.secret_key.bytes, server_pub_key) catch
                    return error.TlsDecryptFailure;
                ks.sk_len = 66;
            },
            .x25519 => {
                const ksl = crypto.dh.X25519.public_length;
                if (server_pub_key.len != ksl) return error.TlsIllegalParameter;
                const sk = ct25519.X25519.scalarmult(ks.x25519_kp.secret_key, server_pub_key[0..ksl].*) catch
                    return error.TlsDecryptFailure;
                @memcpy(ks.sk_buf[0..sk.len], &sk);
                ks.sk_len = sk.len;
            },
            else => return error.TlsIllegalParameter,
        }
    }

    /// Every private key and the shared secret zeroed; no pair exists after,
    /// and no `seed` to make one from until the caller sets it.
    pub fn wipe(ks: *KeyShare) void {
        crypto.secureZero(u8, mem.asBytes(ks));
    }

    pub fn getSharedSecret(ks: *const KeyShare) ?[]const u8 {
        return if (ks.sk_len > 0) ks.sk_buf[0..ks.sk_len] else null;
    }
};

fn SchemeEcdsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .ecdsa_secp256r1_sha256 => crypto.sign.ecdsa.EcdsaP256Sha256,
        .ecdsa_secp384r1_sha384 => crypto.sign.ecdsa.EcdsaP384Sha384,
        else => @compileError("bad scheme"),
    };
}

fn SchemeRsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256,
        .rsa_pkcs1_sha384,
        .rsa_pkcs1_sha512,
        .rsa_pkcs1_sha1,
        => Certificate.rsa.PKCS1v1_5Signature,
        .rsa_pss_rsae_sha256,
        .rsa_pss_rsae_sha384,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha256,
        .rsa_pss_pss_sha384,
        .rsa_pss_pss_sha512,
        => Certificate.rsa.PSSSignature,
        else => @compileError("bad scheme"),
    };
}

fn SchemeEddsa(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .ed25519 => crypto.sign.Ed25519,
        else => @compileError("bad scheme"),
    };
}

fn SchemeHash(comptime scheme: tls.SignatureScheme) type {
    return switch (scheme) {
        .rsa_pkcs1_sha256,
        .ecdsa_secp256r1_sha256,
        .rsa_pss_rsae_sha256,
        .rsa_pss_pss_sha256,
        => SignatureHashOf(.sha256),
        .rsa_pkcs1_sha384,
        .ecdsa_secp384r1_sha384,
        .rsa_pss_rsae_sha384,
        .rsa_pss_pss_sha384,
        => SignatureHashOf(.sha384),
        .rsa_pkcs1_sha512,
        .ecdsa_secp521r1_sha512,
        .rsa_pss_rsae_sha512,
        .rsa_pss_pss_sha512,
        => SignatureHashOf(.sha512),
        .rsa_pkcs1_sha1,
        .ecdsa_sha1,
        => crypto.hash.Sha1,
        else => @compileError("bad scheme"),
    };
}

/// The curve of an ECDSA server key, by its SEC1 encoding's length
/// (uncompressed or compressed); the three TLS curves differ in all four.
const EcCurve = enum {
    p256,
    p384,
    p521,

    fn ofSec1(sec1: []const u8) ?EcCurve {
        return switch (sec1.len) {
            65, 33 => .p256,
            97, 49 => .p384,
            133, 67 => .p521,
            else => null,
        };
    }

    fn ofScheme(comptime scheme: tls.SignatureScheme) EcCurve {
        return switch (scheme) {
            .ecdsa_secp256r1_sha256 => .p256,
            .ecdsa_secp384r1_sha384 => .p384,
            .ecdsa_secp521r1_sha512 => .p521,
            else => @compileError("bad scheme"),
        };
    }
};

/// zig-libs tlsclient: the server key's algorithm -- std's
/// `Certificate.AlgorithmCategory`, which has no ML-DSA, plus the three
/// ML-DSA parameter sets (RFC 9881).
const KeyAlgo = enum {
    rsaEncryption,
    rsassa_pss,
    X9_62_id_ecPublicKey,
    curveEd25519,
    ml_dsa_44,
    ml_dsa_65,
    ml_dsa_87,

    fn ofStd(c: Certificate.AlgorithmCategory) KeyAlgo {
        return switch (c) {
            inline else => |t| @field(KeyAlgo, @tagName(t)),
        };
    }

    fn ofMlDsa(set: x509.MlDsa) KeyAlgo {
        return switch (set) {
            inline else => |t| @field(KeyAlgo, @tagName(t)),
        };
    }

    /// The leaf's key read from its SubjectPublicKeyInfo through `x509`,
    /// for the certificates std's parser refuses (an RSASSA-PSS signature,
    /// any ML-DSA). An ML-DSA key takes RFC 9881 §2's rules: no parameters,
    /// the parameter set's length -- otherwise the certificate is not
    /// accepted, as in `tls13.certverify.publicKeyFromCert`.
    fn ofSpki(spki: x509.Spki) ?KeyAlgo {
        if (Certificate.AlgorithmCategory.map.get(spki.algorithm_oid)) |c| return .ofStd(c);
        const set = x509.MlDsa.map.get(spki.algorithm_oid) orelse return null;
        if (spki.parameters != null) return null;
        switch (set) {
            inline else => |c| if (spki.key_bits.len != x509.MlDsa.Impl(c).PublicKey.encoded_length) return null,
        }
        return .ofMlDsa(set);
    }
};

/// zig-libs tlsclient (2026-12-03): a server's ML-DSA CertificateVerify,
/// through `tls13.certverify` (draft-ietf-tls-mldsa: pure ML-DSA, empty
/// context, the raw signature), which decodes the key and verifies under its
/// own dead-stack burn. Its stack below the caller is
/// `tls13.certverify.verifyStackRequirement` (up to ~560 KiB for ML-DSA-87:
/// std's verifier expands the matrix on the stack). The scheme must be the
/// key's parameter set, as an ECDSA scheme must be the key's curve.
noinline fn verifyMlDsa(
    algo: KeyAlgo,
    pub_key: []const u8,
    scheme: tls.SignatureScheme,
    encoded_sig: []const u8,
    msg: []const []const u8,
) CertificatePublicKey.VerifyError!void {
    const cv = tls13.certverify;
    const key: cv.PublicKey = if (scheme == hello.mldsa44 and algo == .ml_dsa_44)
        .{ .mldsa44 = pub_key }
    else if (scheme == hello.mldsa65 and algo == .ml_dsa_65)
        .{ .mldsa65 = pub_key }
    else if (scheme == hello.mldsa87 and algo == .ml_dsa_87)
        .{ .mldsa87 = pub_key }
    else
        return error.TlsBadSignatureScheme;
    var content_buf: [CertificatePublicKey.max_signed_len]u8 = undefined;
    var n: usize = 0;
    for (msg) |part| {
        if (part.len > content_buf.len - n) return error.TlsDecodeError;
        @memcpy(content_buf[n..][0..part.len], part);
        n += part.len;
    }
    cv.verifyContent(@fromBackingInt(@backingInt(scheme)), key, content_buf[0..n], encoded_sig) catch |e| return switch (e) {
        error.InvalidSignature => error.SignatureVerificationFailed,
        else => error.TlsBadSignatureScheme,
    };
}

const CertificatePublicKey = struct {
    algo: KeyAlgo,
    /// The encoded key: RSA DER, a SEC1 point, Ed25519's 32 bytes or an
    /// ML-DSA key (FIPS 204 pkEncode, up to ML-DSA-87's 2592 bytes).
    buf: [x509.MlDsa.Impl(.ml_dsa_87).PublicKey.encoded_length]u8,
    len: u16,

    fn init(
        cert_pub_key: *CertificatePublicKey,
        algo: KeyAlgo,
        pub_key: []const u8,
    ) error{CertificatePublicKeyInvalid}!void {
        if (pub_key.len > cert_pub_key.buf.len) return error.CertificatePublicKeyInvalid;
        cert_pub_key.algo = algo;
        @memcpy(cert_pub_key.buf[0..pub_key.len], pub_key);
        cert_pub_key.len = @intCast(pub_key.len);
    }

    const VerifyError = error{ TlsDecodeError, TlsBadSignatureScheme, InvalidEncoding } ||
        // ecdsa
        crypto.errors.EncodingError ||
        crypto.errors.NotSquareError ||
        crypto.errors.NonCanonicalError ||
        SchemeEcdsa(.ecdsa_secp256r1_sha256).Signature.VerifyError ||
        SchemeEcdsa(.ecdsa_secp384r1_sha384).Signature.VerifyError ||
        p384.Ecdsa(crypto.hash.sha2.Sha512).Signature.VerifyError ||
        p521.Ecdsa(crypto.hash.sha2.Sha512).Signature.VerifyError ||
        // rsa
        error{TlsBadRsaSignatureBitCount} ||
        Certificate.rsa.PublicKey.ParseDerError ||
        Certificate.rsa.PublicKey.FromBytesError ||
        Certificate.rsa.PSSSignature.VerifyError ||
        Certificate.rsa.PKCS1v1_5Signature.VerifyError ||
        // eddsa
        SchemeEddsa(.ed25519).Signature.VerifyError;

    /// The longest signed content `verifySignature` accepts: TLS 1.2's two
    /// randoms plus ECDHE params with a 255-byte point (4 + 255) is 323.
    const max_signed_len = 512;

    pub fn verifySignature(
        cert_pub_key: *const CertificatePublicKey,
        version: tls.ProtocolVersion,
        sigd: *tls.Decoder,
        msg: []const []const u8,
        /// The schemes the ClientHello offered (`Options.signature_algorithms`).
        offered: []const tls.SignatureScheme,
    ) VerifyError!void {
        const pub_key = cert_pub_key.buf[0..cert_pub_key.len];

        try sigd.ensure(2 + 2);
        const scheme = sigd.decode(tls.SignatureScheme);
        const sig_len = sigd.decode(u16);
        try sigd.ensure(sig_len);
        const encoded_sig = sigd.slice(sig_len);

        // zig-libs tlsclient: Go's policy (and RFC 8446 §4.2.3 for 1.3): no
        // PKCS#1 v1.5 or SHA-1 handshake signature in TLS 1.3, no SHA-1 in
        // TLS 1.2 (Go 1.25+, RFC 9155). std accepted both (review F1).
        switch (scheme) {
            .rsa_pkcs1_sha1, .ecdsa_sha1 => return error.TlsBadSignatureScheme,
            .rsa_pkcs1_sha256, .rsa_pkcs1_sha384, .rsa_pkcs1_sha512 => if (version == .tls_1_3) return error.TlsBadSignatureScheme,
            else => {},
        }
        // zig-libs tlsclient (2026-12-03): ML-DSA is TLS 1.3's only
        // (draft-ietf-tls-mldsa: "MUST NOT be used in TLS 1.2"), and the
        // scheme must be one the hello offered (RFC 8446 §4.4.3; RFC 5246
        // §7.4.1.4.1 for TLS 1.2). std checked neither; with
        // `Options.signature_algorithms` the list is the caller's policy.
        if (version != .tls_1_3 and hello.isMlDsa(scheme)) return error.TlsBadSignatureScheme;
        if (mem.findScalar(tls.SignatureScheme, offered, scheme) == null) return error.TlsBadSignatureScheme;
        if (hello.isMlDsa(scheme)) return verifyMlDsa(cert_pub_key.algo, pub_key, scheme, encoded_sig, msg);
        if (cert_pub_key.algo != @as(KeyAlgo, switch (scheme) {
            .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            .ecdsa_secp521r1_sha512,
            => .X9_62_id_ecPublicKey,
            .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pkcs1_sha1,
            => .rsaEncryption,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            => .rsassa_pss,
            // zig-libs tlsclient: std had the Ed25519 verifier below but never
            // reached it -- this mapping lacked the scheme, so an Ed25519
            // server certificate was TlsBadSignatureScheme.
            .ed25519 => .curveEd25519,
            else => return error.TlsBadSignatureScheme,
        })) return error.TlsBadSignatureScheme;

        // zig-libs tlsclient: the signed content is short (TLS 1.3: 64 + 34 +
        // a transcript hash; TLS 1.2: two randoms + the ECDHE params), so it
        // is gathered here once for the verifiers that take one message.
        var signed_buf: [max_signed_len]u8 = undefined;
        var signed_len: usize = 0;
        for (msg) |part| {
            if (part.len > signed_buf.len - signed_len) return error.TlsDecodeError;
            @memcpy(signed_buf[signed_len..][0..part.len], part);
            signed_len += part.len;
        }
        const signed = signed_buf[0..signed_len];

        switch (scheme) {
            // zig-libs tlsclient: ECDSA through the `p256`, `p384` and `p521`
            // modules (std's portable verifiers cost ~6× Go's per handshake;
            // std has no P-521). The curve is the KEY's. In TLS 1.3 the scheme
            // names curve and hash together and must match the key (RFC 8446
            // §4.2.3); in TLS 1.2 it names only the hash, and an ECDSA key of
            // any curve signs with it (RFC 5246 §7.4.1.4.1, RFC 8422 §5.10) --
            // std read every TLS 1.2 ECDSA signature as the scheme's curve, so
            // a P-384 or P-521 server certificate failed with InvalidEncoding
            // (Go's server signs ServerKeyExchange with ecdsa_secp256r1_sha256
            // from a P-384 key; found by `tools/interop.zig`, 2026-10-26).
            inline .ecdsa_secp256r1_sha256,
            .ecdsa_secp384r1_sha384,
            .ecdsa_secp521r1_sha512,
            => |comptime_scheme| {
                const H = SchemeHash(comptime_scheme);
                const curve = EcCurve.ofSec1(pub_key) orelse return error.InvalidEncoding;
                if (version == .tls_1_3 and curve != comptime EcCurve.ofScheme(comptime_scheme)) return error.TlsBadSignatureScheme;
                var digest: [H.digest_length]u8 = undefined;
                H.hash(signed, &digest, .{});
                switch (curve) {
                    // Signature and key decoded by std, as before p256 took
                    // the equation; p256 truncates a longer digest to the
                    // leftmost 256 bits (FIPS 186-5 §6.4.2).
                    .p256 => {
                        const Ecdsa = SchemeEcdsa(.ecdsa_secp256r1_sha256);
                        const sig = try Ecdsa.Signature.fromDer(encoded_sig);
                        _ = try Ecdsa.PublicKey.fromSec1(pub_key);
                        if (!p256.sign.ecdsaVerifyDigest(pub_key, &digest, sig.toBytes()))
                            return error.SignatureVerificationFailed;
                    },
                    inline .p384, .p521 => |c| {
                        const E = if (c == .p384) p384.Ecdsa(H) else p521.Ecdsa(H);
                        const sig = try E.Signature.fromDer(encoded_sig);
                        const key = try E.PublicKey.fromSec1(pub_key);
                        try sig.verifyPrehashed(digest, key);
                    },
                }
            },
            inline .rsa_pkcs1_sha256,
            .rsa_pkcs1_sha384,
            .rsa_pkcs1_sha512,
            .rsa_pss_rsae_sha256,
            .rsa_pss_rsae_sha384,
            .rsa_pss_rsae_sha512,
            .rsa_pss_pss_sha256,
            .rsa_pss_pss_sha384,
            .rsa_pss_pss_sha512,
            .rsa_pkcs1_sha1,
            => |comptime_scheme| {
                // zig-libs tlsclient: std's key DER walk and size gate, then
                // `rsa.VerifyKey` instead of std's `ff`-based key and modexp.
                // A signature that is not exactly the modulus length now fails
                // verification (RFC 8017 §8.1.2/§8.2.2 step 1) — std zero-padded
                // a short one and indexed past its buffer on a long one.
                const Hash = SchemeHash(comptime_scheme);
                const components = try Certificate.rsa.PublicKey.parseDer(pub_key);
                switch (components.modulus.len) {
                    128, 256, 384, 512 => {},
                    else => return error.TlsBadRsaSignatureBitCount,
                }
                const key = rsa.VerifyKey.fromBytes(components.modulus, components.exponent) catch
                    return error.CertificatePublicKeyInvalid;
                if (SchemeRsa(comptime_scheme) == Certificate.rsa.PSSSignature) {
                    // RFC 8446 §4.2.3: the salt is as long as the digest.
                    key.verifyPss(Hash, signed, encoded_sig, Hash.digest_length) catch return error.InvalidSignature;
                } else {
                    key.verifyPkcs1v15(Hash, signed, encoded_sig) catch return error.InvalidSignature;
                }
            },
            inline .ed25519 => |comptime_scheme| {
                // zig-libs tlsclient: `ct25519` by the cofactorless equation,
                // as `x509` checks a link and `tls13` a client; std's
                // incremental verifier is cofactored. `fromBytes` refuses a
                // key that is not canonically encoded, which
                // `verifyEd25519Strict` alone would decode.
                const Eddsa = SchemeEddsa(comptime_scheme);
                if (encoded_sig.len != Eddsa.Signature.encoded_length) return error.InvalidEncoding;
                if (pub_key.len != Eddsa.PublicKey.encoded_length) return error.InvalidEncoding;
                _ = try Eddsa.PublicKey.fromBytes(pub_key[0..Eddsa.PublicKey.encoded_length].*);
                try ct25519.verifyEd25519Strict(encoded_sig[0..Eddsa.Signature.encoded_length].*, signed, pub_key[0..Eddsa.PublicKey.encoded_length].*);
            },
            else => unreachable,
        }
    }
};

fn tryDownloadRootCert(chain: *Certificate.Chain, options: *const Options) !void {
    if (Certificate.Chain != void) switch (options.ca) {
        else => {},
        .bundle => |ca| {
            chain.verify(options.realtime_now) catch |err| switch (err) {
                error.Unexpected => return error.TlsCertificateNotVerified,
                else => |e| return e,
            };
            var bundle: Certificate.Bundle = .empty;
            defer bundle.deinit(ca.gpa);
            if (bundle.rescan(ca.gpa, ca.io, options.realtime_now)) {
                try ca.lock.lock(ca.io);
                defer ca.lock.unlock(ca.io);
                std.mem.swap(Certificate.Bundle, ca.bundle, &bundle);
            } else |err| switch (err) {
                error.Canceled => |e| return e,
                else => {},
            }
            return; // the os has verified the certificate for us
        },
    };
    return error.TlsCertificateNotVerified;
}

/// The priority order here is chosen based on what crypto algorithms Zig has
/// available in the standard library as well as what is faster. Following are
/// a few data points on the relative performance of these algorithms.
///
/// Measurement taken with 0.11.0-dev.810+c2f5848fe
/// on x86_64-linux Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz:
/// zig run .lib/std/crypto/benchmark.zig -OReleaseFast
///       aegis-128l:      15382 MiB/s
///        aegis-256:       9553 MiB/s
///       aes128-gcm:       3721 MiB/s
///       aes256-gcm:       3010 MiB/s
/// chacha20Poly1305:        597 MiB/s
///
/// Measurement taken with 0.11.0-dev.810+c2f5848fe
/// on x86_64-linux Intel(R) Core(TM) i9-9980HK CPU @ 2.40GHz:
/// zig run .lib/std/crypto/benchmark.zig -OReleaseFast -mcpu=baseline
///       aegis-128l:        629 MiB/s
/// chacha20Poly1305:        529 MiB/s
///        aegis-256:        461 MiB/s
///       aes128-gcm:        138 MiB/s
///       aes256-gcm:        120 MiB/s
const cipher_suites = if (crypto.core.aes.has_hardware_support)
    array(u16, tls.CipherSuite, .{
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        .CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        // zig-libs tlsclient: TLS 1.2 with an ECDSA certificate (Go offers
        // these; std had RSA key exchange signatures only).
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    })
else
    array(u16, tls.CipherSuite, .{
        .CHACHA20_POLY1305_SHA256,
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
        .AEGIS_128L_SHA256,
        .AEGIS_256_SHA512,
        .AES_128_GCM_SHA256,
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        .AES_256_GCM_SHA384,
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        // zig-libs tlsclient: see above.
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    });

// ── zig-libs tlsclient: unit tests for the additions ──────────────────────

test "alpnSelected: exactly one offered name, nothing else (RFC 7301 §3.1-3.2)" {
    const offered = [_][]const u8{ "h2", "http/1.1" };
    try std.testing.expectEqualStrings("h2", try alpnSelected(&offered, "\x00\x03\x02h2"));
    try std.testing.expectEqualStrings("http/1.1", try alpnSelected(&offered, "\x00\x09\x08http/1.1"));
    const bad = [_][]const u8{
        "\x00\x03\x02h3", // not offered
        "\x00\x06\x02h2\x02h2", // two names
        "\x00\x01\x00", // an empty name
        "\x00\x04\x02h2", // list length over the data
        "\x00\x03\x02h2x", // trailing byte
        "\x00\x03\x03h2", // name length over the data
        "",
        "\x00",
        "\x00\x00",
    };
    for (bad) |b| try std.testing.expectError(error.TlsIllegalParameter, alpnSelected(&offered, b));
}

/// `parseCertRequest`, then the scheme choice for `key` in TLS 1.3.
fn pcr(d: *tls.Decoder, key: tls.SignatureScheme) !CertRequest {
    var cas: [CertRequest.max_cas][]const u8 = undefined;
    var n: usize = 0;
    var req = try parseCertRequest(d, &cas, &n);
    for (req.offered()) |s| if (s == key) {
        req.scheme_ok = true;
        req.scheme = s;
    };
    return req;
}

test "parseCertRequest: context, our scheme, mandatory signature_algorithms" {
    // context "ab"; extensions: signature_algorithms [ecdsa_secp384r1_sha384, ed25519]
    var good = "\x02ab\x00\x0a\x00\x0d\x00\x06\x00\x04\x05\x03\x08\x07".*;
    var d: tls.Decoder = .fromTheirSlice(&good);
    const r = try pcr(&d, .ed25519);
    try std.testing.expectEqualStrings("ab", r.context[0..r.context_len]);
    try std.testing.expect(r.scheme_ok);
    var good2 = good;
    d = .fromTheirSlice(&good2);
    try std.testing.expect(!(try pcr(&d, .ecdsa_secp256r1_sha256)).scheme_ok);
    // No signature_algorithms extension at all.
    // (oid_filters, empty: an extension this client ignores.)
    var none = "\x00\x00\x04\x00\x30\x00\x00".*;
    d = .fromTheirSlice(&none);
    try std.testing.expectError(error.TlsIllegalParameter, pcr(&d, .ed25519));
    // The extension twice.
    var twice = "\x00\x00\x10\x00\x0d\x00\x04\x00\x02\x08\x07\x00\x0d\x00\x04\x00\x02\x08\x07".*;
    d = .fromTheirSlice(&twice);
    try std.testing.expectError(error.TlsIllegalParameter, pcr(&d, .ed25519));
    // An odd list length; a truncated context.
    var odd = "\x00\x00\x07\x00\x0d\x00\x03\x00\x01\x08".*;
    d = .fromTheirSlice(&odd);
    try std.testing.expectError(error.TlsDecodeError, pcr(&d, .ed25519));
    var short = "\x05ab".*;
    d = .fromTheirSlice(&short);
    if (pcr(&d, .ed25519)) |_| return error.TestExpectedError else |_| {}
}

test "CertificateRequest: more CA names than are kept are cut, told to the chooser, still checked (TLS 1.2 and 1.3)" {
    const Seen = struct {
        n: usize = 0,
        truncated: bool = false,
        fn select(ctx: ?*anyopaque, info: *const CertificateRequestInfo) ?ClientAuth {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.n = info.certificate_authorities.len;
            self.truncated = info.certificate_authorities_truncated;
            for (info.certificate_authorities, 0..) |name, i| std.debug.assert(name.len == 2 and name[1] == @as(u8, @truncate(i)));
            return null;
        }
    };
    const gpa = std.testing.allocator;
    for ([_]usize{ 0, 1, CertRequest.max_cas, CertRequest.max_cas + 1, 300 }) |count| {
        for ([_]tls.ProtocolVersion{ .tls_1_3, .tls_1_2 }) |version| {
            // Each name: two octets, its index.
            var list: std.ArrayList(u8) = .empty;
            defer list.deinit(gpa);
            for (0..count) |i| try list.appendSlice(gpa, &.{ 0, 2, @intCast(i >> 8), @truncate(i) });
            var msg: std.ArrayList(u8) = .empty;
            defer msg.deinit(gpa);
            var u16b: [2]u8 = undefined;
            const schemes = "\x00\x02\x08\x07"; // ed25519
            if (version == .tls_1_3) {
                try msg.appendSlice(gpa, "\x00"); // empty context
                const ext_len = 4 + schemes.len + (if (count == 0) @as(usize, 0) else 4 + 2 + list.items.len);
                std.mem.writeInt(u16, &u16b, @intCast(ext_len), .big);
                try msg.appendSlice(gpa, &u16b);
                try msg.appendSlice(gpa, "\x00\x0d\x00\x04" ++ schemes);
                if (count != 0) {
                    try msg.appendSlice(gpa, "\x00\x2f");
                    std.mem.writeInt(u16, &u16b, @intCast(list.items.len + 2), .big);
                    try msg.appendSlice(gpa, &u16b);
                }
            } else {
                try msg.appendSlice(gpa, "\x01\x40" ++ schemes); // ecdsa_sign
            }
            if (version == .tls_1_2 or count != 0) {
                std.mem.writeInt(u16, &u16b, @intCast(list.items.len), .big);
                try msg.appendSlice(gpa, &u16b);
                try msg.appendSlice(gpa, list.items);
            }

            var cas: [CertRequest.max_cas][]const u8 = undefined;
            var n: usize = 0;
            var d: tls.Decoder = .fromTheirSlice(msg.items);
            var req = if (version == .tls_1_3) try parseCertRequest(&d, &cas, &n) else try parseCertRequest12(&d, &cas, &n);
            var seen: Seen = .{};
            const options: Options = .{
                .host = .no_verification,
                .ca = .no_verification,
                .client_auth_select = .{ .context = &seen, .select = Seen.select },
                .write_buffer = &.{},
                .read_buffer = &.{},
                .entropy = undefined,
                .realtime_now = .{ .nanoseconds = 0 },
            };
            req.choose(&options, version, cas[0..n]);
            try std.testing.expectEqual(@min(count, CertRequest.max_cas), seen.n);
            try std.testing.expectEqual(count > CertRequest.max_cas, seen.truncated);

            // A name of length 0 behind the ones that are kept is still refused.
            if (count > CertRequest.max_cas) {
                const at = msg.items.len - 4;
                msg.items[at + 1] = 0;
                d = .fromTheirSlice(msg.items);
                if (version == .tls_1_3) {
                    try std.testing.expectError(error.TlsDecodeError, parseCertRequest(&d, &cas, &n));
                } else {
                    try std.testing.expectError(error.TlsDecodeError, parseCertRequest12(&d, &cas, &n));
                }
            }
        }
    }
}

test "CertificateVerify: the RFC 8446 §4.4.3 content, verified with the public key" {
    // The signed bytes must be 64 spaces, the client context string, 0x00
    // and the transcript hash; an independent verifier over exactly that
    // content accepts the signature, one over the server string does not.
    const seed = @as([32]u8, @splat(7));
    const kp = try crypto.sign.Ed25519.KeyPair.generateDeterministic(seed);
    const key: ClientAuth.PrivateKey = .{ .ed25519 = seed };
    const auth: ClientAuth = .{ .certificate_chain = &.{"\x30\x00"}, .key = &key };
    var req: CertRequest = .{ .scheme_ok = true, .scheme = .ed25519, .auth = auth };
    req.context_len = 0;
    var th = crypto.hash.sha2.Sha256.init(.{});
    th.update("transcript so far");
    var buf: [max_client_auth_len]u8 = undefined;
    var rng = std.Random.DefaultCsprng.init(@splat(1));
    const msgs = try clientAuthMessages(&buf, &req, &th, rng.random());
    // Certificate: type 0b, length 11 = context length (1) + list length
    // (3) + one entry (3 + 2 + 2); empty context, list length 7, entry
    // length 2, the DER 30 00, no extensions.
    try std.testing.expectEqualSlices(u8, "\x0b\x00\x00\x0b\x00\x00\x00\x07\x00\x00\x02\x30\x00\x00\x00", msgs[0..15]);
    const cv = msgs[15..];
    try std.testing.expectEqual(@as(u8, 15), cv[0]);
    try std.testing.expectEqual(@as(u16, 0x0807), mem.readInt(u16, cv[4..6], .big));
    const sig = crypto.sign.Ed25519.Signature.fromBytes(cv[8..72].*);
    var h2 = crypto.hash.sha2.Sha256.init(.{});
    h2.update("transcript so far");
    h2.update(msgs[0..15]);
    const digest = h2.finalResult();
    try sig.verify(strRepeat(" ", 64) ++ "TLS 1.3, client CertificateVerify\x00" ++ digest, kp.public_key);
    try std.testing.expectError(error.SignatureVerificationFailed, sig.verify(strRepeat(" ", 64) ++ "TLS 1.3, server CertificateVerify\x00" ++ digest, kp.public_key));
    // Without our scheme: an empty Certificate and nothing else.
    var th2 = crypto.hash.sha2.Sha256.init(.{});
    const empty = try clientAuthMessages(&buf, &CertRequest{ .scheme_ok = false, .auth = auth }, &th2, rng.random());
    try std.testing.expectEqualSlices(u8, "\x0b\x00\x00\x04\x00\x00\x00\x00", empty);
}

/// `scheme || u16 length || signature` as a server's CertificateVerify body,
/// decoded by `verifySignature` over the content `parts`.
fn testServerSignature(key: *const CertificatePublicKey, scheme: tls.SignatureScheme, sig: []const u8, parts: []const []const u8) CertificatePublicKey.VerifyError!void {
    return testServerSignatureIn(.tls_1_3, key, scheme, sig, parts);
}

fn testServerSignatureIn(version: tls.ProtocolVersion, key: *const CertificatePublicKey, scheme: tls.SignatureScheme, sig: []const u8, parts: []const []const u8) CertificatePublicKey.VerifyError!void {
    var buf: [4 + tls13.certverify.max_signature_len]u8 = undefined;
    mem.writeInt(u16, buf[0..2], @backingInt(scheme), .big);
    mem.writeInt(u16, buf[2..4], @intCast(sig.len), .big);
    @memcpy(buf[4..][0..sig.len], sig);
    var d: tls.Decoder = .fromTheirSlice(buf[0 .. 4 + sig.len]);
    return key.verifySignature(version, &d, parts, &hello.signature_algorithms);
}

test "server signature: TLS 1.2 ECDSA schemes name the hash, the key names the curve; TLS 1.3 binds both" {
    // Go's server signs a TLS 1.2 ServerKeyExchange from a P-384 or P-521 key
    // with ecdsa_secp256r1_sha256 (= ECDSA with SHA-256 in TLS 1.2, RFC 5246
    // §7.4.1.4.1); std read it as a P-256 signature and failed with
    // InvalidEncoding (tools/interop.zig, 2026-10-26). Signed by std (P-256,
    // P-384) and by p521 (std has no P-521; Go's server covers it live).
    const five_c: [32]u8 = @splat(0x5c);
    const parts = [_][]const u8{ "client random+server random", &five_c };
    const content = "client random+server random" ++ five_c;
    const Sha256 = crypto.hash.sha2.Sha256;
    const Sha384 = crypto.hash.sha2.Sha384;
    inline for (.{
        .{ crypto.sign.ecdsa.Ecdsa(crypto.ecc.P384, Sha256), tls.SignatureScheme.ecdsa_secp256r1_sha256, tls.SignatureScheme.ecdsa_secp384r1_sha384 },
        .{ crypto.sign.ecdsa.Ecdsa(crypto.ecc.P256, Sha384), tls.SignatureScheme.ecdsa_secp384r1_sha384, tls.SignatureScheme.ecdsa_secp256r1_sha256 },
        .{ p521.Ecdsa(Sha256), tls.SignatureScheme.ecdsa_secp256r1_sha256, tls.SignatureScheme.ecdsa_secp521r1_sha512 },
        .{ p521.Ecdsa(crypto.hash.sha2.Sha512), tls.SignatureScheme.ecdsa_secp521r1_sha512, tls.SignatureScheme.ecdsa_secp521r1_sha512 },
    }) |case| {
        const E = case[0];
        const scheme = case[1];
        const native = case[2];
        const kp = try E.KeyPair.generateDeterministic(@as([E.KeyPair.seed_length]u8, @splat(0x42)));
        var key: CertificatePublicKey = undefined;
        try key.init(.X9_62_id_ecPublicKey, &kp.public_key.toUncompressedSec1());
        var der_buf: [E.Signature.der_encoded_length_max]u8 = undefined;
        const sig = (try kp.sign(content, null)).toDer(&der_buf);
        try testServerSignatureIn(.tls_1_2, &key, scheme, sig, &parts);
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignatureIn(.tls_1_2, &key, scheme, sig, &.{ "other", &five_c }));
        // TLS 1.3: only the scheme of the key's own curve.
        if (scheme == native)
            try testServerSignatureIn(.tls_1_3, &key, scheme, sig, &parts)
        else
            try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignatureIn(.tls_1_3, &key, scheme, sig, &parts));
    }
}

test "server signature: a genuine P-256 / P-384 / RSA-PSS / PKCS#1 signature verifies, a damaged one does not" {
    // The server's CertificateVerify (TLS 1.3) and ServerKeyExchange (TLS 1.2)
    // signature is the only proof the peer holds the leaf's key; nothing
    // else in this file fed `verifySignature` a bad one (both negative
    // controls survived, 2026-10-11). Content split in parts as the callers
    // pass it.
    const five_c: [32]u8 = @splat(0x5c);
    const parts = [_][]const u8{ strRepeat(" ", 64), "TLS 1.3, server CertificateVerify\x00", &five_c };
    const content = strRepeat(" ", 64) ++ "TLS 1.3, server CertificateVerify\x00" ++ five_c;
    const other = [_][]const u8{ strRepeat(" ", 64), "TLS 1.3, client CertificateVerify\x00", &five_c };

    // ECDSA P-256 and P-384, signed by std (independent of the verifiers
    // under test: p256's and, since 2026-10-13, p384's).
    inline for (.{
        .{ crypto.sign.ecdsa.EcdsaP256Sha256, tls.SignatureScheme.ecdsa_secp256r1_sha256 },
        .{ crypto.sign.ecdsa.EcdsaP384Sha384, tls.SignatureScheme.ecdsa_secp384r1_sha384 },
    }) |case| {
        const E = case[0];
        const scheme = case[1];
        const kp = try E.KeyPair.generateDeterministic(@as([E.KeyPair.seed_length]u8, @splat(0x31)));
        var key: CertificatePublicKey = undefined;
        try key.init(.X9_62_id_ecPublicKey, &kp.public_key.toUncompressedSec1());
        var der_buf: [E.Signature.der_encoded_length_max]u8 = undefined;
        const sig = (try kp.sign(content, null)).toDer(&der_buf);
        try testServerSignature(&key, scheme, sig, &parts);
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignature(&key, scheme, sig, &other));
        var bad: [E.Signature.der_encoded_length_max]u8 = undefined;
        @memcpy(bad[0..sig.len], sig);
        bad[sig.len - 3] ^= 0x01; // inside s
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignature(&key, scheme, bad[0..sig.len], &parts));
    }

    // RSA-1024, PSS (rsae, salt = digest length) and PKCS#1 v1.5.
    {
        var prng = std.Random.DefaultPrng.init(0x7C5_2026);
        var kp: rsa.KeyPair = undefined;
        try rsa.generate(&kp, prng.random(), 1024, 65537);
        var n: [128]u8 = undefined;
        try kp.public_key.n.toBytes(&n, .big);
        // RSAPublicKey ::= SEQUENCE { INTEGER n (sign octet 00), INTEGER 65537 }
        const spk = "\x30\x81\x89\x02\x81\x81\x00" ++ n ++ "\x02\x03\x01\x00\x01";
        var key: CertificatePublicKey = undefined;
        try key.init(.rsaEncryption, spk);
        const Sha256 = crypto.hash.sha2.Sha256;
        var sig_buf: [128]u8 = undefined;
        const pss = try rsa.signPss(&kp.secret_key, Sha256, prng.random(), content, Sha256.digest_length, &sig_buf);
        try testServerSignature(&key, .rsa_pss_rsae_sha256, pss, &parts);
        try std.testing.expectError(error.InvalidSignature, testServerSignature(&key, .rsa_pss_rsae_sha256, pss, &other));
        pss[77] ^= 0x10;
        try std.testing.expectError(error.InvalidSignature, testServerSignature(&key, .rsa_pss_rsae_sha256, pss, &parts));
        // a signature one byte short of the modulus length is refused, not padded
        try std.testing.expectError(error.InvalidSignature, testServerSignature(&key, .rsa_pss_rsae_sha256, pss[0..127], &parts));
        var v15_buf: [128]u8 = undefined;
        const v15 = try rsa.signPkcs1v15(&kp.secret_key, Sha256, content, &v15_buf);
        // PKCS#1 v1.5 is TLS 1.2's only (RFC 8446 §4.2.3; review F1, 2026-10-26).
        try testServerSignatureIn(.tls_1_2, &key, .rsa_pkcs1_sha256, v15, &parts);
        try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignatureIn(.tls_1_3, &key, .rsa_pkcs1_sha256, v15, &parts));
        // SHA-1 in neither (Go 1.25+, RFC 9155), even a genuine signature.
        var sha1_buf: [128]u8 = undefined;
        const v15_sha1 = try rsa.signPkcs1v15(&kp.secret_key, crypto.hash.Sha1, content, &sha1_buf);
        inline for (.{ tls.ProtocolVersion.tls_1_2, tls.ProtocolVersion.tls_1_3 }) |v|
            try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignatureIn(v, &key, .rsa_pkcs1_sha1, v15_sha1, &parts));
        v15[5] ^= 0x01;
        try std.testing.expectError(error.InvalidSignature, testServerSignatureIn(.tls_1_2, &key, .rsa_pkcs1_sha256, v15, &parts));
    }
}

test "server signature: Ed25519 is cofactorless, and its key canonically encoded, in TLS 1.3 and 1.2" {
    const Ed25519 = crypto.sign.Ed25519;
    const Curve = crypto.ecc.Edwards25519;
    const Sha512 = crypto.hash.sha2.Sha512;
    const parts = [_][]const u8{ "signed ", "in ", "parts" };
    const content = "signed in parts";
    const seed: [32]u8 = @splat(0x42);
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    var key: CertificatePublicKey = undefined;
    try key.init(.curveEd25519, &pk);
    const honest = (try kp.sign(content, null)).toBytes();
    // R' = [r]B + (0, -1), S = r + H(R' || A || m)·a: the cofactored equation
    // holds, [S]B = R' + [k]A does not. Only the holder of the key can make it.
    var expanded: [64]u8 = undefined;
    Sha512.hash(&seed, &expanded, .{});
    var a = expanded[0..32].*;
    Curve.scalar.clamp(&a);
    const r = Curve.scalar.reduce64(@splat(0x17));
    var t: [32]u8 = @splat(0xff);
    t[0] = 0xec;
    t[31] = 0x7f;
    const r_bytes = (try Curve.basePoint.mul(r)).add(try Curve.fromBytes(t)).toBytes();
    var h = Sha512.init(.{});
    h.update(&r_bytes);
    h.update(&pk);
    h.update(content);
    var hram: [64]u8 = undefined;
    h.final(&hram);
    const torsion = r_bytes ++ Curve.scalar.mulAdd(Curve.scalar.reduce64(hram), a, r);
    try Ed25519.Signature.fromBytes(torsion).verify(content, kp.public_key);
    // y = p + 3, on the curve and of large order: 3 written with p added.
    var wide: [32]u8 = @splat(0xff);
    wide[0] = 0xf0;
    wide[31] = 0x7f;
    try (try Curve.fromBytes(wide)).rejectLowOrder();
    var wide_key: CertificatePublicKey = undefined;
    try wide_key.init(.curveEd25519, &wide);
    // The key with an octet more.
    var long: [33]u8 = @splat(0);
    long[0..32].* = pk;
    var long_key: CertificatePublicKey = undefined;
    try long_key.init(.curveEd25519, &long);
    for ([_]tls.ProtocolVersion{ .tls_1_3, .tls_1_2 }) |v| {
        try testServerSignatureIn(v, &key, .ed25519, &honest, &parts);
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignatureIn(v, &key, .ed25519, &honest, parts[0..2]));
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignatureIn(v, &key, .ed25519, &torsion, &parts));
        try std.testing.expectError(error.NonCanonical, testServerSignatureIn(v, &wide_key, .ed25519, &honest, &parts));
        try std.testing.expectError(error.InvalidEncoding, testServerSignatureIn(v, &key, .ed25519, honest[0..63], &parts));
        try std.testing.expectError(error.InvalidEncoding, testServerSignatureIn(v, &long_key, .ed25519, &honest, &parts));
    }
}

test "server signature: a scheme of another key category than the key is TlsBadSignatureScheme (audit 2026-10-26, mutant 63)" {
    // An ECDSA P-256 key offered an RSA-PSS or an Ed25519 signature must be
    // refused up front, not handed to a verifier of the wrong kind.
    const kp = try crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generateDeterministic(@as([32]u8, @splat(0x31)));
    var key: CertificatePublicKey = undefined;
    try key.init(.X9_62_id_ecPublicKey, &kp.public_key.toUncompressedSec1());
    const sig = @as([64]u8, @splat(0x11));
    const parts = [_][]const u8{"content"};
    try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignature(&key, .rsa_pss_rsae_sha256, &sig, &parts));
    try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignatureIn(.tls_1_2, &key, .rsa_pkcs1_sha256, &sig, &parts));
    try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignature(&key, .ed25519, &sig, &parts));
}

test "ConnectionInfo.keep: an exact fit is accepted, one byte more is not (audit 2026-10-26, mutant 47)" {
    var storage: [4]u8 = undefined;
    var ci: ConnectionInfo = .init(&storage);
    try std.testing.expectEqualStrings("ab", try ci.keep("ab"));
    try std.testing.expectEqualStrings("cd", try ci.keep("cd")); // fills the storage exactly
    try std.testing.expectError(error.ConnectionInfoTooSmall, ci.keep("e"));
    ci.reset();
    try std.testing.expectEqualStrings("abcd", try ci.keep("abcd"));
}

test "ClientAuth.PrivateKey.fits: Ed25519 signs in TLS 1.3 only (audit 2026-10-26, mutant 39)" {
    const key: ClientAuth.PrivateKey = .{ .ed25519 = @as([32]u8, @splat(7)) };
    try std.testing.expect(key.fits(.ed25519, .tls_1_3));
    try std.testing.expect(!key.fits(.ed25519, .tls_1_2));
}

test "CertRequest.choose: a credential with no certificate answers with an empty Certificate (audit 2026-10-26, mutant 37)" {
    const key: ClientAuth.PrivateKey = .{ .ed25519 = @as([32]u8, @splat(7)) };
    var options: Options = undefined;
    options.client_auth_select = null;
    options.client_auth = .{ .certificate_chain = &.{}, .key = &key };
    var req: CertRequest = .{};
    req.schemes[0] = .ed25519;
    req.schemes_len = 1;
    req.choose(&options, .tls_1_3, &.{});
    try std.testing.expect(!req.scheme_ok);
    // The same key with a certificate does fit.
    const chain = [_][]const u8{"\x30\x00"};
    options.client_auth = .{ .certificate_chain = &chain, .key = &key };
    var req2: CertRequest = .{};
    req2.schemes[0] = .ed25519;
    req2.schemes_len = 1;
    req2.choose(&options, .tls_1_3, &.{});
    try std.testing.expect(req2.scheme_ok);
}

test "a key held elsewhere (ClientAuth.Signer): the schemes that count, TLS 1.3 only, and the server's order chooses" {
    const Never = struct {
        fn sign(_: ?*anyopaque, _: tls.SignatureScheme, _: []const u8, _: []u8) error{SigningFailed}![]const u8 {
            return error.SigningFailed;
        }
    };
    const rsa_pss_pss_sha256: tls.SignatureScheme = @fromBackingInt(0x0809);
    // PKCS#1 v1.5 and rsa_pss_pss are listed but do not count.
    const signer: ClientAuth.Signer = .{
        .schemes = &.{ .rsa_pkcs1_sha256, rsa_pss_pss_sha256, .rsa_pss_rsae_sha384, .ecdsa_secp256r1_sha256 },
        .sign = Never.sign,
    };
    const key: ClientAuth.PrivateKey = .{ .external = &signer };
    try std.testing.expect(key.fits(.rsa_pss_rsae_sha384, .tls_1_3));
    try std.testing.expect(key.fits(.ecdsa_secp256r1_sha256, .tls_1_3));
    try std.testing.expect(!key.fits(.rsa_pss_rsae_sha384, .tls_1_2));
    try std.testing.expect(!key.fits(.ecdsa_secp256r1_sha256, .tls_1_2));
    try std.testing.expect(!key.fits(.rsa_pkcs1_sha256, .tls_1_3));
    try std.testing.expect(!key.fits(.rsa_pkcs1_sha256, .tls_1_2));
    try std.testing.expect(!key.fits(rsa_pss_pss_sha256, .tls_1_3));
    try std.testing.expect(!key.fits(.ed25519, .tls_1_3)); // counts, but is not the signer's
    try std.testing.expectEqual(tls.SignatureScheme.rsa_pss_rsae_sha384, key.scheme());
    const none: ClientAuth.Signer = .{ .schemes = &.{.rsa_pkcs1_sha256}, .sign = Never.sign };
    try std.testing.expectEqual(@as(u16, 0), @backingInt((ClientAuth.PrivateKey{ .external = &none }).scheme()));

    const chain = [_][]const u8{"\x30\x00"};
    var options: Options = undefined;
    options.client_auth_select = null;
    options.client_auth = .{ .certificate_chain = &chain, .key = &key };
    // The first of the server's list the signer has, whatever the signer's order.
    var req: CertRequest = .{};
    req.schemes[0..4].* = .{ .ed25519, .rsa_pkcs1_sha256, .ecdsa_secp256r1_sha256, .rsa_pss_rsae_sha384 };
    req.schemes_len = 4;
    req.choose(&options, .tls_1_3, &.{});
    try std.testing.expect(req.scheme_ok);
    try std.testing.expectEqual(tls.SignatureScheme.ecdsa_secp256r1_sha256, req.scheme);
    // TLS 1.2, with both certificate types allowed: an empty Certificate.
    var req12: CertRequest = .{};
    req12.schemes[0..4].* = req.schemes[0..4].*;
    req12.schemes_len = 4;
    req12.choose(&options, .tls_1_2, &.{});
    try std.testing.expect(!req12.scheme_ok);
    // Nothing of the signer's in the server's list: an empty Certificate.
    var req_none: CertRequest = .{};
    req_none.schemes[0..2].* = .{ .ed25519, .rsa_pkcs1_sha256 };
    req_none.schemes_len = 2;
    req_none.choose(&options, .tls_1_3, &.{});
    try std.testing.expect(!req_none.scheme_ok);
    // The key itself is not here to sign with.
    var out: [max_signature_len]u8 = undefined;
    var prng = std.Random.DefaultPrng.init(1);
    try std.testing.expectError(error.ClientKeyInvalid, signCertificateVerify(&out, &key, .ecdsa_secp256r1_sha256, .{ .message = "m" }, prng.random()));
}

test "a key held elsewhere: a leaf that cannot be checked fails before the signer is asked; unchecked, the signer's own memory goes out as it is, and its buffer starts zeroed" {
    const Own = struct {
        calls: usize = 0,
        out_was_zero: bool = false,
        /// Not in `out`: the signer's to keep until the handshake call returns.
        const answer = "a signature kept by the signer";
        fn sign(ctx: ?*anyopaque, _: tls.SignatureScheme, _: []const u8, out: []u8) error{SigningFailed}![]const u8 {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            s.calls += 1;
            s.out_was_zero = out.len == max_signature_len and mem.allEqual(u8, out, 0);
            return answer;
        }
    };
    var own: Own = .{};
    var buf: [max_client_auth_len]u8 = undefined;
    var rng = std.Random.DefaultCsprng.init(@splat(1));
    // "\x30\x00" is no certificate: with `verify` there is no key to check under.
    const checked: ClientAuth.Signer = .{ .context = &own, .schemes = &.{.ed25519}, .sign = Own.sign };
    const checked_key: ClientAuth.PrivateKey = .{ .external = &checked };
    var th = crypto.hash.sha2.Sha256.init(.{});
    try std.testing.expectError(error.ClientSignerFailed, clientAuthMessages(&buf, &CertRequest{
        .scheme_ok = true,
        .scheme = .ed25519,
        .auth = .{ .certificate_chain = &.{"\x30\x00"}, .key = &checked_key },
    }, &th, rng.random()));
    try std.testing.expectEqual(@as(usize, 0), own.calls);
    // Unchecked: what the signer returned is the CertificateVerify's signature.
    const unchecked: ClientAuth.Signer = .{ .context = &own, .schemes = &.{.ed25519}, .sign = Own.sign, .verify = false };
    const unchecked_key: ClientAuth.PrivateKey = .{ .external = &unchecked };
    var th2 = crypto.hash.sha2.Sha256.init(.{});
    const msgs = try clientAuthMessages(&buf, &CertRequest{
        .scheme_ok = true,
        .scheme = .ed25519,
        .auth = .{ .certificate_chain = &.{"\x30\x00"}, .key = &unchecked_key },
    }, &th2, rng.random());
    try std.testing.expectEqual(@as(usize, 1), own.calls);
    try std.testing.expect(own.out_was_zero);
    // Certificate (15 octets, as in the test above), then type 15, a length
    // of 4 + the signature's, the scheme, the signature's length, the signature.
    const cv = msgs[15..];
    try std.testing.expectEqualSlices(u8, "\x0f\x00\x00" ++ .{4 + Own.answer.len} ++ "\x08\x07\x00" ++ .{Own.answer.len} ++ Own.answer, cv);
}

test "ConnectionInfo.hold: the chain of the session on offer waits at the end of the storage, gives way to what is kept, and becomes the view" {
    var e: ClientSession = .{};
    try std.testing.expect(e.setChain(&.{ "leaf", "issuer" }));
    var storage: [16]u8 = undefined;
    var ci: ConnectionInfo = .init(&storage);
    // Fits exactly beside six octets kept meanwhile; the entry is not read
    // again.
    ci.hold(&e, &.{});
    e.wipe();
    try std.testing.expectEqual(@as(usize, 0), ci.peerCertificates().len);
    try std.testing.expectEqualStrings("staple", try ci.keep("staple"));
    try ci.takeHeld();
    try std.testing.expectEqual(@as(usize, 2), ci.peerCertificates().len);
    try std.testing.expectEqualStrings("leaf", ci.peerCertificates()[0]);
    try std.testing.expectEqualStrings("issuer", ci.peerCertificates()[1]);
    try std.testing.expectError(error.ConnectionInfoTooSmall, ci.keep("x"));
    // One more octet kept takes its room: too small only if it is needed.
    ci.reset();
    try std.testing.expect(e.setChain(&.{ "leaf", "issuer" }));
    ci.hold(&e, &.{});
    try std.testing.expectEqualStrings("staples", try ci.keep("staples"));
    try std.testing.expectError(error.ConnectionInfoTooSmall, ci.takeHeld());
    try std.testing.expectEqualStrings("the rest.", try ci.keep("the rest."));
    // A storage it fills, and one it does not fit into at all.
    ci = .init(storage[0..10]);
    ci.hold(&e, &.{});
    try ci.takeHeld();
    try std.testing.expectEqualStrings("issuer", ci.peerCertificates()[1]);
    ci = .init(storage[0..9]);
    ci.hold(&e, &.{});
    try std.testing.expectError(error.ConnectionInfoTooSmall, ci.takeHeld());
    // The path: the chain's own certificates and the anchor behind them.
    ci = .init(storage[0..14]);
    var kept_buf: [session.max_chain_len][]const u8 = undefined;
    const kept_chain = e.chain(&kept_buf);
    ci.hold(&e, &.{ kept_chain[0], kept_chain[1], "root" });
    try ci.takeHeld();
    try std.testing.expectEqual(@as(usize, 3), ci.verifiedChain().len);
    for (ci.peerCertificates(), ci.verifiedChain()[0..2]) |sent, on_path| try std.testing.expectEqual(sent.ptr, on_path.ptr);
    try std.testing.expectEqualStrings("root", ci.verifiedChain()[2]);
    ci = .init(storage[0..13]);
    ci.hold(&e, &.{ kept_chain[0], kept_chain[1], "root" });
    try std.testing.expectError(error.ConnectionInfoTooSmall, ci.takeHeld());
    // A second hold that does not fit leaves nothing of the first.
    ci = .init(storage[0..10]);
    ci.hold(&e, &.{});
    ci.hold(&e, &.{ "an anchor", "that does not fit" });
    try std.testing.expectError(error.ConnectionInfoTooSmall, ci.takeHeld());
    ci = .init(&storage);
    // A session made without verification may have no chain.
    e.chain_count = 0;
    ci.hold(&e, &.{});
    try ci.takeHeld();
    try std.testing.expectEqual(@as(usize, 0), ci.peerCertificates().len);
}

test "storeTicket: a NewSessionTicket for an entry another connection has taken is ignored (audit 2026-10-26, mutant 56)" {
    var entries: [1]ClientSession = undefined;
    var cache: SessionCache = .init(&entries, null);
    const entry = cache.reserve("a.test:443").?;
    var body_buf: [64]u8 = undefined;
    const body = try tlsresume.ticket.NewSessionTicket.encode(.{
        .ticket_lifetime = 100,
        .ticket_age_add = 7,
        .ticket_nonce = "",
        .ticket = "tkt",
    }, &body_buf);
    var c: Client = undefined;
    c.session_cache = &cache;
    c.session_entry = entry;
    c.handshake_time_ms = 5_000;
    c.cipher_suite = .AES_256_GCM_SHA384;
    c.alpn_protocol = "h2";
    // Another connection reserved the key since: our generation is stale.
    c.session_generation = entry.generation - 1;
    storeTicket(&c, body);
    try std.testing.expect(!entry.usable);
    try std.testing.expectEqual(@as(u16, 0), entry.ticket_len);
    // Our own generation: stored.
    c.session_generation = entry.generation;
    storeTicket(&c, body);
    try std.testing.expect(entry.usable);
    try std.testing.expectEqualStrings("tkt", entry.ticket());
    try std.testing.expectEqual(@as(i64, 5_000), entry.received_ms);
    try std.testing.expectEqual(@as(u32, 0), entry.max_early_data);
    // One that takes early data: what the connection was goes with it.
    var early_buf: [64]u8 = undefined;
    const limit = [_]u8{ 0, 0, 0x40, 0 };
    storeTicket(&c, try tlsresume.ticket.NewSessionTicket.encode(.{
        .ticket_lifetime = 100,
        .ticket_age_add = 7,
        .ticket_nonce = "",
        .ticket = "tkt2",
        .extensions = &.{.{ .ext_type = tlsresume.ticket.early_data_extension_type, .data = &limit }},
    }, &early_buf));
    try std.testing.expectEqualStrings("tkt2", entry.ticket());
    try std.testing.expectEqual(@as(u32, 0x4000), entry.max_early_data);
    try std.testing.expectEqual(@backingInt(tls.CipherSuite.AES_256_GCM_SHA384), entry.suite13);
    try std.testing.expectEqualStrings("h2", entry.alpn());
    // The next one takes none: that of the one before does not stay.
    storeTicket(&c, body);
    try std.testing.expectEqual(@as(u32, 0), entry.max_early_data);
}

test "client Certificate echoes the request context (RFC 8446 §4.4.2)" {
    const key: ClientAuth.PrivateKey = .{ .ed25519 = @as([32]u8, @splat(7)) };
    const auth: ClientAuth = .{ .certificate_chain = &.{"\x30\x00"}, .key = &key };
    var req: CertRequest = .{ .scheme_ok = false, .context_len = 3, .auth = auth };
    @memcpy(req.context[0..3], "xyz");
    var th = crypto.hash.sha2.Sha256.init(.{});
    var buf: [max_client_auth_len]u8 = undefined;
    var rng = std.Random.DefaultCsprng.init(@splat(1));
    // Empty Certificate: type 0b, length 7 = 1 + 3 (context) + 3 (empty list).
    try std.testing.expectEqualSlices(u8, "\x0b\x00\x00\x07\x03xyz\x00\x00\x00", try clientAuthMessages(&buf, &req, &th, rng.random()));
}

test "writeHandshakeRecords: over 2^14 - 1 bytes splits into records with sequence 0, 1" {
    // Decrypted independently, record by record, with the RFC 8446 §5.3
    // per-record nonce (iv XOR big-endian sequence number).
    const A = crypto.aead.aes_gcm.Aes128Gcm;
    const P = struct {
        const AEAD = A;
    };
    const key = @as([A.key_length]u8, @splat(1));
    const iv = @as([A.nonce_length]u8, @splat(2));
    // Just over one record's 2^14 - 1 handshake bytes, within what the
    // function is ever given (client auth messages + Finished).
    var payload: [16400]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i);
    var out_buf: [2 * (5 + 16384 + 16)]u8 = undefined;
    var w: Writer = .fixed(&out_buf);
    try writeHandshakeRecords(P, &w, &.{ payload[0..12000], payload[12000..] }, key, iv);
    var rest = w.buffered();
    var got: [16400]u8 = undefined;
    var n: usize = 0;
    var seq: u64 = 0;
    while (rest.len > 0) : (seq += 1) {
        const len = mem.readInt(u16, rest[3..5], .big);
        try std.testing.expectEqual(@as(u8, 23), rest[0]);
        const body = rest[5..][0..len];
        var nonce = iv;
        for (nonce[4..], mem.toBytes(mem.nativeToBig(u64, seq))) |*x, y| x.* ^= y;
        var pt: [16384 + 1]u8 = undefined;
        try A.decrypt(pt[0 .. len - 16], body[0 .. len - 16], body[len - 16 ..][0..16].*, rest[0..5], nonce, key);
        try std.testing.expectEqual(@as(u8, 22), pt[len - 17]); // inner content type: handshake
        @memcpy(got[n..][0 .. len - 17], pt[0 .. len - 17]);
        n += len - 17;
        rest = rest[5 + len ..];
    }
    try std.testing.expectEqual(@as(u64, 2), seq);
    try std.testing.expectEqualSlices(u8, &payload, got[0..n]);
}

test "KeyUpdate: one that does not fit the output stays due" {
    var input: Reader = .fixed("");
    var out_buf: [min_buffer_len]u8 = undefined;
    var dw: Writer.Discarding = .init(&out_buf);
    var c = testAppClient(&input, &dw.writer, &.{}, &.{});
    c.key_update_pending.store(true, .release);
    // Room for a small record, not for a KeyUpdate and one after it.
    var small: [40]u8 = undefined;
    const prepared = prepareCiphertextRecord(&c, &small, "x", .application_data);
    try std.testing.expectEqual(0, prepared.ciphertext_end);
    try std.testing.expectEqual(0, prepared.cleartext_len);
    try std.testing.expect(c.key_update_pending.load(.acquire));
}

test "a TLS 1.2 record of more than 2^14 octets after the handshake is record_overflow, before it is opened" {
    for ([_]struct { n: u16, err: ReadError }{
        .{ .n = max_plaintext_len, .err = error.TlsBadRecordMac },
        .{ .n = max_plaintext_len + 1, .err = error.TlsRecordOverflow },
    }) |case| {
        // Explicit nonce, `n` octets of ciphertext and a tag, all zero.
        var rec: [5 + 8 + max_plaintext_len + 1 + 16]u8 = @splat(0);
        const len = 5 + 8 + @as(usize, case.n) + 16;
        rec[0..3].* = .{ @backingInt(tls.ContentType.application_data), 3, 3 };
        mem.writeInt(u16, rec[3..5], @intCast(len - 5), .big);
        var input: Reader = .fixed(rec[0..len]);
        var out_buf: [min_buffer_len]u8 = undefined;
        var dw: Writer.Discarding = .init(&out_buf);
        var read_buf: [max_ciphertext_len]u8 = undefined;
        var c = testAppClient(&input, &dw.writer, &.{}, &read_buf);
        c.tls_version = .tls_1_2;
        c.application_cipher = .{ .AES_128_GCM_SHA256 = .{ .tls_1_2 = .{
            .client_write_MAC_key = .{},
            .server_write_MAC_key = .{},
            .client_write_key = @splat(3),
            .server_write_key = @splat(4),
            .client_write_IV = @splat(5),
            .server_write_IV = @splat(6),
            .client_salt = @splat(7),
        } } };
        try std.testing.expectError(error.ReadFailed, readIndirect(&c));
        try std.testing.expectEqual(@as(?ReadError, case.err), c.read_err);
    }
}

test "TLS 1.2 record limit: an unbuffered writer is told too, whichever slice is the one not sent" {
    var input: Reader = .fixed("");
    var out_buf: [min_buffer_len]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    for ([_][]const []const u8{ &.{"cd"}, &.{ "ab", "cd" } }) |data| {
        var c = testAppClient(&input, &out, &.{}, &.{});
        c.tls_version = .tls_1_2;
        c.application_cipher = .{ .AES_128_GCM_SHA256 = .{ .tls_1_2 = .{
            .client_write_MAC_key = .{},
            .server_write_MAC_key = .{},
            .client_write_key = @splat(3),
            .server_write_key = @splat(4),
            .client_write_IV = @splat(5),
            .server_write_IV = @splat(6),
            .client_salt = @splat(7),
        } } };
        c.write_seq = tls12_record_limit;
        var slices: [2][]const u8 = undefined;
        @memcpy(slices[0..data.len], data);
        try std.testing.expectError(error.WriteFailed, c.writer.writeVec(slices[0..data.len]));
        try std.testing.expectEqual(@as(?WriteError, error.RecordLimit), c.write_err);
        try std.testing.expectEqual(0, out.end);
    }
}

/// A TLS 1.3 client past its handshake (AES-128-GCM, fixed keys) writing
/// into `output` from `write_buffer` and decrypting into `read_buffer`.
fn testAppClient(input: *Reader, output: *Writer, write_buffer: []u8, read_buffer: []u8) Client {
    return .{
        .input = input,
        .reader = .{ .buffer = read_buffer, .vtable = &.{ .stream = stream, .readVec = readVec }, .seek = 0, .end = 0 },
        .output = output,
        .writer = .{ .buffer = write_buffer, .vtable = &.{ .drain = drain, .flush = flush } },
        .tls_version = .tls_1_3,
        .read_seq = 0,
        .write_seq = 0,
        .received_close_notify = false,
        .allow_truncation_attacks = false,
        .application_cipher = .{ .AES_128_GCM_SHA256 = .{ .tls_1_3 = .{
            .client_secret = @splat(1),
            .server_secret = @splat(2),
            .client_key = @splat(3),
            .server_key = @splat(4),
            .client_iv = @splat(5),
            .server_iv = @splat(6),
        } } },
        .ssl_key_log = null,
    };
}

test "flush: a write_buffer larger than output's room goes out whole (sweep 2026-10-28)" {
    // `output` drains to nowhere and holds one record at a time, as a
    // socket writer with a `min_buffer_len` buffer does. std sealed one
    // record on flush and dropped the rest of the 40,000 bytes.
    var in_buf: [0]u8 = undefined;
    var input: Reader = .fixed(&in_buf);
    var out_buf: [min_buffer_len]u8 = undefined;
    var dw: Writer.Discarding = .init(&out_buf);
    var write_buf: [64 * 1024]u8 = undefined;
    var c = testAppClient(&input, &dw.writer, &write_buf, &.{});
    const payload: [40_000]u8 = @splat('x');
    try c.writer.writeAll(&payload);
    try c.writer.flush();
    // Every plaintext byte went out: each record adds a 5-byte header, the
    // inner content type and a 16-byte tag (records also fill the room left
    // after a full one, so there are more than the minimal three).
    try std.testing.expectEqual(@as(usize, 0), c.writer.end);
    try std.testing.expect(c.write_seq >= 3);
    try std.testing.expectEqual(@as(u64, payload.len + c.write_seq * (5 + 1 + 16)), dw.fullCount());
}

test "init: input or output buffer under min_buffer_len is BufferTooSmall, not an assert (sweep 2026-10-28)" {
    var entropy: [Options.entropy_len]u8 = @splat(7);
    var small: [64]u8 = undefined;
    var big_in: [min_buffer_len]u8 = undefined;
    var big_out: [min_buffer_len]u8 = undefined;
    var buf: [64]u8 = undefined;
    var rbuf: [max_ciphertext_len]u8 = undefined;
    const opts: Options = .{ .host = .no_verification, .ca = .no_verification, .write_buffer = &buf, .read_buffer = &rbuf, .entropy = &entropy, .realtime_now = .zero };
    {
        var input: Reader = .fixed(&small);
        var dw: Writer.Discarding = .init(&big_out);
        try std.testing.expectError(error.BufferTooSmall, init(&input, &dw.writer, opts));
    }
    {
        // A socket-like writer (its rebase drains, never grows) with a small
        // buffer; std's greedy slice asserted on it at the first record.
        var input: Reader = .fixed(&big_in);
        var dw: Writer.Discarding = .init(&small);
        try std.testing.expectError(error.BufferTooSmall, init(&input, &dw.writer, opts));
        // The same writer after init: WriteFailed, not an assert.
        var c = testAppClient(&input, &dw.writer, &buf, &.{});
        try c.writer.writeAll("hi");
        try std.testing.expectError(error.WriteFailed, c.writer.flush());
    }
    {
        // A read_buffer one byte short of the largest record's plaintext.
        var input: Reader = .fixed(&big_in);
        var dw: Writer.Discarding = .init(&big_out);
        var o = opts;
        o.read_buffer = rbuf[0 .. rbuf.len - 1];
        try std.testing.expectError(error.BufferTooSmall, init(&input, &dw.writer, o));
        o.read_buffer = &.{};
        try std.testing.expectError(error.BufferTooSmall, init(&input, &dw.writer, o));
    }
    {
        // A growing writer starts empty and is fine; the handshake then
        // fails on the empty input, past the buffer checks.
        var input: Reader = .fixed(&big_in);
        input.end = 0;
        var aw: Writer.Allocating = .init(std.testing.allocator);
        defer aw.deinit();
        try std.testing.expectError(error.TlsConnectionTruncated, init(&input, &aw.writer, opts));
    }
}

test "KeyUpdate: one ends its record; a message after it in the same record is unexpected_message (RFC 8446 §5.1, sweep 2026-10-28)" {
    const A = crypto.aead.aes_gcm.Aes128Gcm;
    const ku = [_]u8{ @backingInt(tls.HandshakeType.key_update), 0, 0, 1, 0 };
    for ([_]usize{ 1, 2 }) |count| {
        // One record from the server (key 4.., iv 6.., sequence 0) holding
        // `count` KeyUpdates.
        var inner: [2 * ku.len + 1]u8 = undefined;
        for (0..count) |i| @memcpy(inner[i * ku.len ..][0..ku.len], &ku);
        inner[count * ku.len] = @backingInt(tls.ContentType.handshake);
        const pt = inner[0 .. count * ku.len + 1];
        var rec: [5 + inner.len + A.tag_length]u8 = undefined;
        rec[0..5].* = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, @intCast(pt.len + A.tag_length) };
        A.encrypt(rec[5..][0..pt.len], rec[5 + pt.len ..][0..A.tag_length], pt, rec[0..5], @splat(6), @splat(4));
        var input: Reader = .fixed(rec[0 .. 5 + pt.len + A.tag_length]);
        var out_buf: [min_buffer_len]u8 = undefined;
        var dw: Writer.Discarding = .init(&out_buf);
        var read_buf: [max_ciphertext_len]u8 = undefined;
        var c = testAppClient(&input, &dw.writer, &.{}, &read_buf);
        const key_before = c.application_cipher.AES_128_GCM_SHA256.tls_1_3.server_key;
        if (count == 1) {
            try std.testing.expectEqual(@as(usize, 0), try readIndirect(&c));
            try std.testing.expect(!mem.eql(u8, &key_before, &c.application_cipher.AES_128_GCM_SHA256.tls_1_3.server_key));
        } else {
            try std.testing.expectError(error.ReadFailed, readIndirect(&c));
            try std.testing.expectEqual(@as(?ReadError, error.TlsUnexpectedMessage), c.read_err);
            // Refused before any key was switched.
            try std.testing.expectEqualSlices(u8, &key_before, &c.application_cipher.AES_128_GCM_SHA256.tls_1_3.server_key);
        }
    }
}

/// HKDF-Expand-Label (RFC 8446 §7.1) written out for the tests, SHA-256.
fn testExpandLabel(secret: *const [32]u8, label: []const u8, context: []const u8, out: []u8) void {
    var info: [2 + 1 + 6 + 32 + 1 + 64]u8 = undefined;
    mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = @intCast(6 + label.len);
    @memcpy(info[3..9], "tls13 ");
    @memcpy(info[9..][0..label.len], label);
    var n = 9 + label.len;
    info[n] = @intCast(context.len);
    @memcpy(info[n + 1 ..][0..context.len], context);
    n += 1 + context.len;
    crypto.kdf.hkdf.HkdfSha256.expand(out, info[0..n], secret.*);
}

test "mutation 2026-12-05: exportKeyingMaterial TLS 1.3 hashes its context (RFC 8446 §7.5) and maps the length limits; TLS 1.2 maps its context limit" {
    var c: Client = undefined;
    const secret: [32]u8 = @splat(3);
    c.exporter = .{ .tls13 = .{ .hash = .sha256, .secret = @splat(3) } };
    var got: [20]u8 = undefined;
    var want: [20]u8 = undefined;
    // Exporter(label, context, n) = Expand-Label(Derive-Secret(secret, label, ""), "exporter", Hash(context), n).
    var empty: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash("", &empty, .{});
    var derived: [32]u8 = undefined;
    testExpandLabel(&secret, "EXPERIMENTAL-x", &empty, &derived);
    var ctx_hash: [32]u8 = undefined;
    crypto.hash.sha2.Sha256.hash("some context", &ctx_hash, .{});
    testExpandLabel(&derived, "exporter", &ctx_hash, &want);
    try c.exportKeyingMaterial("EXPERIMENTAL-x", "some context", &got);
    try std.testing.expectEqualSlices(u8, &want, &got);
    // The limits: a label of 250 octets (6 + 250 > 255), an output over 255 hash blocks.
    const long_label: [250]u8 = @splat('l');
    try std.testing.expectError(error.ExporterLengthInvalid, c.exportKeyingMaterial(&long_label, null, &got));
    var huge: [255 * 32 + 1]u8 = undefined;
    try std.testing.expectError(error.ExporterLengthInvalid, c.exportKeyingMaterial("EXPERIMENTAL-x", null, &huge));
    // TLS 1.2: a context over the u16 length field.
    c.exporter = .{ .tls12 = .{ .hash = .sha256, .master = @splat(1), .randoms = @splat(2) } };
    const big_ctx = try std.testing.allocator.alloc(u8, 0x10000);
    defer std.testing.allocator.free(big_ctx);
    @memset(big_ctx, 'c');
    try std.testing.expectError(error.ExporterLengthInvalid, c.exportKeyingMaterial("EXPERIMENTAL-x", big_ctx, &got));
    try c.exportKeyingMaterial("EXPERIMENTAL-x", big_ctx[0..0xffff], &got);
}

test "mutation 2026-12-05: a KeyUpdate logs the next traffic secret of its own direction (RFC 8446 §7.2)" {
    const A = crypto.aead.aes_gcm.Aes128Gcm;
    var log_w: Writer.Allocating = .init(std.testing.allocator);
    defer log_w.deinit();
    var key_log: SslKeyLog = .{ .client_key_seq = 0, .server_key_seq = 0, .client_random = @splat(9), .writer = &log_w.writer };
    var rnd_hex: [64]u8 = undefined;
    _ = std.fmt.bufPrint(&rnd_hex, "{x}", .{key_log.client_random}) catch unreachable;
    // Server direction: one KeyUpdate record (key 4, iv 6, sequence 0).
    const ku = [_]u8{ @backingInt(tls.HandshakeType.key_update), 0, 0, 1, 0, @backingInt(tls.ContentType.handshake) };
    var rec: [5 + ku.len + A.tag_length]u8 = undefined;
    rec[0..5].* = .{ @backingInt(tls.ContentType.application_data), 3, 3, 0, @intCast(ku.len + A.tag_length) };
    A.encrypt(rec[5..][0..ku.len], rec[5 + ku.len ..][0..A.tag_length], &ku, rec[0..5], @splat(6), @splat(4));
    var input: Reader = .fixed(&rec);
    var out_buf: [min_buffer_len]u8 = undefined;
    var dw: Writer.Discarding = .init(&out_buf);
    var read_buf: [max_ciphertext_len]u8 = undefined;
    var write_buf: [64]u8 = undefined;
    var c = testAppClient(&input, &dw.writer, &write_buf, &read_buf);
    c.ssl_key_log = &key_log;
    try std.testing.expectEqual(@as(usize, 0), try readIndirect(&c));
    var next_server: [32]u8 = undefined;
    testExpandLabel(&@as([32]u8, @splat(2)), "traffic upd", "", &next_server);
    // Client direction: a due KeyUpdate goes out before the next record.
    c.key_update_pending.store(true, .release);
    try c.writer.writeAll("x");
    try c.writer.flush();
    var next_client: [32]u8 = undefined;
    testExpandLabel(&@as([32]u8, @splat(1)), "traffic upd", "", &next_client);
    var want: [2 * 160]u8 = undefined;
    const text = std.fmt.bufPrint(&want, "SERVER_TRAFFIC_SECRET_0 {s} {x}\nCLIENT_TRAFFIC_SECRET_0 {s} {x}\n", .{ rnd_hex, next_server, rnd_hex, next_client }) catch unreachable;
    try std.testing.expectEqualStrings(text, log_w.written());
}

test "KeyUpdate: a request that arrives while ours is being sealed is answered by the next record" {
    // The key log is written after the KeyUpdate is sealed and before the next
    // record: a writer there stands for the reading thread.
    const Arriving = struct {
        writer: Writer = .{ .vtable = &.{ .drain = noteDrain }, .buffer = &.{} },
        client: *Client = undefined,
        armed: bool = true,
        lines: usize = 0,

        fn noteDrain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
            const self: *@This() = @alignCast(@fieldParentPtr("writer", w));
            if (self.armed) {
                self.armed = false;
                self.client.key_update_pending.store(true, .release);
            }
            for (data, 0..) |d, i| {
                const times = if (i == data.len - 1) splat else 1;
                self.lines += times * mem.count(u8, d, "\n");
            }
            return Writer.countSplat(data, splat);
        }
    };
    var arriving: Arriving = .{};
    var key_log: SslKeyLog = .{ .client_key_seq = 0, .server_key_seq = 0, .client_random = @splat(9), .writer = &arriving.writer };
    var input: Reader = .fixed("");
    var out_buf: [min_buffer_len]u8 = undefined;
    var dw: Writer.Discarding = .init(&out_buf);
    var read_buf: [max_ciphertext_len]u8 = undefined;
    var write_buf: [64]u8 = undefined;
    var c = testAppClient(&input, &dw.writer, &write_buf, &read_buf);
    c.ssl_key_log = &key_log;
    arriving.client = &c;

    c.key_update_pending.store(true, .release);
    try c.writer.writeAll("x");
    try c.writer.flush();
    // Ours, the one that answers the request made meanwhile, then the data.
    try std.testing.expectEqual(@as(usize, 2), arriving.lines);
    try std.testing.expectEqual(@as(u64, 1), c.write_seq);
    try std.testing.expect(!c.key_update_pending.load(.acquire));
}

test "init: a realtime_now outside i64 milliseconds is RealtimeInvalid (sweep 2026-10-28)" {
    var entropy: [Options.entropy_len]u8 = @splat(7);
    var in_buf: [min_buffer_len]u8 = undefined;
    var input: Reader = .fixed(&in_buf);
    var out_buf: [min_buffer_len]u8 = undefined;
    var dw: Writer.Discarding = .init(&out_buf);
    var buf: [64]u8 = undefined;
    var rbuf: [max_ciphertext_len]u8 = undefined;
    for ([_]i96{ std.math.maxInt(i96), std.math.minInt(i96) }) |ns| {
        const opts: Options = .{ .host = .no_verification, .ca = .no_verification, .write_buffer = &buf, .read_buffer = &rbuf, .entropy = &entropy, .realtime_now = .{ .nanoseconds = ns } };
        try std.testing.expectError(error.RealtimeInvalid, init(&input, &dw.writer, opts));
    }
}

test "init with ech_config_list: TLS 1.3 only, the list checked; the outer hello names the public name and carries the offer" {
    var entropy: [Options.entropy_len]u8 = @splat(7);
    var in_buf: [min_buffer_len]u8 = undefined;
    var out_buf: [min_buffer_len]u8 = undefined;
    var buf: [64]u8 = undefined;
    var rbuf: [max_ciphertext_len]u8 = undefined;
    // An ECHConfigList of one X25519 config (HKDF-SHA256, AES-128-GCM),
    // public name "public.example".
    const pk = std.crypto.dh.X25519.KeyPair.generateDeterministic(@splat(3)).public_key;
    const contents = [_]u8{ 9, 0x00, 0x20, 0, 32 } ++ pk ++ [_]u8{ 0, 4, 0, 1, 0, 1, 0, 14 } ++ "public.example".* ++ [_]u8{ 0, 0 };
    const config = [_]u8{ 0xfe, 0x0d, 0, contents.len } ++ contents;
    const list = [_]u8{ 0, config.len } ++ config;
    var base: Options = .{ .host = .{ .explicit = "inner.example" }, .ca = .no_verification, .write_buffer = &buf, .read_buffer = &rbuf, .entropy = &entropy, .realtime_now = .zero, .ech_config_list = &list };
    {
        var input: Reader = .fixed(&in_buf);
        input.end = 0;
        var w: Writer = .fixed(&out_buf);
        var o = base;
        o.max_version = .tls_1_2;
        try std.testing.expectError(error.VersionsInvalid, init(&input, &w, o));
        o = base;
        o.ech_config_list = list[0 .. list.len - 1];
        try std.testing.expectError(error.EchConfigInvalid, init(&input, &w, o));
        // A config of another KEM only.
        var other = list;
        other[2 + 4 + 2] = 0x10;
        o.ech_config_list = &other;
        try std.testing.expectError(error.EchConfigUnsupported, init(&input, &w, o));
    }
    // The hello on the wire (the server never answers).
    var input: Reader = .fixed(&in_buf);
    input.end = 0;
    var w: Writer = .fixed(&out_buf);
    try std.testing.expectError(error.TlsConnectionTruncated, init(&input, &w, base));
    const msg = w.buffered()[tls.record_header_len..];
    const sni = ech.findExt(msg, @backingInt(tls.ExtensionType.server_name)).?;
    try std.testing.expectEqualStrings("public.example", sni[5..]);
    const offer = ech.findExt(msg, ech.ext_encrypted_client_hello).?;
    // Outer, HKDF-SHA256, AES-128-GCM, config_id 9, a 32-octet enc, then the payload.
    try std.testing.expectEqualSlices(u8, &.{ 0, 0, 1, 0, 1, 9, 0, 32 }, offer[0..8]);
    try std.testing.expect(ech.findExt(msg, @backingInt(tls.ExtensionType.pre_shared_key)) == null);
    // Only TLS 1.3 offered, though min_version is 1.2 by default.
    try std.testing.expectEqualSlices(u8, &.{ 2, 0x03, 0x04 }, ech.findExt(msg, @backingInt(tls.ExtensionType.supported_versions)).?);
    // The outer random is not the inner one (entropy[0..32]).
    try std.testing.expect(!mem.eql(u8, msg[6..38], entropy[0..32]));
    base.ech_config_list = null;
}

test "init: server_name goes in SNI under .no_verification only; an IP literal sends none" {
    var entropy: [Options.entropy_len]u8 = @splat(7);
    var in_buf: [min_buffer_len]u8 = undefined;
    var out_buf: [min_buffer_len]u8 = undefined;
    var buf: [64]u8 = undefined;
    var rbuf: [max_ciphertext_len]u8 = undefined;
    const base: Options = .{ .host = .no_verification, .ca = .no_verification, .write_buffer = &buf, .read_buffer = &rbuf, .entropy = &entropy, .realtime_now = .zero };
    const Case = struct { name: []const u8, sni: ?[]const u8 };
    for ([_]Case{
        .{ .name = "db.example.com", .sni = "db.example.com" },
        .{ .name = "", .sni = null },
        .{ .name = "127.0.0.1", .sni = null },
        .{ .name = "::1", .sni = null },
    }) |case| {
        var input: Reader = .fixed(&in_buf);
        input.end = 0;
        var w: Writer = .fixed(&out_buf);
        var o = base;
        o.server_name = case.name;
        // The hello on the wire (the server never answers).
        try std.testing.expectError(error.TlsConnectionTruncated, init(&input, &w, o));
        const msg = w.buffered()[tls.record_header_len..];
        const sni = ech.findExt(msg, @backingInt(tls.ExtensionType.server_name));
        if (case.sni) |want| {
            try std.testing.expectEqualStrings(want, sni.?[5..]);
        } else try std.testing.expect(sni == null);
    }
    // Only for an unverified host, and no longer than a host may be.
    var input: Reader = .fixed(&in_buf);
    input.end = 0;
    var w: Writer = .fixed(&out_buf);
    var o = base;
    o.host = .{ .explicit = "a.example" };
    o.server_name = "b.example";
    try std.testing.expectError(error.HostNameInvalid, init(&input, &w, o));
    const long: [256]u8 = @splat('a');
    o = base;
    o.server_name = &long;
    try std.testing.expectError(error.HostNameInvalid, init(&input, &w, o));
    o.server_name = long[0..255];
    try std.testing.expectError(error.TlsConnectionTruncated, init(&input, &w, o));
}

test "encryptedExtensionsAlpn: one answer, or none; twice is refused" {
    const offered = [_][]const u8{"h2"};
    // server_name (empty) + ALPN "h2".
    var one = "\x00\x00\x00\x00\x00\x10\x00\x05\x00\x03\x02h2".*;
    var d: tls.Decoder = .fromTheirSlice(&one);
    try std.testing.expectEqualStrings("h2", (try encryptedExtensionsAlpn(&d, &offered)).?);
    // Not offered anything: the server's answer is ignored, as std does.
    var one2 = one;
    d = .fromTheirSlice(&one2);
    try std.testing.expectEqual(@as(?[]const u8, null), try encryptedExtensionsAlpn(&d, &.{}));
    var twice = "\x00\x10\x00\x05\x00\x03\x02h2\x00\x10\x00\x05\x00\x03\x02h2".*;
    d = .fromTheirSlice(&twice);
    try std.testing.expectError(error.TlsIllegalParameter, encryptedExtensionsAlpn(&d, &offered));
    var none = "\x00\x00\x00\x00".*;
    d = .fromTheirSlice(&none);
    try std.testing.expectEqual(@as(?[]const u8, null), try encryptedExtensionsAlpn(&d, &offered));
}

test "sweep: the server-controlled ALPN and CertificateRequest parsers on damaged input" {
    // Valid encodings damaged at random (a byte set, flipped or dropped,
    // length fields aimed at), seeded and deterministic. Every result is a
    // clean error or a value within the input's promises: an ALPN choice is
    // always one of ours, a request context never over 255 bytes.
    const offered = [_][]const u8{ "h2", "http/1.1" };
    const ee = "\x00\x10\x00\x0b\x00\x09\x08http/1.1\x00\x00\x00\x00";
    const cr = "\x02ab\x00\x0a\x00\x0d\x00\x06\x00\x04\x05\x03\x08\x07";
    var reach = [_]usize{ 0, 0, 0, 0 };
    for (0..20_000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        const r = prng.random();
        const src: []const u8 = if (seed % 2 == 0) ee else cr;
        var buf: [64]u8 = undefined;
        @memcpy(buf[0..src.len], src);
        var len = src.len;
        for (0..r.intRangeAtMost(usize, 1, 3)) |_| {
            switch (r.uintLessThan(u8, 4)) {
                0 => buf[r.uintLessThan(usize, len)] = r.int(u8),
                1 => buf[r.uintLessThan(usize, len)] ^= @as(u8, 1) << r.int(u3),
                2 => buf[r.uintLessThan(usize, @min(len, 8))] = r.uintLessThan(u8, 12), // length fields
                else => len = r.uintAtMost(usize, len),
            }
            if (len == 0) break;
        }
        var d: tls.Decoder = .fromTheirSlice(buf[0..len]);
        if (seed % 2 == 0) {
            if (encryptedExtensionsAlpn(&d, &offered)) |sel| {
                if (sel) |s| {
                    try std.testing.expect(s.ptr == offered[0].ptr or s.ptr == offered[1].ptr);
                    reach[0] += 1;
                }
            } else |_| reach[1] += 1;
        } else {
            if (pcr(&d, .ed25519)) |req| {
                try std.testing.expect(req.context_len <= 255);
                reach[2] += 1;
            } else |_| reach[3] += 1;
        }
    }
    // Measured 2026-10-04: 323 ALPN answers accepted (each one of ours),
    // 8 209 refused; 1 394 requests parsed, 8 606 refused.
    try std.testing.expect(reach[0] > 200 and reach[1] > 6000);
    try std.testing.expect(reach[2] > 1000 and reach[3] > 6000);
}

test "entryExtensions: TLS 1.3 CertificateEntry OCSP and SCTs are kept; malformed or unasked ones refused" {
    var storage: [256]u8 = undefined;
    var ci: ConnectionInfo = .init(&storage);
    // status_request: ocsp(1), u24 5, the response; then an SCT list of one.
    const exts = "\x00\x05\x00\x09\x01\x00\x00\x05\x30\x03\x0a\x01\x01" ++
        "\x00\x12\x00\x07\x00\x05\x00\x03abc";
    try entryExtensions(&ci, .fromTheirSlice(@constCast(exts)), true, true);
    try std.testing.expectEqualSlices(u8, "\x30\x03\x0a\x01\x01", ci.ocsp_response);
    try std.testing.expectEqual(@as(usize, 1), ci.signedCertificateTimestamps().len);
    try std.testing.expectEqualStrings("abc", ci.signedCertificateTimestamps()[0]);
    // Not asked for: refused, nothing kept.
    var ci2: ConnectionInfo = .init(&storage);
    try std.testing.expectError(error.TlsUnsupportedExtension, entryExtensions(&ci2, .fromTheirSlice(@constCast(exts)), false, false));
    try std.testing.expectEqual(@as(usize, 0), ci2.ocsp_response.len);
    // A list length that lies, an empty SCT, a status type that is not ocsp.
    try std.testing.expectError(error.TlsDecodeError, keepScts(&ci2, "\x00\x09\x00\x03abc"));
    try std.testing.expectError(error.TlsDecodeError, keepScts(&ci2, "\x00\x02\x00\x00"));
    try std.testing.expectError(error.TlsDecodeError, parseCertificateStatus("\x02\x00\x00\x01\x00"));
    try std.testing.expectError(error.TlsDecodeError, parseCertificateStatus("\x01\x00\x00\x02\x00"));
}

test "exportKeyingMaterial: TLS 1.2 refuses reserved labels; no exporter before a handshake" {
    var c: Client = undefined;
    c.exporter = .none;
    var out: [8]u8 = undefined;
    try std.testing.expectError(error.ExporterUnavailable, c.exportKeyingMaterial("EXPERIMENTAL-x", null, &out));
    c.exporter = .{ .tls12 = .{ .hash = .sha256, .master = @splat(1), .randoms = @splat(2) } };
    try std.testing.expectError(error.ExporterLabelReserved, c.exportKeyingMaterial("master secret", null, &out));
    try c.exportKeyingMaterial("EXPERIMENTAL-x", null, &out);
    var with_ctx: [8]u8 = undefined;
    try c.exportKeyingMaterial("EXPERIMENTAL-x", "", &with_ctx);
    // RFC 5705: an empty context is not no context in TLS 1.2.
    try std.testing.expect(!std.mem.eql(u8, &out, &with_ctx));
    c.exporter = .{ .tls13 = .{ .hash = .sha256, .secret = @splat(3) } };
    try c.exportKeyingMaterial("EXPERIMENTAL-x", null, &out);
    try c.exportKeyingMaterial("EXPERIMENTAL-x", "", &with_ctx);
    // RFC 8446 §7.5: in TLS 1.3 they are the same.
    try std.testing.expectEqualSlices(u8, &out, &with_ctx);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "re-audit 2026-10-28: end: close_notify goes out on a minimal output; a too-small output is WriteFailed, not an assert" {
    var in_buf: [0]u8 = undefined;
    var input: Reader = .fixed(&in_buf);
    var buf: [64]u8 = undefined;
    {
        var out_buf: [min_buffer_len]u8 = undefined;
        var dw: Writer.Discarding = .init(&out_buf);
        var c = testAppClient(&input, &dw.writer, &buf, &.{});
        try c.end();
        // 5-byte header, the 2-byte alert, its inner type and the 16-byte tag.
        try std.testing.expectEqual(@as(u64, 5 + 2 + 1 + 16), dw.fullCount());
    }
    {
        var small: [64]u8 = undefined;
        var dw: Writer.Discarding = .init(&small);
        var c = testAppClient(&input, &dw.writer, &buf, &.{});
        try std.testing.expectError(error.WriteFailed, c.end());
    }
}

// ── mutation 2026-11-28: delta mutation audit of the ECH confirmation, the hybrid shares ──

/// RFC 9849 §7.2: HKDF-Expand-Label(HKDF-Extract(0, random), label, th, 8) with SHA-256, by hand
/// (the HKDF extract is HMAC(salt, ikm); the 8-octet expansion is the first octets of T(1)).
fn mutConfirm(random: *const [32]u8, label: []const u8, th: []const u8) [8]u8 {
    const Hmac = crypto.auth.hmac.sha2.HmacSha256;
    var prk: [32]u8 = undefined;
    Hmac.create(&prk, random, &@as([32]u8, @splat(0)));
    var info: [2 + 1 + 6 + 64 + 1 + 64 + 1]u8 = undefined;
    var n: usize = 0;
    mem.writeInt(u16, info[0..2], 8, .big);
    info[2] = @intCast(6 + label.len);
    @memcpy(info[3..9], "tls13 ");
    @memcpy(info[9..][0..label.len], label);
    n = 9 + label.len;
    info[n] = @intCast(th.len);
    @memcpy(info[n + 1 ..][0..th.len], th);
    n += 1 + th.len;
    info[n] = 1;
    var t1: [32]u8 = undefined;
    Hmac.create(&t1, info[0 .. n + 1], &prk);
    return t1[0..8].*;
}

test "mutation 2026-11-28: echShConfirmed checks the last 8 random octets over the transcript, the inner hello and the ServerHello with them zero" {
    const P = @FieldType(cipher.HandshakeCipher, "AES_128_GCM_SHA256").A;
    const Sha256 = sha2.Sha256;
    const inner_random: [32]u8 = @splat(0x42);
    var sh: [4 + 2 + 32 + 1 + 32 + 10]u8 = undefined;
    for (&sh, 0..) |*b, i| b.* = @truncate(i * 3 + 1);
    const inner = "the inner hello's bytes";
    var prior = Sha256.init(.{});
    prior.update("transcript so far");
    var h = prior;
    h.update(inner);
    h.update(sh[0..30]);
    h.update(&@as([8]u8, @splat(0)));
    h.update(sh[38..]);
    const conf = mutConfirm(&inner_random, "ech accept confirmation", &h.peek());
    @memcpy(sh[30..38], &conf);
    try std.testing.expect(echShConfirmed(P, prior, inner, &sh, &inner_random));
    // Every part counts.
    try std.testing.expect(!echShConfirmed(P, prior, "another inner hello", &sh, &inner_random));
    try std.testing.expect(!echShConfirmed(P, Sha256.init(.{}), inner, &sh, &inner_random));
    for ([_]usize{ 0, 29, 30, 37, 38, 60 }) |at| {
        sh[at] ^= 1;
        try std.testing.expect(!echShConfirmed(P, prior, inner, &sh, &inner_random));
        sh[at] ^= 1;
    }
    var other = inner_random;
    other[0] ^= 1;
    try std.testing.expect(!echShConfirmed(P, prior, inner, &sh, &other));
    // A ServerHello too short to hold the random is not a confirmation.
    try std.testing.expect(!echShConfirmed(P, prior, inner, sh[0..37], &inner_random));
}

test "mutation 2026-11-28: echHrrConfirmed checks the extension's 8 octets over message_hash(inner hello 1) and the HelloRetryRequest with them zero" {
    const P = @FieldType(cipher.HandshakeCipher, "AES_128_GCM_SHA256").A;
    const Sha256 = sha2.Sha256;
    const inner_random: [32]u8 = @splat(0x24);
    var hrr: [60]u8 = undefined;
    for (&hrr, 0..) |*b, i| b.* = @truncate(i * 5 + 3);
    const inner1 = "the first inner hello";
    var h1: [32]u8 = undefined;
    Sha256.hash(inner1, &h1, .{});
    var t = Sha256.init(.{});
    t.update(&.{ 254, 0, 0, 32 }); // message_hash, RFC 8446 §4.4.1
    t.update(&h1);
    t.update(hrr[0..20]);
    t.update(&@as([8]u8, @splat(0)));
    t.update(hrr[28..]);
    const conf = mutConfirm(&inner_random, "hrr ech accept confirmation", &t.peek());
    @memcpy(hrr[20..28], &conf);
    const fresh = Sha256.init(.{});
    try std.testing.expect(echHrrConfirmed(P, fresh, inner1, &hrr, hrr[20..28], &inner_random));
    try std.testing.expect(!echHrrConfirmed(P, fresh, "another first hello", &hrr, hrr[20..28], &inner_random));
    for ([_]usize{ 0, 19, 20, 27, 28, 59 }) |at| {
        hrr[at] ^= 1;
        try std.testing.expect(!echHrrConfirmed(P, fresh, inner1, &hrr, hrr[20..28], &inner_random));
        hrr[at] ^= 1;
    }
}

test "mutation 2026-11-28: encryptedExtensionsEch finds the retry configs among other extensions, and a second one is illegal_parameter" {
    var none = [_]u8{ 0, 5, 0, 0 };
    try std.testing.expect((try encryptedExtensionsEch(.fromTheirSlice(&none))) == null);
    var one = [_]u8{ 0, 5, 0, 1, 9, 0xfe, 0x0d, 0, 2, 7, 8 };
    try std.testing.expectEqualSlices(u8, &.{ 7, 8 }, (try encryptedExtensionsEch(.fromTheirSlice(&one))).?);
    var two = [_]u8{ 0xfe, 0x0d, 0, 1, 7, 0xfe, 0x0d, 0, 1, 8 };
    try std.testing.expectError(error.TlsIllegalParameter, encryptedExtensionsEch(.fromTheirSlice(&two)));
}

test "mutation 2026-11-28: the NIST hybrid shares are exactly the ECDH share and the ML-KEM ciphertext, nothing after it" {
    var seed: [176]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @truncate(i *% 13 +% 5);
    var seed2: [176]u8 = undefined;
    for (&seed2, 0..) |*b, i| b.* = @truncate(i *% 17 +% 9);
    var other = KeyShare.init(&seed2);
    // P-256 + ML-KEM-768: 65 + 1088 octets.
    {
        var ks = KeyShare.init(&seed);
        try ks.ensure(secp256r1_mlkem768);
        try other.ensure(.secp256r1);
        var share: [65 + mlkem.MLKem768.ciphertext_length + 1]u8 = @splat(0);
        @memcpy(share[0..65], other.publicKey(.secp256r1));
        try ks.exchange(secp256r1_mlkem768, share[0 .. share.len - 1]);
        try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(secp256r1_mlkem768, &share));
        try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(secp256r1_mlkem768, share[1 .. share.len - 1]));
    }
    // P-384 + ML-KEM-1024: 97 + 1568 octets.
    {
        var ks = KeyShare.init(&seed);
        try ks.ensure(secp384r1_mlkem1024);
        try other.ensure(.secp384r1);
        var share: [97 + mlkem.MLKem1024.ciphertext_length + 1]u8 = @splat(0);
        @memcpy(share[0..97], other.publicKey(.secp384r1));
        try ks.exchange(secp384r1_mlkem1024, share[0 .. share.len - 1]);
        try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(secp384r1_mlkem1024, &share));
        try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(secp384r1_mlkem1024, share[1 .. share.len - 1]));
    }
}

test "KeyShare.exchange: a group with no key generated is the server's error" {
    const seed: [176]u8 = @splat(0x61);
    var ks = KeyShare.init(&seed);
    try ks.ensure(.x25519);
    // ML-KEM's decapsulation key is made again when it is missing, so only
    // the check keeps an unoffered group from answering.
    const share: [mlkem.MLKem1024.ciphertext_length]u8 = @splat(0);
    try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(mlkem1024, &share));
}

test "ML-DSA server signature (2026-12-03): each parameter set verifies under its own scheme only, TLS 1.3 only, offered only" {
    const label = strRepeat(" ", 64) ++ "TLS 1.3, server CertificateVerify\x00";
    const th: [32]u8 = @splat(0x5a);
    var content: [label.len + th.len]u8 = undefined;
    @memcpy(content[0..label.len], label);
    @memcpy(content[label.len..], &th);
    const parts: []const []const u8 = &.{ label, &th };
    const sets = .{
        .{ x509.MlDsa.ml_dsa_44, hello.mldsa44, KeyAlgo.ml_dsa_44 },
        .{ x509.MlDsa.ml_dsa_65, hello.mldsa65, KeyAlgo.ml_dsa_65 },
        .{ x509.MlDsa.ml_dsa_87, hello.mldsa87, KeyAlgo.ml_dsa_87 },
    };
    inline for (sets, 0..) |set, i| {
        const M = x509.MlDsa.Impl(set[0]);
        const kp = try M.KeyPair.generateDeterministic(@splat(@intCast(i + 1)));
        var sig = (try kp.sign(&content, null)).toBytes();
        var key: CertificatePublicKey = undefined;
        try key.init(set[2], &kp.public_key.toBytes());
        try testServerSignature(&key, set[1], &sig, parts);
        // Another parameter set's scheme over this key: not this key's.
        const other = if (i == 0) hello.mldsa65 else hello.mldsa44;
        try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignature(&key, other, &sig, parts));
        // TLS 1.2 never takes ML-DSA (draft-ietf-tls-mldsa).
        try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignatureIn(.tls_1_2, &key, set[1], &sig, parts));
        // A scheme the hello did not offer.
        var d0_buf: [4 + tls13.certverify.max_signature_len]u8 = undefined;
        var d0 = serverSignatureDecoder(&d0_buf, set[1], &sig);
        try std.testing.expectError(error.TlsBadSignatureScheme, key.verifySignature(.tls_1_3, &d0, parts, &.{.ecdsa_secp256r1_sha256}));
        // Another content, a flipped bit, a short signature.
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignature(&key, set[1], &sig, &.{ label, &@as([32]u8, @splat('x')) }));
        sig[100] ^= 1;
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignature(&key, set[1], &sig, parts));
        try std.testing.expectError(error.SignatureVerificationFailed, testServerSignature(&key, set[1], sig[0 .. sig.len - 1], parts));
        // An ECDSA scheme over an ML-DSA key, an ML-DSA scheme over an EC key.
        try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignature(&key, .ecdsa_secp256r1_sha256, sig[0..72], parts));
        var ec: CertificatePublicKey = undefined;
        var sec1: [65]u8 = @splat(1);
        sec1[0] = 4;
        try ec.init(.X9_62_id_ecPublicKey, &sec1);
        try std.testing.expectError(error.TlsBadSignatureScheme, testServerSignature(&ec, set[1], &sig, parts));
    }
}

/// `scheme || u16 length || sig` in `buf`, as a CertificateVerify body.
fn serverSignatureDecoder(buf: []u8, scheme: tls.SignatureScheme, sig: []const u8) tls.Decoder {
    mem.writeInt(u16, buf[0..2], @backingInt(scheme), .big);
    mem.writeInt(u16, buf[2..4], @intCast(sig.len), .big);
    @memcpy(buf[4..][0..sig.len], sig);
    return .fromTheirSlice(buf[0 .. 4 + sig.len]);
}

test "an ML-DSA leaf's key is read through x509 (RFC 9881: no parameters, the set's length); std's AlgorithmCategory maps one to one" {
    inline for (@typeInfo(Certificate.AlgorithmCategory).@"enum".field_names) |n|
        try std.testing.expectEqualStrings(n, @tagName(KeyAlgo.ofStd(@field(Certificate.AlgorithmCategory, n))));
    const oid65 = [_]u8{ 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12 };
    const key: [1952]u8 = @splat(7);
    const spki: x509.Spki = .{ .der = "", .algorithm_oid = &oid65, .parameters = null, .key_bits = &key };
    try std.testing.expectEqual(KeyAlgo.ml_dsa_65, KeyAlgo.ofSpki(spki).?);
    var p = spki;
    p.parameters = "\x05\x00";
    try std.testing.expectEqual(@as(?KeyAlgo, null), KeyAlgo.ofSpki(p));
    p = spki;
    p.key_bits = key[0..1312];
    try std.testing.expectEqual(@as(?KeyAlgo, null), KeyAlgo.ofSpki(p));
    p = spki;
    p.algorithm_oid = &[_]u8{ 0x2B, 0x65, 0x71 }; // Ed448: unknown here
    try std.testing.expectEqual(@as(?KeyAlgo, null), KeyAlgo.ofSpki(p));
    // A CertificatePublicKey holds ML-DSA-87's 2592-octet key.
    var big_key: CertificatePublicKey = undefined;
    const zeros: [2593]u8 = @splat(0);
    try big_key.init(.ml_dsa_87, zeros[0..2592]);
    try std.testing.expectError(error.CertificatePublicKeyInvalid, big_key.init(.ml_dsa_87, &zeros));
}

test "Options.signature_algorithms: non-empty, known, no repeats; the default offers ML-DSA first" {
    try checkSchemes(&hello.signature_algorithms);
    try checkSchemes(&.{ hello.mldsa87, hello.mldsa65 });
    try std.testing.expectError(error.SignatureSchemesInvalid, checkSchemes(&.{}));
    try std.testing.expectError(error.SignatureSchemesInvalid, checkSchemes(&.{.ed448}));
    try std.testing.expectError(error.SignatureSchemesInvalid, checkSchemes(&.{.rsa_pkcs1_sha1}));
    try std.testing.expectError(error.SignatureSchemesInvalid, checkSchemes(&.{ hello.mldsa65, .ed25519, hello.mldsa65 }));
    try std.testing.expectEqualSlices(tls.SignatureScheme, &.{ hello.mldsa65, hello.mldsa87, hello.mldsa44 }, hello.signature_algorithms[0..3]);
}

test "standalone ML-KEM-1024 (2026-12-03): the share is the encapsulation key, the answer exactly a ciphertext, the secret ML-KEM's" {
    var seed: [176]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @truncate(i *% 29 +% 3);
    var ks = KeyShare.init(&seed);
    try std.testing.expect(!ks.has(mlkem1024));
    try ks.ensure(mlkem1024);
    try std.testing.expect(ks.has(mlkem1024));
    try std.testing.expect(!ks.has(secp384r1_mlkem1024));
    const pk_bytes = ks.publicKey(mlkem1024);
    try std.testing.expectEqual(@as(usize, mlkem.MLKem1024.PublicKey.encoded_length), pk_bytes.len);
    const pk = try mlkem.MLKem1024.PublicKey.fromBytes(pk_bytes[0..mlkem.MLKem1024.PublicKey.encoded_length]);
    const m: [32]u8 = @splat(0x42);
    const es = pk.encapsDeterministic(&m);
    var long: [mlkem.MLKem1024.ciphertext_length + 1]u8 = @splat(0);
    @memcpy(long[0..es.ciphertext.len], &es.ciphertext);
    try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(mlkem1024, &long));
    try std.testing.expectError(error.TlsIllegalParameter, ks.exchange(mlkem1024, es.ciphertext[1..]));
    try ks.exchange(mlkem1024, &es.ciphertext);
    try std.testing.expectEqualSlices(u8, &es.shared_secret, ks.getSharedSecret().?);
    // The SecP384r1MLKEM1024 share carries the same ML-KEM-1024 key.
    try ks.ensure(secp384r1_mlkem1024);
    try std.testing.expectEqualSlices(u8, pk_bytes, ks.publicKey(secp384r1_mlkem1024)[97..]);
    // Not a default group (Go's list); a supported one.
    try std.testing.expect(mem.findScalar(tls.NamedGroup, &default_groups, mlkem1024) == null);
    try checkGroups(&.{mlkem1024}, &.{mlkem1024});
}

test "mutation 2026-12-03: an ML-DSA client key names its own scheme, signs it in TLS 1.3 only, and signs nothing else" {
    var prng = std.Random.DefaultPrng.init(7);
    const names = .{ "mldsa44", "mldsa65", "mldsa87" };
    const schemes = [3]tls.SignatureScheme{ hello.mldsa44, hello.mldsa65, hello.mldsa87 };
    inline for (.{ x509.MlDsa.ml_dsa_44, x509.MlDsa.ml_dsa_65, x509.MlDsa.ml_dsa_87 }, 0..) |set, i| {
        const M = x509.MlDsa.Impl(set);
        const kp = try M.KeyPair.generateDeterministic(@splat(@intCast(i + 1)));
        const key = @unionInit(ClientAuth.PrivateKey, names[i], &kp.secret_key);
        try std.testing.expectEqual(schemes[i], key.scheme());
        // `fits`: its own scheme, TLS 1.3 only.
        inline for (schemes, 0..) |s, j| {
            try std.testing.expectEqual(j == i, key.fits(s, .tls_1_3));
            try std.testing.expect(!key.fits(s, .tls_1_2));
        }
        try std.testing.expect(!key.fits(.ed25519, .tls_1_3));
        try std.testing.expect(!key.fits(.ecdsa_secp256r1_sha256, .tls_1_3));
        // Signing: the key's own scheme over a message gives a signature the key's public half verifies.
        var out: [max_signature_len]u8 = undefined;
        const content = "mutation 2026-12-03 content";
        const sig = try signCertificateVerify(&out, &key, schemes[i], .{ .message = content }, prng.random());
        try std.testing.expectEqual(@as(usize, M.Signature.encoded_length), sig.len);
        try (try M.Signature.fromBytes(sig[0..M.Signature.encoded_length].*)).verify(content, kp.public_key);
        // Another parameter set's scheme, and a TLS 1.2 digest: refused, not answered with an empty signature.
        try std.testing.expectError(error.ClientKeyInvalid, signCertificateVerify(&out, &key, schemes[(i + 1) % 3], .{ .message = content }, prng.random()));
        try std.testing.expectError(error.ClientKeyInvalid, signCertificateVerify(&out, &key, schemes[i], .{ .digest = &@as([32]u8, @splat(1)) }, prng.random()));
    }
}

test "mutation 2026-12-03: init refuses an empty or repeating signature_algorithms and more than max_extra_anchors anchors, takes exactly max_extra_anchors" {
    var entropy: [Options.entropy_len]u8 = @splat(7);
    var in_buf: [min_buffer_len]u8 = undefined;
    var out_buf: [min_buffer_len]u8 = undefined;
    var buf: [64]u8 = undefined;
    var rbuf: [max_ciphertext_len]u8 = undefined;
    const base: Options = .{ .host = .no_verification, .ca = .no_verification, .write_buffer = &buf, .read_buffer = &rbuf, .entropy = &entropy, .realtime_now = .zero };
    var input: Reader = .fixed(&in_buf);
    input.end = 0;
    var w: Writer = .fixed(&out_buf);
    var o = base;
    o.signature_algorithms = &.{};
    try std.testing.expectError(error.SignatureSchemesInvalid, init(&input, &w, o));
    o.signature_algorithms = &.{ .ed25519, .ed25519 };
    try std.testing.expectError(error.SignatureSchemesInvalid, init(&input, &w, o));
    const anchors: [verify.max_extra_anchors + 1][]const u8 = @splat("");
    o = base;
    o.anchors = &anchors;
    try std.testing.expectError(error.AnchorsInvalid, init(&input, &w, o));
    // Exactly the cap is fine: the handshake goes on to the missing answer.
    o.anchors = anchors[0..verify.max_extra_anchors];
    try std.testing.expectError(error.TlsConnectionTruncated, init(&input, &w, o));
}

test "mutation 2026-12-03: checkSchemes refuses a repeat right next to its first" {
    try std.testing.expectError(error.SignatureSchemesInvalid, checkSchemes(&.{ .ed25519, .ed25519 }));
    try std.testing.expectError(error.SignatureSchemesInvalid, checkSchemes(&.{ hello.mldsa65, hello.mldsa87, hello.mldsa87 }));
    try checkSchemes(&.{ hello.mldsa65, hello.mldsa87, .ed25519 });
}

test "mutation 2026-12-03: the ML-KEM-1024 key pair is made once -- a second ensure keeps the first pair" {
    var seed: [176]u8 = undefined;
    for (&seed, 0..) |*b, i| b.* = @truncate(i *% 29 +% 3);
    var ks = KeyShare.init(&seed);
    try ks.ensure(mlkem1024);
    var first: [mlkem.MLKem1024.PublicKey.encoded_length]u8 = undefined;
    @memcpy(&first, ks.publicKey(mlkem1024));
    // The pair is a function of the seed: with the seed changed under it, an
    // `ensure` that derived it again would give another key; the kept pair
    // is the one already offered.
    seed[0] ^= 0xff;
    try ks.ensure(mlkem1024);
    try std.testing.expectEqualSlices(u8, &first, ks.publicKey(mlkem1024));
    try ks.ensure(secp384r1_mlkem1024);
    try std.testing.expectEqualSlices(u8, &first, ks.publicKey(secp384r1_mlkem1024)[97..]);
}

test "mutation 2026-12-03: verifyMlDsa bounds the signed content, and a key of the wrong size is not this scheme's" {
    const seed: [32]u8 = @splat(5);
    const M = x509.MlDsa.Impl(.ml_dsa_44);
    const kp = try M.KeyPair.generateDeterministic(seed);
    const pk = kp.public_key.toBytes();
    const sig: [10]u8 = @splat(0);
    const blob: [512]u8 = @splat('a');
    // Content of exactly CertificatePublicKey.max_signed_len octets is read
    // (the signature is then judged: wrong, ten octets), one more is TlsDecodeError.
    try std.testing.expectEqual(@as(usize, 512), CertificatePublicKey.max_signed_len);
    try std.testing.expectError(error.SignatureVerificationFailed, verifyMlDsa(.ml_dsa_44, &pk, hello.mldsa44, &sig, &.{ blob[0..256], blob[0..256] }));
    try std.testing.expectError(error.SignatureVerificationFailed, verifyMlDsa(.ml_dsa_44, &pk, hello.mldsa44, &sig, &.{blob[0..512]}));
    try std.testing.expectError(error.TlsDecodeError, verifyMlDsa(.ml_dsa_44, &pk, hello.mldsa44, &sig, &.{ blob[0..256], blob[0..257] }));
    try std.testing.expectError(error.TlsDecodeError, verifyMlDsa(.ml_dsa_44, &pk, hello.mldsa44, &sig, &.{ blob[0..512], "x" }));
    // A key one octet short under its own scheme: the verifier calls it a
    // key mismatch, which this reports as the scheme's.
    try std.testing.expectError(error.TlsBadSignatureScheme, verifyMlDsa(.ml_dsa_44, pk[0 .. pk.len - 1], hello.mldsa44, &sig, &.{"x"}));
}

test "mutation 2026-12-15: an ECDSA TLS 1.2 digest must be exactly the scheme's hash length" {
    var prng = std.Random.DefaultPrng.init(9);
    var out: [max_signature_len]u8 = undefined;
    const cases = .{
        .{ ClientAuth.PrivateKey{ .ecdsa_secp256r1_sha256 = @splat(1) }, tls.SignatureScheme.ecdsa_secp256r1_sha256, 32 }, // SHA-256
        .{ ClientAuth.PrivateKey{ .ecdsa_secp384r1_sha384 = @splat(1) }, tls.SignatureScheme.ecdsa_secp384r1_sha384, 48 }, // SHA-384
    };
    inline for (cases) |c| {
        const key = c[0];
        const digest: [c[2] + 1]u8 = @splat(7);
        try std.testing.expectError(error.ClientKeyInvalid, signCertificateVerify(&out, &key, c[1], .{ .digest = digest[0 .. c[2] + 1] }, prng.random()));
        try std.testing.expectError(error.ClientKeyInvalid, signCertificateVerify(&out, &key, c[1], .{ .digest = digest[0 .. c[2] - 1] }, prng.random()));
        _ = try signCertificateVerify(&out, &key, c[1], .{ .digest = digest[0..c[2]] }, prng.random());
    }
}

test "ConnectionInfo.keepLocal: the chain sent is copied, or reported as not kept" {
    var key: ClientAuth.PrivateKey = .{ .ed25519 = @splat(1) };
    var leaf: [3]u8 = "abc".*;
    const chain = [_][]const u8{ &leaf, "de" };
    var req: CertRequest = .{ .auth = .{ .certificate_chain = &chain, .key = &key }, .scheme_ok = true };
    var storage: [5]u8 = undefined;
    var ci: ConnectionInfo = .init(&storage);
    try std.testing.expectEqual(0, ci.localCertificates().?.len);
    ci.keepLocal(&req);
    leaf[0] = 'x'; // a copy, not the caller's slice
    try std.testing.expectEqual(2, ci.localCertificates().?.len);
    try std.testing.expectEqualStrings("abc", ci.localCertificates().?[0]);
    try std.testing.expectEqualStrings("de", ci.localCertificates().?[1]);
    // One octet short: not kept, nothing partly written.
    ci = .init(storage[0..4]);
    ci.keepLocal(&req);
    try std.testing.expectEqual(null, ci.localCertificates());
    try std.testing.expectEqual(0, ci.used);
    // An empty Certificate was sent.
    req.scheme_ok = false;
    ci = .init(&storage);
    ci.keepLocal(&req);
    try std.testing.expectEqual(0, ci.localCertificates().?.len);
    // More certificates than there are places.
    const long: [verify.max_chain_len + 1][]const u8 = @splat("");
    req = .{ .auth = .{ .certificate_chain = &long, .key = &key }, .scheme_ok = true };
    ci.keepLocal(&req);
    try std.testing.expectEqual(null, ci.localCertificates());
}

test "TLS 1.2 record limit: AES-GCM application data stops, close_notify still goes out; ChaCha20 goes on" {
    const Aes = @import("aesgcm").Aes128Gcm;
    var in_buf: [0]u8 = undefined;
    var input: Reader = .fixed(&in_buf);
    var out_buf: [2 * min_buffer_len]u8 = undefined;
    var out: Writer = .fixed(&out_buf);
    var write_buf: [64]u8 = undefined;
    var c = testAppClient(&input, &out, &write_buf, &.{});
    c.tls_version = .tls_1_2;
    c.application_cipher = .{ .AES_128_GCM_SHA256 = .{ .tls_1_2 = .{
        .client_write_MAC_key = .{},
        .server_write_MAC_key = .{},
        .client_write_key = @splat(3),
        .server_write_key = @splat(4),
        .client_write_IV = @splat(5),
        .server_write_IV = @splat(6),
        .client_salt = @splat(7),
    } } };

    // The last record: the one at sequence number limit - 1.
    c.write_seq = tls12_record_limit - 1;
    try c.writer.writeAll("last");
    try c.writer.flush();
    try std.testing.expectEqual(null, c.write_err);
    const last_len = out.end;
    // Accepted into the buffer, never sealed: the flush says so.
    try c.writer.writeAll("lost");
    try std.testing.expectError(error.WriteFailed, c.writer.flush());
    try std.testing.expectEqual(@as(?WriteError, error.RecordLimit), c.write_err);
    try std.testing.expectEqual(last_len, out.end);
    try std.testing.expectEqualStrings("lost", c.writer.buffered());
    // More than the buffer holds goes the same way.
    try std.testing.expectError(error.WriteFailed, c.writer.writeAll(&@as([100]u8, @splat('x'))));
    try std.testing.expectEqual(last_len, out.end);
    // close_notify goes out, and `end` still reports the unsent data.
    try std.testing.expectError(error.WriteFailed, c.end());
    try std.testing.expectEqual(tls12_record_limit + 1, c.write_seq);

    // The peer's side of both records (RFC 5288 §3: nonce = IV || explicit).
    var rest: []const u8 = out.buffered();
    for ([_]struct { u64, tls.ContentType, []const u8 }{
        .{ tls12_record_limit - 1, .application_data, "last" },
        .{ tls12_record_limit, .alert, &tls.close_notify_alert },
    }) |want| {
        const len = mem.readInt(u16, rest[3..5], .big);
        const body = rest[5..][0..len];
        try std.testing.expectEqual(@backingInt(want[1]), rest[0]);
        const n = len - 8 - Aes.tag_length;
        var clear: [16]u8 = undefined;
        const ad = mem.toBytes(big(want[0])) ++ rest[0..3].* ++ int(u16, @intCast(n));
        const nonce = @as([4]u8, @splat(5)) ++ body[0..8].*;
        try Aes.decrypt(clear[0..n], body[8..][0..n], body[8 + n ..][0..Aes.tag_length].*, &ad, nonce, @splat(3));
        try std.testing.expectEqualSlices(u8, want[2], clear[0..n]);
        rest = rest[5 + len ..];
    }
    try std.testing.expectEqual(0, rest.len);

    // ChaCha20-Poly1305 has no limit.
    out = .fixed(&out_buf);
    c.writer.end = 0;
    c.write_err = null;
    c.write_seq = tls12_record_limit;
    c.application_cipher = .{ .CHACHA20_POLY1305_SHA256 = .{ .tls_1_2 = .{
        .client_write_MAC_key = .{},
        .server_write_MAC_key = .{},
        .client_write_key = @splat(3),
        .server_write_key = @splat(4),
        .client_write_IV = @splat(5),
        .server_write_IV = @splat(6),
        .client_salt = .{},
    } } };
    try c.writer.writeAll("more");
    try c.writer.flush();
    try std.testing.expectEqual(tls12_record_limit + 1, c.write_seq);
    try c.end();
}
