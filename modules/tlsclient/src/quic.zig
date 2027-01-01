// SPDX-License-Identifier: MIT

//! zig-libs tlsclient: the TLS 1.3 client handshake over QUIC (RFC 9001) --
//! no records, no I/O, no allocation. The mirror of `tlsserver`'s
//! `quicFeed` / `quicOutput` / `quicSecret` (Go `tls.QUICClient`, rustls
//! `quic::ClientConnection`): handshake octets go in and out per encryption
//! level, traffic secrets come out per direction and level, and the QUIC
//! stack around it owns packets, streams and timers.
//!
//! ```
//! var c: tlsclient.QuicClient = undefined;
//! try c.initInto(&options, .{ .in = &in, .out = &out });   // makes the ClientHello
//! defer c.deinit();
//! while (c.output()) |o| { send CRYPTO o.data at o.level; c.discardOutput(o.data.len); }
//! const r = c.feed(level, octets) catch { close with c.errorCode().? };
//! if (c.secret(.read, .handshake)) |s| ...                  // take each secret as it appears
//! ```
//!
//! What the TLS half decides here and what it leaves to the QUIC stack:
//!
//! - **Shared with the TCP client** (`Client.internal`): the server
//!   certificate's verification, the key shares, the ALPN list, client
//!   authentication, the PSK binder, the session cache and Encrypted Client
//!   Hello are the same functions `Client.init` runs. This file has only what
//!   QUIC does differently: message framing, the ServerHello and
//!   EncryptedExtensions rules, secrets instead of record keys.
//! - **Transport parameters** (RFC 9001 §8.2) are opaque octets both ways.
//!   Whether the server's fit the ones 0-RTT data was sent under (RFC 9000
//!   §7.4.1) is the QUIC stack's check: it has both.
//! - **Key updates** are QUIC's (RFC 9001 §6): a TLS KeyUpdate is refused.

const std = @import("std");
const sha2 = @import("sha2");
const tls = std.crypto.tls;
const mem = std.mem;
const crypto = std.crypto;
const secureZero = crypto.secureZero;
const Client = @import("Client.zig");
const shared = Client.internal;
const hello = @import("hello.zig");
const session = @import("session.zig");
const ech = @import("ech.zig");
const verify = @import("verify.zig");
const burn = @import("burn.zig");
const x509 = @import("x509");
const tls13 = @import("tls13");
const tlsresume = @import("tlsresume");
const KS = tls13.keyschedule.tls13;

/// QUIC encryption levels (RFC 9001 §4.1.4), with `tlsserver.QuicLevel`'s
/// values: which packet number space CRYPTO data travels in and which keys
/// protect it. `.early` (0-RTT) carries no handshake data.
pub const Level = enum(u2) { initial = 0, early = 1, handshake = 2, application = 3 };

/// Whose packets a secret protects: `.write` ours, `.read` the server's.
pub const Direction = enum { read, write };

/// The suites offered: those QUIC packet protection is defined for
/// (RFC 9001 §5.3) that `quic-crypto` has, AES first with AES hardware.
pub const cipher_suites: [3]tls.CipherSuite = if (crypto.core.aes.has_hardware_support)
    .{ .AES_128_GCM_SHA256, .AES_256_GCM_SHA384, .CHACHA20_POLY1305_SHA256 }
else
    .{ .CHACHA20_POLY1305_SHA256, .AES_128_GCM_SHA256, .AES_256_GCM_SHA384 };

/// `cipher_suites` as the ClientHello carries them (u16 length, suites).
const suites_wire: [2 + 2 * cipher_suites.len]u8 = blk: {
    var b: [2 + 2 * cipher_suites.len]u8 = undefined;
    mem.writeInt(u16, b[0..2], 2 * cipher_suites.len, .big);
    for (cipher_suites, 0..) |s, i| mem.writeInt(u16, b[2 + 2 * i ..][0..2], @backingInt(s), .big);
    break :blk b;
};

/// Smallest `Buffers.in`: a ServerHello and an ML-DSA CertificateVerify fit.
/// A server's certificate chain may not.
pub const min_input_len = 8 * 1024;
/// `Buffers.in` for the chains the TCP client accepts (16 KiB, one record
/// buffer) with the transport parameters and a CertificateVerify beside them.
pub const default_input_len = 24 * 1024;

/// What a CertificateVerify needs after a kept chain: the longest signature
/// and its headers.
const verify_room = 4 + 2 + 2 + Client.max_signature_len;
/// Longest traffic secret (SHA-384).
const max_secret_len = 48;
/// `max_early_data_size` of a QUIC ticket that allows 0-RTT (RFC 9001 §4.6.1).
const early_data_unlimited: u32 = 0xffffffff;

/// The caller's memory; both must stay as they are until `deinit`. Neither
/// ever holds a secret.
pub const Buffers = struct {
    /// Handshake messages are put together here, one at a time; the
    /// server's transport parameters stay in front, and its certificates
    /// until its Finished when a session cache is set. The bound on what a
    /// server can make this client buffer: a message that does not fit is
    /// `error.TlsDecodeError`. At least `min_input_len`,
    /// `default_input_len` recommended.
    in: []u8,
    /// The ClientHello, then the client's last flight: at least
    /// `outputLen(options)`.
    out: []u8,
};

/// `Client.Options`' fields with the same meaning and defaults, where QUIC
/// has a use for them. How long what is lent has to stay as it is:
///
/// | Lent | Until |
/// |---|---|
/// | this struct, `entropy` | `initInto` returns |
/// | `host`, `server_name`, `ca` with its lock and bundle, `anchors` | `Result.handshake_done` |
/// | `signature_algorithms`, `groups`, `key_share_groups` | `Result.handshake_done` |
/// | `alpn_protocols`, `transport_parameters`, `ech_config_list` | `Result.handshake_done` |
/// | `client_auth` with its chain and key, `client_auth_select`'s context | `Result.handshake_done` |
/// | `connection_info` with its storage, `verify_connection`'s context | `Result.handshake_done` |
/// | `session_cache`, its entries and its lock | `deinit` |
/// | `Buffers.in`, `Buffers.out` | `deinit` |
///
/// An error from `feed` ends the loans of `handshake_done` too. After it the
/// client reads its own memory, the buffers and the session cache, whatever
/// the server sends.
pub const Options = struct {
    host: @FieldType(Client.Options, "host"),
    ca: @FieldType(Client.Options, "ca"),
    anchors: []const []const u8 = &.{},
    server_name: []const u8 = "",
    signature_algorithms: []const tls.SignatureScheme = &hello.signature_algorithms,
    groups: []const tls.NamedGroup = &Client.default_groups,
    key_share_groups: []const tls.NamedGroup = &Client.default_key_share_groups,
    /// At least one: RFC 9001 §8.1 makes ALPN mandatory
    /// (`error.AlpnRequired`), and a server that agrees on none is refused
    /// with `no_application_protocol`.
    alpn_protocols: []const []const u8,
    /// This client's transport parameters (RFC 9000 §18, encoded by the QUIC
    /// stack), sent in the ClientHello as they are.
    transport_parameters: []const u8,
    client_auth: ?Client.ClientAuth = null,
    client_auth_select: ?Client.ClientAuthSelect = null,
    request_ocsp: bool = true,
    request_scts: bool = true,
    connection_info: ?*Client.ConnectionInfo = null,
    verify_connection: ?Client.VerifyConnection = null,
    /// Sessions made over QUIC are kept apart from TCP's under the same name
    /// (`session.Kind`); one cache may hold both.
    session_cache: ?*session.SessionCache = null,
    /// Offer 0-RTT when the cached session allows it: `earlyOffer` then says
    /// under what. Data sent in 0-RTT can be replayed by an attacker (RFC
    /// 9001 §9.2). Not with `ech_config_list`: such a hello offers none.
    early_data: bool = false,
    ech_config_list: ?[]const u8 = null,
    realtime_now: std.Io.Timestamp,
    /// As `Client.Options.entropy`; octets 32..64 (TCP's session id) are not
    /// used.
    entropy: *const [Client.Options.entropy_len]u8,
    /// The path of the server's chain to a trust anchor is judged by the
    /// caller, on a thread of its choice, in place of inside the `feed` that
    /// brings the Certificate: some hundreds of microseconds to milliseconds
    /// of signature checks (ML-DSA and RSA chains most), during which a
    /// thread that drives many connections does nothing else.
    ///
    /// The `feed` that brings the server's Finished then stops before it with
    /// `Result.chain_needed`: `chainRequest` says what to judge, `checkChain`
    /// judges it (any thread), `provideChain` takes the verdict and finishes
    /// the handshake. Until the verdict nothing of the server is believed: no
    /// application secret exists, and further input is refused. The leaf's
    /// form, the host name and the CertificateVerify are checked in `feed` as
    /// without this.
    ///
    /// Where it does not apply, the check is made in `feed` as without it and
    /// `chain_needed` never comes: `ca` is `.no_verification`; a
    /// `connection_info` is set (it wants the path while the handshake runs);
    /// `Buffers.in` has no room to keep the chain until the Finished; a
    /// resumption, which has no Certificate (the chain kept with the session
    /// is checked in `initInto`, on the caller's thread, as before).
    chain_elsewhere: bool = false,
};

/// `initInto`'s errors, and `feed`'s: `alert` and `errorCode` say what to
/// tell the server.
pub const Error = Client.InitError || error{
    /// `Options.alpn_protocols` is empty.
    AlpnRequired,
    /// No `quic_transport_parameters` in EncryptedExtensions (RFC 9001 §8.2),
    /// no key_share in a ServerHello, no signature_algorithms in a
    /// CertificateRequest (RFC 8446 §9.2).
    TlsMissingExtension,
    /// An extension that answers nothing this client sent.
    TlsUnsupportedExtension,
    /// The server agreed on no ALPN protocol (RFC 9001 §8.1).
    TlsNoApplicationProtocol,
    /// The ServerHello is not a TLS 1.3 one (RFC 9001 §4.2).
    TlsProtocolVersion,
    /// Octets left over after the last message of an encryption level, or
    /// more of a level the handshake has left (RFC 9001 §4.1.3).
    QuicDataAfterKeyChange,
    /// A CertificateRequest after the handshake (RFC 9001 §4.4).
    QuicPostHandshakeAuth,
    /// A ticket whose `max_early_data_size` is not 0xffffffff (RFC 9001 §4.6.1).
    QuicTicketEarlyData,
};

pub const Output = struct { level: Level, data: []const u8 };

/// What one `feed` brought; fields that did not happen are at their defaults.
pub const Result = struct {
    /// The server's transport parameters, once, as they arrive. They stay
    /// readable until `deinit` (`peerTransportParameters`), but are
    /// authenticated only from `handshake_done` on (RFC 9001 §8.2).
    transport_parameters: ?[]const u8 = null,
    /// The server's answer to a 0-RTT offer, once: false, and everything
    /// sent in 0-RTT packets has to be sent again in 1-RTT ones.
    early_data: ?bool = null,
    /// The server is authenticated and its Finished checked: the last output
    /// is there, the application secrets too, the earlier levels' are gone.
    handshake_done: bool = false,
    /// A ticket went into the session cache.
    ticket_stored: bool = false,
    /// With `Options.chain_elsewhere`: the server's Finished is here and is
    /// held; the handshake goes on in `provideChain`.
    chain_needed: bool = false,
};

/// What `QuicClient.chainRequest` gives and `checkChain` judges. Everything in
/// it is lent. The chain lies in the connection's `Buffers.in`, which the
/// client does not write to before `provideChain`, whatever else is called
/// (`deinit` included: the buffer is the caller's then); a checker that may
/// outlive that buffer takes a copy (`copyInto`). The trust (`ca`, `anchors`)
/// is the `Options`' own and is read by `checkChain`, under the bundle's lock.
pub const ChainRequest = struct {
    chain_buf: [verify.max_chain_len][]const u8,
    chain_len: usize,
    /// Never `.no_verification`.
    ca: @FieldType(Client.Options, "ca"),
    anchors: []const []const u8,
    now_sec: i64,
    /// A session cache is set: the verdict carries what it keeps of the path.
    record: bool,

    /// The server's certificates as sent, leaf first, each well-formed.
    pub fn chain(req: *const ChainRequest) []const []const u8 {
        return req.chain_buf[0..@min(req.chain_len, req.chain_buf.len)];
    }

    /// Octets of all certificates: what a copy of the chain takes.
    pub fn octets(req: *const ChainRequest) usize {
        var n: usize = 0;
        for (req.chain()) |der| n += der.len;
        return n;
    }

    /// The same request with its chain in `buf`, which has `octets()` at
    /// least: its verdict is this one's.
    pub fn copyInto(req: *const ChainRequest, buf: []u8) ChainRequest {
        var copy = req.*;
        var at: usize = 0;
        for (req.chain(), 0..) |der, i| {
            @memcpy(buf[at..][0..der.len], der);
            copy.chain_buf[i] = buf[at..][0..der.len];
            at += der.len;
        }
        return copy;
    }
};

/// `checkChain`'s answer. A plain value: it may be copied and may outlive the
/// request, the connection and the bundle.
pub const ChainVerdict = struct {
    /// Null: the chain leads to a trust anchor. Otherwise what `feed` would
    /// have returned.
    err: ?Error = null,
    path: session.VerifiedPath = .{},
    /// Which chain was judged, under which kind of trust: `provideChain`
    /// takes a verdict only for the chain it holds, so one that went to the
    /// wrong connection closes it and opens nothing.
    of: [sha2.Sha256.digest_length]u8,
};

fn chainMark(req: *const ChainRequest, out: *[sha2.Sha256.digest_length]u8) void {
    var h = sha2.Sha256.init(.{});
    h.update("zig-libs tlsclient chain verdict");
    h.update(&.{@as(u8, switch (req.ca) {
        .no_verification => 0,
        .self_signed => 1,
        .bundle => 2,
    })});
    for (req.chain()) |der| {
        var len: [8]u8 = undefined;
        mem.writeInt(u64, &len, der.len, .big);
        h.update(&len);
        h.update(der);
    }
    h.final(out);
}

/// The verdict of a caller that could not have the chain judged (no thread,
/// no memory for the job): the connection ends with
/// `error.TlsCertificateNotVerified`.
pub fn refused(req: *const ChainRequest) ChainVerdict {
    var v: ChainVerdict = .{ .err = error.TlsCertificateNotVerified, .of = undefined };
    chainMark(req, &v.of);
    return v;
}

/// Judge the path of a server's chain to a trust anchor
/// (`Options.chain_elsewhere`). Any thread, and not the connection's if that
/// is the point; it reads the request and the trust bundle (under the
/// bundle's lock, shared) and no secret. Stack: some 400 KiB, as the `feed`
/// of a Certificate needs without `chain_elsewhere`.
pub fn checkChain(req: *const ChainRequest) ChainVerdict {
    var v: ChainVerdict = .{ .of = undefined };
    chainMark(req, &v.of);
    // An answer to a request that should not exist opens nothing.
    if (req.ca == .no_verification or req.chain_len == 0 or req.chain_len > req.chain_buf.len) {
        v.err = error.TlsCertificateNotVerified;
        return v;
    }
    shared.checkServerPath(&v.path, req.chain(), req.ca, req.anchors, req.now_sec, null, req.record) catch |e| {
        v.err = e;
        v.path = .{};
    };
    return v;
}

/// The session 0-RTT data goes out under (`earlyOffer`).
pub const EarlyOffer = struct {
    cipher_suite: tls.CipherSuite,
    /// The protocol the data must be for (RFC 9001 §4.6.3).
    alpn_protocol: []const u8,
    /// The server's transport parameters remembered with the ticket, whose
    /// limits the data must keep (RFC 9000 §7.4.1).
    transport_parameters: []const u8,
};

const Early = struct {
    suite: tls.CipherSuite,
    alpn_buf: [255]u8 = undefined,
    alpn_len: u8,
    params_buf: [session.max_transport_parameters_len]u8 = undefined,
    params_len: u16,
    /// Null until the server's answer is known.
    accepted: ?bool = null,
};

/// One suite's hash and the functions over it (the shape `cipher.zig`'s
/// suites have, as far as `echShConfirmed` needs it).
fn Kdf(comptime H: type) type {
    return struct {
        pub const Hash = H;
        pub const Hmac = crypto.auth.hmac.Hmac(H);
        pub const Hkdf = crypto.kdf.hkdf.Hkdf(Hmac);
        pub const L = H.digest_length;
        pub const K = Hmac.key_length;
    };
}

const Transcript = union(enum) {
    none,
    sha256: sha2.Sha256,
    sha384: sha2.Sha384,

    fn update(t: *Transcript, bytes: []const u8) void {
        switch (t.*) {
            .none => unreachable, // set at the first ServerHello, before any message is added
            inline else => |*h| h.update(bytes),
        }
    }
};

const State = enum {
    server_hello,
    encrypted_extensions,
    /// CertificateRequest or Certificate.
    certificate_request,
    certificate,
    certificate_verify,
    finished,
    /// The Finished is held; `provideChain` goes on (`Options.chain_elsewhere`).
    chain,
    connected,
};

/// One QUIC connection's TLS client. Large (`@sizeOf`, some 25 KiB: the key
/// shares; a test keeps it under 32), holds secrets, not to be copied; it may move between calls, not
/// during one. One thread at a time.
pub const QuicClient = struct {
    /// The caller's: read before `.connected` only, but for `session_cache`.
    opts: Client.Options,
    transport_parameters: []const u8,
    buffers: Buffers,
    state: State,
    read_level: Level,
    failed: ?Error,

    // Input: `in[0..kept]` stays, the message being read is at
    // `in[kept..][0..msg_len]`.
    kept: usize,
    msg_len: usize,
    params_len: ?usize,
    /// `Options.chain_elsewhere`; the path of this connection's chain is still
    /// owed (set at the Certificate, cleared by a verdict that trusts it); and
    /// the length of the Finished held at `in[kept..]` while `state` is `.chain`.
    chain_elsewhere: bool,
    chain_owed: bool,
    held: usize,

    // Output: `out[out_start..out_end]` is still to be sent.
    out_level: Level,
    out_start: usize,
    out_end: usize,
    /// The ClientHello the transcript takes until the ServerHello decides
    /// otherwise: inside `out`; with ECH the inner one.
    hello_msg: []const u8,
    /// With ECH, the outer ClientHello (the one sent).
    outer_msg: []const u8,

    client_random: [32]u8,
    /// `Options.entropy[64..240]`: a HelloRetryRequest may need another key
    /// share, and client authentication its randomness.
    seed: [176]u8,
    key_share: shared.KeyShare,
    /// The groups with a share in the hello last sent.
    shares: [Client.supported_groups.len]tls.NamedGroup,
    shares_len: usize,

    // HelloRetryRequest.
    retried: bool,

    // Resumption.
    now_ms: i64,
    offer: ?shared.ResumeOffer,
    psk_accepted: bool,
    early: ?Early,
    entry: ?*session.ClientSession,
    entry_generation: u64,

    // Encrypted Client Hello.
    ech_picked: ?ech.Picked,
    ech_sealer: ech.Sealer,
    ech_outer_random: [32]u8,
    ech_accepted: bool,
    ech_rejected: bool,

    suite: ?tls.CipherSuite,
    group: ?tls.NamedGroup,
    /// The name agreed on, none while empty: a copy, as tickets need it.
    alpn_buf: [255]u8,
    alpn_len: u8,
    transcript: Transcript,
    server_cert: shared.ServerCertificate,
    cert_request: ?shared.CertRequest,

    // Secrets, each `hashLen` octets.
    early_write: [max_secret_len]u8,
    have_early: bool,
    hs_read: [max_secret_len]u8,
    hs_write: [max_secret_len]u8,
    have_hs: bool,
    app_read: [max_secret_len]u8,
    app_write: [max_secret_len]u8,
    have_app: bool,
    master: [max_secret_len]u8,
    exporter: [max_secret_len]u8,

    /// The least `Buffers.out` for `options`: the ClientHello (twice with
    /// ECH, inner and outer), or the client's certificates and Finished.
    pub fn outputLen(options: *const Options) usize {
        const hellos: usize = if (options.ech_config_list != null) 2 * hello.max_len else hello.max_len;
        // An empty Certificate, or the chain and its CertificateVerify.
        var flight: usize = 4 + 1 + 3 + 4 + max_secret_len;
        if (options.client_auth_select != null) {
            flight += Client.max_client_auth_len;
        } else if (options.client_auth) |a| {
            flight += 4 + 4 + Client.max_signature_len;
            for (a.certificate_chain) |der| flight +|= 3 + der.len + 2;
        }
        return @max(hellos, flight);
    }

    /// Start a connection: check the options and make the ClientHello
    /// (`output`, level `.initial`). On an error `c` holds nothing and needs
    /// no `deinit`.
    ///
    /// Stack: the key exchange here and in the `feed` that brings the
    /// ServerHello (or a HelloRetryRequest) is zeroed below the caller
    /// afterwards: 64 KiB on x86_64, 160 on other CPUs
    /// (`burn.quic_hello_burn`); some 400 KiB for a certificate chain, in the
    /// `feed` of the Certificate and here when a session is in the cache; an
    /// ML-DSA server certificate takes up to
    /// `tls13.certverify.verifyStackRequirement` in its own `feed`.
    pub fn initInto(c: *QuicClient, options: *const Options, buffers: Buffers) Error!void {
        errdefer secureZero(u8, mem.asBytes(c));
        try c.prepare(options, buffers);
        // The chain check goes far deeper than the rest and sees no secret.
        const session_generation = c.checkSession();
        return burn.run(burn.quic_hello_burn, Error!void, start, .{ c, options, session_generation });
    }

    /// The options checked and every field set that is no secret.
    fn prepare(c: *QuicClient, o: *const Options, buffers: Buffers) Error!void {
        if (o.alpn_protocols.len == 0) return error.AlpnRequired;
        if (buffers.in.len < min_input_len or buffers.out.len < outputLen(o)) return error.BufferTooSmall;
        const host = switch (o.host) {
            .no_verification => "",
            .explicit => |h| h,
        };
        // The TCP client's rules (`Client.initBodyImpl`).
        if (host.len > 255) return error.HostNameInvalid;
        if (o.server_name.len > 255 or (o.server_name.len != 0 and o.host == .explicit)) return error.HostNameInvalid;
        if (o.anchors.len > verify.max_extra_anchors) return error.AnchorsInvalid;
        if (o.verify_connection != null and o.connection_info == null) return error.ConnectionInfoRequired;
        const now_ms = std.math.cast(i64, @divFloor(o.realtime_now.nanoseconds, std.time.ns_per_ms)) orelse return error.RealtimeInvalid;
        try shared.checkSchemes(o.signature_algorithms);
        var share_buf: [2]tls.NamedGroup = undefined;
        const share_groups = shared.keyShareGroups(o.groups, o.key_share_groups, &share_buf);
        try shared.checkGroups(o.groups, share_groups);

        // Field by field: a struct literal would put the secrets' neighbours
        // through a temporary of the whole size.
        c.opts = .{
            .host = o.host,
            .ca = o.ca,
            .write_buffer = &.{},
            .read_buffer = &.{},
            .entropy = undefined, // never read here: `seed` and `client_random` are the copies
            .realtime_now = o.realtime_now,
            .alpn_protocols = o.alpn_protocols,
            .client_auth = o.client_auth,
            .client_auth_select = o.client_auth_select,
            .groups = o.groups,
            .key_share_groups = o.key_share_groups,
            .signature_algorithms = o.signature_algorithms,
            .anchors = o.anchors,
            .request_ocsp = o.request_ocsp,
            .request_scts = o.request_scts,
            .connection_info = o.connection_info,
            .verify_connection = o.verify_connection,
            .session_cache = o.session_cache,
            .ech_config_list = o.ech_config_list,
            .server_name = o.server_name,
        };
        c.transport_parameters = o.transport_parameters;
        c.buffers = buffers;
        c.state = .server_hello;
        c.read_level = .initial;
        c.failed = null;
        c.kept = 0;
        c.msg_len = 0;
        c.params_len = null;
        c.chain_elsewhere = o.chain_elsewhere;
        c.chain_owed = false;
        c.held = 0;
        c.out_level = .initial;
        c.out_start = 0;
        c.out_end = 0;
        c.outer_msg = "";
        c.client_random = o.entropy[0..32].*;
        @memcpy(c.shares[0..share_groups.len], share_groups);
        c.shares_len = share_groups.len;
        c.retried = false;
        c.now_ms = now_ms;
        c.offer = null;
        c.psk_accepted = false;
        c.early = null;
        c.entry = null;
        c.entry_generation = 0;
        c.ech_picked = null;
        c.ech_accepted = false;
        c.ech_rejected = false;
        c.suite = null;
        c.group = null;
        c.alpn_len = 0;
        c.transcript = .none;
        c.server_cert = .{};
        c.cert_request = null;
        c.have_early = false;
        c.have_hs = false;
        c.have_app = false;
        if (o.ech_config_list) |list| c.ech_picked = try ech.pick(list);
        if (o.connection_info) |ci| shared.resetInfo(ci);
    }

    /// The part that handles secrets.
    fn start(c: *QuicClient, o: *const Options, session_generation: ?u64) Error!void {
        c.seed = o.entropy[64..240].*;
        c.key_share = .init(&c.seed);
        if (c.ech_picked != null) {
            // The outer random and the HPKE ephemeral key, as the TCP client
            // derives them from the secret part of the entropy.
            const Hkdf = crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(sha2.Sha256));
            var prk = Hkdf.extract("zig-libs tlsclient ech", &c.seed);
            defer secureZero(u8, &prk);
            var ikm: [32]u8 = undefined;
            defer secureZero(u8, &ikm);
            Hkdf.expand(&c.ech_outer_random, "outer random", prk);
            Hkdf.expand(&ikm, "hpke ephemeral", prk);
            try c.ech_sealer.setup(&c.ech_picked.?, &ikm);
        }
        if (session_generation) |g| c.loadSession(g, o.early_data);
        for (c.shares[0..c.shares_len]) |g| c.key_share.ensure(g) catch return error.InsufficientEntropy; // a seed that gives no key: one in 2^128
        try c.writeHello("");
        // RFC 8446 §7.1: 0-RTT is protected with a secret over the whole
        // ClientHello.
        if (c.early != null) switch (c.offer.?.hash) {
            .sha512 => unreachable, // no such suite over QUIC (`loadSession`)
            inline else => |k| {
                const S = Kdf(shared.HashOf(k));
                var th: [S.L]u8 = undefined;
                S.Hash.hash(c.hello_msg, &th, .{});
                var es: [S.L]u8 = undefined;
                defer secureZero(u8, &es);
                tlsresume.psk.earlySecret(S.Hkdf, &es, c.offer.?.psk[0..S.L]);
                tlsresume.earlydata.clientEarlyTrafficSecret(S.Hkdf, c.early_write[0..S.L], &es, &th);
                c.have_early = true;
            },
        };
    }

    fn explicitHost(c: *const QuicClient) []const u8 {
        return switch (c.opts.host) {
            .no_verification => "",
            .explicit => |h| h,
        };
    }

    /// The generation of the QUIC session of the host, if it may be resumed
    /// now: the TCP client's checks. One whose chain does not verify any more
    /// leaves the cache.
    fn checkSession(c: *QuicClient) ?u64 {
        const cache = c.opts.session_cache orelse return null;
        const host = c.explicitHost();
        if (host.len == 0) return null;
        cache.acquire();
        defer cache.release();
        const e = cache.findKind(.quic, host) orelse return null;
        if (!e.fresh(c.now_ms) or e.hash == .sha512 or !shared.resumableUnder(e, c.opts.ca)) return null;
        if (shared.storedChainValid(e, &c.opts, host, c.opts.realtime_now.toSeconds())) return e.generation;
        _ = cache.dropKind(.quic, host);
        return null;
    }

    /// The session `checkSession` found good, copied out under the cache
    /// lock; not if another connection has taken the entry since. The one that
    /// made the session may have stored its next ticket, which is no new
    /// generation: whether it is fresh is asked again.
    fn loadSession(c: *QuicClient, generation: u64, want_early: bool) void {
        const cache = c.opts.session_cache.?;
        cache.acquire();
        defer cache.release();
        const e = cache.findKind(.quic, c.explicitHost()) orelse return;
        if (e.generation != generation or !e.fresh(c.now_ms)) return;
        c.offer = .{ .entry = e, .generation = e.generation, .hash = e.hash, .psk = e.psk, .ticket_len = e.ticket_len, .age = tlsresume.replay.obfuscateAge(e.ageMs(c.now_ms), e.ticket_age_add) };
        @memcpy(c.offer.?.ticket_buf[0..e.ticket_len], e.ticket());
        // What follows reads the entry, not its ticket, so it may go here.
        if (cache.offer_once) e.usable = false;

        // 0-RTT needs the protocol the ticket was issued under on offer again
        // (RFC 9001 §4.6.3) and its transport parameters (RFC 9000 §7.4.1).
        // With ECH the outer hello would have to carry the extension too.
        if (!want_early or c.ech_picked != null or e.max_early_data != early_data_unlimited) return;
        const params = e.transportParameters() orelse return;
        const suite: tls.CipherSuite = @fromBackingInt(e.suite13);
        if (mem.findScalar(tls.CipherSuite, &cipher_suites, suite) == null or shared.hashKindOf(suite) != e.hash) return;
        for (c.opts.alpn_protocols) |p| {
            if (mem.eql(u8, p, e.alpn())) break;
        } else return;
        c.early = .{ .suite = suite, .alpn_len = e.alpn_len, .params_len = @intCast(params.len) };
        @memcpy(c.early.?.alpn_buf[0..e.alpn_len], e.alpn());
        @memcpy(c.early.?.params_buf[0..params.len], params);
    }

    /// The (first or second) ClientHello into `out`, its binder included.
    /// For the second, `transcript` already holds what precedes it.
    fn writeHello(c: *QuicClient, cookie: []const u8) Error!void {
        const o = &c.opts;
        const sni = switch (o.host) {
            .no_verification => o.server_name,
            .explicit => |h| h,
        };
        // An IP literal is no server name (RFC 6066 §3).
        const is_ip = if (x509.hostname.parseHost(sni)) |h| h != .dns else false;
        var alpn_buf: [4 + 2 + Client.max_alpn_len]u8 = undefined;
        var shares: [Client.supported_groups.len]hello.Share = undefined;
        for (c.shares[0..c.shares_len], 0..) |g, i| shares[i] = .{ .group = g, .key = c.key_share.publicKey(g) };
        const params: hello.Params = .{
            .random = &c.client_random,
            .session_id = "", // RFC 9001 §8.4: no compatibility mode
            .cipher_suites = &suites_wire,
            .host = if (is_ip) "" else sni,
            .versions = &.{.tls_1_3},
            .groups = o.groups,
            .shares = shares[0..c.shares_len],
            .signature_algorithms = o.signature_algorithms,
            .alpn_ext = try shared.alpnExtension(&alpn_buf, o.alpn_protocols),
            .status_request = o.request_ocsp,
            .signed_certificate_timestamp = o.request_scts,
            .cookie = cookie,
            .quic_transport_parameters = c.transport_parameters,
            // Not in a second hello (RFC 8446 §4.2.10).
            .early_data = c.early != null and !c.retried,
            .ech_ext = if (c.ech_picked != null) &ech.inner_ext else "",
            .psk = if (c.offer) |*p| .{ .identity = p.ticket(), .obfuscated_ticket_age = p.age, .binder_len = @intCast(p.hashLen()) } else null,
        };
        // With ECH the inner hello goes to the end of `out`: the transcript
        // needs it, the wire never sees it.
        const out = c.buffers.out;
        const room = if (c.ech_picked != null) out[out.len - hello.max_len ..] else out[0..hello.max_len];
        const msg = hello.write(room, params) catch return error.ClientHelloTooLarge;
        if (c.offer) |*p| switch (p.hash) {
            .sha512 => unreachable, // `loadSession`
            inline else => |k| {
                const H = shared.HashOf(k);
                const prefix: H = switch (c.transcript) {
                    .none => .init(.{}),
                    // After a HelloRetryRequest the offer's hash is the suite's.
                    inline else => |*t| if (@TypeOf(t.*) == H) t.* else unreachable,
                };
                shared.fillBinder(H, msg, &p.psk, &prefix);
            },
        };
        c.hello_msg = msg;
        var wire: []const u8 = msg;
        if (c.ech_picked) |*pk| {
            c.outer_msg = try shared.echOuter(out[0..hello.max_len], msg, &params, pk, &c.ech_sealer, &c.ech_outer_random, !c.retried);
            wire = c.outer_msg;
        }
        c.out_start = 0;
        c.out_end = wire.len;
    }

    /// Everything zeroed, secrets first of all. The buffers are the caller's
    /// again; they held no secret.
    pub fn deinit(c: *QuicClient) void {
        secureZero(u8, mem.asBytes(c));
        c.failed = error.TlsUnexpectedMessage; // a call after this one finds a dead connection
    }

    // ── in and out ───────────────────────────────────────────────────────

    /// Handshake octets waiting to be sent in CRYPTO frames at `level`; null
    /// when there are none (and after an error). Tell `discardOutput` what
    /// was taken; the octets are valid until the next `feed`.
    pub fn output(c: *const QuicClient) ?Output {
        if (c.out_start == c.out_end) return null; // `fail` empties it
        return .{ .level = c.out_level, .data = c.buffers.out[c.out_start..c.out_end] };
    }

    /// The first `n` octets of `output` are the QUIC stack's now (it keeps
    /// them for retransmission); more than there are means all.
    pub fn discardOutput(c: *QuicClient, n: usize) void {
        c.out_start += @min(n, c.out_end - c.out_start);
    }

    /// The server's CRYPTO octets of one level, in order, each octet once,
    /// cut anywhere. Drain `output` before the first call: a server cannot
    /// have answered a ClientHello that was not sent
    /// (`error.TlsUnexpectedMessage`), and the same holds for a second
    /// ClientHello.
    ///
    /// Take each secret as soon as it is there, after the `feed` that brought
    /// it: `.handshake` both ways after the ServerHello, `.application` after
    /// `Result.handshake_done`, when the handshake secrets go. After an error
    /// there is NO secret any more (all are wiped), the same error comes back
    /// from every later call, and `errorCode` is what to put into the
    /// CONNECTION_CLOSE. That frame needs keys the QUIC stack already copied:
    ///
    /// - an error in a `feed` at `.initial` (the ServerHello was refused, so
    ///   the handshake keys it would have brought do not exist): close in an
    ///   Initial packet;
    /// - an error in a `feed` at `.handshake`, the one with the server's
    ///   Finished included (the application keys do not exist): close in a
    ///   Handshake packet, and in an Initial one too when it is not known
    ///   whether the server has the handshake keys (RFC 9000 §10.2.3);
    /// - an error in a `feed` at `.application`: close in a 1-RTT packet.
    ///
    /// Work and memory are bounded: one message at a time, at most
    /// `Buffers.in`, its type checked before anything of it is kept.
    pub fn feed(c: *QuicClient, level: Level, data: []const u8) Error!Result {
        if (c.failed) |e| return e;
        var r: Result = .{};
        c.feedInner(level, data, &r) catch |e| {
            c.fail(e);
            return e;
        };
        return r;
    }

    /// What to judge after `Result.chain_needed`, until `provideChain`; null
    /// at every other time. The time is the client's own (`setTime`).
    pub fn chainRequest(c: *const QuicClient) ?ChainRequest {
        if (c.failed != null or c.state != .chain) return null;
        return .{
            .chain_buf = c.server_cert.chain,
            .chain_len = c.server_cert.chain_len,
            .ca = c.opts.ca,
            .anchors = c.opts.anchors,
            .now_sec = c.opts.realtime_now.toSeconds(),
            .record = c.opts.session_cache != null,
        };
    }

    /// The verdict on what `chainRequest` gave (`checkChain`): the handshake
    /// goes on from the held Finished, and the `Result` is what that `feed`
    /// would have brought, `handshake_done` with the last output. A verdict
    /// that refuses, or one for another chain, ends the connection with its
    /// error, as an error from `feed` does. At any other time than after
    /// `chain_needed` nothing happens.
    ///
    /// A caller that cannot get a verdict (its checker is gone, no memory for
    /// the job) gives one with `err` set: `refused(request)`.
    pub fn provideChain(c: *QuicClient, verdict: *const ChainVerdict) Error!Result {
        if (c.failed) |e| return e;
        var r: Result = .{};
        if (c.state != .chain) return r;
        c.takeVerdict(verdict, &r) catch |e| {
            c.fail(e);
            return e;
        };
        return r;
    }

    fn takeVerdict(c: *QuicClient, verdict: *const ChainVerdict, r: *Result) Error!void {
        const req = c.chainRequest().?;
        var of: [sha2.Sha256.digest_length]u8 = undefined;
        chainMark(&req, &of);
        // No secret on either side: what was judged is what the server sent.
        if (!mem.eql(u8, &of, &verdict.of)) return error.TlsCertificateNotVerified;
        if (verdict.err) |e| return e;
        if (req.record) c.server_cert.path = verdict.path;
        c.chain_owed = false;
        c.state = .finished;
        const n = c.held;
        c.held = 0;
        try c.message(c.buffers.in[c.kept..][0..n], r);
    }

    fn feedInner(c: *QuicClient, level: Level, data: []const u8, r: *Result) Error!void {
        var rest = data;
        while (rest.len != 0) {
            if (level != c.read_level) return if (@backingInt(level) < @backingInt(c.read_level) and level != .early) error.QuicDataAfterKeyChange else error.TlsUnexpectedMessage;
            // The Finished was the last message of its level, held or not.
            if (c.state == .chain) return error.QuicDataAfterKeyChange;
            if (c.state == .server_hello and c.out_start != c.out_end) return error.TlsUnexpectedMessage;
            const room = c.buffers.in[c.kept..];
            if (c.msg_len == 0) try c.expected(@fromBackingInt(rest[0]));
            if (c.msg_len < 4) {
                const n = @min(4 - c.msg_len, rest.len);
                @memcpy(room[c.msg_len..][0..n], rest[0..n]);
                c.msg_len += n;
                rest = rest[n..];
                if (c.msg_len < 4) return;
            }
            const total = 4 + @as(usize, mem.readInt(u24, room[1..4], .big));
            if (total > room.len) return error.TlsDecodeError;
            const n = @min(total - c.msg_len, rest.len);
            @memcpy(room[c.msg_len..][0..n], rest[0..n]);
            c.msg_len += n;
            rest = rest[n..];
            if (c.msg_len < total) return;
            c.msg_len = 0;
            try c.message(room[0..total], r);
        }
    }

    /// Whether a message of this type may come now.
    fn expected(c: *const QuicClient, t: tls.HandshakeType) Error!void {
        const ok = switch (c.state) {
            .server_hello => t == .server_hello,
            .encrypted_extensions => t == .encrypted_extensions,
            .certificate_request => t == .certificate_request or t == .certificate,
            .certificate => t == .certificate,
            .certificate_verify => t == .certificate_verify,
            .finished => t == .finished,
            // `feedInner` has refused the input before it asks.
            .chain => false,
            // KeyUpdate (RFC 9001 §6) is as unexpected as any other.
            .connected => t == .new_session_ticket,
        };
        if (ok) return;
        if (c.state == .connected and t == .certificate_request) return error.QuicPostHandshakeAuth;
        return error.TlsUnexpectedMessage;
    }

    fn message(c: *QuicClient, msg: []u8, r: *Result) Error!void {
        switch (c.state) {
            .server_hello => {
                try burn.run(burn.quic_hello_burn, Error!void, onServerHello, .{ c, msg });
                if (c.early) |*e| if (e.accepted == false and c.have_early) {
                    c.endEarly();
                    r.early_data = false;
                };
            },
            .encrypted_extensions => try c.onEncryptedExtensions(msg, r),
            .certificate_request, .certificate => if (msg[0] == @backingInt(tls.HandshakeType.certificate))
                try c.onCertificate(msg)
            else
                try c.onCertificateRequest(msg),
            .certificate_verify => try c.onCertificateVerify(msg),
            .finished => {
                if (c.chain_owed) {
                    // Nothing of it is read before the verdict: it stays where
                    // it was put together, behind the chain.
                    c.held = msg.len;
                    c.state = .chain;
                    r.chain_needed = true;
                    return;
                }
                try burn.run(burn.quic_finished_burn, Error!void, onFinished, .{ c, msg });
                r.handshake_done = true;
            },
            .chain => unreachable, // `feedInner` refuses input in this state
            .connected => r.ticket_stored = try c.onTicket(msg[4..]),
        }
    }

    /// The connection is over because of `e`: nothing to send, no secret left,
    /// and a ticket the handshake failed with is not offered again (as Go does).
    fn fail(c: *QuicClient, e: Error) void {
        if (c.offer) |*o| {
            const cache = c.opts.session_cache.?;
            const host = c.explicitHost();
            cache.acquire();
            defer cache.release();
            if (cache.findKind(.quic, host)) |en| if (en.generation == o.generation) {
                _ = cache.dropKind(.quic, host);
            };
        }
        c.failed = e;
        c.out_start = c.out_end;
        c.wipeHandshake();
        secureZero(u8, &c.app_read);
        secureZero(u8, &c.app_write);
        secureZero(u8, &c.exporter);
        c.have_app = false;
    }

    /// What only the handshake needs: key shares, seed, PSK, early and
    /// handshake secrets, the master secret, the ECH context.
    fn wipeHandshake(c: *QuicClient) void {
        secureZero(u8, &c.seed);
        c.key_share.wipe();
        if (c.offer) |*o| secureZero(u8, &o.psk);
        secureZero(u8, mem.asBytes(&c.ech_sealer));
        secureZero(u8, &c.master);
        secureZero(u8, &c.hs_read);
        secureZero(u8, &c.hs_write);
        c.have_hs = false;
        c.endEarly();
    }

    fn endEarly(c: *QuicClient) void {
        secureZero(u8, &c.early_write);
        c.have_early = false;
    }

    // ── the server's messages ────────────────────────────────────────────

    const ServerHello = struct {
        suite: tls.CipherSuite,
        group: ?tls.NamedGroup = null,
        share: []const u8 = "",
        cookie: []const u8 = "",
        psk: bool = false,
        /// A HelloRetryRequest's ECH confirmation, 8 octets of the message.
        ech: ?[]const u8 = null,
    };

    /// ServerHello or HelloRetryRequest (RFC 8446 §4.1.3, §4.1.4): every
    /// rule that needs no key.
    fn parseServerHello(c: *const QuicClient, body: []u8, retry: bool) Error!ServerHello {
        var d: tls.Decoder = .fromTheirSlice(body);
        try d.ensure(2 + 32 + 1);
        const legacy_version = d.decode(u16);
        d.skip(32);
        const id_len = d.decode(u8);
        try d.ensure(@as(usize, id_len) + 2 + 1);
        d.skip(id_len);
        var sh: ServerHello = .{ .suite = d.decode(tls.CipherSuite) };
        const compression = d.decode(u8);

        var exts: Extensions = .none;
        if (!d.eof()) exts = try .init(&d);
        if (!d.eof()) return error.TlsDecodeError;
        var version: ?u16 = null;
        while (try exts.next()) |ext| {
            var e = ext.data;
            switch (ext.type) {
                @backingInt(tls.ExtensionType.supported_versions) => {
                    try e.ensure(2);
                    version = e.decode(u16);
                },
                @backingInt(tls.ExtensionType.key_share) => {
                    try e.ensure(2);
                    sh.group = e.decode(tls.NamedGroup);
                    if (!retry) {
                        try e.ensure(2);
                        const n = e.decode(u16);
                        try e.ensure(n);
                        sh.share = e.slice(n);
                    }
                },
                @backingInt(tls.ExtensionType.pre_shared_key) => {
                    if (retry) return error.TlsIllegalParameter;
                    if (c.offer == null) return error.TlsUnsupportedExtension;
                    try e.ensure(2);
                    if (e.decode(u16) != 0) return error.TlsIllegalParameter; // one identity was offered
                    sh.psk = true;
                },
                @backingInt(tls.ExtensionType.cookie) => {
                    if (!retry) return error.TlsIllegalParameter;
                    try e.ensure(2);
                    const n = e.decode(u16);
                    // As the TCP client: a longer one would not fit the hello.
                    if (n == 0 or n > hello.max_cookie_len) return error.TlsIllegalParameter;
                    try e.ensure(n);
                    sh.cookie = e.slice(n);
                },
                ech.ext_encrypted_client_hello => {
                    if (c.ech_picked == null) return error.TlsUnsupportedExtension;
                    if (!retry) return error.TlsIllegalParameter;
                    try e.ensure(8);
                    sh.ech = e.slice(8);
                },
                else => return misplaced(ext.type),
            }
            if (!e.eof()) return error.TlsDecodeError;
        }
        // RFC 9001 §4.2: nothing below TLS 1.3. A ServerHello without the
        // extension selects its legacy_version.
        const v = version orelse return error.TlsProtocolVersion;
        if (v != @backingInt(tls.ProtocolVersion.tls_1_3)) return error.TlsIllegalParameter;
        if (legacy_version != @backingInt(tls.ProtocolVersion.tls_1_2) or compression != 0) return error.TlsIllegalParameter;
        if (id_len != 0) return error.TlsIllegalParameter; // not the echo of an empty one
        if (mem.findScalar(tls.CipherSuite, &cipher_suites, sh.suite) == null) return error.TlsIllegalParameter;
        return sh;
    }

    fn onServerHello(c: *QuicClient, msg: []u8) Error!void {
        // Where a HelloRetryRequest makes a key share, the seed is this
        // object's, wherever it is now.
        c.key_share.seed = &c.seed;
        const retry = msg.len >= 4 + 2 + 32 and mem.eql(u8, msg[4 + 2 ..][0..32], &tls.hello_retry_request_sequence);
        if (retry and c.retried) return error.TlsUnexpectedMessage;
        const sh = try c.parseServerHello(msg[4..], retry);
        if (retry) return c.onRetry(msg, &sh);
        if (c.retried and sh.suite != c.suite.?) return error.TlsIllegalParameter;
        c.suite = sh.suite;
        const kind = shared.hashKindOf(sh.suite);
        if (sh.psk and kind != c.offer.?.hash) return error.TlsIllegalParameter;
        const group = sh.group orelse return error.TlsMissingExtension;
        // One with a share in the hello last sent: after a HelloRetryRequest for
        // a group, only that one.
        if (mem.findScalar(tls.NamedGroup, c.shares[0..c.shares_len], group) == null) return error.TlsIllegalParameter;
        c.group = group;

        switch (kind) {
            .sha512 => unreachable, // not in `cipher_suites`
            inline else => |k| {
                const S = Kdf(shared.HashOf(k));
                if (!c.retried) c.transcript = @unionInit(Transcript, @tagName(k), .init(.{}));
                const t = &@field(c.transcript, @tagName(k));
                if (c.ech_picked != null and !c.ech_rejected) {
                    // RFC 9849 §7.2: the random confirms the inner hello
                    // (after an accepting HelloRetryRequest it must).
                    const inner = if (c.retried) "" else c.hello_msg;
                    c.ech_accepted = shared.echShConfirmed(S, t.*, inner, msg, &c.client_random);
                    if (!c.ech_accepted) {
                        if (c.retried) return error.TlsIllegalParameter;
                        c.ech_rejected = true;
                        c.hello_msg = c.outer_msg;
                    }
                }
                if (c.ech_rejected and sh.psk) return error.TlsIllegalParameter; // the outer hello offered none
                if (!c.retried) t.update(c.hello_msg);
                t.update(msg);
                try c.key_share.exchange(group, sh.share);
                const dhe = c.key_share.getSharedSecret().?;
                const th = t.peek();
                const empty = tls.emptyHash(S.Hash);
                var hs: [S.L]u8 = undefined;
                defer secureZero(u8, &hs);
                if (sh.psk) {
                    var es: [S.L]u8 = undefined;
                    defer secureZero(u8, &es);
                    KS.earlySecret(S.Hkdf, &es, c.offer.?.psk[0..S.L]);
                    KS.deriveHandshakeSecret(S.Hkdf, &hs, &es, &empty, dhe);
                } else KS.deriveHandshakeSecretNoPsk(S.Hkdf, &hs, dhe);
                KS.deriveMasterSecret(S.Hkdf, c.master[0..S.L], &hs, &empty);
                KS.deriveHandshakeTrafficSecrets(S.Hkdf, c.hs_write[0..S.L], c.hs_read[0..S.L], &hs, &th);
            },
        }
        c.psk_accepted = sh.psk;
        c.have_hs = true;
        c.key_share.wipe();
        if (c.offer) |*o| secureZero(u8, &o.psk);
        if (c.early) |*e| if (!sh.psk) {
            e.accepted = false;
        };
        if (c.opts.connection_info) |ci| ci.ech_accepted = c.ech_accepted;
        c.state = .encrypted_extensions;
        c.read_level = .handshake;
    }

    /// RFC 8446 §4.1.4: the second ClientHello.
    fn onRetry(c: *QuicClient, msg: []const u8, sh: *const ServerHello) Error!void {
        if (sh.group) |g| {
            // A group this client offered, without a share yet.
            if (mem.findScalar(tls.NamedGroup, c.opts.groups, g) == null) return error.TlsIllegalParameter;
            if (mem.findScalar(tls.NamedGroup, c.shares[0..c.shares_len], g) != null) return error.TlsIllegalParameter;
        } else if (sh.cookie.len == 0) return error.TlsIllegalParameter; // it would change nothing
        c.suite = sh.suite;
        const kind = shared.hashKindOf(sh.suite);
        switch (kind) {
            .sha512 => unreachable, // not in `cipher_suites`
            inline else => |k| {
                const S = Kdf(shared.HashOf(k));
                if (c.ech_picked != null) {
                    // RFC 9849 §7.2.1: no confirmation, no acceptance.
                    if (sh.ech) |conf| c.ech_accepted = shared.echHrrConfirmed(S, .init(.{}), c.hello_msg, msg, conf, &c.client_random);
                    if (!c.ech_accepted) {
                        c.ech_rejected = true;
                        c.hello_msg = c.outer_msg;
                    }
                }
                // message_hash(ClientHello1), HelloRetryRequest (§4.4.1).
                var h1: [S.L]u8 = undefined;
                S.Hash.hash(c.hello_msg, &h1, .{});
                var t: tls13.transcript.Transcript(S.Hash) = .{};
                t.resetToMessageHash(h1);
                c.transcript = @unionInit(Transcript, @tagName(k), t.hasher);
            },
        }
        c.transcript.update(msg);
        if (sh.group) |g| {
            c.key_share.ensure(g) catch return error.InsufficientEntropy;
            c.shares[0] = g;
            c.shares_len = 1;
        }
        // A PSK of another hash cannot be bound to this transcript.
        if (c.offer) |*o| if (o.hash != kind) {
            secureZero(u8, &o.psk);
            c.offer = null;
        };
        // RFC 8446 §4.2.10: a HelloRetryRequest refuses 0-RTT.
        if (c.early) |*e| e.accepted = false;
        c.retried = true;
        try c.writeHello(sh.cookie);
        if (c.ech_rejected) c.hello_msg = c.outer_msg;
        c.transcript.update(c.hello_msg);
    }

    fn onEncryptedExtensions(c: *QuicClient, msg: []u8, r: *Result) Error!void {
        c.transcript.update(msg);
        const o = &c.opts;
        const info = o.connection_info;
        var d: tls.Decoder = .fromTheirSlice(msg[4..]);
        var exts: Extensions = try .init(&d);
        if (!d.eof()) return error.TlsDecodeError;
        var params: ?[]const u8 = null;
        var early = false;
        while (try exts.next()) |ext| {
            const data = ext.data.rest();
            switch (ext.type) {
                @backingInt(tls.ExtensionType.application_layer_protocol_negotiation) => {
                    const name = try shared.alpnSelected(o.alpn_protocols, data);
                    @memcpy(c.alpn_buf[0..name.len], name);
                    c.alpn_len = @intCast(name.len); // 1 to 255, as in the offer
                },
                hello.ext_quic_transport_parameters => params = data,
                @backingInt(tls.ExtensionType.early_data) => {
                    // An answer only to this hello's own offer, under its PSK.
                    if (c.early == null or c.retried) return error.TlsUnsupportedExtension;
                    if (data.len != 0) return error.TlsDecodeError;
                    early = true;
                },
                // The server's group preferences, for a next connection.
                @backingInt(tls.ExtensionType.supported_groups) => {},
                // "I used the name": empty (RFC 6066 §3), and only to a name.
                @backingInt(tls.ExtensionType.server_name) => {
                    if (ech.findExt(c.hello_msg, ext.type) == null) return error.TlsUnsupportedExtension;
                    if (data.len != 0) return error.TlsDecodeError;
                },
                ech.ext_encrypted_client_hello => {
                    if (c.ech_picked == null) return error.TlsUnsupportedExtension;
                    if (c.ech_accepted) return error.TlsIllegalParameter; // retry_configs answer a refusal
                    if (info) |ci| ci.ech_retry_configs = try shared.keepInInfo(ci, data);
                },
                else => return misplaced(ext.type),
            }
        }
        const alpn = c.alpnProtocol() orelse return error.TlsNoApplicationProtocol;
        const p = params orelse return error.TlsMissingExtension;
        if (c.early) |*e| if (e.accepted == null) {
            // RFC 8446 §4.2.10: accepted only as the ticket had it.
            if (early and (c.suite.? != e.suite or !mem.eql(u8, alpn, e.alpn_buf[0..e.alpn_len]))) return error.TlsIllegalParameter;
            e.accepted = early;
            if (!early) c.endEarly();
            r.early_data = early;
        } else if (early) return error.TlsIllegalParameter;

        // To the front of `in`, where it stays.
        const kept = c.buffers.in[c.kept..][0..p.len];
        @memmove(kept, p);
        c.params_len = p.len;
        c.kept += p.len;
        r.transport_parameters = kept;

        c.state = .certificate_request;
        // A resumed handshake authenticates by the PSK (RFC 8446 §2.2): no
        // certificate comes; the view shows the ones kept with the ticket.
        if (c.psk_accepted) {
            c.state = .finished;
            if (info) |ci| {
                try shared.takeHeldInInfo(ci);
                shared.fillInfo(ci, .tls_1_3, c.suite.?, c.group, try shared.keepInInfo(ci, c.alpnProtocol().?), c.retried, false);
                ci.did_resume = true;
                if (o.verify_connection) |vc| vc.verify(vc.context, ci) catch return error.TlsConnectionRejected;
            }
        }
    }

    fn onCertificateRequest(c: *QuicClient, msg: []u8) Error!void {
        c.transcript.update(msg);
        var d: tls.Decoder = .fromTheirSlice(msg[4..]);
        var cas: [shared.CertRequest.max_cas][]const u8 = undefined;
        var cas_len: usize = 0;
        var req = try shared.readCertRequest(&d, &cas, &cas_len);
        // RFC 8446 §4.3.2: the context is for post-handshake requests, which
        // QUIC has not.
        if (!d.eof()) return error.TlsDecodeError;
        if (req.context_len != 0) return error.TlsIllegalParameter;
        try checkPlaces(.fromTheirSlice(msg[4 + 1 + 2 ..]), &.{ ext_status_request, ext_sct, @backingInt(tls.ExtensionType.signature_algorithms), @backingInt(tls.ExtensionType.certificate_authorities) });
        // ECH declined: no certificate for the public name's server.
        if (!c.ech_rejected) req.choose(&c.opts, .tls_1_3, cas[0..cas_len]);
        c.cert_request = req;
        c.state = .certificate;
    }

    fn onCertificate(c: *QuicClient, msg: []u8) Error!void {
        // RFC 8446 §4.4.2.4: a server's empty list is a decode_error.
        if (mem.eql(u8, msg[4..], &.{ 0, 0, 0, 0 })) return error.TlsDecodeError;
        c.transcript.update(msg);
        var d: tls.Decoder = .fromTheirSlice(msg[4..]);
        const host = if (c.ech_rejected) c.ech_picked.?.public_name else c.explicitHost();
        // The chain's octets can stay in front of the next messages if a
        // CertificateVerify fits after them (a Finished is shorter).
        const room = c.buffers.in.len - c.kept - msg.len >= verify_room;
        // The path elsewhere: only with a chain that stays until the verdict,
        // and without a session view, which wants the path now.
        const later = c.chain_elsewhere and c.opts.ca != .no_verification and c.opts.connection_info == null and room;
        _ = try shared.acceptServerCertificate(&c.server_cert, &c.opts, .tls_1_3, &d, host, c.ech_rejected, c.opts.realtime_now.toSeconds(), if (later) .later else .here);
        if (!d.eof()) return error.TlsDecodeError;
        // The chain goes into the session cache at Finished. Without room for
        // it this connection makes no session.
        const keep = later or (c.opts.session_cache != null and room);
        if (keep) c.kept += msg.len else c.server_cert.chain_len = 0;
        c.chain_owed = later;
        c.state = .certificate_verify;
    }

    fn onCertificateVerify(c: *QuicClient, msg: []u8) Error!void {
        var d: tls.Decoder = .fromTheirSlice(msg[4..]);
        var buf: [tls13.certverify.max_signed_content_len]u8 = undefined;
        const content = switch (c.transcript) {
            .none => unreachable, // a ServerHello came
            // The buffer holds the content of the longest hash.
            inline else => |*t| tls13.certverify.buildSignedContent(.server, &t.peek(), &buf) catch unreachable,
        };
        c.server_cert.public_key.verifySignature(.tls_1_3, &d, &.{content}, c.opts.signature_algorithms) catch |e| return switch (e) {
            error.TlsBadSignatureScheme, error.TlsDecodeError => |x| x,
            // Whatever is wrong with the signature (RFC 8446 §4.4.3).
            else => error.TlsDecryptError,
        };
        if (!d.eof()) return error.TlsDecodeError;
        c.transcript.update(msg);
        c.state = .finished;
        if (c.opts.connection_info) |ci| {
            shared.fillInfo(ci, .tls_1_3, c.suite.?, c.group, try shared.keepInInfo(ci, c.alpnProtocol().?), c.retried, false);
            if (!c.ech_rejected) if (c.opts.verify_connection) |vc| vc.verify(vc.context, ci) catch return error.TlsConnectionRejected;
        }
    }

    fn onFinished(c: *QuicClient, msg: []u8) Error!void {
        switch (c.transcript) {
            .none => unreachable, // a ServerHello came
            inline else => |*t, tag| {
                const S = Kdf(@TypeOf(t.*));
                if (msg.len != 4 + S.L) return error.TlsDecodeError;
                {
                    var key: [S.L]u8 = undefined;
                    defer secureZero(u8, &key);
                    KS.deriveFinishedKey(S.Hkdf, S.L, &key, c.hs_read[0..S.L]);
                    if (!KS.verifyFinished(S.Hmac, &key, &t.peek(), msg[4..])) return error.TlsDecryptError;
                }
                t.update(msg);
                const th = t.peek();
                // RFC 9849 §6.1.6: the public name is authenticated; there is
                // no connection to it to be had.
                if (c.ech_rejected) return error.EchRejected;

                const out = c.buffers.out;
                const fin_len = 4 + S.L;
                var n: usize = 0;
                if (c.cert_request) |*req| {
                    var csprng = std.Random.DefaultCsprng.init(crypto.kdf.hkdf.Hkdf(crypto.auth.hmac.Hmac(sha2.Sha256)).extract("zig-libs tlsclient client auth", &c.seed));
                    defer secureZero(u8, mem.asBytes(&csprng));
                    n = (try shared.clientAuthMessages(out[0 .. out.len - fin_len], req, t, csprng.random())).len;
                    if (c.opts.connection_info) |ci| shared.keepLocalInInfo(ci, req);
                }
                const fin = out[n..][0..fin_len];
                fin[0..4].* = .{ @backingInt(tls.HandshakeType.finished), 0, 0, S.L };
                {
                    var key: [S.L]u8 = undefined;
                    defer secureZero(u8, &key);
                    KS.deriveFinishedKey(S.Hkdf, S.L, &key, c.hs_write[0..S.L]);
                    KS.computeFinishedVerifyData(S.Hmac, fin[4..], &key, &t.peek());
                }
                t.update(fin);
                KS.deriveApplicationSecrets(S.Hkdf, c.app_write[0..S.L], c.app_read[0..S.L], c.exporter[0..S.L], c.master[0..S.L], &th);
                c.have_app = true;
                if (c.opts.session_cache) |cache| switch (c.opts.host) {
                    .no_verification => {},
                    .explicit => |host| {
                        var res: [S.L]u8 = undefined;
                        defer secureZero(u8, &res);
                        KS.deriveResumptionMasterSecret(S.Hkdf, &res, c.master[0..S.L], &t.peek());
                        c.reserveSession(cache, host, @field(session.HashKind, @tagName(tag)), &res);
                    },
                };
                c.out_level = .handshake;
                c.out_start = 0;
                c.out_end = n + fin_len;
            },
        }
        // The chain is in the cache by now, or nowhere.
        c.kept = c.params_len.?;
        c.wipeHandshake();
        // The offer has done its work: a failure from here on is no reason to
        // drop a ticket, and `fail` would read the host name for it.
        c.offer = null;
        c.state = .connected;
        c.read_level = .application;
    }

    /// The cache entry this connection's tickets will fill: the TCP client's
    /// rules (`Client.initBodyImpl`, at Finished).
    fn reserveSession(c: *QuicClient, cache: *session.SessionCache, host: []const u8, kind: session.HashKind, resumption: []const u8) void {
        // Nothing to check a later resumption against: not a session.
        if (!c.psk_accepted and c.server_cert.chain_len == 0) return;
        cache.acquire();
        defer cache.release();
        const reuse = c.psk_accepted and c.offer.?.entry.generation == c.offer.?.generation;
        // Resumed from an entry that is gone: its chain is gone too.
        if (c.psk_accepted and !reuse) return;
        const e = cache.reserveKind(.quic, host) orelse return;
        if (!reuse) {
            e.wipe();
            e.leaf_not_after_s = c.server_cert.not_after;
            e.verification = shared.verificationOf(c.opts.ca);
            _ = e.setVerifiedChain(c.server_cert.certificates(), &c.server_cert.path);
        }
        e.hash = kind;
        @memcpy(e.resumption_secret[0..resumption.len], resumption);
        c.entry = e;
        c.entry_generation = e.generation;
    }

    /// NewSessionTicket (RFC 8446 §4.6.1), checked whether or not it is kept.
    fn onTicket(c: *QuicClient, body: []const u8) Error!bool {
        return takeTicket(body, .{
            .cache = c.opts.session_cache,
            .entry = c.entry,
            .generation = c.entry_generation,
            .now_ms = c.now_ms,
            .suite = @backingInt(c.suite.?),
            .protocol = c.alpnProtocol().?,
            .parameters = c.peerTransportParameters().?,
        });
    }

    // ── what the QUIC stack asks ─────────────────────────────────────────

    /// secret-api-ok: a borrowed view into this object, which `deinit` (or the state change that ends the level) wipes.
    /// The traffic secret of a level (RFC 9001 §5.1: `quic-crypto` makes the
    /// packet keys from it, for `cipherSuite`; the early one for
    /// `earlyOffer().?.cipher_suite`), or null when there is none -- not yet,
    /// not any more, or never:
    ///
    /// - `.initial`: never; its keys come from the connection ID;
    /// - `.early`: `.write` only, from `initInto` until the server refuses
    ///   0-RTT or the handshake is done;
    /// - `.handshake`: from the ServerHello until `handshake_done`;
    /// - `.application`: from `handshake_done` until `deinit`.
    ///
    /// Copy it before the next call. After an error: null.
    pub fn secret(c: *const QuicClient, direction: Direction, level: Level) ?[]const u8 {
        switch (level) { // `fail` clears every `have_`
            .initial => return null,
            .early => {
                if (direction == .read or !c.have_early) return null;
                return c.early_write[0..c.offer.?.hashLen()];
            },
            .handshake => if (!c.have_hs) return null,
            .application => if (!c.have_app) return null,
        }
        const s = switch (direction) {
            .read => if (level == .handshake) &c.hs_read else &c.app_read,
            .write => if (level == .handshake) &c.hs_write else &c.app_write,
        };
        return s[0..c.hashLen()];
    }

    fn hashLen(c: *const QuicClient) usize {
        return if (shared.hashKindOf(c.suite.?) == .sha384) 48 else 32;
    }

    /// The suite the handshake and application secrets are for; null before
    /// the ServerHello.
    pub fn cipherSuite(c: *const QuicClient) ?tls.CipherSuite {
        return c.suite;
    }

    /// The protocol agreed on, one of `Options.alpn_protocols`; null before
    /// EncryptedExtensions. A slice of this object.
    pub fn alpnProtocol(c: *const QuicClient) ?[]const u8 {
        return if (c.alpn_len == 0) null else c.alpn_buf[0..c.alpn_len];
    }

    /// The server's transport parameters (see `Result.transport_parameters`).
    pub fn peerTransportParameters(c: *const QuicClient) ?[]const u8 {
        return c.buffers.in[0 .. c.params_len orelse return null];
    }

    /// The 0-RTT offer in the ClientHello, or null when none was made. Its
    /// slices point into this object. Send early data only while
    /// `earlyDataAccepted` is not false.
    pub fn earlyOffer(c: *const QuicClient) ?EarlyOffer {
        const e = if (c.early) |*e| e else return null;
        return .{ .cipher_suite = e.suite, .alpn_protocol = e.alpn_buf[0..e.alpn_len], .transport_parameters = e.params_buf[0..e.params_len] };
    }

    /// The server's answer to `earlyOffer`: null while there is none (and
    /// without an offer).
    pub fn earlyDataAccepted(c: *const QuicClient) ?bool {
        return (c.early orelse return null).accepted;
    }

    /// Whether the server accepted the session offered; final from the
    /// ServerHello on.
    pub fn didResume(c: *const QuicClient) bool {
        return c.psk_accepted;
    }

    /// The random of the ClientHello the transcript has: the key for
    /// `SSLKEYLOGFILE` lines (with ECH declined, the outer one's).
    pub fn clientRandom(c: *const QuicClient) *const [32]u8 {
        return if (c.ech_rejected) &c.ech_outer_random else &c.client_random;
    }

    /// The wall clock now, for the arrival time of the tickets fed after this
    /// (their age, which a server checks before it accepts 0-RTT); without
    /// it, `Options.realtime_now`. A time an i64 of milliseconds cannot hold
    /// is ignored.
    pub fn setTime(c: *QuicClient, now: std.Io.Timestamp) void {
        c.now_ms = std.math.cast(i64, @divFloor(now.nanoseconds, std.time.ns_per_ms)) orelse return;
    }

    /// RFC 8446 §7.5, as `Client.exportKeyingMaterial`; from `handshake_done`
    /// on, before it `error.ExporterUnavailable`.
    pub fn exportKeyingMaterial(c: *const QuicClient, label: []const u8, context: ?[]const u8, out: []u8) Client.ExportError!void {
        if (!c.have_app) return error.ExporterUnavailable;
        switch (shared.hashKindOf(c.suite.?)) {
            .sha512 => unreachable, // not in `cipher_suites`
            inline else => |k| {
                const S = Kdf(shared.HashOf(k));
                KS.exportKeyingMaterial(S.Hash, S.Hkdf, out, c.exporter[0..S.L], label, context orelse "") catch |e| return switch (e) {
                    error.LabelTooLong, error.OutputTooLong => error.ExporterLengthInvalid,
                };
            },
        }
    }

    /// The TLS alert `feed`'s error stands for, whose number goes into a
    /// CRYPTO_ERROR; null without an error. `errorCode` is the whole code.
    pub fn alert(c: *const QuicClient) ?tls.Alert.Description {
        return alertOf(c.failed orelse return null);
    }

    /// The error code for the CONNECTION_CLOSE frame (type 0x1c); null
    /// without an error. CRYPTO_ERROR, 0x0100 + `alert` (RFC 9001 §4.8),
    /// except where RFC 9001 names PROTOCOL_VIOLATION, 0x0a: octets left at
    /// a key change (§4.1.3), a CertificateRequest after the handshake
    /// (§4.4), a ticket's `max_early_data_size` (§4.6.1).
    pub fn errorCode(c: *const QuicClient) ?u64 {
        return codeOf(c.failed orelse return null);
    }
};

/// What a ticket is kept with.
const TicketFor = struct {
    cache: ?*session.SessionCache,
    entry: ?*session.ClientSession,
    generation: u64,
    now_ms: i64,
    suite: u16,
    protocol: []const u8,
    parameters: []const u8,
};

/// NewSessionTicket (RFC 8446 §4.6.1), checked whether or not it is kept.
fn takeTicket(body: []const u8, f: TicketFor) Error!bool {
    var exts: [32]tlsresume.ticket.Extension = undefined;
    const t = tlsresume.ticket.NewSessionTicket.decode(body, &exts) catch return error.TlsDecodeError;
    var max_early: u32 = 0;
    for (t.extensions) |e| if (e.ext_type == @backingInt(tls.ExtensionType.early_data)) {
        if (e.data.len != 4) return error.TlsDecodeError;
        max_early = mem.readInt(u32, e.data[0..4], .big);
        if (max_early != early_data_unlimited) return error.QuicTicketEarlyData;
    } else if (hello.known(e.ext_type)) return error.TlsIllegalParameter;
    const cache = f.cache orelse return false;
    const entry = f.entry orelse return false;
    if (t.ticket_lifetime == 0 or t.ticket.len > session.max_ticket_len) return false;
    cache.acquire();
    defer cache.release();
    if (entry.generation != f.generation) return false; // another connection's now
    shared.keepTicket(entry, &t, f.now_ms);
    _ = entry.setQuic(f.suite, max_early, f.protocol, f.parameters);
    return true;
}

/// The error code for the CONNECTION_CLOSE frame (→ `QuicClient.errorCode`).
fn codeOf(e: Error) u64 {
    return switch (e) {
        error.QuicDataAfterKeyChange, error.QuicPostHandshakeAuth, error.QuicTicketEarlyData => 0x0a,
        else => 0x0100 + @as(u64, @backingInt(alertOf(e))),
    };
}

/// Longer than a session keeps: 0-RTT is then not for its tickets (→ `ClientSession.setQuic`).
const parameters_too_long: [session.max_transport_parameters_len + 1]u8 = @splat(0);

/// Reads a server's tickets into the session cache after the `QuicClient` of the connection was
/// given up: 3.4 KB for the rest of a connection's life in place of that object and its two
/// buffers. It takes what the client would at `.connected`, with the same checks and the same
/// errors, and holds no secret: the resumption secret is in the cache's entry since the handshake.
///
/// ```
/// var tickets: tlsclient.quic.TicketReader = undefined;    // once `Result.handshake_done` was seen
/// const reads = tickets.initInto(&c);
/// c.deinit();
/// if (reads) _ = tickets.feed(octets) catch { close with tickets.errorCode().? };
/// ```
///
/// One difference: a NewSessionTicket longer than `max_message_len` is passed over, neither kept
/// nor checked (the client refuses one longer than its `Buffers.in`). Such a message has a ticket
/// over `session.max_ticket_len`, which is never kept, or more than 240 octets of extensions.
///
/// Lent until the reader is given up: the session cache, its entries and its lock.
pub const TicketReader = struct {
    cache: *session.SessionCache,
    entry: *session.ClientSession,
    generation: u64,
    now_ms: i64,
    suite: u16,
    failed: ?Error,
    /// Octets of the message in `in`.
    have: u16,
    /// Octets of a message too long to keep that are still to come.
    pass: u32,
    protocol_len: u8,
    /// Null: longer than a session keeps.
    parameters_len: ?u16,
    protocol: [255]u8,
    parameters: [session.max_transport_parameters_len]u8,
    in: [max_message_len]u8,

    /// The longest NewSessionTicket that is read: its header, a ticket of `session.max_ticket_len`
    /// with a nonce of 255 octets, and 240 octets of extensions.
    pub const max_message_len = 2560;

    /// From a client that has said `Result.handshake_done` and has not failed; the client is not
    /// changed and can be given up after this. What it has of a ticket that came in part goes
    /// over. False, with nothing written: the client keeps no tickets (no session cache, or no
    /// place in it for this session), is not that far, or has failed.
    pub fn initInto(r: *TicketReader, c: *const QuicClient) bool {
        if (c.state != .connected or c.failed != null) return false;
        const cache = c.opts.session_cache orelse return false;
        const entry = c.entry orelse return false;
        r.* = .{
            .cache = cache,
            .entry = entry,
            .generation = c.entry_generation,
            .now_ms = c.now_ms,
            .suite = @backingInt(c.suite.?),
            .failed = null,
            .have = 0,
            .pass = 0,
            .protocol_len = c.alpn_len,
            .parameters_len = null,
            .protocol = undefined,
            .parameters = undefined,
            .in = undefined,
        };
        @memcpy(r.protocol[0..c.alpn_len], c.alpn_buf[0..c.alpn_len]);
        const params = c.peerTransportParameters().?;
        if (params.len <= r.parameters.len) {
            @memcpy(r.parameters[0..params.len], params);
            r.parameters_len = @intCast(params.len);
        }
        const part = c.buffers.in[c.kept..][0..c.msg_len];
        if (part.len >= 4 and messageLen(part[0..4]) > r.in.len) {
            r.pass = @intCast(messageLen(part[0..4]) - part.len);
        } else {
            @memcpy(r.in[0..part.len], part);
            r.have = @intCast(part.len);
        }
        return true;
    }

    fn messageLen(head: *const [4]u8) usize {
        return 4 + @as(usize, mem.readInt(u24, head[1..4], .big));
    }

    /// Octets of the CRYPTO stream of 1-RTT packets, in order, each once, cut anywhere. Returns
    /// how many tickets went into the session cache. An error is final and comes again from every
    /// later call; `errorCode` is what the connection is closed with.
    pub fn feed(r: *TicketReader, data: []const u8) Error!u32 {
        if (r.failed) |e| return e;
        return r.read(data) catch |e| {
            r.failed = e;
            return e;
        };
    }

    fn read(r: *TicketReader, data: []const u8) Error!u32 {
        var rest = data;
        var kept: u32 = 0;
        while (rest.len != 0) {
            if (r.pass != 0) {
                const n = @min(r.pass, rest.len);
                r.pass -= @intCast(n);
                rest = rest[n..];
                continue;
            }
            if (r.have == 0) switch (@as(tls.HandshakeType, @fromBackingInt(rest[0]))) {
                .new_session_ticket => {},
                .certificate_request => return error.QuicPostHandshakeAuth,
                // KeyUpdate (RFC 9001 §6) is as unexpected as any other.
                else => return error.TlsUnexpectedMessage,
            };
            if (r.have < 4) {
                const n = @min(4 - r.have, rest.len);
                @memcpy(r.in[r.have..][0..n], rest[0..n]);
                r.have += @intCast(n);
                rest = rest[n..];
                if (r.have < 4) break;
            }
            const total = messageLen(r.in[0..4]);
            if (total > r.in.len) {
                r.pass = @intCast(total - 4);
                r.have = 0;
                continue;
            }
            const n = @min(total - r.have, rest.len);
            @memcpy(r.in[r.have..][0..n], rest[0..n]);
            r.have += @intCast(n);
            rest = rest[n..];
            if (r.have < total) break;
            r.have = 0;
            const stored = try takeTicket(r.in[4..total], .{
                .cache = r.cache,
                .entry = r.entry,
                .generation = r.generation,
                .now_ms = r.now_ms,
                .suite = r.suite,
                .protocol = r.protocol[0..r.protocol_len],
                .parameters = if (r.parameters_len) |len| r.parameters[0..len] else &parameters_too_long,
            });
            if (stored) kept += 1;
        }
        return kept;
    }

    /// As `QuicClient.setTime`: the wall clock now, for the tickets fed after this.
    pub fn setTime(r: *TicketReader, now: std.Io.Timestamp) void {
        r.now_ms = std.math.cast(i64, @divFloor(now.nanoseconds, std.time.ns_per_ms)) orelse return;
    }

    /// As `QuicClient.errorCode`; null without an error.
    pub fn errorCode(r: *const TicketReader) ?u64 {
        return codeOf(r.failed orelse return null);
    }
};

/// RFC 8446 §6.2: the alert for an error; what is this client's own trouble
/// (a callback's credential, a buffer) is `internal_error`.
fn alertOf(e: Error) tls.Alert.Description {
    return switch (e) {
        error.TlsUnexpectedMessage,
        error.QuicDataAfterKeyChange,
        error.QuicPostHandshakeAuth,
        => .unexpected_message,
        error.TlsIllegalParameter,
        error.TlsBadSignatureScheme,
        error.QuicTicketEarlyData,
        // A key share that is no point of its curve (RFC 8446 §4.2.8.2).
        error.TlsDecryptFailure,
        => .illegal_parameter,
        error.TlsDecodeError, error.TlsCertificateRequestTooLarge => .decode_error,
        error.TlsDecryptError => .decrypt_error,
        error.TlsMissingExtension => .missing_extension,
        error.TlsUnsupportedExtension => .unsupported_extension,
        error.TlsNoApplicationProtocol => .no_application_protocol,
        error.TlsProtocolVersion => .protocol_version,
        error.CertificateExpired, error.CertificateNotYetValid => .certificate_expired,
        error.EchRejected => @fromBackingInt(shared.ech_required_alert),
        error.TlsConnectionRejected,
        error.TlsCertificateNotVerified,
        error.UnsupportedCertificateVersion,
        error.CertificateTimeInvalid,
        error.CertificateHasUnrecognizedObjectId,
        error.CertificateHasInvalidBitString,
        error.CertificateFieldHasInvalidLength,
        error.CertificateFieldHasWrongDataType,
        error.CertificateHostMismatch,
        error.CertificateIssuerMismatch,
        error.CertificatePublicKeyInvalid,
        error.CertificateSignatureAlgorithmMismatch,
        error.CertificateSignatureAlgorithmUnsupported,
        error.CertificateSignatureInvalid,
        error.CertificateSignatureInvalidLength,
        error.CertificateSignatureNamedCurveUnsupported,
        error.CertificateSignatureUnsupportedBitCount,
        => .bad_certificate,
        else => .internal_error,
    };
}

const ext_status_request = @backingInt(tls.ExtensionType.status_request);
const ext_sct = @backingInt(tls.ExtensionType.signed_certificate_timestamp);

/// The error for an extension no rule above takes (RFC 8446 §4.2): one this
/// client knows is in the wrong message, any other answers nothing it sent.
fn misplaced(t: u16) Error {
    return if (hello.known(t)) error.TlsIllegalParameter else error.TlsUnsupportedExtension;
}

/// The extensions of a CertificateRequest, which is no answer: one this client
/// knows must belong there, others are ignored. The TCP client does not ask,
/// as Go's does not.
fn checkPlaces(exts: tls.Decoder, belong: []const u16) Error!void {
    var d = exts;
    while (!d.eof()) {
        try d.ensure(4);
        const t = d.decode(u16);
        _ = try d.sub(d.decode(u16));
        if (hello.known(t) and mem.findScalar(u16, belong, t) == null) return error.TlsIllegalParameter;
    }
}

/// An extension block walked once, none twice (RFC 8446 §4.2).
const Extensions = struct {
    d: tls.Decoder,
    seen: [8]u16 = undefined,
    seen_len: usize = 0,

    const none: Extensions = .{ .d = .fromTheirSlice(&.{}) };

    const Item = struct { type: u16, data: tls.Decoder };

    fn init(d: *tls.Decoder) Error!Extensions {
        try d.ensure(2);
        const n = d.decode(u16);
        return .{ .d = try d.sub(n) };
    }

    fn next(x: *Extensions) Error!?Item {
        if (x.d.eof()) return null;
        try x.d.ensure(4);
        const t = x.d.decode(u16);
        const n = x.d.decode(u16);
        if (mem.findScalar(u16, x.seen[0..x.seen_len], t) != null) return error.TlsIllegalParameter;
        // No message here has eight extensions a caller of `next` accepts:
        // the first it does not know ends the walk.
        if (x.seen_len == x.seen.len) return error.TlsUnsupportedExtension;
        x.seen[x.seen_len] = t;
        x.seen_len += 1;
        return .{ .type = t, .data = try x.d.sub(n) };
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

test "loadSession: the entry is judged again under the lock -- a ticket dated later, a lifetime over, a clock at its ends (review 2026-12-23)" {
    var storage: [1]session.ClientSession = undefined;
    var cache: session.SessionCache = .init(&storage, null);
    defer cache.deinit();
    var in: [min_input_len]u8 = undefined;
    var out: [hello.max_len]u8 = undefined;
    const entropy: [Client.Options.entropy_len]u8 = @splat(7);
    var c: QuicClient = undefined;
    const now: i64 = 1_000_000_000_000;
    const min = std.math.minInt(i64);
    const max = std.math.maxInt(i64);
    // What another connection does to the entry between the check and the
    // copy, without a new generation: a ticket of its own arrives.
    for ([_]struct { now: i64, checked: i64, loaded: i64, age: ?u32, lifetime_s: u32 = session.max_lifetime_s }{
        .{ .now = now, .checked = now - 5, .loaded = now - 5, .age = 5 },
        .{ .now = now, .checked = now - 5, .loaded = now, .age = 0 },
        .{ .now = now, .checked = now - 5, .loaded = now + 1, .age = null },
        .{ .now = now, .checked = now - 5, .loaded = max, .age = null },
        .{ .now = now, .checked = now - 5, .loaded = min, .age = null },
        .{ .now = now, .checked = now - 5, .loaded = now - 8 * 24 * 3600 * 1000, .age = null },
        .{ .now = min / 1_000_000, .checked = min / 1_000_000, .loaded = max, .age = null },
        // An entry filled by hand, older than 2^32 milliseconds.
        .{ .now = now, .checked = now - 5, .loaded = now - (1 << 32) - 9, .age = std.math.maxInt(u32), .lifetime_s = std.math.maxInt(u32) },
    }) |case| {
        errdefer std.debug.print("{any}\n", .{case});
        try c.prepare(&.{
            .host = .{ .explicit = "a.test" },
            .ca = .no_verification,
            .alpn_protocols = &.{"h3"},
            .transport_parameters = "",
            .session_cache = &cache,
            .realtime_now = .{ .nanoseconds = @as(i96, case.now) * std.time.ns_per_ms },
            .entropy = &entropy,
        }, .{ .in = &in, .out = &out });
        const e = cache.reserveKind(.quic, "a.test").?;
        e.usable = true;
        e.ticket_lifetime_s = case.lifetime_s;
        e.leaf_not_after_s = max;
        e.received_ms = case.checked;
        const generation = c.checkSession().?;
        e.received_ms = case.loaded;
        c.loadSession(generation, false);
        try std.testing.expectEqual(case.age, if (c.offer) |*o| o.age else null);
        // Another connection's session under the name: not the one checked.
        c.offer = null;
        e.received_ms = case.checked;
        _ = cache.reserveKind(.quic, "a.test").?;
        c.loadSession(generation, false);
        try std.testing.expect(c.offer == null);
    }
}
