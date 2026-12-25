// SPDX-License-Identifier: MIT

//! zig-libs tlsclient: the ClientHello, built at run time.
//!
//! std builds its ClientHello at comptime from one fixed shape. The options
//! this module grew (version bounds, group preferences, the second hello of
//! a HelloRetryRequest, OCSP/SCT requests, extended master secret, a PSK for
//! resumption) each change that shape, so the message is written here from
//! `Params` instead.
//!
//! Extension order: std's first -- supported_versions, signature_algorithms,
//! supported_groups, psk_key_exchange_modes, key_share, server_name -- then
//! the additions, and pre_shared_key last (RFC 8446 §4.2.11 requires it). With
//! std's groups and shares and every addition off, the bytes are std's (a
//! test compares them).

const std = @import("std");
const tls = std.crypto.tls;
const mem = std.mem;

/// Extension and message code points std's `tls` enums lack.
pub const ext_extended_master_secret: u16 = 23; // RFC 7627
pub const ext_renegotiation_info: u16 = 0xff01; // RFC 5746
pub const hs_certificate_status: u8 = 22; // RFC 6066 §8
pub const ext_session_ticket: u16 = 35; // RFC 5077
pub const ext_quic_transport_parameters: u16 = 57; // RFC 9001 §8.2

/// The longest ClientHello this module writes (handshake message, without
/// the record header): every share at once is ~1.6 KiB, a ticket identity
/// and a cookie are capped below.
pub const max_len = 8 * 1024;
/// The longest session ticket offered back (RFC 8446 allows 2^16 - 1; real
/// tickets are a few hundred bytes).
pub const max_ticket_len = 2048;
/// The longest HelloRetryRequest cookie echoed.
pub const max_cookie_len = 2048;

/// ML-DSA (FIPS 204) in TLS 1.3, draft-ietf-tls-mldsa: pure ML-DSA, empty
/// context, TLS 1.3 only. std's `SignatureScheme` has no names for them.
pub const mldsa44: tls.SignatureScheme = @fromBackingInt(0x0904);
pub const mldsa65: tls.SignatureScheme = @fromBackingInt(0x0905);
pub const mldsa87: tls.SignatureScheme = @fromBackingInt(0x0906);

/// Whether `s` is one of the three ML-DSA schemes.
pub fn isMlDsa(s: tls.SignatureScheme) bool {
    return s == mldsa44 or s == mldsa65 or s == mldsa87;
}

/// The default signature_algorithms list (`Options.signature_algorithms`),
/// also every scheme the client verifies. std's list, in std's order, plus
/// ecdsa_secp521r1_sha512 and without rsa_pkcs1_sha1 (zig-libs tlsclient,
/// 2026-10-26, Go's handshake list: the P-521 server keys Go's client
/// verifies -- std's list lacked it, so a P-521-only TLS 1.3 server had no
/// scheme to sign with; SHA-1 handshake signatures are refused, RFC 9155),
/// with ML-DSA-65, -87 and -44 in front (2026-12-03), OpenSSL 3.5's default
/// order: a server holding an ML-DSA certificate next to a classical one
/// picks the post-quantum one.
pub const signature_algorithms = [_]tls.SignatureScheme{
    mldsa65,
    mldsa87,
    mldsa44,
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .ecdsa_secp521r1_sha512,
    .rsa_pkcs1_sha256,
    .rsa_pkcs1_sha384,
    .rsa_pkcs1_sha512,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
    .rsa_pss_pss_sha256,
    .rsa_pss_pss_sha384,
    .rsa_pss_pss_sha512,
    .ed25519,
};

/// One key_share entry.
pub const Share = struct {
    group: tls.NamedGroup,
    key: []const u8,
};

/// A resumption PSK offer: one identity (a ticket) and its binder's length
/// (the PRF hash length). The binder bytes are left zero; see `write`.
pub const Psk = struct {
    identity: []const u8,
    obfuscated_ticket_age: u32,
    binder_len: u8,
};

/// Whether this client sends or reads extension `t` in any message.
pub fn known(t: u16) bool {
    return switch (t) {
        @backingInt(tls.ExtensionType.server_name),
        @backingInt(tls.ExtensionType.status_request),
        @backingInt(tls.ExtensionType.supported_groups),
        @backingInt(tls.ExtensionType.signature_algorithms),
        @backingInt(tls.ExtensionType.application_layer_protocol_negotiation),
        @backingInt(tls.ExtensionType.signed_certificate_timestamp),
        @backingInt(tls.ExtensionType.pre_shared_key),
        @backingInt(tls.ExtensionType.early_data),
        @backingInt(tls.ExtensionType.supported_versions),
        @backingInt(tls.ExtensionType.cookie),
        @backingInt(tls.ExtensionType.psk_key_exchange_modes),
        @backingInt(tls.ExtensionType.certificate_authorities),
        @backingInt(tls.ExtensionType.key_share),
        ext_quic_transport_parameters,
        @import("ech.zig").ext_encrypted_client_hello,
        => true,
        else => false,
    };
}

pub const Params = struct {
    random: *const [32]u8,
    /// legacy_session_id, at most 32 octets: 32 random ones over TCP (the
    /// middlebox compatibility mode, RFC 8446 §D.4), none over QUIC
    /// (RFC 9001 §8.4).
    session_id: []const u8,
    /// The cipher_suites vector as std writes it (u16 length + suites).
    cipher_suites: []const u8,
    /// SNI host name; empty: no server_name extension.
    host: []const u8,
    /// The versions offered, newest first (supported_versions).
    versions: []const tls.ProtocolVersion,
    groups: []const tls.NamedGroup,
    shares: []const Share,
    /// The signature_algorithms extension's list, most preferred first.
    signature_algorithms: []const tls.SignatureScheme = &signature_algorithms,
    /// A prebuilt ALPN extension (type, length, list), or "".
    alpn_ext: []const u8 = "",
    status_request: bool = false,
    signed_certificate_timestamp: bool = false,
    extended_master_secret: bool = false,
    renegotiation_info: bool = false,
    /// TLS 1.2 session tickets (RFC 5077 §3.2): null, no extension; set, a
    /// SessionTicket extension carrying these bytes (empty: "I support
    /// tickets", as Go sends when it has none cached).
    session_ticket: ?[]const u8 = null,
    /// A HelloRetryRequest's cookie to echo (RFC 8446 §4.2.2), or "".
    cookie: []const u8 = "",
    /// QUIC: the client's transport parameters (RFC 9001 §8.2), the
    /// `quic_transport_parameters` extension's data; null: no extension.
    quic_transport_parameters: ?[]const u8 = null,
    /// The empty early_data extension (RFC 8446 §4.2.10): 0-RTT data under
    /// `psk` follows.
    early_data: bool = false,
    /// A prebuilt encrypted_client_hello extension (type, length, data;
    /// RFC 9849 §5), or "".
    ech_ext: []const u8 = "",
    psk: ?Psk = null,
};

pub const Error = error{NoSpaceLeft};

/// Write the ClientHello handshake message (type, u24 length, body) into
/// `buf`. With `p.psk`, the message ends with the PSK binders list, whose
/// one binder is zero-filled: the caller hashes everything before
/// `binders_len` bytes from the end (RFC 8446 §4.2.11.2, the truncated
/// ClientHello) and writes the binder into the last `binder_len` bytes.
pub fn write(buf: []u8, p: Params) Error![]u8 {
    var w: W = .{ .buf = buf };
    try w.byte(@backingInt(tls.HandshakeType.client_hello));
    const msg_len = try w.hole(3);
    try w.int(u16, @backingInt(tls.ProtocolVersion.tls_1_2)); // legacy_version
    try w.bytes(p.random);
    if (p.session_id.len > 32) return error.NoSpaceLeft; // opaque legacy_session_id<0..32>
    try w.byte(@intCast(p.session_id.len));
    try w.bytes(p.session_id);
    try w.bytes(p.cipher_suites);
    try w.bytes(&.{ 1, 0 }); // compression methods: null
    const exts_len = try w.hole(2);

    {
        const e = try w.ext(@backingInt(tls.ExtensionType.supported_versions));
        try w.byte(@intCast(2 * p.versions.len));
        for (p.versions) |v| try w.int(u16, @backingInt(v));
        w.close(e);
    }
    {
        const e = try w.ext(@backingInt(tls.ExtensionType.signature_algorithms));
        try w.int(u16, @intCast(2 * p.signature_algorithms.len));
        for (p.signature_algorithms) |s| try w.int(u16, @backingInt(s));
        w.close(e);
    }
    {
        const e = try w.ext(@backingInt(tls.ExtensionType.supported_groups));
        try w.int(u16, @intCast(2 * p.groups.len));
        for (p.groups) |g| try w.int(u16, @backingInt(g));
        w.close(e);
    }
    {
        const e = try w.ext(@backingInt(tls.ExtensionType.psk_key_exchange_modes));
        try w.bytes(&.{ 1, @backingInt(tls.PskKeyExchangeMode.psk_dhe_ke) });
        w.close(e);
    }
    // key_share is TLS 1.3's (RFC 8446 §4.2.8): absent from a TLS 1.2-only
    // hello, an empty list when 1.3 is offered without shares.
    if (mem.findScalar(tls.ProtocolVersion, p.versions, .tls_1_3) != null) {
        const e = try w.ext(@backingInt(tls.ExtensionType.key_share));
        const list = try w.hole(2);
        for (p.shares) |s| {
            try w.int(u16, @backingInt(s.group));
            try w.int(u16, @intCast(s.key.len));
            try w.bytes(s.key);
        }
        w.fill(list, 2);
        w.close(e);
    }
    if (p.host.len != 0) {
        const e = try w.ext(@backingInt(tls.ExtensionType.server_name));
        try w.int(u16, @intCast(1 + 2 + p.host.len)); // server_name_list
        try w.byte(0); // host_name
        try w.int(u16, @intCast(p.host.len));
        try w.bytes(p.host);
        w.close(e);
    }
    try w.bytes(p.alpn_ext);
    if (p.status_request) {
        // CertificateStatusRequest: ocsp(1), no responder ids, no extensions.
        const e = try w.ext(@backingInt(tls.ExtensionType.status_request));
        try w.bytes(&.{ 1, 0, 0, 0, 0 });
        w.close(e);
    }
    if (p.signed_certificate_timestamp) w.close(try w.ext(@backingInt(tls.ExtensionType.signed_certificate_timestamp)));
    if (p.extended_master_secret) w.close(try w.ext(ext_extended_master_secret));
    if (p.renegotiation_info) {
        const e = try w.ext(ext_renegotiation_info);
        try w.byte(0); // empty renegotiated_connection: initial handshake
        w.close(e);
    }
    if (p.session_ticket) |t| {
        const e = try w.ext(ext_session_ticket);
        try w.bytes(t);
        w.close(e);
    }
    if (p.cookie.len != 0) {
        const e = try w.ext(@backingInt(tls.ExtensionType.cookie));
        try w.int(u16, @intCast(p.cookie.len));
        try w.bytes(p.cookie);
        w.close(e);
    }
    if (p.quic_transport_parameters) |tp| {
        const e = try w.ext(ext_quic_transport_parameters);
        if (tp.len > std.math.maxInt(u16)) return error.NoSpaceLeft;
        try w.bytes(tp);
        w.close(e);
    }
    if (p.early_data) w.close(try w.ext(@backingInt(tls.ExtensionType.early_data)));
    try w.bytes(p.ech_ext);
    if (p.psk) |psk| {
        const e = try w.ext(@backingInt(tls.ExtensionType.pre_shared_key));
        try w.int(u16, @intCast(2 + psk.identity.len + 4)); // identities
        try w.int(u16, @intCast(psk.identity.len));
        try w.bytes(psk.identity);
        try w.int(u32, psk.obfuscated_ticket_age);
        try w.int(u16, @as(u16, psk.binder_len) + 1); // binders
        try w.byte(psk.binder_len);
        try w.zeroes(psk.binder_len);
        w.close(e);
    }

    w.fill(exts_len, 2);
    w.fill(msg_len, 3);
    return buf[0..w.n];
}

/// Bytes the PSK binders list takes at the end of a hello written with `psk`.
pub fn bindersLen(psk: Psk) usize {
    return 2 + 1 + @as(usize, psk.binder_len);
}

const W = struct {
    buf: []u8,
    n: usize = 0,

    fn need(w: *W, k: usize) Error!void {
        if (w.buf.len - w.n < k) return error.NoSpaceLeft;
    }
    fn byte(w: *W, b: u8) Error!void {
        try w.need(1);
        w.buf[w.n] = b;
        w.n += 1;
    }
    fn bytes(w: *W, b: []const u8) Error!void {
        try w.need(b.len);
        @memcpy(w.buf[w.n..][0..b.len], b);
        w.n += b.len;
    }
    fn zeroes(w: *W, k: usize) Error!void {
        try w.need(k);
        @memset(w.buf[w.n..][0..k], 0);
        w.n += k;
    }
    fn int(w: *W, comptime T: type, v: T) Error!void {
        try w.need(@sizeOf(T));
        mem.writeInt(T, w.buf[w.n..][0..@sizeOf(T)], v, .big);
        w.n += @sizeOf(T);
    }
    /// Reserve a `k`-byte length field; returns its offset.
    fn hole(w: *W, k: usize) Error!usize {
        try w.need(k);
        const at = w.n;
        w.n += k;
        return at;
    }
    /// Fill the `k`-byte length field at `at` with the bytes written since.
    fn fill(w: *W, at: usize, k: usize) void {
        const len = w.n - at - k;
        switch (k) {
            2 => mem.writeInt(u16, w.buf[at..][0..2], @intCast(len), .big),
            3 => mem.writeInt(u24, w.buf[at..][0..3], @intCast(len), .big),
            else => unreachable,
        }
    }
    /// Start an extension: type, then a length hole.
    fn ext(w: *W, t: u16) Error!usize {
        try w.int(u16, t);
        return w.hole(2);
    }
    fn close(w: *W, at: usize) void {
        w.fill(at, 2);
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "hello: lengths are consistent, PSK binders last and zero-filled" {
    var buf: [max_len]u8 = undefined;
    const r: [32]u8 = @splat(1);
    const sid: [32]u8 = @splat(2);
    const key: [32]u8 = @splat(3);
    const psk: Psk = .{ .identity = "ticket", .obfuscated_ticket_age = 7, .binder_len = 32 };
    const m = try write(&buf, .{
        .random = &r,
        .session_id = &sid,
        .cipher_suites = &.{ 0, 2, 0x13, 0x01 },
        .host = "example.test",
        .versions = &.{.tls_1_3},
        .groups = &.{.x25519},
        .shares = &.{.{ .group = .x25519, .key = &key }},
        .status_request = true,
        .signed_certificate_timestamp = true,
        .extended_master_secret = true,
        .renegotiation_info = true,
        .cookie = "c00k1e",
        .psk = psk,
    });
    try testing.expectEqual(@as(u8, 1), m[0]);
    try testing.expectEqual(m.len - 4, mem.readInt(u24, m[1..4], .big));
    // Walk the extensions: every length lands exactly, pre_shared_key last.
    var i: usize = 4 + 2 + 32 + 1 + 32 + 4 + 2;
    const exts_end = i + 2 + mem.readInt(u16, m[i..][0..2], .big);
    try testing.expectEqual(m.len, exts_end);
    i += 2;
    var last: u16 = 0;
    var count: usize = 0;
    while (i < exts_end) {
        last = mem.readInt(u16, m[i..][0..2], .big);
        i += 4 + mem.readInt(u16, m[i + 2 ..][0..2], .big);
        count += 1;
    }
    try testing.expectEqual(exts_end, i);
    try testing.expectEqual(@as(u16, @backingInt(tls.ExtensionType.pre_shared_key)), last);
    try testing.expectEqual(@as(usize, 12), count);
    try testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0))), m[m.len - 32 ..]);
    try testing.expectEqual(@as(usize, 35), bindersLen(psk));
    try testing.expectEqual(@as(u8, 32), m[m.len - 33]);
}

test "hello: a buffer too small is NoSpaceLeft, never a partial write past it" {
    var buf: [64]u8 = undefined;
    const r: [32]u8 = @splat(1);
    try testing.expectError(error.NoSpaceLeft, write(&buf, .{
        .random = &r,
        .session_id = &r,
        .cipher_suites = &.{ 0, 2, 0x13, 0x01 },
        .host = "",
        .versions = &.{.tls_1_3},
        .groups = &.{.x25519},
        .shares = &.{},
    }));
}

test "hello: the SessionTicket extension (RFC 5077): absent, empty, or carrying the ticket" {
    var buf: [max_len]u8 = undefined;
    const r: [32]u8 = @splat(1);
    const base: Params = .{
        .random = &r,
        .session_id = &r,
        .cipher_suites = &.{ 0, 2, 0xc0, 0x2f },
        .host = "",
        .versions = &.{.tls_1_2},
        .groups = &.{.x25519},
        .shares = &.{},
    };
    const none = try write(&buf, base);
    const none_len = none.len;
    try testing.expect(findExt(none, ext_session_ticket) == null);
    var p = base;
    p.session_ticket = "";
    const empty = try write(&buf, p);
    try testing.expectEqual(none_len + 4, empty.len);
    try testing.expectEqual(@as(usize, 0), findExt(empty, ext_session_ticket).?.len);
    p.session_ticket = "TICKET";
    const full = try write(&buf, p);
    try testing.expectEqualStrings("TICKET", findExt(full, ext_session_ticket).?);
    try testing.expectEqual(full.len - 4, mem.readInt(u24, full[1..4], .big));
}

test "hello: the largest hello this client can send (5 shares, longest host and ALPN, a maximal cookie, a 2048-byte ticket or PSK identity) fits max_len" {
    var buf: [max_len]u8 = undefined;
    const r: [32]u8 = @splat(1);
    const k1216: [1216]u8 = @splat(1);
    const k32: [32]u8 = @splat(1);
    const k65: [65]u8 = @splat(1);
    const k97: [97]u8 = @splat(1);
    const k133: [133]u8 = @splat(1);
    const host: [255]u8 = @splat('h');
    const alpn: [4 + 2 + 512]u8 = @splat(0);
    var suites: [24]u8 = @splat(0);
    suites[1] = 22;
    const cookie: [max_cookie_len]u8 = @splat('c');
    const ticket: [max_ticket_len]u8 = @splat('t');
    var p: Params = .{
        .random = &r,
        .session_id = &r,
        .cipher_suites = &suites,
        .host = &host,
        .versions = &.{ .tls_1_3, .tls_1_2 },
        .groups = &.{ .x25519_ml_kem768, .x25519, .secp256r1, .secp384r1, .secp521r1 },
        .shares = &.{
            .{ .group = .x25519_ml_kem768, .key = &k1216 },
            .{ .group = .x25519, .key = &k32 },
            .{ .group = .secp256r1, .key = &k65 },
            .{ .group = .secp384r1, .key = &k97 },
            .{ .group = .secp521r1, .key = &k133 },
        },
        .alpn_ext = &alpn,
        .status_request = true,
        .signed_certificate_timestamp = true,
        .extended_master_secret = true,
        .renegotiation_info = true,
        .cookie = &cookie,
    };
    // A cached TLS 1.2 ticket (no PSK then: an entry is one kind) ...
    p.session_ticket = &ticket;
    const a = try write(&buf, p);
    try testing.expect(a.len <= max_len);
    // ... or a TLS 1.3 PSK identity with the empty ticket extension.
    p.session_ticket = "";
    p.psk = .{ .identity = &ticket, .obfuscated_ticket_age = 1, .binder_len = 64 };
    const b = try write(&buf, p);
    try testing.expect(b.len <= max_len);
    // Both at once cannot happen, and would not fit: an error, never a panic.
    p.session_ticket = &ticket;
    try testing.expectError(error.NoSpaceLeft, write(buf[0 .. max_len - 300], p));
}

/// The body of extension `t` in the ClientHello `m`, or null.
fn findExt(m: []const u8, t: u16) ?[]const u8 {
    var i: usize = 4 + 2 + 32 + 1 + 32;
    i += 2 + mem.readInt(u16, m[i..][0..2], .big); // cipher suites
    i += 2; // compression
    const end = i + 2 + mem.readInt(u16, m[i..][0..2], .big);
    i += 2;
    while (i < end) {
        const len = mem.readInt(u16, m[i + 2 ..][0..2], .big);
        if (mem.readInt(u16, m[i..][0..2], .big) == t) return m[i + 4 ..][0..len];
        i += 4 + len;
    }
    return null;
}

test "hello: a buffer of exactly the message's size suffices, one byte less is NoSpaceLeft" {
    var big: [max_len]u8 = undefined;
    const r: [32]u8 = @splat(1);
    const p: Params = .{
        .random = &r,
        .session_id = &r,
        .cipher_suites = &.{ 0, 2, 0xc0, 0x2f },
        .host = "",
        .versions = &.{.tls_1_2},
        .groups = &.{.x25519},
        .shares = &.{},
        .session_ticket = "TICKET",
    };
    const n = (try write(&big, p)).len;
    var exact: [max_len]u8 = undefined;
    try testing.expectEqual(n, (try write(exact[0..n], p)).len);
    try testing.expectError(error.NoSpaceLeft, write(exact[0 .. n - 1], p));
}

test "hello: a QUIC ClientHello has an empty session id, its transport parameters and early_data, the PSK last" {
    var buf: [max_len]u8 = undefined;
    const r: [32]u8 = @splat(1);
    var p: Params = .{
        .random = &r,
        .session_id = "",
        .cipher_suites = &.{ 0, 2, 0x13, 0x01 },
        .host = "",
        .versions = &.{.tls_1_3},
        .groups = &.{.x25519},
        .shares = &.{},
    };
    const plain = try write(&buf, p);
    try testing.expectEqual(@as(u8, 0), plain[4 + 2 + 32]);
    try testing.expectEqualSlices(u8, &.{ 0, 2, 0x13, 0x01 }, plain[4 + 2 + 32 + 1 ..][0..4]);
    const plain_len = plain.len;
    p.quic_transport_parameters = "params";
    p.early_data = true;
    p.psk = .{ .identity = "t", .obfuscated_ticket_age = 0, .binder_len = 32 };
    const m = try write(&buf, p);
    const psk_len = 4 + 2 + 2 + 1 + 4 + 2 + 1 + 32;
    try testing.expectEqual(plain_len + 4 + 6 + 4 + psk_len, m.len);
    const tail = m[plain_len..];
    try testing.expectEqualSlices(u8, "\x00\x39\x00\x06params\x00\x2a\x00\x00\x00\x29", tail[0..16]);
    try testing.expectEqual(m.len - 4, mem.readInt(u24, m[1..4], .big));
    // Parameters may be empty: the extension is still sent.
    p.quic_transport_parameters = "";
    try testing.expectEqual(m.len - 6, (try write(&buf, p)).len);
}

test "hello: a session id over 32 octets is refused, exactly 32 is written" {
    var buf: [max_len]u8 = undefined;
    const r: [33]u8 = @splat(1);
    var p: Params = .{ .random = r[0..32], .session_id = &r, .cipher_suites = &.{ 0, 2, 0x13, 0x01 }, .host = "", .versions = &.{.tls_1_3}, .groups = &.{.x25519}, .shares = &.{} };
    try testing.expectError(error.NoSpaceLeft, write(&buf, p));
    p.session_id = r[0..32];
    try testing.expectEqual(@as(u8, 32), (try write(&buf, p))[4 + 2 + 32]);
}

test "hello: transport parameters over the extension's 16-bit length are refused in any buffer" {
    var buf: [100_000]u8 = undefined;
    const r: [32]u8 = @splat(1);
    const tp: [65536]u8 = @splat(2);
    const p: Params = .{ .random = &r, .session_id = "", .cipher_suites = &.{ 0, 2, 0x13, 0x01 }, .host = "", .versions = &.{.tls_1_3}, .groups = &.{.x25519}, .shares = &.{}, .quic_transport_parameters = &tp };
    try testing.expectError(error.NoSpaceLeft, write(&buf, p));
}
