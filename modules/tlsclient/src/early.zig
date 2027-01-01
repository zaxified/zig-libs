// SPDX-License-Identifier: MIT

//! zig-libs tlsclient: 0-RTT over TCP (RFC 8446 §2.3, §4.2.10), the client's
//! side: what one handshake keeps of its early data, and the records the data
//! and the EndOfEarlyData go out in. `Client.Options.early_data` is the
//! caller's end of it. (Over QUIC the early data travels in packets of
//! `quic`'s; `QuicClient` only hands out the secret.)

const std = @import("std");
const tls = std.crypto.tls;
const crypto = std.crypto;
const mem = std.mem;
const Writer = std.Io.Writer;
const tls13 = @import("tls13");
const tlsresume = @import("tlsresume");
const cipher = @import("cipher.zig");
const session = @import("session.zig");

const KS = tls13.keyschedule.tls13;

/// EndOfEarlyData (RFC 8446 §4.5): a handshake message without a body.
pub const end_of_early_data = [4]u8{ @backingInt(tls.HandshakeType.end_of_early_data), 0, 0, 0 };

/// The early data of one handshake.
pub const Early = struct {
    /// The suite of the session: early data is protected with it, and a
    /// server takes the data only when it chooses the same again.
    suite: tls.CipherSuite,
    /// The ticket's `max_early_data_size`.
    max_len: u32,
    /// The protocol of the session, as it stands in the offer.
    alpn_protocol: ?[]const u8,
    /// The server's word: null until it came.
    accepted: ?bool = null,
    secret: [64]u8 = @splat(0),
    seq: u64 = 0,

    /// What the session `e` allows, when this connection offers `protocols`;
    /// null: its ticket takes no early data, or its protocol is not on offer
    /// now, so that the server could only refuse the data.
    pub fn of(e: *const session.ClientSession, protocols: []const []const u8) ?Early {
        const suite: tls.CipherSuite = @fromBackingInt(e.suite13);
        if (e.max_early_data == 0 or !canProtect(suite)) return null;
        const protocol: ?[]const u8 = if (e.alpn_len == 0) none: {
            if (protocols.len != 0) return null;
            break :none null;
        } else for (protocols) |p| {
            if (mem.eql(u8, p, e.alpn())) break p;
        } else return null;
        return .{ .suite = suite, .max_len = e.max_early_data, .alpn_protocol = protocol };
    }

    /// The client early traffic secret (RFC 8446 §7.1), from the session's PSK
    /// and the whole ClientHello, its binder included.
    pub fn setSecret(y: *Early, psk: *const [64]u8, hello_msg: []const u8) void {
        switch (y.suite) {
            inline else => |tag| if (comptime isTls13(tag)) {
                const P = Protection(tag);
                const n = P.Hash.digest_length;
                var hash: [n]u8 = undefined;
                P.Hash.hash(hello_msg, &hash, .{});
                var early_secret: [n]u8 = undefined;
                defer crypto.secureZero(u8, &early_secret);
                tlsresume.psk.earlySecret(P.Hkdf, &early_secret, psk[0..n]);
                tlsresume.earlydata.clientEarlyTrafficSecret(P.Hkdf, y.secret[0..n], &early_secret, &hash);
            } else unreachable, // `of` takes no other
            _ => unreachable,
        }
    }

    /// `secret`'s octets in use.
    pub fn trafficSecret(y: *const Early) []const u8 {
        return y.secret[0..switch (y.suite) {
            .AES_256_GCM_SHA384 => 48,
            .AEGIS_256_SHA512 => 64,
            else => 32,
        }];
    }

    /// `data` into `output`, in as many records as it takes, under the early
    /// traffic key. Does not flush.
    pub fn write(y: *Early, output: *Writer, content_type: tls.ContentType, data: []const u8) Writer.Error!void {
        switch (y.suite) {
            inline else => |tag| if (comptime isTls13(tag)) {
                return y.writeWith(Protection(tag), output, content_type, data);
            } else unreachable,
            _ => unreachable,
        }
    }

    fn writeWith(y: *Early, comptime P: type, output: *Writer, content_type: tls.ContentType, data: []const u8) Writer.Error!void {
        var key: [P.AEAD.key_length]u8 = undefined;
        defer crypto.secureZero(u8, &key);
        var iv: [P.AEAD.nonce_length]u8 = undefined;
        defer crypto.secureZero(u8, &iv);
        KS.deriveTrafficKeyIv(P.Hkdf, P.AEAD.key_length, P.AEAD.nonce_length, &key, &iv, y.secret[0..P.Hash.digest_length]);
        var nonce: [P.AEAD.nonce_length]u8 = undefined;
        defer crypto.secureZero(u8, &nonce);
        var left = data;
        while (left.len != 0) {
            const chunk = left[0..@min(left.len, tls.max_ciphertext_inner_record_len - 1)];
            const inner_len = chunk.len + 1;
            const len = tls.record_header_len + inner_len + P.AEAD.tag_length;
            const rec = (try output.writableSliceGreedy(len))[0..len];
            rec[0] = @backingInt(tls.ContentType.application_data);
            mem.writeInt(u16, rec[1..3], @backingInt(tls.ProtocolVersion.tls_1_2), .big);
            mem.writeInt(u16, rec[3..5], @intCast(inner_len + P.AEAD.tag_length), .big);
            const inner = rec[tls.record_header_len..][0..inner_len];
            @memcpy(inner[0..chunk.len], chunk);
            inner[chunk.len] = @backingInt(content_type);
            // RFC 8446 §5.3: the sequence number, big-endian, over the IV's end.
            nonce = iv;
            var seq: [8]u8 = undefined;
            mem.writeInt(u64, &seq, y.seq, .big);
            for (nonce[nonce.len - 8 ..], seq) |*n, s| n.* ^= s;
            P.AEAD.encrypt(inner, rec[tls.record_header_len + inner_len ..][0..P.AEAD.tag_length], inner, rec[0..tls.record_header_len], nonce, key);
            output.advance(len);
            y.seq += 1;
            left = left[chunk.len..];
        }
    }

    /// The server's EncryptedExtensions, read for its answer: `answer` when
    /// they have the early_data extension. `resumed`: it took the PSK.
    pub fn settle(y: *Early, answer: bool, resumed: bool, suite: tls.CipherSuite, alpn_protocol: ?[]const u8) error{TlsIllegalParameter}!void {
        if (answer) {
            // Refused already: a HelloRetryRequest came (RFC 8446 §4.2.10).
            if (y.accepted != null) return error.TlsIllegalParameter;
            // Taken only as the ticket had it: the PSK, its suite, its protocol.
            if (!resumed or suite != y.suite) return error.TlsIllegalParameter;
            if (!mem.eql(u8, alpn_protocol orelse "", y.alpn_protocol orelse "")) return error.TlsIllegalParameter;
        }
        y.accepted = answer;
    }

    pub fn wipe(y: *Early) void {
        crypto.secureZero(u8, &y.secret);
    }
};

fn isTls13(comptime suite: tls.CipherSuite) bool {
    return @hasField(cipher.HandshakeCipher, @tagName(suite));
}

fn canProtect(suite: tls.CipherSuite) bool {
    return switch (suite) {
        inline else => |tag| comptime isTls13(tag),
        _ => false,
    };
}

fn Protection(comptime suite: tls.CipherSuite) type {
    return @FieldType(cipher.HandshakeCipher, @tagName(suite)).A;
}

/// Whether the extensions of an EncryptedExtensions message have early_data:
/// empty there (RFC 8446 §4.2.10), and once.
pub fn answered(exts: tls.Decoder) error{ TlsDecodeError, TlsIllegalParameter }!bool {
    var all = exts;
    var found = false;
    while (!all.eof()) {
        try all.ensure(4);
        const et = all.decode(tls.ExtensionType);
        const len = all.decode(u16);
        const ext = try all.sub(len);
        if (et != .early_data) continue;
        if (found) return error.TlsIllegalParameter;
        if (ext.rest().len != 0) return error.TlsDecodeError;
        found = true;
    }
    return found;
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

fn sessionFor(suite: tls.CipherSuite, max: u32, protocol: []const u8) session.ClientSession {
    var e: session.ClientSession = .{};
    _ = e.setEarly(@backingInt(suite), max, protocol);
    return e;
}

test "early data is for the protocol of the session only, and for a ticket that takes some" {
    const offer: []const []const u8 = &.{ "h2", "http/1.1" };
    const e = sessionFor(.AES_128_GCM_SHA256, 100, "http/1.1");
    const y = Early.of(&e, offer).?;
    try testing.expectEqualStrings("http/1.1", y.alpn_protocol.?);
    try testing.expectEqual(offer[1].ptr, y.alpn_protocol.?.ptr); // the offer's, not the entry's
    try testing.expectEqual(@as(u32, 100), y.max_len);
    try testing.expectEqual(tls.CipherSuite.AES_128_GCM_SHA256, y.suite);
    try testing.expectEqual(null, Early.of(&e, &.{"h2"}));
    try testing.expectEqual(null, Early.of(&e, &.{}));
    const silent = sessionFor(.AES_128_GCM_SHA256, 100, "");
    try testing.expectEqual(null, Early.of(&silent, &.{}).?.alpn_protocol);
    try testing.expectEqual(null, Early.of(&silent, offer));
    const none = sessionFor(.AES_128_GCM_SHA256, 0, "h2");
    try testing.expectEqual(null, Early.of(&none, offer));
    // An entry filled by hand with a suite of TLS 1.2, or with none.
    for ([_]tls.CipherSuite{ .ECDHE_RSA_WITH_AES_128_GCM_SHA256, @fromBackingInt(0) }) |suite| {
        const odd = sessionFor(suite, 100, "h2");
        try testing.expectEqual(null, Early.of(&odd, offer));
    }
}

test "setEarly: what the entry had from the ticket before does not stay" {
    var e: session.ClientSession = .{};
    try testing.expect(e.setQuic(1, 0xffff_ffff, "h3", "parameters"));
    try testing.expect(e.setEarly(2, 100, "h2"));
    try testing.expectEqual(null, e.transportParameters());
    try testing.expectEqual(@as(u32, 100), e.max_early_data);
    const long: [256]u8 = @splat('p');
    try testing.expect(!e.setEarly(3, 200, &long));
    try testing.expectEqual(@as(u32, 0), e.max_early_data);
    try testing.expectEqualStrings("", e.alpn());
    try testing.expect(e.setEarly(3, 200, long[0..255]));
    try testing.expectEqual(@as(u32, 200), e.max_early_data);
}

test "settle: taken only with the PSK, the suite and the protocol of the session, and not after a refusal" {
    const e = sessionFor(.AES_256_GCM_SHA384, 1, "h2");
    const fresh = Early.of(&e, &.{"h2"}).?;
    var y = fresh;
    try y.settle(true, true, .AES_256_GCM_SHA384, "h2");
    try testing.expectEqual(true, y.accepted);
    y = fresh;
    try y.settle(false, false, .AES_128_GCM_SHA256, null);
    try testing.expectEqual(false, y.accepted);
    try testing.expectError(error.TlsIllegalParameter, y.settle(true, true, .AES_256_GCM_SHA384, "h2"));
    y = fresh;
    try testing.expectError(error.TlsIllegalParameter, y.settle(true, false, .AES_256_GCM_SHA384, "h2"));
    try testing.expectError(error.TlsIllegalParameter, y.settle(true, true, .CHACHA20_POLY1305_SHA256, "h2"));
    try testing.expectError(error.TlsIllegalParameter, y.settle(true, true, .AES_256_GCM_SHA384, "http/1.1"));
    try testing.expectError(error.TlsIllegalParameter, y.settle(true, true, .AES_256_GCM_SHA384, null));
}

test "answered: the empty extension, once" {
    const d = struct {
        fn of(bytes: []const u8) tls.Decoder {
            return .fromTheirSlice(@constCast(bytes));
        }
    };
    try testing.expect(!try answered(d.of("")));
    try testing.expect(!try answered(d.of("\x00\x10\x00\x05\x00\x03\x02h2")));
    try testing.expect(try answered(d.of("\x00\x10\x00\x05\x00\x03\x02h2\x00\x2a\x00\x00")));
    try testing.expectError(error.TlsIllegalParameter, answered(d.of("\x00\x2a\x00\x00\x00\x2a\x00\x00")));
    try testing.expectError(error.TlsDecodeError, answered(d.of("\x00\x2a\x00\x01\x00")));
    try testing.expectError(error.TlsDecodeError, answered(d.of("\x00\x2a\x00")));
}

// RFC 8448 §4 ("Resumed 0-RTT Handshake"): the PSK, the ClientHello's hash and
// the early-data record of the trace. `tlsresume.earlydata` pins the key and IV
// of the same trace; here the whole record is the RFC's.
test "write: the early-data record of RFC 8448 section 4, and the sequence number of the next" {
    var y: Early = .{ .suite = .AES_128_GCM_SHA256, .max_len = 1024, .alpn_protocol = null };
    _ = try std.fmt.hexToBytes(y.secret[0..32], "3fbbe6a60deb66c30a32795aba0eff7eaa10105586e7be5c09678d63b6caab62");
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try y.write(&w, .application_data, "ABCDEF");
    var want: [28]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, "1703030017ab1df420e75c457a7cc5d2844f76d5aee4b4edbf049be0");
    try testing.expectEqualSlices(u8, &want, w.buffered());
    try testing.expectEqual(@as(u64, 1), y.seq);
    // The trace's EndOfEarlyData is the next record under the same key.
    w.end = 0;
    try y.write(&w, .handshake, &end_of_early_data);
    var eoed: [26]u8 = undefined;
    _ = try std.fmt.hexToBytes(&eoed, "1703030015aca6fc944841298df99593725f9bf9754429b12f09");
    try testing.expectEqualSlices(u8, &eoed, w.buffered());
}

test "write: data over one record goes out in several, each full but the last" {
    var y: Early = .{ .suite = .CHACHA20_POLY1305_SHA256, .max_len = 1 << 20, .alpn_protocol = null, .secret = @splat(7) };
    const full = tls.max_ciphertext_inner_record_len - 1;
    const data = try testing.allocator.alloc(u8, full + 1);
    defer testing.allocator.free(data);
    @memset(data, 'x');
    var out: Writer.Allocating = .init(testing.allocator);
    defer out.deinit();
    try y.write(&out.writer, .application_data, data);
    try testing.expectEqual(@as(u64, 2), y.seq);
    const wire = out.written();
    try testing.expectEqual(@as(u16, full + 1 + 16), mem.readInt(u16, wire[3..5], .big));
    const second = wire[5 + full + 1 + 16 ..];
    try testing.expectEqual(@as(u16, 1 + 1 + 16), mem.readInt(u16, second[3..5], .big));
    try testing.expectEqual(@as(usize, 5 + 18), second.len);
    try y.write(&out.writer, .application_data, "");
    try testing.expectEqual(@as(u64, 2), y.seq);
}
