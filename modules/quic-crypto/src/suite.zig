// SPDX-License-Identifier: MIT

//! quic-crypto.suite — the cipher suite as a RUN-TIME value. `Protection` is
//! generic over the AEAD, but a connection learns its suite from the TLS
//! handshake: `Suite` names the three suites, `PacketKey` is the packet
//! protection of one direction in one key epoch (a union over
//! `Protection(Aead).Keyed`, so the per-packet path costs one switch more),
//! and `Keys` puts the header-protection key of the same traffic secret beside
//! it. Same bytes and same errors as the generic functions.
//!
//! **One traffic secret, one `Keys`.** Each direction of each encryption level
//! has its own. A key update (RFC 9001 §6) replaces `packet` only, by
//! `PacketKey.initNext`; the header key stays (§6.1). Which epochs are kept and
//! for how long, packet numbers, and the counting against the limits below are
//! the transport's.
//!
//! **Limits (RFC 9001 §6.6)** are data of the suite: `confidentialityLimit`
//! and `integrityLimit`. Nothing here counts packets.

const std = @import("std");
const aesgcm = @import("aesgcm");
const chachapoly = @import("chachapoly");
const burn = @import("burn.zig");
const sha2 = @import("sha2");
const headerprot = @import("headerprot.zig");
const keyschedule = @import("keyschedule.zig");
const protection = @import("protection.zig");
const version = @import("version.zig");

const HeaderKey = headerprot.HeaderKey;
const ProtectionError = protection.ProtectionError;
const Version = version.Version;
// std's HKDF and HMAC over the sibling `sha2`: the same octets, its block functions.
const HkdfSha256 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.Hmac(sha2.Sha256));
const HkdfSha384 = std.crypto.kdf.hkdf.Hkdf(std.crypto.auth.hmac.Hmac(sha2.Sha384));

pub const SuiteError = error{
    /// The traffic secret is not as long as the hash of the suite.
    InvalidSecretLength,
};

/// The TLS 1.3 cipher suites this module protects packets with; the value is
/// the TLS code point. TLS_AES_128_CCM_SHA256, which RFC 9001 §5.3 also
/// allows, is not implemented; TLS_AES_128_CCM_8_SHA256 is forbidden there.
pub const Suite = enum(u16) {
    /// Also the suite of every Initial packet (RFC 9001 §5.2).
    aes_128_gcm_sha256 = 0x1301,
    aes_256_gcm_sha384 = 0x1302,
    chacha20_poly1305_sha256 = 0x1303,

    /// The suite of a TLS cipher suite code point; null for one that is not
    /// supported here.
    pub fn fromTls(code_point: u16) ?Suite {
        return switch (code_point) {
            0x1301 => .aes_128_gcm_sha256,
            0x1302 => .aes_256_gcm_sha384,
            0x1303 => .chacha20_poly1305_sha256,
            else => null,
        };
    }

    /// The length of a traffic secret (the output of the suite's hash).
    pub fn secretLength(self: Suite) usize {
        return switch (self) {
            .aes_128_gcm_sha256, .chacha20_poly1305_sha256 => 32,
            .aes_256_gcm_sha384 => 48,
        };
    }

    /// The octets `PacketKey.seal` adds to a payload: 16 for every suite.
    pub const tag_length = 16;

    /// How many packets may be protected with ONE key (RFC 9001 §6.6): AES-GCM
    /// 2^23; null for ChaCha20-Poly1305, whose limit is above the 2^62 packets
    /// that can exist. This is the value for packets of any size up to 2^16
    /// octets; an endpoint that never sends more than 2^11 may use 2^28
    /// (Appendix B.1.1).
    ///
    /// The CALLER counts, for each key: it must update the key before it sends
    /// more, or stop using the connection.
    pub fn confidentialityLimit(self: Suite) ?u64 {
        return switch (self) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => 1 << 23,
            .chacha20_poly1305_sha256 => null,
        };
    }

    /// How many received packets may fail authentication in one CONNECTION,
    /// all its keys together (RFC 9001 §6.6): AES-GCM 2^52, ChaCha20-Poly1305
    /// 2^36.
    ///
    /// The CALLER counts every `error.DecryptionFailed`, for the life of the
    /// connection and across key updates; above the limit it must close with
    /// AEAD_LIMIT_REACHED.
    pub fn integrityLimit(self: Suite) u64 {
        return switch (self) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => 1 << 52,
            .chacha20_poly1305_sha256 => 1 << 36,
        };
    }

    fn Aead(comptime self: Suite) type {
        return switch (self) {
            .aes_128_gcm_sha256 => aesgcm.Aes128Gcm,
            .aes_256_gcm_sha384 => aesgcm.Aes256Gcm,
            .chacha20_poly1305_sha256 => chachapoly.ChaCha20Poly1305,
        };
    }

    fn Hkdf(comptime self: Suite) type {
        return switch (self) {
            .aes_128_gcm_sha256, .chacha20_poly1305_sha256 => HkdfSha256,
            .aes_256_gcm_sha384 => HkdfSha384,
        };
    }
};

/// Packet protection (RFC 9001 §5.3) of one direction in one key epoch, for a
/// suite chosen at run time. The active tag is the suite.
///
/// It holds the expanded key, a secret: init it in place, never copy it, and
/// `wipe` it when the epoch ends. After init it is read only, so threads may
/// share it.
pub const PacketKey = union(Suite) {
    aes_128_gcm_sha256: protection.Protection(aesgcm.Aes128Gcm).Keyed,
    aes_256_gcm_sha384: protection.Protection(aesgcm.Aes256Gcm).Keyed,
    chacha20_poly1305_sha256: protection.Protection(chachapoly.ChaCha20Poly1305).Keyed,

    /// `out` ← the packet protection of the epoch AFTER `secret` (RFC 9001
    /// §6.1), and `secret` ← the traffic secret of that epoch, in place: the
    /// old secret is gone, a second call gives the epoch after. The header key
    /// does not change. `secret` must be `suite.secretLength()` octets, else
    /// `error.InvalidSecretLength` with `out` and `secret` as they were.
    pub fn initNext(out: *PacketKey, suite: Suite, ver: Version, secret: []u8) SuiteError!void {
        if (secret.len != suite.secretLength()) return error.InvalidSecretLength;
        switch (suite) {
            inline else => |s| burn.run(burn.kdf_burn, void, nextBody, .{ s, out, ver, secret[0..comptime s.secretLength()] }),
        }
    }

    fn nextBody(comptime s: Suite, out: *PacketKey, ver: Version, secret: *[s.secretLength()]u8) void {
        const key_length = s.Aead().key_length;
        var ku: keyschedule.KeyUpdate(s.Hkdf(), key_length) = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&ku));
        keyschedule.advanceKeysFor(ver, s.Hkdf(), key_length, &ku, secret);
        secret.* = ku.next_secret;
        setBody(s, out, &ku.key, &ku.iv);
    }

    fn setBody(comptime s: Suite, out: *PacketKey, key: *const [s.Aead().key_length]u8, iv: *const [12]u8) void {
        out.* = @unionInit(PacketKey, @tagName(s), undefined);
        protection.Protection(s.Aead()).Keyed.initInto(&@field(out, @tagName(s)), key, iv.*);
    }

    /// `Protection.seal` with this key: `payload.len + Suite.tag_length` octets
    /// into `out`, the count returned. The rules for `packet_number` are the
    /// same: never two payloads under one key with one number, at most 2^62 - 1.
    pub fn seal(self: *const PacketKey, packet_number: u64, header: []const u8, payload: []const u8, out: []u8) ProtectionError!usize {
        return switch (self.*) {
            inline else => |*k| k.seal(packet_number, header, payload, out),
        };
    }

    /// `Protection.open` with this key: `ciphertext.len - Suite.tag_length`
    /// octets into `out`, the count returned. Count each
    /// `error.DecryptionFailed` against `Suite.integrityLimit`.
    pub fn open(self: *const PacketKey, packet_number: u64, header: []const u8, ciphertext: []const u8, out: []u8) ProtectionError!usize {
        return switch (self.*) {
            inline else => |*k| k.open(packet_number, header, ciphertext, out),
        };
    }

    /// Zero every octet, unused ones of the union included. Not usable
    /// afterwards.
    pub fn wipe(self: *PacketKey) void {
        std.crypto.secureZero(u8, std.mem.asBytes(self));
    }
};

/// What one traffic secret gives (RFC 9001 §5.1): the packet protection of its
/// first key epoch and the header-protection key of all its epochs.
///
/// After a key update the current `packet` is wiped and made anew with
/// `packet.initNext`; a receiver that keeps the previous or the next epoch as
/// well (§6.3, §6.5) holds further `PacketKey`s beside this one.
pub const Keys = struct {
    packet: PacketKey,
    header: HeaderKey,

    /// `out` ← the keys of `secret`: an Initial secret (always
    /// `.aes_128_gcm_sha256`) or a traffic secret of the TLS handshake. It must
    /// be `suite.secretLength()` octets, else `error.InvalidSecretLength` with
    /// `out` as it was. The secret stays the caller's: `PacketKey.initNext`
    /// needs it later, and the caller wipes it.
    pub fn initInto(out: *Keys, suite: Suite, ver: Version, secret: []const u8) SuiteError!void {
        if (secret.len != suite.secretLength()) return error.InvalidSecretLength;
        switch (suite) {
            inline else => |s| burn.run(burn.kdf_burn, void, initBody, .{ s, out, ver, secret[0..comptime s.secretLength()] }),
        }
    }

    fn initBody(comptime s: Suite, out: *Keys, ver: Version, secret: *const [s.secretLength()]u8) void {
        const key_length = s.Aead().key_length;
        var k: keyschedule.PacketKeys(key_length) = undefined;
        defer std.crypto.secureZero(u8, std.mem.asBytes(&k));
        keyschedule.derivePacketKeysFor(ver, s.Hkdf(), key_length, &k, secret);
        PacketKey.setBody(s, &out.packet, &k.key, &k.iv);
        switch (s) {
            .aes_128_gcm_sha256, .aes_256_gcm_sha384 => out.header.initAes(&k.hp) catch unreachable, // 16 or 32 octets, by type
            .chacha20_poly1305_sha256 => out.header.initChaCha20(&k.hp) catch unreachable, // 32 octets, by type
        }
    }

    /// Zero both keys. Not usable afterwards.
    pub fn wipe(self: *Keys) void {
        self.packet.wipe();
        self.header.wipe();
    }
};

// ── tests ────────────────────────────────────────────────────────────────
//
// RFC 9001 Appendix A through `Keys` (RFC 9369's is in rfc9369_vectors.zig):
// from the connection ID or the traffic secret to the octets on the wire and
// back, with nothing but this file's API. The RFCs have no AES-256-GCM /
// SHA-384 vector; that suite is pinned to values computed with Python's
// `hmac` and `cryptography` (OpenSSL).

const testing = std.testing;
const initial = @import("initial.zig");

fn hexTo(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, s) catch unreachable;
    return out;
}

/// Seals `payload` behind `header` (whose last `pn_len` octets are the packet
/// number) and applies header protection: the packet as sent.
fn protectPacket(packet: *const PacketKey, hp: *const HeaderKey, form: headerprot.HeaderForm, pn: u64, pn_len: usize, header: []const u8, payload: []const u8, out: []u8) ![]u8 {
    @memcpy(out[0..header.len], header);
    const n = header.len + try packet.seal(pn, header, payload, out[header.len..]);
    const pn_offset = header.len - pn_len;
    try headerprot.apply(out[0..n], form, pn_offset, pn_len, hp.mask(out[pn_offset + 4 ..][0..16]));
    return out[0..n];
}

/// The way back: `wire` is unmasked in place, the payload lands in `out`.
fn unprotectPacket(packet: *const PacketKey, hp: *const HeaderKey, form: headerprot.HeaderForm, pn: u64, pn_offset: usize, wire: []u8, out: []u8) ![]u8 {
    const r = try headerprot.remove(wire, form, pn_offset, hp.mask(wire[pn_offset + 4 ..][0..16]));
    const hl = pn_offset + r.pn_len;
    return out[0..try packet.open(pn, wire[0..hl], wire[hl..], out)];
}

const rfc_dcid = hexTo(8, "8394c8f03e515708");

test "Keys: RFC 9001 A.2 client Initial, all 1200 octets both ways" {
    var s: initial.InitialSecrets = undefined;
    initial.deriveInitialSecrets(&s, &rfc_dcid);
    var k: Keys = undefined;
    try k.initInto(.aes_128_gcm_sha256, .v1, &s.client_initial_secret);
    defer k.wipe();
    const header = hexTo(22, "c300000001088394c8f03e5157080000449e00000002");
    const crypto_frame = hexTo(245, "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e86804fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578616d706c652e636f6dff01000100000a00080006001d0017001800100007000504616c706e000500050100000000003300260024001d00209370b2c9caa47fbabaf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b0003020304000d0010000e0403050306030203080408050806002d00020101001c00024001003900320408ffffffffffffffff05048000ffff07048000ffff0801100104800075300901100f088394c8f03e51570806048000ffff");
    var payload: [1162]u8 = @splat(0);
    @memcpy(payload[0..crypto_frame.len], &crypto_frame);
    var buf: [1200]u8 = undefined;
    const wire = try protectPacket(&k.packet, &k.header, .long, 2, 4, &header, &payload, &buf);
    try testing.expectEqual(@as(usize, 1200), wire.len);
    try testing.expectEqualSlices(u8, &hexTo(38, "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11d242b123dc9b"), wire[0..38]);
    // The RFC prints the whole packet; this is the SHA-256 of those octets.
    var digest: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(wire, &digest, .{});
    try testing.expectEqualSlices(u8, &hexTo(32, "73fa0210cb4a5a17dc10b9dc98e5cc359ba1c20fe7c0e93a9e1dcb473c37e097"), &digest);
    var back: [1162]u8 = undefined;
    try testing.expectEqualSlices(u8, &payload, try unprotectPacket(&k.packet, &k.header, .long, 2, 18, wire, &back));
    try testing.expectEqualSlices(u8, &header, wire[0..22]);
}

test "Keys: RFC 9001 A.3 server Initial both ways" {
    var s: initial.InitialSecrets = undefined;
    initial.deriveInitialSecrets(&s, &rfc_dcid);
    var k: Keys = undefined;
    try k.initInto(.aes_128_gcm_sha256, .v1, &s.server_initial_secret);
    defer k.wipe();
    const payload = hexTo(99, "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf73988cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c940d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00020304");
    const expected = hexTo(135, "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc42158407dd074ee");
    var buf: [135]u8 = undefined;
    const wire = try protectPacket(&k.packet, &k.header, .long, 1, 2, &hexTo(20, "c1000000010008f067a5502a4262b50040750001"), &payload, &buf);
    try testing.expectEqualSlices(u8, &expected, wire);
    var back: [99]u8 = undefined;
    try testing.expectEqualSlices(u8, &payload, try unprotectPacket(&k.packet, &k.header, .long, 1, 18, wire, &back));
}

test "Keys: RFC 9001 A.5 ChaCha20-Poly1305 short header packet and its key update" {
    var secret = hexTo(32, "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b");
    var k: Keys = undefined;
    try k.initInto(.chacha20_poly1305_sha256, .v1, &secret);
    defer k.wipe();
    var buf: [21]u8 = undefined;
    const wire = try protectPacket(&k.packet, &k.header, .short, 654360564, 3, &hexTo(4, "4200bff4"), &.{0x01}, &buf);
    try testing.expectEqualSlices(u8, &hexTo(21, "4cfe4189655e5cd55c41f69080575d7999c25a5bfb"), wire);
    var back: [1]u8 = undefined;
    try testing.expectEqualSlices(u8, &.{0x01}, try unprotectPacket(&k.packet, &k.header, .short, 654360564, 1, wire, &back));
    // The RFC's "quic ku" secret, left where the old one was.
    try k.packet.initNext(.chacha20_poly1305_sha256, .v1, &secret);
    try testing.expectEqualSlices(u8, &hexTo(32, "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9"), &secret);
}

/// Two epochs of an AES-256-GCM / SHA-384 connection. Computed with Python:
/// HKDF-Expand-Label over `hmac`/SHA-384, `cryptography`'s AESGCM and AES-ECB.
/// Secret, then per version and epoch the packet (short header, 8-octet
/// connection ID, packet number 0x1234 + epoch in 2 octets, the key phase bit
/// set in epoch 1) and the secret of the epoch after.
const aes256_secret = "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3dae1e8eff6fd040b121920272e353c434a";
const aes256_rows = [_]struct { ver: Version, packet: [2]*const [110]u8, next: [2]*const [96]u8 }{
    .{ .ver = .v1, .packet = .{
        "4c8394c8f03e51570894b0e043072f7575cb2b1f108273eccc69385676c3cc8e7156ae63bbc1001e0ec74559632724e729f8b78a23f615",
        "518394c8f03e515708c61d42e2c97b3373b8315ec48ed71150e6838ccc71924c02ff7bf0381251dd0dd359f9416e29db1b185184487cca",
    }, .next = .{
        "7a648e481e30b80c3f4f07ce089bf456c2e8b1e9dbdc3d1b7db11a612c337e119319f3e64faa6726956154cf748e9d8b",
        "fbe2e33a126dcbf06b3fca986b2ad2b0335065ac4a3392fdf50a1d7a010cdbf40ccf7318847aa42d37542748a6af48c8",
    } },
    .{ .ver = .v2, .packet = .{
        "5d8394c8f03e515708135f39e90b2a1b926c33e7f71b4ee91801cd35544a2db4aa086e8f8bd05cc86a6b713929ab45561d00fa97c0e109",
        "5a8394c8f03e515708a8b71dc51940dd0af2ba4f9d840d110f2693b7ce5474d9f87c1772f31d6111fcd5dda6e2627eea2fbc396aa52d20",
    }, .next = .{
        "76a0c1a6d59b4ef706a565f601e16befd88f07888da3bd49a6fd6b79a2bd6be015a3a65724d5b995fc1618937e72b962",
        "41fce2b90236ae55de6c0610d1b4f292982a8135a6a92e76b2bfeec267686812ee6924852c8f1ae15c3bafb3b3c370d6",
    } },
};

test "Keys: AES-256-GCM / SHA-384, two epochs, both versions (values from OpenSSL)" {
    const payload = "HTTP/3 over a run-time suite";
    for (aes256_rows) |row| {
        var secret = hexTo(48, aes256_secret);
        var k: Keys = undefined;
        try k.initInto(.aes_256_gcm_sha384, row.ver, &secret);
        defer k.wipe();
        for (row.packet, row.next, 0..) |packet_hex, next_hex, epoch| {
            // The header key is the same in both epochs (RFC 9001 §6.1).
            var header = hexTo(11, "418394c8f03e5157081234");
            header[0] |= @intCast(epoch << 2);
            header[10] += @intCast(epoch);
            const pn = 0x1234 + epoch;
            var buf: [55]u8 = undefined;
            const wire = try protectPacket(&k.packet, &k.header, .short, pn, 2, &header, payload, &buf);
            try testing.expectEqualSlices(u8, &hexTo(55, packet_hex), wire);
            var back: [payload.len]u8 = undefined;
            try testing.expectEqualStrings(payload, try unprotectPacket(&k.packet, &k.header, .short, pn, 9, wire, &back));
            k.packet.wipe();
            try k.packet.initNext(.aes_256_gcm_sha384, row.ver, &secret);
            try testing.expectEqualSlices(u8, &hexTo(48, next_hex), &secret);
        }
    }
}

test "Suite: TLS code points, secret lengths, the limits of RFC 9001 section 6.6" {
    try testing.expectEqual(Suite.aes_128_gcm_sha256, Suite.fromTls(0x1301).?);
    try testing.expectEqual(Suite.aes_256_gcm_sha384, Suite.fromTls(0x1302).?);
    try testing.expectEqual(Suite.chacha20_poly1305_sha256, Suite.fromTls(0x1303).?);
    // CCM (not implemented), CCM_8 (not allowed over QUIC), a TLS 1.2 suite, 0.
    for ([_]u16{ 0x1304, 0x1305, 0xc02f, 0 }) |c| try testing.expectEqual(@as(?Suite, null), Suite.fromTls(c));
    for (std.enums.values(Suite)) |s| try testing.expectEqual(s, Suite.fromTls(@backingInt(s)).?);

    try testing.expectEqual(@as(usize, 32), Suite.aes_128_gcm_sha256.secretLength());
    try testing.expectEqual(@as(usize, 48), Suite.aes_256_gcm_sha384.secretLength());
    try testing.expectEqual(@as(usize, 32), Suite.chacha20_poly1305_sha256.secretLength());

    try testing.expectEqual(@as(?u64, 8_388_608), Suite.aes_128_gcm_sha256.confidentialityLimit());
    try testing.expectEqual(@as(?u64, 8_388_608), Suite.aes_256_gcm_sha384.confidentialityLimit());
    try testing.expectEqual(@as(?u64, null), Suite.chacha20_poly1305_sha256.confidentialityLimit());
    try testing.expectEqual(@as(u64, 4_503_599_627_370_496), Suite.aes_128_gcm_sha256.integrityLimit());
    try testing.expectEqual(@as(u64, 4_503_599_627_370_496), Suite.aes_256_gcm_sha384.integrityLimit());
    try testing.expectEqual(@as(u64, 68_719_476_736), Suite.chacha20_poly1305_sha256.integrityLimit());
}

test "Keys, PacketKey: a secret of the wrong length is an error and changes nothing" {
    var secret: [64]u8 = undefined;
    for (&secret, 0..) |*b, i| b.* = @truncate(i * 3 + 1);
    const before = secret;
    var k: Keys = undefined;
    const raw = std.mem.asBytes(&k);
    @memset(raw, 0xa5);
    for (std.enums.values(Suite)) |s| {
        for ([_]usize{ 0, 16, 31, 32, 33, 47, 48, 49, 64 }) |n| {
            if (n == s.secretLength()) continue;
            try testing.expectError(error.InvalidSecretLength, k.initInto(s, .v1, secret[0..n]));
            try testing.expectError(error.InvalidSecretLength, k.packet.initNext(s, .v1, secret[0..n]));
        }
    }
    try testing.expect(std.mem.allEqual(u8, raw, 0xa5));
    try testing.expectEqualSlices(u8, &before, &secret);
}

test "Keys: the active tags are the suite's, the errors those of Protection, wipe leaves zeros" {
    const secret: [48]u8 = @splat(0x42);
    for (std.enums.values(Suite)) |s| {
        var k: Keys = undefined;
        try k.initInto(s, .v1, secret[0..s.secretLength()]);
        try testing.expectEqual(s, std.meta.activeTag(k.packet));
        try testing.expectEqual(switch (s) {
            .aes_128_gcm_sha256 => std.meta.Tag(HeaderKey).aes128,
            .aes_256_gcm_sha384 => .aes256,
            .chacha20_poly1305_sha256 => .chacha20,
        }, std.meta.activeTag(k.header));
        var out: [32]u8 = undefined;
        try testing.expectEqual(@as(usize, 4 + Suite.tag_length), try k.packet.seal(1, "h", "data", &out));
        var back: [4]u8 = undefined;
        try testing.expectError(error.BufferTooShort, k.packet.seal(1, "h", "data", out[0..19]));
        try testing.expectError(error.PacketTooShort, k.packet.open(1, "h", out[0..15], &back));
        try testing.expectError(error.BufferTooShort, k.packet.open(1, "h", out[0..20], back[0..3]));
        try testing.expectError(error.DecryptionFailed, k.packet.open(2, "h", out[0..20], &back));
        try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&k.packet), 0));
        try testing.expect(!std.mem.allEqual(u8, std.mem.asBytes(&k.header), 0));
        k.wipe();
        // Field by field: the padding between the fields is not `wipe`'s.
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&k.packet), 0));
        try testing.expect(std.mem.allEqual(u8, std.mem.asBytes(&k.header), 0));
    }
}
