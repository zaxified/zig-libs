// SPDX-License-Identifier: MIT
//! Noise HFS (hybrid forward secrecy, `noise_hfs` rev 1): the `hfs` modifier's
//! token placement, the libp2p interop vectors, a round trip over every
//! interactive catalog pattern, and the refusals.
//!
//! The vectors are those of the libp2p PQ Noise working draft
//! (`Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256`, libp2p/specs PR 727), generated
//! by js-libp2p-noise over @noble/post-quantum (`vectors/pqc-test-vectors.json`
//! of github.com/paschal533/pq-noise-artifacts, fetched 2026-12-09; the
//! draft reports Rust and Python matching them). Every key there is a byte
//! fill of a per-vector base `b`: X25519 secrets `b+1` (initiator static),
//! `b+2` (responder static), `b+3`/`b+4` (ephemerals), the ML-KEM-768 key
//! generation seed `d || z` = 64 x `b+5`, the encapsulation randomness `m`
//! = 32 x `b+6`; prologue and payloads are empty. Only those bases and the
//! expected outputs are kept here: SHA-256 of messages A (1216 bytes) and B
//! (1200), message C (64) whole, the handshake hash and both transport keys.

const std = @import("std");
const mlkem = @import("mlkem");
const chachapoly = @import("chachapoly");
const patterns = @import("patterns.zig");
const state = @import("state.zig");
const Token = @import("token.zig").Token;

const testing = std.testing;
const X25519 = std.crypto.dh.X25519;
const Sha256 = std.crypto.hash.sha2.Sha256;

const Hfs768 = state.HybridSuite(X25519, mlkem.MLKem768, chachapoly.ChaCha20Poly1305, Sha256);
const Hfs512 = state.HybridSuite(X25519, mlkem.MLKem512, chachapoly.ChaCha20Poly1305, Sha256);
const Hfs1024 = state.HybridSuite(X25519, mlkem.MLKem1024, chachapoly.ChaCha20Poly1305, Sha256);
const Classic = state.Suite(X25519, chachapoly.ChaCha20Poly1305, Sha256);

/// A `std.Random` that fills every request with one byte value.
const Fill = struct {
    byte: u8,
    fn fill(p: *anyopaque, buf: []u8) void {
        const self: *Fill = @ptrCast(@alignCast(p));
        @memset(buf, self.byte);
    }
    fn random(self: *Fill) std.Random {
        return .{ .ptr = self, .fillFn = fill };
    }
};

const Vector = struct { base: u8, msg_a: []const u8, msg_b: []const u8, msg_c: []const u8, hash: []const u8, cs1: []const u8, cs2: []const u8 };
const libp2p_vectors = [_]Vector{
    .{ .base = 0x10, .msg_a = "ad5d202b325c97c40dd134e76b786f6556dbae2c2555b86f2eac9b4db4f68099", .msg_b = "4b2864713a1b13c3b6cb553e0409318a037561964f154974a9690dbb6b658a7b", .msg_c = "ecee945a65a96f34fdaf116d3c70727852b0a25eb350bf72bb088f21cb374ba50c973fdc4ea63d2065ac9ff9fb347f0700dcf7ec3bb3a3c01f84290c6d8931aa", .hash = "b5a3c9854777aa5dad0a633c769bcc6662713f20f14e0371e4bfd253e1869eef", .cs1 = "0a825d67cbf14170dcccf6f5c54d50f46a9a23541122654f5bec41ef0a5657e5", .cs2 = "f8546817671a440fd8df45b26fd6b45ebbf39e4207455ca12bc6d56ac0b35ebc" },
    .{ .base = 0x20, .msg_a = "dab6c93ba7aea372a10956cf5b3a5e3eae17a4dcac6e52a8ae91a02a186c80fe", .msg_b = "d3f9bbf5ef0070afe9e584fbe890586818a4820bf4ac5d0fe2faa809bf8a6461", .msg_c = "ddacbb789c886b769fb3db311cfe929ed25301dc766b5a8ca04583fc8cd0d5bc54cc56deb3d300e63e3534b46f54540ce41cea986171a331ab145e78ae88a207", .hash = "50e755712c5868f17eff3cb04fce684b6401fc59fa491f16c18af1f8d69fdf5d", .cs1 = "aa143be94bcfb2ebb59fd99e0f1c71cae2d4754ca3fe0e7b898e0a7ddda5ea6c", .cs2 = "fb1f9bc96bdba7cd9c437a573944abafbfcda24bc474a9495d23645db7db393d" },
    .{ .base = 0x30, .msg_a = "474beb758657829a9f9c8523b61167acfd0e058f915ea1183fc046cbe05a4e92", .msg_b = "d092f77b1134337174711f2ee36da4965398c1dd998e383d45ccf764f05106b1", .msg_c = "18a1136e9091913127f71ffcdba858fdb0cb1efaf2645b01a39f809f50ec2ef2319dea8c7f6b27976cd11d2f6cc460d1216fbc2920a22888996d32fba80bc9a0", .hash = "1c7ed2de225611fde19364a9185cba5b3a57253af0ae6200f289527b6c4484db", .cs1 = "42922fb7bab1dde089f464e9bc525f99f272447f0e9a7948bcd8ba929d5cc4da", .cs2 = "3cacd98adce72d5fe65927e8df29d394c76c566b7619f696a038d0ad833b64cd" },
    .{ .base = 0x40, .msg_a = "b55cc0432b1fa428c0e3bacb2a2671123d573c6f722679651fba44e1f5280255", .msg_b = "ff0f64920979b00ad8d68ba84f221bf9812a16d423d0ffb8a12f866d574f57d4", .msg_c = "d3c0eab4a7092c4535043ab9bdd72348d4ec104bc46f5aee873148851bb3c56784efa96639e0cf4689fcee771dd5f4fa2ab49f0450e68661bf2512295cec66f6", .hash = "770351da42cebf58ba52b9a49d7c991dd870c42130fe2e41ef499f8547237c26", .cs1 = "4dc6ea657c1179d9cd83adfa2ad004e5b808682d531b72ee6b1548c4c584eb19", .cs2 = "2097e5211c3d8e0edaa9be75542691cb5681276ba2ef0995a9e85b7e23fff4bc" },
    .{ .base = 0x50, .msg_a = "80f6319101f45b14f421c3f1308ddcfa805768f9ea19d5dc2ebc699d1d9c0ae6", .msg_b = "a39a3daaa0b3e169ff5d57a1f7c1d44e7f24960a21805ea6c7f26f5d029e40d0", .msg_c = "0167a61322a57abf26861150071f9b88bf44ad17520285b8be35c495d9ee6f56bbd0b2c0f6f9a83b532a0b6a18849ba5a2394fa5419c75062f2e8542bc436865", .hash = "1a4caf599d82b7de6605d8f20745e05067fa4f0d6ee755bc1382775b6e3890e4", .cs1 = "79552abe46606dbbd83160a07c7be1ef18416c0d232139d49e123ef421ebd2ac", .cs2 = "f87b71e7a2c37470959b6a4baa762c82458fa011446ea1ed50047ca8de58e883" },
};

fn hex(comptime n: usize, s: []const u8) ![n]u8 {
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, s);
    return out;
}

fn sha256(b: []const u8) [32]u8 {
    var d: [32]u8 = undefined;
    Sha256.hash(b, &d, .{});
    return d;
}

test "libp2p Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256 vectors: every message, the handshake hash and both transport keys" {
    var st: patterns.Storage = .{};
    const name = try patterns.parseProtocolName(&st, "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256");
    try testing.expect(Hfs768.matches(name));
    for (libp2p_vectors) |v| {
        const b = v.base;
        const si = X25519.KeyPair.generateDeterministic(@splat(b + 1));
        const sr = X25519.KeyPair.generateDeterministic(@splat(b + 2));
        const ei = X25519.KeyPair.generateDeterministic(@splat(b + 3));
        const er = X25519.KeyPair.generateDeterministic(@splat(b + 4));
        const e1 = mlkem.MLKem768.KeyPair.generateDeterministic(@splat(b + 5));

        var ini: Hfs768.HandshakeState = undefined;
        var res: Hfs768.HandshakeState = undefined;
        try ini.init(name.pattern, true, "", &.{ .s = &si, .e = &ei, .e1 = &e1 });
        try res.init(name.pattern, false, "", &.{ .s = &sr, .e = &er });
        var no_draw = Fill{ .byte = 0 };
        var encap = Fill{ .byte = b + 6 };

        var buf: [2048]u8 = undefined;
        var pl: [64]u8 = undefined;
        var ti: [2]Hfs768.CipherState = undefined;
        var tr: [2]Hfs768.CipherState = undefined;

        const a = try ini.writeMessage(no_draw.random(), "", &buf, &ti);
        try testing.expectEqual(@as(usize, 1216), a.len);
        try testing.expectEqual(try hex(32, v.msg_a), sha256(buf[0..a.len]));
        _ = try res.readMessage(buf[0..a.len], &pl, &tr);

        const m_b = try res.writeMessage(encap.random(), "", &buf, &tr);
        try testing.expectEqual(@as(usize, 1200), m_b.len);
        try testing.expectEqual(try hex(32, v.msg_b), sha256(buf[0..m_b.len]));
        _ = try ini.readMessage(buf[0..m_b.len], &pl, &ti);

        const c = try ini.writeMessage(no_draw.random(), "", &buf, &ti);
        try testing.expect(c.complete);
        try testing.expectEqualSlices(u8, &try hex(64, v.msg_c), buf[0..c.len]);
        const rc = try res.readMessage(buf[0..c.len], &pl, &tr);
        try testing.expect(rc.complete);

        const h = try hex(32, v.hash);
        try testing.expectEqual(h, ini.symmetric_state.getHandshakeHash());
        try testing.expectEqual(h, res.symmetric_state.getHandshakeHash());
        try testing.expectEqual(try hex(32, v.cs1), ti[0].k);
        try testing.expectEqual(try hex(32, v.cs2), ti[1].k);
        try testing.expectEqual(ti[0].k, tr[0].k);
        try testing.expectEqual(ti[1].k, tr[1].k);
    }
}

test "hfs placement: the rule of HFS §5 (e1 after the first DH of the first e message, else after e; ekem1 after the first ee)" {
    const P = patterns;
    const cases = .{
        .{ P.NN, &[_][]const Token{ &.{ .e, .e1 }, &.{ .e, .ee, .ekem1 } } },
        .{ P.NK, &[_][]const Token{ &.{ .e, .es, .e1 }, &.{ .e, .ee, .ekem1 } } },
        .{ P.XX, &[_][]const Token{ &.{ .e, .e1 }, &.{ .e, .ee, .ekem1, .s, .es }, &.{ .s, .se } } },
        .{ P.XK, &[_][]const Token{ &.{ .e, .es, .e1 }, &.{ .e, .ee, .ekem1 }, &.{ .s, .se } } },
        .{ P.KX, &[_][]const Token{ &.{ .e, .e1 }, &.{ .e, .ee, .ekem1, .se, .s, .es } } },
        .{ P.IK, &[_][]const Token{ &.{ .e, .es, .e1, .s, .ss }, &.{ .e, .ee, .ekem1, .se } } },
        .{ P.IX, &[_][]const Token{ &.{ .e, .e1, .s }, &.{ .e, .ee, .ekem1, .se, .s, .es } } },
        // The rule, not HFS's table rows (which write `e, e1, es, ss` for
        // KK and drop `ee` from IN); snow follows the rule too.
        .{ P.KK, &[_][]const Token{ &.{ .e, .es, .e1, .ss }, &.{ .e, .ee, .ekem1, .se } } },
        .{ P.IN, &[_][]const Token{ &.{ .e, .e1, .s }, &.{ .e, .ee, .ekem1, .se } } },
        // Deferred: the ee may sit in a later message than the first e.
        .{ P.NK1, &[_][]const Token{ &.{ .e, .e1 }, &.{ .e, .ee, .ekem1, .es } } },
    };
    inline for (cases) |c| {
        const p = patterns.withHfs(c[0]);
        try testing.expectEqualStrings(c[0].name ++ "hfs", p.name);
        try testing.expectEqual(c[1].len, p.message_patterns.len);
        for (c[1], p.message_patterns) |want, got| try testing.expectEqualSlices(Token, want, got);
        var st: patterns.Storage = .{};
        const q = try st.parse(c[0].name ++ "hfs");
        for (c[1], q.message_patterns) |want, got| try testing.expectEqualSlices(Token, want, got);
    }
}

test "hfs with psk: either order gives the same tokens, the name stays as written; refusals" {
    var st: patterns.Storage = .{};
    const a = try st.parse("XXhfs+psk3");
    try testing.expectEqualStrings("XXhfs+psk3", a.name);
    try testing.expectEqualSlices(Token, &.{ .e, .e1 }, a.message_patterns[0]);
    try testing.expectEqualSlices(Token, &.{ .s, .se, .psk }, a.message_patterns[2]);
    var st2: patterns.Storage = .{};
    const b = try st2.parse("XXpsk3+hfs");
    try testing.expectEqualStrings("XXpsk3+hfs", b.name);
    for (a.message_patterns, b.message_patterns) |x, y| try testing.expectEqualSlices(Token, x, y);
    // psk0 opens the first message; e1 still follows e.
    const c = try st.parse("NNhfs+psk0");
    try testing.expectEqualSlices(Token, &.{ .psk, .e, .e1 }, c.message_patterns[0]);
    // The comptime builders join with '+'.
    try testing.expectEqualStrings("XXhfs+psk3", patterns.withPsk(patterns.withHfs(patterns.XX), &.{3}).name);
    try testing.expectEqualStrings("XXpsk3+hfs", patterns.withHfs(patterns.withPsk(patterns.XX, &.{3})).name);
    // The longest name a Storage holds.
    try testing.expectEqual(@as(usize, 4), (try st.parse("X1X1hfs+psk0+psk1+psk2+psk3+psk4")).message_patterns.len);

    for ([_][]const u8{ "Nhfs", "Khfs", "Xhfs", "XXhfs+hfs" }) |n|
        try testing.expectError(error.InvalidModifier, st.parse(n));
    try testing.expectError(error.InvalidModifier, st.applyHfs(a));
    try testing.expectError(error.UnsupportedModifier, st.parse("XXhfsx"));
    try testing.expectError(error.UnsupportedModifier, st.parse("XXhfshfs"));
}

test "suite names: the DH section carries the KEM (HFS §5); a classical suite does not match an hfs name" {
    try testing.expectEqualStrings("_25519+MLKEM768_ChaChaPoly_SHA256", Hfs768.name_suffix);
    try testing.expectEqualStrings("_25519+MLKEM512_ChaChaPoly_SHA256", Hfs512.name_suffix);
    try testing.expectEqualStrings("_25519+MLKEM1024_ChaChaPoly_SHA256", Hfs1024.name_suffix);
    try testing.expectEqualStrings("_25519_ChaChaPoly_SHA256", Classic.name_suffix);
    try testing.expectEqual(@as(usize, 1184), Hfs768.KEMPUBLEN);
    try testing.expectEqual(@as(usize, 1088), Hfs768.KEMCTLEN);
    var st: patterns.Storage = .{};
    const n = try patterns.parseProtocolName(&st, "Noise_XXhfs_25519+MLKEM768_ChaChaPoly_SHA256");
    try testing.expect(!Classic.matches(n));
    try testing.expect(!Hfs512.matches(n));
}

fn roundTrip(comptime S: type, pattern: patterns.HandshakePattern, io: std.Io) !void {
    try roundTripPsk(S, pattern, io, &.{}, false);
}

/// The round trip of `pattern`; `tight` first learns each message's length
/// from a COPY of the state, then demands that one byte less is
/// `BufferTooSmall` (state untouched) and the exact length completes the
/// message, which the peer must read (length and no-change are judged by the
/// peer's decryption, not by the module's own length function).
fn roundTripPsk(comptime S: type, pattern: patterns.HandshakePattern, io: std.Io, psks: []const [32]u8, tight: bool) !void {
    const random = std.Random.IoSource{ .io = io };
    const r = random.interface();
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    const ini_has_s = for (pattern.message_patterns, 0..) |mp, m| {
        if (m % 2 == 0 and std.mem.findScalar(Token, mp, .s) != null) break true;
    } else pattern.pre_message_initiator.len != 0;
    const res_has_s = for (pattern.message_patterns, 0..) |mp, m| {
        if (m % 2 == 1 and std.mem.findScalar(Token, mp, .s) != null) break true;
    } else pattern.pre_message_responder.len != 0;
    var ini: S.HandshakeState = undefined;
    var res: S.HandshakeState = undefined;
    try ini.init(pattern, true, "prologue", &.{
        .s = if (ini_has_s) &si else null,
        .rs = if (pattern.pre_message_responder.len != 0) sr.public_key else null,
        .psks = psks,
    });
    try res.init(pattern, false, "prologue", &.{
        .s = if (res_has_s) &sr else null,
        .rs = if (pattern.pre_message_initiator.len != 0) si.public_key else null,
        .psks = psks,
    });
    var buf: [4096]u8 = undefined;
    var pl: [16]u8 = undefined;
    var ti: [2]S.CipherState = undefined;
    var tr: [2]S.CipherState = undefined;
    var m: usize = 0;
    while (true) : (m += 1) {
        const w, const rd, const tw, const trd = if (m % 2 == 0) .{ &ini, &res, &ti, &tr } else .{ &res, &ini, &tr, &ti };
        var out: S.HandshakeState.Step = undefined;
        if (tight) {
            var probe = w.*;
            var scratch: [2]S.CipherState = undefined;
            const want = (try probe.writeMessage(r, "payload", &buf, &scratch)).len;
            try testing.expectError(error.BufferTooSmall, w.writeMessage(r, "payload", buf[0 .. want - 1], tw));
            out = try w.writeMessage(r, "payload", buf[0..want], tw);
            try testing.expectEqual(want, out.len);
        } else out = try w.writeMessage(r, "payload", &buf, tw);
        const in = try rd.readMessage(buf[0..out.len], &pl, trd);
        try testing.expectEqualStrings("payload", pl[0..in.len]);
        try testing.expectEqual(out.complete, in.complete);
        if (out.complete) break;
    }
    try testing.expectEqual(ini.symmetric_state.getHandshakeHash(), res.symmetric_state.getHandshakeHash());
    try testing.expectEqual(ti[0].k, tr[0].k);
    try testing.expectEqual(ti[1].k, tr[1].k);
    // Both KEM secret keys are gone once the handshake is done.
    try testing.expect(ini.e1 == null and res.e1 == null);
}

test "every interactive catalog pattern with hfs completes under ML-KEM-512/768/1024 (checked init, payloads, equal transport keys)" {
    var n: usize = 0;
    for (patterns.catalog) |base| {
        if (base.message_patterns.len < 2) continue;
        var st: patterns.Storage = .{};
        const p = try st.applyHfs(base);
        try roundTrip(Hfs768, p, testing.io);
        try roundTrip(Hfs512, p, testing.io);
        try roundTrip(Hfs1024, p, testing.io);
        n += 1;
    }
    try testing.expectEqual(@as(usize, 35), n);
}

test "a classical suite refuses an hfs pattern; init refuses ekem1 without the peer's e1, and e1 twice" {
    var hs: Classic.HandshakeState = undefined;
    try testing.expectError(error.InvalidPattern, hs.init(patterns.withHfs(patterns.NN), true, "", &.{}));

    var hy: Hfs768.HandshakeState = undefined;
    const ekem_first: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{.e}, &.{ .e, .ee, .ekem1 } } };
    try testing.expectError(error.InvalidPattern, hy.init(ekem_first, true, "", &.{}));
    const own_e1: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{ .e, .e1, .ekem1 }, &.{ .e, .ee } } };
    try testing.expectError(error.InvalidPattern, hy.init(own_e1, true, "", &.{}));
    const twice: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{ .e, .e1 }, &.{ .e, .ee, .ekem1 }, &.{.e1} } };
    try testing.expectError(error.InvalidPattern, hy.init(twice, true, "", &.{}));
    const two_ekem: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{ .e, .e1 }, &.{ .e, .ee, .ekem1 }, &.{}, &.{.ekem1} } };
    try testing.expectError(error.InvalidPattern, hy.init(two_ekem, true, "", &.{}));
}

const XXhfs = patterns.withHfs(patterns.XX);

fn startXX(ini: *Hfs768.HandshakeState, res: *Hfs768.HandshakeState, si: *const X25519.KeyPair, sr: *const X25519.KeyPair) !void {
    try ini.init(XXhfs, true, "", &.{ .s = si });
    try res.init(XXhfs, false, "", &.{ .s = sr });
}

test "a received e1 key that fails FIPS 203's modulus check is DhFailed on the message that carries it" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var ini: Hfs768.HandshakeState = undefined;
    var res: Hfs768.HandshakeState = undefined;
    try startXX(&ini, &res, &si, &sr);
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var t: [2]Hfs768.CipherState = undefined;
    const a = try ini.writeMessage(src.interface(), "", &buf, &t);
    // XXhfs message A carries e1 in the clear (no key yet): bytes 32..1216.
    // The first 12-bit coefficient becomes 0xfff >= q = 3329.
    buf[32] = 0xff;
    buf[33] |= 0x0f;
    try testing.expectError(error.DhFailed, res.readMessage(buf[0..a.len], &pl, &t));
}

test "a flipped bit in the encrypted ekem1 ciphertext is DecryptionFailed, and the initiator's KEM key is wiped once decapsulated" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var t: [2]Hfs768.CipherState = undefined;
    {
        var ini: Hfs768.HandshakeState = undefined;
        var res: Hfs768.HandshakeState = undefined;
        try startXX(&ini, &res, &si, &sr);
        const a = try ini.writeMessage(src.interface(), "", &buf, &t);
        _ = try res.readMessage(buf[0..a.len], &pl, &t);
        const b = try res.writeMessage(src.interface(), "", &buf, &t);
        buf[32 + 100] ^= 1; // inside ekem1 (bytes 32..1136)
        try testing.expectError(error.DecryptionFailed, ini.readMessage(buf[0..b.len], &pl, &t));
        // The failed handshake still holds the KEM secret key until `abort`.
        try testing.expect(ini.e1 != null);
        const held = std.mem.asBytes(&ini.e1.?);
        ini.abort();
        try testing.expect(ini.e1 == null and ini.e == null);
        try testing.expect(std.mem.allEqual(u8, held[0..@sizeOf(mlkem.MLKem768.KeyPair)], 0));
        try testing.expect(std.mem.allEqual(u8, &ini.symmetric_state.ck, 0));
    }
    {
        var ini: Hfs768.HandshakeState = undefined;
        var res: Hfs768.HandshakeState = undefined;
        try startXX(&ini, &res, &si, &sr);
        const a = try ini.writeMessage(src.interface(), "", &buf, &t);
        try testing.expect(ini.e1 != null);
        const kp_bytes = std.mem.asBytes(&ini.e1.?);
        _ = try res.readMessage(buf[0..a.len], &pl, &t);
        const b = try res.writeMessage(src.interface(), "", &buf, &t);
        const r = try ini.readMessage(buf[0..b.len], &pl, &t);
        // XX has a third message: the handshake is not over, yet the KEM
        // secret key is already zeroed and dropped.
        try testing.expect(!r.complete);
        try testing.expect(ini.e1 == null);
        try testing.expect(std.mem.allEqual(u8, kp_bytes[0..@sizeOf(mlkem.MLKem768.KeyPair)], 0));
    }
}

test "buffer sizes: message A of XXhfs is exactly e + e1, a short buffer or a short message is refused" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var ini: Hfs768.HandshakeState = undefined;
    var res: Hfs768.HandshakeState = undefined;
    try startXX(&ini, &res, &si, &sr);
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var t: [2]Hfs768.CipherState = undefined;
    try testing.expectError(error.BufferTooSmall, ini.writeMessage(src.interface(), "", buf[0 .. 32 + 1183], &t));
    const a = try ini.writeMessage(src.interface(), "", &buf, &t);
    try testing.expectEqual(@as(usize, 32 + 1184), a.len);
    try testing.expectError(error.MessageTooShort, res.readMessage(buf[0 .. a.len - 1], &pl, &t));
    _ = try res.readMessage(buf[0..a.len], &pl, &t);
    try testing.expectError(error.BufferTooSmall, res.writeMessage(src.interface(), "", buf[0 .. 32 + 1088], &t));
}

test "BufferTooSmall anywhere in a message leaves the state unchanged: a retry with a larger buffer completes the handshake" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var ini: Hfs768.HandshakeState = undefined;
    var res: Hfs768.HandshakeState = undefined;
    try startXX(&ini, &res, &si, &sr);
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var ti: [2]Hfs768.CipherState = undefined;
    var tr: [2]Hfs768.CipherState = undefined;
    // 40 bytes hold `e` but not `e1` (review 2026-12-09: `e` was mixed in,
    // then `e1` refused, and the retry mixed `e` again).
    try testing.expectError(error.BufferTooSmall, ini.writeMessage(src.interface(), "", buf[0..40], &ti));
    const a = try ini.writeMessage(src.interface(), "", &buf, &ti);
    _ = try res.readMessage(buf[0..a.len], &pl, &tr);
    // Message B: `e, ee` fit, `ekem1` does not.
    try testing.expectError(error.BufferTooSmall, res.writeMessage(src.interface(), "", buf[0..100], &tr));
    try testing.expectError(error.BufferTooSmall, res.writeMessage(src.interface(), "hi", buf[0..1201], &tr));
    const b = try res.writeMessage(src.interface(), "hi", &buf, &tr);
    try testing.expectEqual(@as(usize, 1202), b.len);
    _ = try ini.readMessage(buf[0..b.len], &pl, &ti);
    const c = try ini.writeMessage(src.interface(), "", &buf, &ti);
    try testing.expectEqual(@as(usize, 64), c.len);
    try testing.expect((try res.readMessage(buf[0..c.len], &pl, &tr)).complete);
    try testing.expectEqual(ti[0].k, tr[0].k);
}

test "every hfs pattern, with and without psk tokens, fits a message exactly: one byte less is BufferTooSmall and changes nothing" {
    const psks = [_][32]u8{ @splat(0x11), @splat(0x22) };
    for (patterns.catalog) |base| {
        if (base.message_patterns.len < 2) continue;
        var st: patterns.Storage = .{};
        const plain = try st.applyHfs(base);
        try roundTripPsk(Hfs512, plain, testing.io, &.{}, true);
        // One psk at the end (a `psk` after the keys, `e` mixes in: has_psk) and psk0 + end.
        const last: u8 = @intCast(base.message_patterns.len);
        var st2: patterns.Storage = .{};
        try roundTripPsk(Hfs512, try st2.applyPsk(plain, &.{last}), testing.io, psks[0..1], true);
        var st3: patterns.Storage = .{};
        try roundTripPsk(Hfs512, try st3.applyPsk(plain, &.{ 0, last }), testing.io, psks[0..2], true);
    }
    // `ekem1` is the first thing to key a handshake that has no DH at all: the
    // ciphertext travels in the clear, the payload after it is encrypted.
    const no_dh: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{ .e, .e1 }, &.{ .e, .ekem1 } } };
    try roundTripPsk(Hfs512, no_dh, testing.io, &.{}, true);
}

test "e1 is generated from the random source as the ML-KEM key seed (d || z) and is the public key the message carries" {
    const io = testing.io;
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var ini: Hfs768.HandshakeState = undefined;
    var res: Hfs768.HandshakeState = undefined;
    try startXX(&ini, &res, &si, &sr);
    var buf: [2048]u8 = undefined;
    var t: [2]Hfs768.CipherState = undefined;
    var fill = Fill{ .byte = 0x5a };
    const a = try ini.writeMessage(fill.random(), "", &buf, &t);
    const want = mlkem.MLKem768.KeyPair.generateDeterministic(@splat(0x5a));
    // Message A of XXhfs: `e` (32 bytes), then `e1` in the clear (no key yet).
    try testing.expectEqualSlices(u8, &want.public_key.toBytes(), buf[32..a.len]);
}

test "ekem1 against a stored peer e1 that fails the key check is DhFailed (a corrupted state: readMessage already refuses such a key)" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var ini: Hfs768.HandshakeState = undefined;
    var res: Hfs768.HandshakeState = undefined;
    try startXX(&ini, &res, &si, &sr);
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var t: [2]Hfs768.CipherState = undefined;
    const a = try ini.writeMessage(src.interface(), "", &buf, &t);
    _ = try res.readMessage(buf[0..a.len], &pl, &t);
    res.re1.?[0] = 0xff;
    res.re1.?[1] |= 0x0f;
    try testing.expectError(error.DhFailed, res.writeMessage(src.interface(), "", &buf, &t));
}

test "a message B cut inside ekem1 is MessageTooShort" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const si = X25519.KeyPair.generate(io);
    const sr = X25519.KeyPair.generate(io);
    var ini: Hfs768.HandshakeState = undefined;
    var res: Hfs768.HandshakeState = undefined;
    try startXX(&ini, &res, &si, &sr);
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var t: [2]Hfs768.CipherState = undefined;
    const a = try ini.writeMessage(src.interface(), "", &buf, &t);
    _ = try res.readMessage(buf[0..a.len], &pl, &t);
    _ = try res.writeMessage(src.interface(), "", &buf, &t);
    try testing.expectError(error.MessageTooShort, ini.readMessage(buf[0 .. 32 + 1000], &pl, &t));
}

test "a pattern with e1 but no ekem1 still wipes the KEM secret key when the handshake completes" {
    const io = testing.io;
    const src = std.Random.IoSource{ .io = io };
    const p: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{ .e, .e1 }, &.{ .e, .ee } } };
    var ini: Hfs512.HandshakeState = undefined;
    var res: Hfs512.HandshakeState = undefined;
    try ini.init(p, true, "", &.{});
    try res.init(p, false, "", &.{});
    var buf: [2048]u8 = undefined;
    var pl: [16]u8 = undefined;
    var ti: [2]Hfs512.CipherState = undefined;
    var tr: [2]Hfs512.CipherState = undefined;
    const a = try ini.writeMessage(src.interface(), "", &buf, &ti);
    _ = try res.readMessage(buf[0..a.len], &pl, &tr);
    try testing.expect(ini.e1 != null);
    const kp_bytes = std.mem.asBytes(&ini.e1.?);
    const b = try res.writeMessage(src.interface(), "", &buf, &tr);
    const r = try ini.readMessage(buf[0..b.len], &pl, &ti);
    try testing.expect(r.complete);
    try testing.expect(ini.e1 == null);
    try testing.expect(std.mem.allEqual(u8, kp_bytes[0..@sizeOf(mlkem.MLKem512.KeyPair)], 0));
}

test "applyHfs and applyPsk at run time: names join with '+', a base inside the same Storage survives, custom patterns are refused where HFS cannot place a token" {
    var st: patterns.Storage = .{};
    // `a` lives in `st`; applyPsk rewrites `st` while reading it.
    const a = try st.applyHfs(patterns.XX);
    try testing.expectEqualStrings("XXhfs", a.name);
    const b = try st.applyPsk(a, &.{3});
    try testing.expectEqualStrings("XXhfs+psk3", b.name);
    try testing.expectEqualSlices(Token, &.{ .e, .e1 }, b.message_patterns[0]);
    try testing.expectEqualSlices(Token, &.{ .e, .ee, .ekem1, .s, .es }, b.message_patterns[1]);
    try testing.expectEqualSlices(Token, &.{ .s, .se, .psk }, b.message_patterns[2]);
    var st2: patterns.Storage = .{};
    const c = try st2.applyPsk(patterns.XX, &.{3});
    try testing.expectEqualStrings("XXpsk3", c.name);
    const d = try st2.applyHfs(c);
    try testing.expectEqualStrings("XXpsk3+hfs", d.name);
    try testing.expectEqualSlices(Token, &.{ .s, .se, .psk }, d.message_patterns[2]);
    try testing.expectError(error.InvalidModifier, st2.applyPsk(d, &.{ 3, 1 }));

    // HFS needs an `e`, an `ee` and two messages.
    const one_msg: patterns.HandshakePattern = .{ .name = "X1", .message_patterns = &.{&.{ .e, .ee }} };
    const no_e: patterns.HandshakePattern = .{ .name = "X2", .message_patterns = &.{ &.{.s}, &.{.ee} } };
    const no_ee: patterns.HandshakePattern = .{ .name = "X3", .message_patterns = &.{ &.{.e}, &.{.e} } };
    try testing.expectError(error.InvalidModifier, st.applyHfs(one_msg));
    try testing.expectError(error.InvalidModifier, st.applyHfs(no_e));
    try testing.expectError(error.InvalidModifier, st.applyHfs(no_ee));

    // What a Storage cannot hold: 5 messages, a 33-byte name, a 9-token message; 8 tokens fit.
    const five: patterns.HandshakePattern = .{ .name = "F", .message_patterns = &.{ &.{.e}, &.{ .e, .ee }, &.{.s}, &.{.s}, &.{.s} } };
    const long: patterns.HandshakePattern = .{ .name = "LLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLLL", .message_patterns = &.{ &.{.e}, &.{ .e, .ee } } };
    const nine: patterns.HandshakePattern = .{ .name = "T", .message_patterns = &.{ &.{ .e, .e, .e, .e, .e, .e, .e, .e, .e }, &.{ .e, .ee } } };
    const eight: patterns.HandshakePattern = .{ .name = "T", .message_patterns = &.{ &.{ .e, .e, .e, .e, .e, .e, .e, .e }, &.{ .e, .ee } } };
    for ([_]patterns.HandshakePattern{ five, long, nine }) |bad| {
        try testing.expectError(error.InvalidModifier, st.applyPsk(bad, &.{}));
        try testing.expectError(error.InvalidModifier, st.applyHfs(bad));
    }
    try testing.expectEqual(@as(usize, 8), (try st.applyPsk(eight, &.{})).message_patterns[0].len);
}

test "hfs placement for patterns outside the catalog: e1 follows the first DH of any kind, ekem1 the first ee only, and a full message is refused" {
    var st: patterns.Storage = .{};
    // The rule of HFS §5 puts `e1` after the first DH of the first message that
    // sends `e`, whichever DH that is (pre-message keys make `ss`, `se`, `ee`
    // first legal); the DH itself must stay in front of it.
    const first_dh = [_]Token{ .ee, .se, .ss };
    inline for (first_dh) |dh| {
        const p: patterns.HandshakePattern = .{ .name = "Z", .message_patterns = &.{ &.{ .e, dh, .s }, &.{ .e, .ee } } };
        const q = try st.applyHfs(p);
        const dh_at = std.mem.findScalar(Token, q.message_patterns[0], dh).?;
        const e1_at = std.mem.findScalar(Token, q.message_patterns[0], .e1).?;
        try testing.expect(e1_at > dh_at);
    }
    // `ekem1` goes after the FIRST `ee`, not a later one.
    const two_ee: patterns.HandshakePattern = .{ .name = "Z", .message_patterns = &.{ &.{.e}, &.{ .e, .ee }, &.{.ee} } };
    const q = try st.applyHfs(two_ee);
    try testing.expectEqualSlices(Token, &.{ .e, .ee, .ekem1 }, q.message_patterns[1]);
    try testing.expectEqualSlices(Token, &.{.ee}, q.message_patterns[2]);
    // A message that would hold nine tokens: refused wherever the new token lands
    // (before an existing one, between two inserts, at the end).
    const full_mid: patterns.HandshakePattern = .{ .name = "Z", .message_patterns = &.{ &.{ .e, .s, .s, .s, .s, .s, .s, .s }, &.{ .e, .ee } } };
    const full_end: patterns.HandshakePattern = .{ .name = "Z", .message_patterns = &.{ &.{ .s, .s, .s, .s, .s, .s, .s, .e }, &.{ .e, .ee } } };
    const full_two: patterns.HandshakePattern = .{ .name = "Z", .message_patterns = &.{ &.{ .s, .s, .s, .s, .s, .e, .ee, .s }, &.{.e} } };
    for ([_]patterns.HandshakePattern{ full_mid, full_end, full_two }) |bad|
        try testing.expectError(error.InvalidModifier, st.applyHfs(bad));
}

test "a classical suite refuses an e1 token with no ekem1 as well, and abort leaves a valid default state (no null slice)" {
    var hs: Classic.HandshakeState = undefined;
    const e1_only: patterns.HandshakePattern = .{ .name = "NN", .message_patterns = &.{ &.{ .e, .e1 }, &.{ .e, .ee } } };
    try testing.expectError(error.InvalidPattern, hs.init(e1_only, true, "", &.{}));

    var hy: Hfs512.HandshakeState = undefined;
    try hy.init(XXhfs, true, "", &.{ .s = &X25519.KeyPair.generate(testing.io) });
    hy.abort();
    try testing.expect(@intFromPtr(hy.psks.ptr) != 0);
    try testing.expect(@intFromPtr(hy.pattern.message_patterns.ptr) != 0);
    try testing.expectEqual(@as(usize, 0), hy.message_index);
}
