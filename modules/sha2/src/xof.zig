// SPDX-License-Identifier: MIT
//! RFC 9380 §5.3.2 `expand_message_xof`: the uniform-bytes expander every
//! RFC 9380 hash-to-curve / hash-to-field suite over an extendable-output
//! function runs (edwards448 and decaf448 with SHAKE256 `k = 224`, the
//! BLS12-381 XOF suite of the BBS draft with SHAKE256 `k = 128`, RFC 9497's
//! decaf448-SHAKE256 OPRF). The XOF twin of `expandMessageXmd`: one generic
//! copy for the whole collection, generic over a std XOF type
//! (`init(.{})`, `update`, `squeeze`).
//!
//! `msg_prime = msg || I2OSP(len_in_bytes, 2) || DST || I2OSP(len(DST), 1)`,
//! `uniform_bytes = Xof(msg_prime, len_in_bytes)`. A DST longer than 255
//! bytes is first reduced to `Xof("H2C-OVERSIZE-DST-" || DST, ceil(2k/8))`
//! (§5.3.3). An empty DST is accepted here (RFC 9380 §3.1 forbids empty tags
//! for a suite; that is the caller's contract, `decaf448` refuses it).
//!
//! Not constant-time-specific: it branches only on lengths, never on the
//! message. The hasher states are wiped before returning (the message may be
//! secret, e.g. an OPAQUE password).

const std = @import("std");
const xmd = @import("xmd.zig");

/// `ceil(2k/8)`: the byte length of a reduced oversize DST for security
/// level `k_bits` (§5.3.3).
pub fn oversizeDstLength(comptime k_bits: usize) usize {
    return (2 * k_bits + 7) / 8;
}

/// §5.3.3 for `expand_message_xof`:
/// `Xof("H2C-OVERSIZE-DST-" || dst, ceil(2k/8))`.
pub fn reduceOversizeDst(comptime Xof: type, comptime k_bits: usize, dst: []const u8) [oversizeDstLength(k_bits)]u8 {
    var out: [oversizeDstLength(k_bits)]u8 = undefined;
    var r = Xof.init(.{});
    r.update(xmd.oversize_dst_prefix);
    r.update(dst);
    r.squeeze(&out);
    std.crypto.secureZero(u8, std.mem.asBytes(&r));
    return out;
}

/// `expand_message_xof(parts[0] || parts[1] || ..., dst, out.len)` written
/// into `out` (run-time length, 0..65535: asserted, a caller with untrusted
/// lengths checks first). `Xof` is a std extendable-output function (e.g.
/// `std.crypto.hash.sha3.Shake256`) and `k_bits` its security level in
/// RFC 9380's sense (§5.3.3's oversize-DST reduction length). Any `dst`
/// length is accepted.
pub fn expandMessageXofInto(
    comptime Xof: type,
    comptime k_bits: usize,
    out: []u8,
    parts: []const []const u8,
    dst: []const u8,
) void {
    std.debug.assert(out.len <= 65535);
    var reduced: [oversizeDstLength(k_bits)]u8 = undefined;
    const tag: []const u8 = if (dst.len > 255) blk: {
        reduced = reduceOversizeDst(Xof, k_bits, dst);
        break :blk &reduced;
    } else dst;
    var h = Xof.init(.{});
    for (parts) |part| h.update(part);
    var l_i_b_str: [2]u8 = undefined;
    std.mem.writeInt(u16, &l_i_b_str, @intCast(out.len), .big);
    h.update(&l_i_b_str);
    h.update(tag);
    h.update(&[_]u8{@intCast(tag.len)});
    h.squeeze(out);
    std.crypto.secureZero(u8, std.mem.asBytes(&h));
}

/// `expandMessageXofInto` with a comptime length (0..65535, a compile error
/// otherwise) returned by value.
pub fn expandMessageXof(
    comptime Xof: type,
    comptime k_bits: usize,
    comptime len_in_bytes: usize,
    parts: []const []const u8,
    dst: []const u8,
) [len_in_bytes]u8 {
    comptime {
        if (len_in_bytes > 65535) @compileError("expand_message_xof: len_in_bytes out of range");
    }
    var out: [len_in_bytes]u8 = undefined;
    expandMessageXofInto(Xof, k_bits, &out, parts, dst);
    return out;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const Shake128 = std.crypto.hash.sha3.Shake128;
const Shake256 = std.crypto.hash.sha3.Shake256;

const XofKat = struct { msg: []const u8, len: usize, out: []const u8 };

// RFC 9380 Appendix K.4 / K.5: `expand_message_xof` with SHAKE128, k = 128.
// Run through the shared engine (`expandXofParts`) that the public SHAKE-256
// expander instantiates; K.5's DST is 256 bytes, so it exercises the §5.3.3
// oversize-DST reduction.
const k4_dst = "QUUX-V01-CS02-with-expander-SHAKE128";
const k4_cases = [_]XofKat{
    .{ .msg = "", .len = 0x20, .out = "86518c9cd86581486e9485aa74ab35ba150d1c75c88e26b7043e44e2acd735a2" },
    .{ .msg = "abc", .len = 0x20, .out = "8696af52a4d862417c0763556073f47bc9b9ba43c99b505305cb1ec04a9ab468" },
    .{ .msg = "abcdef0123456789", .len = 0x20, .out = "912c58deac4821c3509dbefa094df54b34b8f5d01a191d1d3108a2c89077acca" },
    .{ .msg = "q128_" ++ @as([128]u8, @splat('q')), .len = 0x20, .out = "1adbcc448aef2a0cebc71dac9f756b22e51839d348e031e63b33ebb50faeaf3f" },
    .{ .msg = "a512_" ++ @as([512]u8, @splat('a')), .len = 0x20, .out = "df3447cc5f3e9a77da10f819218ddf31342c310778e0e4ef72bbaecee786a4fe" },
    .{ .msg = "", .len = 0x80, .out = "7314ff1a155a2fb99a0171dc71b89ab6e3b2b7d59e38e64419b8b6294d03ffee42491f11370261f436220ef787f8f76f5b26bdcd850071920ce023f3ac46847744f4612b8714db8f5db83205b2e625d95afd7d7b4d3094d3bdde815f52850bb41ead9822e08f22cf41d615a303b0d9dde73263c049a7b9898208003a739a2e57" },
    .{ .msg = "abc", .len = 0x80, .out = "c952f0c8e529ca8824acc6a4cab0e782fc3648c563ddb00da7399f2ae35654f4860ec671db2356ba7baa55a34a9d7f79197b60ddae6e64768a37d699a78323496db3878c8d64d909d0f8a7de4927dcab0d3dbbc26cb20a49eceb0530b431cdf47bc8c0fa3e0d88f53b318b6739fbed7d7634974f1b5c386d6230c76260d5337a" },
    .{ .msg = "abcdef0123456789", .len = 0x80, .out = "19b65ee7afec6ac06a144f2d6134f08eeec185f1a890fe34e68f0e377b7d0312883c048d9b8a1d6ecc3b541cb4987c26f45e0c82691ea299b5e6889bbfe589153016d8131717ba26f07c3c14ffbef1f3eff9752e5b6183f43871a78219a75e7000fbac6a7072e2b83c790a3a5aecd9d14be79f9fd4fb180960a3772e08680495" },
    .{ .msg = "q128_" ++ @as([128]u8, @splat('q')), .len = 0x80, .out = "ca1b56861482b16eae0f4a26212112362fcc2d76dcc80c93c4182ed66c5113fe41733ed68be2942a3487394317f3379856f4822a611735e50528a60e7ade8ec8c71670fec6661e2c59a09ed36386513221688b35dc47e3c3111ee8c67ff49579089d661caa29db1ef10eb6eace575bf3dc9806e7c4016bd50f3c0e2a6481ee6d" },
    .{ .msg = "a512_" ++ @as([512]u8, @splat('a')), .len = 0x80, .out = "9d763a5ce58f65c91531b4100c7266d479a5d9777ba761693d052acd37d149e7ac91c796a10b919cd74a591a1e38719fb91b7203e2af31eac3bff7ead2c195af7d88b8bc0a8adf3d1e90ab9bed6ddc2b7f655dd86c730bdeaea884e73741097142c92f0e3fc1811b699ba593c7fbd81da288a29d423df831652e3a01a9374999" },
};
const k5_dst = "QUUX-V01-CS02-with-expander-SHAKE128-long-DST-" ++ @as([210]u8, @splat('1'));
const k5_cases = [_]XofKat{
    .{ .msg = "", .len = 0x20, .out = "827c6216330a122352312bccc0c8d6e7a146c5257a776dbd9ad9d75cd880fc53" },
    .{ .msg = "abc", .len = 0x20, .out = "690c8d82c7213b4282c6cb41c00e31ea1d3e2005f93ad19bbf6da40f15790c5c" },
    .{ .msg = "abcdef0123456789", .len = 0x20, .out = "979e3a15064afbbcf99f62cc09fa9c85028afcf3f825eb0711894dcfc2f57057" },
    .{ .msg = "q128_" ++ @as([128]u8, @splat('q')), .len = 0x20, .out = "c5a9220962d9edc212c063f4f65b609755a1ed96e62f9db5d1fd6adb5a8dc52b" },
    .{ .msg = "a512_" ++ @as([512]u8, @splat('a')), .len = 0x20, .out = "f7b96a5901af5d78ce1d071d9c383cac66a1dfadb508300ec6aeaea0d62d5d62" },
    .{ .msg = "", .len = 0x80, .out = "3890dbab00a2830be398524b71c2713bbef5f4884ac2e6f070b092effdb19208c7df943dc5dcbaee3094a78c267ef276632ee2c8ea0c05363c94b6348500fae4208345dd3475fe0c834c2beac7fa7bc181692fb728c0a53d809fc8111495222ce0f38468b11becb15b32060218e285c57a60162c2c8bb5b6bded13973cd41819" },
    .{ .msg = "abc", .len = 0x80, .out = "41b7ffa7a301b5c1441495ebb9774e2a53dbbf4e54b9a1af6a20fd41eafd69ef7b9418599c5545b1ee422f363642b01d4a53449313f68da3e49dddb9cd25b97465170537d45dcbdf92391b5bdff344db4bd06311a05bca7dcd360b6caec849c299133e5c9194f4e15e3e23cfaab4003fab776f6ac0bfae9144c6e2e1c62e7d57" },
    .{ .msg = "abcdef0123456789", .len = 0x80, .out = "55317e4a21318472cd2290c3082957e1242241d9e0d04f47026f03401643131401071f01aa03038b2783e795bdfa8a3541c194ad5de7cb9c225133e24af6c86e748deb52e560569bd54ef4dac03465111a3a44b0ea490fb36777ff8ea9f1a8a3e8e0de3cf0880b4b2f8dd37d3a85a8b82375aee4fa0e909f9763319b55778e71" },
    .{ .msg = "q128_" ++ @as([128]u8, @splat('q')), .len = 0x80, .out = "19fdd2639f082e31c77717ac9bb032a22ff0958382b2dbb39020cdc78f0da43305414806abf9a561cb2d0067eb2f7bc544482f75623438ed4b4e39dd9e6e2909dd858bd8f1d57cd0fce2d3150d90aa67b4498bdf2df98c0100dd1a173436ba5d0df6be1defb0b2ce55ccd2f4fc05eb7cb2c019c35d5398b85adc676da4238bc7" },
    .{ .msg = "a512_" ++ @as([512]u8, @splat('a')), .len = 0x80, .out = "945373f0b3431a103333ba6a0a34f1efab2702efde41754c4cb1d5216d5b0a92a67458d968562bde7fa6310a83f53dda1383680a276a283438d58ceebfa7ab7ba72499d4a3eddc860595f63c93b1c5e823ea41fc490d938398a26db28f61857698553e93f0574eb8c5017bfed6249491f9976aaa8d23d9485339cc85ca329308" },
};

fn checkKats(comptime Xof: type, comptime dst: []const u8, comptime cases: []const XofKat) !void {
    inline for (cases) |c| {
        var want: [c.len]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want, c.out);
        const got = expandMessageXof(Xof, 128, c.len, &.{c.msg}, dst);
        try testing.expectEqualSlices(u8, &want, &got);
        // The run-time form and a split message give the same bytes.
        var rt: [c.len]u8 = undefined;
        const cut = c.msg.len / 2;
        expandMessageXofInto(Xof, 128, &rt, &.{ c.msg[0..cut], c.msg[cut..] }, dst);
        try testing.expectEqualSlices(u8, &want, &rt);
    }
}

test "RFC 9380 K.4: SHAKE128, len 0x20 and 0x80" {
    try checkKats(Shake128, k4_dst, &k4_cases);
}

test "RFC 9380 K.5: SHAKE128 with a 256-byte DST (§5.3.3 reduction)" {
    comptime std.debug.assert(k5_dst.len == 256);
    try checkKats(Shake128, k5_dst, &k5_cases);
}

test "RFC 9380 K.6: SHAKE256, len 0x20 and 0x80" {
    const dst = "QUUX-V01-CS02-with-expander-SHAKE256";
    const cases = [_]struct { msg: []const u8, short: []const u8, long: []const u8 }{
        .{
            .msg = "abc",
            .short = "b39e493867e2767216792abce1f2676c197c0692aed061560ead251821808e07",
            .long = "a54303e6b172909783353ab05ef08dd435a558c3197db0c132134649708e0b9b4e34fb99b92a9e9e28fc1f1d8860d85897a8e021e6382f3eea10577f968ff6df6c45fe624ce65ca25932f679a42a404bc3681efe03fcd45ef73bb3a8f79ba784f80f55ea8a3c367408f30381299617f50c8cf8fbb21d0f1e1d70b0131a7b6fbe",
        },
        .{
            .msg = "abcdef0123456789",
            .short = "245389cf44a13f0e70af8665fe5337ec2dcd138890bb7901c4ad9cfceb054b65",
            .long = "e42e4d9538a189316e3154b821c1bafb390f78b2f010ea404e6ac063deb8c0852fcd412e098e231e43427bd2be1330bb47b4039ad57b30ae1fc94e34993b162ff4d695e42d59d9777ea18d3848d9d336c25d2acb93adcad009bcfb9cde12286df267ada283063de0bb1505565b2eb6c90e31c48798ecdc71a71756a9110ff373",
        },
    };
    for (cases) |c| {
        var want_s: [0x20]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want_s, c.short);
        try testing.expectEqualSlices(u8, &want_s, &expandMessageXof(Shake256, 128, 0x20, &.{c.msg}, dst));
        var want_l: [0x80]u8 = undefined;
        _ = try std.fmt.hexToBytes(&want_l, c.long);
        try testing.expectEqualSlices(u8, &want_l, &expandMessageXof(Shake256, 128, 0x80, &.{c.msg}, dst));
    }
}

test "a DST over 255 bytes is reduced to ceil(2k/8) bytes; 255 bytes is used as is" {
    const long: [300]u8 = @splat('D');
    // k = 224 (edwards448/decaf448): 56 bytes; k = 128: 32 bytes.
    const r224 = reduceOversizeDst(Shake256, 224, long[0..256]);
    try testing.expectEqual(@as(usize, 56), r224.len);
    try testing.expectEqualSlices(u8, &expandMessageXof(Shake256, 224, 40, &.{"m"}, &r224), &expandMessageXof(Shake256, 224, 40, &.{"m"}, long[0..256]));
    const r128 = reduceOversizeDst(Shake256, 128, long[0..300]);
    try testing.expectEqual(@as(usize, 32), r128.len);
    try testing.expectEqualSlices(u8, &expandMessageXof(Shake256, 128, 40, &.{"m"}, &r128), &expandMessageXof(Shake256, 128, 40, &.{"m"}, &long));
    const r255 = reduceOversizeDst(Shake256, 224, long[0..255]);
    try testing.expect(!std.mem.eql(u8, &expandMessageXof(Shake256, 224, 40, &.{"m"}, &r255), &expandMessageXof(Shake256, 224, 40, &.{"m"}, long[0..255])));
}

test "lengths: 0 and 65535 bytes; run-time form equals the comptime form" {
    try testing.expectEqual(@as(usize, 0), expandMessageXof(Shake256, 224, 0, &.{"m"}, "D").len);
    const big = expandMessageXof(Shake256, 224, 65535, &.{"m"}, "D");
    var rt: [65535]u8 = undefined;
    expandMessageXofInto(Shake256, 224, &rt, &.{"m"}, "D");
    try testing.expectEqualSlices(u8, &big, &rt);
}

test "oversizeDstLength is ceil(2k/8) for k that is not a multiple of 4 too" {
    // The instantiated levels (128, 224) are multiples of 4, where the `+ 7` rounding is
    // invisible; 127 and 129 are not.
    try testing.expectEqual(@as(usize, 32), oversizeDstLength(128));
    try testing.expectEqual(@as(usize, 32), oversizeDstLength(127));
    try testing.expectEqual(@as(usize, 33), oversizeDstLength(129));
    try testing.expectEqual(@as(usize, 56), oversizeDstLength(224));
}
