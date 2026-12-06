// SPDX-License-Identifier: MIT

//! `DataToSign` / `PrehashedDataToSign` / `AnyDataToSign` (`signing.zig`) against the
//! crate: `testdata/data_to_sign.json` is written by `cggmp24-oracle data-to-sign`
//! (`tools/cggmp24/src/data_to_sign.rs`; README § "DataToSign"), never by hand.

const std = @import("std");
const signing = @import("signing.zig");
const params = @import("params.zig");
const tv = @import("testvec_test.zig");
const Sha256 = std.crypto.hash.sha2.Sha256;
const testing = std.testing;

const json_bytes = @embedFile("testdata/data_to_sign.json");

test "cggmp24 DataToSign: digest and streaming fromDigest equal the crate's DataToSign::digest" {
    const parsed = try std.json.parseFromSlice(std.json.Value, testing.allocator, json_bytes, .{});
    defer parsed.deinit();
    const cases = tv.get(parsed.value, &.{"cases"}).array.items;
    try testing.expectEqual(@as(usize, 6), cases.len);
    var buf: [1000]u8 = undefined;
    for (cases) |c| {
        const msg = tv.bytes(&buf, tv.str(c, &.{"message_hex"}));
        const want = tv.fixed(32, c, &.{"scalar"});
        const d = signing.DataToSign.digest(msg);
        try testing.expectEqualSlices(u8, &want, &d.scalar);
        try testing.expectEqualSlices(u8, &want, &d.toScalar());
        for ([_]usize{ 1, 7, 64 }) |chunk| {
            var st = Sha256.init(.{});
            var k: usize = 0;
            while (k < msg.len) : (k += chunk) st.update(msg[k..@min(k + chunk, msg.len)]);
            try testing.expectEqualSlices(u8, &want, &signing.DataToSign.fromDigest(&st).scalar);
        }
        // the sha256 recorded next to it: below q in every case, so the scalar is the hash
        try testing.expectEqualSlices(u8, &tv.fixed(32, c, &.{"sha256"}), &want);
        // either kind as AnyDataToSign carries the same scalar
        const any: signing.AnyDataToSign = .{ .data = d };
        try testing.expectEqualSlices(u8, &want, &any.toScalar());
        const pre = try signing.PrehashedDataToSign.fromScalar(&want);
        try testing.expectEqualSlices(u8, &want, &(signing.AnyDataToSign{ .prehashed = pre }).toScalar());
    }
}

test "cggmp24 DataToSign: a digest at or above q is reduced (fromDifferentDigest), PrehashedDataToSign refuses it" {
    // A 32-byte "hash" whose output is all 0xff: 2^256 − 1 ≥ q, reduced to 2^256 − 1 − q.
    const AllOnes = struct {
        pub const digest_length = 32;
        pub fn final(_: *@This(), out: *[32]u8) void {
            out.* = @splat(0xff);
        }
    };
    var h: AllOnes = .{};
    const d = signing.DataToSign.fromDifferentDigest(AllOnes, &h);
    // 2^256 − 1 − q = 0x14551231950b75fc4402da1732fc9bebe (q = 2^256 − 0x14551231950b75fc4402da1732fc9bebf)
    var want: [32]u8 = @splat(0);
    _ = tv.bytes(want[15..], "014551231950b75fc4402da1732fc9bebe");
    try testing.expectEqualSlices(u8, &want, &d.scalar);
    const all_ones: [32]u8 = @splat(0xff);
    try testing.expectError(error.InvalidScalar, signing.PrehashedDataToSign.fromScalar(&all_ones));
    try testing.expectError(error.InvalidScalar, signing.PrehashedDataToSign.fromScalar(&params.q_be));
}
