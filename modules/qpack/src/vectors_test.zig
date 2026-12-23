// SPDX-License-Identifier: MIT

//! The frozen coder vectors of `testdata/coder_vectors.txt`, made by
//! `tools/go_vectors` (Huffman verdicts of golang.org/x/net/http2/hpack;
//! prefix integers re-derived from RFC 7541 5.1).

const std = @import("std");
const testing = std.testing;
const huffman = @import("huffman.zig");
const wire = @import("wire.zig");

const text = @embedFile("testdata/coder_vectors.txt");

fn unhex(buf: []u8, s: []const u8) ![]u8 {
    return std.fmt.hexToBytes(buf, s);
}

test "Huffman and prefix integers agree with the foreign vectors" {
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    var counts: [4]usize = @splat(0);
    while (lines.next()) |line| {
        var it = std.mem.splitScalar(u8, line, ' ');
        const kind = it.next().?;
        const a = it.next().?;
        const b = it.next();
        var x: [256]u8 = undefined;
        var y: [256]u8 = undefined;
        var out: [256]u8 = undefined;
        switch (kind[0]) {
            'H' => {
                const plain = try unhex(&x, a);
                const coded = try unhex(&y, b.?);
                try testing.expectEqual(coded.len, huffman.encodedLen(plain));
                huffman.encode(out[0..coded.len], plain);
                try testing.expectEqualSlices(u8, coded, out[0..coded.len]);
                const n = try huffman.decode(&out, coded);
                try testing.expectEqualSlices(u8, plain, out[0..n]);
                counts[0] += 1;
            },
            'D' => {
                const coded = try unhex(&x, a);
                const n = try huffman.decode(&out, coded);
                try testing.expectEqualSlices(u8, try unhex(&y, b.?), out[0..n]);
                counts[1] += 1;
            },
            'X' => {
                try testing.expectError(error.InvalidHuffman, huffman.decode(&out, try unhex(&x, a)));
                counts[2] += 1;
            },
            'I' => {
                const prefix = try std.fmt.parseInt(u4, a, 10);
                const value = try std.fmt.parseInt(u64, b.?, 10);
                const want = try unhex(&x, it.next().?);
                var got: [wire.max_int_len]u8 = undefined;
                const n = wire.encodeInt(&got, 0, prefix, value);
                try testing.expectEqualSlices(u8, want, got[0..n]);
                const back = try wire.decodeInt(want, prefix);
                try testing.expectEqual(value, back.value);
                try testing.expectEqual(want.len, back.len);
                counts[3] += 1;
            },
            else => return error.BadVector,
        }
    }
    // Every line of each kind ran.
    try testing.expectEqualSlices(usize, &.{ 312, 136, 285, 104 }, &counts);
}
