// SPDX-License-Identifier: MIT

//! The Huffman code of RFC 7541 Appendix B, which QPACK uses unmodified
//! (RFC 9204 4.1.2). The code table is generated from the RFC text
//! (`huffman_table.zig`); the decoder is a 4-bit-step state machine built from
//! it at compile time.
//!
//! Decoding follows RFC 7541 5.2: an explicitly coded EOS is an error, and the
//! final padding must be at most 7 bits, all ones.

const std = @import("std");
const codes = @import("huffman_table.zig").codes;

pub const Error = error{
    /// An EOS symbol in the data, or padding longer than 7 bits or not all ones.
    InvalidHuffman,
    /// The decoded string does not fit `out`.
    NoSpaceLeft,
};

const eos = 256;

/// Binary tree over the code words. Node 0 is the root; `sym >= 0` is a leaf.
const Node = struct { next: [2]u16, sym: i16 };

const tree: [513]Node = blk: {
    @setEvalBranchQuota(200_000);
    var nodes: [513]Node = @splat(.{ .next = .{ 0, 0 }, .sym = -1 });
    var n: u16 = 1;
    for (codes, 0..) |hc, sym| {
        var node: u16 = 0;
        var pos: u6 = hc.len;
        while (pos > 0) {
            pos -= 1;
            const bit: u1 = @intCast((hc.code >> pos) & 1);
            var child = nodes[node].next[bit];
            if (child == 0) {
                child = n;
                nodes[node].next[bit] = child;
                n += 1;
            } else if (nodes[child].sym >= 0) {
                @compileError("huffman code is not prefix free");
            }
            if (pos == 0) {
                if (nodes[child].next[0] != 0 or nodes[child].next[1] != 0)
                    @compileError("huffman code is not prefix free");
                nodes[child].sym = @intCast(sym);
            }
            node = child;
        }
    }
    if (n != 513) @compileError("huffman code is not complete");
    break :blk nodes;
};

/// One 4-bit step: the symbol it completes (-1: none; the shortest code is 5
/// bits, so there is never a second one) and the node it ends on.
const Step = struct { next: u16, sym: i16 };
const fail = std.math.maxInt(u16);

const steps: [513][16]Step = blk: {
    @setEvalBranchQuota(2_000_000);
    var table: [513][16]Step = undefined;
    for (0..513) |state| {
        for (0..16) |nibble| {
            table[state][nibble] = .{ .next = fail, .sym = -1 };
            if (state != 0 and tree[state].sym >= 0) continue; // never stood on
            var node: u16 = @intCast(state);
            var sym: i16 = -1;
            var ok = true;
            var i: u3 = 4;
            while (i > 0) {
                i -= 1;
                const child = tree[node].next[(nibble >> i) & 1];
                if (tree[child].sym >= 0) {
                    if (tree[child].sym == eos) {
                        ok = false;
                        break;
                    }
                    if (sym >= 0) @compileError("two symbols in one nibble");
                    sym = tree[child].sym;
                    node = 0;
                } else node = child;
            }
            if (ok) table[state][nibble] = .{ .next = node, .sym = sym };
        }
    }
    break :blk table;
};

/// Whether a walk may stop on a node: the bits since the last symbol are a
/// prefix of EOS (all ones) and at most 7.
const may_end: [513]bool = blk: {
    var out: [513]bool = @splat(false);
    var node: u16 = 0;
    for (0..8) |_| {
        out[node] = true;
        node = tree[node].next[1];
    }
    break :blk out;
};

/// Encoded length of `s` in octets, padding included.
pub fn encodedLen(s: []const u8) usize {
    var bits: usize = 0;
    for (s) |b| bits += codes[b].len;
    return (bits + 7) / 8;
}

/// Encode `s` into `out[0..encodedLen(s)]`, padding the last octet with the
/// leading bits of EOS.
pub fn encode(out: []u8, s: []const u8) void {
    var acc: u64 = 0;
    var nbits: u6 = 0;
    var i: usize = 0;
    for (s) |b| {
        const hc = codes[b];
        acc = (acc << hc.len) | hc.code;
        nbits += hc.len;
        while (nbits >= 8) {
            nbits -= 8;
            out[i] = @truncate(acc >> nbits);
            i += 1;
        }
    }
    if (nbits > 0) {
        const pad: u3 = @intCast(8 - @as(u4, @intCast(nbits)));
        out[i] = @truncate((acc << pad) | (@as(u64, 0xff) >> @intCast(nbits)));
    }
}

/// Upper bound of the decoded length of `n` coded octets (shortest code: 5 bits).
pub fn maxDecodedLen(n: usize) usize {
    return (n *| 8) / 5;
}

/// Decode `input` into `out`; returns the number of octets written.
pub fn decode(out: []u8, input: []const u8) Error!usize {
    var node: u16 = 0;
    var n: usize = 0;
    for (input) |byte| {
        for ([2]u4{ @truncate(byte >> 4), @truncate(byte) }) |nibble| {
            const step = steps[node][nibble];
            if (step.next == fail) return error.InvalidHuffman;
            if (step.sym >= 0) {
                if (n == out.len) return error.NoSpaceLeft;
                out[n] = @intCast(step.sym);
                n += 1;
            }
            node = step.next;
        }
    }
    if (!may_end[node]) return error.InvalidHuffman;
    return n;
}

const testing = std.testing;

test "every octet round-trips" {
    var all: [256]u8 = undefined;
    for (&all, 0..) |*b, i| b.* = @intCast(i);
    var enc: [1024]u8 = undefined;
    const n = encodedLen(&all);
    encode(enc[0..n], &all);
    var out: [256]u8 = undefined;
    try testing.expectEqual(@as(usize, 256), try decode(&out, enc[0..n]));
    try testing.expectEqualSlices(u8, &all, &out);
}

test "RFC 7541 Appendix C coded strings" {
    const vectors = [_]struct { []const u8, []const u8 }{
        .{ "www.example.com", "f1e3c2e5f23a6ba0ab90f4ff" },
        .{ "no-cache", "a8eb10649cbf" },
        .{ "custom-key", "25a849e95ba97d7f" },
        .{ "custom-value", "25a849e95bb8e8b4bf" },
        .{ "302", "6402" },
        .{ "307", "640eff" },
        .{ "private", "aec3771a4b" },
        .{ "Mon, 21 Oct 2013 20:13:21 GMT", "d07abe941054d444a8200595040b8166e082a62d1bff" },
        .{ "https://www.example.com", "9d29ad171863c78f0b97c8e9ae82ae43d3" },
        .{ "gzip", "9bd9ab" },
        .{ "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1", "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007" },
    };
    for (vectors) |v| {
        var coded: [64]u8 = undefined;
        const bytes = try std.fmt.hexToBytes(&coded, v[1]);
        var out: [64]u8 = undefined;
        const n = try decode(&out, bytes);
        try testing.expectEqualStrings(v[0], out[0..n]);
        var enc: [64]u8 = undefined;
        try testing.expectEqual(bytes.len, encodedLen(v[0]));
        encode(enc[0..bytes.len], v[0]);
        try testing.expectEqualSlices(u8, bytes, enc[0..bytes.len]);
    }
}

test "padding and EOS refusals" {
    var out: [16]u8 = undefined;
    // '0' is 00000: 3 padding bits, all ones.
    try testing.expectEqual(@as(usize, 1), try decode(&out, &.{0x07}));
    try testing.expectEqualStrings("0", out[0..1]);
    try testing.expectError(error.InvalidHuffman, decode(&out, &.{0x00})); // zero padding
    try testing.expectError(error.InvalidHuffman, decode(&out, &.{0x06})); // padding 110
    try testing.expectError(error.InvalidHuffman, decode(&out, &.{0xff})); // 8 bits of padding
    try testing.expectError(error.InvalidHuffman, decode(&out, &.{ 0x07, 0xff })); // 11 bits
    try testing.expectError(error.InvalidHuffman, decode(&out, &.{ 0xff, 0xff, 0xff, 0xff })); // EOS
    try testing.expectError(error.NoSpaceLeft, decode(out[0..0], &.{0x07}));
}

/// The bit-by-bit reading of RFC 7541 5.2: the reference the table is held to.
fn decodeBitwise(out: []u8, input: []const u8) Error!usize {
    var node: u16 = 0;
    var depth: u8 = 0;
    var ones = true;
    var n: usize = 0;
    for (input) |byte| {
        var i: u4 = 8;
        while (i > 0) {
            i -= 1;
            const bit: u1 = @intCast((byte >> @intCast(i)) & 1);
            const child = tree[node].next[bit];
            if (tree[child].sym >= 0) {
                if (tree[child].sym == eos) return error.InvalidHuffman;
                if (n == out.len) return error.NoSpaceLeft;
                out[n] = @intCast(tree[child].sym);
                n += 1;
                node = 0;
                depth = 0;
                ones = true;
            } else {
                node = child;
                depth += 1;
                if (bit == 0) ones = false;
            }
        }
    }
    if (node != 0 and (depth > 7 or !ones)) return error.InvalidHuffman;
    return n;
}

/// Both decoders on `input`: the same octets or the same error.
pub fn expectDecodersAgree(input: []const u8, out_len: usize) !void {
    var a: [512]u8 = undefined;
    var b: [512]u8 = undefined;
    const fast = decode(a[0..out_len], input);
    const slow = decodeBitwise(b[0..out_len], input);
    if (slow) |n| {
        try testing.expectEqual(n, try fast);
        try testing.expectEqualSlices(u8, b[0..n], a[0..n]);
    } else |err| try testing.expectError(err, fast);
}

test "table decoder matches the bit walk on every two-octet input" {
    var in: [2]u8 = undefined;
    for (0..65536) |v| {
        std.mem.writeInt(u16, &in, @intCast(v), .big);
        try expectDecodersAgree(&in, 8);
    }
}
