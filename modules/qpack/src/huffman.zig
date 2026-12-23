// SPDX-License-Identifier: MIT

//! The Huffman code of RFC 7541 Appendix B, which QPACK uses unmodified
//! (RFC 9204 4.1.2). The code table is generated from the RFC text
//! (`huffman_table.zig`). The decoder looks `lookup_bits` bits up in a table of
//! up to two symbols and finishes longer codes by their canonical order; both
//! tables are built at compile time.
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

/// Bits the decoder looks up at once. The shortest code is 5 bits, so one
/// lookup completes at most two symbols.
const lookup_bits = 11;
const max_code_bits = 30;

/// What the next `lookup_bits` bits complete: `count` symbols, the first after
/// `first_len` bits, all of them after `len` bits. `count == 0`: the code that
/// starts here is longer than `lookup_bits`.
const Entry = struct { syms: [2]u8, first_len: u8, len: u8, count: u8 };

const lookup: [1 << lookup_bits]Entry = blk: {
    @setEvalBranchQuota(400_000);
    var table: [1 << lookup_bits]Entry = undefined;
    for (&table, 0..) |*e, v| {
        e.* = .{ .syms = .{ 0, 0 }, .first_len = 0, .len = 0, .count = 0 };
        var node: u16 = 0;
        var used: u8 = 0;
        while (used < lookup_bits and e.count < 2) {
            used += 1;
            node = tree[node].next[(v >> (lookup_bits - used)) & 1];
            const sym = tree[node].sym;
            if (sym < 0) continue;
            if (sym == eos) @compileError("EOS is shorter than the lookup");
            e.syms[e.count] = @intCast(sym);
            e.count += 1;
            e.len = used;
            if (e.count == 1) e.first_len = used;
            node = 0;
        }
    }
    break :blk table;
};

/// The codes of one length, which the code assigns consecutively: `first` up to
/// `first + count - 1` name `sorted[start..][0..count]`.
const Length = struct { first: u32, count: u16, start: u16 };

const Canonical = struct { lengths: [max_code_bits + 1]Length, sorted: [codes.len]u16 };

const canonical: Canonical = blk: {
    @setEvalBranchQuota(200_000);
    var c: Canonical = undefined;
    var n: u16 = 0;
    for (&c.lengths, 0..) |*l, bits| {
        l.* = .{ .first = 0, .count = 0, .start = n };
        for (codes, 0..) |hc, sym| {
            if (hc.len != bits) continue;
            if (l.count == 0) l.first = hc.code;
            if (hc.code != l.first + l.count) @compileError("huffman code is not canonical");
            c.sorted[n] = sym;
            n += 1;
            l.count += 1;
        }
    }
    if (n != codes.len) @compileError("a code is longer than max_code_bits");
    break :blk c;
};

/// Encoded length of `s` in octets, padding included; `maxInt(usize)` when it
/// does not fit one (a string near the address space of a 32-bit target).
pub fn encodedLen(s: []const u8) usize {
    // Counted in 64 bits: 30 bits a symbol overflow a 32-bit count at 143 MiB.
    var bits: u64 = 0;
    for (s) |b| bits += codes[b].len;
    return std.math.cast(usize, (bits + 7) / 8) orelse std.math.maxInt(usize);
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
    // The next `have` bits of input, at the top of `acc`; the rest is zero.
    var acc: u64 = 0;
    var have: u8 = 0;
    var i: usize = 0;
    var n: usize = 0;
    while (true) {
        if (have < 32) {
            if (input.len - i >= 4) {
                acc |= @as(u64, std.mem.readInt(u32, input[i..][0..4], .big)) << @intCast(32 - have);
                have += 32;
                i += 4;
            } else while (i < input.len) : (i += 1) {
                acc |= @as(u64, input[i]) << @intCast(56 - have);
                have += 8;
            }
        }
        // From here either 32 bits are at hand, or the input is all in `acc`.
        const e = lookup[@intCast(acc >> (64 - lookup_bits))];
        var used: u8 = undefined;
        if (e.count != 0) {
            if (e.first_len > have) break;
            if (n == out.len) return error.NoSpaceLeft;
            out[n] = e.syms[0];
            n += 1;
            used = e.first_len;
            if (e.count == 2 and e.len <= have) {
                if (n == out.len) return error.NoSpaceLeft;
                out[n] = e.syms[1];
                n += 1;
                used = e.len;
            }
        } else {
            const long = longSymbol(acc, have) orelse break;
            if (long.sym == eos) return error.InvalidHuffman;
            if (n == out.len) return error.NoSpaceLeft;
            out[n] = @intCast(long.sym);
            n += 1;
            used = long.len;
        }
        acc <<= @intCast(used);
        have -= used;
    }
    // What is left completes no code: the padding, the top bits of EOS.
    if (have > 7) return error.InvalidHuffman;
    if (have != 0 and acc >> @intCast(64 - @as(u7, @intCast(have))) != (@as(u64, 1) << @intCast(have)) - 1)
        return error.InvalidHuffman;
    return n;
}

/// The symbol of more than `lookup_bits` bits at the top of `acc`, if all of its
/// bits are among the `have` present.
fn longSymbol(acc: u64, have: u8) ?struct { sym: u16, len: u8 } {
    var bits: u8 = lookup_bits + 1;
    while (bits <= @min(have, max_code_bits)) : (bits += 1) {
        const l = canonical.lengths[bits];
        const k = @as(u32, @intCast(acc >> @intCast(64 - @as(u7, @intCast(bits))))) -% l.first;
        if (k < l.count) return .{ .sym = canonical.sorted[l.start + k], .len = bits };
    }
    return null;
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

test "table decoder matches the bit walk on random and coded inputs of every length" {
    var prng = std.Random.DefaultPrng.init(0x7541);
    const r = prng.random();
    var text: [40]u8 = undefined;
    var buf: [200]u8 = undefined;
    for (0..20_000) |round| {
        var len: usize = r.uintLessThan(usize, 41);
        if (round % 2 == 0) {
            r.bytes(buf[0..len]);
        } else {
            r.bytes(text[0..len]);
            const n = encodedLen(text[0..len]);
            encode(buf[0..n], text[0..len]);
            len = n;
            // Cut, lengthen or flip, so that the ends are exercised.
            if (len != 0 and r.boolean()) len -= 1;
            if (r.boolean()) {
                buf[len] = if (r.boolean()) 0xff else r.int(u8);
                len += 1;
            }
            if (len != 0 and r.uintLessThan(u8, 4) == 0) buf[r.uintLessThan(usize, len)] ^= @as(u8, 1) << r.int(u3);
        }
        try expectDecodersAgree(buf[0..len], if (r.boolean()) 512 else r.uintLessThan(usize, 41));
    }
}

test "table decoder matches the bit walk on every two-octet input" {
    var in: [2]u8 = undefined;
    for (0..65536) |v| {
        std.mem.writeInt(u16, &in, @intCast(v), .big);
        try expectDecodersAgree(&in, 8);
    }
}
