// SPDX-License-Identifier: MIT
//! Shared wire-level plumbing for the Bitcoin P2P message payloads:
//! a bounds-checked little-endian byte reader/writer (Bitcoin's wire
//! format is little-endian throughout, unlike Lightning's BOLT#1 frames —
//! see `lnwire`'s big-endian `message.zig`, the closest sibling in this
//! repo, for the analogous shape) plus CompactSize/var_str helpers built
//! directly on `bitcointx`'s existing CompactSize codec (Bitcoin's varint
//! is one wire format shared by transactions, inventory lists, address
//! lists and more — `bitcointx` already implements it byte-exact and
//! fuzzed, so this module never redefines it).
//!
//! ## Ownership model
//!
//! Every `decode*` function across this module borrows variable-length
//! fields (`user_agent`, `reject`'s `message`/`reason`, a `var_str`'s
//! bytes, ...) directly from the caller's input buffer — never copied.
//! The input buffer must outlive the decoded value. Fixed-size fields are
//! copied by value (they're small: hashes, addresses, nonces).
//!
//! ## Hostile-input handling
//!
//! Every decode path returns a typed error, never panics, on truncated or
//! adversarial bytes: a fixed-length field or a CompactSize-length-
//! prefixed field whose declared length exceeds the bytes remaining fails
//! closed with `error.Truncated` before any read past the buffer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bitcointx = @import("bitcointx");

pub const ReadError = error{Truncated};
pub const CompactSizeError = bitcointx.tx.CompactSizeError;

pub const Reader = struct {
    bytes: []const u8,
    /// Kept at most `bytes.len` by the methods. A caller that sets it past the end breaks every one of
    /// them: a panic in a safe build, undefined behaviour in ReleaseFast.
    pos: usize = 0,

    pub fn remaining(self: Reader) usize {
        return self.bytes.len - self.pos;
    }

    /// Every remaining byte -- used where a field is "the rest of the
    /// message" (e.g. `reject`'s trailing `data`).
    pub fn rest(self: Reader) []const u8 {
        return self.bytes[self.pos..];
    }

    /// A borrowed slice of the next `n` bytes (see module doc comment).
    pub fn takeBytes(self: *Reader, n: u64) ReadError![]const u8 {
        const rem: u64 = self.bytes.len - self.pos;
        if (n > rem) return error.Truncated;
        const nu: usize = @intCast(n);
        const s = self.bytes[self.pos..][0..nu];
        self.pos += nu;
        return s;
    }

    pub fn takeArray(self: *Reader, comptime n: usize) ReadError![n]u8 {
        const s = try self.takeBytes(n);
        var out: [n]u8 = undefined;
        @memcpy(&out, s);
        return out;
    }

    pub fn byte(self: *Reader) ReadError!u8 {
        return (try self.takeBytes(1))[0];
    }

    pub fn boolByte(self: *Reader) ReadError!bool {
        return (try self.byte()) != 0;
    }

    pub fn u16le(self: *Reader) ReadError!u16 {
        const s = try self.takeBytes(2);
        return std.mem.readInt(u16, s[0..2], .little);
    }

    /// Big-endian 16-bit read -- only `net_addr`'s `port` field uses
    /// network (big-endian) byte order; everything else in this wire
    /// format is little-endian (see module doc comment).
    pub fn u16be(self: *Reader) ReadError!u16 {
        const s = try self.takeBytes(2);
        return std.mem.readInt(u16, s[0..2], .big);
    }

    pub fn u32le(self: *Reader) ReadError!u32 {
        const s = try self.takeBytes(4);
        return std.mem.readInt(u32, s[0..4], .little);
    }

    pub fn i32le(self: *Reader) ReadError!i32 {
        const s = try self.takeBytes(4);
        return std.mem.readInt(i32, s[0..4], .little);
    }

    pub fn u64le(self: *Reader) ReadError!u64 {
        const s = try self.takeBytes(8);
        return std.mem.readInt(u64, s[0..8], .little);
    }

    pub fn i64le(self: *Reader) ReadError!i64 {
        const s = try self.takeBytes(8);
        return std.mem.readInt(i64, s[0..8], .little);
    }

    /// Decodes one CompactSize (Bitcoin's varint, via `bitcointx`) from
    /// the current position and advances past it.
    pub fn compactSize(self: *Reader) CompactSizeError!u64 {
        const r = try bitcointx.decodeCompactSize(self.bytes[self.pos..]);
        self.pos += r.consumed;
        return r.value;
    }

    /// A CompactSize-length-prefixed borrowed byte slice (Bitcoin's
    /// `var_str`: a `version` message's `user_agent`, a `reject`
    /// message's `message`/`reason`).
    pub fn varBytes(self: *Reader) (CompactSizeError || ReadError)![]const u8 {
        const len = try self.compactSize();
        return self.takeBytes(len);
    }
};

pub const Writer = struct {
    list: std.ArrayList(u8) = .empty,

    pub fn deinit(self: *Writer, allocator: Allocator) void {
        self.list.deinit(allocator);
    }

    pub fn toOwned(self: *Writer, allocator: Allocator) Allocator.Error![]u8 {
        return self.list.toOwnedSlice(allocator);
    }

    pub fn putU8(self: *Writer, allocator: Allocator, v: u8) Allocator.Error!void {
        try self.list.append(allocator, v);
    }

    pub fn putBool(self: *Writer, allocator: Allocator, v: bool) Allocator.Error!void {
        try self.putU8(allocator, if (v) 1 else 0);
    }

    pub fn putU16le(self: *Writer, allocator: Allocator, v: u16) Allocator.Error!void {
        var tmp: [2]u8 = undefined;
        std.mem.writeInt(u16, &tmp, v, .little);
        try self.list.appendSlice(allocator, &tmp);
    }

    pub fn putU16be(self: *Writer, allocator: Allocator, v: u16) Allocator.Error!void {
        var tmp: [2]u8 = undefined;
        std.mem.writeInt(u16, &tmp, v, .big);
        try self.list.appendSlice(allocator, &tmp);
    }

    pub fn putU32le(self: *Writer, allocator: Allocator, v: u32) Allocator.Error!void {
        var tmp: [4]u8 = undefined;
        std.mem.writeInt(u32, &tmp, v, .little);
        try self.list.appendSlice(allocator, &tmp);
    }

    pub fn putI32le(self: *Writer, allocator: Allocator, v: i32) Allocator.Error!void {
        var tmp: [4]u8 = undefined;
        std.mem.writeInt(i32, &tmp, v, .little);
        try self.list.appendSlice(allocator, &tmp);
    }

    pub fn putU64le(self: *Writer, allocator: Allocator, v: u64) Allocator.Error!void {
        var tmp: [8]u8 = undefined;
        std.mem.writeInt(u64, &tmp, v, .little);
        try self.list.appendSlice(allocator, &tmp);
    }

    pub fn putI64le(self: *Writer, allocator: Allocator, v: i64) Allocator.Error!void {
        var tmp: [8]u8 = undefined;
        std.mem.writeInt(i64, &tmp, v, .little);
        try self.list.appendSlice(allocator, &tmp);
    }

    pub fn putBytes(self: *Writer, allocator: Allocator, b: []const u8) Allocator.Error!void {
        try self.list.appendSlice(allocator, b);
    }

    pub fn putCompactSize(self: *Writer, allocator: Allocator, v: u64) Allocator.Error!void {
        var tmp: [9]u8 = undefined;
        const w = bitcointx.encodeCompactSize(v, &tmp) catch unreachable; // tmp is always big enough
        try self.list.appendSlice(allocator, w);
    }

    pub fn putVarBytes(self: *Writer, allocator: Allocator, b: []const u8) Allocator.Error!void {
        try self.putCompactSize(allocator, b.len);
        try self.putBytes(allocator, b);
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

/// `testkit.fuzz.seedHex`, aliased so the corpus below reads as the frames it
/// is. A corpus entry is not the frame: `Smith.slice` reads a little-endian
/// `u32` length first, so a raw frame would arrive minus its own first four
/// octets. `testkit/src/fuzz.zig` carries the other two hazards.
const seedHex = @import("testkit").fuzz.seedHex;

test "Reader: fixed-width little-endian reads" {
    const bytes = [_]u8{ 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09 };
    var r: Reader = .{ .bytes = &bytes };
    try testing.expectEqual(@as(u8, 0x01), try r.byte());
    try testing.expectEqual(@as(u16, 0x0302), try r.u16le());
    try testing.expectEqual(@as(u32, 0x07060504), try r.u32le());
    try testing.expectEqual(@as(usize, 2), r.remaining());
}

test "Reader: u16be is network byte order (net_addr's port field)" {
    const bytes = [_]u8{ 0x20, 0x8d }; // port 8333
    var r: Reader = .{ .bytes = &bytes };
    try testing.expectEqual(@as(u16, 8333), try r.u16be());
}

test "Reader: i32le / u64le / i64le" {
    const bytes = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0x80 };
    var r: Reader = .{ .bytes = &bytes };
    try testing.expectEqual(@as(i32, -1), try r.i32le());
    try testing.expectEqual(@as(u64, 0x8000000000000000), try r.u64le());
    try testing.expectEqual(@as(i64, std.math.minInt(i64)), try r.i64le());
}

test "hostile: Reader.takeBytes rejects truncated reads (no panic/OOB)" {
    const bytes = [_]u8{ 0x01, 0x02 };
    var r: Reader = .{ .bytes = &bytes };
    try testing.expectError(error.Truncated, r.takeBytes(3));
}

test "hostile: Reader.varBytes rejects a CompactSize length exceeding remaining bytes" {
    const bytes = [_]u8{ 0xfd, 0x00, 0x01 }; // CompactSize(256), 0 bytes follow
    var r: Reader = .{ .bytes = &bytes };
    try testing.expectError(error.Truncated, r.varBytes());
}

test "Writer/Reader round-trip: le ints, compactSize, varBytes" {
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putU32le(allocator, 0x11223344);
    try w.putU64le(allocator, 0x1122334455667788);
    try w.putCompactSize(allocator, 300);
    try w.putVarBytes(allocator, "hello");

    var r: Reader = .{ .bytes = w.list.items };
    try testing.expectEqual(@as(u32, 0x11223344), try r.u32le());
    try testing.expectEqual(@as(u64, 0x1122334455667788), try r.u64le());
    try testing.expectEqual(@as(u64, 300), try r.compactSize());
    try testing.expectEqualSlices(u8, "hello", try r.varBytes());
    try testing.expectEqual(@as(usize, 0), r.remaining());
}

// ── fuzz: the shared reader chain every message decode runs through ───────
//
// Every message decoder in this module runs its variable-length fields
// through `compactSize`/`varBytes`; this harness drives them directly
// over arbitrary bytes (per-message fuzz harnesses cover the fixed-field
// framing around them).

/// `var_str` bodies, in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// One seed per branch of `bitcointx.decodeCompactSize` — the 1-, 3-, 5- and
/// 9-octet forms — in both its accepted and its `NonMinimal`/`Truncated`
/// shapes, plus the `takeBytes` refusal that follows a well-formed length.
/// A CompactSize prefix is only one octet wide for values under 0xfd, so an
/// undirected byte stream lands in the 0xfd/0xfe/0xff branches 1 time in 85
/// and almost always truncates there without ever reaching `takeBytes`.
const varbytes_seeds = [_][]const u8{
    seedHex("00"), // the empty var_str: length 0, nothing follows
    seedHex("0568656c6c6f"), // "hello", the round-trip test's own var_str
    seedHex("fc" ++ (strRepeat("41", 252))), // 252 'A's: the widest 1-octet length
    seedHex("fdfd00" ++ (strRepeat("41", 253))), // 253 'A's: the narrowest legal 3-octet length
    seedHex("fd0001"), // Truncated: claims 256 octets, none follow
    seedHex("fd0a00"), // NonMinimal: 10 does not need the 3-octet form
    seedHex("fe01000000"), // NonMinimal: 1 in the 5-octet form
    seedHex("fe00000100"), // Truncated: 65536 octets claimed
    seedHex("ff0000000000000000"), // NonMinimal: 0 in the 9-octet form
    seedHex("ff"), // Truncated: a 9-octet prefix with 1 octet present
    seedHex("fd"), // Truncated: a 3-octet prefix with 1 octet present
    seedHex("0568656c"), // Truncated: declares 5, delivers 3
};

const fz = @import("fuzz_test.zig");
const VarBytesMark = fz.Marker(enum { ok, refused });

test "fuzz: compactSize + varBytes never panic on arbitrary bytes" {
    try testing.fuzz({}, fuzzCompactSizeAndVarBytesSmith, .{ .corpus = &varbytes_seeds });
}

test "fuzz driver: BTCP2P_FUZZ (varbytes)" {
    try fz.fuzz_driver.run(fuzzCompactSizeAndVarBytes, .{ .prefix = "BTCP2P_FUZZ", .name = "btcp-varbytes" });
}

test "fuzz harness: varbytes, 500 seeds, reaches every outcome" {
    try VarBytesMark.reach(fuzzCompactSizeAndVarBytes, "btcp-varbytes", 500);
}

fn fuzzCompactSizeAndVarBytesSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzCompactSizeAndVarBytes(std.testing.Smith, smith, testing.allocator);
}

fn fuzzCompactSizeAndVarBytes(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const entries: []const []const u8 = &varbytes_seeds;
    var buf: [256]u8 = undefined;
    // ⚠ One `src.slice` call, never `src.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and the reader was handed an empty slice
    // with the seed sitting unread in `buf`.
    const len: usize = fz.drawInput(S, src, &buf, entries);

    var r: Reader = .{ .bytes = buf[0..len] };
    _ = r.varBytes() catch {
        VarBytesMark.mark(.refused);
        return;
    };
    VarBytesMark.mark(.ok);
}

test "corpus: every var_str seed reaches the reader, and the accepted count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. Two
    // things it holds that no other test does: a seed longer than the harness's
    // buffer reads back EMPTY (`Smith.slice` falls back to the range minimum),
    // which is silent everywhere else; and a corpus where nothing is accepted
    // is a corpus that only exercises the refusal path. Acceptance is not
    // reach, so this pins the number rather than asserting it is > 0.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    for (varbytes_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        var r: Reader = .{ .bytes = buf[0..len] };
        if (r.varBytes()) |_| {
            accepted += 1;
        } else |_| {}
    }
    try testing.expectEqual(varbytes_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 12 non-empty and 0 accepted before the draw
    // was fixed, 12 of 12 and 4 after.
    try testing.expectEqual(@as(usize, 4), accepted);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// Mutation run 2026-12-15: nothing in the codec calls putU16le (ports are big-endian),
// so only a test can pin its byte order. BIP-documented u16 fields elsewhere are LE.
test "Writer.putU16le writes the low octet first" {
    const a = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(a);
    try w.putU16le(a, 0x0102);
    try testing.expectEqualSlices(u8, &.{ 0x02, 0x01 }, w.list.items);
}
