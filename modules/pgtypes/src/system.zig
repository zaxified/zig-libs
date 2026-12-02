// SPDX-License-Identifier: MIT

//! The system catalogs' own types: int2vector, oidvector, pg_snapshot (and
//! the older txid_snapshot, the same on the wire).
//!
//! int2vector / oidvector binary: the array form with one dimension whose
//! lower bound is 0, flags 0 or 1, no NULL, the element type int2 / oid.
//! The server's send writes one dimension of length 0 for an empty vector,
//! which its receive refuses (as it refuses no dimension): an empty vector
//! has no binary form the server takes, only the text ''. Text: the
//! elements separated by one space, nothing for none.
//!
//! pg_snapshot binary: the number of in-progress transactions (i32), xmin and
//! xmax (u64 each), then those transactions (u64 each). Text
//! `xmin:xmax:xip,xip`. The server keeps 1 <= xmin <= xmax and every listed
//! transaction in [xmin, xmax), ascending; text input drops repeats, binary
//! input refuses them. txid_snapshot, the older name, reads the same text,
//! but its binary input takes a transaction equal to xmax and drops repeats.

const std = @import("std");
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const scalar = @import("scalar.zig");
const Error = scalar.Error;
const catalog = @import("gen/types.zig");
const oid = catalog.oid;

fn Vector(comptime T: type, comptime elem_oid: u32) type {
    const Codec = if (T == i16) scalar.int2 else scalar.oid;
    return struct {
        pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)![]const T {
            if (b.len < 12) return error.InvalidBinary;
            const ndim = std.mem.readInt(i32, b[0..4], .big);
            const flags = std.mem.readInt(i32, b[4..8], .big);
            const elem = std.mem.readInt(u32, b[8..12], .big);
            if (elem != elem_oid or (flags != 0 and flags != 1)) return error.InvalidBinary;
            if (ndim != 1 or b.len < 20) return error.InvalidBinary;
            const n = std.mem.readInt(i32, b[12..16], .big);
            const lower = std.mem.readInt(i32, b[16..20], .big);
            if (n < 0 or lower != 0) return error.InvalidBinary;
            const size = @sizeOf(T);
            if (b.len != 20 + @as(usize, @intCast(n)) * (4 + size)) return error.InvalidBinary;
            const out = try gpa.alloc(T, @intCast(n));
            var i: usize = 20;
            for (out) |*o| {
                if (std.mem.readInt(i32, b[i..][0..4], .big) != size) return error.InvalidBinary;
                o.* = std.mem.readInt(T, b[i + 4 ..][0..size], .big);
                i += 4 + size;
            }
            return out;
        }

        pub fn encodeBinary(w: *Writer, items: []const T) Writer.Error!void {
            var hdr: [20]u8 = undefined;
            std.mem.writeInt(i32, hdr[0..4], 1, .big);
            std.mem.writeInt(i32, hdr[4..8], 0, .big);
            std.mem.writeInt(u32, hdr[8..12], elem_oid, .big);
            std.mem.writeInt(i32, hdr[12..16], @intCast(items.len), .big);
            std.mem.writeInt(i32, hdr[16..20], 0, .big);
            try w.writeAll(&hdr);
            for (items) |x| {
                var e: [4 + @sizeOf(T)]u8 = undefined;
                std.mem.writeInt(i32, e[0..4], @sizeOf(T), .big);
                std.mem.writeInt(T, e[4..], x, .big);
                try w.writeAll(&e);
            }
        }

        pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)![]const T {
            if (s.len == 0) return &.{};
            const n = std.mem.countScalar(u8, s, ' ') + 1;
            const out = try gpa.alloc(T, n);
            var it = std.mem.splitScalar(u8, s, ' ');
            for (out) |*o| o.* = try Codec.decodeText(it.next().?);
            return out;
        }

        pub fn formatText(w: *Writer, items: []const T) Writer.Error!void {
            for (items, 0..) |x, i| {
                if (i > 0) try w.writeByte(' ');
                try w.print("{d}", .{x});
            }
        }
    };
}

pub const int2vector = Vector(i16, oid.int2);
pub const oidvector = Vector(u32, oid.oid);

pub const Snapshot = struct {
    xmin: u64,
    xmax: u64,
    /// The transactions in progress, ascending, each in [xmin, xmax).
    xip: []const u64,

    /// Checks the bounds and order, dropping repeats when `dedupe` (else
    /// refusing them); `upto_xmax` lets a transaction equal xmax.
    fn check(s: *Snapshot, xip: []u64, dedupe: bool, upto_xmax: bool) bool {
        if (s.xmin < 1 or s.xmin > s.xmax) return false;
        var n: usize = 0;
        for (xip) |x| {
            if (x < s.xmin or x > s.xmax or (x == s.xmax and !upto_xmax)) return false;
            if (n > 0 and x <= xip[n - 1]) {
                if (x < xip[n - 1] or !dedupe) return false;
                continue;
            }
            xip[n] = x;
            n += 1;
        }
        s.xip = xip[0..n];
        return true;
    }
};

/// pg_snapshot; `txid_snapshot` differs in binary input only.
pub const snapshot = SnapshotCodec(false);
pub const txid_snapshot = SnapshotCodec(true);

fn SnapshotCodec(comptime legacy: bool) type {
    return struct {
        pub fn decodeBinary(gpa: Allocator, b: []const u8) (Error || Allocator.Error)!Snapshot {
            if (b.len < 20) return error.InvalidBinary;
            const n = std.mem.readInt(i32, b[0..4], .big);
            if (n < 0 or b.len != 20 + 8 * @as(usize, @intCast(n))) return error.InvalidBinary;
            const xip = try gpa.alloc(u64, @intCast(n));
            for (xip, 0..) |*x, i| x.* = std.mem.readInt(u64, b[20 + 8 * i ..][0..8], .big);
            var s: Snapshot = .{ .xmin = std.mem.readInt(u64, b[4..12], .big), .xmax = std.mem.readInt(u64, b[12..20], .big), .xip = xip };
            if (!s.check(xip, legacy, legacy)) return error.InvalidBinary;
            return s;
        }

        pub fn encodeBinary(w: *Writer, s: Snapshot) Writer.Error!void {
            var hdr: [20]u8 = undefined;
            std.mem.writeInt(i32, hdr[0..4], @intCast(s.xip.len), .big);
            std.mem.writeInt(u64, hdr[4..12], s.xmin, .big);
            std.mem.writeInt(u64, hdr[12..20], s.xmax, .big);
            try w.writeAll(&hdr);
            for (s.xip) |x| {
                var e: [8]u8 = undefined;
                std.mem.writeInt(u64, &e, x, .big);
                try w.writeAll(&e);
            }
        }

        pub fn decodeText(gpa: Allocator, s: []const u8) (Error || Allocator.Error)!Snapshot {
            var parts = std.mem.splitScalar(u8, s, ':');
            const xmin = scalar.parseDecimal(u64, parts.next().?) orelse return error.InvalidText;
            const xmax = scalar.parseDecimal(u64, parts.next() orelse return error.InvalidText) orelse return error.InvalidText;
            const list = parts.next() orelse return error.InvalidText;
            if (parts.next() != null) return error.InvalidText;
            const n = if (list.len == 0) 0 else std.mem.countScalar(u8, list, ',') + 1;
            const xip = try gpa.alloc(u64, n);
            var it = std.mem.splitScalar(u8, list, ',');
            for (xip) |*x| x.* = scalar.parseDecimal(u64, it.next().?) orelse return error.InvalidText;
            var snap: Snapshot = .{ .xmin = xmin, .xmax = xmax, .xip = xip };
            if (!snap.check(xip, true, false)) return error.InvalidText;
            return snap;
        }

        pub fn formatText(w: *Writer, s: Snapshot) Writer.Error!void {
            try w.print("{d}:{d}:", .{ s.xmin, s.xmax });
            for (s.xip, 0..) |x, i| {
                if (i > 0) try w.writeByte(',');
                try w.print("{d}", .{x});
            }
        }
    };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "int2vector, oidvector: the server's forms (observed with int2vectorsend/oidvectorsend)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bin = "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x15\x00\x00\x00\x03\x00\x00\x00\x00" ++
        "\x00\x00\x00\x02\x00\x01\x00\x00\x00\x02\x00\x02\x00\x00\x00\x02\xff\xfd";
    const v = try int2vector.decodeBinary(a, bin);
    try testing.expectEqualSlices(i16, &.{ 1, 2, -3 }, v);
    var aw: Writer.Allocating = .init(a);
    try int2vector.formatText(&aw.writer, v);
    try testing.expectEqualStrings("1 2 -3", aw.written());
    aw.clearRetainingCapacity();
    try int2vector.encodeBinary(&aw.writer, try int2vector.decodeText(a, "1 2 -3"));
    try testing.expectEqualSlices(u8, bin, aw.written());
    // Empty: one dimension of length 0.
    aw.clearRetainingCapacity();
    try int2vector.encodeBinary(&aw.writer, &.{});
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x15\x00\x00\x00\x00\x00\x00\x00\x00", aw.written());
    try testing.expectEqualSlices(u32, &.{ 1, 4294967295 }, try oidvector.decodeText(a, "1 4294967295"));
    try testing.expectError(error.InvalidText, int2vector.decodeText(a, "1  2"));
    // No dimension: refused (the server's receive does; its send never writes it).
    try testing.expectError(error.InvalidBinary, int2vector.decodeBinary(a, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x15"));
    // Lower bound 1, element int4.
    try testing.expectError(error.InvalidBinary, int2vector.decodeBinary(a, "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x15\x00\x00\x00\x00\x00\x00\x00\x01"));
    try testing.expectError(error.InvalidBinary, int2vector.decodeBinary(a, "\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x17\x00\x00\x00\x00\x00\x00\x00\x00"));
}

test "pg_snapshot: the server's forms and its rules (observed)" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const bin = "\x00\x00\x00\x03" ++ "\x00\x00\x00\x00\x00\x00\x00\x0a" ++ "\x00\x00\x00\x00\x00\x00\x00\x14" ++
        "\x00\x00\x00\x00\x00\x00\x00\x0a" ++ "\x00\x00\x00\x00\x00\x00\x00\x0c" ++ "\x00\x00\x00\x00\x00\x00\x00\x0f";
    const s = try snapshot.decodeBinary(a, bin);
    var aw: Writer.Allocating = .init(a);
    try snapshot.formatText(&aw.writer, s);
    try testing.expectEqualStrings("10:20:10,12,15", aw.written());
    aw.clearRetainingCapacity();
    try snapshot.encodeBinary(&aw.writer, try snapshot.decodeText(a, "10:20:10,12,15"));
    try testing.expectEqualSlices(u8, bin, aw.written());
    for ([_][]const u8{ "10:20:9", "10:20:20", "20:10:", "0:5:", "10:20:15,12", "10:20", "1:1:x" }) |t|
        try testing.expectError(error.InvalidText, snapshot.decodeText(a, t));
    try testing.expectEqual(@as(u64, 1), (try snapshot.decodeText(a, "1:1:")).xmax);
    // Text drops a repeat; pg_snapshot's binary refuses it, txid_snapshot's
    // drops it and takes a transaction equal to xmax.
    try testing.expectEqualSlices(u64, &.{12}, (try snapshot.decodeText(a, "10:20:12,12")).xip);
    const rep2 = "\x00\x00\x00\x02" ++ "\x00\x00\x00\x00\x00\x00\x00\x0a" ++ "\x00\x00\x00\x00\x00\x00\x00\x14" ++
        "\x00\x00\x00\x00\x00\x00\x00\x14" ++ "\x00\x00\x00\x00\x00\x00\x00\x14";
    try testing.expectError(error.InvalidBinary, snapshot.decodeBinary(a, rep2));
    try testing.expectEqualSlices(u64, &.{20}, (try txid_snapshot.decodeBinary(a, rep2)).xip);
}
