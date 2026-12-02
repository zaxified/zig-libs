// SPDX-License-Identifier: MIT

//! Replays the transcripts `tools/interop.zig --capture` recorded from the
//! live server (E2: the same checks, no server).
//!
//!   - `testdata/values.tsv`: `oid<TAB>text hex<TAB>binary hex`, one value
//!     the server returned in both formats;
//!   - `testdata/recv.tsv`: `oid<TAB>bytes hex<TAB>text hex`, random bytes
//!     sent as a binary parameter and the server's text of them, or `-` when
//!     its receive function refused them.

const std = @import("std");
const testing = std.testing;
const pgtypes = @import("root.zig");

const values_tsv = @embedFile("testdata/values.tsv");
const recv_tsv = @embedFile("testdata/recv.tsv");

fn unhex(a: std.mem.Allocator, h: []const u8) ![]u8 {
    const out = try a.alloc(u8, h.len / 2);
    _ = try std.fmt.hexToBytes(out, h);
    return out;
}

fn textOf(a: std.mem.Allocator, v: pgtypes.Value) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try pgtypes.formatText(&w.writer, v);
    return w.written();
}

fn binOf(a: std.mem.Allocator, v: pgtypes.Value) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try pgtypes.encodeBinary(&w.writer, v);
    return w.written();
}

test "replay values: decode(binary) formats to the server's text and encodes to its binary; decode(text) agrees" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var n: usize = 0;
    var lines = std.mem.splitScalar(u8, values_tsv, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const t = try std.fmt.parseInt(u32, f.next().?, 10);
        const text = try unhex(a, f.next().?);
        const bin = try unhex(a, f.next().?);
        const vb = try pgtypes.decode(a, t, .binary, bin);
        const vt = try pgtypes.decode(a, t, .text, text);
        try testing.expectEqualSlices(u8, bin, try binOf(a, vb));
        n += 1;
        if (pgtypes.isReg(t)) {
            // An OID in binary, a name in text.
            try testing.expect(vb == .oid and vt == .text);
            continue;
        }
        try testing.expectEqualStrings(text, try textOf(a, vb));
        try testing.expectEqualSlices(u8, bin, try binOf(a, vt));
    }
    try testing.expect(n > 0);
}

test "replay receive: random bytes are accepted or refused as the server's receive function did" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var n: usize = 0;
    var refused: usize = 0;
    var lines = std.mem.splitScalar(u8, recv_tsv, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const t = try std.fmt.parseInt(u32, f.next().?, 10);
        const bytes = try unhex(a, f.next().?);
        const theirs = f.next().?;
        n += 1;
        if (std.mem.eql(u8, theirs, "-")) {
            refused += 1;
            if (pgtypes.decode(a, t, .binary, bytes)) |_| {
                std.debug.print("accepted, the server refused: oid {d} {x}\n", .{ t, bytes });
                return error.TestUnexpectedResult;
            } else |_| {}
            continue;
        }
        const v = try pgtypes.decode(a, t, .binary, bytes);
        if (pgtypes.isReg(t)) continue; // its text is a name
        try testing.expectEqualStrings(try unhex(a, theirs), try textOf(a, v));
    }
    // Both verdicts are represented.
    try testing.expect(refused > 0 and refused < n);
}
