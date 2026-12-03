// SPDX-License-Identifier: MIT

//! Replays the transcripts `tools/interop.zig --capture` recorded from the
//! live server (E2: the same checks, no server).
//!
//!   - `testdata/values.tsv`: `oid<TAB>text hex<TAB>binary hex`, one value
//!     the server returned in both formats;
//!   - `testdata/recv.tsv`: `oid<TAB>bytes hex<TAB>text hex`, random bytes
//!     sent as a binary parameter and the server's text of them, or `-` when
//!     its receive function refused them;
//!   - `testdata/types.tsv`: the user-defined types the oracle created, as
//!     its `Registry` loaded them (`oid<TAB>name<TAB>kind<TAB>…`).

const std = @import("std");
const testing = std.testing;
const pgtypes = @import("root.zig");

pub const values_tsv = @embedFile("testdata/values.tsv");
pub const recv_tsv = @embedFile("testdata/recv.tsv");
const types_tsv = @embedFile("testdata/types.tsv");

fn loadRegistry() !pgtypes.Registry {
    return loadRegistryIn(testing.allocator);
}

/// The registry `types.tsv` records (also the fuzz harnesses').
pub fn loadRegistryIn(gpa: std.mem.Allocator) !pgtypes.Registry {
    var reg: pgtypes.Registry = .init(gpa);
    errdefer reg.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var list: std.ArrayList(pgtypes.Registry.UserType) = .empty;
    var lines = std.mem.splitScalar(u8, types_tsv, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const o = try std.fmt.parseInt(u32, f.next().?, 10);
        const name = f.next().?;
        const kind = f.next().?;
        const delim = f.next().?;
        if (delim.len != 1) return error.BadDelimiter;
        const K = pgtypes.Registry.Kind;
        const k: K = if (std.mem.eql(u8, kind, "enumeration")) blk: {
            var l: std.ArrayList([]const u8) = .empty;
            while (f.next()) |x| try l.append(a, x);
            break :blk .{ .enumeration = l.items };
        } else if (std.mem.eql(u8, kind, "composite")) blk: {
            var l: std.ArrayList(pgtypes.Registry.Attribute) = .empty;
            while (f.next()) |x| {
                const colon = std.mem.lastIndexOfScalar(u8, x, ':').?;
                try l.append(a, .{ .name = x[0..colon], .type = try std.fmt.parseInt(u32, x[colon + 1 ..], 10) });
            }
            break :blk .{ .composite = l.items };
        } else if (std.mem.eql(u8, kind, "extension")) blk: {
            break :blk .{ .extension = pgtypes.extension.Extension.fromName(f.next().?) orelse return error.UnknownKind };
        } else if (std.mem.eql(u8, kind, "range")) blk: {
            const sub = try std.fmt.parseInt(u32, f.next().?, 10);
            break :blk .{ .range = .{ .sub = sub, .canonical = std.mem.eql(u8, f.next().?, "1") } };
        } else blk: {
            const x = try std.fmt.parseInt(u32, f.next().?, 10);
            if (std.mem.eql(u8, kind, "domain")) break :blk .{ .domain = x };
            if (std.mem.eql(u8, kind, "array")) break :blk .{ .array = x };
            if (std.mem.eql(u8, kind, "multirange")) break :blk .{ .multirange = x };
            return error.UnknownKind;
        };
        try list.append(a, .{ .oid = o, .name = name, .kind = k, .delim = delim[0] });
    }
    try reg.addMany(list.items);
    return reg;
}

fn emptyVector(v: pgtypes.Value) bool {
    return switch (v) {
        .int2vector => |x| x.len == 0,
        .oidvector => |x| x.len == 0,
        else => false,
    };
}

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
    var reg = try loadRegistry();
    defer reg.deinit();
    var n: usize = 0;
    var lines = std.mem.splitScalar(u8, values_tsv, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const t = try std.fmt.parseInt(u32, f.next().?, 10);
        const text = try unhex(a, f.next().?);
        const bin = try unhex(a, f.next().?);
        n += 1;
        // No codec: the text passes through and formats back unchanged.
        if (!reg.supports(t)) {
            try testing.expectEqualStrings(text, try textOf(a, try reg.decode(a, t, .text, text)));
            continue;
        }
        const vb = try reg.decode(a, t, .binary, bin);
        try testing.expectEqualSlices(u8, bin, try binOf(a, vb));
        // reg*: an OID in binary, a name in text; money: the locale's text.
        if (!reg.textIsServers(t)) continue;
        try testing.expectEqualStrings(text, try textOf(a, vb));
        // An anonymous record's text does not name its field types, anyarray's
        // not its element type.
        if (t == pgtypes.oid.record or t == pgtypes.oid.anyarray) continue;
        const is_query = t == pgtypes.oid.tsquery or t == pgtypes.oid._tsquery;
        // The server's text input refuses its own text of a long run of `!`.
        const vt = reg.decode(a, t, .text, text) catch |e| {
            if (is_query and e == error.InvalidText and std.mem.indexOf(u8, text, &@as([30]u8, @splat('!'))) != null) continue;
            return e;
        };
        // A tsquery's text does not say how `&` and `|` group.
        if (is_query and !std.mem.eql(u8, bin, try binOf(a, vt))) {
            try testing.expectEqualStrings(text, try textOf(a, vt));
            continue;
        }
        try testing.expectEqualSlices(u8, bin, try binOf(a, vt));
    }
    try testing.expect(n > 0);
}

test "replay receive: random bytes are accepted or refused as the server's receive function did" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reg = try loadRegistry();
    defer reg.deinit();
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
            if (reg.decode(a, t, .binary, bytes)) |v| {
                // The server's send writes an empty vector its receive refuses.
                if (emptyVector(v)) continue;
                std.debug.print("accepted, the server refused: oid {d} {x}\n", .{ t, bytes });
                return error.TestUnexpectedResult;
            } else |_| {}
            continue;
        }
        const v = try reg.decode(a, t, .binary, bytes);
        if (!reg.textIsServers(t)) continue; // a name, or the locale's money
        try testing.expectEqualStrings(try unhex(a, theirs), try textOf(a, v));
    }
    // Both verdicts are represented.
    try testing.expect(refused > 0 and refused < n);
}
