// SPDX-License-Identifier: MIT

//! The live server's pgoutput stream, replayed with no server: what
//! `tools/interop.zig --capture` recorded from PostgreSQL 19.0 (a
//! `streaming = parallel`, two-phase slot over the interop workload; each
//! message with a 4-byte big-endian length; inserts of a streamed
//! transaction past its third left out). The interop program checks the
//! whole decoded stream against the workload; this holds the decoder to the
//! same bytes in the lane that runs everywhere.

const std = @import("std");
const testing = std.testing;
const pgoutput = @import("pgoutput.zig");

const recording = @embedFile("testdata/pgoutput.bin");

test "replay: every recorded message decodes, and says what the workload did" {
    var dec: pgoutput.Decoder = .{};
    var rels: pgoutput.RelationCache = .init(testing.allocator);
    defer rels.deinit();

    var n: usize = 0;
    var begins: usize = 0;
    var commits: usize = 0;
    var toast = false;
    var key_change = false;
    var full_delete = false;
    var truncated = false;
    var origin = false;
    var mood_type = false;
    var prepared: [2]bool = .{ false, false };
    var resolved: [2]bool = .{ false, false };
    var stream_commits: usize = 0;
    var stream_aborts: usize = 0;
    var markers: usize = 0;

    var rest: []const u8 = recording;
    while (rest.len != 0) {
        try testing.expect(rest.len >= 4);
        const len = std.mem.readInt(u32, rest[0..4], .big);
        const msg = rest[4..][0..len];
        rest = rest[4 + len ..];
        n += 1;
        switch (try dec.decode(msg)) {
            .begin => begins += 1,
            .commit => commits += 1,
            .relation => |r| try rels.put(&r),
            .type => |t| mood_type = mood_type or (std.mem.eql(u8, t.namespace, "public") and std.mem.eql(u8, t.name, "mood")),
            .origin => |o| origin = origin or std.mem.eql(u8, o.name, "node_x"),
            .insert => |ins| {
                const e = rels.get(ins.relation).?;
                try testing.expectEqual(e.columns.len, ins.new.ncolumns);
            },
            .update => |u| {
                const e = rels.get(u.relation).?;
                if (std.mem.eql(u8, e.name, "toasty"))
                    toast = toast or u.new.get(e.columnIndex("big").?).? == .unchanged_toast;
                if (std.mem.eql(u8, e.name, "t1") and u.old_kind == .key) {
                    try testing.expectEqualStrings("2", u.old.?.get(0).?.text);
                    try testing.expectEqualStrings("10", u.new.get(0).?.text);
                    key_change = true;
                }
            },
            .delete => |d| {
                const e = rels.get(d.relation).?;
                if (std.mem.eql(u8, e.name, "tfull")) {
                    try testing.expectEqual(pgoutput.OldKind.full, d.old_kind);
                    try testing.expectEqualStrings("y", d.old.get(1).?.text);
                    full_delete = true;
                }
            },
            .truncate => |t| {
                try testing.expect(t.cascade and t.restart_identity);
                try testing.expectEqual(@as(u32, 2), t.nrelations);
                var names: [2][]const u8 = undefined;
                for (&names, 0..) |*nm, i| nm.* = rels.get(t.relation(i).?).?.name;
                std.mem.sort([]const u8, &names, {}, struct {
                    fn lt(_: void, a: []const u8, b: []const u8) bool {
                        return std.mem.order(u8, a, b) == .lt;
                    }
                }.lt);
                try testing.expectEqualStrings("t2", names[0]);
                try testing.expectEqualStrings("t3", names[1]);
                truncated = true;
            },
            .message => |m| {
                if (std.mem.eql(u8, m.prefix, "pfx")) try testing.expectEqualStrings(if (m.transactional) "tx" else "nontx", m.content);
                if (std.mem.eql(u8, m.prefix, "end") or std.mem.eql(u8, m.prefix, "live")) markers += 1;
            },
            .begin_prepare => {},
            .prepare => |p| prepared[gidIndex(p.gid)] = true,
            .commit_prepared => |c| {
                try testing.expectEqualStrings("g1", c.gid);
                resolved[0] = true;
            },
            .rollback_prepared => |r| {
                try testing.expectEqualStrings("g2", r.gid);
                resolved[1] = true;
            },
            .stream_commit => stream_commits += 1,
            .stream_abort => |a| {
                // `streaming = parallel`: the abort carries its position.
                try testing.expect(a.abort_lsn != null and a.abort_time != null);
                try testing.expectEqual(a.xid, a.subxid);
                stream_aborts += 1;
            },
            .stream_start, .stream_stop, .stream_prepare => {},
        }
    }
    try testing.expect(n > 50);
    try testing.expectEqual(begins, commits);
    try testing.expect(begins >= 10);
    try testing.expect(toast and key_change and full_delete and truncated and origin and mood_type);
    try testing.expect(prepared[0] and prepared[1] and resolved[0] and resolved[1]);
    try testing.expectEqual(@as(usize, 1), stream_commits);
    try testing.expectEqual(@as(usize, 1), stream_aborts);
    // `end`, the other slot's `live` and this slot's.
    try testing.expectEqual(@as(usize, 3), markers);
    try testing.expect(!dec.in_stream);
}

fn gidIndex(gid: []const u8) usize {
    return if (std.mem.eql(u8, gid, "g1")) 0 else 1;
}
