// SPDX-License-Identifier: MIT

//! `pgoutput.Decoder` over messages built field by field from the
//! documentation's "Logical Replication Message Formats" (the live server's
//! own stream is `replay_test.zig`'s, recorded by `tools/interop.zig`).

const std = @import("std");
const testing = std.testing;
const pgoutput = @import("pgoutput.zig");
const Decoder = pgoutput.Decoder;
const Lsn = @import("lsn.zig").Lsn;

/// A message assembled from big-endian integers, bytes and C strings.
const B = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    fn u8_(b: *B, v: u8) *B {
        b.buf[b.len] = v;
        b.len += 1;
        return b;
    }
    fn int(b: *B, comptime T: type, v: T) *B {
        std.mem.writeInt(T, b.buf[b.len..][0..@sizeOf(T)], v, .big);
        b.len += @sizeOf(T);
        return b;
    }
    fn bytes(b: *B, s: []const u8) *B {
        @memcpy(b.buf[b.len..][0..s.len], s);
        b.len += s.len;
        return b;
    }
    fn cstr(b: *B, s: []const u8) *B {
        return b.bytes(s).u8_(0);
    }
    fn text(b: *B, s: []const u8) *B {
        return b.u8_('t').int(u32, @intCast(s.len)).bytes(s);
    }
    fn get(b: *const B) []const u8 {
        return b.buf[0..b.len];
    }
};

test "Begin, Commit, Origin" {
    var d: Decoder = .{};
    var b: B = .{};
    const begin = (try d.decode(b.u8_('B').int(u64, 0x1_0000_0010).int(i64, 123).int(u32, 742).get())).begin;
    try testing.expectEqual(@as(u64, 0x1_0000_0010), begin.final_lsn.toInt());
    try testing.expectEqual(@as(i64, 123), begin.commit_time);
    try testing.expectEqual(@as(u32, 742), begin.xid);
    b = .{};
    const commit = (try d.decode(b.u8_('C').u8_(0).int(u64, 7).int(u64, 8).int(i64, -9).get())).commit;
    try testing.expectEqual(@as(u64, 7), commit.commit_lsn.toInt());
    try testing.expectEqual(@as(u64, 8), commit.end_lsn.toInt());
    try testing.expectEqual(@as(i64, -9), commit.commit_time);
    b = .{};
    const origin = (try d.decode(b.u8_('O').int(u64, 5).cstr("node_a").get())).origin;
    try testing.expectEqualStrings("node_a", origin.name);
}

test "Relation: columns with key flag, type and modifier; the cache keeps a copy" {
    var d: Decoder = .{};
    var b: B = .{};
    _ = b.u8_('R').int(u32, 16384).cstr("public").cstr("t").u8_('d').int(i16, 2);
    _ = b.u8_(1).cstr("id").int(u32, 23).int(i32, -1);
    _ = b.u8_(0).cstr("name").int(u32, 1043).int(i32, 68);
    const rel = (try d.decode(b.get())).relation;
    try testing.expectEqual(@as(?u32, null), rel.xid);
    try testing.expectEqual(@as(u32, 16384), rel.oid);
    try testing.expectEqualStrings("public", rel.namespace);
    try testing.expectEqualStrings("t", rel.name);
    try testing.expectEqual(pgoutput.ReplicaIdentity.default, rel.replica_identity);
    var it = rel.columns();
    const c0 = it.next().?;
    try testing.expect(c0.key);
    try testing.expectEqualStrings("id", c0.name);
    try testing.expectEqual(@as(u32, 23), c0.type_oid);
    const c1 = it.next().?;
    try testing.expect(!c1.key);
    try testing.expectEqual(@as(i32, 68), c1.type_modifier);
    try testing.expectEqual(@as(?pgoutput.Column, null), it.next());

    var cache: pgoutput.RelationCache = .init(testing.allocator);
    defer cache.deinit();
    try cache.put(&rel);
    // The cached copy outlives the message.
    @memset(&b.buf, 0xAA);
    const e = cache.get(16384).?;
    try testing.expectEqualStrings("t", e.name);
    try testing.expectEqualStrings("name", e.columns[1].name);
    try testing.expectEqual(@as(?usize, 1), e.columnIndex("name"));
    // A new description replaces the old one.
    b = .{};
    _ = b.u8_('R').int(u32, 16384).cstr("public").cstr("t2").u8_('f').int(i16, 0);
    try cache.put(&(try d.decode(b.get())).relation);
    try testing.expectEqualStrings("t2", cache.get(16384).?.name);
    try testing.expectEqual(@as(usize, 0), cache.get(16384).?.columns.len);
    try testing.expectEqual(@as(?*const pgoutput.RelationCache.Entry, null), cache.get(1));
}

test "Insert, Update with and without the old row, Delete: values of every kind" {
    var d: Decoder = .{};
    var b: B = .{};
    _ = b.u8_('I').int(u32, 16384).u8_('N').int(i16, 4).text("1").u8_('n').u8_('u');
    _ = b.u8_('b').int(u32, 2).bytes("\x00\x07");
    const ins = (try d.decode(b.get())).insert;
    try testing.expectEqual(@as(u32, 16384), ins.relation);
    var vals = ins.new.values();
    try testing.expectEqualStrings("1", vals.next().?.text);
    try testing.expectEqual(pgoutput.Value.null, vals.next().?);
    try testing.expectEqual(pgoutput.Value.unchanged_toast, vals.next().?);
    try testing.expectEqualSlices(u8, "\x00\x07", vals.next().?.binary);
    try testing.expectEqual(@as(?pgoutput.Value, null), vals.next());
    try testing.expectEqualStrings("1", ins.new.get(0).?.text);
    try testing.expectEqual(@as(?pgoutput.Value, null), ins.new.get(4));

    b = .{};
    const plain = (try d.decode(b.u8_('U').int(u32, 1).u8_('N').int(i16, 1).text("x").get())).update;
    try testing.expectEqual(@as(?pgoutput.Tuple, null), plain.old);
    try testing.expectEqual(@as(?pgoutput.OldKind, null), plain.old_kind);
    try testing.expectEqualStrings("x", plain.new.get(0).?.text);
    for ([_]struct { tag: u8, kind: pgoutput.OldKind }{ .{ .tag = 'K', .kind = .key }, .{ .tag = 'O', .kind = .full } }) |k| {
        b = .{};
        const up = (try d.decode(b.u8_('U').int(u32, 1).u8_(k.tag).int(i16, 1).text("old").u8_('N').int(i16, 1).text("new").get())).update;
        try testing.expectEqual(k.kind, up.old_kind.?);
        try testing.expectEqualStrings("old", up.old.?.get(0).?.text);
        try testing.expectEqualStrings("new", up.new.get(0).?.text);
        b = .{};
        const del = (try d.decode(b.u8_('D').int(u32, 2).u8_(k.tag).int(i16, 1).text("gone").get())).delete;
        try testing.expectEqual(k.kind, del.old_kind);
        try testing.expectEqualStrings("gone", del.old.get(0).?.text);
    }
}

test "Truncate, Type, logical Message" {
    var d: Decoder = .{};
    var b: B = .{};
    const tr = (try d.decode(b.u8_('T').int(u32, 2).u8_(3).int(u32, 10).int(u32, 11).get())).truncate;
    try testing.expect(tr.cascade and tr.restart_identity);
    try testing.expectEqual(@as(u32, 2), tr.nrelations);
    try testing.expectEqual(@as(u32, 11), tr.relation(1).?);
    try testing.expectEqual(@as(?u32, null), tr.relation(2));
    b = .{};
    const ty = (try d.decode(b.u8_('Y').int(u32, 70000).cstr("public").cstr("mood").get())).type;
    try testing.expectEqualStrings("mood", ty.name);
    b = .{};
    const m = (try d.decode(b.u8_('M').u8_(1).int(u64, 99).cstr("app").int(u32, 3).bytes("a\x00b").get())).message;
    try testing.expect(m.transactional);
    try testing.expectEqualStrings("app", m.prefix);
    try testing.expectEqualSlices(u8, "a\x00b", m.content);
}

test "streaming: xid on data messages only between Stream Start and Stop; commit and both abort forms" {
    var d: Decoder = .{};
    var b: B = .{};
    const st = (try d.decode(b.u8_('S').int(u32, 900).u8_(1).get())).stream_start;
    try testing.expectEqual(@as(u32, 900), st.xid);
    try testing.expect(st.first_segment and d.in_stream);
    // Inside: every data message starts with the xid.
    b = .{};
    try testing.expectEqual(@as(?u32, 900), (try d.decode(b.u8_('I').int(u32, 900).int(u32, 5).u8_('N').int(i16, 0).get())).insert.xid);
    b = .{};
    try testing.expectEqual(@as(?u32, 901), (try d.decode(b.u8_('R').int(u32, 901).int(u32, 5).cstr("s").cstr("t").u8_('n').int(i16, 0).get())).relation.xid);
    b = .{};
    try testing.expectEqual(@as(?u32, 900), (try d.decode(b.u8_('M').int(u32, 900).u8_(0).int(u64, 1).cstr("p").int(u32, 0).get())).message.xid);
    b = .{};
    try testing.expectEqual(@as(?u32, 900), (try d.decode(b.u8_('T').int(u32, 900).int(u32, 0).u8_(0).get())).truncate.xid);
    // The same Insert without its xid is now short.
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('I').int(u32, 5).u8_('N').int(i16, 0).get()));
    try testing.expectError(error.StreamOutOfOrder, d.decode("S\x00\x00\x00\x01\x00"));
    try testing.expectEqual(pgoutput.Message.stream_stop, try d.decode("E"));
    try testing.expect(!d.in_stream);
    try testing.expectError(error.StreamOutOfOrder, d.decode("E"));
    // Outside again: no xid.
    b = .{};
    try testing.expectEqual(@as(?u32, null), (try d.decode(b.u8_('I').int(u32, 5).u8_('N').int(i16, 0).get())).insert.xid);

    b = .{};
    const sc = (try d.decode(b.u8_('c').int(u32, 900).u8_(0).int(u64, 10).int(u64, 11).int(i64, 12).get())).stream_commit;
    try testing.expectEqual(@as(u32, 900), sc.xid);
    try testing.expectEqual(@as(u64, 11), sc.end_lsn.toInt());
    b = .{};
    const a1 = (try d.decode(b.u8_('A').int(u32, 900).int(u32, 901).get())).stream_abort;
    try testing.expectEqual(@as(?Lsn, null), a1.abort_lsn);
    b = .{};
    const a2 = (try d.decode(b.u8_('A').int(u32, 900).int(u32, 901).int(u64, 77).int(i64, 78).get())).stream_abort;
    try testing.expectEqual(@as(u64, 77), a2.abort_lsn.?.toInt());
    try testing.expectEqual(@as(i64, 78), a2.abort_time.?);
    // A parallel abort cut between its fields.
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('A').int(u32, 900).int(u32, 901).int(u64, 77).get()));
}

test "two-phase: Begin Prepare, Prepare, Commit Prepared, Rollback Prepared, Stream Prepare" {
    var d: Decoder = .{};
    var b: B = .{};
    const bp = (try d.decode(b.u8_('b').int(u64, 1).int(u64, 2).int(i64, 3).int(u32, 4).cstr("gid-1").get())).begin_prepare;
    try testing.expectEqualStrings("gid-1", bp.gid);
    try testing.expectEqual(@as(u32, 4), bp.xid);
    b = .{};
    const p = (try d.decode(b.u8_('P').u8_(0).int(u64, 1).int(u64, 2).int(i64, 3).int(u32, 4).cstr("g").get())).prepare;
    try testing.expectEqual(@as(u64, 2), p.end_lsn.toInt());
    b = .{};
    const sp = (try d.decode(b.u8_('p').u8_(0).int(u64, 1).int(u64, 2).int(i64, 3).int(u32, 4).cstr("g").get())).stream_prepare;
    try testing.expectEqualStrings("g", sp.gid);
    b = .{};
    const cp = (try d.decode(b.u8_('K').u8_(0).int(u64, 5).int(u64, 6).int(i64, 7).int(u32, 8).cstr("g").get())).commit_prepared;
    try testing.expectEqual(@as(u64, 5), cp.commit_lsn.toInt());
    b = .{};
    const rp = (try d.decode(b.u8_('r').u8_(0).int(u64, 5).int(u64, 6).int(i64, 7).int(i64, 8).int(u32, 9).cstr("g").get())).rollback_prepared;
    try testing.expectEqual(@as(u64, 6), rp.rollback_end_lsn.toInt());
    try testing.expectEqual(@as(i64, 8), rp.rollback_time);
    try testing.expectEqual(@as(u32, 9), rp.xid);
}

test "malformed: every message cut short or with bytes left over is refused, never a panic" {
    var msgs: [16]B = @splat(.{});
    const all = [_][]const u8{
        msgs[0].u8_('B').int(u64, 1).int(i64, 2).int(u32, 3).get(),
        msgs[1].u8_('C').u8_(0).int(u64, 1).int(u64, 2).int(i64, 3).get(),
        msgs[2].u8_('O').int(u64, 1).cstr("o").get(),
        msgs[3].u8_('R').int(u32, 1).cstr("s").cstr("t").u8_('d').int(i16, 1).u8_(0).cstr("c").int(u32, 25).int(i32, -1).get(),
        msgs[4].u8_('Y').int(u32, 1).cstr("s").cstr("t").get(),
        msgs[5].u8_('I').int(u32, 1).u8_('N').int(i16, 2).text("ab").u8_('n').get(),
        msgs[6].u8_('U').int(u32, 1).u8_('O').int(i16, 1).text("a").u8_('N').int(i16, 1).text("b").get(),
        msgs[7].u8_('D').int(u32, 1).u8_('K').int(i16, 1).u8_('b').int(u32, 1).bytes("z").get(),
        msgs[8].u8_('T').int(u32, 1).u8_(1).int(u32, 9).get(),
        msgs[9].u8_('M').u8_(0).int(u64, 1).cstr("p").int(u32, 2).bytes("xy").get(),
        msgs[10].u8_('c').int(u32, 1).u8_(0).int(u64, 1).int(u64, 2).int(i64, 3).get(),
        msgs[11].u8_('b').int(u64, 1).int(u64, 2).int(i64, 3).int(u32, 4).cstr("g").get(),
        msgs[12].u8_('K').u8_(0).int(u64, 1).int(u64, 2).int(i64, 3).int(u32, 4).cstr("g").get(),
        msgs[13].u8_('r').u8_(0).int(u64, 1).int(u64, 2).int(i64, 3).int(i64, 4).int(u32, 5).cstr("g").get(),
    };
    for (all) |m| {
        var d: Decoder = .{};
        _ = try d.decode(m);
        for (0..m.len) |n| {
            var d2: Decoder = .{};
            if (d2.decode(m[0..n])) |_| return error.TestUnexpectedResult else |e| switch (e) {
                error.MalformedMessage => {},
                else => return error.TestUnexpectedResult,
            }
        }
        var longer: [600]u8 = undefined;
        @memcpy(longer[0..m.len], m);
        longer[m.len] = 0;
        var d3: Decoder = .{};
        try testing.expectError(error.MalformedMessage, d3.decode(longer[0 .. m.len + 1]));
    }
    var d: Decoder = .{};
    try testing.expectError(error.UnknownMessage, d.decode("Z"));
    var b: B = .{};
    // A negative column count, an unknown value kind, a bad old-row tag.
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('I').int(u32, 1).u8_('N').int(i16, -1).get()));
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('I').int(u32, 1).u8_('N').int(i16, 1).u8_('x').get()));
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('D').int(u32, 1).u8_('N').int(i16, 0).get()));
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('I').int(u32, 1).u8_('K').int(i16, 0).get()));
    // Flag bits the format does not define are ignored (as the server's
    // own subscriber does): Truncate, a column, a logical message, Stream Start.
    b = .{};
    const tr = (try d.decode(b.u8_('T').int(u32, 0).u8_(6).get())).truncate;
    try testing.expect(!tr.cascade and tr.restart_identity);
    b = .{};
    const rel = (try d.decode(b.u8_('R').int(u32, 7).cstr("s").cstr("t").u8_('d').int(i16, 1).u8_(3).cstr("c").int(u32, 23).int(i32, -1).get())).relation;
    var cols = rel.columns();
    try testing.expect(cols.next().?.key);
    b = .{};
    try testing.expect((try d.decode(b.u8_('M').u8_(0x81).int(u64, 1).cstr("p").int(u32, 0).get())).message.transactional);
    b = .{};
    try testing.expect(!(try d.decode(b.u8_('S').int(u32, 9).u8_(2).get())).stream_start.first_segment);
    d.reset();
    // A count larger than the message.
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('T').int(u32, 0x4000_0000).u8_(0).get()));
    // A value whose length runs past the message.
    b = .{};
    try testing.expectError(error.MalformedMessage, d.decode(b.u8_('I').int(u32, 1).u8_('N').int(i16, 1).u8_('t').int(u32, 0xffff_ffff).get()));
    // An error leaves the stream state as it was.
    try testing.expect(!d.in_stream);
}
