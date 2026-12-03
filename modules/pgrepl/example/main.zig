// SPDX-License-Identifier: MIT

//! What a logical-replication consumer does with `pgrepl`, without a server:
//! the START_REPLICATION and BASE_BACKUP texts it would send, then a
//! transaction as the server streams it (CopyData messages: XLogData
//! carrying pgoutput Begin, Relation, Insert, Commit, and a keepalive that
//! asks for a reply), decoded into typed rows, and the standby status the
//! consumer answers with. A timeline history file read line by line closes
//! it. Against a live server the same messages come from
//! `pgrepl.startReplication(c, …)`'s `CopyBoth.next()`.
//!
//!   zig build run-example-pgrepl

const std = @import("std");
const pgrepl = @import("pgrepl");
const pgtypes = @import("pgtypes");

const Lsn = pgrepl.Lsn;
const pgoutput = pgrepl.pgoutput;
const W = std.Io.Writer;

// ── what the server would send (big-endian, as on the wire) ─────────────────

fn int(w: *W, comptime T: type, v: T) !void {
    try w.writeInt(T, v, .big);
}

fn cstr(w: *W, s: []const u8) !void {
    try w.writeAll(s);
    try w.writeByte(0);
}

/// One XLogData CopyData message around a pgoutput message.
fn xlog(buf: []u8, at: Lsn, end: Lsn, payload: []const u8) ![]const u8 {
    var w: W = .fixed(buf);
    try w.writeByte('w');
    try int(&w, u64, at.toInt());
    try int(&w, u64, end.toInt());
    try int(&w, i64, 0);
    try w.writeAll(payload);
    return w.buffered();
}

fn textValue(w: *W, s: []const u8) !void {
    try w.writeByte('t');
    try int(w, u32, @intCast(s.len));
    try w.writeAll(s);
}

const rel_oid = 16385;

/// The transaction: `INSERT INTO public.items VALUES (1, 'bolt', NULL)`.
fn stream(gpa: std.mem.Allocator) !std.ArrayList([]u8) {
    var msgs: std.ArrayList([]u8) = .empty;
    errdefer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    const begin_lsn: Lsn = .fromInt(0x1_6B37_4D48);
    const commit_lsn = begin_lsn.add(0x120);
    var p: [512]u8 = undefined;
    var x: [600]u8 = undefined;
    var w: W = undefined;

    w = .fixed(&p); // Begin
    try w.writeByte('B');
    try int(&w, u64, commit_lsn.toInt());
    try int(&w, i64, 0);
    try int(&w, u32, 771);
    try msgs.append(gpa, try gpa.dupe(u8, try xlog(&x, begin_lsn, commit_lsn, w.buffered())));

    w = .fixed(&p); // Relation: id int4 key, name text, note text
    try w.writeByte('R');
    try int(&w, u32, rel_oid);
    try cstr(&w, "public");
    try cstr(&w, "items");
    try w.writeByte('d');
    try int(&w, i16, 3);
    for ([_]struct { u8, []const u8, u32 }{
        .{ 1, "id", pgtypes.oid.int4 },
        .{ 0, "name", pgtypes.oid.text },
        .{ 0, "note", pgtypes.oid.text },
    }) |col| {
        try w.writeByte(col[0]);
        try cstr(&w, col[1]);
        try int(&w, u32, col[2]);
        try int(&w, i32, -1);
    }
    try msgs.append(gpa, try gpa.dupe(u8, try xlog(&x, begin_lsn, commit_lsn, w.buffered())));

    w = .fixed(&p); // Insert
    try w.writeByte('I');
    try int(&w, u32, rel_oid);
    try w.writeByte('N');
    try int(&w, i16, 3);
    try textValue(&w, "1");
    try textValue(&w, "bolt");
    try w.writeByte('n');
    try msgs.append(gpa, try gpa.dupe(u8, try xlog(&x, begin_lsn.add(0x40), commit_lsn, w.buffered())));

    w = .fixed(&p); // Commit
    try w.writeByte('C');
    try w.writeByte(0);
    try int(&w, u64, commit_lsn.toInt());
    try int(&w, u64, commit_lsn.add(0x30).toInt());
    try int(&w, i64, 0);
    try msgs.append(gpa, try gpa.dupe(u8, try xlog(&x, commit_lsn, commit_lsn, w.buffered())));

    w = .fixed(&x); // Primary keepalive asking for a reply
    try w.writeByte('k');
    try int(&w, u64, commit_lsn.add(0x30).toInt());
    try int(&w, i64, 0);
    try w.writeByte(1);
    try msgs.append(gpa, try gpa.dupe(u8, w.buffered()));
    return msgs;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    // What would go to the server.
    var ol: pgoutput.Options.List = .{};
    const plugin = try (pgoutput.Options{ .publication_names = &.{"shop"}, .messages = true }).list(&ol);
    var sb: [pgrepl.commands.max_start_len]u8 = undefined;
    try out.print("{s}\n", .{try pgrepl.commands.startText(&sb, .{ .logical = .{ .slot = "shop_sync", .start = try Lsn.parse("1/6B374D48"), .plugin_options = plugin } })});
    var bb: [pgrepl.commands.max_backup_len]u8 = undefined;
    try out.print("{s}\n\n", .{try pgrepl.commands.backupText(&bb, .{ .label = "nightly", .progress = true, .checkpoint = .fast, .wal = true, .manifest = .yes })});

    // What comes back, one CopyData message at a time.
    var msgs = try stream(gpa);
    defer {
        for (msgs.items) |m| gpa.free(m);
        msgs.deinit(gpa);
    }
    var dec: pgoutput.Decoder = .{};
    var rels: pgoutput.RelationCache = .init(gpa);
    defer rels.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    var applied: Lsn = .invalid;
    var rows: usize = 0;
    for (msgs.items) |raw| switch (try pgrepl.stream.parse(raw)) {
        .xlog_data => |x| switch (try dec.decode(x.data)) {
            .begin => |b| try out.print("BEGIN xid {d}, commits at {f}\n", .{ b.xid, b.final_lsn }),
            .relation => |r| {
                try rels.put(&r);
                try out.print("  relation {s}.{s} ({d} columns)\n", .{ r.namespace, r.name, r.ncolumns });
            },
            .insert => |ins| {
                _ = arena.reset(.retain_capacity);
                const e = rels.get(ins.relation) orelse return error.UnknownRelation;
                const id = try pgrepl.typed.scan(i64, arena.allocator(), null, e.columns[0].type_oid, ins.new.get(0).?);
                const name = try pgrepl.typed.scan([]const u8, arena.allocator(), null, e.columns[1].type_oid, ins.new.get(1).?);
                const note = try pgrepl.typed.scan(?[]const u8, arena.allocator(), null, e.columns[2].type_oid, ins.new.get(2).?);
                try out.print("  INSERT {s}: id={d} name={s} note={?s}\n", .{ e.name, id, name, note });
                rows += 1;
            },
            .commit => |c| {
                applied = c.end_lsn;
                try out.print("COMMIT at {f}, applied up to {f}\n", .{ c.commit_lsn, applied });
            },
            else => {},
        },
        .keepalive => |k| if (k.reply_requested) {
            // The answer `pgrepl.stream.send(&cb, status)` would send.
            const status: pgrepl.stream.StandbyStatus = .{ .write = k.server_wal_end, .flush = applied, .apply = applied, .client_time = pgrepl.stream.now(io) };
            var sbuf: [pgrepl.stream.StandbyStatus.len]u8 = undefined;
            var sw: W = .fixed(&sbuf);
            try status.encode(&sw);
            try out.print("keepalive at {f}: answered with a {d}-byte standby status (flush {f})\n", .{ k.server_wal_end, sw.buffered().len, status.flush });
        },
    };
    if (rows != 1 or applied == .invalid) return error.UnexpectedStream;

    // TIMELINE_HISTORY's file, as a promoted standby writes it.
    const history = "1\t0/3000158\tno recovery target specified\n\n2\t0/5000000\tbefore 2026-12-03 10:00:00+00\n";
    var it: pgrepl.commands.HistoryIterator = .{ .rest = history };
    try out.writeAll("\ntimeline history:\n");
    while (try it.next()) |h| try out.print("  timeline {d} ended at {f} ({s})\n", .{ h.timeline, h.switchpoint, h.reason });
}
