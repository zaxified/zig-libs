// SPDX-License-Identifier: MIT

//! `commands` and `stream.send` over an in-memory server (`pg.Config.dial`):
//! every dial is a session that answers each simple query with the reply
//! bytes the test scripted (RowDescription, DataRow, CommandComplete,
//! ErrorResponse, ReadyForQuery as the replication commands answer in the
//! documentation, "Streaming Replication Protocol"), and a START_REPLICATION
//! with a CopyBothResponse and the stream's CopyData. It records every query
//! text and every CopyData message the client sends. No socket, no thread.

const std = @import("std");
const testing = std.testing;
const Io = std.Io;
const Allocator = std.mem.Allocator;
const Writer = Io.Writer;
const Reader = Io.Reader;
const pg = @import("pg");
const commands = @import("commands.zig");
const stream = @import("stream.zig");
const pgoutput = @import("pgoutput.zig");
const Lsn = @import("lsn.zig").Lsn;

const Session = struct {
    server: *Server,
    r: Reader,
    w: Writer,
    /// What the client wrote and the server has not read yet.
    inbox: std.ArrayList(u8) = .empty,
    /// What the server said and the client has not read yet.
    outbox: std.ArrayList(u8) = .empty,
    out_pos: usize = 0,
    started: bool = false,
    /// Queries answered so far (the index into `Server.replies`).
    qn: usize = 0,
    /// Every query text, joined by `;`.
    log: std.ArrayList(u8) = .empty,
    /// Every CopyData message the client sent.
    copy_in: std.ArrayList([]u8) = .empty,
    copy_done: bool = false,
    terminated: bool = false,

    fn stream(r: *Reader, w: *Writer, limit: Io.Limit) Reader.StreamError!usize {
        const s: *Session = @fieldParentPtr("r", r);
        if (s.out_pos == s.outbox.items.len) {
            s.outbox.clearRetainingCapacity();
            s.out_pos = 0;
            s.answer() catch return error.ReadFailed;
            if (s.outbox.items.len == 0) return error.EndOfStream;
        }
        const n = try w.write(limit.sliceConst(s.outbox.items[s.out_pos..]));
        s.out_pos += n;
        return n;
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const s: *Session = @fieldParentPtr("w", w);
        const gpa = s.server.gpa;
        s.inbox.appendSlice(gpa, w.buffered()) catch return error.WriteFailed;
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            s.inbox.appendSlice(gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| s.inbox.appendSlice(gpa, last) catch return error.WriteFailed;
        return n + last.len * splat;
    }

    /// Every whole message in the inbox, answered.
    fn answer(s: *Session) !void {
        const gpa = s.server.gpa;
        var i: usize = 0;
        const in = s.inbox.items;
        while (true) {
            if (!s.started) {
                if (in.len - i < 8) break;
                const len = std.mem.readInt(u32, in[i..][0..4], .big);
                if (in.len - i < len) break;
                const code = std.mem.readInt(u32, in[i + 4 ..][0..4], .big);
                i += len;
                if (code == 196608) {
                    s.started = true;
                    try s.say('R', "\x00\x00\x00\x00");
                    try s.say('S', "client_encoding\x00UTF8\x00");
                    try s.say('S', "standard_conforming_strings\x00on\x00");
                    try s.say('K', "\x00\x00\x30\x39\x01\x02\x03\x04");
                    try s.say('Z', "I");
                } else {
                    try s.outbox.append(gpa, 'N'); // no TLS, no GSS encryption
                }
                continue;
            }
            if (in.len - i < 5) break;
            const len = std.mem.readInt(u32, in[i + 1 ..][0..4], .big);
            if (in.len - i < 1 + len) break;
            const tag = in[i];
            const body = in[i + 5 .. i + 1 + len];
            i += 1 + len;
            switch (tag) {
                'Q' => {
                    const sql = body[0 .. body.len - 1];
                    if (s.log.items.len > 0) try s.log.append(gpa, ';');
                    try s.log.appendSlice(gpa, sql);
                    const reps = s.server.replies;
                    const reply: []const u8 = if (reps.len == 0) ready else reps[@min(s.qn, reps.len - 1)];
                    s.qn += 1;
                    try s.outbox.appendSlice(gpa, reply);
                },
                'd' => try s.copy_in.append(gpa, try gpa.dupe(u8, body)),
                'c' => {
                    s.copy_done = true;
                    try s.say('c', "");
                    try s.say('C', "START_STREAMING\x00");
                    try s.say('Z', "I");
                },
                'X' => s.terminated = true,
                else => return error.Unexpected,
            }
        }
        std.mem.copyForwards(u8, s.inbox.items[0 .. in.len - i], in[i..]);
        s.inbox.shrinkRetainingCapacity(in.len - i);
    }

    fn say(s: *Session, tag: u8, payload: []const u8) !void {
        const gpa = s.server.gpa;
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(payload.len + 4), .big);
        try s.outbox.append(gpa, tag);
        try s.outbox.appendSlice(gpa, &len);
        try s.outbox.appendSlice(gpa, payload);
    }

    fn deinit(s: *Session) void {
        const gpa = s.server.gpa;
        s.inbox.deinit(gpa);
        s.outbox.deinit(gpa);
        s.log.deinit(gpa);
        for (s.copy_in.items) |m| gpa.free(m);
        s.copy_in.deinit(gpa);
    }
};

const Server = struct {
    gpa: Allocator,
    sessions: std.ArrayList(*Session) = .empty,
    /// The bytes sent for the nth query (the last one for every later one).
    replies: []const []const u8 = &.{},

    fn dialer(sv: *Server) pg.conn.Dialer {
        return .{ .ctx = sv, .dial = dial };
    }

    const vtable: pg.conn.Transport.VTable = .{ .close = close };

    fn dial(ctx: ?*anyopaque, io: Io, target: pg.conn.DialTarget, rbuf: []u8, wbuf: []u8) pg.conn.DialError!pg.conn.Transport {
        _ = io;
        _ = target;
        const sv: *Server = @ptrCast(@alignCast(ctx.?));
        const s = sv.gpa.create(Session) catch return error.ConnectFailed;
        s.* = .{
            .server = sv,
            .r = .{ .vtable = &.{ .stream = Session.stream }, .buffer = rbuf, .seek = 0, .end = 0 },
            .w = .{ .buffer = wbuf, .vtable = &.{ .drain = Session.drain } },
        };
        sv.sessions.append(sv.gpa, s) catch {
            sv.gpa.destroy(s);
            return error.ConnectFailed;
        };
        return .{ .reader = &s.r, .writer = &s.w, .ctx = s, .vtable = &vtable };
    }

    fn close(ctx: ?*anyopaque, io: Io) void {
        _ = io;
        const s: *Session = @ptrCast(@alignCast(ctx.?));
        // What was written last (a Terminate) is read before the end.
        s.answer() catch {};
    }

    fn deinit(sv: *Server) void {
        for (sv.sessions.items) |s| {
            s.deinit();
            sv.gpa.destroy(s);
        }
        sv.sessions.deinit(sv.gpa);
    }
};

/// A connection to a scripted server.
const Rig = struct {
    sv: Server = undefined,
    c: *pg.conn.Conn = undefined,

    fn open(rig: *Rig, replies: []const []const u8) !void {
        rig.sv = .{ .gpa = testing.allocator, .replies = replies };
        errdefer rig.sv.deinit();
        const cfg: pg.Config = .{
            .hosts = &.{.{ .hostaddr = "127.0.0.1" }},
            .user = "u",
            .replication = "database",
            .tls = .{ .mode = .disable },
            .dial = rig.sv.dialer(),
        };
        rig.c = try pg.conn.connect(testing.allocator, testing.io, &cfg, null);
    }

    fn close(rig: *Rig) void {
        rig.c.close();
        rig.sv.deinit();
    }

    /// The query texts the server has seen, joined by `;`.
    fn sql(rig: *Rig) []const u8 {
        return rig.sv.sessions.items[0].log.items;
    }

    /// Lets the server read what the client has flushed so far.
    fn serve(rig: *Rig) !void {
        try rig.sv.sessions.items[0].answer();
    }
};

// ── scripted replies ────────────────────────────────────────────────────────

fn be16(v: u16) [2]u8 {
    var b: [2]u8 = undefined;
    std.mem.writeInt(u16, &b, v, .big);
    return b;
}

fn be32(v: u32) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, v, .big);
    return b;
}

fn msg(a: Allocator, out: *std.ArrayList(u8), tag: u8, payload: []const u8) !void {
    try out.append(a, tag);
    try out.appendSlice(a, &be32(@intCast(payload.len + 4)));
    try out.appendSlice(a, payload);
}

/// A result set as the server sends it: RowDescription (all text columns),
/// one DataRow per row (`null` is SQL NULL) and CommandComplete.
fn rs(a: Allocator, cols: []const []const u8, rows: []const []const ?[]const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    var t: std.ArrayList(u8) = .empty;
    try t.appendSlice(a, &be16(@intCast(cols.len)));
    for (cols) |c| {
        try t.appendSlice(a, c);
        // name NUL, table oid, attribute number, type oid (text), size, modifier, text format
        try t.appendSlice(a, "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x00");
    }
    try msg(a, &out, 'T', t.items);
    for (rows) |row| {
        var d: std.ArrayList(u8) = .empty;
        try d.appendSlice(a, &be16(@intCast(row.len)));
        for (row) |v| if (v) |s| {
            try d.appendSlice(a, &be32(@intCast(s.len)));
            try d.appendSlice(a, s);
        } else try d.appendSlice(a, "\xff\xff\xff\xff");
        try msg(a, &out, 'D', d.items);
    }
    try msg(a, &out, 'C', "SELECT\x00");
    return out.items;
}

fn cat(a: Allocator, parts: []const []const u8) ![]u8 {
    return std.mem.concat(a, u8, parts);
}

const ready = "Z\x00\x00\x00\x05I";
const server_error = "E\x00\x00\x00\x20SERROR\x00VERROR\x00C42000\x00Mboom\x00\x00";
const complete = "C\x00\x00\x00\x09DONE\x00";

/// A reply that ends well: `body`, then ReadyForQuery.
fn ok(a: Allocator, body: []const u8) ![]u8 {
    return cat(a, &.{ body, ready });
}

fn copyData(a: Allocator, out: *std.ArrayList(u8), payload: []const u8) !void {
    try msg(a, out, 'd', payload);
}

// ── IDENTIFY_SYSTEM ─────────────────────────────────────────────────────────

const id_cols = [_][]const u8{ "systemid", "timeline", "xlogpos", "dbname" };

fn identify(replies: []const []const u8) !commands.SystemInfo {
    var rig: Rig = .{};
    try rig.open(replies);
    defer rig.close();
    const info = try commands.identifySystem(rig.c);
    try testing.expectEqualStrings("IDENTIFY_SYSTEM", rig.sql());
    return info;
}

test "identifySystem: the four columns, each where the documentation puts it" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const r = try ok(a, try rs(a, &id_cols, &.{&.{ "7449830112345678901", "3", "16/B374D848", "postgres" }}));
    const info = try identify(&.{r});
    try testing.expectEqual(@as(u64, 7449830112345678901), info.system_id);
    try testing.expectEqual(@as(u32, 3), info.timeline);
    try testing.expectEqual(@as(u64, 0x16_B374D848), info.xlog_pos.toInt());
    try testing.expectEqualStrings("postgres", info.db_name.?.slice());
    // A physical connection has no database.
    const phys = try ok(a, try rs(a, &id_cols, &.{&.{ "1", "2", "0/10", null }}));
    const pi = try identify(&.{phys});
    try testing.expectEqual(@as(u32, 2), pi.timeline);
    try testing.expectEqual(@as(?commands.Name, null), pi.db_name);
    // A database name of 63 bytes (NAMEDATALEN - 1) fits, of 64 does not.
    const n63: [63]u8 = @splat('d');
    const n64: [64]u8 = @splat('d');
    const r63 = try ok(a, try rs(a, &id_cols, &.{&.{ "1", "2", "0/10", &n63 }}));
    try testing.expectEqualStrings(&n63, (try identify(&.{r63})).db_name.?.slice());
    const r64 = try ok(a, try rs(a, &id_cols, &.{&.{ "1", "2", "0/10", &n64 }}));
    try testing.expectError(error.UnexpectedResult, identify(&.{r64}));
}

test "identifySystem: a result of another shape is UnexpectedResult, a server error its own" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good: []const ?[]const u8 = &.{ "1", "2", "0/10", "db" };
    const cases = [_][]const u8{
        try ok(a, try rs(a, id_cols[0..3], &.{good[0..3]})),
        try ok(a, try rs(a, &(id_cols ++ [_][]const u8{"extra"}), &.{&.{ "1", "2", "0/10", "db", "x" }})),
        try ok(a, try rs(a, &id_cols, &.{})),
        try ok(a, try rs(a, &id_cols, &.{ good, good })),
        try ok(a, try rs(a, &id_cols, &.{&.{ null, "2", "0/10", "db" }})),
        try ok(a, try rs(a, &id_cols, &.{&.{ "x1", "2", "0/10", "db" }})),
        try ok(a, try rs(a, &id_cols, &.{&.{ "1", null, "0/10", "db" }})),
        try ok(a, try rs(a, &id_cols, &.{&.{ "1", "x", "0/10", "db" }})),
        try ok(a, try rs(a, &id_cols, &.{&.{ "1", "2", null, "db" }})),
        try ok(a, try rs(a, &id_cols, &.{&.{ "1", "2", "zz", "db" }})),
        ready,
    };
    for (cases) |c| {
        var rig: Rig = .{};
        try rig.open(&.{c});
        defer rig.close();
        try testing.expectError(error.UnexpectedResult, commands.identifySystem(rig.c));
    }
    // An error after the rows (a second statement of the reply) is not lost.
    const late = try cat(a, &.{ try rs(a, &id_cols, &.{good}), server_error, ready });
    try testing.expectError(error.ServerError, identify(&.{late}));
}

// ── CREATE_REPLICATION_SLOT ─────────────────────────────────────────────────

const slot_cols = [_][]const u8{ "slot_name", "consistent_point", "snapshot_name", "output_plugin" };

fn createWith(replies: []const []const u8, name: []const u8, opts: commands.SlotOptions, want_sql: ?[]const u8) !commands.Slot {
    var rig: Rig = .{};
    try rig.open(replies);
    defer rig.close();
    const slot = try commands.createReplicationSlot(rig.c, name, opts);
    if (want_sql) |w| try testing.expectEqualStrings(w, rig.sql());
    return slot;
}

test "createReplicationSlot: the command text and the four result columns" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const full = try ok(a, try rs(a, &slot_cols, &.{&.{ "s1", "0/16B3748", "00000003-0000001B-1", "pgoutput" }}));
    const slot = try createWith(&.{full}, "s1", .{ .kind = .{ .logical = .{} } }, "CREATE_REPLICATION_SLOT \"s1\" LOGICAL \"pgoutput\"");
    try testing.expectEqualStrings("s1", slot.name.slice());
    try testing.expectEqual(@as(u64, 0x16B3748), slot.consistent_point.toInt());
    try testing.expectEqualStrings("00000003-0000001B-1", slot.snapshot_name.?.slice());
    try testing.expectEqualStrings("pgoutput", slot.output_plugin.?.slice());
    // Every option, a temporary slot, a name that needs quoting.
    _ = try createWith(&.{full}, "we\"ird", .{ .temporary = true, .kind = .{ .logical = .{
        .plugin = "wal2json",
        .snapshot = .use,
        .two_phase = true,
        .failover = true,
    } } }, "CREATE_REPLICATION_SLOT \"we\"\"ird\" TEMPORARY LOGICAL \"wal2json\" (\"snapshot\" 'use', \"two_phase\", \"failover\")");
    _ = try createWith(&.{full}, "s1", .{ .kind = .{ .logical = .{ .snapshot = .@"export" } } }, "CREATE_REPLICATION_SLOT \"s1\" LOGICAL \"pgoutput\" (\"snapshot\" 'export')");
    _ = try createWith(&.{full}, "s1", .{ .kind = .{ .logical = .{ .snapshot = .nothing, .failover = true } } }, "CREATE_REPLICATION_SLOT \"s1\" LOGICAL \"pgoutput\" (\"snapshot\" 'nothing', \"failover\")");
    _ = try createWith(&.{full}, "s1", .{ .kind = .{ .logical = .{ .two_phase = true } } }, "CREATE_REPLICATION_SLOT \"s1\" LOGICAL \"pgoutput\" (\"two_phase\")");
    // Physical: no snapshot, no plugin in the answer.
    const phys = try ok(a, try rs(a, &slot_cols, &.{&.{ "p", "0/3000000", null, null }}));
    const ps = try createWith(&.{phys}, "p", .{ .kind = .{ .physical = .{} } }, "CREATE_REPLICATION_SLOT \"p\" PHYSICAL");
    try testing.expectEqual(@as(?commands.Name, null), ps.snapshot_name);
    try testing.expectEqual(@as(?commands.Name, null), ps.output_plugin);
    try testing.expectEqual(@as(u64, 0x3000000), ps.consistent_point.toInt());
    _ = try createWith(&.{phys}, "p", .{ .temporary = true, .kind = .{ .physical = .{ .reserve_wal = true } } }, "CREATE_REPLICATION_SLOT \"p\" TEMPORARY PHYSICAL (\"reserve_wal\")");
    _ = try createWith(&.{phys}, "p", .{ .kind = .{ .physical = .{ .reserve_wal = true } } }, "CREATE_REPLICATION_SLOT \"p\" PHYSICAL (\"reserve_wal\")");
    // Names are 1 to 63 bytes; nothing is sent for one that is not.
    var rig: Rig = .{};
    try rig.open(&.{phys});
    defer rig.close();
    const n64: [64]u8 = @splat('n');
    try testing.expectError(error.InvalidArgument, commands.createReplicationSlot(rig.c, &n64, .{ .kind = .{ .physical = .{} } }));
    try testing.expectError(error.InvalidArgument, commands.createReplicationSlot(rig.c, "", .{ .kind = .{ .physical = .{} } }));
    try testing.expectError(error.InvalidArgument, commands.createReplicationSlot(rig.c, "a\x00b", .{ .kind = .{ .logical = .{} } }));
    try testing.expectError(error.InvalidArgument, commands.createReplicationSlot(rig.c, "s", .{ .kind = .{ .logical = .{ .plugin = "" } } }));
    try testing.expectEqual(@as(usize, 0), rig.sql().len);
}

test "createReplicationSlot: a result of another shape is UnexpectedResult, a server error its own" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const good: []const ?[]const u8 = &.{ "s1", "0/10", "snap", "pgoutput" };
    const n64: [64]u8 = @splat('n');
    const cases = [_][]const u8{
        try ok(a, try rs(a, slot_cols[0..3], &.{good[0..3]})),
        try ok(a, try rs(a, &(slot_cols ++ [_][]const u8{"extra"}), &.{&.{ "s1", "0/10", "snap", "pgoutput", "x" }})),
        try ok(a, try rs(a, &slot_cols, &.{})),
        try ok(a, try rs(a, &slot_cols, &.{ good, good })),
        try ok(a, try rs(a, &slot_cols, &.{&.{ null, "0/10", "snap", "pgoutput" }})),
        try ok(a, try rs(a, &slot_cols, &.{&.{ "s1", null, "snap", "pgoutput" }})),
        try ok(a, try rs(a, &slot_cols, &.{&.{ "s1", "zz", "snap", "pgoutput" }})),
        try ok(a, try rs(a, &slot_cols, &.{&.{ &n64, "0/10", "snap", "pgoutput" }})),
        try ok(a, try rs(a, &slot_cols, &.{&.{ "s1", "0/10", &n64, "pgoutput" }})),
        try ok(a, try rs(a, &slot_cols, &.{&.{ "s1", "0/10", "snap", &n64 }})),
        ready,
    };
    for (cases) |c| try testing.expectError(error.UnexpectedResult, createWith(&.{c}, "s1", .{ .kind = .{ .logical = .{} } }, null));
    const late = try cat(a, &.{ try rs(a, &slot_cols, &.{good}), server_error, ready });
    try testing.expectError(error.ServerError, createWith(&.{late}, "s1", .{ .kind = .{ .logical = .{} } }, null));
}

// ── DROP / READ / ALTER ─────────────────────────────────────────────────────

test "dropReplicationSlot: WAIT only when asked; a server error is returned" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rig: Rig = .{};
    try rig.open(&.{try ok(a, complete)});
    defer rig.close();
    try commands.dropReplicationSlot(rig.c, "s\"1", false);
    try commands.dropReplicationSlot(rig.c, "s1", true);
    try testing.expectEqualStrings("DROP_REPLICATION_SLOT \"s\"\"1\";DROP_REPLICATION_SLOT \"s1\" WAIT", rig.sql());
    try testing.expectError(error.InvalidArgument, commands.dropReplicationSlot(rig.c, "", false));
    try testing.expectError(error.InvalidArgument, commands.dropReplicationSlot(rig.c, "a\x00", true));

    var bad: Rig = .{};
    try bad.open(&.{try cat(a, &.{ server_error, ready })});
    defer bad.close();
    try testing.expectError(error.ServerError, commands.dropReplicationSlot(bad.c, "s1", false));
}

const read_cols = [_][]const u8{ "slot_type", "restart_lsn", "restart_tli" };

fn readWith(replies: []const []const u8) !?commands.SlotInfo {
    var rig: Rig = .{};
    try rig.open(replies);
    defer rig.close();
    const r = try commands.readReplicationSlot(rig.c, "s\"1");
    try testing.expectEqualStrings("READ_REPLICATION_SLOT \"s\"\"1\"", rig.sql());
    return r;
}

test "readReplicationSlot: the slot's position, null for no such slot" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const found = (try readWith(&.{try ok(a, try rs(a, &read_cols, &.{&.{ "physical", "0/3000000", "2" }}))})).?;
    try testing.expect(found.physical);
    try testing.expectEqual(@as(u64, 0x3000000), found.restart_lsn.?.toInt());
    try testing.expectEqual(@as(u32, 2), found.restart_timeline.?);
    // A slot that has not reserved WAL yet: no position.
    const fresh = (try readWith(&.{try ok(a, try rs(a, &read_cols, &.{&.{ "physical", null, null }}))})).?;
    try testing.expect(fresh.physical);
    try testing.expectEqual(@as(?Lsn, null), fresh.restart_lsn);
    try testing.expectEqual(@as(?u32, null), fresh.restart_timeline);
    // No such slot: the row is all NULL.
    try testing.expectEqual(@as(?commands.SlotInfo, null), try readWith(&.{try ok(a, try rs(a, &read_cols, &.{&.{ null, null, null }}))}));

    const good: []const ?[]const u8 = &.{ "physical", "0/10", "1" };
    const cases = [_][]const u8{
        try ok(a, try rs(a, read_cols[0..2], &.{good[0..2]})),
        try ok(a, try rs(a, &(read_cols ++ [_][]const u8{"extra"}), &.{&.{ "physical", "0/10", "1", "x" }})),
        try ok(a, try rs(a, &read_cols, &.{})),
        try ok(a, try rs(a, &read_cols, &.{ good, good })),
        try ok(a, try rs(a, &read_cols, &.{&.{ "other", "0/10", "1" }})),
        try ok(a, try rs(a, &read_cols, &.{&.{ "physical", "zz", "1" }})),
        try ok(a, try rs(a, &read_cols, &.{&.{ "physical", "0/10", "x" }})),
        ready,
    };
    for (cases) |c| try testing.expectError(error.UnexpectedResult, readWith(&.{c}));
    const late = try cat(a, &.{ try rs(a, &read_cols, &.{good}), server_error, ready });
    try testing.expectError(error.ServerError, readWith(&.{late}));
}

test "alterReplicationSlot: only the options given; none is refused before anything is sent" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var rig: Rig = .{};
    try rig.open(&.{try ok(a, complete)});
    defer rig.close();
    try testing.expectError(error.InvalidArgument, commands.alterReplicationSlot(rig.c, "s1", .{}));
    try testing.expectEqual(@as(usize, 0), rig.sql().len);
    try commands.alterReplicationSlot(rig.c, "s1", .{ .failover = true });
    try commands.alterReplicationSlot(rig.c, "s1", .{ .two_phase = false });
    try commands.alterReplicationSlot(rig.c, "s1", .{ .failover = false, .two_phase = true });
    try testing.expectEqualStrings(
        "ALTER_REPLICATION_SLOT \"s1\" (\"failover\" 'true');" ++
            "ALTER_REPLICATION_SLOT \"s1\" (\"two_phase\" 'false');" ++
            "ALTER_REPLICATION_SLOT \"s1\" (\"failover\" 'false', \"two_phase\" 'true')",
        rig.sql(),
    );
    var bad: Rig = .{};
    try bad.open(&.{try cat(a, &.{ server_error, ready })});
    defer bad.close();
    try testing.expectError(error.ServerError, commands.alterReplicationSlot(bad.c, "s1", .{ .failover = true }));
}

// ── START_REPLICATION and the stream ────────────────────────────────────────

fn be64(v: u64) [8]u8 {
    var b: [8]u8 = undefined;
    std.mem.writeInt(u64, &b, v, .big);
    return b;
}

test "startReplication and stream.send: messages in, one CopyData per status out" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var reply: std.ArrayList(u8) = .empty;
    // CopyBothResponse: overall format 0, no columns.
    try msg(a, &reply, 'W', "\x00\x00\x00");
    try copyData(a, &reply, "k" ++ be64(0x16_B374D900) ++ be64(77) ++ "\x01");
    try copyData(a, &reply, "w" ++ be64(0x16_B374D848) ++ be64(0x16_B374D900) ++ be64(78) ++ "BEGIN");

    var rig: Rig = .{};
    try rig.open(&.{reply.items});
    defer rig.close();
    var cb = try commands.startReplication(rig.c, .{ .logical = .{ .slot = "s1", .start = .fromInt(0x16_B374D848) } });
    defer cb.deinit();
    try testing.expectEqualStrings("START_REPLICATION SLOT \"s1\" LOGICAL 16/B374D848", rig.sql());

    const k = (try stream.parse((try cb.next()).?)).keepalive;
    try testing.expectEqual(@as(u64, 0x16_B374D900), k.server_wal_end.toInt());
    try testing.expectEqual(@as(i64, 77), k.server_time);
    try testing.expect(k.reply_requested);
    const x = (try stream.parse((try cb.next()).?)).xlog_data;
    try testing.expectEqual(@as(u64, 0x16_B374D848), x.wal_start.toInt());
    try testing.expectEqualStrings("BEGIN", x.data);

    // Each message leaves as its own CopyData, at once, with nothing else.
    const status: stream.StandbyStatus = .{
        .write = .fromInt(0x16_B374D900),
        .flush = .fromInt(0x16_B374D848),
        .apply = .invalid,
        .client_time = 0x0102030405060708,
        .reply_requested = true,
    };
    try stream.send(&cb, status);
    try rig.serve();
    const sess = rig.sv.sessions.items[0];
    try testing.expectEqual(@as(usize, 1), sess.copy_in.items.len);
    try testing.expectEqualSlices(u8, "r" ++ be64(0x16_B374D900) ++ be64(0x16_B374D848) ++ be64(0) ++ be64(0x0102030405060708) ++ "\x01", sess.copy_in.items[0]);
    try stream.send(&cb, stream.HotStandbyFeedback{ .client_time = 5, .xmin = 9 });
    try rig.serve();
    try testing.expectEqual(@as(usize, 2), sess.copy_in.items.len);
    try testing.expectEqualSlices(u8, "h" ++ be64(5) ++ "\x00\x00\x00\x09" ++ zeros(12), sess.copy_in.items[1]);
    try testing.expect(!sess.copy_done);
    _ = try cb.finish();
    try testing.expect(sess.copy_done);
}

fn zeros(comptime n: usize) [n]u8 {
    return @splat(0);
}

// ── the command text ────────────────────────────────────────────────────────

test "startText: every shorter buffer is refused, never a cut text" {
    var big: [commands.max_start_len]u8 = undefined;
    var ol: pgoutput.Options.List = .{};
    const popts = try (pgoutput.Options{ .publication_names = &.{ "a", "b\"c" }, .binary = true, .origin = .any }).list(&ol);
    const cases = [_]commands.StartOptions{
        .{ .logical = .{ .slot = "s\"1", .start = .fromInt(0x1_0000_00ff), .plugin_options = popts } },
        .{ .logical = .{ .slot = "s1" } },
        .{ .physical = .{ .slot = "p1", .start = .fromInt(0xABCDEF), .timeline = 255 } },
        .{ .physical = .{ .start = .fromInt(16), .timeline = 10 } },
        .{ .physical = .{ .start = .fromInt(16) } },
    };
    for (cases) |c| {
        const want = try testing.allocator.dupe(u8, try commands.startText(&big, c));
        defer testing.allocator.free(want);
        var small: [commands.max_start_len]u8 = undefined;
        for (0..want.len) |n| try testing.expectError(error.InvalidArgument, commands.startText(small[0..n], c));
        try testing.expectEqualStrings(want, try commands.startText(small[0..want.len], c));
    }
    // A timeline is printed in decimal.
    try testing.expectEqualStrings("START_REPLICATION PHYSICAL 0/10 TIMELINE 10", try commands.startText(&big, cases[3]));
}

test "startText: quoting, the name limits, option names in lower case" {
    var buf: [commands.max_start_len]u8 = undefined;
    // A `"` in an identifier is doubled; in a value it is not, a `'` is.
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "a""b" LOGICAL 0/0 ("x" 'say "hi"', "y" 'it''s')
    , try commands.startText(&buf, .{ .logical = .{ .slot = "a\"b", .plugin_options = &.{
        .{ .name = "x", .value = "say \"hi\"" },
        .{ .name = "y", .value = "it's" },
    } } }));
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "p""q" PHYSICAL 0/0
    , try commands.startText(&buf, .{ .physical = .{ .slot = "p\"q", .start = .invalid } }));
    // A bare option (no value), and an option name of 63 bytes (64 is too long).
    const n63: [63]u8 = @splat('O');
    const n64: [64]u8 = @splat('O');
    const text = try commands.startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = &n63 }} } });
    const lower: [63]u8 = @splat('o');
    var want: [128]u8 = undefined;
    try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "START_REPLICATION SLOT \"s\" LOGICAL 0/0 (\"{s}\")", .{&lower}), text);
    try testing.expectError(error.InvalidArgument, commands.startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = &n64 }} } }));
    try testing.expectError(error.InvalidArgument, commands.startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = "" }} } }));
    try testing.expectError(error.InvalidArgument, commands.startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = "a\x00" }} } }));
    // Several options are comma separated.
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "s" LOGICAL 0/0 ("a", "b" '1', "c")
    , try commands.startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{ .{ .name = "a" }, .{ .name = "B", .value = "1" }, .{ .name = "c" } } } }));
}

test {
    _ = Lsn;
}
