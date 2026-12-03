// SPDX-License-Identifier: MIT

//! The replication commands (PostgreSQL documentation, "Streaming
//! Replication Protocol") over a `pg` connection opened with
//! `replication=database` (logical) or `replication=true` (physical). Each is
//! a simple query; names are sent as quoted identifiers and option values as
//! quoted strings, so no caller text is spliced in raw.

const std = @import("std");
const pg = @import("pg");
const Conn = pg.conn.Conn;
const Lsn = @import("lsn.zig").Lsn;
const pgoutput = @import("pgoutput.zig");

pub const Error = pg.conn.CallError || error{
    RowsClosed,
    /// A name or value with a NUL, an empty name, or a command too long.
    InvalidArgument,
    /// The server answered with rows of another shape than the command's.
    UnexpectedResult,
};

/// NAMEDATALEN − 1: the longest slot, plugin or database name.
pub const max_name_len = 63;

/// A server name kept in place (slot, plugin, database, snapshot).
pub const Name = struct {
    buf: [max_name_len + 1]u8 = undefined,
    len: u8 = 0,

    pub fn slice(n: *const Name) []const u8 {
        return n.buf[0..n.len];
    }

    fn set(n: *Name, s: []const u8) error{UnexpectedResult}!void {
        if (s.len > max_name_len) return error.UnexpectedResult;
        @memcpy(n.buf[0..s.len], s);
        n.len = @intCast(s.len);
    }
};

// ── IDENTIFY_SYSTEM ─────────────────────────────────────────────────────────

pub const SystemInfo = struct {
    system_id: u64,
    timeline: u32,
    /// The current WAL flush location: where a new stream can start.
    xlog_pos: Lsn,
    /// The database connected to; null on a physical connection.
    db_name: ?Name,
};

pub fn identifySystem(c: *Conn) Error!SystemInfo {
    var res = try c.simpleQuery("IDENTIFY_SYSTEM", .{});
    defer res.deinit();
    const rows = (try res.next()) orelse return error.UnexpectedResult;
    if (rows.columns().len != 4) return error.UnexpectedResult;
    const row = (try rows.next()) orelse return error.UnexpectedResult;
    var info: SystemInfo = .{
        .system_id = std.fmt.parseInt(u64, row.get(0) orelse return error.UnexpectedResult, 10) catch return error.UnexpectedResult,
        .timeline = std.fmt.parseInt(u32, row.get(1) orelse return error.UnexpectedResult, 10) catch return error.UnexpectedResult,
        .xlog_pos = Lsn.parse(row.get(2) orelse return error.UnexpectedResult) catch return error.UnexpectedResult,
        .db_name = null,
    };
    if (row.get(3)) |db| {
        info.db_name = .{};
        try info.db_name.?.set(db);
    }
    if (try rows.next() != null) return error.UnexpectedResult;
    try finish(&res);
    return info;
}

// ── CREATE_REPLICATION_SLOT ─────────────────────────────────────────────────

pub const SlotKind = union(enum) {
    /// A physical slot; `reserve_wal` keeps WAL from now on, not from the
    /// first connection.
    physical: struct { reserve_wal: bool = false },
    /// A logical slot decoding through `plugin` (`pgoutput`, …).
    logical: struct {
        plugin: []const u8 = "pgoutput",
        /// What to do with the slot's snapshot: export it for
        /// `SET TRANSACTION SNAPSHOT`, use it in this transaction, or
        /// neither. Null: the server's default (export).
        snapshot: ?enum { @"export", use, nothing } = null,
        /// Decode prepared transactions at PREPARE (PostgreSQL 15+).
        two_phase: bool = false,
        /// Synchronize to standbys for failover (PostgreSQL 17+).
        failover: bool = false,
    },
};

pub const SlotOptions = struct {
    kind: SlotKind,
    /// Dropped when the session ends.
    temporary: bool = false,
};

pub const Slot = struct {
    name: Name,
    /// Where decoding of the new slot starts.
    consistent_point: Lsn,
    /// The exported snapshot's name (logical, `snapshot = export`).
    snapshot_name: ?Name,
    output_plugin: ?Name,
};

pub fn createReplicationSlot(c: *Conn, name: []const u8, opts: SlotOptions) Error!Slot {
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    put(&w, "CREATE_REPLICATION_SLOT ") catch return error.InvalidArgument;
    try ident(&w, name);
    if (opts.temporary) put(&w, " TEMPORARY") catch return error.InvalidArgument;
    var list: OptionList = .{ .w = &w };
    switch (opts.kind) {
        .physical => |p| {
            put(&w, " PHYSICAL") catch return error.InvalidArgument;
            if (p.reserve_wal) try list.add("reserve_wal", null);
        },
        .logical => |l| {
            put(&w, " LOGICAL ") catch return error.InvalidArgument;
            try ident(&w, l.plugin);
            if (l.snapshot) |s| try list.add("snapshot", @tagName(s));
            if (l.two_phase) try list.add("two_phase", null);
            if (l.failover) try list.add("failover", null);
        },
    }
    try list.end();
    var res = try c.simpleQuery(w.buffered(), .{});
    defer res.deinit();
    const rows = (try res.next()) orelse return error.UnexpectedResult;
    if (rows.columns().len != 4) return error.UnexpectedResult;
    const row = (try rows.next()) orelse return error.UnexpectedResult;
    var slot: Slot = .{
        .name = .{},
        .consistent_point = Lsn.parse(row.get(1) orelse return error.UnexpectedResult) catch return error.UnexpectedResult,
        .snapshot_name = null,
        .output_plugin = null,
    };
    try slot.name.set(row.get(0) orelse return error.UnexpectedResult);
    if (row.get(2)) |s| {
        slot.snapshot_name = .{};
        try slot.snapshot_name.?.set(s);
    }
    if (row.get(3)) |p| {
        slot.output_plugin = .{};
        try slot.output_plugin.?.set(p);
    }
    if (try rows.next() != null) return error.UnexpectedResult;
    try finish(&res);
    return slot;
}

// ── DROP / READ / ALTER ─────────────────────────────────────────────────────

/// `wait`: wait for an active slot to become free instead of failing.
pub fn dropReplicationSlot(c: *Conn, name: []const u8, wait: bool) Error!void {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    put(&w, "DROP_REPLICATION_SLOT ") catch return error.InvalidArgument;
    try ident(&w, name);
    if (wait) put(&w, " WAIT") catch return error.InvalidArgument;
    try simple(c, w.buffered());
}

pub const SlotInfo = struct {
    physical: bool,
    restart_lsn: ?Lsn,
    restart_timeline: ?u32,
};

/// READ_REPLICATION_SLOT (PostgreSQL 15+; a physical slot's position): null
/// when there is no such slot.
pub fn readReplicationSlot(c: *Conn, name: []const u8) Error!?SlotInfo {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    put(&w, "READ_REPLICATION_SLOT ") catch return error.InvalidArgument;
    try ident(&w, name);
    var res = try c.simpleQuery(w.buffered(), .{});
    defer res.deinit();
    const rows = (try res.next()) orelse return error.UnexpectedResult;
    if (rows.columns().len != 3) return error.UnexpectedResult;
    const row = (try rows.next()) orelse return error.UnexpectedResult;
    var info: ?SlotInfo = null;
    if (row.get(0)) |t| {
        info = .{
            .physical = if (std.mem.eql(u8, t, "physical")) true else if (std.mem.eql(u8, t, "logical")) false else return error.UnexpectedResult,
            .restart_lsn = if (row.get(1)) |l| Lsn.parse(l) catch return error.UnexpectedResult else null,
            .restart_timeline = if (row.get(2)) |t2| std.fmt.parseInt(u32, t2, 10) catch return error.UnexpectedResult else null,
        };
    }
    if (try rows.next() != null) return error.UnexpectedResult;
    try finish(&res);
    return info;
}

pub const AlterOptions = struct {
    /// PostgreSQL 17+.
    failover: ?bool = null,
    /// PostgreSQL 18+.
    two_phase: ?bool = null,
};

/// ALTER_REPLICATION_SLOT: at least one option.
pub fn alterReplicationSlot(c: *Conn, name: []const u8, opts: AlterOptions) Error!void {
    var buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    put(&w, "ALTER_REPLICATION_SLOT ") catch return error.InvalidArgument;
    try ident(&w, name);
    var list: OptionList = .{ .w = &w };
    if (opts.failover) |f| try list.add("failover", if (f) "true" else "false");
    if (opts.two_phase) |t| try list.add("two_phase", if (t) "true" else "false");
    if (list.n == 0) return error.InvalidArgument;
    try list.end();
    try simple(c, w.buffered());
}

// ── START_REPLICATION ───────────────────────────────────────────────────────

pub const StartOptions = union(enum) {
    /// Decode `slot` from `start` (`Lsn.invalid`: where the slot's
    /// confirmed position is) with the plugin's options
    /// (`pgoutput.Options.list`).
    logical: struct {
        slot: []const u8,
        start: Lsn = .invalid,
        plugin_options: []const pgoutput.Option = &.{},
    },
    /// Raw WAL from `start`, through `slot` if given, on `timeline` (null:
    /// the server's current one).
    physical: struct {
        slot: ?[]const u8 = null,
        start: Lsn,
        timeline: ?u32 = null,
    },
};

/// The longest START_REPLICATION text this builds.
pub const max_start_len = 16 * 1024;

/// START_REPLICATION: the server's messages come through the returned
/// `CopyBoth` (`stream.parse` each), status updates go out through its
/// writer. `finish()` it to end the stream.
pub fn startReplication(c: *Conn, opts: StartOptions) Error!pg.conn.CopyBoth {
    var buf: [max_start_len]u8 = undefined;
    const sql = try startText(&buf, opts);
    return c.copyBoth(sql, .{});
}

/// The START_REPLICATION text (exposed for tests and logs).
pub fn startText(buf: []u8, opts: StartOptions) error{InvalidArgument}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    put(&w, "START_REPLICATION") catch return error.InvalidArgument;
    switch (opts) {
        .logical => |l| {
            put(&w, " SLOT ") catch return error.InvalidArgument;
            try ident(&w, l.slot);
            w.print(" LOGICAL {f}", .{l.start}) catch return error.InvalidArgument;
            var list: OptionList = .{ .w = &w };
            for (l.plugin_options) |o| try list.add(o.name, o.value);
            try list.end();
        },
        .physical => |p| {
            if (p.slot) |s| {
                put(&w, " SLOT ") catch return error.InvalidArgument;
                try ident(&w, s);
            }
            w.print(" PHYSICAL {f}", .{p.start}) catch return error.InvalidArgument;
            if (p.timeline) |t| w.print(" TIMELINE {d}", .{t}) catch return error.InvalidArgument;
        },
    }
    return w.buffered();
}

// ── text ────────────────────────────────────────────────────────────────────

/// `( name [value], ... )`, names as quoted identifiers, values as quoted
/// strings; nothing written for no options. A quoted name keeps its case and
/// the server compares option names in lower case, so names are written in
/// lower case (ASCII), as the server would fold them unquoted.
const OptionList = struct {
    w: *std.Io.Writer,
    n: usize = 0,

    fn sep(l: *OptionList) error{InvalidArgument}!void {
        put(l.w, if (l.n == 0) " (" else ", ") catch return error.InvalidArgument;
        l.n += 1;
    }

    fn add(l: *OptionList, name: []const u8, value: ?[]const u8) error{InvalidArgument}!void {
        try l.sep();
        if (name.len == 0 or std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidArgument;
        var lower: [max_name_len]u8 = undefined;
        if (name.len > lower.len) return error.InvalidArgument;
        try ident(l.w, std.ascii.lowerString(&lower, name));
        if (value) |v| {
            put(l.w, " ") catch return error.InvalidArgument;
            try literal(l.w, v);
        }
    }

    fn end(l: *OptionList) error{InvalidArgument}!void {
        if (l.n != 0) put(l.w, ")") catch return error.InvalidArgument;
    }
};

fn put(w: *std.Io.Writer, s: []const u8) std.Io.Writer.Error!void {
    try w.writeAll(s);
}

/// `"…"` with `"` doubled: a name of 1 to `max_name_len` bytes without NUL
/// (the server would cut a longer one to 63 bytes, and two names that share
/// their first 63 would be the same slot).
fn ident(w: *std.Io.Writer, s: []const u8) error{InvalidArgument}!void {
    if (s.len == 0 or s.len > max_name_len or std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidArgument;
    quoted(w, '"', s) catch return error.InvalidArgument;
}

/// `'…'` with `'` doubled (the replication grammar's strings take a
/// backslash as itself).
fn literal(w: *std.Io.Writer, s: []const u8) error{InvalidArgument}!void {
    if (std.mem.indexOfScalar(u8, s, 0) != null) return error.InvalidArgument;
    quoted(w, '\'', s) catch return error.InvalidArgument;
}

fn quoted(w: *std.Io.Writer, q: u8, s: []const u8) std.Io.Writer.Error!void {
    try w.writeByte(q);
    for (s) |ch| {
        if (ch == q) try w.writeByte(q);
        try w.writeByte(ch);
    }
    try w.writeByte(q);
}

/// Runs a command whose rows (if any) are not wanted.
fn simple(c: *Conn, sql: []const u8) Error!void {
    var res = try c.simpleQuery(sql, .{});
    defer res.deinit();
    try finish(&res);
}

/// Reads the command to its end, failing on a server error.
fn finish(res: *pg.conn.Results) Error!void {
    while (try res.next()) |rows| {
        while (try rows.next()) |_| {}
    }
}

const testing = std.testing;

test "startText: logical with pgoutput options, physical with slot and timeline" {
    var buf: [max_start_len]u8 = undefined;
    var ol: pgoutput.Options.List = .{};
    const opts = try (pgoutput.Options{ .publication_names = &.{ "pub", "We\"ird" }, .messages = true, .streaming = .parallel, .origin = .none }).list(&ol);
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "s1" LOGICAL 16/B374D848 ("proto_version" '4', "publication_names" '"pub","We""ird"', "messages" 'true', "streaming" 'parallel', "origin" 'none')
    , try startText(&buf, .{ .logical = .{ .slot = "s1", .start = .fromInt(0x16_B374D848), .plugin_options = opts } }));
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "s1" LOGICAL 0/0
    , try startText(&buf, .{ .logical = .{ .slot = "s1" } }));
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "p" PHYSICAL 1/0 TIMELINE 3
    , try startText(&buf, .{ .physical = .{ .slot = "p", .start = .fromInt(1 << 32), .timeline = 3 } }));
    try testing.expectEqualStrings("START_REPLICATION PHYSICAL 0/10", try startText(&buf, .{ .physical = .{ .start = .fromInt(16) } }));
    // A quote in a value is doubled; a NUL or an empty name is refused.
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "s" LOGICAL 0/0 ("x" 'it''s')
    , try startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = "x", .value = "it's" }} } }));
    try testing.expectError(error.InvalidArgument, startText(&buf, .{ .logical = .{ .slot = "" } }));
    try testing.expectError(error.InvalidArgument, startText(&buf, .{ .logical = .{ .slot = "a\x00b" } }));
    try testing.expectError(error.InvalidArgument, startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = "x", .value = "\x00" }} } }));
    try testing.expectError(error.InvalidArgument, startText(buf[0..20], .{ .logical = .{ .slot = "slot" } }));
    // Names are 1 to 63 bytes (the server cuts longer ones to 63); option
    // names go out in lower case, as the server folds an unquoted one.
    const n63: [63]u8 = @splat('s');
    const n64: [64]u8 = @splat('s');
    _ = try startText(&buf, .{ .logical = .{ .slot = &n63 } });
    try testing.expectError(error.InvalidArgument, startText(&buf, .{ .logical = .{ .slot = &n64 } }));
    try testing.expectError(error.InvalidArgument, startText(&buf, .{ .physical = .{ .slot = &n64, .start = .invalid } }));
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "s" LOGICAL 0/0 ("proto_version" '1')
    , try startText(&buf, .{ .logical = .{ .slot = "s", .plugin_options = &.{.{ .name = "Proto_Version", .value = "1" }} } }));
}

test "pgoutput.Options.list: versions gate streaming and two-phase" {
    var ol: pgoutput.Options.List = .{};
    try testing.expectError(error.InvalidArgument, (pgoutput.Options{ .publication_names = &.{} }).list(&ol));
    try testing.expectError(error.InvalidArgument, (pgoutput.Options{ .publication_names = &.{""} }).list(&ol));
    try testing.expectError(error.InvalidArgument, (pgoutput.Options{ .proto_version = 1, .publication_names = &.{"p"}, .streaming = .on }).list(&ol));
    try testing.expectError(error.InvalidArgument, (pgoutput.Options{ .proto_version = 3, .publication_names = &.{"p"}, .streaming = .parallel }).list(&ol));
    try testing.expectError(error.InvalidArgument, (pgoutput.Options{ .proto_version = 2, .publication_names = &.{"p"}, .two_phase = true }).list(&ol));
    try testing.expectError(error.InvalidArgument, (pgoutput.Options{ .proto_version = 5, .publication_names = &.{"p"} }).list(&ol));
    const l = try (pgoutput.Options{ .proto_version = 3, .publication_names = &.{"p"}, .binary = true, .two_phase = true }).list(&ol);
    try testing.expectEqual(@as(usize, 4), l.len);
    try testing.expectEqualStrings("3", l[0].value.?);
    try testing.expectEqualStrings("\"p\"", l[1].value.?);
    try testing.expectEqualStrings("binary", l[2].name);
    try testing.expectEqualStrings("two_phase", l[3].name);
}

test {
    _ = @import("commands_test.zig");
}
