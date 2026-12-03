// SPDX-License-Identifier: MIT

//! The replication commands (PostgreSQL documentation, "Streaming
//! Replication Protocol") over a `pg` connection opened with
//! `replication=database` (logical) or `replication=true` (physical). Each is
//! a simple query; names are sent as quoted identifiers and option values as
//! quoted strings, so no caller text is spliced in raw.

const std = @import("std");
const pg = @import("pg");
const Conn = pg.conn.Conn;
/// BASE_BACKUP's reply (result sets, a COPY OUT, a result set) has no
/// shape in the query API; libpq's calls take it as libpq's users do.
const lq = pg.libpq;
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
    /// Bounds the command (`error.Timeout`, the server asked to cancel it):
    /// a logical slot waits for the transactions running when it is made.
    timeout: ?std.Io.Duration = null,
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
    var res = try c.simpleQuery(w.buffered(), .{ .timeout = opts.timeout });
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
/// writer. `finish()` it to end the stream. `cb.poll(timeout)` waits for the
/// next message no longer than the time left to the next status update,
/// the stream going on when it runs out.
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

// ── TIMELINE_HISTORY ────────────────────────────────────────────────────────

/// A timeline's history file, as TIMELINE_HISTORY sends it.
pub const TimelineHistory = struct {
    gpa: std.mem.Allocator,
    /// The file's name (`00000002.history`).
    name: Name,
    /// The file's bytes, owned.
    content: []u8,

    /// The switch points, oldest first.
    pub fn entries(h: *const TimelineHistory) HistoryIterator {
        return .{ .rest = h.content };
    }

    pub fn deinit(h: *TimelineHistory) void {
        h.gpa.free(h.content);
        h.* = undefined;
    }
};

/// One line of a history file: `timeline` ended at `switchpoint`, the next
/// one starting there.
pub const HistoryEntry = struct {
    timeline: u32,
    switchpoint: Lsn,
    /// The rest of the line (why the server switched), as written.
    reason: []const u8,
};

/// The lines of a history file, as the server reads them: blank lines and
/// those starting with `#` (after leading white space) skipped; each other
/// line `timeline<TAB>switchpoint[<TAB>reason]`, timelines increasing.
pub const HistoryIterator = struct {
    rest: []const u8,
    last: u32 = 0,

    pub fn next(it: *HistoryIterator) error{MalformedHistory}!?HistoryEntry {
        while (it.rest.len > 0) {
            const nl = std.mem.indexOfScalar(u8, it.rest, '\n') orelse it.rest.len;
            const line = std.mem.trimStart(u8, it.rest[0..nl], " \t\r");
            it.rest = it.rest[@min(nl + 1, it.rest.len)..];
            if (line.len == 0 or line[0] == '#') continue;
            var fields = std.mem.splitScalar(u8, std.mem.trimEnd(u8, line, "\r"), '\t');
            const tli = std.fmt.parseInt(u32, fields.first(), 10) catch return error.MalformedHistory;
            const sp = Lsn.parse(fields.next() orelse return error.MalformedHistory) catch return error.MalformedHistory;
            if (tli <= it.last) return error.MalformedHistory;
            it.last = tli;
            return .{ .timeline = tli, .switchpoint = sp, .reason = fields.rest() };
        }
        return null;
    }
};

/// TIMELINE_HISTORY: the history file of timeline `tli` (2 or later; the
/// first has none), owned by `c.gpa`.
pub fn timelineHistory(c: *Conn, tli: u32) Error!TimelineHistory {
    var buf: [64]u8 = undefined;
    const sql = std.fmt.bufPrint(&buf, "TIMELINE_HISTORY {d}", .{tli}) catch unreachable;
    var res = try c.simpleQuery(sql, .{});
    defer res.deinit();
    const rows = (try res.next()) orelse return error.UnexpectedResult;
    if (rows.columns().len != 2) return error.UnexpectedResult;
    const row = (try rows.next()) orelse return error.UnexpectedResult;
    var h: TimelineHistory = .{ .gpa = c.gpa, .name = .{}, .content = &.{} };
    try h.name.set(row.get(0) orelse return error.UnexpectedResult);
    h.content = try c.gpa.dupe(u8, row.get(1) orelse return error.UnexpectedResult);
    errdefer c.gpa.free(h.content);
    if (try rows.next() != null) return error.UnexpectedResult;
    try finish(&res);
    return h;
}

// ── BASE_BACKUP ─────────────────────────────────────────────────────────────

/// BASE_BACKUP's options (PostgreSQL 15+'s syntax; the server's defaults
/// where null or false).
pub const BackupOptions = struct {
    label: ?[]const u8 = null,
    /// `client` (the default: the archives come through the connection),
    /// `server` (written on the server, at `target_detail`) or `blackhole`.
    target: ?[]const u8 = null,
    target_detail: ?[]const u8 = null,
    /// Tablespace sizes up front and `progress` messages on the way.
    progress: bool = false,
    checkpoint: ?enum { fast, spread } = null,
    /// The WAL the backup needs, in the main archive.
    wal: bool = false,
    /// With `wal = false`: wait for the WAL to be archived (the default).
    wait: ?bool = null,
    /// `gzip`, `lz4`, `zstd` (compressed on the server) …
    compression: ?[]const u8 = null,
    /// `level=5`, `workers=4` …
    compression_detail: ?[]const u8 = null,
    /// Kilobytes per second, 32 to 1048576.
    max_rate: ?u32 = null,
    tablespace_map: bool = false,
    verify_checksums: ?bool = null,
    manifest: ?enum { yes, no, @"force-encode" } = null,
    /// `CRC32C` (the default), `SHA224` … `SHA512`, `NONE`.
    manifest_checksums: ?[]const u8 = null,
    /// Against the manifest sent first by UPLOAD_MANIFEST (PostgreSQL 17+).
    incremental: bool = false,
};

/// UPLOAD_MANIFEST (PostgreSQL 17+): the manifest of an earlier backup,
/// for a BASE_BACKUP with `incremental` on the same connection next.
pub fn uploadManifest(c: *Conn, manifest: []const u8) Error!void {
    var ci = try c.copyIn("UPLOAD_MANIFEST", .{});
    defer ci.deinit();
    ci.writer().writeAll(manifest) catch return error.ConnectionLost;
    _ = try ci.finish();
}

/// The longest BASE_BACKUP text this builds.
pub const max_backup_len = 4096;

/// The BASE_BACKUP text (exposed for tests and logs).
pub fn backupText(buf: []u8, opts: BackupOptions) error{InvalidArgument}![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    put(&w, "BASE_BACKUP") catch return error.InvalidArgument;
    var list: OptionList = .{ .w = &w };
    if (opts.label) |v| try list.add("label", v);
    if (opts.target) |v| try list.add("target", v);
    if (opts.target_detail) |v| try list.add("target_detail", v);
    if (opts.progress) try list.add("progress", null);
    if (opts.checkpoint) |v| try list.add("checkpoint", @tagName(v));
    if (opts.wal) try list.add("wal", null);
    if (opts.wait) |v| try list.add("wait", if (v) "true" else "false");
    if (opts.compression) |v| try list.add("compression", v);
    if (opts.compression_detail) |v| try list.add("compression_detail", v);
    if (opts.max_rate) |v| {
        // An integer: the server takes no quoted string here.
        try list.sep();
        w.print("\"max_rate\" {d}", .{v}) catch return error.InvalidArgument;
    }
    if (opts.tablespace_map) try list.add("tablespace_map", null);
    if (opts.verify_checksums) |v| try list.add("verify_checksums", if (v) "true" else "false");
    if (opts.manifest) |v| try list.add("manifest", @tagName(v));
    if (opts.manifest_checksums) |v| try list.add("manifest_checksums", v);
    if (opts.incremental) try list.add("incremental", null);
    try list.end();
    return w.buffered();
}

pub const Position = struct { lsn: Lsn, timeline: u32 };

pub const Tablespace = struct {
    /// Null for the main data directory.
    oid: ?u32,
    location: ?[]const u8,
    /// Kilobytes, with `progress`.
    size_kb: ?u64,
};

/// What a backup's stream carries, in order: an `archive`, its `data`, the
/// next `archive` …, then `manifest` and its `data`; `progress` anywhere.
pub const BackupMessage = union(enum) {
    /// A new archive starts: its file name, and the tablespace it holds
    /// (empty for the main data directory).
    archive: struct { name: []const u8, tablespace: []const u8 },
    /// The backup manifest follows.
    manifest,
    /// Bytes of the current archive or of the manifest.
    data: []const u8,
    /// Bytes done so far (`progress`).
    progress: u64,
};

pub const BackupError = pg.conn.QueryError || error{
    /// The server refused the command (`pg.libpq.errorMessage(c)` has its text);
    /// the connection is usable.
    ServerError,
    InvalidArgument,
    UnexpectedResult,
};

/// A BASE_BACKUP in progress (`baseBackup`): `next()` until null, then
/// `end` holds where the backup's WAL ends.
pub const Backup = struct {
    c: *Conn,
    start: Position,
    /// One per tablespace, the main data directory's included.
    tablespaces: []const Tablespace,
    end: ?Position = null,
    state: enum { copy, end, done } = .copy,
    held: ?[]u8 = null,
    ts_result: pg.query.Result,
    ts: []Tablespace,

    /// The next message (borrowed until the next call), or null once the
    /// backup is over and `end` is set.
    pub fn next(b: *Backup) BackupError!?BackupMessage {
        const c = b.c;
        b.release();
        while (true) switch (b.state) {
            .copy => switch (try lq.getCopyData(c, false)) {
                .data => |d| {
                    b.held = d;
                    return try parseBackupMessage(d);
                },
                .none => unreachable, // a blocking read
                .done => b.state = .end,
            },
            .end => {
                var r = (try lq.getResult(c)) orelse return error.UnexpectedResult;
                defer r.deinit();
                switch (r.status) {
                    .command_ok => {}, // the COPY's own end
                    .tuples_ok => {
                        b.end = try position(&r);
                        b.state = .done;
                        try endCommand(c);
                        return null;
                    },
                    else => return refused(c, r.status),
                }
            },
            .done => return null,
        };
    }

    fn release(b: *Backup) void {
        if (b.held) |h| b.c.gpa.free(h);
        b.held = null;
    }

    /// Reads what is left of the backup (an unfinished one runs to its end:
    /// the protocol has no way to stop it but closing the connection).
    pub fn deinit(b: *Backup) void {
        while (b.state != .done) {
            _ = b.next() catch {
                drain(b.c);
                break;
            };
        }
        b.release();
        b.c.gpa.free(b.ts);
        b.ts_result.deinit();
        b.* = undefined;
    }
};

/// BASE_BACKUP on a physical replication connection (PostgreSQL 15+'s
/// stream format): returns once the server sent the start position and the
/// tablespaces; the archives come through `next()`.
pub fn baseBackup(c: *Conn, opts: BackupOptions) BackupError!Backup {
    var buf: [max_backup_len]u8 = undefined;
    try lq.sendQuery(c, try backupText(&buf, opts));
    var r1 = (try lq.getResult(c)) orelse return error.UnexpectedResult;
    defer r1.deinit();
    if (r1.status != .tuples_ok) return refused(c, r1.status);
    const start = position(&r1) catch |e| return drained(c, e);
    var r2 = (try lq.getResult(c)) orelse return error.UnexpectedResult;
    errdefer r2.deinit();
    if (r2.status != .tuples_ok) return refused(c, r2.status);
    if (r2.nfields() != 3) return drained(c, error.UnexpectedResult);
    const ts = try c.gpa.alloc(Tablespace, r2.ntuples);
    errdefer c.gpa.free(ts);
    for (ts, 0..) |*t, i| t.* = .{
        .oid = if (r2.value(i, 0)) |v| std.fmt.parseInt(u32, v, 10) catch return drained(c, error.UnexpectedResult) else null,
        .location = r2.value(i, 1),
        .size_kb = if (r2.value(i, 2)) |v| std.fmt.parseInt(u64, v, 10) catch return drained(c, error.UnexpectedResult) else null,
    };
    var b: Backup = .{ .c = c, .start = start, .tablespaces = ts, .ts = ts, .ts_result = r2 };
    // The archives' COPY, or (another target) the end at once.
    var r3 = (try lq.getResult(c)) orelse return error.UnexpectedResult;
    defer r3.deinit();
    switch (r3.status) {
        .copy_out => {},
        .tuples_ok => {
            b.end = position(&r3) catch |e| return drained(c, e);
            b.state = .done;
            try endCommand(c);
        },
        else => return refused(c, r3.status),
    }
    return b;
}

/// One CopyData message of a backup's stream (exposed for tests and tools
/// reading a recorded stream).
pub fn parseBackupMessage(d: []const u8) error{UnexpectedResult}!BackupMessage {
    if (d.len == 0) return error.UnexpectedResult;
    const body = d[1..];
    switch (d[0]) {
        'n' => {
            const z1 = std.mem.indexOfScalar(u8, body, 0) orelse return error.UnexpectedResult;
            const rest = body[z1 + 1 ..];
            const z2 = std.mem.indexOfScalar(u8, rest, 0) orelse return error.UnexpectedResult;
            if (z2 + 1 != rest.len) return error.UnexpectedResult;
            return .{ .archive = .{ .name = body[0..z1], .tablespace = rest[0..z2] } };
        },
        'm' => return if (body.len == 0) .manifest else error.UnexpectedResult,
        'd' => return .{ .data = body },
        'p' => {
            if (body.len != 8) return error.UnexpectedResult;
            const v = std.mem.readInt(i64, body[0..8], .big);
            return .{ .progress = std.math.cast(u64, v) orelse return error.UnexpectedResult };
        },
        else => return error.UnexpectedResult,
    }
}

/// A position result set: one row, LSN and timeline.
fn position(r: *const pg.query.Result) error{UnexpectedResult}!Position {
    if (r.nfields() != 2 or r.ntuples != 1) return error.UnexpectedResult;
    return .{
        .lsn = Lsn.parse(r.value(0, 0) orelse return error.UnexpectedResult) catch return error.UnexpectedResult,
        .timeline = std.fmt.parseInt(u32, r.value(0, 1) orelse return error.UnexpectedResult, 10) catch return error.UnexpectedResult,
    };
}

/// Reads the command's results to their end, refusing any but its tag.
fn endCommand(c: *Conn) BackupError!void {
    var bad = false;
    while (try lq.getResult(c)) |r0| {
        var r = r0;
        defer r.deinit();
        switch (r.status) {
            .command_ok => {},
            .fatal_error => return refused(c, .fatal_error),
            else => bad = true,
        }
    }
    if (bad) return error.UnexpectedResult;
}

/// A result that is not the command's next: the server's refusal, or the
/// wrong shape. What is left of the command is read first.
fn refused(c: *Conn, status: pg.query.Status) BackupError {
    return drained(c, if (status == .fatal_error) error.ServerError else error.UnexpectedResult);
}

fn drained(c: *Conn, e: BackupError) BackupError {
    drain(c);
    return e;
}

/// Reads what is left of the command (or gives up when reading fails).
fn drain(c: *Conn) void {
    while (true) {
        // A COPY's data first (none in progress: NoCopyInProgress).
        while (true) switch (lq.getCopyData(c, false) catch break) {
            .data => |d| c.gpa.free(d),
            else => break,
        };
        var r = (lq.getResult(c) catch return) orelse return;
        r.deinit();
    }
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
        \\START_REPLICATION SLOT "s1" LOGICAL 0/00000000
    , try startText(&buf, .{ .logical = .{ .slot = "s1" } }));
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "p" PHYSICAL 1/00000000 TIMELINE 3
    , try startText(&buf, .{ .physical = .{ .slot = "p", .start = .fromInt(1 << 32), .timeline = 3 } }));
    try testing.expectEqualStrings("START_REPLICATION PHYSICAL 0/00000010", try startText(&buf, .{ .physical = .{ .start = .fromInt(16) } }));
    // A quote in a value is doubled; a NUL or an empty name is refused.
    try testing.expectEqualStrings(
        \\START_REPLICATION SLOT "s" LOGICAL 0/00000000 ("x" 'it''s')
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
        \\START_REPLICATION SLOT "s" LOGICAL 0/00000000 ("proto_version" '1')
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
