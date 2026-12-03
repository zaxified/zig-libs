// SPDX-License-Identifier: MIT

//! Tracing a connection: a `Tracer` receives every protocol message in both
//! directions as it is sent or read (and the one-byte answers to SSLRequest),
//! as structured events. `LibpqText` is one tracer: it writes libpq's PQtrace
//! format to a `*std.Io.Writer` (checked against the pinned libpq's PQtrace
//! output by `tools/interop.zig`); a metrics or span exporter is another,
//! the consumer's own.
//!
//! The format is libpq's documented one (an optional timestamp, the
//! direction F or B, the message length, its type, its fields separated by
//! spaces; protocol strings in double quotes, data in single quotes,
//! unprintable bytes as \xNN), field by field as the protocol documentation
//! lays the messages out. PQTRACE_REGRESS_MODE masks what changes from run
//! to run (OIDs, process ids, keys, an error's file/line/routine) as libpq
//! does; timestamps are UTC (libpq prints local time).

const std = @import("std");
const Writer = std.Io.Writer;

pub const Direction = enum {
    /// Client to server ("F").
    frontend,
    /// Server to client ("B").
    backend,
};

pub const Event = union(enum) {
    /// One whole protocol message. `tag` is null for the untagged startup
    /// packets (StartupMessage, SSLRequest, GSSENCRequest, CancelRequest);
    /// `payload` is what follows the length (for an untagged packet: the
    /// request code and the rest).
    message: struct { direction: Direction, tag: ?u8, payload: []const u8 },
    /// The server's one-byte answer to SSLRequest (`kind` "SSLResponse") or
    /// GSSENCRequest ("GSSENCResponse").
    char_response: struct { kind: []const u8, byte: u8 },
    /// A query was sent: a simple query (`.simple`, any number of
    /// statements) or a statement run (`.extended`). One `query_end`
    /// follows for each, in the order they were sent.
    query_start: QueryStart,
    /// A query sent earlier is answered (or never will be).
    query_end: QueryEnd,
    /// The connect tries one address of a host (the `Diagnostic.Attempt`
    /// that `connect_end` reports comes after it).
    connect_start: ConnectStart,
    /// One entry of the connect's `Diagnostic`: an address tried, or a host
    /// skipped before connecting (then without a `connect_start`).
    connect_end: ConnectEnd,
};

pub const QueryKind = enum {
    /// Query: the text holds any number of statements.
    simple,
    /// Parse/Bind/Execute, or Bind/Execute of a prepared statement.
    extended,
};

pub const QueryStart = struct {
    kind: QueryKind,
    /// The SQL text; null for a prepared statement's run (see `statement`).
    sql: ?[]const u8,
    /// The prepared statement run, by its server-side name; null otherwise
    /// (and "" for the unnamed statement a prepared run uses).
    statement: ?[]const u8 = null,
};

pub const QueryEnd = struct {
    kind: QueryKind,
    outcome: Outcome,
    /// Data rows the server sent for it (summed over a simple query's
    /// statements; counted also when rows are streamed to the caller).
    rows: u64,
    /// The statements that completed (CommandComplete or EmptyQuery):
    /// 1 for a statement run, any number for a simple query.
    statements: u32,
    /// The last CommandComplete tag ("" when none), cut at 63 bytes;
    /// `query.Complete.init(tag)` reads its row count.
    tag: []const u8,
    /// From `query_start` to here, on the awake clock (connection-side:
    /// it includes the wait for earlier queries in a pipeline).
    duration_ns: u64,

    pub const Outcome = union(enum) {
        /// Every statement ran (a simple query's last one ended it).
        ok,
        /// The server's error: its SQLSTATE, null when it sent none (the
        /// first error of a simple query; the statements after it were not
        /// run).
        server_error: ?[5]u8,
        /// Skipped by the server: an earlier error aborted the pipeline.
        pipeline_aborted,
        /// The connection ended before the answer.
        lost,
    };
};

pub const ConnectStart = struct {
    /// The host's index in `Config.hosts`, and what it names (`host`, or
    /// `hostaddr` when only that is given; "" for the default).
    host_index: usize,
    host: []const u8,
    port: u16,
    /// The address tried (an IP address, or the Unix socket).
    address: @FieldType(Attempt, "address"),
};

const Attempt = @import("conn.zig").Diagnostic.Attempt;

pub const ConnectEnd = struct {
    host: []const u8,
    /// How it went: the `Diagnostic` entry (address, verdict, SQLSTATE,
    /// error).
    attempt: Attempt,
    /// From `connect_start` (0 for a host skipped before connecting).
    duration_ns: u64,
};

/// Receives a connection's events (`Config.tracer`). Called on the
/// connection's thread, inside the call that sent or read the message; the
/// slices are valid during the call only.
pub const Tracer = struct {
    ctx: ?*anyopaque = null,
    event: *const fn (ctx: ?*anyopaque, e: Event) void,
};

/// libpq's PQsetTraceFlags bits.
pub const Flags = packed struct(u32) {
    /// PQTRACE_SUPPRESS_TIMESTAMPS.
    suppress_timestamps: bool = false,
    /// PQTRACE_REGRESS_MODE.
    regress_mode: bool = false,
    _: u30 = 0,
};

/// PQtrace's text, written to `w` (not flushed per line; write errors are
/// ignored, as libpq ignores its fprintf's).
pub const LibpqText = struct {
    w: *Writer,
    flags: Flags = .{},
    /// For the timestamps (real-time clock, UTC); null prints none.
    io: ?std.Io = null,
    /// The last authentication request read: which kind of response a
    /// 'p' message is (libpq keeps this when it sends).
    last_auth: i32 = -1,

    pub fn tracer(t: *LibpqText) Tracer {
        return .{ .ctx = t, .event = handle };
    }

    fn handle(ctx: ?*anyopaque, e: Event) void {
        const t: *LibpqText = @ptrCast(@alignCast(ctx.?));
        t.write(e) catch {};
    }

    pub fn write(t: *LibpqText, e: Event) Writer.Error!void {
        // PQtrace prints protocol messages only.
        switch (e) {
            .message, .char_response => {},
            .query_start, .query_end, .connect_start, .connect_end => return,
        }
        try t.timestamp();
        switch (e) {
            .char_response => |r| {
                try t.w.print("B\t1\t{s}\t", .{r.kind});
                try byte1(t.w, r.byte);
                try t.w.writeByte('\n');
            },
            .message => |m| {
                if (m.tag) |tag| {
                    try formatTagged(t, m.direction, tag, m.payload);
                } else try formatUntagged(t.w, m.payload, t.flags.regress_mode);
            },
            .query_start, .query_end, .connect_start, .connect_end => unreachable,
        }
    }

    fn timestamp(t: *LibpqText) Writer.Error!void {
        if (t.flags.suppress_timestamps) return;
        const io = t.io orelse return;
        const now = std.Io.Clock.real.now(io);
        const ns: u96 = @intCast(@max(0, now.toNanoseconds()));
        const secs: u64 = @intCast(ns / std.time.ns_per_s);
        const micros: u64 = @intCast(ns % std.time.ns_per_s / std.time.ns_per_us);
        const es: std.time.epoch.EpochSeconds = .{ .secs = secs };
        const day = es.getEpochDay().calculateYearDay();
        const md = day.calculateMonthDay();
        const ds = es.getDaySeconds();
        try t.w.print("{d:0>4}-{d:0>2}-{d:0>2} {d:0>2}:{d:0>2}:{d:0>2}.{d:0>6}\t", .{
            day.year,             md.month.numeric(),      md.day_index + 1,
            ds.getHoursIntoDay(), ds.getMinutesIntoHour(), ds.getSecondsIntoMinute(),
            micros,
        });
    }
};

/// A message's fields, read in order; reading past the end gives zeros and
/// empty strings (a well-formed message never does).
const Cursor = struct {
    p: []const u8,
    i: usize = 0,

    fn left(c: *const Cursor) usize {
        return c.p.len - @min(c.i, c.p.len);
    }
};

fn isPrint(b: u8) bool {
    return b >= 0x20 and b < 0x7f;
}

fn byte1(w: *Writer, b: u8) Writer.Error!void {
    if (isPrint(b)) try w.print(" {c}", .{b}) else try w.print(" \\x{x:0>2}", .{b});
}

fn outByte1(w: *Writer, c: *Cursor) Writer.Error!u8 {
    const b = if (c.i < c.p.len) c.p[c.i] else 0;
    c.i += 1;
    try byte1(w, b);
    return b;
}

fn outInt16(w: *Writer, c: *Cursor) Writer.Error!i32 {
    const v: u16 = if (c.i + 2 <= c.p.len) std.mem.readInt(u16, c.p[c.i..][0..2], .big) else 0;
    c.i += 2;
    try w.print(" {d}", .{v});
    return v;
}

fn outInt32(w: *Writer, c: *Cursor, suppress: bool) Writer.Error!i32 {
    const v: i32 = if (c.i + 4 <= c.p.len) std.mem.readInt(i32, c.p[c.i..][0..4], .big) else 0;
    c.i += 4;
    if (suppress) try w.writeAll(" NNNN") else try w.print(" {d}", .{v});
    return v;
}

fn outString(w: *Writer, c: *Cursor, suppress: bool) Writer.Error!void {
    const rest = c.p[@min(c.i, c.p.len)..];
    const s = rest[0 .. std.mem.indexOfScalar(u8, rest, 0) orelse rest.len];
    c.i += s.len + 1;
    if (suppress) return w.writeAll(" \"SSSS\"");
    try w.print(" \"{s}\"", .{s});
}

fn outNchar(w: *Writer, c: *Cursor, len_in: i64, suppress: bool) Writer.Error!void {
    const len: usize = @intCast(@max(0, @min(len_in, @as(i64, @intCast(c.left())))));
    const v = c.p[@min(c.i, c.p.len)..][0..len];
    c.i += @intCast(@max(0, len_in));
    if (suppress) return w.writeAll(" 'BBBB'");
    try w.writeAll(" '");
    for (v) |b| {
        if (isPrint(b)) try w.writeByte(b) else try w.print("\\x{x:0>2}", .{b});
    }
    try w.writeByte('\'');
}

fn formatTagged(t: *LibpqText, dir: Direction, tag: u8, payload: []const u8) Writer.Error!void {
    const w = t.w;
    const regress = t.flags.regress_mode;
    const f = dir == .frontend;
    const length: i64 = @as(i64, @intCast(payload.len)) + 4;
    const prefix = if (f) "F" else "B";
    if (regress and !f and (tag == 'E' or tag == 'N')) {
        try w.print("{s}\tNN\t", .{prefix});
    } else try w.print("{s}\t{d}\t", .{ prefix, length });
    var c: Cursor = .{ .p = payload };
    switch (tag) {
        '1' => try w.writeAll("ParseComplete"),
        '2' => try w.writeAll("BindComplete"),
        '3' => try w.writeAll("CloseComplete"),
        'A' => {
            try w.writeAll("NotificationResponse\t");
            _ = try outInt32(w, &c, regress);
            try outString(w, &c, false);
            try outString(w, &c, false);
        },
        'B' => {
            try w.writeAll("Bind\t");
            try outString(w, &c, false);
            try outString(w, &c, false);
            var n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| _ = try outInt16(w, &c);
            n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| {
                const len = try outInt32(w, &c, false);
                if (len == -1) continue;
                try outNchar(w, &c, len, false);
            }
            n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| _ = try outInt16(w, &c);
        },
        'c' => try w.writeAll("CopyDone"),
        'C' => if (f) {
            try w.writeAll("Close\t");
            _ = try outByte1(w, &c);
            try outString(w, &c, false);
        } else {
            try w.writeAll("CommandComplete\t");
            try outString(w, &c, false);
        },
        'd' => {
            try w.writeAll("CopyData\t");
            try outNchar(w, &c, @intCast(c.left()), regress);
        },
        'D' => if (f) {
            try w.writeAll("Describe\t");
            _ = try outByte1(w, &c);
            try outString(w, &c, false);
        } else {
            try w.writeAll("DataRow\t");
            const n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| {
                const len = try outInt32(w, &c, false);
                if (len == -1) continue;
                try outNchar(w, &c, len, false);
            }
        },
        'E' => if (f) {
            try w.writeAll("Execute\t");
            try outString(w, &c, false);
            _ = try outInt32(w, &c, false);
        } else try noticeOrError(w, "ErrorResponse", &c, regress),
        'f' => {
            try w.writeAll("CopyFail\t");
            try outString(w, &c, false);
        },
        'p' => {
            switch (t.last_auth) {
                7, 8 => {
                    try w.writeAll("GSSResponse\t");
                    try outNchar(w, &c, @intCast(c.left()), regress);
                },
                3, 5 => {
                    try w.writeAll("PasswordMessage\t");
                    try outString(w, &c, false);
                },
                10 => {
                    try w.writeAll("SASLInitialResponse\t");
                    try outString(w, &c, false);
                    const n = try outInt32(w, &c, false);
                    if (n != -1) try outNchar(w, &c, n, regress);
                },
                11 => {
                    try w.writeAll("SASLResponse\t");
                    try outNchar(w, &c, @intCast(c.left()), regress);
                },
                else => try w.writeAll("UnknownAuthenticationResponse"),
            }
            t.last_auth = -1;
        },
        'F' => {
            try w.writeAll("FunctionCall\t");
            _ = try outInt32(w, &c, regress);
            var n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| _ = try outInt16(w, &c);
            n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| {
                const len = try outInt32(w, &c, false);
                if (len == -1) continue;
                try outNchar(w, &c, len, false);
            }
            _ = try outInt16(w, &c);
        },
        'G' => try copyResponse(w, "CopyInResponse\t", &c),
        'H' => if (f) try w.writeAll("Flush") else try copyResponse(w, "CopyOutResponse\t", &c),
        'I' => try w.writeAll("EmptyQueryResponse"),
        'K' => {
            try w.writeAll("BackendKeyData\t");
            _ = try outInt32(w, &c, regress);
            try outNchar(w, &c, @intCast(c.left()), regress);
        },
        'n' => try w.writeAll("NoData"),
        'N' => try noticeOrError(w, "NoticeResponse", &c, regress),
        'P' => {
            try w.writeAll("Parse\t");
            try outString(w, &c, false);
            try outString(w, &c, false);
            const n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| _ = try outInt32(w, &c, regress);
        },
        'Q' => {
            try w.writeAll("Query\t");
            try outString(w, &c, false);
        },
        'R' => try authentication(t, &c),
        's' => try w.writeAll("PortalSuspended"),
        'S' => if (f) try w.writeAll("Sync") else {
            try w.writeAll("ParameterStatus\t");
            try outString(w, &c, false);
            try outString(w, &c, false);
        },
        't' => {
            try w.writeAll("ParameterDescription\t");
            const n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| _ = try outInt32(w, &c, regress);
        },
        'T' => {
            try w.writeAll("RowDescription\t");
            const n = try outInt16(w, &c);
            for (0..@intCast(n)) |_| {
                try outString(w, &c, false);
                _ = try outInt32(w, &c, regress);
                _ = try outInt16(w, &c);
                _ = try outInt32(w, &c, regress);
                _ = try outInt16(w, &c);
                _ = try outInt32(w, &c, false);
                _ = try outInt16(w, &c);
            }
        },
        'v' => {
            try w.writeAll("NegotiateProtocolVersion\t");
            _ = try outInt32(w, &c, false);
            const n = try outInt32(w, &c, false);
            for (0..@intCast(@max(n, 0))) |_| try outString(w, &c, false);
        },
        'V' => {
            try w.writeAll("FunctionCallResponse\t");
            const len = try outInt32(w, &c, false);
            if (len != -1) try outNchar(w, &c, len, false);
        },
        'W' => {
            try w.writeAll("CopyBothResponse\t");
            _ = try outByte1(w, &c);
            // libpq's cursor counts the type byte and the length word: its
            // loop runs while a whole int16 is left.
            while (length > @as(i64, @intCast(c.i)) + 5) _ = try outInt16(w, &c);
        },
        'X' => try w.writeAll("Terminate"),
        'Z' => {
            try w.writeAll("ReadyForQuery\t");
            _ = try outByte1(w, &c);
        },
        else => try w.print("Unknown message: {x:0>2}", .{tag}),
    }
    try w.writeByte('\n');
    // libpq's own check that every byte was shown.
    if (@as(i64, @intCast(c.i)) + 4 != length) try w.print("mismatched message length: consumed {d}, expected {d}\n", .{ c.i + 4, length });
}

fn noticeOrError(w: *Writer, name: []const u8, c: *Cursor, regress: bool) Writer.Error!void {
    try w.print("{s}\t", .{name});
    while (true) {
        const field = try outByte1(w, c);
        if (field == 0) break;
        try outString(w, c, regress and (field == 'L' or field == 'F' or field == 'R'));
    }
}

fn copyResponse(w: *Writer, name: []const u8, c: *Cursor) Writer.Error!void {
    try w.writeAll(name);
    _ = try outByte1(w, c);
    const n = try outInt16(w, c);
    for (0..@intCast(n)) |_| _ = try outInt16(w, c);
}

fn authentication(t: *LibpqText, c: *Cursor) Writer.Error!void {
    const w = t.w;
    const code: i32 = if (c.p.len >= 4) std.mem.readInt(i32, c.p[0..4], .big) else 0;
    c.i = 4;
    t.last_auth = code;
    switch (code) {
        0 => try w.writeAll("AuthenticationOk"),
        3 => try w.writeAll("AuthenticationCleartextPassword"),
        5 => try w.writeAll("AuthenticationMD5Password"),
        7 => try w.writeAll("AuthenticationGSS"),
        8 => {
            try w.writeAll("AuthenticationGSSContinue\t");
            try outNchar(w, c, @intCast(c.left()), t.flags.regress_mode);
        },
        9 => try w.writeAll("AuthenticationSSPI"),
        10 => {
            try w.writeAll("AuthenticationSASL\t");
            while (c.i < c.p.len and c.p[c.i] != 0) try outString(w, c, false);
            try outString(w, c, false);
        },
        11 => {
            try w.writeAll("AuthenticationSASLContinue\t");
            try outNchar(w, c, @intCast(c.left()), t.flags.regress_mode);
        },
        12 => {
            try w.writeAll("AuthenticationSASLFinal\t");
            try outNchar(w, c, @intCast(c.left()), t.flags.regress_mode);
        },
        else => try w.print("Unknown authentication message {d}", .{code}),
    }
}

/// The untagged packets: `payload` is what follows the length.
fn formatUntagged(w: *Writer, payload: []const u8, regress: bool) Writer.Error!void {
    const length = payload.len + 4;
    try w.print("F\t{d}\t", .{length});
    if (length < 8) return w.writeAll("Unknown message\n");
    var c: Cursor = .{ .p = payload };
    const code = std.mem.readInt(u32, payload[0..4], .big);
    if (code == 80877102 and length >= 16) {
        try w.writeAll("CancelRequest\t");
        _ = try outInt16(w, &c);
        _ = try outInt16(w, &c);
        _ = try outInt32(w, &c, regress);
        try outNchar(w, &c, @intCast(c.left()), regress);
    } else if (code == 80877103) {
        try w.writeAll("SSLRequest\t");
        _ = try outInt16(w, &c);
        _ = try outInt16(w, &c);
    } else if (code == 80877104) {
        try w.writeAll("GSSENCRequest\t");
        _ = try outInt16(w, &c);
        _ = try outInt16(w, &c);
    } else {
        try w.writeAll("StartupMessage\t");
        _ = try outInt16(w, &c);
        _ = try outInt16(w, &c);
        while (c.i < c.p.len and c.p[c.i] != 0) {
            try outString(w, &c, false);
            try outString(w, &c, false);
        }
    }
    try w.writeByte('\n');
}

/// Passes everything written through to `target` and hands each completed
/// frontend message to the tracer. `untagged_next` marks the next message
/// as a startup packet (length first, no tag).
pub const Tee = struct {
    target: *Writer = undefined,
    tracer: Tracer,
    gpa: std.mem.Allocator,
    pending: std.ArrayList(u8) = .empty,
    untagged_next: bool = false,
    interface: Writer = .{ .vtable = &vtable, .buffer = &.{} },

    const vtable: Writer.VTable = .{ .drain = drain };

    pub fn deinit(t: *Tee) void {
        t.pending.deinit(t.gpa);
    }

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const t: *Tee = @fieldParentPtr("interface", w);
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try t.target.writeAll(d);
            t.feed(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            try t.target.writeAll(last);
            t.feed(last);
        }
        return n + last.len * splat;
    }

    fn feed(t: *Tee, bytes: []const u8) void {
        var rest = bytes;
        while (rest.len > 0) {
            const header: usize = if (t.untagged_next) 4 else 5;
            if (t.pending.items.len < header) {
                const k = @min(header - t.pending.items.len, rest.len);
                t.pending.appendSlice(t.gpa, rest[0..k]) catch return t.lose();
                rest = rest[k..];
                if (t.pending.items.len < header) return;
            }
            const len_at: usize = header - 4;
            const len = std.mem.readInt(u32, t.pending.items[len_at..][0..4], .big);
            const total = len_at + @as(usize, len);
            if (len < 4) return t.lose();
            const k = @min(total - t.pending.items.len, rest.len);
            t.pending.appendSlice(t.gpa, rest[0..k]) catch return t.lose();
            rest = rest[k..];
            if (t.pending.items.len == total) {
                const p = t.pending.items;
                if (t.untagged_next) {
                    t.tracer.event(t.tracer.ctx, .{ .message = .{ .direction = .frontend, .tag = null, .payload = p[4..] } });
                    t.untagged_next = false;
                } else t.tracer.event(t.tracer.ctx, .{ .message = .{ .direction = .frontend, .tag = p[0], .payload = p[5..] } });
                t.pending.clearRetainingCapacity();
            }
        }
    }

    /// Out of memory or a malformed stream: tracing of this message stops.
    fn lose(t: *Tee) void {
        t.pending.clearRetainingCapacity();
    }
};

const testing = std.testing;

fn text(flags: Flags, events: []const Event) ![]u8 {
    var aw: Writer.Allocating = .init(testing.allocator);
    errdefer aw.deinit();
    var t: LibpqText = .{ .w = &aw.writer, .flags = flags };
    for (events) |e| try t.write(e);
    return aw.toOwnedSlice();
}

test "libpq's trace format, field by field" {
    const regress: Flags = .{ .suppress_timestamps = true, .regress_mode = true };
    const got = try text(regress, &.{
        .{ .message = .{ .direction = .frontend, .tag = 'Q', .payload = "SELECT 1\x00" } },
        .{ .message = .{ .direction = .backend, .tag = 'T', .payload = "\x00\x01a\x00\x00\x00\x00\x07\x00\x01\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00" } },
        .{ .message = .{ .direction = .backend, .tag = 'D', .payload = "\x00\x02\x00\x00\x00\x02\x01x\xff\xff\xff\xff" } },
        .{ .message = .{ .direction = .backend, .tag = 'E', .payload = "SERROR\x00Fpostgres.c\x00L12\x00\x00" } },
        .{ .message = .{ .direction = .backend, .tag = 'Z', .payload = "I" } },
        .{ .char_response = .{ .kind = "SSLResponse", .byte = 'N' } },
        .{ .message = .{ .direction = .frontend, .tag = null, .payload = "\x00\x03\x00\x00user\x00u\x00\x00" } },
    });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("F\t13\tQuery\t \"SELECT 1\"\nB\t26\tRowDescription\t 1 \"a\" NNNN 1 NNNN 4 -1 0\nB\t16\tDataRow\t 2 2 '\\x01x' -1\nB\tNN\tErrorResponse\t S \"ERROR\" F \"SSSS\" L \"SSSS\" \\x00\nB\t5\tReadyForQuery\t I\nB\t1\tSSLResponse\t N\nF\t16\tStartupMessage\t 3 0 \"user\" \"u\"\n", got);
}

test "an MD5 request's salt is not shown: libpq's length check line follows" {
    const got = try text(.{ .suppress_timestamps = true }, &.{
        .{ .message = .{ .direction = .backend, .tag = 'R', .payload = "\x00\x00\x00\x05abcd" } },
        .{ .message = .{ .direction = .frontend, .tag = 'p', .payload = "md5x\x00" } },
    });
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("B\t12\tAuthenticationMD5Password\nmismatched message length: consumed 8, expected 12\nF\t9\tPasswordMessage\t \"md5x\"\n", got);
}

const Case = struct { e: Event, want: []const u8 };

fn fe(tag: ?u8, payload: []const u8) Event {
    return .{ .message = .{ .direction = .frontend, .tag = tag, .payload = payload } };
}

fn be(tag: u8, payload: []const u8) Event {
    return .{ .message = .{ .direction = .backend, .tag = tag, .payload = payload } };
}

/// Writes the cases through one `LibpqText` (its state carries from one to
/// the next) and checks each one's text.
fn expectLines(flags: Flags, cases: []const Case) !void {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    var t: LibpqText = .{ .w = &aw.writer, .flags = flags };
    for (cases) |c| {
        const start = aw.written().len;
        try t.write(c.e);
        try testing.expectEqualStrings(c.want, aw.written()[start..]);
    }
}

// The layouts follow the protocol documentation; the kinds a session after
// connecting produces are also compared with libpq's PQtrace live, in
// `tools/interop.zig`.
test "every message kind, as PQtrace writes it" {
    try expectLines(.{ .suppress_timestamps = true }, &.{
        .{ .e = fe(null, "\x04\xd2\x16\x2f"), .want = "F\t8\tSSLRequest\t 1234 5679\n" },
        .{ .e = .{ .char_response = .{ .kind = "SSLResponse", .byte = 'S' } }, .want = "B\t1\tSSLResponse\t S\n" },
        .{ .e = fe(null, "\x04\xd2\x16\x30"), .want = "F\t8\tGSSENCRequest\t 1234 5680\n" },
        .{ .e = .{ .char_response = .{ .kind = "GSSENCResponse", .byte = 0 } }, .want = "B\t1\tGSSENCResponse\t \\x00\n" },
        .{ .e = fe(null, "\x04\xd2\x16\x2e\x00\x00\x00\x07\x01\x02\x03\x04"), .want = "F\t16\tCancelRequest\t 1234 5678 7 '\\x01\\x02\\x03\\x04'\n" },
        // Too short for a cancel request's key: libpq calls it a startup packet.
        .{ .e = fe(null, "\x04\xd2\x16\x2e\x00\x00\x00\x07"), .want = "F\t12\tStartupMessage\t 1234 5678\n" },
        .{ .e = fe(null, "\x00\x03"), .want = "F\t6\tUnknown message\n" },
        .{ .e = fe(null, "\x00\x03\x00\x00user\x00u\x00database\x00d\x00\x00"), .want = "F\t27\tStartupMessage\t 3 0 \"user\" \"u\" \"database\" \"d\"\n" },
        // Authentication: each 'p' is named by the request before it, once.
        .{ .e = be('R', "\x00\x00\x00\x03"), .want = "B\t8\tAuthenticationCleartextPassword\n" },
        .{ .e = fe('p', "pw\x00"), .want = "F\t7\tPasswordMessage\t \"pw\"\n" },
        .{ .e = fe('p', ""), .want = "F\t4\tUnknownAuthenticationResponse\n" },
        .{ .e = be('R', "\x00\x00\x00\x07"), .want = "B\t8\tAuthenticationGSS\n" },
        .{ .e = fe('p', "gss"), .want = "F\t7\tGSSResponse\t 'gss'\n" },
        .{ .e = be('R', "\x00\x00\x00\x08tok"), .want = "B\t11\tAuthenticationGSSContinue\t 'tok'\n" },
        .{ .e = fe('p', "gs2"), .want = "F\t7\tGSSResponse\t 'gs2'\n" },
        .{ .e = be('R', "\x00\x00\x00\x09"), .want = "B\t8\tAuthenticationSSPI\n" },
        .{ .e = be('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"), .want = "B\t42\tAuthenticationSASL\t \"SCRAM-SHA-256-PLUS\" \"SCRAM-SHA-256\" \"\"\n" },
        .{ .e = fe('p', "SCRAM-SHA-256\x00\x00\x00\x00\x03n,,"), .want = "F\t25\tSASLInitialResponse\t \"SCRAM-SHA-256\" 3 'n,,'\n" },
        .{ .e = be('R', "\x00\x00\x00\x0br=x"), .want = "B\t11\tAuthenticationSASLContinue\t 'r=x'\n" },
        .{ .e = fe('p', "c=y"), .want = "F\t7\tSASLResponse\t 'c=y'\n" },
        .{ .e = be('R', "\x00\x00\x00\x0cv=z"), .want = "B\t11\tAuthenticationSASLFinal\t 'v=z'\n" },
        .{ .e = be('R', "\x00\x00\x00\x0aOAUTHBEARER\x00\x00"), .want = "B\t21\tAuthenticationSASL\t \"OAUTHBEARER\" \"\"\n" },
        .{ .e = fe('p', "OAUTHBEARER\x00\xff\xff\xff\xff"), .want = "F\t20\tSASLInitialResponse\t \"OAUTHBEARER\" -1\n" },
        .{ .e = be('R', "\x00\x00\x00\x00"), .want = "B\t8\tAuthenticationOk\n" },
        .{ .e = be('R', "\x00\x00\x00\x63"), .want = "B\t8\tUnknown authentication message 99\n" },
        .{ .e = be('R', "\x00\x00"), .want = "B\t6\tAuthenticationOk\nmismatched message length: consumed 8, expected 6\n" },
        .{ .e = be('K', "\x00\x00\x00\x07\x01\x02\x03\x04"), .want = "B\t12\tBackendKeyData\t 7 '\\x01\\x02\\x03\\x04'\n" },
        .{ .e = be('S', "a\x00b\x00"), .want = "B\t8\tParameterStatus\t \"a\" \"b\"\n" },
        .{ .e = be('v', "\x00\x03\x00\x02\x00\x00\x00\x01_pq_.x\x00"), .want = "B\t19\tNegotiateProtocolVersion\t 196610 1 \"_pq_.x\"\n" },
        .{ .e = be('Z', "T"), .want = "B\t5\tReadyForQuery\t T\n" },
        // The extended protocol.
        .{ .e = fe('P', "s\x00SELECT $1\x00\x00\x01\x00\x00\x00\x17"), .want = "F\t22\tParse\t \"s\" \"SELECT $1\" 1 23\n" },
        .{ .e = fe('B', "p\x00s\x00\x00\x02\x00\x00\x00\x01\x00\x03\x00\x00\x00\x02ab\xff\xff\xff\xff\x00\x00\x00\x00\x00\x01\x00\x01"), .want = "F\t34\tBind\t \"p\" \"s\" 2 0 1 3 2 'ab' -1 0 '' 1 1\n" },
        .{ .e = fe('D', "Pp\x00"), .want = "F\t7\tDescribe\t P \"p\"\n" },
        .{ .e = fe('E', "p\x00\x00\x00\x00\x05"), .want = "F\t10\tExecute\t \"p\" 5\n" },
        .{ .e = fe('C', "Ss\x00"), .want = "F\t7\tClose\t S \"s\"\n" },
        .{ .e = fe('H', ""), .want = "F\t4\tFlush\n" },
        .{ .e = fe('S', ""), .want = "F\t4\tSync\n" },
        .{ .e = be('1', ""), .want = "B\t4\tParseComplete\n" },
        .{ .e = be('2', ""), .want = "B\t4\tBindComplete\n" },
        .{ .e = be('t', "\x00\x02\x00\x00\x00\x17\x00\x00\x00\x19"), .want = "B\t14\tParameterDescription\t 2 23 25\n" },
        .{ .e = be('T', "\x00\x01a\x00\x00\x00\x00\x07\x00\x01\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00"), .want = "B\t26\tRowDescription\t 1 \"a\" 7 1 23 4 -1 0\n" },
        .{ .e = be('n', ""), .want = "B\t4\tNoData\n" },
        .{ .e = be('D', "\x00\x01\x00\x00\x00\x01z"), .want = "B\t11\tDataRow\t 1 1 'z'\n" },
        .{ .e = be('s', ""), .want = "B\t4\tPortalSuspended\n" },
        .{ .e = be('C', "SELECT 1\x00"), .want = "B\t13\tCommandComplete\t \"SELECT 1\"\n" },
        .{ .e = be('3', ""), .want = "B\t4\tCloseComplete\n" },
        .{ .e = be('I', ""), .want = "B\t4\tEmptyQueryResponse\n" },
        .{ .e = be('E', "SERROR\x00Fx.c\x00L1\x00Rfn\x00\x00"), .want = "B\t24\tErrorResponse\t S \"ERROR\" F \"x.c\" L \"1\" R \"fn\" \\x00\n" },
        .{ .e = be('N', "SNOTICE\x00Mhi\x00\x00"), .want = "B\t17\tNoticeResponse\t S \"NOTICE\" M \"hi\" \\x00\n" },
        .{ .e = be('A', "\x00\x00\x12\x34ch\x00pl\x00"), .want = "B\t14\tNotificationResponse\t 4660 \"ch\" \"pl\"\n" },
        // COPY.
        .{ .e = be('G', "\x00\x00\x02\x00\x00\x00\x01"), .want = "B\t11\tCopyInResponse\t \\x00 2 0 1\n" },
        .{ .e = be('H', "\x01\x00\x01\x00\x01"), .want = "B\t9\tCopyOutResponse\t \\x01 1 1\n" },
        .{ .e = be('W', "\x00\x00\x02\x00\x00\x00\x01"), .want = "B\t11\tCopyBothResponse\t \\x00 2 0 1\n" },
        .{ .e = fe('d', "\x1f\x20\x7e\x7f"), .want = "F\t8\tCopyData\t '\\x1f ~\\x7f'\n" },
        .{ .e = fe('c', ""), .want = "F\t4\tCopyDone\n" },
        .{ .e = fe('f', "bad\x00"), .want = "F\t8\tCopyFail\t \"bad\"\n" },
        // The fast path.
        .{ .e = fe('F', "\x00\x00\x03\xb8\x00\x01\x00\x01\x00\x02\x00\x00\x00\x04\x00\x00\x00\x01\xff\xff\xff\xff\x00\x01"), .want = "F\t28\tFunctionCall\t 952 1 1 2 4 '\\x00\\x00\\x00\\x01' -1 1\n" },
        .{ .e = be('V', "\x00\x00\x00\x02ok"), .want = "B\t10\tFunctionCallResponse\t 2 'ok'\n" },
        .{ .e = be('V', "\xff\xff\xff\xff"), .want = "B\t8\tFunctionCallResponse\t -1\n" },
        .{ .e = fe('X', ""), .want = "F\t4\tTerminate\n" },
        .{ .e = be('Y', ""), .want = "B\t4\tUnknown message: 59\n" },
    });
}

test "regress mode masks what changes from run to run" {
    try expectLines(.{ .suppress_timestamps = true, .regress_mode = true }, &.{
        .{ .e = fe(null, "\x04\xd2\x16\x2e\x00\x00\x00\x07\x01\x02\x03\x04"), .want = "F\t16\tCancelRequest\t 1234 5678 NNNN 'BBBB'\n" },
        .{ .e = be('R', "\x00\x00\x00\x08tok"), .want = "B\t11\tAuthenticationGSSContinue\t 'BBBB'\n" },
        .{ .e = fe('p', "gss"), .want = "F\t7\tGSSResponse\t 'BBBB'\n" },
        .{ .e = be('R', "\x00\x00\x00\x0aSCRAM-SHA-256\x00\x00"), .want = "B\t23\tAuthenticationSASL\t \"SCRAM-SHA-256\" \"\"\n" },
        .{ .e = fe('p', "SCRAM-SHA-256\x00\x00\x00\x00\x03n,,"), .want = "F\t25\tSASLInitialResponse\t \"SCRAM-SHA-256\" 3 'BBBB'\n" },
        .{ .e = be('R', "\x00\x00\x00\x0br=x"), .want = "B\t11\tAuthenticationSASLContinue\t 'BBBB'\n" },
        .{ .e = fe('p', "c=y"), .want = "F\t7\tSASLResponse\t 'BBBB'\n" },
        .{ .e = be('R', "\x00\x00\x00\x0cv=z"), .want = "B\t11\tAuthenticationSASLFinal\t 'BBBB'\n" },
        .{ .e = be('K', "\x00\x00\x00\x07\x01\x02\x03\x04"), .want = "B\t12\tBackendKeyData\t NNNN 'BBBB'\n" },
        .{ .e = fe('P', "s\x00SELECT $1\x00\x00\x01\x00\x00\x00\x17"), .want = "F\t22\tParse\t \"s\" \"SELECT $1\" 1 NNNN\n" },
        .{ .e = fe('E', "p\x00\x00\x00\x00\x05"), .want = "F\t10\tExecute\t \"p\" 5\n" },
        .{ .e = be('t', "\x00\x02\x00\x00\x00\x17\x00\x00\x00\x19"), .want = "B\t14\tParameterDescription\t 2 NNNN NNNN\n" },
        .{ .e = be('N', "SNOTICE\x00Ff\x00Lx\x00Rr\x00Mhi\x00\x00"), .want = "B\tNN\tNoticeResponse\t S \"NOTICE\" F \"SSSS\" L \"SSSS\" R \"SSSS\" M \"hi\" \\x00\n" },
        .{ .e = be('A', "\x00\x00\x12\x34ch\x00pl\x00"), .want = "B\t14\tNotificationResponse\t NNNN \"ch\" \"pl\"\n" },
        .{ .e = fe('d', "a\tb\n"), .want = "F\t8\tCopyData\t 'BBBB'\n" },
        .{ .e = fe('F', "\x00\x00\x03\xb8\x00\x00\x00\x01\x00\x00\x00\x01x\x00\x00"), .want = "F\t19\tFunctionCall\t NNNN 0 1 1 'x' 0\n" },
    });
}

test "a malformed message is shown as far as it goes, never past its end" {
    try expectLines(.{ .suppress_timestamps = true }, &.{
        // An even-length CopyBothResponse: the last byte is no whole int16.
        .{ .e = be('W', "\x00\x00\x01\x00"), .want = "B\t8\tCopyBothResponse\t \\x00 1\nmismatched message length: consumed 7, expected 8\n" },
        // A mechanism list without its terminator.
        .{ .e = be('R', "\x00\x00\x00\x0aSCRAM\x00"), .want = "B\t14\tAuthenticationSASL\t \"SCRAM\" \"\"\nmismatched message length: consumed 15, expected 14\n" },
        // Startup parameters without the final NUL, and a name with no value.
        .{ .e = fe(null, "\x00\x03\x00\x00user\x00u\x00"), .want = "F\t15\tStartupMessage\t 3 0 \"user\" \"u\"\n" },
        .{ .e = fe(null, "\x00\x03\x00\x00user\x00u\x00x\x00\x00"), .want = "F\t18\tStartupMessage\t 3 0 \"user\" \"u\" \"x\" \"\"\n" },
    });
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn daysFromCivil(year: i64, month: i64, day: i64) i64 {
    const y = if (month <= 2) year - 1 else year;
    const era = @divFloor(y, 400);
    const yoe = y - era * 400;
    const doy = @divFloor(153 * @mod(month + 9, 12) + 2, 5) + day - 1;
    return era * 146097 + yoe * 365 + @divFloor(yoe, 4) - @divFloor(yoe, 100) + doy - 719468;
}

test "a timestamp is the real-time clock's, in UTC, to the microsecond" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    var t: LibpqText = .{ .w = &aw.writer, .io = io };
    const before = @divFloor(std.Io.Clock.real.now(io).toNanoseconds(), std.time.ns_per_us);
    try t.write(fe('S', ""));
    const after = @divFloor(std.Io.Clock.real.now(io).toNanoseconds(), std.time.ns_per_us);
    const got = aw.written();
    // "YYYY-MM-DD HH:MM:SS.uuuuuu\t" and the message.
    try testing.expectEqual(@as(usize, 27 + "F\t4\tSync\n".len), got.len);
    try testing.expectEqualStrings("F\t4\tSync\n", got[27..]);
    const n = std.fmt.parseInt;
    const days = daysFromCivil(try n(i64, got[0..4], 10), try n(i64, got[5..7], 10), try n(i64, got[8..10], 10));
    const secs = days * 86400 + try n(i64, got[11..13], 10) * 3600 + try n(i64, got[14..16], 10) * 60 + try n(i64, got[17..19], 10);
    const micros = secs * 1_000_000 + try n(i64, got[20..26], 10);
    try testing.expect(before <= micros and micros <= after);
    try testing.expectEqualStrings("-- ::.\t", &[_]u8{ got[4], got[7], got[10], got[13], got[16], got[19], got[26] });
    // Suppressed, or no clock: none.
    aw.clearRetainingCapacity();
    t.flags.suppress_timestamps = true;
    try t.write(fe('S', ""));
    t.flags.suppress_timestamps = false;
    t.io = null;
    try t.write(fe('S', ""));
    try testing.expectEqualStrings("F\t4\tSync\nF\t4\tSync\n", aw.written());
}

/// A tracer that lists what it was given: direction, tag, payload (hex).
const Recorder = struct {
    log: std.ArrayList(u8) = .empty,

    fn tracer(r: *Recorder) Tracer {
        return .{ .ctx = r, .event = ev };
    }

    fn ev(ctx: ?*anyopaque, e: Event) void {
        const r: *Recorder = @ptrCast(@alignCast(ctx.?));
        const m = e.message;
        r.log.print(testing.allocator, "{c}{c}{x};", .{ @as(u8, if (m.direction == .frontend) 'F' else 'B'), m.tag orelse '-', m.payload }) catch @panic("OOM");
    }
};

test "the tee passes every byte through, written one at a time too" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    var rec: Recorder = .{};
    defer rec.log.deinit(testing.allocator);
    var tee: Tee = .{ .tracer = rec.tracer(), .gpa = testing.allocator };
    defer tee.deinit();
    tee.target = &aw.writer;
    tee.untagged_next = true;
    const stream = "\x00\x00\x00\x09\x00\x03\x00\x00\x00Q\x00\x00\x00\x06x\x00X\x00\x00\x00\x04";
    for (stream) |b| try tee.interface.writeByte(b);
    try testing.expectEqualStrings(stream, aw.written());
    try testing.expectEqualStrings("F-0003000000;FQ7800;FX;", rec.log.items);
}

test "the tee handles vectors and splats" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    var rec: Recorder = .{};
    defer rec.log.deinit(testing.allocator);
    var tee: Tee = .{ .tracer = rec.tracer(), .gpa = testing.allocator };
    defer tee.deinit();
    tee.target = &aw.writer;
    var parts = [_][]const u8{ "Q\x00\x00", "\x00\x06x", "\x00H\x00\x00\x00\x04", "S\x00\x00\x00\x04" };
    try tee.interface.writeSplatAll(&parts, 3);
    try testing.expectEqualStrings("Q\x00\x00\x00\x06x\x00H\x00\x00\x00\x04S\x00\x00\x00\x04S\x00\x00\x00\x04S\x00\x00\x00\x04", aw.written());
    try testing.expectEqualStrings("FQ7800;FH;FS;FS;FS;", rec.log.items);
    // Two whole messages in one write.
    rec.log.clearRetainingCapacity();
    try tee.interface.writeAll("S\x00\x00\x00\x04X\x00\x00\x00\x04");
    try testing.expectEqualStrings("FS;FX;", rec.log.items);
}

test "a length under four drops that message from the trace, not the next" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    var rec: Recorder = .{};
    defer rec.log.deinit(testing.allocator);
    var tee: Tee = .{ .tracer = rec.tracer(), .gpa = testing.allocator };
    defer tee.deinit();
    tee.target = &aw.writer;
    try tee.interface.writeAll("Q\x00\x00\x00\x02");
    try tee.interface.writeAll("S\x00\x00\x00\x04");
    try testing.expectEqualStrings("FS;", rec.log.items);
    try testing.expectEqual(@as(usize, 10), aw.written().len);
}

test "the tee splits a written stream into messages, startup packets too" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    const Seen = struct {
        var buf: [4][16]u8 = undefined;
        var n: usize = 0;
        fn ev(_: ?*anyopaque, e: Event) void {
            const m = e.message;
            buf[n][0] = m.tag orelse '-';
            @memcpy(buf[n][1..][0..m.payload.len], m.payload);
            n += 1;
        }
    };
    var tee: Tee = .{ .tracer = .{ .event = Seen.ev }, .gpa = testing.allocator };
    defer tee.deinit();
    tee.target = &aw.writer;
    tee.untagged_next = true;
    try tee.interface.writeAll("\x00\x00\x00\x08\x04\xd2\x16\x2f");
    try tee.interface.writeAll("Q\x00\x00");
    try tee.interface.writeAll("\x00\x06x\x00S\x00\x00\x00\x04");
    try testing.expectEqual(@as(usize, 3), Seen.n);
    try testing.expectEqualSlices(u8, "-\x04\xd2\x16\x2f", Seen.buf[0][0..5]);
    try testing.expectEqualSlices(u8, "Qx\x00", Seen.buf[1][0..3]);
    try testing.expectEqual(@as(u8, 'S'), Seen.buf[2][0]);
    try testing.expectEqual(@as(usize, 20), aw.written().len);
}
