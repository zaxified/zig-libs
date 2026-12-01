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
            while (length > @as(i64, @intCast(c.i)) + 1) _ = try outInt16(w, &c);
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
