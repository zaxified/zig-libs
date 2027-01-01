// SPDX-License-Identifier: MIT

//! `Events`: a writer of log lines that posts them to the daemon's HTTP data source, so that its own scenarios judge
//! them and no log file is needed.
//!
//! It is a `std.Io.Writer` and blocks while a request is under way, so a server puts a queue before it:
//! `accesslog.AsyncSink` has one, drops a line when it is full and counts it, and flushes after each batch.
//!
//! The data source takes JSON and nothing else, and the whole JSON text becomes the daemon's log line; its own parsers
//! do not look inside. Lines go as `{"message": "<line>"}`, and the daemon needs the small parser of the README that
//! takes them out again.

const std = @import("std");
const http = @import("http");
const lapi = @import("lapi.zig");

pub const Options = struct {
    /// The data source's address and `path`, as "http://127.0.0.1:8081/logs".
    url: []const u8,
    /// Of `auth_type: headers`. The daemon refuses to run a data source without one of its kinds of proof.
    header: http.Header,
    /// A request goes when its body is this long, or at `flush`. The daemon's `max_body_size` is above it.
    max_body: usize = 64 * 1024,
    /// A longer line is cut: a daemon that reads half of it loses less than one that reads none.
    max_line: usize = 8 * 1024,
};

pub const Stats = struct {
    /// Lines the daemon took, and lines of requests that failed.
    sent: u64,
    lost: u64,
};

pub const Events = struct {
    interface: std.Io.Writer,
    client: *http.Client,
    options: Options,
    line: std.ArrayList(u8),
    body: std.Io.Writer.Allocating,
    lines: u32 = 0,
    /// Why the last request failed.
    last_error: ?lapi.Error = null,
    /// A request failed since the last `flush`.
    failed: bool = false,
    sent: std.atomic.Value(u64) = .init(0),
    lost: std.atomic.Value(u64) = .init(0),
    gpa: std.mem.Allocator,

    pub const InitError = error{ InvalidOptions, OutOfMemory };

    /// `client` is borrowed and may be shared. Does not move after this. For one thread at a time, but for `stats`.
    pub fn init(e: *Events, gpa: std.mem.Allocator, client: *http.Client, options: Options) InitError!void {
        const url = http.Url.parse(options.url) catch return error.InvalidOptions;
        if (url.host.len == 0 or options.max_line == 0 or options.max_body == 0 or
            !lapi.isHeaderValue(options.header.value) or !isToken(options.header.name)) return error.InvalidOptions;
        const line = try gpa.alloc(u8, options.max_line);
        e.* = .{
            .interface = .{ .vtable = &.{ .drain = drain, .flush = flush }, .buffer = &.{} },
            .client = client,
            .options = options,
            .line = .initBuffer(line),
            .body = .init(gpa),
            .gpa = gpa,
        };
    }

    /// What was written since the last `flush` is lost.
    pub fn deinit(e: *Events) void {
        e.gpa.free(e.line.allocatedSlice());
        e.body.deinit();
        e.* = undefined;
    }

    fn isToken(name: []const u8) bool {
        if (name.len == 0) return false;
        for (name) |c| if (!std.ascii.isAlphanumeric(c) and std.mem.findScalar(u8, "!#$%&'*+-.^_`|~", c) == null) return false;
        return true;
    }

    /// For `accesslog.AsyncSink.init`.
    pub fn writer(e: *Events) *std.Io.Writer {
        return &e.interface;
    }

    pub fn stats(e: *const Events) Stats {
        return .{ .sent = e.sent.load(.monotonic), .lost = e.lost.load(.monotonic) };
    }

    /// Takes everything, also after a request has failed: whoever writes lines gives up what is left of a piece when
    /// that fails, and goes on with the next piece, which may begin in the middle of a line.
    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const e: *Events = @alignCast(@fieldParentPtr("interface", w));
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |piece| {
            e.take(piece);
            n += piece.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            e.take(last);
            n += last.len;
        }
        return n;
    }

    /// Sends what is there; a line without its end waits for the rest of it. Fails if any request did since the last time.
    /// From that one on lines are counted as lost without another attempt, which could wait as long for nothing.
    fn flush(w: *std.Io.Writer) std.Io.Writer.Error!void {
        const e: *Events = @alignCast(@fieldParentPtr("interface", w));
        e.post();
        defer e.failed = false;
        if (e.failed) return error.WriteFailed;
    }

    fn take(e: *Events, bytes: []const u8) void {
        var rest = bytes;
        while (std.mem.findScalar(u8, rest, '\n')) |end| {
            e.more(rest[0..end]);
            rest = rest[end + 1 ..];
            e.lineDone();
        }
        e.more(rest);
    }

    fn more(e: *Events, part: []const u8) void {
        const room = e.line.capacity - e.line.items.len;
        if (part.len <= room) return e.line.appendSliceAssumeCapacity(part);
        e.line.appendSliceAssumeCapacity(part[0..room]);
        // A character that was cut would make the whole line no text.
        const line = e.line.items;
        var i = line.len;
        while (i > 0 and line.len - i < 3 and line[i - 1] & 0xc0 == 0x80) i -= 1;
        if (i == 0) return;
        const whole = std.unicode.utf8ByteSequenceLength(line[i - 1]) catch return;
        if (whole > line.len - (i - 1)) @memset(line[i - 1 ..], '?');
    }

    fn lineDone(e: *Events) void {
        defer e.line.clearRetainingCapacity();
        const line = std.mem.trimEnd(u8, e.line.items, "\r");
        if (line.len == 0) return;
        if (e.failed) {
            _ = e.lost.fetchAdd(1, .monotonic);
            return;
        }
        const before = e.body.written().len;
        writeMessage(&e.body.writer, line) catch {
            // No memory for it. What is whole still goes.
            e.body.shrinkRetainingCapacity(before);
            _ = e.lost.fetchAdd(1, .monotonic);
            return;
        };
        e.lines += 1;
        if (e.body.written().len >= e.options.max_body) e.post();
    }

    fn writeMessage(w: *std.Io.Writer, line: []const u8) std.Io.Writer.Error!void {
        // Text that is none would make the whole body no JSON.
        const text = std.unicode.utf8ValidateSlice(line);
        try w.writeAll("{\"message\":\"");
        for (line) |c| switch (c) {
            '"', '\\' => try w.writeAll(&.{ '\\', c }),
            0...0x1f => try w.print("\\u{x:0>4}", .{c}),
            0x80...0xff => try w.writeByte(if (text) c else '?'),
            else => try w.writeByte(c),
        };
        try w.writeAll("\"}\n");
    }

    fn post(e: *Events) void {
        if (e.lines == 0) return;
        defer {
            e.lines = 0;
            e.body.clearRetainingCapacity();
        }
        const status = lapi.post(e.client, e.options.url, &.{ e.options.header, .{ .name = "Content-Type", .value = "application/json" } }, e.body.written());
        const failure: lapi.Error = if (status) |code| switch (code) {
            200...299 => {
                e.last_error = null;
                _ = e.sent.fetchAdd(e.lines, .monotonic);
                return;
            },
            401, 403 => error.Denied,
            else => error.UnexpectedStatus,
        } else |err| err;
        e.last_error = failure;
        e.failed = true;
        _ = e.lost.fetchAdd(e.lines, .monotonic);
        // A writer cannot say it. Whoever waits for the end of this task has to be heard at its next step.
        if (failure == error.Canceled) e.client.io.recancel();
    }
};
