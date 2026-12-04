// SPDX-License-Identifier: MIT

//! A stand-in server for the FRAMING differential, shared by `pgoracle.zig`
//! (libpq connects to it from inside its container) and `interop.zig` (this
//! module does): the same bytes go to both clients. A real server never sends a
//! length field of 3, a half-delivered 2 GiB message or an unknown message type,
//! and the real server's replies arrive in whatever pieces TCP makes of them, so
//! this server writes them as each scenario says.
//!
//! Each connection: the startup (SSL and GSS encryption requests are refused with
//! `N`), then the startup reply (AuthenticationOk, parameters, BackendKeyData,
//! ReadyForQuery), then one simple Query, answered with a one-row result of `1`.
//! A scenario changes how one of the two replies is written, or what it holds:
//!   - `plain`: both replies in one write (the control).
//!   - `onebyte`: both replies one byte per write, a pause after each.
//!   - `split`: each message cut in the middle of its header and of its body,
//!     with a pause between the pieces.
//!   - `len3_startup` / `len3_query`: a message whose length field is 3 (it must
//!     count its own four bytes) in place of a ParameterStatus / a DataRow.
//!   - `huge_startup` / `huge_query`: a header whose length field is 0x7fffffff,
//!     nothing behind it.
//!   - `big_query`: a header of 256 MiB with a kilobyte behind it, then silence.
//!   - `s40k_startup`: a well-formed ParameterStatus of 40000 bytes.
//!   - `bigrow`: a well-formed DataRow of 3 MiB.
//!   - `unknown_startup` / `unknown_query`: a message of an unknown type (`~`)
//!     with a well-formed length, in place of a ParameterStatus / a DataRow.
//! After a violation the server holds the connection open for a moment, then
//! closes it.

const std = @import("std");

pub const Scenario = enum {
    plain,
    onebyte,
    split,
    len3_startup,
    len3_query,
    huge_startup,
    huge_query,
    big_query,
    s40k_startup,
    bigrow,
    unknown_startup,
    unknown_query,
    /// The query reply's second message has the server's `probe_tag` and 40000
    /// payload bytes (which tags may be that long).
    probe_query,
};

pub const Server = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    scenario: Scenario,
    listener: std.Io.net.Server,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),
    probe_tag: u8 = '~',

    pub fn start(s: *Server, io: std.Io, gpa: std.mem.Allocator, scenario: Scenario) !void {
        const ip = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .io = io, .gpa = gpa, .scenario = scenario, .listener = try ip.listen(io, .{ .reuse_address = true }) };
        s.thread = try std.Thread.spawn(.{}, run, .{s});
    }

    pub fn port(s: *const Server) u16 {
        return s.listener.socket.address.getPort();
    }

    pub fn finish(s: *Server) void {
        s.stop.store(true, .release);
        if (std.Io.net.IpAddress.parse("127.0.0.1", s.port())) |ip| {
            if (ip.connect(s.io, .{ .mode = .stream })) |c| c.close(s.io) else |_| {}
        } else |_| {}
        s.thread.?.join();
        s.listener.deinit(s.io);
    }

    fn run(s: *Server) void {
        while (true) {
            const c = s.listener.accept(s.io) catch return;
            defer c.close(s.io);
            if (s.stop.load(.acquire)) return;
            s.serve(c) catch {};
        }
    }

    fn pause(s: *Server, ms: i64) void {
        s.io.sleep(.fromMilliseconds(ms), .awake) catch {};
    }

    fn message(a: std.mem.Allocator, buf: *std.ArrayList(u8), tag: u8, body: []const u8) !void {
        try buf.append(a, tag);
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(body.len + 4), .big);
        try buf.appendSlice(a, &len);
        try buf.appendSlice(a, body);
    }

    fn header(a: std.mem.Allocator, buf: *std.ArrayList(u8), tag: u8, len: u32) !void {
        try buf.append(a, tag);
        var l: [4]u8 = undefined;
        std.mem.writeInt(u32, &l, len, .big);
        try buf.appendSlice(a, &l);
    }

    fn param(a: std.mem.Allocator, buf: *std.ArrayList(u8), name: []const u8, value: []const u8) !void {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(a);
        try body.appendSlice(a, name);
        try body.append(a, 0);
        try body.appendSlice(a, value);
        try body.append(a, 0);
        try message(a, buf, 'S', body.items);
    }

    /// The startup reply of a scenario; `closes` is set when it ends in a violation.
    fn startupReply(s: *Server, a: std.mem.Allocator, buf: *std.ArrayList(u8), closes: *bool) !void {
        try message(a, buf, 'R', "\x00\x00\x00\x00");
        switch (s.scenario) {
            .len3_startup => {
                try header(a, buf, 'S', 3);
                closes.* = true;
                return;
            },
            .huge_startup => {
                try header(a, buf, 'S', 0x7fffffff);
                closes.* = true;
                return;
            },
            .unknown_startup => {
                try message(a, buf, '~', "abc");
                closes.* = true;
                return;
            },
            .s40k_startup => {
                const v = try a.alloc(u8, 39990);
                defer a.free(v);
                @memset(v, 'a');
                try param(a, buf, "x", v);
            },
            else => {},
        }
        try param(a, buf, "server_version", "19.0");
        try param(a, buf, "client_encoding", "UTF8");
        try param(a, buf, "standard_conforming_strings", "on");
        try param(a, buf, "integer_datetimes", "on");
        try message(a, buf, 'K', "\x00\x00\x00\x07\x01\x02\x03\x04");
        try message(a, buf, 'Z', "I");
    }

    fn queryReply(s: *Server, a: std.mem.Allocator, buf: *std.ArrayList(u8), closes: *bool) !void {
        // RowDescription: one text column `?column?` of type int4.
        try message(a, buf, 'T', "\x00\x01?column?\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00");
        switch (s.scenario) {
            .len3_query => {
                try header(a, buf, 'D', 3);
                closes.* = true;
                return;
            },
            .huge_query => {
                try header(a, buf, 'D', 0x7fffffff);
                closes.* = true;
                return;
            },
            .big_query => {
                try header(a, buf, 'D', 0x10000000);
                try buf.appendNTimes(a, 'x', 1024);
                closes.* = true;
                return;
            },
            .probe_query => {
                try header(a, buf, s.probe_tag, 40004);
                try buf.appendNTimes(a, 0, 40000);
                closes.* = true;
                return;
            },
            .unknown_query => {
                try message(a, buf, '~', "abc");
                closes.* = true;
                return;
            },
            .bigrow => {
                const n: u32 = 3 << 20;
                var head: [6]u8 = undefined;
                std.mem.writeInt(u16, head[0..2], 1, .big);
                std.mem.writeInt(u32, head[2..6], n, .big);
                try header(a, buf, 'D', 4 + 2 + 4 + n);
                try buf.appendSlice(a, &head);
                try buf.appendNTimes(a, 'x', n);
            },
            else => try message(a, buf, 'D', "\x00\x01\x00\x00\x00\x011"),
        }
        try message(a, buf, 'C', "SELECT 1\x00");
        try message(a, buf, 'Z', "I");
    }

    /// Writes `bytes` as the scenario's delivery says. `mark` is where each
    /// message starts (for `split`).
    fn deliver(s: *Server, out: *std.Io.Writer, bytes: []const u8) !void {
        switch (s.scenario) {
            .onebyte => for (bytes) |b| {
                try out.writeByte(b);
                try out.flush();
                s.pause(1);
            },
            .split => {
                var i: usize = 0;
                while (i < bytes.len) {
                    // One well-formed message at a time, unless a header says more than is here.
                    if (bytes.len - i < 5) {
                        try out.writeAll(bytes[i..]);
                        try out.flush();
                        break;
                    }
                    const len = std.mem.readInt(u32, bytes[i + 1 ..][0..4], .big);
                    const total: usize = 1 + @as(usize, len);
                    if (len < 4 or i + total > bytes.len) {
                        try out.writeAll(bytes[i..]);
                        try out.flush();
                        break;
                    }
                    const body = total - 5;
                    const cuts = [_]usize{ 3, 5 + body / 2, total };
                    var at: usize = 0;
                    for (cuts) |cut| {
                        if (cut <= at or cut > total) continue;
                        try out.writeAll(bytes[i + at .. i + cut]);
                        try out.flush();
                        s.pause(3);
                        at = cut;
                    }
                    i += total;
                }
            },
            else => {
                try out.writeAll(bytes);
                try out.flush();
            },
        }
    }

    fn serve(s: *Server, c: std.Io.net.Stream) !void {
        var arena: std.heap.ArenaAllocator = .init(s.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var rbuf: [8192]u8 = undefined;
        var wbuf: [8192]u8 = undefined;
        var r = c.reader(s.io, &rbuf);
        var wr = c.writer(s.io, &wbuf);
        const in = &r.interface;
        const out = &wr.interface;
        while (true) {
            const len = try in.takeInt(u32, .big);
            if (len < 8 or len > 10000) return;
            const body = try in.take(len - 4);
            const code = std.mem.readInt(u32, body[0..4], .big);
            if (code == 80877103 or code == 80877104) {
                try out.writeByte('N');
                try out.flush();
                continue;
            }
            break;
        }
        var buf: std.ArrayList(u8) = .empty;
        var closes = false;
        try s.startupReply(a, &buf, &closes);
        try s.deliver(out, buf.items);
        if (closes) return s.linger();
        // The Query (libpq's PQexec, this module's libpq.exec).
        const tag = in.takeByte() catch return;
        if (tag != 'Q') return;
        const len = try in.takeInt(u32, .big);
        _ = try in.take(len - 4);
        buf.clearRetainingCapacity();
        try s.queryReply(a, &buf, &closes);
        try s.deliver(out, buf.items);
        if (closes) return s.linger();
        _ = in.takeByte() catch {};
    }

    /// The peer decides what to do with a violation; it gets a moment, then EOF.
    fn linger(s: *Server) void {
        s.pause(300);
    }
};
