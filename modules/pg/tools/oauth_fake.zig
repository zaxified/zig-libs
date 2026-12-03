// SPDX-License-Identifier: MIT

//! A stand-in server for the OAuth differential, shared by `pgoracle.zig`
//! (libpq connects to it from inside its container) and `interop.zig`
//! (this module does): the stock PostgreSQL image has no OAuth validator,
//! so a real server cannot take OAUTHBEARER.
//!
//! Each connection is answered with AuthenticationSASL offering
//! OAUTHBEARER; what the client sends is recorded, message by message, and
//! answered by the scenario:
//!   - `discover`: an empty `auth=` gets the discovery error result (issuer
//!     https://issuer.example); a bearer token is accepted.
//!   - `refuse`: any token gets an invalid_token error result, then FATAL.
//!   - `mixup`: the discovery result names another issuer's document.
//! `record()` lists, per connection, the tags and payloads (hex) the client
//! sent, and how the connection ended.

const std = @import("std");

pub const Scenario = enum { discover, refuse, mixup };

pub const discovery_ok = "{\"status\":\"invalid_token\",\"scope\":\"db openid\",\"openid-configuration\":\"https://issuer.example/.well-known/openid-configuration\"}";
pub const discovery_mixup = "{\"status\":\"invalid_token\",\"openid-configuration\":\"https://evil.example/.well-known/openid-configuration\"}";

pub const Server = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    scenario: Scenario,
    listener: std.Io.net.Server,
    thread: ?std.Thread = null,
    stop: std.atomic.Value(bool) = .init(false),
    log: std.ArrayList(u8) = .empty,
    conns: usize = 0,

    pub fn start(s: *Server, io: std.Io, gpa: std.mem.Allocator, scenario: Scenario) !void {
        const ip = try std.Io.net.IpAddress.parse("127.0.0.1", 0);
        s.* = .{ .io = io, .gpa = gpa, .scenario = scenario, .listener = try ip.listen(io, .{ .reuse_address = true }) };
        s.thread = try std.Thread.spawn(.{}, run, .{s});
    }

    pub fn port(s: *const Server) u16 {
        return s.listener.socket.address.getPort();
    }

    /// Stops the server; the record stays until `deinit`.
    pub fn finish(s: *Server) void {
        s.stop.store(true, .release);
        if (std.Io.net.IpAddress.parse("127.0.0.1", s.port())) |ip| {
            if (ip.connect(s.io, .{ .mode = .stream })) |c| c.close(s.io) else |_| {}
        } else |_| {}
        s.thread.?.join();
        s.listener.deinit(s.io);
    }

    pub fn deinit(s: *Server) void {
        s.log.deinit(s.gpa);
    }

    pub fn record(s: *const Server) []const u8 {
        return s.log.items;
    }

    fn run(s: *Server) void {
        while (true) {
            const c = s.listener.accept(s.io) catch return;
            defer c.close(s.io);
            if (s.stop.load(.acquire)) return;
            s.conns += 1;
            const end = s.serve(c) catch |e| @errorName(e);
            s.log.print(s.gpa, "conn {d} end {s}\n", .{ s.conns, end }) catch {};
        }
    }

    fn message(w: *std.Io.Writer, tag: u8, body: []const u8) !void {
        try w.writeByte(tag);
        try w.writeInt(u32, @intCast(body.len + 4), .big);
        try w.writeAll(body);
    }

    fn sasl(w: *std.Io.Writer, code: u32, data: []const u8) !void {
        var b: [512]u8 = undefined;
        std.mem.writeInt(u32, b[0..4], code, .big);
        @memcpy(b[4..][0..data.len], data);
        try message(w, 'R', b[0 .. 4 + data.len]);
    }

    fn serve(s: *Server, c: std.Io.net.Stream) ![]const u8 {
        var rbuf: [8192]u8 = undefined;
        var wbuf: [4096]u8 = undefined;
        var r = c.reader(s.io, &rbuf);
        var wr = c.writer(s.io, &wbuf);
        const in = &r.interface;
        const out = &wr.interface;
        while (true) {
            const len = try in.takeInt(u32, .big);
            if (len < 8 or len > 10000) return "bad-startup";
            const body = try in.take(len - 4);
            const code = std.mem.readInt(u32, body[0..4], .big);
            if (code == 80877103 or code == 80877104) {
                try out.writeByte('N');
                try out.flush();
                continue;
            }
            break;
        }
        try sasl(out, 10, "OAUTHBEARER\x00\x00");
        try out.flush();
        var bearer_sent = false;
        while (true) {
            const tag = in.takeByte() catch return "closed";
            const len = in.takeInt(u32, .big) catch return "closed";
            if (len < 4 or len > 10000) return "bad-message";
            const body = in.take(len - 4) catch return "closed";
            try s.log.print(s.gpa, "conn {d} {c} {x}\n", .{ s.conns, tag, body });
            if (tag != 'p') return "unexpected";
            if (bearer_sent) {
                // The \x01 after our error result: end it as a server does.
                try message(out, 'E', "SFATAL\x00VFATAL\x00C28000\x00MOAuth bearer authentication failed\x00\x00");
                try out.flush();
                return "fatal";
            }
            const bearer = std.mem.indexOf(u8, body, "auth=Bearer ") != null;
            switch (s.scenario) {
                .discover, .mixup => if (bearer) {
                    try sasl(out, 0, "");
                    try message(out, 'S', "client_encoding\x00UTF8\x00");
                    try message(out, 'K', "\x00\x00\x00\x07\x01\x02\x03\x04");
                    try message(out, 'Z', "I");
                    try out.flush();
                    // The client's next message (Terminate) or its close.
                    const t = in.takeByte() catch return "ready-closed";
                    return if (t == 'X') "ready-terminated" else "ready-other";
                } else {
                    try sasl(out, 11, if (s.scenario == .mixup) discovery_mixup else discovery_ok);
                    try out.flush();
                },
                .refuse => {
                    try sasl(out, 11, "{\"status\":\"invalid_token\"}");
                    try out.flush();
                    if (bearer) bearer_sent = true;
                },
            }
        }
    }
};
