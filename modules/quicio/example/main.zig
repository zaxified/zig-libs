// SPDX-License-Identifier: MIT

//! A server with two workers and a client, in one process over the loopback address: each message a
//! client sends on a stream comes back in upper case. Then datagrams somebody made up, random octets
//! behind headers as they are at the start and in the middle of a connection; the server goes on. Last
//! a stop with a grace: the connection that is open has a second to end what it has begun.

const std = @import("std");
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const print = std.debug.print;

/// The server's App: one of these for each worker, and each is only ever called on its worker's thread.
const Shouter = struct {
    tls: tlsserver.Config,

    /// What it keeps for a connection.
    pub const Conn = struct { messages: u32 };

    pub fn incoming(a: *Shouter, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .{ .accept = .{ .tls = &a.tls } };
    }

    pub fn open(_: *Shouter, s: *Conn, _: *quic.Connection, _: *quicio.Link, _: ?*anyopaque) void {
        s.* = .{ .messages = 0 };
    }

    pub fn drive(_: *Shouter, s: *Conn, c: *quic.Connection, _: quic.Instant) quicio.Turn {
        while (c.event()) |e| switch (e) {
            .stream_opened => |dir| while (c.acceptStream(dir) catch null) |_| {},
            .readable, .writable => |id| shout(s, c, id),
            // What a peer sends wrong ends its connection, never more.
            .closed => return .done,
            else => {},
        };
        return .{ .wait = null };
    }

    pub fn gone(_: *Shouter, s: *Conn) void {
        print("server: a connection with {d} messages is over\n", .{s.messages});
    }

    fn shout(s: *Conn, c: *quic.Connection, id: quic.StreamId) void {
        while (true) {
            const r = c.peek(id) catch return;
            var up: [256]u8 = undefined;
            // Only as much as can leave is taken: the rest waits for `writable`.
            const part = std.ascii.upperString(&up, r.bytes[0..@min(r.bytes.len, up.len)]);
            const n = if (part.len == 0) 0 else c.write(id, part) catch return;
            c.consume(id, n);
            if (r.fin and n == r.bytes.len) {
                s.messages += 1;
                return c.finish(id) catch {};
            }
            if (n == 0) return;
        }
    }
};

const Asker = struct {
    /// What the main thread gives and waits for.
    const Question = struct {
        task: quicio.Group(Asker).Task = .{ .func = connect },
        server: quic.Address,
        text: []const u8,
        answer: [64]u8 = undefined,
        len: usize = 0,
        link: quicio.Link = undefined,
        answered: std.Io.Event = .unset,
        leave: std.atomic.Value(bool) = .init(false),
        io: std.Io,

        /// On the worker's thread.
        fn connect(t: *quicio.Group(Asker).Task, w: *quicio.Group(Asker).Worker) void {
            const q: *Question = @fieldParentPtr("task", t);
            w.connect(.{ .remote = q.server, .tls = &client_tls }, q) catch |e| print("client: {t}\n", .{e});
        }
    };

    pub const Conn = struct { q: *Question, asked: bool };

    pub fn incoming(_: *Asker, _: *const quic.endpoint.Incoming) quicio.Decision {
        return .ignore;
    }

    pub fn open(_: *Asker, s: *Conn, _: *quic.Connection, l: *quicio.Link, arg: ?*anyopaque) void {
        s.* = .{ .q = @ptrCast(@alignCast(arg.?)), .asked = false };
        s.q.link = l.*;
    }

    pub fn drive(_: *Asker, s: *Conn, c: *quic.Connection, _: quic.Instant) quicio.Turn {
        while (c.event()) |e| switch (e) {
            .readable => |id| while (c.peek(id)) |r| {
                const n = @min(r.bytes.len, s.q.answer.len - s.q.len);
                @memcpy(s.q.answer[s.q.len..][0..n], r.bytes[0..n]);
                s.q.len += n;
                c.consume(id, r.bytes.len);
                if (r.fin) s.q.answered.set(s.q.io);
                if (r.fin or r.bytes.len == 0) break;
            } else |_| {},
            .closed => return .done,
            else => {},
        };
        if (!s.asked and c.state != .handshaking and !c.isOver()) {
            s.asked = true;
            const id = c.openStream(.bidi) catch return .done;
            // Short enough for a new stream's window.
            _ = c.write(id, s.q.text) catch return .done;
            c.finish(id) catch return .done;
        }
        // Set by the main thread, which then calls `link.wake`.
        return if (s.q.leave.load(.acquire)) .done else .{ .wait = null };
    }

    pub fn gone(_: *Asker, _: *Conn) void {}
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;

    // Each worker's App has a generator of its own. A server with tickets gives all of them the same keys.
    var random: [2]std.Random.DefaultCsprng = undefined;
    var servers: [2]Shouter = undefined;
    for (&random, &servers) |*r, *s| {
        var seed: [std.Random.DefaultCsprng.secret_seed_length]u8 = undefined;
        try io.randomSecure(&seed);
        r.* = .init(seed);
        s.* = .{ .tls = .{
            .certificate = .{ .fixed = &certificate },
            .alpn_protocols = &.{"shout"},
            .random = r.random(),
            .quic = &.{ .transport_parameters = "" },
        } };
    }
    const config: quic.connection.Config = .{};
    var server: quicio.Group(Shouter) = undefined;
    try server.init(gpa, io, &servers, .{
        .address = .{ .ip4 = .loopback(0) },
        .endpoint = .{ .connection = &config, .server = true, .max_connections = 1000, .unix_at_zero = 0 },
    });
    defer server.deinit();
    try server.start();

    var askers = [_]Asker{.{}};
    var client: quicio.Group(Asker) = undefined;
    try client.init(gpa, io, &askers, .{
        .address = .{ .ip4 = .loopback(0) },
        .endpoint = .{ .connection = &config, .server = false, .max_connections = 10, .unix_at_zero = 0 },
    });
    defer client.deinit();
    try client.start();

    var first: Asker.Question = .{ .io = io, .server = server.address(), .text = "is anybody there?" };
    try ask(&client, &first);

    // Anybody can send anything to a UDP port.
    const stranger = try (quic.Address{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    defer stranger.close(io);
    var forged: [1200]u8 = undefined;
    const to = server.address();
    for (0..200) |i| {
        try io.randomSecure(&forged);
        // A long header of version 1, a short one, or noise.
        if (i % 3 == 0) forged[0..6].* = .{ 0xc0, 0, 0, 0, 1, 8 };
        if (i % 3 == 1) forged[0] = 0x40;
        try stranger.send(io, &to, &forged);
    }

    var second: Asker.Question = .{ .io = io, .server = server.address(), .text = "still there?" };
    try ask(&client, &second);

    for ([_]*Asker.Question{ &first, &second }) |q| {
        q.leave.store(true, .release);
        q.link.wake();
    }
    server.stop(.{ .grace_ns = std.time.ns_per_s });
    try server.wait();
}

fn ask(client: *quicio.Group(Asker), q: *Asker.Question) !void {
    if (!client.post(0, &q.task)) return error.Stopped;
    q.answered.waitTimeout(q.io, .{ .duration = .{ .raw = .fromSeconds(10), .clock = .awake } }) catch |err| {
        // The question is the worker's until it has stopped.
        client.stop(.{});
        client.wait() catch {};
        return err;
    };
    print("client: \"{s}\" -> \"{s}\"\n", .{ q.text, q.answer[0..q.len] });
}

// A certificate for tests. `tlsserver` says how to load your own.
const chain = [_][]const u8{&tlsserver.test_fixtures.ed25519_cert};
const key: std.crypto.sign.Ed25519.SecretKey = std.crypto.sign.Ed25519.SecretKey.fromBytes(tlsserver.test_fixtures.ed25519_secret) catch unreachable;
const certificate: tlsserver.CertifiedKey = .{ .chain = &chain, .key = .{ .ed25519 = &key } };

const client_tls: tlsclient.quic.Options = .{
    .host = .{ .explicit = "localhost" },
    // For this certificate. A client of a real server gives a bundle.
    .ca = .self_signed,
    .alpn_protocols = &.{"shout"},
    .transport_parameters = "",
    // `quicio` fills these in for each connection.
    .realtime_now = undefined,
    .entropy = undefined,
};
