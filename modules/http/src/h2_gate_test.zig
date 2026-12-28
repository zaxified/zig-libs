// SPDX-License-Identifier: MIT

//! Over HTTP/2 with handlers on threads: who of several responses sends, and
//! what a tunnel of an extended CONNECT (RFC 8441) is that a request is not.

const std = @import("std");
const testing = std.testing;
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const sending = @import("h2_send_test.zig");
const Rig = sending.Rig;

/// Room of the connection as a new one has it.
const first_window = 65_535;

/// An extended CONNECT is a tunnel that sends back what comes, `/peek` after it
/// saw 8000 octets at once. Anything else gets `/<n>` octets in one write;
/// `/h<n>` keeps its handler until `release`.
const App = struct {
    octets: [100_000]u8 = undefined,
    release: std.atomic.Value(bool) = .init(false),

    fn init(a: *App) void {
        for (&a.octets, 0..) |*o, at| o.* = sending.octet(at);
    }

    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const a: *App = @ptrCast(@alignCast(req.context.?));
        if (req.connect_protocol != null) {
            if (try req.reader().discardRemaining() != 0) return error.TunnelReadAsBody;
            try rw.upgrade("websocket");
            const up = req.upgraded(rw).?;
            if (std.mem.eql(u8, req.path, "/peek")) _ = try up.reader.peek(8000);
            while (true) {
                const got = up.reader.peekGreedy(1) catch |err| switch (err) {
                    error.EndOfStream => return,
                    else => return err,
                };
                try up.writer.writeAll(got);
                try up.writer.flush();
                up.reader.toss(got.len);
            }
        }
        const held = req.path[1] == 'h';
        const n = try std.fmt.parseInt(usize, req.path[if (held) 2 else 1..], 10);
        try rw.writeAll(a.octets[0..n]);
        try rw.flush();
        if (held) while (!a.release.load(.acquire)) try std.Io.sleep(testing.io, .fromMilliseconds(1), .awake);
    }
};

fn get(r: *Rig, path: []const u8, value: []const u8) !u31 {
    const id = try r.conn.startStream(&r.wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
        .{ .name = "priority", .value = value },
    }, true);
    try r.send();
    return id;
}

/// A tunnel that the server has taken: its 200 is here.
fn tunnel(r: *Rig, path: []const u8, extra: []const hpack.Field) !u31 {
    var fields: [6]hpack.Field = .{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "t" },
        undefined,
    };
    for (extra) |f| fields[5] = f;
    const id = try r.conn.startStream(&r.wire, fields[0 .. 5 + extra.len], false);
    try r.send();
    while (r.seen[id / 2].status == 0 and r.seen[id / 2].reset == null) try r.receive();
    try testing.expectEqual(@as(u16, 200), r.seen[id / 2].status);
    return id;
}

/// `n` octets into the tunnel; with `end` the client's side ends behind them.
fn say(r: *Rig, id: u31, n: usize, end: bool) !void {
    var data: [8000]u8 = undefined;
    for (data[0..n], 0..) |*o, at| o.* = sending.octet(at);
    try r.conn.sendData(&r.wire, id, data[0..n], end);
    try r.send();
}

/// All of it back, and the server's end behind it.
fn expectEchoed(r: *Rig, id: u31, n: usize) !void {
    const seen = try r.receiveUntilEnd(id);
    try testing.expectEqual(@as(?h2.ErrorCode, null), seen.reset);
    try testing.expect(seen.right);
    try testing.expectEqual(n, seen.octets);
}

fn received(r: *const Rig) usize {
    var n: usize = 0;
    for (r.seen) |s| n += s.octets;
    return n;
}

/// Room for `n` octets more on the connection, and until they are here.
fn grant(r: *Rig, n: u31) !void {
    const before = received(r);
    try r.conn.sendWindowUpdate(&r.wire, 0, n);
    try r.send();
    while (received(r) < before + n) try r.receive();
}

const wide: h2.Settings = .{ .initial_window_size = 1 << 30 };

test "tunnel: trailers on it are malformed, a tunnel carries DATA alone (RFC 9113 §8.5)" {
    var app: App = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = App.handler, .context = &app, .websocket = true });
    defer r.stop();
    const id = try tunnel(&r, "/ws", &.{});
    try r.conn.sendHeaders(&r.wire, id, &.{.{ .name = "x-a", .value = "1" }}, true);
    try r.send();
    try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), (try r.receiveUntilEnd(id)).reset);
}

test "tunnel: its reader sees at once what an HTTP/1.1 one sees, and no body limit ends it" {
    var app: App = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = App.handler, .context = &app, .websocket = true, .max_body_bytes = 64 });
    defer r.stop();
    const id = try tunnel(&r, "/peek", &.{});
    try say(&r, id, 8000, true);
    try expectEchoed(&r, id, 8000);
}

test "tunnel: `content-encoding` says nothing about its octets" {
    var app: App = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = App.handler, .context = &app, .websocket = true, .max_decompressed_request_bytes = 1024 });
    defer r.stop();
    const id = try tunnel(&r, "/ws", &.{.{ .name = "content-encoding", .value = "gzip" }});
    try say(&r, id, 100, true);
    try expectEchoed(&r, id, 100);
}

const Heard = struct {
    kind: ?Server.ErrorKind = null,
    status: u16 = 0,

    fn onError(ctx: ?*anyopaque, kind: Server.ErrorKind, _: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const h: *Heard = @ptrCast(@alignCast(ctx.?));
        h.kind = kind;
        h.status = status;
    }
};

fn plain200(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll("plain");
}

test "tunnel: a 2xx of a handler that knows of none is a 501, and on_error hears of it" {
    var heard: Heard = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = plain200, .websocket = true, .on_error = Heard.onError, .on_error_ctx = &heard });
    defer r.stop();
    const id = try r.conn.startStream(&r.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/ws" },
        .{ .name = ":authority", .value = "t" },
    }, false);
    try r.send();
    const seen = try r.receiveUntilEnd(id);
    try testing.expectEqual(@as(u16, 501), seen.status);
    try testing.expectEqual(@as(?Server.ErrorKind, .request_refused), heard.kind);
    try testing.expectEqual(@as(u16, 501), heard.status);
}

test "priorities: a tunnel does not wait for a more urgent response (it may have octets for hours)" {
    var app: App = .{};
    app.init();
    var r: Rig = undefined;
    try r.startWith(.{ .handler = App.handler, .context = &app, .websocket = true, .priorities = true }, wide, null);
    defer r.stop();
    const urgent = try get(&r, "/100000", "u=0");
    while (r.seen[urgent / 2].octets < first_window) try r.receive();
    const id = try tunnel(&r, "/ws", &.{});
    try say(&r, id, 8000, true);
    // An octet of room at a time, and both wait for each: the tunnel gets some
    // long before the urgent response is through.
    for (0..20_000) |_| {
        try grant(&r, 1);
        if (r.seen[id / 2].octets != 0) break;
    } else return error.TunnelBehindResponse;
}

test "priorities: what the urgent response leaves of the room goes to the waiting one at once" {
    for (0..10) |_| {
        var app: App = .{};
        app.init();
        var r: Rig = undefined;
        try r.startWith(.{ .handler = App.handler, .context = &app, .priorities = true }, wide, null);
        defer r.stop();
        defer app.release.store(true, .release);
        const urgent = try get(&r, "/h66535", "u=0");
        while (r.seen[urgent / 2].octets < first_window) try r.receive();
        const low = try get(&r, "/5000", "u=5");
        while (r.seen[low / 2].status == 0) try r.receive();
        try std.Io.sleep(testing.io, .fromMilliseconds(20), .awake);
        // 1000 for the urgent one, whose handler then does something else, and
        // 4000 for the other: nothing more comes from the client.
        try grant(&r, 5000);
        try testing.expectEqual(@as(usize, 66_535), r.seen[urgent / 2].octets);
        try testing.expectEqual(@as(usize, 4000), r.seen[low / 2].octets);
    }
}

test "priorities: a response that waits for the client's credit sleeps until the client says something" {
    var app: App = .{};
    app.init();
    var waits: h2_server.Waits = .{};
    var r: Rig = undefined;
    try r.startWith(.{ .handler = App.handler, .context = &app, .priorities = true, .waits = &waits }, wide, null);
    defer r.stop();
    const id = try get(&r, "/100000", "u=0");
    while (r.seen[id / 2].octets < first_window) try r.receive();
    try std.Io.sleep(testing.io, .fromMilliseconds(20), .awake);
    const before = waits.starved.load(.monotonic);
    try std.Io.sleep(testing.io, .fromMilliseconds(50), .awake);
    try testing.expect(waits.starved.load(.monotonic) -% before < 5);
}

test "priorities: a response behind a more urgent one is not one that waits for the client's credit" {
    var app: App = .{};
    app.init();
    var waits: h2_server.Waits = .{};
    var r: Rig = undefined;
    try r.startWith(.{ .handler = App.handler, .context = &app, .priorities = true, .waits = &waits }, wide, null);
    defer r.stop();
    const urgent = try get(&r, "/100000", "u=0");
    while (r.seen[urgent / 2].octets < first_window) try r.receive();
    const low = try get(&r, "/90000", "u=5");
    while (r.seen[low / 2].status == 0) try r.receive();
    try std.Io.sleep(testing.io, .fromMilliseconds(20), .awake);
    const before = waits.starved.load(.monotonic);
    for (0..100) |_| {
        try grant(&r, 1);
        try std.Io.sleep(testing.io, .fromMilliseconds(1), .awake);
    }
    // One wait for credit for each octet: the urgent response's.
    const waited = waits.starved.load(.monotonic) -% before;
    try testing.expect(waited > 0 and waited <= 150);
    try testing.expectEqual(@as(usize, 0), r.seen[low / 2].octets);
}

test "priorities: a response that waited for a more urgent one that was given up has a clock again" {
    var app: App = .{};
    app.init();
    var r: Rig = undefined;
    try r.startWith(.{ .handler = App.handler, .context = &app, .priorities = true }, wide, 100);
    defer r.stop();
    const urgent = try get(&r, "/100000", "u=0");
    while (r.seen[urgent / 2].octets < first_window) try r.receive();
    const low = try get(&r, "/5000", "u=5");
    // The client says nothing more: first the one's clock runs out, then the other's.
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), (try r.receiveUntilEnd(urgent)).reset);
    try testing.expectEqual(@as(?h2.ErrorCode, .cancel), (try r.receiveUntilEnd(low)).reset);
}

/// A request as its fields, over HTTP/2 with WebSockets on: what comes back.
fn asked(r: *Rig, fields: []const hpack.Field) !struct { status: u16, reset: ?h2.ErrorCode } {
    const id = try r.conn.startStream(&r.wire, fields, true);
    try r.send();
    const seen = try r.receiveUntilEnd(id);
    return .{ .status = seen.status, .reset = seen.reset };
}

test "h2: an extended CONNECT without `:path` or with an empty authority, and an unknown pseudo-header, are malformed (RFC 8441 §4, RFC 9113 §8.3)" {
    var app: App = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = App.handler, .context = &app, .websocket = true });
    defer r.stop();
    const connect: hpack.Field = .{ .name = ":method", .value = "CONNECT" };
    const scheme: hpack.Field = .{ .name = ":scheme", .value = "http" };
    const path: hpack.Field = .{ .name = ":path", .value = "/ws" };
    const authority: hpack.Field = .{ .name = ":authority", .value = "t" };
    const protocol: hpack.Field = .{ .name = ":protocol", .value = "websocket" };
    for ([_][]const hpack.Field{
        &.{ connect, protocol, scheme, authority },
        &.{ connect, protocol, scheme, path, .{ .name = ":authority", .value = "" } },
        &.{ connect, .{ .name = ":other", .value = "websocket" }, scheme, path, authority },
    }) |fields| try testing.expectEqual(@as(?h2.ErrorCode, .protocol_error), (try asked(&r, fields)).reset);
}

test "tunnel: `content-length` on its request bounds nothing (RFC 9110 §9.3.6)" {
    var app: App = .{};
    var r: Rig = undefined;
    try r.start(.{ .handler = App.handler, .context = &app, .websocket = true });
    defer r.stop();
    const id = try tunnel(&r, "/ws", &.{.{ .name = "content-length", .value = "3" }});
    try say(&r, id, 100, true);
    try expectEchoed(&r, id, 100);
}

fn answers300(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    rw.setStatus(300);
    try rw.writeAll("choose");
}

test "tunnel: an answer that is no 2xx is an ordinary response, 300 too" {
    var r: Rig = undefined;
    try r.start(.{ .handler = answers300, .websocket = true });
    defer r.stop();
    const id = try r.conn.startStream(&r.wire, &.{
        .{ .name = ":method", .value = "CONNECT" },
        .{ .name = ":protocol", .value = "websocket" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/ws" },
        .{ .name = ":authority", .value = "t" },
    }, false);
    try r.send();
    try testing.expectEqual(@as(u16, 300), (try r.receiveUntilEnd(id)).status);
}

test "priorities: waiting behind a more urgent response that moves costs no clock" {
    var app: App = .{};
    app.init();
    var r: Rig = undefined;
    try r.startWith(.{ .handler = App.handler, .context = &app, .priorities = true }, wide, 200);
    defer r.stop();
    const urgent = try get(&r, "/100000", "u=0");
    while (r.seen[urgent / 2].octets < first_window) try r.receive();
    const low = try get(&r, "/5000", "u=5");
    while (r.seen[low / 2].status == 0) try r.receive();
    // Longer than the clock, the urgent one never still for as long.
    for (0..8) |_| {
        try std.Io.sleep(testing.io, .fromMilliseconds(50), .awake);
        try grant(&r, 1000);
    }
    try testing.expectEqual(@as(?h2.ErrorCode, null), r.seen[low / 2].reset);
    try testing.expectEqual(@as(usize, 0), r.seen[low / 2].octets);
}

fn detachesAndFails(_: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
    try rw.writeAll("x");
    rw.detach();
    return error.Boom;
}

fn closeIdle(_: ?*anyopaque, _: h2_server.Detached) h2_server.IdleVerdict {
    return .close;
}

test "h2: a handler that detaches and then fails does not leave its response open" {
    const gpa = testing.allocator;
    var client: h2.Connection = .init(gpa, .client, .{});
    defer client.deinit();
    var wire: std.ArrayList(u8) = .empty;
    defer wire.deinit(gpa);
    try client.sendPreface(&wire);
    const id = try client.startStream(&wire, &.{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = "/" },
        .{ .name = ":authority", .value = "t" },
    }, true);
    var in: std.Io.Reader = .fixed(wire.items);
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    h2_server.serveStream(gpa, &in, &out.writer, null, .{ .handler = detachesAndFails, .on_detached_idle = closeIdle });
    var back: std.ArrayList(u8) = .empty;
    defer back.deinit(gpa);
    var events: std.ArrayList(h2.Event) = .empty;
    defer {
        for (events.items) |*ev| ev.deinit(gpa);
        events.deinit(gpa);
    }
    try client.recv(out.written(), &back, &events);
    var status: []const u8 = "";
    for (events.items) |ev| switch (ev) {
        .headers => |hd| if (hd.stream_id == id) {
            status = hd.headers.fields[0].value;
        },
        else => {},
    };
    try testing.expectEqualStrings("500", status);
}
