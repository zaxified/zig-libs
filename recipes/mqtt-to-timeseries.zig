// SPDX-License-Identifier: MIT

//! MQTT subscriber that keeps readings in a time series on disk, last hour over HTTP.
//!
//! Shows: `mqtt.Client` over TCP with a working keep-alive (the blocking read
//! raced against a timer by `std.Io.Select`) and `mqtt.Reconnect`, `tsdb` on
//! `kvtree.FsStorage`, `http.url.param` for the query string, an HTTP server
//! running beside the subscriber.
//!
//! Run: `./zig-out/bin/mqtt-to-timeseries <broker-host> [port] [datadir]`
//! (default port 1883, data in ./series-data), then
//!   mosquitto_pub -t sensors/kitchen/temp -m 21.5
//!   curl 'http://127.0.0.1:8084/last-hour?series=sensors/kitchen/temp'
//! Each topic under sensors/ whose payload is a plain number is one series; the
//! time is that of arrival. Retained messages are not recorded: the broker
//! repeats them at every subscribe, however old the value is.
//!
//! Limits:
//! - The broker must speak MQTT 5.0 (mosquitto does since 1.6). A packet over
//!   16 KiB is one the broker is told not to send, so that message is skipped.
//! - No TLS and no user or password (`mqtt.ConnectOptions` has both fields; for
//!   TLS see the module's README).
//! - QoS 0 and a clean session: what is published while disconnected is lost.
//! - One fixed client id: a second copy takes the session over from the first.
//! - Connecting to a host that does not answer waits for the system's timeout.
//! - Nothing is ever deleted (`tsdb.Db.sweep` does retention), and anyone who
//!   may publish can create series.
//! - Each reading is its own durable transaction: the disk bounds the rate
//!   (`tsdb.Db.appendBatch` is the way to more).

const std = @import("std");
const mqtt = @import("mqtt");
const tsdb = @import("tsdb");
const kvtree = @import("kvtree");
const http = @import("http");
const router = @import("router");
const jsontext = @import("jsontext");

const keep_alive_s = 30;

const State = struct {
    io: std.Io,
    db: tsdb.Db, // takes its own lock: both tasks use it
};

fn nowMs(io: std.Io, clock: std.Io.Clock) i64 {
    return clock.now(io).toMilliseconds();
}

/// The MQTT client counts in monotonic milliseconds.
fn ticks(io: std.Io) u64 {
    return @intCast(nowMs(io, .awake));
}

fn lastHour(ctx: *router.Ctx) anyerror!void {
    const state: *State = @ptrCast(@alignCast(ctx.state.?));
    var name_buf: [1024]u8 = undefined;
    const name = (http.url.param(ctx.req.query, "series", &name_buf) catch null) orelse {
        ctx.res.setStatus(400);
        return ctx.res.writeAll("missing or malformed series\n");
    };
    const id = try state.db.lookupSeries(name, &.{}) orelse {
        ctx.res.setStatus(404);
        return ctx.res.writeAll("unknown series\n");
    };
    const to = nowMs(state.io, .real);
    var range = try state.db.range(id, to - std.time.ms_per_hour, to + 1);
    defer range.deinit();

    try ctx.res.setHeader("Content-Type", "application/json");
    const w = ctx.res.writer();
    try w.writeAll("{\"series\":");
    try jsontext.writeString(w, name, .{});
    try w.writeAll(",\"points\":[");
    var first = true;
    while (try range.next()) |s| {
        if (!first) try w.writeByte(',');
        first = false;
        try w.print("{{\"ts\":{d},\"value\":{d}}}", .{ s.ts, s.value });
    }
    try w.writeAll("]}\n");
}

fn record(state: *State, topic: []const u8, payload: []const u8) void {
    const text = std.mem.trim(u8, payload, " \r\n\t");
    // `parseFloat` alone also takes `1_000`, `0x1p4` and `inf`.
    if (std.mem.findNone(u8, text, "0123456789.+-eE") != null) return;
    const value = std.fmt.parseFloat(f64, text) catch return;
    if (!std.math.isFinite(value)) return;
    // A reading that cannot be stored is reported; the session goes on.
    const id = state.db.seriesId(topic, &.{}) catch |err| return std.log.err("series: {t}", .{err});
    state.db.append(id, nowMs(state.io, .real), value) catch |err| std.log.err("append: {t}", .{err});
}

/// What woke the pump: bytes from the broker, or the one-second timer.
const Wake = union(enum) {
    read: mqtt.TransportError!usize,
    timer: std.Io.Cancelable!void,
};

fn open(io: std.Io, host: []const u8, port: u16) !mqtt.TcpTransport {
    if (std.Io.net.IpAddress.parse(host, port)) |address| {
        return mqtt.TcpTransport.connect(io, address);
    } else |_| {
        const name = try std.Io.net.HostName.init(host);
        return .{ .io = io, .stream = try name.connect(io, port, .{ .mode = .stream }) };
    }
}

/// Returns when the connection is over.
fn session(state: *State, host: []const u8, port: u16, backoff: *mqtt.Reconnect) !void {
    const io = state.io;
    var rx: [16 * 1024]u8 = undefined; // the largest packet, sent to the broker as such
    var tx: [4096]u8 = undefined;
    var net_buf: [4096]u8 = undefined;

    var tcp = try open(io, host, port);
    defer tcp.close();
    var client = mqtt.Client.init(tcp.transport(), .{ .rx = &rx, .tx = &tx });
    // 5.0 announces `rx.len` as the maximum packet size. Without it, one large
    // retained message would end every session right after it subscribed.
    try client.connect(ticks(io), .{ .client_id = "mqtt-to-timeseries", .keep_alive_s = keep_alive_s, .version = .v5 });
    const connack_deadline = ticks(io) + 10 * std.time.ms_per_s;
    var connected = false;

    // One task reads, one sleeps; only this function touches `client`.
    var wake_buf: [2]Wake = undefined;
    var select = std.Io.Select(Wake).init(io, &wake_buf);
    defer select.cancelDiscard(); // runs before `tcp` is closed
    try select.concurrent(.read, mqtt.TcpTransport.readSome, .{ &tcp, net_buf[0..@min(net_buf.len, client.rxRoom())] });
    try select.concurrent(.timer, std.Io.sleep, .{ io, .fromSeconds(1), .awake });

    while (true) {
        switch (try select.await()) {
            .read => |result| {
                const n = try result;
                if (n == 0) return error.ClosedByBroker;
                try client.feed(net_buf[0..n]);
                while (try client.poll(ticks(io))) |event| switch (event) {
                    // Subscribe only now: before CONNACK it is `error.NotConnected`.
                    .connack => |ack| {
                        if (ack.reason_code != .success) return error.ConnectionRefused;
                        connected = true;
                        backoff.connected();
                        _ = try client.subscribe(ticks(io), &.{.{ .filter = "sensors/#" }});
                    },
                    // 0x80 and above: refused, by the broker's ACL for example.
                    .suback => |sub| {
                        for (sub.codes) |code| if (code >= 0x80) return error.SubscriptionRefused;
                        std.log.info("subscribed to sensors/#", .{});
                    },
                    .message => |m| if (!m.retain) record(state, m.topic, m.payload),
                    else => {},
                };
                const room = @min(net_buf.len, client.rxRoom());
                if (room == 0) return error.PacketTooLarge;
                try select.concurrent(.read, mqtt.TcpTransport.readSome, .{ &tcp, net_buf[0..room] });
            },
            .timer => |result| {
                try result;
                if (!connected and ticks(io) >= connack_deadline) return error.NoConnack;
                try select.concurrent(.timer, std.Io.sleep, .{ io, .fromSeconds(1), .awake });
            },
        }
        // PINGREQ on an idle link; `error.KeepAliveTimeout` when unanswered.
        try client.tick(ticks(io));
    }
}

fn serveHttp(server: *http.Server) void {
    server.serve() catch |err| std.log.err("HTTP server stopped: {t}", .{err});
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2 or args.len > 4) {
        std.log.err("usage: mqtt-to-timeseries <broker-host> [port] [datadir]", .{});
        std.process.exit(2);
    }
    const port = if (args.len > 2) try std.fmt.parseInt(u16, args[2], 10) else mqtt.TcpTransport.default_port;
    const data_path = if (args.len > 3) args[3] else "series-data";

    var dir = try std.Io.Dir.cwd().createDirPathOpen(io, data_path, .{});
    defer dir.close(io);
    // `initMmap`: the much faster reads that `kvtree`'s README recommends.
    var fs = kvtree.FsStorage.initMmap(io, dir);
    var tree = try kvtree.Db.open(gpa, fs.storage(), "series.kvt", .{});
    defer tree.close();

    var state: State = .{ .io = io, .db = tsdb.Db.init(gpa, &tree) };
    defer state.db.deinit();

    var r = router.Router.init(gpa);
    defer r.deinit();
    r.state = &state;
    try r.get("/last-hour", lastHour);

    var server = http.Server.init(io, gpa, .{
        .handler = r.handler(),
        .context = &r,
        .addr = "127.0.0.1",
        .port = 8084,
    });
    defer server.deinit();
    try server.bind();
    var serving = try io.concurrent(serveHttp, .{&server});
    defer serving.cancel(io);
    std.log.info("listening on http://127.0.0.1:8084", .{});

    var backoff = mqtt.Reconnect.init(.{ .initial_ms = 1000, .max_ms = 30_000 });
    while (true) {
        session(&state, args[1], port, &backoff) catch |err| switch (err) {
            error.Canceled => return err,
            else => std.log.warn("broker session: {t}", .{err}),
        };
        var seed: u64 = undefined;
        io.random(std.mem.asBytes(&seed)); // jitter only, not a secret
        const at = backoff.failed(ticks(io), seed);
        try io.sleep(.fromMilliseconds(@intCast(at -| ticks(io))), .awake);
    }
}
