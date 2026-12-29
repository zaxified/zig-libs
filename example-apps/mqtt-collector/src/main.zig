// SPDX-License-Identifier: MIT

//! `mqtt-collector`: subscribes to an MQTT broker, keeps the readings as time
//! series on disk and answers "the last hour of this series" over HTTP.
//!
//!   mqtt-collector collect <broker-host>   the collector itself
//!   mqtt-collector broker                  a small broker to try it against
//!   mqtt-collector publish <host> <topic> <payload>...   readings, QoS 1
//!
//! What it shows:
//!   - `mqtt.Client` over TCP: the client is a state machine fed with bytes,
//!     so the blocking read is raced against a timer by `std.Io.Select` and
//!     the keep-alive works on an idle link;
//!   - `mqtt.Reconnect`: back-off with jitter after a lost broker;
//!   - `mqtt.Broker` with `mqtt.TcpServer`: the server side in five lines;
//!   - `tsdb` on `kvtree.FsStorage`: series created on first use, each
//!     reading a durable append, a range read for the query;
//!   - an `http.Server` running beside the subscriber in one process.
//!
//! `smoke.sh` runs the three together, takes the broker away and brings it
//! back.

const std = @import("std");
const mqtt = @import("mqtt");
const tsdb = @import("tsdb");
const kvtree = @import("kvtree");
const http = @import("http");
const router = @import("router");
const jsontext = @import("jsontext");

// `std.log.info` is silent in ReleaseFast unless the level says otherwise,
// and the lines "listening on …" and "subscribed to …" are what a supervisor
// (and smoke.sh) waits for.
pub const std_options: std.Options = .{ .log_level = .info };

const keep_alive_s = 30;

const State = struct {
    io: std.Io,
    db: tsdb.Db, // takes its own lock: both tasks use it
    /// The time given to the last reading. Only the MQTT task writes it.
    last_ts: i64 = 0,

    /// The time of arrival in milliseconds, never the same twice. A series
    /// holds one value per timestamp, and several messages of one topic often
    /// come out of a single read from the socket: stamped with the plain
    /// clock they would be one point, the last one.
    fn stamp(state: *State) i64 {
        state.last_ts = @max(nowMs(state.io, .real), state.last_ts + 1);
        return state.last_ts;
    }
};

fn nowMs(io: std.Io, clock: std.Io.Clock) i64 {
    return clock.now(io).toMilliseconds();
}

/// The MQTT client counts in monotonic milliseconds.
fn ticks(io: std.Io) u64 {
    return @intCast(nowMs(io, .awake));
}

// ── the HTTP side ───────────────────────────────────────────────────────────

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

fn serveHttp(server: *http.Server) void {
    server.serve() catch |err| std.log.err("HTTP server stopped: {t}", .{err});
}

// ── the MQTT side ───────────────────────────────────────────────────────────

fn record(state: *State, topic: []const u8, payload: []const u8) void {
    const text = std.mem.trim(u8, payload, " \r\n\t");
    // `parseFloat` alone also takes `1_000`, `0x1p4` and `inf`.
    if (std.mem.findNone(u8, text, "0123456789.+-eE") != null) return;
    const value = std.fmt.parseFloat(f64, text) catch return;
    if (!std.math.isFinite(value)) return;
    // A reading that cannot be stored is reported; the session goes on.
    const id = state.db.seriesId(topic, &.{}) catch |err| return std.log.err("series: {t}", .{err});
    state.db.append(id, state.stamp(), value) catch |err| std.log.err("append: {t}", .{err});
}

/// What woke the pump: bytes from the broker, or the timer.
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

/// One connection of the collector. Returns when it is over.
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
    try client.connect(ticks(io), .{ .client_id = "mqtt-collector", .keep_alive_s = keep_alive_s, .version = .v5 });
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
                    // A retained message is the broker's memory of some past
                    // value, repeated at every subscribe: not a reading of now.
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

fn collect(gpa: std.mem.Allocator, io: std.Io, cli: Cli) !void {
    var dir = try std.Io.Dir.cwd().createDirPathOpen(io, cli.data, .{});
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
        .port = cli.http_port,
    });
    defer server.deinit();
    try server.bind();
    var serving = try io.concurrent(serveHttp, .{&server});
    defer serving.cancel(io);
    std.log.info("listening on http://127.0.0.1:{d}", .{cli.http_port});

    var backoff = mqtt.Reconnect.init(.{ .initial_ms = 1000, .max_ms = 30_000 });
    while (true) {
        session(&state, cli.positional[0], cli.port, &backoff) catch |err| switch (err) {
            error.Canceled => return err,
            else => std.log.warn("broker session: {t}", .{err}),
        };
        var seed: u64 = undefined;
        io.random(std.mem.asBytes(&seed)); // jitter only, not a secret
        const at = backoff.failed(ticks(io), seed);
        try io.sleep(.fromMilliseconds(@intCast(at -| ticks(io))), .awake);
    }
}

/// The server side: every client of the loopback address may publish and
/// subscribe to anything. `mqtt.BrokerConfig` has the authentication and ACL
/// hooks a real one needs.
fn runBroker(gpa: std.mem.Allocator, io: std.Io, port: u16) !void {
    var broker = mqtt.Broker.init(gpa, .{});
    defer broker.deinit();
    var server = mqtt.TcpServer.init(io, &broker);
    try server.bind("127.0.0.1", port);
    defer server.deinit();
    std.log.info("broker listening on 127.0.0.1:{d}", .{server.boundAddress().getPort()});
    try server.serve();
}

/// One message per payload, at QoS 1, sent back to back on one connection:
/// returns once the broker has acknowledged all of them.
fn publish(io: std.Io, cli: Cli) !void {
    const payloads = cli.positional[2..cli.n];
    var acknowledged: usize = 0;
    var rx: [4096]u8 = undefined;
    var tx: [4096]u8 = undefined;
    var net_buf: [1024]u8 = undefined;

    var tcp = try open(io, cli.positional[0], cli.port);
    defer tcp.close();
    var client = mqtt.Client.init(tcp.transport(), .{ .rx = &rx, .tx = &tx });
    // A client id of its own: the broker closes an older connection that
    // comes with the same one.
    var id_random: u64 = undefined;
    io.random(std.mem.asBytes(&id_random));
    var id_buf: [40]u8 = undefined;
    const client_id = try std.fmt.bufPrint(&id_buf, "mqtt-collector-pub-{x}", .{id_random});
    try client.connect(ticks(io), .{ .client_id = client_id, .keep_alive_s = keep_alive_s, .version = .v5 });

    var wake_buf: [2]Wake = undefined;
    var select = std.Io.Select(Wake).init(io, &wake_buf);
    defer select.cancelDiscard();
    try select.concurrent(.read, mqtt.TcpTransport.readSome, .{ &tcp, &net_buf });
    try select.concurrent(.timer, std.Io.sleep, .{ io, .fromSeconds(10), .awake });

    while (true) switch (try select.await()) {
        .read => |result| {
            const n = try result;
            if (n == 0) return error.ClosedByBroker;
            try client.feed(net_buf[0..n]);
            while (try client.poll(ticks(io))) |event| switch (event) {
                .connack => |ack| {
                    if (ack.reason_code != .success) return error.ConnectionRefused;
                    for (payloads) |payload| _ = try client.publish(ticks(io), cli.positional[1], payload, .{
                        .qos = .at_least_once,
                        .retain = cli.retain,
                    });
                },
                .puback => |ack| {
                    // "No matching subscribers" is an answer, not a failure.
                    if (ack.reason_code.isError()) return error.PublishRefused;
                    acknowledged += 1;
                    if (acknowledged == payloads.len) return client.disconnect(ticks(io));
                },
                else => {},
            };
            try select.concurrent(.read, mqtt.TcpTransport.readSome, .{ &tcp, &net_buf });
        },
        // The whole exchange has ten seconds.
        .timer => |result| {
            try result;
            return error.Timeout;
        },
    };
}

// ── the command line ────────────────────────────────────────────────────────

const Cli = struct {
    /// `publish` takes the most: a host, a topic and up to eight payloads
    /// (well under the number of unacknowledged messages a broker allows).
    positional: [10][]const u8 = undefined,
    n: usize = 0,
    port: u16 = mqtt.TcpTransport.default_port,
    http_port: u16 = 8084,
    data: []const u8 = "series-data",
    retain: bool = false,

    fn parse(args: []const [:0]const u8) ?Cli {
        var cli: Cli = .{};
        var i: usize = 0;
        while (i < args.len) : (i += 1) {
            const arg = args[i];
            if (std.mem.eql(u8, arg, "--retain")) {
                cli.retain = true;
            } else if (std.mem.startsWith(u8, arg, "--")) {
                if (i + 1 == args.len) return null;
                i += 1;
                const value = args[i];
                if (std.mem.eql(u8, arg, "--port")) {
                    cli.port = std.fmt.parseInt(u16, value, 10) catch return null;
                } else if (std.mem.eql(u8, arg, "--http-port")) {
                    cli.http_port = std.fmt.parseInt(u16, value, 10) catch return null;
                } else if (std.mem.eql(u8, arg, "--data")) {
                    cli.data = value;
                } else return null;
            } else {
                if (cli.n == cli.positional.len) return null;
                cli.positional[cli.n] = arg;
                cli.n += 1;
            }
        }
        return cli;
    }
};

fn usage() noreturn {
    std.log.err(
        \\usage:
        \\  mqtt-collector collect <broker-host> [--port 1883] [--http-port 8084] [--data series-data]
        \\  mqtt-collector broker [--port 1883]
        \\  mqtt-collector publish <broker-host> <topic> <payload>... [--port 1883] [--retain]
    , .{});
    std.process.exit(2);
}

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len < 2) usage();
    const cli = Cli.parse(args[2..]) orelse usage();
    const command = args[1];
    if (std.mem.eql(u8, command, "collect") and cli.n == 1) {
        try collect(init.gpa, init.io, cli);
    } else if (std.mem.eql(u8, command, "broker") and cli.n == 0) {
        try runBroker(init.gpa, init.io, cli.port);
    } else if (std.mem.eql(u8, command, "publish") and cli.n >= 3) {
        try publish(init.io, cli);
    } else usage();
}
