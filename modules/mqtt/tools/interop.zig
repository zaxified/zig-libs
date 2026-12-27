// SPDX-License-Identifier: MIT

//! LIVE third-party-peer interop for `mqtt`'s MQTT 5.0: this module's `Client`
//! against a real **Eclipse Mosquitto 2.x** broker, and real **paho-mqtt**
//! clients against this module's `Broker` — and the recorder that turns both
//! exchanges into `src/testdata/v5_transcript.txt`, which `src/v5_replay.zig`
//! replays with no mosquitto, no Python and no socket.
//!
//! ## Why this is a PROGRAM and not a test
//!
//! The peers are foreign: a container image and a Python package. A module is
//! standalone Zig (CONVENTIONS §9), so the TAKING of the anchor lives here and
//! its VALUE — the frozen bytes — runs in the module's own lane, everywhere.
//! What only this program can do: find a NEW divergence. The transcript proves
//! we still answer the recorded bytes the way the real peers accepted; it can
//! never prove a peer accepts bytes it has not seen. Run it after any
//! wire-visible change, and before a release.
//!
//! ## Usage
//!
//!     zig build interop-mqtt                 # run both directions, check them
//!     zig build interop-mqtt -- --capture    # ...and rewrite the transcript
//!     zig build interop-mqtt -- --tls        # the MQTT-over-TLS recipe only
//!     zig build interop-mqtt -- --mqttz      # the mqttz client against our broker only
//!
//! `--tls` is the tested recipe for TLS on the client side (the module is
//! transport-agnostic and ships no TLS of its own): our `Client` over this
//! collection's `tlsclient` against Mosquitto with a TLS listener, the
//! certificate chain issued by a throwaway CA the program makes with the
//! `openssl` CLI into `.zig-cache/mqtt-interop/tls/` (needs `openssl`). It
//! checks a QoS 1 round trip and that a wrong host name is refused at the
//! handshake (so the chain is really verified). Not part of the default run:
//! the transcript does not depend on it.
//!
//! The peers (installed once, into the droppable `.zig-cache/mqtt-interop/`):
//!
//!     podman pull docker.io/library/eclipse-mosquitto@sha256:38c0da4f2ef84284d47b3b3eeea1cb3bdeabe81ee10caf0cd5c5ff61ee3ea408
//!     python3 -m venv .zig-cache/mqtt-interop/venv
//!     .zig-cache/mqtt-interop/venv/bin/pip install paho-mqtt==2.1.0
//!
//! Mosquitto runs rootless in podman on an ephemeral loopback port; the paho
//! scenario is `tools/paho_v5.py`, read from its own path at run time. Both
//! are black-box peers — EPL-2.0 OR EDL-1.0, neither source read nor copied
//! (root NOTICE §0).
//!
//! A third client, **karlseguin/mqttz** (MIT, a Zig client, 5.0 and 3.1.1), is
//! driven against `TcpServer` by `tools/mqttz_driver/main.zig` (QoS 0/1/2 both
//! ways, retained, unsubscribe, PINGREQ, a Will on a dropped connection). It
//! decodes and encodes with a codec we did not write, so it is a differential
//! oracle for the broker; nothing is recorded from it. It builds with Zig
//! 0.16 (its own toolchain) into the droppable cache:
//!
//!     git clone --depth 1 https://github.com/karlseguin/mqttz .zig-cache/mqtt-interop/mqttz
//!     # two defects of its codec.zig (cf8acd2): `unsubscribe` does not compile
//!     # (`var pos` is a comptime_int) and `PublishFlags` has DUP and RETAIN
//!     # swapped, so it sends RETAIN as DUP and reads our retain flag as dup;
//!     # modules/mqtt/tools/mqttz_driver/mqttz.patch fixes both:
//!     git -C .zig-cache/mqtt-interop/mqttz apply ../../../modules/mqtt/tools/mqttz_driver/mqttz.patch
//!     (cd modules/mqtt/tools/mqttz_driver && <zig 0.16> build --prefix ../../../../.zig-cache/mqtt-interop/driver)
//!
//! ## What is recorded
//!
//! - `case client`: every byte our `Client` wrote to mosquitto and read back,
//!   per connection. The replay decodes every packet both ways, re-encodes
//!   ours and requires the very bytes mosquitto accepted.
//! - `case broker`: every chunk a paho client sent, with the broker's clock
//!   and the order across connections, and everything the broker wrote to
//!   each. The broker processes one connection's chunk at a time here (a
//!   process lock spans log, feed and process), so the replay — the same
//!   chunks, in the same order, at the same `now` — must reproduce every
//!   connection's output byte for byte.

const std = @import("std");
const mqtt = @import("mqtt");
const packet = mqtt.packet;
const net = std.Io.net;

const transcript_path = "modules/mqtt/src/testdata/v5_transcript.txt";
const python = ".zig-cache/mqtt-interop/venv/bin/python";
const paho_script = "modules/mqtt/tools/paho_v5.py";
const mqttz_driver = ".zig-cache/mqtt-interop/driver/bin/mqttz-driver";
// Pinned by digest (multi-arch index of the tag `2`, which floats); re-pin
// with `podman image inspect --format '{{.RepoDigests}}'` after a pull.
const image = "docker.io/library/eclipse-mosquitto@sha256:38c0da4f2ef84284d47b3b3eeea1cb3bdeabe81ee10caf0cd5c5ff61ee3ea408";

var t0_ns: i96 = 0;

fn nowMs(io: std.Io) i64 {
    const ns = std.Io.Timestamp.now(io, .real).nanoseconds - t0_ns;
    return @intCast(@divFloor(ns, std.time.ns_per_ms));
}

fn fail(comptime fmt: []const u8, args: anytype) error{Mismatch} {
    std.debug.print("FAIL: " ++ fmt ++ "\n", args);
    return error.Mismatch;
}

fn want(ok: bool, comptime what: []const u8) error{Mismatch}!void {
    if (!ok) return fail("{s}", .{what});
}

fn appendHex(gpa: std.mem.Allocator, out: *std.ArrayList(u8), bytes: []const u8) !void {
    const digits = "0123456789abcdef";
    for (bytes) |b| try out.appendSlice(gpa, &.{ digits[b >> 4], digits[b & 15] });
}

/// The container a watchdog exit must not leave behind (a podman id is 64
/// hex digits); empty while none runs.
var live_id_buf: [80]u8 = undefined;
var live_id_len: std.atomic.Value(usize) = .init(0);

/// ⚠ A plain OS thread and a raw `exit_group`, not an `io.concurrent` task and
/// `std.process.exit`: on the CI runner (2026-10-07) the program sat 22
/// minutes with no output although the `io.concurrent` watchdog had a 120 s
/// budget, and nothing in the source explains it. A thread that only sleeps
/// and then ends the process cannot be held up by anything the `Io` does.
fn watchdog(io: std.Io) void {
    var ts: std.os.linux.timespec = .{ .sec = budget_s, .nsec = 0 };
    while (std.os.linux.errno(std.os.linux.nanosleep(&ts, &ts)) == .INTR) {}
    std.debug.print("FAIL: interop-mqtt took over {d} s — a peer stopped answering (last step: {s})\n", .{ budget_s, step_name.load(.acquire).* });
    const n = live_id_len.load(.acquire);
    if (n != 0) {
        // Bounded: a hung podman must not hold the exit either.
        if (std.process.run(std.heap.page_allocator, io, .{
            .argv = &.{ "podman", "rm", "-f", "-v", "-t", "0", live_id_buf[0..n] },
            .timeout = .{ .duration = .{ .raw = .fromSeconds(20), .clock = .awake } },
        })) |r| {
            std.heap.page_allocator.free(r.stdout);
            std.heap.page_allocator.free(r.stderr);
        } else |_| std.debug.print("interop-mqtt: could not remove container {s}\n", .{live_id_buf[0..n]});
    }
    std.os.linux.exit_group(3);
}

const budget_s = 180;
var step_name: std.atomic.Value(*const []const u8) = .init(&step_names[0]);
const step_names = [_][]const u8{ "start", "preflight", "image pull", "podman run", "mosquitto ready", "client vs mosquitto", "paho vs broker", "tls certificates", "tls vs mosquitto", "mqttz vs broker" };

/// Names the step the watchdog reports, and prints it: a CI log that ends
/// mid-run must say where.
fn step(i: usize) void {
    step_name.store(&step_names[i], .release);
    std.debug.print("interop-mqtt: step {s}\n", .{step_names[i]});
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer _ = da.deinit();
    const gpa = da.allocator();
    // The environment goes to the children: podman finds its network helper
    // (pasta) through PATH, and an empty environment has none.
    var threaded: std.Io.Threaded = .init(gpa, .{ .environ = init.environ });
    defer threaded.deinit();
    const io = threaded.io();
    t0_ns = std.Io.Timestamp.now(io, .real).nanoseconds;

    var capture = false;
    var tls_only = false;
    var mqttz_only = false;
    var args = init.args.iterate();
    _ = args.skip();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else if (std.mem.eql(u8, a, "--tls")) tls_only = true else if (std.mem.eql(u8, a, "--mqttz")) mqttz_only = true else {
            std.debug.print("usage: interop-mqtt [--capture | --tls | --mqttz]\n", .{});
            return 2;
        }
    }
    const dog = try std.Thread.spawn(.{}, watchdog, .{io});
    dog.detach();
    if (tls_only) {
        tlsVsMosquitto(gpa, io) catch |e| {
            std.debug.print("tls vs mosquitto: {s}\n", .{@errorName(e)});
            return 1;
        };
        std.debug.print("interop-mqtt: MQTT over TLS to mosquitto works, and a wrong host name is refused\n", .{});
        return 0;
    }
    if (mqttz_only) {
        std.Io.Dir.cwd().access(io, mqttz_driver, .{}) catch {
            std.debug.print("interop-mqtt: no mqttz driver at {s} — see the header of tools/interop.zig\n", .{mqttz_driver});
            return 1;
        };
        mqttzVsBroker(gpa, io) catch |e| {
            std.debug.print("mqttz vs broker: {s}\n", .{@errorName(e)});
            return 1;
        };
        std.debug.print("interop-mqtt: the mqttz client and our broker agree\n", .{});
        return 0;
    }
    step(1);
    try preflight(io);

    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    try out.appendSlice(gpa, "# MQTT 5.0 interop transcript, written by `zig build interop-mqtt -- --capture`\n" ++
        "# (modules/mqtt/tools/interop.zig); replayed by src/v5_replay.zig. Do not edit.\n");

    clientVsMosquitto(gpa, io, &out) catch |e| {
        std.debug.print("client vs mosquitto: {s}\n", .{@errorName(e)});
        return 1;
    };
    pahoVsBroker(gpa, io, &out) catch |e| {
        std.debug.print("paho vs broker: {s}\n", .{@errorName(e)});
        return 1;
    };
    mqttzVsBroker(gpa, io) catch |e| {
        std.debug.print("mqttz vs broker: {s}\n", .{@errorName(e)});
        return 1;
    };
    if (capture) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = transcript_path, .data = out.items });
        std.debug.print("interop-mqtt: transcript written to {s}\n", .{transcript_path});
    }
    std.debug.print("interop-mqtt: both directions agree with the real peers\n", .{});
    return 0;
}

// ── our Client against a real mosquitto ────────────────────────────────────

/// Every peer the program needs, refused by name before anything starts: a
/// missing one must fail in a second, with the command that installs it.
fn preflight(io: std.Io) !void {
    std.Io.Dir.cwd().access(io, python, .{}) catch {
        std.debug.print("interop-mqtt: no paho venv at {s} — python3 -m venv .zig-cache/mqtt-interop/venv && .zig-cache/mqtt-interop/venv/bin/pip install paho-mqtt==2.1.0\n", .{python});
        return error.PahoVenvMissing;
    };
    std.Io.Dir.cwd().access(io, mqttz_driver, .{}) catch {
        std.debug.print("interop-mqtt: no mqttz driver at {s} — see the header of tools/interop.zig (git clone karlseguin/mqttz, apply the patch, zig 0.16 build)\n", .{mqttz_driver});
        return error.MqttzDriverMissing;
    };
}

/// A child that stays silent for this long is treated as hung. `std.process.run`
/// applies the timeout to each read, so it bounds silence, not the total; the
/// watchdog bounds the total.
const peer_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(60), .clock = .awake } };

fn run(gpa: std.mem.Allocator, io: std.Io, argv: []const []const u8) ![]u8 {
    const r = std.process.run(gpa, io, .{ .argv = argv, .timeout = peer_timeout }) catch |e| {
        std.debug.print("`{s} {s}`: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", @errorName(e) });
        return e;
    };
    defer gpa.free(r.stderr);
    switch (r.term) {
        .exited => |code| if (code == 0) return r.stdout,
        else => {},
    }
    std.debug.print("`{s}` failed: {s}\n", .{ argv[0], r.stderr });
    gpa.free(r.stdout);
    return error.PeerCommandFailed;
}

const Mosquitto = struct {
    id: []u8,
    port: u16,
    version: []u8,

    fn start(gpa: std.mem.Allocator, io: std.Io) !Mosquitto {
        // Host networking and mosquitto's no-config mode — loopback only,
        // anonymous allowed — on a port free a moment ago.
        //
        // ⛔ The binary runs from a COPY. A host whose AppArmor ships a
        // `mosquitto` profile attaches it by path to `/usr/sbin/mosquitto` —
        // inside the container too. Confined that way it could open no `-c`
        // file but the host's `/etc/mosquitto/...`, and it accepts no signal
        // from anyone (no `signal (receive)` rule): `podman kill`/`rm -f`
        // fail, and every container left behind is unkillable without root.
        const port = try freePort(io);
        var port_buf: [8]u8 = undefined;
        const port_str = try std.mem.print(&port_buf, "{d}", .{port});
        const cmd = try gpa.print("cp /usr/sbin/mosquitto /tmp/mosquitto && exec /tmp/mosquitto -p {s}", .{port_str});
        defer gpa.free(cmd);
        // The pull is its own step: on a fresh runner `podman run` would pull
        // first, silently, inside a call whose stdout is the container id.
        step(2);
        if (run(gpa, io, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
            const o = try run(gpa, io, &.{ "podman", "pull", "-q", image });
            gpa.free(o);
        }
        step(3);
        const raw_id = try run(gpa, io, &.{ "podman", "run", "-d", "--rm", "--network", "host", image, "sh", "-c", cmd });
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        if (id.len <= live_id_buf.len) {
            @memcpy(live_id_buf[0..id.len], id);
            live_id_len.store(id.len, .release);
        }
        errdefer {
            kill(gpa, io, id);
            gpa.free(id);
        }
        const help = run(gpa, io, &.{ "podman", "exec", id, "/tmp/mosquitto", "-h" }) catch try gpa.dupe(u8, "mosquitto version ?\n");
        defer gpa.free(help);
        const first = std.mem.sliceTo(help, '\n');
        const version = try gpa.dupe(u8, first);
        errdefer gpa.free(version);
        const m = Mosquitto{ .id = id, .port = port, .version = version };
        step(4);
        try m.waitReady(io);
        return m;
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    /// A 3.1.1 CONNECT answered by a CONNACK, retried: the port forwarder
    /// accepts before mosquitto listens. Not recorded.
    fn waitReady(m: Mosquitto, io: std.Io) !void {
        var buf: [64]u8 = undefined;
        const hello = try packet.encodeConnect(&buf, .{ .client_id = "ready" });
        for (0..100) |_| {
            if (tryHello(io, m.port, hello)) return;
            try io.sleep(.fromMilliseconds(100), .awake);
        }
        return error.MosquittoNotReady;
    }

    fn tryHello(io: std.Io, port: u16, hello: []const u8) bool {
        const addr = net.IpAddress.parse("127.0.0.1", port) catch return false;
        const stream = addr.connect(io, .{ .mode = .stream }) catch return false;
        defer stream.close(io);
        var wbuf: [64]u8 = undefined;
        var w = stream.writer(io, &wbuf);
        w.interface.writeAll(hello) catch return false;
        w.interface.flush() catch return false;
        var rbuf: [8]u8 = undefined;
        var r = stream.reader(io, &rbuf);
        const ack = r.interface.takeArray(4) catch return false;
        return ack[0] == 0x20;
    }

    fn stop(m: *Mosquitto, gpa: std.mem.Allocator, io: std.Io) void {
        kill(gpa, io, m.id);
        gpa.free(m.id);
        gpa.free(m.version);
    }

    /// Removed outright: mosquitto ignores SIGTERM for a while, and `--rm`
    /// would leave the removal to conmon, which `hw run` reaps with the job.
    fn kill(gpa: std.mem.Allocator, io: std.Io, id: []const u8) void {
        live_id_len.store(0, .release);
        const r = std.process.run(gpa, io, .{ .argv = &.{ "podman", "rm", "-f", "-v", "-t", "0", id }, .timeout = peer_timeout }) catch return;
        gpa.free(r.stdout);
        gpa.free(r.stderr);
    }
};

/// One recorded connection of our `Client` to mosquitto.
const Link = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    tcp: mqtt.TcpTransport,
    c2s: std.ArrayList(u8) = .empty,
    s2c: std.ArrayList(u8) = .empty,
    rx: [8192]u8 = undefined,
    tx: [8192]u8 = undefined,
    read_buf: [4096]u8 = undefined,
    slots: [4]mqtt.AliasSlot = .{ .{}, .{}, .{}, .{} },
    client: mqtt.Client = undefined,

    fn open(l: *Link, gpa: std.mem.Allocator, io: std.Io, port: u16) !void {
        const addr = try net.IpAddress.parse("127.0.0.1", port);
        l.* = .{ .io = io, .gpa = gpa, .tcp = try mqtt.TcpTransport.connect(io, addr) };
        l.client = mqtt.Client.init(.{ .ctx = l, .writeFn = writeFn }, .{ .rx = &l.rx, .tx = &l.tx, .topic_aliases = &l.slots });
    }

    fn close(l: *Link) void {
        l.tcp.close();
        l.c2s.deinit(l.gpa);
        l.s2c.deinit(l.gpa);
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) mqtt.TransportError!void {
        const l: *Link = @ptrCast(@alignCast(ctx));
        l.c2s.appendSlice(l.gpa, bytes) catch return error.TransportFailed;
        return l.tcp.transport().write(bytes);
    }

    /// The next event; reads from the socket as needed. `error.Closed` when
    /// the broker ended the connection.
    fn next(l: *Link) !mqtt.Event {
        while (true) {
            if (try l.client.poll(@intCast(nowMs(l.io)))) |ev| return ev;
            const n = try l.tcp.readSome(l.read_buf[0..@min(l.read_buf.len, l.client.rxRoom())]);
            if (n == 0) return error.Closed;
            try l.s2c.appendSlice(l.gpa, l.read_buf[0..n]);
            try l.client.feed(l.read_buf[0..n]);
        }
    }

    fn now(l: *Link) u64 {
        return @intCast(nowMs(l.io));
    }

    /// PINGREQ, then take events until its PINGRESP: whatever the broker
    /// sent before is consumed.
    fn drainToPong(l: *Link) !void {
        try l.client.pingreq(l.now());
        while (try l.next() != .pingresp) {}
    }

    fn record(l: *Link, out: *std.ArrayList(u8), conn: usize) !void {
        try out.print(l.gpa, "conn {d} c2s ", .{conn});
        try appendHex(l.gpa, out, l.c2s.items);
        try out.print(l.gpa, "\nconn {d} s2c ", .{conn});
        try appendHex(l.gpa, out, l.s2c.items);
        try out.append(l.gpa, '\n');
    }
};

fn userProps(p: packet.Properties, gpa: std.mem.Allocator) ![]u8 {
    var s: std.ArrayList(u8) = .empty;
    var it = p.user_properties.iterator();
    while (it.next()) |u| try s.print(gpa, "{s}={s};", .{ u.name, u.value });
    return s.toOwnedSlice(gpa);
}

fn expectMessageProps(gpa: std.mem.Allocator, m: mqtt.Message, topic: []const u8) !void {
    if (!std.mem.eql(u8, m.topic, topic)) return fail("echo topic {s}, wanted {s}", .{ m.topic, topic });
    const p = m.properties;
    const ups = try userProps(p, gpa);
    defer gpa.free(ups);
    try want(std.mem.eql(u8, ups, "a=1;b=2;"), "user properties forwarded unaltered, in order");
    try want(std.mem.eql(u8, p.response_topic orelse "", "zl5/reply"), "response topic forwarded");
    try want(std.mem.eql(u8, p.correlation_data orelse "", "\x00\x2a"), "correlation data forwarded");
    try want(std.mem.eql(u8, p.content_type orelse "", "text/plain"), "content type forwarded");
    try want(p.payload_format == .utf8, "payload format forwarded");
    try want(if (p.message_expiry_interval) |e| e <= 300 and e >= 299 else false, "message expiry counted down from 300");
    try want(p.subscription_ids.first() == 7 and p.subscription_ids.count() == 1, "subscription identifier 7");
}

fn clientVsMosquitto(gpa: std.mem.Allocator, io: std.Io, out: *std.ArrayList(u8)) !void {
    var mq = try Mosquitto.start(gpa, io);
    defer mq.stop(gpa, io);
    step(5);
    std.debug.print("interop-mqtt: our Client vs {s} on port {d}\n", .{ mq.version, mq.port });
    try out.print(gpa, "peer {s}\ncase client\n", .{mq.version});

    const fwd = packet.Properties{
        .user_properties = .{ .items = &.{ .{ .name = "a", .value = "1" }, .{ .name = "b", .value = "2" } } },
        .response_topic = "zl5/reply",
        .correlation_data = "\x00\x2a",
        .content_type = "text/plain",
        .payload_format = .utf8,
        .message_expiry_interval = 300,
    };

    var l0: Link = undefined;
    try l0.open(gpa, io, mq.port);
    defer l0.close();
    // 1. CONNECT with properties.
    try l0.client.connect(l0.now(), .{
        .client_id = "zl5",
        .keep_alive_s = 30,
        .version = .v5,
        .properties = .{ .session_expiry_interval = 120, .user_properties = .{ .items = &.{.{ .name = "who", .value = "zig" }} } },
    });
    const ca = (try l0.next()).connack;
    try want(ca.reason_code == .success, "mosquitto accepts our 5.0 CONNECT");
    const limits = l0.client.serverLimits();
    std.debug.print("  CONNACK: topic alias max {d}, receive max {d}, max packet {d}\n", .{ limits.topic_alias_maximum, limits.receive_maximum, limits.maximum_packet_size });

    // 2. SUBSCRIBE with a Subscription Identifier.
    _ = try l0.client.subscribeWith(l0.now(), &.{.{ .filter = "zl5/#", .qos = .exactly_once }}, .{ .subscription_ids = .{ .items = &.{7} } });
    const sa = (try l0.next()).suback;
    try want(std.mem.eql(u8, sa.codes, &.{2}), "SUBACK grants QoS 2");

    // 3. QoS 0/1/2 with every forwardable property, each echoed back.
    inline for (.{ packet.QoS.at_most_once, packet.QoS.at_least_once, packet.QoS.exactly_once }, 0..) |q, i| {
        const topic = std.fmt.comptimePrint("zl5/q{d}", .{i});
        _ = try l0.client.publish(l0.now(), topic, "m", .{ .qos = q, .properties = fwd });
        var echoed = false;
        var acked = q == .at_most_once;
        while (!(echoed and acked)) switch (try l0.next()) {
            .message => |m| {
                try expectMessageProps(gpa, m, topic);
                try want(m.qos == q, "echo at the published QoS");
                echoed = true;
            },
            .puback => |a| {
                try want(a.reason_code == .success, "PUBACK success");
                acked = true;
            },
            .pubcomp => |a| {
                try want(a.reason_code == .success, "PUBCOMP success");
                acked = true;
            },
            else => return fail("unexpected event after a publish", .{}),
        };
    }

    // 4. No Local: our own publish does not come back; a PINGRESP fences it.
    _ = try l0.client.subscribe(l0.now(), &.{.{ .filter = "zl5nl", .no_local = true }});
    _ = (try l0.next()).suback;
    _ = try l0.client.publish(l0.now(), "zl5nl", "local", .{});
    try l0.client.pingreq(l0.now());
    try want((try l0.next()) == .pingresp, "No Local: nothing before the PINGRESP");

    // 5. Outbound Topic Alias, set then used alone; mosquitto may alias its
    //    deliveries to us in turn (we announced 4 slots).
    try want(limits.topic_alias_maximum >= 1, "mosquitto takes topic aliases");
    _ = try l0.client.publish(l0.now(), "zl5/alias", "first", .{ .properties = .{ .topic_alias = 1 } });
    _ = try l0.client.publish(l0.now(), "", "second", .{ .properties = .{ .topic_alias = 1 } });
    for ([_][]const u8{ "first", "second" }) |want_payload| {
        const m = (try l0.next()).message;
        if (!std.mem.eql(u8, m.topic, "zl5/alias") or !std.mem.eql(u8, m.payload, want_payload)) {
            return fail("alias echo {s} {s}", .{ m.topic, m.payload });
        }
    }

    // 6. A retained message with a Message Expiry, then a subscriber that
    //    gets it with RETAIN set.
    _ = try l0.client.publish(l0.now(), "zl5/ret", "kept", .{ .qos = .at_least_once, .retain = true, .properties = .{ .message_expiry_interval = 60 } });
    var got_ack = false;
    var got_echo = false;
    while (!(got_ack and got_echo)) switch (try l0.next()) {
        .puback => got_ack = true,
        .message => |m| {
            try want(!m.retain, "a live delivery has RETAIN 0 without Retain As Published");
            got_echo = true;
        },
        else => return fail("unexpected event after a retained publish", .{}),
    };
    _ = try l0.client.subscribe(l0.now(), &.{.{ .filter = "zl5r/+", .qos = .at_least_once }});
    _ = (try l0.next()).suback;
    _ = try l0.client.publish(l0.now(), "zl5r/x", "r", .{ .retain = true });
    _ = (try l0.next()).message; // its live copy
    _ = try l0.client.subscribe(l0.now(), &.{.{ .filter = "zl5r/x" }});
    _ = (try l0.next()).suback;
    const rm = (try l0.next()).message;
    try want(rm.retain and std.mem.eql(u8, rm.payload, "r"), "retained message at subscribe, RETAIN 1");
    _ = try l0.client.publish(l0.now(), "zl5r/x", "", .{ .retain = true }); // clear it
    try l0.drainToPong(); // one copy or one per overlapping subscription: mosquitto's choice

    // 7. UNSUBACK reason codes per filter.
    _ = try l0.client.unsubscribe(l0.now(), &.{ "zl5nl", "never" });
    try want(std.mem.eql(u8, (try l0.next()).unsuback.codes, &.{ 0x00, 0x11 }), "UNSUBACK Success, No subscription existed");

    // 8. Take-over: the first connection is told 0x8E. Then the second, with
    //    a Will carrying properties, ends without DISCONNECT.
    var l1: Link = undefined;
    try l1.open(gpa, io, mq.port);
    defer l1.close();
    try l1.client.connect(l1.now(), .{ .client_id = "zl5w", .version = .v5 });
    _ = (try l1.next()).connack;
    var l2: Link = undefined;
    try l2.open(gpa, io, mq.port);
    defer l2.close();
    try l2.client.connect(l2.now(), .{ .client_id = "zl5w", .version = .v5, .will = .{
        .topic = "zl5/will",
        .message = "gone",
        .properties = .{ .content_type = "text/plain", .user_properties = .{ .items = &.{.{ .name = "why", .value = "lost" }} } },
    } });
    _ = (try l2.next()).connack;
    const told = (try l1.next()).disconnect;
    try want(told.reason_code == .session_taken_over, "the superseded connection gets 0x8E");
    l2.tcp.stream.shutdown(io, .both) catch {};
    const will = (try l0.next()).message;
    try want(std.mem.eql(u8, will.topic, "zl5/will") and std.mem.eql(u8, will.payload, "gone"), "the Will is published");
    const wups = try userProps(will.properties, gpa);
    defer gpa.free(wups);
    try want(std.mem.eql(u8, wups, "why=lost;") and std.mem.eql(u8, will.properties.content_type orelse "", "text/plain"), "Will properties forwarded");

    try l0.client.disconnectWith(l0.now(), .{});
    try l0.record(out, 0);
    try l1.record(out, 1);
    try l2.record(out, 2);
}

// ── real paho clients against our Broker ───────────────────────────────────

const Recorder = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    broker: *mqtt.Broker,
    /// Spans log + feed + process (and remove), so the recorded order is the
    /// order the broker processed in — what makes the replay deterministic.
    lock: std.Io.Mutex = .init,
    log: std.ArrayList(u8) = .empty,
    outs: std.ArrayList(std.ArrayList(u8)) = .empty,
    next_conn: usize = 0,
    group: std.Io.Group = .init,

    fn deinit(r: *Recorder) void {
        for (r.outs.items) |*o| o.deinit(r.gpa);
        r.outs.deinit(r.gpa);
        r.log.deinit(r.gpa);
    }

    fn serve(r: *Recorder, listener: *net.Server) void {
        while (true) {
            const stream = listener.accept(r.io) catch return;
            r.lock.lockUncancelable(r.io);
            const id = r.next_conn;
            r.next_conn += 1;
            r.outs.append(r.gpa, .empty) catch {
                r.lock.unlock(r.io);
                stream.close(r.io);
                continue;
            };
            r.lock.unlock(r.io);
            r.group.concurrent(r.io, connMain, .{ r, stream, id }) catch stream.close(r.io);
        }
    }

    const Wire = struct {
        r: *Recorder,
        stream: net.Stream,
        id: usize,

        fn writeFn(ctx: *anyopaque, bytes: []const u8) mqtt.BrokerTransportError!void {
            const w: *Wire = @ptrCast(@alignCast(ctx));
            // Called with the recorder's lock held (every write happens inside
            // some connection's process or remove).
            w.r.outs.items[w.id].appendSlice(w.r.gpa, bytes) catch return error.TransportFailed;
            var wbuf: [512]u8 = undefined;
            var sw = w.stream.writer(w.r.io, &wbuf);
            sw.interface.writeAll(bytes) catch return error.TransportFailed;
            sw.interface.flush() catch return error.TransportFailed;
        }

        fn closeFn(ctx: *anyopaque) void {
            const w: *Wire = @ptrCast(@alignCast(ctx));
            w.stream.shutdown(w.r.io, .both) catch {};
        }
    };

    fn connMain(r: *Recorder, stream: net.Stream, id: usize) void {
        defer stream.close(r.io);
        var wire = Wire{ .r = r, .stream = stream, .id = id };
        const conn = r.broker.accept(.{ .ctx = &wire, .writeFn = Wire.writeFn, .closeFn = Wire.closeFn }) catch return;
        var buf: [4096]u8 = undefined;
        while (true) {
            var sr = stream.reader(r.io, &buf);
            sr.interface.fillMore() catch break;
            const bytes = buf[0..sr.interface.bufferedLen()];
            r.lock.lockUncancelable(r.io);
            const now = nowMs(r.io);
            r.log.print(r.gpa, "at {d} conn {d} c2s ", .{ now, id }) catch {};
            appendHex(r.gpa, &r.log, bytes) catch {};
            r.log.append(r.gpa, '\n') catch {};
            const disp: mqtt.broker.Disposition = blk: {
                r.broker.feed(conn, bytes) catch break :blk .close;
                break :blk r.broker.process(conn, now) catch .close;
            };
            r.lock.unlock(r.io);
            if (disp == .close) break;
        }
        r.lock.lockUncancelable(r.io);
        r.log.print(r.gpa, "at {d} conn {d} close\n", .{ nowMs(r.io), id }) catch {};
        r.broker.remove(conn);
        r.lock.unlock(r.io);
    }
};

fn pahoVsBroker(gpa: std.mem.Allocator, io: std.Io, out: *std.ArrayList(u8)) !void {
    var broker = mqtt.Broker.init(gpa, .{});
    defer broker.deinit();
    var rec = Recorder{ .gpa = gpa, .io = io, .broker = &broker };
    defer rec.deinit();
    const ip = try net.IpAddress.parse("127.0.0.1", 0);
    var listener = try ip.listen(io, .{ .reuse_address = true });
    const port = listener.socket.address.getPort();
    var serving = try io.concurrent(Recorder.serve, .{ &rec, &listener });

    var port_buf: [8]u8 = undefined;
    const port_str = try std.mem.print(&port_buf, "{d}", .{port});
    std.debug.print("interop-mqtt: paho-mqtt vs our Broker on port {d}\n", .{port});
    step(6);
    const r = try std.process.run(gpa, io, .{ .argv = &.{ python, paho_script, "127.0.0.1", port_str }, .timeout = peer_timeout });
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);

    // Stop accepting; let the connection tasks finish.
    listener.deinit(io);
    serving.cancel(io);
    rec.group.cancel(io);

    const ok = switch (r.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!ok) {
        std.debug.print("paho scenario failed:\n{s}\n{s}\n", .{ r.stdout, r.stderr });
        return error.PahoFailed;
    }
    checkPaho(gpa, r.stdout) catch |e| {
        std.debug.print("paho reported:\n{s}\n", .{r.stdout});
        return e;
    };

    // Exactly one connection — the superseded one — ended on DISCONNECT 0x8E.
    var told: usize = 0;
    for (rec.outs.items) |o| {
        if (std.mem.endsWith(u8, o.items, &.{ 0xE0, 0x01, 0x8E })) told += 1;
    }
    try want(told == 1, "the superseded paho connection got DISCONNECT 0x8E on the wire");

    try out.appendSlice(gpa, "peer paho-mqtt 2.1.0\ncase broker\n");
    try out.appendSlice(gpa, rec.log.items);
    for (rec.outs.items, 0..) |o, i| {
        try out.print(gpa, "out {d} ", .{i});
        try appendHex(gpa, out, o.items);
        try out.append(gpa, '\n');
    }
}

/// karlseguin/mqttz (a client we did not write) against `TcpServer`.
fn mqttzVsBroker(gpa: std.mem.Allocator, io: std.Io) !void {
    var broker = mqtt.Broker.init(gpa, .{});
    defer broker.deinit();
    var srv = mqtt.TcpServer.init(io, &broker);
    try srv.bind("127.0.0.1", 0);
    defer srv.deinit();
    var serving = try io.concurrent(serveTcp, .{&srv});
    var port_buf: [8]u8 = undefined;
    const port_str = try std.mem.print(&port_buf, "{d}", .{srv.boundAddress().getPort()});
    std.debug.print("interop-mqtt: mqttz vs our TcpServer on port {s}\n", .{port_str});
    step(9);
    const r = std.process.run(gpa, io, .{ .argv = &.{ mqttz_driver, port_str }, .timeout = peer_timeout }) catch |e| {
        srv.shutdown();
        serving.await(io);
        return e;
    };
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    // The driver's connections are closed by its exit; stop the server after.
    srv.shutdown();
    serving.await(io);
    const good = switch (r.term) {
        .exited => |code| code == 0,
        else => false,
    };
    if (!good or std.mem.indexOf(u8, r.stderr, "done\n") == null) {
        std.debug.print("mqttz driver failed ({any}):\n{s}\n{s}\n", .{ r.term, r.stdout, r.stderr });
        return error.MqttzFailed;
    }
    std.debug.print("{s}", .{r.stderr});
}

fn serveTcp(srv: *mqtt.TcpServer) void {
    srv.serve() catch {};
}

/// What paho observed, step by step (`tools/paho_v5.py`).
fn checkPaho(gpa: std.mem.Allocator, stdout: []const u8) !void {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var steps = std.StringHashMap(std.json.Value).init(arena);
    var lines = std.mem.tokenizeScalar(u8, stdout, '\n');
    while (lines.next()) |line| {
        const v = try std.json.parseFromSliceLeaky(std.json.Value, arena, line, .{});
        try steps.put(v.object.get("step").?.string, v);
    }
    const S = struct {
        steps: *std.StringHashMap(std.json.Value),
        fn get(s: @This(), name: []const u8) !std.json.ObjectMap {
            const v = s.steps.get(name) orelse return fail("paho never reported step {s}", .{name});
            return v.object;
        }
    };
    const s = S{ .steps = &steps };
    const int = struct {
        fn of(o: std.json.ObjectMap, k: []const u8) i64 {
            const v = o.get(k) orelse return -1;
            return if (v == .integer) v.integer else -1;
        }
        fn str(o: std.json.ObjectMap, k: []const u8) []const u8 {
            const v = o.get(k) orelse return "";
            return if (v == .string) v.string else "";
        }
        fn flag(o: std.json.ObjectMap, k: []const u8) bool {
            const v = o.get(k) orelse return false;
            return v == .bool and v.bool;
        }
        fn list(o: std.json.ObjectMap, k: []const u8) []const std.json.Value {
            const v = o.get(k) orelse return &.{};
            return if (v == .array) v.array.items else &.{};
        }
    };

    const ca = try s.get("connack");
    try want(int.of(ca, "reason") == 0 and !int.flag(ca, "present"), "paho: CONNACK success, no session");
    const cp = ca.get("props").?.object;
    try want(int.of(cp, "ReceiveMaximum") == mqtt.max_in_flight, "paho: Receive Maximum 64");
    try want(int.of(cp, "MaximumPacketSize") == 8192, "paho: Maximum Packet Size 8192");
    try want(int.of(cp, "TopicAliasMaximum") == 16, "paho: Topic Alias Maximum 16");
    try want(std.mem.startsWith(u8, int.str(cp, "AssignedClientIdentifier"), "auto-"), "paho: an assigned client id");

    try want(int.list(try s.get("suback"), "codes").len == 1 and int.list(try s.get("suback"), "codes")[0].integer == 2, "paho: SUBACK QoS 2");
    try want(int.of(try s.get("ack-q1"), "reason") == 0, "paho: PUBACK success");
    try want(int.of(try s.get("ack-q2"), "reason") == 0, "paho: QoS 2 completes");
    for ([_][]const u8{ "echo-q0", "echo-q1", "echo-q2" }, 0..) |name, q| {
        const e = try s.get(name);
        try want(int.of(e, "qos") == @as(i64, @intCast(q)), "paho: echo at the published QoS");
        const p = e.get("props").?.object;
        const ups = int.list(p, "UserProperty");
        try want(ups.len == 2 and std.mem.eql(u8, ups[0].array.items[0].string, "a") and std.mem.eql(u8, ups[1].array.items[0].string, "b"), "paho: user properties forwarded in order");
        try want(std.mem.eql(u8, int.str(p, "ResponseTopic"), "zp/reply"), "paho: response topic forwarded");
        try want(std.mem.eql(u8, int.str(p, "CorrelationData"), "002a"), "paho: correlation data forwarded");
        try want(std.mem.eql(u8, int.str(p, "ContentType"), "text/plain"), "paho: content type forwarded");
        try want(int.of(p, "PayloadFormatIndicator") == 1, "paho: payload format forwarded");
        try want(int.of(p, "MessageExpiryInterval") == 120, "paho: message expiry forwarded");
        const sids = int.list(p, "SubscriptionIdentifier");
        try want(sids.len == 1 and sids[0].integer == 5, "paho: subscription identifier 5");
        try want(p.get("TopicAlias") == null, "paho: no topic alias forwarded");
    }
    try want(int.of(try s.get("nosub"), "reason") == 0x10, "paho: PUBACK 0x10 without subscribers");
    const al = int.list(try s.get("alias"), "topics");
    try want(al.len == 2 and std.mem.eql(u8, al[0].string, "zp/alias") and std.mem.eql(u8, al[1].string, "zp/alias"), "paho: topic alias resolved");
    const sh = try s.get("shared");
    try want(int.list(sh, "p2").len == 2 and int.list(sh, "p3").len == 2 and int.flag(sh, "extra2") and int.flag(sh, "extra3"), "paho: shared subscription splits 2 + 2");
    const nl = try s.get("nolocal");
    try want(std.mem.eql(u8, int.str(nl, "p2"), "local") and int.flag(nl, "p1_quiet"), "paho: No Local");
    const rt = try s.get("retain");
    try want(int.flag(rt, "retained") and std.mem.eql(u8, int.str(rt, "payload"), "kept") and int.flag(rt, "rh2_quiet"), "paho: retained at subscribe, Retain Handling 2 quiet");
    try want(int.flag(try s.get("rap"), "retain"), "paho: Retain As Published keeps RETAIN");
    const wl = try s.get("will");
    const wp = wl.get("props").?.object;
    try want(std.mem.eql(u8, int.str(wl, "payload"), "gone") and std.mem.eql(u8, int.str(wp, "ContentType"), "text/plain") and int.list(wp, "UserProperty").len == 1, "paho: Will with properties");
    const rs = try s.get("resume");
    const q = int.list(rs, "queued");
    try want(int.flag(rs, "present") and q.len == 2 and std.mem.eql(u8, q[0].string, "q1") and std.mem.eql(u8, q[1].string, "q2"), "paho: session resumed with its queue");
    // paho 2.1.0 reports 0 for a server's DISCONNECT 0x8E (measured against
    // mosquitto too, whose 0x8E our own Client sees); the take-over is checked
    // on the wire instead, in `pahoVsBroker`.
    _ = try s.get("takeover");
    const ua = int.list(try s.get("unsuback"), "codes");
    try want(ua.len == 2 and ua[0].integer == 0 and ua[1].integer == 0x11, "paho: UNSUBACK codes");
    _ = try s.get("done");
}

// ── the MQTT-over-TLS recipe (`--tls`) ─────────────────────────────────────

const tls = @import("tlsclient");
const tls_dir = ".zig-cache/mqtt-interop/tls";

/// A throwaway P-256 CA and a `localhost` server certificate it signs.
/// Readable by everyone: the container's mosquitto drops to its own user.
fn makeCertificates(gpa: std.mem.Allocator, io: std.Io) !void {
    step(7);
    try std.Io.Dir.cwd().createDirPath(io, tls_dir);
    const script =
        \\set -e
        \\cd "$1"
        \\openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out ca.pem -days 2 \
        \\  -subj /CN=zig-libs-mqtt-interop-ca -addext basicConstraints=critical,CA:TRUE -addext keyUsage=critical,keyCertSign 2>/dev/null
        \\openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout srv.key -out srv.csr -subj /CN=localhost 2>/dev/null
        \\printf 'subjectAltName=DNS:localhost\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' > srv.ext
        \\openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out srv.pem -days 2 -extfile srv.ext 2>/dev/null
        \\chmod 0644 ca.pem srv.pem srv.key
    ;
    const o = try run(gpa, io, &.{ "sh", "-c", script, "sh", tls_dir });
    gpa.free(o);
}

fn tlsVsMosquitto(gpa: std.mem.Allocator, io: std.Io) !void {
    try makeCertificates(gpa, io);
    const abs = try std.Io.Dir.cwd().realPathFileAlloc(io, tls_dir, gpa);
    defer gpa.free(abs);
    const port = try Mosquitto.freePort(io);
    const cmd = try gpa.print("cp /usr/sbin/mosquitto /tmp/mosquitto && printf 'listener {d} 127.0.0.1\\nallow_anonymous true\\ncertfile /certs/srv.pem\\nkeyfile /certs/srv.key\\n' > /tmp/m.conf && exec timeout 300 /tmp/mosquitto -c /tmp/m.conf", .{port});
    defer gpa.free(cmd);
    const vol = try gpa.print("{s}:/certs:ro", .{abs});
    defer gpa.free(vol);
    step(3);
    const raw_id = try run(gpa, io, &.{ "podman", "run", "-d", "--rm", "--network", "host", "-v", vol, image, "sh", "-c", cmd });
    defer gpa.free(raw_id);
    const id = std.mem.trim(u8, raw_id, " \n");
    if (id.len <= live_id_buf.len) {
        @memcpy(live_id_buf[0..id.len], id);
        live_id_len.store(id.len, .release);
    }
    defer Mosquitto.kill(gpa, io, id);
    step(8);

    var bundle: std.crypto.Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    var dir = try std.Io.Dir.cwd().openDir(io, tls_dir, .{});
    defer dir.close(io);
    try bundle.addCertsFromFilePath(gpa, io, std.Io.Clock.real.now(io), dir, "ca.pem");

    // A wrong name must be refused before any MQTT byte flows.
    var ok_name = false;
    for (0..50) |_| {
        if (tlsSession(gpa, io, port, &bundle, "example.com")) |_| {
            return fail("a certificate for localhost was accepted for example.com", .{});
        } else |e| switch (e) {
            error.ConnectionRefused => try io.sleep(.fromMilliseconds(100), .awake), // not listening yet
            else => {
                ok_name = true;
                break;
            },
        }
    }
    try want(ok_name, "mosquitto's TLS listener never came up");
    try tlsSession(gpa, io, port, &bundle, "localhost");
}

/// One TLS connection to `port`, verified against `bundle` for `host`, then a
/// 5.0 CONNECT, a QoS 1 SUBSCRIBE and a QoS 1 PUBLISH echoed back.
fn tlsSession(gpa: std.mem.Allocator, io: std.Io, port: u16, bundle: *std.crypto.Certificate.Bundle, host: []const u8) !void {
    const addr = try net.IpAddress.parse("127.0.0.1", port);
    const stream = try addr.connect(io, .{ .mode = .stream });
    defer stream.close(io);
    var net_in: [tls.Client.min_buffer_len]u8 = undefined;
    var net_out: [tls.Client.min_buffer_len]u8 = undefined;
    var tls_in: [tls.Client.min_buffer_len]u8 = undefined;
    var tls_out: [tls.Client.min_buffer_len]u8 = undefined;
    var sr = stream.reader(io, &net_in);
    var sw = stream.writer(io, &net_out);
    var entropy: [tls.Client.Options.entropy_len]u8 = undefined;
    io.random(&entropy);
    var lock: std.Io.RwLock = .init;
    var link: TlsLink = .{ .sw = &sw, .tc = undefined };
    try tls.Client.initInto(&link.tc, &sr.interface, &sw.interface, .{
        .host = .{ .explicit = host },
        .ca = .{ .bundle = .{ .gpa = gpa, .io = io, .lock = &lock, .bundle = bundle } },
        .read_buffer = &tls_in,
        .write_buffer = &tls_out,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
    });

    var rx: [4096]u8 = undefined;
    var tx: [4096]u8 = undefined;
    var c = mqtt.Client.init(link.transport(), .{ .rx = &rx, .tx = &tx });
    try c.connect(0, .{ .client_id = "tls-recipe", .version = .v5 });
    const ack = try link.next(&c);
    try want(ack == .connack and ack.connack.reason_code == .success, "CONNACK over TLS");
    _ = try c.subscribe(0, &.{.{ .filter = "tls/#", .qos = .at_least_once }});
    try want((try link.next(&c)) == .suback, "SUBACK over TLS");
    _ = try c.publish(0, "tls/recipe", "encrypted", .{ .qos = .at_least_once });
    var got_msg = false;
    var got_ack = false;
    while (!(got_msg and got_ack)) switch (try link.next(&c)) {
        .message => |m| {
            try want(std.mem.eql(u8, m.payload, "encrypted"), "payload over TLS");
            got_msg = true;
        },
        .puback => got_ack = true,
        else => {},
    };
    try c.disconnect(0);
}

/// The whole recipe: `mqtt.Transport` writes plaintext into the TLS client's
/// writer and flushes both it and the socket writer under it; reads pull
/// decrypted bytes from its reader into `Client.feed`.
const TlsLink = struct {
    tc: tls.Client,
    sw: *net.Stream.Writer,

    fn transport(l: *TlsLink) mqtt.Transport {
        return .{ .ctx = l, .writeFn = writeFn };
    }

    fn writeFn(ctx: *anyopaque, bytes: []const u8) mqtt.TransportError!void {
        const l: *TlsLink = @ptrCast(@alignCast(ctx));
        l.tc.writer.writeAll(bytes) catch return error.TransportFailed;
        l.tc.writer.flush() catch return error.TransportFailed;
        l.sw.interface.flush() catch return error.TransportFailed;
    }

    /// The next client event, reading decrypted bytes as needed.
    fn next(l: *TlsLink, c: *mqtt.Client) !mqtt.Event {
        while (true) {
            if (try c.poll(0)) |ev| return ev;
            const r = &l.tc.reader;
            try r.fillMore();
            const got = r.buffered();
            try c.feed(got);
            r.toss(got.len);
        }
    }
};
