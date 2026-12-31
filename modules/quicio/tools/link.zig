// SPDX-License-Identifier: MIT

//! Files over links that have a rate, a delay, a queue and loss, ours and quic-go's side by side:
//!
//!     zig build interop-quicio -- -link [link…]
//!
//! A link is three network namespaces made for one transfer, without root (`unshare -Urn`): the
//! sender's, a router's and the receiver's, joined by two veth pairs. The router forwards, and netem at
//! its two ends is the link: toward the receiver the rate, the delay, the queue and the loss, toward the
//! sender the delay and the loss of what comes back. Segmentation is taken from the senders' devices:
//! with it netem would see up to 64 KiB at once where a wire has packets, and lose them together.
//!
//! Over each link one file is fetched once by each pair of a sender (ours with CUBIC, ours with BBR,
//! quic-go v0.60.0 of `tools/hqgo` with its default, Reno) and a receiver (ours, quic-go's). A line for
//! each: the time from the start of the client's program to its end (so with the handshake), what that
//! makes of the link's rate, what the router's queue counted, and of our sender its own counts. Exit 1 if
//! a file did not arrive whole. The figures are not judged here: one transfer over a link with random
//! loss is one draw. A link's name may be given many times, and `LINK_PAIR=cubic:ours` runs that pair
//! alone. The last column of our sender: probes for a larger datagram, those lost, and how often the path
//! was taken for one that carries less.
//!
//! Needs `unshare` and `nsenter` (util-linux), `ip` and `tc` (iproute2) with the netem qdisc, `ethtool`,
//! user namespaces for the user who runs it, and what `interop.zig` needs for quic-go.

const std = @import("std");
const Io = std.Io;
const quic = @import("quic");
const quicio = @import("quicio");
const tlsclient = @import("tlsclient");
const hq = @import("hq.zig");
const runner = @import("runner.zig");
const Connection = quic.Connection;

const Link = struct {
    name: []const u8,
    /// netem toward the receiver, and toward the sender.
    down: []const u8,
    up: []const u8,
    /// Of `down`, in Mbit/s.
    rate: f64,
    /// The file: its name is its size.
    size: []const u8,
};

/// The queue (`limit`) counts the packets that are being delayed too: at 10 Mbit/s and 20 ms about 20 of them.
const links = [_]Link{
    .{ .name = "clean", .down = "rate 10mbit delay 20ms limit 100", .up = "delay 20ms", .rate = 10, .size = "5000000" },
    .{ .name = "shallow", .down = "rate 10mbit delay 20ms limit 30", .up = "delay 20ms", .rate = 10, .size = "5000000" },
    .{ .name = "loss", .down = "rate 10mbit delay 20ms loss 1% limit 100", .up = "delay 20ms loss 1%", .rate = 10, .size = "3000000" },
    .{ .name = "jitter", .down = "rate 10mbit delay 20ms 5ms limit 100", .up = "delay 20ms 5ms", .rate = 10, .size = "5000000" },
    .{ .name = "far", .down = "rate 10mbit delay 150ms limit 400", .up = "delay 150ms", .rate = 10, .size = "4000000" },
    .{ .name = "slow", .down = "rate 1mbit delay 50ms limit 30", .up = "delay 50ms", .rate = 1, .size = "600000" },
    .{ .name = "fast", .down = "rate 100mbit delay 5ms limit 200", .up = "delay 5ms", .rate = 100, .size = "40000000" },
};

const Sender = enum { cubic, bbr, quicgo };
const Receiver = enum { ours, quicgo };

const sender_at = "10.9.0.1:4433";

/// After the variables T, DOWN, UP, SERVER and CLIENT. Port 4433 is 0x1151 in /proc/net/udp.
const rig =
    \\wait_ns() { i=0; while [ "$(readlink /proc/$1/ns/net)" = "$(readlink /proc/$$/ns/net)" ] && [ $i -lt 300 ]; do sleep 0.01; i=$((i+1)); done; }
    \\unshare -n sleep 150 & r=$!
    \\unshare -n sleep 150 & c=$!
    \\trap 'kill $r $c 2>/dev/null' EXIT
    \\wait_ns $r; wait_ns $c
    \\{
    \\ip link set lo up &&
    \\ip link add v0 type veth peer name r0 netns $r &&
    \\nsenter -t $r -n ip link add r1 type veth peer name v1 netns $c &&
    \\ip addr add 10.9.0.1/24 dev v0 && ip link set v0 up && ip route add 10.9.1.0/24 via 10.9.0.254 &&
    \\ethtool -K v0 tx-udp-segmentation off > /dev/null &&
    \\nsenter -t $r -n sh -c "ip link set lo up && ip addr add 10.9.0.254/24 dev r0 && ip addr add 10.9.1.254/24 dev r1 && ip link set r0 up && ip link set r1 up && echo 1 > /proc/sys/net/ipv4/ip_forward && tc qdisc add dev r1 root netem $DOWN && tc qdisc add dev r0 root netem $UP" &&
    \\nsenter -t $c -n sh -c "ip link set lo up && ip addr add 10.9.1.2/24 dev v1 && ip link set v1 up && ip route add 10.9.0.0/24 via 10.9.1.254 && ethtool -K v1 tx-udp-segmentation off > /dev/null"
    \\} || { echo "no link"; exit 3; }
    \\mkfifo "$T/in"
    \\$SERVER < "$T/in" > "$T/server.out" 2>&1 &
    \\s=$!
    \\exec 3> "$T/in"
    \\i=0
    \\until grep -q ":1151 " /proc/net/udp || [ $i -ge 500 ]; do sleep 0.01; i=$((i+1)); done
    \\a=$(date +%s%N)
    \\nsenter -t $c -n timeout 60 $CLIENT > "$T/client.out" 2>&1
    \\rc=$?
    \\b=$(date +%s%N)
    \\# The client's last word is on its way to the server.
    \\sleep 0.5
    \\exec 3>&-
    \\wait $s
    \\nsenter -t $r -n tc -s qdisc show dev r1 > "$T/qdisc.out"
    \\echo "rc $rc ns $((b - a))"
    \\
;

pub fn main(init: std.process.Init, comptime dir: []const u8, args: []const []const u8) !u8 {
    const what = args[1];
    if (std.mem.eql(u8, what, "-link-serve") and args.len == 4) return serve(init, dir, args[2], args[3]);
    if (std.mem.eql(u8, what, "-link-fetch") and args.len == 3) return fetch(init, args[2..3]);
    if (!std.mem.eql(u8, what, "-link")) {
        std.debug.print("-link [link…] | -link-serve cubic|bbr|new_reno SIZE | -link-fetch SIZE\n", .{});
        return 1;
    }
    const io = init.io;
    var failed: usize = 0;
    var ran: usize = 0;
    std.debug.print("{s:<8} {s:<7} {s:<7} {s:>7} {s:>7} {s:>5} | {s:>7} {s:>6} | {s:>7} {s:>5} {s:>5} {s:>4} {s:>5} {s:>5} {s:>5} {s:>5} {s:>8} {s}\n", .{
        "link", "sender", "to", "s", "Mbit/s", "%", "passed", "drops", "packets", "lost", "vain", "back", "srtt", "min", "each", "most", "window", "probes/lost/holes",
    });
    // One pair only, to look at it many times.
    const pair = init.environ_map.get("LINK_PAIR");
    var pair_buf: [32]u8 = undefined;
    // In the order asked for, and as often: a link with random loss wants more than one draw.
    var all: [links.len][]const u8 = undefined;
    for (&all, &links) |*name, *l| name.* = l.name;
    for (if (args.len > 2) args[2..] else &all) |name| {
        const l = for (&links) |*l| {
            if (std.mem.eql(u8, name, l.name)) break l;
        } else {
            std.debug.print("no link '{s}'\n", .{name});
            return 1;
        };
        for ([_]Receiver{ .ours, .quicgo }) |receiver| for ([_]Sender{ .cubic, .bbr, .quicgo }) |sender| {
            if (pair) |p| if (!std.mem.eql(u8, p, try std.fmt.bufPrint(&pair_buf, "{t}:{t}", .{ sender, receiver }))) continue;
            ran += 1;
            var arena_state: std.heap.ArenaAllocator = .init(init.gpa);
            defer arena_state.deinit();
            one(io, arena_state.allocator(), dir, args[0], l, sender, receiver) catch |err| {
                std.debug.print("{s:<8} {t:<7} {t:<7} FAIL {t}\n", .{ l.name, sender, receiver, err });
                failed += 1;
            };
        };
    }
    std.debug.print("{d} transfers, {d} failed\n", .{ ran, failed });
    return @intFromBool(failed != 0 or ran == 0);
}

fn one(io: Io, arena: std.mem.Allocator, comptime dir: []const u8, self: []const u8, l: *const Link, sender: Sender, receiver: Receiver) !void {
    const cwd = Io.Dir.cwd();
    const t = dir ++ "/link";
    try cwd.deleteTree(io, t);
    try cwd.createDirPath(io, t ++ "/www");
    try cwd.createDirPath(io, t ++ "/out");
    const whole = try hq.content(arena, l.size);
    const server = switch (sender) {
        .cubic, .bbr => try arena.print("{s} -link-serve {t} {s}", .{ self, sender, l.size }),
        .quicgo => blk: {
            try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}/www/{s}", .{ t, l.size }), .data = whole });
            break :blk try arena.print("{s}/hqgo -listen {s} -any -www {s}/www -key {s} -cert {s}", .{ dir, sender_at, t, runner.key_file(dir), runner.certificate_file(dir) });
        },
    };
    const client = switch (receiver) {
        .ours => try arena.print("{s} -link-fetch {s}", .{ self, l.size }),
        .quicgo => try arena.print("{s}/hqgo -connect {s} -out {s}/out {s}", .{ dir, sender_at, t, l.size }),
    };
    const text = try arena.print("T='{s}'\nDOWN='{s}'\nUP='{s}'\nSERVER='{s}'\nCLIENT='{s}'\n{s}", .{ t, l.down, l.up, server, client, rig });
    const r = try std.process.run(arena, io, .{
        .argv = &.{ "unshare", "-Urn", "sh", "-c", text },
        .timeout = .{ .duration = .{ .raw = .fromSeconds(100), .clock = .awake } },
    });
    const said = std.mem.trim(u8, r.stdout, " \n");
    var words = std.mem.tokenizeScalar(u8, said[if (std.mem.findLast(u8, said, "rc ")) |at| at else said.len..], ' ');
    _ = words.next();
    const rc = std.fmt.parseInt(u8, words.next() orelse "", 10) catch {
        std.debug.print("     {any}: {s}{s}\n", .{ r.term, tail(r.stdout), tail(r.stderr) });
        return error.NoLink;
    };
    _ = words.next();
    const ns = try std.fmt.parseInt(u64, words.next() orelse "", 10);
    if (rc != 0) {
        const client_said = cwd.readFileAlloc(io, t ++ "/client.out", arena, .limited(1 << 20)) catch "";
        const server_said = cwd.readFileAlloc(io, t ++ "/server.out", arena, .limited(1 << 20)) catch "";
        std.debug.print("     the client ended with {d}: {s}\n     the server: {s}\n", .{ rc, tail(client_said), tail(server_said) });
        return error.ClientFailed;
    }
    if (receiver == .quicgo) {
        const got = cwd.readFileAlloc(io, try arena.print("{s}/out/{s}", .{ t, l.size }), arena, .limited(1 << 28)) catch return error.FileMissing;
        if (!std.mem.eql(u8, got, whole)) return error.FileDiffers;
    }
    const seconds = @as(f64, @floatFromInt(ns)) / 1e9;
    const mbit = @as(f64, @floatFromInt(whole.len)) * 8 / 1e6 / seconds;
    // "Sent 5234567 bytes 4321 pkt (dropped 12, overlimits 0 requeues 0)"
    const queue = try cwd.readFileAlloc(io, t ++ "/qdisc.out", arena, .limited(1 << 16));
    const passed = number(queue, " bytes ") orelse 0;
    const dropped = number(queue, "(dropped ") orelse 0;
    std.debug.print("{s:<8} {t:<7} {t:<7} {d:>7.2} {d:>7.2} {d:>5.0} | {d:>7} {d:>6} |", .{ l.name, sender, receiver, seconds, mbit, 100 * mbit / l.rate, passed, dropped });
    if (sender != .quicgo) {
        const own = try cwd.readFileAlloc(io, t ++ "/server.out", arena, .limited(1 << 20));
        const line = if (std.mem.find(u8, own, "sender ")) |at| own[at..] else return error.SenderSilent;
        std.debug.print(" {d:>7} {d:>5} {d:>5} {d:>4} {d:>5} {d:>5} {d:>5} {d:>5} {d:>8} {d:>3}/{d}/{d}", .{
            number(line, "packets ") orelse 0, number(line, "lost ") orelse 0,        number(line, "vain ") orelse 0,
            number(line, "back ") orelse 0,    number(line, "srtt_ms ") orelse 0,     number(line, "min_ms ") orelse 0,
            number(line, "each ") orelse 0,    number(line, "most ") orelse 0,        number(line, "window ") orelse 0,
            number(line, "probes ") orelse 0,  number(line, "probes_lost ") orelse 0, number(line, "holes ") orelse 0,
        });
    }
    std.debug.print("\n", .{});
}

/// The number that follows `after` in `text`.
fn number(text: []const u8, after: []const u8) ?u64 {
    const at = (std.mem.find(u8, text, after) orelse return null) + after.len;
    var end = at;
    while (end < text.len and std.ascii.isDigit(text[end])) end += 1;
    return std.fmt.parseInt(u64, text[at..end], 10) catch null;
}

fn tail(b: []const u8) []const u8 {
    return b[b.len -| 1500..];
}

/// On the worker's thread, once for the one connection.
fn closed(c: *const Connection) void {
    const i = c.info();
    const rtt: quic.connection.Info.Rtt = i.rtt orelse .{ .latest = 0, .min = 0, .smoothed = 0, .variance = 0 };
    std.debug.print("sender packets {d} lost {d} vain {d} back {d} srtt_ms {d} min_ms {d} window {d} each {d} most {d} probes {d} probes_lost {d} holes {d}\n", .{
        c.stats.packets_sent,              c.stats.packets_lost,         c.stats.packets_lost_spurious, c.stats.reductions_undone,
        rtt.smoothed / std.time.ns_per_ms, rtt.min / std.time.ns_per_ms, i.congestion_window,           c.stats.octets_sent / @max(1, c.stats.datagrams_sent),
        i.max_datagram,                    c.stats.mtu_probes,           c.stats.mtu_probes_lost,       c.stats.mtu_black_holes,
    });
}

/// Our server with the one file, until its input ends.
fn serve(init: std.process.Init, comptime dir: []const u8, algorithm_name: []const u8, size: []const u8) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const algorithm = std.meta.stringToEnum(@FieldType(quic.connection.Config, "algorithm"), algorithm_name) orelse return error.UnknownAlgorithm;
    var certificate: runner.Certificate = undefined;
    try certificate.load(arena, io, runner.certificate_file(dir), runner.key_file(dir));
    const files = [_]hq.File{.{ .name = size, .bytes = try hq.content(arena, size) }};
    const config: quic.connection.Config = .{ .algorithm = algorithm };
    var shared: hq.Shared = undefined;
    try shared.init(init.gpa, io);
    defer shared.deinit();
    var tally: hq.Tally = .{};
    var apps: [1]hq.Server = undefined;
    try apps[0].init(init.gpa, io, .{ .files = &files, .tally = &tally, .shared = &shared, .certificate = &certificate.key, .config = &config, .closed = closed });
    var g: quicio.Group(hq.Server) = undefined;
    try g.init(init.gpa, io, &apps, .{
        .address = try Io.net.IpAddress.parseLiteral(sender_at),
        .endpoint = .{ .connection = &config, .server = true, .max_connections = 8, .unix_at_zero = 0 },
    });
    defer g.deinit();
    try g.start();
    var buf: [64]u8 = undefined;
    var in = Io.File.stdin().readerStreaming(io, &buf);
    _ = in.interface.discardRemaining() catch 0;
    g.stop(.{ .grace_ns = std.time.ns_per_s });
    try g.wait();
    return 0;
}

/// Our client: the one file from the sender, compared.
fn fetch(init: std.process.Init, names: []const []const u8) !u8 {
    const io = init.io;
    const config: quic.connection.Config = .{};
    const tls: tlsclient.quic.Options = .{
        .host = .{ .explicit = "localhost" },
        // Made a moment ago for this run.
        .ca = .no_verification,
        .alpn_protocols = &.{hq.alpn},
        .transport_parameters = "",
        .realtime_now = undefined,
        .entropy = undefined,
    };
    var apps = [_]hq.ClientApp{.{ .gpa = init.gpa }};
    var g: hq.Client = undefined;
    try g.init(init.gpa, io, &apps, .{ .address = .{ .ip4 = .unspecified(0) }, .endpoint = .{ .connection = &config, .server = false, .max_connections = 4, .unix_at_zero = 0 } });
    defer g.deinit();
    try g.start();
    var got = [_]std.ArrayList(u8){.empty};
    defer got[0].deinit(init.gpa);
    var f: hq.Fetch = .{ .remote = try Io.net.IpAddress.parseLiteral(sender_at), .tls = &tls, .config = &config, .names = names, .got = &got };
    if (!g.post(0, &f.task)) return error.Unexpected;
    while (f.state.load(.acquire) == .waiting) try io.sleep(.fromMilliseconds(1), .awake);
    if (f.state.load(.acquire) != .fetched) {
        std.debug.print("closed: {?any}\n", .{f.closed});
        return 1;
    }
    f.leave.store(true, .release);
    f.link.wake();
    // Long enough to say that it is over.
    for (0..20) |_| {
        if (f.state.load(.acquire) != .fetched) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    const whole = try hq.content(init.arena.allocator(), names[0]);
    if (!std.mem.eql(u8, got[0].items, whole)) {
        std.debug.print("{d} octets of {d}, equal up to {?d}\n", .{ got[0].items.len, whole.len, std.mem.findDiff(u8, got[0].items, whole) });
        return 1;
    }
    // Not through `deinit`, which stays for the time a closed connection is kept (three timeouts of a probe, 0.2 to
    // 1.3 s on these links): quic-go's client does not stay for it either, and the time of this program is what is compared.
    std.process.exit(0);
}
