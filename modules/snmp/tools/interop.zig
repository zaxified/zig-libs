// SPDX-License-Identifier: MIT

//! LIVE oracle for `snmp` SNMPv3 notifications against net-snmp (black box, in
//! a container; see `netsnmp/Containerfile`).
//!
//! ## What it checks
//!   - **net-snmp to us.** `snmptrap -v3` and `snmpinform -v3` of noAuthNoPriv,
//!     every auth protocol, and every auth x privacy pair, into `V3Receiver`
//!     over loopback UDP: the notification arrives with the values sent, and an
//!     inform command exits 0 (it accepted our Report and Response).
//!   - **Us to net-snmp.** `V3Client.trap` and `V3Client.inform` of the same
//!     combinations into `snmptrapd`, whose log must show each one.
//!
//! ## Usage
//!
//!     podman build -t localhost/zig-libs-netsnmp modules/snmp/tools/netsnmp
//!     zig build interop-snmp                # both directions
//!     zig build interop-snmp -- --capture   # also print datagrams (hex) for goldens
//!
//! Needs `podman` (rootless, `--network=host`). Peer version is printed.

const std = @import("std");
const snmp = @import("snmp");

const image = "localhost/zig-libs-netsnmp";
const net = std.Io.net;

const sender_id = [_]u8{ 0x80, 0x00, 0x1f, 0x88, 0x04, 'z', 'l', '-', 's', 'n', 'd' };
const own_id = [_]u8{ 0x80, 0x00, 0x1f, 0x88, 0x04, 'z', 'l', '-', 'r', 'c', 'v' };
const auth_pass = "authpassphrase";
const priv_pass = "privpassphrase";
const trap_oid = "1.3.6.1.6.3.1.1.5.3";
const sys_name_oid = "1.3.6.1.2.1.1.5.0";

const Auth = struct { p: snmp.AuthProtocol, flag: []const u8 };
const Priv = struct { p: snmp.PrivProtocol, flag: []const u8 };
const auths = [_]Auth{
    .{ .p = .hmac_md5, .flag = "MD5" },        .{ .p = .hmac_sha1, .flag = "SHA" },
    .{ .p = .hmac_sha224, .flag = "SHA-224" }, .{ .p = .hmac_sha256, .flag = "SHA-256" },
    .{ .p = .hmac_sha384, .flag = "SHA-384" }, .{ .p = .hmac_sha512, .flag = "SHA-512" },
};
const privs = [_]Priv{
    .{ .p = .des_cbc, .flag = "DES" },              .{ .p = .aes128_cfb, .flag = "AES" },
    .{ .p = .aes192_cfb, .flag = "AES192" },        .{ .p = .aes256_cfb, .flag = "AES256" },
    .{ .p = .aes192_cisco_cfb, .flag = "AES192C" }, .{ .p = .aes256_cisco_cfb, .flag = "AES256C" },
};

const Combo = struct {
    name: []const u8,
    level: snmp.SecurityLevel,
    auth: ?Auth = null,
    priv: ?Priv = null,

    fn levelFlag(c: Combo) []const u8 {
        return switch (c.level) {
            .no_auth_no_priv => "noAuthNoPriv",
            .auth_no_priv => "authNoPriv",
            .auth_priv => "authPriv",
        };
    }
};

fn buildCombos(arena: std.mem.Allocator) ![]Combo {
    var list: std.ArrayList(Combo) = .empty;
    try list.append(arena, .{ .name = "open", .level = .no_auth_no_priv });
    for (auths, 0..) |a, i| {
        try list.append(arena, .{ .name = try arena.print("a{d}", .{i}), .level = .auth_no_priv, .auth = a });
        for (privs, 0..) |p, j| {
            try list.append(arena, .{ .name = try arena.print("p{d}x{d}", .{ i, j }), .level = .auth_priv, .auth = a, .priv = p });
        }
    }
    return list.items;
}

var passed: usize = 0;
var failed: usize = 0;
var peer_unsupported: usize = 0;

fn fail(comptime fmt: []const u8, args: anytype) void {
    failed += 1;
    std.debug.print("FAIL: " ++ fmt ++ "\n", args);
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    var capture = false;
    var args = init.minimal.args.iterate();
    _ = args.skip();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true;
    }
    var name_buf: [64]u8 = undefined;
    var seed: [4]u8 = undefined;
    try io.randomSecure(&seed);
    const box = try std.mem.print(&name_buf, "zl-netsnmp-{x}", .{std.mem.readInt(u32, &seed, .big)});
    _ = try run(arena, io, &.{ "podman", "run", "-d", "--rm", "--network=host", "--name", box, image, "sleep", "280" });
    defer _ = run(arena, io, &.{ "podman", "rm", "-f", "-t", "0", box }) catch {};
    const version = try run(arena, io, &.{ "podman", "exec", box, "sh", "-c", "snmptrap --version 2>&1; dpkg-query -W snmp snmptrapd" });
    std.debug.print("peer: {s}\n", .{version.stdout});

    const combos = try buildCombos(arena);
    try fromNetSnmp(arena, io, box, combos, capture);
    try toNetSnmp(arena, io, box, combos);
    std.debug.print("interop-snmp: {d} passed, {d} failed, {d} not supported by the peer\n", .{ passed, failed, peer_unsupported });
    if (failed != 0) std.process.exit(1);
}

fn run(arena: std.mem.Allocator, io: std.Io, argv: []const []const u8) !std.process.RunResult {
    const r = try std.process.run(arena, io, .{ .argv = argv, .timeout = .{ .duration = .{ .raw = .fromSeconds(60), .clock = .awake } } });
    if (r.term != .exited or r.term.exited != 0) {
        std.debug.print("command failed: {s} {s}\n{s}\n", .{ argv[0], argv[argv.len - 1], r.stderr });
        return error.CommandFailed;
    }
    return r;
}

fn hexLine(label: []const u8, bytes: []const u8) void {
    std.debug.print("CAPTURE {s} {x}\n", .{ label, bytes });
}

fn now(io: std.Io, start: std.Io.Timestamp) u32 {
    return @intCast(@max(0, start.durationTo(std.Io.Clock.awake.now(io)).toSeconds()) + 1);
}

fn fromNetSnmp(arena: std.mem.Allocator, io: std.Io, box: []const u8, combos: []const Combo, capture: bool) !void {
    const users = try arena.alloc(snmp.ReceiverUser, combos.len);
    for (users, combos) |*u, c| try u.init(.{
        .name = c.name,
        .level = c.level,
        .auth_protocol = if (c.auth) |a| a.p else .hmac_sha1,
        .auth = .{ .password = auth_pass },
        .priv_protocol = if (c.priv) |p| p.p else .aes128_cfb,
        .priv = .{ .password = priv_pass },
    });
    const cache = try arena.alloc(snmp.EngineSlot, combos.len);
    var rx = try snmp.V3Receiver.init(.{ .users = users, .cache = cache, .engine_id = &own_id, .salt_seed = .{ .csprng = 0x1122334455667788 } });
    const local: net.IpAddress = .{ .ip4 = .loopback(0) };
    const socket = try local.bind(io, .{ .mode = .dgram });
    defer socket.close(io);
    const dest = try arena.print("udp:127.0.0.1:{d}", .{socket.address.getPort()});
    const start = std.Io.Clock.awake.now(io);

    var engine_hex: [2 + sender_id.len * 2]u8 = undefined;
    _ = try std.mem.print(&engine_hex, "0x{x}", .{sender_id});

    for (combos, 0..) |c, i| {
        for ([_]bool{ false, true }) |inform| {
            const uptime: u32 = @intCast(1000 + i * 2 + @intFromBool(inform));
            var argv: std.ArrayList([]const u8) = .empty;
            try argv.appendSlice(arena, &.{ "podman", "exec", box, if (inform) "snmpinform" else "snmptrap", "-v3", "-u", c.name, "-l", c.levelFlag(), "-r", "1", "-t", "2" });
            if (!inform) try argv.appendSlice(arena, &.{ "-e", &engine_hex });
            if (c.auth) |a| try argv.appendSlice(arena, &.{ "-a", a.flag, "-A", auth_pass });
            if (c.priv) |p| try argv.appendSlice(arena, &.{ "-x", p.flag, "-X", priv_pass });
            try argv.appendSlice(arena, &.{ dest, try arena.print("{d}", .{uptime}), trap_oid, sys_name_oid, "s", "zig-libs" });

            var child = try std.process.spawn(io, .{ .argv = argv.items, .stdin = .ignore, .stdout = .ignore, .stderr = .pipe });
            var got = false;
            var buf: [4096]u8 = undefined;
            var datagrams: usize = 0;
            while (!got and datagrams < 6) : (datagrams += 1) {
                const msg = socket.receiveTimeout(io, &buf, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } }) catch |e| switch (e) {
                    error.Timeout => break,
                    else => return e,
                };
                const want = capture and (i == 0 or (c.auth != null and c.auth.?.p == .hmac_sha1 and c.priv != null));
                if (want) hexLine(try arena.print("{s} {s} recv", .{ c.name, if (inform) "inform" else "trap" }), msg.data);
                const t = now(io, start);
                const r = rx.receive(msg.data, .{ .boots = 1, .time = t }) catch |e| {
                    std.debug.print("{s}: receive error {t}\n", .{ c.name, e });
                    continue;
                };
                const reply: ?[]const u8 = switch (r) {
                    .rejected => |x| blk: {
                        if (!(inform and x.reason == .unknown_engine_id)) std.debug.print("{s}: rejected {t}\n", .{ c.name, x.reason });
                        break :blk x.reply;
                    },
                    .notification => |n| blk: {
                        got = true;
                        if (n.sysUpTime() != uptime or n.kind != (if (inform) snmp.v3receiver.Kind.inform else .trap) or n.level != c.level)
                            fail("{s}: wrong content", .{c.name});
                        break :blk n.reply;
                    },
                };
                if (reply) |bytes| {
                    if (want) {
                        hexLine(try arena.print("{s} {s} send time={d}", .{ c.name, if (inform) "inform" else "trap", t }), bytes);
                    }
                    try socket.send(io, &msg.from, bytes);
                }
            }
            var err_buf: [2048]u8 = undefined;
            var fr = child.stderr.?.reader(io, &err_buf);
            const stderr = fr.interface.allocRemaining(arena, .limited(1 << 16)) catch "";
            const term = try child.wait(io);
            const what = if (inform) "inform" else "trap";
            if (term != .exited or term.exited != 0) {
                if (datagrams == 0 and std.mem.find(u8, stderr, "Invalid") != null or std.mem.find(u8, stderr, "nsupported") != null) {
                    peer_unsupported += 1;
                    std.debug.print("peer cannot: {s} {s} {s}: {s}\n", .{ what, c.name, if (c.priv) |p| p.flag else "-", std.mem.trim(u8, stderr, "\n") });
                } else fail("snmp{s} {s}: command failed: {s}", .{ what, c.name, stderr });
            } else if (!got) {
                fail("snmp{s} {s}: no notification", .{ what, c.name });
            } else passed += 1;
        }
    }
}

fn toNetSnmp(arena: std.mem.Allocator, io: std.Io, box: []const u8, combos: []const Combo) !void {
    var conf: std.Io.Writer.Allocating = .init(arena);
    const w = &conf.writer;
    for (combos) |c| {
        for ([_][]const u8{ "t", "i" }) |kind| {
            try w.writeAll("createUser ");
            if (kind[0] == 't') try w.print("-e 0x{x} ", .{sender_id});
            try w.print("{s}{s}", .{ kind, c.name });
            if (c.auth) |a| try w.print(" {s} \"{s}\"", .{ a.flag, auth_pass });
            if (c.priv) |p| try w.print(" {s} \"{s}\"", .{ p.flag, priv_pass });
            try w.print("\nauthUser log {s}{s} {s}\n", .{ kind, c.name, switch (c.level) {
                .no_auth_no_priv => "noauth",
                .auth_no_priv => "auth",
                .auth_priv => "priv",
            } });
        }
    }
    const probe = try (net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram });
    const port = probe.address.getPort();
    probe.close(io);
    _ = try run(arena, io, &.{ "podman", "exec", box, "sh", "-c", "printf '%s' \"$1\" > /tmp/trapd.conf", "sh", conf.written() });
    _ = try run(arena, io, &.{ "podman", "exec", "-d", box, "sh", "-c", try arena.print("exec snmptrapd -f -On -Lf /tmp/trapd.log -C -c /tmp/trapd.conf udp:127.0.0.1:{d}", .{port}) });
    try io.sleep(.fromSeconds(2), .awake);

    const start = std.Io.Clock.awake.now(io);
    const peer: net.IpAddress = .{ .ip4 = .loopback(port) };
    var sent: std.ArrayList(struct { uptime: u32, what: []const u8 }) = .empty;
    for (combos, 0..) |c, i| {
        for ([_]bool{ false, true }) |inform| {
            const uptime: u32 = @intCast(5000 + i * 2 + @intFromBool(inform));
            var udp = try snmp.UdpTransport.open(io, peer, .{ .timeout = .{ .duration = .{ .raw = .fromSeconds(3), .clock = .awake } } });
            defer udp.close();
            var client = snmp.V3Client.init(udp.transport(), .{
                .name = try arena.print("{s}{s}", .{ if (inform) "i" else "t", c.name }),
                .level = c.level,
                .auth_protocol = if (c.auth) |a| a.p else .hmac_sha1,
                .auth_password = auth_pass,
                .priv_protocol = if (c.priv) |p| p.p else .aes128_cfb,
                .priv_password = priv_pass,
            }, .{ .salt_seed = .{ .csprng = 0x8877665544332211 } });
            const what = try arena.print("{s} {s}{s}{s}", .{ if (inform) "inform" else "trap", c.levelFlag(), if (c.auth) |a| try arena.print(" {s}", .{a.flag}) else "", if (c.priv) |p| try arena.print(" {s}", .{p.flag}) else "" });
            const n: snmp.message.Notification = .{ .uptime = uptime, .trap_oid = try snmp.Oid.parse(trap_oid) };
            if (inform) {
                client.discover() catch |e| {
                    fail("our {s}: discovery {t}", .{ what, e });
                    continue;
                };
                _ = client.inform(n) catch |e| {
                    fail("our {s}: {t}", .{ what, e });
                    continue;
                };
            } else {
                try client.seedEngine(&sender_id, 1, now(io, start));
                try client.trap(n);
            }
            try sent.append(arena, .{ .uptime = uptime, .what = what });
        }
    }
    // Control: a wrong password must leave no log line.
    {
        var udp = try snmp.UdpTransport.open(io, peer, .{});
        defer udp.close();
        var client = snmp.V3Client.init(udp.transport(), .{ .name = "ta1", .level = .auth_no_priv, .auth_protocol = .hmac_sha1, .auth_password = "not the password" }, .{});
        try client.seedEngine(&sender_id, 1, now(io, start));
        try client.trap(.{ .uptime = 4999, .trap_oid = try snmp.Oid.parse(trap_oid) });
    }
    try io.sleep(.fromSeconds(1), .awake);
    const log = try run(arena, io, &.{ "podman", "exec", box, "cat", "/tmp/trapd.log" });
    if (std.mem.find(u8, log.stdout, "Timeticks: (4999)") != null) fail("snmptrapd logged a trap with a wrong password", .{}) else passed += 1;
    for (sent.items) |s| {
        // snmptrapd prints `Timeticks: (N) ...` for sysUpTime.0.
        const needle = try arena.print("Timeticks: ({d})", .{s.uptime});
        if (std.mem.find(u8, log.stdout, needle) == null) {
            fail("snmptrapd did not log our {s}", .{s.what});
        } else passed += 1;
    }
}
