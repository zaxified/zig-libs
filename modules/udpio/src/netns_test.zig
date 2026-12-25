// SPDX-License-Identifier: MIT

//! Behaviour that depends on the interface MTU, in a network namespace of its
//! own with a loopback of MTU 1500. The test forks: a threaded process cannot
//! make a user namespace. The child only makes system calls, reports through
//! its exit code, and needs no privilege; where the namespace is not permitted
//! the test skips and says so.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const linux = std.os.linux;
const net = std.Io.net;
const IpAddress = net.IpAddress;
const root = @import("root.zig");
const Socket = root.Socket;

const io = testing.io;

const no_namespace = 77;

/// `struct ifreq`, the two members used.
const Ifreq = extern struct {
    name: [16]u8,
    value: extern union { flags: i16, mtu: i32, pad: [24]u8 },
};

/// Moves the process into its own namespaces and brings `lo` up at `mtu`.
fn isolate(mtu: i32) bool {
    if (linux.errno(linux.unshare(linux.CLONE.NEWUSER | linux.CLONE.NEWNET)) != .SUCCESS) return false;
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var request: Ifreq = .{ .name = @splat(0), .value = .{ .pad = @splat(0) } };
    request.name[0..2].* = "lo".*;
    request.value.mtu = mtu;
    if (linux.errno(linux.ioctl(fd, linux.SIOCSIFMTU, @intFromPtr(&request))) != .SUCCESS) return false;
    request.value = .{ .pad = @splat(0) };
    request.value.flags = 1; // IFF_UP
    return linux.errno(linux.ioctl(fd, linux.SIOCSIFFLAGS, @intFromPtr(&request))) == .SUCCESS;
}

/// Runs `body` in a child whose loopback has MTU 1500.
fn inNamespace(body: *const fn () anyerror!void) !void {
    const pid = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        if (!isolate(1500)) linux.exit_group(no_namespace);
        body() catch |err| {
            std.debug.print("in the namespace: {t}\n", .{err});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(pid), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        break;
    }
    if (status == no_namespace << 8) return testkit.skip("no unprivileged network namespace here", .{});
    try testing.expectEqual(@as(i32, 0), status);
}

const to4: IpAddress = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 9 } };
const to6: IpAddress = .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 9 } };
const mapped: IpAddress = .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 }, .port = 9 } };

/// `probe` mode: nothing above the MTU leaves, over either family, and a GSO
/// refusal for that reason leaves GSO on.
fn refused() anyerror!void {
    var four = try Socket.bind(io, .{ .ip4 = .loopback(0) }, .{});
    var six = try Socket.bind(io, .{ .ip6 = .loopback(0) }, .{});
    var dual = try Socket.bind(io, .{ .ip6 = .{ .bytes = @splat(0), .port = 0 } }, .{ .ip6_only = false });
    var data: [6000]u8 = @splat(1);
    for ([_]struct { *Socket, IpAddress }{ .{ &four, to4 }, .{ &six, to6 }, .{ &dual, mapped }, .{ &dual, to6 } }) |case| {
        const s, const to = case;
        const gso = s.gso;
        // Fits and does not: 1500 less the IP and UDP headers.
        try s.send(io, .{ .to = &to, .data = data[0..1400] });
        try testing.expectError(error.MessageOversize, s.send(io, .{ .to = &to, .data = data[0..4000] }));
        try testing.expectError(error.MessageOversize, s.send(io, .{ .to = &to, .data = &data, .segment_size = 2000 }));
        try testing.expectEqual(gso, s.gso);
    }
}

/// Without `probe` the same GSO send succeeds by fragmentation, plain, and GSO
/// stays on for segments that fit.
fn fragmented() anyerror!void {
    var rx = try Socket.bind(io, .{ .ip4 = .loopback(0) }, .{ .gro = false });
    var tx = try Socket.bind(io, .{ .ip4 = .loopback(0) }, .{ .dont_fragment = .off });
    const gso = tx.gso;
    const to = rx.address();
    var data: [6000]u8 = @splat(1);
    try tx.send(io, .{ .to = &to, .data = &data, .segment_size = 2000 });
    try testing.expectEqual(gso, tx.gso);
    var datagrams: [4]root.Datagram = undefined;
    var controls: [4]root.Batch.Control = undefined;
    var buffer: [4 * 4096]u8 = undefined;
    var seen: usize = 0;
    while (seen < 3) {
        for (try rx.receive(io, .init(&datagrams, &controls, &buffer), .none)) |d| {
            try testing.expectEqual(@as(usize, 2000), d.data.len);
            seen += 1;
        }
    }
}

/// A local refusal is queued with the MTU that made it.
fn queuedMtu() anyerror!void {
    var s = try Socket.bind(io, .{ .ip4 = .loopback(0) }, .{ .recv_errors = true });
    var data: [4000]u8 = @splat(1);
    try testing.expectError(error.MessageOversize, s.send(io, .{ .to = &to4, .data = &data }));
    var out: [4]root.QueuedError = undefined;
    const got = try s.takeErrors(&out);
    // Twice: the send tried again (see `Options.recv_errors`).
    try testing.expectEqual(@as(usize, 2), got.len);
    for (got) |q| {
        try testing.expectEqual(linux.E.MSGSIZE, q.errno);
        try testing.expectEqual(root.ErrorOrigin.local, q.origin);
        try testing.expectEqual(@as(?u32, 1500), q.mtu);
        // The kernel knows the port of a local refusal only on a connected
        // socket; the address it always does.
        try testing.expectEqualSlices(u8, &to4.ip4.bytes, &q.destination.?.ip4.bytes);
        try testing.expectEqual(@as(u16, 0), q.destination.?.ip4.port);
    }
}

/// What `nft` answers a datagram to each port with, and the errno the kernel
/// makes of it (`icmp_err_convert`, `icmpv6_err_convert`).
const Refusal = struct { v6: bool, port: u16, with: []const u8, errno: linux.E };
const refusals = [_]Refusal{
    .{ .v6 = false, .port = 9001, .with = "net-unreachable", .errno = .NETUNREACH },
    .{ .v6 = false, .port = 9002, .with = "host-unreachable", .errno = .HOSTUNREACH },
    .{ .v6 = false, .port = 9003, .with = "prot-unreachable", .errno = .NOPROTOOPT },
    .{ .v6 = false, .port = 9004, .with = "port-unreachable", .errno = .CONNREFUSED },
    .{ .v6 = false, .port = 9005, .with = "net-prohibited", .errno = .NETUNREACH },
    .{ .v6 = false, .port = 9006, .with = "host-prohibited", .errno = .HOSTUNREACH },
    .{ .v6 = false, .port = 9007, .with = "admin-prohibited", .errno = .HOSTUNREACH },
    .{ .v6 = true, .port = 9011, .with = "no-route", .errno = .NETUNREACH },
    .{ .v6 = true, .port = 9012, .with = "admin-prohibited", .errno = .ACCES },
    .{ .v6 = true, .port = 9013, .with = "addr-unreachable", .errno = .HOSTUNREACH },
    .{ .v6 = true, .port = 9014, .with = "port-unreachable", .errno = .CONNREFUSED },
    .{ .v6 = true, .port = 9015, .with = "policy-fail", .errno = .ACCES },
    .{ .v6 = true, .port = 9016, .with = "reject-route", .errno = .ACCES },
};

const ruleset = blk: {
    var text: []const u8 = "add table inet f; add chain inet f i { type filter hook input priority 0; };";
    for (refusals) |r| text = text ++ std.fmt.comptimePrint(" add rule inet f i meta nfproto {s} udp dport {d} reject with {s} type {s};", .{
        if (r.v6) "ipv6" else "ipv4", r.port, if (r.v6) "icmpv6" else "icmp", r.with,
    });
    break :blk text ++ "\x00";
};

const nft_paths = [_][*:0]const u8{ "/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft" };

fn nftPath() ?[*:0]const u8 {
    for (nft_paths) |p| if (linux.errno(linux.access(p, linux.X_OK)) == .SUCCESS) return p;
    return null;
}

/// Writes `text` to a file of `/proc`.
fn writeProc(path: [*:0]const u8, text: []const u8) bool {
    const rc = linux.open(path, .{ .ACCMODE = .WRONLY }, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    return linux.errno(linux.write(fd, text.ptr, text.len)) == .SUCCESS;
}

/// Loads `ruleset` with `nft`, which keeps its capabilities only as uid 0 of
/// the namespace: the ids are mapped first.
fn filter(uid: u32, gid: u32) bool {
    var buf: [32]u8 = undefined;
    if (!writeProc("/proc/self/setgroups", "deny")) return false;
    if (!writeProc("/proc/self/uid_map", std.mem.print(&buf, "0 {d} 1", .{uid}) catch return false)) return false;
    if (!writeProc("/proc/self/gid_map", std.mem.print(&buf, "0 {d} 1", .{gid}) catch return false)) return false;
    const path = nftPath() orelse return false;
    const pid = linux.fork();
    if (linux.errno(pid) != .SUCCESS) return false;
    if (pid == 0) {
        const argv = [_:null]?[*:0]const u8{ path, @ptrCast(ruleset.ptr) };
        const envp = [_:null]?[*:0]const u8{};
        _ = linux.execve(path, &argv, &envp);
        linux.exit_group(127);
    }
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(pid), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        return linux.errno(rc) == .SUCCESS and status == 0;
    }
}

/// An ICMP refusal of one peer costs neither the next send nor a receive.
fn refusedByPeers() anyerror!void {
    var four = try Socket.bind(io, .{ .ip4 = .loopback(0) }, .{ .recv_errors = true, .gro = false });
    var six = try Socket.bind(io, .{ .ip6 = .loopback(0) }, .{ .recv_errors = true, .gro = false });
    var healthy4 = try Socket.bind(io, .{ .ip4 = .loopback(0) }, .{ .gro = false });
    var healthy6 = try Socket.bind(io, .{ .ip6 = .loopback(0) }, .{ .gro = false });
    var datagrams: [1]root.Datagram = undefined;
    var controls: [1]root.Batch.Control = undefined;
    var buffer: [2048]u8 = undefined;
    const batch: root.Batch = .init(&datagrams, &controls, &buffer);
    for (refusals) |r| {
        const s = if (r.v6) &six else &four;
        var bad = if (r.v6) to6 else to4;
        bad.setPort(r.port);
        const good = if (r.v6) healthy6.address() else healthy4.address();
        errdefer std.debug.print("refusal {s}, IPv6 {}\n", .{ r.with, r.v6 });
        var out: [4]root.QueuedError = undefined;
        // The report is there when `send` returns: the loopback is synchronous.
        try s.send(io, .{ .to = &bad, .data = "x" });
        try s.send(io, .{ .to = &good, .data = "healthy" });
        const queued = try s.takeErrors(&out);
        try testing.expectEqual(@as(usize, 1), queued.len);
        try testing.expectEqual(r.errno, queued[0].errno);
        try s.send(io, .{ .to = &bad, .data = "x" });
        const got = try s.receive(io, batch, .{ .duration = .{ .raw = .fromSeconds(5), .clock = .awake } });
        try testing.expectEqual(@as(usize, 0), got.len);
        try testing.expectEqual(@as(usize, 1), (try s.takeErrors(&out)).len);
    }
}

test "errors: an ICMP refusal of one peer does not fail a send or receive to another" {
    if (nftPath() == null) return testkit.skip("no nft", .{});
    const uid = linux.getuid();
    const gid = linux.getgid();
    const pid = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(pid));
    if (pid == 0) {
        if (!isolate(1500) or !filter(uid, gid)) linux.exit_group(no_namespace);
        refusedByPeers() catch |err| {
            std.debug.print("in the namespace: {t}\n", .{err});
            linux.exit_group(1);
        };
        linux.exit_group(0);
    }
    var status: i32 = 0;
    while (true) {
        const rc = linux.waitpid(@intCast(pid), &status, 0);
        if (linux.errno(rc) == .INTR) continue;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
        break;
    }
    if (status == no_namespace << 8) return testkit.skip("no unprivileged network namespace with nftables here", .{});
    try testing.expectEqual(@as(i32, 0), status);
}

test "MTU: an oversize refusal is in the error queue with the MTU" {
    try inNamespace(queuedMtu);
}

test "MTU: the probe mode refuses what is above it, IPv4, IPv6 and v4-mapped" {
    try inNamespace(refused);
}

test "MTU: a GSO segment above it goes plain and fragmented, and GSO stays" {
    try inNamespace(fragmented);
}
