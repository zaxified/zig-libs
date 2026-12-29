// SPDX-License-Identifier: MIT

//! Loopback tests: every option observed from the other end. A test skips, and
//! says why, where the kernel lacks what it observes.

const std = @import("std");
const builtin = @import("builtin");
const testing = std.testing;
const testkit = @import("testkit");
const simio = @import("simio");
const linux = std.os.linux;
const Io = std.Io;
const net = Io.net;
const IpAddress = net.IpAddress;
const root = @import("root.zig");
const Socket = root.Socket;
const ReceiveFault = @import("socket.zig").ReceiveFault;

const io = testing.io;

/// Long enough never to fire on a working loopback.
const patience: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

fn ip4(last: u8, port: u16) IpAddress {
    return .{ .ip4 = .{ .bytes = .{ 127, 0, 0, last }, .port = port } };
}

const any4: IpAddress = .{ .ip4 = .{ .bytes = @splat(0), .port = 0 } };
const any6: IpAddress = .{ .ip6 = .{ .bytes = @splat(0), .port = 0 } };
const one6: IpAddress = .{ .ip6 = .{ .bytes = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 0 } };

fn bind(addr: IpAddress, opts: root.Options) !Socket {
    return Socket.bind(io, addr, opts) catch |err| switch (err) {
        error.AddressFamilyUnsupported, error.AddressUnavailable => testkit.skip("no such loopback here: {t}", .{err}),
        else => err,
    };
}

/// Whether the sockets are a user-mode emulator's: it has no `SO_RXQ_OVFL`,
/// which every kernel this module runs on has. Asked of the raw system call,
/// not of the module, so that a module defect cannot turn a test into a skip.
fn emulated() bool {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const on: u32 = 1;
    const set = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RXQ_OVFL, std.mem.asBytes(&on), 4);
    return linux.errno(set) == .NOPROTOOPT;
}

/// Skips where the control messages or options a test observes do not reach the
/// kernel.
fn needKernel() error{SkipZigTest}!void {
    if (emulated()) return testkit.skip("a user-mode emulator lacks some socket options (the drop counter, reuseport BPF)", .{});
}

/// Whether the kernel takes `UDP_SEGMENT` / `UDP_GRO`: asked of the raw system
/// call, as `emulated` is, so that a module defect cannot turn a test into a
/// skip.
fn kernelTakes(option: u32) bool {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return false;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const value: u32 = if (option == linux.UDP.GRO) 1 else 1200;
    const set = linux.setsockopt(fd, linux.IPPROTO.UDP, option, std.mem.asBytes(&value), 4);
    return linux.errno(set) == .SUCCESS;
}

/// A receive area: `n` slots of `size` octets.
fn Area(comptime n: usize, comptime size: usize) type {
    return struct {
        datagrams: [n]root.Datagram = undefined,
        controls: [n]root.Batch.Control = undefined,
        buffer: [n * size]u8 = undefined,

        fn batch(a: *@This()) root.Batch {
            return .init(&a.datagrams, &a.controls, &a.buffer);
        }
    };
}

fn portOf(a: IpAddress) u16 {
    return switch (a) {
        inline else => |x| x.port,
    };
}

fn withPort(a: IpAddress, port: u16) IpAddress {
    var out = a;
    switch (out) {
        inline else => |*x| x.port = port,
    }
    return out;
}

test "IPv4: local address, ECN and sender read back; the reply leaves from that address" {
    var server = try bind(any4, .{});
    defer server.close(io);
    var client = try bind(ip4(1, 0), .{});
    defer client.close(io);
    var area: Area(4, 2048) = .{};
    var reply: Area(4, 2048) = .{};

    const to = ip4(2, portOf(server.address()));
    for ([_]root.Ecn{ .not_ect, .ect0, .ect1, .ce }) |ecn| {
        try client.send(io, .{ .to = &to, .data = "ping", .ecn = ecn });
        const got = try server.receive(io, area.batch(), patience);
        try testing.expectEqual(@as(usize, 1), got.len);
        const d = got[0];
        try testing.expectEqualStrings("ping", d.data);
        try testing.expectEqualDeep(client.address(), d.from);
        try testing.expectEqualDeep(ip4(2, 0), d.meta.local.?);
        try testing.expect(d.meta.ifindex != 0);
        try testing.expectEqual(ecn, d.meta.ecn.?);
        try testing.expect(!d.truncated and !d.control_truncated and !d.meta.malformed);

        // Answering with the received address makes the reply come from it;
        // without it the kernel picks 127.0.0.1.
        try server.send(io, .{ .to = &d.from, .data = "pong", .source = d.meta.local, .ecn = ecn });
        const back = try client.receive(io, reply.batch(), patience);
        try testing.expectEqualDeep(to, back[0].from);
        try testing.expectEqual(ecn, back[0].meta.ecn.?);
        try server.send(io, .{ .to = &d.from, .data = "pong" });
        const plain = try client.receive(io, reply.batch(), patience);
        try testing.expectEqualDeep(ip4(1, portOf(server.address())), plain[0].from);
    }
}

test "IPv6: local address, ECN and source address" {
    var server = try bind(any6, .{ .ip6_only = true });
    defer server.close(io);
    var client = try bind(one6, .{});
    defer client.close(io);
    var area: Area(2, 2048) = .{};

    const to = withPort(one6, portOf(server.address()));
    try client.send(io, .{ .to = &to, .data = "ping", .ecn = .ect1 });
    const d = (try server.receive(io, area.batch(), patience))[0];
    try testing.expectEqualDeep(client.address(), d.from);
    try testing.expectEqualDeep(one6, d.meta.local.?);
    try testing.expect(d.meta.ifindex != 0);
    try testing.expectEqual(root.Ecn.ect1, d.meta.ecn.?);
    try server.send(io, .{ .to = &d.from, .data = "pong", .source = d.meta.local, .ecn = .ce, .ifindex = d.meta.ifindex });
    var back_area: Area(2, 64) = .{};
    const back = (try client.receive(io, back_area.batch(), patience))[0];
    try testing.expectEqualDeep(to, back.from);
    try testing.expectEqual(root.Ecn.ce, back.meta.ecn.?);

    // A source that is not ours is refused, not silently replaced.
    var foreign = one6;
    foreign.ip6.bytes = .{ 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9 };
    try testing.expect(std.meta.isError(server.send(io, .{ .to = &d.from, .data = "x", .source = foreign })));
    try testing.expectError(error.AddressFamilyMismatch, server.send(io, .{ .to = &d.from, .data = "x", .source = ip4(1, 0) }));
}

test "dual stack: a v4 peer is v4-mapped, and source and ECN work on the v4 path" {
    var server = try bind(any6, .{ .ip6_only = false });
    defer server.close(io);
    var client = try bind(ip4(1, 0), .{});
    defer client.close(io);
    var area: Area(2, 2048) = .{};

    const to = ip4(2, portOf(server.address()));
    try client.send(io, .{ .to = &to, .data = "ping", .ecn = .ect0 });
    const d = (try server.receive(io, area.batch(), patience))[0];
    var mapped: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 };
    try testing.expectEqualSlices(u8, &mapped, &d.from.ip6.bytes);
    mapped[15] = 2;
    try testing.expectEqualSlices(u8, &mapped, &d.meta.local.?.ip6.bytes);
    try testing.expectEqual(root.Ecn.ect0, d.meta.ecn.?);

    try server.send(io, .{ .to = &d.from, .data = "pong", .source = d.meta.local, .ecn = .ect1 });
    var back_area: Area(2, 64) = .{};
    const back = (try client.receive(io, back_area.batch(), patience))[0];
    try testing.expectEqualDeep(to, back.from);
    try testing.expectEqual(root.Ecn.ect1, back.meta.ecn.?);
}

/// Receives until `want` octets have arrived; returns how many messages.
fn drainInto(s: *const Socket, area: anytype, out: []u8, want: usize, sizes: []usize) !struct { messages: usize, largest_call: usize } {
    var got: usize = 0;
    var n: usize = 0;
    var largest: usize = 0;
    while (got < want) {
        const ds = try s.receive(io, area.batch(), patience);
        largest = @max(largest, ds.len);
        for (ds) |*d| {
            try testing.expect(!d.truncated and !d.control_truncated);
            var it = d.segments();
            while (it.next()) |segment| : (n += 1) {
                @memcpy(out[got..][0..segment.len], segment);
                sizes[n] = segment.len;
                got += segment.len;
            }
        }
    }
    try testing.expectEqual(want, got);
    return .{ .messages = n, .largest_call = largest };
}

fn fill(buf: []u8) void {
    for (buf, 0..) |*b, i| b.* = @truncate(i *% 31 +% i / 251);
}

fn expectSegments(sizes: []const usize, total: usize, segment: usize) !void {
    try testing.expectEqual(try std.math.divCeil(usize, total, segment), sizes.len);
    for (sizes[0 .. sizes.len - 1]) |s| try testing.expectEqual(segment, s);
    try testing.expectEqual(total - segment * (sizes.len - 1), sizes[sizes.len - 1]);
}

/// Sends `total` octets in `segment`-sized datagrams and checks what arrives.
fn roundTrip(tx: *Socket, rx: *Socket, total: usize, segment: u16) !void {
    var data: [200_000]u8 = undefined;
    var out: [200_000]u8 = undefined;
    var sizes: [512]usize = undefined;
    fill(data[0..total]);
    const to = ip4(1, portOf(rx.address()));
    var area: Area(64, 2048) = .{};
    try tx.send(io, .{ .to = &to, .data = data[0..total], .segment_size = segment });
    const r = try drainInto(rx, &area, &out, total, &sizes);
    try expectSegments(sizes[0..r.messages], total, segment);
    try testing.expectEqualSlices(u8, data[0..total], out[0..total]);
}

const roomy: root.Options = .{ .gro = false, .recv_buffer = 4 << 20 };

test "GSO: one send arrives as equal datagrams, the last shorter" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    if (!kernelTakes(linux.UDP.SEGMENT)) return testkit.skip("this kernel has no UDP_SEGMENT", .{});
    try testing.expect(tx.gso);
    try roundTrip(&tx, &rx, 1050, 100);
    // More than 64 segments, and more than 64 KiB, take several system calls.
    try roundTrip(&tx, &rx, 2000, 10);
    try roundTrip(&tx, &rx, 100_000, 1400);
    try testing.expect(tx.gso);
}

test "batch: what is queued comes back from one receive" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    for (0..10) |i| try tx.send(io, .{ .to = &to, .data = &.{@intCast(i)} });
    var area: Area(64, 64) = .{};
    var seen: usize = 0;
    var largest: usize = 0;
    while (seen < 10) {
        const got = try rx.receive(io, area.batch(), patience);
        largest = @max(largest, got.len);
        for (got) |d| {
            try testing.expectEqualDeep(tx.address(), d.from);
            try testing.expectEqualDeep(ip4(1, 0), d.meta.local.?);
            try testing.expectEqual(@as(u8, @intCast(seen)), d.data[0]);
            seen += 1;
        }
    }
    try testing.expect(largest > 1);

    // Never more than the slots, and the rest stays queued.
    for (0..5) |_| try tx.send(io, .{ .to = &to, .data = "q" });
    var small: Area(2, 64) = .{};
    var left: usize = 5;
    while (left != 0) {
        const got = try rx.receive(io, small.batch(), patience);
        try testing.expect(got.len <= 2);
        left -= got.len;
    }
    try testing.expectError(error.Timeout, rx.receive(io, small.batch(), .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(1) } }));
    try testing.expectEqual(@as(usize, 0), (try rx.receive(io, .init(&.{}, &.{}, &.{}), .none)).len);
}

test "GRO: a batch arrives in one message that names its segment size" {
    var rx = try bind(ip4(1, 0), .{});
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    if (!kernelTakes(linux.UDP.GRO) or !kernelTakes(linux.UDP.SEGMENT))
        return testkit.skip("this kernel has no UDP_GRO / UDP_SEGMENT", .{});
    try testing.expect(rx.gro and tx.gso);
    var data: [1050]u8 = undefined;
    fill(&data);
    const to = ip4(1, portOf(rx.address()));
    try tx.send(io, .{ .to = &to, .data = &data, .segment_size = 100 });
    var area: Area(4, 65536) = .{};
    const got = try rx.receive(io, area.batch(), patience);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqual(@as(u16, 100), got[0].meta.segment_size);
    try testing.expectEqualSlices(u8, &data, got[0].data);
    var it = got[0].segments();
    var n: usize = 0;
    while (it.next()) |s| : (n += 1) try testing.expectEqual(@as(usize, if (n == 10) 50 else 100), s.len);
    try testing.expectEqual(@as(usize, 11), n);
}

test "truncation: a small slot and a small control buffer are reported" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    var area: Area(4, 8) = .{};
    // Both the first message and a drained one.
    for (0..3) |_| try tx.send(io, .{ .to = &to, .data = "0123456789" });
    var seen: usize = 0;
    while (seen < 3) {
        for (try rx.receive(io, area.batch(), patience)) |d| {
            try testing.expect(d.truncated);
            try testing.expectEqualStrings("01234567", d.data);
            seen += 1;
        }
    }
    rx.control_cap = @sizeOf(linux.cmsghdr);
    for (0..3) |_| try tx.send(io, .{ .to = &to, .data = "x", .ecn = .ce });
    seen = 0;
    while (seen < 3) {
        for (try rx.receive(io, area.batch(), patience)) |d| {
            try testing.expect(d.control_truncated);
            try testing.expect(!d.truncated);
            try testing.expectEqual(@as(?root.Ecn, null), d.meta.ecn);
            seen += 1;
        }
    }
}

test "GSO refused: the data goes one message per segment and GSO stays off" {
    for ([_]linux.E{ .IO, .INVAL }) |refusal| {
        var rx = try bind(ip4(1, 0), roomy);
        defer rx.close(io);
        var tx = try bind(ip4(1, 0), .{});
        defer tx.close(io);
        tx.gso = true;
        tx.gso_fault = refusal;
        try roundTrip(&tx, &rx, 100_000, 1000);
        try testing.expect(!tx.gso);
        try roundTrip(&tx, &rx, 1050, 100);
    }
}

test "GSO refused for the message, not the feature: GSO stays on" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    tx.gso = true;
    const to = ip4(1, portOf(rx.address()));
    // EINVAL with a segment that may be above some path's MTU, and EMSGSIZE:
    // the data goes plain and GSO is tried again next time.
    for ([_]linux.E{ .INVAL, .MSGSIZE }) |refusal| {
        tx.gso_fault = refusal;
        try roundTrip(&tx, &rx, 4200, 1400);
        try testing.expect(tx.gso);
    }
    // EINVAL from GSO and then a failing plain send: still on.
    tx.gso_fault = .INVAL;
    var data: [300]u8 = @splat(1);
    var foreign = ip4(1, 0);
    foreign.ip4.bytes = .{ 192, 0, 2, 1 };
    try testing.expect(std.meta.isError(tx.send(io, .{ .to = &to, .data = &data, .segment_size = 100, .source = foreign })));
    try testing.expect(tx.gso);
    // Errors that are no refusal of GSO are reported as they are.
    tx.gso_fault = .NETUNREACH;
    try testing.expectError(error.NetworkUnreachable, tx.send(io, .{ .to = &to, .data = &data, .segment_size = 100 }));
    try testing.expect(tx.gso);
    // The device's refusal and a segment every path carries end it.
    for ([_]struct { linux.E, u16 }{ .{ .IO, 1400 }, .{ .INVAL, 1232 } }) |case| {
        tx.gso = true;
        tx.gso_fault = case[0];
        try roundTrip(&tx, &rx, 4200, case[1]);
        try testing.expect(!tx.gso);
    }
}

test "trySend: whole datagrams that left, WouldBlock only when none did" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    var data: [100_000]u8 = undefined;
    fill(&data);
    var out: [100_000]u8 = undefined;
    var sizes: [512]usize = undefined;
    var area: Area(64, 2048) = .{};

    try testing.expectEqual(@as(usize, 4), try tx.trySend(.{ .to = &to, .data = "abcd" }));
    _ = try drainInto(&rx, &area, &out, 4, &sizes);
    tx.again_faults = 1;
    try testing.expectError(error.WouldBlock, tx.trySend(.{ .to = &to, .data = "abcd" }));
    tx.again_faults = 1;
    try testing.expectError(error.WouldBlock, tx.trySend(.{ .to = &to, .data = &data, .segment_size = 1000 }));
    tx.gso = false;
    tx.again_faults = 1;
    try testing.expectError(error.WouldBlock, tx.trySend(.{ .to = &to, .data = &data, .segment_size = 1000 }));

    // The buffer fills after the first system call: its datagrams are counted.
    tx.again_after = 1;
    tx.again_faults = 1;
    try testing.expectEqual(@as(usize, 640), try tx.trySend(.{ .to = &to, .data = data[0..1505], .segment_size = 10 }));
    _ = try drainInto(&rx, &area, &out, 640, &sizes);

    if (kernelTakes(linux.UDP.SEGMENT)) {
        tx.gso = true;
        tx.again_after = 1;
        tx.again_faults = 1;
        try testing.expectEqual(@as(usize, 64_000), try tx.trySend(.{ .to = &to, .data = &data, .segment_size = 1000 }));
        _ = try drainInto(&rx, &area, &out, 64_000, &sizes);
        // GSO refused on the second call: the rest goes plain, nothing twice.
        tx.gso_after = 1;
        tx.gso_fault = .IO;
        try roundTrip(&tx, &rx, 100_000, 1000);
        try testing.expect(!tx.gso);
        // And when the plain rest cannot go either, the first part is counted.
        tx.gso = true;
        tx.gso_after = 1;
        tx.again_after = 2;
        tx.again_faults = 1;
        try testing.expectEqual(@as(usize, 64_000), try tx.trySend(.{ .to = &to, .data = &data, .segment_size = 1000 }));
        try testing.expect(tx.gso);
        _ = try drainInto(&rx, &area, &out, 64_000, &sizes);
    }
    // `send` goes on where `trySend` stopped.
    tx.gso_fault = null;
    tx.gso = false;
    tx.again_after = 1;
    tx.again_faults = 1;
    try roundTrip(&tx, &rx, 1505, 10);
    try testing.expectEqual(@as(u8, 0), tx.again_faults);
}

test "destination port 0 is refused on every path" {
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, 0);
    try testing.expectError(error.Rejected, tx.send(io, .{ .to = &to, .data = "x" }));
    try testing.expectError(error.Rejected, tx.trySend(.{ .to = &to, .data = "x" }));
    var wrapped = Socket.wrap(tx.net, .{ .syscalls = false });
    try testing.expectError(error.Rejected, wrapped.send(io, .{ .to = &to, .data = "x" }));
    const there = ip4(1, 9);
    try testing.expectError(error.OptionUnsupported, wrapped.trySend(.{ .to = &there, .data = "x" }));
}

test "without GSO: segments still arrive one datagram each" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{ .gso = false });
    defer tx.close(io);
    try testing.expect(!tx.gso);
    // Nothing goes near the GSO path, and a full buffer is waited out here too.
    tx.gso_fault = .NETUNREACH;
    tx.again_faults = 2;
    // More than one `sendmmsg` of 64.
    try roundTrip(&tx, &rx, 1505, 10);
    try testing.expect(!tx.gso);
    try testing.expectEqual(@as(u8, 0), tx.again_faults);

    // The plain path carries ECN and the source address as well.
    const to = ip4(1, portOf(rx.address()));
    var area: Area(4, 64) = .{};
    var from_two = try bind(any4, .{ .gso = false });
    defer from_two.close(io);
    try from_two.send(io, .{ .to = &to, .data = "abcd", .segment_size = 2, .ecn = .ce, .source = ip4(2, 0) });
    var seen: usize = 0;
    while (seen < 2) {
        for (try rx.receive(io, area.batch(), patience)) |d| {
            try testing.expectEqual(root.Ecn.ce, d.meta.ecn.?);
            try testing.expectEqualDeep(ip4(2, portOf(from_two.address())), d.from);
            seen += 1;
        }
    }
}

test "every send errno has its error" {
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    tx.gso = true;
    const to = ip4(1, 9);
    for ([_]struct { linux.E, anyerror }{
        .{ .ACCES, error.AccessDenied },
        .{ .PERM, error.AccessDenied },
        .{ .AFNOSUPPORT, error.AddressFamilyUnsupported },
        .{ .ADDRNOTAVAIL, error.AddressUnavailable },
        .{ .NETDOWN, error.NetworkDown },
        .{ .NETUNREACH, error.NetworkUnreachable },
        .{ .HOSTUNREACH, error.HostUnreachable },
        .{ .HOSTDOWN, error.HostUnreachable },
        .{ .NONET, error.NetworkUnreachable },
        .{ .NODEV, error.NetworkUnreachable },
        .{ .CONNREFUSED, error.ConnectionRefused },
        .{ .NOPROTOOPT, error.ProtocolError },
        .{ .PROTO, error.ProtocolError },
        .{ .NOBUFS, error.SystemResources },
        .{ .NOMEM, error.SystemResources },
        .{ .OPNOTSUPP, error.HostUnreachable },
        .{ .BADMSG, error.Unexpected },
    }) |case| {
        tx.gso_fault = case[0];
        try testing.expectError(case[1], tx.send(io, .{ .to = &to, .data = "abcd", .segment_size = 2 }));
    }
    try testing.expect(tx.gso);
}

fn sendForever(s: *Socket, to: *const IpAddress) root.SendError!void {
    while (true) {
        s.again_faults = 1;
        try s.send(io, .{ .to = to, .data = "x" });
    }
}

test "a full send buffer is waited out, and the wait can be canceled" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    var area: Area(4, 64) = .{};
    tx.again_faults = 3;
    try tx.send(io, .{ .to = &to, .data = "late" });
    try testing.expectEqualStrings("late", (try rx.receive(io, area.batch(), patience))[0].data);
    try testing.expectEqual(@as(u8, 0), tx.again_faults);
    tx.again_faults = 1;
    try tx.send(io, .{ .to = &to, .data = "abcd", .segment_size = 2 });

    var future = io.concurrent(sendForever, .{ &tx, &to }) catch return testkit.skip("this Io runs nothing concurrently", .{});
    io.sleep(.fromMilliseconds(5), .awake) catch {};
    try testing.expectError(error.Canceled, future.cancel(io));
}

test "options: reuse port, buffer sizes, don't-fragment" {
    var first = try bind(ip4(1, 0), .{ .reuse_port = true });
    defer first.close(io);
    var second = try bind(first.address(), .{ .reuse_port = true });
    defer second.close(io);
    try testing.expectEqualDeep(first.address(), second.address());
    try testing.expectError(error.AddressInUse, Socket.bind(io, first.address(), .{}));
    var foreign = ip4(1, 0);
    foreign.ip4.bytes = .{ 192, 0, 2, 1 };
    try testing.expectError(error.AddressUnavailable, Socket.bind(io, foreign, .{}));

    var sized = try bind(ip4(1, 0), .{ .recv_buffer = 65536, .send_buffer = 65536, .dont_fragment = .off });
    defer sized.close(io);
    try testing.expectEqual(@as(u32, 131072), try sized.receiveBufferSize());
    try testing.expectEqual(@as(u32, 131072), getInt(sized, linux.SOL.SOCKET, linux.SO.SNDBUF));
    try testing.expectEqual(@as(u32, linux.IP.PMTUDISC_WANT), getInt(sized, linux.SOL.IP, linux.IP.MTU_DISCOVER));
    try testing.expectEqual(@as(u32, linux.IP.PMTUDISC_PROBE), getInt(first, linux.SOL.IP, linux.IP.MTU_DISCOVER));

    var six = try bind(any6, .{ .ip6_only = true });
    defer six.close(io);
    try testing.expectEqual(@as(u32, 1), getInt(six, linux.SOL.IPV6, linux.IPV6.V6ONLY));
    try testing.expectEqual(@as(u32, linux.IPV6.PMTUDISC_PROBE), getInt(six, linux.SOL.IPV6, linux.IPV6.MTU_DISCOVER));

    var bare = try bind(ip4(1, 0), .{ .pktinfo = false, .ecn = false, .gro = false, .drop_counter = false });
    defer bare.close(io);
    try testing.expect(!bare.gro and !bare.drop_counter);
    try testing.expect(!Socket.wrap(bare.net, .{}).drop_counter);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = bare.address();
    try tx.send(io, .{ .to = &to, .data = "x", .ecn = .ce });
    var area: Area(1, 64) = .{};
    try testing.expectEqualDeep(root.Meta{}, (try bare.receive(io, area.batch(), patience))[0].meta);
}

fn getInt(s: Socket, level: i32, name: u32) u32 {
    var v: u32 = 0;
    var len: linux.socklen_t = 4;
    _ = linux.getsockopt(s.net.handle, level, name, std.mem.asBytes(&v), &len);
    return v;
}

test "a privileged port is AccessDenied" {
    if (linux.geteuid() == 0) return testkit.skip("root may bind port 80", .{});
    var s = Socket.bind(io, ip4(1, 80), .{}) catch |err| {
        try testing.expect(err == error.AccessDenied or err == error.AddressInUse);
        return;
    };
    s.close(io);
    return testkit.skip("this system lets users bind port 80", .{});
}

test "drop counter: datagrams the kernel dropped are counted" {
    try needKernel();
    var rx = try bind(ip4(1, 0), .{ .recv_buffer = 4096, .gro = false });
    defer rx.close(io);
    try testing.expect(rx.drop_counter);
    try testing.expect(Socket.wrap(rx.net, .{}).drop_counter);
    try testing.expect(!Socket.wrap(rx.net, .{ .syscalls = false }).drop_counter);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    const data: [1000]u8 = @splat(0);
    for (0..200) |_| try tx.send(io, .{ .to = &to, .data = &data });
    var area: Area(64, 1024) = .{};
    const short: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(20) } };
    var received: usize = 0;
    while (rx.receive(io, area.batch(), short)) |got| {
        received += got.len;
    } else |err| try testing.expectEqual(error.Timeout, err);
    try testing.expect(received != 0 and received < 200);
    // The count rides on datagrams queued after the drops.
    try tx.send(io, .{ .to = &to, .data = &data });
    const after = try rx.receive(io, area.batch(), patience);
    try testing.expectEqual(@as(u32, @intCast(200 - received)), after[0].meta.drops.?);
}

// ── waiting ─────────────────────────────────────────────────────────────────

fn sendLater(tx: *Socket, to: IpAddress) void {
    io.sleep(.fromMilliseconds(40), .awake) catch return;
    tx.send(io, .{ .to = &to, .data = "0123456789", .ecn = .ce }) catch return;
}

fn expectLate(rx: *const Socket, tx: *Socket, timeout: Io.Timeout) !void {
    var area: Area(4, 64) = .{};
    const thread = try std.Thread.spawn(.{}, sendLater, .{ tx, rx.address() });
    defer thread.join();
    const got = try rx.receive(io, area.batch(), timeout);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqualStrings("0123456789", got[0].data);
    try testing.expectEqual(root.Ecn.ce, got[0].meta.ecn.?);
    try testing.expectEqualDeep(tx.address(), got[0].from);
}

fn setNonBlocking(s: *const Socket) void {
    var o: linux.O = @bitCast(@as(u32, @truncate(linux.fcntl(s.net.handle, linux.F.GETFL, 0))));
    o.NONBLOCK = true;
    _ = linux.fcntl(s.net.handle, linux.F.SETFL, @as(u32, @bitCast(o)));
}

fn receiveForever(s: *const Socket) root.ReceiveError!void {
    var area: Area(1, 64) = .{};
    _ = try s.receive(io, area.batch(), .none);
}

const brief: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(15) } };

test "receive waits for a late datagram: blocking, non-blocking and SO_RCVTIMEO descriptors" {
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    for (0..3) |kind| {
        var rx = try bind(ip4(1, 0), .{});
        defer rx.close(io);
        switch (kind) {
            0 => {},
            1 => {
                setNonBlocking(&rx);
                rx = Socket.wrap(rx.net, .{});
            },
            // std.Io.Threaded calls the EAGAIN of this one unreachable.
            else => {
                const limit: linux.timeval = .{ .sec = 0, .usec = 5000 };
                const rc = linux.setsockopt(rx.net.handle, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&limit), @sizeOf(linux.timeval));
                try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
                rx = Socket.wrap(rx.net, .{});
            },
        }
        try testing.expectEqual(kind != 0, rx.own_wait);
        try expectLate(&rx, &tx, .none);
        try expectLate(&rx, &tx, patience);
        var area: Area(1, 64) = .{};
        try testing.expectError(error.Timeout, rx.receive(io, area.batch(), brief));

        var future = io.concurrent(receiveForever, .{&rx}) catch continue;
        io.sleep(.fromMilliseconds(5), .awake) catch {};
        try testing.expectError(error.Canceled, future.cancel(io));
    }
}

fn receiveBusy(s: *Socket) !void {
    var area: Area(1, 64) = .{};
    const to = s.address();
    while (true) {
        try s.send(io, .{ .to = &to, .data = "x" });
        _ = try s.receive(io, area.batch(), patience);
    }
}

test "tryReceive: nothing queued is an empty answer, and what is queued comes back whole" {
    for ([_]IpAddress{ ip4(1, 0), one6 }) |here| {
        var rx = try bind(here, roomy);
        defer rx.close(io);
        var tx = try bind(here, .{});
        defer tx.close(io);
        var area: Area(4, 64) = .{};
        try testing.expectEqual(@as(usize, 0), (try rx.tryReceive(area.batch())).len);
        // Loopback delivers within the send, so no wait is needed here.
        for ("abcdef") |*c| try tx.send(io, .{ .to = &withPort(here, portOf(rx.address())), .data = c[0..1], .ecn = .ect0 });
        const first = try rx.tryReceive(area.batch());
        try testing.expectEqual(@as(usize, 4), first.len);
        for (first, "abcd") |*d, c| {
            try testing.expectEqualSlices(u8, &.{c}, d.data);
            try testing.expect(d.from.eql(&tx.address()));
            try testing.expectEqual(root.Ecn.ect0, d.meta.ecn);
            try testing.expect(!d.truncated and !d.control_truncated);
        }
        const second = try rx.tryReceive(area.batch());
        try testing.expectEqual(@as(usize, 2), second.len);
        for (second, "ef") |*d, c| try testing.expectEqualSlices(u8, &.{c}, d.data);
        try testing.expectEqual(@as(usize, 0), (try rx.tryReceive(area.batch())).len);
    }
}

test "tryReceive: a refusal has its name, and a socket without system calls is told apart" {
    var gone = try bind(ip4(1, 0), .{});
    const dead = gone.address();
    gone.close(io);
    var s = try bind(ip4(1, 0), .{});
    defer s.close(io);
    var peer: root.SockAddr = undefined;
    const len = peer.set(dead);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(s.net.handle, &peer.any, len)));
    var area: Area(1, 64) = .{};
    try s.send(io, .{ .to = &dead, .data = "x" });
    try testing.expectError(error.ConnectionRefused, s.tryReceive(area.batch()));
    const plain = Socket.wrap(s.net, .{ .syscalls = false });
    try testing.expectError(error.OptionUnsupported, plain.tryReceive(area.batch()));
}

test "receive is a cancelation point also when data is always queued" {
    var s = try bind(ip4(1, 0), .{});
    defer s.close(io);
    var future = io.concurrent(receiveBusy, .{&s}) catch return testkit.skip("this Io runs nothing concurrently", .{});
    io.sleep(.fromMilliseconds(5), .awake) catch {};
    try testing.expectError(error.Canceled, future.cancel(io));
}

test "a datagram that is waited for reports truncation of payload and control data" {
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    var rx = try bind(ip4(1, 0), .{});
    defer rx.close(io);
    rx.control_cap = @sizeOf(linux.cmsghdr);
    var area: Area(1, 8) = .{};
    const thread = try std.Thread.spawn(.{}, sendLater, .{ &tx, rx.address() });
    defer thread.join();
    const got = try rx.receive(io, area.batch(), .none);
    try testing.expect(got[0].truncated and got[0].control_truncated);
    try testing.expectEqualStrings("01234567", got[0].data);
}

const Raced = struct { got: usize = 0, timed_out: bool = false };

fn race(rx: *const Socket, out: *Raced) void {
    var area: Area(1, 64) = .{};
    const timeout: Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(200) } };
    if (rx.receive(io, area.batch(), timeout)) |got| {
        out.got = got.len;
    } else |err| out.timed_out = err == error.Timeout;
}

test "two receivers polling one socket: the one that loses the datagram goes on waiting" {
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    var rx = try bind(ip4(1, 0), .{});
    defer rx.close(io);
    setNonBlocking(&rx);
    rx = Socket.wrap(rx.net, .{});
    for (0..3) |_| {
        var results: [2]Raced = @splat(.{});
        const a = try std.Thread.spawn(.{}, race, .{ &rx, &results[0] });
        const b = try std.Thread.spawn(.{}, race, .{ &rx, &results[1] });
        const to = rx.address();
        io.sleep(.fromMilliseconds(30), .awake) catch {};
        try tx.send(io, .{ .to = &to, .data = "one" });
        a.join();
        b.join();
        try testing.expectEqual(@as(usize, 1), results[0].got + results[1].got);
        try testing.expect(results[0].timed_out != results[1].timed_out);
    }
}

test "a GSO send goes out in calls of up to 64 KiB" {
    var rx = try bind(ip4(1, 0), .{ .recv_buffer = 4 << 20 });
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    if (!kernelTakes(linux.UDP.GRO) or !kernelTakes(linux.UDP.SEGMENT))
        return testkit.skip("this kernel has no UDP_GRO / UDP_SEGMENT", .{});
    const to = rx.address();
    const data: [100_000]u8 = @splat(3);
    try tx.send(io, .{ .to = &to, .data = &data, .segment_size = 1400 });
    // GRO hands over each call's run whole: 46 segments, then the other 26.
    var area: Area(4, 65536) = .{};
    var runs: [4]usize = @splat(0);
    var n: usize = 0;
    var got: usize = 0;
    while (got < data.len) {
        for (try rx.receive(io, area.batch(), patience)) |d| {
            runs[n] = d.data.len;
            got += d.data.len;
            n += 1;
        }
    }
    try testing.expectEqualSlices(usize, &.{ 46 * 1400, 100_000 - 46 * 1400 }, runs[0..n]);
}

test "a message the kernel refuses with EINVAL is Rejected" {
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    // A multicast address is no source.
    const to = ip4(1, 9);
    const group: IpAddress = .{ .ip4 = .{ .bytes = .{ 224, 0, 0, 1 }, .port = 0 } };
    try testing.expectError(error.Rejected, tx.send(io, .{ .to = &to, .data = "x", .source = group }));
}

test "a batch built by hand with too few control buffers is cut, not overrun" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = rx.address();
    for (0..3) |_| try tx.send(io, .{ .to = &to, .data = "x" });
    var datagrams: [4]root.Datagram = undefined;
    var controls: [1]root.Batch.Control = undefined;
    var buffer: [64]u8 = undefined;
    const batch: root.Batch = .{ .datagrams = &datagrams, .controls = &controls, .buffer = &buffer };
    try testing.expectEqual(@as(usize, 1), (try rx.receive(io, batch, patience)).len);
    try testing.expectEqual(@as(usize, 1), (try rx.tryReceive(batch)).len);
}

test "a connected socket reports the peer's ICMP refusal by name" {
    var gone = try bind(ip4(1, 0), .{});
    const dead = gone.address();
    gone.close(io);
    var unconnected = try bind(ip4(1, 0), .{});
    defer unconnected.close(io);
    var peer: root.SockAddr = undefined;
    const len = peer.set(dead);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(unconnected.net.handle, &peer.any, len)));
    var s = Socket.wrap(unconnected.net, .{});
    try testing.expect(s.own_wait);
    var area: Area(1, 64) = .{};
    try s.send(io, .{ .to = &dead, .data = "x" });
    try testing.expectError(error.ConnectionRefused, s.receive(io, area.batch(), patience));
    try s.send(io, .{ .to = &dead, .data = "x" });
    try io.sleep(.fromMilliseconds(20), .awake);
    try testing.expectError(error.ConnectionRefused, s.send(io, .{ .to = &dead, .data = "x" }));
}

test "every receive errno of an ICMP report has its error" {
    var s = try bind(ip4(1, 0), .{});
    defer s.close(io);
    var area: Area(1, 64) = .{};
    for ([_]struct { linux.E, anyerror }{
        .{ .CONNREFUSED, error.ConnectionRefused },
        .{ .ACCES, error.AccessDenied },
        .{ .HOSTUNREACH, error.HostUnreachable },
        .{ .HOSTDOWN, error.HostUnreachable },
        // ICMP "source route failed" (`icmp_err_convert`, code 5).
        .{ .OPNOTSUPP, error.HostUnreachable },
        .{ .NETUNREACH, error.NetworkUnreachable },
        .{ .NONET, error.NetworkUnreachable },
        .{ .MSGSIZE, error.MessageOversize },
        .{ .NOPROTOOPT, error.ProtocolError },
        .{ .PROTO, error.ProtocolError },
        .{ .NETDOWN, error.NetworkDown },
        .{ .NOBUFS, error.SystemResources },
        .{ .NOMEM, error.SystemResources },
        .{ .BADMSG, error.Unexpected },
    }) |case| {
        var fault: ReceiveFault = .{ .errno = case[0] };
        s.receive_fault = &fault;
        try testing.expectError(case[1], s.tryReceive(area.batch()));
        fault.count = 1;
        s.own_wait = true;
        try testing.expectError(case[1], s.receive(io, area.batch(), patience));
    }
}

test "error queue: a failure after entries were taken returns them" {
    var gone = try bind(ip4(1, 0), .{});
    const dead = gone.address();
    gone.close(io);
    var tx = try bind(ip4(1, 0), .{ .recv_errors = true });
    defer tx.close(io);
    var out: [4]root.Queued = undefined;
    var errors: [4]root.QueuedError = undefined;
    for ([_]bool{ false, true }) |only_errors| {
        for (0..2) |_| try tx.send(io, .{ .to = &dead, .data = "x" });
        try io.sleep(.fromMilliseconds(20), .awake);
        var fault: ReceiveFault = .{ .errno = .NOMEM, .after = 1 };
        tx.receive_fault = &fault;
        // One entry, then the failure: the entry comes back.
        const first = if (only_errors) (try tx.takeErrors(&errors)).len else (try tx.takeQueued(&out)).len;
        try testing.expectEqual(@as(usize, 1), first);
        try testing.expectEqual(@as(u16, 0), fault.count);
        // Nothing taken yet: the failure is the answer, and the entry stays.
        fault.count = 1;
        if (only_errors)
            try testing.expectError(error.SystemResources, tx.takeErrors(&errors))
        else
            try testing.expectError(error.SystemResources, tx.takeQueued(&out));
        const rest = if (only_errors) (try tx.takeErrors(&errors)).len else (try tx.takeQueued(&out)).len;
        try testing.expectEqual(@as(usize, 1), rest);
        tx.receive_fault = null;
    }
}

// ── wrap ────────────────────────────────────────────────────────────────────

test "wrap: a socket bound elsewhere keeps its options and gets the features" {
    const raw = try ip4(1, 0).bind(io, .{ .mode = .dgram, .protocol = .udp });
    var rx = Socket.wrap(raw, .{});
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    try testing.expectEqual(tx.gso, rx.gso);
    try testing.expect(!rx.gro);
    var area: Area(4, 64) = .{};
    const to = rx.address();
    try tx.send(io, .{ .to = &to, .data = "hi" });
    const d = (try rx.receive(io, area.batch(), patience))[0];
    try testing.expectEqualStrings("hi", d.data);
    try testing.expectEqualDeep(root.Meta{}, d.meta);

    var coalescing = try bind(ip4(1, 0), .{});
    defer coalescing.close(io);
    try testing.expectEqual(coalescing.gro, Socket.wrap(coalescing.net, .{}).gro);

    // A handle that is no UDP socket has neither feature.
    const any: IpAddress = ip4(1, 0);
    var server = try any.listen(io, .{});
    defer server.deinit(io);
    const stream = Socket.wrap(server.socket, .{});
    try testing.expect(!stream.gso and !stream.gro);
}

test "wrap without system calls: segments, datagrams and refusals through std.Io" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    const raw = try ip4(1, 0).bind(io, .{ .mode = .dgram, .protocol = .udp });
    var tx = Socket.wrap(raw, .{ .syscalls = false });
    defer tx.close(io);
    try testing.expect(!tx.gso and !tx.gro and !tx.syscalls);
    try roundTrip(&tx, &rx, 1505, 10);
    const to = ip4(1, portOf(rx.address()));
    var area: Area(4, 64) = .{};
    try tx.send(io, .{ .to = &to, .data = "", .ecn = .ce });
    const empty = (try rx.receive(io, area.batch(), patience))[0];
    try testing.expectEqual(@as(usize, 0), empty.data.len);
    try testing.expectEqual(root.Ecn.not_ect, empty.meta.ecn.?);

    var big: [70_000]u8 = @splat(0);
    try testing.expectError(error.MessageOversize, tx.send(io, .{ .to = &to, .data = &big }));
    try testing.expectError(error.OptionUnsupported, tx.attachCidSteering(.{}));
    try testing.expectError(error.OptionUnsupported, tx.receiveBufferSize());

    // Receive takes one message per call and reports no metadata.
    var meta_rx = Socket.wrap(rx.net, .{ .syscalls = false });
    meta_rx.control_cap = @sizeOf(linux.cmsghdr);
    for (0..2) |_| try tx.send(io, .{ .to = &to, .data = "ab" });
    for (0..2) |_| {
        const got = try meta_rx.receive(io, area.batch(), patience);
        try testing.expectEqual(@as(usize, 1), got.len);
        try testing.expectEqualDeep(root.Meta{}, got[0].meta);
        try testing.expect(!got[0].control_truncated);
    }
}

const SimState = struct {
    received: usize = 0,
    octets: usize = 0,
    ok: bool = false,
};

fn simServer(sio: Io, st: *SimState) !void {
    const addr: IpAddress = .{ .ip4 = .{ .bytes = @splat(0), .port = 4433 } };
    const s = Socket.wrap(try addr.bind(sio, .{ .mode = .dgram, .protocol = .udp }), .{ .syscalls = false });
    defer s.close(sio);
    var area: Area(4, 64) = .{};
    while (st.received < 3) {
        const got = try s.receive(sio, area.batch(), .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } });
        for (got) |d| {
            st.received += 1;
            st.octets += d.data.len;
        }
    }
    st.ok = true;
}

fn simClient(sio: Io, st: *SimState) !void {
    _ = st;
    const addr: IpAddress = .{ .ip4 = .{ .bytes = @splat(0), .port = 0 } };
    var s = Socket.wrap(try addr.bind(sio, .{ .mode = .dgram, .protocol = .udp }), .{ .syscalls = false });
    defer s.close(sio);
    try sio.sleep(.fromMilliseconds(10), .awake);
    const to: IpAddress = .{ .ip4 = .{ .bytes = .{ 10, 0, 0, 1 }, .port = 4433 } };
    try s.send(sio, .{ .to = &to, .data = "abcdefgh", .segment_size = 3 });
}

test "wrap without system calls: runs on a simulated std.Io" {
    var sim: simio.Sim = undefined;
    sim.init(testing.allocator, .{ .seed = 1 });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{});
    var st: SimState = .{};
    try a.spawn(simServer, .{ a.io(), &st });
    try b.spawn(simClient, .{ b.io(), &st });
    _ = sim.run();
    for ([_]*simio.Host{ a, b }) |h| if (h.failure) |e| return e;
    try testing.expectEqual(@as(usize, 3), st.received);
    try testing.expectEqual(@as(usize, 8), st.octets);
    try testing.expect(st.ok);
}

// ── steering ────────────────────────────────────────────────────────────────

/// Which of `group` got one datagram; drains it.
fn whoGot(group: []Socket, area: *Area(4, 512)) !struct { index: usize, len: usize, segment: u16 } {
    var fds: [8]linux.pollfd = undefined;
    for (group, fds[0..group.len]) |*s, *f| f.* = .{ .fd = s.net.handle, .events = linux.POLL.IN, .revents = 0 };
    const rc = linux.poll(&fds, group.len, 5000);
    try testing.expectEqual(@as(usize, 1), rc);
    for (group, fds[0..group.len], 0..) |*s, f, i| if (f.revents != 0) {
        const got = try s.receive(io, area.batch(), patience);
        try testing.expectEqual(@as(usize, 1), got.len);
        return .{ .index = i, .len = got[0].data.len, .segment = got[0].meta.segment_size };
    };
    return error.NobodyReadable;
}

/// Sends one datagram from a new source port and says which socket got it.
fn sendFresh(group: []Socket, to: *const IpAddress, payload: []const u8) !usize {
    const from: IpAddress = switch (to.*) {
        .ip4 => ip4(1, 0),
        .ip6 => one6,
    };
    var c = try bind(from, .{});
    defer c.close(io);
    try c.send(io, .{ .to = to, .data = payload });
    var area: Area(4, 512) = .{};
    return (try whoGot(group, &area)).index;
}

fn bindGroup(group: []Socket, addr: IpAddress, opts: root.Options) !void {
    var at = addr;
    var n: usize = 0;
    errdefer for (group[0..n]) |*s| s.close(io);
    while (n < group.len) : (n += 1) {
        group[n] = try bind(at, opts);
        at = group[n].address();
    }
}

const spread = 16;

/// The socket each of `spread` short-header datagrams reaches when octet 1
/// names sockets 0, 1, 2, 3, ... and every datagram has a new source port.
fn walk(group: []Socket, to: *const IpAddress, out: *[spread]usize) !void {
    for (out, 0..) |*o, k| o.* = try sendFresh(group, to, &.{ 0x40, @as(u8, @intCast(k % 4)) ^ 0x5a, 'x' });
}

test "steering: the payload octet picks the socket whatever the source port" {
    try needKernel();
    var wanted: [spread]usize = undefined;
    for (&wanted, 0..) |*w, k| w.* = k % 4;
    for ([_]IpAddress{ ip4(1, 0), one6 }) |loop| {
        var group: [4]Socket = undefined;
        try bindGroup(&group, loop, .{ .reuse_port = true });
        defer for (&group) |*s| s.close(io);
        const to = group[0].address();
        var got: [spread]usize = undefined;

        // Control: the kernel's hash does not follow the octet.
        try walk(&group, &to, &got);
        try testing.expect(!std.mem.eql(usize, &wanted, &got));

        try group[0].attachCidSteering(.{ .offset = 1, .hash_mask = 0x80, .xor = 0x5a });
        try walk(&group, &to, &got);
        try testing.expectEqualSlices(usize, &wanted, &got);

        // Long header, a datagram too short for the octet, and an index no
        // socket has all fall to the hash: not to one fixed socket.
        for ([_][]const u8{ &.{ 0xc0, 0x5a }, &.{0x40}, &.{ 0x40, 9 ^ 0x5a } }) |payload| {
            var hit: [4]bool = @splat(false);
            for (0..64) |_| hit[try sendFresh(&group, &to, payload)] = true;
            var sockets: usize = 0;
            for (hit) |h| sockets += @intFromBool(h);
            try testing.expect(sockets > 1);
        }
    }
}

test "steering: a closed member's index goes to the last one of the group" {
    try needKernel();
    var group: [4]Socket = undefined;
    try bindGroup(&group, ip4(1, 0), .{ .reuse_port = true });
    var open: [3]Socket = .{ group[0], group[2], group[3] };
    defer for (&open) |*s| s.close(io);
    try group[0].attachCidSteering(.{});
    const to = group[0].address();
    group[1].close(io);
    // Index 1 is now the socket bound last; index 2 is unchanged.
    for (0..8) |_| {
        try testing.expectEqual(@as(usize, 2), try sendFresh(&open, &to, &.{ 0x40, 1 }));
        try testing.expectEqual(@as(usize, 1), try sendFresh(&open, &to, &.{ 0x40, 2 }));
    }
    // And no socket has index 3 any more: the hash picks.
    var hit: [3]bool = @splat(false);
    for (0..64) |_| hit[try sendFresh(&open, &to, &.{ 0x40, 3 })] = true;
    var sockets: usize = 0;
    for (hit) |h| sockets += @intFromBool(h);
    try testing.expect(sockets > 1);
}

test "steering: a GSO batch is steered once, by its first datagram" {
    try needKernel();
    var group: [4]Socket = undefined;
    try bindGroup(&group, ip4(1, 0), .{ .reuse_port = true });
    defer for (&group) |*s| s.close(io);
    try group[2].attachCidSteering(.{});
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    if (!kernelTakes(linux.UDP.GRO) or !kernelTakes(linux.UDP.SEGMENT))
        return testkit.skip("this kernel has no UDP_GRO / UDP_SEGMENT", .{});
    try testing.expect(tx.gso and group[0].gro);
    var data: [200]u8 = @splat(0);
    data[0..2].* = .{ 0x40, 1 };
    data[100..102].* = .{ 0x40, 2 };
    const to = group[0].address();
    try tx.send(io, .{ .to = &to, .data = &data, .segment_size = 100 });
    var area: Area(4, 512) = .{};
    const got = try whoGot(&group, &area);
    try testing.expectEqual(@as(usize, 1), got.index);
    try testing.expectEqual(@as(usize, 200), got.len);
    try testing.expectEqual(@as(u16, 100), got.segment);
}

test "steering: a socket without reuseport has no group to attach to" {
    try needKernel();
    var s = try bind(ip4(1, 0), .{});
    defer s.close(io);
    try testing.expectError(error.OptionUnsupported, s.attachCidSteering(.{}));
    // Nor does a wrapped one reach the kernel, group or not.
    var shared = try bind(ip4(1, 0), .{ .reuse_port = true });
    defer shared.close(io);
    var wrapped = Socket.wrap(shared.net, .{ .syscalls = false });
    try testing.expectError(error.OptionUnsupported, wrapped.attachCidSteering(.{}));
    try shared.attachCidSteering(.{});
}

test "timestamps: off by default, and the kernel's receive time when asked" {
    var plain = try bind(any4, .{});
    defer plain.close(io);
    var stamped = try bind(any4, .{ .timestamps = true });
    defer stamped.close(io);
    var client = try bind(ip4(1, 0), .{});
    defer client.close(io);
    var area: Area(2, 64) = .{};

    const before = Io.Clock.real.now(io).nanoseconds;
    try client.send(io, .{ .to = &ip4(1, portOf(plain.address())), .data = "a" });
    try testing.expectEqual(null, (try plain.receive(io, area.batch(), patience))[0].meta.timestamp);
    try client.send(io, .{ .to = &ip4(1, portOf(stamped.address())), .data = "b" });
    const d = (try stamped.receive(io, area.batch(), patience))[0];
    const after = Io.Clock.real.now(io).nanoseconds;
    // A second of slack each way: the wall clock may be slewed or stepped.
    try testing.expect(d.meta.timestamp.?.nanoseconds >= before - std.time.ns_per_s);
    try testing.expect(d.meta.timestamp.?.nanoseconds <= after + std.time.ns_per_s);
    try testing.expect(!d.control_truncated);
}

test "many: each message to its own destination, segments and all" {
    var a = try bind(ip4(1, 0), roomy);
    defer a.close(io);
    var b = try bind(ip4(1, 0), roomy);
    defer b.close(io);
    for ([_]bool{ true, false }) |gso| {
        var tx = try bind(ip4(1, 0), .{ .gso = gso });
        defer tx.close(io);
        const to_a = ip4(1, portOf(a.address()));
        const to_b = ip4(1, portOf(b.address()));
        var data: [70_000]u8 = undefined;
        fill(&data);
        const messages = [_]root.Outgoing{
            .{ .to = &to_a, .data = "one" },
            .{ .to = &to_b, .data = data[0..3000], .segment_size = 1000 },
            .{ .to = &to_a, .data = data[0..70_000], .segment_size = 1000 },
            .{ .to = &to_b, .data = "four" },
        };
        const r = tx.sendMany(io, &messages);
        try testing.expectEqual(@as(usize, 4), r.count);
        try testing.expectEqual(null, r.err);
        var area: Area(64, 2048) = .{};
        var out: [100_000]u8 = undefined;
        var sizes: [128]usize = undefined;
        _ = try drainInto(&a, &area, &out, 3 + 70_000, &sizes);
        _ = try drainInto(&b, &area, &out, 3000 + 4, &sizes);
    }
}

test "many: a bad message stops there, and the rest goes in the next call" {
    var rx = try bind(ip4(1, 0), .{});
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{ .recv_errors = true });
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    const none = ip4(1, 0);
    const messages = [_]root.Outgoing{
        .{ .to = &to, .data = "a" },
        .{ .to = &none, .data = "b" },
        .{ .to = &to, .data = "c" },
    };
    var r = tx.sendMany(io, &messages);
    try testing.expectEqual(@as(usize, 1), r.count);
    try testing.expectEqual(error.Rejected, r.err.?);
    r = tx.sendMany(io, messages[2..]);
    try testing.expectEqual(@as(usize, 1), r.count);
    var area: Area(4, 64) = .{};
    var out: [16]u8 = undefined;
    var sizes: [4]usize = undefined;
    _ = try drainInto(&rx, &area, &out, 2, &sizes);

    // A family the source cannot go to, and a stamp on a socket without them.
    const six: IpAddress = .{ .ip6 = .loopback(9) };
    r = tx.trySendMany(&.{ .{ .to = &to, .data = "d" }, .{ .to = &to, .data = "e", .source = six } });
    try testing.expectEqual(@as(usize, 1), r.count);
    try testing.expectEqual(error.AddressFamilyMismatch, r.err.?);
    r = tx.trySendMany(&.{.{ .to = &to, .data = "f", .tx_timestamp = .{} }});
    try testing.expectEqual(error.Rejected, r.err.?);
    try testing.expectError(error.Rejected, tx.send(io, .{ .to = &to, .data = "f", .tx_timestamp = .{} }));

    // EAGAIN is reported by the one, waited out by the other; a report is sent past.
    tx.again_faults = 1;
    r = tx.trySendMany(messages[0..1]);
    try testing.expectEqual(error.WouldBlock, r.err.?);
    tx.again_faults = 1;
    try testing.expectEqual(null, tx.sendMany(io, messages[0..1]).err);
    tx.report_faults = 7;
    try testing.expectEqual(null, tx.sendMany(io, messages[0..1]).err);
    tx.report_faults = 8;
    try testing.expectEqual(error.ConnectionRefused, tx.sendMany(io, messages[0..1]).err.?);

    // More than one call of `batch_max`.
    var many: [root.batch_max + 6]root.Outgoing = @splat(.{ .to = &to, .data = "g" });
    r = tx.trySendMany(&many);
    try testing.expectEqual(@as(usize, root.batch_max), r.count);
    try testing.expectEqual(null, r.err);
    try testing.expectEqual(many.len, tx.sendMany(io, &many).count);
    try testing.expectEqual(@as(usize, 0), tx.sendMany(io, &.{}).count);

    var wrapped = Socket.wrap(tx.net, .{ .syscalls = false });
    try testing.expectEqual(@as(usize, 1), wrapped.sendMany(io, messages[0..1]).count);
    try testing.expectEqual(error.OptionUnsupported, wrapped.trySendMany(messages[0..1]).err.?);
}

test "transmit timestamps: only of marked messages, with the id asked" {
    var rx = try bind(ip4(1, 0), .{});
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{ .tx_timestamps = true, .recv_errors = true });
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    var out: [8]root.Queued = undefined;
    var area: Area(4, 64) = .{};

    const before = Io.Clock.real.now(io).nanoseconds;
    try tx.send(io, .{ .to = &to, .data = "unmarked" });
    try testing.expectEqual(@as(usize, 0), (try tx.takeQueued(&out)).len);
    try tx.send(io, .{ .to = &to, .data = "first", .tx_timestamp = .{} });
    try tx.send(io, .{ .to = &to, .data = "second", .tx_timestamp = .{} });
    var got = try tx.takeQueued(&out);
    try testing.expectEqual(@as(usize, 2), got.len);
    const after = Io.Clock.real.now(io).nanoseconds;
    for (got) |q| {
        try testing.expectEqual(.software, q.sent.source);
        try testing.expect(q.sent.time.nanoseconds >= before - std.time.ns_per_s);
        try testing.expect(q.sent.time.nanoseconds <= after + std.time.ns_per_s);
    }
    // The kernel's own count goes up by one for each stamped message.
    try testing.expectEqual(got[0].sent.id +% 1, got[1].sent.id);

    tx.send(io, .{ .to = &to, .data = "named", .tx_timestamp = .{ .id = 4_000_000_000 } }) catch |err| switch (err) {
        error.Rejected => return testkit.skip("no SCM_TS_OPT_ID (Linux 6.13)", .{}),
        else => return err,
    };
    got = try tx.takeQueued(&out);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqual(@as(u32, 4_000_000_000), got[0].sent.id);

    // A GSO message: the kernel may make one entry of it, or one a segment.
    var data: [3000]u8 = @splat(1);
    try tx.send(io, .{ .to = &to, .data = &data, .segment_size = 1000, .tx_timestamp = .{ .id = 7 } });
    got = try tx.takeQueued(&out);
    try testing.expect(got.len >= 1);
    for (got) |q| try testing.expectEqual(@as(u32, 7), q.sent.id);

    // A stamp wakes `receive` with nothing, at once; taken, it waits again.
    try tx.send(io, .{ .to = &to, .data = "wake", .tx_timestamp = .{ .id = 8 } });
    try testing.expectEqual(@as(usize, 0), (try tx.receive(io, area.batch(), patience)).len);
    // `takeErrors` discards stamps and reports none.
    var errors: [4]root.QueuedError = undefined;
    try testing.expectEqual(@as(usize, 0), (try tx.takeErrors(&errors)).len);
    try testing.expectError(error.Timeout, tx.receive(io, area.batch(), .{ .duration = .{ .raw = .fromMilliseconds(30), .clock = .awake } }));

    // An error and a stamp in one queue stay what they are.
    const closed = try closedPort(ip4(1, 0));
    try tx.send(io, .{ .to = &closed, .data = "x", .tx_timestamp = .{ .id = 9 } });
    got = try tx.takeQueued(&out);
    var stamps: usize = 0;
    var reports: usize = 0;
    for (got) |q| switch (q) {
        .sent => stamps += 1,
        .report => |e| {
            reports += 1;
            try testing.expectEqual(linux.E.CONNREFUSED, e.errno);
        },
    };
    try testing.expectEqual(@as(usize, 1), stamps);
    try testing.expectEqual(@as(usize, 1), reports);

    const again = Socket.wrap(tx.net, .{});
    try testing.expect(again.stamps and again.own_wait);
}

test "transmit timestamps: a message sent in pieces is stamped once a piece, the id repeated" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var plain = try bind(ip4(1, 0), .{ .tx_timestamps = true, .recv_errors = true, .gso = false });
    defer plain.close(io);
    const to = ip4(1, portOf(rx.address()));
    var out: [8]root.Queued = undefined;
    const data: [3000]u8 = @splat(1);

    // Segment by segment: three datagrams, three stamps.
    plain.send(io, .{ .to = &to, .data = &data, .segment_size = 1000, .tx_timestamp = .{ .id = 7 } }) catch |err| switch (err) {
        error.Rejected => return testkit.skip("no SCM_TS_OPT_ID (Linux 6.13)", .{}),
        else => return err,
    };
    var got = try plain.takeQueued(&out);
    try testing.expectEqual(@as(usize, 3), got.len);
    for (got) |q| try testing.expectEqual(@as(u32, 7), q.sent.id);

    // The kernel's own count moves by one a piece.
    try plain.send(io, .{ .to = &to, .data = &data, .segment_size = 1000, .tx_timestamp = .{} });
    got = try plain.takeQueued(&out);
    try testing.expectEqual(@as(usize, 3), got.len);
    try testing.expectEqual(got[0].sent.id +% 1, got[1].sent.id);
    try testing.expectEqual(got[0].sent.id +% 2, got[2].sent.id);

    // More segments than one GSO call takes: at least one stamp a call.
    var gso = try bind(ip4(1, 0), .{ .tx_timestamps = true, .recv_errors = true });
    defer gso.close(io);
    const many: [2000]u8 = @splat(2); // 200 segments of 10
    try gso.send(io, .{ .to = &to, .data = &many, .segment_size = 10, .tx_timestamp = .{ .id = 9 } });
    got = try gso.takeQueued(&out);
    try testing.expect(got.len >= 2);
    for (got) |q| try testing.expectEqual(@as(u32, 9), q.sent.id);
}

/// A port of `ip` nothing is bound to (bound once, then closed).
fn closedPort(ip: IpAddress) !IpAddress {
    var s = try bind(ip, .{});
    defer s.close(io);
    return s.address();
}

test "errors: a closed port is queued with its destination, offender and ICMP code" {
    var s = try bind(any4, .{ .recv_errors = true });
    defer s.close(io);
    const to = try closedPort(ip4(1, 0));
    var area: Area(2, 64) = .{};
    var out: [4]root.QueuedError = undefined;
    try testing.expectEqual(@as(usize, 0), (try s.takeErrors(&out)).len);

    try s.send(io, .{ .to = &to, .data = "x" });
    // The report wakes the receive, which has no datagram to give.
    try testing.expectEqual(@as(usize, 0), (try s.receive(io, area.batch(), patience)).len);
    try testing.expectEqual(@as(usize, 0), (try s.tryReceive(area.batch())).len);
    const got = try s.takeErrors(&out);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqual(linux.E.CONNREFUSED, got[0].errno);
    try testing.expectEqual(root.ErrorOrigin.icmp, got[0].origin);
    try testing.expectEqual(@as(u8, 3), got[0].icmp_type);
    try testing.expectEqual(@as(u8, 3), got[0].icmp_code);
    try testing.expectEqual(null, got[0].mtu);
    try testing.expectEqualDeep(to, got[0].destination.?);
    try testing.expectEqualDeep(ip4(1, 0), got[0].offender.?);
    try testing.expectEqual(@as(usize, 0), (try s.takeErrors(&out)).len);
    // Nothing is left to wake a receive.
    try testing.expectError(error.Timeout, s.receive(io, area.batch(), .{ .duration = .{ .clock = .awake, .raw = .fromMilliseconds(30) } }));
}

test "errors: IPv6, and the v4 half of a dual stack" {
    const six = withPort(one6, portOf(try closedPort(one6)));
    var s = try bind(any6, .{ .recv_errors = true, .ip6_only = false });
    defer s.close(io);
    var area: Area(2, 64) = .{};
    var out: [2]root.QueuedError = undefined;

    try s.send(io, .{ .to = &six, .data = "x" });
    try testing.expectEqual(@as(usize, 0), (try s.receive(io, area.batch(), patience)).len);
    var got = try s.takeErrors(&out);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqual(linux.E.CONNREFUSED, got[0].errno);
    try testing.expectEqual(root.ErrorOrigin.icmp6, got[0].origin);
    try testing.expectEqual(@as(u8, 1), got[0].icmp_type);
    try testing.expectEqual(@as(u8, 4), got[0].icmp_code);
    try testing.expectEqualDeep(six, got[0].destination.?);

    const four = try closedPort(ip4(1, 0));
    var mapped: [16]u8 = .{ 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 127, 0, 0, 1 };
    try s.send(io, .{ .to = &.{ .ip6 = .{ .bytes = mapped, .port = portOf(four) } }, .data = "x" });
    try testing.expectEqual(@as(usize, 0), (try s.receive(io, area.batch(), patience)).len);
    got = try s.takeErrors(&out);
    try testing.expectEqual(@as(usize, 1), got.len);
    try testing.expectEqual(linux.E.CONNREFUSED, got[0].errno);
    try testing.expectEqualSlices(u8, &mapped, &got[0].destination.?.ip6.bytes);
}

test "errors: an earlier datagram's report does not fail the next send or receive" {
    var peer = try bind(ip4(1, 0), .{});
    defer peer.close(io);
    var s = try bind(any4, .{ .recv_errors = true });
    defer s.close(io);
    const closed = try closedPort(ip4(1, 0));
    const to = peer.address();
    var area: Area(2, 64) = .{};
    var out: [8]root.QueuedError = undefined;

    for ([_]u16{ 0, 2 }) |segment_size| {
        s.gso = false; // the segmented case goes through `sendmmsg`
        try s.send(io, .{ .to = &closed, .data = "x" });
        try s.send(io, .{ .to = &to, .data = "ping", .segment_size = segment_size });
        const d = (try peer.receive(io, area.batch(), patience))[0];
        try testing.expectEqualStrings(if (segment_size == 0) "ping" else "pi", d.data);
        while ((try peer.tryReceive(area.batch())).len != 0) {}
        _ = try s.takeErrors(&out);
    }

    // A datagram that is waiting is received although a report is pending.
    try s.send(io, .{ .to = &closed, .data = "x" });
    try peer.send(io, .{ .to = &ip4(1, portOf(s.address())), .data = "pong" });
    try testing.expectEqualStrings("pong", (try s.receive(io, area.batch(), patience))[0].data);
    try testing.expectEqual(@as(usize, 1), (try s.takeErrors(&out)).len);
}

test "errors: every errno a report can leave is sent past, eight tries in all" {
    var rx = try bind(ip4(1, 0), .{});
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{ .recv_errors = true, .gso = false });
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    const data: [30]u8 = @splat(1);
    const messages = [_]root.Outgoing{
        .{ .to = &to, .data = &data },
        .{ .to = &to, .data = &data, .segment_size = 10 },
    };
    for (messages) |m| {
        // `icmp_err_convert`, `icmpv6_err_convert`, time exceeded, parameter problem.
        for ([_]linux.E{ .NETUNREACH, .HOSTUNREACH, .NOPROTOOPT, .CONNREFUSED, .OPNOTSUPP, .HOSTDOWN, .NONET, .PROTO, .ACCES }) |e| {
            tx.report_fault = e;
            tx.report_faults = 7;
            try tx.send(io, m);
            try testing.expectEqual(@as(u8, 0), tx.report_faults);
        }
        tx.report_fault = .CONNREFUSED;
        tx.report_faults = 8;
        try testing.expectError(error.ConnectionRefused, tx.send(io, m));
        // "Too big" may be the datagram's own, and each try queues it: one more try only.
        tx.report_fault = .MSGSIZE;
        tx.report_faults = 1;
        try tx.send(io, m);
        tx.report_faults = 3;
        try testing.expectError(error.MessageOversize, tx.send(io, m));
        try testing.expectEqual(@as(u8, 1), tx.report_faults);
        tx.report_faults = 0;
    }
}

test "errors: without the option an unconnected socket hears nothing, and wrap finds the option" {
    var s = try bind(any4, .{});
    defer s.close(io);
    const to = try closedPort(ip4(1, 0));
    var out: [2]root.QueuedError = undefined;
    try s.send(io, .{ .to = &to, .data = "x" });
    try s.send(io, .{ .to = &to, .data = "x" });
    try testing.expectEqual(@as(usize, 0), (try s.takeErrors(&out)).len);
    try testing.expect(!Socket.wrap(s.net, .{}).errors);

    var on = try bind(any4, .{ .recv_errors = true });
    defer on.close(io);
    const wrapped = Socket.wrap(on.net, .{});
    try testing.expect(wrapped.errors and wrapped.own_wait);
    const unused = Socket.wrap(on.net, .{ .syscalls = false });
    try testing.expectError(error.OptionUnsupported, unused.takeErrors(&out));
}

/// A bare socket of the kind a caller of `adopt` has made: `0` for no `bind`.
fn rawSocket(family: u32, type_: u32, bound: bool) !linux.fd_t {
    const rc = linux.socket(family, type_ | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return testkit.skip("no such socket here", .{});
    const fd: linux.fd_t = @intCast(rc);
    if (bound) {
        var name: linux.sockaddr.in = .{ .port = 0, .addr = 0 };
        if (linux.errno(linux.bind(fd, @ptrCast(&name), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.TestUnexpectedResult;
    }
    return fd;
}

test "adopt: a socket of the caller's reads as one of bind, also with what it was left with" {
    const fd = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    // What would break receiving or sending, left on by whoever made it.
    for ([_][3]u32{
        .{ linux.SOL.IP, linux.IP.RECVERR, 1 },
        .{ linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, 1 },
        .{ linux.IPPROTO.UDP, linux.UDP.SEGMENT, 3 },
    }) |o| _ = linux.setsockopt(fd, @intCast(o[0]), o[1], std.mem.asBytes(&o[2]), 4);
    var server = try Socket.adopt(fd, .{});
    defer server.close(io);
    try testing.expect(portOf(server.address()) != 0);
    try testing.expect(!server.errors);
    var client = try bind(ip4(1, 0), .{});
    defer client.close(io);

    const to = ip4(2, portOf(server.address()));
    try client.send(io, .{ .to = &to, .data = "ping", .ecn = .ect0 });
    var area: Area(4, 2048) = .{};
    const got = try server.receive(io, area.batch(), patience);
    try testing.expectEqualStrings("ping", got[0].data);
    try testing.expectEqualDeep(ip4(2, 0), got[0].meta.local.?);
    try testing.expectEqual(root.Ecn.ect0, got[0].meta.ecn.?);
    try testing.expectEqual(@as(?i96, null), if (got[0].meta.timestamp) |t| t.nanoseconds else null);
    // One datagram, not pieces of three octets.
    try server.send(io, .{ .to = &got[0].from, .data = "pong-and-more", .source = got[0].meta.local });
    var reply: Area(4, 2048) = .{};
    const back = try client.receive(io, reply.batch(), patience);
    try testing.expectEqualStrings("pong-and-more", back[0].data);
    try testing.expectEqualDeep(to, back[0].from);
}

test "adopt: what is no UDP socket to serve on is refused, and stays open" {
    try testing.expectError(error.NotUdpSocket, Socket.adopt(-1, .{}));
    const stream = try rawSocket(linux.AF.INET, linux.SOCK.STREAM, true);
    defer _ = linux.close(stream);
    try testing.expectError(error.NotUdpSocket, Socket.adopt(stream, .{}));
    const unix = try rawSocket(linux.AF.UNIX, linux.SOCK.DGRAM, false);
    defer _ = linux.close(unix);
    try testing.expectError(error.NotUdpSocket, Socket.adopt(unix, .{}));
    const unbound = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, false);
    defer _ = linux.close(unbound);
    try testing.expectError(error.NotBound, Socket.adopt(unbound, .{}));
    const connected = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    defer _ = linux.close(connected);
    var peer: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, 9), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.connect(connected, &peer, @sizeOf(linux.sockaddr.in))));
    try testing.expectError(error.Connected, Socket.adopt(connected, .{}));
    // Refused, not closed.
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(connected, linux.F.GETFD, 0)));
}

test "adopt: the caller's DSCP is on what is sent with an ECN mark, and larger buffers stay" {
    const fd = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    const tos: u32 = 0xb8;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setsockopt(fd, linux.SOL.IP, linux.IP.TOS, std.mem.asBytes(&tos), 4)));
    const large: u32 = 1 << 20;
    var before: [2]u32 = @splat(0);
    for (&before, [_]u32{ linux.SO.RCVBUF, linux.SO.SNDBUF }) |*had, name| {
        _ = linux.setsockopt(fd, linux.SOL.SOCKET, name, std.mem.asBytes(&large), 4);
        var len: linux.socklen_t = 4;
        _ = linux.getsockopt(fd, linux.SOL.SOCKET, name, std.mem.asBytes(had), &len);
    }
    var sender = try Socket.adopt(fd, .{ .recv_buffer = 4096, .send_buffer = 4096 });
    defer sender.close(io);
    for (before, [_]u32{ linux.SO.RCVBUF, linux.SO.SNDBUF }) |had, name| {
        var has: u32 = 0;
        var len: linux.socklen_t = 4;
        _ = linux.getsockopt(fd, linux.SOL.SOCKET, name, std.mem.asBytes(&has), &len);
        try testing.expectEqual(had, has);
    }

    var receiver = try bind(ip4(1, 0), .{});
    defer receiver.close(io);
    const to = ip4(1, portOf(receiver.address()));
    try sender.send(io, .{ .to = &to, .data = "marked", .ecn = .ect0 });
    var area: Area(1, 2048) = .{};
    const b = area.batch();
    _ = try receiver.receive(io, b, patience);
    // struct cmsghdr { size_t len; int level; int type; } and the octet.
    const c = &b.controls[0].bytes;
    var at: usize = 0;
    const got = while (at + 16 < c.len) {
        const len = std.mem.readInt(usize, c[at..][0..@sizeOf(usize)], .native);
        if (std.mem.readInt(i32, c[at + 8 ..][0..4], .native) == linux.SOL.IP and std.mem.readInt(i32, c[at + 12 ..][0..4], .native) == linux.IP.TOS) break c[at + 16];
        if (len == 0) return error.NoTos;
        at += std.mem.alignForward(usize, len, 8);
    } else return error.NoTos;
    try testing.expectEqual(@as(u8, 0xb8) | @backingInt(root.Ecn.ect0), got);
}

fn setInt(fd: linux.fd_t, level: i32, name: u32, value: u32) void {
    _ = linux.setsockopt(fd, level, name, std.mem.asBytes(&value), 4);
}

/// The first octet of the control message `level` / `kind` of a received datagram.
fn controlOctet(c: []const u8, level: i32, kind: i32) !u8 {
    var at: usize = 0;
    while (at + 16 < c.len) {
        const len = std.mem.readInt(usize, c[at..][0..@sizeOf(usize)], .native);
        if (std.mem.readInt(i32, c[at + 8 ..][0..4], .native) == level and
            std.mem.readInt(i32, c[at + 12 ..][0..4], .native) == kind) return c[at + 16];
        if (len == 0) break;
        at += std.mem.alignForward(usize, len, 8);
    }
    return error.NoSuchMessage;
}

test "adopt: what was left on the socket and is not asked for is off" {
    const rc = linux.socket(linux.AF.INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return testkit.skip("no IPv6 sockets here", .{});
    const fd: linux.fd_t = @intCast(rc);
    var name: linux.sockaddr.in6 = .{ .port = 0, .flowinfo = 0, .addr = one6.ip6.bytes, .scope_id = 0 };
    if (linux.errno(linux.bind(fd, @ptrCast(&name), @sizeOf(linux.sockaddr.in6))) != .SUCCESS) {
        _ = linux.close(fd);
        return testkit.skip("no IPv6 loopback here", .{});
    }
    const control = @import("control.zig");
    setInt(fd, linux.SOL.IP, linux.IP.RECVERR, 1);
    setInt(fd, linux.SOL.IPV6, linux.IPV6.RECVERR, 1);
    setInt(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPING_OLD, control.sof.software | control.sof.opt_id);
    setInt(fd, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD, 1);
    setInt(fd, linux.IPPROTO.UDP, linux.UDP.SEGMENT, 3);
    setInt(fd, linux.IPPROTO.UDP, linux.UDP.GRO, 1);
    setInt(fd, linux.SOL.IPV6, linux.IPV6.TCLASS, 0xb8);
    var s = try Socket.adopt(fd, .{ .gro = false, .gso = false });
    defer s.close(io);
    try testing.expectEqual(@as(u32, 0), getInt(s, linux.SOL.IP, linux.IP.RECVERR));
    try testing.expectEqual(@as(u32, 0), getInt(s, linux.SOL.IPV6, linux.IPV6.RECVERR));
    try testing.expectEqual(@as(u32, 0), getInt(s, linux.SOL.SOCKET, linux.SO.TIMESTAMPING_OLD));
    try testing.expectEqual(@as(u32, 0), getInt(s, linux.SOL.SOCKET, linux.SO.TIMESTAMPNS_OLD));
    try testing.expectEqual(@as(u32, 0), getInt(s, linux.IPPROTO.UDP, linux.UDP.SEGMENT));
    try testing.expectEqual(@as(u32, 0), getInt(s, linux.IPPROTO.UDP, linux.UDP.GRO));
    try testing.expect(!s.gso and !s.gro and !s.errors and !s.stamps);
    try testing.expectEqual(@as(u6, 0xb8 >> 2), s.dscp.ip6);

    // The traffic class of an IPv6 socket is on what is sent with a mark, in one call and in many.
    var rx = try bind(one6, .{ .gro = false });
    defer rx.close(io);
    const to = withPort(one6, portOf(rx.address()));
    var area: Area(4, 64) = .{};
    const b = area.batch();
    try s.send(io, .{ .to = &to, .data = "one", .ecn = .ect0 });
    _ = try rx.receive(io, b, patience);
    try testing.expectEqual(@as(u8, 0xb8 | 2), try controlOctet(&b.controls[0].bytes, linux.SOL.IPV6, linux.IPV6.TCLASS));
}

test "adopt: a buffer asked for above what the socket has is set" {
    const fd = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    setInt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, 4096);
    setInt(fd, linux.SOL.SOCKET, linux.SO.SNDBUF, 4096);
    var s = try Socket.adopt(fd, .{ .recv_buffer = 65536, .send_buffer = 65536 });
    defer s.close(io);
    try testing.expectEqual(@as(u32, 131072), getInt(s, linux.SOL.SOCKET, linux.SO.RCVBUF));
    try testing.expectEqual(@as(u32, 131072), getInt(s, linux.SOL.SOCKET, linux.SO.SNDBUF));
}

test "transmit timestamps alone: a stamp wakes a receive, of a bound and of an adopted socket" {
    for ([_]bool{ false, true }) |adopted| {
        var tx = if (adopted)
            try Socket.adopt(try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true), .{ .tx_timestamps = true })
        else
            try bind(ip4(1, 0), .{ .tx_timestamps = true });
        defer tx.close(io);
        var rx = try bind(ip4(1, 0), .{});
        defer rx.close(io);
        const to = ip4(1, portOf(rx.address()));
        try tx.send(io, .{ .to = &to, .data = "x", .tx_timestamp = .{} });
        var area: Area(1, 64) = .{};
        try testing.expectEqual(@as(usize, 0), (try tx.receive(io, area.batch(), patience)).len);
        var out: [2]root.Queued = undefined;
        try testing.expectEqual(@as(usize, 1), (try tx.takeQueued(&out)).len);
    }
}

test "adopt: with the error queue asked for, what it holds stays and reports are sent past" {
    const fd = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    setInt(fd, linux.SOL.IP, linux.IP.RECVERR, 1);
    const closed = try closedPort(ip4(1, 0));
    var name: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, portOf(closed)), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sendto(fd, "x", 1, 0, @ptrCast(&name), @sizeOf(linux.sockaddr.in))));
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = 0, .revents = 0 }};
    try testing.expectEqual(@as(usize, 1), linux.poll(&fds, 1, 5000));

    var s = try Socket.adopt(fd, .{ .recv_errors = true });
    defer s.close(io);
    try testing.expect(s.errors and s.own_wait and !s.stamps);
    var out: [2]root.QueuedError = undefined;
    try testing.expectEqual(@as(usize, 1), (try s.takeErrors(&out)).len);

    var area: Area(1, 64) = .{};
    try s.send(io, .{ .to = &closed, .data = "x" });
    try testing.expectEqual(@as(usize, 0), (try s.receive(io, area.batch(), patience)).len);
    try s.send(io, .{ .to = &closed, .data = "x" });
    try testing.expect((try s.takeErrors(&out)).len >= 1);
}

test "adopt: a socket left with a receive time limit is waited for by the module" {
    const fd = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    const limit: linux.timeval = .{ .sec = 0, .usec = 5000 };
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, std.mem.asBytes(&limit), @sizeOf(linux.timeval))));
    var s = try Socket.adopt(fd, .{});
    defer s.close(io);
    try testing.expect(s.own_wait);
    var area: Area(1, 64) = .{};
    try testing.expectError(error.Timeout, s.receive(io, area.batch(), brief));
}

test "adopt: hardware receive times are asked of the kernel" {
    const control = @import("control.zig");
    var s = try bind(ip4(1, 0), .{ .rx_hardware_timestamps = true });
    defer s.close(io);
    try testing.expectEqual(control.sof.rx_hardware | control.sof.raw_hardware, getInt(s, linux.SOL.SOCKET, linux.SO.TIMESTAMPING_OLD));
}

test "adopt: a datagram socket that is not UDP is refused" {
    // What of these can be made here: ping and UDP-Lite sockets, a raw one of protocol UDP, and a packet
    // socket whose protocol number is that of UDP. The last two need a privilege.
    const kinds = [_][3]u32{
        .{ linux.AF.INET, linux.SOCK.DGRAM, linux.IPPROTO.ICMP },
        .{ linux.AF.INET, linux.SOCK.DGRAM, 136 },
        .{ linux.AF.INET, linux.SOCK.RAW, linux.IPPROTO.UDP },
        .{ linux.AF.PACKET, linux.SOCK.DGRAM, linux.IPPROTO.UDP },
    };
    var made: usize = 0;
    for (kinds) |k| {
        const rc = linux.socket(k[0], k[1] | linux.SOCK.CLOEXEC, k[2]);
        if (linux.errno(rc) != .SUCCESS) continue;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);
        made += 1;
        try testing.expectError(error.NotUdpSocket, Socket.adopt(fd, .{}));
    }
    if (made == 0) return testkit.skip("none of the sockets can be made here", .{});
}

test "adopt: a message's own DSCP wins over the socket's, on every path" {
    const fd = try rawSocket(linux.AF.INET, linux.SOCK.DGRAM, true);
    setInt(fd, linux.SOL.IP, linux.IP.TOS, 0xb8);
    var s = try Socket.adopt(fd, .{});
    defer s.close(io);
    var rx = try bind(ip4(1, 0), .{ .gro = false });
    defer rx.close(io);
    const to = ip4(1, portOf(rx.address()));
    var area: Area(1, 64) = .{};
    const b = area.batch();
    for ([_]struct { root.Dscp, u8 }{
        .{ .{ .ip4 = 10 }, 10 << 2 | 2 },
        // It names one for the other family only: this one goes without.
        .{ .{ .ip6 = 10 }, 2 },
        .{ .{}, 0xb8 | 2 },
    }) |case| {
        try s.send(io, .{ .to = &to, .data = "one", .ecn = .ect0, .dscp = case[0] });
        _ = try rx.receive(io, b, patience);
        try testing.expectEqual(case[1], try controlOctet(&b.controls[0].bytes, linux.SOL.IP, linux.IP.TOS));
    }
    // Many in one call, and segments sent one by one.
    try testing.expectEqual(null, s.sendMany(io, &.{.{ .to = &to, .data = "many", .ecn = .ect0 }}).err);
    _ = try rx.receive(io, b, patience);
    try testing.expectEqual(@as(u8, 0xb8 | 2), try controlOctet(&b.controls[0].bytes, linux.SOL.IP, linux.IP.TOS));
    s.gso = false;
    try s.send(io, .{ .to = &to, .data = "segments", .segment_size = 4, .ecn = .ect0 });
    for (0..2) |_| {
        _ = try rx.receive(io, b, patience);
        try testing.expectEqual(@as(u8, 0xb8 | 2), try controlOctet(&b.controls[0].bytes, linux.SOL.IP, linux.IP.TOS));
    }
}

test "many: GSO refused, a split message and a later refusal are counted as they went" {
    var rx = try bind(ip4(1, 0), roomy);
    defer rx.close(io);
    var tx = try bind(ip4(1, 0), .{});
    defer tx.close(io);
    const to = ip4(1, portOf(rx.address()));
    var data: [1505]u8 = undefined;
    fill(&data);
    var out: [1505]u8 = undefined;
    var sizes: [160]usize = undefined;
    var area: Area(64, 2048) = .{};

    tx.gso = true;
    tx.gso_fault = .IO;
    var r = tx.trySendMany(&.{.{ .to = &to, .data = data[0..300], .segment_size = 100 }});
    try testing.expectEqual(null, r.err);
    try testing.expectEqual(@as(usize, 1), r.count);
    _ = try drainInto(&rx, &area, &out, 300, &sizes);
    tx.gso_fault = null;

    // The split message stops after its first system call, and goes on from there.
    tx.gso = false;
    tx.again_after = 1;
    tx.again_faults = 1;
    r = tx.trySendMany(&.{.{ .to = &to, .data = &data, .segment_size = 10 }});
    try testing.expectEqual(null, r.err);
    try testing.expectEqual(@as(usize, 1), r.count);
    _ = try drainInto(&rx, &area, &out, data.len, &sizes);
    try testing.expectEqual(@as(usize, 0), (try rx.tryReceive(area.batch())).len);

    // A later message the kernel refuses (broadcast, not allowed on the socket): only the first went.
    const everyone: IpAddress = .{ .ip4 = .{ .bytes = @splat(255), .port = 9 } };
    r = tx.trySendMany(&.{ .{ .to = &to, .data = "a" }, .{ .to = &everyone, .data = "b" }, .{ .to = &to, .data = "c" } });
    try testing.expectEqual(@as(usize, 1), r.count);
    try testing.expect(r.err != null);

    // An interrupted call is made again.
    tx.report_fault = .INTR;
    tx.report_faults = 1;
    try tx.send(io, .{ .to = &to, .data = "again" });

    // Nothing to send is nothing wrong, also without system calls.
    var wrapped = Socket.wrap(tx.net, .{ .syscalls = false });
    try testing.expectEqual(null, wrapped.trySendMany(&.{}).err);
}
