// SPDX-License-Identifier: MIT

//! The socket of one tunnel: UDP, connected to the target, so the kernel gives it only what comes from there and
//! tells it what ICMP said (RFC 9298 section 3.1). It never fragments and never waits to send. Beside it an eventfd,
//! by which another thread ends a wait.

const std = @import("std");
const linux = std.os.linux;
const netaddr = @import("netaddr");

pub const OpenError = error{
    /// The system has no way to the address, or does not speak its family.
    Unroutable,
    /// Descriptors or memory.
    SystemResources,
    Unexpected,
};

pub const Sent = enum {
    sent,
    /// Not sent, and the socket is as good as before: longer than the path takes, or no room right now.
    dropped,
    /// The socket is of no use any more: the target, or a router on the way, said so.
    failed,
};

pub const Event = enum { readable, woken, timeout };

pub const Received = union(enum) {
    payload: []u8,
    /// One came that is longer than the buffer; it is gone.
    too_long,
    /// Nothing is there now.
    none,
    /// As `Sent.failed`.
    failed,
};

/// `ip` and `port` as the system takes them, in `to`; how many octets of it count.
fn address(ip: netaddr.Ip, port: u16, to: *linux.sockaddr.in6) linux.socklen_t {
    switch (ip) {
        .v4 => |q| {
            const in: *linux.sockaddr.in = @ptrCast(to);
            in.* = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &q) };
            return @sizeOf(linux.sockaddr.in);
        },
        .v6 => |b| {
            to.* = .{ .port = std.mem.nativeToBig(u16, port), .flowinfo = 0, .addr = b, .scope_id = 0 };
            return @sizeOf(linux.sockaddr.in6);
        },
    }
}

fn descriptor(rc: usize) OpenError!linux.fd_t {
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .AFNOSUPPORT, .PROTONOSUPPORT => error.Unroutable,
        .MFILE, .NFILE, .NOBUFS, .NOMEM => error.SystemResources,
        else => error.Unexpected,
    };
}

/// True when `ip` is an address of this host: one the system lets a socket have as its own, which is how it is
/// asked. All of 127.0.0.0/8 is, and every address of every interface, the second of an interface too. Where the
/// system lets a socket have any address at all (`ip_nonlocal_bind`), every address is.
pub fn isOwn(ip: netaddr.Ip) OpenError!bool {
    const fd = try descriptor(linux.socket(if (ip == .v6) linux.AF.INET6 else linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.IPPROTO.UDP));
    defer _ = linux.close(fd);
    var as: linux.sockaddr.in6 = undefined;
    const len = address(ip, 0, &as);
    // Whatever else the system says is no proof that the address is somebody else's.
    return linux.errno(linux.bind(fd, @ptrCast(&as), len)) != .ADDRNOTAVAIL;
}

/// Milliseconds of a clock that only goes forward.
pub fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

pub const Socket = struct {
    fd: linux.fd_t,
    /// -1: none (`openShared`).
    waker: linux.fd_t,

    pub fn open(ip: netaddr.Ip, port: u16) OpenError!Socket {
        var s = try openShared(ip, port);
        errdefer s.close();
        s.waker = try descriptor(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK));
        return s;
    }

    /// One that another wait has among others: without an eventfd of its own, so not for `wait` and `wake`.
    pub fn openShared(ip: netaddr.Ip, port: u16) OpenError!Socket {
        const v6 = ip == .v6;
        const fd = try descriptor(linux.socket(if (v6) linux.AF.INET6 else linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, linux.IPPROTO.UDP));
        errdefer _ = linux.close(fd);
        // Don't Fragment is set, and a datagram over the path's MTU is refused here (section 3.1).
        const how: u32 = if (v6) linux.IPV6.PMTUDISC_DO else linux.IP.PMTUDISC_DO;
        const set = if (v6)
            linux.setsockopt(fd, linux.SOL.IPV6, linux.IPV6.MTU_DISCOVER, std.mem.asBytes(&how), @sizeOf(u32))
        else
            linux.setsockopt(fd, linux.SOL.IP, linux.IP.MTU_DISCOVER, std.mem.asBytes(&how), @sizeOf(u32));
        if (linux.errno(set) != .SUCCESS) return error.Unexpected;
        var to: linux.sockaddr.in6 = undefined;
        const len = address(ip, port, &to);
        switch (linux.errno(linux.connect(fd, @ptrCast(&to), len))) {
            .SUCCESS => {},
            .NETUNREACH, .HOSTUNREACH, .ADDRNOTAVAIL, .AFNOSUPPORT, .ACCES, .PERM, .INVAL => return error.Unroutable,
            .NOBUFS, .NOMEM, .AGAIN => return error.SystemResources,
            else => return error.Unexpected,
        }
        return .{ .fd = fd, .waker = -1 };
    }

    pub fn close(s: *const Socket) void {
        _ = linux.close(s.fd);
        if (s.waker != -1) _ = linux.close(s.waker);
    }

    /// The port the system gave this end.
    pub fn localPort(s: *const Socket) u16 {
        var storage: linux.sockaddr.storage = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.storage);
        if (linux.errno(linux.getsockname(s.fd, @ptrCast(&storage), &len)) != .SUCCESS) return 0;
        // The port is at the same place in both families.
        const in: *const linux.sockaddr.in = @ptrCast(&storage);
        return std.mem.bigToNative(u16, in.port);
    }

    /// One datagram to the target. Never waits: what the socket has no room for is dropped, as a network would.
    pub fn send(s: *const Socket, payload: []const u8) Sent {
        while (true) {
            const rc = linux.sendto(s.fd, payload.ptr, payload.len, linux.MSG.DONTWAIT | linux.MSG.NOSIGNAL, null, 0);
            return switch (linux.errno(rc)) {
                .SUCCESS => .sent,
                .INTR => continue,
                // PERM: a rule of the local firewall, which may let the next one through.
                .AGAIN, .MSGSIZE, .NOBUFS, .NOMEM, .PERM => .dropped,
                else => .failed,
            };
        }
    }

    /// Until a datagram is there, `wake` was called, or `timeout_ms` passed (null: no limit).
    pub fn wait(s: *const Socket, timeout_ms: ?u32) Event {
        var fds = [_]linux.pollfd{
            .{ .fd = s.fd, .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = s.waker, .events = linux.POLL.IN, .revents = 0 },
        };
        while (true) {
            const timeout: i32 = if (timeout_ms) |ms| @intCast(@min(ms, std.math.maxInt(i32))) else -1;
            const rc = linux.poll(&fds, fds.len, timeout);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                // Nothing a caller could do better with than end.
                else => return .woken,
            }
            if (rc == 0) return .timeout;
            if (fds[1].revents != 0) {
                var count: [8]u8 = undefined;
                _ = linux.read(s.waker, &count, count.len);
                return .woken;
            }
            // An error of the socket is read like a datagram: `receive` says which.
            return .readable;
        }
    }

    /// Ends a `wait` that is under way on another thread, or the next one.
    pub fn wake(s: *const Socket) void {
        const one: u64 = 1;
        _ = linux.write(s.waker, std.mem.asBytes(&one), 8);
    }

    /// The next datagram from the target, in `buf`. Never waits.
    pub fn receive(s: *const Socket, buf: []u8) Received {
        while (true) {
            // TRUNC: the length that came, not the length that fitted.
            const rc = linux.recvfrom(s.fd, buf.ptr, buf.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
            switch (linux.errno(rc)) {
                .SUCCESS => return if (rc > buf.len) .too_long else .{ .payload = buf[0..rc] },
                .INTR => continue,
                // A router said that a datagram sent earlier was too long for the path (the kernel now knows the
                // path's MTU and refuses the next such one in `send`): that one is lost, the socket is not.
                .MSGSIZE => continue,
                // No memory for it right now: the datagram stays, or is the system's to drop.
                .AGAIN, .NOBUFS, .NOMEM => return .none,
                else => return .failed,
            }
        }
    }
};

const testing = std.testing;

const Peer = @import("peer_test.zig").Peer;

const loopback: netaddr.Ip = .{ .v4 = .{ 127, 0, 0, 1 } };

test "a socket reaches its target and hears only it; an empty datagram is one, a longer one than the buffer is gone" {
    const target: Peer = try .init();
    defer target.deinit();
    const stranger: Peer = try .init();
    defer stranger.deinit();
    const s: Socket = try .open(loopback, target.port);
    defer s.close();
    const port = s.localPort();
    try testing.expect(port != 0);

    var buf: [16]u8 = undefined;
    var from: u16 = 0;
    try testing.expectEqual(Received.none, s.receive(&buf));
    try testing.expectEqual(Event.timeout, s.wait(10));
    try testing.expectEqual(Sent.sent, s.send("to the target"));
    try testing.expectEqualStrings("to the target", try target.receive(&buf, &from));
    try testing.expectEqual(port, from);
    try testing.expectEqual(Sent.sent, s.send(""));
    try testing.expectEqualStrings("", try target.receive(&buf, &from));

    // What another host sends to this port never arrives: the socket is connected.
    try stranger.sendTo(port, "from a stranger");
    try testing.expectEqual(Event.timeout, s.wait(30));
    try target.sendTo(port, "back");
    try testing.expectEqual(Event.readable, s.wait(1000));
    try testing.expectEqualStrings("back", s.receive(&buf).payload);
    try target.sendTo(port, "");
    try testing.expectEqual(Event.readable, s.wait(1000));
    try testing.expectEqualStrings("", s.receive(&buf).payload);
    try testing.expectEqual(Received.none, s.receive(&buf));

    // Sixteen octets fit the buffer of sixteen, seventeen do not, and the one behind is read as ever.
    try target.sendTo(port, "0123456789abcdef");
    try target.sendTo(port, "0123456789abcdefg");
    try target.sendTo(port, "next");
    try testing.expectEqual(Event.readable, s.wait(1000));
    try testing.expectEqualStrings("0123456789abcdef", s.receive(&buf).payload);
    try testing.expectEqual(Received.too_long, s.receive(&buf));
    try testing.expectEqualStrings("next", s.receive(&buf).payload);
}

test "a wait ends when it is woken, once for each wake, and a wait without a limit too" {
    const target: Peer = try .init();
    defer target.deinit();
    const s: Socket = try .open(loopback, target.port);
    defer s.close();
    s.wake();
    s.wake();
    // Two wakes before a wait are one: the wait that follows the first finds nothing.
    try testing.expectEqual(Event.woken, s.wait(1000));
    try testing.expectEqual(Event.timeout, s.wait(10));
    const Waker = struct {
        fn run(socket: *const Socket) void {
            var ts: linux.timespec = .{ .sec = 0, .nsec = 20 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
            socket.wake();
        }
    };
    const thread = try std.Thread.spawn(.{}, Waker.run, .{&s});
    defer thread.join();
    try testing.expectEqual(Event.woken, s.wait(null));
    // A datagram that is there does not hide a wake.
    try target.sendTo(s.localPort(), "x");
    s.wake();
    try testing.expectEqual(Event.woken, s.wait(1000));
    try testing.expectEqual(Event.readable, s.wait(1000));
}

test "a target that is not there: the socket says so, once the system heard of it" {
    // A port that was bound a moment ago and is closed now: the loopback answers with ICMP port unreachable.
    const gone: Peer = try .init();
    const port = gone.port;
    gone.deinit();
    const s: Socket = try .open(loopback, port);
    defer s.close();
    try testing.expectEqual(Sent.sent, s.send("anybody?"));
    try testing.expectEqual(Event.readable, s.wait(1000));
    var buf: [16]u8 = undefined;
    try testing.expectEqual(Received.failed, s.receive(&buf));
    // The report was taken with that; the next send goes out again, and brings the next report.
    try testing.expectEqual(Sent.sent, s.send("still?"));
    try testing.expectEqual(Event.readable, s.wait(1000));
    try testing.expectEqual(Sent.failed, s.send("and now?"));
}

test "a datagram over the MTU of the path is dropped, not fragmented, and the socket goes on" {
    const target: Peer = try .init();
    defer target.deinit();
    const s: Socket = try .open(loopback, target.port);
    defer s.close();
    // The loopback's MTU is 65536: with the headers of IPv4 and UDP 65508 octets are one too many.
    const big = try testing.allocator.alloc(u8, 65508);
    defer testing.allocator.free(big);
    @memset(big, 'x');
    try testing.expectEqual(Sent.dropped, s.send(big));
    try testing.expectEqual(Sent.sent, s.send(big[0..65507]));
    try testing.expectEqual(Sent.sent, s.send("small"));
    // The loopback cannot show the rest, no datagram being longer than its MTU and short enough for IPv4: on a
    // path with a smaller MTU the same holds because Don't Fragment is set.
    var how: u32 = 0;
    var how_len: linux.socklen_t = @sizeOf(u32);
    try testing.expectEqual(.SUCCESS, linux.errno(linux.getsockopt(s.fd, linux.SOL.IP, linux.IP.MTU_DISCOVER, std.mem.asBytes(&how), &how_len)));
    try testing.expectEqual(linux.IP.PMTUDISC_DO, how);
}

test "an address is this host's own when a socket may have it: the loopback's whole range, and not a stranger's" {
    try testing.expect(try isOwn(loopback));
    // No interface has this one, and the source of what goes there is 127.0.0.1: it is the host's all the same.
    try testing.expect(try isOwn(.{ .v4 = .{ 127, 0, 0, 2 } }));
    try testing.expect(try isOwn(.{ .v4 = .{ 127, 255, 255, 254 } }));
    // TEST-NET-1 and the documentation prefix of IPv6 are nobody's.
    try testing.expect(!try isOwn(.{ .v4 = .{ 192, 0, 2, 1 } }));
    try testing.expect(!try isOwn(.{ .v4 = .{ 8, 8, 8, 8 } }));
    const one: netaddr.Ip = .{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{1} };
    const documentation: netaddr.Ip = .{ .v6 = [_]u8{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([11]u8, @splat(0)) ++ [_]u8{1} };
    // A host without IPv6 has no socket of that family to ask with.
    const own6 = isOwn(one) catch |err| switch (err) {
        error.Unroutable => return,
        else => return err,
    };
    // With IPv6 switched off on the loopback the system knows the family and has no ::1.
    if (own6) try testing.expect(!try isOwn(documentation));
}

test "the clock goes forward, in milliseconds" {
    const a = nowMs();
    var ts: linux.timespec = .{ .sec = 0, .nsec = 30 * std.time.ns_per_ms };
    _ = linux.nanosleep(&ts, null);
    const b = nowMs();
    try testing.expect(b >= a + 30);
    try testing.expect(b < a + 5_000);
}

test "IPv6: a socket to the loopback reaches it" {
    const rc = linux.socket(linux.AF.INET6, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    var addr: linux.sockaddr.in6 = .{ .port = 0, .flowinfo = 0, .addr = @as([15]u8, @splat(0)) ++ [_]u8{1}, .scope_id = 0 };
    if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in6))) != .SUCCESS) return error.SkipZigTest;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in6);
    try testing.expectEqual(.SUCCESS, linux.errno(linux.getsockname(fd, @ptrCast(&addr), &len)));
    const s: Socket = try .open(.{ .v6 = addr.addr }, std.mem.bigToNative(u16, addr.port));
    defer s.close();
    try testing.expectEqual(Sent.sent, s.send("six"));
    var buf: [8]u8 = undefined;
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    try testing.expectEqual(1, linux.poll(&fds, 1, 1000));
    const got = linux.recvfrom(fd, &buf, buf.len, 0, null, null);
    try testing.expectEqualStrings("six", buf[0..got]);
    // Never fragmented here either.
    var how: u32 = 0;
    var how_len: linux.socklen_t = @sizeOf(u32);
    try testing.expectEqual(.SUCCESS, linux.errno(linux.getsockopt(s.fd, linux.SOL.IPV6, linux.IPV6.MTU_DISCOVER, std.mem.asBytes(&how), &how_len)));
    try testing.expectEqual(linux.IPV6.PMTUDISC_DO, how);
}
