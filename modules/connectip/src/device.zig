// SPDX-License-Identifier: MIT

//! Where the IP packets of a tunnel come from and go to on this host: a descriptor from which one read gives one
//! packet and into which one write puts one. A TUN device is one (`tun.zig`); so is an end of a pair of datagram
//! sockets, behind which a program keeps an IP stack of its own, or a test plays the network. Nothing here waits
//! but `wait`, and another thread ends that through a `Waker`.

const std = @import("std");
const linux = std.os.linux;

pub const Device = struct {
    fd: linux.fd_t,

    pub const Read = union(enum) {
        packet: []u8,
        /// One came that fills the buffer: it may have been cut, and is gone.
        too_long,
        /// Nothing is there now.
        none,
        /// The descriptor is of no use any more.
        failed,
    };

    pub const Written = enum {
        sent,
        /// Not taken, and the device is as good as before: no room right now, an interface that is down, or
        /// something the device does not hold for a packet.
        dropped,
        /// As `Read.failed`.
        failed,
    };

    /// Takes the descriptor, which stays the caller's to close, and makes it one that never waits.
    pub fn init(fd: linux.fd_t) error{Unexpected}!Device {
        const flags = linux.fcntl(fd, linux.F.GETFL, 0);
        if (linux.errno(flags) != .SUCCESS) return error.Unexpected;
        const nonblock: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
        if (linux.errno(linux.fcntl(fd, linux.F.SETFL, flags | nonblock)) != .SUCCESS) return error.Unexpected;
        return .{ .fd = fd };
    }

    /// The next packet, in `buf`. Give `buf` one octet more than the longest packet that is wanted: a device cuts
    /// what does not fit and does not say so, and a read that fills the buffer is taken for such a one.
    pub fn read(d: Device, buf: []u8) Read {
        while (true) {
            const rc = linux.read(d.fd, buf.ptr, buf.len);
            switch (linux.errno(rc)) {
                // Nothing at all is the end of what the descriptor gives: no device has an empty packet.
                .SUCCESS => return if (rc == 0) .failed else if (rc == buf.len) .too_long else .{ .packet = buf[0..rc] },
                .INTR => continue,
                .AGAIN, .NOBUFS, .NOMEM => return .none,
                else => return .failed,
            }
        }
    }

    /// One packet to the device.
    pub fn write(d: Device, packet: []const u8) Written {
        while (true) {
            const rc = linux.write(d.fd, packet.ptr, packet.len);
            return switch (linux.errno(rc)) {
                .SUCCESS => .sent,
                .INTR => continue,
                // INVAL: not IPv4 or IPv6 to a TUN device. IO: its interface is down. MSGSIZE: longer than a
                // socket takes at once.
                .AGAIN, .NOBUFS, .NOMEM, .INVAL, .IO, .MSGSIZE => .dropped,
                else => .failed,
            };
        }
    }
};

/// By which another thread ends a `wait`.
pub const Waker = struct {
    fd: linux.fd_t,

    pub fn init() error{SystemResources}!Waker {
        const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        return .{ .fd = @intCast(rc) };
    }

    pub fn deinit(w: Waker) void {
        _ = linux.close(w.fd);
    }

    /// Ends a `wait` that is under way on another thread, or the next one.
    pub fn wake(w: Waker) void {
        const one: u64 = 1;
        _ = linux.write(w.fd, std.mem.asBytes(&one), 8);
    }
};

pub const Event = enum { readable, woken, timeout };

/// Until `fd` has something to read, `waker` was woken, or `timeout_ms` passed (null: no limit). A wake counts
/// once, and before what is there to read.
pub fn wait(fd: linux.fd_t, waker: Waker, timeout_ms: ?u32) Event {
    var fds = [_]linux.pollfd{
        .{ .fd = fd, .events = linux.POLL.IN, .revents = 0 },
        .{ .fd = waker.fd, .events = linux.POLL.IN, .revents = 0 },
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
            _ = linux.read(waker.fd, &count, count.len);
            return .woken;
        }
        // An error of the descriptor is read like a packet: `read` says which.
        return .readable;
    }
}

/// Milliseconds of a clock that only goes forward.
pub fn nowMs() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.MONOTONIC, &ts);
    return @as(u64, @intCast(ts.sec)) * 1000 + @as(u64, @intCast(ts.nsec)) / std.time.ns_per_ms;
}

/// Two descriptors that are each other's device: what is written to one is read from the other, packet by packet.
/// For a program that is the host behind a tunnel itself, and for tests. Close both.
pub fn pair() error{SystemResources}![2]linux.fd_t {
    var fds: [2]linux.fd_t = undefined;
    const rc = linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC | linux.SOCK.NONBLOCK, 0, &fds);
    if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
    return fds;
}

const testing = std.testing;

test "a pair of descriptors carries packets one by one, both ways, and never waits" {
    const fds = try pair();
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    // Neither end waits as it comes, before anything is made of it.
    var first: [9]u8 = undefined;
    try testing.expectEqual(.AGAIN, linux.errno(linux.read(fds[0], &first, first.len)));
    try testing.expectEqual(.AGAIN, linux.errno(linux.read(fds[1], &first, first.len)));
    const a: Device = try .init(fds[0]);
    const b: Device = try .init(fds[1]);
    var buf: [9]u8 = undefined;
    try testing.expectEqual(Device.Read.none, b.read(&buf));
    try testing.expectEqual(.sent, a.write("one"));
    try testing.expectEqual(.sent, a.write("second"));
    try testing.expectEqualStrings("one", b.read(&buf).packet);
    try testing.expectEqualStrings("second", b.read(&buf).packet);
    try testing.expectEqual(Device.Read.none, b.read(&buf));
    try testing.expectEqual(.sent, b.write("back"));
    try testing.expectEqualStrings("back", a.read(&buf).packet);
    // Eight octets fit a buffer of nine; nine fill it and are taken for cut, as ten are.
    try testing.expectEqual(.sent, a.write("12345678"));
    try testing.expectEqualStrings("12345678", b.read(&buf).packet);
    try testing.expectEqual(.sent, a.write("123456789"));
    try testing.expectEqual(Device.Read.too_long, b.read(&buf));
    try testing.expectEqual(.sent, a.write("1234567890"));
    try testing.expectEqual(Device.Read.too_long, b.read(&buf));
    // The one behind it is whole.
    try testing.expectEqual(.sent, a.write("next"));
    try testing.expectEqualStrings("next", b.read(&buf).packet);
}

test "a device whose other end takes nothing drops what has no room, and one whose other end is gone fails" {
    const fds = try pair();
    const a: Device = try .init(fds[0]);
    defer _ = linux.close(fds[0]);
    const packet: [1024]u8 = @splat(7);
    var sent: usize = 0;
    const last = while (sent < 100_000) : (sent += 1) {
        const w = a.write(&packet);
        if (w != .sent) break w;
    } else .sent;
    try testing.expectEqual(Device.Written.dropped, last);
    try testing.expect(sent > 0);
    _ = linux.close(fds[1]);
    try testing.expectEqual(Device.Written.failed, a.write(&packet));
    // A descriptor that is none.
    const gone: Device = .{ .fd = fds[1] };
    var buf: [16]u8 = undefined;
    try testing.expectEqual(Device.Read.failed, gone.read(&buf));
    try testing.expectEqual(Device.Written.failed, gone.write("x"));
    try testing.expectError(error.Unexpected, Device.init(fds[1]));
}

test "`init` makes a descriptor that waited into one that does not" {
    var fds: [2]linux.fd_t = undefined;
    try testing.expectEqual(.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0, &fds)));
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const d: Device = try .init(fds[0]);
    var buf: [16]u8 = undefined;
    // Without `init` this read would never come back.
    try testing.expectEqual(Device.Read.none, d.read(&buf));
}

test "a wait ends by a packet, by a wake, or by its time; a wake comes first and counts once" {
    const fds = try pair();
    defer for (fds) |fd| {
        _ = linux.close(fd);
    };
    const waker: Waker = try .init();
    defer waker.deinit();
    const began = nowMs();
    try testing.expectEqual(Event.timeout, wait(fds[0], waker, 30));
    try testing.expect(nowMs() - began >= 30);
    try testing.expectEqual(Event.timeout, wait(fds[0], waker, 0));
    const b: Device = .{ .fd = fds[1] };
    try testing.expectEqual(.sent, b.write("packet"));
    try testing.expectEqual(Event.readable, wait(fds[0], waker, null));
    // Not read: still there. A wake goes first, twice woken is once.
    waker.wake();
    waker.wake();
    try testing.expectEqual(Event.woken, wait(fds[0], waker, null));
    try testing.expectEqual(Event.readable, wait(fds[0], waker, null));
    var buf: [16]u8 = undefined;
    try testing.expectEqualStrings("packet", (Device{ .fd = fds[0] }).read(&buf).packet);
    try testing.expectEqual(Event.timeout, wait(fds[0], waker, 1));
    // From another thread, into a wait without a limit.
    const thread = try std.Thread.spawn(.{}, Waker.wake, .{waker});
    try testing.expectEqual(Event.woken, wait(fds[0], waker, null));
    thread.join();
}
