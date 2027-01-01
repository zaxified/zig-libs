// SPDX-License-Identifier: MIT

//! For tests: the far end of a device, with a wait; one request of raw octets; and a server that answers whatever
//! it is asked with the octets it was given, to play a proxy that is not ours.

const std = @import("std");
const linux = std.os.linux;
const Device = @import("device.zig").Device;

const loopback4 = [4]u8{ 127, 0, 0, 1 };

fn readable(fd: linux.fd_t, ms: i32) bool {
    var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
    return linux.poll(&fds, 1, ms) == 1;
}

/// The next packet at `dev`; waits ten seconds at the most.
pub fn hears(dev: Device, buf: []u8) ![]u8 {
    if (!readable(dev.fd, 10_000)) return error.NothingCame;
    return switch (dev.read(buf)) {
        .packet => |ip| ip,
        .too_long => error.LongerThanTheBuffer,
        .none, .failed => error.NothingCame,
    };
}

/// True when nothing comes to `dev` within `ms`.
pub fn silent(dev: Device, ms: i32) bool {
    return !readable(dev.fd, ms);
}

/// How many descriptors this process has open, among the first few thousand.
pub fn openDescriptors() usize {
    var n: usize = 0;
    var fd: linux.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS) n += 1;
    }
    return n;
}

/// The descriptor of this process that is a TCP connection to `port` of the loopback, if there is one.
pub fn connectedTo(port: u16) ?linux.fd_t {
    var fd: linux.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        var addr: linux.sockaddr.in = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (linux.errno(linux.getpeername(fd, @ptrCast(&addr), &len)) != .SUCCESS) continue;
        if (addr.family == linux.AF.INET and std.mem.bigToNative(u16, addr.port) == port) return fd;
    }
    return null;
}

/// One request of raw octets to a server of the loopback, and the status of its answer.
pub fn rawStatus(port: u16, request: []const u8) !u16 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    const to: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &loopback4) };
    if (linux.errno(linux.connect(fd, @ptrCast(&to), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
    var sent: usize = 0;
    while (sent < request.len) {
        const n = linux.sendto(fd, request[sent..].ptr, request.len - sent, linux.MSG.NOSIGNAL, null, 0);
        if (linux.errno(n) != .SUCCESS) return error.SendFailed;
        sent += n;
    }
    // "HTTP/1.1 200": twelve octets.
    var buf: [12]u8 = undefined;
    var have: usize = 0;
    while (have < buf.len) {
        if (!readable(fd, 10_000)) return error.NothingCame;
        const n = linux.read(fd, buf[have..].ptr, buf.len - have);
        if (linux.errno(n) != .SUCCESS or n == 0) return error.ReceiveFailed;
        have += n;
    }
    if (!std.mem.startsWith(u8, &buf, "HTTP/1.1 ")) return error.NotHttp;
    return std.fmt.parseInt(u16, buf[9..12], 10);
}

/// One request of raw octets to a server of the loopback that answers it with a 101: the connection, with the head
/// of the answer read off it and nothing else, and with as little room for what the server sends as the system
/// gives. Close it.
pub fn rawTunnel(port: u16, request: []const u8) !linux.fd_t {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    const little: c_int = 4096;
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&little), @sizeOf(c_int));
    const to: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &loopback4) };
    if (linux.errno(linux.connect(fd, @ptrCast(&to), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.ConnectFailed;
    var sent: usize = 0;
    while (sent < request.len) {
        const n = linux.sendto(fd, request[sent..].ptr, request.len - sent, linux.MSG.NOSIGNAL, null, 0);
        if (linux.errno(n) != .SUCCESS) return error.SendFailed;
        sent += n;
    }
    // Octet by octet, so that what stands behind the head stays in the connection.
    var head: [512]u8 = undefined;
    var have: usize = 0;
    while (!std.mem.endsWith(u8, head[0..have], "\r\n\r\n")) {
        if (have == head.len or !readable(fd, 10_000)) return error.NothingCame;
        const n = linux.read(fd, head[have..].ptr, 1);
        if (linux.errno(n) != .SUCCESS or n == 0) return error.ReceiveFailed;
        have += n;
    }
    if (!std.mem.startsWith(u8, &head, "HTTP/1.1 101 ")) return error.NotATunnel;
    return fd;
}

/// A TCP server of the loopback for one connection: it reads the head of a request, answers with `answer`, and
/// stays until the client closes, or with `ends` closes its side behind the answer. A deaf one (`startDeaf`)
/// reads nothing behind the head, so that what the client sends stands in the connection's buffers, and closes
/// its side when `release` says so. It has to stay where it is from `start` to `stop`.
pub const Canned = struct {
    fd: linux.fd_t,
    port: u16,
    answer: []const u8,
    ends: bool,
    deaf: bool = false,
    released: std.atomic.Value(bool) = .init(false),
    over: std.atomic.Value(bool) = .init(false),
    thread: std.Thread,

    pub fn start(c: *Canned, answer: []const u8, ends: bool) !void {
        return c.begin(answer, ends, false);
    }

    pub fn startDeaf(c: *Canned, answer: []const u8) !void {
        return c.begin(answer, false, true);
    }

    fn begin(c: *Canned, answer: []const u8, ends: bool, deaf: bool) !void {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        if (deaf) {
            // As little room as the system gives, so that a client is soon at the end of it. The connection
            // takes it from the listener.
            const little: c_int = 4096;
            _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVBUF, std.mem.asBytes(&little), @sizeOf(c_int));
        }
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &loopback4) };
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
        if (linux.errno(linux.listen(fd, 1)) != .SUCCESS) return error.SkipZigTest;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&addr), &len)) != .SUCCESS) return error.SkipZigTest;
        c.* = .{ .fd = fd, .port = std.mem.bigToNative(u16, addr.port), .answer = answer, .ends = ends, .deaf = deaf, .thread = undefined };
        c.thread = try std.Thread.spawn(.{}, run, .{c});
    }

    /// A deaf one closes its side of the connection now, still without a read.
    pub fn release(c: *Canned) void {
        c.released.store(true, .release);
    }

    /// After the client closed its connection, or never made one: waits for the thread.
    pub fn stop(c: *Canned) void {
        c.over.store(true, .release);
        c.thread.join();
        _ = linux.close(c.fd);
    }

    /// Waits for `flag`, twenty seconds at the most.
    fn waits(flag: *const std.atomic.Value(bool)) void {
        for (0..10_000) |_| {
            if (flag.load(.acquire)) return;
            var ts: linux.timespec = .{ .sec = 0, .nsec = 2 * std.time.ns_per_ms };
            _ = linux.nanosleep(&ts, null);
        }
    }

    fn run(c: *Canned) void {
        if (!readable(c.fd, 10_000)) return;
        const rc = linux.accept4(c.fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return;
        const conn: linux.fd_t = @intCast(rc);
        defer _ = linux.close(conn);
        var buf: [2048]u8 = undefined;
        var have: usize = 0;
        while (std.mem.find(u8, buf[0..have], "\r\n\r\n") == null) {
            if (have == buf.len or !readable(conn, 10_000)) return;
            const n = linux.read(conn, buf[have..].ptr, buf.len - have);
            if (linux.errno(n) != .SUCCESS or n == 0) return;
            have += n;
        }
        var sent: usize = 0;
        while (sent < c.answer.len) {
            const n = linux.sendto(conn, c.answer[sent..].ptr, c.answer.len - sent, linux.MSG.NOSIGNAL, null, 0);
            if (linux.errno(n) != .SUCCESS) return;
            sent += n;
        }
        if (c.deaf) {
            waits(&c.released);
            _ = linux.shutdown(conn, linux.SHUT.WR);
            return waits(&c.over);
        }
        if (c.ends) _ = linux.shutdown(conn, linux.SHUT.WR);
        // What the client still sends is read and dropped, until it goes.
        while (readable(conn, 10_000)) {
            const n = linux.read(conn, &buf, buf.len);
            if (linux.errno(n) != .SUCCESS or n == 0) return;
        }
    }
};
