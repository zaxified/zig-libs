// SPDX-License-Identifier: MIT

//! For tests: a UDP socket of the loopback that plays a target, or a stranger; and a server that answers whatever
//! it is asked with the octets it was given, to play a proxy that is not ours.

const std = @import("std");
const linux = std.os.linux;

const loopback4 = [4]u8{ 127, 0, 0, 1 };

pub const Peer = struct {
    fd: linux.fd_t,
    port: u16,

    pub fn init() !Peer {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &loopback4) };
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&addr), &len)) != .SUCCESS) return error.SkipZigTest;
        return .{ .fd = fd, .port = std.mem.bigToNative(u16, addr.port) };
    }

    pub fn deinit(p: *const Peer) void {
        _ = linux.close(p.fd);
    }

    pub fn sendTo(p: *const Peer, port: u16, payload: []const u8) !void {
        const to: linux.sockaddr.in = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.bytesToValue(u32, &loopback4) };
        const rc = linux.sendto(p.fd, payload.ptr, payload.len, 0, @ptrCast(&to), @sizeOf(linux.sockaddr.in));
        if (linux.errno(rc) != .SUCCESS) return error.SendFailed;
    }

    /// Waits ten seconds at the most. The port it came from is in `from`.
    pub fn receive(p: *const Peer, buf: []u8, from: *u16) ![]u8 {
        if (!p.waits(10_000)) return error.NothingCame;
        var addr: linux.sockaddr.in = undefined;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        const rc = linux.recvfrom(p.fd, buf.ptr, buf.len, 0, @ptrCast(&addr), &len);
        if (linux.errno(rc) != .SUCCESS) return error.ReceiveFailed;
        from.* = std.mem.bigToNative(u16, addr.port);
        return buf[0..rc];
    }

    /// True when a datagram is there within `ms`.
    pub fn waits(p: *const Peer, ms: i32) bool {
        var fds = [_]linux.pollfd{.{ .fd = p.fd, .events = linux.POLL.IN, .revents = 0 }};
        return linux.poll(&fds, 1, ms) == 1;
    }
};

/// Descriptors this process has open.
pub fn openDescriptors() usize {
    var n: usize = 0;
    var fd: linux.fd_t = 0;
    while (fd < 4096) : (fd += 1) {
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .SUCCESS) n += 1;
    }
    return n;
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
        var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        if (linux.poll(&fds, 1, 10_000) != 1) return error.NothingCame;
        const n = linux.read(fd, buf[have..].ptr, buf.len - have);
        if (linux.errno(n) != .SUCCESS or n == 0) return error.ReceiveFailed;
        have += n;
    }
    if (!std.mem.startsWith(u8, &buf, "HTTP/1.1 ")) return error.NotHttp;
    return std.fmt.parseInt(u16, buf[9..12], 10);
}

/// A TCP server of the loopback for one connection: it reads the head of a request, answers with `answer`, and
/// stays until the client closes, or with `ends` closes its side behind the answer. It has to stay where it is
/// from `start` to `stop`.
pub const Canned = struct {
    fd: linux.fd_t,
    port: u16,
    answer: []const u8,
    ends: bool,
    thread: std.Thread,

    pub fn start(c: *Canned, answer: []const u8, ends: bool) !void {
        const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
        const fd: linux.fd_t = @intCast(rc);
        errdefer _ = linux.close(fd);
        var addr: linux.sockaddr.in = .{ .port = 0, .addr = std.mem.bytesToValue(u32, &loopback4) };
        if (linux.errno(linux.bind(fd, @ptrCast(&addr), @sizeOf(linux.sockaddr.in))) != .SUCCESS) return error.SkipZigTest;
        if (linux.errno(linux.listen(fd, 1)) != .SUCCESS) return error.SkipZigTest;
        var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
        if (linux.errno(linux.getsockname(fd, @ptrCast(&addr), &len)) != .SUCCESS) return error.SkipZigTest;
        c.* = .{ .fd = fd, .port = std.mem.bigToNative(u16, addr.port), .answer = answer, .ends = ends, .thread = undefined };
        c.thread = try std.Thread.spawn(.{}, run, .{c});
    }

    /// After the client closed its connection, or never made one: waits for the thread.
    pub fn stop(c: *Canned) void {
        c.thread.join();
        _ = linux.close(c.fd);
    }

    fn readable(fd: linux.fd_t) bool {
        var fds = [_]linux.pollfd{.{ .fd = fd, .events = linux.POLL.IN, .revents = 0 }};
        return linux.poll(&fds, 1, 10_000) == 1;
    }

    fn run(c: *Canned) void {
        if (!readable(c.fd)) return;
        const rc = linux.accept4(c.fd, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return;
        const conn: linux.fd_t = @intCast(rc);
        defer _ = linux.close(conn);
        var buf: [2048]u8 = undefined;
        var have: usize = 0;
        while (std.mem.find(u8, buf[0..have], "\r\n\r\n") == null) {
            if (have == buf.len or !readable(conn)) return;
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
        if (c.ends) _ = linux.shutdown(conn, linux.SHUT.WR);
        // What the client still sends is read and dropped, until it goes.
        while (readable(conn)) {
            const n = linux.read(conn, &buf, buf.len);
            if (linux.errno(n) != .SUCCESS or n == 0) return;
        }
    }
};
