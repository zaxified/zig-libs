// SPDX-License-Identifier: MIT

//! For tests: a UDP socket of the loopback that plays a target, or a stranger.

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
