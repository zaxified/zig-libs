// SPDX-License-Identifier: MIT

//! Tells a client that the addresses or routes of the system have changed, as `ip monitor` hears it: the multicast
//! groups of rtnetlink (Linux). It says that something changed, once for a burst of messages, and nothing about what:
//! whether that matters to a connection the client finds out by asking where it would send from now
//! (`Client.moveIfChanged`). A thread of its own, asleep but for those moments.

const std = @import("std");
const netlink = @import("netlink");

const linux = std.os.linux;

/// A change of network comes as a burst (an address goes and its routes with it, another comes, its routes follow):
/// so long without a further message before the client is told, and no longer than `settle_max_ms` after the first.
pub const settle_ms = 50;
pub const settle_max_ms = 1000;

pub const StartError = error{ AccessDenied, SystemResources, ProcessFdQuotaExceeded, SystemFdQuotaExceeded, OutOfMemory, Unexpected };

pub const Watch = struct {
    socket: netlink.Socket,
    /// An eventfd; `stop` writes to it.
    quit: linux.fd_t,
    thread: std.Thread,
    ctx: *anyopaque,
    /// On the watch's thread, one call at a time. It may take its time: what comes meanwhile is one more burst.
    changed: *const fn (ctx: *anyopaque) void,

    /// In place: the thread has `w`'s address until `stop`.
    pub fn start(w: *Watch, gpa: std.mem.Allocator, ctx: *anyopaque, changed: *const fn (ctx: *anyopaque) void) StartError!void {
        const g = netlink.RTNLGRP;
        // Rules too: a VPN that comes up may change which table answers and leave every route as it was.
        const groups = netlink.rtnlGroupMask(&.{ g.IPV4_IFADDR, g.IPV6_IFADDR, g.IPV4_ROUTE, g.IPV6_ROUTE, g.IPV4_RULE, g.IPV6_RULE }) catch unreachable;
        var socket = netlink.Socket.openProtocolGroups(gpa, linux.NETLINK.ROUTE, groups) catch |err| return switch (err) {
            error.ProtocolNotSupported => error.Unexpected,
            else => |x| x,
        };
        errdefer socket.close();
        const rc = linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK);
        const quit: linux.fd_t = switch (linux.errno(rc)) {
            .SUCCESS => @intCast(rc),
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .NOMEM, .NODEV => return error.SystemResources,
            else => return error.Unexpected,
        };
        errdefer _ = linux.close(quit);
        w.* = .{ .socket = socket, .quit = quit, .thread = undefined, .ctx = ctx, .changed = changed };
        w.thread = std.Thread.spawn(.{}, main, .{w}) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.SystemResources,
        };
    }

    /// When it returns the thread is gone, and `changed` is not called any more. A call under way is waited for.
    pub fn stop(w: *Watch) void {
        const one: u64 = 1;
        _ = linux.write(w.quit, std.mem.asBytes(&one), 8);
        w.thread.join();
        _ = linux.close(w.quit);
        w.socket.close();
        w.* = undefined;
    }

    fn main(w: *Watch) void {
        while (true) {
            // The first message of a burst, however long that takes.
            switch (w.wait(-1)) {
                .quit => return,
                .quiet => continue,
                .message => {},
            }
            const until = now() + settle_max_ms;
            while (true) {
                w.drain();
                const left = until - now();
                if (left <= 0) break;
                switch (w.wait(@intCast(@min(left, settle_ms)))) {
                    .quit => return,
                    .quiet => break,
                    .message => {},
                }
            }
            w.drain();
            w.changed(w.ctx);
        }
    }

    /// `ms` below zero: for ever.
    fn wait(w: *Watch, ms: i32) enum { quit, quiet, message } {
        var fds = [_]linux.pollfd{
            .{ .fd = w.socket.handle(), .events = linux.POLL.IN, .revents = 0 },
            .{ .fd = w.quit, .events = linux.POLL.IN, .revents = 0 },
        };
        while (true) {
            const rc = linux.poll(&fds, fds.len, ms);
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                // Nothing to wait on any more: as if it had been stopped, but for the join.
                else => return .quit,
            }
            if (fds[1].revents != 0 or fds[0].revents & (linux.POLL.NVAL | linux.POLL.HUP) != 0) return .quit;
            // Also an error of the socket: after an overrun (`ENOBUFS`) messages are missing, which is a change.
            return if (fds[0].revents != 0) .message else .quiet;
        }
    }

    /// What they say is not looked at.
    fn drain(w: *Watch) void {
        var buf: [4096]u8 = undefined;
        while (true) {
            const rc = linux.recvfrom(w.socket.handle(), &buf, buf.len, linux.MSG.DONTWAIT | linux.MSG.TRUNC, null, null);
            switch (linux.errno(rc)) {
                .SUCCESS, .INTR, .NOBUFS => {},
                else => return,
            }
        }
    }

    fn now() i64 {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        return @as(i64, ts.sec) * 1000 + @divTrunc(@as(i64, ts.nsec), std.time.ns_per_ms);
    }
};
