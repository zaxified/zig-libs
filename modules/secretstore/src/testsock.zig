// SPDX-License-Identifier: MIT

//! Test helper (Linux): a listening socket in the abstract namespace, and a fake bus that
//! accepts one connection, reads the AUTH line, sends a script and waits for the client to hang
//! up. Not part of the library; only `test` blocks import it.

const std = @import("std");
const linux = std.os.linux;
const testing = std.testing;

/// A name in the abstract namespace that no other test process uses; byte 0 is the NUL.
pub fn uniqueName(buf: []u8, tag: []const u8) ![]u8 {
    buf[0] = 0;
    const rest = try std.mem.print(buf[1..], "secretstore-test-{d}-{s}", .{ linux.getpid(), tag });
    return buf[0 .. 1 + rest.len];
}

/// Five seconds, so that a test whose peer never comes fails instead of hanging.
fn timeout(fd: linux.fd_t) void {
    const tv: linux.timeval = .{ .sec = 5, .usec = 0 };
    _ = linux.setsockopt(fd, linux.SOL.SOCKET, linux.SO.RCVTIMEO, @ptrCast(&tv), @sizeOf(linux.timeval));
}

/// Bound and listening: a connect succeeds at once, accepted or not (the backlog).
pub fn listenAbstract(name: []const u8) !linux.fd_t {
    var a: linux.sockaddr.un = .{ .family = linux.AF.UNIX, .path = @splat(0) };
    @memcpy(a.path[0..name.len], name);
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    const len: linux.socklen_t = @intCast(@offsetOf(linux.sockaddr.un, "path") + name.len);
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&a), len)));
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.listen(fd, 4)));
    timeout(fd);
    return fd;
}

pub const Fake = struct {
    listener: linux.fd_t,
    script: []const u8,
    /// The client closed its end before the timeout.
    eof: bool = false,
    thread: std.Thread,

    /// `script`: what is sent after the AUTH line; empty: the bus hangs up at once.
    pub fn start(f: *Fake, name: []const u8, script: []const u8) !void {
        f.* = .{ .listener = try listenAbstract(name), .script = script, .thread = undefined };
        errdefer _ = linux.close(f.listener);
        f.thread = try std.Thread.spawn(.{}, serve, .{f});
    }

    /// Waits for the thread; whether the client had hung up.
    pub fn finish(f: *Fake) bool {
        f.thread.join();
        _ = linux.close(f.listener);
        return f.eof;
    }

    fn serve(f: *Fake) void {
        const rc = linux.accept4(f.listener, null, null, linux.SOCK.CLOEXEC);
        if (linux.errno(rc) != .SUCCESS) return;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);
        timeout(fd);
        var buf: [1024]u8 = undefined;
        var n: usize = 0;
        while (std.mem.findScalar(u8, buf[0..n], '\n') == null) {
            const r = linux.read(fd, buf[n..].ptr, buf.len - n);
            if (linux.errno(r) == .INTR) continue;
            if (linux.errno(r) != .SUCCESS or r == 0) return;
            n += r;
        }
        var sent: usize = 0;
        while (sent < f.script.len) {
            const r = linux.write(fd, f.script[sent..].ptr, f.script.len - sent);
            if (linux.errno(r) == .INTR) continue;
            if (linux.errno(r) != .SUCCESS) return;
            sent += r;
        }
        if (f.script.len == 0) return;
        while (true) {
            const r = linux.read(fd, &buf, buf.len);
            if (linux.errno(r) == .INTR) continue;
            if (linux.errno(r) != .SUCCESS) return;
            if (r == 0) {
                f.eof = true;
                return;
            }
        }
    }
};
