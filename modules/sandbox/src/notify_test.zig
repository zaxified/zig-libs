// SPDX-License-Identifier: MIT
//! Tests of `seccomp.notify` (user notification). Every scenario forks an
//! unprivileged TARGET that installs the filter and hands the listener to the
//! test process (the SUPERVISOR) over a socket; the target reports through its
//! exit code. Each race rule of `notify.zig` has a test in which the broken
//! behaviour is shown to happen (a CONTINUE that lets a swapped path through,
//! a hand-over that deadlocks, a supervisor that is still needed, ...).

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const testing = std.testing;
const root = @import("root.zig");
const seccomp = root.seccomp;
const notify = seccomp.notify;
const Notifier = notify.Notifier;
const Request = notify.Request;

// ── harness ──────────────────────────────────────────────────────────────────

fn sleepMs(ms: u32) void {
    var ts = linux.timespec{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = linux.nanosleep(&ts, null);
}

/// `SIGALRM` after `seconds` (see root.zig `armWatchdog` for why not alarm(2)).
fn alarm(seconds: isize) void {
    const itimerval = extern struct { interval: linux.timeval, value: linux.timeval };
    var it: itimerval = .{
        .interval = .{ .sec = 0, .usec = 0 },
        .value = .{ .sec = seconds, .usec = 0 },
    };
    _ = linux.syscall3(.setitimer, @intCast(@backingInt(linux.ITIMER.REAL)), @intFromPtr(&it), 0);
}

fn requireNotif() !void {
    if (!seccomp.available()) return error.SkipZigTest;
    if (!seccomp.actionAvailable(.user_notif)) return error.SkipZigTest; // before Linux 5.0
    if (notify.kernelSizes() == null) return error.SkipZigTest;
}

const Child = struct {
    /// Runs in the child before the filter goes on (spawn threads here).
    pre: ?*const fn () void = null,
    /// Runs under the filter; its result is the child's exit code.
    body: *const fn () u8,
    listener: seccomp.ListenerOptions = .{},
    /// Close the child's own copy of the listener after it was handed over.
    /// Needed for every test that closes or loses the supervisor's copy: the
    /// notification file is alive while ANY copy is.
    close_fd: bool = true,
};

const Rig = struct {
    pid: i32,
    n: Notifier,
    /// The parent's end of the hand-over socket (-1 once received).
    sock: i32,

    /// Fork the target; the listener is not received yet.
    fn fork(prog: []const root.SockFilter, c: Child) !Rig {
        var sv: [2]i32 = undefined;
        if (linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)) != .SUCCESS)
            return error.SocketpairFailed;
        const rc = linux.fork();
        if (linux.errno(rc) != .SUCCESS) return error.ForkFailed;
        const pid: i32 = @intCast(@as(isize, @bitCast(rc)));
        if (pid == 0) {
            _ = linux.close(sv[0]);
            alarm(20);
            if (c.pre) |p| p();
            root.noNewPrivs() catch linux.exit_group(101);
            const n = seccomp.installListener(prog, c.listener) catch |e| linux.exit_group(if (e == error.ThreadSyncFailed) 104 else 102);
            notify.sendFd(sv[1], n.fd) catch linux.exit_group(103);
            if (c.close_fd) _ = linux.close(n.fd);
            _ = linux.close(sv[1]);
            linux.exit_group(@intCast(c.body()));
        }
        _ = linux.close(sv[1]);
        return .{ .pid = pid, .n = .{ .fd = -1, .sizes = std.mem.zeroes(notify.Sizes) }, .sock = sv[0] };
    }

    /// Receive the listener the target sent.
    fn attach(self: *Rig) !void {
        const fd = try notify.recvFd(self.sock);
        _ = linux.close(self.sock);
        self.sock = -1;
        self.n = try Notifier.fromFd(fd);
    }

    fn start(prog: []const root.SockFilter, c: Child) !Rig {
        var r = try fork(prog, c);
        errdefer r.abort();
        try r.attach();
        return r;
    }

    /// Wait for the child; its raw status. Closes the listener AFTER the wait:
    /// closing it first would answer a pending call with ENOSYS.
    fn finish(self: *Rig) !u32 {
        const st = try reap(self.pid);
        self.pid = 0;
        if (self.n.fd >= 0) self.n.close();
        if (self.sock >= 0) _ = linux.close(self.sock);
        self.sock = -1;
        return st;
    }

    fn abort(self: *Rig) void {
        if (self.pid != 0) {
            _ = linux.kill(self.pid, .KILL);
            _ = reap(self.pid) catch {};
            self.pid = 0;
        }
        if (self.n.fd >= 0) self.n.close();
        if (self.sock >= 0) _ = linux.close(self.sock);
        self.sock = -1;
    }
};

fn reap(pid: i32) !u32 {
    var status: i32 = 0;
    while (true) {
        switch (linux.errno(linux.waitpid(pid, &status, 0))) {
            .SUCCESS => return @bitCast(status),
            .INTR => continue,
            else => return error.WaitFailed,
        }
    }
}

fn exitedWith(st: u32, code: u8) bool {
    return linux.W.IFEXITED(st) and linux.W.EXITSTATUS(st) == code;
}

/// True while `pid` has not exited (does not reap a zombie it finds: it fails
/// instead, a target that ended early is a test failure).
fn stillRunning(pid: i32) !bool {
    var status: i32 = 0;
    const rc = linux.waitpid(pid, &status, linux.W.NOHANG);
    if (linux.errno(rc) != .SUCCESS) return error.WaitFailed;
    if (rc == 0) return true;
    return error.TargetExitedEarly;
}

fn next(n: *const Notifier) !Request {
    switch (try n.wait(5000)) {
        .notification => {},
        .timeout => return error.NoNotification,
        .hangup => return error.Hangup,
    }
    return n.recv();
}

fn waitInvalid(n: *const Notifier, id: u64) !void {
    var i: u32 = 0;
    while (i < 2000) : (i += 1) {
        if (!n.idValid(id)) return;
        sleepMs(1);
    }
    return error.IdStillValid;
}

fn sysNr(s: linux.SYS) i32 {
    return @intCast(@backingInt(s));
}

fn sys0(s: linux.SYS) isize {
    return @bitCast(linux.syscall0(s));
}

fn buildRules(rules: []const seccomp.Rule, default: seccomp.Action) ![]root.SockFilter {
    return seccomp.buildRules(testing.allocator, rules, default);
}

const notify_getppid = [_]seccomp.Rule{.{ .sysno = .getppid, .action = .user_notif }};

// ── sizes, replies, descriptor passing (no fork) ─────────────────────────────

test "notify: struct sizes match the kernel's, and the ioctl numbers follow the sizes" {
    try requireNotif();
    // UAPI: seccomp_notif 80, seccomp_notif_resp 24, seccomp_data 64 on LP64.
    try testing.expectEqual(@as(usize, 80), @sizeOf(linux.SECCOMP.notif));
    try testing.expectEqual(@as(usize, 24), @sizeOf(linux.SECCOMP.notif_resp));
    try testing.expectEqual(@as(usize, 64), @sizeOf(linux.SECCOMP.data));
    const s = try notify.checkedSizes();
    try testing.expect(s.notif >= 80 and s.notif_resp >= 24 and s.data >= 64);
    // The numbers std derives from OUR struct sizes equal the ones this module
    // derives from the kernel's, while both agree.
    try testing.expectEqual(@as(u16, 80), s.notif);
    try testing.expectEqual(linux.SECCOMP.IOCTL_NOTIF.RECV, notify.ioctlNumber(0, s.notif));
    try testing.expectEqual(linux.SECCOMP.IOCTL_NOTIF.SEND, notify.ioctlNumber(1, s.notif_resp));
    // A kernel that grew its structs gets other numbers.
    try testing.expect(notify.ioctlNumber(0, 88) != linux.SECCOMP.IOCTL_NOTIF.RECV);
}

test "notify.validateSizes: larger kernel structs are served, smaller or oversized ones refused" {
    const S = notify.Sizes;
    const ok = S{ .notif = 80, .notif_resp = 24, .data = 64 };
    try testing.expectEqual(ok, try notify.validateSizes(ok));
    // A newer kernel's structs grew: fine, up to the buffer.
    _ = try notify.validateSizes(.{ .notif = 88, .notif_resp = 32, .data = 72 });
    _ = try notify.validateSizes(.{ .notif = 512, .notif_resp = 512, .data = 64 });
    try testing.expectError(error.SizeMismatch, notify.validateSizes(.{ .notif = 513, .notif_resp = 24, .data = 64 }));
    try testing.expectError(error.SizeMismatch, notify.validateSizes(.{ .notif = 80, .notif_resp = 513, .data = 64 }));
    // Smaller than what is read: refused.
    try testing.expectError(error.SizeMismatch, notify.validateSizes(.{ .notif = 79, .notif_resp = 24, .data = 64 }));
    try testing.expectError(error.SizeMismatch, notify.validateSizes(.{ .notif = 80, .notif_resp = 23, .data = 64 }));
    try testing.expectError(error.SizeMismatch, notify.validateSizes(.{ .notif = 80, .notif_resp = 24, .data = 63 }));
}

test "notify.addFd: a negative descriptor is refused, not a crash" {
    const n: Notifier = .{ .fd = -1, .sizes = std.mem.zeroes(notify.Sizes) };
    try testing.expectError(error.BadDescriptor, n.addFd(1, -1, .{}));
}

test "notify: Reply.errno is 1..4095, checked before the kernel is asked" {
    const dead: Notifier = .{ .fd = -1, .sizes = .{ .notif = 80, .notif_resp = 24, .data = 64 } };
    try testing.expectError(error.InvalidReply, dead.respond(1, .{ .errno = 0 }));
    try testing.expectError(error.InvalidReply, dead.respond(1, .{ .errno = 4096 }));
    // In range it reaches the kernel (EBADF on this fabricated descriptor).
    try testing.expectError(error.Failed, dead.respond(1, .{ .errno = 4095 }));
    try testing.expectError(error.Failed, dead.respond(1, .{ .errno = 1 }));
    try testing.expect(!dead.idValid(1));
}

test "notify: sendFd/recvFd carry a descriptor, close-on-exec on the receiving side" {
    var sv: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &sv)));
    defer _ = linux.close(sv[0]);
    defer _ = linux.close(sv[1]);
    var p: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&p, .{ .CLOEXEC = true })));
    defer _ = linux.close(p[0]);
    try notify.sendFd(sv[0], p[1]);
    _ = linux.close(p[1]);
    const got = try notify.recvFd(sv[1]);
    defer _ = linux.close(got);
    try testing.expect((linux.fcntl(got, linux.F.GETFD, 0) & linux.FD_CLOEXEC) != 0);
    try testing.expectEqual(@as(usize, 2), linux.write(got, "ok", 2));
    var b: [2]u8 = undefined;
    try testing.expectEqual(@as(usize, 2), linux.read(p[0], &b, 2));
    try testing.expectEqualStrings("ok", &b);
    // No control message: not a descriptor.
    try testing.expectEqual(@as(usize, 1), linux.write(sv[0], "x", 1));
    try testing.expectError(error.NoDescriptor, notify.recvFd(sv[1]));
    // Two descriptors in one message: refused, and neither stays open here.
    const free_before = linux.dup(sv[0]);
    _ = linux.close(@intCast(free_before));
    var byte: [1]u8 = .{0};
    var iov = [1]std.posix.iovec_const{.{ .base = &byte, .len = 1 }};
    var ctl: [24]u8 align(8) = @splat(0);
    std.mem.writeInt(usize, ctl[0..8], 24, .little);
    std.mem.writeInt(i32, ctl[8..12], linux.SOL.SOCKET, .little);
    std.mem.writeInt(i32, ctl[12..16], linux.SCM.RIGHTS, .little);
    std.mem.writeInt(i32, ctl[16..20], p[0], .little);
    std.mem.writeInt(i32, ctl[20..24], p[0], .little);
    const msg: linux.msghdr_const = .{ .name = null, .namelen = 0, .iov = &iov, .iovlen = 1, .control = &ctl, .controllen = ctl.len, .flags = 0 };
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.sendmsg(sv[0], &msg, 0)));
    try testing.expectError(error.NoDescriptor, notify.recvFd(sv[1]));
    const free_after = linux.dup(sv[0]);
    _ = linux.close(@intCast(free_after));
    try testing.expectEqual(free_before, free_after);
    // Peer closed: an error, never a descriptor.
    var q: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.socketpair(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0, &q)));
    _ = linux.close(q[0]);
    defer _ = linux.close(q[1]);
    try testing.expectError(error.RecvFailed, notify.recvFd(q[1]));
}

// ── a plain round trip: value, errno, continue ───────────────────────────────

fn bodyValue() u8 {
    sleepMs(500); // the supervisor's first wait() sees an idle listener
    const rc: isize = @bitCast(linux.syscall6(.getppid, 1, 2, 3, 4, 5, 6));
    return if (rc == 4242) 0 else 1;
}

test "notify: a value reply is the syscall's result; the request carries nr, pid and the six arguments" {
    try requireNotif();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyValue });
    errdefer rig.abort();
    // Idle: nothing to receive yet.
    try testing.expectEqual(notify.Readiness.timeout, try rig.n.wait(20));
    const req = try next(&rig.n);
    try testing.expectEqual(sysNr(.getppid), req.nr);
    try testing.expectEqual(@as(u32, @intCast(rig.pid)), req.pid);
    try testing.expectEqual([6]u64{ 1, 2, 3, 4, 5, 6 }, req.args);
    try testing.expect(req.instruction_pointer != 0);
    if (builtin.cpu.arch == .x86_64) try testing.expectEqual(@as(u32, 0xC000003E), req.arch);
    try testing.expect(rig.n.idValid(req.id));
    try rig.n.respond(req.id, .{ .value = 4242 });
    const st = try rig.finish();
    try testing.expect(exitedWith(st, 0));
}

fn bodyErrno() u8 {
    const rc: isize = sys0(.getppid);
    return if (rc == -@as(isize, @backingInt(linux.E.ACCES))) 0 else 1;
}

test "notify: an errno reply fails the syscall with it" {
    try requireNotif();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyErrno });
    errdefer rig.abort();
    const req = try next(&rig.n);
    // Refused replies leave the notification waiting.
    try testing.expectError(error.InvalidReply, rig.n.respond(req.id, .{ .errno = 0 }));
    try testing.expectError(error.InvalidReply, rig.n.respond(req.id, .{ .errno = 4096 }));
    try testing.expect(rig.n.idValid(req.id));
    try rig.n.respond(req.id, .{ .errno = @backingInt(linux.E.ACCES) });
    // Rule 5: one answer per notification.
    const again = rig.n.respond(req.id, .{ .value = 1 });
    if (again) |_| return error.SecondAnswerAccepted else |e| try testing.expect(e == error.AlreadyAnswered or e == error.TargetGone);
    try testing.expect(exitedWith(try rig.finish(), 0));
}

fn bodyContinue() u8 {
    const rc: isize = sys0(.getppid);
    return if (rc == g_parent_pid) 0 else 1;
}
var g_parent_pid: i32 = 0;

test "notify: unsafe_continue runs the call as issued" {
    try requireNotif();
    g_parent_pid = linux.getpid();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyContinue });
    errdefer rig.abort();
    const req = try next(&rig.n);
    try rig.n.respond(req.id, .unsafe_continue);
    try testing.expect(exitedWith(try rig.finish(), 0));
}

test "notify: wait reports hangup when no task holds the filter any more" {
    try requireNotif();
    g_parent_pid = linux.getpid();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyContinue });
    errdefer rig.abort();
    const req = try next(&rig.n);
    try rig.n.respond(req.id, .unsafe_continue);
    // Wait without closing: finish() closes.
    _ = try reap(rig.pid);
    rig.pid = 0;
    try testing.expectEqual(notify.Readiness.hangup, try rig.n.wait(1000));
    rig.n.close();
}

// ── descriptor injection ─────────────────────────────────────────────────────

var g_mode: u8 = 0;

fn bodyAddfd() u8 {
    const rc: isize = sys0(.getppid);
    if (rc < 0) return 1;
    const fd: i32 = @intCast(rc);
    if (g_mode == 1 and fd != 100) return 2;
    const flags = linux.fcntl(fd, linux.F.GETFD, 0);
    const cloexec = (flags & linux.FD_CLOEXEC) != 0;
    if (cloexec != (g_mode != 1)) return 3; // default close-on-exec, off on request
    var b: [2]u8 = undefined;
    if (linux.read(fd, &b, 2) != 2) return 4;
    if (!std.mem.eql(u8, &b, "hi")) return 5;
    return 0;
}

fn addfdRound(mode: u8) !void {
    try requireNotif();
    g_mode = mode;
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyAddfd });
    errdefer rig.abort();
    var p: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&p, .{ .CLOEXEC = true })));
    defer _ = linux.close(p[0]);
    defer _ = linux.close(p[1]);
    try testing.expectEqual(@as(usize, 2), linux.write(p[1], "hi", 2));
    const req = try next(&rig.n);
    switch (mode) {
        0 => { // atomic: install and answer in one step
            const fd = rig.n.addFd(req.id, p[0], .{ .send = true }) catch |e| {
                if (e == error.InvalidArgument or e == error.Unsupported) return error.SkipZigTest; // before 5.14
                return e;
            };
            try testing.expect(fd >= 0);
        },
        else => { // install at a chosen number, no close-on-exec, answer with it
            const fd = rig.n.addFd(req.id, p[0], .{ .newfd = 100, .cloexec = false }) catch |e| {
                if (e == error.Unsupported) return error.SkipZigTest; // before 5.9
                return e;
            };
            try testing.expectEqual(@as(i32, 100), fd);
            try rig.n.respond(req.id, .{ .value = fd });
        },
    }
    try testing.expect(exitedWith(try rig.finish(), 0));
}

test "notify.addFd with send: the descriptor arrives as the call's result, close-on-exec by default" {
    try addfdRound(0);
}

test "notify.addFd at a chosen number without close-on-exec, then an ordinary reply" {
    try addfdRound(1);
}

// ── readTarget ───────────────────────────────────────────────────────────────

fn bodyChdir() u8 {
    // Two pages, the second unmapped again: "hello" ends exactly at the hole.
    const page = std.heap.pageSize();
    const m = linux.mmap(null, 2 * page, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (linux.errno(m) != .SUCCESS) return 1;
    const base: [*]u8 = @ptrFromInt(m);
    _ = linux.munmap(base + page, page);
    const p = base + page - 5;
    @memcpy(p[0..5], "hello");
    g_hole = @intFromPtr(base + page);
    const rc: isize = @bitCast(linux.syscall1(.chdir, @intFromPtr(p)));
    return if (rc == -@as(isize, @backingInt(linux.E.ACCES))) 0 else 2;
}
var g_hole: usize = 0;

test "notify.readTarget: reads at most the buffer, reports a partial read, refuses holes and huge addresses" {
    try requireNotif();
    const prog = try buildRules(&[_]seccomp.Rule{.{ .sysno = .chdir, .action = .user_notif }}, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyChdir });
    errdefer rig.abort();
    const req = try next(&rig.n);
    const addr = req.args[0];
    var buf: [16]u8 = @splat(0xAA);
    // The string runs into the hole: five bytes, the rest of the buffer is untouched.
    try testing.expectEqual(@as(usize, 5), try rig.n.readTarget(&req, addr, &buf));
    try testing.expectEqualStrings("hello", buf[0..5]);
    try testing.expectEqual(@as(u8, 0xAA), buf[5]);
    // Never more than the caller's buffer.
    var small: [3]u8 = @splat(0xAA);
    try testing.expectEqual(@as(usize, 3), try rig.n.readTarget(&req, addr, &small));
    try testing.expectEqualStrings("hel", &small);
    var one: [1]u8 = @splat(0xAA);
    try testing.expectEqual(@as(usize, 1), try rig.n.readTarget(&req, addr + 4, &one));
    try testing.expectEqual(@as(u8, 'o'), one[0]);
    try testing.expectEqual(@as(usize, 0), try rig.n.readTarget(&req, addr, buf[0..0]));
    // An address in the hole, a null pointer and one above the signed range.
    try testing.expectError(error.BadAddress, rig.n.readTarget(&req, addr + 5, &buf));
    try testing.expectError(error.BadAddress, rig.n.readTarget(&req, 0, &buf));
    try testing.expectError(error.BadAddress, rig.n.readTarget(&req, std.math.maxInt(u64) - 2, &buf));
    try rig.n.respond(req.id, .{ .errno = @backingInt(linux.E.ACCES) });
    try testing.expect(exitedWith(try rig.finish(), 0));
}

const Kill = struct {
    n: *const Notifier,
    pid: i32,
    id: u64,
    fn go(ctx: ?*anyopaque) void {
        const self: *Kill = @ptrCast(@alignCast(ctx.?));
        _ = linux.kill(self.pid, .KILL);
        waitInvalid(self.n, self.id) catch {};
    }
};

fn readWhileDying(after_open: bool) !void {
    try requireNotif();
    const prog = try buildRules(&[_]seccomp.Rule{.{ .sysno = .chdir, .action = .user_notif }}, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyChdir });
    errdefer rig.abort();
    const req = try next(&rig.n);
    var k: Kill = .{ .n = &rig.n, .pid = rig.pid, .id = req.id };
    const hooks: Notifier.ReadHooks = if (after_open)
        .{ .ctx = &k, .after_open = Kill.go }
    else
        .{ .ctx = &k, .after_read = Kill.go };
    var buf: [5]u8 = @splat(0xAA);
    // The target dies at the named step: no byte may reach the caller.
    try testing.expectError(error.TargetGone, rig.n.readTargetWith(&req, req.args[0], &buf, hooks));
    if (after_open) {
        try testing.expectEqualSlices(u8, &@as([5]u8, @splat(0xAA)), &buf); // nothing was read
    } else {
        try testing.expectEqualSlices(u8, &@as([5]u8, @splat(0)), &buf); // read, then wiped
    }
    // The answer to a dead target is a plain error, not a fault.
    try testing.expectError(error.TargetGone, rig.n.respond(req.id, .{ .value = 0 }));
    try testing.expectError(error.TargetGone, rig.n.addFd(req.id, 0, .{}));
    try testing.expect(linux.W.IFSIGNALED(try rig.finish()));
}

test "notify.readTarget: a target gone after /proc/<pid>/mem was opened yields no bytes" {
    try readWhileDying(true);
}

test "notify.readTarget: a target gone after the read is caught by the second idValid, and the bytes are wiped" {
    try readWhileDying(false);
}

// ── rule 2: CONTINUE is not a security decision ──────────────────────────────

var g_shared: *[2]u32 = undefined; // [0] supervisor has checked, [1] path swapped
var g_path: [8:0]u8 = undefined;

fn swapper() void {
    while (@atomicLoad(u32, &g_shared[0], .acquire) == 0) sleepMs(1);
    @memcpy(g_path[0..5], "/etc\x00");
    @atomicStore(u32, &g_shared[1], 1, .release);
}

fn bodyOpenSwap() u8 {
    @memcpy(g_path[0..5], "/usr\x00");
    const t = std.Thread.spawn(.{}, swapper, .{}) catch return 120;
    t.detach();
    const rc = linux.syscall4(
        .openat,
        @bitCast(@as(isize, linux.AT.FDCWD)),
        @intFromPtr(&g_path),
        @as(u32, @bitCast(linux.O{ .DIRECTORY = true })),
        0,
    );
    if (linux.errno(rc) != .SUCCESS) return 1;
    var link_path: [32]u8 = undefined;
    const lp = std.fmt.bufPrintSentinel(&link_path, "/proc/self/fd/{d}", .{rc}, 0) catch return 2;
    var out: [16]u8 = undefined;
    const n = linux.readlink(lp, &out, out.len);
    if (linux.errno(n) != .SUCCESS) return 3;
    if (std.mem.eql(u8, out[0..n], "/usr")) return 0;
    if (std.mem.eql(u8, out[0..n], "/etc")) return 50; // the swapped path was opened
    return 4;
}

fn checkThenSwap(emulate: bool) !u8 {
    try requireNotif();
    const m = linux.mmap(null, 4096, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED, .ANONYMOUS = true }, -1, 0);
    if (linux.errno(m) != .SUCCESS) return error.SkipZigTest;
    defer _ = linux.munmap(@ptrFromInt(m), 4096);
    g_shared = @ptrFromInt(m);
    g_shared.* = .{ 0, 0 };
    const prog = try buildRules(&[_]seccomp.Rule{.{ .sysno = .openat, .action = .user_notif }}, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyOpenSwap });
    errdefer rig.abort();
    const req = try next(&rig.n);
    var buf: [8]u8 = undefined;
    const got = try rig.n.readTarget(&req, req.args[1], &buf);
    // The check: the path the target named is /usr, which the policy allows.
    try testing.expectEqualStrings("/usr", std.mem.sliceTo(buf[0..got], 0));
    @atomicStore(u32, &g_shared[0], 1, .release);
    var i: u32 = 0;
    while (@atomicLoad(u32, &g_shared[1], .acquire) == 0) : (i += 1) {
        if (i > 2000) return error.SwapNeverHappened;
        sleepMs(1);
    }
    // Another thread of the target has rewritten the buffer after the check ...
    const again = try rig.n.readTarget(&req, req.args[1], &buf);
    try testing.expectEqualStrings("/etc", std.mem.sliceTo(buf[0..again], 0));
    // ... and the notification is still perfectly valid: idValid says nothing
    // about the CONTENTS of the target's memory.
    try testing.expect(rig.n.idValid(req.id));
    if (emulate) {
        // The supervisor does the call itself on the string it checked.
        const fd = linux.open("/usr", .{ .ACCMODE = .RDONLY, .DIRECTORY = true, .CLOEXEC = true }, 0);
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(fd));
        defer _ = linux.close(@intCast(fd));
        _ = rig.n.addFd(req.id, @intCast(fd), .{ .send = true }) catch |e| {
            if (e == error.InvalidArgument or e == error.Unsupported) return error.SkipZigTest;
            return e;
        };
    } else {
        try rig.n.respond(req.id, .unsafe_continue);
    }
    const st = try rig.finish();
    try testing.expect(linux.W.IFEXITED(st));
    return linux.W.EXITSTATUS(st);
}

test "notify rule 2: unsafe_continue lets a path swapped after the check through" {
    // The documented hole, shown: the supervisor approved /usr, the kernel opened /etc.
    try testing.expectEqual(@as(u8, 50), try checkThenSwap(false));
}

test "notify rule 2: emulating the call on the checked string holds against the same swap" {
    try testing.expectEqual(@as(u8, 0), try checkThenSwap(true));
}

// ── rule 3: the supervisor goes away ─────────────────────────────────────────

fn bodyEnosys() u8 {
    const rc1 = sys0(.getppid);
    const rc2 = sys0(.getppid);
    const enosys = -@as(isize, @backingInt(linux.E.NOSYS));
    return if (rc1 == enosys and rc2 == enosys) 0 else 1;
}

test "notify rule 3: closing the listener answers the pending call and every later one with ENOSYS" {
    try requireNotif();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyEnosys });
    errdefer rig.abort();
    _ = try next(&rig.n);
    // While the supervisor holds the notification the target stays suspended.
    sleepMs(150);
    try testing.expect(try stillRunning(rig.pid));
    rig.n.close();
    try testing.expect(exitedWith(try rig.finish(), 0));
}

test "notify rule 3: a supervisor that is killed has the same effect as one that closes" {
    try requireNotif();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyEnosys });
    errdefer rig.abort();
    // The real supervisor: a second process holding a copy.
    const rc = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    const spid: i32 = @intCast(@as(isize, @bitCast(rc)));
    if (spid == 0) {
        alarm(15);
        while (true) sleepMs(50);
    }
    errdefer {
        _ = linux.kill(spid, .KILL);
        _ = reap(spid) catch {};
    }
    rig.n.close(); // the test process lets go; the supervisor child keeps a copy
    sleepMs(200);
    try testing.expect(try stillRunning(rig.pid)); // still suspended: a holder exists
    _ = linux.kill(spid, .KILL);
    try testing.expect(linux.W.IFSIGNALED(try reap(spid)));
    try testing.expect(exitedWith(try rig.finish(), 0));
}

// ── rule 4: the target is interrupted or killed while it waits ───────────────

fn onUsr1(_: linux.SIG) callconv(.c) void {}

fn bodyInterrupted() u8 {
    var act: linux.Sigaction = .{
        .handler = .{ .handler = onUsr1 },
        .mask = linux.sigemptyset(),
        .flags = 0, // no SA_RESTART: the call returns EINTR
    };
    if (linux.errno(linux.sigaction(.USR1, &act, null)) != .SUCCESS) return 2;
    const rc = sys0(.getppid);
    return if (rc == -@as(isize, @backingInt(linux.E.INTR))) 0 else 1;
}

test "notify rule 4: a target interrupted by a signal leaves an invalid id; answering it is TargetGone" {
    try requireNotif();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyInterrupted });
    errdefer rig.abort();
    const req = try next(&rig.n);
    try testing.expect(rig.n.idValid(req.id));
    _ = linux.kill(rig.pid, .USR1);
    try waitInvalid(&rig.n, req.id);
    try testing.expectError(error.TargetGone, rig.n.respond(req.id, .{ .value = 7 }));
    try testing.expectError(error.TargetGone, rig.n.respond(req.id, .unsafe_continue));
    try testing.expect(exitedWith(try rig.finish(), 0));
}

fn bodySignalThenValue() u8 {
    var act: linux.Sigaction = .{
        .handler = .{ .handler = onUsr1 },
        .mask = linux.sigemptyset(),
        .flags = 0,
    };
    if (linux.errno(linux.sigaction(.USR1, &act, null)) != .SUCCESS) return 2;
    return if (sys0(.getppid) == 7) 0 else 1;
}

test "notify rule 4: with killable_recv a handled signal does not end the wait of a received notification" {
    try requireNotif();
    if (!kernelAtLeast(5, 19)) return error.SkipZigTest;
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodySignalThenValue, .listener = .{ .killable_recv = true } });
    errdefer rig.abort();
    const req = try next(&rig.n);
    _ = linux.kill(rig.pid, .USR1);
    sleepMs(100); // without the flag the call has returned EINTR by now (the test above)
    try testing.expect(rig.n.idValid(req.id));
    try rig.n.respond(req.id, .{ .value = 7 });
    try testing.expect(exitedWith(try rig.finish(), 0));
}

test "notify rule 4: a target killed while it waits: the id goes invalid, respond and addFd fail with TargetGone" {
    try requireNotif();
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    var rig = try Rig.start(prog, .{ .body = bodyEnosys });
    errdefer rig.abort();
    const req = try next(&rig.n);
    _ = linux.kill(rig.pid, .KILL);
    try waitInvalid(&rig.n, req.id);
    try testing.expectError(error.TargetGone, rig.n.respond(req.id, .{ .value = 0 }));
    try testing.expectError(error.TargetGone, rig.n.addFd(req.id, 0, .{}));
    try testing.expect(linux.W.IFSIGNALED(try rig.finish()));
    // Reaped: its /proc entry is gone too. The read says so, it does not guess.
    var b: [1]u8 = undefined;
    try testing.expectError(error.OpenFailed, rig.n.readTarget(&req, 0x1000, &b));
}

// ── handing the listener over ────────────────────────────────────────────────

fn bodyNothing() u8 {
    return 0;
}

test "notify: the hand-over trap — under a default of user_notif the target's own sendmsg deadlocks; pidfd_getfd gets out" {
    try requireNotif();
    // Everything is notified except what the child needs to finish.
    const prog = try buildRules(&[_]seccomp.Rule{
        .{ .sysno = .close, .action = .allow },
        .{ .sysno = .exit_group, .action = .allow },
    }, .user_notif);
    defer testing.allocator.free(prog);
    var rig = try Rig.fork(prog, .{ .body = bodyNothing });
    errdefer rig.abort();
    // The target installs its filter, then its sendmsg() is itself notified.
    var fd: i32 = -1;
    var i: u32 = 0;
    while (fd < 0) : (i += 1) {
        if (i > 3000) return error.ListenerNeverAppeared;
        fd = Notifier.findListenerFd(rig.pid, 64) orelse -1;
        if (fd < 0) sleepMs(1);
    }
    sleepMs(200);
    try testing.expect(try stillRunning(rig.pid)); // the deadlock: nobody can answer yet
    // The supervisor reaches in and takes the descriptor.
    rig.n = Notifier.takeFrom(rig.pid, fd) catch |e| switch (e) {
        error.TakeFailed => return error.SkipZigTest, // no ptrace permission here (Yama, container)
        else => return e,
    };
    const req = try next(&rig.n);
    try testing.expectEqual(sysNr(.sendmsg), req.nr);
    try rig.n.respond(req.id, .unsafe_continue); // the supervisor's own decision: let the hand-over happen
    rig.n.close();
    try rig.attach(); // the descriptor the target sent, now through the normal route
    try testing.expect(exitedWith(try rig.finish(), 0));
}

test "notify: findListenerFd finds nothing in a process without a listener" {
    try testing.expectEqual(@as(?i32, null), Notifier.findListenerFd(linux.getpid(), 64));
}

// ── TSYNC with a listener ────────────────────────────────────────────────────

var g_release = std.atomic.Value(bool).init(false);
var g_b_tid = std.atomic.Value(i32).init(0);
var g_b_done = std.atomic.Value(i32).init(0);
var g_allow_prog: []const root.SockFilter = &.{};

fn ownFilterWorker() void {
    seccomp.install(g_allow_prog) catch linux.exit_group(102);
    g_b_tid.store(linux.gettid(), .release);
    while (!g_release.load(.acquire)) sleepMs(1);
}

const SeccompFprog = extern struct { len: u16, filter: [*]const root.SockFilter };

fn childEsrch() void {
    alarm(10);
    root.noNewPrivs() catch linux.exit_group(101);
    const t = std.Thread.spawn(.{}, ownFilterWorker, .{}) catch linux.exit_group(120);
    t.detach();
    while (g_b_tid.load(.acquire) == 0) sleepMs(1);
    // The kernel refuses TSYNC together with NEW_LISTENER unless TSYNC_ESRCH is
    // set too (the descriptor and a failing thread's tid would share the return
    // value): the module must always set it.
    const fprog = SeccompFprog{ .len = @intCast(g_allow_prog.len), .filter = g_allow_prog.ptr };
    const raw = linux.syscall3(
        .seccomp,
        linux.SECCOMP.SET_MODE_FILTER,
        linux.SECCOMP.FILTER_FLAG.NEW_LISTENER | linux.SECCOMP.FILTER_FLAG.TSYNC,
        @intFromPtr(&fprog),
    );
    if (linux.errno(raw) != .INVAL) linux.exit_group(110);
    // With it the failure is an error, and no filter was installed anywhere.
    const r = seccomp.installListener(g_allow_prog, .{ .tsync = true });
    if (r) |_| linux.exit_group(111) else |e| if (e != error.ThreadSyncFailed) linux.exit_group(112);
    g_release.store(true, .release);
    linux.exit_group(0);
}

/// `uname` release is at least `major.minor`.
fn kernelAtLeast(major: u32, minor: u32) bool {
    var u: linux.utsname = undefined;
    if (linux.errno(linux.uname(&u)) != .SUCCESS) return false;
    var it = std.mem.tokenizeAny(u8, std.mem.sliceTo(&u.release, 0), ".-+");
    const a = std.fmt.parseInt(u32, it.next() orelse return false, 10) catch return false;
    const b = std.fmt.parseInt(u32, it.next() orelse return false, 10) catch return false;
    return a > major or (a == major and b >= minor);
}

test "notify: TSYNC with a listener fails with ThreadSyncFailed (ESRCH) when a thread has its own filter" {
    try requireNotif();
    if (!kernelAtLeast(5, 7)) return error.SkipZigTest; // TSYNC_ESRCH
    const prog = try buildRules(&.{}, .allow);
    defer testing.allocator.free(prog);
    g_allow_prog = prog;
    const rc = linux.fork();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(rc));
    if (rc == 0) childEsrch();
    const pid: i32 = @intCast(@as(isize, @bitCast(rc)));
    const st = try reap(pid);
    if (exitedWith(st, 120)) return error.SkipZigTest; // no threads here
    try testing.expect(linux.W.IFEXITED(st));
    try testing.expectEqual(@as(u8, 0), linux.W.EXITSTATUS(st));
}

fn tsyncWorker() void {
    while (!g_release.load(.acquire)) sleepMs(1);
    // This thread never installed anything: only TSYNC puts the filter on it.
    const rc = sys0(.getppid);
    g_b_done.store(if (rc == 4242) 1 else -1, .release);
    g_b_tid.store(linux.gettid(), .release);
}

fn preSpawnWorker() void {
    root.noNewPrivs() catch linux.exit_group(101);
    const t = std.Thread.spawn(.{}, tsyncWorker, .{}) catch linux.exit_group(120);
    t.detach();
}

fn bodyTsync() u8 {
    g_release.store(true, .release);
    var i: u32 = 0;
    while (g_b_done.load(.acquire) == 0) : (i += 1) {
        if (i > 5000) return 1;
        sleepMs(1);
    }
    return if (g_b_done.load(.acquire) == 1) 0 else 2;
}

test "notify: TSYNC puts the listener's filter on a thread that existed before, which then shows up with its own tid" {
    try requireNotif();
    g_release.store(false, .release);
    g_b_done.store(0, .release);
    const prog = try buildRules(&notify_getppid, .allow);
    defer testing.allocator.free(prog);
    // The worker's result lives in the child's memory; the exit code carries it.
    var rig = Rig.start(prog, .{ .pre = preSpawnWorker, .body = bodyTsync, .listener = .{ .tsync = true } }) catch |e| return e;
    errdefer rig.abort();
    const req = try next(&rig.n);
    try testing.expectEqual(sysNr(.getppid), req.nr);
    // The notifying thread is the worker, not the thread that installed the filter.
    try testing.expect(req.pid != @as(u32, @intCast(rig.pid)));
    try rig.n.respond(req.id, .{ .value = 4242 });
    const st = try rig.finish();
    if (exitedWith(st, 120)) return error.SkipZigTest;
    try testing.expect(exitedWith(st, 0));
}
