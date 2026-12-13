// SPDX-License-Identifier: MIT

//! Live interop of `seccomp.notify` with libseccomp's user-notification API
//! (`seccomp_notify_alloc/receive/respond/id_valid/fd`, SCMP_ACT_NOTIFY),
//! driven through the public API by `tools/c_oracle/noracle.c`. Run by
//! `tools/interop.zig` after its filter families. libseccomp is LGPL-2.1:
//! noracle is written from `seccomp.h` and the man pages only.
//!
//! Both directions, so each side is judged by the other:
//!
//!   - **lib target, our supervisor.** noracle loads a libseccomp filter that
//!     notifies getppid(); this module's `Notifier` takes its listener (the
//!     hand-over route `findListenerFd` + `takeFrom`), receives, and answers with
//!     a value, an errno and CONTINUE; noracle reports what its call returned.
//!   - **our target, lib supervisor.** A forked child installs this module's
//!     filter (`installListener`); noracle takes the listener with
//!     pidfd_getfd, receives with `seccomp_notify_receive`, checks
//!     `seccomp_notify_id_valid`, answers with `seccomp_notify_respond`.
//!   - **a target that died** while it waited, both ways: the id is invalid
//!     and a late answer fails with ENOENT / `error.TargetGone` on both sides.
//!   - **the ABI**: struct sizes and the action word of `SCMP_ACT_NOTIFY`
//!     against `Action.user_notif`'s.
//!
//! Needs libseccomp's headers and `libseccomp.so` (see interop.zig); no skip.

const std = @import("std");
const sandbox = @import("sandbox");
const seccomp = sandbox.seccomp;
const notify = seccomp.notify;
const linux = std.os.linux;

const scratch = ".zig-cache/interop-sandbox";
const oracle_c = "modules/sandbox/tools/c_oracle/noracle.c";

var failures: usize = 0;
var checks: usize = 0;

fn check(ok: bool, comptime fmt: []const u8, args: anytype) void {
    checks += 1;
    if (!ok) {
        failures += 1;
        std.debug.print("MISMATCH notify: " ++ fmt ++ "\n", args);
    }
}

fn buildNoracle(gpa: std.mem.Allocator, io: std.Io) ![]const u8 {
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, scratch);
    const c_src = try cwd.readFileAlloc(io, oracle_c, gpa, .limited(1 << 20));
    defer gpa.free(c_src);
    var h: [8]u8 = undefined;
    std.mem.writeInt(u64, &h, std.hash.Wyhash.hash(0, c_src), .little);
    const stamp_hex = std.fmt.bytesToHex(h, .lower);
    const exe = scratch ++ "/noracle";
    const stamp_path = scratch ++ "/noracle.stamp";
    if (cwd.readFileAlloc(io, stamp_path, gpa, .limited(64))) |old| {
        defer gpa.free(old);
        if (std.mem.eql(u8, old, &stamp_hex)) if (cwd.access(io, exe, .{})) return exe else |_| {};
    } else |_| {}
    std.debug.print("interop-sandbox: building noracle with zig cc against the system libseccomp ...\n", .{});
    const r = try std.process.run(gpa, io, .{ .argv = &.{ "zig", "cc", "-O2", oracle_c, "-lseccomp", "-o", exe } });
    defer gpa.free(r.stdout);
    defer gpa.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) {
        std.debug.print("interop-sandbox: zig cc failed (libseccomp-dev installed?):\n{s}\n", .{r.stderr});
        return error.NoReference;
    }
    try cwd.writeFile(io, .{ .sub_path = stamp_path, .data = &stamp_hex });
    return exe;
}

/// noracle behind two pipes: lines in, lines out.
const Proc = struct {
    io: std.Io,
    child: std.process.Child,
    rbuf: [4096]u8 = undefined,
    wbuf: [256]u8 = undefined,
    r: std.Io.File.Reader = undefined,
    w: std.Io.File.Writer = undefined,
    reaped: bool = false,

    fn spawn(p: *Proc, argv: []const []const u8) !void {
        p.child = try std.process.spawn(p.io, .{ .argv = argv, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit });
        p.r = p.child.stdout.?.readerStreaming(p.io, &p.rbuf);
        p.w = p.child.stdin.?.writerStreaming(p.io, &p.wbuf);
    }

    fn pid(p: *const Proc) i32 {
        return p.child.id.?;
    }

    fn line(p: *Proc) ![]const u8 {
        return (try p.r.interface.takeDelimiter('\n')) orelse error.EndOfStream;
    }

    fn send(p: *Proc, text: []const u8) !void {
        try p.w.interface.writeAll(text);
        try p.w.interface.flush();
    }

    fn finish(p: *Proc) void {
        if (p.child.stdin) |f| f.close(p.io);
        p.child.stdin = null;
        if (!p.reaped) _ = p.child.wait(p.io) catch {};
        p.reaped = true;
    }
};

/// The integer after `key` in `line` ("rc=0 id_valid=..." / "FD 7").
fn num(line: []const u8, key: []const u8) !i64 {
    const at = std.mem.find(u8, line, key) orelse return error.MissingField;
    var end = at + key.len;
    const start = end;
    while (end < line.len and (line[end] == '-' or line[end] == 'x' or std.ascii.isHex(line[end]))) end += 1;
    return std.fmt.parseInt(i64, line[start..end], 0);
}

const getppid_nr: i32 = @intCast(@backingInt(linux.SYS.getppid));
const audit_arch: u32 = 62 | 0x8000_0000 | 0x4000_0000;

const Variant = enum { value, errno, @"continue" };

fn sleepMs(ms: u32) void {
    var ts = linux.timespec{ .sec = @intCast(ms / 1000), .nsec = @intCast((ms % 1000) * 1_000_000) };
    _ = linux.nanosleep(&ts, null);
}

fn ourPid() i32 {
    return linux.getpid();
}

// ── lib target, our supervisor ───────────────────────────────────────────────

fn libTarget(io: std.Io, exe: []const u8, v: ?Variant) !void {
    var t: Proc = .{ .io = io, .child = undefined };
    try t.spawn(&.{ exe, "target" });
    defer t.finish();
    const l = try t.line();
    const fd: i32 = @intCast(try num(l, "FD "));
    const pid = t.pid();
    check(notify.Notifier.findListenerFd(pid, 64) == fd, "findListenerFd {?d} != libseccomp's seccomp_notify_fd {d}", .{ notify.Notifier.findListenerFd(pid, 64), fd });
    var n = notify.Notifier.takeFrom(pid, fd) catch |e| {
        check(false, "takeFrom: {t}", .{e});
        return;
    };
    defer n.close();
    switch (try n.wait(5000)) {
        .notification => {},
        else => {
            check(false, "no notification from the libseccomp filter", .{});
            return;
        },
    }
    const req = try n.recv();
    check(req.nr == getppid_nr, "nr {d} != getppid {d}", .{ req.nr, getppid_nr });
    check(req.pid == @as(u32, @intCast(pid)), "pid {d} != {d}", .{ req.pid, pid });
    check(req.arch == audit_arch, "arch 0x{x}", .{req.arch});
    check(std.mem.eql(u64, &req.args, &[6]u64{ 1, 2, 3, 4, 5, 6 }), "args {any}", .{req.args});
    check(n.idValid(req.id), "id not valid right after recv", .{});
    if (v) |variant| {
        const reply: notify.Reply = switch (variant) {
            .value => .{ .value = 4242 },
            .errno => .{ .errno = 13 },
            .@"continue" => .unsafe_continue,
        };
        try n.respond(req.id, reply);
        const rl = try t.line();
        const rc = try num(rl, "RC ");
        const want: i64 = switch (variant) {
            .value => 4242,
            .errno => -13,
            .@"continue" => ourPid(), // getppid() of noracle is this process
        };
        check(rc == want, "lib target saw {d} after our {t} reply, want {d}", .{ rc, variant, want });
        // A second answer to the same id: gone on both sides.
        sleepMs(100);
        check(!n.idValid(req.id), "id still valid after the target left", .{});
        check(if (n.respond(req.id, .{ .value = 1 })) |_| false else |e| e == error.TargetGone, "second respond not TargetGone", .{});
    } else {
        // Killed while it waits.
        _ = linux.kill(pid, .KILL);
        _ = t.child.wait(io) catch {};
        t.reaped = true;
        var gone = false;
        var i: u32 = 0;
        while (i < 1000) : (i += 1) {
            if (!n.idValid(req.id)) {
                gone = true;
                break;
            }
            sleepMs(1);
        }
        check(gone, "id stays valid after the libseccomp target was killed", .{});
        check(if (n.respond(req.id, .{ .value = 1 })) |_| false else |e| e == error.TargetGone, "respond to a dead target not TargetGone", .{});
    }
}

// ── our target, lib supervisor ───────────────────────────────────────────────

fn childCode(v: ?Variant, parent: i32) u8 {
    const rc: isize = @bitCast(linux.syscall6(.getppid, 1, 2, 3, 4, 5, 6));
    return switch (v orelse return 0) {
        .value => if (rc == 4242) 0 else 1,
        .errno => if (rc == -13) 0 else 1,
        .@"continue" => if (rc == parent) 0 else 1,
    };
}

fn ourTarget(gpa: std.mem.Allocator, io: std.Io, exe: []const u8, v: ?Variant) !void {
    const rules = [_]seccomp.Rule{.{ .sysno = .getppid, .action = .user_notif }};
    const prog = try seccomp.buildRules(gpa, &rules, .allow);
    defer gpa.free(prog);
    var p: [2]i32 = undefined;
    if (linux.errno(linux.pipe2(&p, .{ .CLOEXEC = true })) != .SUCCESS) return error.PipeFailed;
    defer _ = linux.close(p[0]);
    const parent = ourPid();
    const frc = linux.fork();
    if (linux.errno(frc) != .SUCCESS) return error.ForkFailed;
    if (frc == 0) {
        // The target: raw syscalls only from here on.
        _ = linux.prctl(@backingInt(linux.PR.SET_PTRACER), @bitCast(@as(isize, -1)), 0, 0, 0);
        sandbox.noNewPrivs() catch linux.exit_group(101);
        const n = seccomp.installListener(prog, .{}) catch linux.exit_group(102);
        var fdb: [4]u8 = undefined;
        std.mem.writeInt(i32, &fdb, n.fd, .little);
        _ = linux.write(p[1], &fdb, 4);
        _ = linux.close(p[1]);
        linux.exit_group(@intCast(childCode(v, parent)));
    }
    const tpid: i32 = @intCast(@as(isize, @bitCast(frc)));
    _ = linux.close(p[1]);
    var reaped = false;
    defer if (!reaped) {
        _ = linux.kill(tpid, .KILL);
        var st: i32 = 0;
        _ = linux.waitpid(tpid, &st, 0);
    };
    var fdb: [4]u8 = undefined;
    if (linux.read(p[0], &fdb, 4) != 4) {
        check(false, "our target did not report its listener", .{});
        return;
    }
    const fd = std.mem.readInt(i32, &fdb, .little);
    var s: Proc = .{ .io = io, .child = undefined };
    var fdarg: [16]u8 = undefined;
    var pidarg: [16]u8 = undefined;
    try s.spawn(&.{ exe, "super", try std.fmt.bufPrint(&pidarg, "{d}", .{tpid}), try std.fmt.bufPrint(&fdarg, "{d}", .{fd}) });
    defer s.finish();
    const l = try s.line();
    check((try num(l, "rc=")) == 0, "seccomp_notify_receive: {s}", .{l});
    check((try num(l, "id_valid=")) == 0, "seccomp_notify_id_valid not 0 right after receive: {s}", .{l});
    check((try num(l, "nr=")) == getppid_nr, "libseccomp saw nr {s}", .{l});
    check((try num(l, "pid=")) == tpid, "libseccomp saw pid {s}", .{l});
    check((try num(l, "arch=")) == audit_arch, "libseccomp saw arch {s}", .{l});
    check(std.mem.endsWith(u8, l, "args=1,2,3,4,5,6"), "libseccomp saw args {s}", .{l});
    if (v) |variant| {
        try s.send(switch (variant) {
            .value => "value 4242\n",
            .errno => "errno 13\n",
            .@"continue" => "continue\n",
        });
        check((try num(try s.line(), "rc=")) == 0, "seccomp_notify_respond failed", .{});
        var st: i32 = 0;
        _ = linux.waitpid(tpid, &st, 0);
        reaped = true;
        check(linux.W.IFEXITED(@bitCast(st)) and linux.W.EXITSTATUS(@bitCast(st)) == 0, "our target saw the wrong result after libseccomp's {t} reply (status 0x{x})", .{ variant, st });
        check((try num(try s.line(), "VALID_AFTER ")) == -2, "id_valid after the target left is not -ENOENT", .{});
        const l2 = try s.line();
        // libseccomp: a failed ioctl is -ECANCELED, the cause is errno (its man page).
        check((try num(l2, "rc=")) == -125 and (try num(l2, "errno=")) == 2, "a second seccomp_notify_respond is not ENOENT: {s}", .{l2});
    } else {
        try s.send("dead\n");
        _ = linux.kill(tpid, .KILL);
        var st: i32 = 0;
        _ = linux.waitpid(tpid, &st, 0);
        reaped = true;
        try s.send("go\n");
        check((try num(try s.line(), "VALID_DEAD ")) == -2, "id_valid of a killed target is not -ENOENT", .{});
        const l2 = try s.line();
        check((try num(l2, "rc=")) == -125 and (try num(l2, "errno=")) == 2, "seccomp_notify_respond to a killed target is not ENOENT: {s}", .{l2});
    }
}

// ── the ABI ──────────────────────────────────────────────────────────────────

fn abi(gpa: std.mem.Allocator, io: std.Io, exe: []const u8) !void {
    var s: Proc = .{ .io = io, .child = undefined };
    try s.spawn(&.{ exe, "sizes" });
    defer s.finish();
    const l = try s.line();
    check((try num(l, "notif=")) == @sizeOf(linux.SECCOMP.notif), "struct seccomp_notif: {s} vs ours {d}", .{ l, @sizeOf(linux.SECCOMP.notif) });
    check((try num(l, "resp=")) == @sizeOf(linux.SECCOMP.notif_resp), "struct seccomp_notif_resp: {s}", .{l});
    check((try num(l, "data=")) == @sizeOf(linux.SECCOMP.data), "struct seccomp_data: {s}", .{l});
    const act: u32 = @intCast(try num(l, "act="));
    // SCMP_ACT_NOTIFY is the word our `.user_notif` compiles to.
    const prog = try seccomp.build(gpa, &.{.exit_group}, .user_notif);
    defer gpa.free(prog);
    var found = false;
    for (prog) |insn| {
        if (insn.code == (sandbox.bpf.ret | sandbox.bpf.k) and insn.k == act) found = true;
    }
    check(found, "Action.user_notif does not compile to SCMP_ACT_NOTIFY 0x{x}", .{act});
    if (notify.kernelSizes()) |ks| check(ks.notif >= @sizeOf(linux.SECCOMP.notif), "kernel notif size {d}", .{ks.notif});
}

/// Runs every scenario; the number of mismatches.
pub fn run(gpa: std.mem.Allocator, io: std.Io) !usize {
    if (!seccomp.actionAvailable(.user_notif)) {
        std.debug.print("interop-sandbox: this kernel has no SECCOMP_RET_USER_NOTIF; notification interop skipped\n", .{});
        return 0;
    }
    const exe = try buildNoracle(gpa, io);
    failures = 0;
    checks = 0;
    try abi(gpa, io, exe);
    for ([_]?Variant{ .value, .errno, .@"continue", null }) |v| {
        try libTarget(io, exe, v);
        try ourTarget(gpa, io, exe, v);
    }
    std.debug.print("notify interop: {d} checks, {d} mismatches\n", .{ checks, failures });
    return failures;
}
