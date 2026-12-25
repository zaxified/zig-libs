// SPDX-License-Identifier: MIT

//! Linux process spawning with `clone(CLONE_VM | CLONE_VFORK)` instead of
//! `fork()` — what musl's and glibc's `posix_spawn`, Go's `os/exec` and Rust's
//! `std::process` do.
//!
//! Why: Zig 0.17's `std.process.spawn` forks, and `fork` copies the parent's
//! page tables, so a spawn costs time proportional to the parent's mapped
//! memory — measured 2026-10-20: 0.65 ms at 0 MiB, 7.5 ms at 128 MiB, 31 ms at
//! 512 MiB per `/bin/true`, against a flat ~0.6 ms for Go and Rust; with 8
//! threads spawning, the page-table copies also serialise on the mm lock (5×
//! Go). A `CLONE_VM` child shares the parent's memory until it execs, and
//! `CLONE_VFORK` suspends the parent until then, so nothing is copied.
//!
//! The child shares memory with the parent, so the rules musl's posix_spawn
//! follows apply here too (the structure of `child` below is ported from musl
//! 1.2.5 `src/process/posix_spawn.c`, MIT — see ../NOTICE):
//!
//!   * everything the child needs (argv, envp, the PATH-search buffer, its
//!     stack) is allocated by the parent BEFORE the clone; the child allocates
//!     nothing, takes no lock and touches no thread-local (it runs on the
//!     parent's TLS pointer);
//!   * all signals are blocked across the clone, and the child resets every
//!     signal that has a handler to `SIG_DFL` before restoring the mask — a
//!     parent handler must never run in the child while memory is shared;
//!   * the child reports a failure as a code on a CLOEXEC pipe and exits; on
//!     success `execve` closes the pipe, so the parent learns the outcome as
//!     soon as `clone` returns (the vfork parent resumes only after exec/exit).
//!
//! The steps run in `std.process.spawn`'s order and map errors to the same
//! `std.process.SpawnError` values, so a caller cannot tell the two apart
//! except by speed.

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const posix = std.posix;

/// Whether this target uses the clone spawner (otherwise callers keep std's).
pub const supported = builtin.os.tag == .linux and
    (builtin.cpu.arch == .x86_64 or builtin.cpu.arch == .aarch64);

pub const Stdio = union(enum) {
    inherit,
    close,
    /// `/dev/null`, opened by `spawn` for the duration of the call.
    ignore,
    /// dup2'd onto the stream (the caller keeps and closes it).
    fd: posix.fd_t,
};

pub const Options = struct {
    argv: []const []const u8,
    /// Changed in the child before anything else; relative argv[0] (with a
    /// `/`) then resolves against it, as with std.
    cwd: ?[]const u8 = null,
    /// The child's environment block entries (`KEY=VALUE`); argv[0] is
    /// searched on `search_path` (the PARENT's PATH, as std does).
    env: []const []const u8,
    search_path: []const u8,
    stdin: Stdio = .inherit,
    stdout: Stdio = .inherit,
    stderr: Stdio = .inherit,
    /// CLOEXEC is cleared on these in the child (same fd numbers).
    pass_fds: []const posix.fd_t = &.{},
    uid: ?posix.uid_t = null,
    gid: ?posix.gid_t = null,
    pgid: ?posix.pid_t = null,
    /// Start the child with an empty signal mask (Go's `os/exec`, Rust's
    /// `Command`) instead of the spawning thread's current one.
    reset_signal_mask: bool = true,
    /// `setsid(2)` in the child.
    setsid: bool = false,
    /// `umask(2)` in the child (the clone shares no `CLONE_FS`, so the
    /// parent's mask is untouched).
    umask: ?u32 = null,
    /// `prctl(PR_SET_PDEATHSIG)` in the child, after the credential changes.
    /// 0 and numbers above the last signal are refused (`error.Unexpected`).
    parent_death_signal: ?u8 = null,
    /// The pid the child must still see as its parent when it has set
    /// `parent_death_signal`; null = the calling process. For tests only.
    expected_parent: ?posix.pid_t = null,
    /// `prctl(PR_SET_NO_NEW_PRIVS)` in the child.
    no_new_privs: bool = false,
    /// `landlock_restrict_self` in the child on this ruleset (the caller's
    /// descriptor, which the child does not pass on unless it is in `pass_fds`).
    landlock_ruleset_fd: ?posix.fd_t = null,
    /// Its flags; non-zero without a ruleset is `error.Unexpected`.
    landlock_restrict_flags: u32 = 0,
    /// Where to store a pidfd for the child (`CLONE_PIDFD`, Linux 5.2): taken
    /// atomically with the clone, so it names this very process and no other
    /// whatever happens to the pid. Set to -1 when the kernel has none; the
    /// caller owns the descriptor on success.
    pidfd: ?*posix.fd_t = null,
};

pub const Error = std.process.SpawnError;

/// The failures the child can report, as a small code on the pipe.
const ChildErr = enum(u32) {
    ok = 0,
    access_denied,
    permission_denied,
    file_not_found,
    not_dir,
    is_dir,
    invalid_exe,
    file_system,
    file_busy,
    system_resources,
    process_fd_quota,
    system_fd_quota,
    name_too_long,
    sym_link_loop,
    bad_path_name,
    resource_limit,
    operation_unsupported,
    invalid_user_id,
    invalid_process_group_id,
    process_already_exec,
    unexpected,

    fn toError(c: ChildErr) Error {
        return switch (c) {
            .ok, .unexpected => error.Unexpected,
            .access_denied => error.AccessDenied,
            .permission_denied => error.PermissionDenied,
            .file_not_found => error.FileNotFound,
            .not_dir => error.NotDir,
            .is_dir => error.IsDir,
            .invalid_exe => error.InvalidExe,
            .file_system => error.FileSystem,
            .file_busy => error.FileBusy,
            .system_resources => error.SystemResources,
            .process_fd_quota => error.ProcessFdQuotaExceeded,
            .system_fd_quota => error.SystemFdQuotaExceeded,
            .name_too_long => error.NameTooLong,
            .sym_link_loop => error.SymLinkLoop,
            .bad_path_name => error.BadPathName,
            .resource_limit => error.ResourceLimitReached,
            .operation_unsupported => error.OperationUnsupported,
            .invalid_user_id => error.InvalidUserId,
            .invalid_process_group_id => error.InvalidProcessGroupId,
            .process_already_exec => error.ProcessAlreadyExec,
        };
    }
};

/// What the child reads — prepared entirely by the parent, in parent memory
/// the suspended parent does not touch until the child has exec'd or exited.
const ChildArgs = struct {
    err_fd: posix.fd_t,
    cwd: ?[*:0]const u8,
    argv: [*:null]?[*:0]const u8,
    envp: [*:null]?[*:0]const u8,
    arg0: []const u8,
    search_path: []const u8,
    /// The child builds PATH candidates here (never on the parent's stack).
    path_buf: *[posix.PATH_MAX]u8,
    stdio_src: [3]posix.fd_t, // -1 = no dup2
    stdio_close: [3]bool,
    pass_fds: []const posix.fd_t,
    uid: ?posix.uid_t,
    gid: ?posix.gid_t,
    pgid: ?posix.pid_t,
    old_mask: linux.sigset_t,
    reset_signal_mask: bool,
    setsid: bool,
    umask: ?u32,
    parent_death_signal: ?u8,
    /// Read by the parent before the clone.
    parent_pid: posix.pid_t,
    no_new_privs: bool,
    /// The parent's copy of the ruleset descriptor (CLOEXEC, above every
    /// number the steps before it touch); -1 = none.
    ruleset_fd: posix.fd_t,
    /// The caller's descriptor, to be closed on exec; -1 = leave it.
    ruleset_cloexec: posix.fd_t,
    restrict_flags: u32,
};

/// The kernel's `struct sigaction` for rt_sigaction on x86_64 and aarch64
/// (handler, flags, restorer, mask) — used raw so the child can walk every
/// signal number without std's typed wrapper. Layout-agnostic in practice:
/// only `handler` (offset 0) is read, the buffer is at least the kernel's
/// size, and an all-zero struct means SIG_DFL with no flags.
const KSigaction = extern struct {
    handler: usize,
    flags: c_ulong,
    restorer: usize,
    mask: u64,
};

/// The child uses well under 1 KiB of it (PATH candidates live in
/// `path_buf`, not on the stack). There is no guard page — the review of
/// 2026-10-20 measured the frames, so an overflow is not reachable.
const child_stack_size = 64 * 1024;

/// Spawn `opts.argv` and return the child's pid. On error no child is left
/// running (a child that failed before exec is reaped here).
pub fn spawn(gpa: std.mem.Allocator, opts: Options) Error!posix.pid_t {
    comptime std.debug.assert(supported);
    if (opts.argv.len == 0) return error.FileNotFound;
    if (opts.parent_death_signal) |s| {
        if (s == 0 or s >= linux.NSIG) return error.Unexpected;
    }
    if (opts.landlock_ruleset_fd == null and opts.landlock_restrict_flags != 0) return error.Unexpected;
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const argv = try arena.allocSentinel(?[*:0]const u8, opts.argv.len, null);
    for (opts.argv, 0..) |a, i| argv[i] = (try arena.dupeSentinel(u8, a, 0)).ptr;
    const envp = try arena.allocSentinel(?[*:0]const u8, opts.env.len, null);
    for (opts.env, 0..) |e, i| envp[i] = (try arena.dupeSentinel(u8, e, 0)).ptr;
    const cwd: ?[*:0]const u8 = if (opts.cwd) |c| (try arena.dupeSentinel(u8, c, 0)).ptr else null;
    const path_buf = try arena.create([posix.PATH_MAX]u8);
    const stack = try gpa.alignedAlloc(u8, .@"16", child_stack_size);
    defer gpa.free(stack);

    // /dev/null for `.ignore`, opened once (≥ 3, CLOEXEC).
    var dev_null: posix.fd_t = -1;
    defer if (dev_null >= 0) closeFd(dev_null);
    if (opts.stdin == .ignore or opts.stdout == .ignore or opts.stderr == .ignore) {
        const rc = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDWR, .CLOEXEC = true }, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => dev_null = @intCast(rc),
            .NODEV => return error.NoDevice,
            .MFILE => return error.ProcessFdQuotaExceeded,
            .NFILE => return error.SystemFdQuotaExceeded,
            .ACCES => return error.AccessDenied,
            .PERM => return error.PermissionDenied,
            .NOENT => return error.FileNotFound,
            .NOMEM => return error.SystemResources,
            else => return error.Unexpected,
        }
        dev_null = try liftFd(dev_null);
    }

    // A dup2 source below 3 could be overwritten by an earlier dup2 in the
    // child (e.g. a pipe that landed on fd 1 because the parent had closed
    // it); move such fds out of the way first. The copies are closed on exit.
    var lifted: [3]posix.fd_t = .{ -1, -1, -1 };
    defer for (lifted) |fd| if (fd >= 0) closeFd(fd);
    var args: ChildArgs = .{
        .err_fd = -1,
        .cwd = cwd,
        .argv = argv.ptr,
        .envp = envp.ptr,
        .arg0 = opts.argv[0],
        .search_path = opts.search_path,
        .path_buf = path_buf,
        .stdio_src = .{ -1, -1, -1 },
        .stdio_close = .{ false, false, false },
        .pass_fds = opts.pass_fds,
        .uid = opts.uid,
        .gid = opts.gid,
        .pgid = opts.pgid,
        .old_mask = linux.sigfillset(), // overwritten below; never garbage
        .reset_signal_mask = opts.reset_signal_mask,
        .setsid = opts.setsid,
        .umask = opts.umask,
        .parent_death_signal = opts.parent_death_signal,
        .parent_pid = opts.expected_parent orelse linux.getpid(),
        .no_new_privs = opts.no_new_privs,
        .ruleset_fd = -1,
        .ruleset_cloexec = -1,
        .restrict_flags = opts.landlock_restrict_flags,
    };
    for ([_]Stdio{ opts.stdin, opts.stdout, opts.stderr }, 0..) |s, i| switch (s) {
        .inherit => {},
        .close => args.stdio_close[i] = true,
        .ignore => args.stdio_src[i] = dev_null,
        .fd => |fd| {
            if (fd < 3 and fd != @as(posix.fd_t, @intCast(i))) {
                // One syscall, no intermediate fd to leak on failure.
                lifted[i] = try dupCloexecAbove(fd, 3);
                args.stdio_src[i] = lifted[i];
            } else args.stdio_src[i] = fd;
        },
    };

    // The child gets its own copy of the ruleset descriptor, above the stdio
    // targets and above every `pass_fds` number, so no step before the
    // restriction can put something else there.
    defer if (args.ruleset_fd >= 0) closeFd(args.ruleset_fd);
    if (opts.landlock_ruleset_fd) |fd| {
        var min: posix.fd_t = 3;
        var listed = false;
        for (opts.pass_fds) |p| {
            min = @max(min, p +| 1);
            if (p == fd) listed = true;
        }
        args.ruleset_fd = try dupCloexecAbove(fd, min);
        // The caller's own descriptor must not reach the program unasked. One
        // of 0..2 that a stdio setting replaces or closes is not ours to mark.
        const replaced = fd < 3 and fd >= 0 and
            (args.stdio_close[@intCast(fd)] or args.stdio_src[@intCast(fd)] >= 0);
        if (!listed and !replaced) args.ruleset_cloexec = fd;
    }

    // The error pipe; its write end must not be one of 0..2 either.
    var ep: [2]posix.fd_t = undefined;
    switch (linux.errno(linux.pipe2(&ep, .{ .CLOEXEC = true }))) {
        .SUCCESS => {},
        .MFILE => return error.ProcessFdQuotaExceeded,
        .NFILE => return error.SystemFdQuotaExceeded,
        else => return error.Unexpected,
    }
    defer closeFd(ep[0]);
    ep[1] = liftFd(ep[1]) catch |e| {
        closeFd(ep[1]);
        return e;
    };
    args.err_fd = ep[1];

    // Block every signal across the clone (restored in both processes).
    const all = linux.sigfillset();
    if (linux.errno(linux.sigprocmask(linux.SIG.SETMASK, &all, &args.old_mask)) != .SUCCESS) {
        closeFd(ep[1]);
        return error.Unexpected;
    }
    const base_flags = linux.CLONE.VM | linux.CLONE.VFORK | @as(u32, @backingInt(linux.SIG.CHLD));
    var pidfd: posix.fd_t = -1;
    var rc = linux.clone(
        childMain,
        @intFromPtr(stack.ptr) + stack.len,
        if (opts.pidfd != null) base_flags | linux.CLONE.PIDFD else base_flags,
        @intFromPtr(&args),
        if (opts.pidfd != null) &pidfd else null,
        0,
        null,
    );
    // A kernel older than 5.2 refuses the flag with EINVAL: spawn without it.
    if (opts.pidfd != null and linux.errno(rc) == .INVAL) {
        pidfd = -1;
        rc = linux.clone(childMain, @intFromPtr(stack.ptr) + stack.len, base_flags, @intFromPtr(&args), null, 0, null);
    }
    _ = linux.sigprocmask(linux.SIG.SETMASK, &args.old_mask, null);
    closeFd(ep[1]);
    const pid: posix.pid_t = switch (linux.errno(rc)) {
        .SUCCESS => @intCast(@as(isize, @bitCast(rc))),
        .AGAIN, .NOMEM => return error.SystemResources,
        .NOSYS => return error.OperationUnsupported,
        else => return error.Unexpected,
    };

    // The child has exec'd (pipe closed by CLOEXEC → 0 bytes) or exited
    // after writing its code.
    var code: u32 = 0;
    const n = readAll(ep[0], std.mem.asBytes(&code));
    if (n == @sizeOf(u32)) {
        if (pidfd >= 0) closeFd(pidfd);
        var status: i32 = 0;
        while (true) switch (linux.errno(linux.wait4(pid, &status, 0, null))) {
            .INTR => continue,
            else => break,
        };
        const c = std.enums.fromInt(ChildErr, code) orelse .unexpected;
        return c.toError();
    }
    if (opts.pidfd) |out| out.* = pidfd;
    return pid;
}

fn closeFd(fd: posix.fd_t) void {
    _ = linux.close(fd);
}

fn readAll(fd: posix.fd_t, buf: []u8) usize {
    var got: usize = 0;
    while (got < buf.len) {
        const rc = linux.read(fd, buf[got..].ptr, buf.len - got);
        switch (linux.errno(rc)) {
            .SUCCESS => {
                if (rc == 0) break;
                got += rc;
            },
            .INTR => continue,
            else => break,
        }
    }
    return got;
}

fn dupCloexecAbove(fd: posix.fd_t, min: posix.fd_t) Error!posix.fd_t {
    const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, @intCast(min));
    return switch (linux.errno(rc)) {
        .SUCCESS => @intCast(rc),
        .MFILE => error.ProcessFdQuotaExceeded,
        .NFILE => error.SystemFdQuotaExceeded,
        else => error.Unexpected,
    };
}

/// `fd` moved to a number ≥ 3 (CLOEXEC); the original is closed if it moved.
fn liftFd(fd: posix.fd_t) Error!posix.fd_t {
    if (fd >= 3) return fd;
    const rc = linux.fcntl(fd, linux.F.DUPFD_CLOEXEC, 3);
    return switch (linux.errno(rc)) {
        .SUCCESS => blk: {
            closeFd(fd);
            break :blk @intCast(rc);
        },
        .MFILE => error.ProcessFdQuotaExceeded,
        else => error.Unexpected,
    };
}

// ── the child (runs on its own stack, in the parent's memory) ───────────────
//
// No allocation, no locks, no thread-locals, no safety-checked arithmetic
// that could reach the panic handler: only raw syscalls on data the parent
// prepared. Ported from musl 1.2.5 posix_spawn.c `child` (structure: signal
// reset, credentials, fd actions, mask restore, exec, report-and-exit).

fn childMain(arg: usize) callconv(.c) u8 {
    @setRuntimeSafety(false);
    const a: *const ChildArgs = @ptrFromInt(arg);

    // Every signal with a handler goes back to SIG_DFL (SIG_IGN stays): a
    // parent handler must not run here while memory is shared.
    var sig: usize = 1;
    while (sig < linux.NSIG) : (sig += 1) {
        if (sig == @backingInt(linux.SIG.KILL) or sig == @backingInt(linux.SIG.STOP)) continue;
        var old: KSigaction = undefined;
        if (linux.errno(linux.syscall4(.rt_sigaction, sig, 0, @intFromPtr(&old), 8)) != .SUCCESS) continue;
        if (old.handler == 0 or old.handler == 1) continue; // SIG_DFL / SIG_IGN
        const dfl: KSigaction = .{ .handler = 0, .flags = 0, .restorer = 0, .mask = 0 };
        _ = linux.syscall4(.rt_sigaction, sig, @intFromPtr(&dfl), 0, 8);
    }

    if (a.cwd) |c| switch (linux.errno(linux.chdir(c))) {
        .SUCCESS => {},
        .ACCES => bail(a, .access_denied),
        .NOENT => bail(a, .file_not_found),
        .NOTDIR => bail(a, .not_dir),
        .LOOP => bail(a, .sym_link_loop),
        .NAMETOOLONG => bail(a, .name_too_long),
        .NOMEM => bail(a, .system_resources),
        .IO => bail(a, .file_system),
        .ILSEQ => bail(a, .bad_path_name),
        else => bail(a, .unexpected),
    };

    for (a.pass_fds) |fd| {
        if (linux.errno(linux.fcntl(fd, linux.F.SETFD, 0)) != .SUCCESS) bail(a, .unexpected);
    }

    var i: usize = 0;
    while (i < 3) : (i += 1) {
        const target: posix.fd_t = @intCast(i);
        if (a.stdio_close[i]) {
            _ = linux.close(target);
        } else if (a.stdio_src[i] >= 0) {
            if (a.stdio_src[i] == target) {
                // Already in place: only make sure it survives exec.
                _ = linux.fcntl(target, linux.F.SETFD, 0);
            } else if (linux.errno(linux.dup3(a.stdio_src[i], target, 0)) != .SUCCESS) {
                bail(a, .unexpected);
            }
        }
    }

    // A new session before anything that depends on it. The child of a clone
    // is never a group leader, so EPERM cannot happen.
    if (a.setsid and linux.errno(linux.setsid()) != .SUCCESS) bail(a, .unexpected);
    if (a.umask) |m| _ = linux.syscall1(.umask, m);

    if (a.gid) |gid| switch (linux.errno(linux.setregid(gid, gid))) {
        .SUCCESS => {},
        .AGAIN => bail(a, .resource_limit),
        .INVAL => bail(a, .invalid_user_id),
        .PERM => bail(a, .permission_denied),
        else => bail(a, .unexpected),
    };
    if (a.uid) |uid| switch (linux.errno(linux.setreuid(uid, uid))) {
        .SUCCESS => {},
        .AGAIN => bail(a, .resource_limit),
        .INVAL => bail(a, .invalid_user_id),
        .PERM => bail(a, .permission_denied),
        else => bail(a, .unexpected),
    };
    if (a.pgid) |pgid| switch (linux.errno(linux.setpgid(0, pgid))) {
        .SUCCESS => {},
        .ACCES => bail(a, .process_already_exec),
        .INVAL => bail(a, .invalid_process_group_id),
        .PERM => bail(a, .permission_denied),
        else => bail(a, .unexpected),
    };

    // After setregid/setreuid: a change of credentials clears the signal
    // (prctl(2)). Then the check for a parent that died before the prctl:
    // nothing would signal us for it any more, so the program must not start.
    // The parent's pid was read before the clone, because a subreaper (not
    // only pid 1) may adopt us. 0 is a parent outside our pid namespace (it
    // unshared one for its children) and says nothing. There is then nobody
    // left to read the error.
    if (a.parent_death_signal) |s| {
        const set = linux.prctl(@backingInt(linux.PR.SET_PDEATHSIG), s, 0, 0, 0);
        if (linux.errno(set) != .SUCCESS) bail(a, .unexpected);
        const ppid = linux.getppid();
        if (ppid != a.parent_pid and ppid != 0) bail(a, .unexpected);
    }

    // no_new_privs first: without it (or CAP_SYS_ADMIN) the kernel refuses
    // the restriction. Both after the credential changes, which need the
    // privileges these take away, and after every step the ruleset could deny.
    if (a.no_new_privs) {
        const set = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
        if (linux.errno(set) != .SUCCESS) bail(a, .unexpected);
    }
    if (a.ruleset_fd >= 0) {
        if (a.ruleset_cloexec >= 0 and
            linux.errno(linux.fcntl(a.ruleset_cloexec, linux.F.SETFD, linux.FD_CLOEXEC)) != .SUCCESS)
        {
            bail(a, .unexpected);
        }
        const rc = linux.syscall2(.landlock_restrict_self, @as(u32, @bitCast(a.ruleset_fd)), a.restrict_flags);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM => bail(a, .permission_denied),
            .NOSYS, .OPNOTSUPP => bail(a, .operation_unsupported),
            .@"2BIG" => bail(a, .resource_limit),
            else => bail(a, .unexpected),
        }
    }

    // The exec'd program starts with an empty mask unless the caller asked to
    // pass the spawning thread's mask on (a blocked SIGTERM would otherwise
    // stay pending in the child and only SIGKILL could stop it).
    const empty = linux.sigemptyset();
    _ = linux.sigprocmask(linux.SIG.SETMASK, if (a.reset_signal_mask) &empty else &a.old_mask, null);

    // argv[0] with a `/` is a path (relative to the new cwd); otherwise it is
    // searched on PATH, keeping std's precedence: AccessDenied from any
    // candidate wins over FileNotFound/NotDir from the others.
    const has_slash = for (a.arg0) |ch| {
        if (ch == '/') break true;
    } else false;
    if (has_slash) bail(a, execErr(linux.errno(linux.execve(a.argv[0].?, a.argv, a.envp))));

    var best: ChildErr = .file_not_found;
    var it = std.mem.tokenizeScalar(u8, a.search_path, ':');
    while (it.next()) |dir| {
        const len = dir.len + 1 + a.arg0.len;
        if (len + 1 > a.path_buf.len) bail(a, .name_too_long);
        @memcpy(a.path_buf[0..dir.len], dir);
        a.path_buf[dir.len] = '/';
        @memcpy(a.path_buf[dir.len + 1 ..][0..a.arg0.len], a.arg0);
        a.path_buf[len] = 0;
        const e = execErr(linux.errno(linux.execve(a.path_buf[0..len :0], a.argv, a.envp)));
        switch (e) {
            .access_denied => best = .access_denied,
            .file_not_found, .not_dir => if (best != .access_denied) {
                best = e;
            },
            else => bail(a, e),
        }
    }
    bail(a, best);
}

fn execErr(e: linux.E) ChildErr {
    return switch (e) {
        .@"2BIG", .NOMEM => .system_resources,
        .MFILE => .process_fd_quota,
        .NFILE => .system_fd_quota,
        .NAMETOOLONG => .name_too_long,
        .ACCES => .access_denied,
        .PERM => .permission_denied,
        .INVAL, .NOEXEC, .LIBBAD => .invalid_exe,
        .IO, .LOOP => .file_system,
        .ISDIR => .is_dir,
        .NOENT => .file_not_found,
        .NOTDIR => .not_dir,
        .TXTBSY => .file_busy,
        else => .unexpected,
    };
}

fn bail(a: *const ChildArgs, c: ChildErr) noreturn {
    @setRuntimeSafety(false);
    const code: u32 = @backingInt(c);
    _ = linux.write(a.err_fd, std.mem.asBytes(&code).ptr, @sizeOf(u32));
    linux.exit_group(127);
}

// ── tests (mutation debt, 2026-12-16) ───────────────────────────────────────

const testing = std.testing;

fn bjSpawnErr(opts: Options) Error!void {
    const pid = try spawn(testing.allocator, opts);
    var status: i32 = 0;
    while (true) switch (linux.errno(linux.wait4(pid, &status, 0, null))) {
        .INTR => continue,
        else => break,
    };
}

fn bjStatus(pid: posix.pid_t) u32 {
    var status: i32 = 0;
    while (true) switch (linux.errno(linux.wait4(pid, &status, 0, null))) {
        .INTR => continue,
        else => break,
    };
    return @bitCast(status);
}

const bj_env: []const []const u8 = &.{"X=1"};

test "ChildErr.toError: every code reaches the error of its own name" {
    // The child reports a code on a pipe; the parent must raise the
    // `std.process.SpawnError` that `std.process.spawn` raises for it.
    try testing.expectError(error.AccessDenied, @as(Error!void, ChildErr.access_denied.toError()));
    try testing.expectError(error.PermissionDenied, @as(Error!void, ChildErr.permission_denied.toError()));
    try testing.expectError(error.FileNotFound, @as(Error!void, ChildErr.file_not_found.toError()));
    try testing.expectError(error.NotDir, @as(Error!void, ChildErr.not_dir.toError()));
    try testing.expectError(error.IsDir, @as(Error!void, ChildErr.is_dir.toError()));
    try testing.expectError(error.InvalidExe, @as(Error!void, ChildErr.invalid_exe.toError()));
    try testing.expectError(error.FileSystem, @as(Error!void, ChildErr.file_system.toError()));
    try testing.expectError(error.FileBusy, @as(Error!void, ChildErr.file_busy.toError()));
    try testing.expectError(error.SystemResources, @as(Error!void, ChildErr.system_resources.toError()));
    try testing.expectError(error.ProcessFdQuotaExceeded, @as(Error!void, ChildErr.process_fd_quota.toError()));
    try testing.expectError(error.SystemFdQuotaExceeded, @as(Error!void, ChildErr.system_fd_quota.toError()));
    try testing.expectError(error.NameTooLong, @as(Error!void, ChildErr.name_too_long.toError()));
    try testing.expectError(error.SymLinkLoop, @as(Error!void, ChildErr.sym_link_loop.toError()));
    try testing.expectError(error.BadPathName, @as(Error!void, ChildErr.bad_path_name.toError()));
    try testing.expectError(error.ResourceLimitReached, @as(Error!void, ChildErr.resource_limit.toError()));
    try testing.expectError(error.InvalidUserId, @as(Error!void, ChildErr.invalid_user_id.toError()));
    try testing.expectError(error.InvalidProcessGroupId, @as(Error!void, ChildErr.invalid_process_group_id.toError()));
    try testing.expectError(error.ProcessAlreadyExec, @as(Error!void, ChildErr.process_already_exec.toError()));
    try testing.expectError(error.OperationUnsupported, @as(Error!void, ChildErr.operation_unsupported.toError()));
    try testing.expectError(error.Unexpected, @as(Error!void, ChildErr.unexpected.toError()));
}

test "spawn: a parent that is not the expected one any more: the program does not start" {
    if (!supported) return error.SkipZigTest;
    const base: Options = .{ .argv = &.{"true"}, .env = bj_env, .search_path = "/usr/bin:/bin", .parent_death_signal = 15 };
    try bjSpawnErr(base);
    var opts = base;
    opts.expected_parent = 1;
    if (linux.getpid() == 1) return error.SkipZigTest;
    try testing.expectError(error.Unexpected, bjSpawnErr(opts));
    // Without the signal nothing is checked.
    opts.parent_death_signal = null;
    try bjSpawnErr(opts);
}

test "execErr: the errnos of execve(2) map to the codes of the same meaning" {
    // execve(2) ERRORS: E2BIG, EACCES, EINVAL (ELF interpreter), EISDIR (an ELF
    // interpreter was a directory), ELIBBAD, ENAMETOOLONG, ENOENT, ENOEXEC,
    // ENOMEM, ENOTDIR, EPERM, ETXTBSY.
    try testing.expectEqual(ChildErr.system_resources, execErr(.@"2BIG"));
    try testing.expectEqual(ChildErr.access_denied, execErr(.ACCES));
    try testing.expectEqual(ChildErr.invalid_exe, execErr(.INVAL));
    try testing.expectEqual(ChildErr.is_dir, execErr(.ISDIR));
    try testing.expectEqual(ChildErr.invalid_exe, execErr(.LIBBAD));
    try testing.expectEqual(ChildErr.name_too_long, execErr(.NAMETOOLONG));
    try testing.expectEqual(ChildErr.file_not_found, execErr(.NOENT));
    try testing.expectEqual(ChildErr.invalid_exe, execErr(.NOEXEC));
    try testing.expectEqual(ChildErr.system_resources, execErr(.NOMEM));
    try testing.expectEqual(ChildErr.not_dir, execErr(.NOTDIR));
    try testing.expectEqual(ChildErr.permission_denied, execErr(.PERM));
    try testing.expectEqual(ChildErr.file_busy, execErr(.TXTBSY));
    try testing.expectEqual(ChildErr.process_fd_quota, execErr(.MFILE));
    try testing.expectEqual(ChildErr.system_fd_quota, execErr(.NFILE));
}

test "spawn: an empty argv is FileNotFound, before anything is allocated for a child" {
    if (!supported) return error.SkipZigTest;
    try testing.expectError(error.FileNotFound, bjSpawnErr(.{ .argv = &.{}, .env = bj_env, .search_path = "/usr/bin:/bin" }));
}

test "spawn: a cwd that cannot be entered is reported by chdir(2)'s own error" {
    // chdir(2): ELOOP "Too many symbolic links", ENAMETOOLONG "path is too long",
    // EACCES "Search permission is denied for one of the components".
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &pb);
    const base = pb[0..n];
    const opts_for = struct {
        fn f(cwd: []const u8) Options {
            return .{ .argv = &.{"true"}, .cwd = cwd, .env = bj_env, .search_path = "/usr/bin:/bin" };
        }
    }.f;

    // A symlink loop: a -> b, b -> a.
    try tmp.dir.symLink(io, "b", "a", .{});
    try tmp.dir.symLink(io, "a", "b", .{});
    var loop_buf: [std.Io.Dir.max_path_bytes + 8]u8 = undefined;
    const loop = try std.mem.print(&loop_buf, "{s}/a/x", .{base});
    try testing.expectError(error.SymLinkLoop, bjSpawnErr(opts_for(loop)));

    // A path longer than PATH_MAX.
    const long = try testing.allocator.alloc(u8, posix.PATH_MAX + 64);
    defer testing.allocator.free(long);
    @memset(long, 'a');
    long[0] = '/';
    try testing.expectError(error.NameTooLong, bjSpawnErr(opts_for(long)));

    // A directory without search permission (not testable as root).
    if (linux.getuid() == 0) return;
    try tmp.dir.createDirPath(io, "locked/inner");
    var lk_buf: [std.Io.Dir.max_path_bytes + 16:0]u8 = undefined;
    const lk_dir = try std.mem.printSentinel(&lk_buf, "{s}/locked", .{base}, 0);
    try testing.expectEqual(@as(usize, 0), linux.chmod(lk_dir, 0));
    defer _ = linux.chmod(lk_dir, 0o755);
    var in_buf: [std.Io.Dir.max_path_bytes + 16]u8 = undefined;
    const lk = try std.mem.print(&in_buf, "{s}/locked/inner", .{base});
    try testing.expectError(error.AccessDenied, bjSpawnErr(opts_for(lk)));
}

test "spawn: setpgid into another session is PermissionDenied (setpgid(2) EPERM)" {
    // setpgid(2): EPERM "An attempt was made to move a process into a process
    // group in a different session". Process 1 leads a group in its own session.
    if (!supported) return error.SkipZigTest;
    const init_sid = linux.getsid(1);
    if (linux.errno(init_sid) != .SUCCESS) return error.SkipZigTest;
    if (init_sid == linux.getsid(0)) return error.SkipZigTest;
    try testing.expectError(error.PermissionDenied, bjSpawnErr(.{
        .argv = &.{"true"},
        .env = bj_env,
        .search_path = "/usr/bin:/bin",
        .pgid = 1,
    }));
}

test "spawn: a lifted descriptor copy is closed again, whatever the child did" {
    // A stdio source below 3 on the wrong stream is moved out of the way first
    // (dup2 ordering); the copy belongs to the parent and must not stay open.
    if (!supported) return error.SkipZigTest;
    if (linux.errno(linux.fcntl(2, linux.F.GETFD, 0)) != .SUCCESS) return error.SkipZigTest;
    const open_before = bjOpenFds();
    for (0..4) |_| {
        try bjSpawnErr(.{
            .argv = &.{"true"},
            .env = bj_env,
            .search_path = "/usr/bin:/bin",
            .stdin = .ignore,
            .stdout = .{ .fd = 2 }, // fd 2 on stream 1: lifted
            .stderr = .ignore,
        });
    }
    try testing.expectEqual(open_before, bjOpenFds());
}

fn bjOpenFds() usize {
    var n: usize = 0;
    var fd: posix.fd_t = 3;
    while (fd < 256) : (fd += 1) {
        if (linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) != .BADF) n += 1;
    }
    return n;
}

fn bjExe(dir: std.Io.Dir, name: []const u8, mode: u32, body: []const u8) !void {
    const io = testing.io;
    const f = try dir.createFile(io, name, .{});
    defer f.close(io);
    var wbuf: [128]u8 = undefined;
    var w = f.writer(io, &wbuf);
    try w.interface.writeAll(body);
    try w.interface.flush();
    try testing.expectEqual(@as(usize, 0), linux.fchmod(f.handle, mode));
}

test "spawn: PATH search keeps execvp's precedence: EACCES beats ENOENT/ENOTDIR, other errors stop the search" {
    // glibc execvp(3): a candidate that fails with EACCES is remembered and
    // reported if no later one runs; ENOENT/ENOTDIR move on to the next entry;
    // any other error is returned at once.
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.createDir(io, "d1", .default_dir);
    try tmp.dir.createDir(io, "d2", .default_dir);
    try tmp.dir.createDir(io, "d3", .default_dir);
    try bjExe(tmp.dir, "d1/prog", 0o644, "#!/bin/sh\nexit 0\n"); // exists, not executable: EACCES
    try bjExe(tmp.dir, "d3/prog", 0o755, "\x01\x02 not a program\n"); // executable, no format: ENOEXEC
    try bjExe(tmp.dir, "plain", 0o755, "#!/bin/sh\nexit 0\n"); // a file used as a directory: ENOTDIR
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &pb);
    const base = pb[0..n];
    var sp: [std.Io.Dir.max_path_bytes * 3]u8 = undefined;
    const argv: []const []const u8 = &.{"prog"};

    // d1 (EACCES) then d2 (no such file): AccessDenied, not FileNotFound.
    const eacces_last = try std.mem.print(&sp, "{s}/d1:{s}/d2", .{ base, base });
    try testing.expectError(error.AccessDenied, bjSpawnErr(.{ .argv = argv, .env = bj_env, .search_path = eacces_last }));
    // d1 alone.
    const only = try std.mem.print(&sp, "{s}/d1", .{base});
    try testing.expectError(error.AccessDenied, bjSpawnErr(.{ .argv = argv, .env = bj_env, .search_path = only }));
    // d2 (ENOENT) then d1 (EACCES): still AccessDenied.
    const eacces_first = try std.mem.print(&sp, "{s}/d2:{s}/d1", .{ base, base });
    try testing.expectError(error.AccessDenied, bjSpawnErr(.{ .argv = argv, .env = bj_env, .search_path = eacces_first }));
    // Only a directory that is not one: ENOTDIR is the answer (glibc leaves errno at the last failure).
    const notdir = try std.mem.print(&sp, "{s}/plain", .{base});
    try testing.expectError(error.NotDir, bjSpawnErr(.{ .argv = argv, .env = bj_env, .search_path = notdir }));
    // ENOEXEC in d3 ends the search: InvalidExe, although d2/d1 would answer otherwise.
    const noexec = try std.mem.print(&sp, "{s}/d3:{s}/d1", .{ base, base });
    try testing.expectError(error.InvalidExe, bjSpawnErr(.{ .argv = argv, .env = bj_env, .search_path = noexec }));
}

test "spawn: a file open for writing cannot be executed (ETXTBSY is FileBusy)" {
    // execve(2): ETXTBSY "The specified executable was open for writing by one
    // or more processes."
    if (!supported) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    const f = try tmp.dir.createFile(io, "busy", .{});
    defer f.close(io);
    var wbuf: [64]u8 = undefined;
    var w = f.writer(io, &wbuf);
    try w.interface.writeAll("#!/bin/sh\nexit 0\n");
    try w.interface.flush();
    try testing.expectEqual(@as(usize, 0), linux.fchmod(f.handle, 0o755));
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &pb);
    var full: [std.Io.Dir.max_path_bytes + 8]u8 = undefined;
    const path = try std.mem.print(&full, "{s}/busy", .{pb[0..n]});
    try testing.expectError(error.FileBusy, bjSpawnErr(.{ .argv = &.{path}, .env = bj_env, .search_path = "/usr/bin:/bin" }));
}

test "spawn: a signal the parent ignores stays ignored in the child (execve(2))" {
    // execve(2): "Signals set to be ignored in the calling process are set to
    // be ignored in the new process" (signal(7)). The child kills itself with
    // SIGUSR1 and must survive to exit 0.
    if (!supported) return error.SkipZigTest;
    var old: posix.Sigaction = undefined;
    posix.sigaction(posix.SIG.USR1, null, &old);
    defer posix.sigaction(posix.SIG.USR1, &old, null);
    const ign: posix.Sigaction = .{ .handler = .{ .handler = posix.SIG.IGN }, .mask = posix.sigemptyset(), .flags = 0 };
    posix.sigaction(posix.SIG.USR1, &ign, null);
    const pid = try spawn(testing.allocator, .{
        .argv = &.{ "sh", "-c", "kill -USR1 $$; exit 7" },
        .env = bj_env,
        .search_path = "/usr/bin:/bin",
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    const st = bjStatus(pid);
    try testing.expect(linux.W.IFEXITED(st));
    try testing.expectEqual(@as(u32, 7), linux.W.EXITSTATUS(st));
}

/// An execute-only ruleset over `/`, built with raw system calls
/// (linux/landlock.h); null when the kernel has no Landlock.
fn bjRuleset() ?posix.fd_t {
    const handled: u64 = 1; // execute
    const rc = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&handled), @sizeOf(u64), 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const root = linux.open("/", .{ .PATH = true, .CLOEXEC = true }, 0);
    if (linux.errno(root) != .SUCCESS) return null;
    defer _ = linux.close(@intCast(root));
    const rule: extern struct { access: u64 align(1), fd: i32 align(1) } = .{ .access = 1, .fd = @intCast(root) };
    if (linux.errno(linux.syscall4(.landlock_add_rule, rc, 1, @intFromPtr(&rule), 0)) != .SUCCESS) return null;
    return @intCast(rc);
}

const bj_confined: Options = .{ .argv = &.{"true"}, .env = bj_env, .search_path = "/usr/bin:/bin", .no_new_privs = true };

test "spawn: the parent's copy of the ruleset is closed again" {
    if (!supported) return error.SkipZigTest;
    const rs = bjRuleset() orelse return error.SkipZigTest;
    defer closeFd(rs);
    var opts = bj_confined;
    opts.landlock_ruleset_fd = rs;
    const open_before = bjOpenFds();
    for (0..4) |_| try bjSpawnErr(opts);
    try testing.expectEqual(open_before, bjOpenFds());
}

test "spawn: the ruleset copy is not put on a free pass_fds number or a free stdio number" {
    if (!supported) return error.SkipZigTest;
    const rs = bjRuleset() orelse return error.SkipZigTest;
    defer closeFd(rs);
    var opts = bj_confined;
    opts.landlock_ruleset_fd = rs;

    // `free` is the lowest free number: a copy made without regard to
    // `pass_fds` would land there, have CLOEXEC cleared as a listed descriptor
    // and reach the program.
    const free = try dupCloexecAbove(rs, 3);
    closeFd(free);
    var script_buf: [96]u8 = undefined;
    const script = try std.mem.print(&script_buf, "! readlink /proc/self/fd/{d} | grep -q landlock", .{free});
    opts.argv = &.{ "sh", "-c", script };
    opts.pass_fds = &.{free};
    const passed = try spawn(testing.allocator, opts);
    try testing.expectEqual(@as(u32, 0), bjStatus(passed));
    opts.pass_fds = &.{};
    opts.argv = bj_confined.argv;

    // With the parent's stdin closed, fd 0 is the lowest number of all.
    const saved = try dupCloexecAbove(0, 3);
    defer {
        _ = linux.dup2(saved, 0);
        closeFd(saved);
    }
    closeFd(0);
    opts.stdin = .ignore;
    try bjSpawnErr(opts);
}

test "spawn: a stdio setting on the ruleset's own number is left as it is" {
    if (!supported) return error.SkipZigTest;
    const rs = bjRuleset() orelse return error.SkipZigTest;
    defer closeFd(rs);
    const saved = try dupCloexecAbove(0, 3);
    defer {
        _ = linux.dup2(saved, 0);
        closeFd(saved);
    }
    _ = linux.dup2(rs, 0);
    var opts = bj_confined;
    opts.landlock_ruleset_fd = 0;
    // Closed: there is nothing to mark afterwards.
    opts.stdin = .close;
    try bjSpawnErr(opts);
    // Replaced: the program must get its /dev/null on fd 0, not a closed one.
    opts.stdin = .ignore;
    // `$(...)` in a shell with fd 0 closed would get the pipe there.
    opts.argv = &.{ "sh", "-c", "test \"$(readlink /proc/$$/fd/0)\" = /dev/null" };
    const pid = try spawn(testing.allocator, opts);
    try testing.expectEqual(@as(u32, 0), bjStatus(pid));
}

test "spawn: a seventeenth ruleset is ResourceLimitReached (landlock(7): 16 layers)" {
    if (!supported) return error.SkipZigTest;
    const rs = bjRuleset() orelse return error.SkipZigTest;
    defer closeFd(rs);
    // The layers are stacked in a forked child, never in the test runner.
    const rc = linux.fork();
    try testing.expectEqual(posix.E.SUCCESS, linux.errno(rc));
    if (rc == 0) {
        if (linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) != .SUCCESS) linux.exit(2);
        for (0..16) |_| {
            const r = linux.syscall2(.landlock_restrict_self, @as(u32, @bitCast(rs)), 0);
            if (linux.errno(r) != .SUCCESS) linux.exit(3);
        }
        var opts = bj_confined;
        opts.landlock_ruleset_fd = rs;
        var buf: [4096]u8 = undefined;
        var fba: std.heap.BufferFirstAllocator = .init(&buf, std.heap.page_allocator);
        if (spawn(fba.allocator(), opts)) |_| linux.exit(4) else |e| if (e != error.ResourceLimitReached) linux.exit(5);
        linux.exit(0);
    }
    try testing.expectEqual(@as(u32, 0), bjStatus(@intCast(rc)));
}
