// SPDX-License-Identifier: MIT
//! procrun — subprocess runner with a reap-race-tolerant wait, deadlock-free
//! capped stdio capture, and env/cwd/timeout/signal control.
//!
//! The hard core is the *reap-race-tolerant* wait. In a host process where a
//! sibling thread calls `wait4(-1)` (reaps ANY child — e.g. a language VM's
//! exit-code handler, or a shell that left `SIGCHLD` as `SIG_IGN` so the kernel
//! auto-reaps), our child can be reaped out from under us. Zig 0.16's
//! `std.process.Child.wait` treats the resulting `ECHILD` as an `errnoBug`
//! (double-free) and panics. `waitTolerant` reaps via a path that maps `ECHILD`
//! to `.unknown` (child gone, status unreadable) and closes the child's stdio
//! handles manually, so it never panics.
//!
//! Capture is deadlock-free: stdin is written from its own thread while stdout
//! and stderr drain from theirs, so a stdin body larger than the pipe buffer
//! cannot deadlock against a child that withholds stdout until it has consumed
//! stdin. Draining is capped but non-lossy at the boundary — it KEEPS the
//! prefix up to `max_output_bytes` and keeps reading past the cap (so the child
//! can flush and exit), reporting truncation rather than discarding everything
//! the way `std.process.run`'s `error.StreamTooLong` does.

const std = @import("std");
const clock_lib = @import("clock");
const vfork_spawn = @import("vfork_spawn.zig");
const builtin = @import("builtin");
const argsafe = @import("argsafe");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Subprocess runner — reap-race-tolerant wait, deadlock-free capped stdio capture, timeout, streaming, and cancel.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{ .linux64, .windows },
    .platform = .any, // full behavior on POSIX; Windows compiles (reap-race is POSIX-only)
    .role = .util,
    .concurrency = .reentrant, // no shared module state (aside from the SIGCHLD-fixup guard)
    .model_after = "Python subprocess.run/Popen; Go os/exec",
    .deps = .{ "argsafe", "clock" }, // opt-in argv sanitization, see runValidated/buildValidatedArgv
};

// ── public types ──────────────────────────────────────────────────────────

/// Re-exported so callers get the exit status losslessly (`.exited` code,
/// `.signal`/`.stopped` `std.posix.SIG`, or `.unknown` raw status) instead of
/// a lossy re-encoding to `i32`.
pub const Term = std.process.Child.Term;

/// Default per-stream capture cap. A child may emit more; the prefix up to this
/// many bytes is kept and `truncated_*` is set.
pub const default_max_output_bytes: usize = 64 * 1024 * 1024;

/// Default number of un-acked stdout chunks a streaming consumer may fall
/// behind by before the reader thread blocks (see `Handle.ack`).
pub const default_stream_permits: usize = 32;

/// Default `Callbacks.max_line_bytes`.
pub const default_max_line_bytes: usize = 1024 * 1024;

/// How a child's standard stream is wired.
pub const StdioMode = union(enum) {
    /// Spawn the child with the stream closed (advanced; child may hit EBADF).
    /// Prefer `.ignore`: a child that writes to a closed fd 1 gets EBADF, and
    /// one that opens a file meanwhile receives that file AS fd 0/1/2 (the
    /// lowest free descriptor), which is how a "closed stdin" turns into a
    /// corrupted data file. Since 2026-10-20 `Spec.stdin` no longer defaults
    /// to this.
    close,
    /// Share the parent's stream.
    inherit,
    /// Create a pipe. For stdout/stderr this enables capture; for stdin it
    /// enables writing `stdin_body`.
    pipe,
    /// Connect the stream to the null device (`/dev/null`; `NUL` on Windows):
    /// reads from stdin see EOF at once, writes to stdout/stderr are
    /// discarded. Python's `subprocess.DEVNULL`, Go's `nil` `Cmd.Stdout`.
    ignore,
    /// Connect the stream to a caller-owned open file (Python's file-object
    /// `stdout=`), e.g. a log file the child appends to. The child gets its
    /// own duplicate; procrun never closes or otherwise touches `file`, so
    /// the caller keeps it open across the spawn and closes it afterwards. The
    /// stream is not captured (`Output.stdout` stays empty). Open the file
    /// for the direction it is used in (write for stdout/stderr).
    file: std.Io.File,
    /// `Spec.stderr` only (Python's `stderr=STDOUT`, Go's `Stderr = Stdout`):
    /// the child's fd 2 is the SAME open file as its fd 1, so the two streams
    /// interleave exactly as the child wrote them. With `stdout = .pipe` both
    /// share one pipe and everything arrives in `Output.stdout` (or the
    /// streaming stdout callback); `Output.stderr` stays empty. With
    /// `stdout = .inherit`/`.ignore`/`.file` stderr simply goes where stdout
    /// goes. `.stdout` on stdin or stdout, or with `stdout = .close`, is
    /// `error.InvalidStdio`.
    stdout,
};

/// How the child's environment is derived.
pub const EnvMode = enum {
    /// Child inherits the parent environment; `Spec.env` is ignored.
    inherit,
    /// Child gets ONLY `Spec.env` (empty if `env == null`).
    clear,
    /// Child gets the parent environment with `Spec.env` overlaid on top.
    /// The parent snapshot is read libc-free from `/proc/self/environ` on
    /// Linux and from the PEB on Windows; on other POSIX targets (no
    /// `/proc`) the parent snapshot may be empty — prefer `.clear` there.
    merge,
};

/// Which `PATH` resolves a bare `argv[0]` (one with no '/').
pub const PathPolicy = enum {
    /// The PARENT's `PATH`, whatever the child's environment says (Go's
    /// `exec.Command`, and this module's behaviour so far). The default.
    parent,
    /// The CHILD's `PATH`: `Spec.env`'s under `env_mode` `.clear`/`.merge`, the
    /// parent's under `.inherit`; `/bin:/usr/bin`-style default when the child has
    /// none (Python's `subprocess` with `env=`, Rust's `Command::env("PATH", …)`).
    child_env,
    /// No search: a bare name is a path relative to the child's working
    /// directory (`cwd`), the way `./name` would be.
    none,
};

/// A process to run. `argv[0]` is resolved via `PATH` if it has no '/' —
/// prefer an absolute `argv[0]` when the caller controls it, to avoid PATH-
/// resolution ambiguity entirely. Note that this PATH lookup ALWAYS reads
/// from the real parent process environment, regardless of `env_mode`: even
/// under `.clear` (child gets only `Spec.env`) or `.merge`, the `PATH` used
/// to resolve `argv[0]` is the parent's actual `PATH`, not whatever `PATH`
/// ends up in the child's environment (`std.process.SpawnOptions.
/// environ_map`'s `PATH` is never consulted for this resolution) —
/// including under `Spec.rlimit` (`resolveArgv0ForRlimit`; fixed 2026-09-10,
/// see F2 in the audit record — it did not hold there before).
///
/// A NUL byte inside any `argv` element, `cwd`, or (when `env_mode` uses it)
/// an `env` value is `error.NulByte`, returned before anything is
/// spawned (Go `os/exec` and Rust `Command` refuse the same way).
pub const Spec = struct {
    argv: []const []const u8,
    /// Overriding / explicit environment. Interpreted per `env_mode`.
    env: ?*const std.process.Environ.Map = null,
    env_mode: EnvMode = .inherit,
    /// Which `PATH` resolves a bare `argv[0]`; see `PathPolicy`. A resolved
    /// `argv[0]` stays as given on Linux's spawner; on the fallback spawner (other
    /// targets, or an unreadable `/proc/self/environ`) and under `rlimit` it is
    /// replaced by the resolved path.
    path_policy: PathPolicy = .parent,
    /// Working directory for the child; null = inherit the parent's.
    cwd: ?[]const u8 = null,
    /// Default `.ignore` (`/dev/null`; Go's default for a nil `Cmd.Stdin`):
    /// the child reads EOF at once and fd 0 is never free for its first
    /// `open`. Before 2026-10-20 the default was `.close`, which handed the
    /// child a closed fd 0 -- a hazard, not a feature. `.close` stays
    /// available for the caller who really wants it. (Python's default is
    /// to inherit the parent's stdin; ask for that with `.inherit`.)
    stdin: StdioMode = .ignore,
    stdout: StdioMode = .pipe,
    stderr: StdioMode = .pipe,
    /// Per-stream capture cap for `run`/`runTimeout`. Bounds MEMORY only —
    /// never time or I/O: the drain loop keeps reading (and discarding)
    /// bytes past this cap so the child can flush and exit rather than
    /// block on a full pipe, so a child that writes far more than this
    /// costs the caller that much read() time regardless of the cap. Pair
    /// with `runTimeout` (or `Spec.rlimit`) to also bound wall time or the
    /// child's own resource use. See F5 in the audit record.
    max_output_bytes: usize = default_max_output_bytes,
    /// Backpressure permit count for `spawnStreaming` (stdout only).
    stream_permits: usize = default_stream_permits,
    /// Spawn the child as the leader of its own process group
    /// (`setpgid(0, 0)`, applied by the kernel between fork and exec)
    /// instead of inheriting the parent's group. Needed for
    /// `Handle.killGroup`/`cancelGroup`/`signalGroup` and for `runTimeout`'s
    /// deadline kill to reach descendants the child forks on its own (e.g.
    /// `sh -c 'long-runner &'`) — those grandchildren stay in the group the
    /// kernel assigns them at fork (their parent's), so a signal to `-pgid`
    /// reaches the whole tree, unlike a signal to the direct child alone.
    /// Since `setpgid(0, 0)` makes the new group id equal the child's own
    /// pid, no separate id needs to be tracked. POSIX-only; has no effect on
    /// Windows (no process-group concept exposed here).
    new_process_group: bool = false,
    /// Start the child with an EMPTY signal mask (default; Go's `os/exec` and
    /// Rust's `Command` do the same) rather than the spawning thread's current
    /// one. A program that blocks its own stop signals (`stopsignal`, a
    /// signalfd loop) would otherwise hand a child SIGTERM/SIGINT blocked, and
    /// `cancel_grace_ns`'s SIGTERM would stay pending until the SIGKILL.
    /// `false` keeps the inherited mask. Linux vfork path only: std's fallback
    /// spawn (other POSIX targets, or no readable `/proc/self/environ`) always
    /// passes the current mask on. Signal dispositions are reset either way.
    reset_signal_mask: bool = true,
    /// Start the child in a new session (`setsid(2)`; Python's
    /// `start_new_session`, Go's `Setsid`). A new session is a new process
    /// group led by the child, so this implies `new_process_group`: the group
    /// methods of `Handle` and the kill at a deadline act on the whole group.
    /// The child has no controlling terminal; descriptors it inherits from a
    /// terminal stay usable, and a terminal it opens without `O_NOCTTY` may
    /// become its controlling one.
    ///
    /// `setsid`, `umask` and `parent_death_signal` are Linux x86-64/aarch64
    /// only, set by this module's own spawner. Where the spawn goes through
    /// `std.process.spawn` (other targets, no readable `/proc/self/environ`)
    /// each of them is `error.OperationUnsupported`, never dropped.
    setsid: bool = false,
    /// The child's file mode creation mask (`umask(2)`; only the low nine
    /// bits count). `null`: the parent's. The parent's own is not touched.
    umask: ?u32 = null,
    /// A signal the kernel sends the child when its parent goes away
    /// (`PR_SET_PDEATHSIG`; Go's `Pdeathsig`). "Parent" is the THREAD that
    /// spawned: the signal fires when that thread exits, even while the
    /// process lives on, so spawn from a thread that lasts as long as the
    /// child should. The setting survives `execve` but is cleared when the
    /// program executed is setuid, setgid or has file capabilities, and when
    /// it changes its own credentials; the children it forks do not have it.
    /// A parent process that dies while the child is being set up leaves no
    /// caller to report to: the program is then not started. `0` and numbers
    /// above 64 are `error.Unexpected`, before anything is spawned.
    parent_death_signal: ?u8 = null,
    /// Set no-new-privs on the child before it execs (`PR_SET_NO_NEW_PRIVS`):
    /// no `execve` from then on gains privileges by setuid, setgid or file
    /// capabilities. Cannot be undone, and its children inherit it.
    ///
    /// This and `landlock_ruleset_fd` are Linux x86-64/aarch64 only, like
    /// `setsid`: on the `std.process.spawn` path `error.OperationUnsupported`.
    no_new_privs: bool = false,
    /// Confine the child with a Landlock ruleset the caller built (the `fd` of
    /// `sandbox.Ruleset`, or of `landlock_create_ruleset`): the child calls
    /// `landlock_restrict_self` on it just before `execve`, after its cwd,
    /// descriptors and user are set up. The parent is not restricted. The
    /// descriptor stays the caller's (one ruleset serves many spawns) and is
    /// not passed to the program unless it is listed in `pass_fds`, whether or
    /// not it has `FD_CLOEXEC`.
    ///
    /// Without `CAP_SYS_ADMIN` the kernel wants `no_new_privs`; without either
    /// the spawn is `error.PermissionDenied`: nothing is set unasked. What the
    /// ruleset handles and does not grant, the program cannot do, its own
    /// start included: no execute right on the program, on its interpreter or
    /// on the dynamic loader is `error.AccessDenied` from the spawn; a library
    /// or file it cannot open after that is the program's own failure, in its
    /// exit status and stderr. Under `rlimit` the program that starts is
    /// `/bin/sh`, so the ruleset must let that run too.
    ///
    /// No Landlock in the kernel: `error.OperationUnsupported`; 16 rulesets
    /// already stacked: `error.ResourceLimitReached`; a descriptor that is not
    /// a ruleset, or flags the kernel does not know: `error.Unexpected`.
    landlock_ruleset_fd: ?std.posix.fd_t = null,
    /// `LANDLOCK_RESTRICT_SELF_*` flags for that call
    /// (`@bitCast(sandbox.Ruleset.RestrictFlags{ ... })`). Non-zero without a
    /// ruleset is `error.Unexpected`.
    landlock_restrict_flags: u32 = 0,
    /// Parent descriptors the child keeps open across `exec` under the SAME
    /// descriptor number (Python's `pass_fds`). Implemented by std's
    /// `SpawnOptions.inherit_files`, which clears `FD_CLOEXEC` on the fd in
    /// the forked child only, so the parent's flags are untouched and a
    /// sibling thread's concurrent spawn cannot inherit it -- race-free.
    /// Every other descriptor keeps its own `FD_CLOEXEC` state: this module
    /// does NOT close descriptors the caller left non-CLOEXEC (no
    /// `close_fds` walk). A file also used as `.file` stdio needs no entry
    /// here. The entries are borrowed; procrun never closes them. An entry
    /// that is not open when the spawn begins is `error.Unexpected` (a
    /// descriptor another thread closes or opens during the spawn is the
    /// caller's race).
    pass_fds: []const std.Io.File = &.{},
    /// Switch the child to this user id between fork and exec (std's
    /// `SpawnOptions.uid`; `setreuid(uid, uid)`). A refusal (EPERM for an
    /// unprivileged parent) is `error.PermissionDenied`. POSIX only; the field is
    /// `?void` where there are no uids.
    uid: ?std.posix.uid_t = null,
    /// Likewise the group id (`setregid(gid, gid)`; std applies it before
    /// `uid`). NOTE: supplementary groups are NOT touched -- std has no
    /// `setgroups` -- so a child started as another user keeps the parent's
    /// supplementary groups (Python's `user=` / `group=` without
    /// `extra_groups` behaves the same).
    gid: ?std.posix.gid_t = null,
    /// Optional rlimit sandbox applied to the child before it execs the
    /// caller's program — see `RlimitSpec`. `null` (default) applies no
    /// limits. POSIX-only; `error.OperationUnsupported` on Windows.
    rlimit: ?RlimitSpec = null,
    /// Stop a blocking `run`/`runTimeout` from another thread: see `Cancel`.
    /// The token is borrowed and must outlive the call. `null` (default)
    /// keeps `run` free of the extra thread a cancelable run needs.
    cancel: ?*Cancel = null,
    /// Graceful-stop policy for `Spec.cancel` and `runTimeout`'s deadline
    /// (Go's `Cmd.Cancel` + `WaitDelay`). `null` (default): SIGKILL at once,
    /// as before. A value: send SIGTERM first (to the whole group with
    /// `new_process_group`, exactly as the kill would go), wait up to this
    /// many nanoseconds for the direct child to exit, and only then SIGKILL.
    /// `Output.grace_expired` says which of the two happened. The grace
    /// starts at the deadline, so `runTimeout` is bounded by roughly
    /// `timeout_ns + cancel_grace_ns` (plus `pump_grace_ns`). Applies to
    /// blocking runs only — for a streaming handle see `Handle.terminate`.
    /// POSIX-only: Windows has no SIGTERM, so `TerminateProcess` runs at
    /// once and the value is ignored (same as `new_process_group`). Exit
    /// detection is exact on Linux (`waitid`); on other POSIX targets the
    /// run only notices the exit when its pipes reach EOF, so a child that
    /// exits on SIGTERM while a descendant holds a pipe is reported with
    /// `grace_expired` even though the SIGKILL then hits a zombie.
    cancel_grace_ns: ?u64 = null,
};

/// A cancellation token for blocking runs (`Spec.cancel`) — Go's
/// `exec.CommandContext`, for a caller that runs children from worker
/// threads and must stop them all when it quits instead of waiting out the
/// slowest.
///
/// `request` is sticky and may be called from any thread, any number of
/// times. Every run that carries the token then SIGKILLs its child
/// (TerminateProcess on Windows; the whole group with
/// `Spec.new_process_group`, as `runTimeout`'s deadline does) and returns
/// what it captured with `Output.canceled` set — bounded by a short grace
/// even if a descendant outside the group keeps a pipe open (the same
/// bound as F1's, see `Output.stdout_deadline_stopped`). A run that starts
/// with the token already requested spawns nothing and returns
/// `error.Canceled`. One token may be shared by any number of concurrent
/// runs; it holds no allocation and needs no deinit.
pub const Cancel = struct {
    requested: std.atomic.Value(bool) = .init(false),
    mutex: std.Io.Mutex = .init,
    /// Runs in flight that carry this token, woken by `request`.
    head: ?*Waiter = null,

    const Waiter = struct {
        prev: ?*Waiter = null,
        next: ?*Waiter = null,
        wake: *std.Io.Event,
    };

    pub fn request(c: *Cancel, io: std.Io) void {
        // Flag first: a run registering concurrently either is woken below
        // or finds the flag set when its killer first looks.
        c.requested.store(true, .release);
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        var w = c.head;
        while (w) |x| : (w = x.next) x.wake.set(io);
    }

    pub fn isRequested(c: *const Cancel) bool {
        return c.requested.load(.acquire);
    }

    fn add(c: *Cancel, io: std.Io, w: *Waiter) void {
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        w.prev = null;
        w.next = c.head;
        if (c.head) |h| h.prev = w;
        c.head = w;
    }

    fn remove(c: *Cancel, io: std.Io, w: *Waiter) void {
        c.mutex.lockUncancelable(io);
        defer c.mutex.unlock(io);
        if (w.prev) |p| p.next = w.next else c.head = w.next;
        if (w.next) |n| n.prev = w.prev;
        w.* = undefined;
    }
};

/// rlimit knobs applied to the child before it execs the real program (see
/// `Spec.rlimit`). Each field is optional; an unset field leaves that
/// resource at whatever the child would otherwise inherit. POSIX-only.
///
/// Implementation note: `std.process.spawn` (the `Io.Threaded` POSIX
/// backend) has no post-fork/pre-exec hook to run arbitrary code in the
/// child, so this is applied by inserting a small `/bin/sh -c '<ulimit
/// ...>; exec "$@"'` wrapper in front of `Spec.argv` — the IMMEDIATE child
/// (the shell) sets its own limits via the POSIX `ulimit` builtin (itself a
/// thin wrapper over `setrlimit`), which POSIX guarantees are inherited
/// across `exec`, then the shell replaces itself with the real program
/// image. `Spec.argv`'s elements are passed to the shell as positional
/// parameters (`"$@"`) — never re-parsed as shell syntax — so this
/// introduces no shell-injection surface; only the numeric limit VALUES
/// (formatted by this module, never caller-supplied text) are embedded in
/// the generated script.
pub const RlimitSpec = struct {
    /// `RLIMIT_CPU`, seconds. The kernel delivers `SIGXCPU` once the
    /// process's cumulative CPU time reaches the limit (default
    /// disposition: terminate).
    cpu_seconds: ?u64 = null,
    /// `RLIMIT_AS`, bytes. Caps total virtual address space; further
    /// allocation (mmap/brk) fails with `ENOMEM` once reached. Rounded UP
    /// to the whole kilobytes `ulimit -v` takes, so the requested byte cap
    /// is never silently loosened.
    address_space_bytes: ?u64 = null,
    /// `RLIMIT_NOFILE`, count. Caps simultaneously open file descriptors.
    open_files: ?u64 = null,
    /// `RLIMIT_FSIZE`, bytes. Caps the size of any file the process writes;
    /// exceeding it delivers `SIGXFSZ` (default disposition: terminate) on
    /// the write that would cross the limit. Rounded UP to the whole
    /// 512-byte blocks `ulimit -f` takes, so the requested byte cap is
    /// never silently loosened.
    file_size_bytes: ?u64 = null,
};

/// `wait4`'s resource usage record (`std.posix.rusage`); `void` on Windows,
/// where `Output.rusage` is always `null`.
pub const Rusage = switch (builtin.os.tag) {
    .windows => void,
    else => std.posix.rusage,
};

/// How a child ended, with what `Term` alone cannot carry. See
/// `waitTolerantExit`.
pub const Exit = struct {
    term: Term,
    /// `WCOREDUMP`: the signal that killed the child also dumped core.
    core_dumped: bool = false,
    rusage: ?Rusage = null,
};

/// Result of a blocking `run`/`runTimeout`. Caller owns `stdout`/`stderr`.
pub const Output = struct {
    term: Term,
    stdout: []u8,
    stderr: []u8,
    /// Child emitted more than `max_output_bytes` on the respective stream;
    /// the returned slice is the kept prefix.
    truncated_stdout: bool,
    truncated_stderr: bool,
    /// `runTimeout` only (always `false` from `run`): the respective
    /// stream's capture was cut short by `runTimeout`'s own deadline, NOT
    /// by EOF — meaning a descendant the (now-killed) child forked is still
    /// holding that pipe's write end open, so more output than what is
    /// here may exist and will never arrive. Distinct from `truncated_*`,
    /// which means "more bytes arrived than `max_output_bytes` could hold";
    /// this means "fewer bytes may have been captured than the child would
    /// eventually have produced, because waiting for the rest would have
    /// made `runTimeout` itself unbounded". See F1's disposition in the
    /// audit record.
    stdout_deadline_stopped: bool = false,
    stderr_deadline_stopped: bool = false,
    /// `Spec.cancel` was requested while the child ran, and the child was
    /// sent the kill. `term` still says how it actually ended — a child
    /// that had just exited on its own keeps its `.exited` code.
    canceled: bool = false,
    /// `runTimeout`'s own deadline elapsed while the child ran, and the child
    /// was sent the stop (SIGTERM or SIGKILL, see `Spec.cancel_grace_ns`).
    /// Together with `canceled` this says WHY `term` is a signal.
    timed_out: bool = false,
    /// Only with `Spec.cancel_grace_ns`: the child did not exit within the
    /// grace after SIGTERM and was SIGKILLed. `false` while `canceled` or
    /// `timed_out` is set means it exited on its own within the grace.
    grace_expired: bool = false,
    /// `term` is `.signal` and the kernel wrote a core dump (`WCOREDUMP`,
    /// bit 0x80 of the wait status). `false` when no core was produced
    /// (`RLIMIT_CORE` 0, a core pattern that refuses it) and on targets or
    /// races where the status is unreadable (`.unknown`).
    core_dumped: bool = false,
    /// Resource usage of the child as reported by `wait4` (CPU times, peak
    /// RSS in `maxrss`, page faults, context switches). `null` where the
    /// reap did not return one: Windows, targets without `wait4`, or the
    /// out-of-band-reaped `.unknown` case.
    rusage: ?Rusage = null,

    pub fn deinit(self: *Output, gpa: std.mem.Allocator) void {
        gpa.free(self.stdout);
        gpa.free(self.stderr);
        self.* = undefined;
    }
};

// ── SIGCHLD reaping fixup ───────────────────────────────────────────────────

var reaping_guard = std.atomic.Value(bool).init(false);

/// Ensure the process's `SIGCHLD` disposition lets `waitpid` observe exited
/// children. If the disposition is inherited as `SIG_IGN`, the kernel
/// auto-reaps every child and every later `waitpid` returns `ECHILD`; we flip
/// ONLY `SIG_IGN` → `SIG_DFL`. A real installed handler is left untouched (a
/// handler without `SA_NOCLDWAIT` still leaves children reapable). Idempotent,
/// threadsafe, and a no-op on Windows. Called automatically before every spawn;
/// exposed for callers who fork/spawn children by other means.
pub fn ensureChildReaping() void {
    switch (builtin.os.tag) {
        .windows => {},
        else => if (!reaping_guard.swap(true, .acq_rel)) restoreChildReaping(),
    }
}

fn restoreChildReaping() void {
    switch (builtin.os.tag) {
        .windows => {},
        else => {
            const posix = std.posix;
            var current: posix.Sigaction = undefined;
            posix.sigaction(posix.SIG.CHLD, null, &current);
            if (current.handler.handler == posix.SIG.IGN) {
                const act: posix.Sigaction = .{
                    .handler = .{ .handler = posix.SIG.DFL },
                    .mask = posix.sigemptyset(),
                    .flags = 0,
                };
                posix.sigaction(posix.SIG.CHLD, &act, null);
            }
        },
    }
}

// ── reap-race-tolerant wait ─────────────────────────────────────────────────

const have_wait4 = switch (builtin.os.tag) {
    .linux => @hasField(std.os.linux.SYS, "wait4"),
    .dragonfly, .freebsd, .netbsd, .openbsd, .illumos, .serenity, .driverkit, .ios, .maccatalyst, .macos, .tvos, .visionos, .watchos => true,
    else => false,
};

/// A `Child.wait` that survives the child being reaped out-of-band by another
/// in-process `wait4(-1)` waiter. On POSIX we reap the pid ourselves through a
/// path that maps `ECHILD` to `.unknown` (rather than the panic `Child.wait`
/// would raise) and close the child's still-open pipe ends manually. On Windows
/// there is no `wait4(-1)` reaper, so we defer to std.
///
/// Design decision: we use `std.posix.system.wait4`/`waitpid` (the same syscall
/// interface std itself uses) rather than `std.c.waitpid`. On Linux
/// `posix.system` is `std.os.linux`, i.e. raw syscalls — so this stays
/// libc-free, which is the whole point of the workspace. `std.posix.waitpid`
/// does not exist in 0.16, and `std.process.Child.wait` deliberately panics on
/// `ECHILD`, so a hand-rolled reap is unavoidable.
pub fn waitTolerant(io: std.Io, child: *std.process.Child) Term {
    return waitTolerantExit(io, child).term;
}

/// `waitTolerant` plus the core-dump flag and the child's `rusage`.
pub fn waitTolerantExit(io: std.Io, child: *std.process.Child) Exit {
    switch (builtin.os.tag) {
        .windows => return .{ .term = child.wait(io) catch Term{ .unknown = 0 } },
        else => {
            const exit: Exit = if (child.id) |pid| reapTolerantPosix(pid) else .{ .term = .{ .unknown = 0 } };
            // Mark reaped so a later std `kill`/`wait` is a safe no-op, and
            // close any pipe ends we still own (the new Child no longer
            // auto-closes them the way the old blocking wait did).
            child.id = null;
            if (child.stdin) |f| {
                f.close(io);
                child.stdin = null;
            }
            if (child.stdout) |f| {
                f.close(io);
                child.stdout = null;
            }
            if (child.stderr) |f| {
                f.close(io);
                child.stderr = null;
            }
            return exit;
        },
    }
}

/// std's `Child.kill` (signal and reap), plus the pidfd bookkeeping the reap
/// would otherwise skip.
fn killChild(io: std.Io, child: *std.process.Child) void {
    const id = child.id;
    child.kill(io);
    if (builtin.os.tag != .windows) {
        if (id) |pid| pidfds.remove(pid);
    }
}

fn exitOf(status: u32, ru: ?Rusage) Exit {
    return .{ .term = statusToTerm(status), .core_dumped = statusCoreDumped(status), .rusage = ru };
}

fn reapTolerantPosix(pid: std.posix.pid_t) Exit {
    // The pidfd (if the spawner took one) is closed once the pid is reaped.
    defer pidfds.remove(pid);
    const posix = std.posix;
    var status: if (builtin.link_libc) c_int else i32 = undefined;
    if (have_wait4) {
        var ru: posix.rusage = undefined;
        while (true) switch (posix.errno(posix.system.wait4(pid, &status, 0, &ru))) {
            .SUCCESS => return exitOf(@bitCast(status), ru),
            .INTR => continue,
            // Reaped out-of-band (or auto-reaped): child is gone but its status
            // is unreadable. This is the case std would panic on.
            .CHILD => return .{ .term = .{ .unknown = 0 } },
            else => return .{ .term = .{ .unknown = 0 } },
        };
    }
    while (true) switch (posix.errno(posix.system.waitpid(pid, &status, 0))) {
        .SUCCESS => return exitOf(@bitCast(status), null),
        .INTR => continue,
        .CHILD => return .{ .term = .{ .unknown = 0 } },
        else => return .{ .term = .{ .unknown = 0 } },
    };
}

/// `WCOREDUMP(status)`: killed by a signal AND the 0x80 core bit is set.
fn statusCoreDumped(status: u32) bool {
    return std.posix.W.IFSIGNALED(status) and (status & 0x80) != 0;
}

fn statusToTerm(status: u32) Term {
    const W = std.posix.W;
    return if (W.IFEXITED(status))
        .{ .exited = W.EXITSTATUS(status) }
    else if (W.IFSIGNALED(status))
        .{ .signal = W.TERMSIG(status) }
    else if (W.IFSTOPPED(status))
        .{ .stopped = W.STOPSIG(status) }
    else
        .{ .unknown = status };
}

// ── signal delivery ─────────────────────────────────────────────────────────

const SigKind = enum { term, kill, raw };

fn deliver(child: *std.process.Child, kind: SigKind, raw: u8) void {
    const id = child.id orelse return;
    switch (builtin.os.tag) {
        .windows => {
            const K = struct {
                extern "kernel32" fn TerminateProcess(h: std.os.windows.HANDLE, code: std.os.windows.UINT) callconv(.winapi) std.os.windows.BOOL;
            };
            _ = K.TerminateProcess(id, 1);
        },
        else => {
            const sig: std.posix.SIG = switch (kind) {
                .term => .TERM,
                .kill => .KILL,
                .raw => @fromBackingInt(@intCast(raw)),
            };
            // Through the pidfd when the spawner took one: it names the process
            // itself, so there is no pid to have been recycled.
            if (pidfds.signal(id, sig)) return;
            if (!stillOurChild(id)) return; // see `stillOurChild`
            // sweep PR-3: not `std.posix.kill` -- it has `.INVAL => unreachable`
            // and `Handle.signal` takes any u8 (200 is EINVAL, not a bug here).
            _ = std.posix.system.kill(id, sig);
        },
    }
}

/// pid → pidfd of the children the Linux spawner started, so a signal can go
/// through the pidfd and cannot reach a recycled pid (`pidfd_send_signal` names
/// the process, not the number). Bounded and allocation-free; a child that does
/// not fit (or on a kernel without `CLONE_PIDFD`) is signalled by pid as before.
/// The lock is held across the signal syscall, so `remove` cannot close a
/// descriptor another thread is about to use.
const PidfdTable = struct {
    const cap = 256;
    lock: std.atomic.Mutex = .unlocked,
    /// `i32` is `pid_t` and `fd_t` on Linux; on Windows both are handles (pointers, with no zero or -1 to
    /// `@splat`), where the table stays empty: every method returns before touching it off Linux.
    pids: [cap]i32 = @splat(0),
    fds: [cap]i32 = @splat(-1),

    fn acquire(t: *PidfdTable) void {
        while (!t.lock.tryLock()) std.atomic.spinLoopHint();
    }

    /// Takes ownership of `fd` (closed on `remove`, or at once when it does not fit).
    fn add(t: *PidfdTable, pid: std.posix.pid_t, fd: std.posix.fd_t) void {
        if (builtin.os.tag != .linux or fd < 0) return;
        t.acquire();
        defer t.lock.unlock();
        var free: ?usize = null;
        for (t.pids, 0..) |p, i| {
            if (t.fds[i] < 0) {
                if (free == null) free = i;
            } else if (p == pid) {
                // The pid was recycled after a reap this table never saw.
                _ = std.os.linux.close(t.fds[i]);
                t.fds[i] = fd;
                return;
            }
        }
        if (free) |i| {
            t.pids[i] = pid;
            t.fds[i] = fd;
        } else _ = std.os.linux.close(fd);
    }

    fn remove(t: *PidfdTable, pid: std.posix.pid_t) void {
        if (builtin.os.tag != .linux) return;
        t.acquire();
        defer t.lock.unlock();
        for (t.pids, 0..) |p, i| {
            if (t.fds[i] >= 0 and p == pid) {
                _ = std.os.linux.close(t.fds[i]);
                t.fds[i] = -1;
                return;
            }
        }
    }

    /// Signals through the pidfd. True when `pid` has one (whatever the kernel
    /// answered: a reaped process is `ESRCH`, and that is the whole point).
    fn signal(t: *PidfdTable, pid: std.posix.pid_t, sig: std.posix.SIG) bool {
        if (builtin.os.tag != .linux) return false;
        t.acquire();
        defer t.lock.unlock();
        for (t.pids, 0..) |p, i| {
            if (t.fds[i] >= 0 and p == pid) {
                _ = std.os.linux.pidfd_send_signal(t.fds[i], sig, null, 0);
                return true;
            }
        }
        return false;
    }

    /// Does `pid` have a pidfd whose process still exists (not yet reaped)?
    fn alive(t: *PidfdTable, pid: std.posix.pid_t) bool {
        if (builtin.os.tag != .linux) return false;
        t.acquire();
        defer t.lock.unlock();
        for (t.pids, 0..) |p, i| {
            if (t.fds[i] >= 0 and p == pid) {
                const sig: std.posix.SIG = @fromBackingInt(0);
                return std.os.linux.errno(std.os.linux.pidfd_send_signal(t.fds[i], sig, null, 0)) == .SUCCESS;
            }
        }
        return false;
    }

    /// Entries in use (tests).
    fn count(t: *PidfdTable) usize {
        t.acquire();
        defer t.lock.unlock();
        var n: usize = 0;
        for (t.fds) |fd| {
            if (fd >= 0) n += 1;
        }
        return n;
    }
};

var pidfds: PidfdTable = .{};

/// Is `pid` still one of OUR children — i.e. not yet reaped by anybody?
///
/// `waitid` with `WNOHANG | WNOWAIT` is a non-destructive question: it never
/// consumes the exit status (so `waitTolerant` still gets it), it returns
/// without blocking whether the child is running or a zombie, and it answers
/// `ECHILD` exactly when the pid is no longer ours.
///
/// This exists because of the module's own premise. If a sibling thread's
/// `wait4(-1)` reaps our child, the pid is FREE and the host's next `fork`
/// can take it -- while `child.id` is still set (nothing nulls it until
/// `waitTolerant` runs) and the timeout killer thread is still armed. The
/// signal would then land on a stranger, and for `deliverGroup` it is
/// `kill(-pid, SIGKILL)`: a whole recycled process GROUP. Reproduced: after
/// an out-of-band reap, `child.id` is still set and both `deliver` and
/// `deliverGroup` proceeded to signal the freed pid.
///
/// ⚠ **This NARROWS the window, it does not close it.** The pid can be
/// reaped between this answer and the `kill` below. It is the fallback for a
/// child without a pidfd (std's spawner, a kernel before 5.2, a full
/// `PidfdTable`, a signal to a whole group); a child the Linux spawner started
/// is signalled through its pidfd (`PidfdTable`) instead. Non-Linux keeps the
/// unguarded behaviour, recorded in `SPEC.md`.
fn stillOurChild(pid: std.posix.pid_t) bool {
    if (builtin.os.tag != .linux) return true;
    var info: std.os.linux.siginfo_t = undefined;
    const L = std.os.linux;
    const rc = L.waitid(.PID, pid, &info, L.W.NOHANG | L.W.NOWAIT | L.W.EXITED, null);
    return std.os.linux.errno(rc) != .CHILD;
}

/// Like `deliver`, but signals the child's entire process GROUP
/// (`kill(-pgid, sig)`) instead of just the direct child, reaching
/// descendants the child forked into the same group (e.g. a shell's
/// background jobs). Only takes effect if `grouped` is true (i.e.
/// `Spec.new_process_group` was set at spawn time, so the group id is
/// known to equal the child's own pid) — otherwise a documented no-op, so a
/// caller can never accidentally signal ITS OWN process group (which the
/// child would still belong to without `new_process_group`). Falls back to
/// `deliver` on Windows, which has no POSIX process-group concept.
fn deliverGroup(child: *std.process.Child, kind: SigKind, raw: u8, grouped: bool) void {
    if (!grouped) return;
    switch (builtin.os.tag) {
        .windows => deliver(child, kind, raw),
        else => {
            const id = child.id orelse return;
            const sig: std.posix.SIG = switch (kind) {
                .term => .TERM,
                .kill => .KILL,
                .raw => @fromBackingInt(@intCast(raw)),
            };
            // A pidfd cannot signal a group, but it answers whether the leader
            // is still ours: while it is (even as an unreaped zombie) its pid
            // cannot have been recycled, and the group id with it.
            if (!pidfds.alive(id) and !stillOurChild(id)) return; // see `stillOurChild`
            _ = std.posix.system.kill(-id, sig); // sweep PR-3, see `deliver`
        },
    }
}

/// Has `pid` already exited (zombie, not yet reaped by us)? Exact on Linux:
/// `waitid(WNOHANG | WNOWAIT | WEXITED)` fills `code` only when a child is
/// waitable, and never consumes the status. A pid that is no longer ours
/// (`ECHILD`) counts as exited. Other targets cannot ask cheaply: `false`.
fn childExited(pid: std.posix.pid_t) bool {
    if (builtin.os.tag != .linux) return false;
    const L = std.os.linux;
    var info = std.mem.zeroes(L.siginfo_t);
    const rc = L.waitid(.PID, pid, &info, L.W.NOHANG | L.W.NOWAIT | L.W.EXITED, null);
    if (std.os.linux.errno(rc) == .CHILD) return true;
    return info.code != 0;
}

/// Block until `child` has exited, WITHOUT reaping it: the zombie keeps its
/// pid, so a signal the killer thread sends meanwhile can never reach a
/// recycled one. Linux only (`waitid` with `WNOWAIT`); elsewhere it returns
/// at once, and a child that closed its pipes but runs on is waited for, not
/// killed (see `runKilled`).
fn waitExitNoReap(child: *std.process.Child) void {
    if (builtin.os.tag != .linux) return;
    const id = child.id orelse return;
    const L = std.os.linux;
    while (true) {
        var info = std.mem.zeroes(L.siginfo_t);
        const rc = L.waitid(.PID, id, &info, L.W.EXITED | L.W.NOWAIT, null);
        switch (std.os.linux.errno(rc)) {
            .INTR => continue,
            else => return, // exited, or not ours to wait for (ECHILD)
        }
    }
}

const grace_poll_ns: u64 = 5 * std.time.ns_per_ms;

/// Wait up to `grace_ns` for the child to exit; `true` if it did (or `stop`
/// was raised, meaning the caller already knows the run is over).
fn waitExitWithin(child: *std.process.Child, grace_ns: u64, stop: ?*const std.atomic.Value(bool)) bool {
    const id = child.id orelse return true;
    return waitPidExitWithin(id, grace_ns, stop);
}

fn waitPidExitWithin(id: std.process.Child.Id, grace_ns: u64, stop: ?*const std.atomic.Value(bool)) bool {
    const end_ns = monoNowNs() +| grace_ns;
    while (true) {
        if (childExited(id)) return true;
        if (stop) |s| if (s.load(.acquire)) return true;
        const rem = remainingNs(end_ns);
        if (rem == 0) return false;
        sleepNs(@min(rem, grace_poll_ns));
    }
}

/// SIGTERM, wait up to `grace_ns`, SIGKILL if still running. `group` signals
/// `-pgid` (caller guarantees `new_process_group`). Returns `true` if the
/// child exited within the grace (no SIGKILL sent). Not on Windows.
fn termThenKill(child: *std.process.Child, group: bool, grace_ns: u64, stop: ?*const std.atomic.Value(bool)) bool {
    if (group) deliverGroup(child, .term, 0, true) else deliver(child, .term, 0);
    if (waitExitWithin(child, grace_ns, stop)) return true;
    if (group) deliverGroup(child, .kill, 0, true) else deliver(child, .kill, 0);
    return false;
}

// ── spawn helper ────────────────────────────────────────────────────────────

fn toStdIo(m: StdioMode) std.process.SpawnOptions.StdIo {
    return switch (m) {
        .close => .close,
        .inherit => .inherit,
        .pipe => .pipe,
        .ignore => .ignore,
        .file => |f| .{ .file = f },
        // Resolved by `spawnChild` (needs the stdout wiring); never reached.
        .stdout => unreachable,
    };
}

/// `error.NulByte` for an interior NUL in anything handed to the kernel as a C
/// string: every `argv` element, `cwd`, and (unless `env_mode == .inherit`,
/// which ignores `Spec.env`) every `env` value (`Environ.Map.put` already
/// asserts a key has none). Go's `os/exec`
/// (`syscall.ByteSliceFromString` -> EINVAL) and Rust's `Command` ("nul byte
/// found in provided data") refuse these before spawning; truncating at the
/// NUL would run a different program or argument than the caller wrote.
fn rejectNul(spec: Spec) error{NulByte}!void {
    for (spec.argv) |a| if (std.mem.findScalar(u8, a, 0) != null) return error.NulByte;
    if (spec.cwd) |c| if (std.mem.findScalar(u8, c, 0) != null) return error.NulByte;
    if (spec.env_mode != .inherit) if (spec.env) |m| {
        var it = m.iterator();
        while (it.next()) |e| {
            if (std.mem.findScalar(u8, e.value_ptr.*, 0) != null) return error.NulByte;
        }
    };
}

fn spawnChild(gpa: std.mem.Allocator, io: std.Io, spec: Spec) !std.process.Child {
    try rejectNul(spec);
    // Before anything here opens a descriptor: a closed number in `pass_fds`
    // could be taken by one of our own pipes, and the child would then get
    // that pipe under it.
    try rejectClosedPassFds(spec);
    var env_holder: ?std.process.Environ.Map = null;
    defer if (env_holder) |*m| m.deinit();

    const env_ptr: ?*const std.process.Environ.Map = switch (spec.env_mode) {
        .inherit => null,
        .clear => blk: {
            var m = std.process.Environ.Map.init(gpa);
            errdefer m.deinit();
            if (spec.env) |src| try copyEnv(&m, src);
            env_holder = m;
            break :blk &env_holder.?;
        },
        .merge => blk: {
            var m = std.process.Environ.Map.init(gpa);
            errdefer m.deinit();
            try loadParentEnv(gpa, io, &m);
            if (spec.env) |src| try copyEnv(&m, src);
            env_holder = m;
            break :blk &env_holder.?;
        },
    };

    const cwd: std.process.Child.Cwd = if (spec.cwd) |p| .{ .path = p } else .inherit;

    // The PATH that resolves a bare argv[0] when it is not the parent's.
    const path_override: ?[]const u8 = switch (spec.path_policy) {
        .parent => null,
        .child_env => if (env_ptr) |m| (m.get("PATH") orelse std.Io.Threaded.default_PATH) else null,
        .none => ".",
    };

    // rlimit sandbox: wrap argv through a small ulimit-then-exec shell (see
    // `RlimitSpec`). The wrapper's own storage only needs to stay alive for
    // the duration of the spawn call below (fork+exec is synchronous), so it
    // is freed via `defer` right here rather than escaping this function.
    var rlimit_wrap: ?RlimitWrap = null;
    defer if (rlimit_wrap) |*w| w.deinit(gpa);
    const effective_argv: []const []const u8 = blk: {
        const r = spec.rlimit orelse break :blk spec.argv;
        if (builtin.os.tag == .windows) return error.OperationUnsupported;
        // No program: the same answer as without `rlimit`. The wrapper would
        // run `sh -c '<ulimit ...>; exec "$@"' sh` with nothing to exec, and
        // `exec` without an operand ends the shell with status 0.
        if (spec.argv.len == 0) return error.FileNotFound;
        rlimit_wrap = try buildRlimitWrap(gpa, io, spec.argv, r, path_override);
        break :blk rlimit_wrap.?.argv;
    };

    // stdio wiring. `stderr = .stdout` makes fd 2 the same open file as fd 1:
    // with a captured stdout we create ONE pipe here and hand its write end to
    // std as `.file` for both streams (std dup2s it onto 1 and 2, so the
    // kernel sees a single pipe and the write order is preserved). The pipe is
    // O_CLOEXEC, so no concurrently spawned sibling inherits it; the parent's
    // copy of the write end is closed right after the spawn (EOF must arrive
    // when the child tree is gone) and the read end becomes `Child.stdout`.
    if (spec.stdin == .stdout or spec.stdout == .stdout) return error.InvalidStdio;
    const merge = spec.stderr == .stdout;
    if (merge and spec.stdout == .close) return error.InvalidStdio;
    //
    // `.pipe` streams are also created HERE rather than by std (workaround,
    // std 0.17.0 pipe leak on failed spawn): `Io.Threaded.processSpawnPosix`
    // returns the child's exec error without closing the parent's pipe ends it
    // had already made, so every failed spawn (program missing, not
    // executable, bad cwd) leaked one descriptor per `.pipe` stream. Pipes we
    // own are closed on that path. Same CLOEXEC discipline as above.
    var in_io = toStdIo(spec.stdin);
    var out_io = toStdIo(spec.stdout);
    var err_io = if (merge) out_io else toStdIo(spec.stderr);
    var in_pipe: PipeEnds = .{};
    var out_pipe: PipeEnds = .{};
    var err_pipe: PipeEnds = .{};
    defer {
        in_pipe.closeChild(io);
        out_pipe.closeChild(io);
        err_pipe.closeChild(io);
    }
    errdefer {
        in_pipe.closeParent(io);
        out_pipe.closeParent(io);
        err_pipe.closeParent(io);
    }
    if (builtin.os.tag == .windows) {
        if (merge and spec.stdout == .pipe) return error.OperationUnsupported;
    } else {
        if (spec.stdin == .pipe) {
            in_pipe = try PipeEnds.make(.parent_writes);
            in_io = .{ .file = in_pipe.child.? };
        }
        if (spec.stdout == .pipe) {
            out_pipe = try PipeEnds.make(.parent_reads);
            out_io = .{ .file = out_pipe.child.? };
            if (merge) err_io = out_io;
        }
        if (!merge and spec.stderr == .pipe) {
            err_pipe = try PipeEnds.make(.parent_reads);
            err_io = .{ .file = err_pipe.child.? };
        }
    }

    // fd-hygiene note: any parent fd NOT marked FD_CLOEXEC is inherited by
    // the child across this spawn — `Spec` only controls stdin/stdout/stderr
    // (`StdioMode`) and `pass_fds`; it does not close arbitrary other open
    // fds (no `close_fds` walk). Callers that hold sensitive fds open
    // (sockets, secret-bearing files, …) must set FD_CLOEXEC on them
    // themselves if the child must not inherit them. `pass_fds` goes
    // through std's `inherit_files`, which clears FD_CLOEXEC after the fork,
    // in the child only (race-free, same fd number).
    var child = spawned: {
        if (comptime vfork_spawn.supported) if (!(builtin.is_test and force_std_spawn)) {
            if (try spawnVfork(gpa, io, spec, effective_argv, env_ptr, in_io, out_io, err_io)) |c| break :spawned c;
        };
        // std's spawn runs no code of ours in the child.
        if (needsOwnSpawner(spec)) return error.OperationUnsupported;
        // std resolves a bare argv[0] on the parent's PATH, so another policy is
        // applied here by replacing it with the resolved path.
        var policy_argv0: ?[]u8 = null;
        defer if (policy_argv0) |a| gpa.free(a);
        var policy_argv: []const []const u8 = effective_argv;
        var policy_argv_buf: ?[][]const u8 = null;
        defer if (policy_argv_buf) |a| gpa.free(a);
        if (path_override) |po| {
            if (effective_argv.len > 0 and std.mem.findScalar(u8, effective_argv[0], '/') == null) {
                policy_argv0 = if (spec.path_policy == .none)
                    try std.fmt.allocPrint(gpa, "./{s}", .{effective_argv[0]})
                else
                    (try resolveArgv0ForRlimit(gpa, io, effective_argv[0], po)) orelse return error.FileNotFound;
                policy_argv_buf = try gpa.dupe([]const u8, effective_argv);
                policy_argv_buf.?[0] = policy_argv0.?;
                policy_argv = policy_argv_buf.?;
            }
        }
        break :spawned try std.process.spawn(io, .{
            .argv = policy_argv,
            .cwd = cwd,
            .environ_map = env_ptr,
            .stdin = in_io,
            .stdout = out_io,
            .stderr = err_io,
            .create_no_window = true,
            .inherit_files = spec.pass_fds,
            .uid = spec.uid,
            .gid = spec.gid,
            // `pgid` is `?posix.pid_t` — an integer on POSIX, but a HANDLE
            // (`?*anyopaque`) on Windows, where the POSIX "0 = lead your own
            // group" literal does not typecheck. `Spec.new_process_group` is
            // documented as a no-op on Windows anyway, so branch at comptime and
            // keep that promise rather than failing to build there.
            .pgid = if (builtin.os.tag == .windows) null else if (spec.new_process_group) 0 else null,
        });
    };
    // Ownership of the parent ends moves to the Child (std left these null,
    // it was given `.file`s).
    if (in_pipe.parent) |f| {
        child.stdin = f;
        in_pipe.parent = null;
    }
    if (out_pipe.parent) |f| {
        child.stdout = f;
        out_pipe.parent = null;
    }
    if (err_pipe.parent) |f| {
        child.stderr = f;
        err_pipe.parent = null;
    }
    return child;
}

/// `error.Unexpected` (what the spawn itself reports for a descriptor it
/// cannot keep) for a `Spec.pass_fds` entry that is not open.
fn rejectClosedPassFds(spec: Spec) !void {
    if (builtin.os.tag == .windows or builtin.os.tag == .wasi) return;
    for (spec.pass_fds) |f| {
        const rc = std.posix.system.fcntl(f.handle, std.posix.F.GETFD, @as(usize, 0));
        if (std.posix.errno(rc) != .SUCCESS) return error.Unexpected;
    }
}

/// Whether `spec` asks for something only `vfork_spawn` can do.
fn needsOwnSpawner(spec: Spec) bool {
    return spec.setsid or spec.umask != null or spec.parent_death_signal != null or
        spec.no_new_privs or spec.landlock_ruleset_fd != null or spec.landlock_restrict_flags != 0;
}

/// Whether the child leads a process group of its own.
fn leadsGroup(spec: Spec) bool {
    return spec.new_process_group or spec.setsid;
}

/// Tests only: take the `std.process.spawn` path on a target that has our own.
var force_std_spawn: bool = false;

/// Linux: spawn through `vfork_spawn` (clone with CLONE_VM | CLONE_VFORK) —
/// constant cost however much memory this process maps, where std's
/// `fork()` copies page tables (measured 31 ms per spawn at 512 MiB RSS).
/// The same inputs as the std call in `spawnChild`, the same errors.
fn spawnVfork(
    gpa: std.mem.Allocator,
    io: std.Io,
    spec: Spec,
    argv: []const []const u8,
    env_ptr: ?*const std.process.Environ.Map,
    in_io: std.process.SpawnOptions.StdIo,
    out_io: std.process.SpawnOptions.StdIo,
    err_io: std.process.SpawnOptions.StdIo,
) !?std.process.Child {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // argv[0] is searched on the PARENT's PATH (std's rule); the child's
    // environment is `env_ptr` or, for `.inherit`, the parent's.
    var parent: std.process.Environ.Map = .init(arena);
    // Without a readable /proc/self/environ (chroot, sandbox) the parent's
    // environment is unknown here: std's spawn has it, so let std do this one
    // rather than hand the child an empty environment (review 2026-10-20 M1).
    if (!try readProcEnviron(arena, io, &parent)) return null;
    const env_map: *const std.process.Environ.Map = env_ptr orelse &parent;
    const search_path = switch (spec.path_policy) {
        .parent => parent.get("PATH") orelse std.Io.Threaded.default_PATH,
        .child_env => env_map.get("PATH") orelse std.Io.Threaded.default_PATH,
        .none => ".",
    };
    var entries: std.ArrayList([]const u8) = .empty;
    var it = env_map.iterator();
    while (it.next()) |e| {
        // std removes it when no progress node is passed; so do we.
        if (std.mem.eql(u8, e.key_ptr.*, "ZIG_PROGRESS")) continue;
        try entries.append(arena, try std.fmt.allocPrint(arena, "{s}={s}", .{ e.key_ptr.*, e.value_ptr.* }));
    }
    const fds = try arena.alloc(std.posix.fd_t, spec.pass_fds.len);
    for (spec.pass_fds, fds) |f, *d| d.* = f.handle;

    var pidfd: std.posix.fd_t = -1;
    const pid = try vfork_spawn.spawn(gpa, .{
        .pidfd = &pidfd,
        .argv = argv,
        .cwd = spec.cwd,
        .env = entries.items,
        .search_path = search_path,
        .stdin = toVforkStdio(in_io),
        .stdout = toVforkStdio(out_io),
        .stderr = toVforkStdio(err_io),
        .pass_fds = fds,
        .uid = spec.uid,
        .gid = spec.gid,
        // A session leader cannot `setpgid`, and needs none: it leads a group.
        .pgid = if (spec.new_process_group and !spec.setsid) 0 else null,
        .reset_signal_mask = spec.reset_signal_mask,
        .setsid = spec.setsid,
        .umask = spec.umask,
        .parent_death_signal = spec.parent_death_signal,
        .no_new_privs = spec.no_new_privs,
        .landlock_ruleset_fd = spec.landlock_ruleset_fd,
        .landlock_restrict_flags = spec.landlock_restrict_flags,
    });
    pidfds.add(pid, pidfd);
    return .{ .id = pid, .thread_handle = {}, .stdin = null, .stdout = null, .stderr = null, .request_resource_usage_statistics = false };
}

fn toVforkStdio(s: std.process.SpawnOptions.StdIo) vfork_spawn.Stdio {
    return switch (s) {
        .inherit => .inherit,
        .close => .close,
        .ignore => .ignore,
        .file => |f| .{ .fd = f.handle },
        // `spawnChild` replaces every `.pipe` with a `.file` it owns on POSIX.
        .pipe => unreachable,
    };
}

/// One `O_CLOEXEC` pipe we create for a child's stream: `child` is the end
/// handed to std (it `dup2`s it onto fd 0/1/2, clearing CLOEXEC there only),
/// `parent` the end the caller keeps. POSIX only.
const PipeEnds = struct {
    parent: ?std.Io.File = null,
    child: ?std.Io.File = null,

    const Dir = enum { parent_reads, parent_writes };

    fn make(dir: Dir) !PipeEnds {
        const fds = try std.Io.Threaded.pipe2(.{ .CLOEXEC = true });
        const r: std.Io.File = .{ .handle = fds[0], .flags = .{ .nonblocking = false } };
        const w: std.Io.File = .{ .handle = fds[1], .flags = .{ .nonblocking = false } };
        // A captured stream gets a 256 KiB pipe (Linux, best effort): fewer
        // wakeups of the drainer and larger reads into the capture buffer.
        // Not 1 MiB: pipe pages count against the user's
        // pipe-user-pages-soft (64 MiB by default), and past it the kernel
        // shrinks EVERY new pipe of that user (review 2026-10-20 M2).
        if (builtin.os.tag == .linux and dir == .parent_reads)
            _ = std.os.linux.fcntl(fds[0], std.os.linux.F.SETPIPE_SZ, 256 * 1024);
        return switch (dir) {
            .parent_reads => .{ .parent = r, .child = w },
            .parent_writes => .{ .parent = w, .child = r },
        };
    }

    fn closeChild(p: *PipeEnds, io: std.Io) void {
        if (p.child) |f| f.close(io);
        p.child = null;
    }

    fn closeParent(p: *PipeEnds, io: std.Io) void {
        if (p.parent) |f| f.close(io);
        p.parent = null;
    }
};

const RlimitWrap = struct {
    /// `["/bin/sh", "-c", script, "sh", <argv0 (possibly resolved)>,
    /// <spec.argv[1..]...>]`. `argv[2]` (the script) borrows `script`'s
    /// storage; `argv[4]` borrows `resolved_argv0` when that is non-null,
    /// otherwise (and every other element) borrows either a literal or the
    /// caller's `spec.argv`.
    argv: []const []const u8,
    script: []u8,
    /// Owned storage for a PATH-resolved `argv[0]` — see `resolveArgv0ForRlimit`.
    resolved_argv0: ?[]u8 = null,

    fn deinit(w: *RlimitWrap, gpa: std.mem.Allocator) void {
        gpa.free(w.argv);
        gpa.free(w.script);
        if (w.resolved_argv0) |s| gpa.free(s);
    }
};

/// Resolve `argv0` against the PARENT's real `PATH` (read fresh via
/// `loadParentEnv`, independent of `Spec.env_mode`) and return an owned
/// absolute path, so the rlimit wrapper's `exec "$@"` can use it directly
/// instead of letting the shell search the CHILD's `PATH`.
///
/// Returns `null` — meaning "pass `argv0` through unresolved, exactly as
/// before this existed" — in two cases: `argv0` already contains a `/` (per
/// POSIX/shell convention that means "use it as-is, no search", so there is
/// nothing to resolve), or nothing matching was found anywhere on the
/// parent's `PATH` (the eventual `exec` then fails exactly as it would have
/// without this resolution — not a regression, just nothing to fix).
///
/// This exists because `Spec`'s own doc comment promises argv[0] resolution
/// "ALWAYS reads from the real parent process environment, regardless of
/// `env_mode`" — true for a normal spawn (`std.process.spawn` resolves
/// bare argv[0] itself, against the real environment), but `Spec.rlimit`
/// routes through `/bin/sh -c 'ulimit ...; exec "$@"'` instead, and a POSIX
/// shell's own `exec` searches ITS environment's `PATH` — the CHILD's, per
/// `env_mode`. Measured (F2 in the audit record): `env_mode = .clear` with
/// `env.PATH` pointed at a planted decoy directory — without `rlimit`,
/// `error.FileNotFound` (the documented behaviour); with `rlimit` and no
/// fix, the decoy binary ran.
fn resolveArgv0ForRlimit(gpa: std.mem.Allocator, io: std.Io, argv0: []const u8, path_override: ?[]const u8) !?[]u8 {
    if (std.mem.findScalar(u8, argv0, '/') != null) return null;
    // `PathPolicy.none`: relative to the CHILD's cwd, which the shell wrapper
    // inherits, so it is not looked up here.
    if (path_override) |po| {
        if (std.mem.eql(u8, po, ".")) return try std.fmt.allocPrint(gpa, "./{s}", .{argv0});
    }

    var parent_env = std.process.Environ.Map.init(gpa);
    defer parent_env.deinit();
    try loadParentEnv(gpa, io, &parent_env);
    const path_var = path_override orelse parent_env.get("PATH") orelse return null;

    var it = std.mem.tokenizeScalar(u8, path_var, ':');
    while (it.next()) |dir| {
        var buf: [std.Io.Dir.max_path_bytes:0]u8 = undefined;
        const candidate = std.mem.printSentinel(&buf, "{s}/{s}", .{ dir, argv0 }, 0) catch continue;
        const rc = std.os.linux.access(candidate, std.posix.X_OK);
        if (std.os.linux.errno(rc) != .SUCCESS) continue;
        return try gpa.dupe(u8, candidate);
    }
    return null;
}

fn ceilDiv(numerator: u64, denominator: u64) u64 {
    // sweep PR-2: `numerator + denominator - 1` overflowed for numerators near
    // maxInt(u64) (panic in safe modes, a silently tiny limit in ReleaseFast).
    return numerator / denominator + @intFromBool(numerator % denominator != 0);
}

/// Builds the `/bin/sh -c '<ulimit ...>; exec "$@"' sh <argv...>` wrapper
/// documented on `RlimitSpec`. `sh`'s `ulimit` takes `-f` in 512-byte blocks
/// and `-v` in kilobytes (POSIX/dash/bash agree on this); `-t` (seconds) and
/// `-n` (fd count) are unit-for-unit. Each `ulimit` call is guarded with
/// `|| kill -s USR1 $$` so a platform that rejects a particular limit fails
/// the spawn loudly (a `Term` of `.signal = SIGUSR1`) instead of silently
/// running unsandboxed.
///
/// F3, 2026-09-10: this used to be `|| exit 121` — which the doc comment
/// ABOVE already (and wrongly) described as "surfacing as a non-`.exited`
/// `Term`". `exit 121` is `.exited = 121` by definition; it never was
/// anything else, and it collided head-on with a real program that happens
/// to exit 121 on its own (`sh -c 'exit 121'` produced the identical
/// `Term{.exited=121}` as a rejected `ulimit`, with no way to tell them
/// apart from `Term` alone). Signalling instead makes the two cases
/// genuinely distinguishable, because this branch can only ever run BEFORE
/// `exec "$@"` — the caller's program has not started yet, so it cannot
/// itself be the source of this specific signal. (`Handle.signal` could in
/// principle deliver `SIGUSR1` to an already-`exec`'d child for unrelated
/// reasons — that is a real but separate call, not this one.)
fn buildRlimitWrap(gpa: std.mem.Allocator, io: std.Io, argv: []const []const u8, r: RlimitSpec, path_override: ?[]const u8) !RlimitWrap {
    var script: std.ArrayList(u8) = .empty;
    errdefer script.deinit(gpa);
    if (r.cpu_seconds) |v| try script.print(gpa, "ulimit -t {d} || kill -s USR1 $$\n", .{v});
    if (r.file_size_bytes) |v| try script.print(gpa, "ulimit -f {d} || kill -s USR1 $$\n", .{ceilDiv(v, 512)});
    if (r.address_space_bytes) |v| try script.print(gpa, "ulimit -v {d} || kill -s USR1 $$\n", .{ceilDiv(v, 1024)});
    if (r.open_files) |v| try script.print(gpa, "ulimit -n {d} || kill -s USR1 $$\n", .{v});
    try script.print(gpa, "exec \"$@\"\n", .{});

    // Finalize the script buffer BEFORE it is referenced from `wrapped`:
    // `toOwnedSlice` is permitted to reallocate-and-copy (not just shrink
    // in place) if the allocator's `remap` declines, which would leave a
    // slice captured from `script.items` beforehand dangling.
    const script_owned = try script.toOwnedSlice(gpa);
    errdefer gpa.free(script_owned);

    // F2: resolve argv[0] against the PARENT's real PATH before handing it
    // to the shell's `exec "$@"` — otherwise the shell resolves it against
    // ITS OWN (i.e. the child's, per env_mode) environment, breaking the
    // resolution guarantee `Spec`'s doc comment makes. See
    // `resolveArgv0ForRlimit`.
    const resolved0: ?[]u8 = if (argv.len > 0) try resolveArgv0ForRlimit(gpa, io, argv[0], path_override) else null;
    errdefer if (resolved0) |s| gpa.free(s);

    var wrapped: std.ArrayList([]const u8) = .empty;
    errdefer wrapped.deinit(gpa);
    try wrapped.append(gpa, "/bin/sh");
    try wrapped.append(gpa, "-c");
    try wrapped.append(gpa, script_owned);
    try wrapped.append(gpa, "sh"); // becomes $0 inside the script; exec "$@" starts at argv[0] below
    if (resolved0) |s| {
        try wrapped.append(gpa, s);
        try wrapped.appendSlice(gpa, argv[1..]);
    } else {
        try wrapped.appendSlice(gpa, argv);
    }

    return .{ .argv = try wrapped.toOwnedSlice(gpa), .script = script_owned, .resolved_argv0 = resolved0 };
}

fn copyEnv(dst: *std.process.Environ.Map, src: *const std.process.Environ.Map) !void {
    var it = src.iterator();
    while (it.next()) |e| try dst.put(e.key_ptr.*, e.value_ptr.*);
}

fn loadParentEnv(gpa: std.mem.Allocator, io: std.Io, map: *std.process.Environ.Map) !void {
    switch (builtin.os.tag) {
        .windows => {
            const env: std.process.Environ = .{ .block = .global };
            var parent = try env.createMap(gpa);
            defer parent.deinit();
            try copyEnv(map, &parent);
        },
        else => {
            // /proc/self/environ is the libc-free way to read the ambient
            // environment without an `Init`. Absent on non-Linux POSIX → the
            // parent snapshot is simply empty (documented on EnvMode.merge).
            //
            // Deliberately NOT `file.reader(io, &buf)` + `allocRemaining`:
            // that path (`Io.Writer.Allocating.sendFile`) trusts
            // `File.Reader.getSize()` (a `stat()` call) to decide how many
            // bytes remain, and procfs files report `st_size == 0` — so
            // `additional = size - pos` comes out `0` and it returns
            // `error.EndOfStream` before a single byte is read, silently
            // yielding an EMPTY environment. Reading via a raw
            // `readStreaming` loop (same primitive `drainLoop` above uses)
            // never consults the reported size — it just reads until the
            // kernel reports EOF (`n == 0`).
            _ = try readProcEnviron(gpa, io, map);
        },
    }
}

/// /proc/self/environ into `map` (POSIX); false when it cannot be read at all
/// (then `map` is left as it was). It is the environment this process was
/// exec'd with — Zig has no setenv, so for a pure-Zig program the live one.
fn readProcEnviron(gpa: std.mem.Allocator, io: std.Io, map: *std.process.Environ.Map) !bool {
    var file = std.Io.Dir.cwd().openFile(io, "/proc/self/environ", .{}) catch return false;
    defer file.close(io);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    var rbuf: [4096]u8 = undefined;
    while (true) {
        const n = file.readStreaming(io, &.{rbuf[0..]}) catch break;
        if (n == 0) break;
        try data.appendSlice(gpa, rbuf[0..n]);
    }
    var it = std.mem.splitScalar(u8, data.items, 0);
    while (it.next()) |entry| {
        if (entry.len == 0) continue;
        const eq = std.mem.findScalar(u8, entry, '=') orelse continue;
        if (eq == 0) continue;
        try map.put(entry[0..eq], entry[eq + 1 ..]);
    }
    return true;
}

// ── capped, deadlock-free stdio pumps ───────────────────────────────────────

const Drainer = struct {
    io: std.Io,
    file: std.Io.File,
    gpa: std.mem.Allocator,
    list: *std.ArrayList(u8),
    cap: usize,
    truncated: *std.atomic.Value(bool),
    err: *?anyerror,
    /// Absolute `monoNowNs()` deadline after which this loop stops WAITING
    /// for more data and returns, even though the pipe's write end may
    /// still be held open by a surviving descendant the direct child forked
    /// (e.g. `sh -c 'sleep 100 & exit 0'` without `new_process_group`) —
    /// `null` (the `run`/`spawnStreaming` callers) preserves the original
    /// unbounded blocking read. See F1's disposition in the audit record:
    /// before this, `runTimeout`'s own deadline bounded the CHILD but not
    /// `runTimeout` itself, because `pumps.join()` waited on pipe EOF, which
    /// SIGKILLing only the direct child does not guarantee.
    deadline_ns: ?u64 = null,
    /// Set (instead of erroring) when `deadline_ns` fired before EOF.
    deadline_hit: *std.atomic.Value(bool),
    /// A cancelable run's LATE deadline (absolute `monoNowNs()`,
    /// `no_deadline` until a `Cancel` fires): set by the killer thread after
    /// it kills the child, honoured like `deadline_ns`. Being set while this
    /// loop sleeps in `poll`, it caps each sleep at `cancel_poll_slice_ms`.
    stop_ns: ?*const std.atomic.Value(u64) = null,
};

const no_deadline = std.math.maxInt(u64);

/// How long one `poll` of a cancelable run's drain may sleep before it
/// looks at `Drainer.stop_ns` again. Only a run that carries `Spec.cancel`
/// pays these wakeups, and only while its child is silent; data wakes the
/// `poll` at once regardless.
const cancel_poll_slice_ms: i32 = 50;

fn drainLoop(d: Drainer) void {
    defer d.file.close(d.io);
    // Past the cap the bytes are read and dropped here; below it they are
    // read straight into the list's spare capacity (no second copy), at least
    // one pipe's worth (64 KiB) per read — the 8 KiB bounce buffer this
    // replaced made a 100 MiB capture 1.8× Go's.
    var rbuf: [64 * 1024]u8 = undefined;
    while (true) {
        const late: u64 = if (d.stop_ns) |s| s.load(.acquire) else no_deadline;
        const deadline: ?u64 = if (d.deadline_ns) |dl| @min(dl, late) else if (d.stop_ns != null) late else null;
        if (deadline) |dl| {
            var ms = remainingMs(dl);
            if (ms == 0) {
                d.deadline_hit.store(true, .release);
                return;
            }
            if (d.stop_ns != null) ms = @min(ms, cancel_poll_slice_ms);
            // Not ready within this slice of the deadline: loop back and
            // recompute the remaining budget rather than trusting one
            // `poll` call to cover the whole wait — `remainingMs` is what
            // actually enforces the deadline, `poll`'s timeout is only how
            // long a single round is willing to sleep.
            // `std.posix.POLL.IN` does not even NAME-RESOLVE on Windows in
            // this Zig version (`ws2_32.POLL` is missing -- see `pollReady`)
            // -- comptime-branch the reference itself away, not just its
            // runtime use; `pollReadyWindows` ignores `events` regardless.
            const poll_in = if (builtin.os.tag == .windows) 0 else std.posix.POLL.IN;
            if (!pollReady(d.file.handle, poll_in, ms)) continue;
        }
        const have = d.list.items.len;
        if (have >= d.cap) {
            // Keep draining past the cap so the child can flush + exit, but
            // store nothing more.
            const n = d.file.readStreaming(d.io, &.{rbuf[0..]}) catch return;
            if (n == 0) return;
            d.truncated.store(true, .release);
            continue;
        }
        if (d.list.capacity - have < @min(rbuf.len, d.cap - have)) {
            // Double (bounded by the cap), as Go's bytes.Buffer does: std's
            // 1.5× growth copied a 100 MiB capture noticeably more often.
            const want = @min(d.cap, @max(d.list.capacity * 2, have + rbuf.len));
            d.list.ensureTotalCapacityPrecise(d.gpa, want) catch |e| {
                d.err.* = e;
                return;
            };
        }
        const spare = d.list.unusedCapacitySlice();
        const room = @min(spare.len, d.cap - have);
        const n = d.file.readStreaming(d.io, &.{spare[0..room]}) catch return;
        if (n == 0) return;
        d.list.items.len += n;
    }
}

const WriteJob = struct {
    io: std.Io,
    file: std.Io.File,
    data: []const u8,
    err: *?anyerror,
    /// Same meaning as `Drainer.deadline_ns` / `Drainer.stop_ns`. When either
    /// is set (Linux) the write is bounded: sweep PR-4.
    deadline_ns: ?u64 = null,
    stop_ns: ?*const std.atomic.Value(u64) = null,
};

fn writeLoop(w: WriteJob) void {
    defer w.file.close(w.io);
    if (builtin.os.tag == .linux and (w.deadline_ns != null or w.stop_ns != null)) {
        writeLoopBounded(w);
        return;
    }
    w.file.writeStreamingAll(w.io, w.data) catch |e| {
        w.err.* = e;
    };
}

/// sweep PR-4: a blocking `write` to the child's stdin has no deadline, so a
/// descendant that inherited the pipe's read end and never reads it kept
/// `runTimeout` waiting for the write (and `pumps.join` with it) long past
/// its deadline. Here the parent's write end -- its own open file
/// description, `pipe(2)` makes two -- is made non-blocking and written under
/// `poll`, honouring the same deadlines as the drain threads. On expiry the
/// rest of the body is silently dropped: the caller learns of the deadline
/// through `Output.timed_out` / `Output.canceled`, which the killer sets at
/// its own (earlier) deadline.
fn writeLoopBounded(w: WriteJob) void {
    const L = std.os.linux;
    const fd = w.file.handle;
    const fl = L.fcntl(fd, L.F.GETFL, 0);
    if (L.errno(fl) == .SUCCESS) {
        var flags: L.O = @bitCast(@as(u32, @truncate(fl)));
        flags.NONBLOCK = true;
        _ = L.fcntl(fd, L.F.SETFL, @as(usize, @as(u32, @bitCast(flags))));
    }
    var rest = w.data;
    while (rest.len > 0) {
        const late: u64 = if (w.stop_ns) |s| s.load(.acquire) else no_deadline;
        const deadline: u64 = if (w.deadline_ns) |dl| @min(dl, late) else late;
        const ms = remainingMs(deadline);
        if (ms == 0) return; // deadline: drop the rest (see above)
        const rc = L.write(fd, rest.ptr, @min(rest.len, 1 << 20));
        switch (L.errno(rc)) {
            .SUCCESS => rest = rest[rc..],
            .INTR => {},
            .AGAIN => _ = pollReady(fd, std.posix.POLL.OUT, @min(ms, cancel_poll_slice_ms)),
            .PIPE => {
                w.err.* = error.BrokenPipe;
                return;
            },
            else => {
                w.err.* = error.Unexpected;
                return;
            },
        }
    }
}

/// Owns the up-to-three pump threads for a blocking run. Lives on the caller's
/// stack; the threads hold pointers into it and are always joined before it
/// goes out of scope.
const Pumps = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    child: *std.process.Child,
    out_list: std.ArrayList(u8) = .empty,
    err_list: std.ArrayList(u8) = .empty,
    trunc_out: std.atomic.Value(bool) = .init(false),
    trunc_err: std.atomic.Value(bool) = .init(false),
    deadline_hit_out: std.atomic.Value(bool) = .init(false),
    deadline_hit_err: std.atomic.Value(bool) = .init(false),
    /// See `Drainer.stop_ns`; wired to the drainers only when `cancelable`.
    stop_ns: std.atomic.Value(u64) = .init(no_deadline),
    cancelable: bool = false,
    out_err: ?anyerror = null,
    err_err: ?anyerror = null,
    in_err: ?anyerror = null,
    t_out: ?std.Thread = null,
    t_err: ?std.Thread = null,
    t_in: ?std.Thread = null,

    /// Transfer each piped stdio handle to its own thread. On a thread-spawn
    /// failure, force the child down so any threads already started hit EOF,
    /// join them, and propagate the error — never leaving a detached thread
    /// writing into buffers the caller is about to free.
    ///
    /// `deadline_ns` (absolute `monoNowNs()`) bounds only the stdout/stderr
    /// DRAIN threads, not `stdin`'s write — see F1's disposition.
    fn start(p: *Pumps, cap: usize, stdin_body: []const u8, deadline_ns: ?u64) !void {
        p.startInner(cap, stdin_body, deadline_ns) catch |e| {
            killChild(p.io, p.child);
            p.join();
            return e;
        };
    }

    fn startInner(p: *Pumps, cap: usize, stdin_body: []const u8, deadline_ns: ?u64) !void {
        const child = p.child;
        if (child.stdout) |f| {
            child.stdout = null; // transfer ownership; drainer closes it
            p.t_out = std.Thread.spawn(.{}, drainLoop, .{Drainer{
                .io = p.io,
                .file = f,
                .gpa = p.gpa,
                .list = &p.out_list,
                .cap = cap,
                .truncated = &p.trunc_out,
                .err = &p.out_err,
                .deadline_ns = deadline_ns,
                .deadline_hit = &p.deadline_hit_out,
                .stop_ns = if (p.cancelable) &p.stop_ns else null,
            }}) catch |e| {
                f.close(p.io);
                return e;
            };
        }
        if (child.stderr) |f| {
            child.stderr = null;
            p.t_err = std.Thread.spawn(.{}, drainLoop, .{Drainer{
                .io = p.io,
                .file = f,
                .gpa = p.gpa,
                .list = &p.err_list,
                .cap = cap,
                .truncated = &p.trunc_err,
                .err = &p.err_err,
                .deadline_ns = deadline_ns,
                .deadline_hit = &p.deadline_hit_err,
                .stop_ns = if (p.cancelable) &p.stop_ns else null,
            }}) catch |e| {
                f.close(p.io);
                return e;
            };
        }
        if (child.stdin) |f| {
            child.stdin = null;
            p.t_in = std.Thread.spawn(.{}, writeLoop, .{WriteJob{
                .io = p.io,
                .file = f,
                .data = stdin_body,
                .err = &p.in_err,
                .deadline_ns = deadline_ns,
                .stop_ns = if (p.cancelable) &p.stop_ns else null,
            }}) catch |e| {
                f.close(p.io);
                return e;
            };
        }
    }

    fn join(p: *Pumps) void {
        if (p.t_in) |t| t.join();
        if (p.t_out) |t| t.join();
        if (p.t_err) |t| t.join();
    }

    fn firstErr(p: *Pumps) ?anyerror {
        if (p.in_err) |e| return e;
        if (p.out_err) |e| return e;
        if (p.err_err) |e| return e;
        return null;
    }

    fn deinit(p: *Pumps) void {
        p.out_list.deinit(p.gpa);
        p.err_list.deinit(p.gpa);
    }
};

// ── blocking run ────────────────────────────────────────────────────────────

/// Spawn `spec`, write `stdin_body` (only if `spec.stdin == .pipe`), capture
/// stdout/stderr up to `spec.max_output_bytes`, and wait reap-race-tolerantly.
///
/// `stdin_body` and a child that stops reading: if the child exits on its own
/// before taking the whole body, the call returns `error.BrokenPipe` (the
/// captured output is dropped). If the call itself killed the child
/// (`runTimeout` deadline, `Spec.cancel`) the resulting EPIPE is not an error:
/// the `Output` is returned with `timed_out` / `canceled` set.
/// Caller owns `Output.stdout`/`Output.stderr` (`Output.deinit`).
pub fn run(gpa: std.mem.Allocator, io: std.Io, spec: Spec, stdin_body: []const u8) !Output {
    if (spec.cancel != null) return runKilled(gpa, io, spec, stdin_body, null);
    ensureChildReaping();
    var child = try spawnChild(gpa, io, spec);
    errdefer killChild(io, &child);

    var pumps: Pumps = .{ .io = io, .gpa = gpa, .child = &child };
    errdefer pumps.deinit();
    try pumps.start(spec.max_output_bytes, stdin_body, null);
    pumps.join();

    if (pumps.firstErr()) |e| return e;
    return finish(&pumps, waitTolerantExit(io, &child));
}

/// Like `run`, but if the child has not finished within `timeout_ns` it is
/// SIGKILL'd (TerminateProcess on Windows) and reaped. On timeout the returned
/// `Output.term` is `.signal` (SIGKILL); the partial output captured so far is
/// still returned.
///
/// `runTimeout` itself is bounded by roughly `timeout_ns` (plus a small fixed
/// grace period, `pump_grace_ns`) even if the direct child (whether it is
/// still running, or already exited on its own) forked a descendant that is
/// still holding stdout/stderr's write end open — see
/// `Output.stdout_deadline_stopped`/`.stderr_deadline_stopped` and F1's
/// disposition in the audit record. Before 2026-09-10 this call waited on
/// `pumps.join()` (i.e. pipe EOF) before ever checking the deadline, so
/// `sh -c 'sleep 100 & exit 0'` made `runTimeout` itself wait for the full
/// `sleep`, not `timeout_ns` — the direct `sh` here exits on its own well
/// inside the deadline (`Output.term` is its ordinary `.exited`, nothing to
/// kill), but its surviving `sleep`, never itself a target of the deadline
/// kill, kept the pipe's write end open regardless.
pub fn runTimeout(
    gpa: std.mem.Allocator,
    io: std.Io,
    spec: Spec,
    stdin_body: []const u8,
    timeout_ns: u64,
) !Output {
    return runKilled(gpa, io, spec, stdin_body, timeout_ns);
}

/// `runTimeout`, and `run` with a `Spec.cancel`: a killer thread ends the
/// child at the deadline (if any) or on cancellation, whichever comes first.
fn runKilled(
    gpa: std.mem.Allocator,
    io: std.Io,
    spec: Spec,
    stdin_body: []const u8,
    timeout_ns: ?u64,
) !Output {
    const start_ns = monoNowNs();
    if (spec.cancel) |c| if (c.isRequested()) return error.Canceled;
    ensureChildReaping();
    var child = try spawnChild(gpa, io, spec);
    errdefer killChild(io, &child);

    var pumps: Pumps = .{ .io = io, .gpa = gpa, .child = &child, .cancelable = spec.cancel != null };
    errdefer pumps.deinit();
    // The drain deadline sits `pump_grace_ns` AFTER the killer's own
    // deadline (plus the SIGTERM grace, if any), on purpose: `killerLoop` is guaranteed to have already sent
    // SIGKILL by the time the pumps give up (its polling granularity, plus
    // scheduling slop, is well inside this margin). That ordering matters —
    // if the pumps' deadline could fire FIRST, `done.store(true)` below
    // could race `killerLoop` into skipping the kill entirely (it checks
    // `done` right before delivering the signal), and the child would then
    // never be reaped at all: `waitTolerant` blocks until it actually exits.
    const pump_grace_ns: u64 = default_pump_grace_ns;
    const pump_deadline_ns: ?u64 = if (timeout_ns) |t| start_ns +| t +| (spec.cancel_grace_ns orelse 0) +| pump_grace_ns else null;
    try pumps.start(spec.max_output_bytes, stdin_body, pump_deadline_ns);

    var killer_wake: std.Io.Event = .unset;
    var finished: std.atomic.Value(bool) = .init(false);
    var canceled: std.atomic.Value(bool) = .init(false);
    var timed_out: std.atomic.Value(bool) = .init(false);
    var grace_expired: std.atomic.Value(bool) = .init(false);
    var waiter: Cancel.Waiter = .{ .wake = &killer_wake };
    if (spec.cancel) |c| c.add(io, &waiter);
    defer if (spec.cancel) |c| c.remove(io, &waiter);
    const killer = std.Thread.spawn(.{}, killerLoop, .{KillJob{
        .io = io,
        .child = &child,
        .timeout_ns = timeout_ns,
        .wake = &killer_wake,
        .finished = &finished,
        .cancel = spec.cancel,
        .canceled = &canceled,
        .stop_ns = &pumps.stop_ns,
        .pump_grace_ns = pump_grace_ns,
        .term_grace_ns = if (builtin.os.tag == .windows) null else spec.cancel_grace_ns,
        .timed_out = &timed_out,
        .grace_expired = &grace_expired,
        .grouped = leadsGroup(spec),
    }}) catch |e| {
        // Without a killer nothing bounds the pumps: end the child first.
        killChild(io, &child);
        pumps.join();
        return e;
    };

    // Pumps finish when the child exits naturally, when the killer forces
    // it AND the pipe's write end actually closes, or — the case this
    // deadline exists for — when a surviving descendant keeps the write end
    // open and the drain threads give up waiting at `pump_deadline_ns`
    // instead of blocking forever. Either way, by the time `pumps.join()`
    // returns the killer is guaranteed to have already fired (see
    // `pump_grace_ns` above), so stopping it here is safe. Stop the killer
    // BEFORE reaping so no signal can race a reaped (and possibly reused) pid.
    pumps.join();
    // The pipes reaching EOF does not mean the child is gone: one that closes
    // its stdout and stderr and runs on used to stop the killer here, and was
    // then waited for without a deadline -- `runTimeout` did not return until
    // the child chose to exit. Wait for the exit itself (not reaping, so the
    // pid stays ours) while the killer still guards the deadline and the
    // cancel token.
    waitExitNoReap(&child);
    finished.store(true, .release);
    killer_wake.set(io);
    killer.join();

    // A stdin writer that hit EPIPE because THIS call killed the child
    // (deadline or cancel) is not a failure: the caller gets the Output with
    // `timed_out`/`canceled` set and the captured data (sweep D9; Python's
    // `communicate` does the same). A child that exits early on its own still
    // surfaces `error.BrokenPipe` (documented, the build-tool consumer relies on it).
    if (pumps.in_err) |e| {
        if (e == error.BrokenPipe and (timed_out.load(.acquire) or canceled.load(.acquire))) pumps.in_err = null;
    }
    if (pumps.firstErr()) |e| return e;
    var out = try finish(&pumps, waitTolerantExit(io, &child));
    out.canceled = canceled.load(.acquire);
    out.timed_out = timed_out.load(.acquire);
    out.grace_expired = grace_expired.load(.acquire);
    return out;
}

fn finish(pumps: *Pumps, exit: Exit) !Output {
    const out = try pumps.out_list.toOwnedSlice(pumps.gpa);
    errdefer pumps.gpa.free(out);
    const err = try pumps.err_list.toOwnedSlice(pumps.gpa);
    return .{
        .term = exit.term,
        .stdout = out,
        .stderr = err,
        .core_dumped = exit.core_dumped,
        .rusage = exit.rusage,
        .truncated_stdout = pumps.trunc_out.load(.acquire),
        .truncated_stderr = pumps.trunc_err.load(.acquire),
        .stdout_deadline_stopped = pumps.deadline_hit_out.load(.acquire),
        .stderr_deadline_stopped = pumps.deadline_hit_err.load(.acquire),
    };
}

const KillJob = struct {
    io: std.Io,
    child: *std.process.Child,
    /// `null`: no deadline, only `cancel` ends the child early.
    timeout_ns: ?u64,
    /// Woken (via `Event.set`) by `runKilled` as soon as `pumps.join()`
    /// returns — i.e. the moment the child is known to be finished, instead
    /// of on the next fixed polling tick (see F4's disposition) — with
    /// `finished` set first; and by `Cancel.request`.
    wake: *std.Io.Event,
    finished: *const std.atomic.Value(bool),
    cancel: ?*Cancel,
    /// Set when this loop killed the child because of `cancel`.
    canceled: *std.atomic.Value(bool),
    /// The drainers' late deadline, set to now + `grace_ns` after a
    /// cancellation kill (see `Drainer.stop_ns`).
    stop_ns: *std.atomic.Value(u64),
    pump_grace_ns: u64,
    /// `Spec.cancel_grace_ns` (POSIX): SIGTERM first, SIGKILL after this.
    term_grace_ns: ?u64 = null,
    /// Set when the deadline (not a cancel) ended the child.
    timed_out: *std.atomic.Value(bool),
    /// Set when the grace elapsed and SIGKILL followed the SIGTERM.
    grace_expired: *std.atomic.Value(bool),
    /// Kill the child's whole process group instead of just the child
    /// itself — set from `Spec.new_process_group`; see `deliverGroup`.
    grouped: bool = false,

    /// End the child: SIGKILL, or SIGTERM then (after the grace) SIGKILL.
    fn end(j: KillJob) void {
        if (j.term_grace_ns) |g| {
            if (termThenKill(j.child, j.grouped, g, j.finished)) return;
            // `finished` means the pipes closed and the run is winding down:
            // not an expiry, and the SIGKILL just sent hits a finished child.
            if (!j.finished.load(.acquire)) j.grace_expired.store(true, .release);
            return;
        }
        if (j.grouped) deliverGroup(j.child, .kill, 0, true) else deliver(j.child, .kill, 0);
    }
};

/// F4, 2026-09-10: this used to poll `j.done` in fixed 5ms steps
/// (`sleepNs`), so a child that finished microseconds after a step began
/// still cost up to 5ms of pure sleep before `runTimeout` noticed —
/// measured at 4.7x `run()`'s cost for a child that exits immediately (mean
/// 6.447ms vs 1.363ms over 100 paired runs), almost entirely polling
/// granularity, not real work (the *minimum* observed was 1.430ms, i.e. the
/// fast path already existed). `Event.waitTimeout` blocks on a futex
/// instead: `runTimeout` wakes this loop the instant it knows the outcome,
/// and absent that, this still fires within `timeout_ns` of spawn.
fn killerLoop(j: KillJob) void {
    const deadline_ns: ?u64 = if (j.timeout_ns) |t| monoNowNs() +| t else null;
    while (true) {
        if (j.finished.load(.acquire)) return;
        if (j.cancel) |c| if (c.isRequested()) {
            j.canceled.store(true, .release);
            j.end();
            j.stop_ns.store(monoNowNs() +| j.pump_grace_ns, .release);
            return;
        };
        if (deadline_ns) |dl| {
            const remaining = remainingNs(dl);
            if (remaining == 0) break;
            const timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromNanoseconds(@intCast(remaining)), .clock = .awake } };
            // `error.Timeout` (the deadline elapsed) and a spurious wake both
            // just loop back to re-check `remaining`/`finished` above;
            // `Cancelable` is likewise not actionable from a detached worker
            // thread.
            j.wake.waitTimeout(j.io, timeout) catch {};
        } else j.wake.waitUncancelable(j.io);
        if (builtin.is_test) _ = killer_wakeups_for_testing.fetchAdd(1, .monotonic);
    }
    if (j.finished.load(.acquire)) return;
    j.timed_out.store(true, .release);
    j.end();
}

/// Test-only counter (F4 regression guard): how many times `killerLoop` came
/// back from its wait since the test last zeroed it. With the futex wait
/// that is ~1 per `runTimeout` however long the child runs; the old fixed
/// 5ms polling step made it grow linearly with the child's lifetime. A
/// stopwatch cannot tell the two apart for a child that exits inside one
/// step, and is load-sensitive for one that does not; this count is
/// neither. `void` outside a test build, so the increment compiles to
/// nothing there (same pattern as `netsim`'s `log_entries_stored_for_testing`).
const KillerWakeups = if (builtin.is_test) std.atomic.Value(usize) else void;
var killer_wakeups_for_testing: KillerWakeups = if (builtin.is_test) .init(0) else {};

fn monoNowNs() u64 {
    return clock_lib.monotonicNs();
}

/// Nanoseconds remaining until `deadline_ns` (an absolute `monoNowNs()`
/// timestamp) — `0` means "already past", never negative (never wraps).
fn remainingNs(deadline_ns: u64) u64 {
    const now = monoNowNs();
    return if (now >= deadline_ns) 0 else deadline_ns - now;
}

/// Milliseconds remaining until `deadline_ns`, clamped to `[0, maxInt(i32)]`
/// — never so large it overflows `poll`'s `i32 timeout_ms`.
fn remainingMs(deadline_ns: u64) i32 {
    const remaining_ms = remainingNs(deadline_ns) / std.time.ns_per_ms;
    return if (remaining_ms > std.math.maxInt(i32)) std.math.maxInt(i32) else @intCast(remaining_ms);
}

/// `poll(2)` for `events` on `fd` with a bounded wait. A `poll` failure
/// itself (as opposed to a timeout) is reported as "ready" — the caller's
/// next `read`/`write` then hits the same condition directly and surfaces
/// its own, more specific error, rather than this helper swallowing it.
///
/// POSIX only: `std.posix.poll` on Windows lowers to `ws2_32.POLL`, which
/// this Zig version's `std.c` does not define (`ws2_32.zig` has no `POLL`
/// member) -- a std gap, not something this module can route around by
/// linking anything. `pollReadyWindows` below is the real Windows path.
fn pollReady(fd: std.posix.fd_t, events: i16, timeout_ms: i32) bool {
    if (builtin.os.tag == .windows) return pollReadyWindows(fd, timeout_ms);
    var fds = [1]std.posix.pollfd{.{ .fd = fd, .events = events, .revents = 0 }};
    const n = std.posix.poll(&fds, timeout_ms) catch return true;
    return n > 0;
}

/// Windows has no readiness wait for an anonymous pipe HANDLE the way
/// `poll(2)` has for a POSIX fd -- `WaitForSingleObject` on a pipe read end
/// does not mean "readable" the way it does for an event or process handle.
/// `PeekNamedPipe` is the documented way to ask "are bytes available right
/// now" without blocking, so this polls it at a coarse interval instead of
/// getting a real wakeup -- exactly the same "true/false, bounded by
/// timeout_ms" contract `pollReady`'s POSIX branch has, just busier. A
/// `PeekNamedPipe` failure (broken pipe, closed handle, ...) is reported as
/// "ready" for the same reason a `poll` failure is above: the caller's own
/// next read surfaces the real error.
fn pollReadyWindows(handle: std.posix.fd_t, timeout_ms: i32) bool {
    const win = std.os.windows;
    const K = struct {
        extern "kernel32" fn PeekNamedPipe(
            hNamedPipe: win.HANDLE,
            lpBuffer: ?*anyopaque,
            nBufferSize: win.DWORD,
            lpBytesRead: ?*win.DWORD,
            lpTotalBytesAvail: ?*win.DWORD,
            lpBytesLeftThisMessage: ?*win.DWORD,
        ) callconv(.winapi) win.BOOL;
    };
    const poll_interval_ms: i32 = 20;
    var waited_ms: i32 = 0;
    while (true) {
        var avail: win.DWORD = 0;
        const ok = K.PeekNamedPipe(handle, null, 0, null, &avail, null);
        if (!ok.toBool()) return true;
        if (avail > 0) return true;
        if (timeout_ms >= 0 and waited_ms >= timeout_ms) return false;
        const step_ms: i32 = if (timeout_ms >= 0) @min(poll_interval_ms, timeout_ms - waited_ms) else poll_interval_ms;
        sleepNs(@as(u64, @intCast(step_ms)) * std.time.ns_per_ms);
        waited_ms += step_ms;
    }
}

fn sleepNs(ns: u64) void {
    switch (builtin.os.tag) {
        .windows => {
            const K = struct {
                extern "kernel32" fn Sleep(ms: std.os.windows.DWORD) callconv(.winapi) void;
            };
            K.Sleep(@intCast((ns + std.time.ns_per_ms - 1) / std.time.ns_per_ms));
        },
        else => {
            var req: std.posix.timespec = .{
                .sec = @intCast(ns / std.time.ns_per_s),
                .nsec = @intCast(ns % std.time.ns_per_s),
            };
            while (true) {
                var rem: std.posix.timespec = undefined;
                if (std.posix.errno(std.posix.system.nanosleep(&req, &rem)) == .INTR) {
                    req = rem;
                    continue;
                }
                return;
            }
        },
    }
}

// ── argsafe integration (opt-in) ────────────────────────────────────────────

/// Opt-in `argsafe` integration (see module SPEC "Threat model"): ordinary
/// `run`/`runTimeout`/`spawnStreaming` do NOT validate `Spec.argv` — it is
/// trusted-by-construction per module convention, the caller's
/// responsibility. `runValidated`/`buildValidatedArgv` are for callers
/// assembling a child's argv from untrusted input (e.g. request parameters)
/// who want the `argsafe` discipline (reject flag-injection / NUL / control
/// bytes / `..`, per `program_ok`/`args_ok`) applied uniformly, with the
/// rejection surfacing as `argsafe.Error.Rejected` BEFORE any process is
/// spawned, rather than hand-rolling the check at every call site.
///
/// `program` (argv[0]) and `args` (argv[1..]) are validated against separate
/// predicates because they typically have different shapes — `program` is
/// often an absolute path (`argsafe.isSafePath`) while `args` are identifiers
/// / values (`argsafe.isSafeIdentifier`, `argsafe.isSafeKvValue`, a
/// `CharClass.predicate()`, …). Pass the same predicate for both if that
/// distinction doesn't apply.
pub fn buildValidatedArgv(
    gpa: std.mem.Allocator,
    program: []const u8,
    program_ok: *const fn ([]const u8) bool,
    args: []const []const u8,
    args_ok: *const fn ([]const u8) bool,
) (argsafe.Error || std.mem.Allocator.Error)![]const []const u8 {
    if (!program_ok(program)) return argsafe.Error.Rejected;
    for (args) |a| {
        if (!args_ok(a)) return argsafe.Error.Rejected;
    }

    const full = try gpa.alloc([]const u8, args.len + 1);
    errdefer gpa.free(full);
    full[0] = program;
    @memcpy(full[1..], args);
    return full;
}

/// `run`, but `spec_rest.argv` is ignored and instead built from `program` +
/// `args` via `buildValidatedArgv` — see its docs. Spawns nothing if
/// validation rejects a token.
pub fn runValidated(
    gpa: std.mem.Allocator,
    io: std.Io,
    program: []const u8,
    program_ok: *const fn ([]const u8) bool,
    args: []const []const u8,
    args_ok: *const fn ([]const u8) bool,
    spec_rest: Spec,
    stdin_body: []const u8,
) !Output {
    const argv = try buildValidatedArgv(gpa, program, program_ok, args, args_ok);
    defer gpa.free(argv);
    var spec = spec_rest;
    spec.argv = argv;
    return run(gpa, io, spec, stdin_body);
}

// ── streaming run ───────────────────────────────────────────────────────────

/// Native (non-FFI) streaming callbacks. Each fires synchronously on a
/// procrun-owned reader thread; the `chunk` slice is valid only for the
/// duration of the call — copy it if you need it to outlive the callback.
pub const Callbacks = struct {
    ctx: ?*anyopaque = null,
    on_stdout: ?*const fn (ctx: ?*anyopaque, chunk: []const u8) void = null,
    on_stderr: ?*const fn (ctx: ?*anyopaque, chunk: []const u8) void = null,
    /// Line-framed stdout (opt-in; when set it REPLACES `on_stdout`, which is
    /// then never called). The reader reassembles pipe chunks and calls this
    /// once per line, with the `\n` removed and ONE trailing `\r` stripped
    /// (so CRLF and LF streams look alike; further `\r` bytes are payload).
    /// An empty line is delivered as an empty slice. A final line the child
    /// ends without `\n` is delivered at EOF (nothing is delivered for an
    /// empty remainder). Lines are bounded by `max_line_bytes`: a longer line
    /// is delivered ONCE, cut to its first `max_line_bytes` bytes, with
    /// `truncated = true`; the rest of it is discarded up to the next `\n`
    /// (so a hostile child cannot grow the buffer, and the following line is
    /// intact). `line` is valid only during the call. NDJSON is just "parse
    /// each `line`"; this module has no JSON parser.
    ///
    /// Backpressure: one stdout permit per LINE instead of per chunk — the
    /// reader takes a permit before each call and the consumer `ack`s once
    /// per call, exactly as with `on_stdout` (one chunk may yield many lines,
    /// so a slow consumer blocks the reader mid-chunk, which is the point).
    on_stdout_line: ?*const fn (ctx: ?*anyopaque, line: []const u8, truncated: bool) void = null,
    /// Longest line kept by `on_stdout_line` (see there). The line buffer
    /// grows on demand up to this bound, never beyond.
    max_line_bytes: usize = default_max_line_bytes,
    /// Fires once from `Handle.wait`, after both reader threads have drained.
    on_exit: ?*const fn (ctx: ?*anyopaque, term: Term) void = null,
};

const StreamCtx = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    child: std.process.Child,
    cb: Callbacks,
    permits: usize,
    sema: std.Io.Semaphore,
    /// Mirrors `Spec.new_process_group` — gates `Handle.*Group` methods so
    /// they can never signal a group the child wasn't actually made leader
    /// of (see `deliverGroup`).
    grouped: bool,
    t_out: ?std.Thread = null,
    t_err: ?std.Thread = null,
    /// Set by `Handle.wait` once it has seen the direct child exit (without
    /// reaping it). From then on a reader that finds the pipe idle for
    /// `default_pump_grace_ns` stops (sweep D8).
    exited: std.atomic.Value(bool) = .init(false),
    /// Owners of this context: the `Handle` returned by `spawnStreaming` (one,
    /// dropped by `wait`) plus one per `Handle.retain`. The last `release` frees it.
    refs: std.atomic.Value(u32) = .init(1),
    /// Guards `finished` and every signal sent through the handle, so a signal
    /// can never follow the reap of the pid it names.
    sig_lock: std.atomic.Mutex = .unlocked,
    /// `wait` has (Linux: is about to) reaped the child; signals are no-ops from here.
    finished: bool = false,

    fn lockSig(ctx: *StreamCtx) void {
        while (!ctx.sig_lock.tryLock()) std.atomic.spinLoopHint();
    }

    /// `deliver` unless the child is already reaped.
    fn sigDeliver(ctx: *StreamCtx, kind: SigKind, raw: u8) void {
        ctx.lockSig();
        defer ctx.sig_lock.unlock();
        if (ctx.finished) return;
        deliver(&ctx.child, kind, raw);
    }

    fn sigDeliverGroup(ctx: *StreamCtx, kind: SigKind, raw: u8) void {
        ctx.lockSig();
        defer ctx.sig_lock.unlock();
        if (ctx.finished) return;
        deliverGroup(&ctx.child, kind, raw, ctx.grouped);
    }

    /// The child's pid while it is still ours, null once `wait` has reaped it.
    fn livePid(ctx: *StreamCtx) ?std.process.Child.Id {
        ctx.lockSig();
        defer ctx.sig_lock.unlock();
        if (ctx.finished) return null;
        return ctx.child.id;
    }

    fn markFinished(ctx: *StreamCtx) void {
        ctx.lockSig();
        defer ctx.sig_lock.unlock();
        ctx.finished = true;
    }

    fn dropRef(ctx: *StreamCtx) void {
        if (ctx.refs.fetchSub(1, .acq_rel) == 1) ctx.gpa.destroy(ctx);
    }

    /// One read for a reader thread. Returns 0 (like EOF) when the child is
    /// known to be gone (`exited`) and the pipe stayed idle for the grace.
    /// The idle clock is only ever running inside the `poll` below, i.e. never
    /// while the reader is parked on backpressure or inside a callback, so a
    /// slow consumer never loses the tail written before the exit. POSIX only;
    /// Windows keeps the plain blocking read.
    ///
    /// Why a `poll` at all before the exit: a thread blocked in `read` cannot
    /// be told that the child exited, so it waits in `poll` in slices of
    /// `stream_poll_slice_ms` (data wakes it at once; an idle long-lived
    /// stream costs 2 wakeups/s per reader).
    fn readBounded(ctx: *StreamCtx, f: std.Io.File, buf: []u8) !usize {
        if (builtin.os.tag != .windows) {
            while (true) {
                const gone = ctx.exited.load(.acquire);
                const ms: i32 = if (gone) @intCast(default_pump_grace_ns / std.time.ns_per_ms) else stream_poll_slice_ms;
                if (pollReady(f.handle, std.posix.POLL.IN, ms)) break;
                if (gone) return 0;
            }
        }
        return f.readStreaming(ctx.io, &.{buf});
    }
};

/// How long a streaming reader waits in one `poll` before it looks at
/// `StreamCtx.exited` again.
const stream_poll_slice_ms: i32 = 500;

/// Idle time after the direct child's exit before `Handle.wait`'s readers
/// give up on a descendant that holds the pipes open.
const default_pump_grace_ns: u64 = 250 * std.time.ns_per_ms;

/// Returned by `Handle.writeStdin`/`closeStdin` when there is no writable
/// stdin pipe left — either `Spec.stdin` was not `.pipe` at spawn time, or
/// it was already closed by a prior `closeStdin` (or by `wait`). Any actual
/// write failure against a still-open pipe (broken pipe because the child
/// exited/closed its end, disk-adjacent errors, …) instead surfaces as its
/// own typed error from the underlying `Io.File` write — most commonly
/// `error.BrokenPipe`.
pub const StdinError = error{StdinUnavailable};

/// Errors of `Handle.writeStdinTimeout`.
pub const WriteTimeoutError = error{ StdinUnavailable, Timeout, BrokenPipe, Unsupported, Unexpected };

/// Write all of `data` to the pipe `fd` before the absolute `monoNowNs()`
/// `deadline_ns`, with the descriptor non-blocking for the duration (its
/// previous flags are restored).
fn writeBoundedLinux(fd: std.posix.fd_t, data: []const u8, deadline_ns: u64) WriteTimeoutError!void {
    const L = std.os.linux;
    const fl = L.fcntl(fd, L.F.GETFL, 0);
    if (L.errno(fl) != .SUCCESS) return error.Unexpected;
    var flags: L.O = @bitCast(@as(u32, @truncate(fl)));
    const was_nonblock = flags.NONBLOCK;
    flags.NONBLOCK = true;
    _ = L.fcntl(fd, L.F.SETFL, @as(usize, @as(u32, @bitCast(flags))));
    defer if (!was_nonblock) {
        flags.NONBLOCK = false;
        _ = L.fcntl(fd, L.F.SETFL, @as(usize, @as(u32, @bitCast(flags))));
    };
    var rest = data;
    while (rest.len > 0) {
        const ms = remainingMs(deadline_ns);
        if (ms == 0) return error.Timeout;
        const rc = L.write(fd, rest.ptr, @min(rest.len, 1 << 20));
        switch (L.errno(rc)) {
            .SUCCESS => rest = rest[rc..],
            .INTR => {},
            .AGAIN => _ = pollReady(fd, std.posix.POLL.OUT, ms),
            .PIPE => return error.BrokenPipe,
            else => return error.Unexpected,
        }
    }
}

/// A running streaming child. The caller MUST eventually call `wait` exactly
/// once — it joins the reader threads, reaps the child, fires `on_exit`, and
/// frees the handle's state. After `wait` returns, the handle is invalid.
pub const Handle = struct {
    ctx: *StreamCtx,

    /// Ask the child to terminate (SIGTERM; TerminateProcess on Windows).
    pub fn cancel(h: Handle) void {
        h.ctx.sigDeliver(.term, 0);
        wake(h.ctx);
    }

    /// Another owner of the handle, for a watchdog thread that may signal after
    /// the owner's `wait` has returned: until the matching `release`, `cancel`,
    /// `kill`, `signal`, `terminate` and their group forms may be called from
    /// any thread at any time, including while `wait` runs and after it returned
    /// (they are then no-ops, and never signal a recycled pid). Call it on a
    /// handle whose `wait` has not returned (the owner's own copy is valid until
    /// then), hand the result to the other thread, and `release` it there.
    /// `ack` too (no effect after the last chunk). `wait` itself, `writeStdin`
    /// and `closeStdin` keep their rules.
    pub fn retain(h: Handle) Handle {
        _ = h.ctx.refs.fetchAdd(1, .monotonic);
        return h;
    }

    /// Drops a `retain`. The handle must not be used afterwards.
    pub fn release(h: Handle) void {
        h.ctx.dropRef();
    }

    /// Graceful stop for a streaming child (Go's `Cmd.Cancel` + `WaitDelay`,
    /// the streaming twin of `Spec.cancel_grace_ns`): SIGTERM, then wait up
    /// to `grace_ns` for the child to exit, then SIGKILL. Blocks the calling
    /// thread (never a reader thread) for at most `grace_ns`; call it from
    /// the thread that owns the `Handle`, and still call `wait` afterwards.
    /// Returns `true` if the child exited within the grace, `false` if it had
    /// to be SIGKILLed. Exit detection is exact on Linux; elsewhere the
    /// grace always runs out (SIGKILL then hits a zombie, harmless) and the
    /// result is `false`. Windows: TerminateProcess at once, returns `false`.
    pub fn terminate(h: Handle, grace_ns: u64) bool {
        return h.terminateImpl(false, grace_ns);
    }

    /// `terminate` for the child's whole process GROUP (SIGTERM, then SIGKILL
    /// to `-pgid`). A documented no-op returning `false` unless
    /// `Spec.new_process_group` was set (see `grouped`). The exit awaited is
    /// the group leader's (the direct child).
    pub fn terminateGroup(h: Handle, grace_ns: u64) bool {
        if (!h.ctx.grouped) return false;
        return h.terminateImpl(true, grace_ns);
    }

    fn terminateImpl(h: Handle, group: bool, grace_ns: u64) bool {
        const ctx = h.ctx;
        wake(ctx); // free a reader parked on backpressure first
        if (builtin.os.tag == .windows) {
            ctx.sigDeliver(.kill, 0);
            return false;
        }
        const id = ctx.livePid() orelse return true; // already reaped
        if (group) ctx.sigDeliverGroup(.term, 0) else ctx.sigDeliver(.term, 0);
        if (waitPidExitWithin(id, grace_ns, null)) return true;
        if (group) ctx.sigDeliverGroup(.kill, 0) else ctx.sigDeliver(.kill, 0);
        return false;
    }

    /// Force the child to terminate now (SIGKILL; TerminateProcess on Windows).
    pub fn kill(h: Handle) void {
        h.ctx.sigDeliver(.kill, 0);
        wake(h.ctx);
    }

    /// Send an arbitrary POSIX signal number. No-op mapping on Windows
    /// (routes to TerminateProcess).
    pub fn signal(h: Handle, sig: u8) void {
        h.ctx.sigDeliver(.raw, sig);
    }

    /// Ask the child's entire process GROUP to terminate (`SIGTERM` to
    /// `-pgid`) rather than just the direct child, reaching descendants the
    /// child forked on its own (e.g. a shell's background jobs). Only takes
    /// effect if `Spec.new_process_group` was set at spawn time; otherwise a
    /// documented no-op — see `grouped`.
    pub fn cancelGroup(h: Handle) void {
        h.ctx.sigDeliverGroup(.term, 0);
        wake(h.ctx);
    }

    /// Force the child's entire process GROUP to terminate now (`SIGKILL`
    /// to `-pgid`). Only takes effect if `Spec.new_process_group` was set at
    /// spawn time; otherwise a documented no-op — see `grouped`.
    pub fn killGroup(h: Handle) void {
        h.ctx.sigDeliverGroup(.kill, 0);
        wake(h.ctx);
    }

    /// Send an arbitrary POSIX signal number to the child's entire process
    /// GROUP. Only takes effect if `Spec.new_process_group` was set at spawn
    /// time; otherwise a documented no-op — see `grouped`.
    pub fn signalGroup(h: Handle, sig: u8) void {
        h.ctx.sigDeliverGroup(.raw, sig);
    }

    /// True iff this child was spawned with `Spec.new_process_group = true`,
    /// i.e. `cancelGroup`/`killGroup`/`signalGroup` will actually reach the
    /// group rather than being a no-op.
    pub fn grouped(h: Handle) bool {
        return h.ctx.grouped;
    }

    /// Release one stdout backpressure permit (call after consuming a chunk).
    /// Keep acking while `wait` runs: `wait` does not lift backpressure. A
    /// thread other than the one in `wait` acks through its own `retain`ed
    /// copy: `wait` can return, and free a handle nobody retained, between the
    /// last chunk's callback and that thread's `ack`. From the callback itself
    /// the plain handle is fine (`wait` joins the reader threads first).
    pub fn ack(h: Handle) void {
        // sweep PR-1: `Semaphore.post` is `permits += 1`, which overflows once
        // `wake` (or a huge `stream_permits`) has saturated the count.
        const sema = &h.ctx.sema;
        sema.mutex.lockUncancelable(h.ctx.io);
        defer sema.mutex.unlock(h.ctx.io);
        sema.permits +|= 1;
        sema.cond.signal(h.ctx.io);
    }

    /// Write to the child's stdin (requires `Spec.stdin = .pipe`). Safe to
    /// call repeatedly over the child's lifetime — unlike `run`'s one-shot
    /// `stdin_body`, this lets a caller stream a request/response protocol
    /// (e.g. an MCP stdio transport) incrementally after spawn. Blocks the
    /// calling thread (not a reader thread) until the whole of `data` is
    /// written or an error occurs; internally loops over partial writes so a
    /// short write never silently drops a suffix. If the child has exited or
    /// closed its stdin, this surfaces as `error.BrokenPipe` (from the
    /// underlying `Io.File` write) rather than blocking or panicking.
    ///
    /// MUST NOT be called concurrently with itself, with `closeStdin`, or
    /// with `wait` (all three touch the same `Io.File` / `child.stdin`
    /// field without a lock — serialize them, e.g. from the thread that owns
    /// the `Handle`) — matches the module's documented `wait`-owns-cleanup
    /// contract.
    pub fn writeStdin(h: Handle, data: []const u8) !void {
        const f = h.ctx.child.stdin orelse return error.StdinUnavailable;
        try f.writeStreamingAll(h.ctx.io, data);
    }

    /// `writeStdin` with a deadline: writes all of `data` or fails with
    /// `error.Timeout` once `timeout_ms` milliseconds have passed without the
    /// whole body being accepted by the pipe (Python's `communicate(timeout=)`
    /// raises `TimeoutExpired` the same way). An unknown prefix of `data` may
    /// already have been written, so after a timeout the byte stream is
    /// unusable for framed protocols: close stdin or kill the child. The
    /// write end is switched to non-blocking for the call and restored
    /// afterwards, so a later `writeStdin` blocks as before. Errors as
    /// `writeStdin` (`BrokenPipe` when the child closed stdin). Linux only;
    /// elsewhere `error.Unsupported`. Same concurrency rules as `writeStdin`.
    pub fn writeStdinTimeout(h: Handle, data: []const u8, timeout_ms: u32) WriteTimeoutError!void {
        const f = h.ctx.child.stdin orelse return error.StdinUnavailable;
        if (builtin.os.tag != .linux) return error.Unsupported;
        const deadline = monoNowNs() +| @as(u64, timeout_ms) *| std.time.ns_per_ms;
        return writeBoundedLinux(f.handle, data, deadline);
    }

    /// Close the child's stdin, signalling EOF to it (many programs — `cat`,
    /// a line-based protocol — only respond/exit once stdin closes). Safe to
    /// call at most once; a second call is rejected with
    /// `error.StdinUnavailable` rather than double-closing the fd. `wait`
    /// closes a still-open stdin only AFTER the child has exited, so a child
    /// that reads stdin to EOF before exiting (`cat`) needs this call first or
    /// `wait` blocks until the child is killed.
    ///
    /// MUST NOT be called concurrently with `writeStdin` or `wait` — see
    /// `writeStdin`.
    pub fn closeStdin(h: Handle) StdinError!void {
        const f = h.ctx.child.stdin orelse return error.StdinUnavailable;
        f.close(h.ctx.io);
        h.ctx.child.stdin = null;
    }

    /// Block until the child exits, then join the readers, reap + fire
    /// `on_exit` + free state. `on_exit` fires after the last `on_stdout` /
    /// `on_stderr` callback.
    ///
    /// `wait` does NOT close stdin or lift backpressure on entry. A child that
    /// reads stdin to EOF needs `closeStdin` first (`wait` closes a still-open
    /// stdin only after the child has exited). The consumer must keep calling
    /// `ack` while `wait` runs; `wait` commonly runs on another thread than
    /// the one acking.
    ///
    /// Descendants (sweep D8): once the direct child has exited, the readers
    /// stop when the pipe has been idle for 250 ms (idle = no data and no
    /// EOF; time spent in callbacks or parked on backpressure does not count,
    /// so a slow consumer still receives everything written before the exit).
    /// A descendant that keeps the pipe open but silent is therefore not
    /// waited for, and what it writes after the idle period is dropped (same
    /// idea as `runTimeout`'s grace). A descendant that keeps WRITING keeps
    /// the stream alive, like a child that never exits: spawn with
    /// `new_process_group` and `killGroup`. Windows: readers always run to
    /// EOF.
    ///
    /// Call it exactly once, on the owning thread. It drops the owner's
    /// reference: a `Handle` that nobody `retain`ed is freed here, and no
    /// method of it may be called afterwards, nor from another thread once
    /// `wait` has started. A `retain`ed copy outlives it and its signalling
    /// methods and `ack` stay safe (see `retain`): a watchdog may kill the child while
    /// this `wait` blocks. Linux marks the child reaped just before the reap,
    /// from the exit it observed without reaping, so no signal can follow it;
    /// other POSIX targets have no non-reaping wait, so a signal racing the
    /// reap itself can still meet a recycled pid (the window `stillOurChild`
    /// narrows on Linux only).
    pub fn wait(h: Handle) Term {
        const ctx = h.ctx;
        if (builtin.os.tag == .linux) {
            // Observe the exit without reaping (a reap-race ECHILD counts as
            // exited), so the idle deadline can be armed for the readers.
            waitExitNoReap(&ctx.child);
            ctx.exited.store(true, .release);
        }
        if (ctx.t_out) |t| t.join();
        if (ctx.t_err) |t| t.join();
        if (builtin.os.tag == .linux) ctx.markFinished();
        const term = waitTolerant(ctx.io, &ctx.child);
        if (builtin.os.tag != .linux) ctx.markFinished();
        if (ctx.cb.on_exit) |f| f(ctx.cb.ctx, term);
        ctx.dropRef();
        return term;
    }
};

fn wake(ctx: *StreamCtx) void {
    // Unblock a reader parked on the backpressure semaphore so a cancel/kill
    // can't leave it stuck past the child's death.
    //
    // sweep PR-1: this used to be `permits + 1` single `post`s, i.e. O(permits)
    // (a huge `stream_permits` made cancel/kill spin, and `post`'s `+= 1`
    // overflowed at maxInt). Same effect in O(1): add `permits + 1`
    // saturating, under the semaphore's own lock, and wake every waiter.
    const io = ctx.io;
    ctx.sema.mutex.lockUncancelable(io);
    defer ctx.sema.mutex.unlock(io);
    ctx.sema.permits +|= ctx.permits +| 1;
    ctx.sema.cond.broadcast(io);
}

/// Spawn `spec` and stream stdout/stderr to `cb` in real time. stdout chunks
/// are subject to `spec.stream_permits` backpressure (the reader blocks until
/// the consumer `ack`s); stderr is delivered unthrottled. Returns a `Handle`
/// the caller must `wait` on.
pub fn spawnStreaming(gpa: std.mem.Allocator, io: std.Io, spec: Spec, cb: Callbacks) !Handle {
    ensureChildReaping();
    const ctx = try gpa.create(StreamCtx);
    errdefer gpa.destroy(ctx);
    // sweep PR-1: 0 permits parked the reader before the first chunk and
    // nothing could ever release it (hang).
    const permits = @max(spec.stream_permits, 1);

    // Everything downstream operates on ctx.child (a single owner); the reader
    // threads null its pipe fields as they take them over.
    ctx.* = .{
        .gpa = gpa,
        .io = io,
        .child = try spawnChild(gpa, io, spec),
        .cb = cb,
        .permits = permits,
        .sema = .{ .permits = permits },
        .grouped = leadsGroup(spec),
    };
    errdefer killChild(io, &ctx.child);

    if (ctx.child.stdout != null) {
        ctx.t_out = try std.Thread.spawn(.{}, streamOutLoop, .{ctx});
    }
    errdefer if (ctx.t_out) |t| {
        // On a later failure, force the child down so the reader unblocks
        // (past any backpressure), then join it before the chain kills + frees.
        deliver(&ctx.child, .kill, 0);
        wake(ctx);
        t.join();
    };

    if (ctx.child.stderr != null) {
        ctx.t_err = try std.Thread.spawn(.{}, streamErrLoop, .{ctx});
    }

    // Ownership handed to the reader threads / the returned Handle.
    return .{ .ctx = ctx };
}

fn streamOutLoop(ctx: *StreamCtx) void {
    const io = ctx.io;
    var f = ctx.child.stdout.?;
    ctx.child.stdout = null;
    defer f.close(io);
    var rbuf: [8192]u8 = undefined;
    if (ctx.cb.on_stdout_line != null) {
        var framer: LineFramer = .{ .gpa = ctx.gpa, .max = ctx.cb.max_line_bytes };
        defer framer.deinit();
        const sink: StreamLineSink = .{ .ctx = ctx };
        while (true) {
            const n = ctx.readBounded(f, rbuf[0..]) catch break;
            if (n == 0) break;
            framer.feed(rbuf[0..n], sink);
        }
        framer.finish(sink);
        return;
    }
    while (true) {
        const n = ctx.readBounded(f, rbuf[0..]) catch break;
        if (n == 0) break;
        ctx.sema.waitUncancelable(io);
        if (ctx.cb.on_stdout) |cbf| cbf(ctx.cb.ctx, rbuf[0..n]);
    }
}

/// Splits a byte stream into lines across arbitrary chunk boundaries with a
/// bounded buffer (see `Callbacks.on_stdout_line` for the contract). `sink`
/// is any value with `fn line(sink, bytes: []const u8, truncated: bool) void`.
const LineFramer = struct {
    gpa: std.mem.Allocator,
    max: usize,
    buf: std.ArrayList(u8) = .empty,
    /// The current line already overflowed `max`; the excess is discarded.
    over: bool = false,

    fn deinit(f: *LineFramer) void {
        f.buf.deinit(f.gpa);
    }

    fn append(f: *LineFramer, bytes: []const u8) void {
        const room = f.max - @min(f.max, f.buf.items.len);
        const take = @min(room, bytes.len);
        if (take > 0) f.buf.appendSlice(f.gpa, bytes[0..take]) catch {
            f.over = true; // out of memory: drop like an overflow
            return;
        };
        if (take < bytes.len) f.over = true;
    }

    fn emit(f: *LineFramer, sink: anytype) void {
        var l: []const u8 = f.buf.items;
        if (!f.over and l.len > 0 and l[l.len - 1] == '\r') l = l[0 .. l.len - 1];
        sink.line(l, f.over);
        f.buf.clearRetainingCapacity();
        f.over = false;
    }

    fn feed(f: *LineFramer, chunk: []const u8, sink: anytype) void {
        var rest = chunk;
        while (std.mem.findScalar(u8, rest, '\n')) |i| {
            f.append(rest[0..i]);
            f.emit(sink);
            rest = rest[i + 1 ..];
        }
        f.append(rest);
    }

    /// EOF: flush an unterminated final line (nothing for an empty one).
    fn finish(f: *LineFramer, sink: anytype) void {
        if (f.buf.items.len > 0 or f.over) f.emit(sink);
    }
};

const StreamLineSink = struct {
    ctx: *StreamCtx,

    fn line(s: StreamLineSink, bytes: []const u8, truncated: bool) void {
        s.ctx.sema.waitUncancelable(s.ctx.io);
        if (s.ctx.cb.on_stdout_line) |cbf| cbf(s.ctx.cb.ctx, bytes, truncated);
    }
};

fn streamErrLoop(ctx: *StreamCtx) void {
    const io = ctx.io;
    var f = ctx.child.stderr.?;
    ctx.child.stderr = null;
    defer f.close(io);
    var rbuf: [8192]u8 = undefined;
    while (true) {
        const n = ctx.readBounded(f, rbuf[0..]) catch break;
        if (n == 0) break;
        if (ctx.cb.on_stderr) |cbf| cbf(ctx.cb.ctx, rbuf[0..n]);
    }
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "run: echo captures stdout and exits 0" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "/bin/echo", "hello" },
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("hello\n", out.stdout);
    try testing.expect(!out.truncated_stdout);
}

test "run: stream separation and non-zero exit" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo out; echo err 1>&2; exit 3" },
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 3), out.term.exited);
    try testing.expectEqualStrings("out\n", out.stdout);
    try testing.expectEqualStrings("err\n", out.stderr);
}

test "run: cat round-trips a small stdin body" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{"cat"},
        .stdin = .pipe,
    }, "round trip");
    defer out.deinit(testing.allocator);

    try testing.expectEqualStrings("round trip", out.stdout);
    try testing.expect(out.term == .exited);
}

test "run: cat round-trips a >1 MiB stdin body without deadlock" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const big = try testing.allocator.alloc(u8, 3 * 1024 * 1024);
    defer testing.allocator.free(big);
    for (big, 0..) |*b, i| b.* = @intCast(i % 251);

    var out = try run(testing.allocator, io, .{
        .argv = &.{"cat"},
        .stdin = .pipe,
    }, big);
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(big.len, out.stdout.len);
    try testing.expect(std.mem.eql(u8, big, out.stdout));
}

test "run: output past max_output_bytes keeps prefix and reports truncation" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // 100_000 bytes from the child; cap capture at 1000.
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "head -c 100000 /dev/zero" },
        .max_output_bytes = 1000,
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(usize, 1000), out.stdout.len);
    try testing.expect(out.truncated_stdout);
}

test "runTimeout: kills a child that outlives the deadline" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const start = monoNowNs();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sleep", "10" },
    }, "", 100 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;

    try testing.expect(out.term == .signal); // SIGKILL'd, not exited
    try testing.expect(elapsed < 5 * std.time.ns_per_s); // returned promptly
}

test "runTimeout: a child that closes stdout and stderr and runs on is still killed at the deadline" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // `waitExitNoReap` is Linux-only
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const start = monoNowNs();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "exec >/dev/null 2>&1; exec sleep 30" },
    }, "", 200 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;

    try testing.expect(out.term == .signal);
    try testing.expect(out.timed_out);
    try testing.expect(elapsed < 5 * std.time.ns_per_s);
}

test "Cancel: a child that closes its pipes and runs on is still ended by the token" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    const T = struct {
        fn later(c: *Cancel, i: std.Io) void {
            sleepNs(300 * std.time.ns_per_ms);
            c.request(i);
        }
    };
    const t = try std.Thread.spawn(.{}, T.later, .{ &cancel, io });
    defer t.join();
    const start = monoNowNs();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "exec >/dev/null 2>&1; exec sleep 30" },
        .cancel = &cancel,
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expect(out.canceled);
    try testing.expect(monoNowNs() - start < 5 * std.time.ns_per_s);
}

test "F1: runTimeout returns within its own deadline even when a backgrounded grandchild keeps stdout's pipe open" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Exactly the audit's own reproduction shape: the direct child
    // backgrounds a longer-running process and exits immediately itself.
    // Without `new_process_group`, SIGKILL reaches only the direct `sh`;
    // `sleep 2` inherits the same stdout pipe and, as long as IT runs, the
    // pipe's write end stays open — so waiting for EOF on that pipe waits
    // for `sleep 2`, not for the 200ms deadline below.
    const start = monoNowNs();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 2 & exit 0" },
    }, "", 200 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    const elapsed_ns = monoNowNs() - start;

    // `term` is `.exited = 0` in BOTH the RED and GREEN cases here — the
    // direct `sh` legitimately exits (code 0) almost immediately (that is
    // the whole point of the repro), well before the deadline, so the
    // killer has nothing to kill; this is exactly what the audit measured
    // too (its own "term = .exited = 0" line, at a 500ms deadline). The bug
    // was never about `term` — it was that `runTimeout` did not RETURN
    // until the pipe closed, i.e. until `sleep 2`, the grandchild it never
    // touched, also exited.
    //
    // RED before the 2026-09-10 fix (the audit's own measurement, same
    // shape, 500ms deadline): ~5004ms elapsed. GREEN: bounded by the
    // deadline plus the fixed pump grace (250ms), nowhere near the 2s
    // `sleep` — and the new field records why stdout may be incomplete.
    try testing.expect(elapsed_ns < 1 * std.time.ns_per_s);
    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expect(out.stdout_deadline_stopped);
}

test "F1 positive control: runTimeout does NOT report deadline-stopped for an ordinary child that exits well inside the deadline" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "/bin/echo", "hello" },
    }, "", 5 * std.time.ns_per_s);
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("hello\n", out.stdout);
    try testing.expect(!out.stdout_deadline_stopped);
    try testing.expect(!out.stderr_deadline_stopped);
}

fn requestAfter(c: *Cancel, io: std.Io, ms: u64) void {
    sleepNs(ms * std.time.ns_per_ms);
    c.request(io);
}

test "Cancel: run stops a long child from another thread and returns what it read" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 200 });
    defer t.join();
    const start = monoNowNs();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo started; exec sleep 10" },
        .cancel = &cancel,
    }, "");
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;

    try testing.expect(out.canceled);
    try testing.expect(out.term == .signal);
    try testing.expectEqualStrings("started\n", out.stdout);
    try testing.expect(elapsed < 2 * std.time.ns_per_s);
}

test "Cancel: a token requested before the run spawns nothing" {
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    cancel.request(io);
    cancel.request(io); // sticky and idempotent
    const spec: Spec = .{ .argv = &.{"/nonexistent/would-fail-to-spawn"}, .cancel = &cancel };
    try testing.expectError(error.Canceled, run(testing.allocator, io, spec, ""));
    try testing.expectError(error.Canceled, runTimeout(testing.allocator, io, spec, "", std.time.ns_per_s));
}

fn runSleepCanceled(io: std.Io, c: *Cancel, ok: *std.atomic.Value(u32)) void {
    var out = runTimeout(testing.allocator, io, .{ .argv = &.{ "sleep", "10" }, .cancel = c }, "", 30 * std.time.ns_per_s) catch return;
    defer out.deinit(testing.allocator);
    if (out.canceled and out.term == .signal) _ = ok.fetchAdd(1, .monotonic);
}

test "Cancel: one token stops every run that carries it" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    var ok: std.atomic.Value(u32) = .init(0);
    const start = monoNowNs();
    var workers: [3]std.Thread = undefined;
    for (&workers) |*w| w.* = try std.Thread.spawn(.{}, runSleepCanceled, .{ io, &cancel, &ok });
    requestAfter(&cancel, io, 200);
    for (workers) |w| w.join();
    try testing.expectEqual(@as(u32, 3), ok.load(.monotonic));
    try testing.expect(monoNowNs() - start < 3 * std.time.ns_per_s);
    try testing.expect(cancel.head == null); // every run unregistered
}

test "Cancel: bounded even when a grandchild outside the group keeps the pipe open" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // No `new_process_group`: the kill reaches the direct child only, and
    // the backgrounded `sleep 1` holds stdout open — without the late drain
    // deadline the run would wait for it.
    var cancel: Cancel = .{};
    const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 200 });
    defer t.join();
    const start = monoNowNs();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 1 & exec sleep 10" },
        .cancel = &cancel,
    }, "");
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;
    // Leave no stray behind: the orphaned `sleep 1` is gone by then.
    defer sleepNs(1200 * std.time.ns_per_ms);
    try testing.expect(out.canceled);
    try testing.expect(out.stdout_deadline_stopped);
    try testing.expect(elapsed < 900 * std.time.ns_per_ms);
}

test "Cancel positive control: an unrequested token changes nothing" {
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    var out = try run(testing.allocator, io, .{ .argv = &.{ "/bin/echo", "hello" }, .cancel = &cancel }, "");
    defer out.deinit(testing.allocator);
    try testing.expect(!out.canceled);
    try testing.expect(out.term == .exited);
    try testing.expectEqualStrings("hello\n", out.stdout);
    try testing.expect(!out.stdout_deadline_stopped);
    try testing.expect(cancel.head == null);
}

test "F4: runTimeout's killer thread is woken by the outcome, not by a fixed polling step" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The audit measured the OLD (fixed 5ms-step polling) killerLoop adding
    // ~5ms per call regardless of how fast the child actually finished --
    // 100 paired runs: run() mean 1.363ms / min 1.018ms vs runTimeout()
    // mean 6.447ms / min 1.430ms. This test used to assert a MEAN wall time
    // under 50ms for `/bin/echo`, which the old 5ms step (mean 6.4ms) passed
    // comfortably: it could not catch the regression it was written for,
    // and a loaded CI shard could still fail it.
    //
    // Count the killer's wakeups instead, over a child that lives 300ms. A
    // fixed step of S ms wakes ~300/S times (~60 at the old 5ms; even a
    // 100ms step wakes 3+ times); the futex wait wakes once, when
    // `runTimeout` sets `done`. The bound leaves room for a spurious futex
    // wake or two. Load stretches the child's lifetime, which only ADDS
    // wakeups to a polling loop -- it cannot make one look event-driven.
    killer_wakeups_for_testing.store(0, .monotonic);
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sleep", "0.3" },
    }, "", 5 * std.time.ns_per_s);
    defer out.deinit(testing.allocator);
    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);

    const wakeups = killer_wakeups_for_testing.load(.monotonic);
    try testing.expect(wakeups >= 1); // the counter is live at all
    try testing.expect(wakeups <= 3);
}

test "F4: runTimeout on a child that exits immediately returns promptly" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Coarse latency sanity check next to the structural test above: the
    // FASTEST of 20 `/bin/echo` runs must come in under 50ms (measured
    // ~1-1.5ms). The minimum, not the mean: one descheduled trial on a
    // loaded CI shard moves a mean, it cannot move a minimum. This catches
    // gross added latency anywhere on the path (e.g. a blocking sleep on
    // every call); it does NOT catch a fixed polling step, whose best case
    // is near zero -- that is what the wakeup count above is for.
    const trials = 20;
    var min_ns: u64 = std.math.maxInt(u64);
    var i: u32 = 0;
    while (i < trials) : (i += 1) {
        const start = monoNowNs();
        var out = try runTimeout(testing.allocator, io, .{
            .argv = &.{ "/bin/echo", "hi" },
        }, "", 5 * std.time.ns_per_s);
        out.deinit(testing.allocator);
        min_ns = @min(min_ns, monoNowNs() - start);
    }
    try testing.expect(min_ns < 50 * std.time.ns_per_ms);
}

test "spawnStreaming: separates streams and reports exit 3" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Sink = struct {
        out: std.ArrayList(u8) = .empty,
        err: std.ArrayList(u8) = .empty,
        gpa: std.mem.Allocator,
        h: ?Handle = null,
        fn onOut(cx: ?*anyopaque, chunk: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(cx.?));
            s.out.appendSlice(s.gpa, chunk) catch {};
            if (s.h) |h| h.ack();
        }
        fn onErr(cx: ?*anyopaque, chunk: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(cx.?));
            s.err.appendSlice(s.gpa, chunk) catch {};
        }
    };
    var sink = Sink{ .gpa = testing.allocator };
    defer sink.out.deinit(testing.allocator);
    defer sink.err.deinit(testing.allocator);

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo out; echo err 1>&2; exit 3" },
    }, .{ .ctx = &sink, .on_stdout = Sink.onOut, .on_stderr = Sink.onErr });
    sink.h = h;

    const term = h.wait();
    try testing.expect(term == .exited);
    try testing.expectEqual(@as(u8, 3), term.exited);
    try testing.expectEqualStrings("out\n", sink.out.items);
    try testing.expectEqualStrings("err\n", sink.err.items);
}

// ── stdio redirection: .ignore, .file, stderr = .stdout ─────────────────────

test "stderr = .stdout: one pipe, the child's write order is preserved" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Separate pipes cannot be interleaved back into this order; a single
    // shared pipe has it by construction. Each printf is its own write(2).
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "printf a; printf b >&2; printf c; printf d >&2; printf e" },
        .stderr = .stdout,
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("abcde", out.stdout);
    try testing.expectEqualStrings("", out.stderr);
}

test "stderr = .stdout: works under runTimeout (deadline kill keeps the merged prefix)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo out; echo err >&2; exec sleep 30" },
        .stderr = .stdout,
    }, "", 300 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);

    try testing.expect(out.timed_out);
    try testing.expectEqualStrings("out\nerr\n", out.stdout);
    try testing.expectEqualStrings("", out.stderr);
}

test "stderr = .stdout: works with a Cancel token" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 200 });
    defer t.join();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo out; echo err >&2; exec sleep 30" },
        .stderr = .stdout,
        .cancel = &cancel,
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.canceled);
    try testing.expectEqualStrings("out\nerr\n", out.stdout);
    try testing.expectEqualStrings("", out.stderr);
}

test "stderr = .stdout: streaming delivers both streams through the stdout callback in order" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Sink = struct {
        out: std.ArrayList(u8) = .empty,
        err: std.ArrayList(u8) = .empty,
        gpa: std.mem.Allocator,
        h: ?Handle = null,
        fn onOut(cx: ?*anyopaque, chunk: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(cx.?));
            s.out.appendSlice(s.gpa, chunk) catch {};
            if (s.h) |h| h.ack();
        }
        fn onErr(cx: ?*anyopaque, chunk: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(cx.?));
            s.err.appendSlice(s.gpa, chunk) catch {};
        }
    };
    var sink = Sink{ .gpa = testing.allocator };
    defer sink.out.deinit(testing.allocator);
    defer sink.err.deinit(testing.allocator);

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "printf a; printf b >&2; printf c; exit 4" },
        .stderr = .stdout,
    }, .{ .ctx = &sink, .on_stdout = Sink.onOut, .on_stderr = Sink.onErr });
    sink.h = h;

    const term = h.wait();
    try testing.expectEqual(@as(u8, 4), term.exited);
    try testing.expectEqualStrings("abc", sink.out.items);
    try testing.expectEqualStrings("", sink.err.items);
}

test "stderr = .stdout: NDJSON line framing sees stderr lines on the same stream" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var log = LineLog{ .gpa = testing.allocator };
    defer log.deinit();
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo one; echo two >&2; echo three" },
        .stderr = .stdout,
    }, .{ .ctx = &log, .on_stdout_line = LineLog.onLine });
    log.h = h;
    _ = h.wait();

    try expectLines(&log, &.{ "one", "two", "three" });
}

test "stderr = .stdout follows stdout to .ignore (nothing captured, exit 0)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo out; echo err >&2" },
        .stdout = .ignore,
        .stderr = .stdout,
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("", out.stdout);
    try testing.expectEqualStrings("", out.stderr);
}

test "stderr = .stdout is rejected where it has no meaning" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    try testing.expectError(error.InvalidStdio, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .stdout = .close,
        .stderr = .stdout,
    }, ""));
    try testing.expectError(error.InvalidStdio, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .stdout = .stdout,
    }, ""));
    try testing.expectError(error.InvalidStdio, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .stdin = .stdout,
    }, ""));
}

test "NUL inside argv, cwd or env is refused before spawning (error.NulByte)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    try testing.expectError(error.NulByte, run(testing.allocator, io, .{ .argv = &.{ "echo", "a\x00b" } }, ""));
    try testing.expectError(error.NulByte, run(testing.allocator, io, .{ .argv = &.{"tr\x00ue"} }, ""));
    try testing.expectError(error.NulByte, run(testing.allocator, io, .{ .argv = &.{"true"}, .cwd = "/\x00tmp" }, ""));

    var m = std.process.Environ.Map.init(testing.allocator);
    defer m.deinit();
    try m.put("K", "v\x00w");
    try testing.expectError(error.NulByte, run(testing.allocator, io, .{ .argv = &.{"true"}, .env = &m, .env_mode = .clear }, ""));
    try testing.expectError(error.NulByte, run(testing.allocator, io, .{ .argv = &.{"true"}, .env = &m, .env_mode = .merge }, ""));
    try testing.expectError(error.NulByte, spawnStreaming(testing.allocator, io, .{ .argv = &.{ "echo", "a\x00b" } }, .{}));

    // `.inherit` ignores `Spec.env`, so a NUL there is not an error; clean input still runs.
    var ok = try run(testing.allocator, io, .{ .argv = &.{ "echo", "ab" }, .env = &m, .env_mode = .inherit }, "");
    defer ok.deinit(testing.allocator);
    try testing.expectEqualStrings("ab\n", ok.stdout);
}

test ".ignore: stdout is discarded however much the child writes; stdin reads EOF at once" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // 2 MiB is far past a pipe buffer: a pipe nobody drains would block the
    // child forever, /dev/null never does.
    var w = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "head -c 2097152 /dev/zero; head -c 1000 /dev/zero >&2" },
        .stdout = .ignore,
        .stderr = .ignore,
    }, "");
    defer w.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), w.term.exited);
    try testing.expectEqualStrings("", w.stdout);
    try testing.expectEqualStrings("", w.stderr);

    // `cat` on a null stdin sees EOF immediately and exits 0. With an
    // explicit `.close` it would hit EBADF instead (exit 1).
    var r = try runTimeout(testing.allocator, io, .{
        .argv = &.{"cat"},
        .stdin = .ignore,
    }, "", 5 * std.time.ns_per_s);
    defer r.deinit(testing.allocator);
    try testing.expect(!r.timed_out);
    try testing.expectEqual(@as(u8, 0), r.term.exited);
    try testing.expectEqualStrings("", r.stdout);
}

test ".file: the child writes into a caller-owned file that stays open and usable" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const f = try tmp.dir.createFile(io, "log.txt", .{});
    defer f.close(io);

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo out; echo err >&2; echo out2" },
        .stdout = .{ .file = f },
        .stderr = .stdout, // same open file: ordering as written
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("", out.stdout); // nothing captured
    try testing.expectEqualStrings("", out.stderr);

    // procrun did not close `f`: the caller can still write through it (it
    // shares the child's offset, so this lands after the child's bytes).
    try f.writeStreamingAll(io, "tail\n");

    const got = try tmp.dir.readFileAlloc(io, "log.txt", testing.allocator, .limited(4096));
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("out\nerr\nout2\ntail\n", got);
}

test ".file as stdin feeds the child from a caller-owned file" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "in.txt", .data = "from a file\n" });
    const f = try tmp.dir.openFile(io, "in.txt", .{});
    defer f.close(io);

    var out = try run(testing.allocator, io, .{
        .argv = &.{"cat"},
        .stdin = .{ .file = f },
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqualStrings("from a file\n", out.stdout);
}

test "spawnStreaming: cancel terminates a long sleep promptly" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sleep", "10" },
    }, .{});

    const start = monoNowNs();
    h.cancel();
    const term = h.wait();
    const elapsed = monoNowNs() - start;

    try testing.expect(term == .signal);
    try testing.expect(elapsed < 5 * std.time.ns_per_s);
}

test "spawnStreaming: kill escalation terminates promptly" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sleep", "10" },
    }, .{});

    const start = monoNowNs();
    h.kill();
    const term = h.wait();
    const elapsed = monoNowNs() - start;

    try testing.expect(term == .signal);
    try testing.expect(elapsed < 5 * std.time.ns_per_s);
}

test "waitTolerant: ECHILD after out-of-band reap yields .unknown (no panic)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    ensureChildReaping();
    var child = try std.process.spawn(io, .{
        .argv = &.{"true"},
        .stdin = .close,
        .stdout = .ignore,
        .stderr = .ignore,
    });

    // Reap the child out-of-band (as a sibling wait4(-1) reaper would),
    // BEFORE procrun gets to wait. This is the exact condition std's
    // Child.wait panics on.
    const pid = child.id.?;
    var status: if (builtin.link_libc) c_int else i32 = undefined;
    while (true) {
        const rc = std.posix.system.wait4(pid, &status, 0, null);
        if (std.posix.errno(rc) == .INTR) continue;
        break;
    }

    const term = waitTolerant(io, &child);
    try testing.expect(term == .unknown);
}

test "statusToTerm: decodes every wait-status shape from raw bits" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    // Unlike every other skip in this file, the runtime `SkipZigTest` above is
    // not enough on its own: `statusToTerm` decodes a POSIX wait(2) status word
    // and does not TYPE-CHECK on Windows (`std.posix.W` is `void` there), and a
    // runtime return still leaves the body to be analysed. The comptime branch
    // below is what keeps this test out of a Windows compile — do not collapse
    // it back into the plain skip the other tests use.
    if (builtin.os.tag != .windows) {
        // Every OTHER Term test drives a real subprocess, which only ever
        // produces `.exited` or `.signal` statuses (nothing here ever sends
        // SIGSTOP to a child). `.stopped` and the unmatched-status `.unknown`
        // fallback have no coverage without hand-built status words — build
        // them directly per the raw wait(2) encoding (low byte 0x7f = stopped;
        // stop/term signal in the next byte up).
        const posix = std.posix;

        // WIFEXITED: low byte 0, exit code in bits 8-15.
        try testing.expectEqual(Term{ .exited = 7 }, statusToTerm(7 << 8));

        // WIFSIGNALED: low 7 bits carry the signal, top bit is the core-dump flag.
        try testing.expectEqual(Term{ .signal = posix.SIG.KILL }, statusToTerm(@backingInt(posix.SIG.KILL)));

        // WIFSTOPPED: low byte exactly 0x7f, stop signal in bits 8-15.
        const stopped_status: u32 = 0x7f | (@as(u32, @backingInt(posix.SIG.STOP)) << 8);
        try testing.expectEqual(Term{ .stopped = posix.SIG.STOP }, statusToTerm(stopped_status));

        // None of IFEXITED/IFSIGNALED/IFSTOPPED match this status word: falls
        // to `.unknown` carrying the raw status, not misparsed as one of the
        // other three.
        try testing.expectEqual(Term{ .unknown = 0x101 }, statusToTerm(0x101));
    }
}

test "ensureChildReaping: idempotent and leaves a real disposition alone" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    const posix = std.posix;
    var saved: posix.Sigaction = undefined;
    posix.sigaction(posix.SIG.CHLD, null, &saved);
    defer posix.sigaction(posix.SIG.CHLD, &saved, null);

    // Inherited SIG_IGN is the crash trigger: flip it to SIG_DFL.
    const ign: posix.Sigaction = .{
        .handler = .{ .handler = posix.SIG.IGN },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.CHLD, &ign, null);
    restoreChildReaping();
    var after: posix.Sigaction = undefined;
    posix.sigaction(posix.SIG.CHLD, null, &after);
    try testing.expect(after.handler.handler == posix.SIG.DFL);

    // A non-IGN disposition must be left untouched — DFL->DFL alone can't
    // prove this (a mutant that unconditionally resets to DFL would pass
    // it too), so install a genuine custom handler and confirm it
    // survives `restoreChildReaping` unchanged.
    const H = struct {
        fn handler(_: posix.SIG) callconv(.c) void {}
    };
    const custom: posix.Sigaction = .{
        .handler = .{ .handler = H.handler },
        .mask = posix.sigemptyset(),
        .flags = 0,
    };
    posix.sigaction(posix.SIG.CHLD, &custom, null);
    restoreChildReaping();
    posix.sigaction(posix.SIG.CHLD, null, &after);
    try testing.expect(after.handler.handler == H.handler);
}

test "run: merge env overlays the child environment" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // needs /proc
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PROCRUN_TEST_VAR", "merged");

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "printf %s \"$PROCRUN_TEST_VAR\"" },
        .env = &env,
        .env_mode = .merge,
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqualStrings("merged", out.stdout);
}

test "run: merge env actually INHERITS the parent's variables" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // needs /proc
    if (!std.process.can_spawn) return error.SkipZigTest;

    // The overlay test above passes even when the parent snapshot is empty —
    // it only ever asserts the variable it supplied itself. That is what let
    // a real bug hide: `/proc/self/environ` reports `st_size == 0`, the size-
    // trusting read path returned zero bytes, and `.merge` silently produced
    // an environment containing ONLY the overlay. This asserts the other half,
    // the half that was broken: a variable the caller did NOT supply, which
    // exists only because the parent had it, must reach the child.
    //
    // Ground truth is `std.testing.environ` — the environment captured at
    // process start, independent of the /proc read being tested, so the test
    // cannot agree with the code under test by sharing its mistake.
    var parent = std.testing.environ.createMap(testing.allocator) catch return error.SkipZigTest;
    defer parent.deinit();

    // Any inherited variable will do; prefer well-known ones so the name is
    // shell-safe to interpolate. A stripped environment skips rather than
    // failing — there would be nothing to inherit.
    const probe = for ([_][]const u8{ "PATH", "HOME", "USER", "LANG" }) |name| {
        if (parent.get(name)) |v| if (v.len > 0) break .{ .name = name, .value = v };
    } else return error.SkipZigTest;

    var overlay = std.process.Environ.Map.init(testing.allocator);
    defer overlay.deinit();
    try overlay.put("PROCRUN_TEST_OVERLAY", "x"); // deliberately NOT the probe

    const cmd = try testing.allocator.print("printf %s \"${s}\"", .{probe.name});
    defer testing.allocator.free(cmd);

    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", cmd },
        .env = &overlay,
        .env_mode = .merge,
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    // Against the bug this was "" — the parent snapshot never arrived.
    try testing.expectEqualStrings(probe.value, out.stdout);
}

// ── process-group tree-kill tests ───────────────────────────────────────────

/// Reads `/proc/<pid>/stat`'s state character (`R`/`S`/`D`/`Z`/…), or `null`
/// if the pid no longer exists at all. Used to tell "really still running"
/// (exists, not a zombie) apart from "gone" (doesn't exist OR zombie —
/// `kill(pid, 0)` alone can't make this distinction: it succeeds against a
/// not-yet-reaped zombie too, which would make a kill-then-check-liveness
/// test flaky against reaper-thread timing).
fn procStatState(pid: std.posix.pid_t) ?u8 {
    var path_buf: [64:0]u8 = undefined;
    const path = std.mem.printSentinel(&path_buf, "/proc/{d}/stat", .{pid}, 0) catch return null;

    // Deliberately raw syscalls with a manual `errno` switch (not
    // `Io.Dir`/`Io.File`, and not even the higher-level `std.posix.openatZ`/
    // `.read` wrappers): reading a THIRD process's `/proc/pid/stat` while it
    // is mid-exit (as `procReallyRunning` does, right after a kill) can hit
    // `ESRCH` between `openat` succeeding and `read` running, or other rare
    // errno values a typed wrapper doesn't enumerate — a documented procfs
    // race, not a bug. Zig's typed wrappers route anything they don't
    // enumerate through `unexpectedErrno`, which unconditionally dumps a
    // stack trace in Debug builds EVEN THOUGH the caller goes on to handle
    // the resulting error — noisy but harmless on its own; a raw syscall +
    // our own `errno` switch avoids that path entirely. Matches this
    // module's established libc-free raw-syscall style (see
    // `reapTolerantPosix`). `/proc/pid/stat` is always returned complete by
    // a single `read(2)`, so one shot is enough — no retry loop needed.
    const posix = std.posix;
    const fd: posix.fd_t = fd: {
        const rc = posix.system.openat(posix.AT.FDCWD, path, .{}, @as(posix.mode_t, 0));
        switch (posix.errno(rc)) {
            .SUCCESS => break :fd @intCast(rc),
            else => return null, // includes ENOENT: pid already fully gone
        }
    };
    defer _ = posix.system.close(fd);

    var buf: [256]u8 = undefined;
    const n: usize = n: {
        const rc = posix.system.read(fd, &buf, buf.len);
        switch (posix.errno(rc)) {
            .SUCCESS => break :n @intCast(rc),
            else => return null, // e.g. ESRCH: died between openat and read
        }
    };
    if (n == 0) return null;

    var it = std.mem.tokenizeScalar(u8, buf[0..n], ' ');
    _ = it.next() orelse return null; // pid
    _ = it.next() orelse return null; // (comm) — assumed space-free (true for "sleep")
    const state = it.next() orelse return null;
    return if (state.len > 0) state[0] else null;
}

fn procReallyRunning(pid: std.posix.pid_t) bool {
    const s = procStatState(pid) orelse return false;
    return s != 'Z';
}

test "Spec.new_process_group + Handle.killGroup: reaps a grandchild, not just the direct child" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // /proc-based liveness check
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Sink = struct {
        buf: std.ArrayList(u8) = .empty,
        gpa: std.mem.Allocator,
        fn onOut(cx: ?*anyopaque, chunk: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(cx.?));
            s.buf.appendSlice(s.gpa, chunk) catch {};
        }
    };
    var sink = Sink{ .gpa = testing.allocator };
    defer sink.buf.deinit(testing.allocator);

    // The direct child (`sh`) backgrounds `sleep 100` — a GRANDCHILD from
    // procrun's point of view — prints its pid, then blocks in `wait`.
    // Without process-group tree-kill, killing only the direct child leaves
    // `sleep` running (it's the classic "sh -c 'long-runner &'" orphan).
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 100 & echo $!; wait" },
        .new_process_group = true,
    }, .{ .ctx = &sink, .on_stdout = Sink.onOut });

    var grandchild_pid: std.posix.pid_t = 0;
    var waited_ns: u64 = 0;
    while (waited_ns < 2 * std.time.ns_per_s) : (waited_ns += 10 * std.time.ns_per_ms) {
        if (std.mem.findScalar(u8, sink.buf.items, '\n')) |nl| {
            const digits = std.mem.trim(u8, sink.buf.items[0..nl], " \t\r\n");
            if (digits.len > 0) {
                if (std.fmt.parseInt(std.posix.pid_t, digits, 10) catch null) |p| {
                    grandchild_pid = p;
                    break;
                }
            }
        }
        sleepNs(10 * std.time.ns_per_ms);
    }
    try testing.expect(grandchild_pid != 0);

    // Confirm the grandchild is genuinely running before we touch anything.
    var confirmed_alive = false;
    waited_ns = 0;
    while (waited_ns < 1 * std.time.ns_per_s) : (waited_ns += 10 * std.time.ns_per_ms) {
        if (procReallyRunning(grandchild_pid)) {
            confirmed_alive = true;
            break;
        }
        sleepNs(10 * std.time.ns_per_ms);
    }
    try testing.expect(confirmed_alive);

    h.killGroup();
    const term = h.wait();
    try testing.expect(term == .signal);

    // The grandchild must be gone (or a not-yet-reaped zombie) shortly
    // after — proving the group signal, not just the direct child, reached
    // it. Poll instead of a single check to tolerate scheduling jitter.
    var confirmed_dead = false;
    waited_ns = 0;
    while (waited_ns < 2 * std.time.ns_per_s) : (waited_ns += 10 * std.time.ns_per_ms) {
        if (!procReallyRunning(grandchild_pid)) {
            confirmed_dead = true;
            break;
        }
        sleepNs(10 * std.time.ns_per_ms);
    }
    try testing.expect(confirmed_dead);
}

test "Handle.killGroup is a documented no-op without Spec.new_process_group" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sleep", "10" },
    }, .{});
    try testing.expect(!h.grouped());
    h.killGroup(); // must not touch the test runner's own process group
    // The direct child is still alive and must be cleaned up explicitly.
    h.kill();
    const term = h.wait();
    try testing.expect(term == .signal);
}

// ── rlimit sandbox tests ────────────────────────────────────────────────────

test "RlimitSpec.file_size_bytes: a write past the cap fails and the file stops exactly at the cap" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_abs_len = try tmp.dir.realPath(io, &path_buf);
    const of_arg = try testing.allocator.print("of={s}/fsize_target", .{path_buf[0..dir_abs_len]});
    defer testing.allocator.free(of_arg);

    // 200 blocks of 4096 bytes each, capped to 512 bytes (1 block). The
    // child ignores SIGXFSZ (an ignored disposition survives `exec`), so
    // the write past the cap fails with EFBIG instead of killing `dd`: the
    // default disposition dumps core, and every test run would land in the
    // host's crash reporter (systemd-coredump, DrKonqi, apport) as a "dd
    // crash". The kernel still writes up to the cap before refusing, so
    // the file ends exactly at 512 bytes — the limit applied, unloosened.
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "trap '' XFSZ; exec dd if=/dev/zero \"$1\" bs=4096 count=200", "sh", of_arg },
        .rlimit = .{ .file_size_bytes = 512 },
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expect(out.term.exited != 0);

    var f = try tmp.dir.openFile(io, "fsize_target", .{});
    defer f.close(io);
    const stat = try f.stat(io);
    try testing.expectEqual(@as(u64, 512), stat.size);
}

test "RlimitSpec.cpu_seconds: a busy loop is terminated well inside a generous safety timeout" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const start = monoNowNs();
    // `runTimeout`'s own deadline (8s) is only a safety net in case the
    // rlimit somehow fails to fire; asserting the elapsed time is well
    // under it is what proves the 1-second CPU cap — not the 8-second
    // safety net — is what actually terminated the child.
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "while :; do :; done" },
        .rlimit = .{ .cpu_seconds = 1 },
    }, "", 8 * std.time.ns_per_s);
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;

    try testing.expect(out.term == .signal);
    try testing.expect(elapsed < 5 * std.time.ns_per_s);
}

test "RlimitSpec: generous limits do not disturb an ordinary command" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "/bin/echo", "hello" },
        .rlimit = .{ .cpu_seconds = 30, .open_files = 256, .file_size_bytes = 1 << 20, .address_space_bytes = 1 << 30 },
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("hello\n", out.stdout);
}

test "F2: under rlimit, argv[0] resolution still uses the PARENT's real PATH, not the child's" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // needs /proc for loadParentEnv
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A decoy "true" that is NOT the real one, on a PATH that contains
    // nothing else — a resolution that actually searches THIS PATH finds
    // only the decoy, which is loudly detectable (prints a marker; the real
    // /bin/true or /usr/bin/true prints nothing).
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const f = try tmp.dir.createFile(io, "true", .{});
        defer f.close(io);
        var wbuf: [64]u8 = undefined;
        var fw = f.writer(io, &wbuf);
        try fw.interface.writeAll("#!/bin/sh\necho DECOY\n");
        try fw.interface.flush();
        try testing.expectEqual(@as(usize, 0), std.os.linux.fchmod(f.handle, 0o755));
    }
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir_abs_len = try tmp.dir.realPath(io, &path_buf);
    const decoy_dir = path_buf[0..dir_abs_len];

    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("PATH", decoy_dir); // the ONLY thing a genuine search of this PATH can find

    // Without rlimit: positive control. `Spec`'s own doc comment already
    // promises this resolves against the parent's real PATH regardless of
    // env_mode — confirms the baseline the fix must not disturb.
    {
        var out = try run(testing.allocator, io, .{
            .argv = &.{"true"},
            .env = &env,
            .env_mode = .clear,
        }, "");
        defer out.deinit(testing.allocator);
        try testing.expect(out.term == .exited);
        try testing.expectEqual(@as(u8, 0), out.term.exited);
        try testing.expect(!std.mem.eql(u8, out.stdout, "DECOY\n")); // real `true`: no output
    }

    // With rlimit: RED before the 2026-09-10 fix — the wrapper shell's own
    // `exec "$@"` resolved "true" against ITS environment (the decoy-only
    // PATH from env_mode=.clear), running the decoy and printing "DECOY".
    // GREEN: argv[0] is resolved against the parent's real PATH before the
    // shell ever runs, so this still finds the real `true`, same as above.
    {
        var out = try run(testing.allocator, io, .{
            .argv = &.{"true"},
            .env = &env,
            .env_mode = .clear,
            .rlimit = .{ .cpu_seconds = 10 },
        }, "");
        defer out.deinit(testing.allocator);
        try testing.expect(out.term == .exited);
        try testing.expectEqual(@as(u8, 0), out.term.exited);
        try testing.expect(!std.mem.eql(u8, out.stdout, "DECOY\n"));
    }
}

test "F3: a rejected ulimit is a distinguishable signal, not the same Term as a child legitimately exiting 121" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // RED before the 2026-09-10 fix: both of these produced the IDENTICAL
    // Term{.exited=121} — a rejected ulimit was indistinguishable from a
    // child that just happens to exit 121 on its own (the audit's own
    // reproduction, verbatim: `open_files = 1 << 40`). GREEN: the rejected
    // ulimit now surfaces as Term{.signal=SIGUSR1}, which a real child
    // cannot produce by exiting normally.
    {
        var out = try run(testing.allocator, io, .{
            .argv = &.{ "/bin/echo", "unreached" },
            .rlimit = .{ .open_files = 1 << 40 }, // rejected by `ulimit -n` on any real system
        }, "");
        defer out.deinit(testing.allocator);
        try testing.expect(out.term == .signal);
        try testing.expectEqual(std.posix.SIG.USR1, out.term.signal);
    }

    // Positive control: an ordinary child that legitimately exits 121 (no
    // rlimit at all) still reports an honest .exited=121 — untouched by the
    // fix.
    {
        var out = try run(testing.allocator, io, .{
            .argv = &.{ "sh", "-c", "exit 121" },
        }, "");
        defer out.deinit(testing.allocator);
        try testing.expect(out.term == .exited);
        try testing.expectEqual(@as(u8, 121), out.term.exited);
    }
}

// ── streaming stdin tests ───────────────────────────────────────────────────

test "Handle.writeStdin/closeStdin: streams bytes to cat incrementally after spawn" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Sink = struct {
        buf: std.ArrayList(u8) = .empty,
        gpa: std.mem.Allocator,
        fn onOut(cx: ?*anyopaque, chunk: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(cx.?));
            s.buf.appendSlice(s.gpa, chunk) catch {};
        }
    };
    var sink = Sink{ .gpa = testing.allocator };
    defer sink.buf.deinit(testing.allocator);

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{"cat"},
        .stdin = .pipe,
    }, .{ .ctx = &sink, .on_stdout = Sink.onOut });

    // Written across multiple calls, well after spawn — the point of this
    // gap: `run`'s `stdin_body` is one fixed buffer written before capture
    // even starts, but a caller of `spawnStreaming` can drive stdin as its
    // own protocol dictates.
    try h.writeStdin("hello, ");
    try h.writeStdin("streaming ");
    try h.writeStdin("world");
    try h.closeStdin();

    const term = h.wait();
    try testing.expect(term == .exited);
    try testing.expectEqualStrings("hello, streaming world", sink.buf.items);
}

test "Handle.writeStdin: error.StdinUnavailable when Spec.stdin is not .pipe" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sleep", "1" },
    }, .{});
    try testing.expectError(error.StdinUnavailable, h.writeStdin("x"));
    try testing.expectError(error.StdinUnavailable, h.closeStdin());
    h.kill();
    _ = h.wait();
}

test "Handle.closeStdin: a second close is rejected, not a double-close" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{"cat"},
        .stdin = .pipe,
    }, .{});
    try h.closeStdin();
    try testing.expectError(error.StdinUnavailable, h.closeStdin());

    const term = h.wait();
    try testing.expect(term == .exited); // cat sees immediate EOF and exits 0
}

// ── argsafe integration tests ───────────────────────────────────────────────

test "runValidated: rejects a known-bad (flag-injection) arg before spawning anything" {
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const result = runValidated(
        testing.allocator,
        io,
        "/bin/echo",
        argsafe.isSafePath,
        &.{"-rf"}, // flag-injection shaped argument
        argsafe.isSafeIdentifier,
        .{ .argv = &.{} },
        "",
    );
    try testing.expectError(argsafe.Error.Rejected, result);
}

test "runValidated: accepts sanitized argv and actually runs it" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try runValidated(
        testing.allocator,
        io,
        "/bin/echo",
        argsafe.isSafePath,
        &.{"hello"},
        argsafe.isSafeIdentifier,
        .{ .argv = &.{} },
        "",
    );
    defer out.deinit(testing.allocator);

    try testing.expect(out.term == .exited);
    try testing.expectEqualStrings("hello\n", out.stdout);
}

test "runValidated: a bad program path is rejected independently of args" {
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const result = runValidated(
        testing.allocator,
        io,
        "relative/not/absolute", // isSafePath requires a leading '/'
        argsafe.isSafePath,
        &.{"hello"},
        argsafe.isSafeIdentifier,
        .{ .argv = &.{} },
        "",
    );
    try testing.expectError(argsafe.Error.Rejected, result);
}

test "a pid reaped out-of-band is not signalled: stillOurChild is the gate" {
    // The module's own premise is that a sibling thread's `wait4(-1)` can reap
    // our child. When it does, the pid is FREE for the host's next `fork` --
    // while `child.id` is still set (nothing nulls it until `waitTolerant`
    // runs) and, on the timeout path, the killer thread is still armed. Both
    // `deliver` and `deliverGroup` used to signal it regardless, and
    // `deliverGroup`'s form is `kill(-pid, SIGKILL)`: a whole recycled process
    // GROUP.
    //
    // Actual pid recycling is not reproducible here without forcing the pid
    // counter to wrap, so what is pinned is the gate itself: it must answer
    // "ours" for a live child and "not ours" the moment somebody else reaps.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    ensureChildReaping();
    var child = try std.process.spawn(io, .{
        .argv = &.{ "sh", "-c", "sleep 5" },
        .stdin = .close,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    const pid = child.id.?;

    // Running child: ours, and the query must not consume anything.
    try testing.expect(stillOurChild(pid));
    try testing.expect(stillOurChild(pid)); // WNOWAIT: repeatable

    // Kill it for real and let a sibling-style reaper take the status.
    deliver(&child, .kill, 0);
    var status: if (builtin.link_libc) c_int else i32 = undefined;
    while (true) {
        const rc = std.posix.system.wait4(pid, &status, 0, null);
        if (std.posix.errno(rc) == .INTR) continue;
        break;
    }

    // Now the pid is not ours. `child.id` is still set -- that is the whole
    // hazard -- so the gate is the only thing standing between the killer
    // thread and a stranger's process group.
    try testing.expect(child.id != null);
    try testing.expect(!stillOurChild(pid));
}

test "deliver: a pid that is not our child is not signalled (a recycled pid, stood in for by a live stranger)" {
    // The pid-recycling hazard of `stillOurChild`, made real without wrapping
    // the pid counter: a grandchild whose parent has exited is alive but is
    // not our child (`ECHILD`), exactly what a recycled pid looks like to
    // `deliver`. Expected by waitid(2): ECHILD for a process that is not a
    // child of the caller; kill(2) on it would end it.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 30 >/dev/null 2>&1 & echo $!" },
    }, "");
    defer out.deinit(testing.allocator);
    const stranger = try std.fmt.parseInt(std.posix.pid_t, std.mem.trim(u8, out.stdout, " \n"), 10);
    defer _ = std.posix.system.kill(stranger, .KILL);
    try testing.expect(procReallyRunning(stranger));
    try testing.expect(!stillOurChild(stranger));

    var fake: std.process.Child = undefined;
    fake.id = stranger;
    deliver(&fake, .kill, 0);
    sleepNs(300 * std.time.ns_per_ms);
    try testing.expect(procReallyRunning(stranger));
}

fn ignoreUsr1(_: std.posix.SIG) callconv(.c) void {}

test "waitExitNoReap: EINTR is retried, the wait ends with the child's exit" {
    // waitid(2): a handler installed without SA_RESTART makes a blocked
    // waitid fail with EINTR; the wait must go on until the child has exited.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    const L = std.os.linux;
    const act: L.Sigaction = .{ .handler = .{ .handler = ignoreUsr1 }, .mask = L.sigemptyset(), .flags = 0 };
    var old: L.Sigaction = undefined;
    _ = L.sigaction(.USR1, &act, &old);
    defer _ = L.sigaction(.USR1, &old, null);

    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();
    var child = try std.process.spawn(io, .{
        .argv = &.{ "sleep", "1" },
        .stdin = .close,
        .stdout = .ignore,
        .stderr = .ignore,
    });
    defer _ = waitTolerant(io, &child);
    const pid = child.id.?;

    const Kick = struct {
        var stop = std.atomic.Value(bool).init(false);
        // Keep signalling until the wait is over, so a signal that lands
        // before `waitid` blocks cannot make this flaky.
        fn run(tid: L.pid_t) void {
            const ts: L.timespec = .{ .sec = 0, .nsec = 5_000_000 };
            while (!stop.load(.acquire)) {
                _ = L.tgkill(L.getpid(), tid, .USR1);
                _ = L.nanosleep(&ts, null);
            }
        }
    };
    Kick.stop.store(false, .release);
    const th = try std.Thread.spawn(.{}, Kick.run, .{L.gettid()});
    waitExitNoReap(&child);
    Kick.stop.store(true, .release);
    th.join();
    // `sleep 1` has ended (a zombie, not yet reaped): a wait cut short by a
    // signal would have returned with the child still running.
    try testing.expect(childExited(pid));
}

// ── graceful cancellation ───────────────────────────────────────────────────

/// A shell that prints `ready`, then idles; on SIGTERM it either says
/// `got-term` and exits 0 (`honour`) or ignores it (`ignore`).
const term_honouring_sh = "trap 'echo got-term; exit 0' TERM; echo ready; while :; do sleep 0.05; done";
const term_ignoring_sh = "trap '' TERM; echo ready; while :; do sleep 0.05; done";

fn sigBlkOf(status: []const u8) ?u64 {
    var it = std.mem.splitScalar(u8, status, '\n');
    while (it.next()) |line| {
        if (std.mem.startsWith(u8, line, "SigBlk:")) {
            return std.fmt.parseInt(u64, std.mem.trim(u8, line["SigBlk:".len..], " \t"), 16) catch null;
        }
    }
    return null;
}

test "reset_signal_mask: the child starts with an empty mask unless asked to inherit it" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Block SIGTERM in this (the spawning) thread, as a stop-signal loop does.
    var term = linux.sigemptyset();
    linux.sigaddset(&term, .TERM);
    var old = linux.sigemptyset();
    _ = linux.sigprocmask(linux.SIG.BLOCK, &term, &old);
    defer _ = linux.sigprocmask(linux.SIG.SETMASK, &old, null);
    const term_bit: u64 = @as(u64, 1) << (@backingInt(linux.SIG.TERM) - 1);

    var reset = try run(testing.allocator, io, .{ .argv = &.{ "cat", "/proc/self/status" } }, "");
    defer reset.deinit(testing.allocator);
    try testing.expectEqual(@as(?u64, 0), sigBlkOf(reset.stdout));

    var kept = try run(testing.allocator, io, .{ .argv = &.{ "cat", "/proc/self/status" }, .reset_signal_mask = false }, "");
    defer kept.deinit(testing.allocator);
    const blk = sigBlkOf(kept.stdout) orelse return error.TestUnexpectedResult;
    try testing.expect(blk & term_bit != 0);
}

test "cancel_grace_ns: a child that honours SIGTERM exits on its own within the grace" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 300 });
    defer t.join();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_honouring_sh },
        .cancel = &cancel,
        .cancel_grace_ns = 5 * std.time.ns_per_s,
    }, "");
    defer out.deinit(testing.allocator);

    try testing.expect(out.canceled);
    try testing.expect(!out.timed_out);
    try testing.expect(!out.grace_expired);
    try testing.expect(out.term == .exited);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expectEqualStrings("ready\ngot-term\n", out.stdout);
}

test "cancel_grace_ns: a child ignoring SIGTERM is SIGKILLed after the grace" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 300 });
    defer t.join();
    const start = monoNowNs();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_ignoring_sh },
        .cancel = &cancel,
        .cancel_grace_ns = 400 * std.time.ns_per_ms,
    }, "");
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;

    try testing.expect(out.canceled);
    try testing.expect(out.grace_expired);
    try testing.expect(out.term == .signal);
    try testing.expectEqual(std.posix.SIG.KILL, out.term.signal);
    // The grace was really waited out (300 ms request + 400 ms grace).
    try testing.expect(elapsed >= 650 * std.time.ns_per_ms);
    try testing.expect(elapsed < 4 * std.time.ns_per_s);
    try testing.expectEqualStrings("ready\n", out.stdout);
}

test "cancel_grace_ns: runTimeout's deadline sends SIGTERM first and reports timed_out" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var honoured = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_honouring_sh },
        .cancel_grace_ns = 5 * std.time.ns_per_s,
    }, "", 400 * std.time.ns_per_ms);
    defer honoured.deinit(testing.allocator);
    try testing.expect(honoured.timed_out);
    try testing.expect(!honoured.canceled);
    try testing.expect(!honoured.grace_expired);
    try testing.expect(honoured.term == .exited);
    try testing.expectEqualStrings("ready\ngot-term\n", honoured.stdout);

    var ignored = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_ignoring_sh },
        .cancel_grace_ns = 300 * std.time.ns_per_ms,
    }, "", 400 * std.time.ns_per_ms);
    defer ignored.deinit(testing.allocator);
    try testing.expect(ignored.timed_out);
    try testing.expect(ignored.grace_expired);
    try testing.expect(ignored.term == .signal);
    try testing.expectEqual(std.posix.SIG.KILL, ignored.term.signal);
}

test "cancel_grace_ns: without it, the deadline still SIGKILLs at once and reports timed_out" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_honouring_sh },
    }, "", 300 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    try testing.expect(out.timed_out);
    try testing.expect(!out.grace_expired);
    try testing.expect(out.term == .signal);
    try testing.expectEqual(std.posix.SIG.KILL, out.term.signal);
}

test "cancel_grace_ns: new_process_group sends SIGTERM to the whole group" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The direct shell defers TERM to a no-op trap but its `sleep` child dies: only a
    // group signal ends it early, and the shell then carries on to `after`.
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "trap : TERM; echo ready; sleep 30; echo after" },
        .new_process_group = true,
        .cancel_grace_ns = 3 * std.time.ns_per_s,
    }, "", 300 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    try testing.expect(out.timed_out);
    try testing.expect(!out.grace_expired);
    try testing.expectEqualStrings("ready\nafter\n", out.stdout);
}

const StreamSink = struct {
    gpa: std.mem.Allocator,
    out: std.ArrayList(u8) = .empty,
    h: ?Handle = null,
    fn onOut(cx: ?*anyopaque, chunk: []const u8) void {
        const s: *StreamSink = @ptrCast(@alignCast(cx.?));
        s.out.appendSlice(s.gpa, chunk) catch {};
        if (s.h) |h| h.ack();
    }
};

test "Handle.terminate: SIGTERM honoured within the grace, then SIGKILL for one that ignores it" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var sink: StreamSink = .{ .gpa = testing.allocator };
    defer sink.out.deinit(testing.allocator);
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_honouring_sh },
    }, .{ .ctx = &sink, .on_stdout = StreamSink.onOut });
    sink.h = h;
    sleepNs(300 * std.time.ns_per_ms);
    try testing.expect(h.terminate(5 * std.time.ns_per_s));
    const term = h.wait();
    try testing.expect(term == .exited);
    try testing.expectEqualStrings("ready\ngot-term\n", sink.out.items);

    var sink2: StreamSink = .{ .gpa = testing.allocator };
    defer sink2.out.deinit(testing.allocator);
    const h2 = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", term_ignoring_sh },
    }, .{ .ctx = &sink2, .on_stdout = StreamSink.onOut });
    sink2.h = h2;
    sleepNs(300 * std.time.ns_per_ms);
    try testing.expect(!h2.terminate(300 * std.time.ns_per_ms));
    const term2 = h2.wait();
    try testing.expect(term2 == .signal);
    try testing.expectEqual(std.posix.SIG.KILL, term2.signal);
}

test "Handle.terminateGroup: no-op without new_process_group, group-wide with it" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sleep", "30" },
        .stdout = .close,
        .stderr = .close,
    }, .{});
    try testing.expect(!h.terminateGroup(std.time.ns_per_s)); // no-op, child untouched
    try testing.expect(h.terminate(std.time.ns_per_s));
    try testing.expect(h.wait() == .signal);

    const g = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "trap : TERM; sleep 30; echo after" },
        .new_process_group = true,
        .stderr = .close,
    }, .{});
    sleepNs(200 * std.time.ns_per_ms);
    try testing.expect(g.terminateGroup(3 * std.time.ns_per_s)); // sleep dies, sh returns
    try testing.expect(g.wait() == .exited);
}

// ── line-delimited stdout ───────────────────────────────────────────────────

const LineLog = struct {
    gpa: std.mem.Allocator,
    lines: std.ArrayList([]u8) = .empty,
    flags: std.ArrayList(bool) = .empty,
    h: ?Handle = null,

    fn line(s: *LineLog, bytes: []const u8, truncated: bool) void {
        s.lines.append(s.gpa, s.gpa.dupe(u8, bytes) catch return) catch return;
        s.flags.append(s.gpa, truncated) catch return;
    }
    fn onLine(cx: ?*anyopaque, bytes: []const u8, truncated: bool) void {
        const s: *LineLog = @ptrCast(@alignCast(cx.?));
        s.line(bytes, truncated);
        if (s.h) |h| h.ack();
    }
    fn deinit(s: *LineLog) void {
        for (s.lines.items) |l| s.gpa.free(l);
        s.lines.deinit(s.gpa);
        s.flags.deinit(s.gpa);
    }
};

/// Adapter so the framer's `sink.line(...)` reaches a `*LineLog`.
const LogSink = struct {
    log: *LineLog,
    fn line(s: LogSink, bytes: []const u8, truncated: bool) void {
        s.log.line(bytes, truncated);
    }
};

fn expectLines(log: *const LineLog, want: []const []const u8) !void {
    try testing.expectEqual(want.len, log.lines.items.len);
    for (want, log.lines.items) |w, g| try testing.expectEqualStrings(w, g);
}

test "LineFramer: lines split across chunks, CRLF, empty lines and a final unterminated line" {
    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    const sink: LogSink = .{ .log = &log };
    var f: LineFramer = .{ .gpa = testing.allocator, .max = 64 };
    defer f.deinit();

    // Boundaries fall inside a line, right before the `\n`, and between `\r` and `\n`.
    for ([_][]const u8{ "al", "pha\nbe", "ta", "\n", "\ngam\r", "\nmid\r\r", "\ndel", "ta" }) |c| f.feed(c, sink);
    try expectLines(&log, &.{ "alpha", "beta", "", "gam", "mid\r" });
    f.finish(sink);
    try expectLines(&log, &.{ "alpha", "beta", "", "gam", "mid\r", "delta" });
    for (log.flags.items) |t| try testing.expect(!t);
}

test "LineFramer: an empty remainder at EOF delivers nothing; one byte per feed works" {
    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    const sink: LogSink = .{ .log = &log };
    var f: LineFramer = .{ .gpa = testing.allocator, .max = 8 };
    defer f.deinit();
    for ("a\nbc\n") |b| f.feed(&.{b}, sink);
    f.finish(sink);
    try expectLines(&log, &.{ "a", "bc" });
}

test "LineFramer: an over-long line is cut, flagged once, and the next line is intact" {
    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    const sink: LogSink = .{ .log = &log };
    var f: LineFramer = .{ .gpa = testing.allocator, .max = 4 };
    defer f.deinit();

    f.feed("abcdefgh", sink); // overflows while still unterminated
    f.feed("ijkl\nok\nexactly4\nabcd\nxyz", sink);
    f.finish(sink);
    try expectLines(&log, &.{ "abcd", "ok", "exac", "abcd", "xyz" });
    try testing.expectEqualSlices(bool, &.{ true, false, true, false, false }, log.flags.items);
    var big: [100_000]u8 = @splat(65);
    f.feed(&big, sink); // never buffers more than `max`, whatever arrives
    try testing.expectEqual(@as(usize, 4), f.buf.items.len);
}

test "LineFramer: an over-long unterminated final line is flushed truncated" {
    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    const sink: LogSink = .{ .log = &log };
    var f: LineFramer = .{ .gpa = testing.allocator, .max = 3 };
    defer f.deinit();
    f.feed("abcdef", sink);
    f.finish(sink);
    try expectLines(&log, &.{"abc"});
    try testing.expectEqualSlices(bool, &.{true}, log.flags.items);
}

test "spawnStreaming: on_stdout_line delivers lines from a real child, incl. a final one without newline" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Output arrives in several separate writes with a pause, so lines
    // really are split across pipe reads.
    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "printf '{\"a\":1}\\n{\"b\"'; sleep 0.1; printf ':2}\\r\\n\\nlast'" },
    }, .{ .ctx = &log, .on_stdout_line = LineLog.onLine });
    log.h = h;
    try testing.expect(h.wait() == .exited);
    try expectLines(&log, &.{ "{\"a\":1}", "{\"b\":2}", "", "last" });
}

test "spawnStreaming: on_stdout_line truncates an over-long line and keeps the next" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    // 20000 'x' (larger than one 8 KiB read), then a short line.
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "head -c 20000 /dev/zero | tr '\\0' x; echo; echo tail" },
    }, .{ .ctx = &log, .on_stdout_line = LineLog.onLine, .max_line_bytes = 100 });
    log.h = h;
    try testing.expect(h.wait() == .exited);
    try testing.expectEqual(@as(usize, 2), log.lines.items.len);
    try testing.expectEqual(@as(usize, 100), log.lines.items[0].len);
    try testing.expect(log.flags.items[0]);
    try testing.expectEqualStrings("tail", log.lines.items[1]);
    try testing.expect(!log.flags.items[1]);
}

test "spawnStreaming: on_stdout_line respects stdout permits (one per line)" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // 2 permits, no ack from the callback: exactly 2 of the 5 lines may be
    // delivered until the owner acks; then the rest flow.
    var log: LineLog = .{ .gpa = testing.allocator };
    defer log.deinit();
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "printf 'a\\nb\\nc\\nd\\ne\\n'" },
        .stream_permits = 2,
    }, .{ .ctx = &log, .on_stdout_line = LineLog.onLine });
    // `log.h` stays null: onLine does not ack.
    sleepNs(300 * std.time.ns_per_ms);
    try testing.expectEqual(@as(usize, 2), log.lines.items.len);
    h.ack();
    h.ack();
    h.ack();
    try testing.expect(h.wait() == .exited);
    try expectLines(&log, &.{ "a", "b", "c", "d", "e" });
}

test "Spec.pass_fds: the child sees the fd under the same number, and only then" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // /proc/self/fd
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "marker.txt", .data = "x" });
    const f = try tmp.dir.openFile(io, "marker.txt", .{}); // O_CLOEXEC, like every std open
    defer f.close(io);

    const script = try std.fmt.allocPrint(testing.allocator, "readlink /proc/$$/fd/{d}", .{f.handle});
    defer testing.allocator.free(script);
    const argv = [_][]const u8{ "sh", "-c", script };

    var without = try run(testing.allocator, io, .{ .argv = &argv }, "");
    defer without.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 1), without.term.exited);
    try testing.expectEqualStrings("", without.stdout);

    const fds = [_]std.Io.File{f};
    var with = try run(testing.allocator, io, .{ .argv = &argv, .pass_fds = &fds }, "");
    defer with.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), with.term.exited);
    try testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, with.stdout, "\n"), "marker.txt"));

    // The parent's own flag is untouched (std clears CLOEXEC in the child
    // only), so a later spawn without pass_fds does not see it again.
    var again = try run(testing.allocator, io, .{ .argv = &argv }, "");
    defer again.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 1), again.term.exited);
}

test "Spec.pass_fds: a closed number is an error, also one the spawner's own pipes would take" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // /proc/self/fd
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(io, .{ .sub_path = "marker.txt", .data = "x" });
    const f = try tmp.dir.openFile(io, "marker.txt", .{});
    defer f.close(io);

    // The lowest free numbers: the capture pipes, /dev/null and the error
    // pipe of the spawn are all made among them.
    var free: [12]std.posix.fd_t = undefined;
    for (&free) |*n| {
        const rc = std.os.linux.fcntl(f.handle, std.os.linux.F.DUPFD_CLOEXEC, 3);
        try testing.expectEqual(std.os.linux.E.SUCCESS, std.os.linux.errno(rc));
        n.* = @intCast(rc);
    }
    for (free) |n| _ = std.os.linux.close(n);

    for (free) |n| {
        const fds = [_]std.Io.File{.{ .handle = n, .flags = .{ .nonblocking = false } }};
        try testing.expectError(error.Unexpected, run(testing.allocator, io, .{ .argv = &.{"true"}, .pass_fds = &fds }, ""));
        // Every entry is checked, not the first one.
        const behind = [_]std.Io.File{ f, fds[0] };
        try testing.expectError(error.Unexpected, run(testing.allocator, io, .{ .argv = &.{"true"}, .pass_fds = &behind }, ""));
        // Without capture pipes the error pipe gets a low number.
        try testing.expectError(error.Unexpected, spawnChild(testing.allocator, io, .{
            .argv = &.{"true"},
            .pass_fds = &fds,
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
        }));
    }

    // An open one listed twice is fine.
    const twice = [_]std.Io.File{ f, f };
    var script_buf: [64]u8 = undefined;
    const script = try std.mem.print(&script_buf, "readlink /proc/$$/fd/{d}", .{f.handle});
    var out = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", script }, .pass_fds = &twice }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), out.term.exited);
    try testing.expect(std.mem.endsWith(u8, std.mem.trimEnd(u8, out.stdout, "\n"), "marker.txt"));
}

test "Spec.uid: an unprivileged parent is refused with a typed error" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    if (std.os.linux.geteuid() == 0) return error.SkipZigTest; // root may switch freely
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const other = std.os.linux.geteuid() +% 1;
    try testing.expectError(error.PermissionDenied, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .uid = other,
    }, ""));
    try testing.expectError(error.PermissionDenied, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .gid = std.os.linux.getegid() +% 1,
    }, ""));
}

test "Spec.stdin defaults to /dev/null, not to a closed fd 0" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var o = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "readlink /proc/$$/fd/0; cat; echo $?" },
    }, "");
    defer o.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n0\n", o.stdout);

    // An explicit `.close` is still honoured: fd 0 does not exist.
    var c = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "test -e /proc/$$/fd/0" },
        .stdin = .close,
    }, "");
    defer c.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 1), c.term.exited);
}

test "Output.core_dumped and Output.rusage" {
    // POSIX wait statuses only (`std.posix.W` is void on Windows).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // The decoder, from raw wait statuses.
    try testing.expect(statusCoreDumped(0x8b)); // SIGSEGV + core
    try testing.expect(!statusCoreDumped(0x0b)); // SIGSEGV, no core
    try testing.expect(!statusCoreDumped(7 << 8));
    try testing.expect(!statusCoreDumped(0x7f)); // stopped, not signalled

    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // RLIMIT_CORE 0 inside the child keeps the dump (and a slow
    // systemd-coredump round trip) away; the flag itself is host policy --
    // a piped core_pattern sets WCOREDUMP even then -- so it is checked
    // against an independent reap in oracle_test.zig, not asserted here.
    var seg = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "ulimit -c 0; kill -SEGV $$" },
    }, "");
    defer seg.deinit(testing.allocator);
    try testing.expectEqual(std.posix.SIG.SEGV, seg.term.signal);

    var ok = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "head -c 3000000 /dev/zero | tr '\\0' x >/dev/null" } }, "");
    defer ok.deinit(testing.allocator);
    try testing.expect(!ok.core_dumped);
    const ru = ok.rusage orelse return error.TestUnexpectedResult;
    try testing.expect(ru.maxrss > 0);
}

test {
    // External evidence: replay of frozen Python `subprocess` results.
    _ = @import("oracle_test.zig");
    _ = @import("sweep_test.zig");
    _ = @import("vfork_spawn.zig");
}

// ── setsid, umask, parent death signal ──────────────────────────────────────

// Expected values from setsid(2), umask(2), prctl(2) and proc(5), not from
// this module.
test "Spec.setsid: the child leads a new session and group; group methods reach it" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const io = testing.io;
    // proc(5) stat fields after comm: state ppid pgrp session.
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "set -- $(cat /proc/$$/stat); echo $1 $5 $6" },
        .setsid = true,
    }, "");
    defer out.deinit(testing.allocator);
    var it = std.mem.tokenizeAny(u8, out.stdout, " \n");
    const pid = it.next().?;
    try testing.expectEqualStrings(pid, it.next().?);
    try testing.expectEqualStrings(pid, it.next().?);

    // With `new_process_group` too: no EPERM from a second `setpgid`.
    var both = try run(testing.allocator, io, .{ .argv = &.{"true"}, .setsid = true, .new_process_group = true }, "");
    defer both.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), both.term.exited);

    // The deadline kill takes the grandchild that holds the pipe, so the call
    // returns without stopping its readers.
    var timed = try runTimeout(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "sleep 30 & sleep 30" }, .setsid = true }, "", 100 * std.time.ns_per_ms);
    defer timed.deinit(testing.allocator);
    try testing.expect(timed.timed_out);
    try testing.expect(!timed.stdout_deadline_stopped);

    var h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sleep", "30" }, .setsid = true }, discardCallbacks());
    try testing.expect(h.grouped());
    h.killGroup();
    try testing.expectEqual(std.posix.SIG.KILL, h.wait().signal);
}

fn discardCallbacks() Callbacks {
    const S = struct {
        fn chunk(_: ?*anyopaque, _: []const u8) void {}
    };
    return .{ .on_stdout = S.chunk };
}

test "Spec.umask: the child gets it, the parent keeps its own" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const before = linux.syscall1(.umask, 0o022);
    defer _ = linux.syscall1(.umask, before);
    var out = try run(testing.allocator, testing.io, .{ .argv = &.{ "sh", "-c", "umask" }, .umask = 0o1057 }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqualStrings("0057\n", out.stdout);
    try testing.expectEqual(@as(usize, 0o022), linux.syscall1(.umask, 0o022));
}

test "Spec.parent_death_signal: fires when the spawning thread exits" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const io = testing.io;
    const Spawner = struct {
        child: anyerror!std.process.Child = undefined,
        fn f(s: *@This(), sio: std.Io) void {
            s.child = spawnChild(testing.allocator, sio, .{
                .argv = &.{ "sleep", "20" },
                .stdout = .ignore,
                .stderr = .ignore,
                .parent_death_signal = @backingInt(std.posix.SIG.TERM),
            });
        }
    };
    var s: Spawner = .{};
    const t = try std.Thread.spawn(.{}, Spawner.f, .{ &s, io });
    t.join();
    var child = try s.child;
    try testing.expectEqual(std.posix.SIG.TERM, waitTolerant(io, &child).signal);
}

test "Spec.parent_death_signal: a signal number that does not exist is refused" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    for ([_]u8{ 0, 65, 255 }) |sig| {
        try testing.expectError(error.Unexpected, run(testing.allocator, testing.io, .{ .argv = &.{"true"}, .parent_death_signal = sig }, ""));
    }
    var last = try run(testing.allocator, testing.io, .{ .argv = &.{"true"}, .parent_death_signal = 64 }, "");
    defer last.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), last.term.exited);
}

test "Spec: what std's spawner cannot do is an error there, never ignored" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    force_std_spawn = true;
    defer force_std_spawn = false;
    const io = testing.io;
    const argv: []const []const u8 = &.{"true"};
    for ([_]Spec{
        .{ .argv = argv, .setsid = true },
        .{ .argv = argv, .umask = 0o077 },
        .{ .argv = argv, .parent_death_signal = 9 },
        .{ .argv = argv, .no_new_privs = true },
        .{ .argv = argv, .landlock_ruleset_fd = 0 },
        .{ .argv = argv, .landlock_restrict_flags = 1 },
    }) |spec| {
        try testing.expectError(error.OperationUnsupported, run(testing.allocator, io, spec, ""));
    }
    var plain = try run(testing.allocator, io, .{ .argv = argv }, "");
    defer plain.deinit(testing.allocator);
    try testing.expectEqual(@as(u8, 0), plain.term.exited);
}

// ── no_new_privs and Landlock ───────────────────────────────────────────────

// The ruleset is built with raw system calls (linux/landlock.h): execute is
// bit 0, read_file bit 2, read_dir bit 3, a path rule is type 1.
const ll_exec_read: u64 = 1 << 0 | 1 << 2 | 1 << 3;

const LlPathBeneath = extern struct {
    allowed_access: u64 align(1),
    parent_fd: i32 align(1),
};

/// A ruleset handling execute and reading, granting both beneath `allow`;
/// null when the kernel has no Landlock.
fn llRuleset(allow: []const [*:0]const u8) !?std.posix.fd_t {
    const linux = std.os.linux;
    const handled: u64 = ll_exec_read;
    const rc = linux.syscall3(.landlock_create_ruleset, @intFromPtr(&handled), @sizeOf(u64), 0);
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .NOSYS, .OPNOTSUPP => return null,
        else => return error.RulesetFailed,
    }
    const fd: std.posix.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    for (allow) |path| {
        const dir = linux.open(path, .{ .PATH = true, .CLOEXEC = true }, 0);
        // A system without one of the usual trees (/lib64) simply lacks it.
        if (linux.errno(dir) == .NOENT) continue;
        if (linux.errno(dir) != .SUCCESS) return error.RulesetFailed;
        defer _ = linux.close(@intCast(dir));
        const rule: LlPathBeneath = .{ .allowed_access = ll_exec_read, .parent_fd = @intCast(dir) };
        var added = linux.syscall4(.landlock_add_rule, rc, 1, @intFromPtr(&rule), 0);
        // A rule on a file may not carry the directory right (EINVAL).
        if (linux.errno(added) == .INVAL) {
            const file_rule: LlPathBeneath = .{ .allowed_access = 1 << 0 | 1 << 2, .parent_fd = @intCast(dir) };
            added = linux.syscall4(.landlock_add_rule, rc, 1, @intFromPtr(&file_rule), 0);
        }
        if (linux.errno(added) != .SUCCESS) return error.RulesetFailed;
    }
    return fd;
}

const ll_system = [_][*:0]const u8{ "/usr", "/bin", "/lib", "/lib64", "/etc/ld.so.cache" };

fn procStatusNoNewPrivs(spec: Spec) !u8 {
    var out = try run(testing.allocator, testing.io, spec, "");
    defer out.deinit(testing.allocator);
    const at = std.mem.find(u8, out.stdout, "NoNewPrivs:") orelse return error.TestUnexpectedResult;
    return std.mem.trim(u8, out.stdout[at + "NoNewPrivs:".len ..], " \t\n")[0];
}

test "Spec.no_new_privs: the child has it, the parent does not get it" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const before = linux.prctl(@backingInt(linux.PR.GET_NO_NEW_PRIVS), 0, 0, 0, 0);
    const argv: []const []const u8 = &.{ "grep", "NoNewPrivs", "/proc/self/status" };
    try testing.expectEqual(@as(u8, '1'), try procStatusNoNewPrivs(.{ .argv = argv, .no_new_privs = true }));
    if (before == 0) try testing.expectEqual(@as(u8, '0'), try procStatusNoNewPrivs(.{ .argv = argv }));
    try testing.expectEqual(before, linux.prctl(@backingInt(linux.PR.GET_NO_NEW_PRIVS), 0, 0, 0, 0));
}

test "Spec.landlock_ruleset_fd: the child reads the granted directory and no other; the parent is not confined" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "yes");
    try tmp.dir.createDirPath(io, "no");
    try tmp.dir.writeFile(io, .{ .sub_path = "yes/f", .data = "granted\n" });
    try tmp.dir.writeFile(io, .{ .sub_path = "no/f", .data = "secret\n" });
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const base = pb[0..try tmp.dir.realPath(io, &pb)];
    var yes_buf: [std.Io.Dir.max_path_bytes + 8]u8 = undefined;
    const yes = try std.mem.printSentinel(&yes_buf, "{s}/yes", .{base}, 0);
    const rs = try llRuleset(&(ll_system ++ .{yes.ptr})) orelse return error.SkipZigTest;
    defer _ = linux.close(rs);
    const argv: []const []const u8 = &.{ "sh", "-c", "cat yes/f; cat no/f" };

    var out = try run(testing.allocator, io, .{ .argv = argv, .cwd = base, .no_new_privs = true, .landlock_ruleset_fd = rs }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqualStrings("granted\n", out.stdout);
    try testing.expect(out.term.exited != 0);
    try testing.expect(std.mem.find(u8, out.stderr, "Permission denied") != null);

    var free = try run(testing.allocator, io, .{ .argv = argv, .cwd = base }, "");
    defer free.deinit(testing.allocator);
    try testing.expectEqualStrings("granted\nsecret\n", free.stdout);
    var f = try tmp.dir.openFile(io, "no/f", .{});
    f.close(io);

    // The kernel refuses the restriction without no_new_privs or CAP_SYS_ADMIN.
    if (linux.geteuid() != 0 and linux.prctl(@backingInt(linux.PR.GET_NO_NEW_PRIVS), 0, 0, 0, 0) == 0) {
        try testing.expectError(error.PermissionDenied, run(testing.allocator, io, .{ .argv = &.{"true"}, .landlock_ruleset_fd = rs }, ""));
    }
}

test "Spec.landlock_ruleset_fd: a program the ruleset does not let execute is AccessDenied from the spawn" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const rs = try llRuleset(&.{}) orelse return error.SkipZigTest;
    defer _ = std.os.linux.close(rs);
    for ([_][]const u8{ "true", "/bin/true" }) |prog| {
        try testing.expectError(error.AccessDenied, run(testing.allocator, testing.io, .{ .argv = &.{prog}, .no_new_privs = true, .landlock_ruleset_fd = rs }, ""));
    }
}

/// Whether the child has descriptor `fd` open (`test` only stats it).
fn childHasFd(spec: Spec, fd: std.posix.fd_t) !bool {
    var buf: [64]u8 = undefined;
    const script = try std.mem.print(&buf, "test -e /proc/self/fd/{d}", .{fd});
    var s = spec;
    s.argv = &.{ "sh", "-c", script };
    var out = try run(testing.allocator, testing.io, s, "");
    defer out.deinit(testing.allocator);
    return out.term.exited == 0;
}

test "Spec.landlock_ruleset_fd: the descriptor reaches the program only when pass_fds lists it" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const rs = try llRuleset(&ll_system) orelse return error.SkipZigTest;
    defer _ = linux.close(rs);
    // A copy without FD_CLOEXEC, as a caller might hand in.
    const rc = linux.fcntl(rs, linux.F.DUPFD, 100);
    try testing.expectEqual(std.posix.E.SUCCESS, linux.errno(rc));
    const open_fd: std.posix.fd_t = @intCast(rc);
    defer _ = linux.close(open_fd);
    const base: Spec = .{ .argv = &.{}, .no_new_privs = true, .landlock_ruleset_fd = open_fd };

    try testing.expect(try childHasFd(.{ .argv = &.{} }, open_fd)); // the control
    try testing.expect(!try childHasFd(base, open_fd));
    var listed = base;
    listed.pass_fds = &.{.{ .handle = open_fd, .flags = .{ .nonblocking = false } }};
    try testing.expect(try childHasFd(listed, open_fd));
    // The parent's descriptor is as it was.
    try testing.expectEqual(@as(usize, 0), linux.fcntl(open_fd, linux.F.GETFD, 0));
}

test "Spec.landlock_ruleset_fd: a ruleset sitting on a stdio number still applies" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const rs = try llRuleset(&.{}) orelse return error.SkipZigTest;
    defer _ = linux.close(rs);
    const saved = linux.fcntl(0, linux.F.DUPFD_CLOEXEC, 3);
    if (linux.errno(saved) != .SUCCESS) return error.SkipZigTest;
    defer {
        _ = linux.dup2(@intCast(saved), 0);
        _ = linux.close(@intCast(saved));
    }
    try testing.expectEqual(std.posix.E.SUCCESS, linux.errno(linux.dup2(rs, 0)));
    // stdin `.ignore` puts /dev/null on fd 0 before the restriction: the
    // ruleset in use must be another descriptor. It grants nothing.
    try testing.expectError(error.AccessDenied, run(testing.allocator, testing.io, .{ .argv = &.{"true"}, .no_new_privs = true, .landlock_ruleset_fd = 0 }, ""));
    // And inherited as stdin it is not handed on.
    const all = try llRuleset(&ll_system) orelse return error.SkipZigTest;
    defer _ = linux.close(all);
    try testing.expectEqual(std.posix.E.SUCCESS, linux.errno(linux.dup2(all, 0)));
    try testing.expect(!try childHasFd(.{ .argv = &.{}, .stdin = .inherit, .no_new_privs = true, .landlock_ruleset_fd = 0 }, 0));
}

test "Spec.landlock_ruleset_fd: what is not a ruleset, and flags, are errors of the spawn" {
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const rs = try llRuleset(&ll_system) orelse return error.SkipZigTest;
    defer _ = linux.close(rs);
    const null_fd = linux.open("/dev/null", .{ .CLOEXEC = true }, 0);
    try testing.expectEqual(std.posix.E.SUCCESS, linux.errno(null_fd));
    defer _ = linux.close(@intCast(null_fd));
    const argv: []const []const u8 = &.{"true"};
    for ([_]Spec{
        .{ .argv = argv, .no_new_privs = true, .landlock_ruleset_fd = @intCast(null_fd) },
        .{ .argv = argv, .no_new_privs = true, .landlock_ruleset_fd = -1 },
        .{ .argv = argv, .no_new_privs = true, .landlock_ruleset_fd = 9999 },
        .{ .argv = argv, .no_new_privs = true, .landlock_ruleset_fd = rs, .landlock_restrict_flags = 1 << 31 },
        .{ .argv = argv, .landlock_restrict_flags = 1 },
    }) |spec| {
        try testing.expectError(error.Unexpected, run(testing.allocator, testing.io, spec, ""));
    }
}

// ── pidfd signalling ────────────────────────────────────────────────────────

test "pidfd: a child of the Linux spawner is signalled through its pidfd, and the entry goes with the reap" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();

    const before = pidfds.count();
    var child = try spawnChild(testing.allocator, io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const pid = child.id.?;
    // The kernel may predate CLONE_PIDFD (5.2); then there is nothing to test.
    if (pidfds.count() == before) {
        _ = waitTolerant(io, &child);
        return error.SkipZigTest;
    }
    try testing.expect(pidfds.alive(pid));
    deliver(&child, .kill, 0);
    const term = waitTolerant(io, &child);
    try testing.expectEqual(std.posix.SIG.KILL, term.signal);
    try testing.expectEqual(before, pidfds.count());
    try testing.expect(!pidfds.alive(pid));
}

test "pidfd: after an out-of-band reap the pidfd answers ESRCH, so nothing is signalled and the group gate closes" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();

    const before = pidfds.count();
    var child = try spawnChild(testing.allocator, io, .{
        .argv = &.{ "sleep", "30" },
        .stdin = .ignore,
        .stdout = .ignore,
        .stderr = .ignore,
        .new_process_group = true,
    });
    const pid = child.id.?;
    if (pidfds.count() == before) {
        _ = waitTolerant(io, &child);
        return error.SkipZigTest;
    }
    try testing.expect(pidfds.signal(pid, .KILL));
    var status: if (builtin.link_libc) c_int else i32 = undefined;
    while (true) {
        const rc = std.posix.system.wait4(pid, &status, 0, null);
        if (std.posix.errno(rc) == .INTR) continue;
        break;
    }
    // Reaped by "somebody else": the pidfd no longer finds a process, but the
    // table still maps the pid, so `deliver` stays on the pidfd path (ESRCH)
    // and never falls back to a bare `kill(pid)`.
    try testing.expect(child.id != null);
    try testing.expect(!pidfds.alive(pid));
    try testing.expect(pidfds.signal(pid, .KILL));
    deliverGroup(&child, .kill, 0, true);
    _ = waitTolerant(io, &child);
    try testing.expectEqual(before, pidfds.count());
}

test "pidfd: no descriptor outlives a run, a timeout or a cancel" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const before = pidfds.count();
    for (0..20) |_| {
        var a = try run(testing.allocator, io, .{ .argv = &.{"true"} }, "");
        a.deinit(testing.allocator);
        var b = try runTimeout(testing.allocator, io, .{ .argv = &.{ "sleep", "30" } }, "", 50 * std.time.ns_per_ms);
        try testing.expect(b.timed_out);
        b.deinit(testing.allocator);
    }
    try testing.expectEqual(before, pidfds.count());
}

test "pidfd: the table is bounded and a full table falls back instead of failing" {
    var t: PidfdTable = .{};
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const linux = std.os.linux;
    var fds: [PidfdTable.cap + 1]std.posix.fd_t = undefined;
    for (&fds) |*fd| {
        const rc = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
        fd.* = @intCast(rc);
    }
    for (fds[0..PidfdTable.cap], 0..) |fd, i| t.add(@intCast(i + 1), fd);
    try testing.expectEqual(PidfdTable.cap, t.count());
    // One too many: closed at once, not stored.
    t.add(9999, fds[PidfdTable.cap]);
    try testing.expectEqual(PidfdTable.cap, t.count());
    try testing.expect(!t.alive(9999));
    // A pid seen twice (recycled after an unseen reap) replaces the old entry.
    const extra = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    t.add(1, @intCast(extra));
    try testing.expectEqual(PidfdTable.cap, t.count());
    for (1..PidfdTable.cap + 1) |i| t.remove(@intCast(i));
    try testing.expectEqual(@as(usize, 0), t.count());
}

// ── retained handles ────────────────────────────────────────────────────────

test "Handle.retain: a watchdog may kill the child while wait blocks, and signal after it returned" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sleep", "30" },
        .stdin = .ignore,
    }, .{});
    const dog = h.retain();
    const Watch = struct {
        h: Handle,
        late_done: std.atomic.Value(bool) = .init(false),
        fn run(w: *@This(), wait_returned: *const std.atomic.Value(bool)) void {
            sleepNs(100 * std.time.ns_per_ms);
            w.h.kill(); // while the owner is blocked in `wait`
            while (!wait_returned.load(.acquire)) sleepNs(std.time.ns_per_ms);
            // After the owner's `wait` returned: no-ops, on live memory.
            w.h.kill();
            w.h.cancel();
            w.h.signal(9);
            w.h.killGroup();
            w.h.cancelGroup();
            w.h.signalGroup(9);
            _ = w.h.terminate(1 * std.time.ns_per_ms);
            _ = w.h.terminateGroup(1 * std.time.ns_per_ms);
            w.late_done.store(true, .release);
            w.h.release();
        }
    };
    var returned: std.atomic.Value(bool) = .init(false);
    var w = Watch{ .h = dog };
    const t = try std.Thread.spawn(.{}, Watch.run, .{ &w, &returned });
    const term = h.wait();
    returned.store(true, .release);
    t.join();
    try testing.expect(term == .signal);
    try testing.expect(w.late_done.load(.acquire));
}

test "Handle.retain: terminate from a retained handle races wait without touching a recycled pid" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "trap 'exit 0' TERM; while :; do sleep 0.05; done" },
        .stdin = .ignore,
    }, .{});
    const dog = h.retain();
    const T = struct {
        fn run(x: Handle, out: *bool) void {
            sleepNs(100 * std.time.ns_per_ms);
            out.* = x.terminate(2 * std.time.ns_per_s);
            x.release();
        }
    };
    var exited_in_grace = false;
    const t = try std.Thread.spawn(.{}, T.run, .{ dog, &exited_in_grace });
    const term = h.wait();
    t.join();
    try testing.expect(term == .exited);
    try testing.expect(exited_in_grace);
}

// ── PATH policy ─────────────────────────────────────────────────────────────

fn envWithPath(gpa: std.mem.Allocator, path: []const u8) !std.process.Environ.Map {
    var m = std.process.Environ.Map.init(gpa);
    errdefer m.deinit();
    try m.put("PATH", path);
    return m;
}

test "PathPolicy: parent searches the parent's PATH, child_env the child's, none the cwd" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // The child's PATH is empty of programs; the parent's is not.
    var nowhere = try envWithPath(testing.allocator, "/nonexistent-dir");
    defer nowhere.deinit();
    var ok = try run(testing.allocator, io, .{ .argv = &.{"true"}, .env = &nowhere, .env_mode = .clear }, "");
    ok.deinit(testing.allocator);
    try testing.expectError(error.FileNotFound, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .env = &nowhere,
        .env_mode = .clear,
        .path_policy = .child_env,
    }, ""));

    // …and the other way round: only the child's PATH names the directory.
    var bins = try envWithPath(testing.allocator, "/nonexistent-dir:/usr/bin:/bin");
    defer bins.deinit();
    var found = try run(testing.allocator, io, .{
        .argv = &.{"true"},
        .env = &bins,
        .env_mode = .clear,
        .path_policy = .child_env,
    }, "");
    try testing.expect(found.term == .exited and found.term.exited == 0);
    found.deinit(testing.allocator);
    // Under .merge the overlaid PATH is the child's.
    try testing.expectError(error.FileNotFound, run(testing.allocator, io, .{
        .argv = &.{"true"},
        .env = &nowhere,
        .env_mode = .merge,
        .path_policy = .child_env,
    }, ""));
    // Under .inherit the child's PATH is the parent's.
    var inh = try run(testing.allocator, io, .{ .argv = &.{"true"}, .path_policy = .child_env }, "");
    inh.deinit(testing.allocator);

    // none: a bare name is relative to the child's cwd.
    var in_bin = try run(testing.allocator, io, .{ .argv = &.{"true"}, .cwd = "/usr/bin", .path_policy = .none }, "");
    in_bin.deinit(testing.allocator);
    try testing.expectError(error.FileNotFound, run(testing.allocator, io, .{ .argv = &.{"true"}, .cwd = "/", .path_policy = .none }, ""));
    // A name with a '/' is never searched, under any policy.
    var abs = try run(testing.allocator, io, .{ .argv = &.{"/usr/bin/true"}, .env = &nowhere, .env_mode = .clear, .path_policy = .none }, "");
    abs.deinit(testing.allocator);
}

test "PathPolicy: the same under rlimit's shell wrapper" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var nowhere = try envWithPath(testing.allocator, "/nonexistent-dir");
    defer nowhere.deinit();
    const lim: RlimitSpec = .{ .open_files = 64 };
    // child_env: nothing on the child's PATH, so the wrapper's `exec` fails (127).
    var r1 = try run(testing.allocator, io, .{
        .argv = &.{"true"},
        .env = &nowhere,
        .env_mode = .clear,
        .path_policy = .child_env,
        .rlimit = lim,
    }, "");
    try testing.expect(!(r1.term == .exited and r1.term.exited == 0));
    r1.deinit(testing.allocator);
    var bins = try envWithPath(testing.allocator, "/usr/bin:/bin");
    defer bins.deinit();
    var r2 = try run(testing.allocator, io, .{
        .argv = &.{"true"},
        .env = &bins,
        .env_mode = .clear,
        .path_policy = .child_env,
        .rlimit = lim,
    }, "");
    try testing.expect(r2.term == .exited and r2.term.exited == 0);
    r2.deinit(testing.allocator);
    var r3 = try run(testing.allocator, io, .{ .argv = &.{"true"}, .cwd = "/usr/bin", .path_policy = .none, .rlimit = lim }, "");
    try testing.expect(r3.term == .exited and r3.term.exited == 0);
    r3.deinit(testing.allocator);
}

// ── delta mutation run 2026-11-25 (pidfd table, PathPolicy, writeStdinTimeout) ─

fn mutDevNull() !std.posix.fd_t {
    const linux = std.os.linux;
    const rc = linux.openat(linux.AT.FDCWD, "/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    return @intCast(rc);
}

fn mutFdClosed(fd: std.posix.fd_t) bool {
    const linux = std.os.linux;
    return linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)) == .BADF;
}

test "mutation 2026-11-25: PidfdTable replaces a recycled pid's entry and closes the old fd, closes an extra fd, forgets a removed pid" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var t: PidfdTable = .{};
    const a = try mutDevNull();
    const b = try mutDevNull();
    t.add(5, a);
    try testing.expectEqual(@as(usize, 1), t.count());
    t.add(5, b); // pid 5 again: the old descriptor is replaced
    try testing.expectEqual(@as(usize, 1), t.count());
    try testing.expect(mutFdClosed(a));
    try testing.expect(!mutFdClosed(b));
    try testing.expectEqual(b, t.fds[0]);
    // An unknown pid has no pidfd to signal and none that is alive.
    try testing.expect(!t.signal(99, .TERM));
    try testing.expect(!t.alive(99));
    // A removed pid leaves its slot's pid behind but no descriptor: nothing to signal.
    t.remove(5);
    try testing.expectEqual(@as(usize, 0), t.count());
    try testing.expect(mutFdClosed(b));
    try testing.expect(!t.signal(5, .TERM));
    try testing.expect(!t.alive(5));
    // A full table closes the descriptor it cannot keep.
    var fds: [PidfdTable.cap]std.posix.fd_t = undefined;
    for (&fds, 0..) |*fd, i| {
        fd.* = try mutDevNull();
        t.add(@intCast(i + 1), fd.*);
    }
    const extra = try mutDevNull();
    t.add(9999, extra);
    try testing.expect(mutFdClosed(extra));
    try testing.expectEqual(PidfdTable.cap, t.count());
    for (1..PidfdTable.cap + 1) |i| t.remove(@intCast(i));
    try testing.expectEqual(@as(usize, 0), t.count());
}

test "mutation 2026-11-25: a group signal reaches a child that has no pidfd entry, and none after the leader was reaped out of band" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();
    const posix = std.posix;

    // (a) A child the table does not know (full table, old kernel, std's
    // spawner) is still signalled as a group through the `waitid` gate.
    {
        var child = try spawnChild(testing.allocator, io, .{
            .argv = &.{ "sleep", "30" },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .new_process_group = true,
        });
        pidfds.remove(child.id.?);
        deliverGroup(&child, .kill, 0, true);
        const gone = waitExitWithin(&child, 5 * std.time.ns_per_s, null);
        if (!gone) deliver(&child, .kill, 0);
        _ = waitTolerant(io, &child);
        try testing.expect(gone);
    }

    // (b) The leader is reaped by somebody else while a descendant keeps the
    // group alive: `deliverGroup` must not signal the (now free) group id.
    {
        var child = try spawnChild(testing.allocator, io, .{
            .argv = &.{ "sh", "-c", "sleep 30 & exec sleep 31" },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .new_process_group = true,
        });
        const pid = child.id.?;
        sleepNs(300 * std.time.ns_per_ms); // the shell has forked the descendant and exec'd
        _ = pidfds.signal(pid, .KILL);
        var status: if (builtin.link_libc) c_int else i32 = undefined;
        while (true) {
            const rc = posix.system.wait4(pid, &status, 0, null);
            if (posix.errno(rc) == .INTR) continue;
            break;
        }
        deliverGroup(&child, .kill, 0, true);
        sleepNs(200 * std.time.ns_per_ms);
        const group_alive = posix.errno(posix.system.kill(-pid, @fromBackingInt(0))) == .SUCCESS;
        _ = posix.system.kill(-pid, .KILL); // clean up the descendant either way
        sleepNs(100 * std.time.ns_per_ms);
        _ = waitTolerant(io, &child);
        try testing.expect(group_alive);
    }
}

test "mutation 2026-11-25: on a kernel with pidfd support the Linux spawner records its child's pidfd" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    const linux = std.os.linux;
    const me = linux.pidfd_open(linux.getpid(), 0);
    if (linux.errno(me) != .SUCCESS) return error.SkipZigTest; // no pidfd_open: nothing to require
    _ = linux.close(@intCast(me));
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();
    const before = pidfds.count();
    var child = try spawnChild(testing.allocator, io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const entries = pidfds.count();
    const alive = pidfds.alive(child.id.?);
    deliver(&child, .kill, 0);
    _ = waitTolerant(io, &child);
    try testing.expectEqual(before + 1, entries);
    try testing.expect(alive);
    try testing.expectEqual(before, pidfds.count());
}

fn mutDecoyDir(io: std.Io, tmp: *std.testing.TmpDir, buf: []u8) ![]u8 {
    const f = try tmp.dir.createFile(io, "mutdecoy", .{});
    defer f.close(io);
    var wbuf: [64]u8 = undefined;
    var fw = f.writer(io, &wbuf);
    try fw.interface.writeAll("#!/bin/sh\necho DECOY\n");
    try fw.interface.flush();
    try testing.expectEqual(@as(usize, 0), std.os.linux.fchmod(f.handle, 0o755));
    const n = try tmp.dir.realPath(io, buf);
    return buf[0..n];
}

test "mutation 2026-11-25: PathPolicy.none runs a program found only in the child's cwd (also under rlimit); child_env without a PATH falls back to the default PATH" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const dir = try mutDecoyDir(io, &tmp, &path_buf);

    const lim: RlimitSpec = .{ .cpu_seconds = 10 };
    for ([_]?RlimitSpec{ null, lim }) |rl| {
        var out = try run(testing.allocator, io, .{ .argv = &.{"mutdecoy"}, .cwd = dir, .path_policy = .none, .rlimit = rl }, "");
        defer out.deinit(testing.allocator);
        try testing.expectEqualStrings("DECOY\n", out.stdout);
    }

    // The child's environment has no PATH at all: the default one applies.
    var empty = std.process.Environ.Map.init(testing.allocator);
    defer empty.deinit();
    try empty.put("MUTFOO", "1"); // a non-null environment without a PATH
    for ([_]?RlimitSpec{ null, lim }) |rl| {
        var out = try run(testing.allocator, io, .{
            .argv = &.{"true"},
            .env = &empty,
            .env_mode = .clear,
            .path_policy = .child_env,
            .rlimit = rl,
        }, "");
        defer out.deinit(testing.allocator);
        try testing.expect(out.term == .exited and out.term.exited == 0);
    }
}

const MutCollect = struct {
    buf: [256]u8 = undefined,
    len: usize = 0,
    fn onOut(cx: ?*anyopaque, chunk: []const u8) void {
        const s: *MutCollect = @ptrCast(@alignCast(cx.?));
        const n = @min(chunk.len, s.buf.len - s.len);
        @memcpy(s.buf[s.len..][0..n], chunk[0..n]);
        s.len += n;
    }
};

test "mutation 2026-11-25: writeStdinTimeout delivers every byte once, restores the blocking flag, and reports BrokenPipe" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    const linux = std.os.linux;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var got: MutCollect = .{};
    const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{"cat"}, .stdin = .pipe }, .{ .ctx = &got, .on_stdout = MutCollect.onOut });
    const fd = h.ctx.child.stdin.?.handle;
    const nonblock: usize = @as(u32, @bitCast(linux.O{ .NONBLOCK = true }));
    try testing.expectEqual(@as(usize, 0), linux.fcntl(fd, linux.F.GETFL, 0) & nonblock);
    try h.writeStdinTimeout("0123456789abcdef", 5000);
    try testing.expectEqual(@as(usize, 0), linux.fcntl(fd, linux.F.GETFL, 0) & nonblock); // restored
    try h.closeStdin();
    const t = h.wait();
    try testing.expect(t == .exited and t.exited == 0);
    try testing.expectEqualStrings("0123456789abcdef", got.buf[0..got.len]);

    // A child that exited without reading: the pipe is broken.
    var none: MutCollect = .{};
    const h2 = try spawnStreaming(testing.allocator, io, .{ .argv = &.{"true"}, .stdin = .pipe }, .{ .ctx = &none, .on_stdout = MutCollect.onOut });
    sleepNs(300 * std.time.ns_per_ms);
    try testing.expectError(error.BrokenPipe, h2.writeStdinTimeout("x", 2000));
    _ = h2.wait();
}

// ── whole-module mutation run 2026-12-15 ────────────────────────────────────

/// Signals the calling thread with SIGUSR1 (a handler installed WITHOUT
/// SA_RESTART) until stopped, so a blocking wait is interrupted again and
/// again. The handler and its undoing belong to the test that starts it.
const WholeKick = struct {
    var stop = std.atomic.Value(bool).init(false);
    var old: std.os.linux.Sigaction = undefined;

    fn begin() !std.Thread {
        const L = std.os.linux;
        const act: L.Sigaction = .{ .handler = .{ .handler = ignoreUsr1 }, .mask = L.sigemptyset(), .flags = 0 };
        _ = L.sigaction(.USR1, &act, &old);
        stop.store(false, .release);
        return std.Thread.spawn(.{}, loop, .{L.gettid()});
    }

    fn end(t: std.Thread) void {
        stop.store(true, .release);
        t.join();
        _ = std.os.linux.sigaction(.USR1, &old, null);
    }

    fn loop(tid: std.os.linux.pid_t) void {
        const L = std.os.linux;
        const ts: L.timespec = .{ .sec = 0, .nsec = 5_000_000 };
        while (!stop.load(.acquire)) {
            _ = L.tgkill(L.getpid(), tid, .USR1);
            _ = L.nanosleep(&ts, null);
        }
    }
};

const WholeSleep = struct {
    io: std.Io,
    c: *Cancel,
    secs: []const u8,
    canceled: std.atomic.Value(bool) = .init(false),
    done: std.atomic.Value(bool) = .init(false),

    fn go(j: *WholeSleep) void {
        defer j.done.store(true, .release);
        var out = runTimeout(testing.allocator, j.io, .{ .argv = &.{ "sleep", j.secs }, .cancel = j.c }, "", 30 * std.time.ns_per_s) catch return;
        defer out.deinit(testing.allocator);
        j.canceled.store(out.canceled, .release);
    }
};

test "whole mutation 2026-12-15: Cancel keeps its list intact when the runs that carry it end in any order" {
    // Three runs register on one token in the order a, b, c; b (the middle
    // one) and then a (the oldest) end by themselves, c is still running and
    // must be reached by `request`: the doc of `Cancel.head` says the list
    // holds the runs IN FLIGHT, so a run that has ended must be gone from it
    // and the ones that remain must still be linked.
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var cancel: Cancel = .{};
    var a: WholeSleep = .{ .io = io, .c = &cancel, .secs = "1" };
    var b: WholeSleep = .{ .io = io, .c = &cancel, .secs = "0.3" };
    var c: WholeSleep = .{ .io = io, .c = &cancel, .secs = "10" };
    const start = monoNowNs();
    const ta = try std.Thread.spawn(.{}, WholeSleep.go, .{&a});
    sleepNs(150 * std.time.ns_per_ms);
    const tb = try std.Thread.spawn(.{}, WholeSleep.go, .{&b});
    sleepNs(150 * std.time.ns_per_ms);
    const tc = try std.Thread.spawn(.{}, WholeSleep.go, .{&c});
    while (!(a.done.load(.acquire) and b.done.load(.acquire)) and monoNowNs() - start < 6 * std.time.ns_per_s) sleepNs(10 * std.time.ns_per_ms);
    const c_still_running = !c.done.load(.acquire);
    cancel.request(io);
    ta.join();
    tb.join();
    tc.join();

    try testing.expect(c_still_running);
    try testing.expect(!a.canceled.load(.acquire));
    try testing.expect(!b.canceled.load(.acquire));
    try testing.expect(c.canceled.load(.acquire));
    try testing.expect(monoNowNs() - start < 5 * std.time.ns_per_s);
    try testing.expect(cancel.head == null);
}

test "whole mutation 2026-12-15: waitTolerant closes the pipe ends it still owns and marks the child reaped" {
    // The doc of `waitTolerantExit`: the child is marked reaped (a later std
    // `kill`/`wait` is a no-op) and every pipe end the caller still owns is closed.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    ensureChildReaping();
    var child = try std.process.spawn(io, .{ .argv = &.{"true"}, .stdin = .pipe, .stdout = .pipe, .stderr = .pipe });
    const fds = [3]std.posix.fd_t{ child.stdin.?.handle, child.stdout.?.handle, child.stderr.?.handle };
    for (fds) |fd| try testing.expect(!mutFdClosed(fd));
    const exit = waitTolerantExit(io, &child);
    try testing.expect(exit.term == .exited and exit.term.exited == 0);
    try testing.expect(child.id == null);
    try testing.expect(child.stdin == null and child.stdout == null and child.stderr == null);
    for (fds) |fd| try testing.expect(mutFdClosed(fd));
}

test "whole mutation 2026-12-15: every spawning entry point restores an ignored SIGCHLD by itself" {
    // With SIGCHLD ignored the kernel reaps every child at once and wait4
    // answers ECHILD, i.e. `.unknown`. Each entry point calls
    // `ensureChildReaping` itself, so the exit status survives; the process
    // wide once-only guard is reset before each call to make that visible.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    const posix = std.posix;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var saved: posix.Sigaction = undefined;
    posix.sigaction(posix.SIG.CHLD, null, &saved);
    const guard_before = reaping_guard.load(.acquire);
    defer {
        posix.sigaction(posix.SIG.CHLD, &saved, null);
        reaping_guard.store(guard_before, .release);
    }
    const ign: posix.Sigaction = .{ .handler = .{ .handler = posix.SIG.IGN }, .mask = posix.sigemptyset(), .flags = 0 };

    reaping_guard.store(false, .release);
    posix.sigaction(posix.SIG.CHLD, &ign, null);
    var o1 = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "exit 3" } }, "");
    defer o1.deinit(testing.allocator);
    try testing.expect(o1.term == .exited and o1.term.exited == 3);

    reaping_guard.store(false, .release);
    posix.sigaction(posix.SIG.CHLD, &ign, null);
    var o2 = try runTimeout(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "exit 4" } }, "", 30 * std.time.ns_per_s);
    defer o2.deinit(testing.allocator);
    try testing.expect(o2.term == .exited and o2.term.exited == 4);

    reaping_guard.store(false, .release);
    posix.sigaction(posix.SIG.CHLD, &ign, null);
    const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "exit 5" } }, .{});
    const t = h.wait();
    try testing.expect(t == .exited and t.exited == 5);

    // Once the guard is set, a later call leaves a disposition alone.
    posix.sigaction(posix.SIG.CHLD, &ign, null);
    ensureChildReaping();
    var now: posix.Sigaction = undefined;
    posix.sigaction(posix.SIG.CHLD, null, &now);
    try testing.expect(now.handler.handler == posix.SIG.IGN);
}

test "whole mutation 2026-12-15: waitTolerant goes on after EINTR (wait4 on a running child)" {
    // wait4(2): a handler installed without SA_RESTART interrupts the wait
    // with EINTR; the status of the child is still to be collected.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();
    var child = try std.process.spawn(io, .{ .argv = &.{ "sh", "-c", "sleep 0.6; exit 7" }, .stdin = .close, .stdout = .ignore, .stderr = .ignore });
    const kick = try WholeKick.begin();
    const term = waitTolerant(io, &child);
    WholeKick.end(kick);
    try testing.expect(term == .exited and term.exited == 7);
}

test "whole mutation 2026-12-15: run's BrokenPipe path reaps the child and forgets its pidfd" {
    // `run` returns error.BrokenPipe for a child that exits without reading
    // its stdin; nothing of that child may be left behind in the pidfd table.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const body = try testing.allocator.alloc(u8, 2 << 20);
    defer testing.allocator.free(body);
    @memset(body, 'x');
    const before = pidfds.count();
    try testing.expectError(error.BrokenPipe, run(testing.allocator, io, .{ .argv = &.{"true"}, .stdin = .pipe }, body));
    try testing.expectEqual(before, pidfds.count());
}

/// A child of `sh -c script` that is signalled `kind` after it had time to
/// start; spawned by the Linux spawner (pidfd in the table) or by std (no
/// entry, so the by-pid fallback is what delivers). Returns how it ended.
fn wholeDeliverOne(io: std.Io, via_table: bool, group: bool, kind: SigKind, raw: u8, script: []const u8) !Term {
    ensureChildReaping();
    var child = if (via_table)
        try spawnChild(testing.allocator, io, .{ .argv = &.{ "sh", "-c", script }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore, .new_process_group = group })
    else
        try std.process.spawn(io, .{ .argv = &.{ "sh", "-c", script }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore, .pgid = if (group) 0 else null });
    sleepNs(400 * std.time.ns_per_ms); // the shell has installed its trap
    if (group) deliverGroup(&child, kind, raw, true) else deliver(&child, kind, raw);
    const gone = waitExitWithin(&child, 5 * std.time.ns_per_s, null);
    if (!gone) _ = std.posix.system.kill(child.id.?, .KILL);
    const t = waitTolerant(io, &child);
    if (!gone) return error.TestUnexpectedResult;
    return t;
}

test "whole mutation 2026-12-15: deliver and deliverGroup send the signal asked for, through the pidfd and by pid" {
    // kill(2): SIGTERM and SIGKILL end a plain sleeper with exactly that
    // signal; a `.raw` number reaches the child as that number (SIGUSR1 is
    // trapped here and turned into exit status 42; SIGUSR1 + 1 would be
    // SIGSEGV).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const usr1: u8 = @intCast(@backingInt(std.posix.SIG.USR1));
    for ([_]bool{ true, false }) |via_table| {
        for ([_]bool{ false, true }) |group| {
            const t1 = try wholeDeliverOne(io, via_table, group, .term, 0, "exec sleep 30");
            try testing.expect(t1 == .signal and t1.signal == .TERM);
            const t2 = try wholeDeliverOne(io, via_table, group, .kill, 0, "exec sleep 30");
            try testing.expect(t2 == .signal and t2.signal == .KILL);
            const t3 = try wholeDeliverOne(io, via_table, group, .raw, usr1, "trap 'exit 42' USR1; while :; do sleep 0.05; done");
            try testing.expect(t3 == .exited and t3.exited == 42);
        }
    }
}

test "whole mutation 2026-12-15: a deadline or a cancel without a grace ends a child that ignores SIGTERM with SIGKILL" {
    // runTimeout's doc: the child is SIGKILL'd at the deadline.
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    for ([_]bool{ false, true }) |group| {
        var o = try runTimeout(testing.allocator, io, .{ .argv = &.{ "sh", "-c", term_ignoring_sh }, .new_process_group = group }, "", 500 * std.time.ns_per_ms);
        defer o.deinit(testing.allocator);
        try testing.expect(o.timed_out and !o.canceled and !o.grace_expired);
        try testing.expect(o.term == .signal and o.term.signal == .KILL);

        var cancel: Cancel = .{};
        const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 500 });
        defer t.join();
        var c = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", term_ignoring_sh }, .cancel = &cancel, .new_process_group = group }, "");
        defer c.deinit(testing.allocator);
        try testing.expect(c.canceled and !c.timed_out);
        try testing.expect(c.term == .signal and c.term.signal == .KILL);
    }
}

test "whole mutation 2026-12-15: a pidfd in the table names the process, so a pid it was not made for is not signalled" {
    // `deliver` goes through the table's pidfd whenever there is one: here the
    // entry of a live child holds the pidfd of a process that is gone, which is
    // what the table looks like after a pid was recycled. Answer: ESRCH, and
    // the live process (which owns the number now) is left alone.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    const linux = std.os.linux;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();

    var gone = try std.process.spawn(io, .{ .argv = &.{"true"}, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const rc = linux.pidfd_open(gone.id.?, 0);
    if (linux.errno(rc) != .SUCCESS) {
        _ = waitTolerant(io, &gone);
        return error.SkipZigTest;
    }
    const dead_pidfd: std.posix.fd_t = @intCast(rc);
    _ = waitTolerant(io, &gone); // reaped: the pidfd now names nothing

    var live = try std.process.spawn(io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const pid = live.id.?;
    pidfds.add(pid, dead_pidfd);
    deliver(&live, .kill, 0);
    sleepNs(300 * std.time.ns_per_ms);
    const still = procReallyRunning(pid);
    pidfds.remove(pid);
    deliver(&live, .kill, 0);
    _ = waitTolerant(io, &live);
    try testing.expect(still);
}

test "whole mutation 2026-12-15: stillOurChild answers at once for a running child and leaves a zombie's status alone" {
    // waitid(2) with WNOHANG | WNOWAIT | WEXITED: no blocking on a running
    // child, and no reaping of an exited one (its status is still to be read).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();

    var running = try std.process.spawn(io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const t0 = monoNowNs();
    const ours = stillOurChild(running.id.?);
    const took = monoNowNs() - t0;
    deliver(&running, .kill, 0);
    _ = waitTolerant(io, &running);
    try testing.expect(ours);
    try testing.expect(took < 2 * std.time.ns_per_s);

    var quick = try std.process.spawn(io, .{ .argv = &.{ "sh", "-c", "exit 9" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
    const pid = quick.id.?;
    var spins: usize = 0;
    while (!childExited(pid) and spins < 500) : (spins += 1) sleepNs(10 * std.time.ns_per_ms);
    try testing.expect(stillOurChild(pid)); // a zombie is still ours
    const term = waitTolerant(io, &quick);
    try testing.expect(term == .exited and term.exited == 9);
}

fn wholeHaveSetsid() bool {
    return std.os.linux.errno(std.os.linux.access("/usr/bin/setsid", std.posix.X_OK)) == .SUCCESS;
}

test "whole mutation 2026-12-15: the group forms are no-ops without new_process_group, even for a child that made itself a group leader" {
    // The doc of `deliverGroup`: a caller must never signal a group it did not
    // ask for. The child here runs `setsid`, so `kill(-pid)` WOULD reach it.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    if (!wholeHaveSetsid()) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "exec setsid sleep 30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore }, .{});
    const pid = h.ctx.child.id.?;
    sleepNs(500 * std.time.ns_per_ms); // setsid has run and exec'd sleep
    try testing.expect(!h.grouped());
    h.cancelGroup();
    h.killGroup();
    h.signalGroup(9);
    try testing.expect(!h.terminateGroup(50 * std.time.ns_per_ms));
    sleepNs(300 * std.time.ns_per_ms);
    const alive = procReallyRunning(pid);
    h.kill();
    const t = h.wait();
    try testing.expect(alive);
    try testing.expect(t == .signal and t.signal == .KILL);
}

fn wholeNoop(cx: ?*anyopaque, chunk: []const u8) void {
    _ = cx;
    _ = chunk;
}

test "whole mutation 2026-12-15: Handle.cancel, kill and their group forms send TERM / KILL and release a reader parked on backpressure" {
    // stream_permits = 1 and a consumer that never acks: the second chunk
    // parks the stdout reader on the semaphore. Ending the child
    // must also let the reader go (otherwise `wait` never returns).
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Case = struct { group: bool, how: enum { cancel, kill }, sig: std.posix.SIG };
    const cases = [_]Case{
        .{ .group = false, .how = .cancel, .sig = .TERM },
        .{ .group = false, .how = .kill, .sig = .KILL },
        .{ .group = true, .how = .cancel, .sig = .TERM },
        .{ .group = true, .how = .kill, .sig = .KILL },
    };
    for (cases) |c| {
        const h = try spawnStreaming(testing.allocator, io, .{
            .argv = &.{ "sh", "-c", "echo a; sleep 0.2; echo b; exec sleep 30" },
            .stdin = .ignore,
            .stream_permits = 1,
            .new_process_group = c.group,
        }, .{ .on_stdout = wholeNoop });
        sleepNs(300 * std.time.ns_per_ms);
        switch (c.how) {
            .cancel => if (c.group) h.cancelGroup() else h.cancel(),
            .kill => if (c.group) h.killGroup() else h.kill(),
        }
        const t = h.wait();
        try testing.expect(t == .signal and t.signal == c.sig);
    }
}

test "whole mutation 2026-12-15: Handle.signal and signalGroup deliver the number given" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const usr1: u8 = @intCast(@backingInt(std.posix.SIG.USR1));
    for ([_]bool{ false, true }) |group| {
        const h = try spawnStreaming(testing.allocator, io, .{
            .argv = &.{ "sh", "-c", "trap 'exit 42' USR1; while :; do sleep 0.05; done" },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .new_process_group = group,
        }, .{});
        sleepNs(400 * std.time.ns_per_ms);
        if (group) h.signalGroup(usr1) else h.signal(usr1);
        const t = h.wait();
        try testing.expect(t == .exited and t.exited == 42);
    }
}

fn wholeEnvPairs(gpa: std.mem.Allocator, bytes: []const u8) !std.StringHashMap([]const u8) {
    var m = std.StringHashMap([]const u8).init(gpa);
    errdefer m.deinit();
    var it = std.mem.splitScalar(u8, bytes, 0);
    while (it.next()) |entry| {
        const eq = std.mem.findScalar(u8, entry, '=') orelse continue;
        if (eq == 0) continue;
        if (std.mem.eql(u8, entry[0..eq], "ZIG_PROGRESS")) continue; // std drops it as well
        try m.put(entry[0..eq], entry[eq + 1 ..]);
    }
    return m;
}

test "whole mutation 2026-12-15: env_mode merge hands the child every variable of the parent, values complete" {
    // /proc/self/environ(5) is the parent's environment as it was exec'd; a
    // `merge` child with nothing to overlay must see the same names and values.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var mine = try std.Io.Dir.cwd().openFile(io, "/proc/self/environ", .{});
    defer mine.close(io);
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(gpa);
    var rbuf: [4096]u8 = undefined;
    while (true) {
        const n = mine.readStreaming(io, &.{rbuf[0..]}) catch break;
        if (n == 0) break;
        try data.appendSlice(gpa, rbuf[0..n]);
    }
    var want = try wholeEnvPairs(gpa, data.items);
    defer want.deinit();

    var out = try run(gpa, io, .{ .argv = &.{ "cat", "/proc/self/environ" }, .env_mode = .merge }, "");
    defer out.deinit(gpa);
    var got = try wholeEnvPairs(gpa, out.stdout);
    defer got.deinit();

    try testing.expect(want.count() > 0);
    var it = want.iterator();
    while (it.next()) |e| {
        const v = got.get(e.key_ptr.*) orelse return error.TestUnexpectedResult;
        try testing.expectEqualStrings(e.value_ptr.*, v);
    }
}

/// Which of the descriptors 3..40 the child still has (a text of numbers).
fn wholeChildFds(io: std.Io, spec_in: Spec, buf: []u8) ![]const u8 {
    var spec = spec_in;
    spec.argv = &.{ "sh", "-c", "i=3; while [ $i -le 40 ]; do [ -e /proc/$$/fd/$i ] && printf '%s ' $i; i=$((i+1)); done; echo" };
    var out = try run(testing.allocator, io, spec, "");
    defer out.deinit(testing.allocator);
    const n = @min(out.stdout.len, buf.len);
    @memcpy(buf[0..n], out.stdout[0..n]);
    return buf[0..n];
}

fn wholeOpenFds() usize {
    var n: usize = 0;
    var fd: std.posix.fd_t = 3;
    while (fd < 512) : (fd += 1) {
        if (!mutFdClosed(fd)) n += 1;
    }
    return n;
}

test "whole mutation 2026-12-15: no descriptor of the spawner reaches the child, none stays open in the parent" {
    // `.ignore` opens /dev/null and `.pipe` makes pipes: all CLOEXEC, so a
    // child sees exactly the descriptors an `.inherit` child sees; and the
    // parent closes what it opened for a child (a run leaves the count alone).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!vfork_spawn.supported) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var b0: [256]u8 = undefined;
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    var b3: [256]u8 = undefined;
    const base = try wholeChildFds(io, .{ .argv = &.{}, .stdin = .inherit, .stderr = .inherit }, &b0);
    const ign = try wholeChildFds(io, .{ .argv = &.{}, .stdin = .ignore, .stderr = .ignore }, &b1);
    const pipes = try wholeChildFds(io, .{ .argv = &.{}, .stdin = .pipe, .stderr = .pipe }, &b2);
    const merged = try wholeChildFds(io, .{ .argv = &.{}, .stdin = .ignore, .stderr = .stdout }, &b3);
    try testing.expectEqualStrings(base, ign);
    try testing.expectEqualStrings(base, pipes);
    try testing.expectEqualStrings(base, merged);

    const before = wholeOpenFds();
    for (0..12) |_| {
        var o = try run(testing.allocator, io, .{ .argv = &.{"true"}, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore }, "");
        o.deinit(testing.allocator);
        var o2 = try run(testing.allocator, io, .{ .argv = &.{"true"}, .stdin = .ignore, .stderr = .ignore }, "");
        o2.deinit(testing.allocator);
    }
    try testing.expectEqual(before, wholeOpenFds());
}

test "whole mutation 2026-12-15: .ignore on one stream alone connects exactly that stream to /dev/null" {
    // /dev/null as the target of the child's own descriptor, read through /proc.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var a = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "readlink /proc/$$/fd/0" }, .stdin = .ignore }, "");
    defer a.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n", a.stdout);
    var b = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "t=$(readlink /proc/$$/fd/1); echo \"$t\" >&2" }, .stdout = .ignore }, "");
    defer b.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n", b.stderr);
    var c = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "readlink /proc/$$/fd/2" }, .stderr = .ignore }, "");
    defer c.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n", c.stdout);
}

test "whole mutation 2026-12-15: a file that is executable but no program is InvalidExe (execve ENOEXEC), a directory is not a program" {
    // execve(2): ENOEXEC "An executable is not in a recognized format".
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const f = try tmp.dir.createFile(io, "garbage", .{});
        defer f.close(io);
        var wbuf: [64]u8 = undefined;
        var fw = f.writer(io, &wbuf);
        try fw.interface.writeAll("\x01\x02\x03 not a program\n");
        try fw.interface.flush();
        try testing.expectEqual(@as(usize, 0), std.os.linux.fchmod(f.handle, 0o755));
    }
    var path_buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &path_buf);
    var full_buf: [std.Io.Dir.max_path_bytes + 16]u8 = undefined;
    const full = try std.mem.print(&full_buf, "{s}/garbage", .{path_buf[0..n]});
    try testing.expectError(error.InvalidExe, run(testing.allocator, io, .{ .argv = &.{full} }, ""));
    // A directory: execve(2) EACCES (not IsDir, which is for scripts whose interpreter is one).
    try testing.expectError(error.AccessDenied, run(testing.allocator, io, .{ .argv = &.{path_buf[0..n]} }, ""));
}

const WholeCount = struct {
    n: std.atomic.Value(u32) = .init(0),
    fn onErr(cx: ?*anyopaque, chunk: []const u8) void {
        _ = chunk;
        const self: *WholeCount = @ptrCast(@alignCast(cx.?));
        sleepNs(300 * std.time.ns_per_ms);
        _ = self.n.fetchAdd(1, .monotonic);
    }
};

test "whole mutation 2026-12-15: wait joins the stderr reader, so every stderr callback has run when it returns" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cnt: WholeCount = .{};
    const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "echo e >&2" }, .stdin = .ignore, .stdout = .ignore }, .{ .ctx = &cnt, .on_stderr = WholeCount.onErr });
    const t = h.wait();
    try testing.expect(t == .exited and t.exited == 0);
    try testing.expectEqual(@as(u32, 1), cnt.n.load(.monotonic));
}

test "whole mutation 2026-12-15: terminate / terminateGroup report whether the grace sufficed and free a parked reader" {
    // terminate: SIGTERM, then SIGKILL after the grace; `true` iff it exited in time.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Honours TERM: true, within the grace; the exit is by TERM.
    {
        const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore }, .{});
        sleepNs(100 * std.time.ns_per_ms);
        const t0 = monoNowNs();
        try testing.expect(h.terminate(10 * std.time.ns_per_s));
        try testing.expect(monoNowNs() - t0 < 5 * std.time.ns_per_s);
        const t = h.wait();
        try testing.expect(t == .signal and t.signal == .TERM);
    }
    // Ignores TERM: false after the grace, then KILL.
    for ([_]bool{ false, true }) |group| {
        const h = try spawnStreaming(testing.allocator, io, .{
            .argv = &.{ "sh", "-c", term_ignoring_sh },
            .stdin = .ignore,
            .stdout = .ignore,
            .stderr = .ignore,
            .new_process_group = group,
        }, .{});
        sleepNs(300 * std.time.ns_per_ms);
        const t0 = monoNowNs();
        const ok = if (group) h.terminateGroup(300 * std.time.ns_per_ms) else h.terminate(300 * std.time.ns_per_ms);
        const took = monoNowNs() - t0;
        try testing.expect(!ok);
        try testing.expect(took >= 250 * std.time.ns_per_ms);
        const t = h.wait();
        try testing.expect(t == .signal and t.signal == .KILL);
    }
    // A reader parked on backpressure is released by terminate.
    {
        const h = try spawnStreaming(testing.allocator, io, .{
            .argv = &.{ "sh", "-c", "echo a; sleep 0.2; echo b; exec sleep 30" },
            .stdin = .ignore,
            .stream_permits = 1,
        }, .{ .on_stdout = wholeNoop });
        sleepNs(500 * std.time.ns_per_ms);
        try testing.expect(h.terminate(10 * std.time.ns_per_s));
        const t = h.wait();
        try testing.expect(t == .signal and t.signal == .TERM);
    }
}

fn wholeSoftLimit(text: []const u8, name: []const u8) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (!std.mem.startsWith(u8, line, name)) continue;
        var toks: [8][]const u8 = undefined;
        var n: usize = 0;
        var it = std.mem.tokenizeScalar(u8, line, ' ');
        while (it.next()) |t| {
            if (n == toks.len) break;
            toks[n] = t;
            n += 1;
        }
        if (n < 3) return null;
        return toks[n - 3]; // "Max file size  <soft>  <hard>  bytes"
    }
    return null;
}

test "whole mutation 2026-12-15: rlimit sets each of the four limits, byte caps rounded up to the ulimit unit" {
    // proc(5) /proc/<pid>/limits shows the soft limits the exec'd program runs under.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "cat", "/proc/self/limits" },
        .rlimit = .{ .cpu_seconds = 7, .file_size_bytes = 1000, .address_space_bytes = (1 << 30) + 1, .open_files = 100 },
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expect(out.term == .exited and out.term.exited == 0);
    try testing.expectEqualStrings("7", wholeSoftLimit(out.stdout, "Max cpu time").?);
    try testing.expectEqualStrings("1024", wholeSoftLimit(out.stdout, "Max file size").?); // 1000 B -> 2 blocks of 512
    try testing.expectEqualStrings("1073742848", wholeSoftLimit(out.stdout, "Max address space").?); // (2^30+1) B -> 1048577 kB
    try testing.expectEqualStrings("100", wholeSoftLimit(out.stdout, "Max open files").?);
}

test "whole mutation 2026-12-15: execve path errors reach the caller under their own names (ENAMETOOLONG, ENOTDIR)" {
    // execve(2): ENAMETOOLONG "pathname is too long" (a component over NAME_MAX
    // is enough); ENOTDIR "A component of the path prefix ... is not a directory".
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var long: [320]u8 = undefined;
    @memset(&long, 'a');
    var buf: [400]u8 = undefined;
    const too_long = try std.mem.print(&buf, "/tmp/{s}", .{long[0..300]});
    try testing.expectError(error.NameTooLong, run(testing.allocator, io, .{ .argv = &.{too_long} }, ""));
    try testing.expectError(error.NotDir, run(testing.allocator, io, .{ .argv = &.{"/etc/passwd/x"} }, ""));
}

test "an empty argv is FileNotFound with and without rlimit (the shell wrapper would exit 0)" {
    const io = testing.io;
    try testing.expectError(error.FileNotFound, run(testing.allocator, io, .{ .argv = &.{} }, ""));
    try testing.expectError(error.FileNotFound, run(testing.allocator, io, .{ .argv = &.{}, .rlimit = .{ .open_files = 64 } }, ""));
}

// ── mutation debt run 2026-12-16 ────────────────────────────────────────────

fn bjSpawnQuiet(io: std.Io, argv: []const []const u8) !std.process.Child {
    return std.process.spawn(io, .{ .argv = argv, .stdin = .ignore, .stdout = .ignore, .stderr = .ignore });
}

test "mutBJ: waitExitWithin and terminate treat a child that is already gone as exited" {
    // `waitExitWithin`: "true if it did [exit]" — a child with no pid has nothing left to wait for.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var gone: std.process.Child = .{ .id = null, .thread_handle = {}, .stdin = null, .stdout = null, .stderr = null, .request_resource_usage_statistics = false };
    try testing.expect(waitExitWithin(&gone, 1 * std.time.ns_per_s, null));

    // A retained handle outlives `wait`; `terminate` on it reports the child as exited.
    const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "exit 0" }, .stdin = .ignore }, .{});
    const again = h.retain();
    _ = h.wait();
    try testing.expect(again.terminate(1 * std.time.ns_per_s));
    again.release();
}

test "mutBJ: waitPidExitWithin returns at once when the stop flag is raised, termThenKill reports whether SIGTERM was enough" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    ensureChildReaping();

    // stop raised: `true` without waiting for the 30 s grace.
    {
        var c = try bjSpawnQuiet(io, &.{ "sleep", "30" });
        const stop: std.atomic.Value(bool) = .init(true);
        const t0 = monoNowNs();
        try testing.expect(waitPidExitWithin(c.id.?, 30 * std.time.ns_per_s, &stop));
        try testing.expect(monoNowNs() - t0 < 10 * std.time.ns_per_s);
        deliver(&c, .kill, 0);
        _ = waitTolerant(io, &c);
    }
    // A child that dies of SIGTERM: true, and it was SIGTERM that ended it.
    {
        var c = try bjSpawnQuiet(io, &.{ "sleep", "30" });
        try testing.expect(termThenKill(&c, false, 10 * std.time.ns_per_s, null));
        const t = waitTolerant(io, &c);
        try testing.expect(t == .signal and t.signal == .TERM);
    }
    // A child that ignores SIGTERM: false after the grace, and SIGKILL ended it.
    {
        var c = try bjSpawnQuiet(io, &.{ "sh", "-c", "trap '' TERM; exec sleep 30" });
        sleepNs(300 * std.time.ns_per_ms); // the trap is installed (and stays across exec)
        try testing.expect(!termThenKill(&c, false, 200 * std.time.ns_per_ms, null));
        const t = waitTolerant(io, &c);
        try testing.expect(t == .signal and t.signal == .KILL);
    }
}

test "mutBJ: a bare argv[0] under rlimit and an empty child PATH is resolved on the default PATH" {
    // `PathPolicy.child_env` with no PATH in the child's environment: the same
    // default as without rlimit. The resolved path is what the program is exec'd as.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "tr '\\0' ' ' < /proc/$$/cmdline" },
        .env = &env,
        .env_mode = .clear,
        .path_policy = .child_env,
        .rlimit = .{ .open_files = 1024 },
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expect(out.term == .exited and out.term.exited == 0);
    try testing.expect(std.mem.startsWith(u8, out.stdout, "/")); // argv[0] is a path, not the bare name
}

test "mutBJ: resolveArgv0ForRlimit skips a file that is not executable, like execvp" {
    // execvp(3): a candidate without execute permission is passed over (EACCES) and the search goes on.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.createDirPath(io, "d1");
    try tmp.dir.createDirPath(io, "d2");
    inline for (.{ .{ "d1/bjprog", 0o644 }, .{ "d2/bjprog", 0o755 } }) |e| {
        const f = try tmp.dir.createFile(io, e[0], .{});
        defer f.close(io);
        try testing.expectEqual(@as(usize, 0), std.os.linux.fchmod(f.handle, e[1]));
    }
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(io, &pb);
    var path_buf: [std.Io.Dir.max_path_bytes * 2 + 8]u8 = undefined;
    const path = try std.mem.print(&path_buf, "{s}/d1:{s}/d2", .{ pb[0..n], pb[0..n] });
    const got = (try resolveArgv0ForRlimit(testing.allocator, io, "bjprog", path)).?;
    defer testing.allocator.free(got);
    var want_buf: [std.Io.Dir.max_path_bytes + 16]u8 = undefined;
    try testing.expectEqualStrings(try std.mem.print(&want_buf, "{s}/d2/bjprog", .{pb[0..n]}), got);
}

test "mutBJ: a spawn that fails closes the pipes made for every stream" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const before = wholeOpenFds();
    for (0..6) |_| {
        for ([_]Spec{
            .{ .argv = &.{"/nonexistent-bj/prog"}, .stdin = .pipe },
            .{ .argv = &.{"/nonexistent-bj/prog"}, .stdout = .pipe, .stderr = .ignore },
            .{ .argv = &.{"/nonexistent-bj/prog"}, .stdout = .ignore, .stderr = .pipe },
            .{ .argv = &.{"/nonexistent-bj/prog"}, .stdin = .pipe, .stdout = .pipe, .stderr = .pipe },
        }) |spec| {
            try testing.expectError(error.FileNotFound, run(testing.allocator, io, spec, ""));
        }
    }
    try testing.expectEqual(before, wholeOpenFds());
}

test "mutBJ: ZIG_PROGRESS never reaches the child (std removes it when no progress node is passed)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var env = std.process.Environ.Map.init(testing.allocator);
    defer env.deinit();
    try env.put("ZIG_PROGRESS", "3");
    try env.put("BJ_KEEP", "yes");
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo ${ZIG_PROGRESS-unset} ${BJ_KEEP-lost}" },
        .env = &env,
        .env_mode = .clear,
    }, "");
    defer out.deinit(testing.allocator);
    try testing.expectEqualStrings("unset yes\n", out.stdout);
}

fn bjLink(path: [:0]const u8, buf: []u8) ?[]const u8 {
    const rc = std.os.linux.readlink(path, buf.ptr, buf.len);
    if (std.os.linux.errno(rc) != .SUCCESS) return null;
    return buf[0..rc];
}

test "mutBJ: .inherit hands the child the parent's own descriptors" {
    // The child's fd N is the same open file as the parent's (same /proc link target).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var b0: [256]u8 = undefined;
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    const p0 = bjLink("/proc/self/fd/0", &b0) orelse return error.SkipZigTest;
    const p1 = bjLink("/proc/self/fd/1", &b1) orelse return error.SkipZigTest;
    const p2 = bjLink("/proc/self/fd/2", &b2) orelse return error.SkipZigTest;

    // stdin and stdout inherited, the report goes through the stderr pipe.
    var a = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "a=$(readlink /proc/$$/fd/0); b=$(readlink /proc/$$/fd/1); echo \"$a\" >&2; echo \"$b\" >&2" },
        .stdin = .inherit,
        .stdout = .inherit,
    }, "");
    defer a.deinit(testing.allocator);
    var want: [600]u8 = undefined;
    try testing.expectEqualStrings(try std.mem.print(&want, "{s}\n{s}\n", .{ p0, p1 }), a.stderr);
    // stderr inherited, the report goes through the stdout pipe.
    var b = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "readlink /proc/$$/fd/2" },
        .stderr = .inherit,
    }, "");
    defer b.deinit(testing.allocator);
    try testing.expectEqualStrings(try std.mem.print(&want, "{s}\n", .{p2}), b.stdout);
}

test "mutBJ: a captured stream's pipe is enlarged to 256 KiB, a stream written by the parent is not" {
    // `PipeEnds.make` doc: "A captured stream gets a 256 KiB pipe (Linux, best effort)".
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const L = std.os.linux;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Can this host grant 256 KiB at all (pipe-user-pages-soft, containers)?
    var probe: [2]i32 = undefined;
    if (L.errno(L.pipe2(&probe, .{ .CLOEXEC = true })) != .SUCCESS) return error.SkipZigTest;
    const granted = L.errno(L.fcntl(probe[0], L.F.SETPIPE_SZ, 256 * 1024)) == .SUCCESS;
    _ = L.close(probe[0]);
    _ = L.close(probe[1]);
    if (!granted) return error.SkipZigTest;

    var rd = try PipeEnds.make(.parent_reads);
    defer {
        rd.closeParent(io);
        rd.closeChild(io);
    }
    var wr = try PipeEnds.make(.parent_writes);
    defer {
        wr.closeParent(io);
        wr.closeChild(io);
    }
    try testing.expectEqual(@as(usize, 256 * 1024), L.fcntl(rd.parent.?.handle, L.F.GETPIPE_SZ, 0));
    try testing.expect(L.fcntl(wr.parent.?.handle, L.F.GETPIPE_SZ, 0) < 256 * 1024);
}

/// An allocator that refuses the one request the stdout drain makes first (a
/// 64 KiB byte buffer) and passes everything else on.
const BjBigFail = struct {
    parent: std.mem.Allocator,

    fn allocator(s: *BjBigFail) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn refuses(len: usize, a: std.mem.Alignment) bool {
        return len == 64 * 1024 and a == .@"1";
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *BjBigFail = @ptrCast(@alignCast(ctx));
        if (refuses(len, a)) return null;
        return s.parent.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const s: *BjBigFail = @ptrCast(@alignCast(ctx));
        if (refuses(new_len, a)) return false;
        return s.parent.rawResize(m, a, new_len, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const s: *BjBigFail = @ptrCast(@alignCast(ctx));
        if (refuses(new_len, a)) return null;
        return s.parent.rawRemap(m, a, new_len, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *BjBigFail = @ptrCast(@alignCast(ctx));
        s.parent.rawFree(m, a, ra);
    }
};

test "mutBJ: an out-of-memory in the capture thread is the error of the run, not a silently empty capture" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var fail: BjBigFail = .{ .parent = testing.allocator };
    const r = run(fail.allocator(), io, .{ .argv = &.{ "echo", "hello" } }, "");
    if (r) |o| {
        var out = o;
        out.deinit(fail.allocator());
        return error.TestUnexpectedResult; // a capture that lost its buffer must not read as success
    } else |e| try testing.expectEqual(error.OutOfMemory, e);
}

test "mutBJ: Spec.cancel_grace_ns keeps the capture open until the SIGKILL that follows the SIGTERM grace" {
    // The child ignores SIGTERM and writes at 0.7 s; the deadline is 0.2 s, the
    // grace 2 s: SIGKILL comes at 2.2 s, so the 0.7 s output belongs to the capture.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "trap '' TERM; sleep 0.7; echo late; exec sleep 30" },
        .cancel_grace_ns = 2 * std.time.ns_per_s,
    }, "", 200 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    try testing.expect(out.timed_out);
    try testing.expect(out.grace_expired);
    try testing.expectEqualStrings("late\n", out.stdout);
    try testing.expect(!out.stdout_deadline_stopped);
}

test "mutBJ: runTimeout keeps output that arrives before the deadline (the capture's own deadline is later than the kill)" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 0.6; echo a; exec sleep 30" },
    }, "", 1200 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    try testing.expect(out.timed_out);
    try testing.expectEqualStrings("a\n", out.stdout);
    try testing.expect(!out.stdout_deadline_stopped);
}

test "mutBJ: after a Cancel the capture waits its grace for a descendant that holds the pipe" {
    // The drain deadline after a cancel kill is the pump grace (250 ms): the run
    // cannot return sooner than that after the cancel while a descendant keeps the pipe.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cancel: Cancel = .{};
    const t = try std.Thread.spawn(.{}, requestAfter, .{ &cancel, io, 300 });
    defer t.join();
    const start = monoNowNs();
    var out = try run(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 3 & echo up; wait" },
        .cancel = &cancel,
    }, "");
    defer out.deinit(testing.allocator);
    const elapsed = monoNowNs() - start;
    try testing.expect(out.canceled);
    try testing.expect(out.stdout_deadline_stopped);
    try testing.expect(elapsed >= 500 * std.time.ns_per_ms);
}

test "mutBJ: stderr_deadline_stopped reports a descendant that holds only stderr" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 2 >/dev/null & exit 0" },
    }, "", 300 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    try testing.expect(out.stderr_deadline_stopped);
    try testing.expect(!out.stdout_deadline_stopped);
}

test "mutBJ: with new_process_group the deadline kill reaches the whole group, grace or not" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var out = try runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "sleep 5 & wait" },
        .new_process_group = true,
    }, "", 300 * std.time.ns_per_ms);
    defer out.deinit(testing.allocator);
    try testing.expect(out.timed_out);
    // the descendant died with the group, so the pipes closed by themselves
    try testing.expect(!out.stdout_deadline_stopped);
    try testing.expect(!out.stderr_deadline_stopped);
}

test "mutBJ: terminateGroup without new_process_group is a no-op that returns false at once" {
    // Handle.terminateGroup doc: "A documented no-op returning false unless Spec.new_process_group was set".
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const h = try spawnStreaming(testing.allocator, io, .{ .argv = &.{ "sleep", "30" }, .stdin = .ignore }, .{});
    const t0 = monoNowNs();
    try testing.expect(!h.terminateGroup(5 * std.time.ns_per_s));
    try testing.expect(monoNowNs() - t0 < 2 * std.time.ns_per_s);
    h.kill();
    const t = h.wait();
    try testing.expect(t == .signal and t.signal == .KILL); // never signalled by terminateGroup
}

test "mutBJ: a bounded stdin write to a descriptor that is not open is an error, even for no data" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try testing.expectError(error.Unexpected, writeBoundedLinux(-1, "", monoNowNs() + 5 * std.time.ns_per_s));
}

const BjCount = struct {
    n: std.atomic.Value(u32) = .init(0),
    fn on(cx: ?*anyopaque, chunk: []const u8) void {
        _ = chunk;
        const s: *BjCount = @ptrCast(@alignCast(cx.?));
        _ = s.n.fetchAdd(1, .monotonic);
    }
};

test "mutBJ: with one stream permit the stdout reader waits for the consumer's ack between chunks" {
    // Callbacks doc: "the reader takes a permit before each call and the consumer acks once per call".
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var c: BjCount = .{};
    const h = try spawnStreaming(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "echo a; sleep 0.15; echo b; sleep 0.15; echo c; exec sleep 30" },
        .stdin = .ignore,
        .stream_permits = 1,
    }, .{ .ctx = &c, .on_stdout = BjCount.on });
    sleepNs(700 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u32, 1), c.n.load(.monotonic)); // "a" took the only permit
    h.ack();
    sleepNs(300 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u32, 2), c.n.load(.monotonic)); // one ack, one more chunk
    h.kill();
    _ = h.wait();
}

const BjSink = struct {
    out: *std.ArrayList(u8),
    fn line(s: BjSink, bytes: []const u8, truncated: bool) void {
        s.out.appendSlice(testing.allocator, bytes) catch @panic("oom");
        s.out.append(testing.allocator, if (truncated) '!' else '|') catch @panic("oom");
    }
};

test "mutBJ: LineFramer keeps a trailing CR on a line that was cut, and delivers an overflowed final line even when nothing fit" {
    // Callbacks.on_stdout_line: ONE trailing CR is stripped from a line (before the
    // newline); a longer line is delivered once, cut to its first max bytes, truncated.
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(testing.allocator);
    const sink: BjSink = .{ .out = &got };
    {
        var f: LineFramer = .{ .gpa = testing.allocator, .max = 3 };
        defer f.deinit();
        f.feed("ab\r", sink);
        f.feed("xyz\nq\r\n", sink);
        f.finish(sink);
        try testing.expectEqualStrings("ab\r!q|", got.items);
    }
    got.clearRetainingCapacity();
    {
        var f: LineFramer = .{ .gpa = testing.allocator, .max = 0 };
        defer f.deinit();
        f.feed("abc", sink); // an unterminated line, longer than max
        f.finish(sink);
        try testing.expectEqualStrings("!", got.items);
    }
}

test "mutBJ: .ignore opens /dev/null for each stream on its own, whichever of the other two are .ignore" {
    // Spec.stdin defaults to .ignore, which hides a stream that alone asks for
    // /dev/null: each case here makes exactly one stream .ignore (stdin .close
    // where the default would also be .ignore).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // stderr alone
    var a = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "readlink /proc/$$/fd/2" }, .stdin = .close, .stderr = .ignore }, "");
    defer a.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n", a.stdout);
    // stdin alone (the default), stdout and stderr captured. The parent's own
    // fd 0 may already be /dev/null (a harness), which would hide a child that
    // merely inherited it: point it at a pipe for the length of the call.
    const L = std.os.linux;
    const saved = L.dup(0);
    const have_saved = L.errno(saved) == .SUCCESS;
    var pfd: [2]i32 = undefined;
    try testing.expectEqual(std.os.linux.E.SUCCESS, L.errno(L.pipe2(&pfd, .{ .CLOEXEC = true })));
    try testing.expectEqual(std.os.linux.E.SUCCESS, L.errno(L.dup3(pfd[0], 0, 0)));
    const b = run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "readlink /proc/$$/fd/0" } }, "");
    if (have_saved) {
        _ = L.dup3(@intCast(saved), 0, 0);
        _ = L.close(@intCast(saved));
    } else _ = L.close(0);
    _ = L.close(pfd[0]);
    _ = L.close(pfd[1]);
    var bo = try b;
    defer bo.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n", bo.stdout);
    // stdout alone
    var c = try run(testing.allocator, io, .{ .argv = &.{ "sh", "-c", "t=$(readlink /proc/$$/fd/1); echo \"$t\" >&2" }, .stdin = .close, .stdout = .ignore }, "");
    defer c.deinit(testing.allocator);
    try testing.expectEqualStrings("/dev/null\n", c.stderr);
}

test "mutBJ: a run that fails after the child exited still reaps the child" {
    // wait(2): a child nobody waits for stays a zombie. `runTimeout` with a stdin
    // body the child never reads fails with BrokenPipe; the child is gone by then
    // and must have been collected (no waitable child is left).
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (!std.process.can_spawn) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const L = std.os.linux;
    var stray = std.mem.zeroes(L.siginfo_t);
    while (L.errno(L.waitid(.ALL, 0, &stray, L.W.NOHANG | L.W.EXITED, null)) == .SUCCESS and stray.code != 0) {
        stray = std.mem.zeroes(L.siginfo_t); // earlier tests' leftovers, not ours
    }
    const body = try testing.allocator.alloc(u8, 1 << 20);
    defer testing.allocator.free(body);
    @memset(body, 'x');
    try testing.expectError(error.BrokenPipe, runTimeout(testing.allocator, io, .{
        .argv = &.{ "sh", "-c", "exit 0" },
        .stdin = .pipe,
    }, body, 30 * std.time.ns_per_s));
    var info = std.mem.zeroes(L.siginfo_t);
    const rc = L.waitid(.ALL, 0, &info, L.W.NOHANG | L.W.NOWAIT | L.W.EXITED, null);
    // ECHILD (no child at all) or nothing waitable: both mean no zombie.
    try testing.expect(L.errno(rc) == .CHILD or info.code == 0);
}
