// SPDX-License-Identifier: MIT
//! sandbox — Linux process self-hardening for an internet-facing server.
//!
//! A server that has already `bind(2)`/`listen(2)`'d needs almost none of the
//! kernel's attack surface. This module is the set of composable, opt-in steps
//! it calls at startup — *after* it has acquired every privileged resource — to
//! shrink that surface to what a request loop actually touches. Each step is
//! independent; a caller picks the ones it wants and applies them in order.
//!
//! The five steps, weakest-precondition first:
//!
//!  1. `noNewPrivs` — `prctl(PR_SET_NO_NEW_PRIVS)`. Makes execve() unable to
//!     grant new privileges (setuid bits, file caps) and is the precondition
//!     for installing a seccomp filter without `CAP_SYS_ADMIN`.
//!  2. `dropPrivileges` — `setgroups([]) → setgid → setuid`, in that exact
//!     order (the classic hole is setuid *before* setgid — once uid 0 is gone
//!     you can no longer setgid), then a read-back that the drop actually
//!     stuck. Optional `dropCapabilityBoundingSet` / `clearCapabilities`.
//!  3. rlimits — `setrlimit` helpers, incl. `disableCoreDumps` (RLIMIT_CORE=0)
//!     so a crash can't spill in-memory keys to disk.
//!  4. `Landlock` — an unprivileged filesystem allow-list (kernel ≥ 5.13),
//!     with ABI-version negotiation and a typed "kernel too old" error.
//!  5. `seccomp` — a classic-BPF syscall **allow-list** installed via
//!     `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`, with a configurable action
//!     for denied calls (kill the process, or fail with an errno).
//!
//! Linux-only by design: raw `std.os.linux` syscalls, zero C, no libc (the same
//! conscious ceiling as `netlink` / `rawsock`). Every failure is a typed error,
//! never a panic — a server must be able to log "hardening step X unavailable"
//! and decide policy, not crash. All ABI constants here are clean-room from the
//! kernel UAPI (`prctl.h`, `seccomp.h`, `landlock.h`, `capability.h`); see
//! SPEC.md for the citation.
//!
//! Basic usage (order matters — do this last, after bind/listen, and BEFORE
//! spawning worker threads: Landlock's `restrictSelf` and the prctl-form
//! `seccomp.install` confine the calling thread only, and Landlock has no
//! TSYNC equivalent at all):
//!
//! ```zig
//! const sandbox = @import("sandbox");
//!
//! try sandbox.noNewPrivs();
//! try sandbox.disableCoreDumps();
//! // Bounding set FIRST — it needs CAP_SETPCAP, which the uid drop below
//! // takes away (after setuid to a non-root uid every capability is gone).
//! sandbox.dropCapabilityBoundingSet() catch |err| switch (err) {
//!     // Not root: there is no bounding set to drain that this process could
//!     // use, and no-new-privs (above) already stops execve() from adding to it.
//!     error.PermissionDenied => {},
//!     else => return err,
//! };
//! try sandbox.dropPrivileges(.{ .uid = 65534, .gid = 65534 });
//! try sandbox.setNotDumpable(); // after the drop, which resets it
//!
//! // Landlock: `init()` handles EVERY filesystem right the kernel knows
//! // (deny-by-default), and `allowPath` grants what a tree may be used for.
//! var ll = try sandbox.Landlock.init();
//! defer ll.deinit();
//! try ll.allowPath("/var/www", sandbox.Landlock.access.read_only);
//! try ll.restrictSelf();
//!
//! const prog = try sandbox.seccomp.buildDefault(gpa, .kill_process);
//! defer gpa.free(prog);
//! try sandbox.seccomp.install(prog);
//! ```

const std = @import("std");
const builtin = @import("builtin");

const linux = std.os.linux;
const E = linux.E;
const Allocator = std.mem.Allocator;

comptime {
    if (builtin.os.tag != .linux)
        @compileError("sandbox is Linux-only (raw prctl/seccomp/landlock syscalls, no portable fallback)");
}

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Process self-hardening for an internet-facing server — privilege drop, `setrlimit`/no core dumps, Landlock fs allow-list, seccomp-bpf.",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "**linux**",
    .targets = .{.linux64},
    .platform = .linux,
    .role = .util,
    .concurrency = .single_owner, // applied once at startup by the owning thread
    .model_after = "Linux kernel UAPI (prctl/seccomp/landlock/capability) + OpenSSH/systemd sandboxing shape",
    .deps = .{},
};

// ── 1. no-new-privs ───────────────────────────────────────────────────────────

pub const NoNewPrivsError = error{PrctlFailed};

/// `prctl(PR_SET_NO_NEW_PRIVS, 1)`. After this, no execve() in this process (or
/// any descendant) can grant privileges it did not already hold — setuid/setgid
/// bits and file capabilities are neutralised. Required before a seccomp filter
/// can be installed without `CAP_SYS_ADMIN`, so a server normally calls this
/// first. The bit is a one-way latch: it cannot be cleared. Never fails on a
/// kernel ≥ 3.5; the typed error exists only for the theoretical older kernel.
pub fn noNewPrivs() NoNewPrivsError!void {
    const rc = linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0);
    if (linux.errno(rc) != .SUCCESS) return error.PrctlFailed;
}

// ── 2. privilege drop ─────────────────────────────────────────────────────────

pub const Credentials = struct {
    uid: linux.uid_t,
    gid: linux.gid_t,
};

pub const DropError = error{
    /// A setgroups/setgid/setuid call returned an error (typically EPERM — the
    /// process is not privileged enough to change to the target ids), or an id
    /// is `maxInt` (the kernel's "unchanged" value; refused before any change).
    /// Otherwise privileges may be PARTLY dropped (groups cleared, gid changed,
    /// uid not): treat it as fatal and exit.
    SetIdFailed,
    /// The calls "succeeded" but a read-back shows the ids did not actually
    /// change to the requested values, or (target uid non-zero) a capability
    /// is still effective or permitted -- e.g. under `SECBIT_KEEP_CAPS` /
    /// `SECBIT_NO_SETUID_FIXUP`, where `setuid` keeps `CAP_SETUID` and the
    /// process could go back to uid 0. Treat as fatal — never keep running.
    DropNotEffective,
    /// The process has more than one thread (`/proc/self/status`). The ids
    /// are per THREAD in the kernel and these are the raw syscalls (no libc
    /// broadcast), so the drop would change the calling thread only and leave
    /// every other thread with its old ids. Drop before spawning threads.
    /// Nothing was changed.
    MultipleThreads,
};

/// The number of threads of this process, from `/proc/self/status`; null when
/// that cannot be read (no `/proc` in a chroot, for instance).
fn threadCount() ?u32 {
    const rc = linux.open("/proc/self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(rc);
    defer _ = linux.close(fd);
    return threadCountFd(fd);
}

/// The `Threads:` value of a `/proc/<pid>/status`-shaped file, read in full
/// and scanned line by line. The `Groups:` line precedes `Threads:` and is
/// up to ~390 KB for a process with 65536 supplementary groups, so a fixed
/// buffer would cut the file before the key and report "unknown", silently
/// skipping the guard (sweep SB-2). Only the first bytes of each line are
/// kept, so memory stays constant whatever the file holds, and a key split
/// across two reads is still seen.
fn threadCountFd(fd: linux.fd_t) ?u32 {
    var buf: [4096]u8 = undefined;
    var line: [32]u8 = undefined; // `Threads:` + a 10-digit count fits
    var line_len: usize = 0;
    while (true) {
        const n = linux.read(fd, &buf, buf.len);
        switch (linux.errno(n)) {
            .SUCCESS => {},
            .INTR => continue, // not "unknown": that would skip the guard (review R-SB-2)
            else => return null,
        }
        if (n == 0) break;
        for (buf[0..n]) |c| {
            if (c == '\n') {
                if (parseThreadsLine(line[0..line_len])) |v| return v;
                line_len = 0;
            } else if (line_len < line.len) {
                line[line_len] = c;
                line_len += 1;
            }
        }
    }
    return parseThreadsLine(line[0..line_len]);
}

/// `Threads:\t<n>` -> n, any other line -> null.
fn parseThreadsLine(l: []const u8) ?u32 {
    const key = "Threads:";
    if (!std.mem.startsWith(u8, l, key)) return null;
    const rest = std.mem.trim(u8, l[key.len..], " \t");
    return std.fmt.parseInt(u32, rest, 10) catch null;
}

/// True when the calling thread holds no effective and no permitted capability.
fn noCapabilities() bool {
    // Not std's `linux.cap_user_header_t`: Zig 0.17.0 declares it
    // `{ version: u32, pid: usize }` (16 bytes, pid at offset 8), while the
    // UAPI struct is `{ __u32 version; int pid; }` and the kernel reads pid at
    // offset 4 -- uninitialized padding with std's layout, so capget asked
    // about a garbage pid (ESRCH -> every clean drop read as DropNotEffective;
    // a live capability-free pid -> a fail-open "no capabilities").
    // Zig std: local workaround, Zig upstream takes no agent reports.
    var hdr = extern struct { version: u32, pid: c_int }{
        .version = linux_capability_version_3,
        .pid = 0, // 0 == the calling thread
    };
    var data: [2]linux.cap_user_data_t = undefined;
    if (linux.errno(linux.syscall2(.capget, @intFromPtr(&hdr), @intFromPtr(&data))) != .SUCCESS) return false;
    for (data) |d| if (d.effective != 0 or d.permitted != 0) return false;
    return true;
}

/// Permanently drop to `creds`, in the only safe order:
///   `setgroups([]) → setgid(gid) → setuid(uid)`.
/// Doing setuid *before* setgid is the classic bug: dropping uid 0 first
/// removes the privilege that setgid and setgroups themselves require, so the
/// supplementary groups / gid silently stay elevated. We also verify with a
/// read-back that the drop is TOTAL: real, effective AND saved uid/gid
/// (`getresuid`/`getresgid` — the saved id is exactly what `seteuid(2)`
/// climbs back up through, so checking only real+effective left the door it
/// guards untested), that the supplementary group list is empty
/// (`getgroups` — `setgroups` returning success is not the same as the list
/// being empty), and, for a non-root target, that no capability is left
/// effective or permitted (`capget`). Any mismatch is `error.DropNotEffective`:
/// a partial or spoofed drop is fatal, never tolerated. Call `noNewPrivs()`
/// first if you also want execve() locked, and drop the capability bounding
/// set BEFORE this call — it needs `CAP_SETPCAP`, which a non-root uid no
/// longer holds.
///
/// Single-threaded callers only: ids are per thread, so a process with a
/// second thread gets `error.MultipleThreads` and nothing changes. When
/// `/proc` is not mounted the thread count is unknown and the drop goes ahead
/// -- the caller then answers for it.
pub fn dropPrivileges(creds: Credentials) DropError!void {
    if (threadCount()) |n| if (n > 1) return error.MultipleThreads;
    // -1 means "leave unchanged" to the id syscalls: refuse it before the
    // first side effect, not halfway through the sequence (review R-SB-1).
    if (creds.uid == std.math.maxInt(linux.uid_t) or creds.gid == std.math.maxInt(linux.gid_t)) return error.SetIdFailed;

    // 1. Clear supplementary groups — must happen while still privileged.
    const no_groups = [_]linux.gid_t{};
    if (linux.errno(linux.setgroups(0, &no_groups)) != .SUCCESS) return error.SetIdFailed;

    // 2. Real+effective+saved gid. setgid sets all three when privileged.
    if (linux.errno(linux.setgid(creds.gid)) != .SUCCESS) return error.SetIdFailed;

    // 3. Real+effective+saved uid, LAST — this is the point of no return.
    if (linux.errno(linux.setuid(creds.uid)) != .SUCCESS) return error.SetIdFailed;

    // 4. Read back: the drop must be total — real, effective AND saved ids,
    //    and no supplementary group left behind.
    var ruid: linux.uid_t = undefined;
    var euid: linux.uid_t = undefined;
    var suid: linux.uid_t = undefined;
    if (linux.errno(linux.getresuid(&ruid, &euid, &suid)) != .SUCCESS) return error.DropNotEffective;
    if (ruid != creds.uid or euid != creds.uid or suid != creds.uid) return error.DropNotEffective;
    var rgid: linux.gid_t = undefined;
    var egid: linux.gid_t = undefined;
    var sgid: linux.gid_t = undefined;
    if (linux.errno(linux.getresgid(&rgid, &egid, &sgid)) != .SUCCESS) return error.DropNotEffective;
    if (rgid != creds.gid or egid != creds.gid or sgid != creds.gid) return error.DropNotEffective;
    // getgroups(0, NULL) returns the number of supplementary groups.
    const ngroups = linux.getgroups(0, null);
    if (linux.errno(ngroups) != .SUCCESS or ngroups != 0) return error.DropNotEffective;
    if (creds.uid != 0 and !noCapabilities()) return error.DropNotEffective;
}

pub const CapabilityError = error{
    /// prctl(PR_CAPBSET_DROP)/capset returned EPERM — needs CAP_SETPCAP.
    PermissionDenied,
    /// The syscall failed for another reason.
    CapFailed,
};

/// Number of capabilities we probe when draining the bounding set. The real
/// `CAP_LAST_CAP` grows over kernels; PR_CAPBSET_DROP returns EINVAL for an
/// unknown cap, which we treat as "past the end" and stop — so this only needs
/// to be an over-estimate.
const cap_probe_ceiling = 64;

/// Drop every capability from the *bounding set* via `prctl(PR_CAPBSET_DROP)`.
/// The bounding set caps what a process can ever regain (e.g. through a file
/// with a permitted-cap set on a later execve), so draining it is belt-and-
/// braces on top of a uid drop + no-new-privs. Requires `CAP_SETPCAP`; a
/// non-privileged caller gets `error.PermissionDenied` and should skip it.
/// The bounding set is per THREAD: threads that exist already keep theirs
/// (new ones inherit the caller's), so call this before spawning any.
pub fn dropCapabilityBoundingSet() CapabilityError!void {
    var cap: usize = 0;
    while (cap < cap_probe_ceiling) : (cap += 1) {
        const rc = linux.prctl(@backingInt(linux.PR.CAPBSET_DROP), cap, 0, 0, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INVAL => break, // unknown capability number — past CAP_LAST_CAP
            .PERM => return error.PermissionDenied,
            else => return error.CapFailed,
        }
    }
}

// _LINUX_CAPABILITY_VERSION_3 — the current 64-bit-capable header version.
const linux_capability_version_3: u32 = 0x20080522;

/// Zero the effective, permitted and inheritable capability sets of the calling
/// thread via `capset(2)` (UAPI v3, two 32-bit words for caps 0..63). This
/// removes caps the process currently *holds*, complementing the bounding-set
/// drop (which only limits what could be regained). Requires privilege to be a
/// no-op-or-error rather than a silent partial clear. The calling thread only
/// (capabilities are per thread): call it before spawning any.
pub fn clearCapabilities() CapabilityError!void {
    var hdr = extern struct { version: u32, pid: c_int }{
        .version = linux_capability_version_3,
        .pid = 0, // 0 == the calling thread
    };
    // v3 requires an array of two data words (low caps 0..31, high 32..63).
    var data = [2]extern struct { effective: u32, permitted: u32, inheritable: u32 }{
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
        .{ .effective = 0, .permitted = 0, .inheritable = 0 },
    };
    const rc = linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data));
    switch (linux.errno(rc)) {
        .SUCCESS => {},
        .PERM => return error.PermissionDenied,
        else => return error.CapFailed,
    }
}

// ── 3. rlimits ────────────────────────────────────────────────────────────────

pub const RlimitError = error{SetrlimitFailed};

/// The kernel's "no limit" sentinel (`RLIM_INFINITY`), for a hard limit you do
/// not want to cap.
pub const rlim_infinity: linux.rlim_t = linux.RLIM.INFINITY;

/// Set both the soft and hard limit of `resource`. A non-privileged process may
/// only *lower* its hard limit (and raise the soft up to the hard) — attempting
/// to raise a hard limit yields EPERM, surfaced as `error.SetrlimitFailed`.
pub fn setLimit(resource: linux.rlimit_resource, soft: linux.rlim_t, hard: linux.rlim_t) RlimitError!void {
    const rl = linux.rlimit{ .cur = soft, .max = hard };
    if (linux.errno(linux.setrlimit(resource, &rl)) != .SUCCESS) return error.SetrlimitFailed;
}

/// RLIMIT_CORE = 0: the kernel writes no core FILE for this process. Not the
/// whole story -- with a piped `core_pattern` (`|/usr/lib/systemd/
/// systemd-coredump`, apport) the handler still runs on a crash and is not
/// bound by this limit (core(5)); `setNotDumpable` is what keeps the memory
/// out of it, and away from same-uid `ptrace` and `/proc/<pid>/mem`.
pub fn disableCoreDumps() RlimitError!void {
    return setLimit(.CORE, 0, 0);
}

pub const DumpableError = error{PrctlFailed};

/// `prctl(PR_SET_DUMPABLE, 0)`: no core dump through any `core_pattern`
/// (piped handlers included), and another process of the same uid can no
/// longer `ptrace` this one or read its `/proc/<pid>/mem` -- what keeps a
/// compromised sibling worker from reading this one's keys. The kernel
/// resets the flag on an execve() and whenever the effective or filesystem
/// ids change -- to `fs.suid_dumpable`, which apport-enabled systems set to 2
/// (prctl(2)) -- so call it AFTER `dropPrivileges`.
pub fn setNotDumpable() DumpableError!void {
    const rc = linux.prctl(@backingInt(linux.PR.SET_DUMPABLE), 0, 0, 0, 0);
    if (linux.errno(rc) != .SUCCESS) return error.PrctlFailed;
}

/// RLIMIT_NOFILE — cap the highest file-descriptor number the process can open.
/// A tight bound blunts fd-exhaustion amplification and stops a compromised
/// path from opening thousands of descriptors.
pub fn limitOpenFiles(n: linux.rlim_t) RlimitError!void {
    return setLimit(.NOFILE, n, n);
}

/// RLIMIT_NPROC — cap the number of processes/threads for this real uid. Blunts
/// fork-bomb style amplification from a compromised worker.
pub fn limitProcesses(n: linux.rlim_t) RlimitError!void {
    return setLimit(.NPROC, n, n);
}

/// RLIMIT_AS — cap total virtual address space (bytes). A ceiling on runaway
/// allocation; note it counts mappings, so size it generously above the real
/// working set.
pub fn limitAddressSpace(bytes: linux.rlim_t) RlimitError!void {
    return setLimit(.AS, bytes, bytes);
}

// ── 4. Landlock (filesystem + TCP allow-list, IPC scopes; kernel ≥ 5.13) ──────

// UAPI: linux/landlock.h. Syscall numbers come from std.os.linux.SYS.

/// `struct landlock_ruleset_attr` — the set of access rights this ruleset will
/// *handle* (i.e. deny unless a rule re-allows). ABI 4 appended
/// `handled_access_net`, ABI 6 `scoped`, ABI 10 the three `quiet_*` masks. The size handed to the kernel is the
/// prefix the running ABI knows (`attrSizeForAbi`), so an older kernel never
/// sees a field it would have to reject.
const RulesetAttr = extern struct {
    handled_access_fs: u64,
    handled_access_net: u64 = 0,
    scoped: u64 = 0,
    quiet_access_fs: u64 = 0,
    quiet_access_net: u64 = 0,
    quiet_scoped: u64 = 0,
};

/// `struct landlock_net_port_attr` — NOT packed in the UAPI (two u64s, 16 bytes).
/// `port` is in host byte order.
const NetPortAttr = extern struct {
    allowed_access: u64,
    port: u64,
};

/// `struct landlock_path_beneath_attr` — packed in the UAPI (u64 then s32, 12
/// bytes, no tail padding), so each field is byte-aligned to reproduce the C
/// `__attribute__((packed))` layout exactly.
const PathBeneathAttr = extern struct {
    allowed_access: u64 align(1),
    parent_fd: i32 align(1),
};

const landlock_rule_path_beneath: u32 = 1;
const landlock_rule_net_port: u32 = 2;
const landlock_create_ruleset_version: u32 = 1 << 0;
const landlock_add_rule_quiet: u32 = 1 << 0; // ABI 10+

/// Bytes of `RulesetAttr` a given ABI understands: `handled_access_fs` from
/// ABI 1, `+ handled_access_net` from 4, `+ scoped` from 6, `+ quiet_*` from 10.
fn attrSizeForAbi(abi: i32) usize {
    if (abi >= 10) return @sizeOf(RulesetAttr);
    if (abi >= 6) return @offsetOf(RulesetAttr, "quiet_access_fs");
    if (abi >= 4) return @offsetOf(RulesetAttr, "scoped");
    return @offsetOf(RulesetAttr, "handled_access_net");
}

fn sys_landlock_create_ruleset(attr: ?*const RulesetAttr, size: usize, flags: u32) usize {
    return linux.syscall3(.landlock_create_ruleset, @intFromPtr(attr), size, flags);
}
fn sys_landlock_add_rule(ruleset_fd: i32, rule_type: u32, rule_attr: *const anyopaque, flags: u32) usize {
    return linux.syscall4(
        .landlock_add_rule,
        @as(usize, @bitCast(@as(isize, ruleset_fd))),
        rule_type,
        @intFromPtr(rule_attr),
        flags,
    );
}
fn sys_landlock_restrict_self(ruleset_fd: i32, flags: u32) usize {
    return linux.syscall2(
        .landlock_restrict_self,
        @as(usize, @bitCast(@as(isize, ruleset_fd))),
        flags,
    );
}

pub const LandlockError = error{
    /// Kernel does not implement Landlock at all (< 5.13, or CONFIG_SECURITY_
    /// LANDLOCK=n) — `landlock_create_ruleset` returned ENOSYS. Also from
    /// `initWith` when the kernel's ABI knows NONE of what the ruleset was
    /// asked to handle (e.g. network rights only, below ABI 4): there is
    /// nothing to restrict, and an empty ruleset is not a sandbox.
    NotSupported,
    /// Landlock is compiled in but disabled at boot (no "landlock" LSM) —
    /// EOPNOTSUPP.
    Disabled,
    /// A path handed to `allowPath` could not be opened.
    PathOpenFailed,
    /// The final component of a path handed to `allowPath` is a symlink.
    /// `allowPath` opens with `O_NOFOLLOW` so the tree a rule grants is the
    /// one the configuration names, not whatever a symlink — writable by
    /// anyone with write access to its parent — points at today (the A1 audit
    /// granted the whole filesystem through one `link_to_root -> /`).
    /// Resolve the link yourself and pass the target if that is what you mean.
    /// Intermediate components are still followed (`O_NOFOLLOW` applies to
    /// the last one only), so `/var/run/app` on a system where `/var/run` is
    /// a symlink keeps working.
    PathIsSymlink,
    /// A landlock syscall failed unexpectedly.
    RulesetFailed,
    /// `restrictSelf` needs PR_SET_NO_NEW_PRIVS set first (or CAP_SYS_ADMIN).
    NoNewPrivsRequired,
    /// `restrictSelfWith(.{ .tsync = true })` on a kernel below Landlock ABI 8,
    /// which cannot apply a domain to the other threads. Never degraded to a
    /// calling-thread-only restriction: the caller asked for the threads that
    /// already exist to be confined, and a silent fallback would leave them
    /// open while reporting success.
    ThreadSyncNotSupported,
};

/// Query the Landlock ABI version the running kernel supports. Returns ≥ 1 on
/// success; `error.NotSupported` on a pre-5.13 kernel and `error.Disabled` when
/// the LSM is present but off. Callers can branch on this to decide whether to
/// harden or to log-and-continue.
pub fn landlockAbiVersion() LandlockError!i32 {
    const rc = sys_landlock_create_ruleset(null, 0, landlock_create_ruleset_version);
    switch (linux.errno(rc)) {
        .SUCCESS => return @intCast(@as(isize, @bitCast(rc))),
        .NOSYS => return error.NotSupported,
        .OPNOTSUPP => return error.Disabled,
        else => return error.RulesetFailed,
    }
}

/// A Landlock ruleset under construction: create it, `allowPath` the directories
/// (or files) a server legitimately needs, then `restrictSelf`. Everything not
/// explicitly allowed becomes inaccessible for the handled access rights. The
/// ruleset's `handled` mask is intersected with what the running ABI supports,
/// so the same code degrades cleanly across kernels instead of failing with
/// EINVAL on an unknown access bit.
pub const Ruleset = struct {
    fd: i32,
    abi: i32,
    /// Handled filesystem rights after clamping to the ABI.
    handled: u64,
    /// Handled network rights after clamping (0 below ABI 4 — then no TCP
    /// port is restricted, whatever was asked; check this to log it).
    handled_net: u64 = 0,
    /// Scopes in force after clamping (0 below ABI 6).
    scoped: u64 = 0,
    /// Quiet masks in force after clamping (all 0 below ABI 10).
    quiet: Quiet = .{},

    /// Network access-right bits (UAPI `LANDLOCK_ACCESS_NET_*`: TCP from ABI
    /// 4, UDP from ABI 10). `port` in a rule is the local port for the `bind_*`
    /// rights and the remote port for the others.
    pub const access_net = struct {
        pub const bind_tcp: u64 = 1 << 0;
        pub const connect_tcp: u64 = 1 << 1;
        /// ABI 10+.
        pub const bind_udp: u64 = 1 << 2;
        /// ABI 10+. `connect` a UDP socket to the port, or send a datagram to
        /// it (whatever destination the socket already has).
        pub const connect_send_udp: u64 = 1 << 3;
        /// Both TCP rights.
        pub const tcp: u64 = bind_tcp | connect_tcp;
        /// Both UDP rights. ⚠ A first `connect` or send also binds an
        /// ephemeral source port, which needs `bind_udp` on port 0 (or a
        /// socket bound before the restriction).
        pub const udp: u64 = bind_udp | connect_send_udp;
        /// Every network right this module knows. ⚠ From ABI 10 that includes
        /// UDP: a process confined with it loses UDP, so DNS as well, unless it
        /// allows the ports. Handle `tcp` to leave UDP open.
        pub const all: u64 = tcp | udp;
    };

    /// Scope bits (UAPI `LANDLOCK_SCOPE_*`, ABI 6+). A scope needs no rule:
    /// handling it forbids the domain from reaching OUT of itself.
    pub const scope = struct {
        /// No `connect` to an abstract UNIX socket bound by a process outside
        /// this domain (the parent, an unsandboxed daemon, …).
        pub const abstract_unix_socket: u64 = 1 << 0;
        /// No signal (including the permission probe `kill(pid, 0)`) to a
        /// process outside this domain.
        pub const signal: u64 = 1 << 1;
        pub const all: u64 = abstract_unix_socket | signal;
    };

    /// Denials of these rights and scopes are not audit-logged: for `fs` and
    /// `net` only on objects marked with `quietPath` / `quietPort`, for
    /// `scoped` everywhere. Logging only: nothing is allowed or denied by it,
    /// and below ABI 10 it is dropped. Each mask is clamped to what is handled.
    pub const Quiet = struct {
        fs: u64 = 0,
        net: u64 = 0,
        scoped: u64 = 0,
    };

    /// What a ruleset handles, per kind. The filesystem default is
    /// `access.all`, as in `init()`; network rights and scopes default to
    /// NONE and are opt-in, because a server confined to its files usually
    /// still dials out (a JWKS fetch, an upstream, DNS over TCP) and the
    /// kernel would deny every connect not granted by an `allowPort`. ⚠ The
    /// same rule as for files applies: a network right that is not handled is
    /// unrestricted for every port.
    pub const Handled = struct {
        fs: u64 = access.all,
        net: u64 = 0,
        scoped: u64 = 0,
        /// ABI 10+: what a denial may stay out of the audit log for. See `Quiet`.
        quiet: Quiet = .{},

        /// Every right and scope this module knows: files, TCP and UDP ports,
        /// abstract UNIX sockets, signals. Each is clamped to the running ABI.
        pub const everything: Handled = .{ .fs = access.all, .net = access_net.all, .scoped = scope.all };
    };

    /// Filesystem access-right bits (UAPI `LANDLOCK_ACCESS_FS_*`) plus a few
    /// convenience unions for the common server shapes.
    pub const access = struct {
        pub const execute: u64 = 1 << 0;
        pub const write_file: u64 = 1 << 1;
        pub const read_file: u64 = 1 << 2;
        pub const read_dir: u64 = 1 << 3;
        pub const remove_dir: u64 = 1 << 4;
        pub const remove_file: u64 = 1 << 5;
        pub const make_char: u64 = 1 << 6;
        pub const make_dir: u64 = 1 << 7;
        pub const make_reg: u64 = 1 << 8;
        pub const make_sock: u64 = 1 << 9;
        pub const make_fifo: u64 = 1 << 10;
        pub const make_block: u64 = 1 << 11;
        pub const make_sym: u64 = 1 << 12;
        pub const refer: u64 = 1 << 13; // ABI 2+
        pub const truncate: u64 = 1 << 14; // ABI 3+
        pub const ioctl_dev: u64 = 1 << 15; // ABI 5+
        /// Connect or send to a path-named UNIX socket. Allow it with
        /// `allowPath` on the socket's directory.
        pub const resolve_unix: u64 = 1 << 16; // ABI 9+

        /// Read a file's contents and list a directory.
        pub const read_only: u64 = read_file | read_dir;
        /// Read + write + create/remove regular files (a typical data dir).
        pub const read_write: u64 = read_file | read_dir | write_file |
            make_reg | remove_file | truncate;
        /// Every filesystem right this module knows (bits 0..16). `init()`
        /// handles this set — clamped to what the running ABI understands —
        /// so that a right nobody `allowPath`s is DENIED. Landlock only ever
        /// restricts rights that are handled; a right left out of the
        /// handled mask stays unrestricted everywhere, which is why the
        /// `read_only`/`read_write` unions are for `allowPath`, never for
        /// the ruleset itself. ABI 10 and 11 add no filesystem right.
        pub const all: u64 = (1 << 17) - 1;
        /// The rights a rule on a FILE (not a directory) may carry
        /// (UAPI `ACCESS_FILE`); the rest only make sense beneath a directory.
        pub const file: u64 = execute | write_file | read_file | truncate | ioctl_dev;
    };

    /// Bits of `access` a given ABI version understands. Passing a bit the ABI
    /// does not know makes `landlock_create_ruleset` fail with EINVAL, so the
    /// handled mask must be intersected with this.
    fn accessMaskForAbi(abi: i32) u64 {
        var m: u64 = 0;
        // ABI 1: EXECUTE(0) .. MAKE_SYM(12).
        var bit: u6 = 0;
        while (bit <= 12) : (bit += 1) m |= @as(u64, 1) << bit;
        if (abi >= 2) m |= access.refer;
        if (abi >= 3) m |= access.truncate;
        if (abi >= 5) m |= access.ioctl_dev;
        if (abi >= 9) m |= access.resolve_unix;
        return m;
    }

    /// Bits of `access_net` a given ABI understands (TCP 4+, UDP 10+).
    fn netMaskForAbi(abi: i32) u64 {
        if (abi >= 10) return access_net.all;
        return if (abi >= 4) access_net.tcp else 0;
    }

    /// Bits of `scope` a given ABI understands (ABI 6+).
    fn scopeMaskForAbi(abi: i32) u64 {
        return if (abi >= 6) scope.all else 0;
    }

    /// Create a ruleset that handles — denies unless a rule re-allows —
    /// EVERY filesystem right the running kernel's Landlock ABI knows
    /// (`access.all` clamped by `accessMaskForAbi`). This is the shape a
    /// sandbox wants: `allowPath` then says what each tree may be used for,
    /// and anything not granted anywhere is refused.
    ///
    /// Why there is no argument: the earlier `init(handled)` invited passing
    /// the same `access.read_only` here and to `allowPath`, and every piece of
    /// this module's documentation did exactly that. A ruleset that handles
    /// only `read_file|read_dir` leaves the other 14 rights — write, create,
    /// unlink, mkdir, symlink, truncate, … — completely unrestricted
    /// everywhere, so a process "confined to a read-only tree" could still
    /// create and overwrite any file its DAC permissions reached (measured by
    /// the A1 audit: create/truncate/mkdir/symlink/unlink outside the
    /// allow-list all SUCCESS). `initHandling` keeps the explicit form for
    /// the rare case that genuinely wants some right left unhandled.
    pub fn init() LandlockError!Ruleset {
        return initHandling(access.all);
    }

    /// Create a ruleset that handles exactly `handled_access` (clamped to the
    /// ABI). ⚠ A right NOT in this mask is not denied anywhere — it is
    /// unrestricted, for every path, forever. Use `init()` unless you are
    /// deliberately leaving a right unrestricted (e.g. `execute` for a process
    /// that must be able to exec anything), and never pass a convenience
    /// union meant for `allowPath` here.
    pub fn initHandling(handled_access: u64) LandlockError!Ruleset {
        return initWith(.{ .fs = handled_access });
    }

    /// Create a ruleset that handles `h.fs` filesystem rights, `h.net` TCP
    /// rights and `h.scoped` scopes, each clamped to what the running ABI
    /// understands — on an older kernel the unknown part degrades to
    /// unrestricted rather than failing, and the clamped masks are left in
    /// `handled`, `handled_net` and `scoped` for the caller to log or refuse.
    /// `initWith(.everything)` is the strictest shape; then grant with
    /// `allowPath` and `allowPort`. `initExact` refuses the degradation.
    pub fn initWith(h: Handled) LandlockError!Ruleset {
        return initWithAbi(h, try landlockAbiVersion());
    }

    /// `initWith` as on a kernel of Landlock ABI `abi` (at most the running
    /// one). Apart from `initWith`, for tests that pretend an older kernel.
    fn initWithAbi(h: Handled, abi: i32) LandlockError!Ruleset {
        var attr = RulesetAttr{
            .handled_access_fs = h.fs & accessMaskForAbi(abi),
            .handled_access_net = h.net & netMaskForAbi(abi),
            .scoped = h.scoped & scopeMaskForAbi(abi),
        };
        if (abi >= 10) {
            attr.quiet_access_fs = h.quiet.fs & attr.handled_access_fs;
            attr.quiet_access_net = h.quiet.net & attr.handled_access_net;
            attr.quiet_scoped = h.quiet.scoped & attr.scoped;
        }
        // Everything asked for is newer than this kernel: the kernel would
        // answer ENOMSG (an empty ruleset), which reads as a generic failure.
        if (h.fs | h.net | h.scoped != 0 and
            attr.handled_access_fs | attr.handled_access_net | attr.scoped == 0) return error.NotSupported;
        const rc = sys_landlock_create_ruleset(&attr, attrSizeForAbi(abi), 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOSYS => return error.NotSupported,
            .OPNOTSUPP => return error.Disabled,
            else => return error.RulesetFailed,
        }
        return .{
            .fd = @intCast(@as(isize, @bitCast(rc))),
            .abi = abi,
            .handled = attr.handled_access_fs,
            .handled_net = attr.handled_access_net,
            .scoped = attr.scoped,
            .quiet = .{ .fs = attr.quiet_access_fs, .net = attr.quiet_access_net, .scoped = attr.quiet_scoped },
        };
    }

    /// `initWith`, but every requested right and scope must be enforced: a
    /// kernel whose ABI lacks any of them is `error.PartiallySupported` (and
    /// no ruleset is left open), never a quieter sandbox than the one asked
    /// for. For a service that must not start half-confined. A right this
    /// module does not know (a bit outside `access.all`) also gives
    /// `PartiallySupported`.
    pub fn initExact(h: Handled) (LandlockError || error{PartiallySupported})!Ruleset {
        var r = try initWith(h);
        if (r.handled != h.fs or r.handled_net != h.net or r.scoped != h.scoped) {
            r.deinit();
            return error.PartiallySupported;
        }
        return r;
    }

    /// Allow `allowed_access` on everything beneath `path` (a directory or a
    /// single file). The access is clamped to the ruleset's handled set — you
    /// cannot allow a right the ruleset does not deny in the first place —
    /// and, for a file, to `access.file` (the kernel refuses a file rule with
    /// directory rights, so `access.read_only` on a file grants `read_file`).
    /// When nothing is left the call is a no-op, as `allowPort`'s: the path
    /// stays denied for every handled right.
    pub fn allowPath(self: *Ruleset, path: [*:0]const u8, allowed_access: u64) LandlockError!void {
        return self.addPathRule(path, allowed_access, 0);
    }

    /// Mark everything beneath `path` as quiet: a denial there of a right in
    /// `Handled.quiet.fs` is not audit-logged. Grants nothing. A no-op when
    /// `quiet.fs` is empty, as it is below ABI 10 (the kernel refuses such a
    /// rule). Same path rules as `allowPath` (a symlink is refused).
    pub fn quietPath(self: *Ruleset, path: [*:0]const u8) LandlockError!void {
        return self.addPathRule(path, 0, landlock_add_rule_quiet);
    }

    fn addPathRule(self: *Ruleset, path: [*:0]const u8, allowed_access: u64, flags: u32) LandlockError!void {
        // O_PATH|O_CLOEXEC: we only need a handle to name the tree, not to
        // read it. O_NOFOLLOW: the rule must attach to what the configuration
        // names, not to a symlink's current target (see `PathIsSymlink`).
        const ofd = linux.open(path, .{ .PATH = true, .CLOEXEC = true, .NOFOLLOW = true, .DIRECTORY = false }, 0);
        if (linux.errno(ofd) != .SUCCESS) return error.PathOpenFailed;
        const parent_fd: i32 = @intCast(@as(isize, @bitCast(ofd)));
        defer _ = linux.close(parent_fd);
        // With O_NOFOLLOW an O_PATH open of a symlink SUCCEEDS and refers to
        // the link itself; refuse it by name rather than let the kernel's
        // add_rule report an opaque failure.
        var st: linux.Statx = undefined;
        const at_empty_path: u32 = 0x1000; // AT_EMPTY_PATH: operate on `parent_fd` itself
        if (linux.errno(linux.statx(parent_fd, "", at_empty_path, .{ .TYPE = true }, &st)) != .SUCCESS) return error.PathOpenFailed;
        if (linux.S.ISLNK(st.mode)) return error.PathIsSymlink;

        const scope_mask: u64 = if (linux.S.ISDIR(st.mode)) std.math.maxInt(u64) else access.file;
        const allowed = allowed_access & self.handled & scope_mask;
        if (flags == 0 and allowed == 0) return;
        if (flags != 0 and self.quiet.fs == 0) return;
        const attr = PathBeneathAttr{
            .allowed_access = allowed,
            .parent_fd = parent_fd,
        };
        const rc = sys_landlock_add_rule(self.fd, landlock_rule_path_beneath, &attr, flags);
        if (linux.errno(rc) != .SUCCESS) return error.RulesetFailed;
    }

    /// Allow `allowed_access` (`access_net` bits) on TCP or UDP `port` (the
    /// bits say which): the local port for the `bind_*` rights, the remote
    /// port for the others. Port 0 with a `bind_*` right allows binding to a
    /// kernel-chosen ephemeral port. The access is clamped to `handled_net`;
    /// when nothing is left — a kernel below ABI 4 (UDP: 10), or a ruleset that does not handle these rights — there is
    /// nothing to re-allow and the call is a no-op, because no port is
    /// restricted in the first place (`handled_net` says so).
    pub fn allowPort(self: *Ruleset, port: u16, allowed_access: u64) LandlockError!void {
        const allowed = allowed_access & self.handled_net;
        if (allowed == 0) return;
        const attr = NetPortAttr{ .allowed_access = allowed, .port = port };
        const rc = sys_landlock_add_rule(self.fd, landlock_rule_net_port, &attr, 0);
        if (linux.errno(rc) != .SUCCESS) return error.RulesetFailed;
    }

    /// Mark `port` as quiet: a denial on it of a right in `Handled.quiet.net`
    /// is not audit-logged. Grants nothing. A no-op when `quiet.net` is empty,
    /// as it is below ABI 10.
    pub fn quietPort(self: *Ruleset, port: u16) LandlockError!void {
        if (self.quiet.net == 0) return;
        const attr = NetPortAttr{ .allowed_access = 0, .port = port };
        const rc = sys_landlock_add_rule(self.fd, landlock_rule_net_port, &attr, landlock_add_rule_quiet);
        if (linux.errno(rc) != .SUCCESS) return error.RulesetFailed;
    }

    /// `landlock_restrict_self` flags (UAPI `LANDLOCK_RESTRICT_SELF_*`).
    pub const RestrictFlags = packed struct(u32) {
        /// ABI 7+: do not audit-log denials from this thread and its children
        /// while they run the same executable (script interpreters). Dropped
        /// on an older kernel — it only changes logging.
        log_same_exec_off: bool = false,
        /// ABI 7+: audit-log denials after an `execve` too. Dropped on an
        /// older kernel.
        log_new_exec_on: bool = false,
        /// ABI 7+: do not audit-log denials from nested domains created later.
        /// Dropped on an older kernel.
        log_subdomains_off: bool = false,
        /// ABI 8+: apply the domain to EVERY thread of the process atomically,
        /// not only the calling thread; when the caller has no-new-privs, the
        /// kernel sets it on the sibling threads too. NOT dropped on an older
        /// kernel: `error.ThreadSyncNotSupported`.
        tsync: bool = false,
        /// Set no-new-privs on the calling thread (with `tsync`, on all) as
        /// part of the restriction, only if it succeeds; no `noNewPrivs()`
        /// call before is needed. The kernel does this from ABI 11. Below, it
        /// is never dropped: a thread that already has no-new-privs goes on,
        /// otherwise `error.NoNewPrivsRequired` and nothing is restricted.
        no_new_privs: bool = false,
        _: u27 = 0,
    };

    /// The flags word `restrictSelfWith` hands the kernel for `abi`: logging
    /// flags the ABI predates are dropped, `tsync` below ABI 8 is an error.
    fn restrictFlagsForAbi(abi: i32, flags: RestrictFlags) LandlockError!u32 {
        var f = flags;
        if (f.tsync and abi < 8) return error.ThreadSyncNotSupported;
        if (abi < 7) {
            f.log_same_exec_off = false;
            f.log_new_exec_on = false;
            f.log_subdomains_off = false;
        }
        return @bitCast(f);
    }

    /// Enforce the ruleset on the CALLING THREAD and everything it later
    /// forks/spawns. Irreversible. Requires PR_SET_NO_NEW_PRIVS (call
    /// `noNewPrivs()` first) unless the process holds `CAP_SYS_ADMIN`.
    ///
    /// ⚠ Per-thread, like the prctl-form seccomp install. A worker spawned
    /// before this call stays unconfined (measured: main thread EACCES,
    /// pre-existing worker SUCCESS on the same path). Restrict before spawning
    /// workers, or use `restrictSelfAllThreads` on a kernel with ABI 8+.
    pub fn restrictSelf(self: *Ruleset) LandlockError!void {
        return self.restrictSelfWith(.{});
    }

    /// `restrictSelf` with flags; see `RestrictFlags` for what each one does
    /// and how it degrades.
    pub fn restrictSelfWith(self: *Ruleset, flags: RestrictFlags) LandlockError!void {
        var f = flags;
        if (f.no_new_privs and self.abi < 11) {
            const has = linux.prctl(@backingInt(linux.PR.GET_NO_NEW_PRIVS), 0, 0, 0, 0);
            if (linux.errno(has) != .SUCCESS or has != 1) return error.NoNewPrivsRequired;
            f.no_new_privs = false;
        }
        const word = try restrictFlagsForAbi(self.abi, f);
        const rc = sys_landlock_restrict_self(self.fd, word);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .PERM => return error.NoNewPrivsRequired,
            else => return error.RulesetFailed,
        }
    }

    /// Enforce the ruleset on every thread of the process at once
    /// (`LANDLOCK_RESTRICT_SELF_TSYNC`, ABI 8+) — the Landlock counterpart of
    /// `seccomp.installTsync`, for hardening that happens after workers exist.
    /// The sibling threads also get no-new-privs when the caller has it
    /// (UAPI: only then).
    /// `error.ThreadSyncNotSupported` below ABI 8, never a silent fallback to
    /// the calling thread.
    pub fn restrictSelfAllThreads(self: *Ruleset) LandlockError!void {
        return self.restrictSelfWith(.{ .tsync = true });
    }

    /// Close the ruleset fd. Safe (and expected) to call after `restrictSelf` —
    /// enforcement persists once applied; the fd only matters during building.
    /// Idempotent: the fd is set to -1 afterwards, so a second call (a `defer`
    /// plus an explicit call) cannot close an unrelated descriptor that reused
    /// the number. Later `allowPath`/`restrictSelf` report `RulesetFailed`
    /// (EBADF). A by-value copy of a live `Ruleset` still owns the same fd —
    /// do not copy one and deinit both.
    pub fn deinit(self: *Ruleset) void {
        _ = linux.close(self.fd);
        self.fd = -1;
    }
};

/// Convenience alias so callers can write `sandbox.Landlock`.
pub const Landlock = Ruleset;

// ── 5. seccomp-bpf (syscall allow-list) ────────────────────────────────────────

/// One classic-BPF instruction — `struct sock_filter`, 8 bytes, fixed layout.
pub const SockFilter = extern struct {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
};

/// `struct sock_fprog` — the (len, filter*) pair handed to the kernel.
const SockFprog = extern struct {
    len: u16,
    filter: [*]const SockFilter,
};

/// Classic-BPF opcode building blocks (`<linux/bpf_common.h>` values). A `code`
/// is an OR of an instruction class with a size/mode or a jump op/source.
pub const bpf = struct {
    // class
    pub const ld: u16 = 0x00; // load into accumulator
    pub const alu: u16 = 0x04; // arithmetic/logic on the accumulator
    pub const jmp: u16 = 0x05; // conditional jump
    pub const ret: u16 = 0x06; // return an action
    // load size / mode
    pub const w: u16 = 0x00; // 32-bit word
    pub const abs: u16 = 0x20; // fixed offset into the seccomp_data struct
    // jump op / source
    pub const jeq: u16 = 0x10; // A == k
    pub const jgt: u16 = 0x20; // A > k (unsigned)
    pub const jge: u16 = 0x30; // A >= k (unsigned)
    pub const k: u16 = 0x00; // constant operand
    pub const ja: u16 = 0x00; // unconditional jump by `k` instructions (u32, unlike jt/jf)
    // ALU op
    pub const and_: u16 = 0x50; // A = A & k

    pub fn stmt(code: u16, imm: u32) SockFilter {
        return .{ .code = code, .jt = 0, .jf = 0, .k = imm };
    }
    pub fn jump(code: u16, imm: u32, jt: u8, jf: u8) SockFilter {
        return .{ .code = code, .jt = jt, .jf = jf, .k = imm };
    }
};

/// The kernel's `AUDIT_ARCH_*` token for the target — `EM_<arch>` OR'd with the
/// 64-bit and little-endian flags. Computed clean-room from the UAPI (audit.h /
/// elf.h EM numbers) rather than via `std.os.linux.AUDIT.ARCH`, whose enum body
/// is unbuildable in this std (a bad `elf.EM.FRV` member). The seccomp filter
/// checks `seccomp_data.arch` against this so a syscall entered through a
/// FOREIGN ABI's entry point cannot alias an allowed number: on x86-64 the
/// i386 `int $0x80` entry reports `AUDIT_ARCH_I386`, where nr 39 is `mkdir`
/// while the allow-listed x86-64 nr 39 is `getpid` (measured: without the
/// guard a getpid-only filter created a directory). NB the x32 ABI is NOT
/// what this guard stops — x32 reports `AUDIT_ARCH_X86_64` too; what stops it
/// is default-deny, because an x32 number carries `__X32_SYSCALL_BIT`
/// (0x40000000) and so never equals a bare allow-listed `nr`.
const audit_arch: u32 = blk: {
    const bit64: u32 = 0x8000_0000;
    const le: u32 = 0x4000_0000;
    break :blk switch (builtin.cpu.arch) {
        .x86_64 => 62 | bit64 | le,
        .aarch64 => 183 | bit64 | le,
        .x86 => 3 | le,
        .arm => 40 | le,
        .riscv64 => 243 | bit64 | le,
        .powerpc64le => 21 | bit64 | le,
        .s390x => 22 | bit64,
        .mips64el => 8 | bit64 | le,
        .loongarch64 => 258 | bit64 | le,
        else => @compileError("sandbox: add this arch's AUDIT_ARCH value for the seccomp arch guard"),
    };
};

pub const seccomp = struct {
    /// What the kernel does to a syscall that is NOT on the allow-list.
    pub const Action = union(enum) {
        /// SIGSYS-kill the whole process (the safe default for a hard sandbox).
        kill_process,
        /// SIGSYS-kill only the offending thread.
        kill_thread,
        /// Let the call return `-errno` instead of running — softer, lets a
        /// program feature-probe without dying. Common choice: EPERM. Must
        /// be in `1..4095`: `0` would make a DENIED syscall return 0, i.e.
        /// report success to the caller (`build` refuses it with
        /// `error.InvalidErrno`), and the kernel clamps anything above 4095
        /// to 4095, so a larger value is a mistake, not an errno.
        errno: u16,
        /// Raise SIGSYS so a handler can decide (used by tracing sandboxes).
        trap,
        /// Let the call run and write an audit record (`SECCOMP_RET_LOG`,
        /// Linux 4.14+). As the deny action of an allow-list it is the
        /// profiling mode: nothing breaks, and the audit log names every
        /// syscall the list would have refused.
        log,
        /// Suspend the calling thread and hand the call to a supervisor that holds
        /// the listener descriptor (`SECCOMP_RET_USER_NOTIF`, Linux 5.0+). Install
        /// with `installListener`, supervise with `notify`. Without a listener
        /// (a filter installed by `install`) the call fails with `ENOSYS`.
        user_notif,
        /// Let the call run. Only meaningful as a `Rule.action`, or as the
        /// `buildRules` default of a deny-list; `build`/`buildWx` refuse it as
        /// a deny action (`error.InvalidAction`) — it would deny nothing.
        allow,
    };

    // seccomp_data field offsets — the "packet" the filter inspects.
    const off_nr = @offsetOf(linux.SECCOMP.data, "nr");
    const off_arch = @offsetOf(linux.SECCOMP.data, "arch");

    /// Low/high 32-bit half of a 64-bit `seccomp_data.argN` field, endian-
    /// aware: classic BPF only has 32-bit loads, so a 64-bit syscall argument
    /// needs two `ld [k]` instructions, and which half is "low" swaps on a
    /// big-endian target (this module's arch table includes s390x). See
    /// `std.os.linux.SECCOMP`'s doc comment for the same point made against
    /// OpenSSH's filter.
    fn argHalves(comptime field: []const u8) struct { lo: u32, hi: u32 } {
        const base = @offsetOf(linux.SECCOMP.data, field);
        return switch (builtin.cpu.arch.endian()) {
            .little => .{ .lo = base, .hi = base + 4 },
            .big => .{ .lo = base + 4, .hi = base },
        };
    }
    const arg2 = argHalves("arg2"); // mmap/mprotect/pkey_mprotect: (ptr, len, prot, ...)

    // Return-action words (UAPI SECCOMP_RET_*).
    const ret_allow = linux.SECCOMP.RET.ALLOW;
    const ret_kill_process = linux.SECCOMP.RET.KILL_PROCESS;
    const ret_kill_thread = linux.SECCOMP.RET.KILL_THREAD;
    const ret_errno = linux.SECCOMP.RET.ERRNO;
    const ret_trap = linux.SECCOMP.RET.TRAP;
    const ret_log = linux.SECCOMP.RET.LOG;
    const ret_user_notif = linux.SECCOMP.RET.USER_NOTIF;
    const ret_data_mask = linux.SECCOMP.RET.DATA;

    fn actionWord(a: Action) u32 {
        return switch (a) {
            .kill_process => ret_kill_process,
            .kill_thread => ret_kill_thread,
            .errno => |e| ret_errno | (@as(u32, e) & ret_data_mask),
            .trap => ret_trap,
            .log => ret_log,
            .user_notif => ret_user_notif,
            .allow => ret_allow,
        };
    }

    pub const BuildError = Allocator.Error || error{
        /// More than 255 allowed syscalls — a single JEQ's jump offset (`jt`)
        /// is a u8, so the allow-list cannot be encoded in this flat shape.
        /// (Split into ranges / a binary search if you ever hit this.)
        TooManySyscalls,
        /// An `Action.errno` outside `1..4095` — see `Action.errno`.
        InvalidErrno,
        /// `.allow` as the deny action of `build`/`buildWx`, or as `buildWx`'s
        /// W^X action — a filter whose deny case allows is a no-op.
        InvalidAction,
        /// A `Rule` with more than `max_rule_conditions` conditions, an
        /// `ArgCmp.arg` above 5, or a `.u32` condition whose `value`/`mask`
        /// does not fit 32 bits.
        InvalidRule,
        /// More than `max_rules` rules.
        TooManyRules,
        /// The compiled program would exceed the kernel's 4096 instructions
        /// (`BPF_MAXINSNS`), which `install` would refuse anyway.
        ProgramTooLong,
        /// `Options.i386` on a host other than x86-64.
        UnsupportedArch,
    };

    /// The largest errno the kernel will hand back through `SECCOMP_RET_ERRNO`
    /// (`SECCOMP_RET_DATA` is 16 bits, but errnos are `< 4096` and the kernel
    /// clamps the value there).
    pub const max_errno: u16 = 4095;

    fn validateAction(a: Action) BuildError!void {
        switch (a) {
            .errno => |e| if (e == 0 or e > max_errno) return error.InvalidErrno,
            else => {},
        }
    }

    /// `validateAction` for a deny case: also refuses `.allow`.
    fn validateDeny(a: Action) BuildError!void {
        if (a == .allow) return error.InvalidAction;
        try validateAction(a);
    }

    /// `SECCOMP_GET_ACTION_AVAIL` (UAPI seccomp.h, operation 2).
    const seccomp_get_action_avail: u32 = 2;

    /// True when the running kernel knows `a` (`SECCOMP_GET_ACTION_AVAIL`).
    /// An action the kernel does not know is not refused at install time — it
    /// behaves as `KILL_PROCESS` when it fires — so a program that uses `.log`
    /// on a pre-4.14 kernel checks this first.
    pub fn actionAvailable(a: Action) bool {
        const word: u32 = actionWord(a) & ~@as(u32, ret_data_mask);
        const rc = linux.syscall3(.seccomp, seccomp_get_action_avail, 0, @intFromPtr(&word));
        return linux.errno(rc) == .SUCCESS;
    }

    /// True when this kernel can install a seccomp-bpf filter at all
    /// (`CONFIG_SECCOMP_FILTER`, and the `seccomp(2)` syscall). Probed with
    /// `SECCOMP_GET_ACTION_AVAIL`, which needs no privilege and changes
    /// nothing. Callers — and this module's own tests — use it to decide UP
    /// FRONT whether a filter can exist; a failing `install` after this said
    /// yes is then a real failure, never something to skip past. The probe
    /// exists since Linux 4.14: on 3.17--4.13 filters work but this says
    /// false -- the module's floor is 4.14 (also for `.kill_process`, `.log`).
    pub fn available() bool {
        const action: u32 = ret_kill_process;
        const rc = linux.syscall3(.seccomp, seccomp_get_action_avail, 0, @intFromPtr(&action));
        return linux.errno(rc) == .SUCCESS;
    }

    pub const InstallError = error{
        /// The kernel refused the filter for another reason: an empty or
        /// over-long program, a program it rejects (EINVAL), no
        /// CONFIG_SECCOMP_FILTER, out of memory.
        SeccompFailed,
        /// EACCES: neither `PR_SET_NO_NEW_PRIVS` (call `noNewPrivs()` first)
        /// nor `CAP_SYS_ADMIN`.
        NoNewPrivsRequired,
    };

    /// Build a classic-BPF program that ALLOWS exactly the syscalls in `allowed`
    /// and applies `on_deny` to everything else. Layout:
    ///
    ///   ld  arch                     ; reject a foreign syscall ABI outright —
    ///   jeq <this arch> → +1         ;   a mismatched arch means the `nr`
    ///   ret KILL_PROCESS             ;   numbers below would be meaningless
    ///   ld  nr
    ///   jeq nr₀ → ALLOW              ; one compare per allowed syscall, each
    ///   jeq nr₁ → ALLOW             ;   jumping forward to the ALLOW leaf
    ///   …
    ///   ret <deny action>            ; fell through — not on the list
    ///   ret ALLOW
    ///
    /// The arch guard is critical: on x86-64 the x32 ABI reuses `nr` values, so
    /// a filter that skips the arch check can be bypassed. Denied arch is always
    /// KILL, independent of `on_deny`. Caller owns the returned slice.
    pub fn build(gpa: Allocator, allowed: []const linux.SYS, on_deny: Action) BuildError![]SockFilter {
        if (allowed.len > 255) return error.TooManySyscalls;
        try validateDeny(on_deny);
        const m: u8 = @intCast(allowed.len);

        var list: std.ArrayList(SockFilter) = .empty;
        errdefer list.deinit(gpa);
        // 3 (arch guard) + 1 (ld nr) + m compares + 2 leaves — known up front.
        try list.ensureTotalCapacityPrecise(gpa, 6 + allowed.len);

        // Arch check.
        try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_arch));
        try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, audit_arch, 1, 0));
        try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, ret_kill_process));

        // Load the syscall number.
        try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_nr));

        // One JEQ per allowed nr. For the j-th compare (0-based), the ALLOW leaf
        // sits `m - j` instructions ahead (m-1-j remaining compares + the deny
        // leaf), so jt = m - j, jf = 0 (fall through to the next compare).
        for (allowed, 0..) |sysno, j| {
            const jt: u8 = @intCast(m - @as(u8, @intCast(j)));
            const nr: u32 = @intCast(@backingInt(sysno));
            try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, nr, jt, 0));
        }

        // Deny leaf (no match), then the ALLOW leaf the matches jump to.
        try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, actionWord(on_deny)));
        try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, ret_allow));

        return list.toOwnedSlice(gpa);
    }

    /// Install a built program with `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)`.
    /// Requires `noNewPrivs()` to have run first (or CAP_SYS_ADMIN). Irreversible
    /// and inherited across fork/execve. This form only filters the calling
    /// thread — exactly what a single-threaded startup path wants, but a
    /// no-op for any worker thread already running. See `installTsync` for
    /// the `seccomp(2)` + `TSYNC` form that also covers those.
    pub fn install(prog: []const SockFilter) InstallError!void {
        if (prog.len == 0 or prog.len > std.math.maxInt(u16)) return error.SeccompFailed;
        const fprog = SockFprog{ .len = @intCast(prog.len), .filter = prog.ptr };
        const rc = linux.prctl(
            @backingInt(linux.PR.SET_SECCOMP),
            linux.SECCOMP.MODE.FILTER,
            @intFromPtr(&fprog),
            0,
            0,
        );
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES => return error.NoNewPrivsRequired,
            else => return error.SeccompFailed,
        }
    }

    pub const TsyncError = error{
        /// `seccomp(2)` failed outright — decoded as a normal negative errno
        /// (bad program, no `PR_SET_NO_NEW_PRIVS`/`CAP_SYS_ADMIN`, kernel
        /// lacks `CONFIG_SECCOMP_FILTER`, and so on).
        SeccompFailed,
        /// `TSYNC` could not synchronize the filter onto every thread of the
        /// process. Per `seccomp(2)`, on *this specific* failure the return
        /// value is not a negated errno at all — it is the positive tid of
        /// the first thread the sync failed for (typically because that
        /// thread hasn't set `no_new_privs` and the process lacks
        /// `CAP_SYS_ADMIN`). `linux.errno()` only decodes values in
        /// `(-4096, 0)` as an error, so a positive tid reads as `.SUCCESS` to
        /// a caller that reuses `install`'s plain error check — that
        /// mis-check is exactly the bug this variant exists to prevent.
        /// The filter is then installed on NO thread, the caller's included.
        ThreadSyncFailed,
        /// EACCES: the calling thread has neither `PR_SET_NO_NEW_PRIVS` nor
        /// `CAP_SYS_ADMIN`.
        NoNewPrivsRequired,
    };

    /// Install `prog` via the `seccomp(2)` syscall (not `prctl`) with
    /// `SECCOMP_FILTER_FLAG_TSYNC`, applying it to every thread of the
    /// calling process — not just the caller — in one atomic step. Use this
    /// instead of `install()` once the process is already multi-threaded by
    /// the time it hardens; `install()`'s prctl form only ever affects the
    /// calling thread, leaving any worker spawned earlier unfiltered. Every
    /// thread still needs `PR_SET_NO_NEW_PRIVS` set (do it before spawning
    /// workers) or `CAP_SYS_ADMIN`, or the sync fails for that thread.
    pub fn installTsync(prog: []const SockFilter) TsyncError!void {
        if (prog.len == 0 or prog.len > std.math.maxInt(u16)) return error.SeccompFailed;
        const fprog = SockFprog{ .len = @intCast(prog.len), .filter = prog.ptr };
        const rc = linux.syscall3(
            .seccomp,
            linux.SECCOMP.SET_MODE_FILTER,
            linux.SECCOMP.FILTER_FLAG.TSYNC,
            @intFromPtr(&fprog),
        );
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES => return error.NoNewPrivsRequired,
            else => return error.SeccompFailed,
        }
        // See ThreadSyncFailed: a nonzero-but-not-decoded-as-errno return
        // here is the tid of the first thread whose sync failed, not proof
        // of success.
        if (rc != 0) return error.ThreadSyncFailed;
    }

    /// User-notification supervision (`Action.user_notif`): receive, answer,
    /// inject descriptors, read the target's memory. See `notify.zig` for the
    /// race rules.
    pub const notify = @import("notify.zig");

    pub const ListenerError = error{
        /// `seccomp(2)` failed (bad program, no `CONFIG_SECCOMP_FILTER`, kernel
        /// older than 5.0, a flag the kernel does not know).
        SeccompFailed,
        /// EACCES: neither `PR_SET_NO_NEW_PRIVS` nor `CAP_SYS_ADMIN`.
        NoNewPrivsRequired,
        /// `Options.tsync`: the filter could not be put on every thread (one of
        /// them has its own filter that the new one would have to stack on, or
        /// lacks `no_new_privs`). It is installed on NO thread and no
        /// listener exists.
        ThreadSyncFailed,
        /// EBUSY: this thread's filter chain already has a listener (the kernel
        /// allows one per chain and refuses a second).
        ListenerExists,
    } || notify.SizeError;

    pub const ListenerOptions = struct {
        /// Put the filter on every thread of the process (`TSYNC`, with
        /// `TSYNC_ESRCH` so that a failure is reported as an error and not as a
        /// positive tid in place of the descriptor).
        tsync: bool = false,
        /// `WAIT_KILLABLE_RECV` (Linux 5.19): once the supervisor has received
        /// the notification, the target's wait ends only with the answer or a
        /// fatal signal; a handled signal waits for the answer instead of
        /// ending the call with `EINTR`. Without it the target may restart a
        /// call whose effect the supervisor has already carried out. Signals
        /// before the notification is received interrupt as usual. A kernel
        /// without the flag refuses the install.
        killable_recv: bool = false,
    };

    /// Install `prog` (built with `build`/`buildRules` whose deny or rule action
    /// is `.user_notif`) and return the notifier of this filter
    /// (`SECCOMP_FILTER_FLAG_NEW_LISTENER`). Irreversible, needs
    /// `PR_SET_NO_NEW_PRIVS` like `install`. The calling thread is a target from
    /// now on: it must not be the one that answers (rule 6 of `notify`); pass
    /// the descriptor to a supervisor that was forked before, or take it with
    /// `Notifier.takeFrom`.
    pub fn installListener(prog: []const SockFilter, options: ListenerOptions) ListenerError!notify.Notifier {
        if (prog.len == 0 or prog.len > std.math.maxInt(u16)) return error.SeccompFailed;
        // The struct sizes are checked BEFORE the irreversible install.
        const sizes = try notify.checkedSizes();
        const fprog = SockFprog{ .len = @intCast(prog.len), .filter = prog.ptr };
        var flags: u32 = linux.SECCOMP.FILTER_FLAG.NEW_LISTENER;
        if (options.tsync) flags |= linux.SECCOMP.FILTER_FLAG.TSYNC | linux.SECCOMP.FILTER_FLAG.TSYNC_ESRCH;
        if (options.killable_recv) flags |= notify.FILTER_FLAG_WAIT_KILLABLE_RECV;
        const rc = linux.syscall3(.seccomp, linux.SECCOMP.SET_MODE_FILTER, flags, @intFromPtr(&fprog));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .ACCES => return error.NoNewPrivsRequired,
            .SRCH => return error.ThreadSyncFailed,
            .BUSY => return error.ListenerExists,
            else => return error.SeccompFailed,
        }
        return .{ .fd = @intCast(rc), .sizes = sizes };
    }

    /// Candidate syscall names for a generic non-blocking network server's hot
    /// loop. Filtered at comptime by `@hasField` so the list stays valid across
    /// architectures that spell (or omit) some of these differently. This is a
    /// **starting point** — profile your own binary (e.g. `strace -f -c`) and
    /// trim or extend it; too tight bricks the process, too loose defeats the
    /// purpose. Deliberately excludes execve/fork/ptrace/mount/etc.
    const default_names = [_][:0]const u8{
        // core I/O
        "read",            "write",        "readv",           "writev",
        "pread64",         "pwrite64",     "recvfrom",        "sendto",
        "recvmsg",         "sendmsg",      "sendmmsg",        "recvmmsg",
        // socket lifecycle (accept only; server already bound/listened)
        "accept",          "accept4",      "shutdown",        "getsockname",
        "getpeername",     "getsockopt",   "setsockopt",
        // fd lifecycle
             "close",
        "dup",             "dup2",         "dup3",            "fcntl",
        // syscall 262 is spelled `newfstatat` on some arches' tables and
        // `fstatat64` on others (x86-64 in std) — list both so the intent
        // ("stat by path") survives `@hasField`'s silent filter.
        "fstat",           "newfstatat",   "fstatat64",       "statx",
        "lseek",           "pipe2",        "eventfd2",
        // readiness / timers
               "epoll_create1",
        "epoll_ctl",       "epoll_wait",   "epoll_pwait",     "poll",
        "ppoll",           "pselect6",     "timerfd_create",  "timerfd_settime",
        "timerfd_gettime",
        // scheduling / sync
        "futex",        "sched_yield",     "restart_syscall",
        "membarrier",      "nanosleep",    "clock_nanosleep",
        // time / entropy
        "clock_gettime",
        "gettimeofday",    "getrandom",
        // memory
           "mmap",            "munmap",
        "mremap",          "mprotect",     "madvise",         "brk",
        // signals
        "rt_sigreturn",    "rt_sigaction", "rt_sigprocmask",  "sigaltstack",
        // process identity / exit
        "getpid",          "gettid",       "getuid",          "getgid",
        "geteuid",         "getegid",      "exit",            "exit_group",
        // ⚠ Reaches other processes: any tgid of the same uid (a sibling
        // worker, a supervisor) can be signalled, SIGKILL included -- the
        // list keeps it because `abort`/`raise` and thread cancellation use
        // it on the caller's own threads. Narrow it with `buildRules`
        // (`arg = 0, .eq, .u32, value = getpid()`), or add Landlock's
        // `scope.signal` for processes outside the domain.
        "tgkill",
        // Audit S11: calls a libc or language runtime makes on its own, which
        // killed a process under this list. Each checked for grant: none
        // reaches beyond the process's own state or an fd it already holds.
        "rseq", // registers the calling thread's restartable-sequence area
        "set_robust_list", // the calling thread's robust-futex list head
        "getdents64", // reads a directory fd already held; opens nothing
        "epoll_pwait2", // epoll_pwait with a timespec timeout
        "clock_getres",
        "sched_getaffinity", // read-only
        "getrusage", // self/children/thread usage, read-only
        "uname", // discloses the kernel release; grants nothing
        "sysinfo", // discloses RAM/uptime/load; grants nothing
        "close_range", // closes (or marks CLOEXEC) the caller's own fds
        "faccessat2", // path probe; `newfstatat`/`statx` above already reveal as much
        "rt_sigtimedwait", // waits for the caller's own pending signals
        // Deliberately NOT added although the audit listed them: `prlimit64`
        // sets limits of OTHER same-uid processes too, and both it and
        // `setrlimit` let sandboxed code raise a soft limit this module's
        // `limit*` helpers lowered before the filter went on. That is a new
        // grant; a binary that needs getrlimit adds `prlimit64` itself.
    };

    /// The default network-server allow-list, resolved to concrete `linux.SYS`
    /// values for the target arch at comptime (names the arch lacks are dropped).
    pub const default_allowlist: []const linux.SYS = blk: {
        var arr: [default_names.len]linux.SYS = undefined;
        var n: usize = 0;
        for (default_names) |name| {
            if (@hasField(linux.SYS, name)) {
                arr[n] = @field(linux.SYS, name);
                n += 1;
            }
        }
        const final = arr[0..n].*;
        break :blk &final;
    };

    /// Build the default allow-list program. Caller owns + frees the slice.
    pub fn buildDefault(gpa: Allocator, on_deny: Action) BuildError![]SockFilter {
        return build(gpa, default_allowlist, on_deny);
    }

    // ── W^X preset (argument-filtered mmap/mprotect/pkey_mprotect) ──────────

    /// `PROT_WRITE` / `PROT_EXEC` (UAPI `mman-common.h`). Identical bit values
    /// on every Linux arch — like the `prctl`/`seccomp` constants already
    /// hardcoded in this file, these are clean-room from the merger-doctrine
    /// UAPI, not std's per-arch `linux.PROT` packed-struct shape (whose field
    /// order isn't a stable ABI contract to lean on inside a BPF program).
    const prot_write: u32 = 0x2;
    const prot_exec: u32 = 0x4;
    const prot_write_exec: u32 = prot_write | prot_exec;

    /// A syscall the W^X preset gives an extra check to: mmap/mprotect/
    /// pkey_mprotect all share the shape `(ptr, len, int prot, ...)`, so
    /// their protection flags sit at `arg2` on every arch.
    const WxRule = struct { sysno: linux.SYS, mask: u32 };

    /// Instructions per W^X block (the 9-instruction shape `buildWx` emits).
    pub const wx_block_len: usize = 9;

    const wx_names = [_][:0]const u8{ "mmap", "mprotect", "pkey_mprotect" };

    /// W^X-guarded syscalls present on this arch's `linux.SYS`
    /// (`pkey_mprotect`, Linux 4.9+, isn't modelled for every arch), built the
    /// same comptime-filtered way as `default_allowlist`.
    const wx_arg_rules: []const WxRule = blk: {
        var arr: [wx_names.len]WxRule = undefined;
        var n: usize = 0;
        for (wx_names) |name| {
            if (@hasField(linux.SYS, name)) {
                arr[n] = .{ .sysno = @field(linux.SYS, name), .mask = prot_write_exec };
                n += 1;
            }
        }
        const final = arr[0..n].*;
        break :blk &final;
    };

    fn containsSyscall(list: []const linux.SYS, needle: linux.SYS) bool {
        for (list) |s| if (s == needle) return true;
        return false;
    }

    /// Build an allow-list program identical in shape to `build`, except that
    /// any of `{mmap, mprotect, pkey_mprotect}` present in `allowed` gets an
    /// extra, self-contained argument check on its `prot` (`arg2`) *before*
    /// the plain nr dispatch below ever sees it: if `PROT_WRITE` and
    /// `PROT_EXEC` are BOTH set, the call is denied via `wx_action` —
    /// independent of `on_deny`, the same way an arch mismatch is always
    /// `KILL_PROCESS` regardless of the caller's chosen deny action, because
    /// W^X is a hard invariant here, not a soft "missed the allow-list" case.
    /// A syscall not in `allowed` at all gets no special treatment — it falls
    /// through to the plain deny leaf like any other unlisted nr, exactly as
    /// in `build`. `wx_action = .log` is the profiling form: a W|X request is
    /// audit-logged and RUNS — the guard is then not enforced.
    ///
    /// Two correctness points that are easy to get wrong in a BPF W^X filter:
    ///  - The check is a **bitmask test**, not an equality: `prot ==
    ///    (WRITE|EXEC)` would miss `READ|WRITE|EXEC`. `(prot & (WRITE|EXEC))
    ///    == (WRITE|EXEC)` catches the combination regardless of what other
    ///    bits ride along (implemented as an ALU `AND` then a `JEQ`).
    ///  - `prot` is a 64-bit seccomp argument register but classic BPF only
    ///    compares 32-bit words, so both halves are checked: the low 32 bits
    ///    against the mask, and the high 32 bits against zero. PROT_* flags
    ///    fit in the low word, but a raw syscall (bypassing libc's normal
    ///    int-argument zero-extension) can put anything in the high half of
    ///    the register the kernel reads as `prot`; a filter that inspects
    ///    only the low word is checking a different, attacker-controlled
    ///    64-bit value than the one it thinks it is. A non-zero high word is
    ///    treated as a violation here (fail closed), never silently ignored.
    pub fn buildWx(gpa: Allocator, allowed: []const linux.SYS, on_deny: Action, wx_action: Action) BuildError![]SockFilter {
        if (allowed.len > 255) return error.TooManySyscalls;
        try validateDeny(on_deny);
        try validateDeny(wx_action);
        const m: u8 = @intCast(allowed.len);

        var list: std.ArrayList(SockFilter) = .empty;
        errdefer list.deinit(gpa);
        var wx_blocks: usize = 0;
        for (wx_arg_rules) |rule| {
            if (containsSyscall(allowed, rule.sysno)) wx_blocks += 1;
        }
        try list.ensureTotalCapacityPrecise(gpa, 6 + allowed.len + wx_block_len * wx_blocks);

        // Arch check (identical to `build`).
        try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_arch));
        try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, audit_arch, 1, 0));
        try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, ret_kill_process));

        // One self-contained 9-instruction block per W^X-guarded syscall
        // that is actually in `allowed`. Every jump inside a block is a
        // LOCAL offset (0, 1, 3 or 7 instructions ahead), so blocks compose
        // without knowing the total program length or each other's
        // position — unlike the plain nr chain below, which needs the
        // overall count to compute descending jt offsets.
        //
        //   ld  nr
        //   jeq this_sysno  jt=0 jf=7   ; no match -> skip the whole block
        //   ld  arg2_hi
        //   jeq 0           jt=0 jf=3   ; hi != 0 -> violation, deny
        //   ld  arg2_lo
        //   and mask
        //   jeq mask        jt=0 jf=1   ; masked bits all set -> violation
        //   ret wx_action                ; violation leaf
        //   ret ALLOW                    ; clean leaf
        for (wx_arg_rules) |rule| {
            if (!containsSyscall(allowed, rule.sysno)) continue;
            const nr: u32 = @intCast(@backingInt(rule.sysno));

            try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_nr));
            try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, nr, 0, 7));
            try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, arg2.hi));
            try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, 0, 0, 3));
            try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, arg2.lo));
            try list.append(gpa, bpf.stmt(bpf.alu | bpf.and_ | bpf.k, rule.mask));
            try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, rule.mask, 0, 1));
            try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, actionWord(wx_action)));
            try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, ret_allow));
        }

        // Plain nr dispatch — identical to `build`. A wx-guarded syscall
        // whose block above matched already RET'd and never reaches here; a
        // non-wx-guarded syscall, or one whose block was skipped because its
        // nr didn't match, is handled exactly as in the non-wx `build`.
        try list.append(gpa, bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_nr));
        for (allowed, 0..) |sysno, j| {
            const jt: u8 = @intCast(m - @as(u8, @intCast(j)));
            const nr: u32 = @intCast(@backingInt(sysno));
            try list.append(gpa, bpf.jump(bpf.jmp | bpf.jeq | bpf.k, nr, jt, 0));
        }
        try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, actionWord(on_deny)));
        try list.append(gpa, bpf.stmt(bpf.ret | bpf.k, ret_allow));

        return list.toOwnedSlice(gpa);
    }

    /// `buildWx` over `default_allowlist` — the network-server preset with a
    /// W^X guard on mmap/mprotect/pkey_mprotect layered in.
    pub fn buildDefaultWx(gpa: Allocator, on_deny: Action, wx_action: Action) BuildError![]SockFilter {
        return buildWx(gpa, default_allowlist, on_deny, wx_action);
    }

    // ── general rules (per-argument conditions, per-rule actions) ────────────

    /// How an `ArgCmp` compares the argument with `value` (unsigned).
    pub const Op = enum { eq, ne, lt, le, gt, ge, masked_eq };

    /// How much of the 64-bit argument register a condition reads.
    pub const Width = enum {
        /// The low 32 bits only — exactly what the kernel acts on for an
        /// `int`/`unsigned int` parameter (`socket`'s family, `ioctl`'s
        /// request, `prctl`'s option, `close`'s fd). Go by the parameter type
        /// in the kernel's `SYSCALL_DEFINE`, not libc's prototype: `mmap`'s
        /// `prot` is an `unsigned long` there (`.u64`). The high half of such a
        /// register is whatever the caller left there; comparing it would let
        /// a raw syscall with junk above bit 31 slip past a deny rule that the
        /// kernel then executes as the denied value.
        u32,
        /// All 64 bits — for `long`, pointer and `size_t` parameters (`clone`
        /// flags, lengths, addresses).
        u64,
    };

    /// One condition on one syscall argument.
    pub const ArgCmp = struct {
        /// Argument index, 0..5.
        arg: u3,
        op: Op,
        width: Width,
        value: u64,
        /// `.u32` reads 32 bits, so `value` (and a `mask` other than the
        /// all-ones default) must fit them: a wider one is `error.InvalidRule`,
        /// not silently cut (`value = 1 << 32` would otherwise match 0).
        /// For `masked_eq`: the condition is `(arg & mask) == (value & mask)`
        /// -- bits of `value` outside `mask` are ignored, as libseccomp's
        /// `SCMP_CMP_MASKED_EQ` ignores them. Ignored by the other operators.
        mask: u64 = std.math.maxInt(u64),
    };

    /// `rule` matches when the syscall number is `sysno` and EVERY condition
    /// in `when` holds (none = the number alone).
    pub const Rule = struct {
        sysno: linux.SYS,
        when: []const ArgCmp = &.{},
        action: Action = .allow,
    };

    /// `max_rule_conditions` keeps every jump of a rule block inside a
    /// classic-BPF `u8` offset (≤ 39 instructions per rule). The program as a
    /// whole must also fit the kernel's `BPF_MAXINSNS` (`max_program_len`),
    /// checked from the exact length: 512 one-number rules fit, 512 rules
    /// with six 64-bit conditions each do not (`error.ProgramTooLong`).
    pub const max_rule_conditions: usize = 6;
    pub const max_rules: usize = 512;
    pub const max_program_len: usize = 4096;

    /// x86-64 only: the x32 ABI enters with `__X32_SYSCALL_BIT` set in `nr`
    /// and the SAME `AUDIT_ARCH_X86_64`, so its numbers are not the ones a
    /// rule names. An allow-list never matches them (default deny); a
    /// deny-list would let every one of them through, so `buildRules` kills
    /// them outright.
    const x32_syscall_bit: u32 = 0x4000_0000;
    const x32_guard_len: usize = if (builtin.cpu.arch == .x86_64) 3 else 0;

    /// Instructions one condition compiles to (see `emitCond`).
    fn condLen(c: ArgCmp) usize {
        return switch (c.width) {
            .u32 => if (c.op == .masked_eq) 3 else 2,
            .u64 => switch (c.op) {
                .eq, .ne => 4,
                .masked_eq => 6,
                .lt, .le, .gt, .ge => 5,
            },
        };
    }

    fn ruleLen(r: anytype) usize {
        var n: usize = 2; // ld nr; jeq nr
        for (r.when) |c| n += condLen(c);
        return n + 1; // ret action
    }

    fn argField(comptime i: u3) struct { lo: u32, hi: u32 } {
        const h = argHalves(std.fmt.comptimePrint("arg{d}", .{i}));
        return .{ .lo = h.lo, .hi = h.hi };
    }

    fn argOffsets(i: u3) struct { lo: u32, hi: u32 } {
        return switch (i) {
            inline 0...5 => |c| blk: {
                const f = argField(c);
                break :blk .{ .lo = f.lo, .hi = f.hi };
            },
            else => unreachable, // `buildRules` validated the index
        };
    }

    /// A jump whose targets are "the next condition" (pass) or "the next
    /// rule" (fail), resolved against the block layout by `emitCond`.
    const Target = enum { next, pass, fail };

    /// Emit one condition. `fail_at` is the index of the first instruction
    /// AFTER the rule's `ret` (the next rule); `pass` is the instruction
    /// right after this condition's block. Every offset is local to the rule.
    fn emitCond(list: *std.ArrayList(SockFilter), c: ArgCmp, fail_at: usize) void {
        const off = argOffsets(c.arg);
        const pass_at = list.items.len + condLen(c);
        const ld = bpf.ld | bpf.w | bpf.abs;
        const S = struct {
            fn rel(l: *std.ArrayList(SockFilter), t: Target, pass: usize, fail: usize) u8 {
                const here = l.items.len + 1; // offsets count from the next instruction
                return @intCast(switch (t) {
                    .next => 0,
                    .pass => pass - here,
                    .fail => fail - here,
                });
            }
            fn j(l: *std.ArrayList(SockFilter), op: u16, imm: u32, t: Target, f: Target, pass: usize, fail: usize) void {
                const jt = rel(l, t, pass, fail);
                const jf = rel(l, f, pass, fail);
                l.appendAssumeCapacity(bpf.jump(bpf.jmp | op | bpf.k, imm, jt, jf));
            }
        };
        const v_lo: u32 = @truncate(c.value);
        const v_hi: u32 = @truncate(c.value >> 32);
        const m_lo: u32 = @truncate(c.mask);
        const m_hi: u32 = @truncate(c.mask >> 32);
        switch (c.width) {
            .u32 => {
                list.appendAssumeCapacity(bpf.stmt(ld, off.lo));
                switch (c.op) {
                    .eq => S.j(list, bpf.jeq, v_lo, .next, .fail, pass_at, fail_at),
                    .ne => S.j(list, bpf.jeq, v_lo, .fail, .next, pass_at, fail_at),
                    .gt => S.j(list, bpf.jgt, v_lo, .next, .fail, pass_at, fail_at),
                    .ge => S.j(list, bpf.jge, v_lo, .next, .fail, pass_at, fail_at),
                    .lt => S.j(list, bpf.jge, v_lo, .fail, .next, pass_at, fail_at),
                    .le => S.j(list, bpf.jgt, v_lo, .fail, .next, pass_at, fail_at),
                    .masked_eq => {
                        list.appendAssumeCapacity(bpf.stmt(bpf.alu | bpf.and_ | bpf.k, m_lo));
                        S.j(list, bpf.jeq, v_lo & m_lo, .next, .fail, pass_at, fail_at);
                    },
                }
            },
            .u64 => switch (c.op) {
                // eq: hi == vh AND lo == vl. ne: the negation.
                .eq, .ne => {
                    const eq = c.op == .eq;
                    list.appendAssumeCapacity(bpf.stmt(ld, off.hi));
                    S.j(list, bpf.jeq, v_hi, .next, if (eq) .fail else .pass, pass_at, fail_at);
                    list.appendAssumeCapacity(bpf.stmt(ld, off.lo));
                    S.j(list, bpf.jeq, v_lo, if (eq) .next else .fail, if (eq) .fail else .next, pass_at, fail_at);
                },
                .masked_eq => {
                    list.appendAssumeCapacity(bpf.stmt(ld, off.hi));
                    list.appendAssumeCapacity(bpf.stmt(bpf.alu | bpf.and_ | bpf.k, m_hi));
                    S.j(list, bpf.jeq, v_hi & m_hi, .next, .fail, pass_at, fail_at);
                    list.appendAssumeCapacity(bpf.stmt(ld, off.lo));
                    list.appendAssumeCapacity(bpf.stmt(bpf.alu | bpf.and_ | bpf.k, m_lo));
                    S.j(list, bpf.jeq, v_lo & m_lo, .next, .fail, pass_at, fail_at);
                },
                // Unsigned 64-bit order from two 32-bit words: the high
                // words decide unless they are equal, then the low words do.
                //   ld hi; jgt vh → (gt/ge: pass, lt/le: fail)
                //          jeq vh → next  else (gt/ge: fail, lt/le: pass)
                //   ld lo; <low compare>
                .gt, .ge, .lt, .le => {
                    const upward = c.op == .gt or c.op == .ge;
                    list.appendAssumeCapacity(bpf.stmt(ld, off.hi));
                    S.j(list, bpf.jgt, v_hi, if (upward) .pass else .fail, .next, pass_at, fail_at);
                    S.j(list, bpf.jeq, v_hi, .next, if (upward) .fail else .pass, pass_at, fail_at);
                    list.appendAssumeCapacity(bpf.stmt(ld, off.lo));
                    switch (c.op) {
                        .gt => S.j(list, bpf.jgt, v_lo, .next, .fail, pass_at, fail_at),
                        .ge => S.j(list, bpf.jge, v_lo, .next, .fail, pass_at, fail_at),
                        .lt => S.j(list, bpf.jge, v_lo, .fail, .next, pass_at, fail_at),
                        .le => S.j(list, bpf.jgt, v_lo, .fail, .next, pass_at, fail_at),
                        else => unreachable,
                    }
                },
            },
        }
        std.debug.assert(list.items.len == pass_at);
    }

    /// How the rules of one architecture are dispatched on the syscall number.
    pub const Dispatch = enum {
        /// One `ld nr; jeq` block per rule, scanned in order — the layout
        /// `buildRules` always had. A syscall pays for every rule before its
        /// match; fine for tens of rules, and the smallest program.
        linear,
        /// Binary search over the distinct syscall numbers (like libseccomp's
        /// optimize level 2): about `log2(n) + 4` instructions to reach a
        /// syscall's rules (a counting interpreter in the tests measures
        /// at most 15 for 256 numbers, over 250 linear), however many there are. Rules of one number keep
        /// their order, so the decision is the same as `.linear`'s — only the
        /// path to it differs. The program is a little longer (two
        /// instructions per number); opt in for lists past ~50 numbers.
        tree,
    };

    /// Extra architectures and the dispatch of `buildRulesWith`.
    pub const Options = struct {
        /// x86-64 only: also allow the 32-bit compat ABI (`int $0x80`,
        /// `AUDIT_ARCH_I386`) — libseccomp's `seccomp_arch_add`. The rules
        /// name numbers of THAT ABI (`std.os.linux.syscalls.X86`), because
        /// the same number is another call there (nr 39: `mkdir`, x86-64
        /// `getpid`). `null` (the default) kills the ABI like every foreign
        /// one; an empty list adds the ABI with `default_action` for all of
        /// it. `error.UnsupportedArch` on any other host.
        i386: ?[]const CompatRule = null,
        dispatch: Dispatch = .linear,
    };

    /// `AUDIT_ARCH_I386`: `EM_386` (3) | little-endian.
    const audit_arch_i386: u32 = 3 | 0x4000_0000;

    /// A `Rule` for the i386 compat ABI: the same shape, but `sysno` names a
    /// number of the i386 table. Its `ArgCmp`s read the 32-bit registers
    /// zero-extended to 64 bits, so a `.u64` compare sees a zero high word and
    /// a value like `-1` is `0xffff_ffff`.
    pub const CompatRule = struct {
        sysno: linux.syscalls.X86,
        when: []const ArgCmp = &.{},
        action: Action = .allow,
    };

    fn nrOf(r: anytype) u32 {
        return @intCast(@backingInt(r.sysno));
    }

    /// Per-rule checks shared by both architectures' lists.
    fn checkRules(rules: anytype) BuildError!void {
        if (rules.len > max_rules) return error.TooManyRules;
        for (rules) |r| {
            try validateAction(r.action);
            if (r.when.len > max_rule_conditions) return error.InvalidRule;
            for (r.when) |c| {
                if (c.arg > 5) return error.InvalidRule;
                if (c.width == .u32 and (c.value >> 32 != 0 or (c.mask != std.math.maxInt(u64) and c.mask >> 32 != 0)))
                    return error.InvalidRule;
            }
        }
    }

    /// The tree layout's view of a rule list: the rules grouped by number,
    /// numbers ascending, rules of one number in their original order.
    fn Plan(comptime R: type) type {
        return struct {
            const Self = @This();
            rules: []const R,
            order: []usize, // rule indices sorted by (number, index)
            starts: []usize, // group g = order[starts[g]..starts[g + 1]]

            fn init(gpa: Allocator, rules: []const R) Allocator.Error!Self {
                const order = try gpa.alloc(usize, rules.len);
                errdefer gpa.free(order);
                for (order, 0..) |*o, i| o.* = i;
                std.sort.pdq(usize, order, rules, lessByNr);
                const starts = try gpa.alloc(usize, rules.len + 1);
                var n_groups: usize = 0;
                for (order, 0..) |ri, i| {
                    if (i == 0 or nrOf(rules[order[i - 1]]) != nrOf(rules[ri])) {
                        starts[n_groups] = i;
                        n_groups += 1;
                    }
                }
                starts[n_groups] = rules.len;
                return .{ .rules = rules, .order = order, .starts = starts[0 .. n_groups + 1] };
            }

            fn deinit(p: Self, gpa: Allocator) void {
                gpa.free(p.order);
                // `starts` was allocated one longer than the groups need.
                gpa.free(p.starts.ptr[0 .. p.rules.len + 1]);
            }

            fn lessByNr(rules: []const R, a: usize, b: usize) bool {
                const na = nrOf(rules[a]);
                const nb = nrOf(rules[b]);
                return na < nb or (na == nb and a < b);
            }

            fn groups(p: Self) usize {
                return p.starts.len - 1;
            }

            /// A group = per rule: conditions + `ret`, then one `ret default`
            /// unless the last rule has no conditions (nothing falls past it).
            fn groupLen(p: Self, g: usize) usize {
                var n: usize = @intFromBool(p.groupFallsThrough(g));
                for (p.order[p.starts[g]..p.starts[g + 1]]) |ri| n += ruleLen(p.rules[ri]) - 2;
                return n;
            }

            fn groupFallsThrough(p: Self, g: usize) bool {
                return p.rules[p.order[p.starts[g + 1] - 1]].when.len != 0;
            }

            /// Leaf = `jeq nr; ret default; group`. Node = `jge pivot` whose
            /// `jt` skips the left half when that fits a `u8`, else
            /// `jge pivot; ja right`.
            fn nodeLen(p: Self, lo: usize, hi: usize) usize {
                if (hi - lo == 1) return 2 + p.groupLen(lo);
                const mid = (lo + hi) / 2;
                const left = p.nodeLen(lo, mid);
                return @as(usize, if (left <= 255) 1 else 2) + left + p.nodeLen(mid, hi);
            }

            fn emit(p: Self, list: *std.ArrayList(SockFilter), lo: usize, hi: usize, default_word: u32) void {
                const ja = bpf.jmp | bpf.ja;
                if (hi - lo == 1) {
                    const first = p.rules[p.order[p.starts[lo]]];
                    // Match: skip the `ret`, run the group. Else: the default.
                    list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jeq | bpf.k, nrOf(first), 1, 0));
                    list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, default_word));
                    for (p.order[p.starts[lo]..p.starts[lo + 1]]) |ri| {
                        const r = p.rules[ri];
                        const next_rule = list.items.len + ruleLen(r) - 2;
                        for (r.when) |c| emitCond(list, c, next_rule);
                        list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, actionWord(r.action)));
                        std.debug.assert(list.items.len == next_rule);
                    }
                    if (p.groupFallsThrough(lo)) list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, default_word));
                    return;
                }
                const mid = (lo + hi) / 2;
                const pivot = nrOf(p.rules[p.order[p.starts[mid]]]);
                // nr >= pivot: over the left half (laid out right behind) to
                // the right one -- by `jt` when it reaches, else by a `ja`.
                const left = p.nodeLen(lo, mid);
                if (left <= 255) {
                    list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jge | bpf.k, pivot, @intCast(left), 0));
                } else {
                    list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jge | bpf.k, pivot, 0, 1));
                    list.appendAssumeCapacity(bpf.stmt(ja, @intCast(left)));
                }
                p.emit(list, lo, mid, default_word);
                p.emit(list, mid, hi, default_word);
            }
        };
    }

    /// Instructions of one architecture's rule block (`plan` set iff tree).
    /// `nr_loaded`: the accumulator already holds `nr` on entry (the x32
    /// guard just loaded it).
    fn blockLen(comptime R: type, rules: []const R, plan: ?Plan(R), nr_loaded: bool) usize {
        if (plan) |p| return if (p.groups() == 0) 1 else @as(usize, 1) + @intFromBool(!nr_loaded) + p.nodeLen(0, p.groups());
        var n: usize = 1; // the default leaf
        var loaded = nr_loaded;
        for (rules) |r| {
            n += ruleLen(r) - @intFromBool(loaded);
            loaded = r.when.len == 0;
        }
        return n;
    }

    fn emitBlock(comptime R: type, list: *std.ArrayList(SockFilter), rules: []const R, plan: ?Plan(R), default_action: Action, nr_loaded: bool) void {
        const default_word = actionWord(default_action);
        if (plan) |p| {
            if (p.groups() != 0) {
                const end = list.items.len + @intFromBool(!nr_loaded) + p.nodeLen(0, p.groups());
                if (!nr_loaded) list.appendAssumeCapacity(bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_nr));
                p.emit(list, 0, p.groups(), default_word);
                std.debug.assert(list.items.len == end);
            }
        } else {
            var loaded = nr_loaded;
            for (rules) |r| {
                const start = list.items.len;
                const next_rule = start + ruleLen(r) - @intFromBool(loaded);
                // Conditions clobber the accumulator: a rule after one with
                // conditions reloads nr (its failing compare jumps here); after
                // one without, the accumulator still holds it.
                if (!loaded) list.appendAssumeCapacity(bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_nr));
                loaded = r.when.len == 0;
                const to_next: u8 = @intCast(next_rule - (list.items.len + 1));
                list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jeq | bpf.k, nrOf(r), 0, to_next));
                for (r.when) |c| emitCond(list, c, next_rule);
                list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, actionWord(r.action)));
                std.debug.assert(list.items.len == next_rule);
            }
        }
        list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, default_word));
    }

    /// `buildRulesWith` with the defaults: one architecture, linear dispatch.
    pub fn buildRules(gpa: Allocator, rules: []const Rule, default_action: Action) BuildError![]SockFilter {
        return buildRulesWith(gpa, rules, default_action, .{});
    }

    /// Build a program from `rules`, evaluated IN ORDER: the first rule whose
    /// number and conditions all match decides the syscall (its `action`);
    /// a syscall no rule matches gets `default_action`. Layout (one arch):
    ///
    ///   arch guard                     ; as in `build` — always KILL
    ///   [x86-64] nr ≥ X32 bit → KILL   ; see `x32_syscall_bit`
    ///   per rule:  ld nr (unless the accumulator still holds it); jeq sysno (else next rule);
    ///              each condition (else next rule); ret action
    ///   ret default_action
    ///
    /// Every jump is local to its rule's block, so rules compose without
    /// knowing each other's position, like `buildWx`'s blocks. Two shapes:
    ///  - **allow-list** — `default_action` denies (`kill_process`, `errno`,
    ///    …), rules `.allow` what the program needs, optionally narrowed by
    ///    conditions (`socket` only for `AF_INET`/`AF_INET6`). The stronger
    ///    shape: what nobody thought of is refused.
    ///  - **deny-list** — `default_action` is `.allow` (or `.log`), rules
    ///    refuse specific calls. Weaker: a syscall added to the kernel next
    ///    year is allowed. Prefer it only for profiling (`.log`) or as a
    ///    narrow patch over a program you cannot profile.
    ///
    /// Several rules may name one syscall; order decides. `opts.dispatch`
    /// `.tree` replaces the linear scan by a binary search over the numbers;
    /// `opts.i386` adds the compat ABI. With a second architecture the guard
    /// dispatches on `arch`: `jeq native; ja <past the native block>`, the
    /// native block (x32 guard included), the same pair for i386 and its block,
    /// then one `ret KILL` for every other arch. `ja` carries a 32-bit
    /// offset, so blocks of any size are reachable; `jt`/`jf` only ever span
    /// one rule (≤ 39 instructions) or the next instruction. Each list holds
    /// at most `max_rules` rules, the whole program `max_program_len`
    /// instructions. Caller owns the returned slice.
    pub fn buildRulesWith(gpa: Allocator, rules: []const Rule, default_action: Action, opts: Options) BuildError![]SockFilter {
        try validateAction(default_action);
        try checkRules(rules);
        if (opts.i386) |c| {
            if (builtin.cpu.arch != .x86_64) return error.UnsupportedArch;
            try checkRules(c);
        }

        const tree = opts.dispatch == .tree;
        const native_plan: ?Plan(Rule) = if (tree) try Plan(Rule).init(gpa, rules) else null;
        defer if (native_plan) |p| p.deinit(gpa);
        const compat_rules: []const CompatRule = opts.i386 orelse &.{};
        const compat_plan: ?Plan(CompatRule) = if (tree and opts.i386 != null) try Plan(CompatRule).init(gpa, compat_rules) else null;
        defer if (compat_plan) |p| p.deinit(gpa);

        const native_len = x32_guard_len + blockLen(Rule, rules, native_plan, x32_guard_len != 0);
        const compat_len = if (opts.i386 != null) blockLen(CompatRule, compat_rules, compat_plan, false) else 0;
        const total: usize = if (opts.i386 == null) 3 + native_len else 3 + native_len + 2 + compat_len + 1;
        if (total > max_program_len) return error.ProgramTooLong;

        var list: std.ArrayList(SockFilter) = .empty;
        errdefer list.deinit(gpa);
        try list.ensureTotalCapacityPrecise(gpa, total);

        list.appendAssumeCapacity(bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_arch));
        list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jeq | bpf.k, audit_arch, 1, 0));
        if (opts.i386 == null) {
            list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, ret_kill_process));
        } else {
            list.appendAssumeCapacity(bpf.stmt(bpf.jmp | bpf.ja, @intCast(native_len)));
        }
        if (x32_guard_len != 0) {
            list.appendAssumeCapacity(bpf.stmt(bpf.ld | bpf.w | bpf.abs, off_nr));
            list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jge | bpf.k, x32_syscall_bit, 0, 1));
            list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, ret_kill_process));
        }
        emitBlock(Rule, &list, rules, native_plan, default_action, x32_guard_len != 0);
        if (opts.i386 != null) {
            // The accumulator still holds `arch`: `ja` does not touch it.
            list.appendAssumeCapacity(bpf.jump(bpf.jmp | bpf.jeq | bpf.k, audit_arch_i386, 1, 0));
            list.appendAssumeCapacity(bpf.stmt(bpf.jmp | bpf.ja, @intCast(compat_len)));
            emitBlock(CompatRule, &list, compat_rules, compat_plan, default_action, false);
            list.appendAssumeCapacity(bpf.stmt(bpf.ret | bpf.k, ret_kill_process));
        }
        std.debug.assert(list.items.len == total);
        return list.toOwnedSlice(gpa);
    }
};

// ────────────────────────────────────────────────────────────────────────────
// Tests
//
// Pure/logic tests run everywhere. The "real" enforcement tests fork a child,
// apply a restriction, and assert the child dies / EPERMs exactly as configured
// while a control child without the restriction succeeds — the only honest way
// to verify a security boundary. seccomp + landlock + rlimit tests need no
// privileges (any process may set no-new-privs / install a seccomp filter /
// lower an rlimit / build a landlock ruleset), so they run in a normal `zig
// build test`. Privilege-drop + capability tests need to *start* as root and
// skip cleanly otherwise (like the repo's other root-gated tests).
// ────────────────────────────────────────────────────────────────────────────

const testing = std.testing;

/// Result of running a function in a forked child.
const ChildResult = struct {
    status: u32,
    fn exitedWith(self: ChildResult, code: u8) bool {
        return linux.W.IFEXITED(self.status) and linux.W.EXITSTATUS(self.status) == code;
    }
    fn killedBy(self: ChildResult, sig: linux.SIG) bool {
        return linux.W.IFSIGNALED(self.status) and linux.W.TERMSIG(self.status) == sig;
    }
};

/// Fork, run `child` (which must end by calling `linux.exit`), wait, and report
/// how it terminated. `child` runs in a COW copy of our address space, so any
/// program bytes / paths we built before the fork are readable inside it.
fn runInChild(child: *const fn () void) !ChildResult {
    const rc = linux.fork();
    if (linux.errno(rc) != .SUCCESS) return error.ForkFailed;
    const pid: i32 = @intCast(@as(isize, @bitCast(rc)));
    if (pid == 0) {
        child();
        linux.exit(0); // child forgot to exit — treat as "did not enforce"
    }
    var status: i32 = 0;
    // A failed waitpid must not leave `status = 0` — which `exitedWith(0)`
    // would read as the child having PASSED.
    while (true) {
        const wrc = linux.waitpid(pid, &status, 0);
        switch (linux.errno(wrc)) {
            .SUCCESS => break,
            .INTR => continue,
            else => return error.WaitFailed,
        }
    }
    return .{ .status = @bitCast(status) };
}

// ── pure/logic ─────────────────────────────────────────────────────────────

test "struct sizes match the kernel ABI" {
    try testing.expectEqual(@as(usize, 8), @sizeOf(SockFilter)); // sock_filter
    try testing.expectEqual(@as(usize, 12), @sizeOf(PathBeneathAttr)); // packed: u64+s32
    try testing.expectEqual(@as(usize, 48), @sizeOf(RulesetAttr)); // fs, net (4), scoped (6), 3 quiet (10)
    try testing.expectEqual(@as(usize, 16), @sizeOf(NetPortAttr)); // NOT packed: u64+u64
    try testing.expectEqual(@as(usize, 8), @offsetOf(NetPortAttr, "port"));
    // seccomp_data: nr at 0, arch at 4.
    try testing.expectEqual(@as(usize, 0), seccomp.off_nr);
    try testing.expectEqual(@as(usize, 4), seccomp.off_arch);
}

test "seccomp.build emits arch-guard + one compare per syscall + allow/deny leaves" {
    const allowed = [_]linux.SYS{ .read, .write, .exit_group };
    const prog = try seccomp.build(testing.allocator, &allowed, .{ .errno = @backingInt(E.PERM) });
    defer testing.allocator.free(prog);

    // 3 (arch guard) + 1 (ld nr) + 3 (compares) + 2 (deny, allow) = 9.
    try testing.expectEqual(@as(usize, 9), prog.len);

    // Arch guard — including the jump TARGETS: `jf: 0 -> 1` keeps the
    // opcode and `k` intact yet makes the KILL leaf unreachable (audit S2, a
    // mutation this test used to survive; the escape it enables is the
    // `int $0x80` test below).
    try testing.expectEqual(@as(u16, bpf.ld | bpf.w | bpf.abs), prog[0].code);
    try testing.expectEqual(@as(u32, seccomp.off_arch), prog[0].k);
    try testing.expectEqual(@as(u16, bpf.jmp | bpf.jeq | bpf.k), prog[1].code);
    try testing.expectEqual(audit_arch, prog[1].k);
    try testing.expectEqual(@as(u8, 1), prog[1].jt);
    try testing.expectEqual(@as(u8, 0), prog[1].jf);
    try testing.expectEqual(@as(u16, bpf.ret | bpf.k), prog[2].code);
    try testing.expectEqual(@as(u32, seccomp.ret_kill_process), prog[2].k);

    // ld nr.
    try testing.expectEqual(@as(u32, seccomp.off_nr), prog[3].k);

    // Three compares with descending jt (m, m-1, …, 1) so each reaches ALLOW.
    try testing.expectEqual(@as(u8, 3), prog[4].jt);
    try testing.expectEqual(@as(u32, @intCast(@backingInt(linux.SYS.read))), prog[4].k);
    try testing.expectEqual(@as(u8, 2), prog[5].jt);
    try testing.expectEqual(@as(u8, 1), prog[6].jt);

    // Leaves: deny (ERRNO|EPERM) then ALLOW.
    try testing.expectEqual(seccomp.ret_errno | @as(u32, @backingInt(E.PERM)), prog[7].k);
    try testing.expectEqual(@as(u32, seccomp.ret_allow), prog[8].k);
}

test "seccomp default allow-list is non-empty and reasonable" {
    try testing.expect(seccomp.default_allowlist.len >= 30);
    const prog = try seccomp.buildDefault(testing.allocator, .kill_process);
    defer testing.allocator.free(prog);
    try testing.expectEqual(seccomp.default_allowlist.len + 6, prog.len);
}

test "seccomp default allow-list: named CONTENT, and no silent drop by @hasField (audit S8)" {
    // The only tests on this list used to be its length; 38 of 68 names could
    // be deleted with the suite green, and `newfstatat` — spelled `fstatat64`
    // in std's x86-64 table — was silently filtered out, so C code's stat(2)
    // died of SIGSYS under a list whose author had allowed it.
    // `.epoll_pwait`, not `.epoll_wait`: aarch64 has no `epoll_wait` syscall
    // at all, so naming it here stopped this module compiling for arm64
    // (found by the full matrix). Both are on the list.
    const must_have = [_]linux.SYS{ .read, .write, .close, .epoll_pwait, .accept4, .futex, .mmap, .exit_group, .rt_sigreturn, .getrandom } ++ s11_added;
    for (must_have) |s| try testing.expect(seccomp.containsSyscall(seccomp.default_allowlist, s));
    // `prlimit64`/`setrlimit`: audit S11 listed them, and they stay out on
    // purpose (see `default_names`).
    const must_not = [_]linux.SYS{ .execve, .clone, .ptrace, .mount, .openat, .socket, .connect, .ioctl, .prctl, .seccomp, .setuid, .prlimit64, .setrlimit };
    for (must_not) |s| try testing.expect(!seccomp.containsSyscall(seccomp.default_allowlist, s));
    if (builtin.cpu.arch == .x86_64) {
        // `fork` exists only where the arch has it; aarch64 forks via `clone`,
        // which is checked above for every arch.
        try testing.expect(!seccomp.containsSyscall(seccomp.default_allowlist, .fork));
        // stat-by-path (262) is present under std's 0.17 spelling `newfstatat` …
        try testing.expect(seccomp.containsSyscall(seccomp.default_allowlist, .newfstatat));
        // … and `fstatat64` (the 0.16 spelling) is the ONLY name the arch filter drops here.
        try testing.expectEqual(seccomp.default_names.len - 1, seccomp.default_allowlist.len);
    }
}

test "seccomp.build/buildWx refuse an errno of 0 or above 4095 (audit S9)" {
    // `.errno = 0` made a DENIED syscall return 0 — success — to the caller
    // (the audit's probe with it looped at 100 % CPU on a std print path that
    // kept retrying a "successful" refused write). Above 4095 the kernel
    // clamps, so 65535 meant -4095, not EINVAL.
    const allowed = [_]linux.SYS{ .exit_group, .getpid };
    try testing.expectError(error.InvalidErrno, seccomp.build(testing.allocator, &allowed, .{ .errno = 0 }));
    try testing.expectError(error.InvalidErrno, seccomp.build(testing.allocator, &allowed, .{ .errno = 4096 }));
    try testing.expectError(error.InvalidErrno, seccomp.build(testing.allocator, &allowed, .{ .errno = 65535 }));
    try testing.expectError(error.InvalidErrno, seccomp.buildWx(testing.allocator, &allowed, .kill_process, .{ .errno = 0 }));
    try testing.expectError(error.InvalidErrno, seccomp.buildWx(testing.allocator, &allowed, .{ .errno = 0 }, .kill_process));
    const ok1 = try seccomp.build(testing.allocator, &allowed, .{ .errno = 1 });
    testing.allocator.free(ok1);
    const ok2 = try seccomp.build(testing.allocator, &allowed, .{ .errno = seccomp.max_errno });
    testing.allocator.free(ok2);
}

test "seccomp.build/buildWx refuse more than 255 allowed syscalls (audit S19)" {
    // A single JEQ's jump offset (`jt`) is a `u8`, so 256 compares cannot be
    // encoded in the flat allow/deny shape `build` emits — `TooManySyscalls`
    // exists for exactly this. No test constructed the boundary before.
    // `linux.SYS` has far fewer than 256 distinct members below one screen's
    // worth of the enum, so the same syscall repeated is fine here — `build`
    // only ever reads `allowed.len`.
    var many: [256]linux.SYS = @splat(.getpid);
    try testing.expectError(error.TooManySyscalls, seccomp.build(testing.allocator, &many, .kill_process));
    try testing.expectError(error.TooManySyscalls, seccomp.buildWx(testing.allocator, &many, .kill_process, .kill_process));

    // Positive control: exactly 255 is the documented limit, not off by one.
    const ok = try seccomp.build(testing.allocator, many[0..255], .kill_process);
    testing.allocator.free(ok);
    const okwx = try seccomp.buildWx(testing.allocator, many[0..255], .kill_process, .kill_process);
    testing.allocator.free(okwx);
}

test "seccomp.buildWx structure: arch guard with its jump targets, one 9-instruction block per guarded syscall, then the plain chain (audit S3)" {
    // `buildWx` had no structural test at all — its arch guard could be
    // deleted outright (91 -> 88 instructions) or weakened (`jf` 0 -> 1) with
    // the suite green, and either let the i386 `int $0x80` alias through.
    const allowed = [_]linux.SYS{ .exit, .exit_group, .mmap, .mprotect, .read };
    const prog = try seccomp.buildWx(testing.allocator, &allowed, .{ .errno = @backingInt(E.PERM) }, .kill_process);
    defer testing.allocator.free(prog);

    // 3 (arch) + 2 blocks x 9 + 1 (ld nr) + 5 compares + 2 leaves.
    var guarded: usize = 0;
    for (allowed) |s| {
        if (s == .mmap or s == .mprotect) guarded += 1;
    }
    try testing.expectEqual(@as(usize, 2), guarded);
    try testing.expectEqual(6 + allowed.len + seccomp.wx_block_len * guarded, prog.len);

    // Arch guard, identical to `build` — targets included.
    try testing.expectEqual(@as(u16, bpf.ld | bpf.w | bpf.abs), prog[0].code);
    try testing.expectEqual(@as(u32, seccomp.off_arch), prog[0].k);
    try testing.expectEqual(@as(u16, bpf.jmp | bpf.jeq | bpf.k), prog[1].code);
    try testing.expectEqual(audit_arch, prog[1].k);
    try testing.expectEqual(@as(u8, 1), prog[1].jt);
    try testing.expectEqual(@as(u8, 0), prog[1].jf);
    try testing.expectEqual(@as(u16, bpf.ret | bpf.k), prog[2].code);
    try testing.expectEqual(@as(u32, seccomp.ret_kill_process), prog[2].k);

    // Each block: ld nr / jeq nr (0,7) / ld hi / jeq 0 (0,3) / ld lo / and mask / jeq mask (0,1) / ret wx / ret ALLOW.
    var pos: usize = 3;
    var seen_mmap = false;
    var seen_mprotect = false;
    while (pos < 3 + seccomp.wx_block_len * guarded) : (pos += seccomp.wx_block_len) {
        const b = prog[pos..][0..seccomp.wx_block_len];
        try testing.expectEqual(@as(u16, bpf.ld | bpf.w | bpf.abs), b[0].code);
        try testing.expectEqual(@as(u32, seccomp.off_nr), b[0].k);
        try testing.expectEqual(@as(u16, bpf.jmp | bpf.jeq | bpf.k), b[1].code);
        if (b[1].k == @as(u32, @intCast(@backingInt(linux.SYS.mmap)))) seen_mmap = true;
        if (b[1].k == @as(u32, @intCast(@backingInt(linux.SYS.mprotect)))) seen_mprotect = true;
        try testing.expectEqual(@as(u8, 0), b[1].jt);
        try testing.expectEqual(@as(u8, 7), b[1].jf);
        try testing.expectEqual(@as(u32, seccomp.arg2.hi), b[2].k);
        try testing.expectEqual(@as(u32, 0), b[3].k);
        try testing.expectEqual(@as(u8, 3), b[3].jf);
        try testing.expectEqual(@as(u32, seccomp.arg2.lo), b[4].k);
        try testing.expectEqual(@as(u16, bpf.alu | bpf.and_ | bpf.k), b[5].code);
        try testing.expectEqual(seccomp.prot_write_exec, b[5].k);
        try testing.expectEqual(seccomp.prot_write_exec, b[6].k);
        try testing.expectEqual(@as(u8, 1), b[6].jf);
        try testing.expectEqual(@as(u32, seccomp.ret_kill_process), b[7].k); // wx_action
        try testing.expectEqual(@as(u32, seccomp.ret_allow), b[8].k);
    }
    try testing.expect(seen_mmap and seen_mprotect);

    // Plain chain: ld nr, descending jt, deny leaf (ERRNO|EPERM), ALLOW leaf.
    try testing.expectEqual(@as(u32, seccomp.off_nr), prog[pos].k);
    try testing.expectEqual(@as(u8, 5), prog[pos + 1].jt);
    try testing.expectEqual(@as(u8, 1), prog[pos + 5].jt);
    try testing.expectEqual(seccomp.ret_errno | @as(u32, @backingInt(E.PERM)), prog[pos + 6].k);
    try testing.expectEqual(@as(u32, seccomp.ret_allow), prog[pos + 7].k);
}

// ── seccomp.buildRules: codegen checked against a reference evaluator ─────────

/// A classic-BPF interpreter for exactly the instructions this module emits
/// (ld w abs, alu and k, ja, jeq/jgt/jge k, ret k). Anything else fails the test.
fn runBpf(prog: []const SockFilter, d: *const linux.SECCOMP.data) !u32 {
    var steps: usize = 0;
    return runBpfCounting(prog, d, &steps);
}

/// `runBpf`, also counting the instructions executed (the tree's point).
fn runBpfCounting(prog: []const SockFilter, d: *const linux.SECCOMP.data, steps: *usize) !u32 {
    const bytes = std.mem.asBytes(d);
    var a: u32 = 0;
    var pc: usize = 0;
    while (pc < prog.len) {
        const ins = prog[pc];
        pc += 1;
        steps.* += 1;
        switch (ins.code) {
            bpf.jmp | bpf.ja => pc += ins.k,
            bpf.ld | bpf.w | bpf.abs => {
                if (ins.k + 4 > bytes.len) return error.LoadOutOfRange;
                a = std.mem.readInt(u32, bytes[ins.k..][0..4], builtin.cpu.arch.endian());
            },
            bpf.alu | bpf.and_ | bpf.k => a &= ins.k,
            bpf.jmp | bpf.jeq | bpf.k, bpf.jmp | bpf.jgt | bpf.k, bpf.jmp | bpf.jge | bpf.k => {
                const hit = switch (ins.code & 0xf0) {
                    bpf.jeq => a == ins.k,
                    bpf.jgt => a > ins.k,
                    bpf.jge => a >= ins.k,
                    else => unreachable,
                };
                pc += if (hit) ins.jt else ins.jf;
            },
            bpf.ret | bpf.k => return ins.k,
            else => return error.UnknownInstruction,
        }
    }
    return error.FellOffTheEnd;
}

/// What `buildRules` / `buildRulesWith` promise, written directly — no BPF.
/// `compat` is `Options.i386`: the rules of the second architecture, if added.
fn evalRules(rules: []const seccomp.Rule, compat: ?[]const seccomp.CompatRule, default_action: seccomp.Action, d: *const linux.SECCOMP.data) u32 {
    const nr: u32 = @bitCast(d.nr);
    if (d.arch == audit_arch) {
        if (builtin.cpu.arch == .x86_64 and nr >= seccomp.x32_syscall_bit) return seccomp.ret_kill_process;
        return evalList(seccomp.Rule, rules, default_action, d);
    }
    if (compat) |c| if (d.arch == seccomp.audit_arch_i386) return evalList(seccomp.CompatRule, c, default_action, d);
    return seccomp.ret_kill_process;
}

fn evalList(comptime R: type, rules: []const R, default_action: seccomp.Action, d: *const linux.SECCOMP.data) u32 {
    const nr: u32 = @bitCast(d.nr);
    const args = [6]u64{ d.arg0, d.arg1, d.arg2, d.arg3, d.arg4, d.arg5 };
    rules: for (rules) |r| {
        if (nr != @as(u32, @intCast(@backingInt(r.sysno)))) continue;
        for (r.when) |c| {
            const x: u64 = if (c.width == .u32) @as(u32, @truncate(args[c.arg])) else args[c.arg];
            const v: u64 = if (c.width == .u32) @as(u32, @truncate(c.value)) else c.value;
            const m: u64 = if (c.width == .u32) @as(u32, @truncate(c.mask)) else c.mask;
            const ok = switch (c.op) {
                .eq => x == v,
                .ne => x != v,
                .lt => x < v,
                .le => x <= v,
                .gt => x > v,
                .ge => x >= v,
                .masked_eq => (x & m) == (v & m),
            };
            if (!ok) continue :rules;
        }
        return seccomp.actionWord(r.action);
    }
    return seccomp.actionWord(default_action);
}

/// Values where a 64-bit compare built from two 32-bit words goes wrong:
/// word boundaries, all-ones halves, and their neighbours.
const edge_values = [_]u64{
    0,                     1,                     0x7fff_ffff,           0x8000_0000,
    0xffff_fffe,           0xffff_ffff,           0x1_0000_0000,         0x1_0000_0001,
    0xffff_ffff_0000_0000, 0xffff_fffe_ffff_ffff, 0xffff_ffff_ffff_fffe, 0xffff_ffff_ffff_ffff,
};

fn pickValue(r: std.Random) u64 {
    return switch (r.uintLessThan(u8, 4)) {
        0, 1 => edge_values[r.uintLessThan(usize, edge_values.len)],
        2 => r.int(u64),
        else => r.int(u32),
    };
}

/// A value near `v`: equal, off by one either way, or with one half changed —
/// the inputs that separate lt/le/gt/ge and hi-word/lo-word mistakes.
fn nearValue(r: std.Random, v: u64) u64 {
    return switch (r.uintLessThan(u8, 6)) {
        0 => v,
        1 => v +% 1,
        2 => v -% 1,
        3 => v ^ (@as(u64, r.int(u32)) << 32), // same low word, other high word
        4 => (v & 0xffff_ffff_0000_0000) | r.int(u32), // same high word
        else => pickValue(r),
    };
}

const X86 = linux.syscalls.X86;

/// Fill `out` with random rules over `sysnos`, their conditions carved out
/// of `conds`.
fn genRules(comptime R: type, r: std.Random, out: []R, conds: []seccomp.ArgCmp, sysnos: []const @FieldType(R, "sysno")) void {
    const ops = std.enums.values(seccomp.Op);
    const actions = [_]seccomp.Action{ .allow, .log, .kill_process, .trap, .{ .errno = 1 }, .{ .errno = 4095 } };
    var used: usize = 0;
    for (out) |*rule| {
        const n_conds = r.uintLessThan(usize, seccomp.max_rule_conditions + 1);
        for (conds[used..][0..n_conds]) |*c| {
            c.* = .{
                .arg = @intCast(r.uintLessThan(u8, 6)),
                .op = ops[r.uintLessThan(usize, ops.len)],
                .width = if (r.boolean()) .u32 else .u64,
                .value = pickValue(r),
                .mask = pickValue(r),
            };
            // `.u32` data must fit 32 bits (`error.InvalidRule` otherwise).
            if (c.width == .u32) {
                c.value &= 0xffff_ffff;
                c.mask &= 0xffff_ffff;
            }
        }
        rule.* = .{
            .sysno = sysnos[r.uintLessThan(usize, sysnos.len)],
            .when = conds[used..][0..n_conds],
            .action = actions[r.uintLessThan(usize, actions.len)],
        };
        used += n_conds;
    }
}

/// One random seccomp_data aimed at `target`'s conditions; `arch` and the
/// number come from the caller (the number decides which rules can match).
fn probeData(r: std.Random, arch: u32, nr: u32, target_when: []const seccomp.ArgCmp) linux.SECCOMP.data {
    var args: [6]u64 = undefined;
    for (&args) |*a| a.* = pickValue(r);
    for (target_when) |c| args[c.arg] = nearValue(r, c.value);
    return .{
        .nr = @bitCast(nr),
        .arch = arch,
        .instruction_pointer = 0,
        .arg0 = args[0],
        .arg1 = args[1],
        .arg2 = args[2],
        .arg3 = args[3],
        .arg4 = args[4],
        .arg5 = args[5],
    };
}

test "seccomp.buildRules: compiled program agrees with the reference evaluator on 40 000 random rule sets" {
    const sysnos = [_]linux.SYS{ .read, .write, .close, .socket, .ioctl, .mmap, .getpid };
    // The i386 table: numbers that collide with the native ones (3 is `read`
    // there and `close` here, 39 `mkdir` there and `getpid` here), so a probe
    // sent to the wrong block would match the wrong rule.
    const sysnos32 = [_]X86{ .read, .write, .close, .ioctl, .getpid, .mkdir, .socketcall };
    const actions = [_]seccomp.Action{ .allow, .log, .kill_process, .trap, .{ .errno = 1 }, .{ .errno = 4095 } };
    var prng = std.Random.DefaultPrng.init(0x5ecc_0b9f);
    const r = prng.random();
    var conds: [8 * seccomp.max_rule_conditions]seccomp.ArgCmp = undefined;
    var conds32: [8 * seccomp.max_rule_conditions]seccomp.ArgCmp = undefined;
    var rules: [8]seccomp.Rule = undefined;
    var rules32: [8]seccomp.CompatRule = undefined;
    var round: usize = 0;
    while (round < 40_000) : (round += 1) {
        const n_rules = r.uintLessThan(usize, rules.len) + 1;
        genRules(seccomp.Rule, r, rules[0..n_rules], &conds, &sysnos);
        // Half the rounds add the i386 ABI (x86-64 only), 0..8 rules, which may
        // be none; both dispatch shapes are checked against the same model.
        const with_compat = builtin.cpu.arch == .x86_64 and r.boolean();
        const n_rules32 = if (with_compat) r.uintLessThan(usize, rules32.len + 1) else 0;
        genRules(seccomp.CompatRule, r, rules32[0..n_rules32], &conds32, &sysnos32);
        const compat: ?[]const seccomp.CompatRule = if (with_compat) rules32[0..n_rules32] else null;
        const default_action = actions[r.uintLessThan(usize, actions.len)];
        const prog = try seccomp.buildRulesWith(testing.allocator, rules[0..n_rules], default_action, .{
            .i386 = compat,
            .dispatch = if (r.boolean()) .tree else .linear,
        });
        defer testing.allocator.free(prog);

        var probe: usize = 0;
        while (probe < 16) : (probe += 1) {
            // Aim the input at one rule's conditions so matches are common.
            const arch: u32 = switch (r.uintLessThan(u8, 16)) {
                0 => audit_arch ^ 1,
                1 => if (r.boolean()) seccomp.audit_arch_i386 ^ 0x4000_0000 else 0,
                2, 3, 4, 5 => seccomp.audit_arch_i386, // answered only when the ABI was added
                else => audit_arch,
            };
            const d = if (arch == seccomp.audit_arch_i386 and n_rules32 != 0) blk: {
                const target = rules32[r.uintLessThan(usize, n_rules32)];
                const nr: u32 = if (r.uintLessThan(u8, 4) == 0) @intCast(@backingInt(sysnos32[r.uintLessThan(usize, sysnos32.len)])) else @intCast(@backingInt(target.sysno));
                break :blk probeData(r, arch, nr, target.when);
            } else blk: {
                const target = rules[r.uintLessThan(usize, n_rules)];
                const nr: u32 = switch (r.uintLessThan(u8, 8)) {
                    0 => @intCast(@backingInt(sysnos[r.uintLessThan(usize, sysnos.len)])),
                    1 => seccomp.x32_syscall_bit | @as(u32, @intCast(@backingInt(target.sysno))),
                    else => @intCast(@backingInt(target.sysno)),
                };
                break :blk probeData(r, arch, nr, target.when);
            };
            const got = try runBpf(prog, &d);
            const want = evalRules(rules[0..n_rules], compat, default_action, &d);
            if (got != want) {
                std.debug.print("round {d} probe {d}: bpf {x} want {x}\n", .{ round, probe, got, want });
                return error.TestUnexpectedResult;
            }
        }
    }
}

test "seccomp.buildRulesWith: long lists (jumps past 255), duplicate numbers, tree and linear agree with the model" {
    // Every native number the table has, in shuffled order, some twice with
    // different conditions: a list far past what a u8 jump can span, so the
    // arch dispatch (`ja`) and the tree's right-half jumps are all long.
    const all = std.enums.values(linux.SYS);
    const all32 = std.enums.values(X86);
    var prng = std.Random.DefaultPrng.init(0x7ee_5ecc);
    const r = prng.random();
    const gpa = testing.allocator;
    var rules: [seccomp.max_rules]seccomp.Rule = undefined;
    var rules32: [seccomp.max_rules]seccomp.CompatRule = undefined;
    var conds: [seccomp.max_rules]seccomp.ArgCmp = undefined;
    var round: usize = 0;
    while (round < 60) : (round += 1) {
        const n = 1 + r.uintLessThan(usize, 200);
        for (rules[0..n], 0..) |*rule, i| {
            const w: seccomp.Width = if (r.boolean()) .u32 else .u64;
            const v = pickValue(r);
            conds[i] = .{ .arg = @intCast(r.uintLessThan(u8, 6)), .op = .ge, .width = w, .value = if (w == .u32) v & 0xffff_ffff else v };
            rule.* = .{
                .sysno = all[r.uintLessThan(usize, all.len)],
                .when = if (r.boolean()) conds[i..][0..1] else &.{},
                .action = if (r.boolean()) .allow else .{ .errno = @intCast(1 + i) },
            };
        }
        const n32 = if (builtin.cpu.arch == .x86_64) r.uintLessThan(usize, 200) else 0;
        for (rules32[0..n32]) |*rule| rule.* = .{
            .sysno = all32[r.uintLessThan(usize, all32.len)],
            .action = if (r.boolean()) .allow else .{ .errno = 7 },
        };
        const compat: ?[]const seccomp.CompatRule = if (builtin.cpu.arch == .x86_64) rules32[0..n32] else null;
        const lin = try seccomp.buildRulesWith(gpa, rules[0..n], .kill_process, .{ .i386 = compat });
        defer gpa.free(lin);
        const tree = try seccomp.buildRulesWith(gpa, rules[0..n], .kill_process, .{ .i386 = compat, .dispatch = .tree });
        defer gpa.free(tree);
        var probe: usize = 0;
        while (probe < 200) : (probe += 1) {
            const on32 = compat != null and n32 != 0 and r.boolean();
            const target = rules[r.uintLessThan(usize, n)];
            const nr: u32 = if (on32)
                @intCast(@backingInt(rules32[r.uintLessThan(usize, n32)].sysno))
            else if (r.uintLessThan(u8, 8) == 0)
                r.int(u32) & 0x3ff // mostly numbers no rule names
            else
                @intCast(@backingInt(target.sysno));
            const d = probeData(r, if (on32) seccomp.audit_arch_i386 else audit_arch, nr, target.when);
            const want = evalRules(rules[0..n], compat, .kill_process, &d);
            try testing.expectEqual(want, try runBpf(lin, &d));
            try testing.expectEqual(want, try runBpf(tree, &d));
        }
    }
}

test "seccomp.buildRulesWith: the tree reaches a rule in O(log n) instructions; defaults stay byte-identical" {
    const gpa = testing.allocator;
    // 256 distinct numbers (the table's first 256 members), one open rule each.
    const all = std.enums.values(linux.SYS);
    var rules: [256]seccomp.Rule = undefined;
    for (&rules, 0..) |*rule, i| rule.* = .{ .sysno = all[i] };
    const lin = try seccomp.buildRules(gpa, &rules, .kill_process);
    defer gpa.free(lin);
    const tree = try seccomp.buildRulesWith(gpa, &rules, .kill_process, .{ .dispatch = .tree });
    defer gpa.free(tree);
    // buildRules IS the all-defaults buildRulesWith.
    const same = try seccomp.buildRulesWith(gpa, &rules, .kill_process, .{});
    defer gpa.free(same);
    try testing.expectEqualSlices(SockFilter, lin, same);
    var worst_lin: usize = 0;
    var worst_tree: usize = 0;
    for (rules) |rule| {
        var d = std.mem.zeroes(linux.SECCOMP.data);
        d.nr = @intCast(@backingInt(rule.sysno));
        d.arch = audit_arch;
        var s_lin: usize = 0;
        var s_tree: usize = 0;
        try testing.expectEqual(seccomp.ret_allow, try runBpfCounting(lin, &d, &s_lin));
        try testing.expectEqual(seccomp.ret_allow, try runBpfCounting(tree, &d, &s_tree));
        worst_lin = @max(worst_lin, s_lin);
        worst_tree = @max(worst_tree, s_tree);
    }
    try testing.expect(worst_lin > 250); // 1 per rule scanned (rules without conditions share the nr load)
    // Guards (arch 2, x32 2), the root's `jge`+`ja` (its left half is 511
    // instructions, past a `u8`), 7 more levels of one `jge`, leaf `jeq` + `ret`.
    try testing.expect(worst_tree <= 15);
    try testing.expect(tree.len <= seccomp.max_program_len);
}

test "seccomp.buildRulesWith: structure of the two-architecture guard" {
    const rules = [_]seccomp.Rule{.{ .sysno = .getpid }};
    const rules32 = [_]seccomp.CompatRule{ .{ .sysno = .getpid }, .{ .sysno = .write, .action = .kill_thread } };
    const gpa = testing.allocator;
    if (builtin.cpu.arch != .x86_64) {
        try testing.expectError(error.UnsupportedArch, seccomp.buildRulesWith(gpa, &rules, .kill_process, .{ .i386 = &rules32 }));
        return;
    }
    const prog = try seccomp.buildRulesWith(gpa, &rules, .kill_process, .{ .i386 = &rules32 });
    defer gpa.free(prog);
    const ld = bpf.ld | bpf.w | bpf.abs;
    const jeq = bpf.jmp | bpf.jeq | bpf.k;
    const ja = bpf.jmp | bpf.ja;
    // native block = x32 guard (3) + 1 rule (2: the guard left nr loaded) + default (1) = 6
    try testing.expectEqual(bpf.stmt(ld, seccomp.off_arch), prog[0]);
    try testing.expectEqual(bpf.jump(jeq, audit_arch, 1, 0), prog[1]);
    try testing.expectEqual(bpf.stmt(ja, 6), prog[2]);
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_process), prog[5]); // x32 guard
    try testing.expectEqual(bpf.jump(jeq, @intCast(@backingInt(linux.SYS.getpid)), 0, 1), prog[6]);
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_process), prog[8]); // native default
    // i386 block = 2 rules (ld + 2, then 2 sharing the load) + default (1) = 6; no x32 guard in it.
    try testing.expectEqual(bpf.jump(jeq, seccomp.audit_arch_i386, 1, 0), prog[9]);
    try testing.expectEqual(bpf.stmt(ja, 6), prog[10]);
    try testing.expectEqual(bpf.stmt(ld, seccomp.off_nr), prog[11]);
    try testing.expectEqual(bpf.jump(jeq, @intCast(@backingInt(X86.getpid)), 0, 1), prog[12]);
    try testing.expectEqual(bpf.jump(jeq, @intCast(@backingInt(X86.write)), 0, 1), prog[14]);
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_thread), prog[15]);
    // ...and one KILL for every other arch, at the end.
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_process), prog[prog.len - 1]);
    try testing.expectEqual(@as(usize, 18), prog.len);
}

test "seccomp.buildRules: structure — arch guard, x32 guard, one self-contained block per rule, default leaf" {
    const rules = [_]seccomp.Rule{
        .{ .sysno = .getpid },
        .{ .sysno = .socket, .when = &.{.{ .arg = 0, .op = .eq, .width = .u32, .value = 1 }}, .action = .{ .errno = 1 } },
    };
    const prog = try seccomp.buildRules(testing.allocator, &rules, .kill_process);
    defer testing.allocator.free(prog);
    const ld = bpf.ld | bpf.w | bpf.abs;
    const jeq = bpf.jmp | bpf.jeq | bpf.k;
    var i: usize = 0;
    // Arch guard, identical to `build`'s.
    try testing.expectEqual(bpf.stmt(ld, seccomp.off_arch), prog[0]);
    try testing.expectEqual(bpf.jump(jeq, audit_arch, 1, 0), prog[1]);
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_process), prog[2]);
    i = 3;
    if (builtin.cpu.arch == .x86_64) {
        try testing.expectEqual(bpf.stmt(ld, seccomp.off_nr), prog[3]);
        try testing.expectEqual(bpf.jump(bpf.jmp | bpf.jge | bpf.k, 0x4000_0000, 0, 1), prog[4]);
        try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_process), prog[5]);
        i = 6;
    }
    // Rule 0: number only — [ld nr, unless the x32 guard left it in the
    // accumulator]; jeq getpid (else skip 1); ret allow.
    if (builtin.cpu.arch != .x86_64) {
        try testing.expectEqual(bpf.stmt(ld, seccomp.off_nr), prog[i]);
        i += 1;
    }
    try testing.expectEqual(bpf.jump(jeq, @intCast(@backingInt(linux.SYS.getpid)), 0, 1), prog[i]);
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow), prog[i + 1]);
    i += 2;
    // Rule 1: no reload (rule 0 had no conditions); jeq socket (else skip 3);
    // ld arg0 LOW word only; jeq 1 (else skip 1); ret errno.
    try testing.expectEqual(bpf.jump(jeq, @intCast(@backingInt(linux.SYS.socket)), 0, 3), prog[i]);
    try testing.expectEqual(bpf.stmt(ld, seccomp.argHalves("arg0").lo), prog[i + 1]);
    try testing.expectEqual(bpf.jump(jeq, 1, 0, 1), prog[i + 2]);
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_errno | 1), prog[i + 3]);
    i += 4;
    try testing.expectEqual(bpf.stmt(bpf.ret | bpf.k, seccomp.ret_kill_process), prog[i]);
    try testing.expectEqual(i + 1, prog.len);
}

test "seccomp.buildRules / build: refused inputs" {
    const gpa = testing.allocator;
    const six: [7]seccomp.ArgCmp = @splat(.{ .arg = 0, .op = .eq, .width = .u32, .value = 0 });
    try testing.expectError(error.InvalidRule, seccomp.buildRules(gpa, &.{.{ .sysno = .read, .when = &six }}, .kill_process));
    try testing.expectError(error.InvalidRule, seccomp.buildRules(gpa, &.{.{ .sysno = .read, .when = &.{.{ .arg = 6, .op = .eq, .width = .u32, .value = 0 }} }}, .kill_process));
    // A `.u32` condition with data past 32 bits; the all-ones default mask and
    // the widest fitting value are fine.
    try testing.expectError(error.InvalidRule, seccomp.buildRules(gpa, &.{.{ .sysno = .read, .when = &.{.{ .arg = 0, .op = .eq, .width = .u32, .value = 1 << 32 }} }}, .kill_process));
    try testing.expectError(error.InvalidRule, seccomp.buildRules(gpa, &.{.{ .sysno = .read, .when = &.{.{ .arg = 0, .op = .masked_eq, .width = .u32, .value = 0, .mask = 0x1_0000_0000 }} }}, .kill_process));
    const fits = try seccomp.buildRules(gpa, &.{.{ .sysno = .read, .when = &.{.{ .arg = 0, .op = .masked_eq, .width = .u32, .value = 0xffff_ffff }} }}, .kill_process);
    gpa.free(fits);
    try testing.expectError(error.InvalidErrno, seccomp.buildRules(gpa, &.{.{ .sysno = .read, .action = .{ .errno = 0 } }}, .kill_process));
    try testing.expectError(error.InvalidErrno, seccomp.buildRules(gpa, &.{}, .{ .errno = 4096 }));
    const many: [seccomp.max_rules + 1]seccomp.Rule = @splat(.{ .sysno = .read });
    try testing.expectError(error.TooManyRules, seccomp.buildRules(gpa, &many, .kill_process));
    // 512 rules × 6 u64 order conditions = 512 × 33 instructions > BPF_MAXINSNS.
    const heavy_conds: [6]seccomp.ArgCmp = @splat(.{ .arg = 1, .op = .ge, .width = .u64, .value = 7 });
    const heavy: [seccomp.max_rules]seccomp.Rule = @splat(.{ .sysno = .read, .when = &heavy_conds });
    try testing.expectError(error.ProgramTooLong, seccomp.buildRules(gpa, &heavy, .kill_process));
    // ...while 512 number-only rules fit (512 × 3 + 7 instructions).
    const light: [seccomp.max_rules]seccomp.Rule = @splat(.{ .sysno = .read });
    const lp = try seccomp.buildRules(gpa, &light, .kill_process);
    defer gpa.free(lp);
    try testing.expect(lp.len <= seccomp.max_program_len);
    // An allow-list whose deny case allows is a no-op filter.
    try testing.expectError(error.InvalidAction, seccomp.build(gpa, &.{.read}, .allow));
    try testing.expectError(error.InvalidAction, seccomp.buildWx(gpa, &.{.read}, .kill_process, .allow));
    // `.allow` IS a valid deny-list default.
    const p = try seccomp.buildRules(gpa, &.{.{ .sysno = .read, .action = .kill_process }}, .allow);
    gpa.free(p);
}

test "landlock access mask grows monotonically with ABI" {
    const m1 = Ruleset.accessMaskForAbi(1);
    const m3 = Ruleset.accessMaskForAbi(3);
    const m5 = Ruleset.accessMaskForAbi(5);
    try testing.expect(m1 & Ruleset.access.truncate == 0); // ABI 1 has no TRUNCATE
    try testing.expect(m3 & Ruleset.access.truncate != 0); // ABI 3 does
    try testing.expect(m5 & Ruleset.access.ioctl_dev != 0); // ABI 5 adds IOCTL_DEV
    try testing.expect(m1 == m1 & m3 and m3 == m3 & m5); // strictly grows
}

test "landlock: ruleset attr size, net and scope masks follow the ABI that introduced each field" {
    // An ABI-1..3 kernel must be handed 8 bytes, 4..5 16 bytes, 6+ all 24.
    try testing.expectEqual(@as(usize, 8), attrSizeForAbi(1));
    try testing.expectEqual(@as(usize, 8), attrSizeForAbi(3));
    try testing.expectEqual(@as(usize, 16), attrSizeForAbi(4));
    try testing.expectEqual(@as(usize, 16), attrSizeForAbi(5));
    try testing.expectEqual(@as(usize, 24), attrSizeForAbi(6));
    try testing.expectEqual(@as(usize, 24), attrSizeForAbi(8));
    try testing.expectEqual(@as(usize, 24), attrSizeForAbi(9));
    try testing.expectEqual(@as(usize, 48), attrSizeForAbi(10));
    try testing.expectEqual(@as(usize, 48), attrSizeForAbi(11));
    try testing.expectEqual(@as(u64, 0), Ruleset.netMaskForAbi(3));
    try testing.expectEqual(Ruleset.access_net.tcp, Ruleset.netMaskForAbi(4));
    try testing.expectEqual(@as(u64, 0), Ruleset.scopeMaskForAbi(5));
    try testing.expectEqual(Ruleset.scope.all, Ruleset.scopeMaskForAbi(6));
    // UAPI values.
    try testing.expectEqual(@as(u64, 15), Ruleset.access_net.all);
    try testing.expectEqual(@as(u64, 3), Ruleset.scope.all);
    // Opt-in: the default `Handled` restricts files only.
    const d: Ruleset.Handled = .{};
    try testing.expectEqual(Ruleset.access.all, d.fs);
    try testing.expectEqual(@as(u64, 0), d.net);
    try testing.expectEqual(@as(u64, 0), d.scoped);
}

test "landlock: restrict flags — logging flags dropped below ABI 7, tsync below ABI 8 is an error, never dropped" {
    const log_all: Ruleset.RestrictFlags = .{ .log_same_exec_off = true, .log_new_exec_on = true, .log_subdomains_off = true };
    try testing.expectEqual(@as(u32, 0), try Ruleset.restrictFlagsForAbi(6, log_all));
    try testing.expectEqual(@as(u32, 0b0111), try Ruleset.restrictFlagsForAbi(7, log_all));
    try testing.expectError(error.ThreadSyncNotSupported, Ruleset.restrictFlagsForAbi(7, .{ .tsync = true }));
    try testing.expectError(error.ThreadSyncNotSupported, Ruleset.restrictFlagsForAbi(1, .{ .tsync = true }));
    // UAPI: LANDLOCK_RESTRICT_SELF_TSYNC = 1 << 3.
    try testing.expectEqual(@as(u32, 1 << 3), try Ruleset.restrictFlagsForAbi(8, .{ .tsync = true }));
    try testing.expectEqual(@as(u32, 0), try Ruleset.restrictFlagsForAbi(8, .{}));
}

// ── real: seccomp (fork children) ────────────────────────────────────────────

// A minimal set that lets a child install a filter and then exit cleanly, but
// deliberately OMITS getpid — the syscall we probe. exit_group must be present
// or the child cannot even terminate.
const seccomp_min_no_getpid = [_]linux.SYS{ .exit, .exit_group, .write };
// The control set: identical but WITH getpid, so the probe is allowed.
const seccomp_min_with_getpid = [_]linux.SYS{ .exit, .exit_group, .write, .getpid };

// Program slices are built once in the parent (see build funcs) and read by the
// child through COW memory; test bodies stash them in these file-scope vars so
// the bare `fn () void` child callbacks can reach them.
var g_kill_prog: []const SockFilter = &.{};
var g_errno_prog: []const SockFilter = &.{};
var g_allow_prog: []const SockFilter = &.{};

fn childSeccompKill() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_kill_prog) catch linux.exit(102);
    _ = linux.getpid(); // not on the list → SIGSYS kills the process
    linux.exit(0); // unreachable if the filter works
}

fn childSeccompErrno() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_errno_prog) catch linux.exit(102);
    const rc = linux.syscall0(.getpid); // raw: observe the raw -errno return
    const e = linux.errno(rc);
    linux.exit(if (e == .PERM) 0 else 42); // ERRNO action → EPERM
}

fn childSeccompControl() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_allow_prog) catch linux.exit(102);
    _ = linux.getpid(); // allowed → runs fine
    linux.exit(7);
}

// Audit S5: a skip must be decided BEFORE the code under test runs, from a
// probe of the kernel ("the mechanism is not here"), never from that code's
// own failure exit. The earlier `if (res.exitedWith(102)) return
// error.SkipZigTest` turned a broken `install` (or a no-op `noNewPrivs`) into
// a green suite: a mutation that disabled Landlock entirely left "15 pass /
// 3 skip", exit 0.
/// Skip gates are written here with raw syscalls, NOT with the module's own
/// probes (`seccomp.available`, `landlockAbiVersion`): a regression in a probe
/// would otherwise skip every test that could notice it, green (review, the same class as audit S5).
fn requireSeccompFilter() !void {
    const action: u32 = linux.SECCOMP.RET.KILL_PROCESS;
    const rc = linux.syscall3(.seccomp, 2, 0, @intFromPtr(&action)); // SECCOMP_GET_ACTION_AVAIL
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest; // no CONFIG_SECCOMP_FILTER / seccomp(2)
}

/// The Landlock ABI by a raw `landlock_create_ruleset(NULL, 0, VERSION)`, or a
/// skip when the kernel has none.
fn requireLandlock() !i32 {
    const rc = linux.syscall3(.landlock_create_ruleset, 0, 0, 1);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest; // pre-5.13 / disabled
    return @intCast(@as(isize, @bitCast(rc)));
}

test "seccomp.available agrees with a real install attempt" {
    // If the probe says filters exist, installing one in a child must not
    // fail; the two must never disagree, or every skip decision is wrong.
    try requireSeccompFilter();
    g_allow_prog = try seccomp.build(testing.allocator, &seccomp_min_with_getpid, .kill_process);
    defer testing.allocator.free(g_allow_prog);
    const control = try runInChild(childSeccompControl);
    try testing.expect(control.exitedWith(7));
}

test "seccomp KILL_PROCESS: denied syscall kills the child; control survives" {
    try requireSeccompFilter();
    g_kill_prog = try seccomp.build(testing.allocator, &seccomp_min_no_getpid, .kill_process);
    defer testing.allocator.free(g_kill_prog);
    g_allow_prog = try seccomp.build(testing.allocator, &seccomp_min_with_getpid, .kill_process);
    defer testing.allocator.free(g_allow_prog);

    const killed = try runInChild(childSeccompKill);
    try testing.expect(!killed.exitedWith(101)); // noNewPrivs failed — the module, not the kernel
    try testing.expect(!killed.exitedWith(102)); // install failed although `available()` said yes
    try testing.expect(killed.killedBy(.SYS)); // SIGSYS

    const control = try runInChild(childSeccompControl);
    try testing.expect(control.exitedWith(7));
}

/// Audit S11: the syscalls added to `default_names`.
const s11_added = [_]linux.SYS{
    .rseq,      .set_robust_list, .getdents64, .epoll_pwait2, .clock_getres, .sched_getaffinity,
    .getrusage, .uname,           .sysinfo,    .close_range,  .faccessat2,   .rt_sigtimedwait,
};

var g_default_prog: []const SockFilter = &.{};

/// Every S11 syscall under the default filter, with arguments that make it
/// fail harmlessly (a bad fd, a null pointer, an empty range). The result is
/// ignored: only reaching `exit(0)` instead of SIGSYS matters.
fn childDefaultAllowsS11() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_default_prog) catch linux.exit(102);
    const bad_fd: usize = @bitCast(@as(isize, -1));
    _ = linux.syscall4(.rseq, 0, 0, 0, 0);
    _ = linux.syscall2(.set_robust_list, 0, 0);
    _ = linux.syscall3(.getdents64, bad_fd, 0, 0);
    _ = linux.syscall6(.epoll_pwait2, bad_fd, 0, 0, 0, 0, 0);
    _ = linux.syscall2(.clock_getres, 0, 0);
    _ = linux.syscall3(.sched_getaffinity, 0, 0, 0);
    _ = linux.syscall2(.getrusage, 0, 0);
    _ = linux.syscall1(.uname, 0);
    _ = linux.syscall1(.sysinfo, 0);
    _ = linux.syscall3(.close_range, 0xFFFF_FF00, 0xFFFF_FFFF, 0);
    _ = linux.syscall4(.faccessat2, bad_fd, 0, 0, 0);
    _ = linux.syscall4(.rt_sigtimedwait, 0, 0, 0, 8);
    linux.exit(0);
}

fn childDefaultPrlimit() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_default_prog) catch linux.exit(102);
    _ = linux.syscall4(.prlimit64, 0, 7, 0, 0); // read-only query, still refused
    linux.exit(0);
}

fn childDefaultSetrlimit() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_default_prog) catch linux.exit(102);
    _ = linux.syscall2(.setrlimit, 7, 0);
    linux.exit(0);
}

test "seccomp default allow-list, installed: the S11 runtime syscalls run, prlimit64/setrlimit are killed (audit S11)" {
    try requireSeccompFilter();
    g_default_prog = try seccomp.buildDefault(testing.allocator, .kill_process);
    defer testing.allocator.free(g_default_prog);

    const allowed = try runInChild(childDefaultAllowsS11);
    try testing.expect(allowed.exitedWith(0));

    // The same program kills a call it does not list, so the pass above is
    // not a filter that allows everything.
    for ([_]*const fn () void{ childDefaultPrlimit, childDefaultSetrlimit }) |child| {
        const killed = try runInChild(child);
        try testing.expect(!killed.exitedWith(101));
        try testing.expect(!killed.exitedWith(102));
        try testing.expect(killed.killedBy(.SYS));
    }
}

test "seccomp ERRNO: denied syscall returns -EPERM instead of dying" {
    try requireSeccompFilter();
    g_errno_prog = try seccomp.build(testing.allocator, &seccomp_min_no_getpid, .{ .errno = @backingInt(E.PERM) });
    defer testing.allocator.free(g_errno_prog);

    const res = try runInChild(childSeccompErrno);
    try testing.expect(res.exitedWith(0)); // getpid saw EPERM, not a signal (101/102/42 are all failures)
}

// ── real: the arch guard's actual job — the i386 `int $0x80` entry (x86-64) ──
//
// On x86-64 the 32-bit compat entry reports `AUDIT_ARCH_I386`, where the same
// number means a different syscall: nr 39 is `getpid` on x86-64 and `mkdir`
// on i386. A filter allowing only `getpid` therefore lets a process create
// directories — unless the arch guard KILLs first. The A1 audit showed both
// `build` and `buildWx` losing this to a `jf: 0 -> 1` mutation with the
// suite green; these children pin the guard by the escape it prevents.
const X86Alias = if (builtin.cpu.arch == .x86_64) struct {
    const low_page: usize = 0x10_0000; // below 4 GiB: reachable from a 32-bit ebx
    const i386_nr_getpid: usize = 20;
    const i386_nr_mkdir: usize = 39; // == x86-64 getpid, allow-listed below
    const dir_name = "zig_sandbox_i386_alias_dir\x00";

    fn int80(nr: usize, a1: usize, a2: usize) usize {
        return asm volatile ("int $0x80"
            : [ret] "={eax}" (-> usize),
            : [nr] "{eax}" (nr),
              [a1] "{ebx}" (a1),
              [a2] "{ecx}" (a2),
            : .{ .memory = true });
    }

    /// Control: does this kernel even take `int $0x80` (CONFIG_IA32_EMULATION)?
    fn childProbeEmulation() void {
        const rc = int80(i386_nr_getpid, 0, 0);
        // A pid is positive and small; ENOSYS/SIGSEGV paths never get here with one.
        linux.exit(if (@as(isize, @bitCast(rc)) > 0) 0 else 3);
    }

    /// Map a low page holding the directory name (the compat entry sees only
    /// 32-bit pointers), install `prog`, then try to mkdir through the i386
    /// alias of an allow-listed x86-64 number. With the guard: SIGSYS. Without:
    /// the directory appears and the child exits 0.
    fn childAliasEscape(prog: []const SockFilter) void {
        const m = linux.mmap(@ptrFromInt(low_page), 4096, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true, .FIXED = true }, -1, 0);
        if (linux.errno(m) != .SUCCESS) linux.exit(110);
        const path: [*]u8 = @ptrFromInt(low_page);
        @memcpy(path[0..dir_name.len], dir_name);
        noNewPrivs() catch linux.exit(101);
        seccomp.install(prog) catch linux.exit(102);
        _ = int80(i386_nr_mkdir, low_page, 0o700); // guard present: never returns
        linux.exit(0);
    }
    fn childBuild() void {
        childAliasEscape(g_alias_prog);
    }
    fn childWx() void {
        childAliasEscape(g_alias_wx_prog);
    }
    fn childMulti() void {
        childAliasEscape(g_alias_multi_prog);
    }

    /// Install `g_compat_prog`, then issue i386 `getpid` (nr 20) through
    /// `int $0x80`: exit 0 when it ran and returned a pid, 3 when it came back
    /// without one; a filter that refuses it never returns (SIGSYS).
    fn childCompatGetpid() void {
        noNewPrivs() catch linux.exit(101);
        seccomp.install(g_compat_prog) catch linux.exit(102);
        const rc = int80(i386_nr_getpid, 0, 0);
        linux.exit(if (@as(isize, @bitCast(rc)) > 0) 0 else 3);
    }
} else struct {};

var g_alias_prog: []const SockFilter = &.{};
var g_alias_wx_prog: []const SockFilter = &.{};
var g_alias_multi_prog: []const SockFilter = &.{};
var g_compat_prog: []const SockFilter = &.{};

fn expectAliasKilled(res: ChildResult) !void {
    // Clean up first so a RED run does not leave the directory behind.
    const created = linux.errno(linux.rmdir("zig_sandbox_i386_alias_dir")) == .SUCCESS;
    try testing.expect(!created); // a directory means the alias went THROUGH the filter
    try testing.expect(!res.exitedWith(101) and !res.exitedWith(102) and !res.exitedWith(110));
    try testing.expect(res.killedBy(.SYS));
}

test "seccomp arch guard (build): the i386 int $0x80 alias of an allowed number is KILLED, not executed (audit S2)" {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            try requireSeccompFilter();
            const probe = try runInChild(X86Alias.childProbeEmulation);
            if (!probe.exitedWith(0)) return error.SkipZigTest; // no CONFIG_IA32_EMULATION here
            g_alias_prog = try seccomp.build(testing.allocator, &seccomp_min_with_getpid, .kill_process);
            defer testing.allocator.free(g_alias_prog);
            try expectAliasKilled(try runInChild(X86Alias.childBuild));
        },
        else => return error.SkipZigTest,
    }
}

test "seccomp arch guard (buildWx): the same i386 alias is KILLED through the W^X-shaped program too (audit S3)" {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            try requireSeccompFilter();
            const probe = try runInChild(X86Alias.childProbeEmulation);
            if (!probe.exitedWith(0)) return error.SkipZigTest;
            // nr 39 must not collide with a W^X block (an i386 nr aliasing
            // mmap/mprotect would be killed by the block's hi-word check, not
            // by the arch guard — the audit's first probe measured exactly
            // that false CAUGHT), so the allow-list has getpid AND the guarded
            // pair.
            const allowed = [_]linux.SYS{ .exit, .exit_group, .write, .getpid, .mmap, .mprotect };
            g_alias_wx_prog = try seccomp.buildWx(testing.allocator, &allowed, .kill_process, .{ .errno = @backingInt(E.PERM) });
            defer testing.allocator.free(g_alias_wx_prog);
            try expectAliasKilled(try runInChild(X86Alias.childWx));
        },
        else => return error.SkipZigTest,
    }
}

test "seccomp.buildRulesWith (x86-64): an i386 allow rule lets an int $0x80 syscall through; without it the ABI is killed" {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            try requireSeccompFilter();
            const probe = try runInChild(X86Alias.childProbeEmulation);
            if (!probe.exitedWith(0)) return error.SkipZigTest; // no CONFIG_IA32_EMULATION here
            const gpa = testing.allocator;
            const native = [_]seccomp.Rule{ .{ .sysno = .exit }, .{ .sysno = .exit_group } };
            const with_getpid = [_]seccomp.CompatRule{ .{ .sysno = .getpid }, .{ .sysno = .exit_group } };
            const without_getpid = [_]seccomp.CompatRule{.{ .sysno = .exit_group }};
            for ([_]seccomp.Dispatch{ .linear, .tree }) |dispatch| {
                // i386 getpid allowed: the call runs (a pid comes back) ...
                const p1 = try seccomp.buildRulesWith(gpa, &native, .kill_process, .{ .i386 = &with_getpid, .dispatch = dispatch });
                defer gpa.free(p1);
                g_compat_prog = p1;
                try testing.expect((try runInChild(X86Alias.childCompatGetpid)).exitedWith(0));
                // ... a compat list without it: the default action (SIGSYS) ...
                const p2 = try seccomp.buildRulesWith(gpa, &native, .kill_process, .{ .i386 = &without_getpid, .dispatch = dispatch });
                defer gpa.free(p2);
                g_compat_prog = p2;
                try testing.expect((try runInChild(X86Alias.childCompatGetpid)).killedBy(.SYS));
                // ... and no compat ABI at all: killed by the arch guard.
                const p3 = try seccomp.buildRulesWith(gpa, &native, .kill_process, .{ .dispatch = dispatch });
                defer gpa.free(p3);
                g_compat_prog = p3;
                try testing.expect((try runInChild(X86Alias.childCompatGetpid)).killedBy(.SYS));
            }
        },
        else => return error.SkipZigTest,
    }
}

test "seccomp.buildRulesWith (x86-64): with both ABIs added, the native getpid allow does not leak to the i386 number it aliases" {
    switch (builtin.cpu.arch) {
        .x86_64 => {
            try requireSeccompFilter();
            const probe = try runInChild(X86Alias.childProbeEmulation);
            if (!probe.exitedWith(0)) return error.SkipZigTest;
            // x86-64 getpid == 39 == i386 mkdir. The i386 list allows only ITS
            // getpid (20), so `int $0x80` nr 39 must die, not create a directory.
            g_alias_multi_prog = try seccomp.buildRulesWith(testing.allocator, &.{ .{ .sysno = .getpid }, .{ .sysno = .exit_group } }, .kill_process, .{
                .i386 = &.{ .{ .sysno = .getpid }, .{ .sysno = .exit_group } },
                .dispatch = .tree,
            });
            defer testing.allocator.free(g_alias_multi_prog);
            try expectAliasKilled(try runInChild(X86Alias.childMulti));
        },
        else => return error.SkipZigTest,
    }
}

// ── real: seccomp W^X preset (fork children) ─────────────────────────────────

var g_wx_prog: []const SockFilter = &.{};

fn childWx() void {
    // A valid RW page, mapped BEFORE the filter goes on, reused by every
    // check below (mmap is itself W^X-guarded too, but PROT_READ|PROT_WRITE
    // never trips the guard).
    const len: usize = 4096;
    const map_rc = linux.mmap(null, len, .{ .READ = true, .WRITE = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (linux.errno(map_rc) != .SUCCESS) linux.exit(110);
    const addr: [*]u8 = @ptrFromInt(map_rc);

    noNewPrivs() catch linux.exit(101);
    seccomp.install(g_wx_prog) catch linux.exit(102);

    // 1. Safe combo (no EXEC) must still work.
    if (linux.errno(linux.mprotect(addr, len, .{ .READ = true, .WRITE = true })) != .SUCCESS) linux.exit(30);

    // 2. The actual W^X violation must be denied by our guard: EPERM (our
    //    configured wx_action), not a SIGSYS/crash — so it's distinguishable
    //    from the process just dying for some unrelated reason.
    const bad_rc = linux.mprotect(addr, len, .{ .READ = true, .WRITE = true, .EXEC = true });
    if (linux.errno(bad_rc) != .PERM) linux.exit(31);

    // 3. A crafted prot register whose LOW 32 bits alone are just PROT_READ
    //    (would sail past a naive low-word-only AND-mask check) but whose
    //    HIGH 32 bits are non-zero must ALSO be denied by our filter, not
    //    reach the real kernel mprotect (which would answer EINVAL for an
    //    unrecognized prot value, not our EPERM) — proves the hi-word
    //    compare is load-bearing, not decorative.
    const crafted: usize = (@as(usize, 1) << 32) | @as(usize, 1); // hi=1, lo=PROT_READ
    const crafted_rc = linux.syscall3(.mprotect, @intFromPtr(addr), len, crafted);
    if (linux.errno(crafted_rc) != .PERM) linux.exit(32);

    // 4. mmap's own guard: requesting an executable+writable mapping
    //    directly must also be denied (both mmap and mprotect share it).
    const bad_mmap_rc = linux.mmap(null, len, .{ .READ = true, .WRITE = true, .EXEC = true }, .{ .TYPE = .PRIVATE, .ANONYMOUS = true }, -1, 0);
    if (linux.errno(bad_mmap_rc) != .PERM) linux.exit(33);

    linux.exit(0);
}

test "seccomp W^X guard: RW mprotect/mmap allowed, RWX and crafted hi-word denied" {
    try requireSeccompFilter();
    const allowed = [_]linux.SYS{ .exit, .exit_group, .mmap, .mprotect };
    g_wx_prog = try seccomp.buildWx(testing.allocator, &allowed, .kill_process, .{ .errno = @backingInt(E.PERM) });
    defer testing.allocator.free(g_wx_prog);

    const res = try runInChild(childWx);
    try testing.expect(res.exitedWith(0));
}

// ── real: seccomp(2) + TSYNC (fork children, incl. cross-thread) ────────────

var g_tsync_kill_prog: []const SockFilter = &.{};
var g_tsync_allow_prog: []const SockFilter = &.{};

fn childTsyncKill() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.installTsync(g_tsync_kill_prog) catch |e| switch (e) {
        error.SeccompFailed => linux.exit(102),
        error.ThreadSyncFailed => linux.exit(103),
        error.NoNewPrivsRequired => linux.exit(104),
    };
    _ = linux.getpid(); // not on the list → SIGSYS kills the process
    linux.exit(0); // unreachable if the filter works
}

fn childTsyncControl() void {
    noNewPrivs() catch linux.exit(101);
    seccomp.installTsync(g_tsync_allow_prog) catch |e| switch (e) {
        error.SeccompFailed => linux.exit(102),
        error.ThreadSyncFailed => linux.exit(103),
        error.NoNewPrivsRequired => linux.exit(104),
    };
    _ = linux.getpid(); // allowed → runs fine
    linux.exit(7);
}

test "seccomp(2)+TSYNC: denied syscall kills the child; control survives (single thread)" {
    try requireSeccompFilter();
    g_tsync_kill_prog = try seccomp.build(testing.allocator, &seccomp_min_no_getpid, .kill_process);
    defer testing.allocator.free(g_tsync_kill_prog);
    g_tsync_allow_prog = try seccomp.build(testing.allocator, &seccomp_min_with_getpid, .kill_process);
    defer testing.allocator.free(g_tsync_allow_prog);

    const killed = try runInChild(childTsyncKill);
    // 102/103 here are failures of installTsync on a single thread that has
    // set no_new_privs — nothing to skip past.
    try testing.expect(killed.killedBy(.SYS));

    const control = try runInChild(childTsyncControl);
    try testing.expect(control.exitedWith(7));
}

// The real point of TSYNC: a filter installed on the MAIN thread must also
// reach a WORKER thread that was already running beforehand — the prctl form
// (`install`) provably does not (it only ever touches the calling thread).
// Allow-list needed for the harness itself to keep working *after* install:
// futex + munmap (std.Thread.join's internals) and nanosleep (our busy-wait).
// getpid is the one deliberately denied call.
const tsync_prop_allowed = [_]linux.SYS{ .exit, .exit_group, .futex, .munmap, .nanosleep };
var g_tsync_prop_prog: []const SockFilter = &.{};

fn tsyncWorker(ready: *std.atomic.Value(bool), release: *std.atomic.Value(bool)) void {
    ready.store(true, .release);
    while (!release.load(.acquire)) {
        var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 }; // 1ms
        _ = linux.nanosleep(&ts, null);
    }
    _ = linux.getpid(); // denied by the filter installed on the MAIN thread
    // Only reached if TSYNC failed to propagate to this thread.
    linux.exit(1);
}

/// `SIGALRM` after `seconds`, whatever the process is doing.
///
/// ⚠ NOT `alarm(2)`. That syscall exists only in the x86 tables; the "generic"
/// syscall ABI every other architecture uses (arm64 included) has no
/// `SYS_alarm` at all, so `linux.syscall1(.alarm, …)` is not a portability
/// wart — it fails to COMPILE on arm64 with "enum 'Arm64' has no member named
/// 'alarm'". Caught by the arm64 lane, the first run of this
/// module on anything but x86_64. `setitimer(ITIMER_REAL, …)` is the portable
/// spelling and is what glibc's `alarm()` itself calls there.
///
/// ⚠ The syscall is issued directly rather than through `linux.setitimer`,
/// which declares `*const itimerspec` — NANOseconds. The kernel reads
/// `struct itimerval` — MICROseconds. Both are two pairs of longs, so they
/// agree byte for byte only while the sub-second field is zero; through that
/// declaration any future sub-second value would silently mean 1000× less.
fn armWatchdog(seconds: isize) void {
    const itimerval = extern struct { interval: linux.timeval, value: linux.timeval };
    var it: itimerval = .{
        .interval = .{ .sec = 0, .usec = 0 },
        .value = .{ .sec = seconds, .usec = 0 },
    };
    _ = linux.syscall3(.setitimer, @intCast(@backingInt(linux.ITIMER.REAL)), @intFromPtr(&it), 0);
}

fn childTsyncPropagation() void {
    // Watchdog: if the join/propagation logic below ever wedges, self-
    // terminate rather than hang the test runner's waitpid forever.
    armWatchdog(5);

    var ready = std.atomic.Value(bool).init(false);
    var release = std.atomic.Value(bool).init(false);
    const worker = std.Thread.spawn(.{}, tsyncWorker, .{ &ready, &release }) catch linux.exit(120);

    while (!ready.load(.acquire)) {
        var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&ts, null);
    }

    noNewPrivs() catch linux.exit(101);
    // KILL_PROCESS + TSYNC: if the sync reaches the worker, its getpid()
    // below brings down the WHOLE process (not just that one thread) — an
    // unambiguous, race-free signal that doesn't depend on cross-thread
    // messaging surviving the kill.
    seccomp.installTsync(g_tsync_prop_prog) catch |e| switch (e) {
        error.SeccompFailed => linux.exit(102),
        error.ThreadSyncFailed => linux.exit(103),
        error.NoNewPrivsRequired => linux.exit(104),
    };
    release.store(true, .release);
    worker.join(); // only returns if the worker survived getpid() (no propagation)
    linux.exit(55); // reached only when TSYNC did NOT propagate to the worker
}

test "seccomp(2)+TSYNC: filter installed on main thread also kills a pre-existing worker thread" {
    g_tsync_prop_prog = try seccomp.build(testing.allocator, &tsync_prop_allowed, .kill_process);
    defer testing.allocator.free(g_tsync_prop_prog);

    try requireSeccompFilter();
    const res = try runInChild(childTsyncPropagation);
    if (res.exitedWith(120)) return error.SkipZigTest; // couldn't even spawn a thread here — not the module's code
    try testing.expect(res.killedBy(.SYS)); // TSYNC propagated: whole process died (102/103/55 are failures)
}

// Audit S16: `ThreadSyncFailed`'s whole reason to exist — a POSITIVE return
// from the TSYNC syscall, which `linux.errno()` decodes as `.SUCCESS` because
// it only recognizes values in `(-4096, 0)` as errors — had no witness.
// Reproduced by a probe: TSYNC fails for a sibling thread whose OWN filter chain has
// already diverged from the caller's — concretely, a worker that installed
// its own single-thread filter via `install()` BEFORE the main thread calls
// `installTsync()`. Measured raw: `seccomp(TSYNC)` returned the worker's tid
// (236337 in that run) and `linux.errno()` on it read `.SUCCESS`.
var g_tsync_collision_worker_prog: []const SockFilter = &.{};
var g_tsync_collision_main_prog: []const SockFilter = &.{};

fn tsyncCollisionWorker(ready: *std.atomic.Value(bool), release: *std.atomic.Value(bool)) void {
    noNewPrivs() catch linux.exit(101);
    // The worker's OWN single-thread install — NOT through TSYNC. This is
    // what makes its filter chain diverge from the main thread's.
    seccomp.install(g_tsync_collision_worker_prog) catch linux.exit(102);
    ready.store(true, .release);
    while (!release.load(.acquire)) {
        var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
}

fn childTsyncCollision() void {
    armWatchdog(5);
    var ready = std.atomic.Value(bool).init(false);
    var release = std.atomic.Value(bool).init(false);
    const worker = std.Thread.spawn(.{}, tsyncCollisionWorker, .{ &ready, &release }) catch linux.exit(120);

    while (!ready.load(.acquire)) {
        var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&ts, null);
    }

    noNewPrivs() catch linux.exit(101);
    const result = seccomp.installTsync(g_tsync_collision_main_prog);
    release.store(true, .release);
    worker.join();

    if (result) |_| {
        // The bug this test exists to catch: a positive-tid return silently
        // read as success.
        linux.exit(200);
    } else |e| switch (e) {
        error.ThreadSyncFailed => linux.exit(0), // correctly detected
        error.SeccompFailed => linux.exit(201),
        error.NoNewPrivsRequired => linux.exit(202),
    }
}

test "seccomp(2)+TSYNC: a sibling thread with its own prior, different filter is reported as ThreadSyncFailed, not silently as success (audit S16)" {
    try requireSeccompFilter();
    // Both need futex + munmap + nanosleep to keep `std.Thread.spawn`/`.join`
    // itself working once a filter is live on that thread — same reasoning as
    // `tsync_prop_allowed` above. Byte-identical program CONTENT is fine: two
    // SEPARATE `install()` calls still diverge as kernel objects, which is
    // the actual condition TSYNC's sync check is sensitive to, not content.
    g_tsync_collision_worker_prog = try seccomp.build(testing.allocator, &tsync_prop_allowed, .kill_process);
    defer testing.allocator.free(g_tsync_collision_worker_prog);
    g_tsync_collision_main_prog = try seccomp.build(testing.allocator, &tsync_prop_allowed, .kill_process);
    defer testing.allocator.free(g_tsync_collision_main_prog);

    const res = try runInChild(childTsyncCollision);
    if (res.exitedWith(120)) return error.SkipZigTest; // couldn't spawn a thread here
    if (res.exitedWith(200)) return error.PositiveTidReadAsSuccess;
    try testing.expect(res.exitedWith(0));
}

// ── real: seccomp.buildRules (fork children) ─────────────────────────────────

const af_unix: u64 = 1;
const af_inet: u64 = 2;

/// A deny-list over the real kernel: `socket(AF_UNIX, …)` refused with EPERM,
/// `close(fd ≥ 1000)` refused with EPERM, everything else allowed.
fn rulesDenyList(gpa: Allocator) ![]SockFilter {
    return seccomp.buildRules(gpa, &.{
        .{ .sysno = .socket, .when = &.{.{ .arg = 0, .op = .eq, .width = .u32, .value = af_unix }}, .action = .{ .errno = @backingInt(E.PERM) } },
        .{ .sysno = .close, .when = &.{.{ .arg = 0, .op = .ge, .width = .u32, .value = 1000 }}, .action = .{ .errno = @backingInt(E.PERM) } },
    }, .allow);
}

var g_rules_prog: []const SockFilter = &.{};

fn childRulesDenyList() void {
    noNewPrivs() catch linux.exit(82);
    seccomp.install(g_rules_prog) catch linux.exit(83);
    // The condition matches: refused.
    if (linux.errno(linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0)) != .PERM) linux.exit(10);
    // Junk above bit 31 of an `int` argument: the kernel creates an AF_UNIX
    // socket from the low word, so a `.u32` condition must still refuse it.
    if (linux.errno(linux.syscall3(.socket, (@as(usize, 1) << 32) | af_unix, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0)) != .PERM) linux.exit(11);
    // The condition does not match: allowed (AF_INET socket created).
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) linux.exit(12);
    _ = linux.close(@intCast(@as(isize, @bitCast(rc))));
    // The `ge 1000` boundary: 999 reaches the kernel (EBADF), 1000 does not.
    if (linux.errno(linux.close(999)) != .BADF) linux.exit(20);
    if (linux.errno(linux.close(1000)) != .PERM) linux.exit(21);
    linux.exit(0);
}

test "seccomp.buildRules on the kernel: argument conditions decide, a junk high word does not bypass a .u32 rule, ge is exact at the boundary" {
    try requireSeccompFilter();
    const prog = try rulesDenyList(testing.allocator);
    defer testing.allocator.free(prog);
    g_rules_prog = prog;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childRulesDenyList)).status);
}

fn childRulesX32() void {
    noNewPrivs() catch linux.exit(82);
    seccomp.install(g_rules_prog) catch linux.exit(83);
    // x32 `getpid` (nr 39 | __X32_SYSCALL_BIT): killed by the guard whether or
    // not this kernel has x32 at all (without the guard: ENOSYS or a pid).
    // Raw `syscall`: std's wrappers take a `SYS` enum, which has no x32 numbers.
    if (builtin.cpu.arch == .x86_64) _ = asm volatile ("syscall"
        : [ret] "={rax}" (-> usize),
        : [nr] "{rax}" (@as(usize, 0x4000_0000 | 39)),
        : .{ .rcx = true, .r11 = true, .memory = true });
    linux.exit(1);
}

test "seccomp.buildRules on the kernel (x86-64): a deny-list kills x32-numbered syscalls instead of letting them past" {
    if (builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    try requireSeccompFilter();
    const prog = try seccomp.buildRules(testing.allocator, &.{.{ .sysno = .getpid, .action = .kill_process }}, .allow);
    defer testing.allocator.free(prog);
    g_rules_prog = prog;
    const res = try runInChild(childRulesX32);
    try testing.expect(res.killedBy(.SYS));
}

fn childRulesOverlap() void {
    noNewPrivs() catch linux.exit(82);
    seccomp.install(g_rules_prog) catch linux.exit(83);
    // getppid ignores its arguments, so any values are safe to pass.
    // Only the second rule matches: a2 in [1064063461, 0xffffffff), a3 small.
    if (linux.errno(linux.syscall6(.getppid, 10, 0xffff_ffff, 1064063461, 0xffff_fffe, 0, 5)) != .NOENT) linux.exit(10);
    // The first rule matches.
    if (linux.errno(linux.syscall6(.getppid, 0, 0, 0xffff_ffff, 0, 0, 0)) != .NOENT) linux.exit(11);
    // Neither: a2 below both bounds; and a2 in range with a3 at the bound.
    if (linux.errno(linux.syscall6(.getppid, 0, 0, 1064063460, 0, 0, 0)) != .SUCCESS) linux.exit(12);
    if (linux.errno(linux.syscall6(.getppid, 0, 0, 1064063461, 0xffff_ffff, 0, 0)) != .SUCCESS) linux.exit(13);
    linux.exit(0);
}

test "seccomp.buildRules on the kernel: two conditional rules of one syscall on the same argument both hold (libseccomp 2.6.0 drops the second)" {
    // Found by tools/interop.zig against libseccomp 2.6.0: added there, the
    // second rule is missing from `seccomp_export_pfc`, and the kernel lets
    // the first call below through.
    try requireSeccompFilter();
    const prog = try seccomp.buildRules(testing.allocator, &.{
        .{ .sysno = .getppid, .when = &.{.{ .arg = 2, .op = .ge, .width = .u32, .value = 0xffff_ffff }}, .action = .{ .errno = @backingInt(E.NOENT) } },
        .{ .sysno = .getppid, .when = &.{
            .{ .arg = 2, .op = .ge, .width = .u32, .value = 1064063461 },
            .{ .arg = 3, .op = .lt, .width = .u32, .value = 0xffff_ffff },
        }, .action = .{ .errno = @backingInt(E.NOENT) } },
    }, .allow);
    defer testing.allocator.free(prog);
    g_rules_prog = prog;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childRulesOverlap)).status);
}

fn childRulesLog() void {
    noNewPrivs() catch linux.exit(82);
    seccomp.install(g_rules_prog) catch linux.exit(83);
    // `.log` default: every syscall still runs.
    if (linux.getpid() <= 0) linux.exit(10);
    linux.exit(0);
}

test "seccomp .log action: the profiling default lets every call run" {
    try requireSeccompFilter();
    if (!seccomp.actionAvailable(.log)) return error.SkipZigTest; // pre-4.14
    try testing.expect(seccomp.actionAvailable(.kill_process));
    const prog = try seccomp.build(testing.allocator, &.{ .exit, .exit_group }, .log);
    defer testing.allocator.free(prog);
    g_rules_prog = prog;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childRulesLog)).status);
}

// ── real: landlock (fork children) ───────────────────────────────────────────

// Absolute paths shared with the child via COW memory. Filled by the test body
// before forking.
var g_ll_allowed_dir: [:0]const u8 = "";
var g_ll_allowed_file: [:0]const u8 = "";
const ll_forbidden_file: [:0]const u8 = "/etc/passwd"; // exists, outside the allow-list

fn openReadonly(path: [*:0]const u8) E {
    const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    const e = linux.errno(rc);
    if (e == .SUCCESS) _ = linux.close(@intCast(@as(isize, @bitCast(rc))));
    return e;
}

fn childLandlock() void {
    var rs = Ruleset.init() catch linux.exit(80);
    defer rs.deinit();
    rs.allowPath(g_ll_allowed_dir.ptr, Ruleset.access.read_only) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);

    // Forbidden read must now be blocked (EACCES).
    const forbidden = openReadonly(ll_forbidden_file.ptr);
    if (forbidden != .ACCES and forbidden != .PERM) linux.exit(30);
    // Allowed read must still work.
    if (openReadonly(g_ll_allowed_file.ptr) != .SUCCESS) linux.exit(31);
    linux.exit(0);
}

// Paths for the write-denial test: a second directory OUTSIDE the allow-list
// holding an existing victim file, and names for things the child must fail
// to create.
var g_ll_outside_victim: [:0]const u8 = "";
var g_ll_outside_new: [:0]const u8 = "";
var g_ll_outside_dir: [:0]const u8 = "";
var g_ll_inside_new: [:0]const u8 = "";

fn expectDenied(e: E) bool {
    return e == .ACCES or e == .PERM;
}

/// Audit S1: with `init()` handling every right, a tree allowed `read_only`
/// is read-only, and the rest of the filesystem is closed for WRITING too —
/// not just for reading. Before, `init(access.read_only)` handled only
/// read_file|read_dir, so create/truncate/mkdir/symlink/unlink outside the
/// allow-list (and writes INSIDE the "read-only" tree) all succeeded.
fn childLandlockDeniesWrites() void {
    var rs = Ruleset.init() catch linux.exit(80);
    defer rs.deinit();
    rs.allowPath(g_ll_allowed_dir.ptr, Ruleset.access.read_only) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);

    // Reading the allowed file still works (the ruleset is not simply "deny everything").
    if (openReadonly(g_ll_allowed_file.ptr) != .SUCCESS) linux.exit(31);
    // CREATE a new file outside the allow-list.
    if (!expectDenied(linux.errno(linux.open(g_ll_outside_new.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600)))) linux.exit(40);
    // OVERWRITE an existing file outside.
    if (!expectDenied(linux.errno(linux.open(g_ll_outside_victim.ptr, .{ .ACCMODE = .WRONLY, .TRUNC = true, .CLOEXEC = true }, 0)))) linux.exit(41);
    // MKDIR outside.
    if (!expectDenied(linux.errno(linux.mkdir(g_ll_outside_dir.ptr, 0o700)))) linux.exit(42);
    // SYMLINK outside.
    if (!expectDenied(linux.errno(linux.symlink("/etc/shadow", g_ll_outside_dir.ptr)))) linux.exit(43);
    // UNLINK outside.
    if (!expectDenied(linux.errno(linux.unlink(g_ll_outside_victim.ptr)))) linux.exit(44);
    // And a WRITE inside the read-only tree is denied too — read_only grants reading.
    if (!expectDenied(linux.errno(linux.open(g_ll_inside_new.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600)))) linux.exit(45);
    linux.exit(0);
}

/// Positive control for the above: `read_write` on the allowed tree does
/// permit creating a file there, so `init()` did not brick the process.
fn childLandlockReadWriteTree() void {
    var rs = Ruleset.init() catch linux.exit(80);
    defer rs.deinit();
    rs.allowPath(g_ll_allowed_dir.ptr, Ruleset.access.read_write) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);
    const rc = linux.open(g_ll_inside_new.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600);
    if (linux.errno(rc) != .SUCCESS) linux.exit(46);
    _ = linux.close(@intCast(@as(isize, @bitCast(rc))));
    if (linux.errno(linux.unlink(g_ll_inside_new.ptr)) != .SUCCESS) linux.exit(47);
    // Still no reaching outside.
    if (!expectDenied(linux.errno(linux.open(g_ll_outside_new.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .CLOEXEC = true }, 0o600)))) linux.exit(40);
    linux.exit(0);
}

const LandlockFixture = struct {
    dir_buf: [64]u8 = undefined,
    file_buf: [80]u8 = undefined,
    out_dir_buf: [80]u8 = undefined,
    out_victim_buf: [96]u8 = undefined,
    out_new_buf: [96]u8 = undefined,
    out_sub_buf: [96]u8 = undefined,
    in_new_buf: [96]u8 = undefined,
    dir: [:0]const u8 = "",
    file: [:0]const u8 = "",
    out_dir: [:0]const u8 = "",
    out_victim: [:0]const u8 = "",
    out_new: [:0]const u8 = "",
    out_sub: [:0]const u8 = "",
    in_new: [:0]const u8 = "",

    /// Skip decisions are made HERE, before any child runs: no Landlock, no
    /// /etc/passwd, or no writable /tmp are all "the mechanism/fixture is not
    /// here" — a child later failing is the module failing.
    fn setup(f: *LandlockFixture) !void {
        _ = try requireLandlock(); // pre-5.13 / disabled
        if (openReadonly(ll_forbidden_file) != .SUCCESS) return error.SkipZigTest; // no /etc/passwd
        const pid = linux.getpid();
        f.dir = try std.mem.printSentinel(&f.dir_buf, "/tmp/zig_sandbox_ll_{d}", .{pid}, 0);
        f.file = try std.mem.printSentinel(&f.file_buf, "{s}/ok.txt", .{f.dir}, 0);
        f.out_dir = try std.mem.printSentinel(&f.out_dir_buf, "/tmp/zig_sandbox_ll_{d}_outside", .{pid}, 0);
        f.out_victim = try std.mem.printSentinel(&f.out_victim_buf, "{s}/victim.txt", .{f.out_dir}, 0);
        f.out_new = try std.mem.printSentinel(&f.out_new_buf, "{s}/created.txt", .{f.out_dir}, 0);
        f.out_sub = try std.mem.printSentinel(&f.out_sub_buf, "{s}/newdir", .{f.out_dir}, 0);
        f.in_new = try std.mem.printSentinel(&f.in_new_buf, "{s}/written.txt", .{f.dir}, 0);
        _ = linux.mkdir(f.dir.ptr, 0o700); // ignore EEXIST from a prior run
        _ = linux.mkdir(f.out_dir.ptr, 0o700);
        for ([_][:0]const u8{ f.file, f.out_victim }) |p| {
            const fd_rc = linux.open(p.ptr, .{ .ACCMODE = .WRONLY, .CREAT = true, .TRUNC = true, .CLOEXEC = true }, 0o600);
            if (linux.errno(fd_rc) != .SUCCESS) return error.SkipZigTest; // /tmp not writable
            const fd: i32 = @intCast(@as(isize, @bitCast(fd_rc)));
            _ = linux.write(fd, "allowed\n", 8);
            _ = linux.close(fd);
        }
        g_ll_allowed_dir = f.dir;
        g_ll_allowed_file = f.file;
        g_ll_outside_dir = f.out_sub;
        g_ll_outside_victim = f.out_victim;
        g_ll_outside_new = f.out_new;
        g_ll_inside_new = f.in_new;
    }

    fn teardown(f: *LandlockFixture) void {
        _ = linux.unlink(f.in_new.ptr);
        _ = linux.unlink(f.file.ptr);
        _ = linux.rmdir(f.dir.ptr);
        _ = linux.unlink(f.out_new.ptr);
        _ = linux.unlink(f.out_victim.ptr);
        _ = linux.unlink(f.out_sub.ptr); // a symlink, if the child managed one
        _ = linux.rmdir(f.out_sub.ptr);
        _ = linux.rmdir(f.out_dir.ptr);
    }
};

test "landlock: child restricted to a temp dir cannot read /etc/passwd, can read allowed" {
    var f: LandlockFixture = .{};
    try f.setup();
    defer f.teardown();
    const res = try runInChild(childLandlock);
    // 80 (init failed) is a FAILURE here: landlockAbiVersion said Landlock exists.
    try testing.expect(res.exitedWith(0));
}

test "landlock: init() + allowPath(read_only) denies create/overwrite/mkdir/symlink/unlink outside AND writes inside (audit S1)" {
    var f: LandlockFixture = .{};
    try f.setup();
    defer f.teardown();
    const res = try runInChild(childLandlockDeniesWrites);
    try testing.expect(res.exitedWith(0));
}

test "landlock: init() + allowPath(read_write) still permits creating a file in the allowed tree (positive control)" {
    var f: LandlockFixture = .{};
    try f.setup();
    defer f.teardown();
    const res = try runInChild(childLandlockReadWriteTree);
    try testing.expect(res.exitedWith(0));
}

test "landlock: initHandling(read_only) is the explicit, weaker form — access.all is what init() handles" {
    _ = try requireLandlock();
    var narrow = try Ruleset.initHandling(Ruleset.access.read_only);
    defer narrow.deinit();
    try testing.expectEqual(Ruleset.access.read_only, narrow.handled);
    var full = try Ruleset.init();
    defer full.deinit();
    try testing.expectEqual(Ruleset.accessMaskForAbi(full.abi), full.handled);
    try testing.expect(full.handled & Ruleset.access.write_file != 0);
    try testing.expect(full.handled & Ruleset.access.make_dir != 0);
    try testing.expect(full.handled & Ruleset.access.make_sym != 0);
    try testing.expect(full.handled & Ruleset.access.remove_file != 0);
    try testing.expectEqual(@as(u64, (1 << 17) - 1), Ruleset.access.all);
}

test "landlock: allowPath refuses a symlink by name instead of granting its target (audit S10)" {
    _ = try requireLandlock();
    var link_buf: [64]u8 = undefined;
    const link_z = try std.mem.printSentinel(&link_buf, "/tmp/zig_sandbox_ll_{d}_link", .{linux.getpid()}, 0);
    _ = linux.unlink(link_z.ptr);
    if (linux.errno(linux.symlink("/", link_z.ptr)) != .SUCCESS) return error.SkipZigTest; // /tmp not writable
    defer _ = linux.unlink(link_z.ptr);
    var rs = try Ruleset.init();
    defer rs.deinit();
    try testing.expectError(error.PathIsSymlink, rs.allowPath(link_z.ptr, Ruleset.access.read_only));
    // The real directory behind an intermediate symlink component is fine:
    // O_NOFOLLOW applies to the final component only.
    try rs.allowPath("/tmp", Ruleset.access.read_only);
}

// Audit S4: `landlock_restrict_self` without flags confines the calling thread
// only (TSYNC exists from ABI 8 — `restrictSelfAllThreads`, tested below). This
// pins the measured kernel behaviour so the docs' "restrict BEFORE spawning
// workers" is a tested statement, not a hope.
var g_ll_worker_result: std.atomic.Value(u32) = .init(0);

fn landlockWorker(release: *std.atomic.Value(bool)) void {
    while (!release.load(.acquire)) {
        var ts = linux.timespec{ .sec = 0, .nsec = 1_000_000 };
        _ = linux.nanosleep(&ts, null);
    }
    g_ll_worker_result.store(if (openReadonly(ll_forbidden_file.ptr) == .SUCCESS) 1 else 2, .release);
}

fn childLandlockThreads() void {
    armWatchdog(5);
    var release = std.atomic.Value(bool).init(false);
    const worker = std.Thread.spawn(.{}, landlockWorker, .{&release}) catch linux.exit(120);
    var rs = Ruleset.init() catch linux.exit(80);
    defer rs.deinit();
    rs.allowPath(g_ll_allowed_dir.ptr, Ruleset.access.read_only) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);
    // Main thread: confined.
    if (!expectDenied(openReadonly(ll_forbidden_file.ptr))) linux.exit(30);
    release.store(true, .release);
    worker.join();
    // Worker spawned BEFORE restrictSelf: NOT confined (1). 2 would mean the
    // kernel now propagates — a change worth knowing about by name.
    linux.exit(if (g_ll_worker_result.load(.acquire) == 1) 0 else 50);
}

test "landlock: restrictSelf confines the calling thread only — a worker spawned before it is not confined (audit S4)" {
    var f: LandlockFixture = .{};
    try f.setup();
    defer f.teardown();
    const res = try runInChild(childLandlockThreads);
    if (res.exitedWith(120)) return error.SkipZigTest; // could not spawn a thread here
    try testing.expect(res.exitedWith(0));
}

/// The ABI 8 counterpart of the test above: `restrictSelfAllThreads` reaches
/// the worker that already exists.
fn childLandlockAllThreads() void {
    armWatchdog(5);
    var release = std.atomic.Value(bool).init(false);
    const worker = std.Thread.spawn(.{}, landlockWorker, .{&release}) catch linux.exit(120);
    var rs = Ruleset.init() catch linux.exit(80);
    defer rs.deinit();
    rs.allowPath(g_ll_allowed_dir.ptr, Ruleset.access.read_only) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelfAllThreads() catch linux.exit(83);
    if (!expectDenied(openReadonly(ll_forbidden_file.ptr))) linux.exit(30);
    release.store(true, .release);
    worker.join();
    // 2 = the worker's open was denied: the domain reached it.
    linux.exit(if (g_ll_worker_result.load(.acquire) == 2) 0 else 51);
}

test "landlock: restrictSelfAllThreads (TSYNC, ABI 8) confines a worker spawned before it" {
    var f: LandlockFixture = .{};
    try f.setup();
    defer f.teardown();
    // Raw query, not the probe under test (a probe one ABI low skipped this, green).
    if ((try requireLandlock()) < 8) return error.SkipZigTest;
    g_ll_worker_result.store(0, .release);
    const res = try runInChild(childLandlockAllThreads);
    if (res.exitedWith(120)) return error.SkipZigTest; // could not spawn a thread here
    try testing.expectEqual(@as(u32, 0), res.status);
}

// ── real: landlock network rules and scopes (fork children) ──────────────────

/// Two loopback TCP listeners owned by the test process: the child may
/// connect to `allowed` only, and `taken` doubles as an in-use port whose
/// bind the child must see refused by Landlock (EACCES) where an unconfined
/// process sees EADDRINUSE — so the denial cannot be mistaken for the port
/// merely being busy.
var g_ll_port_allowed: u16 = 0;
var g_ll_port_taken: u16 = 0;

fn tcpSocket() ?i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(@as(isize, @bitCast(rc)));
}

fn loopback(port: u16) linux.sockaddr.in {
    return .{
        .port = std.mem.nativeToBig(u16, port),
        .addr = std.mem.nativeToBig(u32, 0x7f00_0001),
    };
}

fn bindLoopback(fd: i32, port: u16) E {
    const sa = loopback(port);
    return linux.errno(linux.bind(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)));
}

fn connectLoopback(fd: i32, port: u16) E {
    const sa = loopback(port);
    return linux.errno(linux.connect(fd, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)));
}

/// Bind + listen on an ephemeral loopback port; null when loopback is not
/// usable here (the test then skips before any child runs).
fn listenLoopback(port_out: *u16) ?i32 {
    const fd = tcpSocket() orelse return null;
    if (bindLoopback(fd, 0) != .SUCCESS or linux.errno(linux.listen(fd, 4)) != .SUCCESS) {
        _ = linux.close(fd);
        return null;
    }
    var sa: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (linux.errno(linux.getsockname(fd, @ptrCast(&sa), &len)) != .SUCCESS) {
        _ = linux.close(fd);
        return null;
    }
    port_out.* = std.mem.bigToNative(u16, sa.port);
    return fd;
}

/// Exit codes: 1x = bind, 2x = connect; the child checks the allowed case
/// before the denied one so a ruleset that denies everything fails as well.
fn childLandlockNet() void {
    var rs = Ruleset.initWith(.{ .fs = 0, .net = Ruleset.access_net.tcp }) catch linux.exit(80);
    defer rs.deinit();
    if (rs.handled_net != Ruleset.access_net.tcp) linux.exit(84);
    rs.allowPort(0, Ruleset.access_net.bind_tcp) catch linux.exit(81);
    rs.allowPort(g_ll_port_allowed, Ruleset.access_net.connect_tcp) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);

    const b1 = tcpSocket() orelse linux.exit(90);
    if (bindLoopback(b1, 0) != .SUCCESS) linux.exit(10); // port 0 granted
    const b2 = tcpSocket() orelse linux.exit(90);
    if (bindLoopback(b2, g_ll_port_taken) != .ACCES) linux.exit(11); // not EADDRINUSE
    const c1 = tcpSocket() orelse linux.exit(90);
    if (connectLoopback(c1, g_ll_port_allowed) != .SUCCESS) linux.exit(20);
    const c2 = tcpSocket() orelse linux.exit(90);
    if (connectLoopback(c2, g_ll_port_taken) != .ACCES) linux.exit(21);
    linux.exit(0);
}

/// Control: the same calls unconfined — what the confined child's EACCES
/// would otherwise have been.
fn childLandlockNetControl() void {
    const b2 = tcpSocket() orelse linux.exit(90);
    if (bindLoopback(b2, g_ll_port_taken) != .ADDRINUSE) linux.exit(11);
    const c2 = tcpSocket() orelse linux.exit(90);
    if (connectLoopback(c2, g_ll_port_taken) != .SUCCESS) linux.exit(21);
    linux.exit(0);
}

test "landlock net (ABI 4): bind/connect only on granted TCP ports; EACCES, not EADDRINUSE, on a busy denied port" {
    if ((try requireLandlock()) < 4) return error.SkipZigTest;
    const a = listenLoopback(&g_ll_port_allowed) orelse return error.SkipZigTest;
    defer _ = linux.close(a);
    const t = listenLoopback(&g_ll_port_taken) orelse return error.SkipZigTest;
    defer _ = linux.close(t);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childLandlockNetControl)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childLandlockNet)).status);
}

test "landlock: initWith of only what this ABI lacks is NotSupported, not an empty ruleset (review S1)" {
    const abi = try requireLandlock();
    // A bit above every known one stands in for "newer than this kernel".
    try testing.expectError(error.NotSupported, Ruleset.initWith(.{ .fs = 1 << 40 }));
    if (abi < 4) try testing.expectError(error.NotSupported, Ruleset.initWith(.{ .fs = 0, .net = Ruleset.access_net.all }));
    // Asking for nothing at all is the caller's mistake, not the kernel's age.
    try testing.expectError(error.RulesetFailed, Ruleset.initWith(.{ .fs = 0 }));
}

test "landlock net: allowPort is a no-op when the ruleset does not handle network rights" {
    _ = try requireLandlock();
    var rs = try Ruleset.init();
    defer rs.deinit();
    try testing.expectEqual(@as(u64, 0), rs.handled_net);
    try rs.allowPort(443, Ruleset.access_net.all); // the kernel would reject a rule here
}

/// `kill(pid, 0)`: the permission check without a signal (std's `kill` takes
/// a `SIG` enum, which has no 0).
fn killProbe(pid: linux.pid_t) usize {
    return linux.syscall2(.kill, @as(usize, @bitCast(@as(isize, pid))), 0);
}

fn childLandlockScopeSignal(scoped: bool) void {
    if (scoped) {
        var rs = Ruleset.initWith(.{ .fs = 0, .scoped = Ruleset.scope.signal }) catch linux.exit(80);
        defer rs.deinit();
        if (rs.scoped != Ruleset.scope.signal) linux.exit(84);
        noNewPrivs() catch linux.exit(82);
        rs.restrictSelf() catch linux.exit(83);
    }
    // Inside the domain: signalling itself is fine.
    if (linux.errno(killProbe(linux.getpid())) != .SUCCESS) linux.exit(40);
    // The test process is outside it. `kill(pid, 0)` runs the full permission
    // check without delivering anything.
    const want: E = if (scoped) .PERM else .SUCCESS;
    if (linux.errno(killProbe(linux.getppid())) != want) linux.exit(41);
    linux.exit(0);
}

fn childScopeSignalOn() void {
    childLandlockScopeSignal(true);
}

fn childScopeSignalOff() void {
    childLandlockScopeSignal(false);
}

test "landlock scope (ABI 6): signal — the domain cannot signal its parent, control can" {
    if ((try requireLandlock()) < 6) return error.SkipZigTest;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childScopeSignalOff)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childScopeSignalOn)).status);
}

/// An abstract-namespace UNIX listener owned by the test process.
var g_ll_abstract: linux.sockaddr.un = undefined;
var g_ll_abstract_len: linux.socklen_t = 0;

fn childLandlockScopeAbstract(scoped: bool) void {
    if (scoped) {
        var rs = Ruleset.initWith(.{ .fs = 0, .scoped = Ruleset.scope.abstract_unix_socket }) catch linux.exit(80);
        defer rs.deinit();
        if (rs.scoped != Ruleset.scope.abstract_unix_socket) linux.exit(84);
        noNewPrivs() catch linux.exit(82);
        rs.restrictSelf() catch linux.exit(83);
    }
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) linux.exit(90);
    const fd: i32 = @intCast(@as(isize, @bitCast(rc)));
    const want: E = if (scoped) .PERM else .SUCCESS;
    if (linux.errno(linux.connect(fd, @ptrCast(&g_ll_abstract), g_ll_abstract_len)) != want) linux.exit(42);
    linux.exit(0);
}

fn childScopeAbstractOn() void {
    childLandlockScopeAbstract(true);
}

fn childScopeAbstractOff() void {
    childLandlockScopeAbstract(false);
}

test "landlock scope (ABI 6): abstract UNIX socket — no connect to a listener outside the domain, control can" {
    if ((try requireLandlock()) < 6) return error.SkipZigTest;
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(@as(isize, @bitCast(rc)));
    defer _ = linux.close(fd);
    g_ll_abstract = .{ .path = @splat(0) };
    // Abstract namespace: a leading NUL byte, no filesystem entry to clean up.
    const name = try std.mem.print(g_ll_abstract.path[1..], "zig_sandbox_scope_{d}", .{linux.getpid()});
    g_ll_abstract_len = @intCast(@offsetOf(linux.sockaddr.un, "path") + 1 + name.len);
    if (linux.errno(linux.bind(fd, @ptrCast(&g_ll_abstract), g_ll_abstract_len)) != .SUCCESS) return error.SkipZigTest;
    if (linux.errno(linux.listen(fd, 4)) != .SUCCESS) return error.SkipZigTest;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childScopeAbstractOff)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childScopeAbstractOn)).status);
}

// ── ABI 9 to 11 at run time (bit values: linux/landlock.h of Linux 7.3) ──

var g_ll_udp_allowed: u16 = 0;
var g_ll_udp_taken: u16 = 0;

fn udpSocket() ?i32 {
    const rc = linux.socket(linux.AF.INET, linux.SOCK.DGRAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    return @intCast(@as(isize, @bitCast(rc)));
}

fn boundUdp(port_out: *u16) ?i32 {
    const fd = udpSocket() orelse return null;
    var sa: linux.sockaddr.in = undefined;
    var len: linux.socklen_t = @sizeOf(linux.sockaddr.in);
    if (bindLoopback(fd, 0) != .SUCCESS or
        linux.errno(linux.getsockname(fd, @ptrCast(&sa), &len)) != .SUCCESS)
    {
        _ = linux.close(fd);
        return null;
    }
    port_out.* = std.mem.bigToNative(u16, sa.port);
    return fd;
}

fn sendtoLoopback(fd: i32, port: u16) E {
    const sa = loopback(port);
    return linux.errno(linux.sendto(fd, "x", 1, 0, @ptrCast(&sa), @sizeOf(linux.sockaddr.in)));
}

/// Exit codes: 1x bind, 2x connect, 3x send.
fn childUdp(confine_abi: i32, want: E) void {
    var rs = Ruleset.initWithAbi(.{ .fs = 0, .net = Ruleset.access_net.all }, confine_abi) catch linux.exit(80);
    const udp: u64 = if (want == .ACCES) 4 | 8 else 0;
    if (rs.handled_net & (4 | 8) != udp) linux.exit(84);
    rs.allowPort(0, Ruleset.access_net.bind_udp) catch linux.exit(81);
    rs.allowPort(g_ll_udp_allowed, Ruleset.access_net.connect_send_udp) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);

    const b1 = udpSocket() orelse linux.exit(90);
    if (bindLoopback(b1, 0) != .SUCCESS) linux.exit(10);
    const b2 = udpSocket() orelse linux.exit(90);
    if (bindLoopback(b2, g_ll_udp_taken) != if (want == .ACCES) E.ACCES else E.ADDRINUSE) linux.exit(11);
    const c1 = udpSocket() orelse linux.exit(90);
    if (connectLoopback(c1, g_ll_udp_allowed) != .SUCCESS) linux.exit(20);
    const c2 = udpSocket() orelse linux.exit(90);
    if (connectLoopback(c2, g_ll_udp_taken) != want) linux.exit(21);
    const s1 = udpSocket() orelse linux.exit(90);
    if (sendtoLoopback(s1, g_ll_udp_allowed) != .SUCCESS) linux.exit(30);
    if (sendtoLoopback(s1, g_ll_udp_taken) != want) linux.exit(31);
    linux.exit(0);
}

fn childUdpEnforced() void {
    childUdp(10, .ACCES);
}

fn childUdpPretendAbi9() void {
    childUdp(9, .SUCCESS);
}

test "landlock net (ABI 10): UDP bind, connect and sendto only on granted ports; on ABI 9 not restricted and handled_net says so" {
    if ((try requireLandlock()) < 10) return error.SkipZigTest;
    const a = boundUdp(&g_ll_udp_allowed) orelse return error.SkipZigTest;
    defer _ = linux.close(a);
    const t = boundUdp(&g_ll_udp_taken) orelse return error.SkipZigTest;
    defer _ = linux.close(t);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childUdpEnforced)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childUdpPretendAbi9)).status);
}

test "landlock net: all and everything include UDP from ABI 10, tcp and udp name one kind" {
    try testing.expectEqual(@as(u64, 4), Ruleset.access_net.bind_udp);
    try testing.expectEqual(@as(u64, 8), Ruleset.access_net.connect_send_udp);
    try testing.expectEqual(@as(u64, 3), Ruleset.access_net.tcp);
    try testing.expectEqual(@as(u64, 12), Ruleset.access_net.udp);
    try testing.expectEqual(@as(u64, 15), Ruleset.access_net.all);
    try testing.expectEqual(@as(u64, 15), Ruleset.Handled.everything.net);
    try testing.expectEqual(@as(u64, 3), Ruleset.netMaskForAbi(9));
    try testing.expectEqual(@as(u64, 15), Ruleset.netMaskForAbi(10));
}

/// The DNS case: with both UDP rights handled, the port alone is not enough.
fn childUdpNoBindGrant() void {
    var rs = Ruleset.initWith(.{ .fs = 0, .net = Ruleset.access_net.udp }) catch linux.exit(80);
    rs.allowPort(g_ll_udp_allowed, Ruleset.access_net.connect_send_udp) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);
    const c = udpSocket() orelse linux.exit(90);
    if (connectLoopback(c, g_ll_udp_allowed) != .ACCES) linux.exit(20);
    const d = udpSocket() orelse linux.exit(90);
    if (sendtoLoopback(d, g_ll_udp_allowed) != .ACCES) linux.exit(30);
    linux.exit(0);
}

test "landlock net (ABI 10): a resolver needs bind_udp on port 0 besides connect_send_udp on the port" {
    if ((try requireLandlock()) < 10) return error.SkipZigTest;
    const a = boundUdp(&g_ll_udp_allowed) orelse return error.SkipZigTest;
    defer _ = linux.close(a);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childUdpNoBindGrant)).status);
}

var g_ll_unix: linux.sockaddr.un = undefined;
var g_ll_unix_dir: [:0]const u8 = "";

fn childResolveUnix(abi: i32, grant: bool, want: E) void {
    var rs = Ruleset.initWithAbi(.{ .fs = Ruleset.access.resolve_unix | Ruleset.access.make_reg }, abi) catch linux.exit(80);
    if (grant) rs.allowPath(g_ll_unix_dir.ptr, Ruleset.access.resolve_unix) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) linux.exit(90);
    const fd: i32 = @intCast(@as(isize, @bitCast(rc)));
    if (linux.errno(linux.connect(fd, @ptrCast(&g_ll_unix), @sizeOf(linux.sockaddr.un))) != want) linux.exit(42);
    linux.exit(0);
}

fn childResolveDenied() void {
    childResolveUnix(9, false, .ACCES);
}

fn childResolveGranted() void {
    childResolveUnix(9, true, .SUCCESS);
}

fn childResolvePretendAbi8() void {
    childResolveUnix(8, false, .SUCCESS);
}

test "landlock (ABI 9): connect to a path-named UNIX socket needs resolve_unix on its directory" {
    if ((try requireLandlock()) < 9) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var pb: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = try tmp.dir.realPath(testing.io, &pb);
    var dir_buf: [std.Io.Dir.max_path_bytes + 1]u8 = undefined;
    g_ll_unix_dir = try std.mem.printSentinel(&dir_buf, "{s}", .{pb[0..n]}, 0);
    // sun_path holds 108 bytes: name the socket relative to the cwd, which
    // `tmpDir` creates its directory under.
    g_ll_unix = .{ .path = @splat(0) };
    _ = try std.mem.print(g_ll_unix.path[0 .. g_ll_unix.path.len - 1], ".zig-cache/tmp/{s}/s", .{&tmp.sub_path});
    const rc = linux.socket(linux.AF.UNIX, linux.SOCK.STREAM | linux.SOCK.CLOEXEC, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: i32 = @intCast(@as(isize, @bitCast(rc)));
    defer _ = linux.close(fd);
    try testing.expectEqual(E.SUCCESS, linux.errno(linux.bind(fd, @ptrCast(&g_ll_unix), @sizeOf(linux.sockaddr.un))));
    try testing.expectEqual(E.SUCCESS, linux.errno(linux.listen(fd, 4)));
    try testing.expectEqual(@as(u32, 0), (try runInChild(childResolveDenied)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childResolveGranted)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childResolvePretendAbi8)).status);
}

/// Audit records need privilege to read, so what is checked is what a caller
/// can see: the kernel takes the masks and the rules, and they grant nothing.
fn childQuiet(abi: i32) void {
    var rs = Ruleset.initWithAbi(.{
        .net = Ruleset.access_net.bind_tcp,
        .scoped = Ruleset.scope.signal,
        .quiet = .{ .fs = Ruleset.access.read_file, .net = Ruleset.access_net.bind_tcp, .scoped = Ruleset.scope.signal },
    }, abi) catch linux.exit(80);
    rs.quietPath("/etc") catch linux.exit(81);
    rs.quietPort(g_ll_port_taken) catch linux.exit(81);
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelf() catch linux.exit(83);
    const rc = linux.open("/etc/passwd", .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .ACCES) linux.exit(40);
    const b = tcpSocket() orelse linux.exit(90);
    if (bindLoopback(b, g_ll_port_taken) != .ACCES) linux.exit(41);
    linux.exit(0);
}

fn childQuietAbi10() void {
    childQuiet(10);
}

fn childQuietPretendAbi9() void {
    childQuiet(9);
}

test "landlock (ABI 10): quiet masks and quiet rules are accepted and grant nothing; on ABI 9 they are dropped" {
    if ((try requireLandlock()) < 10) return error.SkipZigTest;
    const t = listenLoopback(&g_ll_port_taken) orelse return error.SkipZigTest;
    defer _ = linux.close(t);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childQuietAbi10)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childQuietPretendAbi9)).status);
}

test "landlock (ABI 10): quiet masks are cut to what is handled; quiet rules on an unhandled kind do nothing" {
    if ((try requireLandlock()) < 10) return error.SkipZigTest;
    // The kernel refuses a quiet bit that is not handled, so this only works
    // when each mask is clamped.
    const everything_quiet: Ruleset.Quiet = .{ .fs = Ruleset.access.all, .net = Ruleset.access_net.all, .scoped = Ruleset.scope.all };
    var narrow = try Ruleset.initWith(.{ .fs = Ruleset.access.read_file, .net = Ruleset.access_net.bind_tcp, .scoped = Ruleset.scope.signal, .quiet = everything_quiet });
    narrow.deinit();

    var files = try Ruleset.init(); // no network right
    try files.quietPort(80);
    files.deinit();
    var net = try Ruleset.initWith(.{ .fs = 0, .net = Ruleset.access_net.bind_tcp }); // no filesystem right
    try net.quietPath("/etc");
    try net.quietPort(80); // handled, but nothing is to be quiet
    net.deinit();
    var loud = try Ruleset.initWith(.{ .net = Ruleset.access_net.bind_tcp }); // no quiet mask at all
    try loud.quietPath("/etc");
    try loud.quietPort(80);
    loud.deinit();
    // A rule the kernel does not take is reported.
    var closed = try Ruleset.initWith(.{ .net = Ruleset.access_net.bind_tcp, .quiet = everything_quiet });
    closed.deinit();
    try testing.expectError(error.RulesetFailed, closed.quietPort(80));
}

fn hasNoNewPrivs() usize {
    return linux.prctl(@backingInt(linux.PR.GET_NO_NEW_PRIVS), 0, 0, 0, 0);
}

fn childRestrictNnp() void {
    if (hasNoNewPrivs() != 0) linux.exit(2);
    var rs = Ruleset.init() catch linux.exit(80);
    rs.restrictSelfWith(.{ .no_new_privs = true }) catch linux.exit(83);
    if (hasNoNewPrivs() != 1) linux.exit(3);
    const rc = linux.open("/etc/passwd", .{ .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .ACCES) linux.exit(4);
    linux.exit(0);
}

fn childRestrictNnpPretendAbi10() void {
    if (hasNoNewPrivs() != 0) linux.exit(2);
    var rs = Ruleset.init() catch linux.exit(80);
    rs.abi = 10;
    if (rs.restrictSelfWith(.{ .no_new_privs = true })) |_| linux.exit(5) else |e| if (e != error.NoNewPrivsRequired) linux.exit(6);
    // Nothing was restricted and nothing was set.
    if (hasNoNewPrivs() != 0) linux.exit(7);
    if (linux.errno(linux.open("/etc/passwd", .{ .CLOEXEC = true }, 0)) != .SUCCESS) linux.exit(8);
    // A thread that has it already goes on.
    noNewPrivs() catch linux.exit(82);
    rs.restrictSelfWith(.{ .no_new_privs = true }) catch linux.exit(83);
    if (linux.errno(linux.open("/etc/passwd", .{ .CLOEXEC = true }, 0)) != .ACCES) linux.exit(9);
    linux.exit(0);
}

test "landlock (ABI 11): the no_new_privs flag sets it with the restriction; on ABI 10 it is never dropped" {
    if ((try requireLandlock()) < 11) return error.SkipZigTest;
    // A test runner that already has no-new-privs cannot show either.
    if (hasNoNewPrivs() != 0) return error.SkipZigTest;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childRestrictNnp)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childRestrictNnpPretendAbi10)).status);
}

// ── real: rlimit (fork children) ─────────────────────────────────────────────

fn childRlimitBites() void {
    // Cap open files hard at a small number, then exhaust it.
    limitOpenFiles(16) catch linux.exit(60);
    var opened: usize = 0;
    while (opened < 4096) : (opened += 1) {
        const rc = linux.open("/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) {
            // Hitting EMFILE at/under the cap proves the limit is enforced.
            if (linux.errno(rc) == .MFILE and opened <= 16) linux.exit(0);
            linux.exit(61);
        }
    }
    linux.exit(62); // opened 4096 fds under a cap of 16 — not enforced
}

fn childRlimitCannotRaise() void {
    // The property is "a NON-privileged process cannot raise it" (`setLimit`'s
    // doc). Root holds CAP_SYS_RESOURCE, which raises a hard limit legitimately,
    // so as root this test failed for the wrong reason — first seen when
    // `scripts/vm/run.sh sandbox` ran it as real root. Shed the
    // capabilities first; the property under test is then the one documented.
    if (linux.geteuid() == 0) clearCapabilities() catch linux.exit(72);
    limitOpenFiles(64) catch linux.exit(70); // lowers the hard limit to 64
    // Both halves are the cap: a hard limit above it would let the soft one
    // climb back (mutation: `n + 1` survived the raise below).
    var rl: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.NOFILE, &rl)) != .SUCCESS or rl.cur != 64 or rl.max != 64) linux.exit(73);
    // A non-privileged process must NOT be able to raise the hard limit back up.
    setLimit(.NOFILE, 4096, 4096) catch linux.exit(0); // expected: EPERM → success
    linux.exit(71); // raise succeeded → limit not really enforced
}

test "rlimit: RLIMIT_NOFILE is enforced and cannot be raised back" {
    const bites = try runInChild(childRlimitBites);
    try testing.expectEqual(@as(u32, 0), bites.status);

    const no_raise = try runInChild(childRlimitCannotRaise);
    try testing.expectEqual(@as(u32, 0), no_raise.status);
}

test "disableCoreDumps sets RLIMIT_CORE to zero in the child" {
    const Local = struct {
        fn child() void {
            disableCoreDumps() catch linux.exit(50);
            // Read it back: the function returning success is not the limit
            // being zero (audit S15 — a mutation leaving RLIMIT_CORE
            // unlimited passed this test).
            var rl: linux.rlimit = undefined;
            if (linux.errno(linux.getrlimit(.CORE, &rl)) != .SUCCESS) linux.exit(51);
            if (rl.cur != 0 or rl.max != 0) linux.exit(52);
            linux.exit(0);
        }
    };
    const res = try runInChild(Local.child);
    try testing.expect(res.exitedWith(0));
}

// limitProcesses / limitAddressSpace are thin `setLimit` wrappers with no
// enforcement test of their own (NPROC/AS enforcement is awkward to probe
// deterministically without disturbing the test host) — so nothing caught a
// wrong resource constant. This reads the rlimit back via getrlimit to prove
// each wrapper actually targets its named resource, not some other one.
fn childLimitProcessesSetsNproc() void {
    limitProcesses(4321) catch linux.exit(63);
    var rl: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.NPROC, &rl)) != .SUCCESS) linux.exit(64);
    if (rl.cur != 4321 or rl.max != 4321) linux.exit(65);
    linux.exit(0);
}

test "limitProcesses sets RLIMIT_NPROC to the requested value" {
    const res = try runInChild(childLimitProcessesSetsNproc);
    try testing.expect(res.exitedWith(0));
}

fn childLimitAddressSpaceSetsAs() void {
    const bytes: linux.rlim_t = 512 * 1024 * 1024;
    limitAddressSpace(bytes) catch linux.exit(66);
    var rl: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.AS, &rl)) != .SUCCESS) linux.exit(67);
    if (rl.cur != bytes or rl.max != bytes) linux.exit(68);
    linux.exit(0);
}

test "limitAddressSpace sets RLIMIT_AS to the requested value" {
    const res = try runInChild(childLimitAddressSpaceSetsAs);
    try testing.expect(res.exitedWith(0));
}

// ── injected errnos: the typed failure branches a healthy kernel never takes ──
//
// Audit S17/S18. `install`/`installTsync` never failed, and `landlockAbiVersion`
// never saw ENOSYS or EOPNOTSUPP, on any machine this suite ran on. So every
// typed error branch was a mutant nobody could kill. A seccomp filter installed
// in a child makes the REAL syscall return the chosen errno through the real
// kernel entry path, and the code under test cannot tell that from a kernel that
// refuses. The filters are installed with raw syscalls, not through the module,
// so a broken `install` cannot break its own test's setup.
//
// The errno is not invented: EOPNOTSUPP is what a kernel booted without the
// Landlock LSM returns. `scripts/vm/run.sh sandbox debian --kernel-append
// lsm=apparmor` measures it with no injection at all (the
// SANDBOX_EXPECT_LANDLOCK test below).

fn rawNoNewPrivs() bool {
    return linux.errno(linux.prctl(@backingInt(linux.PR.SET_NO_NEW_PRIVS), 1, 0, 0, 0)) == .SUCCESS;
}

fn rawInstallPrctl(prog: []const SockFilter) bool {
    const fprog = SockFprog{ .len = @intCast(prog.len), .filter = prog.ptr };
    const rc = linux.prctl(@backingInt(linux.PR.SET_SECCOMP), linux.SECCOMP.MODE.FILTER, @intFromPtr(&fprog), 0, 0);
    return linux.errno(rc) == .SUCCESS;
}

fn rawInstallSeccomp(prog: []const SockFilter) bool {
    const fprog = SockFprog{ .len = @intCast(prog.len), .filter = prog.ptr };
    const rc = linux.syscall3(.seccomp, linux.SECCOMP.SET_MODE_FILTER, 0, @intFromPtr(&fprog));
    return linux.errno(rc) == .SUCCESS;
}

/// Allow everything, except `nr`, which returns `-errno` without running.
fn errnoOneSyscall(nr: linux.SYS, errno: E) [4]SockFilter {
    return .{
        bpf.stmt(bpf.ld | bpf.w | bpf.abs, seccomp.off_nr),
        bpf.jump(bpf.jmp | bpf.jeq | bpf.k, @intCast(@backingInt(nr)), 0, 1),
        bpf.stmt(bpf.ret | bpf.k, seccomp.ret_errno | @as(u32, @backingInt(errno))),
        bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow),
    };
}

/// Like `errnoOneSyscall(.landlock_create_ruleset, errno)`, but only for a real
/// ruleset creation (`flags == 0`). The ABI-version query
/// (`flags == LANDLOCK_CREATE_RULESET_VERSION`) still reaches the kernel, which
/// is the only way to get past `initHandling`'s first line into its own copy of
/// the errno mapping.
fn errnoLandlockCreateOnly(errno: E) [6]SockFilter {
    return .{
        bpf.stmt(bpf.ld | bpf.w | bpf.abs, seccomp.off_nr),
        bpf.jump(bpf.jmp | bpf.jeq | bpf.k, @intCast(@backingInt(linux.SYS.landlock_create_ruleset)), 0, 3),
        bpf.stmt(bpf.ld | bpf.w | bpf.abs, seccomp.arg2.lo),
        bpf.jump(bpf.jmp | bpf.jeq | bpf.k, 0, 0, 1),
        bpf.stmt(bpf.ret | bpf.k, seccomp.ret_errno | @as(u32, @backingInt(errno))),
        bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow),
    };
}

const allow_all_prog = [_]SockFilter{bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow)};

/// Positive control: a refused syscall that `install`/`installTsync` do not
/// make leaves both of them working, so the two failure children below fail
/// for the syscall they target and not because a pre-filter exists at all.
fn childInstallControl() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    const pre = errnoOneSyscall(.getppid, .INVAL);
    if (!rawInstallSeccomp(&pre)) linux.exit(102);
    seccomp.install(&allow_all_prog) catch linux.exit(3);
    seccomp.installTsync(&allow_all_prog) catch linux.exit(4);
    linux.exit(0);
}

fn childInstallSeesPrctlFailure() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    const pre = errnoOneSyscall(.prctl, .INVAL);
    if (!rawInstallSeccomp(&pre)) linux.exit(102);
    seccomp.install(&allow_all_prog) catch |e| switch (e) {
        error.SeccompFailed => linux.exit(0),
        error.NoNewPrivsRequired => linux.exit(2),
    };
    linux.exit(1); // reported success for a prctl the kernel refused
}

/// EACCES from the kernel is the missing-no-new-privs case, by name.
fn childInstallSeesEacces() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    const pre_prctl = errnoOneSyscall(.prctl, .ACCES);
    const pre_seccomp = errnoOneSyscall(.seccomp, .ACCES);
    // Two pre-filters, one per install path, each installed by seccomp(2).
    if (!rawInstallSeccomp(&pre_prctl)) linux.exit(102);
    seccomp.install(&allow_all_prog) catch |e| switch (e) {
        error.NoNewPrivsRequired => {},
        error.SeccompFailed => linux.exit(2),
    };
    // prctl is refused now; seccomp(2) still installs the second one.
    if (!rawInstallSeccomp(&pre_seccomp)) linux.exit(103);
    seccomp.installTsync(&allow_all_prog) catch |e| switch (e) {
        error.NoNewPrivsRequired => linux.exit(0),
        else => linux.exit(4),
    };
    linux.exit(1);
}

fn childInstallTsyncSeesSeccompFailure() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    const pre = errnoOneSyscall(.seccomp, .INVAL);
    if (!rawInstallPrctl(&pre)) linux.exit(102);
    seccomp.installTsync(&allow_all_prog) catch |e| switch (e) {
        error.SeccompFailed => linux.exit(0),
        error.ThreadSyncFailed => linux.exit(2), // a plain -errno misread as a tid
        error.NoNewPrivsRequired => linux.exit(3),
    };
    linux.exit(1);
}

test "seccomp.install / installTsync: a syscall the kernel refuses surfaces as SeccompFailed, not success (audit S17)" {
    try requireSeccompFilter();
    // `status` rather than `exitedWith(0)`, so a failure prints which exit code.
    try testing.expectEqual(@as(u32, 0), (try runInChild(childInstallControl)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childInstallSeesPrctlFailure)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childInstallTsyncSeesSeccompFailure)).status);
    try testing.expectEqual(@as(u32, 0), (try runInChild(childInstallSeesEacces)).status);
}

var g_inj_errno: E = .NOSYS;

fn injectedLandlockError() LandlockError {
    return switch (g_inj_errno) {
        .NOSYS => error.NotSupported,
        .OPNOTSUPP => error.Disabled,
        else => unreachable,
    };
}

fn childLandlockVersionUnderErrno() void {
    const want = injectedLandlockError();
    if (!rawNoNewPrivs()) linux.exit(101);
    const pre = errnoOneSyscall(.landlock_create_ruleset, g_inj_errno);
    if (!rawInstallPrctl(&pre)) linux.exit(102);
    if (landlockAbiVersion()) |_| linux.exit(1) else |e| if (e != want) linux.exit(2);
    if (Ruleset.init()) |_| linux.exit(3) else |e| if (e != want) linux.exit(4);
    linux.exit(0);
}

fn childLandlockCreateUnderErrno() void {
    const want = injectedLandlockError();
    if (!rawNoNewPrivs()) linux.exit(101);
    const pre = errnoLandlockCreateOnly(g_inj_errno);
    if (!rawInstallPrctl(&pre)) linux.exit(102);
    // The version query must still succeed, or this child tests nothing new.
    _ = landlockAbiVersion() catch linux.exit(5);
    if (Ruleset.init()) |_| linux.exit(3) else |e| if (e != want) linux.exit(4);
    linux.exit(0);
}

test "landlock: ENOSYS / EOPNOTSUPP from the version query map to NotSupported / Disabled (audit S18)" {
    try requireSeccompFilter();
    for ([_]E{ .NOSYS, .OPNOTSUPP }) |errno| {
        g_inj_errno = errno;
        try testing.expectEqual(@as(u32, 0), (try runInChild(childLandlockVersionUnderErrno)).status);
    }
}

test "landlock: ENOSYS / EOPNOTSUPP from the ruleset creation itself map the same way — initHandling's own copy (audit S18)" {
    try requireSeccompFilter();
    // Past the version query means a kernel whose Landlock actually answers.
    _ = try requireLandlock();
    for ([_]E{ .NOSYS, .OPNOTSUPP }) |errno| {
        g_inj_errno = errno;
        try testing.expectEqual(@as(u32, 0), (try runInChild(childLandlockCreateUnderErrno)).status);
    }
}

test "landlock: a kernel booted without the Landlock LSM reports error.Disabled, no injection (VM lane, audit S18)" {
    // Set only by `scripts/vm/run.sh sandbox`'s guest setup, and only when the
    // guest's active LSM list really lacks landlock. Everywhere else: skip.
    const expect = testing.environ.getPosix("SANDBOX_EXPECT_LANDLOCK") orelse return error.SkipZigTest;
    try testing.expectEqualStrings("disabled", expect);
    try testing.expectError(error.Disabled, landlockAbiVersion());
    try testing.expectError(error.Disabled, Ruleset.init());
}

// ── real: privilege drop (root-gated, skips cleanly) ─────────────────────────
//
// Run for real by `scripts/vm/run.sh sandbox` (disposable guest, real root).
// Each exit code names one property, so a mutant's failure says which.

const nobody_uid: linux.uid_t = 65534;
const nobody_gid: linux.gid_t = 65534;

fn childDropThenTryRegain() void {
    // Precondition: hold a supplementary group. A root login shell can have
    // none, and then a drop that skipped `setgroups` would be invisible (S14).
    const extra = [_]linux.gid_t{4242};
    if (linux.errno(linux.setgroups(extra.len, &extra)) != .SUCCESS) linux.exit(89);
    if (linux.getgroups(0, null) != 1) linux.exit(88);

    dropPrivileges(.{ .uid = nobody_uid, .gid = nobody_gid }) catch linux.exit(90);
    if (linux.getuid() != nobody_uid) linux.exit(91);
    // gid too — the classic setuid-first hole leaves gid 0 behind while uid
    // reads as nobody (audit S13: the old check was uid-only).
    if (linux.getgid() != nobody_gid or linux.getegid() != nobody_gid) linux.exit(93);
    var ruid: linux.uid_t = 0;
    var euid: linux.uid_t = 0;
    var suid: linux.uid_t = 0;
    _ = linux.getresuid(&ruid, &euid, &suid);
    if (suid != nobody_uid) linux.exit(94); // saved uid is the seteuid ladder back up
    var rgid: linux.gid_t = 0;
    var egid: linux.gid_t = 0;
    var sgid: linux.gid_t = 0;
    _ = linux.getresgid(&rgid, &egid, &sgid);
    if (sgid != nobody_gid) linux.exit(97);
    if (linux.getgroups(0, null) != 0) linux.exit(96); // group 4242 must be gone
    // Must not be able to climb back to uid 0.
    if (linux.errno(linux.setuid(0)) == .SUCCESS) linux.exit(92); // regained root!
    if (linux.errno(linux.setgid(0)) == .SUCCESS) linux.exit(95);
    linux.exit(0);
}

test "privilege drop: child drops to nobody and cannot regain uid 0 (needs root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest; // not privileged — nothing to drop
    const res = try runInChild(childDropThenTryRegain);
    try testing.expectEqual(@as(u32, 0), res.status);
}

fn capBoundingSetHas(cap: usize) ?bool {
    const rc = linux.prctl(@backingInt(linux.PR.CAPBSET_READ), cap, 0, 0, 0);
    return switch (linux.errno(rc)) {
        .SUCCESS => rc != 0,
        else => null, // EINVAL: past CAP_LAST_CAP
    };
}

fn childDropBoundingSet() void {
    // Precondition: root starts with CAP_CHOWN (0) in its bounding set, or a
    // drop that removes nothing would look the same as one that works.
    if (capBoundingSetHas(0) != true) linux.exit(99);
    // Root holds CAP_SETPCAP, so PermissionDenied here is a failure, not a skip.
    dropCapabilityBoundingSet() catch linux.exit(95);
    // Read the set back (audit S13, M25): a drop loop whose body did nothing
    // still returned success, and the old test accepted that.
    var cap: usize = 0;
    while (cap < cap_probe_ceiling) : (cap += 1) {
        const has = capBoundingSetHas(cap) orelse break;
        if (has) linux.exit(96);
    }
    if (cap == 0) linux.exit(98);
    linux.exit(0);
}

test "capability bounding-set drop empties the set, read back via PR_CAPBSET_READ (needs root)" {
    if (linux.geteuid() != 0) return error.SkipZigTest;
    const res = try runInChild(childDropBoundingSet);
    try testing.expectEqual(@as(u32, 0), res.status);
}

// clearCapabilities zeros a set the calling process already holds (or lacks),
// which — unlike the bounding-set drop — needs no privilege: reducing your own
// effective/permitted/inheritable sets to nothing is always allowed. So this
// runs unconditionally (no root gate) and reads the sets back via `capget` to
// prove they actually became zero, not just that the syscall returned success.
fn childClearCapabilities() void {
    // Reducing your own capability sets to nothing is a kernel-guaranteed
    // no-privilege-required operation (you can always give capabilities up),
    // so — unlike the bounding-set drop — this must always succeed here; no
    // PermissionDenied escape hatch to accidentally swallow a real break.
    clearCapabilities() catch linux.exit(96);
    var hdr = extern struct { version: u32, pid: c_int }{
        .version = linux_capability_version_3,
        .pid = 0,
    };
    var data = [2]extern struct { effective: u32, permitted: u32, inheritable: u32 }{
        .{ .effective = 1, .permitted = 1, .inheritable = 1 }, // poisoned; capget must overwrite
        .{ .effective = 1, .permitted = 1, .inheritable = 1 },
    };
    const rc = linux.syscall2(.capget, @intFromPtr(&hdr), @intFromPtr(&data));
    if (linux.errno(rc) != .SUCCESS) linux.exit(97);
    if (data[0].effective != 0 or data[0].permitted != 0 or data[0].inheritable != 0) linux.exit(98);
    if (data[1].effective != 0 or data[1].permitted != 0 or data[1].inheritable != 0) linux.exit(99);
    linux.exit(0);
}

test "clearCapabilities: effective/permitted/inheritable read back as zero" {
    const res = try runInChild(childClearCapabilities);
    try testing.expect(res.exitedWith(0));
}

// ── root: the read-back sees each id and the permitted set ──
//
// Run for real by `scripts/vm/run.sh sandbox`. As root the child first puts
// its ids and capabilities into one exact state (raw syscalls), then the
// setters `dropPrivileges` calls are faked by seccomp (`SECCOMP_RET_ERRNO | 0`
// = success without running), so the read-back meets that state unchanged.
// Each case leaves exactly ONE property wrong; the control leaves none.

const RootDropCase = struct {
    uid: [3]linux.uid_t,
    gid: [3]linux.gid_t,
    /// `PR_SET_KEEPCAPS` before the uid change: the permitted set survives
    /// (effective is cleared by the euid change), and is not cleared after.
    keepcaps: bool = false,
    want_ok: bool = false,
};

const root_drop_cases = [_]RootDropCase{
    .{ .uid = .{ nobody_uid, nobody_uid, nobody_uid }, .gid = .{ nobody_gid, nobody_gid, nobody_gid }, .want_ok = true },
    .{ .uid = .{ 0, nobody_uid, nobody_uid }, .gid = .{ nobody_gid, nobody_gid, nobody_gid } }, // real uid
    .{ .uid = .{ nobody_uid, 0, nobody_uid }, .gid = .{ nobody_gid, nobody_gid, nobody_gid } }, // effective uid
    .{ .uid = .{ nobody_uid, nobody_uid, 0 }, .gid = .{ nobody_gid, nobody_gid, nobody_gid } }, // saved uid
    .{ .uid = .{ nobody_uid, nobody_uid, nobody_uid }, .gid = .{ 0, nobody_gid, nobody_gid } }, // real gid
    .{ .uid = .{ nobody_uid, nobody_uid, nobody_uid }, .gid = .{ nobody_gid, 0, nobody_gid } }, // effective gid
    .{ .uid = .{ nobody_uid, nobody_uid, nobody_uid }, .gid = .{ nobody_gid, nobody_gid, 0 } }, // saved gid
    .{ .uid = .{ nobody_uid, nobody_uid, nobody_uid }, .gid = .{ nobody_gid, nobody_gid, nobody_gid }, .keepcaps = true }, // permitted caps kept
};

var g_root_drop_case: usize = 0;

/// Zero this thread's effective, permitted and inheritable sets (raw capset).
fn rawClearCaps() bool {
    var hdr = extern struct { version: u32, pid: c_int }{ .version = linux_capability_version_3, .pid = 0 };
    var data = [2]linux.cap_user_data_t{ .{ .effective = 0, .permitted = 0, .inheritable = 0 }, .{ .effective = 0, .permitted = 0, .inheritable = 0 } };
    return linux.errno(linux.syscall2(.capset, @intFromPtr(&hdr), @intFromPtr(&data))) == .SUCCESS;
}

fn childRootDropReadBack() void {
    const c = root_drop_cases[g_root_drop_case];
    const no_groups = [_]linux.gid_t{};
    if (linux.errno(linux.setgroups(0, &no_groups)) != .SUCCESS) linux.exit(80);
    if (linux.errno(linux.setresgid(c.gid[0], c.gid[1], c.gid[2])) != .SUCCESS) linux.exit(81);
    if (c.keepcaps and linux.errno(linux.prctl(@backingInt(linux.PR.SET_KEEPCAPS), 1, 0, 0, 0)) != .SUCCESS) linux.exit(82);
    if (linux.errno(linux.setresuid(c.uid[0], c.uid[1], c.uid[2])) != .SUCCESS) linux.exit(83);
    if (!c.keepcaps and !rawClearCaps()) linux.exit(84);
    if (!rawNoNewPrivs()) linux.exit(101);
    var b: [16]SockFilter = undefined;
    if (!rawInstallSeccomp(errnoFilter(&b, &.{ sys_setgroups, sys_setgid, sys_setuid }, 0))) linux.exit(102);
    const got = dropPrivileges(.{ .uid = nobody_uid, .gid = nobody_gid });
    if (c.want_ok) {
        got catch linux.exit(1);
    } else if (got) |_| {
        linux.exit(2);
    } else |e| if (e != error.DropNotEffective) linux.exit(3);
    linux.exit(0);
}

test "privilege drop read-back: one wrong real/effective/saved id or a kept permitted set is DropNotEffective (needs root)" {
    if (linux.getuid() != 0) return error.SkipZigTest; // the VM lane runs it
    try requireSeccompFilter();
    for (root_drop_cases, 0..) |_, i| {
        g_root_drop_case = i;
        const res = try runInChild(childRootDropReadBack);
        if (res.status != 0) {
            std.debug.print("root drop case {d}: wait status {d}\n", .{ i, res.status });
            return error.TestUnexpectedResult;
        }
    }
}

// ── mutation-audit additions ────────────────────────────────────

test "seccomp.buildRules accepts exactly max_rules rules (kills the `>=` boundary mutant)" {
    const rules: [seccomp.max_rules]seccomp.Rule = @splat(.{ .sysno = .read });
    const prog = try seccomp.buildRules(testing.allocator, &rules, .kill_process);
    testing.allocator.free(prog);
}

test "seccomp.actionWord: every action maps to its own SECCOMP_RET word (kills .log/.allow word swaps)" {
    try testing.expectEqual(seccomp.ret_log, seccomp.actionWord(.log));
    try testing.expectEqual(seccomp.ret_allow, seccomp.actionWord(.allow));
    try testing.expectEqual(seccomp.ret_kill_process, seccomp.actionWord(.kill_process));
    try testing.expectEqual(seccomp.ret_kill_thread, seccomp.actionWord(.kill_thread));
    try testing.expectEqual(seccomp.ret_trap, seccomp.actionWord(.trap));
    try testing.expectEqual(seccomp.ret_errno | 4095, seccomp.actionWord(.{ .errno = 4095 }));
    try testing.expect(seccomp.actionWord(.log) != seccomp.actionWord(.allow));
}

test "seccomp.actionAvailable: agrees with available(), and strips the errno data bits before asking" {
    if (!seccomp.available()) {
        try testing.expect(!seccomp.actionAvailable(.kill_process));
        return;
    }
    try testing.expect(seccomp.actionAvailable(.kill_process));
    try testing.expect(seccomp.actionAvailable(.trap));
    // An errno action carries data bits; the kernel only knows the bare word.
    try testing.expect(seccomp.actionAvailable(.{ .errno = 1 }));
}

test "landlock initWith: bits the ABI does not know are clamped away, never handed to the kernel (kills the clamp mutants)" {
    _ = try requireLandlock();
    // Bit 20 (fs), bit 5 (net, scope) exist in no ABI: unclamped they make
    // landlock_create_ruleset fail with EINVAL.
    var rs = try Ruleset.initWith(.{
        .fs = Ruleset.access.read_file | (1 << 20),
        .net = Ruleset.access_net.bind_tcp | (1 << 5),
        .scoped = Ruleset.scope.signal | (1 << 5),
    });
    defer rs.deinit();
    try testing.expectEqual(Ruleset.access.read_file, rs.handled);
    try testing.expectEqual(Ruleset.netMaskForAbi(rs.abi) & Ruleset.access_net.bind_tcp, rs.handled_net);
    try testing.expectEqual(Ruleset.scopeMaskForAbi(rs.abi) & Ruleset.scope.signal, rs.scoped);
}

fn childRestrictWithoutNoNewPrivs() void {
    var rs = Ruleset.init() catch linux.exit(80);
    if (rs.restrictSelf()) |_| linux.exit(77) else |e| linux.exit(if (e == error.NoNewPrivsRequired) 0 else 1);
}

test "landlock restrictSelf without no-new-privs reports NoNewPrivsRequired, not a generic failure" {
    _ = try requireLandlock();
    if (linux.getuid() == 0) return error.SkipZigTest; // CAP_SYS_ADMIN would allow it
    const res = try runInChild(childRestrictWithoutNoNewPrivs);
    if (res.exitedWith(77)) return error.SkipZigTest; // the harness already runs under no-new-privs
    try testing.expect(res.exitedWith(0));
}

// ── review: what the findings asked for ───────────────────────────

fn childDropWithThread() void {
    const t = std.Thread.spawn(.{}, struct {
        fn run() void {
            // Park until the process exits.
            while (true) _ = linux.pause();
        }
    }.run, .{}) catch linux.exit_group(80);
    t.detach();
    // exit_group, not exit: `exit` ends this thread only, and the parked one
    // would keep the child alive.
    dropPrivileges(.{ .uid = 65534, .gid = 65534 }) catch |e| linux.exit_group(if (e == error.MultipleThreads) 0 else 1);
    linux.exit_group(2);
}

test "dropPrivileges: a second thread is MultipleThreads before anything changes (ids are per thread)" {
    // Raw open, not the parser under test: a `threadCount` that always said
    // "unknown" skipped this test and the guard with it.
    const proc = linux.open("/proc/self/status", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(proc) != .SUCCESS) return error.SkipZigTest; // no /proc
    _ = linux.close(@intCast(proc));
    const res = try runInChild(childDropWithThread);
    try testing.expectEqual(@as(u32, 0), res.status);
}

fn childUnprivilegedDrops() void {
    // Not root: the first id call is refused, and the bounding set cannot be drained.
    dropPrivileges(.{ .uid = 65534, .gid = 65534 }) catch |e| {
        if (e != error.SetIdFailed) linux.exit(1);
        dropCapabilityBoundingSet() catch |e2| linux.exit(if (e2 == error.PermissionDenied) 0 else 3);
        linux.exit(4);
    };
    linux.exit(2);
}

test "dropPrivileges / dropCapabilityBoundingSet unprivileged: SetIdFailed and PermissionDenied, typed" {
    if (linux.getuid() == 0) return error.SkipZigTest; // root succeeds instead (the VM lane covers it)
    try testing.expectEqual(@as(u32, 0), (try runInChild(childUnprivilegedDrops)).status);
}

fn childNotDumpable() void {
    setNotDumpable() catch linux.exit(1);
    const rc = linux.prctl(@backingInt(linux.PR.GET_DUMPABLE), 0, 0, 0, 0);
    linux.exit(if (rc == 0) 0 else 2);
}

test "setNotDumpable: PR_GET_DUMPABLE reads 0 afterwards" {
    try testing.expectEqual(@as(u32, 0), (try runInChild(childNotDumpable)).status);
}

test "Ruleset.accessMaskForAbi: each right appears at its ABI and not before" {
    const A = Ruleset.access;
    try testing.expectEqual(@as(u64, (1 << 13) - 1), Ruleset.accessMaskForAbi(1));
    try testing.expect(Ruleset.accessMaskForAbi(1) & A.refer == 0);
    try testing.expect(Ruleset.accessMaskForAbi(2) & A.refer != 0);
    try testing.expect(Ruleset.accessMaskForAbi(2) & A.truncate == 0);
    try testing.expect(Ruleset.accessMaskForAbi(3) & A.truncate != 0);
    try testing.expect(Ruleset.accessMaskForAbi(4) & A.ioctl_dev == 0);
    try testing.expect(Ruleset.accessMaskForAbi(5) & A.ioctl_dev != 0);
    try testing.expectEqual(@as(u64, (1 << 16) - 1), Ruleset.accessMaskForAbi(8));
    try testing.expectEqual(A.all, Ruleset.accessMaskForAbi(9));
    try testing.expectEqual(@as(u64, 0), Ruleset.netMaskForAbi(3));
    try testing.expectEqual(Ruleset.access_net.tcp, Ruleset.netMaskForAbi(4));
    try testing.expectEqual(@as(u64, 0), Ruleset.scopeMaskForAbi(5));
    try testing.expectEqual(Ruleset.scope.all, Ruleset.scopeMaskForAbi(6));
}

test "Ruleset.initExact: a request the ABI cannot honour in full is PartiallySupported" {
    _ = try requireLandlock();
    // Bit 20 is no right of any ABI this module knows: `initWith` drops it.
    try testing.expectError(error.PartiallySupported, Ruleset.initExact(.{ .fs = Ruleset.access.read_file | (1 << 20) }));
    var exact = try Ruleset.initExact(.{ .fs = Ruleset.access.read_file });
    exact.deinit();
}

fn childLandlockFileRule() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    var rs = Ruleset.init() catch linux.exit(80);
    // A FILE with directory rights in the union: refused by the kernel
    // earlier (EINVAL -> RulesetFailed), now `read_file` only.
    rs.allowPath(g_ll_allowed_file.ptr, Ruleset.access.read_only) catch linux.exit(1);
    // A ruleset handling only write_file, asked for read_only: nothing is
    // left after the clamp -> a no-op, not RulesetFailed (kernel ENOMSG).
    var narrow = Ruleset.initHandling(Ruleset.access.write_file) catch linux.exit(81);
    narrow.allowPath(g_ll_allowed_file.ptr, Ruleset.access.read_only) catch linux.exit(2);
    narrow.deinit();
    rs.restrictSelf() catch linux.exit(3);
    if (openReadonly(g_ll_allowed_file.ptr) != .SUCCESS) linux.exit(4);
    if (openReadonly(ll_forbidden_file.ptr) != .ACCES) linux.exit(5);
    linux.exit(0);
}

test "landlock allowPath: a single file takes access.read_only (file rights only), an empty clamp is a no-op" {
    var f: LandlockFixture = .{};
    try f.setup();
    defer f.teardown();
    try testing.expectEqual(@as(u32, 0), (try runInChild(childLandlockFileRule)).status);
}

fn childRulesU64Order() void {
    noNewPrivs() catch linux.exit(82);
    seccomp.install(g_rules_prog) catch linux.exit(83);
    // arg0 > 0x1_0000_0000 (64-bit): decided by the high word, then the low one.
    if (linux.errno(linux.syscall6(.getppid, 0x1_0000_0001, 0, 0, 0, 0, 0)) != .NOENT) linux.exit(10); // hi equal, lo greater
    if (linux.errno(linux.syscall6(.getppid, 0x2_0000_0000, 0, 0, 0, 0, 0)) != .NOENT) linux.exit(11); // hi greater, lo smaller
    if (linux.errno(linux.syscall6(.getppid, 0x1_0000_0000, 0, 0, 0, 0, 0)) != .SUCCESS) linux.exit(12); // equal
    if (linux.errno(linux.syscall6(.getppid, 0xffff_ffff, 0, 0, 0, 0, 0)) != .SUCCESS) linux.exit(13); // hi smaller, lo greater
    linux.exit(0);
}

test "seccomp.buildRules on the kernel: a .u64 order compare decides on the high word first" {
    try requireSeccompFilter();
    const prog = try seccomp.buildRules(testing.allocator, &.{
        .{ .sysno = .getppid, .when = &.{.{ .arg = 0, .op = .gt, .width = .u64, .value = 0x1_0000_0000 }}, .action = .{ .errno = @backingInt(E.NOENT) } },
    }, .allow);
    defer testing.allocator.free(prog);
    g_rules_prog = prog;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childRulesU64Order)).status);
}

test "seccomp.buildRulesWith: a program of exactly max_program_len (4096) builds, one more rule does not" {
    const gpa = testing.allocator;
    // A rule with six `.u32` conditions costs 15 (ld nr, jeq, 6 x (ld, jeq),
    // ret); an unconditional rule after it 3 (ld nr, jeq, ret), after another
    // unconditional one 2. Fill with the heavy ones, then pad to the byte.
    const conds: [6]seccomp.ArgCmp = @splat(.{ .arg = 0, .op = .eq, .width = .u32, .value = 1 });
    var rules: [seccomp.max_rules]seccomp.Rule = @splat(.{ .sysno = .read, .when = &conds });
    var n: usize = 1;
    var len: usize = 0;
    while (true) : (n += 1) {
        const p = try seccomp.buildRulesWith(gpa, rules[0..n], .kill_process, .{});
        defer gpa.free(p);
        len = p.len;
        if (len + 15 + 3 > seccomp.max_program_len) break;
    }
    // The padding reaches 3 + 2k: an even remainder drops one heavy rule.
    if ((seccomp.max_program_len - len) % 2 == 0) {
        n -= 1;
        len -= 15;
    }
    rules[n] = .{ .sysno = .write };
    n += 1;
    len += 3;
    while (len < seccomp.max_program_len) : (n += 1) {
        rules[n] = .{ .sysno = .write };
        len += 2;
    }
    const exact = try seccomp.buildRulesWith(gpa, rules[0..n], .kill_process, .{});
    defer gpa.free(exact);
    try testing.expectEqual(seccomp.max_program_len, exact.len);
    rules[n] = .{ .sysno = .write };
    try testing.expectError(error.ProgramTooLong, seccomp.buildRulesWith(gpa, rules[0 .. n + 1], .kill_process, .{}));
}

test "seccomp.buildRulesWith: CompatRule validation and the program-length cap under .tree and .i386" {
    if (builtin.cpu.arch != .x86_64) return error.SkipZigTest;
    const gpa = testing.allocator;
    const bad_errno = [_]seccomp.CompatRule{.{ .sysno = .getpid, .action = .{ .errno = 0 } }};
    try testing.expectError(error.InvalidErrno, seccomp.buildRulesWith(gpa, &.{}, .kill_process, .{ .i386 = &bad_errno }));
    const bad_arg = [_]seccomp.CompatRule{.{ .sysno = .getpid, .when = &.{.{ .arg = 6, .op = .eq, .width = .u32, .value = 0 }} }};
    try testing.expectError(error.InvalidRule, seccomp.buildRulesWith(gpa, &.{}, .kill_process, .{ .i386 = &bad_arg }));
    var many: [seccomp.max_rules + 1]seccomp.CompatRule = @splat(.{ .sysno = .getpid });
    try testing.expectError(error.TooManyRules, seccomp.buildRulesWith(gpa, &.{}, .kill_process, .{ .i386 = &many }));
    // 512 rules of six 64-bit `masked_eq` conditions: far past 4096, both layouts, with i386 too.
    const heavy: [6]seccomp.ArgCmp = @splat(.{ .arg = 1, .op = .masked_eq, .width = .u64, .value = 7, .mask = 7 });
    const rules: [seccomp.max_rules]seccomp.Rule = @splat(.{ .sysno = .read, .when = &heavy });
    const rules32: [seccomp.max_rules]seccomp.CompatRule = @splat(.{ .sysno = .getpid, .when = &heavy });
    for ([_]seccomp.Dispatch{ .linear, .tree }) |d| {
        try testing.expectError(error.ProgramTooLong, seccomp.buildRulesWith(gpa, &rules, .kill_process, .{ .dispatch = d }));
        try testing.expectError(error.ProgramTooLong, seccomp.buildRulesWith(gpa, rules[0..1], .kill_process, .{ .dispatch = d, .i386 = &rules32 }));
    }
}

fn memfdWith(content: []const u8) !linux.fd_t {
    const rc = linux.memfd_create("sandbox-sweep", 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(rc);
    errdefer _ = linux.close(fd);
    var off: usize = 0;
    while (off < content.len) {
        const n = linux.write(fd, content[off..].ptr, content.len - off);
        if (linux.errno(n) != .SUCCESS) return error.WriteFailed;
        off += n;
    }
    if (linux.errno(linux.lseek(fd, 0, linux.SEEK.SET)) != .SUCCESS) return error.SeekFailed;
    return fd;
}

test "threadCount: a Threads: line behind a huge Groups: line, across read chunks and the old 8 KiB edge (sweep SB-2)" {
    const gpa = testing.allocator;
    // 40 KB `Groups:` line, as a process with ~6000 supplementary groups has.
    const big = try gpa.alloc(u8, 40_000);
    defer gpa.free(big);
    @memset(big, '7');
    const content = try std.fmt.allocPrint(gpa, "Name:\tx\nGroups:\t{s}\nThreads:\t3\nSigQ:\t0/1\n", .{big});
    defer gpa.free(content);
    const fd = try memfdWith(content);
    defer _ = linux.close(fd);
    try testing.expectEqual(@as(?u32, 3), threadCountFd(fd));

    // The key starting at every offset around a 4096 chunk edge and the old
    // fixed buffer's 8192 edge (so it is split between two reads / cut off).
    inline for (.{ 4096, 8192 }) |edge| {
        var at: usize = edge - 10;
        while (at <= edge + 2) : (at += 1) {
            const doc = try gpa.alloc(u8, at + 12);
            defer gpa.free(doc);
            @memset(doc, 'g');
            doc[at - 1] = '\n';
            @memcpy(doc[at..][0..12], "Threads:\t42\n");
            const f = try memfdWith(doc);
            defer _ = linux.close(f);
            try testing.expectEqual(@as(?u32, 42), threadCountFd(f));
        }
    }
}

test "threadCount: only a line that STARTS with the key counts; none, garbage or an unterminated last line" {
    const cases = [_]struct { doc: []const u8, want: ?u32 }{
        .{ .doc = "Name:\tThreads:\t9\nThreads:\t2\n", .want = 2 },
        .{ .doc = "Name:\tThreads:\t9\n", .want = null },
        .{ .doc = "Threads:\tmany\n", .want = null },
        .{ .doc = "Threads:\t99999999999\n", .want = null },
        .{ .doc = "Threads:\t5", .want = 5 },
        .{ .doc = "", .want = null },
    };
    for (cases) |c| {
        const fd = try memfdWith(c.doc);
        defer _ = linux.close(fd);
        try testing.expectEqual(c.want, threadCountFd(fd));
    }
    // The live process: at least one thread.
    try testing.expect((threadCount() orelse 1) >= 1);
}

test "Ruleset.deinit is idempotent: a second call does not close a descriptor that reused the number (sweep SB-1)" {
    const rc = linux.open("/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const a: linux.fd_t = @intCast(rc);
    var r = Ruleset{ .fd = a, .abi = 1, .handled = Ruleset.access.all };
    r.deinit();
    // Another owner now holds the same number.
    try testing.expectEqual(E.SUCCESS, linux.errno(linux.dup3(0, a, 0)));
    defer _ = linux.close(a);
    r.deinit();
    try testing.expectEqual(E.SUCCESS, linux.errno(linux.fcntl(a, linux.F.GETFD, 0)));
    // And the ruleset is unusable, not silently half-alive.
    try testing.expectError(error.RulesetFailed, r.allowPath("/dev/null", Ruleset.access.read_file));
}

// Dark-tests aggregator (CONVENTIONS.md §6 step 3): single-file module, but
// refAllDecls keeps every pub decl (and its doc examples) compiled + linked.
test {
    testing.refAllDecls(@This());
    _ = @import("notify_test.zig");
}

test "landlock access mask: RESOLVE_UNIX is handled from ABI 9, not before" {
    // Bit 16 per the UAPI order, as go-landlock v0.10.1 pins it. ABI 8 must not
    // see the bit (EINVAL from landlock_create_ruleset); ABI 9 must, or a
    // sandboxed process keeps reaching path-named UNIX sockets.
    try testing.expectEqual(@as(u64, 1 << 16), Ruleset.access.resolve_unix);
    try testing.expectEqual(@as(u64, 0), Ruleset.accessMaskForAbi(8) & Ruleset.access.resolve_unix);
    try testing.expectEqual(Ruleset.access.resolve_unix, Ruleset.accessMaskForAbi(9) & Ruleset.access.resolve_unix);
    try testing.expectEqual(Ruleset.access.all, Ruleset.accessMaskForAbi(9));
}

// ── whole-module mutation run: what only an injected syscall reaches ──
//
// A seccomp filter answering `SECCOMP_RET_ERRNO | 0` makes a syscall report
// SUCCESS without running; `| e` makes it fail with `e`. Both arrive through
// the real kernel entry path, so an unprivileged child can drive
// `dropPrivileges`' read-back and the typed failure branches a healthy kernel
// never takes. Filters are installed with raw syscalls (`rawInstall*`), never
// in the test runner's own process.

/// `SECCOMP_RET_ERRNO | errno` for each syscall in `nrs` (at most 7), ALLOW for the rest.
fn errnoFilter(buf: *[16]SockFilter, nrs: []const linux.SYS, errno: u16) []const SockFilter {
    std.debug.assert(nrs.len <= 7);
    buf[0] = bpf.stmt(bpf.ld | bpf.w | bpf.abs, seccomp.off_nr);
    for (nrs, 0..) |nr, i| {
        buf[1 + 2 * i] = bpf.jump(bpf.jmp | bpf.jeq | bpf.k, @intCast(@backingInt(nr)), 0, 1);
        buf[2 + 2 * i] = bpf.stmt(bpf.ret | bpf.k, seccomp.ret_errno | @as(u32, errno));
    }
    buf[1 + 2 * nrs.len] = bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow);
    return buf[0 .. 2 + 2 * nrs.len];
}

/// The number std's wrapper uses (`setuid32` & co. on 32-bit arches).
fn sysPick(comptime wide: []const u8, comptime plain: []const u8) linux.SYS {
    return if (@hasField(linux.SYS, wide)) @field(linux.SYS, wide) else @field(linux.SYS, plain);
}
const sys_setgroups = sysPick("setgroups32", "setgroups");
const sys_setgid = sysPick("setgid32", "setgid");
const sys_setuid = sysPick("setuid32", "setuid");
const sys_getgroups = sysPick("getgroups32", "getgroups");

const DropCase = struct {
    /// Report success without running.
    fake: []const linux.SYS,
    /// Fail with EPERM.
    fail: ?linux.SYS = null,
    creds: enum { self, other_uid, other_gid, max_uid, max_gid } = .self,
    want: enum { ok, set_id_failed, drop_not_effective },
};

const all_id_calls = [_]linux.SYS{ sys_setgroups, sys_setgid, sys_setuid, sys_getgroups };
const drop_cases = [_]DropCase{
    // Success control: every setter and getgroups faked to succeed, target =
    // the caller's own ids, so the drop is clean and the `noCapabilities`
    // read-back must say so. It failed (DropNotEffective) while that read-back
    // used std's `cap_user_header_t` (`pid: usize` at offset 8; the UAPI has an
    // `int` at 4, so capget asked about a garbage pid) -- mutation, F1.
    .{ .fake = &all_id_calls, .want = .ok },
    // The read-back, not the setter's return value, decides.
    .{ .fake = &all_id_calls, .creds = .other_uid, .want = .drop_not_effective },
    .{ .fake = &all_id_calls, .creds = .other_gid, .want = .drop_not_effective },
    // maxInt ("leave unchanged") is refused before anything runs, not read back later.
    .{ .fake = &all_id_calls, .creds = .max_uid, .want = .set_id_failed },
    .{ .fake = &all_id_calls, .creds = .max_gid, .want = .set_id_failed },
    // Each setter's refusal is SetIdFailed, whatever the later calls would say.
    .{ .fake = &.{ sys_setgid, sys_setuid, sys_getgroups }, .fail = sys_setgroups, .want = .set_id_failed },
    .{ .fake = &.{ sys_setgroups, sys_setuid, sys_getgroups }, .fail = sys_setgid, .want = .set_id_failed },
    .{ .fake = &.{ sys_setgroups, sys_setgid, sys_getgroups }, .fail = sys_setuid, .want = .set_id_failed },
    // A failed getgroups / capget read-back is not a clean drop.
    .{ .fake = &.{ sys_setgroups, sys_setgid, sys_setuid }, .fail = sys_getgroups, .want = .drop_not_effective },
    .{ .fake = &all_id_calls, .fail = .capget, .want = .drop_not_effective },
    // Supplementary groups still there (setgroups faked, getgroups real): only
    // run when the caller has some (`drop_groups_case`).
    .{ .fake = &.{ sys_setgroups, sys_setgid, sys_setuid }, .want = .drop_not_effective },
};
const drop_groups_case = drop_cases.len - 1;

var g_drop_case: usize = 0;

fn childDropInjected() void {
    const c = drop_cases[g_drop_case];
    if (!rawNoNewPrivs()) linux.exit(101);
    var b1: [16]SockFilter = undefined;
    if (!rawInstallSeccomp(errnoFilter(&b1, c.fake, 0))) linux.exit(102);
    if (c.fail) |nr| {
        var b2: [16]SockFilter = undefined;
        if (!rawInstallSeccomp(errnoFilter(&b2, &.{nr}, @backingInt(E.PERM)))) linux.exit(103);
    }
    const uid = linux.getuid();
    const gid = linux.getgid();
    const creds: Credentials = switch (c.creds) {
        .self => .{ .uid = uid, .gid = gid },
        .other_uid => .{ .uid = uid +% 1, .gid = gid },
        .other_gid => .{ .uid = uid, .gid = gid +% 1 },
        .max_uid => .{ .uid = std.math.maxInt(linux.uid_t), .gid = gid },
        .max_gid => .{ .uid = uid, .gid = std.math.maxInt(linux.gid_t) },
    };
    const got: u8 = if (dropPrivileges(creds)) |_| 0 else |e| switch (e) {
        error.SetIdFailed => 1,
        error.DropNotEffective => 2,
        error.MultipleThreads => 3,
    };
    const want: u8 = switch (c.want) {
        .ok => 0,
        .set_id_failed => 1,
        .drop_not_effective => 2,
    };
    linux.exit(if (got == want) 0 else 10 + got);
}

test "dropPrivileges unprivileged, setters faked by seccomp: read-back, maxInt refusal and each setter's error decide (mutation 2026-11-07)" {
    try requireSeccompFilter();
    // As root the faked setters change nothing either, but capabilities are
    // held and the control case reads DropNotEffective; the VM lane covers root.
    if (linux.getuid() == 0) return error.SkipZigTest;
    const has_groups = linux.getgroups(0, null) != 0;
    for (drop_cases, 0..) |_, i| {
        if (i == drop_groups_case and !has_groups) continue;
        g_drop_case = i;
        const res = try runInChild(childDropInjected);
        if (res.status != 0) {
            std.debug.print("drop case {d}: wait status {d}\n", .{ i, res.status });
            return error.TestUnexpectedResult;
        }
    }
}

var g_inj_case: u8 = 0;

fn installErrno(nr: linux.SYS, errno: E) void {
    var b: [16]SockFilter = undefined;
    if (!rawInstallSeccomp(errnoFilter(&b, &.{nr}, @backingInt(errno)))) linux.exit(102);
}

fn childInjectedFailures() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    switch (g_inj_case) {
        0 => { // prctl refused: typed errors; EINVAL from PR_CAPBSET_DROP ends the drain.
            installErrno(.prctl, .INVAL);
            if (noNewPrivs()) |_| linux.exit(1) else |_| {}
            if (setNotDumpable()) |_| linux.exit(2) else |_| {}
            dropCapabilityBoundingSet() catch linux.exit(3);
        },
        1 => { // Any other PR_CAPBSET_DROP failure is CapFailed, not a finished drain.
            installErrno(.prctl, .IO);
            if (dropCapabilityBoundingSet()) |_| linux.exit(1) else |e| if (e != error.CapFailed) linux.exit(2);
        },
        2 => { // std's setrlimit is prlimit64.
            installErrno(.prlimit64, .PERM);
            if (setLimit(.NOFILE, 16, 16)) |_| linux.exit(1) else |_| {}
        },
        3 => {
            installErrno(.capset, .PERM);
            if (clearCapabilities()) |_| linux.exit(1) else |e| if (e != error.PermissionDenied) linux.exit(2);
        },
        4 => {
            installErrno(.capset, .INVAL);
            if (clearCapabilities()) |_| linux.exit(1) else |e| if (e != error.CapFailed) linux.exit(2);
        },
        5 => { // Ruleset creation refused for another reason: RulesetFailed.
            const pre = errnoLandlockCreateOnly(.INVAL);
            if (!rawInstallSeccomp(&pre)) linux.exit(102);
            if (Ruleset.init()) |_| linux.exit(1) else |e| if (e != error.RulesetFailed) linux.exit(2);
        },
        6 => { // A refused rule is an error, never a silently missing grant.
            var rs = Ruleset.initWith(.{ .net = Ruleset.access_net.bind_tcp }) catch linux.exit(80);
            installErrno(.landlock_add_rule, .INVAL);
            if (rs.allowPath("/", Ruleset.access.read_file)) |_| linux.exit(1) else |e| if (e != error.RulesetFailed) linux.exit(2);
            if (rs.handled_net != 0) {
                if (rs.allowPort(80, Ruleset.access_net.bind_tcp)) |_| linux.exit(3) else |e| if (e != error.RulesetFailed) linux.exit(4);
            }
        },
        7 => { // A refused restrict_self must not read as "confined".
            var rs = Ruleset.init() catch linux.exit(80);
            installErrno(.landlock_restrict_self, .INVAL);
            if (rs.restrictSelf()) |_| linux.exit(1) else |e| if (e != error.RulesetFailed) linux.exit(2);
        },
        8 => { // statx refused: PathOpenFailed, no rule from an unknown file type.
            var rs = Ruleset.init() catch linux.exit(80);
            installErrno(.statx, .IO);
            if (rs.allowPath("/", Ruleset.access.read_file)) |_| linux.exit(1) else |e| if (e != error.PathOpenFailed) linux.exit(2);
        },
        9 => { // A read error leaves the thread count unknown (null), never a crash.
            const fd = memfdWith("Threads:\t2\n") catch linux.exit(80);
            installErrno(.read, .IO);
            if (threadCountFd(fd) != null) linux.exit(1);
        },
        10 => { // No seccomp(2): both probes say no.
            var b: [16]SockFilter = undefined;
            if (!rawInstallPrctl(errnoFilter(&b, &.{.seccomp}, @backingInt(E.INVAL)))) linux.exit(102);
            if (seccomp.available()) linux.exit(1);
            if (seccomp.actionAvailable(.kill_process)) linux.exit(2);
        },
        11 => { // Past 65535 instructions: SeccompFailed before any syscall.
            const n = std.math.maxInt(u16) + 1;
            const big = std.heap.page_allocator.alloc(SockFilter, n) catch linux.exit(80); // global-alloc-ok: forked test child (only a `test` block reaches it), no caller to take an allocator from
            @memset(big, bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow)); // harmless if it ever got in
            if (seccomp.install(big)) |_| linux.exit(1) else |e| if (e != error.SeccompFailed) linux.exit(2);
            if (seccomp.installTsync(big)) |_| linux.exit(3) else |e| if (e != error.SeccompFailed) linux.exit(4);
        },
        12 => { // /proc/self/status cannot be opened: the thread count is unknown (null), never a crash.
            const open_nrs: []const linux.SYS = comptime if (@hasField(linux.SYS, "open")) &.{ @field(linux.SYS, "open"), .openat } else &.{.openat};
            var b: [16]SockFilter = undefined;
            if (!rawInstallSeccomp(errnoFilter(&b, open_nrs, @backingInt(E.NOENT)))) linux.exit(102);
            if (threadCount() != null) linux.exit(1);
        },
        else => linux.exit(99),
    }
    linux.exit(0);
}

test "injected syscall failures: every typed error branch reports the refusal, none reads as success (mutation 2026-11-07)" {
    try requireSeccompFilter();
    const landlock = if (requireLandlock()) |_| true else |_| false;
    var i: u8 = 0;
    while (i <= 12) : (i += 1) {
        if (!landlock and i >= 5 and i <= 8) continue;
        g_inj_case = i;
        const res = try runInChild(childInjectedFailures);
        if (res.status != 0) {
            std.debug.print("injected case {d}: wait status {d}\n", .{ i, res.status });
            return error.TestUnexpectedResult;
        }
    }
}

fn childSetLimitSoftHard() void {
    setLimit(.NOFILE, 32, 64) catch linux.exit(1);
    var rl: linux.rlimit = undefined;
    if (linux.errno(linux.getrlimit(.NOFILE, &rl)) != .SUCCESS) linux.exit(2);
    if (rl.cur != 32 or rl.max != 64) linux.exit(3);
    linux.exit(0);
}

test "setLimit sets the soft and the hard limit each to its own argument" {
    try testing.expectEqual(@as(u32, 0), (try runInChild(childSetLimitSoftHard)).status);
}

/// The lowest descriptor number free right now.
fn lowestFreeFd() !linux.fd_t {
    const rc = linux.open("/dev/null", .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
    if (linux.errno(rc) != .SUCCESS) return error.SkipZigTest;
    const fd: linux.fd_t = @intCast(rc);
    _ = linux.close(fd);
    return fd;
}

test "Ruleset.initExact: a network right or a scope the ABI lacks is PartiallySupported too, and the refused ruleset is closed" {
    _ = try requireLandlock();
    // Bit 5 is no network right and no scope of any ABI: `initWith` drops it.
    try testing.expectError(error.PartiallySupported, Ruleset.initExact(.{ .fs = Ruleset.access.read_file, .net = 1 << 5 }));
    try testing.expectError(error.PartiallySupported, Ruleset.initExact(.{ .fs = Ruleset.access.read_file, .scoped = 1 << 5 }));
    const before = try lowestFreeFd();
    try testing.expectError(error.PartiallySupported, Ruleset.initExact(.{ .fs = Ruleset.access.read_file | (1 << 20) }));
    try testing.expectEqual(before, try lowestFreeFd());
}

test "Ruleset.deinit closes the ruleset descriptor" {
    _ = try requireLandlock();
    var rs = try Ruleset.init();
    const fd = rs.fd;
    rs.deinit();
    try testing.expectEqual(E.BADF, linux.errno(linux.fcntl(fd, linux.F.GETFD, 0)));
}

test "landlockAbiVersion reports the kernel's ABI exactly (the raw query agrees)" {
    const raw = try requireLandlock();
    try testing.expectEqual(raw, try landlockAbiVersion());
    var rs = try Ruleset.init();
    defer rs.deinit();
    try testing.expectEqual(raw, rs.abi);
}

// ── Landlock ABI 9, emulated ──────────────────────────
//
// The host kernel is ABI 8, so `init()`'s ABI-9 request (RESOLVE_UNIX) never
// reached a kernel. A seccomp USER_NOTIF filter on `landlock_create_ruleset`
// lets a supervisor thread answer the version query with 9 and read the attr
// the module then hands over (same address space), refusing the creation.

const seccomp_ret_user_notif: u32 = 0x7fc0_0000;
const seccomp_filter_flag_new_listener: usize = 1 << 3;
const SeccompNotif = extern struct { id: u64, pid: u32, flags: u32, data: linux.SECCOMP.data };
const SeccompNotifResp = extern struct { id: u64, val: i64, @"error": i32, flags: u32 };
// _IOWR('!', 0, struct seccomp_notif) / _IOWR('!', 1, struct seccomp_notif_resp).
const seccomp_ioctl_notif_recv: u32 = 0xC050_2100;
const seccomp_ioctl_notif_send: u32 = 0xC018_2101;
comptime {
    std.debug.assert(@sizeOf(SeccompNotif) == 80);
    std.debug.assert(@sizeOf(SeccompNotifResp) == 24);
}

var g_abi9_fs: std.atomic.Value(u64) = .init(0);
var g_abi9_size: std.atomic.Value(u64) = .init(0);

fn abi9Supervisor(fd: linux.fd_t) void {
    // Closing the listener on any exit fails a still-pending call (ENOSYS)
    // instead of leaving the main thread blocked.
    defer _ = linux.close(fd);
    var answered: u32 = 0;
    while (answered < 2) : (answered += 1) {
        var req = std.mem.zeroes(SeccompNotif);
        if (linux.errno(linux.ioctl(fd, seccomp_ioctl_notif_recv, @intFromPtr(&req))) != .SUCCESS) return;
        var resp = SeccompNotifResp{ .id = req.id, .val = 0, .@"error" = 0, .flags = 0 };
        if (req.data.arg2 == landlock_create_ruleset_version) {
            resp.val = 9;
        } else {
            const attr: *const RulesetAttr = @ptrFromInt(req.data.arg0);
            g_abi9_fs.store(attr.handled_access_fs, .release);
            g_abi9_size.store(req.data.arg1, .release);
            resp.@"error" = -@as(i32, @backingInt(E.PERM));
        }
        if (linux.errno(linux.ioctl(fd, seccomp_ioctl_notif_send, @intFromPtr(&resp))) != .SUCCESS) return;
    }
}

fn childLandlockAbi9() void {
    if (!rawNoNewPrivs()) linux.exit(101);
    const prog = [_]SockFilter{
        bpf.stmt(bpf.ld | bpf.w | bpf.abs, seccomp.off_nr),
        bpf.jump(bpf.jmp | bpf.jeq | bpf.k, @intCast(@backingInt(linux.SYS.landlock_create_ruleset)), 0, 1),
        bpf.stmt(bpf.ret | bpf.k, seccomp_ret_user_notif),
        bpf.stmt(bpf.ret | bpf.k, seccomp.ret_allow),
    };
    const fprog = SockFprog{ .len = prog.len, .filter = &prog };
    const rc = linux.syscall3(.seccomp, linux.SECCOMP.SET_MODE_FILTER, seccomp_filter_flag_new_listener, @intFromPtr(&fprog));
    if (linux.errno(rc) != .SUCCESS) linux.exit(102);
    const fd: linux.fd_t = @intCast(rc);
    const t = std.Thread.spawn(.{}, abi9Supervisor, .{fd}) catch linux.exit(103);
    const got = Ruleset.init();
    t.join();
    if (got) |_| linux.exit(1) else |e| if (e != error.RulesetFailed) linux.exit(2);
    if (g_abi9_size.load(.acquire) != 24) linux.exit(3); // ABI 6 to 9: no quiet_* masks
    if (g_abi9_fs.load(.acquire) != Ruleset.access.all) linux.exit(4);
    linux.exit(0);
}

test "landlock on an emulated ABI 9 kernel: init() hands the kernel every right this module knows, RESOLVE_UNIX included" {
    try requireSeccompFilter();
    // USER_NOTIF (Linux 5.0), probed raw like the other gates.
    const action: u32 = seccomp_ret_user_notif;
    if (linux.errno(linux.syscall3(.seccomp, 2, 0, @intFromPtr(&action))) != .SUCCESS) return error.SkipZigTest;
    try testing.expectEqual(@as(u32, 0), (try runInChild(childLandlockAbi9)).status);
}

// ── whole-module mutation run 2026-12-15: what the first one left ────────────

test "Ruleset.initWith(.everything) handles every network right and scope the ABI has (bits 0-1 each, landlock.h)" {
    const abi = try requireLandlock();
    var rs = try Ruleset.initWith(.everything);
    defer rs.deinit();
    // LANDLOCK_ACCESS_NET_BIND_TCP | CONNECT_TCP (ABI 4+) = 3; LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | SIGNAL (ABI 6+) = 3.
    try testing.expectEqual(@as(u64, if (abi >= 10) 15 else if (abi >= 4) 3 else 0), rs.handled_net);
    try testing.expectEqual(@as(u64, if (abi >= 6) 3 else 0), rs.scoped);
}

test "Ruleset.allowPort clamps a right the ruleset does not handle instead of handing it to the kernel" {
    _ = try requireLandlock();
    var rs = try Ruleset.initWith(.{ .net = Ruleset.access_net.bind_tcp });
    defer rs.deinit();
    if (rs.handled_net == 0) return error.SkipZigTest; // below ABI 4
    // connect_tcp is not handled here: the kernel refuses a rule for it (EINVAL) unless it is cut off first.
    try rs.allowPort(8080, Ruleset.access_net.bind_tcp | Ruleset.access_net.connect_tcp);
}

test "Ruleset.allowPath closes the descriptor it opened" {
    _ = try requireLandlock();
    var rs = try Ruleset.init();
    defer rs.deinit();
    const before = try lowestFreeFd();
    try rs.allowPath("/", Ruleset.access.read_only);
    try testing.expectEqual(before, try lowestFreeFd());
}

/// What the kernel's classic-BPF verifier demands of any filter (`bpf_check_classic`):
/// every jump lands inside the program and the last instruction is a RET.
fn verifyClassic(prog: []const SockFilter) !void {
    try testing.expect(prog.len > 0 and prog.len <= seccomp.max_program_len);
    try testing.expectEqual(@as(u16, bpf.ret | bpf.k), prog[prog.len - 1].code);
    for (prog, 0..) |ins, i| switch (ins.code) {
        bpf.jmp | bpf.ja => try testing.expect(i + 1 + ins.k < prog.len),
        bpf.jmp | bpf.jeq | bpf.k, bpf.jmp | bpf.jgt | bpf.k, bpf.jmp | bpf.jge | bpf.k => {
            try testing.expect(i + 1 + ins.jt < prog.len);
            try testing.expect(i + 1 + ins.jf < prog.len);
        },
        else => {},
    };
}

test "seccomp.buildRulesWith: every jump of a program with several rules on one number lands inside it, either dispatch" {
    const gpa = testing.allocator;
    const cond = [_]seccomp.ArgCmp{.{ .arg = 1, .op = .eq, .width = .u32, .value = 5 }};
    const sets = [_][]const seccomp.Rule{
        // unconditional first, conditional last: the last rule's failing compare still needs a place to land
        &.{ .{ .sysno = .getpid }, .{ .sysno = .getpid, .when = &cond, .action = .{ .errno = 1 } } },
        // conditional first, unconditional last
        &.{ .{ .sysno = .getpid, .when = &cond, .action = .{ .errno = 1 } }, .{ .sysno = .getpid } },
        // two conditional rules, then another number
        &.{ .{ .sysno = .read, .when = &cond }, .{ .sysno = .read, .when = &cond, .action = .{ .errno = 2 } }, .{ .sysno = .write } },
    };
    for (sets) |rules| for ([_]seccomp.Dispatch{ .linear, .tree }) |d| {
        const prog = try seccomp.buildRulesWith(gpa, rules, .kill_process, .{ .dispatch = d });
        defer gpa.free(prog);
        try verifyClassic(prog);
    };
}

test "seccomp.buildRulesWith: 4097 instructions is ProgramTooLong (the kernel allows 4096)" {
    const gpa = testing.allocator;
    const target: usize = seccomp.max_program_len + 1;
    // Same construction as the 4096 test above: heavy rules (15 each), then 3 + 2k of padding.
    const conds: [6]seccomp.ArgCmp = @splat(.{ .arg = 0, .op = .eq, .width = .u32, .value = 1 });
    var rules: [seccomp.max_rules]seccomp.Rule = @splat(.{ .sysno = .read, .when = &conds });
    var n: usize = 1;
    var len: usize = 0;
    while (true) : (n += 1) {
        const p = try seccomp.buildRulesWith(gpa, rules[0..n], .kill_process, .{});
        defer gpa.free(p);
        len = p.len;
        if (len + 15 + 3 > target) break;
    }
    if ((target - len) % 2 == 0) {
        n -= 1;
        len -= 15;
    }
    rules[n] = .{ .sysno = .write };
    n += 1;
    len += 3;
    while (len < target) : (n += 1) {
        rules[n] = .{ .sysno = .write };
        len += 2;
    }
    // The one before the last rule is 2 (or, when the padding is one rule, 3) short of the target.
    const last_cost: usize = if (rules[n - 2].sysno == .write) 2 else 3;
    const short = try seccomp.buildRulesWith(gpa, rules[0 .. n - 1], .kill_process, .{});
    defer gpa.free(short);
    try testing.expectEqual(target - last_cost, short.len);
    try testing.expectError(error.ProgramTooLong, seccomp.buildRulesWith(gpa, rules[0..n], .kill_process, .{}));
}
