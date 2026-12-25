# sandbox

Linux **process self-hardening** for an internet-facing server, in pure Zig — a
set of composable, opt-in steps a daemon calls at startup (after it has bound
its sockets and opened every privileged resource) to shave the kernel's attack
surface down to what a request loop actually touches. No libseccomp, no libcap,
no libc.

Five independent steps, weakest-precondition first:

1. **no-new-privs** — `prctl(PR_SET_NO_NEW_PRIVS)`. Neutralises setuid bits /
   file caps on any future execve, and is the precondition for an unprivileged
   seccomp filter.
2. **privilege drop** — `setgroups([]) → setgid → setuid`, in that exact order
   (setuid *before* setgid is the classic hole), then a **read-back** that the
   drop stuck (real, effective and saved ids, no supplementary group, and for a
   non-root target no capability left). It refuses a process with more than one
   thread (`error.MultipleThreads`; ids are per thread) — drop before spawning
   workers. Optional capability bounding-set drop (`PR_CAPBSET_DROP`) and a
   `capset`-based clear of the held sets.
3. **rlimits** — `setrlimit` helpers, including `disableCoreDumps`
   (`RLIMIT_CORE=0`) so a crash can't spill in-memory keys to a core file.
4. **Landlock** — an unprivileged filesystem **allow-list** (kernel ≥ 5.13):
   `init()` handles every filesystem right (deny by default), `allowPath`
   grants what each tree may be used for, `restrict_self` enforces. Opt-in on
   top: TCP (ABI 4+) and UDP (ABI 10+) **port** rules (`allowPort`), IPC **scopes** (no signal or
   abstract-UNIX connect out of the domain, ABI 6+), and `TSYNC` for a process
   that already has threads (ABI 8+). ABI version is negotiated; a too-old
   kernel returns a typed error, and what could not be enforced is readable on
   the ruleset.
5. **seccomp-bpf** — a classic-BPF syscall filter installed via
   `prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER)` or `seccomp(2)` + `TSYNC`: a
   plain number **allow-list** with a configurable deny action (kill, errno,
   trap, log), a W^X preset, and general **rules** with per-argument conditions
   and per-rule actions (`buildRules`). Ships a tunable default allow-list for a
   non-blocking network server.

- **Model after:** the Linux kernel UAPI (`prctl`/`seccomp`/`landlock`/
  `capability`) plus the sandboxing shape of OpenSSH's seccomp filter and
  systemd's `NoNewPrivileges` / `SystemCallFilter` / uid-drop.
- **Why:** the collection had no OS-hardening primitive — nothing did
  seccomp / Landlock / priv-drop, the biggest structural gap for a server that
  faces the internet. std has none of these.
- **Platform:** linux (raw `std.os.linux` syscalls, no libc — a conscious
  ceiling, like `netlink` / `rawsock`). **Role:** util. **Concurrency:**
  single_owner (applied once, at startup, by the owning thread).
- **Deps:** none.
- **Privileges:** seccomp, Landlock and lowering an rlimit are all
  **unprivileged**. Privilege drop and capability-set changes require starting
  privileged; the calls surface a typed `error.SetIdFailed` /
  `error.PermissionDenied` otherwise.

Provenance: original work of the zig-libs authors (MIT). All ABI constants,
struct layouts and the seccomp BPF program are clean-room from the kernel UAPI
(`prctl.h`, `seccomp.h`, `landlock.h`, `capability.h`, `audit.h`); no
third-party implementation was ported or studied. See SPEC.md for the citation. The comparative benchmark under `tools/` (`bench.zig` and its `go_bench/` or `c_bench/` reference side, 2026-10-10) is our own tooling; it drives the reference only through its public API.

## API

```zig
const sandbox = @import("sandbox");

// Do this LAST, after bind()/listen() and opening every privileged fd — and
// BEFORE spawning worker threads (Landlock's plain restrictSelf and the
// prctl-form seccomp install confine the calling thread only; the TSYNC
// forms below exist for a process that already has threads).

// 1. no-new-privs (also required before an unprivileged seccomp filter).
try sandbox.noNewPrivs();

// 2. rlimits.
try sandbox.disableCoreDumps();          // RLIMIT_CORE = 0
try sandbox.limitOpenFiles(1024);        // RLIMIT_NOFILE
try sandbox.limitProcesses(64);          // RLIMIT_NPROC

// 3. drop root → an unprivileged service account (order-safe + verified).
//    Bounding set FIRST: PR_CAPBSET_DROP needs CAP_SETPCAP, and after the
//    uid drop every capability is gone — in the other order it always
//    hits EPERM and does nothing.
sandbox.dropCapabilityBoundingSet() catch {}; // best-effort; needs CAP_SETPCAP
try sandbox.dropPrivileges(.{ .uid = 65534, .gid = 65534 });

// 4. Landlock filesystem allow-list (kernel >= 5.13). init() handles EVERY
//    right — deny by default; allowPath says what each tree is for.
if (sandbox.landlockAbiVersion()) |_| {
    var ll = try sandbox.Landlock.init();
    defer ll.deinit();
    try ll.allowPath("/var/www", sandbox.Landlock.access.read_only);
    try ll.allowPath("/var/lib/app", sandbox.Landlock.access.read_write);
    try ll.restrictSelf(); // needs noNewPrivs() first
} else |_| { /* kernel too old / disabled — log and continue */ }

// 4b. Files AND TCP ports AND IPC scopes. Network rights are opt-in: a
//     server that dials out must allowPort every remote port it uses.
//     ⚠ From ABI 10 (Linux 7.3) `.everything` handles UDP too: without the
//     two UDP lines below the process cannot resolve names any more. To leave
//     UDP open, handle `access_net.tcp` instead.
var strict = try sandbox.Landlock.initWith(.everything);
defer strict.deinit();
try strict.allowPath("/var/www", sandbox.Landlock.access.read_only);
try strict.allowPort(443, sandbox.Landlock.access_net.connect_tcp); // upstream
try strict.allowPort(53, sandbox.Landlock.access_net.connect_tcp);  // DNS over TCP
try strict.allowPort(53, sandbox.Landlock.access_net.connect_send_udp); // DNS
try strict.allowPort(0, sandbox.Landlock.access_net.bind_udp); // its source port
if (strict.handled_net == 0) log.warn("kernel < ABI 4: TCP ports not restricted", .{});
try strict.restrictSelfAllThreads(); // ABI 8+: every thread; error below it

// 5. seccomp syscall allow-list — kill the process on anything off the list.
const prog = try sandbox.seccomp.buildDefault(gpa, .kill_process);
defer gpa.free(prog);
try sandbox.seccomp.install(prog);       // needs noNewPrivs() first

// Or hand-roll an allow-list and pick a soft failure mode:
const custom = [_]std.os.linux.SYS{ .read, .write, .close, .exit_group };
const p2 = try sandbox.seccomp.build(gpa, &custom, .{ .errno = 1 }); // EPERM
defer gpa.free(p2);

// W^X preset: layer an argument check onto mmap/mprotect/pkey_mprotect that
// denies PROT_WRITE|PROT_EXEC together, independent of the plain allow-list.
const wx = try sandbox.seccomp.buildDefaultWx(gpa, .kill_process, .{ .errno = 1 });
defer gpa.free(wx);
try sandbox.seccomp.install(wx);

// Already multi-threaded at hardening time? install() only filters the
// calling thread — use the seccomp(2)+TSYNC form to cover every thread.
try sandbox.seccomp.installTsync(prog);

// General rules: first match wins; a syscall no rule matches gets the default.
const S = sandbox.seccomp;
const rules = [_]S.Rule{
    // socket() only for AF_INET (2) / AF_INET6 (10); `.u32`: an int argument.
    .{ .sysno = .socket, .when = &.{.{ .arg = 0, .op = .eq, .width = .u32, .value = 2 }} },
    .{ .sysno = .socket, .when = &.{.{ .arg = 0, .op = .eq, .width = .u32, .value = 10 }} },
    .{ .sysno = .socket, .action = .{ .errno = 97 } }, // EAFNOSUPPORT for the rest
    .{ .sysno = .read }, .{ .sysno = .write }, .{ .sysno = .close }, .{ .sysno = .exit_group },
};
const p3 = try S.buildRules(gpa, &rules, .kill_process);
defer gpa.free(p3);

// Several ABIs and a long list: `buildRulesWith`. On x86-64 `.i386` also allows
// the 32-bit compat ABI (`int $0x80`); its rules name numbers of THAT table
// (`std.os.linux.syscalls.X86`: nr 39 is `mkdir` there, `getpid` here).
// `.dispatch = .tree` binary-searches the syscall number instead of scanning.
const rules32 = [_]S.CompatRule{ .{ .sysno = .getpid }, .{ .sysno = .exit_group } };
const p4 = try S.buildRulesWith(gpa, &rules, .kill_process, .{ .i386 = &rules32, .dispatch = .tree });
defer gpa.free(p4);

// Profiling a list before enforcing it: `.log` lets everything run and
// audit-logs what the list would have refused.
const probe = try S.build(gpa, &custom, .log);
defer gpa.free(probe);
```

### Landlock access rights

`Landlock.access` mirrors `LANDLOCK_ACCESS_FS_*` (`execute`, `read_file`,
`write_file`, `read_dir`, `make_reg`, `truncate`, …) plus two convenience
unions for `allowPath`: `read_only` (read a file + list a dir) and
`read_write` (read/write/create/remove regular files), and `all` — what
`init()` handles. Landlock only restricts rights that are *handled*; a right
left out of the handled mask is unrestricted everywhere, which is why the
ruleset handles everything and the unions go to `allowPath` only. (An
earlier `init(handled)` took a mask, and passing `read_only` there left the
other rights — write, create, unlink, mkdir, symlink, … — free for the
whole filesystem; `initHandling(mask)` keeps that explicit form for a
deployment that means it.) `allowPath` refuses a symlink as the final path
component (`error.PathIsSymlink`) — resolve it yourself if that is what you
mean. The handled mask is intersected with what the running ABI supports, so
the same code degrades cleanly across kernels.

`Landlock.access_net` (`bind_tcp`, `connect_tcp`, and from ABI 10 `bind_udp`,
`connect_send_udp`; the sets `tcp`, `udp`, `all`) and `Landlock.scope`
(`abstract_unix_socket`, `signal`) are **opt-in** through `initWith(.{ .net =
…, .scoped = … })` or `initWith(.everything)`: `init()` handles files only,
because handling TCP without granting the ports a server dials out to would
break it on every kernel with ABI 4+. `allowPort(port, rights)` grants a local
port for a `bind_*` right (port 0 = an ephemeral port) and a remote port for a
`connect_*` one. With both UDP rights handled, the first `connect` or send of an
unbound socket also needs `bind_udp` on port 0. ABI 10 also has quiet objects
(`Handled.quiet`, `quietPath`, `quietPort`: denials not audit-logged, nothing
granted) and ABI 11 `RestrictFlags.no_new_privs`, which sets no-new-privs with
the restriction (below 11 it is `error.NoNewPrivsRequired` unless the thread has
it already). On a kernel below ABI 4 it is a no-op, since nothing is
restricted there, and `handled_net` / `scoped` read 0 so the caller can log or
refuse. `restrictSelfWith(.{ … })` passes the ABI 7 audit-logging flags
(dropped on older kernels — they only change logging) and `tsync` (ABI 8),
which `restrictSelfAllThreads` wraps; `tsync` below ABI 8 is
`error.ThreadSyncNotSupported`, never a silent calling-thread-only restriction.

### seccomp default allow-list

`seccomp.default_allowlist` is a curated set for a generic non-blocking network
server's hot loop (read/write/recvfrom/sendto/epoll/accept/close/futex/mmap/
timers/getrandom/…), resolved to the target arch at comptime. It is a
**starting point** — profile your binary (`strace -f -c`) and trim or extend it.
Too tight bricks the process; too loose defeats the sandbox. It also carries the
calls a libc or language runtime makes on its own (`rseq`, `set_robust_list`,
`getdents64`, `uname`, `close_range`, … — audit S11), each checked to grant
nothing beyond the process's own state. `prlimit64` and `setrlimit` are left
out on purpose: they let sandboxed code undo limits set before the filter, and
`prlimit64` reaches other processes. A binary that needs `getrlimit` adds
`prlimit64` itself. The filter always
guards `seccomp_data.arch` first so a syscall entered through a foreign ABI's
entry point can't alias an allowed number: on x86-64 the i386 `int $0x80`
entry's nr 39 is `mkdir`, while x86-64's nr 39 is `getpid`. (x32 is stopped
by default-deny, not by the guard — it reports `AUDIT_ARCH_X86_64`, but its
numbers carry `__X32_SYSCALL_BIT` and never equal a bare allowed `nr`.)
`Action.errno` must be in `1..4095`; `.errno = 0` would make a denied call
report success. `.log` (Linux 4.14+, check `seccomp.actionAvailable`) as the
deny action is the profiling mode; `.allow` is refused there
(`error.InvalidAction`).

### seccomp rules (argument conditions, per-rule actions)

`seccomp.buildRules(gpa, rules, default_action)` compiles an ordered list of
`Rule{ sysno, when, action }`: the **first** rule whose number matches and whose
conditions (`ArgCmp{ arg, op, width, value, mask }`, all of them, at most 6)
hold decides; anything no rule matches gets `default_action`. Operators are
unsigned `eq ne lt le gt ge masked_eq`. **`width` is required**: `.u32`
compares the low 32 bits only — exactly what the kernel uses for an `int`
parameter (`socket` family, `ioctl` request, `prctl` option), so a raw syscall
with junk in the high half cannot slip past a deny rule; `.u64` compares the
whole register for `long`/pointer/`size_t` parameters. A deny-list
(`default_action = .allow` or `.log`) is supported but weaker than an
allow-list — a syscall nobody listed is allowed. On x86-64 every `buildRules`
program kills x32-numbered syscalls (`nr ≥ __X32_SYSCALL_BIT`, same
`AUDIT_ARCH_X86_64`), which a deny-list would otherwise let through. Dispatch
is a linear scan by default: fine for tens of rules.

`seccomp.buildRulesWith(gpa, rules, default_action, opts)` is `buildRules`
(which is `opts = .{}`, byte-identical output) plus two options:

- **`opts.i386`** (x86-64 only, like libseccomp's `seccomp_arch_add`): a
  `[]const CompatRule` for the 32-bit compat ABI. The arch guard then
  dispatches — `AUDIT_ARCH_X86_64` to the native block, `AUDIT_ARCH_I386` to
  the i386 block, every other arch (and x32 numbers) killed. `CompatRule.sysno`
  is a member of `std.os.linux.syscalls.X86`, because the same number is a
  different call per ABI; its conditions see the 32-bit registers zero-extended
  (so `.u64` adds nothing there, and `-1` is `0xffff_ffff`). `default_action`
  applies to both ABIs; an empty list adds the ABI with the default only.
  `null` (default) keeps the ABI killed. Any other host: `error.UnsupportedArch`.
  x32 rules are not available (x32 stays killed).
- **`opts.dispatch = .tree`**: groups the rules by number and binary-searches
  the numbers (about `log2(n)+4` instructions per syscall instead of one or more
  per preceding rule). The decision is the same as `.linear`'s — rules of one
  number keep their order, first match wins — only the layout differs, and the
  program is a bit longer; use it for lists past ~50 numbers. Opt-in, not
  automatic, so short lists stay the small program they were. Jumps beyond a
  `u8` use `ja`; limits are `max_rules` per list and the kernel's 4096
  instructions (`error.ProgramTooLong`).

### seccomp W^X preset

`seccomp.buildWx` / `buildDefaultWx` layer an argument check onto `mmap`,
`mprotect` and `pkey_mprotect` (when present in the arch's `linux.SYS`): if a
call requests `PROT_WRITE` **and** `PROT_EXEC` together, it is denied via a
separate `wx_action`, independent of the plain `on_deny` used for syscalls
that aren't allow-listed at all — the same way an arch mismatch is always
`KILL_PROCESS` regardless of the caller's chosen deny action. The check is a
bitmask test (`prot & (WRITE|EXEC) == (WRITE|EXEC)`), not an equality, so
`READ|WRITE|EXEC` doesn't slip past it, and both 32-bit halves of the 64-bit
argument register are inspected (a non-zero high half is a violation too) —
a filter that only ever looks at the low half is checking a different value
than the kernel will actually see if a raw syscall (bypassing libc's normal
int-argument zero-extension) puts something in the upper 32 bits. **Scope,
precisely:** this forbids W and X in ONE call. It does not forbid the
two-step `mmap(RW)` → write → `mprotect(RX)` → execute sequence, because
`RX` never trips the mask — that is what every JIT and `dlopen` do, and
denying `PROT_EXEC` on `mprotect` outright would break them. Strict W^X is
a rule the caller adds for its own binary.

### seccomp(2) + TSYNC

`seccomp.installTsync` installs a program via the `seccomp(2)` syscall with
`SECCOMP_FILTER_FLAG_TSYNC` instead of `prctl(PR_SET_SECCOMP)`, applying it to
every thread of the calling process in one atomic step — `install()`'s prctl
form only ever filters the calling thread, so a worker spawned before
hardening runs stays unfiltered. `TSYNC`'s failure mode is unusual: on a
thread-sync failure the raw return value is the tid of the first thread that
couldn't sync, not a negated errno, so `installTsync` distinguishes
`error.ThreadSyncFailed` from a plain `error.SeccompFailed`.

### seccomp user notification (supervisor)

`Action.user_notif` suspends the calling thread inside the syscall and hands
it to a supervisor (Linux 5.0+). `seccomp.installListener(prog, .{})` installs
the filter and returns a `seccomp.notify.Notifier`:

```zig
var n = try seccomp.installListener(prog, .{}); // in the target, after noNewPrivs()
// ... hand n.fd to the supervisor: notify.sendFd / notify.recvFd, or let the
// supervisor take it (Notifier.findListenerFd + takeFrom, pidfd_getfd) ...
while (true) {
    const req = n.recv() catch |e| switch (e) {
        error.Interrupted => continue, // EINTR: call again
        error.TargetGone => continue, // gone before it was received
        else => return e,
    };
    var path: [256]u8 = undefined;
    const got = n.readTarget(&req, req.args[1], &path) catch |e| switch (e) {
        error.TargetGone => continue, // nothing to answer: the target left
        else => { try n.respond(req.id, .{ .errno = 14 }); continue; },
    };
    // decide on path[0..got], then EMULATE: open the file yourself and inject
    // it with n.addFd(req.id, fd, .{ .send = true }); do not answer
    // `.unsafe_continue` for a decision, the target can change the path after you looked.
}
```

`respond` takes `.value`, `.errno` (1..4095) or `.unsafe_continue`; `addFd`
installs a descriptor into the target (close-on-exec by default, `.send` makes
the install and the answer one step). The race rules are in the module
comment of `notify.zig`: `readTarget` opens `/proc/<pid>/mem`, validates the
id, reads at most the buffer, validates again and wipes the bytes when the
target is gone; CONTINUE is not a security decision; a supervisor that closes
or dies makes the target's call fail with `ENOSYS` (close every other copy of
the descriptor first); a target killed or interrupted leaves an invalid id
(`error.TargetGone`, not a fault); a default of `user_notif` makes the
target's own `sendmsg` a notified call, so the listener has to be taken by the
supervisor or `sendmsg` allowed in the filter. `recv` may be called by several
supervisor threads at once. The kernel's struct sizes are read at install
time and the ioctl numbers are built from them, so a newer kernel with larger
structs works; a smaller one is `error.SizeMismatch`.

## Testing

The real enforcement tests **fork a child**, apply the restriction, attempt the
now-forbidden action, and assert the child dies / EPERMs as configured while a
control child without the restriction succeeds — the only honest way to verify
a security boundary.

```
zig build test-sandbox                          # priv-drop tests are root-gated (skip otherwise)
zig build test-sandbox -Doptimize=ReleaseFast
```

- **seccomp** — a child installs a filter that omits `getpid`; with
  `.kill_process` the child dies of `SIGSYS`, with `.{ .errno = EPERM }` the
  call returns `-EPERM`; the control child (getpid allowed) runs fine. The
  same KILL/ERRNO shape is re-verified through `installTsync` (the
  `seccomp(2)` path, not `prctl`), plus a dedicated test that spawns a worker
  thread *before* installing the filter and confirms the `TSYNC` sync reaches
  it too (the worker's own denied syscall brings down the whole process,
  which `install()`'s prctl form could never do).
- **seccomp W^X** — a child installs `buildWx`; `mprotect(RW)` and
  `mmap(RW)` still succeed, `mprotect(RWX)` / `mmap(RWX)` are denied, and a
  raw syscall with a crafted non-zero high word on an otherwise-safe `prot`
  value is denied too (proving the 64-bit argument check, not just the low
  word, is active).
- **seccomp arch guard** (x86-64) — a child under a getpid-only filter
  issues `int $0x80` nr 39 (the i386 `mkdir`) and must die of SIGSYS; a
  directory appearing is the escape. Run for both `build` and `buildWx`.
- **Landlock** — a child restricted to a temp dir cannot open `/etc/passwd`
  but can still read the allowed file; with `init()` + `allowPath(read_only)`
  it cannot create, overwrite, mkdir, symlink or unlink outside the tree, nor
  write inside it, while `read_write` on the tree still permits creating
  there; a symlink handed to `allowPath` is refused by name; a worker thread
  spawned before `restrictSelf` is measured unconfined, and confined by
  `restrictSelfAllThreads` (ABI 8). Skips on a pre-5.13 kernel.
- **Landlock net / scopes** — against two loopback listeners the child may
  bind port 0 and connect to the granted port only; the other, busy port
  gives EACCES where an unconfined control gets EADDRINUSE (so the denial is
  Landlock's, not the port's). With `scope.signal` the child cannot
  `kill(parent, 0)`, with `scope.abstract_unix_socket` it cannot connect to
  the parent's abstract socket; both controls can. Each skips below its ABI.
- **seccomp rules** — `buildRules` output is run through a classic-BPF
  interpreter and compared with a direct evaluation of the rules on 40 000
  random rule sets × 16 inputs aimed at 32-bit word boundaries. On the
  kernel: a `socket(AF_UNIX)` deny rule holds against a junk high word,
  `close(fd ≥ 1000)` is exact at 999/1000, x32 numbers are killed under a
  deny-list, and `.log` lets calls run. The same comparison covers the tree
  layout and an i386 rule list (probe arch random, i386 numbers colliding with
  native ones), 60 rounds of lists up to 200 rules per ABI, and a step count of
  the tree. On the kernel (x86-64): an `int $0x80` `getpid` runs with an i386
  allow rule and dies of SIGSYS without one (linear and tree), and a native
  `getpid` allow does not leak to the aliasing i386 `mkdir` (39).
- **rlimit** — a child caps `RLIMIT_NOFILE`, exhausts it (EMFILE at the cap),
  and confirms it cannot raise the hard limit back.
- **privilege drop** — needs to *start* as root; drops to `nobody` and asserts
  uid, gid and saved uid all changed and that neither `setuid(0)` nor
  `setgid(0)` works. Skips cleanly when not run as root — ⚠ which means the
  ordinary gate never exercises the setuid-before-setgid hole; only a
  privileged run does:

```
sudo zig build test-sandbox                     # adds the priv-drop tests
```

## Not provided

Linux only (no `pledge`/`unveil`, no Capsicum, by design). Not built: seccomp
`TRACE` action, `SECCOMP_IOCTL_NOTIF_SET_FLAGS`, x32 rules and secondary ABIs other than i386 on
x86-64, `LANDLOCK_CREATE_RULESET_ERRATA`. `FS_RESOLVE_UNIX` (ABI 9) is in
`access.all` and the UDP rights (ABI 10) are in `access_net.all`, each masked off
below its ABI, so `initExact(.everything)` there is `PartiallySupported`. See SPEC.md *What is deliberately not done* and
*Backlog / deferred*.
