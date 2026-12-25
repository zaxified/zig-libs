# sandbox — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BEHAVIOURAL on ABI 10+ kernels only (Linux 7.3):** `Ruleset.access_net.all`, and with it `Handled.everything`, now includes UDP (`bind_udp`, `connect_send_udp`). A process confined with either loses UDP, **so DNS as well**, unless it allows the ports (`connect_send_udp` on 53 and `bind_udp` on 0) or handles `access_net.tcp` only. Below ABI 10 the bits are masked off, and `initExact(.everything)` is `error.PartiallySupported` there.
- **2026-12-25** — **ADDITIVE:** Landlock ABI 10 and 11: `access_net.{bind_udp, connect_send_udp, tcp, udp}`, `Handled.quiet` with `quietPath`/`quietPort` (denials not audit-logged), `RestrictFlags.no_new_privs` (below ABI 11 never dropped: `error.NoNewPrivsRequired` unless the thread already has it). BREAKING only for a literal that spells the whole `RestrictFlags._` padding.
- **2026-12-13** — **FIX (unreleased code):** `notify.recvFd` closes the descriptors of a message that carries more than one (they stayed open in the supervisor), `Notifier.addFd` answers a negative descriptor with `error.BadDescriptor` instead of a safety panic, and the description of `killable_recv` is corrected: it protects the wait AFTER the notification is received, and now has a test.
- **2026-12-13** — **Evidence + ADDITIVE:** `tools/notif_interop.zig` (+ `tools/c_oracle/noracle.c`, run by `zig build interop-sandbox`) drives libseccomp's `seccomp_notify_*` through its public API in both directions (a libseccomp target answered by `seccomp.notify`, this module's target answered by libseccomp: value, errno, CONTINUE, a killed target, struct sizes, the `SCMP_ACT_NOTIFY` word): 78 checks, 0 mismatches. `notify.validateSizes` is the pure size policy behind `checkedSizes`; `readTarget` reads into the slice left instead of computing a length.
- **2026-12-13** — **ADDITIVE + one BREAKING edge (`Action`):** seccomp user notification, the supervisor side (`SECCOMP_RET_USER_NOTIF`, Linux 5.0+).
  - `seccomp.Action.user_notif` (BREAKING only for an exhaustive `switch` over `Action`, which needs the new arm); `build`/`buildRules` accept it as a rule or default action.
  - `seccomp.installListener(prog, .{ .tsync, .killable_recv })` installs with `NEW_LISTENER` (+ `TSYNC | TSYNC_ESRCH`: a failed sync is `error.ThreadSyncFailed`, never a tid read as a descriptor) and returns a `seccomp.notify.Notifier`; it checks the kernel's struct sizes BEFORE the irreversible install.
  - `seccomp.notify`: `Notifier.{recv, respond, idValid, addFd, wait, readTarget, takeFrom, findListenerFd, close}`, `Reply = value | errno | unsafe_continue`, `kernelSizes`/`checkedSizes`, `sendFd`/`recvFd` (SCM_RIGHTS). The ioctl numbers are built from the sizes the kernel reports, so a kernel whose structs grew still works. `readTarget` opens `/proc/<pid>/mem`, checks the id, reads at most the caller's buffer, checks the id again and wipes the bytes when the target went; the module comment states the race rules (CONTINUE is not a decision, supervisor death, target killed or interrupted, hand-over trap).
- **2026-11-07** — **FIX (security):** `dropPrivileges`' read-back (`noCapabilities`) handed `capget` std's `linux.cap_user_header_t`, which Zig 0.17.0 declares `{ version: u32, pid: usize }` (pid at offset 8) while the kernel reads an `int` pid at offset 4 — uninitialized padding. capget asked about a garbage pid: usually ESRCH, so every clean drop by a root caller to a non-root uid returned `DropNotEffective` (fail-closed, the service did not start); a garbage value naming a live capability-free process would have passed the check for the wrong process (fail-open). Now a local `{ u32, c_int }` header, as `clearCapabilities` already had. The success control case is back in the faked-setter drop test. Found by the whole-module mutation run.
- **2026-11-05** — **BEHAVIOURAL on ABI 9+ kernels only:** `Ruleset.access.all` now handles `RESOLVE_UNIX` (`access.resolve_unix`, bit 16). Before, a sandboxed process could reach any path-named UNIX socket on such a kernel. A program that needs one now has to `allowPath` it. **Also on older kernels:** `Ruleset.initExact(.everything)` now returns `error.PartiallySupported` below ABI 9 (it succeeded on ABI 8), because strict mode refuses a right the kernel cannot enforce; best-effort `init`/`initWith` still drop the bit silently. Tested on the mask only: this host's kernel is ABI 8.
- **2026-10-29** — **Behaviour change (fix):** `dropPrivileges` reads all of `/proc/self/status` (was: the first 8 KiB), so a multithreaded process with many supplementary groups — whose `Groups:` line pushes `Threads:` further — now gets `error.MultipleThreads` instead of a silent per-thread drop; an EINTR read is retried, not taken as "unknown". `uid`/`gid` = `maxInt` (the kernel's "unchanged") is refused with `SetIdFailed` before any change; the `SetIdFailed` doc says privileges may otherwise be partly dropped. **Fix:** `Ruleset.deinit` is idempotent (a second call no longer closes a descriptor that reused the number). No-panic sweep + blind review (§ GK).
- **2026-10-27** — **Performance (measurement):** `bench-sandbox` grades the per-syscall cost by BPF instructions executed (ours, libseccomp's two layouts, go-seccomp-bpf, seccompiler via `tools/foreign_steps/`); ref 0.99×, fastest 0.95× (libseccomp's tree). The interop oracle's interpreter moved to `tools/cbpf.zig`, shared with the bench. No module change.
- **2026-10-27** — **Security:** `dropPrivileges` refuses a multi-threaded process (`error.MultipleThreads`) and checks that no capability survives a non-root drop; `allowPath` takes a single file with `access.read_only` (file rights only) and an empty clamp is a no-op; new `Ruleset.initExact`, `setNotDumpable`; `install`/`installTsync` return `NoNewPrivsRequired` for EACCES; a `.u32` condition with data past 32 bits is `error.InvalidRule`. **Performance:** `buildRules` reuses the loaded `nr` and the tree dispatch costs one `jge` per level: the 80-syscall default list as rules runs 12.4 BPF instructions per allowed syscall in the tree (was 16.8; libseccomp's tree 13.1) and 45.5 linear (was 86.0). ⚠ **API:** new error variants in `DropError`, `InstallError`, `TsyncError` -- exhaustive switches over them need an arm.
- **2026-10-27** — **Evidence:** live libseccomp oracle `tools/interop.zig` (+ `tools/c_oracle/soracle.c`); found two libseccomp 2.6.0/2.6.1 defects with several conditional rules on one syscall, recorded as leads, and a kernel test for the dropped-rule shape. **Docs:** `ArgCmp.mask` states `(arg & mask) == (value & mask)`, as the code does. No API change.

- **2026-10-18** — Ported to Zig 0.17.0. `bufPrintZ` -> `bufPrintSentinel(.., 0)`; `waitpid` status is `i32`; std 0.17 spells syscall 262 on x86-64 `newfstatat` (was `fstatat64`), the default allow-list test now expects that name and `fstatat64` as the filtered one.
- **2026-10-11** — **ADDITIVE + one BREAKING edge (error set):** multi-architecture filters and tree dispatch, closing the survey's two testable seccomp gaps (Scope core → parity).
  - `seccomp.buildRulesWith(gpa, rules, default_action, Options)`; `buildRules` is `buildRulesWith(.., .{})` and its output is byte-identical to before.
  - `Options.i386: ?[]const CompatRule` (x86-64 only; `CompatRule.sysno` is a `std.os.linux.syscalls.X86` member): the i386 compat ABI gets its own rule block behind an `arch` dispatch (libseccomp's `seccomp_arch_add`); x32 stays killed.
  - `Options.dispatch = .tree` (opt-in; `.linear` default): binary search over the syscall numbers, same decisions as linear; long jumps via the new `bpf.ja`.
  - BREAKING (error set only): `BuildError` gains `UnsupportedArch`; an exhaustive `switch` over it needs the new arm.
  - Tests: model comparison extended to both features (random arch, colliding i386 numbers, lists past 255 instructions), kernel `int $0x80` allow/deny and alias-leak tests (x86-64).

- **2026-10-10** — Comparative benchmark `tools/bench.zig` (`zig build bench-sandbox`, kept instrument kind 3): card Performance 0.001–1.01× libseccomp (filter build; per-syscall cost within noise of 1.0), measured on a quiet host. Tooling only, no code change.

- **2026-10-04** — **ADDITIVE + one BREAKING edge:** the survey's core gaps.
  - `seccomp.buildRules(gpa, rules, default_action)`: ordered `Rule{ sysno, when, action }` with
    per-argument conditions `ArgCmp{ arg, op, width, value, mask }` (`eq ne lt le gt ge
    masked_eq`, `.u32`/`.u64` width — required, see SPEC), per-rule actions, allow-list or
    deny-list default; on x86-64 x32-numbered syscalls are killed. New `Action.log` and
    `Action.allow`, `seccomp.actionAvailable`, `bpf.jgt`/`bpf.jge`.
  - Landlock: `Ruleset.initWith(Handled)` with opt-in TCP rights (`access_net`, ABI 4) and scopes
    (`scope.abstract_unix_socket`, `scope.signal`, ABI 6); `allowPort`; `handled_net` / `scoped`
    fields report what the kernel enforces; `restrictSelfWith(RestrictFlags)` (ABI 7 log flags)
    and `restrictSelfAllThreads` (ABI 8 TSYNC — Landlock CAN now reach existing threads).
    `init()`/`initHandling()` are unchanged in what they handle.
  - BREAKING (error sets only): `LandlockError` gains `ThreadSyncNotSupported`; `BuildError` gains
    `InvalidAction`, `InvalidRule`, `TooManyRules`, `ProgramTooLong`, and `build`/`buildWx` now refuse `.allow` as a
    deny action. An exhaustive `switch` over these error sets or over `Action` needs the new arms.


- **2026-09-14** — **BEHAVIOURAL (allows more):** audit S11, by the owner's decision to extend
  `seccomp.default_allowlist`. A process under the default filter died of SIGSYS on calls its libc
  or runtime makes unasked. Added, each checked to grant nothing beyond the process's own state or
  an fd it already holds: `rseq`, `set_robust_list`, `getdents64`, `epoll_pwait2`, `clock_getres`,
  `sched_getaffinity`, `getrusage`, `uname`, `sysinfo`, `close_range`, `faccessat2`,
  `rt_sigtimedwait`. (`fstatat64`, the audit's 15th, came with S8.) NOT added: `prlimit64` and
  `setrlimit` — they let sandboxed code raise limits lowered before the filter, and `prlimit64`
  reaches other same-uid processes. New test runs all 12 in a child under the installed default
  filter and pins that `prlimit64`/`setrlimit` are killed; the content test names both sets.
  `scripts/modtest sandbox`: 30 pass, 2 root-gated skips (was 29 + 2).

- **2026-09-10** — A1 fix campaign, two of the five remaining LOW findings
  closed (zero consumers, confirmed against `build.zig`'s `example_apps`
  table as well as `module-graph` — P1 applies without qualification).
  Test-only; no observable behavior changed.

  - **S16.** `installTsync`'s whole reason to exist — catching a POSITIVE
    return from the `seccomp(2)` TSYNC syscall, which `linux.errno()`
    decodes as `.SUCCESS` because it only recognizes values in `(-4096, 0)`
    as errors — had no witness. Reproduced the trigger by probe first (a
    sibling thread whose OWN filter chain has already diverged from the
    caller's, by calling `install()` on itself before the main thread calls
    `installTsync()`, made the raw syscall return that thread's tid — a
    positive number `linux.errno()` reads as success). New test installs
    exactly that scenario through the module's own public API and asserts
    `installTsync` reports `error.ThreadSyncFailed` rather than success.
    Measured: neutering the positive-tid check (`if (false) return
    error.ThreadSyncFailed;`) makes the new test fail cleanly with
    `error.PositiveTidReadAsSuccess`; reverted, clean tree green again.
  - **S19.** The 255-syscall cap on `seccomp.build`/`buildWx`
    (`TooManySyscalls` — a single JEQ's jump offset is a `u8`) had no test
    at either boundary. New test: 256 syscalls refused on both `build` and
    `buildWx`, 255 accepted as a positive control. Measured: neutering
    either cap check does not merely leave the suite green — it turns up a
    real crash, `integer does not fit in destination type` on `const m: u8
    = @intCast(allowed.len)` a few lines below, one call deep into the very
    test that exercises it. Reverted both; clean tree green (Debug and
    ReleaseFast).

  **Left open:** S11 (the default allow-list is missing syscalls a real
  program commonly needs) stays open on purpose — R5 in `DECISIONS.md`
  already settled this: widening what a sandbox permits by default is a
  decision, not a hardening, so P1 does not reach it. S13 (root-gated tests
  are inert without a privileged run) and S17 (the `prctl`/`seccomp(2)`
  error path — `prctl` never fails in this suite, so the typed error branch
  is an acknowledged equivalent mutant here) stay open for the same reasons
  the 2026-09-07 disposition already gave; this session had no `sudo` to
  add to S13's coverage either. S18 (`landlockAbiVersion`'s
  `NotSupported`/`Disabled` branches) stays open: this kernel reports ABI 8
  (Landlock present and working), so neither branch is reachable without a
  pre-5.13 or Landlock-disabled kernel — genuinely out of reach in this
  environment, not a gap in the test.

  `scripts/modtest sandbox`: 29/31 (2 skipped, root-gated), Debug and
  ReleaseFast.

- **2026-09-07** — A1 security audit, the five HIGH findings fixed. **BREAKING:**
  `Landlock.init()` takes no argument and handles EVERY filesystem right the kernel's ABI
  knows (`access.all`, deny by default); the old `init(handled)` is `initHandling(mask)`.
  Reason: Landlock only restricts handled rights, and every piece of this module's
  documentation passed `access.read_only` to `init` — a ruleset that handled
  `read_file|read_dir` and left the other 14 rights unrestricted, so a process "confined to
  a read-only tree" could create, truncate, unlink and symlink anywhere its DAC permissions
  reached (measured). `allowPath` opens with `O_NOFOLLOW` and refuses a final-component
  symlink with the new `error.PathIsSymlink` (one `link -> /` had granted the whole
  filesystem); intermediate symlink components still resolve. `seccomp.build`/`buildWx`
  refuse `Action.errno` outside `1..4095` with the new `error.InvalidErrno` (`.errno = 0`
  made a DENIED syscall return 0, i.e. success). `dropPrivileges`' read-back now covers saved
  uid/gid (`getresuid`/`getresgid`) and an empty supplementary group list, so a partial drop
  is `DropNotEffective` in more cases. New `seccomp.available()` (probes
  `SECCOMP_GET_ACTION_AVAIL`), `Landlock.access.all`, `seccomp.max_errno`,
  `seccomp.wx_block_len`. `fstatat64` (std's x86-64 spelling of syscall 262) joins the
  default allow-list next to `newfstatat`, which `@hasField` had been dropping silently.
  Tests: the arch guard is pinned by its jump targets in BOTH `build` and `buildWx` (a
  `jf: 0 → 1` mutation kept opcode and `k` and survived) and, on x86-64, by the escape it
  prevents — a child under a getpid-only filter issues `int $0x80` nr 39 (i386 `mkdir`) and
  must die of SIGSYS; Landlock write-denial outside and inside a `read_only` tree with a
  `read_write` positive control; a symlink refused by name; a worker spawned before
  `restrictSelf` measured unconfined (no TSYNC for Landlock — documented as such, the SPEC
  used to say "or use the TSYNC form" for both); `disableCoreDumps` read back via
  `getrlimit`; the default allow-list's named content and the exact count `@hasField` keeps
  on x86-64. Skips are now decided up front from kernel probes, never from the child's own
  failure exit (a mutation that disabled Landlock entirely had produced "15 pass / 3 skip",
  exit 0), and `runInChild` checks `waitpid`. Docs: the arch guard's real job is the i386
  `int $0x80` alias, not x32 (which reports `AUDIT_ARCH_X86_64` and is stopped by
  default-deny); the W^X preset forbids W|X in one call and not the two-step RW→RX sequence;
  README's recipe drops the capability bounding set BEFORE the uid drop (after it,
  `PR_CAPBSET_DROP` always hit EPERM and `catch {}` swallowed it). `build`/`buildWx`
  preallocate their exact program length (3–6× faster, no behaviour change).
- **2026-07-19** — Security audit: no findings. Modeled on OpenSSH/systemd sandboxing,
  libseccomp, Landlock UAPI (design reference, not a test anchor).
- **2026-07-11** — New module: Process self-hardening for an internet-facing server.
