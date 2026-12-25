# procrun — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **FIX:** a descriptor listed in `Spec.pass_fds` that is not open is `error.Unexpected` whatever its number. Before, a closed number that one of the spawner's own pipes took (error pipe, capture pipes) passed the check and the child got that pipe under it.
- **2026-12-25** — **ADDITIVE:** `Spec.no_new_privs`, `Spec.landlock_ruleset_fd` and `Spec.landlock_restrict_flags` confine the child (Linux x86-64/aarch64), for instance with a `sandbox.Ruleset`. Where the spawn goes through `std.process.spawn` they are `error.OperationUnsupported`.
- **2026-12-25** — **ADDITIVE:** `Spec.setsid`, `Spec.umask` and `Spec.parent_death_signal` (Linux x86-64/aarch64). Where the spawn goes through `std.process.spawn` they are `error.OperationUnsupported`.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** killing tests for the last 62 open mutants of the whole-module mutation run (error-name mappings, PATH-search precedence, `SIG_IGN` across exec, `.ignore` per stream, the capture deadline and its grace, reaping after a failed run, the line framer); no production line changed.
- **2026-12-15** — **FIX:** a run with an empty `argv` and `rlimit` set returns `error.FileNotFound`, as it already did without `rlimit`. The `ulimit` shell wrapper ran with nothing to exec and the run reported a clean exit (status 0). Found by the whole-module mutation run.
- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the whole-module mutation run (spawn, signalling, reaping, stdio, rlimit and error-mapping tests only; no production line changed).
- **2026-12-14** — **Contract made precise (no code change):** `Handle.ack` from a thread other than the one in `wait` needs a `retain`ed copy: `wait` can free a handle nobody retained between the last chunk's callback and that thread's `ack`. An `ack` from the callback itself is unchanged. If you ack from another thread, `retain` there and `release` when it is done.
- **2026-12-14** — **FIX (Linux, programs that link libc):** five raw syscall results were read with `std.posix.errno`, which under libc sees no failure in them. A signal to the process group of a child somebody else had already reaped (`Handle.signalGroup`, a group kill at the deadline or on cancel), or to a child without a pidfd, went out to the freed pid, which may belong to another process by then; now it does nothing, as documented. With `Spec.rlimit`, a bare `argv[0]` resolved to the first `PATH` directory whether the program was there or not, so the child exited with 127. A signal handler running during the wait could end the wait-without-reaping early. Programs without libc were not affected. No API change.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 delta mutation run.
- **2026-11-21** — **Additive:** `Spec.path_policy` (`PathPolicy`: `.parent` default as before, `.child_env` searches the child's `PATH` as Python and Rust do, `.none` makes a bare `argv[0]` relative to `cwd`).
- **2026-11-21** — **Additive:** `Handle.retain`/`Handle.release`: a watchdog thread holding its own reference may `kill`/`cancel`/`signal*`/`terminate` while `wait` blocks and after it returned (no-ops once reaped); the signal methods now take a lock shared with `wait`. A `Handle` nobody retained behaves as before.
- **2026-11-21** — **Behaviour change:** a child started by the Linux spawner is signalled through a pidfd (`CLONE_PIDFD`, `pidfd_send_signal`), so a reaped child's recycled pid cannot be hit; one descriptor per live child, closed at the reap; fallback to the old `waitid` gate where the kernel lacks it, for std's spawner and for process-group signals. A signal to a child that was already reaped out-of-band is now `ESRCH` on the pidfd, as before a no-op.
- **2026-11-20** — Added `Handle.writeStdinTimeout(data, timeout_ms)` and `WriteTimeoutError`: `writeStdin` with a deadline (`error.Timeout`; Linux, `error.Unsupported` elsewhere).
- **2026-11-19** — **BEHAVIOUR CHANGE:** a NUL byte inside an `argv` element, `cwd`, or an `env` value (when `env_mode` uses `Spec.env`) is now `error.NulByte`, returned before anything is spawned. Before, the vfork path silently truncated the C string at the NUL (a different argument or program than written). Same as Go `os/exec` (EINVAL), Rust `Command` ("nul byte found in provided data") and Python `subprocess` (`ValueError`).
- **2026-11-15** — **BEHAVIOUR CHANGE (Linux):** a spawned child starts with an empty signal mask (`Spec.reset_signal_mask`, default `true`, as Go's `os/exec` and Rust's `Command`). Before, the vfork spawner passed on the spawning thread's mask, so a program that blocks SIGTERM for a signalfd loop (`stopsignal`) started children with SIGTERM blocked and `cancel_grace_ns`'s SIGTERM stayed pending until the SIGKILL. `.reset_signal_mask = false` keeps the old behaviour. std's fallback spawn (other POSIX targets, no readable `/proc/self/environ`) is unchanged.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private `monoNowNs` (duplicate-code pass), including its hand-written Windows QPC branch, is replaced by `clock.monotonicNs()` (same QPC math, no libc). New dependency: `clock`.
- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GO). `stream_permits = 0` hung the reader (now read as 1); a huge value made cancel/kill's `wake` spin or overflow the semaphore (now O(1), saturating, `ack` too). `RlimitSpec` byte values near maxInt(u64) overflowed `ceilDiv`. `Handle.signal`/`signalGroup` with a number the kernel rejects (e.g. 200) reached std's `unreachable` (now ignored). `runTimeout`/`run` with `Spec.cancel`: the stdin writer is bounded by the same deadline (non-blocking parent write end under `poll`), so a descendant holding stdin unread no longer keeps the call past its deadline; a stdin `BrokenPipe` caused by procrun's own kill (deadline/cancel) no longer replaces the `Output` (`timed_out`/`canceled` set) — a child exiting early on its own still gives `error.BrokenPipe`. `Handle.wait` (Linux): after the child's exit (observed without reaping) the readers stop once the pipes have been idle for 250 ms, so a descendant holding stdout/stderr open no longer blocks `wait`; join-before-reap and `on_exit` after the last chunk are unchanged, a slow consumer loses nothing (the idle clock runs only in `poll`); readers wake every 500 ms while idle. Docs: `closeStdin` before `wait` for a child that reads stdin to EOF; keep acking while `wait` runs; no other method from another thread once `wait` started. Tests: `src/sweep_test.zig`.
- **2026-10-20** — Review fixes for the Linux spawner: `.inherit` falls back to std's spawn when
  /proc/self/environ cannot be read (chroot/sandbox) instead of an empty child environment; capture pipes
  256 KiB (1 MiB pipes count against the per-user pipe quota, past which the kernel shrinks every new pipe of
  that user); no fd leak when lifting a low stdio fd fails; error mapping closer to std; the saved signal
  mask is initialised and checked. Bench: 0.54–1.04× Go os/exec. Card: grade 3 → 2.
- **2026-10-20** — **Linux spawns with `clone(CLONE_VM | CLONE_VFORK)`** (`src/vfork_spawn.zig`, structure ported
  from musl's posix_spawn — NOTICE) instead of std's `fork()`: a spawn no longer costs time proportional to
  this process's mapped memory (std: 0.65 ms at 0 MiB, 7.5 ms at 128 MiB, 31 ms at 512 MiB per `/bin/true`;
  now flat, like Go and Rust), and concurrent spawns no longer serialise on the page-table copy (8 threads:
  4.9× Go → 1.0×). Same steps, order and errors as std; other targets keep std. `.inherit` env now reads the
  parent's real environment (as `.merge` does) — std's could be empty under an `Io.Threaded` built without
  `.environ`. Capture reads straight into the buffer's spare capacity (doubling growth, 1 MiB capture pipes
  on Linux): a 100 MiB capture 1.8× → ~1.1× Go. `zig build bench-procrun` (Go os/exec reference, Rust
  std::process fastest).
- **2026-10-20** — S2 batch. **Breaking default:** `Spec.stdin` defaults to `.ignore` (`/dev/null`, Go's
  default) instead of `.close` — a closed fd 0 is reused by the child's first `open`. New: `Spec.pass_fds`
  (same fd numbers in the child, over Zig 0.17's `inherit_files`), `Spec.uid`/`gid`, `Output.core_dumped`,
  `Output.rusage`, `Exit` + `waitTolerantExit`. **Fix:** a failed spawn (missing program, bad cwd) leaked
  the two parent pipe ends — a Zig 0.17 std defect in `processSpawnPosix`; procrun now makes its `.pipe`
  streams itself and closes them on error. Evidence: 55 scenarios replayed against Python `subprocess`.

- **2026-10-18** — Ported to Zig 0.17.0. `bufPrintSentinel` for `bufPrintZ`; `wait4` status is `i32`.
- **2026-09-30** — **Stdio redirection.** `StdioMode` is now a tagged union with `.ignore`
  (`/dev/null`; stdin reads EOF at once), `.file: std.Io.File` (caller-owned, never closed by
  procrun) and, for `Spec.stderr` only, `.stdout` (Python's `stderr=STDOUT`): fd 2 becomes the same
  pipe as fd 1, so the two streams keep the child's write order; works with `run`, `runTimeout`,
  `Cancel`, streaming and line framing; `Output.stderr` stays empty. Impossible combinations
  return the new `error.InvalidStdio`. Source-compatible for the existing `.close`/`.inherit`/
  `.pipe` literals. `pass_fds` investigated and NOT implemented: `std.process.spawn` cannot do it
  race-free (SPEC Backlog).

- **2026-09-29** — Fix (Linux): `runTimeout` / `run` with `Spec.cancel` no longer wait without a
  deadline for a child that closes its stdout and stderr and keeps running. The killer used to
  stop at the pipes' EOF; now the run waits for the exit itself (not reaping, so a late signal
  cannot hit a recycled pid) while the deadline and the token still apply. Found while adding
  graceful cancellation.

- **2026-09-29** — **Graceful cancellation and line-framed stdout**, both opt-in.
  (1) `Spec.cancel_grace_ns` (default `null` = SIGKILL at once, as before): `Cancel` and
  `runTimeout`'s deadline send SIGTERM first (to the group with `new_process_group`) and SIGKILL
  only if the child has not exited within the grace; streaming handles get the blocking
  `Handle.terminate(grace_ns)` / `terminateGroup(grace_ns)` (`true` = exited in time). New
  `Output.timed_out` (the deadline ended the child) and `Output.grace_expired` (SIGKILL followed
  SIGTERM), both default `false`. POSIX-only; Windows kills at once. (2) `Callbacks.on_stdout_line`
  + `max_line_bytes` (new `default_max_line_bytes`, 1 MiB): one callback per line across chunk
  boundaries, `\n` and one trailing `\r` stripped, final unterminated line flushed at EOF, an
  over-long line delivered once truncated with `truncated = true`; one backpressure permit per
  line. Also decided: a type-level "consumed" `Handle` marker is REJECTED (no move-only types in
  Zig); PATH-resolution policy stays open (see SPEC).

- **2026-09-28** — **Cancel a blocking run from another thread**: new `Cancel` token, passed as
  `Spec.cancel`. `Cancel.request` makes `run`/`runTimeout` SIGKILL the child (the group with
  `new_process_group`) and return what was captured with the new `Output.canceled` set,
  bounded by a 250 ms grace even if a descendant holds a pipe; a token requested before the
  call spawns nothing and returns `error.Canceled`. One token may stop many concurrent runs.
  Both new fields default (`null`, `false`), so existing callers are unchanged. Wanted by
  the terminal-UI consumer (quit without waiting out the slowest fetch).

- **2026-09-18** — **NO CONSUMER-VISIBLE CHANGE:** `killerLoop` gains a
  test-only wakeup counter (`void` outside a test build, so the increment
  compiles to nothing there). F4's regression test now counts how many times
  the killer thread wakes over a 300ms child (1 with the futex wait, ~60 with
  the old fixed 5ms poll) instead of asserting a mean wall time under 50ms,
  which the old poll (mean ~6.4ms) had passed anyway. The wall-time check
  stays as a coarse sanity bound on the minimum of 20 runs.
- **2026-09-15** — **NO CONSUMER-VISIBLE CHANGE:** `zig build check-portable`
  caught `.windows` compiling for the first time in this Zig version:
  `drainLoop`'s deadline wait referenced `std.posix.POLL.IN`, which lowers to
  `ws2_32.POLL` on Windows and does not exist there (a std gap), and
  `monoNowNs` called `std.posix.system.clock_gettime`, which on Windows is
  `extern "c"` and fails to compile without linking libc (this repo's policy
  is libc only for `sqlite`). `pollReady` now has a real Windows branch
  (`PeekNamedPipe`-based, since a pipe HANDLE has no `poll`-equivalent
  readiness wait) and `monoNowNs` a `QueryPerformanceCounter`-based one, same
  raw-kernel32-extern idiom `sleepNs` already used on this platform. No
  behavior change on POSIX; the deadline-bounded read path was previously
  unreachable on Windows only because it could not compile there at all.
- **2026-09-10** — **BEHAVIOURAL, not breaking:** A1 fix campaign, six findings
  from the 2026-09-04 audit. `runTimeout` is now actually bounded by roughly
  its own `timeout_ns` (plus a small fixed grace): before, it waited on the
  stdout/stderr pipes reaching EOF, which a descendant the direct child forked
  (e.g. `sh -c 'sleep 100 & exit 0'`) could hold open indefinitely even after
  the direct child was killed — `sh -c 'sleep 2 & exit 0'` at a 200ms deadline
  used to return after the full `sleep`; now it returns within ~450ms. New
  `Output.stdout_deadline_stopped`/`.stderr_deadline_stopped` fields say when
  capture was cut short by the deadline rather than EOF. Under `Spec.rlimit`,
  `argv[0]` PATH resolution now genuinely always uses the parent's real `PATH`
  (as `Spec`'s doc comment already promised) instead of the wrapper shell's
  own `exec "$@"` resolving it against the child's `PATH` per `env_mode`. A
  rejected `ulimit` inside the `rlimit` wrapper now surfaces as
  `Term{.signal = SIGUSR1}` instead of `Term{.exited = 121}`, which used to be
  indistinguishable from a child that legitimately exits 121 on its own.
  `runTimeout`'s internal killer thread no longer polls in fixed 5ms steps
  (measured 4.7x overhead on a child that exits immediately) — it now blocks
  on `std.Io.Event.waitTimeout` and is woken directly. `Spec.max_output_bytes`
  and `Spec.rlimit`'s `/bin/sh` dependency are now documented accurately (were
  previously silent or, in one case, actively wrong about what the code did).
  See `A1/procrun.md`'s 2026-09-10 disposition for the measured before/after
  on each.
- **2026-09-03** — Drift re-audit. **A signal is no longer sent to a pid we may
  no longer own.** This module exists because a sibling thread's `wait4(-1)`
  can reap our child; the edge nobody had covered is what happens NEXT. Once
  somebody else reaps it the pid is free for the host's next `fork`, while
  `child.id` is still set (nothing nulls it until `waitTolerant` runs) and the
  `runTimeout` killer thread is still armed up to the deadline. Both `deliver`
  and `deliverGroup` signalled it anyway — and `deliverGroup`'s form is
  `kill(-pid, SIGKILL)`, an entire recycled process **group**. Reproduced:
  after an out-of-band reap, `child.id` is still set and both paths proceeded.
  Every signal now passes `stillOurChild(pid)` — `waitid` with
  `WNOHANG | WNOWAIT`, non-destructive (it never consumes the status
  `waitTolerant` still needs) and answering `ECHILD` exactly when the pid stops
  being ours. ⚠ This NARROWS the window rather than closing it: the pid can be
  reaped between the answer and the `kill`. The real fix is a `pidfd` opened at
  spawn, deferred and recorded in SPEC. Linux-only; elsewhere the gate answers
  "ours" and the old behaviour stands. Pid RECYCLING itself was not reproduced
  (it needs the pid counter forced to wrap) — what a test pins is the gate, in
  both directions.


- **2026-08-17** — The documented "compiles for Windows" claim was false, and had been
  since the module existed: `spawnChild` passed the POSIX literal `0` to `Child.pgid`
  ("lead your own group"), which on Windows is a `?*anyopaque` HANDLE and does not
  typecheck, and the `statusToTerm` test decodes a POSIX wait(2) status word through
  `std.posix.W`, which is `void` there. Both are now branched at `comptime`
  (`new_process_group` was already documented as a Windows no-op, so the branch keeps
  that promise rather than failing the build). No behavior change on POSIX. Nothing in
  this repo compiled for Windows, which is why a false claim survived — and `check-portable`
  would not have caught it even with a Windows target, because `build-obj` on a library root
  analyses no function bodies at all (measured: reverting qr's 32-bit fix leaves
  `zig build portable-qr` green).
- **2026-07-19** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Modeled on Python
  `subprocess.run`/`Popen`, Go `os/exec` (design reference, not a test anchor).
- **2026-07-09** — New module: Subprocess runner: reap-race-tolerant wait, deadlock-free
  capped stdio capture, timeout, streaming + cancel.
