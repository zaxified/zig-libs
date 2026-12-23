# pollworker — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** `SpawnError` gains `InvalidArgv`: an argument with a NUL byte was silently cut there and the shorter command run. **Fix:** an `on_done` that released its slot and claimed again had the new use marked free while running. Documented: with `SIGCHLD` ignored every run is `spawn_failed`.
- **2026-12-22** — **Fix, SECURITY:** A task that called `addTask` made `Loop.tick` read freed memory.
  Affected: tags v0.1.0 to 2026-12-19.
  `Loop.tick` no longer reads freed memory when a task calls `addTask`; the added task runs from the next
  `tick`.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** `Signals` opens and reads its signalfd through `stopsignal.SignalFd` (new dependency `stopsignal`, the module's first) instead of its own copy of the block/open/restore/read code; error mapping and the non-blocking, close-on-exec descriptor are unchanged (duplicate-code finding #21).
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** whole-module mutation run (233/254, 21 eq); 25 tests in `src/root.zig`; the `Signals` tests no longer turn an `init` failure into a skip. Test only.
- **2026-11-21** — ADDED `Poller` (an `epoll` backend with fd registration: `add`/`modify`/`remove`/`wait`, `EVENT` bits, per-registration `u64` token) and `Signals` (signal handles as a `signalfd`: `init`/`read`/`deinit`, `Info`). Tests in `root.zig`.
- **2026-11-20** — New `Env.overlay`: the `.inherit` snapshot with `NAME=value` entries applied on top (same name replaced, later duplicates win). SOURCE-BREAKING for an exhaustive `switch` over `Env` (one more variant); no existing behaviour changes.
- **2026-11-13** — Review fixes: reused timer slots start clean; `setWaker` quiesces
  itself; `.inherit` enforces the entry cap and the 1 MiB bound exactly; docs for
  clear-then-drain, mandatory `quiesce`, exec-time environ.
- **2026-11-13** — Scope S4 -> S3: `Waker` (eventfd, self-pipe fallback) +
  `JobTable.setWaker`/`quiesce` wake the poll on job completion (libuv
  `uv_async_send`); `Timers` min-heap with an injected clock, bounded handle count,
  generation-checked handles, `Loop.timeoutMs`/`runTimers`/`nowMs` (libuv
  `uv_timer_*`); `Env` + `JobTable.spawnDetachedEnv` (`.empty`/`.inherit`/`.list`,
  bounded, validated). `spawnDetached` is unchanged (empty environment).
- **2026-10-18** — Ported to Zig 0.17.0. `dupeZ` -> `dupeSentinel(u8, s, 0)`; `waitpid` status is `i32`.
- **2026-10-05** — Mutation run: 22 of 22 killed, 0 equivalent; 7 tests added
  (`poll` EINTR, `drain` skipping RUNNING, empty argv, `spawnDetached` under
  allocation failure, full argv reaching the child, exit 127 on a failed exec,
  `close_range` in the child). No code change.
- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on libev/libuv event
  loop + a thread-pool exec; Go `os/exec` on a worker goroutine (design reference, not a
  test anchor).
- **2026-07-09** — New module: Single-owner `poll(2)` loop + a lock-free fork/exec job
  table for offloading blocking work off the loop thread.
