# `simio` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests only, for the edges of virtual time; one unreleased
  change to the disk-fault search bound is withdrawn.

- **2026-12-22** — **BEHAVIOURAL (Fix):** no-panic sweep. Latencies, delays, timeouts, back-offs and clock jumps saturate instead of overflowing; `tcp_mss = 0` and retransmission intervals of zero no longer loop for ever (1 byte, 1 ms), and one segment is retransmitted at most 100 000 times. A positional write past the offset space is `error.FileTooBig`, a seek past it `error.Unseekable`. `partition` takes any number of hosts (the 256 limit was an assert); a host name over 253 bytes leaves the host unnamed (also an assert); a task's stack is at least 64 KiB and an impossible size is `OutOfMemory`.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** a test pins that bytes queued after `shutdown(.recv)` are read before a pending reset (Linux, measured); behaviour as in the entry below.
- **2026-12-16** — **Behaviour change** (TCP model as Linux, measured on loopback): a listener with `kernel_backlog = n` now holds `n + 1` pending connections before it drops the next SYN (it was `n`, and `0` counted as `1`); a FIN reaching a socket the application closed cleanly is ACKed instead of answered with a reset, so the peer's later read ends at end of stream without `error.ConnectionResetByPeer` (data for a closed socket, a close with unread data and a FIN after a host crash still reset); data arriving after `shutdown(.recv)` is queued and read before the end of stream instead of being dropped. Between equal-latency routes the one with fewer hops wins (unchanged, now specified and tested). Seeded runs that depend on the old behaviour differ.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** about 45 mutation-triage tests added in `src/sched_edge_tests.zig` and 2 test blocks at the end of `src/sched.zig` (scheduler edge cases); no production code changed.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** about 60 mutation-triage tests added in `src/net_edge_tests.zig` (net, batch, memory-map and watchdog edge cases); no source changed.
- **2026-12-16** — **FIX:** `connect` to an unreachable or blackholed host now fails with `error.Timeout` at `tcp_syn_timeout_ns` (127 s by default) as documented. Before, the give-up was only checked when the next SYN retry fired; with the 60 s RTO cap the retry schedule (1, 3, 7, 15, 31, 63, 123 s) put the failure at 183 s. The SYNs go out at the same instants as before.
- **2026-12-16** — **NO CONSUMER-VISIBLE CHANGE:** 32 tests added (simulated file system, fault search, stack mapping), written against POSIX and the simulated clock to kill mutation survivors; no source outside tests changed.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** a pilot for `probe` (`LiveConnector` + `IoSleeper` against simulated targets) joins the pilots; `probe` is a new test dependency.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** a pilot for `opcua` (server `Connection` driven by the pilot's own loop, client `SecureChannel` and `Session`, under loss, duplication and partitions) joins the pilots; `opcua` is a new test dependency.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** a pilot for `s7comm` (client and responder under loss, duplication and partitions) joins the pilots; `s7comm` is a new test dependency.
- **2026-11-21** — **NO CONSUMER-VISIBLE CHANGE:** a pilot for `iec61850` (MMS client and server under loss, duplication and partitions) joins the pilots; `iec61850` is a new test dependency.
- **2026-11-21** — **BEHAVIOURAL, not breaking:** a SYN retried after the server closed the connection it had opened for the first one (the SYN-ACK was lost and the server's task gave up) is answered with a reset, so the client's `connect` fails with `error.ConnectionResetByPeer` at once and can try again. Before, the retry was dropped as a ghost and `connect` hung until the 127 s SYN timeout. A late duplicate SYN reaching a client that is already connected is still ignored.
- **2026-11-21** — **FEATURE:** a stream read (`Operation.net_read`) can now be submitted in an `Io.Batch` and bounded with `io.operateTimeout`, as `net_receive` already could: it completes when bytes, a close or a reset arrive and reports `error.Timeout` on the deadline. Before, it fell through to the failing implementation. This is what lets a transport bound a stream read without `poll(2)`.
- **2026-11-21** — **BEHAVIOURAL, not breaking:** a blocking file lock (`File.lock`, `openFile` with `.lock`) now parks on the file's release counter like a futex waiter instead of polling every virtual millisecond: it gets the lock at the instant of the holder's unlock, downgrade or close, and a lock nobody releases ends the run as `.deadlock` (it was `.step_limit`). Seeded traces of runs with lock contention differ from before.
- **2026-11-08** — **FIX:** the simulated ICMPv4 checksum (`icmp4ChecksumOk`, `setIcmp4Checksum`) accumulated in `u32` and overflowed past ~131 KB of `0xffff` words; it now uses `icmp.checksum` (`u64` accumulator). Results for smaller messages are identical. New dependency: `icmp`.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the watchdog's private monotonic read (duplicate-code pass) is replaced by `clock.monotonicNs()`. New dependency: `clock`.


- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** Deprecated std names replaced by their Zig 0.17 spellings (`mem.indexOf*` -> `mem.find*`, `fmt.bufPrint` -> `mem.print`, `fmt.allocPrint(a, …)` -> `a.print(…)`, `bufPrintSentinel` -> `mem.printSentinel`, `@intFromEnum` -> `@backingInt`); the old names are aliases, so behaviour is identical.


- **2026-10-18** — Ported to Zig 0.17.0. Socket stream I/O moved into `vtable.operate` (`net_send`, `net_read`, `net_write`; 0.17 removed the `netSend`/`netRead`/`netWrite` slots) and `netClose` takes `[]const net.Socket`. **Consumer-visible:** a stream read that hits the simulated connection timeout now fails with `error.ConnectionTimedOut` (std's `NetRead.Error` has no `Timeout`; matches Linux ETIMEDOUT); connect and `receiveTimeout` still report `error.Timeout`.

- **2026-10-17** — A socket bound to `0.0.0.0` no longer receives IPv6 traffic (`::` still takes both, the Linux default): std's `HostName.connect` connects to every resolved address at once, and simio resolves a host name to its IPv4 and IPv6 addresses, so one lookup left two connections at an IPv4 listener, and which one the client kept depended on the schedule (the `timeouts` pilot went red after an unrelated http change shifted it; bisected to http `16982eb6`). The `timeouts` pilot's peer drains the request before closing (closing over unread bytes is a reset, which a short read made seed-dependent). Pilot passes for seeds 5–8.

- **2026-10-07** — **Fixed: on aarch64 a value the compiler kept in `x18` or `x30` across a fiber switch came back as the other fiber's.** `std.Io.fiber.contextSwitch` (and our copy) trusted the clobber list: `x18` is not in it, and a ReleaseSafe build for an SVE CPU kept the current `*Fiber` in `x30` although `x30` is. Seen as a Bus error in `example-simio` on the arm64 runner (tag `2026-10-06` matrix) and, under qemu-aarch64, as a wild `Host` pointer right after `maybeYield` (`cortex-a72`: x18; `neoverse-n2`: x30). The switch now pushes both before saving `sp` and pops them where it resumes. Verified under qemu-aarch64: `example-simio` on cortex-a72, neoverse-n2 and neoverse-v1, and all 145 simio tests on neoverse-n2 (ReleaseSafe). This also retracts the 2026-10-06 note that qemu-user cannot run simio — that was this bug.
- **2026-10-06** — **NO CONSUMER-VISIBLE CHANGE:** the aarch64 context switch is a local copy of `std.Io.fiber.contextSwitch` without `ffr` in its clobber list (`src/fiber.zig`). On an SVE CPU LLVM warns that FFR is a reserved register, and the arm64 CI lanes (tag `2026-10-06`) failed on that warning before any simio test ran; reproduced with `-mcpu=neoverse_v1`, gone with the copy. Runtime on arm64 is still unproven (qemu-user cannot run simio at all, std's original switch included).
- **2026-10-03** — Re-surveyed against turmoil: Scope `poc` → `core` (the `poc`
  dated from the M1 commit and was never revisited after M5); grade 4 → 2. Three
  gaps a user can hit filed under Backlog (lock deadlock reported as step limit,
  `MSG_TRUNC` on request, fiber-only architectures). No code change.
- **2026-10-01** — **Review fixes** (see SPEC.md § Review): stdio answers
  `Unseekable` to positional I/O (default stdout writer and stdin reader work),
  `Io.lockStderr` works, total-loss links time out instead of looping, `MSG_PEEK`,
  loopback source addresses, `SO_REUSEADDR`, directory listings stable under
  deletion, data before a reset, no ghost connection from a late SYN, corrupted
  ICMP requests dropped, and several error-path fixes.
- **2026-10-01** — Mutation run over the completion features (30 schemata, 29
  killed, 1 equivalent — see SPEC.md); ten new tests.
- **2026-10-01** — staticfiles pilot: path-traversal safety of the real handler
  over symbolic links on the simulated disk; a text-only handler is caught leaking.
- **2026-10-01** — The file system gains symbolic links (followed as POSIX does,
  `SymLinkLoop` past 40), hard links, `File.realPath`, permissions/owners/timestamps
  (stored and reported) and memory maps (the copy-and-sync mapping
  `File.MemoryMap` allows). The differential oracle checks links, metadata and a
  memory map against the real kernel.
- **2026-10-01** — Unix-domain stream sockets (`UnixAddress.listen`/`connect`, by
  path or abstract name, per host). `socketpair` stays refused, matching std 0.16
  on Linux (an IP family, EOPNOTSUPP) — found by the differential oracle, which now
  also checks a Unix stream.
- **2026-10-01** — `pilots/timeouts.zig`: the request timeouts of `modbus`,
  `whois`, `stun`, `ocspcache` and `llmclient` checked to the millisecond in virtual time — the
  timing half of their loopback tests, which stay in the modules.
- **2026-10-01** — The differential oracle: one `std.Io` program on
  `std.Io.Threaded` (real loopback and disk) and on simio must report the same
  results (`src/oracle_tests.zig`).
- **2026-10-01** — Host names: `HostOptions.name`, resolved by `netLookup`
  (`HostName.lookup`/`connect`) together with IP literals and `localhost`;
  `Sim.hostByName`. Code that dials by name now runs unchanged.
- **2026-10-01** — A watchdog (`Options.watchdog_ms`, default 60 s of wall time): a
  task that spins without calling `std.Io` is named (task, host, virtual time) and
  the process aborts, instead of the run hanging silently. `.flag` action and
  `Sim.watchdogFired` for tests.
- **2026-10-01** — `checkDeterminism` also compares a data fingerprint
  (`Sim.dataFingerprint`: every byte sent and written, per host, in order) and an
  optional `Case.digest`, failing with `NondeterministicData` /
  `NondeterministicState`. The schedule fingerprint alone missed entropy drawn
  outside `std.Io` that changes bytes but not timing — the ssh pilot's defect, which
  the generic check now catches by itself. `CaseResult` gains `data_fingerprint`
  and `digest`.
- **2026-10-01** — icmp pilot, on the module's new `std.Io` path: exact RTTs, dead
  targets, and no misattributed reply across seeds of rough links and partitions.
- **2026-10-01** — http Server pilot (after its timeouts moved onto `std.Io`): the
  real server with the real client, and timeouts checked to the tick against
  stalling, dribbling and non-reading clients.
- **2026-10-01** — http client pilot: pooling, the stale-connection retry and
  both timeouts against a pilot-local server; no defect found.
- **2026-10-01** — Every file system call is now a preemption point, as a
  blocking disk call is. kv pilot: `Db` over the real `FsStorage` through
  crashes, I/O errors and bit rot; a store that skips `sync` is caught losing
  acknowledged writes.
- **2026-10-01** — ssh pilot: the real client and server over simulated TCP
  through crashes and seeded packet faults; a single-attempt client is caught
  losing the result. It needed `ssh` to draw entropy through `std.Io`.
- **2026-10-01** — Fix: a group none of whose tasks were alive any more (its
  owner discarded without unwinding) leaked its state at `deinit` and at a crash;
  group states are now tracked in a registry.
- **2026-10-01** — Simulated socket and file handles start at 2^30: code that
  bypasses `std.Io` with a raw syscall on one gets `EBADF` instead of
  operating on a real descriptor of the test process.
- **2026-10-01** — mqtt pilot: the real broker server and client under
  partitions, a subscriber crash and seeded packet faults; QoS 1
  at-least-once holds, a clean-session subscriber is caught losing messages.
- **2026-10-01** — First pilots (`src/pilots/`, piloted modules as
  `test_deps`): `sntp` (needed `query` to read time through `std.Io`) and
  `dns` (found `lookupIp` reporting an outage as "no addresses"; fixed there).
- **2026-10-01** — Mutation run over the file system (27 schemata, all
  killed after nine new tests — see SPEC.md).
- **2026-10-01** — M4, the disk: `std.Io.Dir`/`File` on a per-host file
  system with a crash-consistency model (unsynced data survives per sector;
  names are journaled and durable on a directory sync, or any sync with
  `FsOptions.durability = .journal`), one-shot I/O errors, bit rot and a disk
  capacity (`Fault.disk_error`, `Fault.bit_rot`, `HostOptions.disk_bytes`),
  flock-style locks, captured stdout/stderr, and `Host.putFile`/`readFile`/
  `console`. The search draws disk faults (`FaultConfig.disk`) and now uses
  its own `Trace`/`TraceEvent` (network faults from netsim inside), so
  `Failing.trace` and `replay` take simio's type.
- **2026-10-01** — Mutation run (46 schemata, 42 killed, 4 equivalent — see
  SPEC.md): nine new tests, and `Host.liveAllocations()` to observe what a
  crash releases.
- **2026-10-01** — M3, crashes and fault search: `Sim.crash`/`restart` with
  `Host.spawnBoot` and `Host.allocator()` (a crash stops tasks without
  unwinding, drops their sockets silently and releases their memory),
  `setLinkDirUp` (one-way failures), `partition`/`heal`, one-shot `Fault`s via
  `scheduleFault`, `setInvariant` (new `Outcome.violated`), and `Case` with
  `run`/`replay`/`findFailing`/`shrink`/`checkDeterminism` over netsim's fault
  schedules. Events due now fire before the next task step, and the
  fingerprint now covers virtual time (fingerprints from M2 differ).
- **2026-10-01** — M2, the network: hosts get IPv4/IPv6 addresses, `Sim.link`/
  `linkAll`/`setLinkUp` build a topology routed over shortest paths, and
  `std.Io.net` works on it — TCP-like streams (handshake with SYN retry,
  refused/reset/timeout, in-order delivery with loss as retransmission delay,
  partitions with backoff and a user timeout, flow-control window, FIN/RST on
  close, `shutdown`, seeded short reads), UDP-like datagrams (loss,
  duplication, reorder, one-bit corruption), ICMP echo answered by the target
  host, and `operate`/`Batch` so `Socket.receiveTimeout` works. `Sim.runFor`
  runs for a span of virtual time (new `Outcome.time_limit`).
- **2026-10-01** — New module: a deterministic `std.Io` for simulation
  testing, so code written against `std.Io` runs unchanged on simulated hosts
  as a pure function of a seed. This first cut (SPEC milestone M1) is the
  scheduler: tasks as fibers on one thread with seeded or FIFO scheduling and
  preemption at yield points, virtual time (`now`, `sleep`, every `Timeout`,
  per-host clock skew), `async`/`concurrent`/`await`/`cancel`, groups, cancel
  protection and `recancel`, futex (so `Io.Mutex`/`Io.Condition` work),
  seeded `random`/`randomSecure`, deadlock and step-limit outcomes, and a
  schedule fingerprint. Network, file system and fault search follow (M2–M5).
