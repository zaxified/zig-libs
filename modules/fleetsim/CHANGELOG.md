# fleetsim — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Docs: the limits of `MultiOptions.read_buf` / `max_peers` and the cost of `advance`.

- **2026-12-22** — **BEHAVIOURAL, SECURITY (Fix):** A peer of a simulated device could stop `serveTcpOn` or
  `serveUdp` with one oversized frame. Affected: tags 2026-08-15 to 2026-12-19.
  No-panic sweep. Times, delays and fault counts saturate instead of overflowing, and at the end of time a
  periodic signal or tick is not rescheduled. A frame longer than `max_frame_len` from a peer no longer ends
  `serveTcpOn` or `serveUdp`, and `serveTcpMulti` no longer resubmits the frames before it; `submitStream`
  hands the responder only the unparseable remainder, not the frames already submitted. Errors now:
  `serveTcpMulti` with a binding for a node that does not exist (`UnknownNode`, before the listeners open),
  pool or buffer sizes that do not fit (`OutOfMemory`). `stats`, `tagOf`, `protocolOf`, `frameBytes` and
  `traceBytes` answer zero or empty for what does not exist. Drivers, `FloatBytes` and `serial_rtu.Framer`
  take extreme phases, limits, sample times and offsets. `declare` checks names by hash, not by pairs.
- **2026-12-22** — **BEHAVIOURAL (Fix):** a reply goes to the master that asked. `serveTcpMulti` wrote every node's reply to the peer that spoke last, so of two masters of one listener speaking in the same poll round one got both replies and the other waited for ever. Now each frame remembers its connection through the fleet's queue (new internal fields `Fleet.origin`, `origin_seq`, `slot_origin`, `out_origin`), so delayed, slow and duplicated replies are routed the same way; a reply to a master that has left is dropped instead of being sent to everybody, also between two `serveTcp` sessions. `serveUdp` had the same confusion with a delayed link and now answers each source address. Frames a `tick` produces are routed as before.
- **2026-11-21** — **CONSUMER-VISIBLE (additive):** `fleetsim.declare` (`Declared.parse`, `Description`, `NodeDesc`, `FaultDesc`, `Error`: a ZON description of Modbus devices, link faults and a fault schedule turned into a `Fleet`; `bindings(host)` for `serveTcpMulti`) and `fleetsim.shrink` (`Input`, `Submit`, `apply`, `shrinkInputs`: ddmin over a fleet's own faults and submitted frames). The example gains a CLI (`serve` / `check <fleet.zon>`, with `example/fleet.zon`); the build's `run-example-<m>` steps now pass `-- <args>` through. Tests in `declare.zig` and `shrink.zig`.
- **2026-11-21** — **CONSUMER-VISIBLE (additive):** new `fleetsim.serial_rtu` (`rtu.zig`): `Framer` cuts a serial byte stream into Modbus RTU frames by silence (t3.5 ends a frame, a gap over t1.5 inside one drops it; `Timing.forBaud`), over the caller's injected microsecond time, so a serial-gateway style test can feed `Fleet.submit` frames the way a real line delimits them. `MultiOptions.max_peers` is now tested to 100 simultaneous masters (test only). The adapters' struct sizes are measured and bounded by a test.
- **2026-11-18** — **Behaviour change:** `Fleet.sendOut` no longer sends a frame twice when a reply is a good frame followed by an unparseable tail; after the parsed frames it records `bad_framing` and ships only the unconsumed remainder (the whole reply when nothing parsed, as before).
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** `tcp.nowMs` (duplicate-code pass) now reads `clock.monotonicNs()` (ms, truncated). New dependency: `clock`.

- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** ported to Zig 0.17.0 (test-only `CueIo` counts socket reads through `vtable.operate` instead of the removed `netRead` slot).

- **2026-10-10** — tests: deterministic fuzz driver `FLEETSIM_FUZZ` (`fleetsim-dispatch`: the existing chunked dispatch harness, now generic over its source with a damaged-seed half; new `fleetsim-frames`: the valid first frame of each of the six adapters, 0-3 octets damaged in a share of them, aimed at the adapter by name -- the dispatch harness routes by the first octet `% 6`, so a valid S7, DNP3 or BACnet frame (first octets 0x03, 0x05, 0x81) can never reach its own adapter there). `dispatch_stats.outbound` now accumulates over every `advance` (it only ever read the frames of the final, empty one, so it was always 0). The OPC UA adapter is still not fuzzed (see the comment in `fuzzDispatchScript`). New `src/fuzz_test.zig`. No change in `src/` outside tests.
- **2026-09-15** — **BEHAVIOURAL, not breaking:** `serveUdp`, `serveTcp` and `serveTcpMulti`
  return `error.Canceled` (already in `Error`) instead of `error.BindFailed` when a cancel lands
  in the bind/listen that opens the socket. Before, a caller that canceled a session on its way up
  was told the port was unavailable. Found by full-gate attempt 5: the `serveUdp` cancel test failed
  `expected error.Canceled, found error.BindFailed`. Reproduced 3/3 by canceling before the bind.
  A new test holds bind/listen in a cancelation wait. It fails on each of the three sites reverted
  and passes after the fix. The socket tests also changed: none cancels after a sleep or binds a
  pid-derived port any more. Each one binds port 0, learns the port from the listen under test
  (`CueIo`) and cancels on an event.

- **2026-09-15** — A1 F-C. **No consumer-visible change** (tests and a golden only). The S7
  negotiated-PDU mark was an echo: the device ceiling equalled python-snap7's own 480 proposal, so
  `@min(asked, ceiling)` was the identity. The live S7 device and the offline replay now cap at
  **240**. The live test asserts both the device's negotiated length and the client's DB2.DBD32 mark
  against that constant, not against the device's own variable. The python-snap7 3.1.0 session was
  re-recorded in `scripts/vm/run.sh fleetsim` (Debian 6.12.96, `FLEETSIM_MASTERS=s7`, 79 s). It
  differs from the old golden in exactly two places: the setup response PDU (0x01E0 → 0x00F0) and
  the verdict write's mark. Measured with `s7comm`'s `@min` replaced by `asked`:
  - pre-fix tree: 94/102, green (the mutant survived);
  - new tree: 93 pass / 1 fail (the golden replay);
  - live: `expected 240, found 480`.
  With the ceiling kept internally but the wire echoing the ask, the client itself reported
  `pdu=480`, and the live test failed on that mark.

- **2026-09-15** — A1 fix campaign, F-G item 2 (`vopr.zig`). **Additive, no
  behavioural change** for any existing caller: `Vopr.Options` gained
  `tick_probe_period_ms` (default 0, off) and a new `TickProbe` device type
  — the harness's first device with a `.tick`, so it can finally exercise
  the standalone `pump(sim)` at the top of `onTimer` against a device whose
  fleet state advances on the clock rather than only on a request. New
  `Vopr.probeTicks()` reads the probe's own tick count. Measured RED (with
  the standalone `pump(sim)` neutralized) -> GREEN: severing the link to
  the harness's one real device (so the request/reply path contributes
  nothing) leaves the probe's tick count at 0 for the whole 200ms run under
  the mutant; the fix drains ~40 ticks off the master's independent
  poll-timer chain alone. `scripts/modtest fleetsim`: 94/102 (8 unrelated
  skips).
- **2026-09-10** — A1 fix campaign, oracle-audit follow-up (zero consumers,
  confirmed against `build.zig`'s `example_apps` table as well as
  `module-graph` — P1 applies without qualification). Four of the seven
  findings turned out to be **already fixed** by the `2026-09-01` security
  audit commit below, before this session started; verified against
  `114eb1fe9^` (RED) vs. today's tree (GREEN), `114eb1fe9` confirmed an
  ancestor of this branch. Two more get test-only fixes this session. One
  stays open, deliberately.

  - **F-A** (HIGH, OPC UA ACKF golden couldn't discriminate the handshake
    negotiation it claimed to anchor) — already fixed in `114eb1fe9`: the
    HELLO's four limits are asymmetric and straddle the server's ceilings,
    re-anchored against a fresh Wireshark 4.6.4 reading. Confirmed still
    fixed: both survivor mutations from the audit (drop the receive/send
    cross-swap; echo `max_message_size` verbatim) go RED on this test alone.
  - **F-B** (MED, S7comm Connect-Confirm golden couldn't discriminate the
    COTP reference placement) — already fixed in `114eb1fe9`: the CR's
    source reference is `0x0004` instead of `0x0001`, so destref/srcref
    placement is no longer symmetric; re-anchored against Wireshark.
  - **F-D** (MED, two concurrent `test-fleetsim` runs make one fail with a
    wrong verdict) — already fixed in `114eb1fe9`: the three hardcoded TCP
    ports (`15571`/`15572`/`15573`) now derive from the pid, strided by
    four. `114eb1fe9^` still has the literal ports.
  - **F-F** (LOW, EtherNet/IP Wireshark vector used an all-zero sender
    context) — already fixed in `114eb1fe9`: the RegisterSession request
    now carries `"zigfleet"` as the sender context instead of eight zero
    bytes, so an adapter that drops the echo is now visible to this vector
    too (previously mitigated only by the `master_goldens` pycomm3 corpus).
  - **F-C** (MED, the S7 negotiated-PDU mark (`db2[8]`) is a verbatim echo
    of the number the master itself proposed, because the live fixture's
    device ceiling equals the master's proposal) — **left OPEN.** The
    comment was already corrected in `114eb1fe9` to say plainly that the
    mark is an echo; the substantive fix (re-record the VM-lane session
    with the device ceiling set BELOW the master's proposal) needs the
    disposable-VM master lane, which this session does not have access to.
    ⏸ ODLOŽENO NA KONEC KAMPANĚ — vyžaduje VM lane / plnou bránu.
  - **F-E** (MED, `SlotLeak` is a correct fleet-internal conservation
    invariant with no positive control — no `Bug` arm on `BrokenDevice` can
    reach the in-flight pool) — **fixed.** Added `Fleet.leak_slot_once`, a
    test-only one-shot hook that silently drops the next slot instead of
    returning it (default `false`, additive field), and `Vopr.Options
    .leak_slot` to arm it on rebuild. New test
    `"vopr: SlotLeak fires when a slot is silently never returned"`.
    Measured: on `114eb1fe9` (pre-fix), neutering the `SlotLeak` predicate
    (`if (false and ...)`) leaves the whole suite green (89/89, 0 fail) —
    reproducing the audit's own "SURVIVED" finding exactly. On this fix,
    the same neutering now fails the new test alone (89 pass, 1 fail);
    reverted, clean tree is 90/90.
  - **F-G** (LOW, four guards in `vopr.zig` are correct but untested) —
    **partially fixed.** Items 3 and 4 get direct tests against `onReply`
    (no fleet or adversary needed — the oracle reads only bytes): a reply
    with `txid == 0` (item 4, the half of `UnknownTransaction` no existing
    `Bug` arm reaches) and a reply whose PDU byte count disagrees with the
    read size while staying frame-length-consistent (item 3 — until now
    `length_counts_retransmit` always tripped the FRAME-length check one
    guard up before this one was ever reached). Measured on the pre-fix
    tree: neutering both guards together leaves the suite green (89/89).
    On the fix: each neutered individually fails exactly its own new test
    (91 pass/1 fail each); the byte-count mutation additionally turned up a
    **real out-of-bounds panic** — without the guard, `onReply`'s value
    loop reads `read_count * 2` bytes starting at a fixed offset regardless
    of what the frame actually carries, so a short reply drives it past the
    buffer end (a genuine bounds-safety property, not merely a grading
    gap). Items 1 (the poll-timer generation guard) and 2 (the `pump` call
    at the top of `onTimer`) are left open — both need a working `netsim.Sim`
    (crash+restart timer races, tick-during-silence), out of proportion to
    a LOW-severity, direct-unit-test session. Item 5 needs no action; its
    own comment already states the guard is unreachable-by-design and that
    was re-verified.

  `scripts/modtest fleetsim`: 92/92 (8 skipped; Debug and ReleaseFast).

- **2026-09-07** — **Test-only: the six-adapter dispatch fuzz target built no
  fleet, added no node and submitted no frame — it returned before allocating
  anything, on every run it has ever made.** `fuzzSmith` drew
  `smith.bytes(&buf)` and then `smith.valueRangeAtMost(u16, 0, buf.len)`;
  `bytes` consumes `@min(buf.len, in.len)` octets, so the ranged draw found
  fewer than the eight it reads as a little-endian `u64` and returned the range
  MINIMUM. `len` was 0 for every input the ordinary test lane can carry, and
  `fuzzDispatch`'s first line is `if (input.len == 0) return;`. Measured
  2026-09-07: **1 input, 0 octets, 0 chunks, 0 submissions.** ⭐ The invariant
  the harness asserts — every in-flight slot back in the pool once the queue
  has drained — holds *trivially* when nothing was ever submitted, which is
  exactly how the target reported success while doing nothing. The seven inputs
  that already existed as a separate deterministic test the fuzz lane could not
  see are now the target's corpus too (grown to 11: a chunk head cycling
  through all six adapters, a length octet claiming more than remains, and a
  Modbus request behind a length octet so it arrives as one frame). Measured
  after: **11 of 11 seeds non-empty over 208 octets, 89 chunks cut and 89
  submitted.** `master_goldens.zig` is untouched — its bytes are a
  provenanced pymodbus recording and not a fuzz corpus.

- **2026-09-01** — Security audit.
  **One silent TCP connection wedged the whole `serveTcpMulti` loop.** `fds` is built from the
  peers active BEFORE the accept pass; the read loop walked the peers active AFTER it with a
  running cursor into `fds`. A peer accepted during that pass is active but has no entry, so
  from it onward every peer read someone else's `revents` — or, for the last one, an entry never
  written that round, which on the first round is the allocator's `0xaaaa` fill, whose bit 3 is
  `POLL.ERR`. The gate then opened and the loop entered a BLOCKING read on a peer that had sent
  nothing. Measured: `run_ms = 700`, actual **3120 ms** — released by the peer's disconnect, not
  by its own deadline, so a peer that connects, stays silent and never hangs up starves every
  other master on the single thread they share. Each peer now carries its own poll-set index;
  a peer with none has not been polled and is not treated as ready. `git blame` puts the cursor
  at `a2c2e79c` (2026-07-23), before both prior audits.
  **A canceled `serveTcpMulti` leaked one descriptor per connected master.** Peers were closed
  only on the normal exit path, and the cancellation campaign added early returns that skip it.
  Allocations were always fine — every `gpa.free` is a `defer` — so no allocator could see it.
  **A canceled `accept` was reported as `NoPeer`, and `serveTcp` turns that into success.**
  `AcceptError` ends in `Io.Cancelable`; `catch return error.NoPeer` threw it away, and with a
  session already connected the caller got a normal `Report` for a cancel it requested.
  `Threaded.checkCancel` reports `.canceling` once, so no later round recovered it either. Both
  accept sites now surface it. ⚠ `f5b05324`'s claim that "a full sweep found no further arm of
  this shape" was wrong: these two are the arms.
  **A `run_ms` above 2^31 ms panicked.** `poll(2)`'s timeout is signed and negative means
  forever, so the bare `@intCast` from these `u32` options crashed in Debug/ReleaseSafe and
  became an infinite wait in ReleaseFast — from an ordinary "run for a month" value. Saturates
  now.
  **Two concurrent `test-fleetsim` runs produced a false RED.** Three hardcoded ports meant the
  winner of the bind accepted the loser's clients too: `expected 2, found 1` / `found 3` /
  `found 4`, on an assertion that looks entirely real. It fired accidentally on three separate
  occasions during this audit, and `scripts/test.sh` runs modules in parallel. Ports are now
  derived from the pid, strided by four — a stride of one still failed, because processes
  spawned together get consecutive pids.
  **Anchors that recorded a property without discriminating it** (the F7 shape, three more
  occurrences, each re-anchored against a fresh Wireshark 4.6.4 reading rather than
  re-commented): the OPC UA ACKF vector proposed limits equal to the server's own, so
  `rbs == sbs` and `mms` was the client's own number echoed — dropping the receive/send
  cross-swap, and separately never applying the server's own ceiling, both left the suite green,
  and those four fields are `opcua`'s documented denial-of-service bounds. The S7comm Connect
  Confirm carried `destref == srcref`, so swapping the two assignments emitted a byte-identical
  frame. The EtherNet/IP RegisterSession used an all-zero sender context, so the echo was
  indistinguishable from dropping it. All three now go red under exactly those mutations.
  **A broken server was reported as an unavailable port.** The two round-trip tests skipped on
  `BindFailed, error.NoPeer` — but `NoPeer` is a SERVER verdict when the client threads did
  connect. Inverting `readable`'s readiness predicate, i.e. breaking the central readiness
  decision, made the test print "cannot bind" and count green. `NoPeer` is now a failure.
  **`FLEETSIM_EXPECT_TCP=1`**, the sibling of `FLEETSIM_EXPECT_LIVE` for this module's loopback
  tests: every test in `tcp.zig` gives up with `SkipZigTest` if a socket call fails, and a skip
  reports PASS, so the whole real-socket surface — the four cancellation guards included — could
  vanish into a green run. Set it where loopback is expected to work.
  **The example discarded its own leak verdict** (`defer _ = gpa_state.deinit()`), and it is the
  only leak check outside the test suite: a deliberate leak printed the DebugAllocator's warning
  and still exited 0.
  Recorded rather than fixed: the S7 negotiated-PDU mark is an echo of a number the master
  proposed (needs the live fixture re-recorded), and `master_goldens.zig`'s header overstated how
  many marks are recomputed from the fixture — both now say so where they appear.

- **2026-08-22** — `tcp.Error` gained a `Canceled` variant, and both raw-`poll(2)` waits in
  `tcp.zig` — `readable` (behind `serveTcp`'s accept budget and `serveTcpOn`'s idle-read
  wait) and `serveTcpMulti`'s many-descriptor readiness loop — now recover a `std.Io`
  cancellation instead of letting it disappear into an ordinary idle round. `std.posix.poll`
  retries on `EINTR` and a thread parked in it is never signalled by `Threaded` at all, so a
  canceled wait used to run to its full timeout and come back exactly like "nothing ready
  yet", leaving a caller that canceled a session (e.g. on shutdown) polling a peer or
  listener it had already abandoned. Both call shapes now call the new local
  `checkCanceled` once the wait ends, on the timed-out path and the poll-failed path alike,
  and surface `error.Canceled`. Two tests cover it (the single-peer idle-read wait, and the
  multi-peer readiness wait); both were confirmed to fail — the mutated build returned a
  normal success `Report`/`error.NoPeer` instead of `error.Canceled` — with the recovery
  reverted.

  A follow-up pass found `serveUdp` had the *inverse* problem: unlike the stream
  transports, `std.Io.net.Socket.ReceiveTimeoutError`/`SendError` already carry
  `Io.Cancelable` intact, so nothing needed recovering — but `serveUdp`'s `catch |e|
  switch (e) { error.Timeout => ..., else => break }` and `flushUdp`'s `socket.send(...)
  catch return any` both threw the variant away anyway, folding a canceled receive or send
  into an ordinary end-of-session `Report`. Both now have an explicit
  `error.Canceled => return error.Canceled` arm; `error.Timeout` ("nothing this round") is
  unchanged. A new test proves the receive-side fix (mutated: `expected error.Canceled,
  found` a normal `Report` after ~100 ms — a genuine `std.Io` call, so the cancel lands
  immediately rather than costing a full timeout; restored: green). The send-side fix has
  no dedicated test: reliably parking a thread inside a blocking UDP `send` long enough for
  a cancel to land needs a full kernel send buffer, which isn't a reproducible setup here —
  it was made by inspection and symmetry with the receive side instead. A full sweep of
  `tcp.zig` found no further arm of this shape (a directly-carried `Io.Cancelable` being
  discarded); the TCP data-transfer calls (`readVec`/`writeAll` in `serveTcpOn`,
  `serveTcpMulti`, `flush`, `flushMulti`, `writeTo`) have a *related but different* gap —
  `std.Io.Reader`/`Writer.Error` cannot carry `Canceled` at all, so recovering it there
  needs the out-of-band `reader.err`/`writer.err` inspection pattern used elsewhere in this
  collection (`enip`, `ssh`), not the direct-propagation fix applied here — and was left
  alone as a separate, unassigned piece of work.

  That leftover piece is now done too. Two new private helpers, shared by both server
  shapes — `readData` (`serveTcpOn`'s and `serveTcpMulti`'s `readVec`) and `writeAllChecked`
  (`flush`'s and `writeTo`'s `writeAll`) — consult `reader.err`/`writer.err` before falling
  back to the prior behavior, reusing the `Canceled` variant `tcp.Error` already carries
  rather than adding a second one. `readVec`/`writeAll` sit behind `readable`'s poll gate, so
  it is tempting to assume the poll-side fix already covers them, but it does not: `readVec`
  reaches `std.Io`'s own network read (a genuine, cancelable call, unlike the raw poll)
  whenever more is asked for than is already buffered, which is always true here — the
  request always spans the whole remaining read buffer. A new test drives the shared
  `readData` directly against a silent peer, the same probe shape as the poll-based tests
  above but parked in the read itself rather than the readiness wait in front of it (mutated:
  `expected error.Canceled, found 0`; restored: green, 84/92, 8 skipped — the skips are the
  pre-existing env-gated live-device tests, unrelated to this change). The write side
  (`writeAllChecked`, used by `flush` and `writeTo`/`flushMulti`) has no dedicated test, for
  the same reason `flushUdp`'s send-side fix above has none: reliably parking a thread inside
  a blocking TCP write long enough for a cancel to land needs a full kernel send buffer, not
  reproducible here — it was made by inspection and symmetry with the read side instead.
- **2026-08-11** — Security audit: seven findings fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on ModbusPal / Kepware simulator
  (design ref); composes `netsim` + 7 protocol responders (design reference, not a test
  anchor).
- **2026-07-23** — New module: In-process simulated device fleet — hosts many protocol
  responders (Modbus, DNP3, IEC 104, S7comm, BACnet, EtherNet/IP, OPC UA) as addressable
  nodes on one deterministic, time-injected scheduler.
