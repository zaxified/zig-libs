# probe — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **ADDITIVE:** `Result.resolve_ns` / `ConnectOutcome.resolve_ns`: how long the name lookup of an attempt took, apart from the connect. `PosixConnector` sets it when a `.system` lookup ran; null for a literal and for `LiveConnector`, which cannot separate the two.
- **2026-12-25** — **Fix:** `PosixConnector` reports a TCP connect that ended connected to itself (simultaneous open on a local ephemeral port with no listener) as `.refused` with `ECONNREFUSED`; it was `.up`.
- **2026-11-21** — **Additive:** `LiveConnector.bounded` (default `false`, behaviour unchanged) passes the attempt's budget to the connect (`ConnectOptions.timeout`) so an `Io` that implements connect timeouts, such as a simulated one, ends a silent connect at the budget as `.timeout`; `std.Io.Threaded` still panics on a timeout, hence opt-in. `LiveConnector` now reads its round trip from the `Io`'s own monotonic clock instead of a raw syscall, so a simulated clock is honoured.
- **2026-11-11** — **Tests:** whole-module mutation run over `root.zig`, 208 schemata mutants: 188 killed, 10 equivalent, 10 not testable hermetically (a synchronous connect success/EINTR/refusal, a name resolution with measurable time, a kernel ETIMEDOUT, a resolver failure or 9 addresses). 17 tests added for the 32 mutants the old suite missed: the rtt of non-up outcomes, `max_targets` boundary, `probeMany` leak-freedom under every allocation failure and the inline fallback, the calling thread as a worker, `VerdictFold` up-after-timeout and timeout errno, saturating clock arithmetic and the budget-0 poll in the race, `startAttempt` flags/errno/descriptor leaks on early exits, `finishAttempt`, device and broadcast errnos, cancelation re-arming through `IoSleeper` and a canceled lookup, `LiveConnector` closing its stream.

- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the private monotonic OS read (duplicate-code pass) is replaced by `clock.monotonicNs()`; same unit, same 0 on a failed read. New dependency: `clock`.
- **2026-11-07** — **Tests:** delta audit of the answering address: a refuser after an earlier failure (decided in `start` and through poll) is the one reported, and a literal that fails to connect without a refusal carries no address; mutation delta run, 19 schemata mutants, 18 killed and 1 equivalent.
- **2026-11-05** — **Added:** `Result.addr` / `ConnectOutcome.addr`: the address that answered, the Happy Eyeballs winner for `.up` and the first refusing address for `.refused` (tcping's per-line address, blackbox's `probe_ip_addr_hash`). `PosixConnector` always sets it; `LiveConnector` only for an IP-literal target, since std's `HostName.connect` does not report the winner. A custom `Connector` leaves it null. Grade probe core gap.
- **2026-10-29** — **CONSUMER-VISIBLE:** `probeMany` refuses a batch whose `targets.len * count` (after the count clamp) exceeds the new `Options.max_attempts` (default 2^20) with the new `ManyError.TooManyAttempts`; the separate target and repetition caps allowed ~268 M connects and ~15 GiB of results allocated up front (sweep PR-2, owner decision). Its test fails with the check removed and with the boundary shifted (2 mutants, unfiltered suite).
- **2026-10-29** — **Fix (no-panic sweep):** `connectRaceWith`'s poll-timeout round-up saturates (a `maxInt` budget on a clock reading under 1 ms overflowed, PR-1); `monoNs` no longer casts an `undefined` timespec when `clock_gettime` fails (seccomp; blind review R-probe-2). `Options.count` documents the targets × repetitions product.
- **2026-10-23** — Fixed: `PosixConnector` tried the resolved addresses one after another with the whole remaining budget each, so a black-holed first address (broken IPv6 path) made a service up on the second read `.timeout` — the addresses now race RFC 8305 style (250 ms attempt delay, `PosixConnector.attempt_delay_ns`). Fixed: a cancelation is no longer one sample's outcome — the first `.canceled` (or a canceled interval sleep) ends the run for every worker; a canceled `.system` lookup is `.canceled`, not `.error`. **BREAKING:** `Sleeper.sleepFn` returns `error{Canceled}!void` (a custom sleeper must return the error; `IoSleeper` does). Behavioural: `PosixConnector`'s `rtt_ns` for `.up` is the winning connect alone (resolution and other attempts excluded; `LiveConnector` unchanged); `socket()` failures carry their errno. Grade 1 (lead vs blackbox_exporter, `tools/blackbox_probe`).

- **2026-10-18** — Example only (big-endian): `example/main.zig` built 127.0.0.1 as `@bitCast([4]u8{...})`, octet-reversed on big-endian under Zig 0.17; now one `std.mem.bytesToValue(u32, ...)` constant (memory = network order).
- **2026-10-18** — Ported to Zig 0.17.0. sockaddr.in `addr` <-> `[4]u8` conversions use `std.mem.bytesToValue`/`toBytes` (memory order); fixed a malformed model-test `reach` counter left by the 0.17 codemod. Also: comptime `strRepeat` helper quota raised.
- **2026-10-11** — **Added (additive; every new field defaults to the old behaviour):**
  `PosixConnector.source` / `.device` (bind the local address, `SO_BINDTODEVICE`),
  `PosixConnector.ip_protocol` (`IpProtocol`: `.any`/`.ip4`/`.ip6`/`.prefer_ip4`/`.prefer_ip6`
  over IP literals and resolved addresses), `Options.interval` (`Interval{ ms, sleeper }`)
  (`Sleeper`, `IoSleeper`) for a pause between repetitions of one target. Failures are `.error`
  Results (errno when the kernel refused). An interval without a way to sleep cannot be configured.
  **Tests:** `selectAddresses` per policy, `validDeviceName`, sleeper call count/arguments/position
  through the fake connector (single target and `probeMany`), loopback source `127.0.0.2` with the
  peer address checked, device `lo` / unknown / malformed, wrong-family and unassignable source.
  Non-Linux `PosixConnector` consciously deferred (SPEC Backlog).

- **2026-10-11** — tests: model-based differential — random connect-outcome scripts through `probeTarget`/`probeMany` against a naive model of samples and statistics; reach on every outcome class; two negative controls red, one of which (RTT kept on an app-check downgrade) no earlier test caught. No API or behaviour change.

- **2026-10-04** — Internal: `PosixConnector`'s per-address verdict logic extracted into
  `VerdictFold` (private) so its multi-address rules can be tested without a resolver; the
  verdict for every sequence of per-address outcomes is unchanged. **Tests:** one sequence per
  rule (refused outranks a later error, a timeout or a spent budget makes a non-refused answer
  `.timeout`, `.up` decides) — the three mutants left alive by the morning's run now die.

- **2026-10-04** — **Tests:** mutation run (27 schemata mutants, 21 killed, 1 equivalent, 5 left
  alive on resolver/kernel-dependent paths -- 3 of them pinned by the entry above, see SPEC). New tests: `canceledCount` counts only
  cancellations, one `.up` repetition is reachable, a spent budget is `.timeout` before any
  connect. No code change.

- **2026-09-09** — Docs: the `NOTICE` pointer in ``src/root.zig`` resolved to `modules/NOTICE`,
  a path that has never existed in this repository. Now ``../../../NOTICE``. No code or data
  changed. `zig build check-catalog` gained a check that resolves every relative NOTICE
  link under `modules/**`, so this cannot come back silently.
- **2026-09-02** — Drift re-audit (W2, window `becadd6..HEAD`). Eight findings, all fixed:

  - **HIGH, false negative in the default path:** `PosixConnector` connected to the **first**
    resolved address only, while `LiveConnector` (via `net.HostName.connect`) races **every** one.
    Same target, opposite verdicts: on a dual-stack host whose service listens only on the second
    address, `PosixConnector` reported `.refused` — documented as "a definitive, fast negative" —
    where `LiveConnector` reported `.up`; with the first address black-holed it burned the whole
    budget and reported `.timeout`. `.system` is the default and `PosixConnector` is the
    recommended connector, so this was a false "service down" on the health checker the module
    exists for. Every resolved address (up to 8) now gets a turn against the remaining budget.
    ⚠ No test ever called `connectImpl` with `resolve = .system` **and** a non-null `io`, which is
    why the suite could not see it.
  - **A cancellation is no longer counted as packet loss.** `Status.canceled` was added so a
    caller that cancelled its own `std.Io` task stopped seeing "dead hosts" — but only the
    *sample* was relabelled. The aggregate, which is what a consumer reads, still said
    `received = 0`, `reachable() = false`, `lossPct() = 100`. Cancelled repetitions are now
    excluded from `stats` entirely, and `TargetResult.canceledCount()` reports them.
  - **An `.up` with no round-trip is a broken connector, not a 0 ns connect.** `rtt_ns orelse 0`
    folded the two together into a fabricated latency floor. `Connector` is a public seam.
  - `lowestFreeFd`'s error guard was dead code: `dup` returns `usize`, so on failure the
    `@intCast` to `i32` panicked *before* the `fd < 0` check could be true — in the
    descriptor-leak oracle, i.e. exactly the test that runs when descriptors are scarce.
  - **Docs.** `Options.timeout_ms = 0` means **no budget** (block until the OS gives up, ~2 min),
    a convention that lived only in two private comments while the public knob said nothing.
    SPEC's "**exactly** one of `errno`/`err_name` is ever set" is false — six live `.error` exits
    carry neither, and the absolute invites `r.errno.?`, a panic in Debug and illegal behaviour in
    ReleaseFast. `probeMany`'s "at most `max_concurrent` in flight" is `max(1, …)`: 0 means one at
    a time, not none.

- **2026-08-22** — **BREAKING:** `Status` gained a fifth value, `canceled`. Before this,
  `LiveConnector.classifyErr`'s `else => .@"error"` arm silently folded `std.Io.net`'s
  `Io.Cancelable` (`error.Canceled`) into `.@"error"` — a caller that canceled its own
  `std.Io` task (`Future.cancel`) mid-connect saw the targets it never finished probing
  reported as dead hosts, not as canceled. `PosixConnector` cannot produce this value (its
  raw-syscall path sits outside `std.Io`'s cancellation registry) and its exhaustive switch
  in `connectImpl` marks that arm `unreachable`. **BREAKING** because any consumer switching
  exhaustively over `Status` now fails to compile until it adds a `.canceled` arm — the same
  shape as every other enum addition here. See SPEC.md "Cancelation is not a transport
  failure" for the two shapes considered and why the smaller one (a new `Status` value) was
  taken over redesigning the fan-out to stop early.
- **2026-08-18** — `ConnectOutcome`/`Result` gained two new optional fields, `errno: ?i32`
  and `err_name: ?[]const u8`, carrying the underlying OS errno (`PosixConnector`) or Zig
  error name (`LiveConnector`) behind a non-`.up` outcome — previously discarded once
  classified into `Status`. The `Status` classification itself is unchanged. **Not BREAKING**:
  both fields are additive with a `null` default, so every existing `ConnectOutcome`/`Result`
  struct literal and every existing field read compiles unchanged; only code that *counts*
  the fields of either struct (e.g. `@typeInfo`-based reflection) would notice. See SPEC.md
  "Underlying error alongside Status".
- **2026-07-19** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on `nmap -sT`,
  `fping` (technique only; behavioral, not code) (design reference, not a test anchor).
- **2026-07-07** — New module: TCP-connect reachability prober — up/refused/timeout +
  RTT, fan-out with bounded concurrency, latency aggregation.
