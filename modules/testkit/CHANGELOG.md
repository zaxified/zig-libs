# testkit — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **CONSUMER-VISIBLE (additive):** `testkit.crashTraces()`: the test binary prints a stack trace when it dies of SIGSEGV, SIGBUS, SIGILL or SIGFPE, in every build mode. Zig installs that handler only where runtime safety is on, so a crash of a ReleaseFast test binary left nothing but the signal (seen once in the optimized lane of the full CI, 2026-12-31, and not found since). Called once where a test with threads or sockets begins, or in its rig's `init`; more calls are harmless. A process with the handler ends with SIGABRT after the trace, not with the first signal. Not covered: a thread that ran out of stack (the handler has no other stack there).
- **2026-12-29** — **CONSUMER-VISIBLE (additive: `stackprobe.Depth.data`, the `data=` field of the depth line):** after a review of the depth report, the same day. The rewrite refuses more forms it cannot switch off: a clearing buffer under another name or with a comment after it, two buffers in one routine, a `@memset` clearing beside the known routine in a `burn.zig`; a comment after a routine's closing brace no longer hides the routine that follows. The tool refuses a copy that would lie in the sources or around them. Of two clearings that would both have begun above the region top, the outermost is now the one that begins higher (it was the larger). A report that does not fit its buffer ends in `CUT SHORT`. New field `data=<n>` on the depth line (`Depth.data`): the depth over octets that are not 0xaa either, said where it differs, so that in ReleaseSafe a buffer left `undefined` can be told from what the call wrote. The README says what a mark hides and what a probe without a count of clearings cannot say. All 318 copies are made as before (99 `burn.zig`, 120 routines off).
- **2026-12-29** — **CONSUMER-VISIBLE (additive):** the depth report of a build with the stack clearings off. `zig build stackprobe-<m> -Doptimize=ReleaseSmall -Dburn=off` builds the module and what it depends on from copies of their `src/` in which every clearing routine returns at once behind a 16-octet mark (`tools/burnoff.zig`; the rewrite and its refusals are `src/burnoff.zig`: a `burn.zig` without a routine of the known form, or with a clearing beside it, fails the build). In that build `stackprobe.run`, `runWorker` and `residueOf` judge nothing and print one line per probed call, `STACKDEPTH <module> <probe> <depth> <size> <margin> top=<n> marks=<n> … <mode>`: the lowest dirtied octet with the marks left out, the size of the outermost clearing and how far it would have reached over that depth; a call with several clearings, or one whose mark a later frame wrote over, gets a `STACKMARK` line for each mark, and a long run of zeros (a clearing that was left on) is said. New in `stackprobe`: `clearing_off` (false in every ordinary build), `Mark`, `Depth`, `snapshotDepth`, `formatDepth`, and `residueOfCall(label, snapshot, paint, min_burn)`, which is `residueOf` with the name of the call for that line. With `-Dburn=off` the engine's probes also run in ReleaseSafe, for the depth alone, and the copy opens the one line by which a hand-written probe skips ReleaseSafe (`burnoff.openSafe`; a test file is otherwise copied as it is). With the clearings on nothing changes: the probes are the tests they were, and `zig build stackprobe-<m>` runs them alone. It replaces one mutant build per clearing size by one program per module.

- **2026-12-27** — **NO CONSUMER-VISIBLE CHANGE:** new tests of `cancel`, the `stackprobe` needle report and `longForm` from a delta mutation run; no production line changed.
- **2026-12-25** — **CONSUMER-VISIBLE (additive):** `testkit.longForm("NAME")`: whether a test that thins its grid in Debug runs the whole of it (every optimized build, or the variable set).
- **2026-12-25** — **CONSUMER-VISIBLE (additive):** `testkit.cancel`: `inCanceledTask` (a call made with a cancel request pending), `keptPending` (the same, and the request must still be pending afterwards) and `At("dirRead")` (an `Io` on which the request arrives at call number n of that `std.Io.VTable` function).
- **2026-12-25** — **CONSUMER-VISIBLE (additive):** a red `stackprobe` run says which octets of which secret it found and how deep (`STACKPROBE <label>: <n> B deep: octets a..b of secret k (n B)`, the first 8 of them), so that a run nobody can repeat still names its needle; `Expect.quiet` keeps it silent. New `Expect.blind_ok`: do not say that a secret gave no needle window (secrets that are zeros until they exist).
- **2026-12-05** — **CONSUMER-VISIBLE (additive):** `stackprobe.Config.w` (needle window, bytes) now accepts 6..16 (was: only 16 compiled, `readInt(u128, ..)` on a `[w]u8` slice); a window is stored as `@Int(.unsigned, 8 * w)`, `u128` for the default 16, so `w = 16` behaves and prints exactly as before. `min_distinct` is capped at `w`. Documented in `Config.w`: false-hit rate of an 8-byte window (about 2^-43 per run over 256 KiB), `.min_distinct = 6` for 8-byte blocks. Tests: a planted 8-byte needle is found, a 7-byte fragment is not, the distinct-bytes threshold. First user: des (`TripleDes` EDE middle block).
- **2026-12-04** — **CONSUMER-VISIBLE (additive):** `testkit.WipeSpy` and `testkit.wipespy.optimizedOnly`: a pass-through allocator that classifies each freed block as zero or dirty by `watch_len` or `needle`, with `fail_at` (0-based failing `alloc`) and `can_resize`. Duplicate-code phase C finding #23: replaces the six wipe-spy allocators in the test files of tlsclient, tlsserver, acme, sasl, pg and http (`http.zeroize.ScrubAlloc` is now an alias; hpack's `.marker`/`.fail_alloc_at` became `.needle`/`.fail_at` (0-based)). Tests: watch by length, by needle, `fail_at`, resize refusal.
- **2026-12-04** — **CONSUMER-VISIBLE (additive):** `testkit.der` (`tlv(a, tag, parts)`, `tlvInto(out, tag, parts)`, `Buf(cap)`, `writeHeader`, `headerLen`): DER TLV fixtures with minimal lengths. Duplicate-code phase C finding #3: replaces the ten hand-written builders in the test files of acme, tlsclient, keycodec, ocsp, x509, opcua, tlsserver and ocspcache. Tests: every length boundary, nesting, allocation failure, `Buf` stacking. Fixtures that built a NON-minimal length (tlsclient, ocsp, ocspcache: `0x82` below 256) now get the minimal form.
- **2026-12-04** — Added: `fuzz.OnceFailing` (`fault.zig`), an allocator that fails exactly ONE `alloc` call (`fail_at`; atomic count, `count()`, `failed()`, optional `decline_resize`) and serves the rest, unlike `std.testing.FailingAllocator`, which keeps failing from its index on. Replaces the hand-written copies in the decimal, diskfree, diskusage and lzma sweeps (duplicate-code #24). Tests: failure/count/later-served, `decline_resize`.
- **2026-11-28** — Delta mutation audit of `stackprobe.zig` since the 2026-11-15 run (`residueOf`, `analyse`, `runWorker` and its worker helpers): 39 mutants, 30 killed (one hang), 1 equivalent, 8 unobservable; card cumulative 426/453, 27 eq. Tests it asked for: `residueOf` at exactly `min_burn`, the longest run over a shorter one and the deeper run on a tie (now documented); `runWorker` failing on residue under a short burn, on a needle after the burn with `.residue = false`, passing a public task with `.burn = false`, a burn starting at the task's frame, repainting the region for every repeat (a repeat that ran nothing on the worker read the previous one's frames), and `error.TooManyNeedles`. Unobservable: the `settle` waits and the `WorkerUnavailable` return (they need a schedule or a failing `concurrent` in `std.Io.Threaded`), the worker-thread identity checks (they need a second worker, which `.limited(1)` excludes). Equivalent: judging the worker burn by `burn_top` (the worker loop re-dirties the region top, 439 B on x86_64, before the snapshot, so `burn_top > 0` whenever a burn is seen). **Behaviour change (output only):** the `TooManyNeedles` message of `run`/`runWorker` honours `Expect.quiet`.
- **2026-11-28** — Added: `stackprobe.Probe.runWorker(label, threaded, f, args, secrets, expect)`, the probe of a WORKER thread's stack: the frames an entry point's `concurrent` task leaves (`run` sees only the calling thread). Takes an `std.Io.Threaded` with `.concurrent_limit = .limited(1)` (one worker thread, painted and snapshotted from tasks of the probe's own); the controls run on the worker; the idle gap between two tasks (the worker loop's `condWait` frames) is measured first, and a call that reaches no deeper fails with `error.WorkerDidNotRun` instead of passing on nothing. First user: lms `BuildJob.work` (two burn mutants unobservable until now). **CONSUMER-VISIBLE (additive).**
- **2026-11-23** — Added: `stackprobe.residueOf(snapshot, paint, min_burn)`, the residue rule alone over a snapshot another probe took (no re-run of the call, so stateful calls are covered); `Probe`'s analysis now uses it. 26 hand-written module probes apply it to their own snapshots.
- **2026-11-15** — **Fix (consumer-visible, edge):** `testkit.snapshot` update mode read source files with `.limited(max_source)`, and `readFileAlloc` fails when the limit is reached, so a source file of exactly `max_source` (4 MiB) bytes was refused with `SnapshotTooLarge` although the documented cap and the write check allow it; it now reads up to `max_source` bytes. Delta mutation audit of `snapshot.zig` (315 mutants: 302 killed, 10 equivalent, 3 unobservable) and the tests it needed: edges of `lineFrom`/`offsetOf`/`shifted`, exact `max_source` files, a directory as source path, descriptor-leak count, symlinked modules, and the real-environment path (`check`, `updateSource`, `rootDepth`, `envGet`) driven by a replaced `std.testing.environ`, a changed working directory and a redirected fd 2.
- **2026-11-15** — **CONSUMER-VISIBLE (additive):** `testkit.expectSnapshot(@src(), "literal", actual)` and `expectSnapshotHex(@src(), "hex", bytes)`: inline snapshots with an update workflow. A mismatch fails with a first-differing-line (text) or golden offset-and-window (hex) diff and the update command; `TESTKIT_SNAPSHOT=update` rewrites the literal at `@src()` in the source file (atomic temp + rename, permissions, indentation and LF/CRLF kept, `"..."` or `\\` multiline form, several snapshots per file and per line, repeat and conflict detection). The file is found by searching the repository for the one candidate whose text at line:column is `@src()` followed by a literal equal to the `expected` argument (`@src().file` is relative to the module root, which a test binary does not know); never outside the repository, errors instead of panics, caps of 4 MiB source and 1 MiB value. Closes the Backlog item "golden-update mode" (the survey's insta/ohsnap gap); there is no review (`.snap.new`) mode. `testkit.snapshot` also exports `rewrite`, `resolve`, `matches`, `writeReport` and `Registry` (the example drives them).
- **2026-11-14** — **Public API change (removal; no in-repo or known consumer affected):** `testkit.bench` is the new module `benchkit` (bench-only, handed to every `tools/bench.zig` by `build.zig`). No test imported it, and as part of testkit -- a `test_dep` of 221 modules -- each of its edits re-keyed every module's tests in every CI lane. Its tests moved with it.
- **2026-11-13** — **CONSUMER-VISIBLE (additive):** `testkit.arbitrary(T, S, src, arena, opts)` and `ArbOptions`: typed values (bool, edge-biased ints and floats, enums, optionals, arrays, vectors, slices, structs, tagged unions, UTF-8/ASCII/raw byte strings, a type's own `arbitrary` decl as override, bounded recursion) from any choice source (`fuzz.Rng`, `std.testing.Smith`, `fuzz.ScriptSource`); a failing property over a struct shrinks through the existing tape shrinker (test `a failing property over a struct shrinks to a small value`). Closes the "no strategy library" gap from the 2026-11-05 grade probe; regex strings and stateful testing stay in Backlog.
- **2026-11-08** — **NEW:** `hex.literal` (comptime hex with inferred length, compile error on odd length or a non-hex digit); `hex.bytes` raises its eval-branch quota with `n` so large vectors decode (duplicate-code pass).
- **2026-10-31** — **CONSUMER-VISIBLE (additive):** `fuzz.driver.runAll(.{ .{ harness, Options }, … })` runs several harnesses from one test and skips it only when none ran. Chaining `try run(a, …); try run(b, …);` ended the test at the first harness `<PREFIX>_ONLY` left out, so `_ONLY=b` "passed" having run nothing (traceroute, 2026-10-31). 25 such tests in 22 modules (acmedns blobmsg conntrack csvstream decimal dns encoding json5 kvtree l2disco ×4 mcp mqtt openapi pathmtu sessions tar tz uci validate websocket ×2 zipstream) and traceroute's hand-written loop moved to `runAll`; `check-skip-as-pass` now refuses two `try …driver.run(` in one test. Backlog entry closed.


- **2026-10-29** — **Behaviour change (fixes):** `<PREFIX>_INPUT` is capped at 64 MiB and `<PREFIX>_CHOICES` at `tape_cap * 21` bytes (`error.FileTooBig`), a tape over `tape_cap` entries is `error.TapeTooLong`, reads retry EINTR; `<PREFIX>_MS=0` / `<PREFIX>_SHRINK_MS=0` mean the default; ms values saturate instead of overflowing; a child's `poll` error kills and reaps it (`.hang`) and EINTR polls the time left. `Rng.index(0)`, inverted `Rng`/`ScriptSource`/`Cursor` ranges, `seedInto` and `guard.head`/`tail` past `cap` are checked panics (were `assert`, UB in ReleaseFast); `Cursor.ranged(0, maxInt(u32))` no longer divides by zero; `FaultPlan.chunk` is total. Bench: every foreign/build run is capped at 16 MiB output (`capture_limit`) and timed out (`build_timeout` 600 s, `run_timeout` 60 s → `error.Timeout`), non-finite or non-positive foreign `ns` is `BadForeignOutput`, `rounds = 0` means 1. No-panic sweep + blind review (§ GK).
- **2026-10-27** — **Fix (shrink, found by the mutation run):** a fault in a shrink candidate ends with its own signal. Zig's default segfault handler prints a trace and aborts, so every fault (SIGSEGV, SIGILL, SIGBUS, SIGFPE) ended as SIGABRT, like a panic, and a `@trap` candidate was taken as the panic being shrunk. The recording and every candidate now run with those four signals at their default action; only the traced final replay keeps Zig's handler, for its trace. **CONSUMER-VISIBLE:** `Result.outcome` of a seed that faults is `.signaled` with the fault's signal, not 6. And in ReleaseFast a leak is an outcome at all: the shrinker's `DebugAllocator` (and the driver's, which the `_CHOICES` replay hands to the harness) now sets `.safety = true` — Zig 0.17's `deinit` looks for leaks only with safety on, so a leaking seed shrank as `error.SeedPasses`. Tests asked for by the run (22/25, 3 eq): a different signal, a leak, a hang (a passing candidate is not one), a slice cut whole over several lengths, a block deleted at an unaligned offset, the tape's last entry before overflow; `twoErrors`' names are now the same length (a length-only comparison had passed it).

- **2026-10-27** — **Scope → ahead (measurement):** shrinking keeps the failure it was given, measured against the field over one constructed property with a deep bug next to a shallow one (20 seeds each): the shrinker ends on the deep bug 20/20; proptest 1.11.0 reports the shallow one 20/20 (1.12.0's `shrink` read: the same), libFuzzer `-minimize_crash=1` 20/20 with its default flags for signal crashes (only ASan with `dedup_token_length=10` keeps it, stopping at the first slip). New test `lead: a Deep input shrinks to a Deep input …`, probe `tools/slip.sh` (`tools/proptest_rust/src/bin/slip.rs`, `tools/libfuzzer_c/slip.c`).

- **2026-10-27** — **Performance (measurement):** `bench-testkit` compares the fuzz driver with the field, per input over the same hex property: proptest 1.11.0 as the reference (`tools/proptest_rust`, pinned `Cargo.lock`), libFuzzer as the fastest candidate (`tools/libfuzzer_c`, in-process, the property kept out of its instrumentation). Under `-Djcc-safe`: ref 0.24–0.48×, fastest 1.03× (`alloc+seedfile`); the bare-seed-loop table stays, for information. No module change.

- **2026-10-27** — **Fix (tests that could pass when they should fail):** independent review + mutation run (21/22, 1 eq). `<PREFIX>_INPUT` replays the whole saved input (one `read` into 64 KiB cut a longer one short and printed `REPLAY ok`); `shrink` replays the recorded tape once first and returns `error.NotReproducible` when it does not end the same way (before, it shrank against an outcome replay could not produce and printed a non-reproducer); `ScriptSource.valueRangeAtMost` computes in the unsigned image of `T` (the i128 → u64 casts were the Zig 0.17 #37131 class, poison in optimized builds for spans ≥ 2^63); a seed range ending at the top of u64 runs every seed (`first + runs` overflowed into zero seeds in ReleaseFast); the watchdog reports a hang with a raw write (a harness hung inside a print held the stderr lock); `bench.timeIt` keeps each timed call observable; the seed length prefix is little-endian on any host, as documented. `stackprobe.Report.unprobed_secrets` counts secrets too short or too uniform for a needle window and the probe warns about them (not an error yet — Backlog). Tests asked for by the mutation run: a candidate failing with a different error is not taken; `seedInto` byte-equal to `seed`. **CONSUMER-VISIBLE (additive):** `error.NotReproducible` from `shrink`, `Report.unprobed_secrets`.

- **2026-10-25** — **CONSUMER-VISIBLE (additive):** `testkit.child` is public: run a function in a forked child and get how it ended (exit code, signal, hang at the limit) -- how a test asserts a panic. First user: workerpool's "wait() from a job panics" test.

- **2026-10-25** — **Added:** `bench.GoBuild.out` (default `"go_bench"`, the old fixed name): the binary's name in the work directory, so a bench can build a second Go program beside its reference (first user: `bench-aaa-gate`'s fast contenders).


- **2026-10-21** — **Added:** `stackprobe.Expect.residue` (default `true`): `false` checks only
  the needles, for a call whose frames below its burns may hold public data by design (a TLS
  server's unburned client-certificate verification). Self-tested both ways: public residue
  passes, a secret parked after the burn still fails.

- **2026-10-21** — **Fix:** `bench.drive` closes its user-mode cycle counter (`Cycles.close`, new). A bench that calls `drive` once per workload left one counter open per call on the same thread; past the PMU's counters they were multiplexed and each read only part of the cycles, so later workloads' ratios came out too low (tlsserver's bench: workloads 4–6 at 0.35–0.54× by cycles while wall time said 0.46–0.90×). Benches calling `drive` once were not affected.

- **2026-10-20** — **Added:** `bench.Work.fast_only` — a row whose `ref` side is the fastest candidate because the card's reference has no such workload (aescbc's CTS rows); it counts for `Summary.worst_fast`, never for the reference ratio. Since the 2026-10-17 move to `testkit.bench` such rows had gone into the reference ratio (aescbc read ref 1.21× Go from OpenSSL-only rows).

- **2026-10-20** — **Changed (performance):** `fuzz.driver` renews its `SafeAllocator` per batch of seeds (1024, or 64 MiB allocated) instead of per seed; a counting `SeedLedger` still fails a leak on the seed that made it (`error.MemoryLeakDetected`, `FAIL … seed=N: memory leak`). Per-seed init + deinit was ~1 µs (`threads: [128]Thread`), 4.2× a 0.3 µs harness; now 1.03–1.07× a bare loop (`bench-testkit`, whose bare side now also allocates through a `SafeAllocator`). Tests: a leak past a batch boundary, realloc growth/shrink across batches.

- **2026-10-19** — **Fix (test only):** pin the per-seed leak check of `runSeedsReporting` (a harness leaking in one seed returns `error.MemoryLeakDetected`; self-test, silent via `deinitLog(report)`). The leak log is no longer printed when `report` is false (S7 audit).


- **2026-10-18** — Ported to Zig 0.17.0. `std.meta.Int` -> `@Int`; `wait4` status is `i32`. `runSeedsReporting` (and the shrinker's seed search) give every seed its own `std.heap.SafeAllocator` over the caller's allocator, deinit at seed end: a leak fails that seed (`FAIL <name> seed=N: memory leak`, `error.MemoryLeakDetected`) and the 0.17 never-reusing `testing.allocator` no longer grows with the seed count.
- **2026-10-17** — `stackprobe.Expect.quiet`: a probe expected to fail prints no report (the two positive controls used to write to stderr from a passing test, which a lane treats as a failure).

- **2026-10-17** — `global-alloc-ok` marker on the watchdog test's forked child (`check-global-alloc`). Test only.

- **2026-10-17** — **Added** (S2 wave): `bench` — the comparison driver of `tools/bench.zig` (`timeIt`, `foreign`/`foreignArgv`/`parseForeign`, `Work(Op)`, `score`, `Summary`, `drive`, `goBuild`, `buildForeign`, `foreignOnce`); the 38 benches that carried it by hand now import it (the same tables; two failure messages now say "foreign side" and "the C compiler"). `guard.Guarded(cap).tail/head` — buffers bounded by PROT_NONE pages (brotli's, generalised). **Shrinking:** `fuzz.Rng` gained an optional `tape` (record/replay of every choice; `Rng{ .r = … }` call sites unchanged), `<PREFIX>_SHRINK=<seed>` shrinks a failing seed in forked children to a small tape that fails the same way (error, signal, leak or hang), `_SHRINK_OUT`, `_SHRINK_MS`, `_CHOICES=<path>` traced replay; FAIL/HANG lines now print the shrink command on the next line. **Faults:** `fuzz.FaultPlan`, `ChunkedReader`, `ChunkedWriter`, `failingAllocator`, all drawn from the harness's source. **Fixed:** the seed file cost ~9 µs per seed (`ftruncate`+`pwrite`; a 0.3 µs harness ran 30× slower) — now a shared mapping with digits incremented in place, and the seed file is opened RDWR; the watchdog reads no clock per input (generation counter, hang reported within one 50 ms sampling period after the limit). `fuzz.driver.runSeedsReporting` and `resetReach` are public; the driver resets reach counts at the start of a run. Driver cost now 1.00–1.04× a bare seed loop (`zig build bench-testkit`, new). Own fuzz harnesses (`TESTKIT_FUZZ`: hex, golden, fault, tape).

- **2026-10-17** — Mutation run (schemata, 26 mutants over `fuzz_driver`, `golden`, `hex`, `stackprobe`): 25 killed, 1 equivalent (`hex.into` decoding into the whole buffer — `hexToBytes` returns the prefix anyway). The 6 survivors became tests: the driver's seed loop and failure return (`runSeeds`, now separable from the environment: `parseSpec`, `selected`), `Rng` drawing both ends of a range and its short-length bias, `hit` counting, stackprobe residue under a too-short burn, `analyse` not counting paint as residue. **NO CONSUMER-VISIBLE CHANGE** to `run`'s behaviour; `parseSpec`, `Spec`, `selected` are new public helpers.

- **2026-10-10** — **Added:** `fuzz.ScriptSource` — the driver `Rng`'s method set (plus `boolWeighted`) over
  one `smith.slice` script, so a harness generic over its source runs from a reviewable script under
  `testing.fuzz` instead of collapsing every ranged Smith draw to its minimum (`check-fuzz-reach`).
- **2026-10-09** — **New `stackprobe`: the shared dead-stack probe engine.** `Probe(.{}).run(label,
  f, args, secrets, .{})` runs `f(args)` in a painted stack region and fails on (a) RESIDUE: a byte
  that is neither paint nor zero deeper than the top of the longest zero run (the burn), and (b) a
  NEEDLE: any 16-byte window of the secret inputs and `out` buffers passed in `secrets`, read after
  the call. No per-algorithm needles. Three controls re-measured in every `run` (negative, positive,
  short-burn). `skipUnlessOptimized` skips at RUNTIME, so probe bodies are type-checked in Debug.
  Additive.

- **2026-10-04** — `fuzz.driver.run` skips off 64-bit Linux (`fuzz.driver.supported`) instead of
  failing to compile: its watchdog state is 64-bit atomics (none on mips32) and it calls the
  Linux kernel directly (no `Environ.getPosix` on Windows). The Linux code is not compiled there,
  so brotli, which uses the driver, now builds for mips32 and Windows.

- **2026-10-01** — **New `loopbackSkip`, `loopbackGuaranteed`, `netns_env`.** The give-up for a test
  that cannot get a loopback socket: `error.SkipZigTest` as before, unless `ZIGLIBS_NETNS` is set
  (by `scripts/lib/netns-run`, which brings `lo` up and checks it), where it is
  `error.LoopbackUnavailable` — a test failure. About 25 modules spelled the skip by hand, and a
  skip reports PASS with a summary line that looks identical. Additive.
- **2026-09-28** — **New `fuzz.driver`: the deterministic fuzz driver.** `fuzz.driver.run(harness,
  .{ .prefix, .name })` runs a harness generic over its source of choices over seeded inputs in the
  ordinary test binary — a watchdog per input (`HANG <name> seed=N`, exit 124), `FAIL <name>
  seed=N`, the current seed in a seed file, a progress line a second, replay of a saved `--fuzz`
  input, a leak-finding allocator without stack traces — and `fuzz.driver.hit(label)` counts reach,
  printed as `REACH`. `fuzz.Rng` is `Smith`'s drawing methods from a PRNG. The third copy of the
  driver seglog and zstd carry by hand; first consumer the web-server consumer. Additive.

- **2026-09-07** — **`fuzz.Cursor`: how a *structured* harness reads a corpus
  seed.** `seed`/`seedHex`/`seedInto` serve a harness that decodes a frame;
  `check-fuzz-reach`'s R1 class is the other kind — state machines and
  generators, where every choice comes from `smith.valueRangeAtMost` and there
  is no byte string to be faithful to. Outside `--fuzz` those collapse
  completely: a scalar draw returns the range MINIMUM unless its whole
  eight-octet word falls inside the range, and after the first short read
  `Smith` discards the rest of the input, so every later draw is the minimum
  too. Measured on `iec61850/control.fuzzPoint`: the one input it ever ran gave
  `ctl_model = status_only`, both timeouts 0 and branch 0 for all 32 rounds —
  0 accepted outcomes, 32 identical refusals. `Cursor` reads those choices out
  of one `smith.slice` instead, which satisfies the gate honestly and makes a
  seed a reviewable script. A short script cycles rather than running out, and
  the **empty** script reads as all zeroes, which reproduces the collapsed
  harness exactly — so a corpus guard can pin the "before" number instead of
  claiming it.

- **2026-09-07** — **`fuzz.seed` / `fuzz.seedHex` / `fuzz.seedInto`.** A
  `std.testing.fuzz` corpus entry is not the frame you want the harness to see:
  `Smith.slice` reads a little-endian `u32` length first, so a raw frame arrives
  minus its own first four octets (measured on `netaddr`: `"192.168.1.1"` reached
  the parser as `"168.1.1"`). Every module that burned its fuzz targets down
  rediscovered that and wrote the same helper — **33 copies across 12 modules in
  three shapes**, growing by roughly eight per module burned down, each carrying
  a comment about the same trap: the returned array has to be container-level or
  the slice dangles with the RIGHT length and garbage behind it.
  The tests are the part that matters. They drive the real `std.testing.Smith`
  over the produced seed rather than round-tripping this file against itself, so
  a future Zig that changes `slice`'s framing fails here loudly instead of
  leaving a dozen modules quietly seeding nothing. Two of them pin hazards that
  cost the burn-down real time: a seed longer than the harness's buffer is not a
  large seed but the EMPTY one (`slice` falls back to the range minimum), and a
  seed is worthless in a harness that opens `bytes` then a ranged length — that
  idiom reads the seed into the buffer (`buf[0] == 'G'`) and then discards it
  with `len == 0`.

- **2026-09-04** — **Second audit pass** (the first was 2026-08-06).
  `expectBytes` had become a printf: deleting
  its `return error.TestExpectedEqual` left the suite at 22/22 green while five
  of five unequal pairs passed, because the wiring from `diff` to the returned
  error was held by nothing. Both of `expectHex`'s refusals were unheld too, and
  swallowing the decode error made `expectHex("zz", &.{})` **pass** — a
  malformed golden compared as though it were an empty one. The cause of all
  three was structural: the decision and its diagnostics lived in one function,
  and a self-test of the failing direction would have written to stderr, which
  `scripts/lib/test-lib.sh` fails even for a passing step. The decision is now a
  silent `verdict`/`hexVerdict` that the failing direction can and does assert;
  `expectBytes`/`expectHex` are those plus `report`. `hex.bytes` no longer
  refuses a valid literal outside a comptime context — the
  `catch @compileError` branch was analysed on every runtime call, so
  `hex.bytes(4, "deadbeef")` in a test body failed to compile accusing its own
  correct argument. New gate `scripts/checks/check-skip-as-pass.py`: `zig test` counts
  a bare `return;` as a PASS, and 11 sites across nftables, ebpf and bacnet
  still announced a skip and then returned plainly — the exact pattern
  `testkit.skip`'s doc comment says it was written to replace.

- **2026-08-18** — Added `getEnv`, a portable env read for test gates: it returns `null`
  on Windows rather than calling `std.process.Environ.getPosix`, whose own body does not
  compile there (`Environ.Block` resolves to `GlobalBlock`, which has no `.view()`).
  `verboseSkip` now goes through it. The unguarded `getPosix` call was the single reason
  21 modules claiming `platform = .any` failed to cross-compile their test binaries for
  `x86_64-windows-gnu`.
- **2026-08-06** — Security audit: no findings. Modeled on `std.testing`, extended
  (design reference, not a test anchor).
- **2026-07-31** — New module: Test-only shared harness (`hex` decoding for KAT vectors,
  golden byte-comparison that names the first differing offset, the verbose-skip
  convention).
