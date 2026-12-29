# scripts/

Test driver for the module collection, plus the tooling around it. `zig build
test` runs every module; this exists so you don't have to.

## What is in here

Most of this file explains the test driver. This table exists so the rest of the
directory is not mistaken for leftovers — several of these are single-purpose
tools that look disposable once the work that needed them landed, and are not.

**Top level — what a person runs.** Everything a human types by hand lives here;
the three subdirectories below are what those commands (and CI) call.

| File | What it is |
|------|------------|
| `test.sh` | The test driver. Everything below the next heading is about it. |
| `hooks/` | The commit-time formatting hook and its own self-test. A hook that always exits 0 looks exactly like "nothing was ever unformatted". |
| `modtest` | One module's lane (or one `zig test FILE` probe) with **producer and reader both inside the cap**, output to a file, byte-budgeted. Use it instead of `capped … \| tail` — see "The cap does not reach across a pipe". |
| `split_test_runner.zig` | Test runner of a module with `test_parts` in `build.zig`: under `-Dsplit-tests` (which `modtest` passes) the one test binary runs as that many steps side by side, part K of N having the tests K, K+N, ... It speaks the build system's protocol, so the summary counts each part and `dark-tests.sh` holds their sum to the tests on disk. Not for `--fuzz`; CI does not split. |
| `fuzz-sweep.sh` | Repo-wide fuzz run over the harnesses `zig build check-fuzz` requires. ⛔ **This is the ONLY thing in the repo that actually fuzzes** — see below. |
| `count-insns` | A module's instructions per operation under cachegrind (`src/count.zig` cases, ReleaseFast, `-mcpu=x86_64_v3`), held to `modules/<m>/tools/count.tsv` within 2 % either way; cost of R rounds = I(2R) − I(R), so start-up cancels. Load on the machine does not move it. Modules: `sha2`, `crc32c`, `chachapoly`. CI: `scripts/test.sh count` in the `count amd64` lane (tag/dispatch), blocking: the AMD runner counts exactly what the Intel baselines say (2026-10-08). Run it under `hw run`. |
| `check-apps.sh` | Builds every `example-apps/` project against THIS working tree, via `zig build --fork=../..`. The apps pin a released tag because that is what someone who downloads one needs; the fork overrides that pin without touching the file. It is the only check here that reaches the published API through the real package machinery, the way a consumer does. `--pinned` builds from the manifest as written instead — fetch by URL and hash, compile the exported package — which is the downloader's own path and the only thing that exercises `.paths`; it is fail-closed and refuses unless every pinned tag resolves to `HEAD`, i.e. on a tag ref and nowhere else (CI: `release-pinned`, on the tag a release run just pushed). `--run` then executes each app's own `smoke.sh`, which starts the program and asserts on what it does — the difference between "it compiles" and "it works", and what CI runs. It does that **twice per app, in `ReleaseSafe` and in `ReleaseFast`**, because a `std.debug.assert` guard is compiled out of the latter and a fail-open one is therefore invisible in safe modes. Also refuses a directory nobody declared, a declaration whose directory is gone, an app the collection README does not list, and an app with no executable `smoke.sh`. `--stamps` builds and runs only the apps with no green stamp at their fingerprint (their own files, the fingerprints of the modules their `build.zig` imports, and this script); extra `-D…` arguments go to every build. CI's consumer job uses it except on a release run (schedule, `release: live` dispatch). |
| `cache-usage.sh` | Splits every `.zig-cache` under a root into what a rebuild brings back and what it does not (`--all` adds the usual dev caches). Never deletes anything; run it by hand before freeing disk space, because the non-rebuildable part is exactly what a blind `rm` would lose. |
| `gates/` | The repository gates and generators as ONE host program, `zl-gates` (Zig 0.17, 2026-10-18): `module-graph`, `module-fingerprints`, `check-catalog`, `check-changelog`, `check-copyleft`, `check-module-purity`, `check-fuzz`, `check-global-alloc`, `check-uapi`, `check-example-rule`, `check-package`, `check-scripts-doc`, `check-portable`, `check-dark-tests`, the README tables (`check-`/`gen-` `catalog`, `libs-table`, `portable-table`), the agents' index `llms.txt` (`check-llms`/`gen-llms`), `gen-meta-deps`, `maturity-report`, `app-list`. Zig 0.17 removed custom build steps, so what were `makeFn` steps in `build.zig` now live here (`gates.zig`, moved verbatim) behind a stand-in for the slice of `std.Build` they used (`main.zig`). `build.zig` builds it ReleaseSafe with LLVM for the host and runs it as one `Run` step per gate, always (side effects: it reads the tree at make time, so no cache can answer for it), with the build root as cwd. It imports `build.zig` for `module_list` and the shared data, so the graph is still declared once. Not run by hand: `zig build <gate>`. |
| `vm/` | Boots a qemu guest and runs a module's tests as real root. The only way the live BPF, netlink and 802.11 tests execute rather than skip. |

**`lib/` — automation internals.** Sourced or executed by `test.sh`, `modtest`
and CI; nobody runs these by hand in the ordinary course of things.

| File | What it is |
|------|------------|
| `test-lib.sh` | The driver's shared shell library (steps, the memory cap, the netns set read from `module-graph`). |
| `interop-peer-keys.py` | Per-module digest of `ci-environment.sh` for the interop take key: the `if needs` blocks naming the module plus the interop role's shared lines, comments and other roles excluded. An edit there re-takes only the programs it can affect; a layout it cannot read falls back to the whole-file digest. |
| `with-decoy-gitdir.sh` | Runs a self-test that builds throwaway git repos with `GIT_DIR` exported at a decoy repository, as the pre-push hook starts it, and fails when the decoy changed. `checks-fast` wraps the three such self-tests in it (2026-11-15: an inherited `GIT_DIR` let them write into the real repository). |
| `test-tag.sh` | Self-test for `auto-release.sh`. Runs inside the driver, because a release tool whose refusal path is untested refuses nothing. |
| `tag-lib.sh` | What cutting a tag means, sourced by `auto-release.sh`: the dry-run refusal, the tag's name, the pin rewrite and bump, the annotated tag with generated notes. |
| `auto-release.sh` | The only route to a tag (a scheduled run, or a dispatch with `release: live`), called by CI's `since` and `release-*` jobs: `since` (any commit since the merge base with HEAD of the newest date tag that has a Release? Newer tags with none are named and turn the run red), `prepare` (read-only: tag on a child of the tested commit, as a git bundle), `verify-bundle` (no zig, no token: one commit on the tested one, its tree recomputed, its name derived, its message bounded), `finish` (pinned green: Release; anything else: delete the tag, only if it is the object this run verified). CONVENTIONS §8. |
| `release-notes.py` | A tag's message, computed from git between two refs: commit count, new and removed modules, grade changes, changelog bullets added (BREAKING, consumer-visible, other changes; the rest counted), the claim. Bounded for a Release body; nothing outside a code span can mention or link. `--self-test`, run by `checks-fast`. |
| `ci-red-issue.py` | Keeps one open issue of its own while scheduled runs are red (lanes, links, the modules their logs name, tags with no Release) and closes it on a green one; a cancelled run does neither. Without `--write` it only prints. `--self-test`, run by `checks-fast`. |
| `ci-stamps.sh` | Fetches a CI lane's stamps (see *Stamps* below) from the newest trusted artifact of that lane: a run of this repository on `main` or a date tag, never a fork's pull request, whose artifact could otherwise skip tests. An artifact and not a cache entry because a cache entry is ref-scoped (a tag's writes are invisible to `main`) and is evicted after seven idle days. None found = every module runs. |
| `stamps-key.sh` | The host half of a stamp's lane key, sourced by `test.sh` and `check-apps.sh`: the hash of what `native` resolves to (`zig targets`: CPU model and features, kernel, glibc), or only the kernel and glibc part when the lane pins `-Dcpu`, plus the CPU model name for the log. |
| `ci-cache-decide.sh` | Whether a CI lane's `.zig-cache` is saved as a new cache entry: only when this run added an output to `o/`, and past a size cap (`ZIGLIBS_CACHE_CAP_MB`, default 4096) the tree is emptied whole, because a manifest whose output is gone is not a miss to Zig. Before 2026-09-18 every commit re-saved every lane's tree, whether it had compiled anything or not, and the copies took the repository past its 10 GB quota. |
| `ci-cache-prune.sh` | Deletes the GitHub cache entries a newer entry of the same key family has superseded (family = key minus week, source hash and run id). Run by CI's `cache-prune` job, the only job with `actions: write`; `--dry-run` lists instead of deleting. |
| `capped` | Memory-capped process wrapper. ⛔ Run fuzzing through it and nothing else — an uncapped sweep has taken this host down. |
| `netns-run` | Runs a command in a private network namespace as the calling user: `lo` up and checked, ping sockets allowed, `ZIGLIBS_NETNS=1` (`testkit.loopbackSkip` then fails instead of skipping). `test.sh`, `dark-tests.sh` and `modtest` run the `.loopback` modules under it, so their loopback is not the host's (conntrack, firewall, ports). Needs unprivileged user namespaces; required on CI, a loud fallback to the host elsewhere. `--probe` says whether this host can. |
| `dev-zig` | Which compiler the edit loop uses for a module, `zig-fast` or `zig`, and why; read by `modtest` and the after-edit check. `zig-fast` is an optional local Zig without LLVM; where it is missing, everything is official Zig. |
| `dark-tests.sh` | Finds modules that DECLARE tests the test binary never ran — the failure that reads as a pass. |
| `force-pubfn-reach.zig` | The second root `check-pubfn-reach` compiles over the module graph. Zig analyses a function body only when something references it, so a `pub fn` no test reaches is never type-checked at all; this file takes a reference to every one of them. |
| `ci-environment.sh` | Installs the peers a hosted runner lacks. Run by BOTH CI jobs, because two copies of an install list drift and one script cannot. Not for a development machine: it uses `sudo` and pins system packages. **Takes a ROLE since 2026-09-06** — `tests` (default), `interop`, or `all` — and the split is the whole point of the file now. `tests` is what a lane that RUNS tests or examples needs: the userns and ping sysctls, the yaml-test-suite corpus, opcua's open62541 container and its asyncua venv, imap's pymap venv, and the pinned `websockets` the websocket EXAMPLE judges itself against. `interop` is what only `zig build interop-<m>` reaches: a C compiler + wolfSSL headers (dtls) and `jinja2==3.1.6`/sympy/brotli/protobuf plus a grpcio venv (the five Python-driven ones). ⛔ **The `interop` half is not deletable.** Those six modules replay committed transcripts and pass on a host with no compiler and no Python — but a transcript nobody can RE-TAKE is a frozen anchor, extendable and correctable by nobody. `dnssec` lost one exactly that way and `gen-dnssec-oracle.sh` had to be written from nothing to get it back. **Since 2026-11-25 the `interop` role installs only what `ZIGLIBS_INTEROP_ONLY` (CI: `test.sh interop-pending`) names** (unset = everything), and the peers it BUILDS (mqttz driver, TA-Lib, Pebble, h2spec) carry a `.zig-libs-built` marker of their pin and are rebuilt only when it moved; CI restores them from the `interop-peers` cache. |
| `fuzz-coverage.py` | The coverage report behind `modtest <m> --fuzz`: which harness reached which lines. Called by `modtest`, not meant for hand use (though it can be run). |

**`checks/` — the gate's checks and the data they compare against.** Each is a
step of `test.sh` (or of `zig build check-*`); running one by hand is how you
debug it, not how the gate is run.

| File | What it is |
|------|------------|
| `ctgrind.sh`, `ctgrind-expected.tsv` | Constant-time verification and the per-module expectations it is judged against. Needs valgrind, so the measurement is deliberately NOT in the gate; its source-pin half (`ctgrind.sh --verify-digests`, hashing only, ~5 s) runs in `checks-fast`, because a stale pin was the cause of every code-caused red ctgrind lane 11-07..11-11 (six full runs). |
| `binsec.sh`, `binsec_harness.zig` | Constant-time check of small functions in the optimized binary with BINSEC (symbolic execution, in podman). It sees what ctgrind cannot: a division by or of a secret. On demand, in no lane; see § "Constant-time harnesses". |
| `ct-divisions.py` | Lists the source lines of a constant-time module that compile to a division in ReleaseSmall, to be read by a person: which operand is secret? On demand, for a new or changed crypto module; see § "Constant-time harnesses". |
| `check-build-options.py` | Consumer build options (CONVENTIONS.md §4.2): every module importing `zl_options` has a `## Build options` SPEC section naming each of its `<module>-<knob>` options, a `tools/sizeprobe.zig` and a floor row in `small-size-expected.tsv`; every knob and floor row belongs to such a module. Sub-second, in `checks-fast`. |
| `small-sizes.sh`, `small-size-expected.tsv` | The size half of the `small` lane (`test.sh small`): builds every `modules/<m>/tools/sizeprobe.zig` at ReleaseSmall under `-Dprofile=default` and `-Dprofile=small` and holds each gain to its floor (about half the gain measured when the knob landed, so toolchain drift does not trip it and a knob that stopped saving does). `--measure` prints the table only. |
| `check-http-sizeprobe.sh` | Probes the `http` module's size-limit behaviour from outside, as a consumer would. Runs on every gate — it was in the driver but missing from this table until an audit compared the two. |
| `check-fp-freedom.sh` | Disassembles a ReleaseFast `falcon` and fails if a variable-latency FP instruction reached a non-test symbol. The `fpr` integer emulation is bit-identical to hardware FP, so **no value test can defend it** — the whole suite stays green with `fpr.div` replaced by `/`. Runs on every gate. |
| `check-fastmem-nolibcall.sh` | Disassembles a ReleaseFast object of `fastmem.set` / `fastmem.copy` and fails on any relocation against `memset` / `memcpy` / `memmove` / `bcmp` / `memcmp` (a dropped `volatile` would make the module call itself), with a control object that must show them. Runs on every gate. |
| `check-secret-api.py` | The static half of the dead-stack rule: on every module's PUBLIC surface (what `src/root.zig` exports, followed through whole-file imports and re-exports) it reports a secret passed by value (`byval`), a secret returned by value (`ret`), and a function that touches a secret without a dead-stack burn in its call tree (`noburn`). In every function (public or not) it also reports `burnframe` (CONVENTIONS §2.1.1 D4, 2026-11-27): a body that burns with a `defer` in its own frame but calls something other than a builtin, a wipe, a view or a `noinline fn` outside its `defer`s — an inlined callee leaves its intermediates above the burned region, and whether LLVM inlines depends on the consumer's call sites (blindrsa `blindCore`); exempted per call by `// burn-frame-ok: <reason>`. A secret is named by its type (`SecretKey`, `KeyPair`, `*Secret*`, …, plus any container with such a field), by a byte-array/slice parameter's name (`seed`, `sk`, `*secret*`, `psk`, `password`, …; bare `key` only in modules of the `crypto` lib) or by a byte-array result of a function named for one (`deriveSecret`). A std-shaped by-value surface passes when a safe twin `<name>Into` exists; anything else is exempted only by `// secret-api-ok: <reason>` above the `pub fn`. ⛔ A name heuristic: a secret with an innocent name is invisible — the stack probes (`testkit.stackprobe`) are the dynamic half and prove the burn is DEEP enough, which no source scan can. Built 2026-10-09 because ten hand-probed dead-stack waves found these three shapes every time, at three ReleaseFast builds per module. `--ratchet` (the gate) against `secret-api-baseline.txt`; `--summary` is the worklist per module. Runs in the full lane's `checks` over the whole tree (~2.5 min) since 2026-12-08; before that it ran only in `changed`, which nothing runs any more, and 158 findings piled up unseen. Also reports `noburn-arm` (2026-12-08): a `switch` whose SOME arms burn does not burn the others (dnssec `signRrset`); `// burn-arms-ok: <reason>` above the `pub fn` exempts a dispatcher whose other arms touch no secret. A `std.`-qualified type is never matched with a module's namesake (pg's `largeobject.Writer` vs `std.Io.Writer`). |
| `secret-api-baseline.txt` | The known findings `check-secret-api.py --ratchet` tolerates, one row per `module / file:container.function / kind`. A new finding fails; a row that no longer fires fails too (delete it), so the file only shrinks. `--update-baseline` rewrites it. |
| `check-ct-compare.py` | Pins, per file, how many constant-time comparisons (`std.crypto.timing_safe.eql`/`lt`/`gt`) the tree makes, in `ct-compare-expected.tsv`; a drop is a **FAIL**. ⛔ It exists because `ctap2pin`'s audit (A1 H3) swapped `timing_safe.eql` for `std.mem.eql` in both PIN protocols and **nothing** caught it: the suite stayed 37/37 green (the two functions return the same answer for every input, so no value test ever can), and `scripts/checks/ctgrind.sh ctap2pin` did not move by one context — measured 2026-09-09 — because on this compiler `std.mem.eql` over a fixed MAC compiles branch-free too. That makes the mutation SAFE BY ACCIDENT, not safe: nothing pins the vectorisation, and another LLVM or `ReleaseSafe` turns it back into an early-exit byte loop. So the only thing left to hold is the INTENT, and that is what this counts. ⚠ Resolves `const` aliases first — `iec62351` writes `ts.eql` and `opaque` re-binds the name, so a literal grep would have scored both **0** and called it clean. ⛔ Says nothing about whether a module that *should* compare in constant time does; a file with no such call has no row. One column since 2026-11-13: the file's plain `std.mem.eql` count (pinned until then as context) forced ~21 re-pins in seven weeks and never was the sole signal of a defect. Re-pin with `--update`, deliberately. Runs on every gate. |
| `check-skip-as-pass.py` | Refuses a test that announces a skip and then returns plainly — `zig test` counts a bare `return;` as a **PASS**, so the test prints "SKIPPED" and the summary reports full coverage. `testkit.skip` exists to replace exactly that shape and says so in its own doc comment; the first audit of `testkit` (2026-09-04) still found **11 instances in the tree**. Measured on one: `2/2 tests passed` before, `1 pass, 1 skip` after, and `nftables` as a whole went from 94 passing to `90 pass, 4 skip`. Catches two shapes — an announcement adjacent to a bare `return;` inside a test, and a *helper* that announces a skip and returns `null`, which is how three of them hid behind `liveSocket(…) orelse return;`. Also refuses a test with two `try …driver.run(`: the fuzz driver skips a harness `_ONLY` leaves out with `SkipZigTest`, so the harnesses after it never ran (25 tests, 2026-10-31) — `driver.runAll` instead. ⛔ Blind to a skip that never announces itself. Runs on every gate. |
| `check-fuzz-reach.py` | Refuses a fuzz harness that does not READ the input it is given. `zig build check-fuzz` proves a harness EXISTS; this proves it reads. `std.testing.Smith`'s ranged draws (`valueRange*`, `valueWeighted`, `index`, `bool*`, and `value` of a type narrower than 64 bits) read eight octets as a little-endian u64 and return the range MINIMUM unless that u64 already lies inside the range — **and return the minimum outright when fewer than eight octets remain** (`Smith.zig:445`). ⚠ The mechanism this row used to state — *"`bytes` consumed the whole input"* — is **false**: `Smith.zig:568` copies `@min(out.len, in.len)`. What actually happens is worse and sharper, and `modules/testkit/src/fuzz.zig` pins it in a test: with an 18-octet seed, `buf[0] == 'G'` and the length drawn right after it is **0**. **The harness fetches its input and then throws it away.** So the collapse is a function of seed LENGTH, which is why `--fuzz` (sizing its own inputs) can reproduce a crash while a hand-written corpus cannot. Three rules: **R1** the first draw must be faithful (`bytes*`/`slice*`, `value(T)` with T at least 64 bits, `[N]u8`); **R2** a collapsing binding must not govern the EXTENT of drawn bytes — as a slice of a filled buffer (any start, not just `buf[0..n]`), as the bound of a draw into one, or as the bound of the loop that feeds one; **R2(c)** a collapsing binding must not select WHICH path runs — a table index or a `switch` discriminant — unless the same table is iterated whole anyway. ⛔ **It measures one axis of two.** Outside `--fuzz` the lane replays the target's `corpus` and then one round of `in = ""`, so a target with no corpus executes exactly one input for ever. Driving this gate to zero moves targets from "collapsed" to "fixed and still fed one all-zero buffer". Use `fuzz-seed-candidates.py` and `modules/testkit/src/fuzz.zig` to close the other axis in the same edit. It also prints a worklist it deliberately does NOT count: **knobs drawn after a faithful byte draw**. `bytes` consumes `@min(buf.len, in.len)`, so a seed no longer than the buffer leaves nothing behind it and every later draw returns its minimum — `pir`'s three hostile-share harnesses meant party 1 had never run in the whole module, and an `nl80211` harness passed a pinned 0 MHz into the very function its security tests are about. ⚠ Whether those draws are dead is a property of the CORPUS, not the code: a seed longer than the buffer leaves a tail and they are faithful, which is one of the two blessed fixes and is already in use in finished modules. So it is a worklist to answer per target by reading the corpus, never a verdict, and it stays outside the ratchet. Runs `--ratchet` against `fuzz-reach-baseline.txt`; `--list` is the worklist grouped by module, `--module <name>` narrows it, `--update-baseline` locks a module's improvement in. A module states an exemption in its own SPEC.md/README.md as `**Fuzz-reach exemption:** STRUCTURED via fuzzA, fuzzB`. ⛔ Blind to whether the harness ASSERTS anything about what it decoded. Runs on every gate. |
| `fuzz-reach-baseline.txt` | The per-module ceiling `check-fuzz-reach.py --ratchet` enforces: a module may not exceed its number, and a module absent from the file must be at **zero**. Per module and not one total on purpose — a total lets one module regress while another improves and still reads green. `--update-baseline` rewrites it and **refuses to record a regression**: raising a ceiling is a decision, made by editing the file in a commit that says why. |
| `check-hash-maps.py` | Refuses a source file that gains a hash table with the fixed hash of `std` outside its tests (CONVENTIONS.md §2.3): every std string map and set, `AutoHashMap` over more than one number of 64 bits, and tables with a context that does not name `keyedhash`; local aliases are followed. Keys chosen to collide make every operation walk all of them. `--list` prints each one, `--write-baseline` rewrites the counts and keeps the reasons. Runs in `checks-fast`. |
| `hash-maps-allow.tsv` | How many such maps each file may hold, with a reason per line. The first rows are a baseline, not judged one by one. |
| `check-example-assert.py` | Refuses `std.debug.assert` under `modules/*/example/`. `build.zig` builds each example with the run's own `.optimize` and `run-examples` RUNS it in the lane's mode, so in `-Doptimize=ReleaseFast` every assertion is compiled out, the example prints its success lines and exits 0 having checked nothing. Measured 2026-09-05: **593 sites in 63 of the 230 examples**. Not merely lost coverage — `sealedbox`, `ripemd160` and `bip340` compared against an EXTERNAL oracle this way and PRINTED that the oracle agreed when no comparison ran; verified by breaking `sealedbox`'s PyNaCl constant, after which the old example still exited 0 and still claimed a byte-exact match, while the converted one names the failing line. Replacement is `must(<cond>, @src())` over `std.debug.panic`, which is live in every optimize mode, or `if (!cond) return error.X;`. ⛔ Blind to `unreachable`, to `std.debug.assert` inside `src/`, to a check that cannot fail, and to whether the example is run at all. Runs on every gate. |
| `check-hasdecl-pub.py` | Refuses a silent `@hasDecl(X, "n")` probe (no `@compileError` within six lines) whose own module declares `n` without `pub` at container level. Since Zig 0.17 `@hasDecl` sees only `pub` declarations, so such a probe is quietly false and the code takes its fallback with every test green: `brotli`'s fast literal loop (`Sink.tailPtr`) and `lzma`'s `FastSrc.peek` path were dead from the 0.17 migration until 2026-10-27, and the first sweep found a third in `metrics/tools/bench.zig` (`net_prefix`). Verified by making `tailPtr`/`peek` private again in a copy: all three sites reported. ⛔ Blind to a consumer's own hook types (`validate_rules`, `noise_stack_bytes`, `cbor_options`…), which live outside the repository, and to a probe whose candidate types come from another module. Runs in `checks-fast`. |
| `check-concat-chain.py` | Refuses a run of 1000 or more consecutive lines ending in `++` in any `.zig` file under `modules/`. Zig's sema of a `"..." ++ "..."` chain is quadratic: `unitext`'s generated `ucd_ranges.zig` (94 KB, 3922 pieces) cost 28 s of every build that touched it (every `regex` matcher); one literal costs nothing. The longest chain left in the tree is a test-vector file (412 pieces). Verified on the old `ucd_ranges.zig` (reported at line 1042). Runs in `checks-fast`. |
| `check-raw-errno.py` | Refuses `std.posix.errno(rc)` where `rc` comes from a raw `std.os.linux.*` call. The two `errno` functions agree only without libc, which is how the modules are tested; with libc linked the posix one looks for `-1` and reads libc's `errno`, so the failure is taken for success. `procrun` had five such places (2026-12-14): its guard against a recycled pid never fired in a program that links libc. Verified on the old `root.zig` (all five reported). ⛔ Blind to a raw result that arrives from another file's function or a struct field. Self-test on every run. Runs in `checks-fast`. |
| `check-base64-size.py` | Refuses a `Decoder.decode(` of a `std.base64` codec in module or example-app code with no `calcSizeForSlice` before it in the same function. The codec requires the exact output size and does not check it: 44 characters without `=` decode to 33 bytes past a `[32]u8` (`cookies`, `websocket`, `webhooksig`, `matrix-json` had it). Exceptions: `// base64-size-ok: <why>` or the script's `EXEMPT` table. Self-test on every run. |
| `check-test-stderr.py` | Refuses a test that writes to stderr when it passes (`std.debug.print`, `std.log.*`, `dumpHex`): every full lane fails such a step ("OK-but-stderr -> treated as FAIL", `scripts/lib/test-lib.sh`), while modtest (before 2026-11-09) and the push lane never saw it — at least ten full-CI rounds lost (2026-08..11). A print counts when it runs whenever its test does: in the test body or a loop/bare block of it, or in a function of the same file the test calls that way (one level). Not counted: a print inside an `if`/`else`/`catch`/`orelse`/switch prong, an `errdefer` print, a print followed by `return` (the failure report), and a print after an earlier `continue`/`break`, a data `return;`, or a skip that reads the environment (env var, `getenv`/`environ`, endpoint, `geteuid`, also through a same-file function such as tfhe's `enabled()`). A skip on the target, mode or a constant (`builtin.os.tag`, `builtin.mode == .Debug`, `gate.fable_core_implemented`) does not hide what follows. Verified on the files before 14 past fixes: 13 flagged (dataframe oracle2b..h, df-elect/isis-sim MEASURED, rsa wycheproof, openapi F2/F7, six stackprobe reports, devlink, the 2026-09-10 six modules…); clean on the current tree. ⛔ Blind to data-dependent prints that fire on an "expected" case and to children's stderr (40622c8b) — `scripts/modtest` is the dynamic half. Runs in `checks-fast`. |
| `check-toolchain-pins.py` | Refuses a Zig version that is not the same everywhere: `build.zig.zon`'s `minimum_zig_version`, every setup-zig `version:` in `.github/workflows/*.yml` and the `# zig:` header of every count-insns baseline (`modules/*/tools/count.tsv`). count-insns refuses a stale header only in the full CI's count lane, which cost the 0.17.1 branch a full run (42929122017, 2026-11-11). Verified on that branch's commit `af3000117`: reports the `zig: 0.17.0` headers. Runs in `checks-fast`. |
| `check-tool-module-lists.py` | Refuses a hand-written module list in `modules/*/tools/` (`-M<x>=modules/<m>/src/root.zig`, in an oracle driver, a shell recipe or a README) that lacks a direct `build.zig` `.deps` entry of a module it builds; checking every present module's direct deps covers the closure. Such recipes are compiled only by the full-CI `interop` lane or by hand, so a new dependency left them stale unseen: full CI 42535103239 went red on `interop-mcp` (`no module named 'jsontext'`). Verified against `1b6c9670`'s `drive.py` (flagged); the first run found two more stale lists (`mcp/tools/sdk_oracle/server.zig`'s recipe comment, `websocket/tools/README.md`, missing `http`'s TLS closure). ⛔ Blind to lists built at run time, build-option modules (`zl_options`) and `--dep` edges. Runs in `checks-fast`. |
| `check-tool-imports.py` | Refuses an `@import("<module>")` in a build.zig-wired tools program (`tools/interop.zig`, `live.zig`, `bench.zig`, `sizeprobe.zig` and the `tools/` files they import) that build.zig does not hand that kind of program (interop: the module, `deps`, `test_deps`, `interop_deps`; live: the module, `deps`, `test_deps`; bench: the module, `deps`, `bench_deps`, `fastmem`, `testkit`; sizeprobe: the module). Those programs compile only in the full-CI `interop` lane, so a missing `interop_deps`/`bench_deps` entry used to surface after the push. Verified by dropping `sort` from netaddr's `bench_deps` (flagged). ⛔ Sets are copied from build.zig by hand -- keep them in step. Runs in `checks-fast`. |
| `check-e1-takes.py` | For every class A/B module the catalog grades E1 through a live oracle (`tools/interop.zig`), requires a green take in the interop lane's stamps (`interop week=…`) within 30 days (owner 2026-11-14). Runs in CI's `release-prepare` over the `stamps-full-interop-X64` artifact and `zig build maturity-report`; Blocking since 2026-11-15 (`--advisory` lists without failing). Dry run 2026-11-14: 52 of 52 fresh; with `--today 2026-12-20` all 52 listed. |
| `check-model-field.py` | A class C/D card with `**Evidence:** model-fuzz` or `model` must carry `**Model:** <path> · <path>:<identifier> · std:<name>`: the files exist, the identifiers are declared, and a whole production file is not its own model. It cannot judge independence (the auditor's call). Filled 2026-11-15: 45 cards named their model; 8 had none and were reclassified `unclassified` (no grade moved). Runs in `checks-fast`. |
| `io-lane/` (`lane.sh`) | Runs a module's tests on a second `std.Io` (zio: coroutines that share and change threads) and reports a spinlock held across a call that may suspend. By hand, in no CI lane; zio is fetched at a pin into `.zig-cache`. How to read the verdicts: `scripts/io-lane/README.md`. |
| `mutation/` (`insert.py`, `run.sh`) | The source-agnostic mutation kit (CONVENTIONS.md §9): apply a TSV mutant list to a detached copy as runtime-switched schemata (anchors checked, switch count asserted), then run each mutant once under `ulimit -v` + `setsid -w timeout` with mutant 0 first and a strict verdict (PASS / KILLED / HANG / SURVIVED / UNCLEAR). Recipe in `scripts/mutation/README.md`. Smoke-tested on `crc32c` 2026-11-14. |
| `check-changelog-entry.py` | Refuses a change-set that moves a module substantially without moving its `CHANGELOG.md`. `zig build check-changelog` is a PRESENCE gate — it reads the tree, never a diff, so a module can have its parser rewritten while its changelog last moved six weeks ago and stay green. **The rule, in one sentence:** a module owes a new dated bullet when, under `modules/<name>/src/`, the change-set touches a line beginning with `pub` **or** moves more than 25 lines of code — excluding blank lines, comments, whitespace-only differences, and everything inside a `test` block (tests live in `src/` here, so counting them would make a batch of regression tests look like a rewrite). Two triggers and not one, because a line threshold gets both ends backwards: widening a return type is one line every consumer must recompile against, and re-flowing a match is 200 lines nobody can observe. Base ref against the tree is authoritative and is what CI passes; `--staged` is what `hooks/pre-commit` asks of one commit; `--commit REV`/`A..B` replays history. **The escape is a real entry** — `- **YYYY-MM-DD** — **NO CONSUMER-VISIBLE CHANGE:** …` — deliberately not special-cased in code, for the same reason `FUZZ-EXEMPT.tsv` was retired, and the gate names every module that used it on every run. Replayed over the last 120 commits: 7 of 12 ten-commit windows red, 16 flags, all real. ⛔ Blind to a multi-line `pub fn` signature and to a field added inside a `pub const T = struct`; both need a Zig-side parse. Runs on every gate. |
| `portable-known-failures.tsv` | The `(module, target)` pairs a module DECLARES in `meta.targets` but that do not currently compile, each with the real compiler error. A declared-but-broken target is a tracked debt, not a silently dropped claim. |
| `fingerprint-exempt.py` | Keeps build.zig's `fingerprint_exempt` list equal to the top-level declarations reachable only from a check -- since Zig 0.17 (2026-10-18) that is what `scripts/gates/` reads from build.zig (`defs.X`), before it was a `.makeFn` -- and never from the code that compiles or tests a module (2026-10-10). `module-fingerprints` leaves those out of the machinery hash, so editing a repo check no longer re-keys all ~240 modules — before, it turned every such push into a cold run of the collection. A name listed but reachable from module wiring would HIDE a re-key: that fails. `--write` regenerates the list. |
| `check-ci-cache-keys.sh` | Refuses a CI config where one lane's cache restore-key prefix can match another lane's entry. `restore-keys` matches by prefix, so distinct names are not enough — they must not be prefixes of each other. An amd64 lane restored an aarch64 tree this way and recompiled everything, green throughout. Also refuses a scoped-job shard list (`-Dgroup=`) that misses a primary lib from `module-graph`: its modules would never be tested on a push — and a `split: k/n` group missing one of its parts. |
| `check-uapi-consts.py` | Diffs the kernel UAPI constants modules hardcode against the headers they came from. Driven by `zig build check-uapi`, which the gate runs; it SKIPS (never fails) on a host without python3 or kernel headers. Currently 689 matched / 0 mismatched across five modules, with 263 constants unresolved — it says so rather than counting them as passes. |

**`gen/` — generators and oracles, run by hand and rarely.** They re-create
committed vectors from upstream sources or check the tree against an outside
implementation; none of them is a gate step, and none may be deleted for looking
unused (see each row).

| File | What it is |
|------|------------|
| `fuzz-seed-candidates.py` | Harvests candidate corpus seeds from a module's own tests — `./scripts/gen/fuzz-seed-candidates.py modules/<m>/src/<file>.zig`. The expensive half of the fuzz burn-down is not the draw fix, it is finding real frames, and every module already has them in the value tests beside the harness. Prints every byte-array literal, `hex.bytes` vector and string literal as a `seed("…")` line with the line it came from, byte arrays first, and **warns when a candidate is longer than the harness's buffer** — a seed over the buffer reads back as the EMPTY one, which is silent everywhere else. ⚠ It is a shortlist to READ and choose from, not a corpus: a corpus nobody chose is worth nothing (`bacnet/service` once scored 19 of 19 "accepted" because decoding `""` is legal there). |
| `check-citations.py` | Verifies the RFC/standard citations in module docs point at something real. **Manual, not a gate — DECIDED 2026-09-09, see "Standards citations" below for why.** 2026-09-09 after two extractor fixes: 819 citations, **396 VERIFIED / 374 MISMATCH / 43 UNFETCHABLE / 6 UNCHECKED** (was 400/499/47/10). Two samples read by hand are genuinely wrong quotes, not extraction noise. ⛔ `UNCHECKED` is new that day and the ones that remain did not appear from nowhere: they were being reported as VERIFIED while comparing NOTHING. |
| `gen-qr-decode-vectors.py` | External DECODE oracle for `qr`: **segno** (BSD-3, independently authored) produces the module grid and this module's decoder must read segno's own bytes back out. **Keep it.** `modules/qr/SPEC.md` named this gap in its own words — the committed golden set anchors the ENCODER, and only 10 of 40 versions, so the decoder (the untrusted-input half) had no external anchor at all until 2026-09-04. Emits all 960 vectors; 160 stratified ones are committed. Needs `segno`, so it is not a gate step. |
| `gen-dnssec-oracle.sh` | Re-takes `modules/dnssec`'s independent-oracle anchor: builds a zone, signs it once per implemented algorithm with **ldns** (not this repo), and has `ldns-verify-zone` check each result. **Keep it.** The committed `oracle_vectors.zig` credited two different scratchpad paths, neither of which is in the repo — the module's strongest anchor had no re-takeable recipe at all. It deliberately does NOT reproduce the committed vectors byte for byte (those keys are gone and DNSSEC signatures are not deterministic); it re-establishes the property they attest. Needs `ldns`, so it is not a gate step. |
| `dissect.py` | Drives Wireshark's headless dissector (`sharkd`) as an external oracle for wire-format modules. |
| `gen-bitcoin-core-vectors.py`, `gen-bitcointx-single-bug.py`, `gen-p256-wycheproof.py`, `gen-ocsp-byname.sh` | Regenerate committed test vectors from their upstream sources (Bitcoin Core, BIP-341, Wycheproof, OCSP). **Keep them.** The vectors are frozen in the tree and the tests do not need these to run — which is exactly why they look deletable. Without them the vectors cannot be re-derived or extended, only trusted. |
| `tz-gen/` | Regenerates `modules/tz/src/tz_data.zig` — the 598-zone UTC-offset table — from a compiled zoneinfo tree. Same reasoning as the row above: the table is frozen in the tree and `tz`'s tests pass without this, which is exactly why it looks deletable. It is the only place `std.Tz` is used, and without it the pinned tzdata release can never be bumped, only trusted. Writes the tzdata version into the generated header, so the committed file records its own pin. A Zig package rather than a script, hence the directory. **Run `tz-gen/fetch-and-build.sh`, not the tool directly** — see the row below. |
| `tz-gen/fetch-and-build.sh` | Fetches the PINNED tzdata release from IANA (SHA-256 in `tz-gen/checksums.txt`), compiles it with the system `zic -b fat`, and runs `tz-gen` against that tree. Without it the obvious input is `/usr/share/zoneinfo`, which is the distro's zic output at the DISTRO's release — this host is 2026c against a 2026a pin, so re-deriving there silently produces a different table. `--check` regenerates to a temp file and diffs, non-zero on any difference. Needs network and `zic`, so it is not a gate step; a missing `zic` is a hard failure, never a fall-back to the host tree. |

## Which do I run?

| When | Command | What it does |
|------|---------|--------------|
| **While working, and before committing** | `scripts/test.sh` | Every module with no green stamp at its current fingerprint, plus the checks the change can affect (see *Stamps*). Seconds when little moved |
| Everything, ignoring stamps | `scripts/test.sh all` | Every check and every module; stamps the `changed` lane for all of them |
| Reproducing a CI lane | `scripts/test.sh modules -Doptimize=ReleaseFast -Dgroup=net` | The lane's own command and shard (see ci.yml); trailing args pass through to `zig build`. `ZIGLIBS_IGNORE_STAMPS=1` to run it regardless |
| Investigating slowness | `scripts/test.sh time` | Serial per-module duration table |
| Before cutting a tag | `scripts/test.sh interop` | Re-takes every `modules/*/tools/interop.zig` anchor against its REAL peer — see below. Needs `scripts/lib/ci-environment.sh interop`. `ZIGLIBS_INTEROP_JOBS=N` runs N takes at once (fixed-port, container and timing programs stay serial); `scripts/test.sh interop-pending <file>` lists what a run would re-take, and CI installs only those programs' peers (`ZIGLIBS_INTEROP_ONLY`) |

### ⚠ `test.sh` is NOT the whole of CI

This table said "the same gate CI runs" until 2026-09-09, and it was not true.
CI additionally runs a `consumer` job that `test.sh` never calls at all:
`scripts/check-apps.sh --run` builds the six `example-apps/` packages and runs
each one's `smoke.sh` in ReleaseSafe and then ReleaseFast, and
`scripts/check-apps.sh --pinned` builds them through their published pins.

That job is the only thing that goes through the real packaging machinery — the
path a stranger who fetches the package actually takes — so it is exactly the
half a local run cannot substitute for. If you want it before committing, run
`scripts/check-apps.sh --run` yourself; it is not folded into `all` because
`--pinned` is fail-closed off a tag ref and the `--run` half is minutes of
whole-program builds.

## Environment gaps

Every runner starts with a capability check. It is **silent when this host can
run everything**; otherwise it names each gap, what coverage it costs, and the
exact command that closes it — permanently where that is possible (a sysctl
drop-in rather than `sysctl -w`, which reverts on reboot). The driver only
prints those commands; it never runs anything privileged or networked for you.

Two things the printed commands get right that a hand-written one usually does
not: an **absolute** `zig` path, because sudo's `secure_path` does not include a
toolchain under `~/.config` or `~/.local`, and **separate cache directories**,
because `zig build` as root otherwise leaves root-owned entries in the repo's
`.zig-cache` and breaks your next ordinary build.

One gap stays interactive on purpose. `tc`'s `RTM_NEWACTION` checks
`CAP_NET_ADMIN` against the *initial* user namespace, so neither `unshare -rn`
nor a rootless podman container can grant it — both run in a user namespace
(`uid_map` `0 1000 1`), which is exactly the wall. Only real root clears it, and
a `NOPASSWD` sudoers rule for `zig build` would not be a narrow grant: `zig
build` executes `build.zig`, i.e. arbitrary code, as root. One skipped test
group is the better trade.

## A module is standalone Zig — and where the foreign half lives

Owner's rule, 2026-09-06: a module is standalone Zig with no external dependency, and an
anchor against a foreign implementation is an EXTERNAL test that belongs in
`modules/<m>/tools/`, not inside the module. Six modules were separated from their interop
programs that day. Two things in this harness stand on that rule.

**`zig build check-module-purity`** (in the fast group, ~1.4 s, same order as
`check-copyleft` beside it) stops the shape coming back. It refuses a file under
`modules/<m>/src/` that starts a child process **and** either names a foreign toolchain
(`cc`, `python3`, `node`, `make`, …) or `@embedFile`s foreign SOURCE.

⭐ **The spawn is the condition, not the file extension**, and that is the entire design.
Three things in the tree today would be flagged by the obvious "fail any `.c`/`.js`/`.py`
under `src/`" rule and every one of them is innocent: `json5`'s six `.js` files, whose whole
content is `080` or `[\n ,null\n]` and whose extension IS the expected verdict ("valid
JavaScript, invalid JSON5"); `ebpf`'s seven `.bpf.c` files, the committed provenance that
makes its `.bpf.o` fixtures re-derivable, compiled by a human and never by the module; and
`qr`'s `reference.py`, a segno driver whose golden test's own title ends "no python
required". None of their modules spawns anything, so none of them trips the gate and none of
them needs an exemption entry. A module still on the wrong side states it in one line in its
own SPEC/README — `**Foreign toolchain:** MIGRATION-OWED via <path> — <argument>`, the
shape `**Fuzz exemption:**` uses — there is no spelling that approves one, and the line
expires by itself because the gate fails on a declaration whose file has stopped spawning.
`opcua` is the only module carrying it: `src/server_interop.zig` holds a ~190-line Python
`asyncua` driver as an inline `\\` literal and runs it with `python3 -c`.

**`scripts/test.sh interop`** is the other half, and it exists because nothing was running
one. `test-dtls` replays a wolfSSL transcript and passes 268/268 on a box with no compiler;
`test-grpc` went from 13 silent skips to 119/119 with no Python. What replay cannot do is
notice that something NEW we send provokes a different reaction, or that the peer moved —
only running the peer does. This command runs `check-interop` (compiles all six with no peer,
so a program that stopped building is reported as that) and then each `interop-<m>`. It
**verifies against the committed transcript rather than rewriting it**, so it leaves a clean
tree and goes red on divergence; re-blessing is a flag a human passes. Pre-release, not
per-commit: it is a lane of the CI matrix, which runs on tags and dispatch only.

## How `changed` decides what to run

Changed files come from the working tree, the index and untracked files — or
from a diff against `BASE_REF` if you pass one (`scripts/test.sh changed main`).

- `modules/<name>/**` → module `<name>`
- `build.zig`, `build.zig.zon` → nothing extra: both are in every
  fingerprint, so the stamps already say what they re-keyed (see *Stamps*)
- `.github/**` and any script the gate itself executes — `test.sh`,
  `test-lib.sh`, `capped`, `dark-tests.sh`, `ci-environment.sh`, `test-tag.sh`, `with-decoy-gitdir.sh`,
  `ci-stamps.sh`, `check-ci-cache-keys.sh`, `hooks/**` → **a smoke set** — one
  plain and one netns module, end to end — to prove the driver itself works, the
  usual scoped checks, and then the modules with no green stamp as always. Every
  check over the whole tree only with `ZIGLIBS_WIDE_CHECKS=1` (since 2026-10-10;
  before, always, and in each CI shard). `scripts/checks/*.tsv` and
  `*-baseline.txt` are check DATA and do not count as a harness change.
  The driver is not in any fingerprint (it decides which modules run, not what they
  compile to), so a driver edit re-tests nothing that was already proven. Until
  2026-09-18 CI escalated to the full gate here: on 2026-08-15 a push that changed the
  driver AND 191 lines of opcua ran only the smoke set and went green with opcua
  unbuilt. Stamps close that — opcua's files moved, so it has no stamp and runs.
  The membership rule is "the gate executes it", not "it lives in `scripts/`"
- `scripts/README.md`, `scripts/vm/**`, the generators → nothing; none is a gate
  step
- Root docs → no modules, but a `README.md` change still runs `check-catalog`,
  and a root `CHANGELOG.md` change still runs `check-changelog` (that file is
  the index of the per-module changelogs, so editing it is exactly how it goes
  out of step with them)

### Which modules run: stamps (2026-09-18)

The diff above decides which repo-wide CHECKS run. Which MODULES run is decided
by **stamps**: a module runs in a lane when it has no green stamp for that lane
at its current fingerprint.

- **Fingerprint** — `zig build module-fingerprints`. A hash of the module's own
  files (`.zig` as tokens without comments, so a comment or `zig fmt` changes
  nothing; prose files excluded), its `module_list` entry (`.netns` included),
  the machinery (`build.zig` minus `module_list` and minus its
  `// fingerprint-exempt: begin` … `end` regions, `build.zig.zon`,
  `force-pubfn-reach.zig` — NOT the driver scripts, see above), Zig's version,
  and the *interface* hash of every module in its dependency closure: that
  module's `src/` files and its `.deps` edges only (2026-11-09) — a module can
  import or embed nothing outside its root's directory, so a dependency's
  `tools/`, `example/` and data cannot change what a dependent compiles. So a
  change in `rsa/src` re-keys the 17 modules above it (`blindrsa`, `ssh`,
  `xmldsig`, `saml`, …) without any reverse-dependency pass, a change in
  `rsa/tools` re-keys `rsa` alone (before: keycodec's oracle-only fix re-keyed
  53 modules and timed out push CI 42629426408), and editing a comment re-keys
  nothing. Per-file hashes are not memoised on disk any more (Zig 0.17 gives a gate no cache root; the `zl-gates` tool is ReleaseSafe, measured 5.6 s for the whole tree on 2026-10-18) and only per process.
- **Dry run** — `ZIGLIBS_DRY_RUN=1`: every step prints what it would run and
  passes; selection, fingerprints and stamps are real, and the stamps carry
  `DRY` in the lane key so they never stand in for real ones. `ci.yml` has a
  switch for it at the top, for debugging the pipeline without paying the
  matrix; `auto-release.sh prepare` refuses to tag while it is on.
- **Exempt regions of `build.zig`** — knobs, the interop/live/bench/size-probe
  wiring and the repo gates: what no `test-<m>`, example or ctgrind harness is built
  from. An edit outside them re-keys all modules on every lane, so a new step or
  option goes inside one. Editing the machinery still re-keys everything, as it must.
- **A red run keeps what it proved** — `stamps_partial` reads `test-<m> success`
  from the build summary, `ctgrind_partial` the FAIL rows of a finished `--check`,
  `cmd_interop` each green batch and each green take as it happens. CI uploads those
  stamps from a red AND a cancelled lane (a job timeout is a cancellation) and saves
  the build tree from a red lane too, so a fix re-runs what is left, not the lane.
- **Lanes** — `ctgrind` has each module's pinned rows in its fingerprint, so a re-pin
  re-measures that module. `interop` keeps two stamps: `check-interop` compiled it
  (by fingerprint), and the anchor was re-taken (by fingerprint, ISO week, since a
  peer changes with no commit here, and the digest of that module's own peer lines in
  `ci-environment.sh` from `lib/interop-peer-keys.py`, so a pin bump re-takes only the
  programs that use it; a tag re-takes all). CI pins its `-Dcpu`, so the
  compile stamps key on the OS triple, not on whichever CPU the pool handed out.
- **Stamp** — `<module> TAB <lane> TAB <fingerprint> TAB <time>` in
  `.stamps.local.tsv` (gitignored, deliberately NOT in `.zig-cache`, which gets
  deleted by hand) or wherever `ZIGLIBS_STAMPS` points; CI carries each lane's
  file as an artifact (`ci-stamps.sh`). The lane is the command, its zig
  arguments minus the selecting ones (`-Dgroup`, `-Dmodule`), the arch and
  what `native` resolves to (`zig targets`: CPU model and features, kernel,
  glibc), since code picks paths by CPU feature. With a pinned `-Dcpu` -- CI's
  push lane uses `x86_64_v3+aes+pclmul`, because the runner pool mixes CPU models -- only
  the kernel and glibc part is keyed. Written only when the whole command passed. `ZIGLIBS_IGNORE_STAMPS=1` runs
  everything.
- **Why not a diff against a base** — a diff forgets: push A breaks X, push B
  touches Y, a diff from A tests only Y. A stamp for X was never written, so X
  runs until it passes.

`changed`, `modules`, `examples` and `build` are stamp-aware; `all` runs
everything and then stamps the `changed` lane for every module. `modules` and
`examples` also take `-Dgroup=<lib>` (repeatable; the module's primary lib,
`libs[0]`) — CI splits each lane into `crypto`, `net` and the rest with it.

## Network-namespace wrapping

Modules doing netlink writes are run under `unshare -rn` when it is available.
This is not just extra coverage: `zig build test-netlink` on a bare dev host
**fails outright**, because the host has enough ambient netlink access for the
write tests to attempt real changes that collide with host state. Inside a
namespace they are clean and green.

`icmp` and `traceroute` are deliberately **not** wrapped — a fresh namespace
starts with `lo` down, which turns their loopback tests from pass into failure.

## Reading the output

Skip reasons are silent by default, so **any stderr output means a real
problem**. Set `ZIG_LIBS_VERBOSE_SKIP=1` to see why something skipped; the skip
*count* is always in the summary either way.

## One run per checkout, and checks run to the end

**A second `test.sh` in the same checkout refuses to start** and names the run
holding it (`.zig-cache/test-sh.lock`, owner in `test-sh.lock.owner`). Two runs
on one `.zig-cache` load the host for each other and fail in ways that read as
module defects: on 2026-09-03 a backgrounded `all` believed dead ran beside its
replacement, and the pair "found" a load failure in `dns`, then in `http`.
`ZIGLIBS_WAIT_LOCK=1` queues behind the holder instead. Worktrees have their own
cache and lock.

**Modules whose tests bound measured time run alone.** `.timing = true` in
`build.zig`'s `module_list` (graph column 8) marks a module where some test
asserts an UPPER bound on wall-clock or CPU time, or on a ratio of two timings.
`run_modules` runs those one `zig build` each, after the parallel step, like the
`live` set (`tc` is also netns, so it runs alone inside `unshare -rn`). Beside 217
other test binaries such a bound is a load test: five full-gate attempts on
2026-09-15 each failed on a different module, almost none of them defective.
The flag is not in the fingerprint, so marking or unmarking a module does not
re-test it. A lower bound ("did not fire before 50 ms") or a bound on a count is
not a reason to set it.

**A check phase no longer stops at the first red check.** Inside `checks-fast`,
`checks`, the check block of `changed` and the check phase of `all`, a failing
step is recorded and the rest still run; the phase then lists every failure and
stops before any module is built. On 2026-09-15 stopping at the first one cost
two full-gate attempts to surface two defects, and a manual pass found five more
at once. The phases of `test.sh modules` and `test.sh examples` (the full CI
lanes) run to the end the same way since 2026-12-26: a lane that stopped at one
red module hid another one until the next full run. `changed` and `all` still
stop at the first red module step.

## Memory cap

`test.sh` re-execs itself inside **one** transient cgroup limited to
`ZIGLIBS_RUN_MEM_MAX` (default `20G`) and runs everything there. A run that
allocates without bound is then killed by **its own** cgroup — one red step with
exit 137 and an explicit message — instead of by the kernel's global OOM killer,
which picks its victim by `oom_score_adj` rather than by who filled memory.
Under an IDE that victim is the editor. Not hypothetical, twice over: a `test`
binary at 15.4 GB RSS killed the session here, and on 2026-08-22 an editor
window died with `global_oom` while the gate was mid-run.

**One cap for the run, not one per step, and the difference is the whole
point.** Each step used to get its own scope. That bounds a single runaway test
and cannot bound a run, for two reasons found the hard way:

- `--collect` destroys a step's scope when the step ends, and whatever it left
  in tmpfs is **reparented to the uncapped user slice**. Charges accumulate
  across steps while every individual step stays politely under its limit.
- `/tmp` is tmpfs on a desktop — RAM, evictable only to swap — and `step()`
  captures every command's stdout and stderr into `mktemp` files. A full run's
  logs are gigabytes of it. The 2026-08-22 crash was 15.7 GB of shmem against
  511 MB of swap, `all_unreclaimable? yes`, with the sum of every process's RSS
  only 9 GB. Nothing on the machine looked large; the memory was in files.

`test.sh` therefore also points `TMPDIR` at `.zig-cache/gate-tmp` (on disk)
whenever `TMPDIR` is unset or names a **tmpfs/ramfs**, so step logs never occupy
RAM at all. The test is the filesystem, not the path: it once compared `TMPDIR`
to the literal `/tmp`, which misses `/tmp/<anything>/<session>` — the shape a
tool that gives each session its own scratch directory produces. Set `TMPDIR`
to a disk-backed directory to override.

A cap bounds the run; it cannot bound the machine. Measured 2026-08-23: a full
run peaked at 4.5 GB against a 20 GB cap and the kernel still fired a **global**
oom-kill, because other processes had filled RAM. `test.sh` warns before
starting when under a quarter of memory is available; `ZIGLIBS_MEM_QUIET=1`
silences it.

Verify the cap rather than trusting it: `ZIGLIBS_RUN_MEM_MAX` set absurdly low
must produce exit 137, and a *warm* cache is not a test — a fully cached
`zig build` allocates almost nothing and sails under a 150 MB cap. Force real
work (`--cache-dir` to a fresh directory) or you are measuring nothing.

The `12G` default is measured: a full `zig build test` across every module
peaks at **4.1 GiB** for the whole parallel build, and the largest individual
test binary is 115 MB. That leaves roughly 3x headroom over a legitimate full
run while still stopping a runaway an order of magnitude smaller than the one
that caused the crash.

    ZIGLIBS_RUN_MEM_MAX=28G scripts/test.sh all   # raise it
    ZIGLIBS_RUN_MEM_MAX=off scripts/test.sh       # disable the whole-run scope

`ZIGLIBS_MEM_MAX` (default `12G`) still exists and still wraps each command —
but only when the run is NOT already inside the whole-run scope, since a
transient scope cannot spawn another. It is what `scripts/lib/capped` uses. Two names for two meanings, kept
separate so raising one cannot silently mean the other.

For anything that bypasses the driver — a bare `zig build test-<module>` while
iterating — use the same cap through `scripts/lib/capped`:

    scripts/lib/capped zig build test-yaml --summary all

### ⛔ The cap does not reach across a pipe — use `scripts/modtest`

`capped CMD | tail -20` caps `CMD` and nothing else. The reader is a child of
the CALLING shell, and under an IDE that shell lives in the **editor's** cgroup.
So the cap bounds the half that was never the problem, while the half that
accumulates sits in the one scope whose death takes the editor with it.

Measured here on 2026-09-10, during the A1 fix campaign. An agent hand-built a
mutant of one module file and ran it the only way it had — neither a lane nor
capped:

    $ZIG test /tmp/…/mac_mutant.zig 2>&1 | tail -20

83 seconds later `tail` held **19.4 GB** of anonymous memory (31 GB of RAM,
512 MB of swap). The kernel fired a *global* oom-kill, took `tail`, and because
that task was inside `app-code-*.scope`, systemd tore the whole VS Code scope
down with it — `Failed with result 'oom-kill'`, 20.2 G peak. The editor died;
no capped `zig` process was anywhere near its limit.

Three things were wrong at once, and `modtest` closes all three:

- the compiler ran **outside** the cap (`zig test FILE` is not a build lane, so
  nobody wrapped it) → `scripts/modtest --file FILE` gives one-file probes a
  lane of their own. ⭐ A rule agents cannot follow without a tool is a rule
  that gets bypassed;
- the output went **into a reader the cap could not cover** → output is
  redirected to `.zig-cache/modtest/<name>.log` and bounded by `head -c`
  (O(1) memory), never piped into `tail`/`cat`/`grep`;
- `tail -N` is only bounded when the producer emits newlines; a runaway mutant
  is not obliged to → a byte budget plus a wall-clock `timeout`, and hitting
  either is reported as a finding rather than as a detail.

      scripts/modtest yaml                     # zig build test-yaml
      scripts/modtest yaml -Doptimize=ReleaseFast
      scripts/modtest yaml --llvm              # official Zig, also where zig-fast would run
      scripts/modtest --file .zig-cache/probe/mutant.zig
      scripts/modtest yaml --fuzz=200K         # coverage-guided fuzz, see below
      scripts/modtest yaml --fresh             # run even if the run step is cached
      YAML_FUZZ=200000 scripts/modtest yaml    # a *_FUZZ* variable implies --fresh

⛔ **A cached run step ran nothing.** Its key holds neither inherited environment
variables nor the namespace, so `X_FUZZ=N scripts/modtest <m>` and
`unshare -rn zig build test-<m>` used to pass with no test executed (2026-11-03). A
`*_FUZZ*` variable now forces a fresh run in `modtest` (`ZIGLIBS_FUZZ_*` belong to
`--fuzz` and do not), a lane served from cache ends with a warning, and a direct call
takes `-Dfresh-run`: `unshare -rn zig build test-<m> -Dfresh-run --summary all`. Other
variables a test reads need `--fresh` by hand.

#### `--fuzz` — a fuzz run that cannot report "clean" over nothing

`scripts/modtest <m> --fuzz[=N]` runs `zig build test-<m> --release=safe
--fuzz=N` inside the same cap, byte budget, watchdog and cgroup sweep (default
wall limit 600 s, one fuzz run per machine via a lock in `$XDG_RUNTIME_DIR`).
The limited form never starts the web UI; bare `--fuzz` is rewritten to
`--fuzz=$ZIGLIBS_FUZZ_ITERS` and `--webui`/`--watch` are refused. The verdict is
built from evidence zig cannot misreport, because zig 0.16.0 **exits 0 when a
fuzz test crashes** (see `fuzz-sweep.sh`; measured on 0.16.0, not re-verified on 0.17.0 — the verdict does not depend on it):

| verdict | exit | evidence |
|---|---|---|
| FINDING | 10 | `input saved to` in the log, or `.zig-cache/f/crash` changed; input copied to `.zig-cache/modtest/<m>.fuzz-crash` |
| HANG | 124 | wall limit expired |
| NEVER-FUZZED | 11 | no coverage map in `.zig-cache/v/` advanced |
| FAILED | zig's | compile error / ordinary test failure |
| INSTRUMENT | 14 | `fuzz-coverage.py` failed |
| INCOMPLETE | 12 | runs < 90 % of harnesses × N |
| REACH-MISS | 13 | a `ZIGLIBS_FUZZ_REACH` item was not executed |
| clean | 0 | none of the above |

Run counts come from the coverage map the fuzzed process writes, not from the
FUZZING REPORT — that report prints one block per test *executable* and names
only its first fuzz test, so a module with three harnesses looks like one ran.
`scripts/lib/fuzz-coverage.py` resolves the map's seen PCs with `addr2line -f -i`
against the executable whose `__sancov_pcs1` section matches the map byte for
byte, and prints per-file coverage for `modules/<m>/src/`.

`ZIGLIBS_FUZZ_REACH` turns "the harness can get there" into a measured claim:
`file.zig:LINE`, `file.zig:A-B` or `fn:NAME-SUBSTRING`, comma-separated, each
reported HIT / MISS / NO-PC. ⚠ In ReleaseSafe a switch arm or a call line often
has **no PC of its own** (NO-PC is "the instrument cannot see this line", not
"not executed"); generic instantiations are told apart by function name, which
Zig spells with the type, e.g. `fn:Decoded(conformance.Presence)`.
⛔ And a HIT on a `return error.X;` line is **not** evidence that the return
ran: LLVM shares error-return blocks, so the PC addr2line attributes to that
line is also taken by other paths. Measured on `ethfrag` 2026-09-15 —
`root.zig:519` (`return error.TooManyFragments`) stayed HIT in a mutant whose
64-step script cannot reach the 1000-fragment cap. To measure a guard, route it
through a `noinline` marker function in a temporary mutant and reach it by
`fn:`; prove the instrument with a RED mutant where the guard cannot fire.

Self-checked 2026-09-15: a netconf harness mutated to return
`error.PlantedFuzzFinding` when `input[0] == 0xDE` → FINDING, exit 10 after
77 562 runs, zig itself exited 0; `-Dtest-filter` selecting no fuzz test →
NEVER-FUZZED, exit 11; a same-shaped `Decoded(conformance.Drops)` the protobuf
harness never selects → MISS while its five selectable siblings HIT. ⚠ The
first mutant hid its return behind THREE nested byte compares and was not found
in 605 129 runs although the map shows the fuzzer reached the third compare —
a limit of the 0.16 fuzzer's search, worth remembering before calling a deep
path "fuzzed".

⛔ Probe files belong in `.zig-cache/probe/`, not in a scratch directory under
`/tmp`: tmpfs is RAM, so a mutant that writes without bound fills memory whether
or not anything reads it.

Verified three ways, as a new gate must be: a deployed runaway (`while (true)
std.debug.print`) is contained at the byte budget and reported (8 MB log, exit
124, machine flat); a healthy lane stays green (`l2disco` 61/61, 194 B); and a
lane that runs nothing exits **1**, not 0 (`test-nosuchmodule`).

The cap needs cgroup v2 with the `memory` controller delegated to the user
manager (any modern systemd). It is probed for, not assumed, and degrades to a
plain exec on macOS, non-systemd Linux and containers without delegation.

### ⛔⛔ Two more holes in the same lane, found 2026-09-10 evening

**A `timeout` bounds the process it started, not what that process spawned.**
A `yaml` test binary outlived its build by **2 h 52 min** at 99.5% of one core,
532 MB RSS, zero bytes read or written — the shape neither a memory cap nor a
byte budget can see, because it neither allocates nor prints. Its parent had
been reaped, so it showed up reparented to `systemd --user`; and since a
`systemd-run --scope` lives as long as *any* task in it, the scope never tore
down either. The cap went on applying to a process nobody was waiting for.

**And a reaper that runs after the pipeline is not enough**, because the stray
inherits the pipe's write end: `head` never sees EOF and the pipeline never
returns. Reproduced deliberately with a forked probe — `zig test` was killed at
its limit, `head -c 256M` was still blocked seven minutes later, and killing the
stray by hand let the pipeline finish instantly. So `modtest` now runs a
**watchdog** that sweeps its own cgroup once the limit plus a grace period is
past. Sweeping the *cgroup* rather than the process group is what makes it work
regardless of who reparented the stray.

### ⛔⛔⛔ And the alarms had been mute all along

The same evening, this line was found at the top of `modtest`:

```bash
exec 9>>"$log.lock" 2>/dev/null || true      # ⛔ WRONG
```

An `exec` with redirections and **no command** applies them to *the shell*, not
to that one statement. So from the morning that `flock` was added until it was
caught, **every `⛔` the script printed went to `/dev/null`** — the timeout
warning, the byte-budget warning, the lock message, all of it. Exit codes were
the only thing still speaking. The fix is a brace group, which scopes the
redirect and leaves the shell's own stderr alone:

```bash
{ exec 9>>"$log.lock"; } 2>/dev/null || true
```

⭐ Worth generalising: a tool whose warnings are silently discarded looks exactly
like a tool with nothing to warn about.

Verified with the three checks this directory requires: a deployed runaway is
contained (a probe that forks a child outliving the test — swept at the limit,
loud warning, no survivor), a healthy lane is green (`l2disco` 64/64, exit 0),
and a lane that runs nothing exits **1**, not 0.

## Optimization modes

Compute-heavy modules (pairings, hash-based signatures, FHE, scrypt, RSA) build
at ReleaseSafe when Debug is requested — same safety checks, a fraction of the
wall clock, since they are the suite's critical path. `-Dstrict-debug` forces
real Debug (no CI lane uses it since 2026-09-29).

Every compile step uses the LLVM backend unless `-Dselfhosted` is passed; the
self-hosted backend is for the edit loop only and no lane uses it. CI runs the
push lane (`changed`, default mode) on every push and the `ReleaseSafe` and
`ReleaseFast` full lanes on a tag or `workflow_dispatch`.

**ReleaseFast-only tests: on request only in `changed` (2026-10-08, cut back
2026-10-10).** A dead-stack probe skips in Debug and ReleaseSafe (both fill
`undefined`). From 2026-10-08 `changed` re-ran, after the module step, the whole
suite of every module in its set holding such a skip (`RF_ONLY_RE` in `test.sh`)
with `-Doptimize=ReleaseFast`. The dead-stack sweep put probes in ~50 modules and
that second build became 19 minutes of a 51-minute push run, so it is off unless
`ZIGLIBS_RF_ONLY=1` (owner: the push lane is a ≤ 5-minute loop). The ReleaseFast
full lane runs every probe on a tag or dispatch. After touching a module with a
probe, run `scripts/modtest <m> -Doptimize=ReleaseFast` yourself.

**What a push is for (owner, 2026-10-10): a consistency check in ≤ 5 minutes —
everything else belongs to the tag.** CI's push lane runs `test.sh checks-fast`
(fmt, catalog and its tables incl. the grade gate, changelog, package, licences,
~16 s) and `test.sh build` (every module of its shard with no green `build` stamp
compiled with its test binary and example, running nothing), and compiles the
example apps without running them. Module tests, running examples and apps, the
optimized modes, arm64, interop, ctgrind and the wide checks run on a tag or
`workflow_dispatch`. Locally: `scripts/modtest <m>` for what you touched.

**`changed`, when you run it yourself, keeps its own budget knobs.** Push runs had grown
to 37–105 minutes. What keeps `changed` inside it:
`fingerprint_exempt` (a repo check's code is not machinery, so editing one
re-keys nothing — `fingerprint-exempt.py`); whole-tree checks only with
`ZIGLIBS_WIDE_CHECKS=1`; `scripts/checks/*.tsv` and `*-baseline.txt` are data,
not harness; `PUSH_DEFERRED` modules (threshold_ecdsa, about 7 minutes since
dkg merged into it on 2026-12-07) run on the full lanes, or with `ZIGLIBS_RUN_DEFERRED=1`; and
`ZIGLIBS_SPLIT=k/n` lets CI spread one primary lib over several jobs
(crypto and rest run as two each). A job over the 15-minute cap is a design
regression to fix, not a cap to raise.

## Privileged tests

`scripts/test.sh vm` (and `scripts/vm/run.sh <module> [platform]`) runs a
module inside a disposable VM, where tests gated on real root actually
execute instead of skipping. That is not a formality — the `tc` action-table
bug in `modules/tc` was invisible for as long as its test skipped. See
[vm/README.md](vm/README.md).

## Dark tests

A test that never runs has no symptom. Zig collects tests only from the files it
**analyses**, so a source reachable only through a `pub const conn =
@import("conn.zig");` re-export contributes nothing to the test binary — no
failure, no skip, no warning, and the suite total agrees with itself because it
is computed from what ran. `websocket` once shipped running **zero** of its 52
tests, one of which did not even compile; `ratelimit` reported `18/18 passed`,
exit 0, with `conn.zig`'s whole suite absent.

`scripts/lib/dark-tests.sh` compares, per module, the number of `^test ` blocks in
`modules/<m>/src/**/*.zig` against the `(N total)` field of that module's
run-test line in `--summary all`, and requires them to be **equal**.

`scripts/modtest <m>` runs the same comparison on its own log after an
unfiltered, uncached run (since 2026-12-13): eleven enip tests had been dark
through two green local runs, because only the lanes of `scripts/test.sh` that
run module tests called this script.

Two details are the whole check:

- **`(N total)`, not the pass count.** `run test 38 pass 3 skipped (41 total)` —
  the pass count is smaller than the declared count for any module with skips,
  so reading it makes every such module look short and hides a real dark file in
  that noise. `(N total)` is the number of test declarations the binary was
  built from, which is exactly what the disk count predicts.
- **Equality, not a ratio.** The earlier version only failed at zero and merely
  *reported* `ran < disk/2`. `ratelimit` had 21 on disk and 18 running — nowhere
  near half — so the shape that motivated the check would have passed it.

`^test ` is an **exact** count here, not an upper bound: Zig has no block
comments, a `//` comment cannot begin with `test` at column 0, every line of a
multi-line string starts with `\\`, test declarations are container-level and
`zig fmt` puts those at column 0, and the gate runs `zig fmt --check` over
`modules`. Verified across the tree: no indented `test "` / `test {` exists. The
count is **recursive** — `modules/protobuf/src/testdata/golden_bytes.zig` is
`@import`ed by `golden_test.zig` and is as much part of the compilation as any
top-level file. An aggregator `test { _ = conn; }` is itself a test: it is
counted on disk and it runs, so it appears on both sides and cancels.

A module that legitimately owns `.zig` sources its own compilation never
analyses gets an explicit row in the script's `DECLARED_EXEMPT`, with the count
and a written reason. That table is **empty**, and that is a measurement: as of
2026-08-11 every module in the collection satisfied declared == `(N total)`
exactly. Modules have been added since; the gate recomputes live, so a green run
is the current claim and that date is only when the table was last complete.

### What it costs

Nothing in the gate. Zig does **not** cache test *run* steps — the same
multi-module `zig build … --summary all` takes the same 13.3 s twice in a row,
`compile test … cached` on both — so re-running the suites to count their tests
would roughly double `scripts/test.sh all`. Instead the driver passes
`--summary all` to the run it was already making, keeps that output, and hands
it to `scripts/lib/dark-tests.sh --summary <file>`, which builds nothing.

    zig build check-dark-tests                     # standalone: builds+runs everything
    zig build check-dark-tests -Ddark-module=http  # …or just one module
    scripts/lib/dark-tests.sh ratelimit                # same thing without the build step

The standalone forms pay for a full suite run, because they have no summary to
read. Use them outside the driver; inside it the check is already running.

`-Dtest-filter` compiles a subset on purpose, so the driver **skips** the check
(loudly) rather than reporting a phantom shortfall.

## Constant-time harnesses (ctgrind)

`scripts/checks/ctgrind.sh [module ...]` runs every committed
`modules/<m>/src/ctgrind_harness.zig` under `valgrind --tool=memcheck` and
prints a control table. A harness marks a secret `MAKE_MEM_UNDEFINED`, drives
it through the code whose constant-time property that module's `SPEC.md`
claims, and formats the result through a deliberately non-constant-time
printer as a propagation witness.

    scripts/checks/ctgrind.sh                    # every module with a harness
    scripts/checks/ctgrind.sh ed448              # just this one
    scripts/checks/ctgrind.sh --stacks ecvrf     # …and dump each row's memcheck log
    scripts/checks/ctgrind.sh --pattern 'root[.]zig' ecvrf   # re-attribute the in-file column
    scripts/checks/ctgrind.sh --check            # compare against scripts/checks/ctgrind-expected.tsv

Needs `valgrind` on PATH. Not part of `zig build test`: a memcheck context
count is valgrind's own verdict, not something a Zig test can assert on.

**⭐ Who runs it: `scripts/test.sh ctgrind`, and the CI lane of the same name.**
Tag/dispatch only, like `interop`, and it needs
`scripts/lib/ci-environment.sh ctgrind` to install valgrind. It FAILS rather than
skips without it — a lane whose only purpose is the measurement must not report
green for not having taken it. Measured 310 s warm for all 8 modules and all 20
rows (2026-09; on 2026-10-18 the lane covers 84 modules and 254 rows and took 2926 s on 0.16 — the 0.17 `--check` is green, see `ctgrind-expected.tsv`).

⛔ **`zig build check-ctgrind` is NOT this.** It compiles every harness as a rot
guard and takes no measurement, deliberately, so that `zig build test` passes on
a host with no valgrind. That is right — but until 2026-09-08 it was the *only*
ctgrind thing in any lane, so 20 pinned constant-time rows across 8 crypto
modules were verified by nothing at all. A harness can build perfectly and
report a leak, and nobody would have known. Audit finding R14 item 1.

⚠ **An expected row that was not measured now FAILS a full `--check`.** It used
to be skipped unconditionally, which was correct for a named subset
(`ctgrind.sh chachapoly --check`) and a hole everywhere else: the module list is
derived from the tree, so deleting or renaming
`modules/<m>/src/ctgrind_harness.zig` dropped the module out of the run and
every one of its pinned rows with it, and `--check` printed OK. Measured by
hiding `ecvrf`'s harness — 7 modules instead of 8, `ecvrf` absent from the
table, exit 0. A pinned claim nobody measures is worse than no claim.

**⛔ Nothing measured under valgrind may be a Debug build — this is a repo-wide
rule, not a ctgrind detail.** Zig 0.16 compiles Debug with the self-hosted
x86_64 backend (Debug is the only optimize mode where that backend is the
default; measured on 0.16, not re-measured on 0.17.0), and valgrind's DWARF reader cannot parse the `.debug_line` it emits.
Measured 2026-09-08 on a ten-line program with **no inline asm and no
`std.valgrind` call at all**: `-fno-llvm` 35 159 `Badly formed extended line op`
warnings, `-fllvm` **0**. It is a property of the backend and not of the mode —
forced with `-fno-llvm` the release modes break identically (ReleaseSafe 48 395,
ReleaseFast 37 369) and are clean only because LLVM is their default.

What it costs a measurement, same harness and target, frames carrying
`(file:line)`: `ReleaseFast` 36/36 · `ReleaseSafe` 2054/2054 · `Debug`
**904/2130 (42.4 %)** — and of the Debug frames that do resolve, **51 of 60
carry the wrong line number** (checked against `llvm-symbolizer`; the file is
right 60 of 60). So a Debug run under valgrind does not merely lose attribution,
it reports attribution that is wrong, and a context whose pattern-bearing frames
all lost their line info lands in `unattr` and fails a row for a reason that has
nothing to do with the code. `chachapoly` carried such a row from 2026-09-02
(recorded KNOWN RED) until 2026-09-08, when the same expectation passed on the
same tree; it is gone now, and `chachapoly`'s `ReleaseSafe` row makes the same
point.

⚠ **Do not diagnose this by counting warnings on a quiet run.** Valgrind reads
line information LAZILY — only when it first has to symbolize a frame — so a
binary that reports no errors never opens the table and prints **0 warnings
however broken it is**. Force symbolization first (`-lc` plus a deliberately
leaked `std.c.malloc` and `--leak-check=full`), or the zero means nothing. Two
other readers are no help here either: binutils `addr2line` and `eu-addr2line`
cannot read Zig's tables at all, and `llvm-dwarfdump --verify --debug-line`
reports **0 errors** on a binary valgrind cannot parse — the table is not
invalid, valgrind's DWARF2-era reader just does not handle what the self-hosted
backend emits. `llvm-symbolizer` is the oracle that works.

**Every (mode, target) triple is three rows, never one.** The claim, an
UNTAINTED negative control, and a build without `-fvalgrind`. The last one is
not decoration: `std.valgrind.doClientRequest` opens with
`if (!builtin.valgrind_support) return default;`, and the release optimize
modes turn that flag off, so a ReleaseFast binary built **without the switch**
is a silent no-op under valgrind and reports a clean `0 errors` whatever the
code does. A ctgrind claim that does not state its **mode**, its **switch** and
its **context count** is therefore unfalsifiable — indistinguishable from a
measurement that never happened. Seven modules carried a harness when this was written (2026-09; 84 today); five of
them carried exactly such a claim (one with a seven-row table) before these
harnesses existed, and `k256` + `montint` carried claims with **no** numbers at
all — only disassembly read once by hand.

The `--pattern` flag exists so that an attribution written in a `SPEC.md`
("these three contexts are all in `encodeToCurve`", "none are in `ct25519`'s
ladder") can be re-checked rather than believed.

**The three buckets, and what makes one a witness.** Every context memcheck
reports is filed as `in-file` (the stack names a file this row's PATTERN is
about), `witness` (the harness printing its own result — the proof that the
taint propagated at all), or `unattr` (anything else, always a `--check`
failure). Until 2026-09-16 the middle bucket meant "a formatting file appears
SOMEWHERE in the stack", and no column pins its count, so any leak whose stack
happened to carry a formatter frame was swallowed with every number unchanged:
a `format` callback, or module code outside PATTERN that hex-formats a secret.
It is now the SHAPE of the stack — formatting and stderr-plumbing frames, each
with a real source line, down to the harness frame, and nothing but harness and
`start.zig` below it. Re-run over a full 378-row measurement it reclassifies
nothing, so the change is what it catches, not what it moves.

⚠ The harness frame is recognised by FUNCTION name, not by file. A fully
inlined `main` is reported at the merged frame's file, which is some other
file entirely: measured `main (root.zig:0)` on `bolt3` and
`ctgrind_harness.main (Threaded.zig:0)` on `opaque` in the same run. For the
same reason a plumbing frame is only accepted with a real line number — a
module function inlined into the print and reported at `Writer.zig:0` is not
std, and must not pass as std.

`scripts/checks/ctgrind.sh --self-test` runs that classifier against 23 recorded
paragraphs (real memcheck output, no valgrind, no build, milliseconds), and
every measurement runs it first. The rule that decides what every number here
means is itself text processing, so it is cheap to test and expensive to leave
untested.

**A green `--check` does not mean every constant-time claim holds.** It means
every recorded number still reads the way it read when it was taken. When a
measurement finds a real DEFECT, the convention is to record the defective count
here anyway, marked DEFECT in the comment above the row: the alternative is a
defect nothing tracks, and a row that goes red when the leak is *fixed* is how
the fix gets noticed. That is exactly how it went for `montint` at
`L < asm_min_limbs` — recorded at 7 and 5 on 2026-08-13, fixed the same day,
re-measured 0 and 0 (`modules/montint/SPEC.md`). No DEFECT rows are outstanding
today.

The montint fix is also the sharpest warning this file can give about reading
generated code instead of measuring it. The obvious structural repair — rewriting
the masked select into the sibling asm core's provably-clean two-pass form —
moved the counts by **exactly zero**, in both targets. Only an explicit
optimization barrier on the mask worked. A fix that looks right in the source is
not a fix until `--check` says so.

One trap when adding a harness or a positive control: an injected leak can make
the reported TOTAL go **down**, because memcheck resolves the branch and the
taint stops propagating to the downstream witness. "The count went up" is
therefore the wrong pass criterion; "a new context appeared at the mutated
location" is the right one. Both were observed while building the `k256`
harness.

### What keeps them from rotting

`zig build check-ctgrind` compiles every harness with `-fvalgrind`. It runs
**no** valgrind, so the gate never depends on that tool being installed and
never pays for a memcheck run. Semantic analysis only — the build system elides
the binary because nothing asks for it — so a warm run is ~0.1 s. It catches
the rot mode that actually happens: a harness that stops compiling because the
module's API moved, leaving the `SPEC.md` table it backs as an unfalsifiable
claim again. Verified by renaming a function the `ecvrf` harness calls: the
step failed, exit 1.

It is an **explicit `step` in all three of this driver's paths** (`all`,
`changed`, and the harness smoke set), not only a dependency of
`zig build test`. That distinction is the whole difference between a check and
a decoration: this driver never runs `zig build test` — it runs `test-<module>`
per module — so anything hung off the aggregate step alone would never execute
in the gate. `-fvalgrind` is forced on for the check even though it emits
nothing: the client-request bodies sit behind a comptime
`builtin.valgrind_support` branch, so a check built without the switch would
leave the taint calls unanalysed and would not notice a harness that had
stopped compiling against them.

`scripts/checks/ctgrind.sh --check` catches the other direction — the code growing a
secret-dependent branch. It asserts what the claims actually rest on, not the
raw totals: every untainted control is 0, every no-`-fvalgrind` trap is 0, each
claim row's in-file count matches `scripts/checks/ctgrind-expected.tsv`, and each
claim row's total is non-zero so a propagation witness demonstrably fired.
Totals are deliberately *not* diffed — they include the harness's own hex
formatter and std internals, so pinning them would go red on a compiler upgrade
for a reason that says nothing about the module, and a check that reds for the
wrong reason gets muted. Verified by re-introducing a variable-time
`if (nibble != 0)` table lookup in `ed448`'s `Point.mul`: `--check` reported
both affected rows and exited 1.

**What neither catches:** nothing compares a `SPEC.md` table against
`ctgrind-expected.tsv`, so prose and expectation can still drift apart if
someone edits one and not the other; and `--check` needs valgrind and a human
(or a lane that has it) to run it — it is not in the gate, by design.

### BINSEC — the division ctgrind cannot see

`scripts/checks/binsec.sh [target ...]` (about 40 s, needs podman) runs BINSEC's
`-checkct` over the functions exported by `scripts/checks/binsec_harness.zig`,
built ReleaseFast and ReleaseSmall for baseline x86-64. Two differences from
ctgrind:

- **It reports a division with a secret operand.** `div` takes a time that
  depends on its operands on many CPUs, and memcheck says nothing about it. The
  ones found so far (2026-12-28: falcon's `mulq` and `powq`, `base58.encodeSecret`,
  `otp`) were a `%` by a constant, a multiplication in ReleaseFast and a `div` in
  ReleaseSmall. `scripts/checks/ct-divisions.py <module>` lists the candidates.
- **Its verdict holds for every value of the secret** at the harness's lengths,
  not for the one input that was run.

It does not replace ctgrind: it holds only small functions (X25519 ran out of
3 GB) and does not model AES-NI, `pclmulqdq` or CPUID, so only the portable paths
are covered. Three `neg_` targets leak on purpose and must be found insecure.
Run it after changing a function it covers, or the compiler version.

## Standards citations

`scripts/gen/check-citations.py [module ...]` fetches the RFC/BIP/BOLT/W3C text
behind a quoted standards citation in `modules/**` and reports each one
VERIFIED, MISMATCH, UNFETCHABLE or UNCHECKED — a fabricated citation is worse
than a missing one, since nothing prompts a reader to doubt it. Needs network on
first run; caches into `${XDG_CACHE_HOME:-~/.cache}/zig-libs-citations`, never
into the repo.

It is a triage aid, not a gate. Extraction is regex-based, so a large share of
a full-repo run is MISMATCH — ordinary prose sitting near a standards token,
not wrong citations. Read the `file:line` before believing one. UNFETCHABLE is
never a pass: those claims are simply unchecked.

### ⛔ NOT WIRED INTO ANY LANE, and that is decided (2026-09-09)

The question was raised by the A1 audit as R13 and answered by the owner: this
is an AUDIT instrument, not a test. A citation does not rot between two commits
the way code does — it rots over the years, and the moment to re-derive them is
when someone is auditing the module, not on every push.

Two things follow, and both are the reason to write this down rather than leave
the next reader to re-open it:

  - **It would need the network in a lane.** On 2026-09-09 this repository spent
    a session taking exactly that dependency OUT: `dns` had seven tests against
    real resolvers whose skip narration turned a slow lookup into a FAIL across
    217 modules (`modules/dns/tools/live.zig` is where they went). Adding a
    checker that fetches 143 documents would put it straight back.
  - **The proposal that came with the finding was sound and is still on the
    table if this is ever revisited**: freeze today's verdicts into a
    `citations-expected.tsv` and fail only on a NEW mismatch, the shape
    `portable-known-failures.tsv` already uses. It was not rejected on merit;
    it was not needed.

### Two extractor fixes, measured (2026-09-09)

Both are about the same failure: `QUOTE` pairs `"` characters sequentially
across a joined block, so wherever quotes mark LITERAL TOKENS rather than
quotation, the closing quote of one pairs with the opening quote of the next
and the text between them is reported as a citation.

  - **Fenced code was read as prose.** `blocks()` treated a ``` line as a block
    SEPARATOR rather than a toggle, so every fenced example became an ordinary
    paragraph — in `.md` and equally in `.zig`, whose doc comments fence their
    examples the same way. Cost: 35 claims, 28 of them MISMATCH.
  - **A claim that begins or ends mid-syntax is not a quotation.** No standard's
    sentence starts with `)` or `,` or ends with `(`. Cost: 104 claims, 97 of
    them MISMATCH.

⭐ Together they took MISMATCH from **499 to 374** and VERIFIED from 400 to 396.
The five lost VERIFIED are listed in the commit and every one is the same
artifact — a fragment of ABNF or pseudocode lying between two quoted literals,
which passed only because the whole block really is in the RFC. A coincidental
pass is precisely what VERIFIED cannot distinguish from a real one, so those
were never checks.

### ⛔ UNCHECKED, and why it used to be a PASS (fixed 2026-09-09)

A quote is split on ellipses and `[...]` editorial insertions, and only
fragments of four words or more are searched for — shorter runs match almost
anything. When a quote is short, or is mostly ellipsis, nothing survives that
filter, and `verify()` then returned **VERIFIED having compared zero characters
against the document**. A pass by construction, in the one tool built because an
unfounded claim is worse than a missing one.

Measured A/B on the same tree the day it was fixed: **410 VERIFIED before, 400
after, with 10 UNCHECKED**. Only MISMATCH sets a non-zero exit status; UNCHECKED
is a gap in coverage rather than a defect in the tree, and naming it is the
entire point.

⭐ What the ten turned out to be is worth knowing, because it says more about the
EXTRACTOR than about the citations: seven are not citations at all but code and
prose the regex mis-picked (`` ` prefix), NOT std's ``,
`` _ = try whois.arinIpQuery(&qbuf, ``, `` : the incomplete group ``). Three are
genuine quotes that are mostly ellipsis and cannot be checked as written
(`kex: ... cipher: ... MAC: ...`, `interpret ... as little-endian ... mod q`).
That ratio is the same precision problem behind the MISMATCH count, and it is
why tightening extraction is the step AFTER this one, not before it.

**Whole-repo run, 2026-09-09: 956 citations — 400 VERIFIED, 499 MISMATCH, 47
UNFETCHABLE, 10 UNCHECKED.** (2026-09-06, before UNCHECKED existed: 933
citations, 404 VERIFIED, 487 MISMATCH, 42 UNFETCHABLE, 4.3 s warm.) Before the same day it reported **12189** of them in
49.9 s, because the walk skipped `.git`, `.zig-cache` and `zig-out` but not
`zig-pkg` — and this collection's `example-apps/` depend on this collection, so
the tree holds twelve complete extra copies of `modules/` (a root `zig-pkg`
with seven package hashes, plus one per app). 6887 of those claims — 56% — were
the same source lines read again out of a checkout nobody edits, and each was
fetched against as well.

Hand-checked spot samples from that run, so the MISMATCH column is not read as
pure noise: `modules/mls/src/group.zig:3017` attributes "Verify that the group's
protocol version and cipher suite are ones this client supports" to RFC 9420
§12.4.3.1's *first joiner bullet* — that bullet begins "Identify an entry in the
secrets array", and the quoted sentence is in no part of the RFC (the substance
is real but lives in §7.3, which §12.4.3.1 reaches only by reference);
`:3034` does the same for a "third tree-integrity bullet". `modules/jwe/src/root.zig:740`
quotes RFC 7518 §4.8.1.1 as "A minimum salt length of 8 octets MUST be used",
where the clause says "A Salt Input value containing 8 or more octets MUST be
used" — and the PBKDF2 salt is `UTF8(Alg) || 0x00 || Salt Input`, so the two
sentences do not bound the same quantity. On the other side,
`modules/spake2plus/src/root.zig:286` is a FALSE positive: its quote is verbatim,
but the RFC wraps `little-`/`endian` across a line and `norm()` does not rejoin
a hyphen at a line break. Measured: rejoining them clears exactly 3 of the 487.

## ⛔ Fuzzing does not happen in the standing gate, and the numbers say how much

Measured 2026-09-03, during the `xmlenc` drift re-audit, which found its length
bounds deletable with the suite green and traced it here.

`std.testing.fuzz(ctx, f, opts)` behaves differently depending on how the test
binary was built. Outside `--fuzz` mode — which is every ordinary `zig build
test-<m>`, every `scripts/test.sh` run and every CI job — Zig's test runner
(`lib/compiler/test_runner.zig`) runs the harness on `opts.corpus` and then on
**one** empty-string smoke input:

```zig
// When the unit test executable is not built in fuzz mode, only run the
// provided corpus.
for (options.corpus) |input| { … }
// In case there is no provided corpus, also use an empty string as a smoke test.
var smith: testing.Smith = .{ .in = "" };
```

So a harness declared as `std.testing.fuzz({}, f, .{})` — an EMPTY corpus —
executes **exactly one input** in the lane that runs. It is a compile check, not
coverage, and its test name asserts a property nothing checked.

**203 of the repo's 226 harnesses are declared that way.** The 23 that are not
pass a `.corpus`, and those entries do get replayed as ordinary regression inputs
on every run — which is what a corpus is for and why it is worth adding.

Three things compound it, and none of them is a bug in isolation:

- `zig build check-fuzz` verifies a module **has** a harness. It cannot know
  whether the harness ever explores anything, and its message ("obligated,
  covered, exempt") reads as coverage.
- `scripts/test.sh` runs `check-fuzz` and never `fuzz-sweep.sh`.
- `.github/workflows/ci.yml` contains no fuzz step at all.
- ⚠ **`zig build --fuzz` compiles in the Release modes and NOT in Debug.**
  Measured on Zig 0.16.0 (not re-measured on 0.17.0), same module, one variable:

  ```
  $ zig build test-lnwire                --fuzz=20 ; echo $?    # Debug
  1
  $ zig build test-lnwire --release=safe --fuzz=20 ; echo $?
  0
  $ zig build test-lnwire --release=fast --fuzz=20 ; echo $?
  0
  ```

  The Debug failure is inside std's own runner and has nothing to do with the
  module:

  ```
  lib/compiler/test_runner.zig:566:55: error: expected type
      '*const debug.StackTrace', found '*builtin.StackTrace'
  ```

  So **coverage-guided fuzzing IS available — add `--release=safe`.** That
  matters, because it is the only way to answer "does this harness reach
  anything", which `fuzz-sweep.sh` cannot: it reports `clean` whether the
  harness explored the decoder or bounced off the first byte. Five harnesses
  found in three batches of the 2026-09 audit reached nothing at all.

  ⚠⚠ **The history of this bullet is itself the lesson.** It first said
  `--fuzz` "does not compile on this toolchain … identically for every module
  tried", with no pasted failure. On 2026-09-03 that was overturned as "not
  reproducible" — on the strength of one `--release=safe` run that worked and
  one Debug run that was *killed at 110 s and assumed to be fuzzing*. It was
  not; a Debug `--fuzz` build fails, and the 110 s was spent compiling. **The
  correction repeated the original error in the opposite direction: a claim
  about a failure, recorded without observing the failure.** The original note
  was right about the mode it must have been written in, and wrong only in
  saying "every module". Paste the failure, name the mode, or record neither.
- ⛔ `fuzz-sweep.sh` is still the routine sweep, and it is still manual.

**What to do about it.** Two routes, and the choice is about how the shapes are
reached, not about effort:

1. **An ordinary deterministic test** for each refusal, written by hand. Best
   when the shape is easy to state directly — a blob one byte under a length
   floor, a ciphertext that is not a whole number of blocks. This is what
   `xmlenc` got on 2026-09-03, and it is strictly clearer than a corpus, because
   the test says which guard it is about and fails with that guard's name.
2. **A committed `.corpus`** on the harness. Best when the interesting input is
   awkward to reach any other way, or when you already have crash inputs from a
   sweep and want them replayed forever. The runner loop above is what replays
   them, on every build, with no `--fuzz` anywhere.

⚠ Steering a corpus entry needs `std.testing.Smith`'s consumption model, which is
fully deterministic and worth knowing before you try: `bytes(out)` copies a
prefix of the input and ZERO-FILLS the remainder, while `valueRangeAtMost` reads
**8 little-endian bytes** and falls back to the range's LOWER BOUND both when
fewer than 8 remain and when the value read is out of range. So a short or
careless corpus entry silently selects the first branch of every switch — which
looks like coverage and is not.

Reserve `fuzz-sweep.sh` (through `scripts/lib/capped` — an uncapped sweep has taken
this host down) for actual search.