# Changelog

**Collection-wide notes only.** Which tag an entry shipped in is answered by the
[GitHub Releases](https://github.com/zaxified/zig-libs/releases), not by this file:
each Release lists what its tag changed, generated from the module changelogs. The
detail lives in `modules/<name>/CHANGELOG.md`, so a consumer of three modules reads
three files.

Tags are dates (`YYYY-MM-DD`), not semantic versions, and assert one thing:
every module passed every lane at that commit. Policy and the reasoning —
why semver would be both unenforceable and uninformative here — are in
`CONVENTIONS.md` §8. `v0.1.0` remains as history; nothing after it is a
semantic version.

## Unreleased

- **2027-01-01** — The example apps travel in the package without their `build.zig.zon` (every
  other entry of each app is listed in `.paths` by name). An app's manifest holds the hash of this
  package, written by the commit under a release tag; while the manifests were inside the package
  (since 2026-12-29) no value written there could be the hash of the package that held it, and the
  release of 2027-01-01 was withdrawn on the downloader's path with "hash mismatch". The commit
  that moves the pins now takes the hash from the tree as it leaves it (the apps' READMEs name the
  tag and are in the package), hashes its own export again and refuses a difference before
  anything is tagged; `zig build check-package` keeps the manifests out and the rest in.
- **2026-12-23** — New module `quic` (the wire codecs of QUIC); "HTTP/3 transport" is no longer a
  non-goal: the transport is built here.

The collection grew 77 → 249 modules since v0.1.0, spanning pairing/EC
crypto, Bitcoin/Lightning, post-quantum, FHE/ZK/MPC, protocol security,
distributed fabric and kernel/networking. Every module now carries a
`CHANGELOG.md`, not only the ones with a code change to record: each
one's audit — PASS, findings fixed, or (for the small number rated CRIT)
the fixed defect stated plainly — is itself a maturity fact worth dating,
and a module with no post-creation history still gets its `New module:`
entry so per-module maturity is trackable without the internal audit
directory.

### Collection-wide notes (belong to no single module)

- **`example-apps/` ships in the package (2026-12-29):** `build.zig.zon`'s `.paths` now includes it, so a
  consumer who fetched the collection has the example applications beside the modules. `llms.txt` begins its
  generated block with their list (from `example_apps` in `build.zig` and the table in
  `example-apps/README.md`; `check-llms` refuses an app with no row there), and `example-apps/README.md` says
  what each one shows. Three new ones, each with a smoke test: `pg-service` (migrations, a pool and CRUD on
  PostgreSQL, run against a real server), `tls-static-site` (files over TLS 1.3 with HTTP/2, gzip and security
  headers) and `mqtt-collector` (an MQTT subscriber storing time series, with a broker and a publisher in the
  same binary).
- **`llms.txt` (2026-12-29):** a compact index for coding agents at the repository root, shipped in the package:
  how to add the collection, then one line per module (grade, what it does, platform). The module lines are
  generated from the same sources as the README catalog (`zig build gen-llms`; `check-llms` fails when stale).
- **`skills/zig-libs/` (2026-12-29):** a skill for coding agents that consume the collection, shipped in the
  package: where the index is, how to add the dependency, in which order to read a module's documentation,
  what the grades mean. It holds no copy of the index.
- **No-panic sweep of 2026-12-20..22: every module was covered.** The serious findings are listed in the
  Security section of the release that carries the fixes, each with the tags that have the defect; whoever
  pins an earlier tag should move.
- **`parquet` dropped from `NEW-MODULES.md` (2026-12-11), now a README non-goal:** `akeating/zig-parquet` already reads and writes Parquet in Zig (nested schemas, all standard page formats and codecs, Zig 0.17); no consumer asks for it.
- **`dkg` is merged into [`threshold_ecdsa`](modules/threshold_ecdsa) (2026-12-07) — BREAKING for its consumers.**
  `threshold_ecdsa` is now CGGMP24 as the Rust crate cggmp24 0.7.0 builds it (its GG18/GG20 layer is
  removed, its `cggmp24` namespace is the module root), and `dkg`'s key maintenance lives there:
  `dkg.share_refresh` → `threshold_ecdsa.refresh.shares`, `dkg.EcdsaRefresh` → `threshold_ecdsa.refresh.Party`,
  `dkg.EcdsaReshare` → `threshold_ecdsa.reshare.Party`, `dkg.ReshareParams` / `ReshareDealer` /
  `ReshareReceiver` → `threshold_ecdsa.reshare.feldman.Params` / `Dealer` / `Receiver`. The full mapping is
  in `threshold_ecdsa`'s CHANGELOG. `dkg`'s own history is in git; its CHANGELOG is removed with the module.
- **`NEW-MODULES.md` (2026-11-15):** accepted ideas for modules that do not exist yet (`arrow`, `parquet`, `proxyproto`) have a file of their own instead of being parked in an unrelated module's Backlog.
- **Zig 0.17.1 or newer is required (2026-11-10) — BREAKING for consumers still on 0.17.0.** Zig 0.17.0
  lowers a signed → narrower-unsigned `@intCast`/`std.math.cast` as LLVM `trunc nsw`
  (ziglang/zig#37131), which lets ReleaseSafe/ReleaseFast delete range checks on the upper half of
  the destination type; 0.17.1 fixes it, and the collection's 0.17.0 workarounds are gone. Since
  `minimum_zig_version` is advisory (Zig reads it nowhere), `build.zig` refuses an older compiler
  with a compile error. Tag `2026-11-10` is the last one built for 0.17.0.
- **README drops the MIPS `out of range PC16 fixup` consumer gotcha (2026-11-11).** It was a Zig
  0.16 LLVM failure, not a text-size threshold: the consumer that hit it (a BE-MIPS32
  `mips32+soft_float` ReleaseSmall agent) links on 0.17.1 with its `noinline` workaround removed,
  and `chachapoly`'s mips32 ReleaseSafe test build, which failed the same way on 0.16, passed on
  0.17.0. The portability table keeps the "compiles, not links" caveat without the example.
- **The README's Zig badge reads `build.zig.zon` (2026-11-14).** It was a static "0.17.1"; a
  shields.io dynamic regex badge now shows `minimum_zig_version` on main, so it cannot go stale
  at the next Zig move.
- **Docs follow the 0.17.1 move (2026-11-11).** The root README states Zig 0.17.1 (status line,
  requirement, which older tags build with 0.17.0 / 0.16) and carries Zig-version, release and
  licence badges; the example apps' READMEs ask for 0.17.1 like their `init.sh`; the vendored
  `zig-0.17` skill moves to zig-skills `v0.17.1-r1` (installed by its `install.py`, which checks
  the tag's audit record and gate CI).
- **Zig 0.17.1 std behaviour that modules inherit (2026-11-11, swept against the 0.17.0 → 0.17.1
  std diff and commit list).** `std.Io.net.IpAddress.parse` now accepts IPv6 literals with an IPv4
  tail after any prefix (`64:ff9b::192.0.2.1`, `1::2:1.2.3.4`; 0.17.0 took only `::ffff:a.b.c.d`), so
  hosts handed to `smtp`, `whois`, `fleetsim` and `opcua` parse where they used to fail; the
  addresses they denote were already reachable in hex form, so `whois`' special-use refusal is
  unchanged. `{f}` of a `std.Io.net.IpAddress` (e.g. `http` `Request.peerAddress()`) prints
  `64:ff9b::/96` with a dotted tail (`64:ff9b::192.0.2.1`, was `64:ff9b::c000:201`); `netaddr`
  keeps its own formatter and is unaffected. Every other changed std path either has no caller
  here (`std.http`, `std.zon`, AES-SIV, TupleHash, base64 ct, big-int `bitOr`, `sigdelset`) or
  gives the same result for this collection's inputs (`crypto.ff`: no element is ever in
  Montgomery form, so the new `eql`/`compare`/`isOdd` rules do not apply).
- **`dataset` and `tabular` are removed (2026-11-08) — BREAKING for their consumers.** They are
  replaced by the columnar [`dataframe`](modules/dataframe) (pandas/polars eager API); `jsonshape`'s
  `shape` returns a `dataframe.Frame`, and `finstats` works over plain slices (its `Dataset` functions
  are gone, `finstats.slice` is its root). The last tag with both modules is `2026-11-05`; stay on it,
  or move to `dataframe` (plan: step R of the dataframe split).
- **Tags are cut by a scheduled CI run (2026-11-02).** Every other day the full matrix runs over
  main when anything landed since the last tag; green, the tested commit gets a dated tag and a
  Release with generated notes. **A tag without a Release is not final**: it can still be withdrawn
  in the minutes before its Release appears. The commit moving the example-apps pins sits under the
  tag only, so on `main` they stay at an older tag: download an app from a tag. The per-tag index
  this file used to promise is gone in favour of the Releases (CONVENTIONS.md §8).
- **Zig 0.17.0 (2026-10-18) — BREAKING for every consumer: `minimum_zig_version` is 0.17.0.** The
  last tag on Zig 0.16 is `2026-10-18`; the next tag is the first on 0.17 and cannot be used from 0.16.
  All 249 modules, their examples, tools and the six example-apps were ported; every module passed its
  tests on 0.17.0, the repo gates, `check-portable`, ctgrind (254 rows) and a big-endian qemu sweep
  (s390x, mips) compared against a 0.16 baseline. Build: Zig 0.17 removed custom build steps, so the repo
  gates now run as one host tool (`scripts/gates/`, `zig build <gate>` unchanged). Consumer-visible API
  notes (details in each module's CHANGELOG): `@hasDecl` sees only `pub` declarations, so consumer option
  and hook decls must be `pub` (cbor `cbor_options`, yaml `yaml_keys`, protobuf `pb_fields`, noise
  `noise_name`/`noise_stack_bytes`, resilience and upstream operation hooks, validate `pub fn get`);
  websocket `deflate.Param.value_buf` removed (latent dangling slice fixed); simio stream-read timeout is
  `error.ConnectionTimedOut`; body limits built on `Reader.allocRemaining` now accept exactly the limit
  (http, webhooksig, mcp-http, idempotency, validate, llmclient — each documented limit kept). Found and
  fixed on the way: constant-time regressions introduced by LLVM 22 in aescbc (padding verdict split
  into two jumps) and fss (jump on the secret control bit); big-endian keystream errors in chachapoly and
  sealedbox (0.17 array `@bitCast` is little-endian on every target); LLVM 22 byte-loop codegen for
  byte-array↔vector bitcasts in chachapoly/poly1305, aesgcm and sealedbox (speed back to 0.16); tlsclient
  now rejects malformed post-handshake messages (KeyUpdate length, short handshake fragment, KeyUpdate
  on TLS 1.2) instead of panicking.
  **Known issue (Zig 0.17.0 compiler, upstream #37131):** a cast from a signed integer to a narrower
  unsigned one (`@intCast`, `std.math.cast`, `@max(0, x)` result narrowing, `std.json` into unsigned fields)
  is emitted as LLVM `trunc nsw`, so values in the upper half of the destination range are poison and
  ReleaseSafe/ReleaseFast may drop checks that depend on them (Debug is unaffected). Fixed where it broke a
  check (snmp anti-replay range, jwe PBES2 `p2c`, zipstream mtime, falcon); the remaining 192 sites in 57
  modules (+12 in std) are listed in each module's SPEC backlog with a reachability class and will be
  revisited with Zig 0.17.1.
- **Module grades v2 (2026-10-07) — every module re-graded, most one step lower.** The scale
  is now scope-led: 1 ahead of the competition (parity plus a dated, measured lead; a speed
  lead must beat the fastest implementation in the field, not just the reference), 2 parity,
  3 core, 4 mvp, 5 proof of concept or a known defect. Three axes joined scope, evidence,
  audit and defects: **hardening** (fuzz driver and ctgrind runs), **performance** (worst-case
  ratio against the reference and the fastest), and for class C/D modules an **evidence**
  line (reference model vs hand-computed values). The audit now records its mutation score
  and the hash of the source it read, so an audit older than the code counts less; evidence 1
  needs a live `tools/interop.zig` oracle. The card prints a profile (`S2 E1 A1 H1 P2`), the
  catalog cell the capping axes (`3 (S,P)`), and `check-catalog-table` refuses a module with a
  downstream consumer at grade 4 or 5. The cards start pessimistic (no source hashes, no
  recorded hardening dates, no speed measurements, C/D unclassified): 197 modules at 3, 47 at
  4, none at 1 or 2 until the real data is recorded. Rule: `maturityGrade` in `build.zig`;
  vocabulary: `modules/_template/SPEC.md`; CONVENTIONS.md §8 and §9 (a comparative benchmark
  is now a kept instrument).
- **Module grades (2026-09-30).** Every catalog row now carries a grade, 1 (best) to 5
  (fix now), and every module's `SPEC.md` (`README.md` for the few without one) opens with a
  `## Maturity` card — scope against other implementations, audit (latest review and mutation
  run), known defects, downstream consumer; the evidence axis is the anchor grade. The grade is
  the worst axis, computed by `maturityGrade` in `build.zig` and written by `zig build
  gen-catalog`; `?` marks it provisional until the module is surveyed per
  `SURVEY-PLAYBOOK.md`. `zig build maturity-report` lists every module worst first. Replaces
  the rule that maturity is carried by caveat lines alone (CONVENTIONS.md §8). At introduction
  only `zstd` is surveyed (parity with libzstd 1.5.7, grade 1); the rest are provisional —
  56 at 1?, 163 at 2?, 9 at 3?, 9 at 4?.
  **First survey wave, same day:** 25 modules used downstream (the HTTP stack, web auth and
  state, crypto/TLS, storage and codecs) surveyed against their Rust/Go/C/Zig counterparts;
  each SPEC gained a `## Compared with` table (link, language, licence, stars, activity) and
  `(survey 2026-09-30)` backlog items. Verdicts: 20 `core`, 5 `mvp` (abuseguard, acme, brotli,
  kv, sessions). A surveyed Scope now requires that section (`check-catalog-table`).
  **Wave 2, same day:** the other 61 modules used downstream, so all 87 are surveyed:
  6 `parity`, 48 `core`, 33 `mvp`; grades 2× 1, 49× 2, 36× 3. The surveys also turned up one
  defect, fixed the same day (`tar` discarded pax headers, see its CHANGELOG), a W3C
  conformance test left disabled after its feature landed (`tracecontext`), and stale prose in
  a dozen SPECs/READMEs, corrected.
  **Rounds A–D, same day:** the 151 modules without a downstream consumer, so **all 238 are
  surveyed** and no grade is provisional: 15 `parity`, 102 `core`, 113 `mvp`, 8 `poc`; grades
  7× 1, 103× 2, 114× 3, 14× 4. Decisions recorded on the way (tz, json5, encoding, decimal,
  csvstream, mcp's 2026-07-28 plan, rsa/jwe PKCS#1 v1.5). Licence facts corrected in two
  NOTICEs (`tlock`: `drand/kyber` is MPL-2.0, and an isolated provenance review found no
  structural match; `blindrsa`: its Zig design reference is Apache-2.0, not MIT).

- **New `example-apps/`:** standalone applications built on zig-libs, each its
  own project with its own `build.zig`/`build.zig.zon` and a dependency pinned
  to a dated release tag. Copy a directory anywhere, run `./init.sh`, get a
  binary — the primary purpose, and the manifests are written for it alone.
  First one is `ssh-demo`, moved out of `modules/ssh/example/` where 2339 lines
  of client-and-server had been squeezed into the single file that slot allows.
  Two checks are arranged from OUTSIDE the app so its manifest stays the
  customer's, and both are blocking: `scripts/check-apps.sh` builds each with
  `zig build --fork=../..`, overriding the pin with the working tree, and on a
  tag ref `--pinned` builds each from its manifest as written — fetch by URL and
  hash, compile the exported package, which is the artifact a downloader gets
  and the only one that goes through `.paths`. An app's source is written
  against the TREE; the pin exists for the downloader, because a tag is the only
  ref carrying the all-lanes-green claim. A third use was considered and
  dropped: running two builds of the same source at two versions against each
  other. For `ssh`, the only app with both ends of a protocol in one binary, 20
  live interop tests against real OpenSSH dominate it — a foreign implementation
  fails independently of us, our own previous version shares every misreading of
  the RFC we have. `scripts/tag.sh` rewrites the
  pins when a tag is cut, which works only because `example-apps/` is outside
  `.paths`: editing an app does not change the package hash, so the hash the
  bump writes stays correct after the commit that writes it (verified by
  hashing a clean export with and without an `example-apps/` tree). An app
  importing exactly one module discharges that module's example obligation —
  more strictly than `modules/<m>/example/` does, since it goes through the
  package manager rather than an in-repo `addImport`.

- **`example-apps/` are built in the mode they claim, and are RUN by the gate.**
  Two separate fixes, the second found by the first. Each app's `build.zig` said
  "ReleaseSafe by default … `-Doptimize=ReleaseFast` if you have measured that
  you need it" and delivered neither: `standardOptimizeOption` with a
  `preferred_optimize_mode` registers `-Drelease=[bool]` and **not**
  `-Doptimize`, and with no flag it returns `.Debug`. So every build of every
  app — including the gate's — was a Debug build, and the documented flag was
  rejected as an invalid option. The apps now declare `-Doptimize` themselves
  and default to `ReleaseSafe`. On top of that, `scripts/check-apps.sh --run`
  now runs each app's `smoke.sh` in `ReleaseSafe` **and** `ReleaseFast`, which
  is where a `std.debug.assert` guard is compiled out. `http-service` also
  learned to stop on SIGTERM, because its `DebugAllocator` leak check only
  executes on a clean exit and nothing had ever given it one.

- **`timecapsule` seals the streaming wire:** `seal`/`open` now use
  `timelock_envelope`'s version-2 STREAM (`sealStream`/`openStream`), so a
  file of any size seals and opens in flat memory; the 16 MiB cap is gone.
  `open` writes to `<out>.partial` and renames only after the last chunk
  verifies, so a refused open never leaves a partial plaintext behind.
  Version-1 capsules from earlier releases still open — a genuine one is a
  smoke-test fixture.

- **New example app `timecapsule`:** encrypt a file openable only AFTER a
  chosen wall-clock time (drand/quicknet timelock via `tlock`) and only BY a
  chosen recipient (`hqc` post-quantum KEM), composed through
  `timelock_envelope`'s two-lock AND — plus `drand` for BLS verification of
  the beacon signature, `http` as the TLS client the transport-agnostic
  `drand` module leaves to its caller, and `datefmt` for the unlock-time
  display. The smoke test runs fully offline against the genuine quicknet
  round-1000 documents (the same bytes the module KATs pin), so the
  refuse-paths include a real BLS pairing rejection with no network in CI.
  Measured while wiring the live path: api.drand.sh answers a future round
  with **425 Too Early**, not 404 — the app treats both as "still locked"
  (exit 3, distinct from an error's 1).

- **New example app `matrix-chat`:** a Matrix client for the terminal on the five `matrix-*`
  modules: encrypted rooms, verification of people and own devices by emoji, encrypted key
  backup with a recovery key, all keys in one `kv` file. Its smoke test runs two people with
  four devices against a small homeserver, kills one on the way, and checks that the server saw
  no plaintext; `modules/matrix-crypto/tools/sdk_chat.py` lets it talk to matrix-sdk-crypto
  through a real homeserver (tuwunel).
  Since 2026-12-14 it logs in with a browser (OAuth 2.0) where the server does that, and
  whoever is invited gets the keys of what was written before, where the room allows it.
- **New example app `tiny-mtr`:** a continuous traceroute with a live table,
  in the manner of `mtr`, on `traceroute`, `dns` and `netaddr`. The terminal,
  the probes and the names each have a thread, so a key is answered at once
  whatever a round is doing; `Mtr.on_answer`, new for this, fills the table
  during a round rather than at its end. Its smoke test drives the screen
  through a real pty.

- **New example app `raft-kv`:** a replicated key-value store — the first
  deployment of the `raft` module's model-checked consensus kernel outside
  `netsim`. The app supplies what the simulator abstracts away (real TCP,
  real election timers, a real disk via `kv`'s fsync-per-put contract) and
  makes no consensus decision of its own: every vote, truncation and commit
  is a call into the kernel, and the peer wire is the module's own codec.
  Arbitrary KV values ride alongside the kernel's fixed-width `u64` command
  as hash-bound blobs (truncated SHA-256, refused at apply on mismatch). The
  smoke test SIGKILLs the elected leader and asserts the survivors keep
  serving, restarts the corpse and asserts it catches up from its own log,
  and kills the majority and asserts writes REFUSE. Two same-day module
  fixes came out of being the first outside caller: `raft`'s root now
  re-exports `tagOf` and `max_entries_per_msg` (an external consumer could
  not dispatch on the wire without them), and the first cross-thread `kv`
  write found nothing wrong in `kv` but did find the classic
  interface-captures-address-of-local bug in the app's own first draft of
  its store wrapper, which is recorded in the app as a warning comment.

- **Packaging fix:** `build.zig.zon`'s `.paths` did not list `LICENSE` or
  `NOTICE`, so neither was part of the package. `.paths` decides what a
  consumer actually receives; a file outside it is visible on GitHub and absent
  from every fetched copy. For an MIT collection that means the permission
  notice did not travel with the code, and `NOTICE` — the file written
  specifically to tell a consumer whether consuming this obliges them to
  anything beyond MIT — never reached one. Both are listed now, and
  `zig build check-package` keeps them there. **This changes the package hash**,
  so a consumer pinning by hash re-pins at the next tag, which they would be
  doing anyway.

- **Tooling / audit of the repo root and `scripts/`:** `chk2` and `chk2b` —
  5547 NUL bytes each, identical, referenced by nothing, committed by accident
  in `55dd448` — deleted from the repo root. `zig build check-uapi` is now in
  the gate: it works and passes (689 kernel constants matched, 0 mismatched,
  across five modules) but nothing ran it, and being host-dependent was a
  reason not to fold it into `check-catalog`, never a reason not to run it —
  it skips rather than fails when python3 or the headers are missing. Wiring it
  in exposed why it never was: its summary went through `std.log.info`, which
  writes to stderr, and the driver treats "exit 0 with anything on stderr" as a
  failure — deliberately, after four defects of exactly that shape. The summary
  goes to stdout now. New
  `zig build check-scripts-doc` requires every file in `scripts/` to be named
  in `scripts/README.md`; that README is the only map of the harness and had
  drifted three entries, one of them `check-http-sizeprobe.sh`, which the gate
  runs on every invocation. `scripts/gen/check-citations.py` stays manual and now
  says why: measured on `dns` it pairs an `RFC NNNN` mention with any nearby
  quoted string, so a quoted SPEC.md heading reports as a mismatch. Also
  removed a dead `catalogRowModule` left behind when the catalog row-mover
  became the full renderer.

- **Tooling:** two module sets that the shell scripts kept their own copies of
  now have one source each. Which modules talk to a **live external peer** is
  `.live` on the `module_list` entry, beside `heavy` and `example` where the
  same kind of fact already lived; it was a string in `scripts/lib/test-lib.sh`
  read by three scripts, so a module that gained a live peer and was not added
  kept running in parallel — the exact flakiness that variable exists to
  prevent, and invisible until it bit. Which modules own a **constant-time
  harness** is now derived from `modules/<m>/src/ctgrind_harness.zig` existing:
  that fact was written out three times (build.zig's `ctgrind_harnesses`,
  `ctgrind.sh`'s `ALL_MODULES`, and implicitly its `TARGETS` keys), so a
  harness added without editing all three was never measured with every gate
  still green. `zig build module-graph` publishes both, the scripts read them
  from there, and `ctgrind.sh` now refuses to run when a harness in the tree
  has no recipe — previously that case reported "no harness for module", which
  was the opposite of true.

- **Tooling:** `ctgrind.sh`'s **`witness` bucket now has a shape instead of a
  file list**, and the classifier has its own test. A context was filed as the
  harness's propagation witness whenever a formatting file appeared *anywhere*
  in its stack, and no column in `ctgrind-expected.tsv` pins that bucket's
  count — so a leak reached through a formatter was absorbed with every pinned
  number, both digests and the exit code unchanged. It must now BE the harness
  printing its result: formatting and stderr-plumbing frames, each with a real
  source line, down to the harness frame, and only harness or `start.zig`
  below it. The harness frame is matched by function name, because a fully
  inlined `main` is reported at some other file's line 0 (measured:
  `root.zig:0` on bolt3, `Threaded.zig:0` on opaque). Re-classifying a
  complete 378-row run moves nothing, so the change is only what it now
  refuses. `scripts/checks/ctgrind.sh --self-test` checks the rule against 17
  recorded memcheck paragraphs without valgrind or a build, and every
  measurement runs it first.

- **Tooling:** the README module catalog is now **generated in full** —
  `zig build gen-catalog`, gated by `check-catalog-table`. Each row's
  description and Platform cell come from the module's own `meta.doc` /
  `meta.platform_note`, its section from `module_list`'s `.libs`, its Deps cell
  from `.deps`; `README.md` holds no catalog fact of its own. The 230 blurbs
  moved out of the table into the modules verbatim — verified by regenerating
  and comparing: all 230 rows came back with identical content, so the move was
  a relocation and not a rewrite. Rows are alphabetical, so ordering stops being
  a third hand-maintained fact, and a module now appears in **every** library it
  is tagged with (its home in brackets in the others), which is what the
  many-to-many tag was for. Prose lives with the module because it goes stale
  when the code changes; the taxonomy lives in `module_list` because a misfiling
  is only visible next to its neighbours.

- **Tooling (superseded the same day by the above):** `zig build gen-catalog` first rendered only the parts of the README module
  catalog that are views of `module_list` rather than prose — a row's section
  placement from `.libs[0]`, its Deps cell from `.deps`. Both were previously
  only *guarded* against drift, which keeps two lists in sync instead of making
  them one; the guards stay as tripwires but the arrangement now has an
  authoritative source. Verified by reproducing all 230 Deps cells byte-exactly
  from the field before anything else changed. The one-line description and the
  Platform cell are deliberately left hand-written: measured, the blurbs are
  30 KB of prose existing nowhere else (221 of 230 differ from the module's own
  README opening), and the Platform cell carries nuance the `meta.platform`
  enum does not have.

- **Taxonomy:** modules are now filed into six **libraries** — `web`, `net`,
  `storage`, `crypto`, `format`, `os` — via a required `.libs` field on the
  `module_list` entry, first entry primary. `zig-libs` was already a plural
  with no singular written down anywhere machine-readable: the same grouping
  existed only as README section headings, which nothing checked, and
  `testkit` (a test-only harness) had been filed under *Networking*. The
  primary library and the section a module's catalog row is printed under are
  now held to agreement in both directions by `check-catalog`, and the
  `Serialization / OS / agent` catch-all was split, since it does not survive
  becoming a singular name. A module may carry further libraries it is worth
  reaching for from — `x509` is `crypto` and `net` — which
  `zig build gen-libs-table` renders into README's *Libraries* table and
  `check-libs-table` keeps from going stale. Sixteen modules already had a
  dependency edge crossing a library boundary; that is where the initial extra
  tags came from, but the field is a judgement and is deliberately not gated
  against that evidence.

- **Security audit:** all CRIT/HIGH findings from a collection-wide audit
  were fixed. Findings named for a specific module are detailed in that
  module's own changelog; this line is the pointer for the audit as a
  whole.
- **Performance campaign:** in addition to the per-module wins recorded in
  the module changelogs, audited hot paths across the collection landed
  within ~≤3× of C peers, and several constant-time leaks were fixed, in
  modules not individually named for either.
- **Tooling:** `zig build check-catalog` consistency gate added (found
  and fixed 6 modules missing README catalog rows), and
  `zig build check-changelog` (found 16 module changelogs that the
  then-existing root index had never listed — nothing had ever checked it).
- **Tooling:** `zig build check-changelog` now also requires that every
  module in `module_list` HAS a `CHANGELOG.md`. It read each one with
  "skip if unreadable", so a module with no changelog at all was skipped
  along with every claim about it — measured, not assumed: deleting a
  module's changelog *and* its then-required root index bullet, which is
  the state a newly added module arrives in, left the gate green. The
  sentence above about every module carrying one was therefore a fact
  about a morning and not an invariant; it is one now. **What a module
  author must do:** write `modules/<name>/CHANGELOG.md` from the module's
  first commit (`CONVENTIONS.md` §8; `modules/_template/` ships the
  skeleton and the checklist).
- **Tooling:** `zig build check-changelog` now also requires that the file at
  `modules/<name>/CHANGELOG.md` **is a changelog** — a `# ` title naming the
  module, and an `## Unreleased` heading. The previous fix stopped one layer
  short, and again the hole was measured, not reasoned about: truncating a
  module changelog to zero bytes still passed, because an empty file has no
  entries to date, no `## Unreleased` section to compare, and the root
  index link it then carried still resolved. A module could hold a
  zero-byte placeholder and read as fully documented. An ENTRY under
  `## Unreleased` is still not required — after a tag is cut that section is
  legitimately empty.
- **Docs:** the per-module index that used to stand here — one bullet for
  each of the 225 module changelogs — was removed, and with it the gate's
  index-membership and `BREAKING`-mirror checks. Every module now has a
  changelog, so "which modules have one" answers itself, and the bullets
  restated their own targets: checked before deleting, all 225 summaries
  (including all 128 finding-counts) were derivable from the file each
  pointed at, so no content was lost. The one fact the index alone carried
  — which modules have a **BREAKING** change pending — is a question for
  the tree, not a copy of it: `rg -l '\*\*BREAKING' modules/*/CHANGELOG.md`
  answers it (12 modules today, exactly the set the index tagged) with no
  drift surface, whereas the mirror needed a gate whose only subject was
  the copy the index itself created. `CONVENTIONS.md` §8 carries the
  reasoning.
- **Policy:** dated-tag versioning + spin-off policy adopted
  (`CONVENTIONS.md` §8); this changelog split is one product of it.

## v0.1.0 — 2026-07-10

Initial public release: 77 modules, 1844 tests, CI green in Debug +
ReleaseFast, MIT (fping-lineage attribution preserved in `NOTICE` §1).
