# tz — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BEHAVIOURAL (data):** tzdata **2026f** instead of 2026a (signature checked, SHA-256 pinned). Changed answers: British
  Columbia, Alberta, the Northwest Territories and Manitoba stay on one offset, Morocco is back at +00 from 2026-09-20, Cuba stays at -04,
  the `EST5EDT` family has new pre-1966 history and abbreviations, and past fixes of the releases 2026b to 2026f.
- **2026-12-25** — **Fix:** a POSIX TZ rule whose instant falls into the neighbouring UTC year (day 365 late in the evening west of Greenwich,
  RFC 9636's DST all year `EST5EDT,0/0,J365/25`) was evaluated with the wrong year's rule for the first or last hours of the year. No
  shipped zone has such a rule; a hand-built one or a parsed footer can. The same defect was fixed in jiff (#746).
  The vectors for such strings now come from IANA tzcode instead of a glibc/Python/Go majority vote.
- **2026-12-15** — **BEHAVIOURAL, not breaking:** a POSIX TZ footer with a `/` and no time after it (`M10.5.0/`) is refused, as tzcode, glibc,
  Go and Python do; it was read as 02:00. Found by the whole-module mutation run.
- **2026-11-21** — **FEATURE:** consumer build option `-Dtz-zones=<names and Area/* prefixes>` (CONVENTIONS §4.2; default every zone, `-Dprofile=small` leaves it alone): `tz.zones`, `find` and `tz.full` hold only the listed zones, an unlisted one is `find == null`, an entry matching nothing is a compile error; `tz.zone_filter` and `tz.selectZones` are public. 378,264 -> 157,072 B in the size probe.
- **2026-11-21** — **API change (source-breaking for hand-built zones):** the shipped table is stored in 8 bytes per change instead of 16 (the compiled-in data shrinks from 351 KB to 213 KB). `Zone.trans` is now `[]const Compact` (`ts: u32`, packed `off`/`dst`/`abbr`; `Compact.unpack()` gives the `Transition`), defaulting to empty, and a new `Zone.pre: []const Transition` holds changes before `trans[0]`: a zone built by hand moves its `.trans = &list` to `.pre = &list`. `Zone.len()`, `at(i)` and `tsAt(i)` read both as one sequence. `tz.full` zones share the default zone's `trans` array and carry only the pre-1970 changes in `pre`. Lookups are not slower. `Compact` is exported.
- **2026-11-21** — **Behaviour change:** `posix.parse` (the footer grammar behind `offsetAt` for a zone without a stored footer) now returns null for a name of fewer than three letters or an empty or unclosed `<...>`, an `Mm.w.d` outside month 1-12, week 1-5, day 0-6, and bytes after the end rule (all of which it accepted), as tzcode, glibc, Go and Python's zoneinfo do; a hand-built zone whose `posix` is such a string now falls back to its table state. No shipped footer is affected. Fix: `resolveLocal` on a hand-built zone with more than 32 change points in its +-2-day window is exact (it dropped the excess before). Feature: `tz.parseFooter(posix)` for a hand-built zone's `Zone.footer`.
- **2026-10-30** — **CONSUMER-VISIBLE (fixes only):** no-panic sweep + blind review (§ GN): `nextTransition`/`prevTransition`/`resolveLocal` panicked on i32 year overflow at instants near the i64 ends; a hand-built zone with an abbreviation index past the table, or a `Rule.julian` of `minInt(i32)`, panicked — now an empty abbreviation and i64 arithmetic.

- **2026-10-20** — R9 (loading the system's TZif files) rejected by the owner: zone data come only from the
  official IANA release fetched by `scripts/gen/tz-gen/fetch-and-build.sh` (SHA-256 pinned). Documentation only.
- **2026-10-20** — `tz.full` (`find`, `zones`): the pre-1970 history table is now reachable without editing
  the module; only a program that references it pays its ~78 KB. The generator emits one abbreviation table
  for both variants (in `tz_data.zig`; new pre-1970 names appended, default indices unchanged). Bench
  `zig build bench-tz` against glibc `localtime_r`/`mktime` and Go time over the pinned 2026a tree.
- **2026-10-20** — S2 batch. Footers parsed at generation time (`Zone.footer`; footer-era `offsetAt`
  145–167 → 63–74 ns); `abbrevAt` (per-transition abbreviation index + string table, `<+05>` form);
  `nextTransition`/`prevTransition` (`Change`); `localToUnix(zone, y, m, d, hh, mm, ss, policy)`;
  `formatOffset`; `Zone.canonical`/`canonicalName` for links; `tz_data_full.zig` with pre-1970 history
  (generated, not yet selectable); the generator refuses an unparsable footer, `Changes` is bounded with a
  `truncated` flag; `posix.parse` returns null on an overflowing number instead of panicking. `Transition`
  gains `abbr` and `Zone` gains defaulted fields (source-breaking only for positional construction).
  Evidence: all 598 zones against Python zoneinfo (2026a), 0 disagreements.
- **2026-10-09** — tests: deterministic fuzz driver `TZ_FUZZ` over the existing harnesses.
- **2026-10-05** — **Tests:** POSIX-footer evaluation anchored externally (`src/posix_test.zig`,
  vectors `posix_kat.zig` from `tools/gen_posix_kat.py` + `tools/go_posix/`): every zone 2037..2050
  against Python zoneinfo over tzdata 2026a, and 28 POSIX strings no release ships (Jn/n day forms,
  rule times of -167..167 h, offsets with minutes, rules crossing the UTC year) against the majority of
  glibc, Python zoneinfo and Go. No defect; no code change. Anchor grade MIXED → EXTERNAL.

- **2026-09-30** — Local wall-clock time → UTC (maturity task C6): `resolveLocal(zone, local)`
  classifies a local time as `unique`, `ambiguous` (fold: both instants) or `nonexistent` (gap:
  the instants it maps to with the offset after / before the jump), and `localToUtc(zone, local,
  policy)` applies a `Disambiguation` — `compatible` (fold→earlier, gap→later, as java.time and
  Python `fold=0`), `earlier`, `later` or `reject` (new `AmbiguousLocalTime` /
  `NonexistentLocalTime`). Works in the POSIX-footer era too. Anchored on 1 760 vectors from
  Python `zoneinfo` over the same pinned tzdata 2026a (`tools/gen_local_kat.py`, 12 zones incl.
  Samoa's skipped day, Lord Howe's 30-min DST, Casablanca, Troll), plus the defining property
  checked around every explicit transition of all 598 zones and at 20 000 random local times.

- **2026-09-07** — Both fuzz targets ran one fixed input for their whole existence, and one of
  them **already had a corpus that never reached the code under test**. `fuzzFindNeverPanics`
  went through `buildZoneName`, whose first draw was `smith.valueRangeAtMost(u8, 0, 2)`; a
  ranged `Smith` draw reads eight octets as a little-endian `u64` and returns the range
  MINIMUM unless that whole word lands inside the range, so it was always 0 (the "copy a real
  zone name" branch) and the `smith.index` after it was 0 too — `find` was called with
  `"Africa/Abidjan"`, the first table entry, and nothing else. The comment promising "one draw
  in three copies a real zone name" described a distribution that never existed. ⛔
  `fuzzPosixFooterNeverPanics` already carried six real POSIX-TZ footers as a corpus, and
  every one of them was replayed as the empty string: the harness's first draw was
  `smith.valueRangeAtMost(u8, 0, 5)`, which read `"CET-1CES"` as a `u64`, found it outside
  `0..5`, returned the minimum, took the arbitrary-bytes branch, and the ranged length after
  it returned 0. Both now take one `smith.slice` call as their first draw; the footer harness
  runs the drawn bytes verbatim AND as a script for the grammar generator, whose choices moved
  from `smith` to a `testkit.fuzz.Cursor`. Measured: **`find` 1 distinct name and 1 table hit
  → 12 distinct names and 6 hits; footer 12 empty strings, 0 DST results and 1 distinct
  generated string → 11 of 12 seeds non-empty, 3 DST results, 6 non-zero offsets and 11
  distinct generated strings.** The footer guard counts DST/non-zero results rather than "no
  crash", because `offsetAt` returns the zone's initial offset for any malformed footer and a
  crash-free count reads 100% on an empty corpus.
- **2026-08-23** — Documentation: `meta.doc`, `README.md` and `SPEC.md` still
  said 600 zones after the table dropped to 598. The root README's catalog row
  is rendered from `meta.doc`, so the stale count had propagated there too. A
  test now pins `zones.len`, so a regeneration that moves the count cannot land
  without someone walking past the number.

- **2026-08-22** — **Behavioural:** two entries left the table, taking it from 600 zones to 598.
  `localtime` and `posixrules` are not IANA zones at all: on a Debian/Ubuntu host
  `/usr/share/zoneinfo/localtime` symlinks to `/etc/localtime`, so the committed table carried
  **the generator machine's own configured timezone** under that name (CET here), and
  `posixrules` symlinks to a legacy US-rules zone. Neither is in the tzdata tarball, neither is
  a name a caller should look up, and both made the output depend on who ran the generator.
  `offsetAt("localtime", ...)` now returns the same not-found result as any other unknown name.

- **2026-08-22** — `scripts/gen/tz-gen/fetch-and-build.sh`: the pinned release is now re-derivable
  **anywhere**, not only on a machine that happens to have that release installed. The claim in
  `SPEC.md` and the 2026-08-16 entry below — that `tz_data.zig`'s pin "can be re-derived rather
  than only trusted" — was true of the tool and false in practice: the tool reads a compiled
  zoneinfo tree, the tree to hand it was `/usr/share/zoneinfo`, and that is the DISTRO's zic
  output at the DISTRO's release. This host runs 2026c against a 2026a pin, so re-deriving the
  table here produced a different one.

  The script fetches `tzdata<release>.tar.gz` from IANA against a SHA-256 pinned in
  `scripts/gen/tz-gen/checksums.txt`, compiles it with the system `zic -b fat`, and generates from
  that tree. `--check` regenerates to a temp file and diffs the committed table, exiting non-zero
  on any difference — verified against a real mismatch, not just a clean run. A missing `zic` is a
  hard failure rather than a fall-back to the host tree, because a fall-back would emit a table
  that looks regenerated and is not.

  With the two host artifacts above removed, `modules/tz/src/tz_data.zig` now reproduces
  byte-for-byte from tzdata 2026a.

- **2026-08-22** — `tz-gen` trims the `+VERSION` fallback it reads when a zoneinfo tree has no
  `tzdata.zi`. The file ends with a newline, which landed mid-sentence in the generated header
  comment and split the line.

- **2026-08-16** — The `tz-gen` generator moved into this repo at `scripts/gen/tz-gen/`, closing the
  "tzdata refresh cadence tooling" deferral in `SPEC.md`. No code or API change here — what changes
  is that `tz_data.zig`'s pinned release can now be re-derived and bumped rather than only trusted,
  which was the one thing the extraction left unanswerable. It stays out of `modules/` deliberately:
  it reads the host's `/usr/share/zoneinfo` and is the sole user of `std.Tz`, both ruled out by this
  module's no-filesystem/no-syscalls model, and `scripts/` sits outside `build.zig.zon`'s `.paths`
  so a consumer still fetches nothing but the generated table. Arrived from the project the module
  was originally extracted from, which had kept the only copy. `tz_data.zig`'s header comment is
  edited in the same change, `DO NOT EDIT` notwithstanding: README and SPEC now delegate the
  regeneration command to that header, and it named an unlocated tool and a command that fails from
  the repo root. It is now byte-identical to what the generator emits (verified by generating against
  the host's tzdata and diffing the header with the release string normalised), so the next real
  regeneration is a no-op on those lines rather than a surprise diff.
- **2026-08-14** — `zig build check-fuzz` coverage: two `testing.fuzz` harnesses — `find`
  (the zone-name lookup that flagged the gate), and the POSIX-TZ footer grammar
  (`posixOffset`/`parseRule`/`ruleDateUnix`) reachable through the public `Zone.posix`
  field feeding public `offsetAt`, which is the module's real parsing logic and the one
  worth fuzzing: a caller building a `Zone` from an untrusted `TZ`-style footer string
  hands it bytes it did not author. Both generators are shaped toward their grammar
  (real zone names; `stdoffset[dst[offset][,start[/time],end[/time]]]` with each
  optional piece independently present) rather than pure noise. No panic, hang or leak
  found.
- **2026-07-18** — Security audit: no findings. Modeled on IANA tzdata (`zic`) / glibc
  `localtime(3)` (design reference, not a test anchor).
- **2026-07-09** — New module: IANA time-zone offset lookup — zone name → UTC offset/DST
  at a given instant (600 zones + POSIX-TZ footer).
