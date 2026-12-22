# `qrscan` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **Performance:** three walks that a crafted image made quadratic are bounded, with the same
  results: the column walk under a finder candidate (tall bars in the 1:1:3:1:1 ratio), the labelling of a row
  against the row above (thin bars) and the outer runs of an alignment candidate.
- **2026-12-14** — **Behaviour change (reads more; nothing read before is lost, no wrong payload in 2496 noisy and 101 symbol-free frames), NO API CHANGE:** symbols under heavy pixel noise now read. Noise of about ±12 or more used to give plain paper blocks a threshold of their own, so paper turned into specks and the finders were lost. A frame whose quietest blocks are noisy is now smoothed first (3x3 mean) with the edge limit measured from its own noise, and the old view is tried second; `scanAll` puts the symbols of both together. 1485 of 1536 noisy, tilted, blurred renders at 4 to 8 px per module read (before 787, zxing-cpp 960). Clean frames give the same result as before. Cost per `scan`: a noisy symbol 65 to 29 M instructions, a clean frame 8 % less, noise without a symbol 11 % more, a steep gradient 32 % more. `scratchSize` is unchanged.

- **2026-12-13** — **Behaviour change (reads more; none lost against 64 tries in 264 measured sheets), NO API CHANGE:** (1) a finder triple that scores well but measures no symbol (three finders of different symbols, more than 177 modules apart, are a perfect square) no longer ends the search: `scanBitsMany`, `scanByEdges` and `orient` skip it and go on with the next one (before, `scanAll` and `scan` returned NotFound on four small turned labels about 400 px apart). (2) `scanAll` ranks the triples by "has a timing pattern between its finders" first (`timingEvidence` >= 0.7, 16 tries per list as before), then by score. Labels of one size in a lattice have hundreds of cross-label squares that score as well as a label's own triple; 16 tries lost 363 of the 1708 symbols that 64 read, and 64 lost most of the rest (3 x 3 turned equal labels: 0 of 120). Sheets 2 x 2 to 5 x 5, 1 to half wrecked: ZXing 2784, 64 tries 1708, 16 tries 1346, now 2426, none lost against 64. Cost per `scanAll` (instructions, 16 tries before / now): noise 2.33 G / 2.31 G, 5 x 5 decoys 5.11 G / 5.13 G, 9 turned labels 7.34 G / 0.09 G. `scan` still takes the best triple of each pass.

- **2026-12-13** — **Cost fix, NO API CHANGE:** `scanAll` on a frame without a symbol did 6.4 G instructions on a 640x480 noise frame (`scan`: 0.44 G): it ranked the finder triples again for every one it tried (up to 64 per pass, four transforms) and sampled each. The triples are now ranked once and the best 16 of each list are sampled (`max_triple_tries`): noise 6.44 G to 2.33 G, a random-module field of version 25 size 10.35 G to 7.64 G, a 3x3 decoy grid 3.45 G to 1.93 G. The result is the same on every frame measured (697 single-symbol frames, 30 multi-symbol frames, 32 large symbols; the symbols found from the finder centres were the best or second-best triple); a frame where more than 16 false triples outscore the real one would now lose that symbol in `scanAll`. SPEC has the numbers.

- **2026-12-13** — **Behaviour change (reads more; 0 wrong payloads and 0 extra symbols on 101 symbol-free and 240 damaged frames), NO API CHANGE:** (1) a tilted symbol now reads to 65–75° where it did before only to about 60° (`max_edge_score` 1.0 to 2.0; 168 renders at 6 px per module: 67 to 80 read, all 80 with the painted grid, zxing-cpp 119; at 4 px 66 to 72). (2) The edge path is offered the finders of the relaxed pass too, after the ringed ones, in `scan`, `scanAny` and `scanAll`: a tilted symbol whose finder rings are broken reads (80 renders: 13 to 40, zxing-cpp 27). A frame without a symbol costs up to 9 % more instructions on noise, nothing on empty, text-like and barcode frames. Measurements and recipe in the SPEC.

- **2026-12-13** — **Behaviour change (reads more, never fewer in the sweep, the suite or the differential), NO API CHANGE:** a tilted symbol now reads to 45° about either axis at every version and scale swept (versions 1 to 25, 3 to 6 px per module; larger angles not rendered). Version 1 stopped at 14–22°, version 9 at 28–34° about the vertical axis, version 13 at 21–26°, version 15 at 23–28°. When neither pass reads from the finder centres, `scan`, `scanAny` and `scanAll` now take the perspective from the outer edges of the three finders (twelve corners), which version 1 has too. Verdicts now equal zxing-cpp's on all 61 images of `tools/README.md` (57 each; was 53). A frame without a readable symbol costs at most eight more triple searches and attempts per transform tried. Speed not measured. New in the SPEC backlog: heavy pixel noise, where zxing-cpp reads far more.

- **2026-12-11** — **NO CONSUMER-VISIBLE CHANGE:** tests and a private helper: the sample-picking rule of `sampleBestDimension` (timing score first, then the nearer format codeword, a full tie keeps the earlier sample) is now the private `betterSample`, with a truth-table test, and a test pins that a tie on timing and format keeps the affine grid (tilts where the grids differ in tens of modules yet tie). From the 2026-12-11 delta mutation run.

- **2026-12-11** — **Fix (tilt), NO API CHANGE:** a version 14 at 5 px a module failed at 8° of tilt about either axis (read 0-7° and 9-24°/29°). Cause, printed stage by stage: `refine` kept all 16 landmarks at 7°, 8° and 9° (the backlog's `dropOutliers` suspicion was wrong); at 8° the affine and the projective grid both sampled perfect timing rows (1.000), the tie went to the affine grid, which misread 171 modules including 10 format bits, while the projective grid misread none. A timing tie is now broken by the format information (`qr.formatDistance`, the other standard-fixed field). Version 14 now reads contiguously 0-24° / 0-29°. Two tests: the mechanism (tie, format distances > 3 vs 0, every module right) and a 0-20° one-degree sweep about both axes.

- **2026-12-10** — **NO CONSUMER-VISIBLE CHANGE:** tests: killing tests from the 2026-12-10 delta mutation run (finder sizing, `orient` at 30°, the second outlier pass, `findAlignment` from every side and the nearer of two patterns, `axisChords` overflow); SPEC: measured limits, design notes, backlog, card.
- **2026-12-10** — **Behaviour change (reads more, never fewer in the suite or the differential):** a version 6 now reads to 40° of tilt about either axis (was 26° vertical / 30° horizontal; 6 and 4 px per module, every 1° step from 0°). Three limits, in the order a per-stage probe met them: (1) `dropOutliers` judged a version 2–6 symbol's lone alignment pattern against an affine fit through four points, whose residual is the perspective itself, and dropped the pattern it had found exactly; it now judges only when there are two or more patterns to compare. (2) The finder size the triple search compares is the larger of the row and column unit, not the row's alone: a tilt about the vertical axis shortens a row chord by the tilt and the depth, so near and far finders differed by 29 % against 13 % about the other axis and the true triple failed `orient`'s threshold. (3) `findAlignment` measures each axis's runs against that axis's own chord of a module from the grid's local axes (`axisChords`), not against one row-measured size. Same sweep, other sizes: version 3 vertical 34° -> 40°, version 9 vertical 28° -> 33°; versions 1, 14 and 19 unchanged. zxing-cpp differential 52 -> 53 of 61 (`v6_t40` now read, no verdict lost).
- **2026-12-06** — **NO CONSUMER-VISIBLE CHANGE:** tests: killing tests from the 2026-12-06 delta mutation run.
- **2026-12-05** — **Behaviour change (reads more, never fewer in the suite):** (1) the finder centre is now taken in pixel-edge coordinates (the middle of the run is `(x0 + x1 + 1) / 2`, the middle of the column band `(top + bottom + 1) / 2`) like the sampler and the alignment landmarks; before it was in pixel-index coordinates with the horizontal one floored, a bias of up to 0.75 px. A version 1 "HELLO" at 3 px per module rotated every 3° read 27 of 30 angles (24°, 27°, 45° failed), now 30 of 30, also with an area-sampled (4x4 sub-sampled) rendering. (2) `findAlignment` accepts a candidate only when the 5x5 alignment pattern is really there (`patternMatches`, 22 of 25 modules along the grid's local axes); a stray five-run crossing in the data region used to be taken for the alignment pattern in the narrow first pass and ended the search. Version 6 (6 px per module, 5°–45° in 1° steps) about the horizontal axis: 13 -> 26 of 41 angles (reads to 17° -> 30°); about the vertical axis: 20 -> 22 (25° -> 26°). A separate vertical module size for the alignment search was tried first and changed nothing. Tests: the off-axis test now asserts 20° and 25° on both axes; new test for version 1 at 3 px at every angle; the "large symbol needs the alignment patterns" test perturbs the finder centres by hand because they are now accurate enough for the refinement to have nothing to correct. SPEC backlog: both bullets closed, a new one for the limit above ~26-30°.

- **2026-11-21** — **Behaviour change:** the symbol size measured from the finder span is now snapped to the nearest size (17 + 4 per version) instead of the next one below. A span that measured a little short (a symbol tilted about the horizontal axis) gave one version too small; `sampleBestDimension` still tries the neighbouring sizes, so the visible effect is on borderline reads.

- **2026-11-21** — **Added:** `scanAll` (every readable symbol of a frame, up to `out.len` and `max_symbols`, with `ScanOptions` retries), `ScannedAll`, `max_symbols`. `scan` and `scanAny` are unchanged (the triple search gained an internal skip list).

- **2026-11-16** — **New:** `scanAny(img, scratch, ScanOptions)` — `scan`, then only if that finds no readable symbol, the inverted (light-on-dark), mirrored and inverted+mirrored images (ZXing-style retries; both `try_inverted` and `try_mirrored` default on). Returns `ScannedAny{ found, transform }` with `Transform = none | inverted | mirrored | inverted_mirrored`. Binarisation runs once and retries flip/mirror the bitmap in place, so a first-attempt success costs what `scan` costs; `scan` is unchanged and no error was added.


- **2026-10-18** — Ported to Zig 0.17.0. comptime `strRepeat` helper: larger `@setEvalBranchQuota` (0.17 counts more branches per iteration).
- **2026-10-10** — tests: deterministic fuzz driver `QRSCAN_FUZZ` over the scan and damaged-symbol harnesses (generic over their choice source) plus a roundtrip oracle (a pristine rendering of an issued symbol at any scale and ECC level is found, sampled module for module and decoded to its text); a damaged symbol that decodes must decode to the original text. No code change.
- **2026-10-05** — Mutation run: 26 of 33 killed, 6 equivalent, 1 left without a
  test (the ring test's exhausted-label clause); 10 tests added (exact dimension
  gates with a real buffer, scratch one byte short, `min_contrast` and threshold
  edges, anisotropic finder, non-square triple, `insideImage` edge, alignment
  light-band bound, label exhaustion, `solve8` pivoting, `readable` on a long
  message). No code change.
- **2026-09-07** — Fuzz reach: an earlier audit fix to `fuzzScan` was correct and bought
  nothing. That fix reordered the harness so the geometry is drawn BEFORE the 16 384
  pixels — with a measurement in its own comment (`w=1 h=1 stride=1 px[0]=0` beforehand) —
  but left every draw a ranged one. A ranged `Smith` draw returns the range MINIMUM when
  fewer than eight octets remain, and with no corpus that is every run, so the harness
  went from a 1x1 all-zero image to a **21x21 all-zero image with a 1-octet stride**:
  `scan` still refuses it at its first line, the `catch return` still fires, and both
  assertions the harness exists for still never execute. Re-measured 2026-09-07: 21 octets
  handed to `scan`, 0 light pixels. `fuzzDamaged` was the same: `blobs` was its first
  draw, so it was 0 and the PRISTINE symbol was scanned on every run — the "noise on top
  of a genuine symbol" it is named for never existed. Both targets draw a SHAPE rather
  than a byte string, so both now read every choice out of one byte-first `smith.slice`
  through `testkit.fuzz.Cursor`, with written scripts as corpora — including, in each, the
  EMPTY script, which reproduces the collapsed harness exactly. The damage generator moved
  into `damage()` so the guard measures the same damage the harness applies. ⚠ Both guards
  pin a number the collapsed input cannot make: light pixels (the all-black image has
  none) and blobs written (the pristine symbol scans successfully, so counting successful
  scans would have read 1 of 1). Pinned: 8 shapes / 27 347 octets / 9967 light pixels, and
  131 blobs across 7 scripts.

- **2026-09-04** — **First audit.** This module had never been audited; it landed
  2026-08-23 and the collection's drift ranking could not see it, because a module
  with no ledger has no anchor to measure drift from.
  - ⛔ **CRITICAL: `stride < width` was never rejected, and every such scan read
    past the luma buffer.** The length check demands `stride * height` bytes, but
    the largest index formed is `(height - 1) * stride + (width - 1)`; those are
    equal only when `stride >= width`. Overread is up to `width - 1` bytes, i.e.
    8191 at `max_dimension`. `stride == 0` is worse: the check becomes `len < 0`,
    so a **zero-length** `luma` is accepted. Measured on identical source and
    input (`100x100 stride=1` with exactly the 100-byte buffer the old check
    demanded): Debug and ReleaseSafe abort; **ReleaseFast returns
    `error.NotFound` and exits 0**, having binarised 98 bytes of adjacent heap
    and scanned them as picture. Report the class — an out-of-bounds read whose
    data reaches the returned matrix — not any one of those symptoms.
    ⚠ `Image.index`'s own twenty-line doc comment reasons about `stride` being
    unbounded from ABOVE, and a previous fix widened its arithmetic to `usize`
    for exactly that. Neither noticed it was unbounded from BELOW. The fuzz
    harness could not express it either: it built `stride = w + extra`.
  - ⛔ **HIGH: work is not linear in pixels.** SPEC's threat model says it is,
    "except the triple search". `alignmentRun` walked a dark run to its end and
    only then tested it against `module * 1.5`, so over a solid dark field the
    walk was O(width) per starting pixel, under four passes x five dimension
    candidates x two strict/relaxed passes; and `findAlignment` iterated a
    `(2*reach+1)^2` window sized from the module and never clipped to the image.
    Measured, ReleaseFast, three genuine finders around a solid-black interior:
    a **1400x1400 image — two megapixels, a phone photo — took 29.1 s**; 8192x8192
    took 590 s. Both bounded: **1.87 s** on the same input, 15.6x, with every
    symbol still found at the same size. Peak RSS was 33.6 MB throughout — the
    `max_dimension` memory cap was doing its job and bounds a different quantity
    from the one that grew.
  - The `luma` length check is now computed in `u64`. `.wasm32` is a declared
    target, where `usize` is 32 bits and `stride` has no ceiling of its own, so
    `stride * height` could wrap there and admit any buffer. **No behavioural
    test on a 64-bit host can catch a regression** — verified — so that one is
    gated by a test that reads the module's own source.
  - `fuzzScan` drew 16,384 pixels before it drew `w`, and `Smith` returns each
    range's LOWER bound once its input is exhausted — so the single input an
    ordinary `zig build test-qrscan` runs was a **1x1 all-zero image**, refused at
    `scan`'s first line, and both of the harness's assertions never executed.
    Geometry is drawn first now, strides below the width are representable, and
    the floor is a named constant a test asserts against.
  - Docs: the `Labels` comment and SPEC both said an unlabelled candidate "falls
    back rather than rejecting: an unlabelled finder is still a finder". The
    **strict** pass rejects it outright; what rescues an exhausted-table picture
    is the **relaxed** pass, a different mechanism. Measured with the table
    deliberately exhausted (13,184 specks, 1238x1238): the symbol still reads, in
    16 ms — the outcome held, the explanation of how did not.

- **2026-08-18** — Two integer-width defects, both from an audit, both invisible
  to every native test that existed: `linux64`'s `usize` is 64 bits, so nothing
  here could actually wrap on this collection's own runner.
  `scratchSize`/`bitmapBytes`/`blockCount`/`runBytes` computed in plain `usize`,
  which is 32 bits on this module's own declared `.wasm32` target
  (`meta.targets`). A 100,000 x 100,000 image — nothing stopped a caller from
  handing one in, only a `< 21` floor existed — has a true `bitmapBytes` of
  1,250,000,000, which a 32-bit `usize` multiply wraps to 176,258,176 before the
  division that follows it even runs: a buffer about a seventh the size the
  image actually needs, allocated without complaint. Fixed two ways, both
  needed: the arithmetic now runs in `u64` throughout (`u32 * u32` cannot
  overflow it) with the final narrowing to `usize` *saturating* rather than
  wrapping, and `scan` now enforces `max_dimension = 8192` on `width`/`height`
  — chosen as comfortably past the highest resolution either real source (a
  V4L2 camera plane or a browser canvas; 8K/7680x4320 is the current practical
  ceiling for both) produces, while keeping `width * height` 64x below the
  2^32 wrap point and `scratchSize` at that ceiling to about 9.5 MB, a buffer a
  caller can actually allocate. An oversized image now gets `Error.BadImage`
  before any of the arithmetic above runs.
  Separately, `Image.at`'s index computation left `y * stride + x` in `u32`,
  where `Bitmap.get`/`set` deliberately widen to `usize` first — the one path
  through binarisation that did not match the pattern the rest of the module
  uses. On `scan`'s hot path (`binarize`, called from every pixel of every
  scan) that is live on 64-bit targets too, not only `wasm32`: it needs a
  multi-gigabyte real buffer, not a 32-bit `usize`, to actually overflow.
  Fixed by widening the same way `Bitmap.get`/`set` already do; the arithmetic
  was pulled out into a small `Image.index` so it is unit-testable without
  allocating the multi-gigabyte buffer a full repro would otherwise need.
  Tests: the `max_dimension` rejection is target-independent and asserts the
  concrete `Error.BadImage` (and that `max_dimension` itself, not
  `max_dimension - 1`, is the accepted edge); `scratchSize` is checked against
  an independently computed `u64` byte count at the auditor's own
  100,000 x 100,000 case, alongside the literal 176,258,176 a 32-bit `usize`
  would have produced, so the historical defect is pinned as a number rather
  than described; and `Image.index`'s widening is checked directly against a
  `stride`/`y`/`x` combination that overflows `u32` — meaningful on this
  64-bit host, and explicitly not claimed to mean anything if ever executed on
  `.wasm32`, whose 32-bit address space cannot hold the value being checked
  either way. `zig build test-qrscan` (all three release lanes) and
  `zig build portable-qrscan-wasm32` (compile-only — no wasm32 runtime was
  available to execute it) both green.

- **2026-08-17** — Tried and rejected, recorded so it is not tried again:
  reading each module as the majority of the 3x3 neighbourhood around its centre,
  to help the one case still below 100 % — a version 1 at three pixels per
  module. It makes it worse, 31 of 36 angles down to 22, and version 6 from 36 to
  29. At three pixels per module a 3x3 neighbourhood is a whole module wide, so
  it averages in the neighbours. Whatever helps there has to happen in
  binarisation, which is what decides those pixels.
- **2026-08-17** — Off-axis symbols. The grid can now be projective: a plane
  photographed at an angle maps to the image by a homography, and no affine map
  approximates one across a whole symbol. Measured before the change, at six
  pixels per module, a version 13 stopped reading at **0°** of tilt and a
  version 6 at 5°; after, they read to 15–25° depending on the axis. A version 1
  is unchanged at 10°, and always will be — it carries no alignment patterns, so
  there is nothing a projective fit could be built from.
  What made the measurement possible came first: `renderProjective` and
  `renderCylindrical` in the tests, both checked at their own identity against
  the flat renderer. "Perspective is a limitation" had never been measured; it
  was a claim about the shape of the code, which is the kind that was wrong
  about rotation earlier the same day.
  Three defects found on the way, each of which made the fix look ineffective
  rather than broken: the alignment-pattern check bounded the **outer** ring runs
  from above, and an outer ring touching a dark data module reads as two modules
  wide — so a version 2–6 symbol's single alignment pattern was never found and
  the projective fit had nothing to fit. The search widens its window across
  passes, but the loop stopped as soon as a pass found nothing new, which is
  precisely how a too-narrow window fails, so the wider passes never ran. And
  the first fitter alternated between the affine and perspective halves; it
  minimises the right thing and converges, forty rounds getting a fifth of the
  way to what a normalised direct solve gets exactly.
  Also: landmarks the fit cannot account for are dropped rather than averaged
  in, since a widened window over a data region will eventually return a dark
  module that crosses like an alignment pattern. That alone took plain rotation
  at version 37 and three pixels per module from 68 of 72 angles to 72.
  Curvature is not modelled and is not the problem it sounds like: a version 1
  reads wrapped on a cylinder 18 modules across, a version 6 to 45. A mesh over
  the alignment patterns would cover it, and is now the one item in the backlog.

- **2026-08-17** — Nothing beyond 1024 pixels existed. `binarize` kept its
  per-block means in a fixed `[128 x 128]u8` on the stack and clamped its loops
  to it, so only the first 1024 x 1024 pixels of any image were binarised at
  all: the rest of the bitmap was never written, and the finder scan then read
  whatever the caller's scratch buffer already contained. The same symbol read
  at (100, 100) of a 1200 x 1200 frame and was `NotFound` at (1000, 1000) — and
  the module's README opened with a 1920 x 1080 example, so the documented use
  was blind over 47 % of the frame and its bottom 56 rows. The row scanner had
  the same shape of bug at 512 runs per row.
  Both are now sized from the image out of the caller's scratch, so
  `scratchSize` covers the bitmap, the block means (+12.5 %) and two rows of
  runs, and the stack loses 28 KB. Tests size their buffers with `scratchSize`
  instead of open-coding a layout that has now changed twice.
  The test that would have caught it puts a symbol in **each corner** of a
  frame larger than 1024 in both axes, with the scratch pre-filled `0x00` and
  `0xFF` in turn: one position cannot find "a region of the frame is not
  processed", and identical answers from opposite fills is what "no
  uninitialised memory is read" means from outside.

- **2026-08-17** — Two things that were the same thing. Finders are now located
  with **connected components**: each row's dark runs are labelled as the scan
  goes, and a candidate is required to be a *ring* — the outer band either side
  of the centre one region, joined where the scan line cannot see it. A fence, a
  line of text and a symbol's own data region are three separate regions, so the
  test throws away nearly everything the ratio alone accepts, and it needs no
  second scan line to be intact, which a scratched finder may not have. Labelling
  is by runs rather than pixels — a label per pixel would be 16x this module's
  whole scratch buffer, a row of runs plus a union-find is a few kilobytes.
  And the grid is now **fitted by least squares to every alignment pattern it can
  find**, not just to the three finder corners. Three points fix an affine map
  exactly, which sounds sufficient and is the problem: every error in them lands
  undiluted in the map and is extrapolated across the symbol, so at version 37
  the far corner is 158 modules away and half a pixel becomes half a module.
  Together: a rotated version 37 at 3 pixels per module went from **9 of 72
  angles to 68**, and version 24 at 4 pixels from 4 of 72 to 71. The small end
  moved the other way — a version 1 at 3 pixels went from 63 to 57 — and 3 pixels
  per module is now stated as the floor rather than implied.
  The ring test fails on a small symbol, where a three-pixel light band can be
  welded shut by binarisation, so the whole scan repeats without it when the
  first pass produces nothing readable. Which pass won is settled by asking
  `qr.decode`, because at version 1 the timing patterns are five modules long and
  cannot discriminate; that does not make this a decoder — the caller still gets
  a grid and still has to decode it — it chooses between two grids of our own.
  One defect worth recording: `Fit` takes module indices, `Grid.at` samples
  module centres, and fitting on one while sampling on the other is half a module
  of error **everywhere**. Uniform error leaves the finders, the triple score,
  the dimension and every intermediate value looking correct, and only the decode
  fails.

- **2026-08-17** — Rotation at any angle. The module shipped a documented limit
  of "about ten degrees", attributed to `confirmVertical` walking a strictly
  vertical column. That attribution was wrong, and measuring instead of reading
  is what showed it: finders are located at 45° perfectly well, because a line
  through the centre of a square crosses every concentric ring in proportion at
  any angle. What breaks is the **length** the same scan reports — a chord across
  a square tilted by `t` is `side / cos(t)`, so at 45° every module measures 1.41
  pixels too wide, the version comes out four sizes off, and the symbol is
  unreadable with the finders, the triple score and the sampling all looking
  correct. `orient` now takes the tilt from the top edge and corrects for it,
  using each finder's largest scan-line unit rather than its mean, since only the
  chord through the centre has a length the tilt determines.
  Two further limits surfaced behind that one. The candidate list held sixteen
  finders, which a rotated version 13 overflows with false positives from its own
  data region before the third real finder is reached — the symbol was then
  missed for want of a slot; it holds sixty-four now. And the dimension was
  trusted rather than checked, so a module estimate half a percent out produced a
  perfectly-sampled grid of the wrong size, reported by `qr.decode` as a format
  error that reads like a problem with the picture; the neighbouring legal sizes
  are now sampled too and scored on the timing patterns.
  Measured across five versions × three module scales × 5° steps, this reads at
  every angle up to version 24. Version 37 at 3 pixels per module is the
  remaining wall, at about 40 %, and it is an alignment-pattern problem rather
  than a rotation one.
- **2026-08-17** — New module: locate a QR symbol in a grayscale image and sample
  it into a `qr.Matrix`. Luma plus an explicit `stride` is the input, because the
  two real sources — a V4L2 Y plane and a browser canvas — differ in exactly that
  way, and `lumaFromRgba` bridges the second. Allocation-free over a caller-owned
  scratch buffer, so it runs on a device and in wasm32.
  Three defects worth recording, all found by making the tests reproduce what a
  capture actually looks like rather than by reading the code: candidate finders
  were merged with a running halving, which weights the last row that saw them
  and dragged every centre down by half a finder; the best three candidates were
  taken as the first three, so one false positive inside the data region ruined
  an otherwise perfect read; and the cross product deciding top-right from
  bottom-left had its sign inverted, which transposes the symbol into a grid that
  samples cleanly and decodes to nothing. Perspective is a documented limit, not an
  oversight.
