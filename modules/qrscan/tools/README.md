# `qrscan` verification instruments

Three instruments, run by hand. None is wired into `zig build`: all need a
**foreign toolchain** (Python + zxing-cpp, Pillow, segno; a venv, since zxing-cpp
is not installed system-wide). `zig build test-qrscan` must require none of it
(`CONVENTIONS.md` §9).

Only two kinds of instrument are kept here (`CONVENTIONS.md` §9): recipes for data the
tests pin, and oracles that drive a foreign implementation through the public API or
wire format. **Not adopted:** the audit's `probe.zig` (`p1`/`p1small`/`p1zero`,
`p2`/`p2scale`/`p2big`, `p3`/`p3sweep`, `p4`) — every one of those is a per-finding
probe or a benchmark of a since-fixed regression (F1 CRITICAL stride-overread, F2 HIGH
quadratic scan cost, F4 DOC unlabelled-finder fallback; all closed, see the module's
`CHANGELOG.md`), the two kinds `CONVENTIONS.md` §9 explicitly excludes. It anchors on
source text (line numbers, internal field names) that the fixes already moved.

Figures below were measured on 2026-09-17 against the tree as it stands.

## Does an independent decoder read the same symbols?

| tool | question it answers |
|---|---|
| `gen2.py` | Generates 37 flat/rotated/degraded images (segno, BSD-3-Clause + Pillow, MIT-CMU): v1-v22, 3-10 px/module, rotation 5-77°, blur, illumination gradient, σ=40 noise. |
| `gen3.py` | Generates 24 perspective images: v1/v4/v15, tilt 0-40° about the vertical axis, 6 px/module. |
| `oracle.py` | Runs **zxing-cpp** (Apache-2.0) over a corpus and diffs its verdict against `qrscan-demo` (`modules/qrscan/example/main.zig`, itself built only against `@import("qrscan")`/`@import("qr")`). ZXing is *run*, never read; ZBar (LGPL) is not used. |

The images are **not** committed (regenerate in seconds, ~20 MB) — only the recipe is,
per `CONVENTIONS.md` §9: an anchor nobody can re-take is an assertion, not evidence.

```bash
# one-time: a venv, since zxing-cpp isn't installed system-wide
python3 -m venv .zig-cache/o1-qrscan/venv
.zig-cache/o1-qrscan/venv/bin/pip install zxing-cpp pillow segno numpy

# the module's own example CLI, built against its published API only
scripts/lib/capped zig build-exe --cache-dir <scratch>/zc -OReleaseFast \
  -femit-bin=<scratch>/qrscan-demo \
  --dep qrscan --dep qr -Mmain=modules/qrscan/example/main.zig \
  --dep qr -Mqrscan=modules/qrscan/src/root.zig \
  -Mqr=modules/qr/src/root.zig

cd <scratch> && <repo>/.zig-cache/o1-qrscan/venv/bin/python3 <repo>/modules/qrscan/tools/gen2.py corpus2
<repo>/.zig-cache/o1-qrscan/venv/bin/python3 <repo>/modules/qrscan/tools/gen3.py corpus3
<repo>/.zig-cache/o1-qrscan/venv/bin/python3 <repo>/modules/qrscan/tools/oracle.py <scratch>/qrscan-demo corpus2 corpus3
```

**Measured 2026-09-17:**

- **Flat / rotated / degraded (37 images):** ZXing 33/37, qrscan 33/37 — **identical
  verdicts on every single image**. The 4 mutual misses are all the same perspective
  case (`persp_10`..`persp_40`) that both decoders reject; the audit traced this to a
  bad quad transform in `gen2.py`'s generator, not a module defect.
- **Perspective (24 images):** ZXing 24/24, qrscan 19/24. The 5 qrscan misses are all
  ≥30°: `v1_t30`, `v1_t40`, `v6_t40`, `v13_t30`, `v13_t40` — one `no QR symbol
  located`, the rest `found ... but its Reed-Solomon blocks carry more damage than its
  level can repair` (the module locates the symbol and declines rather than guessing).
  qrscan holds to 25° at v1/v15 and 30° at v4 — **better than the SPEC's own backlog
  note suggested**, so this is a conservative, not a false, limit.
- **Total: ZXing 57/61, qrscan 52/61.** Both figures match the original audit run
  exactly (37/37 and 24/24 case counts, same 4+5 misses).
- **Re-run 2026-12-05** after the finder-centre and alignment-pattern fixes (zxing-cpp 3.2.1):
  the same verdict as the previous tree on every one of the 61 images (ZXing 57/61, qrscan 52/61).
- **Re-run 2026-12-10** after the tilt fix (a lone alignment pattern is no longer dropped as an outlier, finder size and
  alignment runs per axis): `v6_t40` (a version 4) now reads, every other verdict unchanged — ZXing 57/61, qrscan 53/61.
  Of the four remaining perspective misses (`v1_t30`, `v1_t40`, `v13_t30`, `v13_t40` — the last two a version 15),
  `v1_t40` is now located and declined as unreadable instead of not located, and `v13_t30` is located as a version 15
  instead of a version 8.
- **Re-run 2026-12-13** after the finders' own edges became a second source of perspective (zxing-cpp 3.2.1): the four remaining
  perspective misses read. Identical verdicts on all 61 images: **ZXing 57/61, qrscan 57/61**; the four mutual misses are the
  broken transform of `gen2.py` above.
- **Re-run 2026-12-13** after the edge limit 2.0, the relaxed finders on the edge path and the ranked triples of `scanAll`: unchanged, **ZXing 57/61, qrscan 57/61**.

**Licences, verified at the installed package's own metadata (`pip show <pkg>`):**
zxing-cpp 3.1.1 → `License-Expression: Apache-2.0` (Apache License 2.0 text also
shipped under the wheel's `licenses/` directory); segno 1.6.6 → BSD License
(classifier); Pillow 12.3.0 → `License-Expression: MIT-CMU`. All permissive, no
copyleft obligation. ZBar (LGPL) is never installed or invoked by anything here.

## Tilt, rings, false positives, cost (2026-12-13)

`tilt.zig` renders the frames itself (a pinhole projection of a symbol painted with `qr`, about either axis, with an optional
in-plane turn; light discs on the finder rings; damage patches; noise, text-like, barcode, gradient, decoy and data-only frames
without a symbol) and scans them through the public API, one TSV row per frame. `zx_dir.py` reads the same frames, dumped as PGM,
with zxing-cpp. The expected text is the painted one, the expected grid the painted grid. Cost is counted, not timed.

```bash
V=.zig-cache/o1-qrscan/venv/bin/python3   # the venv above
zig build-exe --cache-dir <scratch>/zc -OReleaseSafe -femit-bin=<scratch>/tilt --dep qrscan --dep qr \
  -Mmain=modules/qrscan/tools/tilt.zig --dep qr -Mqrscan=modules/qrscan/src/root.zig -Mqr=modules/qr/src/root.zig
<scratch>/tilt sweep 4 <scratch>/imgs > sweep.tsv          # also: sweep 6, fine, ring, dmg, dmg2, neg
$V -I modules/qrscan/tools/zx_dir.py <scratch>/imgs zx.tsv  # the foreign verdict, joined on the name
valgrind --tool=cachegrind --cache-sim=no --cachegrind-out-file=/dev/null <scratch>/tilt cost noise scan 1   # and 4: (I4 - I1) / 3
```

`tilt sheet 3 <dir>` renders sheets of 2x2 to 5x5 labels (equal or mixed versions, upright or turned, some wrecked) and prints the texts `scanAll` read; `zx_dir.py` reads the dumped frames; kinds `sheet3`, `sheet5`, `sheet5w` for `cost`.

`tilt noise <px> <dir>` renders tilted, blurred symbols in two contrasts with 0 to ±90 of uniform noise on every pixel (512 frames);
`tilt noise2 <px> <dir>` puts the noise on harder scenes: a wide margin, a shadow, shot noise, a room around the label, black bars at the
frame's edge, Gaussian noise (480 frames). `tilt noisemulti 3` is `multi` under noise of ±6 to ±60. Kinds `paper`, `nsym`, `nsymrot` for `cost` are noisy paper and a noisy symbol, upright and
turned. **Measured 2026-12-14** (zxing-cpp 3.2.1): at 4, 6 and 8 px ZXing 960 and qrscan 1485 of 1536 `noise` frames; at 4 and 6 px ZXing
630 and qrscan 953 of 960 `noise2` frames; at 3 px (both modes) ZXing 307 and qrscan 403 of 992.

Results are in the SPEC ("Past 45 degrees, and rings broken by a tilt", "Labels on a sheet", "Pixel noise").
