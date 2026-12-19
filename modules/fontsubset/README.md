# fontsubset

**TrueType fonts read for embedding, and subsets of them.** A document that carries its font
(PDF, mostly) needs the glyph of each character, the advance widths, a few metrics, and a font
file with only the glyphs it used. This module answers the first three from the font's tables and
writes the last.

- **Model after:** typst's `subsetter` (Rust) for the shape of the result; fontTools
  (`pyftsubset`) as the oracle. **Platform:** any. **Role:** codec. **Concurrency:** reentrant
  (a `Font` is a value that points into the caller's bytes). **Deps:** none.
- **Status: in development** (a new module; its first consumer writes PDF reports).

## Use

```zig
const fontsubset = @import("fontsubset");

const font: fontsubset.Font = try .parse(ttf_bytes, 0);

// while text is written: glyph, its id in the subset to come, its width
var used: fontsubset.GlyphSet = try .init(gpa);
defer used.deinit(gpa);
const gid = font.glyph('ř') orelse 0; // 0: the "missing" box
const id = try used.add(gpa, gid); // 1 for the first glyph used, 2 for the next…
const width = font.advanceMille(gid); // thousandths of the em

// at the end: exactly those glyphs, and what composites are made of
const file = try fontsubset.subset(gpa, &font, &used, .{ .hinting = false });
defer gpa.free(file);
```

Also: `ascent`, `descent`, `line_gap`, `cap_height`, `x_height`, `bbox`, `weight`, `italic_angle`,
`fixed_pitch`, `postscriptName`, `embedding` (what the font's `fsType` allows; a subset of a font
that forbids it is refused), faces of a collection (`faceCount`, the second argument of `parse`).

The ids follow the order of first use, so text can be written before the set is complete. The
result is a font program for a document, not an installable font: no `cmap`, names or layout
tables.

A runnable version: [`example/main.zig`](example/main.zig).

## Verify

```
scripts/modtest fontsubset
```

Provenance: original work of the zig-libs authors (MIT). The design of the subset (closure over
composite glyphs, renumbering, the tables kept) was studied in typst's `subsetter`, see
[`NOTICE`](NOTICE); no code was copied. The test font is drawn by `tools/make_fixtures.py`.
