# fontsubset

**OpenType fonts read for embedding, and subsets of them** — TrueType (`glyf`) and PostScript
(`CFF `) outlines. A document that carries its font (PDF, mostly) needs the glyph of each
character, the advance widths, a few metrics, and a font file with only the glyphs it used. This
module answers the first three from the font's tables and writes the last; on request the subset
is a web font instead, with a character map.

- **Model after:** typst's `subsetter` (Rust) for the shape of the result; fontTools
  (`pyftsubset`) as the oracle. **Platform:** any. **Role:** codec. **Concurrency:** reentrant
  (a `Font` is a value that points into the caller's bytes). **Deps:** `brotli` (WOFF 2.0).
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

**CFF fonts** (`.otf`, `font.outlines == .cff`) are subset too, CID-keyed (Adobe-Identity-0,
CID = glyph id), with their subroutines kept but pruned and renumbered as fontTools does. In a
PDF the subset's `CFF ` table goes in as `FontFile3` /CIDFontType0C:

```zig
const sub: fontsubset.Font = try .parse(file, 0);
const program = sub.cff.?; // FontFile3 /Subtype /CIDFontType0C, descendant font CIDFontType0
```

A glyph built by `seac` (an accented glyph of old Type 1 conversions) is refused
(`error.SeacGlyph`); CFF hints are kept whatever `hinting` says. CFF2 (variable PostScript
outlines) is refused.

**Variable fonts** (TrueType, `font.axisCount() > 0`) are written as a static instance, as
fontTools' instancer pins every axis: outlines, advances and side bearings at the location, the
variation tables left out. With no axes given the subset is the default instance; a value outside
an axis's range is clamped; a tag the font does not have is `error.InvalidAxis`:

```zig
const axes: []const fontsubset.AxisValue = &.{ .{ .tag = "wght".*, .value = 650 }, .{ .tag = "wdth".*, .value = 90 } };
const bold = try fontsubset.subset(gpa, &font, &used, .{ .axes = axes });
defer gpa.free(bold);
// a named instance: var buf: [8]fontsubset.AxisValue = undefined;
// const ni = font.namedInstance(2, &buf).?; ... .{ .axes = ni.axes }
```

`Font`'s metrics (`advanceMille`, `ascent`…) are the default location's. For the widths of an
instance at other values, parse the subset and ask it by the set's ids:
`(try fontsubset.Font.parse(bold, 0)).advanceMille(id)`. A web font's layout tables are the
location's too, as fontTools' instancer writes them: the glyphs a font swaps in by location
(`FeatureVariations`, `rvrn`) and anchors and kerning moved by their variation deltas.

**Kerning** for a writer that places glyphs one after another: the pairs of `GPOS` (or the old
`kern` table), read once per font, applied to runs of the source font's glyph ids.

```zig
var kerning = try fontsubset.Kerning.init(gpa, &font, .{}); // .script, .language, .axes
defer kerning.deinit();
var adjust: [2]i32 = undefined;
try kerning.adjust(&.{ font.glyph('A').?, font.glyph('V').? }, &adjust);
// adjust[0] (font units, mostly negative) is added to the advance of 'A'
```

**Web fonts:** `.{ .cmap = true }` adds a `cmap` of the characters whose glyphs were asked for
(format 4, and 12 beyond the basic plane), `name`, `OS/2` and `post` (version 3): what browsers'
sanitizer wants. Leave it off for PDF. A web font also keeps the font's `GSUB`, `GPOS` and
`GDEF` (ligatures, marks, kerning, contextual and Arabic forms), subset as fontTools' subsetter does
with its default features; the glyphs those rules can produce from the set are added behind the
set's ids. Equal subtables are written once, as fontTools' packer does. `.layout = false` leaves
the layout tables out; a damaged one refuses the web font (`error.Malformed`). Other features or
fewer scripts, as fontTools' `--layout-features` and `--layout-scripts`:

```zig
const tr = try fontsubset.subset(gpa, &font, &used, .{
    .cmap = true,
    .layout_features = .{ .only = &.{ "kern".*, "mark".*, "mkmk".*, "locl".* } }, // no liga; .all for every one
    .layout_scripts = .{ .only = &.{ .{ .tag = "latn".*, .lang = "TRK ".* }, .{ .tag = "latn".*, .lang = "dflt".* } } },
});
defer gpa.free(tr);
```

What a browser is served:

```zig
// WOFF 2.0: Brotli (quality 11) with the glyf/loca transform, as fontTools makes it
const woff2 = try fontsubset.subset(gpa, &font, &used, .{ .flavor = .woff2 }); // implies .cmap
defer gpa.free(woff2); // serve as font/woff2
// (.woff2_hmtx = true adds the hmtx transform, a few hundred bytes; off by default)
// WOFF 1.0 (zlib per table) for old browsers: .{ .flavor = .woff }
```

A runnable version: [`example/main.zig`](example/main.zig).

## Verify

```
scripts/modtest fontsubset
```

`zig build interop-fontsubset [-- fonts…]` checks subsets against fontTools (needs python3 with
fontTools; `OTS_SANITIZE=<ots-sanitize>` adds the browsers' sanitizer; web fonts also as WOFF 2.0
and WOFF; variable fonts at several locations against fontTools' instancer), see SPEC § Anchoring.

Provenance: original work of the zig-libs authors (MIT). The design of the subset (closure over
composite glyphs, renumbering, the tables kept, CID-keyed CFF) was studied in typst's
`subsetter`, the handling of CFF subroutines and of layout tables in fontTools' subsetter, the WOFF 2.0 and WOFF writers'
choices and the instancing of variable fonts (`varLib.instancer`, `iup`) in fontTools, see [`NOTICE`](NOTICE); no code was copied. WOFF follows the W3C WOFF 1.0
and WOFF 2.0 Recommendations. The test fonts are drawn by `tools/make_fixtures.py` (the variable one by
`tools/make_var_fixture.py`).
