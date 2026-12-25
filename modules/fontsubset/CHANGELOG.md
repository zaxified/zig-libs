# `fontsubset` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **SECURITY, fix** (`subset`, in the releases since tag `2026-12-23`): small
  fonts could cost seconds: `gvar` tuples that list no points cost no step (258 KB, 14 s); a chain
  of composites moved every point again at every level (5 KB, 2.5 s, 291 MiB); features naming one
  long lookup list (87 KB, 1 s, 320 MiB); layout subtables over one run of bytes wrote 32 MB from
  75 KB and took 7 s to compress. All are counted now, and a WOFF or WOFF 2.0 result is refused
  (`Malformed`) when the font file would be over 4 times the source plus 1 MiB.
- **2026-12-25** — **SECURITY, fix** (`subset`, in the releases since tag `2026-12-23`): fonts of
  130 to 280 KB cost 3 to 26 seconds or up to 4 GiB: a language system that many scripts name,
  lookup visits that cloned a glyph set for one step, tuples of a glyph with 32 767 contours, shared
  point numbers kept for every glyph naming them; hint removal took the square of a charstring's
  length. All are priced now, and **every call has a cap on its working memory**
  (`Options.max_working_memory`, `Kerning.Options.max_working_memory`, default 1 GiB; past it
  `Malformed`). No font of this machine's 2767 is refused that was taken, and the outputs are the
  same. `Kerning` (not released): `max_pair_regions` is now `max_pair_cost` (2^16, with the axes).
- **2026-12-25** — **Fix** (`subset`, in the releases since tag `2026-12-23`): real fonts were
  `error.Malformed` (255 files of the Noto families Serif Devanagari, Serif Bengali, Looped Thai and
  Lao, Sans Arabic, Adlam Unjoined and Siddham) because a coverage of a context rule names a glyph
  twice or has ranges that touch. A coverage that pairs no value with its glyphs is read as a set,
  as fontTools and HarfBuzz read it, and written without the doubles. One that does stays strict.
- **2026-12-25** — **SECURITY, fix** (`subset`, in the releases since tag `2026-12-23`): a font of
  a few hundred KiB could cost minutes of CPU or gigabytes of memory, as many small records may
  name one large one and the walk of it was not counted. Variation store: the region indices of all
  `VarData` are bounded before they are walked, and the deltas of device tables and `MVAR` come from
  a budget. Layout tables: extension lookups, contextual rules and rule sets, lookup records, mark
  classes, language systems, repeated features and pixel-size device tables are counted too. All of
  these are `error.Malformed` past the budget. `gvar`/`cvar` tuples pay for axes past 64. `Kerning`
  (not released) also refuses lookups times regions of one delta above `max_pair_regions` (16 384).
- **2026-12-25** — **SECURITY, fix:** where `usize` has 32 bits (`linux32`, `wasm32`), products of counts read from the font overflowed: a panic in safe builds on a hostile font, in pair positioning by class and ligature attachment (`subset`), the variation store, and `Kerning.init`. They are `error.Malformed` now.
- **2026-12-25** — Fix (`Kerning`, not released before): a lookup without subtables was not counted and still walked, so 30000 of them made each glyph cost 30000 passes. They are dropped; reading long lookups is charged to the work budget; a variable font whose deltas read more than `max_var_regions` (1024) regions is `Malformed`.
- **2026-12-25** — New: `Kerning`, pair kerning of a run of glyphs from the `GPOS` `kern` feature (pair formats 1 and 2, extension lookups, lookup flags, variable-font instances), else the old `kern` table; checked against HarfBuzz. Additive: nothing else changes.
- **2026-12-23** — **SECURITY:** packing the layout tables finds equal ones in a table hashed
  under a secret key (`keyedhash`). Before, a font file whose GSUB/GPOS/GDEF tables were chosen
  to collide under the fixed hash of `std` made subsetting take time in the square of their
  number. Output unchanged. New dependency `keyedhash`. The tests in `layout.zig` now run (the
  module's test block did not import the file).
- **2026-12-23** — **ADDITIVE:** `Options.woff2_hmtx` (default off, as fontTools): the WOFF 2.0 transform of
  `hmtx` (§5.4), which leaves out the side bearings that equal their glyph's `xMin`. TrueType only.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** tests of the no-panic work limits and of CFF
  dehinting and desubroutinizing against fontTools' bytes (delta mutation run, SPEC).
- **2026-12-22** — **Fix:** `Options.desubroutinize` on a CID-keyed font whose global subroutine calls
  a local one. A local call now resolves in the font dict of the glyph being inlined; before, the
  font was refused as `error.Malformed` when the dicts' local subroutines gave different hints, and
  where they gave the same ones every glyph got the body of the first dict that reached the global
  subroutine, a wrong outline without an error.
- **2026-12-22** — **BEHAVIOURAL, not breaking:** with `Options.hinting` off (the default of the PDF
  path, so `pdfwrite` output changes for CFF fonts) a CFF subset drops its hints the way fontTools'
  `remove_hints` does: stems, hint masks and their mask bytes from every charstring and
  subroutine, and the Private DICT's blue values, stem widths and snaps. A charstring with stack
  arithmetic before a hint operator keeps its hints. Hinting on is unchanged.
- **2026-12-22** — New option `Options.desubroutinize` (default off), additive: inline every
  subroutine call of a CFF subset so the file has none (fontTools' `desubroutinize`); a call whose
  number is not a literal is `error.Malformed`.
- **2026-12-22** — **BEHAVIOURAL, not breaking (no-panic sweep: newly refused input, `error.Malformed`
  in every case):** a variable font with more than 1 024 axes (a real one has a dozen); a variation
  store whose tuples, read whether they count at the location or not, ask for more points than the
  budget holds; a composite tangle (each part held twice, level after level) that visits more
  glyphs than the budget holds; a `cmap` format 12 whose groups name more than 0x110000
  characters together (groups lying over each other); a CFF font whose font dicts name Private DICTs
  and subroutines longer together than the table plus 64 KiB (256 dicts naming one big DICT); a
  CFF glyph set whose charstrings run more than 2^24 tokens plus 64 a byte of the table; a web
  font whose context-by-classes lookup covers more glyphs than the step budget holds. Before, each
  of these cost seconds to hours or hundreds of megabytes of a few kilobytes of font. Arithmetic
  on 32-bit targets (`fvar`, `gvar` and `MVAR` sizes, the collection's face offset, the WOFF 2.0
  size bound) no longer overflows. No error member or option changed.
- **2026-12-22** — **ADDITIVE:** `Options.layout_features` (`LayoutFeatures`: `.default`, `.all`,
  `.only` a list of tags) and `Options.layout_scripts` (`LayoutScripts`: `.all`, `.only` a list of
  `LayoutScript`, a script tag and optionally one language, `dflt` for its default) choose the
  features and scripts a web font's layout tables keep and its closure follows, as fontTools'
  `--layout-features` and `--layout-scripts`. Defaults unchanged. Checked against fontTools 4.61.1
  given the same options (SPEC § Anchoring).
- **2026-12-22** — **BEHAVIOURAL, not breaking:** the web font of a variable font now has the
  instance's layout tables, as fontTools' instancer makes them with every axis pinned: the first
  `FeatureVariations` record whose conditions hold at the location replaces the features it names
  (the glyphs it substitutes join the closure, so the glyph count can change), and GDEF's item
  variation deltas are added, rounded, to the anchors, value records and ligature carets they
  vary. Before, they were the default location's. A damaged `FeatureVariations` record or item
  variation store the instance reads refuses the web font with `error.Malformed`; a static font
  and a subset for PDF do not read them, as before. IBM Plex Sans Var's narrow instances now keep
  the glyph fontTools keeps.
- **2026-12-22** — **BEHAVIOURAL, not breaking (same glyphs and rules, fewer bytes):** a web font's
  `GSUB`, `GPOS` and `GDEF` are packed as fontTools' packer packs them: equal subtables (coverages,
  class definitions, rule sets, anchors, devices, features, lookups) written once, in its order,
  Extension lookups only when a 16-bit offset would overflow otherwise; a single substitution
  whose glyphs all move by one delta is written in format 1. Every table is now the size fontTools
  writes for the same content (Inter's GSUB 5 162 → 2 028 bytes, fontTools 1 992; GPOS 3 920 →
  3 890, fontTools 3 830; SPEC § Anchoring).

- **2026-12-22** — **BREAKING (exhaustive switches over `SubsetError`); ADDITIVE; BEHAVIOURAL:**
  a variable TrueType font is no longer refused with `VariableFont`: every subset of it is a
  static instance, as fontTools' instancer writes it with every axis pinned (`gvar` deltas with
  IUP, phantom-point advances and side bearings, `avar`, `cvar`, `MVAR`, weight/width/slant;
  `fvar`, `gvar`, `avar`, `cvar`, `HVAR`, `MVAR`, `STAT` left out). New `Options.axes`
  (`[]const AxisValue`, tag and value; default: the font's default instance; out-of-range values
  clamped), `Font.axisCount`, `Font.axis`, `Font.namedInstanceCount`, `Font.namedInstance`, the
  types `Axis`, `AxisValue`, `NamedInstance`, and the field `Font.variation`. New
  `SubsetError.InvalidAxis` (an unknown or repeated tag, NaN, or any axis for a static font).
  `VariableFont` now means only a variable CFF font or an `avar` 2 with a variation store; a
  damaged variation table is `Malformed` at `parse`. A consumer that embedded nothing for such a
  font (pdfwrite) now gets the default instance. The web font's ligature carets whose device
  table is dropped are written in format 1 instead of format 3 without a device (OTS refused
  those). Checked against fontTools 4.61.1 on ten variable fonts and a fixture, at five or
  seven locations each (SPEC § Anchoring).
- **2026-12-22** — **ADDITIVE; BEHAVIOURAL, not breaking, for the web font:** a web font
  (`Options.cmap` or a WOFF flavor) now keeps the font's `GSUB`, `GPOS` and `GDEF` subset as
  fontTools' subsetter does with its default options: its default feature list (`liga`, `kern`,
  `mark`, `calt`, `ccmp`, the Arabic and Indic forms…), the glyphs the GSUB closure reaches added
  behind the set's (ascending by the font's id), lookups, features and languages that end up
  empty dropped. So a web font's bytes change for existing callers, and its glyph count may grow.
  New `Options.layout` (default true) leaves the layout tables out when false; a subset for PDF
  never reads or writes them, so its bytes are unchanged. A damaged `GSUB`, `GPOS` or `GDEF` is
  `error.Malformed` for the web font (with `layout = false`, or for PDF, the font still subsets),
  and so is one that would take more than 2^26 steps or nest lookups more than 64 deep, and,
  as fontTools refuses them, a substitution whose coverage and array counts disagree (single
  format 2, alternate, ligature, reverse chaining) or a lookup record past its input.
  New field `Font.directory`, the table directory (its `find` answers a table by tag).

- **2026-12-22** — **ADDITIVE:** new `Options.flavor` (`.sfnt`, the default and the file as before;
  `.woff2`; `.woff`) packs the web font for a browser and implies `cmap`. WOFF 2.0: one Brotli
  stream at quality 11, font mode (new dependency on the `brotli` module), with the `glyf`/`loca`
  transform (its bytes equal fontTools'), `head` flag bit 11 set, `loca` long when the `glyf` a
  decoder rebuilds could pass 128 KiB; a CFF font's tables untransformed. WOFF 1.0: each table
  zlib-compressed. An outline the WOFF 2.0 transform cannot carry (end points that go back, a
  contour of 65 536 points, a flag run or instructions past the glyph) is `error.Malformed`,
  which the plain font file would have carried as it is.

- **2026-12-22** — **Behaviour change: `Font.parse` now accepts OpenType fonts with CFF
  outlines** (it answered `error.CffOutlines` before; that error is now only for CFF2). Callers
  that embed the subset as `FontFile2` must check the new `Font.outlines` (`.truetype` /
  `.cff`). A CFF subset is CID-keyed (ROS Adobe-Identity-0, CID = glyph id), its glyphs
  numbered in the order of use as for TrueType; subroutines are kept, unused ones dropped and
  the rest renumbered as fontTools does, the whole INDEX kept unchanged where a call's number
  is not written before it; font dicts not in use are dropped; `Font.cff` of the parsed subset
  is the program for `FontFile3` /CIDFontType0C. A glyph built by `seac` in the set is refused
  (`error.SeacGlyph`, new in `SubsetError`). CFF hints are kept whatever `Options.hinting`
  says. New `Options.cmap` writes a web font: a `cmap` of the characters kept (format 4, and 12
  beyond the basic plane) with `name`, `OS/2` and `post` version 3. New fields `Font.os2` and
  `Font.post`.

- **2026-12-19** — New module: reads TrueType (`glyf`) fonts for embedding in documents
  (characters to glyphs, advance widths, metrics, PostScript name, embedding permission,
  collections) and writes a subset of the glyphs used, numbered in their order of use, with the
  components of composite glyphs, with or without hinting.
