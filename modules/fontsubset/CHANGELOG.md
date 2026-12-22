# `fontsubset` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
