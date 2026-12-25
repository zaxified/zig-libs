# `pdfwrite` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE: `TextStyle.kerning` (false by default): `Page.text` and `textRotated` place the glyphs of a pair with `TJ` as the font's `kern` says (`fontsubset.Kerning`), and `Document.textWidth` measures the same. A text in which nothing moves is written as before, byte for byte; a font with damaged layout tables is `BadFont` only for a kerned call (no new `Error` member). `freeText` is not kerned. `addFont` now reads the font's kerning tables, so it allocates a little more.
- **2026-12-23** — Performance: `destination` and `finish` look names up in a set instead of a list. Fix: a `freeText` rectangle with an edge past ±1e9 is refused before the font is named in the document.
- **2026-12-22** — **BREAKING** (two new `Error` members, `textWidth` may return `BadFont` and `fontInfo`
  returns an error union, so callers add `try`): calls that indexed out of bounds or reached an `assert` are errors. A `FontId` that is not the document's is `BadFont`
  (`fontInfo` too,
  as `error{BadFont}!*const Font`), an `ImageId` `BadImage`, a
  `ShadingId` `BadShading`; `Page.end` twice and `Document.finish` twice are `Finished`; `beginPattern` refuses a matrix whose `c` or `d` times the cell's height,
  plus `e` or `f`, passes ±1e14 (`BadNumber`); `Page.deinit` on a tile's page does nothing.
- **2026-12-22** — ADDITIVE (no new `Error` member and no new arm of a public enum: the refusals are the existing `BadAnnotation`, `BadNumber`, `InvalidUtf8`, `UnmappedText`, `BadPattern`, `Untagged`, so no exhaustive `switch` breaks; new types `FreeTextStyle`, `ShapeStyle`, new functions only). More annotations: `Page.freeText(rect, text, FreeTextStyle, AnnotSpec)` (`/FreeText`: left-aligned text with line breaks at `\n` in a font of the document, optional frame and background; its appearance stream draws the text with the document's embedded font through the shared page resources, which `finish` writes, so the font's object number need not be known when the call is made; `/DA` names that font and `finish` adds an `/AcroForm` without fields whose `/DR /Font` holds the fonts, only in a document that has a free text), and the cheap kinds `Page.annotLine(from, to, ShapeStyle, AnnotSpec)` (`/Line` with `/L`), `Page.annotSquare(rect, ShapeStyle, AnnotSpec)` and `Page.annotCircle(rect, ShapeStyle, AnnotSpec)` (`/Square`, `/Circle` with `/IC` for a fill, `/BS` solid or dashed). Each has an appearance stream, the print flag, `/Contents` and `/T` as text strings (UTF-16BE beyond ASCII) and, in a tagged document, is a kid of the open `annot` element, as `note` and `markup` are. Refused with `BadAnnotation`: no text, a size, rectangle, outline or frame that is not above 0 (a frame also under half the shorter side), a font that is not the document's, two equal points, a dash that is none; a refused call leaves the document as it was. `UnmappedText` as for `Page.text` at PDF/A levels U and A. Valid under PDF/A-2 and -3 (b, u, a) and PDF/UA-1 (veraPDF 1.30.4, `tools/verapdf_check.py`). No automatic wrapping; popup, ink, stamp and file-attachment stay in the Backlog.
- **2026-12-22** — ADDITIVE (no new `Error` member, no new arm of a public enum: `BadShading` covers the refusals, so no exhaustive `switch` breaks). Sweep gradients: `Document.addSweepShading(Sweep)` makes an angular gradient about a centre, painted with `Page.shade` / `Page.fillShading` like the axial and radial ones (so also inside a clip); new `Sweep` (`cx`, `cy`, `start_angle`, `end_angle` in degrees counterclockwise as seen, null for one full turn, `area`, `stops`; the same stop list as the other gradients, at most 97 stops). The PDF has no sweep shading, so it is a type 1 (function-based) shading over `area` whose type 4 PostScript calculator function turns the point into the angle, then into the colour between the two stops around it (the way krilla does it); past `end_angle` the last colour goes on, nothing is painted outside `area`. An end before the start, a span over 360 degrees, an empty area, fewer than two stops or an offset list that is not 0 to 1 are `BadShading`, a non-finite number `BadNumber`. A document that makes no sweep is byte for byte what it was. veraPDF 1.30.4 accepts the example's sweep page as PDF/A-3b, 3u, 3a, 2b, 2u, 2a and PDF/UA-1 (type 4 functions are allowed); poppler and ghostscript draw the same colours at the angles the checker samples; 1,000,000 fuzz runs clean with sweeps in the grammar.
- **2026-12-22** — **BREAKING** (one new `Error` member, `BadAnnotation`, and one new arm of the public enum `Role`, `annot`: an exhaustive `switch` on `Error` or on `Role` must name them), otherwise ADDITIVE. Annotations beyond links: `Page.note(at, NoteIcon, AnnotSpec)` (`/Text`) and `Page.markup(MarkupKind, rects, AnnotSpec)` (`/Highlight`, `/Underline`, `/StrikeOut` with `/QuadPoints` in the order top left, top right, bottom left, bottom right); each has an appearance stream (`/AP /N`, so PDF/A takes it), the print flag, `/Contents` and `/T` as text strings (UTF-16BE beyond ASCII) and in a tagged document is a kid of the open `annot` element (`Role.annot`, `/S /Annot`; `Untagged` with none, `MissingAlt` with a PDF/UA claim and no text); new `NoteIcon`, `MarkupKind`, `AnnotSpec`, `note_size`; a rectangle of no area is `BadAnnotation`. PDF/A-2: new `PdfA.part` (`Part` `.three` default, `.two`) writes `pdfaid:part` 2 at levels B, U and A and refuses `Document.attach` under it with `BadAttachment` (an embedded file must itself be PDF/A in part 2, which the module cannot prove); a document made with the default is byte for byte what it was. The internal `Page.links` list is `annots`. veraPDF 1.30.4 accepts the example's annotation page as PDF/A-3b, 3u, 3a, 2b, 2u, 2a and PDF/UA-1 and refuses an annotation with no `/AP`; 66 of 66 mutants of the new code killed (10 survived the first run and got tests); 1,000,000 fuzz runs clean with note and markup calls in the grammar (each kind reached, tagged and refused ones too).
- **2026-12-22** — **BREAKING** (one new `Error` member, `BadPattern`: an exhaustive `switch` on `Error` must name it), otherwise ADDITIVE and BEHAVIOURAL, not breaking. Tiling patterns: `Document.beginPattern(PatternSpec)` starts a coloured pattern (`PatternType 1`, `PaintType 1`: a cell of `width` by `height`, `x_step`/`y_step`, a `Matrix` in the page's y-down coordinates), you draw the cell on `Tile.page` with the calls of `Page` (paths, rectangles, lines, images, gradients, clips, opacity; no text, link, tag or nested pattern: `BadPattern`), `Tile.finish()` gives a `PatternId` (equal cells are one pattern), and `PathStyle.pattern` or `Page.fillPattern(rect, id)` fill with it; new `PatternSpec`, `Matrix`, `PatternId`, `Tile`, `PathStyle.pattern`. A document that uses no pattern is byte for byte what it was. `Document.addPng` now reads interlaced (Adam7) PNG files (every colour type and depth; the inflated size is the exact sum over the seven passes, so the decompression-bomb bound stays) and draws an animated (APNG) file as its default image (`IDAT`; `acTL`, `fcTL` and `fdAT` are CRC-checked and skipped): both were refused with `BadImage` before, so every file that loaded still loads the same and files that were refused now load; `PngInfo` has a new defaulted field `interlaced`. veraPDF 3b, 3u, 3a and PDF/UA-1 accept patterns (a cell's content is not marked content); 1,000,000 fuzz runs clean with interlaced, animated and pattern calls; 132 of 139 mutants of the new code killed, 7 equivalent.

- **2026-12-22** — ADDITIVE: `Document.addPng(bytes)` takes a PNG file (1,000,000 fuzz runs clean, 93 of 98 mutants killed, 5 equivalent): grey, RGB, palette, grey with alpha and RGBA, at 1, 2, 4, 8
  and 16 bits (16 is reduced to 8, palettes expanded), chunk CRCs and the zlib Adler-32 checked, all five filters;
  alpha and `tRNS` become the soft mask, as for `addImage`. It is decoded and written again, not passed through
  (SPEC, Design decisions). Interlaced (Adam7) and animated files, an unknown critical chunk, bad CRCs or chunk
  order, data of a size the header does not give (a decompression bomb) and more than `png_max_side` (16384)
  pixels a side or `png_max_pixels` (2^24) in all are refused with the existing `BadImage`: no new `Error`
  member, so nothing breaks. New: `pngInfo(bytes)` (size, depth and colour type of the header), `PngInfo`,
  `PngColor`, `png_max_side`, `png_max_pixels`. Output of earlier calls is byte for byte what it was. The example
  takes `png file.png...` (a page of pictures); `tools/verapdf_check.py` draws 25 PNGs (every colour type and
  depth, 5 written by Pillow), compares poppler's pixels with the source and asks veraPDF for PDF/A-3b, 3u, 3a and
  PDF/UA-1.
- **2026-12-22** — BREAKING (a new `Error` member, for an exhaustive `switch`) but otherwise ADDITIVE: stroke caps, joins and the miter
  limit (`Stroke.cap`, `.join`, `.miter_limit`: `J`, `j`, `M`, written only when they differ from the PDF default, and
  undone after the stroke; a limit below 1 is `BadNumber`); page labels (`Document.setPageLabel`, a `/PageLabels` number
  tree: decimal, roman, letters, prefix, start); constant opacity and blend modes (`Page.pushGraphicsState` /
  `popGraphicsState` with `Transparency` and `BlendMode`: `/ExtGState` `ca`, `CA`, `BM`, one per combination in the
  document; an opacity outside 0..1 is `BadNumber`; masks are not done); internal links and named destinations
  (`Page.linkToPage`, `Page.destination`, `Page.linkToName`: `/Dest` in a link annotation, a `/Names /Dests` name tree;
  tagged documents take them through the `Link` element like `link`). New error `BadDestination`. Output of calls that
  do not use the new fields is byte for byte what it was. veraPDF 1.30.4: the example's `features` page is compliant as
  PDF/A-3b, 3u, 3a and PDF/UA-1.
- **2026-12-22** — `addFont` takes fonts with CFF outlines (version 1; `fontsubset.Font.parse` accepts them): the
  CID-keyed subset goes in as `/FontFile3` `/Subtype /CIDFontType0C` under a `CIDFontType0` descendant
  (Adobe-Identity-0, no `/CIDToGIDMap`); `/W`, `ToUnicode`, tagged output and PDF/A-3 levels B, U and A work as with
  TrueType, whose output is byte for byte what it was. `CffOutlines` now means CFF2 only. The example and
  `tools/check.py` take either kind of font.
- **2026-12-22** — Tagged PDF (screen readers, PDF/UA-1) and PDF/A-3 levels U and A: `Options.tagged` (needs a language) writes `/MarkInfo`,
  a `/StructTreeRoot` with a `Document`, a `/ParentTree`, `/Tabs /S` on the pages and a `/StructParents` key per
  page; `Page.tagOpen(role, Tag)` / `tagClose` open and close structure elements of the standard types (`Sect`,
  `H1`-`H6`, `P`, `L`/`LI`/`Lbl`/`LBody`, `Table`/`TR`/`TH`/`TD`, `Figure`, `Link`, `Span`) with `Alt`, `Lang`
  and a header cell's `Scope`; every drawing call is then one marked-content sequence (`BDC` with an MCID, or
  `/Artifact` inside `Page.artifactOpen` / `artifactClose`), and drawing outside both is `error.Untagged`;
  `Page.link` inside an open `Link` element adds the annotation as an `OBJR` kid (`/StructParent`, `/Contents`
  from the alt text). `PdfA.conformance` (`.b`, `.u`, `.a`) writes `pdfaid:conformance`; `PdfA.pdfua` also writes
  `pdfuaid:part` 1 with its extension schema. Tagged documents and levels U/A refuse text with a character the
  font lacks or a ToUnicode map may not hold (`error.UnmappedText`). New errors `Untagged`, `BadTag`,
  `MissingAlt`, `UnmappedText`. An untagged document is byte for byte what it was (digests in `tests.zig`).
  veraPDF 1.30.4: the example is compliant as PDF/A-3b, 3u, 3a and PDF/UA-1.
- **2026-12-22** — Rotated text, curves and gradients: `Page.textRotated` (degrees counterclockwise, a `Tm`
  rotation matrix); `Page.path` with `Segment`s (`m l c v y h`) painted by a `PathStyle` (fill, stroke or
  both, nonzero or even-odd), `Page.pushClipPath`, and the shapes `ellipse`, `arc` and `roundedRect`, built of
  Bezier curves of at most a quarter turn; `Document.addAxialShading` / `addRadialShading` (shading types 2
  and 3, a type 2 function for two stops, a type 3 stitching function for more) painted by `Page.shade` and
  `Page.fillShading` with `sh`; new errors `BadPath` and `BadShading`. The resource dictionary gains
  `/Shading` only when a shading exists, so earlier files are byte for byte the same.
- **2026-12-21** — PDF/A-3b and attached files: `Options.pdfa` (an ICC profile from the caller, XMP with
  `pdfaid`, `dc` and `xmp`, a caller's extension schema, the output intent), `Document.attach` (an
  `EmbeddedFile` with `Params`, a `Filespec` with `AFRelationship`, the catalog's `AF` and
  `EmbeddedFiles`); new errors `BadProfile`, `BadMetadata`, `BadAttachment`. veraPDF 1.30.4 passes the
  example as PDF/A-3B (`tools/verapdf_check.py`).
- **2026-12-19** — Review before the first release: a call refused for its arguments leaves the document as it was
  (some left half an operator in the page); a page freed without `end` no longer stops `finish`; a font
  asked only for characters it lacks is written; `popClip` without a clip is `NoClip`, not an
  assertion; addresses are percent-coded; dates, widths and dashes are checked; lossless, arithmetic
  and hierarchical JPEGs are `BadImage`, and so is a frame header whose length does not fit its
  channels.
- **2026-12-19** — New module: writes PDF 1.7 documents to a `std.Io.Writer`: text in embedded,
  subset TrueType fonts that can be searched and copied, lines, rectangles, clipping, images
  (grey, RGB, alpha, JPEG), links, bookmarks and document information.
