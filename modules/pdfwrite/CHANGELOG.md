# `pdfwrite` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
