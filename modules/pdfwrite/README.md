# pdfwrite

**Writes PDF 1.7 documents.** Pages of text in embedded TrueType and CFF (OpenType `.otf`) fonts, lines, rectangles, clipping,
images, links, text notes and highlights, bookmarks, the document's information, PDF/A-2 and -3 and tagged PDF. The caller decides what stands where; the
module writes it down, streaming, the same bytes for the same calls.

- **Model after:** typst's `pdf-writer` and `krilla` (Rust). **Platform:** any. **Role:** codec.
  **Concurrency:** one owner per document. **Deps:** `fontsubset`.
- **Status: in development** (a new module; its first consumer writes business reports).

## Use

```zig
const pdfwrite = @import("pdfwrite");

var doc: pdfwrite.Document = try .init(gpa, &file_writer.interface, .{ .title = "Faktura 1", .language = "cs-CZ" });
defer doc.deinit();
const font = try doc.addFont(font_bytes, 0); // the bytes outlive the document
const style: pdfwrite.TextStyle = .{ .font = font, .size = 10 };

var page = try doc.addPage(.a4);
defer page.deinit();
// points from the upper left corner, y down; a text's y is its baseline
try page.text(style, 50, 70, "Příliš žluťoučký kůň");
try page.text(style, 545 - try doc.textWidth(style, "99,00"), 70, "99,00"); // right-aligned
try page.line(50, 75, 545, 75, .{ .width = 0.5 });
// kerned pairs (the font's `kern`); `textWidth` with this style measures the same
try page.text(.{ .font = font, .size = 24, .kerning = true }, 50, 110, "AVATAR");
try page.end();

try doc.finish(); // fonts, page tree, table of objects; flushes the writer
```

Also: `fillRect`, `fillRects` (one shape, for bar codes), `strokeRect`, dashes with caps, joins and a miter limit (`Stroke`), `pushClip`/`popClip`,
`addImage` (grey, RGB, RGB with alpha), `addPng` (any colour type and depth, decoded to 8 bits, alpha and `tRNS` as a soft mask; interlaced files too, of an animated one the default image) and `addJpeg` (passed through), `link`, `linkToPage`, `destination` / `linkToName` (named destinations), `bookmark` (a tree), `setPageLabel` (roman front matter, "A-1"),
`pushGraphicsState` / `popGraphicsState` (opacity and blend modes),
`textRotated` (any angle), curves (`path` with `m l c v y h`, `ellipse`, `arc`, `roundedRect`, `pushClipPath`)
and gradients (`addAxialShading` / `addRadialShading` / `addSweepShading`, painted by `shade` / `fillShading`), page sizes and `landscape`, `compress = false` to read the contents.

Every font goes in as a subset of the glyphs used, with the characters they stand for, so text of
any script can be searched and copied. A font whose licence bits forbid that is refused.

**PDF/A-3b with an attached file** (an invoice with its XML inside, Factur-X style): give
`Options.pdfa` an ICC profile (the module ships none) and call `doc.attach(.{ .name = "factur-x.xml",
.data = xml, .media_type = "text/xml", .relationship = .data })`; the module writes the XMP, the
output intent, the file specification and the `AF` array. A profile that is not RGB, markup that is
not in order, a name that is taken: refused. The example does it with a third argument (a profile).

**Tagged PDF and PDF/A-3 levels U and A** (screen readers, PDF/UA-1): `Options.tagged = true` with a
`language`, then mark what is drawn: `page.tagOpen(.h1, .{})`, the text, `page.tagClose()`; `.figure` needs
`.alt`; a link is `tagOpen(.link, .{ .alt = ... })` around its text and `page.link(...)`; decoration (rules,
backgrounds, page numbers) goes between `artifactOpen(.pagination)` and `artifactClose()`. The reading order is
the order drawn. Drawing that is neither inside an element nor an artifact is `error.Untagged`, and text with a
character the font lacks is `error.UnmappedText`, because tagged and level U/A text must map to Unicode.
`PdfA.conformance = .a` is 3a (needs `tagged`), `.u` is 3u, `PdfA.pdfua = true` also claims PDF/UA-1. The example
makes one with `example font.ttf out.pdf srgb.icc a` (or a `.otf`).

**Annotations and PDF/A-2:** `page.note(.{ .x = 300, .y = 90 }, .comment, .{ .contents = "Check" })` is a text note, and
`page.markup(.highlight, &line_rects, .{ .contents = "why?" })` (or `.underline`, `.strike_out`) marks text, one rectangle per line;
each has its appearance stream and the print flag, so PDF/A takes it. In a tagged document put the call between
`tagOpen(.annot, .{ .alt = "..." })` and `tagClose()`. A box of text is
`page.freeText(rect, "two\nlines", .{ .font = font, .size = 12, .border = .black }, .{})` (lines break at `\n`, none is wrapped; the file then has an
`/AcroForm` without fields that names its fonts), and `annotLine`, `annotSquare` and `annotCircle` draw a line, a rectangle and an
ellipse with an outline and a fill. `PdfA.part = .two` makes PDF/A-2 (`b`, `u`, `a`); attachments are then
refused (`error.BadAttachment`), part 3 stays the default. The example's `annots` mode (sixth argument) draws a page of them.

A runnable page with a table, a picture and links: [`example/main.zig`](example/main.zig).

**What it does not do (yet):** alpha and luminosity masks, PDF/A-1; and on purpose encryption, forms,
reading PDFs, layout, standard fonts, signatures, SVG and CMYK. The survey against krilla, pdf-writer, printpdf,
gopdf, fpdf2, libharu, PDFio and pdfkit, and the reason for each, are in [`SPEC.md`](SPEC.md) (`Compared with`,
`Backlog`).

## Verify

```
scripts/modtest pdfwrite
python3 modules/pdfwrite/tools/check.py <example binary> <font.ttf|font.otf>   # qpdf, poppler, ghostscript
python3 modules/pdfwrite/tools/verapdf_check.py <example binary> <font.ttf|font.otf> src/testdata/srgb.icc <verapdf>   # PDF/A-3b, 3u, 3a, PDF/UA-1
```

Provenance: original work of the zig-libs authors (MIT). typst's `pdf-writer` and `krilla` were
studied for which objects and keys a CID font needs, see [`NOTICE`](NOTICE); no code was copied.
