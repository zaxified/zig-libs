# pdfwrite

**Writes PDF 1.7 documents.** Pages of text in embedded TrueType fonts, lines, rectangles, clipping,
images, links, bookmarks and the document's information. The caller decides what stands where; the
module writes it down, streaming, the same bytes for the same calls.

- **Model after:** typst's `pdf-writer` and `krilla` (Rust). **Platform:** any. **Role:** codec.
  **Concurrency:** one owner per document. **Deps:** `fontsubset`.
- **Status: in development** (a new module; its first consumer writes business reports).

## Use

```zig
const pdfwrite = @import("pdfwrite");

var doc: pdfwrite.Document = try .init(gpa, &file_writer.interface, .{ .title = "Faktura 1", .language = "cs-CZ" });
defer doc.deinit();
const font = try doc.addFont(ttf_bytes, 0); // the bytes outlive the document
const style: pdfwrite.TextStyle = .{ .font = font, .size = 10 };

var page = try doc.addPage(.a4);
defer page.deinit();
// points from the upper left corner, y down; a text's y is its baseline
try page.text(style, 50, 70, "Příliš žluťoučký kůň");
try page.text(style, 545 - try doc.textWidth(style, "99,00"), 70, "99,00"); // right-aligned
try page.line(50, 75, 545, 75, .{ .width = 0.5 });
try page.end();

try doc.finish(); // fonts, page tree, table of objects; flushes the writer
```

Also: `fillRect`, `fillRects` (one shape, for bar codes), `strokeRect`, dashes, `pushClip`/`popClip`,
`addImage` (grey, RGB, RGB with alpha) and `addJpeg` (passed through), `link`, `bookmark` (a tree),
page sizes and `landscape`, `compress = false` to read the contents.

Every font goes in as a subset of the glyphs used, with the characters they stand for, so text of
any script can be searched and copied. A font whose licence bits forbid that is refused.

A runnable page with a table, a picture and links: [`example/main.zig`](example/main.zig).

## Verify

```
scripts/modtest pdfwrite
python3 modules/pdfwrite/tools/check.py <example binary> <font.ttf>   # qpdf, poppler, ghostscript
```

Provenance: original work of the zig-libs authors (MIT). typst's `pdf-writer` and `krilla` were
studied for which objects and keys a CID font needs, see [`NOTICE`](NOTICE); no code was copied.
