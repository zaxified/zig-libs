# labelsheet

**Where each label goes on a sheet of labels.** The measures of a sheet, a check of them, the page and position of the
n-th label from any starting position, and a list of common A4 and US Letter sheets. Millimetres from the upper left corner of the
paper; drawing is the caller's.

- **Model after:** the label setup of Microsoft Access and Word, and gLabels templates. **Platform:** any.
  **Role:** util. **Concurrency:** reentrant. **Deps:** none.
- **Status: in development** (a new module).

## Use

```zig
const labelsheet = @import("labelsheet");

const sheet = labelsheet.find("70x37").?.sheet; // or a Sheet of your own measures
try sheet.valid();

const total = try sheet.pages(count, 5); // the first four labels of the first sheet are used up
// Or any of them, ascending: `sheet.pagesFor(count, opts)` and `place` with `.used = &.{ 1, 2, 7 }`.
for (0..count) |n| {
    const p = try sheet.place(@intCast(n), .{ .start = 5, .order = .across, .offset_x = 0.5 });
    draw(p.page, p.x, p.y, sheet.width, sheet.height);
}
```

- A position is computed from the sheet's margin, never as a running sum.
- `start` and `used` are counted in the printing order and apply to the first sheet only. `used` lists positions
  already gone, in any place of the sheet, ascending and each once; at least one position must be left.
- The US Letter sheets (`5160`, `5161`, `5163`, `5164`, `5167`) are on paper 215.9 × 279.4.
- An offset (the printer pulling the paper a millimetre off) is at most 10 mm and may move a label past the paper.

⚠ **The built-in measures were not checked on paper.** Each is marked `published` (taken from a template published by
others, not read from the maker) or `computed` (margins as if the block of labels were centred). Print a test page.
Labels that reach the edge of the paper lose what falls in the strip a printer cannot print: keep the text inside.

## Verify

```
scripts/modtest labelsheet
LABELSHEET_FUZZ=300000 scripts/modtest labelsheet --fresh   # the fuzz driver
zig build bench-labelsheet
```

Provenance: the code is original work of the zig-libs authors (MIT), nothing was ported. Most built-in sheet measures are
from the gLabels template database; its terms are in [`NOTICE`](NOTICE), the details in SPEC.
