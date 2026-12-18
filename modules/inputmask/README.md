# inputmask

**Pattern input masks in Microsoft Access syntax** (`(000) 000-0000`, `>L0L 0L0`,
`\+420 000 000 000;0;_`) and the editing state of a one-line field typed into one: overtype, a
position per mask character, the literals in place, each position taking only what its
character allows; the stored value with or without the literals, and read back.

- **Model after:** Microsoft Access `TextBox.InputMask` (the syntax and its behaviour);
  DevExpress `MaskType.Simple` and .NET `MaskedTextBox` share the mask characters.
  **Platform:** any. **Role:** util. **Concurrency:** reentrant (a `Field` is a value).
  **Deps:** `unitext` (letters, case).
- **Status: in development** (a new module; its first consumer is a business UI's form field).

## Use

```zig
const inputmask = @import("inputmask");

// a Czech phone number, stored with its literals; `_` for an empty position
const mask = try inputmask.Mask.parse("\\+420 000 000 000;0;_", .{});
var field: inputmask.Field = .init(&mask);
field.load(stored_value); // null, "+420 601 037 091" or "601037091"

// keys from the UI
_ = field.typeCp('6');
field.backspace();

var buf: [inputmask.max_bytes]u8 = undefined;
const shown = try field.display(&buf); // "+420 ___ ___ ___", the caret at column field.caret
switch (try field.value(&buf)) {
    .empty => {}, // store null
    .incomplete => {}, // a required position is empty: store nothing yet
    .text => |t| _ = t, // "+420 601 037 091"
}
```

Mask characters: `0` digit, `9` digit or space, `#` digit, space, `+` or `-` (all but `0`
optional), `L`/`?` letter, `A`/`a` letter or digit, `&`/`C` any character (upper case required,
lower case optional); `<` `>` lower/upper case for what follows; `!` a short stored value is
read into the last positions (typing always fills from the left); `\x` and `"text"` literals; `. , : /` the caller's decimal, thousands, time and
date separators (`Separators`). A position is one code point, so give the field composed (NFC) text.

A runnable version with checks: [`example/main.zig`](example/main.zig).

## Verify

```
scripts/modtest inputmask
```

Provenance: original work of the zig-libs authors (MIT). The mask syntax and the sample values
in the tests follow Microsoft's public documentation of Access's `InputMask` property; no code
from any implementation was used, so no `NOTICE` entry is required (root
[`NOTICE`](../../NOTICE) §0).
