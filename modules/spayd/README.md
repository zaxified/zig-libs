# spayd

**The text of Czech and Slovak payment QR codes** ("QR Platba", the Short Payment Descriptor),
written and read:

```
SPD*1.0*ACC:CZ9106000000000000000123*AM:450.00*CC:CZK*MSG:PLATBA ZA ZBOZI*X-VS:1234567890
```

- **Model after:** the SPAYD 1.0 format description (qr-platba.cz). **Platform:** any.
  **Role:** codec. **Concurrency:** reentrant. **Deps:** none.
- **Status: in development** (a new module; its first consumer prints invoices).

## Use

```zig
const spayd = @import("spayd");

var iban_buf: [24]u8 = undefined;
const iban = try spayd.domesticIban(&iban_buf, .cz, "19-2000145399/0800"); // mod 11 checked

var buf: [1024]u8 = undefined;
var w: std.Io.Writer = .fixed(&buf);
try spayd.write(&w, &.{
    .account = .{ .iban = iban },
    .amount = 1234_50, // hundredths
    .currency = "CZK",
    .message = "Faktura č. 1",
    .variable_symbol = "20260001",
});
// w.buffered() into the sibling `qr`, error correction M

const payment = try spayd.parse(text, &parse_buf);
```

`write` refuses what a bank would misread: an IBAN with wrong check digits, a symbol that is not at
most ten digits, a date that does not exist, a message over sixty characters. Letters with accents are percent-coded; a
code of capitals, digits and spaces only is the smallest.

A runnable version: [`example/main.zig`](example/main.zig).

## Verify

```
scripts/modtest spayd
```

Provenance: original work of the zig-libs authors (MIT), from the public description of the format;
no code from any implementation was used, so no `NOTICE` entry is required (root
[`NOTICE`](../../NOTICE) §0).
