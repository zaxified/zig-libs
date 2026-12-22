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

**Custom keys and the QR invoice.** `extra` holds up to eight keys of your own (`X-` and a name; the format
reserves the prefix), and `parse` returns the ones it finds. `invoice` is the Chamber of Tax Advisors'
"QR Faktura" (the Short Invoice Descriptor) inside the payment, under `X-INV`:

```zig
try spayd.write(&w, &.{
    .account = .{ .iban = iban },
    .amount = 49500,
    .currency = "CZK",
    .variable_symbol = "012150672",
    .extra = .{ .{ .key = "X-ORDER", .value = "OBJ1" }, null, null, null, null, null, null, null },
    .invoice = .{
        .id = "012150672",
        .issued = .{ .year = 2015, .month = 12, .day = 1 },
        .supplier_vat = "CZ60194383",
        .rates = .{ .{ .base = 40909, .amount = 8591 }, .{}, .{} }, // hundredths
    },
});
```

The keys the payment has as well (account, amount, currency, due date, variable symbol) are written once, in
the payment, as the format's integration page says. An invoice needs a positive amount.

**The descriptor of its own** (the text of a `.sind` file, `spayd.sind_mime`, or of a QR code for an invoice that
is not a payment): `Sid` is an `Invoice` plus `account`, `amount` (signed: a corrective document), `currency`, `due`
and `variable_symbol`; `writeSid`/`checkSid` write and check it, `parseSid(text)` reads it (values stand in `text`,
nothing is percent-decoded). Its `CRC32` is read for its shape only, not checked and not written.

```zig
try spayd.writeSid(&w, &.{ .invoice = .{ .id = "D-7", .issued = .{ .year = 2026, .month = 12, .day = 22 } }, .amount = -12000 });
// SID*1.0*ID:D-7*DD:20261222*AM:-120.00*
const sid = try spayd.parseSid(text);
```

A runnable version: [`example/main.zig`](example/main.zig).

## Verify

```
scripts/modtest spayd
```

Provenance: original work of the zig-libs authors (MIT), from the public description of the format;
no code from any implementation was used (two example strings that the format's page prints, as another MIT
library's tests repeat them, are test data), so no `NOTICE` entry is required (root
[`NOTICE`](../../NOTICE) §0).
