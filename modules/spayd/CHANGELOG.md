# `spayd` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **Fix:** `parse` and `parseSid` panicked (undefined behaviour in ReleaseFast) on an invoice
  amount such as `184467440737095516.99`, whose whole part times the scale fits 64 bits and the sum with the
  decimals does not. It is `AmountTooLarge`.
- **2026-12-22** — The "QR Faktura" descriptor as a text of its own (the content of a `.sind` file or of a QR code).
  **Additive, not breaking:** `Sid` (an `Invoice` plus `ACC`, `AM` signed, `CC`, `DT`, `VS`), `parseSid`, `writeSid`,
  `checkSid`, `sind_extension`, `sind_mime`; the invoice type and its key handling are the ones `X-INV` uses. No
  new `Error` or `ParseError` member, so no exhaustive `switch` changes. Its values are not percent-coded (the
  form's own, unlike `X-INV`); its `CRC32` is read for its shape only and not written: no published example with a
  sum was found that says which bytes it covers (see the SPEC). `parse` of a payment is unchanged: shared keys
  inside `X-INV` are still passed over, even twice.
- **2026-12-22** — Custom `X-` keys and the QR invoice. **Additive:** `Payment` gains `extra` (up to eight keys of
  your own, `Extra{key, value}`, written after the format's keys and returned by `parse`) and `invoice`
  (`Invoice`: the Chamber of Tax Advisors' "QR Faktura" descriptor, written as `X-INV` and read back; the keys it
  shares with the payment, `ACC`, `AM`, `CC`, `DT`, `VS`, stay in the payment, as the format's integration page says;
  an invoice needs a positive `amount`); both default to empty, so code that builds a `Payment` keeps compiling.
  **BEHAVIOURAL, not breaking** (the module has had no release): `Error` gains `BadKey`, `BadInvoice`, `NoAmount`
  (a `switch` over it without `else` needs three more prongs), and `parse` now refuses an `X-` key that is
  malformed (`BadKey`: empty name, over 32 characters), that stands twice (`BadAttributes`) or that comes ninth
  (`TooLong`), where it passed over all unknown keys. The invoice's own `CRC32` is checked for shape only; a
  standalone SID (its own QR code) is not here.
- **2026-12-19** — Review before the first release: the checksum counts an unknown attribute that stands there twice
  twice; a descriptor longer than any QR code holds (4296 bytes) is `TooLong`, where its checksum took
  quadratic time.
- **2026-12-19** — New module: the Short Payment Descriptor (Czech and Slovak payment QR codes),
  written with every field checked and read back, and domestic account numbers turned into IBANs.
