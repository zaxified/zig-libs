# asn1ber

The identifier and length octets of ITU-T X.690 BER and DER — the "TLV header" every
ASN.1 codec starts with — read under an explicit strictness policy, and written in the
minimal (DER) form. Content octets (INTEGER, OBJECT IDENTIFIER, BIT STRING, …) are the
consumer's: this module tells you where an element starts, what its tag is and where
its content ends, and refuses what the chosen policy refuses.

| Policy | Tags | Lengths |
|---|---|---|
| `.der` | low-number (one octet) | definite, minimal only (X.690 §10.1) |
| `.ber_definite` | low-number | definite, any long form (non-minimal included) |
| `.ber` | low and high numbers (§8.1.2.4, up to 2^32 - 1) | definite or indefinite on a constructed element (§8.1.3.6), resolved to the end-of-contents octets under a depth budget |

`Rules.max_length_octets` caps the long form (1 to `@sizeOf(usize)`; the reserved
`0xff` is always refused), `Rules.max_depth` the indefinite nesting.

```zig
const asn1ber = @import("asn1ber");

const rules: asn1ber.Rules = .{ .policy = .der, .max_length_octets = 3 };
const e = try asn1ber.readTlv(rules, bytes);  // e.tag, e.content, e.raw
if (e.identifier() != 0x30) return error.NotASequence;
const rest = bytes[e.raw.len..];

// Writing: the minimal header, into a buffer, a value, or a std.Io.Writer.
const n = try asn1ber.encodeHeader(out, 0x04, payload.len);
const h: asn1ber.HeaderBytes = .init(0x04, payload.len);   // h.slice()
try asn1ber.writeHeader(&writer, 0x04, payload.len);

// Writing forward without computing lengths: `end` fixes each one up.
var b: asn1ber.Builder = .init(&buf);
try b.begin(0x30);                  // SEQUENCE
try b.tlv(0x02, &.{5});             // INTEGER 5
try b.tlv(0x04, payload);           // OCTET STRING
try b.end();
const der = try b.finish();
```

Every error is a distinct variant of `asn1ber.Error` (`Truncated`, `HighTagNumber`,
`InvalidTag`, `IndefiniteLength`, `IndefinitePrimitive`, `LengthTooLong`,
`NonMinimalLength`, `Overrun`, `MissingEoc`, `TooDeep`), checked in wire order, so a
consumer can map them onto its own error set. No allocation; no panic on any input.

Status: extract (six modules carried their own copy). Model-after: X.690; Go
`encoding/asn1` and `cryptobyte` for DER, the libiec61850 / asn1c BER decoders for full
BER.

## Verification

`scripts/modtest asn1ber`. Fuzz verdict: `ASN1BER_FUZZ=<runs>` on the test binary
(testkit's driver). SPEC.md describes the tests and the oracles.

## Not provided

ASN.1 type codecs and schemas, and CER — see SPEC.md.

Provenance: clean-room from ITU-T X.690; no third-party source ported.
