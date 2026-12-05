# asn1ber — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-05** — `meta.targets` widened to `.linux64, .linux32, .windows, .wasm32` (`portable-asn1ber-<target>` compiles on each). Doc fix: `Rules.max_depth = N` reads N - 1 nested indefinite levels (no behaviour change), with a test of the exact limit.
- **2026-12-04** — Consumer example `example/main.zig` (CONVENTIONS 7.2): a DER record written with minimal headers and walked back, the same record from an indefinite-length BER peer, the DER refusals by error, a bounded hostile nesting, a high tag number, the `std.Io.Writer` and backwards-encoder forms; `zig build run-example-asn1ber`.
- **2026-12-04** — Whole-module mutation run (schemata, ReleaseSafe): 55 mutants, 53 killed, 2 equivalent (the `i > 5` group bound, which the u32 overflow check always reaches first, and the add-overflow guard after a shift by 7, which cannot carry). Edge tests added before the run: a high tag number that wraps u32 to a value >= 31, `81 7f` under DER, an end-of-contents scan past a `[UNIVERSAL 0]` element of length 1, empty output buffers. Fuzz verdict 4,000,000 runs clean; Scope surveyed against Go `encoding/asn1`, `cryptobyte` and Rust `der`.
- **2026-12-04** — New module: the X.690 BER/DER tag-length-value header layer that keycodec, ldap, snmp, iec62351, iec61850 and rsa each carried a copy of — `readTag` / `readLength` / `readHeader` / `readTlv` (`readTlvBudget`) under a `Rules` policy (`.der`, `.ber_definite`, `.ber` with high tag numbers and depth-bounded indefinite lengths; `max_length_octets`), and the minimal-form writer (`lengthSize`, `tlvSize`, `encodeLength`, `encodeHeader`, `HeaderBytes`, `LengthBytes`, `writeHeader`, `Tag.encode`). Hand vectors from X.690 §8.1.2-§8.1.5 and §10.1, each policy's reject set, a deterministic fuzz driver (`ASN1BER_FUZZ`) with an independent model decoder.
