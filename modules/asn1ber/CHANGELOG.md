# asn1ber — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-04** — New module: the X.690 BER/DER tag-length-value header layer that keycodec, ldap, snmp, iec62351, iec61850 and rsa each carried a copy of — `readTag` / `readLength` / `readHeader` / `readTlv` (`readTlvBudget`) under a `Rules` policy (`.der`, `.ber_definite`, `.ber` with high tag numbers and depth-bounded indefinite lengths; `max_length_octets`), and the minimal-form writer (`lengthSize`, `tlvSize`, `encodeLength`, `encodeHeader`, `HeaderBytes`, `LengthBytes`, `writeHeader`, `Tag.encode`). Hand vectors from X.690 §8.1.2-§8.1.5 and §10.1, each policy's reject set, a deterministic fuzz driver (`ASN1BER_FUZZ`) with an independent model decoder.
