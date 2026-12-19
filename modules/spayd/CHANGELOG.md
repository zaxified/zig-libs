# `spayd` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-19** — Review before the first release: the checksum counts an unknown attribute that stands there twice
  twice; a descriptor longer than any QR code holds (4296 bytes) is `TooLong`, where its checksum took
  quadratic time.
- **2026-12-19** — New module: the Short Payment Descriptor (Czech and Slovak payment QR codes),
  written with every field checked and read back, and domestic account numbers turned into IBANs.
