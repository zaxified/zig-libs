# `dkim` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — For the ARC of `mailauth`: `parts.tags.instanceAt`, and an
  `ARC-Message-Signature` whose `i=` has a comment is now found. Doc comments: `checkDigest` and
  `signData` are for modules of this repository. DKIM itself is unchanged.
- **2026-12-25** — For the ARC of `mailauth`: `Format` with `Verifier.format` and `Signer.format`,
  `checkDigest`, `signData`, `parts`. DKIM itself is unchanged.
- **2026-12-25** — New module: DKIM (RFC 6376 with RFC 8301 and RFC 8463), sign and verify,
  `rsa-sha256` and `ed25519-sha256`, both canonicalizations, the body streamed, DNS, time and
  keys from the caller.
