# `dkim` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE: internationalized mail (RFC 8616) with `VerifyOptions.idna` /
  `SignOptions.idna` and `idnaToAscii`; `Result.domain_ascii` and `Result.signature` (`b=`);
  `z=` written from `SignOptions.copied_headers`. BREAKING: `FinishError` has
  `CopiedHeadersTooLarge`, and `InitError` has `OutOfMemory`. New dependency `unitext`.
- **2026-12-25** — An escape of `i=` or `z=` with a fold inside it (`=3`, line end, `B`) is read;
  it was `syntax_error`.
- **2026-12-25** — For the ARC of `mailauth`: `parts.tags.instanceAt`, and an
  `ARC-Message-Signature` whose `i=` has a comment is now found. Doc comments: `checkDigest` and
  `signData` are for modules of this repository. DKIM itself is unchanged.
- **2026-12-25** — For the ARC of `mailauth`: `Format` with `Verifier.format` and `Signer.format`,
  `checkDigest`, `signData`, `parts`. DKIM itself is unchanged.
- **2026-12-25** — New module: DKIM (RFC 6376 with RFC 8301 and RFC 8463), sign and verify,
  `rsa-sha256` and `ed25519-sha256`, both canonicalizations, the body streamed, DNS, time and
  keys from the caller.
