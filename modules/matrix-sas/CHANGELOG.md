# `matrix-sas` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-13** — **Delta mutation of `verifyMacContent`: 19/19 killed**, no test needed. No code change.
- **2026-12-13** — No-panic sweep. `verifyMacContent` returns the new `error.LengthMismatch` when `known` and `verified` differ in length (it was an `assert`, undefined behaviour in ReleaseFast).
- **2026-12-12** — Constant-time behaviour measured (ctgrind, native and baseline x86-64): nothing but the verdicts depends on the ephemeral secret or the derived key. No change for consumers.
- **2026-12-12** — New module: the calculations of Matrix device verification,
  `m.sas.v1` (emoji and numbers) and the QR payload. Checked case by case
  against vodozemac 0.12 and matrix-sdk-qrcode 0.20.
