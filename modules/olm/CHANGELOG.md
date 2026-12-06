# olm — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-06** — New module: Matrix's Olm (`m.olm.v1.curve25519-aes-sha2`), 1:1 end-to-end encryption compatible with vodozemac 0.12.0, as a profile on the `doubleratchet` engine: `Account` (identity and signing keys, one-time keys with vodozemac's 5000/50 limits, fallback keys, `sign`, a versioned codec), 3DH sessions (`Session.initOutbound` / `Account`-side `Session.createInbound`, `session_id`, `matches`, `encrypt` / `decrypt`, a versioned codec), strict bounded decoders for the version-3 message and pre-key message, unpadded base64. Verified against vodozemac 0.12.0 with a differential oracle (`tools/vodozemac`, both directions, one-time and fallback keys, out-of-order delivery) whose fixtures the default tests replay; libolm/vodozemac pickle interop is not provided (SPEC).
