# olm — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-08** — Dead-stack stack probe (`src/stackprobe_test.zig`, `testkit.stackprobe`, ReleaseFast) over every secret entry point; burns sized from the measured depths: `session_burn` 24 -> 12 KiB, `decrypt_burn` 32 -> 16 KiB, `key_burn` stays 8 KiB. No API change.
- **2026-12-06** — No-panic sweep of every pub entry point: no defect found, nothing changed. Added the constant-time harness (`src/ctgrind_harness.zig`; ctgrind rows recorded 2026-12-06).
- **2026-12-06** — Review fixes (secret hygiene): `generateOneTimeKeys` grows the stored key list with a wiping copy (the replaced buffer, private keys inside, is zeroed before it is freed); `Session.toBytes` / `fromBytes` burn the stack; `Account.fromBytes` refuses a fallback key id at or beyond `next_fallback_id`; documented the caller duty to check `Session.matches` before replacing a stored session with `createInbound` (replayed pre-key messages, fallback keys are never consumed).
- **2026-12-06** — **FIX (behaviour change, no API change):** `Account.verify` checks signatures like vodozemac (ed25519-dalek `verify_strict`, via the new `ct25519.verifyEd25519Dalek`): cofactorless equation, small-order key or R refused. std's cofactored `verify` accepted a key holder's small-order-R signature. `meta.deps` gains `ct25519`.
- **2026-12-06** — New module: Matrix's Olm (`m.olm.v1.curve25519-aes-sha2`), 1:1 end-to-end encryption compatible with vodozemac 0.12.0, as a profile on the `doubleratchet` engine: `Account` (identity and signing keys, one-time keys with vodozemac's 5000/50 limits, fallback keys, `sign`, a versioned codec), 3DH sessions (`Session.initOutbound` / `Account`-side `Session.createInbound`, `session_id`, `matches`, `encrypt` / `decrypt`, a versioned codec), strict bounded decoders for the version-3 message and pre-key message, unpadded base64. Verified against vodozemac 0.12.0 with a differential oracle (`tools/vodozemac`, both directions, one-time and fallback keys, out-of-order delivery) whose fixtures the default tests replay; libolm/vodozemac pickle interop is not provided (SPEC).
