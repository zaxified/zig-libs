# base32 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: `encodedLen` and the streaming `Decoder` no longer overflow on a length or a stream past `maxInt(usize)` (32-bit targets).
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** killing tests from the 2026-11-25 whole-module mutation run (incremental Encoder/Decoder).
- **2026-11-21** — **NEW (additive API):** `Encoder` and `Decoder`, the incremental codec (Go's `NewEncoder`/`NewDecoder`): `write(dest, piece)` then `finish`, caller buffers, no allocation; the text, bytes and error of any split are those of `encode`/`decode`. `decode` now runs a `Decoder` once (same results; the ctgrind rows are unchanged in counts, source digests re-pinned).

- **2026-10-18** — Ported to Zig 0.17.0: comptime `strRepeat` branch quota scaled with length.
- **2026-10-18** — Docs: the module doc comment and `SPEC.md` (scope line, "what it is not", Constant-time contract, Backlog) still said "Not constant-time" / "table lookup"; they now describe the 2026-10-10 arithmetic implementation. No code change.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (targets `encode`, `decode`, ReleaseFast), since base32 carries the TOTP/HOTP secret of `otpauth://` URIs. `encode` taints the data (both alphabets, padded/unpadded, upper/lower case): 0 in-file contexts. `decode` taints the encoded text (padding required/optional, case-insensitive, one rejected input): 5, which are the per-character `=` test (whose outcome the public length fixes for canonical text) and the validity verdict taken once at the end.
- **2026-10-10** — **Fixed (constant time): `encode` and `decode` no longer index a table or branch on the value of a symbol.** `encode` indexed the alphabet by each secret 5-bit group and `decode` ran every character through a 256-entry table and returned at the first invalid one; `otp` writes and reads TOTP secrets through them. Each symbol is now computed arithmetically (range decisions are borrows turned into masks, as in `sessions/src/idhex.zig`), and the validity of the decoded characters is accumulated as a mask with one error after the loop. API, results and error precedence are unchanged (left-to-right: the earliest of invalid character, misplaced padding, full buffer). Cross-checked in the tests against the old table implementation: every 5-bit value, every byte, both alphabets and cases, and 60,000 random texts including error kind. What still branches is public: the options, the lengths and whether a character is padding or skippable whitespace. ctgrind not run here.
- **2026-10-10** — tests: deterministic fuzz driver `BASE32_FUZZ` over the decode harness (generic over its choice source) plus a new encode/decode roundtrip oracle (genuine accepted, padding mode strict, a substituted symbol never decodes to the original). No code change.
- **2026-10-03** — Audit: review and a 40-mutant run (38 killed, 2 equivalent). Four tests added
  for what the first pass left alive (lower-case `A`, tab and CR skipping, `decodeAlloc` on
  unpadded text); the module doc now points at the right SPEC section. No behaviour change.
- **2026-09-30** — New module: RFC 4648 base32 and base32hex codec with strict
  decoding (exact padding, canonical trailing bits) and opt-in lenient options;
  verified against the RFC §10 vectors and Python-stdlib encodings.
