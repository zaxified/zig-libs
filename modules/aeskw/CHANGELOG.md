# aeskw — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Docs: the four entry points say that `out` must not overlap the input.

- **2026-12-08** — The KEK is expanded ONCE per `wrap`/`unwrap`/`wrapPad`/`unwrapPad` call (a `KekCtx` wiped before return) instead of once per AES block of the 6·n-step recurrence; `wrap_burn` is 24 KiB on std's software AES backend (bodies measured to 20 895 B deep in ReleaseFast `-Dcpu=x86_64`; the stack probes were red there before), 4 KiB on AES hardware as before.
- **2026-12-08** — **CONSUMER-VISIBLE (hardening only):** the AES-128/256 key schedule now comes from the sibling module `aesct` instead of std's `initEnc`/`initDec`. On Zig 0.17 std's SOFTWARE AES backend (x86-64 without AES-NI/AVX, arm64 without the crypto extension, other arches) expands the key with S-box lookups indexed by the secret key bytes (cache-timing leak); `aesct` builds the byte-identical context table-free there and calls std's init on AES hardware. Output unchanged; new dependency `aesct`.

- **2026-11-16** — New: `wrapPad`/`unwrapPad`, RFC 5649 AES Key Wrap with Padding (any key length 1..2^32-1, AIV `A65959A6 || MLI`, n = 1 single-block case, all three KEK widths); `unwrapPad` folds the AIV/MLI/zero-padding checks into one constant-time verdict and wipes `out` on failure; empty plaintext is `error.InvalidLength`. RFC 5649 §6 KATs, round trip over 1..64 bytes, negative tests. `wrap`/`unwrap` share the recurrence core but are byte-for-byte unchanged. Fuzz/ctgrind/stackprobe harness rows for the new pair are not added yet.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.


- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged).
- **2026-10-10** — tests: deterministic fuzz driver `AESKW_FUZZ` (`src/fuzz_test.zig`): `aeskw-unwrap` — a wrapped key (AES-128/192/256 KEK, 2-8 semiblocks) unwraps exactly; one flipped bit, another KEK, any truncation and a damaged copy are refused, every refusal leaves `out` all zero (no partial key material); unsupported KEK sizes and short buffers get their own errors. ReleaseSafe, clean.
- **2026-10-10** — AES-192 KEK: `wrap`/`unwrap` accept a 24-byte KEK, run on the new `aes192` module (dep added; std 0.16 has no AES-192). RFC 3394 §4.2/§4.4 KATs added; both fuzz harnesses and their pinned corpus counts now cover three KEK widths; ctgrind `wrap` row extended to AES-192 (6 in-file, the integrity verdict twice per KEK size). A 24-byte KEK no longer returns `UnsupportedKeyLength`; the jwe consumer's `ECDH-ES+A192KW` test flipped to a round trip accordingly.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (target `wrap`, ReleaseFast): the KEK and the wrapped key are tainted through `wrap`, `unwrap` and a tampered `unwrap`, with AES-128 and AES-256 KEKs. 4 in-file contexts, all the integrity verdict taken after the constant-time IV compare. No code change.
- **2026-10-09** — Dead-stack burn: `wrap` and `unwrap` (KEK, key data) run their bodies under `burn.run` (4 KiB, per-message path); new `stackprobe_test.zig` on `testkit.stackprobe`. No signature change.

- **2026-10-05** — Tests: first dated mutation run (13 mutants, 12 killed, 1 equivalent; `SPEC.md`
  § "Mutation run 2026-10-05"): `wrap` refuses key data that is not whole 64-bit blocks at
  lengths ≥ 16. No source change.

- **2026-09-07** — Fuzz: the no-partial-key-leak oracle had never executed.
  `fuzzUnwrapNoLeak` opened with `smith.value(bool)` and then a ranged `ct_len`,
  both of which return the range minimum when fewer than eight input octets
  remain — so with no corpus the target ran one input for ever: a 32-octet zero
  KEK over an empty ciphertext, which `unwrap` refuses as `InvalidLength`, and
  the `err != error.Unauthentic` guard returned before the assertion. Sibling
  `fuzzWrapUnwrapRoundTrip`, whose name claims "at every legal size", ran the
  single case n = 2 with a zero KEK. Both now draw bytes first
  (`smith.slice`), run BOTH KEK lengths on every input (a KEK drawn either side
  of the byte draw is dead on a corpus replay), and carry corpora: RFC 3394
  §4.1/4.3/4.5/4.6 ciphertexts plus two one-octet perturbations for unwrap, and
  a set of lengths for the round trip. Pinned by corpus guards: 4 accepted, 88
  octets of key material recovered, 8 refusals that reached the integrity check
  (the oracle's actual firing count); round trip 928 octets over 8 seeds.

- **2026-08-06** — Security audit: two findings fixed, two documented as accepted (not
  defects) — part of the collection-wide audit. Byte-exact against RFC 3394 §4.1's
  published test vectors.
- **2026-07-22** — New module: RFC 3394 AES Key Wrap (AES-128/256 KEK) — constant-time
  integrity check + scratch zeroization, byte-exact vs RFC 3394 §4.
