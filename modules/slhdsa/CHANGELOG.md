# slhdsa — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-26** — **Performance:** the six SHAKE sets hash four inputs at a time (`src/shake4.zig`: the four subtrees of each
  XMSS and FORS tree in step, and verification's WOTS+ chains in four lanes). With AVX2 sign, verify and keygen take 0.27–0.33×
  the time of OpenSSL 3.5.5 (were 0.85–0.89×); on plain x86-64 (SSE2) 0.86–0.96×. Signatures, keys and the API are
  unchanged. The constant-time harness measures SHAKE-128f too.
- **2026-12-25** — Fix: `Params.validate` called in a function body without `comptime` did not compile
  ("m must match its three digest slices").
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `signPrehash` / `signPrehashDigest`, SHA2-128f and SHAKE-128f (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.

- **2026-10-18** — Ported to Zig 0.17.0: tests: `EnumSet.empty`, enum iteration via `field_values`.
- **2026-10-11** — **HashSLH-DSA pre-hash (FIPS 205 §10.2.2, Algorithms 23/25):** `signPrehash`, `signPrehashDigest`, `verifyPrehash`, `verifyPrehashDigest` and the `PreHash` enum (`src/prehash.zig`, re-exported as `slhdsa.prehash`; SHA-2 ×6, SHA3 ×4, SHAKE128/256 with their DER OIDs). Additive, no change to existing entry points. Tests: NIST ACVP pre-hash sigGen (all twelve PH functions, deterministic + hedged, SHA2-128f and SHAKE-128f) and sigVer (valid, modified message/R/SIGFORS) vectors, digest-length and context-bound checks; the verify fuzz harnesses also feed the pure-signature fixture to the pre-hash verifiers. Scope core → parity.

- **2026-10-10** — Comparative benchmark `tools/bench.zig` (`zig build bench-slhdsa`, kept instrument kind 3): card Performance 0.59–0.88× OpenSSL SLH-DSA (6 sets; liboqs is foreign and unreviewed), measured on a quiet host. Tooling only, no code change.

- **2026-10-10** — tests: deterministic fuzz driver `SLHDSA_FUZZ` (`slhdsa-sha2-128f-verify`, `slhdsa-shake-128f-verify`, new `src/fuzz_test.zig`): the genuine signature verifies; every damaged, truncated, extended or wild signature, and the genuine one under another message or context (including a context over 255 octets), is refused. No change in `src/` outside tests.
- **2026-10-09** — **BREAKING, HIGH (dead stack):** key generation and signing left SK.seed and
  SK.prf on the dead stack, in library frames and in the caller's frame, because every
  secret crossed the API BY VALUE (`keyGenFromSeed(sk_seed, sk_prf, pk_seed) KeyPair`,
  `keyGen(seed)`, `sign`/`signInternal(…, sk: SecretKey, …)`, `SecretKey.fromBytes/toBytes`).
  New `src/stackprobe_test.zig` (ReleaseFast, 1 MiB window, needles = every 16-byte window of
  SK.seed and SK.prf, the SHA2 HMAC key blocks of PRF_msg and the WOTS+ chain-start secrets of
  the top-layer tree; negative control 0, positive control found), SHA2-128f/128s/192f/256f and
  SHAKE-128f/256s/256f, over keyGen, keyGenFromSeed, sign, signInternal (hedged),
  SecretKey.fromBytes/toBytes. **Before:** every call had residue, e.g. SHA2-128f keyGen SK.seed
  10 + SK.prf 5 windows over 5 calls (hits 95..559 B below the region top), sign 25 + 10
  (up to 2143 B), SHAKE-256s sign 60 + 20 (up to 17 KiB); dirty depth 4.5 KiB (SHA2-128f keyGen)
  to 25.9 KiB (SHAKE-256s sign). **After:** 0 everywhere. No WOTS+ or HMAC-block residue was
  found before or after (the F outputs and key blocks do not survive in these frames); the
  needle formula is checked against the engine by finding a recomputed chain-start secret in
  the signature it made. FORS leaf secrets are not recomputed (`SPEC.md` backlog).
  **API (BREAKING):** `keyGenFromSeed(out: *KeyPair, sk_seed, sk_prf, pk_seed: *const [n]u8)`,
  `keyGen(out: *KeyPair, seed: *const [3n]u8)`, `signInternal(out, msg, sk: *const SecretKey,
  addrnd)`, `sign(out, msg, sk: *const SecretKey, ctx, addrnd)`, `SecretKey.fromBytes(out:
  *SecretKey, bytes: *const [4n]u8)`, `SecretKey.toBytes(sk: *const SecretKey, out: *[4n]u8)`.
  `PublicKey` and `verify*` are unchanged. The bodies run one frame down and the stack they
  dirtied is zeroed (`src/burn.zig`: 24 KiB for keygen, 32 KiB for signing, sized from the
  measured depth — 17.2 KiB / 25.1 KiB for the deepest probed set, SHAKE-256s). Migration:
  `var kp: Scheme.KeyPair = undefined; Scheme.keyGen(&kp, &seed);` and `&kp.sk` at the
  `sign` call. No other module calls the changed functions (`x509` uses `verify` only).

- **2026-10-05** — Audit: first dated mutation run (11 mutants, all killed; `SPEC.md` § "Mutation
  run 2026-10-05"). No code or test change.


- **2026-09-09** — The module has a `NOTICE` for the first time. `src/kat_vectors.zig` carries
  NIST's ACVP known-answer vectors for all twelve SLH-DSA parameter sets, and the provenance
  was recorded only in that file's doc comment — right place for it, but a reader asking "what
  does this module owe?" had nothing to open. It owes nothing: these are the validation
  vectors of a U.S. federal standard, a work of the United States Government not subject to
  copyright there (17 U.S.C. §105), the same position `modules/ctap2pin/NOTICE` already takes
  for NIST SP 800-38A. Recorded as a provenance note, with the one thing not re-verified in
  this pass (the ACVP-Server repository's own licence file) stated rather than assumed.

- **2026-09-07** — Test-only, no production change: `fuzzVerify` had never looked at a
  signature's content. It opened `smith.bytes(&buf)` and then drew
  `smith.valueRangeAtMost(u32, 0, signature_length + 32)`; a ranged `Smith` draw reads eight
  octets as a little-endian `u64` and returns the range MINIMUM when fewer than eight
  remain, and `bytes` had already eaten them - so `len` was **0** on every input the
  ordinary lane ever ran, and `verify` returned false off its
  `sig.len != signature_length` guard every round. The "full structural-parse path" its own
  comment promises had never been entered. Now one `smith.slice(&buf)`, seeded from the
  module's own `sign` (an SLH-DSA signature that verifies is not reachable from arbitrary
  bytes) plus targeted corruptions of the randomizer, a FORS block and the last hypertree
  layer, and the two off-by-one lengths. Measured by the new `corpus:` guard: 6 non-empty
  seeds, **4 at exactly `signature_length`** and so past the guard and into the
  FORS/hypertree reconstruction (0 before), 1 accepted.

- **2026-07-18** — Security audit: one finding fixed (part of the collection-wide audit;
  the root changelog records no further detail than this). Modeled on `liboqs` /
  `PQClean` SPHINCS+ (design reference, not a test anchor).
- **2026-07-11** — New module: SLH-DSA (FIPS 205, standardized SPHINCS+) post-quantum
  stateless hash-based signatures.
