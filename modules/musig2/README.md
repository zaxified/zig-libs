# musig2

MuSig2 multi-signature scheme over secp256k1 (BIP327): an n-of-n
multi-signature protocol whose two-round signing produces an ordinary
BIP340 Schnorr signature — any BIP340 verifier (including the sibling
`bip340` module's own `verify`) accepts the aggregate signature with no
idea it was produced by more than one signer. Builds directly on `bip340`
for tagged hashing, x-only public-key handling, and the final challenge
hash.

**Status: complete (v2, tweak-aware).** The full BIP327 core signing flow
is implemented and byte-exact against the official BIP327 test vectors:
key aggregation (with the rogue-key-resistant coefficient rule), nonce
generation/aggregation (including the legal point-at-infinity encoding),
the session challenge/nonce values (with the substitute-`G`-for-infinity
rule), partial signing (with the spec's mandatory self-verify), partial
verification, and final aggregation — whose 64-byte result verifies under
plain `bip340.verify`. Key tweaking (`ApplyTweak`) is implemented too:
plain (BIP32-style) and x-only (Taproot-style) tweaks compose on a
`KeyAggContext` via the `gacc`/`tacc` accumulators, byte-exact against
the official `tweak_vectors.json`. `deterministicSign` (the optional single-signer wrapper) and adaptor sessions
(`SessionContext.adaptor`, for the sibling `adaptor` module) are provided. See `SPEC.md` for the design and the threat model (the parity/`g`/`gacc`
sign-flip chain).

| File | Contents |
|---|---|
| `root.zig` | Every public type (`PlainPublicKey`, `PubNonce`, `AggNonce`, `SecNonce`, `PartialSignature`, `KeyAggContext`, `Tweak`, `SessionContext`/`SessionValues`) + the full API surface (`keySort`, `nonceGen`, `keyAgg`, `nonceAgg`, `KeyAggContext.applyTweak`, `getSessionValues`, `sign`, `partialSigVerify`, `partialSigAgg`) |
| `kat_vectors.zig` | All eight official BIP327 vector files, embedded |
| `burn.zig` | The dead-stack burn `nonceGen` runs under (`sign` has its own in `root.zig`) |
| `fuzz_test.zig` | Deterministic fuzz harnesses (`MUSIG2_FUZZ`): partial-signature verification, whole sessions |
| `stackprobe_test.zig`, `stackprobe2_test.zig` | Dead-stack scans after `sign` and `nonceGen` (ReleaseFast/ReleaseSmall only) |
| `ctgrind_harness.zig` | The constant-time harness for `sign` (`scripts/checks/ctgrind.sh`) |
| `kat_test.zig` | KAT assertions (every embedded official vector, tweaked included) + two 3-signer end-to-end protocol tests (untweaked; x-only-tweaked) ending in `bip340.verify` |

## Import

```zig
const musig2 = @import("musig2");
const bip340 = @import("bip340");
```

## API surface

**Individual public keys** (33-byte SEC1-compressed — NOT the same shape
as `bip340.XOnlyPublicKey`):

```zig
const pk = try musig2.PlainPublicKey.fromBytes(pk_bytes); // rejects bad prefix / x >= p / off-curve x
const point = try pk.point(); // the real secp256k1 point (parity per the prefix byte)
```

**Key sorting** (`KeySort`):

```zig
musig2.keySort(pubkey_slice); // sorts in place, lexicographic
```

**Key aggregation** (`KeyAgg` — validates every pubkey, rejects an
infinite aggregate):

```zig
const ctx = try musig2.keyAgg(pubkeys); // KeyAggContext{ q, gacc, tacc } — untweaked base
const aggpk_xonly = ctx.getXonlyPubkey(); // [32]u8, verifiable by bip340.verify
```

**Key tweaking** (`ApplyTweak` — plain/BIP32-style or x-only/Taproot-style;
tweaks compose by applying in sequence):

```zig
const tweaked = try ctx.applyTweak(tweak32, true); // x-only; error.TweakOutOfRange / error.TweakedKeyIsInfinite
const output_key = tweaked.getXonlyPubkey(); // e.g. the Taproot output key
// For signing, put the SAME tweak chain in the SessionContext instead:
const tweaks = [_]musig2.Tweak{.{ .tweak = tweak32, .is_xonly = true }};
```

**Nonce generation** (`NonceGen`):

```zig
var result: musig2.NonceGenResult = undefined;
var rand_prime: [32]u8 = undefined;
try io.randomSecure(&rand_prime); // a new draw for every call
// Zeroes `rand_prime`; a buffer passed again without a new draw is error.InvalidNonce
// (the same rand' twice is the same secret nonce twice, and that gives away the key).
try musig2.nonceGen(&result, &sk, pk_bytes, aggpk_xonly, msg, extra_in, &rand_prime, io);
// result.secnonce: musig2.SecNonce  (LOCAL — never send over the wire; single-use, see SPEC.md)
// result.pubnonce: musig2.PubNonce  (send to co-signers)
```

**Nonce aggregation** (`NonceAgg` — validates every pubnonce; a cancelled
sum is legally encoded as the point at infinity, not rejected):

```zig
const aggnonce = try musig2.nonceAgg(pubnonces); // musig2.AggNonce
```

**Signing** (`Sign` — secnonce range + signer-pubkey membership checks,
then the partial-signature formula with the spec's mandatory self-verify):

```zig
const ctx = musig2.SessionContext{ .aggnonce = aggnonce, .pubkeys = pubkeys, .msg = msg };
// Tweaked session: same, plus .tweaks = &tweaks (defaults to none).
// `sign` consumes the secnonce: it is zeroed on entry, whatever the outcome,
// so a second `sign` with it is error.InvalidSecNonce (BIP327 / libsecp256k1).
// Sign from `result` itself: a copy of the secnonce would stay usable.
const psig = try musig2.sign(&result.secnonce, &sk, ctx); // sk: bip340.SecretKey; -> musig2.PartialSignature
```

**Partial signature verification** (`PartialSigVerify` — per-pubnonce/
per-pubkey validation + the `s·G == Re* + e·a·g'·P` equation check;
`tweaks` must match the signer's session — pass `&.{}` when untweaked):

```zig
try musig2.partialSigVerify(psig, pubnonces, pubkeys, &.{}, msg, signer_index);
```

**Partial signature aggregation** (`PartialSigAgg` — per-psig range check,
then the final aggregation):

```zig
const sig64 = try musig2.partialSigAgg(psigs, ctx); // [64]u8 — a plain BIP340 signature
// Verifies under the session's (tweaked) aggregate x-only key:
const ok = bip340.verify(xonly_aggpk, msg, try bip340.Signature.fromBytes(sig64));
```

## Import graph

```
musig2 → bip340 → std.crypto.hash.sha2.Sha256
musig2 → k256 (Secp256k1 points and scalars)
```

## Verify

```
zig build test-musig2                       # Debug
zig build test-musig2 -Doptimize=ReleaseFast # ReleaseFast
zig fmt --check modules/musig2/
```

All pass — every embedded official vector asserts
byte-exact (valid AND "invalid contribution"/error cases across all seven
embedded vector files, tweaked cases included), plus 3-signer
end-to-end protocol tests (untweaked, and x-only/Taproot-style tweaked)
each ending in a plain `bip340.verify` accept. The stack probes skip in
Debug and ReleaseSafe and run in the ReleaseFast pass.

## Not provided

`nonce_gen_counter` and a session-object wrapper are not provided. Zeroizing a `bip340.SecretKey`
or a copy of a `SecNonce` the caller made is the caller's, see *What is deliberately not
done*.

Provenance: see [NOTICE](NOTICE).
