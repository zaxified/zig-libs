# bip340

BIP340 Schnorr signatures over secp256k1 — the signature scheme behind
Bitcoin Taproot, and the foundational primitive the `taproot`, `musig2`, `adaptor` and
`frost` modules in this collection build on.

**Status: complete — sign, verify, and batch verification implemented and
KAT-validated against all 19 official BIP340 test vectors** (the 8
secret-key vectors sign to the exact published signature bytes; all 10
deliberately-invalid verification vectors are rejected). See `SPEC.md` for
the design and threat model.

| File | Contents |
|---|---|
| `hash.zig` | `taggedHash`/`taggedHasher` (BIP340's `SHA256(SHA256(tag)‖SHA256(tag)‖msg)`, all three domain tags, comptime-midstate-optimized) + `taggedHashRuntime`/`taggedHasherRuntime` (same construction for tags only known at runtime, e.g. BOLT#12's per-stream nonce-leaf tag) |
| `root.zig` | `XOnlyPublicKey` (parse + `lift_x`), `LiftedPublicKey` (lift once), `xonlyBytesOf` (structural 33-or-32-byte point field → 32-byte x-only view), `SecretKey`/`PublicKey`/`KeyPair` (even-y normalization + derivation), `Signature` (parse/serialize + canonical range checks), `SignOptions`, `sign`, `signWithKeyPair`, `verify`, `verifyLifted`, `BatchItem`, `verifyBatch`, `LiftedBatchItem`, `verifyBatchLifted` |
| `kat_vectors.zig` | The 19 official BIP340 test vectors, embedded |
| `kat_test.zig` | Full KAT assertions (codecs, derivation, sign round-trip, verify accept/reject) + batch-verification correctness tests |
| `burn.zig` | dead-stack burn for the key-construction entry points (see SPEC *Stack hygiene*) |
| `fuzz_test.zig`, `stackprobe_test.zig`, `stackprobe2_test.zig`, `ctgrind_harness.zig` | fuzz driver harness (`BIP340_FUZZ`), dead-stack residue probes (ReleaseFast), the constant-time harness for `sign` |

## Import

```zig
const bip340 = @import("bip340");
```

## API surface

**Keys:**

```zig
const sk = try bip340.SecretKey.fromBytes(sk_bytes); // rejects 0 and >= n
var kp: bip340.KeyPair = undefined;
try bip340.KeyPair.fromSecretKey(&kp, &sk); // even-y-normalized secret + x-only pubkey, into `kp`
const pk = try bip340.PublicKey.fromSecretKey(&sk); // just the x-only pubkey half
```

**x-only public keys** (32 bytes, e.g. parsed off the wire):

```zig
const xonly = try bip340.XOnlyPublicKey.fromBytes(pubkey_bytes); // rejects non-canonical x / off-curve x
const point = try xonly.lift(); // BIP340 lift_x: the even-y secp256k1 point
```

**Signatures** (64 bytes, `r ‖ s`):

```zig
const sig = try bip340.Signature.fromBytes(sig_bytes); // rejects r >= p, s >= n
const bytes = sig.toBytes();
```

**Signing / verifying:**

```zig
const sig_bytes = try bip340.sign(&sk, msg, aux_rand, io, .{}); // .{ .self_verify = true }: BIP340's fault-attack self-check (~one verify)
const sig2 = try bip340.signWithKeyPair(&kp, msg, aux_rand, io, .{}); // same bytes, skips re-deriving P
const ok = bip340.verify(xonly, msg, sig); // never panics/errors: false on every failure path
const lifted = try bip340.LiftedPublicKey.fromXOnly(xonly); // lift_x once for many signatures
const ok2 = bip340.verifyLifted(&lifted, msg, sig); // same verdict as verify, no square root per call
const batch_ok = bip340.verifyBatch(&.{.{ .pubkey = xonly, .msg = msg, .sig = sig }}, io);
const batch_ok2 = bip340.verifyBatchLifted(&.{.{ .pubkey = lifted, .msg = msg, .sig = sig }}, io); // keys lifted once
```

`aux_rand` is BIP340's auxiliary randomness — fresh CSPRNG bytes in
production (defense-in-depth against side-channel/fault attacks; the
signature stays valid and deterministic for any fixed value, which is what
the KAT vectors rely on). `verifyBatch` and `verifyBatchLifted` draw one
ChaCha20 key per batch from `io` and derive the random blinding scalars
from it. A batch costs about what the same signatures cost through
`verifyLifted` one by one (see SPEC § Backlog); batch when the keys are
lifted already and the verdict per batch is enough.

**Tagged hashing** (exposed directly — useful standalone for anything else
building on the same domain-separation convention):

```zig
const e = bip340.taggedHash(bip340.hash.challenge_tag, r_x ++ p_x ++ msg);
```

For a tag that is only known at runtime (not a comptime-known string — e.g.
BOLT#12's per-stream `"LnNonce" || first_tlv` nonce-leaf tag), use
`taggedHashRuntime`, which takes the tag as a slice of parts to concatenate:

```zig
const h = bip340.taggedHashRuntime(&.{ "LnNonce", first_tlv }, type_bytes);
```

**Point-field x-only extraction** (structural, not cryptographic — for
specs whose point fields are interchangeably 33-byte SEC1-compressed or
already-x-only 32-byte, e.g. BOLT#12's `invreq_payer_id`/`invoice_node_id`):

```zig
const xonly_bytes = try bip340.xonlyBytesOf(point_field); // drops the SEC1 prefix if present
const xonly = try bip340.XOnlyPublicKey.fromBytes(xonly_bytes); // validates on-curve-ness
```

## Verify

```
scripts/modtest bip340                      # Debug
scripts/modtest bip340 -Doptimize=ReleaseFast
zig fmt --check modules/bip340/
```

All 19 official BIP340 test vectors (`src/kat_vectors.zig`) pass: x-only
pubkey parse/lift on all 19 pubkeys, signature range-check parsing on all
19 signatures, key derivation on the 8 secret-key vectors, byte-exact sign
round-trip on those same 8, and the full verify accept/reject matrix (1
verify-only TRUE + 10 FALSE vectors). Batch verification is cross-checked
against single verification (no official batch vectors exist).

## Not provided

Key-pair tweaking (BIP341) is in `taproot`, multi-party signing in `musig2` and `frost`; the SPEC's *What is deliberately not done* and *Backlog / deferred* list the rest.

Provenance: see [NOTICE](NOTICE).
