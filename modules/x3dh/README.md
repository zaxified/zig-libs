# x3dh

`x3dh` — X3DH (signal.org/docs/specifications/x3dh) and its post-quantum successor PQXDH
(signal.org/docs/specifications/pqxdh): the asynchronous initial key agreement for end-to-end encrypted messengers. A
recipient publishes a prekey bundle while offline; a sender fetches it and derives a shared secret `SK` plus associated
data `AD`, with mutual authentication and forward secrecy of the first message. A building block; it does not connect to
the Signal network or any server (the bundle transport is yours). Out of scope (owner 2026-12-06): compatibility with the Signal network; zig-libs targets open networks (Matrix `olm`/`megolm`, XMPP `omemo`).

- **X3DH** — the four-DH + HKDF agreement, the `PreKeyBundle` / `InitialMessage` wire codecs, the fail-closed `initiate`
  (verifies the signed prekey's XEdDSA signature, from the `xeddsa` module, before any DH), `generateSignedPreKey`.
- **PQXDH** — the same agreements plus one **ML-KEM-1024** encapsulation against a signed post-quantum prekey, so recorded
  traffic survives a future quantum adversary. **The spec text still names round-3 Crystals-Kyber-1024 and cites a FIPS
  203 draft; deployments use FIPS 203 final ML-KEM, and the two do not interoperate** — this implements ML-KEM.

The output (`SK`, `AD`) is plain bytes; the `doubleratchet` module takes exactly those to start a message session.
See [SPEC.md](SPEC.md).

| File | Contents |
|---|---|
| `src/root.zig` | `meta`, flat re-exports of the X3DH + PQXDH surface, dark-tests aggregator |
| `src/x3dh.zig` | Key types (`IdentityKey`/`SignedPreKey`/`OneTimePreKey`/`EphemeralKey`), `PreKeyBundle`/`InitialMessage` codecs, the four-DH + HKDF agreement (`initiateUnverified`/`respond`), fail-closed `initiate`, `generateSignedPreKey` |
| `src/pqxdh.zig` | `KemPreKey`, `PreKeyBundle`/`InitialMessage`, the four-DH + ML-KEM-1024 + HKDF agreement (`initiateUnverified`/`respond`), fail-closed `initiate`, `generateKemPreKey`; wire codecs `PreKeyBundle.toBytes`/`fromBytes` (1805 bytes) and `InitialMessage.toBytes`/`fromBytes` |
| `src/initial_message.zig` | the sealed initial message shared by both |
| `src/interop_vectors.zig` | PQXDH's KDF-chain vectors from `tools/pqxdh-kdf-check.py` |
| `src/kat_test.zig` | X3DH agreement + codec tests; `initiate`/`respond` end-to-end |
| `src/profile_test.zig` | `Protocol(profile)`: default profile = the top-level functions; the OMEMO 2 profile |

## Import

```zig
const x3dh = @import("x3dh");
```

## X3DH walkthrough

```zig
// Bob publishes a bundle (server-side; this module doesn't touch transport).
// Secrets go in by pointer, secret results come back through `out`.
var bob_ik: x3dh.IdentityKey = undefined;
x3dh.x3dh.generateKeyPair(io, &bob_ik); // fail-closed draw, not std's KeyPair.generate
var bob_spk: x3dh.x3dh.SignedPreKey = undefined;
x3dh.generateSignedPreKey(&bob_ik, /* id */ 1, z, io, &bob_spk); // z: 64 bytes from io.random
var bob_opk_kp: x3dh.IdentityKey = undefined;
x3dh.x3dh.generateKeyPair(io, &bob_opk_kp);
const bob_opk: x3dh.x3dh.OneTimePreKey = .{ .key_pair = bob_opk_kp, .id = 42 };

const bundle = x3dh.PreKeyBundle{
    .identity_key = bob_ik.public_key,
    .signed_prekey = bob_spk.key_pair.public_key,
    .signed_prekey_id = bob_spk.id,
    .signed_prekey_signature = bob_spk.signature,
    .one_time_prekey = bob_opk_kp.public_key,
    .one_time_prekey_id = 42,
};

// Alice fetches `bundle`, then initiates.
var alice_ik: x3dh.IdentityKey = undefined;
x3dh.x3dh.generateKeyPair(io, &alice_ik);
var out: x3dh.x3dh.InitiateOutput = undefined;
try x3dh.initiate(allocator, &alice_ik, bundle, initial_plaintext, io, &out);
defer out.message.deinit(allocator);
// out.agreement.shared_secret / out.agreement.associated_data feed a session protocol such as the `doubleratchet` module.
// out.message is what Alice sends Bob over the wire (out.message.toBytes(allocator));
// its ciphertext is initial_plaintext sealed under SK with AD.

// Bob, on receiving out.message:
var opened: x3dh.x3dh.RespondOutput = undefined;
try x3dh.respond(allocator, &bob_ik, &bob_spk, &bob_opk, out.message, &opened);
defer allocator.free(opened.plaintext);
// opened.agreement.shared_secret == out.agreement.shared_secret
// error.InitialMessageAuthenticationFailed: the initial message did not open,
// SK has been zeroed and the handshake must be abandoned.
```

`x3dh.initiateUnverified` is the same agreement WITHOUT the XEdDSA
signature check — kept for testing the agreement math in isolation;
real callers should use `x3dh.initiate` (skipping verification breaks
X3DH's mutual-authentication guarantee — see [SPEC.md](SPEC.md)'s threat
model).

## PQXDH walkthrough

The flow is X3DH's with one addition, and one seam worth knowing about
before you hit it.

```zig
// Bob, ahead of time. Every KEM prekey is signed — one-time and
// last-resort alike, unlike curve one-time prekeys, because a curve prekey
// is authenticated by the DH against Bob's identity key and a KEM prekey
// has nothing equivalent.
var bob_kem: x3dh.KemPreKey = undefined;
x3dh.generateKemPreKey(&bob_ik, 100, true, z, io, &bob_kem);

// Alice, with Bob offline. Verifies BOTH signatures before deriving
// anything, and distinguishes which one failed: they are different keys on
// different rotation schedules.
var opened: x3dh.pqxdh.InitiateOutput = undefined;
try x3dh.pqInitiate(gpa, &alice_ik, bundle, "", io, &opened);
defer opened.message.deinit(gpa);

// Seed a session protocol such as `doubleratchet` — with the 64-byte AD
// (`opened.agreement.ratchetAssociatedData()`), not the full one.
```

**Why two associated-data values.** PQXDH's `AD` is 1632 bytes:
`Encode(IKA) || Encode(IKB) || Encode(PQPKB)`. The third term is required
because ML-KEM's ciphertext does not commit to the public key it was
produced under — without it, an attacker who can swap Bob's published KEM
prekey does so without the authenticated data changing. That binding
matters for the initial message, which is where the KEM key is used.
Carrying 1568 extra bytes into every subsequent ratchet message would
protect a key that no longer participates, so the ratchet keeps X3DH's
64-byte `Encode(IKA) || Encode(IKB)`, and `ratchetAssociatedData()` is the
bridge. Passing the full value does not compile, which is the intent.

**What anchors this.** Less than the rest of this module, and the
difference is stated rather than smoothed over: Signal publishes no
byte-exact PQXDH vectors (neither the spec page nor
libsignal). the XEdDSA module carries an independent oracle's vector, and the
composition is checked against an independent implementation of the same
arithmetic (`tools/pqxdh-kdf-check.py --check`). **ML-KEM-1024 itself is
unanchored** — std's three `NIST KAT test` blocks all cover `d00.Kyber*`,
the round-3 variant this module explicitly does not implement, while
`nist.MLKem1024` gets only a self round trip. A round trip cannot catch a misplaced KEM
secret — Alice and Bob would agree on the wrong answer together — so the
wrong answer is pinned as a value the code must never produce.

## Profiles

`x3dh.Protocol(x3dh.omemo_profile)` is XEP-0384's X3DH (info "OMEMO X3DH", mandatory one-time prekey,
Ed25519 identity keys on the wire, plain Ed25519 prekey signatures) and returns `SK`/`AD`/the
ephemeral key without a sealed initial message; `default_profile` is what the functions above do. The
`omemo` module is built on it.

## Not provided

Compatibility with the Signal network (protobuf messages, libsignal's AEAD and `info` strings), sealed sender, sender-key
groups and safety numbers are not here and not planned; see [SPEC.md](SPEC.md).

## Import graph

```
x3dh → std.crypto.dh.X25519 / std.crypto.kdf.hkdf.HkdfSha256 / std.crypto.kem.ml_kem.MLKem1024 /
       std.crypto.aead.chacha_poly.ChaCha20Poly1305 (via chachapoly)
```

Sibling-module dependencies (`build.zig` `module_list`): `xeddsa` (prekey signatures), `chachapoly` and `entropy` (the
latter for fail-closed randomness via `io`). The `doubleratchet` module is not a dependency in either direction.

## Verify

```
zig build test-x3dh                         # green (Debug and -Doptimize=ReleaseFast)
zig fmt --check modules/x3dh/
```

Provenance: see [NOTICE](NOTICE).
