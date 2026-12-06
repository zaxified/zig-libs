# doubleratchet

`doubleratchet` — the Double Ratchet algorithm (signal.org/docs/specifications/doubleratchet): forward-secret,
post-compromise-secure message keys for end-to-end encrypted messengers. A building block; it does not connect to the
Signal network. Out of scope (owner 2026-12-06): compatibility with the Signal network; zig-libs targets open networks (Matrix `olm`/`megolm`, XMPP `omemo`).

Given a 32-byte shared secret `SK` (the initial root key) and 64 bytes of associated data `AD` — plain bytes, typically
from a key agreement such as the `x3dh` module — `State` turns that one secret into an endless stream of per-message keys:
**forward secrecy** (a compromise of current state does not expose past messages) and **post-compromise security** (the
session heals after one fresh DH ratchet from each side). Out-of-order delivery is bounded by `max_skip`; `decrypt` is
transactional. This module imports no key-agreement module. See [SPEC.md](SPEC.md).

| File | Contents |
|---|---|
| `src/root.zig` | `meta`, flat re-exports (`State`, `Header`, `Message`), dark-tests aggregator |
| `src/ratchet.zig` | `State` (`initAlice`/`initBob`/`encrypt`/`decrypt`), `Header`/`Message` + header codec, `KDF_RK`/`KDF_CK`, DH + symmetric-key ratchets, `max_skip`-bounded skipped-key store, transactional decrypt, versioned state codec; full-session / out-of-order / MAX_SKIP / tamper tests |
| `src/interop_vectors.zig` | The `KDF_CK`/`KDF_RK` vectors captured from libsignal by `tools/libsignal_dump.rs` — see the file's doc comment |
| `src/end_to_end_test.zig` | a session seeded from a live X3DH agreement (`x3dh` as a test-only dependency) |

## Import

```zig
const doubleratchet = @import("doubleratchet");
```

## Walkthrough

A key agreement's `SK`/`AD` (X3DH or PQXDH, see the `x3dh` module — or any 32-byte secret and 64 bytes of associated data) seed a `State`. Bob's INITIAL ratchet keypair is
his signed-prekey keypair (the standard Signal binding — the DH key Alice
already mixed into X3DH). Alice always sends first; Bob's first `decrypt`
performs the DH ratchet that gives him a sending chain.

```zig
// Alice (has SK/AD from the key agreement, e.g. x3dh.initiate + Bob's signed-prekey public):
var alice: doubleratchet.State = undefined;
try doubleratchet.State.initAlice(&sk, ad, bob_spk_public, io, &alice);
defer alice.deinit(allocator);

// Bob (has SK/AD from the key agreement, e.g. x3dh.respond + his own signed-prekey keypair):
var bob: doubleratchet.State = undefined;
doubleratchet.State.initBob(&sk, ad, &bob_spk_keypair, &bob);
defer bob.deinit(allocator);

var msg = try alice.encrypt(allocator, "hello");   // msg.header + msg.ciphertext
defer msg.deinit(allocator);
const pt = try bob.decrypt(allocator, msg.header, msg.ciphertext, io);
defer allocator.free(pt);                          // pt == "hello"
// Now bob.encrypt(...) works (his first decrypt established a sending chain).
```

- **AEAD/KDF instantiation** (the spec leaves these application-defined):
  `KDF_RK` = HKDF-SHA256 (salt = root key, 64-byte `RK'‖CK` output);
  `KDF_CK` = HMAC-SHA256 with the spec's `0x01`/`0x02` constants;
  **AEAD = ChaCha20-Poly1305** over a per-message key+nonce HKDF-expanded
  from the message key, AAD = `AD ‖ header`. The spec's own example uses
  AES-256-CBC + HMAC-SHA256, but explicitly permits any AEAD. See
  [SPEC.md](SPEC.md).
- **Security**: forward secrecy (each message key is single-use and
  `secureZero`'d after use; chain keys advance one-way) + post-compromise
  security (each DH ratchet re-randomizes the root key). `decrypt` is
  **transactional** — a tampered message never advances or corrupts the
  session (fail-closed).
- **Persistence**: `state.toBytes(out)` writes a versioned encoding
  (`State.format_version`, at most `State.max_encoded_length` bytes — size the
  buffer with `state.encodedLength()`) and `State.fromBytes(allocator, bytes,
  &state)` restores it (`error.InvalidState` on anything malformed). The
  bytes are secret key material: encrypt them at rest, and `secureZero` the
  buffer after use.
  ```zig
  const buf = try allocator.alloc(u8, state.encodedLength());
  defer { std.crypto.secureZero(u8, buf); allocator.free(buf); }
  const bytes = try state.toBytes(buf);   // store `bytes` (encrypted)
  var restored: doubleratchet.State = undefined;
  try doubleratchet.State.fromBytes(allocator, bytes, &restored);
  defer restored.deinit(allocator);
  ```
- **Not provided**: header encryption (HE) and interop of the persisted
  state with other implementations (it is this module's own layout, not
  libsignal's `SessionStructure`; a non-goal). See [SPEC.md](SPEC.md). Under PQXDH, seed the
  ratchet with `ratchetAssociatedData()` (64 bytes), not the full 1632-byte AD; see the `x3dh` module.

## Not provided

Header encryption (spec §4), Sesame session management and SPQR (the last two are on the SPEC roadmap), and
compatibility with the Signal network; see [SPEC.md](SPEC.md).

## Import graph

```
doubleratchet → std.crypto.dh.X25519 / std.crypto.kdf.hkdf.HkdfSha256 /
                std.crypto.auth.hmac.sha2.HmacSha256 /
                std.crypto.aead.chacha_poly.ChaCha20Poly1305 (via chachapoly)
```

Sibling-module dependencies (`build.zig` `module_list`): `chachapoly` and `entropy` (fail-closed randomness via `io`).
Test-only: `testkit`, `x3dh`.

## Verify

```
zig build test-doubleratchet                # green (Debug and -Doptimize=ReleaseFast)
zig fmt --check modules/doubleratchet/
```

Provenance: see [NOTICE](NOTICE).
