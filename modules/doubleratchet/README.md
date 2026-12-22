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
| `src/root.zig` | `meta`, flat re-exports (`State`, `Session`, `Suite`, `default_suite`, `Header`, `Message`), dark-tests aggregator |
| `src/ratchet.zig` | `Suite`, `Session(suite)` and `State = Session(default_suite)` (`initAlice`/`initBob`/`initSenderFromChain`/`initReceiverFromChain`/`encrypt`/`decrypt`), `Header`/`Message` + header codec, `KDF_RK`/`KDF_CK`, DH + symmetric-key ratchets, both receive models, transactional decrypt, versioned state codec; full-session / out-of-order / MAX_SKIP / tamper tests |
| `src/interop_vectors.zig` | The `KDF_CK`/`KDF_RK` vectors captured from libsignal by `tools/libsignal_dump.rs` — see the file's doc comment |
| `src/end_to_end_test.zig` | a session seeded from a live X3DH agreement (`x3dh` as a test-only dependency) |
| `src/suite_test.zig` | the CBC-HMAC / chains suites (Olm- and OMEMO-shaped), independent key-derivation checks, init-from-chain, the version-2 state codec |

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
- **Suites** (`Suite`, `Session(suite)`). The engine is generic over a comptime
  `Suite`; `State` is `Session(default_suite)`, the instantiation above, and its
  behaviour is byte-identical to what it was before suites existed. A profile
  (`olm`, `omemo`) picks its own parameters and frames its own wire messages;
  the engine never does:

  | Field | Meaning |
  |---|---|
  | `name` | identity of the parameter set; its SHA-256 prefix tags every non-default state encoding |
  | `kdf_rk_info` | HKDF `info` of `KDF_RK` (default `zig-libs/signal/ratchet/rk/v1`; Olm `OLM_RATCHET`; OMEMO `OMEMO Root Chain`) |
  | `protection` | `.chacha20poly1305 = .{ .info }` (default: AEAD, AAD = `AD ‖ header`, tag trails the ciphertext) or `.aes256cbc_hmac_sha256 = .{ .info, .mac_length }` (Olm `OLM_KEYS`/8, OMEMO `OMEMO Message Key Material`/16: `enc ‖ auth ‖ iv` = HKDF(zero salt, MK, info, 80), AES-256-CBC + PKCS#7, MAC = HMAC(auth, `AD ‖ mac_input(header, ciphertext)`) truncated, checked in constant time BEFORE any decryption) |
  | `ad_length` | length of `AD` (default 64; Olm 0; OMEMO 64) |
  | `receive` | `.spec = .{ max_skip, max_skip_store }` (Signal: `pn` on the wire, one bounded skipped-key store, a full store refuses) or `.chains = .{ max_chains, max_keys_per_chain, max_gap }` (vodozemac's Olm model: no `pn`, old receiving chains are kept, the oldest evicted, per chain the oldest skipped key dropped, a header beyond `max_gap` rejected before any derivation) |
  | `mac_input` | profile function `(allocator, header, ciphertext) → bytes` that serialises the authenticated message (Olm: `0x03 ‖` fields; OMEMO: the `OMEMOMessage` protobuf); required by the CBC-HMAC protection |

  `Message` carries `mac` (empty for AEAD suites). A CBC-HMAC session decrypts
  with `decrypt(allocator, header, ciphertext, mac, io)`; an AEAD session with
  the four-argument form shown above. A profile that seeds the chains straight
  from its key agreement (Olm: `R0 ‖ C0` = HKDF(0, S, "OLM_ROOT", 64)) uses
  `initSenderFromChain(&rk, &ck, ad, &own_ratchet_keypair, &out)` and
  `initReceiverFromChain(&rk, &ck, ad, remote_ratchet_pub, io, &out)`; the
  receiver performs its sending ratchet eagerly, which is byte-equivalent to
  Olm's lazy one (same `KDF_RK(R, DH(T_new, T_remote))`, only the draw time of
  `T_new` differs).

  ```zig
  const Olm = doubleratchet.Session(.{
      .name = "my-olm/v1", .kdf_rk_info = "OLM_RATCHET", .ad_length = 0,
      .protection = .{ .aes256cbc_hmac_sha256 = .{ .info = "OLM_KEYS", .mac_length = 8 } },
      .receive = .{ .chains = .{ .max_chains = 5, .max_keys_per_chain = 40, .max_gap = 2000 } },
      .mac_input = olmMacInput, // the profile's own serialiser
  });
  ```

  State encodings: the default suite keeps `format_version` 1 (unchanged); every
  other suite writes version 2 with the 8-byte name tag, so a state never loads
  into a different suite.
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
- **A restored state must not rewind the sending chain.** `toBytes` is a
  snapshot: a state restored from an older one (or a second copy of a live
  state) derives the same message key and nonce again, and two plaintexts
  under one key and nonce are exposed. After every `encrypt`, store the new
  state durably BEFORE the ciphertext leaves; keep exactly one live copy of a
  session; after restoring a backup whose age you do not know, do not send on
  it — establish a new session.
- **Not provided**: header encryption (HE) and interop of the persisted
  state with other implementations (it is this module's own layout, not
  libsignal's `SessionStructure`; a non-goal). See [SPEC.md](SPEC.md). Under PQXDH, seed the
  ratchet with `ratchetAssociatedData()` (64 bytes), not the full 1632-byte AD; see the `x3dh` module.

## Not provided

Header encryption (spec §4), Sesame session management and SPQR (the last two are on the SPEC roadmap), and
compatibility with the Signal network; wire framing of any profile (Olm / OMEMO messages are the `olm` / `omemo`
modules' job, plugged in through `Suite.mac_input`); see [SPEC.md](SPEC.md).

## Import graph

```
doubleratchet → std.crypto.dh.X25519 / std.crypto.kdf.hkdf.HkdfSha256 /
                std.crypto.auth.hmac.sha2.HmacSha256 /
                std.crypto.aead.chacha_poly.ChaCha20Poly1305 (via chachapoly) /
                aescbc (AES-256-CBC + PKCS#7 of the CBC-HMAC suites)
```

Sibling-module dependencies (`build.zig` `module_list`): `chachapoly` (the default AEAD), `entropy` (fail-closed randomness via `io`) and `aescbc` (the CBC protection of the Olm/OMEMO suites).
Test-only: `testkit`, `x3dh`.

## Verify

```
zig build test-doubleratchet                # green (Debug and -Doptimize=ReleaseFast)
zig fmt --check modules/doubleratchet/
```

Provenance: see [NOTICE](NOTICE).
