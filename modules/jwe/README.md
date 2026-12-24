# jwe

JSON Web Encryption (RFC 7516) with the JWA (RFC 7518) encryption algorithms,
compact serialization only. `jwe` is the encryption sibling of this repo's
`jwt` module (which does JWS/signing) — where `jwt` proves a token wasn't
tampered with, `jwe` hides its contents. Real consumer: encrypted
tokens/claims where the payload itself must not be readable by anyone
without the key (as opposed to `jwt`'s signed-but-plaintext claims).

A JWE compact token is five base64url segments:
`header.encrypted_key.iv.ciphertext.tag`. `header` names the key-management
algorithm (`alg`) and content-encryption algorithm (`enc`); `encrypted_key`
is the per-message Content Encryption Key (CEK) wrapped under `alg`;
`iv`/`ciphertext`/`tag` are the `enc` algorithm's authenticated encryption of
the plaintext, with `header` itself as Additional Authenticated Data.

All listed algorithms are implemented and KAT-validated — see "Status"
below. AES-192 (every `A192*`) runs on the `aes192` block cipher and
`aesgcm`'s `Aes192Gcm`, since std (checked against 0.17.1) has none.

- **Model after:** RFC 7516 (JWE) + RFC 7518 (JWA encryption algorithms) +
  RFC 3394 (AES Key Wrap).
- **Platform:** any. **Role:** codec (pure wire format + crypto dispatch, no
  I/O). **Concurrency:** reentrant — no shared/global state.
- **Deps:** `jsontext` (the object-member bound before a parse), `rsa` (RSA-OAEP / RSA-OAEP-256 key wrap), `p256` / `p384` / `p521` (ECDH-ES's
  NIST curves — X25519 stays on `std`), `aescbc` + `aeskw` (the shared
  CBC content-encryption and RFC 3394 key-wrap cores), `aes192` + `aesgcm`
  (AES-192 block cipher and `Aes192Gcm` for every `A192*`).

## Status

| Algorithm | Status |
|---|---|
| `dir` (key management) | **REAL** |
| `RSA-OAEP` / `RSA-OAEP-256` (key management) | **REAL** (wraps `rsa`'s OAEP; RFC 7516 A.1 KAT) |
| `RSA1_5` (key management) | **decrypt only, off by default**: `DecryptOptions.allow_rsa1_5`, implicit rejection (RFC 7516 A.2 KAT); never produced |
| `A128GCMKW` / `A256GCMKW` (key management) | **REAL** (`aesgcm`) |
| `A128KW` / `A256KW` (key management) | **REAL** (RFC 3394 AES Key Wrap; §4.1 + RFC 7516 A.3 KATs) |
| `PBES2-HS256+A128KW` / `PBES2-HS512+A256KW` | **REAL** (PBKDF2 KDF feeding the AES Key Wrap above) |
| `ECDH-ES` / `ECDH-ES+A128KW` / `ECDH-ES+A256KW` (key management) | **REAL** (ephemeral-static ECDH on P-256, P-384, P-521 or X25519 + Concat KDF; RFC 7518 Appendix C KAT) |
| `A128GCM` / `A256GCM` (content encryption) | **REAL** (`aesgcm`) |
| `A128CBC-HS256` / `A256CBC-HS512` (content encryption) | **REAL** (AES-CBC + HMAC encrypt-then-MAC; RFC 7518 B.1/B.3 KATs) |
| `A192GCM` / `A192GCMKW` / `A192KW` / `A192CBC-HS384` / `PBES2-HS384+A192KW` / `ECDH-ES+A192KW` | **REAL** (AES-192 from the `aes192` module, GCM from `aesgcm`; RFC 7518 B.2, RFC 3394 §4.2/§4.4 and McGrew–Viega 7–10 KATs, full-token round trips — RFC 7520 has no AES-192 examples) |

## Usage

```zig
const jwe = @import("jwe");

// `dir` + A256GCM: fully real, end to end.
const key: [32]u8 = @splat(0x2b);
var csprng = std.Random.DefaultCsprng.init(seed); // your own CSPRNG, not std.crypto.random (removed in 0.16)
const token = try jwe.encryptCompact(
    gpa, .dir, .A256GCM, .{ .symmetric = &key }, "attack at dawn", "",
    .{ .csprng = csprng.random() }, .{},
);
defer gpa.free(token);

const plaintext = try jwe.decryptCompact(gpa, .{ .symmetric = &key }, token, .{});
defer gpa.free(plaintext);

// RSA-OAEP-256 + A128GCM: also fully real.
const token2 = try jwe.encryptCompact(
    gpa, .@"RSA-OAEP-256", .A128GCM, .{ .rsa_public = pk }, "top secret", "",
    .{ .csprng = csprng.random() }, .{},
);
defer gpa.free(token2);
const plaintext2 = try jwe.decryptCompact(gpa, .{ .rsa_private = &sk }, token2, .{});
defer gpa.free(plaintext2);
```

`KeyMaterial` is a tagged union of **six** arms (`symmetric` / `rsa_public` /
`rsa_private` / `password` / `ec_public` / `ec_private`) — its tag must match what the header's `alg` expects, or decrypt
fails closed with `error.KeyMaterialMismatch` (the JWE analogue of `jwt`'s
`AlgKeyMismatch` algorithm-confusion defense).

`encryptCompact`/`decryptCompact` return `gpa`-owned buffers (free with the
same allocator) — unlike e.g. the `rsa` module's fixed-size buffers, JWE
plaintext is arbitrary application data with no natural upper bound, so an
allocator-owned result (mirroring `jwt`'s arena-owned `ParsedToken`) is the
honest fit here.

## SECURITY

- **Fail-closed authentication everywhere** — GCM tag, CBC-HMAC tag (verified
  constant-time BEFORE any CBC decryption; a PKCS#7 padding failure returns
  the SAME error as a tag failure — no padding oracle), and AES-KW's
  integrity IV (constant-time compare; failed unwraps zero their output).
- **`zip` (compression) is always rejected**, encode or decode — this module
  implements no decompression, and "decrypt untrusted ciphertext, then
  decompress" is exactly the shape of a zip-bomb/compression-oracle attack.
- **Randomness is a caller obligation, and the type makes you name it.**
  `encryptCompact` takes `jwe.Entropy` — `.{ .csprng = r }` or
  `.{ .fixed_for_test = r }` — not a bare `std.Random`. It supplies the CEK
  (when `alg` isn't `dir`), the content IV, the AxxxGCMKW wrap IV, the PBES2
  salt input and the ECDH-ES ephemeral scalar. `std.crypto.random` was removed
  in Zig 0.16 (still absent in 0.17); supply your own CSPRNG (e.g. `std.Random.DefaultCsprng` seeded
  from real OS entropy). **`dir` is the sharp case:** there the CEK *is* your
  long-lived key, so the content IV is the only thing separating two messages
  — a repeated IV under `A128GCM`/`A256GCM` yields `C1 XOR C2 = P1 XOR P2`
  **and** exposes the GHASH subkey, i.e. forgery of every other token under
  that key. A repeated IV under `AxxxCBC-HSxxx` is bounded by comparison
  (block-prefix equality, no key recovery). This is a *fail-visible* seam, not
  a fail-closed one: `std.Random` is a vtable, so `.csprng` is a claim the
  module cannot check. See `src/entropy.zig` for why a stateless RFC 7516
  encoder cannot prevent nonce reuse outright.
- **Compact serialization carries no extra AAD** (RFC 7516 §5.1) — a
  non-empty `aad_extra` to `encryptCompact` is `error.CompactSerializationNoAad`.
- See SPEC.md for the full threat model (constant-time tag compare,
  RSA-OAEP randomness, the AES-CBC-HMAC `AL`-encoding footgun, key-material
  confusion).

## Not provided

`RSA1_5`, `zip` (DEFLATE; refused
outright). See `SPEC.md` § What is deliberately not done and
§ Backlog / deferred.

## Provenance

Clean-room from RFC 7516 (JWE), RFC 7518 (JWA), RFC 3394 (AES Key Wrap); see
`NOTICE` (module-local) and SPEC.md.
