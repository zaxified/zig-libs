# tlock

drand-style **timelock encryption**: encrypt to a FUTURE round of a
drand randomness beacon; decryption becomes possible only once the
beacon publishes that round's threshold-BLS signature. Under the hood
this is Boneh-Franklin Identity-Based Encryption ("FullIdent", CRYPTO
2001) over `bls12_381`, where the "identity" is the round number and
the round signature IS the IBE private key. Builds directly on the
finished `bls12_381` module. Models `drand/tlock` (Go,
Gailly/Melissaris/Romailler) and `drand/kyber`'s `encrypt/ibe` package,
targeting the League of Entropy's **quicknet** beacon
(`SigsOnG1ID`/`"bls-unchained-g1-rfc9380"` scheme) and, with the group roles swapped,
drand's G2-signature scheme (`"pedersen-bls-unchained"`: `encryptSigG2`/`decryptSigG2`, 80-byte ciphertext).

> **⚠ Pairing-based cryptography is to be replaced.** ODNI, ONCD, NSA, CISA and NIST named it on 2026-12-30 among what to
> "mitigate immediately". They gave no reason, and no public attack is known. If the curve breaks, every ciphertext can be
> opened before its round, those recorded today included. Do not build new
> long-lived secrets or credentials on it.

**Status: REAL — interop-verified.** The ciphersuite machinery
(`beaconId`/`h1`/`h2`/`h3`/`h4`) and the `Ciphertext` wire struct +
byte codec are implemented and tested for real — including a byte-exact
pairing sanity check against a GENUINE, live-fetched quicknet round
signature (see [SPEC.md](SPEC.md)'s "Known answers"). The two irreducible
cryptographic cores, `encrypt`/`decrypt` (the BF-IBE FullIdent
assembly + the Fiat-Shamir-Okamoto CCA consistency check + a
`bls12_381`'s constant-time `Fp12.pow`), are implemented behind
`gate.core_implemented = true` and byte-exact-verified IN BOTH
DIRECTIONS against a genuine ciphertext produced by drand's own Go
`tle` CLI (`kat_test.zig`'s interop vector — which caught a real
Gt-representation divergence a self-consistent round trip never could:
drand/kilic hashes the canonical pairing value's CUBE; see
`src/tlock.zig`'s `gtToDrandRepr` and [SPEC.md](SPEC.md)).

| File | Contents |
|---|---|
| `root.zig` | Module doc, `meta`, re-exports, dark-tests aggregator |
| `ciphersuite.zig` | **REAL.** `beaconId` (drand's unchained beacon digest / IBE identity), `h1` (identity -> `G1`), `h2`/`h3`/`h4` (drand/kyber's SHA-256 constructions), `randomSigma` |
| `tlock.zig` | `Ciphertext` `(U ∈ G2, V, W)` struct + byte codec (**REAL**); **FABLE CORE (REAL):** `encrypt`/`decrypt` + the private `gtToDrandRepr` Gt helper (exponentiation: `bls12_381`'s `Fp12.pow`) |
| `age.zig` | The age v1 envelope `tle` writes: `tlock` stanza, header MAC, ChaCha20-Poly1305 STREAM payload, ASCII armor — files of any length |
| `gate.zig` | The single switch (`core_implemented`, now `true`) gating `encrypt`/`decrypt`'s KAT tests |
| `kat_test.zig` | The KAT harness — real ungated hash/pairing-sanity tests (against live quicknet data), gated round-trip/tamper-rejection tests, and the byte-exact drand interop vector (decrypt + re-encrypt) |

## Import

```zig
const tlock = @import("tlock");
```

## API

```zig
// p_pub: the beacon's G2 master public key (caller-supplied, e.g. quicknet's).
// round: the future round number to encrypt to.
// message: a fixed 16-byte block (drand's own DEK width — see
//          ciphersuite.block_bytes's doc comment for why 16, not arbitrary).
// sigma: BF-IBE's random padding — an EXPLICIT parameter (see "Randomness"
//        below), sourced from ciphersuite.randomSigma(io) in production.
const ct = try tlock.encrypt(p_pub, round, &message, &sigma); // zeroes sigma: one draw, one message

// Once `round` is reached and the beacon publishes its signature:
var plaintext: [tlock.block_bytes]u8 = undefined;
try tlock.decrypt(&plaintext, round_signature, ct);
// round_signature: the beacon's published G1 threshold-BLS signature
// for `round` — this IS the BF-IBE private key. decrypt returns
// error.FoCheckFailed (never a garbage plaintext) if the ciphertext
// was tampered with or round_signature doesn't match.

const bytes = ct.toBytes();               // 128 bytes: U(96) || V(16) || W(16)
const ct2 = try tlock.Ciphertext.fromBytes(bytes);
```

All of the above — `encrypt`/`decrypt`, the `Ciphertext` codec, and the
`ciphersuite.*` hash functions — is implemented, usable, and tested now
(`gate.core_implemented = true`).

### Files of any length: the age envelope `tle` writes (`tlock.age`)

`drand/tlock`'s `tle` CLI does not ship the raw 128-byte ciphertext: it
wraps a random 16-byte file key in it as an age `tlock` stanza and encrypts
the file itself with age's STREAM (ChaCha20-Poly1305, 64 KiB chunks).
`tlock.age` reads and writes that format, binary or armored (`tle -a`).

```zig
const age = tlock.age;

// Encrypt. One draw serves one file: the call zeroes `rnd`, a second use is
// error.UsedRandomness.
var rnd: age.Randomness = undefined;
rnd.draw(io);
defer rnd.wipe(); // for a call that refused its arguments
const file = try age.encryptAlloc(gpa, plaintext, p_pub, round, chain_hash, &rnd, .{ .armor = true });
defer gpa.free(file);

// Which round must be published before this opens?
const who = try age.inspectAlloc(gpa, file); // .round, .chain_hash, .ciphertext

// Decrypt once the beacon has published that round's signature:
const pt = try age.decryptAlloc(gpa, file, round_signature, .{ .chain_hash = chain_hash });
defer gpa.free(pt);
```

Allocation-free forms, with exact sizes known up front:
`age.encrypt(out, …)` / `age.encryptedLen(round, n)`,
`age.decrypt(out, file, sig, opts)` / `age.decryptedLen(file)`,
`age.armor(out, bin)` / `age.armoredLen(n)`, `age.dearmor(out, text)` /
`age.dearmoredLenMax(n)`, `age.isArmored(bytes)`, and
`age.Header.parse(bin)`.

Streaming, for files larger than memory (the binary file, one 64 KiB chunk at
a time; the shape of drand/tlock's `Encrypt(dst io.Writer, src io.Reader, round)`):
`age.encryptStream(gpa, w, r, p_pub, round, chain_hash, &rnd)` writes exactly the
bytes `age.encrypt` would, and `age.decryptStream(gpa, w, r, round_signature, opts)`
reads them back. Every chunk is authenticated before it is written, but a
tampered or truncated file is detected at its bad chunk or at its end, after
the earlier plaintext has reached `w`; see SPEC.md "Streaming encrypt/decrypt".
Armored files stream through `age.ArmorWriter` / `age.ArmorReader` (age's
`armor.NewWriter` / `armor.NewReader`):

```zig
var aw = age.ArmorWriter.init(out, &buf);           // out: *std.Io.Writer
try age.encryptStream(gpa, &aw.writer, r, p_pub, round, chain_hash, &rnd); // a fresh `rnd`
try aw.finish();                                    // last line + END line
var ar = age.ArmorReader.init(in, &buf2);           // in: *std.Io.Reader (buffer >= 72)
try age.decryptStream(gpa, w, &ar.reader, round_signature, .{});
```

Decryption order is header syntax → chain hash (if given) → the stanza
(`error.FoCheckFailed` on a wrong signature) → the header MAC
(`error.HeaderMacMismatch`, constant-time compare) → the payload chunk by
chunk (`error.PayloadAuthenticationFailed`; every plaintext byte already
written is wiped). The parsers are bounded (`max_header_bytes`,
`max_stanzas`) and fail closed with typed errors. A header must carry
exactly one `tlock` stanza; other recipient stanzas are parsed, MAC-covered
and skipped.

Anchoring: the stanza body is checked byte-exact against the genuine
`tle` fixture's, and drand/tlock's own whole armored `.tle` file decrypts
here to its published plaintext byte-exactly (so header MAC, STREAM and
armor agree with Go); round trips and the age specification cover the rest
(see [SPEC.md](SPEC.md)'s "Known answers").

## Randomness

`encrypt`'s `sigma` (BF-IBE's random pad) is a PLAIN PARAMETER, not
read from `std.Io`/internal entropy directly — mirroring `bbs`/
`frost`'s "randomness is an explicit input" convention. Two sources:

```zig
// Real entropy (production):
var sigma: [tlock.block_bytes]u8 = undefined;
tlock.ciphersuite.randomSigma(&sigma, io);

// A fixed value (KAT reproducibility / deterministic ciphertext pinning):
const sigma: [tlock.block_bytes]u8 = @splat(0x11);
```

## Import graph

```
tlock → bls12_381  (G1/G2 point arithmetic, the pairing, RFC 9380 hash-to-curve)
      → entropy    (fail-closed draws of sigma, the file key and the payload nonce)
      → chachapoly (ChaCha20-Poly1305 for the age STREAM payload)
```

`meta.deps = .{ "bls12_381", "entropy", "chachapoly" }`.

## Verify

```
zig build test-tlock --summary all                    # Debug
zig build test-tlock -Doptimize=ReleaseFast --summary all
zig fmt --check modules/tlock/
```

With `gate.core_implemented = true`: all tests PASS,
no skips — the ciphersuite/hash/pairing-sanity/`Ciphertext`-codec tests,
the `Fp12.pow` algebraic-law tests, the gated `encrypt`/`decrypt`
round-trip and tamper/FO-rejection tests, and the byte-exact drand
interop vector (decrypt + re-encrypt). This holds in Debug and
ReleaseFast.

Provenance: see [NOTICE](NOTICE).
