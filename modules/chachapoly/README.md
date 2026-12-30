# chachapoly — SIMD ChaCha20-Poly1305 and XChaCha20-Poly1305 AEAD (RFC 8439)

A **throughput-specialized** reimplementation of the ChaCha20 stream cipher and
the ChaCha20-Poly1305 AEAD that `std.crypto` already ships. It exists purely for
speed: `std.crypto.stream.chacha` vectorises *within* a single block (the
diagonal `@shuffle` layout) but gates its AVX2 / AVX-512 lanes behind
`builtin.cpu.has(.x86, .avx2)`, so at the default `baseline` x86-64 target it
collapses to one 128-bit lane and runs ~3.9× slower than OpenSSL's AVX2 ChaCha
(measured framing: std ~478 MB/s vs OpenSSL ~1852 MB/s at 8 KiB). We can't patch
`std`, so this is our own zero-C, `@Vector`-SIMD alternative.

It is **byte-exact** to `std` and to RFC 8439 — verified against the RFC
known-answer vectors, Wycheproof, libsodium and differentially against
`std.crypto.aead.chacha_poly` / `std.crypto.stream.chacha` (the oracle) for
every variant below. See `SPEC.md` for
the design; metadata lives in `src/root.zig`'s `pub const meta`.

## What it provides

- `ChaCha20` — the IETF ChaCha20 stream cipher (32-byte key, 12-byte nonce,
  32-bit block counter). `xor(out, in, counter, key, nonce)` and
  `stream(out, counter, key, nonce)`, API-compatible with
  `std.crypto.stream.chacha.ChaCha20IETF`.
- `ChaCha20Poly1305` — the AEAD. `encrypt(c, tag, m, ad, npub, k)` and
  `decrypt(m, c, tag, ad, npub, k) AuthenticationError!void`, byte-for-byte
  compatible with `std.crypto.aead.chacha_poly.ChaCha20Poly1305` (`tag_length`
  16, `nonce_length` 12, `key_length` 32).
- `XChaCha20Poly1305` — the same AEAD with a 24-byte nonce (HChaCha20 subkey,
  draft-irtf-cfrg-xchacha-03), safe to draw at random. Byte-for-byte as std's
  `XChaCha20Poly1305`, libsodium's `crypto_aead_xchacha20poly1305_ietf_*` and
  Go's `chacha20poly1305.NewX`.
- The reduced-round and original-layout variants std has, same API shapes:
  `ChaCha12`, `ChaCha8`, `XChaCha20`/`12`/`8` (stream, 24-byte nonce),
  `ChaCha20With64BitNonce`/`12`/`8` (8-byte nonce, 64-bit counter, as libsodium's
  `crypto_stream_chacha20`), `ChaCha12Poly1305`, `ChaCha8Poly1305`,
  `XChaCha12Poly1305`, `XChaCha8Poly1305`.
- `hchacha20(out, key, input)` — the HChaCha20 subkey derivation on its own
  (Go's `chacha20.HChaCha20`, libsodium's `crypto_core_hchacha20`).

Every key-taking entry point also has a pointer-keyed twin (`xorInto`,
`streamInto`, `encryptInto`, `decryptInto`) that leaves no key copy in the
caller's frame.

Because the shapes match `std`, a consumer that speaks the std AEAD API
(`signal`, `noise`, `wireguard`, `hpke`, `quic-crypto`, `bolt8`) can swap this in
without touching call sites.

## Use

```zig
const cp = @import("chachapoly");

// AEAD seal / open
var c: [msg.len]u8 = undefined;
var tag: [16]u8 = undefined;
cp.ChaCha20Poly1305.encrypt(&c, &tag, msg, ad, nonce, key);

var m: [msg.len]u8 = undefined;
try cp.ChaCha20Poly1305.decrypt(&m, &c, tag, ad, nonce, key); // error.AuthenticationFailed on tamper

// Random 24-byte nonces: XChaCha20-Poly1305
var xnonce: [24]u8 = undefined;
try io.randomSecure(&xnonce); // a nonce must never repeat under one key
cp.XChaCha20Poly1305.encrypt(&c, &tag, msg, ad, xnonce, key);

// Raw ChaCha20 keystream (NOT authenticated on its own)
cp.ChaCha20.xor(out, in, 1, key, nonce);
```

## Performance (this host, ReleaseFast)

Reproduce with:

```
CHACHAPOLY_BENCH=1 scripts/lib/capped zig build test-chachapoly -Doptimize=ReleaseFast -Dcpu=native
```

Measured on an i7-7920HQ (AVX2, no AVX-512), 8 KiB working set, ReleaseFast,
median of three runs:

| what | ours | std | |
|---|---:|---:|---:|
| ChaCha20 keystream | 2355 MB/s | 1450 MB/s | **1.6×** |
| ChaCha20 xor (fused) | 2383 MB/s | 718 MB/s | **3.3×** |
| Poly1305 MAC | 3892 MB/s | 1443 MB/s | **2.7×** |
| full AEAD encrypt | 1406 MB/s | 502 MB/s | **2.8×** |
| AEAD, 1420 B packet | 1127 MB/s | 441 MB/s | **2.6×** |

(Re-measured 2026-08-10 on the same host: 1.66× / 3.18× / 2.47× / 2.90× / 2.48×.
Run-to-run spread on these lines is a few percent — read them as ratios.)

Poly1305 is lane-parallel above a size threshold and std's scalar core below it,
so the MAC speedup is size-dependent. Below the threshold the executed code *is*
std's, so those columns are parity by construction and the ±2–3% there is timer
noise, not a difference:

| message | 32 B | 128 B | 256 B | 512 B | 1420 B | 4 KiB | 8 KiB |
|---|---:|---:|---:|---:|---:|---:|---:|
| ours vs std | 1.0× | 1.0× | 1.06× | 1.5× | 2.0× | 2.4× | 2.5× |

**Short AEAD calls have their own engine (since 2026-11-03).** When
`message + AD ≤ 192 bytes` the AEAD takes the Poly1305 key and the keystream from
one pass over 2 or 4 ChaCha blocks and authenticates with std's scalar Poly1305;
a 64-byte seal went from 331 ns (std's AEAD, the previous path) to 176 ns, level
with Go's `x/crypto/chacha20poly1305` (174 ns on the same host). A bare ChaCha run
(or its post-group tail) of ≤ 64 bytes is still handed to `std.crypto.stream.chacha`.
Measured against Go `x/crypto` v0.58.0 (`bench-chachapoly`): 64 B 1.00–1.07×,
1420/1424 B (a WireGuard packet) 0.99–1.00×, 16 KiB 0.99×; against
OpenSSL 3.5.5 0.40–0.99× (the figures are the card's Performance line in `SPEC.md`). Both branches are on lengths only, never on key
or plaintext; see `SPEC.md`.

**The XOR is fused.** `ChaCha20.xor` used to stage the keystream into a stack
buffer and then XOR it byte-wise; that loop was not vectorised at all (LLVM could
not prove `out` does not alias `in`, and emitted one `movzbl`/`xor`/`mov` per
byte), so `xor` ran at 1102 MB/s against 2219 for `stream`. Each block group is
now transposed straight out of the `@Vector` state into 64-byte vectors, XORed
against unaligned loads and stored — no intermediate keystream bytes. `xor` went
1102 → 2383 MB/s, the 8 KiB AEAD 845 → 1406, and a 1420-byte packet 542 → 1127.

**One-pass stitched engine for mid-size packets.** On x86-64 ELF with AVX2, BMI2 and SSSE3,
built through LLVM, ChaCha20-Poly1305 messages with `message + AD` above 192 B and up to
4096 B run golang.org/x/crypto's amd64 assembly (ChaCha20 and a scalar Poly1305 interleaved in
one loop; see Provenance and `SPEC.md`). It reads the key where the caller keeps it and
writes zeros over the stack it used before it returns, so no burn follows the call. Other
lengths, the 8/12-round variants and other targets run this module's own engines.

## Not provided

libsodium's pre-RFC `crypto_aead_chacha20poly1305` and `crypto_secretstream_xchacha20poly1305`
are out of scope; there is no NEON or SSE2 lane path for Poly1305 (those targets use std's
scalar core). Reasons and the open items are in `SPEC.md` (*What is deliberately not done*,
*Backlog / deferred*).

## Verify

```
zig build test-chachapoly                          # Debug
zig build test-chachapoly -Doptimize=ReleaseFast   # ReleaseFast (UB checks)
```

Tests cover the RFC 8439 §2.3.2 / §2.4.2 / §2.5.2 / §2.8.2 KATs, the eleven
RFC 8439 §A.3 Poly1305 vectors at every lane width, a differential against the
`std` AEAD across block-boundary edge lengths (seal/open/cross-decrypt /
tamper-reject), a `>8`-block counter-increment boundary case, a byte-exact
ChaCha20 `xor`/`stream` differential against `std` for **every** length 0..1024
(the fused path's tail can be any of 0..511 bytes), the in-place case
(`out == in`) at every one of those lengths plus in-place AEAD, an
unaligned-offset sweep over all 64×64 input/output offset pairs, and a
length-by-length Poly1305 differential against `std` for **every** length
0..2048 at L ∈ {1,2,4,8}. The variants: Wycheproof's 306 XChaCha20-Poly1305
vectors (both engines), libsodium 1.0.18 goldens for the 64-bit-nonce stream
(counters carrying across 2^32 and up to the end of the 2^64 space), the
XChaCha20 stream, XChaCha20-Poly1305 and the draft's HChaCha20 vector, and a
differential against std for all fifteen variant types at edge lengths, both
engines.

## Provenance

Clean-room from RFC 8439 (ChaCha20-Poly1305), a public IETF spec — the
construction itself needs no attribution (merger doctrine, root `NOTICE` §0).
**Exception, 2026-11-08:** on x86-64 with AVX2/BMI2, ChaCha20-Poly1305 messages of
193 B to 4 KiB run golang.org/x/crypto's amd64 assembly (BSD-3-Clause), translated
by `tools/xcrypto_asm.py` into `src/xcrypto_amd64.s`; its licence and the changes
made are in this module's `NOTICE`. Everything else is this module's own code.
Two std relationships are recorded instead:

1. **Design reference** — Zig std `std/crypto/chacha20.zig` (MIT) was studied
   for the `@Vector` quarter-round shape; this module uses a different,
   block-parallel (transpose) SIMD layout, no source ported.
2. **Component** — the Poly1305 MAC is `std.crypto.onetimeauth.Poly1305` (Zig
   std, MIT) reused verbatim, not reimplemented.

`std.crypto.aead.chacha_poly.ChaCha20Poly1305` and
`std.crypto.stream.chacha.ChaCha20IETF` (both Zig std, MIT) are ALSO used as
byte-exact black-box correctness oracles (differential tests), not as design
references — the black-box-oracle relationship root `NOTICE` §0 describes. The
RFC 8439 §2.3.2/§2.4.2/§2.5.2/§2.8.2 test vectors are public IETF spec
artifacts (a test oracle under §0, needing no attribution).
`src/testdata/wycheproof.zig` and `src/testdata/wycheproof_xchacha.zig`
reproduce 316 + 306 Wycheproof vectors, Apache-2.0 test data — see
[NOTICE](NOTICE), which must travel with the module. `src/testdata/libsodium.zig`
holds SHA-256 digests of libsodium's outputs (a black-box oracle, made by
`tools/libsodium_goldens.py`), plus the draft-irtf-cfrg-xchacha-03 §2.2.1
HChaCha20 input and output.
`tools/go_bench/` (benchmark side only, not shipped) is a small Go program written for
this module that times golang.org/x/crypto v0.58.0 `chacha20poly1305` (BSD-3-Clause,
Copyright The Go Authors) as a black box through its public API; no x/crypto code is
copied or ported. Its `go.mod` is hand-written and `go.sum` holds the hashes `go` took
from the local module cache (`golang.org/x/crypto` v0.58.0, `golang.org/x/sys` v0.49.0).
The short AEAD engine (`shortKeystream`) and the Poly1305 power-table doubling are written
here from RFC 8439 and the module's own layout; nothing is ported from x/crypto.
