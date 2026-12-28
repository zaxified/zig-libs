# bech32 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-28** — **SECURITY:** `base58.encodeSecret` / `checkEncodeSecret` (WIF, `xprv`) no longer divide by 58. In a
  ReleaseSmall build that was a `div` instruction on the private key, whose time depends on its operands on many CPUs.
  ReleaseFast already compiled to a multiplication. No result changes.
- **2026-12-13** — **Delta mutation of `base58.decodeSecret` / `decodeSecretInto`: 19/21 killed, 2 equivalent (the overflow flag), 0 open**; no test needed. No code change.
- **2026-12-12** — **API addition:** `base58.decodeSecret`, the constant-time `decode` for a secret string without a checksum (a Matrix recovery key). `checkDecodeSecret` now shares its arithmetic and answers as before.
- **2026-12-04** — **FIX (no-panic sweep, every public entry point):** `base58.maxEncodedLenFor` multiplied `n * 1_365_658_238` in `usize` and overflowed (a safe-mode panic, silent wrap in ReleaseFast) for `n` > ~1.3e10 on 64-bit and for every `n` >= 4 on a 32-bit target, which broke `encodeSecret`/`checkEncodeSecret` there; it now computes in `u128` and saturates. `quintetsToBytesLen`/`bytesToQuintetsLen` and `quintetsToBytes`'s `.minimal` residue test formed `n * 5` / `n * 8` and overflowed likewise for a huge `n`; they are now total (split by 8 / by 5, saturating). `bytesToQuintets` and `hrpExpandInto` checked a too-short `out` with `std.debug.assert` / a bare index (undefined behaviour in ReleaseFast); both now `@panic` with a message in every build mode and document it. Everything else swept clean: see SPEC "No-panic sweep". Tests in `segwit.zig`, `bech32.zig`, `base58.zig`.
- **2026-12-04** — **NEW (additive API):** `quintetsToBytes(quintets, out, padding)` / `quintetsToBytesLen`, `bytesToQuintets(bytes, out)` / `bytesToQuintetsLen`, `Padding` (`.zero`, `.minimal`, `.extend`) and `ConvertBitsError`: the 5-bit <-> 8-bit regrouping `segwit.zig` already did privately, on caller-sized fixed buffers (`OutputTooSmall` instead of an assert). `decodeSegwit`/`encodeSegwit` behave as before. Test in `segwit.zig`.
- **2026-11-21** — **NEW (additive API):** `locateErrors(s, expected)`, `Located`, `Fault`: where the mistyped characters of a bech32/bech32m string are (Bitcoin Core's `LocateErrors`): the first structural fault with its positions, or the one or two substituted data-part characters that explain a failing checksum, with the character that belongs there. Meet-in-the-middle over the checksum's linear residue; no allocation.
- **2026-11-18** — **NO CONSUMER-VISIBLE CHANGE:** constant-time: on baseline x86-64 (`-mcpu=x86_64`) LLVM compiled `base58.digitChar`'s `7 * geBit(...)` and `6 * geBit(...)` into `cmp`/`jae` on the secret digit in `encodeSecret` (ctgrind `bip32 xprv` and `btcaddr wif`: 2 in-file each, pinned 0). `geBit` now launders its bit through an asm `blackBox16`, on every target. Strings are bit-identical, and the portable rows are back to 0.
- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the repo-wide codemod (all `@bitCast` sites audited; aesgcm's are x86-64-only, so LE memory order is unchanged).
- **2026-10-18** — **API addition:** constant-time Base58Check for secret payloads — `base58.checkEncodeSecret`/`checkDecodeSecret` (same signatures, strings, payloads and errors as `checkEncode`/`checkDecode`; `out` for encode must hold `maxEncodedLenFor(payload.len + 4)`), plus `encodeSecret` and `maxEncodedLenFor`. No table index, branch or loop bound on a secret digit (ctgrind bip32 `xprv`: 12 -> 0). The existing functions are unchanged and remain for public data.
- **2026-10-18** — Backlog: no constant-time Base58 for WIF/xprv (known, re-recorded by the pre-tag constant-time sweep).
- **2026-10-10** — tests: deterministic fuzz driver `BECH32_FUZZ` over the bech32, base58 and segwit decode harnesses (generic over their choice source) plus roundtrip oracles (genuine accepted, one substituted character refused, wrong hrp refused). No code change.
- **2026-09-15** — **API addition, no consumer-visible behaviour change:** `polymod`,
  `charValue`, `toLower` and `hrpExpandInto` (the BCH-checksum/charset primitives underneath
  `encode`/`decode`, already length-generic — plain slices, no internal cap) are now `pub` and
  re-exported through `root.zig`. A1 M6 (perf pass, round-2 decision Q4, `bech32` M6 ×
  `lninvoice`): `lninvoice`'s allocator-owned BOLT#11/#12 codec had its own byte-for-byte copy of
  these four (54 non-comment lines), a drift risk the audit flagged — `DataTooShort`'s bound had
  already drifted once (an unanchored guard in the copy vs. a vector-anchored one here).
  `lninvoice/src/bech32_raw.zig` now imports and reuses them; its own `splitHrp` (which
  deliberately omits `decode`'s 83-byte HRP-length cap — BOLT#11/#12 have none) is unchanged.
  Mutation check: a one-bit change to `polymod`'s `gen[0]` constant here turns 19/91 `lninvoice`
  tests red (`bech32raw.decode`'s checksum check), confirming the shared function is genuinely on
  `lninvoice`'s production path, not a dead alias.


- **2026-09-08** — **All three fuzz corpora were being read four octets short, so not one
  published test vector in them had ever been decoded.** A `std.testing.fuzz` corpus entry is
  not the frame: `Smith.slice` reads a little-endian `u32` length before the bytes, and all
  three corpora here were bare string literals. Measured: `"a12uel5l"` reached `bech32.decode`
  as `"el5l"`, `"bc1qw508d6..."` reached `decodeSegwit` without its `bc1` prefix, and
  `p2pkh_vector_address` reached `base58.decode` without its version byte. `bech32.decode`
  accepted **0 of 3** seeds, `decodeSegwit` **0 of 3**, and `base58.checkDecode` **0 of 4** —
  the checksum arithmetic each harness exists to reach was never entered. The seeds now go
  through a `bendSeed` builder that writes the length header. Each corpus also carries a tail
  of `u64` words for the per-octet charset knob after the byte draw, which returned its weight
  minimum on every replay: measured **0 bent octets in 687 draws** across the three targets,
  i.e. the charset-bending branch had never executed. New corpus-guard tests pin the measured
  counts (accepted, data symbols/payload octets, bent octets) rather than asserting `> 0`; the
  three refusal vectors the value tests pin (`MixedCase`, `DataTooShort`, `InvalidDataChar`)
  and a testnet HRP mismatch joined the corpora. No behaviour change outside tests.

- **2026-09-06** — **`base58` wipes its scratch buffers, and the guards the 2026-09-06 audit
  found untested now have teeth.** Findings A1 H1/H2/M2/M3/M4/L3.
  - **H2 (zeroization):** `encode`'s base-58 digit buffer, `decode`'s byte buffer and both
    Base58Check staging buffers are wiped on every exit (`std.crypto.secureZero`, `defer`
    registered before the fill). WIF and `xprv` go through here; `bip32` wiped its own copy and
    this module left one more after `checkEncode` and two after `checkDecode` on the dead stack
    in ReleaseFast. No behaviour change. The module doc and SPEC now also say plainly that
    `base58` is **not constant-time** (M1: `alphabet[d]` indexed by the payload's digits) — a
    documented limit, not a fix.
  - **H1 (test):** `decode`'s `BufferTooSmall` guard — the only thing between a 180-`1` paste
    and a write past `checkDecode`'s 132-byte buffer (48 bytes over, silently, in ReleaseFast
    with the guard removed) — is pinned in both directions and on the envelope.
  - **`checkEncode`'s bound is now on the envelope:** a payload longer than `max_payload_len - 4`
    is `PayloadTooLarge` at the entry rather than after the checksum was computed and the payload
    copied, where `encode` rejected `payload ++ checksum` with the same error. A payload of
    125–128 bytes never succeeded before either; no real Bitcoin payload exceeds 78.
  - **Tests for guards no test held:** every checksum byte is compared, not only the last (M4);
    the HRP is compared whole — `bcrt` is not `bc` (M2); an incomplete tail group of 5 zero bits
    is `InvalidPadding` (M3, the second half of BIP173's rule, which the official invalid
    vectors do not exercise). Each was measured to survive a weakening with a green suite.
  - **Fuzz (L3):** the three harnesses use `smith.slice` and carry seeds (real addresses and the
    180-`1` boundary); each saw a single empty input before.

- **2026-08-06** — Security audit: two findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against the
  complete official BIP-173 and BIP-350 vector sets, including every invalid vector.
- **2026-07-21** — New module: Bitcoin address encodings — bech32 (BIP173) + bech32m
  (BIP350) generic codec (BCH checksum, HRP expansion, charset), segwit address
  encode/decode with the consensus rules (witness version 0–16, program 2–40 bytes,
  exactly 20 or 32 for v0, and the variant required to match the witness version), and
  base58 + base58check (double-SHA256 checksum) with P2PKH / P2WPKH-program helpers over
  `ripemd160`'s `hash160`.
