# `aesccm` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-24** — Fix: in ReleaseSmall on AES hardware `seal`, `open`, `encrypt` and `decrypt` left round keys and plaintext on the dead stack (no clearing there); a build for size now clears 3 KiB after each. ReleaseFast and ReleaseSafe are unchanged.
- **2026-12-08** — Dead stack on std's software AES backend: `init`/`seal`/`open`/`encrypt`/`decrypt` now run their body one frame down and burn 24 KiB there (new `src/burn.zig`; the stack probe was red there before: AES-128-CCM `seal` left key-derived state 3.3–6.9 KiB deep). On AES hardware nothing changes (no burn, plain call). The probe's AES-256 needle set starts at round key 2 (round key 1 is the key's second half, the caller's by-value copy).
- **2026-12-08** — **CONSUMER-VISIBLE (hardening only):** the AES-128/256 key schedule now comes from the sibling module `aesct` instead of std's `initEnc`/`initDec`. On Zig 0.17 std's SOFTWARE AES backend (x86-64 without AES-NI/AVX, arm64 without the crypto extension, other arches) expands the key with S-box lookups indexed by the secret key bytes (cache-timing leak); `aesct` builds the byte-identical context table-free there and calls std's init on AES hardware. Output unchanged; new dependency `aesct`.

- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** first dead-stack probe (`src/stackprobe_test.zig`, SPEC Backlog item): `init`, `seal`, `open`, `encrypt`, `decrypt` for AES-128/192/256, with the expanded key schedule and the plaintext as needles (CCM carries no burn). Clean. Test only.
- **2026-11-25** — AES-192 keys: `Aes192Ccm` / `Aes192Ccm8` presets and `Ccm(aes192.Aes192, ...)` over the new `aes192` dependency (same RFC 3610 core; the key-schedule context type is now derived from `Aes.initEnc`, so any block cipher shaped like std's works). Verified against an OpenSSL (Python `cryptography` AESCCM) AES-192 KAT table, all four tag/nonce profiles. No change for the AES-128/256 types.
- **2026-11-21** — New module: AES-CCM (NIST SP 800-38C, RFC 3610) generic over nonce length 7..13 and tag length 4..16, with the 12-byte-nonce TLS/DTLS 1.3 CCM / CCM_8 presets std lacks and COSE/OSCORE's 13-byte one; verified against SP 800-38C Appendix C, RFC 3610 Packet Vector #1 and an OpenSSL KAT table.
