# ctap2 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: the doc comments of `ctaphid.Encoder` and `framing.call` state what a hand-built value and a large `max_response` do.
- **2026-12-22** — **BREAKING (source):** `clientpin.padPin` returns `error{PinTooLong}![64]u8` instead of `[64]u8` (callers add `try`). A PIN of 64 bytes or more tripped a `std.debug.assert` (an out-of-bounds copy in ReleaseFast); it is now `error.PinTooLong`. `Client.setPin` / `changePin` already validated the PIN and only propagate the error. **BEHAVIOURAL:** `Token.slice()` and `Signature.slice()` clamp to the 32-byte buffer when a hand-built `len` is larger (was an out-of-bounds slice), and `Token.authenticate` on a Protocol-One token with such a `len` returns `error.InvalidToken`. Found by the 2026-12-22 no-panic sweep.

- **2026-12-16** — **FIX:** `makeCredentialParams` / `getAssertionParams` (and the other requests that
  carry a `pinUvAuthParam`) refuse a param whose length is not its protocol's — 16 bytes for PIN/UV Auth
  Protocol One, 32 for Two (CTAP 2.1). Either length was accepted for either protocol, so a caller mix-up
  went out as a request every authenticator refuses. Found by the 2026-12-15 mutation run.

- **2026-12-05** — **NO CONSUMER-VISIBLE CHANGE:** the test-vector file `fido2_vectors.zig` now takes its `hex` decoder from `testkit.hex.literal` instead of a private copy; the file is test-only and the decoded bytes are identical.
- **2026-11-27** — **API (error set grows):** follows cbor's `error.InvalidSimpleValue` (a hand-built `.simple` in 20..31 has no well-formed encoding): `encodeRequest` and `attestationObject` return `cbor.EncodeError`, and `CallError` includes it (a caller-built `params` value is encoded by `call`). No behaviour change for well-formed values.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `clientpin.SharedSecret` `authenticate` / `encrypt` / `decryptToken`, both PIN/UV protocols — the module's first probe (`src/stackprobe_test.zig`). Clean. Test only.
- **2026-11-21** — ADDED `credential.zig` (`ctap2.credential`): `makeCredential`, `getAssertion`, `getNextAssertion`, `getAssertions`, `makeCredentialParams`, `getAssertionParams`, `parseMakeCredentialResponse`, `parseAssertionResponse`, `attestationObject`, `MakeCredentialRequest`, `GetAssertionRequest`, `MakeCredentialResponse`, `Assertion`, `CredentialDescriptor`, `RpEntity`, `UserEntity`, `Options`, `CredentialError`, `default_max_response`, `max_assertions` (CTAP 2.1 §6.1-§6.3 request encoding and response parsing over a `Transport`).
- **2026-11-21** — ADDED `ctaphid.KeepaliveStatus`, `KeepaliveHandler`, `Channel.on_keepalive` (each CTAPHID_KEEPALIVE of a transaction is reported, so a UI can show "touch your key") and `Channel.cancel` (CTAPHID_CANCEL). Existing code is unaffected (the handler defaults to null).
- **2026-11-20** — **New:** `normalizePin(gpa, pin)` — the CTAP 2.1 §6.5.1 NFC step for a PIN taken from a user (Unicode NFC through the sibling `unitext` module, new dependency; `NormalizePinError{ PinNotUtf8, PinTooLong, OutOfMemory }`, inputs over `max_normalize_input` = 1024 bytes refused). Opt-in and documented as not constant-time; the existing PIN path is unchanged and stays constant-time.
- **2026-11-20** — **Behaviour change, SOURCE-BREAKING:** `Token.authenticate` now returns `TokenError!Signature` (new `clientpin.TokenError = error{InvalidToken}`): a default-constructed or `deinit`ed token (`len == 0`) was a `catch unreachable` (panic in safe builds, UB in ReleaseFast) for protocol One and a MAC under an all-zero key for protocol Two; a protocol-Two token that is not 32 bytes is refused too. Callers add `try`; tokens this module returns never fail. New `ctaphid.max_foreign_packets` (100,000): `Channel` gives up (`TransportFailed`) after that many reports of other channels / other clients' INIT answers in one exchange (was unbounded). A stray continuation report stays `TransportFailed` (as libfido2 and python-fido2), now pinned by a test.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the `strRepeat` helper (the Zig 0.17 stand-in for `**`) builds its string with one `@splat` + `@bitCast` instead of a comptime loop, which Sema evaluated in O(n²) (http's test binary: 323 s → 13 s). Same bytes, faster compile.

- **2026-10-18** — Ported to Zig 0.17.0. `@typeInfo(error set)` now `.error_set.error_names.?` (status.zig test); `strRepeat` helper is now `inline fn`.
- **2026-10-10** — tests: deterministic fuzz driver `CTAP2_FUZZ`: `ctap2-responses` (every parser of authenticator bytes and `Client.getPinToken` over the existing selector script; driver draws a corpus entry with 0-3 octets damaged), new `ctap2-ctaphid` (the CTAPHID side: Encoder -> Assembler round trip with other-channel noise, a damaged report never leaves the assembler active after an error, INIT response nonce/length checks, and a whole `Channel.open` + `transact` over a scripted device with keep-alives, noise, a CTAPHID_ERROR and a damaged report) and `ctap2-pintoken` (a token encrypted under a drawn shared secret decrypts to itself in both protocols, a short ciphertext is refused, the token MAC is deterministic and differs after one flipped message bit or under another token). **Corpus fix:** the two `Client.getPinToken` seeds (selectors 6 and 0x86) had the status byte of the token response dropped, so the client path was refused at the status check and never reached its token decrypt; they now carry the whole response message. No change to `src/` outside test code.
- **2026-10-10** — **Fixed (constant time): `validateNewPin` no longer branches on the PIN bytes.** It counted code points with `std.unicode.utf8CountCodepoints`, which takes an ASCII fast path and then decodes sequence by sequence, so its timing showed whether a PIN is ASCII and, for a non-ASCII PIN, its code-point structure. The new private `utf8CountCt` classifies lead bytes by arithmetic ranges, carries the expected-continuation count and the narrowed second-byte range (E0/ED/F0/F4) in masks, counts code points as the bytes that are not `10xxxxxx`, and returns one validity bit for a single verdict after the loop. There is no branch and no table indexed by a PIN byte. Accept set and errors are unchanged: overlongs, surrogates, >U+10FFFF and truncated sequences are refused exactly as std refuses them. Cross-checked against std on every 1-, 2- and 3-byte string and 200,000 random strings of up to 63 bytes (valid, damaged and raw), comparing validity and count. ctgrind `ctap2/pin` went from 1 to 0 in-file contexts. No API change.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (targets `pin`, `token`, ReleaseFast). The PIN and the ECDH shared secret are tainted through `validateNewPin`, `padPin`, `pinHash` and `SharedSecret.encrypt`/`authenticate`; `token` taints the shared secret through `decryptToken` and `Token.authenticate`, protocols One and Two. `token`: 0 in-file contexts. `pin`: 1 at first, from `validateNewPin`'s use of `std.unicode.utf8CountCodepoints`; fixed the same day (see the entry above).
- **2026-10-08** — **Migrated to ctap2pin's pointer / out-param API** (secrets on the dead stack,
  see ctap2pin's changelog): `openSession`, `SharedSecret.encrypt`/`decryptToken`, tests and the
  example. No behaviour change.

- **2026-10-03** — Audit (review + mutation, 87 mutants). Fix: `ctaphid.Channel.open`
  now refuses a device that allocates CID 0 or the broadcast CID (`TransportFailed`), and
  skips an INIT response carrying another client's nonce instead of failing (§11.2.3).
  20 new tests pin the guards the first mutation pass left unchecked; see SPEC.md
  § Audit 2026-10-03.
- **2026-09-30** — New module: the CTAP 2.1 `authenticatorClientPIN` command layer
  over a caller-supplied `Transport`, on top of `ctap2pin` (crypto) and `cbor`.
  Message framing (command byte || CBOR, status byte || CBOR), every CTAP 2.1 §8.2
  status code as a named error, `authenticatorGetInfo` parsing (the PIN-relevant
  subset), and all `authenticatorClientPIN` subcommands — getPINRetries,
  getKeyAgreement, setPIN, changePIN, getPinToken, get-token-with-permissions via
  PIN and via UV, getUVRetries — for both PIN/UV protocols, with the spec's PIN
  rules enforced before any I/O. Also a CTAPHID packet codec and a `Channel` for
  one `CTAPHID_CBOR` transaction over caller-supplied reports. Request bytes are
  asserted equal to python-fido2 2.2.1's for all 10 operations x 2 protocols.
  Maturity task B5.
