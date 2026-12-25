# snmp — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **Fix (security):** `V3Receiver` accepted a captured trap of a quiet sender at any later time: the sender's clock was never advanced by ours. The window is now measured against the sender's time plus the seconds elapsed in the caller's `LocalClock` (RFC 3414 §3.2 7b, §2.3); **BEHAVIOURAL:** such a message is now `not_in_time_window`. `EngineSlot` gains `latched_at`. `timewin.checkTimeWindow` (non-authoritative) measures against `engine_time` instead of `latest_received_engine_time`; new `timewin.advance`. `V3Client.advanceEngineTime` moves only `engine_time`, so an estimate that ran ahead of the agent no longer refuses the agent's newer answer.
- **2026-12-25** — **NO CONSUMER-VISIBLE CHANGE:** tests only, for their run time: the corrupted-capture sweep derives its key once per capture instead of once per flipped octet; the v3 reply reach test runs 120 seeds (longer runs: `SNMP_FUZZ`).
- **2026-12-25** — **ADDITIVE:** SNMPv3 notification receipt. `V3Receiver` (module `v3receiver`, sans-I/O) takes authenticated and encrypted SNMPv2-Trap and InformRequest datagrams and returns the event plus the Response of an inform, or the reason and RFC 3414 Report (`unknownEngineIDs` discovery, `notInTimeWindows`, unknown user, wrong digest, unsupported level, decryption error). `ReceiverUser` table (password or localized key, optional pinned engine id), caller-sized `EngineSlot` cache of trap senders written only after authentication, `Received.first_contact`. Also public: `v3.prependEnvelope`, `receiver.sysUpTimeOf`, `receiver.snmpTrapOidOf`. Checked against net-snmp's `snmptrap`/`snmpinform`/`snmptrapd` with `zig build interop-snmp`.

- **2026-12-22** — **BREAKING:** no-panic sweep. `usm.computeDigest` returns `error{UnsupportedProtocol, BadAuthOffset}!void` instead of `void`: a protocol whose digest length is not the slice's was an `unreachable` (undefined behaviour in ReleaseFast). `usm.DigestIntoError` and `usm.SignError` gain `BadAuthOffset`: a digest field that does not fit inside the message was an out-of-bounds slice panic. `V3Client` reports it as `BadAuthParams`.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** `ber.Decoder.any` and `ber.Encoder.prependLength` run on the new `asn1ber` module (`.ber_definite`, at most four length octets); every input keeps its error (`Truncated`, `InvalidTag`, `InvalidLength` for the indefinite form, `LengthOverflow`). One difference no caller sees: a `prependLength` that does not fit now leaves the encoder unchanged instead of half-prepended (the encoding is abandoned on `BufferTooSmall` either way). New dependency `asn1ber`.
- **2026-12-03** — `snmp.des` now runs on the collection's `des` module (FIPS 46-3, constant time) instead of its own table-driven DES, which ctgrind had measured as not constant-time (the open DES-CBC finding). The API is unchanged; `Des` gains `wipe`, and the CBC functions wipe their key schedule. New dependency: `des`.
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep, wave 3: a `testkit.stackprobe` probe of the public secret entry points no probe called — `extendLocalizedKey`, both extension schemes (appended to `src/stackprobe_test.zig`). Clean. Test only.
- **2026-11-21** — ADDED `V3Client.trap` (SNMPv2-Trap over SNMPv3 at any security level; the client represents the sending, authoritative engine through `seedEngine`; `reportable` is cleared for it). Tests in `v3client.zig`.


- **2026-11-17** — **Behaviour change:** `v3.decode` now refuses a `msgGlobalData` whose `msgID` is negative or whose `msgMaxSize` is below 484 (both with `error.InvalidValue`); before, any `i32` was accepted. RFC 3412 §6 gives the SYNTAX `msgID` 0..2147483647 and `msgMaxSize` 484..2147483647, and §7.2.2 makes a message outside it no SNMPv3Message (discard, `snmpInASNParseErrs`); net-snmp's `snmpv3_parse` rejects exactly these (`snmplib/snmp_api.c`). Values above `i32` max stay `IntegerTooLarge`. `V3Client.Options.initial_msg_id` below 0 is raised to 0 so the client never sends an illegal `msgID`. New `v3.min_msg_max_size`. The live interop test (`SNMP_TEST_PRIV_PROTO`) also accepts `AES192`, `AES256`, `AES192C`, `AES256C` (net-snmp's `-x` spellings).




- **2026-11-17** — **New API:** AES-192/256 privacy. `PrivProtocol` gains `aes192_cfb`, `aes256_cfb` (net-snmp `usmAES192PrivProtocol`/`usmAES256PrivProtocol`, draft-blumenthal key extension `Kul || H(Kul)`) and `aes192_cisco_cfb`, `aes256_cisco_cfb` (net-snmp's `...CiscoPrivProtocol` pair, Reeder extension: `Kul || localize(Ku(Kul))`); same CFB128 mode, boots‖time‖salt IV, 8-byte salt and counter `SaltSource` as AES-128. New `priv.localizeKey` (password -> localized, extended key), `usm.extendLocalizedKey`, `usm.KeyExtension`, `PrivProtocol.extension()`; `V3Client` calls `priv.localizeKey`, so `User.priv_protocol` accepts the new values unchanged. AES-192 uses the new `aes192` dependency (std has none). Every auth hash x protocol is pinned by KATs generated by `tools/gen_aes_priv_kat.py` (independent re-derivation; reproduces the draft's Appendix A vector).

- **2026-11-16** — **New API:** notification sending. `Client.trapV1` (v1 Trap-PDU, always an SNMPv1 message), `Client.trapV2` (SNMPv2-Trap, fire and forget) and `Client.inform` (InformRequest, waits for the Response, retried per `Options.retries`); `V3Client.inform`. `message.encodeTrapV1`, `message.Notification` + `notificationVarbinds` insert `sysUpTime.0` and `snmpTrapOID.0` as the first two varbinds (RFC 3416 §4.2.6; a payload varbind naming either is `error.ReservedVarbind`, more than `max_notification_varbinds` extras `error.TooManyOids`). `Transport` gains an optional `sendFn` (default null; `UdpTransport` provides it): trap senders return `error.SendNotSupported` without it. v3 Trap sending is not offered (needs sender-side authoritative engine state).

- **2026-11-16** — **Behaviour change + new API:** `Client` retries by default: `Client.Options.retries` (default 5, net-snmp's `-r 5`) re-sends the identical request (same request id) after a transport `error.Timeout` or a reply with another request id, `retries + 1` tries in all; a late reply to an earlier try is accepted, a reply with another id is ignored (after the last try: `Timeout` / `RequestIdMismatch`). The per-try timeout is the transport's (`UdpTransport.Options.timeout`, still `.none` by default, so nothing changes until one is set; with a scripted transport that returns `Timeout`, set `.retries = 0` for the old single try). New `Client.bulkWalker`/`bulkWalkerWith` and `V3Client.bulkWalker`/`bulkWalkerWith` (`BulkWalker`/`V3BulkWalker`): GETBULK-driven subtree walk, default max-repetitions 10, same stop rules as the GetNext walkers, `OidNotIncreasing` loop guard, `InvalidMaxRepetitions` for 0.
- **2026-11-10** — **NO CONSUMER-VISIBLE CHANGE** (Zig 0.17.1 migration): `ber.toUnsigned` is the plain `std.math.cast(T, v)` again; the i64 → u64 → T detour was the Zig 0.17.0 `trunc nsw` workaround (ziglang/zig#37131, fixed in 0.17.1; `build.zig` now refuses older compilers). The usm range tests stay as its regression guard: with the detour removed they fail on 0.17.0 ReleaseSafe (2 tests, measured 2026-11-10) and pass on 0.17.1.

- **2026-10-19** — **Fix (security, Zig 0.17.0 optimized builds only):** `usm.parse` accepted msgAuthoritativeEngineBoots/Time above 2147483647 (e.g. `0xFFFFFFFF`, the anti-replay escape value) in ReleaseSafe/ReleaseFast. Cause is a zig 0.17.0 miscompile: `@intCast`/`std.math.cast` from a signed integer to a narrower unsigned one is emitted as LLVM `trunc nsw`, so values in the upper half of the unsigned range become poison and the range check after them was folded away. Every signed → narrower-unsigned narrowing of decoded INTEGERs now goes through the new `ber.toUnsigned` (non-negative i64 → u64 → T): `usm.parse` boots/time, `v3` msgSecurityModel, PDU error-status/error-index, GetBulk non-repeaters/max-repetitions, v1 generic-trap. Same accepted/refused values and same errors as the Debug build always had. Regression tests cover the upper-half band through a following compare.

- **2026-10-18** — **NO CONSUMER-VISIBLE CHANGE:** `zig fmt` (0.17) rewrote `@intFromEnum`/`@enumFromInt` to `@backingInt`/`@fromBackingInt` in sources and tests; same values, same behaviour.
- **2026-10-18** — Ported to Zig 0.17.0. Tests use `field_names` for enum/union `@typeInfo`.
- **2026-10-10** — tests: deterministic fuzz driver `SNMP_FUZZ` (`src/fuzz_test.zig`). `snmp-wire`: genuine v1/v2c messages (every PDU type and varbind value type), v3 envelopes and USM parameters damaged and decoded (undamaged decode to what was encoded; damaged never panic, accepted ones iterate to their end; BER primitives on every element). `snmp-auth-priv`: USM as an oracle (signed message verifies; a flipped octet anywhere, a wrong key, wrong protocol or short key is refused; DES-CBC / AES-128-CFB round trip, wrong key / salt / salt length do not decrypt). `snmp-v3-reply`: `V3Client` against the in-memory `FakeAgent` with the discovery Report or the reply damaged: untampered returns the agent's value, a damaged authenticated reply is never data. 200,000-run verdicts clean (v3-reply at `.scale` 64). No code change.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (targets `kdf`, `auth`, `aes`, `des`, ReleaseFast). `kdf` covers the password through `passwordToUserKey`/`localizeKey`, `auth` the localized key through every HMAC digest, `aes` the privacy key and PDU through AES-128-CFB. All three have 0 in-file contexts. `des`: 256 contexts, an OPEN finding. `des.zig` looks up S-boxes and permutation tables by key- and data-dependent indexes. SNMPv3 DES is legacy, and replacing it is the owner's decision. No code change.
- **2026-10-09** — **BREAKING:** `des.Des.init`, `des.cbcEncrypt` and `des.cbcDecrypt` take the DES key as `*const [8]u8` (was `[8]u8` by value: the caller's frame kept a copy of the key); migrate with `&key`. Dead-stack burns (`burn.zig`) on `usm.passwordToUserKey` / `localizeKey` / `passwordToKey` (8 KiB, one-shot), `usm.computeDigestInto` / `verify` / `sign` (4 KiB, per message), `priv.encrypt` / `decrypt` (4 KiB) and the three DES entry points (4 KiB); new `stackprobe_test.zig` on `testkit.stackprobe`. The remaining `check-secret-api` findings (`usm.encode`, `usm.authOffset`, `V3Client.init` / `setEngineTime`, both `Walker.next`) carry `secret-api-ok:` markers: none touches key material.


- **2026-09-07** — Fuzz reach: all three harnesses (`message.fuzzDecode`, `usm.fuzzParse`,
  `v3.fuzzDecode`) ran on the empty datagram, for ever. Each opened with `smith.bytes(&buf)`
  followed by `smith.valueRangeAtMost(u16, 0, buf.len)`; a ranged draw reads eight octets as a
  little-endian u64 and returns the range MINIMUM when fewer than eight remain, and `bytes` had
  already consumed the seed — so `len` was **0 on every input** and each decoder failed on its
  first `expect(sequence)`. Nothing behind that line was reachable: in `message` the varbind
  walk (which is LAZY, so a message decoding says nothing about it); in `usm` the two INTEGER
  range checks the 2026-09-02 audit added, whose absence turned one spoofed datagram into a
  permanent denial; in `v3` the flag octet, the security model and the msgData CHOICE that
  decides whether attacker bytes reach the decryptor. All three now draw with one
  `smith.slice(&buf)` and carry a corpus built by this module's own `encode` (the accepted
  half) plus hand-written BER for the refusals, with a guard pinning two measured numbers.
  Before → after: `message.fuzzDecode` 0/12 seeds non-empty, 0 decoded, 0 varbinds walked →
  11/12 (one is the empty datagram on purpose), 8 decoded, 9 varbinds and 1 iterator refusal;
  `usm.fuzzParse` 0/11 and 0 parsed → 10/11 and 4 parsed, 36 HMAC octets seen;
  `v3.fuzzDecode` 0/11 and 0 decoded → 10/11 and 4 decoded, 3 plaintext and 1 encryptedPDU.

- **2026-09-02** — **Audit (drift campaign): 1 HIGH, 4 LOW fixed.**
  **HIGH — `msgFlags.privFlag` did not select the ScopedPduData branch; the msgData TLV *tag*
  did.** RFC 3412 §7.2 step 5 makes the flag the selector, and the previous audit's fix checked
  only the flag PAIR (`priv and !auth`), so both mismatch directions were open. privFlag set with
  a plaintext `SEQUENCE` was taken as authPriv **data** — an adversary holding only the auth key
  could read and inject at authPriv, a privacy downgrade that looked like a normal reply. privFlag
  clear with an OCTET STRING was taken as `.encrypted`, so **unauthenticated** bytes reached
  `priv.decryptScopedPdu` under the real localized key with an attacker-chosen IV (boots, time and
  salt all come from the unauthenticated USM params). The second one was measured as a live
  oracle: 20 000 random ciphertexts produced 8 distinct typed-error classes, identical in Debug
  and ReleaseFast. SPEC.md already said in as many words that an unauthenticated "encrypted"
  message must not be decrypted even as an oracle; nothing implemented it. Both directions are
  `error.SecurityLevelMismatch` now.
  **LOW — `msgAuthoritativeEngineBoots`/`Time` were not range-checked** against RFC 3414 §2.2's
  `INTEGER (0..2147483647)`, and the anti-replay escape hatch ("boots at the ceiling ⇒ always out
  of window") was written `== max_boots`, so a spoofed `0xFFFFFFFF` stepped over it: one
  unauthenticated discovery Report seeded the client's clock and every genuine reply after it was
  `NotInTimeWindow`, permanently. Range enforced at `parse`, and the ceiling comparison widened to
  `>=` as a second lock. ⚠ A round-trip test asserted the out-of-range value survives `parse` —
  it was pinning the defect, and is corrected.
  **LOW — `usm.verify`/`usm.sign` accepted a zero-length localized key**, so a digest signed with
  `""` verified against `""`: the pair failed open together, while the privacy layer beside them
  has always returned `KeyTooShort`. `sign` is fallible now.
  **LOW — `computeDigestInto`'s out-buffer guard was `std.debug.assert`.** Measured in ReleaseFast
  with a 4-byte buffer for a 12-byte digest: it returned 12 bytes and wrote 8 of them past the
  slice, no error. It is a `pub` entry point; the check is real now (`BufferTooSmall`).
  **LOW — the catalog cell outlived the code**: `meta.doc` (the rendered source of truth) still
  said "privacy crypto in progress" while RFC 7860 SHA-224/256/384/512 and DES-CBC + AES-128-CFB
  ship, KAT- and net-snmp-anchored.
  Every fix carries a regression test that goes red when the fix is reverted.

- **2026-08-23** — **Behavioural:** `TransportError` gains `Canceled`, and
  `UdpTransport.exchangeFn` recovers it from `Socket.send`/`.receiveTimeout`
  instead of folding every failure into `TransportFailed`. A canceled
  request was indistinguishable from a dead agent, so a consumer retried a
  request its own caller had already abandoned. `snmp` was the last sibling
  of the module-wide cancelation campaign that fixed nine modules and missed
  `whois` (fixed this morning); this closes the same gap here. Unlike
  `whois`'s buffered TCP reader/writer, `std.Io.net.Socket.send`/
  `.receiveTimeout` report `Canceled` directly (`Io.Cancelable` is part of
  their own error sets), so no concrete-reader recovery dance was needed.
  Covered by a loopback test that parks a real receive against a bound UDP
  peer that never replies; mutation-confirmed by folding the two `catch`es
  back and watching the test report `TransportFailed`.
- **2026-08-12** — **BREAKING:** `V3Client.Options.initial_salt: ?u64` is replaced by
  `V3Client.Options.salt_seed: ?SaltSeed`, a tagged union with a `.csprng`
  arm and a `.fixed_for_test` arm. The privacy-salt counter is no longer
  seeded from the engine's discovered `engineBoots‖engineTime` — those are
  public clock/boot registers, identical for every manager polling that
  engine, and RFC 3414 §2.6 key localization puts nothing per-client into
  the localized privacy key, so two managers that reached their first
  authPriv message in the same engine second emitted the same IV sequence
  under the same key. New `error.SaltSeedRequired`: a client whose
  `salt_seed` is `null` refuses to send authPriv rather than starting the
  counter from a number an attacker can read off the wire. `null` stays
  legal for noAuthNoPriv/authNoPriv clients, which never encrypt.
  Rationale and the per-mode consequence (AES-CFB leaks `P1 XOR P2`;
  DES-CBC leaks only block-prefix equality) are in `modules/snmp/SPEC.md`.
  The entry below is superseded on its `initial_salt` sentence.

- **2026-08-11** — Security audit: six findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  3414's published test vectors.
- **2026-07-28** — The USM privacy salt (`msgPrivacyParameters`) is now generated by the
  library instead of being a caller obligation. **BREAKING:**
  `priv.encrypt` no longer takes a salt — it takes a `priv.SaltSource`
  and returns `priv.Encrypted { ciphertext, salt }`, the salt being an
  *output* for the USM header. The default `SaltSource.counter(seed)` is
  a never-repeating counter shaped per RFC 3826 §3.3.1 (AES) / RFC 3414
  §8.1.1.1 (DES), so no call shape can repeat a salt on live traffic;
  pinning one for a published KAT or a captured datagram is the explicit
  opt-in `SaltSource.fixedForInterop`. New errors `error.SaltReuse` (an
  IV identical to the immediately preceding one — an adjacent-repeat
  tripwire, not full history) and `error.SaltExhausted` (DES has only
  2^32 salts per `snmpEngineBoots` epoch; it refuses rather than
  wrapping). **BREAKING:** `V3Client.Options.initial_salt` is now `?u64`,
  defaulting to `null` = seed the counter from the engine's discovered
  `engineBoots‖engineTime`, so a client restart does not resume the
  counter from a fixed constant. `priv.decrypt` is unchanged (its salt
  comes off the wire). Scope and limits documented in
  `modules/snmp/SPEC.md`.
