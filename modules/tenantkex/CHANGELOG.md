# tenantkex — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: the message length helpers saturate instead of overflowing. Docs: one live copy per handshake; a failed read ends the handshake.

- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** dead-stack coverage sweep: a `testkit.stackprobe` probe of the public secret entry points no probe called — the `*Ephemeral` / `initPsk` / `initPskEphemeral` constructors of all four roles (`src/stackprobe2_test.zig`). Clean. Test only.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.
- **2026-11-17** — **NO CONSUMER-VISIBLE CHANGE:** XX-mode delta mutation (27 mutants: 26 killed, the survivor's line — a redundant wipe of a local the frame burn already zeroes — removed); a test that every XX call is refused once both sides are done; ctgrind row `xx` pinned (9 in-file) and `ik` re-pinned to the new source digest (counts unchanged); card mutation 44/44 and source hash.
- **2026-11-17** — **NEW (opt-in):** XX mode for an initiator without the responder's provisioned static key — `XxInitiator` (`init`/`initEphemeral`, `writeMessage1`, `readMessage2` reporting the responder's static key for the caller to check, `writeMessage3` → keys) and `XxResponder` (`readMessage1`, `writeMessage2`, `readMessage3` → keys, `UnknownInitiator` unless the initiator key is the provisioned one); three-message `Noise_XX` under a distinct `prologue_label_xx` (`FabricContext.writePrologueXx`), lengths `xxMessage1Len`/`2Len`/`3Len`. IK is unchanged and never switches to XX; IK and XX messages are refused across modes. New ctgrind row `xx`. Tests incl. a byte-exact noise-as-oracle KAT.
- **2026-11-16** — **NEW (opt-in):** PSK mode `Noise_IKpsk2` — `Initiator.initPsk`/`initPskEphemeral`, `Responder.initPsk`/`initPskEphemeral` take a `*const [32]u8` PSK (copied, wiped by `wipe`); distinct transcript (`prologue_label_psk`, `FabricContext.writeProloguePsk`); wire lengths equal IK's. Plain IK unchanged and default. Tests incl. a byte-exact noise-as-oracle KAT.
- **2026-10-18** — Ported to Zig 0.17.0. `X25519.KeyPair.generateDeterministic` no longer returns an error union (`try`/`catch unreachable` dropped). `example/main.zig` wraps `generateDeterministic` in `@as(anyerror!…)` for the now-infallible X25519 call.
- **2026-10-10** — tests: deterministic fuzz driver `TENANTKEX_FUZZ` (`src/fuzz_test.zig`): `tenantkex-handshake` — a whole Noise_IK exchange with knob-chosen keys, context and payloads agrees on payloads, crossed session keys and transcript hash; one flipped bit in message 1 or 2, a wrong fabric context, an unexpected initiator static (`UnknownInitiator`), damaged copies and out-of-order calls are refused, and a refused message 1 cannot be answered. ReleaseSafe, clean.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (target `ik`, ReleaseFast): a full per-tenant Noise_IK exchange with both PEs' static private keys and every ephemeral seed tainted. 9 in-file contexts, none a branch of this module's on a key: std's X25519 identity-point check, the AEAD tag-verify outcome and the verdict on the constant-time compare of the decrypted initiator static. No code change.
- **2026-10-09** — **BREAKING + FIX (secrets on the dead stack):** a new ReleaseFast stack probe (`src/stackprobe_test.zig`, a full IK handshake, 28 needles) found both session keys (`send_key`/`recv_key`) left in the driver's dead frame after `Responder.writeMessage2` and `Initiator.readMessage2` (12 hits per 3 runs; the `noise` layer under it was already clean after the same-day `noise` change). After: 0 everywhere. **API (BREAKING):** `Initiator.init`/`initEphemeral` and `Responder.init`/`initEphemeral` initialize in place and take the key pairs by pointer (`ini.init(&static_kp, responder_static, ctx)`; `ephemeral: ?*const KeyPair`); `Initiator.readMessage2(message, payload_out, keys: *SessionKeys)` returns the payload length and `Responder.writeMessage2(random, payload, out, keys: *SessionKeys)` returns the msg2 length — the session keys are written to `keys` (on success only); `InitiatorFinish` and `ResponderFinish` are removed. All five handshake calls run their body one frame down and burn 2 KiB (`src/burn.zig`).

- **2026-10-05** — **BREAKING (security fix):** `Responder.init(static_kp, initiator_static, ctx)`
  and `Responder.initEphemeral(static_kp, initiator_static, ctx, ephemeral)` take the initiator
  PE's provisioned static public key, and `readMessage1` refuses msg1 under any other with the
  new `error.UnknownInitiator` (payload zeroed, handshake wiped, responder unusable). Before,
  the responder accepted ANY initiator static key — anyone who knew the responder's public key
  could complete a tenant session for any I-SID and PE pair (the prologue's ids are not
  secrets); SPEC § 5 wrongly claimed IK authenticated the initiator by itself. Migration: pass
  the key you provisioned for `ctx.initiator_pe`. Tests: first dated mutation run (18/18 after
  one more test, `SPEC.md` § "Mutation run 2026-10-05").

- **2026-09-07** — **Test-only: both handshake fuzz harnesses handed their
  reader the EMPTY message on every run.** `fuzzReadMessage1` and
  `fuzzReadMessage2` opened with `smith.bytes(&msg)` and then drew
  `smith.valueRangeAtMost(u16, 0, msg.len)`; `bytes` consumes
  `@min(buf.len, in.len)` octets, so the ranged draw found fewer than the
  eight it reads as a little-endian `u64` and returned the range MINIMUM.
  `len` was 0 for every input the ordinary test lane can carry. Both now draw
  with one `smith.slice(&msg)`. ⭐ A corpus of hand-written byte strings is
  worth nothing against a Noise IK reader — every such seed fails the tag —
  so each corpus carries a seed built at run time from this module's OWN
  writer, driven by the same deterministic `testRandom` the harness uses, plus
  that message with one octet of its tag flipped. Measured 2026-09-07:
  **msg1 target 0 of 9 seeds non-empty and 0 messages read before, 8 and 1
  after; msg2 target 0 of 8 and 0 before, 7 and 1 after.** The guards pin the
  accepted count at exactly 1 in each direction, which is the assertion a
  refusals-only corpus cannot make.

- **2026-08-06** — Security audit: four findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this).
- **2026-07-24** — New module: Per-tenant key exchange — a Noise_IK handshake (via
  `noise`) between two provider edges with the I-SID bound into the prologue, deriving
  the two directional channel keys that feed `aeadframe`; pure.
