# iec62351 — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BEHAVIOURAL:** `tlsprofile.inspectCertificate` refuses a certificate that carries an extension twice (`MalformedExtensions`); before, the last one won. Building a frame under a `HeaderProfile` whose `flag_bit` lies inside the length octet is `ReservedBitsConflict` when there is an extension; before, the frame written was one `parse` refused. Doc: the contract of a hand-built `goose.Frame`.

- **2026-12-22** — **BEHAVIOURAL, SECURITY:** A publisher of sampled values could crash a subscriber that
  checks them with `SvGuard`. Affected: tags 2026-08-15 to 2026-12-19.
  `replay.SvGuard` with `smp_rate` set refuses a first `smpCnt` of `smp_rate` or more
  (`reject_sample_out_of_window`); it took it as the reference, and a later in-range frame overflowed the window
  subtraction (a panic in safe builds; reachable by a publisher configured with another rate). No-panic sweep.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE:** `ber.read` and `ber.writeHeader` run on the new `asn1ber` module (`.der` policy); every input keeps its verdict and error (`Truncated` for fewer than two octets first, `UnsupportedTag`, `InvalidLength` for indefinite / non-minimal / too wide, `Truncated` for an overrun). New dependency `asn1ber`.
- **2026-12-04** — **Fixed:** `ber.lengthSize` / `ber.encodedSize` answered five length octets for every n over 0xffffff, and on 64-bit `ber.writeHeader` then wrote a four-octet length truncated from an n of 4 GiB or more. They now follow X.690 §8.1.3.5 (`0x85` + five octets for 2^32, up to `0x88` + eight); `writeHeader` writes the full length or returns `BufferTooSmall`, never a truncated one.
- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (constant-time):** the private byte-slice comparison (a size switch over `timing_safe.eql` with an xor-loop fallback; `goose.constantTimeEql` keeps its signature) is replaced by a length check and `std.crypto.timing_safe.compare(u8, a, b, .big) == .eq` (duplicate-code pass); same verdicts.
- **2026-11-23** — **NO CONSUMER-VISIBLE CHANGE:** the hand-written dead-stack probe (`src/stackprobe_test.zig`) also applies the residue rule (`testkit.stackprobe.residueOf`) to its snapshots: a non-zero byte below a measured call's burn now fails it, whatever secret the needle model names or misses. Clean. Test only.



- **2026-10-19** — **NO CONSUMER-VISIBLE CHANGE:** GOOSE/SV GMAC now runs on the zig-libs `aesgcm` module instead of `std.crypto.aead.aes_gcm` (std AES-GCM is 2.6x slower on Zig 0.17, #36256). Same bytes on the wire; new dependency `aesgcm` in `meta.deps`. Bulk path not re-measured yet.

- **2026-10-18** — Ported to Zig 0.17.0. `EnumSet.initEmpty()` -> `.empty` in `tlsprofile.zig`.
- **2026-10-10** — tests: deterministic fuzz driver `IEC62351_FUZZ` (`src/fuzz_test.zig`). `iec62351-goose`: GOOSE / SV frames sealed with HMAC-SHA-256 (80/128/256), AES-GMAC (64/128) or ECDSA P-256, both header profiles, verify; damaged they are refused, or accepted only with the covered domain, tag and IV unchanged (the key metadata is unauthenticated by design). `iec62351-replay`: a publisher's genuine GOOSE identities interleaved with replays and forged old state: the guard accepts the genuine stream, never accepts a pair twice or an older one, and a rejection leaves its state untouched. `iec62351-acse`: a signed IEC 62351-4 token spliced into an AARQ is found and verified; another key, an expired or a future token never; a token with changed octets never verifies. Verdicts clean (acse at `.scale` 4). No code change.
- **2026-10-10** — Constant time: new `src/ctgrind_harness.zig` (target `mac`, ReleaseFast): the GOOSE/SV MAC key is tainted through `goose.computeMac` and `goose.verifyMac` (valid and tampered) for HMAC-SHA256-80/128/256 and AES-GMAC-64/128. 0 in-file contexts. The RSASSA-PSS/ECDSA profiles are the `rsa`/`p256` modules' rows. No code change.
- **2026-10-09** — Dead-stack burn: `goose.computeMac` (and so `goose.verifyMac`) runs its body under `burn.run` (4 KiB, per frame; the MAC key through the HMAC pads / GCM key schedule); new `stackprobe2_test.zig` on `testkit.stackprobe`. No signature change.

- **2026-10-08** — **BREAKING + FIX (secrets on the dead stack, HIGH):** the ECDSA P-256 sealer/signer
  moved off `std.crypto.sign.ecdsa.EcdsaP256Sha256` onto `p256.EcdsaP256Sha256` (burned wrapper). Measured
  BEFORE with the new `src/stackprobe_test.zig` (ReleaseFast, per 5 calls, `goose.build` and
  `acse.signToken` alike): the private key `d` 65 times, the nonce `k` 20, `k⁻¹` 20, `r·d` 10, `e+r·d` 10,
  down to 31 KiB below the call — `k` next to the published signature is the private key. After: 0 residues
  in both calls (negative control 0, positive control found). API: `Sealer.ecdsa_p256_sha256.key_pair` and
  `Signer.ecdsa_p256_sha256.key_pair` are now `*const EcdsaP256.KeyPair` (was the pair by value, copied through
  `build` → `buildWithTagBuf` → `seal` and `signToken`'s by-value `Signer`); the pair must outlive the call.
  `KeyPair` is p256's type (same fields as std's); build it with `generateDeterministicInto` /
  `fromSecretKeyInto`. The `rsa_pss_sha256` key is still carried by value (rsa's concern, unchanged).

- **2026-10-08** — **NO CONSUMER-VISIBLE CHANGE:** the ACSE and GOOSE RSA-PSS signers pass the key to
  `rsa.signPss` by pointer, and the test key fixtures build through rsa's out-param constructors
  (rsa 2026-10-08).
- **2026-09-13** — **BREAKING:** A1 finding N3. `replay.GooseIdentity` gains the required
  `time_allowed_to_live_ms`, and `GooseGuard` now rejects a frame arriving later than the
  previous accepted frame's `timeAllowedtoLive` (`reject_idle_gap`) — the heartbeat path had no
  time bound under default options (`max_idle_ns = 0`), and 500 of 500 day-old captured
  heartbeats were accepted. New `GooseOptions.enforce_time_allowed_to_live` (default `true`) and
  `tal_slack_ms` (default 0), mirroring `iec61850.subscriber`'s TAL rule; `max_idle_ns` stays as
  an extra cap.

- **2026-09-13** — A1 finding N1 (cross-module, fixed in `iec61850` in the same commit). The
  sibling's GOOSE decoder silently accepted a frame this module secured and dropped the
  extension. New `src/iec61850_seam_test.zig` runs `iec61850.goose.Frame.decode`/
  `decodeSecured`/`Pdu.decode` on a frame built by `goose.build` (`iec61850` added as a
  test-only dependency). README states the receive-side order.

- **2026-09-10** — A1 fix campaign, audit findings N2/N4/N5/N6/N7/N8/N9/N10/N11 (0 consumers in the repo, `DECISIONS.md` P1/P4).
  - **N2 (HIGH): BEHAVIOURAL, not breaking.** `SessionDescription`'s four most consequential booleans (`secure_renegotiation`, `mutual_authentication`, `chain_validated`, `revocation_checked`) no longer default to `true` — they are now required fields. A minimal construction used to silently claim all four; now the compiler requires an explicit answer, every time.
  - **N4 (MEDIUM):** `GooseIdentity` gains `clock_failure`/`clock_not_synchronized` (default `false`, matching pre-existing behavior) and `GooseOptions` gains `require_synchronised` (default `false`), symmetric to `SvOptions.require_synchronised`. Off by default: **NO CONSUMER-VISIBLE CHANGE** unless a caller opts in.
  - **N5 (MEDIUM):** `README.md`'s `iec61850` wiring example named nonexistent functions (`encodePdu`/`decodePdu`; the real names are `Pdu.encode`/`Pdu.decode`) and passed a `UtcTime` struct where `GooseIdentity.t_ns` wants nanoseconds, with no converter shown. Corrected, with the actual seconds+24-bit-fraction arithmetic inline. Doc-only.
  - **N6 (MEDIUM):** `acse.passwordMatches`'s own comparison is correct (a full 32-byte `std.crypto.timing_safe.eql`), but the suite could not distinguish it from a comparison narrowed to fewer bytes — mutation `a[0] == b[0]` survived 120/120 by luck (the fixed test passwords' digests differ at byte 0 anyway, most of the time). Added a deterministic test that searches for a genuine digest-byte-0 collision (no entropy, average ~256 SHA-256 calls) and asserts it is still rejected. Measured: the new test alone catches the `a[0] == b[0]` mutation (124/125, reverted to 125/125). Only the N=1 rung of the audit's ladder is practical at value-test level for a hash-based comparison (N=2/4/8 would need a preimage search infeasible in a unit test); noted in the audit record.
  - **N7 (MEDIUM): BEHAVIOURAL, not breaking.** `findAuthFields`/`insertAuthFields` now reject `error.TrailingBytes` when the outer `[APPLICATION n]` element's encoded length does not cover the whole input — the second half of ledger F3 (2026-08-06), which only `SignedToken.parse` actually got.
  - **N8 (LOW):** added the missing test for `forbid_ca_certificate`'s `basicConstraints cA` arm (only the `keyUsage keyCertSign` arm had one) — mutation T10 (deleting that arm) now fails the suite. The other three guards named in N8 (G8/A5 canonicity, A4 empty signature) remain untested but are, as the audit itself found, defense-in-depth rather than reachable holes (a shortened inner element breaks the outer MAC/signature first).
  - **N9 (LOW): refuted, already fixed.** The finding describes `fuzzParse` filling 160 random bytes and almost never passing the length gate (~0.23%); commit `7d1fc4d2` (2026-09-06) replaced that with a structured `smith.slice` draw plus a corpus built from the module's own encoders (4 of 7 seeds parse successfully today). The Zig 0.16.0 compiler bug that keeps `--fuzz` from building in Debug is unchanged and is not this module's defect.
  - **N10 (LOW):** `build.zig`'s `iec62351` entry no longer declares `.libs = &.{"net"}` — the module has no I/O of its own (`rg 'std\.Io|posix|Socket'` finds none).
  - **N11 (LOW): BEHAVIOURAL, not breaking.** `goose.parse` now rejects `error.UnknownEtherType` when the leading two octets are neither `ether_type_goose` (0x88b8) nor `ether_type_sv` (0x88ba) — previously read and returned unchecked, so a caller who stripped the wrong link-layer offset (14 vs 18 octets, the classic 802.1Q-tag mistake) got a `Frame` built from the wrong start point with no signal anything was wrong.
  - N1 (HIGH) and N3 (HIGH) are left open — both are explicitly "rozhodnutí uživatele" in the audit's own words: N1 needs a cross-module decision in `iec61850` (out of this module's and this campaign slot's scope), N3 needs a deployment-specific default numeric value the audit itself declined to pick.

  `scripts/modtest iec62351`: 126/126 (Debug, ReleaseSafe, ReleaseFast), up from 120/120 baseline. `zig fmt --check` clean on all four edited `.zig` files plus `build.zig`.

- **2026-09-09** — Docs: `SPEC.md`'s pointer to the goosestalker attribution was `../NOTICE`,
  which from the module directory resolves to `modules/NOTICE` — a path that has never existed.
  It means this module's own `NOTICE`. Found by the new link-resolution check in
  `zig build check-catalog`, not by the audit pass that fixed the `src/` links.


- **2026-08-18** — Portability fix (`check-portable`): `ber.writeHeader`'s multi-byte
  length branch shifted its `usize` `content_len` by a hardcoded `shift: u6`, which
  fails to compile on a 32-bit target where `Log2Int(usize)` is `u5`. Retyped `shift`
  as `std.math.Log2Int(usize)` — `content_len` is a genuine buffer-sized `usize`, so the
  shift-amount type should be derived from the target rather than hardcoded. Compile-
  only, identical semantics (shift amounts here are `8 * (n-1-i)` with `n <=
  @sizeOf(usize) + 1`, comfortably inside `u5`); no behavioural test added. Verified:
  `zig build portable-iec62351` and `zig build test-iec62351 --summary all` (120/120)
  both green.
- **2026-08-06** — Security audit: four findings fixed, two documented as accepted (not
  defects) — part of the collection-wide audit.
- **2026-07-23** — New module: IEC 62351 power-systems security — GOOSE/SV
  authentication (62351-6) over caller-supplied PDU bytes, MMS application
  authentication (62351-4), and the TLS profile requirements as a checkable policy.
