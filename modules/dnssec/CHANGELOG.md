# dnssec — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **BEHAVIOURAL (no-panic sweep):** (1) `canonical.buildSignedData` (and so `sign.signRrset`) returns `error.NameTooLong` for an owner name longer than 253 characters before it counts the labels; before, a text of 256 or more labels overflowed the `u8` label count (a panic in Debug / ReleaseSafe, a wrapped count in ReleaseFast). (2) `rdata.TypeBitMap.Iterator.next` ends the iteration on a window that declares more octets than the map holds, or more than 32, instead of slicing out of bounds; a map from `parseTypeBitMap` is unaffected. Tests: `audit_test.test.sweep: ...` (two). Delta mutation: see SPEC.
- **2026-12-13** — **SECURITY (timing): `sign.signRrset` signs ECDSA P-256 / P-384 through the `p256` / `p384` modules, not std.** In a program whose only point multiplications are base-point ones, LLVM compiles std's (Zig 0.17.1) field addition to a branch on one borrow bit, in every addition of the still unblinded intermediate point; seen in ReleaseFast and ReleaseSafe, on skylake and baseline x86_64, 18 to 20 such jumps per module and curve. It matters to whoever lets an attacker time many signatures of an online signer closely (the same host, or a shared CPU). Affected: the tag 2026-12-11 and earlier. No key recovery was attempted. P-256 signatures are byte-identical to before; **P-384 signatures are valid but their bytes change** (RFC 6979's nonce; std's was a variant). **Added:** `sign.ecdsaPairFromScalar(E, &pair, &scalar)` builds the std key pair `SigningKey` takes; a caller that uses std's `KeyPair.fromSecretKey` / `generate` keeps the branch in its own program (README § Signing keys). New dependencies `p256`, `p384`.
- **2026-12-12** — Tests only: delta mutation over the day's changes to `nsec.proveDenial`, `nsec3.proveDenial`, `walk.validateRrset` and `walk.climb` (57/62 killed, 5 equivalent, 0 open); new assertions for the root name against the empty-non-terminal step and for the walk's unsigned and foreign-signer paths (SPEC § Verification).
- **2026-12-12** — **Behaviour change, `walk.validateRrset` (no API change), aligned with libunbound:** a signed RRset names its zone in the RRSIG's signer, and the walk now climbs to exactly that signer (every cut on the way still proved) instead of asking for the DS of every label down to the query name. A positive answer in a signed zone whose NSEC3 iteration count is over the limit is therefore secure (was insecure: the NSEC3 of a non-cut name was read), and the fetch count of a signed answer drops by one DS query per label below the signer. An unsigned answer, or one whose RRSIGs name no signer that is the query name or an ancestor of it at or below the anchor zone, still climbs label by label (a stripped signature stays bogus, insecurity is proved at a cut). At most eight distinct signers are tried; secure if one climb is, insecure if all are. An answer signed by an ancestor zone above a real cut is accepted, as libunbound does.
- **2026-12-12** — **Behaviour change (small), two denial proofs, found by two new foreign checks (`tools/nsec_denial.zig`, `tools/unbound.zig`; libunbound is the reference):** (1) `nsec.proveDenial`: a name that is an empty non-terminal (the covering NSEC's Next Domain Name lies below it) is now NODATA (`.no_data`) for every type; before, the covering NSEC read as NXDOMAIN, or, when the empty non-terminal had a wildcard child, as a wildcard answer (RFC 4035 §3.1.3.2, RFC 7129 §5.5). (2) `nsec3.proveDenial`: a wildcard answer or wildcard NODATA whose next-closer name is covered by an Opt-Out NSEC3 is now `.insecure`, as the NXDOMAIN case already was (RFC 5155 §9.2: no AD on a closest encloser proof under an Opt-Out cover). Tests: RFC 6605 §6 P-256 / P-384 known answers (`rfc6605_test.zig`), the replay of 21 libunbound-validated NSEC answers (`nsec_oracle_test.zig`, `testdata/nsec_ldns.txt`), the Opt-Out wildcard case in `oracle_test.zig`.
- **2026-12-11** — **Behaviour change (small), `rollover.Tracker.observe`, aligned with Unbound's autotrust (the reference) by a new live oracle (`tools/rfc5011.zig`, Unbound 1.26.2 in podman):** (1) a hold-down has expired only when strictly more than `Options.add_hold_down` / `remove_hold_down` has elapsed (was: at exactly the hold-down), so a key is promoted or a revoked key dropped one observation later at the boundary; (2) a revoked DNSKEY without the key's own signature (`self_signed = false`) now counts as the key's absence: a `valid` key goes `missing` (still trusted), an `add_pend` key is forgotten (was: ignored, the key kept its state). No API change.
- **2026-11-27** — **NO CONSUMER-VISIBLE CHANGE:** killing tests for `sign.zig`, `rollover.zig` and `walk.zig` from the 2026-11-25 delta mutation run.
- **2026-11-27** — **SECURITY FIX (dead stack, no API change):** `sign.signRrset` left the zone signing key's secret scalar on the dead stack on its ECDSA P-256/P-384 and Ed25519 paths, which sign through `std.crypto` (P-256: 12 needle hits 1.5..3 KiB deep, no burn; the RSA and Ed448 paths burn inside their own modules). The body runs one frame down and 32 KiB are burned after it (`src/burn.zig`). New probe `src/stackprobe_test.zig` (every algorithm, secret scalar / seed as needles, burn required) red before, green after.
- **2026-11-21** — ADDED `walk.zig` (`dnssec.walk`): `validateRrset` (root-to-leaf delegation chain walk over the caller's `Fetcher`), `Fetcher`, `Rrset`, `Options`, `WalkError`, `FetchError`, and `root_anchors` (the IANA root KSK-2017 / KSK-2024 DS records).
- **2026-11-21** — **Source-breaking (new, unreleased `sign.zig`):** `sign.SigningKey` gains `.ed448` (Ed448, algorithm 16, pure with the empty context) via the `ed448` module; an exhaustive `switch` over `SigningKey` needs the new arm.
- **2026-11-21** — ADDED `rollover.zig` (`dnssec.rollover`): `Tracker`, `Observed`, `TrackedKey`, `State`, `Options`, the RFC 5011 trust-anchor rollover state machine (`observe`, `isTrusted`, `restore`).
- **2026-11-21** — ADDED `sign.zig` (`dnssec.sign`): `SigningKey` (RSASHA256, RSASHA512, ECDSAP256SHA256, ECDSAP384SHA384, ED25519), `SignParams`, `signRrset` (RRSIG RDATA over the same canonical signed data `validate` checks), `encodeDnskey`, `encodeRsaPublicKey`, `encodeDs`.
- **2026-11-19** — **Behaviour change (via `rsa`):** an RSA DNSKEY with a modulus under 1024 bits is refused (`InvalidKeyEncoding`), as `rsa.PublicKey.fromBytes` now enforces Go 1.24's floor (was 512). Tests use 1024-bit moduli.
- **2026-11-17** — **Additive + behaviour change:** Ed448 (algorithm 16, RFC 8080): `rdata.algorithm.ed448`, `keys.DecodedKey.ed448` (57-octet key, point-checked at decode), `keys.verifySignature` verifies pure Ed448 with the empty context via the `ed448` module (new dependency). Behaviour change: `policy.algorithmImplemented(16)` is now true, so a DS/RRSIG of algorithm 16 is validated instead of treated as unsupported/insecure. Tests: RFC 8080 §6.2 examples (`rfc8080_test.zig`; their Labels = 3 makes `validate` answer bogus per RFC 4035 §5.3.1), key-decode fuzz corpus gains an Ed448 key.
- **2026-11-16** — **Additive + behaviour change:** RFC 8624 algorithm policy (`policy.zig`: `Policy`, `.rfc8624` default, `.permissive`, `withAlgorithm`/`withDigest`, `algorithmLevel`/`digestLevel`). `ValidateOptions.policy` (default `.rfc8624`) and new `chain.validateDnskeySetPolicy`; `validateDnskeySet` uses the default. A trust anchor (DS or pinned key) whose algorithm is a MUST NOT row (0, 1, 3, 6) or not implemented here, or a DS whose digest type is 0 or not implemented (e.g. GOST 3), now yields `.insecure` (RFC 4035 §5.2) instead of `.bogus`. RFC 5011 stays in the backlog.
- **2026-11-16** — New: `rdata.parseCds`/`Cds` and `rdata.parseCdnskey`/`Cdnskey` (RFC 7344), built on `parseDs`/`parseDnskey`, with `isDeleteSignal()` for the RFC 8078 §4 delete forms (CDS `0 0 0 00`, CDNSKEY `0 3 0 AA==`). Parsing only.
- **2026-11-08** — **NO CONSUMER-VISIBLE CHANGE:** the three private `stripDot` copies (`nsec`, `nsec3`, `canonical`) are one `canonical.stripDot`. (duplicate-code pass)

- **2026-10-18** — Ported to Zig 0.17.0. No source change beyond the mechanical codemod.
- **2026-10-10** — tests: deterministic fuzz driver `DNSSEC_FUZZ` over the existing harnesses (now generic over their choice source; the driver draws a corpus entry with 0-3 octets damaged, maybe truncated) with an in-suite reach test per harness. Harnesses: `wire-decodeUncompressedName`, `keys-decodePublicKey`, `nsec-nsecProveDenial`, `nsec3-proveDenial`, `rdata`, plus a new `oracle-validate` (a real ldns-signed RRset validates Secure; a flipped signature bit and any signature truncation validate Bogus; damaged RRSIG/DNSKEY wire never panics). Verdict: 200,000 runs each, ReleaseSafe, clean; `oracle-validate` at its scale (40,000 runs, RSA/ECDSA verification at ~340/s).
- **2026-10-02** — **BREAKING (no known consumer): the private base32hex is gone;
  owner-hash labels go through the `base32` module (new dependency).** Removed
  `nsec3.encode`, `nsec3.decode`, `nsec3.encodedLen`, `nsec3.decodedLen` and
  `nsec3.Base32HexError` — use `base32.encode`/`decode` with
  `.alphabet = .hex`. ⛔ The old decoder dropped leftover bits, so a
  33-symbol owner label decoded to the same 20 bytes as its first 32 symbols:
  two different owner names, one hash. Labels must now be exactly 32 symbols
  (`base32` refuses 33 as `InvalidLength`). The fuzz corpus pin of folded
  labels that decode went from 10 to 9 for exactly that seed.

- **2026-09-12** — **BEHAVIOURAL, not breaking: F3 closed (round 2, Q6).**
  `nsec.proveDenial` and `nsec3.proveDenial` returned two DIFFERENT verdicts
  for the identical protocol state: an unsigned delegation (NS in the
  bitmap, no SOA, no DS), queried for DS. `nsec.zig` returned `.insecure`
  (its own comment: "the NSEC counterpart of the NSEC3 Opt-Out downgrade");
  `nsec3.zig`'s direct-match branch had no equivalent check and always fell
  through to `.no_data`. Decided by consulting a second implementation as
  `DECISIONS.md` §2 required, unblocked by round-2 Q6 (`unbound-host`
  installed 2026-09-11): a real zone with exactly this bitmap shape at a
  real delegation point (`ldns-keygen`/`ldns-signzone -n`, served over
  loopback via `ldns-testns`, `unbound-host -C` pointed at it with a
  `stub-zone` and a `trust-anchor` matching the generated key — recipe in
  `nsec3.zig`'s new test and module doc comment; not committed, built in
  `.zig-cache/probe/dnssec-f3/`) makes unbound's own validator log
  `NSEC3s for the referral proved no DS.` / `Verified that unsigned
  response is INSECURE` — confirming `nsec.zig`'s `.insecure` is the
  correct verdict and `nsec3.zig`'s `.no_data` was the one to fix.
  `nsec3.proveDenial`'s direct-match branch gained the exact mirror of
  `nsec.zig`'s check (`qtype == ds_type and NS present and SOA absent and
  DS absent -> .insecure`), gated so a NODATA query for any OTHER type at
  the same bitmap still returns the ordinary `.no_data` (positive control
  in the new test). Measured: mutant (`if (false and ...)`) ->
  `expected .insecure, found .no_data`. Restored -> `scripts/modtest
  dnssec`: 98/98 (was 97), Debug and ReleaseFast. 0 consumers in the repo
  (re-verified against `example-apps/` too) — P1 applies, no downstream
  fix needed.

- **2026-09-12** — **BEHAVIOURAL, not breaking: `dns` audit F7 consumer fix
  (round 2, Q7).** `canonical.buildSignedData`'s per-record consistency
  check compared only `Record.name` TEXT against `owner_name`, so three
  wire-different owner names that `dns` decodes to the identical text (a
  label containing a literal `.` collapses with a label boundary) would all
  pass as "this RRset's owner" — the exact collision the sibling audit
  demonstrated. Now also checks the new `dns.Record.labels` (audit F7, the
  wire ground truth) against the text's own dot-count when `.labels` is
  populated (i.e. the record came from `dns.decode`, not a hand-built
  fixture, which defaults it to `&.{}` and is unaffected — including this
  module's own `chain.zig` synthetic DNSKEY records and `root.zig`/
  `oracle_test.zig` test fixtures, none of which set it): a mismatch means
  the text is not a faithful rendering of the wire name, and the function
  now refuses to sign over that ambiguity (`error.InconsistentRrset`) rather
  than treat two differently-structured records as the same owner.
  `signedOwnerName`'s wildcard label-count logic is untouched — it is
  self-correcting once every record that matters has passed this new check,
  because a matching text and a matching label-count together pin the true
  count without touching `lastLabels`/`labelCount`'s own dot-based
  arithmetic. Three new tests in `canonical.zig`: the two ambiguous
  standalone renderings refused, the one true 3-label rendering accepted
  (positive control), the two mixed into one RRset refused, and an
  unpopulated-`labels` record producing byte-identical output to before
  this fix. RED (guard mutated to `if (false and ...)`): 2 pass, 2 fail —
  both "refused" tests instead sign the ambiguous input. GREEN:
  `scripts/modtest dnssec`: 97/97 (was 94), Debug and ReleaseFast.

- **2026-09-10** — **BEHAVIOURAL, not breaking:** `validate` now rejects an
  RRset whose `rrsig.signer_name` is not the owner name's zone or an
  ancestor of it (RFC 4035 §5.3.1, audit A1 F1) and whose `rrsig.labels`
  exceeds the owner's own label count (F6); `chain.validateDnskeySet`
  applies the equivalent type_covered/signer_name/labels guards (F5);
  `nsec3.proveDenial` now refuses a set of more than `max_nsec3_records`
  (1200, new public constant) NSEC3 records instead of scanning it (F2,
  also ~20x faster at the audit's measured shape via a decode-once pass);
  `rdata.TypeBitMap.contains` bounds-checks every window instead of only
  the one being probed (F4). All four narrow what previously validated or
  ran without crashing; no consumer exists yet (0 in-repo, confirmed against
  `example-apps/` too) so nothing downstream to update.
- **2026-09-07** — **All four fuzz harnesses were replaying an EMPTY input, three of
  them also had a dead knob, and two had buffers smaller than this module's own
  vectors.**

  `fuzzDecodePublicKey`, `fuzzProveDenial`, `fuzzRdata` and
  `fuzzDecodeUncompressedName` opened with `smith.bytes(&buf)` followed by
  `smith.valueRangeAtMost(u16, 0, buf.len)`. `bytes` consumes `min(buf.len, in.len)`
  octets and a ranged draw then reads eight *more* as a little-endian u64, returning
  the range minimum when fewer remain — so the drawn length was 0 for every input a
  seed can carry. All four now take their bytes in one `smith.slice(&buf)` draw and
  carry a corpus with a guard test in the ordinary lane.

  ⛔ **`fuzzDecodePublicKey` had never decoded a key.** Its `algorithm` came from
  `smith.value(u8)` *after* the byte draw, so it read an exhausted input and returned
  the weight minimum — 0, which is not an IANA DNSSEC algorithm number. Every
  iteration it ever ran was `decodePublicKey(0, "")`, taking the `else` arm before
  touching a byte: the RSA, ECDSA-P256, ECDSA-P384 and Ed25519 decoders this file
  exists for had never been reached. The algorithm is now the seed's first octet.
  Measured after: 20 seeds, 5 accepted, **all 4 key families** reached.

  ⛔ **`fuzzProveDenial`'s alphabet fold had never run.** `smith.boolWeighted(1, 3)`
  sat after the byte draw and returned false every time — and its own comment says it
  exists "to actually reach `decode`". So a zero-length label went in and the
  base32hex decoder the harness is named after was never entered. Every seed is now
  run both verbatim and folded: 17 seeds, 6 hashes decoded verbatim, **10 folded**.

  ⛔ **`fuzzDecodeUncompressedName`'s `start` was always 0**, while its doc comment
  says the point is "an attacker-influenced starting offset … not necessarily 0". The
  offset is now swept from 0 to `len` inclusive: 15 seeds, 245 decodes, 26 238 text
  octets, and a longest decode of exactly 253 — `max_name_text_len`, the boundary the
  `NameTooLong` check defends.

  ⛔ **Two buffers were smaller than the module's own vectors.** `fuzzRdata` held 256
  octets against a 264-octet DNSKEY RDATA and a 283-octet RRSIG RDATA, and
  `fuzzDecodePublicKey` held 256 against a 260-octet RSA public-key field. A seed over
  the buffer does not arrive truncated — `Smith.slice` falls back to the range minimum
  and it arrives *empty* — so the largest real records this module owns could not have
  passed through their own harnesses even with the length draw fixed. Both are 512 now.

  The RDATA guard counts per parser rather than in total, because `parseTypeBitMap("")`
  succeeds (an empty bit map is a legal empty type set) and would have carried a
  non-zero "accepted" on its own. Measured: 23 seeds; DNSKEY 20, RRSIG 4, DS 20, bit
  map 2, NSEC 1, NSEC3 1, NSEC3PARAM 1. `parseNsec` read **0** until a genuine NSEC
  RDATA was taken from the oracle vectors — no hand-written refusal is a well-formed
  one, and NSEC is also the only record type that drives
  `wire.decodeUncompressedName` from this file.

- **2026-09-03** — Drift re-audit. **The oracle's reproduction recipe is back in
  the repo.** `src/oracle_vectors.zig` — the module's strongest anchor, signed
  with `ldns-signzone` and independently accepted by `ldns-verify-zone` — was
  credited to `scratchpad/dnssec-oracle/`, which SPEC and README both named and
  README called "ephemeral". Accurately: a scratchpad does not survive a
  reboot, so the anchor had no re-takeable recipe at all, which makes it an
  assertion rather than a measurement (same shape as the drift-ranking script
  this campaign had to move out of a session scratchpad).
  `scripts/gen/gen-dnssec-oracle.sh` restores the provenance chain: it builds a
  zone, signs it once per algorithm this module implements a verifier for
  (RSASHA256, ECDSAP256SHA256, Ed25519) plus an NSEC3 pass, and has ldns verify
  each — run and confirmed on this host, not written from memory. ⚠ It does
  NOT reproduce the committed vectors byte for byte (those keys are gone, and
  DNSSEC signatures are not deterministic across fresh keys), and the extractor
  that turned wire rdata into the `Vec` literals was only ever in the
  scratchpad and is not reconstructed. Both limits are stated in the script's
  own header and in SPEC rather than left for the next reader to discover.


- **2026-07-19** — Security audit: fixed a memory-safety finding rated CRIT/HIGH (part of
  the collection-wide audit; the root changelog records no further detail
  than this).
