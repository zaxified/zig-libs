# isis — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **Fix:** `checksum.compute` no longer overflows on a buffer longer than about 8 MB. Same answers.

- **2026-12-11** — **NO CONSUMER-VISIBLE CHANGE:** tests only: `SpbMetric` decode/find/encode pinned from the delta mutation (5-octet value, first sub-TLV 29 wins, a short first one is not skipped, 2^24-1 and the type code 29 as constants, a too-small buffer).

- **2026-12-11** — **ADDITIVE:** SPB Link Metric sub-TLV 29 (RFC 6329 §15.1) of an Extended IS Reachability entry: `spb.SpbMetric` (`decode`, `find` over an entry's `sub_tlvs`, `max_metric` = 2^24-1), `spb.encodeSpbMetric`, `spb.ext_is_sub.spb_metric`. Golden 10 (LSP with a #22 entry carrying SPB-Metric) pinned against Wireshark 4.6 via `scripts/gen/dissect.py`.

- **2026-12-04** — **NO CONSUMER-VISIBLE CHANGE (constant-time):** the private byte-slice comparison (an xor loop through a volatile pointer) is replaced by a length check and `std.crypto.timing_safe.compare(u8, a, b, .big) == .eq` (duplicate-code pass); same verdicts.
- **2026-11-23** — **Fix (dead stack), NO API CHANGE:** `auth.sign`, `auth.verify` and `auth.addPlaceholder` ran with no stack burn: std's HMAC frames kept the key XOR ipad/opad below `sign`/`verify` (new probe `src/stackprobe_test.zig`: 18 needles, 751..1247 B deep, with the burn disabled), and `addPlaceholder` copied a cleartext password into an unwiped 255-byte buffer. All three now run one frame down under `auth_burn` (4 KiB, new `src/burn.zig`); the probe is clean.
- **2026-11-21** — **ADDITIVE:** typed legacy IP reachability `tlvs.IpReachIterator`/`addIpReach`/`IpReachEntry` (#128/#130, RFC 1195 narrow metrics, I/E and Up/Down bits, `prefixLen()` of a contiguous mask), IP / IPv6 Interface Address iterators and builders (#132/#232), `tlvs.PurgeOriginator` (#13, RFC 6232), `tlvs.ExtSeqNum` (#11, RFC 7602), Multi-Topology `MtComponentIterator`/`addMultiTopology` (#229) and the MT reachability TLVs #222/#235/#237 (`tlvs.MtValue.split`, `addMtIsReach`/`addMtIpReach`/`addMtIpv6Reach`; MT ID 0 reported as `MtIdZero`, refused by the builders). Existing entry encoders are shared with the new builders; their output is unchanged. A non-6 ID length stays unsupported (neither reference has it).
- **2026-11-21** — **ADDITIVE:** typed IP reachability, `tlvs.ExtIpReachIterator`/`addExtIpReach` (#135, RFC 5305 §4: metric, Up/Down, prefix length 0..32, prefix, sub-TLVs) and `tlvs.Ipv6ReachIterator`/`addIpv6Reach` (#236, RFC 5308 §2: Up/Down, External, prefix length 0..128, sub-TLVs); the prefix host bits past the length are masked on decode and encode; a truncated entry, a prefix length out of range or a lying sub-TLV length is `error.BadTlvLength`. Behaviour change: none. 5 tests.
- **2026-11-18** — **ADDITIVE:** Authentication TLV #10 (`auth`): typed decode of cleartext (type 1), HMAC-MD5 (RFC 5304, type 54) and RFC 5310 generic crypto (type 3, Key ID + HMAC-SHA-1/224/256/384/512); `addPlaceholder`, `sign` (zero/Apad digest, LSP Remaining Lifetime and Checksum hashed as zero, checksum re-stamped) and a constant-time `verify` against a key set. Plain RFC 2104 keying by default like holo, FRR, IOS XR and EOS; `Key.strict_rfc5310` for RFC 5310 §3.3 key preparation. 13 KATs from an independent Python recipe (`tools/auth_kat.py`); the fuzz harness parses every TLV value as #10 and checks sign-then-verify. Delta mutation 68/68. Decoding still verifies nothing; the receive policy lives in `isis-adj`/`isis-lsdb`.
- **2026-10-10** — tests: deterministic fuzz driver `ISIS_FUZZ` over the decode harness (header/TLV/typed views/PDU bodies), now generic over its choice source, with reach labels per PDU kind and an LSP-checksum oracle (a stamped LSP grades good, one flipped bit in the checksummed region does not). No source change.
- **2026-09-14** — **BREAKING (error set, enum) + BEHAVIOURAL:** audit F2/F3, round-2 decision Q5
  (the newer norm wins; ISO/IEC 10589:2002, no switch). Two reserved-field rules the codec had
  backwards against RFC 1142 §9.5-§9.9 (the ISO/IEC 10589:2002 text itself was not checked):
  - **F2, accepts more:** `header.decode` rejected a set reserved PDU-type bit (bits 6-8 of octet
    4) with `error.ReservedBitSet`. They are "transmitted as 0 and ignored on receipt": now masked,
    and `ReservedBitSet` is gone from `header.DecodeError` (no caller named it).
  - **F3, refuses more:** `LanHello.decode`/`P2pHello.decode` accepted Circuit Type 0 as
    `.reserved0`. RFC 1142: "if specified the entire PDU shall be ignored". Now
    `error.ReservedCircuitType`, and `CircuitType` loses `.reserved0`, so a builder cannot emit
    one either. The six high bits of that octet stay ignored.
  Consumers `isis-adj`, `isis-dis`, `isis-flood`, `isis-lsdb`, `isis-sim`, `isis-spf` never named
  either; no source change. Two fuzz seeds added (a reserved PDU-type bit, Circuit Type 0).

- **2026-09-10** — The `lsp_checksum_base` citation of ISO/IEC 10589 §7.3.11
  quoted the opening paragraph and then jumped straight to the closing NOTE,
  silently skipping the middle paragraph — a real normative requirement (an
  "additional precaution against hardware failure": generation should resume
  checksum computation from a persisted, systemID-anchored prefix state
  rather than always starting at zero). Quoted in full now, with a note
  explaining why this codec does not implement it: it is a redundancy check
  against a corrupted in-memory systemID, requires state a pure/stateless
  codec does not hold, and does not change the computed checksum value
  (resuming from a cached prefix that matches the actual prefix bytes is
  arithmetically identical to one continuous pass). Also documented (in its
  own words) in SPEC.md's "Deliberately deferred" section. `grep -rln
  "additional precaution" modules/isis/`: empty before this entry, `pdu.zig`
  after.
- **2026-09-07** — **`fuzzDecode` walked an EMPTY buffer, and the header bias its
  own TEETH test defends had never executed outside `--fuzz`.**

  Two defects, one cause. The harness opened with `smith.bytes(&buf)` followed by
  `smith.valueRangeAtMost(u8, 0, buf.len)`: `bytes` consumes `min(buf.len, in.len)`
  octets and a ranged draw then reads eight *more* as a little-endian u64, returning
  the range minimum when fewer remain — so `len` was 0 for every input a seed can
  carry, and both `walkTlvs` and `decode` were handed an empty slice.

  ⭐ The second is the one the earlier audit could not have seen. `biasToModeledPdu`
  was gated on `smith.value(bool)` **drawn after** that byte draw, and both of the
  bias's own draws came after it too. With the input exhausted every one of them
  returns its range minimum: the gate was `false`, so the bias never ran at all in
  the ordinary lane; and had it run, the shape would always have been
  `modeled_shapes[0]` and the PDU Length always `fixed_len` — an empty TLV region, in
  the harness whose entire purpose is walking the TLV region. The module's own TEETH
  test proves the bias works, and it was right; the harness simply never called it.

  Now: one `smith.slice(&buf)` draw, the buffer raised 128 → 512 (the largest golden
  PDU is 66 octets, so nothing was being silently emptied, but a real LSP is not
  128), the bias driven by a `testkit.fuzz.Cursor` over the seed's own bytes instead
  of by exhausted `Smith` draws, and run as a second arm rather than a coin flip —
  the raw seed exercises the refusals, the stamped copy exercises the bodies. A
  13-entry corpus of the module's own golden capture frames plus the refusals.

  Measured 2026-09-07, before → after: **0 of 13 seeds non-empty → 12 of 13** (the
  empty buffer is a seed on purpose), 0 PDUs decoded → 9, **0 octets of TLV region
  walked → 211**, and **0 bias stamps → 9**. The TLV-region column is the
  discriminating one: `decode` accepts a PDU whose TLV region is empty, so counting
  acceptances would have reported health over a corpus that never entered `walkTlvs`
  on a body.

- **2026-09-03** — Drift re-audit (714 lines since the last one). ⚠ **BREAKING:**
  `checksum.compute` now returns `error{ChecksumFieldOutOfRange}!u16` instead of
  `u16`, and `pdu.DecodeError` gained `ChecksumFieldOutOfRange`. Its only
  precondition guard was a `std.debug.assert`, i.e. nothing in ReleaseFast: the
  `bytes.len - csum_off - 1` below it underflows a `usize` and `accumulate`
  reads off the end. Measured on identical source and input — Debug and
  ReleaseSafe panic, **ReleaseFast SIGSEGVs**; undefined behaviour, so the class
  is "unchecked out-of-range read" rather than either symptom. Not reachable
  from inside the module today, which is not the guarantee an exported function
  makes.
- **2026-09-03** — The `std.testing.fuzz` harness reached a decoded PDU **body**
  exactly never. Its bias set bytes 0/2/5 and left the Length Indicator, ID
  Length, PDU-type octet and the entire PDU-Length field random, so
  `checkCommon` refused every draw: two million coverage-guided runs, zero
  bodies, while `check-fuzz` reported the module covered. Every fixed-offset
  body read, `tlvRegion` and the whole `checksum.zig` surface were unfuzzed. The
  bias now writes a complete modeled header plus a consistent PDU-Length, the
  LSP checksum entry points are driven from the harness, and a non-fuzz test
  asserts the bias reaches a body.
- **2026-09-03** — `example/main.zig`'s untrusted-input demonstration could not
  fail: `_ = decode(x) catch |err| switch (err)` asserted nothing if `decode`
  SUCCEEDED, so `run-example-isis` stayed green with the bounds guard removed.
  Now fail-closed (verified red under that mutation).
- **2026-09-03** — Docs: `LspFields.checksum`'s doc claimed `0` means
  "checksumming not in use"; `ChecksumStatus.not_present` fifty lines below said
  the opposite and cited RFC 3719 §7 correctly. An LSP built from the default and
  closed with `finish()` is one `isis-lsdb` must discard. SPEC.md's Verification
  section still carried the "no live capture was available" sentence that was
  deleted from `goldens.zig` as stale, contradicting the Anchoring section of the
  same file; it also named 2 goldens (there are 9) and never mentioned the
  Wireshark-graded checksum KAT.
- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). ⚠ The trailing
  "Verified: — and re-verified first-hand, not trusted." was a dangling template
  substitution and is removed. This entry also recorded none of the 714 lines that
  followed it: `src/checksum.zig`, `LspBuilder.finishStamped`, the seven
  `pdu.*` LSP-checksum entry points, `buildableTlvRegion`'s 65535 cap, and
  `DecodeError.LengthIndicatorMismatch` — the last of which is a public error-set
  addition AND a tightening that rejects PDUs previously accepted.
- **2026-07-24** — New module: IS-IS (ISO/IEC 10589) PDU codec — common header + TLV
  framework + IIH/LSP PDUs + SPB (802.1aq) TLVs + raw-TLV escape hatch; pure
  bounds-checked encode/decode of untrusted link bytes, the wire.
