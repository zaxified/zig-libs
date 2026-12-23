# cbor — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — Fix: `encodeEc2Key` and `encodeOkpKey` free their entries when an allocation fails; the doc comments of `skipValue` and `decode` state the depth and memory costs.
- **2026-12-22** — **FIX (behaviour change):** `typed.encode` / `typed.toValue` of an enum whose tag type is wider than 64 bits (`enum(u128)`, `enum(i128)`, ...) panicked on a value above `maxInt(u64)` (a safety panic in Debug/ReleaseSafe, undefined behaviour in ReleaseFast: the value went through a 64-bit `@intCast`). It now writes the value as an integer when it fits 64 bits and as a bignum (tag 2/3, preferred serialization) otherwise, as it does for an integer field of that width. `typed.decode` / `fromValue` of such an enum, and of any enum, now also accepts a bignum item (tag 2/3 over a byte string) where it used to answer `error.WrongType`; any other tag is still `WrongType`. No error set changed. Found by the no-panic sweep; the other pub entry points of `root`, `stream`, `typed`, `cose` and `diag` needed no change.
- **2026-11-27** — **FIX (API: error set grows):** `encode`, `Writer.simple` and `Writer.value` wrote a hand-built `.simple` in 20..31 as `f8 14`..`f8 1f`, bytes RFC 8949 §3.3 forbids and this module's own decoder refuses as `Malformed`. They return `error.InvalidSimpleValue` now, in every build mode, writing nothing. `EncodeError` is `Allocator.Error || error{InvalidSimpleValue}`; `Writer.ValueError` is new (`simple`, `value`); `typed.encode`, `cose.encodeSign1`, `encodeSign`, `encodeMac0` and `encodeEncrypt0` return `cbor.EncodeError` (the `*Structure` builders keep `Allocator.Error`: they hold only bytes and text). Found by the 2026-11-27 whole-module mutation run (412/423, 11 eq; 28 new tests in `src/mutation_test.zig`).
- **2026-11-24** — **NO CONSUMER-VISIBLE CHANGE:** the diagnostic notation's text escaper is now `jsontext.writeString` (`ascii_only`, `replace_per_byte`, `escape_del`); output byte-identical to the old copy (differential over 400,000 random and edge strings, run before the copy was deleted). New dependency: `jsontext`.
- **2026-11-21** — New: `PushDecoder(max_depth)` (also `stream.Event`, `stream.Part`), a callback decoder for input that arrives in chunks and never sits in memory whole: allocation-free, strings delivered in parts (text parts end on code point boundaries), the depth cap, UTF-8 check, break placement and chunk typing of `Reader.skipValue`, sequences marked by `item_end`. New in `cose`: `COSE_Sign` (`parseSign`, `parseSignature`, `encodeSign`, `signStructure`, `Sign`, `Signature`, `SignParts`), `COSE_Mac0` (`parseMac0`, `encodeMac0`, `macStructure`), `COSE_Encrypt0` (`parseEncrypt0`, `encodeEncrypt0`, `encStructure`), their error sets, the `tag_*`, `label_kid`/`label_iv`/`label_partial_iv` and `alg_a*gcm`/`alg_hmac_*`/`alg_chacha20_poly1305` constants. New in `typed`: integers up to 128 bits (a bignum, tag 2/3, beyond 64 bits; leading zero bytes accepted on decode), `Tagged(N, T)` and the `cbor_tag` declaration. ⚠ `typed.Error` grew by `WrongTag`: an exhaustive `switch` over it needs the new arm. Behaviour change: `sigStructure` (and the new structure builders) carry an empty protected header as the zero-length bstr also when the wire has the encoded empty map `a0`, as the `cose-wg/Examples` "Redo protected" vectors have it; a `COSE_Sign1` whose protected header is `a0` now verifies over the structure the signer built.
- **2026-11-20** — Behaviour change: bignum-aware preferred serialization (RFC 8949 §3.4.3). `encode` with `canonical = true` writes a tag-2/3 byte string without leading zero bytes and, when at most 8 bytes remain, as the major type 0/1 integer (`c2 41 05` becomes `05`; `c3 41 00` becomes `20`). `decode` with `deterministic = true` (and `strict_options`) now answers `error.NotDeterministic` for a tag-2/3 bignum that fits 64 bits or has a leading zero byte, so it still accepts exactly the canonical output. Wider bignums are unchanged. Plain `encode` (no `canonical`) keeps the tag as given.



- **2026-10-18** — Ported to Zig 0.17.0. `typed.zig` iterates struct fields through a small `fieldRecs` shim over the 0.17 struct-of-arrays `@typeInfo`; `@Int` replaces `std.meta.Int`; `info.attrs.@"const"`. `cbor_options` is still honoured when `pub` (it is only probed with `@hasDecl`, which is pub-only in 0.17).
- **2026-10-04** — **mvp → core** (reference: libcbor 0.14; feature yardstick fxamacker/cbor 2.9).
  - **Strict decoding:** `DecodeOptions.reject_duplicate_keys` (RFC 8949 §5.6 data-model
    equality: `1` and `1801`, binary16 and binary64 `1.0`, a chunked and a definite string are the
    same key), `reject_indefinite`, `deterministic` (RFC 8949 §4.2.1 — an input passes iff it is the
    canonical encoding of its own value), and `strict_options` (all three). New
    `DecodeError.DuplicateKey` and `DecodeError.NotDeterministic` (⚠ an error set that grew: an
    exhaustive `switch` over `DecodeError` needs the two new arms).
  - **Behaviour change:** `EncodeOptions.canonical = true` now also writes every float in the
    shortest width that keeps its value and every NaN as `f97e00` — full Core Deterministic
    Encoding. Output without floats is unchanged. `shortest_floats` gives the float rule alone.
  - **New:** `Sequence` (RFC 8742 CBOR Sequences); `diag` / `diagnostic` / `writeDiagnostic`
    (RFC 8949 §8 diagnostic notation, Appendix A's layout); `stream.Reader` (zero-allocation token
    reader, incremental at token granularity, `skipValue`/`rawValue` with `decode`'s verdicts) and
    `stream.Writer` (push encoder onto any `std.Io.Writer`); `typed` (comptime struct/enum/union/
    slice/optional mapping with `cbor_options.keys`/`.bytes`, `Parsed(T)`, allocation cap
    `max_alloc_bytes`); `head`, `floatBytes`, `shortestFloat`, `FloatWidth`.
  - **Evidence:** all 81 rows of the RFC 8949 Appendix A table as diagnostic notation
    (`diag_vectors.zig`, from the RFC text by `tools/gen_diag_vectors.py`); Python cbor2 6.1.5 as a
    black-box oracle for float widths, 80 whole trees and 22 duplicate-key/indefinite verdicts
    (`cbor2_vectors.zig`, `tools/gen_cbor2_vectors.py`); a deterministic fuzz driver
    (`fuzz_test.zig`, `CBOR_FUZZ`) — 900 000 runs clean; mutation 51 mutants, 47 killed, 4 argued
    equivalent (SPEC).

- **2026-09-30** — **New `decodePrefix(allocator, bytes, options) !Prefix`**: decode the one item at
  the start of `bytes` and report how many bytes it took (`Prefix{ value, len }`), leaving the rest to
  the caller — for data that puts a CBOR item with no length of its own in front of more data
  (WebAuthn `authenticatorData`) and for reading an RFC 8949 §5.1 sequence item by item. `decode` is
  unchanged (it is `decodePrefix` plus the trailing-bytes check).

- **2026-09-09** — Licensing: added `NOTICE` (kind `third-party attribution`). No code
  changed. `README.md` said the RFCs are public specifications and no NOTICE entry was
  needed — an answer about this module's CODE, applied to vectors it never mentioned.
  `src/kat_vectors.zig` (RFC 8949 Appendix A) and `src/cose_kat_vectors.zig` (RFC 9052
  Appendix C) rest on the IETF Trust's written grant, TLP 5.0 §4.c Revised BSD,
  reproduced in the new file. Also recorded: the community repository `cbor/test-vectors`
  publishes no licence and served only to cross-check the transcription — nothing was
  taken from it.
- **2026-09-07** — Test-only, no production change: both fuzz targets ran one input.
  `kat_test.fuzzDecodeNeverPanics` opened `smith.bytes(&buf)` and then drew its length
  with `smith.valueRangeAtMost(u16, 0, 4096)`; a ranged `Smith` draw reads eight octets as
  a little-endian `u64` and returns the range MINIMUM when fewer than eight remain, and
  `bytes` had already eaten them — so `len` was **0** on every round the ordinary lane ever
  ran, and with no corpus the one input for ever was the zero-length slice. Now one
  `smith.slice(&buf)`, seeded with all 81 RFC 8949 Appendix A vectors (built from
  `kat_vectors.vectors`, the same call the guard uses) plus the twelve malformed frames
  the hostile-input tests name. `root.fuzzDecodeNoLeak` was the other shape: its first
  draw was `valueRangeAtMost(u8, 0, 4)` inside `buildNested`, and its five seeds were
  opaque runs of `u64` words masked `& 0x7F` — any word out of range silently discarded
  the rest of the seed. It now reads its choices from one `smith.slice` through
  `testkit.fuzz.Cursor`, so the byte draw comes first and a seed is a short readable
  script (`[0]` mode, `[1]` depth cap, then either the CBOR itself or a nesting run
  length and its tail). Measured by the two new `corpus:` guards: decode 93 non-empty
  seeds / 81 accepted / **215 tree nodes walked**; generator 7 non-empty / 3 accepted /
  614 octets handed to `decode` / all five modes exercised. ⛔ The node and octet counts
  are pinned rather than `accepted > 0` on purpose — `decode` of the one-octet vector
  `00` succeeds, so an `accepted > 0` guard would read ~100% over a corpus that had
  collapsed onto it.

- **2026-09-02** — `cose.checkLabels` is now `pub`. RFC 9052 §3's label-uniqueness MUST (and the
  `max_map_entries` cap) applied only to the key types `parseKey` handles, so a caller that parses
  a COSE map itself silently lost both: `webauthn`'s RFC 8230 RSA arm returns before `parseKey`
  and was accepting duplicate labels first-wins. No behaviour change here; the rule is now
  reachable by the caller that needs it.


- **2026-09-01** — Security audit (extended scope, `cbor` + the `cose` sub-layer).
  **Remote CPU DoS, fixed:** `cose`'s duplicate-label check compares every pair of entries,
  and its input comes off the wire — `webauthn` hands `parseCredentialKey` the unbounded tail
  of a client-supplied `authData`. Measured in ReleaseFast, one call: 24 KB of input cost
  22 ms, 96 KB cost 370 ms, 768 KB cost **26 seconds** of one core, the cost quadrupling for
  every doubling while `decode` stayed linear. Bounded by `cose.max_map_entries` (256, about
  thirty times any legitimate COSE map) rather than by making the scan asymptotically
  cleverer, which keeps `parseKey`/`parseSign1` allocation-free as documented. After the fix
  the same 768 KB input costs 0 µs.
  **AKP key confusion, fixed:** `parseKey` bound an AKP key's REQUIRED `alg` to nothing. A key
  declaring ML-DSA-87 with ML-DSA-44's 1312 bytes was accepted, and the natural consumer
  expression — the one this module's own KAT writes — is then a 1280-byte out-of-bounds read
  in ReleaseFast, straight into a signature verifier. Not inferring the parameter set from the
  length was correct and deliberate; it is not the same as not checking it, and the sibling
  `jwt`, on the JOSE half of the same RFC 9964, has checked it since it landed. Lengths now
  come from `std.crypto.sign.mldsa`'s own types rather than transcribed literals, and
  `akpPublicKeyLen` is exported so a consumer with an unlisted `alg` can apply the same rule.
  A key may also no longer claim another family's algorithm (`AlgKtyMismatch`), which is the
  rule `jwt` already applies; an `alg` this module does not register still round-trips.
  **Leak, fixed:** `encode` had no `errdefer` on its output buffer, so any failure inside
  `encodeInto` — or in `toOwnedSlice`'s own final resize — abandoned every byte already
  produced (129 allocated, 0 freed, on both the plain and the canonical path). Third instance
  of this class here after `decode`'s partial tree and `encodeMap`'s canonical scratch, and
  the last unguarded entry point.
  **Duplicate labels are now detected for non-integer labels too.** RFC 9052 §3 says *labels*,
  not integer labels: a duplicated `tstr` label, or a duplicated integer above `maxInt(i64)`,
  compared as unequal and reached the caller in `Sign1.unprotected`, where a first-wins
  consumer resolves it.
  **Guards that held nothing, now pinned** — each verified by a red mutation: `peekByte`'s
  bound (relaxing it is a silent one-past-end read in ReleaseFast whose value then steers
  decoding; `readBytes` got this boundary test in 2026-08 and `peekByte` did not),
  `readMap`'s errdefer paths under *allocator* failure rather than wire failure (`readArray`'s
  equivalent was covered, `readMap`'s was not), `14ef4331`'s own canonical-scratch leak fix
  (previously caught only by the example's leak-checking allocator, so a plain
  `zig build test-cbor` showed green), duplicate labels at a distance greater than one, the
  AKP `pub` length and its missing/wrong-typed cases, an over-long `COSE_Sign1` array, `toI64`
  at the signed boundary, `writeHead`'s shortest-form width boundaries, major-7 reserved
  additional-info 28–30, and the nested-indefinite-chunk rejection.
  **Documented:** `max_depth` is a public knob whose recursion is what the cap protects —
  measured, raising it to a "generous" value replaces a typed `DepthLimitExceeded` with a
  SIGSEGV (Debug 8192, ReleaseFast 32768 on an 8 MiB stack). SPEC named EC2/OKP as the only
  modelled key types and named only `-4` as the private label, when AKP's `priv` sits at `-2`
  — the same number that means `x` under a different `kty`. The example claimed to show what
  a COSE consumer does and never touched the COSE layer; it now parses RFC 9052 C.2.1,
  confirms `protected` comes back as the original bytes, and checks `Sig_structure` against
  the bytes `cose-wg/Examples` publishes.
  All four external anchors re-verified against their sources: RFC 9964 Appendix A.2 (12/12
  fields), `cose-wg/Examples` sign-fail-01 and sign-pass-02 (4/4), and `cbor/test-vectors`
  `appendix_a.json` (81/82 — the one omission is `f818`, which this module documents and
  rejects, and RFC 8949 §3.3 and its Appendix A both confirm that is right).

- **2026-08-23** — `encode` with `EncodeOptions.canonical` no longer leaks. The
  canonical path allocates a scratch array of `(encoded key, entry)` pairs to
  sort map entries by encoded-key bytes, plus one buffer per key, and freed
  neither — so every canonical encode of a map leaked, on the first call, for
  any caller not using an arena. Found by running the new
  `example/main.zig` under `DebugAllocator`; the module's own canonical-map
  tests could not see it, because they run on an `ArenaAllocator`, which frees
  everything regardless. Confirmed by mutation: with the fix removed,
  `zig build test-cbor` still passes and `zig build run-example-cbor` reports
  three leaked allocations.

- **2026-08-22** — `cose.parseKey` accepts the AKP key type (RFC 9964 §3,
  `kty` 7), with the ML-DSA algorithm identifiers -48/-49/-50 and a new
  `Key.akp` variant carrying the required `alg` and the raw `pub` bytes.
  `alg` is required rather than optional here because RFC 9964 makes it so:
  an AKP key's bytes are formatted by whatever `alg` says, and the parameter
  set is never inferred from the key length.

  This changed how `parseKey` reads a key, and the reason is worth keeping:
  **COSE parameter labels are scoped to the key type.** Label -1 is `crv` for
  EC2/OKP and `pub` for AKP, so nothing below -1 may be read before `kty` is
  known. `parseKey` used to read `crv` and `x` up front for every key type;
  those reads now live inside their branches. A test pins it by parsing a real
  AKP key whose -1 is a 1312-byte string rather than a curve identifier.

  Anchored on RFC 9964 Appendix A.2: all three published `COSE_Key` examples
  parse, and the `pub` each yields verifies that example's own signature over
  its own `Sig_structure` bytes -- so the parse and the cryptographic use are
  pinned together rather than separately.
- **2026-08-06** — Security audit: five findings fixed (part of the collection-wide
  audit; the root changelog records no further detail than this). Byte-exact against RFC
  8949 Appendix A's published test vectors.
- **2026-07-21** — New module: CBOR (RFC 8949) codec — decode/encode all 8 major types,
  definite + indefinite length, a `canonical` deterministic-encoding option (§4.2.1
  bytewise map-key sort); untrusted-input hardened.
