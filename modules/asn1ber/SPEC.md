# `asn1ber` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** unsurveyed

**Audit:** review none · mutation none · src ?

**Hardening:** fuzz none · ct n/a — no secret is read: the reader touches identifier and length octets only (see *Constant-time contract*)

**Performance:** n/a — a header decode is a few octets; consumers own their hot paths

**Known defects:** none recorded

**Downstream consumer:** no

## What this module is, and what it is not

The header layer of X.690 (identifier octets §8.1.2, length octets §8.1.3, end-of-contents
§8.1.5) shared by the collection's ASN.1 consumers: keycodec (strict DER key structures),
ldap and snmp (definite-length BER), iec62351 (strict), iec61850 (full BER with high tags
and indefinite lengths), rsa (DER writer). Each consumer keeps its own type helpers
(INTEGER, OID, BOOLEAN …) and its own error set; this module gives them one reader and
one writer whose accept/reject set is a stated policy instead of six hand copies.

Not here: ASN.1 types, schemas or a generic value model (std's
`std.crypto.Certificate.der` and each consumer's helpers do that), CER (X.690 §9), the
constructed form of string types, and `x509`'s `parseElement`, which guards std's own
`der.Element.parse` and therefore must read lengths exactly as std does (see x509's SPEC).

## Wire format / algorithm

- **Identifier** (§8.1.2): class = bits 8-7, constructed = bit 6, number = bits 5-1. A
  number field of 31 (`0x1f`) means the high-tag-number form: base-128 groups, bit 8 set on
  all but the last (§8.1.2.4.2). `.ber` reads it into a `u32`: at most five groups, the
  first group not `0x80` (§8.1.2.4.2 c), the result at least 31 (a smaller number has a
  one-octet form). `.der` and `.ber_definite` refuse it (`HighTagNumber`).
- **Length** (§8.1.3): below `0x80` the short form; `0x80` the indefinite form (`.ber`
  only, and only on a constructed element, §8.1.3.2 a); `0x81`-`0xfe` a long form with
  that many big-endian octets, at most `Rules.max_length_octets` (≤ `@sizeOf(usize)`, so
  the value never overflows); `0xff` is reserved (§8.1.3.5 c) and falls under the same
  bound. `.der` additionally refuses a long form for a value below `0x80` and a leading
  zero octet (§10.1).
- **Element**: a definite length must fit in what follows the header (`Overrun`). An
  indefinite length is resolved by reading nested elements until the two `0x00` octets
  of the end-of-contents marker (§8.1.5); `content` excludes them, `raw` includes them.
- **Error order** is wire order: identifier present, identifier form, length octet
  present, indefinite, length width, length octets present, minimality, content. A
  consumer that maps errors onto its own set keeps its old verdict for every input.
- **Writer**: always the minimal form (§10.1) — short form below 128, else
  `0x80 | k` and k big-endian octets with no leading zero; high tag numbers in minimal
  groups (`Tag.encode`).

## Constant-time contract

There is no secret here, but consumers parse key material through it (keycodec's DER
private keys, measured by ctgrind). That is sound because **the reader touches only
identifier and length octets, never a content octet** (under `.der` and `.ber_definite`
always; under `.ber` the end-of-contents scan reads the nested *headers* of an indefinite
element, which no secret-bearing consumer uses). Each branch is on public structure.
The writer reads no input bytes at all.

## Limits and refusals

- Long-form length: `Rules.max_length_octets` octets (default `@sizeOf(usize)`; keycodec 3,
  ldap and snmp 4). Pinned by the test "length field width".
- High tag numbers: `u32`, five groups (`.ber`). Pinned by "X.690 §8.1.2.4".
- Indefinite nesting: `Rules.max_depth` levels (default 24, `.ber`), `TooDeep` past it;
  `readTlvBudget` takes the budget at run time. Pinned by "the depth budget".

## Anchoring

**Anchor grade:** class B · oracle SELF

The expected values are hand-written from X.690 (clauses cited in each test name); the
fuzz driver compares the definite policies against an independent model decoder in
`src/fuzz_test.zig` (re-derived, not external). The consumers' own suites — keycodec's
OpenSSL keys, snmp's net-snmp captures, ldap's slapd replay, iec61850's captures — run
through this reader and are the external evidence until this module has its own.

## Verification

`scripts/modtest asn1ber`. Tests in `src/root.zig`: each policy's accept and reject set
by X.690 clause, the error order, the depth budget, the writer's minimal forms read back
under `.der`. Fuzz driver `ASN1BER_FUZZ=<runs>[,<seed>]` (`src/fuzz_test.zig`):
`asn1ber-generated` (an element from drawn parts; the verdict of every policy follows
from the parts, an accepted element is the generated one) and `asn1ber-damaged` (damaged
or random input; elements lie inside the input, the policies nest, `.der` headers
re-encode byte-exactly, the definite policies agree with the model decoder); a reach
test over 2000 seeds runs in every test run. The card's `**Audit:**` line is the current
review/mutation score.

## What is deliberately not done

- **A value model or type codecs** — never here: each consumer's types differ (SNMP's
  application types, LDAP's ENUMERATED, MMS data) and std has a DER element parser for
  certificates.
- **Accepting indefinite lengths outside `.ber`** — never: they need a content scan, which
  a consumer reading key material or untrusted network PDUs must opt into.

## Backlog / deferred

- A survey (Scope), an independent review and a mutation run.
- `meta.targets` beyond `.linux64` once `zig build portable-asn1ber-<target>` is run
  (the code is std-only and has no target-specific part).
