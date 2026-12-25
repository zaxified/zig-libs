# numparse — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BEHAVIOURAL:** the locale table is CLDR 49 (Babel 2.19.0; was CLDR 46). 81 locales added (ady, ary, ht, isv, kbd, pms, sgs, yue_Hant_MO, en_CZ, en_PL …), none removed, 39 changed. **The Swiss group separator is now `'` (U+0027) instead of `’` (U+2019)** in de_CH, de_LI, en_CH, it_CH and gsw (gsw, gsw_CH, gsw_FR, gsw_LI), and in fr_CH instead of U+202F: `parse` under these locales refuses `1’234.5`, and `format` writes `1'234.5`. To read either spelling set `Options.lenient_apostrophes` (new, off by default, one spelling per number); to write the old character set `group_sep` yourself. Also changed: rm and rm_CH group with U+202F and write a decimal comma (were `’` and `.`), tn groups with `,` (was `’`), ba writes `1 234,5` (was `1,234.5`), fr_RW writes a decimal point (was comma), scn too changes its separators, kok groups the Indian way, hy and hy_AM start grouping at five digits, bn_IN's own numbering system is Latin (was Bengali). The oracle works around a Babel 2.19 defect that drops apostrophe separators. Goldens regenerated (11 238 parse and 11 418 format lines).
- **2026-12-25** — **ADDITIVE:** `Options.lenient_apostrophes` reads `'` and `’` alike when the group separator is one of them.

- **2026-12-21** — **BEHAVIOURAL + DEPENDENCY:** `locale` and `localeNative` read the name through the new `localeid` module (as `collate` and `datefmt` do): a POSIX name (`cs_CZ.UTF-8@euro`) and a BCP 47 name with a variant or extension (`de-AT-1996-u-nu-latn`) now find their locale instead of null, and a name the table lacks falls to its CLDR parent or a shorter name (`en_USS` → `en`). Null stays for an unknown language. Rows the table has answer as before.
- **2026-12-21** — Review of `calculate`: its rounding of tiny products, the error said first and the signs it takes documented.
- **2026-12-20** — **Added:** `calculate(s, opts)`, the value of a calculation typed in a number field (`12*3,5`, `(1 200 + 300) / 4`): `+ - * /`,
  parentheses, one sign per operand, the locale's numbers through `parsePrefix`, every step in `Decimal`; `CalculateError` says syntax, division by zero
  or overflow. No names, functions, percent or exponents.
- **2026-12-18** — **BEHAVIOURAL + ADDITIVE:** `format` follows the locale's CLDR `minimumGroupingDigits`: in 50 locales (pl, es, it, hu, bg, sl, lv, et, pt_PT …) a four-digit number is written without a separator (`1234`, `12 345`), as ICU does. New field `Options.min_grouping` (set by `locale` and `localeNative`, 1 by default); `FormatOptions.min_grouping` is now `?u8`, null = the locale's, and `1` gives the old output. `parse` is unchanged and reads both spellings.
- **2026-12-17** — **Added:** `isPartial(s, opts)`, whether typed text can still become a number `parse` accepts (React Aria's `isValidPartialNumber`): decided by `parse` on `s` plus each short completion (with `require_grouping` a first group separator too), so a true always names a number; every prefix of an accepted number is partial. `max_partial` = 512. Requested by a consumer's number field that refuses keystrokes leading nowhere.
- **2026-12-16** — **Added:** `format(w, d, opts, FormatOptions)`, the inverse of `parse`: the locale's separators, grouping (western, Indian, two, none) and digits (`localeNative`), `min_frac`/`max_frac`, `group`, `min_grouping` (CLDR `minimumGroupingDigits`) and `rounding` (half-even default); `RoundingMode` re-exported from `decimal`. Checked against Babel 2.17 `format_decimal` on 11 154 golden lines (`tools/babel-oracle.py --format-golden`), and `parse` reads every result back. Requested by a consumer that grouped by hand.
- **2026-11-07** — **Tests:** delta audit of `parsePrefix`: U+066A after the last native digit, invalid lead bytes after a number, a numbering system whose zero ends in byte 0x80, a zero past U+10FFFF, and a long number with 100-byte group separators; mutation delta run, 26 schemata mutants, 18 killed and 8 argued equivalent.
- **2026-11-05** — **Tests:** delta audit of `parsePrefix`: native digit runs are never cut (first and last digit of the system), truncated multi-byte tails, a model check over hostile bytes with native digits, and the longest accepted fraction (122 bytes) is found whole.
- **2026-11-05** — **Added:** `parsePrefix(s, opts)` returns the number at the front of `s` and the bytes it took (`PrefixMatch`), ICU's `parse` with a `ParsePosition`: the longest prefix `parse` accepts that does not end before a digit, so a digit run is never cut. Bounded to the first few hundred bytes. Grade probe core gap.
- **2026-10-24** — **NO CONSUMER-VISIBLE CHANGE:** the all-module `strRepeat` rewrite (`571bf09e`) is reverted here: this module's calls are small (seconds of Sema at most), and the change would have made its fresh audit's `src` hash stale for nothing.

- **2026-10-23** — **Card: grade 1** (S1 E1 A1 P1). Speed: 0.11× ICU4C's `DecimalFormat::parse`
  (`bench-numparse` now also times the system ICU, `tools/icu_bench`; ICU and Babel agree with us on
  every line), a Babel defect (strict refuses correctly grouped native digits), accounting negatives
  and percent. Audit: independent review (no defect) + 33 mutants (30 killed, 3 equivalent).
  **Docs/tests only:** `percent` is ASCII `%` and comes off before a trailing minus (`5-%` is
  -0.05), tests for empty bodies and malformed UTF-8, the table generator asserts what `parse`
  assumes of every row. No behaviour change.
- **2026-10-20** — `zig build bench-numparse` (`tools/bench.zig` + `tools/bench_ref.py`, Babel 2.17 under python 3.14): 0.007–0.04× the reference. Card: grade 3 → 2 (scope parity, P2).
- **2026-10-20** — Every CLDR locale and native digits (S2). `locale(name)` reads a generated table of
  Babel 2.17's 1066 locales (`src/cldr_locales.zig`, `tools/babel-oracle.py --gen-table`; ASCII
  case-insensitive, `-` = `_`); `Grouping` gains `.two` (tok) and `.none` (en_US_POSIX);
  `localeNative(name)` gives the locale's own numbering system's symbols and digits, and `Options.zero`
  makes the scanner read the ten digits from that code point (ASCII unchanged by default). Goldens
  5 452 → 11 092 Babel cases over 171 locale tags. NOTICE: CLDR data (Unicode License V3). The 25 old
  rows answer as before. **Source-breaking** only for an exhaustive `switch` over `Grouping`.
- **2026-10-18** — Ported to Zig 0.17.0. comptime `strRepeat` helper: larger `@setEvalBranchQuota` (0.17 counts more branches per iteration).
- **2026-10-04** — **mvp → core.** New `parse(s, Options) ?Decimal` with `Options`, `Grouping` and
  `locale(name)` (CLDR group/decimal/grouping for 25 locales): UTF-8 separators (U+00A0, U+202F,
  `’`), Indian lakh/crore grouping, `+` and U+2212, parenthesised and trailing-minus negatives,
  exponent on ungrouped numbers, percent, `lenient_spaces`, optional `require_grouping`. Checked
  against Babel's strict `parse_decimal` on 5 452 cases (`tools/babel-oracle.py`, golden kept);
  mutation 19 mutants, 0 surviving (1 equivalent, 1 redundant check removed). The table check
  caught a wrong `de_AT` row (CLDR groups with `.`). `parseGroupedNumber` is unchanged.

- **2026-07-18** — Security audit: one finding fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on ICU `NumberFormat` parse
  (design reference, not a test anchor).
- **2026-07-09** — New module: Locale-aware grouped-number parsing (thousands/decimal
  separators) into an exact `decimal.Decimal`.
