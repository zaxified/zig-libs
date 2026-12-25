# `plural` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — **BEHAVIOURAL:** the rules and ranges are those of CLDR 49 (were 46). Cardinal: `gl` gains `many`
  (a whole million, compact forms included, as `es`); `vi` gains `one` (0 to below 1, and 1), with ranges
  `one`–`other` and `other`–`one` = `other`. Ordinal: `af` gains `few` (`n % 100` 2 to 19); `bg` gains `one`, `two`,
  `few`; `es` gains `one` (ends in 1 or 3, not in 11); `scn` `many` now covers 80 to 89 and 800 to 899. New languages
  `cv ie kok sgs tg` (and `kok_Latn`), with cardinals, ordinals except `sgs`, and ranges for `tg`: `rules` answers
  for them where it gave null. `fr` is only spelled differently. `Rules.cardinalCategories` follows, so a
  translation into `gl`, `vi`, `af`, `bg` or `es` needs the new forms.
- **2026-12-22** — **Additive:** plural ranges, the form of "1–2 days" from its ends, from CLDR 46 `pluralRanges.xml`: `Rules.selectRange(start, end)`, `Rules.cardinalRange(a, b)`, `selectRange(locale, start, end)`, and `RangeRule`; `other` where CLDR has no pair (ICU's fallback). The generated `cldr_plurals.Row` has a `ranges` field and the file a `range_sets` table (internal; the file is not public API). Checked against `Intl.PluralRules.selectRange` (ICU 75.1).
- **2026-12-21** — **BEHAVIOURAL (small) + DEPENDENCY:** `rules` reads the name through the new `localeid` module with no parents (plurals have none in CLDR), so its answers are those of before except that empty subtags are skipped (`-cs` → `cs`, was null) and an extension (`-u-…`) is cut before the search.
- **2026-12-19** — New module: CLDR 46 plural rules, the cardinal and ordinal category of a number
  in 220 languages, decimals and compact exponents included; checked with CLDR's own samples of
  every rule and against Babel 2.17.
