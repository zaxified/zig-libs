# `plural` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-22** — **Additive:** plural ranges, the form of "1–2 days" from its ends, from CLDR 46 `pluralRanges.xml`: `Rules.selectRange(start, end)`, `Rules.cardinalRange(a, b)`, `selectRange(locale, start, end)`, and `RangeRule`; `other` where CLDR has no pair (ICU's fallback). The generated `cldr_plurals.Row` has a `ranges` field and the file a `range_sets` table (internal; the file is not public API). Checked against `Intl.PluralRules.selectRange` (ICU 75.1).
- **2026-12-21** — **BEHAVIOURAL (small) + DEPENDENCY:** `rules` reads the name through the new `localeid` module with no parents (plurals have none in CLDR), so its answers are those of before except that empty subtags are skipped (`-cs` → `cs`, was null) and an extension (`-u-…`) is cut before the search.
- **2026-12-19** — New module: CLDR 46 plural rules, the cardinal and ordinal category of a number
  in 220 languages, decimals and compact exponents included; checked with CLDR's own samples of
  every rule and against Babel 2.17.
