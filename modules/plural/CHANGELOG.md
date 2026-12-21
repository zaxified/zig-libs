# `plural` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-21** — **BEHAVIOURAL (small) + DEPENDENCY:** `rules` reads the name through the new `localeid` module with no parents (plurals have none in CLDR), so its answers are those of before except that empty subtags are skipped (`-cs` → `cs`, was null) and an extension (`-u-…`) is cut before the search.
- **2026-12-19** — New module: CLDR 46 plural rules, the cardinal and ordinal category of a number
  in 220 languages, decimals and compact exponents included; checked with CLDR's own samples of
  every rule and against Babel 2.17.
