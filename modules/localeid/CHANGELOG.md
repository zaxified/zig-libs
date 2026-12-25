# `localeid` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — BEHAVIOURAL: the parent lists are CLDR 49's (were CLDR 46's). `parents.main` has 198 entries:
  `en_CZ`, `EE`, `ES`, `FR`, `GE`, `HU`, `IT`, `LT`, `LV`, `NO`, `PL`, `PT`, `RO`, `SK`, `UA` go to `en_150`,
  `en_GS` to `en_001`, `suz_Sunu` to `root`, and `ht` no longer to `fr_HT`. `parents.collations` has 5: `sr_Cyrl_ME`
  no longer goes to `sr_ME`.
- **2026-12-21** — New module: locale names. `canonical` (BCP 47 and POSIX `cs_CZ.UTF-8@euro` to one
  tag, CLDR's case), `Fallback` (the names to try: the tag, then CLDR 46 parentLocales or the
  shorter name, a parent `root` ends), `parents.main` (182) and `parents.collations` (6) generated
  from CLDR's `supplementalData.xml`, `eql`, `parentOf`. Why: `collate`, `datefmt` and `numparse`
  each read locale names their own way, so `cs_CZ.UTF-8` meant three things.
