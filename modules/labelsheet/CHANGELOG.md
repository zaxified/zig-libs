# `labelsheet` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE: US Letter sheets `5160`, `5161`, `5163`, `5164`, `5167` in `sheets`, each with measures
  that two sources give. `sheets` no longer holds A4 paper only.
- **2026-12-25** — ADDITIVE: `Options.used` (any positions of the first sheet already used) and `Sheet.pagesFor`.
- **2026-12-25** — BREAKING (module not yet released): `pages`, `place` have the error `BadUsed` in their sets.
- **2026-12-23** — BEHAVIOURAL: `valid` refuses a pitch of zero or less between neighbours (`error.Overlap`); a label
  narrower than the 0.001 mm slack let a negative pitch through, with labels off the left or top edge.
- **2026-12-23** — BEHAVIOURAL, from the review before the first release: `L7165` has the measures of its published
  template (at most 0.04 mm from before); `70x37`, `L7160` and `L7163` say `computed`, their values unchanged. Every
  published sheet is tested against the template it was taken from.
- **2026-12-23** — New module: the measures of a label sheet and their check, the page and position of the n-th label,
  and a list of common A4 sheets.
