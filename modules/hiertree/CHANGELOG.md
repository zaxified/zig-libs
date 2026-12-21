# `hiertree` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-21** — Review: `build` refuses a link to a place that is not among the rows (`error.BadLink`) and more
  than `max_rows` rows (`error.TooManyRows`) instead of asserting; `link` refuses slices of different lengths.
- **2026-12-20** — New module: a forest made of rows that name their parents: depth-first order with every branch as one range,
  depths, rows without their parent, loops cut open, what may move where.
