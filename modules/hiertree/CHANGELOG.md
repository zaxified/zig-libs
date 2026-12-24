# `hiertree` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **SECURITY, fix:** `link`'s key map was hashed with seeded Wyhash, which does not protect: some keys collide under every seed and made `link` cost the square of their number. It is keyed SipHash now (`keyedhash`, new dependency). No API change.
- **2026-12-23** — BEHAVIOURAL: `max_rows` is 2^30 (was `maxInt(u32) - 2`); above about 1.7e9 rows the old limit overflowed. Fix: `link`'s key map is seeded, so chosen keys cannot make it quadratic.
- **2026-12-22** — **Fix:** `Forest.ancestor` with a depth greater than the row's gives the row; it was an `assert`, undefined
  behaviour in `ReleaseFast`.
- **2026-12-22** — **Additive:** `Forest.commonAncestor(a, b)`, `Forest.path(out, a, b)` and `Forest.distance(a, b)`: the common ancestor of two rows, the rows on the way between them, and its length; null for rows in different trees (a root, an orphan and a loop's cut row each begin one). Model-fuzz extended with a naive common ancestor and path.
- **2026-12-21** — Review: `build` refuses a link to a place that is not among the rows (`error.BadLink`) and more
  than `max_rows` rows (`error.TooManyRows`) instead of asserting; `link` refuses slices of different lengths.
- **2026-12-20** — New module: a forest made of rows that name their parents: depth-first order with every branch as one range,
  depths, rows without their parent, loops cut open, what may move where.
