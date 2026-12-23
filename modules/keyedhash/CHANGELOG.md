# keyedhash — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — New module: SipHash-1-3 contexts for `HashMap` and `ArrayHashMap` whose keys an outside party chooses, with a 16-octet key from `std.Io` or from addresses. Verified against CPython's SipHash-1-3.
