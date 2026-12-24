# keyedhash — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `Key.hash` computes SipHash-1-3 in one pass instead of through `std`'s streaming state; the same value, about a third cheaper on short keys.
- **2026-12-23** — **ADDITIVE:** `AutoMap(K, V)`, `StringMap` for integers and padding-free arrays and structs, with the method names of `std.AutoHashMapUnmanaged`.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the string parameters of `StringMap` and `StringArrayMap` are named `text`, not `k`.
- **2026-12-23** — **ADDITIVE:** `StringArrayMap(V)`, the same for `std.StringArrayHashMapUnmanaged` (insertion order kept).
- **2026-12-23** — **ADDITIVE:** `StringMap(V)`, a string map that carries its own key and has the method names of `std.StringHashMapUnmanaged`.
- **2026-12-23** — New module: SipHash-1-3 contexts for `HashMap` and `ArrayHashMap` whose keys an outside party chooses, with a 16-octet key from `std.Io` (`Key.random`) or, without one, from `Key.local`. Verified against CPython's SipHash-1-3.
