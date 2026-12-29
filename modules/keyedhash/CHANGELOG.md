# keyedhash — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-29** — **ADDITIVE:** `Key.aes()`, the key for a table on a hot path: on a processor with AES instructions (`has_aes`) it hashes with the AES hash of the Rust crate `ahash` 0.8.12, checked against the crate, and a lookup of a short key then costs what it does under Wyhash, about half of SipHash's; elsewhere it returns the key and the table stays on SipHash. `Key` gains the fields `more` and `kind` (defaults keep `.{ .bytes = … }` a SipHash key) and is 33 octets, not 16. The default hash does not change.

- **2026-12-26** — **ADDITIVE:** `Key.hashTagged(tag, bytes)`, the one-pass hash of a number and a name (a key inside a numbered group): what `Key.hasher` gives for the tag's eight octets and then the bytes.
- **2026-12-23** — **ADDITIVE:** `StringArrayMap.swapRemove` and `fetchSwapRemove`.
- **2026-12-23** — `Key.local` hands out (k0 + n, k1) from two words derived once per process, as Rust's `RandomState` does: a call costs a few nanoseconds, and a party who learns one key of a process knows the others.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** `Key.hash` computes SipHash-1-3 in one pass instead of through `std`'s streaming state; the same value, about a third cheaper on short keys.
- **2026-12-23** — **ADDITIVE:** `AutoMap(K, V)`, `StringMap` for integers and padding-free arrays and structs, with the method names of `std.AutoHashMapUnmanaged`.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the string parameters of `StringMap` and `StringArrayMap` are named `text`, not `k`.
- **2026-12-23** — **ADDITIVE:** `StringArrayMap(V)`, the same for `std.StringArrayHashMapUnmanaged` (insertion order kept).
- **2026-12-23** — **ADDITIVE:** `StringMap(V)`, a string map that carries its own key and has the method names of `std.StringHashMapUnmanaged`.
- **2026-12-23** — New module: SipHash-1-3 contexts for `HashMap` and `ArrayHashMap` whose keys an outside party chooses, with a 16-octet key from `std.Io` (`Key.random`) or, without one, from `Key.local`. Verified against CPython's SipHash-1-3.
