# keyedhash

Keyed-hash contexts for `std`'s hash maps, for tables whose keys an outside
party chooses: names in a file, topics a client subscribes to, identifiers in a
message. SipHash-1-3 by default; for a table on a hot path, AES rounds
(`key.aes()`).

`std.HashMap` and `std.ArrayHashMap` hash with `std.hash.Wyhash`, by default
with a fixed seed, so keys that share one probe chain can be computed in
advance; filling a table with n of them costs about n^2/2 comparisons. **Seeding
Wyhash does not help**: it has keys whose 64-bit hashes are equal under every
seed (of 16 octets, 8 are fixed to a constant of the algorithm and make a
multiply operand zero; the other 8 and the seed then drop out).

```zig
const key: keyedhash.Key = .random(io);      // or .local() where there is no Io
var map: keyedhash.StringHashMap(u32) = .empty;
defer map.deinit(gpa);
try map.putContext(gpa, name, 1, .{ .key = key });
const n = map.getContext(name, .{ .key = key });
```

| Declaration | For |
|---|---|
| `Key` (`random`, `local`, `aes`, `hash`, `hashTagged`, `hasher`) | the secret, and which of the two hashes it runs |
| `has_aes` | whether `Key.aes` changes the hash on this target |
| `StringContext`, `StringArrayContext` | `[]const u8` keys |
| `AutoContext(K)`, `AutoArrayContext(K)` | integers, arrays, structs without padding |
| `StringMap` | a string map that draws and carries its own key, with `StringHashMapUnmanaged`'s method names |
| `AutoMap` | `StringMap` for integer and padding-free keys |
| `StringArrayMap` | the same for `StringArrayHashMapUnmanaged` |
| `StringHashMap`, `AutoHashMap`, `StringArrayHashMap`, `AutoArrayHashMap` | unmanaged map types |

`Key.random` needs a `std.Io` and is what to use when there is one.
`Key.local()` is for code without: two secret words per process and a counter
added to the first, as Rust's `RandomState` does it. On Linux the words are
derived from the kernel's per-process random octets (`AT_RANDOM`); elsewhere
from addresses, which is only as unpredictable as address space layout
randomisation. Neither stops a party who can read the process's memory, and a
party who learns one key knows the others.

Where a table is not needed at all, do without: a documented limit on the number
of keys, or sorting and comparing neighbours, needs no key.

## Two hashes

| | `Key` as drawn | `key.aes()` |
|---|---|---|
| Hash | SipHash-1-3 | the AES hash of the Rust crate `ahash` 0.8.12 (x86-64 path): AES rounds, the length mixed in first |
| Runs where | everywhere | x86-64 with AES and AVX, AArch64 with AES (`has_aes`); elsewhere `aes()` returns the key and the table stays on SipHash |
| Used by | Rust's and CPython's tables | the users of `ahash` (the Rust cache `quick_cache` by default); Go's runtime hashes its maps with AES rounds too |
| Standing | a pseudorandom function, publicly analysed since 2012 | keyed; its authors design it against chosen collisions and promise to repair a flaw, call it "not cryptographically secure"; no proof, no published analysis |
| Lookup of a short key | 1.6 to 2.6 times a Wyhash lookup | what a Wyhash lookup costs |

Take `aes()` for a table on a hot path whose worst case is lost time (a cache,
a counter table). Stay on the default where the bound has to hold, or where
nobody measured that the hash matters. `Key.hasher()` (the streaming state for
keys of several parts) is SipHash under either.

## Cost on short keys

`zig build bench-keyedhash` (`tools/bench.zig`, ReleaseFast, i7-7920HQ,
2026-12-29, in the bench shield; 4096 random keys of one length; the hash
columns are hashes per time with the length known to the compiler, the `get`
columns a lookup in a table of the 4096):

| key | `Wyhash` | SipHash-1-3 | AES | map `get`, Wyhash | map `get`, SipHash-1-3 | map `get`, AES |
|--:|--:|--:|--:|--:|--:|--:|
| 8 octets | 1.4 ns | 8.1 ns | 1.3–1.4 ns | 9.5–9.7 ns | 15.4–16.1 ns | 8.7–9.4 ns |
| 16 octets | 1.5–1.6 ns | 10.2–10.3 ns | 1.7 ns | 9.0 ns | 16.9–17.7 ns | 9.0–9.3 ns |
| 32 octets | 1.7 ns | 14.1–14.6 ns | 1.6 ns | 8.2–8.5 ns | 21.4–21.6 ns | 8.7–9.0 ns |
| 48 octets | 2.5 ns | 18.4 ns | 2.5 ns | 12.9–13.0 ns | 25.9–26.6 ns | 13.2–13.4 ns |
| 100 octets | 6.8–7.1 ns | 29.1–30.0 ns | 7.5–7.6 ns | 18.0–18.9 ns | 39.2–40.3 ns | 17.8–19.0 ns |

Under SipHash a lookup of a short key costs 1.6 to 2.6 times as much as under
Wyhash; that is the price of the pseudorandom function. Under the AES hash it
costs the same within 10 %. Where a table's keys are the program's own, keep
`std`'s default.

- **Role:** util. **Platform:** any. **Deps:** none. **Concurrency:** reentrant.

Provenance: original work of the zig-libs authors (MIT). SipHash is
`std.crypto.auth.siphash`'s; its test vectors are CPython's output
(`tools/gen_kat.py`). The AES hash is a port of the algorithm of `ahash` 0.8.12
(Tom Kaitchuck, MIT or Apache-2.0; `src/aes_hash.rs`, `src/operations.rs`), on
`std.crypto.core.aes`'s round functions; its test vectors are the crate's own
output (`tools/ahash_kat`).

## Verification

`scripts/modtest keyedhash`; details in `SPEC.md` § Verification.
