# keyedhash

SipHash-1-3 contexts for `std`'s hash maps, for tables whose keys an outside
party chooses: names in a file, topics a client subscribes to, identifiers in a
message.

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
| `Key` (`random`, `local`, `hash`, `hashTagged`, `hasher`) | the 16-octet secret |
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

## Cost on short keys

`zig build bench-keyedhash` (`tools/bench.zig`, ReleaseFast, i7-7920HQ,
2026-12-23, on a machine that was not idle; 4096 random keys):

| key | `Wyhash` | SipHash-1-3 | map `get`, default | map `get`, keyed |
|--:|--:|--:|--:|--:|
| 8 octets | 2.1 ns | 8.2 ns | 14.6 ns | 22.9 ns |
| 16 octets | 3.4 ns | 12.3 ns | 13.7 ns | 18.3 ns |
| 32 octets | 2.0 ns | 13.9 ns | 13.0 ns | 31.4 ns |

A lookup of a short key costs 1.3 to 2.4 times as much as under Wyhash. That is
the price of the property; where a table's keys are the program's own, keep the
default.

- **Role:** util. **Platform:** any. **Deps:** none. **Concurrency:** reentrant.

Provenance: original work of the zig-libs authors (MIT); the hash is
`std.crypto.auth.siphash`. The test vectors are CPython's SipHash-1-3 output
(`tools/gen_kat.py`).

## Verification

`scripts/modtest keyedhash`; details in `SPEC.md` § Verification.
