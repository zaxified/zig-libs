# `keyedhash` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** unsurveyed

**Audit:** review none · mutation none · src ?

**Hardening:** fuzz n/a — no parsing and no input-dependent control flow of its own · ct n/a — the key guards processing time only, and SipHash has no secret-dependent branch · panic 2026-12-23 (no `assert`, `unreachable` or `@panic` outside a `@compileError` for a key type with padding)

**Performance:** not measured

**Known defects:** none recorded

**Downstream consumer:** no

**Anchor grade:** class A · oracle EXTERNAL

## What this module is, and what it is not

Contexts that make `std`'s maps hash under a secret key with SipHash-1-3
(`std.crypto.auth.siphash`). It is not a map of its own, not a general hash for
checksums or content addressing, and not a MAC: the key is used against a
processing-time attack only.

## Why not a seeded `std.hash.Wyhash`

Wyhash mixes by 64 x 64 bit multiplication. In its last round one operand is
8 octets of the input xored with a public constant; an input that equals the
constant makes the operand zero, the product zero, and the seed and the other
8 octets vanish. Such keys (16 octets, and longer ones built the same way) have
one 64-bit hash under every seed. A test holds 1000 of them against three seeds.

## Keys

`Key.random(io)` draws 16 octets from `io.random`. `Key.fromAddress(input)`
takes a stack address and `input`; its strength is that of address space layout
randomisation and nothing more. A key is never stored or sent, so no format
depends on it. Iteration order of a `HashMap` depends on the key: a caller whose
output depends on order sorts, or uses an `ArrayHashMap`.

## Limits and refusals

None. A context does not bound a table's size: keys chosen to share the low bits
of their hash cannot be built without the key, but n keys still cost n.

## Verification

`scripts/modtest keyedhash`: SipHash-1-3 against CPython (`tools/gen_kat.py`,
zero and non-zero key, lengths 1 to 64, one-shot and streaming); the Wyhash
collision set under `StringContext` (distinct hashes, comparisons linear); two
keys giving two iteration orders; the array-map contexts; the two key sources.
`test_compares` counts comparisons in test builds for the owners of tables.

## Backlog / deferred

None open.
