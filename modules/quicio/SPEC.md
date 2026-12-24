# `quicio` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** unsurveyed

**Audit:** review none · mutation none · src ?

**Hardening:** fuzz n/a — it parses nothing: what arrives goes to `quic` as it came · ct n/a — keys are drawn here and used in `quic`

**Performance:** not measured

**Known defects:** none recorded

**Downstream consumer:** no

## What this module is, and what it is not

What stands between `quic.Endpoint`, which knows no sockets, and a program: sockets, threads, sleep and wake, start and
stop. A framework with an event loop of its own takes `quic.Endpoint` alone.

It has threads that block in `ppoll(2)`, not tasks of `std.Io`: a worker waits for its socket in both directions, for a
wake and for a time at once, which `std.Io` offers only as several tasks and a lock around the endpoint. `Io` is used for the
clock, for randomness and to close sockets.

## Anchoring

**Anchor grade:** class D · oracle n/a

## Backlog / deferred

- Several workers, hand-over and stop under load are to be tested; interop tool, bench, survey.
