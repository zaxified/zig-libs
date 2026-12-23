# `quic` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — `flow`, `streams`, before the first release: octets that nobody reads no longer stop the
  connection once they are half of its window (or half of the stream's). An update is also sent when the
  peer has less credit left than it would get, and on DATA_BLOCKED and STREAM_DATA_BLOCKED at the current limit.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** test-only simulation rig in `src/sim/` (a
  network over `netsim` with queue, ECN, damage and rebinding, invariants checked after every event,
  a toy subject, an adversary with one script per transport attack, boundary tests for every invariant, reached from the test root only; described in the SPEC.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** receiving a frame divides by the chunk size once
  again, not three times (about 40 cycles a packet).
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests of the block set of ranges and its split, small writes,
  an exhausted connection credit, a repeated STOP_SENDING and rejected 0-RTT.
- **2026-12-23** — Streams, before the first release, after review. API: `onFrame` takes the frame
  type as received, `RecvBuffer.insert` takes the window and returns a `Mark`, `max_gaps` is gone;
  new `takeTinyFragments`, `rejectEarlyData`, `acceptEarlyData`. Fixed: an honest peer on a lossy
  path with a large window was closed after 256 gaps (the bound now follows the window); a stream
  could starve its neighbours when connection credit or send room came in small steps; a small
  header before each borrowed piece held a chunk each; no STOP_SENDING when only the size was
  known; a chunk written before a failed allocation was not wiped; no `writable` after a write cut
  short by lack of memory.
- **2026-12-23** — Performance: the pool keeps freed stream state and short lists for reuse, so a
  warm connection does not call the allocator per packet or per stream.
- **2026-12-23** — ADDITIVE: `streams`, the streams of one connection: state machines of RFC 9000
  §3, flow control in both directions, stream limits, RFC 9218 scheduling, events, and the frames of
  a packet as an 8-octet record. No connection yet.
- **2026-12-23** — ADDITIVE: the buffers of the streams: `recv_buffer` (out-of-order reassembly with
  at most 256 gaps, also for CRYPTO data), `send_buffer` (copied and borrowed pieces, loss and
  acknowledgement in any order), `flow` (window updates) and the chunk `pool`.
- **2026-12-23** — `frame.Iterator.frameType` reads the type of the last frame when asked, instead
  of the iterator keeping it in a field.
- **2026-12-23** — New module: the wire codecs of QUIC (RFC 9000, version 2 of RFC 9369): varints,
  packet numbers, headers with coalescing, every frame, the frame-by-packet-type table, transport
  parameters. No connection yet. Verified against the RFC 9000, 9001 and 9369 appendices and against
  octets written by quic-go.
- **2026-12-23** — Before the first release, after review: parsed packets are views of a mutable
  buffer; a coalesced walk goes past an unusable packet that has a Length; `packet_number.read` and
  `decodeBytes`, `rules.PacketType.of`, `Iterator.frameType`, `Kind.wireType`, `packet.minPayload`
  and an iterator over `version_information`; Version Negotiation sets 0x40; a `preferred_address`
  from a server with an empty connection ID is refused.
