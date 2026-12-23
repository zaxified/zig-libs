# `quic` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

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
