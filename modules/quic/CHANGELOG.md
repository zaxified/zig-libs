# `quic` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — New module: the wire codecs of QUIC (RFC 9000, version 2 of RFC 9369): varints,
  packet numbers, headers with coalescing, every frame, the frame-by-packet-type table, transport
  parameters. No connection yet. Verified against the RFC 9000, 9001 and 9369 appendices and against
  octets written by quic-go.
