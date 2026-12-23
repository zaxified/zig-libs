# `qpack` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — New module: QPACK field compression for HTTP/3 (RFC 9204),
  encoder and decoder, sans-I/O: static and dynamic table, both instruction
  streams in any chunking, blocked streams, limits and exact error codes.
  Verified against the RFC 9204 Appendix B exchange octet for octet.
