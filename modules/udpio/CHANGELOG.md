# udpio — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests for what a mutation run left unobserved; the EAGAIN test seam now covers both send paths.
- **2026-12-23** — New module (ADDITIVE): a Linux UDP socket with `SO_REUSEPORT`,
  local address and ECN per datagram, GSO with fallback, GRO, batched receive and
  send, path-MTU probe mode, classic-BPF connection-id steering and pure control
  message encode/decode; `Socket.gro` and `Socket.drop_counter` say which extras the kernel gave; verified
  against the running kernel over loopback.
