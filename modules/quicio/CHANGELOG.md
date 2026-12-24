# quicio — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — New module (ADDITIVE): `Group`, workers that run `quic.Endpoint` over UDP sockets, each with a
  thread, a socket and an App of the caller. In work: groups of more than one worker are not tested yet.
