# `mailauth` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — `arc`: ARC (RFC 8617), validation of a chain and sealing; `authres.Builder.addArc`.
- **2026-12-25** — `authres`: the `Authentication-Results` field (RFC 8601), written, read, and
  removed where a message from outside carries our name.
- **2026-12-25** — `dmarc`: DMARC (RFC 9989) with the DNS tree walk, from the results of `spf`
  and `dkim`.
- **2026-12-25** — New module: SPF (RFC 7208), `spf.check`, and the `Lookup` it shares with
  `dkim`.
