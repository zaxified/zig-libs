# `mailauth` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — ADDITIVE: `header.b` (RFC 6008) in `addDkim`; `authres.receivedSpf`
  (`Received-SPF`, RFC 7208 §9.1); internationalized mail (RFC 8616) with `idna` in `spf.Options`
  and `dmarc.Options`, `authorDomainIdna`. BEHAVIOURAL: an SPF term that would expand a non-ASCII
  local part matches nothing; `header.d` is the A-label form.
- **2026-12-25** — Review fixes. BEHAVIOURAL: `spf` no longer answers `none` for a long HELO name or
  local part; `dmarc` reads a record without `p=` as `p=none` (was `invalid_policy` without
  `rua=`); `authres` counts a bare authserv-id with special characters, and a field name with
  control octets, as ours, quotes only the local part of an address that needs it, and refuses a
  value that would make a line over 998 octets; `arc` takes comments in every `i=` and no `I=`.
  BREAKING: `authres.Builder.addArc` takes the client's address (or null). ADDITIVE:
  `arc.Result.from_signed`, `dmarc.Record.invalid_policy`. Fix: a DMARC question that failed is not
  asked again; a `ptr` term after `%{p}` counts its void lookup.
- **2026-12-25** — `arc`: ARC (RFC 8617), validation of a chain and sealing; `authres.Builder.addArc`.
- **2026-12-25** — `authres`: the `Authentication-Results` field (RFC 8601), written, read, and
  removed where a message from outside carries our name.
- **2026-12-25** — `dmarc`: DMARC (RFC 9989) with the DNS tree walk, from the results of `spf`
  and `dkim`.
- **2026-12-25** — New module: SPF (RFC 7208), `spf.check`, and the `Lookup` it shares with
  `dkim`.
