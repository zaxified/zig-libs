# `sasl` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-03** — New module: SASL mechanisms for any protocol, client and server,
  raw messages and no I/O — SCRAM-SHA-1/-256/-512 and -PLUS (tls-server-end-point,
  tls-exporter, tls-unique), RFC 5803 stored credentials, SASLprep (RFC 4013 and
  PostgreSQL's), PLAIN, LOGIN, EXTERNAL, ANONYMOUS, OAUTHBEARER and XOAUTH2. The SCRAM
  client comes from `pg`, PLAIN/XOAUTH2 and the constant-time credential checks from
  `smtp`; anchored on RFC 5802 / 7677 / 4616 / 4013 vectors.
