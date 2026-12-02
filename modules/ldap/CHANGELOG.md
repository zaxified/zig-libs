# ldap — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-02** — **ADDITIVE:** new module `ldap`: a minimal LDAPv3 client core (RFC 4511) over a caller-supplied `*std.Io.Reader` / `*std.Io.Writer` — `Client.bindSimple` (anonymous included), `Client.search` (entries, references and the done result in an arena-owned `SearchResult`), `Client.unbind`; `writeFilter` for RFC 4515 string filters; the BER subset it needs in `ldap.ber`, message encoders/decoders in `ldap.wire`. Non-success result codes are values, malformed or oversized responses and lost connections are named errors, a Notice of Disconnection ends the call. No TLS, SASL, controls or paging. Tests: request bytes, 40+ filter encodings and refusals, response decoding and refusals, a scripted client session (also under allocation failure).
