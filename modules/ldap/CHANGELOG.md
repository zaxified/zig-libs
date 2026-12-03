# ldap — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-03** — **BREAKING:** fixes from an independent review. `Client.bindSimple` with a name and an empty password returns the new `error.EmptyPassword` before sending (RFC 4513 §5.1.2's unauthenticated bind, which some servers answer with success; go-ldap refuses it the same way); `Client.max_result_size` (default 64 MiB, new `error.ResultTooLarge`) bounds a search result's memory, since `SearchRequest.size_limit` is only the server's to enforce; `size_limit` and `time_limit_s` are `u31`, the protocol's INTEGER range (a larger `u32` made the server refuse the request). Scope surveyed: core.
- **2026-12-02** — deterministic fuzz driver (`src/fuzz_test.zig`, LDAP_FUZZ: `ldap-filter`, `ldap-replies`): filters generated from a tree read back through an independent BER decoder, and bind + search over generated, damaged reply streams. 16M runs, clean; no change to the module.
- **2026-12-02** — `example/main.zig`: an offline client session over a scripted server (anonymous bind, search, a refused bind as a result code, a refused filter, unbind), as the example rule asks of a module with 25+ `pub fn`. NOTICE line 1 corrected to `provenance note` (it carries no condition).
- **2026-12-02** — **ADDITIVE:** new module `ldap`: a minimal LDAPv3 client core (RFC 4511) over a caller-supplied `*std.Io.Reader` / `*std.Io.Writer` — `Client.bindSimple` (anonymous included), `Client.search` (entries, references and the done result in an arena-owned `SearchResult`), `Client.unbind`; `writeFilter` for RFC 4515 string filters; the BER subset it needs in `ldap.ber`, message encoders/decoders in `ldap.wire`. Non-success result codes are values, malformed or oversized responses and lost connections are named errors, a Notice of Disconnection ends the call. No TLS, SASL, controls or paging. Tests: request bytes, 40+ filter encodings and refusals, response decoding and refusals, a scripted client session (also under allocation failure).
