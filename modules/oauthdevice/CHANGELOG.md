# `oauthdevice` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-03** — a failed allocation while reading an answer is `error.OutOfMemory`, as everywhere else, not `InvalidResponse` ("the response is not JSON"). Deterministic fuzz driver (`src/fuzz_test.zig`, OD_FUZZ) and a no-panic sweep, both clean.
- **2026-12-03** — fixes from an independent review. An unknown field whose string value held an escape (`\/`, `\"`, `\u…`) was skipped after its first part, so the rest was read as the next key: such answers failed to parse, and one as the last field underflowed the nesting depth (a panic in safe modes). The discovery URI must now be `https://` unless `allow_http`, as libpq restricts every request. Each poll's answer is freed before the next poll (an arena per poll), so a provider that keeps answering `authorization_pending` no longer grows memory. Scope surveyed: parity with libpq-oauth.
- **2026-12-02** — New module: the OAuth 2.0 device authorization grant (RFC 8628), client side, over `http` — issuer discovery with strict issuer equality, the device code, the user prompt, token polling with `slow_down`; libpq's built-in OAuth flow (`libpq-oauth`, PostgreSQL 18/19) is the reference for every check. Gives `pg`'s `Config.oauth_token` a built-in flow without `pg` depending on `http` (libpq keeps its flow in a separate library for the same reason).
