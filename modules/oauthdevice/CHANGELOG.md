# `oauthdevice` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-02** — New module: the OAuth 2.0 device authorization grant (RFC 8628), client side, over `http` — issuer discovery with strict issuer equality, the device code, the user prompt, token polling with `slow_down`; libpq's built-in OAuth flow (`libpq-oauth`, PostgreSQL 18/19) is the reference for every check. Gives `pg`'s `Config.oauth_token` a built-in flow without `pg` depending on `http` (libpq keeps its flow in a separate library for the same reason).
