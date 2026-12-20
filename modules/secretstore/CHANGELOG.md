# `secretstore` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-20** — New module: passwords and tokens in the operating system's own store — `Store.put`,
  `get`, `delete` by service and account; the freedesktop.org Secret Service over a D-Bus client of its
  own (locked collections, prompts, `prompt = false`), the Windows Credential Manager (compiled, not yet
  run on Windows). Verified live by `tools/interop.zig` against GNOME Keyring and libsecret.
