# `selfupdate` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** a deterministic fuzz harness (`src/fuzz_test.zig`, `SELFUPDATE_FUZZ`) of `verify`, with the manifest signed inside the harness.
- **2026-12-21** — Review: `begin` brings back only `<name>.<version>.old`, whatever `previous` the state file names
  (a written `../x` renamed any file over the program); `confirm` deletes only `<name>.<version>.old` and
  `<name>.bad.old`, not every `<name>.*.old`; the Windows window where the name has no file documented.
- **2026-12-20** — New module: a program that updates itself from a folder or HTTPS — `Updater.begin`,
  `confirm`, `check`, `download`, `install`, `restart`, and `publish` for the other side; a manifest signed
  with minisign (several keys, no downgrade, optional expiry), the previous version brought back when the
  new one does not confirm. Verified live on Linux by `tools/interop.zig`; Windows is compiled only.
