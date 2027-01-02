# `selfupdate` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-02** — **ADDITIVE:** a second, post-quantum signature (SLH-DSA, the format of minisign 2.0) in
  `manifest.json.minisig2`. `Options.public_keys_pq` (default empty: nothing changes, the file is not asked for); not empty,
  a release needs both signatures, and a missing second one is `BadSignature`. New `publishBoth`, `verifyBoth`,
  `signManifestPq`, `signature_pq_name`, `max_signature_pq`. `PublishError` gets `SecondKeyNeeded` (`publish` into a
  directory that has a second signature): an exhaustive `switch` over it needs the new arm.
- **2026-12-25** — **FIX:** a cancel arriving while `begin` brought the previous version back was swallowed, and the bad version, already marked and no longer pending, stayed for good. The rollback now completes and the request stays pending.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** the file operations inside the swap are private to their file.
- **2026-12-23** — **Fix:** a FIFO among the source files is `Unreachable` instead of blocking; a version whose manifest lied is marked bad even when the store after the swap failed; the downloaded part is renamed under its lock; state and swap renames are synced to the directory; a cancellation during `install` or `confirm` stays pending instead of being swallowed.
- **2026-12-22** — **BEHAVIOURAL (fix):** a version whose pre-release identifier begins with more digits than a `usize`
  holds and goes on with letters (`2.0.0-99999999999999999999a`) is refused (`BadOptions`, `BadManifest`, `BadRelease`):
  `std.SemanticVersion.order` runs into `unreachable` on it, so a signed manifest naming one crashed every program.
  `publish` refuses (`BadRelease`) a release no program would take: a file or patch name over 200 characters, or notes
  that make the manifest `max_manifest` long or longer (before, it was published, and the next `publish` failed too).
- **2026-12-22** — **Fix:** the way back works for a program whose own file name has a space or another character a
  source file name may not have (`My Shop.exe`): a version that never confirmed stayed installed and the kept old files
  were never deleted.
- **2026-12-22** — **BEHAVIOURAL:** in a build without zstd's slower strategies (`-Dprofile=small`) `Release.zstd_level`
  defaults to 3 (level 19 does not exist there, and `publish` of a compressed file or a patch always failed); a level the
  build lacks is `error.LevelUnsupported`, no longer `WriteFailed`. Other builds: the default stays 19.
- **2026-12-22** — **ADDITIVE:** delta updates. `Manifest.File` gets `deltas: []const Delta = &.{}` (new `Manifest.Delta`:
  `from_sha256`, `name`, `stored_size`), `Release.Built` gets `from: []const []const u8 = &.{}`; new `Updater.downloadVia`
  (answers the new enum `Via`; `download` is `downloadVia` without the answer), `max_deltas` (16), `max_delta_file`
  (64 MiB). A patch is a zstd frame of the new program with the installed one as a raw-content prefix (what
  `zstd --patch-from` writes; checked byte for byte in a test and by the command in both directions). `download` uses the
  patch whose `from_sha256` is the installed file's hash, checks the result against the signed size and hash, and
  falls back to the whole file on any failure. No `Error` member, no arm of an existing enum or union is added; a release
  without `from` writes the manifest of before byte for byte, and a program of before ignores `deltas` (unknown fields)
  and downloads the whole file. `check` refuses a malformed `deltas` entry with `BadManifest`.
- **2026-12-22** — **ADDITIVE:** compressed files. `Manifest.File` gets `encoding: ?[]const u8 = null` (`"zstd"`) and
  `stored_size: ?u64 = null`; `Release.Built` gets `zstd: bool = false` and `Release` gets `zstd_level: i32 = 19`.
  `download` decodes a `zstd` file while it writes `<program>.new` (new dependency `zstd`); the signed `size` and
  `sha256` are those of the installed program, the output is cut at the declared size (a bomb is `BadDownload`),
  the stored file at `stored_size`. A manifest of an uncompressed release is written byte for byte as before
  (`File.jsonStringify` omits the two fields); an unknown `encoding`, or `stored_size` without it, is `BadManifest`.
  No existing call or field changes meaning. A program built before this change fails a compressed file on the hash
  and installs nothing.
- **2026-12-22** — **NO CONSUMER-VISIBLE CHANGE:** hosting on a release page or object storage checked and documented:
  `http`'s client follows the 302 of `releases/latest/download/<asset>` (test against a local server) and the README has
  the publish steps. The fuzz harness gains `selfupdate-download` (stored and compressed files, damaged).

- **2026-12-21** — **NO CONSUMER-VISIBLE CHANGE:** a deterministic fuzz harness (`src/fuzz_test.zig`, `SELFUPDATE_FUZZ`) of `verify`, with the manifest signed inside the harness.
- **2026-12-21** — Review: `begin` brings back only `<name>.<version>.old`, whatever `previous` the state file names
  (a written `../x` renamed any file over the program); `confirm` deletes only `<name>.<version>.old` and
  `<name>.bad.old`, not every `<name>.*.old`; the Windows window where the name has no file documented.
- **2026-12-20** — New module: a program that updates itself from a folder or HTTPS — `Updater.begin`,
  `confirm`, `check`, `download`, `install`, `restart`, and `publish` for the other side; a manifest signed
  with minisign (several keys, no downgrade, optional expiry), the previous version brought back when the
  new one does not confirm. Verified live on Linux by `tools/interop.zig`; Windows is compiled only.
