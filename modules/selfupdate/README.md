# selfupdate

**A program that replaces itself with its newer version**, from a shared folder or the same files behind
HTTPS. One signed manifest, one file per system, a swap by renaming; no service, no installer, no
elevation, no foreign library.

- **Model after:** Sparkle (a signed feed, the key in the program), Velopack (folder or HTTP, now or at
  the next start), TUF (what an attacker with the old files can do).
  **Platform:** Linux, Windows. **Role:** client. **Concurrency:** one `Updater` may serve several tasks.
  **Deps:** `http`, `minisign`, `zstd`.
- **Status: in development** (a new module; its first consumer is a desktop application for company
  networks).

## In the program

```zig
const selfupdate = @import("selfupdate");

// the first thing main does, before a window or a connection
var u: selfupdate.Updater = try .init(gpa, io, .{
    .app = "billing",
    .version = "1.4.0",                           // of this build
    .source = "//server/apps/billing",            // or https://updates.example/billing
    .public_keys = &.{"RWQf6LRCGA9i53ml…"},       // the second line of minisign.pub
}, state_dir);                                    // the user's own directory
defer u.deinit();
if (try u.begin() == .restart) return u.restart(args); // on Windows it returns: end the process

// … the window is drawn, the program works:
u.confirm();

// in a task that may wait:
if (try u.check(arena)) |offer| {
    try u.download(&offer, &bytes_done);
    // ask the user; either nothing (the next `begin` installs it), or now:
    try u.install();
    try u.restart(args);
}
```

| Call | What it does |
|---|---|
| `begin` | installs what was downloaded; counts the starts of a new version and, after two without `confirm`, brings the previous one back and never takes that version again |
| `confirm` | the running version works: the previous file is deleted |
| `check` | the manifest, verified; an `Offer` when it names a newer version. `offer.required`: the running one is older than `min_version` |
| `download` | `<program>.new` beside the program, checked by size and SHA-256 (of the program itself, also when the stored file is compressed) |
| `install`, `restart` | the swap; the same process with the new program (POSIX), a new process (Windows) |

`check` fails with `Unreachable`, `BadSignature`, `BadManifest`, `OtherApp`, `Stale`, `Downgrade` or
`NoBuild`, `download` also with `BadDownload`, `NotWritable`, `Busy`, `StateNotKept`. None of them
stops the program: it goes on as it is.

## Publishing

```zig
try selfupdate.publish(gpa, io, &key_pair, &.{
    .app = "billing", .version = "1.5.0", .released = now, .notes = "…",
    .files = &.{
        .{ .target = "x86_64-linux", .path = "dist/linux/billing" },
        .{ .target = "x86_64-windows", .path = "dist/windows/billing.exe" },
    },
}, source_dir);
```

It copies the files, writes `manifest.json` and `manifest.json.minisig`, and refuses a version that is
not newer than the published one. The result is plain files for any web server. The key is a minisign
key (`minisign -G`); keep it away from the place the files are in: **whoever has the key can run
programs on every user's computer, whoever has only the place cannot.**

### Compressed files

`.{ .target = "x86_64-linux", .path = "dist/linux/billing", .zstd = true }` stores the file as
`billing-1.5.0-x86_64-linux.zst` (one zstd frame with its checksum; `Release.zstd_level`, default 19) and
the manifest marks it: `"encoding": "zstd", "stored_size": <bytes of the .zst>`. The program decodes it while it
writes `<program>.new`.

- **`size` and `sha256` stay those of the program**, not of the `.zst`: the signed hash is what is
  installed, and the same hash is checked again before the swap. The compressed bytes need no hash of their
  own: a stored file that does not decode to the signed bytes is `BadDownload`.
- **A bomb stops at the declared size.** At most `size` bytes are written, and one byte more is a
  `BadDownload`; the stored file is read for at most `stored_size` bytes (a manifest whose `stored_size`
  is above what a file of `size` bytes can take is `BadManifest`). A frame that asks for a window above
  128 MiB (zstd's own default limit) is refused.
- **Other encodings** (`gzip`…) make a manifest `BadManifest`. A manifest without `encoding` is the one earlier
  versions wrote, byte for byte; a program older than this field fails on the hash (`BadDownload`), it never
  installs a compressed file.

### On a release page or object storage

The source is a URL, and the manifest does not care who serves it: a release's assets or a bucket do.
The program follows redirects (`http`'s client, up to 10 hops, any scheme change from `https` to `http`
refused), so the address that GitHub, GitLab or Gitea give for "the latest release" works as it is.

1. `publish` into an empty directory (the files of one release: `manifest.json`, `manifest.json.minisig`
   and one file per target).
2. Upload **all** of them as the assets of one release (GitHub: `gh release create v1.5.0 dist/*`, or a
   draft that is published after the upload), or to the bucket, **`manifest.json` last**, so that nobody
   sees a version whose file is not there yet.
3. The program's source is `https://github.com/<owner>/<repo>/releases/latest/download` (`.source`);
   the files come from there under the names in the manifest. A bucket: its public URL, any prefix.
4. The next release repeats this; "latest" is the newest release that is not a draft or a pre-release, and
   a cache may show the old one for a few minutes (a manifest read between its two files is read again once
   after `retry_ms`).

The redirect is tested against a local server that answers 302 to another path
(`hosting on a release page` in `src/tests.zig`); nothing here calls GitHub, and a real release page was **not** tried.

A key is changed over two releases: one signed with the old key whose `public_keys` has both, then the
next signed with the new key.

## Verify

```
scripts/modtest selfupdate         # no socket, no process: folders, a web in memory, the swap as Windows allows it
zig build interop-selfupdate       # real processes that replace themselves; the minisign program
```

Provenance: original work of the zig-libs authors (MIT). Sparkle (MIT), Velopack (MIT) and the TUF
specification were studied for behaviour from their documentation; no code was ported.
