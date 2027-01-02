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
    .public_keys_pq = &.{"U0zu9nLhN9Uqa6HU…"},    // of minisign2.pub: both signatures are required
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
| `download`, `downloadVia` | `<program>.new` beside the program, checked by size and SHA-256 (of the program itself, also when the stored file is compressed or made from a patch); `downloadVia` also says which way it went (`Via`: `whole`, `delta`, `whole_after_failed_delta`, `already_downloaded`) |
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
key (`minisign -G`; with minisign 2.x `minisign -G -E`); keep it away from the place the files are in: **whoever has the key can run
programs on every user's computer, whoever has only the place cannot.**

### Two signatures

An Ed25519 key can be broken by a quantum computer, and an update key is public and lives long. `publishBoth`
takes a second key pair, SLH-DSA (FIPS 205, `minisign -G` of minisign 2.x or `minisign.slh.KeyPair.generate`), and
writes `manifest.json.minisig2` too. A program with `public_keys_pq` requires **both** signatures: a missing, damaged
or foreign second one is `BadSignature`, and no setting turns that off. `public_keys_pq` left empty: the second file is not
even asked for.

- **Introducing it:** sign release N with both keys; its program carries the second public key. Programs from before N
  read the first signature only and take N as any other release; from N on a program requires both, so **every release
  after N has to be made by `publishBoth`**. `publish` into a directory with a second signature is `SecondKeyNeeded`; into
  an empty directory (a release page) nothing can warn you.
- **Keep the two secret keys in different places**, or the second adds nothing against a thief.
- **Back the second key up before N.** Without it the programs in the field cannot be updated any more, as with the first.
- Signing takes about a second in an optimized build, much longer in Debug; checking a few milliseconds.

### Compressed files

`.{ .target = "x86_64-linux", .path = "dist/linux/billing", .zstd = true }` stores the file as
`billing-1.5.0-x86_64-linux.zst` (one zstd frame with its checksum; `Release.zstd_level`, default 19; 3 in a build with
`-Dprofile=small`, which has only zstd's fast strategies: publish from a full build) and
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

### Delta updates

`.from = &.{ "dist/old/billing-1.4.0", … }` on a `Release.Built` (earlier builds of the same target, as they were
installed; at most 16) makes a patch from each: `billing-1.5.0-x86_64-linux-from-<16 hex of the old SHA-256>.zstpatch`,
a zstd frame of the new program made with the old one as a raw-content prefix, a window that covers both and
long-distance matching, which is **byte for byte what `zstd --patch-from=<old> <new>` writes** (and the `zstd`
command applies it: `zstd -d --patch-from=<old> <patch>`). The manifest lists them in the signed file entry:
`"deltas": [{"from_sha256": "…", "name": "….zstpatch", "stored_size": 12345}]`.

- **The program uses a patch only when the installed file's SHA-256 is its `from_sha256`**, applies it into
  `<program>.new` with the installed file as the prefix, and checks the result against the new file's signed `size`
  and `sha256` as for a whole file. **Any failure** (patch missing, damaged, cut, decodes to other bytes, a window
  above 128 MiB) **is followed by the whole file**; `downloadVia` answers `whole_after_failed_delta` and `done`
  restarts at 0. No patch for the installed file is not a failure (`whole`).
- **Limits:** both programs at most `max_delta_file` (64 MiB), so that the window (old + new) stays within 128 MiB
  and the program holds old and new in memory; above that nothing is published and the whole file is taken.
  `publish` keeps a patch only when it is at least 10 % smaller than the whole stored file, and skips a base that
  is the same file, empty, too big or a duplicate. Time: a patch at level 19 of a few tens of MB takes seconds.
- **A program before this field ignores `deltas`** (the manifest parser skips unknown fields) and downloads the
  whole file: nothing breaks, nothing is saved. A release without `from` writes the manifest earlier versions wrote.

### On a release page or object storage

The source is a URL, and the manifest does not care who serves it: a release's assets or a bucket do.
The program follows redirects (`http`'s client, up to 10 hops, any scheme change from `https` to `http`
refused), so the address that GitHub, GitLab or Gitea give for "the latest release" works as it is.

1. `publish` (or `publishBoth`) into an empty directory (the files of one release: `manifest.json`,
   `manifest.json.minisig`, with two keys `manifest.json.minisig2`, and one file per target).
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
next signed with the new key. The same holds for `public_keys_pq`, in its own list.

## Verify

```
scripts/modtest selfupdate         # no socket, no process: folders, a web in memory, the swap as Windows allows it
zig build interop-selfupdate       # real processes that replace themselves; the minisign program;
                                   # MINISIGN2=<path of minisign 2.x> for the second signature
```

Provenance: original work of the zig-libs authors (MIT). Sparkle (MIT), Velopack (MIT) and the TUF
specification were studied for behaviour from their documentation; no code was ported. The delta fixtures embedded in `src/tests.zig` (a patch and the hashes of the two programs it joins) are generated by our own `tools/delta_fixtures.py`, which runs the `zstd` command 1.5.7 as a black-box oracle (`--patch-from`); no zstd code or data is copied.
