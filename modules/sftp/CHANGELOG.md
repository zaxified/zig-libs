# `sftp` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — Fix (`serveParallel`, not released yet): a CLOSE or FSETSTAT
  did not wait for a READ or WRITE of nothing at offset 0 or of the last offset
  there is, so a client could have a file used after it was closed. READs and
  WRITEs of one file also keep their order where the WRITE makes the file longer.
  A cancelation while the file system is asked for a path is not lost.
  `ParallelOptions.requests` counts as 1024 at most.
  `Connection.release` closes files whose HANDLE had come and was not looked at.
  `Connection.acquire` in one task beside `release` in another no longer fails
  with `TooManyClients` while there is room.
  `SharedChannelStream`: a cancelation waits for the rest of a packet, and not
  for the ones after it however fast the peer sends;
  `finish` has `BrokenTransport`; memory that runs out no longer leaves half a
  packet in front of others; no look at the buffer another task reads into;
  a client's keepalive is answered while a server's channel is shared.
  The module compiles for 32-bit targets again.
- **2026-12-25** — ADDITIVE: `SharedChannelStream`, a `ChannelStream` that one
  task may read while others write, for `Connection` and `serveParallel` on a
  channel of `ssh`. `gate`, `finish`.
- **2026-12-25** — ADDITIVE: `Connection`: several tasks with a `Client` each
  over one stream (`acquire`, `release`), one task that reads all answers.
  Canceling one leaves the others alone; an error of the stream reaches all.
  `Client` itself is as before. `Session.likewise`.
- **2026-12-25** — ADDITIVE: `Server.serveParallel` serves requests side by side
  (`ParallelOptions`: workers, requests, held): a slow READ of one file no
  longer holds up the others, and requests for one file keep their order. For a
  `FileSystem` that says `side_by_side`, as `DirectoryFs` does; new optional
  functions `fileId` and `fileIdAt`. `serve` and `feed` are as before.
  Fix: `Download.accept` after `hold` keeps the order of the octets of a chunk.
- **2026-12-25** — Fix: the sink of `Client.download` and the source of
  `Client.upload` may use the same client, as the `interface` of a `FileWriter`
  or a `FileReader` does. Before, the transfer lost its answers and waited for
  ever, or the sink got octets that a later answer had overwritten and the copy
  was wrong without an error. `Download.hold`, `settle` and `ready`;
  `Upload.stage`, `sendStaged`, `sending` and `settle`. `OffsetTooLarge` for file data behind the
  last offset (a panic before, or a write of nothing); `FileWriter.finish`
  returns `stream.Error` (a panic after `Client.close`).
- **2026-12-25** — `FileReader` and `FileWriter`: a `std.Io.Reader` that reads
  ahead and a `std.Io.Writer` that writes behind over an open remote file, in
  the caller's buffer, with `seekTo`, `pos` and `confirmed`. Other calls of the
  client may run between theirs. `Client.close` flushes the writers of its file
  and returns their failure; `Client.upload` and `writeAt` first wait for every
  READ on the way, of open readers and abandoned ones. `Session.readsOutstanding`,
  `Download.restart`, `waiting` and `stop`,
  `Upload.send` and `full`, `Client.step`.
- **2026-12-25** — **Behavioural:** after `ReadFailed` or `OutOfMemory` from
  `Client.readDir` that listing returns the same error again (new field
  `Dir.broken`); before, it went on without the names of the lost batch.
- **2026-12-25** — **Behavioural:** `DirectoryFs` refuses (`PermissionDenied`)
  to set permissions or owner of the served directory itself, and `readlink` of
  a link with an absolute text.
- **2026-12-25** — **Behavioural:** `Client.readDir` returns `UnexpectedAnswer`
  for a third NAME packet in a row with nothing but `.` and `..`; before, a
  server could hold it, `walk` and `removeAll` for ever.
- **2026-12-25** — **Behavioural:** `DirectoryFs` refuses (`PermissionDenied`)
  `rename`, `posix-rename` and `hardlink` of a link whose text would lead out
  of the served directory at its new place. A client could make such a link
  from a good one. Links inside a moved directory are not checked (README).
- **2026-12-25** — `DirectoryFs.Options.allow_symlinks`, default on; off, the
  client makes no link.
- **2026-12-25** — Fix: `DirectoryFs` with `change_owner` no longer ends the
  process when a SETSTAT or LSETSTAT carries an owner (`Dir.setFileOwner` of
  std 0.17.1 panics; the module calls `fchownat` itself). Outside Linux it
  needs libc, else `UnsupportedOperation`.
- **2026-12-25** — `users-groups-by-id@openssh.com`: `Client.usersGroupsById`,
  `FileSystem.VTable.userName` and `groupName` for the server, `NameList` and
  `wire.IdList`. **Breaking** for an exhaustive `switch` over `Extension` or
  `Request`: one more case each.
- **2026-12-25** — `Client.walk` and `Client.removeAll`, with a bound on the
  depth (`TreeOptions`) and never through a link; errors `TooDeep` and
  `UnsafeName`.
- **2026-12-25** — A server: `Server` (`feed` without I/O, `serve` over a
  reader and a writer) over a `FileSystem`, a table of functions of the
  caller's; `DirectoryFs`, one local directory and nothing outside of it,
  read-only if wanted; `writeLongName`. `ChannelStream` also takes the server's
  channel of `ssh`. `meta.role` is now `.both`.
- **2026-12-25** — New module: SFTP version 3 for clients with OpenSSH's
  extensions, over any byte stream: the codec both ways, a session without I/O,
  a blocking client with pipelined, resumable downloads and uploads.
