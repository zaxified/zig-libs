# sftp

**SFTP** for clients: version 3 of the protocol (draft-ietf-secsh-filexfer-02,
what OpenSSH speaks) and OpenSSH's extensions, over any stream of octets. No
dependencies.

- **Transfers** of whole files, both ways, with many requests at once: windows
  and chunks from what the server says it takes, resume at an offset, progress
  and stop from a callback.
- **Everything else** of version 3: open, read and write anywhere, attributes,
  directories (streamed, however long), links, rename, canonical paths.
- **Extensions**, used only when the server announces them in the version we
  know: `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`, `lsetstat`,
  `limits`, `expand-path` (all `@openssh.com`), `copy-data`, `home-directory`;
  any other with `Client.extended`.
- **Layers** you can take one by one: `wire` (every packet, both ways),
  `Session` (requests and answers, no I/O), `Download` and `Upload` (one
  transfer, no I/O), `Client` (blocking calls over a `Reader` and a `Writer`).
- **Platform:** any. **Role:** client. **Concurrency:** one owner.

## Use

Over the module `ssh`. `t` is a `Transport` after `authenticate`:

```zig
var channel: ssh.connection.Session = try .open(&t, gpa, .{});
defer channel.deinit();
try channel.subsystem("sftp");

var read_buffer: [64 * 1024]u8 = undefined;
var write_buffer: [32 * 1024]u8 = undefined;
var stream: sftp.ChannelStream(ssh.connection.Session) = .init(&channel, &read_buffer, &write_buffer);

var client: sftp.Client = try .init(gpa, &stream.reader, &stream.writer, .{});
defer client.deinit();

_ = try client.downloadFile("remote/file", &sink.writer, .{});
_ = try client.uploadFile("remote/copy", &source.reader, .{ .permissions = 0o644 }, .{});

var dir = try client.openDir("remote");
defer client.closeDir(&dir) catch {};
while (try client.readDir(&dir)) |entry| std.debug.print("{s}\n", .{entry.name});
```

The client needs nothing of SSH: the two pipes of `ssh -s host sftp` or of
`sftp-server` itself will do. A whole program without a network, server
included: [`example/main.zig`](example/main.zig).

**When the server says no**, the call returns an error named after its code
(`NoSuchFile`, `PermissionDenied`, `RemoteFailure`, …), and
`client.last_refusal` has the code and the server's words; `{f}` prints them
with everything but printable ASCII escaped.

**Stop and resume.** `TransferOptions.progress` is told how many octets have
arrived without a gap, and may answer `.stop` (`error.Stopped`; the client can
be used at once). `confirmed` is right after any error too: go on at `offset +
confirmed`. Behind that point a broken upload may have left octets and holes,
because requests go out without waiting for each other: resume, or cut the file
with `setstat(.{ .size = … })`.

**Waiting.** The client has no clock. A server that never answers is a read
timeout of your reader (`error.ReadFailed`), or a wait without end if it has
none.

**Several transfers at once**: `Session` with several `Download` and `Upload`
values, each with its own `context`; `bothWays` in
[`tools/interop.zig`](tools/interop.zig) is that loop.

## Names from the server are data

A listing may say `../../.ssh/authorized_keys`, `a/b`, or a name with a NUL in
it. This module hands names over as they came and never makes a local path of
one: it opens no local file at all. **Before you join a name to a local path,
ask `entry.isPlain()`**, and on Windows check for its reserved names too. The
long line (`long_name`) is for people, not for parsing.

A download without `length` goes on for as long as the server has something to
send. Set `length` when that matters.

## What may surprise

- **`symlink(target, link)`** sends the target first. The draft says the other
  way round; OpenSSH reads them like this, and with it everybody else.
- **`rename`** does not replace a file that is there; `posixRename` does.
- **Times** are seconds in 32 bits, and access and modification time are set
  together: that is version 3.
- **Paths with a NUL** are refused here (`InvalidPath`): OpenSSH's server hangs
  up on them.
- **`error.RemoteFailure`** is what version 3 has for nearly everything: file
  exists, directory not empty, disk full. The words are in `last_refusal`.

## Not provided

A server (the codec writes and reads both sides), sharing one client between
threads, `Reader`/`Writer` over an open remote file, walking or deleting trees,
later drafts of the protocol. SPEC.md has the reasons and the plans.

Provenance: clean-room from draft-ietf-secsh-filexfer-02 and section 4 of
OpenSSH's `PROTOCOL`. [pkg/sftp](https://github.com/pkg/sftp) (BSD-2-Clause) is
the reference whose surface was studied, with
[russh-sftp](https://github.com/AspectUnk/russh-sftp) (Apache-2.0) beside it; no
source was ported. OpenSSH's `sftp-server` is a black-box oracle.
