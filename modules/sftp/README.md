# sftp

**SFTP**, client and server: version 3 of the protocol (draft-ietf-secsh-filexfer-02,
what OpenSSH speaks) and OpenSSH's extensions, over any stream of octets. No
dependencies.

- **Transfers** of whole files, both ways, with many requests at once: windows
  and chunks from what the server says it takes, resume at an offset, progress
  and stop from a callback.
- **A `std.Io.Reader` and a `std.Io.Writer` over an open remote file**
  (`FileReader`, `FileWriter`): reads ahead and writes behind, in a buffer of
  yours.
- **Everything else** of version 3: open, read and write anywhere, attributes,
  directories (streamed, however long), links, rename, canonical paths.
- **Trees**: `walk` and `removeAll`, which never go through a link and stop at
  a depth you set.
- **Extensions**, used only when the server announces them in the version we
  know: `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`, `lsetstat`,
  `limits`, `expand-path`, `users-groups-by-id` (all `@openssh.com`),
  `copy-data`, `home-directory`;
  any other with `Client.extended`.
- **A server** over a file system you supply as a table of functions, or over
  one directory on disk (`DirectoryFs`), which it does not leave: not by `..`,
  not by a link, not when a name is swapped for a link during a request. What a
  client can cost is fixed at the start.
- **Layers** you can take one by one: `wire` (every packet, both ways),
  `Session` (requests and answers, no I/O), `Download` and `Upload` (one
  transfer, no I/O), `Client` (blocking calls over a `Reader` and a `Writer`),
  `FileReader` and `FileWriter` over it;
  `Server.feed` (octets in, answers out) and `Server.serve` (the loop).
- **Platform:** any; `DirectoryFs` not Windows and WASI. **Role:** client and
  server. **Concurrency:** one owner; `Connection` for several tasks.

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

### An open file as a stream

```zig
const file = try client.open("remote/log", .{ .read = true }, .{});
defer client.close(file) catch {};

var buffer: [256 * 1024]u8 = undefined;
var reader: sftp.FileReader = undefined; // stays where it is from here on
try reader.init(&client, file, &buffer, .{});
defer reader.deinit();
while (try reader.interface.takeDelimiter('\n')) |line| use(line);
```

```zig
var writer: sftp.FileWriter = undefined;
try writer.init(&client, file, &buffer, .{ .offset = 0 });
defer writer.deinit();
try writer.interface.writeAll(data);
try writer.interface.flush(); // returns when the server has said yes to all
```

- **The buffer bounds the read-ahead:** no more is asked for than it has room
  for. Use 64 KiB and more; a small one makes small requests. A server that
  answers out of order costs up to `buffer.len` more memory of the client's
  allocator while the answers wait; a writer costs one chunk.
- **Position.** `pos()` and `seekTo(offset)`. A seek within what is buffered
  asks nothing again, another one drops the read-ahead.
- **End of file** is `EndOfStream`, and reading on asks again, so a file that
  grows can be followed. A short answer is not the end. A file written at
  meanwhile may give a mix of old and new; the stream has no gaps.
- **Errors** are `ReadFailed` / `WriteFailed`, with the reason in `err`. A
  refused read comes after the data before it; `seekTo` clears it. A transport
  read that failed may be tried again. A writer that failed is done for:
  `confirmed()` says up to where the file is good, and a new writer at that
  offset goes on.
- **A write that returned no error is not written yet.** Its failure is told by
  a later write, by `flush`, and by `client.close(file)`, which flushes the
  writers of that file first. `deinit` without one of these drops what is in
  the buffer. `fsync` covers only what was flushed.
- **Other calls** of the same client (another file, `stat`, a transfer, more
  streams) may come between any two calls of a stream; answers go to whom they
  belong. A stream may be the other end of a transfer: `client.download(from,
  &writer.interface, .{})` and `client.upload(to, &reader.interface, .{})` copy
  one remote file into another. Sending file data (a writer, `upload`, `writeAt`) first waits for the
  READs that are on the way (read-ahead, and what a seek or a stop left
  behind): without that, both ends of a narrow pipe
  could wait for each other.
- **Lifetime.** A stream stays at its address from `init` to `deinit`, `client`
  stays at its own. `client.close(file)` and `client.deinit()` close the
  streams: `error.Closed` in `err`, then only `deinit` is left.

### A server

A directory, on a channel of the module `ssh` whose client asked for the
subsystem `sftp` (`request` is the `channel_request` of `ServerConn.next`):

```zig
var root = try std.Io.Dir.cwd().openDir(io, "/srv/files", .{});
defer root.close(io);
var fs: sftp.DirectoryFs = try .init(gpa, io, root, .{ .read_only = true });

var server: sftp.Server = try .init(gpa, fs.fileSystem(), .{});
defer server.deinit();
var stream: sftp.ChannelStream(ssh.serverconn.Channel) = .init(request.channel.?, &read_buffer, &write_buffer);
try server.serve(&stream.reader, &stream.writer); // until the client closes
```

Any other pair of `Reader` and `Writer` will do; without them, hand
`server.feed` octets as they come. `serve` does one request at a time, and
answers go out in the order of the requests.

**Side by side.** `serve` is held up by whatever takes long, a READ from a slow
disk for example. `serveParallel` goes on with the other requests meanwhile:

```zig
try server.serveParallel(io, &reader, &writer, .{}); // workers 8, requests 128, held 2 MiB
```

- What must keep its order keeps it: requests for one file take effect as they
  came, except that READs and WRITEs of different parts run at once, and of
  requests that name something one runs at a time.
- One file never gets all the workers while another waits.
- The bounds: `workers` tasks with 287 KiB of buffers each, `requests` taken in
  and not done, `held` octets of them. After that the client waits.
- `reader` and `writer` are used at the same time by different tasks. Two ends
  of a socket or of pipes are fine; **a `ChannelStream` is not**: on an SSH
  channel it is `SharedChannelStream`, see *Over SSH* below.
- `gpa` must be good for several threads. `DirectoryFs` can do it; a
  `FileSystem` of your own says `.side_by_side = true` when it can (what that
  asks of it is written there), and `serveParallel` is `serve` until it does, or
  when `io` has no tasks to give.
- To end it from outside, cancel the task that called it. No worker is left
  behind; open files are closed by `server.deinit()`.

**Your own file system** is a `FileSystem`: a context and a table of functions
with paths as the client sent them. A function you leave out is an operation
the server refuses as unsupported, and does not announce. The example has one
of six functions.

**`DirectoryFs`** shows the client the directory as `/`. A link that stays
inside works; one that is absolute or climbs out is `PermissionDenied`.
`symlink`, `rename`, `posix-rename` and `hardlink` make no link that leads out
and move none to where it would. **A directory that is moved is not looked
into**: links inside it that were good can lead out afterwards. This server
still refuses them, but another program on the host that follows links does
not. Where there is such a program (a web server, a backup that follows links),
set `.allow_symlinks = false`: the client then makes no link, neither with
`symlink` nor as a hard link to one. Links that are there already stay and can
still be moved with their directory, so it helps only where the tree starts
without them. Only regular files are opened. Setuid, setgid and
sticky bits and changes of the owner are off unless you allow them. The mode and owner of the served
directory itself cannot be changed, and `readlink` of an absolute link is
`PermissionDenied`, so no path of the host is told. On Windows
and WASI `init` returns `UnsupportedPlatform`. It does not replace a user of
its own for the process, and it does not limit how much a client may store:
quotas are the file system's.

### More about the client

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

**Listings.** `readDir` gives up with `UnexpectedAnswer` after three packets in
a row that hold nothing but `.` and `..`. After `ReadFailed` or `OutOfMemory`
from `readDir` that listing is broken and says so again on every call: the
server does not send the lost names twice. Open the directory anew.

**Waiting.** The client has no clock. A server that never answers is a read
timeout of your reader (`error.ReadFailed`), or a wait without end if it has
none. That goes for one READ without an answer too, even one that nobody wants
any more (after a seek, or a download that was stopped): sending file data
waits for all of them.

**Several transfers at once**: in several tasks, see *Several tasks*. In one
task, `Session` with several `Download` and `Upload` values, each with its own
`context`; `bothWays` in [`tools/interop.zig`](tools/interop.zig) is that loop.

### Several tasks

A `Client` is for one task. `Connection` lends one to each of several, over one
stream:

```zig
var connection: sftp.Connection = undefined;
try connection.init(gpa, io, &reader, &writer, .{});
defer connection.deinit(); // after every release

// in each task:
const client = try connection.acquire();
defer connection.release(client);
_ = try client.downloadFile("remote/file", &sink.writer, .{});
```

- It is a `Client` like any other, with streams, listings and trees. A file that
  one has opened another may use. `release` closes no files.
- A task of the connection reads all the time, also when nobody has asked for
  anything. So **a time limit on the reader also ends a silent connection**,
  unless a task asks for something now and then (`realpath(".")`). The two
  ends of the stream are used at the same time.
- A task that is canceled while it waits for an answer gets `ReadFailed`, one
  that waits for its turn to write `WriteFailed`; the others go on. What was
  asked and is not wanted any more is dropped when it comes, and files opened by
  it are closed, at the latest when the client has been released and another one
  writes.
- When the connection breaks everybody gets an error, now and from then on;
  `connection.err` has the reason.
- Who writes slowly, or not at all, to a peer that takes nothing holds up the
  others that want to write. The bound for that is a time limit on the writer.
- `gpa` must be good for several threads. An `io` without tasks is
  `error.ConcurrencyUnavailable` from `init`; use a `Client` then.

**Over SSH** the channel has to be shared too, since a connection of `ssh` has
one owner. `SharedChannelStream` is `ChannelStream` with a lock and a task that
sends, for a client and for a server:

```zig
var stream: sftp.SharedChannelStream(ssh.connection.Session) = undefined;
try stream.init(gpa, io, &channel, &read_buffer, &write_buffer);
// `connection` over &stream.reader and &stream.writer, or serveParallel
try stream.finish(); // when they are done: the channel is yours again
```

Until `finish` nobody else may use the channel or its transport, or only with
`stream.gate`. `finish` fails when a packet could not be taken in or sent whole:
then the SSH connection is lost with it. On a server the stream answers global
requests with a refusal meanwhile (`refuse_global_requests` of `ServerConn`), so
that a client's keepalive gets its answer; other events wait for `next`.

A peer that stops in the middle of a packet or of a key re-exchange holds up
everybody, `Connection.deinit` and a cancelation too, which wait for the rest of
it so that the SSH connection stays good; the bound for that is a time limit on
the transport's reader, as above.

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
- **Owners are numbers.** `usersGroupsById` has the names for them, where the
  server has the extension (new versions of OpenSSH, or a `FileSystem` with
  `userName`).
- **`removeAll`** looks at each directory before it goes into it, but the
  protocol knows only paths: somebody at the server who swaps a directory for a
  link in that moment can lead it astray. An empty path, `/` and one that ends
  in `.` or `..` are refused.
- **Times** are seconds in 32 bits, and access and modification time are set
  together: that is version 3.
- **Paths with a NUL** are refused here (`InvalidPath`): OpenSSH's server hangs
  up on them.
- **`error.RemoteFailure`** is what version 3 has for nearly everything: file
  exists, directory not empty, disk full. The words are in `last_refusal`.

## Not provided

`copy-data` and `statvfs` of a served directory, later drafts of the protocol. SPEC.md has the reasons and the plans.

Provenance: clean-room from draft-ietf-secsh-filexfer-02 and section 4 of
OpenSSH's `PROTOCOL`. [pkg/sftp](https://github.com/pkg/sftp) (BSD-2-Clause) is
the reference whose surface was studied, with
[russh-sftp](https://github.com/AspectUnk/russh-sftp) (Apache-2.0) beside it; no
source was ported. OpenSSH's `sftp-server` and `sftp` are black-box oracles;
`src/testdata/openssh.txt` is an exchange with the first of them, recorded by
`zig build interop-sftp -- --capture`.
