# `sftp` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** core — pkg/sftp v1.13.13 (surveyed 2026-12-25; the client's calls, pipelined transfers, more of OpenSSH's extensions, a server over the caller's file system or a confined directory; gaps: one client shared between threads, a Reader and Writer over an open remote file — Backlog)

**Audit:** review 2026-12-25 · mutation none · src ?

**Hardening:** fuzz none · ct n/a — no key material: file names and data travel inside the transport's encryption

**Performance:** not measured

**Known defects:** none recorded

**Downstream consumer:** no

**Anchor grade:** class A · oracle EXTERNAL

## Compared with

Surveyed 2026-12-25 per `SURVEY-PLAYBOOK.md`; stars and activity as of that date. Read: READMEs, the public surface of pkg/sftp's client (`client.go`) and of russh-sftp's (`client/session.rs`, `client/fs/`), libssh2's not.

| Project | Language | Licence | Stars | Last release / push | What a user notices against this module |
|---|---|---|--:|---|---|
| [pkg/sftp](https://github.com/pkg/sftp) — **reference** | Go | BSD-2-Clause | 1.7k | v1.13.13 (2026-11-24) | Client and server. One client for many goroutines; `File` is a Go reader, writer and seeker; walks and deletes trees; concurrent writes are an option to switch on. |
| [AspectUnk/russh-sftp](https://github.com/AspectUnk/russh-sftp) | Rust | Apache-2.0 | 122 | 4.0.0 on crates.io, pushed 2026-12-08 | Client and server, async; `File` is an async reader, writer and seeker; no `lsetstat`, no `copy-data`; "Unit tests" is an open box of its README. |
| [libssh2/libssh2](https://github.com/libssh2/libssh2) | C | BSD-3-Clause | 1.6k | 1.11.1 (2024-10-16) | An SFTP client inside an SSH library. Not read. |
| [zig-utils/zig-sftp](https://github.com/zig-utils/zig-sftp) | Zig | none stated | 0 | pushed 2026-12-07 | A server and a command, no client (README). |

**Where we are ahead:** a session and transfers without I/O, usable from any event loop; `lsetstat`, `copy-data` and `home-directory`; resume with a confirmed length after every kind of failure; repeated and unknown ids, answers of the wrong kind and answers of nothing end the session instead of being waited for. The server is given octets instead of a connection; its directory is confined against links and names swapped during a request, where pkg/sftp's `Server` serves the whole file system and leaves confinement to a handler of the caller's. **Where we are behind:** the server does one request at a time and copies no data between files; one owner for a client; no stream over an open remote file (→ Backlog).

## What this module is, and what it is not

Both sides of SFTP version 3 over a stream of octets the caller has. It is not
an SSH client or server (that is `ssh`; `ChannelStream` joins the two without
either importing the other). The client never opens a local file and never makes
a local path; the server touches the local file system only through
`DirectoryFs`, when the caller chooses it.

## Wire format / algorithm

draft-ietf-secsh-filexfer-02 and section 4 of OpenSSH's `PROTOCOL`. A packet is
`uint32 length · byte type · uint32 id · fields`; INIT and VERSION have the
version where the others have the id. What the texts leave open or say
otherwise than practice:

- **`~`** in `expand-path` is, for OpenSSH, the directory the server was started
  in; the user's home is `home-directory`.
- **A handle that is none** is refused with a code the draft does not name;
  OpenSSH says "no such file".
- **SYMLINK** is `target, link`, as OpenSSH reads it (`PROTOCOL` 4.1), not
  `linkpath, targetpath` as in the draft (6.10).
- **Extensions** count only when name *and* version match what we know
  (`PROTOCOL` 4.2: "Clients MUST check the version number").
- **Fields that are not there**: a STATUS without its two strings is read as if
  they were empty, since servers of versions before 3 leave them out. Octets
  behind the last field are ignored, as OpenSSH does.
- **`limits@openssh.com`** is asked once after the greeting. Zero is "no limit"
  there and leaves our own; chunks are never larger than what fits
  `max_packet`.

### Who holds what

- The transport's reader and writer are the caller's. A packet that lies whole
  in the reader's buffer is parsed where it is; another is gathered in one
  buffer of the `Session`, which is allocated once its length has been read and
  found within bounds, and which keeps its size.
- **Request ids** are a place in a table made at the start plus a generation,
  so an id nobody gave out, one answered already and one from an earlier use of
  the place are told apart from a real one without a search.
- **An abandoned request keeps its place** until its answer comes: only then is
  it known which file or directory the server may have opened for it, and that
  one is closed (`.orphan`).
- A `Download` writes in order. An answer that comes before its turn is copied
  and held; with OpenSSH, which answers in order, nothing is. It begins with
  two requests and adds one for each whole answer, so that a small file costs
  three requests and not sixty-four.
- An `Upload` keeps the length of each chunk and no data: what has to be sent
  again comes from the caller's source, from `confirmed` on.

### Trees

`walk` and `removeAll` keep one open directory for each level, so their memory
is bounded by `TreeOptions.max_depth` (40) and not by the number of names, and
a server with endless depths ends in `TooDeep`. Before a directory is opened it
is asked for with `lstat`, one request more each, because some servers look
through links in a listing. A name that is not plain is `UnsafeName` and
becomes no part of a path. `removeAll` removes while it lists; a server may
leave out names then, so when the directory is not empty in the end it is
listed again, as long as the last time removed something.

pkg/sftp's `RemoveAll` also asks with LSTAT; it reads each directory whole and
has no bound on the depth.

### Who waits for whom

`Client` reads only when no whole packet is left and always flushes before it
does. Over a channel with a window, *who is blocked in a write takes in what
comes*: `ssh`'s `writeData` puts answers aside and gives the server new window
for them, so a server that cannot get rid of an answer does not exist, and the
one we wait for goes on reading. The reader of `ChannelStream` gives out what
was put aside before it waits for a message. Shown on a made-up
narrow channel in `channel.zig`, and over a real `sshd` in `tools/interop.zig`:
8 MiB under way through a window of 2 MiB, alone and with a download on the
same channel, where answers were put aside during the writes.

### The server

`Server` parses a request, calls one function of the `FileSystem` and writes
the answer before it looks at the next: one owner, answers in order. The draft
(7) lets a server answer in any order; nobody needs it to, and requests for the
same file must take effect in order anyway. A slow file system holds up
everything behind it.

- **A handle** is 8 octets, a place in a table made at the start and the count
  of its uses, so a closed handle is not mistaken for the next file in its
  place. The count returns after 2^32 uses of one place.
- **READDIR** gives at most 100 names and 32 KiB. A name that does not fit is
  kept for the next answer, so `nextEntry`'s memory has to last until the next
  call. An error in the middle of a listing is told after the names before it.
- **Extensions** are announced for the functions that are there. `limits` is
  the server's own and says what `Options` say.
- **`users-groups-by-id`** is answered by `userName` and `groupName`. How many
  numbers are looked up is bounded by the 32 KiB of the answer; more is a
  FAILURE. `DirectoryFs` has neither: it does not tell who owns a file, and
  names mean the host's user database.
- **Status codes** are those of version 3 (0 to 8); newer ones confuse old
  clients. Words follow, never those of the operating system, so no path of the
  host gets out.
- **OPEN with neither READ nor WRITE** is taken as READ.

`DirectoryFs` walks a path as `zipstream`'s extraction walks the names of an
archive: every directory is opened from the one before, without following
links, and the last name is used with a call that follows none. Where the name
is a link, its text is read and walked in its place, up to 40 of them. So
whatever happens to a name between two steps, the next step starts from a
directory that was reached inside. After `..` the walk starts again from the
served directory, since a directory's own `..` may have moved.

- An absolute target, or one that climbs above the served directory, is
  `PermissionDenied`, even when it would come back in. `..` in the client's own
  path stops at `/`.
- `symlink` makes only links whose text cannot lead out from where they are
  made. Moved elsewhere, such a link may lead out; the walk refuses it then.
- `rename` must not replace a file (draft 6.5). It is done as link and unlink
  where there is no call for it, `posix-rename` replaces.
- What is left open: a hard link or a mount inside the directory is inside; a
  directory moved out during a request is worked in until the request ends;
  somebody with local access can put a named pipe where a regular file was
  between the look and the open, and hold up the server.
- Some file systems refuse a name or a move with EINVAL (FAT and its rules for
  names; a directory moved into itself under another spelling, where case does
  not count). `std.Io` takes that for a bug of the program: a FAILURE for the
  client in an optimized build, a panic in Debug. Serve such a directory from
  an optimized build.

## Limits and refusals

| Bound | Default | Source |
|---|---|---|
| a packet from the server | 256 KiB (`max_packet`), checked before any allocation | OpenSSH's own bound; the draft asks for 34000 |
| requests at one time | 64 (`max_outstanding`), at most 4096 | OpenSSH's client uses 64; the ceiling is ours |
| a handle | 256 octets | draft 4 |
| file data under way in a transfer | 2 MiB (`window`), 64 requests | OpenSSH's channel window |
| directories inside one another in `walk` and `removeAll` | 40 (`max_depth`) | ours; a handle each |
| chunk | the server's limit, else 32 KiB | `limits@openssh.com`; draft 3 |
| text kept of a refusal | 256 octets | ours |

For the server:

| Bound | Default | Source |
|---|---|---|
| a packet from the client | 256 KiB (`max_packet`), checked before any allocation | OpenSSH's |
| open files and directories | 64 (`max_handles`); one more is a FAILURE | ours; OpenSSH takes what the process may open |
| data in the answer to a READ | 255 KiB (`max_read`); more is a short read | OpenSSH's |
| names in the answer to a READDIR | 100, and 32 KiB | OpenSSH's; ours |
| a path in `DirectoryFs`, links put in | 4096 octets, 40 links, 1024 directories opened | Linux; Linux; ours |

What ends the client's session, because nothing after it can be believed
(`SessionBroken` from then on): a packet longer than the bound, one that does
not parse, an answer to a request that is not outstanding, an answer of a kind
the request cannot have, DATA longer than asked for, and **DATA of nothing** for
a READ of something: a short read is asked for again, so an empty one would be
asked for without end. For the same reason a NAME packet without names ends a
listing.

What ends the server's: a packet longer than the bound, one that does not parse
or is no request, a version under 3. An unknown handle, a NUL in a path or a
request the file system does not have is refused and the session goes on.

## Security

A hostile client has the table, two buffers and one packet to fill, all of a
size fixed at the start, and `DirectoryFs` to get out of; see *The server*.
Attributes a client asks for are applied without set-id bits and owners unless
the options say so. What it may read, write and fill within the directory is
the caller's decision: `read_only`, permissions of the process, quotas.

Everything from the server is data. Lengths are compared with what is there
before anything is allocated or sliced; names are handed over as they came, and
`isPlainName` says whether one is a single component of a path. Texts of the
server are escaped by the formatter of `Refusal`. Attributes are not judged: a
server may say `setuid`, and what is done with that is the caller's.

Not bounded here: how long a download goes on without `length`, and how long a
listing does. Both are streamed and cost no memory.

## Anchoring

- **External anchor:** `src/testdata/openssh.txt`, 24 exchanges with OpenSSH's
  `sftp-server`, written by `zig build interop-sftp -- --capture PATH`.
  `src/replay_test.zig` reads and writes each packet of both sides octet for
  octet and drives a `Session` with it.
- **External anchor:** `zig build interop-sftp` (`tools/interop.zig`): every
  call of `Client` against `sftp-server` with a look at the file system from the
  other side; 64 MiB both ways compared by hash; stop and resume; and over a
  real `sshd` with `ssh`, more under way than the channel's window.
  `--server PATH` puts another server in its place.
- **External anchor:** the same program with OpenSSH's `sftp` as the client of
  `Server` and `DirectoryFs`, through pipes and over `ssh` as the server: a
  batch of its commands with trees, 250 names, resume, links and seven ways
  out, and what is on the disk afterwards.
- **Re-derived:** packets in `wire.zig` laid out by hand from the draft.
- **Self:** the in-memory server of `src/test_server.zig`, which answers out of
  order, short and in pieces. `Server` does not take its place: it is right,
  and the client's tests need one that is not.

## Verification

`scripts/modtest sftp`. By area: unit tests beside the code (`wire`, `session`,
`refusal`, `channel`), `client_test.zig` (calls, transfers, hostile servers,
waiting), `replay_test.zig` (OpenSSH's packets), `server_test.zig` (our client
against `Server` over a real directory, links swapped in during a request,
hostile clients), `tree_test.zig` (a real tree with links, and trees no file
system has). Fuzz: `SFTP_FUZZ=<runs>` drives
the codec (what parses is written again and parses to the same), the session
against a model of what is outstanding, and transfers against the in-memory
server with refusals, stops and short answers, and the server against a file
system that answers by lot and notes every wrong call. No ctgrind rows. The card's
`**Audit:**` line is the current review and mutation score.

## What is deliberately not done

- **Importing `ssh`.** The protocol needs a byte stream; `ssh` brings its
  crypto modules along. `ChannelStream` takes any type of that shape.
- **Drafts 03 to 13.** OpenSSH speaks version 3 and announces its extensions
  there; a server that has only a later one is refused (`UnsupportedVersion`).
- **`check-file`, `vendor-id` and other extensions of single servers**:
  `Client.extended` sends them.
- **`DirectoryFs` on Windows and WASI.** Windows has junctions and other
  reparse points, device names and streams in names; opening without following
  is not enough there. It says `UnsupportedPlatform` instead of being weaker.
- **Owners by name and the time zone in `long_name`**: numbers and UTC. Looking
  users up means the host's databases.
- **Reading and writing local files in the client.** It would need a decision about names,
  symbolic links and modes that belongs to the caller.

## Open

Read by a second reader on 2026-12-25; no mutation run and no measurement of speed yet.
The server, `DirectoryFs` and the trees too, the same day. Tried against OpenSSH only.

## Backlog / deferred

- **`copy-data`, `statvfs` and `fstatvfs` in the server**: the first needs a
  function with two files and a bound on the time one request may take, the
  others a call that `std.Io` does not have.
- **Requests served side by side**: a slow READ of one file holds up all
  others. pkg/sftp's server has workers for reads and writes.
- **One client for several threads or tasks**: a lock around `Session` and one
  task that reads. pkg/sftp's client is shared freely.
- **`std.Io.Reader` and `std.Io.Writer` over an open remote file**, reading
  ahead and writing behind. `readAt`, `writeAt` and the transfers need whole
  buffers or a source.
- **Another server in the interop run**: pkg/sftp's `server_standalone` and
  russh-sftp's example through `--server`.
- **Hardening for the next grade**: a mutation run, long
  fuzz runs, the no-panic sweep, a benchmark against pkg/sftp and OpenSSH's
  `sftp` over the same transport.
