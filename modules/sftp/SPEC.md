# `sftp` — specification

## Maturity

**Grade:** *(written by `zig build gen-catalog` — never by hand)*

**Scope:** core — pkg/sftp v1.13.13 (surveyed 2026-12-25; the client's calls, pipelined transfers and more of OpenSSH's extensions; gaps: a server, one client shared between threads, a Reader and Writer over an open remote file, walking and deleting trees — Backlog)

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

**Where we are ahead:** a session and transfers without I/O, usable from any event loop; `lsetstat`, `copy-data` and `home-directory`; resume with a confirmed length after every kind of failure; repeated and unknown ids, answers of the wrong kind and answers of nothing end the session instead of being waited for. **Where we are behind:** no server; one owner for a client; no stream over an open remote file; no walking or deleting of trees (→ Backlog).

## What this module is, and what it is not

The client's side of SFTP version 3 over a stream of octets the caller has, and
a codec for both sides. It is not an SSH client (that is `ssh`; `ChannelStream`
joins the two without either importing the other) and not a server: see
*Backlog*. It never opens a local file and never makes a local path.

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

## Limits and refusals

| Bound | Default | Source |
|---|---|---|
| a packet from the server | 256 KiB (`max_packet`), checked before any allocation | OpenSSH's own bound; the draft asks for 34000 |
| requests at one time | 64 (`max_outstanding`), at most 4096 | OpenSSH's client uses 64; the ceiling is ours |
| a handle | 256 octets | draft 4 |
| file data under way in a transfer | 2 MiB (`window`), 64 requests | OpenSSH's channel window |
| chunk | the server's limit, else 32 KiB | `limits@openssh.com`; draft 3 |
| text kept of a refusal | 256 octets | ours |

What ends the session, because nothing after it can be believed
(`SessionBroken` from then on): a packet longer than the bound, one that does
not parse, an answer to a request that is not outstanding, an answer of a kind
the request cannot have, DATA longer than asked for, and **DATA of nothing** for
a READ of something: a short read is asked for again, so an empty one would be
asked for without end. For the same reason a NAME packet without names ends a
listing.

## Security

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
- **Re-derived:** packets in `wire.zig` laid out by hand from the draft.
- **Self:** the in-memory server of `src/test_server.zig`, which answers out of
  order, short and in pieces.

## Verification

`scripts/modtest sftp`. By area: unit tests beside the code (`wire`, `session`,
`refusal`, `channel`), `client_test.zig` (calls, transfers, hostile servers,
waiting), `replay_test.zig` (OpenSSH's packets). Fuzz: `SFTP_FUZZ=<runs>` drives
the codec (what parses is written again and parses to the same), the session
against a model of what is outstanding, and transfers against the in-memory
server with refusals, stops and short answers. No ctgrind rows. The card's
`**Audit:**` line is the current review and mutation score.

## What is deliberately not done

- **Importing `ssh`.** The protocol needs a byte stream; `ssh` brings its
  crypto modules along. `ChannelStream` takes any type of that shape.
- **Drafts 03 to 13.** OpenSSH speaks version 3 and announces its extensions
  there; a server that has only a later one is refused (`UnsupportedVersion`).
- **`check-file`, `vendor-id` and other extensions of single servers**:
  `Client.extended` sends them.
- **Reading and writing local files.** It would need a decision about names,
  symbolic links and modes that belongs to the caller.

## Open

Read by a second reader on 2026-12-25; no mutation run and no measurement of speed yet.
Tried against OpenSSH only.

## Backlog / deferred

- **A server** over a file system the caller supplies: the codec has both
  sides, and `src/test_server.zig` shows the size of it. Needs an interface
  (open, read, write, list, attributes), a bounded table of handles, and a
  confinement of paths; pkg/sftp and russh-sftp have one.
- **One client for several threads or tasks**: a lock around `Session` and one
  task that reads. pkg/sftp's client is shared freely.
- **`std.Io.Reader` and `std.Io.Writer` over an open remote file**, reading
  ahead and writing behind. `readAt`, `writeAt` and the transfers need whole
  buffers or a source.
- **Walking and deleting trees** (`Walk`, `RemoveAll` of pkg/sftp). Bound the
  depth, and never follow a link that is a directory.
- **`users-groups-by-id@openssh.com`**: names for the numbers in attributes,
  what `ls -l` needs without parsing `long_name`.
- **Another server in the interop run**: pkg/sftp's `server_standalone` and
  russh-sftp's example through `--server`.
- **Hardening for the next grade**: a mutation run, long
  fuzz runs, the no-panic sweep, a benchmark against pkg/sftp and OpenSSH's
  `sftp` over the same transport.
