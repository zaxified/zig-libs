# ipcbus — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-25** — Fix: with `Options.io` (or `Server.io`), a path that holds a datagram or seqpacket socket panicked in a Debug build; it is `ConnectFailed` in every build mode, as without an `io`. The connect is the module's own syscalls now; a cancel is still seen while it waits for the backlog. Documented: `FdReader` / `FdWriter` are finished after a failure.
- **2026-12-25** — ADDED: a cancel of the calling task can interrupt a call. `Server.io` (`acceptOne`, `Mux.step`),
  `Options.io` (`handleOneWithOptions`, `requestWithOptions`), `FdReader.io`/`FdWriter.io`; all null by default, and
  then nothing changes. With an `io` the reads and the accept are `std.Io` operations (woken at once); a write into a
  full socket and the `Mux` poll look for the cancel every 20 ms. **BREAKING:** `TransportError` and `Mux.StepError`
  gain `Canceled`, so an exhaustive `switch` over them needs the arm. **BEHAVIOURAL:** `Mux.step` returns
  `error.Canceled` when `dispatch` does (before: the cancel was lost, the connection only counted in `failed`).
- **2026-12-23** — BEHAVIOURAL: `Server.listen` refuses (`BindFailed`) a path holding a file that is not a socket, or the socket of a server that still accepts, instead of unlinking it; `deinit` leaves a path another server has taken over. Fix: `Mux.step` no longer spins on a failed accept, and closes the connection it was reading when it returns `OutOfMemory`.
- **2026-12-22** — **BEHAVIOURAL:** a socket path that is empty, holds a NUL or is longer than 107 bytes (new
  `max_path_len`) is now refused (`ConnectFailed` / `BindFailed`). Before, it was cut to fit, so `connectUnix` could
  reach another socket and `listenUnix` bind another file; an empty or NUL-led path made an abstract socket, which no
  file permission protects.
- **2026-12-22** — **Fix, SECURITY:** `Bus.set` read freed memory when the new key or value was borrowed from
  the entry that it evicted. Affected: tags v0.1.0 to 2026-12-19.
  `Bus.set` of a new key at capacity evicted before copying, so a `key` or `value` borrowed
  from the evicted entry (`get`, `list`) was read after free; a `set` that ran out of memory had already dropped an
  entry without bumping `version`.

- **2026-11-26** — Fix: a peer that sends a request and closes without reading the reply no longer raises SIGPIPE in the server. `Mux` replies and the blocking path of `writeAllFd` send with `MSG_NOSIGNAL` (a non-socket fd falls back to `write`), so the peer costs an `EPIPE` (counted, dropped) instead of ending a process that keeps SIGPIPE's default action (Zig programs ignore it by default; a `keep_sigpipe` program or a C host did not).
- **2026-11-26** — **NO CONSUMER-VISIBLE CHANGE:** tests in `src/root.zig` from the 2026-11-25 whole-module mutation run (deadlines, `Server.admit`, `refillReadVec`, accept after a refusal, a 2 MiB write drain, the `Mux` reply paths); no production code changed.
- **2026-11-21** — ADDED `Mux` and `MuxOptions`: a single-threaded poll loop serving many connections at once with per-connection deadlines, `max_conns`, a bad/slow/failing client closing only itself; `dispatch` still runs one request at a time. `acceptOne`/`handleOne` are unchanged. Tests in `root.zig`.
- **2026-11-18** — **Behaviour change:** `Server.acceptOne` now checks the peer's `SO_PEERCRED` uid against a `PeerPolicy`; the default (`Server.listen`) admits only the server's own effective uid, like the D-Bus session bus (`EXTERNAL` auth: the identity is a Unix user taken from kernel-passed credentials). A refused peer is closed silently, counted in `Server.refused`, and `acceptOne` keeps waiting (it never returns an error for a refused peer, so a non-admitted local user cannot stop an accept loop that ends on `catch return`). Added `PeerPolicy` (`.same_uid`, `.uids = &.{..}`, `.any`), `Server.listenWithPolicy`, `Server.policy`/`own_uid`/`refused`. Opt out of the check with `Server.listenWithPolicy(path, .any)` (the previous behaviour). Security-triage row ipcbus:92. Delta mutation: 15/15 killed; one test added (the refused-peer fd is closed even when its credentials cannot be read).

- **2026-11-16** — **Added:** optional timeouts and peer credentials. `Options{ .timeout_ms }` with `Client.requestWithOptions` and `Server.handleOneWithOptions` (one monotonic deadline over the request/reply I/O, polled; a silent or stalled peer returns `error.Timeout`, never a hang; `request`/`handleOne` keep blocking forever). `peerCred(fd)` returns `PeerCred{pid,uid,gid}` (`SO_PEERCRED`); new `TransportError.Timeout` and `.PeerCredFailed`. `FdReader`/`FdWriter` gain deadline fields (default off). No behaviour change for existing callers.


- **2026-10-23** — **Fix (performance):** `FdReader` refills its buffer on small reads. Zig 0.17's `defaultReadVec` streams straight into the caller's slice once the buffer has been filled to its end, so a long-lived reader paid one `read(2)` per frame-length prefix. Regression test with a negative control. No API change.

- **2026-10-18** — Ported to Zig 0.17.0. test helper `bufPrintZ` -> `bufPrintSentinel`. Also: comptime `strRepeat` helper quota raised.
- **2026-10-05** — Mutation run: 25 of 25 killed, 0 equivalent; 7 tests added
  (`CLOEXEC` on every fd, stale-path replace and unlink on `deinit`, one-byte
  transport and `readExact` EOF, `FdWriter.drain` splat and count, `handleOne`
  closing its fd, `clear` bumping `version`, `Bus.set` under allocation
  failure). No code change.
- **2026-07-19** — Security audit: one finding fixed, one documented as accepted (not
  defects) — part of the collection-wide audit. Modeled on varlink / D-Bus (unix control
  sockets); a hand-rolled length-prefixed unix RPC (design reference, not a test
  anchor).
- **2026-07-09** — New module: Same-host unix-socket control plane — request/reply
  server + a capped in-memory scratch key→bytes bus.
