# udpio — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-29** — **NO CONSUMER-VISIBLE CHANGE:** `TxRequest` now says that a marked message sent in pieces is stamped
  once a piece, repeating an explicit `id`; a test pins it.
- **2026-12-29** — **CHANGED:** `EOPNOTSUPP` from the kernel (ICMP "source route failed") on a send or receive of a
  connected socket is `HostUnreachable`, not `Unexpected`.
- **2026-12-27** — **ADDED:** `error.ProtocolError` (`SendError`, `ReceiveError`, `TryReceiveError`) for ICMP protocol
  unreachable and parameter problem.
- **2026-12-27** — **CHANGED:** on a connected socket an ICMP report now comes out of a receive by name
  (`AccessDenied`, `HostUnreachable`, `NetworkUnreachable`, `MessageOversize`, `ProtocolError`), not as `Unexpected`.
  An exhaustive switch on the errors has to name them.
- **2026-12-27** — `takeQueued` and `takeErrors` no longer lose the entries already taken when a later read of the
  error queue fails: they are returned, and the next call meets the cause if it is still there.
- **2026-12-26** — **ADDED:** `Outgoing.dscp` with `Dscp`, and `Socket.dscp`. **Fix:** a DSCP the caller had set on an
  adopted socket was lost on each datagram with an ECN mark, and `adopt` could shrink a buffer forced past the system's limit.
- **2026-12-26** — **ADDITIVE:** `Socket.adopt` and `AdoptError`: a socket somebody else made and bound gets the options of
  `bind` (and loses those that would break receiving or sending); `wrap` still changes nothing.
- **2026-12-25** — ADDITIVE: transmit timestamps (`Options.tx_timestamps`,
  `Outgoing.tx_timestamp`, `TxRequest`, `TxTimestamp`, `Socket.takeQueued`,
  `Queued`, `decodeQueued`) and hardware receive time
  (`Options.rx_hardware_timestamps`, `Meta.hardware_timestamp`; not tested on
  hardware). `receive_control_len` is 320, `send_control_len` 144.
- **2026-12-25** — ADDITIVE: `Socket.sendMany` and `trySendMany` with `Sent`:
  many `Outgoing`, each to its own destination, in one `sendmmsg`.
- **2026-12-25** — ADDITIVE: receive timestamps and the error queue: `Options.timestamps` and `Meta.timestamp`
  (`SO_TIMESTAMPNS`); `Options.recv_errors` and `Socket.takeErrors`
  (`IP_RECVERR`/`IPV6_RECVERR`, the error queue), `QueuedError`, `ErrorOrigin`,
  `TakeErrorsError`, `decodeError`. Both options are off by default. With
  `recv_errors` an earlier datagram's ICMP or ICMPv6 error (any of the errnos
  the kernel makes of one) does not fail a send or receive, and `receive` may
  return an empty slice. `receive_control_len` is 256
  (was 192).
- **2026-12-25** — ADDITIVE: `Socket.tryReceive` and `TryReceiveError`: a receive
  that never waits, for a caller that sleeps on more than this socket.
- **2026-12-23** — Changes to the module before its first release (ADDITIVE):
  `trySend`, `TrySendError`, `SockAddr`, `ConnectionRefused` in the send and
  receive errors. `receive` no longer reaches std's `unreachable` on a
  non-blocking or `SO_RCVTIMEO` descriptor; destination port 0 is refused; a GSO
  segment above the MTU goes plain and does not switch GSO off.
- **2026-12-23** — **NO CONSUMER-VISIBLE CHANGE:** tests for what a mutation run left unobserved; the EAGAIN test seam now covers both send paths.
- **2026-12-23** — New module (ADDITIVE): a Linux UDP socket with `SO_REUSEPORT`,
  local address and ECN per datagram, GSO with fallback, GRO, batched receive and
  send, path-MTU probe mode, classic-BPF connection-id steering and pure control
  message encode/decode; `Socket.gro` and `Socket.drop_counter` say which extras the kernel gave; verified
  against the running kernel over loopback.
