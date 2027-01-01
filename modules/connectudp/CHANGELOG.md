# `connectudp` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — **NO CONSUMER-VISIBLE CHANGE:** unit tests inside `proxy.zig` for the thread that the tunnels over
  HTTP/2 share (events of a place that is used again, the idle time, a thread that sleeps, a stop beside a handler).
- **2027-01-01** — The proxy serves tunnels over HTTP/2 (an extended CONNECT to an `http.Server` with
  `h2_connect_protocols = &.{connectudp.token}` and an `h2_dispatcher`), in capsules on the stream. New `Proxy.start`
  and `Proxy.stop`: one thread for the sockets of all tunnels over HTTP/2, which then hold no handler and no thread
  of their own; `serve` returns as soon as such a tunnel is open. What a client has no room for is dropped there, and
  a client that takes nothing is ended by the idle time only. The dispatcher's tasks have to be threads, not fibers.
  Without `start`, and over HTTP/1.1 and HTTP/3, nothing changes.
- **2026-12-31** — The answers to the first review, before the first merge. **Proxy:** `Options.stall_ms` (10 s):
  over HTTP/1.1 a client that takes nothing of a capsule for that long loses its tunnel (it held it for as long as
  it kept its connection), counted in the new `Stats.ended_stalled`; the system's lookup no longer waits for ever
  on a name with more addresses than its queue holds (the queue is emptied while the lookup runs, which needs an
  `Io` with concurrency); a router's "fragmentation needed" no longer ends a tunnel; the idle time runs from the
  last payload that passed, so datagrams that are all dropped no longer keep a tunnel; `Policy.own_host` (false):
  an address the host has itself is refused whatever the policy allows, with 403; 168.63.129.16 is not public; a
  request with `Content-Length`, `Content-Type` or `Transfer-Encoding` is answered 400; a DATAGRAM capsule longer
  than the buffer is judged by its Context ID (`frame.kind`): a UDP payload over 65527 octets resets the stream at
  65528 exactly, and a long capsule of another Context ID is skipped where it used to reset; a stream the proxy
  cut itself is no longer reported as `Truncated`; `Options.name` has to begin with a letter or `*`.
  **Client:** a 101 is taken only with `Upgrade: connect-udp` and `upgrade` in `Connection`, and no answer that
  says it has content (`error.MalformedResponse`); a capsule too long for the buffer is `BufferTooSmall` only when
  it is a UDP payload, `Malformed` when that payload is longer than UDP has, and skipped otherwise; `send` in a
  tunnel of QUIC datagrams no longer puts 64 KiB on the caller's stack for a payload of usual size.

- **2026-12-31** — New module: CONNECT-UDP (RFC 9298), a UDP tunnel through an HTTP server. `Proxy.serve` is one
  call from a handler of `http.Server` (HTTP/1.1) or `http3.Server`: it reads the target out of the request by a URI
  Template, resolves a name before the answer, asks a policy about each address (the default lets a tunnel go to the
  public Internet only), opens a connected socket and carries payloads until the client ends the request, the target
  proves unreachable or nothing passed for two minutes; refusals carry `Proxy-Status`. `connect` is the client
  through `http.Client`, with `Tunnel.send` and `receive`. Payloads are QUIC datagrams when both sides of an HTTP/3
  connection have them, DATAGRAM capsules on the stream otherwise. Verified against masque-go v0.7.0 in both
  directions (`zig build interop-connectudp`).
