# `connectudp` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-31** — New module: CONNECT-UDP (RFC 9298), a UDP tunnel through an HTTP server. `Proxy.serve` is one
  call from a handler of `http.Server` (HTTP/1.1) or `http3.Server`: it reads the target out of the request by a URI
  Template, resolves a name before the answer, asks a policy about each address (the default lets a tunnel go to the
  public Internet only), opens a connected socket and carries payloads until the client ends the request, the target
  proves unreachable or nothing passed for two minutes; refusals carry `Proxy-Status`. `connect` is the client
  through `http.Client`, with `Tunnel.send` and `receive`. Payloads are QUIC datagrams when both sides of an HTTP/3
  connection have them, DATAGRAM capsules on the stream otherwise. Verified against masque-go v0.7.0 in both
  directions (`zig build interop-connectudp`).
