# `connectip` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2027-01-01** — New module: CONNECT-IP (RFC 9484), an IP tunnel through an HTTP server. `Proxy.serve` is one call
  from a handler of `http.Server` (HTTP/1.1) or `http3.Server`: it reads the scope out of the request by a URI
  Template, gives the client one address of each pool (or the handler's), says where it routes to, and forwards
  packets between the client and one device for all tunnels; a packet passes only from an assigned source to a
  routed destination inside the request's scope, and refusals carry `Proxy-Status`. `connect` is the client through
  `http.Client`, with `Tunnel.send`, `receive` and `next` (ADDRESS_ASSIGN, ROUTE_ADVERTISEMENT, ADDRESS_REQUEST);
  `Link` runs a tunnel on a device; `Tun` is a TUN interface of Linux and `Routing` puts a tunnel's addresses and
  routes on it through `netlink`. Packets are QUIC datagrams when both sides of an HTTP/3 connection have them,
  DATAGRAM capsules on the stream otherwise. Verified against connect-ip-go v0.9.0 in both directions
  (`zig build interop-connectip`). The fuzz driver found one defect before the first merge: an IPv6 packet whose
  ninth extension header was a later fragment passed the limit of eight.
