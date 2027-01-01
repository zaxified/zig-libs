# connectip tools

Nothing here is compiled into the module or its tests.

- `interop.zig` — both sides of the module against quic-go's CONNECT-IP, over the loopback, without an interface:
  `zig build interop-connectip -- [client | proxy]` (both without an argument). The network behind either proxy is a
  piece of program that sends each packet back with its addresses, and the ports of UDP, in each other's place.
  - `client` is `connectip.connect` through `http3.Client` to connect-ip-go's proxy. It reads the proxy's
    ADDRESS_ASSIGN and ROUTE_ADVERTISEMENT (two addresses, three routes, both families) and compares them; sends UDP
    packets of both families and compares each answer octet by octet (the proxy takes a hop and writes the IPv4
    checksum anew); sends a packet from an address it was not given and one of a protocol its route is not for, which
    must not come back; asks for two more addresses (ADDRESS_REQUEST), of which the proxy grants one and refuses
    one, and sends from the new one.
  - `proxy` is connect-ip-go's client to `connectip.Proxy` behind `http3.Server`, with `Hops.take`. The Go program
    checks the addresses it is told and its routes field by field, the packets that come back (two hops poorer: its
    own as a packet goes into the tunnel, ours as the answer does) to an address of each route, and the answer to
    its own ADDRESS_REQUEST, then asks for protocol 300 and expects a 400; this program then checks the proxy's
    counts. connect-ip-go holds its own packets against its addresses and routes before it sends, so what our
    proxy drops is not seen in this case: `src/tunnel_test.zig` has every drop.

  It needs `openssl` on the path (a certificate for the loopback, made into `.zig-cache/interop-connectip/`) and the
  Go program below.
- `connectipgo/` — the peer: connect-ip-go v0.9.0 (MIT) over quic-go v0.67.0 (MIT), versions and hashes in `go.mod`
  and `go.sum`. Driven, not vendored: Go fetches it at the first build, which needs the network once.

      (cd modules/connectip/tools/connectipgo && go build -o "$OLDPWD/.zig-cache/interop-connectip/connectipgo" .)

  `connectipgo proxy CERT KEY` serves `https://localhost:PORT/vpn` (connect-ip-go takes no template with
  variables), prints `port PORT` and stays until its standard input ends. `connectipgo client PROXY_HOST:PORT` asks
  the proxy at the default template of RFC 9484 with `*` for both variables, and prints `ok`, its two addresses, the
  count of routes and the status of the refusal.

A run that proves the program can fail: write Context ID 1 in `client.zig`'s `wrap` and `proxy.zig`'s `fromDevice`,
and both cases are red (`FAIL client: Timeout`, `FAIL proxy: PeerFailed`, the second after the Go program's own
limit of 40 s).
