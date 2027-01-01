# connectudp tools

Nothing here is compiled into the module or its tests.

- `interop.zig` — both sides of the module against quic-go's CONNECT-UDP, over the loopback:
  `zig build interop-connectudp -- [client | proxy | h2 | h2-held]` (all without an argument). `client` is
  `connectudp.connect` through `http3.Client` to masque-go's proxy; `proxy` is masque-go's client to
  `connectudp.Proxy` behind `http3.Server`; `h2` and `h2-held` are an HTTP/2 client of Go's to `connectudp.Proxy`
  behind `http.Server`, without `Proxy.start` and after it. Each sends three payloads through a UDP echo of the
  program's own and has them back; all but `client` then ask for a target the policy refuses and expect a 403, and
  check the proxy's counts. It needs `openssl` on the path (a certificate for the loopback, made once into
  `.zig-cache/interop-connectudp/`) and the Go program below.
- `masquego/` — the peer: masque-go v0.7.0 (MIT) over quic-go v0.67.0 (MIT), versions and hashes in `go.mod` and
  `go.sum`. Driven, not vendored: Go fetches it at the first build, which needs the network once.

      (cd modules/connectudp/tools/masquego && go build -o "$OLDPWD/.zig-cache/interop-connectudp/masquego" .)

  `masquego proxy CERT KEY` serves `https://localhost:PORT/masque?h={target_host}&p={target_port}`, prints
  `port PORT` and stays until its standard input ends. `masquego client PROXY_HOST:PORT TARGET REFUSED` asks the
  proxy, at the default template of RFC 9298, for a tunnel to `TARGET`, sends the three payloads and compares what
  comes back, then asks for `REFUSED` and prints `ok STATUS` with the status of that refusal. `masquego client-h2`
  does the same over HTTP/2 (`over_h2.go`), which masque-go has no code for: the extended CONNECT is that of
  golang.org/x/net v0.64.0 (BSD-3-Clause), the capsules are written and read by quic-go.

A run that proves the program can fail: write Context ID 1 in `frame.wrap` and in `proxy.zig`'s `toClient` and
`capsuleOf`, and every case is red (`FAIL client: Timeout`, the others `PeerFailed`).
