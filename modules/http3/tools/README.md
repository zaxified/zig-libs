# http3 tools

Nothing here is compiled into the module or its tests.

- `go_vectors/` — writes `src/testdata/quicgo_vectors.txt`, the octets quic-go's HTTP/3 client and
  server put on their control and request streams:
  `cd go_vectors && go run . > ../../src/testdata/quicgo_vectors.txt`. quic-go is MIT. The octets
  hold a port of the loopback address and differ from run to run.
- `interop.zig` — `http3.Server` against clients of others: `zig build interop-http3 -- [case… | -list]`. Its head says
  what it needs and how to get it.
- `h3go/` — quic-go's HTTP/3 client (MIT, version and hashes in `go.sum`), started by `interop.zig` once for each case.
