# http3 tools

Nothing here is compiled into the module or its tests.

- `go_vectors/` — writes `src/testdata/quicgo_vectors.txt`, the octets quic-go's HTTP/3 client and
  server put on their control and request streams:
  `cd go_vectors && go run . > ../../src/testdata/quicgo_vectors.txt`. quic-go is MIT. The octets
  hold a port of the loopback address and differ from run to run.
