# http3 tools

Nothing here is compiled into the module or its tests.

- `go_vectors/` — writes `src/testdata/quicgo_vectors.txt`, the octets quic-go's HTTP/3 client and
  server put on their control and request streams:
  `cd go_vectors && go run . > ../../src/testdata/quicgo_vectors.txt`. quic-go is MIT. The octets
  hold a port of the loopback address and differ from run to run.
- `interop.zig` — `http3.Server` against clients of others: `zig build interop-http3 -- [case… | -list]`. Its head says
  what it needs and how to get it.
- `interop_client.zig` — `http3.Client` behind `http.Client` against servers of others: `zig build interop-http3-client --
  [case… | -list]`. Its head says the same.
- `h3spec.zig` — h3spec 0.1.15 (BSD-3, the release binary, pinned by SHA-256) against `http3.Server`:
  `zig build interop-h3spec [-- --match <text>]`. Its head says how to get it.
- `h3go/` — quic-go's HTTP/3 (MIT, version and hashes in `go.sum`), started once for each case: a client by `interop.zig`,
  a server (`server.go`) by `interop_client.zig`.

## The bench

`bench.zig` + `c_bench/` (`zig build bench-http3`): the server side of `Session` and `ServerConnection` against nghttp3,
over a transport in memory. `peers.sh` fetches the reference. The header of `bench.zig` says what each side does.
