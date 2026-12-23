# qpack tools

Nothing here is compiled into the module or its tests.

- `gen_tables.py` — regenerates `src/static_table.zig` and
  `src/huffman_table.zig` from the RFC texts; `--check` verifies the committed
  files (see its header).
- `go_vectors/` — writes `src/testdata/coder_vectors.txt` (Huffman verdicts of
  golang.org/x/net/http2/hpack, prefix integers from RFC 7541 5.1):
  `cd go_vectors && go run . > ../../src/testdata/coder_vectors.txt`.
- `interop.zig` — `zig build interop-qpack`: decodes what other encoders wrote
  (the QPACK interop corpus) and has a foreign decoder read ours.

      git clone https://github.com/qpackers/qifs            # MIT, not vendored
      git clone https://github.com/litespeedtech/ls-qpack   # MIT
      cmake -S ls-qpack -B lsbuild -DCMAKE_BUILD_TYPE=Release \
            -DCMAKE_POLICY_VERSION_MINIMUM=3.5
      cmake --build lsbuild
      zig build interop-qpack -- --qifs qifs --decoder lsbuild/bin/interop-decode

  Run on 2026-12-23 (ls-qpack and qifs at their heads of that day): 528 files of
  six other encoders (f5, ls-qpack, nghttp3, proxygen, qthingey, quinn) at
  every table size, blocked limit and acknowledgment mode decode to the source
  fields, and ls-qpack decodes 112 files of ours; no mismatch.
- `bench.zig`, `c_bench/` — `zig build bench-qpack`, the two checkouts above named
  by environment: `LSQPACK_DIR=ls-qpack QIFS_DIR=qifs zig build bench-qpack`.
  ls-qpack is compiled from its sources.
