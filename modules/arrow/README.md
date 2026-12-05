# arrow

Apache Arrow IPC — the stream and file (Feather v2) formats — for `dataframe.Frame`.

**Status:** stream and file format for every `dataframe` column type except `boxed` storage, ZSTD and LZ4_FRAME body
compression both ways (`WriteOptions.compression = .zstd` / `.lz4`), schema / field / footer key/value metadata both
ways (`ReadOptions.metadata`, `WriteOptions.*_metadata`), column projection on read (`ReadOptions.columns`),
`ReadOptions.lossy` for values `dataframe` cannot hold; anchored on the apache/arrow-testing golden files; fuzz driver
(`ARROW_FUZZ`). The IPC reader and writer had a no-panic sweep and an independent second review (the card's Hardening line); against pyarrow the writer is read back by it (`zig build interop-arrow`) and this module is 9-13x slower on a 1 M-row table (`zig build bench-arrow`).

## Not provided

No zero-copy or memory-mapped read (the reader copies every buffer into `dataframe`'s storage), the file format has no incremental reader
or writer (`StreamWriter` / `StreamReader` do the stream format batch by batch over `std.Io`), no C data interface, Flight,
tensors or compute kernels. Interval and Union are refused (`Unsupported`); RunEndEncoded, the view types and Map are
read as the plain columns they encode (Map as a list of its entries struct) and never written; LZ4 is written at its
fast levels only. See SPEC.md *What is deliberately not done* and *Backlog / deferred*.

Provenance: written from the Arrow columnar format specification (arrow.apache.org/docs/format) and the
FlatBuffers binary format description; no Arrow or FlatBuffers source was ported (Arrow C++ and arrow-rs were
read for behaviour choices only, each cited in SPEC.md). `src/testdata/` reproduces apache/arrow-testing golden
files (Apache-2.0 data) — see `NOTICE`.
