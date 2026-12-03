# rust_bench (pgtypes)

Rust reference side of `../bench.zig`: rust-postgres `postgres-types`
(`FromSql` / `ToSql`) with `rust_decimal` (numeric) and `chrono`
(timestamptz, date). Twin of `../go_bench/main.go`.

    rust_bench <work dir> <workload>

Reads `<work dir>/<workload>.bin` as the Go side does and prints
`name \t ns/op \t count` (banner on stderr). Workloads: `scan_scalars`,
`scan_text`, `scan_numeric`, `scan_array`, `bind`. The counts are the same
checksums as the Go side.

`scan_time` prints nothing: it mixes timestamptz, date and **interval**, and
postgres-types has no `interval` codec (the field decodes it by hand), so
there is no Rust equivalent of the workload.

Dependencies are pinned exactly in `Cargo.toml` (`Cargo.lock` committed).
Build offline after the crates were fetched and their build scripts and
proc-macros read (2026-12-03; read them again whenever `Cargo.lock` changes):
`cargo build --release --offline`
through `hw run`. Not part of any workspace (`[workspace]` in the manifest).
