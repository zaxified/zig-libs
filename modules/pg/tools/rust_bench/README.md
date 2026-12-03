# rust_bench (pg)

The fastest-in-field side of `../bench.zig`: tokio-postgres timing the
workloads of `../bench_work.zig` against the bench's own server.

    rust_bench <work dir> tokio_<workload>

`<workload>` is one of `point_select`, `rows_10k_collect`,
`rows_100k_collect`, `rows_10k_stream`, `rows_100k_stream`,
`copy_out_100k`, `copy_in_100k`, `pipeline_insert_10k` (no connect row: TLS
would need another crate of its own review). Connection string from
`<work dir>/conninfo` (libpq keywords tokio-postgres does not take are
dropped). Prints `name \t ns/op \t cycles/op \t count`, the banner on stderr.

- tokio current-thread runtime: the connection task and the timing loop run
  on one thread, so that thread's user-mode cycles (a perf event, scaled when
  multiplexed, as `benchkit.Cycles`) are the client's whole work, as for `pg`
  and libpq.
- Rows: tokio-postgres reads results in binary; each value is taken as its
  raw bytes (a borrowed slice, as `pg` hands them out), not converted. The
  bench runs our side's "(tokio)" rows with binary result formats too, so the
  counts (value bytes) agree.
- `*_collect`: `Client::query` (a `Vec<Row>`); `*_stream` and
  `point_select`: `Client::query_raw` read row by row.
- `pipeline_insert_10k`: 10,000 `execute` futures polled together
  (`try_join_all`), which tokio-postgres pipelines with a Sync per call.
- COPY: `copy_out` read to the end; `copy_in` fed one line per item from one
  shared buffer (`Bytes::slice`, no copy).

Pinned exactly in `Cargo.toml` (`Cargo.lock` committed): the same crate
versions as `modules/pgpool/tools/rust_bench`, whose build scripts and
proc-macros were reviewed before the first build. Build with
`cargo build --release --offline --locked` through `hw run`. Not part of any
workspace.
