# rust_bench (pgpool)

Rust reference side of `../bench.zig`: `deadpool-postgres` and `bb8-postgres`
over `tokio-postgres`. Twin of `../go_bench/main.go`.

    rust_bench <work dir> <pool>_<workload>

`<pool>` is `deadpool`, `bb8` or `bb8chk`; `<workload>` is `acquire_release`,
`contended` or `exec` (e.g. `deadpool_contended`). The printed name is the
argument as given; the count is 1 (4000 for `contended`), as on the Go side.
Connection string from `<work dir>/conninfo`.

- Pool of 4, all four connections opened and idle before timing.
- `contended`: 8 tasks x 500 get+drop, one operation is the whole run.
- `exec`: `SELECT $1::int4` with one parameter, rows discarded. deadpool uses
  its per-connection statement cache (`prepare_cached`, like pgxpool); bb8 has
  no statement cache, so tokio-postgres prepares on every call (an extra round
  trip) - read `bb8_exec` with that in mind.
- `deadpool`: default recycling (`Fast`, no query on check-out).
  `bb8`: `test_on_check_out(false)` (no query on check-out), the closest to
  pgx and deadpool. `bb8chk`: bb8's own default (`test_on_check_out(true)`,
  an empty simple query per check-out).
- tokio multi-thread runtime, 2 worker threads; the timing loop runs as a
  task on the workers.

Pinned exactly in `Cargo.toml` (`Cargo.lock` committed). Build with
`cargo build --release --offline` through `hw run`. Not part of any workspace.
