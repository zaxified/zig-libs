# `metrics` verification instruments

Differential oracles, run by hand; its answers are frozen in
`src/go_oracle_vectors.zig` and replayed by `src/go_oracle_test.zig` in the module's
own lane, with no Go (`CONVENTIONS.md` §9).

| tool | role |
|---|---|
| `interop.zig` | `zig build interop-metrics`: has `go_oracle` generate the scripts, runs each on a `metrics.Registry`, records `writeText`, has `go_oracle` judge, and writes (or with `--check` compares) the vectors. |
| `go_process_oracle/` | `go run . <pid>` (`GOPROXY=off`): client_golang's process collector on one pid. `zig build interop-metrics -- --phase process` runs it and `ProcessCollector` on the same sleeping child and compares line by line (live, nothing frozen). |
| `go_oracle/` `register` | `go run . register ../../src/go_register_vectors.zig` (in `go_oracle/`, `GOPROXY=off`): registration sequences on client_golang v1.24.1 + legacy name rules; see `register.go`. |
| `go_oracle/` | Go: `gen` (seeded operation scripts plus three crafted ones) and `judge` (the same operations on client_golang v1.24.1; our text parsed by prometheus/common v0.71.0 expfmt and scraped by Prometheus v0.315.0 model/textparse; families compared). |
| `go_fast_bench/`, `rust_fast_bench/` | The fastest-in-the-field side of `zig build bench-metrics` (skipped with `BENCH_FAST=0`): VictoriaMetrics/metrics v1.44.1 (Go, `go.sum`) and prometheus-client 0.25.1 (Rust, `Cargo.lock`, built offline with `cargo --locked`) on counter_inc, observe, counter_vec, scrape, each in its own idiom; scrape compares sample-line counts. Source of the card's `fastest`. Both swept before the first build (2026-10-25): no cgo/exec/net in the paths used; client_rust is `forbid(unsafe_code)`, its build.rs is inert without the protobuf features. |
| `go_field_probe/` | The correctness lead (`**Ahead:**`): six scrape-decided rows run on client_golang v1.24.1 and VictoriaMetrics v1.44.1, plus client_rust's expositions (`rust_fast_bench <dir> probe`) and this module's (`METRICS_LEAD_OUT=<dir> scripts/modtest metrics`), each judged by Prometheus model/textparse v0.315.0. `go run . <dir>` in its directory, `GOPROXY=off`. Its result is pinned by `src/lead_test.zig`. |
| `karlseguin_oracle/` | The Zig-field oracle: `main.zig` is the foreign side, built by hand against a reviewed checkout of karlseguin/metrics.zig (MIT, commit `3676413b54c8`, no dependencies, no build steps of its own used): `zig build-exe -OReleaseSafe --dep metrics -Mroot=tools/karlseguin_oracle/main.zig -Mmetrics=<checkout>/src/metrics.zig`, its stdout frozen as `src/testdata/karlseguin_exposition.txt` and replayed by `src/karlseguin_oracle_test.zig` (samples compared after parsing, not bytes). |
| `bench.zig` + `go_bench/` | `zig build bench-metrics`: comparative benchmark against prometheus/client_golang v1.24.1, the source of the maturity card's `**Performance:**` line (CONVENTIONS.md §9 kind 3). `counter_inc`, `observe`, `counter_vec` (`Registry.counter(...).inc()` vs `WithLabelValues(...).Inc()`), `scrape` (`writeText` vs `promhttp.HandlerFor`, byte sums must agree) and `serve_plain`/`serve_metrics` (request-metrics middleware vs promhttp instrumentation; verdict net of the plain stack). Counts must agree or the run fails. Needs the same module cache as `go_oracle`. Not run by any lane. 2026-10-10, x86-64 (provisional): worst counter_vec 1.69, best serve net 0.05. |

```bash
zig build interop-metrics              # re-take, write src/go_oracle_vectors.zig
zig build interop-metrics -- --check   # re-take, compare with the committed file
```

Needs `go` with those modules in its cache; the driver sets `GOPROXY=off`, so no
network. `go_oracle/go.sum` pins them.

**What the replay holds** (2026-10-05): 163 scripts; every exposition equal, as
families, to what client_golang gathered after the same operations, and scraped by
textparse without error into the same samples. Class EMPTY_BUCKETS (21): an empty
bucket list, which client_golang replaces with DefBuckets and this module keeps as
`+Inf` only, is compared without buckets. A mutated exposition (one sample changed,
one series duplicated) is caught — by expfmt and by textparse respectively.
