// SPDX-License-Identifier: MIT

// The fastest-in-field side of `tools/bench.zig`: tokio-postgres, the Rust
// client the field measures against, timing `bench_work.zig`'s workloads on
// the same server as `pg` and libpq.
//
// Everything runs on ONE thread: a tokio current-thread runtime, the
// connection task spawned on it, the timing loop in `block_on`. So this
// thread's user-mode cycles are the client's whole work, as for the other
// two sides, and they are what is printed (the counter `benchkit` opens:
// perf_event_open, cycles, user mode only, scaled when multiplexed).
//
// tokio-postgres always asks for binary results; `bench.zig` runs its rows
// against this side with binary result formats too, so both read the same
// bytes from the server, and each value is taken as raw bytes (`Raw`, the
// borrowed slice `pg` hands out), not converted.
//
// usage: rust_bench <work dir> tokio_<workload>
// prints `name \t ns/op \t cycles/op \t count` (banner on stderr).

use bytes::Bytes;
use futures_util::{SinkExt, TryStreamExt};
use std::future::Future;
use std::hint::black_box;
use std::path::Path;
use std::pin::pin;
use std::process::exit;
use std::time::{Duration, Instant};
use tokio_postgres::types::{FromSql, ToSql, Type};
use tokio_postgres::{Client, Config, NoTls, Row, Statement};

// Keep in step with Cargo.toml (printed on the banner only).
const BANNER: &str = "tokio-postgres 0.7.18 (tokio 1.54.1, current-thread runtime)";

// Keep in step with tools/bench_work.zig.
const SESSION_SETUP: &str = "CREATE TEMP TABLE bench_ins (a int, b text); CREATE TEMP TABLE bench_copy (a int, b text, c int)";
const POINT_SQL: &str = "SELECT id, name, v FROM bench_pt WHERE id = $1";
const POINT_ID: i32 = 42;
const ROWS_SQL: &str = "SELECT i, 'row-' || i AS name, i * 2 AS v FROM generate_series(1, $1::int) i";
const INSERT_SQL: &str = "INSERT INTO bench_ins VALUES ($1, $2)";
static INSERT_A: i32 = 7;
static INSERT_B: &str = "seven";
const PIPELINE_N: usize = 10_000;
const COPY_ROWS: usize = 100_000;
const COPY_OUT_SQL: &str = "COPY (SELECT i, 'row-' || i, i * 2 FROM generate_series(1, 100000) i) TO STDOUT";
const COPY_IN_SQL: &str = "COPY bench_copy FROM STDIN WHERE false";

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("rust_bench: {msg}");
    exit(1)
}

/// A value's bytes as the server sent them, borrowed from the row.
struct Raw<'a>(&'a [u8]);

impl<'a> FromSql<'a> for Raw<'a> {
    fn from_sql(_: &Type, raw: &'a [u8]) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        Ok(Raw(raw))
    }
    fn accepts(_: &Type) -> bool {
        true
    }
}

fn value_bytes(row: &Row) -> u64 {
    let mut n = 0;
    for j in 0..row.len() {
        if let Some(Raw(b)) = row.get::<_, Option<Raw>>(j) {
            black_box(b);
            n += b.len() as u64;
        }
    }
    n
}

/// This thread's user-mode cycles (benchkit's `Cycles`): a perf event of
/// type HARDWARE, CPU_CYCLES, kernel and hypervisor excluded, read with the
/// enabled and running times so a multiplexed counter is scaled. A counter
/// that cannot be opened reads 0 (the bench then compares wall time).
struct Cycles(i32);

impl Cycles {
    fn open() -> Cycles {
        // struct perf_event_attr, PERF_ATTR_SIZE_VER0 (64 bytes), as u64
        // words (little-endian): type (u32) and size (u32), config,
        // sample_period, sample_type, read_format, the flag bits, ...
        let mut attr = [0u64; 8];
        attr[0] = 64u64 << 32; // type 0 = PERF_TYPE_HARDWARE, size 64
        attr[1] = 0; // PERF_COUNT_HW_CPU_CYCLES
        attr[4] = 1 | 2; // TOTAL_TIME_ENABLED | TOTAL_TIME_RUNNING
        attr[5] = (1 << 5) | (1 << 6); // exclude_kernel, exclude_hv
        let fd = unsafe {
            libc::syscall(
                libc::SYS_perf_event_open,
                attr.as_ptr(),
                0 as libc::pid_t,
                -1 as libc::c_int,
                -1 as libc::c_int,
                0 as libc::c_ulong,
            )
        };
        Cycles(if fd < 0 { -1 } else { fd as i32 })
    }

    fn read(&self) -> u64 {
        if self.0 < 0 {
            return 0;
        }
        let mut v = [0u64; 3];
        let n = unsafe { libc::read(self.0, v.as_mut_ptr() as *mut libc::c_void, 24) };
        if n != 24 {
            return 0;
        }
        let (count, enabled, running) = (v[0], v[1], v[2]);
        if running == 0 {
            0
        } else if running >= enabled {
            count
        } else {
            (count as u128 * enabled as u128 / running as u128) as u64
        }
    }
}

/// benchkit's `timeIt`: double the batch until it takes over 100 ms, then
/// the best of five batches (wall time and cycles each), per op.
async fn time_it<F, Fut>(cyc: &Cycles, mut f: F) -> (f64, f64, u64)
where
    F: FnMut() -> Fut,
    Fut: Future<Output = u64>,
{
    let mut n: u64 = 1;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            black_box(f().await);
        }
        if t.elapsed() > Duration::from_millis(100) {
            break;
        }
        n *= 2;
    }
    let mut best = Duration::MAX;
    let mut best_cycles = u64::MAX;
    let mut count = 0;
    for _ in 0..5 {
        let t = Instant::now();
        let c0 = cyc.read();
        for _ in 0..n {
            count = f().await;
            black_box(count);
        }
        best_cycles = best_cycles.min(cyc.read().saturating_sub(c0));
        best = best.min(t.elapsed());
    }
    (best.as_nanos() as f64 / n as f64, best_cycles as f64 / n as f64, count)
}

struct Ctx {
    client: Client,
    point: Statement,
    rows: Statement,
    ins: Statement,
    copy: Bytes,
    ends: Vec<usize>,
}

fn ok<T>(r: Result<T, tokio_postgres::Error>) -> T {
    r.unwrap_or_else(|e| die(e))
}

async fn once(ctx: &Ctx, op: &str) -> u64 {
    let c = &ctx.client;
    match op {
        "point_select" => {
            let params: [&(dyn ToSql + Sync); 1] = [&POINT_ID];
            let rows = ok(c.query_raw(&ctx.point, params.iter().copied()).await);
            let mut rows = pin!(rows);
            let mut n = 0;
            while let Some(row) = ok(rows.try_next().await) {
                n += value_bytes(&row);
            }
            n
        }
        "rows_10k_collect" | "rows_100k_collect" => {
            let count: i32 = if op == "rows_10k_collect" { 10_000 } else { 100_000 };
            let rows = ok(c.query(&ctx.rows, &[&count]).await);
            rows.iter().map(value_bytes).sum()
        }
        "rows_10k_stream" | "rows_100k_stream" => {
            let count: i32 = if op == "rows_10k_stream" { 10_000 } else { 100_000 };
            let params: [&(dyn ToSql + Sync); 1] = [&count];
            let rows = ok(c.query_raw(&ctx.rows, params.iter().copied()).await);
            let mut rows = pin!(rows);
            let mut n = 0;
            while let Some(row) = ok(rows.try_next().await) {
                n += value_bytes(&row);
            }
            n
        }
        "copy_out_100k" => {
            let s = ok(c.copy_out(COPY_OUT_SQL).await);
            let mut s = pin!(s);
            let mut n = 0;
            while let Some(b) = ok(s.try_next().await) {
                black_box(&b);
                n += b.len() as u64;
            }
            n
        }
        "copy_in_100k" => {
            let sink = ok(c.copy_in::<_, Bytes>(COPY_IN_SQL).await);
            let mut sink = pin!(sink);
            let mut n = 0;
            for i in 0..COPY_ROWS {
                let start = if i == 0 { 0 } else { ctx.ends[i - 1] };
                let line = ctx.copy.slice(start..ctx.ends[i]);
                n += line.len() as u64;
                ok(sink.feed(line).await);
            }
            ok(sink.as_mut().finish().await);
            n
        }
        "pipeline_insert_10k" => {
            // Polled together, the executes are pipelined by the client.
            let params: [&(dyn ToSql + Sync); 2] = [&INSERT_A, &INSERT_B];
            let futs: Vec<_> = (0..PIPELINE_N).map(|_| c.execute(&ctx.ins, &params)).collect();
            ok(futures_util::future::try_join_all(futs).await).len() as u64
        }
        _ => {
            eprintln!("rust_bench: unknown workload {op}");
            exit(2);
        }
    }
}

fn copy_data() -> (Bytes, Vec<usize>) {
    let mut s = String::new();
    let mut ends = Vec::with_capacity(COPY_ROWS);
    for i in 0..COPY_ROWS {
        s.push_str(&format!("{}\trow-{}\t{}\n", i, i, i * 2));
        ends.push(s.len());
    }
    (Bytes::from(s), ends)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: rust_bench <work dir> tokio_<workload>");
        exit(2);
    }
    let name = args[2].clone();
    let Some(op) = name.strip_prefix("tokio_").map(str::to_string) else {
        eprintln!("rust_bench: workload must be tokio_<workload>: {name}");
        exit(2);
    };
    let ci = std::fs::read_to_string(Path::new(&args[1]).join("conninfo")).unwrap_or_else(|e| die(e));
    // libpq keywords tokio-postgres does not take.
    let ci: Vec<&str> = ci.split_whitespace().filter(|kv| !kv.starts_with("gssencmode=")).collect();
    let cfg: Config = ci.join(" ").parse().unwrap_or_else(|e| die(e));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .build()
        .unwrap_or_else(|e| die(e));
    let (ns, cycles, count) = rt.block_on(async move {
        let (client, conn) = ok(cfg.connect(NoTls).await);
        tokio::spawn(async move {
            if let Err(e) = conn.await {
                die(e);
            }
        });
        ok(client.batch_execute(SESSION_SETUP).await);
        let (copy, ends) = copy_data();
        let ctx = Ctx {
            point: ok(client.prepare(POINT_SQL).await),
            rows: ok(client.prepare(ROWS_SQL).await),
            ins: ok(client.prepare(INSERT_SQL).await),
            client,
            copy,
            ends,
        };
        let cyc = Cycles::open();
        time_it(&cyc, || once(&ctx, &op)).await
    });
    eprintln!("{BANNER}");
    println!("{name}\t{ns:.3}\t{cycles:.3}\t{count}");
}
