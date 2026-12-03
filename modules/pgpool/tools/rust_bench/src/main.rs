// SPDX-License-Identifier: MIT

// The Rust reference side of `tools/bench.zig`: the two usual Rust pools over
// tokio-postgres, `deadpool-postgres` and `bb8-postgres`. It twins
// `tools/go_bench/main.go`: it reads the connection string `bench.zig` wrote
// into the work directory (`conninfo`), makes a pool of 4 connections, warms
// all four, and times one workload:
//   acquire_release  get + drop on one task
//   contended        8 tasks, 500 get + drop each, over the 4 connections
//                    (one operation is the whole run, 4000 loans)
//   exec             `SELECT $1::int4` with one parameter, rows discarded
// then prints `name \t ns/op \t count` (banner on stderr). The workload
// argument names the pool as a prefix: `deadpool_<w>`, `bb8_<w>` (idle
// connections are not tested on check-out, like pgx and deadpool's default
// `Fast` recycling) or `bb8chk_<w>` (bb8's own default, `test_on_check_out`,
// an empty simple query per check-out). The printed name is the argument.
//
// Everything runs on a tokio multi-thread runtime with 2 worker threads, the
// whole timing loop inside a spawned task.
//
// usage: rust_bench <work dir> <pool>_<workload>

use std::future::Future;
use std::hint::black_box;
use std::path::Path;
use std::process::exit;
use std::time::{Duration, Instant};
use tokio_postgres::{Config, NoTls};

const POOL_SIZE: usize = 4;
const WORKERS: usize = 8;
const PER_TASK: usize = 500;
const SQL: &str = "SELECT $1::int4";

// Keep in step with Cargo.toml (printed on the banner only).
const BANNER: &str = "deadpool-postgres 0.15.0 / bb8-postgres 0.9.0 (bb8 0.9.1) over tokio-postgres 0.7.18, tokio 1.54.1, 2 workers";

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    exit(1)
}

async fn time_it<F, Fut>(mut f: F) -> (f64, u64)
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
    let mut count = 0;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..n {
            count = f().await;
        }
        let d = t.elapsed();
        if d < best {
            best = d;
        }
    }
    (best.as_nanos() as f64 / n as f64, count)
}

trait Bench: Clone + Send + Sync + 'static {
    /// Get a connection and give it back.
    fn acquire_release(&self) -> impl Future<Output = ()> + Send;
    /// One round trip of `SELECT $1::int4`.
    fn exec(&self) -> impl Future<Output = ()> + Send;
    /// All four connections open and idle before the timing.
    fn warm(&self) -> impl Future<Output = ()> + Send;
}

#[derive(Clone)]
struct Deadpool(deadpool_postgres::Pool);

impl Bench for Deadpool {
    async fn acquire_release(&self) {
        match self.0.get().await {
            Ok(c) => drop(c),
            Err(e) => die(e),
        }
    }

    async fn exec(&self) {
        let c = self.0.get().await.unwrap_or_else(|e| die(e));
        // deadpool's per-connection statement cache, as pgxpool caches the
        // prepared statement.
        let st = c.prepare_cached(SQL).await.unwrap_or_else(|e| die(e));
        c.execute(&st, &[&1i32]).await.unwrap_or_else(|e| die(e));
    }

    async fn warm(&self) {
        let mut held = Vec::new();
        for _ in 0..POOL_SIZE {
            held.push(self.0.get().await.unwrap_or_else(|e| die(e)));
        }
    }
}

#[derive(Clone)]
struct Bb8(bb8::Pool<bb8_postgres::PostgresConnectionManager<NoTls>>);

impl Bench for Bb8 {
    async fn acquire_release(&self) {
        match self.0.get().await {
            Ok(c) => drop(c),
            Err(e) => die(e),
        }
    }

    async fn exec(&self) {
        let c = self.0.get().await.unwrap_or_else(|e| die(e));
        // bb8 has no statement cache: tokio-postgres prepares per call.
        c.execute(SQL, &[&1i32]).await.unwrap_or_else(|e| die(e));
    }

    async fn warm(&self) {
        let mut held = Vec::new();
        for _ in 0..POOL_SIZE {
            held.push(self.0.get().await.unwrap_or_else(|e| die(e)));
        }
    }
}

async fn drive<B: Bench>(b: B, op: &str) -> (f64, u64) {
    b.warm().await;
    match op {
        "acquire_release" => {
            let b = &b;
            time_it(|| async move {
                b.acquire_release().await;
                1
            })
            .await
        }
        "contended" => {
            let b = &b;
            time_it(|| async move {
                let mut tasks = Vec::with_capacity(WORKERS);
                for _ in 0..WORKERS {
                    let b = b.clone();
                    tasks.push(tokio::spawn(async move {
                        for _ in 0..PER_TASK {
                            b.acquire_release().await;
                        }
                    }));
                }
                for t in tasks {
                    t.await.unwrap_or_else(|e| die(e));
                }
                (WORKERS * PER_TASK) as u64
            })
            .await
        }
        "exec" => {
            let b = &b;
            time_it(|| async move {
                b.exec().await;
                1
            })
            .await
        }
        _ => {
            eprintln!("unknown workload {op}");
            exit(2);
        }
    }
}

async fn run(cfg: Config, pool: &str, op: String) -> (f64, u64) {
    match pool {
        "deadpool" => {
            let mgr = deadpool_postgres::Manager::new(cfg, NoTls);
            let p = deadpool_postgres::Pool::builder(mgr)
                .max_size(POOL_SIZE)
                .build()
                .unwrap_or_else(|e| die(e));
            drive(Deadpool(p), &op).await
        }
        "bb8" | "bb8chk" => {
            let mgr = bb8_postgres::PostgresConnectionManager::new(cfg, NoTls);
            let p = bb8::Pool::builder()
                .max_size(POOL_SIZE as u32)
                .test_on_check_out(pool == "bb8chk")
                .build(mgr)
                .await
                .unwrap_or_else(|e| die(e));
            drive(Bb8(p), &op).await
        }
        _ => {
            eprintln!("unknown pool {pool} (deadpool, bb8, bb8chk)");
            exit(2);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: rust_bench <work dir> <pool>_<workload>");
        exit(2);
    }
    let dir = Path::new(&args[1]);
    let name = args[2].clone();
    let Some((pool, op)) = name.split_once('_') else {
        eprintln!("workload must be <pool>_<workload>: {name}");
        exit(2);
    };
    let (pool, op) = (pool.to_string(), op.to_string());
    let ci = std::fs::read_to_string(dir.join("conninfo")).unwrap_or_else(|e| die(e));
    let cfg: Config = ci.trim().parse().unwrap_or_else(|e| die(e));
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap_or_else(|e| die(e));
    // The timing loop runs as a task on the workers, not on this thread.
    let (ns, count) = rt.block_on(async move {
        tokio::spawn(async move { run(cfg, &pool, op).await })
            .await
            .unwrap_or_else(|e| die(e))
    });
    eprintln!("{BANNER}");
    println!("{name}\t{ns:.3}\t{count}");
}
