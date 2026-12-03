// SPDX-License-Identifier: MIT

// The Rust reference side of `tools/bench.zig`: rust-postgres `postgres-types`
// (`FromSql` / `ToSql`, the codecs under tokio-postgres and postgres), with
// `rust_decimal` for numeric and `chrono` for timestamptz/date, the field's
// usual choices. It twins `tools/go_bench/main.go`: it reads the binary values
// `bench.zig` wrote into the work directory (`<workload>.bin`, a u32
// big-endian length before each value), decodes them with `FromSql` or encodes
// them with `ToSql`, and prints `name \t ns/op \t count` (banner on stderr).
//
// `scan_time` prints nothing: it carries an interval column and
// postgres-types has no `interval` codec (see README.md).
//
// usage: rust_bench <work dir> <workload>

use bytes::BytesMut;
use chrono::{DateTime, Utc};
use postgres_types::{FromSql, ToSql, Type};
use rust_decimal::Decimal;
use std::hint::black_box;
use std::path::Path;
use std::process::exit;
use std::time::{Duration, Instant};
use uuid::Uuid;

// Keep in step with Cargo.toml (printed on the banner only).
const BANNER: &str = "rust-postgres postgres-types 0.2.14 (rust_decimal 1.43.0, chrono 0.4.45)";

fn time_it<F: FnMut() -> u64>(mut f: F) -> (f64, u64) {
    let mut n: u64 = 1;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            black_box(f());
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
            count = f();
        }
        let d = t.elapsed();
        if d < best {
            best = d;
        }
    }
    (best.as_nanos() as f64 / n as f64, count)
}

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("{msg}");
    exit(1)
}

/// Reads `<dir>/<name>.bin`: a sequence of [u32 big-endian length][bytes]. The
/// file is leaked: the values live for the whole run.
fn values(dir: &Path, name: &str) -> Vec<&'static [u8]> {
    let b: &'static [u8] = match std::fs::read(dir.join(format!("{name}.bin"))) {
        Ok(v) => Box::leak(v.into_boxed_slice()),
        Err(e) => die(e),
    };
    let mut out = Vec::new();
    let mut rest = b;
    while !rest.is_empty() {
        let n = u32::from_be_bytes(rest[..4].try_into().unwrap()) as usize;
        out.push(&rest[4..4 + n]);
        rest = &rest[4 + n..];
    }
    out
}

fn dec<'a, T: FromSql<'a>>(ty: &Type, raw: &'a [u8]) -> T {
    match T::from_sql(ty, raw) {
        Ok(v) => v,
        Err(e) => die(e),
    }
}

fn enc<T: ToSql>(v: &T, ty: &Type, buf: &mut BytesMut) {
    if let Err(e) = v.to_sql(ty, buf) {
        die(e)
    }
}

struct Row {
    a: i32,
    b: i64,
    c: f64,
    s: String,
    n: Decimal,
    ts: DateTime<Utc>,
    u: Uuid,
    arr: Vec<i32>,
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: rust_bench <work dir> <workload>");
        exit(2);
    }
    let dir = Path::new(&args[1]);
    let name = args[2].as_str();
    // `value_<w>` is `bench.zig`'s name for the same work compared at the
    // codec level (`map.column` / `map.encodeAs` on its side): the same
    // program, the scan workload's input.
    let key: &str = match name.strip_prefix("value_") {
        Some("bind") => "bind",
        Some(k) => Box::leak(format!("scan_{k}").into_boxed_str()),
        None => name,
    };
    eprintln!("{BANNER}");

    let mut f: Box<dyn FnMut() -> u64> = match key {
        "scan_scalars" => {
            let v = values(dir, key);
            Box::new(move || {
                let mut sum = 0u64;
                for q in v.chunks_exact(4) {
                    let a: i32 = dec(&Type::INT4, q[0]);
                    let b: i64 = dec(&Type::INT8, q[1]);
                    let c: f64 = dec(&Type::FLOAT8, q[2]);
                    let d: bool = dec(&Type::BOOL, q[3]);
                    sum = sum
                        .wrapping_add(a as i64 as u64)
                        .wrapping_add(b as u64)
                        .wrapping_add(c as i64 as u64);
                    if d {
                        sum += 1;
                    }
                }
                sum
            })
        }
        "scan_text" => {
            let v = values(dir, key);
            Box::new(move || {
                let mut sum = 0u64;
                for q in v.chunks_exact(2) {
                    let s: String = dec(&Type::TEXT, q[0]);
                    let u: Uuid = dec(&Type::UUID, q[1]);
                    sum += s.len() as u64 + u.as_bytes()[0] as u64;
                }
                sum
            })
        }
        "scan_numeric" => {
            let v = values(dir, key);
            Box::new(move || {
                let mut sum = 0u64;
                for raw in &v {
                    let n: Decimal = dec(&Type::NUMERIC, raw);
                    sum += 1;
                    if n.is_sign_negative() && !n.is_zero() {
                        sum += 1000;
                    }
                }
                sum
            })
        }
        // No `interval` codec in postgres-types: no Rust equivalent, no output.
        "scan_time" => return,
        "scan_array" => {
            let v = values(dir, key);
            Box::new(move || {
                let mut sum = 0u64;
                for raw in &v {
                    let a: Vec<i32> = dec(&Type::INT4_ARRAY, raw);
                    for x in a {
                        sum = sum.wrapping_add(x as i64 as u64);
                    }
                }
                sum
            })
        }
        "bind" => {
            // The same values as the scan workloads, decoded once outside the
            // timing, then encoded per row as eight parameters.
            let sc = values(dir, "scan_scalars");
            let tx = values(dir, "scan_text");
            let nu = values(dir, "scan_numeric");
            let tm = values(dir, "scan_time");
            let ar = values(dir, "scan_array");
            let rows: Vec<Row> = (0..nu.len())
                .map(|i| Row {
                    a: dec(&Type::INT4, sc[4 * i]),
                    b: dec(&Type::INT8, sc[4 * i + 1]),
                    c: dec(&Type::FLOAT8, sc[4 * i + 2]),
                    s: dec(&Type::TEXT, tx[2 * i]),
                    n: dec(&Type::NUMERIC, nu[i]),
                    ts: dec(&Type::TIMESTAMPTZ, tm[3 * i]),
                    u: dec(&Type::UUID, tx[2 * i + 1]),
                    arr: dec(&Type::INT4_ARRAY, ar[i]),
                })
                .collect();
            let mut buf = BytesMut::with_capacity(1 << 16);
            Box::new(move || {
                let mut sum = 0u64;
                for r in &rows {
                    // One buffer per row, as the Go side appends every
                    // parameter of a query to one []byte.
                    buf.clear();
                    enc(&r.a, &Type::INT4, &mut buf);
                    enc(&r.b, &Type::INT8, &mut buf);
                    enc(&r.c, &Type::FLOAT8, &mut buf);
                    enc(&r.s, &Type::TEXT, &mut buf);
                    let before = buf.len();
                    enc(&r.n, &Type::NUMERIC, &mut buf);
                    // numeric counts 1 (its wire length differs by a trailing
                    // zero digit between encoders), as on the Go side.
                    let num_len = buf.len() - before;
                    enc(&r.ts, &Type::TIMESTAMPTZ, &mut buf);
                    enc(&r.u, &Type::UUID, &mut buf);
                    enc(&r.arr, &Type::INT4_ARRAY, &mut buf);
                    sum += (buf.len() - num_len) as u64 + 1;
                }
                sum
            })
        }
        _ => {
            eprintln!("unknown workload {name}");
            exit(2);
        }
    };
    let (ns, count) = time_it(&mut *f);
    println!("{name}\t{ns:.3}\t{count}");
}
