// SPDX-License-Identifier: MIT

//! Rust side of `zig build bench-crc32` (modules/crc32/tools/bench.zig): times
//! `crc32fast` 1.5.6 over the buffer that program
//! writes. One line per workload: name, ns/op, the CRC. Timing matches the Zig
//! side: double the batch until it takes over 100 ms, then the best of five.

use std::hint::black_box;
use std::time::{Duration, Instant};

fn main() {
    let dir = std::env::args().nth(1).expect("usage: crc32_rust_bench <work dir>");
    let data = std::fs::read(format!("{dir}/data.bin")).expect("data.bin");
    let rows = [("crc_5", 5), ("crc_12", 12), ("crc_16", 16), ("crc_31", 31), ("crc_64", 64), ("crc_1k", 1024), ("crc_64k", 65536), ("crc_1m", 1 << 20)];
    for (name, size) in rows {
        let buf = &data[..size];
        let run = |n: u64| {
            let mut crc = 0;
            let t = Instant::now();
            for _ in 0..n {
                crc = black_box(crc32fast::hash(black_box(buf)));
            }
            (t.elapsed(), crc)
        };
        let mut n = 1;
        while run(n).0 <= Duration::from_millis(100) {
            n *= 2;
        }
        let (mut best, mut crc) = run(n);
        for _ in 0..4 {
            let (d, c) = run(n);
            best = best.min(d);
            crc = c;
        }
        println!("{name}\t{:.1}\t{crc}", best.as_nanos() as f64 / n as f64);
    }
}
