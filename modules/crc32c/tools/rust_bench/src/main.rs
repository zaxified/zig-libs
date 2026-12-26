// SPDX-License-Identifier: MIT

//! Rust side of `zig build bench-crc32c` (modules/crc32c/tools/bench.zig): times
//! the `crc32c` crate 0.6.9 (zowens) over the buffer that program
//! writes. One line per workload: name, ns/op, the CRC. Timing matches the Zig
//! side: double the batch until it takes over 100 ms, then the best of five.

use std::hint::black_box;
use std::time::{Duration, Instant};

fn main() {
    let dir = std::env::args().nth(1).expect("usage: crc32c_rust_bench <work dir>");
    let data = std::fs::read(format!("{dir}/data.bin")).expect("data.bin");
    let rows = [("crc_5", 5), ("crc_16", 16), ("crc_31", 31), ("crc_64", 64), ("crc_1k", 1024), ("crc_64k", 65536), ("crc_1m", 1 << 20)];
    for (name, size) in rows {
        let buf = &data[..size];
        let run = |n: u64| {
            let mut crc = 0;
            let t = Instant::now();
            for _ in 0..n {
                crc = black_box(crc32c::crc32c(black_box(buf)));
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
