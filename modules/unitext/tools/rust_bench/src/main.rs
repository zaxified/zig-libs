// SPDX-License-Identifier: MIT

// Reference side of `zig build bench-unitext` (modules/unitext/tools/bench.zig):
// Rust std `str::to_lowercase` / `to_uppercase` and the `unicode-normalization`
// crate (pinned by Cargo.lock, built offline) over the corpus the Zig program
// writes to `<dir>/corpus.txt`. Usage: `rust_bench <dir> <workload>`; prints one
// line, `workload<TAB>ns/op<TAB>count` (count = bytes of the result). One op =
// the whole corpus. Timing as the other sides: double the batch until it takes
// over 100 ms, keep the best of five.
//
//   lower  str::to_lowercase    upper  str::to_uppercase
//   nfc / nfd / nfkc  `.nfc()` / `.nfd()` / `.nfkc()` collected into a String

use std::hint::black_box;
use std::time::{Duration, Instant};

use unicode_normalization::UnicodeNormalization;

fn time_it(mut f: impl FnMut() -> u64) -> (f64, u64) {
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
            count = black_box(f());
        }
        best = best.min(t.elapsed());
    }
    (best.as_nanos() as f64 / n as f64, count)
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        eprintln!("usage: rust_bench <dir> <workload>");
        std::process::exit(2);
    }
    let text = std::fs::read_to_string(format!("{}/corpus.txt", args[1])).expect("read corpus");
    eprintln!("rust std {:?} str::to_lowercase/to_uppercase, unicode-normalization 0.1.26", char::UNICODE_VERSION);
    let (ns, count) = match args[2].as_str() {
        "lower" => time_it(|| text.to_lowercase().len() as u64),
        "upper" => time_it(|| text.to_uppercase().len() as u64),
        "nfc" => time_it(|| text.nfc().collect::<String>().len() as u64),
        "nfd" => time_it(|| text.nfd().collect::<String>().len() as u64),
        "nfkc" => time_it(|| text.nfkc().collect::<String>().len() as u64),
        w => {
            eprintln!("unknown workload {w}");
            std::process::exit(2);
        }
    };
    println!("{}\t{:.3}\t{}", args[2], ns, count);
}
