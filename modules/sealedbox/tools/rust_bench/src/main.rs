// SPDX-License-Identifier: MIT
//
// Rust side of `zig build bench-sealedbox -- --vs=rust` (modules/sealedbox/tools/bench.zig):
// times RustCrypto crypto_box (nacl-compat) `PublicKey::seal` / `SecretKey::unseal`
// (the libsodium crypto_box_seal construction and wire format) over the key pair and
// messages the Zig program writes into the directory given as the only argument, and
// seals one 64-byte message for the Zig side to open (the interop check, written to
// rust_sealed64.bin). One line per workload on stdout: name, ns/op, the output length;
// the banner goes to stderr. Timing matches the other sides: double the batch until it
// takes over 100 ms, then keep the best of five. seal draws a fresh ephemeral key from
// the OS RNG per call, as libsodium's and ours do. The API returns a fresh Vec per call
// (no caller-supplied output buffer exists); that allocation is part of what is timed.
// Build and run with --release only.

use crypto_box::{aead::OsRng, PublicKey, SecretKey};
use std::fs;
use std::hint::black_box;
use std::process::exit;
use std::time::Instant;

const BANNER: &str = "RustCrypto crypto_box 0.9.1 (seal feature)";

#[cfg(debug_assertions)]
compile_error!("rust_bench must be built with --release (a debug build measures nothing)");

fn die(msg: &str) -> ! {
    eprintln!("{msg}");
    exit(1);
}

fn slurp(dir: &str, name: &str, want: usize) -> Vec<u8> {
    match fs::read(format!("{dir}/{name}")) {
        Ok(b) if b.len() == want => b,
        _ => die(name),
    }
}

fn bench(name: &str, open: bool, pk: &PublicKey, sk: &SecretKey, msg: &[u8]) {
    let sealed = pk.seal(&mut OsRng, msg).unwrap_or_else(|_| die("seal"));
    let op = || -> usize {
        if open {
            match sk.unseal(black_box(&sealed)) {
                Ok(pt) => black_box(pt).len(),
                Err(_) => die(&format!("{name} failed")),
            }
        } else {
            match pk.seal(&mut OsRng, black_box(msg)) {
                Ok(ct) => black_box(ct).len(),
                Err(_) => die(&format!("{name} failed")),
            }
        }
    };
    let mut n: u64 = 1;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            black_box(op());
        }
        if t.elapsed().as_secs_f64() > 0.1 {
            break;
        }
        n *= 2;
    }
    let mut best = f64::MAX;
    let mut count = 0;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..n {
            count = op();
        }
        let d = t.elapsed().as_nanos() as f64;
        if d < best {
            best = d;
        }
    }
    println!("{}\t{:.1}\t{}", name, best / n as f64, count);
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 2 {
        die("usage: rust_bench <work dir>");
    }
    let dir = &args[1];
    eprintln!("{BANNER}");
    let pk_bytes: [u8; 32] = slurp(dir, "pk.bin", 32).try_into().unwrap();
    let sk_bytes: [u8; 32] = slurp(dir, "sk.bin", 32).try_into().unwrap();
    let pk = PublicKey::from(pk_bytes);
    let sk = SecretKey::from(sk_bytes);
    let m64 = slurp(dir, "msg64.bin", 64);
    let m64k = slurp(dir, "msg64k.bin", 65536);
    let sealed = pk.seal(&mut OsRng, &m64).unwrap_or_else(|_| die("seal"));
    if fs::write(format!("{dir}/rust_sealed64.bin"), &sealed).is_err() {
        die("write");
    }
    bench("seal_64", false, &pk, &sk, &m64);
    bench("seal_64k", false, &pk, &sk, &m64k);
    bench("open_64", true, &pk, &sk, &m64);
    bench("open_64k", true, &pk, &sk, &m64k);
}
