// SPDX-License-Identifier: MIT
//
// RustCrypto side of `zig build bench-slhdsa` (modules/slhdsa/tools/bench.zig):
// the `slh-dsa` crate on the keys, message and signatures that program writes:
//
//   slhdsa_rust_bench <work dir> <set>/<sign|verify|keygen>
//                                      name \t ns/op \t user cycles/op \t count
//   slhdsa_rust_bench <work dir> interop/<set>
//                                      its deterministic signature must be ours,
//                                      and it must accept ours
//
// Timing and counter as in modules/p384/tools/rust_bench (a copy of its harness).

use slh_dsa::signature::Keypair;
use slh_dsa::{ParameterSet, Signature, SigningKey};
use std::fs;
use std::hint::black_box;
use std::io::Read;
use std::process::exit;
use std::time::Instant;

// ---- cycle counter: perf_event_open, user mode only ----

#[cfg(target_arch = "x86_64")]
fn perf_open() -> Option<fs::File> {
    use std::os::fd::FromRawFd;
    // struct perf_event_attr, first 128 octets: type = HARDWARE (0) at 0,
    // size at 4, config = CPU_CYCLES (0) at 8, flags at 40 (bit 5
    // exclude_kernel, bit 6 exclude_hv).
    let mut attr = [0u64; 16];
    attr[0] = 128 << 32;
    attr[5] = (1 << 5) | (1 << 6);
    let fd: i64;
    // SAFETY: perf_event_open(attr, pid 0, cpu -1, group -1, flags 0); the
    // attr buffer outlives the call and the kernel only reads `size` octets.
    unsafe {
        std::arch::asm!(
            "syscall",
            inlateout("rax") 298i64 => fd,
            in("rdi") attr.as_ptr(),
            in("rsi") 0i64,
            in("rdx") -1i64,
            in("r10") -1i64,
            in("r8") 0i64,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack)
        );
    }
    if fd < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor we own.
    Some(unsafe { fs::File::from_raw_fd(fd as i32) })
}

#[cfg(not(target_arch = "x86_64"))]
fn perf_open() -> Option<fs::File> {
    None
}

fn cycles(f: &mut Option<fs::File>) -> u64 {
    let mut b = [0u8; 8];
    match f.as_mut() {
        Some(f) => match f.read_exact(&mut b) {
            Ok(()) => u64::from_ne_bytes(b),
            Err(_) => 0,
        },
        None => 0,
    }
}

/// Double the batch until it takes over 100 ms, keep the best of five.
fn bench(name: &str, mut f: impl FnMut() -> usize) {
    let mut cyc = perf_open();
    let mut n: u64 = 1;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            black_box(f());
        }
        if t.elapsed().as_nanos() > 100_000_000 {
            break;
        }
        n *= 2;
    }
    let (mut best, mut bestc, mut count) = (f64::MAX, f64::MAX, 0usize);
    for _ in 0..5 {
        let c0 = cycles(&mut cyc);
        let t = Instant::now();
        for _ in 0..n {
            count = f();
        }
        let d = t.elapsed().as_nanos() as f64;
        let c = cycles(&mut cyc).wrapping_sub(c0) as f64;
        best = best.min(d);
        bestc = bestc.min(c);
    }
    let cc = if cyc.is_some() { bestc / n as f64 } else { 0.0 };
    println!("{}\t{:.1}\t{:.1}\t{}", name, best / n as f64, cc, count);
}

fn die(msg: &str) -> ! {
    eprintln!("{}", msg);
    exit(1);
}

fn slurp(dir: &str, name: &str) -> Vec<u8> {
    fs::read(format!("{}/{}", dir, name)).unwrap_or_else(|e| die(&format!("{}/{}: {}", dir, name, e)))
}

fn run<P: ParameterSet>(dir: &str, set: &str, w: &str, name: &str) {
    let msg = slurp(dir, "msg.bin");
    let skb = slurp(dir, &format!("sk_{}.bin", set));
    let ours = slurp(dir, &format!("sig_{}.bin", set));
    let sk = SigningKey::<P>::try_from(&skb[..]).unwrap_or_else(|_| die("secret key"));
    let vk = sk.verifying_key();
    let sig = Signature::<P>::try_from(&ours[..]).unwrap_or_else(|_| die("signature"));
    let sign = || sk.try_sign_with_context(&msg, &[], None).unwrap_or_else(|_| die("sign"));
    match w {
        "interop" => {
            if sign().to_bytes()[..] != ours[..] {
                die("RustCrypto's deterministic signature differs from ours");
            }
            if vk.try_verify_with_context(&msg, &[], &sig).is_err() {
                die("RustCrypto rejects our signature");
            }
        }
        "sign" => bench(name, || {
            black_box(sign());
            ours.len()
        }),
        "verify" => bench(name, || {
            if vk.try_verify_with_context(&msg, &[], &sig).is_err() {
                die("verify");
            }
            1
        }),
        "keygen" => {
            let n = skb.len() / 4;
            bench(name, || {
                black_box(SigningKey::<P>::slh_keygen_internal(&skb[..n], &skb[n..2 * n], &skb[2 * n..3 * n]));
                1
            })
        }
        _ => die("unknown workload"),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        die("usage: slhdsa_rust_bench <work dir> <workload>");
    }
    let (dir, name) = (args[1].as_str(), args[2].as_str());
    eprintln!("RustCrypto slh-dsa 0.2.0");
    let (a, b) = name.split_once('/').unwrap_or_else(|| die("bad workload"));
    let (set, w) = if a == "interop" { (b, a) } else { (a, b) };
    match set {
        "sha2_128s" => run::<slh_dsa::Sha2_128s>(dir, set, w, name),
        "sha2_128f" => run::<slh_dsa::Sha2_128f>(dir, set, w, name),
        "sha2_192s" => run::<slh_dsa::Sha2_192s>(dir, set, w, name),
        "sha2_256s" => run::<slh_dsa::Sha2_256s>(dir, set, w, name),
        "shake_128s" => run::<slh_dsa::Shake128s>(dir, set, w, name),
        "shake_128f" => run::<slh_dsa::Shake128f>(dir, set, w, name),
        _ => die("unknown set"),
    }
}
