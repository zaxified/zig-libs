// SPDX-License-Identifier: MIT
//
// AWS-LC side of `zig build bench-aes192 -- --vs=awslc`
// (modules/aes192/tools/bench.zig): AWS-LC's EVP AES-192 (ECB, CBC, CTR), called
// through the raw bindings of aws-lc-sys, doing the work of
// `c_bench/foreign_bench.c` (OpenSSL) on the same key, IV and message.
//
//   rust_bench <work dir> <workload>   name \t ns/op \t user cycles/op \t count
//   rust_bench <work dir> interop      writes awslc_{ecb,cbc,ctr}.bin
//
// Workloads as in the C side: ecb_enc_16384, ecb_dec_16384, cbc_enc_16384,
// ctr_16384 (IV set per op), key_enc, key_dec (EVP_*Init_ex with only the key on
// a context that already holds the cipher). Timing and counter as in
// modules/hpke/tools/rust_bench (the harness below is a copy of its).

use aws_lc_sys as sys;
use std::fs;
use std::hint::black_box;
use std::io::Read;
use std::process::exit;
use std::time::Instant;

const BANNER: &str = "AWS-LC 5.5.0 (aws-lc-sys 0.44.0, EVP AES-192)";
const LEN: usize = 16384;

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

fn spit(dir: &str, name: &str, b: &[u8]) {
    fs::write(format!("{}/{}", dir, name), b).unwrap_or_else(|e| die(&format!("{}/{}: {}", dir, name, e)));
}


fn ok(r: i32, what: &str) {
    if r != 1 {
        die(&format!("{} failed", what));
    }
}

fn new_ctx(c: *const sys::EVP_CIPHER, key: &[u8], iv: &[u8], decrypt: bool) -> *mut sys::EVP_CIPHER_CTX {
    // SAFETY: a fresh context; key (24 B) and iv (16 B) outlive the calls.
    unsafe {
        let ctx = sys::EVP_CIPHER_CTX_new();
        if ctx.is_null() {
            die("EVP_CIPHER_CTX_new");
        }
        let r = if decrypt {
            sys::EVP_DecryptInit_ex(ctx, c, std::ptr::null_mut(), key.as_ptr(), iv.as_ptr())
        } else {
            sys::EVP_EncryptInit_ex(ctx, c, std::ptr::null_mut(), key.as_ptr(), iv.as_ptr())
        };
        ok(r, "init");
        ok(sys::EVP_CIPHER_CTX_set_padding(ctx, 0), "set_padding");
        ctx
    }
}

fn update(ctx: *mut sys::EVP_CIPHER_CTX, out: &mut [u8], msg: &[u8], decrypt: bool) -> usize {
    let mut l: i32 = 0;
    // SAFETY: out holds LEN bytes, msg LEN bytes.
    unsafe {
        let r = if decrypt {
            sys::EVP_DecryptUpdate(ctx, out.as_mut_ptr(), &mut l, msg.as_ptr(), msg.len() as i32)
        } else {
            sys::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut l, msg.as_ptr(), msg.len() as i32)
        };
        ok(r, "update");
    }
    l as usize
}

fn set_iv(ctx: *mut sys::EVP_CIPHER_CTX, iv: &[u8]) {
    // SAFETY: iv is 16 bytes.
    unsafe { ok(sys::EVP_EncryptInit_ex(ctx, std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), iv.as_ptr()), "iv") }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        die("usage: rust_bench <work dir> <workload>");
    }
    let (dir, w) = (args[1].as_str(), args[2].as_str());
    eprintln!("{}", BANNER);
    let key = slurp(dir, "key24.bin");
    let iv = slurp(dir, "iv.bin");
    let msg = slurp(dir, "msg16384.bin");
    let mut out = vec![0u8; LEN + 16];
    // SAFETY: the EVP_aes_* getters return statics.
    let (ecb, cbc, ctr) = unsafe { (sys::EVP_aes_192_ecb(), sys::EVP_aes_192_cbc(), sys::EVP_aes_192_ctr()) };
    if w == "interop" {
        let c = new_ctx(ecb, &key, &iv, false);
        update(c, &mut out, &msg, false);
        spit(dir, "awslc_ecb.bin", &out[..LEN]);
        let c = new_ctx(cbc, &key, &iv, false);
        update(c, &mut out, &msg, false);
        spit(dir, "awslc_cbc.bin", &out[..LEN]);
        let c = new_ctx(ctr, &key, &iv, false);
        update(c, &mut out, &msg, false);
        spit(dir, "awslc_ctr.bin", &out[..LEN]);
        return;
    }
    match w {
        "ecb_enc_16384" => {
            let c = new_ctx(ecb, &key, &iv, false);
            bench(w, || update(c, &mut out, &msg, false));
        }
        "ecb_dec_16384" => {
            let c = new_ctx(ecb, &key, &iv, true);
            bench(w, || update(c, &mut out, &msg, true));
        }
        "cbc_enc_16384" => {
            let c = new_ctx(cbc, &key, &iv, false);
            bench(w, || {
                set_iv(c, &iv);
                update(c, &mut out, &msg, false)
            });
        }
        "ctr_16384" => {
            let c = new_ctx(ctr, &key, &iv, false);
            bench(w, || {
                set_iv(c, &iv);
                update(c, &mut out, &msg, false)
            });
        }
        "key_enc" | "key_dec" => {
            let dec = w == "key_dec";
            let c = new_ctx(ecb, &key, &iv, dec);
            bench(w, || {
                // SAFETY: key is 24 bytes; the context already holds the cipher.
                let r = unsafe {
                    if dec {
                        sys::EVP_DecryptInit_ex(c, std::ptr::null(), std::ptr::null_mut(), key.as_ptr(), std::ptr::null())
                    } else {
                        sys::EVP_EncryptInit_ex(c, std::ptr::null(), std::ptr::null_mut(), key.as_ptr(), std::ptr::null())
                    }
                };
                ok(r, "key setup");
                0
            });
        }
        _ => die(&format!("unknown workload {}", w)),
    }
}
