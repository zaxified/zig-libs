// SPDX-License-Identifier: MIT
//
// AWS-LC side of `zig build bench-aesgcm -- --vs=awslc`
// (modules/aesgcm/tools/bench.zig): AWS-LC's EVP AES-GCM (EVP_CIPHER API, not the
// EVP_AEAD one, to match `c_bench/foreign_bench.c`), called through the raw
// bindings of aws-lc-sys, on the same key, nonce, associated data and messages.
//
//   rust_bench <work dir> <workload>   name \t ns/op \t user cycles/op \t count
//   rust_bench <work dir> interop      writes awslc_ct.bin (AES-256-GCM of msg16384.bin, ct || tag)
//
// Workloads aes<128|256>_<enc|dec>_<size> as in the C side. The context keeps the
// key schedule (set once); each op sets the nonce, feeds the AD and the message
// and takes or checks the tag. Timing and counter as in
// modules/hpke/tools/rust_bench (the harness below is a copy of its).

use aws_lc_sys as sys;
use std::fs;
use std::hint::black_box;
use std::io::Read;
use std::process::exit;
use std::time::Instant;

const BANNER: &str = "AWS-LC 5.5.0 (aws-lc-sys 0.44.0, EVP AES-GCM)";
const CTRL_GET_TAG: i32 = 0x10;
const CTRL_SET_TAG: i32 = 0x11;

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

fn new_ctx(c: *const sys::EVP_CIPHER, key: &[u8], decrypt: bool) -> *mut sys::EVP_CIPHER_CTX {
    // SAFETY: a fresh context; key outlives the call.
    unsafe {
        let ctx = sys::EVP_CIPHER_CTX_new();
        if ctx.is_null() {
            die("EVP_CIPHER_CTX_new");
        }
        let r = if decrypt {
            sys::EVP_DecryptInit_ex(ctx, c, std::ptr::null_mut(), key.as_ptr(), std::ptr::null())
        } else {
            sys::EVP_EncryptInit_ex(ctx, c, std::ptr::null_mut(), key.as_ptr(), std::ptr::null())
        };
        ok(r, "init");
        ctx
    }
}

fn enc(ctx: *mut sys::EVP_CIPHER_CTX, nonce: &[u8], ad: &[u8], msg: &[u8], out: &mut [u8], tag: &mut [u8; 16]) -> usize {
    let (mut l, mut l2) = (0i32, 0i32);
    // SAFETY: out holds msg.len() + 16 bytes; nonce is 12 bytes.
    unsafe {
        ok(sys::EVP_EncryptInit_ex(ctx, std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), nonce.as_ptr()), "enc init");
        ok(sys::EVP_EncryptUpdate(ctx, std::ptr::null_mut(), &mut l, ad.as_ptr(), ad.len() as i32), "enc ad");
        ok(sys::EVP_EncryptUpdate(ctx, out.as_mut_ptr(), &mut l, msg.as_ptr(), msg.len() as i32), "enc update");
        ok(sys::EVP_EncryptFinal_ex(ctx, out.as_mut_ptr().add(l as usize), &mut l2), "enc final");
        ok(sys::EVP_CIPHER_CTX_ctrl(ctx, CTRL_GET_TAG, 16, tag.as_mut_ptr() as *mut _), "get tag");
    }
    (l + l2) as usize + 16
}

fn dec(ctx: *mut sys::EVP_CIPHER_CTX, nonce: &[u8], ad: &[u8], ct: &[u8], tag: &mut [u8; 16], out: &mut [u8]) -> usize {
    let (mut l, mut l2) = (0i32, 0i32);
    // SAFETY: as in enc; the tag is checked by DecryptFinal.
    unsafe {
        ok(sys::EVP_DecryptInit_ex(ctx, std::ptr::null(), std::ptr::null_mut(), std::ptr::null(), nonce.as_ptr()), "dec init");
        ok(sys::EVP_CIPHER_CTX_ctrl(ctx, CTRL_SET_TAG, 16, tag.as_mut_ptr() as *mut _), "set tag");
        ok(sys::EVP_DecryptUpdate(ctx, std::ptr::null_mut(), &mut l, ad.as_ptr(), ad.len() as i32), "dec ad");
        ok(sys::EVP_DecryptUpdate(ctx, out.as_mut_ptr(), &mut l, ct.as_ptr(), ct.len() as i32), "dec update");
        ok(sys::EVP_DecryptFinal_ex(ctx, out.as_mut_ptr().add(l as usize), &mut l2), "dec final (tag)");
    }
    (l + l2) as usize
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        die("usage: rust_bench <work dir> <workload>");
    }
    let (dir, w) = (args[1].as_str(), args[2].as_str());
    eprintln!("{}", BANNER);
    let key = slurp(dir, "key32.bin");
    let nonce = slurp(dir, "nonce.bin");
    let ad = slurp(dir, "ad.bin");
    let (bits, decrypt, len): (u32, bool, usize) = if w == "interop" {
        (256, false, 16384)
    } else {
        // aes<bits>_<enc|dec>_<len>
        let p: Vec<&str> = w.split('_').collect();
        if p.len() != 3 || !p[0].starts_with("aes") {
            die(&format!("unknown workload {}", w));
        }
        let bits = p[0][3..].parse().unwrap_or_else(|_| die("bad bits"));
        let len = p[2].parse().unwrap_or_else(|_| die("bad len"));
        match p[1] {
            "enc" => (bits, false, len),
            "dec" => (bits, true, len),
            _ => die(&format!("unknown workload {}", w)),
        }
    };
    // SAFETY: the EVP_aes_* getters return statics.
    let cipher = unsafe { if bits == 128 { sys::EVP_aes_128_gcm() } else { sys::EVP_aes_256_gcm() } };
    let msg = slurp(dir, &format!("msg{}.bin", len));
    let mut out = vec![0u8; len + 16];
    let mut tag = [0u8; 16];
    let k: &[u8] = if bits == 128 { &key[..16] } else { &key[..32] };
    let ectx = new_ctx(cipher, k, false);
    let dctx = new_ctx(cipher, k, true);
    enc(ectx, &nonce, &ad, &msg, &mut out, &mut tag);
    let ct = out[..len].to_vec();
    if w == "interop" {
        let mut all = ct;
        all.extend_from_slice(&tag);
        spit(dir, "awslc_ct.bin", &all);
        return;
    }
    if decrypt {
        bench(w, || dec(dctx, &nonce, &ad, &ct, &mut tag, &mut out));
    } else {
        bench(w, || enc(ectx, &nonce, &ad, &msg, &mut out, &mut tag));
    }
}
