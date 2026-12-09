// SPDX-License-Identifier: MIT
//
// AWS-LC side of `zig build bench-p256` (modules/p256/tools/bench.zig), the
// "fastest in the field" candidate next to OpenSSL: AWS-LC's P-256 (its
// p256-nistz / s2n-bignum kernels) through the raw bindings of aws-lc-sys,
// doing what `p256` does on the same keys and message:
//
//   rust_bench <work dir> <workload>   name \t ns/op \t user cycles/op \t count
//   rust_bench <work dir> interop      their verifier takes our signature; writes
//                                      awslc_sig.bin (r || s) and awslc_z.bin (ECDH)
//
// Workloads: keygen (EC_KEY_generate_key, public point included), ecdh
// (ECDH_compute_key against a peer point parsed once, as both the Zig side and
// the OpenSSL side of the bench hold a parsed peer), sign (SHA-256 +
// ECDSA_do_sign, random nonce; ours is RFC 6979), verify (SHA-256 +
// ECDSA_do_verify of a parsed signature). Timing and counter as in
// modules/hpke/tools/rust_bench (the harness below is a copy of p384's).

use aws_lc_sys as sys;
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

fn spit(dir: &str, name: &str, b: &[u8]) {
    fs::write(format!("{}/{}", dir, name), b).unwrap_or_else(|e| die(&format!("{}/{}: {}", dir, name, e)));
}


fn ok(r: i32, what: &str) {
    if r != 1 {
        die(&format!("{} failed", what));
    }
}

const F: usize = 32; // field / scalar size in bytes
const PK: usize = 1 + 2 * F; // uncompressed SEC1
const NID: i32 = 415; // NID_X9_62_prime256v1 // OpenSSL/AWS-LC NID of the curve
const BANNER: &str = "AWS-LC 5.5.0 (aws-lc-sys 0.44.0, EC_KEY / ECDSA_do_sign / ECDH_compute_key, P-256)";

fn digest(msg: &[u8]) -> Vec<u8> {
    let mut d = vec![0u8; 32];
    // SAFETY: d holds the digest.
    unsafe { sys::SHA256(msg.as_ptr(), msg.len(), d.as_mut_ptr()) };
    d
}

fn new_key() -> *mut sys::EC_KEY {
    // SAFETY: plain constructor.
    let k = unsafe { sys::EC_KEY_new_by_curve_name(NID) };
    if k.is_null() {
        die("EC_KEY_new_by_curve_name");
    }
    k
}

fn point(group: *const sys::EC_GROUP, sec1: &[u8]) -> *mut sys::EC_POINT {
    // SAFETY: sec1 outlives the call; oct2point also checks the point is on the curve.
    unsafe {
        let p = sys::EC_POINT_new(group);
        ok(sys::EC_POINT_oct2point(group, p, sec1.as_ptr(), sec1.len(), std::ptr::null_mut()), "oct2point");
        p
    }
}

/// A key with the given secret scalar and public point.
fn load_key(sk: &[u8], pk: &[u8]) -> *mut sys::EC_KEY {
    let k = new_key();
    // SAFETY: k is fresh; the BIGNUM is copied by set_private_key.
    unsafe {
        let g = sys::EC_KEY_get0_group(k);
        let d = sys::BN_bin2bn(sk.as_ptr(), sk.len(), std::ptr::null_mut());
        ok(sys::EC_KEY_set_private_key(k, d), "set_private_key");
        let p = point(g, pk);
        ok(sys::EC_KEY_set_public_key(k, p), "set_public_key");
        ok(sys::EC_KEY_check_key(k), "check_key");
    }
    k
}

fn ecdh(k: *const sys::EC_KEY, p: *const sys::EC_POINT, z: &mut [u8]) -> usize {
    // SAFETY: z holds F bytes; p is a validated point of the key's group.
    unsafe {
        let n = sys::ECDH_compute_key(z.as_mut_ptr() as *mut _, F, p, k, None);
        if n != F as i32 {
            die("ECDH_compute_key");
        }
    }
    F
}

fn sign(k: *const sys::EC_KEY, msg: &[u8], out: &mut [u8]) -> usize {
    let d = digest(msg);
    // SAFETY: out holds 2F bytes; the signature is freed.
    unsafe {
        let s = sys::ECDSA_do_sign(d.as_ptr(), d.len(), k);
        if s.is_null() {
            die("ECDSA_do_sign");
        }
        ok(sys::BN_bn2bin_padded(out.as_mut_ptr(), F, sys::ECDSA_SIG_get0_r(s)), "r");
        ok(sys::BN_bn2bin_padded(out.as_mut_ptr().add(F), F, sys::ECDSA_SIG_get0_s(s)), "s");
        sys::ECDSA_SIG_free(s);
    }
    2 * F
}

/// The raw r || s as an ECDSA_SIG (parsed outside the clock, as the Zig side holds a parsed Signature).
fn sig_of(raw: &[u8]) -> *mut sys::ECDSA_SIG {
    // SAFETY: set0 takes ownership of both BIGNUMs.
    unsafe {
        let s = sys::ECDSA_SIG_new();
        let r = sys::BN_bin2bn(raw.as_ptr(), F, std::ptr::null_mut());
        let t = sys::BN_bin2bn(raw.as_ptr().add(F), F, std::ptr::null_mut());
        ok(sys::ECDSA_SIG_set0(s, r, t), "set0");
        s
    }
}

fn verify(k: *const sys::EC_KEY, msg: &[u8], s: *const sys::ECDSA_SIG) -> bool {
    let d = digest(msg);
    // SAFETY: plain call.
    unsafe { sys::ECDSA_do_verify(d.as_ptr(), d.len(), s, k) == 1 }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        die("usage: rust_bench <work dir> <workload>");
    }
    let (dir, w) = (args[1].as_str(), args[2].as_str());
    eprintln!("{}", BANNER);
    let sk = slurp(dir, "sk.bin");
    let pk = slurp(dir, "pk.bin");
    let peer = slurp(dir, "peer_pk.bin");
    let msg = slurp(dir, "msg.bin");
    let oursig = slurp(dir, "sig.bin");
    let key = load_key(&sk, &pk);
    // SAFETY: the group lives as long as the key, which is never freed.
    let peer_pt = point(unsafe { sys::EC_KEY_get0_group(key) }, &peer);
    let mut buf = vec![0u8; 2 * F];
    if w == "interop" {
        // Their key signs, we write it; ours verifies. Their verifier must accept ours.
        if !verify(key, &msg, sig_of(&oursig)) {
            die("AWS-LC rejects our signature");
        }
        sign(key, &msg, &mut buf);
        spit(dir, "awslc_sig.bin", &buf);
        let mut z = vec![0u8; F];
        ecdh(key, peer_pt, &mut z);
        spit(dir, "awslc_z.bin", &z);
        return;
    }
    match w {
        "keygen" => bench(w, || {
            // SAFETY: a fresh key, freed; the public point is part of generation.
            unsafe {
                let k = new_key();
                ok(sys::EC_KEY_generate_key(k), "generate_key");
                sys::EC_KEY_free(k);
            }
            PK
        }),
        "ecdh" => {
            let mut z = vec![0u8; F];
            bench(w, || ecdh(key, peer_pt, &mut z))
        }
        "sign" => bench(w, || sign(key, &msg, &mut buf)),
        "verify" => {
            let s = sig_of(&oursig);
            bench(w, || {
                if !verify(key, &msg, s) {
                    die("verify failed");
                }
                1
            })
        }
        _ => die(&format!("unknown workload {}", w)),
    }
}
