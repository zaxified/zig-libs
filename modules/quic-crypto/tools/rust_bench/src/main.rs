// SPDX-License-Identifier: MIT
//
// The rustls side of `zig build bench-quic-crypto` (modules/quic-crypto/tools/bench.zig,
// whose header says what each side does).
//
//   rust_bench <work dir> <provider>/<workload>   name \t ns/op \t user cycles/op \t count
//   rust_bench <work dir> check                   the octets the Zig side compares with its own
//
// provider = aws (aws-lc-rs, rustls' default) | ring. Timing and cycle counter as
// in modules/aesgcm/tools/rust_bench (the harness below is a copy of its).

use std::fs;
use std::hint::black_box;
use std::io::Read;
use std::process::exit;
use std::sync::Arc;
use std::time::Instant;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{PrivatePkcs8KeyDer, ServerName};
use rustls::quic::{self, Keys, KeyChange, Secrets, Version};
use rustls::{Side, SupportedCipherSuite};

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
            count = black_box(f());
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

// ---- the packet, the same octets as tools/bench.zig ----

/// Short header: first octet, 8 octets of connection ID, 2 of packet number.
const HDR: [u8; 11] = [0x41, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0xab, 0x00, 0x2a];
const PN_OFFSET: usize = 9;
const HL: usize = 11;
const DCID: [u8; 8] = [0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08];

fn payload_octet(i: usize) -> u8 {
    (i.wrapping_mul(31).wrapping_add(5)) as u8
}

/// What a sender does with one packet: header, AEAD seal in place, the
/// header-protection mask from the sample, applied.
fn send_packet(k: &quic::DirectionalKeys, pn: u64, buf: &mut [u8], n: usize) -> usize {
    buf[..HL].copy_from_slice(&HDR);
    buf[PN_OFFSET..HL].copy_from_slice(&(pn as u16).to_be_bytes());
    let (h, rest) = buf.split_at_mut(HL);
    let tag = k.packet.encrypt_in_place(pn, h, &mut rest[..n]).unwrap();
    rest[n..n + 16].copy_from_slice(tag.as_ref());
    let sample = &rest[PN_OFFSET + 4 - HL..PN_OFFSET + 4 - HL + 16];
    let (first, tail) = h.split_at_mut(1);
    k.header.encrypt_in_place(sample, &mut first[0], &mut tail[PN_OFFSET - 1..]).unwrap();
    HL + n + 16
}

/// What a receiver does: unmask the header, then AEAD open in place. `wire` is
/// the datagram as it arrived; it is copied into the work buffer first (the
/// open destroys it), on both sides.
fn recv_packet(k: &quic::DirectionalKeys, pn: u64, wire: &[u8], work: &mut [u8]) -> usize {
    let work = &mut work[..wire.len()];
    work.copy_from_slice(wire);
    let (h, sample) = work.split_at_mut(PN_OFFSET + 4);
    let (first, tail) = h.split_at_mut(1);
    k.header.decrypt_in_place(&sample[..16], &mut first[0], &mut tail[PN_OFFSET - 1..]).unwrap();
    let (header, body) = work.split_at_mut(HL);
    k.packet.decrypt_in_place(pn, header, body).unwrap().len()
}

// ---- suites and keys ----

fn provider(name: &str) -> CryptoProvider {
    match name {
        "aws" => rustls::crypto::aws_lc_rs::default_provider(),
        "ring" => rustls::crypto::ring::default_provider(),
        _ => die("provider: aws | ring"),
    }
}

fn suite(prov: &str, name: &str) -> SupportedCipherSuite {
    use rustls::crypto::aws_lc_rs::cipher_suite as a;
    use rustls::crypto::ring::cipher_suite as r;
    match (prov, name) {
        ("aws", "aes128gcm") => a::TLS13_AES_128_GCM_SHA256,
        ("aws", "aes256gcm") => a::TLS13_AES_256_GCM_SHA384,
        ("aws", "chacha20") => a::TLS13_CHACHA20_POLY1305_SHA256,
        ("ring", "aes128gcm") => r::TLS13_AES_128_GCM_SHA256,
        ("ring", "aes256gcm") => r::TLS13_AES_256_GCM_SHA384,
        ("ring", "chacha20") => r::TLS13_CHACHA20_POLY1305_SHA256,
        _ => die("unknown suite"),
    }
}

fn quic_suite(prov: &str, name: &str) -> quic::Suite {
    suite(prov, name).tls13().unwrap().quic_suite().unwrap()
}

fn client_keys(prov: &str, name: &str) -> quic::DirectionalKeys {
    quic_suite(prov, name).keys(&DCID, Side::Client, Version::V1).local
}

/// The 1-RTT `Secrets` of an in-memory handshake under one suite.
fn one_rtt_secrets(prov: &str, name: &str) -> Secrets {
    let mut p = provider(prov);
    // AES-128-GCM stays on the list: rustls wants it for the Initial keys. The
    // client's order decides, so the wanted suite goes first.
    p.cipher_suites = vec![suite(prov, name)];
    if name != "aes128gcm" {
        p.cipher_suites.push(suite(prov, "aes128gcm"));
    }
    let p = Arc::new(p);
    let ck = rcgen::generate_simple_self_signed(vec!["example.com".into()]).unwrap();
    let cert = ck.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(ck.signing_key.serialize_der());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut ccfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"h3".to_vec()];
    let mut scfg = rustls::ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    scfg.alpn_protocols = vec![b"h3".to_vec()];
    let host = ServerName::try_from("example.com").unwrap();
    let mut c = quic::ClientConnection::new(Arc::new(ccfg), Version::V1, host, vec![]).unwrap();
    let mut s = quic::ServerConnection::new(Arc::new(scfg), Version::V1, vec![]).unwrap();
    let mut buf = Vec::new();
    for _ in 0..8 {
        loop {
            buf.clear();
            let change = c.write_hs(&mut buf);
            if let Some(KeyChange::OneRtt { next, .. }) = change {
                assert_eq!(c.negotiated_cipher_suite().unwrap().suite(), suite(prov, name).suite());
                return next;
            }
            if !buf.is_empty() {
                s.read_hs(&buf).unwrap();
            }
            if change.is_none() {
                break;
            }
        }
        loop {
            buf.clear();
            let change = s.write_hs(&mut buf);
            if !buf.is_empty() {
                c.read_hs(&buf).unwrap();
            }
            if change.is_none() {
                break;
            }
        }
    }
    die("handshake did not reach 1-RTT")
}

// ---- Retry integrity tag (RFC 9001 §5.8), as a rustls user computes it ----

const RETRY_KEY: [u8; 16] = [0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e];
const RETRY_NONCE: [u8; 12] = [0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb];

/// Retry packet without its tag: first octet, version 1, empty DCID, 8 octets
/// of SCID, 32 of token.
fn retry_packet() -> [u8; 47] {
    let mut p = [0x5au8; 47];
    p[0] = 0xf0;
    p[1..5].copy_from_slice(&1u32.to_be_bytes());
    p[5] = 0;
    p[6] = 8;
    p
}

macro_rules! retry_tag {
    ($aead:path, $retry:expr, $pseudo:expr, $out:expr) => {{
        use $aead as aead;
        let packet: &[u8; 47] = $retry;
        let n = 1 + DCID.len() + packet.len();
        $pseudo[0] = DCID.len() as u8;
        $pseudo[1..1 + DCID.len()].copy_from_slice(&DCID);
        $pseudo[1 + DCID.len()..n].copy_from_slice(packet);
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_128_GCM, &RETRY_KEY).unwrap());
        let mut empty = [0u8; 0];
        let tag = key
            .seal_in_place_separate_tag(aead::Nonce::assume_unique_for_key(RETRY_NONCE), aead::Aad::from(&$pseudo[..n]), &mut empty)
            .unwrap();
        $out.copy_from_slice(tag.as_ref());
        16usize
    }};
}

fn retry(prov: &str, p: &[u8; 47], pseudo: &mut [u8; 2048], out: &mut [u8; 16]) -> usize {
    match prov {
        "aws" => retry_tag!(aws_lc_rs::aead, black_box(p), pseudo, out),
        _ => retry_tag!(ring::aead, black_box(p), pseudo, out),
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn check() {
    let mut payload = [0u8; 1200];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = payload_octet(i);
    }
    for prov in ["aws", "ring"] {
        for s in ["aes128gcm", "aes256gcm", "chacha20"] {
            let k = client_keys(prov, s);
            let mut buf = [0u8; HL + 1200 + 16];
            buf[HL..HL + 1200].copy_from_slice(&payload);
            let n = send_packet(&k, 42, &mut buf, 1200);
            let mut work = [0u8; HL + 1200 + 16];
            if recv_packet(&k, 42, &buf[..n], &mut work) != 1200 || work[HL..HL + 1200] != payload {
                die("round trip failed");
            }
            println!("{} {}", s, hex(&buf[..n]));
        }
        let mut pseudo = [0u8; 2048];
        let mut tag = [0u8; 16];
        retry(prov, &retry_packet(), &mut pseudo, &mut tag);
        println!("retry {}", hex(&tag));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 3 {
        die("usage: rust_bench <work dir> <provider>/<workload> | check");
    }
    let name = args[2].as_str();
    eprintln!("rustls 0.23.49 quic (aws = aws-lc-rs, the default provider; ring)");
    if name == "check" {
        return check();
    }
    let (prov, w) = name.split_once('/').unwrap_or_else(|| die("want <provider>/<workload>"));
    let p: Vec<&str> = w.split('_').collect();
    match p.as_slice() {
        ["vs", op @ ("seal" | "open"), s, n] => {
            let n: usize = n.parse().unwrap_or_else(|_| die("bad size"));
            let k = client_keys(prov, s);
            let mut buf = vec![0u8; HL + n + 16];
            for (i, b) in buf[HL..HL + n].iter_mut().enumerate() {
                *b = payload_octet(i);
            }
            if *op == "seal" {
                let mut pn = 0u64;
                bench(name, || {
                    pn += 1;
                    send_packet(&k, pn, black_box(&mut buf), n)
                });
            } else {
                let len = send_packet(&k, 42, &mut buf, n);
                let mut work = vec![0u8; len];
                bench(name, || recv_packet(&k, 42, black_box(&buf[..len]), &mut work));
            }
        }
        ["vs", "initial"] => {
            let qs = quic_suite(prov, "aes128gcm");
            bench(name, || {
                let k: Keys = qs.keys(black_box(&DCID), Side::Server, Version::V1);
                black_box(&k);
                1
            });
        }
        ["vs", "keyupdate", s] => {
            let mut secrets = one_rtt_secrets(prov, s);
            bench(name, || {
                black_box(secrets.next_packet_keys());
                1
            });
        }
        ["vs", "retry"] => {
            let pkt = retry_packet();
            let mut pseudo = [0u8; 2048];
            let mut tag = [0u8; 16];
            bench(name, || retry(prov, &pkt, &mut pseudo, &mut tag));
        }
        _ => die("unknown workload"),
    }
}
