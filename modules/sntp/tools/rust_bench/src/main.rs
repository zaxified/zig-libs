// SPDX-License-Identifier: MIT
//
// Rust side of `zig build bench-sntp -- --vs=rust` (modules/sntp/tools/bench.zig):
// sntpc 0.11.0 (MIT OR Apache-2.0) over the corpus the Zig program wrote, the
// same 64 canned replies and the same two fixed instants (T1, T4) as
// `go_bench/main.go`.
//
//   rust_bench <work dir> exchange   name \t ns/op \t count   (one op = 64 exchanges)
//   rust_bench <work dir> interop    compare every exchange with the facts the Zig
//                                    side wrote (`rust_expect.txt`); exit 1 on a
//                                    difference
//
// sntpc's async `get_time` runs over an in-memory `NtpUdpSocket`: `send_to`
// captures the request, `recv_from` hands back the canned reply with the
// request's transmit field copied into its originate field (what the Go side
// does with its in-memory Conn). The two clock reads are fixed values
// (a `NtpTimestampGenerator` whose `init` alternates T1, T4). No executor: the
// futures are ready at once, so a no-op-waker poll drives them.
//
// What sntpc does not do that ours does: MinError, RootDistance and the
// RFC 5905 suitability checks beyond its own validation (stratum, root
// distance, mode, version, KoD, LI=3, backward reference). It works in whole
// microseconds. The result both sides add up is therefore not the nanosecond
// sum of the Go side: an accepted exchange adds `stratum + 1`, a refused one
// 1e12, and `interop` compares offset and round trip within 2 us.
use sntpc::{get_time, NtpContext, NtpTimestampGenerator, NtpUdpSocket, Result};
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::Instant;

static CALLS: AtomicU32 = AtomicU32::new(0);

#[derive(Copy, Clone)]
struct Gen {
    t1: (u64, u32),
    t4: (u64, u32),
    cur: (u64, u32),
}

impl NtpTimestampGenerator for Gen {
    fn init(&mut self) {
        self.cur = if CALLS.fetch_add(1, Ordering::Relaxed) & 1 == 0 { self.t1 } else { self.t4 };
    }
    fn timestamp_sec(&self) -> u64 {
        self.cur.0
    }
    fn timestamp_subsec_micros(&self) -> u32 {
        self.cur.1
    }
}

struct Mem {
    reply: Cell<[u8; 48]>,
    req: RefCell<[u8; 48]>,
    peer: SocketAddr,
}

impl NtpUdpSocket for Mem {
    async fn send_to(&self, buf: &[u8], _addr: SocketAddr) -> Result<usize> {
        self.req.borrow_mut().copy_from_slice(buf);
        Ok(buf.len())
    }
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, SocketAddr)> {
        let mut r = self.reply.get();
        r[24..32].copy_from_slice(&self.req.borrow()[40..48]);
        buf[..48].copy_from_slice(&r);
        Ok((48, self.peer))
    }
}

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    let mut cx = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
}

struct Corpus {
    replies: Vec<[u8; 48]>,
    gen: Gen,
}

fn die(m: &str) -> ! {
    eprintln!("{m}");
    std::process::exit(1)
}

fn load(dir: &str) -> Corpus {
    let b = std::fs::read(format!("{dir}/replies.bin")).unwrap_or_else(|e| die(&e.to_string()));
    let mut replies = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let n = (b[p] as usize) << 8 | b[p + 1] as usize;
        let mut r = [0u8; 48];
        r.copy_from_slice(&b[p + 2..p + 2 + n]);
        replies.push(r);
        p += 2 + n;
    }
    let h = std::fs::read(format!("{dir}/clock.bin")).unwrap_or_else(|e| die(&e.to_string()));
    let ns = |o: usize| u64::from_be_bytes(h[o..o + 8].try_into().unwrap());
    let split = |t: u64| (t / 1_000_000_000, ((t % 1_000_000_000) / 1000) as u32);
    let (t1, t4) = (split(ns(0)), split(ns(8)));
    Corpus { replies, gen: Gen { t1, t4, cur: t1 } }
}

fn exchange(c: &Corpus, sock: &Mem, rep: &[u8; 48]) -> Option<(i64, u64, u8)> {
    sock.reply.set(*rep);
    CALLS.store(0, Ordering::Relaxed);
    let ctx = NtpContext::new(c.gen);
    match block_on(get_time(sock.peer, sock, ctx)) {
        Ok(r) => Some((r.offset(), r.roundtrip(), r.stratum())),
        Err(_) => None,
    }
}

fn mem() -> Mem {
    Mem {
        reply: Cell::new([0; 48]),
        req: RefCell::new([0; 48]),
        peer: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 123),
    }
}

fn time_it(mut f: impl FnMut() -> u64) -> (f64, u64) {
    let mut sink = 0u64;
    let mut n = 1u64;
    loop {
        let t = Instant::now();
        for _ in 0..n {
            sink = sink.wrapping_add(f());
        }
        if t.elapsed().as_millis() > 100 {
            break;
        }
        n *= 2;
    }
    black_box(sink);
    let mut best = f64::INFINITY;
    let mut count = 0;
    for _ in 0..5 {
        let t = Instant::now();
        for _ in 0..n {
            count = f();
        }
        best = best.min(t.elapsed().as_nanos() as f64);
    }
    (best / n as f64, count)
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 3 {
        die("usage: rust_bench <work dir> <exchange|interop>");
    }
    eprintln!("sntpc 0.11.0, async get_time over an in-memory NtpUdpSocket");
    let c = load(&a[1]);
    let sock = mem();
    match a[2].as_str() {
        "exchange" => {
            let (ns, count) = time_it(|| {
                let mut t = 0u64;
                for r in &c.replies {
                    match exchange(&c, &sock, r) {
                        Some((_, _, st)) => t += st as u64 + 1,
                        None => t += 1_000_000_000_000,
                    }
                }
                t
            });
            println!("exchange\t{ns:.1}\t{count}");
        }
        "interop" => {
            let txt = std::fs::read_to_string(format!("{}/rust_expect.txt", a[1])).unwrap_or_else(|e| die(&e.to_string()));
            let mut bad = 0;
            let mut acc = 0;
            for (i, (line, r)) in txt.lines().zip(&c.replies).enumerate() {
                let f: Vec<i64> = line.split(' ').map(|x| x.parse().unwrap()).collect();
                let got = exchange(&c, &sock, r);
                let ok = match (f[0], got) {
                    (0, None) => true,
                    (1, Some((off, rtt, st))) => {
                        acc += 1;
                        (off - f[1] / 1000).abs() <= 2 && (rtt as i64 - f[2] / 1000).abs() <= 2 && st as i64 == f[3]
                    }
                    _ => false,
                };
                if !ok {
                    bad += 1;
                    eprintln!("exchange {i}: expected {line:?}, sntpc gave {got:?}");
                }
            }
            if bad != 0 {
                die(&format!("interop: {bad} of {} exchanges differ", c.replies.len()));
            }
            eprintln!("interop: {} exchanges agree ({acc} accepted, offset and round trip within 2 us)", c.replies.len());
        }
        _ => die("unknown workload"),
    }
}
