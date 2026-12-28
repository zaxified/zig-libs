// SPDX-License-Identifier: MIT

//! One handshake, each side on a thread of its own, joined by memory: the loop of `../../kex_audit.zig` over rustls
//! (TCP) and quinn-proto (QUIC). Same arguments, same output line.

use bytes::BytesMut;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig, Event, ServerConfig, StreamEvent, TransportConfig, ValidationTokenConfig};
use rustls::crypto::aws_lc_rs::{self, cipher_suite, kx_group, Ticketer};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::HandshakeKind;
use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::{Cell, UnsafeCell};
use std::hint::{black_box, spin_loop};
use std::io::Read;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::*};
use std::sync::Arc;
use std::time::{Duration, Instant};

const BATCH: usize = 64;
const HOST: &str = "bench.example.test";
static PROFILE: AtomicBool = AtomicBool::new(false);

thread_local! { static HEAP: Cell<(u64, u64)> = const { Cell::new((0, 0)) }; }
struct Counting;
// SAFETY: passes on to the system allocator.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let _ = HEAP.try_with(|h| h.set((h.get().0 + 1, h.get().1 + l.size() as u64)));
        System.alloc(l)
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l)
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let _ = HEAP.try_with(|h| h.set((h.get().0 + 1, h.get().1 + n.saturating_sub(l.size()) as u64)));
        System.realloc(p, l, n)
    }
}
#[global_allocator]
static A: Counting = Counting;

// ---- the wire ----
struct Wire {
    now: Instant,
    over: bool,
    stop: bool,
    buf: [Vec<u8>; 2],
    ends: [Vec<usize>; 2],
}
struct Link {
    turn: AtomicU32,
    w: UnsafeCell<Wire>,
}
// SAFETY: the wire is touched only by the thread whose turn it is.
unsafe impl Sync for Link {}
impl Link {
    #[allow(clippy::mut_from_ref)]
    fn w(&self) -> &mut Wire {
        unsafe { &mut *self.w.get() }
    }
    #[inline(never)]
    #[no_mangle]
    fn wait_turn(&self, me: u32) {
        while self.turn.load(Acquire) != me {
            spin_loop();
        }
    }
    fn give(&self, me: u32) {
        self.turn.store(1 - me, Release);
    }
    fn exchange(&self, me: u32) {
        self.give(me);
        self.wait_turn(me);
    }
}

// ---- the meter ----
fn perf_open() -> Option<std::fs::File> {
    use std::os::fd::FromRawFd;
    let mut attr = [0u64; 16];
    attr[0] = 128 << 32;
    attr[5] = (1 << 5) | (1 << 6);
    // SAFETY: the attr buffer outlives the call and the kernel only reads it.
    let fd = unsafe { libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), 0, -1, -1, 0) };
    (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd as i32) })
}
struct Meter {
    f: Option<std::fs::File>,
    ns: u64,
    cycles: u64,
    t0: Instant,
    c0: u64,
    ops: usize,
    heap: (u64, u64),
    h0: (u64, u64),
    rows: Vec<[f64; 2]>,
}
impl Meter {
    fn new() -> Meter {
        Meter { f: perf_open(), ns: 0, cycles: 0, t0: Instant::now(), c0: 0, ops: 0, heap: (0, 0), h0: (0, 0), rows: Vec::with_capacity(1 << 16) }
    }
    fn read(&mut self) -> u64 {
        let mut b = [0u8; 8];
        match self.f.as_mut().map(|f| f.read_exact(&mut b)) {
            Some(Ok(())) => u64::from_ne_bytes(b),
            _ => 0,
        }
    }
    fn start(&mut self) {
        if PROFILE.load(Relaxed) {
            return;
        }
        self.h0 = HEAP.get();
        self.c0 = self.read();
        self.t0 = Instant::now();
    }
    fn stop(&mut self) {
        if PROFILE.load(Relaxed) {
            return;
        }
        let t = self.t0.elapsed().as_nanos() as u64;
        self.cycles += self.read() - self.c0;
        self.ns += t;
        let h = HEAP.get();
        self.heap.0 += h.0 - self.h0.0;
        self.heap.1 += h.1 - self.h0.1;
    }
    fn next(&mut self) {
        self.ops += 1;
        if self.ops % BATCH == 0 {
            self.rows.push([self.ns as f64 / BATCH as f64, self.cycles as f64 / BATCH as f64]);
            self.ns = 0;
            self.cycles = 0;
        }
    }
    fn median(&mut self, i: usize) -> f64 {
        self.rows.sort_by(|a, b| a[i].total_cmp(&b[i]));
        self.rows[self.rows.len() / 2][i]
    }
    fn done(&self, since: Instant, secs: u64) -> bool {
        self.ops % BATCH == 0 && since.elapsed() > Duration::from_secs(secs)
    }
}

fn pin(name: &std::ffi::CStr, cpu: usize) {
    // SAFETY: plain calls on the calling thread.
    unsafe {
        libc::prctl(libc::PR_SET_NAME, name.as_ptr());
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set);
    }
}

// ---- configuration ----
struct Setup {
    server: Arc<rustls::ServerConfig>,
    client: Arc<rustls::ClientConfig>,
    full: Arc<rustls::ClientConfig>,
}

fn setup(a: &[String]) -> Setup {
    let (dir, quic, mode, cert, group, suite) = (&a[1], a[2] == "quic", &a[3], &a[4], &a[5], &a[6]);
    let slurp = |n: &str| std::fs::read(format!("{dir}/{cert}-{n}")).unwrap();
    let mut p = aws_lc_rs::default_provider();
    p.cipher_suites = vec![if suite == "128" { cipher_suite::TLS13_AES_128_GCM_SHA256 } else { cipher_suite::TLS13_AES_256_GCM_SHA384 }];
    match group.as_str() {
        "x25519" => p.kx_groups = vec![kx_group::X25519],
        "hybrid" => p.kx_groups = vec![kx_group::X25519MLKEM768, kx_group::X25519],
        _ => {}
    }
    let p = Arc::new(p);
    let chain = vec![CertificateDer::from(slurp("leaf.der")), CertificateDer::from(slurp("int.der"))];
    let mut s = rustls::ServerConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(slurp("leaf.p8"))))
        .unwrap();
    s.send_tls13_tickets = 1;
    if mode == "early" {
        // Stateful tickets only: rustls takes no early data under a ticketer.
        s.max_early_data_size = if quic { u32::MAX } else { 14336 };
    } else {
        s.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
        s.ticketer = Ticketer::new().unwrap();
    }
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(slurp("root.der"))).unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.enable_early_data = mode == "early";
    c.resumption = rustls::client::Resumption::in_memory_sessions(64);
    if quic {
        s.alpn_protocols = vec![b"b".to_vec()];
        c.alpn_protocols = vec![b"b".to_vec()];
    }
    let mut full = c.clone();
    full.resumption = rustls::client::Resumption::disabled();
    Setup { server: Arc::new(s), full: Arc::new(full), client: Arc::new(c) }
}

// ---- TLS over TCP ----
fn tcp_server(l: &Link, cfg: Arc<rustls::ServerConfig>, mode: &str) -> Meter {
    pin(c"kx-server", 0);
    let mut m = Meter::new();
    loop {
        l.wait_turn(1);
        if l.w().stop {
            return m;
        }
        m.start();
        let mut s = rustls::ServerConnection::new(cfg.clone()).unwrap();
        let mut early = false;
        while !l.w().over {
            let w = l.w();
            let mut rd: &[u8] = &w.buf[0];
            while !rd.is_empty() {
                if s.read_tls(&mut rd).unwrap() == 0 {
                    break;
                }
                s.process_new_packets().unwrap();
                if let Some(mut e) = s.early_data() {
                    let mut b = [0u8; 64];
                    early |= e.read(&mut b).unwrap() > 0;
                }
            }
            w.buf[1].clear();
            while s.wants_write() {
                s.write_tls(&mut w.buf[1]).unwrap();
            }
            m.stop();
            l.exchange(1);
            m.start();
        }
        assert!(!s.is_handshaking());
        let kind = s.handshake_kind();
        drop(s);
        m.stop();
        assert!(m.ops <= BATCH || (kind == Some(HandshakeKind::Resumed)) == (mode != "full"), "{kind:?}");
        assert!(m.ops <= BATCH || early == (mode == "early"), "early {early}");
        l.w().over = false;
        l.give(1);
        m.next();
    }
}

fn tcp_client(l: &Link, cfg: Arc<rustls::ClientConfig>, mode: &str, secs: u64) -> Meter {
    pin(c"kx-client", 1);
    let mut m = Meter::new();
    let since = Instant::now();
    while !m.done(since, secs) {
        m.start();
        let mut c = rustls::ClientConnection::new(cfg.clone(), ServerName::try_from(HOST).unwrap()).unwrap();
        if mode == "early" {
            if let Some(mut e) = c.early_data() {
                std::io::Write::write_all(&mut e, b"GET / 0-RTT").unwrap();
            }
        }
        loop {
            let w = l.w();
            w.buf[0].clear();
            while c.wants_write() {
                c.write_tls(&mut w.buf[0]).unwrap();
            }
            if w.buf[0].is_empty() {
                break;
            }
            m.stop();
            l.exchange(0);
            m.start();
            let mut rd: &[u8] = &w.buf[1];
            while !rd.is_empty() {
                if c.read_tls(&mut rd).unwrap() == 0 {
                    break;
                }
                c.process_new_packets().unwrap();
            }
        }
        assert!(!c.is_handshaking());
        drop(c);
        m.stop();
        l.w().over = true;
        l.exchange(0);
        m.next();
    }
    l.w().stop = true;
    l.give(0);
    m
}

// ---- QUIC ----
struct End {
    endpoint: Endpoint,
    handle: ConnectionHandle,
    conn: Option<Box<Connection>>,
}

fn addr(i: usize) -> SocketAddr {
    ["127.0.0.1:50000", "127.0.0.1:443"][i].parse().unwrap()
}

fn quic_turn(l: &Link, e: &mut End, me: usize, reply: &mut Vec<u8>) -> bool {
    let w = l.w();
    let mut at = 0;
    for &end in &w.ends[1 - me] {
        reply.clear();
        let data = BytesMut::from(&w.buf[1 - me][at..end]);
        at = end;
        match e.endpoint.handle(w.now, addr(1 - me), None, None, data, reply) {
            Some(DatagramEvent::ConnectionEvent(_, ev)) => e.conn.as_mut().unwrap().handle_event(ev),
            Some(DatagramEvent::NewConnection(incoming)) => {
                let (h, conn) = e.endpoint.accept(incoming, w.now, reply, None).map_err(|e| e.cause).unwrap();
                e.handle = h;
                e.conn = Some(Box::new(conn));
            }
            Some(DatagramEvent::Response(_)) => panic!("endpoint answered"),
            None => {}
        }
    }
    let c = e.conn.as_mut().unwrap();
    while let Some(x) = c.poll_endpoint_events() {
        if let Some(ev) = e.endpoint.handle_event(e.handle, x) {
            c.handle_event(ev);
        }
    }
    if c.poll_timeout().is_some_and(|t| t <= w.now) {
        c.handle_timeout(w.now);
    }
    while let Some(ev) = c.poll() {
        match ev {
            Event::ConnectionLost { reason } => panic!("lost: {reason}"),
            Event::Stream(StreamEvent::Opened { dir }) => {
                while let Some(id) = c.streams().accept(dir) {
                    let mut s = c.recv_stream(id);
                    if let Ok(mut ch) = s.read(true) {
                        while let Ok(Some(x)) = ch.next(usize::MAX) {
                            black_box(x.bytes.len());
                        }
                        let _ = ch.finalize();
                    };
                }
            }
            _ => {}
        }
    }
    w.buf[me].clear();
    w.ends[me].clear();
    loop {
        reply.clear();
        let Some(t) = c.poll_transmit(w.now, 16, reply) else { break };
        let base = w.buf[me].len();
        w.buf[me].extend_from_slice(&reply[..t.size]);
        let seg = t.segment_size.unwrap_or(t.size);
        let mut o = 0;
        while o < t.size {
            o = t.size.min(o + seg);
            w.ends[me].push(base + o);
        }
    }
    !w.ends[me].is_empty()
}

fn drop_conn(e: &mut End) {
    let c = e.conn.take().unwrap();
    let _ = e.endpoint.handle_event(e.handle, quinn_proto::EndpointEvent::drained());
    drop(c);
}

fn transport() -> Arc<TransportConfig> {
    let mut t = TransportConfig::default();
    t.initial_mtu(1200).mtu_discovery_config(None).datagram_receive_buffer_size(None);
    Arc::new(t)
}

fn quic_server(l: &Link, cfg: Arc<rustls::ServerConfig>, mode: &str) -> Meter {
    pin(c"kx-server", 0);
    let mut m = Meter::new();
    let mut server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(cfg).unwrap()));
    server.transport_config(transport());
    let mut tokens = ValidationTokenConfig::default();
    tokens.sent(0);
    server.validation_token_config(tokens);
    let mut e = End { endpoint: Endpoint::new(Arc::new(EndpointConfig::default()), Some(Arc::new(server)), true, None), handle: ConnectionHandle(0), conn: None };
    let mut reply = Vec::with_capacity(1 << 16);
    loop {
        l.wait_turn(1);
        if l.w().stop {
            return m;
        }
        m.start();
        while !l.w().over {
            quic_turn(l, &mut e, 1, &mut reply);
            m.stop();
            l.exchange(1);
            m.start();
        }
        let _ = mode;
        assert!(!e.conn.as_ref().unwrap().is_handshaking());
        drop_conn(&mut e);
        m.stop();
        l.w().over = false;
        l.give(1);
        m.next();
    }
}

fn quic_client(l: &Link, cfg: Arc<rustls::ClientConfig>, mode: &str, secs: u64) -> Meter {
    pin(c"kx-client", 1);
    let mut m = Meter::new();
    let mut client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(cfg).unwrap()));
    client.transport_config(transport());
    let mut e = End { endpoint: Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None), handle: ConnectionHandle(0), conn: None };
    let mut reply = Vec::with_capacity(1 << 16);
    let since = Instant::now();
    while !m.done(since, secs) {
        m.start();
        l.w().ends[1].clear();
        let (h, conn) = e.endpoint.connect(l.w().now, client.clone(), addr(1), HOST).unwrap();
        e.handle = h;
        e.conn = Some(Box::new(conn));
        if mode == "early" && m.ops > 0 {
            let c = e.conn.as_mut().unwrap();
            assert!(c.has_0rtt(), "no 0-RTT offered");
            let id = c.streams().open(Dir::Bi).unwrap();
            c.send_stream(id).write(b"GET / 0-RTT").unwrap();
            c.send_stream(id).finish().unwrap();
        }
        for i in 0.. {
            assert!(i < 20, "no handshake");
            let sent = quic_turn(l, &mut e, 0, &mut reply);
            if !sent && !e.conn.as_ref().unwrap().is_handshaking() && l.w().ends[1].is_empty() {
                break;
            }
            m.stop();
            l.exchange(0);
            m.start();
            l.w().now += Duration::from_micros(100);
        }
        if mode == "early" && m.ops > BATCH {
            assert!(e.conn.as_ref().unwrap().accepted_0rtt(), "0-RTT refused");
        }
        drop_conn(&mut e);
        m.stop();
        l.w().over = true;
        l.exchange(0);
        m.next();
    }
    l.w().stop = true;
    l.give(0);
    m
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    PROFILE.store(std::env::var("KEX_PROFILE").is_ok(), Relaxed);
    let s = setup(&a);
    let secs = a.get(7).map_or(1, |x| x.parse().unwrap());
    let quic = a[2] == "quic";
    let ccfg = if a[3] == "full" { s.full.clone() } else { s.client.clone() };
    let l = Link {
        turn: AtomicU32::new(0),
        w: UnsafeCell::new(Wire { now: Instant::now(), over: false, stop: false, buf: [Vec::with_capacity(1 << 16), Vec::with_capacity(1 << 16)], ends: [Vec::with_capacity(64), Vec::with_capacity(64)] }),
    };
    let (mode, l) = (a[3].as_str(), &l);
    let (mut c, mut sv) = std::thread::scope(|t| {
        let sv = t.spawn(|| if quic { quic_server(l, s.server.clone(), mode) } else { tcp_server(l, s.server.clone(), mode) });
        let c = t.spawn(|| if quic { quic_client(l, ccfg, mode, secs) } else { tcp_client(l, ccfg, mode, secs) });
        (c.join().unwrap(), sv.join().unwrap())
    });
    if PROFILE.load(Relaxed) {
        eprintln!("ops {}", c.ops);
        return;
    }
    for (side, m) in [("client", &mut c), ("server", &mut sv)] {
        let n = m.ops as f64;
        let (ns, cyc) = (m.median(0), m.median(1));
        println!("rust\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{:.0}\t{:.0}\t{:.1}\t{:.0}", a[2], a[3], a[4], a[5], a[6], side, m.ops, ns, cyc, m.heap.0 as f64 / n, m.heap.1 as f64 / n);
    }
}
