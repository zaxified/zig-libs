// SPDX-License-Identifier: MIT

//! quinn-proto side of `zig build bench-quic` (the `cmp_*` rows; our side and
//! the list of differences are in `../bench_compare.zig`).
//!
//! Two connections joined by a buffer, no sockets, time handed in as an
//! argument. `<exe> <dir> <workload>` prints `name \t ns/op \t cycles/op \t
//! count`; `<exe> <dir> stat` prints datagrams per operation and the heap of an
//! idle connection.

use std::hint::black_box;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, Connection, ConnectionHandle, DatagramEvent, Dir, Endpoint, EndpointConfig,
    Event, ReadError, ServerConfig, StreamEvent, StreamId, TransportConfig, ValidationTokenConfig,
    VarInt, WriteError,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

// ---- settings, the same as `bench_compare.zig` ----
const STREAM_WINDOW: u32 = 1 << 20;
const CONN_WINDOW: u32 = 4 << 20;
const BATCH: usize = 16;
const STEP: Duration = Duration::from_micros(100);
const BULK: usize = 16 << 20;
const REQUESTS: usize = 1000;
const REQUEST: usize = 100;
const AT_ONCE: usize = 8;
const CHUNK: usize = 64 << 10;
static DATA: [u8; CHUNK] = [0x5a; CHUNK];

// ---- the test certificate of tlsserver (published fixtures), read from its source ----
const CERTS: &str = include_str!("../../../../tlsserver/src/test_certs.zig");

fn fixture(name: &str) -> Vec<u8> {
    let start = CERTS.find(&format!("pub const {name} = hx(")).expect("fixture");
    let body = &CERTS[start..start + CERTS[start..].find(");").unwrap()];
    let hex: String = body.split('"').skip(1).step_by(2).collect();
    (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// PKCS#8 around the P-256 scalar, with the public key out of the certificate.
fn pkcs8(scalar: &[u8], cert: &[u8]) -> Vec<u8> {
    // subjectPublicKeyInfo ends in BIT STRING 03 42 00 04 X Y.
    let at = cert.windows(4).position(|w| w == [0x03, 0x42, 0x00, 0x04]).expect("public key") + 3;
    let public = &cert[at..at + 65];
    let mut k = vec![
        0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
        0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30,
        0x6b, 0x02, 0x01, 0x01, 0x04, 0x20,
    ];
    k.extend_from_slice(scalar);
    k.extend_from_slice(&[0xa1, 0x44, 0x03, 0x42, 0x00]);
    k.extend_from_slice(public);
    k
}

// ---- configuration ----
struct Setup {
    client: ClientConfig,
    server: Arc<ServerConfig>,
    endpoint: Arc<EndpointConfig>,
}

fn setup(mtu: u16) -> Setup {
    let cert = fixture("p256_cert");
    let key = pkcs8(&fixture("p256_scalar"), &cert);
    let cert = CertificateDer::from(cert);

    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites = vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256];
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    let provider = Arc::new(provider);

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let mut c = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    c.alpn_protocols = vec![b"b".to_vec()];
    c.resumption = rustls::client::Resumption::disabled();

    let mut s = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)))
        .unwrap();
    s.alpn_protocols = vec![b"b".to_vec()];
    s.send_tls13_tickets = 0;

    let mut t = TransportConfig::default();
    t.max_concurrent_bidi_streams(VarInt::from_u32(100))
        .max_concurrent_uni_streams(VarInt::from_u32(3))
        .stream_receive_window(VarInt::from_u32(STREAM_WINDOW))
        .receive_window(VarInt::from_u32(CONN_WINDOW))
        .send_window(CONN_WINDOW as u64)
        .initial_mtu(mtu)
        .mtu_discovery_config(None)
        .datagram_receive_buffer_size(None);
    let t = Arc::new(t);

    let mut client = ClientConfig::new(Arc::new(QuicClientConfig::try_from(c).unwrap()));
    client.transport_config(t.clone());
    let mut server = ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(s).unwrap()));
    server.transport_config(t);
    let mut tokens = ValidationTokenConfig::default();
    tokens.sent(0);
    server.validation_token_config(tokens);
    Setup {
        client,
        server: Arc::new(server),
        endpoint: Arc::new(EndpointConfig::default()),
    }
}

// ---- two connections ----
struct End {
    endpoint: Endpoint,
    handle: ConnectionHandle,
    conn: Option<Box<Connection>>,
    addr: SocketAddr,
}

struct Pair {
    ends: [End; 2],
    now: Instant,
    datagrams: u64,
    buf: Vec<u8>,
    reply: Vec<u8>,
}

impl Pair {
    fn endpoint(s: &Setup, server: bool) -> Endpoint {
        let cfg = server.then(|| s.server.clone());
        Endpoint::new(s.endpoint.clone(), cfg, true, None)
    }

    /// Handshake, until both are connected and neither has anything to send.
    fn connect(s: &Setup, ends: [Endpoint; 2]) -> Pair {
        let now = Instant::now();
        let [mut ce, se] = ends;
        let addrs: [SocketAddr; 2] = ["127.0.0.1:50000".parse().unwrap(), "127.0.0.1:443".parse().unwrap()];
        let (ch, conn) = ce.connect(now, s.client.clone(), addrs[1], "localhost").unwrap();
        let mut p = Pair {
            ends: [
                End { endpoint: ce, handle: ch, conn: Some(Box::new(conn)), addr: addrs[0] },
                End { endpoint: se, handle: ConnectionHandle(0), conn: None, addr: addrs[1] },
            ],
            now,
            datagrams: 0,
            buf: Vec::with_capacity(BATCH * 1452),
            reply: Vec::new(),
        };
        for _ in 0..20 {
            let before = p.datagrams;
            p.turn();
            for e in &mut p.ends {
                if let Some(c) = e.conn.as_mut() {
                    while let Some(ev) = c.poll() {
                        if let Event::ConnectionLost { reason } = ev {
                            panic!("lost: {reason}");
                        }
                    }
                }
            }
            let up = p.ends.iter().all(|e| e.conn.as_ref().is_some_and(|c| !c.is_handshaking()));
            if up && p.datagrams == before {
                return p;
            }
        }
        panic!("no handshake");
    }

    fn new(s: &Setup) -> Pair {
        Pair::connect(s, [Pair::endpoint(s, false), Pair::endpoint(s, true)])
    }

    fn conn(&mut self, i: usize) -> &mut Connection {
        self.ends[i].conn.as_mut().unwrap()
    }

    /// Everything both have to send now, and the timers a tenth of a millisecond later.
    fn turn(&mut self) {
        for i in [1usize, 0] {
            loop {
                self.buf.clear();
                let now = self.now;
                let Some(c) = self.ends[i].conn.as_mut() else { break };
                let Some(t) = c.poll_transmit(now, BATCH, &mut self.buf) else { break };
                let seg = t.segment_size.unwrap_or(t.size);
                let from = self.ends[i].addr;
                let peer = &mut self.ends[1 - i];
                for chunk in self.buf[..t.size].chunks(seg) {
                    self.datagrams += 1;
                    self.reply.clear();
                    let data = BytesMut::from(chunk);
                    match peer.endpoint.handle(now, from, None, t.ecn, data, &mut self.reply) {
                        Some(DatagramEvent::ConnectionEvent(_, ev)) => {
                            peer.conn.as_mut().unwrap().handle_event(ev)
                        }
                        Some(DatagramEvent::NewConnection(incoming)) => {
                            let cfg = None;
                            let (h, conn) = peer.endpoint.accept(incoming, now, &mut self.reply, cfg).map_err(|e| e.cause).unwrap();
                            peer.handle = h;
                            peer.conn = Some(Box::new(conn));
                        }
                        Some(DatagramEvent::Response(_)) => panic!("endpoint answered"),
                        None => {}
                    }
                }
            }
        }
        for e in &mut self.ends {
            let Some(c) = e.conn.as_mut() else { continue };
            while let Some(x) = c.poll_endpoint_events() {
                if let Some(ev) = e.endpoint.handle_event(e.handle, x) {
                    c.handle_event(ev);
                }
            }
        }
        self.now += STEP;
        for e in &mut self.ends {
            let Some(c) = e.conn.as_mut() else { continue };
            if c.poll_timeout().is_some_and(|t| t <= self.now) {
                c.handle_timeout(self.now);
            }
        }
    }

    /// Read what there is; (octets, finished).
    fn read(c: &mut Connection, id: StreamId) -> (usize, bool) {
        let mut stream = c.recv_stream(id);
        let Ok(mut chunks) = stream.read(true) else { return (0, false) };
        let mut n = 0;
        let fin = loop {
            match chunks.next(usize::MAX) {
                Ok(Some(chunk)) => n += black_box(chunk.bytes).len(),
                Ok(None) => break true,
                Err(ReadError::Blocked) => break false,
                Err(e) => panic!("read: {e}"),
            }
        };
        let _ = chunks.finalize();
        (n, fin)
    }

    /// Write at most `left` octets; returns what is still left. Finishes at 0.
    fn write(c: &mut Connection, id: StreamId, mut left: usize) -> usize {
        while left > 0 {
            match c.send_stream(id).write(&DATA[..left.min(CHUNK)]) {
                Ok(n) => left -= n,
                Err(WriteError::Blocked) => return left,
                Err(e) => panic!("write: {e}"),
            }
        }
        c.send_stream(id).finish().unwrap();
        0
    }

    fn open(&mut self, dir: Dir) -> Option<StreamId> {
        self.conn(0).streams().open(dir)
    }

    /// One unidirectional stream of 16 MiB, client to server.
    fn bulk(&mut self) -> usize {
        let id = loop {
            if let Some(id) = self.open(Dir::Uni) {
                break id;
            }
            self.turn();
            while self.conn(0).poll().is_some() {}
            while self.conn(1).poll().is_some() {}
        };
        let mut left = BULK;
        let mut got = 0;
        loop {
            if left > 0 {
                left = Pair::write(self.conn(0), id, left);
            }
            self.turn();
            while self.conn(0).poll().is_some() {}
            let server = self.conn(1);
            while let Some(ev) = server.poll() {
                if let Event::Stream(StreamEvent::Opened { dir }) = ev {
                    while server.streams().accept(dir).is_some() {}
                }
            }
            let (n, fin) = Pair::read(server, id);
            got += n;
            if fin {
                assert_eq!(got, BULK);
                return got;
            }
        }
    }

    /// 1000 requests of 100 octets, one bidirectional stream each, 8 at a time.
    fn requests(&mut self, answer: usize) -> usize {
        // client: (stream, octets read); server: (stream, request octets, answer left)
        let mut client: Vec<(StreamId, usize)> = Vec::with_capacity(AT_ONCE);
        let mut server: Vec<(StreamId, usize, usize)> = Vec::with_capacity(AT_ONCE);
        let (mut opened, mut done, mut got) = (0, 0, 0);
        while done < REQUESTS {
            while client.len() < AT_ONCE && opened < REQUESTS {
                let Some(id) = self.open(Dir::Bi) else { break };
                let c = self.conn(0);
                assert_eq!(c.send_stream(id).write(&DATA[..REQUEST]).unwrap(), REQUEST);
                c.send_stream(id).finish().unwrap();
                client.push((id, 0));
                opened += 1;
            }
            self.turn();
            let s = self.conn(1);
            while let Some(ev) = s.poll() {
                match ev {
                    Event::Stream(StreamEvent::Opened { dir: Dir::Bi }) => {
                        while let Some(id) = s.streams().accept(Dir::Bi) {
                            server.push((id, 0, 0));
                            serve(s, &mut server, id, answer);
                        }
                    }
                    Event::Stream(StreamEvent::Readable { id }) => serve(s, &mut server, id, answer),
                    Event::Stream(StreamEvent::Writable { id }) => {
                        if let Some(i) = server.iter().position(|x| x.0 == id && x.2 > 0) {
                            server[i].2 = Pair::write(s, id, server[i].2);
                            if server[i].2 == 0 {
                                server.swap_remove(i);
                            }
                        }
                    }
                    _ => {}
                }
            }
            self.turn();
            let c = self.conn(0);
            while let Some(ev) = c.poll() {
                let Event::Stream(StreamEvent::Readable { id }) = ev else { continue };
                let Some(i) = client.iter().position(|x| x.0 == id) else { continue };
                let (n, fin) = Pair::read(c, id);
                client[i].1 += n;
                if fin {
                    assert_eq!(client[i].1, answer);
                    got += client[i].1;
                    done += 1;
                    client.swap_remove(i);
                }
            }
        }
        got
    }
}

/// The server's side of one request: read it, and answer when it is whole.
fn serve(c: &mut Connection, table: &mut Vec<(StreamId, usize, usize)>, id: StreamId, answer: usize) {
    let Some(i) = table.iter().position(|x| x.0 == id && x.2 == 0) else { return };
    let (n, fin) = Pair::read(c, id);
    table[i].1 += n;
    if fin {
        assert_eq!(table[i].1, REQUEST);
        table[i].2 = Pair::write(c, id, answer);
        if table[i].2 == 0 {
            table.swap_remove(i);
        }
    }
}

// ---- workloads ----
#[derive(Clone, Copy)]
enum Kind {
    Bulk,
    Requests(usize),
    Handshake,
}

fn parse(name: &str) -> (Kind, u16) {
    if name == "cmp_handshake" {
        return (Kind::Handshake, 1200);
    }
    let (head, mtu) = name.rsplit_once('_').expect("workload");
    let kind = match head {
        "cmp_bulk" => Kind::Bulk,
        "cmp_req1k" => Kind::Requests(1 << 10),
        "cmp_req64k" => Kind::Requests(64 << 10),
        _ => panic!("unknown workload {name}"),
    };
    (kind, mtu.parse().unwrap())
}

/// The operation of one workload, warmed up.
fn operation(name: &str) -> Box<dyn FnMut() -> usize> {
    let (kind, mtu) = parse(name);
    let s = setup(mtu);
    match kind {
        Kind::Handshake => {
            // The endpoints live on; a handshake makes and drops two connections.
            let mut ends = Some([Pair::endpoint(&s, false), Pair::endpoint(&s, true)]);
            Box::new(move || {
                let mut p = Pair::connect(&s, ends.take().unwrap());
                for e in &mut p.ends {
                    let mut c = e.conn.take().unwrap();
                    c.close(p.now, VarInt::from_u32(0), bytes::Bytes::new());
                    // Forgotten by the endpoint, or its tables grow without end.
                    let drained = quinn_proto::EndpointEvent::drained();
                    let _ = e.endpoint.handle_event(e.handle, drained);
                    black_box(&c);
                }
                let [a, b] = p.ends;
                ends = Some([a.endpoint, b.endpoint]);
                1
            })
        }
        Kind::Bulk => {
            let mut p = Pair::new(&s);
            p.bulk();
            Box::new(move || p.bulk())
        }
        Kind::Requests(answer) => {
            let mut p = Pair::new(&s);
            p.requests(answer);
            Box::new(move || p.requests(answer))
        }
    }
}

// ---- cycle counter: perf_event_open, user mode only ----
fn perf_open() -> Option<std::fs::File> {
    use std::os::fd::FromRawFd;
    // struct perf_event_attr, first 128 octets: type = HARDWARE (0), size,
    // config = CPU_CYCLES (0), flags (bit 5 exclude_kernel, bit 6 exclude_hv).
    let mut attr = [0u64; 16];
    attr[0] = 128 << 32;
    attr[5] = (1 << 5) | (1 << 6);
    // SAFETY: the attr buffer outlives the call and the kernel only reads it.
    let fd = unsafe { libc::syscall(libc::SYS_perf_event_open, attr.as_ptr(), 0, -1, -1, 0) };
    // SAFETY: a fresh descriptor we own.
    (fd >= 0).then(|| unsafe { std::fs::File::from_raw_fd(fd as i32) })
}

fn cycles(f: &mut Option<std::fs::File>) -> u64 {
    let mut b = [0u8; 8];
    match f.as_mut().map(|f| f.read_exact(&mut b)) {
        Some(Ok(())) => u64::from_ne_bytes(b),
        _ => 0,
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
        let t = Instant::now();
        let c0 = cycles(&mut cyc);
        for _ in 0..n {
            count = black_box(f());
        }
        bestc = bestc.min(cycles(&mut cyc).wrapping_sub(c0) as f64);
        best = best.min(t.elapsed().as_nanos() as f64);
    }
    let cc = if cyc.is_some() { bestc / n as f64 } else { 0.0 };
    println!("{}\t{:.1}\t{:.1}\t{}", name, best / n as f64, cc, count);
}

// ---- datagrams per operation, and the memory of an idle connection ----
fn heap() -> usize {
    // SAFETY: no arguments; glibc fills the struct.
    let m = unsafe { libc::mallinfo2() };
    m.uordblks + m.hblkhd
}

fn stat() {
    for mtu in [1200u16, 1452] {
        let s = setup(mtu);
        for (label, kind) in [("cmp_bulk", Kind::Bulk), ("cmp_req1k", Kind::Requests(1 << 10)), ("cmp_req64k", Kind::Requests(64 << 10))] {
            let mut p = Pair::new(&s);
            let run = |p: &mut Pair| match kind {
                Kind::Bulk => p.bulk(),
                Kind::Requests(a) => p.requests(a),
                Kind::Handshake => unreachable!(),
            };
            run(&mut p);
            let before = p.datagrams;
            run(&mut p);
            println!("{label}_{mtu}\t{}", p.datagrams - before);
        }
    }
    let s = setup(1200);
    println!("cmp_handshake\t{}", Pair::new(&s).datagrams);

    // Idle: after a handshake, one request with an answer of 100 000 octets and
    // five seconds of quiet. What dropping the connections gives back to malloc
    // (rustls and aws-lc included), per connection.
    const N: usize = 200;
    let mut pairs: Vec<Pair> = (0..N)
        .map(|_| {
            let mut p = Pair::new(&s);
            let id = p.open(Dir::Bi).unwrap();
            let c = p.conn(0);
            c.send_stream(id).write(&DATA[..REQUEST]).unwrap();
            c.send_stream(id).finish().unwrap();
            let mut table = Vec::new();
            let mut got = 0;
            let mut fin = false;
            while !fin {
                p.turn();
                let server = p.conn(1);
                while let Some(ev) = server.poll() {
                    if let Event::Stream(StreamEvent::Opened { .. }) = ev {
                        while let Some(id) = server.streams().accept(Dir::Bi) {
                            table.push((id, 0, 0));
                            serve(server, &mut table, id, 100_000);
                        }
                    }
                }
                let c = p.conn(0);
                while c.poll().is_some() {}
                let (n, f) = Pair::read(c, id);
                got += n;
                fin = f;
            }
            assert_eq!(got, 100_000);
            for _ in 0..200 {
                p.turn();
            }
            p.now += Duration::from_secs(5);
            for _ in 0..20 {
                p.turn();
                while p.conn(0).poll().is_some() {}
                while p.conn(1).poll().is_some() {}
            }
            p.buf = Vec::new();
            p
        })
        .collect();
    for (side, label) in [(0, "client"), (1, "server")] {
        let before = heap();
        for p in &mut pairs {
            p.ends[side].conn = None;
        }
        println!("idle_{label}\t{}", (before - heap()) / N);
    }
    println!("struct_connection\t{}", std::mem::size_of::<Connection>());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let name = args.get(2).map(String::as_str).unwrap_or("stat");
    eprintln!("quinn-proto 0.11.19, rustls 0.23 (aws-lc-rs)");
    if name == "stat" {
        stat();
    } else {
        bench(name, operation(name));
    }
}
