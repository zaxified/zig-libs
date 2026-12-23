// SPDX-License-Identifier: MIT
//! The quinn-udp side of `modules/udpio/tools/bench.zig`: the same volume, the
//! same datagram and batch sizes, the same output line. `sendmmsg` is not a
//! mode here: quinn-udp sends several datagrams only with GSO.

use quinn_udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const SEGMENT: usize = 1200;
const PER_SEND: usize = 54;
const SENDS: usize = 30_000;

fn thread_cpu() -> u64 {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    ts.tv_sec as u64 * 1_000_000_000 + ts.tv_nsec as u64
}

fn wait(socket: &UdpSocket, events: i16) {
    let mut fd = libc::pollfd { fd: socket.as_raw_fd(), events, revents: 0 };
    unsafe { libc::poll(&mut fd, 1, 10) };
}

fn setup(gro: bool) -> io::Result<(UdpSocket, UdpSocketState)> {
    let socket = UdpSocket::bind("127.0.0.1:0")?;
    let state = UdpSocketState::new(UdpSockRef::from(&socket))?;
    state.set_recv_buffer_size(UdpSockRef::from(&socket), 4 << 20)?;
    state.set_send_buffer_size(UdpSockRef::from(&socket), 4 << 20)?;
    if !gro {
        // quinn-udp switches UDP_GRO on by itself.
        let off: libc::c_int = 0;
        let rc = unsafe {
            libc::setsockopt(socket.as_raw_fd(), libc::SOL_UDP, 104, &off as *const _ as *const _, 4)
        };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok((socket, state))
}

fn send(socket: &UdpSocket, state: &UdpSocketState, transmit: &Transmit<'_>) -> io::Result<()> {
    loop {
        match state.try_send(UdpSockRef::from(socket), transmit) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => wait(socket, libc::POLLOUT),
            Err(e) => return Err(e),
        }
    }
}

fn run(mode: &str) -> io::Result<()> {
    let gro = mode == "gsogro";
    let (rx, rx_state) = setup(gro)?;
    let (tx, tx_state) = setup(false)?;
    let to: SocketAddr = rx.local_addr()?;
    let done = Arc::new(AtomicBool::new(false));
    let flag = done.clone();
    let slot = if gro { 65536 } else { 2048 };
    let receiver = std::thread::spawn(move || -> io::Result<(u64, u64, u64)> {
        let start = thread_cpu();
        let mut buffer = vec![0u8; quinn_udp::BATCH_SIZE * slot];
        let mut meta = [RecvMeta::default(); quinn_udp::BATCH_SIZE];
        let (mut octets, mut count) = (0u64, 0u64);
        'outer: loop {
            let mut iovs: Vec<IoSliceMut<'_>> = buffer.chunks_mut(slot).map(IoSliceMut::new).collect();
            let n = match rx_state.recv(UdpSockRef::from(&rx), &mut iovs, &mut meta) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    wait(&rx, libc::POLLIN);
                    continue;
                }
                Err(e) => return Err(e),
            };
            for m in &meta[..n] {
                if m.len == 1 {
                    break 'outer;
                }
                octets += m.len as u64;
                count += m.len.div_ceil(m.stride.max(1)) as u64;
            }
        }
        let cpu = thread_cpu() - start;
        flag.store(true, Ordering::Release);
        Ok((octets, count, cpu))
    });
    let data = vec![0x61u8; PER_SEND * SEGMENT];
    let transmit = |contents: &'static [u8], segment_size| Transmit {
        destination: to,
        ecn: None,
        contents,
        segment_size,
        src_ip: None,
    };
    let data: &'static [u8] = data.leak();
    let t0 = Instant::now();
    let cpu0 = thread_cpu();
    match mode {
        "plain" => {
            for _ in 0..SENDS * PER_SEND {
                send(&tx, &tx_state, &transmit(&data[..SEGMENT], None))?;
            }
        }
        _ => {
            for _ in 0..SENDS {
                send(&tx, &tx_state, &transmit(data, Some(SEGMENT)))?;
            }
        }
    }
    let send_cpu = thread_cpu() - cpu0;
    let secs = t0.elapsed().as_secs_f64();
    while !done.load(Ordering::Acquire) {
        send(&tx, &tx_state, &transmit(&data[..1], None))?;
        std::thread::sleep(Duration::from_millis(1));
    }
    let (octets, count, recv_cpu) = receiver.join().expect("receiver panicked")?;
    if mode.starts_with("gso") && tx_state.max_gso_segments() == 1 {
        return Err(io::Error::other("GSO was refused"));
    }
    let sent = (SENDS * PER_SEND * SEGMENT) as f64;
    println!(
        "quinn-udp {mode} sent_GB={:.3} recv_GB={:.3} recv_Mdgram_s={:.3} send_cpu_s_per_GB={:.4} recv_cpu_s_per_GB={:.4}",
        sent / 1e9,
        octets as f64 / 1e9,
        count as f64 / secs / 1e6,
        send_cpu as f64 / 1e9 / (sent / 1e9),
        recv_cpu as f64 / 1e9 / (octets as f64 / 1e9),
    );
    Ok(())
}

fn main() -> io::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        for mode in ["plain", "gso", "gsogro"] {
            run(mode)?;
        }
    } else {
        for mode in &args {
            run(mode)?;
        }
    }
    Ok(())
}
