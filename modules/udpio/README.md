# udpio

A UDP socket with what a datagram protocol (QUIC, DTLS, DNS, syslog) needs and
`std.Io` does not offer, on Linux:

- `SO_REUSEPORT` and the other options that must precede `bind`;
- the local address and interface of every datagram (`IP_PKTINFO`,
  `IPV6_PKTINFO`), also v4-mapped on a dual-stack socket, and the reply sent
  from it;
- ECN read and written per datagram;
- GSO (`UDP_SEGMENT`) on send, with a fallback to one message per segment, and
  GRO on receive;
- batched receive (`recvmmsg`) and send (`sendmmsg`), also to many
  destinations in one call (`sendMany`);
- "don't fragment, don't believe ICMP" (`IP_PMTUDISC_PROBE`), buffer sizes, the
  kernel's drop counter;
- when a marked datagram left (`tx_timestamps`, `takeQueued`), and the network
  card's receive time (`rx_hardware_timestamps`; not tested on hardware);
- the kernel's receive time per datagram (`timestamps`) and the socket's error
  queue (`recv_errors`, `takeErrors`): ICMP and local errors with their
  destination, ICMP type and code and, for "too big", the MTU;
- steering of a reuseport group by one octet of the payload, with a classic BPF
  program that needs no privilege;
- `encodeControl` / `decodeControl`, the control messages as pure functions, for
  a caller that submits to its own ring.

- **Status:** new module.
- **Model after:** quinn-udp (Rust).
- **Platform:** Linux.

## Use

```zig
const udpio = @import("udpio");

var s = try udpio.Socket.bind(io, .{ .ip4 = .loopback(4433) }, .{ .reuse_port = true });
defer s.close(io);

var datagrams: [16]udpio.Datagram = undefined;
var controls: [16]udpio.Batch.Control = undefined;
var buffer: [16 * 65536]u8 = undefined; // 64 KiB a slot because of GRO
for (try s.receive(io, .init(&datagrams, &controls, &buffer), .none)) |*d| {
    if (d.truncated or d.control_truncated) continue;
    var it = d.segments();
    while (it.next()) |datagram| {
        // One peer's datagram can make its reply fail; drop that reply only.
        s.send(io, .{ .to = &d.from, .data = datagram, .source = d.meta.local }) catch |err| switch (err) {
            error.Canceled => |e| return e,
            else => std.log.debug("reply to {f}: {t}", .{ d.from, err }),
        };
    }
}
```

[`example/main.zig`](example/main.zig) is a runnable one with two steered
workers (`zig build run-example-udpio`).

## Things to know

- **`send` blocks the calling thread** in `poll(2)` when the send buffer is
  full, in 10 ms slices with `io.checkCancel` between them; it does not block
  through `io`. **`trySend` never waits**: it returns how many octets left (whole
  datagrams), or `error.WouldBlock` when none did. A fiber-based `std.Io` uses
  it with its own wait, submits its own `sendmsg` and `recvmsg` with
  `encodeControl` / `decodeControl` / `SockAddr`, or uses the next point.
- **`receive` waits through `std.Io`**, except on a socket that `wrap` found
  non-blocking, with `SO_RCVTIMEO` or connected, which it polls itself (the
  thread blocks). `wrap` looks once: do not set these on `net.handle` later.
  **`tryReceive` never waits**: it returns what has arrived, possibly nothing.
- **A connected socket** (only through `wrap`) hears of ICMP once, by name,
  from the next send or receive: `ConnectionRefused`, `HostUnreachable`,
  `NetworkUnreachable`, `AccessDenied`, `MessageOversize`, `ProtocolError`.
- **A socket of the caller's**: `Socket.adopt(fd, options)` sets them on it, but for `reuse_port` and `ip6_only`,
  checks that it is UDP, bound and not connected, and leaves it to the caller to close. `wrap` sets nothing.
- **`recv_errors`** (off by default, `IP_RECVERR`): without it an unconnected
  socket hears of no ICMP error. With it `send` does not report an earlier
  datagram's error as its own (8 tries; a datagram above the MTU may be queued
  twice), `receive` returns an empty slice when errors are queued, and
  `takeErrors` takes them; an untaken error makes `receive` return at once every
  time, and the queue is charged to the receive buffer, so arriving datagrams are
  lost in time. ICMP can be forged by anybody who guesses the flow: treat a
  queued error as a hint.
- **`sendMany`** takes a slice of `Outgoing` and stops at the first that
  fails: `Sent.count` left, `Sent.err` is about the next one. Drop it and call
  again with the rest.
- **Transmit timestamps** are asked per message (`.tx_timestamp = .{ .id = n }`,
  an id needs Linux 6.13; `.{}` gets the kernel's count) on a socket bound with
  `tx_timestamps`, and read with `takeQueued`. A queued one makes `receive`
  return empty at once until taken.
- **Send errors are per datagram.** Port 0, a broadcast or multicast address as
  the source (`meta.local` is the address the request was sent to, so it may be
  one), an interface that is gone: drop the reply and go on.
- **One thread may receive while another sends.** Two threads sending on one
  `Socket` race.
- **`Socket.wrap(socket, .{ .syscalls = false })`** goes through `std.Io`
  operations only: for a simulated `Io` or a handle that is not a kernel
  descriptor. One message per receive, one per segment on send; no ECN, source
  address, GSO, GRO, metadata or steering. A real descriptor given this way has
  to be blocking and without `SO_RCVTIMEO` (`std.Io.Threaded` cannot take
  EAGAIN).
- **Steering and GRO:** a GSO batch or a coalesced run is steered once, by its
  first datagram. Route every segment again after `receive` and hand over the
  ones that name another worker.
- **Socket index = order of `bind`.** When a member closes, the last member of
  the group takes its index (`socket(7)`); the others keep theirs. A map from
  worker ids to indices has to follow that.
- With GRO on, give every slot 64 KiB; a smaller one truncates, and the last
  piece of a truncated run looks like a datagram: check `truncated`.

Provenance: written from the Linux manual pages (`udp(7)`, `ip(7)`, `ipv6(7)`,
`socket(7)`, `cmsg(3)`) and the public kernel ABI headers (constants);
quinn-udp (MIT OR Apache-2.0) was studied for behavior and traps, no code
copied; see [`NOTICE`](NOTICE).
