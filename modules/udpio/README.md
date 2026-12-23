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
- batched receive (`recvmmsg`) and send (`sendmmsg`);
- "don't fragment, don't believe ICMP" (`IP_PMTUDISC_PROBE`), buffer sizes, the
  kernel's drop counter;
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
    var it = d.segments();
    while (it.next()) |datagram| {
        try s.send(io, .{ .to = &d.from, .data = datagram, .source = d.meta.local });
    }
}
```

[`example/main.zig`](example/main.zig) is a runnable one with two steered
workers (`zig build run-example-udpio`).

## Things to know

- **`send` blocks the calling thread** in `poll(2)` when the send buffer is
  full, in 10 ms slices with `io.checkCancel` between them; it does not block
  through `io`. A fiber-based `std.Io` has to submit its own `sendmsg` and
  `recvmsg` with `encodeControl` / `decodeControl`, or use the next point.
- **`Socket.wrap(socket, .{ .syscalls = false })`** goes through `std.Io`
  operations only: for a simulated `Io` or a handle that is not a kernel
  descriptor. One message per receive, one per segment on send; no ECN, source
  address, GSO, GRO, metadata or steering.
- **Steering and GRO:** a GSO batch or a coalesced run is steered once, by its
  first datagram. Route every segment again after `receive` and hand over the
  ones that name another worker.
- **Socket index = order of `bind`**, and it shifts when a member closes.
- With GRO on, give every slot 64 KiB; a smaller one truncates.

Provenance: written from the Linux manual pages (`udp(7)`, `ip(7)`, `ipv6(7)`,
`socket(7)`, `cmsg(3)`) and the public kernel ABI headers (constants);
quinn-udp (MIT OR Apache-2.0) was studied for behavior and traps, no code
copied; see [`NOTICE`](NOTICE).
