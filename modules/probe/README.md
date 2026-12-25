# probe

TCP-connect service-reachability probing: is a `host:port` accepting connections,
and how fast? Complements the sibling `icmp` (host liveness) and `traceroute`
(path) modules with the third network-tail question — service reachability.

The technique is `nmap -sT` / `fping`-style: attempt a TCP connection; a completed
handshake is `up` (with the measured connect RTT), an actively refused connection
is `refused` (a fast, definitive negative — host present, port closed), no answer
within the timeout is `timeout`, a DNS/other failure is `error`, and an attempt the
caller's own `std.Io` cancellation cut short is `canceled` (distinct from `error` —
nothing about the host failed). Repeat N times per target for min/avg/max/loss, and
fan out across a target list with a bounded worker count.

**Pick the right connector.** `PosixConnector` (recommended, Linux) does a
non-blocking connect and a `poll` bounded by your budget, then reads
`SO_ERROR` — `timeout_ms` is a *real* per-attempt timeout. `LiveConnector` is
the portable `std.Io.net` path, whose `std.Io.Threaded` backend cannot abort a
connect: the attempt blocks for the OS default and only the *outcome* respects
the budget (a connect that succeeds past it is reported `timeout` with the real
RTT). Measured against a black-holed target with a 200 ms budget:
**200.3 ms vs 134 367 ms**.

**Neither bounds DNS.** `poll` bounds the connect; name resolution is a second
place a `host:port` attempt blocks, bounded only by the system resolver's own
timeout (`options timeout:` in `/etc/resolv.conf`, default 5 s). So a 1 s probe
of a name whose nameserver is dark blocks ~5 s. `PosixConnector` says so rather
than hiding it: `.resolve = .literal_only` never calls a resolver (wall clock =
your budget — resolve once up front and probe literals, which is what a health
checker wants), while `.system` charges the lookup against the budget so the
*classification* is honest even though the wall clock is not. An IP literal
never reaches the resolver in either mode.

- No small pure-Zig TCP-connect prober exists.
- **Platform:** the engine is portable — all connection I/O goes through an
  injectable `Connector` seam, so the classify/aggregate/fan-out logic is pure
  and offline-testable; only the connectors touch the OS. `LiveConnector` is
  `std.Io.net`, `PosixConnector` is Linux (Zig 0.16 moved the socket wrappers
  out of `std.posix`, so a libc-free build reaches `socket`/`connect`/`poll`/
  `getsockopt` only through `std.os.linux`).
- **Model after:** `nmap -sT` / `fping`-style fan-out (technique, public knowledge).
- **Deps:** `netaddr` (target address parse/format, incl. `[v6]:port`),
  `latency-stats` (per-target min/avg/max/loss), `clock` (the monotonic read).

Layers: `probeTcp` — one connect attempt → `Result { kind, rtt_ns, errno, err_name, addr, resolve_ns }` (`resolve_ns`: the time of the name lookup, apart from the connect; `PosixConnector` only; `addr`: the address that answered, for `up` and `refused`; `LiveConnector` knows it only for an IP literal);
`probeTarget` — N reps of one target → aggregated min/avg/max/loss;
`probeMany` — fan out a target list with bounded concurrency, order-stable; the batch is bounded
(`max_targets`, `max_repetitions`, `max_workers` and `max_attempts` = targets × count, over which it is
`error.TooManyAttempts`).
An optional app-level check hook runs after the handshake. `Target.parse`
accepts `host:port` and `[v6]:port`.

`Result`'s classification into `Status` (`up`/`refused`/`timeout`/`canceled`/`error`)
stays the whole decision surface, but a non-`up` result *may also* carry the connector's
underlying error: `errno` (the raw `SO_ERROR`/`connect()` code) from `PosixConnector`,
`err_name` (a `@errorName` string) from `LiveConnector` — never both, both null
for `.up`, and **both null on the several `.error` exits that have no error to name**
(SPEC lists them). Treat them as optional; `r.errno.?` on a non-`up` result will
eventually panic. Useful when the classification alone is not enough, e.g. logging
`EHOSTUNREACH` vs `ENETUNREACH` even though both are `.error`. `canceled` means the
caller's own `std.Io` task was canceled (`Future.cancel`) — seen by `LiveConnector`'s
connect, `PosixConnector`'s `.system` lookup or an `IoSleeper` interval — not that anything
about the target failed; it ends the run, every repetition and target not yet probed is
`.canceled` too. A name with several addresses is raced (RFC 8305), and `rtt_ns` is the
winning connect alone.

```zig
const probe = @import("probe");

var pc: probe.PosixConnector = .{ .resolve = .literal_only };
const r = probe.probeTcp(.{ .host = "10.0.0.7", .port = 443 }, .{
    .connector = pc.connector(),
    .timeout_ms = 1000, // a real wall-clock bound on this attempt
});
switch (r.kind) {
    .up => {}, // r.rtt_ns is the connect latency
    .refused, .timeout, .canceled, .@"error" => {},
}
```

**Options for multi-homed hosts and tcping-style runs.**

- `PosixConnector.source` (`?netaddr.Ip`) binds the local address before
  connecting (blackbox_exporter's `source_ip_address`); `PosixConnector.device`
  (`?[]const u8`, at most 15 bytes) pins the socket to an interface with
  `SO_BINDTODEVICE`. A source of the wrong family, an address not on the host,
  an unknown interface or missing privilege (`EPERM` before Linux 5.7) is an
  `.error` Result carrying the kernel's `errno` (none for the pure validation
  failures), never a panic.
- `PosixConnector.ip_protocol` is `.any` (default), `.ip4`, `.ip6`,
  `.prefer_ip4` or `.prefer_ip6`. The first three after `.any` are blackbox's
  `preferred_ip_protocol` with `ip_protocol_fallback: false`; the `prefer_*`
  pair is the same with fallback `true` (preferred family first, the other as
  fallback). An IP literal of an excluded family is an `.error` Result.
- `Options.interval` pauses between the repetitions of one target (not
  before the first, not after the last, not between targets):
  `var s: probe.IoSleeper = .{ .io = io }; … .interval = .{ .ms = 1000, .sleeper = s.sleeper() }`.

Tests are offline-first: a scripted fake `Connector` + a virtual clock drive the
classify/aggregate/concurrency-bound paths deterministically (`Target.parse`
including `[v6]:port` covered). The timeout itself cannot be tested that way, so
live tests drive it on loopback — including a **black hole** (a listener whose
one-slot accept queue is full, so Linux drops further SYNs) to assert the wall
clock, and the same black hole through `LiveConnector` to show the old path does
not come back. Source/device binding is tested on loopback (source `127.0.0.2`,
the accepted peer address is checked; device `lo`). All hermetic: loopback only, no resolver traffic, no netns.

## Not provided

UDP/ICMP probing, raw or SYN scans, banner grabbing and send/expect over the open connection, TLS or
protocol handshakes, port-range sweeping, IPv6 zone ids, a name-resolution bound by the timeout, and a
`PosixConnector` outside Linux. See SPEC *What is deliberately not done* and *Backlog / deferred*.

Provenance: clean-room — implements the standard TCP-connect probing technique
(`nmap -sT` / `fping` fan-out, public knowledge); no third-party source consulted
or copied — behavior only. Deps `netaddr`, `latency-stats` and `clock` are sibling modules.
Data: `tools/blackbox_probe/blackbox.yml` is a fixture of our own tooling that runs
Ubuntu's blackbox_exporter binary as a black-box oracle (no source of it read or copied).
