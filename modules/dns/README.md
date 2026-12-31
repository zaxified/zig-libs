# dns

DNS resolver: RFC 1035 message codec + UDP/TCP/DoT/DoQ/DoH transports, forward
(A/AAAA) and reverse (PTR) lookups, and the client side of RFC 2136 dynamic
update under RFC 8945 TSIG (what `nsupdate` does).

- The /etc/hosts + UDP-PTR core, the general codec, TCP, EDNS(0) and DoH fill a
  real std gap (`std.Io.net.HostName.lookup` is forward-only and opaque — no
  PTR, no server/transport control, no DoH).
- **Model after:** Go `net` dnsclient + `miekg/dns` (message codec) / c-ares;
  RFC 1035 (wire format), RFC 8484 (DoH).
- **Deps:** `netaddr` (address parse/format, reverse-name construction,
  RFC 6724 result ordering), `http` (DoH transport), `tlsclient` (DoT), `quic` (DNS over QUIC, behind `-Ddns-doq`), `b64ct` (TSIG secrets), `unitext` (IDNA, behind `-Ddns-idna`), `std.json` (DoH-JSON),
  `std.Io.net` (UDP/TCP).

Provenance: clean-room from RFC 1035 (wire), RFC 8484 (DoH), RFC 2782 (SRV)
and RFC 8659 (CAA) throughout, including the `/etc/hosts` + UDP-PTR core;
design references `miekg/dns` (BSD-3-Clause) and c-ares (MIT) — behavior only,
no source copied. Recorded, together with the live-capture reasoning for
`src/goldens.zig`, in [`NOTICE`](NOTICE) beside this file. No fping code is
involved — fping has no resolver at all, and an earlier note claiming
derivation was a bookkeeping error.

## Layout

| File | Role |
|------|------|
| `src/message.zig` | Pure wire codec: encode query / decode response — header, question, RR sections, **name-compression pointers** (strictly-backwards rule + jump budget: loops impossible), A/AAAA/PTR/CNAME/NS/MX/TXT/SOA/SRV/CAA, EDNS(0) OPT. No I/O; golden-byte tested; fuzzed. |
| `src/config.zig` | `/etc/resolv.conf` + `/etc/hosts` parsing, Go-`nameList` search expansion. Pure string logic, checked against glibc's own behaviour on the same files (`tools/config_oracle.py`). |
| `src/Resolver.zig` | Blocking client: UDP (TC bit → TCP retry), TCP (2-byte length prefix), DoH POST/GET (`application/dns-message`), DoH-JSON (`application/dns-json`). |
| `src/doq.zig` | DNS over QUIC (RFC 9250), the connection behind `transport = .quic`: one `quic.Connection` over a UDP socket of its own, driven by the calling thread (between two queries by a task, with `doq_drive`); a stream per query, Message ID 0 on the wire. |
| `src/sessions.zig` | The session tickets of DoT and DoQ servers (`dot_resumption`, `doq_resumption`): four names per transport, a ticket offered once and only from the local address it came to. |
| `src/CachingResolver.zig` | Answer cache over the high-level lookups: key (kind, lowercased name), positive/negative TTL clamps, no-SOA and partial rules, serve-stale + failure recheck, per-key backoff, optional network budget, bounded LRU table, `std.Io.Mutex`. Loopback-stub tests with an injected clock. |
| `src/update.zig` | RFC 2136 UPDATE: `Builder` (every prerequisite and update form of §2.4/§2.5, uncompressed, sections in order) + `send` (fresh id, optional TSIG, signed reply required). |
| `src/tsig.zig` | RFC 8945 TSIG: `sign` / `verify` with HMAC-SHA1/224/256/384/512, request→response MAC chaining, BIND-style peer errors; secret handled under a dead-stack burn. |
| `src/rdata.zig` | Typed views of TLSA (RFC 6698), SSHFP (RFC 4255), URI (RFC 7553), NAPTR (RFC 3403) and SVCB/HTTPS (RFC 9460) rdata: `dns.rdata.parse(T, arena, rec)` over `Record.data.unknown` (no new `Record.Data` variant, so `dnssec`'s switches are unchanged). SvcParams are validated (ascending keys, §7 value shapes, `mandatory` cross-check) and read through `alpn`/`port`/`ipv4hint`/`ipv6hint`/`ech`/`mandatory`. Golden vectors from dnspython (`tools/rdata_oracle.py` -> `src/rdata_vectors.zig`); fuzzed (`dns-rdata`). |
| `src/root.zig` | Vocabulary re-exports + netaddr bridges (`reverseName`, `recordIp`). |
| `src/goldens.zig`, `src/go_oracle.zig` (+ `go_oracle_vectors.zig`), `src/rdata_vectors.zig`, `src/tsig_vectors.zig`, `src/config_oracle_test.zig` | Frozen oracle data and their replay tests: six real Google DNS replies, Go `dnsmessage` verdicts, dnspython-made rdata and TSIG vectors, glibc's resolv.conf/hosts behaviour. Producers are in `tools/`. |
| `src/fuzz_test.zig`, `src/sweep_test.zig`, `src/stackprobe_test.zig` | `DNS_FUZZ` harnesses, no-panic sweep tests, the dead-stack probe of `tsig.sign` / `tsig.verify`. `src/burn.zig` is the stack burn `tsig` runs its secret under. |
| `src/testdata/reply_*.bin` | Three replies captured off a real loopback socket by `tools/interop.zig`: one lying about the question, one with no question section, one honest. Replayed hermetically by `Resolver.zig`. |
| `tools/interop.zig` | The live half of that anchor: a hostile UDP server on 127.0.0.1 answering a real `query()` from a real second thread. `zig build interop-dns` (no peer, no network); `-- --capture` re-takes the frames. Never compiled into `test-dns`. |

## Usage

```zig
const dns = @import("dns");

var resolver = dns.Resolver.init(io, gpa, .{});
defer resolver.deinit();

// getaddrinfo-like: /etc/hosts first, then A + AAAA with the search list,
// RFC 6724-ordered on Linux. Every high-level lookup returns the same shape,
// `Lookup(T)`: items + status + ttl_s + canonical + authenticated (+ partial).
var ips = try resolver.lookupIp("example.com");
defer ips.deinit();
for (ips.items) |ip| std.debug.print("{f}\n", .{ip});
switch (ips.status) {
    .found => {},
    .nxdomain => std.debug.print("no such host\n", .{}), // RCODE 3
    .nodata => std.debug.print("exists, no address\n", .{}), // NOERROR, empty
}
// How long it may be cached (smallest record/CNAME TTL, or the SOA's negative
// TTL for an empty answer; null for a literal or /etc/hosts), where the CNAME
// chain ends, and -- only with `.authentic_data = true` towards a validating
// resolver you trust -- whether every reply carried AD.
_ = .{ ips.ttl_s, ips.canonical, ips.authenticated };
// `partial`: one family (A or AAAA) failed while the other answered.
if (ips.partial) std.debug.print("one family missing\n", .{});

// Any record type; caller inspects rcode/answers, message owns its memory.
var msg = try resolver.resolve("example.com", .mx);
defer msg.deinit();
for (msg.answers) |rec| switch (rec.data) {
    .mx => |mx| std.debug.print("{d} {s}\n", .{ mx.preference, mx.exchange }),
    else => {},
};

// Typed lookups (Go's net.LookupMX / LookupNS / LookupTXT / LookupCNAME /
// LookupSRV), same result shape: only records owned by the name that answered
// (or by a CNAME target chained from it) count. MX is sorted by preference
// (equal ones in random order, RFC 5321 §5.1); SRV is in RFC 2782 order
// (priority, then weighted random), a "." target = service not available =
// `found` with no item; TXT joins the strings of each record.
// error.ServerFailed for any rcode but NOERROR/NXDOMAIN.
var mx = try resolver.lookupMx("example.com");
defer mx.deinit();
for (mx.items) |m| std.debug.print("{d} {s}\n", .{ m.preference, m.host });
var srv = try resolver.lookupSrv("sip", "tcp", "example.com"); // _sip._tcp.example.com
defer srv.deinit();
var cname = try resolver.lookupCname("www.example.com"); // .items = aliases, .canonical = the end
defer cname.deinit();

// Reverse (PTR): hosts file first, then in-addr.arpa / ip6.arpa via netaddr.
var names = try resolver.reverse(netaddr.parseIp("8.8.8.8").?);
defer names.deinit();
for (names.items) |n| std.debug.print("{s} (ttl {?d})\n", .{ n, names.ttl_s });

// A copy independent of the resolver and the original (what a cache keeps).
var kept = try names.clone(gpa);
defer kept.deinit();

// DNS-over-HTTPS (RFC 8484) — same API, different transport:
var doh = dns.Resolver.init(io, gpa, .{ .doh_url = "https://dns.google/dns-query" });
defer doh.deinit();
var m2 = try doh.query("example.com", .aaaa);
defer m2.deinit();

// Low-level codec, transport-agnostic — a codec-only consumer never needs
// to name `dns.message` (which would pull in `Resolver`, and with it `http`):
var buf: [dns.max_query_len]u8 = undefined;
const packet = try dns.encodeQuery(&buf, "example.com", .a, .{ .id = 1 });
var decoded = try dns.decode(gpa, response_bytes);
defer decoded.deinit();
// The decoded form is capped at 1 MiB (`error.DecodedTooLarge`; every
// legitimate 64 KiB message stays under 0.45 MB); raise or lower it with
// `dns.decodeWith(gpa, bytes, .{ .max_decoded_bytes = n })`.

// RFC 2136 dynamic update, TSIG-signed (BIND: `key "acme." { algorithm
// hmac-sha256; secret "..."; };`) -- e.g. publishing an ACME DNS-01 record:
const key: dns.tsig.Key = .{ .name = "acme.", .secret = decoded_secret };
var ubuf: [1024]u8 = undefined;
var b = try dns.update.Builder.init(&ubuf, "example.org");
var rd: [256]u8 = undefined;
try b.add("_acme-challenge.example.org", .txt, 60, try dns.update.txtRdata(&rd, txt_value));
var primary = dns.Resolver.init(io, gpa, .{});
defer primary.deinit();
const rcode = try dns.update.send(&primary, primary_ip, &b, .{ .key = &key });
if (rcode != .no_error) return error.UpdateRefused;
```

### Answer cache

```zig
// TTL clamps, negative caching (RFC 2308), serve-stale (RFC 8767), per-key
// failure backoff, a bounded LRU table; thread-safe. The cache owns its
// Resolvers (made from the Options, at most `max_concurrent_lookups` = 8), so
// misses on different names run in parallel. `gpa` must be thread-safe.
// `cache.resetFailures()` clears every key's failure backoff (network is back).
// `cache.forget(.ip, name)` / `forgetReverse` / `forgetSrv` drop one key (answer + backoff).
// `.cache`/`.stale` `lookupIp` hits are re-sorted by RFC 6724 (`resort_ip_hits`).
var cache = try dns.CachingResolver.init(gpa, io, .{}, .{ .stale_s = 3600 });
defer cache.deinit();

var ans = try cache.lookupIp("example.com"); // also reverse/lookupMx/Ns/Txt/Cname/Srv
defer ans.deinit(); // ans.lookup is the caller's own copy
// ans.source: .network (asked just now), .cache, or .stale (the network failed);
// ans.lookup.ttl_s: seconds of cache life left.
// ans.stale_reason: ?Error, why a .stale answer was served (the stale window counts from expiry).
std.debug.print("{d} addresses, {t}\n", .{ ans.lookup.items.len, ans.source });
```

### Typed rdata (TLSA, SSHFP, URI, NAPTR, SVCB/HTTPS)

```zig
// rec.ty == .https (or .svcb); rec.data is the raw `.unknown` rdata.
const https = try dns.rdata.parse(dns.rdata.Svcb, arena, rec); // error.BadRecord on any malformed rdata
if (https.alpn()) |it0| {
    var it = it0;
    while (it.next()) |id| std.debug.print("alpn {s}\n", .{id});
}
const tlsa = try dns.rdata.parse(dns.rdata.Tlsa, arena, tlsa_rec); // .usage .selector .matching .data
```

`parse` returns `error.WrongType` when `rec.ty` is not the type's, and
everything it returns lives in `arena`.

## Behavior notes

- Decoded names are dotted text **without** the trailing root dot (root = "");
  no `\DDD` escape handling — labels are raw bytes. A consumer that needs the
  true label boundaries (not text dot-counting) reads `Record.labels`
  (audit F7) — slices into `Record.name`, populated for every decoded
  record; empty on a hand-built `Record` that never set it.
- `resolve` returns the last response even on NXDOMAIN/empty — inspect
  `Message.rcode()`; the high-level lookups return empty `items` with
  `status` `.nxdomain` / `.nodata` when nothing resolves (search list: NODATA
  if any candidate exists, as glibc), and `error.ServerFailed` for any other
  rcode.
- resolv.conf is re-checked (inode, size, mtime) at most every
  `resolv_conf_recheck_ms` (5 s, Go's interval) at the start of a call and
  re-read when it changed; `null` reads it once.
- `case_randomization = true` (DNS 0x20, off by default as in c-ares and
  hickory): UDP queries go out in random case and a reply must echo it
  exactly; a server that folds case then times out every query.
- Per-server memory, all off by default: `server_failover = .{}` (a server that failed is asked last for 5 s, then
  retried with a 10 % chance per query, as c-ares), `cookies = true` (RFC 7873: client cookie per server, server cookie
  learned, BADCOOKIE retried), `edns_padding_block = 128` (RFC 8467 query padding over DoT, DoQ and DoH) and
  `dot_reuse = true` (one idle DoT session or DoQ connection kept for the next query, RFC 7858 §3.4),
  `dot_resumption = true` (DoT: a new connection is made with the session ticket of the last one, so without the
  certificate and its checks; a ticket is offered once and only from the local address it came to; one the server
  no longer takes costs a full handshake and nothing else).
- Routing and observation, off by default: `routes` (split DNS: names under a domain go to their own servers, longest domain
  wins), `parallel_servers = 2` (ask that many servers at once, first usable reply wins; needs a thread-tolerant allocator),
  `filter_addresses = &dns.Resolver.private_ranges` (drop private addresses from `lookupIp`, Unbound `private-address`) and
  `server_metrics = true` with `Resolver.serverStats` (queries, replies, timeouts, round-trip time per server).
- `idna = .{}` (UTS #46 through `unitext.idna`: a name with non-ASCII bytes is asked in A-label form, an invalid one is
  `BadName`; off by default; `-Ddns-idna=false`, the default under `-Dprofile=small`, leaves `unitext` out and the field
  unsettable).
- EDNS(0) advertises a 1232-byte UDP payload by default (DNS flag day 2020);
  set `edns_udp_size = null` for plain RFC 1035 queries.
- DoH uses query id 0 (RFC 8484 §4.1 cache friendliness).
- A reply is accepted only if it comes from the server queried, carries the
  (per-datagram fresh) transaction id, has QR set and echoes exactly our
  question — name (case-insensitive), type, class IN. `lookupIp`/`reverse`
  additionally return only records owned by the queried name or by a CNAME
  target chained from it in the same answer; `resolve`/`query` hand back the
  whole message for the caller to judge.
- Compression pointers must point strictly backwards (Go dnsmessage rule);
  combined with the 253-char name cap and a 16-jump budget, adversarial
  pointer loops always fail fast with an error — the fuzz test starts from
  the six live captures and hammers this.
- `timeout_ms` bounds each UDP attempt and each TCP attempt end to end
  (connect + write + reads, via a canceled task — std 0.16.0 has no stream
  read deadline; not re-checked on 0.17). It is per attempt per server: a `query` may take
  `timeout_ms × attempts × servers`, and `lookupIp` runs one per search
  candidate on top (A and AAAA together, or one after the other with
  `parallel_families = false`). Set it small, shorten `servers`, or
  pass a rooted name (trailing dot) when a call must be bounded.
- DoH-JSON (`queryJson`) validates `name` like the wire path and
  percent-encodes it into the URL.

### DNS over TLS (RFC 7858)

`Options.transport = .tls` sends every query over TCP to `dot_port` (default
853) inside a TLS session, with the RFC 1035 two-byte framing; it applies to
`query` (so `resolve` and the `lookup*` family) and `exchange`. One connection
per exchange, bounded like TCP by `timeout_ms` and `call_timeout_ms`.

- Authenticated by default (RFC 7858 §4.2 strict privacy): the chain is checked
  against the system CA bundle and the certificate must carry
  `tls_server_name`, which is also sent as SNI. With `tls_server_name = null`
  the certificate is checked against the server's IP address and no SNI goes
  out. `dot_tls = .{ .verify = .insecure_no_verify }` is opportunistic privacy
  and must be asked for.
- A handshake that fails is `error.TlsFailed`; the query is never repeated in
  plain DNS. A truncated or dropped session is `NetworkFailed`.
- `-Ddns-dot=false` (default off under `-Dprofile=small`) leaves `tlsclient`
  out of the binary; `transport = .tls` is then refused with
  `error.NoDotSupport`. `doh_url`, when set, still takes precedence.

### DNS over QUIC (RFC 9250) and DoH over HTTP/3

```zig
var r = dns.Resolver.init(io, gpa, .{
    .servers = &.{.{ .v4 = .{ 94, 140, 14, 14 } }},
    .transport = .quic,                        // UDP 853 (`doq_port`), ALPN "doq"
    .tls_server_name = "dns.adguard-dns.com",  // verified as for DoT, by the same options
    .dot_reuse = true,                         // keep the connection: the next query is a new stream on it
    .edns_padding_block = 128,                 // RFC 9250 §5.4 asks for padding
    .doq_resumption = true,                    // a new connection is made with the ticket of the last one
    .doq_early_data = true,                    // and its first query goes with the handshake (0-RTT)
});
defer r.deinit();
```

- Every query has a stream of its own and Message ID 0 on the wire; the reply comes back under the ID the caller's
  message had. `query`, the `lookup*` family and `exchange` work as over TCP.
- No thread is started: the calling thread drives the connection, and `timeout_ms` / `call_timeout_ms` bound each
  attempt. Without `dot_reuse` every exchange is a handshake.
- `doq_resumption` and `doq_early_data` are off by default: a ticket lets the server link two connections, and a
  query sent in 0-RTT can be replayed by whoever recorded it (RFC 9250 §7). With them a ticket is offered once and
  only from the local address it came to, and only a QUERY or a NOTIFY goes early; an UPDATE given to `exchange`
  waits for the handshake. The server's next ticket comes behind the reply to an early query, so without `dot_reuse`
  at best every second connection resumes; with it, or with `doq_drive`, every connection after the first begins in
  0-RTT.
- `doq_drive = true` gives an idle connection a task of the Resolver's (`io.concurrent`) between two queries: what
  the server sends is read and acknowledged, a connection the server closed or whose idle time passed is freed
  then, and without `dot_reuse` the connection of an early query stays (at most a second) until its ticket came.
  It is off by default because of what it asks: the task allocates between the Resolver's calls, so the allocator
  given to `init` has to be thread-safe, and the `Io` needs a task to spare (without one nothing is driven, as
  without the option). `deinit` ends the task.
- A failed handshake (certificate, name, a server without ALPN `doq`) is `error.TlsFailed`; a connection or stream
  the server ends is `NetworkFailed`; a reply that breaks the framing or carries an edns-tcp-keepalive option, and a
  STOP_SENDING from the server, are `MalformedResponse`. Never plain DNS instead.
- A resolver of one's own CA (DoT, DoQ and DoH): `.tls_anchors = &.{ca_der}` adds DER certificates to the trusted
  ones, and `.tls_system_roots = false` makes them the only ones. DoH reads both when the Resolver is made.
- `-Ddns-doq=false` (default off under `-Dprofile=small`) leaves the module `quic` out of the binary;
  `transport = .quic` is then refused with `error.NoDoqSupport`.

DoH over HTTP/3 needs no code here: give the Resolver the round tripper of an `http3.Client` and its DoH requests go
through that client, which finds out who has HTTP/3 and falls back to TCP as for any other request:

```zig
var h3: http3.Client = undefined;
try h3.init(gpa, io, .{ .mode = .{ .discover = &tcp } }); // see the README of http3
defer h3.deinit();
var r = dns.Resolver.init(io, gpa, .{ .doh_url = "https://dns.google/dns-query", .doh_round_tripper = h3.roundTripper() });
```

## Tests

`zig build test-dns` (or `scripts/modtest dns`) is offline: golden query bytes, canned responses
(compression, CNAME chain, MX/TXT/SOA/OPT, PTR), adversarial packets
(truncations at every offset, pointer loops, bad rdata lengths, hostile
counts under a memory limit), fuzzed decode seeded with the live captures,
resolv.conf/hosts fixtures, search-list order, reverse-name goldens (incl. the
RFC 3596 example), response correlation, the bailiwick rule, DoH-JSON URL
encoding, TSIG/update vectors, the answer cache, and loopback stubs (a lying UDP
server, a silent TCP server, a DoT server, a DNS over QUIC server). The checks that need a real socket or the internet
are programs, not tests: `zig build interop-dns` (a hostile loopback server, no
network; with `-- --doq-server` against a quic-go DoQ server, see `tools/README.md`) and `zig build live-dns` (UDP, TCP, DoH POST/GET, DoH-JSON, PTR of
8.8.8.8, DNS over QUIC against public resolvers; it queries the internet).

## Not provided

DNSSEC validation (the sibling `dnssec` module; `authenticated` is a trusted
upstream's AD bit), per-record TTLs on each address (`Lookup.detail` has the two families'), zone transfers. See
`SPEC.md` *What is deliberately not done* and *Backlog / deferred*.
