// SPDX-License-Identifier: MIT

//! DNS resolver — UDP (with TC-bit → TCP retry), TCP (RFC 1035 §4.2.2
//! two-byte length prefix), DoT (RFC 7858, the same framing inside TLS) and
//! DoH (RFC 8484, `application/dns-message` over
//! the sibling `http` module; plus the common `application/dns-json` variant
//! via `std.json`).
//!
//! Modeled after Go's built-in resolver (`net/dnsclient_unix.go`): servers
//! and search list come from /etc/resolv.conf (explicit `Options.servers`
//! override), `lookupIp`/`reverse` consult /etc/hosts first, search-list
//! expansion follows Go's `conf.nameList`. One `Resolver` is owned by one
//! thread (`.single_owner`); every call blocks until an answer or timeout.
//!
//! Timeout model: `timeout_ms` bounds each UDP attempt natively
//! (`Socket.receiveTimeout`) and each TCP attempt — connect, write AND the
//! two reads — by running the exchange on its own task and canceling it at
//! the deadline (`deadline.run`, because std has no per-read deadline on a
//! stream). DoH attempts are bounded by
//! `http.Client`'s `total_timeout_ms`, set from the same `timeout_ms`. What
//! the budget is NOT is a bound on a whole `lookupIp`/`resolve` call — see
//! `Error.Timeout`.
//!
//! What a response must prove before it is believed (RFC 5452 §9.1): it came
//! from the server we sent to (UDP: address AND port), carries our transaction
//! id, has the QR bit set, and echoes exactly our question — name
//! (case-insensitive), type and class. `lookupIp`/`reverse` additionally
//! take only answer records whose owner is the queried name or a CNAME target
//! reachable from it inside the same answer section, so an unrelated record a
//! server slips into the answer section is ignored, not returned.

const std = @import("std");
const testkit = @import("testkit");
const builtin = @import("builtin");
const netaddr = @import("netaddr");
const http = @import("http");
/// A TCP/TLS exchange given `attemptDeadline`: on a concurrent task, canceled at
/// the deadline (std has no per-read deadline on a `net.Stream`).
const bounded = @import("deadline").run;
const dns = @import("root.zig");
const message = @import("message.zig");
const config = @import("config.zig");
const net = std.Io.net;

const Resolver = @This();
const zl_options = @import("zl_options");

/// Whether DoH is compiled in: `-Ddns-doh` (CONVENTIONS §4.2), default
/// `true`, `false` under `-Dprofile=small`. Without it the `http` module and
/// the TLS stack behind it are not in the binary at all, and a `Resolver`
/// given `Options.doh_url` refuses every query with `error.NoDohEndpoint`
/// rather than fall back to plain DNS.
pub const doh_enabled: bool = zl_options.dns_doh orelse switch (zl_options.profile) {
    .default => true,
    .small => false,
};
const HttpClient = if (doh_enabled) http.Client else void;

/// Whether DoT is compiled in: `-Ddns-dot`, default `true`, `false` under
/// `-Dprofile=small`. Without it `tlsclient` is not in the binary at all and
/// a `Resolver` with `Options.transport = .tls` refuses every query with
/// `error.NoDotSupport` rather than fall back to plain DNS.
pub const dot_enabled: bool = zl_options.dns_dot orelse switch (zl_options.profile) {
    .default => true,
    .small => false,
};
const tlsclient = if (dot_enabled) @import("tlsclient") else void;

/// Whether DNS over QUIC is compiled in: `-Ddns-doq`, default `true`, `false`
/// under `-Dprofile=small`. Without it the `quic` module is not in the binary
/// at all and a `Resolver` with `Options.transport = .quic` refuses every
/// query with `error.NoDoqSupport` rather than fall back to plain DNS.
///
/// `quic` is a 64-bit module (`meta.targets` of `quic`): on a 32-bit target
/// DoQ is off whatever the profile says, and `-Ddns-doq=true` there is a
/// compile error and not a silent no.
pub const doq_enabled: bool = if (zl_options.dns_doq) |asked| blk: {
    if (asked and !quic_fits) @compileError("-Ddns-doq=true: DNS over QUIC needs the quic module, which is 64-bit only");
    break :blk asked;
} else quic_fits and switch (zl_options.profile) {
    .default => true,
    .small => false,
};
const quic_fits = @bitSizeOf(usize) >= 64;
const doq = if (doq_enabled) @import("doq.zig") else void;
/// Either transport that verifies a certificate chain by itself.
const ca_enabled = dot_enabled or doq_enabled;

/// Whether IDNA is compiled in: `-Ddns-idna`, default `true`, `false` under
/// `-Dprofile=small`. Without it `unitext` is not in the binary and
/// `Options.idna` cannot be set (its type has no value but null).
pub const idna_enabled: bool = zl_options.dns_idna orelse switch (zl_options.profile) {
    .default => true,
    .small => false,
};
const unitext = if (idna_enabled) @import("unitext") else void;
/// `Options.idna`: the UTS #46 flags (`unitext.idna.Options`).
pub const IdnaOptions = if (idna_enabled) unitext.idna.Options else noreturn;
/// The system CA store for the strict verification of DoT and DoQ, loaded on
/// first use.
const DotCa = if (ca_enabled) http.Client.CaBundle else void;

io: std.Io,
gpa: std.mem.Allocator,
options: Options,
/// Present iff `options.doh_url` is set (and `doh_enabled`).
http_client: ?HttpClient,
/// The CA bundle of DoT and DoQ, loaded on the first strict `.tls` or `.quic`
/// exchange.
dot_ca: DotCa = if (ca_enabled) .{} else {},
/// resolv.conf, loaded lazily on first use (do not copy the Resolver after).
conf: ?config.ResolvConf,
conf_text: ?[]u8,
/// Identity of the resolv.conf `conf` was read from (null: it could not be
/// stat'ed), compared by `refreshConfig`.
conf_stamp: ?ConfStamp = null,
/// When `refreshConfig` last stat'ed resolv.conf.
conf_checked: ?std.Io.Clock.Timestamp = null,
/// A public call is running: set by the OUTERMOST one (`beginCall`), so a
/// nested call (`lookupIp` → `query`, the parallel family's copy) neither
/// moves the call budget nor reloads resolv.conf under its caller.
in_call: bool = false,
/// Servers that refused an EDNS query (FORMERR without OPT, or BADVERS) and
/// are asked without OPT from then on (RFC 6891 §7). Bounded: the oldest
/// entry is replaced when full; dropped with the Resolver.
no_edns: [max_no_edns]?netaddr.Ip = @splat(null),
no_edns_next: u8 = 0,
/// `rotate`: index of the server the next query starts at.
rotate_next: usize = 0,
/// End of the current public call's `call_timeout_ms` budget; set by the
/// OUTERMOST public call only (`beginCall`), so nested calls share it.
call_deadline: ?std.Io.Clock.Timestamp = null,
/// Per-server memory (failover marks, DNS cookies, the idle DoT session),
/// allocated by `ensureState` when an option needs it. Shared by the
/// parallel family's copy of the Resolver, hence the mutex inside.
state: ?*State = null,

const max_no_edns = 8;
/// Servers `State` keeps marks and cookies for (the oldest entry is replaced).
const max_tracked = 16;
/// Servers of one query the failover memory orders (the rest keep their place).
const max_ordered = 64;

/// RFC 7873 §4: the server cookie is 8..32 bytes.
const max_server_cookie = 32;
const cookie_option = 10;
const tcp_keepalive_option = 11;
const padding_option = 12;

const Health = struct {
    ip: ?netaddr.Ip = null,
    /// When the server last failed (`Clock.awake`, ns); meaningful while `failed`.
    failed_ns: i96 = 0,
    failed: bool = false,
};

const CookieSlot = struct {
    ip: ?netaddr.Ip = null,
    client: [8]u8 = @splat(0),
    server: [max_server_cookie]u8 = @splat(0),
    server_len: u8 = 0,
};

/// One idle DoT session, owned by whoever took it out of `State.dot`.
const DotConn = struct {
    server: netaddr.Ip,
    slab: []u8,
    stream: net.Stream,
    sr: net.Stream.Reader,
    sw: net.Stream.Writer,
    tc: tlsclient.Client,

    fn close(c: *DotConn, io: std.Io, gpa: std.mem.Allocator) void {
        c.tc.end() catch {};
        c.sw.interface.flush() catch {};
        c.stream.close(io);
        std.crypto.secureZero(u8, c.slab);
        gpa.free(c.slab);
        gpa.destroy(c);
    }
};

/// An idle DoQ connection. `spent`: it takes no more queries and is there only until the ticket has come that the
/// next connection is made with (`Options.doq_drive` without `dot_reuse`).
const DoqConn = struct { server: netaddr.Ip, conn: *doq.Conn, spent: bool = false };

/// The tickets of DoT or of DoQ servers (`sessions.zig`).
const Sessions = if (dot_enabled or doq_enabled) @import("sessions.zig").Sessions else void;

/// How long the connection of a query that is answered stays for its ticket (`Options.doq_drive`). The ticket
/// is one round trip behind the reply to an early query.
const doq_linger_ms = 1000;

const State = struct {
    mutex: std.Io.Mutex = .init,
    health: [max_tracked]Health = @splat(.{}),
    health_next: u8 = 0,
    cookies: [max_tracked]CookieSlot = @splat(.{}),
    cookies_next: u8 = 0,
    stats: [max_tracked]ServerStats = undefined,
    stats_len: u8 = 0,
    stats_next: u8 = 0,
    dot: if (dot_enabled) ?*DotConn else void = if (dot_enabled) null else {},
    /// `Options.dot_resumption`: the sessions of DoT servers, which outlive
    /// their connections.
    dot_sessions: if (dot_enabled) ?*Sessions else void = if (dot_enabled) null else {},
    /// One idle DoQ connection, owned by whoever took it out (`takeDoq`).
    doq: if (doq_enabled) ?DoqConn else void = if (doq_enabled) null else {},
    /// `Options.doq_drive`: the task that drives `doq` while it is idle, and
    /// the only one that touches it then. It is cancelled by whoever takes
    /// the connection. A task that ended by itself has taken its connection
    /// out and closed it; the future stays until the next take.
    doq_driver: if (doq_enabled) ?std.Io.Future(void) else void = if (doq_enabled) null else {},
    /// `Options.doq_resumption`: the sessions of DoQ servers, which outlive
    /// their connections.
    doq_sessions: if (doq_enabled) ?*doq.Sessions else void = if (doq_enabled) null else {},
    /// The Resolver's allocator behind a lock, with the lifetime of the state:
    /// what the two parallel family queries allocate through, and what a kept
    /// DoQ connection allocates through for as long as it lives. A QUIC
    /// connection keeps its allocator, so one made during a parallel lookup
    /// must not have that call's.
    locked: LockedAllocator,

    /// The idle DoQ connection, out of the state and out of its task's
    /// hands: the caller's alone from here. The task is cancelled outside
    /// the lock, and it has returned when this does.
    pub fn takeDoq(st: *State, io: std.Io) ?DoqConn {
        st.mutex.lockUncancelable(io);
        const kept = st.doq;
        var driver = st.doq_driver;
        st.doq = null;
        st.doq_driver = null;
        st.mutex.unlock(io);
        if (driver) |*d| d.cancel(io);
        return kept;
    }

    /// Puts an idle connection away, with `drive` under a task of its own;
    /// false when it is not taken and stays the caller's: another one is
    /// there already, or it is a spent one and no task could be started (it
    /// would wait for a ticket that nobody reads).
    fn keepDoq(st: *State, io: std.Io, k: DoqConn, drive: bool) bool {
        st.mutex.lockUncancelable(io);
        defer st.mutex.unlock(io);
        if (st.doq != null) return false;
        // No connection and a task: one that ended by itself. It is past
        // its last look at the state, so waiting for it here cannot block.
        if (st.doq_driver) |*d| d.cancel(io);
        st.doq_driver = null;
        if (drive) {
            const until: ?std.Io.Clock.Timestamp = if (k.spent)
                std.Io.Clock.Timestamp.now(io, .awake).addDuration(.{ .raw = .fromMilliseconds(doq_linger_ms), .clock = .awake })
            else
                null;
            // An `Io` without a task to spare: nobody drives, as without the option.
            st.doq_driver = io.concurrent(driveDoq, .{ st, io, k.conn, until, k.spent }) catch null;
        }
        if (k.spent and st.doq_driver == null) return false;
        st.doq = k;
        return true;
    }

    /// The task of an idle DoQ connection (`Options.doq_drive`). When the
    /// connection is over, or a spent one has its ticket or has waited long
    /// enough, the task takes it out of the state and closes it; when the
    /// task is cancelled, whoever did that has taken the connection.
    fn driveDoq(st: *State, io: std.Io, conn: *doq.Conn, until: ?std.Io.Clock.Timestamp, for_ticket: bool) void {
        if (conn.idle(until, for_ticket) == .canceled) return;
        st.mutex.lockUncancelable(io);
        const ours = if (st.doq) |k| k.conn == conn else false;
        if (ours) st.doq = null;
        st.mutex.unlock(io);
        if (ours) conn.close();
    }

    fn statsOf(st: *State, ip: netaddr.Ip) *ServerStats {
        for (st.stats[0..st.stats_len]) |*x| if (x.server.eql(ip)) return x;
        if (st.stats_len < max_tracked) {
            st.stats[st.stats_len] = .{ .server = ip };
            st.stats_len += 1;
            return &st.stats[st.stats_len - 1];
        }
        const x = &st.stats[st.stats_next];
        st.stats_next = (st.stats_next + 1) % max_tracked;
        x.* = .{ .server = ip };
        return x;
    }

    fn healthOf(st: *State, ip: netaddr.Ip) ?*Health {
        for (&st.health) |*h| if (h.ip) |x| if (x.eql(ip)) return h;
        return null;
    }
};

pub const Family = enum { any, v4, v6 };

pub const Transport = enum {
    /// UDP first; retry over TCP when the response has the TC bit set.
    auto,
    /// TCP only.
    tcp,
    /// DNS over TLS (RFC 7858): TCP to `Options.dot_port`, a TLS handshake,
    /// then the RFC 1035 §4.2.2 two-byte framing inside the session. One
    /// connection per exchange (`Options.dot_reuse` keeps it open). Authenticated by default (`dot_tls`,
    /// `tls_server_name`); a failed handshake is `error.TlsFailed`, never a
    /// plain-DNS retry. Needs a build with `dot_enabled`, else `NoDotSupport`.
    /// `doh_url`, when set, still wins over every transport.
    tls,
    /// DNS over a dedicated QUIC connection (RFC 9250): UDP to
    /// `Options.doq_port`, a QUIC handshake with ALPN `doq`, then a stream
    /// per query with the two-byte framing and Message ID 0 on the wire. One
    /// connection per exchange (`Options.dot_reuse` keeps it open). The
    /// server is authenticated as over `.tls`, by the same options (`dot_tls`,
    /// `tls_server_name`); a failed handshake is `error.TlsFailed`, never a
    /// plain-DNS retry. The connection is driven by the calling thread: no
    /// thread or task is started for it. Needs a build with `doq_enabled`,
    /// else `NoDoqSupport`. `doh_url`, when set, still wins.
    quic,
};

pub const DohMethod = enum {
    /// RFC 8484 POST — the request body is the binary DNS message.
    post,
    /// RFC 8484 GET — the message travels base64url-encoded in `?dns=`.
    get,
};

/// `Options.timeout_ms`'s own struct default (audit F10): when the caller
/// leaves `timeout_ms` at exactly this value AND resolv.conf is in play (no
/// explicit `Options.servers`), `effectiveTimeoutMs` honors resolv.conf's
/// `options timeout:` instead. Named so the struct default and that
/// comparison can never drift apart into two unverifiable copies of the same
/// number.
pub const default_timeout_ms: u32 = 5000;
/// `Options.attempts`'s own struct default; see `default_timeout_ms`.
pub const default_attempts: u8 = 2;

pub const Options = struct {
    /// Explicit DNS servers; empty = read /etc/resolv.conf (falling back to
    /// localhost like Go when that is missing/empty).
    servers: []const netaddr.Ip = &.{},
    port: u16 = 53,
    /// DoH endpoint (e.g. "https://dns.google/dns-query"). When set, ALL
    /// queries go over HTTPS and `servers`/`transport` are ignored.
    doh_url: ?[]const u8 = null,
    doh_method: DohMethod = .post,
    /// TLS verification for DoH, read once, at `init`. `tls_anchors` and
    /// `tls_system_roots` below count for DoH as well; anchors named here
    /// (`doh_tls.anchors`) take the place of `tls_anchors`.
    doh_tls: http.Client.TlsOptions = .{},
    /// Who carries the DoH requests instead of this module's own connections
    /// over TCP: `http.Client.Options.round_tripper`. An HTTP/3 client's
    /// (`http3.Client.roundTripper()`) makes it DoH3, RFC 8484 over RFC 9114;
    /// which servers get HTTP/3, how they are verified and what happens when
    /// it does not come about is then that client's, and `doh_tls` is not
    /// used. It has to outlive the Resolver, and it must not ask this
    /// Resolver for the server's address. The module does not depend on
    /// `http3` for it: a program that has no QUIC has none through here.
    doh_round_tripper: ?http.Client.RoundTripper = null,
    transport: Transport = .auto,
    /// Port of `transport = .tls` (RFC 7858 §3.1: 853). `port` keeps meaning
    /// the plain UDP/TCP port.
    dot_port: u16 = 853,
    /// Port of `transport = .quic` (RFC 9250 §4.1.1: UDP 853). 53 is
    /// `InvalidOptions`: the RFC forbids DoQ on the port of plain DNS.
    doq_port: u16 = 853,
    /// `transport = .tls` and `.quic`: the name sent as SNI and the name the
    /// server's certificate must carry (RFC 7858 §4.2 strict privacy,
    /// "authentication domain name"). Null: the certificate is verified
    /// against the server's IP address (an IP SAN) and no SNI is sent.
    tls_server_name: ?[]const u8 = null,
    /// `transport = .tls` and `.quic`: `.strict` (default) verifies the chain
    /// against the system CA bundle and the name; `.insecure_no_verify` is
    /// RFC 7858 opportunistic privacy -- encrypted against a passive observer
    /// only.
    dot_tls: http.Client.TlsOptions = .{},
    /// `transport = .tls` and `.quic` and DoH, under `.strict`: trust anchors
    /// of the caller's, DER certificates, beside the system CA store -- a
    /// private CA, or the certificate of a server that signs its own. At most
    /// 16 (`tlsclient`'s bound; more is `InvalidOptions`). Borrowed for as long
    /// as the Resolver lives. DoH hands them to its `http.Client` at `init`
    /// (a later change of the field is not seen there), and not to a
    /// `doh_round_tripper`, whose trust is its own.
    tls_anchors: []const []const u8 = &.{},
    /// False: the system CA store is not read, and `tls_anchors` are all a
    /// strict `.tls`, `.quic` or DoH trusts (with none, every handshake
    /// fails: `TlsFailed`, over DoH `DohFailed`): for a server of a private CA
    /// that no public one shall be able to stand in for, and for a machine
    /// without a store, where reading it fails the same way. For DoH read at
    /// `init`, as `tls_anchors` are.
    tls_system_roots: bool = true,
    /// Which address families `lookupIp` asks for (Go's
    /// "ip4"/"ip6" networks, hickory's `ip_strategy`). `.v4` sends no AAAA
    /// query at all; literals and /etc/hosts entries of the other family are
    /// left out. At `.any`, resolv.conf `options no-aaaa` (when resolv.conf is
    /// read) means `.v4`.
    family: Family = .any,
    /// Ask A and AAAA at the same time in `lookupIp`, as Go,
    /// glibc and c-ares do: a server that drops AAAA then costs one timeout,
    /// not timeout + the A query. false = one after the other (glibc
    /// `single-request`); left true, resolv.conf `options single-request`
    /// (when read) also means one after the other. Falls back to sequential
    /// when the `Io` offers no concurrency. CONSUMER-VISIBLE:
    /// both queries leave together. Each side may run its TCP/DoT exchange on
    /// one more concurrent task (`bounded`), so a lookup can hold three; an
    /// `Io` near its concurrency limit then sees `NetworkFailed` on TCP/DoT
    /// where sequential lookups would not — set this false there.
    parallel_families: bool = true,
    /// Start each query at the next server in turn instead of always the
    /// first (resolv.conf `options rotate`, also honoured when read); every
    /// attempt still walks all servers.
    rotate: bool = false,
    /// Per-attempt budget; 0 = no timeout. Enforced natively on UDP receive;
    /// see the module comment for the TCP/DoH connect caveat. Left at its
    /// struct default (`default_timeout_ms`), this is overridden by
    /// resolv.conf's `options timeout:` when resolv.conf is in play (audit
    /// F10) — see `effectiveTimeoutMs`. An explicit non-default value here
    /// always wins, on the classic UDP/TCP path; DoH's `total_timeout_ms` is
    /// set once at `init` from this field and never revisited.
    timeout_ms: u32 = default_timeout_ms,
    /// Budget for ONE public call (`resolve`, `query`, `lookupIp`,
    /// `reverse`, the typed `lookup*`, `exchange`, `queryJson`): every attempt,
    /// server, search-list candidate and family together — Go's `ctx`
    /// deadline. When it runs out the call ends with `error.Timeout` (a reply
    /// already in hand is still returned). Each attempt waits for the earlier
    /// of `timeout_ms` and what is left of this. 0 = no call budget (the
    /// per-attempt bounds only, as before). Not applied to DoH (`doh_url`),
    /// whose one request is bounded by `timeout_ms`.
    call_timeout_ms: u32 = 0,
    /// UDP retry rounds over the server list (min 1). Same resolv.conf
    /// fallback as `timeout_ms`, via `options attempts:` (audit F10).
    attempts: u8 = default_attempts,
    /// Consult /etc/hosts in `lookupIp`/`reverse` before querying.
    use_hosts: bool = true,
    /// Apply the resolv.conf search list / ndots in `resolve`/`lookupIp`.
    use_search: bool = true,
    /// EDNS(0) advertised UDP payload size; null disables the OPT record.
    edns_udp_size: ?u16 = 1232,
    /// The RD bit on queries. Clear it to ask an AUTHORITATIVE server about
    /// its own zone (a DNS-01 propagation check, `dig +norec`): an
    /// authoritative-only server may refuse a recursive query.
    recursion_desired: bool = true,
    /// DO bit (RFC 3225) on every query: ask for RRSIGs (for the `dnssec`
    /// module). Needs `edns_udp_size`; else every query is `InvalidOptions`.
    dnssec_ok: bool = false,
    /// AD bit on queries AND trust in the reply's AD bit (glibc `trust-ad`,
    /// RFC 6840 §5.7): when false, a reply's `header.authentic_data` is
    /// cleared before the caller sees it — only trust AD from a validating
    /// resolver on a path you trust (loopback, or DoT/DoH).
    authentic_data: bool = false,
    /// CD bit on queries (RFC 4035 §3.2.2): the server should not validate.
    checking_disabled: bool = false,
    /// EDNS options sent with every query (cookie, NSID, padding …), at most
    /// `message.max_edns_options_len` bytes; else `InvalidOptions`.
    edns_options: []const message.EdnsOption = &.{},
    /// RFC 7873 DNS cookies (BIND, Knot, Unbound, PowerDNS Recursor, dig and
    /// miekg/dns do them; Go's resolver, glibc and dnspython do not, so off by
    /// default): every plain UDP/TCP/DoT query to a server carries a COOKIE
    /// option -- an 8-byte client cookie made from `io.random` and kept per
    /// server for the life of the `Resolver`, plus the server cookie the
    /// server last returned. A reply whose client cookie differs from ours
    /// is dropped like a spoofed datagram (RFC 7873 §5.2.3); a BADCOOKIE
    /// reply (RCODE 23) is asked once more with the server cookie it carried.
    /// A server that answers without a COOKIE option is accepted (§5.2.1).
    /// Not applied to DoH, to `exchange`, nor to a query a server refused
    /// EDNS for. An explicit COOKIE option in `edns_options` is sent as is,
    /// in addition. Needs `edns_udp_size`.
    cookies: bool = false,
    /// RFC 8467 §4.1 block-length padding of queries (the recommended block
    /// is 128): over `.tls`, `.quic` and DoH, an RFC 7830 padding option of zero bytes
    /// makes the query a multiple of this many bytes, so its size reveals
    /// less. 0 = none. Needs `edns_udp_size`; a block over
    /// `message.max_edns_options_len` (128, the usable maximum) is
    /// `InvalidOptions`; padding that does not fit that bound together with the
    /// other options is left out. Not applied to `exchange` or to plain UDP/TCP.
    edns_padding_block: u16 = 0,
    /// Server failover memory (c-ares `ARES_OPT_SERVER_FAILOVER`; hickory
    /// orders servers by past performance): null = none, every query starts
    /// at the first server (or the next with `rotate`), as Go does. When set,
    /// a server whose attempt failed (no reply in time, a network failure, a
    /// failure rcode) is asked after the others until `Failover.retry_delay_ms`
    /// has passed, and then, with a `Failover.retry_percent` chance per
    /// query, in its normal place again. A success clears the mark. The memory
    /// belongs to the `Resolver` (a `CachingResolver` keeps one per pooled
    /// `Resolver`).
    server_failover: ?Failover = null,
    /// DoT connection reuse (RFC 7858 §3.4): `transport = .tls` keeps the
    /// session open after an exchange and sends the next query over it,
    /// instead of one connection per exchange. One idle session per
    /// `Resolver` (for one server); a session the server dropped meanwhile is
    /// replaced by a fresh one and the query repeated once. It is closed by
    /// `deinit`, by an exchange error, or when another server is asked. The
    /// default, one connection per exchange, holds no socket between calls.
    /// `transport = .quic` likewise (RFC 9250 §5.5.1): the connection stays
    /// open and the next query is a new stream on it. Nobody reads its socket
    /// between two queries, so it answers no keep-alive of the server's and is
    /// over when its idle time (30 s, or the server's shorter one) has passed;
    /// the next query then makes a new one. `doq_drive` gives it a task that
    /// reads.
    dot_reuse: bool = false,
    /// `transport = .tls` under `.strict`: the session tickets of DoT servers
    /// are kept, and the next connection to a server is made with one: no
    /// certificate chain is sent or verified again (TLS 1.3 by a PSK with a
    /// new key exchange, TLS 1.2 by its session ticket). For a caller
    /// without `dot_reuse`, where every query pays a handshake, and for a
    /// kept session that the server closed. A TLS 1.3 ticket is offered once
    /// (RFC 8446 appendix C.4) and only from the local address it came to;
    /// a ticket the server no longer takes costs nothing but the full
    /// handshake it would have been. The server can tell that both
    /// connections are one client's, which is why this is off unless asked
    /// for. Sessions of up to four server names, about 80 KiB, allocated
    /// with the first query and wiped by `deinit`.
    dot_resumption: bool = false,
    /// `transport = .quic` under `.strict`: the session tickets of DoQ servers
    /// are kept (RFC 9250 §4.5), and the next connection to a server is made
    /// with one: no certificate chain is sent or verified again. For a caller
    /// without `dot_reuse`, where every query pays a handshake, and for a kept
    /// connection that idled out. A ticket is offered once, and only from the
    /// local address it came to (§5.5.3); the server can still tell that both
    /// connections are one client's (§7.2), which is why this is off unless
    /// asked for. Sessions of up to four server names, about 80 KiB, allocated
    /// with the first query and wiped by `deinit`.
    doq_resumption: bool = false,
    /// With `doq_resumption` and a session that allows it, the query leaves
    /// with the first flight of the handshake (0-RTT), a round trip sooner.
    /// Whoever recorded those packets can send them again and watch what the
    /// server does with the query a second time (RFC 9250 §7.1). Only a QUERY
    /// or a NOTIFY goes early (§4.5); another message given to `exchange`
    /// waits for the handshake. A server that refuses 0-RTT gets the query
    /// again after it, within the same attempt. The reply to an early query
    /// comes before the server's next ticket does, and a connection closed
    /// right behind the reply never reads that ticket: without `dot_reuse`
    /// the connection after an early one is a full handshake again, so at
    /// best every second query goes early. With `dot_reuse` the kept
    /// connection reads the ticket with its next query, and each connection
    /// that replaces one which idled out begins with 0-RTT. With `doq_drive`
    /// the connection stays for its ticket, and every one after the first
    /// goes early.
    doq_early_data: bool = false,
    /// `transport = .quic`: an idle DoQ connection has a task of the
    /// Resolver's (`io.concurrent`) that drives it between two queries: its
    /// timers are served and its socket is read, so what the server sends is
    /// acknowledged instead of repeated, a ticket is there when it has come,
    /// and a connection the server closed or whose idle time passed is closed
    /// and freed then, not at the next query. With `dot_reuse` that is the
    /// kept connection. Without it, the connection of a query that was made
    /// with a ticket (`doq_resumption`) and is answered before the server's
    /// next ticket came (an early query) is not closed with the reply: the
    /// task holds it until the ticket is there, at most a second, and closes
    /// it then; a query that comes sooner closes it and makes a full
    /// handshake. A query takes the connection by cancelling the task, so
    /// the two never touch it at once.
    /// Two things are asked of the caller, which is why this is off unless
    /// asked for. The task runs between the Resolver's calls and allocates
    /// and frees there: the allocator given to `init` has to be safe to use
    /// from another thread. And the `Io` has to have a task to spare; where
    /// it has none (`error.ConcurrencyUnavailable`), nobody drives and
    /// everything is as without the option. `deinit` ends the task.
    doq_drive: bool = false,
    /// DNS 0x20 (draft-vixie-dnsext-dns0x20; c-ares `ARES_FLAG_DNS0X20`,
    /// hickory `case_randomization`): every UDP query spells its name with
    /// randomly mixed ASCII case, and a reply must echo the question in
    /// EXACTLY that case or it is dropped like a spoofed datagram -- one more
    /// bit per letter an off-path forger must guess, on top of the id and
    /// the source port. Off by default, as everywhere: a server or forwarder
    /// that does not preserve the case of the question makes every UDP
    /// query time out. Not applied to TCP/DoT/DoH (no blind spoofing there;
    /// DoH caches key on the name) nor to `exchange`; the TCP retry of a
    /// truncated reply re-sends the same mixed-case query and checks it too.
    case_randomization: bool = false,
    /// How often a public call re-checks resolv.conf (inode, size, mtime)
    /// and re-reads it when it changed, before the call starts: Go checks at
    /// most every 5 s, glibc ≥ 2.26 on every call, c-ares and getdns watch
    /// it. 0 = on every call; null = read once, never again (the behaviour
    /// previously). A failed re-read keeps the old settings. Matters
    /// only where resolv.conf is read at all (no explicit `servers`, or the
    /// search list in use).
    resolv_conf_recheck_ms: ?u32 = 5000,
    /// Split DNS (dnsmasq `server=/domain/ip`, Unbound `forward-zone`,
    /// systemd-resolved routing domains): a query whose name is at or under a
    /// route's `domain` goes to that route's `servers` instead of the default
    /// list (`servers` / resolv.conf); the LONGEST matching domain wins, a
    /// `domain` of "" or "." matches every name. Matching is label-aligned
    /// and ASCII case-insensitive; every candidate of a search-list expansion
    /// is routed by its own name. A route without servers is
    /// `InvalidOptions`. Not applied to DoH or to `exchange` (the caller names
    /// the server). The slices must outlive the Resolver.
    routes: []const Route = &.{},
    /// Servers asked at the same time per round (hickory `num_concurrent_reqs`,
    /// dnsmasq `all-servers`): the first reply that is not a server failure
    /// wins and the others are canceled. 1 (the default, as Go, glibc and
    /// c-ares) asks one server at a time and moves on after a failure or a
    /// timeout; 0 is `InvalidOptions`. The servers are taken in the usual
    /// order (`rotate`, failover marks) in groups of this many; a group whose
    /// members all failed is followed by the next. Needs an `Io` with
    /// concurrency (else the group runs one after the other), at most 64
    /// servers (more are asked one at a time), and a `gpa` safe to use from
    /// several threads (as `CachingResolver` already requires). Not applied to
    /// DoH. CONSUMER-VISIBLE: several servers see every query.
    parallel_servers: u8 = 1,
    /// Answer filter for `lookupIp` (Unbound `private-address`, dnsmasq
    /// `ignore-address` and `stop-dns-rebind`): an A / AAAA record whose address
    /// lies in one of these prefixes is dropped from the answer; when that
    /// leaves nothing the result is NODATA. `private_ranges` is the usual
    /// rebinding-protection list. Does not touch `query`, `reverse` or
    /// /etc/hosts.
    filter_addresses: []const netaddr.Prefix = &.{},
    /// IDNA (UTS #46; dnspython, browsers and curl do it, Go, c-ares and hickory
    /// leave it to the caller): a name with a non-ASCII byte is converted with
    /// `unitext.idna.toAscii` (these flags; `.{}` = the WHATWG defaults) before
    /// anything else, so `bücher.example` is asked as `xn--bcher-kva.example`;
    /// an invalid one is `error.BadName`. ASCII names pass unchanged, so a
    /// name already in A-label form is never altered. The names a lookup
    /// returns (`canonical`, MX / SRV / NS hosts) are as the servers sent
    /// them: A-labels; `unitext.idna.toUnicode` shows them. Null (the default)
    /// leaves names alone. Not applied to `exchange`. Build knob `-Ddns-idna`.
    idna: ?IdnaOptions = null,
    /// Per-server counters (`Resolver.serverStats`): queries, replies,
    /// timeouts, errors, rcode failures and round-trip time per server (hickory
    /// keeps the same per name server). Costs one mutex per asked server.
    server_metrics: bool = false,
    hosts_path: []const u8 = "/etc/hosts",
    resolv_conf_path: []const u8 = "/etc/resolv.conf",
};

/// `Options.routes`: names under `domain` are asked at `servers`.
pub const Route = struct {
    domain: []const u8,
    servers: []const netaddr.Ip,
};

/// The ranges `Options.filter_addresses` is usually set to: what a public name
/// has no business resolving to (RFC 1918, loopback, link-local, CGNAT, ULA,
/// "this network", IPv4-mapped).
pub const private_ranges = [_]netaddr.Prefix{
    netaddr.parsePrefix("0.0.0.0/8").?,
    netaddr.parsePrefix("10.0.0.0/8").?,
    netaddr.parsePrefix("100.64.0.0/10").?,
    netaddr.parsePrefix("127.0.0.0/8").?,
    netaddr.parsePrefix("169.254.0.0/16").?,
    netaddr.parsePrefix("172.16.0.0/12").?,
    netaddr.parsePrefix("192.168.0.0/16").?,
    netaddr.parsePrefix("::1/128").?,
    netaddr.parsePrefix("::ffff:0:0/96").?,
    netaddr.parsePrefix("fc00::/7").?,
    netaddr.parsePrefix("fe80::/10").?,
};

/// Counters of one server (`Resolver.serverStats`). A "query" is one ask of
/// the server for one name and type: its retries over TCP, without EDNS or
/// with a cookie are part of it.
pub const ServerStats = struct {
    server: netaddr.Ip,
    queries: u64 = 0,
    /// A reply of any rcode came back.
    replies: u64 = 0,
    /// Of `replies`: SERVFAIL, NOTIMP or REFUSED.
    failure_rcodes: u64 = 0,
    /// No reply in time.
    timeouts: u64 = 0,
    /// No reply for another reason (socket error, TLS, malformed answer).
    errors: u64 = 0,
    rtt_total_ns: u64 = 0,
    rtt_last_ns: u64 = 0,

    /// Mean round-trip time over the replies; null with none.
    pub fn rttMeanNs(s: ServerStats) ?u64 {
        return if (s.replies == 0) null else s.rtt_total_ns / s.replies;
    }
};

/// `Options.server_failover` (c-ares defaults: 5 s, 10 %).
pub const Failover = struct {
    /// A failed server is left to the end of the line for at least this long.
    retry_delay_ms: u32 = 5000,
    /// Then each query puts it back in its place with this chance (0..100).
    retry_percent: u8 = 10,
};

pub const Error = error{
    /// From the codec: name over 253 chars / bad label (see message.zig).
    NameTooLong,
    BadName,
    /// No response within the budget. `timeout_ms` is PER ATTEMPT PER
    /// SERVER: one `query` can take up to `timeout_ms × attempts × servers`
    /// (every server is tried in every round), and `lookupIp` runs a query
    /// per (search-list candidate × {A, AAAA}) on top of that — with the
    /// defaults (5 s, 2 attempts, a 3-server resolv.conf, 6 search domains)
    /// that is 7 minutes for a name that resolves nowhere. Callers that need
    /// a bound on the CALL set `timeout_ms`/`attempts` small, or pass a name
    /// with a trailing dot (no search-list expansion), or shorten `servers`.
    /// ⚠ An administrator who tightens `options timeout:`/`attempts:` in
    /// resolv.conf specifically to bound this IS honored (audit F10, when
    /// `Options` is left at its own struct defaults and no explicit
    /// `Options.servers` bypasses resolv.conf) — the "5 s, 2 attempts" above
    /// is the fallback, not a promise resolv.conf can't shorten.
    Timeout,
    /// The high-level lookups (`lookupIp`, `reverse`, `lookup*`) only: the
    /// reply carried an rcode that is neither NOERROR nor NXDOMAIN —
    /// SERVFAIL, REFUSED, NOTIMP once every server said so (`serverFailed`),
    /// FORMERR, YXDOMAIN … — and nothing else answered. Go's "server
    /// misbehaving": an outage, not "no such host".
    ServerFailed,
    /// Socket-level failure (bind/send/connect/read).
    NetworkFailed,
    /// The response did not decode, or its id/QR did not match the query.
    MalformedResponse,
    /// DoH transport failed (HTTP error, non-200 status, oversized body).
    DohFailed,
    /// DoT: the TLS handshake failed (certificate or name not accepted, alert,
    /// protocol error) or the session broke after it. DoQ: the handshake
    /// failed, by an alert of either side. Never retried in plain.
    TlsFailed,
    /// `Options.transport = .tls` in a build without DoT (`dot_enabled`,
    /// `-Ddns-dot=false`, the default under `-Dprofile=small`).
    NoDotSupport,
    /// `Options.transport = .quic` in a build without DNS over QUIC
    /// (`doq_enabled`, `-Ddns-doq=false`, the default under `-Dprofile=small`).
    NoDoqSupport,
    /// A DoH operation was requested without `Options.doh_url`, or with it
    /// in a build without DoH (`doh_enabled`, `-Ddns-doh=false`).
    NoDohEndpoint,
    /// The message given to `exchange` exceeds the 65 535 bytes a DNS TCP
    /// message can carry; nothing was sent.
    RequestTooLarge,
    /// `Options.dnssec_ok`/`edns_options` with `edns_udp_size = null`, or
    /// `edns_options` over `message.max_edns_options_len` bytes: no query
    /// can be built from these options.
    InvalidOptions,
    OutOfMemory,
    Canceled,
};

/// `io` must support net + async operations (e.g. `std.Io.Threaded`).
pub fn init(io: std.Io, gpa: std.mem.Allocator, options: Options) Resolver {
    return .{
        .io = io,
        .gpa = gpa,
        .options = options,
        .http_client = if (doh_enabled and options.doh_url != null)
            http.Client.init(io, gpa, .{
                .tls = dohTls(&options),
                .total_timeout_ms = options.timeout_ms,
                .round_tripper = options.doh_round_tripper,
            })
        else
            null,
        .conf = null,
        .conf_text = null,
    };
}

/// What the DoH client trusts: `doh_tls`, with the anchors of `tls_anchors`
/// where it names none of its own, and without the system's roots when either
/// option leaves them out.
fn dohTls(o: *const Options) http.Client.TlsOptions {
    var t = o.doh_tls;
    if (t.anchors.len == 0) t.anchors = o.tls_anchors;
    t.system_roots = t.system_roots and o.tls_system_roots;
    return t;
}

/// The DoH client of a Resolver that has an endpoint. More trust anchors than
/// `tlsclient` takes are refused here, as over `.tls` and `.quic`: every dial
/// would fail on them.
fn dohClient(r: *Resolver) Error!*HttpClient {
    const client = &(r.http_client.?);
    if (client.options.round_tripper == null and client.options.tls.anchors.len > max_tls_anchors) return error.InvalidOptions;
    return client;
}

pub fn deinit(r: *Resolver) void {
    if (r.state) |st| {
        if (dot_enabled) if (st.dot) |c| c.close(r.io, r.gpa);
        // The task of an idle connection ends here, whatever it waited for.
        if (doq_enabled) if (st.takeDoq(r.io)) |c| c.conn.close();
        if (doq_enabled) if (st.doq_sessions) |s| {
            s.deinit();
            r.gpa.destroy(s);
        };
        if (dot_enabled) if (st.dot_sessions) |s| {
            s.deinit();
            r.gpa.destroy(s);
        };
        r.gpa.destroy(st);
    }
    if (ca_enabled) r.dot_ca.deinit(r.gpa);
    if (doh_enabled) if (r.http_client) |*c| c.deinit();
    if (r.conf_text) |t| r.gpa.free(t);
    r.* = undefined;
}

// ── high-level API ──────────────────────────────────────────────────────────

/// Resolve `name`/`ty` applying the search list (Go `conf.nameList` order,
/// unless `use_search` is off or the name is rooted). Returns the first
/// response with rcode NOERROR and at least one answer; otherwise the last
/// response (so the caller can inspect the rcode — NXDOMAIN is a valid
/// answer, not an error). Does NOT consult /etc/hosts — use `lookupIp` for
/// getaddrinfo-like behavior. Caller owns the message (`Message.deinit`).
pub fn resolve(r: *Resolver, name_in: []const u8, ty: message.Type) Error!message.Message {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var ascii_buf: [message.max_name_text_len]u8 = undefined;
    const name = try r.asciiName(name_in, &ascii_buf);
    // RFC 7686 / 6761: `.onion` and `.invalid` never leave the host (a Tor
    // name leaked to the resolver). `query`, the raw primitive, does not
    // filter.
    if (config.isDnsAvoided(name)) return error.BadName;
    var search: []const []const u8 = &.{};
    var ndots: u8 = 1;
    if (r.options.use_search) {
        try r.ensureConfig();
        search = r.conf.?.search();
        ndots = r.conf.?.ndots;
    }

    var candidate_buf: [message.max_name_text_len]u8 = undefined;
    var it = config.NameIterator.init(name, search, ndots);
    var last: ?message.Message = null;
    errdefer if (last) |*m| m.deinit();
    // A search-list entry that makes a bad name (`search a..b`, a 64-byte
    // label) is skipped like `lookupIp` does, not fatal to every unqualified
    // lookup (sweep REV-dns-3); it is the answer only when nothing else is.
    var bad_name: ?Error = null;
    while (it.next(&candidate_buf)) |candidate| {
        const msg = r.query(candidate, ty) catch |err| switch (err) {
            error.BadName, error.NameTooLong => {
                if (bad_name == null) bad_name = err;
                continue;
            },
            else => |e| return e,
        };
        if (msg.rcode() == .no_error and msg.answers.len > 0) {
            if (last) |*m| m.deinit();
            return msg;
        }
        if (last) |*m| m.deinit();
        last = msg;
    }
    if (last) |m| return m;
    return bad_name orelse error.BadName; // only an empty/over-long name yields no candidate
}

/// What a high-level lookup learned about the name, at the rcode level (RFC
/// 2308 §1 terms) -- "does the host exist" without reading a `Message`.
pub const Status = enum {
    /// Records of the asked type answered the name. `items` can still be
    /// empty when every such record says "none" (an RFC 7505 null MX, an RFC
    /// 2782 "." SRV target) -- the name declares it has no such service.
    /// Also an IP literal or an /etc/hosts entry.
    found,
    /// NXDOMAIN (RCODE 3): the name does not exist (RFC 8020: nor does
    /// anything below it). For a search-list lookup: no candidate exists.
    /// After a CNAME, it is the alias TARGET that does not exist (RFC 6604).
    nxdomain,
    /// NODATA (RFC 2308 §2.2): the name exists (NOERROR) but has no record of
    /// the asked type. For a search-list lookup: no candidate had one and at
    /// least one exists -- NODATA outranks NXDOMAIN, as in glibc's
    /// `res_search` (`got_nodata`).
    nodata,

    fn rank(s: Status) u2 {
        return switch (s) {
            .nxdomain => 0,
            .nodata => 1,
            .found => 2,
        };
    }
};

/// The result of every high-level lookup -- `lookupIp`, `reverse`,
/// `lookupCname`, `lookupMx`/`Ns`/`Txt`/`Srv`: the items plus what every
/// mature resolver returns with them. Everything (items, their strings,
/// `canonical`) lives in `arena`; free the whole result with `deinit`.
pub fn Lookup(comptime T: type) type {
    return struct {
        arena: *std.heap.ArenaAllocator,
        items: []const T,
        status: Status,
        /// How long this answer may be cached, in seconds from the moment the
        /// call returned (a relative TTL as received; nothing here ages it --
        /// a cache stores the receive time beside it): the smallest TTL
        /// of the records it was built from, the CNAMEs on the way to them
        /// included (RFC 1035 §3.2.1; RFC 2317 classless reverse delegation
        /// is such a chain); for `lookupIp` over both families, the smaller
        /// of the two (the absent family's negative TTL included). For an
        /// empty answer (NXDOMAIN / NODATA) the negative-caching TTL,
        /// `min(SOA TTL, SOA MINIMUM)` of the authority section's SOA (RFC
        /// 2308 §5), bounded by a CNAME that was followed. Null when there is
        /// nothing to go by: an IP literal, an /etc/hosts entry, an empty
        /// answer without SOA.
        ttl_s: ?u32,
        /// The end of the CNAME chain of the name that answered (RFC 1034
        /// §3.6.2 canonical name; getaddrinfo `AI_CANONNAME`, c-ares
        /// `ai_cname`, hickory `Lookup::query`): the search-list candidate
        /// itself (without a root dot) when it has no CNAME. For an empty
        /// answer, that of the candidate that decided `status`. Null when no
        /// DNS answer was read: an IP literal, an /etc/hosts entry, a
        /// `.onion`/`.invalid` name.
        canonical: ?[]const u8,
        /// Every reply the result was built from had the AD bit set (RFC
        /// 4035 §3.2.3: the resolver validated it with DNSSEC). Only ever
        /// true with `Options.authentic_data` -- without it the AD bit of a
        /// reply is cleared on arrival (RFC 6840 §5.7, glibc `trust-ad`),
        /// because AD from an unauthenticated path proves nothing: set the
        /// option only for a validating resolver reached over a path you
        /// trust (loopback, DoT, DoH). False for literals and /etc/hosts.
        /// This module does not validate; the sibling `dnssec` does.
        authenticated: bool,
        /// `lookupIp` only: one address family's query failed (a timeout, a
        /// server failure) while the other answered, so `items` holds that
        /// family only. A caller keeping an address of the missing family
        /// should not take this as its replacement. Always false elsewhere.
        partial: bool,
        /// `lookupIp` only (void elsewhere): what each address family's reply
        /// said, for a cache that keeps A and AAAA apart.
        detail: if (T == netaddr.Ip) IpDetail else void = if (T == netaddr.Ip) .{} else {},

        /// A deep copy in its own arena over `gpa` -- what a cache keeps after
        /// the original is freed. Owns nothing of the Resolver's.
        pub fn clone(l: *const @This(), gpa: std.mem.Allocator) error{OutOfMemory}!@This() {
            var out = try newLookup(T, gpa);
            errdefer out.deinit();
            const a = out.arena.allocator();
            const items = try a.alloc(T, l.items.len);
            for (items, l.items) |*dst, src| dst.* = try cloneItem(T, a, src);
            out.items = items;
            out.status = l.status;
            out.ttl_s = l.ttl_s;
            out.canonical = if (l.canonical) |c| try a.dupe(u8, c) else null;
            out.authenticated = l.authenticated;
            out.partial = l.partial;
            if (T == netaddr.Ip) {
                out.detail = l.detail;
                if (l.detail.candidate) |c| out.detail.candidate = try a.dupe(u8, c);
            }
            return out;
        }

        pub fn deinit(l: *@This()) void {
            const gpa = l.arena.child_allocator;
            l.arena.deinit();
            gpa.destroy(l.arena);
            l.* = undefined;
        }
    };
}

/// What one address family's reply said about the name (`Lookup.detail`).
pub const FamilyTtl = struct {
    /// `.found` when the reply held an address, else the negative status.
    status: Status,
    /// As `Lookup.ttl_s`, for this family alone: the smallest TTL of its records
    /// and the CNAME chain, or the SOA's negative TTL; null without any.
    ttl_s: ?u32,
    /// Set by `lookupIpRefresh` on the family it did not ask again.
    kept: bool = false,
};

/// `Lookup(netaddr.Ip).detail` (`lookupIp`, both families asked): the search-list
/// candidate that produced the addresses and one `FamilyTtl` per family. The
/// members are null for a result that is empty, partial or from a literal or
/// /etc/hosts, and for a family that was not asked.
pub const IpDetail = struct {
    candidate: ?[]const u8 = null,
    v4: ?FamilyTtl = null,
    v6: ?FamilyTtl = null,
};

/// One item of a `Lookup`, its strings duplicated into `a`.
fn cloneItem(comptime T: type, a: std.mem.Allocator, v: T) error{OutOfMemory}!T {
    return switch (T) {
        netaddr.Ip => v,
        []const u8 => try a.dupe(u8, v),
        Mx => .{ .preference = v.preference, .host = try a.dupe(u8, v.host) },
        Srv => .{ .priority = v.priority, .weight = v.weight, .port = v.port, .target = try a.dupe(u8, v.target) },
        else => @compileError("Lookup.clone: no copy rule for " ++ @typeName(T)),
    };
}

fn newLookup(comptime T: type, gpa: std.mem.Allocator) error{OutOfMemory}!Lookup(T) {
    const arena = try gpa.create(std.heap.ArenaAllocator);
    arena.* = .init(gpa);
    return .{ .arena = arena, .items = &.{}, .status = .nxdomain, .ttl_s = null, .canonical = null, .authenticated = false, .partial = false };
}

/// A local answer (literal, /etc/hosts): found, no TTL, no canonical name.
fn localLookup(comptime T: type, gpa: std.mem.Allocator, items: []const T) error{OutOfMemory}!Lookup(T) {
    var lk = try newLookup(T, gpa);
    errdefer lk.deinit();
    lk.items = try lk.arena.allocator().dupe(T, items);
    lk.status = if (items.len > 0) .found else .nodata;
    return lk;
}

/// All IPv4 + IPv6 addresses for `name`: IP literals pass through, /etc/hosts
/// is consulted first (when enabled), then A and AAAA queries per search-list
/// candidate; the first candidate with an address is the answer. On Linux the
/// items are ordered by RFC 6724 destination rules (netaddr) like
/// getaddrinfo. Nothing resolves (NXDOMAIN, NODATA): empty `items`, `status`
/// says which. When no address was found and a query failed (timeout,
/// network, malformed answer, a failure rcode -- `error.ServerFailed`), that
/// error, as Go does: an outage is not "no such host". One family failing
/// while the other answers is tolerated and marked `partial`. A `.onion` /
/// `.invalid` name not in /etc/hosts is NXDOMAIN without a query (RFC 7686,
/// RFC 6761), and a `localhost` name not in /etc/hosts is 127.0.0.1 and ::1
/// (as `Options.family` allows) without a query. Free with `deinit`.
pub fn lookupIp(r: *Resolver, name_in: []const u8) Error!Lookup(netaddr.Ip) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var ascii_buf: [message.max_name_text_len]u8 = undefined;
    const name = try r.asciiName(name_in, &ascii_buf);

    if (netaddr.parseIp(name)) |ip| {
        // A literal of the other family than `Options.family` asks for: none.
        const one = [1]netaddr.Ip{ip};
        return localLookup(netaddr.Ip, r.gpa, if (familyAllows(r.options.family, ip)) &one else &.{});
    }

    if (r.options.use_hosts) hosts: {
        const content = (try r.readHosts()) orelse break :hosts;
        defer r.gpa.free(content);
        var ips: [16]netaddr.Ip = undefined;
        const n = config.hostsIpsForName(content, name, &ips);
        // /etc/hosts filtered to `Options.family` (resolv.conf `no-aaaa`
        // limits the DNS queries only, as in glibc).
        var kept: usize = 0;
        for (ips[0..n]) |ip| if (familyAllows(r.options.family, ip)) {
            ips[kept] = ip;
            kept += 1;
        };
        if (kept > 0) {
            sortIps(ips[0..kept]);
            return localLookup(netaddr.Ip, r.gpa, ips[0..kept]);
        }
    }

    // RFC 6761 §6.3: after /etc/hosts, `localhost` names are answered here
    // and never go to DNS or through the search list.
    if (config.isLocalhost(name)) {
        var ips: [2]netaddr.Ip = undefined;
        var n: usize = 0;
        for ([_]netaddr.Ip{ .{ .v4 = .{ 127, 0, 0, 1 } }, .{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{1} } }) |ip| {
            if (!familyAllows(r.options.family, ip)) continue;
            ips[n] = ip;
            n += 1;
        }
        sortIps(ips[0..n]);
        return localLookup(netaddr.Ip, r.gpa, ips[0..n]);
    }

    var lk = try newLookup(netaddr.Ip, r.gpa);
    errdefer lk.deinit();
    const arena = lk.arena.allocator();

    // RFC 7686 / 6761: after /etc/hosts, `.onion` and `.invalid` are not
    // asked of DNS; nothing resolves (Go's `avoidDNS`, `errNoSuchHost`).
    if (config.isDnsAvoided(name)) return lk;

    var search: []const []const u8 = &.{};
    var ndots: u8 = 1;
    if (r.options.use_search) {
        try r.ensureConfig();
        search = r.conf.?.search();
        ndots = r.conf.?.ndots;
    }

    // Lazily loaded, owned state must exist BEFORE the parallel path copies
    // the Resolver: otherwise each side loads its own (resolv.conf text, the
    // DoT CA bundle) and the copy's is never freed (review X).
    // This also lets `no-aaaa`/`single-request` count on the first lookup.
    if (r.options.servers.len == 0) try r.ensureConfig();
    try r.ensureState();
    try r.preloadCa();

    var list: std.ArrayList(netaddr.Ip) = .empty;
    var candidate_buf: [message.max_name_text_len]u8 = undefined;
    var it = config.NameIterator.init(name, search, ndots);
    var last_err: ?Error = null;
    // `won`: the candidate that produced the addresses; `neg`: every
    // candidate asked, while none has.
    var won: Tally = .{};
    var neg: Tally = .{};
    var partial = false;
    var won_candidate: ?[]const u8 = null;
    var won_fam: [2]?FamilyTtl = .{ null, null };
    while (it.next(&candidate_buf)) |candidate| {
        var cand: Tally = .{};
        var fams: [2]?FamilyTtl = .{ null, null };
        partial = false;
        families: {
            const fam = r.effectiveFamily();
            if (fam == .any and r.parallelFamilies() and r.options.doh_url == null) parallel: {
                // A and AAAA at once. The AAAA query runs on a copy of the
                // Resolver (its learned no-EDNS servers are merged back); both
                // allocate through one lock, because `gpa` need not be
                // thread-safe (an arena, a single-threaded DebugAllocator).
                var local: LockedAllocator = .{ .child = r.gpa };
                // With per-server state, the lock that lives there: a DoQ
                // connection kept past this call allocates through it too.
                const locked = if (r.state) |st| &st.locked else &local;
                const saved_gpa = r.gpa;
                r.gpa = locked.allocator();
                defer r.gpa = saved_gpa;
                var r6 = r.*;
                // `rotate`: AAAA starts one server after A, and the next query
                // after both.
                r6.rotate_next = r.rotate_next +% 1;
                var res6: Error!message.Message = error.Timeout;
                var fut = r.io.concurrent(queryInto, .{ &r6, candidate, message.Type.aaaa, &res6 }) catch {
                    r.gpa = saved_gpa;
                    break :parallel; // no concurrency: sequential below
                };
                var res4 = r.query(candidate, .a);
                fut.await(r.io);
                for (r6.no_edns) |e| if (e) |ip| r.rememberNoEdns(ip);
                r.rotate_next = r6.rotate_next;
                defer if (res4) |*m| m.deinit() else |_| {};
                defer if (res6) |*m| m.deinit() else |_| {};
                try takeFamily(arena, &list, candidate, .a, &res4, &cand, &last_err, &partial, r.options.filter_addresses, &fams[0]);
                try takeFamily(arena, &list, candidate, .aaaa, &res6, &cand, &last_err, &partial, r.options.filter_addresses, &fams[1]);
                break :families;
            }
            const types: []const message.Type = switch (fam) {
                .any => &.{ .a, .aaaa },
                .v4 => &.{.a},
                .v6 => &.{.aaaa},
            };
            for (types) |ty| {
                var res = r.query(candidate, ty);
                defer if (res) |*m| m.deinit() else |_| {};
                try takeFamily(arena, &list, candidate, ty, &res, &cand, &last_err, &partial, r.options.filter_addresses, &fams[@intFromBool(ty == .aaaa)]);
            }
            break :families;
        }
        if (list.items.len > 0) { // first useful candidate wins
            won = cand;
            won_candidate = try arena.dupe(u8, candidate);
            won_fam = fams;
            break;
        }
        neg.merge(&cand);
    }

    // Found by simio's dns pilot: with the server down, both
    // queries timed out and this returned an empty list — indistinguishable
    // from a name that has no addresses.
    if (list.items.len == 0) if (last_err) |err| return err;
    sortIps(list.items);
    lk.items = list.items;
    lk.partial = partial and list.items.len > 0;
    try (if (list.items.len > 0) &won else &neg).fill(arena, &lk.status, &lk.ttl_s, &lk.canonical, &lk.authenticated);
    if (list.items.len > 0 and !lk.partial and won_fam[0] != null and won_fam[1] != null)
        lk.detail = .{ .candidate = won_candidate, .v4 = won_fam[0], .v6 = won_fam[1] };
    return lk;
}

/// `lookupIp`'s answer `old` with one family asked again: the search-list
/// candidate that won (`old.detail.candidate`) is queried for `fam` only, no
/// search, no /etc/hosts, and the result replaces that family's addresses; the
/// other family's are kept (marked `kept` in the detail) with their old TTL. For a
/// cache whose A and AAAA expire apart. `old` must carry a full `detail`
/// (`InvalidOptions` otherwise). Errors as `lookupIp`, an outage included.
pub fn lookupIpRefresh(r: *Resolver, old: *const Lookup(netaddr.Ip), fam: enum { v4, v6 }) Error!Lookup(netaddr.Ip) {
    const d = old.detail;
    const candidate = d.candidate orelse return error.InvalidOptions;
    if (d.v4 == null or d.v6 == null) return error.InvalidOptions;
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    try r.ensureState();
    var lk = try newLookup(netaddr.Ip, r.gpa);
    errdefer lk.deinit();
    const arena = lk.arena.allocator();
    const ty: message.Type = if (fam == .v4) .a else .aaaa;
    var res = r.query(candidate, ty);
    defer if (res) |*m| m.deinit() else |_| {};
    var list: std.ArrayList(netaddr.Ip) = .empty;
    var tally: Tally = .{};
    var last_err: ?Error = null;
    var partial = false;
    var got: ?FamilyTtl = null;
    try takeFamily(arena, &list, candidate, ty, &res, &tally, &last_err, &partial, r.options.filter_addresses, &got);
    if (got == null) return last_err orelse error.ServerFailed;
    // The family that was not asked again keeps its addresses.
    for (old.items) |ip| if ((ip == .v4) != (fam == .v4)) try list.append(arena, ip);
    sortIps(list.items);
    lk.items = list.items;
    lk.status = if (list.items.len > 0) .found else got.?.status;
    var kept = if (fam == .v4) d.v6.? else d.v4.?;
    kept.kept = true;
    lk.ttl_s = minTtl(got.?.ttl_s, kept.ttl_s);
    lk.canonical = if (old.canonical) |c| try arena.dupe(u8, c) else null;
    lk.authenticated = old.authenticated and tally.authenticated;
    lk.detail = .{
        .candidate = try arena.dupe(u8, candidate),
        .v4 = if (fam == .v4) got else kept,
        .v6 = if (fam == .v6) got else kept,
    };
    if (list.items.len == 0) lk.detail = .{};
    return lk;
}

fn minTtl(a: ?u32, b: ?u32) ?u32 {
    const x = a orelse return b;
    const y = b orelse return a;
    return @min(x, y);
}

/// What one reply says about `qname`/`ty` -- the caller has already set
/// replies with a failure rcode aside (`isAnswerRcode`). Pure, so the rules
/// are testable offline.
const Verdict = struct {
    status: Status,
    /// See `Lookup.ttl_s`: with a record of the type on the chain, the
    /// smallest TTL over those records and the chain's CNAMEs; without, the
    /// SOA's negative TTL (RFC 2308 §5), bounded by the CNAMEs followed.
    ttl_s: ?u32,
    /// End of `qname`'s CNAME chain; points into the message or at `qname`.
    canonical: []const u8,
    authenticated: bool,
};

fn judge(msg: *const message.Message, qname: []const u8, ty: message.Type) Verdict {
    var chain: OwnerChain = .init(qname);
    chain.follow(msg.answers);
    var found = false;
    var ttl: ?u32 = null;
    for (msg.answers) |rec| {
        if (rec.class != .in or !chain.contains(rec.name)) continue;
        if (rec.ty == ty) found = true;
        if (rec.ty == ty or rec.data == .cname) ttl = minTtl(ttl, rec.ttl);
    }
    if (!found) for (msg.authorities) |rec| if (rec.data == .soa) {
        ttl = minTtl(ttl, @min(rec.ttl, rec.data.soa.minimum));
        break;
    };
    return .{
        .status = if (found) .found else if (msg.rcode() == .nx_domain) .nxdomain else .nodata,
        .ttl_s = ttl,
        .canonical = chainEnd(msg.answers, qname),
        .authenticated = msg.header.authentic_data,
    };
}

/// Walks `qname`'s CNAME chain in `answers` (first matching CNAME per hop, at
/// most `OwnerChain.max_cname_chain` hops) and returns where it ends -- the
/// canonical name; `qname` without its root dot when there is no CNAME.
fn chainEnd(answers: []const message.Record, qname: []const u8) []const u8 {
    var cur = stripRootDot(qname);
    var hops: usize = 0;
    walk: while (hops < OwnerChain.max_cname_chain) : (hops += 1) {
        for (answers) |rec| {
            if (rec.class != .in or rec.data != .cname or !namesEqual(rec.name, cur)) continue;
            cur = rec.data.cname;
            continue :walk;
        }
        break;
    }
    return cur;
}

/// NOERROR and NXDOMAIN are answers; any other rcode a high-level lookup
/// reads is the server's failure (`error.ServerFailed`): SERVFAIL, NOTIMP and
/// REFUSED once every server said so (`query` moves on), FORMERR (even
/// without EDNS), YXDOMAIN and the rest -- none of them says anything about
/// the name, so none may read as "no such name".
fn isAnswerRcode(rc: message.Rcode) bool {
    return rc == .no_error or rc == .nx_domain;
}

/// Verdicts folded into one: the best status (found > NODATA > NXDOMAIN),
/// the smallest TTL, AD only if every reply had it, and the canonical name of
/// the first reply with the best status (copied: the replies are freed).
const Tally = struct {
    seen: bool = false,
    status: Status = .nxdomain,
    ttl_s: ?u32 = null,
    authenticated: bool = true,
    canonical_buf: [message.max_name_text_len]u8 = undefined,
    canonical_len: usize = 0,

    fn add(t: *Tally, v: Verdict) void {
        if (!t.seen or v.status.rank() > t.status.rank()) {
            t.status = v.status;
            // Decoded names and stripped candidates are at most 253 bytes.
            t.canonical_len = @min(v.canonical.len, t.canonical_buf.len);
            @memcpy(t.canonical_buf[0..t.canonical_len], v.canonical[0..t.canonical_len]);
        }
        t.ttl_s = minTtl(t.ttl_s, v.ttl_s);
        t.authenticated = t.authenticated and v.authenticated;
        t.seen = true;
    }

    fn merge(t: *Tally, other: *const Tally) void {
        if (!other.seen) return;
        t.add(.{
            .status = other.status,
            .ttl_s = other.ttl_s,
            .canonical = other.canonical_buf[0..other.canonical_len],
            .authenticated = other.authenticated,
        });
    }

    /// Writes the tally into a result. Nothing seen (no candidate was ever
    /// asked): NXDOMAIN, nothing else known.
    fn fill(t: *const Tally, arena: std.mem.Allocator, status: *Status, ttl_s: *?u32, canonical: *?[]const u8, authenticated: *bool) error{OutOfMemory}!void {
        if (!t.seen) return;
        status.* = t.status;
        ttl_s.* = t.ttl_s;
        canonical.* = try arena.dupe(u8, t.canonical_buf[0..t.canonical_len]);
        authenticated.* = t.authenticated;
    }
};

/// PTR lookup: /etc/hosts first (when enabled), then a reverse query for the
/// `in-addr.arpa`/`ip6.arpa` name built via netaddr. `items` are the host
/// names (owner-chain checked: a PTR for another owner is not this answer,
/// an RFC 2317 CNAME delegation is followed); `canonical` is the end of that
/// chain. A failure rcode is `error.ServerFailed`. One query, so `partial` is
/// always false. Free with `deinit`.
pub fn reverse(r: *Resolver, ip: netaddr.Ip) Error!Lookup([]const u8) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);

    if (r.options.use_hosts) hosts: {
        const content = (try r.readHosts()) orelse break :hosts;
        defer r.gpa.free(content);
        var name_buf: [message.max_name_text_len]u8 = undefined;
        if (config.hostsNameForIp(content, ip, &name_buf)) |name| {
            var lk = try localLookup([]const u8, r.gpa, &.{});
            errdefer lk.deinit();
            const a = lk.arena.allocator();
            const one = try a.alloc([]const u8, 1);
            one[0] = try a.dupe(u8, name);
            lk.items = one;
            lk.status = .found;
            return lk;
        }
    }

    var rev_buf: [dns.max_reverse_name_len]u8 = undefined;
    // rev_buf is sized to exactly max_reverse_name_len: reverseName cannot
    // fail here.
    const rev = dns.reverseName(ip, &rev_buf) catch unreachable;
    var msg = try r.query(rev, .ptr);
    defer msg.deinit();
    if (!isAnswerRcode(msg.rcode())) return error.ServerFailed;

    var lk = try newLookup([]const u8, r.gpa);
    errdefer lk.deinit();
    const a = lk.arena.allocator();
    var names: std.ArrayList([]const u8) = .empty;
    try collectPtrNames(a, &names, &msg, rev);
    lk.items = names.items;
    var t: Tally = .{};
    t.add(judge(&msg, rev, .ptr));
    try t.fill(a, &lk.status, &lk.ttl_s, &lk.canonical, &lk.authenticated);
    return lk;
}

// ── typed lookups (R5 / G2): MX, NS, TXT, CNAME, SRV ─────────────────────────

/// One MX record (RFC 1035 §3.3.9): lower `preference` is tried first.
pub const Mx = struct { preference: u16, host: []const u8 };

/// One SRV record (RFC 2782). `target` "" or "." is "decidedly not available".
pub const Srv = struct { priority: u16, weight: u16, port: u16, target: []const u8 };

/// `resolveNamed`'s answer: the reply that decided it with the candidate it
/// answered (`qname` points into the caller's buffer or at the caller's
/// `name`), or no reply when every candidate came back empty; `tally` is
/// what goes into the result's status/TTL/canonical/authenticated.
const Answered = struct {
    msg: ?message.Message,
    qname: []const u8,
    tally: Tally,
};

/// When a candidate's reply ends the search-list walk.
const Decisive = enum {
    /// A record of the asked type on the chain (`Status.found`).
    found,
    /// That, or a CNAME on the chain (`lookupCname`: the alias is the answer
    /// even when its target has no record of the type asked).
    found_or_alias,
};

/// The search-list walk of the typed lookups: candidates in Go `nameList`
/// order until one is decisive. A failure rcode from a candidate (see
/// `isAnswerRcode`) with no decisive reply anywhere is `error.ServerFailed`
/// (an outage, not "no such name"), as in `lookupIp`. Every candidate empty:
/// no message, the tally of all of them.
fn resolveNamed(r: *Resolver, name_in: []const u8, ty: message.Type, buf: *[message.max_name_text_len]u8, decisive: Decisive) Error!Answered {
    var ascii_buf: [message.max_name_text_len]u8 = undefined;
    const name = try r.asciiName(name_in, &ascii_buf);
    if (config.isDnsAvoided(name)) return error.BadName;
    var search: []const []const u8 = &.{};
    var ndots: u8 = 1;
    if (r.options.use_search) {
        try r.ensureConfig();
        search = r.conf.?.search();
        ndots = r.conf.?.ndots;
    }
    var it = config.NameIterator.init(name, search, ndots);
    var neg: Tally = .{};
    var bad_name: ?Error = null;
    var failed = false;
    while (it.next(buf)) |candidate| {
        var msg = r.query(candidate, ty) catch |err| switch (err) {
            error.BadName, error.NameTooLong => {
                if (bad_name == null) bad_name = err;
                continue;
            },
            else => |e| return e,
        };
        if (!isAnswerRcode(msg.rcode())) {
            failed = true;
            msg.deinit();
            continue;
        }
        const v = judge(&msg, candidate, ty);
        const aliased = decisive == .found_or_alias and !namesEqual(v.canonical, candidate);
        if (v.status == .found or aliased) {
            var t: Tally = .{};
            t.add(v);
            return .{ .msg = msg, .qname = candidate, .tally = t };
        }
        neg.add(v);
        msg.deinit();
    }
    if (failed) return error.ServerFailed;
    if (!neg.seen) return bad_name orelse error.BadName;
    return .{ .msg = null, .qname = "", .tally = neg };
}

/// Builds the result set from the records of `ans` that `convert` accepts
/// (null = not this type, or a "none" record) and whose owner is in the
/// answering candidate's chain, class IN.
fn collectTyped(
    comptime T: type,
    r: *Resolver,
    ans: *const Answered,
    comptime convert: fn (std.mem.Allocator, *const message.Record) error{OutOfMemory}!?T,
) error{OutOfMemory}!Lookup(T) {
    var lk = try newLookup(T, r.gpa);
    errdefer lk.deinit();
    const a = lk.arena.allocator();
    if (ans.msg) |*msg| {
        var chain: OwnerChain = .init(ans.qname);
        chain.follow(msg.answers);
        var list: std.ArrayList(T) = .empty;
        for (msg.answers) |*rec| {
            if (rec.class != .in or !chain.contains(rec.name)) continue;
            const item = (try convert(a, rec)) orelse continue;
            try list.append(a, item);
        }
        lk.items = list.items;
    }
    try ans.tally.fill(a, &lk.status, &lk.ttl_s, &lk.canonical, &lk.authenticated);
    return lk;
}

fn mxItem(a: std.mem.Allocator, rec: *const message.Record) error{OutOfMemory}!?Mx {
    const mx = switch (rec.data) {
        .mx => |m| m,
        else => return null,
    };
    // RFC 7505 null MX (exchange "."): the domain accepts no mail — not a
    // host to connect to, so it is no item (as a "." SRV target is not).
    if (mx.exchange.len == 0 or std.mem.eql(u8, mx.exchange, ".")) return null;
    return .{ .preference = mx.preference, .host = try a.dupe(u8, mx.exchange) };
}

fn nsItem(a: std.mem.Allocator, rec: *const message.Record) error{OutOfMemory}!?[]const u8 {
    return switch (rec.data) {
        .ns => |n| try a.dupe(u8, n),
        else => null,
    };
}

fn txtItem(a: std.mem.Allocator, rec: *const message.Record) error{OutOfMemory}!?[]const u8 {
    return switch (rec.data) {
        .txt => |strings| try std.mem.concat(a, u8, strings),
        else => null,
    };
}

fn isRootName(n: []const u8) bool {
    return n.len == 0 or std.mem.eql(u8, n, ".");
}

fn srvItem(a: std.mem.Allocator, rec: *const message.Record) error{OutOfMemory}!?Srv {
    const s = switch (rec.data) {
        .srv => |s| s,
        else => return null,
    };
    // RFC 2782 (Target): "." = the service is decidedly not available at this
    // domain. A single such record means "none"; next to real targets it is
    // not something to connect to either, so it never enters the set.
    if (isRootName(s.target)) return null;
    return .{ .priority = s.priority, .weight = s.weight, .port = s.port, .target = try a.dupe(u8, s.target) };
}

/// Uniform draw from `r.io.random` for the ordering helpers below.
const IoRng = struct {
    io: std.Io,

    /// Uniform in [0, n); `n` 0 or 1 give 0. Bounded rejection sampling, so an
    /// `Io` whose `random` is degenerate cannot hang the caller.
    fn below(self: IoRng, n: u64) u64 {
        if (n <= 1) return 0;
        const threshold = (0 -% n) % n;
        var x: u64 = 0;
        for (0..8) |_| {
            var b: [8]u8 = undefined;
            self.io.random(&b);
            x = std.mem.readInt(u64, &b, .little);
            if (x >= threshold) break;
        }
        return x % n;
    }
};

fn mxLess(_: void, a: Mx, b: Mx) bool {
    return a.preference < b.preference;
}

/// MX order (RFC 5321 §5.1): ascending preference, equal preferences in a
/// random order (shuffle, then a stable sort). `rng.below(n: u64) u64` is
/// uniform in [0, n).
pub fn orderMx(items: []Mx, rng: anytype) void {
    var i = items.len;
    while (i > 1) : (i -= 1) {
        const j: usize = @intCast(rng.below(i));
        std.mem.swap(Mx, &items[i - 1], &items[j]);
    }
    std.mem.sort(Mx, items, {}, mxLess);
}

fn srvLess(_: void, a: Srv, b: Srv) bool {
    if (a.priority != b.priority) return a.priority < b.priority;
    return a.weight == 0 and b.weight != 0; // weight 0 first within a priority (RFC 2782)
}

/// SRV order (RFC 2782): ascending priority; within one priority the records
/// are drawn one by one, a record's chance proportional to its weight — the
/// RFC's running-sum selection over a random number in [0, sum] with weight-0
/// records listed first, so they keep "a very small chance". `rng.below(n:
/// u64) u64` is uniform in [0, n).
pub fn orderSrv(items: []Srv, rng: anytype) void {
    std.mem.sort(Srv, items, {}, srvLess);
    var start: usize = 0;
    while (start < items.len) {
        var end = start + 1;
        while (end < items.len and items[end].priority == items[start].priority) end += 1;
        var i = start;
        while (i < end) : (i += 1) {
            var total: u64 = 0;
            for (items[i..end]) |s| total += s.weight;
            const pick = rng.below(total + 1);
            var run: u64 = 0;
            var j = i;
            while (j < end - 1) : (j += 1) {
                run += items[j].weight;
                if (run >= pick) break;
            }
            // Move the chosen record to the front of the remainder, keeping
            // the others in order (weight-0 records stay first).
            std.mem.rotate(Srv, items[i .. j + 1], j - i);
        }
        start = end;
    }
}

/// MX records of `name`, sorted by preference; equal preferences in random
/// order (RFC 5321 §5.1). Only records owned by the name that answered (or by
/// a CNAME target chained from it) count. NXDOMAIN / NODATA: empty `items`,
/// `status` says which; `error.ServerFailed` when the servers failed. A null
/// MX (RFC 7505) is `found` with no item. Free with `Lookup.deinit`.
pub fn lookupMx(r: *Resolver, name: []const u8) Error!Lookup(Mx) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var buf: [message.max_name_text_len]u8 = undefined;
    var ans = try r.resolveNamed(name, .mx, &buf, .found);
    defer if (ans.msg) |*m| m.deinit();
    const lk = try collectTyped(Mx, r, &ans, mxItem);
    const items: []Mx = @constCast(lk.items);
    orderMx(items, IoRng{ .io = r.io });
    return lk;
}

/// NS records of `name` (answer order). Same rules as `lookupMx`.
pub fn lookupNs(r: *Resolver, name: []const u8) Error!Lookup([]const u8) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var buf: [message.max_name_text_len]u8 = undefined;
    var ans = try r.resolveNamed(name, .ns, &buf, .found);
    defer if (ans.msg) |*m| m.deinit();
    return collectTyped([]const u8, r, &ans, nsItem);
}

/// TXT records of `name`, one string per record: the record's
/// character-strings joined in wire order (what SPF / verification tokens
/// expect). Same rules as `lookupMx`.
pub fn lookupTxt(r: *Resolver, name: []const u8) Error!Lookup([]const u8) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var buf: [message.max_name_text_len]u8 = undefined;
    var ans = try r.resolveNamed(name, .txt, &buf, .found);
    defer if (ans.msg) |*m| m.deinit();
    return collectTyped([]const u8, r, &ans, txtItem);
}

/// The CNAME chain of `name` (Go `LookupCNAME`), read from an A query -- a
/// recursive resolver returns the whole chain there, so a name with only
/// AAAA records and a CNAME still reports its CNAME. `items` are the alias
/// targets in chain order (at most `OwnerChain.max_cname_chain` hops),
/// `canonical` the last of them, or the name itself when it has none.
/// `status` is that of a CNAME question: `found` with at least one alias,
/// `nodata` for a name that exists without one, `nxdomain` for none. Every
/// other lookup already reports `canonical`, so a caller that also wants the
/// addresses calls `lookupIp` alone. Free with `deinit`.
pub fn lookupCname(r: *Resolver, name: []const u8) Error!Lookup([]const u8) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var buf: [message.max_name_text_len]u8 = undefined;
    var ans = try r.resolveNamed(name, .a, &buf, .found_or_alias);
    defer if (ans.msg) |*m| m.deinit();
    var lk = try newLookup([]const u8, r.gpa);
    errdefer lk.deinit();
    const a = lk.arena.allocator();
    try ans.tally.fill(a, &lk.status, &lk.ttl_s, &lk.canonical, &lk.authenticated);
    // No reply decided it: every candidate was NXDOMAIN / NODATA, as tallied.
    const msg = if (ans.msg) |*m| m else return lk;
    var aliases: std.ArrayList([]const u8) = .empty;
    var cur = ans.qname;
    walk: while (aliases.items.len < OwnerChain.max_cname_chain) {
        for (msg.answers) |rec| {
            if (rec.class != .in or rec.data != .cname or !namesEqual(rec.name, cur)) continue;
            cur = rec.data.cname;
            try aliases.append(a, try a.dupe(u8, cur));
            continue :walk;
        }
        break;
    }
    lk.items = aliases.items;
    lk.status = if (aliases.items.len > 0) .found else .nodata;
    return lk;
}

/// SRV targets of `_service._proto.name` (RFC 2782) in connection order:
/// ascending priority, weighted-random within a priority (`orderSrv`). Empty
/// `service` and `proto` query `name` as given (Go semantics). A "." target =
/// service not available = `found` with no item. `error.NameTooLong` when the
/// built name does not fit. Same rules as `lookupMx` otherwise.
pub fn lookupSrv(r: *Resolver, service: []const u8, proto: []const u8, name: []const u8) Error!Lookup(Srv) {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var name_buf: [message.max_name_text_len]u8 = undefined;
    const full = if (service.len == 0 and proto.len == 0)
        name
    else
        std.fmt.bufPrint(&name_buf, "_{s}._{s}.{s}", .{ service, proto, name }) catch return error.NameTooLong;
    var buf: [message.max_name_text_len]u8 = undefined;
    var ans = try r.resolveNamed(full, .srv, &buf, .found);
    defer if (ans.msg) |*m| m.deinit();
    const lk = try collectTyped(Srv, r, &ans, srvItem);
    const items: []Srv = @constCast(lk.items);
    orderSrv(items, IoRng{ .io = r.io });
    return lk;
}

/// Appends (`a`-duped) the PTR targets in `msg.answers` that answer `rev` —
/// owner equal to the reverse name or to a CNAME target chained from it
/// (RFC 2317 classless in-addr.arpa delegation is exactly such a chain),
/// class IN. A PTR for some other owner is not this answer. Pure over the
/// decoded message; the `reverse` counterpart of `collectAddresses`.
fn collectPtrNames(a: std.mem.Allocator, names: *std.ArrayList([]const u8), msg: *const message.Message, rev: []const u8) error{OutOfMemory}!void {
    var chain: OwnerChain = .init(rev);
    chain.follow(msg.answers);
    for (msg.answers) |rec| switch (rec.data) {
        .ptr => |name| if (rec.class == .in and chain.contains(rec.name)) try names.append(a, try a.dupe(u8, name)),
        else => {},
    };
}

/// Case-insensitive DNS name equality on the codec's text form; one trailing
/// root dot on either side is ignored (`writeName` accepts it, the decoder
/// never emits it). Labels are raw bytes, so this is ASCII case folding only
/// (RFC 4343) — the same rule every resolver applies to owner names.
fn namesEqual(a: []const u8, b: []const u8) bool {
    return std.ascii.eqlIgnoreCase(stripRootDot(a), stripRootDot(b));
}

/// `Options.idna`: `name` as ASCII, in `buf` when it had to be converted.
fn asciiName(r: *const Resolver, name: []const u8, buf: *[message.max_name_text_len]u8) Error![]const u8 {
    if (!idna_enabled) return name;
    const io = r.options.idna orelse return name;
    var ascii = true;
    for (name) |b| if (b >= 0x80) {
        ascii = false;
        break;
    };
    if (ascii) return name;
    const out = unitext.idna.toAscii(r.gpa, name, io) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidUtf8, error.InvalidDomain, error.TooLarge => return error.BadName,
    };
    defer r.gpa.free(out);
    if (out.len > buf.len) return error.NameTooLong;
    @memcpy(buf[0..out.len], out);
    return buf[0..out.len];
}

fn stripRootDot(name: []const u8) []const u8 {
    return if (name.len > 1 and name[name.len - 1] == '.') name[0 .. name.len - 1] else name;
}

/// The owner names an answer record may carry and still be an answer to
/// `qname`: the question name itself plus every CNAME target reachable from
/// it through CNAME records IN THE SAME answer section (RFC 1034 §3.6.2's
/// alias chain, as a recursive resolver returns it). Anything else in the
/// answer section — an A record for `victim.test` in a reply to
/// `example.com` — is out of bailiwick for the question and is not
/// something `lookupIp` may hand to a caller that will connect to it.
/// Bounded: a chain longer than `max_cname_chain` hops is cut there (glibc
/// and Go stop at a small constant too); a CNAME loop cannot extend it,
/// because a name already in the chain is never added twice.
const OwnerChain = struct {
    names: [max_cname_chain + 1][]const u8,
    len: usize,

    const max_cname_chain = 8;

    fn init(qname: []const u8) OwnerChain {
        var c: OwnerChain = .{ .names = undefined, .len = 1 };
        c.names[0] = qname;
        return c;
    }

    fn contains(c: *const OwnerChain, name: []const u8) bool {
        for (c.names[0..c.len]) |n| if (namesEqual(n, name)) return true;
        return false;
    }

    /// Adds CNAME targets until a full pass adds nothing (records may arrive
    /// in any order) or the chain is full.
    fn follow(c: *OwnerChain, answers: []const message.Record) void {
        var progressed = true;
        while (progressed and c.len < c.names.len) {
            progressed = false;
            for (answers) |rec| {
                if (rec.class != .in or rec.data != .cname) continue;
                if (!c.contains(rec.name) or c.contains(rec.data.cname)) continue;
                c.names[c.len] = rec.data.cname;
                c.len += 1;
                progressed = true;
                if (c.len == c.names.len) break;
            }
        }
    }
};

/// Appends the addresses of type `ty` (A or AAAA) in `msg.answers` that
/// answer `qname` — owner equal to `qname` or to a CNAME target chained from
/// it (see `OwnerChain`), class IN. Pure over the decoded message, so it is
/// testable offline.
fn collectAddresses(a: std.mem.Allocator, list: *std.ArrayList(netaddr.Ip), msg: *const message.Message, qname: []const u8, ty: message.Type) error{OutOfMemory}!void {
    var chain: OwnerChain = .init(qname);
    chain.follow(msg.answers);
    for (msg.answers) |rec| {
        if (rec.class != .in or rec.ty != ty or !chain.contains(rec.name)) continue;
        if (dns.recordIp(rec)) |ip| try list.append(a, ip);
    }
}

/// One-shot query for exactly `name` (no search list, no hosts file) over
/// the configured transport. Caller owns the returned message.
///
/// A reply whose rcode says the SERVER failed (`serverFailed`: SERVFAIL,
/// NOTIMP, REFUSED) is not the answer: the next server is asked, round after
/// round, as glibc does (`testdata/config_oracle.zig` `rcodes`). If every
/// server fails that way, the last such reply is returned, so the caller can
/// still read its rcode. Any other rcode, NXDOMAIN included, is final.
pub fn query(r: *Resolver, name_in: []const u8, ty: message.Type) Error!message.Message {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    var qbuf: [message.max_query_len]u8 = undefined;
    var ascii_buf: [message.max_name_text_len]u8 = undefined;
    const name = try r.asciiName(name_in, &ascii_buf);

    if (r.options.doh_url != null) {
        // Built without DoH: refuse, never quietly ask plain DNS instead.
        if (!doh_enabled) return error.NoDohEndpoint;
        // RFC 8484 §4.1: use id 0 so DoH caches can be effective.
        const packet = try r.encodeChecked(&qbuf, name, ty, 0);
        const raw = try r.dohExchange(packet);
        defer r.gpa.free(raw);
        return r.decodeResponse(raw, 0, name, ty, false);
    }

    // Built without DoT or DoQ: refuse, never quietly ask plain DNS instead.
    try r.transportBuilt();

    // Validate the name before touching the network (the per-attempt encode
    // below cannot fail differently).
    _ = try r.encodeChecked(&qbuf, name, ty, 0);

    try r.ensureState();
    if (r.options.parallel_servers == 0) return error.InvalidOptions;
    const servers = try r.serversFor(name);
    const rbuf = try r.gpa.alloc(u8, @max(512, r.options.edns_udp_size orelse 0));
    defer r.gpa.free(rbuf);
    // `server_failover`: the servers that failed recently are asked after the
    // others (bit i = servers[i]); none without the option.
    const down = r.downMask(servers);
    const group: usize = r.options.parallel_servers;
    const parallel = group > 1 and servers.len > 1 and servers.len <= max_ordered;
    // `askGroup` copies the Resolver, one copy a server.
    if (parallel) try r.preloadCa();

    var last_err: ?Error = null;
    // The last reply from a server that failed (`serverFailed`), kept in case
    // every server does.
    var failed: ?message.Message = null;
    errdefer if (failed) |*m| m.deinit();
    var attempt: u8 = 0;
    rounds: while (attempt < @max(1, r.effectiveAttempts())) : (attempt += 1) {
        const first = r.rotateStart(servers.len);
        if (parallel) {
            // The usual order (healthy servers, then the marked ones), asked
            // `parallel_servers` at a time.
            var order: [max_ordered]u8 = undefined;
            var n: usize = 0;
            for (0..2) |pass| {
                if (pass == 1 and down == 0) break;
                for (0..servers.len) |k| {
                    const idx = (first + k) % servers.len;
                    if (((down >> @intCast(idx)) & 1 != 0) != (pass == 1)) continue;
                    order[n] = @intCast(idx);
                    n += 1;
                }
            }
            var pos: usize = 0;
            while (pos < n) {
                if (r.callExpired()) {
                    last_err = error.Timeout;
                    break :rounds;
                }
                const end = @min(n, pos + group);
                if (try r.askGroup(servers, order[pos..end], name, ty, &failed, &last_err)) |msg| return msg;
                pos = end;
            }
            continue :rounds;
        }
        for (0..2) |pass| {
            if (pass == 1 and down == 0) break;
            for (0..servers.len) |k| {
                const idx = (first + k) % servers.len;
                const is_down = idx < max_ordered and (down >> @intCast(idx)) & 1 != 0;
                if (is_down != (pass == 1)) continue;
                const server = servers[idx];
                // `call_timeout_ms` spent: no new attempt (a failed server's
                // reply already in hand is still returned below).
                if (r.callExpired()) {
                    last_err = error.Timeout;
                    break :rounds;
                }
                var ask_err: ?Error = null;
                const t0 = r.nowNsIf();
                var msg = (try r.askFull(server, name, ty, &qbuf, rbuf, &ask_err)) orelse {
                    r.noteServer(server, .{ .no_reply = ask_err }, r.sinceNs(t0));
                    if (ask_err) |e| last_err = e;
                    continue;
                };
                r.noteServer(server, .{ .reply = msg.rcode() }, r.sinceNs(t0));
                return settle(&failed, msg) orelse continue;
            }
        }
    }
    if (failed) |msg| return msg;
    return last_err orelse error.Timeout;
}

/// One server, one query, with the follow-ups a reply can call for: the plain
/// form for a server that refused EDNS (RFC 6891 §7), the repeat after a
/// BADCOOKIE (RFC 7873 §5.2.3). Null after a transport failure (its error in
/// `last_err`).
fn askFull(r: *Resolver, server: netaddr.Ip, name: []const u8, ty: message.Type, qbuf: []u8, rbuf: []u8, last_err: *?Error) Error!?message.Message {
    const edns = r.options.edns_udp_size != null and !r.refusedEdns(server);
    var msg = (try r.askServer(server, name, ty, qbuf, rbuf, edns, last_err)) orelse return null;
    // RFC 6891 §7: a server that answers an EDNS query with FORMERR
    // (and no OPT of its own) or BADVERS does not speak EDNS; ask it
    // once more in plain RFC 1035 form, and from now on only so. Not
    // on SERVFAIL (DNS flag day 2020). The retry is checked like any
    // reply (id, question), so a spoofed FORMERR can only cost this
    // server its EDNS, never inject an answer.
    if (edns and refusesEdns(&msg)) {
        msg.deinit();
        r.rememberNoEdns(server);
        return try r.askServer(server, name, ty, qbuf, rbuf, false, last_err); // no cookie was sent: no BADCOOKIE to answer
    }
    // RFC 7873 §5.2.3: BADCOOKIE carries the server cookie to use;
    // `askServer` learned it, so asking once more sends it.
    if (r.options.cookies and edns and msg.rcode() == .bad_cookie) {
        msg.deinit();
        msg = (try r.askServer(server, name, ty, qbuf, rbuf, edns, last_err)) orelse return null;
    }
    return msg;
}

const GroupResult = struct {
    slot: u8,
    out: Error!?message.Message,
    err: ?Error,
    rtt_ns: u64,
};

fn groupTask(r: *Resolver, server: netaddr.Ip, name: []const u8, ty: message.Type, slot: u8) GroupResult {
    var qbuf: [message.max_query_len]u8 = undefined;
    const rbuf = r.gpa.alloc(u8, @max(512, r.options.edns_udp_size orelse 0)) catch
        return .{ .slot = slot, .out = error.OutOfMemory, .err = null, .rtt_ns = 0 };
    defer r.gpa.free(rbuf);
    var err: ?Error = null;
    const t0 = r.nowNsIf();
    const out = r.askFull(server, name, ty, &qbuf, rbuf, &err);
    return .{ .slot = slot, .out = out, .err = err, .rtt_ns = r.sinceNs(t0) };
}

/// `Options.parallel_servers`: ask the servers `idxs` of `servers` at once, on
/// copies of this Resolver (as the parallel address families do), and return the
/// first reply that is not a server failure; the others are canceled. Null when
/// every one of them failed (their failed replies go through `settle`, their
/// errors into `last_err`).
fn askGroup(r: *Resolver, servers: []const netaddr.Ip, idxs: []const u8, name: []const u8, ty: message.Type, failed: *?message.Message, last_err: *?Error) Error!?message.Message {
    const Sel = std.Io.Select(union(enum) { done: GroupResult });
    var buf: [max_ordered]Sel.Union = undefined;
    var sel = Sel.init(r.io, buf[0..idxs.len]);
    var copies: [max_ordered]Resolver = undefined;
    for (idxs, 0..) |idx, i| {
        copies[i] = r.*;
        sel.async(.done, groupTask, .{ &copies[i], servers[idx], name, ty, @as(u8, @intCast(i)) });
    }
    var winner: ?message.Message = null;
    var fatal: ?Error = null;
    var left = idxs.len;
    while (left > 0 and winner == null and fatal == null) {
        const got = sel.await() catch |err| {
            fatal = err;
            break;
        };
        left -= 1;
        const res = got.done;
        const server = servers[idxs[res.slot]];
        const out = res.out catch |err| {
            fatal = err;
            continue;
        };
        const msg = out orelse {
            r.noteServer(server, .{ .no_reply = res.err }, res.rtt_ns);
            if (res.err) |e| last_err.* = e;
            continue;
        };
        r.noteServer(server, .{ .reply = msg.rcode() }, res.rtt_ns);
        if (settle(failed, msg)) |m| winner = m;
    }
    // The losers: cancel them and free what a finished one left behind.
    while (sel.cancel()) |got| {
        if (got.done.out) |maybe| {
            if (maybe) |m| {
                var x = m;
                x.deinit();
            }
        } else |_| {}
    }
    for (copies[0..idxs.len]) |*c| for (c.no_edns) |e| if (e) |ip| r.rememberNoEdns(ip);
    if (fatal) |e| {
        if (winner) |*w| w.deinit();
        return e;
    }
    return winner;
}

/// One attempt at one server: a fresh id, UDP (TCP on truncation, or
/// `transport = .tcp`), the reply decoded and checked against the question.
/// Null after a transport failure (recorded in `last_err`): try the next.
/// With `Options.cookies` the reply's COOKIE option is checked and learned.
fn askServer(r: *Resolver, server: netaddr.Ip, name: []const u8, ty: message.Type, qbuf: []u8, rbuf: []u8, edns: bool, last_err: *?Error) Error!?message.Message {
    var msg = (try r.askOnce(server, name, ty, qbuf, rbuf, edns, last_err)) orelse return null;
    if (!(r.options.cookies and edns)) return msg;
    errdefer msg.deinit();
    // UDP replies that fail this are dropped inside `udpExchange`; this is the
    // TCP/DoT path, where a mismatch is a malformed answer.
    if (!r.learnCookie(server, &msg)) return error.MalformedResponse;
    return msg;
}

fn askOnce(r: *Resolver, server: netaddr.Ip, name: []const u8, ty: message.Type, qbuf: []u8, rbuf: []u8, edns: bool, last_err: *?Error) Error!?message.Message {
    // A fresh transaction id for EVERY datagram sent. One id per `query`
    // meant a retry re-used an id an off-path attacker may already have seen
    // or guessed on the previous attempt, so every round was another shot at
    // a half-known target.
    var id_bytes: [2]u8 = undefined;
    r.io.random(&id_bytes);
    const id = std.mem.readInt(u16, &id_bytes, .big);
    // DNS 0x20 (`Options.case_randomization`), UDP only: the name goes out in
    // random case and the reply must echo exactly that spelling.
    var mixed_buf: [message.max_name_text_len + 1]u8 = undefined;
    const exact = r.options.case_randomization and !r.useTcp();
    const sent = if (exact) r.mixCase(name, &mixed_buf) else name;
    const packet = try r.encodeFor(qbuf, sent, ty, id, edns, server);

    if (r.useTcp()) {
        const raw = r.streamExchange(server, packet) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |e| return e,
            else => {
                last_err.* = err;
                return null;
            },
        };
        defer r.gpa.free(raw);
        return try r.decodeResponse(raw, id, name, ty, false);
    }

    const udp = r.udpExchange(server, packet, id, rbuf, .{ .name = sent, .ty = ty, .exact_case = exact, .cookie = if (r.options.cookies and edns) r.clientCookie(server) else null }) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |e| return e,
        else => {
            last_err.* = err;
            return null;
        },
    };
    const raw = udp.data;
    // Retry over TCP when either says the UDP reply is not the whole answer:
    // the TC bit the server itself set, or the kernel's own truncation flag
    // for a datagram the server sent oversized without setting TC (audit
    // F13). The truncated bytes are never decoded -- a header whose counts no
    // longer match its body is exactly the malformed input this resolver
    // already treats as untrustworthy, so there is nothing to gain from
    // trying first.
    if (udp.truncated or (raw.len >= 3 and raw[2] & 0x02 != 0)) {
        const traw = r.streamExchange(server, packet) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory => |e| return e,
            else => {
                last_err.* = err;
                return null;
            },
        };
        defer r.gpa.free(traw);
        return try r.decodeResponse(traw, id, sent, ty, exact);
    }
    return try r.decodeResponse(raw, id, sent, ty, exact);
}

/// `name` in random ASCII case (one random bit per byte; non-letters stay),
/// written into `buf`. `name` was already validated (≤ 253 chars + a root
/// dot), so it fits; anything longer is cut, and then refused by the encoder.
fn mixCase(r: *Resolver, name: []const u8, buf: *[message.max_name_text_len + 1]u8) []const u8 {
    var bits: [(message.max_name_text_len + 1 + 7) / 8]u8 = undefined;
    r.io.random(&bits);
    const n = @min(name.len, buf.len);
    for (name[0..n], buf[0..n], 0..) |c, *o, i| {
        const flip = std.ascii.isAlphabetic(c) and (bits[i / 8] >> @intCast(i % 8)) & 1 != 0;
        o.* = if (flip) c ^ 0x20 else c;
    }
    return buf[0..n];
}

/// FORMERR with no OPT in the reply, or BADVERS: the server refused the
/// EDNS form of the query (RFC 6891 §7, §6.1.3).
fn refusesEdns(msg: *const message.Message) bool {
    const rc = msg.rcode();
    if (rc == .bad_vers) return true;
    if (rc != .form_err) return false;
    for (msg.additionals) |a| if (a.data == .opt) return false;
    return true;
}

fn refusedEdns(r: *const Resolver, server: netaddr.Ip) bool {
    for (r.no_edns) |e| if (e) |ip| if (ip.eql(server)) return true;
    return false;
}

fn rememberNoEdns(r: *Resolver, server: netaddr.Ip) void {
    if (r.refusedEdns(server)) return;
    r.no_edns[r.no_edns_next] = server;
    r.no_edns_next = (r.no_edns_next + 1) % max_no_edns;
}

// ── per-server memory: failover marks and DNS cookies ──────────────────────

fn needsState(r: *const Resolver) bool {
    const o = r.options;
    if (o.server_failover != null or o.server_metrics) return true;
    if (o.cookies and o.doh_url == null) return true;
    if (r.resumesDoq() or r.resumesDot()) return true;
    return o.dot_reuse and o.doh_url == null and r.verifiesChain();
}

/// `Options.dot_resumption` where it means something: DoT is what is spoken,
/// and its server is verified (a session is kept under the verified name).
fn resumesDot(r: *const Resolver) bool {
    const o = r.options;
    return dot_enabled and o.dot_resumption and o.transport == .tls and o.doh_url == null and o.dot_tls.verify == .strict;
}

/// `Options.doq_resumption` where it means something: DoQ is what is spoken,
/// and its server is verified (a session is kept under the verified name).
fn resumesDoq(r: *const Resolver) bool {
    const o = r.options;
    return doq_enabled and o.doq_resumption and o.transport == .quic and o.doh_url == null and o.dot_tls.verify == .strict;
}

/// `transport` is one that this build has and that makes a TLS session of its
/// own: `.tls` or `.quic`.
fn verifiesChain(r: *const Resolver) bool {
    return switch (r.options.transport) {
        .auto, .tcp => false,
        .tls => dot_enabled,
        .quic => doq_enabled,
    };
}

fn transportBuilt(r: *const Resolver) Error!void {
    switch (r.options.transport) {
        .auto, .tcp => return,
        .tls => if (!dot_enabled) return error.NoDotSupport,
        .quic => {
            if (!doq_enabled) return error.NoDoqSupport;
            // RFC 9250 section 4.1.1: never UDP port 53, where plain DNS is.
            if (r.options.doq_port == 53) return error.InvalidOptions;
        },
    }
    if (r.options.tls_anchors.len > max_tls_anchors) return error.InvalidOptions;
}

/// The most `Options.tls_anchors`: what `tlsclient` takes beside a bundle.
const max_tls_anchors = 16;
comptime {
    if (dot_enabled) std.debug.assert(max_tls_anchors == tlsclient.verify.max_extra_anchors);
}

/// The CA bundle of a transport that verifies a chain, loaded into this
/// Resolver before anything copies it (the two families of `lookupIp`, the
/// servers of `parallel_servers`): a copy would load its own, and nobody
/// frees a copy's.
fn preloadCa(r: *Resolver) Error!void {
    if (!ca_enabled) return;
    if (r.options.doh_url != null or !r.verifiesChain() or r.options.dot_tls.verify != .strict) return;
    return r.loadCa();
}

/// The system CA store of strict `.tls` and `.quic`, read once, unless
/// `tls_system_roots` keeps it out.
fn loadCa(r: *Resolver) Error!void {
    if (!ca_enabled or !r.options.tls_system_roots) return;
    r.dot_ca.load(r.gpa, r.io) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        // A store that was asked for and cannot be read: nothing is
        // authenticated by half of what the caller meant to trust.
        else => return error.TlsFailed,
    };
}

/// Allocate `state` when an option needs it. Called before anything copies
/// the Resolver (the parallel family's copy shares the pointer).
fn ensureState(r: *Resolver) Error!void {
    if (r.state == null) {
        if (!r.needsState()) return;
        const st = try r.gpa.create(State);
        st.* = .{ .locked = .{ .child = r.gpa } };
        r.state = st;
    }
    if (doq_enabled and r.resumesDoq() and r.state.?.doq_sessions == null) {
        const s = try r.gpa.create(doq.Sessions);
        s.init(r.io, .quic);
        r.state.?.doq_sessions = s;
    }
    if (dot_enabled and r.resumesDot() and r.state.?.dot_sessions == null) {
        const s = try r.gpa.create(Sessions);
        s.init(r.io, .tcp);
        r.state.?.dot_sessions = s;
    }
}

fn nowNs(r: *const Resolver) i96 {
    return std.Io.Clock.Timestamp.now(r.io, .awake).raw.nanoseconds;
}

/// True with probability `percent` / 100.
fn chance(r: *const Resolver, percent: u8) bool {
    if (percent >= 100) return true;
    if (percent == 0) return false;
    var b: [2]u8 = undefined;
    r.io.random(&b);
    return std.mem.readInt(u16, &b, .little) % 100 < percent;
}

/// `Options.server_failover`: bit i of the result is set when `servers[i]`
/// failed and is not due for another try on this query.
fn downMask(r: *Resolver, servers: []const netaddr.Ip) u64 {
    const fo = r.options.server_failover orelse return 0;
    const st = r.state orelse return 0;
    const now = r.nowNs();
    var mask: u64 = 0;
    st.mutex.lockUncancelable(r.io);
    defer st.mutex.unlock(r.io);
    for (servers[0..@min(servers.len, max_ordered)], 0..) |ip, i| {
        const h = st.healthOf(ip) orelse continue;
        if (!h.failed) continue;
        const due = now - h.failed_ns >= @as(i96, fo.retry_delay_ms) * std.time.ns_per_ms;
        if (due and r.chance(fo.retry_percent)) continue;
        mask |= @as(u64, 1) << @intCast(i);
    }
    return mask;
}

/// How asking one server went.
const Outcome = union(enum) {
    /// A reply with this rcode.
    reply: message.Rcode,
    /// Nothing usable came back (the error that ended the ask, if any).
    no_reply: ?Error,
};

/// Time stamp for per-server metrics (0 when they are off).
fn nowNsIf(r: *const Resolver) i96 {
    return if (r.options.server_metrics) r.nowNs() else 0;
}

fn sinceNs(r: *const Resolver, t0: i96) u64 {
    if (!r.options.server_metrics) return 0;
    return @intCast(@max(0, r.nowNs() - t0));
}

/// Record how asking `server` went: the failover mark (`server_failover`) and
/// the counters (`server_metrics`); a no-op with neither.
fn noteServer(r: *Resolver, server: netaddr.Ip, outcome: Outcome, rtt_ns: u64) void {
    const track = r.options.server_failover != null;
    if (!track and !r.options.server_metrics) return;
    const st = r.state orelse return;
    const ok = switch (outcome) {
        .reply => |rc| !serverFailed(rc),
        .no_reply => false,
    };
    const now = r.nowNs();
    st.mutex.lockUncancelable(r.io);
    defer st.mutex.unlock(r.io);
    if (r.options.server_metrics) {
        const x = st.statsOf(server);
        x.queries += 1;
        switch (outcome) {
            .reply => |rc| {
                x.replies += 1;
                if (serverFailed(rc)) x.failure_rcodes += 1;
                x.rtt_total_ns +|= rtt_ns;
                x.rtt_last_ns = rtt_ns;
            },
            .no_reply => |e| if (e != null and e.? == error.Timeout) {
                x.timeouts += 1;
            } else {
                x.errors += 1;
            },
        }
    }
    if (!track) return;
    if (st.healthOf(server)) |h| {
        h.failed = !ok;
        if (!ok) h.failed_ns = now;
        return;
    }
    if (ok) return;
    st.health[st.health_next] = .{ .ip = server, .failed_ns = now, .failed = true };
    st.health_next = (st.health_next + 1) % max_tracked;
}

/// The per-server counters of `Options.server_metrics`, at most `out.len`
/// servers (the 16 most recent are kept); returns how many were written. Zero
/// without the option.
pub fn serverStats(r: *Resolver, out: []ServerStats) usize {
    const st = r.state orelse return 0;
    st.mutex.lockUncancelable(r.io);
    defer st.mutex.unlock(r.io);
    const n = @min(out.len, st.stats_len);
    @memcpy(out[0..n], st.stats[0..n]);
    return n;
}

fn cookieSlot(r: *const Resolver, st: *State, server: netaddr.Ip) *CookieSlot {
    for (&st.cookies) |*c| if (c.ip) |ip| if (ip.eql(server)) return c;
    const c = &st.cookies[st.cookies_next];
    st.cookies_next = (st.cookies_next + 1) % max_tracked;
    c.* = .{ .ip = server };
    r.io.random(&c.client);
    return c;
}

/// The 8-byte client cookie for `server` (RFC 7873 §4.1: random, per server).
fn clientCookie(r: *const Resolver, server: netaddr.Ip) ?[8]u8 {
    const st = r.state orelse return null;
    st.mutex.lockUncancelable(r.io);
    defer st.mutex.unlock(r.io);
    return r.cookieSlot(st, server).client;
}

/// The COOKIE option data for `server` -- client cookie, then the server
/// cookie learned from it, if any -- written to `buf`.
fn cookieOption(r: *const Resolver, server: netaddr.Ip, buf: *[8 + max_server_cookie]u8) []const u8 {
    const st = r.state.?;
    st.mutex.lockUncancelable(r.io);
    defer st.mutex.unlock(r.io);
    const c = r.cookieSlot(st, server);
    @memcpy(buf[0..8], &c.client);
    @memcpy(buf[8..][0..c.server_len], c.server[0..c.server_len]);
    return buf[0 .. 8 + c.server_len];
}

fn findCookie(msg: *const message.Message) ?[]const u8 {
    for (msg.additionals) |a| if (a.data == .opt) {
        var rest = a.data.opt.options;
        while (rest.len >= 4) {
            const code = std.mem.readInt(u16, rest[0..2], .big);
            const len = std.mem.readInt(u16, rest[2..4], .big);
            if (rest.len < 4 + @as(usize, len)) return null;
            if (code == cookie_option) return rest[4..][0..len];
            rest = rest[4 + len ..];
        }
    };
    return null;
}

/// RFC 7873 §5.2.3: a reply's COOKIE option must carry our client cookie and
/// be 8 or 16..40 bytes; a reply without one is a server that does not speak
/// cookies (§5.2.1) and passes.
fn cookieReplyOk(msg: *const message.Message, client: [8]u8) bool {
    const c = findCookie(msg) orelse return true;
    if (c.len < 8 or (c.len > 8 and c.len < 16) or c.len > 8 + max_server_cookie) return false;
    return std.mem.eql(u8, c[0..8], &client);
}

/// Check the reply's COOKIE option against `server`'s client cookie and keep
/// its server cookie. False: the client cookie differs (drop the reply).
fn learnCookie(r: *Resolver, server: netaddr.Ip, msg: *const message.Message) bool {
    const st = r.state orelse return true;
    st.mutex.lockUncancelable(r.io);
    defer st.mutex.unlock(r.io);
    const slot = r.cookieSlot(st, server);
    if (!cookieReplyOk(msg, slot.client)) return false;
    const c = findCookie(msg) orelse return true;
    slot.server_len = @intCast(c.len - 8);
    @memcpy(slot.server[0..slot.server_len], c[8..]);
    return true;
}

/// Send a message the caller built — an RFC 2136 UPDATE (`update.send`), a
/// NOTIFY, a TSIG-signed query — to `server` and return the raw reply
/// (gpa-owned). UDP, retried over TCP when the reply is truncated; TCP from
/// the start for `transport = .tcp` or a message over 512 bytes (no EDNS
/// negotiation is assumed). `Options.port`, `timeout_ms` and `attempts`
/// apply; `doh_url`, the search list and /etc/hosts do not. The reply must
/// come from `server`, carry the message's id and have QR set; anything else
/// about it — question echo, rcode, a TSIG — is the caller's to check. A
/// `packet` shorter than a DNS header is refused with `MalformedResponse`, one
/// longer than the 65 535 bytes the TCP length prefix can announce with
/// `RequestTooLarge`, both before anything is sent (sweep DN-1: the long one
/// used to trap in `@intCast`).
pub fn exchange(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    if (packet.len < message.header_len) return error.MalformedResponse;
    if (packet.len > std.math.maxInt(u16)) return error.RequestTooLarge;
    try r.transportBuilt();
    try r.ensureState();
    const id = std.mem.readInt(u16, packet[0..2], .big);
    const tcp_only = r.useTcp() or packet.len > 512;
    var no_rbuf: [0]u8 = .{};
    const rbuf: []u8 = if (tcp_only) &no_rbuf else try r.gpa.alloc(u8, 4096);
    defer r.gpa.free(rbuf);

    var last_err: Error = error.Timeout;
    var attempt: u8 = 0;
    while (attempt < @max(1, r.effectiveAttempts())) : (attempt += 1) {
        if (r.callExpired()) return error.Timeout;
        const raw = r.exchangeOnce(server, packet, id, tcp_only, rbuf) catch |err| switch (err) {
            error.Canceled, error.OutOfMemory, error.MalformedResponse => |e| return e,
            else => {
                last_err = err;
                continue;
            },
        };
        return raw;
    }
    return last_err;
}

fn exchangeOnce(r: *Resolver, server: netaddr.Ip, packet: []const u8, id: u16, tcp_only: bool, rbuf: []u8) Error![]u8 {
    const raw = if (tcp_only) try r.streamExchange(server, packet) else udp: {
        const udp = try r.udpExchange(server, packet, id, rbuf, null);
        if (udp.truncated or (udp.data.len >= 3 and udp.data[2] & 0x02 != 0)) break :udp try r.streamExchange(server, packet);
        break :udp try r.gpa.dupe(u8, udp.data);
    };
    errdefer r.gpa.free(raw);
    if (raw.len < message.header_len or raw[2] & 0x80 == 0 or std.mem.readInt(u16, raw[0..2], .big) != id) return error.MalformedResponse;
    return raw;
}

/// Does `rcode` say the server failed, rather than answer? Then the next
/// server is asked. Observed of glibc 2.43 (`testdata/config_oracle.zig`
/// `rcodes`): SERVFAIL, NOTIMP and REFUSED send it on through every server
/// and attempt; FORMERR and NXDOMAIN end the lookup at the first server.
/// NOERROR is an answer, even an empty one.
pub fn serverFailed(rcode: message.Rcode) bool {
    return switch (rcode) {
        .serv_fail, .not_imp, .refused => true,
        else => false,
    };
}

/// `msg` when it is the answer, after freeing any failed reply kept before
/// it; null when `msg` is itself a failed server's reply, which then replaces
/// the one in `failed`.
fn settle(failed: *?message.Message, msg: message.Message) ?message.Message {
    if (failed.*) |*m| m.deinit();
    failed.* = null;
    if (!serverFailed(msg.rcode())) return msg;
    failed.* = msg;
    return null;
}

fn encodeChecked(r: *const Resolver, buf: []u8, name: []const u8, ty: message.Type, id: u16) Error![]u8 {
    return r.encodeFor(buf, name, ty, id, true, null);
}

/// `edns = false`: the plain RFC 1035 form for a server that refused EDNS —
/// no OPT record, so no DO bit and no options either. `server` is the one the
/// query goes to (null for DoH and for a validation encode): it selects the
/// COOKIE option (`Options.cookies`).
fn encodeFor(r: *const Resolver, buf: []u8, name: []const u8, ty: message.Type, id: u16, edns: bool, server: ?netaddr.Ip) Error![]u8 {
    // `edns = true` passes the options as configured, so a DO bit or options
    // without `edns_udp_size` is still refused (`InvalidOptions`); only the
    // fallback strips the OPT-borne fields on purpose.
    const o = r.options;
    if (edns and o.edns_udp_size == null and (o.cookies or o.edns_padding_block != 0)) return error.InvalidOptions;
    // RFC 9250 §5.5.2: no edns-tcp-keepalive over QUIC; a server treats it as a fatal error.
    if (o.transport == .quic and o.doh_url == null) for (o.edns_options) |e| {
        if (e.code == tcp_keepalive_option) return error.InvalidOptions;
    };
    var qo: message.QueryOptions = .{
        .id = id,
        .edns_udp_size = if (edns) o.edns_udp_size else null,
        .recursion_desired = o.recursion_desired,
        .dnssec_ok = edns and o.dnssec_ok,
        .authentic_data = o.authentic_data,
        .checking_disabled = o.checking_disabled,
        .edns_options = if (edns) o.edns_options else &.{},
    };
    const want_cookie = edns and o.cookies and server != null and o.doh_url == null and r.state != null;
    const encrypted = o.doh_url != null or o.transport == .tls or o.transport == .quic;
    const want_pad = edns and o.edns_padding_block != 0 and encrypted;
    var opts: [message.max_edns_options_len / 4 + 2]message.EdnsOption = undefined;
    var cookie_buf: [8 + max_server_cookie]u8 = undefined;
    var pad_buf: [max_padding_block]u8 = @splat(0);
    if (want_cookie or want_pad) {
        if (o.edns_options.len > message.max_edns_options_len / 4) return error.InvalidOptions;
        @memcpy(opts[0..o.edns_options.len], o.edns_options);
        var n = o.edns_options.len;
        if (want_cookie) {
            opts[n] = .{ .code = cookie_option, .data = r.cookieOption(server.?, &cookie_buf) };
            n += 1;
        }
        qo.edns_options = opts[0..n];
        if (want_pad) {
            const block: usize = o.edns_padding_block;
            if (block > pad_buf.len) return error.InvalidOptions;
            const plain = try encodeMapped(buf, name, ty, qo);
            // RFC 8467 §4.1: the whole message, option header included, a
            // multiple of the block.
            const rem = (plain.len + 4) % block;
            opts[n] = .{ .code = padding_option, .data = pad_buf[0..if (rem == 0) 0 else block - rem] };
            qo.edns_options = opts[0 .. n + 1];
            // Does not fit with the other options: sent unpadded.
            return encodeMapped(buf, name, ty, qo) catch |err| switch (err) {
                error.InvalidOptions => {
                    qo.edns_options = opts[0..n];
                    return encodeMapped(buf, name, ty, qo);
                },
                else => |e| e,
            };
        }
    }
    return encodeMapped(buf, name, ty, qo);
}

/// More than the options of a query can hold (`message.max_edns_options_len`).
const max_padding_block = message.max_edns_options_len;

fn encodeMapped(buf: []u8, name: []const u8, ty: message.Type, qo: message.QueryOptions) Error![]u8 {
    return message.encodeQuery(buf, name, ty, qo) catch |err| switch (err) {
        error.BufferTooSmall => unreachable, // max_query_len always fits
        error.NameTooLong => error.NameTooLong,
        error.BadName => error.BadName,
        error.EdnsRequired, error.TooManyOptions => error.InvalidOptions,
    };
}

/// Decode `raw` and accept it only as a response to the query
/// `(id, name, ty)`: QR set, id equal, and — RFC 5452 §9.1 — exactly one
/// question that echoes our name (case-insensitive), type and class IN.
/// Before the question check an off-path attacker needed only the 16-bit id
/// and the source port; a reply whose question section named some other
/// name, or had no question section at all, was taken as the answer to ours.
/// `exact_case` (DNS 0x20): the echoed name must also match byte for byte.
fn decodeResponse(r: *Resolver, raw: []const u8, id: u16, name: []const u8, ty: message.Type, exact_case: bool) Error!message.Message {
    var msg = message.decode(r.gpa, raw) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
    errdefer msg.deinit();
    if (!msg.header.response or msg.header.id != id) return error.MalformedResponse;
    if (msg.questions.len != 1) return error.MalformedResponse;
    const q = msg.questions[0];
    if (q.ty != ty or q.class != .in or !namesEqual(q.name, name)) return error.MalformedResponse;
    if (exact_case and !std.mem.eql(u8, stripRootDot(q.name), stripRootDot(name))) return error.MalformedResponse;
    // RFC 6840 §5.7 / glibc `trust-ad`: AD passes only when asked for.
    if (!r.options.authentic_data) msg.header.authentic_data = false;
    return msg;
}

// ── configuration plumbing ──────────────────────────────────────────────────

/// Go's fallback when resolv.conf is missing or names no servers.
const default_servers = [_]netaddr.Ip{
    .{ .v4 = .{ 127, 0, 0, 1 } },
    .{ .v6 = @as([15]u8, @splat(0)) ++ [_]u8{1} },
};

/// One family's query result folded into `lookupIp`'s state: addresses
/// collected (owner-chain checked, into the result's arena `a`), the reply's
/// verdict tallied, and failures remembered — a failed family is tolerated
/// (Go aggregates too) but marks the result `partial`.
fn takeFamily(a: std.mem.Allocator, list: *std.ArrayList(netaddr.Ip), candidate: []const u8, ty: message.Type, res: *Error!message.Message, cand: *Tally, last_err: *?Error, partial: *bool, filter: []const netaddr.Prefix, fam: *?FamilyTtl) Error!void {
    const msg = res.* catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => |e| return e,
        else => {
            last_err.* = err;
            partial.* = true;
            return;
        },
    };
    // A failure rcode is the server's outage, not an empty answer (`query`
    // returns it once every server failed that way).
    if (!isAnswerRcode(msg.rcode())) {
        last_err.* = error.ServerFailed;
        partial.* = true;
        return;
    }
    const before = list.items.len;
    try collectAddresses(a, list, &msg, candidate, ty);
    var verdict = judge(&msg, candidate, ty);
    // `Options.filter_addresses`: every address of the reply was filtered out.
    if (filter.len > 0 and list.items.len > before) {
        var kept = before;
        for (list.items[before..]) |ip| {
            if (filtered(filter, ip)) continue;
            list.items[kept] = ip;
            kept += 1;
        }
        if (kept == before) verdict.status = .nodata;
        list.shrinkRetainingCapacity(kept);
    }
    cand.add(verdict);
    fam.* = .{ .status = verdict.status, .ttl_s = verdict.ttl_s };
}

fn filtered(filter: []const netaddr.Prefix, ip: netaddr.Ip) bool {
    for (filter) |p| if (p.contains(ip)) return true;
    return false;
}

fn queryInto(r: *Resolver, name: []const u8, ty: message.Type, out: *(Error!message.Message)) void {
    out.* = r.query(name, ty);
}

fn familyAllows(f: Family, ip: netaddr.Ip) bool {
    return switch (f) {
        .any => true,
        .v4 => ip == .v4,
        .v6 => ip == .v6,
    };
}

/// `gpa` behind a spin lock, for the two concurrent family queries: the
/// caller's allocator need not be thread-safe. Held only for the allocator
/// call itself.
const LockedAllocator = struct {
    child: std.mem.Allocator,
    mutex: std.atomic.Mutex = .unlocked,

    fn allocator(l: *LockedAllocator) std.mem.Allocator {
        return .{ .ptr = l, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn lock(l: *LockedAllocator) void {
        while (!l.mutex.tryLock()) std.atomic.spinLoopHint();
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const l: *LockedAllocator = @ptrCast(@alignCast(ctx));
        l.lock();
        defer l.mutex.unlock();
        return l.child.rawAlloc(len, a, ra);
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        const l: *LockedAllocator = @ptrCast(@alignCast(ctx));
        l.lock();
        defer l.mutex.unlock();
        return l.child.rawResize(m, a, n, ra);
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        const l: *LockedAllocator = @ptrCast(@alignCast(ctx));
        l.lock();
        defer l.mutex.unlock();
        return l.child.rawRemap(m, a, n, ra);
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const l: *LockedAllocator = @ptrCast(@alignCast(ctx));
        l.lock();
        defer l.mutex.unlock();
        l.child.rawFree(m, a, ra);
    }
};

/// No plain UDP for any query: `transport = .tcp`, `.tls` or `.quic`, or
/// resolv.conf `use-vc` (when read) with `transport` left `.auto`.
fn useTcp(r: *const Resolver) bool {
    if (r.options.transport != .auto) return true;
    return if (r.conf) |c| c.use_vc else false;
}

/// The family `lookupIp` asks for: `Options.family`, or `.v4` for
/// resolv.conf `no-aaaa` when the option was left `.any`.
fn effectiveFamily(r: *const Resolver) Family {
    if (r.options.family != .any) return r.options.family;
    if (r.conf) |c| if (c.no_aaaa) return .v4;
    return .any;
}

fn parallelFamilies(r: *const Resolver) bool {
    if (!r.options.parallel_families) return false;
    return if (r.conf) |c| !c.single_request else true;
}

/// First server index for this query: 0, or the next in turn with `rotate`.
fn rotateStart(r: *Resolver, n: usize) usize {
    const on = r.options.rotate or (if (r.conf) |c| c.rotate else false);
    if (!on or n == 0) return 0;
    const i = r.rotate_next % n;
    r.rotate_next = i + 1;
    return i;
}

fn serverList(r: *Resolver) Error![]const netaddr.Ip {
    if (r.options.servers.len > 0) return r.options.servers;
    try r.ensureConfig();
    const from_conf = r.conf.?.servers();
    return if (from_conf.len > 0) from_conf else &default_servers;
}

/// The servers for `name`: the longest matching `Options.routes` entry, else
/// the default list.
fn serversFor(r: *Resolver, name: []const u8) Error![]const netaddr.Ip {
    for (r.options.routes) |rt| if (rt.servers.len == 0) return error.InvalidOptions;
    if (routeFor(r.options.routes, name)) |rt| return rt.servers;
    return r.serverList();
}

/// `Options.routes`: the route with the longest domain that `name` is at or
/// under (label-aligned, ASCII case-insensitive, trailing dots ignored); the
/// first of equally long ones.
fn routeFor(routes: []const Route, name: []const u8) ?*const Route {
    const n = if (std.mem.eql(u8, name, ".")) "" else stripRootDot(name);
    var best: ?*const Route = null;
    var best_len: usize = 0;
    for (routes) |*rt| {
        const d = if (std.mem.eql(u8, rt.domain, ".")) "" else stripRootDot(rt.domain);
        const under = d.len == 0 or (n.len >= d.len and std.ascii.eqlIgnoreCase(n[n.len - d.len ..], d) and
            (n.len == d.len or n[n.len - d.len - 1] == '.'));
        if (under and (best == null or d.len > best_len)) {
            best = rt;
            best_len = d.len;
        }
    }
    return best;
}

fn ensureConfig(r: *Resolver) Error!void {
    if (r.conf != null) return;
    // Stamped BEFORE the read: a file replaced in between is seen as changed
    // by the next check (one extra reload), never as unchanged.
    const stamp = try r.confStamp();
    const text = std.Io.Dir.cwd().readFileAlloc(
        r.io,
        r.options.resolv_conf_path,
        r.gpa,
        .limited(64 * 1024),
    ) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Not "unreadable": nothing is loaded, the next call reads again.
        error.Canceled => return error.Canceled,
        else => try r.gpa.alloc(u8, 0), // unreadable → glibc-style defaults
    };
    r.conf_text = text;
    r.conf = config.parseResolvConf(text);
    r.conf_stamp = stamp;
    r.conf_checked = std.Io.Clock.Timestamp.now(r.io, .awake);
}

/// What identifies one version of resolv.conf: an editor's atomic rename
/// changes the inode, an in-place rewrite the mtime -- and the size, which
/// catches a rewrite inside the same coarse mtime tick.
const ConfStamp = struct {
    inode: std.Io.File.INode,
    size: u64,
    mtime_ns: i96,

    fn same(a: ?ConfStamp, b: ?ConfStamp) bool {
        const x = a orelse return b == null;
        const y = b orelse return false;
        return x.inode == y.inode and x.size == y.size and x.mtime_ns == y.mtime_ns;
    }
};

/// Null when resolv.conf cannot be stat'ed (missing: glibc-style defaults).
fn confStamp(r: *Resolver) error{Canceled}!?ConfStamp {
    const st = std.Io.Dir.cwd().statFile(r.io, r.options.resolv_conf_path, .{}) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return null,
    };
    return .{ .inode = st.inode, .size = st.size, .mtime_ns = st.mtime.nanoseconds };
}

/// `Options.resolv_conf_recheck_ms`: at the start of an outermost public
/// call, at most once per interval, re-stat resolv.conf and drop the parsed
/// copy when it changed, so the call's `ensureConfig` reads the new one. Only
/// here, never inside a call: the search list and the server list are slices
/// into `conf_text` for the whole call (and the parallel family's copy of the
/// Resolver shares it).
fn refreshConfig(r: *Resolver) void {
    const every = r.options.resolv_conf_recheck_ms orelse return;
    if (r.conf == null) return; // never read yet: the first use reads it
    const now = std.Io.Clock.Timestamp.now(r.io, .awake);
    if (r.conf_checked) |t| if (t.durationTo(now).raw.toMilliseconds() < every) return;
    // Nothing to report a cancel with here: it goes back to the task, and the
    // copy that was loaded stays.
    const stamp = r.confStamp() catch return r.io.recancel();
    r.conf_checked = now;
    if (ConfStamp.same(stamp, r.conf_stamp)) return;
    if (r.conf_text) |t| r.gpa.free(t);
    r.conf_text = null;
    r.conf = null;
}

fn readHosts(r: *Resolver) error{ Canceled, OutOfMemory }!?[]u8 {
    return std.Io.Dir.cwd().readFileAlloc(
        r.io,
        r.options.hosts_path,
        r.gpa,
        .limited(1 << 20),
    ) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
}

fn sortIps(ips: []netaddr.Ip) void {
    if (comptime builtin.os.tag != .linux) return; // systemSource is Linux-only
    // The candidate bound lives in `netaddr` and is enforced there; an answer
    // set larger than it is left in the order it arrived rather than being
    // sorted in part. This used to re-check the length here too, which meant
    // the rule was written twice and the one that mattered was an assert.
    netaddr.sortDestinations(ips, netaddr.systemSource) catch {};
}

// ── transports ──────────────────────────────────────────────────────────────

fn toNetAddress(ip: netaddr.Ip, port: u16) net.IpAddress {
    return switch (ip) {
        .v4 => |b| .{ .ip4 = .{ .bytes = b, .port = port } },
        .v6 => |b| .{ .ip6 = .{ .bytes = b, .port = port } },
    };
}

fn attemptDeadline(r: *Resolver) std.Io.Timeout {
    const ms = r.effectiveTimeoutMs();
    const per: std.Io.Timeout = if (ms == 0) .none else blk: {
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(ms), .clock = .awake } };
        break :blk t.toDeadline(r.io);
    };
    const call = r.call_deadline orelse return per;
    return switch (per) {
        .deadline => |d| if (d.compare(.lte, call)) per else .{ .deadline = call },
        else => .{ .deadline = call },
    };
}

/// Start a public call: the outermost one (no call running yet) owns it --
/// it re-checks resolv.conf (`refreshConfig`) and starts the
/// `call_timeout_ms` budget; a nested call does neither. Returns whether this
/// call owns it (pass to `endCall`).
fn beginCall(r: *Resolver) bool {
    if (r.in_call) return false;
    r.in_call = true;
    r.refreshConfig();
    if (r.options.call_timeout_ms != 0) {
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(r.options.call_timeout_ms), .clock = .awake } };
        r.call_deadline = t.toTimestamp(r.io);
    }
    return true;
}

fn endCall(r: *Resolver, owns: bool) void {
    if (!owns) return;
    r.in_call = false;
    r.call_deadline = null;
}

/// The call budget is spent: no further attempt may start.
fn callExpired(r: *Resolver) bool {
    const d = r.call_deadline orelse return false;
    return std.Io.Clock.Timestamp.now(r.io, .awake).compare(.gte, d);
}

// F10 (audit): `config.ResolvConf.timeout_s`/`.attempts` used to be parsed,
// capped and tested (`parseResolvConf: glibc option caps`) and then simply
// never read anywhere outside `config.zig` -- `Options.timeout_ms`/
// `.attempts` always won, silently, even when an administrator had set
// `options timeout:1 attempts:1` specifically to bound the F5 amplification
// (7 minutes at the shipped defaults). Q8 (round 2): a "safe
// default plus an escape hatch" choice between two equally-valid semantics,
// decided here rather than left to the user, because it is a design
// preference with no norm behind it, not a security defect with one right
// answer. Chosen: HONOR resolv.conf when the caller left `Options` at its
// own struct default -- an administrator's explicit, deliberately tightened
// resolv.conf value is the shorter of "silently ignored" and "silently
// obeyed", and obeying it is what glibc and Go (the two resolvers this
// module already claims to mirror) both do. The escape hatch is any
// explicit `Options.timeout_ms`/`.attempts` value: it always wins, on the
// classic UDP/TCP path (DoH's timeout is set once at `init`, from the same
// field, before resolv.conf is ever read -- untouched by this). The
// documented cost, unchanged from the original finding: a caller who
// explicitly writes `.timeout_ms = 5000` (the struct default's own value)
// is indistinguishable from one who left it unset, so that one caller's
// explicit choice is what yields to resolv.conf instead of overriding it --
// no `Options` field can tell "left alone" apart from "chosen to match the
// default" without becoming `?u32`, itself a breaking type change.
fn effectiveTimeoutMs(r: *Resolver) u32 {
    if (r.options.timeout_ms == default_timeout_ms) {
        if (r.conf) |c| return @as(u32, c.timeout_s) * 1000;
    }
    return r.options.timeout_ms;
}

fn effectiveAttempts(r: *Resolver) u8 {
    if (r.options.attempts == default_attempts) {
        if (r.conf) |c| return c.attempts;
    }
    return r.options.attempts;
}

/// `attemptDeadline` as the absolute timestamp `bounded` takes; null when
/// `timeout_ms == 0` (no bound, by the caller's choice).
fn attemptTimestamp(r: *Resolver) ?std.Io.Clock.Timestamp {
    return r.attemptDeadline().toTimestamp(r.io);
}

/// Result of one UDP round-trip: `data` points into the caller's `rbuf`, and
/// `truncated` is the kernel's own verdict (`MSG_TRUNC`) on whether the full
/// datagram fit — independent of whatever the TC bit inside `data` says,
/// because a server that sends an oversized reply without setting TC (a bug,
/// or indifference to what it advertised) still gets its delivery truncated
/// by the socket layer (audit F13).
const UdpResult = struct {
    data: []u8,
    truncated: bool,
};

/// What `query` asked, for `udpExchange` to recognise its answer by.
const Expect = struct { name: []const u8, ty: message.Type, exact_case: bool = false, cookie: ?[8]u8 = null };

/// One UDP round-trip. Datagrams from the wrong peer, with the wrong id, that
/// are no response or (with `expect`) no answer to the question are ignored
/// (anti-spoofing, same as Go/c-ares) until the deadline.
/// The returned slice points into `rbuf`.
fn udpExchange(r: *Resolver, server: netaddr.Ip, packet: []const u8, id: u16, rbuf: []u8, expect: ?Expect) Error!UdpResult {
    const io = r.io;
    const dest = toNetAddress(server, r.options.port);
    const bind_addr: net.IpAddress = switch (server) {
        .v4 => .{ .ip4 = .unspecified(0) },
        .v6 => .{ .ip6 = .unspecified(0) },
    };
    const sock = bind_addr.bind(io, .{ .mode = .dgram }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.NetworkFailed,
    };
    defer sock.close(io);
    sock.send(io, &dest, packet) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.NetworkFailed,
    };

    const deadline = r.attemptDeadline();
    while (true) {
        const incoming = sock.receiveTimeout(io, rbuf, deadline) catch |err| switch (err) {
            error.Timeout => return error.Timeout,
            error.Canceled => return error.Canceled,
            else => return error.NetworkFailed,
        };
        if (!incoming.from.eql(&dest)) continue;
        if (incoming.data.len < message.header_len) continue;
        if (std.mem.readInt(u16, incoming.data[0..2], .big) != id) continue;
        // A datagram that has our id but is not a response (QR clear), or --
        // for `query` -- does not decode or does not echo our question, is
        // not the answer either (RFC 5452 §9.1): drop it and keep waiting to
        // the same deadline instead of failing the whole query (sweep
        // REV-dns-4: the id is only 16 bits, an off-path forger sending a
        // junk datagram with a guessed id and port used to end the query).
        // A truncated reply is not decoded here, it goes to TCP.
        if (incoming.data[2] & 0x80 == 0) continue;
        if (expect) |e| if (!incoming.flags.trunc and incoming.data[2] & 0x02 == 0) {
            var m = r.decodeResponse(incoming.data, id, e.name, e.ty, e.exact_case) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                else => continue,
            };
            defer m.deinit();
            if (e.cookie) |c| if (!cookieReplyOk(&m, c)) continue;
        };
        return .{ .data = incoming.data, .truncated = incoming.flags.trunc };
    }
}

/// Distinguish a canceled wait from a genuine read/write failure using the
/// concrete `Stream.Reader`/`Stream.Writer`'s out-of-band `err` field —
/// `Io.Reader.Error`/`Io.Writer.Error` cannot carry `Canceled` themselves.
/// `tcpExchange` is the only place in this file that owns a TCP fd directly
/// (`udpExchange` gets `Io.Cancelable` intact from `Socket.Send`/
/// `ReceiveTimeoutError` already, nothing to recover there).
fn readFailure(sr: *const net.Stream.Reader) Error {
    if (sr.err) |e| if (e == error.Canceled) return error.Canceled;
    return error.NetworkFailed;
}

fn writeFailure(sw: *const net.Stream.Writer) Error {
    if (sw.err) |e| if (e == error.Canceled) return error.Canceled;
    return error.NetworkFailed;
}

/// One TCP round-trip: 2-byte big-endian length prefix both ways
/// (RFC 1035 §4.2.2). Returns a gpa-owned response. The WHOLE exchange —
/// connect, write, the length read and the body read — runs under
/// `attemptDeadline` via `bounded`. Before that, `timeout_ms` bounded the
/// UDP path only: a server that accepted the TCP connection and never
/// answered (or announced a 65 535-byte length and trickled it) held the
/// caller until the OS gave up, and reaching this path needed no
/// `transport = .tcp` — one UDP datagram with the TC bit set was enough.
/// `timeout_ms == 0` runs unbounded, as documented. An `Io` without a unit
/// of concurrency to spare cannot be bounded and fails this attempt with
/// `error.NetworkFailed` rather than run it without a deadline.
fn tcpExchange(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    const deadline = r.attemptTimestamp() orelse return tcpExchangeInner(r, server, packet);
    return bounded(r.io, deadline, tcpExchangeInner, .{ r, server, packet }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return error.NetworkFailed,
        else => |e| return e,
    };
}

fn tcpExchangeInner(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    const io = r.io;
    const dest = toNetAddress(server, r.options.port);
    // No native connect timeout in std's Io.Threaded (same TODO as
    // http.Client); the deadline is enforced from outside by `bounded`.
    const stream = dest.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return error.Timeout,
        else => return error.NetworkFailed,
    };
    defer stream.close(io);

    var wbuf: [message.max_query_len + 2]u8 = undefined;
    var sw = stream.writer(io, &wbuf);
    const w = &sw.interface;
    // `packet.len` fits: `query` sends at most `max_query_len` bytes and
    // `exchange` refuses anything over 65 535 before it gets here.
    w.writeInt(u16, @intCast(packet.len), .big) catch return writeFailure(&sw);
    w.writeAll(packet) catch return writeFailure(&sw);
    w.flush() catch return writeFailure(&sw);

    var tbuf: [4096]u8 = undefined;
    var sr = stream.reader(io, &tbuf);
    const len = sr.interface.takeInt(u16, .big) catch |e| switch (e) {
        error.EndOfStream => return error.NetworkFailed,
        error.ReadFailed => return readFailure(&sr),
    };
    const out = try r.gpa.alloc(u8, len);
    errdefer r.gpa.free(out);
    sr.interface.readSliceAll(out) catch |e| switch (e) {
        error.EndOfStream => return error.NetworkFailed,
        error.ReadFailed => return readFailure(&sr),
    };
    return out;
}

/// The framed exchange of the chosen stream transport: TLS for `.tls`, QUIC
/// for `.quic`, plain TCP otherwise. Each returns a gpa-owned response.
fn streamExchange(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    return switch (r.options.transport) {
        .tls => r.tlsExchange(server, packet),
        .quic => r.quicExchange(server, packet),
        .auto, .tcp => r.tcpExchange(server, packet),
    };
}

/// One DoQ round-trip (RFC 9250): a connection per exchange, or the one kept
/// by `dot_reuse`. It needs no `bounded`: every wait inside is one on the
/// socket, with the attempt's deadline (`timeout_ms == 0`: QUIC's own
/// handshake and idle timeouts are the only bound).
fn quicExchange(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    if (!doq_enabled) return error.NoDoqSupport;
    const deadline = r.attemptTimestamp();
    const reuse = r.options.dot_reuse and r.state != null;
    var conn: ?*doq.Conn = null;
    // The idle connection, taken from its task if it has one. One that only
    // waited for its ticket has done what it could. One whose idle time
    // passed meanwhile, or that the server closed, is not tried at all.
    if (r.state) |st| if (st.takeDoq(r.io)) |k| {
        const usable = reuse and !k.spent and k.server.eql(server) and (k.conn.alive() catch |err| {
            k.conn.close();
            return err;
        });
        if (usable) conn = k.conn else k.conn.close();
    };
    var fresh = conn == null;
    // A connection keeps its allocator: one that may outlive this call gets
    // the one that lives as long as it can, not this call's (`lookupIp`
    // swaps `gpa` for the time of its two queries).
    const gpa = if (r.state) |st| st.locked.allocator() else r.gpa;
    while (true) {
        const c = conn orelse try r.doqConnect(gpa, server, deadline, replayable(packet));
        conn = null;
        // Whatever happens, the connection is closed unless it goes back.
        var keep = false;
        defer if (!keep) c.close();
        const out = c.roundTrip(r.gpa, packet, deadline) catch |err| switch (err) {
            // A connection the server no longer has (it restarted, or its idle
            // time was shorter than ours): once more on a new one. A kept
            // connection that the server closed, or whose stream it reset,
            // looks the same from here, so the query is sent a second time
            // then too.
            error.NetworkFailed => if (!fresh) {
                fresh = true;
                continue;
            } else return err,
            else => |e| return e,
        };
        // Kept for the next query; or, with `doq_drive`, left to a task
        // until the ticket has come that the next connection is made with.
        if (r.state) |st| {
            const drive = r.options.doq_drive;
            if (reuse or (drive and c.owesTicket()))
                keep = st.keepDoq(r.io, .{ .server = server, .conn = c, .spent = !reuse }, drive);
        }
        return out;
    }
}

/// RFC 9250 §4.5: of all messages only a QUERY or a NOTIFY may be sent in
/// 0-RTT data, where it can be replayed.
fn replayable(packet: []const u8) bool {
    if (packet.len < 3) return false;
    const opcode: u4 = @truncate(packet[2] >> 3);
    return opcode == 0 or opcode == 4;
}

/// A new DoQ connection, owned by the caller: with the handshake done, or,
/// when `early` and the options let the first message go in 0-RTT, with the
/// handshake left to that message's round trip.
fn doqConnect(r: *Resolver, gpa: std.mem.Allocator, server: netaddr.Ip, deadline: ?std.Io.Clock.Timestamp, early: bool) Error!*doq.Conn {
    const strict = r.options.dot_tls.verify == .strict;
    if (strict) try r.loadCa();
    var name_buf: [netaddr.max_ip_text_len]u8 = undefined;
    const sessions: ?*doq.Sessions = if (r.state) |st| (if (r.resumesDoq()) st.doq_sessions else null) else null;
    return doq.Conn.connect(gpa, r.io, .{
        .sessions = sessions,
        .early = early and r.options.doq_early_data,
        .remote = toNetAddress(server, r.options.doq_port),
        .name = if (strict) r.options.tls_server_name orelse netaddr.formatIp(server, &name_buf) else null,
        .ca = if (strict) .{ .bundle = .{
            .gpa = r.gpa,
            .io = r.io,
            .lock = &r.dot_ca.lock,
            .bundle = &r.dot_ca.bundle,
        } } else .no_verification,
        .anchors = r.options.tls_anchors,
    }, deadline);
}

/// One DoT round-trip (RFC 7858): `tcpExchange`'s shape with a TLS session
/// between the socket and the framing, one connection per exchange. The whole
/// thing -- connect, handshake, write, both reads -- runs under
/// `attemptDeadline` via `bounded`.
fn tlsExchange(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    if (!dot_enabled) return error.NoDotSupport;
    const deadline = r.attemptTimestamp() orelse return tlsExchangeInner(r, server, packet);
    return bounded(r.io, deadline, tlsExchangeInner, .{ r, server, packet }) catch |err| switch (err) {
        error.ConcurrencyUnavailable => return error.NetworkFailed,
        else => |e| return e,
    };
}

fn tlsExchangeInner(r: *Resolver, server: netaddr.Ip, packet: []const u8) Error![]u8 {
    if (!dot_enabled) return error.NoDotSupport;
    const reuse = r.options.dot_reuse and r.state != null;
    var fresh = true;
    var conn: ?*DotConn = null;
    if (reuse) {
        const st = r.state.?;
        st.mutex.lockUncancelable(r.io);
        conn = st.dot;
        st.dot = null;
        st.mutex.unlock(r.io);
        if (conn) |c| {
            if (c.server.eql(server)) {
                fresh = false;
            } else {
                c.close(r.io, r.gpa);
                conn = null;
            }
        }
    }
    while (true) {
        const c = conn orelse try r.dotConnect(server);
        conn = null;
        // Whatever happens, the session is closed unless it goes back.
        var keep = false;
        defer if (!keep) c.close(r.io, r.gpa);
        const out = r.dotRoundTrip(c, packet) catch |err| switch (err) {
            // A session the server closed while idle: once more on a new one.
            error.NetworkFailed, error.TlsFailed => if (!fresh) {
                fresh = true;
                continue;
            } else return err,
            else => |e| return e,
        };
        if (reuse) {
            const st = r.state.?;
            st.mutex.lockUncancelable(r.io);
            if (st.dot == null) {
                st.dot = c;
                keep = true;
            }
            st.mutex.unlock(r.io);
        }
        return out;
    }
}

/// Connect and handshake: a new session, owned by the caller (`DotConn.close`).
fn dotConnect(r: *Resolver, server: netaddr.Ip) Error!*DotConn {
    const io = r.io;
    const gpa = r.gpa;
    const strict = r.options.dot_tls.verify == .strict;
    if (strict) try r.loadCa();

    // Socket-facing buffers hold a whole ciphertext record; the plaintext
    // side one record plus the 2-byte length. Heap, not stack: the handshake
    // is deep enough already.
    const record_len = tlsclient.Client.min_buffer_len;
    const c = try gpa.create(DotConn);
    errdefer gpa.destroy(c);
    const slab = try gpa.alloc(u8, 3 * record_len + 512);
    errdefer {
        std.crypto.secureZero(u8, slab);
        gpa.free(slab);
    }
    const sock_r = slab[0..record_len];
    const sock_w = slab[record_len..][0..record_len];
    const tls_r = slab[2 * record_len ..][0..record_len];
    const tls_w = slab[3 * record_len ..][0..512];

    const dest = toNetAddress(server, r.options.dot_port);
    const stream = dest.connect(io, .{ .mode = .stream }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.Timeout => return error.Timeout,
        else => return error.NetworkFailed,
    };
    errdefer stream.close(io);
    c.server = server;
    c.slab = slab;
    c.stream = stream;
    c.sr = stream.reader(io, sock_r);
    c.sw = stream.writer(io, sock_w);

    var name_buf: [netaddr.max_ip_text_len]u8 = undefined;
    const host = r.options.tls_server_name orelse netaddr.formatIp(server, &name_buf);
    var entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &entropy);
    // Key material: fail closed instead of `io.random`'s fallback.
    io.randomSecure(&entropy) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        else => return error.TlsFailed,
    };
    // `dot_resumption`: the handshake offers the ticket the last connection
    // to this name left, unless the server is now reached from elsewhere,
    // and what this one is given goes to the same place as it is read.
    const tickets: ?*Sessions = if (r.state) |st| (if (r.resumesDot()) st.dot_sessions else null) else null;
    if (tickets) |s| s.sameWay(io, &dest, host);
    tlsclient.Client.initInto(&c.tc, &c.sr.interface, &c.sw.interface, .{
        .host = if (strict) .{ .explicit = host } else .no_verification,
        .ca = if (strict) .{ .bundle = .{
            .gpa = gpa,
            .io = io,
            .lock = &r.dot_ca.lock,
            .bundle = &r.dot_ca.bundle,
        } } else .no_verification,
        .anchors = r.options.tls_anchors,
        .session_cache = if (tickets) |s| &s.cache else null,
        .read_buffer = tls_r,
        .write_buffer = tls_w,
        .entropy = &entropy,
        .realtime_now = std.Io.Clock.real.now(io),
    }) catch |err| switch (err) {
        error.Canceled => return error.Canceled,
        error.ReadFailed => return readFailure(&c.sr),
        error.WriteFailed => return writeFailure(&c.sw),
        else => return error.TlsFailed,
    };
    return c;
}

/// One framed query and its reply over an established session.
fn dotRoundTrip(r: *Resolver, c: *DotConn, packet: []const u8) Error![]u8 {
    const w = &c.tc.writer;
    w.writeInt(u16, @intCast(packet.len), .big) catch return writeFailure(&c.sw);
    w.writeAll(packet) catch return writeFailure(&c.sw);
    w.flush() catch return writeFailure(&c.sw);
    // The TLS writer hands its records to the socket writer; send them.
    c.sw.interface.flush() catch return writeFailure(&c.sw);

    const len = c.tc.reader.takeInt(u16, .big) catch |e| switch (e) {
        error.EndOfStream => return error.NetworkFailed,
        error.ReadFailed => return tlsReadFailure(&c.tc, &c.sr),
    };
    const out = try r.gpa.alloc(u8, len);
    errdefer r.gpa.free(out);
    c.tc.reader.readSliceAll(out) catch |e| switch (e) {
        error.EndOfStream => return error.NetworkFailed,
        error.ReadFailed => return tlsReadFailure(&c.tc, &c.sr),
    };
    return out;
}

fn tlsReadFailure(tc: *const tlsclient.Client, sr: *const net.Stream.Reader) Error {
    if (sr.err) |e| if (e == error.Canceled) return error.Canceled;
    // A TLS-level fault (bad record, alert, truncation) is not a socket one.
    return if (tc.read_err != null) error.TlsFailed else error.NetworkFailed;
}

/// Cap for a DoH response body: a DNS message is at most 65 535 bytes
/// (RFC 8484 §6), so a larger body is invalid anyway (sweep REV-dns-1/-6: it
/// used to be 128 KiB, doubling the worst-case decode memory).
const max_doh_response = 65535;

/// RFC 8484 exchange over the http module. Returns the gpa-owned raw DNS
/// message from the response body.
fn dohExchange(r: *Resolver, packet: []const u8) Error![]u8 {
    if (!doh_enabled) return error.NoDohEndpoint;
    const url = r.options.doh_url orelse return error.NoDohEndpoint;
    const client = try r.dohClient();

    var res = switch (r.options.doh_method) {
        .post => client.request(.post, url, .{
            .headers = &.{
                .{ .name = "Content-Type", .value = "application/dns-message" },
                .{ .name = "Accept", .value = "application/dns-message" },
            },
            .body = packet,
        }),
        .get => blk: {
            const Encoder = std.base64.url_safe_no_pad.Encoder;
            var b64_buf: [Encoder.calcSize(message.max_query_len)]u8 = undefined;
            const dns_param = Encoder.encode(&b64_buf, packet);
            const sep: u8 = if (std.mem.findScalar(u8, url, '?') != null) '&' else '?';
            const full = r.gpa.print("{s}{c}dns={s}", .{ url, sep, dns_param }) catch
                return error.OutOfMemory;
            defer r.gpa.free(full);
            break :blk client.request(.get, full, .{
                .headers = &.{.{ .name = "Accept", .value = "application/dns-message" }},
            });
        },
    } catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.Timeout => return error.Timeout,
        else => return error.DohFailed,
    };
    defer res.deinit();
    if (res.status != 200) return error.DohFailed;
    return res.readAllAlloc(r.gpa, max_doh_response) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DohFailed,
    };
}

// ── DoH-JSON (application/dns-json) ─────────────────────────────────────────

/// The Google/Cloudflare `application/dns-json` schema (the fields we care
/// about; unknown ones are ignored). Record data stays textual — parse
/// A/AAAA `data` with `netaddr.parseIp` if needed.
pub const JsonMessage = struct {
    Status: u32 = 0,
    TC: bool = false,
    Question: []const JsonQuestion = &.{},
    Answer: []const JsonRecord = &.{},
    Authority: []const JsonRecord = &.{},

    pub const JsonQuestion = struct {
        name: []const u8 = "",
        type: u16 = 0,
    };

    pub const JsonRecord = struct {
        name: []const u8 = "",
        type: u16 = 0,
        TTL: u32 = 0,
        data: []const u8 = "",
    };
};

pub const JsonAnswer = std.json.Parsed(JsonMessage);

/// Query via the non-standard-but-common DoH-JSON API. `Options.doh_url`
/// must point at a JSON-capable endpoint (https://dns.google/resolve or
/// https://cloudflare-dns.com/dns-query). Free with `JsonAnswer.deinit`.
pub fn queryJson(r: *Resolver, name: []const u8, ty: message.Type) Error!JsonAnswer {
    const owns_call = r.beginCall();
    defer r.endCall(owns_call);
    if (!doh_enabled) return error.NoDohEndpoint;
    const url = r.options.doh_url orelse return error.NoDohEndpoint;
    const client = try r.dohClient();

    const full = try jsonQueryUrl(r.gpa, url, name, ty);
    defer r.gpa.free(full);

    var res = client.request(.get, full, .{
        .headers = &.{.{ .name = "Accept", .value = "application/dns-json" }},
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.Canceled => return error.Canceled,
        error.Timeout => return error.Timeout,
        else => return error.DohFailed,
    };
    defer res.deinit();
    if (res.status != 200) return error.DohFailed;
    const body = res.readAllAlloc(r.gpa, max_doh_response) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.DohFailed,
    };
    defer r.gpa.free(body);

    return std.json.parseFromSlice(JsonMessage, r.gpa, body, .{
        .ignore_unknown_fields = true,
        .allocate = .alloc_always, // body is freed on return
    }) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return error.MalformedResponse,
    };
}

/// `url?name=<name>&type=<n>` for the DoH-JSON API. `name` is held to the
/// SAME rule the wire path applies (`writeName`: non-empty labels of at most
/// 63 bytes, 253 chars total — `error.BadName`/`error.NameTooLong` otherwise)
/// and then percent-encoded, so no byte a caller passes reaches the
/// request-line as syntax: RFC 3986 §2.3 unreserved characters pass, every
/// other byte — `&`, `=`, `#`, space, CR, LF, `%` itself — becomes `%XX`.
/// This was the one place in the module where a caller's name went onto the
/// wire unvalidated and unescaped: `name = "a&type=255&name=b"` rewrote the
/// query, and a name with a bare LF split the HTTP request line.
fn jsonQueryUrl(gpa: std.mem.Allocator, url: []const u8, name: []const u8, ty: message.Type) Error![]u8 {
    var discard: [message.max_name_text_len + 2]u8 = undefined;
    var w: std.Io.Writer = .fixed(&discard);
    message.writeName(&w, name) catch |err| switch (err) {
        error.NameTooLong, error.WriteFailed, error.BufferTooSmall => return error.NameTooLong,
        error.BadName => return error.BadName,
    };

    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, url);
    try out.append(gpa, if (std.mem.findScalar(u8, url, '?') != null) '&' else '?');
    try out.appendSlice(gpa, "name=");
    for (name) |b| {
        if (std.ascii.isAlphanumeric(b) or b == '-' or b == '.' or b == '_' or b == '~') {
            try out.append(gpa, b);
        } else {
            const hex = "0123456789ABCDEF";
            try out.appendSlice(gpa, &.{ '%', hex[b >> 4], hex[b & 0xf] });
        }
    }
    try out.print(gpa, "&type={d}", .{@backingInt(ty)});
    return out.toOwnedSlice(gpa);
}

// ── tests (offline) ─────────────────────────────────────────────────────────

const testing = std.testing;

test "DoH-JSON schema parses a canned Cloudflare response" {
    const body =
        \\{"Status":3,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,
        \\ "Question":[{"name":"example.com","type":1}],
        \\ "Answer":[{"name":"example.com","type":1,"TTL":86400,"data":"93.184.216.34"},
        \\           {"name":"example.com","type":46,"TTL":86400,"data":"a 8 2 86400 sig"}],
        \\ "extra_field_from_the_future":{"x":1}}
    ;
    const parsed = try std.json.parseFromSlice(JsonMessage, testing.allocator, body, .{
        .ignore_unknown_fields = true,
    });
    defer parsed.deinit();
    try testing.expectEqual(@as(u32, 3), parsed.value.Status);
    try testing.expectEqual(@as(usize, 1), parsed.value.Question.len);
    try testing.expectEqual(@as(usize, 2), parsed.value.Answer.len);
    try testing.expectEqual(@as(u16, 1), parsed.value.Answer[0].type);
    try testing.expectEqual(@as(u32, 86400), parsed.value.Answer[0].TTL);
    try testing.expectEqualStrings("93.184.216.34", parsed.value.Answer[0].data);
    // A-record data is netaddr-parseable.
    try testing.expect(netaddr.parseIp(parsed.value.Answer[0].data) != null);
}

test "decodeResponse rejects id mismatch and non-response packets (anti-spoofing)" {
    // decodeResponse is the only place the id/QR correlation check lives;
    // every live test above only ever sees a genuine, correctly-matched
    // reply, so this check has no coverage without a dedicated offline
    // test. `io` is unused by decodeResponse itself, so `undefined` is
    // fine here.
    var r: Resolver = .{
        .io = undefined,
        .gpa = testing.allocator,
        .options = .{},
        .http_client = null,
        .conf = null,
        .conf_text = null,
    };

    // A minimal, well-formed response: QR set, id 0x1234, our question echoed.
    const good = "\x12\x34" ++ "\x80\x00" ++ "\x00\x01\x00\x00\x00\x00\x00\x00" ++
        "\x07example\x03com\x00" ++ "\x00\x01" ++ "\x00\x01";

    var msg = try r.decodeResponse(good, 0x1234, "example.com", .a, false);
    msg.deinit();

    // Same packet, wrong expected id: rejected, not silently accepted.
    try testing.expectError(error.MalformedResponse, r.decodeResponse(good, 0x1235, "example.com", .a, false));

    // QR=0 (a query, not a response) with the matching id: also rejected.
    var not_response = good.*;
    not_response[2] = 0x00;
    try testing.expectError(error.MalformedResponse, r.decodeResponse(&not_response, 0x1234, "example.com", .a, false));
}

test "decodeResponse: AD in a reply reaches the caller only with Options.authentic_data (RFC 6840 \u{a7}5.7, glibc trust-ad)" {
    var r: Resolver = .{
        .io = undefined,
        .gpa = testing.allocator,
        .options = .{},
        .http_client = null,
        .conf = null,
        .conf_text = null,
    };
    // QR | RD | RA | AD, id 0x1234, our question.
    const ad_reply = "\x12\x34" ++ "\x81\xa0" ++ "\x00\x01\x00\x00\x00\x00\x00\x00" ++
        "\x07example\x03com\x00" ++ "\x00\x01" ++ "\x00\x01";
    var m1 = try r.decodeResponse(ad_reply, 0x1234, "example.com", .a, false);
    try testing.expect(!m1.header.authentic_data);
    m1.deinit();
    r.options.authentic_data = true;
    var m2 = try r.decodeResponse(ad_reply, 0x1234, "example.com", .a, false);
    try testing.expect(m2.header.authentic_data);
    m2.deinit();
}

test "Options.dnssec_ok without EDNS, or an oversized edns_options list, is InvalidOptions" {
    var r: Resolver = .{
        .io = undefined,
        .gpa = testing.allocator,
        .options = .{ .edns_udp_size = null, .dnssec_ok = true },
        .http_client = null,
        .conf = null,
        .conf_text = null,
    };
    var buf: [message.max_query_len]u8 = undefined;
    try testing.expectError(error.InvalidOptions, r.encodeChecked(&buf, "example.com", .a, 1));
    const big: [message.max_edns_options_len]u8 = @splat(0);
    r.options = .{ .edns_options = &.{.{ .code = 12, .data = &big }} };
    try testing.expectError(error.InvalidOptions, r.encodeChecked(&buf, "example.com", .a, 1));
    r.options = .{ .dnssec_ok = true, .checking_disabled = true };
    const q = try r.encodeChecked(&buf, "example.com", .a, 7);
    try testing.expectEqual(@as(u8, 0x01), q[2]); // RD
    try testing.expectEqual(@as(u8, 0x10), q[3]); // CD, no AD
}

test "decodeResponse: the echoed question must be OUR question — name, type, class, and exactly one (RFC 5452 \u{a7}9.1)" {
    // Before this check a reply needed only the id: a question section
    // naming `attacker.example TXT`, no question section at all, and a CH
    // class echo were all accepted as the answer to `example.com A`.
    var r: Resolver = .{
        .io = undefined,
        .gpa = testing.allocator,
        .options = .{},
        .http_client = null,
        .conf = null,
        .conf_text = null,
    };
    const head = "\x12\x34" ++ "\x80\x00";

    // (a) a different name
    const other_name = head ++ "\x00\x01\x00\x00\x00\x00\x00\x00" ++ "\x08attacker\x07example\x00" ++ "\x00\x01" ++ "\x00\x01";
    try testing.expectError(error.MalformedResponse, r.decodeResponse(other_name, 0x1234, "example.com", .a, false));
    // (b) no question section at all
    const no_question = head ++ "\x00\x00\x00\x00\x00\x00\x00\x00";
    try testing.expectError(error.MalformedResponse, r.decodeResponse(no_question, 0x1234, "example.com", .a, false));
    // (c) two questions
    const two = head ++ "\x00\x02\x00\x00\x00\x00\x00\x00" ++ "\x07example\x03com\x00\x00\x01\x00\x01" ++ "\x07example\x03com\x00\x00\x01\x00\x01";
    try testing.expectError(error.MalformedResponse, r.decodeResponse(two, 0x1234, "example.com", .a, false));
    // (d) our name, wrong type
    const wrong_type = head ++ "\x00\x01\x00\x00\x00\x00\x00\x00" ++ "\x07example\x03com\x00" ++ "\x00\x10" ++ "\x00\x01";
    try testing.expectError(error.MalformedResponse, r.decodeResponse(wrong_type, 0x1234, "example.com", .a, false));
    // (e) our name and type, class CH
    const wrong_class = head ++ "\x00\x01\x00\x00\x00\x00\x00\x00" ++ "\x07example\x03com\x00" ++ "\x00\x01" ++ "\x00\x03";
    try testing.expectError(error.MalformedResponse, r.decodeResponse(wrong_class, 0x1234, "example.com", .a, false));

    // Accepted: case differences (RFC 4343 — 0x20 randomization echoes the
    // query's case, other servers normalize) and our own trailing root dot.
    const upper = head ++ "\x00\x01\x00\x00\x00\x00\x00\x00" ++ "\x07EXAMPLE\x03Com\x00" ++ "\x00\x01" ++ "\x00\x01";
    var m1 = try r.decodeResponse(upper, 0x1234, "example.com", .a, false);
    m1.deinit();
    var m2 = try r.decodeResponse(upper, 0x1234, "Example.COM.", .a, false);
    m2.deinit();

    // DNS 0x20 (`case_randomization`): only the exact spelling sent passes;
    // the root dot still does not count.
    var m3 = try r.decodeResponse(upper, 0x1234, "EXAMPLE.Com.", .a, true);
    m3.deinit();
    try testing.expectError(error.MalformedResponse, r.decodeResponse(upper, 0x1234, "EXAMPLE.com", .a, true));
    try testing.expectError(error.MalformedResponse, r.decodeResponse(upper, 0x1234, "example.com", .a, true));
}

// ── the hermetic half of the loopback question-check anchor (audit F20) ──────
//
// The frames below are not hand-written: `modules/dns/tools/interop.zig` binds
// a real UDP socket on 127.0.0.1, serves each of them to a real `query()` from
// a real second thread, checks the verdict there, and commits the exact bytes
// that travelled. So the frames carry what a hand-built vector cannot — that
// the wire path really does hand `decodeResponse` this question — while the
// per-commit lane pays no socket, no thread and no timeout for it.
//
// ⭐ WHY THAT MATTERS, MEASURED. Until this assertion lived in
// `test "query: a reply whose question is not ours is not the answer, over
// loopback"`, which drove the same exchange over a socket and then read the
// stub's `served` counter — from THIS thread, while the stub thread was still
// runnable, because the joining `await` was a `defer` and ran after the
// assertions. It failed twice in the wild (three concurrent agents on
// `scripts/test.sh all`), always as `expected 1,
// found 0`: the resolver had received the datagram and rejected it correctly
// every time, and only the measurement was wrong. Reproduced on 8 cores with
// 32 busy loops: 10 failures in 20 runs. This replacement has nothing to
// schedule and nothing to lose a race with; under that same load it passed
// 30 of 30, and the whole 70-test suite 10 of 10.
test "decodeResponse: the replies `interop-dns` captured off a real socket — hostile refused, honest accepted" {
    var r: Resolver = .{
        .io = undefined, // decodeResponse performs no I/O
        .gpa = testing.allocator,
        .options = .{},
        .http_client = null,
        .conf = null,
        .conf_text = null,
    };

    const wrong_question: []const u8 = @embedFile("testdata/reply_wrong_question.bin");
    const no_question: []const u8 = @embedFile("testdata/reply_no_question.bin");
    const honest: []const u8 = @embedFile("testdata/reply_honest.bin");

    // The expected id is read OUT of each frame (the recorder normalises it,
    // because `query` rolls a fresh id per datagram — audit F9). Taking it from
    // the frame is deliberate: it makes the id check pass by construction, so
    // what these three cases measure is the QUESTION check alone. The id/QR
    // check has its own test above.
    for ([_][]const u8{ wrong_question, no_question }) |frame| {
        const id = std.mem.readInt(u16, frame[0..2], .big);
        try testing.expectError(error.MalformedResponse, r.decodeResponse(frame, id, "example.com", .a, false));
    }

    // ⭐ Positive control, without which the two lines above stay green against
    // a `decodeResponse` that refuses everything and against a fixture that has
    // decayed into garbage: the honest capture decodes, and the off-bailiwick
    // record it also carries is dropped one layer up rather than here.
    const honest_id = std.mem.readInt(u16, honest[0..2], .big);
    var msg = try r.decodeResponse(honest, honest_id, "example.com", .a, false);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 2), msg.answers.len);

    var list: std.ArrayList(netaddr.Ip) = .empty;
    defer list.deinit(testing.allocator);
    try collectAddresses(testing.allocator, &list, &msg, "example.com", .a);
    try testing.expectEqual(@as(usize, 1), list.items.len);
    try testing.expect(list.items[0].eql(netaddr.parseIp("192.0.2.1").?)); // never 203.0.113.66
}

test "collectAddresses: only the queried owner and its CNAME chain count (bailiwick)" {
    // A reply to `example.com A` whose answer section carries an A record
    // for `victim.test`: `lookupIp` used to return that address. With a
    // CNAME chain (example.com -> www.example.com -> cdn.example.net), the
    // addresses of the chain's END are the answer; a record owned by a name
    // the chain never reaches is not, even in the same section.
    const resp = "\x00\x01\x81\x80" ++ "\x00\x01\x00\x05\x00\x00\x00\x00" ++
        // question @12: example.com A IN  (ends @29)
        "\x07example\x03com\x00\x00\x01\x00\x01" ++
        // @29: victim.test A 203.0.113.66 — NOT ours
        "\x06victim\x04test\x00" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xcb\x00\x71\x42" ++
        // @56: cdn.example.net A 198.51.100.7 — reached only via the chain, listed BEFORE the CNAMEs (order must not matter); ends @87
        "\x03cdn\x07example\x03net\x00" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc6\x33\x64\x07" ++
        // @87: example.com (ptr @12) CNAME www.example.com  (rdata @99: "\x03www" + ptr @12)
        "\xc0\x0c" ++ "\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x06" ++ "\x03www\xc0\x0c" ++
        // @105: www.example.com (ptr @99 = 0x63) CNAME cdn.example.net (ptr @56 = 0x38)
        "\xc0\x63" ++ "\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x02" ++ "\xc0\x38" ++
        // @119: EXAMPLE.COM (different case, uncompressed) A 192.0.2.9 — ours
        "\x07EXAMPLE\x03COM\x00" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x09";
    var msg = try message.decode(testing.allocator, resp);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 5), msg.answers.len);
    try testing.expectEqualStrings("cdn.example.net", msg.answers[3].data.cname);

    var list: std.ArrayList(netaddr.Ip) = .empty;
    defer list.deinit(testing.allocator);
    try collectAddresses(testing.allocator, &list, &msg, "example.com", .a);
    try testing.expectEqual(@as(usize, 2), list.items.len);
    try testing.expect(list.items[0].eql(netaddr.parseIp("198.51.100.7").?));
    try testing.expect(list.items[1].eql(netaddr.parseIp("192.0.2.9").?));
    // The same chain read for AAAA: no address of THAT type, so none at all.
    list.clearRetainingCapacity();
    try collectAddresses(testing.allocator, &list, &msg, "example.com", .aaaa);
    try testing.expectEqual(@as(usize, 0), list.items.len);
    // What the result says around those addresses: the chain's end is the
    // canonical name, out of order and case notwithstanding.
    const v = judge(&msg, "example.com", .a);
    try testing.expectEqual(Status.found, v.status);
    try testing.expectEqualStrings("cdn.example.net", v.canonical);
    try testing.expectEqual(@as(?u32, 60), v.ttl_s);

    // Asked about the victim instead, only its own record qualifies.
    list.clearRetainingCapacity();
    try collectAddresses(testing.allocator, &list, &msg, "victim.test.", .a);
    try testing.expectEqual(@as(usize, 1), list.items.len);
    try testing.expect(list.items[0].eql(netaddr.parseIp("203.0.113.66").?));
}

test "collectPtrNames: a PTR owned by another reverse name is not this answer; RFC 2317 CNAME delegation is" {
    // Reply to 1.2.0.192.in-addr.arpa PTR: a PTR for 2.2.0.192.in-addr.arpa
    // (not asked), then RFC 2317: 1.2.0.192.in-addr.arpa CNAME
    // 1.0-127.2.0.192.in-addr.arpa, whose PTR is the real answer.
    const resp = "\x00\x01\x81\x80" ++ "\x00\x01\x00\x03\x00\x00\x00\x00" ++
        // question @12: 1.2.0.192.in-addr.arpa PTR IN ("\x011\x012\x010\x03192\x07in-addr\x04arpa\x00" = 24 bytes, ends @40)
        "\x011\x012\x010\x03192\x07in-addr\x04arpa\x00" ++ "\x00\x0c\x00\x01" ++
        // @40: 2.2.0.192.in-addr.arpa (uncompressed) PTR other.example — NOT ours
        "\x012\x012\x010\x03192\x07in-addr\x04arpa\x00" ++ "\x00\x0c\x00\x01\x00\x00\x00\x3c\x00\x0f" ++ "\x05other\x07example\x00" ++
        // @89: 1.2.0.192.in-addr.arpa (ptr @12) CNAME 1.0-127.2.0.192.in-addr.arpa ("\x011\x050-127" + ptr @14 "2.0.192.in-addr.arpa")
        "\xc0\x0c" ++ "\x00\x05\x00\x01\x00\x00\x00\x3c\x00\x0a" ++ "\x011\x050-127\xc0\x0e" ++
        // @111: 1.0-127.2.0.192.in-addr.arpa (ptr @101) PTR host.example
        "\xc0\x65" ++ "\x00\x0c\x00\x01\x00\x00\x00\x3c\x00\x0e" ++ "\x04host\x07example\x00";
    var msg = try message.decode(testing.allocator, resp);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 3), msg.answers.len);
    try testing.expectEqualStrings("1.0-127.2.0.192.in-addr.arpa", msg.answers[1].data.cname);
    try testing.expectEqualStrings("1.0-127.2.0.192.in-addr.arpa", msg.answers[2].name);

    var names: std.ArrayList([]const u8) = .empty;
    defer {
        for (names.items) |n| testing.allocator.free(n);
        names.deinit(testing.allocator);
    }
    try collectPtrNames(testing.allocator, &names, &msg, "1.2.0.192.in-addr.arpa");
    try testing.expectEqual(@as(usize, 1), names.items.len);
    try testing.expectEqualStrings("host.example", names.items[0]);
}

test "OwnerChain: a CNAME loop and an over-long chain stay bounded" {
    // a -> b -> a (loop) plus c -> d: from `a`, the chain is {a, b}; `c`/`d`
    // are never reached. A chain of 12 hops is cut at max_cname_chain.
    const mk = struct {
        fn cname(owner: []const u8, target: []const u8) message.Record {
            return .{ .name = owner, .ty = .cname, .class = .in, .ttl = 0, .data = .{ .cname = target } };
        }
    };
    const loop = [_]message.Record{ mk.cname("a", "b"), mk.cname("b", "a"), mk.cname("c", "d") };
    var chain: OwnerChain = .init("a");
    chain.follow(&loop);
    try testing.expectEqual(@as(usize, 2), chain.len);
    try testing.expect(chain.contains("B"));
    try testing.expect(!chain.contains("c"));
    try testing.expect(!chain.contains("d"));

    const hops = [_][]const u8{ "n0", "n1", "n2", "n3", "n4", "n5", "n6", "n7", "n8", "n9", "n10", "n11", "n12" };
    var long: [12]message.Record = undefined;
    for (&long, 0..) |*rec, i| rec.* = mk.cname(hops[i], hops[i + 1]);
    var chain2: OwnerChain = .init("n0");
    chain2.follow(&long);
    try testing.expectEqual(OwnerChain.max_cname_chain + 1, chain2.len);
    try testing.expect(chain2.contains("n8"));
    try testing.expect(!chain2.contains("n9"));

    // Only class-IN CNAMEs extend the chain: the alias chain `lookupIp` and
    // `reverse` trust is the IN one (`collectAddresses` doc: "class IN"); a
    // CHAOS-class CNAME is another namespace's data. Mutation:
    // dropping the class check survived.
    var chaos = mk.cname("a", "victim.test");
    chaos.class = .ch;
    var chain3: OwnerChain = .init("a");
    chain3.follow(&.{chaos});
    try testing.expectEqual(@as(usize, 1), chain3.len);
    try testing.expect(!chain3.contains("victim.test"));
}

test "jsonQueryUrl: the name is validated like the wire path and percent-encoded" {
    const gpa = testing.allocator;
    const plain = try jsonQueryUrl(gpa, "https://dns.google/resolve", "example.com", .a);
    defer gpa.free(plain);
    try testing.expectEqualStrings("https://dns.google/resolve?name=example.com&type=1", plain);

    // An endpoint URL that already carries a query string gets `&`.
    const amp = try jsonQueryUrl(gpa, "https://x.test/r?ct=json", "a-b_c.test.", .aaaa);
    defer gpa.free(amp);
    try testing.expectEqualStrings("https://x.test/r?ct=json&name=a-b_c.test.&type=28", amp);

    // Parameter injection: `&`/`=` are data, not syntax.
    const inj = try jsonQueryUrl(gpa, "https://x.test/r", "example.com&type=255&name=attacker.test", .a);
    defer gpa.free(inj);
    try testing.expectEqualStrings("https://x.test/r?name=example.com%26type%3D255%26name%3Dattacker.test&type=1", inj);

    // Request-line splitting: CR, LF, space and `%` are escaped too.
    const crlf = try jsonQueryUrl(gpa, "https://x.test/r", "a.test\r\nX-Injected: yes%00", .a);
    defer gpa.free(crlf);
    try testing.expectEqualStrings("https://x.test/r?name=a.test%0D%0AX-Injected%3A%20yes%2500&type=1", crlf);

    // And what the wire path refuses, this refuses by the same name.
    try testing.expectError(error.BadName, jsonQueryUrl(gpa, "https://x.test/r", "a..b", .a));
    try testing.expectError(error.BadName, jsonQueryUrl(gpa, "https://x.test/r", strRepeat("a", 64) ++ ".test", .a));
    try testing.expectError(error.NameTooLong, jsonQueryUrl(gpa, "https://x.test/r", (strRepeat("abcdefg.", 32)) ++ "x", .a));
}

test "effectiveTimeoutMs/effectiveAttempts: resolv.conf wins only when Options was left at its own default (audit F10)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // No conf loaded at all (r.conf == null): the struct default, unchanged.
    var no_conf = Resolver.init(io, testing.allocator, .{});
    defer no_conf.deinit();
    try testing.expectEqual(default_timeout_ms, no_conf.effectiveTimeoutMs());
    try testing.expectEqual(default_attempts, no_conf.effectiveAttempts());

    // Conf present, tighter than the struct default, Options left alone:
    // resolv.conf wins.
    var tight = Resolver.init(io, testing.allocator, .{});
    defer tight.deinit();
    tight.conf = .{ .timeout_s = 1, .attempts = 1 };
    try testing.expectEqual(@as(u32, 1000), tight.effectiveTimeoutMs());
    try testing.expectEqual(@as(u8, 1), tight.effectiveAttempts());

    // Conf present, but the caller set an explicit (non-default) value:
    // the caller's choice wins, resolv.conf is not consulted.
    var explicit = Resolver.init(io, testing.allocator, .{ .timeout_ms = 777, .attempts = 4 });
    defer explicit.deinit();
    explicit.conf = .{ .timeout_s = 1, .attempts = 1 };
    try testing.expectEqual(@as(u32, 777), explicit.effectiveTimeoutMs());
    try testing.expectEqual(@as(u8, 4), explicit.effectiveAttempts());

    // Conf present with values that happen to equal the defaults (the
    // ordinary case: resolv.conf has no `options` line at all, so
    // `parseResolvConf` returns glibc's own 5/2) -- indistinguishable from
    // "no override", correctly a no-op either way.
    var same_as_default = Resolver.init(io, testing.allocator, .{});
    defer same_as_default.deinit();
    same_as_default.conf = .{ .timeout_s = 5, .attempts = 2 };
    try testing.expectEqual(default_timeout_ms, same_as_default.effectiveTimeoutMs());
    try testing.expectEqual(default_attempts, same_as_default.effectiveAttempts());
}

test "query: Options left at default honors resolv.conf's tightened timeout/attempts end to end (audit F10)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A bound-but-silent UDP "server": the datagram lands in the kernel's
    // socket receive queue and nothing ever answers it -- no ICMP
    // port-unreachable (which a send to a genuinely closed port would
    // trigger and short-circuit this test before the timeout logic ever
    // ran), no background thread needed, just a real bind.
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer sock.close(io);
    const port = sock.address.ip4.port;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const conf_path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{
        .sub_path = conf_path,
        .data = "nameserver 127.0.0.1\noptions timeout:1 attempts:1\n",
    });

    // `Options` left at its OWN struct defaults throughout -- no
    // `.timeout_ms`/`.attempts` set here at all, which is the entire point:
    // this reproduces the finding's exact administrator scenario, not a
    // caller who already knew to tighten the API directly.
    var r = Resolver.init(io, testing.allocator, .{
        .port = port,
        .use_search = false,
        .resolv_conf_path = conf_path,
    });
    defer r.deinit();

    const start = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    const elapsed_ns = start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    // resolv.conf's 1 attempt x 1000 ms, not Options' own 2 x 5000 ms: well
    // under half of even the single-attempt resolv.conf budget's own bound
    // rules out the old 10 s (2 x 5000 ms) shape, with headroom for a busy
    // machine.
    try testing.expect(elapsed_ns < 5 * std.time.ns_per_s);
}

test "serverList falls back to default_servers when resolv.conf is missing/empty" {
    // Every live test above runs against the sandbox's real /etc/resolv.conf,
    // which always names servers — so the "conf read failed or named none"
    // fallback to 127.0.0.1 / ::1 (Go's behavior) has no coverage without a
    // dedicated offline test pointed at a path that can't be read.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var r = Resolver.init(io, testing.allocator, .{
        .resolv_conf_path = "/nonexistent/zig-libs-dns-test-resolv.conf",
    });
    defer r.deinit();

    const servers = try r.serverList();
    try testing.expectEqual(@as(usize, 2), servers.len);
    try testing.expect(servers[0].eql(netaddr.parseIp("127.0.0.1").?));
    try testing.expect(servers[1].eql(netaddr.parseIp("::1").?));
}

test "toNetAddress maps netaddr.Ip to std.Io.net.IpAddress" {
    const v4 = toNetAddress(netaddr.parseIp("192.0.2.1").?, 53);
    try testing.expectEqual([4]u8{ 192, 0, 2, 1 }, v4.ip4.bytes);
    try testing.expectEqual(@as(u16, 53), v4.ip4.port);
    const v6 = toNetAddress(netaddr.parseIp("2001:db8::1").?, 853);
    try testing.expectEqual(@as(u8, 0x20), v6.ip6.bytes[0]);
    try testing.expectEqual(@as(u16, 853), v6.ip6.port);
}

// ── live-network tests: MOVED OUT ──────────────────────
//
// Seven `test "live: …"` used to sit here — recursive UDP/TCP, reverse PTR,
// and the three DoH shapes — each ending `catch |err| return skipLive(err)`,
// and `skipLive` narrated the skip with `std.debug.print`, i.e. to stderr.
// The gate driver treats stderr on an exit-0 step as a failure, so a slow
// resolver turned `test-dns` red and took a 217-module run with it, with
// nothing in this module changed.
//
// Silencing the print was the wrong fix and so was keeping the skip: a test
// that reports success for a run in which it did nothing is the defect, not
// the noise it makes. They are now `modules/dns/tools/live.zig`, run by
// `zig build live-dns` and COMPILED by `zig build check-interop` so they
// cannot rot — the shape `dtls` took and this module's own
// hostile-loopback anchor took.
//
// Nothing here reaches the network any more. Everything below is loopback or
// bytes.

// ── tests (loopback stubs, offline) ──────────────────────────────────────────

/// Build a response to `query_bytes` on a loopback stub: echoes the id (and,
/// unless `lie_about_question`, the question section verbatim), then appends
/// `answers` raw records. Test-only — the module publishes no response
/// encoder, and the stubs here need to LIE in controlled ways.
fn stubResponse(buf: []u8, query_bytes: []const u8, flags: u16, question: []const u8, answers: []const u8, ancount: u16) []u8 {
    return stubResponseAuth(buf, query_bytes, flags, question, answers, ancount, "", 0);
}

/// `stubResponse` with an authority section (`nscount` raw records) -- the
/// SOA a negative answer carries (RFC 2308 §3).
fn stubResponseAuth(buf: []u8, query_bytes: []const u8, flags: u16, question: []const u8, answers: []const u8, ancount: u16, authority: []const u8, nscount: u16) []u8 {
    var w: std.Io.Writer = .fixed(buf);
    w.writeAll(query_bytes[0..2]) catch unreachable;
    w.writeInt(u16, flags, .big) catch unreachable;
    w.writeInt(u16, if (question.len == 0) 0 else 1, .big) catch unreachable;
    w.writeInt(u16, ancount, .big) catch unreachable;
    w.writeInt(u16, nscount, .big) catch unreachable;
    w.writeInt(u16, 0, .big) catch unreachable;
    w.writeAll(question) catch unreachable;
    w.writeAll(answers) catch unreachable;
    w.writeAll(authority) catch unreachable;
    return w.buffered();
}

/// One-shot UDP stub: receives a query and answers per `Script`.
const UdpStub = struct {
    io: std.Io,
    sock: net.Socket,
    script: Script,
    served: usize = 0,

    const Script = enum {
        /// Question echoed correctly; answer = victim.test A 203.0.113.66 + example.com A 192.0.2.1.
        off_bailiwick_plus_honest,
        /// Header only with the TC bit set: the resolver must go to TCP.
        truncated,
        /// Like `truncated` but without a question section (a bare header
        /// with TC set, which `decodeResponse` refuses): still TCP's business.
        truncated_bare,
        /// A datagram bigger than any resolver rbuf, TC bit NOT set: the kernel
        /// truncates delivery and only `IncomingMessage.flags.trunc` says so
        /// (audit F13).
        oversized_no_tc,
    };
    // The two lying-question scripts this stub also used to carry
    // (`wrong_question`, `no_question`) moved to
    // `modules/dns/tools/interop.zig` with the test that drove them; their
    // frames are replayed hermetically from `src/testdata/` instead.

    fn run(st: *UdpStub) void {
        st.serveOne() catch |err| std.debug.print("UdpStub: {t}\n", .{err});
    }

    fn serveOne(st: *UdpStub) !void {
        var rbuf: [message.max_query_len]u8 = undefined;
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(5000), .clock = .awake } };
        const incoming = try st.sock.receiveTimeout(st.io, &rbuf, t.toDeadline(st.io));
        const q = incoming.data;
        const question_echo = "\x07example\x03com\x00\x00\x01\x00\x01";
        const a_example = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x01";
        const a_victim = "\x06victim\x04test\x00" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xcb\x00\x71\x42";
        var out: [512]u8 = undefined;
        // Only `oversized_no_tc` needs more than `out` holds; kept out of the
        // shared buffer so the common cases stay a small stack frame.
        var big_out: [2048]u8 = undefined;
        const resp = switch (st.script) {
            .off_bailiwick_plus_honest => stubResponse(&out, q, 0x8180, question_echo, a_victim ++ a_example, 2),
            .truncated => stubResponse(&out, q, 0x8380, question_echo, "", 0),
            .truncated_bare => stubResponse(&out, q, 0x8380, "", "", 0),
            .oversized_no_tc => blk: {
                // TC bit clear (0x8180): a real server that respected the
                // advertised EDNS size would set TC instead of doing this.
                // The payload does not need to be a valid record -- the
                // datagram is bigger than the resolver's rbuf regardless of
                // what is inside it, and detection has to happen before
                // decode ever runs.
                var filler: [1800]u8 = undefined;
                @memset(&filler, 0xaa);
                break :blk stubResponse(&big_out, q, 0x8180, question_echo, &filler, 1);
            },
        };
        // Counted before the reply leaves: a test reads `served` as soon as it has the reply.
        st.served += 1;
        try st.sock.send(st.io, &incoming.from, resp);
    }
};

/// Static, so the slice `Options.servers` keeps outlives every test that
/// hands it over (an `&.{…}` literal inside the call would dangle).
const loopback_servers = [_]netaddr.Ip{.{ .v4 = .{ 127, 0, 0, 1 } }};

fn udpStubResolver(io: std.Io, stub: *UdpStub, attempts: u8) !Resolver {
    const port = stub.sock.address.getPort();
    return Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = port,
        .timeout_ms = 1500,
        .attempts = attempts,
        .use_hosts = false,
        .use_search = false,
    });
}

fn bindUdpStub(io: std.Io, script: UdpStub.Script) !UdpStub {
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sock = try addr.bind(io, .{ .mode = .dgram });
    return .{ .io = io, .sock = sock, .script = script };
}

test "call_timeout_ms: a silent server ends the whole call at the budget, not after timeout x attempts x families" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const silent = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer silent.close(io);

    // Without a call budget this would take 2 families x 5 attempts x 200 ms = 2 s.
    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = silent.address.getPort(),
        .timeout_ms = 200,
        .attempts = 5,
        .call_timeout_ms = 300,
        .use_hosts = false,
        .use_search = false,
    });
    defer r.deinit();
    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.lookupIp("silent.test."));
    const ms = t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds();
    try testing.expect(ms >= 250 and ms < 1200);
    try testing.expect(r.call_deadline == null); // released for the next call

    // A budget shorter than one attempt bounds that attempt too.
    r.options.timeout_ms = 2000;
    r.options.call_timeout_ms = 100;
    const t1 = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("silent.test.", .a));
    try testing.expect(t1.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds() < 1000);
}

test "call_timeout_ms: nested public calls share the outer budget; 0 sets none" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var r: Resolver = .{ .io = threaded.io(), .gpa = testing.allocator, .options = .{}, .http_client = null, .conf = null, .conf_text = null };
    const zero = r.beginCall(); // the outermost call owns it even without a budget
    try testing.expect(zero and r.in_call);
    try testing.expect(r.call_deadline == null); // 0 = no budget
    try testing.expect(!r.beginCall()); // nested
    r.endCall(zero);
    try testing.expect(!r.in_call);
    r.options.call_timeout_ms = 1000;
    const outer = r.beginCall();
    try testing.expect(outer);
    const d = r.call_deadline.?;
    const inner = r.beginCall();
    try testing.expect(!inner); // the inner call does not move it
    try testing.expect(r.call_deadline.?.compare(.eq, d));
    r.endCall(inner);
    try testing.expect(r.call_deadline != null and r.in_call);
    r.endCall(outer);
    try testing.expect(r.call_deadline == null and !r.in_call);
}

test "lookupIp/resolve: .onion and .invalid never reach the server (RFC 7686 \u{a7}2, RFC 6761 \u{a7}6.4)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Silent server: any query sent would end in Timeout after 2 s.
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const silent = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer silent.close(io);
    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = silent.address.getPort(),
        .timeout_ms = 2000,
        .attempts = 1,
        .use_hosts = false,
        .use_search = false,
    });
    defer r.deinit();
    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    for ([_][]const u8{ "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion", "x.ONION.", "host.invalid" }) |n| {
        var found = try r.lookupIp(n);
        defer found.deinit();
        try testing.expectEqual(@as(usize, 0), found.items.len);
        try testing.expectEqual(Status.nxdomain, found.status); // Go: errNoSuchHost
        try testing.expectEqual(@as(?[]const u8, null), found.canonical);
        try testing.expectEqual(@as(?u32, null), found.ttl_s);
        try testing.expectError(error.BadName, r.resolve(n, .a));
    }
    try testing.expect(t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds() < 500);
    // Nothing arrived at the server.
    var buf: [64]u8 = undefined;
    const quick: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } };
    try testing.expectError(error.Timeout, silent.receiveTimeout(io, &buf, quick.toDeadline(io)));
}

test "lookupIp: localhost names are answered locally, never asked of DNS (RFC 6761 \u{a7}6.3)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Silent server: any query sent would end in Timeout.
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const silent = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer silent.close(io);
    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = silent.address.getPort(),
        .timeout_ms = 200,
        .attempts = 1,
        .use_hosts = false,
    });
    defer r.deinit();
    for ([_][]const u8{ "localhost", "LOCALHOST.", "db.localhost" }) |name| {
        var found = try r.lookupIp(name);
        defer found.deinit();
        try testing.expectEqual(Status.found, found.status);
        try testing.expectEqual(@as(usize, 2), found.items.len);
        var seen: [2]bool = .{ false, false };
        for (found.items) |ip| switch (ip) {
            .v4 => |b| seen[0] = std.mem.eql(u8, &b, &.{ 127, 0, 0, 1 }),
            .v6 => |b| seen[1] = std.mem.eql(u8, &b, &(@as([15]u8, @splat(0)) ++ [_]u8{1})),
        };
        try testing.expect(seen[0] and seen[1]);
    }
    r.options.family = .v4;
    var v4 = try r.lookupIp("localhost");
    defer v4.deinit();
    try testing.expectEqual(@as(usize, 1), v4.items.len);
    try testing.expect(v4.items[0] == .v4);
    // Nothing arrived at the server.
    var buf: [64]u8 = undefined;
    const quick: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } };
    try testing.expectError(error.Timeout, silent.receiveTimeout(io, &buf, quick.toDeadline(io)));
}

test "lookupIp: a server that never answers is a Timeout, not an empty list (simio pilot finding)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Bound but silent: every query times out.
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const silent = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer silent.close(io);

    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = silent.address.getPort(),
        .timeout_ms = 30,
        .attempts = 1,
        .use_hosts = false,
        .use_search = false,
    });
    defer r.deinit();
    try testing.expectError(error.Timeout, r.lookupIp("silent.test."));
}

test "lookupIp: an answer record the question never asked about is ignored (bailiwick), end to end over loopback" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var stub = bindUdpStub(io, .off_bailiwick_plus_honest) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var stub_fut = try io.concurrent(UdpStub.run, .{&stub});
    defer stub_fut.await(io);

    var r = try udpStubResolver(io, &stub, 1);
    defer r.deinit();
    // The stub answers one datagram, always with an A question. In parallel an
    // AAAA reaching it first would take that answer and have it refused, and
    // both families would time out (full CI 41400687116).
    r.options.parallel_families = false;
    // The stub answers the A query; the AAAA query times out (1.5 s) and
    // lookupIp tolerates one family failing.
    var found = try r.lookupIp("example.com");
    defer found.deinit();
    const ips = found.items;
    try testing.expectEqual(@as(usize, 1), ips.len);
    try testing.expect(ips[0].eql(netaddr.parseIp("192.0.2.1").?)); // never 203.0.113.66
    try testing.expectEqual(@as(?u32, 60), found.ttl_s); // the A record's TTL, over the wire
    try testing.expect(found.partial); // the AAAA query timed out
    try testing.expectEqual(Status.found, found.status);
    try testing.expectEqualStrings("example.com", found.canonical.?);
}

/// RFC 6891 §7 fallback stub: answers `max` datagrams for `example.com A`,
/// logging whether each query carried an OPT record (ARCOUNT > 0).
const EdnsStub = struct {
    io: std.Io,
    sock: net.Socket,
    mode: Mode,
    max: usize,
    had_opt: [4]bool = @splat(false),
    served: usize = 0,

    const Mode = enum {
        /// FORMERR (no OPT) to an EDNS query, an answer to a plain one.
        formerr_to_opt,
        /// FORMERR to every query: the fallback must stop after one retry.
        formerr_always,
        /// BADVERS (extended rcode 16 in a reply OPT) to an EDNS query.
        badvers,
    };

    fn run(st: *EdnsStub) void {
        while (st.served < st.max) st.serveOne() catch |err| {
            std.debug.print("EdnsStub: {t}\n", .{err});
            return;
        };
    }

    fn serveOne(st: *EdnsStub) !void {
        var rbuf: [message.max_query_len]u8 = undefined;
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(3000), .clock = .awake } };
        const incoming = try st.sock.receiveTimeout(st.io, &rbuf, t.toDeadline(st.io));
        const q = incoming.data;
        const has_opt = std.mem.readInt(u16, q[10..12], .big) > 0;
        st.had_opt[st.served] = has_opt;
        const question_echo = "\x07example\x03com\x00\x00\x01\x00\x01";
        const a_example = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x01";
        var out: [512]u8 = undefined;
        const resp = switch (st.mode) {
            .formerr_always => stubResponse(&out, q, 0x8181, question_echo, "", 0),
            .formerr_to_opt => if (has_opt) stubResponse(&out, q, 0x8181, question_echo, "", 0) else stubResponse(&out, q, 0x8180, question_echo, a_example, 1),
            .badvers => if (has_opt) blk: {
                // Header RCODE 0, OPT ttl top byte 1: extended RCODE 16.
                const r = stubResponse(&out, q, 0x8180, question_echo, "", 0);
                std.mem.writeInt(u16, out[10..12], 1, .big); // ARCOUNT
                const opt = "\x00" ++ "\x00\x29" ++ "\x04\xd0" ++ "\x01\x00\x00\x00" ++ "\x00\x00";
                @memcpy(out[r.len..][0..opt.len], opt);
                break :blk out[0 .. r.len + opt.len];
            } else stubResponse(&out, q, 0x8180, question_echo, a_example, 1),
        };
        // Counted before the reply leaves: a test reads `served` as soon as it has the reply.
        st.served += 1;
        try st.sock.send(st.io, &incoming.from, resp);
    }
};

fn ednsStubResolver(io: std.Io, stub: *EdnsStub) Resolver {
    return Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = stub.sock.address.getPort(),
        .timeout_ms = 1500,
        .attempts = 1,
        .use_hosts = false,
        .use_search = false,
        .dnssec_ok = true, // dropped with the OPT record on the retry
    });
}

test "query: FORMERR to an EDNS query is retried once without OPT, and the server is remembered (RFC 6891 \u{a7}7)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: EdnsStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}), .mode = .formerr_to_opt, .max = 3 };
    defer stub.sock.close(io);
    var fut = try io.concurrent(EdnsStub.run, .{&stub});
    defer fut.await(io);

    var r = ednsStubResolver(io, &stub);
    defer r.deinit();
    var m1 = try r.query("example.com", .a);
    try testing.expectEqual(message.Rcode.no_error, m1.rcode());
    try testing.expectEqual(@as(usize, 1), m1.answers.len);
    m1.deinit();
    // Second lookup: plain from the start, no second FORMERR round trip.
    var m2 = try r.query("example.com", .a);
    m2.deinit();
    try testing.expectEqual(@as(usize, 3), stub.served);
    try testing.expectEqualSlices(bool, &.{ true, false, false }, stub.had_opt[0..3]);
}

test "query: a server that FORMERRs every query costs exactly one retry, and its FORMERR is the final answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: EdnsStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}), .mode = .formerr_always, .max = 2 };
    defer stub.sock.close(io);
    var fut = try io.concurrent(EdnsStub.run, .{&stub});
    defer fut.await(io);

    var r = ednsStubResolver(io, &stub);
    defer r.deinit();
    var m = try r.query("example.com", .a);
    defer m.deinit();
    try testing.expectEqual(message.Rcode.form_err, m.rcode());
    try testing.expectEqual(@as(usize, 2), stub.served);
    try testing.expectEqualSlices(bool, &.{ true, false }, stub.had_opt[0..2]);
}

test "query: BADVERS (extended rcode 16) to an EDNS query is retried without OPT" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: EdnsStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}), .mode = .badvers, .max = 2 };
    defer stub.sock.close(io);
    var fut = try io.concurrent(EdnsStub.run, .{&stub});
    defer fut.await(io);

    var r = ednsStubResolver(io, &stub);
    defer r.deinit();
    var m = try r.query("example.com", .a);
    defer m.deinit();
    try testing.expectEqual(message.Rcode.no_error, m.rcode());
    try testing.expectEqualSlices(bool, &.{ true, false }, stub.had_opt[0..2]);
}

test "rememberNoEdns: bounded at max_no_edns, oldest replaced, no duplicates" {
    var r: Resolver = .{ .io = undefined, .gpa = testing.allocator, .options = .{}, .http_client = null, .conf = null, .conf_text = null };
    for (0..max_no_edns + 2) |i| r.rememberNoEdns(.{ .v4 = .{ 10, 0, 0, @intCast(i) } });
    r.rememberNoEdns(.{ .v4 = .{ 10, 0, 0, 9 } }); // already in: no shift
    try testing.expect(!r.refusedEdns(.{ .v4 = .{ 10, 0, 0, 0 } })); // replaced
    try testing.expect(!r.refusedEdns(.{ .v4 = .{ 10, 0, 0, 1 } }));
    for (2..max_no_edns + 2) |i| try testing.expect(r.refusedEdns(.{ .v4 = .{ 10, 0, 0, @intCast(i) } }));
}

/// A UDP stub that answers SEVERAL datagrams, each by echoing that query's
/// own question (so search-list candidates and both families get a reply
/// that passes `decodeResponse`), shaped by `mode`. Added with the mutation
/// run for the transport and candidate loops, which `UdpStub`
/// (one fixed question, one datagram) cannot reach.
const EchoStub = struct {
    io: std.Io,
    sock: net.Socket,
    mode: Mode,
    /// Stop after this many datagrams, or after `idle_ms` without one.
    max: usize,
    idle_ms: i64 = 1000,
    ids: [8]u16 = @splat(0),
    served: usize = 0,

    const Mode = enum {
        /// A → A 192.0.2.1; any other type → NOERROR, no answer.
        a_only,
        /// The first query gets NOERROR with no answer (NODATA), then `a_only`.
        nodata_then_a,
        /// The first query is never answered, then `a_only`.
        drop_first,
        /// Before the honest reply, one with the id flipped claiming
        /// A 203.0.113.66.
        wrong_id_first,
        /// Before the honest reply, one with the RIGHT id and question
        /// claiming A 203.0.113.66, sent from another source port.
        other_port_first,
        /// Before the honest reply, three datagrams with the RIGHT id from
        /// the right source: QR clear, another question, undecodable.
        bogus_same_id_first,
        /// Before the honest reply, ONE datagram with the RIGHT id from the
        /// right source and QR clear (a query, not a response).
        qr_clear_first,
        /// Every query: SERVFAIL.
        servfail,
        /// A as `a_only`; AAAA: SERVFAIL.
        aaaa_servfail,
        /// The second query: NOERROR, no answer (NODATA); every other one:
        /// NXDOMAIN.
        nodata_second_only,
    };

    const a_honest = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x01";
    const a_lie = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xcb\x00\x71\x42";

    fn run(st: *EchoStub) void {
        st.serve() catch |err| std.debug.print("EchoStub: {t}\n", .{err});
    }

    /// Length of the question section at the start of `bytes` (an
    /// uncompressed name, as `writeName` emits it, plus type and class).
    fn questionLen(bytes: []const u8) usize {
        var i: usize = 0;
        while (bytes[i] != 0) i += 1 + bytes[i];
        return i + 1 + 4;
    }

    fn serve(st: *EchoStub) !void {
        var rbuf: [message.max_query_len]u8 = undefined;
        while (st.served < st.max) {
            const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(st.idle_ms), .clock = .awake } };
            const incoming = st.sock.receiveTimeout(st.io, &rbuf, t.toDeadline(st.io)) catch |err| switch (err) {
                error.Timeout => return,
                else => |e| return e,
            };
            const q = incoming.data;
            const n = st.served;
            st.ids[n] = std.mem.readInt(u16, q[0..2], .big);
            st.served += 1;
            const question = q[message.header_len..][0..questionLen(q[message.header_len..])];
            const is_a = std.mem.readInt(u16, question[question.len - 4 ..][0..2], .big) == @backingInt(message.Type.a);
            var first: [512]u8 = undefined;
            switch (st.mode) {
                .a_only => {},
                .nodata_then_a => if (n == 0) {
                    try st.sock.send(st.io, &incoming.from, stubResponse(&first, q, 0x8180, question, "", 0));
                    continue;
                },
                .drop_first => if (n == 0) continue,
                .nodata_second_only => {
                    try st.sock.send(st.io, &incoming.from, stubResponse(&first, q, if (n == 1) 0x8180 else 0x8183, question, "", 0));
                    continue;
                },
                .servfail, .aaaa_servfail => if (st.mode == .servfail or !is_a) {
                    try st.sock.send(st.io, &incoming.from, stubResponse(&first, q, 0x8182, question, "", 0));
                    continue;
                },
                .wrong_id_first => {
                    const resp = stubResponse(&first, q, 0x8180, question, a_lie, 1);
                    resp[0] ^= 0xff;
                    try st.sock.send(st.io, &incoming.from, resp);
                },
                .bogus_same_id_first => {}, // sent below, before the honest reply
                .qr_clear_first => try st.sock.send(st.io, &incoming.from, stubResponse(&first, q, 0x0180, question, a_lie, 1)),
                .other_port_first => {
                    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
                    const other = try addr.bind(st.io, .{ .mode = .dgram });
                    defer other.close(st.io);
                    try other.send(st.io, &incoming.from, stubResponse(&first, q, 0x8180, question, a_lie, 1));
                },
            }
            if (st.mode == .bogus_same_id_first) {
                const qr_clear = stubResponse(&first, q, 0x0180, question, a_lie, 1);
                try st.sock.send(st.io, &incoming.from, qr_clear);
                var other: [512]u8 = undefined;
                const wrong_q = stubResponse(&other, q, 0x8180, "\x04evil\x04test\x00\x00\x01\x00\x01", a_lie, 1);
                try st.sock.send(st.io, &incoming.from, wrong_q);
                var junk: [512]u8 = undefined;
                const garbage = stubResponse(&junk, q, 0x8180, question, "\xc0", 1);
                try st.sock.send(st.io, &incoming.from, garbage);
            }
            var out: [512]u8 = undefined;
            const honest = if (is_a)
                stubResponse(&out, q, 0x8180, question, a_honest, 1)
            else
                stubResponse(&out, q, 0x8180, question, "", 0);
            try st.sock.send(st.io, &incoming.from, honest);
        }
    }
};

fn bindEchoStub(io: std.Io, mode: EchoStub.Mode, max: usize) !EchoStub {
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const sock = try addr.bind(io, .{ .mode = .dgram });
    return .{ .io = io, .sock = sock, .mode = mode, .max = max };
}

/// A real `std.Io` whose `random` yields 0x0101, 0x0202, ... per call, so a
/// test can tell one transaction id from the next without a 2^-16 flake.
const SeqRandomIo = struct {
    vtable: std.Io.VTable,
    userdata: ?*anyopaque,

    var next: std.atomic.Value(u8) = .init(1);

    fn init(inner: std.Io) SeqRandomIo {
        var vt = inner.vtable.*;
        vt.random = random;
        return .{ .vtable = vt, .userdata = inner.userdata };
    }

    fn io(self: *const SeqRandomIo) std.Io {
        return .{ .userdata = self.userdata, .vtable = &self.vtable };
    }

    fn random(_: ?*anyopaque, buffer: []u8) void {
        @memset(buffer, next.fetchAdd(1, .monotonic));
    }
};

fn expectOnlyHonestA(msg: *const message.Message) !void {
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
    try testing.expect(dns.recordIp(msg.answers[0]).?.eql(netaddr.parseIp("192.0.2.1").?));
}

test "query: a datagram with another id is skipped and the right one still accepted" {
    // RFC 5452 §9.1: an answer must match the query's id. A reply carrying
    // another id is not an answer -- and not a reason to give up: the
    // receive loop must keep waiting for the real one (an off-path spoofer
    // could otherwise fail every query with one wrong guess). Mutation
    // returning the mismatched datagram survived.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var stub = bindEchoStub(io, .wrong_id_first, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.query("example.com", .a);
    fut.await(io);
    var msg = try res;
    defer msg.deinit();
    try expectOnlyHonestA(&msg);
}

test "query: a datagram from another source port is skipped, even with the right id and question" {
    // RFC 5452 §9.1 again: the reply must come from the address and port the
    // query went to. Mutation: dropping the source check survived;
    // with it gone the forged A 203.0.113.66 won.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var stub = bindEchoStub(io, .other_port_first, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.query("example.com", .a);
    fut.await(io);
    var msg = try res;
    defer msg.deinit();
    try expectOnlyHonestA(&msg);
}

test "query: every retry carries a fresh transaction id" {
    // The comment in `query` states the rule: one id per datagram, so a
    // retry never re-uses an id an off-path attacker may have seen.
    // Mutation: a fixed id survived. `SeqRandomIo` makes the ids
    // deterministic, so "different" is not a 2^-16 coin toss.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const real_io = threaded.io();
    var stub = bindEchoStub(real_io, .drop_first, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(real_io);
    const seq: SeqRandomIo = .init(real_io);
    var r = Resolver.init(seq.io(), testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 300, .attempts = 2, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var fut = try real_io.concurrent(EchoStub.run, .{&stub});
    const res = r.query("example.com", .a);
    fut.await(real_io);
    var msg = try res;
    defer msg.deinit();
    try expectOnlyHonestA(&msg);
    try testing.expectEqual(@as(usize, 2), stub.served);
    try testing.expect(stub.ids[0] != stub.ids[1]);
}

/// A resolv.conf in a test tmp dir carrying `search s1.test s2.test`; the
/// path is written into `path_buf`.
fn searchConf(io: std.Io, tmp: *const std.testing.TmpDir, path_buf: []u8) ![]const u8 {
    const conf_path = try std.mem.print(path_buf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = conf_path, .data = "search s1.test s2.test\n" });
    return conf_path;
}

test "resolve: a NODATA answer for one search candidate moves on to the next" {
    // `resolve` returns the first candidate with NOERROR AND answers (Go
    // `goLookupIPCNAMEOrder` likewise keeps going on an empty answer); a
    // NODATA reply for host.s1.test is not the answer for "host".
    // Mutation: stopping at the empty answer survived.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const conf_path = try searchConf(io, &tmp, &path_buf);
    var stub = bindEchoStub(io, .nodata_then_a, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .resolv_conf_path = conf_path });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.resolve("host", .a);
    fut.await(io);
    var msg = try res;
    defer msg.deinit();
    try testing.expectEqualStrings("host.s2.test", msg.questions[0].name);
    try expectOnlyHonestA(&msg);
}

test "lookupIp: a SERVFAIL is an outage, not an empty answer; one family failing is partial" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var stub = bindEchoStub(io, .servfail, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer stub.sock.close(io);
        var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
        defer r.deinit();
        var fut = try io.concurrent(EchoStub.run, .{&stub});
        const res = r.lookupIp("example.com");
        fut.await(io);
        try testing.expectError(error.ServerFailed, res);
    }
    {
        var stub = bindEchoStub(io, .aaaa_servfail, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer stub.sock.close(io);
        var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
        defer r.deinit();
        var fut = try io.concurrent(EchoStub.run, .{&stub});
        const res = r.lookupIp("example.com");
        fut.await(io);
        var found = try res;
        defer found.deinit();
        try testing.expectEqual(@as(usize, 1), found.items.len);
        try testing.expect(found.partial);
        try testing.expectEqual(@as(?u32, 60), found.ttl_s);
    }
}

test "lookupIp: the first search candidate with an address wins, later ones are not asked" {
    // `lookupIp` doc + Go `nameList` order: candidates are tried in order and
    // the first that yields addresses is the answer -- host.s1.test here;
    // host.s2.test and the bare "host" are other names whose addresses must
    // not be merged in. Mutation: dropping the break survived.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const conf_path = try searchConf(io, &tmp, &path_buf);
    var stub = bindEchoStub(io, .a_only, 6) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .resolv_conf_path = conf_path });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.lookupIp("host");
    fut.await(io);
    var found = try res;
    defer found.deinit();
    try testing.expectEqual(@as(usize, 1), found.items.len);
    try testing.expectEqual(@as(usize, 2), stub.served); // A + AAAA for host.s1.test only
    try testing.expectEqualStrings("host.s1.test", found.canonical.?); // the candidate that answered
}

/// A plain-HTTP loopback "DoH server" that answers every request with
/// `503 Service Unavailable` and the body `{}` -- a body neither DoH decoder
/// would turn into an answer, so a status check that is not made shows up
/// as a different error (mutation).
const Http503 = struct {
    io: std.Io,
    server: net.Server,
    requests: usize,

    fn run(st: *Http503) void {
        st.serve() catch |err| std.debug.print("Http503: {t}\n", .{err});
    }

    fn serve(st: *Http503) !void {
        for (0..st.requests) |_| {
            const stream = try st.server.accept(st.io);
            defer stream.close(st.io);
            var rbuf: [4096]u8 = undefined;
            var sr = stream.reader(st.io, &rbuf);
            const in = &sr.interface;
            var body_len: usize = 0;
            while (true) {
                const line = try in.takeDelimiterInclusive('\n');
                if (std.mem.eql(u8, line, "\r\n")) break;
                const key = "content-length:";
                if (std.ascii.startsWithIgnoreCase(line, key))
                    body_len = try std.fmt.parseInt(usize, std.mem.trim(u8, line[key.len..], " \t\r\n"), 10);
            }
            try in.discardAll(body_len);
            var wbuf: [256]u8 = undefined;
            var sw = stream.writer(st.io, &wbuf);
            try sw.interface.writeAll("HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/dns-message\r\n" ++
                "Content-Length: 2\r\nConnection: close\r\n\r\n{}");
            try sw.interface.flush();
        }
    }
};

test "DoH: a non-200 status is DohFailed on both the wire and the JSON path, never decoded" {
    // RFC 8484 §4.2.1: a DNS answer travels in a 2xx response; anything else
    // is an HTTP-level failure, not a DNS message to parse. Both paths must
    // refuse the body of a 503 before reading it as an answer. Mutation
    // dropping the check in `queryJson` survived (and the one in
    // `dohExchange` had no test either).
    if (!doh_enabled) return error.SkipZigTest; // the refusal has its own test
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: Http503 = .{
        .io = io,
        .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}),
        .requests = 2,
    };
    defer stub.server.socket.close(io);
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/dns-query", .{stub.server.socket.address.getPort()});
    var r = Resolver.init(io, testing.allocator, .{ .doh_url = url, .timeout_ms = 5000, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var fut = try io.concurrent(Http503.run, .{&stub});
    const wire = r.query("example.com", .a);
    const json = r.queryJson("example.com", .a);
    fut.await(io);
    if (wire) |m| {
        var msg = m;
        msg.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.DohFailed, err);
    if (json) |a| {
        var ans = a;
        ans.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.DohFailed, err);
}

test "built without DoH (-Ddns-doh=false), a doh_url is refused on both paths, never asked over plain DNS" {
    // CONVENTIONS §4.2 rule 2: a capability cut fails loudly. Falling back to
    // UDP would send the query in the clear to whatever resolv.conf names,
    // which is exactly what a DoH caller chose to avoid. Under the default
    // build the DoH tests above cover the path.
    if (doh_enabled) return error.SkipZigTest;
    // Port 9 (discard): nothing is ever sent, so nothing needs to listen.
    var r = Resolver.init(testing.io, testing.allocator, .{ .doh_url = "http://127.0.0.1:9/dns-query", .timeout_ms = 200, .use_hosts = false, .use_search = false });
    defer r.deinit();
    try testing.expectError(error.NoDohEndpoint, r.query("example.com", .a));
    try testing.expectError(error.NoDohEndpoint, r.queryJson("example.com", .a));
    try testing.expectError(error.NoDohEndpoint, r.reverse(.{ .v4 = .{ 192, 0, 2, 1 } }));
}

// ⭐ THE QUESTION-CHECK EXCHANGE OVER A SOCKET LIVES IN
// `modules/dns/tools/interop.zig`, not here (audit F20).
//
// It used to be `test "query: a reply whose question is not ours is not the
// answer, over loopback"` in this file. What it asserted about PARSING is now
// the replay of that program's captures, next to the other `decodeResponse`
// tests above — unable to fail under load, because it schedules nothing. What
// genuinely needs a socket and a second thread stays a PROGRAM: `zig build
// interop-dns` runs it, `zig build check-interop` compiles it, and
// `scripts/test.sh interop` reaches it pre-release. That program's header
// argues the placement (§9 names a foreign toolchain; a thread the gate itself
// starves is the same class of dependency on an environment `test-dns` must not
// require) and records why adding `dns` to the serial `live` set would not have
// fixed the failure: it was an unsynchronised cross-thread read, not a starved
// scheduler, and a serial lane only hides a race.

/// A TCP listener that accepts the connection and never answers — the
/// shape that held the resolver until the OS gave up (measured 45-60 s in
/// the audit at `timeout_ms = 1000`).
const SilentTcp = struct {
    io: std.Io,
    server: net.Server,
    stop: std.atomic.Value(u32) = .init(0),
    accepted: std.atomic.Value(u32) = .init(0),

    fn run(st: *SilentTcp) void {
        const stream = st.server.accept(st.io) catch return;
        defer stream.close(st.io);
        st.accepted.store(1, .release);
        st.io.futexWake(u32, &st.accepted.raw, 1);
        // Hold the connection open until told to stop; never write.
        while (st.stop.load(.acquire) == 0) {
            st.io.futexWaitTimeout(u32, &st.stop.raw, 0, .{ .duration = .{ .raw = .fromMilliseconds(50), .clock = .awake } }) catch break;
        }
    }
};

test "tcpExchange: a server that accepts and never answers is bounded by timeout_ms (audit F1)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var silent: SilentTcp = .{ .io = io, .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}) };
    defer silent.server.socket.close(io);
    var fut = try io.concurrent(SilentTcp.run, .{&silent});
    defer {
        silent.stop.store(1, .release);
        io.futexWake(u32, &silent.stop.raw, 1);
        fut.await(io);
    }

    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = silent.server.socket.address.ip4.port,
        .transport = .tcp,
        .timeout_ms = 300,
        .attempts = 1,
        .use_search = false,
    });
    defer r.deinit();

    const start = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    const elapsed_ns = start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    try testing.expect(elapsed_ns >= 250 * std.time.ns_per_ms);
    try testing.expect(elapsed_ns < 5 * std.time.ns_per_s); // was: until the OS gave up
}

test "query: the TC-bit path into a silent TCP server is bounded too (default transport .auto)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // TCP first on an ephemeral port, then UDP on the SAME port number.
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var silent: SilentTcp = .{ .io = io, .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}) };
    defer silent.server.socket.close(io);
    const port = silent.server.socket.address.ip4.port;
    const udp_addr: net.IpAddress = .{ .ip4 = .loopback(port) };
    const udp_sock = udp_addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    var stub: UdpStub = .{ .io = io, .sock = udp_sock, .script = .truncated };
    defer stub.sock.close(io);

    var tcp_fut = try io.concurrent(SilentTcp.run, .{&silent});
    defer {
        silent.stop.store(1, .release);
        io.futexWake(u32, &silent.stop.raw, 1);
        tcp_fut.await(io);
    }
    // ⛔ `udp_joined` exists so `stub.served` is read AFTER the stub thread has
    // finished, never beside it. The sibling test that read that counter with
    // only a `defer`-ed `await` behind it failed 10 runs in 20 under load
    // (audit F20): the stub had sent the datagram — which is why the resolver's
    // verdict was right — and was preempted before `served += 1` retired. This
    // test happened to survive that only because the resolver spends its 300 ms
    // TCP budget after the UDP reply, which is luck of timing, not
    // synchronisation. The `defer` still covers the paths that return early.
    var udp_fut = try io.concurrent(UdpStub.run, .{&stub});
    var udp_joined = false;
    defer if (!udp_joined) udp_fut.await(io);

    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = port,
        .timeout_ms = 300,
        .attempts = 1,
        .use_search = false,
    });
    defer r.deinit();

    const start = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    const elapsed_ns = start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    udp_fut.await(io); // bounded: the stub's own receive deadline is 5 s
    udp_joined = true;
    try testing.expectEqual(@as(usize, 1), stub.served); // UDP answered with TC
    try testing.expect(elapsed_ns < 5 * std.time.ns_per_s);
}

test "query: a UDP reply the kernel truncated falls back to TCP even without TC set (audit F13)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Same shape as the TC-bit test above, but the UDP stub does not set TC:
    // only `IncomingMessage.flags.trunc` (kernel MSG_TRUNC) can tell the
    // resolver the reply did not fit. Before the fix `query` decoded the
    // truncated bytes directly and returned `MalformedResponse` without ever
    // dialing TCP -- this test's oracle is that it reaches the (silent) TCP
    // server at all, the same way the TC-bit sibling proves it.
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var silent: SilentTcp = .{ .io = io, .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}) };
    defer silent.server.socket.close(io);
    const port = silent.server.socket.address.ip4.port;
    const udp_addr: net.IpAddress = .{ .ip4 = .loopback(port) };
    const udp_sock = udp_addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    var stub: UdpStub = .{ .io = io, .sock = udp_sock, .script = .oversized_no_tc };
    defer stub.sock.close(io);

    var tcp_fut = try io.concurrent(SilentTcp.run, .{&silent});
    defer {
        silent.stop.store(1, .release);
        io.futexWake(u32, &silent.stop.raw, 1);
        tcp_fut.await(io);
    }
    var udp_fut = try io.concurrent(UdpStub.run, .{&stub});
    var udp_joined = false;
    defer if (!udp_joined) udp_fut.await(io);

    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = port,
        .timeout_ms = 300,
        .attempts = 1,
        .use_search = false,
    });
    defer r.deinit();

    const start = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    const elapsed_ns = start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    udp_fut.await(io);
    udp_joined = true;
    try testing.expectEqual(@as(usize, 1), stub.served); // UDP delivered (truncated), TCP was then tried
    try testing.expect(elapsed_ns >= 250 * std.time.ns_per_ms); // spent the TCP budget, not a fast MalformedResponse
    try testing.expect(elapsed_ns < 5 * std.time.ns_per_s);
}

// ── tests (cancellation, offline) ────────────────────────────────────────────
//
// `tcpExchange` is the only place in this file that owns a TCP fd directly.
// `Future.cancel` does unblock a thread parked in a real `std.Io` read, but
// `Io.Reader.Error` cannot carry `Canceled` itself — the reason survives only
// in the concrete `Stream.Reader`'s out-of-band `err` field, which
// `readFailure` now consults. This drives `tcpExchange` against a loopback
// listener nobody ever accepts: `connect` and the length-prefixed write both
// still succeed (the kernel completes the handshake and buffers the write on
// its own), so the read genuinely parks in `takeInt`, waiting for a response
// length prefix that never arrives.

/// A real `std.Io` whose only changed slot counts `netRead` entries, so a
/// cancel test can cancel once the transport is INSIDE its reply read. With
/// a fixed sleep instead, a loaded machine could cancel an earlier step, and
/// the test passed by that route, not the read's. Earlier steps: connect and
/// request write, whose `Canceled` arms are separate code.
const ReadCueIo = struct {
    vtable: std.Io.VTable,
    userdata: ?*anyopaque,

    var inner_vtable: *const std.Io.VTable = undefined;
    var reads: std.atomic.Value(u32) = .init(0);

    fn init(inner: std.Io) ReadCueIo {
        inner_vtable = inner.vtable;
        reads.store(0, .release);
        var vt = inner.vtable.*;
        vt.operate = operate; // 0.17: socket reads are `Operation.net_read` through `vtable.operate`
        return .{ .vtable = vt, .userdata = inner.userdata };
    }

    fn io(self: *const ReadCueIo) std.Io {
        return .{ .userdata = self.userdata, .vtable = &self.vtable };
    }

    fn operate(userdata: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .net_read) _ = reads.fetchAdd(1, .monotonic);
        return inner_vtable.operate(userdata, op);
    }

    /// Wait until the transport has entered its `n`-th socket read. The
    /// deadline is a watchdog only: never getting there is a red, not a hang.
    fn awaitReads(real_io: std.Io, n: u32) bool {
        const start = std.Io.Clock.Timestamp.now(real_io, .awake);
        while (reads.load(.acquire) < n) {
            const waited = start.durationTo(std.Io.Clock.Timestamp.now(real_io, .awake)).raw.nanoseconds;
            if (waited > 60 * std.time.ns_per_s) return false;
            real_io.sleep(.fromMilliseconds(1), .awake) catch return reads.load(.acquire) >= n;
        }
        return true;
    }
};

test "tcpExchange: a canceled blocking read surfaces Canceled, not NetworkFailed" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Port 0: an ephemeral port cannot collide with a parallel test run.
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    // Not a skip. Binding an ephemeral loopback port is something every
    // machine that can run this suite can do; if it fails, the environment is
    // broken and the right report is a failure, not a pass. The skip that used
    // to be here also printed to stderr, which the gate driver turns into a
    // FAIL anyway -- so it never actually bought the tolerance it looked like.
    var listener = try addr.listen(io, .{ .reuse_address = true });
    defer listener.socket.close(io);

    var cue: ReadCueIo = .init(io);
    // `timeout_ms = 0`: unbounded, so `tcpExchange` calls `tcpExchangeInner`
    // directly. With the default, `bounded` wraps it and answers a cancel
    // with its OWN `Canceled`. Measured: the length read's arm mutated to
    // `return error.NetworkFailed` stayed green, so the test named for the
    // read was guarding `bounded` instead.
    var r = Resolver.init(cue.io(), testing.allocator, .{
        .port = listener.socket.address.ip4.port,
        .transport = .tcp,
        .timeout_ms = 0,
    });
    defer r.deinit();

    var packet = [_]u8{ 0, 1, 2, 3 };
    var fut = try io.concurrent(Resolver.tcpExchange, .{ &r, netaddr.parseIp("127.0.0.1").?, &packet });
    // Cancel inside read #1, the length read. The connect lands in the
    // listener's backlog and the query in the kernel's send buffer, so
    // nothing else ever parks.
    const reached = ReadCueIo.awaitReads(io, 1);
    const result = fut.cancel(io);
    try testing.expect(reached);
    try testing.expectError(error.Canceled, result);
}

// ── which rcodes move on to the next server: glibc's, end to end ────────────

/// One of three UDP stubs on 127.0.0.1-3 sharing a port: answers every query
/// with `rcode` and no records, or, when `rcode` is null, A 192.0.2.1. Each
/// datagram it serves appends its own number (1-3) to the shared `log`.
const RcodeStub = struct {
    io: std.Io,
    sock: net.Socket,
    number: u8,
    rcode: ?u4,
    log: *RcodeLog,

    fn run(st: *RcodeStub) void {
        st.serve() catch |err| std.debug.print("RcodeStub: {t}\n", .{err});
    }

    fn serve(st: *RcodeStub) !void {
        var rbuf: [message.max_query_len]u8 = undefined;
        while (true) {
            const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(400), .clock = .awake } };
            const incoming = st.sock.receiveTimeout(st.io, &rbuf, t.toDeadline(st.io)) catch |err| switch (err) {
                error.Timeout => return,
                else => |e| return e,
            };
            const q = incoming.data;
            const question = q[message.header_len..][0..EchoStub.questionLen(q[message.header_len..])];
            st.log.add(st.number);
            var out: [512]u8 = undefined;
            const resp = if (st.rcode) |rc|
                stubResponse(&out, q, 0x8180 | @as(u16, rc), question, "", 0)
            else
                stubResponse(&out, q, 0x8180, question, EchoStub.a_honest, 1);
            try st.sock.send(st.io, &incoming.from, resp);
        }
    }
};

/// R6 stub: answers A (192.0.2.1) and AAAA (2001:db8::1) for whatever name
/// it is asked, logging the qtypes. With `hold_ms`, a query waits up to 100 ms
/// for a second one to arrive and both are answered `hold_ms` after the first
/// arrived: parallel A+AAAA then take ~hold_ms, sequential ~2 x hold_ms.
const FamilyStub = struct {
    io: std.Io,
    sock: net.Socket,
    hold_ms: u32 = 0,
    types: [8]u16 = @splat(0),
    n: usize = 0,

    fn run(st: *FamilyStub) void {
        st.serve() catch |err| std.debug.print("FamilyStub: {t}\n", .{err});
    }

    fn serve(st: *FamilyStub) !void {
        var bufs: [2][message.max_query_len]u8 = undefined;
        while (true) {
            const idle: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(600), .clock = .awake } };
            const q1 = st.sock.receiveTimeout(st.io, &bufs[0], idle.toDeadline(st.io)) catch |err| switch (err) {
                error.Timeout => return,
                else => |e| return e,
            };
            const t0 = std.Io.Clock.Timestamp.now(st.io, .awake);
            var pending: [2]net.IncomingMessage = .{ q1, undefined };
            var count: usize = 1;
            if (st.hold_ms > 0) {
                const wait: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
                if (st.sock.receiveTimeout(st.io, &bufs[1], wait.toDeadline(st.io))) |q2| {
                    pending[1] = q2;
                    count = 2;
                } else |_| {}
                const left = @as(i64, st.hold_ms) - t0.durationTo(std.Io.Clock.Timestamp.now(st.io, .awake)).raw.toMilliseconds();
                if (left > 0) try std.Io.Clock.Duration.sleep(.{ .raw = .fromMilliseconds(left), .clock = .awake }, st.io);
            }
            for (pending[0..count]) |inc| try st.answer(inc);
        }
    }

    fn answer(st: *FamilyStub, inc: net.IncomingMessage) !void {
        const q = inc.data;
        const qlen = EchoStub.questionLen(q[message.header_len..]);
        const question = q[message.header_len..][0..qlen];
        const ty = std.mem.readInt(u16, question[qlen - 4 ..][0..2], .big);
        if (st.n < st.types.len) st.types[st.n] = ty;
        st.n += 1;
        const rr_a = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\xc0\x00\x02\x01";
        const rr_aaaa = "\xc0\x0c" ++ "\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10" ++ "\x20\x01\x0d\xb8" ++ "\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01";
        var out: [512]u8 = undefined;
        const resp = stubResponse(&out, q, 0x8180, question, if (ty == 28) rr_aaaa else rr_a, 1);
        try st.sock.send(st.io, &inc.from, resp);
    }
};

fn familyResolver(io: std.Io, gpa: std.mem.Allocator, stub: *FamilyStub, extra: Options) Resolver {
    var o = extra;
    o.servers = &loopback_servers;
    o.port = stub.sock.address.getPort();
    o.timeout_ms = 1500;
    o.attempts = 1;
    o.use_hosts = false;
    o.use_search = false;
    return Resolver.init(io, gpa, o);
}

test "family: .v4 sends no AAAA query, .v6 no A; a literal of the other family is no answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: FamilyStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}) };
    defer stub.sock.close(io);
    var fut = try io.concurrent(FamilyStub.run, .{&stub});
    defer fut.await(io);

    var r4 = familyResolver(io, testing.allocator, &stub, .{ .family = .v4 });
    defer r4.deinit();
    var a = try r4.lookupIp("example.com.");
    defer a.deinit();
    try testing.expectEqual(@as(usize, 1), a.items.len);
    try testing.expect(a.items[0] == .v4);
    var r6 = familyResolver(io, testing.allocator, &stub, .{ .family = .v6 });
    defer r6.deinit();
    var b = try r6.lookupIp("example.com.");
    defer b.deinit();
    try testing.expectEqual(@as(usize, 1), b.items.len);
    try testing.expect(b.items[0] == .v6);
    var lit = try r6.lookupIp("192.0.2.7");
    defer lit.deinit();
    try testing.expectEqual(@as(usize, 0), lit.items.len);
    try testing.expectEqual(Status.nodata, lit.status);
    try testing.expectEqualSlices(u16, &.{ 1, 28 }, stub.types[0..2]); // one A, then one AAAA, nothing else
    try testing.expectEqual(@as(usize, 2), stub.n);
}

test "parallel_families: A and AAAA leave together (~1 x the server's delay), sequential takes ~2 x; works over a non-thread-safe gpa" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: FamilyStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}), .hold_ms = 300 };
    defer stub.sock.close(io);
    var fut = try io.concurrent(FamilyStub.run, .{&stub});
    defer fut.await(io);

    // An arena is not thread-safe: the two concurrent queries must not race on it.
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    var rp = familyResolver(io, arena.allocator(), &stub, .{});
    defer rp.deinit();
    const t0 = std.Io.Clock.Timestamp.now(io, .awake);
    const both = try rp.lookupIp("example.com.");
    const par_ms = t0.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds();
    try testing.expectEqual(@as(usize, 2), both.items.len);
    try testing.expect(!both.partial);

    var rs = familyResolver(io, testing.allocator, &stub, .{ .parallel_families = false });
    defer rs.deinit();
    const t1 = std.Io.Clock.Timestamp.now(io, .awake);
    var seq = try rs.lookupIp("example.com.");
    defer seq.deinit();
    const seq_ms = t1.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.toMilliseconds();
    try testing.expectEqual(@as(usize, 2), seq.items.len);
    if (!(par_ms < 500 and seq_ms >= 550)) {
        std.debug.print("parallel {d} ms, sequential {d} ms\n", .{ par_ms, seq_ms });
        return error.NotParallel;
    }
}

test "resolv.conf: no-aaaa asks A only, single-request goes sequential, rotate starts at the next server" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var log: RcodeLog = .{};
    var stubs = bindRcodeStubs(io, @splat(null), &log) orelse
        return testkit.loopbackSkip("127.0.0.1-3 not bindable on one port", .{});
    defer for (stubs) |st| st.sock.close(io);
    var futs: [3]std.Io.Future(void) = undefined;
    for (&futs, &stubs) |*f, *st| f.* = try io.concurrent(RcodeStub.run, .{st});
    defer for (&futs) |*f| f.await(io);

    try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = "nameserver 127.0.0.1\nnameserver 127.0.0.2\nnameserver 127.0.0.3\noptions rotate no-aaaa single-request\n" });
    var pbuf: [256]u8 = undefined;
    const path = try std.mem.print(&pbuf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    var r = Resolver.init(io, testing.allocator, .{ .resolv_conf_path = path, .port = stubs[0].sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false });
    defer r.deinit();
    for (0..3) |_| {
        var m = try r.query("probe.example.", .a);
        m.deinit();
    }
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, log.slice()); // rotate: each query starts at the next server
    try testing.expectEqual(Family.v4, r.effectiveFamily()); // no-aaaa
    try testing.expect(!r.parallelFamilies()); // single-request
    var ips = try r.lookupIp("probe.example.");
    defer ips.deinit();
    try testing.expectEqual(@as(usize, 4), log.slice().len); // one query (A) for lookupIp, no AAAA
}

test "review X: the parallel path on a fresh Resolver loads resolv.conf ONCE (no leaked copy), and no-aaaa counts on the first lookup" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: FamilyStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}) };
    defer stub.sock.close(io);
    var fut = try io.concurrent(FamilyStub.run, .{&stub});
    defer fut.await(io);

    var pbuf: [256]u8 = undefined;
    try tmp.dir.writeFile(io, .{ .sub_path = "a.conf", .data = "nameserver 127.0.0.1\n" });
    const plain = try std.mem.print(&pbuf, ".zig-cache/tmp/{s}/a.conf", .{&tmp.sub_path});
    // testing.allocator: a second, never-freed resolv.conf text (the copy's) fails the test.
    var r = Resolver.init(io, testing.allocator, .{ .resolv_conf_path = plain, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var both = try r.lookupIp("example.com.");
    defer both.deinit();
    try testing.expectEqual(@as(usize, 2), both.items.len);

    var p2: [256]u8 = undefined;
    try tmp.dir.writeFile(io, .{ .sub_path = "b.conf", .data = "nameserver 127.0.0.1\noptions no-aaaa\n" });
    const noaaaa = try std.mem.print(&p2, ".zig-cache/tmp/{s}/b.conf", .{&tmp.sub_path});
    var r4 = Resolver.init(io, testing.allocator, .{ .resolv_conf_path = noaaaa, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r4.deinit();
    var v4 = try r4.lookupIp("example.com.");
    defer v4.deinit();
    try testing.expectEqual(@as(usize, 1), v4.items.len); // first lookup already honours no-aaaa
    try testing.expect(v4.items[0] == .v4);
}

test "review X: a null MX (RFC 7505, exchange \".\") is no mail host" {
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const null_mx: message.Record = .{ .name = "example.com", .ty = .mx, .class = .in, .ttl = 60, .data = .{ .mx = .{ .preference = 0, .exchange = "" } } };
    try testing.expect((try mxItem(arena.allocator(), &null_mx)) == null);
    const real: message.Record = .{ .name = "example.com", .ty = .mx, .class = .in, .ttl = 60, .data = .{ .mx = .{ .preference = 10, .exchange = "mail.example.com" } } };
    try testing.expectEqualStrings("mail.example.com", (try mxItem(arena.allocator(), &real)).?.host);
}

const RcodeLog = struct {
    numbers: [16]u8 = @splat(0),
    len: std.atomic.Value(usize) = .init(0),

    fn add(l: *RcodeLog, n: u8) void {
        const i = l.len.fetchAdd(1, .monotonic);
        if (i < l.numbers.len) l.numbers[i] = n;
    }

    fn slice(l: *RcodeLog) []const u8 {
        return l.numbers[0..@min(l.len.load(.monotonic), l.numbers.len)];
    }
};

const rcode_servers = [_]netaddr.Ip{
    .{ .v4 = .{ 127, 0, 0, 1 } }, .{ .v4 = .{ 127, 0, 0, 2 } }, .{ .v4 = .{ 127, 0, 0, 3 } },
};

/// Three stubs answering `rcodes[i]` (null: an answer) on 127.0.0.1-3 at one
/// port. Null when the loopback addresses cannot be bound on one port.
fn bindRcodeStubs(io: std.Io, rcodes: [3]?u4, log: *RcodeLog) ?[3]RcodeStub {
    var stubs: [3]RcodeStub = undefined;
    var port: u16 = 0;
    for (0..3) |i| {
        const addr: net.IpAddress = .{ .ip4 = .{ .bytes = rcode_servers[i].v4, .port = port } };
        const sock = addr.bind(io, .{ .mode = .dgram }) catch {
            for (stubs[0..i]) |st| st.sock.close(io);
            return null;
        };
        if (i == 0) port = sock.address.getPort();
        stubs[i] = .{ .io = io, .sock = sock, .number = @intCast(i + 1), .rcode = rcodes[i], .log = log };
    }
    return stubs;
}

test "query: the servers asked per rcode are the ones glibc asked (SERVFAIL, NOTIMP, REFUSED move on)" {
    // `testdata/config_oracle.zig` `rcodes`: glibc 2.43 over three servers
    // with its default two attempts, every server answering one rcode. The
    // same three servers here, as stubs, and the Resolver itself. Before this
    // test `query` returned the first server's SERVFAIL or REFUSED as the
    // answer, so one refusing nameserver failed every lookup getaddrinfo
    // still resolved.
    const rec = @import("testdata/config_oracle.zig");
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    try testing.expectEqualStrings("nameserver 127.0.0.1\nnameserver 127.0.0.2\nnameserver 127.0.0.3\n", rec.rcodes_text);
    for (rec.rcodes) |fx| {
        var log: RcodeLog = .{};
        var stubs = bindRcodeStubs(io, @splat(fx.rcode), &log) orelse
            return testkit.loopbackSkip("127.0.0.1-3 not bindable on one port", .{});
        defer for (stubs) |st| st.sock.close(io);
        var futs: [3]std.Io.Future(void) = undefined;
        for (&futs, &stubs) |*f, *st| f.* = try io.concurrent(RcodeStub.run, .{st});
        // `edns_udp_size = null`: glibc's default (no `options edns0`) sends
        // no OPT, so it never meets the RFC 6891 §7 FORMERR fallback that an
        // EDNS query would trigger here (tested on its own with EdnsStub).
        var r = Resolver.init(io, testing.allocator, .{ .servers = &rcode_servers, .port = stubs[0].sock.address.getPort(), .timeout_ms = 1500, .attempts = 2, .use_hosts = false, .use_search = false, .edns_udp_size = null });
        defer r.deinit();
        const res = r.query("probe.example.", .a);
        for (&futs) |*f| f.await(io);
        var msg = try res;
        defer msg.deinit();
        // The reply handed back is the last one, whatever its rcode.
        try testing.expectEqual(@as(u12, fx.rcode), @backingInt(msg.rcode()));
        try testing.expectEqual(fx.tried.len, log.slice().len);
        for (fx.tried, log.slice()) |want, n| {
            var buf: [16]u8 = undefined;
            const got = try std.mem.print(&buf, "127.0.0.{d}", .{n});
            testing.expectEqualStrings(want, got) catch |e| {
                std.debug.print("rcode {d}: glibc asked {s}, ours {s}\n", .{ fx.rcode, want, got });
                return e;
            };
        }
    }
}

test "query: a refusing first server is skipped and the second server's answer returned" {
    // The everyday case behind the rule: the first nameserver refuses (a
    // resolver that serves only its own network), the second answers. The
    // refused reply is freed on the way (testing.allocator would see it).
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const refused: u4 = @intCast(@backingInt(message.Rcode.refused));
    var log: RcodeLog = .{};
    var stubs = bindRcodeStubs(io, .{ refused, null, null }, &log) orelse
        return testkit.loopbackSkip("127.0.0.1-3 not bindable on one port", .{});
    defer for (stubs) |st| st.sock.close(io);
    var futs: [3]std.Io.Future(void) = undefined;
    for (&futs, &stubs) |*f, *st| f.* = try io.concurrent(RcodeStub.run, .{st});
    var r = Resolver.init(io, testing.allocator, .{ .servers = &rcode_servers, .port = stubs[0].sock.address.getPort(), .timeout_ms = 1500, .attempts = 2, .use_hosts = false, .use_search = false });
    defer r.deinit();
    const res = r.query("example.com", .a);
    for (&futs) |*f| f.await(io);
    var msg = try res;
    defer msg.deinit();
    try expectOnlyHonestA(&msg);
    try testing.expectEqualSlices(u8, &.{ 1, 2 }, log.slice());
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

test "query: bogus datagrams with the right id (QR clear, another question, undecodable) are dropped, the genuine reply still wins (sweep REV-dns-4)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var stub = bindEchoStub(io, .bogus_same_id_first, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.query("example.com", .a);
    fut.await(io);
    var msg = try res;
    defer msg.deinit();
    try expectOnlyHonestA(&msg);
}

test "resolve: a search entry that makes a bad name is skipped, not fatal (sweep REV-dns-3)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = 1, .transport = .tcp, .timeout_ms = 1000, .attempts = 1, .use_hosts = false });
    defer r.deinit();
    var conf: config.ResolvConf = .{};
    conf.search_buf[0] = "a..b"; // empty label: "host.a..b" is a BadName
    conf.nsearch = 1;
    r.conf = conf;
    // The bare name still gets asked: the failure is the network's (nothing
    // listens on port 1), not the search entry's BadName.
    try testing.expect(if (r.resolve("host", .a)) |m| blk: {
        var mm = m;
        mm.deinit();
        break :blk false;
    } else |err| err != error.BadName);
    // Nothing valid at all: the name error is still the answer.
    try testing.expectError(error.BadName, r.resolve("x..y", .a));
}

test "max_doh_response is the largest DNS message, 65535 bytes (sweep REV-dns-1)" {
    try testing.expectEqual(@as(usize, 65535), max_doh_response);
}

test "exchange: a datagram with the right id but QR clear is dropped, the genuine reply is returned (sweep audit GV-A1)" {
    // `query` would reject the QR-clear datagram in `decodeResponse` anyway;
    // `exchange` (used by dns update) has no question check, so the QR test in
    // `udpExchange` is its only defence against this forged datagram.
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var stub = bindEchoStub(io, .qr_clear_first, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var qbuf: [message.max_query_len]u8 = undefined;
    const packet = try r.encodeChecked(&qbuf, "example.com", .a, 0x4242);
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.exchange(loopback_servers[0], packet);
    fut.await(io);
    const raw = try res;
    defer testing.allocator.free(raw);
    try testing.expect(raw[2] & 0x80 != 0);
    var msg = try message.decode(testing.allocator, raw);
    defer msg.deinit();
    try expectOnlyHonestA(&msg);
}

/// A plain-HTTP loopback "DoH server" that answers each request with 200 and
/// a body of `lens[i]` zero bytes.
const HttpBody = struct {
    io: std.Io,
    server: net.Server,
    lens: []const usize,

    fn run(st: *HttpBody) void {
        st.serve() catch |err| std.debug.print("HttpBody: {t}\n", .{err});
    }

    fn serve(st: *HttpBody) !void {
        for (st.lens) |len| {
            const stream = try st.server.accept(st.io);
            defer stream.close(st.io);
            var rbuf: [4096]u8 = undefined;
            var sr = stream.reader(st.io, &rbuf);
            const in = &sr.interface;
            var body_len: usize = 0;
            while (true) {
                const line = try in.takeDelimiterInclusive('\n');
                if (std.mem.eql(u8, line, "\r\n")) break;
                const key = "content-length:";
                if (std.ascii.startsWithIgnoreCase(line, key))
                    body_len = try std.fmt.parseInt(usize, std.mem.trim(u8, line[key.len..], " \t\r\n"), 10);
            }
            try in.discardAll(body_len);
            var wbuf: [4096]u8 = undefined;
            var sw = stream.writer(st.io, &wbuf);
            try sw.interface.print("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n", .{len});
            var zeros: [1024]u8 = @splat(0);
            var left = len;
            while (left > 0) {
                const n = @min(left, zeros.len);
                try sw.interface.writeAll(zeros[0..n]);
                left -= n;
            }
            try sw.interface.flush();
        }
    }
};

test "DoH: a response body over 65535 bytes is DohFailed on both paths, one of exactly 65535 is read (sweep audit GV-A2)" {
    if (!doh_enabled) return error.SkipZigTest; // the refusal has its own test
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    const lens = [_]usize{ 65_536, 65_536, 65_535, 65_535 };
    var stub: HttpBody = .{
        .io = io,
        .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}),
        .lens = &lens,
    };
    defer stub.server.socket.close(io);
    var url_buf: [64]u8 = undefined;
    const url = try std.mem.print(&url_buf, "http://127.0.0.1:{d}/dns-query", .{stub.server.socket.address.getPort()});
    var r = Resolver.init(io, testing.allocator, .{ .doh_url = url, .timeout_ms = 5000, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var fut = try io.concurrent(HttpBody.run, .{&stub});
    const wire_big = r.query("example.com", .a);
    const json_big = r.queryJson("example.com", .a);
    const wire_ok = r.query("example.com", .a);
    const json_ok = r.queryJson("example.com", .a);
    fut.await(io);
    if (wire_big) |m| {
        var msg = m;
        msg.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.DohFailed, err);
    if (json_big) |a| {
        var ans = a;
        ans.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.DohFailed, err);
    // Exactly at the cap the body is read, then found to be no DNS message.
    if (wire_ok) |m| {
        var msg = m;
        msg.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.MalformedResponse, err);
    if (json_ok) |a| {
        var ans = a;
        ans.deinit();
        return error.TestUnexpectedResult;
    } else |err| try testing.expectEqual(error.MalformedResponse, err);
}

test "query: a bare TC reply (header only, no question) goes to TCP, it is not dropped as undecodable (sweep audit GV-A7)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var silent: SilentTcp = .{ .io = io, .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}) };
    defer silent.server.socket.close(io);
    const port = silent.server.socket.address.ip4.port;
    const udp_addr: net.IpAddress = .{ .ip4 = .loopback(port) };
    const udp_sock = udp_addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    var stub: UdpStub = .{ .io = io, .sock = udp_sock, .script = .truncated_bare };
    defer stub.sock.close(io);

    var tcp_fut = try io.concurrent(SilentTcp.run, .{&silent});
    var udp_fut = try io.concurrent(UdpStub.run, .{&stub});

    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .port = port,
        .timeout_ms = 300,
        .attempts = 1,
        .use_search = false,
        .use_hosts = false,
    });
    defer r.deinit();
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    udp_fut.await(io);
    // Bounded wait for the accept to be recorded; without a TCP attempt the
    // acceptor never returns, so it is cancelled rather than awaited.
    io.futexWaitTimeout(u32, &silent.accepted.raw, 0, .{ .duration = .{ .raw = .fromMilliseconds(2000), .clock = .awake } }) catch {};
    silent.stop.store(1, .release);
    io.futexWake(u32, &silent.stop.raw, 1);
    tcp_fut.cancel(io);
    // The TCP connection was made: the bare TC reply was not discarded.
    try testing.expectEqual(@as(u32, 1), silent.accepted.load(.acquire));
}

test "query: an allocation failure at any point is OutOfMemory, never a swallowed datagram or a Timeout (sweep audit GV-A6)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var succeeded = false;
    var fail_index: usize = 0;
    while (fail_index < 300) : (fail_index += 1) {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var stub = bindEchoStub(io, .a_only, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer stub.sock.close(io);
        stub.idle_ms = 300;
        var r = Resolver.init(io, failing.allocator(), .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false });
        defer r.deinit();
        var fut = try io.concurrent(EchoStub.run, .{&stub});
        const res = r.query("example.com", .a);
        fut.await(io);
        if (res) |m| {
            var msg = m;
            msg.deinit();
            succeeded = true;
            break;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    try testing.expect(succeeded);
}

// ── typed lookups: tests (R5 / G2) ───────────────────────────────────────────

/// Raw wire bytes of an answer section, built record by record.
const WireBuf = struct {
    bytes: [1024]u8 = undefined,
    len: usize = 0,
    count: u16 = 0,

    fn put(b: *WireBuf, data: []const u8) void {
        @memcpy(b.bytes[b.len..][0..data.len], data);
        b.len += data.len;
    }

    fn putInt(b: *WireBuf, comptime T: type, v: T) void {
        var tmp: [@sizeOf(T)]u8 = undefined;
        std.mem.writeInt(T, &tmp, v, .big);
        b.put(&tmp);
    }

    fn putName(b: *WireBuf, n: []const u8) void {
        var it = std.mem.splitScalar(u8, n, '.');
        while (it.next()) |l| {
            if (l.len == 0) continue;
            b.putInt(u8, @intCast(l.len));
            b.put(l);
        }
        b.putInt(u8, 0);
    }

    fn rr(b: *WireBuf, owner: []const u8, ty: message.Type, ttl: u32, rd: *const WireBuf) void {
        b.putName(owner);
        b.putInt(u16, @backingInt(ty));
        b.putInt(u16, 1); // IN
        b.putInt(u32, ttl);
        b.putInt(u16, @intCast(rd.len));
        b.put(rd.bytes[0..rd.len]);
        b.count += 1;
    }

    fn mxRr(b: *WireBuf, owner: []const u8, ttl: u32, pref: u16, host: []const u8) void {
        var rd: WireBuf = .{};
        rd.putInt(u16, pref);
        rd.putName(host);
        b.rr(owner, .mx, ttl, &rd);
    }

    fn nameRr(b: *WireBuf, owner: []const u8, ty: message.Type, ttl: u32, target: []const u8) void {
        var rd: WireBuf = .{};
        rd.putName(target);
        b.rr(owner, ty, ttl, &rd);
    }

    fn txtRr(b: *WireBuf, owner: []const u8, ttl: u32, strings: []const []const u8) void {
        var rd: WireBuf = .{};
        for (strings) |s| {
            rd.putInt(u8, @intCast(s.len));
            rd.put(s);
        }
        b.rr(owner, .txt, ttl, &rd);
    }

    fn srvRr(b: *WireBuf, owner: []const u8, ttl: u32, priority: u16, weight: u16, port: u16, target: []const u8) void {
        var rd: WireBuf = .{};
        rd.putInt(u16, priority);
        rd.putInt(u16, weight);
        rd.putInt(u16, port);
        rd.putName(target);
        b.rr(owner, .srv, ttl, &rd);
    }

    fn aRr(b: *WireBuf, owner: []const u8, ttl: u32, addr: [4]u8) void {
        var rd: WireBuf = .{};
        rd.put(&addr);
        b.rr(owner, .a, ttl, &rd);
    }

    fn aaaaRr(b: *WireBuf, owner: []const u8, ttl: u32, addr: [16]u8) void {
        var rd: WireBuf = .{};
        rd.put(&addr);
        b.rr(owner, .aaaa, ttl, &rd);
    }

    fn soaRr(b: *WireBuf, owner: []const u8, ttl: u32, minimum: u32) void {
        var rd: WireBuf = .{};
        rd.putName("ns.example.com");
        rd.putName("admin.example.com");
        for ([_]u32{ 1, 7200, 900, 1209600, minimum }) |v| rd.putInt(u32, v); // serial refresh retry expire minimum
        b.rr(owner, .soa, ttl, &rd);
    }
};

/// Answers every query with the same canned answer (and authority) section,
/// echoing the question it was asked -- in lower case with `fold_question`,
/// as a server that does not preserve the query's case would.
const TypedStub = struct {
    io: std.Io,
    sock: net.Socket,
    flags: u16,
    answers: []const u8,
    ancount: u16,
    max: usize,
    authority: []const u8 = "",
    nscount: u16 = 0,
    /// Header flags for an AAAA question, when they differ from `flags`.
    aaaa_flags: ?u16 = null,
    fold_question: bool = false,
    idle_ms: i64 = 3000,
    served: usize = 0,
    /// The question section of the last query, as it arrived.
    last_question: [message.max_query_len]u8 = undefined,
    last_question_len: usize = 0,

    fn run(st: *TypedStub) void {
        while (st.served < st.max) st.serveOne() catch return;
    }

    fn serveOne(st: *TypedStub) !void {
        var rbuf: [message.max_query_len]u8 = undefined;
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(st.idle_ms), .clock = .awake } };
        const incoming = try st.sock.receiveTimeout(st.io, &rbuf, t.toDeadline(st.io));
        const q = incoming.data;
        var p: usize = 12;
        while (p < q.len and q[p] != 0) p += @as(usize, q[p]) + 1;
        p += 5; // root label, type, class
        if (p > q.len) return error.BadQuery;
        const question = q[12..p];
        const is_aaaa = std.mem.readInt(u16, question[question.len - 4 ..][0..2], .big) == @backingInt(message.Type.aaaa);
        const flags = if (is_aaaa) st.aaaa_flags orelse st.flags else st.flags;
        @memcpy(st.last_question[0..question.len], question);
        st.last_question_len = question.len;
        if (st.fold_question) for (question) |*c| {
            c.* = std.ascii.toLower(c.*);
        };
        var out: [2048]u8 = undefined;
        const resp = stubResponseAuth(&out, q, flags, question, st.answers, st.ancount, st.authority, st.nscount);
        // Counted before the reply leaves: a test reads `served` as soon as it has the reply.
        st.served += 1;
        try st.sock.send(st.io, &incoming.from, resp);
    }
};

const TypedRig = struct {
    stub: TypedStub,
    r: Resolver,

    /// The SOA (`soa_ttl`, `minimum`) every reply also carries in its
    /// authority section.
    fn withSoa(rg: *TypedRig, auth: *WireBuf, soa_ttl: u32, minimum: u32) void {
        auth.soaRr("example.com", soa_ttl, minimum);
        rg.stub.authority = auth.bytes[0..auth.len];
        rg.stub.nscount = auth.count;
    }

    fn init(io: std.Io, r_io: std.Io, gpa: std.mem.Allocator, wb: *const WireBuf, flags: u16, max: usize) !TypedRig {
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const sock = try addr.bind(io, .{ .mode = .dgram });
        return .{
            .stub = .{ .io = io, .sock = sock, .flags = flags, .answers = wb.bytes[0..wb.len], .ancount = wb.count, .max = max },
            .r = Resolver.init(r_io, gpa, .{ .servers = &loopback_servers, .port = sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false }),
        };
    }
};

/// `below` from a seeded PRNG, for the pure ordering helpers.
const PrngBelow = struct {
    p: *std.Random.DefaultPrng,
    fn below(self: PrngBelow, n: u64) u64 {
        return self.p.random().uintLessThan(u64, n);
    }
};

fn expectStrings(want: []const []const u8, got: []const []const u8) !void {
    try testing.expectEqual(want.len, got.len);
    for (want, got) |w, g| try testing.expectEqualStrings(w, g);
}

test "lookupMx: sorted by preference, off-owner MX ignored, TTL from the used records" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const seq: SeqRandomIo = .init(io);
    var wb: WireBuf = .{};
    wb.mxRr("example.com", 300, 20, "mx2.example.com");
    wb.mxRr("example.com", 60, 10, "mx1.example.com");
    wb.mxRr("victim.test", 5, 0, "evil.test"); // out of bailiwick for the question
    wb.mxRr("example.com", 120, 10, "mx1b.example.com");
    var rg = TypedRig.init(io, seq.io(), testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupMx("example.com");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    try testing.expectEqual(@as(usize, 3), lk.items.len);
    try testing.expectEqual(@as(u16, 10), lk.items[0].preference);
    try testing.expectEqual(@as(u16, 10), lk.items[1].preference);
    try testing.expectEqual(@as(u16, 20), lk.items[2].preference);
    try testing.expectEqualStrings("mx2.example.com", lk.items[2].host);
    const first_two_ok = (std.mem.eql(u8, lk.items[0].host, "mx1.example.com") and std.mem.eql(u8, lk.items[1].host, "mx1b.example.com")) or
        (std.mem.eql(u8, lk.items[0].host, "mx1b.example.com") and std.mem.eql(u8, lk.items[1].host, "mx1.example.com"));
    try testing.expect(first_two_ok);
    try testing.expectEqual(@as(?u32, 60), lk.ttl_s);
}

test "orderMx: ascending preference; equal preferences come out in both orders" {
    var seen_ab = false;
    var seen_ba = false;
    for (0..64) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var items = [_]Mx{
            .{ .preference = 10, .host = "a" },
            .{ .preference = 10, .host = "b" },
            .{ .preference = 5, .host = "c" },
            .{ .preference = 30, .host = "d" },
        };
        orderMx(&items, PrngBelow{ .p = &prng });
        try testing.expectEqualStrings("c", items[0].host);
        try testing.expectEqualStrings("d", items[3].host);
        if (std.mem.eql(u8, items[1].host, "a")) seen_ab = true else seen_ba = true;
    }
    try testing.expect(seen_ab and seen_ba);
    var prng = std.Random.DefaultPrng.init(1);
    orderMx(&.{}, PrngBelow{ .p = &prng });
    var one = [_]Mx{.{ .preference = 1, .host = "x" }};
    orderMx(&one, PrngBelow{ .p = &prng });
    try testing.expectEqualStrings("x", one[0].host);
}

test "lookupTxt: the strings of one record are joined, one result per record" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.txtRr("example.com", 100, &.{ "v=spf1 ", "include:x.test", "" });
    wb.txtRr("example.com", 90, &.{"second"});
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupTxt("example.com");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    try expectStrings(&.{ "v=spf1 include:x.test", "second" }, lk.items);
    try testing.expectEqual(@as(?u32, 90), lk.ttl_s);
}

test "lookupNs: the name servers of the name" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.nameRr("example.com", .ns, 3600, "ns1.example.com");
    wb.nameRr("example.com", .ns, 3600, "ns2.example.net");
    wb.nameRr("other.test", .ns, 1, "ns.other.test");
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupNs("example.com");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    try expectStrings(&.{ "ns1.example.com", "ns2.example.net" }, lk.items);
    try testing.expectEqual(@as(?u32, 3600), lk.ttl_s);
}

fn cnameChainLookup(io: std.Io, hops: usize, last_buf: *[64]u8) ![]const u8 {
    // n0.example.com -> n1.example.com -> ... -> n<hops>.example.com (+ an A on the last).
    var wb: WireBuf = .{};
    var a: [32]u8 = undefined;
    var b: [32]u8 = undefined;
    for (0..hops) |i| {
        const from = std.fmt.bufPrint(&a, "n{d}.example.com", .{i}) catch unreachable;
        const to = std.fmt.bufPrint(&b, "n{d}.example.com", .{i + 1}) catch unreachable;
        wb.nameRr(from, .cname, 200 + @as(u32, @intCast(i)), to);
    }
    const end = std.fmt.bufPrint(&b, "n{d}.example.com", .{hops}) catch unreachable;
    wb.aRr(end, 900, .{ 192, 0, 2, 7 });
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupCname("n0.example.com");
    fut.await(io);
    var got = try res;
    defer got.deinit();
    // The items are the aliases in order; `canonical` is the last of them.
    try testing.expectEqual(@min(hops, OwnerChain.max_cname_chain), got.items.len);
    try testing.expectEqual(if (hops == 0) Status.nodata else Status.found, got.status);
    if (got.items.len > 0) try testing.expectEqualStrings(got.items[got.items.len - 1], got.canonical.?);
    // The first CNAME's TTL (200) bounds everything behind it.
    try testing.expectEqual(@as(?u32, if (hops == 0) 900 else 200), got.ttl_s);
    const c = got.canonical.?;
    @memcpy(last_buf[0..c.len], c);
    return last_buf[0..c.len];
}

test "lookupCname: the end of a chain of 3, a chain cut at 8 hops, a name without CNAME" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("n3.example.com", try cnameChainLookup(io, 3, &buf));
    try testing.expectEqualStrings("n8.example.com", try cnameChainLookup(io, 10, &buf));
    try testing.expectEqualStrings("n0.example.com", try cnameChainLookup(io, 0, &buf));
}

test "typed lookups: SERVFAIL and FORMERR are ServerFailed, NXDOMAIN is an empty set" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const wb: WireBuf = .{};
    // SERVFAIL; FORMERR (asked again without EDNS, FORMERR again: final).
    for ([_]u16{ 0x8182, 0x8181 }) |flags| {
        var rg = TypedRig.init(io, io, testing.allocator, &wb, flags, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        rg.stub.idle_ms = 500;
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupMx("example.com");
        fut.await(io);
        try testing.expectError(error.ServerFailed, res);
    }
    {
        var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8183, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupTxt("example.com");
        fut.await(io);
        var lk = try res;
        defer lk.deinit();
        try testing.expectEqual(@as(usize, 0), lk.items.len);
        try testing.expectEqual(Status.nxdomain, lk.status);
        try testing.expectEqual(@as(?u32, null), lk.ttl_s); // no SOA to go by
        try testing.expectEqualStrings("example.com", lk.canonical.?);
    }
}

const ptr_test_ip: netaddr.Ip = .{ .v4 = .{ 192, 0, 2, 1 } };
const ptr_test_rev = "1.2.0.192.in-addr.arpa";

/// The fields every high-level result shares, as a test expects them.
const Shape = struct {
    status: Status,
    ttl_s: ?u32,
    canonical: ?[]const u8,
    authenticated: bool = false,
    items: usize,
};

fn expectShape(comptime T: type, want: Shape, got: *const Lookup(T)) !void {
    errdefer std.debug.print("want {any}\ngot  status={t} ttl={?d} canonical={?s} ad={} items={d}\n", .{ want, got.status, got.ttl_s, got.canonical, got.authenticated, got.items.len });
    try testing.expectEqual(want.status, got.status);
    try testing.expectEqual(want.ttl_s, got.ttl_s);
    try testing.expectEqual(want.authenticated, got.authenticated);
    try testing.expectEqual(want.items, got.items.len);
    if (want.canonical) |c| try testing.expectEqualStrings(c, got.canonical.?) else try testing.expectEqual(@as(?[]const u8, null), got.canonical);
}

/// A TypedRig whose stub answers with `flags`, plus an SOA (TTL 3600,
/// MINIMUM 50) in the authority section when `soa`.
const RigCase = struct {
    flags: u16,
    soa: bool,
    authentic_data: bool = false,
};

fn rigFor(io: std.Io, wb: *const WireBuf, auth: *WireBuf, c: RigCase, max: usize) !TypedRig {
    var rg = try TypedRig.init(io, io, testing.allocator, wb, c.flags, max);
    if (c.soa) rg.withSoa(auth, 3600, 50);
    rg.r.options.authentic_data = c.authentic_data;
    rg.stub.idle_ms = 1000;
    return rg;
}

test "every high-level lookup: TTL over the CNAME chain, canonical name, status, AD" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // www.example.com CNAME (TTL 100) host.example.com, then a record of each
    // kind owned by host.example.com; one more record off the chain.
    var wb: WireBuf = .{};
    wb.nameRr("www.example.com", .cname, 100, "host.example.com");
    wb.aRr("host.example.com", 300, .{ 192, 0, 2, 1 });
    wb.mxRr("host.example.com", 400, 10, "mx.example.com");
    wb.nameRr("host.example.com", .ns, 500, "ns.example.com");
    wb.txtRr("host.example.com", 600, &.{"v=1"});
    wb.srvRr("host.example.com", 700, 1, 1, 443, "t.example.com");
    wb.aRr("stray.example.com", 5, .{ 203, 0, 113, 66 });
    // AD (0x0020) set by the server: reaches the result only when asked for.
    for ([_]bool{ false, true }) |ad| {
        const c: RigCase = .{ .flags = 0x81a0, .soa = true, .authentic_data = ad };
        var auth: WireBuf = .{};
        {
            // A found (300, bounded by the CNAME's 100); AAAA NODATA, whose
            // negative TTL min(3600, 50) = 50 bounds the pair.
            var rg = rigFor(io, &wb, &auth, c, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            defer rg.stub.sock.close(io);
            defer rg.r.deinit();
            rg.r.options.parallel_families = false;
            var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
            const res = rg.r.lookupIp("www.example.com");
            fut.await(io);
            var lk = try res;
            defer lk.deinit();
            try expectShape(netaddr.Ip, .{ .status = .found, .ttl_s = 50, .canonical = "host.example.com", .authenticated = ad, .items = 1 }, &lk);
            try testing.expect(!lk.partial);
            var copy = try lk.clone(testing.allocator);
            defer copy.deinit();
            try testing.expect(copy.items[0].eql(lk.items[0]));
        }
        inline for (.{ .mx, .ns, .txt, .srv }) |kind| {
            var rg = rigFor(io, &wb, &auth, c, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            defer rg.stub.sock.close(io);
            defer rg.r.deinit();
            var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
            const res = if (kind == .mx)
                rg.r.lookupMx("www.example.com")
            else if (kind == .ns)
                rg.r.lookupNs("www.example.com")
            else if (kind == .txt)
                rg.r.lookupTxt("www.example.com")
            else
                rg.r.lookupSrv("", "", "www.example.com");
            var lk = res catch |err| {
                fut.await(io);
                return err;
            };
            fut.await(io);
            defer lk.deinit();
            // Every record kind has its own TTL above 100: the CNAME bounds it.
            const T = @typeInfo(@TypeOf(lk.items)).pointer.child;
            const want: Shape = .{ .status = .found, .ttl_s = 100, .canonical = "host.example.com", .authenticated = ad, .items = 1 };
            try expectShape(T, want, &lk);
            var copy = try lk.clone(testing.allocator);
            defer copy.deinit();
            try expectShape(T, want, &copy);
        }
        {
            var rg = rigFor(io, &wb, &auth, c, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            defer rg.stub.sock.close(io);
            defer rg.r.deinit();
            var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
            const res = rg.r.lookupCname("www.example.com");
            fut.await(io);
            var lk = try res;
            defer lk.deinit();
            try expectShape([]const u8, .{ .status = .found, .ttl_s = 100, .canonical = "host.example.com", .authenticated = ad, .items = 1 }, &lk);
        }
    }
}

test "every high-level lookup: NXDOMAIN and NODATA told apart, negative TTL from the SOA (RFC 2308)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const empty: WireBuf = .{};
    const Case = struct { flags: u16, soa: bool, status: Status, ttl: ?u32 };
    const cases = [_]Case{
        .{ .flags = 0x8183, .soa = true, .status = .nxdomain, .ttl = 50 },
        .{ .flags = 0x8180, .soa = true, .status = .nodata, .ttl = 50 },
        .{ .flags = 0x8183, .soa = false, .status = .nxdomain, .ttl = null },
        .{ .flags = 0x8180, .soa = false, .status = .nodata, .ttl = null },
    };
    for (cases) |cs| {
        const c: RigCase = .{ .flags = cs.flags, .soa = cs.soa };
        var auth: WireBuf = .{};
        {
            var rg = rigFor(io, &empty, &auth, c, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            defer rg.stub.sock.close(io);
            defer rg.r.deinit();
            var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
            const res = rg.r.lookupIp("nx.example.com");
            fut.await(io);
            var lk = try res;
            defer lk.deinit();
            try expectShape(netaddr.Ip, .{ .status = cs.status, .ttl_s = cs.ttl, .canonical = "nx.example.com", .items = 0 }, &lk);
        }
        {
            var rg = rigFor(io, &empty, &auth, c, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            defer rg.stub.sock.close(io);
            defer rg.r.deinit();
            var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
            const res = rg.r.reverse(ptr_test_ip);
            fut.await(io);
            var lk = try res;
            defer lk.deinit();
            try expectShape([]const u8, .{ .status = cs.status, .ttl_s = cs.ttl, .canonical = ptr_test_rev, .items = 0 }, &lk);
        }
        inline for (.{ .mx, .cname }) |kind| {
            var rg = rigFor(io, &empty, &auth, c, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
            defer rg.stub.sock.close(io);
            defer rg.r.deinit();
            var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
            var lk = (if (kind == .mx) rg.r.lookupMx("nx.example.com") else rg.r.lookupCname("nx.example.com")) catch |err| {
                fut.await(io);
                return err;
            };
            fut.await(io);
            defer lk.deinit();
            try expectShape(@typeInfo(@TypeOf(lk.items)).pointer.child, .{ .status = cs.status, .ttl_s = cs.ttl, .canonical = "nx.example.com", .items = 0 }, &lk);
        }
    }
}

test "search list: NODATA for one candidate outranks NXDOMAIN for the others (glibc res_search)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const conf_path = try searchConf(io, &tmp, &path_buf);
    // host.s1.test NXDOMAIN, host.s2.test NODATA, host NXDOMAIN.
    var stub = bindEchoStub(io, .nodata_second_only, 3) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .resolv_conf_path = conf_path });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    const res = r.lookupTxt("host");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    try testing.expectEqual(@as(usize, 3), stub.served);
    try testing.expectEqual(Status.nodata, lk.status);
    try testing.expectEqualStrings("host.s2.test", lk.canonical.?); // the candidate that exists
}

test "reverse: the smallest PTR TTL; a PTR for another owner does not count" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.nameRr(ptr_test_rev, .ptr, 300, "a.example.com");
    wb.nameRr(ptr_test_rev, .ptr, 120, "b.example.com");
    wb.nameRr("2.2.0.192.in-addr.arpa", .ptr, 5, "other.example.com"); // not the owner asked
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.reverse(ptr_test_ip);
    fut.await(io);
    var original = try res;
    // `clone` owns everything: the original (and the Resolver) can go first.
    var found = try original.clone(testing.allocator);
    defer found.deinit();
    original.deinit();
    try expectStrings(&.{ "a.example.com", "b.example.com" }, found.items);
    try expectShape([]const u8, .{ .status = .found, .ttl_s = 120, .canonical = ptr_test_rev, .items = 2 }, &found);
    try testing.expect(!found.partial);
}

test "reverse: an RFC 2317 CNAME on the chain bounds the TTL and is the canonical name" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.nameRr(ptr_test_rev, .cname, 60, "1.0-127.2.0.192.in-addr.arpa");
    wb.nameRr("1.0-127.2.0.192.in-addr.arpa", .ptr, 300, "host.example.com");
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.reverse(ptr_test_ip);
    fut.await(io);
    var found = try res;
    defer found.deinit();
    try expectStrings(&.{"host.example.com"}, found.items);
    try expectShape([]const u8, .{ .status = .found, .ttl_s = 60, .canonical = "1.0-127.2.0.192.in-addr.arpa", .items = 1 }, &found);
}

test "/etc/hosts and literals: found, no TTL, no canonical name, not authenticated" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // Answered without a query: the server is a closed port.
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const hosts_path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/hosts", .{&tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = hosts_path, .data = "192.0.2.1 gw.example.com gw\n" });
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = 1, .timeout_ms = 100, .attempts = 1, .use_hosts = true, .hosts_path = hosts_path, .use_search = false, .authentic_data = true });
    defer r.deinit();
    {
        var found = try r.reverse(ptr_test_ip);
        defer found.deinit();
        try expectStrings(&.{"gw.example.com"}, found.items);
        try expectShape([]const u8, .{ .status = .found, .ttl_s = null, .canonical = null, .items = 1 }, &found);
    }
    {
        var found = try r.lookupIp("gw");
        defer found.deinit();
        try expectShape(netaddr.Ip, .{ .status = .found, .ttl_s = null, .canonical = null, .items = 1 }, &found);
    }
    {
        var found = try r.lookupIp("2001:db8::7");
        defer found.deinit();
        try expectShape(netaddr.Ip, .{ .status = .found, .ttl_s = null, .canonical = null, .items = 1 }, &found);
    }
}

test "lookupIp: each family takes its own records; TTL is the smaller set's, AD needs both replies" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // One answer section for both questions: the A query must not take the
    // AAAA record (nor the AAAA query the A record), and the A set's TTL (30)
    // bounds the pair whichever reply is read last.
    var wb: WireBuf = .{};
    wb.aRr("example.com", 30, .{ 192, 0, 2, 1 });
    wb.aaaaRr("example.com", 300, .{ 0x20, 0x01, 0x0d, 0xb8 } ++ @as([12]u8, @splat(0)));
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 2) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    rg.stub.aaaa_flags = 0x81a0; // only the AAAA reply carries AD
    rg.r.options.authentic_data = true;
    rg.r.options.parallel_families = false;
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupIp("example.com");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    try expectShape(netaddr.Ip, .{ .status = .found, .ttl_s = 30, .canonical = "example.com", .authenticated = false, .items = 2 }, &lk);
}

test "lookupCname: a CNAME whose target has no A record is still the answer" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.nameRr("alias.example.com", .cname, 120, "v6only.example.com");
    var auth: WireBuf = .{};
    var rg = rigFor(io, &wb, &auth, .{ .flags = 0x8180, .soa = true }, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupCname("alias.example.com");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    // The A question is NODATA at the target (negative TTL 50), the alias is found.
    try expectShape([]const u8, .{ .status = .found, .ttl_s = 50, .canonical = "v6only.example.com", .items = 1 }, &lk);
}

test "reverse: a SERVFAIL is ServerFailed, not an empty list" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const wb: WireBuf = .{};
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8182, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.reverse(ptr_test_ip);
    fut.await(io);
    try testing.expectError(error.ServerFailed, res);
}

test "lookupIp: /etc/hosts entries are filtered to Options.family" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const hosts_path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/hosts", .{&tmp.sub_path});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = hosts_path, .data = "192.0.2.1 dual\n2001:db8::1 dual\n" });
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = 1, .timeout_ms = 100, .attempts = 1, .hosts_path = hosts_path, .use_search = false, .family = .v6 });
    defer r.deinit();
    var lk = try r.lookupIp("dual");
    defer lk.deinit();
    try testing.expectEqual(@as(usize, 1), lk.items.len);
    try testing.expect(lk.items[0] == .v6);
    try testing.expectEqual(Status.found, lk.status);
}

test "case_randomization: the query goes out in mixed case; a reply echoing another case is dropped (DNS 0x20)" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    // 36 letters: the chance that the random spelling is all lower case is 2^-36.
    const name = "abcdefghijklmnopqrstuvwxyz.example.com";
    var wb: WireBuf = .{};
    wb.aRr(name, 60, .{ 192, 0, 2, 1 });
    var wire: WireBuf = .{};
    wire.putName(name);
    {
        var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        rg.r.options.case_randomization = true;
        rg.r.options.family = .v4;
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupIp(name);
        fut.await(io);
        var lk = try res;
        defer lk.deinit();
        try testing.expectEqual(@as(usize, 1), lk.items.len);
        const asked = rg.stub.last_question[0..wire.len];
        try testing.expect(std.ascii.eqlIgnoreCase(wire.bytes[0..wire.len], asked));
        try testing.expect(!std.mem.eql(u8, wire.bytes[0..wire.len], asked));
        // The canonical name is the name asked, not its random spelling.
        try testing.expectEqualStrings(name, lk.canonical.?);
    }
    {
        // A server that lower-cases the question: its (only) reply is dropped
        // like a spoofed one, and the query times out.
        var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        rg.stub.fold_question = true;
        rg.stub.idle_ms = 1000;
        rg.r.options.case_randomization = true;
        rg.r.options.family = .v4;
        rg.r.options.timeout_ms = 300;
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupIp(name);
        fut.await(io);
        try testing.expectError(error.Timeout, res);
        try testing.expectEqual(@as(usize, 1), rg.stub.served); // it did answer
        // Without the option the same server's reply is accepted.
        rg.r.options.case_randomization = false;
        rg.stub.served = 0;
        var fut2 = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res2 = rg.r.lookupIp(name);
        fut2.await(io);
        var lk = try res2;
        defer lk.deinit();
        try testing.expectEqual(@as(usize, 1), lk.items.len);
    }
}

test "resolv.conf is re-read when it changes (resolv_conf_recheck_ms); not with null; at most once per interval" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [256]u8 = undefined;
    const path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = "search one.test\n" });
    var stub = bindEchoStub(io, .a_only, 3) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer stub.sock.close(io);
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .family = .v4, .resolv_conf_path = path, .resolv_conf_recheck_ms = 0 });
    defer r.deinit();
    var fut = try io.concurrent(EchoStub.run, .{&stub});
    defer fut.await(io);
    const want = [_][]const u8{ "host.one.test", "host.second.test", "host.second.test" };
    const write = [_]?[]const u8{ "search second.test\n", "search third-domain.test\n", null };
    for (want, write, 0..) |w, next, i| {
        var lk = try r.lookupIp("host");
        defer lk.deinit();
        try testing.expectEqualStrings(w, lk.canonical.?);
        if (next) |text| try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = text });
        if (i == 1) r.options.resolv_conf_recheck_ms = null; // read once, never again
    }
    // Throttled: checked less than a minute ago, so not even stat'ed.
    r.options.resolv_conf_recheck_ms = 60_000;
    var owns = r.beginCall();
    r.endCall(owns);
    try testing.expect(r.conf != null);
    // Due: the file changed since it was read, so the parsed copy is dropped.
    r.conf_checked = null;
    owns = r.beginCall();
    r.endCall(owns);
    try testing.expect(r.conf == null and r.conf_text == null);

    // Unchanged: checked, and the parsed copy is kept.
    try r.ensureConfig();
    const text = r.conf_text.?;
    r.conf_checked = null;
    owns = r.beginCall();
    r.endCall(owns);
    try testing.expect(r.conf_text != null and r.conf_text.?.ptr == text.ptr);

    // A rewrite inside one mtime tick (same inode, same mtime): only the size
    // tells it apart. The mtime is pinned by hand to make the tick exact.
    const tick: std.Io.Timestamp = .{ .nanoseconds = 1_700_000_000 * std.time.ns_per_s };
    try tmp.dir.setTimestamps(io, "resolv.conf", .{ .modify_timestamp = .{ .new = tick } });
    r.conf_checked = null;
    owns = r.beginCall(); // stamp moved: dropped, read again below
    r.endCall(owns);
    try r.ensureConfig();
    try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = "search fourth-and-longer.test\n" });
    try tmp.dir.setTimestamps(io, "resolv.conf", .{ .modify_timestamp = .{ .new = tick } });
    r.conf_checked = null;
    owns = r.beginCall();
    r.endCall(owns);
    try testing.expect(r.conf == null);
}

test "judge: negative TTL from the SOA (RFC 2308 section 5), bounded by a followed CNAME; status from the rcode" {
    const ptr = message.Record{ .name = ptr_test_rev, .ty = .ptr, .class = .in, .ttl = 300, .data = .{ .ptr = "host.example.com" } };
    const stray = message.Record{ .name = "2.2.0.192.in-addr.arpa", .ty = .ptr, .class = .in, .ttl = 5, .data = .{ .ptr = "other.example.com" } };
    const cname = message.Record{ .name = ptr_test_rev, .ty = .cname, .class = .in, .ttl = 45, .data = .{ .cname = "1.0-127.2.0.192.in-addr.arpa" } };
    const soa_big = message.Record{ .name = "2.0.192.in-addr.arpa", .ty = .soa, .class = .in, .ttl = 3600, .data = .{ .soa = .{
        .mname = "ns.example.com",
        .rname = "admin.example.com",
        .serial = 1,
        .refresh = 0,
        .retry = 0,
        .expire = 0,
        .minimum = 900,
    } } };
    var soa_small = soa_big;
    soa_small.ttl = 200; // the SOA's own TTL is the smaller one
    var header: message.Header = .{};
    const Case = struct { answers: []const message.Record, authorities: []const message.Record, rcode: u4, want: ?u32, status: Status, canonical: []const u8 = ptr_test_rev };
    const cases = [_]Case{
        .{ .answers = &.{}, .authorities = &.{soa_big}, .rcode = 3, .want = 900, .status = .nxdomain }, // MINIMUM < SOA TTL
        .{ .answers = &.{}, .authorities = &.{soa_small}, .rcode = 0, .want = 200, .status = .nodata }, // SOA TTL < MINIMUM
        .{ .answers = &.{stray}, .authorities = &.{soa_big}, .rcode = 0, .want = 900, .status = .nodata }, // stray PTR is not the answer
        .{ .answers = &.{cname}, .authorities = &.{soa_big}, .rcode = 3, .want = 45, .status = .nxdomain, .canonical = "1.0-127.2.0.192.in-addr.arpa" }, // dangling CNAME bounds it
        .{ .answers = &.{}, .authorities = &.{}, .rcode = 3, .want = null, .status = .nxdomain }, // no SOA, no TTL
        .{ .answers = &.{ptr}, .authorities = &.{soa_small}, .rcode = 0, .want = 300, .status = .found }, // SOA is for empty answers only
        .{ .answers = &.{ cname, ptr }, .authorities = &.{}, .rcode = 0, .want = 45, .status = .found, .canonical = "1.0-127.2.0.192.in-addr.arpa" }, // the CNAME bounds the PTR next to it
    };
    for (cases, 0..) |c, i| {
        header.rcode = c.rcode;
        const msg: message.Message = .{ .arena = undefined, .header = header, .questions = &.{}, .answers = c.answers, .authorities = c.authorities, .additionals = &.{} };
        const v = judge(&msg, ptr_test_rev, .ptr);
        errdefer std.debug.print("case {d}: ttl={?d} status={t} canonical={s}\n", .{ i, v.ttl_s, v.status, v.canonical });
        try testing.expectEqual(c.want, v.ttl_s);
        try testing.expectEqual(c.status, v.status);
        try testing.expectEqualStrings(c.canonical, v.canonical);
    }
}

test "lookupSrv: _service._proto.name is asked, priority ascending, off-owner SRV ignored" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.srvRr("_sip._tcp.example.com", 300, 20, 5, 5060, "c.example.com");
    wb.srvRr("_sip._tcp.example.com", 200, 10, 0, 5061, "a.example.com");
    wb.srvRr("_sip._tcp.example.com", 250, 10, 10, 5062, "b.example.com");
    wb.srvRr("_sip._udp.example.com", 1, 0, 1, 1, "wrong.example.com"); // not the owner asked
    var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    defer rg.stub.sock.close(io);
    defer rg.r.deinit();
    var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
    const res = rg.r.lookupSrv("sip", "tcp", "example.com");
    fut.await(io);
    var lk = try res;
    defer lk.deinit();
    try testing.expectEqual(@as(usize, 3), lk.items.len);
    try testing.expectEqual(@as(u16, 10), lk.items[0].priority);
    try testing.expectEqual(@as(u16, 10), lk.items[1].priority);
    try testing.expectEqual(@as(u16, 20), lk.items[2].priority);
    try testing.expectEqualStrings("c.example.com", lk.items[2].target);
    try testing.expectEqual(@as(u16, 5), lk.items[2].weight);
    try testing.expectEqual(@as(?u32, 200), lk.ttl_s);
}

test "lookupSrv: a \".\" target is an empty set; empty service and proto query the name as given" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    {
        var wb: WireBuf = .{};
        wb.srvRr("_x._tcp.example.com", 60, 0, 0, 0, ".");
        var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupSrv("x", "tcp", "example.com");
        fut.await(io);
        var lk = try res;
        defer lk.deinit();
        try testing.expectEqual(@as(usize, 0), lk.items.len);
    }
    {
        var wb: WireBuf = .{};
        wb.srvRr("_x._tcp.example.com", 60, 1, 1, 80, "t.example.com");
        var rg = TypedRig.init(io, io, testing.allocator, &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupSrv("", "", "_x._tcp.example.com");
        fut.await(io);
        var lk = try res;
        defer lk.deinit();
        try testing.expectEqual(@as(usize, 1), lk.items.len);
        try testing.expectEqual(@as(u16, 80), lk.items[0].port);
    }
}

test "lookupSrv: a service name that does not fit is NameTooLong, nothing is sent" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .port = 1, .timeout_ms = 100, .attempts = 1, .use_hosts = false, .use_search = false });
    defer r.deinit();
    var name: [247]u8 = undefined; // four 61-byte labels
    @memset(&name, 'a');
    for ([_]usize{ 61, 123, 185 }) |dot| name[dot] = '.';
    try testing.expectError(error.NameTooLong, r.lookupSrv("sip", "tcp", &name));
}

test "orderSrv: weighted draws follow RFC 2782 over 10 000 seeded draws" {
    // RFC 2782: a random number in [0, sum], the first record whose running
    // sum reaches it, weight-0 records listed first. Weights {1, 3}: the
    // first draw picks "a" for numbers 0..1 of 0..4 = 2/5; weights {0, 1, 3}:
    // "z" for 0, "a" for 1, "b" for 2..4 = (1/5, 1/5, 3/5).
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const rng = PrngBelow{ .p = &prng };
    const draws = 10_000;
    var first_a: usize = 0;
    var first_z: usize = 0;
    var first_b3: usize = 0;
    for (0..draws) |_| {
        var items = [_]Srv{
            .{ .priority = 20, .weight = 9, .port = 0, .target = "late" },
            .{ .priority = 10, .weight = 1, .port = 0, .target = "a" },
            .{ .priority = 10, .weight = 3, .port = 0, .target = "b" },
            .{ .priority = 5, .weight = 0, .port = 0, .target = "first" },
        };
        orderSrv(&items, rng);
        try testing.expectEqualStrings("first", items[0].target);
        try testing.expectEqualStrings("late", items[3].target);
        if (std.mem.eql(u8, items[1].target, "a")) first_a += 1;
        var zero = [_]Srv{
            .{ .priority = 1, .weight = 3, .port = 0, .target = "b" },
            .{ .priority = 1, .weight = 0, .port = 0, .target = "z" },
            .{ .priority = 1, .weight = 1, .port = 0, .target = "a" },
        };
        orderSrv(&zero, rng);
        if (std.mem.eql(u8, zero[0].target, "z")) first_z += 1;
        if (std.mem.eql(u8, zero[0].target, "b")) first_b3 += 1;
    }
    const n: f64 = draws;
    try testing.expectApproxEqAbs(0.4, @as(f64, @floatFromInt(first_a)) / n, 0.03);
    try testing.expectApproxEqAbs(0.2, @as(f64, @floatFromInt(first_z)) / n, 0.03);
    try testing.expectApproxEqAbs(0.6, @as(f64, @floatFromInt(first_b3)) / n, 0.03);
}

test "lookupMx: an allocation failure at any point is OutOfMemory, never a leak" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var wb: WireBuf = .{};
    wb.mxRr("example.com", 300, 10, "mx.example.com");
    wb.mxRr("example.com", 300, 20, "mx2.example.com");
    var succeeded = false;
    var fail_index: usize = 0;
    while (fail_index < 300) : (fail_index += 1) {
        var failing = testing.FailingAllocator.init(testing.allocator, .{ .fail_index = fail_index });
        var rg = TypedRig.init(io, io, failing.allocator(), &wb, 0x8180, 1) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        defer rg.stub.sock.close(io);
        defer rg.r.deinit();
        rg.stub.idle_ms = 300;
        var fut = try io.concurrent(TypedStub.run, .{&rg.stub});
        const res = rg.r.lookupMx("example.com");
        fut.await(io);
        if (res) |l| {
            var lk = l;
            lk.deinit();
            succeeded = true;
            break;
        } else |err| try testing.expectEqual(error.OutOfMemory, err);
    }
    try testing.expect(succeeded);
}

// ── DoT (RFC 7858) over a loopback TLS server ───────────────────────────────
//
// The server is the collection's own `tlsserver` with its published P-256 test
// key vector (self-signed CA certificate, SAN `localhost`). Strict-mode tests
// put that certificate into the Resolver's CA bundle by hand, so the whole
// verification path (chain AND name) runs without a system CA store.

const tlsserver = if (dot_enabled) @import("tlsserver") else void;

/// One-connection DoT server on a thread: TLS handshake, then one framed
/// query answered per `mode`.
const DotStub = struct {
    io: std.Io,
    server: net.Server,
    /// The certificate and key it serves (borrowed from the rig).
    ck: tlsserver.CertifiedKey,
    mode: Mode = .answer,
    /// Queries received (framed and decrypted).
    queries: std.atomic.Value(u32) = .init(0),
    /// Connections accepted so far; `run` serves up to `max_conns` of them.
    conns: std.atomic.Value(u32) = .init(0),
    max_conns: u32 = 1,
    /// Session tickets after every handshake, sealed under a key made of
    /// `ticket_key`, which is read anew for every connection: another octet
    /// is a server that no longer opens the tickets it gave.
    tickets: bool = false,
    ticket_key: std.atomic.Value(u8) = .init(0x33),
    /// Of `conns`, those made with a ticket.
    resumed: std.atomic.Value(u32) = .init(0),

    fn nowMs(ctx: ?*anyopaque) i64 {
        const st: *DotStub = @ptrCast(@alignCast(ctx.?));
        return @intCast(@divFloor(std.Io.Clock.real.now(st.io).nanoseconds, std.time.ns_per_ms));
    }

    const Mode = enum {
        /// `answer` on every query of a connection until the client closes it.
        answer_loop,
        /// A canned A answer (EchoStub.a_honest) for the question asked.
        answer,
        /// A length prefix announcing 200 bytes, 10 of them, then close_notify.
        short_frame,
    };

    fn run(st: *DotStub) void {
        for (0..st.max_conns) |_| st.serve() catch return;
    }

    fn serve(st: *DotStub) !void {
        const gpa = testing.allocator;
        const ck = st.ck;
        var prng = std.Random.DefaultPrng.init(0xd07);
        const stream = try st.server.accept(st.io);
        defer stream.close(st.io);
        const tlsresume = @import("tlsresume");
        var ring: tlsresume.stek.DefaultRing = .init();
        ring.rotate(1, &@as([32]u8, @splat(st.ticket_key.load(.acquire))), @divFloor(nowMs(st), 1000));
        const stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
        const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .ctx = st, .now_ms = nowMs } };
        const cfg: tlsserver.Config = .{
            .certificate = .{ .fixed = &ck },
            .random = prng.random(),
            .tickets = if (st.tickets) &tickets else null,
        };

        const in_buf = try gpa.alloc(u8, tlsserver.record.max_record_len);
        defer gpa.free(in_buf);
        const out_buf = try gpa.alloc(u8, tlsserver.server.minOutputLen(&cfg, &ck));
        defer gpa.free(out_buf);
        const joiner = try gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message));
        defer gpa.free(joiner);
        var sr = stream.reader(st.io, in_buf);
        var sw = stream.writer(st.io, out_buf);
        var conn = tlsserver.Connection.init(&cfg, &sr.interface, &sw.interface, joiner);
        defer conn.deinit();

        _ = st.conns.fetchAdd(1, .release);
        var counted = false;
        while (try conn.read()) |data| {
            // The handshake is behind the first data.
            if (!counted and conn.server.isResumed()) _ = st.resumed.fetchAdd(1, .release);
            counted = true;
            if (data.len < 2 + message.header_len) return;
            const len = std.mem.readInt(u16, data[0..2], .big);
            if (data.len != 2 + @as(usize, len)) return;
            _ = st.queries.fetchAdd(1, .release);
            const q = data[2..];
            var out: [2 + 512]u8 = undefined;
            switch (st.mode) {
                .answer, .answer_loop => {
                    const question = q[message.header_len..][0..EchoStub.questionLen(q[message.header_len..])];
                    const resp = stubResponse(out[2..], q, 0x8180, question, EchoStub.a_honest, 1);
                    std.mem.writeInt(u16, out[0..2], @intCast(resp.len), .big);
                    try conn.writeAll(out[0 .. 2 + resp.len]);
                    if (st.mode == .answer_loop) continue;
                },
                .short_frame => {
                    std.mem.writeInt(u16, out[0..2], 200, .big);
                    @memset(out[2..12], 0xab);
                    try conn.writeAll(out[0..12]);
                },
            }
            try conn.close();
            return;
        }
    }
};

/// A Resolver at a `DotStub`'s port, with the stub certificate trusted. The
/// plain port is a bound-but-silent UDP socket, so a test can prove that
/// nothing leaked out over plain DNS.
const DotRig = struct {
    pair: tlsserver.keys.CertKeyPair,
    stub: DotStub,
    plain: net.Socket,
    r: Resolver,
    /// `Options.tls_anchors`: the stub's certificate.
    anchor: [1][]const u8 = undefined,

    fn init(rig: *DotRig, io: std.Io, mode: DotStub.Mode, name: ?[]const u8, verify: http.Client.TlsOptions.Verify) !void {
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        var pair: tlsserver.keys.CertKeyPair = undefined;
        try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, kv.cert_pem, kv.key_pem);
        errdefer pair.deinit(testing.allocator);
        const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
        const listener = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err});
        errdefer listener.socket.close(io);
        const plain = (net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        rig.* = .{
            .pair = pair,
            .stub = .{ .io = io, .server = listener, .ck = undefined, .mode = mode },
            .plain = plain,
            .r = Resolver.init(io, testing.allocator, .{
                .servers = &loopback_servers,
                .port = plain.address.ip4.port,
                .dot_port = listener.socket.address.ip4.port,
                .transport = .tls,
                .tls_server_name = name,
                .dot_tls = .{ .verify = verify },
                .timeout_ms = 5000,
                .attempts = 1,
                .use_hosts = false,
                .use_search = false,
            }),
        };
        // Trust the stub's own certificate, and nothing of the system's.
        rig.stub.ck = rig.pair.certifiedKey();
        rig.anchor = .{rig.pair.chain[0]};
        rig.r.options.tls_anchors = &rig.anchor;
        rig.r.options.tls_system_roots = false;
    }

    fn deinit(rig: *DotRig, io: std.Io) void {
        rig.r.deinit();
        rig.pair.deinit(testing.allocator);
        rig.plain.close(io);
        rig.stub.server.socket.close(io);
    }

    /// Nothing may have arrived on the plain UDP port.
    fn expectNoPlainDns(rig: *DotRig, io: std.Io) !void {
        var buf: [512]u8 = undefined;
        const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(100), .clock = .awake } };
        try testing.expectError(error.Timeout, rig.plain.receiveTimeout(io, &buf, t.toDeadline(io)));
    }
};

test "DoT: a query over transport .tls is answered through a verified TLS session" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer, "localhost", .strict);
    defer rig.deinit(io);
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);

    var msg = try rig.r.query("example.com", .a);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
    try testing.expectEqual(@as(u32, 1), rig.stub.queries.load(.acquire));
    try rig.expectNoPlainDns(io);
}

test "DoT: insecure_no_verify and no tls_server_name still completes (opportunistic privacy)" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer, null, .insecure_no_verify);
    defer rig.deinit(io);
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);

    var msg = try rig.r.query("example.com", .a);
    defer msg.deinit();
    try testing.expectEqual(@as(usize, 1), msg.answers.len);
}

test "DoT: `exchange` carries a caller-built message over TLS too" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer, "localhost", .strict);
    defer rig.deinit(io);
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);

    var qbuf: [message.max_query_len]u8 = undefined;
    const packet = try rig.r.encodeChecked(&qbuf, "example.com", .a, 0x1234);
    const raw = try rig.r.exchange(.{ .v4 = .{ 127, 0, 0, 1 } }, packet);
    defer testing.allocator.free(raw);
    try testing.expectEqual(@as(u16, 0x1234), std.mem.readInt(u16, raw[0..2], .big));
    try rig.expectNoPlainDns(io);
}

test "DoT: a certificate for another name is TlsFailed, and nothing is asked over plain DNS" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer, "dns.example.net", .strict);
    defer rig.deinit(io);
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);

    try testing.expectError(error.TlsFailed, rig.r.query("example.com", .a));
    try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
    try rig.expectNoPlainDns(io);
}

test "DoT: strict verification against an untrusted certificate is TlsFailed" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const other = comptime tlsserver.testKeyVector("p384-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, other.cert_pem, other.key_pem);
    defer pair.deinit(testing.allocator);
    const somebody = [1][]const u8{pair.chain[0]};
    // Without the trust anchor `init` added the self-signed stub is unknown; with the certificate of somebody
    // else for one it is as unknown.
    for ([_][]const []const u8{ &.{}, &somebody }) |anchors| {
        var rig: DotRig = undefined;
        try rig.init(io, .answer, "localhost", .strict);
        defer rig.deinit(io);
        rig.r.options.tls_anchors = anchors;
        var fut = try io.concurrent(DotStub.run, .{&rig.stub});
        defer fut.await(io);

        try testing.expectError(error.TlsFailed, rig.r.query("example.com", .a));
        try testing.expectEqual(@as(u32, 0), rig.stub.queries.load(.acquire));
        // The system store was not asked: `tls_system_roots` is off in this rig.
        try testing.expect(!rig.r.dot_ca.scanned);
        try rig.expectNoPlainDns(io);
    }
    // With the system store it is as unknown, and the store was asked for (on a system without one there is
    // nothing to load, and the load says so).
    var rig: DotRig = undefined;
    try rig.init(io, .answer, "localhost", .strict);
    defer rig.deinit(io);
    rig.r.options.tls_anchors = &.{};
    rig.r.options.tls_system_roots = true;
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);
    try testing.expectError(error.TlsFailed, rig.r.query("example.com", .a));
    if (!rig.r.dot_ca.scanned) try testing.expectError(error.CertificateBundleLoadFailure, rig.r.dot_ca.load(testing.allocator, io));
    try rig.expectNoPlainDns(io);
}

/// A DoH server on a thread: the collection's `http.Server` over TLS with the
/// certificate of the DoT stub, so one no system store knows. Every request
/// with a DNS message for a body gets the canned A answer.
const DohRig = struct {
    pair: tlsserver.keys.CertKeyPair,
    identity: tlsserver.CertifiedKey,
    tls: tlsserver.Config,
    server: http.Server,
    thread: std.Thread,
    queries: std.atomic.Value(u32),
    /// The server's certificate, as `Options.tls_anchors`.
    anchor: [1][]const u8,
    url_buf: [64]u8,
    url: []const u8,

    fn start(rig: *DohRig, io: std.Io) !void {
        const gpa = testing.allocator;
        const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
        try tlsserver.keys.CertKeyPair.fromPem(&rig.pair, gpa, kv.cert_pem, kv.key_pem);
        errdefer rig.pair.deinit(gpa);
        rig.identity = rig.pair.certifiedKey();
        rig.tls = .{
            .certificate = .{ .fixed = &rig.identity },
            .random = undefined, // replaced per connection by the server
        };
        rig.queries = .init(0);
        rig.anchor = .{rig.pair.chain[0]};
        rig.server = http.Server.init(io, gpa, .{ .handler = handle, .context = rig, .tls = .{ .config = &rig.tls } });
        errdefer rig.server.deinit();
        rig.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        // The certificate is for this name.
        rig.url = try std.mem.print(&rig.url_buf, "https://localhost:{d}/dns-query", .{rig.server.boundAddress().getPort()});
        rig.thread = try std.Thread.spawn(.{}, serve, .{&rig.server});
    }

    fn serve(s: *http.Server) void {
        s.serve() catch {};
    }

    fn stop(rig: *DohRig) void {
        rig.server.shutdown();
        rig.thread.join();
        rig.server.deinit();
        rig.pair.deinit(testing.allocator);
    }

    fn handle(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const rig: *DohRig = @ptrCast(@alignCast(req.context.?));
        var q: [512]u8 = undefined;
        const n = try req.reader().readSliceShort(&q);
        if (n <= message.header_len) {
            rw.status = 400;
            return rw.writeAll("");
        }
        _ = rig.queries.fetchAdd(1, .release);
        const question = q[message.header_len..n][0..EchoStub.questionLen(q[message.header_len..n])];
        var out: [512]u8 = undefined;
        const resp = stubResponse(&out, q[0..n], 0x8180, question, EchoStub.a_honest, 1);
        try rw.setHeader("Content-Type", "application/dns-message");
        return rw.writeAll(resp);
    }

    fn options(rig: *const DohRig) Options {
        return .{ .doh_url = rig.url, .timeout_ms = 5000, .attempts = 1, .use_hosts = false, .use_search = false };
    }
};

test "DoH: a server behind a private CA verifies with the caller's trust anchors and is DohFailed without them" {
    if (!dot_enabled or !doh_enabled) return error.SkipZigTest;
    // The server of `http` is a 64-bit one (`meta.targets` of `http`); only its client is built on a 32-bit target.
    if (comptime @bitSizeOf(usize) < 64) return error.SkipZigTest;
    if (comptime !http.Server.tls_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DohRig = undefined;
    try rig.start(io);
    defer rig.stop();

    // Where `localhost` does not lead to the loopback address, nothing here can be shown.
    {
        var o = rig.options();
        o.doh_tls = .{ .verify = .insecure_no_verify };
        var r = Resolver.init(io, testing.allocator, o);
        defer r.deinit();
        var msg = r.query("example.com", .a) catch |err| return testkit.loopbackSkip("no DoH server under the name localhost ({t})", .{err});
        msg.deinit();
    }
    // The anchors of the Resolver, given as for DoT or in `doh_tls`, and nothing of the system's.
    for ([_]bool{ false, true }) |in_doh_tls| {
        var o = rig.options();
        if (in_doh_tls) o.doh_tls.anchors = &rig.anchor else o.tls_anchors = &rig.anchor;
        o.tls_system_roots = false;
        var r = Resolver.init(io, testing.allocator, o);
        defer r.deinit();
        var msg = try r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
        try testing.expect(!r.http_client.?.ca_scanned);
    }
    const asked = rig.queries.load(.acquire);
    try testing.expectEqual(@as(u32, 3), asked);

    // No anchor, somebody else's, or the system store alone: the server is unknown and gets no query.
    const other = comptime tlsserver.testKeyVector("p384-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, testing.allocator, other.cert_pem, other.key_pem);
    defer pair.deinit(testing.allocator);
    const somebody = [1][]const u8{pair.chain[0]};
    const Case = struct { anchors: []const []const u8, system_roots: bool };
    for ([_]Case{
        .{ .anchors = &.{}, .system_roots = false },
        .{ .anchors = &somebody, .system_roots = false },
        .{ .anchors = &.{}, .system_roots = true },
        // The anchors of `doh_tls` take the place of `tls_anchors`: the right one is not looked at.
        .{ .anchors = &somebody, .system_roots = true },
    }, 0..) |case, i| {
        var o = rig.options();
        o.tls_anchors = case.anchors;
        o.tls_system_roots = case.system_roots;
        if (i == 3) {
            o.tls_anchors = &rig.anchor;
            o.doh_tls.anchors = case.anchors;
        }
        var r = Resolver.init(io, testing.allocator, o);
        defer r.deinit();
        try testing.expectError(error.DohFailed, r.query("example.com", .a));
    }
    // `doh_tls.system_roots` off is enough to keep the store out.
    {
        var o = rig.options();
        o.doh_tls.system_roots = false;
        var r = Resolver.init(io, testing.allocator, o);
        defer r.deinit();
        try testing.expectError(error.DohFailed, r.query("example.com", .a));
        try testing.expect(!r.http_client.?.ca_scanned);
    }
    try testing.expectEqual(asked, rig.queries.load(.acquire));
}

test "DoH: more than sixteen trust anchors are InvalidOptions before anything is sent, unless a round tripper carries the requests" {
    if (!doh_enabled) return error.SkipZigTest;
    const many: [max_tls_anchors + 1][]const u8 = @splat("");
    const base: Options = .{ .doh_url = "https://dns.example/dns-query", .use_hosts = false, .use_search = false, .tls_anchors = &many };
    var r = Resolver.init(testing.io, testing.allocator, base);
    defer r.deinit();
    try testing.expectError(error.InvalidOptions, r.query("example.com", .a));
    try testing.expectError(error.InvalidOptions, r.queryJson("example.com", .a));
    try testing.expectEqual(@as(usize, 0), r.http_client.?.dialCount());

    var fits = base;
    fits.tls_anchors = many[0..max_tls_anchors];
    var ok = Resolver.init(testing.io, testing.allocator, fits);
    defer ok.deinit();
    _ = try ok.dohClient();

    // Somebody else's connections, somebody else's trust.
    const Tripper = struct {
        fn roundTrip(_: ?*anyopaque, _: *http.Client, _: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            return error.ConnectFailed;
        }
    };
    var carried = base;
    carried.doh_round_tripper = .{ .round_trip = Tripper.roundTrip };
    carried.timeout_ms = 2000;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var c = Resolver.init(threaded.io(), testing.allocator, carried);
    defer c.deinit();
    try testing.expectError(error.DohFailed, c.query("example.com", .a));
}

test "doq_resumption: sessions are kept only for strict transport .quic without a DoH URL, and only when asked for" {
    var r = Resolver.init(testing.io, testing.allocator, .{ .servers = &loopback_servers, .use_hosts = false, .use_search = false, .transport = .quic, .doq_resumption = true });
    defer r.deinit();
    try testing.expectEqual(doq_enabled, r.resumesDoq());
    try testing.expectEqual(doq_enabled, r.needsState());
    try r.ensureState();
    // `doq_sessions` is `void` in a build without DoQ: the comparison must not be analyzed there.
    try testing.expectEqual(doq_enabled, doq_enabled and r.state != null and r.state.?.doq_sessions != null);

    for ([_]Transport{ .auto, .tcp, .tls }) |transport| {
        r.options.transport = transport;
        try testing.expect(!r.resumesDoq());
        try testing.expect(!r.needsState());
    }
    r.options.transport = .quic;
    r.options.doh_url = "https://dns.example/dns-query";
    try testing.expect(!r.resumesDoq());
    r.options.doh_url = null;
    r.options.dot_tls.verify = .insecure_no_verify;
    try testing.expect(!r.resumesDoq());
    r.options.dot_tls.verify = .strict;
    r.options.doq_resumption = false;
    try testing.expect(!r.resumesDoq());

    // State that something else asked for brings no sessions with it.
    var other = Resolver.init(testing.io, testing.allocator, .{ .servers = &loopback_servers, .use_hosts = false, .use_search = false, .transport = .quic, .dot_reuse = true });
    defer other.deinit();
    try other.ensureState();
    // Without DoQ in the build `.quic` verifies no chain, so nothing asks for state at all.
    try testing.expectEqual(doq_enabled, other.state != null);
    if (doq_enabled) try testing.expect(other.state.?.doq_sessions == null);
}

test "tls_anchors: more than sixteen are InvalidOptions over .tls and .quic, before anything is sent; other transports do not look" {
    const many: [max_tls_anchors + 1][]const u8 = @splat("");
    var r = Resolver.init(testing.io, testing.allocator, .{ .servers = &loopback_servers, .use_hosts = false, .use_search = false, .tls_anchors = &many });
    defer r.deinit();
    for ([_]Transport{ .tls, .quic }) |transport| {
        r.options.transport = transport;
        const built = switch (transport) {
            .tls => dot_enabled,
            else => doq_enabled,
        };
        if (!built) continue;
        r.options.tls_anchors = &many;
        try testing.expectError(error.InvalidOptions, r.transportBuilt());
        try testing.expectError(error.InvalidOptions, r.query("example.com", .a));
        r.options.tls_anchors = many[0..max_tls_anchors];
        try r.transportBuilt();
    }
    r.options.tls_anchors = &many;
    r.options.transport = .tcp;
    try r.transportBuilt();
}

test "DoT: a frame shorter than its length prefix is an error, not a panic or a short answer" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .short_frame, "localhost", .strict);
    defer rig.deinit(io);
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);

    try testing.expectError(error.NetworkFailed, rig.r.query("example.com", .a));
    try rig.expectNoPlainDns(io);
}

test "DoT: a server that accepts and never speaks TLS is bounded by timeout_ms and by call_timeout_ms" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var silent: SilentTcp = .{ .io = io, .server = addr.listen(io, .{ .reuse_address = true }) catch |err| return testkit.loopbackSkip("loopback listen failed ({t})", .{err}) };
    defer silent.server.socket.close(io);
    var fut = try io.concurrent(SilentTcp.run, .{&silent});
    defer {
        silent.stop.store(1, .release);
        io.futexWake(u32, &silent.stop.raw, 1);
        fut.await(io);
    }

    // Per-attempt bound.
    var r = Resolver.init(io, testing.allocator, .{
        .servers = &loopback_servers,
        .dot_port = silent.server.socket.address.ip4.port,
        .transport = .tls,
        .dot_tls = .{ .verify = .insecure_no_verify },
        .timeout_ms = 300,
        .attempts = 1,
        .use_search = false,
    });
    defer r.deinit();
    const start = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    const elapsed_ns = start.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    try testing.expect(elapsed_ns >= 250 * std.time.ns_per_ms);
    try testing.expect(elapsed_ns < 5 * std.time.ns_per_s);

    // The call budget cuts the handshake short even with a long per-attempt one.
    r.options.timeout_ms = 20_000;
    r.options.call_timeout_ms = 300;
    const start2 = std.Io.Clock.Timestamp.now(io, .awake);
    try testing.expectError(error.Timeout, r.query("example.com", .a));
    const elapsed2 = start2.durationTo(std.Io.Clock.Timestamp.now(io, .awake)).raw.nanoseconds;
    try testing.expect(elapsed2 < 5 * std.time.ns_per_s);
}

test "built without DoT (-Ddns-dot=false), transport .tls is refused on query and exchange, never asked in plain" {
    if (dot_enabled) return error.SkipZigTest;
    var r = Resolver.init(testing.io, testing.allocator, .{ .servers = &loopback_servers, .transport = .tls, .timeout_ms = 200, .use_hosts = false, .use_search = false });
    defer r.deinit();
    try testing.expectError(error.NoDotSupport, r.query("example.com", .a));
    var qbuf: [message.max_query_len]u8 = undefined;
    const packet = try r.encodeChecked(&qbuf, "example.com", .a, 1);
    try testing.expectError(error.NoDotSupport, r.exchange(.{ .v4 = .{ 127, 0, 0, 1 } }, packet));
}

test "DoT dot_reuse: two queries share one session; without it each opens its own" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer_loop, "localhost", .strict);
    rig.r.options.dot_reuse = true;
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    // Registered after the await: runs first, and closing the session ends the server loop.
    defer fut.await(io);
    defer rig.deinit(io);

    for (0..3) |_| {
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    try testing.expectEqual(@as(u32, 3), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u32, 1), rig.stub.conns.load(.acquire));
    try testing.expect(rig.r.state.?.dot != null); // idle, waiting for the next query
}

test "DoT dot_reuse: a session the server closed is replaced and the query repeated once" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer, "localhost", .strict); // one answer per connection, then close_notify
    rig.stub.max_conns = 2;
    rig.r.options.dot_reuse = true;
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);
    defer rig.deinit(io);

    for (0..2) |_| {
        var msg = try rig.r.query("example.com", .a);
        defer msg.deinit();
        try testing.expectEqual(@as(usize, 1), msg.answers.len);
    }
    try testing.expectEqual(@as(u32, 2), rig.stub.queries.load(.acquire));
    try testing.expectEqual(@as(u32, 2), rig.stub.conns.load(.acquire));
}

test "DoT dot_reuse: a failed exchange does not leave a session behind" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .short_frame, "localhost", .strict);
    rig.r.options.dot_reuse = true;
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);
    defer rig.deinit(io);

    try testing.expectError(error.NetworkFailed, rig.r.query("example.com", .a));
    try testing.expect(rig.r.state.?.dot == null);
}

test "dot_resumption: sessions are kept only for strict transport .tls without a DoH URL, and only when asked for" {
    if (!dot_enabled) return error.SkipZigTest;
    var r = Resolver.init(testing.io, testing.allocator, .{ .servers = &loopback_servers, .use_hosts = false, .use_search = false, .transport = .tls, .dot_resumption = true });
    defer r.deinit();
    try testing.expect(r.resumesDot() and r.needsState());
    try r.ensureState();
    try testing.expect(r.state.?.dot_sessions != null);
    try testing.expect(r.state.?.dot_sessions.?.kind == .tcp);

    for ([_]Transport{ .auto, .tcp, .quic }) |t| {
        r.options.transport = t;
        try testing.expect(!r.resumesDot());
    }
    r.options.transport = .tls;
    r.options.dot_tls.verify = .insecure_no_verify;
    try testing.expect(!r.resumesDot());
    r.options.dot_tls.verify = .strict;
    r.options.doh_url = "https://dns.example/dns-query";
    try testing.expect(!r.resumesDot());
    r.options.doh_url = null;
    try testing.expect(r.resumesDot());
    r.options.dot_resumption = false;
    try testing.expect(!r.resumesDot() and !r.needsState());

    // Not asked for: no state, and nothing allocated for sessions.
    var other = Resolver.init(testing.io, testing.allocator, .{ .servers = &loopback_servers, .use_hosts = false, .use_search = false, .transport = .tls, .dot_reuse = true });
    defer other.deinit();
    try other.ensureState();
    try testing.expect(other.state.?.dot_sessions == null);
}

test "keepDoq: a task that ended by itself is waited for before the next connection is put away" {
    if (!doq_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var st: State = .{ .locked = .{ .child = testing.allocator } };
    // No connection and a task: what the query of another thread leaves between this query's take and its keep,
    // when the task of its connection has ended by itself meanwhile. Whoever lets go of the task without
    // waiting for it leaves what the `Io` holds for it, which the test's allocator finds.
    st.doq_driver = try io.concurrent(struct {
        fn ended() void {}
    }.ended, .{});
    var conn: doq.Conn = undefined;
    const server = netaddr.parseIp("127.0.0.1").?;
    try testing.expect(st.keepDoq(io, .{ .server = server, .conn = &conn }, false));
    try testing.expect(st.doq_driver == null);
    // A second one finds the place taken and stays its caller's; the first is given back as it was put away.
    var other: doq.Conn = undefined;
    try testing.expect(!st.keepDoq(io, .{ .server = server, .conn = &other }, false));
    const kept = st.takeDoq(io).?;
    try testing.expect(kept.conn == &conn and !kept.spent);
    try testing.expect(st.takeDoq(io) == null);
}

test "DoT dot_resumption: every connection after the first is made with the ticket of the one before; none without the option or without verification" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const Case = struct { resumption: bool, verify: http.Client.TlsOptions.Verify = .strict, reuse: bool = false, resumed: u32 };
    for ([_]Case{
        .{ .resumption = true, .resumed = 3 },
        .{ .resumption = false, .resumed = 0 },
        .{ .resumption = true, .verify = .insecure_no_verify, .resumed = 0 },
        // The server closes behind every answer: each kept session is replaced, by a resumed one.
        .{ .resumption = true, .reuse = true, .resumed = 3 },
    }) |case| {
        var rig: DotRig = undefined;
        try rig.init(io, .answer, "localhost", case.verify);
        rig.stub.tickets = true;
        rig.stub.max_conns = 4;
        rig.r.options.dot_resumption = case.resumption;
        rig.r.options.dot_reuse = case.reuse;
        var fut = try io.concurrent(DotStub.run, .{&rig.stub});
        defer fut.await(io);
        defer rig.deinit(io);

        for (0..4) |_| {
            var msg = try rig.r.query("example.com", .a);
            defer msg.deinit();
            try testing.expectEqual(@as(usize, 1), msg.answers.len);
        }
        try testing.expectEqual(@as(u32, 4), rig.stub.conns.load(.acquire));
        try testing.expectEqual(@as(u32, 4), rig.stub.queries.load(.acquire));
        try testing.expectEqual(case.resumed, rig.stub.resumed.load(.acquire));
        // The sessions are there only where they are used.
        try testing.expectEqual(case.resumed != 0, rig.r.state != null and rig.r.state.?.dot_sessions != null);
        try rig.expectNoPlainDns(io);
    }
}

test "DoT dot_resumption: a ticket the server no longer opens, and one that came to another local address, cost a full handshake and the query is answered" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var rig: DotRig = undefined;
    try rig.init(io, .answer, "localhost", .strict);
    rig.stub.tickets = true;
    rig.stub.max_conns = 6;
    rig.r.options.dot_resumption = true;
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);
    defer rig.deinit(io);
    const Ask = struct {
        fn once(x: *DotRig, conns: u32, resumed: u32) !void {
            var msg = try x.r.query("example.com", .a);
            defer msg.deinit();
            try testing.expectEqual(@as(usize, 1), msg.answers.len);
            try testing.expectEqual(conns, x.stub.conns.load(.acquire));
            try testing.expectEqual(resumed, x.stub.resumed.load(.acquire));
        }
    };

    try Ask.once(&rig, 1, 0);
    try Ask.once(&rig, 2, 1);
    // The server has another key from here on, as after a restart: it cannot open the ticket it gave, proves
    // itself by its certificate again, and what it gives then is good for the connection after.
    rig.stub.ticket_key.store(0x44, .release);
    try Ask.once(&rig, 3, 1);
    try Ask.once(&rig, 4, 2);

    // The server was last reached from another address: the ticket stays at home.
    const s = rig.r.state.?.dot_sessions.?;
    try testing.expect(s.ready("localhost"));
    s.ways[0].?.local = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 0 } };
    try Ask.once(&rig, 5, 2);
    try Ask.once(&rig, 6, 3);
    try rig.expectNoPlainDns(io);
}

test "encodeFor: RFC 8467 block padding over .tls and DoH only; unpadded when it cannot fit" {
    const long = @as([60]u8, @splat('x')) ++ ".".* ++ @as([60]u8, @splat('y')) ++ ".example.net".*;
    const names = [_][]const u8{ "a.b", "example.com", "a-rather-long-label.subdomain.example.org", &long };
    var buf: [message.max_query_len]u8 = undefined;
    for ([_]u16{ 128, 64, 32 }) |block| for (names) |name| for ([_]bool{ true, false }) |doh| {
        const r: Resolver = .{
            .io = undefined,
            .gpa = testing.allocator,
            .options = .{
                .transport = if (doh) .auto else .tls,
                .doh_url = if (doh) "https://dns.example/dns-query" else null,
                .edns_padding_block = block,
            },
            .http_client = null,
            .conf = null,
            .conf_text = null,
        };
        const packet = try r.encodeFor(&buf, name, .a, 0, true, null);
        try testing.expectEqual(@as(usize, 0), packet.len % block);
        var msg = try message.decode(testing.allocator, packet);
        defer msg.deinit();
        const opts = msg.additionals[0].data.opt.options;
        try testing.expectEqual(@as(u16, padding_option), std.mem.readInt(u16, opts[0..2], .big));
        for (opts[4..]) |b| try testing.expectEqual(@as(u8, 0), b);
    };

    var r: Resolver = .{ .io = undefined, .gpa = testing.allocator, .options = .{ .edns_padding_block = 128 }, .http_client = null, .conf = null, .conf_text = null };
    // Plain UDP/TCP and `edns = false`: no padding.
    const plain = try r.encodeFor(&buf, "example.com", .a, 0, true, null);
    try testing.expect(std.mem.readInt(u16, plain[plain.len - 2 ..][0..2], .big) == 0); // RDLENGTH of the bare OPT
    r.options.transport = .tls;
    const no_edns = try r.encodeFor(&buf, "example.com", .a, 0, false, null);
    try testing.expectEqual(@as(u16, 0), std.mem.readInt(u16, no_edns[10..12], .big)); // ARCOUNT
    // An option list that leaves no room for the padding is sent as it is.
    const big: [100]u8 = @splat(7);
    const opts = [_]message.EdnsOption{.{ .code = 3, .data = &big }};
    r.options.edns_options = &opts;
    const unpadded = try r.encodeFor(&buf, "example.com", .a, 0, true, null);
    try testing.expect(unpadded.len % 128 != 0);
    try testing.expectEqual(@as(usize, 12 + 13 + 4 + 11 + 104), unpadded.len);
    // Block too large, or no EDNS to carry it.
    r.options.edns_options = &.{};
    r.options.edns_padding_block = 129;
    try testing.expectError(error.InvalidOptions, r.encodeFor(&buf, "example.com", .a, 0, true, null));
    r.options.edns_padding_block = 128;
    r.options.edns_udp_size = null;
    try testing.expectError(error.InvalidOptions, r.encodeFor(&buf, "example.com", .a, 0, true, null));
}

test "routes: the longest matching domain wins, matching is label-aligned and case-insensitive" {
    const lo1 = netaddr.Ip{ .v4 = .{ 127, 0, 0, 1 } };
    const lo2 = netaddr.Ip{ .v4 = .{ 127, 0, 0, 2 } };
    const a = [_]netaddr.Ip{lo1};
    const b = [_]netaddr.Ip{lo2};
    const routes = [_]Route{
        .{ .domain = "example.com", .servers = &a },
        .{ .domain = "Corp.Example.COM.", .servers = &b },
        .{ .domain = ".", .servers = &a },
    };
    const f = routeFor;
    try testing.expect(f(&routes, "host.corp.example.com").?.servers[0].eql(lo2));
    try testing.expect(f(&routes, "CORP.example.com.").?.servers[0].eql(lo2));
    try testing.expect(f(&routes, "www.example.com").?.servers[0].eql(lo1));
    try testing.expect(f(&routes, "notexample.com").?.domain.len == 1); // "." only: not under example.com
    try testing.expect(f(routes[0..2], "notexample.com") == null);
    try testing.expect(f(routes[0..2], "example.org") == null);
    try testing.expect(f(&routes, ".").?.domain.len == 1);
    try testing.expect(f(&.{}, "example.com") == null);
}

test "private_ranges: the usual rebinding targets are in, public addresses are out" {
    for ([_][]const u8{ "10.0.0.1", "172.31.255.255", "192.168.1.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "fd00::1", "fe80::1", "::1" }) |t|
        try testing.expect(filtered(&private_ranges, netaddr.parseIp(t).?));
    for ([_][]const u8{ "8.8.8.8", "172.32.0.1", "192.0.2.1", "2001:db8::1", "100.128.0.1" }) |t|
        try testing.expect(!filtered(&private_ranges, netaddr.parseIp(t).?));
}

// ── delta audit 2026-12-04: per-server memory (failover, metrics, cookies) ──

const audit_lo1 = netaddr.Ip{ .v4 = .{ 127, 0, 0, 1 } };
const audit_lo2 = netaddr.Ip{ .v4 = .{ 127, 0, 0, 2 } };

fn auditResolver(io: std.Io, options: Options) Resolver {
    return Resolver.init(io, testing.allocator, options);
}

/// A reply whose only additional record is an OPT carrying `options`.
fn auditOptMessage(rec: *[1]message.Record, options: []const u8) message.Message {
    rec[0] = .{ .name = "", .ty = .opt, .class = .in, .ttl = 0, .data = .{ .opt = .{
        .udp_payload_size = 1232,
        .extended_rcode = 0,
        .version = 0,
        .dnssec_ok = false,
        .options = options,
    } } };
    return .{ .arena = undefined, .header = .{}, .questions = &.{}, .answers = &.{}, .authorities = &.{}, .additionals = rec };
}

/// One EDNS option `code`/`len`/data, `len` bytes of data starting with `head` (filler 'S').
fn auditOption(buf: []u8, code: u16, len: usize, head: []const u8) []u8 {
    std.mem.writeInt(u16, buf[0..2], code, .big);
    std.mem.writeInt(u16, buf[2..4], @intCast(len), .big);
    @memset(buf[4..][0..len], 'S');
    @memcpy(buf[4..][0..head.len], head);
    return buf[0 .. 4 + len];
}

test "needsState: only options that keep per-server memory allocate it" {
    const o: Options = .{};
    var r = auditResolver(undefined, o);
    try testing.expect(!r.needsState());
    r.options = .{ .server_failover = .{} };
    try testing.expect(r.needsState());
    r.options = .{ .server_metrics = true };
    try testing.expect(r.needsState());
    r.options = .{ .cookies = true };
    try testing.expect(r.needsState());
    r.options = .{ .cookies = true, .doh_url = "https://dns.example/dns-query" }; // DoH has no cookies
    try testing.expect(!r.needsState());
    if (dot_enabled) {
        r.options = .{ .dot_reuse = true, .transport = .tls };
        try testing.expect(r.needsState());
        r.options = .{ .dot_reuse = false, .transport = .tls };
        try testing.expect(!r.needsState());
        r.options = .{ .dot_reuse = true, .transport = .tcp };
        try testing.expect(!r.needsState());
        r.options = .{ .dot_reuse = true, .transport = .tls, .doh_url = "https://dns.example/dns-query" };
        try testing.expect(!r.needsState());
    }
}

test "ensureState: allocates once, a second call keeps the state" {
    var r = auditResolver(undefined, .{ .server_metrics = true });
    defer r.deinit();
    try r.ensureState();
    const first = r.state.?;
    try r.ensureState();
    try testing.expect(r.state.? == first);
}

test "downMask: a failed server is masked until its delay passed, the retry chance counts only then" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var r = auditResolver(threaded.io(), .{ .server_failover = .{ .retry_delay_ms = 1000, .retry_percent = 0 } });
    defer r.deinit();
    try r.ensureState();
    const servers = [_]netaddr.Ip{ audit_lo1, audit_lo2 };
    try testing.expectEqual(@as(u64, 0), r.downMask(&servers)); // nothing known
    r.noteServer(audit_lo1, .{ .no_reply = error.Timeout }, 0);
    try testing.expectEqual(@as(u64, 1), r.downMask(&servers)); // failed just now
    // Not due: even a certain retry does not apply.
    r.options.server_failover = .{ .retry_delay_ms = 3_600_000, .retry_percent = 100 };
    try testing.expectEqual(@as(u64, 1), r.downMask(&servers));
    // Failed 10 s ago with a 1 s delay: due, so a certain retry lifts the mark ...
    r.state.?.healthOf(audit_lo1).?.failed_ns = r.nowNs() - 10 * std.time.ns_per_s;
    r.options.server_failover = .{ .retry_delay_ms = 1000, .retry_percent = 100 };
    try testing.expectEqual(@as(u64, 0), r.downMask(&servers));
    // ... and no chance of a retry keeps it.
    r.options.server_failover = .{ .retry_delay_ms = 1000, .retry_percent = 0 };
    try testing.expectEqual(@as(u64, 1), r.downMask(&servers));
    // A server that answered again is not masked.
    r.noteServer(audit_lo1, .{ .reply = .no_error }, 0);
    try testing.expectEqual(@as(u64, 0), r.downMask(&servers));
}

test "noteServer: counters per outcome, no failover mark without the option" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var r = auditResolver(threaded.io(), .{ .server_metrics = true });
    defer r.deinit();
    try r.ensureState();
    r.noteServer(audit_lo1, .{ .no_reply = null }, 0); // a socket-level failure: no error recorded
    r.noteServer(audit_lo1, .{ .reply = .no_error }, 100);
    r.noteServer(audit_lo1, .{ .reply = .no_error }, 300);
    r.noteServer(audit_lo1, .{ .no_reply = error.Timeout }, 0);
    r.noteServer(audit_lo1, .{ .reply = .serv_fail }, 50);
    var out: [2]ServerStats = undefined;
    try testing.expectEqual(@as(usize, 1), r.serverStats(&out));
    const s = out[0];
    try testing.expectEqual(@as(u64, 5), s.queries);
    try testing.expectEqual(@as(u64, 3), s.replies);
    try testing.expectEqual(@as(u64, 1), s.failure_rcodes);
    try testing.expectEqual(@as(u64, 1), s.timeouts);
    try testing.expectEqual(@as(u64, 1), s.errors);
    try testing.expectEqual(@as(u64, 450), s.rtt_total_ns);
    try testing.expectEqual(@as(u64, 50), s.rtt_last_ns);
    try testing.expectEqual(@as(?u64, 150), s.rttMeanNs());
    // Metrics alone keep no failover mark, failures included.
    try testing.expect(r.state.?.healthOf(audit_lo1) == null);
}

test "noteServer: the failover mark follows the outcome, ring of marks advances" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var r = auditResolver(threaded.io(), .{ .server_failover = .{} });
    defer r.deinit();
    try r.ensureState();
    const st = r.state.?;
    r.noteServer(audit_lo1, .{ .reply = .no_error }, 0); // a good server is not remembered
    try testing.expect(st.healthOf(audit_lo1) == null);
    r.noteServer(audit_lo1, .{ .no_reply = error.Timeout }, 0);
    try testing.expect(st.healthOf(audit_lo1).?.failed);
    st.healthOf(audit_lo1).?.failed_ns = 5; // long ago
    r.noteServer(audit_lo1, .{ .no_reply = error.Timeout }, 0);
    try testing.expect(st.healthOf(audit_lo1).?.failed_ns > 5); // the new failure is dated
    r.noteServer(audit_lo2, .{ .reply = .refused }, 0); // a failure rcode counts as a failure
    try testing.expect(st.healthOf(audit_lo2).?.failed);
    try testing.expect(st.healthOf(audit_lo1) != null); // the second mark did not overwrite the first
    r.noteServer(audit_lo1, .{ .reply = .no_error }, 0);
    try testing.expect(!st.healthOf(audit_lo1).?.failed);
}

test "statsOf: 16 servers kept, the oldest are replaced in turn" {
    var st: State = .{ .locked = .{ .child = testing.allocator } };
    const ip = struct {
        fn at(i: u8) netaddr.Ip {
            return .{ .v4 = .{ 10, 0, 0, i } };
        }
    }.at;
    for (0..18) |i| _ = st.statsOf(ip(@intCast(i)));
    try testing.expectEqual(@as(u8, max_tracked), st.stats_len);
    for (0..18) |i| {
        var present = false;
        for (st.stats[0..st.stats_len]) |x| {
            if (x.server.eql(ip(@intCast(i)))) present = true;
        }
        try testing.expectEqual(i >= 2, present); // servers 0 and 1 were the first to go
    }
    try testing.expectEqual(@as(u64, 0), st.statsOf(ip(17)).queries); // found again, not duplicated
    try testing.expectEqual(@as(u8, max_tracked), st.stats_len);
}

test "rttMeanNs: the mean over the replies, null without any" {
    const s: ServerStats = .{ .server = audit_lo1, .replies = 2, .rtt_total_ns = 400 };
    try testing.expectEqual(@as(?u64, 200), s.rttMeanNs());
    try testing.expectEqual(@as(?u64, null), (ServerStats{ .server = audit_lo1 }).rttMeanNs());
}

test "cookieReplyOk: COOKIE option of 8 or 16..40 bytes carrying our client cookie (RFC 7873 5.2.3)" {
    const client = "CLIENTCK".*;
    var buf: [64]u8 = undefined;
    var rec: [1]message.Record = undefined;
    const none = auditOptMessage(&rec, "");
    try testing.expect(cookieReplyOk(&none, client)); // a server without cookies passes
    for ([_]struct { len: usize, ok: bool }{
        .{ .len = 0, .ok = false },
        .{ .len = 7, .ok = false },
        .{ .len = 8, .ok = true },
        .{ .len = 9, .ok = false },
        .{ .len = 15, .ok = false },
        .{ .len = 16, .ok = true },
        .{ .len = 40, .ok = true },
        .{ .len = 41, .ok = false },
    }) |c| {
        const msg = auditOptMessage(&rec, auditOption(&buf, cookie_option, c.len, &client));
        try testing.expectEqual(c.ok, cookieReplyOk(&msg, client));
    }
    const other = auditOptMessage(&rec, auditOption(&buf, cookie_option, 16, "OTHERCK!"));
    try testing.expect(!cookieReplyOk(&other, client));
}

test "findCookie: skips other options, accepts an empty COOKIE option at the very end" {
    var buf: [64]u8 = undefined;
    var rec: [1]message.Record = undefined;
    // The COOKIE option with no data is exactly four bytes: still an option.
    const empty = auditOptMessage(&rec, auditOption(&buf, cookie_option, 0, ""));
    try testing.expectEqual(@as(usize, 0), findCookie(&empty).?.len);
    // A padding option of 3 bytes first, then a COOKIE of 8.
    var two: [64]u8 = undefined;
    _ = auditOption(&two, padding_option, 3, "xyz");
    _ = auditOption(two[7..], cookie_option, 8, "ABCDEFGH");
    const msg = auditOptMessage(&rec, two[0 .. 7 + 12]);
    try testing.expectEqualStrings("ABCDEFGH", findCookie(&msg).?);
    // A length that runs past the options ends the search.
    const cut = auditOptMessage(&rec, auditOption(&buf, cookie_option, 8, "ABCDEFGH")[0..8]);
    try testing.expect(findCookie(&cut) == null);
}

test "learnCookie: without state everything passes; a foreign client cookie is refused, ours is kept" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var r = auditResolver(threaded.io(), .{});
    defer r.deinit();
    var buf: [64]u8 = undefined;
    var rec: [1]message.Record = undefined;
    const junk = auditOptMessage(&rec, auditOption(&buf, cookie_option, 16, "NOTOURS!"));
    try testing.expect(r.learnCookie(audit_lo1, &junk)); // no state: cookies are off
    r.options.cookies = true;
    try r.ensureState();
    try testing.expect(!r.learnCookie(audit_lo1, &junk));
    const client = r.clientCookie(audit_lo1).?;
    const good = auditOptMessage(&rec, auditOption(&buf, cookie_option, 16, &client));
    try testing.expect(r.learnCookie(audit_lo1, &good));
    var out: [8 + max_server_cookie]u8 = undefined;
    const sent = r.cookieOption(audit_lo1, &out);
    try testing.expectEqual(@as(usize, 16), sent.len);
    try testing.expectEqualSlices(u8, "SSSSSSSS", sent[8..]);
}

test "encodeFor: no COOKIE over DoH, no padding over plain transports, option count bounded" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var st: State = .{ .locked = .{ .child = testing.allocator } };
    var r = auditResolver(threaded.io(), .{});
    r.state = &st;
    var buf: [message.max_query_len]u8 = undefined;
    const plain_len = (try r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1)).len;
    r.options.cookies = true;
    // Cookies on a plain transport add the option: 4 bytes header + 8 client cookie.
    try testing.expectEqual(plain_len + 12, (try r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1)).len);
    r.options.doh_url = "https://dns.example/dns-query";
    try testing.expectEqual(plain_len, (try r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1)).len);
    r.options.doh_url = null;
    r.options.cookies = false;
    // Padding is for encrypted transports only; UDP/TCP stay as they are.
    try testing.expect(plain_len % 64 != 0);
    r.options.edns_padding_block = 64;
    for ([_]Transport{ .auto, .tcp }) |t| {
        r.options.transport = t;
        try testing.expectEqual(plain_len, (try r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1)).len);
    }
    // More caller options than the message can carry, with an option of ours to add.
    const many: [message.max_edns_options_len / 4 + 3]message.EdnsOption = @splat(.{ .code = 65001, .data = "" });
    r.options.transport = .tls;
    for ([_]usize{ message.max_edns_options_len / 4 + 1, many.len }) |n| {
        r.options.edns_options = many[0..n];
        try testing.expectError(error.InvalidOptions, r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1));
    }
}

test "replayable: of the opcodes only QUERY and NOTIFY may go in 0-RTT data, and a message too short to have one may not" {
    var packet: [12]u8 = @splat(0);
    for (0..16) |opcode| {
        // The bits around the opcode, QR and AA/TC/RD, are not looked at.
        for ([_]u8{ 0x00, 0x87 }) |others| {
            packet[2] = others | @as(u8, @intCast(opcode)) << 3;
            try testing.expectEqual(opcode == 0 or opcode == 4, replayable(&packet));
        }
    }
    packet[2] = 0;
    try testing.expect(replayable(packet[0..3]));
    try testing.expect(!replayable(packet[0..2]));
    try testing.expect(!replayable(""));
}

test "encodeFor: an edns-tcp-keepalive option is refused over .quic and carried over every other transport" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var r = auditResolver(threaded.io(), .{ .edns_udp_size = 1232 });
    var buf: [message.max_query_len]u8 = undefined;
    const bare_len = (try r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1)).len;
    r.options.edns_options = &.{.{ .code = tcp_keepalive_option, .data = "" }};
    // RFC 7828 is about TCP and TLS; RFC 9250 section 5.5.2 forbids the option on a DoQ connection only.
    for ([_]Transport{ .auto, .tcp, .tls }) |t| {
        r.options.transport = t;
        try testing.expectEqual(bare_len + 4, (try r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1)).len);
    }
    r.options.transport = .quic;
    try testing.expectError(error.InvalidOptions, r.encodeFor(&buf, "example.com", .a, 0, true, audit_lo1));
}

test "DoH: Options.doh_round_tripper carries the request, in place of a connection of the client's own" {
    if (!doh_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const Hop = struct {
        var calls: u32 = 0;
        fn roundTrip(_: ?*anyopaque, _: *http.Client, _: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            calls += 1;
            return error.ConnectFailed;
        }
    };
    Hop.calls = 0;
    // Nothing listens at the URL's port: a request that left by a connection would fail as well, uncounted.
    var r = Resolver.init(threaded.io(), testing.allocator, .{
        .doh_url = "http://127.0.0.1:9/dns-query",
        .doh_round_tripper = .{ .round_trip = Hop.roundTrip },
        .timeout_ms = 2000,
        .use_hosts = false,
        .use_search = false,
    });
    defer r.deinit();
    try testing.expectError(error.DohFailed, r.query("example.com", .a));
    try testing.expect(Hop.calls >= 1);
}

test "routeFor: of equally long domains the first listed wins" {
    const a = [_]netaddr.Ip{audit_lo1};
    const b = [_]netaddr.Ip{audit_lo2};
    const routes = [_]Route{
        .{ .domain = "example.com", .servers = &a },
        .{ .domain = "EXAMPLE.com.", .servers = &b },
    };
    try testing.expect(routeFor(&routes, "www.example.com").?.servers[0].eql(audit_lo1));
}

test "asciiName: a lone continuation byte is invalid UTF-8, a name at the 253-byte limit still fits" {
    if (comptime !idna_enabled) return error.SkipZigTest;
    var r = auditResolver(undefined, .{});
    r.options.idna = .{};
    var buf: [message.max_name_text_len]u8 = undefined;
    try testing.expectError(error.BadName, r.asciiName("a\x80b.example", &buf));
    // 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes; the last label starts with a fullwidth
    // "a" (U+FF41, three UTF-8 bytes) that UTS #46 maps to ASCII "a".
    const lab63: [63]u8 = @splat('b');
    const tail60: [60]u8 = @splat('c');
    const input = lab63 ++ ".".* ++ lab63 ++ ".".* ++ lab63 ++ ".\u{ff41}".* ++ tail60;
    const want = lab63 ++ ".".* ++ lab63 ++ ".".* ++ lab63 ++ ".a".* ++ tail60;
    try testing.expectEqual(@as(usize, message.max_name_text_len), want.len);
    try testing.expectEqualStrings(&want, try r.asciiName(&input, &buf));
}

test "a canceled read of resolv.conf or hosts is error.Canceled, and nothing of it is kept" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "resolv.conf", .data = "nameserver 192.0.2.1\n" });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "192.0.2.7 h.test\n" });
    var conf_buf: [std.fs.max_path_bytes]u8 = undefined;
    const conf = try std.mem.print(&conf_buf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    var hosts_buf: [std.fs.max_path_bytes]u8 = undefined;
    const hosts = try std.mem.print(&hosts_buf, ".zig-cache/tmp/{s}/hosts", .{&tmp.sub_path});

    const Body = struct {
        fn load(on: std.Io, path: []const u8) !void {
            var r = Resolver.init(on, testing.allocator, .{ .resolv_conf_path = path });
            defer r.deinit();
            try testing.expectError(error.Canceled, r.ensureConfig());
            try testing.expect(r.conf == null);
            try r.ensureConfig();
            try testing.expectEqual(1, r.conf.?.servers().len);
        }
        /// Loaded before: a canceled look at the file keeps the copy.
        fn recheck(on: std.Io, path: []const u8) !void {
            var r = Resolver.init(testing.io, testing.allocator, .{ .resolv_conf_path = path, .resolv_conf_recheck_ms = 0 });
            defer r.deinit();
            try r.ensureConfig();
            const own = r.io;
            r.io = on;
            defer r.io = own;
            r.refreshConfig();
            try testing.expect(r.conf != null);
        }
        fn byName(on: std.Io, path: []const u8) !void {
            var r = Resolver.init(on, testing.allocator, .{ .hosts_path = path });
            defer r.deinit();
            try testing.expectError(error.Canceled, r.lookupIp("h.test"));
        }
        fn byAddress(on: std.Io, path: []const u8) !void {
            var r = Resolver.init(on, testing.allocator, .{ .hosts_path = path });
            defer r.deinit();
            try testing.expectError(error.Canceled, r.reverse(.{ .v4 = .{ 192, 0, 2, 7 } }));
        }
    };
    const Stat = testkit.cancel.At("dirStatFile");
    const Open = testkit.cancel.At("dirOpenFile");
    try Stat.arrivesAt(0, true, Body.load, .{ Stat.io(), conf });
    try Open.arrivesAt(0, true, Body.load, .{ Open.io(), conf });
    try Stat.arrivesAt(0, false, Body.recheck, .{ Stat.io(), conf });
    try Open.arrivesAt(0, true, Body.byName, .{ Open.io(), hosts });
    try Open.arrivesAt(0, true, Body.byAddress, .{ Open.io(), hosts });
}

test "OutOfMemory reading the hosts file is passed on, not taken for no file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "hosts", .data = "192.0.2.7 h.test\n" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const hosts = try std.mem.print(&buf, ".zig-cache/tmp/{s}/hosts", .{&tmp.sub_path});
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var r = Resolver.init(testing.io, failing.allocator(), .{ .hosts_path = hosts });
    defer r.deinit();
    try testing.expectError(error.OutOfMemory, r.readHosts());
}

/// Answers every A with 127.0.0.1 and every AAAA with ::1, until idle. An AAAA
/// query that carries an OPT record is answered FORMERR when `aaaa_no_edns`.
/// Ends on `stop`; the idle bound only keeps a failing test from hanging.
const LoopbackStub = struct {
    io: std.Io,
    sock: net.Socket,
    aaaa_no_edns: bool = false,

    fn stop(st: *LoopbackStub) void {
        st.sock.send(st.io, &st.sock.address, "x") catch {};
    }

    fn run(st: *LoopbackStub) void {
        st.serve() catch |err| std.debug.print("LoopbackStub: {t}\n", .{err});
    }

    fn serve(st: *LoopbackStub) !void {
        var rbuf: [message.max_query_len]u8 = undefined;
        while (true) {
            const t: std.Io.Timeout = .{ .duration = .{ .raw = .fromMilliseconds(5000), .clock = .awake } };
            const inc = st.sock.receiveTimeout(st.io, &rbuf, t.toDeadline(st.io)) catch |err| switch (err) {
                error.Timeout => return,
                else => |e| return e,
            };
            const q = inc.data;
            if (q.len < message.header_len) return;
            const qlen = EchoStub.questionLen(q[message.header_len..]);
            const question = q[message.header_len..][0..qlen];
            const aaaa = std.mem.readInt(u16, question[qlen - 4 ..][0..2], .big) == 28;
            const has_opt = std.mem.readInt(u16, q[10..12], .big) > 0;
            const rr_a = "\xc0\x0c" ++ "\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04" ++ "\x7f\x00\x00\x01";
            const rr_aaaa = "\xc0\x0c" ++ "\x00\x1c\x00\x01\x00\x00\x00\x3c\x00\x10" ++ @as([15]u8, @splat(0)) ++ "\x01";
            var out: [512]u8 = undefined;
            const resp = if (aaaa and has_opt and st.aaaa_no_edns)
                stubResponse(&out, q, 0x8181, question, "", 0)
            else
                stubResponse(&out, q, 0x8180, question, if (aaaa) rr_aaaa else rr_a, 1);
            try st.sock.send(st.io, &inc.from, resp);
        }
    }
};

test "lookupIp: what the parallel AAAA query learned is kept -- EDNS refusal, rotation -- and both share one per-server state" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: LoopbackStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}), .aaaa_no_edns = true };
    defer stub.sock.close(io);
    var fut = try io.concurrent(LoopbackStub.run, .{&stub});
    defer fut.await(io);
    defer stub.stop();

    const twice = [_]netaddr.Ip{ .{ .v4 = .{ 127, 0, 0, 1 } }, .{ .v4 = .{ 127, 0, 0, 1 } } };
    // `server_metrics` needs state on the heap: a copy that made its own would leak it.
    var r = Resolver.init(io, testing.allocator, .{ .servers = &twice, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .use_search = false, .rotate = true, .server_metrics = true });
    defer r.deinit();
    var found = try r.lookupIp("example.com.");
    defer found.deinit();
    try testing.expectEqual(@as(usize, 2), found.items.len);
    // RFC 6724: ::1 sorts before 127.0.0.1, though the A answer is taken first.
    if (builtin.os.tag == .linux) try testing.expect(found.items[0] == .v6);
    try testing.expect(r.refusedEdns(twice[0]));
    // A took server 0, AAAA server 1: the next query starts after both.
    try testing.expectEqual(@as(usize, 2), r.rotate_next);
}

test "lookupIp: resolv.conf ndots decides the order; an answer for one family alone carries no refresh detail" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: net.IpAddress = .{ .ip4 = .loopback(0) };
    var stub: LoopbackStub = .{ .io = io, .sock = addr.bind(io, .{ .mode = .dgram }) catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err}) };
    defer stub.sock.close(io);
    var fut = try io.concurrent(LoopbackStub.run, .{&stub});
    defer fut.await(io);
    defer stub.stop();

    try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = "search test\noptions ndots:3\n" });
    var pbuf: [256]u8 = undefined;
    const path = try std.mem.print(&pbuf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    for ([_]Family{ .v4, .v6 }) |family| {
        var r = Resolver.init(io, testing.allocator, .{ .servers = &loopback_servers, .resolv_conf_path = path, .port = stub.sock.address.getPort(), .timeout_ms = 1500, .attempts = 1, .use_hosts = false, .family = family });
        defer r.deinit();
        var found = try r.lookupIp("a.b");
        defer found.deinit();
        try testing.expectEqual(@as(usize, 1), found.items.len);
        try testing.expectEqualStrings("a.b.test", found.canonical.?);
        try testing.expectEqual(@as(?[]const u8, null), found.detail.candidate);
    }
}

test "ensureConfig: OutOfMemory reading resolv.conf is passed on, not read as an empty file" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "resolv.conf", .data = "nameserver 192.0.2.1\n" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const conf = try std.mem.print(&buf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    var failing: std.testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
    var r = Resolver.init(testing.io, failing.allocator(), .{ .resolv_conf_path = conf });
    defer r.deinit();
    try testing.expectError(error.OutOfMemory, r.ensureConfig());
    try testing.expect(r.conf == null);
}

test "refreshConfig: the interval counts from the last look, the first read included" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    const io = testing.io;
    try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = "nameserver 192.0.2.1\n" });
    var buf: [std.fs.max_path_bytes]u8 = undefined;
    const conf = try std.mem.print(&buf, ".zig-cache/tmp/{s}/resolv.conf", .{&tmp.sub_path});
    var r = Resolver.init(io, testing.allocator, .{ .resolv_conf_path = conf, .resolv_conf_recheck_ms = 3_600_000 });
    defer r.deinit();
    try r.ensureConfig();
    // Just read: a changed file is not looked at yet.
    try tmp.dir.writeFile(io, .{ .sub_path = "resolv.conf", .data = "nameserver 192.0.2.2\nnameserver 192.0.2.3\n" });
    r.refreshConfig();
    try testing.expect(r.conf != null);
    // An interval ago: it is looked at, and dropped as changed.
    const long_ago = std.Io.Clock.Timestamp.now(io, .awake).subDuration(.{ .raw = .fromSeconds(7200), .clock = .awake });
    r.conf_checked = long_ago;
    r.refreshConfig();
    try testing.expect(r.conf == null);
    // Unchanged after an interval: the look itself starts the next one.
    try r.ensureConfig();
    r.conf_checked = long_ago;
    r.refreshConfig();
    try testing.expect(r.conf != null);
    try testing.expect(r.conf_checked.?.raw.nanoseconds > long_ago.raw.nanoseconds);
}

test "DoT: without verification no trust anchors are loaded by a lookup" {
    if (!dot_enabled) return error.SkipZigTest;
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var rig: DotRig = undefined;
    try rig.init(io, .answer, null, .insecure_no_verify);
    defer rig.deinit(io);
    var fut = try io.concurrent(DotStub.run, .{&rig.stub});
    defer fut.await(io);
    // With the store asked for, a load would show.
    rig.r.options.tls_system_roots = true;
    rig.r.options.family = .v4;
    var found = try rig.r.lookupIp("example.com");
    defer found.deinit();
    try testing.expectEqual(@as(usize, 1), found.items.len);
    try testing.expect(!rig.r.dot_ca.scanned);
}

test "DoT: a cancel while the trust anchors load or the key material is drawn is Canceled, not TlsFailed" {
    if (!dot_enabled) return error.SkipZigTest;
    const Body = struct {
        fn anchors(on: std.Io) !void {
            var r = Resolver.init(on, testing.allocator, .{ .servers = &loopback_servers, .transport = .tls, .tls_server_name = "localhost", .use_hosts = false, .use_search = false });
            defer r.deinit();
            try testing.expectError(error.Canceled, r.lookupIp("example.com"));
        }
        fn entropy(on: std.Io) !void {
            var rig: DotRig = undefined;
            try rig.init(testing.io, .answer, null, .insecure_no_verify);
            defer rig.deinit(testing.io);
            rig.r.io = on;
            defer rig.r.io = testing.io;
            // `dotConnect` itself: a query runs it on a task of its own, where the
            // simulated cancel cannot arrive.
            try testing.expectError(error.Canceled, rig.r.dotConnect(loopback_servers[0]));
        }
    };
    const Open = testkit.cancel.At("dirOpenFile");
    const Random = testkit.cancel.At("randomSecure");
    try Open.arrivesAt(0, true, Body.anchors, .{Open.io()});
    try Random.arrivesAt(0, true, Body.entropy, .{Random.io()});
}
