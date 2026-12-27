// SPDX-License-Identifier: MIT

//! Certificates that obtain and renew themselves: the layer
//! `golang.org/x/crypto/acme/autocert` and CertMagic put over an ACME client
//! (design only — clean-room).
//!
//! A `Manager` keeps a set of certificates current. Each `manage` call adds
//! one certificate for a list of names. `maintain` is one step of the
//! upkeep — load from `Storage`, renew when due, back off on failure — and
//! returns when it next has work; `run` is the loop around it for a caller
//! that has no clock of its own. The current certificates go out two ways: a
//! TLS listener asks `certificate` per handshake (and `tlsAlpnMaterial` for
//! ALPN `acme-tls/1`), and `Options.on_event` reports every certificate
//! installed so a caller with its own certificate store can swap it in.
//!
//! What the pieces map to:
//! - **storage** (autocert `Cache`, CertMagic `Storage`): `Options.storage`,
//!   `DirStorage` on disk. A stored certificate is served before any
//!   network call, so a restart with the CA unreachable still serves.
//! - **renewal** (autocert `RenewBefore`, CertMagic ARI): the CA's ARI
//!   window (RFC 9773) when an issuer offers it, else two thirds into the
//!   lifetime (half for certificates of ten days or less); failures back off
//!   from one minute, doubling, to `Options.max_backoff_s`, never sooner than
//!   the CA's `Retry-After`. A certificate that is still valid keeps serving.
//!   A certificate that could not be checked (no memory, no thread) is neither
//!   served nor ordered again: the check is a failure that backs off like the
//!   others. It is stored only while the entry holds no certificate and storage
//!   has none, never over a verified pair; a restart before a check succeeds
//!   then loses it and orders again. Storage that cannot be read with no
//!   certificate held delays an order for `max_unreadable_loads` tries.
//! - **issuers** (CertMagic `Issuer`, `IssuerPolicy`): `addIssuer`, tried in
//!   order (or shuffled); `AcmeIssuer` wraps a `Client`.
//! - **challenges**: the manager answers HTTP-01 (`httpMiddleware`, with
//!   autocert's redirect-to-HTTPS fallback) and TLS-ALPN-01
//!   (`tlsAlpnMaterial`) itself — give `challengeSolvers()` to the
//!   `Client`s. DNS-01 stays the client's (`Options.dns_publisher`, `acmedns`).
//! - **OCSP stapling** (CertMagic's staple maintenance): with `Options.ocsp`
//!   `maintain` keeps an OCSP response per certificate through the caller's
//!   `Stapler` (fetch and verification are theirs; `ocspcache` does both),
//!   hands it out as `Material.ocsp_staple`, and renews a certificate the CA
//!   reports revoked.
//! - **on-demand** (autocert `HostPolicy`, CertMagic `OnDemandConfig`):
//!   `Options.on_demand` obtains a certificate during the first handshake
//!   for a name the policy allows, rate-limited.
//! - **fleet** (CertMagic `Locker`): issuance runs under a storage lock, and
//!   `Options.distributed_challenges` puts challenge data into storage so
//!   whichever node the CA reaches can answer.
//!
//! Every issued chain is checked before it is stored or served: it verifies
//! (RFC 5280, `x509.verifyChain`) up to `Options.trust_anchors` — by
//! default to its own topmost certificate, which still proves the links —
//! the leaf covers every managed name, and the leaf's key is the key that
//! came with it.
//!
//! Concurrency: `certificate`, `tlsAlpnMaterial`, the middleware and the
//! solvers may be called from any thread while `maintain` runs; drive
//! `maintain`/`run` from one thread. Not movable after `init` (the
//! middleware and the solvers point at it).

const std = @import("std");
const http = @import("http");
const router = @import("router");
const pkix = @import("x509");
const rsa = @import("rsa");
const keycodec = @import("keycodec");
const netaddr = @import("netaddr");
const Client = @import("Client.zig");
const jws = @import("jws.zig");
const x509 = @import("x509.zig");
const ownstack = @import("ownstack.zig");
const storage_mod = @import("storage.zig");

const Allocator = std.mem.Allocator;
const Manager = @This();

pub const Storage = storage_mod.Storage;

io: std.Io,
gpa: Allocator,
options: Options,
mutex: std.Io.Mutex = .init,
/// Signalled when an entry stops being busy (on-demand waiters).
idle: std.Io.Condition = .init,
/// Heap slots (stable addresses): each issuer's calls are serialized by its
/// slot's lock — a `Client` must be driven by one thread at a time.
issuers: std.ArrayList(*IssuerSlot) = .empty,
/// Set by `manage`/`addIssuer`, so `run` stops sleeping early.
wake: std.atomic.Value(bool) = .init(false),
entries: std.ArrayList(*Entry) = .empty,
/// Every managed name → its entry; keys borrow the entry's names.
by_name: std.StringHashMapUnmanaged(*Entry) = .empty,
http_tokens: Client.Responder,
tls_alpn: Client.TlsAlpnResponder,
prng: std.Random.DefaultPrng,
node_id_buf: [32]u8 = undefined,
node_id_len: u8 = 0,
limiter: RateLimiter = .{},
/// `maintain` rounds, to visit each entry once per call.
round: u64 = 0,
solver_array: [2]Client.Solver = undefined,

// ── public types ────────────────────────────────────────────────────────────

pub const Options = struct {
    /// Where accounts, certificates and locks live. Required.
    storage: Storage,
    /// Order in which `addIssuer`'s issuers are tried for one certificate.
    issuer_policy: IssuerPolicy = .in_order,
    /// DER trust anchors an issued chain must verify to. Empty: the chain's
    /// own topmost certificate is the anchor — every link and the leaf are
    /// still checked, but not that the top is a root you trust.
    trust_anchors: []const []const u8 = &.{},
    /// Ask issuers for an ARI renewal window (RFC 9773) when they offer one.
    use_ari: bool = true,
    /// Without ARI, renew once this percentage of the lifetime remains
    /// (CertMagic `RenewalWindowRatio`, autocert `RenewBefore`); 0: a
    /// third, half for certificates of ten days or less. 1..99.
    renewal_window_pct: u8 = 0,
    /// The name whose certificate a ClientHello without SNI gets (CertMagic
    /// `DefaultServerName`); null: none.
    default_server_name: ?[]const u8 = null,
    /// How often to re-ask for the ARI window when the CA sends no
    /// `Retry-After` (RFC 9773 §4.3 suggests six hours).
    ari_poll_s: u32 = 6 * 3600,
    /// Ceiling of the failure back-off (1 min, 2 min, 4 min, …). Floored to
    /// 1 s (0 would retry in a busy loop against the CA).
    max_backoff_s: u32 = 6 * 3600,
    /// How long one node's issuance lock lasts; longer than any issuance.
    lock_lease_s: u32 = 15 * 60,
    /// How soon to look again while another node holds the issuance lock.
    /// Floored to 1 s (0 would poll the storage in a busy loop).
    lock_poll_s: u32 = 60,
    /// This node's lock-owner name (1..32 of `[A-Za-z0-9._@+-]`, else `init`
    /// is `InvalidNodeId`); null: a random one per `Manager`. Must be unique per node:
    /// the issuance lock is re-entrant for its owner id, so two nodes (or two
    /// managers on one storage) with the same id both "hold" it.
    node_id: ?[]const u8 = null,
    /// Also write HTTP-01 / TLS-ALPN-01 challenge data to `storage`, and
    /// fall back to it when a token is not found locally: the node the CA
    /// connects to need not be the node that placed the order.
    distributed_challenges: bool = false,
    /// HTTP requests outside the challenge path: redirect GET/HEAD to
    /// `https://` (302) and refuse the rest (400), as autocert's
    /// `HTTPHandler(nil)`; false passes them to the next handler.
    http_redirect: bool = false,
    on_event: ?EventHook = null,
    on_demand: ?OnDemand = null,
    /// Keep an OCSP staple for every certificate whose chain carries its
    /// issuer, through the caller's `Stapler` (CertMagic's OCSP
    /// maintenance); null: none.
    ocsp: ?Ocsp = null,
    /// Time source, epoch seconds; null: the io's real clock.
    clock: ?Clock = null,
    /// Seed for the renewal-time jitter; null: drawn from the io.
    random_seed: ?u64 = null,
};

pub const IssuerPolicy = enum { in_order, random };

/// What a `Stapler` answers for one certificate.
pub const StapleResult = union(enum) {
    /// A verified, current response: DER, allocated with the `gpa` the call was given (the manager owns it from
    /// here), servable until `until` (epoch seconds, normally its `nextUpdate`).
    staple: struct { der: []u8, until: i64 },
    /// The `previous` staple is still good and not due for a refresh: keep it until `until`.
    keep: i64,
    /// The CA's signed answer is "revoked": stop stapling, renew the certificate now.
    revoked,
    /// Nothing to staple for this certificate (the CA runs no OCSP responder for it).
    none,
    /// No answer this time (a soft failure: unreachable responder, a response that does not verify, ...).
    /// `problem` is for the event; `keep_until` is set when the `previous` staple is still servable, so the
    /// manager keeps it.
    failed: struct { problem: []const u8, keep_until: ?i64 = null },
};

/// Gets and verifies OCSP responses; the manager only schedules, stores and serves them. `ocspcache.Cache` does
/// the whole job (discover the responder URL, fetch, verify against the issuer, report `nextUpdate`): see the
/// README for a ten-line adapter. Called from the thread that runs `maintain`, one certificate at a time, outside
/// the manager's lock; it may block on the network.
pub const Stapler = struct {
    ctx: ?*anyopaque = null,
    /// `leaf_der` (issued by `issuer_der`, both DER) at epoch second `now`. `previous` is the staple the manager
    /// holds, or one it loaded from storage after a restart (never trusted: verify it before answering `keep`),
    /// null when there is none. Allocate a `staple` with `gpa`.
    refresh: *const fn (ctx: ?*anyopaque, gpa: Allocator, leaf_der: []const u8, issuer_der: []const u8, previous: ?[]const u8, now: i64) StapleResult,
};

/// OCSP stapling. `maintain` checks each certificate every `interval_s` seconds through `stapler`. A failed check
/// keeps the old staple while the stapler says it is servable (nginx and CertMagic do the same); a `revoked` answer
/// drops the staple and renews the certificate at once. A certificate whose chain does not carry its issuer is
/// left alone.
pub const Ocsp = struct {
    stapler: Stapler,
    /// Seconds between checks (a failed check is retried after a tenth of this, at least a minute); at least 60.
    interval_s: u32 = 3600,
};

const IssuerSlot = struct {
    issuer: Issuer,
    lock: std.Io.Mutex = .init,
};

/// Most issuers one manager tries (`addIssuer` refuses more).
pub const max_issuers = 16;

pub const Clock = struct {
    ctx: ?*anyopaque = null,
    now: *const fn (ctx: ?*anyopaque) i64,
};

/// On-demand issuance: a certificate is obtained during the first TLS
/// handshake for a name nobody `manage`d. Without `allow` an attacker could
/// make the server order a certificate for every name it sends — so it is
/// required. An on-demand entry that holds a certificate stays managed
/// afterwards (renewed by `maintain`, never evicted): the set grows by one
/// entry per allowed name, so `allow` must name a bounded set. Only a name
/// that never got a certificate is forgotten after its failure back-off.
pub const OnDemand = struct {
    ctx: ?*anyopaque = null,
    /// May a certificate be obtained for `name` (lower-case, no trailing
    /// dot)? Called outside the manager's lock; may block briefly.
    allow: *const fn (ctx: ?*anyopaque, name: []const u8) bool,
    /// At most `rate.max` on-demand issuances per `rate.window_s` seconds
    /// (CertMagic's ring-buffer limiter); `max` is capped at 256.
    rate: RateLimit = .{},
    /// After a failed on-demand issuance, handshakes for that name get no
    /// certificate for this long, without asking the CA again.
    failure_backoff_s: u32 = 5 * 60,
    /// How long a handshake waits for an issuance already in flight for its
    /// name, then gets no certificate (autocert bounds the same wait with its
    /// handshake timeout). Not a limit on the handshake that started the
    /// issuance.
    wait_ms: u32 = 30_000,
    /// At most this many on-demand names are held at once (CertMagic's `Cache`
    /// capacity); 0 = no limit. When a new name would pass it, a random idle
    /// one that holds a certificate is forgotten first (its certificate stays
    /// in storage: the next handshake for it loads it from there, no CA call,
    /// but through `allow` and the rate limit like any name not held). Names
    /// being issued are never forgotten, so the count can pass the limit
    /// briefly. `manage`d names do not count and are never forgotten.
    max_cached: u32 = 0,
};

/// `window_s` 0 means no limit; `max` 0 means no on-demand issuance at all.
pub const RateLimit = struct { max: u16 = 10, window_s: u32 = 60 };

/// Something that issues certificates: an ACME CA (`AcmeIssuer`) or
/// anything else that can.
pub const Issuer = struct {
    ctx: *anyopaque,
    /// A storage-safe name (`storage.validKey` characters, no `/`), used in
    /// events and as the account directory (`accountKeyPath`).
    name: []const u8,
    /// Issue a certificate for `req.names`. The result is allocated with
    /// `gpa` and owned by the manager.
    issue: *const fn (ctx: *anyopaque, gpa: Allocator, req: *const IssueRequest, diag: *Diagnostics) IssueError!Issued,
    /// The CA's ARI renewal window for a certificate it issued (RFC 9773);
    /// null when this issuer has none. `error.NotSupported` for "not this
    /// issuer's" or "no ARI here".
    renewal_window: ?*const fn (ctx: *anyopaque, chain_pem: []const u8, diag: *Diagnostics) IssueError!Window = null,
};

pub const IssueRequest = struct {
    /// The names, lower-case, as `manage` was given them.
    names: []const []const u8,
    /// RFC 9773 §5: the ARI CertID of the certificate being replaced.
    replaces: ?[]const u8 = null,
};

/// An issued certificate: PEM chain (leaf first) + leaf key PEM + notAfter.
pub const Issued = Client.Certificate;

pub const Window = struct { start: i64, end: i64, retry_after_s: ?u64 = null };

pub const IssueError = error{ OutOfMemory, IssueFailed, RateLimited, NotSupported };

/// What went wrong in an issuer call, for events and back-off.
pub const Diagnostics = struct {
    retry_after_s: ?u64 = null,
    problem_buf: [256]u8 = undefined,
    problem_len: usize = 0,

    pub fn note(d: *Diagnostics, msg: []const u8) void {
        const n = @min(msg.len, d.problem_buf.len);
        @memcpy(d.problem_buf[0..n], msg[0..n]);
        d.problem_len = n;
    }

    pub fn problem(d: *const Diagnostics) []const u8 {
        return d.problem_buf[0..d.problem_len];
    }
};

pub const EventHook = struct {
    ctx: ?*anyopaque = null,
    /// Called from the thread that did the work, outside the manager's
    /// lock. Everything in `event` is borrowed for the call. The hook must
    /// not call `certificate` for the names of the event (an on-demand entry
    /// is still busy then, and the call would wait for itself).
    call: *const fn (ctx: ?*anyopaque, event: *const Event) void,
};

pub const Event = union(enum) {
    /// A certificate became current for `names`.
    installed: struct {
        names: []const []const u8,
        chain_pem: []const u8,
        key_pem: []const u8,
        not_after: i64,
        source: Source,
        /// The issuer's name for `.issued`, null for `.storage`.
        issuer: ?[]const u8,
    },
    /// Obtaining or renewing failed; the next attempt is at `retry_at`. A
    /// certificate that is still valid keeps serving meanwhile.
    failed: struct {
        names: []const []const u8,
        problem: []const u8,
        retry_at: i64,
    },
    /// A certificate was issued and is served, but writing it to storage
    /// failed: a restart before the next renewal will order it again.
    storage_failed: struct {
        names: []const []const u8,
    },
    /// An OCSP check (`Options.ocsp`) finished with news: a new staple, a
    /// revocation (the certificate is renewed at once) or a failure (the old
    /// staple keeps being served while it is valid).
    ocsp: struct {
        names: []const []const u8,
        kind: OcspKind,
        /// The error name for `.failed`, empty otherwise.
        problem: []const u8,
        /// The new staple for `.stapled`, else null.
        response_der: ?[]const u8,
    },

    pub const OcspKind = enum { stapled, revoked, failed };
    pub const Source = enum { storage, issued };
};

/// A caller-owned copy of a current certificate (free with `deinit`, which
/// wipes the key).
pub const Material = struct {
    chain_pem: []u8,
    key_pem: []u8,
    not_after: i64,
    /// The verified DER `OCSPResponse` to staple, while it is still valid
    /// (`Options.ocsp`); null: none.
    ocsp_staple: ?[]u8 = null,

    pub fn deinit(mt: *Material, gpa: Allocator) void {
        if (mt.ocsp_staple) |s| gpa.free(s);
        gpa.free(mt.chain_pem);
        std.crypto.secureZero(u8, mt.key_pem);
        gpa.free(mt.key_pem);
        mt.* = undefined;
    }
};

pub const Error = error{
    OutOfMemory,
    /// A name is not a valid hostname, wildcard or IP literal, or the list
    /// is empty or too long.
    InvalidName,
    /// A name is already managed (by this or another `manage` call).
    AlreadyManaged,
};

/// With no certificate held, how many attempts in a row take an unreadable
/// storage (`StorageFailed`) as a reason to wait; the next one orders, as
/// serving from memory is better than serving nothing.
pub const max_unreadable_loads = 3;

/// Most names on one certificate (Let's Encrypt allows 100).
pub const max_names = 100;

// ── lifecycle ───────────────────────────────────────────────────────────────

/// `InvalidNodeId`: `options.node_id` is not 1..32 of `[A-Za-z0-9._@+-]`.
pub fn init(io: std.Io, gpa: Allocator, options: Options) error{InvalidNodeId}!Manager {
    var seed: u64 = undefined;
    if (options.random_seed) |s| seed = s else io.random(std.mem.asBytes(&seed));
    var m: Manager = .{
        .io = io,
        .gpa = gpa,
        .options = options,
        .http_tokens = Client.Responder.init(gpa),
        .tls_alpn = Client.TlsAlpnResponder.init(gpa),
        .prng = std.Random.DefaultPrng.init(seed),
    };
    if (options.node_id) |id| {
        // Refused, never truncated: a truncated id could collide with
        // another node's and defeat the (re-entrant) issuance lock.
        if (id.len == 0 or id.len > m.node_id_buf.len or !storage_mod.validKey(id) or std.mem.findScalar(u8, id, '/') != null)
            return error.InvalidNodeId;
        @memcpy(m.node_id_buf[0..id.len], id);
        m.node_id_len = @intCast(id.len);
    } else {
        var raw: [8]u8 = undefined;
        io.random(&raw);
        const hex = std.fmt.bytesToHex(raw, .lower);
        @memcpy(m.node_id_buf[0..hex.len], &hex);
        m.node_id_len = hex.len;
    }
    return m;
}

/// No call may be in flight.
pub fn deinit(m: *Manager) void {
    for (m.entries.items) |e| m.freeEntry(e);
    m.entries.deinit(m.gpa);
    m.by_name.deinit(m.gpa);
    for (m.issuers.items) |slot| m.gpa.destroy(slot);
    m.issuers.deinit(m.gpa);
    m.http_tokens.deinit();
    m.tls_alpn.deinit();
    m.* = undefined;
}

fn nodeId(m: *const Manager) []const u8 {
    return m.node_id_buf[0..m.node_id_len];
}

fn now(m: *Manager) i64 {
    if (m.options.clock) |c| return c.now(c.ctx);
    return std.Io.Clock.real.now(m.io).toSeconds();
}

/// Add an issuer (at most `max_issuers`); `Issuer.ctx` must outlive the
/// manager. The manager calls one issuer from one thread at a time (on-demand
/// handshakes and `maintain` take turns), so a `Client` behind an
/// `AcmeIssuer` is never driven concurrently — do not share one `Client`
/// between two issuers.
pub fn addIssuer(m: *Manager, issuer: Issuer) error{ OutOfMemory, TooManyIssuers }!void {
    const slot = try m.gpa.create(IssuerSlot);
    errdefer m.gpa.destroy(slot);
    slot.* = .{ .issuer = issuer };
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    if (m.issuers.items.len >= max_issuers) return error.TooManyIssuers;
    try m.issuers.append(m.gpa, slot);
    m.wake.store(true, .release);
}

/// The HTTP-01 and TLS-ALPN-01 solvers that publish through this manager:
/// set them as `Client.Options.solvers` of every client an `AcmeIssuer`
/// wraps. Valid for the manager's lifetime.
pub fn challengeSolvers(m: *Manager) []const Client.Solver {
    m.solver_array = .{
        .{ .ctx = m, .type = .http_01, .present = presentHttp01, .cleanup = cleanupHttp01 },
        .{ .ctx = m, .type = .tls_alpn_01, .present = presentTlsAlpn01, .cleanup = cleanupTlsAlpn01 },
    };
    return &m.solver_array;
}

// ── the managed set ─────────────────────────────────────────────────────────

const Cert = struct {
    chain_pem: []u8,
    key_pem: []u8,
    not_before: i64,
    not_after: i64,

    fn deinit(ct: *Cert, gpa: Allocator) void {
        gpa.free(ct.chain_pem);
        std.crypto.secureZero(u8, ct.key_pem);
        gpa.free(ct.key_pem);
        ct.* = undefined;
    }
};

const Unchecked = struct {
    got: Issued,
    /// The issuer's name (`Issuer.name`, the caller's).
    issuer: []const u8,
    /// `force_gen` when it was ordered.
    gen: u32,
};

const Entry = struct {
    /// Lower-case names, owned; `names[0]` names the storage files.
    names: [][]u8,
    /// Storage key stem, `certificates/<names[0], sanitized>`, owned.
    stem: []u8,
    on_demand: bool,
    cert: ?Cert = null,
    /// Issued, but there was no memory or thread to check it: checked again at
    /// the next attempt instead of ordering another. Only the thread that holds
    /// the busy entry touches it.
    unchecked: ?Unchecked = null,
    /// Attempts in a row that could not read the storage while no certificate
    /// was held; at `max_unreadable_loads` one is ordered. Same owner.
    unreadable: u8 = 0,
    renew_at: i64 = 0,
    /// Next ARI poll; null = no ARI for this certificate.
    ari_at: ?i64 = null,
    ari_start: i64 = 0,
    ari_end: i64 = 0,
    /// The OCSP staple (DER) and the epoch second it stops being servable.
    staple: ?[]u8 = null,
    staple_until: i64 = 0,
    /// Next OCSP check; 0 = none (OCSP off, or nothing to staple).
    ocsp_at: i64 = 0,
    failures: u32 = 0,
    /// Set after a failure or while another node holds the lock: the next
    /// attempt, overriding the renewal schedule. 0 = none.
    retry_at: i64 = 0,
    /// `renewAt`: issue a new certificate from this time on, whatever the
    /// schedule says. Cleared by the certificate that answers it.
    force_at: ?i64 = null,
    /// Counts `renewAt` calls, so a request made while a certificate was
    /// being obtained is not cleared by it.
    force_gen: u32 = 0,
    /// A step (maintain or on-demand) is working on it outside the lock.
    busy: bool = false,
    /// `unmanage`d while busy: freed when the step finishes.
    removed: bool = false,
    visited_round: u64 = 0,

    fn forced(e: *const Entry, t: i64) bool {
        return if (e.force_at) |at| t >= at else false;
    }

    fn dueAt(e: *const Entry) i64 {
        if (e.retry_at != 0) return e.retry_at;
        if (e.cert == null) return 0;
        const due = @min(e.renew_at, e.ari_at orelse std.math.maxInt(i64), e.force_at orelse std.math.maxInt(i64));
        return if (e.ocsp_at != 0) @min(due, e.ocsp_at) else due;
    }
};

/// Keep one certificate covering `names` current: loaded from storage or
/// obtained on the next `maintain`. Names are hostnames, `*.` wildcards
/// (they need a DNS-01 issuer) or IP literals; they are lower-cased. A name
/// twice in the list (case aside) is `error.InvalidName`.
///
/// The storage files are named after `names[0]`: two managers sharing one
/// storage (a fleet) must give the same list, first name included, or they
/// neither share the certificate nor the issuance lock.
pub fn manage(m: *Manager, names: []const []const u8) Error!void {
    _ = try m.addEntry(names, false);
    m.wake.store(true, .release);
}

/// `on_demand` entries are created busy, in the same lock hold that makes
/// them findable: no other thread can free or start one before its creator
/// has it.
fn addEntry(m: *Manager, names: []const []const u8, on_demand: bool) Error!*Entry {
    if (names.len == 0 or names.len > max_names) return error.InvalidName;
    for (names) |n| if (!validName(n)) return error.InvalidName;
    // One name twice (also differing in case only) would be inserted into
    // `by_name` twice.
    for (names, 0..) |n, i| for (names[0..i]) |p| if (std.ascii.eqlIgnoreCase(n, p)) return error.InvalidName;

    const e = try m.gpa.create(Entry);
    errdefer m.gpa.destroy(e);
    const owned = try m.gpa.alloc([]u8, names.len);
    var filled: usize = 0;
    errdefer {
        for (owned[0..filled]) |n| m.gpa.free(n);
        m.gpa.free(owned);
    }
    for (names, owned) |n, *slot| {
        slot.* = try std.ascii.allocLowerString(m.gpa, n);
        filled += 1;
    }
    var stem_buf: [storage_mod.max_key_len]u8 = undefined;
    const stem = try m.gpa.dupe(u8, certStem(&stem_buf, owned[0]));
    errdefer m.gpa.free(stem);
    e.* = .{ .names = owned, .stem = stem, .on_demand = on_demand, .busy = on_demand };

    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    for (owned) |n| if (m.by_name.contains(n)) return error.AlreadyManaged;
    try m.entries.ensureUnusedCapacity(m.gpa, 1);
    try m.by_name.ensureUnusedCapacity(m.gpa, @intCast(owned.len));
    for (owned) |n| m.by_name.putAssumeCapacityNoClobber(n, e);
    m.entries.appendAssumeCapacity(e);
    return e;
}

/// Renew the certificate that covers `name` (any of its names as `manage`
/// was given them, case and a trailing dot aside) from `not_before` on (epoch
/// seconds; null: now), whatever its own schedule and the CA's ARI window
/// say: after a key compromise or a CA notice. `maintain`/`run` does the
/// work; a failed attempt is retried with the usual back-off until a new
/// certificate is there. A later call replaces the time. The request lives in
/// memory only: it is lost with the manager. False when no such name.
///
/// The stored certificate being replaced is not taken back from storage. In a
/// fleet, a newer one another node stored satisfies the request, but the other
/// nodes pick it up on their own schedules: call this on each.
pub fn renewAt(m: *Manager, name: []const u8, not_before: ?i64) bool {
    var lower_buf: [255]u8 = undefined;
    const trimmed = std.mem.trimEnd(u8, name, ".");
    if (trimmed.len == 0 or trimmed.len > lower_buf.len) return false;
    const lower = std.ascii.lowerString(&lower_buf, trimmed);
    const t = m.now();
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    const e = m.by_name.get(lower) orelse return false;
    e.force_at = not_before orelse t;
    e.force_gen +%= 1;
    // Asked for now: a back-off from earlier failures does not hold it up.
    if (e.force_at.? <= t and !e.busy) e.retry_at = 0;
    m.wake.store(true, .release);
    return true;
}

/// Stop managing the certificate whose first name is `name` (case-insensitive,
/// a trailing dot is ignored; stored files are kept). False when no such
/// certificate.
pub fn unmanage(m: *Manager, name: []const u8) bool {
    var lower_buf: [255]u8 = undefined; // `*.` + a 253-character name
    const trimmed = std.mem.trimEnd(u8, name, ".");
    if (trimmed.len == 0 or trimmed.len > lower_buf.len) return false;
    const lower = std.ascii.lowerString(&lower_buf, trimmed);
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    const e = m.by_name.get(lower) orelse return false;
    if (!std.mem.eql(u8, e.names[0], lower)) return false;
    for (e.names) |n| _ = m.by_name.remove(n);
    for (m.entries.items, 0..) |x, i| if (x == e) {
        _ = m.entries.orderedRemove(i);
        break;
    };
    if (e.busy) e.removed = true else m.freeEntry(e);
    return true;
}

/// Unlink `e` from the set and free it (lock held, `e` not busy).
fn dropEntryLocked(m: *Manager, e: *Entry) void {
    for (e.names) |n| _ = m.by_name.remove(n);
    for (m.entries.items, 0..) |x, i| if (x == e) {
        _ = m.entries.orderedRemove(i);
        break;
    };
    m.freeEntry(e);
}

fn freeEntry(m: *Manager, e: *Entry) void {
    if (e.cert) |*ct| ct.deinit(m.gpa);
    if (e.unchecked) |*u| freeIssued(m.gpa, &u.got);
    if (e.staple) |st| m.gpa.free(st);
    for (e.names) |n| m.gpa.free(n);
    m.gpa.free(e.names);
    m.gpa.free(e.stem);
    m.gpa.destroy(e);
}

fn validName(name: []const u8) bool {
    const ok = x509.isValidDomain(name) or x509.isValidWildcardDomain(name) or netaddr.parseIp(name) != null;
    if (!ok) return false;
    var buf: [storage_mod.max_key_len]u8 = undefined;
    return storage_mod.validKey(certStem(&buf, name));
}

/// `certificates/<name>` with `*` → `_` and `:` → `+` (storage-key safe;
/// `_` never appears in a hostname a CA issues for).
fn certStem(buf: *[storage_mod.max_key_len]u8, name: []const u8) []const u8 {
    const prefix = "certificates/";
    @memcpy(buf[0..prefix.len], prefix);
    for (name, buf[prefix.len..][0..name.len]) |ch, *o| o.* = switch (ch) {
        '*' => '_',
        ':' => '+',
        else => ch,
    };
    return buf[0 .. prefix.len + name.len];
}

// ── maintain / run ──────────────────────────────────────────────────────────

/// One round of upkeep: every entry that is due is loaded, renewed or has
/// its ARI window refreshed (each at most once per call). Returns the epoch
/// second at which the next entry falls due — call again then (at once
/// when it is not in the future). Failures are reported through
/// `Options.on_event` and rescheduled, never returned.
pub fn maintain(m: *Manager) i64 {
    m.mutex.lockUncancelable(m.io);
    m.round += 1;
    const round = m.round;
    m.mutex.unlock(m.io);

    while (true) {
        const t = m.now();
        m.mutex.lockUncancelable(m.io);
        var pick: ?*Entry = null;
        for (m.entries.items) |e| {
            if (e.busy or e.visited_round == round) continue;
            if (idleOnDemand(e)) continue;
            if (e.dueAt() > t) continue;
            pick = e;
            break;
        }
        const e = pick orelse {
            m.mutex.unlock(m.io);
            break;
        };
        e.busy = true;
        e.visited_round = round;
        m.mutex.unlock(m.io);
        m.step(e, t);
        m.finishStep(e);
    }
    return m.nextDue();
}

fn nextDue(m: *Manager) i64 {
    const t = m.now();
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    // A failed on-demand name is kept only for its back-off (to refuse fast);
    // after that it is forgotten, and the next handshake goes through the
    // policy and the rate limit again. Keeps the set bounded.
    m.sweepIdleOnDemandLocked(t);
    var next: i64 = std.math.maxInt(i64);
    for (m.entries.items) |e| if (!e.busy and !idleOnDemand(e)) {
        next = @min(next, e.dueAt());
    };
    // Nothing managed (or all busy elsewhere): look again in an hour.
    return if (next == std.math.maxInt(i64)) t +| 3600 else next;
}

/// Forget the failed on-demand entries whose back-off is over (lock held).
/// `nextDue` runs it, and so does `certificate` before it adds an entry, so
/// a server that never calls `maintain`/`run` keeps the set bounded too.
fn sweepIdleOnDemandLocked(m: *Manager, t: i64) void {
    var i = m.entries.items.len;
    while (i > 0) {
        i -= 1;
        const e = m.entries.items[i];
        if (!e.busy and idleOnDemand(e) and e.unreadable == 0 and t >= e.retry_at) m.dropEntryLocked(e);
    }
}

/// Holds something the next handshake can get again without the CA.
fn evictable(e: *const Entry) bool {
    return e.cert != null or e.unreadable != 0;
}

/// Forget random idle on-demand entries that hold a certificate until fewer than `max`
/// on-demand entries are held (lock held).
fn evictOnDemandLocked(m: *Manager, max: u32) void {
    while (true) {
        var held: usize = 0;
        var idle: usize = 0;
        for (m.entries.items) |e| if (e.on_demand) {
            held += 1;
            if (!e.busy and evictable(e)) idle += 1;
        };
        if (held < max or idle == 0) return;
        // The io's own randomness: handshake threads reach this, `prng` is the maintain thread's.
        var raw: [8]u8 = undefined;
        m.io.random(&raw);
        var pick = std.mem.readInt(u64, &raw, .little) % idle;
        for (m.entries.items) |e| if (e.on_demand and !e.busy and evictable(e)) {
            if (pick == 0) {
                m.dropEntryLocked(e);
                break;
            }
            pick -= 1;
        };
    }
}

/// `maintain` forever, sleeping in between (at most an hour at a time, so
/// a wall-clock jump is noticed). Returns only when the io cancels it.
pub fn run(m: *Manager) error{Canceled}!void {
    while (true) {
        m.wake.store(false, .release);
        const next = m.maintain();
        var wait_s = std.math.clamp(next -| m.now(), 0, 3600);
        // In one-second steps, so a `manage` or `addIssuer` meanwhile is
        // served within a second rather than at the next due time. The awake
        // clock does not run while the host is suspended, so each step asks
        // the manager's clock (the wall clock) again: a wake-up from suspend
        // finds the due time passed within a second, not after the awake
        // seconds that were left.
        while (wait_s > 0 and !m.wake.load(.acquire)) : (wait_s -= 1) {
            if (m.now() >= next) break;
            const d: std.Io.Clock.Duration = .{ .raw = .fromSeconds(1), .clock = .awake };
            d.sleep(m.io) catch return error.Canceled;
        }
    }
}

/// An on-demand name that never got a certificate is retried by the next
/// handshake that asks for it, not in the background (as CertMagic): a name
/// someone sent once and that cannot validate would otherwise be ordered
/// every few hours forever.
fn idleOnDemand(e: *const Entry) bool {
    // One that holds an unchecked certificate is checked again by `maintain`.
    return e.on_demand and e.cert == null and e.unchecked == null;
}

fn finishStep(m: *Manager, e: *Entry) void {
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    e.busy = false;
    if (e.removed) m.freeEntry(e);
    m.idle.broadcast(m.io);
}

/// The work for one due entry (it is busy; we are outside the lock).
fn step(m: *Manager, e: *Entry, t: i64) void {
    m.mutex.lockUncancelable(m.io);
    const forced = e.forced(t);
    m.mutex.unlock(m.io);
    const needs_cert = e.cert == null or t >= e.renew_at or e.retry_at != 0 or forced;
    if (needs_cert) return m.obtain(e, t);
    if (e.ari_at) |at| if (at <= t) m.pollAri(e, t);
    if (e.ocsp_at != 0 and e.ocsp_at <= t) m.refreshOcsp(e, t);
}

/// Load from storage, else (under the fleet lock) issue.
fn obtain(m: *Manager, e: *Entry, t: i64) void {
    m.mutex.lockUncancelable(m.io);
    const gen = e.force_gen;
    m.mutex.unlock(m.io);
    if (e.unchecked != null) return m.checkUnchecked(e, t);
    if (m.adoptStored(e, t, gen)) return;

    var lock_buf: [storage_mod.max_key_len]u8 = undefined;
    const lock_name = std.mem.print(&lock_buf, "issue/{s}", .{e.stem["certificates/".len..]}) catch unreachable;
    const locked = m.options.storage.tryLock(lock_name, m.nodeId(), t, m.options.lock_lease_s) catch |err| {
        var d: Diagnostics = .{};
        d.note(@errorName(err));
        return m.failed(e, &d, "storage lock failed");
    };
    if (!locked) {
        // Another node is issuing; its result lands in storage.
        m.mutex.lockUncancelable(m.io);
        e.retry_at = t +| @max(m.options.lock_poll_s, 1);
        m.mutex.unlock(m.io);
        return;
    }
    defer m.options.storage.unlock(lock_name, m.nodeId());
    // The other node may have finished between our first look and the lock.
    if (m.adoptStored(e, t, gen)) return;
    m.issue(e, t, gen);
}

/// Install the stored certificate when it is usable and newer than the
/// current one; true when nothing more is to be done now. A check that could
/// not be made (no memory, no thread) says nothing about the stored pair: it
/// is a failure to retry, not a reason to order another certificate.
fn adoptStored(m: *Manager, e: *Entry, t: i64, gen: u32) bool {
    const blob = m.options.storage.load(m.gpa, m.keyOf(e, ".pem").slice()) catch |err| return switch (err) {
        error.OutOfMemory => m.couldNotLook(e),
        // With a certificate held and due, order; with none, wait a few
        // attempts for the stored one.
        error.StorageFailed => e.cert == null and m.unreadableOnce(e),
        error.NotFound => blk: {
            e.unreadable = 0;
            break :blk false;
        },
        error.InvalidKey => false,
    };
    e.unreadable = 0;
    defer {
        std.crypto.secureZero(u8, blob);
        m.gpa.free(blob);
    }
    // The key comes first: walk the blocks, never search across its body.
    const split = x509.pemBlockStart(blob, "CERTIFICATE") orelse return false;
    // The pair already held is not newer, so it needs no check: one that keeps
    // failing for memory or threads must not put off its renewal.
    if (e.cert) |ct| if (std.mem.eql(u8, ct.chain_pem, blob[split..])) return false;
    const leaf = checkPair(m.gpa, e.names, blob[split..], blob[0..split], t, m.options.trust_anchors) catch |err| return switch (err) {
        error.OutOfMemory, error.ThreadUnavailable => m.couldNotLook(e),
        else => false,
    };
    // Newer = issued later (a shorter-lived replacement still counts).
    const had = e.cert != null;
    if (e.cert) |ct| if (leaf.not_before <= ct.not_before) return false;
    const chain_pem = m.gpa.dupe(u8, blob[split..]) catch return m.couldNotLook(e);
    const key_pem = m.gpa.dupe(u8, blob[0..split]) catch {
        m.gpa.free(chain_pem);
        return m.couldNotLook(e);
    };
    m.install(e, .{ .chain_pem = chain_pem, .key_pem = key_pem, .not_before = leaf.not_before, .not_after = leaf.not_after }, t, .storage, null);
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    if (e.forced(t)) {
        // The first load may be the very certificate to be replaced; only a
        // newer one than the one held answers the request.
        if (!had) return false;
        if (e.force_gen == gen) e.force_at = null;
    }
    return t < e.renew_at;
}

/// Count an unreadable storage; true (with a back-off) while the order waits.
fn unreadableOnce(m: *Manager, e: *Entry) bool {
    if (e.unreadable >= max_unreadable_loads) return false;
    e.unreadable += 1;
    var d: Diagnostics = .{};
    m.failed(e, &d, "storage could not be read; no certificate is ordered yet");
    return true;
}

fn couldNotLook(m: *Manager, e: *Entry) bool {
    var d: Diagnostics = .{};
    m.failed(e, &d, "no memory or no thread to check the stored certificate with");
    return true;
}

const KeyBuf = struct {
    buf: [storage_mod.max_key_len + 8]u8 = undefined,
    len: usize = 0,
    fn slice(k: *const KeyBuf) []const u8 {
        return k.buf[0..k.len];
    }
};

fn keyOf(m: *const Manager, e: *const Entry, ext: []const u8) KeyBuf {
    _ = m;
    var k: KeyBuf = .{};
    k.len = (std.mem.print(&k.buf, "{s}{s}", .{ e.stem, ext }) catch unreachable).len;
    return k;
}

/// Ask the issuers in policy order; the first verified result wins.
fn issue(m: *Manager, e: *Entry, t: i64, gen: u32) void {
    e.unreadable = 0;
    var order_buf: [max_issuers]usize = undefined;
    m.mutex.lockUncancelable(m.io);
    const count = m.issuers.items.len;
    var issuers_buf: [max_issuers]*IssuerSlot = undefined;
    @memcpy(issuers_buf[0..count], m.issuers.items);
    for (order_buf[0..count], 0..) |*o, i| o.* = i;
    if (m.options.issuer_policy == .random) m.prng.random().shuffle(usize, order_buf[0..count]);
    // ARI `replaces`: the certificate being renewed, if any.
    const replaces: ?[]u8 = if (e.cert) |ct| (x509.ariCertIdFromPem(m.gpa, ct.chain_pem) catch null) else null;
    m.mutex.unlock(m.io);
    defer if (replaces) |r| m.gpa.free(r);

    var d: Diagnostics = .{};
    if (count == 0) d.note("no issuer configured");
    // The longest Retry-After any issuer asked for: a rate-limited first CA
    // must not be lost behind a second one's plain failure.
    var retry_after: ?u64 = null;
    for (order_buf[0..count]) |idx| {
        const slot = issuers_buf[idx];
        const iss = slot.issuer;
        d = .{};
        const req: IssueRequest = .{ .names = e.names, .replaces = if (m.options.use_ari) replaces else null };
        slot.lock.lockUncancelable(m.io);
        const result = iss.issue(iss.ctx, m.gpa, &req, &d);
        slot.lock.unlock(m.io);
        var got = result catch {
            if (d.retry_after_s) |ra| retry_after = @max(retry_after orelse 0, ra);
            continue;
        };
        const leaf = checkPair(m.gpa, e.names, got.chain_pem, got.key_pem, t, m.options.trust_anchors) catch |err| {
            switch (err) {
                // Nothing was found wrong with it: keep it, order nothing more.
                error.OutOfMemory, error.ThreadUnavailable => return m.keepUnchecked(e, .{ .got = got, .issuer = iss.name, .gen = gen }),
                else => {},
            }
            d.note(issuedProblem(err));
            freeIssued(m.gpa, &got);
            continue;
        };
        return m.adoptIssued(e, t, gen, got, leaf, iss.name, true);
    }
    if (retry_after) |ra| d.retry_after_s = @max(d.retry_after_s orelse 0, ra);
    m.failed(e, &d, "issuance failed");
}

fn issuedProblem(err: CheckError) []const u8 {
    return switch (err) {
        error.KeyMismatch => "issued certificate does not match its key",
        error.NameNotCovered => "issued certificate does not cover every name",
        error.Expired => "issued certificate is not valid now",
        else => "issued chain does not verify",
    };
}

/// Hold `u` (ownership taken) for the next attempt. It is stored only while
/// no certificate is held and storage has none, so that a restart or another
/// node finds it; an unchecked pair never replaces a stored one, and then a
/// restart before the check succeeds orders again.
fn keepUnchecked(m: *Manager, e: *Entry, u: Unchecked) void {
    m.mutex.lockUncancelable(m.io);
    const removed = e.removed;
    m.mutex.unlock(m.io);
    if (removed) {
        var got = u.got;
        freeIssued(m.gpa, &got);
        return;
    }
    // A failed write is tried again when the certificate has been checked.
    if (e.cert == null) m.storeNew(e, u.got.key_pem, u.got.chain_pem);
    e.unchecked = u;
    var d: Diagnostics = .{};
    m.failed(e, &d, "no memory or no thread to check the issued certificate with; it is kept");
}

fn checkUnchecked(m: *Manager, e: *Entry, t: i64) void {
    var u = e.unchecked.?;
    const leaf = checkPair(m.gpa, e.names, u.got.chain_pem, u.got.key_pem, t, m.options.trust_anchors) catch |err| {
        var d: Diagnostics = .{};
        switch (err) {
            error.OutOfMemory, error.ThreadUnavailable => return m.failed(e, &d, "no memory or no thread to check the issued certificate with; it is kept"),
            else => {},
        }
        e.unchecked = null;
        freeIssued(m.gpa, &u.got);
        return m.failed(e, &d, issuedProblem(err));
    };
    // Another node may have stored a newer one meanwhile: that one stays.
    var may_store = true;
    if (m.storedNotBefore(e)) |found| {
        if (found) |stored_nb| if (stored_nb > leaf.not_before) {
            _ = m.adoptStored(e, t, u.gen);
            if (e.cert) |ct| if (ct.not_before >= stored_nb) {
                e.unchecked = null;
                freeIssued(m.gpa, &u.got);
                return;
            };
            // Not checked this time (`adoptStored` scheduled the retry), or
            // not usable: an unusable one is replaced below.
            if (e.retry_at > t) return;
        };
    } else |err| switch (err) {
        error.OutOfMemory => {
            var d: Diagnostics = .{};
            return m.failed(e, &d, "no memory to look at storage with; the certificate is kept");
        },
        // Serve it, but do not write over what cannot be seen.
        error.StorageFailed => may_store = false,
    }
    e.unchecked = null;
    m.adoptIssued(e, t, u.gen, u.got, leaf, u.issuer, may_store);
}

/// When the stored pair's leaf starts; null when there is none to speak of.
fn storedNotBefore(m: *Manager, e: *const Entry) error{ OutOfMemory, StorageFailed }!?i64 {
    const blob = m.options.storage.load(m.gpa, m.keyOf(e, ".pem").slice()) catch |err| return switch (err) {
        error.NotFound, error.InvalidKey => null,
        error.OutOfMemory => error.OutOfMemory,
        error.StorageFailed => error.StorageFailed,
    };
    defer {
        std.crypto.secureZero(u8, blob);
        m.gpa.free(blob);
    }
    const split = x509.pemBlockStart(blob, "CERTIFICATE") orelse return null;
    const der = x509.pemDecode(m.gpa, "CERTIFICATE", blob[split..]) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => null,
    };
    defer m.gpa.free(der);
    const validity = pkix.chain.certValidity(der) catch return null;
    return @intCast(validity.not_before);
}

/// Store and install a checked certificate (ownership of `got` taken).
fn adoptIssued(m: *Manager, e: *Entry, t: i64, gen: u32, issued: Issued, leaf: LeafValidity, issuer: []const u8, may_store: bool) void {
    var got = issued;
    m.mutex.lockUncancelable(m.io);
    const removed = e.removed;
    m.mutex.unlock(m.io);
    if (removed) {
        // `unmanage`d meanwhile: neither stored nor reported.
        freeIssued(m.gpa, &got);
        return;
    }
    // Key and chain in one value, one atomic write (autocert's layout):
    // a crash can never leave a new key beside an old certificate. A
    // storage failure does not stop serving what was just issued, but it
    // is reported: the next start would have to order again.
    const stored = may_store and m.storePair(e, got.key_pem, got.chain_pem);
    m.mutex.lockUncancelable(m.io);
    if (e.forced(t) and e.force_gen == gen) e.force_at = null;
    m.mutex.unlock(m.io);
    m.install(e, .{ .chain_pem = got.chain_pem, .key_pem = got.key_pem, .not_before = leaf.not_before, .not_after = leaf.not_after }, t, .issued, issuer);
    if (!stored) m.emit(&.{ .storage_failed = .{ .names = namesView(e) } });
}

fn storePair(m: *Manager, e: *const Entry, key_pem: []const u8, chain_pem: []const u8) bool {
    const blob = std.mem.concat(m.gpa, u8, &.{ key_pem, "\n", chain_pem }) catch return false;
    defer {
        std.crypto.secureZero(u8, blob);
        m.gpa.free(blob);
    }
    m.options.storage.store(m.keyOf(e, ".pem").slice(), blob) catch return false;
    return true;
}

/// Store an unchecked pair where there is none; best effort.
fn storeNew(m: *Manager, e: *const Entry, key_pem: []const u8, chain_pem: []const u8) void {
    const blob = std.mem.concat(m.gpa, u8, &.{ key_pem, "\n", chain_pem }) catch return;
    defer {
        std.crypto.secureZero(u8, blob);
        m.gpa.free(blob);
    }
    _ = m.options.storage.create(m.gpa, m.keyOf(e, ".pem").slice(), blob) catch return;
}

fn freeIssued(gpa: Allocator, got: *Issued) void {
    std.crypto.secureZero(u8, got.key_pem);
    got.deinit(gpa);
}

/// Make `ct` (ownership taken) current and reschedule, then report it.
fn install(m: *Manager, e: *Entry, ct: Cert, t: i64, source: Event.Source, issuer: ?[]const u8) void {
    var has_ari = false;
    m.mutex.lockUncancelable(m.io);
    if (m.options.use_ari) for (m.issuers.items) |slot| {
        if (slot.issuer.renewal_window != null) has_ari = true;
    };
    if (e.cert) |*old| old.deinit(m.gpa);
    e.cert = ct;
    e.renew_at = ratioRenewAt(ct.not_before, ct.not_after, m.options.renewal_window_pct);
    e.ari_at = if (has_ari) t else null;
    // A new certificate has no staple yet; the first check runs at once.
    if (e.staple) |st| m.gpa.free(st);
    e.staple = null;
    e.ocsp_at = if (m.options.ocsp != null) t else 0;
    e.ari_start = 0;
    e.ari_end = 0;
    e.failures = 0;
    e.retry_at = 0;
    const removed = e.removed;
    m.mutex.unlock(m.io);
    if (removed) return; // `unmanage`d meanwhile: not reported
    // The entry is busy, so `e.cert` cannot change under the hook.
    m.emit(&.{ .installed = .{
        .names = namesView(e),
        .chain_pem = ct.chain_pem,
        .key_pem = ct.key_pem,
        .not_after = ct.not_after,
        .source = source,
        .issuer = issuer,
    } });
}

fn namesView(e: *const Entry) []const []const u8 {
    return @ptrCast(e.names);
}

/// When `pct` percent of the lifetime remains; for `pct` 0, two thirds into
/// the lifetime, half for ten days or less.
fn ratioRenewAt(not_before: i64, not_after: i64, pct: u8) i64 {
    const life = @max(not_after - not_before, 0);
    if (pct >= 1 and pct <= 99) return not_after - @divFloor(life * pct, 100);
    if (life <= 10 * std.time.s_per_day) return not_before + @divFloor(life, 2);
    return not_before + @divFloor(life * 2, 3);
}

/// Back-off after `failures` failures: 1 min doubling, capped.
fn backoffS(failures: u32, cap: u32) i64 {
    const shift: u6 = @intCast(@min(failures -| 1, 20));
    return @min(@as(i64, 60) << shift, @max(cap, 1));
}

/// Record a failed attempt and schedule the next one from the current time
/// (an issuance can last minutes, so not from the round's start).
fn failed(m: *Manager, e: *Entry, d: *const Diagnostics, fallback: []const u8) void {
    const t = m.now();
    m.mutex.lockUncancelable(m.io);
    e.failures +|= 1;
    var wait = backoffS(e.failures, m.options.max_backoff_s);
    if (e.on_demand and e.cert == null) if (m.options.on_demand) |od| {
        wait = @max(wait, od.failure_backoff_s);
    };
    const plain_wait = wait;
    // A CA's Retry-After is a floor, at most a year long; in the last hour
    // of a certificate (below) at most a day.
    var floor: i64 = 0;
    if (d.retry_after_s) |ra| {
        wait = @max(wait, @as(i64, @intCast(@min(ra, 365 * std.time.s_per_day))));
        floor = @intCast(@min(ra, std.time.s_per_day));
    }
    e.retry_at = t +| wait;
    // A valid certificate is retried before it expires, whatever the CA's
    // Retry-After said — but only while that can still help: the cap is the
    // later of "the back-off, at most ten minutes" and "an hour before the
    // end", so an expired certificate keeps the exponential back-off instead
    // of a retry every minute. The Retry-After floor holds even then.
    if (e.cert) |ct| {
        const cap = @max(t +| @min(plain_wait, 600), ct.not_after - 3600);
        e.retry_at = @max(@min(e.retry_at, cap), t +| floor);
    }
    const retry_at = e.retry_at;
    const removed = e.removed;
    m.mutex.unlock(m.io);
    if (removed) return; // `unmanage`d meanwhile: nothing to report
    m.emit(&.{ .failed = .{
        .names = namesView(e),
        .problem = if (d.problem_len != 0) d.problem() else fallback,
        .retry_at = retry_at,
    } });
}

/// Refresh the ARI window (the entry has a certificate and is not due for
/// renewal). The first issuer that answers decides.
fn pollAri(m: *Manager, e: *Entry, t: i64) void {
    var issuers_buf: [max_issuers]*IssuerSlot = undefined;
    m.mutex.lockUncancelable(m.io);
    const count = m.issuers.items.len;
    @memcpy(issuers_buf[0..count], m.issuers.items);
    m.mutex.unlock(m.io);

    const ct = e.cert.?; // busy: stable
    var unsupported = true;
    // The longest Retry-After any issuer gave on a failed poll.
    var retry_after: ?u64 = null;
    for (issuers_buf[0..count]) |slot| {
        const iss = slot.issuer;
        const window_fn = iss.renewal_window orelse continue;
        var d: Diagnostics = .{};
        slot.lock.lockUncancelable(m.io);
        const result = window_fn(iss.ctx, ct.chain_pem, &d);
        slot.lock.unlock(m.io);
        const w = result catch |err| {
            if (err != error.NotSupported) {
                unsupported = false;
                if (d.retry_after_s) |ra| retry_after = @max(retry_after orelse 0, ra);
            }
            continue;
        };
        // RFC 9773 §4.2: the end is after the start. A window that is not
        // says nothing: a failed poll, the schedule stays.
        if (w.end <= w.start) {
            unsupported = false;
            if (w.retry_after_s) |ra| retry_after = @max(retry_after orelse 0, ra);
            continue;
        }
        m.mutex.lockUncancelable(m.io);
        defer m.mutex.unlock(m.io);
        if (w.start != e.ari_start or w.end != e.ari_end) {
            // RFC 9773 §4.2: a random time inside the window, kept until the
            // window moves. Never past the certificate's own end, and never
            // before a tenth of its lifetime: a CA answering a past window
            // for every new certificate would otherwise get an order per
            // `maintain` round (an incident window for an OLD certificate
            // is past that floor and still renews at once).
            e.ari_start = w.start;
            e.ari_end = w.end;
            const info: Client.RenewalInfo = .{ .window_start = w.start, .window_end = w.end, .explanation_url = null, .retry_after_s = null };
            const floor = ct.not_before + @divFloor(@max(ct.not_after - ct.not_before, 0), 10);
            e.renew_at = std.math.clamp(info.pickTime(m.prng.random()), floor, @max(floor, ct.not_after - 3600));
        }
        const poll: i64 = if (w.retry_after_s) |ra| @intCast(@min(ra, 7 * std.time.s_per_day)) else m.options.ari_poll_s;
        e.ari_at = t +| @max(poll, 60);
        return;
    }
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    if (unsupported) {
        e.ari_at = null;
    } else {
        // As on success: the CA's Retry-After (at most a week), a minute at least.
        const poll: i64 = if (retry_after) |ra| @intCast(@min(ra, 7 * std.time.s_per_day)) else m.options.ari_poll_s;
        e.ari_at = t +| @max(poll, 60);
    }
}

/// One OCSP check of the entry's certificate (it is busy, we are outside the lock): hand the leaf, its issuer and
/// the staple we hold (or the stored one) to the `Stapler` and act on its answer.
fn refreshOcsp(m: *Manager, e: *Entry, t: i64) void {
    const oc = m.options.ocsp orelse return;
    const interval: i64 = @max(oc.interval_s, 60);
    const retry: i64 = @max(@divFloor(interval, 10), 60);
    const ct = e.cert.?; // busy: stable
    var arena_state = std.heap.ArenaAllocator.init(m.gpa);
    defer arena_state.deinit();
    const chain = splitPemChain(arena_state.allocator(), ct.chain_pem) catch {
        return m.ocspDone(e, 0); // no usable chain: nothing to staple
    };
    if (chain.len < 2) return m.ocspDone(e, 0); // no issuer to ask for

    var stored: ?[]u8 = null;
    defer if (stored) |b| m.gpa.free(b);
    const previous: ?[]const u8 = if (e.staple) |st| st else blk: {
        stored = m.options.storage.load(m.gpa, m.keyOf(e, ".ocsp").slice()) catch null;
        break :blk stored;
    };
    const had_staple = e.staple != null;
    const res = oc.stapler.refresh(oc.stapler.ctx, m.gpa, chain[0], chain[1], previous, t);
    switch (res) {
        .none => m.ocspDone(e, 0),
        .revoked => m.ocspRevoked(e, t),
        .keep => |until| {
            if (!had_staple) if (previous) |p| m.adoptStaple(e, p, until, false);
            m.ocspDone(e, t +| interval);
        },
        .staple => |s| {
            m.adoptStaple(e, s.der, s.until, true);
            m.gpa.free(s.der);
            m.ocspDone(e, t +| interval);
        },
        .failed => |f| {
            m.emit(&.{ .ocsp = .{ .names = namesView(e), .kind = .failed, .problem = f.problem, .response_der = null } });
            if (!had_staple) if (previous) |p| if (f.keep_until) |until| m.adoptStaple(e, p, until, false);
            m.ocspDone(e, t +| retry);
        },
    }
}

/// Make `der` (copied) the entry's staple, servable until `until`; `fresh` writes it to storage and reports it.
fn adoptStaple(m: *Manager, e: *Entry, der: []const u8, until: i64, fresh: bool) void {
    const copy = m.gpa.dupe(u8, der) catch return;
    m.mutex.lockUncancelable(m.io);
    if (e.staple) |old| m.gpa.free(old);
    e.staple = copy;
    e.staple_until = until;
    const removed = e.removed;
    m.mutex.unlock(m.io);
    if (fresh and !removed) {
        m.options.storage.store(m.keyOf(e, ".ocsp").slice(), copy) catch {};
        m.emit(&.{ .ocsp = .{ .names = namesView(e), .kind = .stapled, .problem = "", .response_der = copy } });
    }
}

fn ocspDone(m: *Manager, e: *Entry, next: i64) void {
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    e.ocsp_at = next;
}

/// The CA says the certificate is revoked: stop stapling, renew now.
fn ocspRevoked(m: *Manager, e: *Entry, t: i64) void {
    m.mutex.lockUncancelable(m.io);
    if (e.staple) |st| m.gpa.free(st);
    e.staple = null;
    e.ocsp_at = 0;
    e.renew_at = t;
    const removed = e.removed;
    m.mutex.unlock(m.io);
    m.options.storage.delete(m.keyOf(e, ".ocsp").slice()) catch {};
    if (removed) return;
    m.emit(&.{ .ocsp = .{ .names = namesView(e), .kind = .revoked, .problem = "", .response_der = null } });
}

fn emit(m: *Manager, event: *const Event) void {
    const hook = m.options.on_event orelse return;
    hook.call(hook.ctx, event);
}

// ── serving ─────────────────────────────────────────────────────────────────

/// The current certificate for a TLS ClientHello's SNI (exact name first,
/// then a single-label wildcard), as a copy the caller frees; null when
/// there is none. An empty `sni` means `Options.default_server_name`.
/// With `Options.on_demand`, an unmanaged name the policy allows is
/// obtained now — the call then blocks for the issuance, and concurrent
/// calls for the same name wait for the same result, at most
/// `OnDemand.wait_ms` (then they get null) — so a call can block up to that
/// long, or for the whole issuance when it is the one that started it. A name
/// whose issuance failed is remembered for its back-off only; every new
/// on-demand name drops the expired failed ones first, so the set stays
/// bounded without `maintain`. The whole issuance (key generation, signing,
/// CSR, and `checkPair` of the result) runs on the calling thread: give a
/// handshake worker at least 512 KiB of stack (`checkPair` reached 51 KiB with
/// an EC issuer and needs up to about 384 KiB when an issuer signs with ML-DSA;
/// ReleaseFast, x86_64; what your `Transport` uses is not counted; the work of an
/// ML-DSA or RSA key runs on threads of its own). A name whose stored material
/// could not be read is tried again after its back-off; `max_unreadable_loads`
/// such tries in a row and a certificate is ordered. (Two allocations per
/// call; a server with a certificate store of its own installs from
/// `Options.on_event` instead and asks here only for on-demand names.)
pub fn certificate(m: *Manager, gpa: Allocator, sni: []const u8) error{OutOfMemory}!?Material {
    var lower_buf: [253]u8 = undefined;
    const want = if (sni.len == 0) m.options.default_server_name orelse return null else sni;
    if (want.len == 0 or want.len > lower_buf.len) return null;
    const name = std.ascii.lowerString(&lower_buf, std.mem.trimEnd(u8, want, "."));
    // Only a hostname is looked up (no `.example.com`, no `*.example.com`).
    if (!x509.isValidDomain(name)) return null;
    const t = m.now(); // the caller's clock, read outside the lock

    var deadline: ?std.Io.Timeout = null;
    m.mutex.lockUncancelable(m.io);
    while (m.lookup(name)) |e| {
        if (e.cert != null) {
            defer m.mutex.unlock(m.io);
            return try copyMaterial(gpa, e, t);
        }
        // Another handshake is obtaining this on-demand name: wait for
        // that result. A `manage`d name's first issuance (which may take
        // minutes) is not waited for — the handshake gets nothing.
        if (e.busy and e.on_demand) {
            const wait_ms = if (m.options.on_demand) |od| od.wait_ms else 0;
            const dl = deadline orelse blk: {
                const d: std.Io.Timeout = (std.Io.Timeout{ .duration = .{ .raw = .fromMilliseconds(wait_ms), .clock = .awake } }).toDeadline(m.io);
                deadline = d;
                break :blk d;
            };
            // The mutex is held again when this returns, an error included.
            // Timed out (or canceled): no certificate for this handshake.
            m.idle.waitTimeout(m.io, &m.mutex, dl) catch {
                m.mutex.unlock(m.io);
                return null;
            };
            continue;
        }
        if (e.on_demand and !e.busy and t >= e.retry_at) {
            // One that holds an unchecked certificate, or is waiting for the
            // storage, goes on where it was: forgetting it would order again.
            if (e.unchecked != null or e.unreadable != 0) {
                e.busy = true;
                m.mutex.unlock(m.io);
                return m.onDemandObtain(gpa, e);
            }
            // A failed on-demand name whose back-off is over: forget it and
            // go through the policy and the rate limit like a new name.
            m.dropEntryLocked(e);
            break;
        }
        m.mutex.unlock(m.io);
        return null;
    }
    m.mutex.unlock(m.io);

    const od = m.options.on_demand orelse return null;
    // An IP literal is never a hostname to order for (and `isValidDomain`
    // accepts a dotted quad): it reaches neither the policy nor the CA.
    if (netaddr.parseIp(name) != null) return null;
    if (!od.allow(od.ctx, name)) return null;

    m.mutex.lockUncancelable(m.io);
    // A server that never runs `maintain` must not accumulate failed names
    // (one entry per distinct SNI the policy lets through).
    m.sweepIdleOnDemandLocked(t);
    if (od.max_cached != 0) m.evictOnDemandLocked(od.max_cached);
    const allowed = m.limiter.take(t, od.rate);
    m.mutex.unlock(m.io);
    if (!allowed) return null;

    // Created busy (see `addEntry`): ours alone until onDemandObtain ends.
    const e = m.addEntry(&.{name}, true) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // Another handshake added it meanwhile: serve (or wait for) that.
        error.AlreadyManaged => return m.certificate(gpa, name),
        error.InvalidName => return null,
    };
    return m.onDemandObtain(gpa, e);
}

fn onDemandObtain(m: *Manager, gpa: Allocator, e: *Entry) error{OutOfMemory}!?Material {
    m.obtain(e, m.now());
    m.mutex.lockUncancelable(m.io);
    defer m.mutex.unlock(m.io);
    const result: ?Material = if (e.cert != null) copyMaterial(gpa, e, m.now()) catch null else null;
    e.busy = false;
    if (e.removed) m.freeEntry(e);
    m.idle.broadcast(m.io);
    return result;
}

fn copyMaterial(gpa: Allocator, e: *const Entry, t: i64) error{OutOfMemory}!Material {
    const ct = e.cert.?;
    const chain = try gpa.dupe(u8, ct.chain_pem);
    errdefer gpa.free(chain);
    const key = try gpa.dupe(u8, ct.key_pem);
    errdefer gpa.free(key);
    // A staple past its `nextUpdate` is never handed out.
    const staple: ?[]u8 = if (e.staple) |st| (if (t <= e.staple_until) try gpa.dupe(u8, st) else null) else null;
    return .{ .chain_pem = chain, .key_pem = key, .not_after = ct.not_after, .ocsp_staple = staple };
}

/// Exact name, then `*.` + parent (one label only). Lock held.
fn lookup(m: *Manager, name: []const u8) ?*Entry {
    if (m.by_name.get(name)) |e| return e;
    const dot = std.mem.findScalar(u8, name, '.') orelse return null;
    var buf: [255]u8 = undefined;
    if (name.len - dot + 1 > buf.len) return null;
    const wild = std.mem.print(&buf, "*{s}", .{name[dot..]}) catch return null;
    return m.by_name.get(wild);
}

/// The TLS-ALPN-01 validation certificate for `sni` while a challenge is in
/// flight (serve it when the ClientHello offers ALPN `acme-tls/1`), else
/// null. With `distributed_challenges`, another node's challenge is found
/// in storage. Caller frees.
pub fn tlsAlpnMaterial(m: *Manager, gpa: Allocator, sni_in: []const u8) error{OutOfMemory}!?Client.TlsAlpnResponder.Material {
    var lower_buf: [253]u8 = undefined;
    const trimmed = std.mem.trimEnd(u8, sni_in, ".");
    if (trimmed.len == 0 or trimmed.len > lower_buf.len) return null;
    const sni = std.ascii.lowerString(&lower_buf, trimmed);
    if (try m.tls_alpn.getMaterial(gpa, sni)) |mat| return mat;
    if (!m.options.distributed_challenges) return null;
    // Every handshake can reach this: only a hostname (reverse names for IPs
    // are hostnames too) costs a storage read.
    if (!x509.isValidDomain(sni)) return null;
    var key_buf: [storage_mod.max_key_len]u8 = undefined;
    const key = std.mem.print(&key_buf, "challenges/tls-alpn-01/{s}", .{sni}) catch return null;
    const blob = m.options.storage.load(gpa, key) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer {
        std.crypto.secureZero(u8, blob);
        gpa.free(blob);
    }
    const cert_der = x509.pemDecode(gpa, "CERTIFICATE", blob) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    errdefer gpa.free(cert_der);
    const at = x509.pemBlockStart(blob, "EC PRIVATE KEY") orelse {
        gpa.free(cert_der);
        return null;
    };
    const key_pem = try gpa.dupe(u8, blob[at..]);
    return .{ .cert_der = cert_der, .key_pem = key_pem };
}

/// The HTTP-01 responder (+ the optional HTTPS redirect), as `router`
/// middleware for the port-80 server.
pub fn httpMiddleware(m: *Manager) router.Middleware {
    return .{ .state = m, .run = httpRun };
}

fn httpRun(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
    const m: *Manager = @ptrCast(@alignCast(state.?));
    const req = ctx.req;
    const get_or_head = req.method == .get or req.method == .head;
    const prefix = Client.Responder.path_prefix;
    if (get_or_head and std.mem.startsWith(u8, req.path, prefix)) {
        const token = req.path[prefix.len..];
        var buf: [jws.max_key_authorization_len]u8 = undefined;
        if (try m.httpKeyAuthorization(token, &buf)) |ka| {
            ctx.res.setStatus(200);
            try ctx.res.setHeader("Content-Type", "application/octet-stream");
            return ctx.res.writeAll(ka);
        }
        ctx.res.setStatus(404);
        try ctx.res.setHeader("Content-Type", "text/plain");
        return ctx.res.writeAll("unknown ACME challenge token\n");
    }
    if (!m.options.http_redirect) return next.run(ctx);
    if (!get_or_head) {
        ctx.res.setStatus(400);
        try ctx.res.setHeader("Content-Type", "text/plain");
        return ctx.res.writeAll("Use HTTPS\n");
    }
    // Host without the port (autocert does the same): the HTTPS listener
    // is on 443.
    const host_hdr = req.header("host") orelse "";
    const host = hostOnly(host_hdr);
    if (host.len == 0 or !validRedirectHost(host)) {
        ctx.res.setStatus(400);
        try ctx.res.setHeader("Content-Type", "text/plain");
        return ctx.res.writeAll("missing or invalid Host\n");
    }
    var loc_buf: [2048]u8 = undefined;
    const target = if (req.target.len > 0 and req.target[0] == '/') req.target else "/";
    for (target) |ch| if (ch < 0x21 or ch > 0x7e) {
        ctx.res.setStatus(400);
        return;
    };
    const location = std.mem.print(&loc_buf, "https://{s}{s}", .{ host, target }) catch {
        ctx.res.setStatus(414);
        return;
    };
    ctx.res.setStatus(302);
    try ctx.res.setHeader("Location", location);
}

fn hostOnly(h: []const u8) []const u8 {
    if (h.len > 0 and h[0] == '[') { // [v6]:port
        const close = std.mem.findScalar(u8, h, ']') orelse return "";
        return h[0 .. close + 1];
    }
    const colon = std.mem.findScalarLast(u8, h, ':') orelse return h;
    return h[0..colon];
}

/// No header splitting or open redirects through a crafted Host.
fn validRedirectHost(h: []const u8) bool {
    for (h) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '.', '-', '[', ']', ':' => {},
        else => return false,
    };
    return true;
}

fn httpKeyAuthorization(m: *Manager, token: []const u8, buf: []u8) error{OutOfMemory}!?[]const u8 {
    // RFC 8555 §8.1: a token is base64url, at least 128 bits; anything else
    // is not looked up (and never costs a storage read).
    if (token.len == 0 or token.len > 256) return null;
    for (token) |ch| if (!(std.ascii.isAlphanumeric(ch) or ch == '-' or ch == '_')) return null;
    if (m.http_tokens.lookup(token, buf)) |ka| return ka;
    if (!m.options.distributed_challenges) return null;
    var key_buf: [storage_mod.max_key_len]u8 = undefined;
    const key = std.mem.print(&key_buf, "challenges/http-01/{s}", .{token}) catch return null;
    const v = m.options.storage.load(m.gpa, key) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return null,
    };
    defer m.gpa.free(v);
    if (v.len > buf.len) return null;
    @memcpy(buf[0..v.len], v);
    return buf[0..v.len];
}

// ── the solvers ─────────────────────────────────────────────────────────────

fn managerOf(ctx: ?*anyopaque) *Manager {
    return @ptrCast(@alignCast(ctx.?));
}

fn presentHttp01(ctx: ?*anyopaque, req: *const Client.ChallengeRequest) Client.SolverError!void {
    const m = managerOf(ctx);
    try m.http_tokens.set(req.token, req.key_authorization);
    if (!m.options.distributed_challenges) return;
    var key_buf: [storage_mod.max_key_len]u8 = undefined;
    const key = std.mem.print(&key_buf, "challenges/http-01/{s}", .{req.token}) catch return error.SolverFailed;
    m.options.storage.store(key, req.key_authorization) catch |err| {
        m.http_tokens.remove(req.token);
        return if (err == error.OutOfMemory) error.OutOfMemory else error.SolverFailed;
    };
}

fn cleanupHttp01(ctx: ?*anyopaque, req: *const Client.ChallengeRequest) void {
    const m = managerOf(ctx);
    m.http_tokens.remove(req.token);
    if (!m.options.distributed_challenges) return;
    var key_buf: [storage_mod.max_key_len]u8 = undefined;
    const key = std.mem.print(&key_buf, "challenges/http-01/{s}", .{req.token}) catch return;
    m.options.storage.delete(key) catch {};
}

fn presentTlsAlpn01(ctx: ?*anyopaque, req: *const Client.ChallengeRequest) Client.SolverError!void {
    const m = managerOf(ctx);
    var material = try Client.tlsAlpnValidation(m.io, m.gpa, req);
    defer material.deinit(m.gpa);
    var sni_buf: [Client.max_reverse_name_len]u8 = undefined;
    const sni = req.tlsAlpnSni(&sni_buf);
    try m.tls_alpn.set(sni, material.cert_der, material.key_pem);
    if (!m.options.distributed_challenges) return;
    errdefer m.tls_alpn.remove(sni);
    const cert_pem = try x509.pemEncode(m.gpa, "CERTIFICATE", material.cert_der);
    defer m.gpa.free(cert_pem);
    const blob = try std.mem.concat(m.gpa, u8, &.{ cert_pem, material.key_pem });
    defer {
        std.crypto.secureZero(u8, blob);
        m.gpa.free(blob);
    }
    var key_buf: [storage_mod.max_key_len]u8 = undefined;
    const key = std.mem.print(&key_buf, "challenges/tls-alpn-01/{s}", .{sni}) catch return error.SolverFailed;
    m.options.storage.store(key, blob) catch |err|
        return if (err == error.OutOfMemory) error.OutOfMemory else error.SolverFailed;
}

fn cleanupTlsAlpn01(ctx: ?*anyopaque, req: *const Client.ChallengeRequest) void {
    const m = managerOf(ctx);
    var sni_buf: [Client.max_reverse_name_len]u8 = undefined;
    const sni = req.tlsAlpnSni(&sni_buf);
    m.tls_alpn.remove(sni);
    if (!m.options.distributed_challenges) return;
    var key_buf: [storage_mod.max_key_len]u8 = undefined;
    const key = std.mem.print(&key_buf, "challenges/tls-alpn-01/{s}", .{sni}) catch return;
    m.options.storage.delete(key) catch {};
}

// ── checking a certificate before it is served ──────────────────────────────

pub const CheckError = error{
    OutOfMemory,
    /// The PEM holds no certificate, or a certificate does not parse.
    MalformedChain,
    /// The chain does not verify to the anchors (signature, CA flags, EKU).
    Untrusted,
    /// Outside its validity window at the time of the check (or valid only
    /// from more than a day in the future).
    Expired,
    /// A managed name is not in the leaf's subjectAltName.
    NameNotCovered,
    /// The key PEM does not parse, or is not the leaf's key.
    KeyMismatch,
    /// Nothing was found wrong: an ML-DSA key is derived on a thread of its own,
    /// and the system gave none (`jws.ThreadError`).
    ThreadUnavailable,
};

pub const LeafValidity = struct { not_before: i64, not_after: i64 };

/// The checks a certificate passes before a `Manager` stores or serves it:
/// `chain_pem` (leaf first) verifies under RFC 5280 at time `t` to
/// `trust_anchors` (DER; empty: the chain's topmost certificate), with the
/// serverAuth purpose; every one of `names` is covered by the leaf; and
/// `key_pem` (EC, RSA or ML-DSA) is the leaf's key. An ML-DSA public key is
/// derived, and an RSA key loaded, on a thread of its own; an ML-DSA signature of
/// an issuer is verified on the caller's stack. Stack (ReleaseFast, x86_64): 51 KiB
/// with an EC issuer and an ML-DSA leaf; the chain verification of an ML-DSA issuer
/// takes up to 329 KiB (ML-DSA-87). Give the caller 512 KiB.
pub fn checkPair(
    gpa: Allocator,
    names: []const []const u8,
    chain_pem: []const u8,
    key_pem: []const u8,
    t: i64,
    trust_anchors: []const []const u8,
) CheckError!LeafValidity {
    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    const chain = try splitPemChain(arena, chain_pem);
    if (chain.len == 0) return error.MalformedChain;
    const leaf = chain[0];
    const validity = pkix.chain.certValidity(leaf) catch return error.MalformedChain;
    const nb: i64 = @intCast(validity.not_before);
    const na: i64 = @intCast(validity.not_after);
    if (t >= na) return error.Expired;
    // A certificate that starts more than a day ahead of our clock is not
    // one to serve (a little skew is tolerated, see below).
    if (nb -| t > std.time.s_per_day) return error.Expired;

    // A fresh certificate may start a little in the future (clock skew; CAs
    // backdate, not all of them): judge the chain from its own start then.
    const anchors: []const []const u8 = if (trust_anchors.len != 0) trust_anchors else chain[chain.len - 1 ..];
    var verified = pkix.verifyChain(arena, chain, anchors, .{
        .now_sec = @max(t, nb),
        .required_eku = .server_auth,
    }) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.Untrusted,
    };
    _ = &verified;

    for (names) |name| {
        if (netaddr.parseIp(name) == null and !x509.isValidDomain(name) and !x509.isValidWildcardDomain(name))
            return error.NameNotCovered;
        if (!leafCovers(leaf, name)) return error.NameNotCovered;
    }
    try checkKey(gpa, leaf, key_pem);
    return .{ .not_before = nb, .not_after = na };
}

/// Every CERTIFICATE block of a PEM text, decoded (arena-owned); more than
/// `Client.max_chain_certs` is `MalformedChain`.
fn splitPemChain(arena: Allocator, text: []const u8) CheckError![]const []const u8 {
    var list: std.ArrayList([]const u8) = .empty;
    var it: keycodec.pem.Iterator = .init(text);
    while (it.next() catch return error.MalformedChain) |block| {
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) continue;
        // A hostile CA could hand over thousands of blocks; public chains have 2-4.
        if (list.items.len >= Client.max_chain_certs) return error.MalformedChain;
        const buf = try arena.alloc(u8, block.decodedLenBound());
        const der = block.decode(buf) catch return error.MalformedChain;
        try list.append(arena, der);
    }
    return list.items;
}

/// Does the leaf's SAN cover `name`? A plain name may be covered by an exact
/// entry or a wildcard; a wildcard name only by the same literal wildcard
/// (`hostname.verify` compares a host that is not a valid hostname — `*.x`
/// is not — byte for byte, case-insensitively).
fn leafCovers(leaf: []const u8, name: []const u8) bool {
    pkix.hostname.verify(leaf, name) catch return false;
    return true;
}

fn checkKey(gpa: Allocator, leaf: []const u8, key_pem: []const u8) CheckError!void {
    const spki = pkix.spkiOf(leaf) catch return error.MalformedChain;
    if (x509.pemBlockStart(key_pem, "RSA PRIVATE KEY") != null) return checkRsaKey(gpa, spki.der, key_pem);
    // An ML-DSA key (RFC 9881 PKCS#8, seed or both form): the leaf's SPKI names
    // the same id-ml-dsa-* OID and carries the public key the seed derives.
    var ml: x509.MlDsaKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&ml));
    if (x509.mlDsaPrivateKeyFromPem(&ml, key_pem)) {
        var pk_buf: [x509.MlDsaKeyPair.max_public_len]u8 = undefined;
        if (!spki.algorithmIs(x509.mlDsaOid(ml.set)) or spki.parameters != null) return error.KeyMismatch;
        if (!std.mem.eql(u8, try x509.mlDsaPublic(&ml, &pk_buf), spki.key_bits)) return error.KeyMismatch;
        return;
    } else |err| switch (err) {
        error.OutOfMemory, error.ThreadUnavailable => |e| return e,
        else => {},
    } // not an ML-DSA key: the EC and RSA readers below decide
    var pair: jws.AnyKeyPair = undefined;
    defer std.crypto.secureZero(u8, std.mem.asBytes(&pair));
    x509.privateKeyFromPem(&pair, gpa, key_pem) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        // A PKCS#8 `PRIVATE KEY` may hold an RSA key.
        else => return checkRsaKey(gpa, spki.der, key_pem),
    };
    if (!pair.alg().isEc()) return error.KeyMismatch; // ML-DSA was decided above
    var sec1_buf: [jws.AnyPublicKey.max_sec1_len]u8 = undefined;
    const sec1 = pair.publicKey().uncompressedSec1(&sec1_buf);
    if (!std.mem.eql(u8, sec1, spki.key_bits)) return error.KeyMismatch;
}

/// `key_pem` (PKCS#1 or PKCS#8) is the RSA key of the SPKI `spki_der`.
fn checkRsaKey(gpa: Allocator, spki_der: []const u8, key_pem: []const u8) CheckError!void {
    const kp = try gpa.create(rsa.KeyPair);
    defer {
        std.crypto.secureZero(u8, std.mem.asBytes(kp));
        gpa.destroy(kp);
    }
    // `rsa`'s loader needs more stack than a caller is asked to have.
    const loaded = try ownstack.onOwnStack(ownstack.rsa_stack_size, x509.KeyPemError!void, x509.rsaPrivateKeyFromPem, .{ kp, key_pem });
    loaded catch return error.KeyMismatch;
    const cert_pub = rsa.PublicKey.fromDer(spki_der) catch return error.KeyMismatch;
    if (!rsaPublicEql(&cert_pub, &kp.public_key)) return error.KeyMismatch;
}

fn rsaPublicEql(a: *const rsa.PublicKey, b: *const rsa.PublicKey) bool {
    var ab: [rsa.max_modulus_len]u8 = undefined;
    var bb: [rsa.max_modulus_len]u8 = undefined;
    const al = a.n.bits();
    if (al != b.n.bits()) return false;
    const len = (al + 7) / 8;
    a.n.toBytes(ab[0..len], .big) catch return false;
    b.n.toBytes(bb[0..len], .big) catch return false;
    if (!std.mem.eql(u8, ab[0..len], bb[0..len])) return false;
    const ae = a.e.toPrimitive(u32) catch return false;
    const be = b.e.toPrimitive(u32) catch return false;
    return ae == be;
}

// ── account keys ────────────────────────────────────────────────────────────

/// The storage key of an issuer's account key: `accounts/<issuer>/account.key`.
pub fn accountKeyPath(buf: *[storage_mod.max_key_len]u8, issuer_name: []const u8) []const u8 {
    return std.mem.print(buf, "accounts/{s}/account.key", .{issuer_name}) catch buf[0..0];
}

/// `ThreadUnavailable` comes with an ML-DSA key only (`jws.ThreadError`).
pub const AccountKeyError = error{ OutOfMemory, InvalidKey, StorageFailed, MalformedKey, UnsupportedKeyType, ThreadUnavailable };

/// The account key for `issuer_name` from `storage`, or a fresh one of `alg`
/// (ES256/ES384/ES512, ML-DSA-44/65/87; `.rs256` is `UnsupportedKeyType`)
/// generated and stored (autocert keeps its account key in the cache the same
/// way). A stored key is loaded whatever its algorithm: `alg` chooses for a new
/// one only, `Client.rolloverKey` changes an existing account's. An EC key is
/// stored as `EC PRIVATE KEY`, an ML-DSA one as the PKCS#8 `PRIVATE KEY` of its
/// seed. The account key IS the ACME account: losing it means a new account. The fresh key is stored with `Storage.create`, so
/// two nodes of a fleet starting at once both end up with the one that was
/// stored first (the other's is dropped), not one account each. `out` is
/// written in place; wipe it when done.
pub fn loadOrCreateAccountKey(
    out: *jws.AnyKeyPair,
    io: std.Io,
    gpa: Allocator,
    store: Storage,
    issuer_name: []const u8,
    alg: jws.Alg,
) AccountKeyError!void {
    if (alg == .rs256) return error.UnsupportedKeyType;
    var path_buf: [storage_mod.max_key_len]u8 = undefined;
    const path = accountKeyPath(&path_buf, issuer_name);
    if (try loadAccountKey(out, gpa, store, path)) return;
    jws.generateAnyKeyPair(out, alg, io) catch |err| return switch (err) {
        error.UnsupportedAlgorithm => unreachable, // .rs256 refused above
        error.OutOfMemory => error.OutOfMemory,
        error.ThreadUnavailable => error.ThreadUnavailable,
    };
    const pem = try x509.ecPrivateKeyToPem(gpa, out);
    defer {
        std.crypto.secureZero(u8, pem);
        gpa.free(pem);
    }
    const created = store.create(gpa, path, pem) catch |err| return switch (err) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidKey => error.InvalidKey,
        else => error.StorageFailed,
    };
    if (created) return;
    // Another node stored its key between our load and our create: use that.
    if (!try loadAccountKey(out, gpa, store, path)) return error.StorageFailed;
}

/// True with `out` filled when `path` holds a key; false when absent.
fn loadAccountKey(out: *jws.AnyKeyPair, gpa: Allocator, store: Storage, path: []const u8) AccountKeyError!bool {
    if (store.load(gpa, path)) |pem| {
        defer {
            std.crypto.secureZero(u8, pem);
            gpa.free(pem);
        }
        x509.privateKeyFromPem(out, gpa, pem) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.ThreadUnavailable => return error.ThreadUnavailable,
            else => return error.MalformedKey,
        };
        return true;
    } else |err| switch (err) {
        error.NotFound => return false,
        error.OutOfMemory => return error.OutOfMemory,
        error.InvalidKey => return error.InvalidKey,
        error.StorageFailed => return error.StorageFailed,
    }
}

/// A storage-safe issuer name from a directory URL: the host and path with
/// every character outside `[A-Za-z0-9.-]` replaced by `-` (CertMagic keys
/// its storage the same way), e.g.
/// `acme-v02.api.letsencrypt.org-directory`.
pub fn issuerName(buf: *[128]u8, directory_url: []const u8) []const u8 {
    var s = directory_url;
    if (std.mem.find(u8, s, "://")) |i| s = s[i + 3 ..];
    s = std.mem.trim(u8, s, "/");
    const n = @min(s.len, buf.len);
    for (s[0..n], buf[0..n]) |ch, *o| o.* = if (std.ascii.isAlphanumeric(ch) or ch == '.' or ch == '-') ch else '-';
    if (n == 0) {
        buf[0] = '-';
        return buf[0..1];
    }
    return buf[0..n];
}

// ── the ACME issuer ─────────────────────────────────────────────────────────

/// An `Issuer` over a `Client`. The client must use the manager's
/// `challengeSolvers()` for HTTP-01 / TLS-ALPN-01 (or a DNS-01 publisher).
/// Not movable once `issuer()` was taken.
pub const AcmeIssuer = struct {
    client: *Client,
    /// Storage-safe name (`issuerName` of the directory URL is customary).
    name: []const u8,
    /// Per-order options (profile, preferred chain, CSR extensions);
    /// `replaces` is filled per renewal.
    obtain: Client.ObtainOptions = .{},

    pub fn issuer(a: *AcmeIssuer) Issuer {
        return .{ .ctx = a, .name = a.name, .issue = issueFn, .renewal_window = windowFn };
    }

    fn of(ctx: *anyopaque) *AcmeIssuer {
        return @ptrCast(@alignCast(ctx));
    }

    fn issueFn(ctx: *anyopaque, gpa: Allocator, req: *const IssueRequest, diag: *Diagnostics) IssueError!Issued {
        const a = of(ctx);
        var opts = a.obtain;
        opts.replaces = req.replaces;
        var cert = a.client.obtainWith(req.names, opts) catch |err| retry: {
            // A CA may refuse `replaces` (already replaced, another
            // account's certificate): order once more without it.
            if (req.replaces != null and err == error.AcmeProblem) {
                opts.replaces = null;
                break :retry a.client.obtainWith(req.names, opts) catch |err2| return a.fail(diag, err2);
            }
            return a.fail(diag, err);
        };
        defer freeIssued(a.client.gpa, &cert);
        // Hand back memory of the manager's allocator, whatever the client's is.
        const chain = try gpa.dupe(u8, cert.chain_pem);
        errdefer gpa.free(chain);
        const key = try gpa.dupe(u8, cert.key_pem);
        return .{ .chain_pem = chain, .key_pem = key, .not_after = cert.not_after };
    }

    fn fail(a: *AcmeIssuer, diag: *Diagnostics, err: Client.Error) IssueError {
        // The client keeps the last problem document and Retry-After of the
        // last request the CA refused: only an error that came from such a
        // refusal may report them (a transport error would show stale ones).
        const from_ca = switch (err) {
            error.AcmeProblem, error.RateLimited, error.AuthorizationFailed, error.OrderFailed => true,
            else => false,
        };
        if (from_ca) {
            diag.note(a.client.lastProblem() orelse @errorName(err));
            diag.retry_after_s = a.client.retryAfter();
        } else {
            diag.note(@errorName(err));
        }
        return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            error.RateLimited => error.RateLimited,
            else => error.IssueFailed,
        };
    }

    fn windowFn(ctx: *anyopaque, chain_pem: []const u8, diag: *Diagnostics) IssueError!Window {
        const a = of(ctx);
        var info = a.client.renewalInfoPem(chain_pem) catch |err| switch (err) {
            error.NotSupported => return error.NotSupported,
            else => return a.fail(diag, err),
        };
        defer info.deinit(a.client.gpa);
        return .{ .start = info.window_start, .end = info.window_end, .retry_after_s = info.retry_after_s };
    }
};

// ── on-demand rate limiter ──────────────────────────────────────────────────

/// At most `max` events per sliding `window_s` (a ring of timestamps).
const RateLimiter = struct {
    ring: [256]i64 = @splat(std.math.minInt(i64)),
    next: u16 = 0,

    fn take(r: *RateLimiter, t: i64, rate: RateLimit) bool {
        const max = @min(rate.max, r.ring.len);
        if (max == 0) return false;
        // The slot we would overwrite holds the max-th most recent event.
        const slot = r.next % max;
        if (r.ring[slot] != std.math.minInt(i64) and t -| r.ring[slot] < rate.window_s) return false;
        r.ring[slot] = t;
        r.next = @intCast((slot + 1) % max);
        return true;
    }
};

// ── tests of private helpers (the rest are in manager_test.zig) ─────────────

test "no-panic A-5: RateLimiter.take saturates the age of a slot at both ends of time" {
    const rate: RateLimit = .{ .max = 1, .window_s = 60 };
    var r: RateLimiter = .{};
    try std.testing.expect(r.take(-5, rate));
    // maxInt - (-5) does not fit an i64: far past the window, allowed.
    try std.testing.expect(r.take(std.math.maxInt(i64), rate));
    // -5 - maxInt does not fit either: the clock went back, still inside the window.
    try std.testing.expect(!r.take(-5, rate));
}

test "ratioRenewAt: exactly ten days renews at half, one second more at two thirds" {
    const day = std.time.s_per_day;
    try std.testing.expectEqual(@as(i64, 5 * day), ratioRenewAt(0, 10 * day, 0));
    try std.testing.expectEqual(@as(i64, 1000 + 5 * day), ratioRenewAt(1000, 1000 + 10 * day, 0));
    try std.testing.expectEqual(@as(i64, @divFloor((10 * day + 1) * 2, 3)), ratioRenewAt(0, 10 * day + 1, 0));
    // A percentage in 1..99 overrides both rules.
    try std.testing.expectEqual(@as(i64, 10 * day - day), ratioRenewAt(0, 10 * day, 10));
}

test "rsaPublicEql: modulus bytes and exponent both count, a different bit length is never equal" {
    const t = std.testing;
    var n1: [256]u8 = @splat(0xff); // 2048 bits, odd
    var n2 = n1;
    n2[255] = 0xfd; // same length, another odd modulus
    var n3: [255]u8 = @splat(0xff); // 2040 bits
    const a = try rsa.PublicKey.fromBytes(&n1, &.{ 0x01, 0x00, 0x01 });
    const same = try rsa.PublicKey.fromBytes(&n1, &.{ 0x01, 0x00, 0x01 });
    const other_n = try rsa.PublicKey.fromBytes(&n2, &.{ 0x01, 0x00, 0x01 });
    const other_e = try rsa.PublicKey.fromBytes(&n1, &.{0x03});
    const shorter = try rsa.PublicKey.fromBytes(&n3, &.{ 0x01, 0x00, 0x01 });
    try t.expect(rsaPublicEql(&a, &same));
    try t.expect(!rsaPublicEql(&a, &other_n));
    try t.expect(!rsaPublicEql(&a, &other_e));
    try t.expect(!rsaPublicEql(&a, &shorter));
    try t.expect(!rsaPublicEql(&shorter, &a));
}

test "AcmeIssuer.fail: only a CA refusal reports the client's last problem and Retry-After" {
    const c = try std.testing.allocator.create(Client);
    defer std.testing.allocator.destroy(c);
    @memcpy(c.problem_buf[0..5], "stale");
    c.problem_len = 5;
    c.problem_retry_after_s = 3600;
    var ai: AcmeIssuer = .{ .client = c, .name = "t" };
    // A transport error carries no Retry-After and no old problem text.
    for ([_]Client.Error{ error.HttpFailed, error.Timeout, error.PollTimeout }) |err| {
        var d: Diagnostics = .{};
        try std.testing.expect(ai.fail(&d, err) == error.IssueFailed);
        try std.testing.expectEqual(@as(?u64, null), d.retry_after_s);
        try std.testing.expectEqualStrings(@errorName(err), d.problem());
    }
    for ([_]Client.Error{ error.AcmeProblem, error.AuthorizationFailed, error.OrderFailed }) |err| {
        var d: Diagnostics = .{};
        try std.testing.expect(ai.fail(&d, err) == error.IssueFailed);
        try std.testing.expectEqual(@as(?u64, 3600), d.retry_after_s);
        try std.testing.expectEqualStrings("stale", d.problem());
    }
    var d: Diagnostics = .{};
    try std.testing.expect(ai.fail(&d, error.RateLimited) == error.RateLimited);
    try std.testing.expectEqual(@as(?u64, 3600), d.retry_after_s);
}

// ── whole-module mutation run, the last open ids (2026-11-06) ───────────────

/// A minimal certificate around `spki` (only `pkix.spkiOf` reads it).
fn testCertAround(gpa: Allocator, spki: []const u8) ![]u8 {
    const der = @import("testkit").der;
    const sig_alg = "\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const tbs = try der.tlv(arena.allocator(), 0x30, &.{
        "\xa0\x03\x02\x01\x02" ++ "\x02\x01\x01" ++ sig_alg ++ "\x30\x00",
        "\x30\x1e\x17\x0d260101000000Z\x17\x0d270101000000Z" ++ "\x30\x00",
        spki,
    });
    return der.tlv(gpa, 0x30, &.{ tbs, sig_alg ++ "\x03\x02\x00\x00" });
}

/// The SPKI of `x509.test_rsa_pkcs1_pem`'s key; `flip` changes one modulus octet.
fn testRsaSpki(buf: []u8, flip: bool) ![]u8 {
    const kp = try std.testing.allocator.create(rsa.KeyPair);
    defer std.testing.allocator.destroy(kp);
    try x509.rsaPrivateKeyFromPem(kp, x509.test_rsa_pkcs1_pem);
    const der = try kp.public_key.toSpkiDer(buf);
    if (flip) der[der.len - 20] ^= 0x01; // inside the modulus, past its leading octets
    return der;
}

test "mutation: checkPair refuses a name that is no valid domain even when the leaf covers it" {
    // `hostname.verify` strips a trailing dot, so the leaf covers "a.example.";
    // `isValidDomain` does not admit it.
    const fx = @import("testdata/manager_fixtures.zig");
    const chain = fx.a1_crt ++ "\n" ++ fx.ca_pem ++ "\n";
    const t: i64 = 1767225600 + 30 * std.time.s_per_day;
    _ = try checkPair(std.testing.allocator, &.{"a.example"}, chain, fx.a1_key, t, &.{});
    try std.testing.expectError(error.NameNotCovered, checkPair(std.testing.allocator, &.{"a.example."}, chain, fx.a1_key, t, &.{}));
}

test "mutation: checkKey takes the RSA branch for a PKCS#1 key, matches the modulus, refuses another" {
    const gpa = std.testing.allocator;
    const fx = @import("testdata/manager_fixtures.zig");
    var spki_buf: [1024]u8 = undefined;
    const leaf = try testCertAround(gpa, try testRsaSpki(&spki_buf, false));
    defer gpa.free(leaf);
    try checkKey(gpa, leaf, x509.test_rsa_pkcs1_pem);
    // An EC key block before the RSA one: the RSA block is the key (the EC
    // reader would find the EC key first and refuse it as a mismatch).
    try checkKey(gpa, leaf, fx.a1_key ++ x509.test_rsa_pkcs1_pem);
    // Another modulus: a mismatch.
    const other = try testCertAround(gpa, try testRsaSpki(&spki_buf, true));
    defer gpa.free(other);
    try std.testing.expectError(error.KeyMismatch, checkKey(gpa, other, x509.test_rsa_pkcs1_pem));
}

test "mutation: checkRsaKey wipes the RSA key pair before freeing it" {
    const builtin = @import("builtin");
    // `Allocator.free` poisons a block in Debug and ReleaseSafe first.
    if (builtin.mode == .debug or builtin.mode == .safe) return error.SkipZigTest;
    const gpa = std.testing.allocator;
    var spki_buf: [1024]u8 = undefined;
    const leaf = try testCertAround(gpa, try testRsaSpki(&spki_buf, false));
    defer gpa.free(leaf);
    var spy: @import("wipe_test.zig").Spy = .{ .child = gpa, .watch_len = @sizeOf(rsa.KeyPair) };
    try checkKey(spy.allocator(), leaf, x509.test_rsa_pkcs1_pem);
    try std.testing.expectEqual(@as(usize, 1), spy.zero_frees);
    try std.testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

test "mutation 2026-11-12: a chain skips blocks of other labels and refuses a CERTIFICATE block that does not decode" {
    const fx = @import("testdata/manager_fixtures.zig");
    const chain = fx.a1_crt ++ "\n" ++ fx.ca_pem ++ "\n";
    const t: i64 = 1767225600 + 30 * std.time.s_per_day;
    // A key block after the certificates is not a certificate.
    _ = try checkPair(std.testing.allocator, &.{"a.example"}, chain ++ fx.a1_key, fx.a1_key, t, &.{});
    // A CERTIFICATE block with a body that is no base64 is not skipped.
    try std.testing.expectError(error.MalformedChain, checkPair(std.testing.allocator, &.{"a.example"}, chain ++ "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n", fx.a1_key, t, &.{}));
    // An unterminated block is not "the certificates read so far".
    try std.testing.expectError(error.MalformedChain, checkPair(std.testing.allocator, &.{"a.example"}, chain ++ "-----BEGIN CERTIFICATE-----\nAAAA\n", fx.a1_key, t, &.{}));
}

test "mutation 2026-11-12: ratioRenewAt treats a certificate that expires before it starts as a zero lifetime" {
    // notAfter < notBefore (a skewed or hostile CA): the lifetime clamps to 0,
    // so the renewal point is never later than the expiry.
    try std.testing.expectEqual(@as(i64, 1000), ratioRenewAt(2000, 1000, 50));
    try std.testing.expectEqual(@as(i64, 1000), ratioRenewAt(2000, 1000, 1));
    try std.testing.expectEqual(@as(i64, 2000), ratioRenewAt(2000, 1000, 0));
}

test "mutation 2026-12-27: an ML-DSA leaf whose SPKI algorithm carries parameters is a key mismatch" {
    const gpa = std.testing.allocator;
    const SigningCa = @import("signing_ca_test.zig").SigningCa;
    var kp: x509.MlDsaKeyPair = .{ .set = .ml_dsa_44, .seed = @splat(0x31) };
    const csr = try x509.csrDer(gpa, &kp, &.{"a.example"});
    defer gpa.free(csr);
    var ca = try SigningCa.init(gpa, 7, 1735689600, 2051222400);
    defer ca.deinit(gpa);
    const chain = try ca.issue(gpa, csr, 1767225600, 1767225600 + 86400);
    defer gpa.free(chain);
    const key = try x509.mlDsaPrivateKeyToPem(gpa, &kp);
    defer gpa.free(key);
    const leaf = try x509.pemDecode(gpa, "CERTIFICATE", chain);
    defer gpa.free(leaf);
    try checkKey(gpa, leaf, key);

    // NULL parameters after the OID in the SubjectPublicKeyInfo: the three
    // enclosing lengths (certificate, tbs, SPKI) grow by two.
    const alg = "\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x11";
    const at = std.mem.find(u8, leaf, alg).?;
    const odd = try std.mem.concat(gpa, u8, &.{ leaf[0 .. at + alg.len], "\x05\x00", leaf[at + alg.len ..] });
    defer gpa.free(odd);
    odd[at + 1] += 2;
    for ([_]usize{ 0, 4, at - 4 }) |seq| {
        try std.testing.expectEqualSlices(u8, "\x30\x82", odd[seq..][0..2]);
        const len = std.mem.readInt(u16, odd[seq + 2 ..][0..2], .big);
        std.mem.writeInt(u16, odd[seq + 2 ..][0..2], len + 2, .big);
    }
    try std.testing.expectError(error.KeyMismatch, checkKey(gpa, odd, key));
}
