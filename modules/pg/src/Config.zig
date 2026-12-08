// SPDX-License-Identifier: MIT

//! Everything a connection is made with, typed: hosts, credentials, session
//! parameters, TLS (by file path and in memory), limits and hooks. One input
//! to `conn.connect`; a consumer that has typed settings never builds a
//! string.
//!
//! libpq's configuration (a connection string or URI, the `PG*` variables,
//! the password file, the service file, its compiled defaults) is a
//! frontend that fills this: `fromConninfo`, or `fromResolved` over
//! `config.resolve`. Built by hand, the defaults are libpq's (decision D4):
//! port 5432, `sslmode=prefer`, protocol 3.0, `channel_binding=prefer`.
//!
//!     var cfg = try pg.Config.fromConninfo(gpa, "host=db user=app", env, &diag);
//!     defer cfg.deinit();
//!     cfg.notice_handler = …;
//!     const c = try pg.conn.connect(gpa, io, &cfg, null);
//!
//!     // or, typed:
//!     const cfg: pg.Config = .{ .hosts = &.{.{ .host = "db" }}, .user = "app", .password = secret };

const std = @import("std");
const config = @import("config.zig");
const conninfo = @import("conninfo.zig");
const startup = @import("startup.zig");
const scram = @import("scram.zig");
const gss_mod = @import("gss.zig");
const wire = @import("wire.zig");
const message = @import("message.zig");
const ServerError = @import("server_error.zig").ServerError;
const tlsclient = @import("tlsclient");

const Config = @This();
const Allocator = std.mem.Allocator;
const Certificate = std.crypto.Certificate;

/// The strings of a configuration built by `fromConninfo` / `fromResolved`
/// (null for one built by hand, which borrows).
arena: ?std.heap.ArenaAllocator = null,

/// Tried in order (shuffled with `load_balance_hosts = .random`).
hosts: []const Host = &.{.{}},
user: []const u8 = "",
/// Null: the user name.
database: ?[]const u8 = null,
/// For every host that has none of its own (`Host.password`, the password
/// file's).
password: ?[]const u8 = null,
application_name: ?[]const u8 = null,
/// The `options` startup parameter (command-line options for the server).
options: ?[]const u8 = null,
client_encoding: ?[]const u8 = null,
/// `database`, `true`/`on`/… for a replication connection.
replication: ?[]const u8 = null,
/// OAuth (SASL OAUTHBEARER): the issuer the caller trusts (an issuer
/// identifier, or its discovery document's well-known URI), required with
/// `oauth_client_id` when a server asks for OAuth; `oauth_scope` overrides
/// the scope the server asks for. The token comes from `oauth_token`.
oauth_issuer: ?[]const u8 = null,
oauth_client_id: ?[]const u8 = null,
oauth_client_secret: ?[]const u8 = null,
oauth_scope: ?[]const u8 = null,
/// `oauth_ca_file`: the CA bundle libpq's built-in flow trusts for its
/// HTTPS requests. This module has no built-in flow, so it is only handed
/// to the token hook (`oauth.TokenRequest.ca_file`), which talks HTTPS
/// itself (`oauthdevice` over `http`).
oauth_ca_file: ?[]const u8 = null,
/// More startup parameters, sent after the ones above (`fromConninfo` puts
/// libpq's PGDATESTYLE, PGTZ and PGGEQO here).
startup_params: []const wire.StartupParam = &.{},
/// Each address's whole attempt; null: no bound.
connect_timeout: ?std.Io.Duration = null,
/// After a canceled or timed-out call: how long the server gets to answer
/// the cancel request (its error, then ReadyForQuery) before the
/// connection is closed instead.
cancel_drain_timeout: std.Io.Duration = .fromSeconds(5),
/// How `Conn.query` / `exec` send a statement (pgx's modes); `Args.mode`
/// overrides it per call. The default is libpq's PQexecParams.
exec_mode: ExecMode = .exec,
/// The statements (`.cache_statement`) or descriptions (`.cache_describe`)
/// a connection keeps, least recently used dropped first; 0 keeps none
/// (both modes then work as `.describe_exec`).
statement_cache_capacity: usize = 512,
target_session_attrs: config.TargetSessionAttrs = .any,
load_balance_hosts: config.LoadBalanceHosts = .disable,
min_protocol: wire.ProtocolVersion = .v3_0,
max_protocol: wire.ProtocolVersion = .v3_0,
/// The authentication methods the server may use (libpq's `require_auth`);
/// all by default.
allowed_auth: startup.Methods = .full,
channel_binding: config.ChannelBinding = .prefer,
gss_enc_mode: config.GssEncMode = .disable,
/// `requirepeer`: on a Unix socket, the user the server process must run as
/// (its user ID from the socket, named by `/etc/passwd` read through `env`;
/// Linux only, elsewhere the connection is refused as libpq refuses it).
require_peer: ?[]const u8 = null,
/// libpq's TCP keepalive options as given. They are read and applied when a
/// TCP connection is made, as libpq does: a value that is not an integer
/// fails that address (libpq tries the next one); a Unix socket ignores
/// them.
keepalives: Keepalives = .{},
/// Kerberos / GSS-API, the caller's (`gss.Provider`): GSS and SSPI
/// authentication go through it. Null: a server asking for them is refused.
gss: ?gss_mod.Provider = null,
/// `krbsrvname`: the service part of the GSS target (`<service>@<host>`).
krb_service_name: []const u8 = "postgres",
/// `gssdelegation=1`: the client's credentials are delegated.
gss_delegation: bool = false,
tls: Tls = .{},

/// The environment files are read through (the TLS paths, libpq's
/// `~/.postgresql/` defaults) and the key log appended to;
/// `config.Environment.none` reads nothing.
env: config.Environment = .none,
scram_limits: scram.Limits = .{},
/// libpq's `scram_client_key` / `scram_server_key` (PostgreSQL 18, SCRAM
/// pass-through as postgres_fdw's `use_scram_passthrough` forwards it): the
/// ClientKey and ServerKey of the user's SCRAM-SHA-256 secret. Each replaces
/// the key the password would give; with both, no password is needed. Wiped
/// by `deinit`.
scram_client_key: ?[32]u8 = null,
scram_server_key: ?[32]u8 = null,
/// The largest backend message taken after startup (a DataRow, an
/// error). PostgreSQL's own limit for a value is 1 GiB.
max_message_len: u32 = 1 << 30,
/// The most NOTIFYs kept waiting; past it the oldest is dropped and
/// counted in `Conn.notifications_dropped`. At least 1.
max_pending_notifications: usize = 1 << 16,
/// How `pg.libpq`'s results format their error texts (PQsetErrorVerbosity,
/// PQsetErrorContextVisibility; libpq's defaults). The query API's
/// `ServerError.write` takes its own.
verbosity: message.Verbosity = .default,
show_context: message.ContextVisibility = .errors,
/// Which characters take two columns under the error cursor (libpq: East
/// Asian wide and fullwidth). The module ships no Unicode tables; null
/// counts every character as one column.
wide_char: ?*const fn (cp: u21) bool = null,
/// Called with each NoticeResponse after startup, as a typed `ServerError`
/// (valid during the call; `write` gives libpq's text). An ErrorResponse
/// that arrives while no command runs (likely why the server is about to
/// close) comes here too, as libpq's notice receiver gets it. Null: notices
/// are dropped (libpq's default prints them to stderr; a library prints
/// nothing).
notice_handler: ?NoticeHandler = null,
/// Called with each NOTIFY instead of queueing it for
/// `Conn.nextNotification` / `waitNotification` (the strings are valid
/// during the call). Null: queued.
notification_handler: ?NotificationHandler = null,
/// Receives every protocol message both ways, from the first startup
/// packet on (`pg.trace`: libpq's PQtrace text is `trace.LibpqText`).
tracer: ?@import("trace.zig").Tracer = null,
/// The password for each attempt, asked for when the attempt starts
/// (rotating secrets, a vault, a cloud token), over `Host.password` and
/// `password`. libpq's PQsetAuthDataHook is process-wide; this is the
/// connection's.
credentials: ?Credentials = null,
/// Gives the OAuth bearer token when a server asks for OAuth (libpq's
/// PQAUTHDATA_OAUTH_BEARER_TOKEN hook; libpq's built-in device flow is not
/// provided). Null: such a server cannot be connected to.
oauth_token: ?@import("oauth.zig").TokenHook = null,
/// Runs on each connection once it is ready (after `target_session_attrs`
/// accepted it): session setup, or a check of the caller's own; a
/// rejection moves on to the next host, as a server of the wrong kind does.
after_connect: ?AfterConnect = null,
/// Makes the byte stream to each address instead of a socket.
dial: ?@import("conn.zig").Dialer = null,

pub const NoticeHandler = struct {
    ctx: ?*anyopaque = null,
    handle: *const fn (ctx: ?*anyopaque, notice: *const ServerError) void,
};

pub const NotificationHandler = struct {
    ctx: ?*anyopaque = null,
    handle: *const fn (ctx: ?*anyopaque, pid: i32, channel: []const u8, payload: []const u8) void,
};

/// What `Credentials.password` is asked for.
pub const CredentialsRequest = struct {
    host_index: usize,
    host: Host,
    user: []const u8,
    database: ?[]const u8,
};

pub const CredentialsError = Allocator.Error || error{
    /// No credentials: the connect fails with this error.
    CredentialsUnavailable,
};

pub const Credentials = struct {
    ctx: ?*anyopaque = null,
    /// The password for this attempt, allocated with `gpa`: the module
    /// wipes and frees it after the attempt. Null: the configuration's.
    password: *const fn (ctx: ?*anyopaque, gpa: Allocator, req: CredentialsRequest) CredentialsError!?[]u8,
};

pub const AfterConnect = struct {
    ctx: ?*anyopaque = null,
    run: *const fn (ctx: ?*anyopaque, c: *@import("conn.zig").Conn) error{Rejected}!void,
};

pub const Host = struct {
    /// A name or address to look up, or a Unix socket's directory (`/…`)
    /// or abstract name (`@…`); null with no `hostaddr`: "localhost".
    host: ?[]const u8 = null,
    /// A numeric address connected to instead of looking `host` up; `host`
    /// is then only the name TLS checks and SNI sends.
    hostaddr: ?[]const u8 = null,
    port: Port = .{ .number = 5432 },
    /// The password for this host (the password file's), over
    /// `Config.password`.
    password: ?[]const u8 = null,

    /// A port as the string gave it: libpq stops the whole connect at a
    /// port that is not a number, and skips a host whose port is out of
    /// range, when it reaches that host.
    pub const Port = union(enum) { number: u16, invalid, out_of_range };

    pub fn kind(h: Host) config.Host.Kind {
        if (nonEmpty(h.hostaddr) != null) return .address;
        const n = nonEmpty(h.host) orelse return .name;
        return if (n[0] == '/' or n[0] == '@') .unix_socket else .name;
    }

    /// The name looked up for a `.name` host.
    pub fn name(h: Host) []const u8 {
        return nonEmpty(h.host) orelse "localhost";
    }
};

/// How a statement is sent (the names are pgx's QueryExecMode).
pub const ExecMode = enum {
    /// A named statement prepared once per SQL text and kept; later calls
    /// send only Bind and Execute. The first call costs a round trip more.
    cache_statement,
    /// The unnamed statement each time, with the parameter types a first
    /// Describe found (kept per SQL text).
    cache_describe,
    /// Parse and Describe first (a round trip), then Bind and Execute: the
    /// parameter types are known before the values are bound.
    describe_exec,
    /// Parse, Bind, Describe, Execute in one round trip, the server
    /// inferring the parameter types (PQexecParams).
    exec,
    /// The simple protocol (one Query message, as PQexec): no parameters,
    /// text results; what a transaction-pooling proxy passes through.
    simple,
};

pub const Tls = struct {
    mode: config.SslMode = .prefer,
    negotiation: config.SslNegotiation = .postgres,
    cert_mode: config.SslCertMode = .allow,
    /// Send the host name as SNI (not for an address).
    sni: bool = true,
    /// Null: TLS 1.2 (the oldest `tlsclient` has).
    min_version: ?std.crypto.tls.ProtocolVersion = null,
    max_version: ?std.crypto.tls.ProtocolVersion = null,
    /// Files, read through `env` (libpq's `sslrootcert`, `sslcrl`,
    /// `sslcrldir`, `sslcert`, `sslkey`, `sslpassword`, `sslkeylogfile`).
    /// Null: libpq's `~/.postgresql/` default where it has one.
    /// `root_cert = "system"` is `system_roots`.
    root_cert: ?[]const u8 = null,
    crl: ?[]const u8 = null,
    crl_dir: ?[]const u8 = null,
    cert: ?[]const u8 = null,
    key: ?[]const u8 = null,
    key_password: ?[]const u8 = null,
    key_log_file: ?[]const u8 = null,
    /// In memory; each wins over its file. Borrowed, only read.
    /// The root certificates: present, the chain is verified in every mode.
    roots: ?*Certificate.Bundle = null,
    /// The store `root_cert = "system"` names (the module does not scan the
    /// system; `Certificate.Bundle.rescan` fills one).
    system_roots: ?*Certificate.Bundle = null,
    /// CRLs (DER): set, CRL checking is on (with roots).
    crls: ?[]const []const u8 = null,
    /// The client certificate and key (`cert_mode = .disable` still sends
    /// none).
    client_certificate: ?*const tlsclient.ClientKeyPair = null,
    /// Where the TLS secrets go (NSS key-log lines); must outlive the
    /// connection.
    key_log: ?*std.Io.Writer = null,
};

/// libpq's keepalive options (`keepalives`, `keepalives_idle`,
/// `keepalives_interval`, `keepalives_count`, `tcp_user_timeout`).
pub const Keepalives = struct {
    /// On unless 0; unset is on (libpq's default). Off skips the rest,
    /// `tcp_user_timeout` too, as in libpq.
    enabled: IntOption = .unset,
    /// Seconds idle before the first probe (TCP_KEEPIDLE).
    idle: IntOption = .unset,
    /// Seconds between probes (TCP_KEEPINTVL).
    interval: IntOption = .unset,
    /// Probes lost before the connection is dropped (TCP_KEEPCNT).
    count: IntOption = .unset,
    /// Milliseconds sent data may stay unacknowledged (TCP_USER_TIMEOUT).
    user_timeout: IntOption = .unset,

    /// Whether a TCP connection can be made with these: libpq reads
    /// `keepalives` first, the others only when it is on, and stops at
    /// the first value that is not an integer.
    pub fn valid(k: Keepalives) bool {
        const enabled = switch (k.enabled) {
            .unset => true,
            .value => |v| v != 0,
            .invalid => return false,
        };
        if (!enabled) return true;
        for ([_]IntOption{ k.idle, k.interval, k.count, k.user_timeout }) |o| if (o == .invalid) return false;
        return true;
    }

    /// Keepalives on (unset or nonzero); only meaningful when `valid`.
    pub fn on(k: Keepalives) bool {
        return switch (k.enabled) {
            .value => |v| v != 0,
            else => true,
        };
    }
};

/// An integer option as libpq's pqParseIntParam reads it: base 10, blanks
/// around it allowed, an optional sign, nothing else; within `int`.
pub const IntOption = union(enum) {
    unset,
    value: i32,
    /// Not an integer: libpq's "invalid integer value".
    invalid,

    pub fn parse(v: ?[]const u8) IntOption {
        const raw = v orelse return .unset;
        const blanks = " \t\n\r\x0b\x0c";
        const s = std.mem.trim(u8, raw, blanks);
        const digits = if (s.len > 0 and (s[0] == '+' or s[0] == '-')) s[1..] else s;
        if (digits.len == 0) return .invalid;
        for (digits) |ch| if (!std.ascii.isDigit(ch)) return .invalid;
        const n = std.fmt.parseInt(i32, s, 10) catch return .invalid;
        return .{ .value = n };
    }
};

pub const FromError = Allocator.Error || error{
    /// `connect_timeout` is not a number.
    InvalidConnectTimeout,
};

pub fn deinit(cfg: *Config) void {
    if (cfg.arena) |*a| {
        for (cfg.hosts) |h| if (h.password) |p| std.crypto.secureZero(u8, @constCast(p));
        if (cfg.password) |p| std.crypto.secureZero(u8, @constCast(p));
        if (cfg.tls.key_password) |p| std.crypto.secureZero(u8, @constCast(p));
        a.deinit();
    }
    if (cfg.scram_client_key) |*k| std.crypto.secureZero(u8, k);
    if (cfg.scram_server_key) |*k| std.crypto.secureZero(u8, k);
    cfg.* = undefined;
}

/// libpq's configuration (`config.resolve`'s result: string, service file,
/// environment, defaults, password file) as a `Config`, its strings copied.
/// `env` is the environment it was resolved in; libpq sends its
/// PGDATESTYLE, PGTZ and PGGEQO as startup parameters, and reads the TLS
/// files through it.
// secret-api-ok: copies the resolved strings (password included) into the Config arena with no computation; the arena is wiped in `Config.deinit`.
pub fn fromResolved(gpa: Allocator, r: *const config.Resolved, env: config.Environment) FromError!Config {
    var cfg: Config = .{ .arena = .init(gpa), .env = env };
    errdefer cfg.arena.?.deinit();
    const a = cfg.arena.?.allocator();
    const dupe = struct {
        fn f(al: Allocator, s: ?[]const u8) Allocator.Error!?[]const u8 {
            return if (s) |v| try al.dupe(u8, v) else null;
        }
    }.f;

    const hosts = try a.alloc(Host, r.hosts.len);
    for (hosts, r.hosts) |*h, rh| h.* = .{
        .host = try dupe(a, rh.host),
        .hostaddr = try dupe(a, rh.hostaddr),
        .port = parsePort(rh.port),
        .password = try dupe(a, rh.password),
    };
    cfg.hosts = hosts;
    cfg.user = try a.dupe(u8, r.get("user") orelse "");
    cfg.database = try dupe(a, nonEmpty(r.get("dbname")));
    cfg.password = try dupe(a, r.get("password"));
    // Validated by `config.resolve` (base64 of 32 bytes).
    cfg.scram_client_key = scramKey(r.get("scram_client_key"));
    cfg.scram_server_key = scramKey(r.get("scram_server_key"));
    // libpq: application_name, else fallback_application_name.
    cfg.application_name = try dupe(a, r.get("application_name") orelse r.get("fallback_application_name"));
    cfg.options = try dupe(a, nonEmpty(r.get("options")));
    cfg.client_encoding = try dupe(a, nonEmpty(r.get("client_encoding")));
    cfg.replication = try dupe(a, nonEmpty(r.get("replication")));
    cfg.oauth_issuer = try dupe(a, nonEmpty(r.get("oauth_issuer")));
    cfg.oauth_client_id = try dupe(a, nonEmpty(r.get("oauth_client_id")));
    cfg.oauth_client_secret = try dupe(a, nonEmpty(r.get("oauth_client_secret")));
    cfg.oauth_scope = try dupe(a, r.get("oauth_scope"));
    cfg.oauth_ca_file = try dupe(a, nonEmpty(r.get("oauth_ca_file")));
    var extra: std.ArrayList(wire.StartupParam) = .empty;
    const env_opts = [_][2][]const u8{ .{ "PGDATESTYLE", "datestyle" }, .{ "PGTZ", "timezone" }, .{ "PGGEQO", "geqo" } };
    for (env_opts) |e| if (env.getenvFn(env.ctx, e[0])) |v| {
        if (!std.ascii.eqlIgnoreCase(v, "default")) try extra.append(a, .{ .name = e[1], .value = try a.dupe(u8, v) });
    };
    cfg.startup_params = extra.items;
    cfg.connect_timeout = try connectTimeout(r.get("connect_timeout"));
    cfg.target_session_attrs = r.target_session_attrs;
    cfg.load_balance_hosts = r.load_balance_hosts;
    cfg.min_protocol = r.min_protocol;
    cfg.max_protocol = r.max_protocol;
    cfg.allowed_auth = r.allowed_auth;
    cfg.channel_binding = r.channel_binding;
    cfg.gss_enc_mode = r.gss_enc_mode;
    cfg.require_peer = try dupe(a, nonEmpty(r.get("requirepeer")));
    cfg.keepalives = .{
        .enabled = .parse(r.get("keepalives")),
        .idle = .parse(r.get("keepalives_idle")),
        .interval = .parse(r.get("keepalives_interval")),
        .count = .parse(r.get("keepalives_count")),
        .user_timeout = .parse(r.get("tcp_user_timeout")),
    };
    if (nonEmpty(r.get("krbsrvname"))) |v| cfg.krb_service_name = try a.dupe(u8, v);
    if (r.get("gssdelegation")) |v| cfg.gss_delegation = v.len > 0 and v[0] == '1';
    const sni = r.get("sslsni") orelse "1";
    cfg.tls = .{
        .mode = r.ssl_mode,
        .negotiation = r.ssl_negotiation,
        .cert_mode = r.ssl_cert_mode,
        .sni = sni.len > 0 and sni[0] == '1',
        .min_version = tlsVersion(r.get("ssl_min_protocol_version")),
        .max_version = tlsVersion(r.get("ssl_max_protocol_version")),
        .root_cert = try dupe(a, nonEmpty(r.get("sslrootcert"))),
        .crl = try dupe(a, nonEmpty(r.get("sslcrl"))),
        .crl_dir = try dupe(a, nonEmpty(r.get("sslcrldir"))),
        .cert = try dupe(a, nonEmpty(r.get("sslcert"))),
        .key = try dupe(a, nonEmpty(r.get("sslkey"))),
        .key_password = try dupe(a, nonEmpty(r.get("sslpassword"))),
        .key_log_file = try dupe(a, nonEmpty(r.get("sslkeylogfile"))),
    };
    return cfg;
}

/// A copy that owns its strings (the hosts, credentials, parameters and
/// TLS paths); what it points to (in-memory TLS material, `env`, hooks) is
/// still borrowed. A connection keeps one, for its cancel requests.
fn scramKey(text: ?[]const u8) ?[32]u8 {
    const s = text orelse return null;
    var k: [32]u8 = undefined;
    const n = std.base64.standard.Decoder.calcSizeForSlice(s) catch return null;
    if (n != 32) return null;
    std.base64.standard.Decoder.decode(&k, s) catch return null;
    return k;
}

pub fn clone(cfg: *const Config, gpa: Allocator) Allocator.Error!Config {
    var out = cfg.*;
    out.arena = .init(gpa);
    errdefer out.arena.?.deinit();
    const a = out.arena.?.allocator();
    const D = struct {
        fn opt(al: Allocator, s: ?[]const u8) Allocator.Error!?[]const u8 {
            return if (s) |v| try al.dupe(u8, v) else null;
        }
    };
    const hosts = try a.alloc(Host, cfg.hosts.len);
    for (hosts, cfg.hosts) |*h, src| h.* = .{
        .host = try D.opt(a, src.host),
        .hostaddr = try D.opt(a, src.hostaddr),
        .port = src.port,
        .password = try D.opt(a, src.password),
    };
    out.hosts = hosts;
    out.user = try a.dupe(u8, cfg.user);
    out.database = try D.opt(a, cfg.database);
    out.password = try D.opt(a, cfg.password);
    out.application_name = try D.opt(a, cfg.application_name);
    out.options = try D.opt(a, cfg.options);
    out.client_encoding = try D.opt(a, cfg.client_encoding);
    out.replication = try D.opt(a, cfg.replication);
    out.oauth_issuer = try D.opt(a, cfg.oauth_issuer);
    out.oauth_client_id = try D.opt(a, cfg.oauth_client_id);
    out.oauth_client_secret = try D.opt(a, cfg.oauth_client_secret);
    out.oauth_scope = try D.opt(a, cfg.oauth_scope);
    out.oauth_ca_file = try D.opt(a, cfg.oauth_ca_file);
    const params = try a.alloc(wire.StartupParam, cfg.startup_params.len);
    for (params, cfg.startup_params) |*d, src| d.* = .{ .name = try a.dupe(u8, src.name), .value = try a.dupe(u8, src.value) };
    out.startup_params = params;
    out.require_peer = try D.opt(a, cfg.require_peer);
    out.krb_service_name = try a.dupe(u8, cfg.krb_service_name);
    inline for (.{ "root_cert", "crl", "crl_dir", "cert", "key", "key_password", "key_log_file" }) |f| {
        @field(out.tls, f) = try D.opt(a, @field(cfg.tls, f));
    }
    return out;
}

pub const FromConninfoError = conninfo.Error || config.Error || FromError;

/// A connection string or URI completed as libpq completes it (service
/// file, `env`'s variables, the password file, the defaults), as a
/// `Config`. `diag` names what a refusal was about.
pub fn fromConninfo(gpa: Allocator, text: []const u8, env: config.Environment, diag: ?*config.Diagnostic) FromConninfoError!Config {
    var parsed = try conninfo.parse(gpa, text);
    defer parsed.deinit();
    var r = try config.resolve(gpa, &parsed, env, diag);
    defer r.deinit();
    return fromResolved(gpa, &r, env);
}

/// libpq's keyword and value arrays (PQconnectdbParams) completed the same
/// way, as a `Config`: a null or empty value leaves its keyword unset, and
/// with `expand_dbname` a connection string given as the first `dbname` is
/// parsed in its place (`conninfo.parseParams`).
pub fn fromParams(gpa: Allocator, keywords: []const []const u8, values: []const ?[]const u8, expand_dbname: bool, env: config.Environment, diag: ?*config.Diagnostic) FromConninfoError!Config {
    var parsed = try conninfo.parseParams(gpa, keywords, values, expand_dbname);
    defer parsed.deinit();
    var r = try config.resolve(gpa, &parsed, env, diag);
    defer r.deinit();
    return fromResolved(gpa, &r, env);
}

/// The password a host is connected with (libpq's PQpass): its own, else
/// the configuration's, else none.
pub fn passwordFor(cfg: *const Config, i: usize) []const u8 {
    if (i < cfg.hosts.len) if (cfg.hosts[i].password) |p| return p;
    return cfg.password orelse "";
}

fn nonEmpty(v: ?[]const u8) ?[]const u8 {
    const s = v orelse return null;
    return if (s.len == 0) null else s;
}

fn parsePort(p: ?[]const u8) Host.Port {
    const s = nonEmpty(p) orelse return .{ .number = 5432 };
    // libpq's parse_int_param: blanks around, then digits only.
    const t = std.mem.trim(u8, s, " \t\n\r\x0b\x0c");
    const n = std.fmt.parseInt(i64, t, 10) catch return .invalid;
    if (n < 1 or n > 65535) return .out_of_range;
    return .{ .number = @intCast(n) };
}

/// libpq's connect_timeout: seconds, 0 or negative for none.
fn connectTimeout(v: ?[]const u8) FromError!?std.Io.Duration {
    const s = nonEmpty(v) orelse return null;
    const n = std.fmt.parseInt(i64, std.mem.trim(u8, s, " \t\n\r\x0b\x0c"), 10) catch return error.InvalidConnectTimeout;
    if (n <= 0) return null;
    return .fromSeconds(n);
}

fn tlsVersion(v: ?[]const u8) ?std.crypto.tls.ProtocolVersion {
    const s = nonEmpty(v) orelse return null;
    // config.resolve accepted only libpq's four names.
    if (std.ascii.eqlIgnoreCase(s, "TLSv1.3")) return .tls_1_3;
    if (std.ascii.eqlIgnoreCase(s, "TLSv1.2")) return .tls_1_2;
    if (std.ascii.eqlIgnoreCase(s, "TLSv1.1")) return .tls_1_1;
    return .tls_1_0;
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "fromParams: the arrays completed as a string is; a connection string in dbname expanded" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGUSER", "envu" } } };
    var cfg = try fromParams(testing.allocator, &.{ "host", "dbname", "port" }, &.{ "a", "postgresql://b:6000/db?application_name=x", "6001" }, true, sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expectEqualStrings("b", cfg.hosts[0].host.?);
    try testing.expectEqual(Host.Port{ .number = 6001 }, cfg.hosts[0].port);
    try testing.expectEqualStrings("db", cfg.database.?);
    try testing.expectEqualStrings("x", cfg.application_name.?);
    // Defaults fill the rest: the user from PGUSER.
    try testing.expectEqualStrings("envu", cfg.user);
    var plain = try fromParams(testing.allocator, &.{"dbname"}, &.{"host=b"}, false, sc.environment("t"), null);
    defer plain.deinit();
    try testing.expectEqualStrings("host=b", plain.database.?);
}

test "fromConninfo: hosts with their ports, libpq's derivations, TLS options, startup parameters from the environment" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGTZ", "UTC" }, .{ "PGDATESTYLE", "default" } } };
    var cfg = try fromConninfo(testing.allocator, "host=a,/run/pg,@abs port=5433,x,99999 user=u fallback_application_name=fb " ++
        "connect_timeout=7 sslmode=verify-full sslsni=0 ssl_min_protocol_version=TLSv1.3 sslrootcert=/ca.pem target_session_attrs=read-write", sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expectEqual(@as(usize, 3), cfg.hosts.len);
    try testing.expectEqual(Host.Port{ .number = 5433 }, cfg.hosts[0].port);
    try testing.expectEqual(Host.Port.invalid, cfg.hosts[1].port);
    try testing.expectEqual(Host.Port.out_of_range, cfg.hosts[2].port);
    try testing.expectEqual(config.Host.Kind.name, cfg.hosts[0].kind());
    try testing.expectEqual(config.Host.Kind.unix_socket, cfg.hosts[1].kind());
    try testing.expectEqual(config.Host.Kind.unix_socket, cfg.hosts[2].kind());
    try testing.expectEqualStrings("u", cfg.user);
    // dbname defaults to the user, as libpq derives it.
    try testing.expectEqualStrings("u", cfg.database.?);
    try testing.expectEqualStrings("fb", cfg.application_name.?);
    try testing.expectEqual(@as(i64, 7), cfg.connect_timeout.?.toSeconds());
    try testing.expectEqual(config.SslMode.verify_full, cfg.tls.mode);
    try testing.expect(!cfg.tls.sni);
    try testing.expectEqual(std.crypto.tls.ProtocolVersion.tls_1_3, cfg.tls.min_version.?);
    try testing.expectEqual(@as(?std.crypto.tls.ProtocolVersion, null), cfg.tls.max_version);
    try testing.expectEqualStrings("/ca.pem", cfg.tls.root_cert.?);
    try testing.expectEqual(config.TargetSessionAttrs.read_write, cfg.target_session_attrs);
    // PGTZ goes as a startup parameter; a "default" PGDATESTYLE does not.
    try testing.expectEqual(@as(usize, 1), cfg.startup_params.len);
    try testing.expectEqualStrings("timezone", cfg.startup_params[0].name);
    try testing.expectEqualStrings("UTC", cfg.startup_params[0].value);
    try testing.expectEqualStrings("", cfg.passwordFor(0));
}

test "fromConninfo: a bad connect_timeout; a password over the password file's" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    try testing.expectError(error.InvalidConnectTimeout, fromConninfo(testing.allocator, "host=a user=u connect_timeout=soon", sc.environment("t"), null));
    var cfg = try fromConninfo(testing.allocator, "host=a user=u password=pw connect_timeout=-1", sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expectEqualStrings("pw", cfg.passwordFor(0));
    try testing.expectEqualStrings("pw", cfg.passwordFor(5));
    try testing.expectEqual(@as(?std.Io.Duration, null), cfg.connect_timeout);
}

test "a configuration built by hand: libpq's defaults" {
    const cfg: Config = .{ .user = "app" };
    try testing.expectEqual(@as(usize, 1), cfg.hosts.len);
    try testing.expectEqualStrings("localhost", cfg.hosts[0].name());
    try testing.expectEqual(Host.Port{ .number = 5432 }, cfg.hosts[0].port);
    try testing.expectEqual(config.SslMode.prefer, cfg.tls.mode);
    try testing.expectEqual(wire.ProtocolVersion.v3_0, cfg.max_protocol);
    try testing.expect(cfg.allowed_auth.contains(.scram_sha_256) and cfg.allowed_auth.contains(.none));
    const addr: Host = .{ .host = "db.example", .hostaddr = "192.0.2.1" };
    try testing.expectEqual(config.Host.Kind.address, addr.kind());
}

test "fromConninfo leaves nothing behind when memory runs out" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGTZ", "UTC" } } };
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(a: Allocator, env: config.Environment) !void {
            var cfg = try fromConninfo(a, "host=a,b user=u password=p sslmode=require sslcert=/c sslkey=/k", env, null);
            cfg.deinit();
        }
    }.run, .{sc.environment("t")});
}

test "parsePort: default, range, garbage (libpq's parse_int_param)" {
    try testing.expectEqual(Host.Port{ .number = 5432 }, parsePort(null));
    try testing.expectEqual(Host.Port{ .number = 5432 }, parsePort(""));
    try testing.expectEqual(Host.Port{ .number = 6543 }, parsePort(" 6543 "));
    try testing.expectEqual(Host.Port{ .number = 1 }, parsePort("1"));
    try testing.expectEqual(Host.Port{ .number = 65535 }, parsePort("65535"));
    try testing.expectEqual(Host.Port.out_of_range, parsePort("0"));
    try testing.expectEqual(Host.Port.out_of_range, parsePort("65536"));
    try testing.expectEqual(Host.Port.out_of_range, parsePort("-1"));
    try testing.expectEqual(Host.Port.invalid, parsePort("54x"));
}

test "IntOption: an integer as libpq's pqParseIntParam reads it" {
    const P = IntOption.parse;
    try testing.expectEqual(IntOption.unset, P(null));
    try testing.expectEqual(IntOption{ .value = 7 }, P("7"));
    try testing.expectEqual(IntOption{ .value = 7 }, P(" \t7\n "));
    try testing.expectEqual(IntOption{ .value = -3 }, P("-3"));
    try testing.expectEqual(IntOption{ .value = 3 }, P("+3"));
    try testing.expectEqual(IntOption{ .value = std.math.maxInt(i32) }, P("2147483647"));
    try testing.expectEqual(IntOption{ .value = std.math.minInt(i32) }, P("-2147483648"));
    // Empty, blanks only, a sign alone, garbage behind, base prefixes,
    // separators, past int: refused.
    for ([_][]const u8{ "", "  ", "-", "+", "7x", "7 x", "x7", "0x10", "1_000", "1.5", "- 5", "2147483648", "-2147483649", "99999999999" }) |v| {
        try testing.expectEqual(IntOption.invalid, P(v));
    }
}

test "Keepalives: valid as libpq reads them; off skips the others" {
    try testing.expect((Keepalives{}).valid());
    try testing.expect((Keepalives{}).on());
    try testing.expect(!(Keepalives{ .enabled = .invalid }).valid());
    try testing.expect(!(Keepalives{ .idle = .invalid }).valid());
    try testing.expect(!(Keepalives{ .interval = .invalid }).valid());
    try testing.expect(!(Keepalives{ .count = .invalid }).valid());
    try testing.expect(!(Keepalives{ .user_timeout = .invalid }).valid());
    // keepalives=0: the rest is not read, tcp_user_timeout included.
    const off: Keepalives = .{ .enabled = .{ .value = 0 }, .idle = .invalid, .interval = .invalid, .count = .invalid, .user_timeout = .invalid };
    try testing.expect(off.valid());
    try testing.expect(!off.on());
    try testing.expect((Keepalives{ .enabled = .{ .value = -1 } }).on());
}

test "fromConninfo: the keepalive options as given" {
    const sc: config.Scripted = .{};
    var cfg = try fromConninfo(testing.allocator, "host=a user=u keepalives=1 keepalives_idle=30 keepalives_interval=' 5 ' keepalives_count=x tcp_user_timeout=-1", sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expectEqual(IntOption{ .value = 1 }, cfg.keepalives.enabled);
    try testing.expectEqual(IntOption{ .value = 30 }, cfg.keepalives.idle);
    try testing.expectEqual(IntOption{ .value = 5 }, cfg.keepalives.interval);
    try testing.expectEqual(IntOption.invalid, cfg.keepalives.count);
    try testing.expectEqual(IntOption{ .value = -1 }, cfg.keepalives.user_timeout);
    // Not given: unset (on, nothing else set).
    var plain = try fromConninfo(testing.allocator, "host=a user=u", sc.environment("t"), null);
    defer plain.deinit();
    try testing.expectEqual(Keepalives{}, plain.keepalives);
    // A clone keeps them.
    var copy = try cfg.clone(testing.allocator);
    defer copy.deinit();
    try testing.expectEqual(cfg.keepalives, copy.keepalives);
}

test "connect_timeout: seconds, zero or negative for none, garbage refused" {
    const Case = struct { text: ?[]const u8, secs: ?i64 };
    for ([_]Case{
        .{ .text = "7", .secs = 7 },
        .{ .text = "1", .secs = 1 },
        .{ .text = " 3 ", .secs = 3 },
        .{ .text = "0", .secs = null },
        .{ .text = "-4", .secs = null },
        .{ .text = "", .secs = null },
        .{ .text = null, .secs = null },
    }) |c| {
        const got = try connectTimeout(c.text);
        if (c.secs) |s| {
            try testing.expectEqual(std.Io.Duration.fromSeconds(s).nanoseconds, got.?.nanoseconds);
        } else try testing.expect(got == null);
    }
    try testing.expectError(error.InvalidConnectTimeout, connectTimeout("soon"));
}

test "tlsVersion: libpq's four names, case-insensitive" {
    const V = std.crypto.tls.ProtocolVersion;
    try testing.expectEqual(@as(?V, .tls_1_3), tlsVersion("TLSv1.3"));
    try testing.expectEqual(@as(?V, .tls_1_2), tlsVersion("tlsv1.2"));
    try testing.expectEqual(@as(?V, .tls_1_1), tlsVersion("TLSv1.1"));
    try testing.expectEqual(@as(?V, .tls_1_0), tlsVersion("TLSv1"));
    try testing.expectEqual(@as(?V, null), tlsVersion(""));
    try testing.expectEqual(@as(?V, null), tlsVersion(null));
}

test "clone owns its strings: the original can go" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGTZ", "UTC" } } };
    var orig = try fromConninfo(testing.allocator, "host=a,b port=1,2 user=u password=p sslrootcert=/ca sslpassword=k application_name=x", sc.environment("t"), null);
    var copy = try orig.clone(testing.allocator);
    defer copy.deinit();
    orig.deinit();
    try testing.expectEqualStrings("b", copy.hosts[1].host.?);
    try testing.expectEqual(Host.Port{ .number = 2 }, copy.hosts[1].port);
    try testing.expectEqualStrings("p", copy.passwordFor(0));
    try testing.expectEqualStrings("/ca", copy.tls.root_cert.?);
    try testing.expectEqualStrings("k", copy.tls.key_password.?);
    try testing.expectEqualStrings("x", copy.application_name.?);
    try testing.expectEqualStrings("UTC", copy.startup_params[0].value);
    const hand: Config = .{ .user = "app" };
    var hc = try hand.clone(testing.allocator);
    defer hc.deinit();
    try testing.expectEqualStrings("localhost", hc.hosts[0].name());
}

test "clone leaves nothing behind when memory runs out" {
    const cfg: Config = .{ .hosts = &.{ .{ .host = "a" }, .{ .host = "b", .password = "p" } }, .user = "u", .tls = .{ .root_cert = "/ca" } };
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(a: Allocator, c: *const Config) !void {
            var copy = try c.clone(a);
            copy.deinit();
        }
    }.run, .{&cfg});
}

test "the oauth_* options are read from the connection string and survive clone" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    var orig = try fromConninfo(testing.allocator, "host=a user=u oauth_issuer=https://iss.example oauth_client_id=cid oauth_client_secret=sec oauth_scope=openid oauth_ca_file=/etc/ca.pem", sc.environment("t"), null);
    try testing.expectEqualStrings("https://iss.example", orig.oauth_issuer.?);
    try testing.expectEqualStrings("cid", orig.oauth_client_id.?);
    try testing.expectEqualStrings("sec", orig.oauth_client_secret.?);
    try testing.expectEqualStrings("openid", orig.oauth_scope.?);
    try testing.expectEqualStrings("/etc/ca.pem", orig.oauth_ca_file.?);
    var copy = try orig.clone(testing.allocator);
    defer copy.deinit();
    orig.deinit();
    try testing.expectEqualStrings("https://iss.example", copy.oauth_issuer.?);
    try testing.expectEqualStrings("cid", copy.oauth_client_id.?);
    try testing.expectEqualStrings("sec", copy.oauth_client_secret.?);
    try testing.expectEqualStrings("openid", copy.oauth_scope.?);
    try testing.expectEqualStrings("/etc/ca.pem", copy.oauth_ca_file.?);
}

test "oauth_* options that are not given stay unset" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    var cfg = try fromConninfo(testing.allocator, "host=a user=u", sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expect(cfg.oauth_issuer == null and cfg.oauth_client_id == null and cfg.oauth_client_secret == null and cfg.oauth_ca_file == null);
}

test "krbsrvname: the GSS service name, postgres unless a non-empty one is given; a clone keeps it" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    var given = try fromConninfo(testing.allocator, "host=a user=u krbsrvname=svc", sc.environment("t"), null);
    var copy = try given.clone(testing.allocator);
    defer copy.deinit();
    given.deinit();
    try testing.expectEqualStrings("svc", copy.krb_service_name);
    // Empty is as good as not given.
    var empty = try fromConninfo(testing.allocator, "host=a user=u krbsrvname=", sc.environment("t"), null);
    defer empty.deinit();
    try testing.expectEqualStrings("postgres", empty.krb_service_name);
    var plain = try fromConninfo(testing.allocator, "host=a user=u", sc.environment("t"), null);
    defer plain.deinit();
    try testing.expectEqualStrings("postgres", plain.krb_service_name);
}

test "fromConninfo: scram_client_key and scram_server_key decoded to their 32 bytes; absent is null" {
    const sc: config.Scripted = .{};
    var ck: [32]u8 = undefined;
    for (&ck, 0..) |*b, i| b.* = @intCast(i);
    var sk: [32]u8 = undefined;
    for (&sk, 0..) |*b, i| b.* = @intCast(255 - i);
    var ckb: [44]u8 = undefined;
    var skb: [44]u8 = undefined;
    var buf: [160]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "host=a user=u scram_client_key={s} scram_server_key={s}", .{
        std.base64.standard.Encoder.encode(&ckb, &ck), std.base64.standard.Encoder.encode(&skb, &sk),
    });
    var cfg = try fromConninfo(testing.allocator, text, sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expectEqualSlices(u8, &ck, &cfg.scram_client_key.?);
    try testing.expectEqualSlices(u8, &sk, &cfg.scram_server_key.?);
    var plain = try fromConninfo(testing.allocator, "host=a user=u", sc.environment("t"), null);
    defer plain.deinit();
    try testing.expect(plain.scram_client_key == null and plain.scram_server_key == null);
}

test "mutation 2026-12-03: an empty oauth_ca_file is unset, as the other empty oauth_* options" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    var cfg = try fromConninfo(testing.allocator, "host=a user=u oauth_issuer=https://iss.example oauth_ca_file=''", sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expect(cfg.oauth_issuer != null);
    try testing.expectEqual(@as(?[]const u8, null), cfg.oauth_ca_file);
}

test "mutation 2026-12-03: scramKey is the 32 decoded bytes, or null for anything else" {
    // Exactly 32 bytes: 44 characters with one pad.
    var ck: [32]u8 = undefined;
    for (&ck, 0..) |*b, i| b.* = @intCast(0x80 + i);
    var enc: [44]u8 = undefined;
    _ = std.base64.standard.Encoder.encode(&enc, &ck);
    try testing.expectEqualSlices(u8, &ck, &scramKey(&enc).?);
    try testing.expectEqual(@as(?[32]u8, null), scramKey(null));
    // 16 bytes (24 characters): shorter than a key.
    try testing.expectEqual(@as(?[32]u8, null), scramKey("AAAAAAAAAAAAAAAAAAAAAA=="));
    // 33 bytes (44 characters, no pad): longer than a key.
    try testing.expectEqual(@as(?[32]u8, null), scramKey("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"));
    // Not a multiple of four characters.
    try testing.expectEqual(@as(?[32]u8, null), scramKey(enc[0..43]));
    // The right length, but not base64.
    var bad = enc;
    bad[7] = '!';
    try testing.expectEqual(@as(?[32]u8, null), scramKey(&bad));
}

test "mutation 2026-12-03: deinit wipes the SCRAM pass-through keys (read after the call, as the memory lies)" {
    const sc: config.Scripted = .{};
    var ck: [32]u8 = undefined;
    for (&ck, 0..) |*b, i| b.* = @intCast(i);
    var sk: [32]u8 = undefined;
    for (&sk, 0..) |*b, i| b.* = @intCast(255 - i);
    var ckb: [44]u8 = undefined;
    var skb: [44]u8 = undefined;
    var buf: [160]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "host=a user=u scram_client_key={s} scram_server_key={s}", .{
        std.base64.standard.Encoder.encode(&ckb, &ck), std.base64.standard.Encoder.encode(&skb, &sk),
    });
    var cfg = try fromConninfo(testing.allocator, text, sc.environment("t"), null);
    const cp: [*]const volatile u8 = @ptrCast(&cfg.scram_client_key.?);
    const sp: [*]const volatile u8 = @ptrCast(&cfg.scram_server_key.?);
    cfg.deinit();
    // `deinit` ends with `cfg.* = undefined`, which the safe modes fill with
    // 0xaa whatever came before, so this tells the wipe from its absence only
    // where that store is dropped (ReleaseFast); there a skipped wipe leaves the key.
    var got_c: [32]u8 = undefined;
    var got_s: [32]u8 = undefined;
    for (0..32) |i| {
        got_c[i] = cp[i];
        got_s[i] = sp[i];
    }
    try testing.expect(!std.mem.eql(u8, &ck, &got_c));
    try testing.expect(!std.mem.eql(u8, &sk, &got_s));
}
