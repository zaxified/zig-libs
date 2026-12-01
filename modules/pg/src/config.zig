// SPDX-License-Identifier: MIT

//! The effective connection options: a parsed connection string completed and
//! checked the way libpq does it before it connects.
//!
//! 1. **Service file** (`service=` or `PGSERVICE`): `PGSERVICEFILE`, else
//!    `~/.pg_service.conf` if it exists, then `pg_service.conf` in
//!    `PGSYSCONFDIR` (or `Environment.sysconfdir`). It fills only options the
//!    string left unset; an unknown key or a nested `service` is an error, and
//!    a service found nowhere is an error.
//! 2. **Defaults** for what is still unset: the option's environment variable,
//!    `PGREQUIRESSL=1` for sslmode, the compiled-in default of the pinned
//!    libpq (`libpq_reference.conndefaults`), the OS user for `user`;
//!    `sslrootcert=system` with a defaulted sslmode means `verify-full`.
//! 3. **Derivation and checks** (libpq's connection-option pass): the host,
//!    hostaddr and port lists must agree; an empty host is the default socket
//!    directory; user, dbname and passfile defaults; every enumerated option is
//!    validated (sslmode, sslnegotiation, sslcertmode, gssencmode,
//!    channel_binding, target_session_attrs, load_balance_hosts, the TLS and
//!    protocol version bounds, require_auth, the SCRAM keys); combinations
//!    libpq refuses are refused.
//!
//! The environment and the file system come through `Environment`, so the same
//! code runs on the real process environment and on a scripted one (the
//! differential oracle feeds it exactly what libpq saw).
//!
//! 4. **The password file** (when no password is given): `passfile`, or
//!    `~/.pgpass`, looked up for each host (`Host.password`), as libpq does it:
//!    `host:port:dbname:user:password` lines, `*` matching any one field, `\`
//!    escaping; an empty or default-socket host matches `localhost`, an empty
//!    port 5432. A file that is not regular or that the group or others can
//!    access is ignored, as libpq ignores it (it warns on stderr).
//!
//! Not here yet: `client_encoding=auto` beyond UTF-8 and C locales, LDAP
//! service entries.

const std = @import("std");
const conninfo = @import("conninfo.zig");
const conndefaults = @import("gen/conndefaults.zig");
const startup = @import("startup.zig");
const wire = @import("wire.zig");

const option_count = conninfo.option_count;

pub const ReadFileError = error{ OutOfMemory, ReadFailed };

pub const FileInfo = struct {
    /// A regular file (not a directory, device, socket…).
    regular: bool,
    /// The permission bits (st_mode & 0o7777).
    mode: u32,
    /// Owned by root (uid 0): libpq then accepts a private key file of
    /// mode 0640 (group-readable), not only 0600.
    root_owned: bool = false,
};

pub const Environment = struct {
    ctx: ?*anyopaque = null,
    /// An environment variable, null when unset (an empty value is set).
    getenvFn: *const fn (ctx: ?*anyopaque, name: []const u8) ?[]const u8,
    /// A whole file, null when it does not exist.
    readFileFn: *const fn (ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) ReadFileError!?[]u8,
    /// A file's type and permission bits, null when it cannot be examined.
    /// Used for the password file, which libpq ignores unless it is a regular
    /// file without group or world access, and for the client key, which it
    /// refuses unless 0600 (0640 when owned by root). Null function: NO check
    /// (as libpq on Windows, where the directory protects the file). A POSIX
    /// consumer that reads real files should supply it: without it a group-
    /// or world-readable key or password file is used as it is.
    statFn: ?*const fn (ctx: ?*anyopaque, path: []const u8) ?FileInfo = null,
    /// Appends `bytes` to the file at `path`, creating it with mode 0600 (for
    /// `sslkeylogfile`); failures are ignored, as libpq ignores them. Null
    /// function: nothing is written.
    appendFileFn: ?*const fn (ctx: ?*anyopaque, path: []const u8, bytes: []const u8) void = null,
    /// The names in a directory (owned, each and the slice), null when it
    /// cannot be read. Used for `sslcrldir`. Null function: no directory
    /// can be read.
    listDirFn: ?*const fn (ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) ReadFileError!?[][]u8 = null,
    /// The effective user's name (libpq: getpwuid(geteuid())), the default `user`.
    os_user: ?[]const u8 = null,
    /// The effective user's home directory from the password database, used
    /// when `HOME` is unset or empty.
    os_home: ?[]const u8 = null,
    /// The configuration directory libpq was built with, for
    /// `pg_service.conf` (Debian's is /etc/postgresql-common). Null: only
    /// `PGSYSCONFDIR` is consulted.
    sysconfdir: ?[]const u8 = null,
    /// The Unix socket directory an empty host means (Debian's libpq:
    /// /var/run/postgresql; upstream's default build: /tmp).
    default_socket_dir: []const u8 = "/var/run/postgresql",

    /// No variables, no files, no OS user: everything comes from the
    /// connection string and the caller's in-memory options.
    pub const none: Environment = .{ .getenvFn = noVar, .readFileFn = noFile, .default_socket_dir = "" };

    fn noVar(_: ?*anyopaque, _: []const u8) ?[]const u8 {
        return null;
    }

    fn noFile(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8) ReadFileError!?[]u8 {
        return null;
    }

    fn getenv(e: *const Environment, name: []const u8) ?[]const u8 {
        return e.getenvFn(e.ctx, name);
    }

    /// `HOME` when set and non-empty, else the password database's entry.
    pub fn homeDir(e: *const Environment) ?[]const u8 {
        if (e.getenv("HOME")) |h| if (h.len > 0) return h;
        return e.os_home;
    }
};

pub const Error = conninfo.Error || ReadFileError || error{
    /// The named service is in no service file.
    ServiceNotFound,
    /// `PGSERVICEFILE` names a file that does not exist.
    ServiceFileNotFound,
    /// A service-file line of 1023 bytes or more (libpq's line buffer).
    ServiceFileLineTooLong,
    /// A service-file line without `=`, or with a key that is not an option.
    ServiceFileSyntax,
    /// `service=` inside a service definition.
    NestedService,
    /// No user given and no OS user known.
    NoUserName,
    /// More (or fewer) host names than hostaddr values.
    HostCountMismatch,
    /// A port count that is neither 1 nor the host count.
    PortCountMismatch,
    /// An option value outside its allowed set; `Diagnostic.option` names it.
    InvalidValue,
    /// require_auth mixes negated and plain methods.
    RequireAuthMixed,
    /// require_auth names a method twice.
    RequireAuthDuplicate,
    /// A weak sslmode with sslnegotiation=direct or sslrootcert=system.
    WeakSslMode,
    /// ssl_min_protocol_version above ssl_max_protocol_version.
    InvalidSslVersionRange,
    /// scram_client_key / scram_server_key is not base64 of 32 bytes.
    InvalidScramKey,
    /// min_protocol_version above max_protocol_version.
    ProtocolVersionRange,
};

pub const Diagnostic = struct {
    /// The option an `InvalidValue` (or similar) is about.
    option: ?[]const u8 = null,
    /// The service-file line a service-file error is about, 1-based.
    line: usize = 0,
};

pub const Host = struct {
    pub const Kind = enum { name, address, unix_socket };
    host: ?[]const u8,
    hostaddr: ?[]const u8,
    port: ?[]const u8,
    kind: Kind,
    /// From the password file, when the string gave no password.
    password: ?[]const u8 = null,
};

pub const SslMode = enum { disable, allow, prefer, require, verify_ca, verify_full };
pub const SslNegotiation = enum { postgres, direct };
pub const SslCertMode = enum { disable, allow, require };
pub const GssEncMode = enum { disable, prefer, require };
pub const ChannelBinding = enum { disable, prefer, require };
pub const TargetSessionAttrs = enum { any, read_write, read_only, primary, standby, prefer_standby };
pub const LoadBalanceHosts = enum { disable, random };

pub const Resolved = struct {
    arena: std.heap.ArenaAllocator,
    /// One slot per option in libpq's order: what the string, the service
    /// file, the environment and the defaults set, after derivation (what
    /// libpq's PQconninfo reports for a connection).
    values: [option_count]?[]const u8,
    hosts: []Host,
    ssl_mode: SslMode,
    ssl_negotiation: SslNegotiation,
    ssl_cert_mode: SslCertMode,
    gss_enc_mode: GssEncMode,
    channel_binding: ChannelBinding,
    target_session_attrs: TargetSessionAttrs,
    load_balance_hosts: LoadBalanceHosts,
    min_protocol: wire.ProtocolVersion,
    max_protocol: wire.ProtocolVersion,
    /// From require_auth: the methods the server may use; all when unset.
    allowed_auth: startup.Methods,

    pub fn get(r: *const Resolved, keyword: []const u8) ?[]const u8 {
        return r.values[conninfo.optionIndex(keyword) orelse return null];
    }

    /// The password for host `i`: from the password file, else the
    /// `password` option, else empty (libpq's PQpass).
    pub fn password(r: *const Resolved, i: usize) []const u8 {
        if (i < r.hosts.len) if (r.hosts[i].password) |p| return p;
        return r.values[idx("password")] orelse "";
    }

    pub fn deinit(r: *Resolved) void {
        for (r.hosts) |h| if (h.password) |p| std.crypto.secureZero(u8, @constCast(p));
        r.arena.deinit();
        r.* = undefined;
    }
};

fn idx(comptime keyword: []const u8) usize {
    return comptime conninfo.optionIndex(keyword) orelse @compileError("not a libpq option: " ++ keyword);
}

/// Completes and checks `parsed` (which is not changed).
pub fn resolve(gpa: std.mem.Allocator, parsed: *const conninfo.Parsed, env: Environment, diag: ?*Diagnostic) Error!Resolved {
    var d: Diagnostic = .{};
    const dg = diag orelse &d;
    var r: Resolved = undefined;
    r.arena = .init(gpa);
    errdefer r.arena.deinit();
    const a = r.arena.allocator();
    for (parsed.values, 0..) |v, i| r.values[i] = if (v) |s| try a.dupe(u8, s) else null;

    try applyService(&r, &env, dg);
    applyDefaults(&r, &env);
    try derive(&r, &env, dg);
    return r;
}

// ── 1. the service file ─────────────────────────────────────────────────────

fn applyService(r: *Resolved, env: *const Environment, dg: *Diagnostic) Error!void {
    const service = r.values[idx("service")] orelse env.getenv("PGSERVICE") orelse return;
    const a = r.arena.allocator();
    var found = false;
    if (env.getenv("PGSERVICEFILE")) |file| {
        const data = (try env.readFileFn(env.ctx, a, file)) orelse return error.ServiceFileNotFound;
        found = try parseServiceFile(r, data, service, dg);
        if (found) return;
    } else if (env.homeDir()) |h| {
        const path = try std.fmt.allocPrint(a, "{s}/.pg_service.conf", .{h});
        if (try env.readFileFn(env.ctx, a, path)) |data| {
            found = try parseServiceFile(r, data, service, dg);
            if (found) return;
        }
    }
    if (env.getenv("PGSYSCONFDIR") orelse env.sysconfdir) |dir| {
        const path = try std.fmt.allocPrint(a, "{s}/pg_service.conf", .{dir});
        if (try env.readFileFn(env.ctx, a, path)) |data| {
            found = try parseServiceFile(r, data, service, dg);
        }
    }
    if (!found) return error.ServiceNotFound;
}

fn isBlank(c: u8) bool {
    return switch (c) {
        ' ', '\t', '\n', 0x0b, 0x0c, '\r' => true,
        else => false,
    };
}

/// One service file: the `[service]` group's `key=value` lines fill unset
/// options. Returns whether the group was found.
fn parseServiceFile(r: *Resolved, data: []const u8, service: []const u8, dg: *Diagnostic) Error!bool {
    const a = r.arena.allocator();
    var in_group = false;
    var line_no: usize = 0;
    var rest = data;
    while (rest.len > 0) {
        const nl = std.mem.indexOfScalar(u8, rest, '\n');
        const raw_len = if (nl) |n| n + 1 else rest.len; // with its newline, as fgets reads it
        const raw = rest[0..raw_len];
        rest = rest[raw_len..];
        line_no += 1;
        // libpq reads lines into a 1024-byte buffer and refuses one that fills it.
        if (raw.len >= 1023) {
            dg.line = line_no;
            return error.ServiceFileLineTooLong;
        }
        var line = raw;
        while (line.len > 0 and isBlank(line[line.len - 1])) line = line[0 .. line.len - 1];
        while (line.len > 0 and isBlank(line[0])) line = line[1..];
        if (line.len == 0 or line[0] == '#') continue;
        if (line[0] == '[') {
            if (in_group) return true; // the next group ends ours
            in_group = line.len > service.len + 1 and std.mem.eql(u8, line[1 .. 1 + service.len], service) and line[1 + service.len] == ']';
            continue;
        }
        if (!in_group) continue;
        const eq = std.mem.indexOfScalar(u8, line, '=') orelse {
            dg.line = line_no;
            return error.ServiceFileSyntax;
        };
        const key = line[0..eq];
        const val = line[eq + 1 ..];
        if (std.mem.eql(u8, key, "service")) {
            dg.line = line_no;
            return error.NestedService;
        }
        const i = conninfo.optionIndex(key) orelse {
            dg.line = line_no;
            return error.ServiceFileSyntax;
        };
        if (r.values[i] == null) r.values[i] = try a.dupe(u8, val);
    }
    return in_group;
}

// ── 2. environment and compiled-in defaults ─────────────────────────────────

fn applyDefaults(r: *Resolved, env: *const Environment) void {
    var sslmode_defaulted = false;
    for (conndefaults.options, 0..) |o, i| {
        if (r.values[i] != null) continue;
        if (o.envvar) |name| if (env.getenv(name)) |v| {
            r.values[i] = v; // borrowed from the environment; copied below
            continue;
        };
        if (i == idx("sslmode")) {
            if (env.getenv("PGREQUIRESSL")) |v| if (v.len > 0 and v[0] == '1') {
                r.values[i] = "require";
                continue;
            };
            sslmode_defaulted = true;
        }
        if (o.compiled) |c| {
            r.values[i] = c;
            continue;
        }
        if (i == idx("user")) r.values[i] = env.os_user;
    }
    if (sslmode_defaulted) if (r.values[idx("sslrootcert")]) |rc| if (std.mem.eql(u8, rc, "system")) {
        r.values[idx("sslmode")] = "verify-full";
    };
}

// ── 3. derivation and checks ────────────────────────────────────────────────

fn nonEmpty(v: ?[]const u8) ?[]const u8 {
    const s = v orelse return null;
    return if (s.len == 0) null else s;
}

fn countElems(s: []const u8) usize {
    return std.mem.count(u8, s, ",") + 1;
}

fn pick(comptime E: type, value: []const u8, comptime names: []const []const u8, option: []const u8, dg: *Diagnostic) Error!E {
    inline for (names, 0..) |n, k| if (std.mem.eql(u8, value, n)) return @fromBackingInt(@intCast(k));
    dg.option = option;
    return error.InvalidValue;
}

fn derive(r: *Resolved, env: *const Environment, dg: *Diagnostic) Error!void {
    const a = r.arena.allocator();
    // Values borrowed from the environment or the compiled table are copied
    // into the arena so the result does not outlive them.
    for (&r.values) |*v| if (v.*) |s| {
        v.* = try a.dupe(u8, s);
    };
    const V = &r.values;

    // Hosts: hostaddr decides the count when given, else host, else one.
    const hostaddr = nonEmpty(V[idx("hostaddr")]);
    const host = nonEmpty(V[idx("host")]);
    const n = if (hostaddr) |s| countElems(s) else if (host) |s| countElems(s) else 1;
    const hosts = try a.alloc(Host, n);
    for (hosts) |*h| h.* = .{ .host = null, .hostaddr = null, .port = null, .kind = .name };
    if (hostaddr) |s| {
        var it = std.mem.splitScalar(u8, s, ',');
        for (hosts) |*h| h.hostaddr = it.next().?;
    }
    if (host) |s| {
        if (countElems(s) != n) return error.HostCountMismatch;
        var it = std.mem.splitScalar(u8, s, ',');
        for (hosts) |*h| h.host = it.next().?;
    }
    for (hosts) |*h| {
        if (nonEmpty(h.hostaddr) != null) {
            h.kind = .address;
        } else if (nonEmpty(h.host)) |name| {
            h.kind = if (name[0] == '/' or name[0] == '@') .unix_socket else .name;
        } else if (env.default_socket_dir.len > 0) {
            h.host = env.default_socket_dir;
            h.kind = .unix_socket;
        } else {
            h.host = "localhost";
            h.kind = .name;
        }
    }
    if (nonEmpty(V[idx("port")])) |s| {
        const pn = countElems(s);
        var it = std.mem.splitScalar(u8, s, ',');
        if (pn == 1) {
            for (hosts) |*h| h.port = s;
        } else if (pn == n) {
            for (hosts) |*h| h.port = it.next().?;
        } else return error.PortCountMismatch;
    }
    r.hosts = hosts;

    if (nonEmpty(V[idx("user")]) == null) V[idx("user")] = if (env.os_user) |u| try a.dupe(u8, u) else return error.NoUserName;
    if (nonEmpty(V[idx("dbname")]) == null) V[idx("dbname")] = V[idx("user")];
    if (nonEmpty(V[idx("password")]) == null) {
        if (nonEmpty(V[idx("passfile")]) == null) {
            if (env.homeDir()) |h| V[idx("passfile")] = try std.fmt.allocPrint(a, "{s}/.pgpass", .{h});
        }
        if (nonEmpty(V[idx("passfile")])) |file| {
            // Read once for every host (a long host list must not read it
            // again for each), and wiped once done.
            if (try readPasswordFile(a, env, file)) |data| {
                defer std.crypto.secureZero(u8, data);
                for (hosts) |*h| {
                    const pwhost = nonEmpty(h.host) orelse h.hostaddr;
                    h.password = try passwordFromFile(a, env, data, pwhost, h.port, V[idx("dbname")], V[idx("user")]);
                }
            }
        }
    }

    r.allowed_auth = try requireAuth(V[idx("require_auth")], dg);

    // Options libpq's connection pass fills when nothing set them (only
    // sslcertmode lacks a compiled-in default, but all of these are filled).
    inline for (.{ .{ "channel_binding", "prefer" }, .{ "sslmode", "prefer" }, .{ "sslnegotiation", "postgres" }, .{ "sslcertmode", "allow" }, .{ "gssencmode", "prefer" } }) |kv| {
        if (V[idx(kv[0])] == null) V[idx(kv[0])] = kv[1];
    }

    r.channel_binding = try pick(ChannelBinding, V[idx("channel_binding")] orelse "prefer", &.{ "disable", "prefer", "require" }, "channel_binding", dg);
    r.ssl_mode = try pick(SslMode, V[idx("sslmode")] orelse "prefer", &.{ "disable", "allow", "prefer", "require", "verify-ca", "verify-full" }, "sslmode", dg);
    r.ssl_negotiation = try pick(SslNegotiation, V[idx("sslnegotiation")] orelse "postgres", &.{ "postgres", "direct" }, "sslnegotiation", dg);
    if (r.ssl_negotiation == .direct and @backingInt(r.ssl_mode) < @backingInt(SslMode.require)) return error.WeakSslMode;
    if (V[idx("sslrootcert")]) |rc| if (std.mem.eql(u8, rc, "system") and r.ssl_mode != .verify_full) return error.WeakSslMode;
    const tls_min = try tlsVersion(V[idx("ssl_min_protocol_version")], "ssl_min_protocol_version", dg);
    const tls_max = try tlsVersion(V[idx("ssl_max_protocol_version")], "ssl_max_protocol_version", dg);
    if (tls_min != null and tls_max != null and tls_min.? > tls_max.?) return error.InvalidSslVersionRange;
    r.ssl_cert_mode = try pick(SslCertMode, V[idx("sslcertmode")] orelse "allow", &.{ "disable", "allow", "require" }, "sslcertmode", dg);
    r.gss_enc_mode = try pick(GssEncMode, V[idx("gssencmode")] orelse "prefer", &.{ "disable", "prefer", "require" }, "gssencmode", dg);
    r.target_session_attrs = try pick(TargetSessionAttrs, V[idx("target_session_attrs")] orelse "any", &.{ "any", "read-write", "read-only", "primary", "standby", "prefer-standby" }, "target_session_attrs", dg);
    try scramKey(V[idx("scram_client_key")]);
    try scramKey(V[idx("scram_server_key")]);
    r.load_balance_hosts = try pick(LoadBalanceHosts, V[idx("load_balance_hosts")] orelse "disable", &.{ "disable", "random" }, "load_balance_hosts", dg);

    const min_set = V[idx("min_protocol_version")];
    r.min_protocol = if (min_set) |s| try protocolVersion(s, "min_protocol_version", dg) else .v3_0;
    r.max_protocol = if (V[idx("max_protocol_version")]) |s|
        try protocolVersion(s, "max_protocol_version", dg)
    else if (@backingInt(r.min_protocol) > @backingInt(wire.ProtocolVersion.v3_0)) .v3_2 else .v3_0;
    if (@backingInt(r.min_protocol) > @backingInt(r.max_protocol)) return error.ProtocolVersionRange;

    if (V[idx("client_encoding")]) |ce| if (std.mem.eql(u8, ce, "auto")) {
        V[idx("client_encoding")] = localeEncoding(env);
    };
}

/// TLS version bounds: empty or unset means no bound; names compare without case.
fn tlsVersion(v: ?[]const u8, option: []const u8, dg: *Diagnostic) Error!?u8 {
    const s = v orelse return null;
    if (s.len == 0) return null;
    const names = [_][]const u8{ "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3" };
    for (names, 0..) |name, k| if (std.ascii.eqlIgnoreCase(s, name)) return @intCast(k);
    dg.option = option;
    return error.InvalidValue;
}

fn protocolVersion(s: []const u8, option: []const u8, dg: *Diagnostic) Error!wire.ProtocolVersion {
    if (std.mem.eql(u8, s, "latest") or std.mem.eql(u8, s, "3.2")) return .v3_2;
    if (std.mem.eql(u8, s, "3.0")) return .v3_0;
    dg.option = option;
    return error.InvalidValue;
}

fn scramKey(v: ?[]const u8) Error!void {
    const s = v orelse return;
    const b64 = std.base64.standard.Decoder;
    const n = b64.calcSizeForSlice(s) catch return error.InvalidScramKey;
    if (n != 32) return error.InvalidScramKey;
    var buf: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    b64.decode(&buf, s) catch return error.InvalidScramKey;
}

/// require_auth: a list of methods allowed, or (each prefixed with `!`) a list
/// of methods refused; `none` is the server skipping authentication.
fn requireAuth(v: ?[]const u8, dg: *Diagnostic) Error!startup.Methods {
    const s = v orelse return .full;
    if (s.len == 0) return .full;
    var allowed: startup.Methods = .empty;
    var negated = false;
    var it = std.mem.splitScalar(u8, s, ',');
    var first = true;
    while (it.next()) |part| : (first = false) {
        var m = part;
        if (m.len > 0 and m[0] == '!') {
            if (first) {
                allowed = .full;
            } else if (!negated) return error.RequireAuthMixed;
            negated = true;
            m = m[1..];
        } else if (negated) return error.RequireAuthMixed;
        const method: startup.Method = if (std.mem.eql(u8, m, "password"))
            .password
        else if (std.mem.eql(u8, m, "md5"))
            .md5
        else if (std.mem.eql(u8, m, "gss"))
            .gss
        else if (std.mem.eql(u8, m, "sspi"))
            .sspi
        else if (std.mem.eql(u8, m, "scram-sha-256"))
            .scram_sha_256
        else if (std.mem.eql(u8, m, "oauth"))
            .oauth
        else if (std.mem.eql(u8, m, "none"))
            .none
        else {
            dg.option = "require_auth";
            return error.InvalidValue;
        };
        if (negated) {
            if (!allowed.contains(method)) return error.RequireAuthDuplicate;
            allowed.remove(method);
        } else {
            if (allowed.contains(method)) return error.RequireAuthDuplicate;
            allowed.insert(method);
        }
    }
    return allowed;
}

/// client_encoding=auto: the locale's codeset (LC_ALL, LC_CTYPE, LANG), as a
/// program that called setlocale(LC_ALL, "") sees it. UTF-8 locales give UTF8;
/// anything else is treated as the C locale, SQL_ASCII (other codesets: Backlog).
pub fn localeEncoding(env: *const Environment) []const u8 {
    const loc = nonEmpty(env.getenv("LC_ALL")) orelse nonEmpty(env.getenv("LC_CTYPE")) orelse nonEmpty(env.getenv("LANG")) orelse return "SQL_ASCII";
    const dot = std.mem.indexOfScalar(u8, loc, '.') orelse return "SQL_ASCII";
    var codeset = loc[dot + 1 ..];
    if (std.mem.indexOfScalar(u8, codeset, '@')) |at| codeset = codeset[0..at];
    if (std.ascii.eqlIgnoreCase(codeset, "utf8") or std.ascii.eqlIgnoreCase(codeset, "utf-8")) return "UTF8";
    return "SQL_ASCII";
}

// ── 4. the password file ────────────────────────────────────────────────────

/// The password file's text, or null when it is missing or libpq would not
/// read it (not a plain file, group or world access).
fn readPasswordFile(a: std.mem.Allocator, env: *const Environment, path: []const u8) Error!?[]u8 {
    if (env.statFn) |stat| {
        const info = stat(env.ctx, path) orelse return null;
        if (!info.regular) return null; // libpq: warns "not a plain file"
        if (info.mode & 0o077 != 0) return null; // libpq: warns "group or world access"
    }
    return env.readFileFn(env.ctx, a, path);
}

/// The password of the first line of `data` matching the host, port,
/// database and user, as libpq's passwordFromFile picks it.
fn passwordFromFile(a: std.mem.Allocator, env: *const Environment, data: []const u8, host_in: ?[]const u8, port_in: ?[]const u8, dbname: ?[]const u8, user_name: ?[]const u8) Error!?[]const u8 {
    const db = nonEmpty(dbname) orelse return null;
    const user = nonEmpty(user_name) orelse return null;
    var host = nonEmpty(host_in) orelse "localhost";
    if ((host[0] == '/' or host[0] == '@') and std.mem.eql(u8, host, env.default_socket_dir)) host = "localhost";
    const port = nonEmpty(port_in) orelse "5432";

    var rest: []const u8 = data;
    while (rest.len > 0) {
        const nl = std.mem.indexOfScalar(u8, rest, '\n');
        var line = rest[0 .. nl orelse rest.len];
        rest = if (nl) |n| rest[n + 1 ..] else rest[rest.len..];
        if (line.len > 0 and line[0] == '#') continue;
        while (line.len > 0 and (line[line.len - 1] == '\n' or line[line.len - 1] == '\r')) line = line[0 .. line.len - 1];
        if (line.len == 0) continue;
        const pw = matched: {
            var t = line;
            for ([_][]const u8{ host, port, db, user }) |field| t = matchField(t, field) orelse break :matched null;
            break :matched t;
        } orelse continue;
        return try unescapePassword(a, pw);
    }
    return null;
}

/// One `.pgpass` field against `token`: `*:` matches anything, `\` escapes
/// the next byte. Returns the rest of the line after the field's `:`.
fn matchField(buf: []const u8, token: []const u8) ?[]const u8 {
    if (buf.len >= 2 and buf[0] == '*' and buf[1] == ':') return buf[2..];
    var i: usize = 0;
    var t: usize = 0;
    while (i < buf.len) {
        var escaped = false;
        if (buf[i] == '\\') {
            i += 1;
            escaped = true;
            if (i >= buf.len) return null;
        }
        if (buf[i] == ':' and !escaped and t == token.len) return buf[i + 1 ..];
        if (t == token.len or buf[i] != token[t]) return null;
        i += 1;
        t += 1;
    }
    return null;
}

/// The password field: up to the first unescaped `:` or the end, `\x` → `x`.
fn unescapePassword(a: std.mem.Allocator, field: []const u8) Error![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    while (i < field.len and field[i] != ':') : (i += 1) {
        if (field[i] == '\\' and i + 1 < field.len) i += 1;
        try out.append(a, field[i]);
    }
    return out.items;
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A scripted environment: variables and files from fixed tables.
pub const Scripted = struct {
    vars: []const [2][]const u8 = &.{},
    files: []const [2][]const u8 = &.{},
    /// When set, `stat` answers from here (paths not listed cannot be
    /// examined); when null, the environment has no `statFn`.
    infos: ?[]const struct { []const u8, FileInfo } = null,

    pub fn environment(s: *const Scripted, os_user: ?[]const u8) Environment {
        return .{
            .ctx = @constCast(s),
            .getenvFn = getenv,
            .readFileFn = readFile,
            .statFn = if (s.infos != null) stat else null,
            .listDirFn = listDir,
            .os_user = os_user,
            .os_home = "/home/os",
        };
    }
    fn stat(ctx: ?*anyopaque, path: []const u8) ?FileInfo {
        const s: *const Scripted = @ptrCast(@alignCast(ctx.?));
        for (s.infos.?) |kv| if (std.mem.eql(u8, kv[0], path)) return kv[1];
        return null;
    }
    fn getenv(ctx: ?*anyopaque, name: []const u8) ?[]const u8 {
        const s: *const Scripted = @ptrCast(@alignCast(ctx.?));
        for (s.vars) |kv| if (std.mem.eql(u8, kv[0], name)) return kv[1];
        return null;
    }
    /// The files of `files` directly in `path`; null when there is none.
    fn listDir(ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) ReadFileError!?[][]u8 {
        const s: *const Scripted = @ptrCast(@alignCast(ctx.?));
        var names: std.ArrayList([]u8) = .empty;
        errdefer {
            for (names.items) |n| gpa.free(n);
            names.deinit(gpa);
        }
        for (s.files) |kv| {
            const f = kv[0];
            if (f.len <= path.len + 1 or !std.mem.startsWith(u8, f, path) or f[path.len] != '/') continue;
            const name = f[path.len + 1 ..];
            if (std.mem.indexOfScalar(u8, name, '/') != null) continue;
            try names.append(gpa, try gpa.dupe(u8, name));
        }
        if (names.items.len == 0) {
            names.deinit(gpa);
            return null;
        }
        return try names.toOwnedSlice(gpa);
    }
    fn readFile(ctx: ?*anyopaque, gpa: std.mem.Allocator, path: []const u8) ReadFileError!?[]u8 {
        const s: *const Scripted = @ptrCast(@alignCast(ctx.?));
        for (s.files) |kv| if (std.mem.eql(u8, kv[0], path)) return try gpa.dupe(u8, kv[1]);
        return null;
    }
};

fn resolveStr(s: []const u8, sc: *const Scripted) Error!Resolved {
    var p = try conninfo.parse(testing.allocator, s);
    defer p.deinit();
    return resolve(testing.allocator, &p, sc.environment("osuser"), null);
}

test "defaults: string over environment over compiled; user and dbname from the OS user" {
    const sc: Scripted = .{ .vars = &.{ .{ "PGPORT", "6543" }, .{ "PGHOST", "envhost" }, .{ "HOME", "/home/t" } } };
    var r = try resolveStr("host=h", &sc);
    defer r.deinit();
    try testing.expectEqualStrings("h", r.get("host").?);
    try testing.expectEqualStrings("6543", r.get("port").?);
    try testing.expectEqualStrings("osuser", r.get("user").?);
    try testing.expectEqualStrings("osuser", r.get("dbname").?);
    try testing.expectEqualStrings("/home/t/.pgpass", r.get("passfile").?);
    try testing.expectEqualStrings("prefer", r.get("sslmode").?);
    try testing.expectEqual(SslMode.prefer, r.ssl_mode);
    try testing.expectEqual(@as(usize, 1), r.hosts.len);
    try testing.expectEqual(Host.Kind.name, r.hosts[0].kind);
    try testing.expectEqualStrings("6543", r.hosts[0].port.?);
}

test "hosts: lists, a single port for all, the default socket directory" {
    const sc: Scripted = .{};
    {
        var r = try resolveStr("host=a,/tmp,,@abs port=1", &sc);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 4), r.hosts.len);
        try testing.expectEqual(Host.Kind.unix_socket, r.hosts[1].kind);
        try testing.expectEqualStrings("/var/run/postgresql", r.hosts[2].host.?);
        try testing.expectEqual(Host.Kind.unix_socket, r.hosts[3].kind);
        for (r.hosts) |h| try testing.expectEqualStrings("1", h.port.?);
    }
    try testing.expectError(error.PortCountMismatch, resolveStr("host=a,b,c port=1,2", &sc));
    try testing.expectError(error.HostCountMismatch, resolveStr("host=a,b hostaddr=1.2.3.4", &sc));
    var r = try resolveStr("hostaddr=1.2.3.4,::1", &sc);
    defer r.deinit();
    try testing.expectEqual(Host.Kind.address, r.hosts[1].kind);
}

test "the service file fills only what the string left unset" {
    const sc: Scripted = .{
        .vars = &.{.{ "PGSERVICEFILE", "/s.conf" }},
        .files = &.{.{ "/s.conf", "# comment\n[other]\nhost=x\n[svc]\n  host=svchost  \nport=7\ndbname=svcdb\n[after]\nuser=nope\n" }},
    };
    var r = try resolveStr("service=svc port=1", &sc);
    defer r.deinit();
    try testing.expectEqualStrings("svchost", r.get("host").?);
    try testing.expectEqualStrings("1", r.get("port").?);
    try testing.expectEqualStrings("svcdb", r.get("dbname").?);
    try testing.expectEqualStrings("osuser", r.get("user").?);
    try testing.expectError(error.ServiceNotFound, resolveStr("service=none", &sc));
    const bad = [_]struct { []const u8, Error }{
        .{ "[svc]\nhost\n", error.ServiceFileSyntax },
        .{ "[svc]\nhost =x\n", error.ServiceFileSyntax },
        .{ "[svc]\nservice=x\n", error.NestedService },
        .{ "[svc]\nnosuch=x\n", error.ServiceFileSyntax },
    };
    for (bad) |b| {
        const s2: Scripted = .{ .vars = &.{.{ "PGSERVICEFILE", "/s.conf" }}, .files = &.{.{ "/s.conf", b[0] }} };
        try testing.expectError(b[1], resolveStr("service=svc", &s2));
    }
    const missing: Scripted = .{ .vars = &.{.{ "PGSERVICEFILE", "/nope" }} };
    try testing.expectError(error.ServiceFileNotFound, resolveStr("service=svc", &missing));
}

test "validation: enumerations, combinations, require_auth" {
    const sc: Scripted = .{};
    const bad = [_]struct { []const u8, Error }{
        .{ "sslmode=strict", error.InvalidValue },
        .{ "sslnegotiation=direct", error.WeakSslMode }, // with the default sslmode=prefer
        .{ "sslrootcert=system sslmode=require", error.WeakSslMode },
        .{ "ssl_min_protocol_version=TLSv1.3 ssl_max_protocol_version=TLSv1.2", error.InvalidSslVersionRange },
        .{ "ssl_min_protocol_version=TLSv9", error.InvalidValue },
        .{ "require_auth=password,!md5", error.RequireAuthMixed },
        .{ "require_auth=!md5,password", error.RequireAuthMixed },
        .{ "require_auth=md5,md5", error.RequireAuthDuplicate },
        .{ "require_auth=kerberos", error.InvalidValue },
        .{ "min_protocol_version=3.2 max_protocol_version=3.0", error.ProtocolVersionRange },
        .{ "max_protocol_version=3.1", error.InvalidValue },
        .{ "scram_client_key=abc", error.InvalidScramKey },
        .{ "target_session_attrs=writable", error.InvalidValue },
        .{ "load_balance_hosts=round-robin", error.InvalidValue },
    };
    for (bad) |b| try testing.expectError(b[1], resolveStr(b[0], &sc));
    {
        var r = try resolveStr("require_auth=!none,!password sslrootcert=system", &sc);
        defer r.deinit();
        try testing.expect(!r.allowed_auth.contains(.none) and !r.allowed_auth.contains(.password));
        try testing.expect(r.allowed_auth.contains(.scram_sha_256));
        try testing.expectEqual(SslMode.verify_full, r.ssl_mode); // sslrootcert=system strengthens the default
    }
    {
        var r = try resolveStr("require_auth=scram-sha-256 min_protocol_version=latest", &sc);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 1), r.allowed_auth.count());
        try testing.expectEqual(wire.ProtocolVersion.v3_2, r.max_protocol);
    }
}

test "the password file: fields, wildcards, escapes, localhost for the default socket, per host" {
    const pgpass =
        "# comment:*:*:*:no\n" ++
        "localhost:5432:osuser:osuser:localpw\n" ++
        "h:*:*:*:hpw\n" ++
        "h2:6000:db2:u2:pw\\:with\\\\colon:ignored\n" ++
        "*:*:*:u3:wildpw\r\n" ++
        "h\\:x:*:*:*:escapedhost\n";
    const sc: Scripted = .{ .vars = &.{.{ "PGPASSFILE", "/p" }}, .files = &.{.{ "/p", pgpass }} };
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "", "localpw" }, // empty host and default port: localhost:5432
        .{ "host=/var/run/postgresql", "localpw" }, // the default socket directory counts as localhost
        .{ "host=/tmp", "" }, // another socket directory does not
        .{ "host=h port=1", "hpw" },
        .{ "host=h2 port=6000 dbname=db2 user=u2", "pw:with\\colon" },
        .{ "host=h2 port=6001 dbname=db2 user=u2", "" }, // port differs: the next lines do not match either
        .{ "host=zz user=u3", "wildpw" }, // CR stripped
        .{ "host=h:x", "escapedhost" },
        .{ "host=h password=given", "given" }, // a given password wins; the file is not read
    };
    for (cases) |c| {
        var r = try resolveStr(c[0], &sc);
        defer r.deinit();
        try testing.expectEqualStrings(c[1], r.password(0));
    }
    {
        var r = try resolveStr("host=h,h2 port=1,6000 dbname=db2 user=u2", &sc);
        defer r.deinit();
        try testing.expectEqualStrings("hpw", r.password(0));
        try testing.expectEqualStrings("pw:with\\colon", r.password(1));
    }
}

test "the password file is ignored unless regular and private" {
    const sc: Scripted = .{ .vars = &.{.{ "PGPASSFILE", "/p" }}, .files = &.{.{ "/p", "*:*:*:*:pw\n" }} };
    for ([_]struct { FileInfo, []const u8 }{
        .{ .{ .regular = true, .mode = 0o600 }, "pw" },
        .{ .{ .regular = true, .mode = 0o400 }, "pw" },
        .{ .{ .regular = true, .mode = 0o640 }, "" },
        .{ .{ .regular = true, .mode = 0o604 }, "" },
        .{ .{ .regular = false, .mode = 0o600 }, "" },
    }) |c| {
        const S = struct {
            var info: FileInfo = undefined;
            fn stat(_: ?*anyopaque, _: []const u8) ?FileInfo {
                return info;
            }
        };
        S.info = c[0];
        var env = sc.environment("u");
        env.statFn = S.stat;
        var p = try conninfo.parse(testing.allocator, "host=h");
        defer p.deinit();
        var r = try resolve(testing.allocator, &p, env, null);
        defer r.deinit();
        try testing.expectEqualStrings(c[1], r.password(0));
    }
}

test "allocation failure at any point leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(gpa: std.mem.Allocator) !void {
            const sc: Scripted = .{ .vars = &.{ .{ "PGSERVICEFILE", "/s" }, .{ "HOME", "/h" } }, .files = &.{.{ "/s", "[x]\nport=2\n" }} };
            var p = try conninfo.parse(gpa, "service=x host=a,b");
            defer p.deinit();
            var r = try resolve(gpa, &p, sc.environment("u"), null);
            r.deinit();
        }
    }.run, .{});
}

/// The oracle's verdict format (`tools/pgoracle.zig effective`): `OK` and
/// `\t<keyword>=<hex value>` for every option set after resolution, in
/// libpq's order, or `ERR`.
pub fn effectiveLine(gpa: std.mem.Allocator, input: []const u8, env: Environment) std.mem.Allocator.Error![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    ok: {
        var p = conninfo.parse(gpa, input) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => break :ok,
        };
        defer p.deinit();
        var r = resolve(gpa, &p, env, null) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => break :ok,
        };
        defer r.deinit();
        w.writeAll("OK") catch return error.OutOfMemory;
        for (r.values, 0..) |v, i| if (v) |val| {
            w.print("\t{s}={x}", .{ conndefaults.options[i].keyword, val }) catch return error.OutOfMemory;
        };
        // libpq's PQpass after it tried every host (the oracle's container
        // reaches none): the last host's password.
        w.print("\tPQpass={x}", .{r.password(r.hosts.len - 1)}) catch return error.OutOfMemory;
        return aw.toOwnedSlice() catch error.OutOfMemory;
    }
    w.writeAll("ERR") catch return error.OutOfMemory;
    return aw.toOwnedSlice() catch error.OutOfMemory;
}

test "the pinned libpq's effective options in the recorded scenarios are ours, line for line" {
    // testdata/config_libpq.txt, recorded by `zig build interop-pg -- --capture`:
    //   S <scenario>             a new scenario
    //   V <name>=<hex>           an environment variable libpq saw
    //   F <path>\t<mode>\t<hex>  a file libpq could read (octal permission bits)
    //   D <path>                 a directory
    //   I <hex input>\t<line>    libpq's verdict on a connection string
    const recorded = @embedFile("testdata/config_libpq.txt");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var vars: std.ArrayList([2][]const u8) = .empty;
    var files: std.ArrayList([2][]const u8) = .empty;
    var infos: std.ArrayList(struct { []const u8, FileInfo }) = .empty;
    var n: usize = 0;
    var bad: usize = 0;
    var lines = std.mem.splitScalar(u8, recorded, '\n');
    var scenario: []const u8 = "";
    while (lines.next()) |line| {
        if (line.len < 2) continue;
        const body = line[2..];
        switch (line[0]) {
            'S' => {
                scenario = body;
                vars = .empty;
                files = .empty;
                infos = .empty;
            },
            'V' => {
                const eq = std.mem.indexOfScalar(u8, body, '=') orelse return error.BadRecording;
                const v = try a.alloc(u8, (body.len - eq - 1) / 2);
                try vars.append(a, .{ body[0..eq], try std.fmt.hexToBytes(v, body[eq + 1 ..]) });
            },
            'F' => {
                var f = std.mem.splitScalar(u8, body, '\t');
                const path = f.next() orelse return error.BadRecording;
                const mode = try std.fmt.parseInt(u32, f.next() orelse return error.BadRecording, 8);
                const hex = f.next() orelse return error.BadRecording;
                const c = try a.alloc(u8, hex.len / 2);
                try files.append(a, .{ path, try std.fmt.hexToBytes(c, hex) });
                try infos.append(a, .{ path, .{ .regular = true, .mode = mode } });
            },
            'D' => try infos.append(a, .{ body, .{ .regular = false, .mode = 0o755 } }),
            'I' => {
                const tab = std.mem.indexOfScalar(u8, body, '\t') orelse return error.BadRecording;
                const input = try a.alloc(u8, tab / 2);
                _ = try std.fmt.hexToBytes(input, body[0..tab]);
                const sc: Scripted = .{ .vars = vars.items, .files = files.items, .infos = infos.items };
                var env = sc.environment("root");
                env.os_home = "/root";
                env.sysconfdir = "/etc/postgresql-common";
                const ours = try effectiveLine(testing.allocator, input, env);
                defer testing.allocator.free(ours);
                if (!std.mem.eql(u8, ours, body[tab + 1 ..])) {
                    if (bad < 10) std.debug.print("config differs [{s}] on {f}:\n  libpq {s}\n  ours  {s}\n", .{ scenario, std.zig.fmtString(input), body[tab + 1 ..], ours });
                    bad += 1;
                }
                n += 1;
            },
            else => return error.BadRecording,
        }
    }
    try testing.expect(n > 100);
    try testing.expectEqual(@as(usize, 0), bad);
}

// ── mutation run 2026-11-30, batch B: connecting, TLS, cancel (part Y) ──

fn resolveEnv(s: []const u8, env: Environment, diag: ?*Diagnostic) Error!Resolved {
    var p = try conninfo.parse(testing.allocator, s);
    defer p.deinit();
    return resolve(testing.allocator, &p, env, diag);
}

/// An allocator that notes whether a buffer still holding `needle` is given back.
const WipeSpy = struct {
    backing: std.mem.Allocator,
    needle: []const u8,
    found: bool = false,

    fn allocator(s: *WipeSpy) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        return s.backing.rawAlloc(len, a, ra);
    }

    fn resize(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) bool {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        return s.backing.rawResize(memory, a, new_len, ra);
    }

    fn remap(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, new_len: usize, ra: usize) ?[*]u8 {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        return s.backing.rawRemap(memory, a, new_len, ra);
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *WipeSpy = @ptrCast(@alignCast(ctx));
        if (std.mem.indexOf(u8, memory, s.needle) != null) s.found = true;
        s.backing.rawFree(memory, a, ra);
    }
};

test "homeDir: HOME when set and non-empty, else the password database's home" {
    const empty: Scripted = .{ .vars = &.{.{ "HOME", "" }} };
    try testing.expectEqualStrings("/home/os", empty.environment("u").homeDir().?);
    const set: Scripted = .{ .vars = &.{.{ "HOME", "/h" }} };
    try testing.expectEqualStrings("/h", set.environment("u").homeDir().?);
}

test "Resolved.password: an index past the hosts falls back to the option" {
    const sc: Scripted = .{};
    var r = try resolveStr("host=h password=given", &sc);
    defer r.deinit();
    try testing.expectEqualStrings("given", r.password(0));
    try testing.expectEqualStrings("given", r.password(r.hosts.len));
}

test "the password file's bytes and the copy kept for the host are wiped before the memory goes back" {
    const secret = "s3cr3t-pgpass-4711";
    const sc: Scripted = .{
        .vars = &.{.{ "HOME", "/home/t" }},
        .files = &.{.{ "/home/t/.pgpass", "localhost:5432:*:osuser:" ++ secret ++ "\n" }},
        .infos = &.{.{ "/home/t/.pgpass", .{ .regular = true, .mode = 0o600 } }},
    };
    // A suffix: the stale prefixes a growing list leaves behind cannot hold it.
    var spy: WipeSpy = .{ .backing = testing.allocator, .needle = secret[6..] };
    // The control: the spy does see an unwiped buffer. (`Allocator.free` would
    // poison it first; an arena gives its blocks back through `rawFree`.)
    const probe = try spy.allocator().alloc(u8, secret.len);
    @memcpy(probe, secret);
    spy.allocator().rawFree(probe, .of(u8), @returnAddress());
    try testing.expect(spy.found);
    spy.found = false;
    var p = try conninfo.parse(testing.allocator, "host=localhost");
    defer p.deinit();
    var r = try resolve(spy.allocator(), &p, sc.environment("osuser"), null);
    try testing.expectEqualStrings(secret, r.password(0));
    r.deinit();
    try testing.expect(!spy.found);
}

test "the service search ends at the first file that has the group; PGSYSCONFDIR, else the compiled directory" {
    {
        // The system file also defines the service, with another host: libpq never reads it.
        const sc: Scripted = .{
            .vars = &.{ .{ "PGSERVICEFILE", "/s.conf" }, .{ "PGSYSCONFDIR", "/etc/x" } },
            .files = &.{ .{ "/s.conf", "[svc]\nport=7\n" }, .{ "/etc/x/pg_service.conf", "[svc]\nhost=sys\n" } },
        };
        var r = try resolveStr("service=svc", &sc);
        defer r.deinit();
        try testing.expectEqualStrings("7", r.get("port").?);
        try testing.expect(!std.mem.eql(u8, r.hosts[0].host.?, "sys"));
        // And a system file without the group does not turn a found service into a missing one.
        const other: Scripted = .{
            .vars = &.{ .{ "PGSERVICEFILE", "/s.conf" }, .{ "PGSYSCONFDIR", "/etc/x" } },
            .files = &.{ .{ "/s.conf", "[svc]\nport=7\n" }, .{ "/etc/x/pg_service.conf", "[else]\nhost=sys\n" } },
        };
        var r2 = try resolveStr("service=svc", &other);
        defer r2.deinit();
        try testing.expectEqualStrings("7", r2.get("port").?);
    }
    {
        // No PGSYSCONFDIR: the directory libpq was built with.
        const sc: Scripted = .{ .files = &.{.{ "/etc/postgresql-common/pg_service.conf", "[svc]\nport=9\n" }} };
        var env = sc.environment("u");
        env.sysconfdir = "/etc/postgresql-common";
        var r = try resolveEnv("service=svc", env, null);
        defer r.deinit();
        try testing.expectEqualStrings("9", r.get("port").?);
    }
}

test "service file: a group header is exactly [name]; comments inside a group are skipped" {
    const Case = struct { file: []const u8, want: ?[]const u8 };
    for ([_]Case{
        .{ .file = "[svc\nport=7\n", .want = null },
        .{ .file = "[svcx]\nport=7\n", .want = null },
        .{ .file = "[sv]\nport=7\n", .want = null },
        .{ .file = "[svc]\n# a note\nport=7\n", .want = "7" },
    }) |c| {
        const sc: Scripted = .{ .vars = &.{.{ "PGSERVICEFILE", "/s.conf" }}, .files = &.{.{ "/s.conf", c.file }} };
        if (c.want) |w| {
            var r = try resolveStr("service=svc", &sc);
            defer r.deinit();
            try testing.expectEqualStrings(w, r.get("port").?);
        } else try testing.expectError(error.ServiceNotFound, resolveStr("service=svc", &sc));
    }
}

test "service file: a line of 1023 bytes with its newline is too long (fgets' buffer), 1022 is not; the line is reported" {
    const head = "[svc]\nport=7\n";
    for ([_]struct { usize, bool }{ .{ 1022, true }, .{ 1023, false } }) |c| {
        var content: [head.len + 1023]u8 = undefined;
        @memcpy(content[0..head.len], head);
        const line = content[head.len..][0..c[0]];
        @memcpy(line[0..5], "host=");
        @memset(line[5 .. line.len - 1], 'a');
        line[line.len - 1] = '\n';
        const sc: Scripted = .{ .vars = &.{.{ "PGSERVICEFILE", "/s.conf" }}, .files = &.{.{ "/s.conf", content[0 .. head.len + c[0]] }} };
        var dg: Diagnostic = .{};
        if (c[1]) {
            var r = try resolveEnv("service=svc", sc.environment("u"), &dg);
            r.deinit();
        } else {
            try testing.expectError(error.ServiceFileLineTooLong, resolveEnv("service=svc", sc.environment("u"), &dg));
            try testing.expectEqual(@as(usize, 3), dg.line);
        }
    }
    // A line without '=' is a syntax error, reported with its number.
    const sc: Scripted = .{ .vars = &.{.{ "PGSERVICEFILE", "/s.conf" }}, .files = &.{.{ "/s.conf", "[svc]\nport=7\nbogus\n" }} };
    var dg: Diagnostic = .{};
    try testing.expectError(error.ServiceFileSyntax, resolveEnv("service=svc", sc.environment("u"), &dg));
    try testing.expectEqual(@as(usize, 3), dg.line);
}

test "PGREQUIRESSL: only a value starting with 1 means require" {
    for ([_]struct { []const u8, SslMode }{ .{ "1", .require }, .{ "1x", .require }, .{ "0", .prefer }, .{ "", .prefer }, .{ "yes", .prefer } }) |c| {
        const sc: Scripted = .{ .vars = &.{.{ "PGREQUIRESSL", c[0] }} };
        var r = try resolveStr("host=h", &sc);
        defer r.deinit();
        try testing.expectEqual(c[1], r.ssl_mode);
    }
}

test "values taken from the environment are copied into the result" {
    var port_buf = "6543".*;
    const sc: Scripted = .{ .vars = &.{.{ "PGPORT", &port_buf }} };
    var r = try resolveStr("host=h", &sc);
    defer r.deinit();
    port_buf[0] = 'X';
    try testing.expectEqualStrings("6543", r.get("port").?);
}

test "no host at all is one host; no user name at all is NoUserName" {
    const sc: Scripted = .{};
    var r = try resolveStr("user=u", &sc);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.hosts.len);
    try testing.expectError(error.NoUserName, resolveEnv("host=h", sc.environment(null), null));
}

test "TLS version bounds: equal is a range, names compare without case" {
    const sc: Scripted = .{};
    var r = try resolveStr("ssl_min_protocol_version=TLSv1.2 ssl_max_protocol_version=TLSv1.2", &sc);
    r.deinit();
    var r2 = try resolveStr("ssl_min_protocol_version=tlsv1.2 ssl_max_protocol_version=TLSV1.3", &sc);
    r2.deinit();
    try testing.expectError(error.InvalidSslVersionRange, resolveStr("ssl_min_protocol_version=TLSv1.3 ssl_max_protocol_version=tlsv1.2", &sc));
}

test "scram keys: the characters are checked, not only the length" {
    const sc: Scripted = .{};
    var key: [44]u8 = @splat('A');
    key[43] = '=';
    var buf: [64]u8 = undefined;
    var r = try resolveStr(try std.fmt.bufPrint(&buf, "scram_client_key={s}", .{key}), &sc);
    r.deinit();
    key[20] = '!';
    try testing.expectError(error.InvalidScramKey, resolveStr(try std.fmt.bufPrint(&buf, "scram_client_key={s}", .{key}), &sc));
}

test "require_auth=oauth allows oauth and nothing else" {
    const sc: Scripted = .{};
    var r = try resolveStr("require_auth=oauth", &sc);
    defer r.deinit();
    try testing.expect(r.allowed_auth.contains(.oauth));
    try testing.expect(!r.allowed_auth.contains(.none));
    try testing.expectEqual(@as(usize, 1), r.allowed_auth.count());
}

test "client_encoding=auto: LC_ALL, then LC_CTYPE, then LANG; a modifier is dropped; UTF-8 in either spelling" {
    const Case = struct { vars: []const [2][]const u8, want: []const u8 };
    for ([_]Case{
        .{ .vars = &.{.{ "LC_ALL", "en_US.UTF-8" }}, .want = "UTF8" },
        .{ .vars = &.{ .{ "LC_ALL", "C" }, .{ "LANG", "en_US.UTF-8" } }, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LC_CTYPE", "de_DE.utf8" }}, .want = "UTF8" },
        .{ .vars = &.{ .{ "LC_CTYPE", "C" }, .{ "LANG", "de_DE.UTF-8" } }, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LANG", "de_DE.UTF-8@euro" }}, .want = "UTF8" },
        .{ .vars = &.{.{ "LANG", "en_US.ISO-8859-1" }}, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LANG", "C" }}, .want = "SQL_ASCII" },
        .{ .vars = &.{}, .want = "SQL_ASCII" },
    }) |c| {
        const sc: Scripted = .{ .vars = c.vars };
        var r = try resolveStr("host=h client_encoding=auto", &sc);
        defer r.deinit();
        try testing.expectEqualStrings(c.want, r.get("client_encoding").?);
    }
}

test "passwordFromFile and its field matching: libpq's defaults, comments, wildcards and escapes" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sc: Scripted = .{};
    const env = sc.environment("u");
    var abstract = env;
    abstract.default_socket_dir = "@pgsock";
    // No host and no port: localhost and 5432.
    try testing.expectEqualStrings("a", (try passwordFromFile(a, &env, "localhost:5432:db:user:a\n", null, null, "db", "user")).?);
    // The default socket directory, abstract or not, stands for localhost.
    try testing.expectEqualStrings("b", (try passwordFromFile(a, &abstract, "localhost:5432:db:user:b\n", "@pgsock", "5432", "db", "user")).?);
    // A comment is no record, even where its text would match.
    try testing.expect((try passwordFromFile(a, &env, "#x:5432:db:user:pw\n", "#x", "5432", "db", "user")) == null);
    // A wildcard as the last field before an empty password.
    try testing.expectEqualStrings("", (try passwordFromFile(a, &env, "h:5432:db:*:\n", "h", "5432", "db", "user")).?);
    // matchField: '*' wants its ':'; an escaped ':' is no separator.
    try testing.expect(matchField("*oo:p", "foo") == null);
    try testing.expect(matchField("a\\:b:rest", "a") == null);
    try testing.expectEqualStrings("rest", matchField("a\\:b:rest", "a:b").?);
    // A password ending in a backslash keeps it.
    try testing.expectEqualStrings("ab\\", try unescapePassword(a, "ab\\"));
}
