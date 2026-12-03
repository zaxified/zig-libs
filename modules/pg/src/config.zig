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
//! LDAP service entries (`ldap://…` lines in a service group) go through
//! `Environment.ldap` (`ldapservice` has libpq's lookup); `client_encoding=auto`
//! maps the locale's codeset (`localeEncoding`).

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
    /// LDAP service entries (`ldap://host:port/dn?attribute?scope?filter`
    /// lines in a service group, libpq's ldapServiceLookup): the search,
    /// done by the caller's hook (`pg.ldapservice` has one over the `ldap`
    /// module). Null: as a libpq built without LDAP, such a line is read as
    /// any other line of the group.
    ldap: ?LdapLookup = null,
    /// The process's LC_CTYPE locale as the C library reports it
    /// (setlocale(LC_CTYPE, NULL) and nl_langinfo(CODESET) after
    /// setlocale(LC_ALL, "")), for `client_encoding=auto`. Null: read from
    /// the locale variables' names (`localeEncoding`).
    locale: ?struct { ctype: []const u8, codeset: []const u8 } = null,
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
    /// An LDAP service entry: its URL refused, the lookup failed after the
    /// server was reached, or its result is no connection info string
    /// (`Diagnostic.ldapText`).
    LdapLookupFailed,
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
    /// `LdapLookupFailed`: libpq's text (the URL refused, the search failed,
    /// the result not a connection info string), `ldapText()`. Kept here,
    /// cut at the buffer's size: the resolver's own memory is gone once a
    /// failed `resolve` returns.
    ldap_text_buf: [512]u8 = undefined,
    ldap_text_len: usize = 0,

    pub fn ldapText(d: *const Diagnostic) []const u8 {
        return d.ldap_text_buf[0..d.ldap_text_len];
    }

    fn setLdapText(d: *Diagnostic, t: []const u8) void {
        const n = @min(t.len, d.ldap_text_buf.len);
        @memcpy(d.ldap_text_buf[0..n], t[0..n]);
        d.ldap_text_len = n;
    }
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
        found = try parseServiceFile(r, env, data, service, dg);
        if (found) return;
    } else if (env.homeDir()) |h| {
        const path = try std.fmt.allocPrint(a, "{s}/.pg_service.conf", .{h});
        if (try env.readFileFn(env.ctx, a, path)) |data| {
            found = try parseServiceFile(r, env, data, service, dg);
            if (found) return;
        }
    }
    if (env.getenv("PGSYSCONFDIR") orelse env.sysconfdir) |dir| {
        const path = try std.fmt.allocPrint(a, "{s}/pg_service.conf", .{dir});
        if (try env.readFileFn(env.ctx, a, path)) |data| {
            found = try parseServiceFile(r, env, data, service, dg);
        }
    }
    if (!found) return error.ServiceNotFound;
}

/// An LDAP service entry, parsed as libpq parses it (RFC 1959 without
/// escapes): `ldap://[host[:port]]/dn?attribute?scope?filter[?extensions]`,
/// exactly one attribute, scope `base`, `one` or `sub` (case aside), a
/// filter; host "localhost" and port 389 by default.
pub const LdapQuery = struct {
    host: []const u8,
    port: u16,
    dn: []const u8,
    attribute: []const u8,
    scope: enum { base, one, sub },
    filter: []const u8,
};

pub const LdapLookup = struct {
    ctx: ?*anyopaque = null,
    /// Bind anonymously and search; the values of the one entry's attribute,
    /// each followed by a newline (owned, in `gpa`). Null when no connection
    /// or bind succeeded in time (libpq then reads the group's next lines);
    /// `error.LdapLookupFailed` when the server was reached and the search
    /// failed, found no entry or several, or the attribute has no value,
    /// `message` saying which.
    search: *const fn (ctx: ?*anyopaque, gpa: std.mem.Allocator, q: LdapQuery, message: *std.ArrayList(u8)) LdapSearchError!?[]u8,
};

pub const LdapSearchError = std.mem.Allocator.Error || error{LdapLookupFailed};

/// libpq's checks of an LDAP service URL, with its texts.
pub fn parseLdapUrl(url: []const u8, message: *std.ArrayList(u8), gpa: std.mem.Allocator) (std.mem.Allocator.Error || error{InvalidLdapUrl})!LdapQuery {
    const bad = struct {
        fn f(m: *std.ArrayList(u8), g: std.mem.Allocator, u: []const u8, why: []const u8) (std.mem.Allocator.Error || error{InvalidLdapUrl}) {
            try m.print(g, "invalid LDAP URL \"{s}\": {s}", .{ u, why });
            return error.InvalidLdapUrl;
        }
    }.f;
    const scheme = "ldap://";
    if (url.len < scheme.len or !std.ascii.eqlIgnoreCase(url[0..scheme.len], scheme)) return bad(message, gpa, url, "scheme must be ldap://");
    const after = url[scheme.len..];
    const slash = std.mem.indexOfScalar(u8, after, '/') orelse return bad(message, gpa, url, "missing distinguished name");
    var host_port = after[0..slash];
    const rest = after[slash + 1 ..];
    if (rest.len == 0 or rest[0] == '?') return bad(message, gpa, url, "missing distinguished name");
    // dn?attribute?scope?filter[?extensions]: each part non-empty.
    const q1 = std.mem.indexOfScalar(u8, rest, '?') orelse return bad(message, gpa, url, "must have exactly one attribute");
    const dn = rest[0..q1];
    const r1 = rest[q1 + 1 ..];
    if (r1.len == 0 or r1[0] == '?') return bad(message, gpa, url, "must have exactly one attribute");
    const q2 = std.mem.indexOfScalar(u8, r1, '?') orelse return bad(message, gpa, url, "must have search scope (base/one/sub)");
    const attribute = r1[0..q2];
    const r2 = r1[q2 + 1 ..];
    if (r2.len == 0 or r2[0] == '?') return bad(message, gpa, url, "must have search scope (base/one/sub)");
    const q3 = std.mem.indexOfScalar(u8, r2, '?') orelse return bad(message, gpa, url, "no filter");
    const scope_text = r2[0..q3];
    const r3 = r2[q3 + 1 ..];
    if (r3.len == 0 or r3[0] == '?') return bad(message, gpa, url, "no filter");
    const filter = if (std.mem.indexOfScalar(u8, r3, '?')) |q4| r3[0..q4] else r3;
    var port: u16 = 389;
    if (std.mem.indexOfScalar(u8, host_port, ':')) |colon| {
        const ps = host_port[colon + 1 ..];
        host_port = host_port[0..colon];
        // strtol: blanks and a sign before the digits; the rest must be empty.
        var t = ps;
        while (t.len > 0 and isBlank(t[0])) t = t[1..];
        const n = std.fmt.parseInt(i64, t, 10) catch return bad(message, gpa, url, "invalid port number");
        if (ps.len == 0 or n < 0 or n > 65535) return bad(message, gpa, url, "invalid port number");
        port = @intCast(n);
    }
    if (std.mem.indexOfScalar(u8, attribute, ',') != null) return bad(message, gpa, url, "must have exactly one attribute");
    const scope: @FieldType(LdapQuery, "scope") = if (std.ascii.eqlIgnoreCase(scope_text, "base"))
        .base
    else if (std.ascii.eqlIgnoreCase(scope_text, "one"))
        .one
    else if (std.ascii.eqlIgnoreCase(scope_text, "sub"))
        .sub
    else
        return bad(message, gpa, url, "must have search scope (base/one/sub)");
    return .{ .host = if (host_port.len == 0) "localhost" else host_port, .port = port, .dn = dn, .attribute = attribute, .scope = scope, .filter = filter };
}

/// libpq's reading of an LDAP lookup's text: `keyword = value` pairs
/// separated by blanks and newlines, a value in single quotes with `\`
/// escapes; each option the connection does not set yet is set. A keyword
/// that is no option, a keyword without `=`, an unterminated quote fail.
fn applyLdapResult(r: *Resolved, text: []const u8, dg: *Diagnostic) Error!void {
    const a = r.arena.allocator();
    const State = enum { between, name, after_name, before_value, value, quoted, escaped };
    var state: State = .between;
    var name: []const u8 = "";
    var name_start: usize = 0;
    var value: std.ArrayList(u8) = .empty;
    var i: usize = 0;
    // A trailing NUL-free sentinel: libpq's loop ends at the string's end.
    while (i < text.len) : (i += 1) {
        const c = text[i];
        const sp = c == ' ' or c == '\t';
        const nl = c == '\r' or c == '\n';
        const before = state;
        switch (state) {
            .between => if (!sp and !nl) {
                name_start = i;
                state = .name;
            },
            .name => if (sp) {
                name = text[name_start..i];
                state = .after_name;
            } else if (nl) {
                dg.setLdapText(try std.fmt.allocPrint(a, "missing \"=\" after \"{s}\" in connection info string", .{text[name_start..i]}));
                return error.LdapLookupFailed;
            } else if (c == '=') {
                name = text[name_start..i];
                state = .before_value;
            },
            .after_name => if (c == '=') {
                state = .before_value;
            } else if (!sp) {
                dg.setLdapText(try std.fmt.allocPrint(a, "missing \"=\" after \"{s}\" in connection info string", .{name}));
                return error.LdapLookupFailed;
            },
            .before_value => if (c == '\'') {
                value.clearRetainingCapacity();
                state = .quoted;
            } else if (nl) {
                value.clearRetainingCapacity();
                state = .between;
            } else if (!sp) {
                value.clearRetainingCapacity();
                try value.append(a, c);
                state = .value;
            },
            .value => if (sp or nl) {
                state = .between;
            } else try value.append(a, c),
            .quoted => if (c == '\'') {
                state = .between;
            } else if (c == '\\') {
                state = .escaped;
            } else try value.append(a, c),
            .escaped => {
                try value.append(a, c);
                state = .quoted;
            },
        }
        if (state == .between and before != .between) {
            const k = conninfo.optionIndex(name) orelse {
                dg.setLdapText(try std.fmt.allocPrint(a, "invalid connection option \"{s}\"", .{name}));
                return error.LdapLookupFailed;
            };
            if (r.values[k] == null) r.values[k] = try a.dupe(u8, value.items);
        }
    }
    if (state == .quoted or state == .escaped) {
        dg.setLdapText("unterminated quoted string in connection info string");
        return error.LdapLookupFailed;
    }
}

fn isBlank(c: u8) bool {
    return switch (c) {
        ' ', '\t', '\n', 0x0b, 0x0c, '\r' => true,
        else => false,
    };
}

/// One service file: the `[service]` group's `key=value` lines fill unset
/// options. Returns whether the group was found.
fn parseServiceFile(r: *Resolved, env: *const Environment, data: []const u8, service: []const u8, dg: *Diagnostic) Error!bool {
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
        // libpq's ldapServiceLookup, for a line starting `ldap` (when built
        // with LDAP): found ends the file's reading; a server not reached
        // goes on with the group's next lines.
        if (env.ldap) |l| if (std.mem.startsWith(u8, line, "ldap")) {
            var msg: std.ArrayList(u8) = .empty;
            const q = parseLdapUrl(line, &msg, a) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.InvalidLdapUrl => {
                    dg.line = line_no;
                    dg.setLdapText(msg.items);
                    return error.LdapLookupFailed;
                },
            };
            const text = (l.search(l.ctx, a, q, &msg) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                error.LdapLookupFailed => {
                    dg.line = line_no;
                    dg.setLdapText(msg.items);
                    return error.LdapLookupFailed;
                },
            }) orelse continue;
            dg.line = line_no;
            try applyLdapResult(r, text, dg);
            return true;
        };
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

/// client_encoding=auto: the encoding of the locale's character set, as
/// libpq finds it in a program that called setlocale(LC_ALL, ""): the C and
/// POSIX locales are SQL_ASCII; otherwise the LC_CTYPE codeset by name
/// (`codesetEncoding`), and an empty name, libpq's "could not determine",
/// for a codeset it has no encoding for.
///
/// libpq asks the C library (nl_langinfo(CODESET)), which knows the locales
/// installed. Without one, `Environment.locale` can carry the same two
/// answers; when it is null they are read from LC_ALL, LC_CTYPE, LANG (the
/// first one set and not empty, as setlocale does): the codeset is the part
/// of the name after the dot (before any `@modifier`). A name with no codeset
/// counts as the C locale: which charset `de_DE` means is in the locale's
/// definition, which this module does not read; and a locale that is not
/// installed is the C locale to libpq too.
pub fn localeEncoding(env: *const Environment) []const u8 {
    const ctype, const codeset = if (env.locale) |l| .{ l.ctype, l.codeset } else blk: {
        const loc = nonEmpty(env.getenv("LC_ALL")) orelse nonEmpty(env.getenv("LC_CTYPE")) orelse nonEmpty(env.getenv("LANG")) orelse "C";
        const dot = std.mem.indexOfScalar(u8, loc, '.') orelse break :blk .{ "C", "" };
        var cs = loc[dot + 1 ..];
        if (std.mem.indexOfScalar(u8, cs, '@')) |at| cs = cs[0..at];
        break :blk .{ loc, cs };
    };
    if (std.ascii.eqlIgnoreCase(ctype, "C") or std.ascii.eqlIgnoreCase(ctype, "POSIX")) return "SQL_ASCII";
    // macOS reports an empty codeset for locales that are UTF-8.
    if (codeset.len == 0 and @import("builtin").os.tag.isDarwin()) return "UTF8";
    return codesetEncoding(codeset) orelse "";
}

/// The PostgreSQL encoding of a C library codeset name, or null. Names are
/// compared by their letters and digits, case aside (glibc's own
/// normalization of the codeset in a locale name, so `ISO-8859-1`,
/// `ISO8859-1` and `iso88591` are one). The names are those glibc's charmaps
/// and macOS use, with the IANA aliases and Windows code pages of the same
/// character sets; a character set PostgreSQL has no encoding for (TIS-620,
/// ARMSCII-8, GEORGIAN-PS, KOI8-T, ...) has none here.
pub fn codesetEncoding(codeset: []const u8) ?[]const u8 {
    var norm_buf: [32]u8 = undefined;
    var n: usize = 0;
    for (codeset) |ch| {
        if (!std.ascii.isAlphanumeric(ch)) continue;
        if (n == norm_buf.len) return null;
        norm_buf[n] = std.ascii.toLower(ch);
        n += 1;
    }
    const norm = norm_buf[0..n];
    const names = [_]struct { []const u8, []const u8 }{
        .{ "utf8", "UTF8" },           .{ "usascii", "SQL_ASCII" },
        .{ "iso88591", "LATIN1" },     .{ "iso88592", "LATIN2" },
        .{ "iso88593", "LATIN3" },     .{ "iso88594", "LATIN4" },
        .{ "iso88595", "ISO_8859_5" }, .{ "iso88596", "ISO_8859_6" },
        .{ "iso88597", "ISO_8859_7" }, .{ "iso88598", "ISO_8859_8" },
        .{ "iso88599", "LATIN5" },     .{ "iso885910", "LATIN6" },
        .{ "iso885913", "LATIN7" },    .{ "iso885914", "LATIN8" },
        .{ "iso885915", "LATIN9" },    .{ "iso885916", "LATIN10" },
        .{ "koi8r", "KOI8R" },         .{ "koi8u", "KOI8U" },
        .{ "cp866", "WIN866" },        .{ "cp874", "WIN874" },
        .{ "cp1250", "WIN1250" },      .{ "cp1251", "WIN1251" },
        .{ "cp1252", "WIN1252" },      .{ "cp1253", "WIN1253" },
        .{ "cp1254", "WIN1254" },      .{ "cp1255", "WIN1255" },
        .{ "cp1256", "WIN1256" },      .{ "cp1257", "WIN1257" },
        .{ "cp1258", "WIN1258" },      .{ "eucjp", "EUC_JP" },
        .{ "euccn", "EUC_CN" },        .{ "gb2312", "EUC_CN" },
        .{ "euckr", "EUC_KR" },        .{ "euctw", "EUC_TW" },
        .{ "big5", "BIG5" },           .{ "big5hkscs", "BIG5" },
        .{ "cp950", "BIG5" },          .{ "gbk", "GBK" },
        .{ "cp936", "GBK" },           .{ "gb18030", "GB18030" },
        .{ "sjis", "SJIS" },           .{ "shiftjis", "SJIS" },
        .{ "cp932", "SJIS" },          .{ "uhc", "UHC" },
        .{ "cp949", "UHC" },           .{ "johab", "JOHAB" },
    };
    for (names) |e| if (std.mem.eql(u8, norm, e[0])) return e[1];
    return null;
}

test "parseLdapUrl: libpq's checks and texts; host and port defaults" {
    const ok = [_]struct { []const u8, LdapQuery }{
        .{ "ldap://h:3890/dc=x?pgconn?sub?(cn=s)", .{ .host = "h", .port = 3890, .dn = "dc=x", .attribute = "pgconn", .scope = .sub, .filter = "(cn=s)" } },
        .{ "LDAP:///dc=x?a?BASE?(objectclass=*)?ext", .{ .host = "localhost", .port = 389, .dn = "dc=x", .attribute = "a", .scope = .base, .filter = "(objectclass=*)" } },
        .{ "ldap://h/o=a,c=b?a?one?f", .{ .host = "h", .port = 389, .dn = "o=a,c=b", .attribute = "a", .scope = .one, .filter = "f" } },
    };
    for (ok) |c| {
        var m: std.ArrayList(u8) = .empty;
        defer m.deinit(testing.allocator);
        const q = try parseLdapUrl(c[0], &m, testing.allocator);
        try testing.expectEqualStrings(c[1].host, q.host);
        try testing.expectEqual(c[1].port, q.port);
        try testing.expectEqualStrings(c[1].dn, q.dn);
        try testing.expectEqualStrings(c[1].attribute, q.attribute);
        try testing.expectEqual(c[1].scope, q.scope);
        try testing.expectEqualStrings(c[1].filter, q.filter);
    }
    const bad = [_][2][]const u8{
        .{ "ldaps://h/dc=x?a?sub?f", "scheme must be ldap://" },
        .{ "ldap://h", "missing distinguished name" },
        .{ "ldap://h/", "missing distinguished name" },
        .{ "ldap://h/?a?sub?f", "missing distinguished name" },
        .{ "ldap://h/dc=x", "must have exactly one attribute" },
        .{ "ldap://h/dc=x??sub?f", "must have exactly one attribute" },
        .{ "ldap://h/dc=x?a,b?sub?f", "must have exactly one attribute" },
        .{ "ldap://h/dc=x?a", "must have search scope (base/one/sub)" },
        .{ "ldap://h/dc=x?a?", "must have search scope (base/one/sub)" },
        .{ "ldap://h/dc=x?a?tree?f", "must have search scope (base/one/sub)" },
        .{ "ldap://h/dc=x?a?sub", "no filter" },
        .{ "ldap://h/dc=x?a?sub??", "no filter" },
        .{ "ldap://h:/dc=x?a?sub?f", "invalid port number" },
        .{ "ldap://h:65536/dc=x?a?sub?f", "invalid port number" },
        .{ "ldap://h:12x/dc=x?a?sub?f", "invalid port number" },
        .{ "ldap://h:-1/dc=x?a?sub?f", "invalid port number" },
    };
    for (bad) |c| {
        var m: std.ArrayList(u8) = .empty;
        defer m.deinit(testing.allocator);
        try testing.expectError(error.InvalidLdapUrl, parseLdapUrl(c[0], &m, testing.allocator));
        var want: [160]u8 = undefined;
        try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "invalid LDAP URL \"{s}\": {s}", .{ c[0], c[1] }), m.items);
    }
}

/// An LDAP lookup that answers from a table: null for "not reached".
const ScriptedLdap = struct {
    answers: []const struct { []const u8, ?[]const u8 },
    seen: usize = 0,

    fn lookup(s: *ScriptedLdap) LdapLookup {
        return .{ .ctx = s, .search = search };
    }
    fn search(ctx: ?*anyopaque, gpa: std.mem.Allocator, q: LdapQuery, message: *std.ArrayList(u8)) LdapSearchError!?[]u8 {
        const s: *ScriptedLdap = @ptrCast(@alignCast(ctx.?));
        s.seen += 1;
        for (s.answers) |ans| if (std.mem.eql(u8, ans[0], q.host)) {
            const t = ans[1] orelse return null;
            if (std.mem.eql(u8, t, "FAIL")) {
                try message.appendSlice(gpa, "no entry found on LDAP lookup");
                return error.LdapLookupFailed;
            }
            return try gpa.dupe(u8, t);
        };
        return null;
    }
};

test "LDAP service entries: the result's options fill the unset ones; an unreachable server falls back to the next lines" {
    const file = "[svc]\nldap://down/dc=x?a?sub?(cn=s)\nldap://up/dc=x?a?sub?(cn=s)\nhost=never\n" ++
        "[fallback]\n  ldap://down/dc=x?a?sub?f\nhost=fb\n" ++
        "[failing]\nldap://fails/dc=x?a?sub?f\nhost=x\n" ++
        "[badurl]\nldap://h/dc=x?a\n" ++
        "[badtext]\nldap://text/dc=x?a?sub?f\n";
    var sl: ScriptedLdap = .{ .answers = &.{
        .{ "down", null },
        .{ "up", "host=ldaphost port = 6000\ndbname='my \\'db\\'' user=\noptions = '-c x=1'\n" },
        .{ "fails", "FAIL" },
        .{ "text", "nosuch=1\n" },
    } };
    const sc: Scripted = .{ .vars = &.{ .{ "PGSERVICEFILE", "/s" }, .{ "HOME", "/h" } }, .files = &.{.{ "/s", file }} };
    var env = sc.environment("u");
    env.ldap = sl.lookup();
    {
        var p = try conninfo.parse(testing.allocator, "service=svc port=1");
        defer p.deinit();
        var r = try resolve(testing.allocator, &p, env, null);
        defer r.deinit();
        try testing.expectEqualStrings("ldaphost", r.get("host").?);
        // Set by the string first: kept.
        try testing.expectEqualStrings("1", r.get("port").?);
        try testing.expectEqualStrings("my 'db'", r.get("dbname").?);
        try testing.expectEqualStrings("-c x=1", r.get("options").?);
    }
    {
        var p = try conninfo.parse(testing.allocator, "service=fallback");
        defer p.deinit();
        var r = try resolve(testing.allocator, &p, env, null);
        defer r.deinit();
        try testing.expectEqualStrings("fb", r.get("host").?);
    }
    const Bad = struct { []const u8, []const u8 };
    for ([_]Bad{
        .{ "service=failing", "no entry found on LDAP lookup" },
        .{ "service=badurl", "invalid LDAP URL \"ldap://h/dc=x?a\": must have search scope (base/one/sub)" },
        .{ "service=badtext", "invalid connection option \"nosuch\"" },
    }) |c| {
        var p = try conninfo.parse(testing.allocator, c[0]);
        defer p.deinit();
        var dg: Diagnostic = .{};
        try testing.expectError(error.LdapLookupFailed, resolve(testing.allocator, &p, env, &dg));
    }
    // The text outlives the failed resolve (whose arena is gone).
    {
        var p = try conninfo.parse(testing.allocator, "service=failing");
        defer p.deinit();
        var dg: Diagnostic = .{};
        try testing.expectError(error.LdapLookupFailed, resolve(testing.allocator, &p, env, &dg));
        try testing.expectEqualStrings("no entry found on LDAP lookup", dg.ldapText());
        try testing.expectEqual(@as(usize, 9), dg.line);
    }
    // Without a lookup the line is an ordinary one, as in a libpq built without LDAP.
    var plain = env;
    plain.ldap = null;
    var p = try conninfo.parse(testing.allocator, "service=badurl");
    defer p.deinit();
    try testing.expectError(error.ServiceFileSyntax, resolve(testing.allocator, &p, plain, null));
}

test "applyLdapResult: libpq's reading -- blanks, quotes and escapes, an empty value, the refusals" {
    const sc: Scripted = .{};
    const env = sc.environment("u");
    const Case = struct { text: []const u8, want: []const [2][]const u8 = &.{}, err: ?[]const u8 = null };
    for ([_]Case{
        .{ .text = "host=a\tport=1\r\n", .want = &.{ .{ "host", "a" }, .{ "port", "1" } } },
        .{ .text = "  host  =  a  \n", .want = &.{.{ "host", "a" }} },
        .{ .text = "host=\nport=2\n", .want = &.{ .{ "host", "" }, .{ "port", "2" } } },
        .{ .text = "host='a b\\\\c'\n", .want = &.{.{ "host", "a b\\c" }} },
        .{ .text = "host=a\nhost=b\n", .want = &.{.{ "host", "a" }} },
        .{ .text = "host\n", .err = "missing \"=\" after \"host\" in connection info string" },
        .{ .text = "host x=1\n", .err = "missing \"=\" after \"host\" in connection info string" },
        .{ .text = "host='a\n", .err = "unterminated quoted string in connection info string" },
        .{ .text = "bogus=1\n", .err = "invalid connection option \"bogus\"" },
    }) |c| {
        // applyLdapResult touches the arena and the values only.
        var r: Resolved = undefined;
        r.arena = .init(testing.allocator);
        r.values = @splat(null);
        defer r.arena.deinit();
        var dg: Diagnostic = .{};
        if (c.err) |e| {
            try testing.expectError(error.LdapLookupFailed, applyLdapResult(&r, c.text, &dg));
            try testing.expectEqualStrings(e, dg.ldapText());
            continue;
        }
        try applyLdapResult(&r, c.text, &dg);
        for (c.want) |kv| try testing.expectEqualStrings(kv[1], r.values[conninfo.optionIndex(kv[0]).?].?);
    }
    _ = env;
}

test "parseLdapUrl: the edges of libpq's checks -- a short URL, empty tails, blanks before the port, the port range, the scope's case" {
    const bad = [_][2][]const u8{
        // Shorter than the scheme.
        .{ "", "scheme must be ldap://" },
        .{ "ldap:/", "scheme must be ldap://" },
        // Each part must be non-empty, also at the very end.
        .{ "ldap://h/dc=x?", "must have exactly one attribute" },
        .{ "ldap://h/dc=x?a??", "must have search scope (base/one/sub)" },
        .{ "ldap://h/dc=x?a?sub?", "no filter" },
        // A blank is not a number.
        .{ "ldap://h: /dc=x?a?sub?f", "invalid port number" },
    };
    for (bad) |c| {
        var m: std.ArrayList(u8) = .empty;
        defer m.deinit(testing.allocator);
        try testing.expectError(error.InvalidLdapUrl, parseLdapUrl(c[0], &m, testing.allocator));
        var want: [160]u8 = undefined;
        try testing.expectEqualStrings(try std.fmt.bufPrint(&want, "invalid LDAP URL \"{s}\": {s}", .{ c[0], c[1] }), m.items);
    }
    const ok = [_]struct { []const u8, u16, @FieldType(LdapQuery, "scope") }{
        // strtol skips blanks before the digits.
        .{ "ldap://h: 389/dc=x?a?sub?f", 389, .sub },
        .{ "ldap://h:\t\t7/dc=x?a?sub?f", 7, .sub },
        // The whole range of a port is accepted, 0 and 65535 too.
        .{ "ldap://h:0/dc=x?a?sub?f", 0, .sub },
        .{ "ldap://h:65535/dc=x?a?sub?f", 65535, .sub },
        .{ "ldap://h:1/dc=x?a?sub?f", 1, .sub },
        // The scope is compared without case.
        .{ "ldap://h/dc=x?a?ONE?f", 389, .one },
        .{ "ldap://h/dc=x?a?One?f", 389, .one },
        .{ "ldap://h/dc=x?a?Sub?f", 389, .sub },
        .{ "ldap://h/dc=x?a?SUB?f", 389, .sub },
        .{ "ldap://h/dc=x?a?BaSe?f", 389, .base },
    };
    for (ok) |c| {
        var m: std.ArrayList(u8) = .empty;
        defer m.deinit(testing.allocator);
        const q = try parseLdapUrl(c[0], &m, testing.allocator);
        try testing.expectEqual(c[1], q.port);
        try testing.expectEqual(c[2], q.scope);
    }
}

test "applyLdapResult: a newline between options is a blank; an option cleared by its own empty value; the text ending inside an escape" {
    const Case = struct { text: []const u8, want: []const [2][]const u8 = &.{}, err: ?[]const u8 = null };
    for ([_]Case{
        // A quoted value, then a newline, then the next option.
        .{ .text = "host='a'\nport=1\n", .want = &.{ .{ "host", "a" }, .{ "port", "1" } } },
        .{ .text = "host='a'\r\nport=1\n", .want = &.{ .{ "host", "a" }, .{ "port", "1" } } },
        // An option with no value does not take the one before it.
        .{ .text = "host=a port=\n", .want = &.{ .{ "host", "a" }, .{ "port", "" } } },
        .{ .text = "host=a port=\nuser=u\n", .want = &.{ .{ "host", "a" }, .{ "port", "" }, .{ "user", "u" } } },
        // The text ends right after a backslash in a quoted value.
        .{ .text = "host='ab\\", .err = "unterminated quoted string in connection info string" },
        .{ .text = "host='ab\\'", .err = "unterminated quoted string in connection info string" },
    }) |c| {
        var r: Resolved = undefined;
        r.arena = .init(testing.allocator);
        r.values = @splat(null);
        defer r.arena.deinit();
        var dg: Diagnostic = .{};
        if (c.err) |e| {
            try testing.expectError(error.LdapLookupFailed, applyLdapResult(&r, c.text, &dg));
            try testing.expectEqualStrings(e, dg.ldapText());
            continue;
        }
        try applyLdapResult(&r, c.text, &dg);
        for (c.want) |kv| try testing.expectEqualStrings(kv[1], r.values[conninfo.optionIndex(kv[0]).?].?);
    }
}

test "service file LDAP lines: any line starting `ldap` is a URL; the failing line and libpq's text are recorded" {
    const Case = struct { file: []const u8, line: usize, text: []const u8 };
    var sl: ScriptedLdap = .{ .answers = &.{
        .{ "fails", "FAIL" },
        .{ "text", "nosuch=1\n" },
    } };
    const sc: Scripted = .{};
    var env = sc.environment("u");
    env.ldap = sl.lookup();
    for ([_]Case{
        // libpq's ldapServiceLookup tests the prefix `ldap`, not `ldap:`.
        .{ .file = "[svc]\nhost=x\nldapx\n", .line = 3, .text = "invalid LDAP URL \"ldapx\": scheme must be ldap://" },
        .{ .file = "[svc]\n#c\nldap://h/dc=x?a\n", .line = 3, .text = "invalid LDAP URL \"ldap://h/dc=x?a\": must have search scope (base/one/sub)" },
        .{ .file = "[svc]\n\nldap://fails/dc=x?a?sub?f\n", .line = 3, .text = "no entry found on LDAP lookup" },
        .{ .file = "[svc]\nldap://text/dc=x?a?sub?f\n", .line = 2, .text = "invalid connection option \"nosuch\"" },
    }) |c| {
        // The text lives in the resolver's arena: use one that outlives the call.
        var r: Resolved = undefined;
        r.arena = .init(testing.allocator);
        r.values = @splat(null);
        defer r.arena.deinit();
        var dg: Diagnostic = .{};
        try testing.expectError(error.LdapLookupFailed, parseServiceFile(&r, &env, c.file, "svc", &dg));
        try testing.expectEqual(c.line, dg.line);
        try testing.expectEqualStrings(c.text, dg.ldapText());
    }
}

test "codesetEncoding: every codeset name of the table maps to its PostgreSQL encoding" {
    // glibc's charmap names, the macOS ones, IANA aliases and Windows code
    // pages, against PostgreSQL's encoding names (the encoding docs' table).
    const cases = [_]struct { []const u8, []const u8 }{
        .{ "UTF-8", "UTF8" },            .{ "US-ASCII", "SQL_ASCII" },
        .{ "ISO-8859-1", "LATIN1" },     .{ "ISO-8859-2", "LATIN2" },
        .{ "ISO-8859-3", "LATIN3" },     .{ "ISO-8859-4", "LATIN4" },
        .{ "ISO-8859-5", "ISO_8859_5" }, .{ "ISO-8859-6", "ISO_8859_6" },
        .{ "ISO-8859-7", "ISO_8859_7" }, .{ "ISO-8859-8", "ISO_8859_8" },
        .{ "ISO-8859-9", "LATIN5" },     .{ "ISO-8859-10", "LATIN6" },
        .{ "ISO-8859-13", "LATIN7" },    .{ "ISO-8859-14", "LATIN8" },
        .{ "ISO-8859-15", "LATIN9" },    .{ "ISO-8859-16", "LATIN10" },
        .{ "KOI8-R", "KOI8R" },          .{ "KOI8-U", "KOI8U" },
        .{ "CP866", "WIN866" },          .{ "CP874", "WIN874" },
        .{ "CP1250", "WIN1250" },        .{ "CP1251", "WIN1251" },
        .{ "CP1252", "WIN1252" },        .{ "CP1253", "WIN1253" },
        .{ "CP1254", "WIN1254" },        .{ "CP1255", "WIN1255" },
        .{ "CP1256", "WIN1256" },        .{ "CP1257", "WIN1257" },
        .{ "CP1258", "WIN1258" },        .{ "EUC-JP", "EUC_JP" },
        .{ "EUC-CN", "EUC_CN" },         .{ "GB2312", "EUC_CN" },
        .{ "EUC-KR", "EUC_KR" },         .{ "EUC-TW", "EUC_TW" },
        .{ "BIG5", "BIG5" },             .{ "BIG5-HKSCS", "BIG5" },
        .{ "CP950", "BIG5" },            .{ "GBK", "GBK" },
        .{ "CP936", "GBK" },             .{ "GB18030", "GB18030" },
        .{ "SJIS", "SJIS" },             .{ "SHIFT_JIS", "SJIS" },
        .{ "CP932", "SJIS" },            .{ "UHC", "UHC" },
        .{ "CP949", "UHC" },             .{ "JOHAB", "JOHAB" },
    };
    for (cases) |c| try testing.expectEqualStrings(c[1], codesetEncoding(c[0]) orelse return error.TestExpectedSet);
}

test "localeEncoding: the C and POSIX locales are SQL_ASCII whatever codeset the program reports" {
    const sc: Scripted = .{};
    var env = sc.environment("u");
    for ([_][]const u8{ "C", "POSIX", "posix" }) |name| {
        env.locale = .{ .ctype = name, .codeset = "UTF-8" };
        try testing.expectEqualStrings("SQL_ASCII", localeEncoding(&env));
    }
    env.locale = .{ .ctype = "de_DE.UTF-8", .codeset = "UTF-8" };
    try testing.expectEqualStrings("UTF8", localeEncoding(&env));
}

test "codesetEncoding: glibc's and macOS's codeset names, any spelling glibc folds together" {
    const cases = [_]struct { []const u8, ?[]const u8 }{
        .{ "UTF-8", "UTF8" },        .{ "utf8", "UTF8" },                  .{ "ISO-8859-1", "LATIN1" },
        .{ "ISO8859-1", "LATIN1" },  .{ "iso88592", "LATIN2" },            .{ "ISO-8859-5", "ISO_8859_5" },
        .{ "ISO-8859-9", "LATIN5" }, .{ "ISO-8859-15", "LATIN9" },         .{ "ISO-8859-16", "LATIN10" },
        .{ "KOI8-R", "KOI8R" },      .{ "KOI8-U", "KOI8U" },               .{ "CP1251", "WIN1251" },
        .{ "EUC-JP", "EUC_JP" },     .{ "eucJP", "EUC_JP" },               .{ "GB2312", "EUC_CN" },
        .{ "EUC-KR", "EUC_KR" },     .{ "BIG5-HKSCS", "BIG5" },            .{ "Big5HKSCS", "BIG5" },
        .{ "GBK", "GBK" },           .{ "GB18030", "GB18030" },            .{ "SHIFT_JIS", "SJIS" },
        .{ "TIS-620", null },        .{ "ARMSCII-8", null },               .{ "ANSI_X3.4-1968", null },
        .{ "", null },               .{ &@as([40]u8, @splat('a')), null },
    };
    for (cases) |c| {
        const got = codesetEncoding(c[0]);
        if (c[1]) |w| try testing.expectEqualStrings(w, got.?) else try testing.expect(got == null);
    }
}

test "localeEncoding: C and POSIX, the first variable set, a codeset from the name or the environment's answer" {
    const Case = struct { vars: []const [2][]const u8, want: []const u8 };
    for ([_]Case{
        .{ .vars = &.{}, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LANG", "C" }}, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LANG", "POSIX" }}, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LANG", "C.UTF-8" }}, .want = "UTF8" },
        .{ .vars = &.{.{ "LANG", "cs_CZ.ISO-8859-2" }}, .want = "LATIN2" },
        .{ .vars = &.{.{ "LANG", "sr_RS.UTF-8@latin" }}, .want = "UTF8" },
        .{ .vars = &.{.{ "LANG", "th_TH.TIS-620" }}, .want = "" },
        .{ .vars = &.{ .{ "LANG", "ru_RU.KOI8-R" }, .{ "LC_CTYPE", "" }, .{ "LC_ALL", "" } }, .want = "KOI8R" },
        .{ .vars = &.{ .{ "LANG", "ru_RU.KOI8-R" }, .{ "LC_CTYPE", "ja_JP.eucJP" } }, .want = "EUC_JP" },
        .{ .vars = &.{ .{ "LC_CTYPE", "ja_JP.eucJP" }, .{ "LC_ALL", "C" } }, .want = "SQL_ASCII" },
    }) |c| {
        var sc: Scripted = .{ .vars = c.vars };
        const env = sc.environment("u");
        try testing.expectEqualStrings(c.want, localeEncoding(&env));
    }
    // A program that knows its locale says so.
    var sc: Scripted = .{ .vars = &.{.{ "LANG", "C" }} };
    var env = sc.environment("u");
    env.locale = .{ .ctype = "de_DE", .codeset = "ISO-8859-1" };
    try testing.expectEqualStrings("LATIN1", localeEncoding(&env));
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
    var p = conninfo.parse(gpa, input) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return gpa.dupe(u8, "ERR"),
    };
    defer p.deinit();
    return effectiveOf(gpa, &p, env);
}

/// `effectiveLine` for libpq's keyword and value arrays (PQconnectStartParams
/// on the oracle's side). `spec` is `<expand_dbname 0|1>`, then for each pair
/// `\t<keyword hex>=<value hex>`, `~` for a null value.
pub fn effectiveParamsLine(gpa: std.mem.Allocator, spec: []const u8, env: Environment) (std.mem.Allocator.Error || error{BadSpec})![]u8 {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var f = std.mem.splitScalar(u8, spec, '\t');
    const expand = std.mem.eql(u8, f.next() orelse return error.BadSpec, "1");
    var keywords: std.ArrayList([]const u8) = .empty;
    var values: std.ArrayList(?[]const u8) = .empty;
    while (f.next()) |pair| {
        const eq = std.mem.indexOfScalar(u8, pair, '=') orelse return error.BadSpec;
        const k = try a.alloc(u8, eq / 2);
        _ = std.fmt.hexToBytes(k, pair[0..eq]) catch return error.BadSpec;
        try keywords.append(a, k);
        const vh = pair[eq + 1 ..];
        if (std.mem.eql(u8, vh, "~")) {
            try values.append(a, null);
        } else {
            const v = try a.alloc(u8, vh.len / 2);
            _ = std.fmt.hexToBytes(v, vh) catch return error.BadSpec;
            try values.append(a, v);
        }
    }
    var p = conninfo.parseParams(gpa, keywords.items, values.items, expand) catch |e| switch (e) {
        error.OutOfMemory => return error.OutOfMemory,
        else => return gpa.dupe(u8, "ERR"),
    };
    defer p.deinit();
    return effectiveOf(gpa, &p, env);
}

fn effectiveOf(gpa: std.mem.Allocator, p: *conninfo.Parsed, env: Environment) std.mem.Allocator.Error![]u8 {
    var aw: std.Io.Writer.Allocating = .init(gpa);
    errdefer aw.deinit();
    const w = &aw.writer;
    ok: {
        var r = resolve(gpa, p, env, null) catch |e| switch (e) {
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
    //   P <hex spec>\t<line>     libpq's verdict on keyword and value arrays
    //                            (`effectiveParamsLine`'s spec, hex-encoded)
    const recorded = @embedFile("testdata/config_libpq.txt");
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    var vars: std.ArrayList([2][]const u8) = .empty;
    var files: std.ArrayList([2][]const u8) = .empty;
    var infos: std.ArrayList(struct { []const u8, FileInfo }) = .empty;
    var n: usize = 0;
    var n_params: usize = 0;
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
            'P' => {
                const tab = std.mem.indexOfScalar(u8, body, '\t') orelse return error.BadRecording;
                const spec = try a.alloc(u8, tab / 2);
                _ = try std.fmt.hexToBytes(spec, body[0..tab]);
                const sc: Scripted = .{ .vars = vars.items, .files = files.items, .infos = infos.items };
                var env = sc.environment("root");
                env.os_home = "/root";
                env.sysconfdir = "/etc/postgresql-common";
                const ours = try effectiveParamsLine(testing.allocator, spec, env);
                defer testing.allocator.free(ours);
                if (!std.mem.eql(u8, ours, body[tab + 1 ..])) {
                    if (bad < 10) std.debug.print("config (arrays) differs [{s}] on {f}:\n  libpq {s}\n  ours  {s}\n", .{ scenario, std.zig.fmtString(spec), body[tab + 1 ..], ours });
                    bad += 1;
                }
                n_params += 1;
            },
            else => return error.BadRecording,
        }
    }
    try testing.expect(n > 100);
    try testing.expect(n_params > 20);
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

test "client_encoding=auto: LC_ALL, then LC_CTYPE, then LANG; a modifier is dropped; the codeset's encoding; no codeset is C" {
    const Case = struct { vars: []const [2][]const u8, want: []const u8 };
    for ([_]Case{
        .{ .vars = &.{.{ "LC_ALL", "en_US.UTF-8" }}, .want = "UTF8" },
        .{ .vars = &.{ .{ "LC_ALL", "C" }, .{ "LANG", "en_US.UTF-8" } }, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LC_CTYPE", "de_DE.utf8" }}, .want = "UTF8" },
        .{ .vars = &.{ .{ "LC_CTYPE", "C" }, .{ "LANG", "de_DE.UTF-8" } }, .want = "SQL_ASCII" },
        .{ .vars = &.{.{ "LANG", "de_DE.UTF-8@euro" }}, .want = "UTF8" },
        .{ .vars = &.{.{ "LANG", "en_US.ISO-8859-1" }}, .want = "LATIN1" },
        .{ .vars = &.{.{ "LANG", "en_US" }}, .want = "SQL_ASCII" },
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

test "mutation 2026-12-03: the kept LDAP text is cut at the whole buffer, no byte short" {
    var d: Diagnostic = .{};
    const long: [700]u8 = @splat('x');
    d.setLdapText(&long);
    try testing.expectEqual(@as(usize, 512), d.ldapText().len);
    try testing.expect(std.mem.allEqual(u8, d.ldapText(), 'x'));
    d.setLdapText("short");
    try testing.expectEqualStrings("short", d.ldapText());
}
