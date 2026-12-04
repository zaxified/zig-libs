// SPDX-License-Identifier: MIT

//! pgoracle — drives libpq as a BLACK BOX, inside the pinned PostgreSQL
//! container, for `tools/interop.zig`. It is not part of the module and is
//! never compiled into it or into `test-pg`.
//!
//! It `dlopen`s the container's own `libpq.so.5`, so the libpq it observes is
//! exactly the pinned release. Only the few public functions it calls are
//! declared, by hand, from the documented API: no libpq header or source is
//! translated (modules/pg/NOTICE).
//!
//! Built by `tools/interop.zig` for glibc (dlopen needs a dynamic libc):
//!
//!     zig build-exe modules/pg/tools/pgoracle.zig -lc -target native-linux-gnu.2.36 -OReleaseSafe
//!
//! Commands (one per run; output on stdout, one record per line):
//!
//!     pgoracle version            PQlibVersion(), e.g. 190000
//!     pgoracle conndefaults       one line per connection option, tab-separated:
//!                                 keyword, environment variable, compiled-in default,
//!                                 display flag; `\N` marks a NULL field
//!     pgoracle conninfo <file>    for each line of <file> (a hex-encoded connection
//!                                 string): PQconninfoParse's verdict, `OK` followed by
//!                                 `\t<keyword>=<hex value>` for every option the string
//!                                 set, or `ERR`; one line per input, in order
//!     pgoracle env                the process environment, one `<name>=<hex value>` per line
//!     pgoracle effective <file>   for each hex-encoded connection string: the options libpq
//!                                 settles on before it connects (PQconnectStart, then
//!                                 PQconninfo), `OK\t<keyword>=<hex>…`, or `ERR` when libpq
//!                                 refused the options themselves (a failed connection
//!                                 attempt afterwards, which is all this network-less
//!                                 container can do, still counts as `OK`)
//!     pgoracle effective-params <file>
//!                                 `effective` through PQconnectStartParams: each line
//!                                 is `<expand_dbname 0|1>` followed by
//!                                 `\t<keyword hex>=<value hex, or ~ for NULL>` per pair
//!     pgoracle connect <file>     for each hex-encoded connection string: PQconnectdb's
//!                                 outcome, `OK\t<PQsslInUse>` or `ERR\t<hex error message>`
//!     pgoracle gssconnect <file>  as `connect`, `OK\t<PQsslInUse>\t<PQgssEncInUse>` (the Kerberos
//!                                 step; the caller sets KRB5_CONFIG and KRB5CCNAME)
//!     pgoracle framing <scenario> a stand-in server (`framing_fake.zig`) in this process and PQconnectdb
//!                                 + PQexec("SELECT 1") against it: `connect OK|ERR\t<hex message>`,
//!                                 then `query <PQresStatus>\t<hex message>` when connected
//!     pgoracle target <file>      for each hex-encoded connection string: `OK\t<PQport>`
//!                                 (the host it settled on) or `ERR`
//!     pgoracle exec <file>        a query script (`query_script.zig`) through libpq, one
//!                                 summary line per operation
//!     pgoracle encinfo            encoding facts: `id <n> <name hex> <valid server id>` for
//!                                 pg_encoding_to_char/pg_valid_server_encoding_id over
//!                                 -1..max, `name <hex> <id> <valid server>` for every
//!                                 name candidate of `enc_corpus.zig` (pg_char_to_encoding,
//!                                 pg_valid_server_encoding), and `mblen`/`mblenb`/`mblens`
//!                                 lines with PQmblen / PQmblenBounded per encoding, lead
//!                                 and second byte (`enc_corpus.zig`), and a `dsplen`
//!                                 line per encoding but UTF8 (PQdsplen by lead byte, at
//!                                 least 1, as the error cursor counts columns)
//!     pgoracle escape [<enc> <func> <part> <lead>]
//!                                 the escape digests of `enc_corpus.zig` for every
//!                                 client encoding (and an unknown one), against the
//!                                 corpus's stand-in server, or with the optional
//!                                 arguments one bucket input by input
//!     pgoracle exports [path]     the defined global functions and objects in libpq's
//!                                 dynamic symbol table, sorted (default path: the
//!                                 Debian location of libpq.so.5)

const std = @import("std");
const script = @import("query_script.zig");
const corpus = @import("enc_corpus.zig");
const oauth_fake = @import("oauth_fake.zig");
const framing_fake = @import("framing_fake.zig");

const default_libpq = "/usr/lib/x86_64-linux-gnu/libpq.so.5";

extern "c" fn setlocale(category: c_int, locale: ?[*:0]const u8) ?[*:0]u8;
const LC_ALL = 6; // glibc
extern "c" var environ: [*:null]?[*:0]u8;
const FILE = opaque {};
extern "c" fn fopen(path: [*:0]const u8, mode: [*:0]const u8) ?*FILE;
extern "c" fn fclose(f: *FILE) c_int;

/// `PQconninfoOption` as the libpq documentation describes it (PQconndefaults).
const ConninfoOption = extern struct {
    keyword: ?[*:0]const u8,
    envvar: ?[*:0]const u8,
    compiled: ?[*:0]const u8,
    val: ?[*:0]const u8,
    label: ?[*:0]const u8,
    dispchar: ?[*:0]const u8,
    dispsize: c_int,
};

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    var out_buf: [8192]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;

    var args = init.minimal.args.iterate();
    _ = args.next();
    const cmd = args.next() orelse return usage();

    // As a real program does, so client_encoding=auto sees the environment's locale.
    _ = setlocale(LC_ALL, "");
    if (std.mem.eql(u8, cmd, "env")) {
        var i: usize = 0;
        while (environ[i]) |e| : (i += 1) {
            const kv = std.mem.span(e);
            const eq = std.mem.indexOfScalar(u8, kv, '=') orelse continue;
            try out.print("{s}={x}\n", .{ kv[0..eq], kv[eq + 1 ..] });
        }
    } else if (std.mem.eql(u8, cmd, "exports")) {
        const path = args.next() orelse default_libpq;
        try exports(io, init.gpa, path, out);
    } else {
        var lib = std.DynLib.open("libpq.so.5") catch |e| {
            std.debug.print("pgoracle: cannot dlopen libpq.so.5: {s}\n", .{@errorName(e)});
            return 2;
        };
        defer lib.close();
        if (std.mem.eql(u8, cmd, "version")) {
            const f = lib.lookup(*const fn () callconv(.c) c_int, "PQlibVersion") orelse return missing("PQlibVersion");
            try out.print("{d}\n", .{f()});
        } else if (std.mem.eql(u8, cmd, "conndefaults")) {
            const defaults = lib.lookup(*const fn () callconv(.c) ?[*]ConninfoOption, "PQconndefaults") orelse return missing("PQconndefaults");
            const free = lib.lookup(*const fn (?[*]ConninfoOption) callconv(.c) void, "PQconninfoFree") orelse return missing("PQconninfoFree");
            const opts = defaults() orelse {
                std.debug.print("pgoracle: PQconndefaults returned NULL (out of memory)\n", .{});
                return 2;
            };
            defer free(opts);
            var i: usize = 0;
            while (opts[i].keyword) |kw| : (i += 1) {
                try field(out, kw);
                try out.writeByte('\t');
                try field(out, opts[i].envvar);
                try out.writeByte('\t');
                try field(out, opts[i].compiled);
                try out.writeByte('\t');
                try field(out, opts[i].dispchar);
                try out.writeByte('\n');
            }
        } else if (std.mem.eql(u8, cmd, "effective")) {
            const path = args.next() orelse return usage();
            const Conn = opaque {};
            const start = lib.lookup(*const fn ([*:0]const u8) callconv(.c) ?*Conn, "PQconnectStart") orelse return missing("PQconnectStart");
            const status = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQstatus") orelse return missing("PQstatus");
            const errmsg = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQerrorMessage") orelse return missing("PQerrorMessage");
            const info = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*]ConninfoOption, "PQconninfo") orelse return missing("PQconninfo");
            const finish = lib.lookup(*const fn (?*Conn) callconv(.c) void, "PQfinish") orelse return missing("PQfinish");
            const free = lib.lookup(*const fn (?[*]ConninfoOption) callconv(.c) void, "PQconninfoFree") orelse return missing("PQconninfoFree");
            const pass = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQpass") orelse return missing("PQpass");
            const data = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(64 << 20));
            defer init.gpa.free(data);
            const body = if (std.mem.endsWith(u8, data, "\n")) data[0 .. data.len - 1] else data;
            var lines = std.mem.splitScalar(u8, body, '\n');
            while (lines.next()) |hex| {
                const raw = try init.gpa.allocSentinel(u8, hex.len / 2, 0);
                defer init.gpa.free(raw);
                _ = try std.fmt.hexToBytes(raw, hex);
                const conn = start(raw.ptr) orelse {
                    try out.writeAll("ERR\n");
                    continue;
                };
                defer finish(conn);
                // CONNECTION_BAD is 1. A bad status that comes from the connection
                // attempt (refused, unreachable, unresolvable) means the options were fine.
                if (status(conn) == 1) {
                    const msg = if (errmsg(conn)) |m| std.mem.span(m) else "";
                    const attempt = std.mem.indexOf(u8, msg, "connection to server") != null or
                        std.mem.indexOf(u8, msg, "could not translate host name") != null or
                        std.mem.indexOf(u8, msg, "could not parse network address") != null or
                        // gssencmode=require without Kerberos credentials fails at the
                        // attempt, not in the option checks.
                        std.mem.indexOf(u8, msg, "GSSAPI encryption required") != null;
                    if (!attempt) {
                        try out.writeAll("ERR\n");
                        continue;
                    }
                }
                const o = info(conn) orelse {
                    try out.writeAll("ERR\n");
                    continue;
                };
                defer free(o);
                try out.writeAll("OK");
                var i: usize = 0;
                while (o[i].keyword) |kw| : (i += 1) {
                    const v = o[i].val orelse continue;
                    try out.print("\t{s}={x}", .{ std.mem.span(kw), std.mem.span(v) });
                }
                // The password libpq would send (the password file's, else the option's).
                try out.print("\tPQpass={x}", .{if (pass(conn)) |p| std.mem.span(p) else ""});
                try out.writeByte('\n');
            }
        } else if (std.mem.eql(u8, cmd, "effective-params")) {
            // As `effective`, through PQconnectStartParams: each line is
            // `<expand_dbname>`, then `\t<keyword hex>=<value hex or ~>` per pair.
            const path = args.next() orelse return usage();
            const Conn = opaque {};
            const start = lib.lookup(*const fn ([*:null]const ?[*:0]const u8, [*:null]const ?[*:0]const u8, c_int) callconv(.c) ?*Conn, "PQconnectStartParams") orelse return missing("PQconnectStartParams");
            const status = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQstatus") orelse return missing("PQstatus");
            const errmsg = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQerrorMessage") orelse return missing("PQerrorMessage");
            const info = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*]ConninfoOption, "PQconninfo") orelse return missing("PQconninfo");
            const finish = lib.lookup(*const fn (?*Conn) callconv(.c) void, "PQfinish") orelse return missing("PQfinish");
            const free = lib.lookup(*const fn (?[*]ConninfoOption) callconv(.c) void, "PQconninfoFree") orelse return missing("PQconninfoFree");
            const pass = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQpass") orelse return missing("PQpass");
            const data = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(64 << 20));
            defer init.gpa.free(data);
            var arena: std.heap.ArenaAllocator = .init(init.gpa);
            defer arena.deinit();
            const a = arena.allocator();
            const body = if (std.mem.endsWith(u8, data, "\n")) data[0 .. data.len - 1] else data;
            var lines = std.mem.splitScalar(u8, body, '\n');
            while (lines.next()) |line| {
                var f = std.mem.splitScalar(u8, line, '\t');
                const expand: c_int = if (std.mem.eql(u8, f.next().?, "1")) 1 else 0;
                var kws: std.ArrayList(?[*:0]const u8) = .empty;
                var vals: std.ArrayList(?[*:0]const u8) = .empty;
                while (f.next()) |pair| {
                    const eq = std.mem.indexOfScalar(u8, pair, '=').?;
                    const k = try a.allocSentinel(u8, eq / 2, 0);
                    _ = try std.fmt.hexToBytes(k, pair[0..eq]);
                    try kws.append(a, k.ptr);
                    const vh = pair[eq + 1 ..];
                    if (std.mem.eql(u8, vh, "~")) {
                        try vals.append(a, null);
                    } else {
                        const v = try a.allocSentinel(u8, vh.len / 2, 0);
                        _ = try std.fmt.hexToBytes(v, vh);
                        try vals.append(a, v.ptr);
                    }
                }
                try kws.append(a, null);
                try vals.append(a, null);
                const conn = start(@ptrCast(kws.items.ptr), @ptrCast(vals.items.ptr), expand) orelse {
                    try out.writeAll("ERR\n");
                    continue;
                };
                defer finish(conn);
                if (status(conn) == 1) {
                    const msg = if (errmsg(conn)) |m| std.mem.span(m) else "";
                    const attempt = std.mem.indexOf(u8, msg, "connection to server") != null or
                        std.mem.indexOf(u8, msg, "could not translate host name") != null or
                        std.mem.indexOf(u8, msg, "could not parse network address") != null or
                        std.mem.indexOf(u8, msg, "GSSAPI encryption required") != null;
                    if (!attempt) {
                        try out.writeAll("ERR\n");
                        continue;
                    }
                }
                const o = info(conn) orelse {
                    try out.writeAll("ERR\n");
                    continue;
                };
                defer free(o);
                try out.writeAll("OK");
                var i: usize = 0;
                while (o[i].keyword) |kw| : (i += 1) {
                    const v = o[i].val orelse continue;
                    try out.print("\t{s}={x}", .{ std.mem.span(kw), std.mem.span(v) });
                }
                try out.print("\tPQpass={x}", .{if (pass(conn)) |p| std.mem.span(p) else ""});
                try out.writeByte('\n');
            }
        } else if (std.mem.eql(u8, cmd, "connect")) {
            const path = args.next() orelse return usage();
            const Conn = opaque {};
            const connectdb = lib.lookup(*const fn ([*:0]const u8) callconv(.c) ?*Conn, "PQconnectdb") orelse return missing("PQconnectdb");
            const status = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQstatus") orelse return missing("PQstatus");
            const errmsg = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQerrorMessage") orelse return missing("PQerrorMessage");
            const finish = lib.lookup(*const fn (?*Conn) callconv(.c) void, "PQfinish") orelse return missing("PQfinish");
            const ssl_in_use = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQsslInUse") orelse return missing("PQsslInUse");
            const data = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(64 << 20));
            defer init.gpa.free(data);
            const body = if (std.mem.endsWith(u8, data, "\n")) data[0 .. data.len - 1] else data;
            var lines = std.mem.splitScalar(u8, body, '\n');
            while (lines.next()) |hex| {
                const raw = try init.gpa.allocSentinel(u8, hex.len / 2, 0);
                defer init.gpa.free(raw);
                _ = try std.fmt.hexToBytes(raw, hex);
                const conn = connectdb(raw.ptr);
                defer finish(conn);
                if (status(conn) == 0) {
                    try out.print("OK\t{d}\n", .{ssl_in_use(conn)});
                } else {
                    const msg = if (errmsg(conn)) |m| std.mem.span(m) else "";
                    try out.print("ERR\t{x}\n", .{msg});
                }
            }
        } else if (std.mem.eql(u8, cmd, "gssconnect")) {
            // As `connect`, with PQgssEncInUse too: `OK\t<ssl>\t<gssenc>`.
            const path = args.next() orelse return usage();
            const Conn = opaque {};
            const connectdb = lib.lookup(*const fn ([*:0]const u8) callconv(.c) ?*Conn, "PQconnectdb") orelse return missing("PQconnectdb");
            const status = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQstatus") orelse return missing("PQstatus");
            const errmsg = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQerrorMessage") orelse return missing("PQerrorMessage");
            const finish = lib.lookup(*const fn (?*Conn) callconv(.c) void, "PQfinish") orelse return missing("PQfinish");
            const ssl_in_use = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQsslInUse") orelse return missing("PQsslInUse");
            const gss_in_use = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQgssEncInUse") orelse return missing("PQgssEncInUse");
            const data = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(64 << 20));
            defer init.gpa.free(data);
            const body = if (std.mem.endsWith(u8, data, "\n")) data[0 .. data.len - 1] else data;
            var lines = std.mem.splitScalar(u8, body, '\n');
            while (lines.next()) |hex| {
                const raw = try init.gpa.allocSentinel(u8, hex.len / 2, 0);
                defer init.gpa.free(raw);
                _ = try std.fmt.hexToBytes(raw, hex);
                const conn = connectdb(raw.ptr);
                defer finish(conn);
                if (status(conn) == 0) {
                    try out.print("OK\t{d}\t{d}\n", .{ ssl_in_use(conn), gss_in_use(conn) });
                } else {
                    const msg = if (errmsg(conn)) |m| std.mem.span(m) else "";
                    try out.print("ERR\t{x}\n", .{msg});
                }
            }
        } else if (std.mem.eql(u8, cmd, "target")) {
            const path = args.next() orelse return usage();
            const Conn = opaque {};
            const connectdb = lib.lookup(*const fn ([*:0]const u8) callconv(.c) ?*Conn, "PQconnectdb") orelse return missing("PQconnectdb");
            const status = lib.lookup(*const fn (?*Conn) callconv(.c) c_int, "PQstatus") orelse return missing("PQstatus");
            const finish = lib.lookup(*const fn (?*Conn) callconv(.c) void, "PQfinish") orelse return missing("PQfinish");
            const port = lib.lookup(*const fn (?*Conn) callconv(.c) ?[*:0]const u8, "PQport") orelse return missing("PQport");
            const data = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(1 << 20));
            defer init.gpa.free(data);
            const body = if (std.mem.endsWith(u8, data, "\n")) data[0 .. data.len - 1] else data;
            var lines = std.mem.splitScalar(u8, body, '\n');
            while (lines.next()) |hex| {
                const raw = try init.gpa.allocSentinel(u8, hex.len / 2, 0);
                defer init.gpa.free(raw);
                _ = try std.fmt.hexToBytes(raw, hex);
                const conn = connectdb(raw.ptr);
                defer finish(conn);
                if (status(conn) == 0) {
                    try out.print("OK\t{s}\n", .{if (port(conn)) |p| std.mem.span(p) else ""});
                } else try out.writeAll("ERR\n");
            }
        } else if (std.mem.eql(u8, cmd, "encinfo")) {
            try encInfo(init.gpa, &lib, out);
        } else if (std.mem.eql(u8, cmd, "escape")) {
            var dump: ?[4][]const u8 = null;
            if (args.next()) |e| dump = .{ e, args.next() orelse return usage(), args.next() orelse return usage(), args.next() orelse return usage() };
            try escapeDigests(io, init.gpa, &lib, dump, out);
        } else if (std.mem.eql(u8, cmd, "oauth")) {
            const scenario = std.meta.stringToEnum(oauth_fake.Scenario, args.next() orelse return usage()) orelse return usage();
            const extra = args.next() orelse "";
            try oauthRun(io, init.gpa, &lib, scenario, extra, out);
        } else if (std.mem.eql(u8, cmd, "framing")) {
            const scenario = std.meta.stringToEnum(framing_fake.Scenario, args.next() orelse return usage()) orelse return usage();
            try framingRun(io, init.gpa, &lib, scenario, out);
        } else if (std.mem.eql(u8, cmd, "longtypes")) {
            // Which message types libpq lets be longer than 30000 bytes: the tags
            // for which a 40000-byte message is not "lost synchronization".
            const l = try Lq.load(&lib);
            var tag: u8 = 0x21;
            while (tag < 0x7f) : (tag += 1) {
                var server: framing_fake.Server = undefined;
                try server.start(io, init.gpa, .probe_query);
                server.probe_tag = tag;
                const ci = try std.fmt.allocPrintSentinel(init.gpa, "host=127.0.0.1 port={d} user=u dbname=d sslmode=disable gssencmode=disable max_protocol_version=3.0 connect_timeout=10", .{server.port()}, 0);
                defer init.gpa.free(ci);
                const conn = l.connectdb(ci.ptr);
                const res = l.exec(conn, "SELECT 1");
                const msg = std.mem.span(l.resultErrorMessage(res));
                if (std.mem.indexOf(u8, msg, "lost synchronization") == null) try out.print("{c}\n", .{tag});
                l.clear(res);
                l.finish(conn);
                server.finish();
            }
        } else if (std.mem.eql(u8, cmd, "exec")) {
            const path = args.next() orelse return usage();
            try execScript(io, init.gpa, &lib, path, out);
        } else if (std.mem.eql(u8, cmd, "conninfo")) {
            const path = args.next() orelse return usage();
            const parse = lib.lookup(*const fn ([*:0]const u8, *?[*:0]u8) callconv(.c) ?[*]ConninfoOption, "PQconninfoParse") orelse return missing("PQconninfoParse");
            const free = lib.lookup(*const fn (?[*]ConninfoOption) callconv(.c) void, "PQconninfoFree") orelse return missing("PQconninfoFree");
            const freemem = lib.lookup(*const fn (?*anyopaque) callconv(.c) void, "PQfreemem") orelse return missing("PQfreemem");
            const data = try std.Io.Dir.cwd().readFileAlloc(io, path, init.gpa, .limited(64 << 20));
            defer init.gpa.free(data);
            // One input per line; an empty line is the empty string. Only the
            // part after the final newline is not an input.
            const body = if (std.mem.endsWith(u8, data, "\n")) data[0 .. data.len - 1] else data;
            var lines = std.mem.splitScalar(u8, body, '\n');
            while (lines.next()) |hex| {
                const raw = try init.gpa.allocSentinel(u8, hex.len / 2, 0);
                defer init.gpa.free(raw);
                _ = try std.fmt.hexToBytes(raw, hex);
                var err: ?[*:0]u8 = null;
                const opts = parse(raw.ptr, &err);
                if (err) |e| freemem(e);
                const o = opts orelse {
                    try out.writeAll("ERR\n");
                    continue;
                };
                defer free(o);
                try out.writeAll("OK");
                var i: usize = 0;
                while (o[i].keyword) |kw| : (i += 1) {
                    const v = o[i].val orelse continue;
                    try out.print("\t{s}={x}", .{ std.mem.span(kw), std.mem.span(v) });
                }
                try out.writeByte('\n');
            }
        } else return usage();
    }
    try out.flush();
    return 0;
}

fn field(out: *std.Io.Writer, s: ?[*:0]const u8) !void {
    if (s) |p| try out.writeAll(std.mem.span(p)) else try out.writeAll("\\N");
}

fn usage() u8 {
    std.debug.print("usage: pgoracle version | conndefaults | conninfo <file> | effective <file> | connect <file> | env | exports [path] | encinfo | escape [enc func part lead]\n", .{});
    return 2;
}

fn missing(name: []const u8) u8 {
    std.debug.print("pgoracle: libpq has no symbol {s}\n", .{name});
    return 2;
}

/// Lists the defined global/weak FUNC and OBJECT symbols of default visibility
/// in an ELF64 little-endian shared object's `.dynsym`, sorted and unique.
/// The layout offsets are the ELF specification's (System V gABI).
fn exports(io: std.Io, gpa: std.mem.Allocator, path: []const u8, out: *std.Io.Writer) !void {
    const data = try std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 20));
    defer gpa.free(data);
    if (data.len < 64 or !std.mem.eql(u8, data[0..4], "\x7fELF") or data[4] != 2 or data[5] != 1)
        return error.NotElf64LittleEndian;
    const shoff = rd(u64, data, 40) orelse return error.Truncated;
    const shentsize = rd(u16, data, 58) orelse return error.Truncated;
    const shnum = rd(u16, data, 60) orelse return error.Truncated;
    if (shentsize < 64) return error.BadSectionHeader;

    var names: std.ArrayList([]const u8) = .empty;
    defer names.deinit(gpa);
    var s: u16 = 0;
    while (s < shnum) : (s += 1) {
        const sh = try sectionAt(data, shoff, shentsize, s);
        if (sh.type != 11) continue; // SHT_DYNSYM
        const strtab = try sectionAt(data, shoff, shentsize, sh.link);
        if (sh.entsize < 24) return error.BadSymbolTable;
        const syms = try slice(data, sh.offset, sh.size);
        const strs = try slice(data, strtab.offset, strtab.size);
        var off: usize = 0;
        while (off + 24 <= syms.len) : (off += @intCast(sh.entsize)) {
            const name_off = rd(u32, syms, off) orelse break;
            const info = syms[off + 4];
            const other = syms[off + 5];
            const shndx = rd(u16, syms, off + 6) orelse break;
            const bind = info >> 4;
            const typ = info & 0xf;
            if (shndx == 0) continue; // undefined: imported, not exported
            if (bind != 1 and bind != 2) continue; // GLOBAL, WEAK
            if (typ != 1 and typ != 2) continue; // OBJECT, FUNC
            if (other & 3 != 0) continue; // not default visibility
            if (name_off >= strs.len) return error.BadSymbolName;
            const end = std.mem.indexOfScalarPos(u8, strs, name_off, 0) orelse return error.BadSymbolName;
            if (end > name_off) try names.append(gpa, strs[name_off..end]);
        }
    }
    std.mem.sort([]const u8, names.items, {}, lessThan);
    var prev: []const u8 = "";
    for (names.items) |n| {
        if (std.mem.eql(u8, n, prev)) continue;
        try out.print("{s}\n", .{n});
        prev = n;
    }
}

const Section = struct { type: u32, offset: u64, size: u64, link: u32, entsize: u64 };

fn sectionAt(data: []const u8, shoff: u64, shentsize: u16, index: u32) !Section {
    const base = std.math.add(u64, shoff, std.math.mul(u64, index, shentsize) catch return error.Truncated) catch return error.Truncated;
    const h = try slice(data, base, 64);
    return .{
        .type = rd(u32, h, 4).?,
        .offset = rd(u64, h, 24).?,
        .size = rd(u64, h, 32).?,
        .link = rd(u32, h, 40).?,
        .entsize = rd(u64, h, 56).?,
    };
}

fn slice(data: []const u8, offset: u64, len: u64) ![]const u8 {
    const end = std.math.add(u64, offset, len) catch return error.Truncated;
    if (end > data.len) return error.Truncated;
    return data[@intCast(offset)..@intCast(end)];
}

fn rd(comptime T: type, data: []const u8, offset: usize) ?T {
    const n = @sizeOf(T);
    if (offset > data.len or data.len - offset < n) return null;
    return std.mem.readInt(T, data[offset..][0..n], .little);
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

// ── exec: a query script through libpq ──────────────────────────────────────

const PGconn = opaque {};
const PGresult = opaque {};
/// `PGnotify` as libpq-fe.h documents it.
const PGnotify = extern struct {
    relname: [*:0]const u8,
    be_pid: c_int,
    extra: [*:0]const u8,
    next: ?*PGnotify,
};

const Lq = struct {
    putCopyData: *const fn (?*PGconn, [*]const u8, c_int) callconv(.c) c_int,
    putCopyEnd: *const fn (?*PGconn, ?[*:0]const u8) callconv(.c) c_int,
    getCopyData: *const fn (?*PGconn, *?[*]u8, c_int) callconv(.c) c_int,
    connectdb: *const fn ([*:0]const u8) callconv(.c) ?*PGconn,
    status: *const fn (?*PGconn) callconv(.c) c_int,
    errmsg: *const fn (?*PGconn) callconv(.c) ?[*:0]const u8,
    finish: *const fn (?*PGconn) callconv(.c) void,
    exec: *const fn (?*PGconn, [*:0]const u8) callconv(.c) ?*PGresult,
    execParams: *const fn (?*PGconn, [*:0]const u8, c_int, ?[*]const u32, ?[*]const ?[*]const u8, ?[*]const c_int, ?[*]const c_int, c_int) callconv(.c) ?*PGresult,
    prepare: *const fn (?*PGconn, [*:0]const u8, [*:0]const u8, c_int, ?[*]const u32) callconv(.c) ?*PGresult,
    execPrepared: *const fn (?*PGconn, [*:0]const u8, c_int, ?[*]const ?[*]const u8, ?[*]const c_int, ?[*]const c_int, c_int) callconv(.c) ?*PGresult,
    describePrepared: *const fn (?*PGconn, [*:0]const u8) callconv(.c) ?*PGresult,
    describePortal: *const fn (?*PGconn, [*:0]const u8) callconv(.c) ?*PGresult,
    closePrepared: *const fn (?*PGconn, [*:0]const u8) callconv(.c) ?*PGresult,
    closePortal: *const fn (?*PGconn, [*:0]const u8) callconv(.c) ?*PGresult,
    resultStatus: *const fn (?*const PGresult) callconv(.c) c_int,
    resStatus: *const fn (c_int) callconv(.c) [*:0]const u8,
    nfields: *const fn (?*const PGresult) callconv(.c) c_int,
    ntuples: *const fn (?*const PGresult) callconv(.c) c_int,
    fname: *const fn (?*const PGresult, c_int) callconv(.c) ?[*:0]const u8,
    ftype: *const fn (?*const PGresult, c_int) callconv(.c) u32,
    fsize: *const fn (?*const PGresult, c_int) callconv(.c) c_int,
    fmod: *const fn (?*const PGresult, c_int) callconv(.c) c_int,
    fformat: *const fn (?*const PGresult, c_int) callconv(.c) c_int,
    ftable: *const fn (?*const PGresult, c_int) callconv(.c) u32,
    ftablecol: *const fn (?*const PGresult, c_int) callconv(.c) c_int,
    nparams: *const fn (?*const PGresult) callconv(.c) c_int,
    paramtype: *const fn (?*const PGresult, c_int) callconv(.c) u32,
    getisnull: *const fn (?*const PGresult, c_int, c_int) callconv(.c) c_int,
    getvalue: *const fn (?*const PGresult, c_int, c_int) callconv(.c) [*]const u8,
    getlength: *const fn (?*const PGresult, c_int, c_int) callconv(.c) c_int,
    cmdStatus: *const fn (?*const PGresult) callconv(.c) [*:0]const u8,
    cmdTuples: *const fn (?*const PGresult) callconv(.c) [*:0]const u8,
    oidValue: *const fn (?*const PGresult) callconv(.c) u32,
    errorField: *const fn (?*const PGresult, c_int) callconv(.c) ?[*:0]const u8,
    clear: *const fn (?*PGresult) callconv(.c) void,
    setNoticeReceiver: *const fn (?*PGconn, *const fn (?*anyopaque, ?*const PGresult) callconv(.c) void, ?*anyopaque) callconv(.c) ?*const anyopaque,
    notifies: *const fn (?*PGconn) callconv(.c) ?*PGnotify,
    freemem: *const fn (?*anyopaque) callconv(.c) void,
    transactionStatus: *const fn (?*const PGconn) callconv(.c) c_int,
    parameterStatus: *const fn (?*const PGconn, [*:0]const u8) callconv(.c) ?[*:0]const u8,
    sendQuery: *const fn (?*PGconn, [*:0]const u8) callconv(.c) c_int,
    sendQueryParams: *const fn (?*PGconn, [*:0]const u8, c_int, ?[*]const u32, ?[*]const ?[*]const u8, ?[*]const c_int, ?[*]const c_int, c_int) callconv(.c) c_int,
    sendPrepare: *const fn (?*PGconn, [*:0]const u8, [*:0]const u8, c_int, ?[*]const u32) callconv(.c) c_int,
    sendQueryPrepared: *const fn (?*PGconn, [*:0]const u8, c_int, ?[*]const ?[*]const u8, ?[*]const c_int, ?[*]const c_int, c_int) callconv(.c) c_int,
    sendDescribePrepared: *const fn (?*PGconn, [*:0]const u8) callconv(.c) c_int,
    sendDescribePortal: *const fn (?*PGconn, [*:0]const u8) callconv(.c) c_int,
    sendClosePrepared: *const fn (?*PGconn, [*:0]const u8) callconv(.c) c_int,
    sendClosePortal: *const fn (?*PGconn, [*:0]const u8) callconv(.c) c_int,
    getResult: *const fn (?*PGconn) callconv(.c) ?*PGresult,
    enterPipelineMode: *const fn (?*PGconn) callconv(.c) c_int,
    exitPipelineMode: *const fn (?*PGconn) callconv(.c) c_int,
    pipelineSync: *const fn (?*PGconn) callconv(.c) c_int,
    sendPipelineSync: *const fn (?*PGconn) callconv(.c) c_int,
    sendFlushRequest: *const fn (?*PGconn) callconv(.c) c_int,
    setSingleRowMode: *const fn (?*PGconn) callconv(.c) c_int,
    setChunkedRowsMode: *const fn (?*PGconn, c_int) callconv(.c) c_int,
    flush: *const fn (?*PGconn) callconv(.c) c_int,
    pipelineStatus: *const fn (?*const PGconn) callconv(.c) c_int,
    resultErrorMessage: *const fn (?*const PGresult) callconv(.c) [*:0]const u8,
    resultVerboseErrorMessage: *const fn (?*const PGresult, c_int, c_int) callconv(.c) ?[*:0]u8,
    setErrorVerbosity: *const fn (?*PGconn, c_int) callconv(.c) c_int,
    setErrorContextVisibility: *const fn (?*PGconn, c_int) callconv(.c) c_int,

    fn load(lib: *std.DynLib) !Lq {
        var l: Lq = undefined;
        inline for (comptime std.meta.fieldNames(Lq)) |field_name| {
            const name = comptime if (std.mem.eql(u8, field_name, "errmsg")) "PQerrorMessage" else if (std.mem.eql(u8, field_name, "errorField")) "PQresultErrorField" else "PQ" ++ field_name;
            @field(l, field_name) = lib.lookup(@FieldType(Lq, field_name), name) orelse {
                std.debug.print("pgoracle: libpq has no symbol {s}\n", .{name});
                return error.MissingSymbol;
            };
        }
        return l;
    }
};

/// The summary's view of a PGresult (`script.summary` is duck-typed).
const LibpqResult = struct {
    l: *const Lq,
    r: ?*PGresult,

    pub fn status(x: LibpqResult) []const u8 {
        if (x.r == null) return "NULL";
        return std.mem.span(x.l.resStatus(x.l.resultStatus(x.r)));
    }
    pub fn nfields(x: LibpqResult) usize {
        return @intCast(x.l.nfields(x.r));
    }
    pub fn ntuples(x: LibpqResult) usize {
        return @intCast(x.l.ntuples(x.r));
    }
    pub fn fieldName(x: LibpqResult, i: usize) []const u8 {
        return if (x.l.fname(x.r, @intCast(i))) |p| std.mem.span(p) else "";
    }
    pub fn fieldType(x: LibpqResult, i: usize) u32 {
        return x.l.ftype(x.r, @intCast(i));
    }
    pub fn fieldSize(x: LibpqResult, i: usize) i32 {
        return x.l.fsize(x.r, @intCast(i));
    }
    pub fn fieldMod(x: LibpqResult, i: usize) i32 {
        return x.l.fmod(x.r, @intCast(i));
    }
    pub fn fieldFormat(x: LibpqResult, i: usize) u32 {
        return @intCast(x.l.fformat(x.r, @intCast(i)));
    }
    pub fn fieldTable(x: LibpqResult, i: usize) u32 {
        return x.l.ftable(x.r, @intCast(i));
    }
    pub fn fieldColumn(x: LibpqResult, i: usize) i32 {
        return x.l.ftablecol(x.r, @intCast(i));
    }
    pub fn nparams(x: LibpqResult) usize {
        return @intCast(x.l.nparams(x.r));
    }
    pub fn paramType(x: LibpqResult, i: usize) u32 {
        return x.l.paramtype(x.r, @intCast(i));
    }
    pub fn value(x: LibpqResult, row: usize, col: usize) ?[]const u8 {
        const r: c_int = @intCast(row);
        const c: c_int = @intCast(col);
        if (x.l.getisnull(x.r, r, c) != 0) return null;
        return x.l.getvalue(x.r, r, c)[0..@intCast(x.l.getlength(x.r, r, c))];
    }
    pub fn cmdStatus(x: LibpqResult) []const u8 {
        if (x.r == null) return "";
        return std.mem.span(x.l.cmdStatus(x.r));
    }
    pub fn cmdTuples(x: LibpqResult) []const u8 {
        if (x.r == null) return "";
        return std.mem.span(x.l.cmdTuples(x.r));
    }
    pub fn oid(x: LibpqResult) u32 {
        return x.l.oidValue(x.r);
    }
    pub fn errorField(x: LibpqResult, code: u8) ?[]const u8 {
        return if (x.l.errorField(x.r, code)) |p| std.mem.span(p) else null;
    }
    pub fn errorMessage(x: LibpqResult) []const u8 {
        return std.mem.span(x.l.resultErrorMessage(x.r));
    }
    /// PQERRORS_VERBOSE (2), PQSHOW_CONTEXT_ALWAYS (2).
    pub fn verboseMessage(x: LibpqResult, a: std.mem.Allocator) ![]const u8 {
        const p = x.l.resultVerboseErrorMessage(x.r, 2, 2) orelse return error.OutOfMemory;
        defer x.l.freemem(@ptrCast(p));
        return a.dupe(u8, std.mem.span(p));
    }
};

const Notices = struct {
    gpa: std.mem.Allocator,
    l: *const Lq,
    list: std.ArrayList([]const u8) = .empty,

    fn receive(arg: ?*anyopaque, res: ?*const PGresult) callconv(.c) void {
        const self: *Notices = @ptrCast(@alignCast(arg.?));
        const v = if (self.l.errorField(res, 'V')) |p| std.mem.span(p) else "";
        const c = if (self.l.errorField(res, 'C')) |p| std.mem.span(p) else "";
        const m = if (self.l.errorField(res, 'M')) |p| std.mem.span(p) else "";
        const line = std.fmt.allocPrint(self.gpa, "{s}:{s}:{x}:{x}", .{ v, c, m, std.mem.span(self.l.resultErrorMessage(res)) }) catch return;
        self.list.append(self.gpa, line) catch {};
    }
};

fn cstr(a: std.mem.Allocator, s: []const u8) ![*:0]const u8 {
    return (try a.dupeSentinel(u8, s, 0)).ptr;
}

fn execScript(io: std.Io, gpa: std.mem.Allocator, lib: *std.DynLib, path: []const u8, out: *std.Io.Writer) !void {
    const l = try Lq.load(lib);
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, a, .limited(64 << 20));
    const ops = try script.parse(a, text);
    var conn: ?*PGconn = null;
    defer if (conn) |c| l.finish(c);
    var notices: Notices = .{ .gpa = a, .l = &l };
    var lo_state: script.LoState = .{};
    var trace_file: ?*FILE = null;
    for (ops) |op| {
        notices.list.clearRetainingCapacity();
        if (op == .large_object) {
            try loCall(io, a, lib, &l, conn, op.large_object, &lo_state, out);
            try trailer(a, &l, conn, &notices, false, out);
            continue;
        }
        switch (op) {
            .trace_on => |flags| {
                const pqtrace = lib.lookup(*const fn (?*PGconn, *FILE) callconv(.c) void, "PQtrace") orelse return error.Missing;
                const setflags = lib.lookup(*const fn (?*PGconn, c_int) callconv(.c) void, "PQsetTraceFlags") orelse return error.Missing;
                trace_file = fopen("/tmp/pqtrace", "w") orelse return error.TraceFile;
                pqtrace(conn, trace_file.?);
                setflags(conn, @intCast(flags));
                try out.writeAll("OK");
                try trailer(a, &l, conn, &notices, false, out);
                continue;
            },
            .encrypt_password => |x| {
                const enc = lib.lookup(*const fn (?*PGconn, [*:0]const u8, [*:0]const u8, ?[*:0]const u8) callconv(.c) ?[*:0]u8, "PQencryptPasswordConn") orelse return error.Missing;
                const r = enc(conn, try cstr(a, x.password), try cstr(a, x.user), if (x.algorithm) |al| try cstr(a, al) else null);
                try out.writeAll("EP ");
                if (r) |sec| {
                    try script.secretShape(out, std.mem.span(sec));
                    l.freemem(sec);
                } else try out.writeAll("-");
                try out.print(" em={x}", .{if (l.errmsg(conn)) |m| std.mem.span(m) else ""});
                try trailer(a, &l, conn, &notices, false, out);
                continue;
            },
            .change_password => |x| {
                const chg = lib.lookup(*const fn (?*PGconn, [*:0]const u8, [*:0]const u8) callconv(.c) ?*PGresult, "PQchangePassword") orelse return error.Missing;
                const res = chg(conn, try cstr(a, x.user), try cstr(a, x.password));
                defer l.clear(res);
                const view: LibpqResult = .{ .l = &l, .r = res };
                try script.summary(out, a, view);
                try trailer(a, &l, conn, &notices, res != null and script.showsConnError(view), out);
                continue;
            },
            .trace_off => {
                const untrace = lib.lookup(*const fn (?*PGconn) callconv(.c) void, "PQuntrace") orelse return error.Missing;
                untrace(conn);
                if (trace_file) |f| _ = fclose(f);
                trace_file = null;
                const traced = try std.Io.Dir.cwd().readFileAlloc(io, "/tmp/pqtrace", a, .limited(64 << 20));
                try out.print("TRACE {x}", .{traced});
                try trailer(a, &l, conn, &notices, false, out);
                continue;
            },
            else => {},
        }
        // The calls that answer 1 or 0 print OK or FAIL instead of a result.
        const done: ?c_int = switch (op) {
            .send => |req| try sendRequest(a, &l, conn, req.*),
            .pipeline_enter => l.enterPipelineMode(conn),
            .pipeline_exit => l.exitPipelineMode(conn),
            .pipeline_sync => l.pipelineSync(conn),
            .send_pipeline_sync => l.sendPipelineSync(conn),
            .flush_request => l.sendFlushRequest(conn),
            .flush => @intFromBool(l.flush(conn) == 0),
            .single_row_mode => l.setSingleRowMode(conn),
            .chunked_rows_mode => |n| l.setChunkedRowsMode(conn, n),
            .error_settings => |x| blk: {
                _ = l.setErrorVerbosity(conn, x.verbosity);
                _ = l.setErrorContextVisibility(conn, x.context);
                break :blk 1;
            },
            .wait => |ms| blk: {
                try io.sleep(.fromMilliseconds(ms), .awake);
                break :blk 1;
            },
            .put_copy_data => |d| l.putCopyData(conn, d.ptr, @intCast(d.len)),
            .put_copy_end => |m| l.putCopyEnd(conn, if (m) |t| try cstr(a, t) else null),
            .get_copy_data => |async_read| {
                var buf: ?[*]u8 = null;
                const n = l.getCopyData(conn, &buf, @intFromBool(async_read));
                if (n > 0) {
                    try out.print("COPYDATA {x}", .{buf.?[0..@intCast(n)]});
                    l.freemem(buf);
                } else try out.writeAll(switch (n) {
                    0 => "COPYNONE",
                    -1 => "COPYEND",
                    else => "COPYERR",
                });
                try trailer(a, &l, conn, &notices, false, out);
                continue;
            },
            else => null,
        };
        if (done) |ok| {
            try out.writeAll(if (ok == 1) "OK" else "FAIL");
            try trailer(a, &l, conn, &notices, false, out);
            continue;
        }
        const res: ?*PGresult = switch (op) {
            .connect => |ci| {
                if (conn) |c| l.finish(c);
                conn = l.connectdb(try cstr(a, ci));
                if (l.status(conn) != 0) {
                    try out.print("CONNECT-FAILED {x}\n", .{if (l.errmsg(conn)) |m| std.mem.span(m) else ""});
                    return;
                }
                _ = l.setNoticeReceiver(conn, Notices.receive, &notices);
                try out.writeAll("CONNECTED\n");
                continue;
            },
            .query => |sql| l.exec(conn, try cstr(a, sql)),
            .exec_params => |x| blk: {
                const vals, const lens, const fmts = try paramArrays(a, x.values, x.formats);
                break :blk l.execParams(conn, try cstr(a, x.sql), @intCast(x.values.len), if (x.types.len == 0) null else x.types.ptr, vals, lens, fmts, x.result_format);
            },
            .prepare => |x| l.prepare(conn, try cstr(a, x.name), try cstr(a, x.sql), @intCast(x.types.len), if (x.types.len == 0) null else x.types.ptr),
            .exec_prepared => |x| blk: {
                const vals, const lens, const fmts = try paramArrays(a, x.values, x.formats);
                break :blk l.execPrepared(conn, try cstr(a, x.name), @intCast(x.values.len), vals, lens, fmts, x.result_format);
            },
            .describe_prepared => |n| l.describePrepared(conn, try cstr(a, n)),
            .describe_portal => |n| l.describePortal(conn, try cstr(a, n)),
            .close_prepared => |n| l.closePrepared(conn, try cstr(a, n)),
            .close_portal => |n| l.closePortal(conn, try cstr(a, n)),
            .get_result => l.getResult(conn),
            else => unreachable,
        };
        defer l.clear(res);
        const view: LibpqResult = .{ .l = &l, .r = res };
        try script.summary(out, a, view);
        try trailer(a, &l, conn, &notices, res != null and script.showsConnError(view), out);
    }
}

/// A request through its PQsend… call.
fn sendRequest(a: std.mem.Allocator, l: *const Lq, conn: ?*PGconn, op: script.Op) !c_int {
    return switch (op) {
        .query => |sql| l.sendQuery(conn, try cstr(a, sql)),
        .exec_params => |x| blk: {
            const vals, const lens, const fmts = try paramArrays(a, x.values, x.formats);
            break :blk l.sendQueryParams(conn, try cstr(a, x.sql), @intCast(x.values.len), if (x.types.len == 0) null else x.types.ptr, vals, lens, fmts, x.result_format);
        },
        .prepare => |x| l.sendPrepare(conn, try cstr(a, x.name), try cstr(a, x.sql), @intCast(x.types.len), if (x.types.len == 0) null else x.types.ptr),
        .exec_prepared => |x| blk: {
            const vals, const lens, const fmts = try paramArrays(a, x.values, x.formats);
            break :blk l.sendQueryPrepared(conn, try cstr(a, x.name), @intCast(x.values.len), vals, lens, fmts, x.result_format);
        },
        .describe_prepared => |n| l.sendDescribePrepared(conn, try cstr(a, n)),
        .describe_portal => |n| l.sendDescribePortal(conn, try cstr(a, n)),
        .close_prepared => |n| l.sendClosePrepared(conn, try cstr(a, n)),
        .close_portal => |n| l.sendClosePortal(conn, try cstr(a, n)),
        else => unreachable,
    };
}

/// The notices, notifications, transaction and pipeline status, and the
/// watched parameters after an operation.
fn trailer(a: std.mem.Allocator, l: *const Lq, conn: ?*PGconn, notices: *const Notices, conn_error: bool, out: *std.Io.Writer) !void {
    {
        var notifies: std.ArrayList([]const u8) = .empty;
        while (l.notifies(conn)) |n| {
            try notifies.append(a, try std.fmt.allocPrint(a, "{x}:{x}", .{ std.mem.span(n.relname), std.mem.span(n.extra) }));
            l.freemem(@ptrCast(n));
        }
        // PQTRANS_IDLE 0, ACTIVE 1, INTRANS 2, INERROR 3, UNKNOWN 4.
        const tx: u8 = switch (l.transactionStatus(conn)) {
            0 => 'I',
            1 => 'A',
            2 => 'T',
            3 => 'E',
            else => 'U',
        };
        var params: [script.watched_parameters.len]?[]const u8 = undefined;
        for (script.watched_parameters, &params) |name, *p| {
            p.* = if (l.parameterStatus(conn, try cstr(a, name))) |v| std.mem.span(v) else null;
        }
        const em: ?[]const u8 = if (conn_error) (if (l.errmsg(conn)) |m| std.mem.span(m) else "") else null;
        try script.trailer(out, notices.list.items, notifies.items, tx, @intCast(l.pipelineStatus(conn)), &params, em);
    }
}

/// paramValues / paramLengths / paramFormats as PQexecParams takes them.
fn paramArrays(a: std.mem.Allocator, values: []const ?[]u8, formats: []const u16) !struct { ?[*]const ?[*]const u8, ?[*]const c_int, ?[*]const c_int } {
    if (values.len == 0) return .{ null, null, null };
    const vals = try a.alloc(?[*]const u8, values.len);
    const lens = try a.alloc(c_int, values.len);
    for (values, vals, lens) |v, *p, *n| {
        p.* = if (v) |b| (try a.dupeSentinel(u8, b, 0)).ptr else null;
        n.* = if (v) |b| @intCast(b.len) else 0;
    }
    const fmts: ?[*]const c_int = if (formats.len == 0) null else blk: {
        const f = try a.alloc(c_int, formats.len);
        for (formats, f) |x, *y| y.* = x;
        break :blk f.ptr;
    };
    return .{ vals.ptr, lens.ptr, fmts };
}

fn encInfo(gpa: std.mem.Allocator, lib: *std.DynLib, out: *std.Io.Writer) !void {
    const to_char = lib.lookup(*const fn (c_int) callconv(.c) [*:0]const u8, "pg_encoding_to_char") orelse return error.Missing;
    const to_enc = lib.lookup(*const fn ([*:0]const u8) callconv(.c) c_int, "pg_char_to_encoding") orelse return error.Missing;
    const valid_id = lib.lookup(*const fn (c_int) callconv(.c) c_int, "pg_valid_server_encoding_id") orelse return error.Missing;
    const valid = lib.lookup(*const fn ([*:0]const u8) callconv(.c) c_int, "pg_valid_server_encoding") orelse return error.Missing;
    const mblen = lib.lookup(*const fn ([*:0]const u8, c_int) callconv(.c) c_int, "PQmblen") orelse return error.Missing;
    const bounded = lib.lookup(*const fn ([*:0]const u8, c_int) callconv(.c) c_int, "PQmblenBounded") orelse return error.Missing;
    const dsplen = lib.lookup(*const fn ([*:0]const u8, c_int) callconv(.c) c_int, "PQdsplen") orelse return error.Missing;
    var id: c_int = -1;
    while (id <= corpus.max_encoding_id) : (id += 1) {
        try out.print("id {d} {x} {d}\n", .{ id, std.mem.span(to_char(id)), valid_id(id) });
    }
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    for (try corpus.nameCandidates(arena.allocator())) |n| {
        const raw = try arena.allocator().dupeSentinel(u8, n, 0);
        try out.print("name {x} {d} {d}\n", .{ n, to_enc(raw.ptr), valid(raw.ptr) });
    }
    id = 0;
    while (id <= corpus.max_encoding_id) : (id += 1) {
        if (std.mem.span(to_char(id)).len == 0) continue;
        for ([_][]const u8{ "mblen", "mblenb", "mblens" }) |kind| {
            for (0..256) |b0| {
                var vals: [256]c_int = undefined;
                for (0..256) |b1| {
                    var s: [6]u8 = .{ @intCast(b0), @intCast(b1), 0, 0, 0, 0 };
                    if (!std.mem.eql(u8, kind, "mblens")) s[2..5].* = corpus.mblen_tail;
                    const p: [*:0]const u8 = @ptrCast(&s);
                    vals[b1] = if (std.mem.eql(u8, kind, "mblen")) mblen(p, id) else bounded(p, id);
                }
                try out.print("{s} {d} {d} ", .{ kind, id, b0 });
                if (std.mem.allEqual(c_int, &vals, vals[0])) {
                    try out.print("*{d}\n", .{vals[0]});
                } else {
                    for (vals) |v| try out.print("{d},", .{v});
                    try out.writeByte('\n');
                }
            }
        }
        // The error cursor's columns: PQdsplen by the first byte, 0 and -1
        // (control characters) taken as 1 as reportErrorPosition takes them.
        // UTF-8's widths come from Unicode data, which pg leaves to the caller.
        if (id == corpus.utf8_id) continue;
        try out.print("dsplen {d} ", .{id});
        for (0..256) |b0| {
            const s: [5]u8 = .{ @intCast(b0), 0xa1, 0xa1, 0xa1, 0 };
            try out.print("{d}", .{@max(1, dsplen(@ptrCast(&s), id))});
        }
        try out.writeByte('\n');
    }
}

const Escaper = struct {
    gpa: std.mem.Allocator,
    conn: *anyopaque,
    string_conn: *const fn (*anyopaque, [*]u8, [*]const u8, usize, *c_int) callconv(.c) usize,
    literal: *const fn (*anyopaque, [*]const u8, usize) callconv(.c) ?[*:0]u8,
    identifier: *const fn (*anyopaque, [*]const u8, usize) callconv(.c) ?[*:0]u8,
    bytea_conn: *const fn (*anyopaque, [*]const u8, usize, *usize) callconv(.c) ?[*]u8,
    unescape: *const fn ([*:0]const u8, *usize) callconv(.c) ?[*]u8,
    freemem: *const fn (?*anyopaque) callconv(.c) void,
    errmsg: *const fn (*anyopaque) callconv(.c) [*:0]const u8,
    /// Which standard_conforming_strings the connection has now.
    std_on: bool = true,
    set_std: *const fn (*Escaper, bool) anyerror!void,
    buf: std.ArrayList(u8) = .empty,
    msg: std.ArrayList(u8) = .empty,
    pq_mblen: ?*const fn ([*:0]const u8, c_int) callconv(.c) c_int = null,
    enc_id: c_int = 0,

    /// PQmblen in the current encoding; `s` ends with a NUL.
    pub fn mblen(e: *Escaper, s: []const u8) usize {
        return @intCast(e.pq_mblen.?(@ptrCast(s.ptr), e.enc_id));
    }

    fn keepMessage(e: *Escaper) ![]const u8 {
        e.msg.clearRetainingCapacity();
        try e.msg.appendSlice(e.gpa, std.mem.span(e.errmsg(e.conn)));
        return e.msg.items;
    }

    pub fn escape(e: *Escaper, func: corpus.Func, input: []const u8) !corpus.Outcome {
        switch (func) {
            .string_std, .string_nonstd, .bytea_std, .bytea_nonstd => {
                const want = func == .string_std or func == .bytea_std;
                if (e.std_on != want) try e.set_std(e, want);
            },
            else => {},
        }
        e.buf.clearRetainingCapacity();
        switch (func) {
            .string_std, .string_nonstd => {
                try e.buf.resize(e.gpa, 2 * input.len + 1);
                var err: c_int = 0;
                const n = e.string_conn(e.conn, e.buf.items.ptr, input.ptr, input.len, &err);
                return .{ .out = e.buf.items[0..n], .failed = err != 0, .message = try e.keepMessage() };
            },
            .literal, .identifier => {
                const r = (if (func == .literal) e.literal else e.identifier)(e.conn, input.ptr, input.len);
                if (r) |p| {
                    defer e.freemem(p);
                    try e.buf.appendSlice(e.gpa, std.mem.span(p));
                    return .{ .out = e.buf.items, .failed = false, .message = try e.keepMessage() };
                }
                return .{ .out = null, .failed = true, .message = try e.keepMessage() };
            },
            .bytea_std, .bytea_nonstd => {
                var len: usize = 0;
                const r = e.bytea_conn(e.conn, input.ptr, input.len, &len) orelse
                    return .{ .out = null, .failed = true, .message = try e.keepMessage() };
                defer e.freemem(r);
                // to_length counts the terminating zero.
                try e.buf.appendSlice(e.gpa, r[0 .. len - 1]);
                return .{ .out = e.buf.items, .failed = false, .message = try e.keepMessage() };
            },
            .unescape_bytea => {
                const z = try e.gpa.dupeSentinel(u8, input, 0);
                defer e.gpa.free(z);
                var len: usize = 0;
                const r = e.unescape(z.ptr, &len) orelse return .{ .out = null, .failed = true, .message = "" };
                defer e.freemem(r);
                try e.buf.appendSlice(e.gpa, r[0..len]);
                return .{ .out = e.buf.items, .failed = false, .message = "" };
            },
        }
    }
};

fn escapeDigests(io: std.Io, gpa: std.mem.Allocator, lib: *std.DynLib, dump: ?[4][]const u8, out: *std.Io.Writer) !void {
    const l = try Lq.load(lib);
    const to_char = lib.lookup(*const fn (c_int) callconv(.c) [*:0]const u8, "pg_encoding_to_char") orelse return error.Missing;
    const mblen = lib.lookup(*const fn ([*:0]const u8, c_int) callconv(.c) c_int, "PQmblen") orelse return error.Missing;
    const set_enc = lib.lookup(*const fn (*anyopaque, [*:0]const u8) callconv(.c) c_int, "PQsetClientEncoding") orelse return error.Missing;
    const client_enc = lib.lookup(*const fn (*anyopaque) callconv(.c) c_int, "PQclientEncoding") orelse return error.Missing;
    var server: corpus.FakeServer = undefined;
    try server.start(io);
    defer server.finish();
    var ci_buf: [256]u8 = undefined;
    const ci = try server.conninfo(&ci_buf);
    const z = try gpa.dupeSentinel(u8, ci, 0);
    defer gpa.free(z);
    const conn = l.connectdb(z.ptr) orelse return error.ConnectFailed;
    defer l.finish(conn);
    if (l.status(conn) != 0) {
        std.debug.print("pgoracle: connect: {s}\n", .{if (l.errmsg(conn)) |m| std.mem.span(m) else ""});
        return error.ConnectFailed;
    }
    const S = struct {
        var lq: Lq = undefined;
        fn setStd(e: *Escaper, on: bool) anyerror!void {
            const r = lq.exec(@ptrCast(e.conn), if (on) "SET standard_conforming_strings = on" else "SET standard_conforming_strings = off");
            defer lq.clear(r);
            e.std_on = on;
        }
    };
    S.lq = l;
    var e: Escaper = .{
        .gpa = gpa,
        .conn = @ptrCast(conn),
        .string_conn = lib.lookup(@FieldType(Escaper, "string_conn"), "PQescapeStringConn") orelse return error.Missing,
        .literal = lib.lookup(@FieldType(Escaper, "literal"), "PQescapeLiteral") orelse return error.Missing,
        .identifier = lib.lookup(@FieldType(Escaper, "identifier"), "PQescapeIdentifier") orelse return error.Missing,
        .bytea_conn = lib.lookup(@FieldType(Escaper, "bytea_conn"), "PQescapeByteaConn") orelse return error.Missing,
        .unescape = lib.lookup(@FieldType(Escaper, "unescape"), "PQunescapeBytea") orelse return error.Missing,
        .freemem = lib.lookup(@FieldType(Escaper, "freemem"), "PQfreemem") orelse return error.Missing,
        .errmsg = lib.lookup(@FieldType(Escaper, "errmsg"), "PQerrorMessage") orelse return error.Missing,
        .set_std = S.setStd,
    };
    defer e.buf.deinit(gpa);
    defer e.msg.deinit(gpa);
    try e.set_std(&e, true);
    if (dump) |d| if (std.mem.eql(u8, d[0], "-")) {
        const func = std.meta.stringToEnum(corpus.Func, d[1]) orelse return error.BadArgs;
        const part = std.meta.stringToEnum(corpus.Part, d[2]) orelse return error.BadArgs;
        return corpus.dumpBucket(out, func, part, try std.fmt.parseInt(u8, d[3], 10), &e);
    };
    var id: c_int = 0;
    while (id <= corpus.max_encoding_id + 1) : (id += 1) {
        // The last pass sets a name libpq does not know.
        const name: [:0]const u8 = if (id > corpus.max_encoding_id) corpus.unknown_encoding else std.mem.span(to_char(id));
        if (name.len == 0) continue;
        if (dump) |d| if (!std.mem.eql(u8, d[0], name)) continue;
        if (set_enc(@ptrCast(conn), name.ptr) != 0) {
            try out.print("setenc {s} ERR {x}\n", .{ name, std.mem.span(e.errmsg(e.conn)) });
            continue;
        }
        try out.print("setenc {s} {d}\n", .{ name, client_enc(@ptrCast(conn)) });
        var multibyte = false;
        for (0..256) |b| {
            const s: [3]u8 = .{ @intCast(b), 0xa1, 0 };
            if (mblen(@ptrCast(&s), id) > 1) multibyte = true;
        }
        if (dump) |d| {
            const func = std.meta.stringToEnum(corpus.Func, d[1]) orelse return error.BadArgs;
            const part = std.meta.stringToEnum(corpus.Part, d[2]) orelse return error.BadArgs;
            if (std.mem.eql(u8, d[3], "all")) {
                const lo, const hi = corpus.leads(part);
                for (lo..hi) |lead| try corpus.dumpBucket(out, func, part, @intCast(lead), &e);
            } else try corpus.dumpBucket(out, func, part, try std.fmt.parseInt(u8, d[3], 10), &e);
            return;
        }
        try corpus.digestAll(out, name, &corpus.Func.text, multibyte, &e);
        if (multibyte and id <= corpus.max_encoding_id) {
            e.pq_mblen = mblen;
            e.enc_id = id;
            try corpus.validityAll(out, name, &e);
        }
    }
    if (dump == null) try corpus.digestAll(out, "-", &corpus.Func.bytea, false, &e);
}

/// One LO operation through libpq's lo_* (import and export through a file
/// in the container's /tmp).
fn loCall(io: std.Io, a: std.mem.Allocator, lib: *std.DynLib, l: *const Lq, conn: ?*PGconn, op: anytype, st: *script.LoState, out: *std.Io.Writer) !void {
    const C = ?*PGconn;
    const x = op.args;
    const fd: c_int = @intCast(st.arg(x[0]));
    var data: ?[]const u8 = null;
    const result: i64 = switch (op.func) {
        .open => blk: {
            const f = lib.lookup(*const fn (C, u32, c_int) callconv(.c) c_int, "lo_open") orelse return error.Missing;
            const r = f(conn, @intCast(st.arg(x[0])), @intCast(x[1]));
            if (r >= 0) st.fd = r;
            break :blk r;
        },
        .close => (lib.lookup(*const fn (C, c_int) callconv(.c) c_int, "lo_close") orelse return error.Missing)(conn, fd),
        .read => blk: {
            const buf = try a.alloc(u8, @intCast(x[1]));
            const r = (lib.lookup(*const fn (C, c_int, [*]u8, usize) callconv(.c) c_int, "lo_read") orelse return error.Missing)(conn, fd, buf.ptr, buf.len);
            if (r >= 0) data = buf[0..@intCast(r)];
            break :blk r;
        },
        .write => (lib.lookup(*const fn (C, c_int, [*]const u8, usize) callconv(.c) c_int, "lo_write") orelse return error.Missing)(conn, fd, op.data.ptr, op.data.len),
        .lseek => (lib.lookup(*const fn (C, c_int, c_int, c_int) callconv(.c) c_int, "lo_lseek") orelse return error.Missing)(conn, fd, @intCast(x[1]), @intCast(x[2])),
        .lseek64 => (lib.lookup(*const fn (C, c_int, i64, c_int) callconv(.c) i64, "lo_lseek64") orelse return error.Missing)(conn, fd, x[1], @intCast(x[2])),
        .creat => blk: {
            const r = (lib.lookup(*const fn (C, c_int) callconv(.c) u32, "lo_creat") orelse return error.Missing)(conn, @intCast(x[0]));
            if (r != 0) st.oid = r;
            break :blk r;
        },
        .create => blk: {
            const r = (lib.lookup(*const fn (C, u32) callconv(.c) u32, "lo_create") orelse return error.Missing)(conn, @intCast(st.arg(x[0])));
            if (r != 0) st.oid = r;
            break :blk r;
        },
        .tell => (lib.lookup(*const fn (C, c_int) callconv(.c) c_int, "lo_tell") orelse return error.Missing)(conn, fd),
        .tell64 => (lib.lookup(*const fn (C, c_int) callconv(.c) i64, "lo_tell64") orelse return error.Missing)(conn, fd),
        .truncate => (lib.lookup(*const fn (C, c_int, usize) callconv(.c) c_int, "lo_truncate") orelse return error.Missing)(conn, fd, @intCast(x[1])),
        .truncate64 => (lib.lookup(*const fn (C, c_int, i64) callconv(.c) c_int, "lo_truncate64") orelse return error.Missing)(conn, fd, x[1]),
        .unlink => (lib.lookup(*const fn (C, u32) callconv(.c) c_int, "lo_unlink") orelse return error.Missing)(conn, @intCast(st.arg(x[0]))),
        .import, .import_oid => blk: {
            try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = "/tmp/lo_in", .data = op.data });
            const r = if (op.func == .import)
                (lib.lookup(*const fn (C, [*:0]const u8) callconv(.c) u32, "lo_import") orelse return error.Missing)(conn, "/tmp/lo_in")
            else
                (lib.lookup(*const fn (C, [*:0]const u8, u32) callconv(.c) u32, "lo_import_with_oid") orelse return error.Missing)(conn, "/tmp/lo_in", @intCast(st.arg(x[0])));
            if (r != 0) st.oid = r;
            break :blk r;
        },
        .@"export" => blk: {
            const r = (lib.lookup(*const fn (C, u32, [*:0]const u8) callconv(.c) c_int, "lo_export") orelse return error.Missing)(conn, @intCast(st.arg(x[0])), "/tmp/lo_out");
            if (r == 1) data = try std.Io.Dir.cwd().readFileAlloc(io, "/tmp/lo_out", a, .limited(64 << 20));
            break :blk r;
        },
    };
    try script.loSummary(out, op.func, result, data, if (l.errmsg(conn)) |m| std.mem.span(m) else "");
}

/// libpq's documented PGoauthBearerRequest (PQAUTHDATA_OAUTH_BEARER_TOKEN).
const BearerRequest = extern struct {
    openid_configuration: ?[*:0]const u8,
    scope: ?[*:0]const u8,
    async_fn: ?*const anyopaque,
    cleanup: ?*const anyopaque,
    token: ?[*:0]const u8,
    user: ?*anyopaque,
};

const OAuthHook = struct {
    var log: [1024]u8 = undefined;
    var log_len: usize = 0;
    var token: ?[*:0]const u8 = "tok-123";

    /// Answers only the v1 bearer-token request (2, the v2 one, falls back to it).
    fn hook(kind: c_int, conn: ?*anyopaque, data: ?*anyopaque) callconv(.c) c_int {
        _ = conn;
        if (kind != 1) return 0;
        const req: *BearerRequest = @ptrCast(@alignCast(data.?));
        const oc = if (req.openid_configuration) |p| std.mem.span(p) else "";
        const sc = if (req.scope) |p| std.mem.span(p) else "-";
        const line = std.fmt.bufPrint(log[log_len..], "hook {s} {s}\n", .{ oc, sc }) catch return 0;
        log_len += line.len;
        req.token = token;
        return 1;
    }
};

fn framingRun(io: std.Io, gpa: std.mem.Allocator, lib: *std.DynLib, scenario: framing_fake.Scenario, out: *std.Io.Writer) !void {
    const l = try Lq.load(lib);
    var server: framing_fake.Server = undefined;
    try server.start(io, gpa, scenario);
    const ci = try std.fmt.allocPrintSentinel(gpa, "host=127.0.0.1 port={d} user=u dbname=d sslmode=disable gssencmode=disable max_protocol_version=3.0 connect_timeout=10", .{server.port()}, 0);
    defer gpa.free(ci);
    const conn = l.connectdb(ci.ptr);
    if (l.status(conn) != 0) {
        try out.print("connect ERR\t{x}\n", .{if (l.errmsg(conn)) |m| std.mem.span(m) else ""});
    } else {
        try out.writeAll("connect OK\n");
        const res = l.exec(conn, "SELECT 1");
        try out.print("query {s}\t{x}\n", .{ std.mem.span(l.resStatus(l.resultStatus(res))), if (l.errmsg(conn)) |m| std.mem.span(m) else "" });
        l.clear(res);
    }
    l.finish(conn);
    server.finish();
}

fn oauthRun(io: std.Io, gpa: std.mem.Allocator, lib: *std.DynLib, scenario: oauth_fake.Scenario, extra: []const u8, out: *std.Io.Writer) !void {
    const l = try Lq.load(lib);
    const set_hook = lib.lookup(*const fn (?*const anyopaque) callconv(.c) void, "PQsetAuthDataHook") orelse return error.Missing;
    set_hook(@ptrCast(&OAuthHook.hook));
    var server: oauth_fake.Server = undefined;
    try server.start(io, gpa, scenario);
    defer server.deinit();
    const ci = try std.fmt.allocPrintSentinel(gpa, "host=127.0.0.1 port={d} user=u dbname=d sslmode=disable gssencmode=disable {s}", .{ server.port(), extra }, 0);
    defer gpa.free(ci);
    const conn = l.connectdb(ci.ptr);
    const ok = l.status(conn) == 0;
    l.finish(conn);
    server.finish();
    try out.print("connect {s}\n", .{if (ok) "OK" else "ERR"});
    try out.writeAll(OAuthHook.log[0..OAuthHook.log_len]);
    try out.writeAll(server.record());
}
