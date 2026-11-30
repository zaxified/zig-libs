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
//!     pgoracle connect <file>     for each hex-encoded connection string: PQconnectdb's
//!                                 outcome, `OK\t<PQsslInUse>` or `ERR\t<hex error message>`
//!     pgoracle exports [path]     the defined global functions and objects in libpq's
//!                                 dynamic symbol table, sorted (default path: the
//!                                 Debian location of libpq.so.5)

const std = @import("std");

const default_libpq = "/usr/lib/x86_64-linux-gnu/libpq.so.5";

extern "c" fn setlocale(category: c_int, locale: ?[*:0]const u8) ?[*:0]u8;
const LC_ALL = 6; // glibc
extern "c" var environ: [*:null]?[*:0]u8;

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
    std.debug.print("usage: pgoracle version | conndefaults | conninfo <file> | effective <file> | connect <file> | env | exports [path]\n", .{});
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
