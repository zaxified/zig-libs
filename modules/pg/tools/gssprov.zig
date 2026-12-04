// SPDX-License-Identifier: MIT

//! gssprov -- the REAL GSS-API behind `pg.gss.Provider`, for `tools/interop.zig`
//! only. It is never part of the module or of `test-pg`: the module links no
//! Kerberos, a consumer brings its own binding, and this is that binding for the
//! live Kerberos step -- MIT krb5's `libgssapi_krb5.so.2`, `dlopen`ed (so the
//! host's own library, with its headers not needed), declared by hand from the
//! documented GSS-API (RFC 2744), and driven over stdin / stdout by the interop
//! program (which links no libc and so cannot `dlopen` itself).
//!
//! The credentials are the caller's: the process environment names `KRB5_CONFIG`
//! and `KRB5CCNAME` (a ticket cache `kinit` filled in the KDC container), and the
//! default credentials are used exactly as libpq's own GSS code uses them.
//!
//! Built by `tools/interop.zig` for glibc:
//!
//!     zig build-exe modules/pg/tools/gssprov.zig -lc -target native-linux-gnu.2.36 -OReleaseSafe
//!
//! Protocol: one request per line, one answer per line, binary values in hex
//! (`-` is the empty string):
//!
//!     cred                          OK 1 | OK 0   (an initiator credential is at hand)
//!     start <delegate> <enc> <name> OK <id> | ERR <hex message>
//!                                   (a context towards the host-based service name)
//!     step <id> <token>             OK <complete 0|1> <token> | ERR <hex message>
//!     wrap <id> <plain>             OK <token> | ERR ..  (confidentiality asked for and granted)
//!     unwrap <id> <token>           OK <plain> | ERR ..  (a token that was not sealed is an error)
//!     max <id> <max_token>          OK <n>               (gss_wrap_size_limit with confidentiality)
//!     free <id>                     OK
//!     quit

const std = @import("std");

const OM_uint32 = u32;
const Buffer = extern struct { length: usize = 0, value: ?*anyopaque = null };
const Oid = *anyopaque;
const Name = ?*anyopaque;
const Ctx = ?*anyopaque;
const Cred = ?*anyopaque;

const GSS_S_CONTINUE_NEEDED: OM_uint32 = 1;
const GSS_C_MUTUAL_FLAG: OM_uint32 = 2;
const GSS_C_DELEG_FLAG: OM_uint32 = 1;
const GSS_C_CONF_FLAG: OM_uint32 = 16;
const GSS_C_INTEG_FLAG: OM_uint32 = 32;
const GSS_C_INITIATE: c_int = 1;

/// The calling-error and routine-error bits of a major status; none set is
/// success (COMPLETE or CONTINUE_NEEDED).
fn failed(major: OM_uint32) bool {
    return major & 0xffff0000 != 0;
}

const Lib = struct {
    import_name: *const fn (*OM_uint32, *const Buffer, Oid, *Name) callconv(.c) OM_uint32,
    release_name: *const fn (*OM_uint32, *Name) callconv(.c) OM_uint32,
    release_buffer: *const fn (*OM_uint32, *Buffer) callconv(.c) OM_uint32,
    init_sec_context: *const fn (*OM_uint32, Cred, *Ctx, Name, ?*anyopaque, OM_uint32, OM_uint32, ?*anyopaque, *const Buffer, ?*?*anyopaque, *Buffer, ?*OM_uint32, ?*OM_uint32) callconv(.c) OM_uint32,
    delete_sec_context: *const fn (*OM_uint32, *Ctx, ?*Buffer) callconv(.c) OM_uint32,
    wrap: *const fn (*OM_uint32, Ctx, c_int, OM_uint32, *const Buffer, *c_int, *Buffer) callconv(.c) OM_uint32,
    unwrap: *const fn (*OM_uint32, Ctx, *const Buffer, *Buffer, *c_int, *OM_uint32) callconv(.c) OM_uint32,
    wrap_size_limit: *const fn (*OM_uint32, Ctx, c_int, OM_uint32, OM_uint32, *OM_uint32) callconv(.c) OM_uint32,
    acquire_cred: *const fn (*OM_uint32, Name, OM_uint32, ?*anyopaque, c_int, *Cred, ?*?*anyopaque, ?*OM_uint32) callconv(.c) OM_uint32,
    release_cred: *const fn (*OM_uint32, *Cred) callconv(.c) OM_uint32,
    display_status: *const fn (*OM_uint32, OM_uint32, c_int, ?*anyopaque, *OM_uint32, *Buffer) callconv(.c) OM_uint32,
    nt_hostbased: Oid,
};

const Slot = struct { ctx: Ctx = null, name: Name = null, flags: OM_uint32 = 0, live: bool = false };

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    var lib_dl = std.DynLib.open("libgssapi_krb5.so.2") catch |e| {
        std.debug.print("gssprov: cannot dlopen libgssapi_krb5.so.2: {s}\n", .{@errorName(e)});
        return 2;
    };
    defer lib_dl.close();
    const l = load(&lib_dl) orelse return 2;

    var in_buf: [1 << 20]u8 = undefined;
    var stdin = std.Io.File.stdin().reader(io, &in_buf);
    var out_buf: [1 << 16]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &out_buf);
    const out = &stdout.interface;

    var slots: std.ArrayList(Slot) = .empty;
    defer slots.deinit(gpa);

    while (true) {
        const line = stdin.interface.takeDelimiter('\n') catch |e| switch (e) {
            error.StreamTooLong => return 2,
            error.ReadFailed => return 2,
        } orelse break;
        // Every answer leaves, `continue` paths included.
        defer out.flush() catch {};
        var f = std.mem.tokenizeScalar(u8, line, ' ');
        const cmd = f.next() orelse continue;
        if (std.mem.eql(u8, cmd, "quit")) break;
        if (std.mem.eql(u8, cmd, "cred")) {
            var minor: OM_uint32 = 0;
            var cred: Cred = null;
            const major = l.acquire_cred(&minor, null, 0, null, GSS_C_INITIATE, &cred, null, null);
            if (!failed(major)) _ = l.release_cred(&minor, &cred);
            try out.print("OK {d}\n", .{@intFromBool(!failed(major))});
        } else if (std.mem.eql(u8, cmd, "start")) {
            const d_arg: []const u8 = f.next() orelse "0";
            const e_arg: []const u8 = f.next() orelse "0";
            const delegate = d_arg[0] == '1';
            const enc = e_arg[0] == '1';
            const name_hex: []const u8 = f.next() orelse "-";
            const name_bytes = try unhex(gpa, name_hex);
            defer gpa.free(name_bytes);
            var minor: OM_uint32 = 0;
            var buf: Buffer = .{ .length = name_bytes.len, .value = name_bytes.ptr };
            var name: Name = null;
            const major = l.import_name(&minor, &buf, l.nt_hostbased, &name);
            if (failed(major)) {
                try err(out, gpa, l, major, minor);
                continue;
            }
            var flags: OM_uint32 = GSS_C_MUTUAL_FLAG;
            if (delegate) flags |= GSS_C_DELEG_FLAG;
            if (enc) flags |= GSS_C_CONF_FLAG | GSS_C_INTEG_FLAG;
            try slots.append(gpa, .{ .name = name, .flags = flags, .live = true });
            try out.print("OK {d}\n", .{slots.items.len - 1});
        } else if (std.mem.eql(u8, cmd, "step")) {
            const s = slot(&slots, f.next()) orelse {
                try out.writeAll("ERR 6e6f20736c6f74\n");
                continue;
            };
            const tok = try unhex(gpa, @as([]const u8, f.next() orelse "-"));
            defer gpa.free(tok);
            const input: Buffer = .{ .length = tok.len, .value = if (tok.len == 0) null else tok.ptr };
            var output: Buffer = .{};
            var minor: OM_uint32 = 0;
            var ret_flags: OM_uint32 = 0;
            const major = l.init_sec_context(&minor, null, &s.ctx, s.name, null, s.flags, 0, null, &input, null, &output, &ret_flags, null);
            defer _ = l.release_buffer(&minor, &output);
            if (failed(major)) {
                try err(out, gpa, l, major, minor);
                continue;
            }
            const complete = major & GSS_S_CONTINUE_NEEDED == 0;
            try out.print("OK {d} ", .{@intFromBool(complete)});
            try hexOut(out, bytesOf(&output));
            try out.writeByte('\n');
        } else if (std.mem.eql(u8, cmd, "wrap") or std.mem.eql(u8, cmd, "unwrap")) {
            const s = slot(&slots, f.next()) orelse {
                try out.writeAll("ERR 6e6f20736c6f74\n");
                continue;
            };
            const data = try unhex(gpa, @as([]const u8, f.next() orelse "-"));
            defer gpa.free(data);
            const input: Buffer = .{ .length = data.len, .value = if (data.len == 0) null else data.ptr };
            var output: Buffer = .{};
            var minor: OM_uint32 = 0;
            var conf: c_int = 0;
            const major = if (cmd[0] == 'w')
                l.wrap(&minor, s.ctx, 1, 0, &input, &conf, &output)
            else blk: {
                var qop: OM_uint32 = 0;
                break :blk l.unwrap(&minor, s.ctx, &input, &output, &conf, &qop);
            };
            defer _ = l.release_buffer(&minor, &output);
            if (failed(major)) {
                try err(out, gpa, l, major, minor);
                continue;
            }
            // Confidentiality asked for must be granted (libpq checks the same).
            if (conf == 0) {
                try out.writeAll("ERR 6e6f74207365616c6564\n");
                continue;
            }
            try out.writeAll("OK ");
            try hexOut(out, bytesOf(&output));
            try out.writeByte('\n');
        } else if (std.mem.eql(u8, cmd, "max")) {
            const s = slot(&slots, f.next()) orelse {
                try out.writeAll("ERR 6e6f20736c6f74\n");
                continue;
            };
            const max_token = std.fmt.parseInt(OM_uint32, @as([]const u8, f.next() orelse "0"), 10) catch 0;
            var minor: OM_uint32 = 0;
            var n: OM_uint32 = 0;
            const major = l.wrap_size_limit(&minor, s.ctx, 1, 0, max_token, &n);
            if (failed(major)) {
                try err(out, gpa, l, major, minor);
                continue;
            }
            try out.print("OK {d}\n", .{n});
        } else if (std.mem.eql(u8, cmd, "free")) {
            if (slot(&slots, f.next())) |s| {
                var minor: OM_uint32 = 0;
                if (s.ctx != null) _ = l.delete_sec_context(&minor, &s.ctx, null);
                _ = l.release_name(&minor, &s.name);
                s.live = false;
            }
            try out.writeAll("OK\n");
        } else {
            try out.writeAll("ERR 756e6b6e6f776e\n");
        }
        try out.flush();
    }
    return 0;
}

fn slot(slots: *std.ArrayList(Slot), id: ?[]const u8) ?*Slot {
    const i = std.fmt.parseInt(usize, id orelse return null, 10) catch return null;
    if (i >= slots.items.len or !slots.items[i].live) return null;
    return &slots.items[i];
}

fn bytesOf(b: *const Buffer) []const u8 {
    const p: [*]const u8 = @ptrCast(b.value orelse return &.{});
    return p[0..b.length];
}

fn hexOut(out: *std.Io.Writer, bytes: []const u8) !void {
    if (bytes.len == 0) return out.writeByte('-');
    try out.print("{x}", .{bytes});
}

fn unhex(gpa: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (std.mem.eql(u8, hex, "-")) return gpa.alloc(u8, 0);
    const b = try gpa.alloc(u8, hex.len / 2);
    errdefer gpa.free(b);
    _ = try std.fmt.hexToBytes(b, hex);
    return b;
}

/// `ERR <hex of the mechanism's status text>`.
fn err(out: *std.Io.Writer, gpa: std.mem.Allocator, l: Lib, major: OM_uint32, minor: OM_uint32) !void {
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    inline for (.{ .{ major, 1 }, .{ minor, 2 } }) |sv| {
        var ctx: OM_uint32 = 0;
        while (true) {
            var m: OM_uint32 = 0;
            var msg: Buffer = .{};
            const r = l.display_status(&m, sv[0], sv[1], null, &ctx, &msg);
            if (failed(r)) break;
            try text.appendSlice(gpa, bytesOf(&msg));
            try text.appendSlice(gpa, "; ");
            _ = l.release_buffer(&m, &msg);
            if (ctx == 0) break;
        }
    }
    try out.print("ERR {x}\n", .{text.items});
}

fn load(dl: *std.DynLib) ?Lib {
    const names = .{
        .{ "import_name", "gss_import_name" },
        .{ "release_name", "gss_release_name" },
        .{ "release_buffer", "gss_release_buffer" },
        .{ "init_sec_context", "gss_init_sec_context" },
        .{ "delete_sec_context", "gss_delete_sec_context" },
        .{ "wrap", "gss_wrap" },
        .{ "unwrap", "gss_unwrap" },
        .{ "wrap_size_limit", "gss_wrap_size_limit" },
        .{ "acquire_cred", "gss_acquire_cred" },
        .{ "release_cred", "gss_release_cred" },
        .{ "display_status", "gss_display_status" },
    };
    var l: Lib = undefined;
    inline for (names) |n| {
        const T = @TypeOf(@field(l, n[0]));
        @field(l, n[0]) = dl.lookup(T, n[1]) orelse {
            std.debug.print("gssprov: no symbol {s}\n", .{n[1]});
            return null;
        };
    }
    // GSS_C_NT_HOSTBASED_SERVICE is a variable holding the OID pointer.
    const nt = dl.lookup(*const Oid, "GSS_C_NT_HOSTBASED_SERVICE") orelse {
        std.debug.print("gssprov: no symbol GSS_C_NT_HOSTBASED_SERVICE\n", .{});
        return null;
    };
    l.nt_hostbased = nt.*;
    return l;
}
