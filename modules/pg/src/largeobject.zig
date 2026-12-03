// SPDX-License-Identifier: MIT

//! Large objects over the server's SQL functions (`lo_open`, `loread`,
//! `lowrite`, `lo_lseek64`, …), each one extended-protocol round trip with
//! binary parameters and results — the same one round trip libpq's `lo_*`
//! make over the fast-path interface (PQfn), which this module does not
//! have (its documentation calls it obsolete).
//!
//! The query API (`open`, `create`, `unlink`, `import`, `exportTo`, and
//! `LargeObject` with a `std.Io.Reader` / `std.Io.Writer`) follows pgx's
//! LargeObjects: a descriptor lives only inside a transaction, so `open`,
//! `import` and `exportTo` refuse to run outside one (`NotInTransaction`).
//! libpq's shape (`pg.libpq.loOpen` … with -1 / 0 for a failure and the
//! reason in `errorMessage`) is at the bottom; its import and export take a
//! reader and a writer instead of file names (the caller owns the files).

const std = @import("std");
const conn = @import("conn.zig");
const wire = @import("wire.zig");

const Conn = conn.Conn;
const Allocator = std.mem.Allocator;

/// The access mode of `open` (libpq's INV_READ / INV_WRITE).
pub const Mode = struct {
    read: bool = true,
    write: bool = false,

    pub const inv_write: i32 = 0x00020000;
    pub const inv_read: i32 = 0x00040000;

    fn bits(m: Mode) i32 {
        return (if (m.read) inv_read else 0) | (if (m.write) inv_write else 0);
    }
};

/// lseek's whence (SEEK_SET, SEEK_CUR, SEEK_END).
pub const Whence = enum(i32) { start = 0, current = 1, end = 2 };

pub const Error = conn.CallError || conn.RowsError || error{
    /// A descriptor exists only inside a transaction block.
    NotInTransaction,
};

const oid_t = 26;
const int4_t = 23;
const int8_t = 20;
const bytea_t = 17;

/// The largest read or write one round trip asks for.
pub const max_chunk = 1 << 20;

/// The low 32 bits, big-endian: an int4 (negative too) or an OID.
fn be4(v: i64) [4]u8 {
    var b: [4]u8 = undefined;
    std.mem.writeInt(u32, &b, @truncate(@as(u64, @bitCast(v))), .big);
    return b;
}

fn be8(v: i64) [8]u8 {
    var b: [8]u8 = undefined;
    std.mem.writeInt(i64, &b, v, .big);
    return b;
}

/// One function call: its single value copied into `out`, which must be
/// large enough for the most the call may return (a longer value is a
/// protocol violation: CVE-2026-6477's class, a server answering a read
/// with more than was asked).
fn call(c: *Conn, sql: []const u8, types: []const u32, values: []const ?[]const u8, out: []u8) Error![]u8 {
    var rows = try c.query(sql, .{ .values = values, .types = types, .formats = &.{.binary}, .result_formats = &.{.binary}, .mode = .exec });
    defer rows.deinit();
    const row = (try rows.next()) orelse return error.ProtocolViolation;
    const v = row.get(0) orelse return error.ProtocolViolation;
    if (row.len() != 1 or v.len > out.len) return error.ProtocolViolation;
    @memcpy(out[0..v.len], v);
    if (try rows.next() != null) return error.ProtocolViolation;
    return out[0..v.len];
}

fn int4(v: []const u8) Error!i32 {
    if (v.len != 4) return error.ProtocolViolation;
    return std.mem.readInt(i32, v[0..4], .big);
}

fn int8(v: []const u8) Error!i64 {
    if (v.len != 8) return error.ProtocolViolation;
    return std.mem.readInt(i64, v[0..8], .big);
}

fn needTransaction(c: *const Conn) Error!void {
    switch (c.transactionStatus()) {
        .in_transaction, .in_error => {},
        else => return error.NotInTransaction,
    }
}

/// Creates a large object; `oid` 0 lets the server choose. Its OID.
pub fn create(c: *Conn, oid: u32) Error!u32 {
    var out: [4]u8 = undefined;
    return @bitCast(try int4(try call(c, "SELECT pg_catalog.lo_create($1)", &.{oid_t}, &.{&be4(oid)}, &out)));
}

/// Removes a large object.
pub fn unlink(c: *Conn, oid: u32) Error!void {
    var out: [4]u8 = undefined;
    _ = try int4(try call(c, "SELECT pg_catalog.lo_unlink($1)", &.{oid_t}, &.{&be4(oid)}, &out));
}

/// Opens a large object for this transaction.
pub fn open(c: *Conn, oid: u32, mode: Mode) Error!LargeObject {
    try needTransaction(c);
    var out: [4]u8 = undefined;
    const fd = try int4(try call(c, "SELECT pg_catalog.lo_open($1, $2)", &.{ oid_t, int4_t }, &.{ &be4(oid), &be4(mode.bits()) }, &out));
    return .{ .c = c, .fd = fd };
}

/// A new large object (`oid` 0: the server chooses) with everything `r`
/// gives, read to its end. Its OID.
pub fn import(c: *Conn, r: *std.Io.Reader, oid: u32) (Error || std.Io.Reader.Error)!u32 {
    try needTransaction(c);
    const id = try create(c, oid);
    var lo = try open(c, id, .{ .read = false, .write = true });
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = try r.readSliceShort(&buf);
        if (n == 0) break;
        try lo.write(buf[0..n]);
        if (n < buf.len) break;
    }
    try lo.close();
    return id;
}

/// Everything in large object `oid`, written to `w` (not flushed).
pub fn exportTo(c: *Conn, oid: u32, w: *std.Io.Writer) (Error || std.Io.Writer.Error)!void {
    try needTransaction(c);
    var lo = try open(c, oid, .{});
    var buf: [64 * 1024]u8 = undefined;
    while (true) {
        const n = try lo.read(&buf);
        if (n == 0) break;
        try w.writeAll(buf[0..n]);
    }
    try lo.close();
}

/// An open large object: a descriptor of the current transaction.
pub const LargeObject = struct {
    c: *Conn,
    fd: i32,

    /// Up to `buf.len` bytes from the current position (fewer at the
    /// end, 0 past it).
    pub fn read(lo: LargeObject, buf: []u8) Error!usize {
        const len: usize = @min(buf.len, max_chunk);
        const got = try call(lo.c, "SELECT pg_catalog.loread($1, $2)", &.{ int4_t, int4_t }, &.{ &be4(lo.fd), &be4(@intCast(len)) }, buf[0..len]);
        return got.len;
    }

    /// All of `bytes`, at the current position.
    pub fn write(lo: LargeObject, bytes: []const u8) Error!void {
        var rest = bytes;
        while (rest.len > 0) {
            const part = rest[0..@min(rest.len, max_chunk)];
            var out: [4]u8 = undefined;
            const n = try int4(try call(lo.c, "SELECT pg_catalog.lowrite($1, $2)", &.{ int4_t, bytea_t }, &.{ &be4(lo.fd), part }, &out));
            if (n != part.len) return error.ProtocolViolation;
            rest = rest[part.len..];
        }
    }

    /// Moves the position; the new one.
    pub fn seek(lo: LargeObject, offset: i64, whence: Whence) Error!i64 {
        var out: [8]u8 = undefined;
        return int8(try call(lo.c, "SELECT pg_catalog.lo_lseek64($1, $2, $3)", &.{ int4_t, int8_t, int4_t }, &.{ &be4(lo.fd), &be8(offset), &be4(@backingInt(whence)) }, &out));
    }

    pub fn tell(lo: LargeObject) Error!i64 {
        var out: [8]u8 = undefined;
        return int8(try call(lo.c, "SELECT pg_catalog.lo_tell64($1)", &.{int4_t}, &.{&be4(lo.fd)}, &out));
    }

    /// Cuts (or extends with zeros) the object to `len` bytes.
    pub fn truncate(lo: LargeObject, len: i64) Error!void {
        var out: [4]u8 = undefined;
        _ = try int4(try call(lo.c, "SELECT pg_catalog.lo_truncate64($1, $2)", &.{ int4_t, int8_t }, &.{ &be4(lo.fd), &be8(len) }, &out));
    }

    pub fn close(lo: LargeObject) Error!void {
        var out: [4]u8 = undefined;
        _ = try int4(try call(lo.c, "SELECT pg_catalog.lo_close($1)", &.{int4_t}, &.{&be4(lo.fd)}, &out));
    }

    /// A `std.Io.Reader` from the current position; on `error.ReadFailed`
    /// its `err` says why.
    pub fn reader(lo: LargeObject, buffer: []u8) Reader {
        return .{ .lo = lo, .interface = .{ .vtable = &Reader.vtable, .buffer = buffer, .seek = 0, .end = 0 } };
    }

    /// A `std.Io.Writer` at the current position (each drain one or more
    /// `lowrite` calls); on `error.WriteFailed` its `err` says why.
    pub fn writer(lo: LargeObject, buffer: []u8) Writer {
        return .{ .lo = lo, .interface = .{ .vtable = &Writer.vtable, .buffer = buffer } };
    }
};

pub const Reader = struct {
    lo: LargeObject,
    interface: std.Io.Reader,
    err: ?Error = null,

    const vtable: std.Io.Reader.VTable = .{ .stream = stream };

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const self: *Reader = @fieldParentPtr("interface", r);
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const n = self.lo.read(dest) catch |e| {
            self.err = e;
            return error.ReadFailed;
        };
        if (n == 0) return error.EndOfStream;
        w.advance(n);
        return n;
    }
};

pub const Writer = struct {
    lo: LargeObject,
    interface: std.Io.Writer,
    err: ?Error = null,

    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    fn put(self: *Writer, bytes: []const u8) std.Io.Writer.Error!void {
        self.lo.write(bytes) catch |e| {
            self.err = e;
            return error.WriteFailed;
        };
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *Writer = @fieldParentPtr("interface", w);
        try self.put(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            try self.put(d);
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| try self.put(last);
        return n + last.len * splat;
    }
};

// ── libpq's shape ────────────────────────────────────────────────────────────

/// The libpq-shaped large-object calls (`pg.libpq.lo…`): libpq's return
/// values (-1, or OID 0, for a failure) with the reason in
/// `libpq.errorMessage`, each over `libpq.execParams`.
pub const libpq = struct {
    const L = conn.libpq;

    /// One call through PQexecParams' shape; its value copied into `out`,
    /// null when it failed (the reason in the error text).
    fn fnCall(c: *Conn, sql: []const u8, types: []const u32, values: []const ?[]const u8, out: []u8) Allocator.Error!?[]u8 {
        var formats: [3]wire.Format = @splat(.binary);
        var r = L.execParams(c, sql, .{ .types = types, .values = values, .formats = formats[0..values.len], .result_format = .binary }) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null,
        };
        defer r.deinit();
        if (r.status != .tuples_ok or r.ntuples != 1 or r.fields.len != 1) return null;
        const v = r.value(0, 0) orelse return null;
        if (v.len > out.len) {
            try fail(c, "server returned more data than requested");
            return null;
        }
        @memcpy(out[0..v.len], v);
        return out[0..v.len];
    }

    fn fail(c: *Conn, text: []const u8) Allocator.Error!void {
        try c.m.conn_error.appendSlice(c.gpa, text);
        try c.m.conn_error.append(c.gpa, '\n');
    }

    /// As libpq's lo_initialize: each call starts a new error text.
    fn start(c: *Conn) void {
        c.m.conn_error.clearRetainingCapacity();
    }

    fn int4Call(c: *Conn, sql: []const u8, types: []const u32, values: []const ?[]const u8) Allocator.Error!?i32 {
        var out: [4]u8 = undefined;
        const v = try fnCall(c, sql, types, values, &out) orelse return null;
        return if (v.len == 4) std.mem.readInt(i32, v[0..4], .big) else null;
    }

    fn int8Call(c: *Conn, sql: []const u8, types: []const u32, values: []const ?[]const u8) Allocator.Error!?i64 {
        var out: [8]u8 = undefined;
        const v = try fnCall(c, sql, types, values, &out) orelse return null;
        return if (v.len == 8) std.mem.readInt(i64, v[0..8], .big) else null;
    }

    /// lo_open: the descriptor, or -1. `mode` is INV_READ | INV_WRITE.
    pub fn loOpen(c: *Conn, oid: u32, mode: i32) Allocator.Error!i32 {
        start(c);
        return try int4Call(c, "SELECT pg_catalog.lo_open($1, $2)", &.{ oid_t, int4_t }, &.{ &be4(oid), &be4(mode) }) orelse -1;
    }

    /// lo_close: 0, or -1.
    pub fn loClose(c: *Conn, fd: i32) Allocator.Error!i32 {
        start(c);
        return try int4Call(c, "SELECT pg_catalog.lo_close($1)", &.{int4_t}, &.{&be4(fd)}) orelse -1;
    }

    /// lo_read: the bytes read into `buf`, or -1.
    pub fn loRead(c: *Conn, fd: i32, buf: []u8) Allocator.Error!i32 {
        start(c);
        if (buf.len > std.math.maxInt(i32)) {
            try fail(c, "argument of lo_read exceeds integer range");
            return -1;
        }
        const v = try fnCall(c, "SELECT pg_catalog.loread($1, $2)", &.{ int4_t, int4_t }, &.{ &be4(fd), &be4(@intCast(buf.len)) }, buf) orelse return -1;
        return @intCast(v.len);
    }

    /// lo_write: the bytes written, or -1.
    pub fn loWrite(c: *Conn, fd: i32, buf: []const u8) Allocator.Error!i32 {
        start(c);
        if (buf.len > std.math.maxInt(i32)) {
            try fail(c, "argument of lo_write exceeds integer range");
            return -1;
        }
        return try int4Call(c, "SELECT pg_catalog.lowrite($1, $2)", &.{ int4_t, bytea_t }, &.{ &be4(fd), buf }) orelse -1;
    }

    /// lo_lseek: the new position, or -1.
    pub fn loLseek(c: *Conn, fd: i32, offset: i32, whence: i32) Allocator.Error!i32 {
        start(c);
        return try int4Call(c, "SELECT pg_catalog.lo_lseek($1, $2, $3)", &.{ int4_t, int4_t, int4_t }, &.{ &be4(fd), &be4(offset), &be4(whence) }) orelse -1;
    }

    /// lo_lseek64.
    pub fn loLseek64(c: *Conn, fd: i32, offset: i64, whence: i32) Allocator.Error!i64 {
        start(c);
        return try int8Call(c, "SELECT pg_catalog.lo_lseek64($1, $2, $3)", &.{ int4_t, int8_t, int4_t }, &.{ &be4(fd), &be8(offset), &be4(whence) }) orelse -1;
    }

    /// lo_creat: the new OID, or 0. `mode` is ignored by the server.
    pub fn loCreat(c: *Conn, mode: i32) Allocator.Error!u32 {
        start(c);
        const v = try int4Call(c, "SELECT pg_catalog.lo_creat($1)", &.{int4_t}, &.{&be4(mode)}) orelse return 0;
        return @bitCast(v);
    }

    /// lo_create: `oid` (0: the server chooses), or 0.
    pub fn loCreate(c: *Conn, oid: u32) Allocator.Error!u32 {
        start(c);
        const v = try int4Call(c, "SELECT pg_catalog.lo_create($1)", &.{oid_t}, &.{&be4(oid)}) orelse return 0;
        return @bitCast(v);
    }

    /// lo_tell: the position, or -1.
    pub fn loTell(c: *Conn, fd: i32) Allocator.Error!i32 {
        start(c);
        return try int4Call(c, "SELECT pg_catalog.lo_tell($1)", &.{int4_t}, &.{&be4(fd)}) orelse -1;
    }

    /// lo_tell64.
    pub fn loTell64(c: *Conn, fd: i32) Allocator.Error!i64 {
        start(c);
        return try int8Call(c, "SELECT pg_catalog.lo_tell64($1)", &.{int4_t}, &.{&be4(fd)}) orelse -1;
    }

    /// lo_truncate: 0, or -1.
    pub fn loTruncate(c: *Conn, fd: i32, len: usize) Allocator.Error!i32 {
        start(c);
        if (len > std.math.maxInt(i32)) {
            try fail(c, "argument of lo_truncate exceeds integer range");
            return -1;
        }
        return try int4Call(c, "SELECT pg_catalog.lo_truncate($1, $2)", &.{ int4_t, int4_t }, &.{ &be4(fd), &be4(@intCast(len)) }) orelse -1;
    }

    /// lo_truncate64.
    pub fn loTruncate64(c: *Conn, fd: i32, len: i64) Allocator.Error!i32 {
        start(c);
        return try int4Call(c, "SELECT pg_catalog.lo_truncate64($1, $2)", &.{ int4_t, int8_t }, &.{ &be4(fd), &be8(len) }) orelse -1;
    }

    /// lo_unlink: 1, or -1.
    pub fn loUnlink(c: *Conn, oid: u32) Allocator.Error!i32 {
        start(c);
        return try int4Call(c, "SELECT pg_catalog.lo_unlink($1)", &.{oid_t}, &.{&be4(oid)}) orelse -1;
    }

    /// lo_import / lo_import_with_oid (`oid` 0: lo_creat), reading `r`
    /// instead of a file: the new OID, or 0. A failed read is "could not
    /// read the data to import".
    pub fn loImport(c: *Conn, r: *std.Io.Reader, oid: u32) Allocator.Error!u32 {
        const id = if (oid == 0) try loCreat(c, Mode.inv_read | Mode.inv_write) else try loCreate(c, oid);
        if (id == 0) return 0;
        const fd = try loOpen(c, id, Mode.inv_write);
        if (fd == -1) return 0;
        var buf: [8192]u8 = undefined; // libpq's LO_BUFSIZE
        while (true) {
            const n = r.readSliceShort(&buf) catch {
                _ = try loClose(c, fd);
                start(c);
                try fail(c, "could not read the data to import");
                return 0;
            };
            if (n == 0) break;
            // A failed write leaves the transaction aborted: no close, so
            // the server's error stays the reason (as libpq).
            if (try loWrite(c, fd, buf[0..n]) != n) return 0;
            if (n < buf.len) break;
        }
        if (try loClose(c, fd) != 0) return 0;
        return id;
    }

    /// lo_export, writing to `w` instead of a file: 1, or -1. A failed
    /// write is "could not write the exported data".
    pub fn loExport(c: *Conn, oid: u32, w: *std.Io.Writer) Allocator.Error!i32 {
        const fd = try loOpen(c, oid, Mode.inv_read);
        if (fd == -1) return -1;
        var buf: [8192]u8 = undefined;
        while (true) {
            const n = try loRead(c, fd, &buf);
            if (n < 0) return -1; // the transaction is aborted: no close
            if (n == 0) break;
            w.writeAll(buf[0..@intCast(n)]) catch {
                _ = try loClose(c, fd);
                start(c);
                try fail(c, "could not write the exported data");
                return -1;
            };
        }
        if (try loClose(c, fd) != 0) return -1;
        return 1;
    }
};
