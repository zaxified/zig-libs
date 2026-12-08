// SPDX-License-Identifier: MIT

//! The messages of the PostgreSQL frontend/backend protocol, versions 3.0 and
//! 3.2, as the protocol documentation's "Message Formats" defines them.
//!
//! **Frontend** (client → server): encoders that write one complete message,
//! header included, to a `std.Io.Writer`. They refuse what the protocol cannot
//! carry (an embedded NUL in a string, a count over a field's range) before
//! writing a byte.
//!
//! **Backend** (server → client): `decode` turns one framed message
//! (`frame.next`) into a `Backend` value that borrows from the payload. A
//! message is validated **completely** inside `decode`: every count against the
//! bytes present, every string's terminator, every enumerated byte, and that
//! nothing trails. So the iterators of a decoded value (columns of a row, fields
//! of an error) cannot fail and cannot read out of bounds. The server is not
//! trusted: a malformed message is an error, never a panic.

const std = @import("std");
const frame = @import("frame.zig");

const Writer = std.Io.Writer;

// ── protocol constants (protocol documentation) ────────────────────────────

pub const ProtocolVersion = enum(u32) {
    v3_0 = 0x0003_0000,
    v3_2 = 0x0003_0002,

    pub fn minor(v: ProtocolVersion) u16 {
        return @truncate(@backingInt(v));
    }
};

/// Request codes that take the place of a protocol version in an untagged
/// first message.
pub const ssl_request_code: u32 = 80877103;
pub const gssenc_request_code: u32 = 80877104;
pub const cancel_request_code: u32 = 80877102;

/// Bounds of the cancellation secret key (BackendKeyData, CancelRequest).
/// Before protocol 3.2 it was always 4 bytes.
pub const min_cancel_key_len = 4;
pub const max_cancel_key_len = 256;

/// Text or binary, per parameter or per result column.
pub const Format = enum(u16) { text = 0, binary = 1 };

pub const EncodeError = Writer.Error || error{
    /// A string the protocol terminates with NUL contains one.
    EmbeddedNul,
    /// A list or message is longer than its length or count field can say.
    TooLarge,
    /// An argument outside what the message allows (a cancel key length,
    /// a startup packet without `user`, an empty parameter name).
    InvalidArgument,
};

// ── frontend: encoders ──────────────────────────────────────────────────────

fn checkCString(s: []const u8) EncodeError!void {
    if (std.mem.indexOfScalar(u8, s, 0) != null) return error.EmbeddedNul;
}

fn header(w: *Writer, tag: u8, payload_len: usize) EncodeError!void {
    const h = frame.encodeHeader(tag, payload_len) catch return error.TooLarge;
    try w.writeAll(&h);
}

fn cstring(w: *Writer, s: []const u8) Writer.Error!void {
    try w.writeAll(s);
    try w.writeByte(0);
}

/// Length of an untagged message's whole body including its own length field.
fn untaggedLen(body_len: usize) EncodeError!u32 {
    if (body_len > frame.max_payload_len) return error.TooLarge;
    return @intCast(body_len + 4);
}

pub const StartupParam = struct { name: []const u8, value: []const u8 };

/// StartupMessage: the first message of a connection. `params` must name
/// `user` (the protocol requires it); names are non-empty, nothing contains NUL.
pub fn writeStartup(w: *Writer, version: ProtocolVersion, params: []const StartupParam) EncodeError!void {
    var body: usize = 4 + 1; // version + terminating NUL
    var has_user = false;
    for (params) |p| {
        if (p.name.len == 0) return error.InvalidArgument;
        try checkCString(p.name);
        try checkCString(p.value);
        has_user = has_user or std.mem.eql(u8, p.name, "user");
        body = std.math.add(usize, body, p.name.len + 1 + p.value.len + 1) catch return error.TooLarge;
    }
    if (!has_user) return error.InvalidArgument;
    try w.writeInt(u32, try untaggedLen(body), .big);
    try w.writeInt(u32, @backingInt(version), .big);
    for (params) |p| {
        try cstring(w, p.name);
        try cstring(w, p.value);
    }
    try w.writeByte(0);
}

/// SSLRequest: asks the server for TLS before the startup packet.
pub fn writeSslRequest(w: *Writer) Writer.Error!void {
    try w.writeInt(u32, 8, .big);
    try w.writeInt(u32, ssl_request_code, .big);
}

/// GSSENCRequest: asks the server for GSSAPI encryption before the startup packet.
pub fn writeGssEncRequest(w: *Writer) Writer.Error!void {
    try w.writeInt(u32, 8, .big);
    try w.writeInt(u32, gssenc_request_code, .big);
}

/// CancelRequest, sent on a NEW connection: the target backend's process id
/// and its secret key from BackendKeyData (4..256 bytes).
// secret-api-ok: copies the BackendKeyData cancel key into the Writer, no computation; the key is wiped in `Startup.deinit` / `Conn.close`.
pub fn writeCancelRequest(w: *Writer, pid: i32, key: []const u8) EncodeError!void {
    if (key.len < min_cancel_key_len or key.len > max_cancel_key_len) return error.InvalidArgument;
    try w.writeInt(u32, @intCast(12 + key.len), .big);
    try w.writeInt(u32, cancel_request_code, .big);
    try w.writeInt(i32, pid, .big);
    try w.writeAll(key);
}

/// Query (simple query protocol).
pub fn writeQuery(w: *Writer, sql: []const u8) EncodeError!void {
    try checkCString(sql);
    try header(w, 'Q', sql.len + 1);
    try cstring(w, sql);
}

/// Parse: prepare `sql` as statement `name` ("" is the unnamed statement).
/// `param_types` are type OIDs, 0 meaning "let the server infer".
pub fn writeParse(w: *Writer, name: []const u8, sql: []const u8, param_types: []const u32) EncodeError!void {
    try checkCString(name);
    try checkCString(sql);
    if (param_types.len > std.math.maxInt(u16)) return error.TooLarge;
    try header(w, 'P', name.len + 1 + sql.len + 1 + 2 + 4 * param_types.len);
    try cstring(w, name);
    try cstring(w, sql);
    try w.writeInt(u16, @intCast(param_types.len), .big);
    for (param_types) |t| try w.writeInt(u32, t, .big);
}

/// Bind: a portal from a prepared statement. `param_formats` is empty (all
/// text), one entry (for all) or one per parameter, as the protocol allows; a
/// null parameter is SQL NULL. `result_formats` follows the same rule for the
/// result columns.
/// The payload length of a Bind message, or why it cannot be sent: what
/// `writeBind` checks before writing a byte (a caller that writes several
/// messages checks them all first, so a refusal leaves nothing half sent).
pub fn bindLen(
    portal: []const u8,
    statement: []const u8,
    param_formats: []const Format,
    params: []const ?[]const u8,
    result_formats: []const Format,
) EncodeError!usize {
    try checkCString(portal);
    try checkCString(statement);
    const max16 = std.math.maxInt(u16);
    if (params.len > max16 or param_formats.len > max16 or result_formats.len > max16) return error.TooLarge;
    if (param_formats.len > 1 and param_formats.len != params.len) return error.InvalidArgument;
    var len: usize = portal.len + 1 + statement.len + 1 + 2 + 2 * param_formats.len + 2 + 2 + 2 * result_formats.len;
    for (params) |p| {
        len = std.math.add(usize, len, 4) catch return error.TooLarge;
        if (p) |v| {
            if (v.len > std.math.maxInt(i32)) return error.TooLarge;
            len = std.math.add(usize, len, v.len) catch return error.TooLarge;
        }
    }
    if (len > frame.max_payload_len) return error.TooLarge;
    return len;
}

pub fn writeBind(
    w: *Writer,
    portal: []const u8,
    statement: []const u8,
    param_formats: []const Format,
    params: []const ?[]const u8,
    result_formats: []const Format,
) EncodeError!void {
    const len = try bindLen(portal, statement, param_formats, params, result_formats);
    if (frame.header_len + len <= w.buffer.len) {
        // The whole message at once into the buffer: one capacity check
        // instead of one per field (a pipeline writes thousands of these).
        const out = try w.writableSlice(frame.header_len + len);
        out[0..frame.header_len].* = frame.encodeHeader('B', len) catch unreachable;
        var i: usize = frame.header_len;
        for ([_][]const u8{ portal, statement }) |s| {
            @memcpy(out[i..][0..s.len], s);
            out[i + s.len] = 0;
            i += s.len + 1;
        }
        std.mem.writeInt(u16, out[i..][0..2], @intCast(param_formats.len), .big);
        i += 2;
        for (param_formats) |f| {
            std.mem.writeInt(u16, out[i..][0..2], @backingInt(f), .big);
            i += 2;
        }
        std.mem.writeInt(u16, out[i..][0..2], @intCast(params.len), .big);
        i += 2;
        for (params) |p| {
            if (p) |v| {
                std.mem.writeInt(i32, out[i..][0..4], @intCast(v.len), .big);
                @memcpy(out[i + 4 ..][0..v.len], v);
                i += 4 + v.len;
            } else {
                std.mem.writeInt(i32, out[i..][0..4], -1, .big);
                i += 4;
            }
        }
        std.mem.writeInt(u16, out[i..][0..2], @intCast(result_formats.len), .big);
        i += 2;
        for (result_formats) |f| {
            std.mem.writeInt(u16, out[i..][0..2], @backingInt(f), .big);
            i += 2;
        }
        std.debug.assert(i == out.len);
        return;
    }
    try header(w, 'B', len);
    try cstring(w, portal);
    try cstring(w, statement);
    try w.writeInt(u16, @intCast(param_formats.len), .big);
    for (param_formats) |f| try w.writeInt(u16, @backingInt(f), .big);
    try w.writeInt(u16, @intCast(params.len), .big);
    for (params) |p| {
        if (p) |v| {
            try w.writeInt(i32, @intCast(v.len), .big);
            try w.writeAll(v);
        } else try w.writeInt(i32, -1, .big);
    }
    try w.writeInt(u16, @intCast(result_formats.len), .big);
    for (result_formats) |f| try w.writeInt(u16, @backingInt(f), .big);
}

pub const Target = enum(u8) { statement = 'S', portal = 'P' };

/// Describe a prepared statement or a portal.
pub fn writeDescribe(w: *Writer, target: Target, name: []const u8) EncodeError!void {
    try checkCString(name);
    try header(w, 'D', 1 + name.len + 1);
    try w.writeByte(@backingInt(target));
    try cstring(w, name);
}

/// Close a prepared statement or a portal.
pub fn writeClose(w: *Writer, target: Target, name: []const u8) EncodeError!void {
    try checkCString(name);
    try header(w, 'C', 1 + name.len + 1);
    try w.writeByte(@backingInt(target));
    try cstring(w, name);
}

/// Execute a portal; `max_rows` 0 means no limit.
pub fn writeExecute(w: *Writer, portal: []const u8, max_rows: u32) EncodeError!void {
    try checkCString(portal);
    if (max_rows > std.math.maxInt(i32)) return error.TooLarge;
    try header(w, 'E', portal.len + 1 + 4);
    try cstring(w, portal);
    try w.writeInt(u32, max_rows, .big);
}

/// Describe of the unnamed portal, then Execute of it with no row limit:
/// what follows the Bind of an extended-protocol query, as one write.
pub fn writeDescribeExecuteUnnamed(w: *Writer) Writer.Error!void {
    try w.writeAll("D\x00\x00\x00\x06P\x00" ++ "E\x00\x00\x00\x09\x00\x00\x00\x00\x00");
}

fn empty(w: *Writer, tag: u8) Writer.Error!void {
    try w.writeAll(&.{ tag, 0, 0, 0, 4 });
}

pub fn writeSync(w: *Writer) Writer.Error!void {
    try empty(w, 'S');
}
pub fn writeFlush(w: *Writer) Writer.Error!void {
    try empty(w, 'H');
}
pub fn writeTerminate(w: *Writer) Writer.Error!void {
    try empty(w, 'X');
}
pub fn writeCopyDone(w: *Writer) Writer.Error!void {
    try empty(w, 'c');
}

/// PasswordMessage carrying a cleartext or MD5-hashed password.
// secret-api-ok: copy-only: scans the password for NUL and copies it into the Writer buffer, no computation; the buffer is wiped with the connection (`Conn.close`).
pub fn writePassword(w: *Writer, password: []const u8) EncodeError!void {
    try checkCString(password);
    try header(w, 'p', password.len + 1);
    try cstring(w, password);
}

/// SASLInitialResponse: the chosen mechanism and its optional initial response.
pub fn writeSaslInitialResponse(w: *Writer, mechanism: []const u8, initial: ?[]const u8) EncodeError!void {
    try checkCString(mechanism);
    const data_len = if (initial) |d| d.len else 0;
    if (data_len > std.math.maxInt(i32)) return error.TooLarge;
    try header(w, 'p', mechanism.len + 1 + 4 + data_len);
    try cstring(w, mechanism);
    if (initial) |d| {
        try w.writeInt(i32, @intCast(d.len), .big);
        try w.writeAll(d);
    } else try w.writeInt(i32, -1, .big);
}

/// SASLResponse (and GSSResponse): raw mechanism data.
pub fn writeSaslResponse(w: *Writer, data: []const u8) EncodeError!void {
    try header(w, 'p', data.len);
    try w.writeAll(data);
}

pub fn writeCopyData(w: *Writer, data: []const u8) EncodeError!void {
    try header(w, 'd', data.len);
    try w.writeAll(data);
}

/// CopyFail: abort a COPY FROM STDIN with an error message.
pub fn writeCopyFail(w: *Writer, message: []const u8) EncodeError!void {
    try checkCString(message);
    try header(w, 'f', message.len + 1);
    try cstring(w, message);
}

// ── backend: decoding ───────────────────────────────────────────────────────

pub const DecodeError = error{
    /// The tag is not a backend message.
    UnknownMessage,
    /// The payload does not have the shape its tag requires: a count past the
    /// bytes present, a missing terminator, an out-of-range enumerated byte,
    /// or bytes left over.
    MalformedMessage,
};

pub const TransactionStatus = enum(u8) {
    idle = 'I',
    in_transaction = 'T',
    failed = 'E',
};

pub const Authentication = union(enum) {
    ok,
    /// Obsolete since PostgreSQL 9.x; decoded so it can be refused by name.
    kerberos_v5,
    cleartext_password,
    md5_password: [4]u8,
    gss,
    gss_continue: []const u8,
    sspi,
    /// The mechanisms the server offers, in its order.
    sasl: CStringList,
    sasl_continue: []const u8,
    sasl_final: []const u8,
};

/// A validated sequence of NUL-terminated strings.
pub const CStringList = struct {
    bytes: []const u8,
    count: usize,

    pub fn iterator(self: CStringList) Iterator {
        return .{ .rest = self.bytes, .left = self.count };
    }

    pub const Iterator = struct {
        rest: []const u8,
        left: usize,

        pub fn next(it: *Iterator) ?[]const u8 {
            if (it.left == 0) return null;
            const end = std.mem.indexOfScalar(u8, it.rest, 0).?; // validated by decode
            const s = it.rest[0..end];
            it.rest = it.rest[end + 1 ..];
            it.left -= 1;
            return s;
        }
    };
};

pub const Column = struct {
    name: []const u8,
    table_oid: u32,
    /// Attribute number within the table, 0 when the column is not a table column.
    attnum: i16,
    type_oid: u32,
    /// pg_type.typlen: negative for variable-length types.
    typlen: i16,
    typmod: i32,
    format: Format,
};

/// One RowDescription field occupies its name, its NUL and 18 fixed bytes.
const column_fixed_len = 18;

pub const RowDescription = struct {
    bytes: []const u8,
    count: u16,

    pub fn iterator(self: RowDescription) Iterator {
        return .{ .rest = self.bytes, .left = self.count };
    }

    pub const Iterator = struct {
        rest: []const u8,
        left: u16,

        pub fn next(it: *Iterator) ?Column {
            if (it.left == 0) return null;
            const end = std.mem.indexOfScalar(u8, it.rest, 0).?; // validated by decode
            const name = it.rest[0..end];
            const f = it.rest[end + 1 ..][0..column_fixed_len];
            it.rest = it.rest[end + 1 + column_fixed_len ..];
            it.left -= 1;
            return .{
                .name = name,
                .table_oid = std.mem.readInt(u32, f[0..4], .big),
                .attnum = std.mem.readInt(i16, f[4..6], .big),
                .type_oid = std.mem.readInt(u32, f[6..10], .big),
                .typlen = std.mem.readInt(i16, f[10..12], .big),
                .typmod = std.mem.readInt(i32, f[12..16], .big),
                .format = @fromBackingInt(@intCast(std.mem.readInt(u16, f[16..18], .big))), // validated: 0 or 1
            };
        }
    };
};

/// A row of values; each is `null` for SQL NULL.
pub const DataRow = struct {
    bytes: []const u8,
    count: u16,

    pub fn iterator(self: DataRow) Iterator {
        return .{ .rest = self.bytes, .left = self.count };
    }

    pub const Iterator = struct {
        rest: []const u8,
        left: u16,

        pub fn next(it: *Iterator) ??[]const u8 {
            if (it.left == 0) return null;
            const len = std.mem.readInt(i32, it.rest[0..4], .big);
            it.left -= 1;
            if (len < 0) {
                it.rest = it.rest[4..];
                return @as(?[]const u8, null);
            }
            const n: usize = @intCast(len);
            const v = it.rest[4..][0..n];
            it.rest = it.rest[4 + n ..];
            return v;
        }
    };
};

/// The fields of an ErrorResponse or NoticeResponse: a one-byte code
/// (`S` severity, `C` SQLSTATE, `M` message, `D` detail, …) and its text.
pub const Fields = struct {
    bytes: []const u8,

    pub const Field = struct { code: u8, value: []const u8 };

    pub fn iterator(self: Fields) Iterator {
        return .{ .rest = self.bytes };
    }

    /// The first field with this code, if any.
    pub fn get(self: Fields, code: u8) ?[]const u8 {
        var it = self.iterator();
        while (it.next()) |f| if (f.code == code) return f.value;
        return null;
    }

    pub const Iterator = struct {
        rest: []const u8,

        pub fn next(it: *Iterator) ?Field {
            if (it.rest.len == 0 or it.rest[0] == 0) return null;
            const end = std.mem.indexOfScalar(u8, it.rest[1..], 0).?; // validated by decode
            const f: Field = .{ .code = it.rest[0], .value = it.rest[1..][0..end] };
            it.rest = it.rest[1 + end + 1 ..];
            return f;
        }
    };
};

pub const CopyResponse = struct {
    /// The overall format: text (columns are text) or binary.
    format: Format,
    /// One format code per column.
    column_formats: []const u8,
    count: u16,

    /// The format of column `i`; `i` must be below `count` (checked).
    pub fn columnFormat(self: CopyResponse, i: u16) Format {
        if (i >= self.count) @panic("pg.wire.CopyResponse.columnFormat: column index out of range");
        return @fromBackingInt(@intCast(std.mem.readInt(u16, self.column_formats[2 * @as(usize, i) ..][0..2], .big)));
    }
};

pub const Backend = union(enum) {
    authentication: Authentication,
    backend_key_data: struct { pid: i32, key: []const u8 },
    bind_complete,
    close_complete,
    /// The command tag, e.g. "INSERT 0 1".
    command_complete: []const u8,
    copy_data: []const u8,
    copy_done,
    copy_in_response: CopyResponse,
    copy_out_response: CopyResponse,
    copy_both_response: CopyResponse,
    data_row: DataRow,
    empty_query_response,
    error_response: Fields,
    /// The function's result; null for SQL NULL.
    function_call_response: ?[]const u8,
    /// `newest_version` is the newest protocol version the server supports
    /// for the major version requested, as the FULL version number
    /// (major << 16 | minor, e.g. 0x00030002 for 3.2). The protocol
    /// documentation calls the field the "newest minor protocol version";
    /// the server sends the full number (observed on PostgreSQL 19.0, see
    /// session_replay.zig).
    negotiate_protocol_version: struct { newest_version: u32, unrecognized: CStringList },
    no_data,
    notice_response: Fields,
    notification_response: struct { pid: i32, channel: []const u8, payload: []const u8 },
    /// Type OIDs of a prepared statement's parameters, big-endian u32 each.
    parameter_description: struct { oids: []const u8, count: u16 },
    parameter_status: struct { name: []const u8, value: []const u8 },
    parse_complete,
    portal_suspended,
    ready_for_query: TransactionStatus,
    row_description: RowDescription,
};

/// A bounds-checked big-endian cursor over one message payload, generic over
/// the error a short or malformed read returns: `short` of the error set
/// `Err`. `pg` decodes backend messages with it; `pgrepl` (pgoutput) and
/// `pgtypes` (container binaries) use it with their own error. Every method
/// is small and stays inlinable: each instantiation is its own type, so a
/// second user adds no second caller to another one's helpers.
pub fn Reader(comptime Err: type, comptime short: Err) type {
    return struct {
        buf: []const u8,
        pos: usize = 0,

        const R = @This();

        pub fn take(r: *R, n: usize) Err![]const u8 {
            if (r.buf.len - r.pos < n) return short;
            const s = r.buf[r.pos..][0..n];
            r.pos += n;
            return s;
        }
        pub fn int(r: *R, comptime T: type) Err!T {
            return std.mem.readInt(T, (try r.take(@sizeOf(T)))[0..@sizeOf(T)], .big);
        }
        pub fn byte(r: *R) Err!u8 {
            return (try r.take(1))[0];
        }
        /// A NUL-terminated string, without its NUL.
        pub fn str(r: *R) Err![]const u8 {
            const end = std.mem.indexOfScalarPos(u8, r.buf, r.pos, 0) orelse return short;
            const s = r.buf[r.pos..end];
            r.pos = end + 1;
            return s;
        }
        pub fn rest(r: *R) []const u8 {
            const s = r.buf[r.pos..];
            r.pos = r.buf.len;
            return s;
        }
        /// What is left, without consuming it.
        pub fn remaining(r: *const R) []const u8 {
            return r.buf[r.pos..];
        }
        pub fn atEnd(r: *const R) bool {
            return r.pos == r.buf.len;
        }
        /// `short` unless every byte was read.
        pub fn done(r: *const R) Err!void {
            if (r.pos != r.buf.len) return short;
        }
    };
}

const MsgReader = Reader(DecodeError, error.MalformedMessage);

fn format(code: u16) DecodeError!Format {
    return switch (code) {
        0 => .text,
        1 => .binary,
        else => error.MalformedMessage,
    };
}

/// Decodes one backend message. The result borrows from `msg.payload`.
pub fn decode(msg: frame.Message) DecodeError!Backend {
    var r: MsgReader = .{ .buf = msg.payload };
    const out: Backend = switch (msg.tag) {
        'R' => .{ .authentication = try decodeAuthentication(&r) },
        'K' => blk: {
            const pid = try r.int(i32);
            const key = r.rest();
            if (key.len < min_cancel_key_len or key.len > max_cancel_key_len) return error.MalformedMessage;
            break :blk .{ .backend_key_data = .{ .pid = pid, .key = key } };
        },
        '2' => .bind_complete,
        '3' => .close_complete,
        'C' => .{ .command_complete = try r.str() },
        'd' => .{ .copy_data = r.rest() },
        'c' => .copy_done,
        'G' => .{ .copy_in_response = try decodeCopyResponse(&r) },
        'H' => .{ .copy_out_response = try decodeCopyResponse(&r) },
        'W' => .{ .copy_both_response = try decodeCopyResponse(&r) },
        'D' => .{ .data_row = try decodeDataRow(&r) },
        'I' => .empty_query_response,
        'E' => .{ .error_response = try decodeFields(&r) },
        'N' => .{ .notice_response = try decodeFields(&r) },
        'V' => blk: {
            const len = try r.int(i32);
            if (len < -1) return error.MalformedMessage;
            break :blk .{ .function_call_response = if (len == -1) null else try r.take(@intCast(len)) };
        },
        'v' => blk: {
            const newest_version = try r.int(u32);
            const n = try r.int(u32);
            const start = r.pos;
            var i: u32 = 0;
            while (i < n) : (i += 1) _ = try r.str();
            break :blk .{ .negotiate_protocol_version = .{
                .newest_version = newest_version,
                .unrecognized = .{ .bytes = r.buf[start..r.pos], .count = n },
            } };
        },
        'n' => .no_data,
        'A' => blk: {
            const pid = try r.int(i32);
            const channel = try r.str();
            const payload = try r.str();
            break :blk .{ .notification_response = .{ .pid = pid, .channel = channel, .payload = payload } };
        },
        't' => blk: {
            const n = try r.int(u16);
            break :blk .{ .parameter_description = .{ .oids = try r.take(4 * @as(usize, n)), .count = n } };
        },
        'S' => blk: {
            const name = try r.str();
            const value = try r.str();
            break :blk .{ .parameter_status = .{ .name = name, .value = value } };
        },
        '1' => .parse_complete,
        's' => .portal_suspended,
        'Z' => .{ .ready_for_query = switch ((try r.take(1))[0]) {
            'I' => .idle,
            'T' => .in_transaction,
            'E' => .failed,
            else => return error.MalformedMessage,
        } },
        'T' => .{ .row_description = try decodeRowDescription(&r) },
        else => return error.UnknownMessage,
    };
    try r.done();
    return out;
}

fn decodeAuthentication(r: *MsgReader) DecodeError!Authentication {
    return switch (try r.int(u32)) {
        0 => .ok,
        2 => .kerberos_v5,
        3 => .cleartext_password,
        5 => .{ .md5_password = (try r.take(4))[0..4].* },
        7 => .gss,
        8 => .{ .gss_continue = r.rest() },
        9 => .sspi,
        10 => blk: {
            // Mechanism names, then an empty string. At least one mechanism.
            const start = r.pos;
            var n: usize = 0;
            while (true) {
                const m = try r.str();
                if (m.len == 0) break;
                n += 1;
            }
            if (n == 0) return error.MalformedMessage;
            break :blk .{ .sasl = .{ .bytes = r.buf[start .. r.pos - 1], .count = n } };
        },
        11 => .{ .sasl_continue = r.rest() },
        12 => .{ .sasl_final = r.rest() },
        else => error.MalformedMessage,
    };
}

fn decodeCopyResponse(r: *MsgReader) DecodeError!CopyResponse {
    const overall = try format((try r.take(1))[0]);
    const n = try r.int(u16);
    const codes = try r.take(2 * @as(usize, n));
    var i: usize = 0;
    while (i < n) : (i += 1) _ = try format(std.mem.readInt(u16, codes[2 * i ..][0..2], .big));
    return .{ .format = overall, .column_formats = codes, .count = n };
}

fn decodeDataRow(r: *MsgReader) DecodeError!DataRow {
    const n = try r.int(u16);
    const start = r.pos;
    var i: u16 = 0;
    while (i < n) : (i += 1) {
        const len = try r.int(i32);
        if (len < -1) return error.MalformedMessage;
        if (len > 0) _ = try r.take(@intCast(len));
    }
    return .{ .bytes = r.buf[start..r.pos], .count = n };
}

fn decodeRowDescription(r: *MsgReader) DecodeError!RowDescription {
    const n = try r.int(u16);
    const start = r.pos;
    var i: u16 = 0;
    while (i < n) : (i += 1) {
        _ = try r.str();
        const f = try r.take(column_fixed_len);
        _ = try format(std.mem.readInt(u16, f[16..18], .big));
    }
    return .{ .bytes = r.buf[start..r.pos], .count = n };
}

fn decodeFields(r: *MsgReader) DecodeError!Fields {
    // (code byte, string)* then a terminating zero byte, which must be last.
    const start = r.pos;
    while (true) {
        const code = (try r.take(1))[0];
        if (code == 0) break;
        _ = try r.str();
    }
    return .{ .bytes = r.buf[start .. r.pos - 1] };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

/// A tagged message built the documented way: tag, Int32 length counting
/// itself and the payload, payload. Independent of the encoders under test.
fn tmsg(comptime tag: u8, comptime payload: []const u8) []const u8 {
    const out = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        break :blk [_]u8{tag} ++ len ++ payload[0..payload.len].*;
    };
    return &out;
}

/// An untagged message (startup, SSLRequest, CancelRequest): Int32 length
/// counting itself, then the body.
fn untagged(comptime body: []const u8) []const u8 {
    const out = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, body.len + 4, .big);
        break :blk len ++ body[0..body.len].*;
    };
    return &out;
}

fn encodeOne(buf: []u8, comptime f: anytype, args: anytype) ![]const u8 {
    var w: Writer = .fixed(buf);
    try @call(.auto, f, .{&w} ++ args);
    return w.buffered();
}

fn decodeBytes(bytes: []const u8) !Backend {
    switch (try frame.next(bytes, frame.max_payload_len)) {
        .need => return error.TestIncompleteMessage,
        .message => |m| {
            try testing.expectEqual(bytes.len, m.consumed);
            return decode(m.msg);
        },
    }
}

test "Reader: take, int, byte, str, rest and done return the given error when short" {
    const E = error{ Short, Other };
    const R = Reader(E, error.Short);
    var r: R = .{ .buf = "\x00\x01\x02ab\x00cd" };
    try testing.expectEqual(@as(u16, 1), try r.int(u16));
    try testing.expectEqual(@as(u8, 2), try r.byte());
    try testing.expectEqualStrings("ab", try r.str());
    try testing.expectEqualStrings("cd", r.remaining());
    try testing.expect(!r.atEnd());
    try testing.expectError(error.Short, r.done());
    try testing.expectError(error.Short, r.take(3));
    try testing.expectError(error.Short, r.str());
    try testing.expectEqualStrings("cd", r.rest());
    try testing.expect(r.atEnd());
    try r.done();
    try testing.expectError(error.Short, r.int(u8));
}

test "the startup packet carries the version and the parameters, and requires user" {
    var buf: [128]u8 = undefined;
    const got = try encodeOne(&buf, writeStartup, .{ ProtocolVersion.v3_0, &[_]StartupParam{
        .{ .name = "user", .value = "u" },
        .{ .name = "database", .value = "d" },
    } });
    try testing.expectEqualSlices(u8, untagged("\x00\x03\x00\x00user\x00u\x00database\x00d\x00\x00"), got);
    try testing.expectError(error.InvalidArgument, encodeOne(&buf, writeStartup, .{ ProtocolVersion.v3_2, &[_]StartupParam{.{ .name = "database", .value = "d" }} }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeStartup, .{ ProtocolVersion.v3_2, &[_]StartupParam{.{ .name = "user", .value = "a\x00b" }} }));
    try testing.expectError(error.InvalidArgument, encodeOne(&buf, writeStartup, .{ ProtocolVersion.v3_2, &[_]StartupParam{ .{ .name = "user", .value = "u" }, .{ .name = "", .value = "x" } } }));
    // Version 3.2 is 0x00030002.
    const v32 = try encodeOne(&buf, writeStartup, .{ ProtocolVersion.v3_2, &[_]StartupParam{.{ .name = "user", .value = "u" }} });
    try testing.expectEqualSlices(u8, untagged("\x00\x03\x00\x02user\x00u\x00\x00"), v32);
    try testing.expectEqual(@as(u16, 2), ProtocolVersion.v3_2.minor());
}

test "the untagged requests use their documented codes" {
    var buf: [300]u8 = undefined;
    // 80877103 = 0x04d2162f, 80877104 = 0x04d21630, 80877102 = 0x04d2162e.
    try testing.expectEqualSlices(u8, untagged("\x04\xd2\x16\x2f"), try encodeOne(&buf, writeSslRequest, .{}));
    try testing.expectEqualSlices(u8, untagged("\x04\xd2\x16\x30"), try encodeOne(&buf, writeGssEncRequest, .{}));
    try testing.expectEqualSlices(u8, untagged("\x04\xd2\x16\x2e\x00\x00\x00\x2aabcd"), try encodeOne(&buf, writeCancelRequest, .{ @as(i32, 42), "abcd" }));
    // 3.2 keys up to 256 bytes; outside 4..256 refused.
    const long_key: [256]u8 = @splat(7);
    const too_long: [257]u8 = @splat(7);
    try testing.expectEqual(@as(usize, 12 + 256), (try encodeOne(&buf, writeCancelRequest, .{ @as(i32, 1), &long_key })).len);
    try testing.expectError(error.InvalidArgument, encodeOne(&buf, writeCancelRequest, .{ @as(i32, 1), "abc" }));
    try testing.expectError(error.InvalidArgument, encodeOne(&buf, writeCancelRequest, .{ @as(i32, 1), &too_long }));
}

test "the extended-protocol messages are laid out field by field" {
    var buf: [256]u8 = undefined;
    try testing.expectEqualSlices(u8, tmsg('Q', "select 1\x00"), try encodeOne(&buf, writeQuery, .{"select 1"}));
    try testing.expectEqualSlices(u8, tmsg('P', "s\x00select $1\x00\x00\x01\x00\x00\x00\x17"), try encodeOne(&buf, writeParse, .{ "s", "select $1", &[_]u32{23} }));
    try testing.expectEqualSlices(
        u8,
        // portal "", statement "s", 1 format (text), 2 params ("42", NULL), 1 result format (binary)
        tmsg('B', "\x00s\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x0242\xff\xff\xff\xff\x00\x01\x00\x01"),
        try encodeOne(&buf, writeBind, .{ "", "s", &[_]Format{.text}, &[_]?[]const u8{ "42", null }, &[_]Format{.binary} }),
    );
    try testing.expectEqualSlices(u8, tmsg('D', "Ss\x00"), try encodeOne(&buf, writeDescribe, .{ Target.statement, "s" }));
    try testing.expectEqualSlices(u8, tmsg('C', "P\x00"), try encodeOne(&buf, writeClose, .{ Target.portal, "" }));
    try testing.expectEqualSlices(u8, tmsg('E', "\x00\x00\x00\x00\x00"), try encodeOne(&buf, writeExecute, .{ "", @as(u32, 0) }));
    try testing.expectEqualSlices(u8, tmsg('S', ""), try encodeOne(&buf, writeSync, .{}));
    try testing.expectEqualSlices(u8, tmsg('H', ""), try encodeOne(&buf, writeFlush, .{}));
    try testing.expectEqualSlices(u8, tmsg('X', ""), try encodeOne(&buf, writeTerminate, .{}));
    try testing.expectEqualSlices(u8, tmsg('d', "row\n"), try encodeOne(&buf, writeCopyData, .{"row\n"}));
    try testing.expectEqualSlices(u8, tmsg('c', ""), try encodeOne(&buf, writeCopyDone, .{}));
    try testing.expectEqualSlices(u8, tmsg('f', "stop\x00"), try encodeOne(&buf, writeCopyFail, .{"stop"}));
    // A format list that is neither empty, one, nor one per parameter.
    try testing.expectError(error.InvalidArgument, encodeOne(&buf, writeBind, .{ "", "", &[_]Format{ .text, .text }, &[_]?[]const u8{ "1", "2", "3" }, &[_]Format{} }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeQuery, .{"select\x00 1"}));
    try testing.expectError(error.TooLarge, encodeOne(&buf, writeExecute, .{ "", @as(u32, 0x8000_0000) }));
    // A full buffer is the writer's error, not a partial message silently accepted.
    var tiny: [4]u8 = undefined;
    try testing.expectError(error.WriteFailed, encodeOne(&tiny, writeQuery, .{"select 1"}));
}

test "a Bind is the same bytes whether it fits the writer's buffer or is streamed" {
    const Case = struct { portal: []const u8, statement: []const u8, formats: []const Format, params: []const ?[]const u8, results: []const Format };
    const cases = [_]Case{
        .{ .portal = "", .statement = "", .formats = &.{}, .params = &.{}, .results = &.{} },
        .{ .portal = "p", .statement = "stmt", .formats = &.{.binary}, .params = &.{ "42", null, "" }, .results = &.{.text} },
        .{ .portal = "", .statement = "s", .formats = &.{ .text, .binary }, .params = &.{ "a", "\x00\x01" }, .results = &.{ .binary, .text, .binary } },
    };
    for (cases) |k| {
        var buf: [256]u8 = undefined;
        const whole = try encodeOne(&buf, writeBind, .{ k.portal, k.statement, k.formats, k.params, k.results });
        // An allocating writer starts with no buffer: the field-by-field path.
        var aw: Writer.Allocating = .init(testing.allocator);
        defer aw.deinit();
        try testing.expectEqual(@as(usize, 0), aw.writer.buffer.len);
        try writeBind(&aw.writer, k.portal, k.statement, k.formats, k.params, k.results);
        try testing.expectEqualSlices(u8, aw.written(), whole);
        // The length field covers the message.
        try testing.expectEqual(@as(u32, @intCast(whole.len - 1)), std.mem.readInt(u32, whole[1..5], .big));
    }
    // Behind other bytes in the buffer, and as the buffer's last bytes.
    var buf: [64]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try w.writeAll("xyz");
    try writeBind(&w, "", "s", &.{}, &.{"1"}, &.{});
    const one = comptime tmsg('B', "\x00s\x00\x00\x00\x00\x01\x00\x00\x00\x011\x00\x00");
    try testing.expectEqualStrings("xyz", w.buffered()[0..3]);
    try testing.expectEqualSlices(u8, one, w.buffered()[3..]);
    var exact: [one.len]u8 = undefined;
    try testing.expectEqualSlices(u8, one, try encodeOne(&exact, writeBind, .{ "", "s", &[_]Format{}, &[_]?[]const u8{"1"}, &[_]Format{} }));
}

test "Describe and Execute of the unnamed portal, as one write" {
    var a: [64]u8 = undefined;
    var b: [64]u8 = undefined;
    var wa: Writer = .fixed(&a);
    try writeDescribe(&wa, .portal, "");
    try writeExecute(&wa, "", 0);
    try testing.expectEqualSlices(u8, wa.buffered(), try encodeOne(&b, writeDescribeExecuteUnnamed, .{}));
}

test "the authentication messages carry their payloads" {
    var buf: [128]u8 = undefined;
    try testing.expectEqualSlices(u8, tmsg('p', "pass\x00"), try encodeOne(&buf, writePassword, .{"pass"}));
    try testing.expectEqualSlices(u8, tmsg('p', "SCRAM-SHA-256\x00\xff\xff\xff\xff"), try encodeOne(&buf, writeSaslInitialResponse, .{ "SCRAM-SHA-256", null }));
    try testing.expectEqualSlices(u8, tmsg('p', "SCRAM-SHA-256\x00\x00\x00\x00\x03n,,"), try encodeOne(&buf, writeSaslInitialResponse, .{ "SCRAM-SHA-256", @as(?[]const u8, "n,,") }));
    try testing.expectEqualSlices(u8, tmsg('p', "c=x"), try encodeOne(&buf, writeSaslResponse, .{"c=x"}));
}

test "the backend messages decode to their fields" {
    try testing.expectEqual(Backend{ .authentication = .ok }, try decodeBytes(tmsg('R', "\x00\x00\x00\x00")));
    try testing.expectEqual(Backend{ .authentication = .cleartext_password }, try decodeBytes(tmsg('R', "\x00\x00\x00\x03")));
    try testing.expectEqual(Backend{ .authentication = .{ .md5_password = "salt".* } }, try decodeBytes(tmsg('R', "\x00\x00\x00\x05salt")));
    try testing.expectEqualStrings("r=abc", (try decodeBytes(tmsg('R', "\x00\x00\x00\x0br=abc"))).authentication.sasl_continue);
    try testing.expectEqualStrings("v=xyz", (try decodeBytes(tmsg('R', "\x00\x00\x00\x0cv=xyz"))).authentication.sasl_final);

    const sasl = (try decodeBytes(tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"))).authentication.sasl;
    var mechs = sasl.iterator();
    try testing.expectEqualStrings("SCRAM-SHA-256-PLUS", mechs.next().?);
    try testing.expectEqualStrings("SCRAM-SHA-256", mechs.next().?);
    try testing.expectEqual(@as(?[]const u8, null), mechs.next());

    const key = (try decodeBytes(tmsg('K', "\x00\x00\x30\x39abcd"))).backend_key_data;
    try testing.expectEqual(@as(i32, 12345), key.pid);
    try testing.expectEqualStrings("abcd", key.key);
    const key32 = tmsg('K', &("\x00\x00\x00\x01".* ++ @as([32]u8, @splat('k'))));
    try testing.expectEqual(@as(usize, 32), (try decodeBytes(key32)).backend_key_data.key.len);

    try testing.expectEqual(TransactionStatus.in_transaction, (try decodeBytes(tmsg('Z', "T"))).ready_for_query);
    try testing.expectEqualStrings("SELECT 1", (try decodeBytes(tmsg('C', "SELECT 1\x00"))).command_complete);
    try testing.expectEqual(Backend.parse_complete, try decodeBytes(tmsg('1', "")));
    try testing.expectEqual(Backend.no_data, try decodeBytes(tmsg('n', "")));

    const ps = (try decodeBytes(tmsg('S', "server_version\x0019.0\x00"))).parameter_status;
    try testing.expectEqualStrings("server_version", ps.name);
    try testing.expectEqualStrings("19.0", ps.value);

    const note = (try decodeBytes(tmsg('A', "\x00\x00\x00\x07ch\x00hi!\x00"))).notification_response;
    try testing.expectEqual(@as(i32, 7), note.pid);
    try testing.expectEqualStrings("ch", note.channel);
    try testing.expectEqualStrings("hi!", note.payload);

    const npv = (try decodeBytes(tmsg('v', "\x00\x03\x00\x00\x00\x00\x00\x01_pq_.unknown\x00"))).negotiate_protocol_version;
    try testing.expectEqual(@backingInt(ProtocolVersion.v3_0), npv.newest_version);
    var opts = npv.unrecognized.iterator();
    try testing.expectEqualStrings("_pq_.unknown", opts.next().?);
    try testing.expectEqual(@as(?[]const u8, null), opts.next());

    const pd = (try decodeBytes(tmsg('t', "\x00\x02\x00\x00\x00\x17\x00\x00\x00\x19"))).parameter_description;
    try testing.expectEqual(@as(u16, 2), pd.count);
    try testing.expectEqual(@as(u32, 25), std.mem.readInt(u32, pd.oids[4..8], .big));

    const copy = (try decodeBytes(tmsg('H', "\x00\x00\x02\x00\x00\x00\x01"))).copy_out_response;
    try testing.expectEqual(Format.text, copy.format);
    try testing.expectEqual(Format.binary, copy.columnFormat(1));

    try testing.expectEqualStrings("\x00\x00\x00\x05", (try decodeBytes(tmsg('V', "\x00\x00\x00\x04\x00\x00\x00\x05"))).function_call_response.?);
    try testing.expectEqual(@as(?[]const u8, null), (try decodeBytes(tmsg('V', "\xff\xff\xff\xff"))).function_call_response);
}

test "a row and its description iterate column by column" {
    // An int4 column "n", then a text column "t" of table 16384, attnum 2, binary format.
    const rd = (try decodeBytes(tmsg('T', "\x00\x02" ++
        "n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00" ++
        "t\x00\x00\x00\x40\x00\x00\x02\x00\x00\x00\x19\xff\xff\xff\xff\xff\xff\x00\x01"))).row_description;
    var cols = rd.iterator();
    const n = cols.next().?;
    try testing.expectEqualStrings("n", n.name);
    try testing.expectEqual(@as(u32, 0), n.table_oid);
    try testing.expectEqual(@as(u32, 23), n.type_oid);
    try testing.expectEqual(@as(i16, 4), n.typlen);
    try testing.expectEqual(@as(i32, -1), n.typmod);
    try testing.expectEqual(Format.text, n.format);
    const t = cols.next().?;
    try testing.expectEqualStrings("t", t.name);
    try testing.expectEqual(@as(u32, 16384), t.table_oid);
    try testing.expectEqual(@as(i16, 2), t.attnum);
    try testing.expectEqual(@as(u32, 25), t.type_oid);
    try testing.expectEqual(@as(i16, -1), t.typlen);
    try testing.expectEqual(Format.binary, t.format);
    try testing.expectEqual(@as(?Column, null), cols.next());

    // "42", NULL, "" (empty, not NULL).
    const row = (try decodeBytes(tmsg('D', "\x00\x03\x00\x00\x00\x0242\xff\xff\xff\xff\x00\x00\x00\x00"))).data_row;
    var vals = row.iterator();
    try testing.expectEqualStrings("42", vals.next().?.?);
    try testing.expectEqual(@as(?[]const u8, null), vals.next().?);
    try testing.expectEqualStrings("", vals.next().?.?);
    try testing.expectEqual(@as(??[]const u8, null), vals.next());
}

test "error fields are found by code" {
    const e = (try decodeBytes(tmsg('E', "SERROR\x00C42P01\x00Mno such table\x00\x00"))).error_response;
    try testing.expectEqualStrings("42P01", e.get('C').?);
    try testing.expectEqualStrings("no such table", e.get('M').?);
    try testing.expectEqualStrings("ERROR", e.get('S').?);
    try testing.expectEqual(@as(?[]const u8, null), e.get('D'));
    // An empty field list (just the terminator) is well formed.
    try testing.expectEqual(@as(?[]const u8, null), (try decodeBytes(tmsg('N', "\x00"))).notice_response.get('M'));
}

test "malformed backend messages are refused, never read past" {
    const bad = [_][]const u8{
        tmsg('Z', "X"), // unknown transaction status
        tmsg('Z', "II"), // trailing byte
        tmsg('Z', ""), // missing status
        tmsg('R', "\x00\x00\x00\x04"), // authentication code 4 does not exist
        tmsg('R', "\x00\x00\x00\x00x"), // AuthenticationOk with a trailing byte
        tmsg('R', "\x00\x00\x00\x05sal"), // MD5 salt short
        tmsg('R', "\x00\x00\x00\x0a\x00"), // SASL with no mechanism
        tmsg('R', "\x00\x00\x00\x0aSCRAM"), // mechanism without NUL
        tmsg('K', "\x00\x00\x00\x01abc"), // cancel key below 4 bytes
        tmsg('K', &("\x00\x00\x00\x01".* ++ @as([257]u8, @splat('k')))), // cancel key above 256 bytes
        tmsg('D', "\x00\x01\x00\x00\x00\x09ab"), // value longer than the message
        tmsg('D', "\x00\x01\xff\xff\xff\xfe"), // length -2
        tmsg('D', "\x00\x02"), // two columns announced, none present
        tmsg('D', "\x00\x00x"), // trailing byte after zero columns
        tmsg('T', "\x00\x01col\x00"), // field without its fixed part
        tmsg('T', "\x00\x01c\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x02"), // format 2
        tmsg('E', "SERROR\x00"), // no terminating zero
        tmsg('E', "SERROR"), // field without NUL
        tmsg('E', "\x00x"), // bytes after the terminator
        tmsg('C', "SELECT"), // tag without NUL
        tmsg('v', "\x00\x00\x00\x00\xff\xff\xff\xff"), // 4 billion options announced
        tmsg('G', "\x02\x00\x01\x00\x00"), // overall format 2
        tmsg('G', "\x00\x00\x01\x00\x05"), // column format 5
        tmsg('t', "\x00\x02\x00\x00\x00\x17"), // two OIDs announced, one present
        tmsg('V', "\xff\xff\xff\xfd"), // function result length -3
        tmsg('A', "\x00\x00\x00\x07ch\x00"), // notification without payload
        tmsg('q', ""), // not a backend tag
    };
    for (bad) |b| {
        if (decodeBytes(b)) |v| {
            std.debug.print("accepted malformed {any}: {any}\n", .{ b, v });
            return error.TestAcceptedMalformed;
        } else |e| try testing.expect(e == error.MalformedMessage or e == error.UnknownMessage);
    }
}

test "every truncation of a valid message is refused, and arbitrary payloads never panic" {
    const valid = [_][]const u8{
        tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"),
        tmsg('R', "\x00\x00\x00\x05salt"),
        tmsg('T', "\x00\x01n\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x17\x00\x04\xff\xff\xff\xff\x00\x00"),
        tmsg('D', "\x00\x03\x00\x00\x00\x0242\xff\xff\xff\xff\x00\x00\x00\x00"),
        tmsg('E', "SERROR\x00C42P01\x00Mno such table\x00\x00"),
        tmsg('A', "\x00\x00\x00\x07ch\x00hi!\x00"),
        tmsg('v', "\x00\x00\x00\x00\x00\x00\x00\x01_pq_.unknown\x00"),
        tmsg('K', "\x00\x00\x30\x39abcd"),
        tmsg('S', "a\x00b\x00"),
        tmsg('t', "\x00\x01\x00\x00\x00\x17"),
        tmsg('G', "\x00\x00\x01\x00\x00"),
    };
    for (valid) |v| {
        const tag = v[0];
        const payload = v[frame.header_len..];
        _ = try decode(.{ .tag = tag, .payload = payload });
        // None of these ends in a field that may be empty, so every proper
        // prefix of the payload must be refused.
        for (0..payload.len) |cut| {
            if (decode(.{ .tag = tag, .payload = payload[0..cut] })) |_| {
                std.debug.print("accepted a {c} payload cut at {d} of {d}\n", .{ tag, cut, payload.len });
                return error.TestAcceptedTruncation;
            } else |_| {}
        }
    }
    // Random payloads under every backend tag: errors are fine, a panic fails the test.
    var prng = std.Random.DefaultPrng.init(0x7069_6e67);
    const rand = prng.random();
    var buf: [64]u8 = undefined;
    const tags = "RK23CdcGHWDIEVvnNAtS1sZT";
    var decoded_count: usize = 0;
    for (0..20_000) |_| {
        const len = rand.uintLessThan(usize, buf.len + 1);
        rand.bytes(buf[0..len]);
        // Bias towards small counts and lengths so the parsers get past their first field.
        if (len > 2 and rand.boolean()) buf[0] = 0;
        if (len > 3 and rand.boolean()) buf[1] = rand.uintLessThan(u8, 4);
        if (len > 8 and rand.boolean()) @memset(buf[2..5], 0);
        const decoded = decode(.{ .tag = tags[rand.uintLessThan(usize, tags.len)], .payload = buf[0..len] }) catch continue;
        decoded_count += 1;
        // A decoded value's iterators must walk without fault.
        switch (decoded) {
            .data_row => |d| {
                var it = d.iterator();
                while (it.next()) |_| {}
            },
            .row_description => |d| {
                var it = d.iterator();
                while (it.next()) |_| {}
            },
            .error_response, .notice_response => |f| {
                var it = f.iterator();
                while (it.next()) |_| {}
            },
            .authentication => |a| switch (a) {
                .sasl => |l| {
                    var it = l.iterator();
                    while (it.next()) |_| {}
                },
                else => {},
            },
            .negotiate_protocol_version => |n| {
                var it = n.unrecognized.iterator();
                while (it.next()) |_| {}
            },
            .copy_in_response, .copy_out_response, .copy_both_response => |c| {
                var i: u16 = 0;
                while (i < c.count) : (i += 1) _ = c.columnFormat(i);
            },
            else => {},
        }
    }
    // The loop must actually reach the iterators, not only the error paths.
    try testing.expect(decoded_count > 1000);
}

test "every NUL-terminated string an encoder takes is refused with an embedded NUL" {
    var buf: [256]u8 = undefined;
    const bad = "a\x00b";
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeStartup, .{ ProtocolVersion.v3_0, &[_]StartupParam{ .{ .name = "user", .value = "u" }, .{ .name = bad, .value = "x" } } }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeParse, .{ bad, "select 1", &[_]u32{} }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeParse, .{ "s", bad, &[_]u32{} }));
    try testing.expectError(error.EmbeddedNul, bindLen(bad, "s", &.{}, &.{}, &.{}));
    try testing.expectError(error.EmbeddedNul, bindLen("p", bad, &.{}, &.{}, &.{}));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeDescribe, .{ Target.statement, bad }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeClose, .{ Target.portal, bad }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeExecute, .{ bad, @as(u32, 0) }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writePassword, .{bad}));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeSaslInitialResponse, .{ bad, null }));
    try testing.expectError(error.EmbeddedNul, encodeOne(&buf, writeCopyFail, .{bad}));
}

test "the count fields hold at most 65535 entries; Execute's row limit is an Int32" {
    // Parse: Int16 number of parameter data types.
    const types = try testing.allocator.alloc(u32, 65536);
    defer testing.allocator.free(types);
    @memset(types, 0);
    var tiny: [8]u8 = undefined;
    try testing.expectError(error.TooLarge, encodeOne(&tiny, writeParse, .{ "", "", types }));

    // Bind: Int16 counts for the parameter formats, the parameters and the result formats.
    const params = try testing.allocator.alloc(?[]const u8, 65536);
    defer testing.allocator.free(params);
    @memset(params, null);
    const formats: [65536]Format = @splat(.text);
    try testing.expectError(error.TooLarge, bindLen("", "", &.{}, params, &.{}));
    try testing.expectError(error.TooLarge, bindLen("", "", &formats, &.{}, &.{}));
    try testing.expectError(error.TooLarge, bindLen("", "", &.{}, &.{}, &formats));
    // 65535 is the largest count the field can say: portal NUL, statement NUL,
    // Int16 + Int16 + Int16 counts, and one Int32 length (-1, NULL) per parameter.
    try testing.expectEqual(@as(usize, 1 + 1 + 2 + 2 + 2 + 4 * 65535), try bindLen("", "", &.{}, params[0..65535], &.{}));
    try testing.expectEqual(@as(usize, 1 + 1 + 2 + 2 + 2 + 2 * 65535), try bindLen("", "", &.{}, &.{}, formats[0..65535]));

    // Execute: Int32 maximum number of rows; the largest Int32 is fine.
    var buf: [32]u8 = undefined;
    try testing.expectEqualSlices(u8, tmsg('E', "\x00\x7f\xff\xff\xff"), try encodeOne(&buf, writeExecute, .{ "", @as(u32, 0x7fff_ffff) }));
}

test "backend decoding: authentication codes, long cancel keys, binary overall format, function result bounds" {
    // Protocol documentation: 2 Kerberos, 7 GSS, 8 GSS continue, 9 SSPI.
    try testing.expectEqual(Backend{ .authentication = .kerberos_v5 }, try decodeBytes(tmsg('R', "\x00\x00\x00\x02")));
    try testing.expectEqual(Backend{ .authentication = .gss }, try decodeBytes(tmsg('R', "\x00\x00\x00\x07")));
    try testing.expectEqualStrings("tok", (try decodeBytes(tmsg('R', "\x00\x00\x00\x08tok"))).authentication.gss_continue);
    try testing.expectEqual(Backend{ .authentication = .sspi }, try decodeBytes(tmsg('R', "\x00\x00\x00\x09")));

    // Protocol 3.2: a cancel key of up to 256 bytes.
    const key256 = tmsg('K', &("\x00\x00\x00\x01".* ++ @as([256]u8, @splat('k'))));
    try testing.expectEqual(@as(usize, 256), (try decodeBytes(key256)).backend_key_data.key.len);

    // CopyInResponse: Int8 overall format, 1 = binary (and the column formats follow).
    const copy = (try decodeBytes(tmsg('G', "\x01\x00\x01\x00\x01"))).copy_in_response;
    try testing.expectEqual(Format.binary, copy.format);
    try testing.expectEqual(Format.binary, copy.columnFormat(0));

    // FunctionCallResponse: the length is -1 (NULL) or non-negative; -2 is neither.
    try testing.expectError(error.MalformedMessage, decodeBytes(tmsg('V', "\xff\xff\xff\xfe")));
}

test "the validated string lists and field lists hold exactly their entries" {
    // The mechanisms offered: each one NUL-terminated, the list's own terminator not part of it.
    const sasl = (try decodeBytes(tmsg('R', "\x00\x00\x00\x0aSCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"))).authentication.sasl;
    try testing.expectEqualStrings("SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00", sasl.bytes);
    try testing.expectEqual(@as(usize, 2), sasl.count);
    // The fields of an error: (code, string) pairs, the terminating zero byte not part of them.
    const e = (try decodeBytes(tmsg('E', "SERROR\x00C42P01\x00\x00"))).error_response;
    try testing.expectEqualStrings("SERROR\x00C42P01\x00", e.bytes);
    try testing.expectEqual(@as(usize, 0), (try decodeBytes(tmsg('N', "\x00"))).notice_response.bytes.len);
}
