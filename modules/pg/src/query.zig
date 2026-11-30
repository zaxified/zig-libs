// SPDX-License-Identifier: MIT

//! Query results, sans I/O: `Collector` takes the backend messages of one
//! request cycle (up to ReadyForQuery) and builds `Result`s from them, with
//! libpq's rules (pqParseInput3): which message opens a result, which
//! completes it, and what a result of each kind holds.
//!
//! A `Result` is libpq's PGresult: a status, the column descriptions, the
//! rows as bytes (text or binary, as the server sent them; typed decoding is
//! the `pgtypes` module's), the command tag, and for an error every field
//! the server sent. It owns one allocation for its bytes.

const std = @import("std");
const wire = @import("wire.zig");

const Allocator = std.mem.Allocator;

/// libpq's ExecStatusType, for what this module produces.
pub const Status = enum {
    empty_query,
    command_ok,
    tuples_ok,
    copy_out,
    copy_in,
    copy_both,
    fatal_error,
};

pub const Field = struct {
    name: []const u8,
    /// The table's OID, 0 when the column is not a table column.
    table_oid: u32,
    /// The column's attribute number in that table, 0 otherwise.
    column: i16,
    type_oid: u32,
    /// pg_type.typlen: negative for variable-length types.
    type_size: i16,
    type_modifier: i32,
    format: wire.Format,
};

pub const ErrorField = struct { code: u8, value: []const u8 };

/// The command tag, as libpq keeps it: at most 63 bytes (CMDSTATUS_LEN).
pub const max_command_status_len = 63;

pub const Result = struct {
    gpa: Allocator,
    status: Status,
    fields: []Field = &.{},
    /// Describe of a statement: its parameters' type OIDs.
    param_types: []u32 = &.{},
    /// One per row and column, row-major; null is SQL NULL.
    cells: []?[]const u8 = &.{},
    ntuples: usize = 0,
    command_status: []const u8 = "",
    /// An error's (or a notice's) fields, in the server's order.
    error_fields: []ErrorField = &.{},
    /// COPY responses: the overall format and one per column.
    copy_format: wire.Format = .text,
    copy_column_formats: []wire.Format = &.{},
    /// Every byte the slices above point into.
    bytes: []u8 = &.{},

    pub fn deinit(r: *Result) void {
        const gpa = r.gpa;
        gpa.free(r.fields);
        gpa.free(r.param_types);
        gpa.free(r.cells);
        gpa.free(r.error_fields);
        gpa.free(r.copy_column_formats);
        gpa.free(r.bytes);
        r.* = undefined;
    }

    pub fn nfields(r: *const Result) usize {
        return r.fields.len;
    }

    /// PQgetvalue / PQgetisnull: null is SQL NULL.
    pub fn value(r: *const Result, row: usize, col: usize) ?[]const u8 {
        return r.cells[row * r.fields.len + col];
    }

    pub fn isNull(r: *const Result, row: usize, col: usize) bool {
        return r.value(row, col) == null;
    }

    /// PQfnumber: the column called `name`. Unquoted letters are folded to
    /// lower case, `"…"` keeps its case and `""` inside it is one quote, as
    /// libpq reads the name; -1 when there is none.
    pub fn fieldNumber(r: *const Result, name: []const u8) ?usize {
        if (name.len == 0) return null;
        var buf: [256]u8 = undefined;
        if (name.len > buf.len) return null;
        var n: usize = 0;
        var in_quotes = false;
        var i: usize = 0;
        while (i < name.len) : (i += 1) {
            const ch = name[i];
            if (in_quotes) {
                if (ch == '"') {
                    if (i + 1 < name.len and name[i + 1] == '"') {
                        buf[n] = '"';
                        n += 1;
                        i += 1;
                    } else in_quotes = false;
                } else {
                    buf[n] = ch;
                    n += 1;
                }
            } else if (ch == '"') {
                in_quotes = true;
            } else {
                buf[n] = std.ascii.toLower(ch);
                n += 1;
            }
        }
        // libpq first tries the name as given when it has nothing to fold.
        for (r.fields, 0..) |f, k| if (std.mem.eql(u8, f.name, name)) {
            if (isAllLower(name)) return k;
        };
        for (r.fields, 0..) |f, k| if (std.mem.eql(u8, f.name, buf[0..n])) return k;
        return null;
    }

    /// PQcmdTuples: the row count of the command tag, "" when the command
    /// reports none (or the tag cannot be read).
    pub fn commandTuples(r: *const Result) []const u8 {
        const s = r.command_status;
        var p: []const u8 = undefined;
        if (std.mem.startsWith(u8, s, "INSERT ")) {
            const rest = s[7..];
            const sp = std.mem.indexOfScalar(u8, rest, ' ') orelse return "";
            p = rest[sp + 1 ..];
        } else if (std.mem.startsWith(u8, s, "SELECT ") or std.mem.startsWith(u8, s, "DELETE ") or std.mem.startsWith(u8, s, "UPDATE ")) {
            p = s[7..];
        } else if (std.mem.startsWith(u8, s, "FETCH ") or std.mem.startsWith(u8, s, "MERGE ")) {
            p = s[6..];
        } else if (std.mem.startsWith(u8, s, "MOVE ") or std.mem.startsWith(u8, s, "COPY ")) {
            p = s[5..];
        } else return "";
        if (p.len == 0) return "";
        for (p) |ch| if (!std.ascii.isDigit(ch)) return "";
        return p;
    }

    /// PQoidValue: the OID of an INSERT of one row into a table with OIDs,
    /// else 0 (InvalidOid).
    pub fn oidValue(r: *const Result) u32 {
        const s = r.command_status;
        if (!std.mem.startsWith(u8, s, "INSERT ") or s.len < 8 or !std.ascii.isDigit(s[7])) return 0;
        var end: usize = 7;
        while (end < s.len and std.ascii.isDigit(s[end])) end += 1;
        if (end < s.len and s[end] != ' ') return 0;
        // strtoul: an overflow saturates at ULONG_MAX, then truncates to Oid.
        const v = std.fmt.parseInt(u64, s[7..end], 10) catch std.math.maxInt(u64);
        return @truncate(v);
    }

    /// PQresultErrorField: the first field with this code.
    pub fn errorField(r: *const Result, code: u8) ?[]const u8 {
        for (r.error_fields) |f| if (f.code == code) return f.value;
        return null;
    }
};

fn isAllLower(name: []const u8) bool {
    for (name) |ch| if (ch == '"' or ch != std.ascii.toLower(ch)) return false;
    return true;
}

/// What a request cycle was, which decides what some messages mean.
pub const Kind = enum {
    /// Query (simple protocol): any number of statements.
    simple,
    /// Parse/Bind/Describe portal/Execute/Sync (PQexecParams, PQexecPrepared).
    extended,
    /// Parse/Sync (PQprepare): ParseComplete is the result.
    prepare,
    /// Describe/Sync (PQdescribePrepared, PQdescribePortal).
    describe,
    /// Close/Sync (PQclosePrepared, PQclosePortal): CloseComplete is the result.
    close,
};

pub const Error = Allocator.Error || error{
    /// A message that does not belong in a query cycle here (a DataRow
    /// without a RowDescription, a second ParameterDescription, …).
    ProtocolViolation,
};

/// A result being built: offsets into `bytes`, turned into slices by `finish`.
const Builder = struct {
    status: Status,
    bytes: std.ArrayList(u8) = .empty,
    fields: std.ArrayList(struct { name_off: u32, name_len: u32, f: Field }) = .empty,
    param_types: std.ArrayList(u32) = .empty,
    cells: std.ArrayList(struct { off: u32, len: i32 }) = .empty,
    ntuples: usize = 0,
    cmd_off: u32 = 0,
    cmd_len: u32 = 0,
    errors: std.ArrayList(struct { code: u8, off: u32, len: u32 }) = .empty,
    copy_format: wire.Format = .text,
    copy_formats: std.ArrayList(wire.Format) = .empty,

    fn deinit(b: *Builder, gpa: Allocator) void {
        b.bytes.deinit(gpa);
        b.fields.deinit(gpa);
        b.param_types.deinit(gpa);
        b.cells.deinit(gpa);
        b.errors.deinit(gpa);
        b.copy_formats.deinit(gpa);
    }

    fn put(b: *Builder, gpa: Allocator, s: []const u8) Error!u32 {
        if (b.bytes.items.len + s.len > std.math.maxInt(u32)) return error.OutOfMemory;
        const off: u32 = @intCast(b.bytes.items.len);
        try b.bytes.appendSlice(gpa, s);
        return off;
    }

    fn setFields(b: *Builder, gpa: Allocator, rd: wire.RowDescription) Error!void {
        b.fields.clearRetainingCapacity();
        try b.fields.ensureTotalCapacity(gpa, rd.count);
        var it = rd.iterator();
        while (it.next()) |c| {
            const off = try b.put(gpa, c.name);
            b.fields.appendAssumeCapacity(.{ .name_off = off, .name_len = @intCast(c.name.len), .f = .{
                .name = "",
                .table_oid = c.table_oid,
                .column = c.attnum,
                .type_oid = c.type_oid,
                .type_size = c.typlen,
                .type_modifier = c.typmod,
                .format = c.format,
            } });
        }
    }

    fn addRow(b: *Builder, gpa: Allocator, row: wire.DataRow) Error!void {
        if (row.count != b.fields.items.len) return error.ProtocolViolation;
        try b.cells.ensureUnusedCapacity(gpa, row.count);
        var it = row.iterator();
        while (it.next()) |v| {
            if (v) |bytes| {
                const off = try b.put(gpa, bytes);
                b.cells.appendAssumeCapacity(.{ .off = off, .len = @intCast(bytes.len) });
            } else b.cells.appendAssumeCapacity(.{ .off = 0, .len = -1 });
        }
        b.ntuples += 1;
    }

    fn setCommand(b: *Builder, gpa: Allocator, tag: []const u8) Error!void {
        const t = tag[0..@min(tag.len, max_command_status_len)];
        b.cmd_off = try b.put(gpa, t);
        b.cmd_len = @intCast(t.len);
    }

    fn setErrors(b: *Builder, gpa: Allocator, fields: wire.Fields) Error!void {
        var it = fields.iterator();
        while (it.next()) |f| {
            const off = try b.put(gpa, f.value);
            try b.errors.append(gpa, .{ .code = f.code, .off = off, .len = @intCast(f.value.len) });
        }
    }

    /// The finished Result; `b` is consumed (its lists freed or moved).
    fn finish(b: *Builder, gpa: Allocator) Error!Result {
        defer b.deinit(gpa);
        var r: Result = .{ .gpa = gpa, .status = b.status, .ntuples = b.ntuples, .copy_format = b.copy_format };
        errdefer r.deinit();
        r.bytes = try b.bytes.toOwnedSlice(gpa);
        r.fields = try gpa.alloc(Field, b.fields.items.len);
        for (r.fields, b.fields.items) |*f, src| {
            f.* = src.f;
            f.name = r.bytes[src.name_off..][0..src.name_len];
        }
        r.param_types = try b.param_types.toOwnedSlice(gpa);
        r.cells = try gpa.alloc(?[]const u8, b.cells.items.len);
        for (r.cells, b.cells.items) |*c, src| c.* = if (src.len < 0) null else r.bytes[src.off..][0..@intCast(src.len)];
        r.command_status = r.bytes[b.cmd_off..][0..b.cmd_len];
        r.error_fields = try gpa.alloc(ErrorField, b.errors.items.len);
        for (r.error_fields, b.errors.items) |*e, src| e.* = .{ .code = src.code, .value = r.bytes[src.off..][0..src.len] };
        r.copy_column_formats = try b.copy_formats.toOwnedSlice(gpa);
        return r;
    }
};

/// libpq's result for a connection lost in the middle of a request
/// (pqSaveErrorResult over its own message): `.fatal_error` with no server
/// fields, whatever the server said before it closed.
pub fn connectionLost(gpa: Allocator) Result {
    return .{ .gpa = gpa, .status = .fatal_error };
}

/// A notice (NoticeResponse) as a Result of the notice's fields, for a
/// caller's hook (libpq's notice receiver gets a PGRES_NONFATAL_ERROR
/// result).
pub fn noticeFields(gpa: Allocator, fields: wire.Fields) Error!Result {
    var b: Builder = .{ .status = .command_ok };
    errdefer b.deinit(gpa);
    try b.setErrors(gpa, fields);
    return b.finish(gpa);
}

pub const Step = enum {
    /// Read on.
    more,
    /// A COPY response: the cycle pauses for the data transfer (the last
    /// result is the COPY's).
    copy,
    /// ReadyForQuery: the cycle is over.
    ready,
};

pub const Collector = struct {
    gpa: Allocator,
    kind: Kind,
    pending: ?Builder = null,
    results: std.ArrayList(Result) = .empty,
    /// An ErrorResponse came in this cycle: rows after it are ignored, as
    /// libpq ignores them (`error_result`).
    errored: bool = false,
    transaction_status: wire.TransactionStatus = .idle,

    pub fn init(gpa: Allocator, kind: Kind) Collector {
        return .{ .gpa = gpa, .kind = kind };
    }

    pub fn deinit(c: *Collector) void {
        if (c.pending) |*b| b.deinit(c.gpa);
        for (c.results.items) |*r| r.deinit();
        c.results.deinit(c.gpa);
        c.* = undefined;
    }

    /// The last result, owned by the caller (libpq's PQexec); the others
    /// are freed. Null when the cycle produced none.
    pub fn takeLast(c: *Collector) ?Result {
        const last = c.results.pop() orelse return null;
        for (c.results.items) |*r| r.deinit();
        c.results.clearRetainingCapacity();
        return last;
    }

    /// Every result, in order, owned by the caller.
    pub fn takeAll(c: *Collector) Allocator.Error![]Result {
        return c.results.toOwnedSlice(c.gpa);
    }

    fn open(c: *Collector, status: Status) *Builder {
        if (c.pending == null) c.pending = .{ .status = status };
        return &c.pending.?;
    }

    fn complete(c: *Collector) Error!void {
        if (c.pending == null) return;
        // Room first: on failure the builder stays pending, freed by deinit.
        try c.results.ensureUnusedCapacity(c.gpa, 1);
        var b = c.pending.?;
        c.pending = null;
        c.results.appendAssumeCapacity(try b.finish(c.gpa));
    }

    /// One backend message of the cycle. Notices, notifications and
    /// ParameterStatus are the caller's (they may come at any time).
    pub fn handle(c: *Collector, msg: wire.Backend) Error!Step {
        const gpa = c.gpa;
        switch (msg) {
            .command_complete => |tag| {
                const b = c.open(.command_ok);
                try b.setCommand(gpa, tag);
                try c.complete();
            },
            .error_response => |f| {
                // libpq drops what was being built (rows of a failed query).
                if (c.pending) |*p| p.deinit(gpa);
                c.pending = .{ .status = .fatal_error };
                c.errored = true;
                try c.pending.?.setErrors(gpa, f);
                try c.complete();
            },
            .empty_query_response => {
                _ = c.open(.empty_query);
                try c.complete();
            },
            .parse_complete => if (c.kind == .prepare) {
                _ = c.open(.command_ok);
                try c.complete();
            },
            .bind_complete => {},
            .close_complete => if (c.kind == .close) {
                _ = c.open(.command_ok);
                try c.complete();
            },
            .parameter_description => |pd| {
                const b = c.open(.command_ok);
                if (b.param_types.items.len != 0) return error.ProtocolViolation;
                try b.param_types.ensureTotalCapacity(gpa, pd.count);
                for (0..pd.count) |i| b.param_types.appendAssumeCapacity(std.mem.readInt(u32, pd.oids[4 * i ..][0..4], .big));
            },
            .row_description => |rd| {
                if (c.errored) return .more;
                if (c.kind == .describe) {
                    try c.open(.command_ok).setFields(gpa, rd);
                    try c.complete();
                } else {
                    // A RowDescription opens a new result.
                    try c.complete();
                    try c.open(.tuples_ok).setFields(gpa, rd);
                }
            },
            .no_data => if (c.kind == .describe) {
                _ = c.open(.command_ok);
                try c.complete();
            },
            .data_row => |row| {
                if (c.errored) return .more;
                const b = if (c.pending) |*p| p else return error.ProtocolViolation;
                if (b.status != .tuples_ok) return error.ProtocolViolation;
                try b.addRow(gpa, row);
            },
            .portal_suspended => try c.complete(),
            .copy_in_response, .copy_out_response, .copy_both_response => |cr| {
                try c.complete();
                const b = c.open(switch (msg) {
                    .copy_in_response => .copy_in,
                    .copy_out_response => .copy_out,
                    else => .copy_both,
                });
                b.copy_format = cr.format;
                try b.copy_formats.ensureTotalCapacity(gpa, cr.count);
                // libpq's getCopyStart: one column per format code, nameless
                // and untyped.
                try b.fields.ensureTotalCapacity(gpa, cr.count);
                for (0..cr.count) |i| {
                    const f = cr.columnFormat(@intCast(i));
                    b.copy_formats.appendAssumeCapacity(f);
                    b.fields.appendAssumeCapacity(.{ .name_off = 0, .name_len = 0, .f = .{ .name = "", .table_oid = 0, .column = 0, .type_oid = 0, .type_size = 0, .type_modifier = 0, .format = f } });
                }
                try c.complete();
                return .copy;
            },
            .ready_for_query => |t| {
                try c.complete();
                c.transaction_status = t;
                return .ready;
            },
            else => return error.ProtocolViolation,
        }
        return .more;
    }
};

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

fn tmsg(comptime tag: u8, comptime payload: []const u8) wire.Backend {
    const bytes = comptime blk: {
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, payload.len + 4, .big);
        break :blk [_]u8{tag} ++ len ++ payload[0..payload.len].*;
    };
    return wire.decode(.{ .tag = bytes[0], .payload = bytes[5..] }) catch unreachable;
}

/// RowDescription of one int4 column named `n` and one text column `t`.
const rd_two = "\x00\x02" ++ "n\x00" ++ "\x00\x00\x00\x00\x00\x00" ++ "\x00\x00\x00\x17" ++ "\x00\x04" ++ "\xff\xff\xff\xff" ++ "\x00\x00" ++
    "T\x00" ++ "\x00\x00\x40\x00\x00\x02" ++ "\x00\x00\x00\x19" ++ "\xff\xff" ++ "\xff\xff\xff\xff" ++ "\x00\x00";

test "simple query: rows, NULL, command tag; several statements give several results" {
    var c = Collector.init(testing.allocator, .simple);
    defer c.deinit();
    try testing.expectEqual(Step.more, try c.handle(tmsg('T', rd_two)));
    _ = try c.handle(tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"));
    _ = try c.handle(tmsg('D', "\x00\x02\x00\x00\x00\x012\x00\x00\x00\x00"));
    _ = try c.handle(tmsg('C', "SELECT 2\x00"));
    _ = try c.handle(tmsg('C', "SET\x00"));
    try testing.expectEqual(Step.ready, try c.handle(tmsg('Z', "T")));
    try testing.expectEqual(wire.TransactionStatus.in_transaction, c.transaction_status);
    const all = try c.takeAll();
    defer {
        for (all) |*r| r.deinit();
        testing.allocator.free(all);
    }
    try testing.expectEqual(@as(usize, 2), all.len);
    const r = all[0];
    try testing.expectEqual(Status.tuples_ok, r.status);
    try testing.expectEqual(@as(usize, 2), r.ntuples);
    try testing.expectEqualStrings("n", r.fields[0].name);
    try testing.expectEqual(@as(u32, 23), r.fields[0].type_oid);
    try testing.expectEqual(@as(u32, 0x4000), r.fields[1].table_oid);
    try testing.expectEqual(@as(i16, 2), r.fields[1].column);
    try testing.expectEqualStrings("1", r.value(0, 0).?);
    try testing.expect(r.isNull(0, 1));
    try testing.expectEqualStrings("", r.value(1, 1).?);
    try testing.expectEqualStrings("2", r.commandTuples());
    try testing.expectEqual(Status.command_ok, all[1].status);
    try testing.expectEqualStrings("SET", all[1].command_status);
    try testing.expectEqualStrings("", all[1].commandTuples());
}

test "an error drops the rows being built and is the last result" {
    var c = Collector.init(testing.allocator, .simple);
    defer c.deinit();
    _ = try c.handle(tmsg('C', "CREATE TABLE\x00"));
    _ = try c.handle(tmsg('T', rd_two));
    _ = try c.handle(tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"));
    _ = try c.handle(tmsg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00"));
    _ = try c.handle(tmsg('Z', "E"));
    var r = c.takeLast().?;
    defer r.deinit();
    try testing.expectEqual(Status.fatal_error, r.status);
    try testing.expectEqualStrings("22012", r.errorField('C').?);
    try testing.expectEqualStrings("division by zero", r.errorField('M').?);
    try testing.expect(r.errorField('D') == null);
    try testing.expectEqual(@as(usize, 0), r.ntuples);
}

test "empty query, prepare, describe, close: the result each message makes" {
    {
        var c = Collector.init(testing.allocator, .simple);
        defer c.deinit();
        _ = try c.handle(tmsg('I', ""));
        _ = try c.handle(tmsg('Z', "I"));
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqual(Status.empty_query, r.status);
    }
    {
        var c = Collector.init(testing.allocator, .prepare);
        defer c.deinit();
        _ = try c.handle(tmsg('1', ""));
        _ = try c.handle(tmsg('Z', "I"));
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqual(Status.command_ok, r.status);
    }
    {
        // Describe statement: parameters, then the columns, in one result.
        var c = Collector.init(testing.allocator, .describe);
        defer c.deinit();
        _ = try c.handle(tmsg('t', "\x00\x02\x00\x00\x00\x17\x00\x00\x00\x19"));
        _ = try c.handle(tmsg('T', rd_two));
        _ = try c.handle(tmsg('Z', "I"));
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqual(Status.command_ok, r.status);
        try testing.expectEqualSlices(u32, &.{ 23, 25 }, r.param_types);
        try testing.expectEqual(@as(usize, 2), r.nfields());
    }
    {
        var c = Collector.init(testing.allocator, .describe);
        defer c.deinit();
        _ = try c.handle(tmsg('t', "\x00\x00"));
        _ = try c.handle(tmsg('n', ""));
        _ = try c.handle(tmsg('Z', "I"));
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqual(@as(usize, 0), r.nfields());
    }
    {
        var c = Collector.init(testing.allocator, .close);
        defer c.deinit();
        _ = try c.handle(tmsg('3', ""));
        _ = try c.handle(tmsg('Z', "I"));
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqual(Status.command_ok, r.status);
    }
    {
        // Extended: ParseComplete and BindComplete make no result of their own.
        var c = Collector.init(testing.allocator, .extended);
        defer c.deinit();
        _ = try c.handle(tmsg('1', ""));
        _ = try c.handle(tmsg('2', ""));
        _ = try c.handle(tmsg('n', ""));
        _ = try c.handle(tmsg('C', "INSERT 0 3\x00"));
        _ = try c.handle(tmsg('Z', "I"));
        try testing.expectEqual(@as(usize, 1), c.results.items.len);
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqual(Status.command_ok, r.status);
        try testing.expectEqualStrings("3", r.commandTuples());
        try testing.expectEqual(@as(u32, 0), r.oidValue());
    }
}

test "protocol violations: a row without a description, a row of the wrong width" {
    var c = Collector.init(testing.allocator, .simple);
    defer c.deinit();
    try testing.expectError(error.ProtocolViolation, c.handle(tmsg('D', "\x00\x00")));
    _ = try c.handle(tmsg('T', rd_two));
    try testing.expectError(error.ProtocolViolation, c.handle(tmsg('D', "\x00\x01\xff\xff\xff\xff")));
    try testing.expectError(error.ProtocolViolation, c.handle(tmsg('K', "\x00\x00\x00\x01abcd")));
}

test "COPY responses pause the cycle with a result of their kind" {
    var c = Collector.init(testing.allocator, .simple);
    defer c.deinit();
    try testing.expectEqual(Step.copy, try c.handle(tmsg('H', "\x00\x00\x02\x00\x00\x00\x01")));
    var r = c.takeLast().?;
    defer r.deinit();
    try testing.expectEqual(Status.copy_out, r.status);
    try testing.expectEqualSlices(wire.Format, &.{ .text, .binary }, r.copy_column_formats);
}

test "commandTuples and oidValue read the tag as libpq does" {
    const Case = struct { tag: []const u8, tuples: []const u8, oid: u32 };
    for ([_]Case{
        .{ .tag = "INSERT 0 1", .tuples = "1", .oid = 0 },
        .{ .tag = "INSERT 12345 1", .tuples = "1", .oid = 12345 },
        .{ .tag = "INSERT 1", .tuples = "", .oid = 1 },
        .{ .tag = "UPDATE 10", .tuples = "10", .oid = 0 },
        .{ .tag = "DELETE 0", .tuples = "0", .oid = 0 },
        .{ .tag = "SELECT 7", .tuples = "7", .oid = 0 },
        .{ .tag = "MERGE 2", .tuples = "2", .oid = 0 },
        .{ .tag = "FETCH 3", .tuples = "3", .oid = 0 },
        .{ .tag = "MOVE 4", .tuples = "4", .oid = 0 },
        .{ .tag = "COPY 5", .tuples = "5", .oid = 0 },
        .{ .tag = "COPY 5x", .tuples = "", .oid = 0 },
        .{ .tag = "SELECT ", .tuples = "", .oid = 0 },
        .{ .tag = "CREATE TABLE", .tuples = "", .oid = 0 },
        .{ .tag = "INSERT x 1", .tuples = "1", .oid = 0 },
        .{ .tag = "INSERT 99999999999 1", .tuples = "1", .oid = @truncate(@as(u64, 99999999999)) },
        // strtoul stops at the x: not followed by a space, so no OID.
        .{ .tag = "INSERT 12x 1", .tuples = "1", .oid = 0 },
    }) |case| {
        const r: Result = .{ .gpa = testing.allocator, .status = .command_ok, .command_status = case.tag };
        try testing.expectEqualStrings(case.tuples, r.commandTuples());
        try testing.expectEqual(case.oid, r.oidValue());
    }
}

test "fieldNumber folds unquoted names, keeps quoted ones" {
    var fields = [_]Field{
        .{ .name = "abc", .table_oid = 0, .column = 0, .type_oid = 0, .type_size = 0, .type_modifier = 0, .format = .text },
        .{ .name = "Mixed", .table_oid = 0, .column = 0, .type_oid = 0, .type_size = 0, .type_modifier = 0, .format = .text },
        .{ .name = "a\"b", .table_oid = 0, .column = 0, .type_oid = 0, .type_size = 0, .type_modifier = 0, .format = .text },
    };
    const r: Result = .{ .gpa = testing.allocator, .status = .tuples_ok, .fields = &fields };
    try testing.expectEqual(@as(?usize, 0), r.fieldNumber("abc"));
    try testing.expectEqual(@as(?usize, 0), r.fieldNumber("ABC"));
    try testing.expectEqual(@as(?usize, null), r.fieldNumber("Mixed"));
    try testing.expectEqual(@as(?usize, 1), r.fieldNumber("\"Mixed\""));
    try testing.expectEqual(@as(?usize, 2), r.fieldNumber("\"a\"\"b\""));
    try testing.expectEqual(@as(?usize, null), r.fieldNumber(""));
}

test "allocation failure while collecting leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: Allocator) !void {
            var c = Collector.init(gpa, .simple);
            defer c.deinit();
            _ = try c.handle(tmsg('T', rd_two));
            _ = try c.handle(tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"));
            _ = try c.handle(tmsg('C', "SELECT 1\x00"));
            _ = try c.handle(tmsg('E', "SERROR\x00C42601\x00Msyntax\x00\x00"));
            _ = try c.handle(tmsg('Z', "I"));
            var r = c.takeLast().?;
            r.deinit();
        }
    }.f, .{});
}

test "only the request's own completion message makes a result; the tag is cut at 63 bytes" {
    {
        // A CloseComplete in an extended cycle (as a pipeline sends it) makes none.
        var c = Collector.init(testing.allocator, .extended);
        defer c.deinit();
        _ = try c.handle(tmsg('3', ""));
        _ = try c.handle(tmsg('C', "SELECT 0\x00"));
        _ = try c.handle(tmsg('Z', "I"));
        try testing.expectEqual(@as(usize, 1), c.results.items.len);
    }
    {
        var c = Collector.init(testing.allocator, .simple);
        defer c.deinit();
        const long: [70]u8 = @splat('A');
        _ = try c.handle(tmsg('C', &long ++ "\x00"));
        _ = try c.handle(tmsg('Z', "I"));
        var r = c.takeLast().?;
        defer r.deinit();
        try testing.expectEqualStrings(long[0..63], r.command_status);
    }
}

test "describe: a second ParameterDescription, a DataRow are protocol violations" {
    {
        var c = Collector.init(testing.allocator, .describe);
        defer c.deinit();
        _ = try c.handle(tmsg('t', "\x00\x01\x00\x00\x00\x17"));
        try testing.expectError(error.ProtocolViolation, c.handle(tmsg('t', "\x00\x01\x00\x00\x00\x17")));
    }
    {
        var c = Collector.init(testing.allocator, .describe);
        defer c.deinit();
        _ = try c.handle(tmsg('t', "\x00\x00"));
        try testing.expectError(error.ProtocolViolation, c.handle(tmsg('D', "\x00\x00")));
    }
}

test "after an error, a RowDescription and rows are ignored; the error stays the last result" {
    var c = Collector.init(testing.allocator, .simple);
    defer c.deinit();
    _ = try c.handle(tmsg('E', "SERROR\x00C42601\x00Msyntax\x00\x00"));
    _ = try c.handle(tmsg('T', rd_two));
    _ = try c.handle(tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"));
    _ = try c.handle(tmsg('Z', "I"));
    var r = c.takeLast().?;
    defer r.deinit();
    try testing.expectEqual(Status.fatal_error, r.status);
}
