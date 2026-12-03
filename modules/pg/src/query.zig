// SPDX-License-Identifier: MIT

//! Query results, sans I/O: `Machine` takes the backend messages of the
//! commands sent (one at a time, or queued in pipeline mode) and builds
//! `Result`s from them, with libpq's rules (pqParseInput3, PQgetResult):
//! which message opens a result, which completes it, what a result of each
//! kind holds, and where a command's results end.
//!
//! A `Result` is libpq's PGresult: a status, the column descriptions, the
//! rows as bytes (text or binary, as the server sent them; typed decoding is
//! the `pgtypes` module's), the command tag, and for an error every field
//! the server sent. It owns one allocation for its bytes.

const std = @import("std");
const wire = @import("wire.zig");
const message = @import("message.zig");
const trace = @import("trace.zig");

const Allocator = std.mem.Allocator;

/// libpq's ExecStatusType, for what this module produces.
pub const Status = enum {
    empty_query,
    command_ok,
    tuples_ok,
    copy_out,
    copy_in,
    copy_both,
    /// A notice (the notice handler's result).
    nonfatal_error,
    fatal_error,
    /// Pipeline mode: the sync point was reached.
    pipeline_sync,
    /// Pipeline mode: the command was skipped after an earlier error.
    pipeline_aborted,
    /// Single-row mode (PQsetSingleRowMode): one row of the result.
    single_tuple,
    /// Chunked mode (PQsetChunkedRowsMode): up to the chunk size of rows.
    tuples_chunk,

    /// libpq's PQresStatus name.
    pub fn name(s: Status) []const u8 {
        return switch (s) {
            .empty_query => "PGRES_EMPTY_QUERY",
            .command_ok => "PGRES_COMMAND_OK",
            .tuples_ok => "PGRES_TUPLES_OK",
            .copy_out => "PGRES_COPY_OUT",
            .copy_in => "PGRES_COPY_IN",
            .copy_both => "PGRES_COPY_BOTH",
            .nonfatal_error => "PGRES_NONFATAL_ERROR",
            .fatal_error => "PGRES_FATAL_ERROR",
            .pipeline_sync => "PGRES_PIPELINE_SYNC",
            .pipeline_aborted => "PGRES_PIPELINE_ABORTED",
            .single_tuple => "PGRES_SINGLE_TUPLE",
            .tuples_chunk => "PGRES_TUPLES_CHUNK",
        };
    }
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
    /// PQresultErrorMessage: an error's or notice's text, formatted with the
    /// connection's settings when it arrived ("" for other results). Owned.
    error_message: []u8 = &.{},
    /// The query an error's statement position refers to (libpq's
    /// errQuery), owned.
    error_query: ?[]u8 = null,
    /// How the error cursor lays out the query (the connection's
    /// client_encoding when the result arrived).
    display: message.Display = .{},

    pub fn deinit(r: *Result) void {
        const gpa = r.gpa;
        gpa.free(r.error_message);
        if (r.error_query) |q| gpa.free(q);
        gpa.free(r.fields);
        gpa.free(r.param_types);
        gpa.free(r.cells);
        gpa.free(r.error_fields);
        gpa.free(r.copy_column_formats);
        gpa.free(r.bytes);
        r.* = undefined;
    }

    /// The bytes this result holds (PQresultMemorySize): the struct and
    /// every block `deinit` frees. As libpq's, it counts what was
    /// allocated, not the allocator's own overhead.
    pub fn memorySize(r: *const Result) usize {
        return @sizeOf(Result) +
            r.error_message.len +
            (if (r.error_query) |q| q.len else 0) +
            r.fields.len * @sizeOf(Field) +
            r.param_types.len * @sizeOf(u32) +
            r.cells.len * @sizeOf(?[]const u8) +
            r.error_fields.len * @sizeOf(ErrorField) +
            r.copy_column_formats.len * @sizeOf(wire.Format) +
            r.bytes.len;
    }

    /// A deep copy owned by `gpa` (PQcopyResult with every part: columns,
    /// rows, the error and the tag). Every string the result points at is
    /// copied into one block, so a result put together by hand clones too.
    pub fn clone(r: *const Result, gpa: Allocator) Allocator.Error!Result {
        var total: usize = r.command_status.len;
        for (r.fields) |f| total += f.name.len;
        for (r.cells) |cell| if (cell) |v| {
            total += v.len;
        };
        for (r.error_fields) |e| total += e.value.len;
        var c: Result = .{ .gpa = gpa, .status = r.status, .ntuples = r.ntuples, .copy_format = r.copy_format, .display = r.display };
        errdefer c.deinit();
        c.bytes = try gpa.alloc(u8, total);
        var at: usize = 0;
        const put = struct {
            fn put(bytes: []u8, pos: *usize, s: []const u8) []const u8 {
                const d = bytes[pos.*..][0..s.len];
                @memcpy(d, s);
                pos.* += s.len;
                return d;
            }
        }.put;
        c.command_status = put(c.bytes, &at, r.command_status);
        c.fields = try gpa.dupe(Field, r.fields);
        for (c.fields) |*f| f.name = put(c.bytes, &at, f.name);
        c.param_types = try gpa.dupe(u32, r.param_types);
        c.cells = try gpa.dupe(?[]const u8, r.cells);
        for (c.cells) |*cell| if (cell.*) |v| {
            cell.* = put(c.bytes, &at, v);
        };
        c.error_fields = try gpa.dupe(ErrorField, r.error_fields);
        for (c.error_fields) |*e| e.value = put(c.bytes, &at, e.value);
        c.copy_column_formats = try gpa.dupe(wire.Format, r.copy_column_formats);
        c.error_message = try gpa.dupe(u8, r.error_message);
        if (r.error_query) |q| c.error_query = try gpa.dupe(u8, q);
        std.debug.assert(at == total);
        return c;
    }

    /// A command's result from its tag alone (`Take.complete`), as libpq
    /// makes it: `.command_ok`, nothing else.
    pub fn fromComplete(gpa: Allocator, cpl: Complete) Allocator.Error!Result {
        const bytes = try gpa.dupe(u8, cpl.tag());
        return .{ .gpa = gpa, .status = .command_ok, .bytes = bytes, .command_status = bytes };
    }

    pub fn nfields(r: *const Result) usize {
        return r.fields.len;
    }

    /// PQgetvalue / PQgetisnull: null is SQL NULL.
    /// Out of range: null, as PQgetvalue answers NULL there.
    pub fn value(r: *const Result, row: usize, col: usize) ?[]const u8 {
        if (row >= r.ntuples or col >= r.fields.len) return null;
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
        return tagRows(r.command_status);
    }

    /// PQoidValue: the OID of an INSERT of one row into a table with OIDs,
    /// else 0 (InvalidOid).
    pub fn oidValue(r: *const Result) u32 {
        return tagOid(r.command_status);
    }

    pub const NotAnError = error{
        /// PQresultVerboseErrorMessage of a result that is not an error or
        /// a notice.
        NotAnErrorResult,
    };

    /// PQresultVerboseErrorMessage: the message again, with other settings.
    /// Owned by the caller.
    pub fn verboseErrorMessage(r: *const Result, gpa: Allocator, verbosity: message.Verbosity, show_context: message.ContextVisibility) (Allocator.Error || NotAnError)![]u8 {
        if (r.status != .fatal_error and r.status != .nonfatal_error) return error.NotAnErrorResult;
        // A result of this module's own (a lost connection) has no fields:
        // its text as it is.
        if (r.error_fields.len == 0) return gpa.dupe(u8, r.error_message);
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        r.writeMessage(gpa, &out.writer, verbosity, show_context) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    fn writeMessage(r: *const Result, gpa: Allocator, w: *std.Io.Writer, verbosity: message.Verbosity, show_context: message.ContextVisibility) std.Io.Writer.Error!void {
        const Fields = struct {
            fn get(ctx: *const anyopaque, code: u8) ?[]const u8 {
                const self: *const Result = @ptrCast(@alignCast(ctx));
                return self.errorField(code);
            }
        };
        try message.write(gpa, w, .{ .is_error = r.status == .fatal_error, .fields = Fields.get, .ctx = r, .query = r.error_query }, verbosity, show_context, r.display);
    }

    /// PQresultErrorField: the first field with this code.
    pub fn errorField(r: *const Result, code: u8) ?[]const u8 {
        for (r.error_fields) |f| if (f.code == code) return f.value;
        return null;
    }
};

/// The row count of a command tag, as PQcmdTuples reads it: the digits after
/// INSERT's OID, or after SELECT, DELETE, UPDATE, FETCH, MERGE, MOVE, COPY;
/// "" otherwise.
fn tagRows(s: []const u8) []const u8 {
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

/// The OID of a command tag, as PQoidValue reads it.
fn tagOid(s: []const u8) u32 {
    if (!std.mem.startsWith(u8, s, "INSERT ") or s.len < 8 or !std.ascii.isDigit(s[7])) return 0;
    var end: usize = 7;
    while (end < s.len and std.ascii.isDigit(s[end])) end += 1;
    if (end < s.len and s[end] != ' ') return 0;
    // strtoul: an overflow saturates at ULONG_MAX, then truncates to Oid.
    const v = std.fmt.parseInt(u64, s[7..end], 10) catch std.math.maxInt(u64);
    return @truncate(v);
}

/// How a command ended (CommandComplete), by value: the command tag as
/// libpq keeps it (at most 63 bytes) and what it reports.
pub const Complete = struct {
    tag_buf: [max_command_status_len]u8 = undefined,
    tag_len: u8 = 0,

    pub fn init(command_tag: []const u8) Complete {
        var c: Complete = .{};
        const t = command_tag[0..@min(command_tag.len, max_command_status_len)];
        @memcpy(c.tag_buf[0..t.len], t);
        c.tag_len = @intCast(t.len);
        return c;
    }

    /// The command tag ("INSERT 0 3", "SELECT 2", "CREATE TABLE", …).
    pub fn tag(c: *const Complete) []const u8 {
        return c.tag_buf[0..c.tag_len];
    }

    /// The rows the command reports (inserted, selected, deleted, updated,
    /// fetched, merged, moved, copied); null when its tag carries no count.
    pub fn rowsAffected(c: *const Complete) ?u64 {
        const digits = tagRows(c.tag());
        if (digits.len == 0) return null;
        return std.fmt.parseInt(u64, digits, 10) catch null;
    }

    /// The OID of an INSERT of one row into a table with OIDs, else 0.
    pub fn oid(c: *const Complete) u32 {
        return tagOid(c.tag());
    }
};

fn isAllLower(name: []const u8) bool {
    for (name) |ch| if (ch == '"' or ch != std.ascii.toLower(ch)) return false;
    return true;
}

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
        // The first piece allocated to size: a result of one command tag
        // (most of a pipeline's) then needs no shrinking in `finish`.
        if (b.bytes.capacity == 0) {
            b.bytes = .fromOwnedSlice(try gpa.dupe(u8, s));
            return off;
        }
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

    /// A new result of `status` with this one's columns and nothing else
    /// (libpq's PQcopyResult with PG_COPYRES_ATTRS, for a partial result).
    fn cloneFields(b: *const Builder, gpa: Allocator, status: Status) Error!Builder {
        var n: Builder = .{ .status = status };
        errdefer n.deinit(gpa);
        try n.fields.ensureTotalCapacity(gpa, b.fields.items.len);
        for (b.fields.items) |f| {
            const off = try n.put(gpa, b.bytes.items[f.name_off..][0..f.name_len]);
            n.fields.appendAssumeCapacity(.{ .name_off = off, .name_len = f.name_len, .f = f.f });
        }
        return n;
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
        r.bytes = try ownedSlice(u8, &b.bytes, gpa);
        r.command_status = r.bytes[b.cmd_off..][0..b.cmd_len];
        // A command's result (a pipeline's INSERTs): nothing else to move.
        if (b.fields.items.len == 0 and b.param_types.items.len == 0 and b.cells.items.len == 0 and
            b.errors.items.len == 0 and b.copy_formats.items.len == 0) return r;
        r.fields = try gpa.alloc(Field, b.fields.items.len);
        for (r.fields, b.fields.items) |*f, src| {
            f.* = src.f;
            f.name = r.bytes[src.name_off..][0..src.name_len];
        }
        r.param_types = try ownedSlice(u32, &b.param_types, gpa);
        r.cells = try gpa.alloc(?[]const u8, b.cells.items.len);
        for (r.cells, b.cells.items) |*c, src| c.* = if (src.len < 0) null else r.bytes[src.off..][0..@intCast(src.len)];
        r.error_fields = try gpa.alloc(ErrorField, b.errors.items.len);
        for (r.error_fields, b.errors.items) |*e, src| e.* = .{ .code = src.code, .value = r.bytes[src.off..][0..src.len] };
        r.copy_column_formats = try ownedSlice(wire.Format, &b.copy_formats, gpa);
        return r;
    }
};

/// `list.toOwnedSlice`, without asking the allocator to resize when the
/// list is empty or already exactly full.
fn ownedSlice(comptime T: type, list: *std.ArrayList(T), gpa: Allocator) Allocator.Error![]T {
    if (list.capacity == list.items.len) {
        const s = list.items;
        list.* = .empty;
        return s;
    }
    return list.toOwnedSlice(gpa);
}

/// Builds a query's result from its columns and rows one at a time (what
/// `conn.Rows.collect` materialises a stream into): the same `Result` a
/// query gives without streaming.
pub const Collector = struct {
    b: Builder = .{ .status = .tuples_ok },

    pub fn init(gpa: Allocator, fields: []const Field) Error!Collector {
        var c: Collector = .{};
        errdefer c.b.deinit(gpa);
        try c.b.fields.ensureTotalCapacity(gpa, fields.len);
        for (fields) |f| {
            const off = try c.b.put(gpa, f.name);
            var copy = f;
            copy.name = "";
            c.b.fields.appendAssumeCapacity(.{ .name_off = off, .name_len = @intCast(f.name.len), .f = copy });
        }
        return c;
    }

    pub fn deinit(c: *Collector, gpa: Allocator) void {
        c.b.deinit(gpa);
    }

    /// One row; its width must be the columns'.
    pub fn addRow(c: *Collector, gpa: Allocator, row: wire.DataRow) Error!void {
        return c.b.addRow(gpa, row);
    }

    /// The result, with `tag` as its command status; `c` is consumed, also
    /// when this fails (a `deinit` after it frees nothing).
    pub fn finish(c: *Collector, gpa: Allocator, tag: []const u8) Error!Result {
        defer c.* = .{};
        c.b.setCommand(gpa, tag) catch |e| {
            c.b.deinit(gpa);
            return e;
        };
        return c.b.finish(gpa);
    }
};

/// libpq's result for a connection lost in the middle of a request
/// (pqSaveErrorResult over its own message): `.fatal_error` with no server
/// fields, whatever the server said before it closed.
pub fn connectionLost(gpa: Allocator, text: []u8) Result {
    return .{ .gpa = gpa, .status = .fatal_error, .error_message = text };
}

/// A notice (NoticeResponse) as a Result of the notice's fields, for a
/// caller's hook (libpq's notice receiver gets a PGRES_NONFATAL_ERROR
/// result).
pub fn noticeFields(gpa: Allocator, fields: wire.Fields) Error!Result {
    var b: Builder = .{ .status = .nonfatal_error };
    errdefer b.deinit(gpa);
    try b.setErrors(gpa, fields);
    return b.finish(gpa);
}

/// What a request sent to the server was, which decides what some of its
/// replies mean (libpq's PGQueryClass).
pub const Command = enum {
    /// Query (simple protocol): any number of statements, one result each.
    simple,
    /// Parse/Bind/Describe portal/Execute (PQsendQueryParams,
    /// PQsendQueryPrepared).
    extended,
    /// Parse (PQsendPrepare): ParseComplete is the result.
    prepare,
    /// Describe (PQsendDescribePrepared, PQsendDescribePortal).
    describe,
    /// Close (PQsendClosePrepared, PQsendClosePortal): CloseComplete is the
    /// result.
    close,
    /// A pipeline's Sync (PQpipelineSync): ReadyForQuery is its result.
    sync,
};

/// libpq's PGpipelineStatus.
pub const PipelineStatus = enum {
    off,
    on,
    /// An error in the current pipeline: every command up to the next sync
    /// point gives `.pipeline_aborted`.
    aborted,
};

/// libpq's PGAsyncStatusType: where the reading of replies stands.
pub const AsyncStatus = enum {
    /// Nothing is expected from the server.
    idle,
    /// A reply is awaited: messages are taken.
    busy,
    /// A result is waiting to be taken; messages wait behind it.
    ready,
    /// Pipeline mode: a command's result was taken, its end (the null of
    /// `take`) is next.
    pipeline_idle,
    copy_in,
    copy_out,
    copy_both,
};

pub const SendError = error{
    /// A command is in progress outside pipeline mode (libpq: "another
    /// command is already in progress").
    CommandInProgress,
    /// Pipeline mode and a COPY in progress ("cannot queue commands during
    /// COPY").
    CopyInProgress,
};

/// The commands sent and not yet answered, oldest first, each with the
/// query text an error position refers to (owned; libpq keeps it too).
const Queue = struct {
    items: std.ArrayList(Entry) = .empty,
    head: usize = 0,

    const Entry = struct {
        cmd: Command,
        query: ?[]u8 = null,
        /// When it was sent (`Machine.stampSent`), on the driver's clock;
        /// handed back in its `QueryEnd`.
        sent_ns: i64 = 0,
    };

    fn deinit(q: *Queue, gpa: Allocator) void {
        q.clear(gpa);
        q.items.deinit(gpa);
    }

    fn first(q: *const Queue) ?Command {
        return if (q.head < q.items.items.len) q.items.items[q.head].cmd else null;
    }

    fn firstQuery(q: *const Queue) ?[]const u8 {
        return if (q.head < q.items.items.len) q.items.items[q.head].query else null;
    }

    fn len(q: *const Queue) usize {
        return q.items.items.len - q.head;
    }

    fn pop(q: *Queue, gpa: Allocator) void {
        if (q.items.items[q.head].query) |t| gpa.free(t);
        q.head += 1;
        if (q.head == q.items.items.len) {
            q.items.clearRetainingCapacity();
            q.head = 0;
        } else if (q.head >= 64 and q.head * 2 >= q.items.items.len) {
            // Keep a long pipeline's queue from growing without bound.
            const rest = q.items.items[q.head..];
            std.mem.copyForwards(Entry, q.items.items[0..rest.len], rest);
            q.items.shrinkRetainingCapacity(rest.len);
            q.head = 0;
        }
    }

    fn clear(q: *Queue, gpa: Allocator) void {
        for (q.items.items[q.head..]) |e| if (e.query) |t| gpa.free(t);
        q.items.clearRetainingCapacity();
        q.head = 0;
    }
};

/// What `take` has for the caller (PQgetResult without reading).
pub const Take = union(enum) {
    /// The next result, owned by the caller.
    result: Result,
    /// The next result is a command's end and nothing else (no result set,
    /// no error): its tag, by value. Only with `stream_rows`, where the
    /// caller reads nothing more of it; `Result.fromComplete` makes it a
    /// result.
    complete: Complete,
    /// The current command is done: libpq's null.
    done,
    /// Nothing yet: more messages are needed.
    need_input,
};

/// libpq's result machinery, sans I/O: the queue of commands sent, the
/// state of the replies (`AsyncStatus`), the pipeline status and the result
/// being built, with pqParseInput3's rules for what each message does and
/// PQgetResult's for what the caller gets.
///
/// The driver feeds a message only while `status == .busy`; NoticeResponse,
/// NotificationResponse and ParameterStatus are the driver's (they may come
/// at any time). Everything is allocated with the `gpa` passed in.
pub const Machine = struct {
    status: AsyncStatus = .idle,
    pipeline: PipelineStatus = .off,
    queue: Queue = .{},
    /// The result being built (libpq's conn->result before READY).
    pending: ?Builder = null,
    /// The finished result `take` hands out next.
    ready: ?Result = null,
    /// Or, instead of `ready`, a command's tag alone (`Take.complete`).
    ready_complete: ?Complete = null,
    /// The status of the last ReadyForQuery.
    transaction_status: wire.TransactionStatus = .idle,
    /// How error messages are formatted (the connection's settings and
    /// client_encoding).
    settings: message.Settings = .{},
    /// The error text of the current command cycle (libpq's
    /// conn->errorMessage, for PQerrorMessage): the messages of its errors.
    conn_error: std.ArrayList(u8) = .empty,
    /// Rows go to the caller one at a time (`streamRow`) instead of into the
    /// result: the result of a query then holds its columns, its row count
    /// and its tag, and no cells.
    stream_rows: bool = false,
    /// libpq's partial-result mode (PQsetSingleRowMode,
    /// PQsetChunkedRowsMode): 0 off, else the rows one partial result holds.
    /// Set for one command cycle; `sentQuery` (outside a pipeline) and the
    /// next queued command (in one) turn it off, as libpq resets it.
    chunk_size: u32 = 0,
    /// Partial results are SINGLE_TUPLE, not TUPLES_CHUNK.
    single_row: bool = false,
    /// Told when a simple query or a statement run ends (tracing); the
    /// driver reports their start itself, when it sends them.
    end_hook: ?EndHook = null,
    /// What the query being answered has done so far (for `end_hook`).
    acc: EndAcc = .{},
    /// The partial result being filled; `pending` keeps the columns and the
    /// tag (libpq's saved_result).
    chunk: ?Builder = null,
    /// `ready` is a partial result: taking it goes back to reading.
    ready_partial: bool = false,
    /// A last, not full, chunk handed out before `ready` (the query's
    /// TUPLES_OK, empty).
    ready_chunk: ?Result = null,

    /// `end_hook`'s callback: the query ended, with what `QueryEnd` holds.
    pub const EndHook = struct {
        ctx: *anyopaque,
        ended: *const fn (ctx: *anyopaque, e: QueryEnd) void,
    };

    pub const QueryEnd = struct {
        kind: trace.QueryKind,
        outcome: trace.QueryEnd.Outcome,
        rows: u64,
        statements: u32,
        /// Valid during the call only.
        tag: []const u8,
        /// The `stampSent` time of the query.
        sent_ns: i96,
    };

    const EndAcc = struct {
        rows: u64 = 0,
        statements: u32 = 0,
        tag_buf: [63]u8 = undefined,
        tag_len: u8 = 0,
        failed: bool = false,
        sqlstate: ?[5]u8 = null,

        fn setTag(a: *EndAcc, tag: []const u8) void {
            const n = @min(tag.len, a.tag_buf.len);
            @memcpy(a.tag_buf[0..n], tag[0..n]);
            a.tag_len = @intCast(n);
        }
    };

    fn traced(cmd: ?Command) ?trace.QueryKind {
        return switch (cmd orelse return null) {
            .simple => .simple,
            .extended => .extended,
            else => null,
        };
    }

    /// The query at the head of the queue ended: tell `end_hook`, start
    /// the next one's count.
    fn endHead(m: *Machine, outcome: trace.QueryEnd.Outcome) void {
        const kind = (if (m.end_hook == null) null else traced(m.queue.first())) orelse return;
        const sent_ns = m.queue.items.items[m.queue.head].sent_ns;
        if (m.end_hook) |h| h.ended(h.ctx, .{
            .kind = kind,
            .outcome = outcome,
            .rows = m.acc.rows,
            .statements = m.acc.statements,
            .tag = m.acc.tag_buf[0..m.acc.tag_len],
            .sent_ns = sent_ns,
        });
        m.acc = .{};
    }

    /// Records when the command just sent (`sent`/`sentQuery`) went out.
    pub fn stampSent(m: *Machine, ns: i96) void {
        const items = m.queue.items.items;
        if (items.len > m.queue.head) items[items.len - 1].sent_ns = std.math.lossyCast(i64, ns);
    }

    pub fn deinit(m: *Machine, gpa: Allocator) void {
        m.clearResults(gpa);
        m.queue.deinit(gpa);
        m.conn_error.deinit(gpa);
        m.* = undefined;
    }

    /// pqClearAsyncResult.
    fn clearResults(m: *Machine, gpa: Allocator) void {
        if (m.pending) |*b| b.deinit(gpa);
        m.pending = null;
        m.dropChunk(gpa);
        if (m.ready) |*r| r.deinit();
        m.ready = null;
        m.ready_partial = false;
        if (m.ready_chunk) |*r| r.deinit();
        m.ready_chunk = null;
        m.ready_complete = null;
    }

    fn dropChunk(m: *Machine, gpa: Allocator) void {
        if (m.chunk) |*b| b.deinit(gpa);
        m.chunk = null;
    }

    /// PQsetSingleRowMode (`size` 1, `single`) and PQsetChunkedRowsMode:
    /// only right after a query or statement run is sent, before any of its
    /// results arrived (libpq's canChangeResultMode); false otherwise.
    pub fn setPartial(m: *Machine, size: u32, single: bool) bool {
        if (size == 0 or m.status != .busy) return false;
        const head = m.queue.first() orelse return false;
        if (head != .simple and head != .extended) return false;
        if (m.pending != null or m.ready != null or m.ready_complete != null) return false;
        m.chunk_size = size;
        m.single_row = single;
        return true;
    }

    fn resetPartial(m: *Machine) void {
        m.chunk_size = 0;
        m.single_row = false;
    }

    /// The command whose replies are being read.
    pub fn current(m: *const Machine) ?Command {
        return m.queue.first();
    }

    /// The query text of that command (what an error position refers to).
    pub fn currentQuery(m: *const Machine) ?[]const u8 {
        return m.queue.firstQuery();
    }

    /// The command being answered (the head of the queue).
    pub fn currentCommand(m: *const Machine) ?Command {
        return m.queue.first();
    }

    /// PQputCopyEnd: a COPY IN waits for its command's end; a COPY BOTH
    /// goes on as COPY OUT.
    pub fn copyInEnded(m: *Machine) void {
        m.status = if (m.status == .copy_both) .copy_out else .busy;
    }

    /// The server's COPY data ended (CopyDone, or another message: libpq's
    /// getCopyDataMessage): a COPY OUT waits for its command's end; a COPY
    /// BOTH goes on as COPY IN.
    pub fn copyOutEnded(m: *Machine) void {
        m.status = if (m.status == .copy_both) .copy_in else .busy;
    }

    /// A DataRow taken by the caller instead of `feed` (with `stream_rows`):
    /// checked as `feed` checks it (a query's result is open and the row has
    /// its width) and counted, not kept.
    pub fn streamRow(m: *Machine, row: wire.DataRow) Error!void {
        if (m.status != .busy) @panic("pg.query.Machine.streamRow: no reply is awaited (status is not busy)");
        const b = if (m.pending) |*p| p else return error.ProtocolViolation;
        if (b.status != .tuples_ok) return error.ProtocolViolation;
        if (row.count != b.fields.items.len) return error.ProtocolViolation;
        b.ntuples += 1;
        if (m.end_hook != null) m.acc.rows += 1;
    }

    /// The number of commands sent and not finished.
    pub fn queued(m: *const Machine) usize {
        return m.queue.len();
    }

    /// PQsendQueryStart's state check, before anything is written.
    pub fn checkSend(m: *const Machine) SendError!void {
        if (m.pipeline == .off) {
            if (m.status != .idle) return error.CommandInProgress;
            return;
        }
        switch (m.status) {
            .copy_in, .copy_out, .copy_both => return error.CopyInProgress,
            else => {},
        }
    }

    /// Room for one more command, so that `sent` cannot fail after the
    /// request's bytes are written.
    pub fn reserve(m: *Machine, gpa: Allocator) Allocator.Error!void {
        try m.queue.items.ensureUnusedCapacity(gpa, 1);
    }

    /// The request for `cmd` is written (pqAppendCmdQueueEntry). Needs
    /// `reserve` first.
    pub fn sent(m: *Machine, gpa: Allocator, cmd: Command) void {
        m.sentQuery(gpa, cmd, null);
    }

    /// `sent`, keeping the request's query text (owned from here on) for the
    /// error cursor.
    pub fn sentQuery(m: *Machine, gpa: Allocator, cmd: Command, query: ?[]u8) void {
        // A new command cycle starts with the connection's error text
        // cleared (pqClearConnErrorState), unless commands are queued.
        if (cmd != .sync and m.queue.len() == 0) m.conn_error.clearRetainingCapacity();
        if (m.pipeline == .off) {
            m.clearResults(gpa);
            m.resetPartial();
        }
        if (m.queue.items.unusedCapacitySlice().len == 0) @panic("pg.query.Machine.sent: call reserve first");
        m.queue.items.appendAssumeCapacity(.{ .cmd = cmd, .query = query });
        switch (m.pipeline) {
            .off, .on => if (m.status == .idle) {
                m.status = .busy;
            },
            .aborted => if (m.status == .idle or m.status == .pipeline_idle) m.processQueue(gpa),
        }
    }

    /// PQenterPipelineMode: false when the connection is not idle.
    pub fn enterPipeline(m: *Machine) bool {
        if (m.pipeline != .off) return true;
        if (m.status != .idle) return false;
        m.pipeline = .on;
        return true;
    }

    pub const ExitError = error{
        /// A result is waiting to be taken, or commands are queued.
        UncollectedResults,
        /// A reply is still being read.
        CommandInProgress,
    };

    /// PQexitPipelineMode.
    pub fn exitPipeline(m: *Machine) ExitError!void {
        if (m.pipeline == .off and (m.status == .idle or m.status == .pipeline_idle) and m.queue.len() == 0) return;
        switch (m.status) {
            .ready => return error.UncollectedResults,
            .busy => return error.CommandInProgress,
            // libpq notes the COPY case and goes on to the queue check.
            .idle, .pipeline_idle, .copy_in, .copy_out, .copy_both => {},
        }
        if (m.queue.len() != 0) return error.UncollectedResults;
        m.pipeline = .off;
        m.status = .idle;
    }

    /// The connection ended: nothing more comes (libpq sets IDLE and drops
    /// the queue with the connection).
    pub fn lost(m: *Machine, gpa: Allocator) void {
        m.clearResults(gpa);
        // Every query still waiting for its answer ends unanswered (traced).
        while (m.end_hook != null and m.queue.len() != 0) {
            m.endHead(.lost);
            m.queue.pop(gpa);
        }
        m.queue.clear(gpa);
        m.status = .idle;
    }

    /// PQgetResult, short of reading: the next result, the end of the
    /// current command, or the need for more input.
    pub fn take(m: *Machine, gpa: Allocator) Take {
        switch (m.status) {
            .busy => return .need_input,
            .idle => return .done,
            .pipeline_idle => {
                // The null that ends the current command; the next one's
                // results follow.
                m.processQueue(gpa);
                return .done;
            },
            .ready => {
                // A last chunk first; the query's own result stays ready.
                if (m.ready_chunk) |r| {
                    m.ready_chunk = null;
                    return .{ .result = r };
                }
                if (m.ready_partial) {
                    // A partial result: the command goes on (READY_MORE).
                    m.ready_partial = false;
                    const r = m.ready.?;
                    m.ready = null;
                    m.status = .busy;
                    return .{ .result = r };
                }
                if (m.ready_complete) |cpl| {
                    m.ready_complete = null;
                    m.taken(gpa, false);
                    return .{ .complete = cpl };
                }
                const r = m.ready.?;
                m.ready = null;
                m.taken(gpa, r.status == .pipeline_sync);
                return .{ .result = r };
            },
            .copy_in, .copy_out, .copy_both => {
                // getCopyResult: the COPY's own result once, then empty ones.
                if (m.ready) |r| {
                    m.ready = null;
                    return .{ .result = r };
                }
                return .{ .result = .{ .gpa = gpa, .status = switch (m.status) {
                    .copy_in => .copy_in,
                    .copy_out => .copy_out,
                    else => .copy_both,
                } } };
            },
        }
    }

    /// After a result is taken: on to the next command (or the null that
    /// ends this one).
    fn taken(m: *Machine, gpa: Allocator, sync: bool) void {
        m.advance(gpa, false, sync);
        if (m.pipeline != .off) {
            m.status = .pipeline_idle;
            // No null after a sync point.
            if (sync) m.processQueue(gpa);
        } else m.status = .busy;
    }

    /// pqCommandQueueAdvance: a simple query ends with its ReadyForQuery, a
    /// sync only with a sync result; anything else with its first result.
    fn advance(m: *Machine, gpa: Allocator, ready_for_query: bool, got_sync: bool) void {
        const head = m.queue.first() orelse return;
        if (head == .simple and !ready_for_query) return;
        if (head == .sync and !got_sync) return;
        m.queue.pop(gpa);
    }

    /// pqPipelineProcessQueue: on to the next queued command. In an aborted
    /// pipeline each command before the sync point is answered at once with
    /// `.pipeline_aborted` (the server skips it).
    fn processQueue(m: *Machine, gpa: Allocator) void {
        switch (m.status) {
            .copy_in, .copy_out, .copy_both, .ready, .busy => return,
            .idle => {
                if (m.queue.len() == 0) return;
                m.status = .pipeline_idle;
            },
            .pipeline_idle => {},
        }
        const head = m.queue.first() orelse {
            m.status = .idle;
            return;
        };
        m.clearResults(gpa);
        m.resetPartial();
        m.conn_error.clearRetainingCapacity();
        if (m.pipeline == .aborted and head != .sync) {
            m.endHead(.pipeline_aborted);
            m.ready = .{ .gpa = gpa, .status = .pipeline_aborted };
            m.status = .ready;
        } else m.status = .busy;
    }

    fn open(m: *Machine, status: Status) *Builder {
        if (m.pending == null) m.pending = .{ .status = status };
        return &m.pending.?;
    }

    /// The pending result is finished; `take` hands it out.
    fn finishPending(m: *Machine, gpa: Allocator) Error!void {
        var b = m.pending.?;
        m.pending = null;
        // On failure `finish` has freed the builder; the caller breaks the
        // connection.
        m.ready = try b.finish(gpa);
        m.status = .ready;
    }

    /// Fills in an error or notice result's message (PQresultErrorMessage)
    /// with the connection's settings, and the query its position refers
    /// to (only when the server sent a statement position, as libpq keeps
    /// it).
    pub fn describe(m: *const Machine, gpa: Allocator, r: *Result) Allocator.Error!void {
        r.display = m.settings.display;
        if (r.errorField('P') != null) if (m.queue.firstQuery()) |q| {
            r.error_query = try gpa.dupe(u8, q);
        };
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        r.writeMessage(gpa, &out.writer, m.settings.verbosity, m.settings.show_context) catch return error.OutOfMemory;
        r.error_message = try out.toOwnedSlice();
    }

    /// One message, taken while `status == .busy` (pqParseInput3's BUSY
    /// branch). Notices, notifications and ParameterStatus are not fed.
    pub fn feed(m: *Machine, gpa: Allocator, msg: wire.Backend) Error!void {
        if (m.status != .busy) @panic("pg.query.Machine.feed: no reply is awaited (status is not busy)");
        const head = m.queue.first();
        switch (msg) {
            .command_complete => |tag| {
                if (m.end_hook != null and traced(head) != null) {
                    m.acc.statements +|= 1;
                    m.acc.setTag(tag);
                    if (head == .extended) m.endHead(.ok);
                }
                // The query API reads only the tag of a command without a
                // result set (a pipeline's INSERTs): no result is built.
                if (m.stream_rows and m.pending == null) {
                    m.ready_complete = .init(tag);
                    m.status = .ready;
                    return;
                }
                // A chunk not yet full is the result being built (libpq's
                // conn->result): it takes the tag and goes out before the
                // query's own result, which is left without one.
                if (m.chunk) |ch0| {
                    var ch = ch0;
                    m.chunk = null;
                    errdefer ch.deinit(gpa);
                    try ch.setCommand(gpa, tag);
                    m.ready_chunk = try ch.finish(gpa);
                    _ = m.open(.command_ok);
                    return m.finishPending(gpa);
                }
                try m.open(.command_ok).setCommand(gpa, tag);
                try m.finishPending(gpa);
            },
            .error_response => |f| {
                if (m.end_hook != null and traced(head) != null) {
                    if (!m.acc.failed) {
                        m.acc.failed = true;
                        const code = f.get('C') orelse "";
                        m.acc.sqlstate = if (code.len == 5) code[0..5].* else null;
                    }
                    if (head == .extended) m.endHead(.{ .server_error = m.acc.sqlstate });
                }
                if (m.pipeline != .off) m.pipeline = .aborted;
                // libpq drops what was being built (rows of a failed query,
                // a partial result not handed out yet).
                m.dropChunk(gpa);
                if (m.pending) |*p| p.deinit(gpa);
                m.pending = .{ .status = .fatal_error };
                try m.pending.?.setErrors(gpa, f);
                try m.finishPending(gpa);
                try m.describe(gpa, &m.ready.?);
                try m.conn_error.appendSlice(gpa, m.ready.?.error_message);
            },
            .ready_for_query => |t| {
                m.transaction_status = t;
                if (m.pending) |*p| p.deinit(gpa);
                m.pending = null;
                m.dropChunk(gpa);
                if (m.pipeline != .off) {
                    m.pipeline = .on;
                    // libpq gives the sync result the connection's error
                    // text, as every result not of a success status.
                    m.ready = .{ .gpa = gpa, .status = .pipeline_sync, .error_message = try gpa.dupe(u8, m.conn_error.items) };
                    m.status = .ready;
                } else {
                    if (head == .simple) m.endHead(if (m.acc.failed) .{ .server_error = m.acc.sqlstate } else .ok);
                    m.advance(gpa, true, false);
                    m.status = .idle;
                }
            },
            .empty_query_response => {
                if (m.end_hook != null and traced(head) != null) {
                    m.acc.statements +|= 1;
                    if (head == .extended) m.endHead(.ok);
                }
                _ = m.open(.empty_query);
                try m.finishPending(gpa);
            },
            .parse_complete => if (head == .prepare) {
                _ = m.open(.command_ok);
                try m.finishPending(gpa);
            },
            .bind_complete => {},
            .close_complete => if (head == .close) {
                _ = m.open(.command_ok);
                try m.finishPending(gpa);
            },
            .parameter_description => |pd| {
                const b = m.open(.command_ok);
                if (b.param_types.items.len != 0) return error.ProtocolViolation;
                try b.param_types.ensureTotalCapacity(gpa, pd.count);
                for (0..pd.count) |i| b.param_types.appendAssumeCapacity(std.mem.readInt(u32, pd.oids[4 * i ..][0..4], .big));
            },
            .row_description => |rd| {
                if (head == .describe) {
                    try m.open(.command_ok).setFields(gpa, rd);
                    try m.finishPending(gpa);
                } else if (m.pending != null) {
                    // A RowDescription opens another result: the one being
                    // built is finished first.
                    try m.finishPending(gpa);
                    try m.open(.tuples_ok).setFields(gpa, rd);
                } else {
                    try m.open(.tuples_ok).setFields(gpa, rd);
                }
            },
            .no_data => if (head == .describe) {
                _ = m.open(.command_ok);
                try m.finishPending(gpa);
            },
            .data_row => |row| {
                if (m.stream_rows) return m.streamRow(row);
                if (m.end_hook != null) m.acc.rows += 1;
                const b = if (m.pending) |*p| p else return error.ProtocolViolation;
                if (b.status != .tuples_ok) return error.ProtocolViolation;
                if (m.chunk_size == 0) return b.addRow(gpa, row);
                // Partial-result mode (pqRowProcessor): the row goes into a
                // result of its own, handed out once it holds `chunk_size`.
                if (row.count != b.fields.items.len) return error.ProtocolViolation;
                if (m.chunk == null) m.chunk = try b.cloneFields(gpa, if (m.single_row) .single_tuple else .tuples_chunk);
                try m.chunk.?.addRow(gpa, row);
                if (m.chunk.?.ntuples >= m.chunk_size) {
                    var ch = m.chunk.?;
                    m.chunk = null;
                    m.ready = try ch.finish(gpa);
                    m.ready_partial = true;
                    m.status = .ready;
                }
            },
            .copy_in_response, .copy_out_response, .copy_both_response => |cr| {
                if (m.pending) |*p| p.deinit(gpa);
                m.pending = null;
                const b = m.open(switch (msg) {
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
                try m.finishPending(gpa);
                m.status = switch (msg) {
                    .copy_in_response => .copy_in,
                    .copy_out_response => .copy_out,
                    else => .copy_both,
                };
            },
            // Left over from a COPY OUT the caller stopped reading: dropped.
            .copy_data, .copy_done => {},
            else => return error.ProtocolViolation,
        }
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

const gpa_t = testing.allocator;

/// A machine with `cmds` sent (in pipeline mode when `pipeline`).
fn started(pipeline: bool, cmds: []const Command) !Machine {
    var m: Machine = .{};
    if (pipeline) try testing.expect(m.enterPipeline());
    for (cmds) |c| {
        try m.checkSend();
        try m.reserve(gpa_t);
        m.sent(gpa_t, c);
    }
    return m;
}

/// Feeds messages, checking that the machine takes each one (it is busy).
fn feedAll(m: *Machine, msgs: []const wire.Backend) !void {
    for (msgs) |msg| {
        try testing.expectEqual(AsyncStatus.busy, m.status);
        try m.feed(gpa_t, msg);
    }
}

/// The next result, which must have `status`; owned by the caller.
fn expectResult(m: *Machine, status: Status) !Result {
    switch (m.take(gpa_t)) {
        .result => |r| {
            if (r.status != status) {
                std.debug.print("expected {t}, got {t}\n", .{ status, r.status });
                var x = r;
                x.deinit();
                return error.TestUnexpectedResult;
            }
            return r;
        },
        else => |t| {
            std.debug.print("expected a {t} result, got {t}\n", .{ status, t });
            return error.TestUnexpectedResult;
        },
    }
}

fn expectStatus(m: *Machine, status: Status) !void {
    var r = try expectResult(m, status);
    r.deinit();
}

fn expectTake(m: *Machine, want: std.meta.Tag(Take)) !void {
    const t = m.take(gpa_t);
    if (t == .result) {
        var r = t.result;
        defer r.deinit();
        std.debug.print("expected {t}, got a {t} result\n", .{ want, r.status });
        return error.TestUnexpectedResult;
    }
    try testing.expectEqual(want, std.meta.activeTag(t));
}

test "simple query: one result per statement, then the end" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('D', "\x00\x02\x00\x00\x00\x012\x00\x00\x00\x00") });
    try expectTake(&m, .need_input);
    try m.feed(gpa_t, tmsg('C', "SELECT 2\x00"));
    try testing.expectEqual(AsyncStatus.ready, m.status);
    var r = try expectResult(&m, .tuples_ok);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 2), r.ntuples);
    try testing.expectEqualStrings("n", r.fields[0].name);
    try testing.expectEqual(@as(u32, 23), r.fields[0].type_oid);
    try testing.expectEqual(@as(u32, 0x4000), r.fields[1].table_oid);
    try testing.expectEqual(@as(i16, 2), r.fields[1].column);
    try testing.expectEqualStrings("1", r.value(0, 0).?);
    try testing.expect(r.isNull(0, 1));
    try testing.expectEqualStrings("", r.value(1, 1).?);
    try testing.expectEqualStrings("2", r.commandTuples());
    // The simple query stays the current command until its ReadyForQuery.
    try testing.expectEqual(@as(?Command, .simple), m.current());
    try feedAll(&m, &.{tmsg('C', "SET\x00")});
    var set = try expectResult(&m, .command_ok);
    defer set.deinit();
    try testing.expectEqualStrings("SET", set.command_status);
    try testing.expectEqualStrings("", set.commandTuples());
    try expectTake(&m, .need_input);
    try feedAll(&m, &.{tmsg('Z', "T")});
    try testing.expectEqual(wire.TransactionStatus.in_transaction, m.transaction_status);
    try testing.expectEqual(AsyncStatus.idle, m.status);
    try testing.expectEqual(@as(usize, 0), m.queued());
    try expectTake(&m, .done);
    try expectTake(&m, .done);
}

test "Result.memorySize: the struct and every byte the result allocated" {
    var fa = std.testing.FailingAllocator.init(gpa_t, .{});
    var r = try Result.fromComplete(fa.allocator(), Complete.init("INSERT 0 3"));
    defer r.deinit();
    try testing.expectEqual(@as(usize, 10), fa.allocated_bytes);
    try testing.expectEqual(@sizeOf(Result) + fa.allocated_bytes, r.memorySize());
    // A result with rows counts its columns, cells and their bytes.
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('C', "SELECT 1\x00") });
    var rows = try expectResult(&m, .tuples_ok);
    defer rows.deinit();
    try testing.expect(rows.memorySize() >= @sizeOf(Result) + 2 * @sizeOf(Field) + 2 * @sizeOf(?[]const u8) + "1SELECT 1".len);
}

test "Result.clone: a deep copy that outlives the original, and leaks nothing when memory runs out" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('D', "\x00\x02\x00\x00\x00\x012\x00\x00\x00\x00"), tmsg('C', "SELECT 2\x00") });
    var r = try expectResult(&m, .tuples_ok);
    var c = try r.clone(gpa_t);
    defer c.deinit();
    r.deinit();
    try testing.expectEqual(Status.tuples_ok, c.status);
    try testing.expectEqual(@as(usize, 2), c.ntuples);
    try testing.expectEqualStrings("n", c.fields[0].name);
    try testing.expectEqual(@as(u32, 0x4000), c.fields[1].table_oid);
    try testing.expectEqualStrings("1", c.value(0, 0).?);
    try testing.expect(c.isNull(0, 1));
    try testing.expectEqualStrings("", c.value(1, 1).?);
    try testing.expectEqualStrings("SELECT 2", c.command_status);
    try testing.expectEqualStrings("2", c.commandTuples());
    // A result put together by hand, its strings not in its own block.
    var fields = [_]Field{.{ .name = "x", .table_oid = 0, .column = 0, .type_oid = 25, .type_size = -1, .type_modifier = -1, .format = .text }};
    var cells = [_]?[]const u8{ "a", null };
    var errs = [_]ErrorField{.{ .code = 'C', .value = "22012" }};
    var q = "SELECT 1/0".*;
    var msg_text = "ERROR:  division by zero\n".*;
    const hand: Result = .{ .gpa = gpa_t, .status = .fatal_error, .fields = &fields, .cells = &cells, .ntuples = 2, .command_status = "SELECT", .error_fields = &errs, .error_message = &msg_text, .error_query = &q };
    try std.testing.checkAllAllocationFailures(gpa_t, struct {
        fn run(a: Allocator, h: *const Result) !void {
            var d = try h.clone(a);
            defer d.deinit();
            try testing.expectEqualStrings("x", d.fields[0].name);
            try testing.expectEqualStrings("a", d.cells[0].?);
            try testing.expectEqual(@as(?[]const u8, null), d.cells[1]);
            try testing.expectEqualStrings("22012", d.error_fields[0].value);
            try testing.expectEqualStrings("SELECT 1/0", d.error_query.?);
            try testing.expectEqualStrings("ERROR:  division by zero\n", d.error_message);
            try testing.expectEqualStrings("SELECT", d.command_status);
            try testing.expectEqual(d.memorySize(), h.memorySize() + "SELECT".len + "x".len + "a".len + "22012".len);
        }
    }.run, .{&hand});
}

test "single-row mode: one result per row, then the empty TUPLES_OK with the columns and the tag" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try testing.expect(m.setPartial(1, true));
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff") });
    // A full partial result stops the reading until it is taken.
    try testing.expectEqual(AsyncStatus.ready, m.status);
    var r1 = try expectResult(&m, .single_tuple);
    defer r1.deinit();
    try testing.expectEqual(@as(usize, 1), r1.ntuples);
    try testing.expectEqualStrings("1", r1.value(0, 0).?);
    try testing.expect(r1.isNull(0, 1));
    try testing.expectEqualStrings("n", r1.fields[0].name);
    try testing.expectEqualStrings("T", r1.fields[1].name);
    try testing.expectEqualStrings("", r1.command_status);
    try expectTake(&m, .need_input);
    try feedAll(&m, &.{tmsg('D', "\x00\x02\x00\x00\x00\x012\x00\x00\x00\x01b")});
    var r2 = try expectResult(&m, .single_tuple);
    defer r2.deinit();
    try testing.expectEqualStrings("b", r2.value(0, 1).?);
    try feedAll(&m, &.{tmsg('C', "SELECT 2\x00")});
    var end = try expectResult(&m, .tuples_ok);
    defer end.deinit();
    try testing.expectEqual(@as(usize, 0), end.ntuples);
    try testing.expectEqual(@as(usize, 2), end.nfields());
    try testing.expectEqualStrings("2", end.commandTuples());
    // The next statement of the same query is in the mode too.
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x013\xff\xff\xff\xff") });
    try expectStatus(&m, .single_tuple);
    try feedAll(&m, &.{tmsg('C', "SELECT 1\x00")});
    try expectStatus(&m, .tuples_ok);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectTake(&m, .done);
    // A new query is whole again.
    try m.checkSend();
    try m.reserve(gpa_t);
    m.sent(gpa_t, .simple);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('C', "SELECT 1\x00") });
    var whole = try expectResult(&m, .tuples_ok);
    defer whole.deinit();
    try testing.expectEqual(@as(usize, 1), whole.ntuples);
}

test "chunked mode: full chunks, a short last one before the TUPLES_OK; an error drops the chunk being filled" {
    const row = tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff");
    {
        var m = try started(false, &.{.extended});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('T', rd_two), row, row });
        var c1 = try expectResult(&m, .tuples_chunk);
        defer c1.deinit();
        try testing.expectEqual(@as(usize, 2), c1.ntuples);
        try feedAll(&m, &.{ row, tmsg('C', "SELECT 3\x00") });
        var c2 = try expectResult(&m, .tuples_chunk);
        defer c2.deinit();
        try testing.expectEqual(@as(usize, 1), c2.ntuples);
        // The tag goes to the short chunk, the one open when it came.
        try testing.expectEqualStrings("SELECT 3", c2.command_status);
        try testing.expectEqualStrings("", c1.command_status);
        var end = try expectResult(&m, .tuples_ok);
        defer end.deinit();
        try testing.expectEqual(@as(usize, 0), end.ntuples);
        try testing.expectEqualStrings("", end.command_status);
        try expectTake(&m, .need_input);
        try feedAll(&m, &.{tmsg('Z', "I")});
        try expectTake(&m, .done);
    }
    {
        // Rows divided evenly: no short chunk.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('T', rd_two), row, row });
        try expectStatus(&m, .tuples_chunk);
        try feedAll(&m, &.{tmsg('C', "SELECT 2\x00")});
        try expectStatus(&m, .tuples_ok);
        try expectTake(&m, .need_input);
        // A query without rows: only its TUPLES_OK.
        try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('C', "SELECT 0\x00") });
        try expectStatus(&m, .tuples_ok);
    }
    {
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('T', rd_two), row, row });
        try expectStatus(&m, .tuples_chunk);
        try feedAll(&m, &.{ row, tmsg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00") });
        // The row of the chunk being filled is gone with it, as in libpq.
        try expectStatus(&m, .fatal_error);
        try feedAll(&m, &.{tmsg('Z', "I")});
        try expectTake(&m, .done);
    }
}

test "partial mode is set only right after a query or statement run is sent, before any result" {
    {
        var m: Machine = .{};
        defer m.deinit(gpa_t);
        try testing.expect(!m.setPartial(1, true));
    }
    for ([_]Command{ .prepare, .describe, .close }) |cmd| {
        var m = try started(false, &.{cmd});
        defer m.deinit(gpa_t);
        try testing.expect(!m.setPartial(1, true));
    }
    {
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(!m.setPartial(0, false));
        try feedAll(&m, &.{tmsg('C', "SET\x00")});
        try testing.expect(!m.setPartial(1, true));
        try expectStatus(&m, .command_ok);
        // Taken, and the next statement's description is being built.
        try feedAll(&m, &.{tmsg('T', rd_two)});
        try testing.expect(!m.setPartial(1, true));
    }
    {
        // In a pipeline: per command, for the one whose results come next.
        var m = try started(true, &.{ .extended, .extended, .sync });
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(1, true));
        const row = tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff");
        try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('T', rd_two), row });
        try expectStatus(&m, .single_tuple);
        try feedAll(&m, &.{tmsg('C', "SELECT 1\x00")});
        try expectStatus(&m, .tuples_ok);
        try expectTake(&m, .done);
        // The second command is whole unless set again.
        try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('T', rd_two), row, tmsg('C', "SELECT 1\x00") });
        var whole = try expectResult(&m, .tuples_ok);
        defer whole.deinit();
        try testing.expectEqual(@as(usize, 1), whole.ntuples);
    }
}

test "Status.name: libpq's names of the partial-result statuses" {
    try testing.expectEqualStrings("PGRES_SINGLE_TUPLE", Status.single_tuple.name());
    try testing.expectEqualStrings("PGRES_TUPLES_CHUNK", Status.tuples_chunk.name());
}

test "partial mode: a chunk being filled goes with the command that is abandoned, failed or ended (nothing leaks, nothing stays)" {
    const row = tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff");
    {
        // Dropped with the machine.
        var m = try started(false, &.{.simple});
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('T', rd_two), row });
        try testing.expect(m.chunk != null);
        m.deinit(gpa_t);
    }
    {
        // An error result replaces it at once.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('T', rd_two), row, tmsg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00") });
        try testing.expect(m.chunk == null);
        try expectStatus(&m, .fatal_error);
    }
    {
        // The command ends (ReadyForQuery) with rows not handed out.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('T', rd_two), row, tmsg('Z', "I") });
        try testing.expect(m.chunk == null);
        try testing.expectEqual(AsyncStatus.idle, m.status);
    }
}

test "partial mode: results not taken when the command is abandoned are released; taking a partial result leaves none behind" {
    const row = tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff");
    {
        // A partial result ready, then the connection is lost.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(1, true));
        try feedAll(&m, &.{ tmsg('T', rd_two), row });
        try testing.expectEqual(AsyncStatus.ready, m.status);
        try testing.expect(m.ready_partial);
        m.lost(gpa_t);
        try testing.expect(m.ready == null);
        try testing.expect(!m.ready_partial);
    }
    {
        // The short last chunk and the TUPLES_OK both waiting.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(2, false));
        try feedAll(&m, &.{ tmsg('T', rd_two), row, tmsg('C', "SELECT 1\x00") });
        try testing.expect(m.ready_chunk != null);
        try testing.expect(m.ready != null);
        m.lost(gpa_t);
        try testing.expect(m.ready_chunk == null);
        try testing.expect(m.ready == null);
    }
    {
        // A partial result taken: the machine keeps no copy of it.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(1, true));
        try feedAll(&m, &.{ tmsg('T', rd_two), row });
        var r = try expectResult(&m, .single_tuple);
        defer r.deinit();
        try testing.expect(m.ready == null);
        try testing.expect(!m.ready_partial);
        try testing.expectEqual(AsyncStatus.busy, m.status);
    }
    {
        // A new query outside a pipeline starts whole: the mode is off again.
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try testing.expect(m.setPartial(3, true));
        try m.reserve(gpa_t);
        m.sent(gpa_t, .simple);
        try testing.expectEqual(@as(u32, 0), m.chunk_size);
        try testing.expect(!m.single_row);
    }
}

test "partial mode: not while an earlier command's result was taken and the next one has not started" {
    // In a pipeline the first command's result is taken; until its null is
    // taken too, the next command is not the one being answered.
    var m = try started(true, &.{ .extended, .extended, .sync });
    defer m.deinit(gpa_t);
    try testing.expect(m.setPartial(1, true));
    try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('T', rd_two), tmsg('C', "SELECT 0\x00") });
    try expectStatus(&m, .tuples_ok);
    try testing.expectEqual(AsyncStatus.pipeline_idle, m.status);
    try testing.expect(!m.setPartial(1, true));
    try expectTake(&m, .done);
    try testing.expect(m.setPartial(1, true));
}

test "partial mode: a row of the wrong width is a protocol violation and starts no partial result" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try testing.expect(m.setPartial(2, false));
    try feedAll(&m, &.{tmsg('T', rd_two)});
    try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('D', "\x00\x01\x00\x00\x00\x011")));
    try testing.expect(m.chunk == null);
}

test "an error drops the rows being built; a later description opens a new result" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('C', "CREATE TABLE\x00")});
    try expectStatus(&m, .command_ok);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00") });
    var r = try expectResult(&m, .fatal_error);
    defer r.deinit();
    try testing.expectEqualStrings("22012", r.errorField('C').?);
    try testing.expectEqualStrings("division by zero", r.errorField('M').?);
    try testing.expect(r.errorField('D') == null);
    try testing.expectEqual(@as(usize, 0), r.ntuples);
    // libpq: once the error result is taken, a RowDescription is the start
    // of another result (the server sends none after an error).
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('C', "SELECT 0\x00") });
    try expectStatus(&m, .tuples_ok);
    try feedAll(&m, &.{tmsg('Z', "E")});
    try expectTake(&m, .done);
    try testing.expectEqual(wire.TransactionStatus.failed, m.transaction_status);
}

test "empty query, prepare, describe, close, extended: the result each message makes" {
    {
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{tmsg('I', "")});
        try expectStatus(&m, .empty_query);
        try feedAll(&m, &.{tmsg('Z', "I")});
        try expectTake(&m, .done);
    }
    {
        var m = try started(false, &.{.prepare});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{tmsg('1', "")});
        try expectStatus(&m, .command_ok);
        try feedAll(&m, &.{tmsg('Z', "I")});
        try expectTake(&m, .done);
    }
    {
        // Describe statement: parameters, then the columns, in one result.
        var m = try started(false, &.{.describe});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{ tmsg('t', "\x00\x02\x00\x00\x00\x17\x00\x00\x00\x19"), tmsg('T', rd_two) });
        var r = try expectResult(&m, .command_ok);
        defer r.deinit();
        try testing.expectEqualSlices(u32, &.{ 23, 25 }, r.param_types);
        try testing.expectEqual(@as(usize, 2), r.nfields());
        try feedAll(&m, &.{tmsg('Z', "I")});
        try expectTake(&m, .done);
    }
    {
        var m = try started(false, &.{.describe});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{ tmsg('t', "\x00\x00"), tmsg('n', "") });
        var r = try expectResult(&m, .command_ok);
        defer r.deinit();
        try testing.expectEqual(@as(usize, 0), r.nfields());
    }
    {
        var m = try started(false, &.{.close});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{tmsg('3', "")});
        try expectStatus(&m, .command_ok);
    }
    {
        // Extended: ParseComplete, BindComplete and NoData make no result.
        var m = try started(false, &.{.extended});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('n', "") });
        try expectTake(&m, .need_input);
        try feedAll(&m, &.{tmsg('C', "INSERT 0 3\x00")});
        var r = try expectResult(&m, .command_ok);
        defer r.deinit();
        try testing.expectEqualStrings("3", r.commandTuples());
        try testing.expectEqual(@as(u32, 0), r.oidValue());
        try feedAll(&m, &.{tmsg('Z', "I")});
        try expectTake(&m, .done);
    }
}

test "protocol violations: a row without a description, a row of the wrong width, a stray message" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('D', "\x00\x00")));
    try m.feed(gpa_t, tmsg('T', rd_two));
    try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('D', "\x00\x01\xff\xff\xff\xff")));
    try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('K', "\x00\x00\x00\x01abcd")));
    try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('s', "")));
}

test "COPY responses pause the replies with a result of their kind" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('H', "\x00\x00\x02\x00\x00\x00\x01")});
    try testing.expectEqual(AsyncStatus.copy_out, m.status);
    var r = try expectResult(&m, .copy_out);
    defer r.deinit();
    try testing.expectEqualSlices(wire.Format, &.{ .text, .binary }, r.copy_column_formats);
    // Then empty COPY results, as libpq's getCopyResult gives them.
    var again = try expectResult(&m, .copy_out);
    defer again.deinit();
    try testing.expectEqual(@as(usize, 0), again.nfields());
    try testing.expectError(error.CommandInProgress, m.checkSend());
}

test "only the command's own completion message makes a result; the tag is cut at 63 bytes" {
    {
        // A CloseComplete for an extended command (as a pipeline sends
        // them) makes none.
        var m = try started(false, &.{.extended});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{tmsg('3', "")});
        try expectTake(&m, .need_input);
        try feedAll(&m, &.{tmsg('C', "SELECT 0\x00")});
        try expectStatus(&m, .command_ok);
    }
    {
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        const long: [70]u8 = @splat('A');
        try feedAll(&m, &.{tmsg('C', &long ++ "\x00")});
        var r = try expectResult(&m, .command_ok);
        defer r.deinit();
        try testing.expectEqualStrings(long[0..63], r.command_status);
    }
}

test "describe: a second ParameterDescription, a DataRow are protocol violations" {
    {
        var m = try started(false, &.{.describe});
        defer m.deinit(gpa_t);
        try m.feed(gpa_t, tmsg('t', "\x00\x01\x00\x00\x00\x17"));
        try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('t', "\x00\x01\x00\x00\x00\x17")));
    }
    {
        var m = try started(false, &.{.describe});
        defer m.deinit(gpa_t);
        try m.feed(gpa_t, tmsg('t', "\x00\x00"));
        try testing.expectError(error.ProtocolViolation, m.feed(gpa_t, tmsg('D', "\x00\x00")));
    }
}

test "CopyData and CopyDone left over from a COPY OUT are dropped" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('d', "1\t2\n"), tmsg('c', ""), tmsg('C', "COPY 1\x00") });
    var r = try expectResult(&m, .command_ok);
    defer r.deinit();
    try testing.expectEqualStrings("1", r.commandTuples());
}

test "a second RowDescription finishes the result being built" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff") });
    try m.feed(gpa_t, tmsg('T', rd_two));
    var first = try expectResult(&m, .tuples_ok);
    defer first.deinit();
    try testing.expectEqual(@as(usize, 1), first.ntuples);
    try feedAll(&m, &.{tmsg('C', "SELECT 0\x00")});
    var second = try expectResult(&m, .tuples_ok);
    defer second.deinit();
    try testing.expectEqual(@as(usize, 0), second.ntuples);
    try testing.expectEqualStrings("SELECT 0", second.command_status);
}

test "outside pipeline mode one command at a time" {
    var m = try started(false, &.{.extended});
    defer m.deinit(gpa_t);
    try testing.expectError(error.CommandInProgress, m.checkSend());
    try testing.expect(!m.enterPipeline());
    try feedAll(&m, &.{tmsg('C', "SELECT 0\x00")});
    try testing.expectError(error.CommandInProgress, m.checkSend());
    try expectStatus(&m, .command_ok);
    // The extended command left the queue with its result.
    try testing.expectEqual(@as(usize, 0), m.queued());
    try feedAll(&m, &.{tmsg('Z', "I")});
    try m.checkSend();
    try expectTake(&m, .done);
}

test "pipeline: one result and an end per command, the sync result without one" {
    var m = try started(true, &.{ .extended, .extended, .sync });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('C', "SELECT 1\x00") });
    try expectStatus(&m, .tuples_ok);
    try testing.expectEqual(AsyncStatus.pipeline_idle, m.status);
    try expectTake(&m, .done);
    try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('n', ""), tmsg('C', "INSERT 0 1\x00") });
    try expectStatus(&m, .command_ok);
    try expectTake(&m, .done);
    try expectTake(&m, .need_input);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectStatus(&m, .pipeline_sync);
    try testing.expectEqual(AsyncStatus.idle, m.status);
    try expectTake(&m, .done);
    try m.exitPipeline();
    try testing.expectEqual(PipelineStatus.off, m.pipeline);
}

test "pipeline: an error aborts the commands up to the sync point" {
    var m = try started(true, &.{ .extended, .extended, .prepare, .sync, .extended, .sync });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('n', ""), tmsg('C', "SELECT 1\x00") });
    try expectStatus(&m, .command_ok);
    try expectTake(&m, .done);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00C22012\x00Mdivision by zero\x00\x00")});
    try testing.expectEqual(PipelineStatus.aborted, m.pipeline);
    try expectStatus(&m, .fatal_error);
    try expectTake(&m, .done);
    // The prepare is answered at once, without input.
    try expectStatus(&m, .pipeline_aborted);
    try expectTake(&m, .done);
    try expectTake(&m, .need_input);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try testing.expectEqual(PipelineStatus.on, m.pipeline);
    try expectStatus(&m, .pipeline_sync);
    // The next command's replies are read straight after the sync.
    try testing.expectEqual(AsyncStatus.busy, m.status);
    try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('n', ""), tmsg('C', "SELECT 1\x00") });
    try expectStatus(&m, .command_ok);
    try expectTake(&m, .done);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectStatus(&m, .pipeline_sync);
    try expectTake(&m, .done);
}

test "pipeline: an error at the sync point keeps the sync queued" {
    // A deferred constraint fails when the implicit transaction commits.
    var m = try started(true, &.{ .extended, .sync });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('1', ""), tmsg('2', ""), tmsg('n', ""), tmsg('C', "INSERT 0 1\x00") });
    try expectStatus(&m, .command_ok);
    try expectTake(&m, .done);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00C23505\x00Mduplicate\x00\x00")});
    try expectStatus(&m, .fatal_error);
    try testing.expectEqual(@as(?Command, .sync), m.current());
    try expectTake(&m, .done);
    try expectTake(&m, .need_input);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectStatus(&m, .pipeline_sync);
    try expectTake(&m, .done);
}

test "pipeline: a command sent into an aborted, drained pipeline is aborted at once" {
    var m = try started(true, &.{.extended});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00C42601\x00Msyntax\x00\x00")});
    try expectStatus(&m, .fatal_error);
    try expectTake(&m, .done);
    try testing.expectEqual(AsyncStatus.idle, m.status);
    try m.checkSend();
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try testing.expectEqual(AsyncStatus.ready, m.status);
    try expectStatus(&m, .pipeline_aborted);
    try expectTake(&m, .done);
}

test "pipeline: exit only with nothing pending" {
    var m = try started(true, &.{ .extended, .sync });
    defer m.deinit(gpa_t);
    try testing.expect(m.enterPipeline());
    try testing.expectError(error.CommandInProgress, m.exitPipeline());
    try feedAll(&m, &.{tmsg('C', "SELECT 0\x00")});
    try testing.expectError(error.UncollectedResults, m.exitPipeline());
    try expectStatus(&m, .command_ok);
    // pipeline_idle with the sync still queued.
    try testing.expectError(error.UncollectedResults, m.exitPipeline());
    try expectTake(&m, .done);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectStatus(&m, .pipeline_sync);
    try m.exitPipeline();
    // Outside pipeline mode, exiting while busy fails as libpq's does.
    try m.reserve(gpa_t);
    m.sent(gpa_t, .simple);
    try testing.expectError(error.CommandInProgress, m.exitPipeline());
}

test "a lost connection ends everything" {
    var m = try started(true, &.{ .extended, .extended, .sync });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff") });
    m.lost(gpa_t);
    try testing.expectEqual(@as(usize, 0), m.queued());
    try expectTake(&m, .done);
}

test "the queue keeps its order over a long pipeline" {
    var m: Machine = .{};
    defer m.deinit(gpa_t);
    try testing.expect(m.enterPipeline());
    // One sync at 250: the queue compacts at 150, which must move it.
    for (0..300) |i| {
        try m.reserve(gpa_t);
        m.sent(gpa_t, if (i == 250) .sync else .extended);
    }
    for (0..200) |_| m.queue.pop(gpa_t);
    try testing.expectEqual(@as(usize, 100), m.queued());
    try testing.expectEqual(@as(?Command, .extended), m.current());
    for (0..50) |_| m.queue.pop(gpa_t);
    try testing.expectEqual(@as(?Command, .sync), m.current());
    m.queue.pop(gpa_t);
    try testing.expectEqual(@as(?Command, .extended), m.current());
    try testing.expectEqual(@as(usize, 49), m.queued());
}

test "pipeline: no command can be queued during a COPY" {
    var m = try started(true, &.{.extended});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('G', "\x00\x00\x00")});
    try testing.expectEqual(AsyncStatus.copy_in, m.status);
    try testing.expectError(error.CopyInProgress, m.checkSend());
    try expectStatus(&m, .copy_in);
}

fn sendText(m: *Machine, cmd: Command, text: []const u8) !void {
    try m.checkSend();
    try m.reserve(gpa_t);
    m.sentQuery(gpa_t, cmd, try gpa_t.dupe(u8, text));
}

test "error texts: the query kept only for a statement position, the encoding of the moment, the cycle's text" {
    var m: Machine = .{};
    defer m.deinit(gpa_t);
    m.settings.display.encoding = .latin1;
    try sendText(&m, .simple, "é\nx");
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mbad\x00P3\x00\x00")});
    var r = try expectResult(&m, .fatal_error);
    defer r.deinit();
    try testing.expectEqualStrings("é\nx", r.error_query.?);
    try testing.expectEqualStrings("ERROR:  bad\nLINE 1: é\n          ^\n", r.error_message);
    try testing.expectEqualStrings(r.error_message, m.conn_error.items);
    // Formatted again later, still by the encoding it arrived under.
    m.settings.display.encoding = .utf8;
    const again = try r.verboseErrorMessage(gpa_t, .default, .errors);
    defer gpa_t.free(again);
    try testing.expectEqualStrings(r.error_message, again);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectTake(&m, .done);
    // No statement position: no query kept.
    try sendText(&m, .simple, "SELECT 1/0");
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mdivision by zero\x00\x00")});
    var z = try expectResult(&m, .fatal_error);
    defer z.deinit();
    try testing.expect(z.error_query == null);
    try testing.expectEqualStrings("ERROR:  division by zero\n", m.conn_error.items);
}

test "pipeline: each command's error text alone; a sync sent into an empty queue keeps the text before it" {
    var m = try started(true, &.{ .extended, .sync, .extended });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mfirst\x00\x00")});
    try expectStatus(&m, .fatal_error);
    try expectTake(&m, .done);
    try feedAll(&m, &.{tmsg('Z', "I")});
    var sync = try expectResult(&m, .pipeline_sync);
    sync.deinit();
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Msecond\x00\x00")});
    try expectStatus(&m, .fatal_error);
    try testing.expectEqualStrings("ERROR:  second\n", m.conn_error.items);
    try expectTake(&m, .done);
    // Into the aborted pipeline: the sync starts a new command, which
    // clears the text.
    try m.reserve(gpa_t);
    m.sent(gpa_t, .sync);
    try feedAll(&m, &.{tmsg('Z', "I")});
    var cleared = try expectResult(&m, .pipeline_sync);
    cleared.deinit();
    try testing.expectEqualStrings("", m.conn_error.items);
    try m.exitPipeline();
    // An error outside pipeline mode, then a sync alone in a new pipeline:
    // a sync does not start a cycle, so its result carries the old text
    // (libpq's empty result of a non-success kind copies it).
    try sendText(&m, .simple, "SELECT 1/0");
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mold\x00\x00")});
    try expectStatus(&m, .fatal_error);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectTake(&m, .done);
    try testing.expect(m.enterPipeline());
    try m.reserve(gpa_t);
    m.sent(gpa_t, .sync);
    try feedAll(&m, &.{tmsg('Z', "I")});
    var last = try expectResult(&m, .pipeline_sync);
    defer last.deinit();
    try testing.expectEqualStrings("ERROR:  old\n", last.error_message);
}

test "allocation failure while collecting leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn f(gpa: Allocator) !void {
            var m: Machine = .{};
            defer m.deinit(gpa);
            try m.reserve(gpa);
            m.sent(gpa, .simple);
            try m.feed(gpa, tmsg('T', rd_two));
            try m.feed(gpa, tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"));
            try m.feed(gpa, tmsg('C', "SELECT 1\x00"));
            var r = m.take(gpa).result;
            r.deinit();
            try m.feed(gpa, tmsg('E', "SERROR\x00C42601\x00Msyntax\x00\x00"));
            var e = m.take(gpa).result;
            e.deinit();
            try m.feed(gpa, tmsg('T', rd_two));
        }
    }.f, .{});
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
        // The typed Complete reads the same tag the same way.
        const c: Complete = .init(case.tag);
        try testing.expectEqualStrings(case.tag, c.tag());
        try testing.expectEqual(case.oid, c.oid());
        if (case.tuples.len == 0) {
            try testing.expectEqual(@as(?u64, null), c.rowsAffected());
        } else try testing.expectEqual(try std.fmt.parseInt(u64, case.tuples, 10), c.rowsAffected().?);
    }
}

test "Complete keeps at most 63 bytes of the tag, as libpq; a count past u64 is none" {
    const long = "CREATE TABLE a_very_long_tag_that_goes_on_and_on_past_the_sixty_three_byte_limit";
    const c: Complete = .init(long);
    try testing.expectEqual(@as(usize, max_command_status_len), c.tag().len);
    try testing.expectEqualStrings(long[0..max_command_status_len], c.tag());
    const huge: Complete = .init("SELECT 99999999999999999999999");
    try testing.expectEqual(@as(?u64, null), huge.rowsAffected());
    const empty: Complete = .init("");
    try testing.expectEqualStrings("", empty.tag());
    try testing.expectEqual(@as(?u64, null), empty.rowsAffected());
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

// ── mutation run 2026-11-30, batch B: queries and replies (part X) ──

fn plainField(name: []const u8) Field {
    return .{ .name = name, .table_oid = 0, .column = 0, .type_oid = 0, .type_size = 0, .type_modifier = 0, .format = .text };
}

test "value: one column past the last is NULL, not the next row's first (PQgetvalue)" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{
        tmsg('T', rd_two),
        tmsg('D', "\x00\x02\x00\x00\x00\x011\x00\x00\x00\x012"),
        tmsg('D', "\x00\x02\x00\x00\x00\x013\x00\x00\x00\x014"),
        tmsg('C', "SELECT 2\x00"),
    });
    var r = try expectResult(&m, .tuples_ok);
    defer r.deinit();
    try testing.expectEqualStrings("2", r.value(0, 1).?);
    try testing.expectEqualStrings("4", r.value(1, 1).?);
    try testing.expect(r.value(0, 2) == null);
    try testing.expect(r.value(1, 2) == null);
    try testing.expect(r.value(2, 0) == null);
}

test "RowDescription: every field the server sends is kept (protocol documentation)" {
    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    // name "c"; table 16385, attribute 3; type 1043 (varchar); typlen -2;
    // typmod 20; binary.
    try feedAll(&m, &.{
        tmsg('T', "\x00\x01" ++ "c\x00" ++ "\x00\x00\x40\x01" ++ "\x00\x03" ++ "\x00\x00\x04\x13" ++ "\xff\xfe" ++ "\x00\x00\x00\x14" ++ "\x00\x01"),
        tmsg('C', "SELECT 0\x00"),
    });
    var r = try expectResult(&m, .tuples_ok);
    defer r.deinit();
    const f = r.fields[0];
    try testing.expectEqualStrings("c", f.name);
    try testing.expectEqual(@as(u32, 16385), f.table_oid);
    try testing.expectEqual(@as(i16, 3), f.column);
    try testing.expectEqual(@as(u32, 1043), f.type_oid);
    try testing.expectEqual(@as(i16, -2), f.type_size);
    try testing.expectEqual(@as(i32, 20), f.type_modifier);
    try testing.expectEqual(wire.Format.binary, f.format);
}

test "a notice is a PGRES_NONFATAL_ERROR; its message is formatted again like an error's (PQresultVerboseErrorMessage)" {
    const n = tmsg('N', "SWARNING\x00C01000\x00Mcareful\x00Wctx\x00\x00").notice_response;
    var notice = try noticeFields(gpa_t, n);
    defer notice.deinit();
    try testing.expectEqual(Status.nonfatal_error, notice.status);
    // CONTEXT under `errors` is for errors; `always` adds it to a notice.
    const plain = try notice.verboseErrorMessage(gpa_t, .default, .errors);
    defer gpa_t.free(plain);
    try testing.expectEqualStrings("WARNING:  careful\n", plain);
    const always = try notice.verboseErrorMessage(gpa_t, .default, .always);
    defer gpa_t.free(always);
    try testing.expectEqualStrings("WARNING:  careful\nCONTEXT:  ctx\n", always);

    var m = try started(false, &.{.simple});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mboom\x00Wctx\x00\x00")});
    var err = try expectResult(&m, .fatal_error);
    defer err.deinit();
    const with_ctx = try err.verboseErrorMessage(gpa_t, .default, .errors);
    defer gpa_t.free(with_ctx);
    try testing.expectEqualStrings("ERROR:  boom\nCONTEXT:  ctx\n", with_ctx);
    const never = try err.verboseErrorMessage(gpa_t, .default, .never);
    defer gpa_t.free(never);
    try testing.expectEqualStrings("ERROR:  boom\n", never);
}

test "a notice with a statement position while nothing is queued has no query to point into" {
    var m: Machine = .{};
    defer m.deinit(gpa_t);
    const n = tmsg('N', "SNOTICE\x00Mx\x00P3\x00\x00").notice_response;
    var r = try noticeFields(gpa_t, n);
    defer r.deinit();
    try m.describe(gpa_t, &r);
    try testing.expect(r.error_query == null);
    try testing.expectEqualStrings("NOTICE:  x at character 3\n", r.error_message);
}

test "the queue releases its entries: empty once drained, the dead prefix never past half" {
    var q: Queue = .{};
    defer q.deinit(gpa_t);
    try q.items.append(gpa_t, .{ .cmd = .simple });
    q.pop(gpa_t);
    try testing.expectEqual(@as(usize, 0), q.items.items.len);
    try testing.expectEqual(@as(usize, 0), q.head);
    // 128 entries: the 64th pop leaves a dead prefix of exactly half.
    for (0..128) |_| try q.items.append(gpa_t, .{ .cmd = .extended });
    while (q.len() != 0) {
        q.pop(gpa_t);
        try testing.expect(q.head < 64 or q.head * 2 < q.items.items.len);
    }
    try testing.expectEqual(@as(usize, 0), q.items.items.len);
    // Longer, with the compaction at a different point.
    for (0..300) |_| try q.items.append(gpa_t, .{ .cmd = .extended });
    while (q.len() != 0) {
        q.pop(gpa_t);
        try testing.expect(q.head < 64 or q.head * 2 < q.items.items.len);
    }
}

test "pipeline: a command sent while a result is being built leaves it alone (PQsendQueryStart)" {
    var m = try started(true, &.{.extended});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff") });
    try m.checkSend();
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try feedAll(&m, &.{tmsg('C', "SELECT 1\x00")});
    var r = try expectResult(&m, .tuples_ok);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 1), r.ntuples);
}

test "pipeline: the error text stays while commands are queued (only an empty queue starts a cycle)" {
    var m = try started(true, &.{ .extended, .extended });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mfirst\x00\x00")});
    try testing.expectEqualStrings("ERROR:  first\n", m.conn_error.items);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try testing.expectEqualStrings("ERROR:  first\n", m.conn_error.items);
}

test "pipeline: a command sent into an aborted pipeline whose last command was just taken moves on at once (pqAppendCmdQueueEntry)" {
    var m = try started(true, &.{ .extended, .sync });
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mx\x00\x00")});
    try expectStatus(&m, .fatal_error);
    try testing.expectEqual(AsyncStatus.pipeline_idle, m.status);
    try testing.expectEqual(PipelineStatus.aborted, m.pipeline);
    try m.checkSend();
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    // The sync is next in the queue: its reply is read, no null first.
    try testing.expectEqual(AsyncStatus.busy, m.status);
    try feedAll(&m, &.{tmsg('Z', "I")});
    try expectStatus(&m, .pipeline_sync);
}

test "pipeline: what an earlier command left being built is dropped when the next one starts (pqPipelineProcessQueue)" {
    var m = try started(true, &.{ .extended, .extended });
    defer m.deinit(gpa_t);
    // A second RowDescription finishes the first result and opens another.
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('T', rd_two) });
    try expectStatus(&m, .tuples_ok);
    try expectTake(&m, .done);
    try feedAll(&m, &.{tmsg('C', "SELECT 0\x00")});
    var r = try expectResult(&m, .command_ok);
    defer r.deinit();
    try testing.expectEqual(@as(usize, 0), r.nfields());
}

test "exitPipeline outside pipeline mode: busy with the queue empty, then an uncollected result (PQexitPipelineMode)" {
    var m = try started(false, &.{.extended});
    defer m.deinit(gpa_t);
    try feedAll(&m, &.{tmsg('C', "SELECT 0\x00")});
    try expectStatus(&m, .command_ok);
    try testing.expectEqual(@as(usize, 0), m.queued());
    try testing.expectEqual(AsyncStatus.busy, m.status);
    try testing.expectError(error.CommandInProgress, m.exitPipeline());
    try feedAll(&m, &.{tmsg('E', "SERROR\x00Mx\x00\x00")});
    try testing.expectEqual(AsyncStatus.ready, m.status);
    try testing.expectError(error.UncollectedResults, m.exitPipeline());
}

test "the empty COPY results after the first are of the COPY's own kind (getCopyResult)" {
    {
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{tmsg('G', "\x00\x00\x00")});
        try expectStatus(&m, .copy_in);
        try expectStatus(&m, .copy_in);
    }
    {
        var m = try started(false, &.{.simple});
        defer m.deinit(gpa_t);
        try feedAll(&m, &.{tmsg('W', "\x00\x00\x00")});
        try expectStatus(&m, .copy_both);
        try expectStatus(&m, .copy_both);
    }
}

test "oidValue: no digits after the tag, a number past the unsigned long (PQoidValue)" {
    const Case = struct { tag: []const u8, oid: u32 };
    for ([_]Case{
        // strtoul finds no digits and returns 0.
        .{ .tag = "INSERT  ", .oid = 0 },
        // ULONG_MAX, as the 32-bit Oid keeps it.
        .{ .tag = "INSERT 99999999999999999999999 1", .oid = 0xFFFF_FFFF },
        .{ .tag = "INSERT 4294967295 1", .oid = 0xFFFF_FFFF },
    }) |case| {
        const r: Result = .{ .gpa = testing.allocator, .status = .command_ok, .command_status = case.tag };
        try testing.expectEqual(case.oid, r.oidValue());
    }
}

test "fieldNumber: the empty name, quotes closing early, a quote in the name, long names (PQfnumber)" {
    {
        // A zero-length name is rejected; the way to name an empty column is "".
        var fields = [_]Field{ plainField(""), plainField("x") };
        const r: Result = .{ .gpa = testing.allocator, .status = .tuples_ok, .fields = &fields };
        try testing.expectEqual(@as(?usize, null), r.fieldNumber(""));
        try testing.expectEqual(@as(?usize, 0), r.fieldNumber("\"\""));
    }
    {
        // A closing quote that is not doubled ends the quoting: "a"B is a + lower(B).
        var fields = [_]Field{plainField("ab")};
        const r: Result = .{ .gpa = testing.allocator, .status = .tuples_ok, .fields = &fields };
        try testing.expectEqual(@as(?usize, 0), r.fieldNumber("\"a\"B"));
    }
    {
        // A column that is literally called "abc" (quotes included) is not what "abc" in quotes names.
        var fields = [_]Field{ plainField("\"abc\""), plainField("abc") };
        const r: Result = .{ .gpa = testing.allocator, .status = .tuples_ok, .fields = &fields };
        try testing.expectEqual(@as(?usize, 1), r.fieldNumber("\"abc\""));
    }
    {
        const long: [256]u8 = @splat('a');
        const longer: [300]u8 = @splat('a');
        var fields = [_]Field{plainField(&long)};
        const r: Result = .{ .gpa = testing.allocator, .status = .tuples_ok, .fields = &fields };
        try testing.expectEqual(@as(?usize, 0), r.fieldNumber(&long));
        // No column has this name: -1, whatever its length.
        try testing.expectEqual(@as(?usize, null), r.fieldNumber(&longer));
    }
}

test "Result.fromComplete: libpq's result of a command's tag alone" {
    var r = try Result.fromComplete(gpa_t, .init("INSERT 0 3"));
    defer r.deinit();
    try testing.expectEqual(Status.command_ok, r.status);
    try testing.expectEqualStrings("INSERT 0 3", r.command_status);
    try testing.expectEqualStrings("3", r.commandTuples());
    try testing.expectEqual(@as(usize, 0), r.ntuples);
    try testing.expectEqual(@as(usize, 0), r.fields.len);
}

test "a machine streaming rows hands a command without a result set over as its tag, then the next result" {
    var m: Machine = .{ .stream_rows = true };
    defer m.deinit(gpa_t);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try m.feed(gpa_t, .bind_complete);
    try m.feed(gpa_t, .no_data);
    try m.feed(gpa_t, .{ .command_complete = "INSERT 0 1" });
    const t = m.take(gpa_t);
    try testing.expectEqualStrings("INSERT 0 1", t.complete.tag());
    try testing.expectEqual(Take.need_input, m.take(gpa_t));
    // A query with rows still ends in a built result (its columns, its count).
    var m2: Machine = .{};
    defer m2.deinit(gpa_t);
    try m2.reserve(gpa_t);
    m2.sent(gpa_t, .extended);
    try m2.feed(gpa_t, .{ .command_complete = "UPDATE 2" });
    var r = m2.take(gpa_t).result;
    defer r.deinit();
    try testing.expectEqualStrings("UPDATE 2", r.command_status);
}

test "a command's tag not taken before the connection is lost is gone with it" {
    var m: Machine = .{ .stream_rows = true };
    defer m.deinit(gpa_t);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try m.feed(gpa_t, .{ .command_complete = "INSERT 0 1" });
    m.lost(gpa_t);
    // The next command's error is its result, not the lost command's tag.
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try m.feed(gpa_t, .{ .error_response = .{ .bytes = "SERROR\x00C42601\x00Mbad\x00\x00" } });
    var r = try expectResult(&m, .fatal_error);
    r.deinit();
}

/// Collects what `end_hook` reports.
const EndRecorder = struct {
    const Seen = struct { kind: trace.QueryKind, outcome: std.meta.Tag(trace.QueryEnd.Outcome), sent_ns: i96, statements: u32, tag_len: usize, rows: u64 = 0, sqlstate: ?[5]u8 = null };
    seen: [4]Seen = undefined,
    n: usize = 0,

    fn hook(r: *EndRecorder) Machine.EndHook {
        return .{ .ctx = r, .ended = ended };
    }

    fn ended(ctx: *anyopaque, e: Machine.QueryEnd) void {
        const r: *EndRecorder = @ptrCast(@alignCast(ctx));
        r.seen[r.n] = .{ .kind = e.kind, .outcome = e.outcome, .sent_ns = e.sent_ns, .statements = e.statements, .tag_len = e.tag.len, .rows = e.rows, .sqlstate = switch (e.outcome) {
            .server_error => |st| st,
            else => null,
        } };
        r.n += 1;
    }
};

test "mutation 2026-12-03: Result.memorySize adds every block, each by its own element size" {
    var fields = [_]Field{
        .{ .name = "x", .table_oid = 0, .column = 0, .type_oid = 25, .type_size = -1, .type_modifier = -1, .format = .text },
        .{ .name = "y", .table_oid = 0, .column = 0, .type_oid = 25, .type_size = -1, .type_modifier = -1, .format = .text },
    };
    var ptypes = [_]u32{ 23, 25, 1043 };
    var cells = [_]?[]const u8{ "a", null, "bc", null };
    var errs = [_]ErrorField{ .{ .code = 'C', .value = "22012" }, .{ .code = 'M', .value = "m" } };
    var cfs = [_]wire.Format{ .text, .binary, .text, .text, .binary };
    var bytes: [11]u8 = @splat(0);
    var msg_text = "ERROR:  division by zero\n".*;
    var q = "SELECT 1/0".*;
    const r: Result = .{
        .gpa = gpa_t,
        .status = .fatal_error,
        .fields = &fields,
        .param_types = &ptypes,
        .cells = &cells,
        .error_fields = &errs,
        .copy_column_formats = &cfs,
        .bytes = &bytes,
        .error_message = &msg_text,
        .error_query = &q,
    };
    const want = @sizeOf(Result) + msg_text.len + q.len + 2 * @sizeOf(Field) + 3 * @sizeOf(u32) +
        4 * @sizeOf(?[]const u8) + 2 * @sizeOf(ErrorField) + 5 * @sizeOf(wire.Format) + bytes.len;
    try testing.expectEqual(want, r.memorySize());
}

fn wideSpy(cp: u21) bool {
    return cp > 0x2e80;
}

test "mutation 2026-12-03: Result.clone keeps the parameter types, the COPY formats and the display of the result" {
    var ptypes = [_]u32{ 23, 25, 1043 };
    var cfs = [_]wire.Format{ .binary, .text, .binary };
    inline for (.{ wire.Format.text, wire.Format.binary }) |copy_format| {
        const hand: Result = .{
            .gpa = gpa_t,
            .status = .copy_out,
            .param_types = &ptypes,
            .copy_format = copy_format,
            .copy_column_formats = &cfs,
            .display = .{ .encoding = .sjis, .wide = wideSpy },
        };
        var c = try hand.clone(gpa_t);
        defer c.deinit();
        try testing.expectEqual(copy_format, c.copy_format);
        try testing.expectEqualSlices(u32, &ptypes, c.param_types);
        try testing.expectEqualSlices(wire.Format, &cfs, c.copy_column_formats);
        try testing.expectEqual(@as(@TypeOf(hand.display.encoding), .sjis), c.display.encoding);
        try testing.expect(c.display.wide == &wideSpy);
        // A copy owns its blocks: it does not point into the original's.
        try testing.expect(c.param_types.ptr != hand.param_types.ptr);
    }
}

test "mutation 2026-12-03: end_hook's tag is the CommandComplete tag up to the 63 bytes libpq keeps" {
    var rec: EndRecorder = .{};
    var m: Machine = .{ .end_hook = rec.hook() };
    defer m.deinit(gpa_t);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    const tag63: [63]u8 = @splat('A');
    try m.feed(gpa_t, tmsg('C', &tag63 ++ "\x00"));
    try testing.expectEqual(@as(usize, 1), rec.n);
    try testing.expectEqual(@as(usize, 63), rec.seen[0].tag_len);
    try testing.expectEqual(@as(u32, 1), rec.seen[0].statements);
}

test "mutation 2026-12-03: only a query is reported to end_hook; a prepare is not, a lost query is, once" {
    var rec: EndRecorder = .{};
    var m: Machine = .{ .end_hook = rec.hook() };
    defer m.deinit(gpa_t);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .prepare);
    m.lost(gpa_t);
    try testing.expectEqual(@as(usize, 0), rec.n);
    // The control: a simple query in the same state is reported.
    var m2: Machine = .{ .end_hook = rec.hook() };
    defer m2.deinit(gpa_t);
    try m2.reserve(gpa_t);
    m2.sent(gpa_t, .simple);
    m2.lost(gpa_t);
    try testing.expectEqual(@as(usize, 1), rec.n);
    try testing.expectEqual(trace.QueryKind.simple, rec.seen[0].kind);
    try testing.expectEqual(@as(std.meta.Tag(trace.QueryEnd.Outcome), .lost), rec.seen[0].outcome);
}

test "mutation 2026-12-03: each queued query ends with the time it was stamped with, the stamp going to the newest" {
    var rec: EndRecorder = .{};
    var m: Machine = .{ .end_hook = rec.hook() };
    defer m.deinit(gpa_t);
    // Stamping with nothing queued changes nothing (and reads no entry).
    m.stampSent(7);
    try testing.expect(m.enterPipeline());
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    m.stampSent(111);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    m.stampSent(222);
    try m.feed(gpa_t, tmsg('C', "SELECT 1\x00"));
    try testing.expectEqual(@as(usize, 1), rec.n);
    try testing.expectEqual(@as(i96, 111), rec.seen[0].sent_ns);
    // Take the first result and the null that ends it: the second is the head.
    try expectStatus(&m, .command_ok);
    try expectTake(&m, .done);
    try m.feed(gpa_t, tmsg('C', "SELECT 1\x00"));
    try testing.expectEqual(@as(usize, 2), rec.n);
    try testing.expectEqual(@as(i96, 222), rec.seen[1].sent_ns);
}

test "mutation 2026-12-03: end_hook counts the rows of a query" {
    var rec: EndRecorder = .{};
    var m: Machine = .{ .end_hook = rec.hook() };
    defer m.deinit(gpa_t);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try feedAll(&m, &.{ tmsg('T', rd_two), tmsg('D', "\x00\x02\x00\x00\x00\x011\xff\xff\xff\xff"), tmsg('D', "\x00\x02\x00\x00\x00\x012\x00\x00\x00\x00"), tmsg('C', "SELECT 2\x00") });
    try testing.expectEqual(@as(usize, 1), rec.n);
    try testing.expectEqual(@as(u64, 2), rec.seen[0].rows);
}

test "mutation 2026-12-03: end_hook reports the SQLSTATE of the first error, only a five-character one, and ok when nothing failed" {
    // An extended query's error: its SQLSTATE; a code of another length or none: null.
    {
        var rec: EndRecorder = .{};
        var m: Machine = .{ .end_hook = rec.hook() };
        defer m.deinit(gpa_t);
        try m.reserve(gpa_t);
        m.sent(gpa_t, .extended);
        try m.feed(gpa_t, tmsg('E', "SERROR\x00C23505\x00Mdup\x00\x00"));
        try testing.expectEqual(@as(usize, 1), rec.n);
        try testing.expectEqualStrings("23505", &rec.seen[0].sqlstate.?);
    }
    {
        var rec: EndRecorder = .{};
        var m: Machine = .{ .end_hook = rec.hook() };
        defer m.deinit(gpa_t);
        try m.reserve(gpa_t);
        m.sent(gpa_t, .extended);
        try m.feed(gpa_t, tmsg('E', "SERROR\x00C235050\x00Mdup\x00\x00"));
        try testing.expectEqual(@as(?[5]u8, null), rec.seen[0].sqlstate);
    }
    {
        var rec: EndRecorder = .{};
        var m: Machine = .{ .end_hook = rec.hook() };
        defer m.deinit(gpa_t);
        try m.reserve(gpa_t);
        m.sent(gpa_t, .extended);
        try m.feed(gpa_t, tmsg('E', "SERROR\x00Mno code\x00\x00"));
        try testing.expectEqual(@as(?[5]u8, null), rec.seen[0].sqlstate);
    }
    // A simple query that fails twice reports the first error's code; one that did not fail ends ok.
    {
        var rec: EndRecorder = .{};
        var m: Machine = .{ .end_hook = rec.hook() };
        defer m.deinit(gpa_t);
        try m.reserve(gpa_t);
        m.sent(gpa_t, .simple);
        try m.feed(gpa_t, tmsg('E', "SERROR\x00C23505\x00Mdup\x00\x00"));
        try expectStatus(&m, .fatal_error);
        try m.feed(gpa_t, tmsg('E', "SERROR\x00C42601\x00Msyntax\x00\x00"));
        try expectStatus(&m, .fatal_error);
        try m.feed(gpa_t, tmsg('Z', "I"));
        try testing.expectEqual(@as(usize, 1), rec.n);
        try testing.expectEqualStrings("23505", &rec.seen[0].sqlstate.?);
    }
    {
        var rec: EndRecorder = .{};
        var m: Machine = .{ .end_hook = rec.hook() };
        defer m.deinit(gpa_t);
        try m.reserve(gpa_t);
        m.sent(gpa_t, .simple);
        try m.feed(gpa_t, tmsg('C', "SET\x00"));
        try expectStatus(&m, .command_ok);
        try m.feed(gpa_t, tmsg('Z', "I"));
        try testing.expectEqual(@as(usize, 1), rec.n);
        try testing.expectEqual(@as(std.meta.Tag(trace.QueryEnd.Outcome), .ok), rec.seen[0].outcome);
    }
}

test "mutation 2026-12-03: an extended EmptyQueryResponse counts a statement and ends the query ok" {
    var rec: EndRecorder = .{};
    var m: Machine = .{ .end_hook = rec.hook() };
    defer m.deinit(gpa_t);
    try m.reserve(gpa_t);
    m.sent(gpa_t, .extended);
    try m.feed(gpa_t, tmsg('I', ""));
    try testing.expectEqual(@as(usize, 1), rec.n);
    try testing.expectEqual(@as(u32, 1), rec.seen[0].statements);
    try testing.expectEqual(@as(std.meta.Tag(trace.QueryEnd.Outcome), .ok), rec.seen[0].outcome);
}
