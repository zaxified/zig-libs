// SPDX-License-Identifier: MIT

//! Connecting, as libpq's PQconnectdb does it, over `std.Io`.
//!
//!     var cfg = try pg.Config.fromConninfo(gpa, "host=db user=app", env, null);
//!     defer cfg.deinit();
//!     var c = try pg.conn.connect(gpa, io, &cfg, &diag);
//!     defer c.close();
//!
//! The order is libpq's:
//! - hosts in the configured order (shuffled with `load_balance_hosts=random`),
//!   each host's addresses in lookup order;
//! - per address, the encryption methods `sslmode` allows: TLS first, then
//!   plaintext (`prefer`), plaintext first (`allow`), one of them only
//!   (`disable`, `require`, `verify-*`); a Unix socket is always plaintext;
//! - the startup machine (`startup.Startup`) to the first ReadyForQuery.
//!
//! What moves on and what stops is libpq's:
//! - a failed socket connect tries the next address, then the next host;
//! - "the database system is starting up" (SQLSTATE 57P03) tries the next host;
//! - a refused TLS handshake, or an ErrorResponse before AuthenticationOk,
//!   reconnects with the next allowed encryption method, else ends;
//! - everything else (a failed authentication by policy, a protocol violation,
//!   a closed connection, an error after AuthenticationOk) ends the attempt
//!   and the whole connect: later hosts are not tried.
//!
//! TLS (`tlsclient`):
//! - `SSLRequest`, then exactly one byte. `S`: the TLS handshake, refused if
//!   any byte is already buffered behind the answer (an injection before
//!   the handshake; CVE-2021-23222). `N`: the next method on the same
//!   connection. `E`: the connection ends, the text unread (it is not
//!   authenticated; CVE-2024-10977).
//! - `sslnegotiation=direct`: TLS at once, and the server must select ALPN
//!   "postgresql". libpq offers it on every handshake; so does this.
//! - The root certificates: `sslrootcert`, else `~/.postgresql/root.crt`;
//!   `system` is the system store. Present, the chain is verified in every
//!   mode (so `require` and `prefer` verify too, as libpq's do). Missing:
//!   `verify-ca` and `verify-full` fail, the other modes do not verify.
//! - `verify-full` checks the host name with libpq's rules (`tlsname`), in
//!   `tlsclient`'s `verify_connection` hook, against `host` (not `hostaddr`).
//! - SNI carries `host` when `sslsni=1` and the host is not an address
//!   (libpq's test: only digits and dots, or a colon).
//! - `ssl_min_protocol_version` / `ssl_max_protocol_version`: TLS 1.2 and 1.3
//!   (`tlsclient` has nothing older: a minimum below 1.2 is 1.2, a maximum
//!   below it cannot connect).
//!
//! - A client certificate (`sslcert`, `sslkey`, `sslpassword`,
//!   `sslcertmode`), CRLs (`sslcrl`, `sslcrldir`) and `sslkeylogfile`, with
//!   libpq's file rules (SPEC.md, "Connecting").
//!
//! - SCRAM-SHA-256-PLUS over TLS (`channel_binding`), bound to the server
//!   certificate's `tls-server-end-point` hash.
//!
//! - `target_session_attrs` as libpq's CONNECTION_CHECK_TARGET decides it,
//!   with the second pass of `prefer-standby`.
//! - `connect_timeout` per address, the whole attempt (on an `Io` that can
//!   run a task concurrently; a single-threaded one connects unbounded).
//! - TCP keepalives (libpq's options, applied to a TCP socket as it is made)
//!   and `requirepeer` (a Unix socket's server user, from SO_PEERCRED and the
//!   password database read through `Config.env`; Linux only).
//!
//! Queries (SPEC.md, "Queries"): the synchronous calls (`exec`, …), their
//! `send…` forms with `getResult`, and pipeline mode, over `query.Machine`
//! (libpq's async state, sans I/O). Waiting without a command
//! (`consumeInput`, `waitNotification`) is bounded here, on a task.

const std = @import("std");
const tlsclient = @import("tlsclient");
const keycodec = @import("keycodec");
const config = @import("config.zig");
const startup = @import("startup.zig");
const wire = @import("wire.zig");
const frame = @import("frame.zig");
const tlsname = @import("tlsname.zig");
const x509 = @import("x509");
const scram = @import("scram.zig");
const gss = @import("gss.zig");
const gssenc = @import("gssenc.zig");
const netaddr = @import("netaddr");
const bounded = @import("deadline").run;
/// The result machinery (`query.zig`); `pgq` because `Conn.query` is a method.
const pgq = @import("query.zig");
const message = @import("message.zig");
const ServerError = @import("server_error.zig").ServerError;
const encoding = @import("encoding.zig");
const escape = @import("escape.zig");
const trace = @import("trace.zig");
const oauth = @import("oauth.zig");
const trace_mod = trace;

const net = std.Io.net;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const Allocator = std.mem.Allocator;
const Certificate = std.crypto.Certificate;

pub const default_port: u16 = 5432;

/// The text of the error result for a connection lost under a command.
const lost_text = "connection to the server lost\n";
/// libpq's text when the server closed the connection under a command
/// (fe-misc.c pqReadData, definitelyEOF).
const closed_text = "server closed the connection unexpectedly\n" ++
    "\tThis probably means the server terminated abnormally\n" ++
    "\tbefore or while processing the request.\n";
/// The ALPN protocol PostgreSQL 17+ servers speak.
pub const alpn_protocol = "postgresql";

/// libpq's limits on what an unauthenticated server may send during startup:
/// an authentication request or NegotiateProtocolVersion of at most 2000
/// bytes, an ErrorResponse of at most 30000.
const max_auth_message = 2000;
const max_error_message = 30000;
/// The largest message accepted after AuthenticationOk (ParameterStatus,
/// NoticeResponse, BackendKeyData).
const max_startup_message = 1 << 16;
/// The most messages a startup may take (libpq has no limit; a real one
/// takes about thirty).
const max_startup_messages = 10_000;

/// What a connection is made with (`Config.zig`).
pub const Config = @import("Config.zig");
pub const NoticeHandler = Config.NoticeHandler;

/// A NOTIFY delivered to this connection (PQnotifies), owned.
pub const Notification = struct {
    pid: i32,
    channel: []u8,
    payload: []u8,

    pub fn deinit(n: *Notification, gpa: Allocator) void {
        gpa.free(n.channel);
        gpa.free(n.payload);
        n.* = undefined;
    }
};

/// A byte stream to the server: what the protocol (and TLS, when the
/// configuration asks for it) runs over. The default is a TCP or Unix
/// socket; `Config.dial` can hand over anything else (a proxy, a tunnel, an
/// in-memory pipe in a test).
pub const Transport = struct {
    /// Buffered over the slice `Dialer.dial` was given (at least
    /// `tlsclient.Client.min_buffer_len` bytes, as TLS needs).
    reader: *Reader,
    /// Buffered over the slice `Dialer.dial` was given.
    writer: *Writer,
    ctx: ?*anyopaque = null,
    vtable: *const VTable,

    pub const VTable = struct {
        /// Ends the stream; the reader and writer are not used after it.
        close: *const fn (ctx: ?*anyopaque, io: std.Io) void,
        /// Whether the reader's last `error.ReadFailed` was the task's
        /// cancellation (std.Io's `error.Canceled` underneath).
        readCanceled: *const fn (ctx: ?*anyopaque) bool = neverCanceled,
    };

    fn neverCanceled(_: ?*anyopaque) bool {
        return false;
    }
};

/// Where a dialer connects: the configured host (null for a `hostaddr`
/// alone) and one of its addresses, in libpq's order. Valid during the
/// `dial` call only.
pub const DialTarget = struct {
    host_name: ?[]const u8,
    address: union(enum) { ip: net.IpAddress, unix: []const u8 },
};

pub const DialError = std.Io.Cancelable || error{
    /// This address cannot be reached: the next one is tried, as after a
    /// failed socket connect.
    ConnectFailed,
};

/// Makes the transport for one address (`Config.dial`). `read_buffer` and
/// `write_buffer` are the connection's, valid until the transport is closed;
/// the transport's reader and writer buffer over them.
pub const Dialer = struct {
    ctx: ?*anyopaque = null,
    dial: *const fn (ctx: ?*anyopaque, io: std.Io, target: DialTarget, read_buffer: []u8, write_buffer: []u8) DialError!Transport,
};

/// The default transport: a socket.
const Socket = struct {
    stream: net.Stream,
    r: net.Stream.Reader,
    w: net.Stream.Writer,

    const vtable: Transport.VTable = .{ .close = close, .readCanceled = readCanceled };

    fn close(ctx: ?*anyopaque, io: std.Io) void {
        const s: *Socket = @ptrCast(@alignCast(ctx.?));
        s.stream.close(io);
    }

    fn readCanceled(ctx: ?*anyopaque) bool {
        const s: *Socket = @ptrCast(@alignCast(ctx.?));
        return if (s.r.err) |e| e == error.Canceled else false;
    }
};

/// The parameters of `Conn.query` / `Conn.exec`.
pub const Args = struct {
    /// Null is SQL NULL.
    values: []const ?[]const u8 = &.{},
    /// Type OIDs, 0 to let the server infer one; empty for all inferred.
    types: []const u32 = &.{},
    /// The values' formats: empty (all text), one (for all) or one per value.
    formats: []const wire.Format = &.{},
    /// The result columns' formats, by the same rule: empty is all text
    /// (libpq's default).
    result_formats: []const wire.Format = &.{},
    /// How the statement is sent; null: `Config.exec_mode`.
    mode: ?Config.ExecMode = null,
    /// How long the call may take, its rows included; past it the command
    /// is canceled at the server and the call fails with `error.Timeout`.
    /// Null: no bound. Needs an `Io` that runs a task concurrently (on a
    /// single-threaded one the wait is not bounded).
    timeout: ?std.Io.Duration = null,
};

/// The options of `Conn.simpleQuery` and `Conn.batch`.
pub const CallOptions = struct {
    /// As `Args.timeout`, for the whole script or batch.
    timeout: ?std.Io.Duration = null,
};

/// Why a request was refused before anything was sent (the connection is
/// as it was).
pub const RequestError = error{
    /// SQL text or a name with an embedded NUL.
    EmbeddedNul,
    /// More parameters or bytes than the protocol's fields hold.
    TooLarge,
    /// Formats that do not match the values.
    InvalidArgument,
};

/// What reading the replies can fail with.
pub const ReplyError = Allocator.Error || std.Io.Cancelable || error{
    /// `Args.timeout` / the call's timeout passed. The server was asked to
    /// cancel the command and its answer read: the connection is usable
    /// (unless the answer did not come within `Config.cancel_drain_timeout`;
    /// then it is closed). `error.Canceled` (the task was canceled) is
    /// handled the same way.
    Timeout,
    /// The server refused the command (`Conn.serverError()` has it); the
    /// connection is usable.
    ServerError,
    /// An earlier transport or protocol failure ended the connection.
    ConnectionBroken,
    /// The connection failed now; it is broken from here on.
    ConnectionLost,
    /// The server sent something the protocol does not allow here.
    ProtocolViolation,
    /// A backend message over `Config.max_message_len`.
    MessageTooLarge,
    /// The statement started a COPY, which `query` / `simpleQuery` do not
    /// carry (`copyIn` / `copyOut` do): the COPY was ended (a COPY IN
    /// failed, a COPY OUT's data dropped) and the connection goes on. In a
    /// batch the connection is closed.
    CopyNotSupported,
    /// `copyIn` / `copyOut`: the statement did not start a COPY of that
    /// direction (it ran to its end, or its COPY was ended).
    NotACopy,
};

/// What `query`, `exec` and `simpleQuery` fail with.
pub const CallError = RequestError || ReplyError;

/// What `Rows.next` and `Results.next` fail with.
pub const RowsError = ReplyError || error{
    /// Another call on the connection drained these rows (D3).
    RowsClosed,
};

/// One row, borrowed: valid until the next `next()` (or another call on the
/// connection).
pub const Row = struct {
    values: []const ?[]const u8,
    /// The DataRow it was read from.
    raw: wire.DataRow,

    /// The value of column `i` (null: SQL NULL, or no such column).
    pub fn get(r: Row, i: usize) ?[]const u8 {
        return if (i < r.values.len) r.values[i] else null;
    }

    pub fn isNull(r: Row, i: usize) bool {
        return r.get(i) == null;
    }

    pub fn len(r: Row) usize {
        return r.values.len;
    }
};

/// The rows of one result, streamed (`Conn.query`, and each statement of
/// `Conn.simpleQuery`). Nothing is allocated per row. It borrows the
/// connection: `deinit` it before `Conn.close`.
pub const Rows = struct {
    c: *Conn,
    gen: u32,
    /// Whose rows these are: a lone query's (its end is the command's
    /// end), a simple query's statement or a batch item's (its end is one
    /// result's end; the script or batch reads on).
    mode: Mode = .single,
    state: State = .start,
    fields: []pgq.Field = &.{},
    names: []u8 = &.{},
    values: []?[]const u8 = &.{},
    complete_: ?pgq.Complete = null,

    const State = enum { start, rows, finished, failed };
    const Mode = enum { single, script, batch };

    /// Reads up to the start of the result (or its end, or the command's).
    fn begin(r: *Rows) ReplyError!void {
        while (true) switch (try r.c.pump()) {
            .columns => |rd| return r.setColumns(rd),
            // A row before any columns (a stream out of step).
            .row => {
                r.c.desync();
                return error.ProtocolViolation;
            },
            .result => |res| return r.finishWith(res),
            .complete => |cpl| return r.finishComplete(cpl),
            .done => {
                r.c.cursor_open = false;
                r.state = .failed;
                r.c.desync();
                return error.ProtocolViolation;
            },
        };
    }

    fn setColumns(r: *Rows, rd: wire.RowDescription) Allocator.Error!void {
        const gpa = r.c.gpa;
        var name_len: usize = 0;
        var it = rd.iterator();
        while (it.next()) |col| name_len += col.name.len;
        r.freeColumns();
        errdefer r.freeColumns();
        r.names = try gpa.alloc(u8, name_len);
        r.fields = try gpa.alloc(pgq.Field, rd.count);
        r.values = try gpa.alloc(?[]const u8, rd.count);
        var off: usize = 0;
        it = rd.iterator();
        var i: usize = 0;
        while (it.next()) |col| : (i += 1) {
            @memcpy(r.names[off..][0..col.name.len], col.name);
            r.fields[i] = .{
                .name = r.names[off..][0..col.name.len],
                .table_oid = col.table_oid,
                .column = col.attnum,
                .type_oid = col.type_oid,
                .type_size = col.typlen,
                .type_modifier = col.typmod,
                .format = col.format,
            };
            off += col.name.len;
        }
        r.state = .rows;
    }

    /// A finished result ends this one: its tag, or its error.
    fn finishWith(r: *Rows, res0: pgq.Result) ReplyError!void {
        var res = res0;
        defer res.deinit();
        switch (res.status) {
            .tuples_ok, .command_ok, .empty_query => try r.finishComplete(.init(res.command_status)),
            .fatal_error => {
                r.state = .failed;
                // The command is over at the server: read to its end, so the
                // connection is ready for the next one. A batch reads on
                // itself (the rest up to the sync point is aborted).
                if (r.mode != .batch) try r.toEnd();
                return error.ServerError;
            },
            .copy_in, .copy_out, .copy_both => {
                r.state = .failed;
                if (r.mode == .batch) {
                    r.c.cursor_open = false;
                    r.c.m.lost(r.c.gpa);
                    r.c.desync();
                } else try r.toEnd(); // leaves the COPY
                return error.CopyNotSupported;
            },
            // Partial results come only through libpq.setSingleRowMode / setChunkedRowsMode.
            .nonfatal_error, .pipeline_sync, .pipeline_aborted, .single_tuple, .tuples_chunk => {
                r.state = .failed;
                r.c.desync();
                return error.ProtocolViolation;
            },
        }
    }

    /// The command ended well with this tag.
    fn finishComplete(r: *Rows, cpl: pgq.Complete) ReplyError!void {
        r.complete_ = cpl;
        r.state = .finished;
        if (r.mode == .single) try r.toEnd();
    }

    /// Reads the rest of the command (to ReadyForQuery).
    fn toEnd(r: *Rows) ReplyError!void {
        try r.c.drainCursor();
        r.gen = r.c.cursor_gen;
    }

    /// The columns (empty for a command without a result set).
    pub fn columns(r: *const Rows) []const pgq.Field {
        return r.fields;
    }

    /// The next row; null at the end of the result (then `complete()`).
    pub fn next(r: *Rows) RowsError!?Row {
        if (r.gen != r.c.cursor_gen) return error.RowsClosed;
        switch (r.state) {
            .finished, .failed => return null,
            .start => unreachable, // begin() ran
            .rows => {},
        }
        r.state = .failed; // until this read ends well
        switch (try r.c.pump()) {
            .row => |row| {
                var it = row.iterator();
                var i: usize = 0;
                while (it.next()) |v| : (i += 1) r.values[i] = v;
                r.state = .rows;
                return .{ .values = r.values, .raw = row };
            },
            .result => |res| {
                try r.finishWith(res);
                return null;
            },
            .complete => |cpl| {
                try r.finishComplete(cpl);
                return null;
            },
            .columns, .done => {
                r.c.desync();
                return error.ProtocolViolation;
            },
        }
    }

    /// How the command ended, once `next()` returned null.
    pub fn complete(r: *const Rows) ?pgq.Complete {
        return r.complete_;
    }

    /// The rows not yet read, materialised into one result (libpq's
    /// PGresult shape, `query.Result`), owned by the caller.
    pub fn collect(r: *Rows, gpa: Allocator) RowsError!pgq.Result {
        var col = try pgq.Collector.init(gpa, r.fields);
        errdefer col.deinit(gpa);
        while (try r.next()) |row| try col.addRow(gpa, row.raw);
        return col.finish(gpa, if (r.complete_) |*cpl| cpl.tag() else "");
    }

    /// Drains what is left of the command (unless another call already
    /// did) and frees the columns. A failure while draining leaves the
    /// connection broken.
    pub fn deinit(r: *Rows) void {
        if (r.gen == r.c.cursor_gen and r.c.cursor_open and r.mode == .single) r.c.drainCursor() catch {};
        r.freeColumns();
        r.* = undefined;
    }

    fn freeColumns(r: *Rows) void {
        const gpa = r.c.gpa;
        gpa.free(r.fields);
        gpa.free(r.names);
        gpa.free(r.values);
        r.fields = &.{};
        r.names = &.{};
        r.values = &.{};
    }
};

/// The results of a simple query, one per statement.
pub const Results = struct {
    rows: Rows,
    started: bool = false,

    /// The next statement's rows; null once the command is done. Rows of
    /// the previous statement not yet read are skipped.
    pub fn next(res: *Results) RowsError!?*Rows {
        const r = &res.rows;
        if (r.gen != r.c.cursor_gen) return error.RowsClosed;
        if (res.started) {
            while (r.state == .rows) _ = try r.next();
            if (r.state == .failed) return null;
        }
        res.started = true;
        r.complete_ = null;
        r.state = .start;
        while (true) switch (try r.c.pump()) {
            .columns => |rd| {
                try r.setColumns(rd);
                return r;
            },
            .row => unreachable, // streamRow refuses a row before columns
            .result => |x| {
                r.freeColumns();
                try r.finishWith(x);
                return r;
            },
            .complete => |cpl| {
                r.freeColumns();
                try r.finishComplete(cpl);
                return r;
            },
            .done => {
                r.c.cursor_open = false;
                r.state = .failed;
                return null;
            },
        };
    }

    /// Drains the rest of the command and frees.
    pub fn deinit(res: *Results) void {
        const r = &res.rows;
        if (r.gen == r.c.cursor_gen and r.c.cursor_open) r.c.drainCursor() catch {};
        r.freeColumns();
        res.* = undefined;
    }
};

/// A prepared statement (`Conn.prepare`): its server-side name, its
/// parameters' types and its result columns as the server described them.
/// It is its connection's: use it there only, and `deinit` it before
/// `Conn.close`. `close()` deallocates it at the server; one not closed
/// lives until the session ends. DEALLOCATE ALL and DISCARD ALL make every
/// statement prepared before them `error.StatementClosed`.
pub const Statement = struct {
    c: *Conn,
    name_buf: [24]u8 = undefined,
    name_len: u8 = 0,
    epoch: u32,
    closed: bool = false,
    /// The Describe's result: `fields` and `param_types`.
    desc: pgq.Result,

    pub fn name(st: *const Statement) []const u8 {
        return st.name_buf[0..st.name_len];
    }

    /// The parameters' type OIDs, as the server resolved them.
    pub fn paramTypes(st: *const Statement) []const u32 {
        return st.desc.param_types;
    }

    /// The result columns (empty for a statement without a result set).
    pub fn columns(st: *const Statement) []const pgq.Field {
        return st.desc.fields;
    }

    fn check(st: *const Statement) error{StatementClosed}!void {
        if (st.closed or st.epoch != st.c.statement_epoch) return error.StatementClosed;
    }

    /// As `Conn.query`, with this statement (Bind, Describe portal,
    /// Execute, Sync); `args.types` must be empty.
    pub fn query(st: *const Statement, args: Args) (CallError || error{StatementClosed})!Rows {
        const c = st.c;
        try c.beginCall();
        try st.check();
        c.setDeadline(args.timeout);
        try c.sendBound(st.name(), args, null);
        var rows: Rows = .{ .c = c, .gen = c.cursor_gen };
        errdefer rows.deinit();
        try rows.begin();
        return rows;
    }

    /// As `Conn.exec`, with this statement.
    pub fn exec(st: *const Statement, args: Args) (CallError || error{StatementClosed})!pgq.Complete {
        var rows = try st.query(args);
        defer rows.deinit();
        while (rows.next() catch |e| return switch (e) {
            error.RowsClosed => unreachable, // nothing else ran
            else => |x| x,
        }) |_| {}
        return rows.complete().?;
    }

    /// Deallocates it at the server (Close, Sync). A stale statement
    /// (DEALLOCATE ALL, DISCARD ALL) is only marked closed.
    pub fn close(st: *Statement, opts: CallOptions) CallError!void {
        const c = st.c;
        try c.beginCall();
        if (st.closed) return;
        if (st.epoch != c.statement_epoch) {
            st.closed = true;
            return;
        }
        c.setDeadline(opts.timeout);
        c.sendStart() catch |e| return Conn.callError(e);
        wire.writeClose(c.writer(), .statement, st.name()) catch |e| return Conn.callError(c.encodeFailed(e));
        c.sendDone(.close, null, null) catch |e| return Conn.callError(e);
        c.cursor_open = true;
        var rows: Rows = .{ .c = c, .gen = c.cursor_gen };
        defer rows.deinit();
        try rows.begin();
        st.closed = true;
    }

    /// Frees the description (the statement stays at the server unless
    /// `close` ran).
    pub fn deinit(st: *Statement) void {
        st.desc.deinit();
        st.* = undefined;
    }
};

/// A COPY FROM STDIN in progress (`Conn.copyIn`). It borrows the
/// connection: `finish`, `abort` or `deinit` it before the next call (which
/// would otherwise end it, D3: CopyFail).
pub const CopyIn = struct {
    c: *Conn,
    gen: u32,
    /// The overall format and each column's, as the server announced them.
    format: wire.Format,
    column_formats: []wire.Format,
    w: std.Io.Writer,

    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    /// Where the data goes; each buffer's worth is one CopyData message.
    pub fn writer(ci: *CopyIn) *std.Io.Writer {
        return &ci.w;
    }

    fn open(ci: *const CopyIn) bool {
        return ci.gen == ci.c.cursor_gen and ci.c.cursor_open and ci.c.m.status == .copy_in;
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const ci: *CopyIn = @fieldParentPtr("w", w);
        const c = ci.c;
        if (!ci.open() or c.broken) return error.WriteFailed;
        const cw = c.writer();
        if (w.end > 0) {
            wire.writeCopyData(cw, w.buffered()) catch return ci.failed();
            w.end = 0;
        }
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            if (d.len > 0) wire.writeCopyData(cw, d) catch return ci.failed();
            n += d.len;
        }
        const last = data[data.len - 1];
        if (last.len > 0) for (0..splat) |_| {
            wire.writeCopyData(cw, last) catch return ci.failed();
        };
        return n + last.len * splat;
    }

    fn failed(ci: *CopyIn) std.Io.Writer.Error {
        ci.c.broken = true;
        return error.WriteFailed;
    }

    /// Sends what is buffered and CopyDone, then reads the command's end:
    /// its `Complete` (rows copied), or the server's error.
    pub fn finish(ci: *CopyIn) (ReplyError || error{RowsClosed})!pgq.Complete {
        return ci.end(null);
    }

    /// Fails the COPY (CopyFail with `reason`; what is buffered is
    /// dropped) and reads the server's answer: `serverError()` then holds
    /// its 57014 "COPY from stdin failed: <reason>".
    pub fn abort(ci: *CopyIn, reason: []const u8) (ReplyError || error{ RowsClosed, EmbeddedNul })!void {
        if (std.mem.indexOfScalar(u8, reason, 0) != null) return error.EmbeddedNul;
        ci.w.end = 0;
        _ = ci.end(reason) catch |e| switch (e) {
            error.ServerError => return,
            else => |x| return x,
        };
    }

    fn end(ci: *CopyIn, reason: ?[]const u8) (ReplyError || error{RowsClosed})!pgq.Complete {
        const c = ci.c;
        if (!ci.open()) return error.RowsClosed;
        if (c.broken) return c.lostCommand();
        ci.w.flush() catch return c.lostCommand();
        const w = c.writer();
        if (reason) |m| {
            wire.writeCopyFail(w, m) catch return c.lostCommand();
        } else wire.writeCopyDone(w) catch return c.lostCommand();
        c.m.copyInEnded();
        return c.copyEnd();
    }

    /// Frees it; a COPY still open is failed (CopyFail) and read to its end.
    pub fn deinit(ci: *CopyIn) void {
        if (ci.open()) ci.abort(Conn.copy_abandoned) catch {};
        ci.c.gpa.free(ci.w.buffer);
        ci.c.gpa.free(ci.column_formats);
        ci.* = undefined;
    }
};

/// A COPY TO STDOUT in progress (`Conn.copyOut`). It borrows the
/// connection: `finish` or `deinit` it before the next call (which would
/// otherwise drop the rest of the data, D3).
pub const CopyOut = struct {
    c: *Conn,
    gen: u32,
    format: wire.Format,
    column_formats: []wire.Format,
    r: std.Io.Reader,
    /// What is left of the current CopyData message (borrowed: `held`).
    rest: []const u8 = &.{},
    /// The server's CopyDone (or its error) was read.
    ended: bool = false,
    /// Why the reader failed (`error.ReadFailed`).
    err: ?ReplyError = null,

    const vtable: std.Io.Reader.VTable = .{ .stream = stream };

    /// The data, each CopyData message's bytes in turn; the end of the
    /// stream is the server's CopyDone. On `error.ReadFailed`, `failure()`
    /// says why.
    pub fn reader(co: *CopyOut) *std.Io.Reader {
        return &co.r;
    }

    pub fn failure(co: *const CopyOut) ?ReplyError {
        return co.err;
    }

    /// The next CopyData message whole (borrowed until the next read), or
    /// null at the end. After reads through `reader()`, what it holds
    /// buffered comes first (the rest of a message, or more).
    pub fn next(co: *CopyOut) (ReplyError || error{RowsClosed})!?[]const u8 {
        if (co.r.bufferedLen() > 0) {
            const b = co.r.buffered();
            co.r.toss(b.len);
            return b;
        }
        if (co.rest.len > 0) {
            const r = co.rest;
            co.rest = &.{};
            return r;
        }
        if (co.ended) return null;
        if (co.gen != co.c.cursor_gen) return error.RowsClosed;
        const d = try co.c.copyNext();
        if (d == null) co.ended = true;
        return d;
    }

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const co: *CopyOut = @fieldParentPtr("r", r);
        if (co.rest.len == 0) {
            co.rest = (co.next() catch |e| {
                co.err = switch (e) {
                    error.RowsClosed => error.ProtocolViolation,
                    else => |x| x,
                };
                return error.ReadFailed;
            }) orelse return error.EndOfStream;
        }
        const n = try w.write(limit.sliceConst(co.rest));
        co.rest = co.rest[n..];
        return n;
    }

    /// Drops the data not read yet and reads the command's end: its
    /// `Complete` (rows copied), or the server's error.
    pub fn finish(co: *CopyOut) (ReplyError || error{RowsClosed})!pgq.Complete {
        if (co.gen != co.c.cursor_gen) return error.RowsClosed;
        co.rest = &.{};
        co.r.toss(co.r.bufferedLen());
        try co.c.leaveCopy(); // what is left of the data is dropped
        return co.c.copyEnd();
    }

    pub fn deinit(co: *CopyOut) void {
        if (co.gen == co.c.cursor_gen and co.c.cursor_open) co.c.drainCursor() catch {};
        co.c.gpa.free(co.r.buffer);
        co.c.gpa.free(co.column_formats);
        co.* = undefined;
    }
};

/// A COPY BOTH in progress (`Conn.copyBoth`: START_REPLICATION on a
/// replication connection): data both ways at once. `next()` gives the
/// server's CopyData messages (null once the server ended its side),
/// `writer()` sends this side's (each `flush` sends what is buffered: a
/// standby status update goes out at once). `finish()` ends this side
/// (CopyDone), drops what the server still sends of its data and reads the
/// command's end.
pub const CopyBoth = struct {
    c: *Conn,
    gen: u32,
    format: wire.Format,
    column_formats: []wire.Format,
    w: std.Io.Writer,
    server_ended: bool = false,

    const vtable: std.Io.Writer.VTable = .{ .drain = drain };

    pub fn writer(cb: *CopyBoth) *std.Io.Writer {
        return &cb.w;
    }

    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const cb: *CopyBoth = @fieldParentPtr("w", w);
        const c = cb.c;
        if (cb.gen != c.cursor_gen or c.broken) return error.WriteFailed;
        switch (c.m.status) {
            .copy_both, .copy_in => {},
            else => return error.WriteFailed,
        }
        const cw = c.writer();
        if (w.end > 0) {
            wire.writeCopyData(cw, w.buffered()) catch return cb.failed();
            w.end = 0;
        }
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            if (d.len > 0) wire.writeCopyData(cw, d) catch return cb.failed();
            n += d.len;
        }
        const last = data[data.len - 1];
        if (last.len > 0) for (0..splat) |_| {
            wire.writeCopyData(cw, last) catch return cb.failed();
        };
        // A COPY BOTH is a conversation: what is written goes out now.
        c.flush() catch return cb.failed();
        return n + last.len * splat;
    }

    fn failed(cb: *CopyBoth) std.Io.Writer.Error {
        cb.c.broken = true;
        return error.WriteFailed;
    }

    /// The server's next CopyData message (borrowed until the next read),
    /// or null once it ended its side.
    pub fn next(cb: *CopyBoth) (ReplyError || error{RowsClosed})!?[]const u8 {
        if (cb.server_ended) return null;
        if (cb.gen != cb.c.cursor_gen) return error.RowsClosed;
        const d = try cb.c.copyNext();
        if (d == null) cb.server_ended = true;
        return d;
    }

    /// Waits at most `timeout` (null: without bound) for the server's next
    /// message, without ending anything when the time runs out: true when
    /// `next()` will not wait for the server (a message, the end of its
    /// side or a failure is here), false when the time passed first. A
    /// replication client polls with the time left to its next standby
    /// status update (pglogrepl's ReceiveMessage under a deadline); the
    /// call's `timeout` instead bounds the whole stream. What this side has
    /// buffered is sent first; the slice the last `next()` gave is released.
    pub fn poll(cb: *CopyBoth, timeout: ?std.Io.Duration) (ReplyError || error{ RowsClosed, ConcurrencyUnavailable })!bool {
        if (cb.server_ended) return true;
        const c = cb.c;
        if (cb.gen != c.cursor_gen) return error.RowsClosed;
        switch (c.m.status) {
            .copy_out, .copy_both => {},
            else => return true,
        }
        c.releaseHeld();
        if (c.broken) return true;
        cb.w.flush() catch return true;
        {
            const old = c.io.swapCancelProtection(.blocked);
            defer _ = c.io.swapCancelProtection(old);
            c.flush() catch {
                c.broken = true;
                return true;
            };
        }
        c.decryptBuffered() catch {};
        if (c.broken or c.messageBuffered() or c.largeMessageNext()) return true;
        c.waitInput(timeout) catch |e| switch (e) {
            error.Canceled => return c.interrupt(.canceled),
            error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
            else => c.broken = true,
        };
        c.decryptBuffered() catch {};
        return c.broken or c.messageBuffered() or c.largeMessageNext();
    }

    /// Ends this side (what is buffered, then CopyDone), drops the rest of
    /// the server's data and reads the command's end: the last result's
    /// tag (a timeline switch sends a result set before it).
    pub fn finish(cb: *CopyBoth) (ReplyError || error{RowsClosed})!pgq.Complete {
        const c = cb.c;
        if (cb.gen != c.cursor_gen) return error.RowsClosed;
        cb.w.flush() catch return c.lostCommand();
        switch (c.m.status) {
            .copy_both, .copy_in => {
                wire.writeCopyDone(c.writer()) catch return c.lostCommand();
                c.m.copyInEnded();
            },
            else => {},
        }
        try c.leaveCopy();
        var last: ?pgq.Complete = null;
        var refused = false;
        // From here the COPY BOTH is over for this object (`RowsClosed`).
        c.cursor_gen +%= 1;
        defer c.cursor_open = false;
        while (true) switch (try c.pump()) {
            .result => |r0| {
                var r = r0;
                defer r.deinit();
                switch (r.status) {
                    .fatal_error => refused = true,
                    else => last = .init(r.command_status),
                }
            },
            .complete => |cpl| last = cpl,
            .columns, .row => {},
            .done => if (c.m.status == .idle) break,
        };
        if (refused) return error.ServerError;
        return last orelse .init("");
    }

    pub fn deinit(cb: *CopyBoth) void {
        if (cb.gen == cb.c.cursor_gen and cb.c.cursor_open) _ = cb.finish() catch {};
        cb.c.gpa.free(cb.w.buffer);
        cb.c.gpa.free(cb.column_formats);
        cb.* = undefined;
    }
};

/// What `Batch.next` gives, in the order the commands were queued.
pub const Item = union(enum) {
    /// A query's result set: read its rows before the next `next()` (rows
    /// left unread are skipped). Its `complete()` follows the last row.
    rows: *Rows,
    /// A query without a result set (an INSERT, a SET, an empty query).
    complete: pgq.Complete,
    /// The server refused this query (`Conn.serverError()` has it); the
    /// queries after it up to the sync point are `aborted`.
    server_error: *const ServerError,
    /// Skipped by the server after an earlier error, up to the sync point.
    aborted,
    /// A sync point was reached: the queries before it are committed (or,
    /// after an error, rolled back) as one implicit transaction.
    sync,
};

/// A pipeline on one connection (`Conn.batch`).
pub const Batch = struct {
    /// The rows an `Item.rows` points to (one result set at a time).
    rows: Rows,

    fn conn(b: *Batch) *Conn {
        return b.rows.c;
    }

    fn live(b: *Batch) error{RowsClosed}!*Conn {
        const c = b.conn();
        if (b.rows.gen != c.cursor_gen or !c.cursor_open) return error.RowsClosed;
        return c;
    }

    /// Queues one statement (Parse, Bind, Describe portal, Execute; no
    /// Sync). Buffered: it goes out with the next `sync`, `next`, or when the
    /// write buffer fills.
    pub fn query(b: *Batch, sql: []const u8, args: Args) (CallError || error{RowsClosed})!void {
        const c = try b.live();
        if (c.broken) return error.ConnectionBroken;
        c.sendStart() catch |e| return Conn.callError(e);
        if (std.mem.indexOfScalar(u8, sql, 0) != null) return error.EmbeddedNul;
        if (args.types.len > std.math.maxInt(u16)) return error.TooLarge;
        try Conn.checkBind("", args);
        const text = try c.gpa.dupe(u8, sql);
        c.writeExtended(sql, args) catch |e| {
            c.gpa.free(text);
            return Conn.callError(e);
        };
        c.m.stream_rows = true;
        c.sendDone(.extended, text, null) catch |e| return Conn.callError(e);
        c.unsynced += 1;
        c.unsynced_flushed = false;
    }

    /// `query` with a prepared statement (Bind, Describe portal, Execute).
    pub fn queryStatement(b: *Batch, st: *const Statement, args: Args) (CallError || error{ RowsClosed, StatementClosed })!void {
        const c = try b.live();
        if (c.broken) return error.ConnectionBroken;
        if (st.closed or st.epoch != c.statement_epoch) return error.StatementClosed;
        c.sendStart() catch |e| return Conn.callError(e);
        if (args.types.len != 0) return error.InvalidArgument;
        try Conn.checkBind(st.name(), args);
        c.writeBound(st.name(), args) catch |e| return Conn.callError(e);
        c.m.stream_rows = true;
        c.sendDone(.extended, null, st.name()) catch |e| return Conn.callError(e);
        c.unsynced += 1;
        c.unsynced_flushed = false;
    }

    /// A sync point, and everything queued sent.
    pub fn sync(b: *Batch) (ReplyError || error{RowsClosed})!void {
        const c = try b.live();
        if (c.broken) return error.ConnectionBroken;
        try c.queueBatchSync();
    }

    /// The next outcome, reading as needed; null once everything queued
    /// was answered. Queries queued after the last sync point are answered
    /// too: a Flush request asks the server for their results without
    /// ending their transaction.
    pub fn next(b: *Batch) (RowsError)!?Item {
        const c = try b.live();
        const r = &b.rows;
        // The previous result set's rows not read are skipped.
        while (r.state == .rows) _ = try r.next();
        r.freeColumns();
        r.state = .start;
        r.complete_ = null;
        if (c.unsynced != 0 and !c.unsynced_flushed) {
            if (c.broken) return error.ConnectionBroken;
            wire.writeFlush(c.writer()) catch return c.lostCommand();
            c.unsynced_flushed = true;
        }
        while (true) switch (try c.pump()) {
            .columns => |rd| {
                try r.setColumns(rd);
                return .{ .rows = r };
            },
            .row => unreachable, // streamRow refuses a row before columns
            .complete => |cpl| return .{ .complete = cpl },
            .result => |res0| {
                var res = res0;
                defer res.deinit();
                switch (res.status) {
                    .command_ok, .empty_query, .tuples_ok => return .{ .complete = .init(res.command_status) },
                    .fatal_error => return .{ .server_error = &c.last_error.? },
                    .pipeline_aborted => return .aborted,
                    .pipeline_sync => return .sync,
                    .copy_in, .copy_out, .copy_both => {
                        c.cursor_open = false;
                        c.m.lost(c.gpa);
                        c.desync();
                        return error.CopyNotSupported;
                    },
                    .nonfatal_error, .single_tuple, .tuples_chunk => {
                        c.desync();
                        return error.ProtocolViolation;
                    },
                }
            },
            .done => if (c.m.queued() == 0 and c.m.status == .idle) return null,
        };
    }

    /// Drains what is left (a sync point is added after queries that have
    /// none, which commits them) and leaves pipeline mode; a failure while
    /// draining leaves the connection broken.
    pub fn deinit(b: *Batch) void {
        const c = b.conn();
        if (b.rows.gen == c.cursor_gen and c.cursor_open) c.drainCursor() catch {};
        b.rows.freeColumns();
        b.* = undefined;
    }
};

/// What a query call fails with. A server's ErrorResponse is not one of
/// these: it is a result (`.fatal_error`), as in libpq.
pub const QueryError = Allocator.Error || std.Io.Cancelable || error{
    /// An earlier transport or protocol failure ended the connection.
    ConnectionBroken,
    /// The connection failed now; it is broken from here on.
    ConnectionLost,
    /// The server sent something the protocol does not allow here.
    ProtocolViolation,
    /// A backend message over `Config.max_message_len`.
    MessageTooLarge,
    /// A COPY is in progress (libpq: "cannot queue commands during COPY").
    CopyInProgress,
    /// A COPY call without a COPY of that direction in progress (libpq:
    /// "no COPY in progress").
    NoCopyInProgress,
    /// A command is in progress outside pipeline mode (libpq: "another
    /// command is already in progress"), or entering or leaving pipeline
    /// mode while a reply is awaited.
    CommandInProgress,
    /// A synchronous call, or `sendQuery`, in pipeline mode.
    NotAllowedInPipelineMode,
    /// A sync point outside pipeline mode.
    NotInPipelineMode,
    /// Leaving pipeline mode with results not taken or commands queued.
    UncollectedResults,
    /// SQL text or a name with an embedded NUL (the protocol's strings are
    /// NUL-terminated); nothing was sent.
    EmbeddedNul,
    /// More parameters or bytes than the protocol's fields hold.
    TooLarge,
    /// Formats that do not match the values, or types for `execPrepared`.
    InvalidArgument,
};

/// What `consumeInput` and `waitNotification` add: the wait is bounded on
/// a task of its own.
pub const WaitError = QueryError || std.Io.Cancelable || error{
    /// A bounded wait needs an `Io` that runs a task concurrently.
    ConcurrencyUnavailable,
};

/// libpq's PGTransactionStatusType.
pub const TransactionStatus = enum {
    idle,
    /// A command is in progress (its results not all taken).
    active,
    in_transaction,
    /// In a failed transaction block.
    in_error,
    /// The connection is broken.
    unknown,
};

pub const Error = Allocator.Error || std.Io.Cancelable || error{
    /// No address of any host could be reached; `Diagnostic` names the last.
    ConnectionFailed,
    /// `port` is not a number.
    InvalidPort,
    /// `connect_timeout` is not a number.
    InvalidConnectTimeout,
    /// The connection closed or failed in the middle of the exchange.
    ConnectionLost,
    /// `sslmode` requires TLS and the server answered `N`.
    SslNotSupported,
    /// The server answered the SSLRequest with an error, which is not read
    /// (the server is not authenticated yet).
    SslErrorResponse,
    /// The answer to the SSLRequest was neither `S`, `N` nor `E`.
    SslInvalidResponse,
    /// Bytes arrived behind the `S` answer, before the TLS handshake.
    UnencryptedDataAfterSslResponse,
    /// `verify-ca` / `verify-full` and no root certificate file.
    RootCertificateMissing,
    /// The root certificate file holds no usable certificate.
    RootCertificateInvalid,
    /// The system root store could not be read (`sslrootcert=system`).
    SystemRootCertificatesUnavailable,
    /// The TLS handshake failed (an alert, a protocol error, no common version).
    TlsHandshakeFailed,
    /// The server's certificate chain did not verify against the roots.
    ServerCertificateInvalid,
    /// `verify-full`: the certificate does not name `host`, or no `host` is set.
    ServerNameMismatch,
    /// `sslnegotiation=direct` and the server selected no ALPN protocol.
    DirectSslWithoutAlpn,
    /// `ssl_max_protocol_version` below TLS 1.2.
    TlsVersionUnsupported,
    /// `gssencmode=require` and GSS encryption impossible: no provider, no
    /// credentials, a Unix socket, or the server refused it.
    GssEncryptionRequired,
    /// The server answered GSSENCRequest with neither 'G', 'N' nor 'E'.
    GssInvalidResponse,
    /// Bytes arrived behind the 'G' answer, before the GSS exchange.
    UnencryptedDataAfterGssResponse,
    /// The server sent an ErrorResponse during the GSS encryption exchange.
    GssHandshakeRefused,
    /// No host is the kind of server `target_session_attrs` asks for.
    TargetSessionAttrsNotMet,
    /// `Config.after_connect` rejected every host it ran on.
    AfterConnectRejected,
    /// `Config.credentials` had none for an attempt.
    CredentialsUnavailable,
    /// The server answered a cancel request with data instead of closing.
    UnexpectedCancelResponse,
    /// A cancel token for a host the configuration does not have.
    InvalidCancelToken,
    /// `krbsrvname@host` does not fit 512 bytes.
    GssTargetTooLong,
    /// `requirepeer` where the peer's credentials cannot be asked: a system
    /// other than Linux (libpq: "requirepeer parameter is not supported on
    /// this platform"), or a transport from `Config.dial`.
    RequirePeerUnsupported,
    /// `requirepeer`: the socket gave no peer credentials (libpq: "could
    /// not get peer credentials").
    PeerCredentialsUnavailable,
    /// `requirepeer`: the password database could not be read through
    /// `Config.env` (libpq: "could not look up local user ID").
    PeerUserLookupFailed,
    /// `requirepeer`: no user has the peer's ID (libpq: "local user with ID
    /// … does not exist").
    PeerUserUnknown,
    /// `requirepeer` names another user than the server process runs as
    /// (`Diagnostic.message` has libpq's text with both names).
    RequirePeerMismatch,
    /// The system has no secure random source.
    RandomUnavailable,
    /// The client certificate file holds no usable certificate.
    ClientCertificateInvalid,
    /// A client certificate and no private key file (`sslkey`, else
    /// `~/.postgresql/postgresql.key`).
    ClientKeyMissing,
    /// The private key file is not a regular file.
    ClientKeyNotRegular,
    /// The private key file grants group or world access (libpq: at most
    /// 0600, or 0640 when owned by root).
    ClientKeyPermissions,
    /// The private key cannot be read (format, algorithm).
    ClientKeyInvalid,
    /// An encrypted private key and no `sslpassword`.
    ClientKeyPasswordRequired,
    /// `sslpassword` does not open the private key.
    ClientKeyPasswordIncorrect,
    /// The private key does not belong to the client certificate.
    ClientKeyMismatch,
    /// `sslkey` names an OpenSSL engine (`engine:key`); there is no OpenSSL.
    SslEngineUnsupported,
    /// A CRL lists the server's certificate (or one of its issuers).
    CertificateRevoked,
    /// CRL checking is on and no CRL covers a certificate of the chain.
    CrlMissing,
    /// A CRL that covers the chain is expired, not yet valid, badly signed
    /// or malformed.
    CrlInvalid,
    /// `sslcertmode=require` and the server asked for no client certificate.
    ServerDidNotRequestCertificate,
    /// `sslcertmode=require` and there was no certificate to send.
    ClientCertificateNotSent,
} || startup.Error;

/// What went wrong last, for the message a caller shows.
pub const Diagnostic = struct {
    /// The host (index into `Config.hosts`) of the last attempt.
    host_index: ?usize = null,
    /// Every attempt of the connect, in order (libpq accumulates them as
    /// one text): the first `max_attempts`, then only counted.
    attempts: [max_attempts]Attempt = undefined,
    attempt_count: usize = 0,
    attempts_dropped: usize = 0,

    /// The server's SQLSTATE and message, when the server refused.
    sqlstate: ?[5]u8 = null,
    /// A server asked this side to authenticate (libpq's
    /// auth_req_received): it is up and accepting connections, whatever
    /// became of the authentication. What `ping` reads.
    auth_requested: bool = false,
    message_buf: [256]u8 = undefined,
    message_len: usize = 0,
    /// The verdict of the last attempt, also when `attempts` is full.
    last_verdict: ?Attempt.Verdict = null,

    pub const max_attempts = 16;

    /// Why a connect failed, in the terms a user is told (`cause`).
    pub const Cause = enum {
        /// The server refused the password (28P01). PostgreSQL answers the
        /// same for a user that does not exist, so as not to tell them apart.
        wrong_password,
        /// The server asked for a password and none was given.
        password_required,
        /// The server's rules (`pg_hba.conf`) do not let this user in from
        /// here, or the role may not log in (28000).
        not_allowed,
        /// No database of that name (3D000).
        no_such_database,
        /// The server, the role or the database is at its connection limit (53300).
        too_many_connections,
        /// The server is starting up, shutting down or in recovery (57P03).
        starting_up,
        /// The host name did not resolve.
        host_unknown,
        /// No server answered at the address (refused, no route, closed at once).
        no_answer,
        /// `connect_timeout` passed.
        timed_out,
        /// The server's certificate did not verify: not signed by a trusted
        /// root, another host's name, revoked, or no valid CRL for it.
        certificate_not_trusted,
        /// Encryption is required and the server offers none.
        no_encryption,
        /// Anything else: `err` and `message` tell it.
        other,
    };

    /// The cause of the failed connect that returned `err` and filled this
    /// diagnostic, for the last host tried: what an interactive client words
    /// for its user, while which error and SQLSTATE mean what stays here.
    /// Any error is taken (a caller's wider set included); an error that is
    /// not one of the named causes is `.other`.
    pub fn cause(d: *const Diagnostic, err: anyerror) Cause {
        return switch (err) {
            error.ServerError => if (d.sqlstate) |code| sqlstateCause(&code) else .other,
            error.PasswordRequired => .password_required,
            error.ServerCertificateInvalid,
            error.ServerNameMismatch,
            error.CertificateRevoked,
            error.CrlMissing,
            error.CrlInvalid,
            => .certificate_not_trusted,
            error.SslNotSupported, error.GssEncryptionRequired => .no_encryption,
            error.ConnectionFailed => switch (d.last_verdict orelse return .other) {
                .lookup_failed => .host_unknown,
                .unreachable_address => .no_answer,
                .timed_out => .timed_out,
                // a host starting up ends the pass with error.ServerError (57P03)
                else => .other,
            },
            else => .other,
        };
    }

    fn sqlstateCause(code: *const [5]u8) Cause {
        const map = [_]struct { []const u8, Cause }{
            .{ "28P01", .wrong_password },
            .{ "28000", .not_allowed },
            .{ "3D000", .no_such_database },
            .{ "53300", .too_many_connections },
            .{ "57P03", .starting_up },
        };
        for (map) |e| if (std.mem.eql(u8, e[0], code)) return e[1];
        return .other;
    }

    /// One host, or one of its addresses, and how it went.
    pub const Attempt = struct {
        host_index: usize,
        /// The address tried; null for a host skipped before connecting.
        address: ?union(enum) { ip: net.IpAddress, unix } = null,
        outcome: Verdict,
        /// The server's SQLSTATE, when it refused.
        sqlstate: ?[5]u8 = null,
        /// What ended the connect, for `.failed`.
        err: ?Error = null,

        pub const Verdict = enum {
            connected,
            /// The host name did not resolve (or its socket path is too long).
            lookup_failed,
            /// Its port is out of range: skipped, as libpq skips it.
            port_out_of_range,
            /// No connection to the address (or the server closed at once).
            unreachable_address,
            /// `connect_timeout` passed.
            timed_out,
            /// "The database system is starting up" (57P03): the next host.
            starting_up,
            /// Not the kind of server `target_session_attrs` asks for.
            wrong_server,
            /// `Config.after_connect` rejected it.
            rejected,
            /// A TCP address skipped: a keepalive option (`keepalives`,
            /// `keepalives_idle`, `keepalives_interval`, `keepalives_count`,
            /// `tcp_user_timeout`) is not an integer, which libpq reports
            /// as "invalid integer value" and moves on.
            invalid_option,
            /// The connect stopped here (`err`).
            failed,
        };
    };

    /// The attempts recorded.
    pub fn attemptList(d: *const Diagnostic) []const Attempt {
        return d.attempts[0..@min(d.attempt_count, max_attempts)];
    }

    fn record(d: *Diagnostic, a: Attempt) void {
        d.last_verdict = a.outcome;
        if (d.attempt_count < max_attempts) d.attempts[d.attempt_count] = a else d.attempts_dropped += 1;
        d.attempt_count += 1;
    }

    pub fn message(d: *const Diagnostic) []const u8 {
        return d.message_buf[0..d.message_len];
    }

    /// A refusal of this side's own, in libpq's words (`message`).
    fn setText(d: *Diagnostic, comptime fmt: []const u8, args: anytype) void {
        d.sqlstate = null;
        const text: []const u8 = std.fmt.bufPrint(&d.message_buf, fmt, args) catch &d.message_buf;
        d.message_len = text.len;
    }

    fn setServerError(d: *Diagnostic, e: startup.ServerError) void {
        d.sqlstate = if (e.code.len == 5) e.code[0..5].* else null;
        d.message_len = @min(e.message.len, d.message_buf.len);
        @memcpy(d.message_buf[0..d.message_len], e.message[0..d.message_len]);
    }
};

const sock_read_len = tlsclient.Client.min_buffer_len + max_startup_message;
const sock_write_len = tlsclient.Client.min_buffer_len;
const tls_read_len = std.crypto.tls.max_ciphertext_len + max_startup_message;
const tls_write_len = 1 << 14;
const info_len = 1 << 16;
const slab_len = sock_read_len + sock_write_len + tls_read_len + tls_write_len + info_len;

pub const Conn = struct {
    gpa: Allocator,
    io: std.Io,
    /// The byte stream to the server (null between attempts and once
    /// closed): the default socket below, or what `Config.dial` returned.
    transport: ?Transport = null,
    slab: []u8,
    /// The default dialer's socket and its buffered reader and writer.
    sock: Socket = undefined,
    tls: ?tlsclient.Client = null,
    /// GSSAPI session encryption (`gssencmode`), instead of TLS.
    gss_stream: ?gssenc.Stream = null,
    tls_info: tlsclient.Client.ConnectionInfo = undefined,
    /// The host (index into `Config.hosts`) connected to.
    host_index: usize = 0,
    protocol: wire.ProtocolVersion = .v3_0,
    backend_pid: ?i32 = null,
    /// The server asked for a password and one was sent
    /// (PQconnectionUsedPassword).
    used_password: bool = false,
    /// GSS (or SSPI) authenticated the connection (PQconnectionUsedGSSAPI).
    used_gss: bool = false,
    cancel_key_buf: [wire.max_cancel_key_len]u8 = undefined,
    cancel_key_len: usize = 0,
    /// libpq's words for the protocol violation `readBackend` just found
    /// (empty: none, or one libpq has no such text for): `getResult` turns it
    /// into the command's error result, as libpq's pqParseInput3 does.
    violation_buf: [160]u8 = undefined,
    violation_len: usize = 0,
    /// The connection was lost by the server closing it (end of stream), not
    /// by a failed read: libpq's text for the command's result differs.
    lost_eof: bool = false,
    /// The authentication method the server used.
    auth_method: ?startup.Method = null,
    /// ParameterStatus values, owned.
    parameters: std.StringArrayHashMapUnmanaged([]u8) = .empty,
    /// The server's leaf certificate (DER, owned) when TLS is in use.
    peer_certificate: ?[]u8 = null,
    /// The server sent a CertificateRequest on this connection, and whether a
    /// certificate was there to answer it (libpq's `sslcertmode` check).
    cert_requested: bool = false,
    cert_sent: bool = false,
    /// The address connected to, kept for a cancel request (which must go
    /// to that exact address, as libpq's PQcancelCreate copies `raddr`).
    peer_ip: ?net.IpAddress = null,
    peer_unix_buf: [net.UnixAddress.max_len + 1]u8 = undefined,
    peer_unix_len: usize = 0,
    /// Every message, both ways (`Config.tracer`, or libpq's PQtrace).
    tracer: ?trace.Tracer = null,
    /// The pass-through writer that hands the messages sent to `tracer`.
    trace_tee: ?*trace.Tee = null,
    /// libpq.trace's text tracer, owned; `tracer` is it while it is on.
    libpq_trace: ?*trace.LibpqText = null,
    /// OAuth across one connect's attempts (issuer, discovery, the token);
    /// wiped when the connect ends.
    oauth_session: ?oauth.Session = null,
    /// After startup: what libpq's PGconn keeps between queries.
    notice_handler: ?NoticeHandler = null,
    notification_handler: ?Config.NotificationHandler = null,
    max_message_len: u32 = 1 << 30,
    /// Received and not yet taken: `items[notification_head..]`.
    notifications: std.ArrayList(Notification) = .empty,
    notification_head: usize = 0,
    /// `Config.max_pending_notifications`.
    max_pending_notifications: usize = 1 << 16,
    /// NOTIFYs dropped because that many were already waiting, oldest first.
    notifications_dropped: u64 = 0,
    /// The commands sent and their replies (libpq's async state).
    m: pgq.Machine = .{},
    /// A transport or protocol failure ended the connection (libpq's
    /// CONNECTION_BAD): every later call fails with `ConnectionBroken`.
    broken: bool = false,
    /// The stream is out of step (a protocol violation): unlike a lost
    /// connection, what is buffered is not parsed any more.
    desynced: bool = false,
    /// `sslkeylogfile`: the TLS secrets, appended as libpq appends them.
    key_log_file: KeyLogFile = undefined,
    key_log: tlsclient.Client.SslKeyLog = undefined,
    /// The message a streamed row or column list borrows from, until the
    /// next read.
    held: ?Message = null,
    /// `writer()` was handed out since the last `flush`: something may be
    /// written and not sent.
    unflushed: bool = false,
    /// The last server error a call reported (`serverError`).
    last_error: ?ServerError = null,
    /// A `Rows`/`Results` is reading this connection's replies; another call
    /// drains it first (D3). `cursor_gen` tells a drained cursor apart.
    cursor_open: bool = false,
    cursor_gen: u32 = 0,
    /// When the open call must end (its timeout); null: no bound.
    deadline: ?std.Io.Clock.Timestamp = null,
    /// `.cache_statement` / `.cache_describe` (`Config.statement_cache_capacity`).
    cache: std.ArrayList(CacheEntry) = .empty,
    cache_tick: u64 = 0,
    /// The `statement_epoch` the cache's statements belong to.
    cache_epoch: u32 = 0,
    /// Cached statements dropped (a changed plan): closed with the next
    /// statement prepared.
    cache_stale: std.ArrayList(StatementName) = .empty,
    /// A canceled or timed-out call's drain is running.
    interrupting: bool = false,
    /// The configuration the connection was made with (an owned copy), for
    /// the cancel request a canceled call sends.
    cfg: Config = .{},
    /// The number in the next generated statement name (`prepare`).
    statement_seq: u64 = 0,
    /// Moved on by DEALLOCATE ALL and DISCARD ALL: statements prepared
    /// before are gone at the server.
    statement_epoch: u32 = 0,
    /// A batch's commands queued after its last sync point.
    unsynced: usize = 0,
    /// A Flush request went out for them (results come without a sync).
    unsynced_flushed: bool = false,

    /// The protocol stream from the server (decrypted when TLS is in use).
    pub fn reader(c: *Conn) *Reader {
        if (c.tls) |*t| return &t.reader;
        if (c.gss_stream) |*g| return &g.reader;
        return c.transport.?.reader;
    }

    /// The protocol stream to the server; `flush` sends it. While a tracer
    /// is on, a pass-through that hands it each message.
    pub fn writer(c: *Conn) *Writer {
        c.unflushed = true;
        const w = if (c.tls) |*t| &t.writer else if (c.gss_stream) |*g| &g.writer else c.transport.?.writer;
        if (c.trace_tee) |tee| {
            tee.target = w;
            return &tee.interface;
        }
        return w;
    }

    /// Turns tracing on with `t` (or off with null) from here on.
    pub fn setTracer(c: *Conn, t: ?trace.Tracer) Allocator.Error!void {
        if (t) |tr| {
            if (c.trace_tee == null) {
                const tee = try c.gpa.create(trace.Tee);
                tee.* = .{ .tracer = tr, .gpa = c.gpa };
                c.trace_tee = tee;
            }
            c.trace_tee.?.tracer = tr;
        } else if (c.trace_tee) |tee| {
            tee.deinit();
            c.gpa.destroy(tee);
            c.trace_tee = null;
        }
        c.tracer = t;
        // Query ends come from the machine (its queue knows the order).
        c.m.end_hook = if (t != null) .{ .ctx = c, .ended = queryEnded } else null;
    }

    fn traceBackend(c: *Conn, tag: u8, payload: []const u8) void {
        if (c.tracer) |t| t.event(t.ctx, .{ .message = .{ .direction = .backend, .tag = tag, .payload = payload } });
    }

    pub fn flush(c: *Conn) Writer.Error!void {
        if (c.tls) |*t| try t.writer.flush();
        if (c.gss_stream) |*g| try g.writer.flush();
        try c.transport.?.writer.flush();
        c.unflushed = false;
    }

    /// Whether `flush` has anything to do: a writer was handed out since
    /// the last one, or bytes are buffered (TLS may write while reading).
    fn outputPending(c: *const Conn) bool {
        if (c.unflushed) return true;
        if (c.tls) |*t| if (t.writer.end != 0) return true;
        if (c.gss_stream) |*g| if (g.writer.end != 0) return true;
        return c.transport.?.writer.end != 0;
    }

    pub fn sslInUse(c: *const Conn) bool {
        return c.tls != null;
    }

    /// GSSAPI session encryption is in use (PQgssEncInUse).
    pub fn gssEncInUse(c: *const Conn) bool {
        return c.gss_stream != null;
    }

    pub fn parameter(c: *const Conn, name: []const u8) ?[]const u8 {
        return c.parameters.get(name);
    }

    /// The database connected to (PQdb): `dbname`, which libpq defaults to
    /// the user name.
    pub fn database(c: *const Conn) []const u8 {
        return c.cfg.database orelse c.cfg.user;
    }

    /// The user name (PQuser).
    pub fn userName(c: *const Conn) []const u8 {
        return c.cfg.user;
    }

    /// The password configured for the host connected to, else the
    /// connection's (PQpass); empty when none was configured. A password the
    /// `credentials` hook handed over is not kept, so it is not here.
    pub fn configuredPassword(c: *const Conn) []const u8 {
        if (c.host_index < c.cfg.hosts.len) if (c.cfg.hosts[c.host_index].password) |p| return p;
        return c.cfg.password orelse "";
    }

    /// The host connected to as it was configured (PQhost): its `host`,
    /// else its `hostaddr`, else "localhost" (the name a host given as
    /// neither is looked up as).
    pub fn host(c: *const Conn) []const u8 {
        if (c.host_index >= c.cfg.hosts.len) return "";
        const h = c.cfg.hosts[c.host_index];
        if (h.host) |v| if (v.len != 0) return v;
        if (h.hostaddr) |v| if (v.len != 0) return v;
        return "localhost";
    }

    /// The IP address connected to, as text (PQhostaddr); empty over a Unix
    /// socket. IPv6 is printed as RFC 5952 has it.
    pub fn hostaddr(c: *const Conn, buf: *[netaddr.max_ip_text_len]u8) []const u8 {
        const ip = c.peer_ip orelse return "";
        return netaddr.formatIp(.fromStd(ip), buf);
    }

    /// The port connected to (PQport, as a number).
    pub fn port(c: *const Conn) u16 {
        if (c.host_index >= c.cfg.hosts.len) return 5432;
        return switch (c.cfg.hosts[c.host_index].port) {
            .number => |n| n,
            .invalid, .out_of_range => 5432,
        };
    }

    /// The `options` startup parameter (PQoptions), empty when none.
    pub fn options(c: *const Conn) []const u8 {
        return c.cfg.options orelse "";
    }

    /// PQstatus. A `Conn` exists only once connected, so it is `.ok` until
    /// the connection breaks.
    pub const Status = enum { ok, bad };

    pub fn status(c: *const Conn) Status {
        return if (c.broken) .bad else .ok;
    }

    /// The server's version as a number (PQserverVersion): 190000 for
    /// "19.0", 90601 for "9.6.1", 0 when the server reported none, or when
    /// the connection is broken.
    pub fn serverVersion(c: *const Conn) i32 {
        if (c.broken) return 0;
        return parseServerVersion(c.parameter("server_version") orelse return 0);
    }

    /// The names `sslAttribute` answers (PQsslAttributeNames): none without
    /// TLS.
    pub fn sslAttributeNames(c: *const Conn) []const []const u8 {
        return if (c.tls != null) &ssl_attribute_names else &.{};
    }

    /// PQsslAttribute: a fact of the TLS connection, null without TLS or for
    /// a name not in `ssl_attribute_names`. `library` names this module's
    /// TLS client, not OpenSSL; `cipher` is OpenSSL's name of the suite (what
    /// libpq reports), `protocol` "TLSv1.2" or "TLSv1.3", `key_bits` the
    /// cipher's key size, `compression` always "off", `alpn` the protocol
    /// the server selected or empty.
    pub fn sslAttribute(c: *const Conn, name: []const u8) ?[]const u8 {
        if (c.tls == null) return null;
        const info = &c.tls_info;
        const eql = std.mem.eql;
        if (eql(u8, name, "library")) return ssl_library;
        if (eql(u8, name, "protocol")) return switch (info.version) {
            .tls_1_2 => "TLSv1.2",
            .tls_1_3 => "TLSv1.3",
            else => "unknown",
        };
        if (eql(u8, name, "cipher")) return cipherName(info.cipher_suite).name;
        if (eql(u8, name, "key_bits")) return cipherName(info.cipher_suite).bits;
        if (eql(u8, name, "compression")) return "off";
        if (eql(u8, name, "alpn")) return info.alpn_protocol orelse "";
        return null;
    }

    /// The client encoding the server reported (client_encoding), SQL_ASCII
    /// before any report as in libpq; null when the server named one this
    /// module does not know, and then nothing is escaped.
    pub fn clientEncoding(c: *const Conn) ?encoding.Encoding {
        return encoding.Encoding.fromName(c.parameter("client_encoding") orelse return .sql_ascii);
    }

    /// Whether the server reported standard_conforming_strings on (libpq's
    /// default before a report: off).
    pub fn standardConformingStrings(c: *const Conn) bool {
        const v = c.parameter("standard_conforming_strings") orelse return false;
        return std.mem.eql(u8, v, "on");
    }

    pub const EscapeError = escape.Error || Writer.Error || error{
        /// The text holds a NUL byte, which no PostgreSQL text can.
        ContainsNul,
        /// The server reported a client_encoding this module does not know.
        UnknownClientEncoding,
    };

    /// Writes `text` as an SQL string literal in the connection's client
    /// encoding, quotes included (`'it''s'`, ` E'a\\b'` with a backslash;
    /// PQescapeLiteral's output). Prefer a parameter: this is for statements
    /// that must be built as text. Invalid or cut-off multibyte characters
    /// are refused before anything is written.
    pub fn escapeLiteral(c: *const Conn, w: *Writer, text: []const u8) EscapeError!void {
        try escape.literal(w, try c.escapeEncoding(text), text);
    }

    /// Writes `text` as a quoted SQL identifier (`"My ""Table"""`,
    /// PQescapeIdentifier's output), checked like `escapeLiteral`.
    pub fn escapeIdentifier(c: *const Conn, w: *Writer, text: []const u8) EscapeError!void {
        try escape.identifier(w, try c.escapeEncoding(text), text);
    }

    /// How `encryptPassword` encrypts (the server's `password_encryption`).
    pub const PasswordAlgorithm = enum {
        md5,
        scram_sha_256,

        /// A `password_encryption` value: "scram-sha-256", "md5", and "on"
        /// / "off" as md5 (it was a boolean before PostgreSQL 10; libpq
        /// never sends a password in the clear for "off").
        pub fn fromName(name: []const u8) ?PasswordAlgorithm {
            if (std.mem.eql(u8, name, "scram-sha-256")) return .scram_sha_256;
            if (std.mem.eql(u8, name, "md5") or std.mem.eql(u8, name, "on") or std.mem.eql(u8, name, "off")) return .md5;
            return null;
        }
    };

    pub const EncryptError = CallError || RowsError || error{
        /// The server's `password_encryption` names an algorithm this
        /// module does not know.
        UnknownPasswordAlgorithm,
        /// `show password_encryption` did not answer one value.
        UnexpectedShowResult,
        RandomUnavailable,
    };

    /// The password as the server stores it, for `ALTER ROLE … PASSWORD`
    /// (PQencryptPasswordConn): the cleartext never reaches the server's
    /// logs. `algorithm` null asks the server (`show password_encryption`,
    /// a round trip). SCRAM takes the iteration count the server reports
    /// (`scram_iterations`, else 4096) and a random 16-byte salt. Owned by
    /// the caller; it is as good as the password for logging in by MD5.
    pub fn encryptPassword(c: *Conn, gpa: Allocator, password: []const u8, user: []const u8, algorithm: ?PasswordAlgorithm) EncryptError![]u8 {
        const alg = algorithm orelse try c.serverPasswordAlgorithm();
        switch (alg) {
            .md5 => {
                var out: [35]u8 = undefined;
                defer std.crypto.secureZero(u8, &out);
                startup.md5Secret(&out, password, user);
                return gpa.dupe(u8, &out);
            },
            .scram_sha_256 => {
                var salt: [scram.secret_salt_len]u8 = undefined;
                c.io.randomSecure(&salt) catch return error.RandomUnavailable;
                var out: [scram.max_secret_len]u8 = undefined;
                const prepared = try scram.preparePassword(gpa, password);
                defer {
                    std.crypto.secureZero(u8, prepared);
                    gpa.free(prepared);
                }
                const secret = scram.buildSecret(&out, prepared, &salt, c.scramIterations()) catch return error.UnknownPasswordAlgorithm;
                return gpa.dupe(u8, secret);
            },
        }
    }

    /// Sets `user`'s password, encrypted here by the server's algorithm
    /// (PQchangePassword: `ALTER USER "<user>" PASSWORD '<secret>'`).
    pub fn changePassword(c: *Conn, user: []const u8, password: []const u8) (EncryptError || EscapeError)!void {
        const secret = try c.encryptPassword(c.gpa, password, user, null);
        defer {
            std.crypto.secureZero(u8, secret);
            c.gpa.free(secret);
        }
        var aw: Writer.Allocating = .init(c.gpa);
        defer aw.deinit();
        aw.writer.writeAll("ALTER USER ") catch return error.OutOfMemory;
        try c.escapeIdentifier(&aw.writer, user);
        aw.writer.writeAll(" PASSWORD ") catch return error.OutOfMemory;
        try c.escapeLiteral(&aw.writer, secret);
        defer std.crypto.secureZero(u8, aw.written());
        _ = try c.exec(aw.written(), .{});
    }

    fn scramIterations(c: *const Conn) u32 {
        const v = c.parameter("scram_iterations") orelse return 4096;
        const n = std.fmt.parseInt(u32, v, 10) catch return 4096;
        return if (n == 0) 4096 else n;
    }

    fn serverPasswordAlgorithm(c: *Conn) EncryptError!PasswordAlgorithm {
        var rows = try c.query("show password_encryption", .{});
        defer rows.deinit();
        const row = (try rows.next()) orelse return error.UnexpectedShowResult;
        if (row.len() != 1) return error.UnexpectedShowResult;
        var buf: [64]u8 = undefined;
        const v = row.get(0) orelse return error.UnexpectedShowResult;
        if (v.len > buf.len) return error.UnknownPasswordAlgorithm;
        @memcpy(buf[0..v.len], v);
        if (try rows.next() != null) return error.UnexpectedShowResult;
        return PasswordAlgorithm.fromName(buf[0..v.len]) orelse error.UnknownPasswordAlgorithm;
    }

    fn escapeEncoding(c: *const Conn, text: []const u8) EscapeError!encoding.Encoding {
        if (std.mem.indexOfScalar(u8, text, 0) != null) return error.ContainsNul;
        return c.clientEncoding() orelse error.UnknownClientEncoding;
    }

    pub fn cancelKey(c: *const Conn) []const u8 {
        return c.cancel_key_buf[0..c.cancel_key_len];
    }

    /// The next NOTIFY, waiting at most `timeout` for one (null: until one
    /// comes); null when none came in time. The libpq loop of PQsocket +
    /// select + PQconsumeInput + PQnotifies, over std.Io. Results that
    /// arrive meanwhile are kept for `getResult`.
    pub fn waitNotification(c: *Conn, timeout: ?std.Io.Duration) WaitError!?Notification {
        const deadline: ?std.Io.Clock.Timestamp = if (timeout) |t| .fromNow(c.io, .{ .raw = clampWait(t), .clock = .awake }) else null;
        while (true) {
            if (c.popNotification()) |n| return n;
            if (c.broken) return error.ConnectionBroken;
            c.flush() catch return c.lost();
            try c.decryptBuffered();
            try c.parseBuffered();
            if (c.popNotification()) |n| return n;
            var left: ?std.Io.Duration = null;
            if (deadline) |d| {
                left = d.durationFromNow(c.io).raw;
                if (left.?.nanoseconds <= 0) return null;
            }
            try c.waitInput(left);
            if (c.broken) {
                try c.parseBuffered();
                if (c.popNotification()) |n| return n;
                return error.ConnectionLost;
            }
        }
    }

    /// PQnotifies: the oldest NOTIFY received so far, owned by the caller
    /// (`deinit` with the connection's allocator); null when none waits.
    /// Like libpq's, it first takes what is already received (no waiting),
    /// so it moves the replies on as `isBusy` does. Notifications arrive
    /// with any command's replies, and with `consumeInput` /
    /// `waitNotification`.
    pub fn nextNotification(c: *Conn) QueryError!?Notification {
        try c.decryptBuffered();
        try c.parseBuffered();
        return c.popNotification();
    }

    fn popNotification(c: *Conn) ?Notification {
        if (c.notification_head == c.notifications.items.len) return null;
        const n = c.notifications.items[c.notification_head];
        c.notification_head += 1;
        if (c.notification_head == c.notifications.items.len) {
            c.notifications.clearRetainingCapacity();
            c.notification_head = 0;
        }
        return n;
    }

    /// PQtransactionStatus: `.active` while a command is in progress,
    /// `.unknown` once the connection is broken.
    pub fn transactionStatus(c: *const Conn) TransactionStatus {
        if (c.broken or c.transport == null) return .unknown;
        if (c.m.status != .idle) return .active;
        return switch (c.m.transaction_status) {
            .idle => .idle,
            .in_transaction => .in_transaction,
            .failed => .in_error,
        };
    }

    // ── the query API: streamed rows, typed outcomes ────────────────────────

    /// The server error the last call reported with `error.ServerError`;
    /// valid until the next call.
    pub fn serverError(c: *const Conn) ?*const ServerError {
        return if (c.last_error) |*e| e else null;
    }

    /// One statement through the extended protocol (Parse, Bind, Describe,
    /// Execute, Sync, as PQexecParams sends it), its rows streamed: the call
    /// returns once the server has described the result (or finished the
    /// command, or refused it). `rows.next()` gives each row borrowed from
    /// the connection's read buffer; `rows.deinit()` drains what is left.
    ///
    /// A server error is `error.ServerError` with `serverError()`; the
    /// connection stays usable. A `Rows` or `Results` still open on this
    /// connection is drained first.
    pub fn query(c: *Conn, sql: []const u8, args: Args) CallError!Rows {
        try c.beginCall();
        c.setDeadline(args.timeout);
        const mode = c.effectiveMode(args);
        try c.sendMode(mode, sql, args);
        var rows: Rows = .{ .c = c, .gen = c.cursor_gen };
        errdefer rows.deinit();
        rows.begin() catch |e| {
            // A cached plan whose result type changed (a table altered): the
            // entry goes; the next call prepares it again (as pgx does).
            if (e == error.ServerError and (mode == .cache_statement or mode == .cache_describe)) {
                if (c.last_error.?.sqlstate.eql("0A000")) c.dropCached(sql);
            }
            return e;
        };
        return rows;
    }

    fn effectiveMode(c: *const Conn, args: Args) Config.ExecMode {
        const m = args.mode orelse c.cfg.exec_mode;
        return switch (m) {
            .cache_statement, .cache_describe => if (c.cfg.statement_cache_capacity == 0) .describe_exec else m,
            else => m,
        };
    }

    fn sendMode(c: *Conn, mode: Config.ExecMode, sql: []const u8, args: Args) CallError!void {
        var bound = args;
        bound.types = &.{};
        switch (mode) {
            .exec => return c.sendExtended(sql, args),
            .simple => {
                if (args.types.len != 0) return error.InvalidArgument;
                if (args.formats.len != 0 and args.formats.len != args.values.len) return error.InvalidArgument;
                for (args.formats) |f| if (f != .text) return error.InvalidArgument;
                for (args.result_formats) |f| if (f != .text) return error.InvalidArgument;
                if (args.values.len == 0) return c.sendSimple(sql);
                // The arguments go into the text as literals (pgx's simple
                // protocol), in the client encoding the server reported.
                const enc = c.clientEncoding() orelse return error.InvalidArgument;
                if (std.mem.indexOfScalar(u8, sql, 0) != null) return error.EmbeddedNul;
                var aw: Writer.Allocating = .init(c.gpa);
                defer aw.deinit();
                escape.interpolate(&aw.writer, enc, c.standardConformingStrings(), sql, args.values) catch |e| return switch (e) {
                    error.WriteFailed => error.OutOfMemory,
                    else => error.InvalidArgument,
                };
                return c.sendSimple(aw.written());
            },
            .describe_exec => {
                var d = try c.describeAs("", sql, args.types, &.{});
                d.deinit();
                return c.sendBound("", bound, sql);
            },
            .cache_describe => {
                const e, const fresh = try c.cached(sql, args.types, false);
                // Just parsed and described: the unnamed statement is there.
                if (fresh) return c.sendBound("", bound, sql);
                var typed = args;
                if (args.types.len == 0) typed.types = e.desc.param_types;
                return c.sendExtended(sql, typed);
            },
            .cache_statement => {
                const e, _ = try c.cached(sql, args.types, true);
                return c.sendBound(e.name(), bound, sql);
            },
        }
    }

    /// The cache entry for `sql` (a named statement, or only its
    /// description), made on a miss.
    fn cached(c: *Conn, sql: []const u8, types: []const u32, named: bool) CallError!struct { *CacheEntry, bool } {
        // DEALLOCATE ALL / DISCARD ALL: every named statement is gone, the
        // ones waiting to be closed too.
        if (c.cache_epoch != c.statement_epoch) {
            c.clearCache();
            c.cache_epoch = c.statement_epoch;
        }
        c.cache_tick += 1;
        for (c.cache.items) |*e| if ((e.name_len != 0) == named and std.mem.eql(u8, e.sql, sql)) {
            e.used = c.cache_tick;
            return .{ e, false };
        };
        // Before any name is borrowed from an entry: growing moves them.
        try c.cache.ensureUnusedCapacity(c.gpa, 1);
        var closes: std.ArrayList([]const u8) = .empty;
        defer closes.deinit(c.gpa);
        for (c.cache_stale.items) |*n| try closes.append(c.gpa, n.slice());
        var evict: ?usize = null;
        if (c.cache.items.len >= c.cfg.statement_cache_capacity) {
            var k: usize = 0;
            for (c.cache.items, 0..) |e, i| if (e.used < c.cache.items[k].used) {
                k = i;
            };
            evict = k;
            if (c.cache.items[k].name_len != 0) try closes.append(c.gpa, c.cache.items[k].name());
        }
        const text = try c.gpa.dupe(u8, sql);
        errdefer c.gpa.free(text);
        var entry: CacheEntry = .{ .sql = text, .desc = undefined, .used = c.cache_tick };
        if (named) entry.name_len = c.nextStatementName(&entry.name_buf);
        entry.desc = c.describeAs(entry.name(), sql, types, closes.items) catch |e| {
            // Sent (the server answered): the closes are done.
            if (e == error.ServerError) c.afterCloses(evict);
            return e;
        };
        c.afterCloses(evict);
        c.cache.appendAssumeCapacity(entry);
        return .{ &c.cache.items[c.cache.items.len - 1], true };
    }

    /// The stale names and the evicted entry were closed at the server.
    fn afterCloses(c: *Conn, evict: ?usize) void {
        c.cache_stale.clearRetainingCapacity();
        if (evict) |k| {
            var e = c.cache.swapRemove(k);
            e.deinit(c.gpa);
        }
    }

    fn dropCached(c: *Conn, sql: []const u8) void {
        for (c.cache.items, 0..) |*e, i| if (std.mem.eql(u8, e.sql, sql)) {
            if (e.name_len != 0) c.cache_stale.append(c.gpa, .{ .buf = e.name_buf, .len = e.name_len }) catch {};
            var gone = c.cache.swapRemove(i);
            gone.deinit(c.gpa);
            return;
        };
    }

    fn clearCache(c: *Conn) void {
        for (c.cache.items) |*e| e.deinit(c.gpa);
        c.cache.clearRetainingCapacity();
        c.cache_stale.clearRetainingCapacity();
    }

    const StatementName = struct {
        buf: [24]u8,
        len: u8,
        fn slice(n: *const StatementName) []const u8 {
            return n.buf[0..n.len];
        }
    };

    const CacheEntry = struct {
        sql: []u8,
        desc: pgq.Result,
        name_buf: [24]u8 = undefined,
        /// 0: a description only (`.cache_describe`).
        name_len: u8 = 0,
        used: u64,

        fn name(e: *const CacheEntry) []const u8 {
            return e.name_buf[0..e.name_len];
        }

        fn deinit(e: *CacheEntry, gpa: Allocator) void {
            gpa.free(e.sql);
            e.desc.deinit();
        }
    };

    /// `query`, its rows dropped: how the command ended.
    pub fn exec(c: *Conn, sql: []const u8, args: Args) CallError!pgq.Complete {
        var rows = try c.query(sql, args);
        defer rows.deinit();
        while (rows.next() catch |e| return switch (e) {
            error.RowsClosed => unreachable, // nothing else ran
            else => |x| x,
        }) |_| {}
        return rows.complete().?;
    }

    /// The simple protocol (one Query message, as PQexec sends it): any
    /// number of statements separated by semicolons, no parameters, text
    /// results. `results.next()` gives each statement's `Rows` in turn. The
    /// server stops at the first error (`error.ServerError`); statements
    /// before it are done (and committed, outside a transaction block).
    pub fn simpleQuery(c: *Conn, sql: []const u8, opts: CallOptions) CallError!Results {
        try c.beginCall();
        c.setDeadline(opts.timeout);
        try c.sendSimple(sql);
        return .{ .rows = .{ .c = c, .gen = c.cursor_gen, .mode = .script } };
    }

    fn sendSimple(c: *Conn, sql: []const u8) CallError!void {
        c.sendStart() catch |e| return callError(e);
        if (std.mem.indexOfScalar(u8, sql, 0) != null) return error.EmbeddedNul;
        const text = try c.gpa.dupe(u8, sql);
        wire.writeQuery(c.writer(), sql) catch |e| {
            c.gpa.free(text);
            return callError(c.encodeFailed(e));
        };
        c.m.stream_rows = true;
        c.sendDone(.simple, text, null) catch |e| return callError(e);
        c.cursor_open = true;
    }

    fn setDeadline(c: *Conn, timeout: ?std.Io.Duration) void {
        c.deadline = if (timeout) |t| .fromNow(c.io, .{ .raw = clampWait(t), .clock = .awake }) else null;
    }

    /// Before a call: an open cursor is drained (D3), and the previous
    /// server error is gone.
    fn beginCall(c: *Conn) CallError!void {
        if (c.cursor_open) try c.drainCursor();
        if (c.last_error) |*e| e.deinit();
        c.last_error = null;
    }

    /// Reads the open cursor's replies to the end of its command, dropping
    /// them; a cursor of that generation then sees `RowsClosed`.
    fn drainCursor(c: *Conn) ReplyError!void {
        c.cursor_gen +%= 1;
        defer c.cursor_open = false;
        // A batch's commands after its last sync point get one, so that the
        // server answers them (and ends their implicit transaction).
        if (c.unsynced != 0) try c.queueBatchSync();
        while (true) {
            try c.leaveCopy();
            switch (try c.pump()) {
                // In a batch a null ends each command; the end is an idle
                // machine with nothing queued.
                .done => if (c.m.queued() == 0 and c.m.status == .idle) break,
                .result => |r0| {
                    var r = r0;
                    r.deinit();
                },
                .complete, .columns, .row => {},
            }
        }
        if (c.m.pipeline != .off) c.m.exitPipeline() catch unreachable; // everything taken
        if (!c.interrupting) c.deadline = null;
    }

    const copy_abandoned = "COPY abandoned by the client";

    /// A COPY the caller leaves (D3, an interrupted call, `query` meeting
    /// one): a COPY IN is failed (CopyFail), a COPY OUT's data dropped as it
    /// arrives, a COPY BOTH ended on this side and its data dropped.
    fn leaveCopy(c: *Conn) ReplyError!void {
        const w = c.writer();
        switch (c.m.status) {
            .copy_in => {
                wire.writeCopyFail(w, copy_abandoned) catch return c.lostCommand();
                if (c.m.currentCommand() != .simple) wire.writeSync(w) catch return c.lostCommand();
                c.m.copyInEnded();
            },
            .copy_both => {
                wire.writeCopyDone(w) catch return c.lostCommand();
                c.m.copyInEnded();
                c.m.copyOutEnded();
            },
            .copy_out => c.m.copyOutEnded(),
            else => {},
        }
    }

    /// The server's next CopyData message of a COPY OUT or BOTH (borrowed:
    /// `held`, until the next read), or null once its data ended (CopyDone;
    /// or another message — an error — which the command's end then has).
    /// Notices, NOTIFYs and ParameterStatus on the way are taken.
    fn copyNext(c: *Conn) ReplyError!?[]const u8 {
        while (true) {
            switch (c.m.status) {
                .copy_out, .copy_both => {},
                else => return null,
            }
            c.releaseHeld();
            if (c.broken) return c.lostCommand();
            {
                const old = c.io.swapCancelProtection(.blocked);
                defer _ = c.io.swapCancelProtection(old);
                c.flush() catch {
                    c.broken = true;
                    return c.lostCommand();
                };
            }
            if (c.deadline) |dl| switch (try c.waitUntil(dl)) {
                .ready => {},
                .again => continue,
                .timeout => return c.interrupt(.timeout),
                .canceled => return c.interrupt(.canceled),
            };
            var msg = c.readBackend() catch |e| switch (e) {
                error.ConnectionLost => return c.lostCommand(),
                error.Canceled => return c.interrupt(.canceled),
                else => return replyError(e),
            };
            switch (msg.msg) {
                .copy_data => |d| {
                    c.held = msg;
                    return d;
                },
                .copy_done => {
                    msg.deinit(c.gpa);
                    c.m.copyOutEnded();
                    return null;
                },
                .notice_response, .notification_response, .parameter_status => {
                    defer msg.deinit(c.gpa);
                    c.dispatch(msg.msg) catch |e| return replyError(e);
                },
                else => {
                    defer msg.deinit(c.gpa);
                    // In a COPY BOTH (an error) both sides are over.
                    if (c.m.status == .copy_both) c.m.copyInEnded();
                    c.m.copyOutEnded();
                    if (msg.msg == .error_response) try c.keepServerError(msg.msg.error_response);
                    c.dispatch(msg.msg) catch |e| return replyError(e);
                    return null;
                },
            }
        }
    }

    /// A COPY's command end, once its data is over: its tag, or the
    /// server's error (the command read to its end either way). A result
    /// set there breaks the connection (a COPY has none).
    fn copyEnd(c: *Conn) ReplyError!pgq.Complete {
        c.cursor_gen +%= 1;
        defer c.cursor_open = false;
        var done: ?pgq.Complete = null;
        var refused = false;
        while (true) switch (try c.pump()) {
            .result => |r0| {
                var r = r0;
                defer r.deinit();
                switch (r.status) {
                    .command_ok => done = .init(r.command_status),
                    .fatal_error => refused = true,
                    else => {
                        c.desync();
                        return error.ProtocolViolation;
                    },
                }
            },
            .complete => |cpl| done = cpl,
            .columns, .row => {
                c.desync();
                return error.ProtocolViolation;
            },
            .done => if (c.m.status == .idle) break,
        };
        if (!c.interrupting) c.deadline = null;
        if (refused) return error.ServerError;
        return done orelse {
            c.desync();
            return error.ProtocolViolation;
        };
    }

    // ── COPY ────────────────────────────────────────────────────────────────

    /// A COPY BOTH (`sql`, simple protocol: START_REPLICATION on a
    /// replication connection): `CopyBoth`. A statement that does not start
    /// one runs to its end: `error.NotACopy`.
    pub fn copyBoth(c: *Conn, sql: []const u8, opts: CallOptions) CallError!CopyBoth {
        try c.beginCall();
        c.setDeadline(opts.timeout);
        const formats = try c.startCopy(sql, .copy_both);
        errdefer c.gpa.free(formats.columns);
        const buf = try c.gpa.alloc(u8, copy_buffer_len);
        return .{ .c = c, .gen = c.cursor_gen, .format = formats.format, .column_formats = formats.columns, .w = .{ .buffer = buf, .vtable = &CopyBoth.vtable } };
    }

    /// A COPY FROM STDIN (`sql`, simple protocol): returns once the server
    /// is ready for the data. Write the data to `copy.writer()` (each
    /// buffer's worth goes out as a CopyData message), then `finish()` (the
    /// command's `Complete`) or `abort(reason)` (CopyFail). A statement that
    /// is not a COPY FROM STDIN runs to its end: `error.NotACopy`.
    pub fn copyIn(c: *Conn, sql: []const u8, opts: CallOptions) CallError!CopyIn {
        try c.beginCall();
        c.setDeadline(opts.timeout);
        const formats = try c.startCopy(sql, .copy_in);
        errdefer c.gpa.free(formats.columns);
        const buf = try c.gpa.alloc(u8, copy_buffer_len);
        return .{ .c = c, .gen = c.cursor_gen, .format = formats.format, .column_formats = formats.columns, .w = .{ .buffer = buf, .vtable = &CopyIn.vtable } };
    }

    /// A COPY TO STDOUT (`sql`, simple protocol): read the data from
    /// `copy.reader()` (each CopyData message's bytes in turn, the end at the
    /// server's CopyDone), then `finish()` for the command's `Complete`. A
    /// statement that is not a COPY TO STDOUT runs to its end:
    /// `error.NotACopy`.
    pub fn copyOut(c: *Conn, sql: []const u8, opts: CallOptions) CallError!CopyOut {
        try c.beginCall();
        c.setDeadline(opts.timeout);
        const formats = try c.startCopy(sql, .copy_out);
        errdefer c.gpa.free(formats.columns);
        const buf = try c.gpa.alloc(u8, copy_buffer_len);
        return .{ .c = c, .gen = c.cursor_gen, .format = formats.format, .column_formats = formats.columns, .r = .{ .buffer = buf, .seek = 0, .end = 0, .vtable = &CopyOut.vtable } };
    }

    const copy_buffer_len = 64 * 1024;

    /// Sends `sql` and reads up to the COPY's start; anything else is read
    /// to its end (`NotACopy`, or the server's error).
    fn startCopy(c: *Conn, sql: []const u8, want: pgq.Status) CallError!struct { format: wire.Format, columns: []wire.Format } {
        try c.sendSimple(sql);
        // Failing part way leaves nothing open (on a broken connection the
        // drain only closes the cursor).
        errdefer if (c.cursor_open) c.drainCursor() catch {};
        var failed = false;
        while (true) switch (try c.pump()) {
            .result => |r0| {
                var r = r0;
                defer r.deinit();
                if (r.status == want) {
                    const columns = try c.gpa.dupe(wire.Format, r.copy_column_formats);
                    return .{ .format = r.copy_format, .columns = columns };
                }
                if (r.status == .fatal_error) failed = true;
                // Not the COPY asked for: ended and read to the end.
                try c.drainCursor();
                return if (failed) error.ServerError else error.NotACopy;
            },
            .complete => {
                try c.drainCursor();
                return error.NotACopy;
            },
            .columns, .row => {},
            .done => {
                c.cursor_open = false;
                return if (failed) error.ServerError else error.NotACopy;
            },
        };
    }

    // ── batches (the pipeline, as an object) ────────────────────────────────

    /// A pipeline (libpq's pipeline mode, as an object): queue queries with
    /// `b.query`, mark sync points with `b.sync`, take the outcomes in order
    /// with `b.next`. Nothing waits for a round trip between queued
    /// queries. An open `Rows`/`Results` is drained first, and a batch left
    /// open is drained by the next call (D3).
    pub fn batch(c: *Conn, opts: CallOptions) CallError!Batch {
        try c.beginCall();
        c.setDeadline(opts.timeout);
        if (c.broken) return error.ConnectionBroken;
        if (!c.m.enterPipeline()) @panic("pg: Conn.batch while a libpq-shaped call is in progress");
        c.cursor_open = true;
        return .{ .rows = .{ .c = c, .gen = c.cursor_gen, .mode = .batch } };
    }

    fn queueBatchSync(c: *Conn) ReplyError!void {
        c.m.reserve(c.gpa) catch |e| return e;
        wire.writeSync(c.writer()) catch {
            c.broken = true;
            return c.lostCommand();
        };
        c.m.sent(c.gpa, .sync);
        c.unsynced = 0;
        c.flush() catch {
            c.broken = true;
            return c.lostCommand();
        };
    }

    fn sendExtended(c: *Conn, sql: []const u8, args: Args) CallError!void {
        c.sendStart() catch |e| return callError(e);
        if (std.mem.indexOfScalar(u8, sql, 0) != null) return error.EmbeddedNul;
        if (args.types.len > std.math.maxInt(u16)) return error.TooLarge;
        // Checked whole before the Parse ahead of the Bind is buffered.
        try checkBind("", args);
        const text = try c.gpa.dupe(u8, sql);
        c.writeExtended(sql, args) catch |e| {
            c.gpa.free(text);
            return callError(e);
        };
        c.m.stream_rows = true;
        c.sendDone(.extended, text, null) catch |e| return callError(e);
        c.cursor_open = true;
    }

    /// A send's failure, for the query API. The libpq-shaped calls' states
    /// (a command of theirs in progress, pipeline mode) cannot be met here:
    /// `beginCall` drained this API's own command, and the two are not
    /// mixed on one connection.
    fn callError(e: QueryError) CallError {
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.ConnectionBroken => error.ConnectionBroken,
            error.ConnectionLost => error.ConnectionLost,
            error.ProtocolViolation => error.ProtocolViolation,
            error.MessageTooLarge => error.MessageTooLarge,
            error.EmbeddedNul => error.EmbeddedNul,
            error.TooLarge => error.TooLarge,
            error.InvalidArgument => error.InvalidArgument,
            error.Canceled => error.Canceled,
            error.CopyInProgress, error.NoCopyInProgress, error.CommandInProgress, error.NotAllowedInPipelineMode, error.NotInPipelineMode, error.UncollectedResults => @panic("pg: Conn.query while a libpq-shaped call (send…, pipeline mode) is in progress"),
        };
    }

    fn writeExtended(c: *Conn, sql: []const u8, args: Args) QueryError!void {
        wire.writeParse(c.writer(), "", sql, args.types) catch |e| return c.encodeFailed(e);
        return c.writeBound("", args);
    }

    /// Bind (the unnamed portal over `statement`), Describe portal, Execute.
    fn writeBound(c: *Conn, statement: []const u8, args: Args) QueryError!void {
        const w = c.writer();
        wire.writeBind(w, "", statement, args.formats, args.values, args.result_formats) catch |e| return c.encodeFailed(e);
        wire.writeDescribeExecuteUnnamed(w) catch |e| return c.encodeFailed(e);
    }

    /// A Bind's arguments checked whole, before anything is buffered.
    fn checkBind(statement: []const u8, args: Args) CallError!void {
        _ = wire.bindLen("", statement, args.formats, args.values, args.result_formats) catch |e| return switch (e) {
            error.WriteFailed => unreachable, // nothing is written
            error.EmbeddedNul => error.EmbeddedNul,
            error.TooLarge => error.TooLarge,
            error.InvalidArgument => error.InvalidArgument,
        };
    }

    /// A Bind of `statement` with its Execute, the rows streamed, as `query`
    /// sends a statement it parses itself.
    /// `sql`: the statement's text when the caller gave it (an error
    /// position refers to it); a `Statement`'s execution has none, as
    /// libpq's PQexecPrepared.
    fn sendBound(c: *Conn, statement: []const u8, args: Args, sql: ?[]const u8) CallError!void {
        c.sendStart() catch |e| return callError(e);
        // A prepared statement's parameter types were fixed by `prepare`.
        if (args.types.len != 0) return error.InvalidArgument;
        try checkBind(statement, args);
        const text: ?[]u8 = if (sql) |q| try c.gpa.dupe(u8, q) else null;
        c.writeBound(statement, args) catch |e| {
            if (text) |t| c.gpa.free(t);
            return callError(e);
        };
        c.m.stream_rows = true;
        c.sendDone(.extended, text, statement) catch |e| return callError(e);
        c.cursor_open = true;
    }

    // ── prepared statements ─────────────────────────────────────────────────

    /// The options of `Conn.prepare`.
    pub const PrepareOptions = struct {
        /// Parameter type OIDs (0: the server infers); fewer than the
        /// statement's parameters leaves the rest to the server.
        types: []const u32 = &.{},
        timeout: ?std.Io.Duration = null,
    };

    /// Prepares `sql` as a named statement at the server (Parse, then
    /// Describe of the statement, in one round trip): its parameters' types
    /// and its result columns come back with it. The name is generated
    /// (`pg_s<n>`, unique on this connection). A server error is
    /// `error.ServerError` with `serverError()`.
    pub fn prepare(c: *Conn, sql: []const u8, opts: PrepareOptions) CallError!Statement {
        try c.beginCall();
        c.setDeadline(opts.timeout);
        defer c.deadline = null;
        var st: Statement = .{ .c = c, .epoch = c.statement_epoch, .desc = undefined };
        st.name_len = c.nextStatementName(&st.name_buf);
        st.desc = try c.describeAs(st.name(), sql, opts.types, &.{});
        return st;
    }

    fn nextStatementName(c: *Conn, buf: *[24]u8) u8 {
        const n = std.fmt.bufPrint(buf, "pg_s{d}", .{c.statement_seq}) catch unreachable;
        c.statement_seq += 1;
        return @intCast(n.len);
    }

    /// Parse `sql` as statement `name` ("" for the unnamed one) and Describe
    /// it, after closing the statements `closes` names, as commands of one
    /// pipeline with one sync point: one round trip. The description is
    /// the caller's. The call's deadline stays set.
    fn describeAs(c: *Conn, name: []const u8, sql: []const u8, types: []const u32, closes: []const []const u8) CallError!pgq.Result {
        if (c.broken) return error.ConnectionBroken;
        if (std.mem.indexOfScalar(u8, sql, 0) != null) return error.EmbeddedNul;
        if (types.len > std.math.maxInt(u16)) return error.TooLarge;
        if (!c.m.enterPipeline()) @panic("pg: a statement prepared while a libpq-shaped call is in progress");
        c.cursor_open = true;
        // A failure part way leaves nothing open: the replies still due are
        // read now (on a broken connection that only closes the cursor).
        errdefer if (c.cursor_open) c.drainCursor() catch {};
        for (closes) |cl| {
            c.sendStart() catch |e| return callError(e);
            wire.writeClose(c.writer(), .statement, cl) catch |e| return callError(c.encodeFailed(e));
            c.sendDone(.close, null, null) catch |e| return callError(e);
        }
        c.sendStart() catch |e| return callError(e);
        const text = try c.gpa.dupe(u8, sql);
        wire.writeParse(c.writer(), name, sql, types) catch |e| {
            c.gpa.free(text);
            return callError(c.encodeFailed(e));
        };
        c.sendDone(.prepare, text, null) catch |e| return callError(e);
        c.sendStart() catch |e| return callError(e);
        wire.writeDescribe(c.writer(), .statement, name) catch |e| return callError(c.encodeFailed(e));
        c.sendDone(.describe, null, null) catch |e| return callError(e);
        try c.queueBatchSync();
        // The closes' results, ParseComplete's, then the description.
        const want = closes.len + 2;
        var got: usize = 0;
        var desc: ?pgq.Result = null;
        errdefer if (desc) |*d| d.deinit();
        var failed = false;
        while (true) switch (try c.pump()) {
            .result => |r0| {
                var r = r0;
                switch (r.status) {
                    .command_ok => {
                        got += 1;
                        if (got == want) desc = r else r.deinit();
                    },
                    .fatal_error => {
                        failed = true;
                        r.deinit();
                    },
                    .pipeline_aborted, .pipeline_sync => r.deinit(),
                    else => {
                        r.deinit();
                        c.desync();
                        return error.ProtocolViolation;
                    },
                }
            },
            // Prepare and Close answer with no command tag.
            .complete => {
                c.desync();
                return error.ProtocolViolation;
            },
            // The statement's RowDescription: the description keeps it.
            .columns => {},
            // A Describe has no rows.
            .row => {
                c.desync();
                return error.ProtocolViolation;
            },
            // The end: every command answered, the sync point taken.
            .done => if (c.m.queued() == 0 and c.m.status == .idle) break,
        };
        c.m.exitPipeline() catch unreachable; // the sync point was taken
        c.cursor_open = false;
        if (failed or desc == null) return error.ServerError;
        return desc.?;
    }

    const Event = union(enum) {
        /// A RowDescription opened a query's result (borrowed: `held`).
        columns: wire.RowDescription,
        /// A row of it (borrowed: `held`).
        row: wire.DataRow,
        /// A finished result (owned); `.fatal_error` with `last_error` set.
        result: pgq.Result,
        /// A command without a result set ended (`Take.complete`).
        complete: pgq.Complete,
        /// The command's results are all taken.
        done,
    };

    /// The next thing the replies to the open command hold, reading as
    /// needed. Rows and column lists are not kept by the Machine
    /// (`stream_rows`); each borrows the message until the next call.
    fn pump(c: *Conn) ReplyError!Event {
        c.releaseHeld();
        while (true) {
            switch (c.m.take(c.gpa)) {
                .result => |r| return .{ .result = r },
                .complete => |cpl| return .{ .complete = cpl },
                .done => return .done,
                .need_input => {},
            }
            if (c.broken) return c.lostCommand();
            // A write is not a point to stop at: half a request would stay.
            if (c.outputPending()) {
                const old = c.io.swapCancelProtection(.blocked);
                defer _ = c.io.swapCancelProtection(old);
                c.flush() catch {
                    c.broken = true;
                    return c.lostCommand();
                };
            }
            if (c.deadline) |dl| switch (try c.waitUntil(dl)) {
                .ready => {},
                .again => continue,
                .timeout => return c.interrupt(.timeout),
                .canceled => return c.interrupt(.canceled),
            };
            var msg = c.readBackend() catch |e| switch (e) {
                error.ConnectionLost => return c.lostCommand(),
                error.Canceled => return c.interrupt(.canceled),
                else => return replyError(e),
            };
            if (c.m.status == .busy) switch (msg.msg) {
                .row_description => |rd| {
                    c.dispatch(msg.msg) catch |e| {
                        msg.deinit(c.gpa);
                        return replyError(e);
                    };
                    c.held = msg;
                    return .{ .columns = rd };
                },
                .data_row => |row| {
                    c.m.streamRow(row) catch {
                        msg.deinit(c.gpa);
                        c.desync();
                        return error.ProtocolViolation;
                    };
                    c.held = msg;
                    return .{ .row = row };
                },
                .error_response => |f| c.keepServerError(f) catch |e| {
                    msg.deinit(c.gpa);
                    return e;
                },
                else => {},
            };
            defer msg.deinit(c.gpa);
            c.dispatch(msg.msg) catch |e| return replyError(e);
        }
    }

    /// Waits, at most until `dl`, for a whole message to read (or one that
    /// is read in full as it arrives: larger than the buffer can hold).
    fn waitUntil(c: *Conn, dl: std.Io.Clock.Timestamp) ReplyError!enum { ready, again, timeout, canceled } {
        c.decryptBuffered() catch |e| return replyError(e);
        if (c.messageBuffered() or c.largeMessageNext()) return .ready;
        const left = dl.durationFromNow(c.io).raw;
        if (left.nanoseconds <= 0) return .timeout;
        c.waitInput(left) catch |e| switch (e) {
            // A single-threaded Io: the read is not bounded.
            error.ConcurrencyUnavailable => return .ready,
            error.Canceled => return .canceled,
            else => return replyError(@errorCast(e)),
        };
        if (c.broken) return c.lostCommand();
        return .again;
    }

    /// The next message is larger than the read buffer waits for: it is
    /// read as it arrives (`readBackend`), not waited for whole.
    fn largeMessageNext(c: *Conn) bool {
        const rd = c.reader();
        const b = rd.buffered();
        if (rd.bufferedLen() == rd.buffer.len) return true;
        if (b.len < frame.header_len) return false;
        const len = std.mem.readInt(u32, b[1..5], .big);
        return len >= 4 and len - 4 > c.waitableLen();
    }

    /// A canceled or timed-out call: the server is asked to cancel the
    /// command (a CancelRequest over a new connection, as `cancel` sends
    /// it) and its answer is read to the end of the command within
    /// `Config.cancel_drain_timeout`, all under cancel protection; then the
    /// cancellation is re-armed (`Io.recancel`). Past that bound, or when
    /// the drain fails, the connection is closed.
    fn interrupt(c: *Conn, why: enum { canceled, timeout }) ReplyError {
        if (c.interrupting) {
            // The drain itself ran out of time: give the connection up.
            c.broken = true;
            c.desynced = true;
            return error.Timeout;
        }
        c.interrupting = true;
        const old = c.io.swapCancelProtection(.blocked);
        if (c.cancelToken()) |tok| cancel(c.gpa, c.io, &c.cfg, &tok, null) catch {};
        c.deadline = .fromNow(c.io, .{ .raw = clampWait(c.cfg.cancel_drain_timeout), .clock = .awake });
        c.drainCursor() catch {
            c.broken = true;
            c.desynced = true;
            c.m.lost(c.gpa);
            c.cursor_open = false;
            c.cursor_gen +%= 1;
        };
        c.deadline = null;
        c.interrupting = false;
        _ = c.io.swapCancelProtection(old);
        switch (why) {
            .canceled => {
                c.io.recancel();
                return error.Canceled;
            },
            .timeout => return error.Timeout,
        }
    }

    /// The connection ended under the open command: the command is gone.
    fn lostCommand(c: *Conn) ReplyError {
        c.m.lost(c.gpa);
        c.cursor_open = false;
        c.broken = true;
        return error.ConnectionLost;
    }

    fn replyError(e: QueryError) ReplyError {
        return switch (e) {
            error.Canceled => error.Canceled,
            error.OutOfMemory => error.OutOfMemory,
            error.ConnectionLost => error.ConnectionLost,
            error.ConnectionBroken => error.ConnectionBroken,
            error.MessageTooLarge => error.MessageTooLarge,
            else => error.ProtocolViolation,
        };
    }

    fn keepServerError(c: *Conn, fields: wire.Fields) Allocator.Error!void {
        const se = try ServerError.init(c.gpa, fields, true, c.m.currentQuery(), c.m.settings.display.encoding);
        if (c.last_error) |*e| e.deinit();
        c.last_error = se;
    }

    fn releaseHeld(c: *Conn) void {
        if (c.held) |*h| h.deinit(c.gpa);
        c.held = null;
    }

    /// PQsendQueryStart's checks, before anything is buffered.
    fn sendStart(c: *Conn) QueryError!void {
        if (c.broken) return error.ConnectionBroken;
        try c.m.checkSend();
        try c.m.reserve(c.gpa);
        // The libpq-shaped calls keep rows in their results; `query` and
        // `simpleQuery` set it again after this.
        c.m.stream_rows = false;
    }

    /// The request is buffered: queued, and sent unless in pipeline mode
    /// (where the writer sends once its buffer fills, as libpq's
    /// pqPipelineFlush does past its threshold).
    /// `text` (owned) is the query an error position refers to.
    /// `statement` names the prepared statement a run executes (for the
    /// tracer).
    fn sendDone(c: *Conn, cmd: pgq.Command, text: ?[]u8, statement: ?[]const u8) QueryError!void {
        if (c.m.pipeline == .off and cmd != .simple) wire.writeSync(c.writer()) catch {
            if (text) |t| c.gpa.free(t);
            return c.lost();
        };
        c.m.sentQuery(c.gpa, cmd, text);
        if (c.tracer) |t| {
            const kind: ?trace.QueryKind = switch (cmd) {
                .simple => .simple,
                .extended => .extended,
                else => null,
            };
            if (kind) |k| {
                c.m.stampSent(std.Io.Clock.awake.now(c.io).toNanoseconds());
                t.event(t.ctx, .{ .query_start = .{ .kind = k, .sql = text, .statement = statement } });
            }
        }
        if (c.m.pipeline == .off) c.flush() catch return c.lost();
    }

    /// The query machine's end hook while a tracer is set.
    fn queryEnded(ctx: *anyopaque, e: pgq.Machine.QueryEnd) void {
        const c: *Conn = @ptrCast(@alignCast(ctx));
        const t = c.tracer orelse return;
        const now = std.Io.Clock.awake.now(c.io).toNanoseconds();
        t.event(t.ctx, .{ .query_end = .{
            .kind = e.kind,
            .outcome = e.outcome,
            .rows = e.rows,
            .statements = e.statements,
            .tag = e.tag,
            .duration_ns = std.math.lossyCast(u64, now - e.sent_ns),
        } });
    }

    fn encodeFailed(c: *Conn, e: wire.EncodeError) QueryError {
        return switch (e) {
            error.WriteFailed => c.lost(),
            // Refused before anything was written: the connection is fine.
            error.EmbeddedNul => error.EmbeddedNul,
            error.TooLarge => error.TooLarge,
            error.InvalidArgument => error.InvalidArgument,
        };
    }

    /// A protocol violation with libpq's words for it: `desync`, the text kept
    /// for `getResult`.
    fn violate(c: *Conn, e: QueryError, comptime fmt: []const u8, args: anytype) QueryError {
        c.desync();
        const text = std.fmt.bufPrint(&c.violation_buf, fmt, args) catch c.violation_buf[0..0];
        c.violation_len = text.len;
        return e;
    }

    /// A protocol violation: broken, and the stream out of step, so nothing
    /// more is parsed from it.
    fn desync(c: *Conn) void {
        c.broken = true;
        c.desynced = true;
    }

    fn lostMidMessage(c: *Conn) QueryError {
        c.desynced = true;
        return c.lost();
    }

    /// The connection failed: broken from here on. A command in progress
    /// gets libpq's connection-lost result from `getResult`.
    fn lost(c: *Conn) QueryError {
        c.broken = true;
        return error.ConnectionLost;
    }

    /// Everything a request's encoders would refuse, checked before the
    /// first byte is buffered: a refusal must not leave half a request
    /// behind for the next one to send.
    fn checkText(s: []const u8) QueryError!void {
        if (std.mem.indexOfScalar(u8, s, 0) != null) return error.EmbeddedNul;
    }

    // ── reading ─────────────────────────────────────────────────────────────

    /// Whether messages starting with `tag` are taken now (pqParseInput3):
    /// notices and notifications always; the rest while a reply is awaited,
    /// or while idle (where an error is a notice, a ParameterStatus is
    /// kept and anything else is dropped). Behind a result not yet taken,
    /// messages wait.
    fn parsable(c: *const Conn, tag: u8) bool {
        if (tag == 'N' or tag == 'A') return true;
        // A streamed command's replies are the cursor's to read (`pump`):
        // only what may come at any time is taken here.
        if (c.m.stream_rows and c.m.status != .idle) return tag == 'S';
        return c.m.status == .busy or c.m.status == .idle;
    }

    /// Takes every message already received that may be taken now, without
    /// waiting (libpq's parseInput). One larger than the read buffer is read
    /// in full here.
    fn parseBuffered(c: *Conn) QueryError!void {
        // After a lost connection what was received is still taken (libpq
        // parses its buffer whatever the status); after a protocol violation
        // the stream is out of step and nothing more is read.
        if (c.desynced or c.transport == null) return;
        const rd = c.reader();
        while (true) {
            const b = rd.buffered();
            if (b.len < frame.header_len) return;
            if (!c.parsable(b[0])) return;
            const len = std.mem.readInt(u32, b[1..5], .big);
            if (len >= 4 and len - 4 <= c.waitableLen() and b.len - frame.header_len < len - 4) return;
            var msg = try c.readBackend();
            defer msg.deinit(c.gpa);
            try c.dispatch(msg.msg);
        }
    }

    /// The largest payload waited for in the read buffer; a larger message
    /// is read in full by `readBackend` (its rest is already on the way).
    /// Over TLS a whole record's room stays free, or no further record could
    /// be decrypted into the buffer and the wait would never end.
    fn waitableLen(c: *Conn) usize {
        const room = c.reader().buffer.len - frame.header_len;
        if (c.gss_stream != null) return room -| gssenc.max_packet;
        return if (c.tls != null) room -| std.crypto.tls.max_ciphertext_len else room;
    }

    /// A whole message is buffered (decrypted).
    fn messageBuffered(c: *Conn) bool {
        const b = c.reader().buffered();
        if (b.len < frame.header_len) return false;
        const len = std.mem.readInt(u32, b[1..5], .big);
        return len < 4 or b.len - frame.header_len >= len - 4;
    }

    /// TLS: decrypts the records already received in full, so that the
    /// messages in them count as buffered. Stops where the plaintext buffer
    /// lacks room for a whole record.
    fn decryptBuffered(c: *Conn) QueryError!void {
        if (c.gss_stream) |*g| {
            g.unwrapBuffered() catch {
                c.broken = true;
            };
            return;
        }
        const t = if (c.tls) |*t| t else return;
        const sr = c.transport.?.reader;
        while (true) {
            const b = sr.buffered();
            if (b.len < 5) return;
            const record_end = 5 + @as(usize, std.mem.readInt(u16, b[3..5], .big));
            if (b.len < record_end) return;
            if (t.reader.buffer.len - t.reader.bufferedLen() < std.crypto.tls.max_ciphertext_len) return;
            t.reader.fillMore() catch {
                c.broken = true;
                return;
            };
        }
    }

    /// Waits at most `timeout` (null: without bound) for bytes from the
    /// socket. A read that the timeout cancels consumes nothing.
    fn waitInput(c: *Conn, timeout: ?std.Io.Duration) WaitError!void {
        const sr = c.transport.?.reader;
        if (sr.bufferedLen() == sr.buffer.len) return;
        const deadline: ?std.Io.Clock.Timestamp = if (timeout) |t| .fromNow(c.io, .{ .raw = clampWait(t), .clock = .awake }) else null;
        bounded(c.io, deadline, fillSocket, .{c}) catch |e| switch (e) {
            error.Timeout => {},
            error.ReadFailed, error.EndOfStream => c.broken = true,
            error.ConcurrencyUnavailable => return error.ConcurrencyUnavailable,
            error.Canceled => return error.Canceled,
        };
    }

    fn fillSocket(c: *Conn) (Reader.Error || std.Io.Cancelable)!void {
        const t = c.transport.?;
        t.reader.fillMore() catch |e| {
            if (e == error.ReadFailed and t.vtable.readCanceled(t.ctx)) return error.Canceled;
            return e;
        };
    }

    /// One message taken: notices and notifications anywhere; the rest by
    /// the state (`parsable`).
    fn dispatch(c: *Conn, msg: wire.Backend) QueryError!void {
        switch (msg) {
            .notice_response => |f| try c.notice(f),
            .notification_response => |n| try c.queueNotification(n.pid, n.channel, n.payload),
            .parameter_status => |ps| try c.keepParameter(ps.name, ps.value),
            else => switch (c.m.status) {
                .busy => {
                    if (msg == .command_complete) c.noteCommand(msg.command_complete);
                    c.m.feed(c.gpa, msg) catch |e| {
                        c.desync();
                        return e;
                    };
                },
                // libpq while idle: an ErrorResponse (likely why the server
                // is about to close) goes to the notice handler; anything
                // else is dropped.
                .idle => if (msg == .error_response) try c.notice(msg.error_response),
                else => unreachable, // parsable() held it back
            },
        }
    }

    /// DEALLOCATE ALL and DISCARD ALL drop every prepared statement of the
    /// session: the ones this side holds are stale from here on.
    fn noteCommand(c: *Conn, tag: []const u8) void {
        if (std.mem.eql(u8, tag, "DEALLOCATE ALL") or std.mem.eql(u8, tag, "DISCARD ALL")) c.statement_epoch +%= 1;
    }

    const Message = struct {
        msg: wire.Backend,
        heap: ?[]u8 = null,

        fn deinit(m: *Message, gpa: Allocator) void {
            if (m.heap) |h| gpa.free(h);
        }
    };

    /// One backend message. One that fits the reader's buffer is decoded
    /// in place; a larger one (a big value) is read into an allocation.
    fn readBackend(c: *Conn) QueryError!Message {
        const rd = c.reader();
        // Peeked, then taken: a read canceled while waiting consumes
        // nothing, and the stream is still at a message start.
        const h = rd.peekArray(frame.header_len) catch |e| return c.readFailed(e, false);
        const hdr = frame.parseHeader(h) catch
            return c.violate(error.ProtocolViolation, "lost synchronization with server: got message type \"{c}\", length {d}", .{ h[0], std.mem.readInt(i32, h[1..5], .big) });
        if (hdr.payload_len > c.max_message_len)
            return c.violate(error.MessageTooLarge, "cannot allocate memory for input buffer", .{});
        // libpq's desync guard (fe-protocol3.c pqParseInput3): over 30000 bytes,
        // length field included, only the long message types are believed.
        if (hdr.payload_len + 4 > max_short_message and !longMessageType(hdr.tag))
            return c.violate(error.ProtocolViolation, "lost synchronization with server: got message type \"{c}\", length {d}", .{ hdr.tag, hdr.payload_len + 4 });
        if (hdr.payload_len <= rd.buffer.len - frame.header_len) {
            // Lost after the header: the stream stops mid-message, so what
            // is left buffered is not a message start.
            const whole = rd.peek(frame.header_len + hdr.payload_len) catch |e| return c.readFailed(e, true);
            rd.toss(frame.header_len + hdr.payload_len);
            const payload = whole[frame.header_len..];
            c.traceBackend(hdr.tag, payload);
            const msg = wire.decode(.{ .tag = hdr.tag, .payload = payload }) catch |e| return switch (e) {
                error.UnknownMessage => c.violate(error.ProtocolViolation, "unexpected response from server; first received character was \"{c}\"", .{hdr.tag}),
                else => c.violate(error.ProtocolViolation, "", .{}),
            };
            return .{ .msg = msg };
        }
        // Grown as the bytes arrive: a header alone cannot make the client
        // allocate the length it announces. A cancel in here leaves the
        // stream mid-message (lost).
        rd.toss(frame.header_len);
        var list: std.ArrayList(u8) = .empty;
        defer list.deinit(c.gpa);
        while (list.items.len < hdr.payload_len) {
            const want = @min(hdr.payload_len - list.items.len, @max(list.items.len, 1 << 16));
            try list.ensureUnusedCapacity(c.gpa, want);
            const dst = list.unusedCapacitySlice()[0..want];
            rd.readSliceAll(dst) catch |e| {
                c.lost_eof = e == error.EndOfStream;
                return c.lostMidMessage();
            };
            list.items.len += want;
        }
        const buf = try list.toOwnedSlice(c.gpa);
        errdefer c.gpa.free(buf);
        c.traceBackend(hdr.tag, buf);
        const msg = wire.decode(.{ .tag = hdr.tag, .payload = buf }) catch {
            c.desync();
            return error.ProtocolViolation;
        };
        return .{ .msg = msg, .heap = buf };
    }

    /// A failed read: the task's cancellation (nothing consumed, the
    /// connection intact), else a lost connection.
    fn readFailed(c: *Conn, e: Reader.Error, mid_message: bool) QueryError {
        if (e == error.ReadFailed) if (c.transport) |t| if (t.vtable.readCanceled(t.ctx)) return error.Canceled;
        c.lost_eof = e == error.EndOfStream;
        return if (mid_message) c.lostMidMessage() else c.lost();
    }

    fn notice(c: *Conn, fields: wire.Fields) Allocator.Error!void {
        const h = c.notice_handler orelse return;
        // libpq formats an ErrorResponse taken while idle as a notice too.
        var se = try ServerError.init(c.gpa, fields, false, c.m.currentQuery(), c.m.settings.display.encoding);
        defer se.deinit();
        h.handle(h.ctx, &se);
    }

    fn queueNotification(c: *Conn, pid: i32, channel: []const u8, payload: []const u8) Allocator.Error!void {
        if (c.notification_handler) |h| return h.handle(h.ctx, pid, channel, payload);
        if (c.notifications.items.len - c.notification_head >= c.max_pending_notifications) {
            // Full: the oldest one goes (counted), so a NOTIFY flood the
            // caller does not read cannot grow memory without bound.
            var old = c.popNotification().?;
            old.deinit(c.gpa);
            c.notifications_dropped += 1;
        }
        const ch = try c.gpa.dupe(u8, channel);
        errdefer c.gpa.free(ch);
        const pl = try c.gpa.dupe(u8, payload);
        errdefer c.gpa.free(pl);
        try c.notifications.append(c.gpa, .{ .pid = pid, .channel = ch, .payload = pl });
    }

    fn keepParameter(c: *Conn, name: []const u8, value: []const u8) QueryError!void {
        if (c.parameters.count() >= startup.max_parameters and !c.parameters.contains(name)) {
            c.desync();
            return error.ProtocolViolation;
        }
        const v = try c.gpa.dupe(u8, value);
        errdefer c.gpa.free(v);
        const gop = try c.parameters.getOrPut(c.gpa, name);
        if (gop.found_existing) {
            c.gpa.free(gop.value_ptr.*);
        } else {
            gop.key_ptr.* = c.gpa.dupe(u8, name) catch |e| {
                _ = c.parameters.pop();
                return e;
            };
        }
        gop.value_ptr.* = v;
        if (std.mem.eql(u8, name, "client_encoding")) c.m.settings.display.encoding = message.encodingOf(value);
    }

    /// Sends Terminate (and TLS close_notify), closes, frees.
    pub fn close(c: *Conn) void {
        c.releaseHeld();
        c.clearCache();
        c.cache.deinit(c.gpa);
        c.cache_stale.deinit(c.gpa);
        c.cfg.deinit();
        if (c.last_error) |*e| e.deinit();
        c.last_error = null;
        c.terminate();
        c.dropConnection();
        c.freeSession();
        for (c.notifications.items[c.notification_head..]) |*n| n.deinit(c.gpa);
        c.notifications.deinit(c.gpa);
        c.m.deinit(c.gpa);
        c.setTracer(null) catch unreachable;
        if (c.libpq_trace) |lt| c.gpa.destroy(lt);
        std.crypto.secureZero(u8, &c.cancel_key_buf);
        const gpa = c.gpa;
        // The buffers held the password or the SCRAM messages, and the
        // TLS plaintext: wiped before they go back.
        std.crypto.secureZero(u8, c.slab);
        gpa.free(c.slab);
        gpa.destroy(c);
    }

    fn rememberAddress(c: *Conn, addr: Address) void {
        switch (addr) {
            .ip => |ip| c.peer_ip = ip,
            .unix => |p| {
                c.peer_ip = null;
                @memcpy(c.peer_unix_buf[0..p.len], p);
                c.peer_unix_len = p.len;
            },
        }
    }

    /// PQcancelCreate: what a cancel request for this connection needs, by
    /// value, so another thread can send it while this one waits on a query.
    /// Null when the server gave no key (libpq: "no cancellation key
    /// received").
    pub fn cancelToken(c: *const Conn) ?CancelToken {
        if (c.cancel_key_len == 0) return null;
        const pid = c.backend_pid orelse return null;
        var t: CancelToken = .{ .host_index = c.host_index, .pid = pid, .key_len = c.cancel_key_len, .peer_ip = c.peer_ip, .unix_len = c.peer_unix_len };
        @memcpy(t.key_buf[0..c.cancel_key_len], c.cancelKey());
        @memcpy(t.unix_buf[0..c.peer_unix_len], c.peer_unix_buf[0..c.peer_unix_len]);
        return t;
    }

    fn terminate(c: *Conn) void {
        if (c.transport == null or c.broken) return;
        wire.writeTerminate(c.writer()) catch {};
        if (c.tls) |*t| t.end() catch {};
        c.flush() catch {};
    }

    fn dropConnection(c: *Conn) void {
        c.tls = null;
        if (c.gss_stream) |*g| g.deinit();
        c.gss_stream = null;
        if (c.transport) |t| t.vtable.close(t.ctx, c.io);
        c.transport = null;
    }

    fn freeSession(c: *Conn) void {
        var it = c.parameters.iterator();
        while (it.next()) |e| {
            c.gpa.free(e.key_ptr.*);
            c.gpa.free(e.value_ptr.*);
        }
        c.parameters.deinit(c.gpa);
        c.parameters = .empty;
        if (c.peer_certificate) |p| c.gpa.free(p);
        c.peer_certificate = null;
    }

    /// A transport to `addr`: through `Config.dial`, else the default
    /// socket (TCP or a Unix socket) in `sock`.
    fn dial(c: *Conn, cfg: *const Config, host_name: ?[]const u8, addr: Address) DialError!Transport {
        const rbuf, const wbuf = c.transportBuffers();
        if (cfg.dial) |d| return d.dial(d.ctx, c.io, .{ .host_name = host_name, .address = switch (addr) {
            .ip => |ip| .{ .ip = ip },
            .unix => |p| .{ .unix = p },
        } }, rbuf, wbuf);
        const stream = (switch (addr) {
            // `.timeout` stays `.none`: std's Io.Threaded panics on any other
            // value ("TODO implement netConnectIpPosix with timeout").
            .ip => |ip| ip.connect(c.io, .{ .mode = .stream }),
            .unix => |p| (net.UnixAddress{ .path = p }).connect(c.io),
        }) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => return error.ConnectFailed,
        };
        if (addr == .ip) {
            noDelay(stream) catch {
                stream.close(c.io);
                return error.ConnectFailed;
            };
            keepalive(stream, cfg.keepalives) catch {
                stream.close(c.io);
                return error.ConnectFailed;
            };
        }
        c.sock = .{ .stream = stream, .r = stream.reader(c.io, rbuf), .w = stream.writer(c.io, wbuf) };
        return .{ .reader = &c.sock.r.interface, .writer = &c.sock.w.interface, .ctx = &c.sock, .vtable = &Socket.vtable };
    }

    /// The read and write buffers a transport gets (the default socket's,
    /// or a dialer's).
    fn transportBuffers(c: *Conn) struct { []u8, []u8 } {
        return .{ c.slab[0..sock_read_len], c.slab[sock_read_len..][0..sock_write_len] };
    }

    fn attach(c: *Conn, transport: Transport) void {
        c.transport = transport;
        c.cert_requested = false;
        c.cert_sent = false;
        c.broken = false;
        c.desynced = false;
        c.m.deinit(c.gpa);
        c.m = .{ .end_hook = if (c.tracer != null) .{ .ctx = c, .ended = queryEnded } else null };
    }

    fn tlsBuffers(c: *Conn) struct { []u8, []u8, []u8 } {
        const off = sock_read_len + sock_write_len;
        return .{
            c.slab[off..][0..tls_read_len],
            c.slab[off + tls_read_len ..][0..tls_write_len],
            c.slab[off + tls_read_len + tls_write_len ..][0..info_len],
        };
    }
};

/// The names `Conn.sslAttribute` answers, libpq's (PQsslAttributeNames).
pub const ssl_attribute_names = [_][]const u8{ "library", "key_bits", "cipher", "compression", "protocol", "alpn" };

/// What `Conn.sslAttribute("library")` reports: libpq reports "OpenSSL".
pub const ssl_library = "zig-libs tlsclient";

const CipherFacts = struct { name: []const u8, bits: []const u8 };

/// A suite's name as OpenSSL prints it (SSL_get_cipher, what libpq's
/// PQsslAttribute reports) and its key size. OpenSSL has no AEGIS: those
/// keep their IANA names.
fn cipherName(s: std.crypto.tls.CipherSuite) CipherFacts {
    return switch (s) {
        .AES_128_GCM_SHA256 => .{ .name = "TLS_AES_128_GCM_SHA256", .bits = "128" },
        .AES_256_GCM_SHA384 => .{ .name = "TLS_AES_256_GCM_SHA384", .bits = "256" },
        .CHACHA20_POLY1305_SHA256 => .{ .name = "TLS_CHACHA20_POLY1305_SHA256", .bits = "256" },
        .AEGIS_256_SHA512 => .{ .name = "TLS_AEGIS_256_SHA512", .bits = "256" },
        .AEGIS_128L_SHA256 => .{ .name = "TLS_AEGIS_128L_SHA256", .bits = "128" },
        .ECDHE_RSA_WITH_AES_128_GCM_SHA256 => .{ .name = "ECDHE-RSA-AES128-GCM-SHA256", .bits = "128" },
        .ECDHE_RSA_WITH_AES_256_GCM_SHA384 => .{ .name = "ECDHE-RSA-AES256-GCM-SHA384", .bits = "256" },
        .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => .{ .name = "ECDHE-RSA-CHACHA20-POLY1305", .bits = "256" },
        .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 => .{ .name = "ECDHE-ECDSA-AES128-GCM-SHA256", .bits = "128" },
        .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 => .{ .name = "ECDHE-ECDSA-AES256-GCM-SHA384", .bits = "256" },
        .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 => .{ .name = "ECDHE-ECDSA-CHACHA20-POLY1305", .bits = "256" },
        else => .{ .name = "unknown", .bits = "0" },
    };
}

/// libpq's reading of `server_version` (`sscanf("%d.%d.%d")`): three
/// numbers are the old style (9.6.1 → 90601), two are major.minor from 10
/// on (19.0 → 190000) and major.minor before it (9.6devel → 90600), one is
/// a major alone (10devel → 100000); anything else 0.
fn parseServerVersion(v: []const u8) i32 {
    var nums: [3]i64 = undefined;
    var n: usize = 0;
    var i: usize = 0;
    while (n < 3) {
        // %d: blanks, an optional sign, at least one digit.
        while (i < v.len and std.ascii.isWhitespace(v[i])) i += 1;
        var neg = false;
        if (i < v.len and (v[i] == '+' or v[i] == '-')) {
            neg = v[i] == '-';
            i += 1;
        }
        const start = i;
        var x: i64 = 0;
        while (i < v.len and std.ascii.isDigit(v[i])) : (i += 1) x = @min(x * 10 + (v[i] - '0'), std.math.maxInt(i32));
        if (i == start) break;
        nums[n] = if (neg) -x else x;
        n += 1;
        if (n == 3 or i >= v.len or v[i] != '.') break;
        i += 1;
    }
    const r: i64 = switch (n) {
        3 => (100 * nums[0] + nums[1]) * 100 + nums[2],
        2 => if (nums[0] >= 10) 100 * 100 * nums[0] + nums[1] else (100 * nums[0] + nums[1]) * 100,
        1 => 100 * 100 * nums[0],
        else => 0,
    };
    return std.math.cast(i32, r) orelse 0;
}

test "Diagnostic.cause: the last attempt's verdict, also past max_attempts" {
    const C = Diagnostic.Cause;
    var d: Diagnostic = .{};
    d.record(.{ .host_index = 0, .outcome = .lookup_failed });
    try std.testing.expectEqual(C.host_unknown, d.cause(error.ConnectionFailed));
    d.record(.{ .host_index = 1, .outcome = .timed_out });
    try std.testing.expectEqual(C.timed_out, d.cause(error.ConnectionFailed));
    d.record(.{ .host_index = 2, .outcome = .port_out_of_range });
    try std.testing.expectEqual(C.other, d.cause(error.ConnectionFailed));
    // the list keeps the first max_attempts; the cause reads the last one
    var full: Diagnostic = .{};
    for (0..Diagnostic.max_attempts) |i| full.record(.{ .host_index = i, .outcome = .timed_out });
    full.record(.{ .host_index = 99, .outcome = .lookup_failed });
    try std.testing.expectEqual(C.host_unknown, full.cause(error.ConnectionFailed));
    try std.testing.expectEqual(@as(usize, 1), full.attempts_dropped);
    // certificate verdicts need no attempt
    for ([_]anyerror{ error.CertificateRevoked, error.CrlMissing, error.CrlInvalid }) |e|
        try std.testing.expectEqual(C.certificate_not_trusted, d.cause(e));
}

test "parseServerVersion: libpq's three styles" {
    const cases = [_]struct { []const u8, i32 }{
        .{ "19.0", 190000 },    .{ "16.4 (Debian 16.4-1)", 160004 }, .{ "9.6.1", 90601 },
        .{ "9.6devel", 90600 }, .{ "10devel", 100000 },              .{ "17beta1", 170000 },
        .{ "", 0 },             .{ "devel", 0 },                     .{ " 19.2", 190002 },
        .{ "19. 3", 190003 },   .{ "19.", 190000 },                  .{ "8.4.22", 80422 },
    };
    for (cases) |cs| try std.testing.expectEqual(cs[1], parseServerVersion(cs[0]));
}

/// libpq's API shape over a connection: PQexec and its siblings, the
/// PQsend… calls with PQgetResult, PQisBusy / PQconsumeInput, pipeline mode
/// as calls, PQerrorMessage. It is what the live differential drives against
/// the pinned libpq (`tools/`), and a path for code ported from libpq; the
/// API to write new code against is `Conn.query` / `exec` / `simpleQuery` /
/// `batch`. Each function takes the connection first (`libpq.getResult(c)`).
pub const libpq = struct {
    pub const Error = QueryError;

    /// Parameters of `execParams` / `execPrepared` (PQexecParams'
    /// paramTypes, paramValues, paramFormats, resultFormat).
    pub const Params = struct {
        /// Type OIDs, 0 to let the server infer; empty for all inferred.
        types: []const u32 = &.{},
        /// null is SQL NULL.
        values: []const ?[]const u8 = &.{},
        /// Empty: all text; else one per value.
        formats: []const wire.Format = &.{},
        result_format: wire.Format = .text,
    };

    /// PQexec: one Query message, any number of statements; the last result
    /// (a server error is a result, `.fatal_error`). Owned by the caller.
    /// A connection that ends while the reply is read gives libpq's
    /// `.fatal_error` without fields (`query.connectionLost`) and is broken
    /// from then on; `error.ConnectionLost` means the request could not be
    /// sent (libpq: NULL). Results of an earlier `send…` not taken yet are
    /// dropped first, as libpq's PQexecStart drops them.
    pub fn exec(c: *Conn, sql: []const u8) QueryError!pgq.Result {
        try execStart(c);
        try sendQuery(c, sql);
        return execFinish(c);
    }

    /// PQexecParams: the unnamed statement, through Parse, Bind, Describe
    /// portal, Execute and Sync, as libpq sends them.
    pub fn execParams(c: *Conn, sql: []const u8, p: Params) QueryError!pgq.Result {
        try execStart(c);
        try sendQueryParams(c, sql, p);
        return execFinish(c);
    }

    /// PQprepare: Parse and Sync; the result is ParseComplete's.
    pub fn prepare(c: *Conn, name: []const u8, sql: []const u8, types: []const u32) QueryError!pgq.Result {
        try execStart(c);
        try sendPrepare(c, name, sql, types);
        return execFinish(c);
    }

    /// PQexecPrepared: Bind, Describe portal, Execute, Sync.
    pub fn execPrepared(c: *Conn, name: []const u8, p: Params) QueryError!pgq.Result {
        try execStart(c);
        try sendQueryPrepared(c, name, p);
        return execFinish(c);
    }

    /// PQdescribePrepared: parameter types and columns of a statement.
    pub fn describePrepared(c: *Conn, name: []const u8) QueryError!pgq.Result {
        try execStart(c);
        try sendDescribePrepared(c, name);
        return execFinish(c);
    }

    /// PQdescribePortal: the columns of a portal (an open cursor).
    pub fn describePortal(c: *Conn, name: []const u8) QueryError!pgq.Result {
        try execStart(c);
        try sendDescribePortal(c, name);
        return execFinish(c);
    }

    /// PQclosePrepared.
    pub fn closePrepared(c: *Conn, name: []const u8) QueryError!pgq.Result {
        try execStart(c);
        try sendClosePrepared(c, name);
        return execFinish(c);
    }

    /// PQclosePortal.
    pub fn closePortal(c: *Conn, name: []const u8) QueryError!pgq.Result {
        try execStart(c);
        try sendClosePortal(c, name);
        return execFinish(c);
    }

    /// PQexecStart: not in pipeline mode; what an earlier `send…` left
    /// untaken is dropped.
    fn execStart(c: *Conn) QueryError!void {
        // A broken connection still hands over what it holds (a lost
        // command's result) before the send fails, as libpq's PQexecStart.
        if (c.m.pipeline != .off) return error.NotAllowedInPipelineMode;
        while (try getResult(c)) |r0| {
            var r = r0;
            const status = r.status;
            r.deinit();
            switch (status) {
                // libpq's PQexecStart: a COPY IN is failed with its message,
                // a COPY OUT's remaining data dropped; not during COPY BOTH.
                .copy_in => try putCopyEnd(c, "COPY terminated by new PQexec"),
                .copy_out => c.m.copyOutEnded(),
                .copy_both => return error.CopyInProgress,
                else => {},
            }
            if (c.broken) return error.ConnectionBroken;
        }
    }

    /// PQexecFinish: the last result; a COPY's stops the collection.
    fn execFinish(c: *Conn) QueryError!pgq.Result {
        var last: ?pgq.Result = null;
        errdefer if (last) |*l| l.deinit();
        while (try getResult(c)) |r| {
            if (last) |*l| l.deinit();
            last = r;
            switch (r.status) {
                .copy_in, .copy_out, .copy_both => break,
                else => {},
            }
            if (c.broken) break;
        }
        return last orelse error.ProtocolViolation;
    }

    /// PQerrorMessage, for commands: the error texts of the current command
    /// cycle (cleared when a new one starts), as `query.Result.error_message`
    /// has them. libpq's own sentences for its refusals are not kept here:
    /// those are this module's Zig errors.
    pub fn errorMessage(c: *const Conn) []const u8 {
        return c.m.conn_error.items;
    }

    /// PQclientEncoding: libpq's number for the client encoding the server
    /// reported; a name libpq does not know counts as SQL_ASCII (0), as it
    /// does in libpq.
    pub fn clientEncoding(c: *const Conn) i32 {
        return if (c.clientEncoding()) |e| e.id() else 0;
    }

    /// PQsetClientEncoding: `SET client_encoding` through `exec`; 0 when the
    /// server accepted it, -1 when not (its error is in `errorMessage`).
    /// The encoding takes effect when the server reports it. "auto" is the
    /// encoding of the connection environment's locale (`config.localeEncoding`),
    /// as for the `client_encoding=auto` option. Unlike libpq, the name goes in
    /// as an escaped literal, so a name with a quote cannot add SQL.
    pub fn setClientEncoding(c: *Conn, name: []const u8) QueryError!i32 {
        const n = if (std.mem.eql(u8, name, "auto")) config.localeEncoding(&c.cfg.env) else name;
        var aw: Writer.Allocating = .init(c.gpa);
        defer aw.deinit();
        aw.writer.writeAll("set client_encoding to ") catch return error.OutOfMemory;
        escape.literal(&aw.writer, .sql_ascii, n) catch return error.OutOfMemory;
        var r = try exec(c, aw.written());
        defer r.deinit();
        return if (r.status == .command_ok) 0 else -1;
    }

    /// The start of an escape call, as libpq's: the error text of the last
    /// command is cleared unless a command is still in flight.
    fn escapeStart(c: *Conn) void {
        if (c.m.queued() == 0) c.m.conn_error.clearRetainingCapacity();
    }

    fn escapeFailed(c: *Conn, e: escape.Error) Allocator.Error!void {
        try c.m.conn_error.appendSlice(c.gpa, escape.message(e));
        try c.m.conn_error.append(c.gpa, '\n');
    }

    /// PQescapeLiteral: `s` up to its first NUL as a quoted literal, owned
    /// by the caller; null when it is not valid text in the client encoding
    /// (the reason in `errorMessage`). An unknown client encoding counts as
    /// SQL_ASCII here, as in libpq.
    pub fn escapeLiteral(c: *Conn, gpa: Allocator, s: []const u8) Allocator.Error!?[]u8 {
        return escapeQuoted(c, gpa, s, .literal);
    }

    /// PQescapeIdentifier, as `escapeLiteral`.
    pub fn escapeIdentifier(c: *Conn, gpa: Allocator, s: []const u8) Allocator.Error!?[]u8 {
        return escapeQuoted(c, gpa, s, .identifier);
    }

    fn escapeQuoted(c: *Conn, gpa: Allocator, s: []const u8, kind: enum { literal, identifier }) Allocator.Error!?[]u8 {
        escapeStart(c);
        const text = untilNul(s);
        var aw: Writer.Allocating = .init(gpa);
        defer aw.deinit();
        const enc = c.clientEncoding() orelse .sql_ascii;
        (switch (kind) {
            .literal => escape.literal(&aw.writer, enc, text),
            .identifier => escape.identifier(&aw.writer, enc, text),
        }) catch |e| switch (e) {
            error.WriteFailed => return error.OutOfMemory,
            else => |x| {
                try escapeFailed(c, x);
                return null;
            },
        };
        return try aw.toOwnedSlice();
    }

    /// PQescapeStringConn: `from` up to its first NUL, quotes (and with
    /// standard_conforming_strings off, backslashes) doubled, into `to`,
    /// which must hold 2 × that length + 1 bytes (`error.NoSpaceLeft`
    /// otherwise; libpq leaves it undefined). Returns the bytes written,
    /// without libpq's terminating zero, which is written after them. An
    /// invalid character still gives output (the server refuses it);
    /// `failed` then says so and `errorMessage` why.
    pub fn escapeStringConn(c: *Conn, to: []u8, from: []const u8, failed: ?*bool) error{ NoSpaceLeft, OutOfMemory }!usize {
        escapeStart(c);
        const text = untilNul(from);
        if (to.len < 2 * text.len + 1) return error.NoSpaceLeft;
        var w: Writer = .fixed(to);
        const problem = escape.string(&w, c.clientEncoding() orelse .sql_ascii, c.standardConformingStrings(), text) catch unreachable;
        if (failed) |f| f.* = problem != null;
        if (problem) |e| try escapeFailed(c, e);
        to[w.end] = 0;
        return w.end;
    }

    /// PQescapeByteaConn: `from` in bytea's hex text form, owned by the
    /// caller (libpq's length counts a terminating zero; this slice has none).
    pub fn escapeByteaConn(c: *Conn, gpa: Allocator, from: []const u8) Allocator.Error![]u8 {
        escapeStart(c);
        var aw: Writer.Allocating = .init(gpa);
        defer aw.deinit();
        escape.bytea(&aw.writer, c.standardConformingStrings(), from) catch return error.OutOfMemory;
        return try aw.toOwnedSlice();
    }

    /// PQunescapeBytea: bytea's text form (up to a NUL) back to bytes.
    pub const unescapeBytea = escape.unescapeBytea;

    /// PQmblen: the length of the character at `s[0]` in the encoding
    /// numbered `enc` (an unknown number counts as SQL_ASCII). `s` holds
    /// the character's bytes as far as they go (GB18030 looks at two).
    pub fn mblen(s: []const u8, enc: i32) i32 {
        return (encoding.Encoding.fromId(enc) orelse encoding.Encoding.sql_ascii).charLength(s);
    }

    /// PQmblenBounded: `mblen`, but not past the first NUL.
    pub fn mblenBounded(s: []const u8, enc: i32) i32 {
        return @intCast((encoding.Encoding.fromId(enc) orelse encoding.Encoding.sql_ascii).charLengthBounded(s));
    }

    /// pg_char_to_encoding: -1 for an unknown name.
    pub fn charToEncoding(name: []const u8) i32 {
        return if (encoding.Encoding.fromName(untilNul(name))) |e| e.id() else -1;
    }

    /// pg_encoding_to_char: "" for an unknown number.
    pub fn encodingToChar(enc: i32) []const u8 {
        return if (encoding.Encoding.fromId(enc)) |e| e.name() else "";
    }

    /// pg_valid_server_encoding: the number, or -1 for an unknown name or a
    /// client-only encoding.
    pub fn validServerEncoding(name: []const u8) i32 {
        const e = encoding.Encoding.fromName(untilNul(name)) orelse return -1;
        return if (e.isServerEncoding()) e.id() else -1;
    }

    /// pg_valid_server_encoding_id: 1 or 0.
    pub fn validServerEncodingId(enc: i32) i32 {
        const e = encoding.Encoding.fromId(enc) orelse return 0;
        return @intFromBool(e.isServerEncoding());
    }

    /// PQenv2encoding: PGCLIENTENCODING's encoding, SQL_ASCII (0) when it
    /// is unset or unknown.
    pub fn env2encoding(env: *const config.Environment) i32 {
        const v = env.getenvFn(env.ctx, "PGCLIENTENCODING") orelse return 0;
        if (v.len == 0) return 0;
        return if (encoding.Encoding.fromName(v)) |e| e.id() else 0;
    }

    fn untilNul(s: []const u8) []const u8 {
        return s[0 .. std.mem.indexOfScalar(u8, s, 0) orelse s.len];
    }

    // Large objects (lo_*), over the server's SQL functions.
    const lo = @import("largeobject.zig").libpq;
    pub const loOpen = lo.loOpen;
    pub const loClose = lo.loClose;
    pub const loRead = lo.loRead;
    pub const loWrite = lo.loWrite;
    pub const loLseek = lo.loLseek;
    pub const loLseek64 = lo.loLseek64;
    pub const loCreat = lo.loCreat;
    pub const loCreate = lo.loCreate;
    pub const loTell = lo.loTell;
    pub const loTell64 = lo.loTell64;
    pub const loTruncate = lo.loTruncate;
    pub const loTruncate64 = lo.loTruncate64;
    pub const loUnlink = lo.loUnlink;
    pub const loImport = lo.loImport;
    pub const loExport = lo.loExport;

    /// PQencryptPasswordConn: `passwd` for `user` (each up to a NUL) by
    /// `algorithm` ("scram-sha-256", "md5", "on"/"off" as md5; null: the
    /// server's `show password_encryption`), owned by the caller; null with
    /// the reason in `errorMessage`.
    pub fn encryptPasswordConn(c: *Conn, gpa: Allocator, passwd: []const u8, user: []const u8, algorithm: ?[]const u8) QueryError!?[]u8 {
        c.m.conn_error.clearRetainingCapacity();
        var algobuf: [51]u8 = undefined;
        var name: []const u8 = undefined;
        if (algorithm) |a| {
            name = untilNul(a);
        } else {
            var r = try exec(c, "show password_encryption");
            defer r.deinit();
            if (r.status != .tuples_ok) return null;
            if (r.ntuples != 1 or r.fields.len != 1) {
                try failText(c, "unexpected shape of result set returned for SHOW");
                return null;
            }
            const v = untilNul(r.value(0, 0) orelse "");
            if (v.len > 50) {
                try failText(c, "\"password_encryption\" value too long");
                return null;
            }
            @memcpy(algobuf[0..v.len], v);
            name = algobuf[0..v.len];
        }
        const alg = Conn.PasswordAlgorithm.fromName(name) orelse {
            const text = try std.fmt.allocPrint(c.gpa, "unrecognized password encryption algorithm \"{s}\"", .{name});
            defer c.gpa.free(text);
            try failText(c, text);
            return null;
        };
        return c.encryptPassword(gpa, untilNul(passwd), untilNul(user), alg) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => {
                try failText(c, "could not encrypt password: could not generate random salt");
                return null;
            },
        };
    }

    /// PQchangePassword: `ALTER USER <user> PASSWORD <secret>` through
    /// `exec`, the secret by the server's algorithm; null when it failed
    /// before sending anything (the reason in `errorMessage`).
    pub fn changePassword(c: *Conn, user: []const u8, passwd: []const u8) QueryError!?pgq.Result {
        const secret = try encryptPasswordConn(c, c.gpa, passwd, user, null) orelse return null;
        defer {
            std.crypto.secureZero(u8, secret);
            c.gpa.free(secret);
        }
        const fmtpw = try escapeLiteral(c, c.gpa, secret) orelse return null;
        defer {
            std.crypto.secureZero(u8, fmtpw);
            c.gpa.free(fmtpw);
        }
        const fmtuser = try escapeIdentifier(c, c.gpa, user) orelse return null;
        defer c.gpa.free(fmtuser);
        const sql = try std.fmt.allocPrint(c.gpa, "ALTER USER {s} PASSWORD {s}", .{ fmtuser, fmtpw });
        defer {
            std.crypto.secureZero(u8, sql);
            c.gpa.free(sql);
        }
        return try exec(c, sql);
    }

    fn failText(c: *Conn, text: []const u8) Allocator.Error!void {
        try c.m.conn_error.appendSlice(c.gpa, text);
        try c.m.conn_error.append(c.gpa, '\n');
    }

    /// PQtrace: every message from here on, in libpq's text format, to
    /// `w` (flushed by `untrace`); timestamps on (UTC). Replaces a tracer
    /// set by `Config.tracer` until `untrace`.
    pub fn trace(c: *Conn, w: *Writer) Allocator.Error!void {
        untrace(c);
        const lt = c.libpq_trace orelse blk: {
            const n = try c.gpa.create(trace_mod.LibpqText);
            c.libpq_trace = n;
            break :blk n;
        };
        lt.* = .{ .w = w, .io = c.io };
        try c.setTracer(lt.tracer());
    }

    /// PQuntrace: tracing off (the writer flushed); a `Config.tracer` is
    /// back.
    pub fn untrace(c: *Conn) void {
        const lt = c.libpq_trace orelse return;
        if (c.tracer) |t| if (t.ctx == @as(?*anyopaque, lt)) {
            lt.w.flush() catch {};
            c.setTracer(c.cfg.tracer) catch {
                c.setTracer(null) catch unreachable;
            };
        };
    }

    /// PQsetTraceFlags (PQTRACE_SUPPRESS_TIMESTAMPS 1, PQTRACE_REGRESS_MODE
    /// 2); nothing when libpq's trace is not on.
    pub fn setTraceFlags(c: *Conn, flags: i32) void {
        const lt = c.libpq_trace orelse return;
        const t = c.tracer orelse return;
        if (t.ctx != @as(?*anyopaque, lt)) return;
        lt.flags = @bitCast(@as(u32, @bitCast(flags)));
    }

    /// PQsetErrorVerbosity: for the results that arrive from now on; the
    /// previous setting.
    pub fn setErrorVerbosity(c: *Conn, v: message.Verbosity) message.Verbosity {
        const old = c.m.settings.verbosity;
        c.m.settings.verbosity = v;
        return old;
    }

    /// PQsetErrorContextVisibility; the previous setting.
    pub fn setErrorContextVisibility(c: *Conn, v: message.ContextVisibility) message.ContextVisibility {
        const old = c.m.settings.show_context;
        c.m.settings.show_context = v;
        return old;
    }

    /// PQsendQuery: the Query message, sent; `getResult` takes the results,
    /// one per statement, then null. Not in pipeline mode (it is the simple
    /// protocol).
    pub fn sendQuery(c: *Conn, sql: []const u8) QueryError!void {
        try c.sendStart();
        if (c.m.pipeline != .off) return error.NotAllowedInPipelineMode;
        try Conn.checkText(sql);
        const text = try c.gpa.dupe(u8, sql);
        wire.writeQuery(c.writer(), sql) catch |e| {
            c.gpa.free(text);
            return c.encodeFailed(e);
        };
        return c.sendDone(.simple, text, null);
    }

    /// PQsendQueryParams.
    pub fn sendQueryParams(c: *Conn, sql: []const u8, p: Params) QueryError!void {
        try c.sendStart();
        try Conn.checkText(sql);
        if (p.types.len > std.math.maxInt(u16)) return error.TooLarge;
        try checkParams(p, "");
        const text = try c.gpa.dupe(u8, sql);
        writeParseBind(c, sql, p) catch |e| {
            c.gpa.free(text);
            return e;
        };
        return c.sendDone(.extended, text, null);
    }

    /// PQsendPrepare.
    pub fn sendPrepare(c: *Conn, name: []const u8, sql: []const u8, types: []const u32) QueryError!void {
        try c.sendStart();
        try Conn.checkText(name);
        try Conn.checkText(sql);
        if (types.len > std.math.maxInt(u16)) return error.TooLarge;
        const text = try c.gpa.dupe(u8, sql);
        wire.writeParse(c.writer(), name, sql, types) catch |e| {
            c.gpa.free(text);
            return c.encodeFailed(e);
        };
        return c.sendDone(.prepare, text, null);
    }

    /// PQsendQueryPrepared.
    pub fn sendQueryPrepared(c: *Conn, name: []const u8, p: Params) QueryError!void {
        try c.sendStart();
        if (p.types.len != 0) return error.InvalidArgument;
        try Conn.checkText(name);
        try checkParams(p, name);
        try bindExecute(c, name, p);
        // libpq keeps no query text for a prepared statement's execution.
        return c.sendDone(.extended, null, name);
    }

    /// PQsendDescribePrepared.
    pub fn sendDescribePrepared(c: *Conn, name: []const u8) QueryError!void {
        return sendTyped(c, .describe, .statement, name);
    }

    /// PQsendDescribePortal.
    pub fn sendDescribePortal(c: *Conn, name: []const u8) QueryError!void {
        return sendTyped(c, .describe, .portal, name);
    }

    /// PQsendClosePrepared.
    pub fn sendClosePrepared(c: *Conn, name: []const u8) QueryError!void {
        return sendTyped(c, .close, .statement, name);
    }

    /// PQsendClosePortal.
    pub fn sendClosePortal(c: *Conn, name: []const u8) QueryError!void {
        return sendTyped(c, .close, .portal, name);
    }

    // ── COPY ────────────────────────────────────────────────────────────────

    /// PQputCopyData: one CopyData message, buffered (sent once the write
    /// buffer fills, or by `putCopyEnd` / `flush`).
    pub fn putCopyData(c: *Conn, data: []const u8) QueryError!void {
        switch (c.m.status) {
            .copy_in, .copy_both => {},
            else => return error.NoCopyInProgress,
        }
        if (c.broken) return error.ConnectionBroken;
        wire.writeCopyData(c.writer(), data) catch |e| return c.encodeFailed(e);
    }

    /// PQputCopyEnd: CopyDone, or with `error_message` CopyFail (the server
    /// fails the COPY with it); after a COPY started through the extended
    /// protocol, a Sync too (the server ignored the request's own during
    /// COPY IN). Sent at once; the command's result comes from `getResult`.
    pub fn putCopyEnd(c: *Conn, error_message: ?[]const u8) QueryError!void {
        switch (c.m.status) {
            .copy_in, .copy_both => {},
            else => return error.NoCopyInProgress,
        }
        if (c.broken) return error.ConnectionBroken;
        const w = c.writer();
        if (error_message) |m| {
            wire.writeCopyFail(w, m) catch |e| return c.encodeFailed(e);
        } else wire.writeCopyDone(w) catch return c.lost();
        if (c.m.currentCommand() != .simple) wire.writeSync(w) catch return c.lost();
        c.m.copyInEnded();
        c.flush() catch return c.lost();
    }

    /// What `getCopyData` gives.
    pub const CopyData = union(enum) {
        /// One CopyData message's bytes (a row in text and CSV format),
        /// owned by the caller (`c.gpa`).
        data: []u8,
        /// `async_read`: no whole message received yet (libpq's 0).
        none,
        /// The COPY's data ended (libpq's -1): `getResult` gives the
        /// command's result.
        done,
    };

    /// PQgetCopyData: the next CopyData message of a COPY OUT (or BOTH).
    /// `async_read` takes only what is already received; otherwise it
    /// waits for the server. Notices, notifications and ParameterStatus
    /// on the way are taken.
    pub fn getCopyData(c: *Conn, async_read: bool) QueryError!CopyData {
        switch (c.m.status) {
            .copy_out, .copy_both => {},
            else => return error.NoCopyInProgress,
        }
        while (true) {
            try c.decryptBuffered();
            if (!c.messageBuffered() and !c.largeMessageNext()) {
                if (async_read) return .none;
                if (c.broken) return c.lost();
                c.waitInput(null) catch |e| switch (e) {
                    error.Canceled => return error.Canceled,
                    else => return c.lost(),
                };
                if (c.broken and !c.messageBuffered()) return c.lost();
                continue;
            }
            switch (c.reader().buffered()[0]) {
                'd', 'c', 'A', 'N', 'S' => {},
                // Anything else ends the data (libpq's getCopyDataMessage);
                // `getResult` reads it.
                else => {
                    c.m.copyOutEnded();
                    return .done;
                },
            }
            var msg = try c.readBackend();
            defer msg.deinit(c.gpa);
            switch (msg.msg) {
                .copy_data => |d| return .{ .data = try c.gpa.dupe(u8, d) },
                .copy_done => {
                    c.m.copyOutEnded();
                    return .done;
                },
                else => try c.dispatch(msg.msg),
            }
        }
    }

    /// PQgetResult: the next result of the commands sent, owned by the
    /// caller; null when the current command is done (and at once when none
    /// is in progress). Waits for the server as needed. In pipeline mode
    /// each command gives its result and a null; a sync point gives
    /// `.pipeline_sync` and no null; after an error every command up to the
    /// sync point gives `.pipeline_aborted`.
    /// PQsetSingleRowMode: the rows of the query just sent come as one
    /// result each (`.single_tuple`, one row), then the query's `.tuples_ok`
    /// with its columns, its tag and no rows. Only right after `sendQuery`,
    /// `sendQueryParams` or `sendQueryPrepared` (in a pipeline: while that
    /// command's results are the next to come), before any of them arrived;
    /// false otherwise. It holds for that command only.
    pub fn setSingleRowMode(c: *Conn) bool {
        return c.m.setPartial(1, true);
    }

    /// PQsetChunkedRowsMode: as `setSingleRowMode`, with up to `chunk_size`
    /// rows in each result (`.tuples_chunk`; the last one may hold fewer);
    /// false for a size below 1.
    pub fn setChunkedRowsMode(c: *Conn, chunk_size: i32) bool {
        if (chunk_size <= 0) return false;
        return c.m.setPartial(@intCast(chunk_size), false);
    }

    /// A protocol violation `readBackend` gave libpq's words to, as libpq's
    /// error result for the command (pqParseInput3 → handleSyncLoss /
    /// pqSaveErrorResult); null when it has no such text (the error stands).
    fn violationResult(c: *Conn) QueryError!?pgq.Result {
        if (c.violation_len == 0) return null;
        c.m.lost(c.gpa);
        try c.m.conn_error.appendSlice(c.gpa, c.violation_buf[0..c.violation_len]);
        try c.m.conn_error.append(c.gpa, '\n');
        c.violation_len = 0;
        return pgq.connectionLost(c.gpa, try c.gpa.dupe(u8, c.m.conn_error.items));
    }

    pub fn getResult(c: *Conn) QueryError!?pgq.Result {
        while (true) {
            c.parseBuffered() catch |e| switch (e) {
                // A message read whole from here (larger than the buffer) that
                // the connection ended in: the lost result below.
                error.ConnectionLost => {},
                error.ProtocolViolation, error.MessageTooLarge => return (try violationResult(c)) orelse e,
                else => return e,
            };
            // What arrived before the connection ended is handed out first
            // (as libpq's READY state does); a COPY's results would repeat.
            const copying = switch (c.m.status) {
                .copy_in, .copy_out, .copy_both => true,
                else => false,
            };
            if (!(c.broken and copying)) switch (c.m.take(c.gpa)) {
                .result => |r| return r,
                .complete => |cpl| return try pgq.Result.fromComplete(c.gpa, cpl),
                .done => return null,
                .need_input => {},
            };
            if (c.broken) {
                // The connection ended under a command: an error result of
                // the module's own, then the end.
                c.m.lost(c.gpa);
                try c.m.conn_error.appendSlice(c.gpa, if (c.lost_eof) closed_text else lost_text);
                return pgq.connectionLost(c.gpa, try c.gpa.dupe(u8, c.m.conn_error.items));
            }
            // Unsent requests first: the reply may wait on them.
            c.flush() catch {
                c.broken = true;
                continue;
            };
            var msg = c.readBackend() catch |e| switch (e) {
                error.ConnectionLost => continue,
                // A stream libpq calls lost or unexpected: its error result for the
                // command, with its text (the native API returns the error).
                error.ProtocolViolation, error.MessageTooLarge => return (try violationResult(c)) orelse e,
                else => return e,
            };
            defer msg.deinit(c.gpa);
            try c.dispatch(msg.msg);
        }
    }

    /// PQisBusy: whether `getResult` would wait for the server. Takes what is
    /// already received (no waiting) first, as libpq's does.
    pub fn isBusy(c: *Conn) QueryError!bool {
        try c.decryptBuffered();
        try c.parseBuffered();
        return c.m.status == .busy and !c.broken;
    }

    /// PQconsumeInput: takes what the server has sent, waiting at most
    /// `timeout` when nothing is there yet (null: until something comes).
    /// std.Io has no readiness poll, so the wait is bounded here instead of
    /// in the caller's select loop; a bound needs an `Io` that runs a task
    /// concurrently (else `error.ConcurrencyUnavailable`). Then `isBusy`,
    /// `getResult` and `nextNotification` see what came.
    pub fn consumeInput(c: *Conn, timeout: ?std.Io.Duration) WaitError!void {
        if (c.broken) return error.ConnectionBroken;
        c.flush() catch return c.lost();
        try c.decryptBuffered();
        if (!c.messageBuffered()) {
            try c.waitInput(timeout);
            try c.decryptBuffered();
        }
        try c.parseBuffered();
        // A connection that ended is reported by getResult (as libpq's
        // PQconsumeInput fails and PQgetResult gives the error).
    }

    /// PQenterPipelineMode: only when no command is in progress.
    pub fn enterPipelineMode(c: *Conn) QueryError!void {
        if (c.broken) return error.ConnectionBroken;
        if (!c.m.enterPipeline()) return error.CommandInProgress;
    }

    /// PQexitPipelineMode: only once every result is taken. Sends what is
    /// buffered.
    pub fn exitPipelineMode(c: *Conn) QueryError!void {
        try c.m.exitPipeline();
        c.flush() catch return c.lost();
    }

    /// PQpipelineStatus.
    pub fn pipelineStatus(c: *const Conn) pgq.PipelineStatus {
        return c.m.pipeline;
    }

    /// PQpipelineSync: a sync point (the end of an implicit transaction,
    /// where an aborted pipeline recovers), and everything buffered sent.
    pub fn pipelineSync(c: *Conn) QueryError!void {
        try queueSync(c);
        c.flush() catch return c.lost();
    }

    /// PQsendPipelineSync: a sync point, buffered (`flush` sends it).
    pub fn sendPipelineSync(c: *Conn) QueryError!void {
        return queueSync(c);
    }

    /// PQsendFlushRequest: asks the server to send what it has buffered
    /// without a sync point. Buffered (`flush` sends it), except outside
    /// pipeline mode.
    pub fn sendFlushRequest(c: *Conn) QueryError!void {
        if (c.broken) return error.ConnectionBroken;
        if (c.m.status != .idle and c.m.pipeline == .off) return error.CommandInProgress;
        wire.writeFlush(c.writer()) catch return c.lost();
        if (c.m.pipeline == .off) c.flush() catch return c.lost();
    }

    fn queueSync(c: *Conn) QueryError!void {
        if (c.broken) return error.ConnectionBroken;
        if (c.m.pipeline == .off) return error.NotInPipelineMode;
        switch (c.m.status) {
            .copy_in, .copy_out, .copy_both => return error.CopyInProgress,
            else => {},
        }
        try c.m.reserve(c.gpa);
        wire.writeSync(c.writer()) catch return c.lost();
        c.m.sent(c.gpa, .sync);
    }

    fn writeParseBind(c: *Conn, sql: []const u8, p: Params) QueryError!void {
        wire.writeParse(c.writer(), "", sql, p.types) catch |e| return c.encodeFailed(e);
        try bindExecute(c, "", p);
    }

    fn sendTyped(c: *Conn, cmd: pgq.Command, target: wire.Target, name: []const u8) QueryError!void {
        try c.sendStart();
        try Conn.checkText(name);
        const w = c.writer();
        (if (cmd == .describe) wire.writeDescribe(w, target, name) else wire.writeClose(w, target, name)) catch |e| return c.encodeFailed(e);
        return c.sendDone(cmd, null, null);
    }

    fn checkParams(p: Params, statement: []const u8) QueryError!void {
        // As PQexecParams takes them: none (all text), or one per value.
        if (p.formats.len != 0 and p.formats.len != p.values.len) return error.InvalidArgument;
        // The whole Bind, before the Parse ahead of it is buffered.
        _ = wire.bindLen("", statement, p.formats, p.values, &.{p.result_format}) catch |e| return switch (e) {
            error.WriteFailed => unreachable, // nothing is written
            error.EmbeddedNul => error.EmbeddedNul,
            error.TooLarge => error.TooLarge,
            error.InvalidArgument => error.InvalidArgument,
        };
    }

    fn bindExecute(c: *Conn, statement: []const u8, p: Params) QueryError!void {
        const w = c.writer();
        wire.writeBind(w, "", statement, p.formats, p.values, &.{p.result_format}) catch |e| return c.encodeFailed(e);
        wire.writeDescribe(w, .portal, "") catch |e| return c.encodeFailed(e);
        wire.writeExecute(w, "", 0) catch |e| return c.encodeFailed(e);
    }
};

const Method = enum { plaintext, ssl, gss };

/// The encryption methods one address allows, and those that failed.
const Methods = struct {
    allowed: std.EnumSet(Method),
    failed: std.EnumSet(Method) = .empty,
    plaintext_first: bool,

    /// libpq's init_allowed_encryption_methods. `gss` is whether GSS
    /// encryption can be tried (`gssencmode` not disable, a provider with
    /// credentials); `gss_mode == .require` excludes SSL and plaintext.
    fn init(ssl_mode: config.SslMode, unix: bool, gss_mode: config.GssEncMode, gss_ok: bool) Methods {
        if (unix) return .{ .allowed = .initOne(.plaintext), .plaintext_first = true };
        var m: Methods = .{ .allowed = .empty, .plaintext_first = ssl_mode == .allow };
        if (gss_mode != .disable and gss_ok) m.allowed.insert(.gss);
        if (gss_mode == .require) return m;
        if (ssl_mode != .disable) m.allowed.insert(.ssl);
        switch (ssl_mode) {
            .disable, .allow, .prefer => m.allowed.insert(.plaintext),
            else => {},
        }
        return m;
    }

    /// GSS first, then SSL and plaintext (plaintext first for `allow`).
    fn next(m: *const Methods) ?Method {
        const order: [3]Method = if (m.plaintext_first) .{ .gss, .plaintext, .ssl } else .{ .gss, .ssl, .plaintext };
        for (order) |x| if (m.allowed.contains(x) and !m.failed.contains(x)) return x;
        return null;
    }
};

/// The TLS settings shared by every attempt of one `connect`, loaded on the
/// first handshake (as libpq reads its files only then).
const Tls = struct {
    loaded: bool = false,
    bundle: Certificate.Bundle = .empty,
    /// The roots in use: `bundle` (loaded from a file) or the caller's.
    roots: *Certificate.Bundle = undefined,
    /// The CRLs in use: `crls` or the caller's.
    crl_list: []const []const u8 = &.{},
    lock: std.Io.RwLock = .init,
    have_root: bool = false,
    /// CRLs (DER, owned) and whether they are checked: libpq turns checking
    /// on for every certificate of the chain once a CRL file or directory
    /// loaded (OpenSSL's CRL_CHECK | CRL_CHECK_ALL).
    crls: std.ArrayList([]u8) = .empty,
    crl_check: bool = false,
    client: tlsclient.ClientKeyPair = undefined,
    have_client: bool = false,
    /// The client certificate in use: `client` or the caller's.
    client_ref: ?*const tlsclient.ClientKeyPair = null,
    load_error: ?Error = null,

    fn deinit(t: *Tls, gpa: Allocator) void {
        t.bundle.deinit(gpa);
        for (t.crls.items) |c| gpa.free(c);
        t.crls.deinit(gpa);
        if (t.have_client) t.client.deinit(gpa);
    }

    fn load(t: *Tls, gpa: Allocator, io: std.Io, cfg: *const Config) void {
        if (t.loaded) return;
        t.loaded = true;
        t.roots = &t.bundle;
        t.loadAll(gpa, io, cfg) catch |e| {
            t.load_error = e;
        };
        t.crl_list = cfg.tls.crls orelse t.crls.items;
    }

    fn loadAll(t: *Tls, gpa: Allocator, io: std.Io, cfg: *const Config) Error!void {
        const system = try t.loadRoots(gpa, io, cfg);
        // CRLs handed over in memory are checked with any roots, the system
        // store included (a review finding: they were ignored there); libpq
        // reads CRL FILES only beside a root file, not with the system store.
        if (cfg.tls.crls != null) {
            if (t.have_root) t.crl_check = true;
        } else if (t.have_root and !system) try t.loadCrls(gpa, cfg);
        if (cfg.tls.client_certificate) |kp| {
            if (cfg.tls.cert_mode != .disable) {
                t.client_ref = kp;
            }
        } else {
            try t.loadClient(gpa, cfg);
            if (t.have_client) t.client_ref = &t.client;
        }
    }

    /// Returns whether the roots are the system store.
    fn loadRoots(t: *Tls, gpa: Allocator, io: std.Io, cfg: *const Config) Error!bool {
        const env = cfg.env;
        const verify = cfg.tls.mode == .verify_ca or cfg.tls.mode == .verify_full;
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const path = cfg.tls.root_cert orelse homePath(&path_buf, env, "root.crt");
        if (path != null and std.mem.eql(u8, path.?, "system")) {
            t.roots = cfg.tls.system_roots orelse return error.SystemRootCertificatesUnavailable;
            t.have_root = true;
            return true;
        }
        if (cfg.tls.roots) |b| {
            t.roots = b;
            t.have_root = true;
            return false;
        }
        const now = std.Io.Clock.real.now(io);
        const pem = (try readOptional(gpa, env, path, error.RootCertificateInvalid)) orelse {
            if (verify) return error.RootCertificateMissing;
            return false;
        };
        defer gpa.free(pem);
        const added = addPemCertificates(&t.bundle, gpa, pem, now.toSeconds()) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.RootCertificateInvalid,
        };
        if (added == 0) return error.RootCertificateInvalid;
        t.have_root = true;
        return false;
    }

    /// `sslcrl` (else `~/.postgresql/root.crl` when `sslcrldir` is unset
    /// too) and `sslcrldir`, as OpenSSL's X509_STORE_load_locations takes
    /// them: a file must hold at least one PEM object, a directory only has
    /// to be named, and either failing leaves CRLs unchecked. A directory is
    /// read as OpenSSL's hashed lookup reads it: files named `<8 hex>.r<n>`.
    fn loadCrls(t: *Tls, gpa: Allocator, cfg: *const Config) Error!void {
        const env = cfg.env;
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const dir = cfg.tls.crl_dir;
        const file = cfg.tls.crl orelse if (dir == null) homePath(&path_buf, env, "root.crl") else null;
        if (file == null and dir == null) return;
        if (file) |f| {
            const text = (readOptional(gpa, env, f, error.CrlInvalid) catch |e| switch (e) {
                error.OutOfMemory => return error.OutOfMemory,
                else => null,
            }) orelse return;
            defer gpa.free(text);
            if (try t.addCrls(gpa, text) == 0) return;
        }
        if (dir) |d| {
            if (env.listDirFn) |list| {
                const names = list(env.ctx, gpa, d) catch |e| switch (e) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.ReadFailed => null,
                };
                if (names) |ns| {
                    defer {
                        for (ns) |n| gpa.free(n);
                        gpa.free(ns);
                    }
                    for (ns) |n| {
                        if (!isHashedCrlName(n)) continue;
                        const full = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ d, n }) catch continue;
                        const text = (readOptional(gpa, env, full, error.CrlInvalid) catch |e| switch (e) {
                            error.OutOfMemory => return error.OutOfMemory,
                            else => null,
                        }) orelse continue;
                        defer gpa.free(text);
                        _ = try t.addCrls(gpa, text);
                    }
                }
            }
        }
        t.crl_check = true;
    }

    /// Keeps every `X509 CRL` block of `text`; returns how many PEM objects
    /// (CRLs and certificates) OpenSSL would have counted.
    fn addCrls(t: *Tls, gpa: Allocator, text: []const u8) Allocator.Error!usize {
        var it = keycodec.pem.Iterator.init(text);
        var objects: usize = 0;
        while (it.next() catch return objects) |b| {
            const is_crl = std.mem.eql(u8, b.label, "X509 CRL");
            if (!is_crl and !std.mem.eql(u8, b.label, "CERTIFICATE") and !std.mem.eql(u8, b.label, "TRUSTED CERTIFICATE")) continue;
            objects += 1;
            if (!is_crl) continue;
            const buf = try gpa.alloc(u8, b.decodedLenBound());
            const der = b.decode(buf) catch {
                gpa.free(buf);
                continue;
            };
            const owned = gpa.realloc(buf, der.len) catch buf;
            t.crls.append(gpa, owned[0..der.len]) catch |e| {
                gpa.free(owned);
                return e;
            };
        }
        return objects;
    }

    /// The client certificate and key, as libpq's initialize_SSL reads them.
    fn loadClient(t: *Tls, gpa: Allocator, cfg: *const Config) Error!void {
        const env = cfg.env;
        if (cfg.tls.cert_mode == .disable) return;
        var cert_buf: [std.fs.max_path_bytes]u8 = undefined;
        const cert_path = cfg.tls.cert orelse homePath(&cert_buf, env, "postgresql.crt") orelse return;
        // A missing certificate file: no client certificate, the server decides.
        const chain = (try readOptional(gpa, env, cert_path, error.ClientCertificateInvalid)) orelse return;
        defer gpa.free(chain);
        var key_buf: [std.fs.max_path_bytes]u8 = undefined;
        const key_path = if (cfg.tls.key) |k| blk: {
            if (std.mem.indexOfScalar(u8, k, ':') != null) return error.SslEngineUnsupported;
            break :blk k;
        } else homePath(&key_buf, env, "postgresql.key") orelse return error.ClientKeyMissing;
        if (env.statFn) |stat| {
            const info = stat(env.ctx, key_path) orelse return error.ClientKeyMissing;
            if (!info.regular) return error.ClientKeyNotRegular;
            const forbidden: u32 = if (info.root_owned) 0o137 else 0o077;
            if (info.mode & forbidden != 0) return error.ClientKeyPermissions;
        }
        const key = (try readOptional(gpa, env, key_path, error.ClientKeyInvalid)) orelse return error.ClientKeyMissing;
        defer {
            std.crypto.secureZero(u8, key);
            gpa.free(key);
        }
        t.client.fromPem(gpa, chain, key, cfg.tls.key_password) catch |e| return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.MissingCertificate, error.MalformedCertificate => error.ClientCertificateInvalid,
            error.PasswordRequired => error.ClientKeyPasswordRequired,
            error.IncorrectPassword => error.ClientKeyPasswordIncorrect,
            error.KeyMismatch => error.ClientKeyMismatch,
            error.InvalidPem, error.MissingPrivateKey, error.MalformedKey, error.UnsupportedKey, error.KeyDerivationTooExpensive => error.ClientKeyInvalid,
        };
        t.have_client = true;
    }
};

/// `<home>/.postgresql/<name>`, null without a home directory.
fn homePath(buf: []u8, env: config.Environment, name: []const u8) ?[]const u8 {
    const h = env.homeDir() orelse return null;
    return std.fmt.bufPrint(buf, "{s}/.postgresql/{s}", .{ h, name }) catch null;
}

/// The file's bytes, null when the path is null or the file does not exist.
fn readOptional(gpa: Allocator, env: config.Environment, path: ?[]const u8, comptime unreadable: Error) Error!?[]u8 {
    const p = path orelse return null;
    return env.readFileFn(env.ctx, gpa, p) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.ReadFailed => unreadable,
    };
}

/// OpenSSL's hashed CRL file name: eight hex digits, ".r", a number.
fn isHashedCrlName(n: []const u8) bool {
    if (n.len < 11 or !std.mem.eql(u8, n[8..10], ".r")) return false;
    for (n[0..8]) |ch| if (!std.ascii.isHex(ch)) return false;
    for (n[10..]) |ch| if (!std.ascii.isDigit(ch)) return false;
    return true;
}

/// What tlsclient's verification hook checks: libpq's verify-full host
/// name, and the CRLs.
const PeerCheck = struct {
    host_check: bool,
    host: ?[]const u8,
    crls: []const []const u8,
    crl_check: bool,
    now_sec: i64,
    failure: ?Error = null,

    fn verify(ctx: ?*anyopaque, info: *const tlsclient.Client.ConnectionInfo) anyerror!void {
        const self: *PeerCheck = @ptrCast(@alignCast(ctx.?));
        self.check(info.peerCertificates(), info.verifiedChain()) catch |e| {
            self.failure = e;
            return e;
        };
    }

    fn check(self: *const PeerCheck, peer: []const []const u8, verified: []const []const u8) Error!void {
        if (self.crl_check) try checkCrls(self.crls, verified, self.now_sec);
        if (self.host_check) {
            const host = self.host orelse return error.ServerNameMismatch;
            if (peer.len == 0) return error.ServerNameMismatch;
            tlsname.verify(peer[0], host) catch return error.ServerNameMismatch;
        }
    }
};

/// Every certificate of the verified chain but the trust anchor must be
/// covered by a CRL of its issuer and not be on it.
fn checkCrls(crls: []const []const u8, chain: []const []const u8, now_sec: i64) Error!void {
    if (chain.len < 2) return;
    for (chain[0 .. chain.len - 1], chain[1..]) |cert, issuer| {
        const covered = for (crls) |crl| {
            const status = x509.crl.checkRevocation(crl, cert, issuer, .{ .now_sec = now_sec }) catch |e| switch (e) {
                // Another issuer's CRL.
                error.CrlIssuerMismatch => continue,
                else => return error.CrlInvalid,
            };
            switch (status) {
                .good => break true,
                .revoked => return error.CertificateRevoked,
            }
        } else false;
        if (!covered) return error.CrlMissing;
    }
}

/// libpq's keylog callback: each secret line appended to `sslkeylogfile`,
/// through `Environment.appendFileFn` (errors ignored, as libpq ignores them).
/// A writer with no buffer, so each write tlsclient makes goes out at once,
/// during the handshake and after it.
const KeyLogFile = struct {
    env_ctx: ?*anyopaque,
    append: *const fn (ctx: ?*anyopaque, path: []const u8, bytes: []const u8) void,
    path: []const u8,
    writer: Writer,

    fn drain(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const self: *KeyLogFile = @alignCast(@fieldParentPtr("writer", w));
        var total: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            self.append(self.env_ctx, self.path, d);
            total += d.len;
        }
        for (0..splat) |_| self.append(self.env_ctx, self.path, data[data.len - 1]);
        total += data[data.len - 1].len * splat;
        return total;
    }
};

/// Adds every CERTIFICATE block of `pem` to `bundle`; returns how many.
fn addPemCertificates(bundle: *Certificate.Bundle, gpa: Allocator, pem: []const u8, now_sec: i64) !usize {
    var it = keycodec.pem.Iterator.init(pem);
    var n: usize = 0;
    while (try it.next()) |block| {
        if (!std.mem.eql(u8, block.label, "CERTIFICATE")) continue;
        const bound = block.decodedLenBound();
        try bundle.bytes.ensureUnusedCapacity(gpa, bound);
        // std's bundle indexes its bytes with u32.
        const start = std.math.cast(u32, bundle.bytes.items.len) orelse return error.OutOfMemory;
        if (bundle.bytes.items.len + bound > std.math.maxInt(u32)) return error.OutOfMemory;
        const der = try block.decode(bundle.bytes.unusedCapacitySlice()[0..bound]);
        // std's parse indexes past a malformed certificate's end: only a
        // structurally sound one goes in (x509.safe), the rest is skipped.
        x509.safe.validateForStdParse(der) catch continue;
        bundle.bytes.items.len += der.len;
        const before = bundle.map.count();
        try bundle.parseCert(gpa, start, now_sec);
        if (bundle.map.count() > before) n += 1;
    }
    return n;
}

/// Connects to the first host that accepts, as libpq does.
pub fn connect(gpa: Allocator, io: std.Io, cfg: *const Config, diag: ?*Diagnostic) Error!*Conn {
    var d_local: Diagnostic = .{};
    const d = diag orelse &d_local;
    d.* = .{};
    // libpq: required and impossible (no provider, no credentials).
    if (cfg.gss_enc_mode == .require and !gssReady(cfg)) return error.GssEncryptionRequired;
    const timeout = cfg.connect_timeout;

    const c = try gpa.create(Conn);
    errdefer gpa.destroy(c);
    c.* = .{ .gpa = gpa, .io = io, .slab = try gpa.alloc(u8, slab_len) };
    errdefer gpa.free(c.slab);
    // The connection's own copy (for its cancel requests), taken first: a
    // failure after connecting would have to undo the connection with it.
    c.cfg = try cfg.clone(gpa);
    errdefer c.cfg.deinit();
    try c.setTracer(cfg.tracer);
    errdefer c.setTracer(null) catch unreachable;
    c.oauth_session = .{
        .gpa = gpa,
        .issuer = cfg.oauth_issuer,
        .client_id = cfg.oauth_client_id,
        .client_secret = cfg.oauth_client_secret,
        .ca_file = cfg.oauth_ca_file,
        .hook = cfg.oauth_token,
        .scope = if (cfg.oauth_scope) |sc| try gpa.dupe(u8, sc) else null,
    };
    defer {
        c.oauth_session.?.deinit();
        c.oauth_session = null;
    }
    // What a failed connect leaves in the query machine (a target check's
    // query) goes with it.
    errdefer c.m.deinit(gpa);

    var tls: Tls = .{};
    defer tls.deinit(gpa);

    const order = try gpa.alloc(usize, cfg.hosts.len);
    defer gpa.free(order);
    for (order, 0..) |*o, i| o.* = i;
    if (cfg.load_balance_hosts == .random) shuffle(io, usize, order);

    var last: Error = error.ConnectionFailed;
    // prefer-standby: a second pass over every host takes any server when
    // the first found no standby (libpq's SERVER_TYPE_PREFER_STANDBY_PASS2).
    var target = cfg.target_session_attrs;
    pass: while (true) {
        try onePass(c, cfg, &tls, order, target, timeout, d, &last) orelse {
            if (target == .prefer_standby and cfg.hosts.len > 0) {
                target = .any;
                continue :pass;
            }
            return last;
        };
        return c;
    }
}

/// What a host entry names, for the tracer: `host`, else `hostaddr`, else
/// "" (the default host).
fn hostName(h: Config.Host) []const u8 {
    return h.host orelse h.hostaddr orelse "";
}

/// `d.record`, and the tracer's `connect_end` (`started`: its
/// `connect_start` time, null for a host skipped before connecting).
fn recordAttempt(c: *Conn, cfg: *const Config, d: *Diagnostic, rec: Diagnostic.Attempt, started: ?i96) void {
    d.record(rec);
    const t = c.tracer orelse return;
    const dur: u64 = if (started) |s0| std.math.lossyCast(u64, std.Io.Clock.awake.now(c.io).toNanoseconds() - s0) else 0;
    t.event(t.ctx, .{ .connect_end = .{ .host = hostName(cfg.hosts[rec.host_index]), .attempt = rec, .duration_ns = dur } });
}

/// One pass over the hosts; null when none took the connection.
fn onePass(c: *Conn, cfg: *const Config, tls: *Tls, order: []const usize, target: config.TargetSessionAttrs, timeout: ?std.Io.Duration, d: *Diagnostic, last: *Error) Error!?void {
    const io = c.io;
    for (order) |hi| {
        d.host_index = hi;
        const h = cfg.hosts[hi];
        const port = switch (h.port) {
            .number => |n| n,
            .invalid => {
                recordAttempt(c, cfg, d, .{ .host_index = hi, .outcome = .failed, .err = error.InvalidPort }, null);
                return error.InvalidPort;
            },
            .out_of_range => {
                recordAttempt(c, cfg, d, .{ .host_index = hi, .outcome = .port_out_of_range }, null);
                continue;
            },
        };
        var addrs: AddressList = .{};
        addrs.resolve(io, h, port) catch |e| {
            // Not a failed lookup: no further host is tried.
            if (e == error.Canceled) return error.Canceled;
            recordAttempt(c, cfg, d, .{ .host_index = hi, .outcome = .lookup_failed }, null);
            continue;
        };
        if (cfg.load_balance_hosts == .random) shuffle(io, net.IpAddress, addrs.ip[0..addrs.len]);
        for (0..addrs.count()) |ai| {
            // connect_timeout bounds each address's whole attempt (every
            // reconnect for another encryption method, the target check
            // included); a timeout moves to the next address.
            const deadline: ?std.Io.Clock.Timestamp = if (timeout) |t| std.Io.Clock.Timestamp.fromNow(io, .{ .raw = t, .clock = .awake }) else null;
            const addr = addrs.get(ai);
            var rec: Diagnostic.Attempt = .{ .host_index = hi, .address = switch (addr) {
                .ip => |ip| .{ .ip = ip },
                .unix => .unix,
            }, .outcome = .connected };
            var started: ?i96 = null;
            if (c.tracer) |t| {
                started = std.Io.Clock.awake.now(io).toNanoseconds();
                t.event(t.ctx, .{ .connect_start = .{ .host_index = hi, .host = hostName(h), .port = port, .address = rec.address } });
            }
            // The attempt's own server error (the last one stays in `d`).
            const prev_sqlstate = d.sqlstate;
            d.sqlstate = null;
            var timed_out = false;
            const outcome = bounded(io, deadline, attempt, .{ c, cfg, tls, hi, addr, target, d, Purpose.startup }) catch |e| switch (e) {
                error.Timeout => blk: {
                    c.dropConnection();
                    c.freeSession();
                    timed_out = true;
                    break :blk Outcome.next_address;
                },
                // A single-threaded Io: unbounded, as before.
                error.ConcurrencyUnavailable => attempt(c, cfg, tls, hi, addr, target, d, .startup) catch |x| {
                    rec.sqlstate = d.sqlstate;
                    rec.outcome = .failed;
                    rec.err = x;
                    recordAttempt(c, cfg, d, rec, started);
                    return x;
                },
                else => |x| {
                    rec.sqlstate = d.sqlstate;
                    rec.outcome = .failed;
                    rec.err = x;
                    recordAttempt(c, cfg, d, rec, started);
                    return x;
                },
            };
            rec.sqlstate = d.sqlstate;
            if (d.sqlstate == null) d.sqlstate = prev_sqlstate;
            rec.outcome = switch (outcome) {
                .ready => .connected,
                .next_address => if (timed_out) .timed_out else .unreachable_address,
                .invalid_option => .invalid_option,
                .next_host => .starting_up,
                .wrong_server => .wrong_server,
                .rejected => .rejected,
            };
            recordAttempt(c, cfg, d, rec, started);
            switch (outcome) {
                .ready => return {},
                .next_address, .invalid_option => last.* = error.ConnectionFailed,
                .next_host => {
                    last.* = error.ServerError;
                    break;
                },
                .wrong_server => {
                    last.* = error.TargetSessionAttrsNotMet;
                    break;
                },
                .rejected => {
                    last.* = error.AfterConnectRejected;
                    break;
                },
            }
        }
    }
    return null;
}

/// A cancel request's target (`Conn.cancelToken`).
pub const CancelToken = struct {
    /// The host (in the same `Config`) the connection went to.
    host_index: usize,
    pid: i32,
    key_buf: [wire.max_cancel_key_len]u8 = undefined,
    key_len: usize,
    peer_ip: ?net.IpAddress,
    unix_buf: [net.UnixAddress.max_len + 1]u8 = undefined,
    unix_len: usize = 0,

    pub fn key(t: *const CancelToken) []const u8 {
        return t.key_buf[0..t.key_len];
    }

    fn address(t: *const CancelToken) Address {
        if (t.peer_ip) |ip| return .{ .ip = ip };
        return .{ .unix = t.unix_buf[0..t.unix_len] };
    }
};

/// PQcancelBlocking: asks the server to cancel what the connection the
/// token came from is running. A new connection to that host and address,
/// with the same encryption negotiation as `connect` (so a cancel goes over
/// TLS when the configuration says so) and `connect_timeout`; then the
/// CancelRequest, and the server's close as the answer. `cfg` must be the
/// one the connection was made with. Whether a query was
/// actually canceled shows on that connection (SQLSTATE 57014).
pub fn cancel(gpa: Allocator, io: std.Io, cfg: *const Config, token: *const CancelToken, diag: ?*Diagnostic) Error!void {
    var d_local: Diagnostic = .{};
    const d = diag orelse &d_local;
    d.* = .{ .host_index = token.host_index };
    if (token.host_index >= cfg.hosts.len) return error.InvalidCancelToken;
    // The token's fields are public: a hand-made one is checked, not trusted.
    if (token.key_len > token.key_buf.len or token.unix_len > token.unix_buf.len) return error.InvalidCancelToken;
    const timeout = cfg.connect_timeout;
    const c = try gpa.create(Conn);
    defer gpa.destroy(c);
    c.* = .{ .gpa = gpa, .io = io, .slab = try gpa.alloc(u8, slab_len) };
    defer {
        std.crypto.secureZero(u8, c.slab);
        gpa.free(c.slab);
    }
    defer {
        c.dropConnection();
        c.freeSession();
    }
    var tls: Tls = .{};
    defer tls.deinit(gpa);
    const deadline: ?std.Io.Clock.Timestamp = if (timeout) |t| std.Io.Clock.Timestamp.fromNow(io, .{ .raw = t, .clock = .awake }) else null;
    const args = .{ c, cfg, &tls, token.host_index, token.address(), config.TargetSessionAttrs.any, d, Purpose{ .cancel = token } };
    const outcome = bounded(io, deadline, attempt, args) catch |e| switch (e) {
        error.Timeout => return error.ConnectionFailed,
        error.ConcurrencyUnavailable => try @call(.auto, attempt, args),
        else => |x| return x,
    };
    if (outcome != .ready) return error.ConnectionFailed;
}

/// What `ping` found (PQping's PGPing).
pub const Ping = enum {
    /// The server is up and accepting connections: it let this side in, or
    /// asked it to authenticate, or refused it for any reason but starting
    /// up (a wrong password or an unknown database is still a running
    /// server).
    ok,
    /// The server answered that it is not accepting connections now
    /// (57P03: starting up, shutting down, in recovery without hot standby).
    reject,
    /// No server answered: no connection, or it closed without a word.
    no_response,
    /// The parameters were refused before any connection was tried.
    no_attempt,
};

/// PQping over a `Config`: try to connect as `connect` does, close at
/// once, and say what that tells about the server — libpq's reading
/// (pg_isready's): success or an authentication request is `ok`, a server
/// error is `ok` except 57P03 (`reject`), no server error at all is
/// `no_response`. No credentials are needed for an `ok`: a server that
/// asks for a password the configuration lacks is up.
pub fn ping(gpa: Allocator, io: std.Io, cfg: *const Config) Ping {
    var d: Diagnostic = .{};
    const c = connect(gpa, io, cfg, &d) catch |e| return pingVerdict(e, &d);
    c.close();
    return .ok;
}

/// PQping over a connection string (PQpingParams: `Config.fromParams`
/// first): a string that does not parse is `no_attempt`.
pub fn pingConninfo(gpa: Allocator, io: std.Io, text: []const u8, env: config.Environment) Ping {
    var cfg = Config.fromConninfo(gpa, text, env, null) catch return .no_attempt;
    defer cfg.deinit();
    return ping(gpa, io, &cfg);
}

fn pingVerdict(e: Error, d: *const Diagnostic) Ping {
    if (e == error.OutOfMemory) return .no_attempt;
    if (d.auth_requested) return .ok;
    const st = d.sqlstate orelse return .no_response;
    return if (std.mem.eql(u8, &st, "57P03")) .reject else .ok;
}

/// The CancelRequest, then libpq's PQcancelPoll: the server's close is the
/// answer; any byte instead is an unexpected response.
fn sendCancel(c: *Conn, t: *const CancelToken) Error!void {
    const w = c.writer();
    wire.writeCancelRequest(w, t.pid, t.key()) catch return fail(c, error.ConnectionLost);
    c.flush() catch return fail(c, error.ConnectionLost);
    const rd = c.reader();
    _ = rd.takeByte() catch |e| switch (e) {
        error.EndOfStream => return,
        error.ReadFailed => {
            // A TLS close without close_notify is the server's normal
            // answer here (libpq takes the SSL EOF as success).
            if (c.tls) |*tc| if (tc.read_err != null and tc.read_err.? == error.TlsConnectionTruncated) return;
            return fail(c, error.ConnectionLost);
        },
    };
    return fail(c, error.UnexpectedCancelResponse);
}

const Address = union(enum) {
    ip: net.IpAddress,
    unix: []const u8,
};

const AddressList = struct {
    ip: [32]net.IpAddress = undefined,
    len: usize = 0,
    unix_buf: [net.UnixAddress.max_len + 1]u8 = undefined,
    unix_len: ?usize = null,

    fn count(l: *const AddressList) usize {
        return if (l.unix_len != null) 1 else l.len;
    }

    fn get(l: *const AddressList, i: usize) Address {
        if (l.unix_len) |n| return .{ .unix = l.unix_buf[0..n] };
        return .{ .ip = l.ip[i] };
    }

    fn resolve(l: *AddressList, io: std.Io, h: Config.Host, port: u16) !void {
        switch (h.kind()) {
            .unix_socket => {
                // libpq: "<dir>/.s.PGSQL.<port>", shorter than sun_path; a
                // leading '@' is the abstract namespace.
                const p = std.fmt.bufPrint(&l.unix_buf, "{s}/.s.PGSQL.{d}", .{ h.host.?, port }) catch return error.PathTooLong;
                if (p.len >= net.UnixAddress.max_len) return error.PathTooLong;
                if (p[0] == '@') l.unix_buf[0] = 0;
                l.unix_len = p.len;
            },
            .address => {
                l.ip[0] = try net.IpAddress.parse(h.hostaddr.?, port);
                l.len = 1;
            },
            .name => {
                const name = h.name();
                // An address literal needs no lookup.
                if (net.IpAddress.parse(name, port)) |ip| {
                    l.ip[0] = ip;
                    l.len = 1;
                    return;
                } else |_| {}
                const hn = try net.HostName.init(name);
                // std's hosts-file reader queues one result per matching line,
                // uncapped, and nothing drains the queue while lookup runs.
                var buf: [256]net.HostName.LookupResult = undefined;
                var q: std.Io.Queue(net.HostName.LookupResult) = .init(&buf);
                // std blocks a lookup on a full queue: drain it while the
                // lookup runs on a task of its own (on an Io that cannot run
                // one, inline, as far as the buffer holds).
                var task = io.concurrent(net.HostName.lookup, .{ hn, io, &q, .{ .port = port } }) catch null;
                defer if (task) |*t| t.cancel(io) catch {};
                if (task == null) try hn.lookup(io, &q, .{ .port = port });
                while (q.getOne(io)) |res| switch (res) {
                    .address => |a| if (l.len < l.ip.len) {
                        l.ip[l.len] = a;
                        l.len += 1;
                    },
                    .canonical_name => {},
                } else |err| switch (err) {
                    error.Closed => {},
                    error.Canceled => return error.Canceled,
                }
                if (task) |t0| {
                    // Awaited through a copy: clearing `task` first would
                    // leave the defer nothing to cancel, and awaiting the
                    // cleared payload would leak the future (a mutation-run
                    // finding).
                    var t = t0;
                    task = null;
                    try t.await(io);
                }
                if (l.len == 0) return error.NoAddressReturned;
            },
        }
    }
};

const Outcome = enum { ready, next_address, next_host, wrong_server, rejected, invalid_option };

/// One address: the encryption methods in libpq's order, reconnecting where
/// libpq does.
/// What an attempt opens the connection for.
const Purpose = union(enum) {
    startup,
    /// Send this CancelRequest, then wait for the server to close.
    cancel: *const CancelToken,
};

/// A GSS provider with credentials at hand (libpq's pg_GSS_have_cred_cache).
fn gssReady(cfg: *const Config) bool {
    const p = cfg.gss orelse return false;
    return p.has_credentials(p.ctx);
}

fn attempt(c: *Conn, cfg: *const Config, tls: *Tls, hi: usize, addr: Address, target: config.TargetSessionAttrs, d: *Diagnostic, purpose: Purpose) Error!Outcome {
    // libpq: "GSSAPI encryption required but it is not supported over a
    // local socket".
    if (addr == .unix and cfg.gss_enc_mode == .require) return error.GssEncryptionRequired;
    var methods = Methods.init(cfg.tls.mode, addr == .unix, cfg.gss_enc_mode, gssReady(cfg));
    var method = methods.next() orelse return error.GssEncryptionRequired;
    // libpq reads the keepalive options when it makes a TCP socket.
    if (addr == .ip and !cfg.keepalives.valid()) return .invalid_option;
    var oauth_retried = false;
    connection: while (true) {
        const transport = c.dial(cfg, cfg.hosts[hi].host, addr) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            error.ConnectFailed => return .next_address,
        };
        c.attach(transport);
        // libpq checks the server process's user right after connecting.
        if (addr == .unix) if (cfg.require_peer) |want| checkPeer(c, cfg, want, d) catch |e| return fail(c, e);
        // A direct TLS handshake has nothing to negotiate on the old socket.
        negotiate: while (true) {
            if (method == .gss) {
                switch (try gssRequest(c)) {
                    .accepted => gssEstablish(c, cfg, hi) catch |e| switch (e) {
                        error.OutOfMemory, error.Canceled => return fail(c, e),
                        else => {
                            // A failed exchange: the next method, on a new connection.
                            methods.failed.insert(.gss);
                            c.dropConnection();
                            method = methods.next() orelse return e;
                            continue :connection;
                        },
                    },
                    // 'N': the next method on this connection.
                    .refused => {
                        methods.failed.insert(.gss);
                        method = methods.next() orelse return fail(c, error.GssEncryptionRequired);
                        continue :negotiate;
                    },
                    // 'E' (an older server): the next method, reconnecting.
                    .error_response => {
                        methods.failed.insert(.gss);
                        c.dropConnection();
                        method = methods.next() orelse return error.GssEncryptionRequired;
                        continue :connection;
                    },
                }
                break :negotiate;
            }
            if (method == .ssl) {
                if (cfg.tls.negotiation == .postgres) {
                    switch (try sslRequest(c)) {
                        .accepted => {},
                        .refused => {
                            methods.failed.insert(.ssl);
                            method = methods.next() orelse return fail(c, error.SslNotSupported);
                            continue :negotiate;
                        },
                    }
                }
                handshake(c, cfg, tls, hi) catch |e| switch (e) {
                    error.OutOfMemory, error.Canceled, error.RandomUnavailable, error.TlsVersionUnsupported => return fail(c, e),
                    else => {
                        methods.failed.insert(.ssl);
                        c.dropConnection();
                        method = methods.next() orelse return e;
                        continue :connection;
                    },
                };
            }
            break :negotiate;
        }
        if (purpose == .cancel) {
            try sendCancel(c, purpose.cancel);
            return .ready;
        }
        switch (try runStartup(c, cfg, hi, d)) {
            .ready => {
                c.max_message_len = cfg.max_message_len;
                c.m.settings = .{
                    .verbosity = cfg.verbosity,
                    .show_context = cfg.show_context,
                    .display = .{
                        // libpq starts at SQL_ASCII until the server says
                        // otherwise (a real server always does).
                        .encoding = message.encodingOf(c.parameter("client_encoding") orelse "SQL_ASCII"),
                        .wide = cfg.wide_char,
                    },
                };
                // A failed check (the connection lost, a reply out of
                // protocol, the timeout) closes like any failed attempt.
                const fits = checkTarget(c, target) catch |e| return fail(c, e);
                if (!fits) {
                    // libpq closes politely and tries the next host (not
                    // the next address of this one).
                    c.terminate();
                    c.dropConnection();
                    c.freeSession();
                    return .wrong_server;
                }
                c.host_index = hi;
                c.rememberAddress(addr);
                c.notice_handler = cfg.notice_handler;
                c.notification_handler = cfg.notification_handler;
                c.max_pending_notifications = @max(cfg.max_pending_notifications, 1);
                if (cfg.after_connect) |ac| ac.run(ac.ctx, c) catch {
                    // Rejected: closed politely, the next host tried.
                    c.releaseHeld();
                    if (c.last_error) |*e| e.deinit();
                    c.last_error = null;
                    c.cursor_open = false;
                    c.terminate();
                    c.dropConnection();
                    c.freeSession();
                    return .rejected;
                };
                return .ready;
            },
            .cannot_connect_now => {
                c.dropConnection();
                c.freeSession();
                return .next_host;
            },
            // The same address again, now with the token (once: the next
            // connection presents it, no more discovery).
            .oauth_retry => {
                if (oauth_retried) return error.OAuthNoToken;
                oauth_retried = true;
                continue :connection;
            },
            .refused => {
                methods.failed.insert(method);
                c.dropConnection();
                c.freeSession();
                method = methods.next() orelse return error.ServerError;
                continue :connection;
            },
        }
    }
}

/// `requirepeer` on a Unix socket: the user the server process runs as
/// (SO_PEERCRED's user ID, named by the password database read through
/// `Config.env`, libpq's getpwuid_r) must be `want`.
fn checkPeer(c: *Conn, cfg: *const Config, want: []const u8, d: *Diagnostic) Error!void {
    if (cfg.dial != null) return error.RequirePeerUnsupported;
    const uid = peerUid(c.sock.stream) catch |e| {
        if (e == error.RequirePeerUnsupported) d.setText("requirepeer parameter is not supported on this platform", .{});
        if (e == error.PeerCredentialsUnavailable) d.setText("could not get peer credentials", .{});
        return e;
    };
    const passwd = (cfg.env.readFileFn(cfg.env.ctx, c.gpa, "/etc/passwd") catch null) orelse {
        d.setText("could not look up local user ID {d}", .{uid});
        return error.PeerUserLookupFailed;
    };
    defer c.gpa.free(passwd);
    const name = userName(passwd, uid) orelse {
        d.setText("local user with ID {d} does not exist", .{uid});
        return error.PeerUserUnknown;
    };
    if (!std.mem.eql(u8, name, want)) {
        d.setText("requirepeer specifies \"{s}\", but actual peer user name is \"{s}\"", .{ want, name });
        return error.RequirePeerMismatch;
    }
}

/// The user ID of the process at the other end of a Unix socket.
fn peerUid(stream: net.Stream) error{ RequirePeerUnsupported, PeerCredentialsUnavailable }!u32 {
    if (comptime @import("builtin").os.tag != .linux) return error.RequirePeerUnsupported;
    const linux = std.os.linux;
    // struct ucred.
    var cred: extern struct { pid: i32, uid: u32, gid: u32 } = undefined;
    var len: linux.socklen_t = @sizeOf(@TypeOf(cred));
    const rc = linux.getsockopt(stream.socket.handle, linux.SOL.SOCKET, linux.SO.PEERCRED, @ptrCast(&cred), &len);
    if (linux.errno(rc) != .SUCCESS or len != @sizeOf(@TypeOf(cred))) return error.PeerCredentialsUnavailable;
    return cred.uid;
}

/// The name of user `uid` in a password database (`/etc/passwd`'s
/// `name:password:uid:…` lines); the first match, as getpwuid's file
/// source returns it.
fn userName(passwd: []const u8, uid: u32) ?[]const u8 {
    var lines = std.mem.splitScalar(u8, passwd, '\n');
    while (lines.next()) |line| {
        var fields = std.mem.splitScalar(u8, line, ':');
        const name = fields.next() orelse continue;
        _ = fields.next() orelse continue;
        const id = fields.next() orelse continue;
        if (name.len == 0 or name[0] == '#' or name[0] == '+' or name[0] == '-') continue;
        const n = std.fmt.parseInt(u32, id, 10) catch continue;
        if (n == uid) return name;
    }
    return null;
}

fn nonEmptyOr(v: ?[]const u8, other: []const u8) []const u8 {
    const x = v orelse return other;
    return if (x.len == 0) other else x;
}

fn fail(c: *Conn, e: Error) Error {
    c.dropConnection();
    c.freeSession();
    return e;
}

/// SSLRequest and its one-byte answer.
fn sslRequest(c: *Conn) Error!enum { accepted, refused } {
    const w = c.transport.?.writer;
    wire.writeSslRequest(w) catch return fail(c, error.ConnectionLost);
    w.flush() catch return fail(c, error.ConnectionLost);
    if (c.tracer) |t| t.event(t.ctx, .{ .message = .{ .direction = .frontend, .tag = null, .payload = "\x04\xd2\x16\x2f" } });
    const rd = c.transport.?.reader;
    const answer = rd.takeByte() catch return fail(c, error.ConnectionLost);
    if (c.tracer) |t| t.event(t.ctx, .{ .char_response = .{ .kind = "SSLResponse", .byte = answer } });
    switch (answer) {
        'S' => {
            // Whatever is buffered already came before the handshake, in
            // the clear: a man in the middle's (CVE-2021-23222).
            if (rd.bufferedLen() != 0) return fail(c, error.UnencryptedDataAfterSslResponse);
            return .accepted;
        },
        'N' => {
            if (rd.bufferedLen() != 0) return fail(c, error.ProtocolViolation);
            return .refused;
        },
        // Not read: the server is not authenticated (CVE-2024-10977).
        'E' => return fail(c, error.SslErrorResponse),
        else => return fail(c, error.SslInvalidResponse),
    }
}

/// GSSENCRequest and its one-byte answer.
fn gssRequest(c: *Conn) Error!enum { accepted, refused, error_response } {
    const w = c.transport.?.writer;
    wire.writeGssEncRequest(w) catch return fail(c, error.ConnectionLost);
    w.flush() catch return fail(c, error.ConnectionLost);
    if (c.tracer) |t| t.event(t.ctx, .{ .message = .{ .direction = .frontend, .tag = null, .payload = "\x04\xd2\x16\x30" } });
    const rd = c.transport.?.reader;
    const answer = rd.takeByte() catch return fail(c, error.ConnectionLost);
    if (c.tracer) |t| t.event(t.ctx, .{ .char_response = .{ .kind = "GSSENCResponse", .byte = answer } });
    switch (answer) {
        'G' => {
            // Bytes before the exchange came in the clear (CVE-2021-23222).
            if (rd.bufferedLen() != 0) return fail(c, error.UnencryptedDataAfterGssResponse);
            return .accepted;
        },
        'N' => {
            if (rd.bufferedLen() != 0) return fail(c, error.ProtocolViolation);
            return .refused;
        },
        // Not read: the server is not authenticated.
        'E' => return .error_response,
        else => return fail(c, error.GssInvalidResponse),
    }
}

/// The GSS context over the connection, then its wrapped stream in place.
fn gssEstablish(c: *Conn, cfg: *const Config, hi: usize) Error!void {
    const p = cfg.gss.?;
    var buf: [512]u8 = undefined;
    const h = cfg.hosts[hi];
    const host = nonEmptyOr(h.host, nonEmptyOr(h.hostaddr, "localhost"));
    const ctx = try p.start(p.ctx, c.gpa, .{
        .service_host = gss.targetName(&buf, cfg.krb_service_name, host) catch return error.GssTargetTooLong,
        .delegate = cfg.gss_delegation,
        .encryption = true,
    });
    gssenc.handshake(c.gpa, ctx, c.transport.?.reader, c.transport.?.writer) catch |e| {
        ctx.deinit();
        return switch (e) {
            error.OutOfMemory => error.OutOfMemory,
            error.GssFailed => error.GssFailed,
            error.ConnectionLost => error.ConnectionLost,
            error.GssHandshakeRefused => error.GssHandshakeRefused,
            error.GssPacketTooLarge => error.ProtocolViolation,
        };
    };
    const tls_r, const tls_w, _ = c.tlsBuffers();
    c.gss_stream = @as(gssenc.Stream, undefined); // a non-null optional with its payload to be initialized; a bare `undefined` leaves the null flag undefined too
    c.gss_stream.?.init(c.gpa, ctx, c.transport.?.reader, c.transport.?.writer, tls_r, tls_w);
}

/// Answers a CertificateRequest with the loaded client certificate, and
/// notes that one came (libpq's `cert_cb`).
const ClientCert = struct {
    pair: ?*const tlsclient.ClientKeyPair,
    requested: bool = false,

    fn select(ctx: ?*anyopaque, _: *const tlsclient.Client.CertificateRequestInfo) ?tlsclient.Client.ClientAuth {
        const self: *ClientCert = @ptrCast(@alignCast(ctx.?));
        self.requested = true;
        return if (self.pair) |p| p.clientAuth() else null;
    }
};

/// libpq's SNI rule: no SNI for a host of only digits and dots, or with a colon.
fn sniName(cfg: *const Config, host: ?[]const u8) []const u8 {
    if (!cfg.tls.sni) return "";
    const h = host orelse return "";
    if (h.len == 0) return "";
    if (std.mem.indexOfScalar(u8, h, ':') != null) return "";
    for (h) |ch| if (!(std.ascii.isDigit(ch) or ch == '.')) return h;
    return "";
}

fn handshake(c: *Conn, cfg: *const Config, tls: *Tls, hi: usize) Error!void {
    const io = c.io;
    tls.load(c.gpa, io, cfg);
    if (tls.load_error) |e| return e;
    const host = cfg.hosts[hi].host;
    var min = cfg.tls.min_version orelse .tls_1_2;
    var max = cfg.tls.max_version orelse .tls_1_3;
    if (@backingInt(max) < @backingInt(std.crypto.tls.ProtocolVersion.tls_1_2)) return error.TlsVersionUnsupported;
    if (@backingInt(min) < @backingInt(std.crypto.tls.ProtocolVersion.tls_1_2)) min = .tls_1_2;
    if (@backingInt(max) > @backingInt(std.crypto.tls.ProtocolVersion.tls_1_3)) max = .tls_1_3;

    var entropy: [tlsclient.Client.Options.entropy_len]u8 = undefined;
    defer std.crypto.secureZero(u8, &entropy);
    io.randomSecure(&entropy) catch return error.RandomUnavailable;
    const tls_r, const tls_w, const info_buf = c.tlsBuffers();
    c.tls_info = .init(info_buf);
    const now = std.Io.Clock.real.now(io);
    var check: PeerCheck = .{
        .host_check = cfg.tls.mode == .verify_full,
        .host = host,
        .crls = tls.crl_list,
        .crl_check = tls.crl_check,
        .now_sec = now.toSeconds(),
    };
    var client: ClientCert = .{ .pair = tls.client_ref };
    defer {
        c.cert_requested = client.requested;
        c.cert_sent = client.requested and client.pair != null;
    }
    const log_writer: ?*Writer = cfg.tls.key_log orelse if (cfg.tls.key_log_file) |path| blk: {
        const append = cfg.env.appendFileFn orelse break :blk null;
        c.key_log_file = .{ .env_ctx = cfg.env.ctx, .append = append, .path = path, .writer = .{ .vtable = &.{ .drain = KeyLogFile.drain }, .buffer = &.{} } };
        break :blk &c.key_log_file.writer;
    } else null;
    const key_log: ?*tlsclient.Client.SslKeyLog = if (log_writer) |lw| blk: {
        c.key_log = .{ .client_key_seq = 0, .server_key_seq = 0, .client_random = undefined, .writer = lw };
        break :blk &c.key_log;
    } else null;
    c.tls = @as(tlsclient.Client, undefined);
    tlsclient.Client.initInto(&c.tls.?, c.transport.?.reader, c.transport.?.writer, .{
        .host = .no_verification,
        .server_name = sniName(cfg, host),
        .ca = if (tls.have_root) .{ .bundle = .{ .gpa = c.gpa, .io = io, .lock = &tls.lock, .bundle = tls.roots } } else .no_verification,
        .read_buffer = tls_r,
        .write_buffer = tls_w,
        .entropy = &entropy,
        .realtime_now = now,
        .alpn_protocols = &.{alpn_protocol},
        .min_version = min,
        .max_version = max,
        .connection_info = &c.tls_info,
        .verify_connection = if (check.host_check or check.crl_check) .{ .context = &check, .verify = PeerCheck.verify } else null,
        .client_auth_select = .{ .context = &client, .select = ClientCert.select },
        .ssl_key_log = key_log,
    }) catch |e| {
        c.tls = null;
        return switch (e) {
            error.Canceled => error.Canceled,
            error.TlsConnectionRejected => check.failure orelse error.ServerNameMismatch,
            error.TlsCertificateNotVerified, error.CertificateIssuerMismatch, error.CertificateExpired, error.CertificateNotYetValid, error.CertificateSignatureInvalid => error.ServerCertificateInvalid,
            else => error.TlsHandshakeFailed,
        };
    };
    if (cfg.tls.negotiation == .direct and c.tls.?.alpn_protocol == null) {
        c.tls = null;
        return error.DirectSslWithoutAlpn;
    }
    const certs = c.tls_info.peerCertificates();
    if (certs.len > 0) c.peer_certificate = try c.gpa.dupe(u8, certs[0]);
}

/// libpq's CONNECTION_CHECK_TARGET: whether this server is the kind
/// `target_session_attrs` asks for. From ParameterStatus when the server
/// reported `default_transaction_read_only` and `in_hot_standby` (14+), else
/// by asking (`SHOW transaction_read_only`, `pg_is_in_recovery()`). A query
/// that does not answer with one row rejects the server; a failed connection
/// fails the connect.
fn checkTarget(c: *Conn, target: config.TargetSessionAttrs) Error!bool {
    switch (target) {
        .any => return true,
        .read_write, .read_only => {
            var ro = boolParameter(c, "default_transaction_read_only");
            var hs = boolParameter(c, "in_hot_standby");
            if (ro == null or hs == null) {
                // "on" proves one of the two; for the test, both.
                const on = (try askOne(c, "SHOW transaction_read_only", "on")) orelse return false;
                ro = on;
                hs = on;
            }
            const read_only = ro.? or hs.?;
            return if (target == .read_write) !read_only else read_only;
        },
        .primary, .standby, .prefer_standby => {
            const hs = boolParameter(c, "in_hot_standby") orelse
                (try askOne(c, "SELECT pg_catalog.pg_is_in_recovery()", "t")) orelse return false;
            return if (target == .primary) !hs else hs;
        },
    }
}

/// A ParameterStatus as libpq reads these two: "on" is yes, anything else no.
fn boolParameter(c: *const Conn, name: []const u8) ?bool {
    const v = c.parameter(name) orelse return null;
    return std.mem.eql(u8, v, "on");
}

/// One query that must answer one row; whether its value starts with
/// `yes`, null when it did not answer so.
fn askOne(c: *Conn, sql: []const u8, yes: []const u8) Error!?bool {
    var res = libpq.exec(c, sql) catch |e| return switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        else => error.ConnectionLost,
    };
    defer res.deinit();
    if (c.broken) return error.ConnectionLost;
    if (res.status != .tuples_ok or res.ntuples != 1 or res.fields.len == 0) return null;
    const v = res.value(0, 0) orelse return false;
    return std.mem.startsWith(u8, v, yes);
}

const StartupOutcome = enum { ready, refused, cannot_connect_now, oauth_retry };

fn runStartup(c: *Conn, cfg: *const Config, hi: usize, d: *Diagnostic) Error!StartupOutcome {
    var arena: std.heap.ArenaAllocator = .init(c.gpa);
    defer arena.deinit();
    const params = try startupParams(arena.allocator(), cfg);
    // tls-server-end-point, for SCRAM-SHA-256-PLUS.
    var cbind_buf: [scram.max_cbind_len]u8 = undefined;
    const cbind: ?[]const u8 = if (c.peer_certificate) |cert| scram.tlsServerEndPoint(cert, &cbind_buf) catch null else null;
    // A password asked for this attempt is wiped and freed with it.
    const asked: ?[]u8 = if (cfg.credentials) |cr| cr.password(cr.ctx, c.gpa, .{
        .host_index = hi,
        .host = cfg.hosts[hi],
        .user = cfg.user,
        .database = cfg.database,
    }) catch |e| return fail(c, switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.CredentialsUnavailable => error.CredentialsUnavailable,
    }) else null;
    defer if (asked) |p| {
        std.crypto.secureZero(u8, p);
        c.gpa.free(p);
    };
    const password = asked orelse cfg.passwordFor(hi);
    // GSS's target: `<krbsrvname>@<host>`, the host as libpq's PQhost names it.
    var gss_buf: [512]u8 = undefined;
    const h = cfg.hosts[hi];
    const gss_host = nonEmptyOr(h.host, nonEmptyOr(h.hostaddr, "localhost"));
    const gss_target: gss.Target = .{
        .service_host = gss.targetName(&gss_buf, cfg.krb_service_name, gss_host) catch return fail(c, error.GssTargetTooLong),
        .delegate = cfg.gss_delegation,
    };
    var s = startup.Startup.init(c.gpa, .{
        .params = params,
        .max_protocol = cfg.max_protocol,
        .min_protocol = cfg.min_protocol,
        // libpq sends no empty password: it reports that none was supplied.
        .password = if (password.len == 0) null else password,
        .ssl_in_use = c.tls != null,
        .channel_binding_data = cbind,
        .allowed = cfg.allowed_auth,
        .channel_binding = switch (cfg.channel_binding) {
            .disable => .disable,
            .prefer => .prefer,
            .require => .require,
        },
        .io = c.io,
        .scram_limits = cfg.scram_limits,
        .scram_client_key = if (cfg.scram_client_key) |*k| k else null,
        .scram_server_key = if (cfg.scram_server_key) |*k| k else null,
        .oauth = if (c.oauth_session) |*o| o else null,
        .gss = cfg.gss,
        .gss_target = gss_target,
        .gss_enc = c.gss_stream != null,
    });
    defer s.deinit();
    const w = c.writer();
    if (c.trace_tee) |tee| tee.untagged_next = true;
    s.begin(w) catch |e| return fail(c, e);
    c.flush() catch return fail(c, error.ConnectionLost);
    var cert_checked = false;
    // Bounded in time as well as in size: a server that never finishes
    // startup (endless notices or parameters) is cut off.
    var messages: usize = 0;
    while (true) {
        messages += 1;
        if (messages > max_startup_messages) return fail(c, error.ProtocolViolation);
        const msg = readMessage(c.reader(), s.auth_ok, c.tracer) catch |e| return fail(c, e);
        if (msg == .authentication) d.auth_requested = true;
        const ev = s.handle(msg, w) catch |e| {
            // OAuth: the \x01 answer to the server's error result goes out
            // before the connection closes, as libpq sends it.
            if (s.oauth_step != .none) c.flush() catch {};
            // A token for the second connection (libpq's oauth_want_retry).
            if (e == error.OAuthRetry) {
                c.dropConnection();
                c.freeSession();
                return .oauth_retry;
            }
            if (e == error.ServerError) {
                const se = s.serverError().?;
                d.setServerError(se);
                if (!s.auth_ok) {
                    if (std.mem.eql(u8, se.code, "57P03")) return .cannot_connect_now;
                    return .refused;
                }
            }
            return fail(c, e);
        };
        // libpq checks sslcertmode=require on AuthenticationOk.
        if (s.auth_ok and !cert_checked) {
            cert_checked = true;
            if (cfg.tls.cert_mode == .require) {
                if (!c.cert_requested) return fail(c, error.ServerDidNotRequestCertificate);
                if (!c.cert_sent) return fail(c, error.ClientCertificateNotSent);
            }
        }
        c.flush() catch return fail(c, error.ConnectionLost);
        switch (ev) {
            .more, .notice => {},
            .ready => break,
        }
    }
    c.protocol = s.protocol;
    c.backend_pid = s.backend_pid;
    c.used_password = s.used_password;
    c.used_gss = s.method == .gss or s.method == .sspi or c.gss_stream != null;
    c.cancel_key_len = s.cancel_key_len;
    @memcpy(c.cancel_key_buf[0..s.cancel_key_len], s.cancelKey());
    c.m.transaction_status = s.transaction_status;
    c.auth_method = s.method;
    c.parameters = s.parameters;
    s.parameters = .empty;
    return .ready;
}

/// libpq's limit for a message whose type is not a long one, length field
/// included (fe-protocol3.c, `pqParseInput3`/`pqGetErrorNotice3` callers).
const max_short_message: u32 = 30000;

/// libpq 19.0's VALID_LONG_MESSAGE_TYPE: the backend messages that may exceed
/// `max_short_message` — RowDescription, DataRow, CopyData, FunctionCallResponse,
/// ErrorResponse, NoticeResponse, NotificationResponse, ParameterDescription
/// (probed live, `pgoracle longtypes`, 2026-12-04).
fn longMessageType(tag: u8) bool {
    return switch (tag) {
        'T', 'D', 'd', 'V', 'E', 'N', 'A', 't' => true,
        else => false,
    };
}

fn readMessage(rd: *Reader, authenticated: bool, tracer: ?trace.Tracer) Error!wire.Backend {
    const h = rd.takeArray(frame.header_len) catch return error.ConnectionLost;
    const hdr = frame.parseHeader(h) catch return error.ProtocolViolation;
    const limit: u32 = if (authenticated) max_startup_message else switch (hdr.tag) {
        'E' => max_error_message,
        else => max_auth_message,
    };
    if (hdr.payload_len > limit - 4) return error.ProtocolViolation;
    if (authenticated and hdr.payload_len + 4 > max_short_message and !longMessageType(hdr.tag)) return error.ProtocolViolation;
    const payload = rd.take(hdr.payload_len) catch return error.ConnectionLost;
    if (tracer) |t| t.event(t.ctx, .{ .message = .{ .direction = .backend, .tag = hdr.tag, .payload = payload } });
    return wire.decode(.{ .tag = hdr.tag, .payload = payload }) catch error.ProtocolViolation;
}

/// The startup parameters, as libpq builds its startup packet: user,
/// database, replication, options, application_name (else the fallback),
/// client_encoding, then PGDATESTYLE / PGTZ / PGGEQO unless "default".
fn startupParams(a: Allocator, cfg: *const Config) Allocator.Error![]wire.StartupParam {
    var list: std.ArrayList(wire.StartupParam) = .empty;
    if (cfg.user.len > 0) try list.append(a, .{ .name = "user", .value = cfg.user });
    const fixed = [_]struct { []const u8, ?[]const u8 }{
        .{ "database", cfg.database },
        .{ "replication", cfg.replication },
        .{ "options", cfg.options },
        .{ "application_name", cfg.application_name },
        .{ "client_encoding", cfg.client_encoding },
    };
    for (fixed) |f| if (nonEmpty(f[1])) |v| try list.append(a, .{ .name = f[0], .value = v });
    try list.appendSlice(a, cfg.startup_params);
    return list.toOwnedSlice(a);
}

/// A caller's wait, at most a year: the deadline is now plus the wait, which
/// must not overflow.
fn clampWait(d: std.Io.Duration) std.Io.Duration {
    const year: std.Io.Duration = .fromSeconds(366 * 24 * 3600);
    return if (d.nanoseconds > year.nanoseconds) year else d;
}

/// TCP_NODELAY on a TCP connection, as libpq sets it on every one: without
/// it a message written in more than one segment (a TLS record after
/// another, a pipeline's tail) waits for the server's delayed ACK, ~40 ms
/// on Linux. A failure fails the address, as in libpq. std has no portable
/// call for it; on Windows (no `setsockopt` in std) the socket keeps Nagle.
fn noDelay(stream: net.Stream) error{NoDelayRefused}!void {
    if (comptime has_sockopts) {
        if (!setIntOption(stream.socket.handle, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, 1)) return error.NoDelayRefused;
    }
}

/// Systems where this module sets socket options (std has `setsockopt` and
/// the TCP constants there); elsewhere (Windows, WASI, freestanding) none
/// are set.
const has_sockopts = switch (@import("builtin").os.tag) {
    .linux, .macos, .ios, .freebsd, .netbsd, .openbsd, .dragonfly => true,
    else => false,
};

/// One integer socket option through the system call itself: std's
/// `posix.setsockopt` treats EINVAL as unreachable, and Linux answers a
/// keepalive time of 0 with it (libpq then fails the address).
fn setIntOption(fd: std.posix.socket_t, level: i32, name: u32, v: i32) bool {
    const val: c_int = v;
    const rc = std.posix.system.setsockopt(fd, level, name, std.mem.asBytes(&val), @sizeOf(c_int));
    return std.posix.errno(rc) == .SUCCESS;
}

/// libpq's keepalive options on a TCP socket (`Config.keepalives`, already
/// checked valid): SO_KEEPALIVE unless off, then idle, interval, count
/// and TCP_USER_TIMEOUT where given, a negative value as 0. A failure
/// fails the address, as in libpq. Not on Windows (no `setsockopt` in
/// std), and an option the system does not have is skipped.
fn keepalive(stream: net.Stream, k: Config.Keepalives) error{KeepaliveRefused}!void {
    if (comptime has_sockopts) {
        if (!k.on()) return;
        const posix = std.posix;
        const fd = stream.socket.handle;
        const set = struct {
            fn opt(h: posix.socket_t, level: i32, name: u32, v: i32) error{KeepaliveRefused}!void {
                if (!setIntOption(h, level, name, v)) return error.KeepaliveRefused;
            }
            fn int(o: Config.IntOption) ?i32 {
                return switch (o) {
                    .value => |v| @max(v, 0),
                    else => null,
                };
            }
        };
        try set.opt(fd, posix.SOL.SOCKET, posix.SO.KEEPALIVE, 1);
        const TCP = posix.TCP;
        const tcp: i32 = posix.IPPROTO.TCP;
        if (set.int(k.idle)) |v| {
            if (@hasDecl(TCP, "KEEPIDLE")) try set.opt(fd, tcp, TCP.KEEPIDLE, v) else if (@hasDecl(TCP, "KEEPALIVE")) try set.opt(fd, tcp, TCP.KEEPALIVE, v);
        }
        if (set.int(k.interval)) |v| if (@hasDecl(TCP, "KEEPINTVL")) try set.opt(fd, tcp, TCP.KEEPINTVL, v);
        if (set.int(k.count)) |v| if (@hasDecl(TCP, "KEEPCNT")) try set.opt(fd, tcp, TCP.KEEPCNT, v);
        if (set.int(k.user_timeout)) |v| if (@hasDecl(TCP, "USER_TIMEOUT")) try set.opt(fd, tcp, TCP.USER_TIMEOUT, v);
    }
}

fn shuffle(io: std.Io, comptime T: type, items: []T) void {
    var seed: [8]u8 = undefined;
    io.random(&seed);
    var prng: std.Random.DefaultPrng = .init(std.mem.readInt(u64, &seed, .little));
    prng.random().shuffle(T, items);
}

fn nonEmpty(v: ?[]const u8) ?[]const u8 {
    const s = v orelse return null;
    return if (s.len == 0) null else s;
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "Methods: libpq's order per sslmode; a Unix socket is plaintext only" {
    const Case = struct { mode: config.SslMode, unix: bool, want: []const Method };
    for ([_]Case{
        .{ .mode = .disable, .unix = false, .want = &.{.plaintext} },
        .{ .mode = .allow, .unix = false, .want = &.{ .plaintext, .ssl } },
        .{ .mode = .prefer, .unix = false, .want = &.{ .ssl, .plaintext } },
        .{ .mode = .require, .unix = false, .want = &.{.ssl} },
        .{ .mode = .verify_ca, .unix = false, .want = &.{.ssl} },
        .{ .mode = .verify_full, .unix = false, .want = &.{.ssl} },
        .{ .mode = .verify_full, .unix = true, .want = &.{.plaintext} },
        .{ .mode = .prefer, .unix = true, .want = &.{.plaintext} },
    }) |case| {
        var m = Methods.init(case.mode, case.unix, .disable, false);
        for (case.want) |want| {
            const got = m.next().?;
            try testing.expectEqual(want, got);
            m.failed.insert(got);
        }
        try testing.expectEqual(@as(?Method, null), m.next());
    }
}

test "Methods: GSS first, combined with sslmode as libpq's init_allowed_encryption_methods does" {
    const Case = struct { ssl: config.SslMode, gss: config.GssEncMode, ok: bool = true, want: []const Method };
    for ([_]Case{
        .{ .ssl = .disable, .gss = .disable, .want = &.{.plaintext} },
        .{ .ssl = .disable, .gss = .prefer, .want = &.{ .gss, .plaintext } },
        .{ .ssl = .disable, .gss = .require, .want = &.{.gss} },
        .{ .ssl = .allow, .gss = .prefer, .want = &.{ .gss, .plaintext, .ssl } },
        .{ .ssl = .prefer, .gss = .prefer, .want = &.{ .gss, .ssl, .plaintext } },
        .{ .ssl = .prefer, .gss = .require, .want = &.{.gss} },
        .{ .ssl = .require, .gss = .prefer, .want = &.{ .gss, .ssl } },
        .{ .ssl = .verify_full, .gss = .prefer, .want = &.{ .gss, .ssl } },
        .{ .ssl = .verify_full, .gss = .require, .want = &.{.gss} },
        // No credentials (or no provider): GSS is not tried.
        .{ .ssl = .prefer, .gss = .prefer, .ok = false, .want = &.{ .ssl, .plaintext } },
        .{ .ssl = .prefer, .gss = .require, .ok = false, .want = &.{} },
    }) |case| {
        var m = Methods.init(case.ssl, false, case.gss, case.ok);
        for (case.want) |want| {
            const got = m.next().?;
            try testing.expectEqual(want, got);
            m.failed.insert(got);
        }
        try testing.expectEqual(@as(?Method, null), m.next());
    }
    // A Unix socket: plaintext, whatever gssencmode prefers.
    var u = Methods.init(.prefer, true, .prefer, true);
    try testing.expectEqual(Method.plaintext, u.next().?);
}

test "sniName: libpq's rule, and sslsni=0" {
    var cfg: Config = .{};
    try testing.expectEqualStrings("db.example.com", sniName(&cfg, "db.example.com"));
    try testing.expectEqualStrings("", sniName(&cfg, "127.0.0.1"));
    try testing.expectEqualStrings("", sniName(&cfg, "1.2.3"));
    try testing.expectEqualStrings("", sniName(&cfg, "::1"));
    try testing.expectEqualStrings("", sniName(&cfg, "fe80::1%eth0"));
    try testing.expectEqualStrings("1a.example", sniName(&cfg, "1a.example"));
    try testing.expectEqualStrings("", sniName(&cfg, null));
    cfg.tls.sni = false;
    try testing.expectEqualStrings("", sniName(&cfg, "db.example.com"));
}

test "addPemCertificates: the test CA, other blocks skipped, a bad block refused" {
    const ca = @embedFile("testdata/tls/ca.pem");
    var b: Certificate.Bundle = .empty;
    defer b.deinit(testing.allocator);
    const mixed = "junk\n-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n" ++ ca;
    try testing.expectEqual(@as(usize, 1), try addPemCertificates(&b, testing.allocator, mixed, 0));
    // The same certificate again adds nothing.
    try testing.expectEqual(@as(usize, 0), try addPemCertificates(&b, testing.allocator, ca, 0));
    try testing.expectError(error.InvalidPem, addPemCertificates(&b, testing.allocator, "-----BEGIN CERTIFICATE-----\n!!!!\n", 0));
}

fn testResolved(info: []const u8, sc: *const config.Scripted) !config.Resolved {
    var p = try @import("conninfo.zig").parse(testing.allocator, info);
    defer p.deinit();
    return config.resolve(testing.allocator, &p, sc.environment("tester"), null);
}

/// Loads the TLS files of `info` in `sc`; returns the Tls (deinit it) or the error.
fn testLoad(info: []const u8, sc: *const config.Scripted) !Tls {
    return testLoadWith(info, sc, .{});
}

fn testLoadWith(info: []const u8, sc: *const config.Scripted, overrides: anytype) !Tls {
    var r = try testResolved(info, sc);
    defer r.deinit();
    var cfg = try Config.fromResolved(testing.allocator, &r, sc.environment("tester"));
    defer cfg.deinit();
    @import("test_config.zig").apply(&cfg, overrides);
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var t: Tls = .{};
    t.load(testing.allocator, threaded.io(), &cfg);
    if (t.load_error) |e| {
        t.deinit(testing.allocator);
        return e;
    }
    return t;
}

const fx = struct {
    const ca = @embedFile("testdata/tls/ca.pem");
    const client_cert = @embedFile("testdata/tls/client.pem");
    const client_key = @embedFile("testdata/tls/client.key");
    const client_enc_key = @embedFile("testdata/tls/client.enc.key");
    const client_legacy_aes = @embedFile("testdata/tls/client.legacy-aes.key");
    const client_legacy_des3 = @embedFile("testdata/tls/client.legacy-des3.key");
    const server_key = @embedFile("testdata/tls/server.key");
    const ca_crl = @embedFile("testdata/tls/ca.crl");
};
const private: config.FileInfo = .{ .regular = true, .mode = 0o600 };

test "client certificate: libpq's files, modes, password and match" {
    const home = "/home/t/.postgresql/";
    // The default paths, a private key file of mode 0600.
    {
        const sc: config.Scripted = .{
            .vars = &.{.{ "HOME", "/home/t" }},
            .files = &.{ .{ home ++ "postgresql.crt", fx.client_cert }, .{ home ++ "postgresql.key", fx.client_key } },
            .infos = &.{.{ home ++ "postgresql.key", private }},
        };
        var t = try testLoad("host=h", &sc);
        defer t.deinit(testing.allocator);
        try testing.expect(t.have_client);
        // sslcertmode=disable: nothing loaded.
        var t2 = try testLoad("host=h sslcertmode=disable", &sc);
        defer t2.deinit(testing.allocator);
        try testing.expect(!t2.have_client);
    }
    // No certificate file: none, and no error.
    {
        const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .infos = &.{} };
        var t = try testLoad("host=h", &sc);
        defer t.deinit(testing.allocator);
        try testing.expect(!t.have_client);
    }
    const Case = struct { info: []const u8, key: []const u8, mode: config.FileInfo, want: anyerror };
    for ([_]Case{
        .{ .info = "sslcert=/c sslkey=/k", .key = fx.client_key, .mode = .{ .regular = true, .mode = 0o644 }, .want = error.ClientKeyPermissions },
        .{ .info = "sslcert=/c sslkey=/k", .key = fx.client_key, .mode = .{ .regular = true, .mode = 0o640 }, .want = error.ClientKeyPermissions },
        .{ .info = "sslcert=/c sslkey=/k", .key = fx.client_key, .mode = .{ .regular = false, .mode = 0o600 }, .want = error.ClientKeyNotRegular },
        .{ .info = "sslcert=/c sslkey=/k", .key = fx.server_key, .mode = private, .want = error.ClientKeyMismatch },
        .{ .info = "sslcert=/c sslkey=/k", .key = fx.client_enc_key, .mode = private, .want = error.ClientKeyPasswordRequired },
        .{ .info = "sslcert=/c sslkey=/k sslpassword=wrong", .key = fx.client_enc_key, .mode = private, .want = error.ClientKeyPasswordIncorrect },
        // OpenSSL's legacy encryption (Proc-Type: 4,ENCRYPTED), as libpq reads it.
        .{ .info = "sslcert=/c sslkey=/k", .key = fx.client_legacy_aes, .mode = private, .want = error.ClientKeyPasswordRequired },
        .{ .info = "sslcert=/c sslkey=/k sslpassword=wrong", .key = fx.client_legacy_des3, .mode = private, .want = error.ClientKeyPasswordIncorrect },
        .{ .info = "sslcert=/c sslkey=/k", .key = "not a key", .mode = private, .want = error.ClientKeyInvalid },
        .{ .info = "sslcert=/c sslkey=/missing", .key = fx.client_key, .mode = private, .want = error.ClientKeyMissing },
        .{ .info = "sslcert=/c sslkey=engine:key", .key = fx.client_key, .mode = private, .want = error.SslEngineUnsupported },
    }) |c| {
        const sc: config.Scripted = .{
            .files = &.{ .{ "/c", fx.client_cert }, .{ "/k", c.key } },
            .infos = &.{.{ "/k", c.mode }},
        };
        var buf: [128]u8 = undefined;
        try testing.expectError(c.want, testLoad(try std.fmt.bufPrint(&buf, "host=h {s}", .{c.info}), &sc));
    }
    // 0640 is enough when root owns the file; the right password opens the key.
    for ([_]struct { []const u8, []const u8, config.FileInfo }{
        .{ "", fx.client_key, .{ .regular = true, .mode = 0o640, .root_owned = true } },
        .{ "sslpassword=pw-zig-libs-key", fx.client_enc_key, private },
        .{ "sslpassword=pw-zig-libs-key", fx.client_legacy_aes, private },
        .{ "sslpassword=pw-zig-libs-key", fx.client_legacy_des3, private },
    }) |c| {
        const sc: config.Scripted = .{ .files = &.{ .{ "/c", fx.client_cert }, .{ "/k", c[1] } }, .infos = &.{.{ "/k", c[2] }} };
        var buf: [128]u8 = undefined;
        var t = try testLoad(try std.fmt.bufPrint(&buf, "host=h sslcert=/c sslkey=/k {s}", .{c[0]}), &sc);
        defer t.deinit(testing.allocator);
        try testing.expect(t.have_client);
    }
    // A certificate file that holds no certificate.
    const sc: config.Scripted = .{ .files = &.{ .{ "/c", "junk" }, .{ "/k", fx.client_key } } };
    try testing.expectError(error.ClientCertificateInvalid, testLoad("host=h sslcert=/c sslkey=/k", &sc));
}

test "CRLs: loaded beside a root file only, as OpenSSL's load_locations decides" {
    const home = "/home/t/.postgresql/";
    const Case = struct { info: []const u8, files: []const [2][]const u8, check: bool, crls: usize };
    for ([_]Case{
        // The default CRL file next to the default root file.
        .{ .info = "", .files = &.{ .{ home ++ "root.crt", fx.ca }, .{ home ++ "root.crl", fx.ca_crl } }, .check = true, .crls = 1 },
        // No CRL file: unchecked.
        .{ .info = "", .files = &.{.{ home ++ "root.crt", fx.ca }}, .check = false, .crls = 0 },
        // A file without any PEM object: unchecked.
        .{ .info = "sslcrl=/crl", .files = &.{ .{ home ++ "root.crt", fx.ca }, .{ "/crl", "nothing" } }, .check = false, .crls = 0 },
        // A file with only a certificate still turns checking on.
        .{ .info = "sslcrl=/crl", .files = &.{ .{ home ++ "root.crt", fx.ca }, .{ "/crl", fx.ca } }, .check = true, .crls = 0 },
        // A directory: only hashed names count; an empty one still checks.
        .{ .info = "sslcrldir=/d", .files = &.{ .{ home ++ "root.crt", fx.ca }, .{ "/d/7b1c2bb2.r0", fx.ca_crl }, .{ "/d/ca.crl", fx.ca_crl } }, .check = true, .crls = 1 },
        .{ .info = "sslcrldir=/empty", .files = &.{.{ home ++ "root.crt", fx.ca }}, .check = true, .crls = 0 },
        // A missing named file fails the whole load: unchecked, even with a directory.
        .{ .info = "sslcrl=/none sslcrldir=/d", .files = &.{ .{ home ++ "root.crt", fx.ca }, .{ "/d/7b1c2bb2.r0", fx.ca_crl } }, .check = false, .crls = 0 },
        // No root file: no CRLs at all.
        .{ .info = "sslcrl=/crl", .files = &.{.{ "/crl", fx.ca_crl }}, .check = false, .crls = 0 },
    }) |c| {
        const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .files = c.files };
        var buf: [128]u8 = undefined;
        var t = try testLoad(try std.fmt.bufPrint(&buf, "host=h sslmode=require {s}", .{c.info}), &sc);
        defer t.deinit(testing.allocator);
        try testing.expectEqual(c.check, t.crl_check);
        try testing.expectEqual(c.crls, t.crls.items.len);
    }
    try testing.expect(isHashedCrlName("7b1c2bb2.r0"));
    try testing.expect(isHashedCrlName("7b1c2bb2.r12"));
    try testing.expect(!isHashedCrlName("7b1c2bb2.0"));
    try testing.expect(!isHashedCrlName("7b1c2bbz.r0"));
    try testing.expect(!isHashedCrlName("7b1c2bb2.r"));
}

fn testDer(buf: []u8, pem: []const u8) ![]const u8 {
    var it = keycodec.pem.Iterator.init(pem);
    return (try it.next()).?.decode(buf);
}

test "checkCrls: covered and good, revoked, expired, another CA's only, none" {
    var b1: [2048]u8 = undefined;
    var b2: [2048]u8 = undefined;
    const server = try testDer(&b1, @embedFile("testdata/tls/server.pem"));
    const ca = try testDer(&b2, fx.ca);
    var c1: [2048]u8 = undefined;
    var c2: [2048]u8 = undefined;
    var c3: [2048]u8 = undefined;
    var c4: [2048]u8 = undefined;
    const good = try testDer(&c1, fx.ca_crl);
    const revoked = try testDer(&c2, @embedFile("testdata/tls/revoked.crl"));
    const expired = try testDer(&c3, @embedFile("testdata/tls/expired.crl"));
    const other = try testDer(&c4, @embedFile("testdata/tls/otherca.crl"));
    const chain = [_][]const u8{ server, ca };
    const now = 1_800_000_000; // 2027
    try checkCrls(&.{good}, &chain, now);
    try checkCrls(&.{ other, good }, &chain, now);
    try testing.expectError(error.CertificateRevoked, checkCrls(&.{revoked}, &chain, now));
    try testing.expectError(error.CrlInvalid, checkCrls(&.{expired}, &chain, now));
    try testing.expectError(error.CrlMissing, checkCrls(&.{other}, &chain, now));
    try testing.expectError(error.CrlMissing, checkCrls(&.{}, &chain, now));
    // The trust anchor alone needs no CRL.
    try checkCrls(&.{}, chain[1..], now);
}

test "in-memory credentials win over the files; the system store comes from the caller" {
    const home = "/home/t/.postgresql/";
    // Files that would load, and different things handed over in memory.
    const sc: config.Scripted = .{
        .vars = &.{.{ "HOME", "/home/t" }},
        .files = &.{ .{ home ++ "root.crt", "junk" }, .{ home ++ "postgresql.crt", "junk" } },
    };
    var roots: Certificate.Bundle = .empty;
    defer roots.deinit(testing.allocator);
    _ = try addPemCertificates(&roots, testing.allocator, fx.ca, 0);
    var kp: tlsclient.ClientKeyPair = undefined;
    try kp.fromPem(testing.allocator, fx.client_cert, fx.client_key, null);
    defer kp.deinit(testing.allocator);
    var c1: [2048]u8 = undefined;
    const crl = try testDer(&c1, fx.ca_crl);
    const crls = [_][]const u8{crl};
    {
        var t = try testLoadWith("host=h sslmode=verify-ca", &sc, .{ .roots = &roots, .crls = &crls, .client_certificate = &kp });
        defer t.deinit(testing.allocator);
        try testing.expect(t.have_root and t.roots == &roots);
        try testing.expect(t.crl_check and t.crl_list.len == 1);
        try testing.expect(t.client_ref == &kp);
        try testing.expect(!t.have_client); // nothing read from the files
    }
    {
        // sslcertmode=disable still sends nothing; CRLs need roots.
        var t = try testLoadWith("host=h sslcertmode=disable", &.{}, .{ .crls = &crls, .client_certificate = &kp });
        defer t.deinit(testing.allocator);
        try testing.expect(t.client_ref == null and !t.crl_check);
    }
    // sslrootcert=system: the caller's store, or a refusal.
    try testing.expectError(error.SystemRootCertificatesUnavailable, testLoad("host=h sslrootcert=system", &.{}));
    var t = try testLoadWith("host=h sslrootcert=system", &.{}, .{ .system_roots = &roots });
    defer t.deinit(testing.allocator);
    try testing.expect(t.roots == &roots and !t.crl_check);
    // CRLs handed over in memory are checked with the system store too (a
    // review finding: they were silently ignored there).
    var ts = try testLoadWith("host=h sslrootcert=system", &.{}, .{ .system_roots = &roots, .crls = &crls });
    defer ts.deinit(testing.allocator);
    try testing.expect(ts.crl_check and ts.crl_list.len == 1);
}

test "Environment.none: no variables, no files, no socket directory" {
    var p = try @import("conninfo.zig").parse(testing.allocator, "user=u");
    defer p.deinit();
    var r = try config.resolve(testing.allocator, &p, .none, null);
    defer r.deinit();
    var cfg = try Config.fromResolved(testing.allocator, &r, .none);
    defer cfg.deinit();
    try testing.expectEqual(config.Host.Kind.name, cfg.hosts[0].kind());
    try testing.expectEqualStrings("localhost", cfg.hosts[0].host.?);
    try testing.expectEqualStrings("", cfg.passwordFor(0));
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var tl: Tls = .{};
    defer tl.deinit(testing.allocator);
    tl.load(testing.allocator, threaded.io(), &cfg);
    try testing.expect(tl.load_error == null and !tl.have_root and tl.client_ref == null);
}

test "a malformed certificate block in a root file is skipped, not handed to std's parser" {
    // A DER std's Certificate.parse reads past (x509.safe's example).
    const bad = "-----BEGIN CERTIFICATE-----\nMAcEBTCDAQAA\n-----END CERTIFICATE-----\n";
    var b: Certificate.Bundle = .empty;
    defer b.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 1), try addPemCertificates(&b, testing.allocator, bad ++ fx.ca, 0));
    try testing.expectEqual(@as(u32, 1), b.map.count());
    var only: Certificate.Bundle = .empty;
    defer only.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), try addPemCertificates(&only, testing.allocator, bad, 0));
    const home = "/home/t/.postgresql/";
    const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .files = &.{.{ home ++ "root.crt", bad }} };
    try testing.expectError(error.RootCertificateInvalid, testLoad("host=h sslmode=verify-ca", &sc));
}

test "a wait far in the future is clamped, not overflowed" {
    const d = clampWait(.{ .nanoseconds = std.math.maxInt(i96) });
    try testing.expectEqual(std.Io.Duration.fromSeconds(366 * 24 * 3600).nanoseconds, d.nanoseconds);
    try testing.expectEqual(@as(i96, 5), clampWait(.{ .nanoseconds = 5 }).nanoseconds);
}

// ── mutation run 2026-11-30, batch B: connecting, TLS, cancel (part Y) ──

/// An environment over a `Scripted` one whose reads can be made to fail (the
/// scripted files are only ever missing, never unreadable).
const FlakyEnv = struct {
    base: config.Environment,
    bad_file: []const u8 = "\x00",
    bad_dir: []const u8 = "\x00",
    no_home: bool = false,

    fn environment(f: *const FlakyEnv) config.Environment {
        var e = f.base;
        e.ctx = @constCast(f);
        e.getenvFn = getenv;
        e.readFileFn = readFile;
        e.listDirFn = listDir;
        if (f.base.statFn != null) e.statFn = stat;
        if (f.no_home) e.os_home = null;
        return e;
    }

    fn getenv(ctx: ?*anyopaque, name: []const u8) ?[]const u8 {
        const f: *const FlakyEnv = @ptrCast(@alignCast(ctx.?));
        if (f.no_home and std.mem.eql(u8, name, "HOME")) return null;
        return f.base.getenvFn(f.base.ctx, name);
    }

    fn readFile(ctx: ?*anyopaque, gpa: Allocator, path: []const u8) config.ReadFileError!?[]u8 {
        const f: *const FlakyEnv = @ptrCast(@alignCast(ctx.?));
        if (std.mem.eql(u8, path, f.bad_file)) return error.ReadFailed;
        return f.base.readFileFn(f.base.ctx, gpa, path);
    }

    fn listDir(ctx: ?*anyopaque, gpa: Allocator, path: []const u8) config.ReadFileError!?[][]u8 {
        const f: *const FlakyEnv = @ptrCast(@alignCast(ctx.?));
        if (std.mem.eql(u8, path, f.bad_dir)) return error.ReadFailed;
        return f.base.listDirFn.?(f.base.ctx, gpa, path);
    }

    fn stat(ctx: ?*anyopaque, path: []const u8) ?config.FileInfo {
        const f: *const FlakyEnv = @ptrCast(@alignCast(ctx.?));
        return f.base.statFn.?(f.base.ctx, path);
    }
};

fn testLoadEnv(info: []const u8, env: config.Environment, overrides: anytype) !Tls {
    var p = try @import("conninfo.zig").parse(testing.allocator, info);
    defer p.deinit();
    var r = try config.resolve(testing.allocator, &p, env, null);
    defer r.deinit();
    var cfg = try Config.fromResolved(testing.allocator, &r, env);
    defer cfg.deinit();
    @import("test_config.zig").apply(&cfg, overrides);
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var t: Tls = .{};
    t.load(testing.allocator, threaded.io(), &cfg);
    if (t.load_error) |e| {
        t.deinit(testing.allocator);
        return e;
    }
    return t;
}

test "Tls.load: the files are read once however many attempts load; the client pair read is the one in use" {
    const home = "/home/t/.postgresql/";
    const sc: config.Scripted = .{
        .vars = &.{.{ "HOME", "/home/t" }},
        .files = &.{
            .{ home ++ "root.crt", fx.ca },
            .{ home ++ "root.crl", fx.ca_crl },
            .{ home ++ "postgresql.crt", fx.client_cert },
            .{ home ++ "postgresql.key", fx.client_key },
        },
        .infos = &.{.{ home ++ "postgresql.key", private }},
    };
    var r = try testResolved("host=h sslmode=require", &sc);
    defer r.deinit();
    var cfg = try Config.fromResolved(testing.allocator, &r, sc.environment("tester"));
    defer cfg.deinit();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    var t: Tls = .{};
    defer t.deinit(testing.allocator);
    t.load(testing.allocator, threaded.io(), &cfg);
    t.load(testing.allocator, threaded.io(), &cfg);
    try testing.expect(t.load_error == null);
    try testing.expectEqual(@as(usize, 1), t.crls.items.len);
    try testing.expectEqual(@as(u32, 1), t.bundle.map.count());
    try testing.expect(t.have_client);
    try testing.expect(t.client_ref == &t.client);
}

test "CRL files are read beside a root file or in-memory roots, never beside the system store" {
    const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .files = &.{.{ "/crl", fx.ca_crl }} };
    var roots: Certificate.Bundle = .empty;
    defer roots.deinit(testing.allocator);
    _ = try addPemCertificates(&roots, testing.allocator, fx.ca, 0);
    // libpq's initialize_SSL: the CRL branch sits in the root-file branch, not the "system" one.
    var sys = try testLoadWith("host=h sslrootcert=system sslmode=verify-full sslcrl=/crl", &sc, .{ .system_roots = &roots });
    defer sys.deinit(testing.allocator);
    try testing.expect(!sys.crl_check);
    try testing.expectEqual(@as(usize, 0), sys.crls.items.len);
    // Roots handed over in memory stand for the root file (SPEC, "CRLs, only next to a root file").
    var mem = try testLoadWith("host=h sslmode=verify-ca sslcrl=/crl", &sc, .{ .roots = &roots });
    defer mem.deinit(testing.allocator);
    try testing.expect(mem.crl_check);
    try testing.expectEqual(@as(usize, 1), mem.crls.items.len);
}

test "verify-ca and verify-full need a root certificate, the other modes go without" {
    const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    inline for (.{ "verify-ca", "verify-full" }) |mode| {
        try testing.expectError(error.RootCertificateMissing, testLoad("host=h sslmode=" ++ mode, &sc));
    }
    inline for (.{ "require", "prefer" }) |mode| {
        var t = try testLoad("host=h sslmode=" ++ mode, &sc);
        defer t.deinit(testing.allocator);
        try testing.expect(!t.have_root);
    }
}

test "a root file that is not PEM is refused, not counted as one certificate" {
    const home = "/home/t/.postgresql/";
    const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .files = &.{.{ home ++ "root.crt", "-----BEGIN CERTIFICATE-----\n!!!!\n" }} };
    try testing.expectError(error.RootCertificateInvalid, testLoad("host=h sslmode=verify-ca", &sc));
}

test "unreadable files: each kind has its own refusal, a CRL source only leaves CRLs off" {
    const home = "/home/t/.postgresql/";
    const vars: []const [2][]const u8 = &.{.{ "HOME", "/home/t" }};
    {
        const sc: config.Scripted = .{ .vars = vars, .files = &.{.{ home ++ "root.crt", fx.ca }} };
        const fe: FlakyEnv = .{ .base = sc.environment("tester"), .bad_file = home ++ "root.crt" };
        try testing.expectError(error.RootCertificateInvalid, testLoadEnv("host=h sslmode=verify-ca", fe.environment(), .{}));
    }
    {
        const sc: config.Scripted = .{ .vars = vars, .files = &.{ .{ "/c", fx.client_cert }, .{ "/k", fx.client_key } }, .infos = &.{.{ "/k", private }} };
        const fc: FlakyEnv = .{ .base = sc.environment("tester"), .bad_file = "/c" };
        try testing.expectError(error.ClientCertificateInvalid, testLoadEnv("host=h sslcert=/c sslkey=/k", fc.environment(), .{}));
        const fk: FlakyEnv = .{ .base = sc.environment("tester"), .bad_file = "/k" };
        try testing.expectError(error.ClientKeyInvalid, testLoadEnv("host=h sslcert=/c sslkey=/k", fk.environment(), .{}));
    }
    const root: [2][]const u8 = .{ home ++ "root.crt", fx.ca };
    {
        // OpenSSL: a CRL file that cannot be loaded leaves CRLs unchecked.
        const sc: config.Scripted = .{ .vars = vars, .files = &.{ root, .{ "/crl", fx.ca_crl } } };
        const fe: FlakyEnv = .{ .base = sc.environment("tester"), .bad_file = "/crl" };
        var t = try testLoadEnv("host=h sslmode=require sslcrl=/crl", fe.environment(), .{});
        defer t.deinit(testing.allocator);
        try testing.expect(!t.crl_check);
        try testing.expectEqual(@as(usize, 0), t.crls.items.len);
    }
    {
        // A named directory turns checking on without being read (X509_LOOKUP_add_dir).
        const sc: config.Scripted = .{ .vars = vars, .files = &.{root} };
        const fe: FlakyEnv = .{ .base = sc.environment("tester"), .bad_dir = "/d" };
        var t = try testLoadEnv("host=h sslmode=require sslcrldir=/d", fe.environment(), .{});
        defer t.deinit(testing.allocator);
        try testing.expect(t.crl_check);
        try testing.expectEqual(@as(usize, 0), t.crls.items.len);
    }
    {
        // One hashed file of the directory unreadable: the others still load.
        const sc: config.Scripted = .{ .vars = vars, .files = &.{ root, .{ "/d/7b1c2bb2.r0", fx.ca_crl }, .{ "/d/7b1c2bb3.r0", fx.ca_crl } } };
        const fe: FlakyEnv = .{ .base = sc.environment("tester"), .bad_file = "/d/7b1c2bb2.r0" };
        var t = try testLoadEnv("host=h sslmode=require sslcrldir=/d", fe.environment(), .{});
        defer t.deinit(testing.allocator);
        try testing.expect(t.crl_check);
        try testing.expectEqual(@as(usize, 1), t.crls.items.len);
    }
}

test "a TRUSTED CERTIFICATE block is a PEM object OpenSSL counts in a CRL file" {
    const home = "/home/t/.postgresql/";
    const trusted = try std.mem.replaceOwned(u8, testing.allocator, fx.ca, "CERTIFICATE", "TRUSTED CERTIFICATE");
    defer testing.allocator.free(trusted);
    const sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }}, .files = &.{ .{ home ++ "root.crt", fx.ca }, .{ "/crl", trusted } } };
    var t = try testLoad("host=h sslmode=require sslcrl=/crl", &sc);
    defer t.deinit(testing.allocator);
    try testing.expect(t.crl_check);
    try testing.expectEqual(@as(usize, 0), t.crls.items.len);
}

test "client key: no home directory and no sslkey is a missing key; a key that vanished after stat too" {
    {
        const sc: config.Scripted = .{ .files = &.{.{ "/c", fx.client_cert }} };
        const fe: FlakyEnv = .{ .base = sc.environment("tester"), .no_home = true };
        try testing.expectError(error.ClientKeyMissing, testLoadEnv("host=h sslcert=/c", fe.environment(), .{}));
    }
    {
        const sc: config.Scripted = .{ .files = &.{.{ "/c", fx.client_cert }}, .infos = &.{.{ "/k", private }} };
        try testing.expectError(error.ClientKeyMissing, testLoad("host=h sslcert=/c sslkey=/k", &sc));
    }
}

test "isHashedCrlName: the suffix is exactly .r and digits" {
    try testing.expect(!isHashedCrlName("7b1c2bb2.x0"));
    try testing.expect(!isHashedCrlName("7b1c2bb2.r0x"));
    try testing.expect(!isHashedCrlName("7b1c2bb2.r1a"));
    try testing.expect(isHashedCrlName("7B1C2BB2.r007"));
}

test "PeerCheck: verify-full with no certificate, or no host, is a name mismatch" {
    var pc: PeerCheck = .{ .host_check = true, .host = "db.example.com", .crls = &.{}, .crl_check = false, .now_sec = 0 };
    try testing.expectError(error.ServerNameMismatch, pc.check(&.{}, &.{}));
    pc.host = null;
    try testing.expectError(error.ServerNameMismatch, pc.check(&.{"x"}, &.{}));
    pc.host_check = false;
    try pc.check(&.{}, &.{});
}

test "KeyLogFile.drain: each element once, the last one splat times" {
    const Sink = struct {
        buf: [64]u8 = undefined,
        len: usize = 0,
        fn append(ctx: ?*anyopaque, _: []const u8, bytes: []const u8) void {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            @memcpy(s.buf[s.len..][0..bytes.len], bytes);
            s.len += bytes.len;
        }
    };
    var sink: Sink = .{};
    var k: KeyLogFile = .{ .env_ctx = &sink, .append = Sink.append, .path = "log", .writer = .{ .vtable = &.{ .drain = KeyLogFile.drain }, .buffer = &.{} } };
    const n = try KeyLogFile.drain(&k.writer, &.{ "a", "bc" }, 3);
    try testing.expectEqual(@as(usize, 7), n);
    try testing.expectEqualStrings("abcbcbc", sink.buf[0..sink.len]);
}

test "addPemCertificates: only a block labelled CERTIFICATE counts, whatever the others hold" {
    const other = try std.mem.replaceOwned(u8, testing.allocator, fx.ca, "CERTIFICATE", "PRIVATE KEY");
    defer testing.allocator.free(other);
    var b: Certificate.Bundle = .empty;
    defer b.deinit(testing.allocator);
    try testing.expectEqual(@as(usize, 0), try addPemCertificates(&b, testing.allocator, other, 0));
    try testing.expectEqual(@as(u32, 0), b.map.count());
}

test "mutation 2026-12-03: cipherName gives OpenSSL's name and the key size of each suite (AEGIS keep their IANA names)" {
    const Suite = std.crypto.tls.CipherSuite;
    const cases = [_]struct { Suite, []const u8, []const u8 }{
        .{ .AES_128_GCM_SHA256, "TLS_AES_128_GCM_SHA256", "128" },
        .{ .AES_256_GCM_SHA384, "TLS_AES_256_GCM_SHA384", "256" },
        .{ .CHACHA20_POLY1305_SHA256, "TLS_CHACHA20_POLY1305_SHA256", "256" },
        .{ .AEGIS_256_SHA512, "TLS_AEGIS_256_SHA512", "256" },
        .{ .AEGIS_128L_SHA256, "TLS_AEGIS_128L_SHA256", "128" },
        .{ .ECDHE_RSA_WITH_AES_128_GCM_SHA256, "ECDHE-RSA-AES128-GCM-SHA256", "128" },
        .{ .ECDHE_RSA_WITH_AES_256_GCM_SHA384, "ECDHE-RSA-AES256-GCM-SHA384", "256" },
        .{ .ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-RSA-CHACHA20-POLY1305", "256" },
        .{ .ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, "ECDHE-ECDSA-AES128-GCM-SHA256", "128" },
        .{ .ECDHE_ECDSA_WITH_AES_256_GCM_SHA384, "ECDHE-ECDSA-AES256-GCM-SHA384", "256" },
        .{ .ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, "ECDHE-ECDSA-CHACHA20-POLY1305", "256" },
    };
    for (cases) |case| {
        const f = cipherName(case[0]);
        try std.testing.expectEqualStrings(case[1], f.name);
        try std.testing.expectEqualStrings(case[2], f.bits);
    }
    const unknown = cipherName(@fromBackingInt(@intCast(0)));
    try std.testing.expectEqualStrings("unknown", unknown.name);
    try std.testing.expectEqualStrings("0", unknown.bits);
}

test "mutation 2026-12-03: parseServerVersion's signs, clamping, separators and overflow" {
    const cases = [_]struct { []const u8, i32 }{
        .{ "+19.0", 190000 },
        .{ "-19.0", -190000 },
        .{ "0.0.2147483647", 2147483647 },
        .{ "0.0.99999999999", 2147483647 },
        .{ "19.3.x", 190003 },
        .{ "10x5", 100000 },
        .{ "10.3", 100003 },
        .{ "300000", 0 },
        .{ "9.6.1.5", 90601 },
    };
    for (cases) |cs| try std.testing.expectEqual(cs[1], parseServerVersion(cs[0]));
}

test "mutation 2026-12-03: pingVerdict: an allocation failure is no attempt" {
    var d: Diagnostic = .{};
    try testing.expectEqual(Ping.no_attempt, pingVerdict(error.OutOfMemory, &d));
    try testing.expectEqual(Ping.no_response, pingVerdict(error.ConnectionLost, &d));
}

test "longMessageType: libpq 19's VALID_LONG_MESSAGE_TYPE, and no other tag" {
    // fe-protocol3.c: RowDescription, DataRow, CopyData, FunctionCallResponse,
    // ErrorResponse, NoticeResponse, NotificationResponse, ParameterDescription.
    for (0..256) |i| {
        const tag: u8 = @intCast(i);
        try testing.expectEqual(std.mem.indexOfScalar(u8, "TDdVENAt", tag) != null, longMessageType(tag));
    }
}
