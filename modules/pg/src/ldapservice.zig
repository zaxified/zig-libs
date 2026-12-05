// SPDX-License-Identifier: MIT

//! libpq's LDAP service lookup (ldapServiceLookup) over this collection's
//! `ldap` client: what a `config.Environment.ldap` hook does when the caller
//! wants libpq's behaviour.
//!
//!     var searcher: pg.ldapservice.Searcher = .{ .io = io };
//!     env.ldap = searcher.lookup();
//!
//! As libpq: plain LDAP (no TLS, no StartTLS), LDAPv3, an anonymous bind
//! that must answer within two seconds (PGLDAP_TIMEOUT) or the service
//! file's next lines are read instead; then the search, without a bound;
//! exactly one entry; its attribute's values, each followed by a newline.
//! The bind's result code is not looked at (libpq does not either: a server
//! that refuses anonymous binds refuses the search).

const std = @import("std");
const ldap = @import("ldap");
const config = @import("config.zig");
const bounded = @import("deadline").run;
const net = std.Io.net;

pub const Searcher = struct {
    io: std.Io,
    /// libpq's PGLDAP_TIMEOUT: the connect and the bind.
    bind_timeout: std.Io.Duration = .fromSeconds(2),

    pub fn lookup(s: *Searcher) config.LdapLookup {
        return .{ .ctx = s, .search = search };
    }
};

const Session = struct {
    stream: net.Stream = undefined,
    in_buf: [16 * 1024]u8 = undefined,
    out_buf: [4 * 1024]u8 = undefined,
    reader: net.Stream.Reader = undefined,
    writer: net.Stream.Writer = undefined,
    client: ldap.Client = undefined,
    open: bool = false,

    fn close(s: *Session, io: std.Io) void {
        if (!s.open) return;
        s.client.unbind() catch {};
        s.stream.close(io);
        s.open = false;
    }
};

const BindError = error{ ConnectFailed, BindFailed, Canceled };

/// The connect and the anonymous bind (what libpq gives PGLDAP_TIMEOUT).
fn connectAndBind(s: *Session, io: std.Io, gpa: std.mem.Allocator, host: []const u8, port: u16) BindError!void {
    s.stream = if (net.IpAddress.parse(host, port)) |ip|
        ip.connect(io, .{ .mode = .stream }) catch |e| return if (e == error.Canceled) error.Canceled else error.ConnectFailed
    else |_| blk: {
        const hn = net.HostName.init(host) catch return error.ConnectFailed;
        break :blk hn.connect(io, port, .{ .mode = .stream }) catch |e| return if (e == error.Canceled) error.Canceled else error.ConnectFailed;
    };
    s.open = true;
    s.reader = s.stream.reader(io, &s.in_buf);
    s.writer = s.stream.writer(io, &s.out_buf);
    s.client = .init(&s.reader.interface, &s.writer.interface);
    _ = s.client.bindSimple(gpa, "", "") catch return error.BindFailed;
}

fn search(ctx: ?*anyopaque, gpa: std.mem.Allocator, q: config.LdapQuery, message: *std.ArrayList(u8)) config.LdapSearchError!?[]u8 {
    const sr: *Searcher = @ptrCast(@alignCast(ctx.?));
    const io = sr.io;
    var s: Session = .{};
    defer s.close(io);
    const deadline = std.Io.Clock.Timestamp.fromNow(io, .{ .raw = sr.bind_timeout, .clock = .awake });
    bounded(io, deadline, connectAndBind, .{ &s, io, gpa, q.host, q.port }) catch |e| switch (e) {
        // libpq: "error or timeout" — the next lines of the service group.
        error.ConnectFailed, error.BindFailed, error.Timeout, error.ConcurrencyUnavailable => return null,
        error.Canceled => return null,
    };
    var res = s.client.search(gpa, .{
        .base = q.dn,
        .scope = switch (q.scope) {
            .base => .base_object,
            .one => .single_level,
            .sub => .whole_subtree,
        },
        .filter = q.filter,
        .attributes = &.{q.attribute},
    }) catch |e| {
        try message.print(gpa, "lookup on LDAP server failed: {s}", .{switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            error.InvalidFilter => "Bad search filter",
            error.ProtocolViolation => "Decoding error",
            error.MessageTooLarge => "Decoding error",
            // ldap_err2string(LDAP_SIZELIMIT_EXCEEDED): the client's bound
            error.ResultTooLarge => "Sizelimit exceeded",
            // the bind here is anonymous; ldap_err2string(LDAP_INAPPROPRIATE_AUTH)
            error.EmptyPassword => "Inappropriate authentication",
            error.ConnectionLost => "Can't contact LDAP server",
            // only `searchPaged` raises it and this lookup does not page;
            // ldap_err2string(LDAP_PARAM_ERROR)
            error.InvalidPageSize => "Bad parameter to an ldap routine",
        }});
        return error.LdapLookupFailed;
    };
    defer res.deinit();
    if (res.done.code != .success) {
        try message.print(gpa, "lookup on LDAP server failed: {s}", .{res.done.code.name()});
        return error.LdapLookupFailed;
    }
    if (res.entries.len != 1) {
        try message.appendSlice(gpa, if (res.entries.len > 1) "more than one entry found on LDAP lookup" else "no entry found on LDAP lookup");
        return error.LdapLookupFailed;
    }
    const values = res.entries[0].values(q.attribute) orelse &.{};
    if (values.len == 0) {
        try message.appendSlice(gpa, "attribute has no values on LDAP lookup");
        return error.LdapLookupFailed;
    }
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    for (values) |v| {
        try out.appendSlice(gpa, v);
        try out.append(gpa, '\n');
    }
    return try out.toOwnedSlice(gpa);
}

// ── tests: a scripted LDAP server on loopback ───────────────────────────────

const testing = std.testing;

/// Reads one BER element (an LDAPMessage) and returns its bytes.
fn readMessage(r: *std.Io.Reader, buf: []u8) ![]u8 {
    const tag = try r.takeByte();
    var len: usize = try r.takeByte();
    var n: usize = 2;
    buf[0] = tag;
    buf[1] = @intCast(len);
    if (len & 0x80 != 0) {
        const k = len & 0x7f;
        len = 0;
        for (0..k) |_| {
            const b = try r.takeByte();
            buf[n] = b;
            n += 1;
            len = len << 8 | b;
        }
    }
    try r.readSliceAll(buf[n..][0..len]);
    return buf[0 .. n + len];
}

const FakeLdap = struct {
    server: net.Server,
    /// What the server sends after the bind response, for the search.
    search_reply: []const u8,
    /// Never answer the bind (a server that hangs).
    silent: bool = false,
    searched: bool = false,

    fn run(f: *FakeLdap, io: std.Io) void {
        const conn = f.server.accept(io) catch return;
        defer conn.close(io);
        var rb: [4096]u8 = undefined;
        var wb: [4096]u8 = undefined;
        var r = conn.reader(io, &rb);
        var w = conn.writer(io, &wb);
        var msg: [4096]u8 = undefined;
        _ = readMessage(&r.interface, &msg) catch return; // BindRequest (id 1)
        if (f.silent) {
            io.sleep(.fromSeconds(5), .awake) catch {};
            return;
        }
        // BindResponse, id 1, success.
        w.interface.writeAll("\x30\x0c\x02\x01\x01\x61\x07\x0a\x01\x00\x04\x00\x04\x00") catch return;
        w.interface.flush() catch return;
        _ = readMessage(&r.interface, &msg) catch return; // SearchRequest (id 2)
        f.searched = true;
        w.interface.writeAll(f.search_reply) catch return;
        w.interface.flush() catch return;
        _ = readMessage(&r.interface, &msg) catch return; // UnbindRequest
    }
};

/// A SearchResultEntry (id 2, dn "cn=s") with attribute `pgconn` holding
/// `values`, hand-encoded per RFC 4511 §4.5.2.
fn entryBytes(comptime values: []const []const u8) []const u8 {
    comptime {
        var vals: []const u8 = "";
        for (values) |v| vals = vals ++ [_]u8{ 0x04, v.len } ++ v;
        const attr = [_]u8{ 0x04, 6 } ++ "pgconn" ++ [_]u8{ 0x31, vals.len } ++ vals;
        const attrs = [_]u8{ 0x30, attr.len } ++ attr;
        const list = [_]u8{ 0x30, attrs.len } ++ attrs;
        const op = [_]u8{ 0x04, 4 } ++ "cn=s" ++ list;
        const body = [_]u8{ 0x02, 0x01, 0x02, 0x64, op.len } ++ op;
        return [_]u8{ 0x30, body.len } ++ body;
    }
}
const done_ok = "\x30\x0c\x02\x01\x02\x65\x07\x0a\x01\x00\x04\x00\x04\x00";
const done_no_object = "\x30\x0c\x02\x01\x02\x65\x07\x0a\x01\x20\x04\x00\x04\x00";

fn runLookup(io: std.Io, f: *FakeLdap, timeout: std.Io.Duration, message: *std.ArrayList(u8)) !?[]u8 {
    var task = try io.concurrent(FakeLdap.run, .{ f, io });
    defer task.cancel(io);
    var s: Searcher = .{ .io = io, .bind_timeout = timeout };
    const l = s.lookup();
    return l.search(l.ctx, testing.allocator, .{
        .host = "127.0.0.1",
        .port = f.server.socket.address.getPort(),
        .dn = "dc=x",
        .attribute = "pgconn",
        .scope = .sub,
        .filter = "(cn=s)",
    }, message);
}

test "ldapservice: one entry's values joined by newlines; refusals as libpq words them; a silent server is a fallback" {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const Case = struct { reply: []const u8, want: ?[]const u8 = null, err: ?[]const u8 = null };
    for ([_]Case{
        .{ .reply = comptime entryBytes(&.{ "host=h port=1", "dbname=d" }) ++ done_ok, .want = "host=h port=1\ndbname=d\n" },
        .{ .reply = done_ok, .err = "no entry found on LDAP lookup" },
        .{ .reply = comptime entryBytes(&.{"a=1"}) ++ entryBytes(&.{"b=2"}) ++ done_ok, .err = "more than one entry found on LDAP lookup" },
        .{ .reply = comptime entryBytes(&.{}) ++ done_ok, .err = "attribute has no values on LDAP lookup" },
        .{ .reply = done_no_object, .err = "lookup on LDAP server failed: noSuchObject" },
    }) |c| {
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        var f: FakeLdap = .{ .server = try addr.listen(io, .{ .reuse_address = true }), .search_reply = c.reply };
        defer f.server.deinit(io);
        var message: std.ArrayList(u8) = .empty;
        defer message.deinit(testing.allocator);
        if (c.want) |w| {
            const got = (try runLookup(io, &f, .fromSeconds(2), &message)).?;
            defer testing.allocator.free(got);
            try testing.expectEqualStrings(w, got);
        } else {
            try testing.expectError(error.LdapLookupFailed, runLookup(io, &f, .fromSeconds(2), &message));
            try testing.expectEqualStrings(c.err.?, message.items);
        }
    }
    // A server that never answers the bind: no lookup, the next lines (null).
    const addr = try net.IpAddress.parse("127.0.0.1", 0);
    var f: FakeLdap = .{ .server = try addr.listen(io, .{ .reuse_address = true }), .search_reply = "", .silent = true };
    defer f.server.deinit(io);
    var message: std.ArrayList(u8) = .empty;
    defer message.deinit(testing.allocator);
    try testing.expect((try runLookup(io, &f, .fromMilliseconds(200), &message)) == null);
    try testing.expect(!f.searched);
}
