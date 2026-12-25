// SPDX-License-Identifier: MIT

//! What a `Client` is pointed at: the target string of gRPC's `doc/naming.md`
//! as far as this client takes it, the addresses behind it, and the seam that
//! turns a name into them.

const std = @import("std");
const net = std.Io.net;
const Allocator = std.mem.Allocator;

/// The port of a target that names none (gRPC's default, cleartext or not).
pub const default_port = 443;

pub const Address = net.IpAddress;

pub const ParseError = error{InvalidTarget};

pub const Target = struct {
    /// The name to look up, or the first address without its port; borrowed
    /// from the target string.
    host: []const u8,
    port: u16,
    /// Host and port as they were written: what a server is told by default.
    authority: []const u8,
    /// How many addresses the string itself gives; 0: `host` is a name.
    literals: usize = 0,
    /// The part `literal` reads.
    list: []const u8 = "",
    family: Family = .any,

    const Family = enum { any, ip4, ip6 };

    /// `host`, `host:port`, `[v6]:port`, `dns:host:port`, `dns:///host:port`,
    /// `ipv4:addr:port,addr:port` and `ipv6:[addr]:port,[addr]:port`. A
    /// `dns://server/host` (a DNS server of its own), `unix:` and any other
    /// scheme are `error.InvalidTarget`: give `ClientOptions.addresses` or a
    /// `Resolver` for those.
    pub fn parse(text: []const u8) ParseError!Target {
        if (cut(text, "ipv4:")) |rest| return parseList(rest, .ip4);
        if (cut(text, "ipv6:")) |rest| return parseList(rest, .ip6);
        var rest = text;
        if (cut(text, "dns:")) |r| {
            rest = r;
            if (std.mem.startsWith(u8, rest, "//"))
                rest = cut(rest, "///") orelse return error.InvalidTarget;
        }
        const hp = try hostPort(rest);
        if (net.IpAddress.parse(hp.host, hp.port)) |_| {
            return .{ .host = hp.host, .port = hp.port, .authority = rest, .literals = 1, .list = rest };
        } else |_| {}
        // A name; `HostName` knows which characters one has.
        net.HostName.validate(hp.host) catch return error.InvalidTarget;
        return .{ .host = hp.host, .port = hp.port, .authority = rest };
    }

    /// Address `i` (below `literals`) of the string.
    pub fn literal(t: *const Target, i: usize) Address {
        var it = std.mem.splitScalar(u8, t.list, ',');
        for (0..i) |_| _ = it.next();
        return one(it.next().?, t.family) catch unreachable; // `parse` read each of them
    }

    fn parseList(list: []const u8, family: Family) ParseError!Target {
        var n: usize = 0;
        var it = std.mem.splitScalar(u8, list, ',');
        while (it.next()) |part| : (n += 1) _ = try one(part, family);
        const first = list[0 .. std.mem.findScalar(u8, list, ',') orelse list.len];
        const hp = try hostPort(first);
        return .{ .host = hp.host, .port = hp.port, .authority = first, .literals = n, .list = list, .family = family };
    }

    fn one(part: []const u8, family: Family) ParseError!Address {
        const hp = try hostPort(part);
        const a = net.IpAddress.parse(hp.host, hp.port) catch return error.InvalidTarget;
        if ((family == .ip4 and a != .ip4) or (family == .ip6 and a != .ip6)) return error.InvalidTarget;
        return a;
    }
};

/// The host of an `:authority`, without its port and brackets.
pub fn hostOf(authority: []const u8) ParseError![]const u8 {
    return (try hostPort(authority)).host;
}

fn cut(text: []const u8, prefix: []const u8) ?[]const u8 {
    return if (std.mem.startsWith(u8, text, prefix)) text[prefix.len..] else null;
}

fn hostPort(text: []const u8) ParseError!struct { host: []const u8, port: u16 } {
    if (text.len == 0) return error.InvalidTarget;
    var host = text;
    var port: ?[]const u8 = null;
    if (text[0] == '[') {
        const end = std.mem.findScalar(u8, text, ']') orelse return error.InvalidTarget;
        host = text[1..end];
        if (std.mem.findScalar(u8, host, ':') == null) return error.InvalidTarget; // brackets are IPv6's
        if (end + 1 != text.len) {
            if (text[end + 1] != ':') return error.InvalidTarget;
            port = text[end + 2 ..];
        }
    } else if (std.mem.findScalarLast(u8, text, ':')) |colon| {
        // More than one colon and no brackets: an IPv6 address without a port,
        // which cannot stand in an authority as it is.
        if (std.mem.findScalar(u8, text, ':') != colon) return error.InvalidTarget;
        host = text[0..colon];
        port = text[colon + 1 ..];
    }
    if (host.len == 0) return error.InvalidTarget;
    const p = port orelse return .{ .host = host, .port = default_port };
    if (p.len == 0 or p.len > 5) return error.InvalidTarget;
    for (p) |c| if (c < '0' or c > '9') return error.InvalidTarget;
    const n = std.fmt.parseInt(u16, p, 10) catch return error.InvalidTarget;
    if (n == 0) return error.InvalidTarget;
    return .{ .host = host, .port = n };
}

// ── the resolver ────────────────────────────────────────────────────────────

pub const ResolveError = error{ UnknownHostName, ResolveFailed, Canceled, OutOfMemory };

/// Where a client gets the addresses of a name from. Asked before the first
/// connection and again after a connection was lost or could not be made (at
/// most every `ClientOptions.min_resolve_interval_ms`), always on a task of
/// the client's own, one question at a time. A source that is told of changes
/// by itself calls `Client.updateAddresses` instead.
///
/// The answer says where to connect, never who is expected there: the
/// `:authority` of every call and the name a certificate is checked against
/// stay the target's (or `ClientOptions.authority`).
pub const Resolver = struct {
    ctx: ?*anyopaque = null,
    /// The addresses in order of preference, allocated from `arena`. An empty
    /// answer counts as `error.UnknownHostName`. Runs on a task that is
    /// canceled when the client closes.
    func: *const fn (ctx: ?*anyopaque, io: std.Io, arena: Allocator, host: []const u8, port: u16) ResolveError![]const Address,

    /// The system's: hosts file and DNS, through `std.Io.net`.
    pub const system: Resolver = .{ .func = lookup };

    fn lookup(_: ?*anyopaque, io: std.Io, arena: Allocator, host: []const u8, port: u16) ResolveError![]const Address {
        const name = net.HostName.init(host) catch return error.UnknownHostName;
        // Read only after `lookup` returned, so the queue has to hold everything
        // (a hosts file may have the name on many lines).
        var room: [256]net.HostName.LookupResult = undefined;
        var results: std.Io.Queue(net.HostName.LookupResult) = .init(&room);
        name.lookup(io, &results, .{ .port = port }) catch |err| return switch (err) {
            error.Canceled => error.Canceled,
            error.UnknownHostName => error.UnknownHostName,
            else => error.ResolveFailed,
        };
        var out: std.ArrayList(Address) = .empty;
        while (results.getOne(io)) |r| switch (r) {
            .address => |a| try out.append(arena, a),
            .canonical_name => {},
        } else |err| switch (err) {
            error.Closed => {},
            error.Canceled => return error.Canceled,
        }
        return out.items;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "target: names, literals, schemes and the default port" {
    const Case = struct { []const u8, []const u8, u16, usize, []const u8 };
    const cases = [_]Case{
        // text, host, port, literals, authority
        .{ "localhost:50051", "localhost", 50051, 0, "localhost:50051" },
        .{ "example.org", "example.org", 443, 0, "example.org" },
        .{ "dns:example.org:1", "example.org", 1, 0, "example.org:1" },
        .{ "dns:///example.org:1", "example.org", 1, 0, "example.org:1" },
        .{ "127.0.0.1:80", "127.0.0.1", 80, 1, "127.0.0.1:80" },
        .{ "[::1]:80", "::1", 80, 1, "[::1]:80" },
        .{ "dns:///[::1]:80", "::1", 80, 1, "[::1]:80" },
        .{ "[::1]", "::1", 443, 1, "[::1]" },
        .{ "ipv4:10.0.0.1:1,10.0.0.2:2", "10.0.0.1", 1, 2, "10.0.0.1:1" },
        .{ "ipv6:[2001:db8::1]:1,[2001:db8::2]", "2001:db8::1", 1, 2, "[2001:db8::1]:1" },
    };
    for (cases) |c| {
        errdefer std.debug.print("target {s}\n", .{c[0]});
        const t = try Target.parse(c[0]);
        try testing.expectEqualStrings(c[1], t.host);
        try testing.expectEqual(c[2], t.port);
        try testing.expectEqual(c[3], t.literals);
        try testing.expectEqualStrings(c[4], t.authority);
    }
    const two = try Target.parse("ipv4:10.0.0.1:1,10.0.0.2:2");
    try testing.expectEqual(1, two.literal(0).getPort());
    const want: Address = try .parse("10.0.0.2", 2);
    try testing.expect(want.eql(&two.literal(1)));
}

test "target: what is refused" {
    for ([_][]const u8{
        "",              ":80",                "host:",      "host:0",             "host:65536", "host:8x",        "host:+80",
        "a b:80",        "unix:/run/x",        "xds:///svc", "dns://8.8.8.8/host", "dns:///",    "[::1",           "[::1]80",
        "[localhost]:1", "ipv4:[::1]:80",      "ipv4:",      "ipv4:10.0.0.1:1,",   "ipv4:host",  "ipv6:1.2.3.4:5", "::1",
        "http://h:80",   "ipv4:10.0.0.1:1,,x", "h\x00st:80",
    }) |text| {
        errdefer std.debug.print("target {s}\n", .{text});
        try testing.expectError(error.InvalidTarget, Target.parse(text));
    }
}

test "resolver: the system's answers for localhost and fails for a name that cannot exist" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const got = Resolver.system.func(null, testing.io, arena_state.allocator(), "localhost", 7) catch |err| switch (err) {
        error.UnknownHostName, error.ResolveFailed => return error.SkipZigTest, // a sandbox without a hosts file
        else => |e| return e,
    };
    try testing.expect(got.len != 0);
    for (got) |a| try testing.expectEqual(7, a.getPort());
    try testing.expectError(error.UnknownHostName, Resolver.system.func(null, testing.io, arena_state.allocator(), "a..b", 7));
}
