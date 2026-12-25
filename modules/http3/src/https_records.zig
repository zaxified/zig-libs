// SPDX-License-Identifier: MIT

//! HTTPS records of the DNS (RFC 9460) for a client: what they say about HTTP/3. Who asks the DNS is the caller's affair
//! (`HttpsRecords.ask`); what an answer means is here.
//!
//! An answer says only where to connect, and nobody vouches for it. Who answers there has to prove to be the ORIGIN; that
//! is for whoever connects.

const std = @import("std");
const Io = std.Io;

/// The longest name, as text.
pub const max_name = 253;
/// How many names in a row that only point to the next one are followed (section 2.4.2 wants a limit, and at least one).
pub const max_aliases = 8;
/// How long an answer without a record of its own time is good.
const default_ttl_s = 300;

/// How a client asks the DNS where an origin serves HTTP/3, before its first request to it.
pub const HttpsRecords = struct {
    ctx: ?*anyopaque = null,
    /// Asks for the records of type HTTPS (65), and for no other type (section 9), of `name`, which is whole: no search list. Gives each of the
    /// answer to `Answer.add`, those behind a CNAME included. No record is an answer too; a server that failed, or a
    /// time that ran out, is `Failed`.
    ///
    /// It is called on a task of its own, for several origins at once. **It has to end when it is canceled:**
    /// `Client.deinit` cancels it and waits for it, however long that takes. Until then it may take its time; no
    /// request waits for it longer than `wait_ms` says.
    ask: *const fn (ctx: ?*anyopaque, io: Io, name: []const u8, answer: *Answer) error{ Canceled, Failed }!void,
    /// The first request to an origin waits for the record as long as the lookup of its addresses takes, and then a
    /// fifth of that time more, at least 5 ms and at most this. 0: not a moment longer than for the addresses.
    wait_ms: u32 = 50,
};

/// A name, in lower case, without the dot at its end.
pub const Name = struct {
    buf: [max_name]u8 = undefined,
    len: u8 = 0,

    pub fn slice(n: *const Name) []const u8 {
        return n.buf[0..n.len];
    }

    /// Null: it is no name of a host.
    pub fn of(text: []const u8) ?Name {
        const bare = if (std.mem.endsWith(u8, text, ".")) text[0 .. text.len - 1] else text;
        if (bare.len > max_name) return null;
        var n: Name = .{ .len = @intCast(bare.len) };
        for (n.buf[0..bare.len], bare) |*to, c| {
            if (!allowed(c) and c != '.') return null;
            to.* = std.ascii.toLower(c);
        }
        return n;
    }

    /// Of a wire name of 255 octets, whose text has 253 at most.
    fn push(n: *Name, c: u8) void {
        n.buf[n.len] = c;
        n.len += 1;
    }

    pub fn allowed(c: u8) bool {
        return switch (c) {
            'a'...'z', 'A'...'Z', '0'...'9', '-', '_' => true,
            else => false,
        };
    }
};

/// Where the DNS says that the origin serves HTTP/3.
pub const Place = struct {
    host: Name,
    port: u16,
};

pub const Outcome = struct {
    /// Null: nothing about HTTP/3.
    place: ?Place = null,
    ttl_s: u32 = default_ttl_s,
};

/// What one question brought. It keeps the best record and nothing of the others, however many there are.
pub const Answer = struct {
    /// Draws among records that are as good as each other.
    random: std.Random,
    owner: ?Name = null,
    /// Something was no such record, and then none of them counts (section 2.2).
    broken: bool = false,
    ttl_s: ?u32 = null,
    alias: ?Record = null,
    aliases: u32 = 0,
    best: ?Record = null,
    equals: u32 = 0,

    /// One record: the name it belongs to, how many seconds it is good for, and its RDATA as it came over the wire
    /// (RFC 9460 section 2.2), its target name not compressed. Any octets may be in there. Nothing is borrowed.
    pub fn add(a: *Answer, owner: []const u8, ttl_s: u32, rdata: []const u8) void {
        const name = Name.of(owner) orelse return a.breaks();
        // They are of one name, the last of a chain of CNAMEs.
        if (a.owner) |*o| {
            if (!std.mem.eql(u8, o.slice(), name.slice())) return a.breaks();
        } else a.owner = name;
        const r = Record.parse(rdata) orelse return a.breaks();
        a.ttl_s = @min(a.ttl_s orelse ttl_s, ttl_s);
        if (r.priority == 0) {
            a.aliases += 1;
            if (a.lot(a.aliases)) a.alias = r;
            return;
        }
        if (!r.usable) return;
        const same = a.best != null and a.best.?.priority == r.priority;
        if (a.best != null and a.best.?.priority < r.priority) return;
        a.equals = if (same) a.equals +| 1 else 1;
        if (a.lot(a.equals)) a.best = r;
    }

    fn breaks(a: *Answer) void {
        a.broken = true;
    }

    /// Whether the `n`th of its kind takes the place of those before: each has it with the same chance in the end.
    fn lot(a: *Answer, n: u32) bool {
        return n == 1 or a.random.uintLessThan(u32, n) == 0;
    }
};

const Record = struct {
    /// 0: it only names another name (AliasMode).
    priority: u16,
    /// Null: ".".
    target: ?Name,
    port: ?u16 = null,
    /// `target` can be looked up.
    named: bool = false,
    /// It offers HTTP/3, and asks for nothing we do not know.
    usable: bool = false,

    const Key = struct {
        const mandatory = 0;
        const alpn = 1;
        const no_default_alpn = 2;
        const port = 3;
        const ipv4hint = 4;
        const ipv6hint = 6;

        /// Of a `mandatory` list. Encrypted ClientHello (5) is not among them. The addresses in the hints are known and
        /// not used: those of the target itself are asked for, which section 7.3 prefers.
        fn known(k: u16) bool {
            return switch (k) {
                alpn, no_default_alpn, port, ipv4hint, ipv6hint => true,
                else => false,
            };
        }
    };

    /// Null: malformed.
    fn parse(rdata: []const u8) ?Record {
        var r: Reader = .{ .rest = rdata };
        var out: Record = .{ .priority = r.word() orelse return null, .target = null };
        // The name, not compressed (section 2.2).
        var name: Name = .{};
        var good = true;
        var octets: usize = 1;
        while (true) {
            const n = (r.take(1) orelse return null)[0];
            if (n == 0) break;
            if (n > 63) return null;
            const label = r.take(n) orelse return null;
            octets += 1 + label.len;
            if (octets > 255) return null;
            for (label) |c| good = good and Name.allowed(c);
            if (name.len != 0) name.push('.');
            for (label) |c| name.push(std.ascii.toLower(c));
        }
        // Four labels of digits are a name here and an address to whoever looks it up.
        if (Io.net.IpAddress.parse(name.slice(), 0)) |_| {
            good = false;
        } else |_| {}
        if (name.len != 0) out.target = name;
        out.named = good;
        // What stands behind it there is not looked at (section 2.4.2).
        if (out.priority == 0) return out;

        const params = r.rest;
        var before: ?u16 = null;
        var mandatory: ?[]const u8 = null;
        var h3 = false;
        var alpn = false;
        var no_default = false;
        while (r.rest.len != 0) {
            const key = r.word() orelse return null;
            const value = r.take(r.word() orelse return null) orelse return null;
            // Ascending, none twice.
            if (before) |b| if (key <= b) return null;
            before = key;
            switch (key) {
                Key.mandatory => {
                    if (value.len == 0 or value.len % 2 != 0) return null;
                    mandatory = value;
                },
                Key.alpn => {
                    if (value.len == 0) return null;
                    var ids: Reader = .{ .rest = value };
                    while (ids.rest.len != 0) {
                        const n = ids.take(1).?[0];
                        const id = ids.take(n) orelse return null;
                        if (n == 0) return null;
                        h3 = h3 or std.mem.eql(u8, id, "h3");
                    }
                    alpn = true;
                },
                Key.no_default_alpn => {
                    if (value.len != 0) return null;
                    no_default = true;
                },
                Key.port => {
                    if (value.len != 2) return null;
                    out.port = std.mem.readInt(u16, value[0..2], .big);
                },
                Key.ipv4hint => if (value.len == 0 or value.len % 4 != 0) return null,
                Key.ipv6hint => if (value.len == 0 or value.len % 16 != 0) return null,
                else => {},
            }
        }
        if (mandatory) |list| {
            // Both go up, so one walk will do (section 8).
            var m: Reader = .{ .rest = list };
            var p: Reader = .{ .rest = params };
            var last: u16 = Key.mandatory;
            while (m.word()) |key| {
                if (key <= last) return null;
                last = key;
                while (true) {
                    const k = p.word() orelse return null;
                    _ = p.take(p.word().?).?;
                    if (k == key) break;
                }
                good = good and Key.known(key);
            }
        }
        // Without `alpn` it is HTTP/1.1 alone (section 9), and `no-default-alpn` then contradicts it (section 7.1.1).
        out.usable = good and h3 and (out.port orelse 1) != 0 and (alpn or !no_default);
        return out;
    }

    const Reader = struct {
        rest: []const u8,

        fn take(r: *Reader, n: usize) ?[]const u8 {
            if (r.rest.len < n) return null;
            defer r.rest = r.rest[n..];
            return r.rest[0..n];
        }

        fn word(r: *Reader) ?u16 {
            const b = r.take(2) orelse return null;
            return std.mem.readInt(u16, b[0..2], .big);
        }
    };
};

/// Asks for the origin `host`:`port`, and follows what only points elsewhere (section 3).
pub fn resolve(records: *const HttpsRecords, io: Io, random: std.Random, host: []const u8, port: u16) error{ Canceled, Failed }!Outcome {
    // Section 9.1. A name that is too long for it has no such record.
    var buf: [max_name + "_65535._https.".len]u8 = undefined;
    const origin = Name.of(host) orelse return .{};
    var name = Name.of(if (port == 443) host else std.mem.print(&buf, "_{d}._https.{s}", .{ port, origin.slice() }) catch unreachable) orelse return .{};
    var ttl_s: ?u32 = null;
    for (0..max_aliases + 1) |step| {
        var a: Answer = .{ .random = random };
        try records.ask(records.ctx, io, name.slice(), &a);
        if (a.ttl_s) |t| ttl_s = @min(ttl_s orelse t, t);
        const none: Outcome = .{ .ttl_s = ttl_s orelse default_ttl_s };
        if (a.broken) return none;
        if (a.alias) |r| {
            // With one of these the others do not count (section 2.4.1). "." says that there is no such service.
            name = r.target orelse return none;
            if (!r.named) return none;
            continue;
        }
        const r = a.best orelse return none;
        return .{
            .place = .{
                // "." is the name the record belongs to. When only CNAMEs led there it has the addresses the origin has,
                // so it is the origin: nothing is gained by another name, and a connection would be lost.
                .host = r.target orelse if (step == 0 and port == 443) origin else a.owner.?,
                .port = r.port orelse port,
            },
            .ttl_s = none.ttl_s,
        };
    }
    return .{ .ttl_s = ttl_s orelse default_ttl_s };
}

const testing = std.testing;

/// RDATA of one record, for tests: `target` with dots, `params` as they are on the wire.
pub fn testRdata(buf: []u8, priority: u16, target: []const u8, params: []const u8) []const u8 {
    var w: Io.Writer = .fixed(buf);
    w.writeInt(u16, priority, .big) catch unreachable;
    if (target.len != 0) {
        var labels = std.mem.splitScalar(u8, target, '.');
        while (labels.next()) |label| {
            w.writeByte(@intCast(label.len)) catch unreachable;
            w.writeAll(label) catch unreachable;
        }
    }
    w.writeByte(0) catch unreachable;
    w.writeAll(params) catch unreachable;
    return w.buffered();
}

pub const test_h3 = "\x00\x01\x00\x03\x02h3";
const h2 = "\x00\x01\x00\x03\x02h2";
const both = "\x00\x01\x00\x06\x02h2\x02h3";
const nda = "\x00\x02\x00\x00";
const port_444 = "\x00\x03\x00\x02\x01\xbc";

const Verdict = enum { usable, unusable, malformed };

fn expectParams(want: Verdict, params: []const u8) !void {
    var buf: [600]u8 = undefined;
    const r = Record.parse(testRdata(&buf, 1, "a.example", params));
    errdefer std.debug.print("{x}\n", .{params});
    const got: Verdict = if (r) |x| (if (x.usable) .usable else .unusable) else .malformed;
    try testing.expectEqual(want, got);
}

test "one record: what makes it an offer of HTTP/3, what no offer, and what no record" {
    for ([_][]const u8{
        test_h3,
        both,
        both ++ nda,
        test_h3 ++ port_444,
        // Named as mandatory, and known: alpn; alpn, no-default-alpn, port; the hints.
        "\x00\x00\x00\x02\x00\x01" ++ test_h3,
        "\x00\x00\x00\x06\x00\x01\x00\x02\x00\x03" ++ both ++ nda ++ port_444,
        "\x00\x00\x00\x04\x00\x04\x00\x06" ++ test_h3 ++ "\x00\x04\x00\x04\x7f\x00\x00\x01\x00\x06\x00\x10" ++ @as([16]u8, @splat(1)),
        // Not named, not known: passed over. So is an encrypted ClientHello (5).
        test_h3 ++ "\x00\x05\x00\x01x\x00\x07\x00\x00\xff\xff\x00\x02zz",
    }) |p| try expectParams(.usable, p);
    for ([_][]const u8{
        // No `alpn`: HTTP/1.1.
        "",
        port_444,
        // It contradicts itself.
        nda,
        h2,
        "\x00\x01\x00\x03\x02H3",
        "\x00\x01\x00\x06\x05h3-29",
        // Mandatory, and nothing we know: ech, and one from the private range.
        "\x00\x00\x00\x02\x00\x05" ++ test_h3 ++ "\x00\x05\x00\x01x",
        "\x00\x00\x00\x02\xff\x00" ++ test_h3 ++ "\xff\x00\x00\x00",
        // Port 0.
        test_h3 ++ "\x00\x03\x00\x02\x00\x00",
    }) |p| try expectParams(.unusable, p);
    for ([_][]const u8{
        // Cut short.
        "\x00",
        "\x00\x01",
        "\x00\x01\x00",
        "\x00\x01\x00\x04\x02h3",
        // Twice, and not ascending.
        test_h3 ++ test_h3,
        port_444 ++ test_h3,
        // `alpn`: empty, an empty one in it, one that is longer than the list.
        "\x00\x01\x00\x00",
        "\x00\x01\x00\x01\x00",
        "\x00\x01\x00\x03\x03h3",
        test_h3 ++ "\x00\x02\x00\x01x",
        test_h3 ++ "\x00\x03\x00\x01x",
        test_h3 ++ "\x00\x03\x00\x03xxx",
        test_h3 ++ "\x00\x04\x00\x00",
        test_h3 ++ "\x00\x04\x00\x05xxxxx",
        test_h3 ++ "\x00\x06\x00\x04xxxx",
        // `mandatory`: empty, odd, not there, itself, twice, not ascending.
        "\x00\x00\x00\x00" ++ test_h3,
        "\x00\x00\x00\x03\x00\x01\x00" ++ test_h3,
        "\x00\x00\x00\x02\x00\x03" ++ test_h3,
        "\x00\x00\x00\x02\x00\x00" ++ test_h3,
        "\x00\x00\x00\x04\x00\x01\x00\x01" ++ test_h3,
        "\x00\x00\x00\x04\x00\x03\x00\x01" ++ test_h3 ++ port_444,
    }) |p| try expectParams(.malformed, p);
}

test "one record: its target name" {
    var buf: [600]u8 = undefined;
    const good = Record.parse(testRdata(&buf, 1, "Svc_1.Example", test_h3)).?;
    try testing.expectEqualStrings("svc_1.example", good.target.?.slice());
    try testing.expectEqual(null, Record.parse(testRdata(&buf, 1, "", test_h3)).?.target);
    // Names a resolver of addresses should not see: octets that belong to no host, and an address in letters.
    for ([_][]const u8{ "a\x00b", "a b", "a/b", "1.2.3.4", "a:1", "\xff" }) |t|
        try testing.expect(!Record.parse(testRdata(&buf, 1, t, test_h3)).?.usable);
    // 255 octets are a name, 256 not; nor is a label of 64, or a pointer.
    const l63 = @as([63]u8, @splat('a')) ++ ".";
    try testing.expectEqual(max_name, Record.parse(testRdata(&buf, 1, l63 ++ l63 ++ l63 ++ @as([61]u8, @splat('b')), test_h3)).?.target.?.len);
    try testing.expectEqual(null, Record.parse(testRdata(&buf, 1, l63 ++ l63 ++ l63 ++ @as([62]u8, @splat('b')), test_h3)));
    try testing.expectEqual(null, Record.parse(testRdata(&buf, 1, &@as([64]u8, @splat('a')), test_h3)));
    try testing.expectEqual(null, Record.parse("\x00\x01\xc0\x0c"));
    const whole = testRdata(&buf, 1, "a.example", "");
    for (0..whole.len) |n| try testing.expectEqual(null, Record.parse(whole[0..n]));
}

/// What a server of the DNS holds, for `resolve`.
const Zone = struct {
    const Rr = struct { of: []const u8, owner: ?[]const u8 = null, ttl_s: u32 = 600, priority: u16 = 1, target: []const u8 = "", params: []const u8 = test_h3 };
    records: []const Rr,
    asked: u32 = 0,
    fails_at: u32 = std.math.maxInt(u32),

    fn ask(ctx: ?*anyopaque, _: Io, name: []const u8, answer: *Answer) error{ Canceled, Failed }!void {
        const z: *Zone = @ptrCast(@alignCast(ctx.?));
        z.asked += 1;
        if (z.asked > z.fails_at) return error.Failed;
        var buf: [600]u8 = undefined;
        for (z.records) |r| if (std.mem.eql(u8, r.of, name))
            answer.add(r.owner orelse r.of, r.ttl_s, testRdata(&buf, r.priority, r.target, r.params));
    }

    fn resolves(z: *Zone, host: []const u8, port: u16) error{ Canceled, Failed }!Outcome {
        var prng: std.Random.DefaultPrng = .init(testing.random_seed);
        return resolve(&.{ .ctx = z, .ask = ask }, testing.io, prng.random(), host, port);
    }

    fn expect(records: []const Rr, host: []const u8, port: u16, asked: u32, ttl_s: u32, want: ?struct { []const u8, u16 }) !void {
        var z: Zone = .{ .records = records };
        const o = try z.resolves(host, port);
        try testing.expectEqual(asked, z.asked);
        try testing.expectEqual(ttl_s, o.ttl_s);
        if (want) |w| {
            try testing.expectEqualStrings(w[0], o.place.?.host.slice());
            try testing.expectEqual(w[1], o.place.?.port);
        } else try testing.expectEqual(null, o.place);
    }
};

test "an origin: which name is asked for, and where the answer leads" {
    const Rr = Zone.Rr;
    // The name of the origin; at another port than 443 one with a prefix (section 2.3).
    try Zone.expect(&.{.{ .of = "a.example" }}, "A.example", 443, 1, 600, .{ "a.example", 443 });
    try Zone.expect(&.{.{ .of = "a.example" }}, "a.example", 8443, 1, 300, null);
    try Zone.expect(&.{.{ .of = "_8443._https.a.example", .target = "a.example" }}, "a.example", 8443, 1, 600, .{ "a.example", 8443 });
    // "." is the name the record belongs to. That is the origin, also behind CNAMEs, unless the prefix is there.
    try Zone.expect(&.{.{ .of = "_8443._https.a.example" }}, "a.example", 8443, 1, 600, .{ "_8443._https.a.example", 8443 });
    try Zone.expect(&.{.{ .of = "a.example", .owner = "cdn.example." }}, "a.example", 443, 1, 600, .{ "a.example", 443 });
    try Zone.expect(&.{.{ .of = "a.example", .target = "b.example", .params = test_h3 ++ port_444 }}, "a.example", 443, 1, 600, .{ "b.example", 444 });

    // An alias leads on, and the shortest time counts; what stands beside it does not.
    const alias: Rr = .{ .of = "a.example", .priority = 0, .target = "b.example", .params = "", .ttl_s = 100 };
    try Zone.expect(&.{ alias, .{ .of = "a.example" }, .{ .of = "b.example" } }, "a.example", 443, 2, 100, .{ "b.example", 443 });
    try Zone.expect(&.{ .{ .of = "a.example" }, alias, .{ .of = "b.example", .ttl_s = 7 } }, "a.example", 443, 2, 7, .{ "b.example", 443 });
    try Zone.expect(&.{alias}, "a.example", 443, 2, 100, null);
    // Whatever parameters stand there are not looked at (section 2.4.2).
    for ([_][]const u8{ "\x00\x01\x00\x00", "\x00\x00\x00\x02\x00\x03", "\x00\x03\x00\x01x", "\x00\x01\x00", port_444 ++ test_h3 }) |params| {
        const odd: Rr = .{ .of = "a.example", .priority = 0, .target = "b.example", .params = params };
        try Zone.expect(&.{ odd, .{ .of = "b.example" } }, "a.example", 443, 2, 600, .{ "b.example", 443 });
    }
    // To ".": there is no such service.
    try Zone.expect(&.{ .{ .of = "a.example", .priority = 0, .params = "" }, .{ .of = "a.example" } }, "a.example", 443, 1, 600, null);
    // To what is no name of a host.
    try Zone.expect(&.{.{ .of = "a.example", .priority = 0, .target = "1.2.3.4", .params = "" }}, "a.example", 443, 1, 600, null);
    // In a circle: an end nevertheless.
    try Zone.expect(&.{ alias, .{ .of = "b.example", .priority = 0, .target = "a.example", .params = "" } }, "a.example", 443, max_aliases + 1, 100, null);

    // One that is broken takes the others with it, wherever it stands; so does one that belongs to another name.
    const bad: Rr = .{ .of = "a.example", .params = "\x00" };
    try Zone.expect(&.{ .{ .of = "a.example" }, bad }, "a.example", 443, 1, 600, null);
    try Zone.expect(&.{ bad, .{ .of = "a.example" } }, "a.example", 443, 1, 600, null);
    try Zone.expect(&.{ .{ .of = "a.example" }, .{ .of = "a.example", .owner = "b.example" } }, "a.example", 443, 1, 600, null);
    try Zone.expect(&.{.{ .of = "a.example", .owner = "a b" }}, "a.example", 443, 1, 300, null);

    // A name with the prefix would be too long: nothing to ask for.
    const long = @as([63]u8, @splat('a')) ++ "." ++ @as([63]u8, @splat('a')) ++ "." ++ @as([63]u8, @splat('a')) ++ "." ++ @as([61]u8, @splat('a'));
    try Zone.expect(&.{}, long, 443, 1, 300, null);
    try Zone.expect(&.{}, long, 444, 0, 300, null);

    var z: Zone = .{ .records = &.{alias}, .fails_at = 1 };
    try testing.expectError(error.Failed, z.resolves("a.example", 443));
}

test "an origin: the best of several records, and a draw among equals" {
    const Rr = Zone.Rr;
    // The first that offers HTTP/3 and can be used, by its priority and not by its place in the answer.
    try Zone.expect(&.{
        .{ .of = "a", .priority = 3, .target = "third" },
        .{ .of = "a", .priority = 1, .target = "h2", .params = h2 },
        .{ .of = "a", .priority = 2, .target = "second" },
        .{ .of = "a", .priority = 65535, .target = "last" },
    }, "a", 443, 1, 600, .{ "second", 443 });

    const equals = [_]Rr{ .{ .of = "a", .target = "x" }, .{ .of = "a", .target = "y" }, .{ .of = "a", .target = "z" } };
    const aliases = [_]Rr{ .{ .of = "b", .priority = 0, .target = "x", .params = "" }, .{ .of = "b", .priority = 0, .target = "y", .params = "" }, .{ .of = "b", .priority = 0, .target = "z", .params = "" }, .{ .of = "x" }, .{ .of = "y" }, .{ .of = "z" } };
    var prng: std.Random.DefaultPrng = .init(1);
    for ([_][]const Rr{ &equals, &aliases }, [_][]const u8{ "a", "b" }) |records, host| {
        var seen: [3]u32 = @splat(0);
        for (0..300) |_| {
            var zone: Zone = .{ .records = records };
            const o = try resolve(&.{ .ctx = &zone, .ask = Zone.ask }, testing.io, prng.random(), host, 443);
            seen[o.place.?.host.slice()[0] - 'x'] += 1;
        }
        // Each a third, by far not exactly.
        for (seen) |n| try testing.expect(n > 60);
    }
}

test "whatever comes: no octets of an answer do harm" {
    var prng: std.Random.DefaultPrng = .init(testing.random_seed);
    const r = prng.random();
    var buf: [700]u8 = undefined;
    const seed = testRdata(&buf, 1, "svc.example", "\x00\x00\x00\x02\x00\x01" ++ both ++ nda ++ port_444);
    for (0..20_000) |_| {
        var a: Answer = .{ .random = r };
        for (0..3) |_| {
            var mine: [64]u8 = undefined;
            @memcpy(mine[0..seed.len], seed);
            for (0..r.uintLessThan(u8, 4)) |_| mine[r.uintLessThan(usize, seed.len)] = r.int(u8);
            a.add("a", r.int(u32), mine[0..r.uintAtMost(usize, seed.len)]);
        }
        if (a.best) |b| try testing.expect(b.usable and b.priority != 0 and (b.target == null or b.target.?.len != 0));
    }
}
