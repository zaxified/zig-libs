// SPDX-License-Identifier: MIT

//! `Alt-Svc` (RFC 7838) for a client: what the field says about HTTP/3, and a bounded memory of where each origin
//! serves it, how long that holds, and where it did not work. The DNS may say it too (`https_records.zig`), and has a place in the same
//! memory: one for each origin, whoever filled it.
//!
//! An alternative says only where to connect. Who answers there has to prove to be the ORIGIN
//! (section 2.1); that is for whoever connects.

const std = @import("std");
const https_records = @import("https_records.zig");
const Io = std.Io;
const Allocator = std.mem.Allocator;

/// How long an alternative is good without `ma` (section 3.1).
pub const default_age_s = 24 * 60 * 60;

/// The longest host of an alternative that is kept: a name of the DNS, or an address.
pub const max_host = 253;

pub const Alternative = struct {
    /// Empty: the origin's own. IPv6 without brackets.
    host: []const u8,
    port: u16,
    /// Seconds.
    max_age: u64 = default_age_s,
};

pub const Said = union(enum) {
    /// `clear`: whatever was known is no more.
    clear,
    /// The first alternative with HTTP/3.
    h3: Alternative,
    /// There are alternatives, and none with HTTP/3.
    other,
    /// Not the grammar of RFC 7838, or an alternative with HTTP/3 nobody could connect to: as if the
    /// field were not there.
    invalid,
};

/// A field that came in several lines is one list (RFC 9110 section 5.3). Give it all of them in their order; it keeps
/// what counts so far and nothing else, however many there are.
pub const Field = struct {
    said: ?Said = null,

    pub fn add(f: *Field, line: []const u8) void {
        // Nothing but empty members of the list.
        if (std.mem.trim(u8, line, " \t,").len == 0) return;
        const next = parse(line);
        const before = f.said orelse {
            f.said = next;
            return;
        };
        f.said = if (before == .invalid or next == .invalid)
            .invalid
        else if (before == .clear or next == .clear)
            // It is no member of a list. Said twice it is as clear as once.
            if (before == .clear and next == .clear) .clear else .invalid
        else if (before == .h3) before else next;
    }
};

/// One field value. The host points into `text`.
pub fn parse(text: []const u8) Said {
    var p: Parser = .{ .rest = text };
    p.space();
    // Case-sensitive (section 3).
    if (std.mem.eql(u8, std.mem.trim(u8, p.rest, " \t"), "clear")) return .clear;
    var found: ?Alternative = null;
    var any = false;
    while (true) {
        p.space();
        // Empty members of a list are legal (RFC 9110 section 5.6.1).
        if (p.take(',')) continue;
        if (p.rest.len == 0) break;
        const id = p.token() orelse return .invalid;
        if (!p.take('=')) return .invalid;
        const authority = p.quoted() orelse return .invalid;
        var age: u64 = default_age_s;
        while (true) {
            p.space();
            if (!p.take(';')) break;
            p.space();
            const name = p.token() orelse return .invalid;
            if (!p.take('=')) return .invalid;
            const value = if (p.rest.len != 0 and p.rest[0] == '"') p.quoted() orelse return .invalid else p.token() orelse return .invalid;
            if (std.ascii.eqlIgnoreCase(name, "ma")) age = seconds(value) orelse return .invalid;
        }
        if (p.rest.len != 0 and p.rest[0] != ',') return .invalid;
        any = true;
        if (found != null or !std.mem.eql(u8, id, "h3")) continue;
        // One that nobody can connect to is passed over; the next may do.
        const at = splitAuthority(authority) orelse continue;
        found = .{ .host = at.host, .port = at.port, .max_age = age };
    }
    if (found) |a| return .{ .h3 = a };
    return if (any) .other else .invalid;
}

/// delta-seconds; as large as it gets when it does not fit (RFC 9111 section 1.2.2).
fn seconds(text: []const u8) ?u64 {
    if (text.len == 0) return null;
    var n: u64 = 0;
    for (text) |c| {
        if (c < '0' or c > '9') return null;
        n = n *| 10 +| (c - '0');
    }
    return n;
}

fn splitAuthority(text: []const u8) ?struct { host: []const u8, port: u16 } {
    const colon = std.mem.findScalarLast(u8, text, ':') orelse return null;
    const digits = text[colon + 1 ..];
    for (digits) |c| if (c < '0' or c > '9') return null;
    const port = std.fmt.parseInt(u16, digits, 10) catch return null;
    if (port == 0) return null;
    var host = text[0..colon];
    if (host.len != 0 and host[0] == '[') {
        if (host[host.len - 1] != ']') return null;
        host = host[1 .. host.len - 1];
        _ = Io.net.IpAddress.parseIp6(host, port) catch return null;
        return .{ .host = host, .port = port };
    }
    if (host.len > max_host) return null;
    for (host) |c| switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_' => {},
        else => return null,
    };
    return .{ .host = host, .port = port };
}

const Parser = struct {
    rest: []const u8,

    fn space(p: *Parser) void {
        p.rest = std.mem.trimStart(u8, p.rest, " \t");
    }

    fn take(p: *Parser, c: u8) bool {
        if (p.rest.len == 0 or p.rest[0] != c) return false;
        p.rest = p.rest[1..];
        return true;
    }

    fn token(p: *Parser) ?[]const u8 {
        var n: usize = 0;
        while (n < p.rest.len) : (n += 1) switch (p.rest[n]) {
            'a'...'z', 'A'...'Z', '0'...'9', '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => {},
            else => break,
        };
        if (n == 0) return null;
        defer p.rest = p.rest[n..];
        return p.rest[0..n];
    }

    /// What is between the quotes. Escapes are legal but no host has a use for one, so they stay as they are and
    /// what holds one is no authority.
    fn quoted(p: *Parser) ?[]const u8 {
        if (!p.take('"')) return null;
        var n: usize = 0;
        while (n < p.rest.len) : (n += 1) switch (p.rest[n]) {
            '"' => {
                defer p.rest = p.rest[n + 1 ..];
                return p.rest[0..n];
            },
            '\\' => n += 1,
            else => {},
        };
        return null;
    }
};

/// Why an alternative is left alone. A later one takes away what an earlier one does not.
pub const Why = enum {
    /// No connection in the time a request has for it. One that comes after all lifts it.
    late,
    /// There was a connection, or none could be, and no request was served. An answer lifts it.
    failed,
    /// 421: it does not speak for the origin. Nothing lifts it, and the offer is gone with it: the origin has to make
    /// it again (RFC 7838 section 6).
    misdirected,
};

/// The clock of `Cache`.
pub fn nanoseconds(io: Io) u64 {
    return @intCast(@max(0, Io.Clock.awake.now(io).nanoseconds));
}

/// What origins said, and the DNS about them. Times are of a monotonic clock, in nanoseconds. Any thread.
pub const Cache = struct {
    gpa: Allocator,
    io: Io,
    /// How long an alternative that did not work is left alone.
    broken_ns: u64,
    /// The DNS is asked where nothing better is known. Before the first use.
    asks_dns: bool = false,
    lock: Io.Mutex = .init,
    entries: []Entry,
    used: usize = 0,
    /// Of addresses that callers give, as many as there are entries at most.
    marks: []Mark,
    marked: usize = 0,

    /// An offer did not work at the addresses of one list. That is no word about the origin's own, nor the other way round.
    const Mark = struct {
        id: Id,
        until: u64,
        why: Why,

        const Hash = std.crypto.hash.sha2.Sha256;
        const Id = [Hash.digest_length]u8;

        /// `list` is `client_addresses.Pin.key`.
        fn idOf(origin: []const u8, list: []const u8) Id {
            var h: Hash = .init(.{});
            // There is no 0 in a name.
            h.update(origin);
            h.update("\x00");
            h.update(list);
            return h.finalResult();
        }
    };

    const Entry = struct {
        /// "host:port", lower case.
        origin: Text,
        by: By = .alt_svc,
        /// Empty: the DNS has nothing about HTTP/3 there, or the origin took back all it said. That is no alternative.
        host: Text,
        port: u16,
        expires: u64,
        /// The DNS is to be asked again. Until there is an answer what is known goes on being used, up to `expires`.
        ask_at: u64 = std.math.maxInt(u64),
        /// It did not work, and is not tried before.
        broken_until: u64 = 0,
        /// Of `broken_until`.
        why: Why = .late,
        touched: u64,
    };

    const Text = struct {
        buf: [max_host + 1 + 5]u8 = undefined,
        len: u16 = 0,

        fn of(text: []const u8) Text {
            var t: Text = .{ .len = @intCast(text.len) };
            for (t.buf[0..text.len], text) |*to, c| to.* = std.ascii.toLower(c);
            return t;
        }

        fn slice(t: *const Text) []const u8 {
            return t.buf[0..t.len];
        }
    };

    pub const Found = struct {
        text: Text,
        port: u16,
        by: By,

        /// Lower case; the origin's own if the alternative named none.
        pub fn host(f: *const Found) []const u8 {
            return f.text.slice();
        }
    };

    /// Who made an offer.
    pub const By = enum {
        /// The origin itself, over TLS.
        alt_svc,
        /// Anybody who can forge an answer of the DNS.
        dns,
    };

    pub const Look = struct {
        what: union(enum) {
            /// Nothing at all.
            unknown,
            /// No HTTP/3, for now.
            no,
            yes: Found,
        },
        /// It is time to ask the DNS. Said once; the next time a minute later, if no answer comes.
        ask: bool = false,
    };

    /// Between two questions to the DNS about one origin, at least and at most.
    const min_ask_s = 60;
    const max_ask_s = 24 * 60 * 60;
    /// How long what the DNS said is used behind its time, while it is asked again (as RFC 8767 has it for a resolver).
    const stale_s = 24 * 60 * 60;

    pub fn init(gpa: Allocator, io: Io, most: u32, broken_ns: u64) error{OutOfMemory}!Cache {
        const entries = try gpa.alloc(Entry, most);
        errdefer gpa.free(entries);
        return .{ .gpa = gpa, .io = io, .broken_ns = broken_ns, .entries = entries, .marks = try gpa.alloc(Mark, most) };
    }

    pub fn deinit(c: *Cache) void {
        c.gpa.free(c.entries);
        c.gpa.free(c.marks);
        c.* = undefined;
    }

    fn find(c: *Cache, key: []const u8) ?*Entry {
        for (c.entries[0..c.used]) |*e| if (std.mem.eql(u8, e.origin.slice(), key)) return e;
        return null;
    }

    fn drop(c: *Cache, e: *Entry) void {
        c.used -= 1;
        e.* = c.entries[c.used];
    }

    fn keyOf(buf: *Text, host: []const u8, port: u16) ?[]const u8 {
        if (host.len > max_host) return null;
        buf.* = .of(host);
        const tail = std.mem.print(buf.buf[host.len..], ":{d}", .{port}) catch unreachable;
        buf.len += @intCast(tail.len);
        return buf.slice();
    }

    /// `text`: one value of `Alt-Svc` from the origin `host`:`port`. `age_s`: how old the answer was that brought
    /// it (`Age`); so much is off its time.
    pub fn learn(c: *Cache, host: []const u8, port: u16, text: []const u8, age_s: u64, now: u64) void {
        c.note(host, port, parse(text), age_s, now);
    }

    /// The same for a field that was read already.
    pub fn note(c: *Cache, host: []const u8, port: u16, said: Said, age_s: u64, now: u64) void {
        if (said == .invalid) return;
        var buf: Text = .{};
        const key = keyOf(&buf, host, port) orelse return;
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const known = c.find(key);
        // What the DNS said is not taken back by who only says nothing about HTTP/3.
        const mine = if (known) |e| if (e.by == .alt_svc) e else null else null;
        const a = switch (said) {
            .h3 => |a| a,
            // A new field takes the place of all that was said before (section 3.1).
            .other => return if (mine) |e| c.drop(e),
            .clear => {
                // The origin has the last word, over TLS: the DNS is not asked for a while either.
                if (c.asks_dns) {
                    const e = known orelse c.room(now) orelse return;
                    const over = now +| c.broken_ns;
                    e.* = .{ .origin = buf, .by = .dns, .host = .{}, .port = 0, .expires = over, .broken_until = over, .why = .misdirected, .touched = now };
                } else if (known) |e| c.drop(e);
                return;
            },
            .invalid => unreachable,
        };
        if (a.max_age <= age_s) return if (mine) |e| c.drop(e);
        const where = if (a.host.len == 0) host else a.host;
        // "HTTP/3 at my own place", and the DNS says where that place is (RFC 9460 section 9.3). Both hold.
        if (known) |e| if (e.by == .dns and e.host.len != 0 and now < e.expires and now >= e.broken_until and
            a.port == port and std.ascii.eqlIgnoreCase(where, host)) return;
        const expires = now +| (a.max_age - age_s) *| std.time.ns_per_s;
        if (known) |e| {
            // The same one said again is no reason to try it again.
            const same = e.port == a.port and std.ascii.eqlIgnoreCase(e.host.slice(), where);
            e.* = .{ .origin = e.origin, .host = .of(where), .port = a.port, .expires = expires, .touched = now, .broken_until = if (same) e.broken_until else 0, .why = e.why };
            return;
        }
        const e = c.room(now) orelse return;
        e.* = .{ .origin = buf, .host = .of(where), .port = a.port, .expires = expires, .touched = now };
    }

    /// A free entry, or the one that is over or was not used for longest.
    fn room(c: *Cache, now: u64) ?*Entry {
        if (c.used < c.entries.len) {
            c.used += 1;
            return &c.entries[c.used - 1];
        }
        var oldest: ?*Entry = null;
        for (c.entries) |*e| {
            if (e.expires <= now) return e;
            if (oldest == null or e.touched < oldest.?.touched) oldest = e;
        }
        return oldest;
    }

    /// Where the origin serves HTTP/3, if that is known, still holds, and worked the last time.
    pub fn look(c: *Cache, host: []const u8, port: u16, now: u64) Look {
        return c.lookFor(host, port, now, true);
    }

    /// `asks`: the caller asks the DNS when he is told to. Else somebody after him is.
    fn lookFor(c: *Cache, host: []const u8, port: u16, now: u64, asks: bool) Look {
        var buf: Text = .{};
        const key = keyOf(&buf, host, port) orelse return .{ .what = .no };
        const nothing: Look = .{ .what = .unknown, .ask = true };
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const e = c.find(key) orelse return nothing;
        if (e.expires <= now) {
            c.drop(e);
            return nothing;
        }
        const due = asks and e.by == .dns and now >= e.ask_at;
        if (due) e.ask_at = now +| min_ask_s * std.time.ns_per_s;
        // "Nothing there" is in use as well: without it the next request would wait for the DNS.
        if (e.host.len == 0 or now >= e.broken_until) e.touched = now;
        if (now < e.broken_until or e.host.len == 0) return .{ .what = .no, .ask = due };
        return .{ .what = .{ .yes = .{ .text = e.host, .port = e.port, .by = e.by } }, .ask = due };
    }

    /// `look`, for who only wants to know where, and asks nobody.
    pub fn get(c: *Cache, host: []const u8, port: u16, now: u64) ?Found {
        return switch (c.lookFor(host, port, now, false).what) {
            .yes => |f| f,
            .no, .unknown => null,
        };
    }

    /// `get`, for who goes to the addresses of `list` and to no other: what counts is how it went there, and not at those
    /// that are looked up.
    pub fn getAt(c: *Cache, host: []const u8, port: u16, list: []const u8, now: u64) ?Found {
        var buf: Text = .{};
        const key = keyOf(&buf, host, port) orelse return null;
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const e = c.find(key) orelse return null;
        if (e.expires <= now or e.host.len == 0) return null;
        if (c.findMark(&Mark.idOf(key, list))) |m| if (now < m.until) return null;
        e.touched = now;
        return .{ .text = e.host, .port = e.port, .by = e.by };
    }

    /// `broke`, at the addresses of `list`. Nobody else hears of it.
    pub fn brokeAt(c: *Cache, host: []const u8, port: u16, list: []const u8, why: Why, now: u64) void {
        var buf: Text = .{};
        const id = Mark.idOf(keyOf(&buf, host, port) orelse return, list);
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const m = c.findMark(&id) orelse c.markRoom() orelse return;
        if (std.mem.eql(u8, &m.id, &id) and now < m.until and @backingInt(m.why) > @backingInt(why)) return;
        m.* = .{ .id = id, .until = now +| c.broken_ns, .why = why };
    }

    /// `works`, at the addresses of `list`.
    pub fn worksAt(c: *Cache, host: []const u8, port: u16, list: []const u8, at_most: Why) void {
        var buf: Text = .{};
        const id = Mark.idOf(keyOf(&buf, host, port) orelse return, list);
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const m = c.findMark(&id) orelse return;
        if (@backingInt(m.why) > @backingInt(at_most)) return;
        c.marked -= 1;
        m.* = c.marks[c.marked];
    }

    fn findMark(c: *Cache, id: *const Mark.Id) ?*Mark {
        for (c.marks[0..c.marked]) |*m| if (std.mem.eql(u8, &m.id, id)) return m;
        return null;
    }

    /// A free one, or the oldest: all are good for the same time.
    fn markRoom(c: *Cache) ?*Mark {
        if (c.marked < c.marks.len) {
            const m = &c.marks[c.marked];
            m.* = .{ .id = @splat(0), .until = 0, .why = .late };
            c.marked += 1;
            return m;
        }
        var oldest: ?*Mark = null;
        for (c.marks) |*m| if (oldest == null or m.until < oldest.?.until) {
            oldest = m;
        };
        return oldest;
    }

    /// What the DNS answered about `host`:`port`; null: it did not.
    pub fn noteDns(c: *Cache, host: []const u8, port: u16, answer: ?https_records.Outcome, now: u64) void {
        var buf: Text = .{};
        const key = keyOf(&buf, host, port) orelse return;
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        var known = c.find(key);
        if (known) |e| if (e.expires <= now) {
            c.drop(e);
            known = null;
        };
        if (known) |e| {
            // Meanwhile the origin has spoken for itself.
            if (e.by == .alt_svc or (now < e.broken_until and e.why == .misdirected)) return;
            // What is known goes on until its end, and `look` has said when to ask again.
            if (answer == null) return;
        }
        const ttl_s = if (answer) |a| std.math.clamp(a.ttl_s, min_ask_s, max_ask_s) else min_ask_s;
        const ask_at = now +| @as(u64, ttl_s) * std.time.ns_per_s;
        const place = if (answer) |a| a.place else null;
        const e = known orelse c.room(now) orelse return;
        var new: Entry = .{
            .origin = buf,
            .by = .dns,
            .host = if (place) |*p| .of(p.host.slice()) else .{},
            .port = if (place) |p| p.port else 0,
            .expires = ask_at +| stale_s * std.time.ns_per_s,
            .ask_at = ask_at,
            .touched = now,
        };
        // The same one said again is no reason to try it again.
        if (known != null and new.port == e.port and std.mem.eql(u8, new.host.slice(), e.host.slice())) {
            new.broken_until = e.broken_until;
            new.why = e.why;
        }
        e.* = new;
    }

    /// The alternative at `alt_host`:`alt_port` did not work: it is left alone for a while.
    pub fn broke(c: *Cache, host: []const u8, port: u16, alt_host: []const u8, alt_port: u16, why: Why, now: u64) void {
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const e = c.findAlternative(host, port, alt_host, alt_port) orelse return;
        // What is known already says more.
        if (now < e.broken_until and @backingInt(e.why) > @backingInt(why)) return;
        e.why = why;
        e.broken_until = now +| c.broken_ns;
        if (why == .misdirected) {
            e.expires = e.broken_until;
            // Nor is the DNS asked before.
            e.ask_at = std.math.maxInt(u64);
        }
    }

    /// It works after all, as far as that says something about `at_most` and what is less.
    pub fn works(c: *Cache, host: []const u8, port: u16, alt_host: []const u8, alt_port: u16, at_most: Why) void {
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        const e = c.findAlternative(host, port, alt_host, alt_port) orelse return;
        if (@backingInt(e.why) <= @backingInt(at_most)) e.broken_until = 0;
    }

    /// Under the lock. Null also when the origin has named another one meanwhile.
    fn findAlternative(c: *Cache, host: []const u8, port: u16, alt_host: []const u8, alt_port: u16) ?*Entry {
        var buf: Text = .{};
        const e = c.find(keyOf(&buf, host, port) orelse return null) orelse return null;
        return if (e.port == alt_port and std.ascii.eqlIgnoreCase(e.host.slice(), alt_host)) e else null;
    }

    pub fn count(c: *Cache) usize {
        c.lock.lockUncancelable(c.io);
        defer c.lock.unlock(c.io);
        return c.used;
    }
};

const testing = std.testing;

fn expectAlt(text: []const u8, host: []const u8, port: u16, age: u64) !void {
    const said = parse(text);
    testing.expect(said == .h3) catch |err| {
        std.debug.print("'{s}' is {t}\n", .{ text, said });
        return err;
    };
    try testing.expectEqualStrings(host, said.h3.host);
    try testing.expectEqual(port, said.h3.port);
    try testing.expectEqual(age, said.h3.max_age);
}

test "parse: the examples of RFC 7838, and what servers send" {
    try expectAlt("h3=\":443\"; ma=86400", "", 443, 86400);
    try expectAlt("h3=\":443\"", "", 443, default_age_s);
    try expectAlt("h2=\"alt.example.com:8000\", h3=\"new.example.org:80\"; persist=1; ma=5", "new.example.org", 80, 5);
    try expectAlt("h3=\":443\";ma=2592000,h3-29=\":443\";ma=2592000", "", 443, 2592000);
    try expectAlt(" , ,h3-Q050=\":1\", h3=\"[2001:db8::1]:8443\";MA=\"7\" ,", "2001:db8::1", 8443, 7);
    try expectAlt("h3=\":443\"; ma=99999999999999999999999", "", 443, std.math.maxInt(u64));
    // Of two the first one, and one that cannot be is passed over.
    try expectAlt("h3=\":1\", h3=\":2\"", "", 1, default_age_s);
    try expectAlt("h3=\"nowhere\", h3=\":2\"", "", 2, default_age_s);
    try testing.expectEqual(Said.clear, parse("clear"));
    try testing.expectEqual(Said.clear, parse("  clear\t"));
    try testing.expectEqual(Said.other, parse("h2=\":443\""));
    // The protocol's name is no less exact than ALPN (section 3), and %-escaped only where it has to be.
    try testing.expectEqual(Said.other, parse("H3=\":443\""));
}

test "several lines are one list" {
    const Case = struct { lines: []const []const u8, port: u16 = 0, said: std.meta.Tag(Said) = .h3 };
    for ([_]Case{
        .{ .lines = &.{ "h2=\":1\"", "h3=\":2\"" }, .port = 2 },
        .{ .lines = &.{ "h2=\":1\"", "", " , ", "h3=\":2\"", "h3=\":3\"" }, .port = 2 },
        .{ .lines = &.{ "h3=\":2\"", "h2=\":1\"" }, .port = 2 },
        .{ .lines = &.{ "h3=\"nowhere\"", "h3=\":3\"" }, .port = 3 },
        .{ .lines = &.{ "h2=\":1\"", "h2=\":2\"" }, .said = .other },
        .{ .lines = &.{ "clear", "clear" }, .said = .clear },
        .{ .lines = &.{ "clear", "h3=\":2\"" }, .said = .invalid },
        .{ .lines = &.{ "h3=\":2\"", "clear" }, .said = .invalid },
        .{ .lines = &.{ "h3=\":2\"", "h3=:2" }, .said = .invalid },
        .{ .lines = &.{ "h3=:2", "h3=\":2\"" }, .said = .invalid },
    }) |case| {
        var f: Field = .{};
        for (case.lines) |line| f.add(line);
        try testing.expectEqual(case.said, std.meta.activeTag(f.said.?));
        if (case.said == .h3) try testing.expectEqual(case.port, f.said.?.h3.port);
    }
    var none: Field = .{};
    none.add(" ,");
    try testing.expectEqual(null, none.said);
}

test "parse: what is not the grammar says nothing" {
    for ([_][]const u8{
        "",                    ",",                     "Clear",                "clear, h3=\":443\"",
        "h3",                  "h3=",                   "h3=:443",              "h3=\":443",
        "h3=\":443\\",         "h3=\":443\" ma=5",      "h3=\":443\"; ma",      "h3=\":443\"; ma=",
        "h3=\":443\"; ma=-1",  "h3=\":443\"; ma=1x",    "=\":443\"",            "h3 =\":443\"",
        "h3=\":443\"; ma=\"5", "h3=\":443\" h2=\":1\"", "h3=\":443\", h2=\":1", "h3=\":443\"; =5",
    }) |text| testing.expectEqual(Said.invalid, parse(text)) catch |err| {
        std.debug.print("'{s}'\n", .{text});
        return err;
    };
    // Grammar, but nowhere to go.
    for ([_][]const u8{
        "h3=\"\"",              "h3=\"host\"",    "h3=\":\"",       "h3=\":0\"",         "h3=\":65536\"",
        "h3=\":+1\"",           "h3=\":1_0\"",    "h3=\"[::1:1\"",  "h3=\"::1:443\"",    "h3=\"[host]:1\"",
        "h3=\"a b:443\"",       "h3=\"a/b:443\"", "h3=\"u@h:443\"", "h3=\"a\\\"b:443\"", "h3=\"" ++ @as([254]u8, @splat('a')) ++ ":1\"",
        "h3=\"a\r\nx: y:443\"",
    }) |text| testing.expectEqual(Said.other, parse(text)) catch |err| {
        std.debug.print("'{s}'\n", .{text});
        return err;
    };
}

test "cache: what is said holds for its time, for that origin, and the last word counts" {
    const s = std.time.ns_per_s;
    var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
    defer c.deinit();
    c.learn("A.example", 443, "h3=\":443\"; ma=100", 0, 10 * s);
    try testing.expectEqual(443, c.get("a.EXAMPLE", 443, 10 * s).?.port);
    try testing.expectEqual(null, c.get("a.example", 444, 10 * s));
    try testing.expectEqual(null, c.get("b.example", 443, 10 * s));
    try testing.expect(c.get("a.example", 443, 110 * s - 1) != null);
    try testing.expectEqual(null, c.get("a.example", 443, 110 * s));
    try testing.expectEqual(0, c.count());

    // How old the answer was is off its time.
    c.learn("a.example", 443, "h3=\"other.example:8443\"; ma=100", 40, 0);
    try testing.expectEqualStrings("other.example", c.get("a.example", 443, 60 * s - 1).?.host());
    try testing.expectEqual(null, c.get("a.example", 443, 60 * s));
    c.learn("a.example", 443, "h3=\":443\"; ma=100", 100, 0);
    try testing.expectEqual(0, c.count());

    for ([_][]const u8{ "clear", "h2=\":443\"", "h3=\":443\"; ma=0" }) |gone| {
        c.learn("a.example", 443, "h3=\":443\"", 0, 0);
        c.learn("a.example", 443, "h3=garbage", 0, 0);
        try testing.expectEqual(1, c.count());
        c.learn("a.example", 443, gone, 0, 0);
        try testing.expectEqual(0, c.count());
    }
}

test "cache: an alternative that did not work is left alone for a while, also when it is said again" {
    const s = std.time.ns_per_s;
    var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
    defer c.deinit();
    c.learn("a.example", 443, "h3=\":443\"", 0, 0);
    try testing.expectEqualStrings("a.example", c.get("a.example", 443, 0).?.host());
    c.broke("a.example", 443, "a.example", 443, .late, 0);
    try testing.expectEqual(null, c.get("a.example", 443, 300 * s - 1));
    c.learn("a.example", 443, "h3=\":443\"", 0, s);
    try testing.expectEqual(null, c.get("a.example", 443, 300 * s - 1));
    try testing.expect(c.get("a.example", 443, 300 * s) != null);

    // Another one is another matter, and a late verdict about the first is not about it.
    c.broke("a.example", 443, "A.example", 443, .late, 0);
    c.learn("a.example", 443, "h3=\":444\"", 0, 0);
    try testing.expectEqual(444, c.get("a.example", 443, 0).?.port);
    c.broke("a.example", 443, "A.example", 443, .late, 0);
    try testing.expectEqual(444, c.get("a.example", 443, 0).?.port);

    c.broke("a.example", 443, "a.example", 444, .late, 0);
    try testing.expectEqual(null, c.get("a.example", 443, 0));
    c.works("a.example", 443, "a.example", 444, .late);
    try testing.expect(c.get("a.example", 443, 0) != null);
}

test "cache: what lifts a mark depends on why it is there" {
    const s = std.time.ns_per_s;
    const whys = std.enums.values(Why);
    for (whys) |first| for (whys) |second| for ([_]Why{ .late, .failed }) |sign| {
        errdefer std.debug.print("{t}, {t}, then lifted up to {t}\n", .{ first, second, sign });
        var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
        defer c.deinit();
        c.learn("a", 443, "h3=\":1\"", 0, 0);
        c.broke("a", 443, "a", 1, first, 0);
        c.broke("a", 443, "a", 1, second, s);
        c.works("a", 443, "a", 1, sign);
        // The graver of the two counts, in whatever order they came.
        const why: Why = if (@backingInt(first) > @backingInt(second)) first else second;
        try testing.expectEqual(@backingInt(why) <= @backingInt(sign), c.get("a", 443, 2 * s) != null);
        // Over is over, but for a 421, after which the origin has to say it again.
        try testing.expectEqual(why != .misdirected, c.get("a", 443, 301 * s) != null);
    };

    var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
    defer c.deinit();
    c.learn("a", 443, "h3=\":1\"", 0, 0);
    c.broke("a", 443, "a", 1, .misdirected, 0);
    c.learn("a", 443, "h3=\":1\"", 0, s);
    try testing.expectEqual(null, c.get("a", 443, 300 * s - 1));
    try testing.expectEqual(1, c.get("a", 443, 300 * s).?.port);
}

test "cache: bounded; who was not used for longest makes room, and first who is over" {
    var c: Cache = try .init(testing.allocator, testing.io, 3, 1);
    defer c.deinit();
    for ([_][]const u8{ "a", "b", "c" }, 1..) |host, now| c.learn(host, 443, "h3=\":443\"", 0, now);
    _ = c.get("a", 443, 5);
    c.learn("d", 443, "h3=\":443\"; ma=1", 0, 6);
    try testing.expectEqual(3, c.count());
    try testing.expectEqual(null, c.get("b", 443, 7));
    for ([_][]const u8{ "a", "c", "d" }) |host| try testing.expect(c.get(host, 443, 7) != null);
    const late = 2 * std.time.ns_per_s;
    c.learn("e", 443, "h3=\":443\"", 0, late);
    for ([_][]const u8{ "a", "c", "e" }) |host| try testing.expect(c.get(host, 443, late) != null);
    try testing.expectEqual(null, c.get("d", 443, late));

    // A name longer than any is not kept, and does not harm.
    const long: [max_host + 1]u8 = @splat('x');
    c.learn(&long, 443, "h3=\":443\"", 0, late);
    try testing.expectEqual(null, c.get(&long, 443, late));
    c.learn(long[1..], 65535, "h3=\"" ++ @as([max_host]u8, @splat('y')) ++ ":65535\"", 0, late);
    try testing.expectEqual(65535, c.get(long[1..], 65535, late).?.port);

    var none: Cache = try .init(testing.allocator, testing.io, 0, 1);
    defer none.deinit();
    none.learn("a", 443, "h3=\":443\"", 0, 0);
    try testing.expectEqual(null, none.get("a", 443, 0));
}

fn offered(host: []const u8, port: u16, ttl_s: u32) https_records.Outcome {
    return .{ .place = .{ .host = https_records.Name.of(host).?, .port = port }, .ttl_s = ttl_s };
}

test "cache: what the DNS says is used up to a day behind its time, and asked for again when that is over" {
    const s = std.time.ns_per_s;
    var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
    defer c.deinit();
    c.asks_dns = true;
    const nothing = c.look("a", 443, 0);
    try testing.expect(nothing.what == .unknown and nothing.ask);
    c.noteDns("A", 443, offered("b", 444, 100), 0);
    const fresh = c.look("a", 443, 100 * s - 1);
    try testing.expectEqualStrings("b", fresh.what.yes.host());
    try testing.expectEqual(444, fresh.what.yes.port);
    try testing.expect(fresh.what.yes.by == .dns and !fresh.ask);
    // One is told to ask, and nobody else for a minute.
    for ([_]bool{ true, false }) |ask| {
        const stale = c.look("a", 443, 100 * s);
        try testing.expect(stale.what == .yes);
        try testing.expectEqual(ask, stale.ask);
    }
    // No answer: it goes on as it is, and is asked for again.
    c.noteDns("a", 443, null, 101 * s);
    try testing.expect(!c.look("a", 443, 160 * s - 1).ask);
    // Who will not ask takes that from nobody.
    try testing.expect(c.get("a", 443, 160 * s) != null);
    try testing.expect(c.look("a", 443, 160 * s).ask);
    try testing.expect(c.look("a", 443, (24 * 3600 + 100) * s - 1).what == .yes);
    try testing.expect(c.look("a", 443, (24 * 3600 + 100) * s).what == .unknown);

    // "Nothing", and no answer at all, are remembered, too: the latter for a minute.
    c.noteDns("n", 443, .{ .ttl_s = 200 }, 0);
    try testing.expect(c.look("n", 443, 200 * s - 1).what == .no);
    try testing.expect(!c.look("n", 443, 200 * s - 1).ask);
    try testing.expect(c.look("n", 443, 200 * s).ask);
    c.noteDns("f", 443, null, 0);
    try testing.expect(!c.look("f", 443, 60 * s - 1).ask);
    const failed = c.look("f", 443, 60 * s);
    try testing.expect(failed.what == .no and failed.ask);
    c.noteDns("f", 443, offered("f", 443, 100), 60 * s);
    try testing.expect(c.look("f", 443, 60 * s).what == .yes);

    // Times are not taken at their word: not under a minute, not over a day.
    c.noteDns("t", 443, offered("t", 443, 0), 0);
    try testing.expect(!c.look("t", 443, 60 * s - 1).ask);
    c.noteDns("t", 443, offered("t", 443, std.math.maxInt(u32)), 0);
    try testing.expect(c.look("t", 443, 24 * 3600 * s).ask);
    try testing.expect(c.look("t", 443, std.math.maxInt(u64)).what == .unknown);
}

test "cache: the word of the origin and that of the DNS" {
    const s = std.time.ns_per_s;
    // After an offer of the DNS, what the origin says over TLS: who has the entry then, and where it leads.
    const Case = struct { text: []const u8, age_s: u64 = 0, by: ?Cache.By, port: u16 = 0 };
    for ([_]Case{
        // It says nothing about HTTP/3, or takes back what it said itself: not what the DNS said.
        .{ .text = "h2=\":443\"", .by = .dns, .port = 444 },
        .{ .text = "h3=\":5\"; ma=0", .by = .dns, .port = 444 },
        .{ .text = "h3=\":5\"; ma=10", .age_s = 10, .by = .dns, .port = 444 },
        // At its own place, and where that is the DNS says (RFC 9460 section 9.3).
        .{ .text = "h3=\":443\"", .by = .dns, .port = 444 },
        .{ .text = "h3=\"A:443\"", .by = .dns, .port = 444 },
        // Elsewhere.
        .{ .text = "h3=\":5\"", .by = .alt_svc, .port = 5 },
        .{ .text = "h3=\"c:443\"", .by = .alt_svc, .port = 443 },
        .{ .text = "clear", .by = null },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case.text});
        var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
        defer c.deinit();
        c.asks_dns = true;
        c.noteDns("a", 443, offered("b", 444, 1000), 0);
        c.learn("a", 443, case.text, case.age_s, s);
        const got = c.look("a", 443, s);
        try testing.expect(!got.ask);
        try testing.expectEqual(case.by, if (got.what == .yes) got.what.yes.by else null);
        if (case.by != null) try testing.expectEqual(case.port, got.what.yes.port);
        if (case.by == .alt_svc) {
            // An answer that was under way is late.
            c.noteDns("a", 443, offered("b", 444, 1000), 2 * s);
            try testing.expectEqual(.alt_svc, c.get("a", 443, 2 * s).?.by);
        }
    }

    var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
    defer c.deinit();
    c.asks_dns = true;
    // `clear` holds as long as a 421, whatever was known, and against an answer that comes behind it.
    c.learn("a", 443, "clear", 0, 0);
    c.noteDns("a", 443, offered("b", 444, 1000), s);
    try testing.expect(c.look("a", 443, 300 * s - 1).what == .no);
    try testing.expect(c.look("a", 443, 300 * s).what == .unknown);
    // The origin itself may take it back before.
    c.learn("a", 443, "clear", 0, 300 * s);
    c.learn("a", 443, "h3=\":443\"", 0, 301 * s);
    try testing.expectEqual(.alt_svc, c.get("a", 443, 301 * s).?.by);

    // The DNS knew of nothing, or its offer did not work: the origin's own word counts.
    c.noteDns("n", 443, .{}, 0);
    c.learn("n", 443, "h3=\":443\"", 0, 0);
    try testing.expectEqual(.alt_svc, c.get("n", 443, 0).?.by);
    c.noteDns("m", 443, offered("b", 444, 1000), 0);
    c.broke("m", 443, "b", 444, .failed, 0);
    c.learn("m", 443, "h3=\":443\"", 0, 0);
    try testing.expectEqual(443, c.get("m", 443, 0).?.port);
}

test "cache: marks at an offer of the DNS" {
    const s = std.time.ns_per_s;
    for (std.enums.values(Why)) |why| {
        errdefer std.debug.print("{t}\n", .{why});
        var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
        defer c.deinit();
        c.asks_dns = true;
        c.noteDns("a", 443, offered("b", 444, 100), 0);
        c.broke("a", 443, "b", 444, why, 0);
        const left = c.look("a", 443, s);
        try testing.expect(left.what == .no and !left.ask);
        // The DNS says the same again: no reason to try before. Another place is, but not after a 421.
        c.noteDns("a", 443, offered("b", 444, 1000), 100 * s);
        try testing.expect(c.look("a", 443, 300 * s - 1).what == .no);
        c.noteDns("a", 443, offered("b", 445, 1000), 101 * s);
        try testing.expectEqual(why != .misdirected, c.look("a", 443, 102 * s).what == .yes);
        // After a 421 it is asked for anew.
        if (why == .misdirected) try testing.expect(c.look("a", 443, 300 * s).what == .unknown);
    }
}

test "cache: after a 421 the DNS is asked again when the time is over, and not before" {
    const s = std.time.ns_per_s;
    var c: Cache = try .init(testing.allocator, testing.io, 4, 300 * s);
    defer c.deinit();
    c.asks_dns = true;
    c.noteDns("a", 443, offered("b", 444, 60), 0);
    c.broke("a", 443, "b", 444, .misdirected, 0);
    for (1..300) |i| {
        const look = c.look("a", 443, i * s);
        try testing.expect(look.what == .no);
        try testing.expect(!look.ask);
    }
    const over = c.look("a", 443, 300 * s);
    try testing.expect(over.what == .unknown and over.ask);
}

test "cache: marks of lists of addresses are their own, end, and the oldest goes first" {
    const s = std.time.ns_per_s;
    var c: Cache = try .init(testing.allocator, testing.io, 2, 300 * s);
    defer c.deinit();
    try testing.expect(c.getAt("a", 443, "x", 0) == null);
    c.learn("a", 443, "h3=\":443\"", 0, 0);
    c.brokeAt("A", 443, "x", .failed, 0);
    try testing.expect(c.getAt("a", 443, "x", 1) == null);
    try testing.expect(c.getAt("a", 443, "y", 1) != null);
    try testing.expect(c.get("a", 443, 1) != null);
    // Less is no news, and does not begin the time anew.
    c.brokeAt("a", 443, "x", .late, 100 * s);
    c.worksAt("a", 443, "x", .late);
    try testing.expect(c.getAt("a", 443, "x", 300 * s - 1) == null);
    try testing.expect(c.getAt("a", 443, "x", 300 * s) != null);
    c.worksAt("a", 443, "x", .failed);
    try testing.expect(c.getAt("a", 443, "x", 1) != null);
    // What is shared is not for a list, except that there is no offer at all.
    c.broke("a", 443, "a", 443, .failed, 0);
    try testing.expect(c.get("a", 443, 1) == null and c.getAt("a", 443, "x", 1) != null);
    // Room for two.
    for ([_][]const u8{ "x", "y", "z" }, 1..) |list, t| c.brokeAt("a", 443, list, .late, t);
    try testing.expect(c.getAt("a", 443, "x", 4) != null);
    try testing.expect(c.getAt("a", 443, "y", 4) == null and c.getAt("a", 443, "z", 4) == null);
    try testing.expectEqual(2, c.marked);
    c.learn("a", 443, "clear", 0, 5);
    try testing.expect(c.getAt("a", 443, "x", 6) == null);
}
