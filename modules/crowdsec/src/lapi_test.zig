// SPDX-License-Identifier: MIT

//! The module against a stand-in for the daemon on loopback. Its answers have the forms a live daemon of v1.8.3 gave
//! (`tools/README.md`); all addresses are of the documentation ranges.

const std = @import("std");
const accesslog = @import("accesslog");
const clock_lib = @import("clock");
const http = @import("http");
const netaddr = @import("netaddr");
const router = @import("router");
const testkit = @import("testkit");
const crowdsec = @import("root.zig");

const testing = std.testing;
const gpa = testing.allocator;
const Bouncer = crowdsec.Bouncer;
const Signals = crowdsec.Signals;
const Events = crowdsec.Events;

fn ip(text: []const u8) netaddr.Ip {
    return netaddr.parseIp(text).?;
}

const Answer = struct {
    status: u16 = 200,
    body: []const u8 = "",
    location: ?[]const u8 = null,
    /// The connection ends without the end of the body.
    cut: bool = false,
    /// Nothing comes after the body, and no end of it, until `Daemon.goes_on`.
    stands_still: bool = false,
};

const Seen = struct {
    target: []u8,
    /// `name: value` lines of the headers that matter.
    key: []u8,
    agent: []u8,
    body: []u8,
};

/// Answers with what it was given, in that order, and then with the last of it again; remembers what it was asked.
const Daemon = struct {
    threaded: std.Io.Threaded,
    server: http.Server,
    thread: std.Thread,
    client: http.Client,
    url: []u8,
    mutex: std.Io.Mutex = .init,
    answers: std.ArrayList(Answer) = .empty,
    next: usize = 0,
    seen: std.ArrayList(Seen) = .empty,
    count: std.atomic.Value(u32) = .init(0),
    /// Requests from this one on (the first is 1) wait for their answer while it is so.
    silent_from: std.atomic.Value(u32) = .init(never),
    goes_on: std.atomic.Value(bool) = .init(false),
    connections: std.atomic.Value(u32) = .init(0),

    const never = std.math.maxInt(u32);

    fn connected(ctx: ?*anyopaque, _: std.Io.net.IpAddress) http.Server.ConnDecision {
        const d: *Daemon = @ptrCast(@alignCast(ctx.?));
        _ = d.connections.fetchAdd(1, .monotonic);
        return .accept;
    }

    fn start(d: *Daemon) !void {
        d.* = .{ .threaded = .init(gpa, .{}), .server = undefined, .thread = undefined, .client = undefined, .url = undefined };
        errdefer d.threaded.deinit();
        const io_ = d.io();
        d.server = .init(io_, gpa, .{ .handler = handle, .context = d, .on_connect = connected, .on_connect_ctx = d });
        errdefer d.server.deinit();
        d.server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
        d.url = try gpa.print("http://127.0.0.1:{d}", .{d.server.boundAddress().getPort()});
        errdefer gpa.free(d.url);
        d.client = .init(io_, gpa, .{});
        d.thread = try std.Thread.spawn(.{}, serve, .{&d.server});
    }

    fn stop(d: *Daemon) void {
        d.silent_from.store(never, .release);
        d.goes_on.store(true, .release);
        d.client.deinit();
        d.server.shutdown();
        d.thread.join();
        d.server.deinit();
        d.threaded.deinit();
        for (d.seen.items) |s| {
            gpa.free(s.target);
            gpa.free(s.key);
            gpa.free(s.agent);
            gpa.free(s.body);
        }
        d.seen.deinit(gpa);
        d.answers.deinit(gpa);
        gpa.free(d.url);
    }

    fn io(d: *Daemon) std.Io {
        return d.threaded.io();
    }

    fn serve(s: *http.Server) void {
        s.serve() catch {};
    }

    /// From here on.
    fn answer(d: *Daemon, list: []const Answer) !void {
        d.mutex.lockUncancelable(d.io());
        defer d.mutex.unlock(d.io());
        d.answers.clearRetainingCapacity();
        d.next = 0;
        try d.answers.appendSlice(gpa, list);
    }

    fn last(d: *Daemon) Seen {
        d.mutex.lockUncancelable(d.io());
        defer d.mutex.unlock(d.io());
        return d.seen.items[d.seen.items.len - 1];
    }

    /// The first is 1.
    fn request(d: *Daemon, number: usize) Seen {
        d.mutex.lockUncancelable(d.io());
        defer d.mutex.unlock(d.io());
        return d.seen.items[number - 1];
    }

    fn waitCount(d: *Daemon, n: u32) !void {
        for (0..2000) |_| {
            if (d.count.load(.acquire) >= n) return;
            try d.io().sleep(.fromMilliseconds(5), .awake);
        }
        return error.TestTimedOut;
    }

    fn handle(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
        const d: *Daemon = @ptrCast(@alignCast(req.context.?));
        const body = try req.reader().allocRemaining(gpa, .limited(1 << 20));
        const got: Answer = blk: {
            d.mutex.lockUncancelable(d.io());
            defer d.mutex.unlock(d.io());
            try d.seen.append(gpa, .{
                .target = try gpa.dupe(u8, req.target),
                .key = try gpa.dupe(u8, req.header("X-Api-Key") orelse req.header("Authorization") orelse req.header("X-Log-Key") orelse ""),
                .agent = try gpa.dupe(u8, req.header("User-Agent") orelse ""),
                .body = body,
            });
            const a = d.answers.items[@min(d.next, d.answers.items.len - 1)];
            d.next += 1;
            break :blk a;
        };
        const number = d.count.fetchAdd(1, .release) + 1;
        while (number >= d.silent_from.load(.acquire)) try d.io().sleep(.fromMilliseconds(5), .awake);
        res.setStatus(got.status);
        if (got.location) |l| try res.setHeader("Location", l);
        try res.writeAll(got.body);
        if (got.stands_still) {
            try res.flush();
            while (!d.goes_on.load(.acquire)) try d.io().sleep(.fromMilliseconds(5), .awake);
        }
        if (got.cut) {
            try res.flush();
            return error.Cut;
        }
    }
};

const empty: Answer = .{ .body = "{\"new\": [], \"deleted\": []}" };

fn decision(comptime id: []const u8, comptime duration: []const u8, comptime origin: []const u8, comptime scope: []const u8, comptime kind: []const u8, comptime value: []const u8) []const u8 {
    return "{\"duration\":\"" ++ duration ++ "\",\"id\":" ++ id ++ ",\"origin\":\"" ++ origin ++
        "\",\"scenario\":\"manual 'ban' from 'localhost'\",\"scope\":\"" ++ scope ++ "\",\"type\":\"" ++ kind ++
        "\",\"uuid\":\"a5f8b5d2-e360-49f6-8fb7-2ddad9ea481d\",\"value\":\"" ++ value ++ "\"}";
}

fn answerOf(comptime new: []const u8, comptime deleted: []const u8) Answer {
    return .{ .body = "{\"new\": [" ++ new ++ "], \"deleted\": [" ++ deleted ++ "]}" };
}

const sep = ",";
const first_answer = answerOf(
    decision("1", "3h59m58s", "cscli", "Ip", "ban", "192.0.2.10") ++ sep ++
        decision("2", "1h", "CAPI", "Range", "ban", "198.51.100.0/24") ++ sep ++
        decision("3", "30s", "cscli", "Ip", "captcha", "2001:db8::10") ++ sep ++
        decision("4", "1h", "cscli", "Country", "ban", "XX") ++ sep ++
        decision("5", "1h", "cscli", "AS", "ban", "64500"),
    decision("9", "-40s", "cscli", "Ip", "ban", "192.0.2.99"),
);

const Fixture = struct {
    daemon: Daemon,
    clock: clock_lib.ManualClock,
    b: Bouncer,

    fn start(f: *Fixture, options: crowdsec.BouncerOptions) !void {
        try f.daemon.start();
        errdefer f.daemon.stop();
        f.clock = .init(1_000_000 * std.time.ns_per_ms);
        var o = options;
        o.url = f.daemon.url;
        o.clock = f.clock.clock();
        try f.b.init(gpa, f.daemon.io(), &f.daemon.client, o);
    }

    fn stop(f: *Fixture) void {
        f.b.deinit();
        f.daemon.stop();
    }

    fn pass(f: *Fixture, ms: u64) void {
        f.clock.advance(ms * std.time.ns_per_ms);
    }
};

const key = "qzGpS+probe/key=";

// ── Bouncer ─────────────────────────────────────────────────────────────────

test "everything first, then what is new; ended, let go and out of scope" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .component = "probe", .version = "2.1" });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, answerOf(decision("7", "4h", "crowdsec", "Ip", "ban", "192.0.2.20"), decision("1", "0s", "cscli", "Ip", "ban", "192.0.2.10")), empty });

    try testing.expectEqual(crowdsec.Pulled{ .all = true, .new = 3, .passed = 2 }, try f.b.pull());
    const one = f.daemon.last();
    try testing.expectEqualStrings("/v1/decisions/stream?startup=true&dedup=false&scopes=ip,range", one.target);
    try testing.expectEqualStrings(key, one.key);
    try testing.expectEqualStrings("probe/2.1", one.agent);
    try testing.expect(f.b.refuses(ip("192.0.2.10")));
    try testing.expect(f.b.refuses(ip("198.51.100.200")));
    try testing.expect(f.b.refuses(ip("2001:db8::10")));
    try testing.expect(!f.b.refuses(ip("192.0.2.99")));
    const v = f.b.find(ip("192.0.2.10")).?;
    try testing.expectEqual(crowdsec.Kind.ban, v.kind);
    try testing.expectEqualStrings("cscli", f.b.decisions.originName(v.origin));
    try testing.expectEqual((3 * 3600 + 59 * 60 + 58) * 1000, v.left_ms);

    // By its own time, without a word of the daemon.
    f.pass(30_000);
    try testing.expect(!f.b.refuses(ip("2001:db8::10")));

    try testing.expectEqual(crowdsec.Pulled{ .all = false, .new = 1, .deleted = 1 }, try f.b.pull());
    try testing.expectEqualStrings("/v1/decisions/stream?startup=false&dedup=false&scopes=ip,range", f.daemon.last().target);
    try testing.expect(!f.b.refuses(ip("192.0.2.10")));
    try testing.expect(f.b.refuses(ip("192.0.2.20")));
    try testing.expect(f.b.refuses(ip("198.51.100.200")));
    try testing.expectEqual(2, f.b.stats().decisions);

    f.pass(500);
    const s = f.b.stats();
    try testing.expectEqual(8, s.checked);
    try testing.expectEqual(5, s.refused);
    try testing.expectEqual(2, s.pulls);
    try testing.expectEqual(0, s.pulls_failed);
    try testing.expectEqual(500, s.age_ms.?);
}

test "an address with two bans is out until both are let go" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key });
    defer f.stop();
    const short = comptime decision("7", "1h", "cscli", "Ip", "ban", "192.0.2.20");
    const long = comptime decision("8", "2h", "cscli", "Ip", "ban", "192.0.2.20");
    try f.daemon.answer(&.{ answerOf(short ++ sep ++ long, ""), answerOf("", long), answerOf("", long), answerOf("", short) });
    _ = try f.b.pull();
    try testing.expectEqual(8, f.b.find(ip("192.0.2.20")).?.id);
    try testing.expectEqual(1, (try f.b.pull()).deleted);
    try testing.expectEqual(7, f.b.find(ip("192.0.2.20")).?.id);
    // The daemon says it again for a while.
    try testing.expectEqual(0, (try f.b.pull()).deleted);
    try testing.expectEqual(7, f.b.find(ip("192.0.2.20")).?.id);
    _ = try f.b.pull();
    try testing.expectEqual(null, f.b.find(ip("192.0.2.20")));
}

test "after any failure everything is asked for, and until then the set stays" {
    const new = comptime decision("7", "4h", "cscli", "Ip", "ban", "192.0.2.20");
    const failures = [_]struct { Answer, crowdsec.Error }{
        .{ .{ .status = 500, .body = "{\"message\":\"database is locked\"}" }, error.UnexpectedStatus },
        .{ .{ .status = 403, .body = "{\"message\":\"access forbidden\"}" }, error.Denied },
        .{ .{ .status = 401 }, error.Denied },
        .{ .{ .status = 200, .body = "<html>" }, error.Malformed },
        .{ .{ .status = 200, .body = "" }, error.Malformed },
        .{ .{ .status = 200, .body = "{\"new\": [" ++ new ++ "," }, error.Malformed },
        .{ .{ .status = 200, .body = "{\"new\": [" ++ new ++ "]", .cut = true }, error.Unreachable },
        .{ .{ .status = 302, .location = "http://127.0.0.1:1/" }, error.UnexpectedStatus },
        .{ .{ .status = 204 }, error.UnexpectedStatus },
    };
    for (failures) |case| {
        var f: Fixture = undefined;
        try f.start(.{ .api_key = key });
        defer f.stop();
        try f.daemon.answer(&.{ first_answer, case[0], case[0], answerOf(new, "") });
        _ = try f.b.pull();
        for (0..2) |i| {
            if (f.b.pull()) |_| return error.TestUnexpectedResult else |err| {
                // A connection that ends in the middle of a body may be either.
                if (case[0].cut) try testing.expect(err == error.Unreachable or err == error.Malformed) else try testing.expectEqual(case[1], err);
            }
            try testing.expectEqualStrings(if (i == 0) "/v1/decisions/stream?startup=false&dedup=false&scopes=ip,range" else "/v1/decisions/stream?startup=true&dedup=false&scopes=ip,range", f.daemon.last().target);
            try testing.expect(f.b.refuses(ip("192.0.2.10")));
            // Of an answer for everything that did not come to its end nothing is seen.
            if (i == 1) try testing.expectEqual(3 + @as(u32, if (case[0].body.len > 20 and case[0].status == 200) 1 else 0), f.b.stats().decisions);
        }
        try testing.expectEqual(2, f.b.stats().pulls_failed);
        try testing.expect((try f.b.pull()).all);
        try testing.expect(!f.b.refuses(ip("192.0.2.10")));
        try testing.expect(f.b.refuses(ip("192.0.2.20")));
        try testing.expectEqual(1, f.b.stats().decisions);
        // The redirect was not followed, with the key or without.
        try testing.expectEqual(4, f.daemon.count.load(.acquire));
    }
}

test "a daemon that is not there, and what is said until it is" {
    for ([_]bool{ false, true }) |strict| {
        var f: Fixture = undefined;
        try f.start(.{ .api_key = key, .until_known = if (strict) .refuse else .admit });
        defer f.stop();
        // A port nobody listens at: bound, and not listening.
        const there = f.b.base;
        f.b.base = "http://127.0.0.1:1";
        try testing.expectError(error.Unreachable, f.b.pull());
        try testing.expectEqual(null, f.b.stats().age_ms);
        try testing.expectEqual(strict, f.b.refuses(ip("192.0.2.1")));
        try testing.expectEqual(@intFromBool(strict), f.b.stats().refused_unknown);
        f.b.base = there;
        try f.daemon.answer(&.{empty});
        _ = try f.b.pull();
        try testing.expect(!f.b.refuses(ip("192.0.2.1")));
        try testing.expectEqual(@intFromBool(strict), f.b.stats().refused);
    }
}

test "an answer that stands still in the middle is given up" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .silence_ms = 50 });
    defer f.stop();
    try f.daemon.answer(&.{ .{ .body = "{\"new\": [", .stands_still = true }, empty });
    const began = std.Io.Clock.awake.now(f.daemon.io());
    try testing.expectError(error.Unreachable, f.b.pull());
    // By the 50 ms, not by a limit of the client's own.
    try testing.expect(began.durationTo(std.Io.Clock.awake.now(f.daemon.io())).toMilliseconds() < 10_000);
    f.daemon.goes_on.store(true, .release);
    _ = try f.b.pull();
}

test "what ends while the daemon is away takes no room" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, .{ .status = 500 } });
    _ = try f.b.pull();
    f.pass(30_000);
    try testing.expectEqual(3, f.b.stats().decisions);
    try testing.expectError(error.UnexpectedStatus, f.b.pull());
    try testing.expectEqual(2, f.b.stats().decisions);
}

test "a decision that is simulated, over already or not whole is passed over" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key });
    defer f.stop();
    try f.daemon.answer(&.{answerOf(
        "{\"duration\":\"1h\",\"id\":1,\"scope\":\"Ip\",\"type\":\"ban\",\"value\":\"192.0.2.10\",\"simulated\":true}" ++ sep ++
            decision("2", "0s", "cscli", "Ip", "ban", "192.0.2.11") ++ sep ++ "{\"id\":3}",
        "",
    )});
    try testing.expectEqual(crowdsec.Pulled{ .all = true, .passed = 3 }, try f.b.pull());
    try testing.expectEqual(0, f.b.stats().decisions);
}

test "what an answer for everything says is deleted takes nothing out of the set that is in force" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key });
    defer f.stop();
    const one = comptime decision("1", "1h", "cscli", "Ip", "ban", "192.0.2.10");
    try f.daemon.answer(&.{ first_answer, .{ .body = "{\"deleted\": [" ++ one ++ "]" }, answerOf(one, one) });
    _ = try f.b.pull();
    f.b.need_all = true;
    try testing.expectError(error.Malformed, f.b.pull());
    try testing.expect(f.b.refuses(ip("192.0.2.10")));
    try testing.expectEqual(crowdsec.Pulled{ .all = true, .new = 1 }, try f.b.pull());
    try testing.expect(f.b.refuses(ip("192.0.2.10")));
}

test "a long list, as it comes from a live daemon: in chunks" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key });
    defer f.stop();
    var body: std.Io.Writer.Allocating = .init(gpa);
    defer body.deinit();
    const n = 20_000;
    try body.writer.writeAll("{\"new\": [");
    for (0..n) |i| try body.writer.print("{s}{{\"duration\":\"{d}s\",\"id\":{d},\"origin\":\"lists\",\"scenario\":\"example\",\"scope\":\"Ip\",\"type\":\"ban\",\"value\":\"2001:db8::{x}\"}}", .{ if (i == 0) "" else ",", i + 1, i, i });
    try body.writer.writeAll("], \"deleted\": []}");
    try f.daemon.answer(&.{.{ .body = body.written() }});
    try testing.expectEqual(n, (try f.b.pull()).new);
    var a = ip("2001:db8::");
    for (0..n + 1) |i| {
        std.mem.writeInt(u16, a.v6[14..16], @intCast(i), .big);
        const v = f.b.find(a);
        if (i == n) try testing.expectEqual(null, v) else try testing.expectEqual((i + 1) * 1000, v.?.left_ms);
    }
}

test "everything is asked for again in its time" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .full_every_ms = 60_000 });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, empty, empty, empty });
    try testing.expect((try f.b.pull()).all);
    f.pass(59_999);
    try testing.expect(!(try f.b.pull()).all);
    try testing.expect(f.b.refuses(ip("192.0.2.10")));
    f.pass(1);
    try testing.expect((try f.b.pull()).all);
    try testing.expect(!f.b.refuses(ip("192.0.2.10")));
    try testing.expect(!(try f.b.pull()).all);

    f.b.options.full_every_ms = 0;
    f.pass(1 << 32);
    try testing.expect(!(try f.b.pull()).all);
}

test "what the daemon is to leave out, and a URL with a path" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .origins = "crowdsec,cscli", .scenarios_containing = "http&x=1", .scenarios_not_containing = "a b" });
    defer f.stop();
    try f.daemon.answer(&.{empty});
    _ = try f.b.pull();
    try testing.expectEqualStrings("/v1/decisions/stream?startup=true&dedup=false&scopes=ip,range&origins=crowdsec,cscli" ++
        "&scenarios_containing=http%26x%3D1&scenarios_not_containing=a%20b", f.daemon.last().target);

    const url = try gpa.print("{s}/crowdsec/", .{f.daemon.url});
    defer gpa.free(url);
    var b: Bouncer = undefined;
    try b.init(gpa, f.daemon.io(), &f.daemon.client, .{ .url = url, .api_key = key });
    defer b.deinit();
    _ = try b.pull();
    try testing.expectEqualStrings("/crowdsec/v1/decisions/stream?startup=true&dedup=false&scopes=ip,range", f.daemon.last().target);
}

test "above the limit what comes is counted and left out" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .max_decisions = 2 });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, answerOf(decision("8", "1h", "cscli", "Ip", "ban", "192.0.2.20"), ""), empty });
    const got = try f.b.pull();
    try testing.expectEqual(2, got.new);
    try testing.expectEqual(1, got.left_out);
    try testing.expectEqual(1, f.b.stats().left_out);
    try testing.expectEqual(1, (try f.b.pull()).left_out);
    try testing.expectEqual(2, f.b.stats().left_out);
    try testing.expect(!f.b.refuses(ip("192.0.2.20")));
}

test "without memory for the whole answer nothing of the set is given up, and everything is asked for again" {
    const many = comptime blk: {
        @setEvalBranchQuota(100_000);
        var text: []const u8 = decision("1", "4h", "cscli", "Ip", "ban", "192.0.2.10");
        for (0..150) |i| text = text ++ sep ++ decision(std.fmt.comptimePrint("{d}", .{i + 100}), "1h", "cscli", "Ip", "ban", std.fmt.comptimePrint("198.51.100.{d}", .{i}));
        break :blk text;
    };
    for ([_]bool{ true, false }) |all| {
        var failed: u32 = 0;
        for (0..1000) |i| {
            var f: Fixture = undefined;
            try f.start(.{ .api_key = key });
            defer f.stop();
            var failing: testing.FailingAllocator = .init(gpa, .{});
            var b: Bouncer = undefined;
            try b.init(failing.allocator(), f.daemon.io(), &f.daemon.client, .{ .url = f.daemon.url, .api_key = key });
            defer b.deinit();
            try f.daemon.answer(&.{ first_answer, answerOf(many, ""), answerOf(many, "") });
            _ = try b.pull();
            b.need_all = all;
            failing.fail_index = failing.alloc_index + i;
            if (b.pull()) |got| {
                try testing.expectEqual(151, got.new);
                break;
            } else |err| try testing.expectEqual(error.OutOfMemory, err);
            failed += 1;
            try testing.expect(b.need_all);
            for ([_][]const u8{ "192.0.2.10", "198.51.100.200", "2001:db8::10" }) |a| try testing.expect(b.refuses(ip(a)));
            failing.fail_index = std.math.maxInt(usize);
            try testing.expect((try b.pull()).all);
            try testing.expectEqual(151, b.stats().decisions);
        }
        // The URL, and the table each time it grows.
        try testing.expect(failed > 4);
    }
}

test "bans only" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .refuse = .bans });
    defer f.stop();
    try f.daemon.answer(&.{first_answer});
    _ = try f.b.pull();
    try testing.expect(!f.b.refuses(ip("2001:db8::10")));
    try testing.expectEqual(crowdsec.Kind.captcha, f.b.find(ip("2001:db8::10")).?.kind);
    try testing.expect(f.b.refuses(ip("192.0.2.10")));
    try testing.expectEqual(1, f.b.stats().refused);
}

test "options that cannot be" {
    const client: *http.Client = undefined;
    const bad = [_]crowdsec.BouncerOptions{
        .{ .api_key = "" },
        .{ .api_key = "a\r\nX-Other: b" },
        .{ .api_key = key, .url = "127.0.0.1:8080" },
        .{ .api_key = key, .url = "http://127.0.0.1:8080/?a" },
        .{ .api_key = key, .interval_ms = 999 },
        .{ .api_key = key, .max_decisions = 0 },
        .{ .api_key = key, .component = "a b" },
        .{ .api_key = key, .version = "" },
    };
    for (bad) |o| {
        var b: Bouncer = undefined;
        try testing.expectError(error.InvalidOptions, b.init(gpa, testing.io, client, o));
    }
    const bad_signals = [_]crowdsec.SignalsOptions{
        .{ .machine_id = "", .password = "x" },
        .{ .machine_id = "x", .password = "" },
        .{ .machine_id = "x", .password = "x", .max_pending = 0 },
        .{ .machine_id = "x", .password = "x", .gather_ms = 0 },
        .{ .machine_id = "x", .password = "x", .origin = "a b" },
        .{ .machine_id = "x", .password = "x", .url = "http://" },
    };
    for (bad_signals) |o| {
        var s: Signals = undefined;
        try testing.expectError(error.InvalidOptions, s.init(gpa, testing.io, client, o));
    }
    const bad_events = [_]crowdsec.EventsOptions{
        .{ .url = "x", .header = .{ .name = "A", .value = "b" } },
        .{ .url = "http://127.0.0.1/", .header = .{ .name = "", .value = "b" } },
        .{ .url = "http://127.0.0.1/", .header = .{ .name = "A:", .value = "b" } },
        .{ .url = "http://127.0.0.1/", .header = .{ .name = "A", .value = "" } },
        .{ .url = "http://127.0.0.1/", .header = .{ .name = "A", .value = "b" }, .max_line = 0 },
        .{ .url = "http://127.0.0.1/", .header = .{ .name = "A", .value = "b" }, .max_body = 0 },
    };
    for (bad_events) |o| {
        var e: Events = undefined;
        try testing.expectError(error.InvalidOptions, e.init(gpa, client, o));
    }
}

const Told = struct {
    list: [8]crowdsec.Event = undefined,
    len: usize = 0,

    fn take(ctx: ?*anyopaque, event: crowdsec.Event) void {
        const t: *Told = @ptrCast(@alignCast(ctx.?));
        t.list[t.len] = event;
        t.len += 1;
    }
};

test "what was refused is told once, by origin" {
    var told: Told = .{};
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .component = "probe", .version = "2.1", .on_event = Told.take, .on_event_ctx = &told });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, .{ .status = 500 }, .{ .status = 201 }, .{ .status = 201 } });
    _ = try f.b.pull();
    for (0..3) |_| _ = f.b.refuses(ip("192.0.2.10"));
    for (0..2) |_| _ = f.b.refuses(ip("198.51.100.1"));
    for (0..4) |_| _ = f.b.refuses(ip("192.0.2.1"));
    f.pass(600_000);
    try testing.expectError(error.UnexpectedStatus, f.b.sendMetrics());
    f.pass(60_000);
    try f.b.sendMetrics();
    const seen = f.daemon.last();
    try testing.expectEqualStrings("/v1/usage-metrics", seen.target);
    try testing.expectEqualStrings(key, seen.key);
    try testing.expectEqualStrings(
        \\{"processed/request":9,"dropped/request/cscli":3,"active_decisions/ip/cscli/ipv4":1,"active_decisions/ip/cscli/ipv6":1,"dropped/request/CAPI":2,"active_decisions/ip/CAPI/ipv4":1,"type":"probe","version":"2.1","window":660}
    , try metricsText(seen.body));

    // Only what came after that.
    _ = f.b.refuses(ip("192.0.2.10"));
    f.pass(10_000);
    try f.b.sendMetrics();
    try testing.expectEqualStrings(
        \\{"processed/request":1,"dropped/request/cscli":1,"active_decisions/ip/cscli/ipv4":1,"active_decisions/ip/cscli/ipv6":1,"active_decisions/ip/CAPI/ipv4":1,"type":"probe","version":"2.1","window":10}
    , try metricsText(f.daemon.last().body));

    try testing.expectEqual(4, told.len);
    try testing.expectEqual(3, told.list[0].pulled.new);
    try testing.expectEqual(error.UnexpectedStatus, told.list[1].metrics_failed);
    try testing.expectEqual(.metrics_sent, std.meta.activeTag(told.list[2]));
}

test "what was refused before the first answer is told as nobody's, and a key that is refused is said" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .until_known = .refuse });
    defer f.stop();
    try f.daemon.answer(&.{ .{ .status = 403 }, .{ .status = 201 } });
    for (0..2) |_| try testing.expect(f.b.refuses(ip("192.0.2.1")));
    try testing.expectError(error.Denied, f.b.sendMetrics());
    // No time has passed, and a window of none is not one the daemon takes.
    try f.b.sendMetrics();
    try testing.expectEqualStrings(
        \\{"processed/request":2,"dropped/request/other":2,"type":"zig-libs-crowdsec","version":"1","window":1}
    , try metricsText(f.daemon.last().body));
}

var text_buf: [2048]u8 = undefined;

/// The figures of a body in one line, and the rest of it checked against what a live daemon asks for.
fn metricsText(body: []const u8) ![]const u8 {
    const Item = struct { name: []const u8, value: u64, unit: []const u8, labels: ?struct { origin: []const u8, ip_type: ?[]const u8 = null } = null };
    const Body = struct {
        remediation_components: []const struct {
            type: []const u8,
            version: []const u8,
            utc_startup_timestamp: i64,
            features: []const []const u8,
            metrics: []const struct {
                meta: struct { utc_now_timestamp: i64, window_size_seconds: u64 },
                items: []const Item,
            },
        },
    };
    const parsed = try std.json.parseFromSlice(Body, gpa, body, .{});
    defer parsed.deinit();
    const c = parsed.value.remediation_components[0];
    const m = c.metrics[0];
    try testing.expect(c.utc_startup_timestamp > 1_700_000_000 and m.meta.utc_now_timestamp >= c.utc_startup_timestamp);
    var w: std.Io.Writer = .fixed(&text_buf);
    try w.writeByte('{');
    for (m.items) |i| {
        try w.print("\"{s}/{s}", .{ i.name, i.unit });
        if (i.labels) |l| {
            try w.print("/{s}", .{l.origin});
            if (l.ip_type) |t| try w.print("/{s}", .{t});
        }
        try w.print("\":{d},", .{i.value});
    }
    try w.print("\"type\":\"{s}\",\"version\":\"{s}\",\"window\":{d}}}", .{ c.type, c.version, m.meta.window_size_seconds });
    return w.buffered();
}

test "the task asks at once, and ends also while the daemon says nothing" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key, .interval_ms = 1000, .metrics_every_ms = 1 });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, .{ .status = 201 }, empty });
    f.pass(5);
    f.daemon.silent_from.store(3, .release);
    try f.b.start();
    try f.daemon.waitCount(3);
    f.b.stop();
    try testing.expectEqualStrings("/v1/usage-metrics", f.daemon.request(2).target);
    try testing.expect(f.b.refuses(ip("192.0.2.10")));
    // A question that was given up is no failure of the daemon, but what it would have said is lost.
    try testing.expectEqual(0, f.b.stats().pulls_failed);
    try testing.expect(f.b.need_all);
    f.daemon.silent_from.store(Daemon.never, .release);
    try f.b.start();
    try f.daemon.waitCount(4);
    try testing.expectEqualStrings("/v1/decisions/stream?startup=true&dedup=false&scopes=ip,range", f.daemon.request(4).target);
}

test "the task tells the daemon nothing when it is not to, and ends also in the middle of telling" {
    for ([_]bool{ false, true }) |tells| {
        var f: Fixture = undefined;
        try f.start(.{ .api_key = key, .metrics_every_ms = @intFromBool(tells) });
        defer f.stop();
        try f.daemon.answer(&.{empty});
        f.b.options.interval_ms = 1;
        f.pass(5);
        if (tells) f.daemon.silent_from.store(2, .release);
        try f.b.start();
        try f.daemon.waitCount(if (tells) 2 else 3);
        f.b.stop();
        if (tells) {
            try testing.expectEqualStrings("/v1/usage-metrics", f.daemon.request(2).target);
            try testing.expectEqual(1, f.b.stats().pulls);
        } else for (1..4) |i| try testing.expect(std.mem.startsWith(u8, f.daemon.request(i).target, "/v1/decisions/"));
    }
}

// ── servers ─────────────────────────────────────────────────────────────────

fn hello(_: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    try res.writeAll("hello");
}

fn status(f: *Fixture, server: *http.Server, headers: []const http.Header) !u16 {
    const url = try gpa.print("http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});
    defer gpa.free(url);
    var res = f.daemon.client.request(.get, url, .{ .headers = headers }) catch return 0;
    defer res.deinit();
    return res.status;
}

fn rejectAll(ctx: ?*anyopaque, _: std.Io.net.IpAddress) http.Server.ConnDecision {
    const n: *u32 = @ptrCast(@alignCast(ctx.?));
    n.* += 1;
    return .reject;
}

test "http.Server: a refused address gets no answer, and the second guard is asked about the others" {
    var others: u32 = 0;
    for ([_]bool{ false, true }) |second| {
        var f: Fixture = undefined;
        try f.start(.{ .api_key = key, .next = if (second) .{ .on_connect = rejectAll, .ctx = &others } else null });
        defer f.stop();
        try f.daemon.answer(&.{ empty, answerOf(decision("1", "1h", "cscli", "Range", "ban", "127.0.0.0/8"), "") });
        var server: http.Server = .init(f.daemon.io(), gpa, .{ .handler = hello, .on_connect = f.b.onConnect(), .on_connect_ctx = &f.b });
        defer server.deinit();
        try server.bind();
        const thread = try std.Thread.spawn(.{}, Daemon.serve, .{&server});
        defer thread.join();
        defer server.shutdown();
        _ = try f.b.pull();
        try testing.expectEqual(@as(u16, if (second) 0 else 200), try status(&f, &server, &.{.{ .name = "Connection", .value = "close" }}));
        try testing.expectEqual(@intFromBool(second), others);
        _ = try f.b.pull();
        try testing.expectEqual(0, try status(&f, &server, &.{}));
        try testing.expectEqual(@intFromBool(second), others);
        try testing.expectEqual(1, f.b.stats().refused);
    }
}

fn named(ctx: ?*anyopaque, req: *const http.Server.Request) ?netaddr.Ip {
    const name: *const []const u8 = @ptrCast(@alignCast(ctx.?));
    return netaddr.parseIp(req.header(name.*) orelse return null);
}

fn helloRoute(ctx: *router.Ctx) anyerror!void {
    try ctx.res.writeAll("hello");
}

test "router: the client behind a proxy gets a 403, and a request of nobody goes on" {
    var f: Fixture = undefined;
    try f.start(.{ .api_key = key });
    defer f.stop();
    try f.daemon.answer(&.{ first_answer, answerOf(decision("1", "1h", "cscli", "Range", "ban", "127.0.0.0/8"), "") });
    _ = try f.b.pull();
    for ([_]bool{ true, false }) |behind| {
        if (!behind) _ = try f.b.pull();
        var header: []const u8 = "X-Real-IP";
        var guard: crowdsec.Guard = .{ .bouncer = &f.b };
        if (behind) guard = .{ .bouncer = &f.b, .address = named, .ctx = @ptrCast(&header) };
        var r: router.Router = .init(gpa);
        defer r.deinit();
        try r.use(guard.middleware());
        try r.get("/", helloRoute);
        var server: http.Server = .init(f.daemon.io(), gpa, .{ .handler = r.handler(), .context = &r });
        defer server.deinit();
        try server.bind();
        const thread = try std.Thread.spawn(.{}, Daemon.serve, .{&server});
        defer thread.join();
        defer server.shutdown();
        const banned = [_]http.Header{.{ .name = "X-Real-IP", .value = "192.0.2.10" }};
        const fine = [_]http.Header{.{ .name = "X-Real-IP", .value = "192.0.2.1" }};
        try testing.expectEqual(403, try status(&f, &server, &banned));
        try testing.expectEqual(@as(u16, if (behind) 200 else 403), try status(&f, &server, &fine));
        try testing.expectEqual(@as(u16, if (behind) 200 else 403), try status(&f, &server, &.{}));
    }
}

// ── Signals ─────────────────────────────────────────────────────────────────

const SignalFixture = struct {
    f: Fixture,
    wall: clock_lib.ManualWallClock,
    s: Signals,

    fn start(x: *SignalFixture, options: crowdsec.SignalsOptions) !void {
        try x.f.start(.{ .api_key = key });
        errdefer x.f.stop();
        x.wall = .init(1_798_796_337_000 * std.time.ns_per_ms);
        var o = options;
        o.url = x.f.daemon.url;
        o.clock = x.f.clock.clock();
        o.wall = x.wall.clock();
        try x.s.init(gpa, x.f.daemon.io(), &x.f.daemon.client, o);
    }

    fn stop(x: *SignalFixture) void {
        x.s.deinit();
        x.f.stop();
    }
};

const login_answer: Answer = .{ .body = "{\"code\":200,\"expire\":\"2027-01-01T10:38:50Z\",\"token\":\"aaa.bbb.ccc\"}" };
const taken: Answer = .{ .status = 201, .body = "[\"13\"]" };
const machine: crowdsec.SignalsOptions = .{ .machine_id = "probe-machine", .password = "probe-\"pass" };

fn slow(address: []const u8) crowdsec.Signal {
    return .{ .address = ip(address), .proof = .connected, .scenario = "probe/slow-handshake", .message = "3 handshakes not finished" };
}

test "an alert has all that the daemon asks for" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, taken });
    try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
    x.wall.advance(2 * std.time.ns_per_s);
    var more = slow("::ffff:203.0.113.5");
    more.events = 4;
    try testing.expectEqual(.merged, x.s.report(more));
    try testing.expectEqual(.queued, x.s.report(.{
        .address = ip("2001:db8::7"),
        .proof = .validated,
        .scenario = "probe/resets",
        .message = "a\r\nb \"c\" \u{e9}",
        .remediation = false,
        .ban_s = 90,
    }));
    try testing.expectEqual(2, x.s.stats().pending);
    try x.s.flush();
    try testing.expectEqual(2, x.f.daemon.seen.items.len);
    const login = x.f.daemon.seen.items[0];
    try testing.expectEqualStrings("/v1/watchers/login", login.target);
    try testing.expectEqualStrings("{\"machine_id\":\"probe-machine\",\"password\":\"probe-\\\"pass\",\"scenarios\":[]}", login.body);
    const alert = x.f.daemon.seen.items[1];
    try testing.expectEqualStrings("/v1/alerts", alert.target);
    try testing.expectEqualStrings("Bearer aaa.bbb.ccc", alert.key);
    try testing.expectEqualStrings(
        \\[{"scenario":"probe/slow-handshake","scenario_hash":"","scenario_version":"","message":"3 handshakes not finished","events_count":5,"start_at":"2027-01-01T09:38:57Z","stop_at":"2027-01-01T09:38:59Z","capacity":0,"leakspeed":"0s","simulated":false,"remediation":true,"events":[],"source":{"scope":"Ip","value":"203.0.113.5","ip":"203.0.113.5"},"decisions":[]},
    ++
        \\{"scenario":"probe/resets","scenario_hash":"","scenario_version":"","message":"a??b \"c\" ??","events_count":1,"start_at":"2027-01-01T09:38:59Z","stop_at":"2027-01-01T09:38:59Z","capacity":0,"leakspeed":"0s","simulated":false,"remediation":false,"events":[],"source":{"scope":"Ip","value":"2001:db8::7","ip":"2001:db8::7"},"decisions":[{"type":"ban","duration":"90s","scope":"Ip","value":"2001:db8::7","origin":"zig-libs","scenario":"probe/resets"}]}]
    , alert.body);
    try testing.expectEqual(crowdsec.SignalsStats{ .sent = 2, .full = 0, .rejected = 0, .failures = 0, .pending = 0 }, x.s.stats());
}

test "what is not reported: unproved, our own, known already, and what is no name" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    x.s.options.bouncer = &x.f.b;
    try x.f.daemon.answer(&.{first_answer});
    _ = try x.f.b.pull();
    var one = slow("203.0.113.5");
    one.proof = .none;
    try testing.expectEqual(.unproved, x.s.report(one));
    for ([_][]const u8{ "127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1" }) |a| try testing.expectEqual(.exempt, x.s.report(slow(a)));
    for ([_][]const u8{ "192.0.2.10", "198.51.100.3", "2001:db8::10" }) |a| try testing.expectEqual(.known, x.s.report(slow(a)));
    for ([_][]const u8{ "", "a b", "a\n", "\u{e9}", &@as([97]u8, @splat('a')) }) |name| {
        one = slow("203.0.113.5");
        one.scenario = name;
        try testing.expectEqual(.invalid, x.s.report(one));
    }
    // A list of one's own is beside loopback, not in place of it.
    x.s.options.never = &.{netaddr.parsePrefix("203.0.113.64/26").?};
    for ([_][]const u8{ "127.0.0.1", "::1", "203.0.113.70" }) |a| try testing.expectEqual(.exempt, x.s.report(slow(a)));
    try testing.expectEqual(0, x.s.stats().pending);
    // Nothing waits, so nobody is asked.
    try x.s.flush();
    try testing.expectEqual(1, x.f.daemon.seen.items.len);

    // A verdict that came after the report is the answer to it.
    try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
    try x.f.daemon.answer(&.{answerOf(decision("20", "1h", "crowdsec", "Ip", "ban", "203.0.113.5"), "")});
    _ = try x.f.b.pull();
    try x.s.flush();
    try testing.expectEqual(0, x.s.stats().pending);
    try testing.expectEqual(0, x.s.stats().sent);
    try testing.expectEqual(2, x.f.daemon.seen.items.len);
}

test "what came between the alert and its ban is not kept for after the ban" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    x.s.options.bouncer = &x.f.b;
    try x.f.daemon.answer(&.{ login_answer, taken, answerOf(decision("20", "30s", "crowdsec", "Ip", "ban", "203.0.113.5"), ""), taken });
    try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
    try x.s.flush();
    try testing.expectEqual(.merged, x.s.report(slow("203.0.113.5")));
    _ = try x.f.b.pull();
    try x.s.flush();
    try testing.expectEqual(0, x.s.stats().pending);
    // The ban is over, and then the quiet time.
    x.f.pass(60_000);
    try x.s.flush();
    try testing.expectEqual(1, x.s.stats().sent);
    try testing.expectEqual(3, x.f.daemon.seen.items.len);
}

fn flushOn(s: *Signals) void {
    s.flush() catch {};
}

test "what comes while an alert is on its way is asked for by its own word if that arrives, and with it if not" {
    for ([_]bool{ true, false }) |arrives| {
        var x: SignalFixture = undefined;
        var o = machine;
        o.quiet_ms = 0;
        try x.start(o);
        defer x.stop();
        try x.f.daemon.answer(&.{ login_answer, taken, if (arrives) taken else .{ .status = 503 }, taken });
        _ = x.s.report(slow("203.0.113.1"));
        try x.s.flush();
        var one = slow("203.0.113.5");
        one.ban_s = 90;
        one.events = 3;
        _ = x.s.report(one);
        x.f.daemon.silent_from.store(3, .release);
        const thread = try std.Thread.spawn(.{}, flushOn, .{&x.s});
        {
            defer thread.join();
            defer x.f.daemon.silent_from.store(Daemon.never, .release);
            try x.f.daemon.waitCount(3);
            x.wall.advance(5 * std.time.ns_per_s);
            for ([_]u32{ 1, 1 }) |n| {
                one.ban_s = 0;
                one.events = n;
                one.remediation = false;
                one.message = "the last word";
                try testing.expectEqual(.merged, x.s.report(one));
            }
        }
        if (!arrives) try x.s.flush();
        try testing.expectEqual(4, x.f.daemon.seen.items.len);
        try testing.expectEqual(if (arrives) @as(u64, 3) else 2, x.s.stats().sent);
        try testing.expectEqual(0, x.s.stats().pending);
        const body = x.f.daemon.last().body;
        for (if (arrives) [_][]const u8{
            "\"events_count\":2,", "\"start_at\":\"2027-01-01T09:39:02Z\"", "\"remediation\":false", "\"decisions\":[]", "the last word",
        } else [_][]const u8{
            "\"events_count\":5,", "\"start_at\":\"2027-01-01T09:38:57Z\"", "\"remediation\":true", "\"duration\":\"90s\"", "the last word",
        }) |part| try testing.expect(std.mem.find(u8, body, part) != null);
    }
}

test "no request with a secret follows a redirect" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    const url = try gpa.print("{s}/elsewhere", .{x.f.daemon.url});
    defer gpa.free(url);
    const away: Answer = .{ .status = 307, .location = url };
    try x.f.daemon.answer(&.{ away, login_answer, away, away, away, away });
    _ = x.s.report(slow("203.0.113.5"));
    try testing.expectError(error.UnexpectedStatus, x.s.flush()); // the login
    try testing.expectError(error.UnexpectedStatus, x.s.flush()); // the alert
    try testing.expectError(error.UnexpectedStatus, x.f.b.sendMetrics());
    try testing.expectError(error.UnexpectedStatus, x.f.b.pull());
    var e: Events = undefined;
    try e.init(gpa, &x.f.daemon.client, .{ .url = x.f.daemon.url, .header = .{ .name = "X-Log-Key", .value = "v" } });
    defer e.deinit();
    try e.writer().writeAll("line\n");
    try testing.expectError(error.WriteFailed, e.writer().flush());
    try testing.expectEqual(6, x.f.daemon.seen.items.len);
    for (x.f.daemon.seen.items) |s| try testing.expect(!std.mem.eql(u8, s.target, "/elsewhere"));
}

test "one alert for an address and a scenario in the quiet time, and the next has the count of what came meanwhile" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, taken });
    try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
    try x.s.flush();
    try testing.expectEqual(1, x.s.stats().sent);
    for (0..7) |_| try testing.expectEqual(.merged, x.s.report(slow("203.0.113.5")));
    x.f.pass(59_999);
    try x.s.flush();
    try testing.expectEqual(1, x.s.stats().sent);
    try testing.expectEqual(1, x.s.stats().pending);
    x.f.pass(1);
    try x.s.flush();
    try testing.expectEqual(2, x.s.stats().sent);
    // One login was enough.
    try testing.expectEqual(3, x.f.daemon.seen.items.len);
    try testing.expect(std.mem.find(u8, x.f.daemon.last().body, "\"events_count\":7,") != null);
    x.f.pass(60_000);
    try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
}

test "a token that ran out is renewed once, and a password that is wrong is said" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    const expired: Answer = .{ .status = 401, .body = "{\"code\":401,\"message\":\"Token is expired\"}" };
    try x.f.daemon.answer(&.{ login_answer, taken, expired, login_answer, taken, expired, login_answer, expired, expired });
    _ = x.s.report(slow("203.0.113.1"));
    try x.s.flush();
    _ = x.s.report(slow("203.0.113.2"));
    try x.s.flush();
    try testing.expectEqual(5, x.f.daemon.seen.items.len);
    try testing.expectEqual(2, x.s.stats().sent);
    _ = x.s.report(slow("203.0.113.3"));
    try testing.expectError(error.Denied, x.s.flush());
    try testing.expectEqual(8, x.f.daemon.seen.items.len);
    // Now the login itself is refused. The alert waits on.
    try testing.expectError(error.Denied, x.s.flush());
    try testing.expectEqual(9, x.f.daemon.seen.items.len);
    try testing.expectEqual(1, x.s.stats().pending);
    try testing.expectEqual(2, x.s.stats().failures);
    for ([_]Answer{ .{ .body = "{}" }, .{ .body = "{\"token\":\"a\\r\\nb\"}" }, .{ .body = "no" } }) |bad| {
        try x.f.daemon.answer(&.{bad});
        try testing.expectError(error.Malformed, x.s.flush());
    }
    try x.f.daemon.answer(&.{ login_answer, taken });
    try x.s.flush();
    try testing.expectEqual(3, x.s.stats().sent);
}

test "an alert the daemon will not have is gone after three times, one it could not take is not" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, .{ .status = 500, .body = "{\"message\":\"validation failure list\"}" } });
    _ = x.s.report(slow("203.0.113.1"));
    for (1..4) |i| {
        try testing.expectError(error.UnexpectedStatus, x.s.flush());
        try testing.expectEqual(@intFromBool(i < 3), x.s.stats().pending);
    }
    try testing.expectEqual(1, x.s.stats().rejected);
    _ = x.s.report(slow("203.0.113.2"));
    // Nor is one whose login failed, whatever the status.
    try x.f.daemon.answer(&.{ .{ .status = 401 }, .{ .status = 503 } });
    for (0..5) |_| try testing.expectError(error.UnexpectedStatus, x.s.flush());
    try testing.expectEqual(1, x.s.stats().pending);
    x.s.base = "http://127.0.0.1:1";
    for (0..5) |_| try testing.expectError(error.Unreachable, x.s.flush());
    try testing.expectEqual(1, x.s.stats().pending);
    x.s.base = x.f.daemon.url;
    try x.f.daemon.answer(&.{ login_answer, taken });
    try x.s.flush();
    try testing.expectEqual(1, x.s.stats().sent);
}

test "more than there is room for: the quiet ones give way, the waiting ones do not" {
    var x: SignalFixture = undefined;
    var o = machine;
    o.max_pending = 40;
    try x.start(o);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, taken });
    var one = slow("203.0.113.0");
    for (0..40) |i| {
        one.address.v4[3] = @intCast(i);
        try testing.expectEqual(.queued, x.s.report(one));
    }
    one.address.v4[3] = 200;
    try testing.expectEqual(.full, x.s.report(one));
    one.address.v4[3] = 7;
    try testing.expectEqual(.merged, x.s.report(one));
    try testing.expectEqual(1, x.s.stats().full);
    try x.s.flush();
    // In two requests, after the login.
    try testing.expectEqual(3, x.f.daemon.seen.items.len);
    try testing.expectEqual(40, x.s.stats().sent);
    one.address.v4[3] = 200;
    try testing.expectEqual(.queued, x.s.report(one));
    // The first place was given away, with its quiet time.
    one.address.v4[3] = 0;
    try testing.expectEqual(.queued, x.s.report(one));
    one.address.v4[3] = 39;
    try testing.expectEqual(.merged, x.s.report(one));
}

test "the task sends what was reported, from many threads too" {
    var x: SignalFixture = undefined;
    var o = machine;
    o.gather_ms = 5;
    o.retry_ms = 5;
    o.quiet_ms = 0;
    try x.start(o);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, .{ .status = 503 }, taken });
    try x.s.start();
    const Reporter = struct {
        fn run(s: *Signals, which: u8) void {
            for (0..50) |i| {
                var one = slow("203.0.113.0");
                one.address.v4[2] = which;
                one.address.v4[3] = @intCast(i);
                std.debug.assert(s.report(one) != .full);
            }
        }
    };
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, Reporter.run, .{ &x.s, @as(u8, @intCast(i)) });
    for (threads) |t| t.join();
    for (0..2000) |_| {
        if (x.s.stats().sent == 200) break;
        try x.f.daemon.io().sleep(.fromMilliseconds(5), .awake);
    }
    try testing.expectEqual(200, x.s.stats().sent);
    try testing.expectEqual(0, x.s.stats().pending);
    try testing.expectEqual(1, x.s.stats().failures);
}

test "the task ends also in the middle of a request, and what it was sending waits on" {
    for ([_]bool{ true, false }) |in_the_answer| {
        var x: SignalFixture = undefined;
        var o = machine;
        o.gather_ms = 1;
        try x.start(o);
        defer x.stop();
        const begun: Answer = .{ .status = 201, .body = "[", .stands_still = true };
        try x.f.daemon.answer(&.{ login_answer, begun });
        if (!in_the_answer) x.f.daemon.silent_from.store(1, .release);
        try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
        try x.s.start();
        try x.f.daemon.waitCount(if (in_the_answer) 2 else 1);
        // Time for the head of the answer to arrive.
        if (in_the_answer) try x.f.daemon.io().sleep(.fromMilliseconds(50), .awake);
        x.s.group.cancel(x.s.io);
        x.s.running = false;
        // To be told to end is no failure of the daemon.
        try testing.expectEqual(crowdsec.SignalsStats{ .sent = 0, .full = 0, .rejected = 0, .failures = 0, .pending = 1 }, x.s.stats());
    }
}

test "an offence of no events is one" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, taken });
    var one = slow("203.0.113.5");
    one.events = 0;
    try testing.expectEqual(.queued, x.s.report(one));
    try x.s.flush();
    try testing.expect(std.mem.find(u8, x.f.daemon.last().body, "\"events_count\":1,") != null);
    try testing.expectEqual(0, x.s.stats().pending);
}

test "a place in its quiet time is given away only when there is no other" {
    var x: SignalFixture = undefined;
    var o = machine;
    o.max_pending = 2;
    try x.start(o);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, taken });
    _ = x.s.report(slow("203.0.113.1"));
    try x.s.flush();
    try testing.expectEqual(.queued, x.s.report(slow("203.0.113.2")));
    try testing.expectEqual(.merged, x.s.report(slow("203.0.113.1")));
}

test "how often an alert was refused is forgotten with the alert" {
    const refused: Answer = .{ .status = 500 };
    for ([_]bool{ true, false }) |by_verdict| {
        var x: SignalFixture = undefined;
        try x.start(machine);
        defer x.stop();
        x.s.options.bouncer = &x.f.b;
        try x.f.daemon.answer(&.{ login_answer, refused, refused, if (by_verdict) answerOf(decision("20", "30s", "crowdsec", "Ip", "ban", "203.0.113.5"), "") else taken, refused });
        _ = x.s.report(slow("203.0.113.5"));
        for (0..2) |_| try testing.expectError(error.UnexpectedStatus, x.s.flush());
        if (by_verdict) _ = try x.f.b.pull();
        try x.s.flush();
        try testing.expectEqual(0, x.s.stats().pending);
        x.f.pass(60_000);
        try testing.expectEqual(.queued, x.s.report(slow("203.0.113.5")));
        for (0..2) |_| {
            try testing.expectError(error.UnexpectedStatus, x.s.flush());
            try testing.expectEqual(1, x.s.stats().pending);
        }
        try testing.expectEqual(0, x.s.stats().rejected);
    }
}

test "the graver word that came while an alert did not arrive goes with its next attempt, and an alert that did leaves nothing behind" {
    var x: SignalFixture = undefined;
    try x.start(machine);
    defer x.stop();
    try x.f.daemon.answer(&.{ login_answer, .{ .status = 503 }, taken });
    var one = slow("203.0.113.5");
    one.remediation = false;
    _ = x.s.report(one);
    x.f.daemon.silent_from.store(2, .release);
    {
        const thread = try std.Thread.spawn(.{}, flushOn, .{&x.s});
        defer thread.join();
        defer x.f.daemon.silent_from.store(Daemon.never, .release);
        try x.f.daemon.waitCount(2);
        one.remediation = true;
        one.ban_s = 90;
        try testing.expectEqual(.merged, x.s.report(one));
    }
    try x.s.flush();
    for ([_][]const u8{ "\"events_count\":2,", "\"remediation\":true", "\"duration\":\"90s\"" }) |part|
        try testing.expect(std.mem.find(u8, x.f.daemon.last().body, part) != null);

    x.f.pass(60_000);
    x.wall.advance(60 * std.time.ns_per_s);
    one.remediation = false;
    one.ban_s = 0;
    try testing.expectEqual(.queued, x.s.report(one));
    try x.s.flush();
    for ([_][]const u8{ "\"events_count\":1,", "\"start_at\":\"2027-01-01T09:39:57Z\"", "\"remediation\":false", "\"decisions\":[]" }) |part|
        try testing.expect(std.mem.find(u8, x.f.daemon.last().body, part) != null);
}

// ── Events ──────────────────────────────────────────────────────────────────

test "a body goes when it is as long as it may be, and all of them over one connection" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    try d.answer(&.{.{ .body = "OK" }});
    const line = "{\"message\":\"one\"}\n";
    var e: Events = undefined;
    try e.init(gpa, &d.client, .{ .url = d.url, .header = .{ .name = "X-Log-Key", .value = "v" }, .max_body = line.len });
    defer e.deinit();
    for (1..4) |n| {
        try e.writer().writeAll("one\n");
        try testing.expectEqual(n, d.seen.items.len);
        try testing.expectEqualStrings(line, d.last().body);
    }
    try testing.expectEqual(1, d.connections.load(.monotonic));
}

test "a line there is no memory for is lost whole and counted, and the ones beside it go" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    try d.answer(&.{.{ .body = "OK" }});
    var failing: testing.FailingAllocator = .init(gpa, .{});
    var e: Events = undefined;
    try e.init(failing.allocator(), &d.client, .{ .url = d.url, .header = .{ .name = "X-Log-Key", .value = "v" } });
    defer e.deinit();
    try e.writer().writeAll("one\n");
    failing.fail_index = failing.alloc_index;
    failing.resize_fail_index = failing.resize_index;
    try e.writer().splatByteAll('x', 4000);
    try e.writer().writeAll("\n");
    failing.fail_index = std.math.maxInt(usize);
    failing.resize_fail_index = std.math.maxInt(usize);
    try testing.expectEqual(1, e.stats().lost);
    try e.writer().writeAll("three\n");
    try e.writer().flush();
    try testing.expectEqualStrings("{\"message\":\"one\"}\n{\"message\":\"three\"}\n", d.last().body);
    try testing.expectEqual(2, e.stats().sent);
}

test "log lines go out as JSON, one for each, whole or cut but never broken" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    try d.answer(&.{.{ .body = "OK" }});
    const url = try gpa.print("{s}/logs", .{d.url});
    defer gpa.free(url);
    var e: Events = undefined;
    try e.init(gpa, &d.client, .{ .url = url, .header = .{ .name = "X-Log-Key", .value = "probe-header-value" }, .max_line = 40 });
    defer e.deinit();
    const w = e.writer();
    try w.flush();
    try testing.expectEqual(0, d.seen.items.len);
    try w.writeAll("192.0.2.50 - - \"GET /a");
    try w.writeAll("\\b\" 404\r\n\n\tt\x01 \u{e9}\n");
    try w.writeAll("bad \xff\xfe utf8 \u{e9}\n");
    try w.splatByteAll('x', 50);
    try w.writeAll("\nthe rest comes la");
    try w.flush();
    const seen = d.last();
    try testing.expectEqualStrings("/logs", seen.target);
    try testing.expectEqualStrings("probe-header-value", seen.key);
    try testing.expectEqualStrings("{\"message\":\"192.0.2.50 - - \\\"GET /a\\\\b\\\" 404\"}\n" ++
        "{\"message\":\"\\u0009t\\u0001 \u{e9}\"}\n" ++
        "{\"message\":\"bad ?? utf8 ??\"}\n" ++
        "{\"message\":\"" ++ "x" ++ "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" ++ "\"}\n", seen.body);
    try testing.expectEqual(4, e.stats().sent);
    try w.writeAll("ter\n");
    try w.flush();
    try testing.expectEqualStrings("{\"message\":\"the rest comes later\"}\n", d.last().body);

    // What is refused is lost and counted, and the next goes on its own.
    try d.answer(&.{ .{ .status = 401, .body = "Unauthorized" }, .{ .status = 413 }, .{ .body = "OK" } });
    try w.writeAll("one\ntwo\n");
    try testing.expectError(error.WriteFailed, w.flush());
    try testing.expectEqual(error.Denied, e.last_error.?);
    try w.writeAll("three\n");
    try testing.expectError(error.WriteFailed, w.flush());
    try testing.expectEqual(error.UnexpectedStatus, e.last_error.?);
    try w.writeAll("four\n");
    try w.flush();
    try testing.expectEqual(null, e.last_error);
    try testing.expectEqualStrings("{\"message\":\"four\"}\n", d.last().body);
    try testing.expectEqual(3, e.stats().lost);
    try testing.expectEqual(6, e.stats().sent);
}

test "a line that is cut is cut between two characters" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    try d.answer(&.{.{ .body = "OK" }});
    for ([_]struct { usize, []const u8, []const u8 }{
        .{ 5, "a\u{e9}bc\u{e9}", "a\u{e9}bc" ++ "" },
        .{ 6, "a\u{e9}bc\u{e9}", "a\u{e9}bc?" },
        .{ 7, "a\u{e9}bc\u{e9}", "a\u{e9}bc\u{e9}" },
        .{ 7, "a\u{e9}bc\u{e9}x", "a\u{e9}bc\u{e9}" },
        .{ 6, "\u{e9}\u{1f600}", "\u{e9}\u{1f600}" },
        .{ 5, "\u{e9}\u{1f600}", "\u{e9}???" },
        .{ 3, "\u{e9}\u{1f600}", "\u{e9}?" },
        .{ 2, "\u{e9}\u{1f600}", "\u{e9}" },
    }) |c| for ([_]bool{ true, false }) |whole| {
        var e: Events = undefined;
        try e.init(gpa, &d.client, .{ .url = d.url, .header = .{ .name = "X-Log-Key", .value = "v" }, .max_line = c[0] });
        defer e.deinit();
        if (whole) try e.writer().writeAll(c[1]) else for (c[1]) |octet| try e.writer().writeByte(octet);
        try e.writer().writeAll("\n");
        try e.writer().flush();
        const want = try gpa.print("{{\"message\":\"{s}\"}}\n", .{c[2]});
        defer gpa.free(want);
        try testing.expectEqualStrings(want, d.last().body);
    };
}

test "when a request fails every line is either sent or counted as lost, and none is sent in part" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    const ok: Answer = .{ .body = "OK" };
    try d.answer(&.{ ok, .{ .status = 500 }, ok });
    var e: Events = undefined;
    try e.init(gpa, &d.client, .{ .url = d.url, .header = .{ .name = "X-Log-Key", .value = "v" }, .max_body = 100 });
    defer e.deinit();
    var text: std.Io.Writer.Allocating = .init(gpa);
    defer text.deinit();
    for (0..100) |i| try text.writer.print("line {d} of a client\n", .{i});
    // As the queue of accesslog does where its ring ends: in two pieces, the second from the middle of a line.
    const all = text.written();
    e.writer().writeAll(all[0 .. all.len / 2 + 3]) catch {};
    e.writer().writeAll(all[all.len / 2 + 3 ..]) catch {};
    try testing.expectError(error.WriteFailed, e.writer().flush());
    try testing.expectEqual(100, e.stats().sent + e.stats().lost);
    // The daemon is not asked again and again by one that has just failed.
    try testing.expectEqual(2, d.seen.items.len);
    try e.writer().writeAll("line 100 of a client\n");
    try e.writer().flush();
    try testing.expectEqualStrings("{\"message\":\"line 100 of a client\"}\n", d.last().body);
    try testing.expectEqual(101, e.stats().sent + e.stats().lost);
    for (d.seen.items) |s| {
        var lines = std.mem.tokenizeScalar(u8, s.body, '\n');
        while (lines.next()) |line| try testing.expect(std.mem.startsWith(u8, line, "{\"message\":\"line ") and std.mem.endsWith(u8, line, " of a client\"}"));
    }
}

fn writeUntilCanceled(e: *Events, io: std.Io) void {
    while (true) {
        e.writer().writeAll("line\n") catch {};
        e.writer().flush() catch {};
        io.checkCancel() catch return;
    }
}

test "a task that writes log lines hears that it is to end" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    try d.answer(&.{.{ .body = "OK" }});
    d.silent_from.store(1, .release);
    var e: Events = undefined;
    try e.init(gpa, &d.client, .{ .url = d.url, .header = .{ .name = "X-Log-Key", .value = "v" } });
    defer e.deinit();
    var task = try d.io().concurrent(writeUntilCanceled, .{ &e, d.io() });
    try d.waitCount(1);
    task.cancel(d.io());
    try testing.expectEqual(error.Canceled, e.last_error.?);
}

test "behind the queue of accesslog, in bodies of a bounded size" {
    var d: Daemon = undefined;
    try d.start();
    defer d.stop();
    try d.answer(&.{.{ .body = "OK" }});
    var e: Events = undefined;
    try e.init(gpa, &d.client, .{ .url = d.url, .header = .{ .name = "X-Log-Key", .value = "v" }, .max_body = 1000 });
    defer e.deinit();
    {
        var sink: accesslog.AsyncSink = undefined;
        try sink.init(gpa, d.io(), e.writer(), .{});
        defer sink.deinit();
        var buf: [64]u8 = undefined;
        for (0..500) |i| try testing.expect(sink.log(try std.mem.print(&buf, "line {d}", .{i})));
    }
    try testing.expectEqual(500, e.stats().sent);
    var n: usize = 0;
    for (d.seen.items) |s| {
        try testing.expect(s.body.len < 1000 + 64);
        var lines = std.mem.tokenizeScalar(u8, s.body, '\n');
        while (lines.next()) |line| : (n += 1) {
            var buf: [64]u8 = undefined;
            try testing.expectEqualStrings(try std.mem.print(&buf, "{{\"message\":\"line {d}\"}}", .{n}), line);
        }
    }
    try testing.expectEqual(500, n);
}
