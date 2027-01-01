// SPDX-License-Identifier: MIT

//! `Bouncer`: keeps the daemon's verdicts in this process and answers for a server whether an address may come in.
//!
//! The daemon remembers for each key what it has told it, and says only what is new. So an answer that was lost on
//! the way is lost for good: after any failure the next question is for everything, and the set is replaced by it.
//! It is asked for everything now and then anyway (`Options.full_every_ms`).
//!
//! `dedup=false` is asked for. By default the daemon says only the longest of several decisions about one address,
//! and when that one is deleted it says nothing at all, so an address that an administrator has let go would stay
//! out for the rest of it. With every decision and its number known, each ends for itself.

const std = @import("std");
const clock_lib = @import("clock");
const http = @import("http");
const netaddr = @import("netaddr");
const router = @import("router");
const decisions_lib = @import("decisions.zig");
const lapi = @import("lapi.zig");
const stream = @import("stream.zig");
const Decisions = decisions_lib.Decisions;
const Kind = decisions_lib.Kind;
const Verdict = decisions_lib.Verdict;

/// Goes on while the machine sleeps, as the daemon's decisions do.
pub const boottime: clock_lib.Clock = .{ .nowFn = struct {
    fn now(_: ?*anyopaque) u64 {
        return clock_lib.boottimeNs();
    }
}.now };

pub const Options = struct {
    /// Where the daemon's local API is.
    url: []const u8 = "http://127.0.0.1:8080",
    /// From `cscli bouncers add <name>`. Borrowed, like every text here. It goes in clear over `http://`: over
    /// anything but this machine the URL is an `https://` one.
    api_key: []const u8,
    /// Between two questions; 1 second at the least.
    interval_ms: u32 = 10_000,
    /// How often everything is asked for, not only what is new. 0: only at the start and after a failure.
    full_every_ms: u32 = 3_600_000,
    /// How often the daemon is told how much was refused (`cscli metrics show bouncers`). 0: never.
    metrics_every_ms: u32 = 1_800_000,
    /// An answer that stands still for so long in the middle is given up.
    silence_ms: u32 = 30_000,
    /// Decisions at once; what comes above that is counted and left out. A decision takes 44 octets, in a table of up
    /// to twice as many, and twice that while everything is asked for.
    max_decisions: u32 = 500_000,
    /// Only decisions of these origins ("crowdsec,cscli"), with one of these texts in the scenario, and with none of
    /// those; empty: all. The daemon picks them.
    origins: []const u8 = "",
    scenarios_containing: []const u8 = "",
    scenarios_not_containing: []const u8 = "",
    /// Which verdicts `refuses` refuses for. A server that cannot show a captcha refuses for it as for a ban, as
    /// CrowdSec's own components do.
    refuse: enum { all, bans } = .all,
    /// What `refuses` says before the daemon has answered for the first time. A daemon that is down when the server
    /// starts would keep everybody out with `.refuse`.
    until_known: enum { admit, refuse } = .admit,
    /// A second guard for the one place `http.Server.Options.on_connect` has, asked about those this one admits.
    next: ?Next = null,
    /// Told of every question to the daemon, by the thread that asked; it asks nothing of the bouncer but `stats`. It runs
    /// in the task that `stop` cancels: if it uses the `Io`, an `error.Canceled` must be raised again with `io.recancel()`.
    on_event: ?*const fn (ctx: ?*anyopaque, event: Event) void = null,
    on_event_ctx: ?*anyopaque = null,
    /// How `cscli bouncers list` names this component.
    component: []const u8 = "zig-libs-crowdsec",
    version: []const u8 = "1",
    clock: clock_lib.Clock = boottime,
};

pub const Next = struct {
    on_connect: http.Server.OnConnectFn,
    ctx: ?*anyopaque = null,
};

pub const Pulled = struct {
    /// Everything was asked for, and the set was replaced.
    all: bool,
    new: u32 = 0,
    deleted: u32 = 0,
    /// Passed over: not about an address, simulated, or not readable.
    passed: u32 = 0,
    /// Above `Options.max_decisions`.
    left_out: u32 = 0,
};

pub const Event = union(enum) {
    pulled: Pulled,
    /// The set stays as it was, and each decision in it ends when it was to end.
    failed: lapi.Error,
    metrics_sent,
    metrics_failed: lapi.Error,
};

pub const Stats = struct {
    /// Addresses that were asked about, and those of them that were refused.
    checked: u64,
    refused: u64,
    /// Of the refused ones, those of a time in which nothing was known (`Options.until_known`).
    refused_unknown: u64,
    decisions: u32,
    pulls: u64,
    pulls_failed: u64,
    /// Above `Options.max_decisions` since everything was asked for the last time; they are not in force.
    left_out: u32,
    /// Since the last answer; null: there was none.
    age_ms: ?u64,
};

/// Answers 403 to the requests of a refused client without running what is behind it. For a server behind a proxy,
/// where every connection is the proxy's and `onConnect` would judge that.
pub const Guard = struct {
    bouncer: *Bouncer,
    /// Whose request it is, by what the proxy says; null: nobody's, and the request goes on. Without the function it is
    /// the peer's.
    address: ?*const fn (ctx: ?*anyopaque, req: *const http.Server.Request) ?netaddr.Ip = null,
    ctx: ?*anyopaque = null,

    /// The guard stays where it is while the router serves.
    pub fn middleware(g: *Guard) router.Middleware {
        return .{ .state = g, .run = run };
    }

    fn run(state: ?*anyopaque, ctx: *router.Ctx, next: router.Next) anyerror!void {
        const g: *Guard = @ptrCast(@alignCast(state.?));
        const ip: ?netaddr.Ip = if (g.address) |f| f(g.ctx, ctx.req) else if (ctx.req.peerAddress()) |peer| .fromStd(peer) else null;
        if (ip) |a| if (g.bouncer.refuses(a)) {
            ctx.res.setStatus(403);
            return ctx.res.writeAll("forbidden\n");
        };
        return next.run(ctx);
    }
};

/// Does not move after `init`. `find`, `refuses`, `stats` and the hooks are for any thread.
pub const Bouncer = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    client: *http.Client,
    options: Options,
    base: []const u8,
    user_agent: []u8,
    decisions: Decisions,

    /// One question at a time; it also guards what follows.
    asking: std.Io.Mutex = .init,
    /// The next question is for everything: nothing was asked yet, or an answer may have been lost.
    need_all: bool = true,
    all_at_ms: u64 = 0,
    started_s: i64,
    told_at_ms: std.atomic.Value(u64),
    told_checked: u64 = 0,
    told: [decisions_lib.max_origins]u64 = @splat(0),

    group: std.Io.Group = .init,
    running: bool = false,

    /// Milliseconds of the clock and one more; 0: never.
    known_at: std.atomic.Value(u64) = .init(0),
    checked: std.atomic.Value(u64) = .init(0),
    refused_unknown: std.atomic.Value(u64) = .init(0),
    refused: [decisions_lib.max_origins]std.atomic.Value(u64) = @splat(.init(0)),
    pulls: std.atomic.Value(u64) = .init(0),
    pulls_failed: std.atomic.Value(u64) = .init(0),
    left_out: std.atomic.Value(u32) = .init(0),

    pub const InitError = error{ InvalidOptions, OutOfMemory };

    /// Asks nobody yet. `client` is borrowed and may be shared; its `total_timeout_ms` bounds the wait for an answer.
    pub fn init(b: *Bouncer, gpa: std.mem.Allocator, io: std.Io, client: *http.Client, options: Options) InitError!void {
        const base = lapi.baseOf(options.url) orelse return error.InvalidOptions;
        if (!lapi.isHeaderValue(options.api_key) or !lapi.isHeaderValue(options.component) or !lapi.isHeaderValue(options.version) or
            options.interval_ms < 1000 or options.max_decisions == 0) return error.InvalidOptions;
        b.* = .{
            .gpa = gpa,
            .io = io,
            .client = client,
            .options = options,
            .base = base,
            // The daemon takes the component's name and version from here.
            .user_agent = try gpa.print("{s}/{s}", .{ options.component, options.version }),
            .decisions = .init(gpa, options.max_decisions),
            .started_s = std.Io.Clock.real.now(io).toSeconds(),
            .told_at_ms = .init(options.clock.now() / std.time.ns_per_ms),
        };
    }

    pub fn deinit(b: *Bouncer) void {
        b.stop();
        b.decisions.deinit();
        b.gpa.free(b.user_agent);
        b.* = undefined;
    }

    /// A task that asks at once and then every `interval_ms`. A server that should know the verdicts before its
    /// first client calls `pull` itself first.
    pub fn start(b: *Bouncer) std.Io.ConcurrentError!void {
        std.debug.assert(!b.running);
        try b.group.concurrent(b.io, run, .{b});
        b.running = true;
    }

    /// Ends the task; what is known stays and ends by its own time.
    pub fn stop(b: *Bouncer) void {
        if (!b.running) return;
        b.group.cancel(b.io);
        b.running = false;
    }

    fn run(b: *Bouncer) void {
        while (true) {
            if (b.pull()) |_| {} else |err| if (err == error.Canceled) return;
            if (b.options.metrics_every_ms != 0 and b.now() -| b.told_at_ms.load(.monotonic) >= b.options.metrics_every_ms)
                b.sendMetrics() catch |err| if (err == error.Canceled) return;
            b.io.sleep(.fromMilliseconds(b.options.interval_ms), .awake) catch return;
        }
    }

    fn now(b: *const Bouncer) u64 {
        return b.options.clock.now() / std.time.ns_per_ms;
    }

    // ── what is known ───────────────────────────────────────────────────────

    /// The gravest verdict about `ip`, if there is one. Counts nothing; for a server that does more than refuse.
    pub fn find(b: *Bouncer, ip: netaddr.Ip) ?Verdict {
        return b.decisions.find(ip, b.now());
    }

    /// Whether `ip` is to be refused. Takes no memory, asks nobody, and is counted for `stats` and the daemon.
    pub fn refuses(b: *Bouncer, ip: netaddr.Ip) bool {
        _ = b.checked.fetchAdd(1, .monotonic);
        // Before the set is asked: with the first answer in between, its verdict would be passed over.
        const known = b.options.until_known == .admit or b.known_at.load(.acquire) != 0;
        if (b.find(ip)) |v| {
            if (b.options.refuse == .bans and v.kind != .ban) return false;
            _ = b.refused[v.origin].fetchAdd(1, .monotonic);
            return true;
        }
        if (known) return false;
        _ = b.refused_unknown.fetchAdd(1, .monotonic);
        return true;
    }

    pub fn stats(b: *Bouncer) Stats {
        const unknown = b.refused_unknown.load(.monotonic);
        var refused = unknown;
        for (&b.refused) |*n| refused += n.load(.monotonic);
        const known_at = b.known_at.load(.monotonic);
        return .{
            .checked = b.checked.load(.monotonic),
            .refused = refused,
            .refused_unknown = unknown,
            .decisions = b.decisions.count(),
            .pulls = b.pulls.load(.monotonic),
            .pulls_failed = b.pulls_failed.load(.monotonic),
            .left_out = b.left_out.load(.monotonic),
            .age_ms = if (known_at == 0) null else b.now() -| (known_at - 1),
        };
    }

    // ── for servers ─────────────────────────────────────────────────────────

    /// For `http.Server.Options.on_connect`, with the bouncer as `on_connect_ctx`.
    pub fn onConnect(_: *const Bouncer) http.Server.OnConnectFn {
        return struct {
            fn hook(ctx: ?*anyopaque, peer: std.Io.net.IpAddress) http.Server.ConnDecision {
                const b: *Bouncer = @ptrCast(@alignCast(ctx.?));
                if (b.refuses(.fromStd(peer))) return .reject;
                const next = b.options.next orelse return .accept;
                return next.on_connect(next.ctx, peer);
            }
        }.hook;
    }

    // ── the daemon ──────────────────────────────────────────────────────────

    /// Asks once. For a caller with a schedule of its own, or to know the verdicts before the first client comes.
    pub fn pull(b: *Bouncer) lapi.Error!Pulled {
        try b.asking.lock(b.io);
        defer b.asking.unlock(b.io);
        _ = b.pulls.fetchAdd(1, .monotonic);
        const got = b.ask() catch |err| {
            if (err == error.Canceled) return err;
            _ = b.pulls_failed.fetchAdd(1, .monotonic);
            // What has ended takes no room while the daemon is away.
            _ = b.decisions.sweep(b.now());
            b.say(.{ .failed = err });
            return err;
        };
        b.known_at.store(b.now() + 1, .release);
        b.say(.{ .pulled = got });
        return got;
    }

    fn say(b: *Bouncer, event: Event) void {
        if (b.options.on_event) |f| f(b.options.on_event_ctx, event);
    }

    const Taking = struct {
        b: *Bouncer,
        fresh: ?Decisions.Fresh,
        now_ms: u64,
        got: Pulled,
        no_memory: bool = false,

        fn each(t: *Taking, list: stream.List, raw: *const stream.Raw) void {
            const d = &t.b.decisions;
            const prefix = prefixOf(raw) orelse {
                t.got.passed += 1;
                return;
            };
            switch (list) {
                .deleted => {
                    // In an answer for everything they are the ones that are in no set.
                    if (t.fresh != null) return;
                    if (d.drop(prefix, raw.id)) t.got.deleted += 1;
                },
                .new => {
                    if (raw.simulated or raw.duration_ms <= 0) {
                        t.got.passed += 1;
                        return;
                    }
                    const one: decisions_lib.Decision = .{
                        .prefix = prefix,
                        .kind = .of(raw.type),
                        .id = raw.id,
                        .origin = d.origin(raw.origin),
                        .until_ms = t.now_ms +| @as(u64, @intCast(raw.duration_ms)),
                    };
                    switch (if (t.fresh) |*f| f.put(one) else d.put(one)) {
                        .added, .updated => t.got.new += 1,
                        .full => t.got.left_out += 1,
                        .no_memory => t.no_memory = true,
                    }
                },
            }
        }
    };

    /// What a decision is about, if that is an address or a range of them.
    fn prefixOf(raw: *const stream.Raw) ?netaddr.Prefix {
        if (std.ascii.eqlIgnoreCase(raw.scope, "ip")) {
            const ip = (netaddr.parseIp(raw.value) orelse return null).unmap();
            return .{ .addr = ip, .bits = ip.bitLen() };
        }
        if (std.ascii.eqlIgnoreCase(raw.scope, "range")) return netaddr.parsePrefix(raw.value);
        return null;
    }

    fn ask(b: *Bouncer) lapi.Error!Pulled {
        const at = b.now();
        const all = b.need_all or (b.options.full_every_ms != 0 and at -| b.all_at_ms >= b.options.full_every_ms);
        // Until the answer was read to its end.
        b.need_all = true;
        const url = b.streamUrl(all) catch return error.OutOfMemory;
        defer b.gpa.free(url);
        var res = b.client.request(.get, url, .{
            .headers = &.{ .{ .name = "X-Api-Key", .value = b.options.api_key }, .{ .name = "User-Agent", .value = b.user_agent } },
            .follow_redirects = false,
            .body_read_timeout_ms = b.options.silence_ms,
        }) catch |err| return lapi.failureOf(err);
        defer res.deinit();
        switch (res.status) {
            200 => {},
            401, 403 => return error.Denied,
            else => return error.UnexpectedStatus,
        }
        var t: Taking = .{
            .b = b,
            .fresh = if (all) b.decisions.fresh() else null,
            .now_ms = b.now(),
            .got = .{ .all = all },
        };
        errdefer if (t.fresh) |*f| f.discard();
        const unreadable = stream.read(b.gpa, res.reader(), &t, Taking.each) catch |err| return switch (err) {
            error.Malformed => error.Malformed,
            error.OutOfMemory => error.OutOfMemory,
            error.ReadFailed => lapi.failureOf(res.readFailure()),
        };
        t.got.passed += unreadable;
        // A part of the answer is not the answer: what is there stays, and everything is asked for again.
        if (t.no_memory) return error.OutOfMemory;
        if (t.fresh) |*f| {
            f.install();
            b.all_at_ms = at;
            b.left_out.store(t.got.left_out, .monotonic);
        } else {
            _ = b.left_out.fetchAdd(t.got.left_out, .monotonic);
            _ = b.decisions.sweep(b.now());
        }
        b.need_all = false;
        return t.got;
    }

    fn streamUrl(b: *Bouncer, all: bool) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(b.gpa);
        errdefer out.deinit();
        const w = &out.writer;
        // "startup=1" would not do: the daemon knows the word alone.
        try w.print("{s}/v1/decisions/stream?startup={}&dedup=false&scopes=ip,range", .{ b.base, all });
        for ([_]struct { []const u8, []const u8 }{
            .{ "origins", b.options.origins },
            .{ "scenarios_containing", b.options.scenarios_containing },
            .{ "scenarios_not_containing", b.options.scenarios_not_containing },
        }) |one| if (one[1].len != 0) {
            try w.print("&{s}=", .{one[0]});
            try lapi.writeEscaped(w, one[1]);
        };
        return out.toOwnedSlice();
    }

    /// Tells the daemon what was refused since it was told last. The task does it every `metrics_every_ms`.
    pub fn sendMetrics(b: *Bouncer) lapi.Error!void {
        try b.asking.lock(b.io);
        defer b.asking.unlock(b.io);
        b.tell() catch |err| {
            b.say(.{ .metrics_failed = err });
            return err;
        };
        b.say(.metrics_sent);
    }

    fn tell(b: *Bouncer) lapi.Error!void {
        const at = b.now();
        const checked = b.checked.load(.monotonic);
        var refused: [decisions_lib.max_origins]u64 = undefined;
        for (&refused, &b.refused) |*to, *from| to.* = from.load(.monotonic);
        refused[0] += b.refused_unknown.load(.monotonic);

        const body = b.metricsBody(at, checked, &refused) catch return error.OutOfMemory;
        defer b.gpa.free(body);
        const url = try b.gpa.print("{s}/v1/usage-metrics", .{b.base});
        defer b.gpa.free(url);
        const status = try lapi.post(b.client, url, &.{
            .{ .name = "X-Api-Key", .value = b.options.api_key },
            .{ .name = "User-Agent", .value = b.user_agent },
            .{ .name = "Content-Type", .value = "application/json" },
        }, body);
        switch (status) {
            200...299 => {},
            401, 403 => return error.Denied,
            else => return error.UnexpectedStatus,
        }
        b.told_at_ms.store(at, .monotonic);
        b.told_checked = checked;
        b.told = refused;
    }

    fn metricsBody(b: *Bouncer, at: u64, checked: u64, refused: *const [decisions_lib.max_origins]u64) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(b.gpa);
        errdefer out.deinit();
        var s: std.json.Stringify = .{ .writer = &out.writer };
        const wall_s = std.Io.Clock.real.now(b.io).toSeconds();
        try s.beginObject();
        try s.objectField("remediation_components");
        try s.beginArray();
        try s.beginObject();
        try field(&s, "type", b.options.component);
        try field(&s, "version", b.options.version);
        try field(&s, "utc_startup_timestamp", b.started_s);
        try field(&s, "features", @as([]const []const u8, &.{}));
        try s.objectField("metrics");
        try s.beginArray();
        try s.beginObject();
        try s.objectField("meta");
        try s.beginObject();
        try field(&s, "utc_now_timestamp", wall_s);
        try field(&s, "window_size_seconds", @max(1, (at -| b.told_at_ms.load(.monotonic)) / std.time.ms_per_s));
        try s.endObject();
        try s.objectField("items");
        try s.beginArray();
        try item(&s, "processed", "request", checked - b.told_checked, null, null);
        for (0..b.decisions.originCount()) |i| {
            const which: u8 = @intCast(i);
            const name = b.decisions.originName(which);
            const n = refused[i] - b.told[i];
            if (n != 0) try item(&s, "dropped", "request", n, name, null);
            const active = b.decisions.active(which);
            if (active[0] != 0) try item(&s, "active_decisions", "ip", active[0], name, "ipv4");
            if (active[1] != 0) try item(&s, "active_decisions", "ip", active[1], name, "ipv6");
        }
        try s.endArray();
        try s.endObject();
        try s.endArray();
        try s.endObject();
        try s.endArray();
        try s.endObject();
        return out.toOwnedSlice();
    }

    fn field(s: *std.json.Stringify, name: []const u8, value: anytype) !void {
        try s.objectField(name);
        try s.write(value);
    }

    fn item(s: *std.json.Stringify, name: []const u8, unit: []const u8, n: u64, origin: ?[]const u8, ip_type: ?[]const u8) !void {
        try s.beginObject();
        try field(s, "name", name);
        try field(s, "value", n);
        try field(s, "unit", unit);
        if (origin) |o| {
            try s.objectField("labels");
            try s.beginObject();
            try field(s, "origin", o);
            if (ip_type) |t| try field(s, "ip_type", t);
            try s.endObject();
        }
        try s.endObject();
    }
};
