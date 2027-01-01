// SPDX-License-Identifier: MIT

//! `Signals`: tells the daemon what a server saw and an access log does not show (a handshake that was never finished,
//! a flood of resets, failed logins), as alerts over `POST /v1/alerts`.
//!
//! An alert asks for a ban, so three things are seen to here and not left to the caller's memory. Nothing is said about
//! an address nobody has proved (`Proof`): a forged source would have its owner banned. Nothing is said about an
//! address the daemon has a verdict on already: a refusal that counts as a new offence would make a ban that never
//! ends. And `report` never waits: what there is no room for is counted and gone.
//!
//! An alert is a finished judgement, not one event of many; how often is too often is for the caller, or for
//! `abuseguard`, whose `on_event` is a good place to call `report` from.

const std = @import("std");
const clock_lib = @import("clock");
const http = @import("http");
const netaddr = @import("netaddr");
const bouncer_lib = @import("bouncer.zig");
const lapi = @import("lapi.zig");

/// How the address is known to be the sender's.
pub const Proof = enum {
    /// It is not: the source of a datagram that answered nothing yet. Nothing is reported.
    none,
    /// The peer of a TCP connection that was accepted.
    connected,
    /// A UDP peer that sent back something only it was given (`quicio`'s `Incoming.validated`, `http3`'s `Admission.proved`).
    validated,
    /// Named by a proxy the server trusts (a PROXY header, `X-Forwarded-For` through `ratelimit.clientIp`).
    trusted_proxy,
};

pub const Signal = struct {
    address: netaddr.Ip,
    /// Has no default: whoever reports says how they know.
    proof: Proof,
    /// Names the offence, as "example/slow-handshake"; printable ASCII, 96 octets at most.
    scenario: []const u8,
    /// For a person who reads `cscli alerts inspect`; cut at 200 octets, and what is not printable ASCII is a `?`. Of
    /// offences that were merged the last one's goes out.
    message: []const u8 = "",
    events: u32 = 1,
    /// Whether the daemon's profiles are to decide on it (by default they ban for 4 hours). False: it is noted only.
    remediation: bool = true,
    /// Not 0: a ban of this length goes with the alert, and the profiles add none.
    ban_s: u32 = 0,
};

pub const Reported = enum {
    queued,
    /// The same offence of the same address waits to be sent, or was sent less than `Options.quiet_ms` ago: its count
    /// grew.
    merged,
    /// There is a verdict on the address.
    known,
    unproved,
    /// Loopback, or in `Options.never`.
    exempt,
    /// The scenario is no name.
    invalid,
    /// `Options.max_pending` wait.
    full,
};

pub const Options = struct {
    url: []const u8 = "http://127.0.0.1:8080",
    /// From `cscli machines add`. They can do more than a bouncer's key can: delete decisions, for one.
    machine_id: []const u8,
    password: []const u8,
    /// Asked before something is reported, so that a refused address is not reported for coming back.
    bouncer: ?*bouncer_lib.Bouncer = null,
    /// Never reported, beside loopback, which never is. A proxy or a monitor of one's own belongs here.
    never: []const netaddr.Prefix = &.{},
    /// Offences that wait, by address and scenario. Each takes about 400 octets, allocated once.
    max_pending: u16 = 1024,
    /// How long offences are gathered before they are sent.
    gather_ms: u32 = 2_000,
    /// One alert for one address and scenario in this time; what comes meanwhile is the next one's count.
    quiet_ms: u32 = 60_000,
    /// After a failure.
    retry_ms: u32 = 10_000,
    /// The origin of a ban of `Signal.ban_s`.
    origin: []const u8 = "zig-libs",
    clock: clock_lib.Clock = bouncer_lib.boottime,
    wall: clock_lib.WallClock = .system,
};

const loopback = [_]netaddr.Prefix{
    .{ .addr = .{ .v4 = .{ 127, 0, 0, 0 } }, .bits = 8 },
    .{ .addr = .ipv6_loopback, .bits = 128 },
};

pub const Stats = struct {
    /// Alerts the daemon took.
    sent: u64,
    /// Offences there was no room for.
    full: u64,
    /// Alerts the daemon refused three times.
    rejected: u64,
    /// Attempts that failed.
    failures: u64,
    /// Offences that wait.
    pending: u32,
};

const max_scenario = 96;
const max_message = 200;
const batch = 32;

const Slot = struct {
    used: bool = false,
    address: netaddr.Ip = undefined,
    scenario_len: u8 = 0,
    message_len: u8 = 0,
    refusals: u8 = 0,
    /// What is asked for of the events that wait, and of those that came while the others were on their way.
    now: Ask = .{},
    later: Ask = .{},
    /// Not told yet; 0: nothing of this slot waits.
    events: u32 = 0,
    /// Of those, the ones in the batch that is on its way.
    taken: u32 = 0,
    last_ms: i64 = 0,
    quiet_until_ms: u64 = 0,
    scenario: [max_scenario]u8 = undefined,
    message: [max_message]u8 = undefined,

    fn isFor(s: *const Slot, signal: *const Signal) bool {
        return s.used and s.address.eql(signal.address) and std.mem.eql(u8, s.scenario[0..s.scenario_len], signal.scenario);
    }

    fn take(s: *Slot, signal: *const Signal, wall_ms: i64) void {
        const ask = if (s.taken == 0) &s.now else &s.later;
        if (s.events == s.taken) ask.* = .{ .first_ms = wall_ms };
        ask.add(.{ .remediation = signal.remediation, .ban_s = signal.ban_s });
        s.events +|= @max(1, signal.events);
        s.last_ms = wall_ms;
        const n = @min(signal.message.len, max_message);
        for (s.message[0..n], signal.message[0..n]) |*to, c| to.* = if (c < ' ' or c >= 0x7f) '?' else c;
        s.message_len = @intCast(n);
    }
};

const Ask = struct {
    first_ms: i64 = 0,
    remediation: bool = false,
    ban_s: u32 = 0,

    /// The graver word holds for all.
    fn add(a: *Ask, b: Ask) void {
        a.remediation = a.remediation or b.remediation;
        a.ban_s = @max(a.ban_s, b.ban_s);
    }
};

/// Of a slot, to find it among many: under an attack that comes from everywhere each `report` looks through them all.
fn tagOf(signal: *const Signal) u32 {
    return @truncate(std.hash.Wyhash.hash(std.hash.Wyhash.hash(0, signal.scenario), &signal.address.as16()));
}

/// Does not move after `init`. `report` and `stats` are for any thread.
pub const Signals = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    client: *http.Client,
    options: Options,
    base: []const u8,

    /// Held for a few steps in memory, never over a request.
    mutex: std.Io.Mutex = .init,
    wake: std.Io.Condition = .init,
    slots: []Slot,
    tags: []u32,
    /// Slots with events.
    waiting: u32 = 0,
    full: u64 = 0,

    /// One batch at a time; it also guards the token.
    sending: std.Io.Mutex = .init,
    token: ?[]u8 = null,

    group: std.Io.Group = .init,
    running: bool = false,

    sent: std.atomic.Value(u64) = .init(0),
    rejected: std.atomic.Value(u64) = .init(0),
    failures: std.atomic.Value(u64) = .init(0),

    pub const InitError = error{ InvalidOptions, OutOfMemory };

    pub fn init(s: *Signals, gpa: std.mem.Allocator, io: std.Io, client: *http.Client, options: Options) InitError!void {
        const base = lapi.baseOf(options.url) orelse return error.InvalidOptions;
        if (options.machine_id.len == 0 or options.password.len == 0 or options.max_pending == 0 or options.gather_ms == 0 or !isName(options.origin)) return error.InvalidOptions;
        const slots = try gpa.alloc(Slot, options.max_pending);
        errdefer gpa.free(slots);
        @memset(slots, .{});
        const tags = try gpa.alloc(u32, options.max_pending);
        @memset(tags, 0);
        s.* = .{ .gpa = gpa, .io = io, .client = client, .options = options, .base = base, .slots = slots, .tags = tags };
    }

    /// What still waits is lost; a server that stops in order calls `flush` before.
    pub fn deinit(s: *Signals) void {
        if (s.running) s.group.cancel(s.io);
        s.forgetToken();
        s.gpa.free(s.slots);
        s.gpa.free(s.tags);
        s.* = undefined;
    }

    /// A task that sends what was reported, `gather_ms` after the first of it.
    pub fn start(s: *Signals) std.Io.ConcurrentError!void {
        std.debug.assert(!s.running);
        try s.group.concurrent(s.io, run, .{s});
        s.running = true;
    }

    fn run(s: *Signals) void {
        while (true) {
            {
                s.mutex.lock(s.io) catch return;
                defer s.mutex.unlock(s.io);
                while (s.waiting == 0) s.wake.wait(s.io, &s.mutex) catch return;
            }
            s.io.sleep(.fromMilliseconds(s.options.gather_ms), .awake) catch return;
            s.flush() catch |err| {
                if (err == error.Canceled) return;
                s.io.sleep(.fromMilliseconds(s.options.retry_ms), .awake) catch return;
            };
        }
    }

    fn now(s: *const Signals) u64 {
        return s.options.clock.now() / std.time.ns_per_ms;
    }

    fn isName(text: []const u8) bool {
        if (text.len == 0 or text.len > max_scenario) return false;
        for (text) |c| if (c <= ' ' or c >= 0x7f) return false;
        return true;
    }

    /// Takes note of an offence. Waits for nobody but another `report`, and takes no memory.
    pub fn report(s: *Signals, signal: Signal) Reported {
        if (signal.proof == .none) return .unproved;
        if (!isName(signal.scenario)) return .invalid;
        var one = signal;
        one.address = signal.address.unmap();
        for (loopback) |p| if (p.contains(one.address)) return .exempt;
        for (s.options.never) |p| if (p.contains(one.address)) return .exempt;
        if (s.options.bouncer) |b| if (b.find(one.address) != null) return .known;
        const at = s.now();
        const wall_ms = s.options.wall.nowMs();
        const tag = tagOf(&one);
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        for (s.tags, s.slots) |t, *slot| {
            if (t != tag or !slot.isFor(&one)) continue;
            const first = slot.events == 0;
            slot.take(&one, wall_ms);
            if (first) s.waiting += 1;
            s.wake.signal(s.io);
            return if (first and at >= slot.quiet_until_ms) .queued else .merged;
        }
        const i = s.room(at) orelse {
            s.full += 1;
            return .full;
        };
        const slot = &s.slots[i];
        s.tags[i] = tag;
        slot.* = .{ .used = true, .address = one.address, .scenario_len = @intCast(one.scenario.len) };
        @memcpy(slot.scenario[0..one.scenario.len], one.scenario);
        slot.take(&one, wall_ms);
        s.waiting += 1;
        s.wake.signal(s.io);
        return .queued;
    }

    /// A slot of which nothing waits; best one that is not in its quiet time either.
    fn room(s: *const Signals, at: u64) ?usize {
        if (s.waiting == s.slots.len) return null;
        var second: ?usize = null;
        for (s.slots, 0..) |*slot, i| {
            if (slot.events != 0) continue;
            if (!slot.used or at >= slot.quiet_until_ms) return i;
            second = second orelse i;
        }
        return second;
    }

    pub fn stats(s: *Signals) Stats {
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        return .{
            .sent = s.sent.load(.monotonic),
            .full = s.full,
            .rejected = s.rejected.load(.monotonic),
            .failures = s.failures.load(.monotonic),
            .pending = s.waiting,
        };
    }

    /// Sends everything that waits and is not in its quiet time. What could not be sent waits on; an alert the daemon
    /// refused three times is counted and gone.
    pub fn flush(s: *Signals) lapi.Error!void {
        try s.sending.lock(s.io);
        defer s.sending.unlock(s.io);
        while (true) {
            var out: [batch]Slot = undefined;
            var from: [batch]*Slot = undefined;
            const n = s.take(&out, &from);
            if (n == 0) return;
            const result = s.send(out[0..n]);
            s.settle(from[0..n], if (result) |_| .sent else |err| if (err == error.Refused) .refused else .failed);
            result catch |err| {
                if (err != error.Canceled) _ = s.failures.fetchAdd(1, .monotonic);
                return if (err == error.Refused) error.UnexpectedStatus else @errorCast(err);
            };
        }
    }

    fn take(s: *Signals, out: *[batch]Slot, from: *[batch]*Slot) usize {
        const at = s.now();
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        var n: usize = 0;
        for (s.slots) |*slot| {
            if (slot.events == 0) continue;
            // What was seen before the verdict came is what the verdict is for. Told later, it would be another ban.
            if (s.options.bouncer) |b| if (b.find(slot.address) != null) {
                slot.events = 0;
                slot.refusals = 0;
                s.waiting -= 1;
                continue;
            };
            if (at < slot.quiet_until_ms) continue;
            slot.taken = slot.events;
            out[n] = slot.*;
            from[n] = slot;
            n += 1;
            if (n == batch) break;
        }
        return n;
    }

    fn settle(s: *Signals, slots: []const *Slot, how: enum { sent, refused, failed }) void {
        const quiet_until = s.now() +| s.options.quiet_ms;
        s.mutex.lockUncancelable(s.io);
        defer s.mutex.unlock(s.io);
        for (slots) |slot| {
            const over = switch (how) {
                .sent => true,
                .failed => false,
                .refused => blk: {
                    slot.refusals += 1;
                    break :blk slot.refusals == 3;
                },
            };
            if (over) {
                slot.events -= slot.taken;
                if (slot.events == 0) s.waiting -= 1 else slot.now = slot.later;
                slot.refusals = 0;
                slot.quiet_until_ms = quiet_until;
                _ = (if (how == .sent) &s.sent else &s.rejected).fetchAdd(1, .monotonic);
            } else if (slot.events != slot.taken) slot.now.add(slot.later);
            slot.taken = 0;
        }
    }

    /// `Refused`: a status that is about the alerts, not about the login.
    fn send(s: *Signals, alerts: []const Slot) (lapi.Error || error{Refused})!void {
        const body = s.alertsBody(alerts) catch return error.OutOfMemory;
        defer s.gpa.free(body);
        const url = try s.gpa.print("{s}/v1/alerts", .{s.base});
        defer s.gpa.free(url);
        var fresh = false;
        while (true) {
            if (s.token == null) {
                try s.login();
                fresh = true;
            }
            const status = blk: {
                const bearer = try s.gpa.print("Bearer {s}", .{s.token.?});
                defer {
                    std.crypto.secureZero(u8, bearer);
                    s.gpa.free(bearer);
                }
                break :blk try lapi.post(s.client, url, &.{
                    .{ .name = "Authorization", .value = bearer },
                    .{ .name = "Content-Type", .value = "application/json" },
                }, body);
            };
            switch (status) {
                200...299 => return,
                401, 403 => {
                    // It lasts for an hour. One that is a moment old and is refused is not about that.
                    s.forgetToken();
                    if (fresh) return error.Denied;
                },
                else => return error.Refused,
            }
        }
    }

    fn forgetToken(s: *Signals) void {
        const token = s.token orelse return;
        std.crypto.secureZero(u8, token);
        s.gpa.free(token);
        s.token = null;
    }

    fn login(s: *Signals) lapi.Error!void {
        const url = try s.gpa.print("{s}/v1/watchers/login", .{s.base});
        defer s.gpa.free(url);
        const body = try std.json.Stringify.valueAlloc(s.gpa, .{ .machine_id = s.options.machine_id, .password = s.options.password, .scenarios = @as([]const []const u8, &.{}) }, .{});
        defer {
            std.crypto.secureZero(u8, body);
            s.gpa.free(body);
        }
        var res = s.client.request(.post, url, .{
            .headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
            .body = body,
            .follow_redirects = false,
            .body_read_timeout_ms = 10_000,
        }) catch |err| return lapi.failureOf(err);
        defer res.deinit();
        switch (res.status) {
            200...299 => {},
            401, 403 => return error.Denied,
            else => return error.UnexpectedStatus,
        }
        const answer = res.readAllAlloc(s.gpa, 16 * 1024) catch |err| return switch (err) {
            error.BodyTooLarge => error.Malformed,
            else => lapi.failureOf(err),
        };
        defer {
            std.crypto.secureZero(u8, answer);
            s.gpa.free(answer);
        }
        const parsed = std.json.parseFromSlice(struct { token: []const u8 }, s.gpa, answer, .{ .ignore_unknown_fields = true }) catch |err| return switch (err) {
            error.OutOfMemory => error.OutOfMemory,
            else => error.Malformed,
        };
        defer parsed.deinit();
        if (!lapi.isHeaderValue(parsed.value.token)) return error.Malformed;
        s.token = try s.gpa.dupe(u8, parsed.value.token);
    }

    fn alertsBody(s: *Signals, alerts: []const Slot) ![]u8 {
        var out: std.Io.Writer.Allocating = .init(s.gpa);
        errdefer out.deinit();
        var j: std.json.Stringify = .{ .writer = &out.writer };
        try j.beginArray();
        for (alerts) |*a| {
            var ip_buf: [netaddr.max_ip_text_len]u8 = undefined;
            const ip = netaddr.formatIp(a.address, &ip_buf);
            const scenario = a.scenario[0..a.scenario_len];
            var start_buf: [32]u8 = undefined;
            var stop_buf: [32]u8 = undefined;
            var ban_buf: [16]u8 = undefined;
            const ban = [_]Ban{.{
                .duration = std.mem.print(&ban_buf, "{d}s", .{a.now.ban_s}) catch unreachable,
                .value = ip,
                .origin = s.options.origin,
                .scenario = scenario,
            }};
            // Every name but `remediation`, `ip` and `decisions` is one the daemon asks for.
            try j.write(.{
                .scenario = scenario,
                .scenario_hash = "",
                .scenario_version = "",
                .message = a.message[0..a.message_len],
                .events_count = a.events,
                .start_at = rfc3339(a.now.first_ms, &start_buf),
                .stop_at = rfc3339(a.last_ms, &stop_buf),
                .capacity = 0,
                .leakspeed = "0s",
                .simulated = false,
                .remediation = a.now.remediation,
                .events = @as([]const u32, &.{}),
                .source = .{ .scope = "Ip", .value = ip, .ip = ip },
                .decisions = @as([]const Ban, if (a.now.ban_s == 0) &.{} else &ban),
            });
        }
        try j.endArray();
        return out.toOwnedSlice();
    }

    const Ban = struct {
        type: []const u8 = "ban",
        duration: []const u8,
        scope: []const u8 = "Ip",
        value: []const u8,
        origin: []const u8,
        scenario: []const u8,
    };
};

fn rfc3339(ms: i64, buf: *[32]u8) []const u8 {
    const s: std.time.epoch.EpochSeconds = .{ .secs = @intCast(std.math.clamp(@divFloor(ms, 1000), 0, 253402300799)) };
    const day = s.getEpochDay().calculateYearDay();
    const month = day.calculateMonthDay();
    const time = s.getDaySeconds();
    return std.mem.print(buf, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}Z", .{
        day.year,               month.month.numeric(),     month.day_index + 1,
        time.getHoursIntoDay(), time.getMinutesIntoHour(), time.getSecondsIntoMinute(),
    }) catch unreachable;
}

test "the time of an alert" {
    var buf: [32]u8 = undefined;
    const testing = std.testing;
    try testing.expectEqualStrings("2027-01-01T09:38:57Z", rfc3339(1798796337_999, &buf));
    try testing.expectEqualStrings("2028-02-29T00:00:00Z", rfc3339(1835395200_000, &buf));
    try testing.expectEqualStrings("1970-01-01T00:00:00Z", rfc3339(-5, &buf));
    try testing.expectEqualStrings("9999-12-31T23:59:59Z", rfc3339(std.math.maxInt(i64), &buf));
}
