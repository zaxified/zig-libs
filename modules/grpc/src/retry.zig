// SPDX-License-Identifier: MIT

//! What a `Client` does with an attempt that failed, without any I/O: the
//! service configuration per method, the retry policy of gRFC A6 (backoff,
//! retryable codes, server pushback, throttling, transparent retries) and the
//! delays between dials of `connection-backoff.md`.
//!
//! Everything here is a function of its arguments. The random bits of a jitter
//! are handed in, so a test can say which delay it expects.
//!
//! Provenance: clean-room from the published gRFC A6 and gRPC's
//! `doc/service_config.md` and `doc/connection-backoff.md`. Where A6 leaves a
//! question open, grpc-go's behaviour is the answer; the place says so.

const std = @import("std");
const status_mod = @import("status.zig");
const Status = status_mod.Status;

// ── service configuration ───────────────────────────────────────────────────

/// The part of a service configuration this client uses
/// (`doc/service_config.md`), as a Zig value. Slices are borrowed: they must
/// outlive the client.
pub const ServiceConfig = struct {
    methods: []const MethodConfig = &.{},
    /// One bucket for the whole client (A6: "per server name").
    retry_throttling: ?RetryThrottling = null,

    pub const Error = error{InvalidServiceConfig};

    /// The configuration for `path` (`/{service}/{method}`): an exact name
    /// first, then one with an empty method, then one with both empty.
    pub fn forPath(sc: *const ServiceConfig, path: []const u8) ?*const MethodConfig {
        const rest = if (path.len != 0 and path[0] == '/') path[1..] else path;
        const slash = std.mem.findScalarLast(u8, rest, '/') orelse rest.len;
        const service = rest[0..slash];
        const method = if (slash < rest.len) rest[slash + 1 ..] else "";
        var by_service: ?*const MethodConfig = null;
        var default: ?*const MethodConfig = null;
        for (sc.methods) |*mc| for (mc.names) |n| {
            if (n.service.len == 0) {
                if (default == null) default = mc;
            } else if (std.mem.eql(u8, n.service, service)) {
                if (n.method.len == 0) {
                    if (by_service == null) by_service = mc;
                } else if (std.mem.eql(u8, n.method, method)) return mc;
            }
        };
        return by_service orelse default;
    }

    /// The validation rules of A6 and `service_config.md`: a policy that
    /// breaks one is refused as a whole, never used in part.
    pub fn check(sc: *const ServiceConfig) Error!void {
        for (sc.methods, 0..) |*mc, i| {
            for (mc.names, 0..) |n, j| {
                // A method without its service names nothing.
                if (n.service.len == 0 and n.method.len != 0) return error.InvalidServiceConfig;
                // "Each name entry must be unique across the entire config."
                for (sc.methods[0 .. i + 1], 0..) |*other, k| {
                    const names = if (k == i) other.names[0..j] else other.names;
                    for (names) |o| {
                        if (std.mem.eql(u8, o.service, n.service) and std.mem.eql(u8, o.method, n.method))
                            return error.InvalidServiceConfig;
                    }
                }
            }
            if (mc.retry) |*rp| try rp.check();
        }
        if (sc.retry_throttling) |t| {
            if (t.max_tokens == 0 or t.max_tokens > 1000) return error.InvalidServiceConfig;
            if (!(t.token_ratio > 0) or !std.math.isFinite(t.token_ratio)) return error.InvalidServiceConfig;
        }
    }
};

pub const MethodConfig = struct {
    /// Which methods this is for. A name with an empty `method` is every
    /// method of the service, one with both empty is every other method.
    names: []const Name,
    /// What a call that does not say so itself does while the channel cannot
    /// connect: wait (true) or fail with UNAVAILABLE.
    wait_for_ready: ?bool = null,
    /// The longest a call may take; the shorter of this and the call's own.
    timeout_ms: ?u64 = null,
    /// Tighter message bounds than the client's (`Options`), never wider.
    max_request_message_size: ?u32 = null,
    max_response_message_size: ?u32 = null,
    /// null: a failed call is not repeated (transparent retries aside).
    retry: ?RetryPolicy = null,

    pub const Name = struct { service: []const u8 = "", method: []const u8 = "" };
};

/// `retryPolicy` of gRFC A6. A code belongs in `retryable` when the method may
/// run twice, or when that code says that it did not run.
pub const RetryPolicy = struct {
    /// All attempts, the first included; at least 2, and more than
    /// `max_attempts_limit` counts as that.
    max_attempts: u32,
    initial_backoff_ms: u64,
    max_backoff_ms: u64,
    multiplier: f64 = 2,
    retryable: []const Status,

    /// A6's client-side maximum.
    pub const max_attempts_limit = 5;

    fn check(rp: *const RetryPolicy) ServiceConfig.Error!void {
        if (rp.max_attempts < 2 or rp.initial_backoff_ms == 0 or rp.max_backoff_ms == 0) return error.InvalidServiceConfig;
        if (!(rp.multiplier > 0) or !std.math.isFinite(rp.multiplier)) return error.InvalidServiceConfig;
        if (rp.retryable.len == 0) return error.InvalidServiceConfig;
        for (rp.retryable) |s| {
            // OK is not a failure, and a code this module does not know is a typo.
            if (s == .ok or @backingInt(s) > 16) return error.InvalidServiceConfig;
        }
    }

    fn retries(rp: *const RetryPolicy, s: Status) bool {
        return std.mem.findScalar(Status, rp.retryable, s) != null;
    }

    /// The wait before the `n`-th retry in a row (from 0), jitter included.
    pub fn delayMs(rp: *const RetryPolicy, n: u32, bits: u64) u64 {
        return jittered(@as(f64, @floatFromInt(rp.initial_backoff_ms)), rp.multiplier, n, @floatFromInt(rp.max_backoff_ms), 0.2, bits);
    }
};

pub const RetryThrottling = struct {
    /// 1 to 1000.
    max_tokens: u32,
    /// What a success gives back; three decimal places count.
    token_ratio: f64,
};

// ── throttling ──────────────────────────────────────────────────────────────

/// The token bucket of A6, in thousandths of a token. Not synchronized: the
/// client holds its lock.
pub const Throttle = struct {
    max: u64,
    ratio: u64,
    tokens: u64,

    pub fn init(t: RetryThrottling) Throttle {
        const max: u64 = @as(u64, t.max_tokens) * 1000;
        // Capped at `max` (more has no effect), which also bounds the cast.
        const ratio = @min(@trunc(t.token_ratio * 1000), @as(f64, @floatFromInt(max)));
        return .{ .max = max, .ratio = @intFromFloat(ratio), .tokens = max };
    }

    /// A failure that counts. True: no retry now.
    fn failed(t: *Throttle) bool {
        t.tokens -|= 1000;
        return t.tokens <= t.max / 2;
    }

    pub fn succeeded(t: *Throttle) void {
        t.tokens = @min(t.max, t.tokens + t.ratio);
    }
};

// ── keepalive ───────────────────────────────────────────────────────────────

/// PINGs on a connection from which nothing comes (gRFC A8, `keepalive.md`):
/// they find a server that is gone while a call waits for it, and keep a NAT or
/// proxy from forgetting the connection. A server may not like many: grpc-go
/// answers more than one in five minutes, by default, with GOAWAY
/// (ENHANCE_YOUR_CALM), after which the client doubles `time_ms`.
pub const Keepalive = struct {
    /// Silence before a PING; less than `min_time_ms` counts as that.
    time_ms: u64,
    /// Silence after it that ends the connection. Its calls fail with
    /// UNAVAILABLE.
    timeout_ms: u64 = 20_000,
    /// PING also while no call runs.
    permit_without_calls: bool = false,

    /// A8's floor.
    pub const min_time_ms = 10_000;
};

// ── the decision ────────────────────────────────────────────────────────────

/// `grpc-retry-pushback-ms` of a response.
pub const Pushback = union(enum) {
    none,
    /// Negative, not a number, or given twice: "do not retry at all".
    stop,
    after_ms: u31,

    /// `values`: every value of the field in the response.
    pub fn parse(values: []const []const u8) Pushback {
        if (values.len == 0) return .none;
        if (values.len != 1) return .stop; // grpc-go
        const v = values[0];
        // "an ASCII encoded signed 32-bit integer with no unnecessary leading zeros"
        if (v.len == 0 or v.len > 10) return .stop;
        for (v) |c| if (c < '0' or c > '9') return .stop;
        if (v.len > 1 and v[0] == '0') return .stop;
        return .{ .after_ms = std.fmt.parseInt(u31, v, 10) catch return .stop };
    }
};

/// How an attempt ended before it was committed.
pub const Outcome = struct {
    reached: Reached,
    status: Status,
    pushback: Pushback = .none,

    pub const Reached = enum {
        /// The session wrote no octet of the call.
        not_sent,
        /// Sent, and the server said that no handler saw it:
        /// RST_STREAM(REFUSED_STREAM), or a GOAWAY with a lower last stream id.
        refused,
        /// A handler may have seen it.
        server,

        /// `wrote`: the session was asked to write the request's HEADERS,
        /// whatever became of them (a write that failed may have got through);
        /// `refused`: the server said that it did not process the stream.
        pub fn of(wrote: bool, refused: bool) Reached {
            if (!wrote) return .not_sent;
            return if (refused) .refused else .server;
        }
    };
};

pub const Verdict = union(enum) {
    /// The status is the call's.
    give_up,
    /// Again at once, and it does not count.
    transparent,
    after_ms: u64,
};

/// The attempts of one call so far.
pub const Attempts = struct {
    /// Attempts made but the first and the transparent ones: what
    /// `grpc-previous-rpc-attempts` says.
    retries: u32 = 0,
    /// The one transparent retry of a refused call was used.
    refused: bool = false,
    /// Retries since the last pushback: the exponent of the backoff.
    in_row: u32 = 0,

    /// Decide about a failed attempt of a call that is not committed, and
    /// count the retry when there is one. `bits`: 64 random bits.
    pub fn decide(a: *Attempts, policy: ?*const RetryPolicy, throttle: ?*Throttle, o: Outcome, bits: u64) Verdict {
        switch (o.reached) {
            .not_sent => return .transparent,
            .refused => if (!a.refused) {
                a.refused = true;
                return .transparent;
            },
            .server => {},
        }
        if (o.pushback == .stop) {
            if (throttle) |t| _ = t.failed();
            return .give_up;
        }
        const rp = policy orelse return .give_up;
        // A pushback with a delay does not make a code retryable (grpc-go).
        if (!rp.retries(o.status)) return .give_up;
        if (throttle) |t| if (t.failed()) return .give_up;
        if (a.retries + 1 >= @min(rp.max_attempts, RetryPolicy.max_attempts_limit)) return .give_up;
        a.retries += 1;
        switch (o.pushback) {
            .after_ms => |ms| {
                a.in_row = 0;
                return .{ .after_ms = ms };
            },
            else => {
                defer a.in_row += 1;
                return .{ .after_ms = rp.delayMs(a.in_row, bits) };
            },
        }
    }
};

// ── backoff between dials ───────────────────────────────────────────────────

/// `doc/connection-backoff.md`; the defaults are its.
pub const Backoff = struct {
    base_ms: u64 = 1_000,
    multiplier: f64 = 1.6,
    jitter: f64 = 0.2,
    max_ms: u64 = 120_000,
    /// The shortest time a dial gets, TLS and the server's SETTINGS included;
    /// a longer backoff gives it that long.
    min_connect_timeout_ms: u64 = 20_000,

    pub const Error = error{InvalidBackoff};

    pub fn check(b: *const Backoff) Error!void {
        if (b.base_ms == 0 or b.max_ms == 0 or b.min_connect_timeout_ms == 0) return error.InvalidBackoff;
        if (!(b.multiplier >= 1) or !std.math.isFinite(b.multiplier)) return error.InvalidBackoff;
        if (!(b.jitter >= 0 and b.jitter <= 1)) return error.InvalidBackoff;
    }

    /// From the start of the `n`-th failed dial in a row (from 0) to the next.
    pub fn delayMs(b: *const Backoff, n: u32, bits: u64) u64 {
        return jittered(@floatFromInt(b.base_ms), b.multiplier, n, @floatFromInt(b.max_ms), b.jitter, bits);
    }
};

/// `min(base × multiplier^n, max) × random(1 - jitter, 1 + jitter)`, at most
/// 100 years.
fn jittered(base: f64, multiplier: f64, n: u32, max: f64, jitter: f64, bits: u64) u64 {
    const grown = @min(base * std.math.pow(f64, multiplier, @floatFromInt(n)), max);
    const unit = @as(f64, @floatFromInt(bits >> 11)) * 0x1p-53; // [0, 1)
    const d = grown * (1 - jitter + 2 * jitter * unit);
    const century: f64 = 100.0 * 365 * std.time.ms_per_day;
    return if (d >= century) @intFromFloat(century) else @intFromFloat(@round(d));
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;
const mid: u64 = 1 << 63; // jitter factor exactly 1

const unavailable: RetryPolicy = .{ .max_attempts = 4, .initial_backoff_ms = 100, .max_backoff_ms = 1000, .retryable = &.{.unavailable} };

test "decide: the table of A6, one failed attempt" {
    const reached = Outcome.Reached.of;
    const Case = struct { ?*const RetryPolicy, Outcome, Verdict, u32 };
    const cases = [_]Case{
        // policy, outcome, verdict, retries counted
        .{ null, .{ .reached = .server, .status = .unavailable }, .give_up, 0 },
        .{ &unavailable, .{ .reached = .server, .status = .unavailable }, .{ .after_ms = 100 }, 1 },
        .{ &unavailable, .{ .reached = .server, .status = .internal }, .give_up, 0 },
        .{ &unavailable, .{ .reached = .server, .status = .unavailable, .pushback = .stop }, .give_up, 0 },
        .{ &unavailable, .{ .reached = .server, .status = .unavailable, .pushback = .{ .after_ms = 7 } }, .{ .after_ms = 7 }, 1 },
        .{ &unavailable, .{ .reached = .server, .status = .unavailable, .pushback = .{ .after_ms = 0 } }, .{ .after_ms = 0 }, 1 },
        // a pushback does not make a code retryable
        .{ &unavailable, .{ .reached = .server, .status = .internal, .pushback = .{ .after_ms = 7 } }, .give_up, 0 },
        // transparent: whatever the policy, and not counted
        .{ null, .{ .reached = reached(false, false), .status = .unavailable }, .transparent, 0 },
        .{ null, .{ .reached = reached(true, true), .status = .unavailable }, .transparent, 0 },
        .{ &unavailable, .{ .reached = reached(true, true), .status = .unavailable }, .transparent, 0 },
        // HEADERS written, then lost with the socket: a handler may have run,
        // so only the policy can say "again", and it counts
        .{ null, .{ .reached = reached(true, false), .status = .unavailable }, .give_up, 0 },
        .{ &unavailable, .{ .reached = reached(true, false), .status = .unavailable }, .{ .after_ms = 100 }, 1 },
    };
    for (cases, 0..) |c, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var a: Attempts = .{};
        try testing.expectEqualDeep(c[2], a.decide(c[0], null, c[1], mid));
        try testing.expectEqual(c[3], a.retries);
    }
}

test "decide: a refused call goes again at once only once, then by the policy; one never sent always" {
    var a: Attempts = .{};
    const refused: Outcome = .{ .reached = .refused, .status = .unavailable };
    try testing.expectEqual(.transparent, a.decide(null, null, refused, mid));
    try testing.expectEqual(.give_up, a.decide(null, null, refused, mid));
    try testing.expectEqualDeep(Verdict{ .after_ms = 100 }, a.decide(&unavailable, null, refused, mid));
    for (0..50) |_| try testing.expectEqual(.transparent, a.decide(null, null, .{ .reached = .not_sent, .status = .unavailable }, mid));
    try testing.expectEqual(1, a.retries);
}

test "decide: attempts end at max_attempts and never above five; the backoff grows and a pushback starts it anew" {
    const fail: Outcome = .{ .reached = .server, .status = .unavailable };
    var a: Attempts = .{};
    try testing.expectEqualDeep(Verdict{ .after_ms = 100 }, a.decide(&unavailable, null, fail, mid));
    try testing.expectEqualDeep(Verdict{ .after_ms = 200 }, a.decide(&unavailable, null, fail, mid));
    try testing.expectEqualDeep(Verdict{ .after_ms = 400 }, a.decide(&unavailable, null, fail, mid));
    try testing.expectEqual(.give_up, a.decide(&unavailable, null, fail, mid));
    try testing.expectEqual(3, a.retries);

    var many = unavailable;
    many.max_attempts = 100;
    a = .{};
    var n: usize = 0;
    while (a.decide(&many, null, fail, mid) != .give_up) n += 1;
    try testing.expectEqual(4, n);

    a = .{};
    _ = a.decide(&many, null, fail, mid);
    _ = a.decide(&many, null, fail, mid);
    _ = a.decide(&many, null, .{ .reached = .server, .status = .unavailable, .pushback = .{ .after_ms = 5 } }, mid);
    try testing.expectEqualDeep(Verdict{ .after_ms = 100 }, a.decide(&many, null, fail, mid));
}

test "throttle: retries stop at half the tokens and come back with successes" {
    var t: Throttle = .init(.{ .max_tokens = 10, .token_ratio = 0.5466 });
    try testing.expectEqual(546, t.ratio); // three places
    const fail: Outcome = .{ .reached = .server, .status = .unavailable };
    // 9, 8, 7, 6 are over the threshold of 5; the fifth failure is not.
    for (0..4) |_| {
        var a: Attempts = .{};
        try testing.expect(a.decide(&unavailable, &t, fail, mid) == .after_ms);
    }
    var a: Attempts = .{};
    try testing.expectEqual(.give_up, a.decide(&unavailable, &t, fail, mid));
    try testing.expectEqual(5000, t.tokens);
    // What says nothing about the server's health is not counted …
    _ = a.decide(&unavailable, &t, .{ .reached = .server, .status = .invalid_argument }, mid);
    _ = a.decide(null, &t, .{ .reached = .not_sent, .status = .unavailable }, mid);
    a = .{};
    _ = a.decide(null, &t, .{ .reached = .refused, .status = .unavailable }, mid);
    try testing.expectEqual(5000, t.tokens);
    // … a pushback that says stop is, also without a policy.
    _ = a.decide(null, &t, .{ .reached = .server, .status = .internal, .pushback = .stop }, mid);
    try testing.expectEqual(4000, t.tokens);
    for (0..20) |_| t.succeeded();
    try testing.expectEqual(10_000, t.tokens);
    for (0..20) |_| _ = t.failed();
    try testing.expectEqual(0, t.tokens);
    // A ratio far over the bucket fills it.
    var big: Throttle = .init(.{ .max_tokens = 1, .token_ratio = 1e300 });
    _ = big.failed();
    big.succeeded();
    try testing.expectEqual(1000, big.tokens);
}

test "pushback: what is a delay, what says stop" {
    try testing.expectEqual(.none, Pushback.parse(&.{}));
    try testing.expectEqualDeep(Pushback{ .after_ms = 0 }, Pushback.parse(&.{"0"}));
    try testing.expectEqualDeep(Pushback{ .after_ms = 1500 }, Pushback.parse(&.{"1500"}));
    try testing.expectEqualDeep(Pushback{ .after_ms = std.math.maxInt(i32) }, Pushback.parse(&.{"2147483647"}));
    for ([_][]const u8{ "", "-1", "+1", "2147483648", "99999999999", "007", "1.5", "soon", "1_0", " 1" }) |v|
        try testing.expectEqual(.stop, Pushback.parse(&.{v}));
    try testing.expectEqual(.stop, Pushback.parse(&.{ "1", "2" }));
}

test "delays: the jitter is a fifth to both sides, the ceiling and huge exponents hold" {
    const b: Backoff = .{};
    try b.check();
    try testing.expectEqual(1000, b.delayMs(0, mid));
    try testing.expectEqual(1600, b.delayMs(1, mid));
    try testing.expectEqual(2560, b.delayMs(2, mid));
    try testing.expectEqual(120_000, b.delayMs(11, mid));
    try testing.expectEqual(120_000, b.delayMs(std.math.maxInt(u32), mid));
    try testing.expectEqual(800, b.delayMs(0, 0));
    try testing.expectEqual(1200, b.delayMs(0, std.math.maxInt(u64)));
    try testing.expectEqual(96_000, b.delayMs(40, 0));
    const wide: Backoff = .{ .base_ms = std.math.maxInt(u64), .max_ms = std.math.maxInt(u64) };
    try testing.expectEqual(100 * 365 * std.time.ms_per_day, wide.delayMs(3, 1));
    // a shrinking policy is legal in A6 (`backoffMultiplier` > 0)
    const shrink: RetryPolicy = .{ .max_attempts = 3, .initial_backoff_ms = 100, .max_backoff_ms = 1000, .multiplier = 0.5, .retryable = &.{.aborted} };
    try testing.expectEqual(50, shrink.delayMs(1, mid));
    try testing.expectError(error.InvalidBackoff, (Backoff{ .multiplier = 0.9 }).check());
    try testing.expectError(error.InvalidBackoff, (Backoff{ .multiplier = std.math.nan(f64) }).check());
    try testing.expectError(error.InvalidBackoff, (Backoff{ .jitter = 1.1 }).check());
    try testing.expectError(error.InvalidBackoff, (Backoff{ .base_ms = 0 }).check());
}

test "service config: the closest name wins" {
    const sc: ServiceConfig = .{ .methods = &.{
        .{ .names = &.{.{}}, .timeout_ms = 1 },
        .{ .names = &.{.{ .service = "a.B" }}, .timeout_ms = 2 },
        .{ .names = &.{ .{ .service = "a.B", .method = "Get" }, .{ .service = "c.D", .method = "Put" } }, .timeout_ms = 3 },
    } };
    try sc.check();
    try testing.expectEqual(3, sc.forPath("/a.B/Get").?.timeout_ms.?);
    try testing.expectEqual(3, sc.forPath("/c.D/Put").?.timeout_ms.?);
    try testing.expectEqual(2, sc.forPath("/a.B/List").?.timeout_ms.?);
    try testing.expectEqual(1, sc.forPath("/c.D/Get").?.timeout_ms.?);
    try testing.expectEqual(1, sc.forPath("").?.timeout_ms.?);
    try testing.expectEqual(null, (ServiceConfig{}).forPath("/a.B/Get"));
}

test "service config: what A6 refuses" {
    const ok: RetryPolicy = unavailable;
    const name: []const MethodConfig.Name = &.{.{ .service = "a.B" }};
    var bad: [9]RetryPolicy = @splat(ok);
    bad[0].max_attempts = 1;
    bad[1].initial_backoff_ms = 0;
    bad[2].max_backoff_ms = 0;
    bad[3].multiplier = 0;
    bad[4].multiplier = std.math.inf(f64);
    bad[5].multiplier = std.math.nan(f64);
    bad[6].retryable = &.{};
    bad[7].retryable = &.{.ok};
    bad[8].retryable = &.{@fromBackingInt(17)};
    for (&bad, 0..) |rp, i| {
        errdefer std.debug.print("policy {d}\n", .{i});
        const sc: ServiceConfig = .{ .methods = &.{.{ .names = name, .retry = rp }} };
        try testing.expectError(error.InvalidServiceConfig, sc.check());
    }
    for ([_]RetryThrottling{
        .{ .max_tokens = 0, .token_ratio = 0.1 },
        .{ .max_tokens = 1001, .token_ratio = 0.1 },
        .{ .max_tokens = 10, .token_ratio = 0 },
        .{ .max_tokens = 10, .token_ratio = std.math.nan(f64) },
    }) |t| try testing.expectError(error.InvalidServiceConfig, (ServiceConfig{ .retry_throttling = t }).check());
    const twice: ServiceConfig = .{ .methods = &.{ .{ .names = name }, .{ .names = name } } };
    try testing.expectError(error.InvalidServiceConfig, twice.check());
    const nameless: ServiceConfig = .{ .methods = &.{.{ .names = &.{.{ .method = "Get" }} }} };
    try testing.expectError(error.InvalidServiceConfig, nameless.check());
}
