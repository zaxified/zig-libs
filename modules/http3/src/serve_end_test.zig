// SPDX-License-Identifier: MIT

//! `Server` over loopback: what `Admission.gone_why` says of how a connection ended, and whose connection
//! `Options.on_error_of` names.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const serve = @import("serve.zig");
const code = @import("error_code.zig");
const h = @import("serve_harness.zig");
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const End = serve.Admission.End;

/// Gives each client one of `places` as its token.
const Door = struct {
    places: [8]Place = @splat(.{}),
    let_in: u32 = 0,
    /// Ends told, and calls that came twice or in the wrong order.
    gone: std.atomic.Value(u32) = .init(0),
    wrong: std.atomic.Value(u32) = .init(0),

    const Place = struct {
        end: ?End = null,
        /// What `on_error_of` said with this token.
        faults: [4]?anyerror = @splat(null),
        kinds: [4]http.Server.ErrorKind = undefined,
        statuses: [4]u16 = undefined,
        n: std.atomic.Value(u32) = .init(0),
    };

    fn admission(d: *Door) serve.Admission {
        return .{ .ctx = d, .admit = admit, .gone = goneFn, .gone_why = goneWhy };
    }

    fn admit(ctx: ?*anyopaque, _: usize, _: *const serve.Admission.Client) serve.Admission.Verdict {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        if (d.let_in == d.places.len) return .refuse;
        d.let_in += 1;
        return .{ .accept = .{ .token = &d.places[d.let_in - 1] } };
    }

    fn goneWhy(ctx: ?*anyopaque, _: usize, token: ?*anyopaque, end: *const End) void {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        const p: *Place = @ptrCast(@alignCast(token.?));
        if (p.end != null) _ = d.wrong.fetchAdd(1, .monotonic);
        p.end = end.*;
    }

    fn goneFn(ctx: ?*anyopaque, _: usize, token: ?*anyopaque) void {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        const p: *Place = @ptrCast(@alignCast(token.?));
        if (p.end == null) _ = d.wrong.fetchAdd(1, .monotonic);
        _ = d.gone.fetchAdd(1, .release);
    }

    fn told(ctx: ?*anyopaque, token: ?*anyopaque, kind: http.Server.ErrorKind, err: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const d: *Door = @ptrCast(@alignCast(ctx.?));
        // Without an admission there is no token: the last place has those.
        const p: *Place = if (token) |x| @ptrCast(@alignCast(x)) else &d.places[7];
        const i = p.n.load(.monotonic);
        p.faults[i] = err;
        p.kinds[i] = kind;
        p.statuses[i] = status;
        p.n.store(i + 1, .release);
    }
};

fn reached(counter: *std.atomic.Value(u32), n: u32) !void {
    const Want = struct { counter: *std.atomic.Value(u32), n: u32 };
    try h.wait(Want{ .counter = counter, .n = n }, struct {
        fn f(w: Want) bool {
            return w.counter.load(.acquire) >= w.n;
        }
    }.f);
}

fn handler(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    if (std.mem.eql(u8, req.path, "/broken")) return error.Broken;
    try rw.writeAll("hello");
}

fn answered(_: void, v: *Visit) bool {
    return v.calls[0].end == .whole;
}

test "gone_why: who ended a connection, in which layer, with what, and whether its handshake was over" {
    const Case = enum { client_done, client_breaks_a_rule, silence, certificate_refused, no_common_protocol, stop };
    for (std.enums.values(Case)) |case| {
        errdefer std.debug.print("case {t}\n", .{case});
        var door: Door = .{};
        var o = h.plain(handler, null);
        o.admission = door.admission();
        if (case == .silence) o.connections.idle_timeout_ms = 1000;
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        c.watch(&s);
        var tls = h.client_tls;
        if (case == .certificate_refused) tls.host = .{ .explicit = "elsewhere.example" };
        if (case == .no_common_protocol) tls.alpn_protocols = &.{"other"};
        var calls = [_]Call{.{ .fields = h.request("GET", "/hello") }};
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .tls = &tls, .stay = true, .grease_kind = .second_control };
        defer v.deinit();
        try c.send(&v);
        const handshake = case != .certificate_refused and case != .no_common_protocol;
        if (handshake) try c.until(&v, {}, answered);
        switch (case) {
            .client_done => c.leave(&v),
            .client_breaks_a_rule => c.change(&v, {}, struct {
                fn f(_: void, x: *Visit) void {
                    x.grease = 1;
                }
            }.f),
            .silence => c.frozen.store(true, .release),
            .stop => s.stop(.{ .grace_ns = 10 * std.time.ns_per_s }),
            .certificate_refused, .no_common_protocol => {},
        }
        try reached(&door.gone, 1);
        c.frozen.store(false, .release);
        try c.join(&v);
        try testing.expectEqual(0, door.wrong.load(.monotonic));
        const want: End = switch (case) {
            .client_done => .{ .by = .peer, .layer = .application, .code = code.no_error, .handshake_done = true },
            .client_breaks_a_rule => .{ .by = .us, .layer = .application, .code = code.stream_creation_error, .handshake_done = true },
            .silence => .{ .by = .timeout, .handshake_done = true },
            // CRYPTO_ERROR and the alert: bad_certificate, no_application_protocol.
            .certificate_refused => .{ .by = .peer, .code = 0x100 + 42, .tls_alert = 42 },
            .no_common_protocol => .{ .by = .us, .code = 0x100 + 120, .tls_alert = 120 },
            .stop => .{ .by = .us, .layer = .application, .code = code.no_error, .handshake_done = true },
        };
        try testing.expectEqual(want, door.places[0].end.?);
    }
}

test "on_error_of: names the connection of a refused request and of a handler that failed, beside on_error" {
    const Plain = struct {
        fn hook(ctx: ?*anyopaque, _: http.Server.ErrorKind, _: ?anyerror, _: u16, _: ?std.Io.net.IpAddress) void {
            const n: *std.atomic.Value(u32) = @ptrCast(@alignCast(ctx.?));
            _ = n.fetchAdd(1, .release);
        }
    };
    for ([_]bool{ true, false }) |admitted| for ([_]bool{ true, false }) |both| {
        errdefer std.debug.print("admission {}, on_error too {}\n", .{ admitted, both });
        var door: Door = .{};
        var plain: std.atomic.Value(u32) = .init(0);
        var o = h.plain(handler, null);
        if (admitted) o.admission = door.admission();
        o.on_error_of = Door.told;
        o.on_error_of_ctx = &door;
        if (both) {
            o.http.on_error = Plain.hook;
            o.http.on_error_ctx = &plain;
        }
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, o);
        defer s.deinit();
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        for ([_][]const h.Field{ h.request("GET", "/a%00b"), h.request("GET", "/broken") }, 0..) |fields, i| {
            var calls = [_]Call{.{ .fields = fields }};
            var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
            defer v.deinit();
            try c.send(&v);
            try c.join(&v);
            const place = &door.places[if (admitted) i else 7];
            const at = if (admitted) 0 else i;
            try testing.expectEqual(@as(u32, @intCast(at + 1)), place.n.load(.acquire));
            try testing.expectEqual(@as(http.Server.ErrorKind, if (i == 0) .request_refused else .handler_failed), place.kinds[at]);
            try testing.expectEqualStrings(if (i == 0) "ForbiddenPath" else "Broken", @errorName(place.faults[at].?));
            try testing.expectEqual(@as(u16, if (i == 0) 400 else 500), place.statuses[at]);
            try testing.expectEqual(@as(u32, if (both) @intCast(i + 1) else 0), plain.load(.acquire));
        }
    };
}
