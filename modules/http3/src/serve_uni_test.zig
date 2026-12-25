// SPDX-License-Identifier: MIT

//! `Server` and a client's unidirectional streams of types we do not know (RFC 9114 sections 6.2 and 9): how many it
//! may have at once, that each one that is over is given back, and what they can make us hold.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const serve = @import("serve.zig");
const code = @import("error_code.zig");
const h = @import("serve_harness.zig");
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;
const Alignment = std.mem.Alignment;

fn hello(_: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.writeAll("hello");
}

/// What the server holds, in octets.
const Count = struct {
    live: std.atomic.Value(usize) = .init(0),

    fn allocator(c: *Count) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn moved(c: *Count, from: usize, to: usize) void {
        if (to > from) _ = c.live.fetchAdd(to - from, .monotonic) else _ = c.live.fetchSub(from - to, .monotonic);
    }

    fn alloc(ctx: *anyopaque, len: usize, a: Alignment, ra: usize) ?[*]u8 {
        const c: *Count = @ptrCast(@alignCast(ctx));
        const p = testing.allocator.rawAlloc(len, a, ra) orelse return null;
        c.moved(0, len);
        return p;
    }

    fn resize(ctx: *anyopaque, m: []u8, a: Alignment, len: usize, ra: usize) bool {
        const c: *Count = @ptrCast(@alignCast(ctx));
        if (!testing.allocator.rawResize(m, a, len, ra)) return false;
        c.moved(m.len, len);
        return true;
    }

    fn remap(ctx: *anyopaque, m: []u8, a: Alignment, len: usize, ra: usize) ?[*]u8 {
        const c: *Count = @ptrCast(@alignCast(ctx));
        const p = testing.allocator.rawRemap(m, a, len, ra) orelse return null;
        c.moved(m.len, len);
        return p;
    }

    fn free(ctx: *anyopaque, m: []u8, a: Alignment, ra: usize) void {
        const c: *Count = @ptrCast(@alignCast(ctx));
        c.moved(m.len, 0);
        testing.allocator.rawFree(m, a, ra);
    }
};

fn allGreased(want: u32, v: *Visit) bool {
    return v.greased >= want;
}

fn answered(at: usize, v: *Visit) bool {
    return v.calls[at].end != .open;
}

fn goSecond(_: void, v: *Visit) void {
    v.calls[1].go = true;
}

test "thirty streams of a reserved type, one after another, and requests are served as before" {
    for ([_]@FieldType(Visit, "grease_kind"){ .ends, .goes_on }) |kind| {
        var s: serve.Server = undefined;
        try h.begin(&s, testing.allocator, h.plain(hello, null));
        defer s.deinit();
        var c: Client = undefined;
        try c.init(s.address());
        defer c.deinit();
        var calls = [_]Call{ .{ .fields = h.request("GET", "/") }, .{ .fields = h.request("GET", "/"), .go = false } };
        var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .grease = 30, .grease_kind = kind };
        defer v.deinit();
        try c.send(&v);
        // Seven at a time are free beside the client's control stream (it has no dynamic table, so none of
        // QPACK): thirty take what each one gives back.
        try c.until(&v, @as(u32, 30), allGreased);
        c.change(&v, {}, goSecond);
        try c.join(&v);
        for (&calls) |*call| {
            try call.status("200");
            try testing.expectEqualStrings("hello", call.body.items);
        }
        try testing.expectEqual(@as(u64, 1), s.stats().connections_opened);
        try testing.expectEqual(@as(?u62, null), v.go_away);
        s.stop(.{});
        try s.wait();
    }
}

test "streams that never say their type: seven beside the control stream, and little held for them" {
    var count: Count = .{};
    var s: serve.Server = undefined;
    try h.begin(&s, count.allocator(), h.plain(hello, null));
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    var calls = [_]Call{ .{ .fields = h.request("GET", "/") }, .{ .fields = h.request("GET", "/"), .go = false } };
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .grease = 0, .grease_kind = .no_type, .stay = true };
    defer v.deinit();
    try c.send(&v);
    try c.until(&v, @as(usize, 0), answered);
    try h.io.sleep(.fromMilliseconds(100), .awake);
    const before = count.live.load(.monotonic);
    c.change(&v, {}, struct {
        fn f(_: void, x: *Visit) void {
            x.grease = 9;
        }
    }.f);
    try c.until(&v, @as(u32, 7), allGreased);
    // A request behind them is served, so the server has them by now.
    c.change(&v, {}, goSecond);
    try c.until(&v, @as(usize, 1), answered);
    try h.io.sleep(.fromMilliseconds(100), .awake);
    const after = count.live.load(.monotonic);
    // SPEC "Bounds": about 256 octets of state and two chunks of 2 KiB for a stream with a few octets, seven times
    // that is 30 KiB. The rest is room for what the connection keeps of its second request.
    try testing.expect(after -| before <= 64 * 1024);
    c.lock.lockUncancelable(h.io);
    const greased = v.greased;
    c.lock.unlock(h.io);
    // The eighth waits for credit that does not come: none of the seven is over.
    try testing.expectEqual(@as(u32, 7), greased);
    try calls[1].status("200");
    c.leave(&v);
    try c.join(&v);
    s.stop(.{});
    try s.wait();
}

test "the number of streams is the caller's, three at least" {
    var o = h.plain(hello, null);
    o.connections.max_streams_uni = 2;
    var bad: serve.Server = undefined;
    try testing.expectError(error.InvalidOptions, h.begin(&bad, testing.allocator, o));

    o.connections.max_streams_uni = 3;
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, o);
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls, .grease = 5, .grease_kind = .no_type, .stay = true };
    defer v.deinit();
    try c.send(&v);
    try c.until(&v, @as(usize, 0), answered);
    try h.io.sleep(.fromMilliseconds(100), .awake);
    c.lock.lockUncancelable(h.io);
    const greased = v.greased;
    c.lock.unlock(h.io);
    // Two beside the control stream, where the default gives seven.
    try testing.expectEqual(@as(u32, 2), greased);
    c.leave(&v);
    try c.join(&v);
    s.stop(.{});
    try s.wait();
}
