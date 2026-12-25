// SPDX-License-Identifier: MIT

//! `Response.trailer` behind an answer that declares its length: the body is over before the stream is.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const transport = @import("transport.zig");
const client = @import("client.zig");
const Exchange = @import("client_exchange.zig").Exchange;
const code = @import("error_code.zig");
const ch = @import("client_harness.zig");
const Rig = ch.Rig;
const Script = ch.Script;

const Io = std.Io;
const io = testing.io;
const gpa = testing.allocator;

/// What the server does behind the body, when the client asks a second time.
const Then = enum { trailers, reset, end };

fn server(comptime then: Then) @FieldType(Script, "on") {
    return struct {
        var first: transport.StreamId = undefined;

        fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
            if (n == 0) {
                first = id;
                p.h3.sendHead(&p.carrier, id, &.{
                    .{ .name = ":status", .value = "200" },
                    .{ .name = "content-length", .value = "4" },
                }, false, p.s.group.now()) catch |err| std.debug.panic("script: {t}", .{err});
                return p.data(id, "page", false);
            }
            switch (then) {
                .trailers => p.h3.sendTrailers(&p.carrier, first, &.{.{ .name = "x-sum", .value = "4" }}, p.s.group.now()) catch |err| std.debug.panic("script: {t}", .{err}),
                .reset => p.reset(first, code.internal_error),
                .end => p.data(first, "", true),
            }
            p.say(id, "200", "ok");
        }
    }.on;
}

const Asked = struct {
    res: *http.Client.Response,
    done: std.atomic.Value(bool) = .init(false),
    value: ?[]const u8 = null,

    fn ask(a: *Asked) void {
        a.value = a.res.trailer("x-sum");
        a.done.store(true, .release);
    }
};

/// The body is read, the trailer is asked for, and only then the server goes on.
fn run(comptime then: Then, comptime want: ?[]const u8) !void {
    var script: Script = undefined;
    try script.init(server(then));
    defer script.deinit();
    var h3: client.Client = undefined;
    try h3.init(gpa, ch.v4(), ch.plain);
    defer h3.deinit();
    var c: http.Client = .init(io, gpa, Rig.with(.{}, &h3));
    defer c.deinit();
    var buf: [96]u8 = undefined;
    const url = ch.urlOf(&buf, script.port(), "/");

    var res = try c.request(.get, url, .{});
    defer res.deinit();
    const body = try res.readAllAlloc(gpa, 16);
    defer gpa.free(body);
    try testing.expectEqualStrings("page", body);

    var asked: Asked = .{ .res = &res };
    var f = io.concurrent(Asked.ask, .{&asked}) catch return error.SkipZigTest;
    defer f.await(io);
    // Time to answer too early. It bounds nothing from above.
    try io.sleep(.fromMilliseconds(30), .awake);
    try testing.expect(!asked.done.load(.acquire));
    var second = try c.request(.get, url, .{});
    defer second.deinit();
    f.await(io);
    if (want) |w| try testing.expectEqualStrings(w, asked.value.?) else try testing.expectEqual(@as(?[]const u8, null), asked.value);
}

test "a trailer behind a body of a declared length is waited for" {
    try run(.trailers, "4");
}

test "the stream is reset where the trailer would come: no trailer" {
    try run(.reset, null);
}

test "no trailer, and the end of the stream comes late: null when it has come" {
    try run(.end, null);
}

/// A clock that stands still until somebody waits, and then is at the end of the wait at once.
const Simulated = struct {
    var now: Io.Timestamp = .{ .nanoseconds = 1 };
    var waits: u32 = 0;

    fn time(_: ?*anyopaque, _: Io.Clock) Io.Timestamp {
        return now;
    }

    fn wait(_: ?*anyopaque, _: *const u32, _: u32, limit: Io.Timeout) Io.Cancelable!void {
        waits += 1;
        now = limit.deadline.raw;
    }
};

test "a stream that does not end costs one wait, however many names are asked for" {
    var vtable = io.vtable.*;
    vtable.now = Simulated.time;
    vtable.futexWait = Simulated.wait;
    var x: Exchange = .{ .gpa = gpa, .io = .{ .userdata = io.userdata, .vtable = &vtable }, .read_timeout_ms = 3_600_000 };
    const response = x.body();
    const began = Simulated.now;
    try testing.expectEqual(@as(?[]const u8, null), response.trailer.?(response.ctx, "x-sum"));
    try testing.expectEqual(1, Simulated.waits);
    try testing.expectEqual(@as(i96, 3_600_000 * std.time.ns_per_ms), Simulated.now.nanoseconds - began.nanoseconds);
    try testing.expectEqual(@as(?[]const u8, null), response.trailer.?(response.ctx, "x-other"));
    try testing.expectEqual(1, Simulated.waits);
}
