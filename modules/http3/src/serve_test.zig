// SPDX-License-Identifier: MIT

//! `Server` over loopback, with our own client at the other end.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const serve = @import("serve.zig");
const h = @import("serve_harness.zig");
const Call = h.Call;
const Visit = h.Visit;
const Client = h.Client;
const Request = http.Server.Request;
const ResponseWriter = http.Server.ResponseWriter;

fn hello(_: *Request, rw: *ResponseWriter) anyerror!void {
    try rw.setHeader("content-type", "text/plain");
    try rw.writeAll("hello");
}

test "a request and its answer" {
    var s: serve.Server = undefined;
    try h.begin(&s, testing.allocator, h.plain(hello, null));
    defer s.deinit();
    var c: Client = undefined;
    try c.init(s.address());
    defer c.deinit();
    var calls = [_]Call{.{ .fields = h.request("GET", "/") }};
    var v: Visit = .{ .client = &c, .remote = s.address(), .calls = &calls };
    defer v.deinit();
    try c.run(&v);
    try calls[0].status("200");
    try testing.expect(calls[0].has("content-type: text/plain\n"));
    // By the clock of `io`, though nobody gave one.
    try testing.expect(calls[0].has("\ndate: "));
    try testing.expectEqualStrings("hello", calls[0].body.items);
    try testing.expectEqual(Call.End.whole, calls[0].end);
    const n = s.stats();
    try testing.expectEqual(@as(u64, 1), n.requests);
    try testing.expectEqual(@as(u64, 1), n.connections_opened);
    s.stop(.{});
    try s.wait();
    try testing.expectEqual(@as(u64, 0), s.stats().connections);
}
