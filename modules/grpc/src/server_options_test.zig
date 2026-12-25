// SPDX-License-Identifier: MIT

//! What `Router.httpOptions` makes of the options of `http.Server`, over loopback.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const http = @import("http");
const pb = @import("protobuf");
const grpc = @import("root.zig");

const Text = struct {
    text: []const u8 = "",
    pub const pb_fields = .{ .text = pb.Field{ .number = 1, .kind = .string } };
};
const M = grpc.Methods(Text, Text);

/// How many messages, and octets in them.
fn count(st: *M.Stream) anyerror!Text {
    var messages: usize = 0;
    var octets: usize = 0;
    while (try st.receive()) |r| {
        var msg = r;
        defer msg.deinit();
        messages += 1;
        octets += msg.value.text.len;
    }
    return .{ .text = try st.call.arena.print("{d} {d}", .{ messages, octets }) };
}

fn serve(server: *http.Server) void {
    server.serve() catch {};
}

test "server: a client stream may be longer than the default body limit of the HTTP server" {
    const gpa = testing.allocator;
    var threaded: std.Io.Threaded = .init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var router: grpc.Router = .{ .gpa = gpa, .services = &.{.{ .name = "s.S", .methods = &.{M.clientStreaming("Count", count)} }} };
    const base: http.Server.Options = .{ .handler = grpc.handleHttp };
    // The limit is there, and smaller than what follows.
    try testing.expectEqual(@as(?u64, 1 << 20), base.max_body_bytes);
    var server: http.Server = .init(io, gpa, router.httpOptions(base));
    defer server.deinit();
    server.bind() catch |err| return testkit.loopbackSkip("loopback bind failed ({t})", .{err});
    const thread = try std.Thread.spawn(.{}, serve, .{&server});
    defer thread.join();
    defer server.shutdown();

    const client: *grpc.Client = try .init(gpa, io, "test.invalid:1", .{
        .addresses = &.{.{ .ip4 = .loopback(server.boundAddress().getPort()) }},
    });
    defer client.deinit();
    defer client.close(0);
    var call = try grpc.ClientStream(Text, Text).start(client, "/s.S/Count", .{});
    defer call.deinit();
    const text = try gpa.alloc(u8, 256 << 10);
    defer gpa.free(text);
    @memset(text, 'm');
    for (0..12) |_| try call.send(.{ .text = text });
    try call.closeSend();
    var got = (try call.receive()).?;
    defer got.deinit();
    try testing.expectEqualStrings("12 3145728", got.value.text);
    try testing.expect(try call.receive() == null);
}
