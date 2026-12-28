// SPDX-License-Identifier: MIT

//! `Client.stats().transport` against what the server's connection says of itself (`Server.connectionInfo`),
//! over one connection, before and after its end.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const client = @import("client.zig");
const serve = @import("serve.zig");
const ch = @import("client_harness.zig");
const h = @import("serve_harness.zig");

const Asked = struct {
    var server: *serve.Server = undefined;
    var lock: std.atomic.Value(u32) = .init(0);
    var stats: @FieldType(@import("root.zig").ConnectionInfo, "stats") = .{};
    var rtt: bool = false;
    var max_datagram: u16 = 0;

    fn run(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
        const info = (try server.connectionInfo(req)) orelse return error.NoFigures;
        stats = info.stats;
        rtt = info.rtt != null;
        max_datagram = info.max_datagram;
        lock.store(1, .release);
        try rw.writer().splatByteAll('x', 40_000);
    }

    fn tweak(o: *serve.Options) void {
        o.http.handler = run;
    }
};

test "the client's transport figures and the server's, over one connection and after it" {
    var r: ch.Rig = undefined;
    try r.init(ch.plain, .{}, Asked.tweak);
    defer r.deinit();
    Asked.server = &r.server;
    Asked.lock.store(0, .release);
    for (0..2) |_| {
        const body = try r.get("/");
        defer testing.allocator.free(body);
        try testing.expectEqual(40_000, body.len);
    }
    try testing.expectEqual(1, Asked.lock.load(.acquire));
    try testing.expectEqual(1, r.h3.stats().connections_opened);
    // What the handler was told: of a connection that is up.
    try testing.expect(Asked.rtt);
    try testing.expect(Asked.max_datagram >= 1200);
    const told = Asked.stats;
    try testing.expect(told.packets_sent != 0 and told.packets_received != 0);
    // Everything the server had sent by then came, and it had not received more than was sent.
    const before = r.h3.stats().transport;
    try testing.expect(before.received >= told.packets_sent);
    try testing.expect(before.octets_received >= told.octets_sent);
    try testing.expect(before.sent >= told.packets_received);
    try testing.expect(before.octets_sent >= told.octets_received);

    // Over loopback and at rest both ends count the same.
    try h.wait(&r, struct {
        fn f(x: *ch.Rig) bool {
            const s = x.server.stats().transport;
            const c = x.h3.stats().transport;
            return c.sent == s.received and c.received == s.sent and c.octets_sent == s.octets_received and
                c.octets_received == s.octets_sent;
        }
    }.f);
    try testing.expectEqual(0, r.h3.stats().transport.lost);

    // The server goes, and its connection with it: the sums stay.
    const held = r.h3.stats().transport;
    r.server.stop(.{ .grace_ns = 0 });
    try h.wait(&r, struct {
        fn f(x: *ch.Rig) bool {
            return x.h3.stats().connections == 0;
        }
    }.f);
    const after = r.h3.stats().transport;
    try testing.expect(after.sent >= held.sent and after.received >= held.received);
    try testing.expect(after.octets_sent >= held.octets_sent and after.octets_received >= held.octets_received);
}
