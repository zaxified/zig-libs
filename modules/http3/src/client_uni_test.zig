// SPDX-License-Identifier: MIT

//! `Client` and a server's unidirectional streams of types we do not know (RFC 9114 sections 6.2 and 9).

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const transport = @import("transport.zig");
const client = @import("client.zig");
const ch = @import("client_harness.zig");
const Rig = ch.Rig;
const Script = ch.Script;

const io = testing.io;
const gpa = testing.allocator;

/// Before each answer: as many streams of the first reserved type as the client gives credit for, none of them
/// ended. The answer says how many there were so far.
const Greasing = struct {
    var opened: u32 = 0;
    var first: u32 = 0;

    fn on(p: *Script.Peer, id: transport.StreamId, n: u32) void {
        while (p.carrier.openStream(.uni)) |uni| {
            const wrote = p.carrier.write(uni, "\x21grease") catch |err| std.debug.panic("script: {t}", .{err});
            std.debug.assert(wrote == 7);
            opened += 1;
        } else |_| {}
        if (n == 0) first = opened;
        var text: [16]u8 = undefined;
        p.say(id, "200", std.mem.print(&text, "{d}", .{opened}) catch unreachable);
    }
};

test "a server's streams of a reserved type: seven beside its control stream, refused and given back" {
    var script: Script = undefined;
    try script.init(Greasing.on);
    defer script.deinit();
    var h3: client.Client = undefined;
    try h3.init(gpa, ch.v4(), ch.plain);
    defer h3.deinit();
    var c: http.Client = .init(io, gpa, Rig.with(.{}, &h3));
    defer c.deinit();
    var buf: [96]u8 = undefined;
    const url = ch.urlOf(&buf, script.port(), "/");

    // The client refuses each one when it has read its type, the server's transport resets it, and the credit comes
    // back: more than the seven of the first turn, over as many requests as that takes.
    var total: u32 = 0;
    for (0..200) |_| {
        var res = try c.request(.get, url, .{});
        defer res.deinit();
        const said = try res.readAllAlloc(gpa, 16);
        defer gpa.free(said);
        total = try std.fmt.parseInt(u32, said, 10);
        if (total > 14) break;
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    try testing.expect(total > 14);
    try testing.expectEqual(@as(u32, 7), Greasing.first);
    try testing.expectEqual(1, h3.stats().connections_opened);
}
