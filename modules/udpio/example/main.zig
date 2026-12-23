// SPDX-License-Identifier: MIT

//! An echo server the way a thread-per-core datagram server is built: two
//! sockets on one port, steered by the second octet of the payload; the reply
//! leaves from the address the request came to, with its ECN mark, and large
//! replies go out as one segmented send. Loopback only, prints what it saw.

const std = @import("std");
const udpio = @import("udpio");

const Area = struct {
    datagrams: [8]udpio.Datagram = undefined,
    controls: [8]udpio.Batch.Control = undefined,
    buffer: [8 * 65536]u8 = undefined,

    fn batch(a: *Area) udpio.Batch {
        return .init(&a.datagrams, &a.controls, &a.buffer);
    }
};

const patience: std.Io.Timeout = .{ .duration = .{ .clock = .awake, .raw = .fromSeconds(5) } };

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const area = try init.gpa.create(Area);
    defer init.gpa.destroy(area);

    const loopback: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var workers: [2]udpio.Socket = undefined;
    workers[0] = try udpio.Socket.bind(io, loopback, .{ .reuse_port = true });
    defer workers[0].close(io);
    workers[1] = try udpio.Socket.bind(io, workers[0].address(), .{ .reuse_port = true });
    defer workers[1].close(io);
    // Octet 0 below 0x80 (a short header): octet 1 XOR 0x5a names the worker.
    try workers[0].attachCidSteering(.{ .offset = 1, .xor = 0x5a });

    var client = try udpio.Socket.bind(io, loopback, .{});
    defer client.close(io);
    const server = workers[0].address();

    var request: [3000]u8 = @splat('q');
    for ([_]u8{ 0, 1 }) |worker| {
        request[0..2].* = .{ 0x40, worker ^ 0x5a };
        try client.send(io, .{ .to = &server, .data = request[0..100], .ecn = .ect0 });

        const got = try workers[worker].receive(io, area.batch(), patience);
        const d = &got[0];
        std.debug.print("worker {d}: {d} octets from {f}, sent to {f}, ecn {t}\n", .{
            worker, d.data.len, d.from, d.meta.local.?, d.meta.ecn.?,
        });

        var reply: [3000]u8 = @splat('r');
        try workers[worker].send(io, .{
            .to = &d.from,
            .data = &reply,
            .segment_size = 1200,
            .source = d.meta.local,
            .ecn = d.meta.ecn.?,
        });

        var octets: usize = 0;
        var datagrams: usize = 0;
        while (octets < reply.len) {
            for (try client.receive(io, area.batch(), patience)) |*r| {
                var it = r.segments();
                while (it.next()) |segment| : (datagrams += 1) octets += segment.len;
            }
        }
        std.debug.print("client: {d} octets in {d} datagrams\n", .{ octets, datagrams });
        if (octets != reply.len or datagrams != 3) return error.WrongReply;
    }
}
