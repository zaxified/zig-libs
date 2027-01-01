// SPDX-License-Identifier: MIT

//! A server that asks CrowdSec who may come in, and tells it what it saw.
//!
//!   zig build run-example-crowdsec                 # against a stand-in daemon in this program
//!   crowdsec-example http://127.0.0.1:8080 <bouncer key>
//!
//! With arguments it is the real thing: it asks a daemon of yours for its verdicts and prints how many there are, by
//! origin. It prints no address (README, "Terms").

const std = @import("std");
const crowdsec = @import("crowdsec");
const http = @import("http");
const netaddr = @import("netaddr");

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    var client: http.Client = .init(io, gpa, .{});
    defer client.deinit();

    if (args.len >= 3) {
        var bouncer: crowdsec.Bouncer = undefined;
        try bouncer.init(gpa, io, &client, .{ .url = args[1], .api_key = args[2] });
        defer bouncer.deinit();
        const got = try bouncer.pull();
        try out.print("{d} decisions, {d} passed over\n", .{ got.new, got.passed });
        for (0..bouncer.decisions.originCount()) |i| {
            const n = bouncer.decisions.active(@intCast(i));
            if (n[0] + n[1] != 0) try out.print("  {s}: {d} IPv4, {d} IPv6\n", .{ bouncer.decisions.originName(@intCast(i)), n[0], n[1] });
        }
        return;
    }

    // The daemon: two verdicts, a login and a place for alerts.
    var daemon: http.Server = .init(io, gpa, .{ .handler = standIn });
    defer daemon.deinit();
    try daemon.bind();
    var daemon_task = try io.concurrent(serve, .{&daemon});
    defer daemon_task.await(io);
    defer daemon.shutdown();
    const url = try gpa.print("http://127.0.0.1:{d}", .{daemon.boundAddress().getPort()});
    defer gpa.free(url);

    var bouncer: crowdsec.Bouncer = undefined;
    try bouncer.init(gpa, io, &client, .{ .url = url, .api_key = "example-key" });
    defer bouncer.deinit();
    const got = try bouncer.pull();
    try out.print("the daemon has {d} decisions\n", .{got.new});
    for ([_][]const u8{ "192.0.2.10", "198.51.100.77", "203.0.113.5" }) |text| {
        const ip = netaddr.parseIp(text).?;
        if (bouncer.find(ip)) |v| {
            try out.print("{s}: {t} by {s}, {d} s left\n", .{ text, v.kind, bouncer.decisions.originName(v.origin), v.left_ms / 1000 });
        } else try out.print("{s}: may come in\n", .{text});
    }
    must(bouncer.refuses(netaddr.parseIp("198.51.100.77").?), @src());
    must(!bouncer.refuses(netaddr.parseIp("203.0.113.5").?), @src());

    // A server of ours, with the bouncer at its door. Loopback has no verdict, so we come in.
    var server: http.Server = .init(io, gpa, .{ .handler = hello, .on_connect = bouncer.onConnect(), .on_connect_ctx = &bouncer });
    defer server.deinit();
    try server.bind();
    var server_task = try io.concurrent(serve, .{&server});
    defer server_task.await(io);
    defer server.shutdown();
    const ours = try gpa.print("http://127.0.0.1:{d}/", .{server.boundAddress().getPort()});
    defer gpa.free(ours);
    var res = try client.request(.get, ours, .{});
    defer res.deinit();
    must(res.status == 200, @src());

    // What the server saw and no log shows.
    var signals: crowdsec.Signals = undefined;
    try signals.init(gpa, io, &client, .{ .url = url, .machine_id = "example", .password = "example-password", .bouncer = &bouncer });
    defer signals.deinit();
    const offence: crowdsec.Signal = .{
        .address = netaddr.parseIp("203.0.113.5").?,
        .proof = .connected,
        .scenario = "example/slow-handshake",
        .message = "5 handshakes not finished in 60 s",
        .events = 5,
    };
    try out.print("report: {t}\n", .{signals.report(offence)});
    var forged = offence;
    forged.proof = .none;
    try out.print("report of an address nobody proved: {t}\n", .{signals.report(forged)});
    var known = offence;
    known.address = netaddr.parseIp("192.0.2.10").?;
    try out.print("report of one that is refused already: {t}\n", .{signals.report(known)});
    try signals.flush();
    must(signals.stats().sent == 1 and signals.stats().pending == 0, @src());

    try bouncer.sendMetrics();
    const s = bouncer.stats();
    try out.print("asked {d} times, refused {d}\n", .{ s.checked, s.refused });
    must(s.refused == 1, @src());
}

fn serve(server: *http.Server) void {
    server.serve() catch {};
}

fn hello(_: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    try res.writeAll("hello\n");
}

fn standIn(req: *http.Server.Request, res: *http.Server.ResponseWriter) anyerror!void {
    _ = try req.reader().discardRemaining();
    if (std.mem.startsWith(u8, req.target, "/v1/decisions/stream?")) return res.writeAll(
        \\{"new": [
        \\{"duration":"3h59m58s","id":1,"origin":"cscli","scenario":"manual","scope":"Ip","type":"ban","value":"192.0.2.10"},
        \\{"duration":"1h0m0s","id":2,"origin":"crowdsec","scenario":"example","scope":"Range","type":"ban","value":"198.51.100.0/24"}
        \\], "deleted": []}
    );
    if (std.mem.eql(u8, req.target, "/v1/watchers/login")) return res.writeAll("{\"code\":200,\"expire\":\"2027-01-01T10:38:50Z\",\"token\":\"a.b.c\"}");
    res.setStatus(201);
    try res.writeAll("[\"1\"]");
}
