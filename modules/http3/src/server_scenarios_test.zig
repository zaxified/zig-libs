// SPDX-License-Identifier: MIT

//! The requests of `http.mux_scenarios`, which the HTTP/2 server answers, over HTTP/3: the same
//! handlers, and the same answers wherever the protocol allows.

const std = @import("std");
const testing = std.testing;
const http = @import("http");
const server = @import("server.zig");
const code = @import("error_code.zig");
const harness = @import("server_harness.zig");
const raw_end = @import("session_harness.zig");
const scenarios = http.mux_scenarios;
const Field = harness.Field;
const F = http.hpack.Field;
const Rig = harness.Rig;

/// Where this server differs from what the scenario has for HTTP/3.
fn want(sc: scenarios.Scenario) []const u8 {
    const strict = [_][]const u8{
        // RFC 9114 section 4.3: malformed, and the session looks before the core does. HTTP/2 here
        // drops such a field.
        "a trailer that is no trailer is dropped",
    };
    for (strict) |name| if (std.mem.eql(u8, sc.name, name)) return "reset malformed";
    return sc.want_h3 orelse sc.want;
}

fn toFields(arena: std.mem.Allocator, fields: []const F) ![]Field {
    const out = try arena.alloc(Field, fields.len);
    for (fields, out) |f, *o| o.* = .{ .name = f.name, .value = f.value };
    return out;
}

/// "name: value" lines, as the harness writes fields down.
fn fromLines(arena: std.mem.Allocator, text: []const u8) ![]F {
    var list: std.ArrayList(F) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| if (std.mem.find(u8, line, ": ")) |at| {
        try list.append(arena, .{ .name = line[0..at], .value = line[at + 2 ..] });
    };
    return list.items;
}

fn resetName(c: ?u62) ?[]const u8 {
    return switch (c orelse return null) {
        code.message_error => "malformed",
        code.internal_error => "internal",
        code.request_cancelled => "canceled",
        code.request_rejected => "refused",
        else => "other",
    };
}

fn over(comptime T: type, arena: std.mem.Allocator, sc: scenarios.Scenario, probe: *scenarios.Probe, io: ?std.Io, raw: bool) ![]const u8 {
    const shared = scenarios.options(sc, probe);
    var options: server.Options = .{ .handler = shared.handler };
    inline for (@typeInfo(http.mux.Options).@"struct".field_names) |n| @field(options, n) = @field(shared, n);
    options.on_detached = struct {
        fn ends(_: ?*anyopaque, d: http.mux.Detached, e: server.DetachedEvent) void {
            if (e == .open) d.close(e.open);
        }
    }.ends;
    var r: Rig(T) = undefined;
    try r.init(.{ .options = options, .threads = true, .io = io, .client = if (raw) null else .{} });
    defer r.deinit();
    // The hooks run without the gate, or they hang here.
    probe.gate = &r.conn.gate;
    defer probe.gate = null;
    const fields = try toFields(arena, sc.fields);
    const trailers = try toFields(arena, sc.trailers);
    if (raw) {
        _ = try r.h.control(.client);
        var octets: std.ArrayList(u8) = .empty;
        try raw_end.headersFrame(&octets, arena, fields);
        for (sc.body) |b| try raw_end.frameOf(&octets, arena, 0x00, b);
        if (trailers.len != 0) try raw_end.headersFrame(&octets, arena, trailers);
        const id = try r.h.open(.client, .bidi);
        try r.h.write(.client, id, octets.items);
        r.h.finish(.client, id);
        try r.run();
        try r.empty();
        const x = r.h.raw(.client, id);
        return (scenarios.Answer{ .body = x.octets.items, .end = x.fin, .reset = resetName(x.reset) }).text(arena);
    }
    const id = try r.request(fields, !sc.open and sc.body.len == 0 and trailers.len == 0);
    for (sc.body, 1..) |b, i| {
        r.send(id, b, !sc.open and i == sc.body.len and trailers.len == 0) catch |err| switch (err) {
            error.Stopped, error.UnknownStream => break, // the answer was faster
            else => return err,
        };
        _ = try r.turn();
    }
    if (trailers.len != 0) try r.h.ses(.client).sendTrailers(r.h.t(.client), id, trailers, r.h.now);
    try r.run();
    // Also of a request that never ends nothing is kept once it is answered.
    if (!sc.open) try r.empty();
    const x = r.seen(id);
    return (scenarios.Answer{
        .head = try fromLines(arena, x.fields.items[0..x.head_len]),
        // How much came before a reset is a matter of timing.
        .body = if (x.reset == null) x.body.items else "",
        .trailers = try fromLines(arena, x.fields.items[x.head_len..]),
        .end = x.ended,
        .reset = resetName(x.reset orelse x.failed),
        .stop = x.stopped != null,
    }).text(arena);
}

/// `text` without its stop, if it may be missing: of a request that is all there one that is
/// `expected` may come too late to be told. One that is not expected stays in the text.
fn withoutStop(sc: scenarios.Scenario, expected: []const u8, text: []const u8) []const u8 {
    if (sc.open or !std.mem.endsWith(u8, expected, " | stop")) return text;
    return std.mem.cutSuffix(u8, text, " | stop") orelse text;
}

test "scenarios: a request reads over HTTP/3 as over HTTP/2" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    inline for (harness.both) |T| for (scenarios.scenarios) |sc| for ([_]?std.Io{ null, testing.io }) |io| {
        errdefer std.debug.print("scenario: {s}, parking {}, {s}\n", .{ sc.name, io != null, @typeName(T) });
        const expected = want(sc);
        const malformed = std.mem.eql(u8, expected, "reset malformed");
        var probe: scenarios.Probe = .{};
        const got = try over(T, arena, sc, &probe, io, malformed);
        // A reset may overtake the head too.
        const cut = std.mem.find(u8, expected, "reset ");
        if (cut == null or !std.mem.eql(u8, got, expected[cut.?..]))
            try testing.expectEqualStrings(withoutStop(sc, expected, expected), withoutStop(sc, expected, got));
        // `on_error` hears the same. What the session finds malformed never becomes a request.
        var probe_h2: scenarios.Probe = .{};
        // With a dispatcher HTTP/2 keeps no response open.
        const leaves = sc.handler == &scenarios.handlers.leavesOpen;
        const other = try scenarios.overH2(arena, sc, &probe_h2, if (leaves) null else io, !leaves);
        if (sc.want_h3 == null and !malformed and cut == null) try testing.expectEqualStrings(withoutStop(sc, expected, other), withoutStop(sc, expected, got));
        if (malformed) continue;
        try testing.expectEqual(probe_h2.errors.load(.monotonic), probe.errors.load(.monotonic));
        try testing.expectEqual(probe_h2.status.load(.monotonic), probe.status.load(.monotonic));
    };
}
