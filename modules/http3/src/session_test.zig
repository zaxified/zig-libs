// SPDX-License-Identifier: MIT

//! The session over both test transports, `inline for (both)`: the same exchange has the same end.

const std = @import("std");
const testing = std.testing;
const transport = @import("transport.zig");
const session = @import("session.zig");
const code = @import("error_code.zig");
const harness = @import("session_harness.zig");
const SocketModel = @import("socket_model.zig").SocketModel;
const StreamsTransport = @import("streams_transport.zig").StreamsTransport;
const Harness = harness.Harness;
const Side = harness.Side;
const Field = harness.Field;
const StreamId = harness.StreamId;
const field = harness.field;
const both = harness.both;
const get = harness.get;
const post = harness.post;
const ok = harness.ok;
const Bytes = std.ArrayList(u8);
const gpa = testing.allocator;

fn pattern(out: []u8, seed: u8) []u8 {
    for (out, 0..) |*b, i| b.* = @truncate(i *% 7 +% (i >> 8) +% seed);
    return out;
}

test "a request and its answer, with bodies and trailers" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{});
        defer h.deinit();
        try h.run();
        try testing.expect(h.end(.client).settings != null);
        try testing.expect(h.end(.server).settings != null);
        try testing.expectEqual(@as(u64, 64 * 1024), h.end(.client).settings.?.max_field_section_size);

        const id = try h.ses(.client).request(h.t(.client), &(post ++ [_]Field{field("x-a", "1")}), false, h.now);
        var up: [5000]u8 = undefined;
        try h.sendAll(.client, id, pattern(&up, 1), false);
        try h.ses(.client).sendTrailers(h.t(.client), id, &.{field("x-sum", "up")}, h.now);
        try h.run();
        const server = h.seen(.server, id);
        try testing.expectEqualStrings(":method: POST\n:scheme: https\n:authority: a.example\n:path: /up\nx-a: 1\nx-sum: up\n", server.fields.items);
        try testing.expectEqualSlices(u8, &up, server.body.items);
        try testing.expect(server.trailers and server.ended and !server.head_end);

        const sh = h.ses(.server);
        try sh.sendHead(h.t(.server), id, &.{field(":status", "103")}, false, h.now);
        try sh.sendHead(h.t(.server), id, &ok, false, h.now);
        var down: [40_000]u8 = undefined;
        try h.sendAll(.server, id, pattern(&down, 2), false);
        try sh.sendTrailers(h.t(.server), id, &.{field("x-sum", "down")}, h.now);
        try h.run();
        const client = h.seen(.client, id);
        try testing.expectEqual(@as(u32, 2), client.heads);
        try testing.expectEqualStrings(":status: 103\n:status: 200\nx-sum: down\n", client.fields.items);
        try testing.expectEqualSlices(u8, &down, client.body.items);
        try testing.expect(client.ended and client.delivered and server.delivered);
        try testing.expectEqual(@as(usize, 0), h.ses(.client).live());
        try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
        try testing.expectEqual(null, h.end(.client).closed);
        try testing.expectEqual(null, h.end(.server).closed);
        try h.blameless();
    }
}

test "many requests at once, every body as it was sent" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .seed = 7, .config = .{ .stream_buffer = 512, .connection_buffer = 2048 } });
        defer h.deinit();
        var ids: [12]StreamId = undefined;
        var body: [3000]u8 = undefined;
        for (&ids, 0..) |*id, i| {
            id.* = try h.ses(.client).request(h.t(.client), &post, false, h.now);
            try h.sendAll(.client, id.*, pattern(&body, @intCast(i))[0 .. 200 * i], true);
        }
        try h.run();
        for (ids, 0..) |id, i| {
            try testing.expectEqualSlices(u8, pattern(&body, @intCast(i))[0 .. 200 * i], h.seen(.server, id).body.items);
            try testing.expect(h.seen(.server, id).ended);
            try h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now);
            try h.sendAll(.server, id, pattern(&body, @intCast(100 + i)), true);
        }
        try h.run();
        for (ids, 0..) |id, i| {
            try testing.expectEqualSlices(u8, pattern(&body, @intCast(100 + i)), h.seen(.client, id).body.items);
            try testing.expect(h.seen(.client, id).ended);
        }
        try testing.expectEqual(@as(usize, 0), h.ses(.server).live());
        try h.blameless();
    }
}

// ── the conformance cases ───────────────────────────────────────────────────
//
// The cases of h3spec 0.1.15 (HTTP3Error.hs) that are about HTTP/3 and QPACK, each against a server
// and, where there is such a thing, against a client. The peer is the bare transport.

const Where = enum {
    /// In place of SETTINGS on the control stream.
    first,
    /// Behind SETTINGS.
    control,
    control_fin,
    /// On the request stream; `bytes` as they are.
    request,
    /// A unidirectional stream that begins with `bytes`, beside the control stream.
    uni,
    uni_fin,
};

const Expect = union(enum) { connection: u62, stream: u62, fine };

const Case = struct {
    name: []const u8,
    where: Where,
    /// Sent to a server.
    bytes: []const u8 = "",
    /// Sent to a client; null: the same as to a server.
    to_client: ?[]const u8 = null,
    /// Another unidirectional stream opened before `bytes`.
    before: []const u8 = "",
    server: Expect,
    /// Null: a server only case.
    client: ?Expect = null,
    fn same(name: []const u8, where: Where, bytes: []const u8, expect: Expect) Case {
        return .{ .name = name, .where = where, .bytes = bytes, .server = expect, .client = expect };
    }
};

/// The request of h3spec's QPACK cases: GET https 127.0.0.1 /.
const base = "\x00\x00\xd1\xd7\x50\x09127.0.0.1\xc1";
/// `:status 200` with the static table.
const status = "\x00\x00\xd9";

fn hf(comptime section: []const u8) []const u8 {
    return &[_]u8{ 0x01, @intCast(section.len) } ++ section;
}

const unknown_long = "\x21\x80\x00\x9c\x40" ++ @as([40_000]u8, @splat(0));

const cases = [_]Case{
    .same("DATA before HEADERS [HTTP/3 4.1]", .request, "\x00\x00" ++ hf(base), .{ .connection = code.frame_unexpected }),
    .{ .name = "no SETTINGS first [HTTP/3 6.2.1]", .where = .first, .bytes = "\x0d\x01\x01", .server = .{ .connection = code.missing_settings }, .client = .{ .connection = code.missing_settings } },
    .same("DATA on the control stream [HTTP/3 7.2.1]", .control, "\x00\x00", .{ .connection = code.frame_unexpected }),
    .same("HEADERS on the control stream [HTTP/3 7.2.2]", .control, "\x01\x00", .{ .connection = code.frame_unexpected }),
    .same("a second SETTINGS [HTTP/3 7.2.4]", .control, "\x04\x00", .{ .connection = code.frame_unexpected }),
    .same("a setting of HTTP/2 [HTTP/3 7.2.4.1]", .first, "\x04\x0e\x07\x40\x64\x02\x40\xc8\x01\x50\x00\x06\x80\x00\x80\x00", .{ .connection = code.settings_error }),
    .same("SETTINGS stops inside a parameter [HTTP/3 7.1]", .first, "\x04\x01\x01", .{ .connection = code.frame_error }),
    .same("a reserved setting does not end the reading [HTTP/3 7.2.4.1]", .first, "\x04\x04\x21\x00\x02\x00", .{ .connection = code.settings_error }),
    .same("a setting twice [HTTP/3 7.2.4]", .first, "\x04\x06\x40\x40\x00\x40\x40\x00", .{ .connection = code.settings_error }),
    .same("CANCEL_PUSH on a request stream [HTTP/3 7.2.3]", .request, "\x03\x00", .{ .connection = code.frame_unexpected }),
    .{ .name = "PUSH_PROMISE [HTTP/3 7.2.5]", .where = .request, .bytes = "\x05\x01\x00", .server = .{ .connection = code.frame_unexpected }, .client = .{ .connection = code.id_error } },
    .same("CANCEL_PUSH of a push that is none [HTTP/3 7.2.3]", .control, "\x03\x01\x00", .{ .connection = code.id_error }),
    .{ .name = "MAX_PUSH_ID goes down [HTTP/3 7.2.7]", .where = .control, .bytes = "\x0d\x01\x05\x0d\x01\x03", .server = .{ .connection = code.id_error }, .client = .{ .connection = code.frame_unexpected } },
    .same("GOAWAY goes up [HTTP/3 5.2]", .control, "\x07\x01\x00\x07\x01\x04", .{ .connection = code.id_error }),
    .{ .name = "octets behind MAX_PUSH_ID [HTTP/3 7.1]", .where = .control, .bytes = "\x0d\x02\x05\x00", .server = .{ .connection = code.frame_error }, .client = .{ .connection = code.frame_unexpected } },
    .same("a long frame of unknown type is skipped [HTTP/3 7.2.8]", .control, unknown_long, .fine),
    .{ .name = "invalid static table index [QPACK 3.1]", .where = .request, .bytes = hf(base ++ "\xff\x24"), .to_client = hf(status ++ "\xff\x24"), .server = .{ .connection = 0x200 }, .client = .{ .connection = 0x200 } },
    .{ .name = "dynamic entry that is not there [QPACK 2.2.3]", .where = .request, .bytes = hf(base ++ "\x80"), .to_client = hf(status ++ "\x80"), .server = .{ .connection = 0x200 }, .client = .{ .connection = 0x200 } },
    .{ .name = "field line cut short [QPACK 2.2.3]", .where = .request, .bytes = hf(base ++ "\x52\x05ab"), .to_client = hf(status ++ "\x52\x05ab"), .server = .{ .connection = 0x200 }, .client = .{ .connection = 0x200 } },
    .{ .name = "badly padded Huffman string [QPACK 4.1.2]", .where = .request, .bytes = hf(base ++ "\x52\x81\x00"), .to_client = hf(status ++ "\x52\x81\x00"), .server = .{ .connection = 0x200 }, .client = .{ .connection = 0x200 } },
    .same("an over-long frame on the control stream is not buffered [HTTP/3 7.1]", .control, "\x07\xc0\x00\x00\x00\x40\x00\x00\x00", .{ .connection = code.excessive_load }),
    .same("table capacity above the limit [QPACK 4.3.1]", .uni, "\x02\x3f\xe1\xc7\xaf\xa0\x25", .{ .connection = 0x201 }),
    .same("the control stream ends [HTTP/3 6.2.1]", .control_fin, "", .{ .connection = code.closed_critical_stream }),
    .same("a second control stream [HTTP/3 6.2.1]", .uni, "\x00\x04\x00", .{ .connection = code.stream_creation_error }),
    .{ .name = "a push stream [HTTP/3 6.2.2]", .where = .uni, .bytes = "\x01\x00", .server = .{ .connection = code.stream_creation_error }, .client = .{ .connection = code.id_error } },
    .{ .name = "a second encoder stream [QPACK 4.2]", .where = .uni, .before = "\x02", .bytes = "\x02", .server = .{ .connection = code.stream_creation_error }, .client = .{ .connection = code.stream_creation_error } },
    .{ .name = "a second decoder stream [QPACK 4.2]", .where = .uni, .before = "\x03", .bytes = "\x03", .server = .{ .connection = code.stream_creation_error }, .client = .{ .connection = code.stream_creation_error } },
    .same("the encoder stream ends [QPACK 4.2]", .uni_fin, "\x02", .{ .connection = code.closed_critical_stream }),
    .same("the decoder stream ends [QPACK 4.2]", .uni_fin, "\x03", .{ .connection = code.closed_critical_stream }),
    .same("the encoder stream ends inside an instruction [QPACK 4.2]", .uni_fin, "\x02\x3f", .{ .connection = code.closed_critical_stream }),
    .same("Insert Count Increment of 0 [QPACK 4.4.3]", .uni, "\x03\x00", .{ .connection = 0x202 }),
    .same("an unknown unidirectional stream is no error", .uni, "\x21junk", .fine),
    .same("HTTP/2 frame types are refused [HTTP/3 7.2.8]", .control, "\x06\x00", .{ .connection = code.frame_unexpected }),
    .same("a frame cut by the end of its stream [HTTP/3 7.1]", .request, "\x01\x20\x00", .{ .connection = code.frame_error }),
};

fn runCase(comptime T: type, under: Side, c: Case) !void {
    const expect = if (under == .server) c.server else c.client orelse return;
    const peer: Side = under.peer();
    var h: Harness(T) = undefined;
    try h.init(gpa, if (under == .server) .{ .client = null } else .{ .server = null });
    defer h.deinit();

    var id: StreamId = undefined;
    if (under == .client) {
        id = try h.ses(.client).request(h.t(.client), &get, true, h.now);
        try h.run();
    }
    const bytes = if (under == .client) c.to_client orelse c.bytes else c.bytes;
    if (c.where == .first) {
        var all: Bytes = .empty;
        defer all.deinit(gpa);
        try all.append(gpa, 0x00);
        try all.appendSlice(gpa, bytes);
        _ = try h.uni(peer, all.items);
    } else {
        const control = try h.control(peer);
        if (c.before.len != 0) _ = try h.uni(peer, c.before);
        switch (c.where) {
            .first => unreachable,
            .control => try h.write(peer, control, bytes),
            .control_fin => h.finish(peer, control),
            .request => {
                if (under == .server) id = try h.open(.client, .bidi);
                try h.write(peer, id, bytes);
                h.finish(peer, id);
            },
            .uni => _ = try h.uni(peer, bytes),
            .uni_fin => h.finish(peer, try h.uni(peer, bytes)),
        }
    }
    try h.run();
    try expectEnd(T, &h, under, id, c.where == .request, expect);
}

fn expectEnd(comptime T: type, h: *Harness(T), under: Side, id: StreamId, on_request: bool, expect: Expect) !void {
    const me = h.end(under);
    const peer = h.end(under.peer());
    switch (expect) {
        .connection => |c| {
            try testing.expectEqual(@as(?u62, c), me.code);
            // The kernel's close says no cause.
            try testing.expectEqual(if (T == SocketModel) transport.Closed.unknown else transport.Closed{ .application = c }, peer.closed.?);
        },
        .stream => |c| {
            try testing.expectEqual(null, me.code);
            try testing.expectEqual(null, peer.closed);
            const r = h.raw(under.peer(), id);
            try testing.expectEqual(@as(?u62, c), r.reset orelse r.stopped);
        },
        .fine => {
            try testing.expectEqual(null, me.code);
            try testing.expectEqual(null, peer.closed);
            if (on_request) try testing.expectEqual(null, h.raw(under.peer(), id).reset);
        },
    }
    try h.blameless();
}

test "conformance: connection and stream errors, against a server and a client" {
    inline for (both) |T| {
        for (cases) |c| for ([_]Side{ .server, .client }) |under| {
            runCase(T, under, c) catch |err| {
                std.debug.print("case \"{s}\" against the {t} over {s}\n", .{ c.name, under, @typeName(T) });
                return err;
            };
        };
    }
}

const Malformed = struct { name: []const u8, fields: []const Field };

fn request(comptime extra: []const Field) []const Field {
    return &(get[0..get.len].* ++ extra[0..extra.len].*);
}

const bad_requests = [_]Malformed{
    .{ .name = "a pseudo-header twice [HTTP/3 4.3.1]", .fields = request(&.{field(":method", "GET")}) },
    .{ .name = "mandatory pseudo-headers absent [HTTP/3 4.3.1]", .fields = &.{ field(":method", "GET"), field(":scheme", "https"), field(":path", "/") } },
    .{ .name = "a prohibited pseudo-header [HTTP/3 4.3]", .fields = request(&.{field(":foo", "bar")}) },
    .{ .name = "a pseudo-header behind fields [HTTP/3 4.3]", .fields = &.{ field(":method", "GET"), field(":scheme", "https"), field(":authority", "a"), field("foo", "bar"), field(":path", "/") } },
    .{ .name = "connection [HTTP/3 4.2]", .fields = request(&.{field("connection", "close")}) },
    .{ .name = "keep-alive [HTTP/3 4.2]", .fields = request(&.{field("keep-alive", "timeout=5")}) },
    .{ .name = "proxy-connection [HTTP/3 4.2]", .fields = request(&.{field("proxy-connection", "keep-alive")}) },
    .{ .name = "transfer-encoding [HTTP/3 4.2]", .fields = request(&.{field("transfer-encoding", "chunked")}) },
    .{ .name = "upgrade [HTTP/3 4.2]", .fields = request(&.{field("upgrade", "websocket")}) },
    .{ .name = "te other than trailers [HTTP/3 4.2]", .fields = request(&.{field("te", "gzip")}) },
    .{ .name = "an upper case name [HTTP/3 4.2]", .fields = request(&.{field("X-A", "1")}) },
    // The request ends without the octets it announces.
    .{ .name = "content-length that does not match [HTTP/3 4.1.2]", .fields = request(&.{field("content-length", "5")}) },
};

fn response(comptime extra: []const Field) []const Field {
    return &(ok[0..ok.len].* ++ extra[0..extra.len].*);
}

const bad_responses = [_]Malformed{
    .{ .name = ":status twice", .fields = response(&.{field(":status", "200")}) },
    .{ .name = ":status absent", .fields = &.{field("x", "y")} },
    .{ .name = "a request pseudo-header", .fields = response(&.{field(":path", "/")}) },
    .{ .name = ":status behind a field", .fields = &.{ field("x", "y"), field(":status", "200") } },
    .{ .name = "connection", .fields = response(&.{field("connection", "close")}) },
    .{ .name = "keep-alive", .fields = response(&.{field("keep-alive", "timeout=5")}) },
    .{ .name = "proxy-connection", .fields = response(&.{field("proxy-connection", "keep-alive")}) },
    .{ .name = "transfer-encoding", .fields = response(&.{field("transfer-encoding", "chunked")}) },
    .{ .name = "upgrade", .fields = response(&.{field("upgrade", "websocket")}) },
    .{ .name = "te", .fields = response(&.{field("te", "trailers")}) },
    .{ .name = "content-length that does not match", .fields = response(&.{field("content-length", "5")}) },
};

fn runMalformed(comptime T: type, under: Side, fields: []const Field, trailers: ?[]const Field, expect: Expect) !void {
    const peer: Side = under.peer();
    var h: Harness(T) = undefined;
    try h.init(gpa, if (under == .server) .{ .client = null } else .{ .server = null });
    defer h.deinit();
    var id: StreamId = undefined;
    if (under == .client) {
        // Left open, so that the peer sees the client's reset.
        id = try h.ses(.client).request(h.t(.client), &get, false, h.now);
        try h.run();
    }
    _ = try h.control(peer);
    if (under == .server) id = try h.open(.client, .bidi);
    var bytes: Bytes = .empty;
    defer bytes.deinit(gpa);
    try harness.headersFrame(&bytes, gpa, fields);
    if (trailers) |t| {
        try harness.frameOf(&bytes, gpa, 0x00, "hello");
        try harness.headersFrame(&bytes, gpa, t);
    }
    try h.write(peer, id, bytes.items);
    h.finish(peer, id);
    try h.run();
    try expectEnd(T, &h, under, id, true, expect);
    if (expect == .stream) try testing.expectEqual(@as(usize, 0), h.ses(under).live());
}

test "conformance: malformed messages are stream errors" {
    inline for (both) |T| {
        const bad: Expect = .{ .stream = code.message_error };
        for (bad_requests) |m| runMalformed(T, .server, m.fields, null, bad) catch |err| {
            std.debug.print("request: {s} over {s}\n", .{ m.name, @typeName(T) });
            return err;
        };
        for (bad_responses) |m| runMalformed(T, .client, m.fields, null, bad) catch |err| {
            std.debug.print("response: {s} over {s}\n", .{ m.name, @typeName(T) });
            return err;
        };
        // Trailers that carry connection [HTTP/3 4.2].
        const connection = [_]Field{field("connection", "close")};
        try runMalformed(T, .server, &post, &connection, bad);
        try runMalformed(T, .client, &ok, &connection, bad);
        // TE with trailers is accepted [HTTP/3 4.2].
        try runMalformed(T, .server, request(&.{field("te", "trailers")}), null, .fine);
    }
}

test "conformance: a request that ends before its head" {
    inline for (both) |T| {
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null });
        defer h.deinit();
        _ = try h.control(.client);
        const id = try h.open(.client, .bidi);
        h.finish(.client, id);
        try h.run();
        try expectEnd(T, &h, .server, id, true, .{ .stream = code.request_incomplete });
    }
}

test "frames cut everywhere read the same" {
    inline for (both) |T| {
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.frameOf(&bytes, gpa, 0x21, "grease");
        try harness.headersFrame(&bytes, gpa, &post);
        try harness.frameOf(&bytes, gpa, 0x00, "hello ");
        try harness.frameOf(&bytes, gpa, 0x00, "");
        try harness.frameOf(&bytes, gpa, 0x40, "");
        try harness.frameOf(&bytes, gpa, 0x00, "world");
        try harness.headersFrame(&bytes, gpa, &.{field("x-t", "1")});
        var cut: usize = 1;
        while (cut < bytes.items.len) : (cut += 1) {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = null, .seed = cut });
            defer h.deinit();
            _ = try h.control(.client);
            const id = try h.open(.client, .bidi);
            try h.write(.client, id, bytes.items[0..cut]);
            try h.run();
            try h.write(.client, id, bytes.items[cut..]);
            h.finish(.client, id);
            try h.run();
            const seen = h.seen(.server, id);
            try testing.expectEqualStrings("hello world", seen.body.items);
            try testing.expect(seen.heads == 1 and seen.trailers and seen.ended);
            try testing.expectEqual(null, h.end(.server).code);
        }
    }
}

test "a CONNECT with `:protocol` (RFC 9220): said by a server that takes one, sent when it was said, malformed where it was not" {
    const tunnel = [_]Field{ field(":method", "CONNECT"), field(":protocol", "websocket"), field(":scheme", "https"), field(":authority", "a.example"), field(":path", "/chat") };
    inline for (both) |T| for ([_]bool{ false, true }) |on| {
        {
            var h: Harness(T) = undefined;
            try h.init(gpa, .{ .client = .{ .connect_protocol = true }, .server = .{ .connect_protocol = on } });
            defer h.deinit();
            const c = h.ses(.client);
            try testing.expectEqual(null, c.offersConnect());
            // Not before the SETTINGS are here.
            try testing.expectError(error.InvalidMessage, c.request(h.t(.client), &tunnel, false, h.now));
            try h.run();
            try testing.expectEqual(@as(?bool, on), c.offersConnect());
            // A client does not say it, whatever its limits are.
            try testing.expect(!h.end(.server).settings.?.enable_connect_protocol);
            if (!on) {
                try testing.expectError(error.InvalidMessage, c.request(h.t(.client), &tunnel, false, h.now));
            } else {
                const id = try c.request(h.t(.client), &tunnel, false, h.now);
                try h.run();
                try testing.expectEqualStrings(":method: CONNECT\n:protocol: websocket\n:scheme: https\n:authority: a.example\n:path: /chat\n", h.seen(.server, id).fields.items);
                try h.ses(.server).sendHead(h.t(.server), id, &ok, false, h.now);
                try h.sendAll(.server, id, "down", false);
                try h.sendAll(.client, id, "up", true);
                try h.run();
                try testing.expectEqualStrings("up", h.seen(.server, id).body.items);
                try testing.expectEqualStrings("down", h.seen(.client, id).body.items);
                try testing.expect(h.seen(.server, id).ended and !h.seen(.client, id).ended);
            }
            try h.blameless();
        }
        // Somebody who did not ask.
        var h: Harness(T) = undefined;
        try h.init(gpa, .{ .client = null, .server = .{ .connect_protocol = on } });
        defer h.deinit();
        _ = try h.control(.client);
        try h.run();
        var bytes: Bytes = .empty;
        defer bytes.deinit(gpa);
        try harness.headersFrame(&bytes, gpa, &tunnel);
        const id = try h.open(.client, .bidi);
        try h.write(.client, id, bytes.items);
        try h.run();
        try testing.expectEqual(@as(u32, @intFromBool(on)), h.seen(.server, id).heads);
        if (!on) try testing.expectEqual(@as(?u62, code.message_error), h.raw(.client, id).reset);
        try testing.expectEqual(null, h.end(.server).closed);
    };
}
