// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for matrix-sas: `MATRIX_SAS_FUZZ=<runs>[,<first
//! seed>]` (testkit's driver; `_ONLY` selects a harness).
//!
//!   - `matrix-sas-qr`: arbitrary bytes and damaged payloads: an error, or a
//!     payload that encodes to the same bytes.
//!   - `matrix-sas-flow`: two devices with random names and keys agree; one
//!     change anywhere in the flow, the event or a key is refused.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const matrix_json = @import("matrix-json");
const sas = @import("sas.zig");
const qr = @import("qr.zig");

const driver = testkit.fuzz.driver;
const Allocator = std.mem.Allocator;

fn checkQr(bytes: []const u8) !void {
    const payload = qr.Payload.decode(bytes) catch return driver.hit("refused");
    driver.hit("accepted");
    var buf: [1024]u8 = undefined;
    try testing.expectEqualSlices(u8, bytes, try payload.encode(&buf));
    var text_buf: [1024]u8 = undefined;
    const text = text_buf[0..std.base64.standard.Encoder.encode(&text_buf, payload.secret).len];
    try testing.expect(payload.secretMatches(text));
    text[bytes[bytes.len - 1] % text.len] ^= 0x80;
    try testing.expect(!payload.secretMatches(text));
}

fn fuzzQr(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    var len: usize = src.slice(&buf);
    if (src.index(8) != 0) {
        var keys: [2][32]u8 = undefined;
        for (&keys) |*key| {
            var seed: [32]u8 = undefined;
            src.bytes(&seed);
            key.* = (std.crypto.sign.Ed25519.KeyPair.generateDeterministic(seed) catch return).public_key.toBytes();
        }
        var fields: [300]u8 = undefined;
        src.bytes(&fields);
        for (fields[0..200]) |*c| c.* &= 0x7f;
        const payload: qr.Payload = .{
            .mode = @fromBackingInt(src.valueRangeAtMost(u8, 0, 2)),
            .flow_id = fields[0..src.index(200)],
            .first_key = keys[0],
            .second_key = keys[1],
            .secret = fields[200..][0..src.valueRangeAtMost(u32, 8, 40)],
        };
        len = (try payload.encode(&buf)).len;
        if (src.value(bool)) buf[src.index(@min(len, 12 + payload.flow_id.len))] ^= @as(u8, 1) << src.valueRangeAtMost(u3, 0, 7) else if (src.value(bool)) {
            len = src.index(len + 1);
        } else {
            try testing.expectEqualDeep(payload, try qr.Payload.decode(buf[0..len]));
        }
    }
    try checkQr(buf[0..len]);
}

fn drawText(src: anytype, a: Allocator, max: u32) ![]u8 {
    const out = try a.alloc(u8, src.valueRangeAtMost(u32, 1, max));
    for (out) |*c| c.* = "ABCab012:,|+/@$"[src.index(15)];
    return out;
}

fn fuzzFlow(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var ends: [2]sas.Ephemeral = undefined;
    for (&ends) |*end| {
        var seed: [32]u8 = undefined;
        src.bytes(&seed);
        const pair = std.crypto.dh.X25519.KeyPair.generateDeterministic(seed);
        end.* = .{ .secret = pair.secret_key, .public = pair.public_key };
    }
    var flow: sas.Flow = .{
        .starter = .{ .user_id = try drawText(src, a, 20), .device_id = try drawText(src, a, 10) },
        .accepter = .{ .user_id = try drawText(src, a, 20), .device_id = try drawText(src, a, 10) },
        .transaction_id = try drawText(src, a, 20),
        .we_are = .starter,
    };
    var starter: sas.Established = undefined;
    var accepter: sas.Established = undefined;
    const starter_public = ends[0].public;
    try ends[0].establishAsAccepter(&ends[1].public, &starter);
    try ends[1].establishAsAccepter(&starter_public, &accepter);
    const string = starter.shortString(&flow);

    var keys: [4]sas.Key = undefined;
    const count = src.valueRangeAtMost(u32, 1, keys.len);
    for (keys[0..count], 0..) |*key, i| {
        key.id = try a.print("ed25519:{d}{s}", .{ i, try drawText(src, a, 8) });
        src.bytes(&key.public);
    }
    var content = try starter.macContent(a, &flow, keys[0..count]);
    flow.we_are = .accepter;
    try testing.expectEqual(string, accepter.shortString(&flow));
    var verified: [4]bool = undefined;
    try accepter.verifyMacContent(gpa, &flow, content, keys[0..count], verified[0..count]);
    try testing.expect(std.mem.allEqual(bool, verified[0..count], true));

    const mac = &content.object.getPtr("mac").?.object;
    const at = src.index(count);
    switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => {
            keys[at].public[src.index(32)] ^= 1;
            driver.hit("key");
        },
        1 => {
            const field: *[]const u8 = switch (src.index(5)) {
                0 => &flow.starter.user_id,
                1 => &flow.starter.device_id,
                2 => &flow.accepter.user_id,
                3 => &flow.accepter.device_id,
                else => &flow.transaction_id,
            };
            const changed = try a.dupe(u8, field.*);
            changed[src.index(changed.len)] ^= 0x20;
            field.* = changed;
            driver.hit("flow");
            try testing.expect(!std.mem.eql(u8, &string.bytes, &accepter.shortString(&flow).bytes));
        },
        2 => {
            _ = mac.orderedRemove(keys[at].id);
            driver.hit("key-removed");
        },
        else => {
            var tag = matrix_json.signing.decodeBase64(32, mac.get(keys[at].id).?.string).?;
            tag[src.index(32)] ^= 1;
            try mac.put(a, keys[at].id, .{ .string = &matrix_json.signing.encodeBase64(32, &tag) });
            driver.hit("mac");
        },
    }
    try testing.expectError(error.MismatchedMac, accepter.verifyMacContent(gpa, &flow, content, keys[0..count], verified[0..count]));
    try testing.expect(std.mem.allEqual(bool, verified[0..count], false));
}

const harnesses = .{ .{ fuzzQr, "matrix-sas-qr" }, .{ fuzzFlow, "matrix-sas-flow" } };

test "fuzz driver: MATRIX_SAS_FUZZ" {
    inline for (harnesses) |h| try driver.run(h[0], .{ .prefix = "MATRIX_SAS_FUZZ", .name = h[1] });
}

test "fuzz harnesses: the first seeds pass in the suite" {
    inline for (harnesses) |h| for (0..100) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        h[0](driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print(h[1] ++ " seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    };
}

const corpus = [_][]const u8{
    testkit.fuzz.seed("MATRIX\x02\x00\x00\x01a" ++ point ++ point ++ "01234567"),
    testkit.fuzz.seed("MATRIX\x02\x02\xff\xff"),
};
const point: [32]u8 = [_]u8{0x58} ++ @as([31]u8, @splat(0x66));

test "fuzz: raw bytes as a QR payload" {
    const Run = struct {
        fn one(_: void, s: *testing.Smith) !void {
            var buf: [512]u8 = undefined;
            try checkQr(buf[0..s.slice(&buf)]);
        }
    };
    try testing.fuzz({}, Run.one, .{ .corpus = &corpus });
}
