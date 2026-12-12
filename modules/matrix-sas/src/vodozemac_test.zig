// SPDX-License-Identifier: MIT

//! Replays `testdata/vodozemac.jsonl`: vodozemac as the other device of a
//! verification, matrix-sdk-qrcode as the other reader of a QR payload
//! (`tools/vodozemac/`).

const std = @import("std");
const testing = std.testing;
const sas = @import("sas.zig");
const qr = @import("qr.zig");
const matrix_json = @import("matrix-json");

const data = @embedFile("testdata/vodozemac.jsonl");
const decode32 = matrix_json.signing.decodeBase64;

const Party = struct { user: []const u8, device: []const u8 };
const SasCase = struct {
    starter: Party,
    accepter: Party,
    flow: []const u8,
    we_are: @FieldType(sas.Flow, "we_are"),
    keys: []const struct { id: []const u8, public: []const u8 },
    start: std.json.Value,
    want: struct {
        their_public: []const u8,
        bytes: []const u8,
        emoji: [7]u6,
        decimal: [3]u16,
        ours: std.json.Value,
        theirs: std.json.Value,
        commitment: []const u8,
    },
};
const QrCase = struct {
    bytes: []const u8,
    want: ?struct { mode: u8, flow: []const u8, first: []const u8, second: []const u8, secret: []const u8, again: []const u8 },
};

test "vodozemac and matrix-sdk-qrcode agree on every case" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var sas_count: usize = 0;
    var qr_count: [2]usize = @splat(0);
    var stricter: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, data, '\n');
    while (lines.next()) |line| {
        _ = arena.reset(.retain_capacity);
        const a = arena.allocator();
        const value = try matrix_json.parse(a, line, .{});
        errdefer std.debug.print("{s}\n", .{line});
        const options: std.json.ParseOptions = .{ .ignore_unknown_fields = true };
        if (std.mem.eql(u8, value.object.get("kind").?.string, "sas")) {
            try checkSas(a, try std.json.parseFromValueLeaky(SasCase, a, value, options));
            sas_count += 1;
        } else {
            const case = try std.json.parseFromValueLeaky(QrCase, a, value, options);
            try checkQr(a, case, &stricter);
            qr_count[@intFromBool(case.want != null)] += 1;
        }
    }
    try testing.expectEqual(120, sas_count);
    try testing.expectEqual([2]usize{ 210, 49 }, qr_count);
    try testing.expectEqual(3, stricter);
}

fn checkSas(a: std.mem.Allocator, case: SasCase) !void {
    const flow: sas.Flow = .{
        .starter = .{ .user_id = case.starter.user, .device_id = case.starter.device },
        .accepter = .{ .user_id = case.accepter.user, .device_id = case.accepter.device },
        .transaction_id = case.flow,
        .we_are = case.we_are,
    };
    // The private half of gen_cases.py's OUR_PUBLIC.
    var ours: sas.Ephemeral = undefined;
    _ = try std.fmt.hexToBytes(&ours.secret, "77076d0a7318a57d3c16c17251b26645df4c2f92ebc0992ac177fba51db92c2a");
    _ = try std.fmt.hexToBytes(&ours.public, "f8a9535a2d2ff605e8e144d54f4ef5c62313a2055dbb21fddd3fd9c299eb015d");
    const their_public = decode32(32, case.want.their_public).?;
    var established: sas.Established = undefined;
    try ours.establishAsStarter(a, &their_public, case.want.commitment, case.start, &established);

    const string = established.shortString(&flow);
    try testing.expectEqualStrings(case.want.bytes, &std.fmt.bytesToHex(string.bytes, .lower));
    try testing.expectEqual(case.want.emoji, string.emojiIndices());
    try testing.expectEqual(case.want.decimal, string.decimals());

    const keys = try a.alloc(sas.Key, case.keys.len);
    for (keys, case.keys) |*key, source| key.* = .{ .id = source.id, .public = decode32(32, source.public).? };
    const ours_sent = try established.macContent(a, &flow, keys);
    try testing.expectEqualStrings(
        try matrix_json.canonical.toOwnedSlice(a, case.want.ours, .{}),
        try matrix_json.canonical.toOwnedSlice(a, ours_sent, .{}),
    );
    const verified = try a.alloc(bool, keys.len);
    try established.verifyMacContent(a, &flow, case.want.theirs, keys, verified);
    try testing.expect(std.mem.allEqual(bool, verified, true));
    try testing.expectEqualStrings(case.want.commitment, &try sas.commitment(a, &their_public, case.start));
}

fn checkQr(a: std.mem.Allocator, case: QrCase, stricter: *usize) !void {
    const bytes = try a.alloc(u8, case.bytes.len / 2);
    _ = try std.fmt.hexToBytes(bytes, case.bytes);
    const payload = qr.Payload.decode(bytes) catch |err| {
        if (case.want) |want| {
            // Departure: dalek takes a key in a non-canonical encoding.
            try testing.expectEqual(error.InvalidKey, err);
            var first: [32]u8 = undefined;
            _ = try std.fmt.hexToBytes(&first, want.first);
            const y = std.mem.readInt(u256, &first, .little) & ~(@as(u256, 1) << 255);
            const p = (1 << 255) - 19;
            try testing.expect(y >= p or y == 1 or y == p - 1);
            stricter.* += 1;
        }
        return;
    };
    const want = case.want orelse return error.AcceptedWhatTheReferenceRefuses;
    try testing.expectEqual(want.mode, @backingInt(payload.mode));
    try testing.expectEqualStrings(want.flow, payload.flow_id);
    try testing.expectEqualStrings(want.first, &std.fmt.bytesToHex(payload.first_key, .lower));
    try testing.expectEqualStrings(want.second, &std.fmt.bytesToHex(payload.second_key, .lower));
    try testing.expect(payload.secretMatches(want.secret));
    const again = try payload.encode(try a.alloc(u8, payload.encodedLength()));
    try testing.expectEqualSlices(u8, bytes, again);
    try testing.expectEqualStrings(case.bytes, want.again);
}
