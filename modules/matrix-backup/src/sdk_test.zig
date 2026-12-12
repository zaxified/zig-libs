// SPDX-License-Identifier: MIT

//! Replays `testdata/sdk.jsonl`: what matrix-sdk-crypto encrypted, derived and
//! refused for our cases (`tools/sdk/`). The other direction, matrix-sdk-crypto
//! opening what this module made, is `tools/sdk`'s `check`.

const std = @import("std");
const testing = std.testing;
const matrix_json = @import("matrix-json");
const backup = @import("backup.zig");
const key_export = @import("key_export.zig");
const recovery_key = @import("recovery_key.zig");
const secret_storage = @import("secret_storage.zig");

const Value = std.json.Value;
const Storage = struct {
    input: ?[]const u8,
    description: ?Value,
    secrets: []const [2][]const u8,
    want: ?struct { recovery_key: []const u8, description: Value, encrypted: []const Value },
};
const Backup = struct { key: []const u8, plain: []const u8, want: struct { auth_data: Value, session_data: Value } };
const Export = struct { word: []const u8, rounds: u32, want: struct { text: []const u8, sessions: []const u8 } };

test "matrix-sdk-crypto agrees on every case" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var storage_count: [2]usize = @splat(0);
    var backup_count: usize = 0;
    var export_count: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/sdk.jsonl"), '\n');
    while (lines.next()) |line| {
        _ = arena.reset(.retain_capacity);
        const a = arena.allocator();
        errdefer std.debug.print("{s}\n", .{line});
        const value = try matrix_json.parse(a, line, .{});
        const options: std.json.ParseOptions = .{ .ignore_unknown_fields = true };
        const kind = value.object.get("kind").?.string;
        if (std.mem.eql(u8, kind, "storage")) {
            const case = try std.json.parseFromValueLeaky(Storage, a, value, options);
            try checkStorage(a, case);
            storage_count[@intFromBool(case.want != null)] += 1;
        } else if (std.mem.eql(u8, kind, "backup")) {
            const case = try std.json.parseFromValueLeaky(Backup, a, value, options);
            var secret: [32]u8 = undefined;
            _ = try std.fmt.hexToBytes(&secret, case.key);
            var key: backup.DecryptionKey = undefined;
            key.init(&secret);
            try testing.expect(key.matches(case.want.auth_data));
            try testing.expectEqualStrings(case.plain, try key.open(a, case.want.session_data));
            backup_count += 1;
        } else {
            const case = try std.json.parseFromValueLeaky(Export, a, value, options);
            const sessions = try key_export.open(a, case.word, case.want.text, .{ .max_rounds = case.rounds });
            try testing.expectEqualStrings(case.want.sessions, sessions);
            export_count += 1;
        }
    }
    try testing.expectEqual([2]usize{ 118, 153 }, storage_count);
    try testing.expectEqual(60, backup_count);
    try testing.expectEqual(27, export_count);
}

fn checkStorage(a: std.mem.Allocator, case: Storage) !void {
    var key: secret_storage.Key = undefined;
    const want = case.want orelse {
        const result = secret_storage.Key.unlock(case.description.?, case.input.?, .{}, &key);
        return testing.expectError(error.WrongKey, result);
    };
    if (case.input) |input| {
        try testing.expectEqual(.unconfirmed, try secret_storage.Key.unlock(case.description.?, input, .{}, &key));
    } else {
        try testing.expectEqual(.confirmed, try secret_storage.Key.unlock(want.description, want.recovery_key, .{}, &key));
    }
    var text: [recovery_key.text_length]u8 = undefined;
    recovery_key.encode(&key.bytes, &text);
    try testing.expectEqualStrings(want.recovery_key, &text);
    for (case.secrets, want.encrypted) |secret, encrypted|
        try testing.expectEqualStrings(secret[1], try key.open(a, secret[0], encrypted));
}
