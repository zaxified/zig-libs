// SPDX-License-Identifier: MIT

//! Round trips, refusals, and the test vectors matrix-sdk-crypto carries (made
//! by older clients, see NOTICE). `sdk_test.zig` has the oracle's cases.

const std = @import("std");
const testing = std.testing;
const matrix_json = @import("matrix-json");
const backup = @import("backup.zig");
const key_export = @import("key_export.zig");
const recovery_key = @import("recovery_key.zig");
const secret_storage = @import("secret_storage.zig");
const Key = secret_storage.Key;
const Value = std.json.Value;

const io = testing.io;

fn hex(comptime text: []const u8) [text.len / 2]u8 {
    var out: [text.len / 2]u8 = undefined;
    _ = std.fmt.hexToBytes(&out, text) catch unreachable;
    return out;
}

fn repeat(comptime c: u8, comptime n: usize) [n]u8 {
    return @splat(c);
}

const Fixture = struct {
    arena: std.heap.ArenaAllocator = .init(testing.allocator),

    fn json(self: *Fixture, text: []const u8) !Value {
        return matrix_json.parse(self.arena.allocator(), text, .{});
    }
    /// `object` with one member set.
    fn with(self: *Fixture, object: Value, name: []const u8, value: Value) !Value {
        var copy: Value = .{ .object = try object.object.clone(self.arena.allocator()) };
        try copy.object.put(self.arena.allocator(), name, value);
        return copy;
    }
    fn without(self: *Fixture, object: Value, name: []const u8) !Value {
        var copy: Value = .{ .object = try object.object.clone(self.arena.allocator()) };
        try testing.expect(copy.object.orderedRemove(name));
        return copy;
    }
    /// `object` with bit `bit` of the base64 member `name` flipped.
    fn flipped(self: *Fixture, object: Value, name: []const u8, bit: usize) !Value {
        const a = self.arena.allocator();
        const text = object.object.get(name).?.string;
        const bytes = try a.alloc(u8, try std.base64.standard_no_pad.Decoder.calcSizeForSlice(text));
        try std.base64.standard_no_pad.Decoder.decode(bytes, text);
        bytes[(bit / 8) % bytes.len] ^= @as(u8, 1) << @intCast(bit % 8);
        const again = try a.alloc(u8, text.len);
        return self.with(object, name, .{ .string = std.base64.standard_no_pad.Encoder.encode(again, bytes) });
    }
};

// ── recovery key ─────────────────────────────────────────────────────────────

const sdk_key = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
const sdk_text = "EsTc LW2K PGiF wKEA 3As5 g5c4 BXwk qeeJ ZJV8 Q9fu gUMN UE4d";

test "recovery key: matrix-sdk-crypto's vector, with and without spaces" {
    var text: [recovery_key.text_length]u8 = undefined;
    recovery_key.encode(&sdk_key, &text);
    try testing.expectEqualStrings(sdk_text, &text);
    var key: [32]u8 = undefined;
    for ([_][]const u8{ sdk_text, "EsTcLW2KPGiFwKEA3As5g5c4BXwkqeeJZJV8Q9fugUMNUE4d", "\t" ++ sdk_text ++ " \r\n\x0b\x0c" }) |spelling| {
        try recovery_key.decode(spelling, &key);
        try testing.expectEqual(sdk_key, key);
    }
}

test "recovery key: every wrong character, length and prefix is refused" {
    const refused = struct {
        fn f(text: []const u8) !void {
            var key: [32]u8 = @splat(0xaa);
            try testing.expectError(error.InvalidRecoveryKey, recovery_key.decode(text, &key));
            try testing.expectEqual(@as([32]u8, @splat(0)), key);
        }
    }.f;
    var text = sdk_text.*;
    for (&text) |*c| {
        const right = c.*;
        for ([_]u8{ '0', 'O', 'I', 'l', 8, 14, 0xa0, if (right == 'z') 'y' else 'z' }) |wrong| {
            c.* = wrong;
            // One wrong digit shifts the number; the parity byte catches 255 of 256.
            if (right != ' ') try refused(&text);
        }
        c.* = right;
    }
    try refused("");
    try refused(sdk_text[0 .. sdk_text.len - 1]);
    try refused(sdk_text[1..]);
    try refused(sdk_text ++ "1");
    try refused("1" ++ sdk_text);
    // Neighbours of the white space characters.
    for ([_][]const u8{ "\x08", "\x0e", "\x1f", "!", "\xa0" }) |other| {
        var buf: [sdk_text.len + 1]u8 = undefined;
        try refused(try std.fmt.bufPrint(&buf, "{s}{s}", .{ sdk_text, other }));
    }
    try refused(&repeat('1', 48));

    // The right parity over a wrong prefix, in either byte.
    const base58 = @import("bech32").base58;
    for ([_][2]u8{ .{ 0x8b, 0x02 }, .{ 0x8a, 0x01 }, .{ 0x8a, 0x00 } }) |prefix| {
        var raw: [35]u8 = prefix ++ sdk_key ++ [1]u8{0};
        for (raw[0..34]) |b| raw[34] ^= b;
        var buf: [60]u8 = undefined;
        const other = try base58.encode(&raw, &buf);
        try testing.expectEqual(48, other.len);
        try refused(other);
    }
}

test "recovery key: the extreme keys have the same length" {
    for ([_][32]u8{ @splat(0), @splat(0xff) }) |key| {
        var text: [recovery_key.text_length]u8 = undefined;
        recovery_key.encode(&key, &text);
        var again: [32]u8 = undefined;
        try recovery_key.decode(&text, &again);
        try testing.expectEqual(key, again);
    }
}

// ── secret storage ───────────────────────────────────────────────────────────

const sdk_passphrase_description =
    \\{"algorithm":"m.secret_storage.v1.aes-hmac-sha2","iv":"gH2iNpiETFhApvW6/FFEJQ",
    \\"mac":"9Lw12m5SKDipNghdQXKjgpfdj1/K7HFI2brO+UWAGoM",
    \\"passphrase":{"algorithm":"m.pbkdf2","salt":"IuLnH7S85YtZmkkBJKwNUKxWF42g9O1H","iterations":10}}
;

test "secret storage: matrix-sdk-crypto's descriptions are unlocked" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    var key: Key = undefined;
    const by_passphrase = try f.json(sdk_passphrase_description);
    try testing.expectEqual(.confirmed, try Key.unlock(by_passphrase, "It's a secret to everybody", .{}, &key));
    // The same key in its other form.
    var text: [recovery_key.text_length]u8 = undefined;
    recovery_key.encode(&key.bytes, &text);
    var again: Key = undefined;
    try testing.expectEqual(.confirmed, try Key.unlock(by_passphrase, &text, .{}, &again));
    try testing.expectEqual(key.bytes, again.bytes);
    try testing.expectError(error.WrongKey, Key.unlock(by_passphrase, "It's a secret to everybody ", .{}, &key));
    try testing.expectEqual(@as([32]u8, @splat(0)), key.bytes);
    try testing.expectError(error.WrongKey, Key.unlock(by_passphrase, sdk_text, .{}, &key));
    try testing.expectEqual(@as([32]u8, @splat(0)), key.bytes);

    // Written by a client that pads its base64.
    const by_key = try f.json(
        \\{"algorithm":"m.secret_storage.v1.aes-hmac-sha2","iv":"xv5b6/p3ExEw++wTyfSHEg==",
        \\"mac":"ujBBbXahnTAMkmPUX2/0+VTfUh63pGyVRuBcDMgmJC8="}
    );
    try testing.expectEqual(.confirmed, try Key.unlock(by_key, "EsTj 3yST y93F SLpB jJsz eAXc 2XzA ygD3 w69H fGaN TKBj jXEd", .{}, &key));
    try testing.expectError(error.WrongKey, Key.unlock(by_key, "It's a secret to everybody", .{}, &key));
}

test "secret storage: what a description may and may not say" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    const good = try f.json(sdk_passphrase_description);
    const word = "It's a secret to everybody";
    var key: Key = undefined;

    for ([_][]const u8{ "iv", "mac" }) |name| {
        const bare = try f.without(good, name);
        try testing.expectEqual(.unconfirmed, try Key.unlock(bare, word, .{}, &key));
        try testing.expectEqual(.unconfirmed, try Key.unlock(bare, "another word", .{}, &key));
        for ([_]Value{ .null, .{ .integer = 1 }, .{ .string = "AAAA" }, .{ .string = "" } }) |bad|
            try testing.expectError(error.Malformed, Key.unlock(try f.with(good, name, bad), word, .{}, &key));
        for ([_]usize{ 0, 127 }) |bit|
            try testing.expectError(error.WrongKey, Key.unlock(try f.flipped(good, name, bit), word, .{}, &key));
    }
    try testing.expectError(error.WrongKey, Key.unlock(try f.flipped(good, "mac", 255), word, .{}, &key));
    try testing.expectError(error.Malformed, Key.unlock(try f.without(good, "algorithm"), word, .{}, &key));
    try testing.expectError(error.UnsupportedAlgorithm, Key.unlock(try f.with(good, "algorithm", .{ .string = "m.other" }), word, .{}, &key));
    try testing.expectError(error.Malformed, Key.unlock(.null, word, .{}, &key));
    // The right recovery key does not make a broken description good.
    var text: [recovery_key.text_length]u8 = undefined;
    try testing.expectEqual(.confirmed, try Key.unlock(good, word, .{}, &key));
    recovery_key.encode(&key.bytes, &text);
    var unlimited = try f.with(good, "mac", .null);
    unlimited = try f.with(unlimited, "passphrase", .null);
    try testing.expectError(error.Malformed, Key.unlock(unlimited, &text, .{}, &key));
    try testing.expectError(error.UnsupportedAlgorithm, Key.unlock(try f.with(good, "algorithm", .{ .string = "m.other" }), &text, .{ .max_iterations = 1 }, &key));
    try testing.expectError(error.Malformed, key.check(.null));

    const info = good.object.get("passphrase").?;
    const Case = struct { name: []const u8, value: ?Value, want: secret_storage.UnlockError };
    for ([_]Case{
        .{ .name = "algorithm", .value = null, .want = error.Malformed },
        .{ .name = "algorithm", .value = .{ .string = "m.argon2" }, .want = error.UnsupportedAlgorithm },
        .{ .name = "salt", .value = null, .want = error.Malformed },
        .{ .name = "salt", .value = .{ .integer = 1 }, .want = error.Malformed },
        .{ .name = "iterations", .value = null, .want = error.Malformed },
        .{ .name = "iterations", .value = .{ .string = "10" }, .want = error.Malformed },
        .{ .name = "iterations", .value = .{ .integer = 0 }, .want = error.Malformed },
        .{ .name = "iterations", .value = .{ .integer = -1 }, .want = error.Malformed },
        .{ .name = "iterations", .value = .{ .integer = 11 }, .want = error.TooManyIterations },
        .{ .name = "iterations", .value = .{ .integer = 1 << 40 }, .want = error.TooManyIterations },
        .{ .name = "iterations", .value = .{ .integer = (1 << 32) + 10 }, .want = error.TooManyIterations },
        .{ .name = "bits", .value = .{ .string = "256" }, .want = error.Malformed },
        .{ .name = "bits", .value = .{ .integer = 512 }, .want = error.UnsupportedAlgorithm },
    }) |case| {
        const changed = if (case.value) |v| try f.with(info, case.name, v) else try f.without(info, case.name);
        try testing.expectError(case.want, Key.unlock(try f.with(good, "passphrase", changed), word, .{ .max_iterations = 10 }, &key));
    }
    try testing.expectError(error.Malformed, Key.unlock(try f.with(good, "passphrase", .null), word, .{}, &key));
    const explicit = try f.with(good, "passphrase", try f.with(info, "bits", .{ .integer = 256 }));
    try testing.expectEqual(.confirmed, try Key.unlock(explicit, word, .{ .max_iterations = 10 }, &key));
}

test "secret storage: a passphrase may look like a recovery key" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    const a = f.arena.allocator();
    const info: secret_storage.Passphrase = .{ .salt = "s", .iterations = 2 };
    var key: Key = undefined;
    Key.fromPassphrase(sdk_text, &info, &key);
    var description = try key.describe(a, io);
    var got: Key = undefined;
    try testing.expectError(error.WrongKey, Key.unlock(description, sdk_text, .{}, &got));
    try description.object.put(a, "passphrase", try info.toValue(a));
    try testing.expectEqual(.confirmed, try Key.unlock(description, sdk_text, .{}, &got));
    try testing.expectEqual(key.bytes, got.bytes);
}

test "secret storage: a new key, its description and a secret" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    const a = f.arena.allocator();
    var key: Key = undefined;
    const passphrase: secret_storage.Passphrase = .{ .salt = "salt", .iterations = 3 };
    Key.fromPassphrase("correct horse", &passphrase, &key);
    var description = try key.describe(a, io);
    try description.object.put(a, "passphrase", try passphrase.toValue(a));
    description = try f.json(try matrix_json.canonical.toOwnedSlice(a, description, .{}));
    var again: Key = undefined;
    try testing.expectEqual(.confirmed, try Key.unlock(description, "correct horse", .{}, &again));
    try testing.expectEqual(key.bytes, again.bytes);

    const name = "m.cross_signing.master";
    for ([_][]const u8{ "", "x", "fQpGIW1Snz+pwLZu6sTy2aHy/DYWWTspTJRPyNp0PKk", &repeat('y', 1000) }) |secret| {
        const encrypted = try key.seal(a, io, name, secret);
        const got = try key.open(testing.allocator, name, encrypted);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(secret, got);
        try testing.expectError(error.AuthenticationFailed, key.open(testing.allocator, "m.cross_signing.self_signing", encrypted));
        try testing.expectError(error.AuthenticationFailed, key.open(testing.allocator, name, try f.flipped(encrypted, "mac", 255)));
        if (secret.len > 0) try testing.expectError(error.AuthenticationFailed, key.open(testing.allocator, name, try f.flipped(encrypted, "ciphertext", 0)));
        for ([_][]const u8{ "iv", "mac", "ciphertext" }) |member| {
            try testing.expectError(error.Malformed, key.open(testing.allocator, name, try f.without(encrypted, member)));
            try testing.expectError(error.Malformed, key.open(testing.allocator, name, try f.with(encrypted, member, .{ .string = "A" })));
        }
    }
    try testing.expectError(error.Malformed, key.open(testing.allocator, name, .null));

    var other: Key = undefined;
    Key.generate(io, &other);
    const encrypted = try key.seal(a, io, name, "secret");
    try testing.expectError(error.AuthenticationFailed, other.open(testing.allocator, name, encrypted));
    try testing.expectError(error.WrongKey, other.check(description));
    key.deinit();
    try testing.expectEqual(@as([32]u8, @splat(0)), key.bytes);
}

test "every IV is fresh and has bit 63 clear" {
    const util = @import("util.zig");
    var seen: [16]u8 = @splat(0);
    for (0..64) |_| {
        const iv = util.randomIv(io);
        try testing.expectEqual(0, iv[8] & 0x80);
        for (&seen, iv) |*s, b| s.* |= b;
    }
    seen[8] |= 0x80;
    try testing.expectEqual(@as([16]u8, @splat(0xff)), seen);
}

// ── backup ───────────────────────────────────────────────────────────────────

const sdk_session_data =
    \\{"ephemeral":"HlLi76oV6wxHz3PCqE/bxJi6yF1HnYz5Dq3T+d/KpRw","mac":"GtMrurhDTwo","ciphertext":"
++ "MuM8E3Yc6TSAvhVGb77rQ++jE6p9dRepx63/3YPD2wACKAppkZHeFrnTH6wJ/HSyrmzo" ++
    "7HfwqVl6tKNpfooSTHqUf6x1LHz+h4B/Id5ITO1WYt16AaI40LOnZqTkJZCfSPuE2oxa" ++
    "lwEHnCS3biWybutcnrBFPR3LMtaeHvvkb+k3ny9l5ZpsU9G7vCm3XoeYkWfLekWXvDhb" ++
    "qWrylXD0+CNUuaQJ/S527TzLd4XKctqVjjO/cCH7q+9utt9WJAfK8LGaWT/mZ3AeWjf5" ++
    "kiqOpKKf5Cn4n5SSil5p/pvGYmjnURvZSEeQIzHgvunIBEPtzK/MYEPOXe/P5achNGlC" ++
    "x+5N19Ftyp9TFaTFlTWCTi0mpD7ePfCNISrwpozAz9HZc0OhA8+1aSc7rhYFIeAYXFU3" ++
    "26NuFIFHI5pvpSxjzPQlOA+mavIKmiRAtjlLw11IVKTxgrdT4N8lXeMr4ndCSmvIkAzF" ++
    "Mo1uZA4fzjiAdQJE4/2WeXFNNpvdfoYmX8Zl9CAYjpSO5HvpwkAbk4/iLEH3hDfCVUwD" ++
    "fMh05PdGLnxeRpiEFWSMSsJNp+OWAA+5JsF41BoRGrxoXXT+VKqlUDONd+O296Psu8Q+" ++
    "d8/S618" ++
    \\"}
;

test "backup: matrix-sdk-crypto's stored room key is opened" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    var key: backup.DecryptionKey = undefined;
    key.init(&matrix_json.signing.decodeBase64(32, "Ha9cklU/9NqFo9WKdVfGzmqUL/9wlkdxfEitbSIPVXw").?);
    const data = try f.json(sdk_session_data);
    const room_key = try key.open(testing.allocator, data);
    defer testing.allocator.free(room_key);
    const value = try f.json(room_key);
    try testing.expectEqualStrings("m.megolm.v1.aes-sha2", value.object.get("algorithm").?.string);

    // The MAC is of the key alone: it catches a wrong key, not a changed ciphertext.
    try testing.expectError(error.DecryptionFailed, key.open(testing.allocator, try f.flipped(data, "mac", 63)));
    try testing.expectError(error.DecryptionFailed, key.open(testing.allocator, try f.flipped(data, "mac", 0)));
    try testing.expectError(error.DecryptionFailed, key.open(testing.allocator, try f.flipped(data, "ephemeral", 8)));
    const changed = try key.open(testing.allocator, try f.flipped(data, "ciphertext", 0));
    testing.allocator.free(changed);
}

test "backup: a new key, sealing and refusals" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    const a = f.arena.allocator();
    var key: backup.DecryptionKey = undefined;
    backup.DecryptionKey.generate(io, &key);
    const auth_data = try backup.authData(a, &key.public);
    try testing.expect(key.matches(auth_data));
    try testing.expectEqual(key.public, backup.publicKey(auth_data).?);
    try testing.expect(!key.matches(try f.flipped(auth_data, "public_key", 255)));
    try testing.expect(!key.matches(.null));

    for ([_][]const u8{ "", "{}", &repeat('x', 15), &repeat('x', 16), &repeat('x', 500) }) |room_key| {
        const data = try backup.seal(a, io, &key.public, room_key);
        const got = try key.open(testing.allocator, data);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(room_key, got);
        for ([_][]const u8{ "ephemeral", "mac", "ciphertext" }) |member| {
            try testing.expectError(error.Malformed, key.open(testing.allocator, try f.without(data, member)));
            try testing.expectError(error.Malformed, key.open(testing.allocator, try f.with(data, member, .{ .string = "A" })));
        }
        // Not whole blocks, nothing at all, and a wrong last block.
        try testing.expectError(error.DecryptionFailed, key.open(testing.allocator, try f.with(data, "ciphertext", .{ .string = "AAAA" })));
        try testing.expectError(error.DecryptionFailed, key.open(testing.allocator, try f.with(data, "ciphertext", .{ .string = "" })));
        // The identity as the ephemeral key.
        try testing.expectError(error.NonContributoryKey, key.open(testing.allocator, try f.with(data, "ephemeral", .{ .string = &repeat('A', 43) })));
        var other: backup.DecryptionKey = undefined;
        backup.DecryptionKey.generate(io, &other);
        try testing.expectError(error.DecryptionFailed, other.open(testing.allocator, data));
    }
    try testing.expectError(error.NonContributoryKey, backup.seal(a, io, &@as([32]u8, @splat(0)), "{}"));
    key.deinit();
    try testing.expectEqual(@as([32]u8, @splat(0)), key.secret);
}

// ── export file ──────────────────────────────────────────────────────────────

const sdk_export =
    \\-----BEGIN MEGOLM SESSION DATA-----
    \\Af7mGhlzQ+eGvHu93u0YXd3D/+vYMs3E7gQqOhuCtkvGAAAAASH7pEdWvFyAP1JUisAcpEo
    \\Xke2Q7Kr9hVl/SCc6jXBNeJCZcrUbUV4D/tRQIl3E9L4fOk928YI1J+3z96qiH0uE7hpsCI
    \\CkHKwjPU+0XTzFdIk1X8H7sZ+MD/2Sg/q3y8rtUjz7uEj4GUTnb+9SCOTVmJsRfqgUpM1CU
    \\bDLytHf1JkohY4tWEgpsCc67xdzgodjr12qYrfg/zNm3LGpxlrffJknw4rk5QFTj4kMbqbD
    \\ZZgDTni+HxRTDGge2J620lMOiznvXX+H09Rwruqx5aJvvaaKd86jWRpiO2oSFqHn4u5ONl9
    \\41uzm62Sj0eIm6ZbA9NQs87jQw4LxsejhZVL+NdjIg80zVSBTWhTdo0DTnbFSNP4ReOiz0U
    \\XosOF8A5T8Vdx2nvA0GXltfcHKVKQYh/LJAkNQ7P9UYL4ae/5TtQZkhB1KxCLTRWqADCl53
    \\uBMGpG53EMgY6G6K2DEIOkcv7sdXQF5WpemiSWZqJRWj+cjfs9BpCTbkp/rszWFl2TniWpR
    \\RqIbT2jORlN4rTvdtF0F4z1pqP4qWyR3sLNTkXm9CFRzWADNG0RDZKxbCoo6RPvtaCTfaHo
    \\SwfvzBS6CjfAG+FOugpV48o7+XetaUUPZ6/tZSPhCdeV8eP9q5r0QwWeXFogzoNzWt4HYx9
    \\MdXxzD+f0mtg5gzehrrEEARwI2bCvPpHxlt/Na9oW/GBpkjwR1LSKgg4CtpRyWngPjdEKpZ
    \\GYW19pdjg0qdXNk/eqZsQTsNWVo6A
    \\-----END MEGOLM SESSION DATA-----
;

test "export: the file another client wrote" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    const gpa = testing.allocator;
    const sessions = try key_export.open(gpa, "1234", sdk_export, .{});
    defer gpa.free(sessions);
    const list = try f.json(sessions);
    try testing.expectEqualStrings("m.megolm.v1.aes-sha2", list.array.items[0].object.get("algorithm").?.string);

    try testing.expectError(error.AuthenticationFailed, key_export.open(gpa, "12345", sdk_export, .{}));
    const again = try key_export.open(gpa, "1234", "\r\n " ++ sdk_export ++ "\n\n", .{ .max_rounds = 1 });
    gpa.free(again);
    // With the line ends of another system.
    const other = try std.mem.replaceOwned(u8, f.arena.allocator(), sdk_export, "\n", " \t\r\n");
    gpa.free(try key_export.open(gpa, "1234", other, .{}));
}

/// The text of an export with `raw` inside.
fn armored(a: std.mem.Allocator, raw: []const u8) ![]u8 {
    const body = try a.alloc(u8, std.base64.standard.Encoder.calcSize(raw.len));
    return std.mem.concat(a, u8, &.{ sdk_export[0..36], std.base64.standard.Encoder.encode(body, raw), "\n-----END MEGOLM SESSION DATA-----" });
}

test "export: a new file, and every change to it refused" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    const a = f.arena.allocator();
    const gpa = testing.allocator;
    for ([_][]const u8{ "", "[]", "[" ++ repeat(' ', 300) ++ "]" }) |sessions| {
        const text = try key_export.seal(gpa, io, "word", 2, sessions);
        defer gpa.free(text);
        const got = try key_export.open(gpa, "word", text, .{});
        defer gpa.free(got);
        try testing.expectEqualStrings(sessions, got);
        var lines = std.mem.splitScalar(u8, text, '\n');
        try testing.expectEqualStrings(sdk_export[0..35], lines.next().?);
        var bytes: std.ArrayList(u8) = .empty;
        while (lines.next()) |line| {
            if (std.mem.startsWith(u8, line, "--")) break;
            try testing.expect(line.len == 76 or std.mem.startsWith(u8, lines.rest(), "--"));
            try testing.expect(line.len > 0 and line.len <= 76);
            try bytes.appendSlice(a, line);
        } else return error.NoLastLine;
        try testing.expectEqualStrings("", lines.rest());

        const raw = try a.alloc(u8, try std.base64.standard.Decoder.calcSizeForSlice(bytes.items));
        try std.base64.standard.Decoder.decode(raw, bytes.items);
        try testing.expectEqual(1 + 16 + 16 + 4 + sessions.len + 32, raw.len);
        for (raw, 0..) |*b, i| {
            b.* ^= 0x80;
            defer b.* ^= 0x80;
            const want: key_export.OpenError = switch (i) {
                0 => error.UnsupportedVersion,
                33...35 => error.TooManyRounds,
                else => error.AuthenticationFailed,
            };
            try testing.expectError(want, key_export.open(gpa, "word", try armored(a, raw), .{ .max_rounds = 200 }));
        }
        for (0..raw.len) |n| {
            const result = key_export.open(gpa, "word", try armored(a, raw[0..n]), .{});
            if (n < 69) try testing.expectError(error.Malformed, result) else try testing.expectError(error.AuthenticationFailed, result);
        }
        @memset(raw[33..37], 0);
        try testing.expectError(error.Malformed, key_export.open(gpa, "word", try armored(a, raw), .{}));
    }
}

test "export: what is not an export" {
    const gpa = testing.allocator;
    const first = sdk_export[0..36];
    const last = "-----END MEGOLM SESSION DATA-----";
    for ([_][]const u8{ "", first, last, first ++ last, sdk_export[1..], sdk_export[0 .. sdk_export.len - 1], first ++ "A*==\n" ++ last, sdk_export ++ "x" }) |text|
        try testing.expectError(error.Malformed, key_export.open(gpa, "1234", text, .{}));
}

test "no leak when an allocation fails" {
    var f: Fixture = .{};
    defer f.arena.deinit();
    var key: Key = .{ .bytes = sdk_key };
    var backup_key: backup.DecryptionKey = undefined;
    backup_key.init(&sdk_key);
    const a = f.arena.allocator();
    const encrypted = try key.seal(a, io, "n", "secret");
    const data = try backup.seal(a, io, &backup_key.public, "{}");
    const Run = struct {
        fn all(gpa: std.mem.Allocator, k: *const Key, b: *const backup.DecryptionKey, e: Value, d: Value) !void {
            gpa.free(try k.open(gpa, "n", e));
            gpa.free(try b.open(gpa, d));
            const file = try key_export.seal(gpa, io, "w", 1, "[]");
            defer gpa.free(file);
            gpa.free(try key_export.open(gpa, "w", file, .{}));
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.all, .{ &key, &backup_key, encrypted, data });
}

test "the builders and the unlock run out of memory at every allocation and leak nothing" {
    const Run = struct {
        fn all(gpa: std.mem.Allocator) !void {
            var arena: std.heap.ArenaAllocator = .init(gpa);
            defer arena.deinit();
            const a = arena.allocator();
            var key: Key = .{ .bytes = sdk_key };
            const description = try key.describe(a, io);
            const info: secret_storage.Passphrase = .{ .salt = "salt", .iterations = 1 };
            var with_passphrase = try key.describe(a, io);
            try with_passphrase.object.put(a, "passphrase", try info.toValue(a));
            var out: Key = undefined;
            if (Key.unlock(with_passphrase, "pw", .{}, &out)) |_| {} else |err| if (err != error.WrongKey) return err;
            _ = description;
            _ = try backup.authData(a, &sdk_key);
            var text: [recovery_key.text_length]u8 = undefined;
            recovery_key.encode(&sdk_key, &text);
            var back: [32]u8 = undefined;
            try recovery_key.decode(&text, &back);
        }
    };
    try testing.checkAllAllocationFailures(testing.allocator, Run.all, .{});
}

// Only ReleaseFast shows a missing wipe: in safe modes `free` overwrites.
test "freed memory holds no room key" {
    var key: backup.DecryptionKey = undefined;
    key.init(&sdk_key);
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const plain = "the JSON of a room key, long enough to find";
    const data = try backup.seal(arena.allocator(), io, &key.public, plain);

    var buf: [4096]u8 = @splat(0);
    var fixed: std.heap.FixedBufferAllocator = .init(&buf);
    const got = try key.open(fixed.allocator(), data);
    std.crypto.secureZero(u8, got);
    try testing.expectEqual(null, std.mem.find(u8, &buf, plain[0..16]));
    fixed.reset();
    try testing.expectError(error.NonContributoryKey, backup.seal(fixed.allocator(), io, &@as([32]u8, @splat(0)), plain));
    try testing.expectEqual(null, std.mem.find(u8, &buf, plain[0..16]));
}
