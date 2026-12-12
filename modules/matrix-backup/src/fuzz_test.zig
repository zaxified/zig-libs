// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for matrix-backup: `MATRIX_BACKUP_FUZZ=<runs>[,
//! <first seed>]` (testkit's driver; `_ONLY` selects a harness).
//!
//!   - `matrix-backup-objects`: the JSON a server hands out, damaged at random:
//!     an error, or exactly what was stored. The backup's ciphertext is the
//!     exception the format makes: it is not authenticated.
//!   - `matrix-backup-text`: recovery keys and export files as text.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const matrix_json = @import("matrix-json");
const backup = @import("backup.zig");
const key_export = @import("key_export.zig");
const recovery_key = @import("recovery_key.zig");
const secret_storage = @import("secret_storage.zig");

const driver = testkit.fuzz.driver;
const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// Changes one member of `object`; false if it is as before.
fn damage(src: anytype, a: Allocator, object: *Value) !bool {
    const members = &object.object;
    const at = src.index(members.count());
    const name = members.keys()[at];
    const old = members.values()[at];
    switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => _ = members.orderedRemove(name),
        1 => try members.put(a, name, switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => .null,
            1 => .{ .integer = src.value(i64) },
            2 => .{ .string = "" },
            else => .{ .array = .init(a) },
        }),
        2 => {
            const text = if (old == .string) old.string else return false;
            try members.put(a, name, .{ .string = text[0..src.index(text.len + 1)] });
        },
        3 => {
            const text = if (old == .string) try a.dupe(u8, old.string) else return false;
            if (text.len == 0) return false;
            text[src.index(text.len)] = "ABab01+/= -"[src.index(11)];
            try members.put(a, name, .{ .string = text });
        },
        4 => {
            // The other spelling of the same bytes.
            const text = if (old == .string) old.string else return false;
            const pad: []const u8 = switch (text.len % 4) {
                2 => "==",
                3 => "=",
                else => "",
            };
            try members.put(a, name, .{ .string = try std.mem.concat(a, u8, &.{ text, pad }) });
            return false;
        },
        else => return false,
    }
    const now = members.get(name) orelse return true;
    return now != .string or old != .string or !std.mem.eql(u8, now.string, old.string);
}

fn fuzzObjects(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: [100]u8 = undefined;
    const plain = buf[0..src.slice(&buf)];

    var key: secret_storage.Key = undefined;
    src.bytes(&key.bytes);
    var description = try key.describe(a, testing.io);
    var encrypted = try key.seal(a, testing.io, "name", plain);
    if (try damage(src, a, &description)) {
        if (key.check(description)) |verdict| {
            try testing.expectEqual(.unconfirmed, verdict);
            driver.hit("unconfirmed");
        } else |_| driver.hit("description-refused");
    } else try testing.expectEqual(.confirmed, try key.check(description));
    const encrypted_damaged = try damage(src, a, &encrypted);
    if (key.open(gpa, "name", encrypted)) |got| {
        defer gpa.free(got);
        // A flipped IV bit is the one change the MAC does not see.
        if (!encrypted_damaged) try testing.expectEqualSlices(u8, plain, got) else {
            try testing.expectEqual(plain.len, got.len);
            driver.hit("iv-changed");
        }
    } else |err| {
        if (!encrypted_damaged) return err;
        driver.hit("secret-refused");
    }

    var backup_key: backup.DecryptionKey = undefined;
    backup_key.init(&key.bytes);
    var data = try backup.seal(a, testing.io, &backup_key.public, plain);
    const data_damaged = try damage(src, a, &data);
    if (backup_key.open(gpa, data)) |got| {
        defer gpa.free(got);
        if (!data_damaged) try testing.expectEqualSlices(u8, plain, got) else driver.hit("ciphertext-changed");
    } else |err| {
        if (!data_damaged) return err;
        driver.hit("backup-refused");
    }
}

/// A description of random shape must never crash or unlock by mistake.
fn checkDescription(gpa: Allocator, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const value = matrix_json.parse(arena.allocator(), text, .{}) catch return;
    var key: secret_storage.Key = undefined;
    const verdict = secret_storage.Key.unlock(value, "word", .{ .max_iterations = 4 }, &key) catch {
        return testing.expectEqual(@as([32]u8, @splat(0)), key.bytes);
    };
    try testing.expectEqual(verdict, try key.check(value));
}

fn checkRecoveryText(text: []const u8) !void {
    var key: [32]u8 = undefined;
    recovery_key.decode(text, &key) catch return testing.expectEqual(@as([32]u8, @splat(0)), key);
    driver.hit("recovery-accepted");
    var again: [recovery_key.text_length]u8 = undefined;
    recovery_key.encode(&key, &again);
    var i: usize = 0;
    for (text) |c| {
        if (std.ascii.isWhitespace(c)) continue;
        if (again[i] == ' ') i += 1;
        try testing.expectEqual(c, again[i]);
        i += 1;
    }
    try testing.expectEqual(again.len, i);
}

/// Whether two export files differ in white space and padding only.
fn sameBytes(a: []const u8, b: []const u8) bool {
    var others = std.mem.tokenizeAny(u8, b, "= \n");
    var other: []const u8 = "";
    for (a) |c| {
        if (std.mem.findScalar(u8, "= \n", c) != null) continue;
        if (other.len == 0) other = others.next() orelse return false;
        if (other[0] != c) return false;
        other = other[1..];
    }
    return other.len == 0 and others.next() == null;
}

fn fuzzText(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var buf: [400]u8 = undefined;
    const raw = buf[0..src.slice(&buf)];
    try checkRecoveryText(raw);
    if (key_export.open(gpa, "word", raw, .{ .max_rounds = 4 })) |got| gpa.free(got) else |_| {}

    var key: [32]u8 = undefined;
    src.bytes(&key);
    var text: [recovery_key.text_length + 1]u8 = undefined;
    recovery_key.encode(&key, text[0..recovery_key.text_length]);
    text[recovery_key.text_length] = ' ';
    const at = src.index(text.len);
    switch (src.valueRangeAtMost(u8, 0, 3)) {
        0 => text[at] = "19AZaz OIl0\t"[src.index(12)],
        1 => std.mem.swap(u8, &text[at], &text[src.index(text.len)]),
        2 => std.mem.rotate(u8, &text, at),
        else => {},
    }
    try checkRecoveryText(&text);

    const sessions = raw[0..@min(raw.len, 80)];
    const file = try key_export.seal(gpa, testing.io, "word", src.valueRangeAtMost(u32, 1, 4), sessions);
    defer gpa.free(file);
    const was = try gpa.dupe(u8, file);
    defer gpa.free(was);
    if (src.value(bool)) file[src.index(file.len)] = "ABab01+/= -\n"[src.index(12)];
    const now = file[0..if (src.index(4) == 0) src.index(file.len + 1) else file.len];
    if (key_export.open(gpa, "word", now, .{ .max_rounds = 4 })) |got| {
        defer gpa.free(got);
        try testing.expectEqualSlices(u8, sessions, got);
        try testing.expect(sameBytes(was, now));
        driver.hit("export-opened");
    } else |err| {
        if (std.mem.eql(u8, std.mem.trimEnd(u8, was, "\n"), std.mem.trimEnd(u8, now, "\n"))) return err;
        switch (err) {
            error.Malformed => driver.hit("export-malformed"),
            error.AuthenticationFailed => driver.hit("export-refused"),
            error.TooManyRounds => driver.hit("export-rounds"),
            else => {},
        }
    }
}

const harnesses = .{ .{ fuzzObjects, "matrix-backup-objects" }, .{ fuzzText, "matrix-backup-text" } };

test "fuzz driver: MATRIX_BACKUP_FUZZ" {
    inline for (harnesses) |h| try driver.run(h[0], .{ .prefix = "MATRIX_BACKUP_FUZZ", .name = h[1] });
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
    testkit.fuzz.seed("EsTc LW2K PGiF wKEA 3As5 g5c4 BXwk qeeJ ZJV8 Q9fu gUMN UE4d"),
    testkit.fuzz.seed("-----BEGIN MEGOLM SESSION DATA-----\nAQ==\n-----END MEGOLM SESSION DATA-----"),
    testkit.fuzz.seed(
        \\{"algorithm":"m.secret_storage.v1.aes-hmac-sha2","passphrase":{"algorithm":"m.pbkdf2","salt":"s","iterations":1,"bits":256}}
    ),
};

test "fuzz: raw bytes as a recovery key, an export file and a description" {
    const Run = struct {
        fn one(_: void, s: *testing.Smith) !void {
            var buf: [512]u8 = undefined;
            const text = buf[0..s.slice(&buf)];
            try checkRecoveryText(text);
            try checkDescription(testing.allocator, text);
            if (key_export.open(testing.allocator, "word", text, .{ .max_rounds = 4 })) |got| testing.allocator.free(got) else |_| {}
        }
    };
    try testing.fuzz({}, Run.one, .{ .corpus = &corpus });
}
