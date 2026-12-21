// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`SELFUPDATE_FUZZ=<runs>[,<seed>]`, testkit's driver; harness name
//! `selfupdate-verify`).
//!
//! A manifest from drawn parts, signed inside the harness with a fresh key, then handed to
//! `verify` as it is or damaged on one side. Properties:
//!   - an undamaged, signed manifest verifies and says what was written;
//!   - a byte of the text changed, text cut short or extended after signing: `BadSignature`;
//!   - a text of any shape that IS signed (JSON half): a `Manifest` of format 1 or `BadManifest`,
//!     never `BadSignature`, never a panic;
//!   - the signature of another key, or damage to the signature file: refused, or (a changed
//!     untrusted comment) the same manifest as before;
//!   - no leak: everything verify allocates comes from the arena over the passed allocator.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const minisign = @import("minisign");
const selfupdate = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { accepted, bad_signature, bad_manifest };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const words = [_][]const u8{ "shop", "app-1", "1.4.0", "2.0.0-rc.1", "x86_64-linux", "aarch64-windows", "caf\u{e9}", "a\"b", "back\\slash", "line\nbreak", "", "notes \u{1f600}" };
const hex = "0123456789abcdef";
const canned = [_][]const u8{
    "",
    "{}",
    "[]",
    "null",
    "{\"format\":2,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":{}}",
    "{\"format\":\"1\",\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":-1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[{\"target\":\"t\"}]}",
    "{\"format\":1,\"app\":\"a\",\"version\":\"1.0.0\",\"files\":[]} trailing",
    "{\"format\":1,\"app\":\"a\"",
};

fn word(comptime S: type, src: *S) []const u8 {
    return words[src.index(words.len)];
}

fn manifestText(comptime S: type, src: *S, a: std.mem.Allocator, m: *selfupdate.Manifest) ![]u8 {
    const files = try a.alloc(selfupdate.Manifest.File, src.index(3));
    for (files) |*f| {
        const digest = try a.alloc(u8, 64);
        for (digest) |*c| c.* = hex[src.index(hex.len)];
        f.* = .{ .target = word(S, src), .name = word(S, src), .size = src.index(1 << 20), .sha256 = digest };
    }
    m.* = .{
        .format = 1,
        .app = word(S, src),
        .version = word(S, src),
        .min_version = if (src.index(2) == 0) word(S, src) else null,
        .notes = word(S, src),
        .released = @intCast(src.index(2_000_000_000)),
        .expires = if (src.index(2) == 0) @as(i64, @intCast(src.index(2_000_000_000))) else null,
        .files = files,
    };
    return a.print("{f}\n", .{std.json.fmt(m.*, .{ .whitespace = if (src.index(2) == 0) .indent_2 else .minified })});
}

fn damage(comptime S: type, src: *S, a: std.mem.Allocator, from: []const u8) ![]u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, from);
    switch (src.index(3)) {
        0 => out.items[src.index(out.items.len)] ^= @intCast(1 + src.index(255)),
        1 => out.shrinkRetainingCapacity(src.index(out.items.len)),
        else => try out.append(a, @intCast(src.index(256))),
    }
    return out.items;
}

fn same(a: selfupdate.Manifest, b: selfupdate.Manifest) bool {
    return std.mem.eql(u8, a.app, b.app) and std.mem.eql(u8, a.version, b.version) and a.files.len == b.files.len and a.released == b.released;
}

pub fn fuzzVerify(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();

    var key: minisign.KeyPair = undefined;
    minisign.KeyPair.generate(&key, testing.io);
    const keys = [_]minisign.RawPublicKey{key.publicKey()};
    var m: selfupdate.Manifest = undefined;
    const text = try manifestText(S, src, a, &m);
    const sig = try selfupdate.signManifest(a, &key, text, "shop 1.4.0");

    switch (src.index(6)) {
        0 => {
            const got = try selfupdate.verify(a, &keys, text, sig);
            if (!same(got, m) or !std.mem.eql(u8, got.notes, m.notes)) return error.ManifestChanged;
            mark(.accepted);
        },
        1 => {
            const bad = try damage(S, src, a, text);
            if (std.mem.eql(u8, bad, text)) return;
            if (selfupdate.verify(a, &keys, bad, sig)) |_| return error.DamagedTextAccepted else |err| {
                if (err != error.BadSignature) return err;
            }
            mark(.bad_signature);
        },
        2 => {
            // signed, whatever the text is: only the JSON half decides
            const body = if (src.index(2) == 0) canned[src.index(canned.len)] else try damage(S, src, a, text);
            const own = try selfupdate.signManifest(a, &key, body, "c");
            if (selfupdate.verify(a, &keys, body, own)) |got| {
                if (got.format != 1) return error.WrongFormatAccepted;
                mark(.accepted);
            } else |err| switch (err) {
                error.BadManifest => mark(.bad_manifest),
                else => return err,
            }
        },
        3 => {
            // another key's signature
            var other: minisign.KeyPair = undefined;
            minisign.KeyPair.generate(&other, testing.io);
            const foreign = try selfupdate.signManifest(a, &other, text, "shop 1.4.0");
            if (selfupdate.verify(a, &keys, text, foreign)) |_| return error.ForeignKeyAccepted else |err| {
                if (err != error.BadSignature) return err;
            }
            mark(.bad_signature);
        },
        4 => {
            // the signature file damaged: refused, or still the same manifest
            const bad = try damage(S, src, a, sig);
            if (selfupdate.verify(a, &keys, text, bad)) |got| {
                if (!same(got, m)) return error.ManifestChanged;
                mark(.accepted);
            } else |err| {
                if (err != error.BadSignature) return err;
                mark(.bad_signature);
            }
        },
        else => {
            // no key at all, or a signature that is not one
            const none: []const minisign.RawPublicKey = if (src.index(2) == 0) &.{} else &keys;
            const junk = if (none.len == 0) sig else canned[src.index(canned.len)];
            if (selfupdate.verify(a, none, text, junk)) |_| return error.UnsignedAccepted else |err| {
                if (err != error.BadSignature) return err;
            }
            mark(.bad_signature);
        },
    }
}

fn fuzzVerifySmith(_: void, smith: *testing.Smith) !void {
    try fuzzVerify(testing.Smith, smith, testing.allocator);
}

test "fuzz: verify over signed and damaged manifests" {
    try testing.fuzz({}, fuzzVerifySmith, .{});
}

test "fuzz driver: SELFUPDATE_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzVerify, .{ .prefix = "SELFUPDATE_FUZZ", .name = "selfupdate-verify" } }});
}

test "fuzz harness: 2000 seeds reach every label" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzVerify(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 2000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
