// SPDX-License-Identifier: MIT

//! Differential test against ruma 0.21 (`tools/ruma/`): every line of
//! `testdata/ruma.jsonl` is `["kind","input",what ruma makes of it, or null]`.
//! Both sides must agree on acceptance and on the result. Kinds starting with
//! `x-` are the documented departures (SPEC, "Departures from ruma"): there the
//! two sides must differ in exactly the stated direction.

const std = @import("std");
const canonical = @import("canonical.zig");
const signing = @import("signing.zig");
const ids = @import("ids.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Ed25519 = std.crypto.sign.Ed25519;

const Kind = enum {
    canon,
    @"x-canon",
    @"signed-bytes",
    sign,
    server,
    @"x-server",
    user,
    alias,
    room,
    @"x-room",
    event,
    @"x-event",
    mxc,
    @"x-mxc",
};

const Signer = struct {
    pair: Ed25519.KeyPair,

    pub fn sign(s: *const Signer, message: []const u8, out: *[64]u8) void {
        out.* = (s.pair.sign(message, null) catch unreachable).toBytes();
    }
};

fn canonicalOf(a: Allocator, input: []const u8) ![]const u8 {
    // serde_json keeps the last of two equal keys; the module's default refuses them.
    const value = try canonical.parse(a, input, .{ .duplicate_keys = .last });
    return canonical.toOwnedSlice(a, value, .{});
}

fn ours(a: Allocator, kind: Kind, input: []const u8, signer: *const Signer) ![]const u8 {
    switch (kind) {
        .canon, .@"x-canon" => return canonicalOf(a, input),
        .@"signed-bytes" => return signing.signedBytes(a, try canonical.parse(a, input, .{ .duplicate_keys = .last })),
        .sign => {
            var value = try canonical.parse(a, input, .{ .duplicate_keys = .last });
            try signing.sign(a, &value, "domain", "ed25519:1", signer);
            // `testing.allocator` inside: verify must free its own scratch.
            try signing.verify(testing.allocator, value, "domain", "ed25519:1", &signer.pair.public_key.toBytes());
            return canonical.toOwnedSlice(a, value, .{});
        },
        .server, .@"x-server" => {
            const s = try ids.ServerName.parse(input);
            return if (s.port) |port| a.print("{s}|{d}", .{ s.host, port }) else a.print("{s}|", .{s.host});
        },
        .user => {
            const id = try ids.UserId.parse(input);
            return a.print("{s}|{s}|{}", .{ id.localpart, id.server, id.isConforming() });
        },
        .alias => {
            const id = try ids.RoomAlias.parse(input);
            return a.print("{s}|{s}", .{ id.localpart, id.server });
        },
        .room, .@"x-room" => return (try ids.RoomId.parse(input)).raw,
        .event, .@"x-event" => return (try ids.EventId.parse(input)).raw,
        .mxc, .@"x-mxc" => {
            const uri = try ids.MxcUri.parse(input);
            return a.print("{s}|{s}", .{ uri.server, uri.media_id });
        },
    }
}

test "ruma agrees on every case, except in the documented departures" {
    var seed: [32]u8 = undefined;
    _ = try std.fmt.hexToBytes(&seed, "6090c103d5e7af6b15a970fd563ed75549e6159719ae5c3c31dee4316fb75c0d");
    const signer: Signer = .{ .pair = try .generateDeterministic(seed) };

    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var seen: std.EnumArray(Kind, usize) = .initFill(0);
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/ruma.jsonl"), '\n');
    var bad: usize = 0;
    while (lines.next()) |line| {
        defer _ = arena.reset(.retain_capacity);
        const case = (try std.json.parseFromSliceLeaky(std.json.Value, a, line, .{})).array.items;
        const kind = std.meta.stringToEnum(Kind, case[0].string) orelse return error.UnknownKind;
        const input = case[1].string;
        const theirs: ?[]const u8 = if (case[2] == .string) case[2].string else null;
        seen.getPtr(kind).* += 1;

        const got: ?[]const u8 = ours(a, kind, input, &signer) catch |err| switch (err) {
            error.OutOfMemory => return err,
            else => null,
        };
        const agree = if (theirs) |t| got != null and std.mem.eql(u8, t, got.?) else got == null;
        const expected = switch (kind) {
            // We accept an integer whatever its spelling, as the specification's
            // last canonical JSON example requires; ruma refuses any float token.
            .@"x-canon" => theirs == null and got != null,
            // ruma is laxer than the grammar.
            .@"x-server", .@"x-room", .@"x-event", .@"x-mxc" => theirs != null and got == null,
            else => agree,
        };
        if (!expected) {
            std.debug.print("{t}\n input  {s}\n ruma   {?s}\n ours   {?s}\n", .{ kind, input, theirs, got });
            bad += 1;
        }
    }
    if (bad != 0) return error.DisagreesWithRuma;
    for (std.enums.values(Kind)) |kind| try testing.expect(seen.get(kind) != 0);
}
