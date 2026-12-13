// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for matrix-client: `MATRIX_CLIENT_FUZZ=<runs>[,<first
//! seed>]` (testkit's driver; `_ONLY` selects a harness).
//!
//!   - `matrix-client-rooms`: random `/sync` responses, checked against a list of
//!     members kept on the side: who is in the room, whose name needs the user
//!     ID, that encryption stays, that a response applied twice is applied once.
//!   - `matrix-client-snapshot`: rooms from random responses written out and read
//!     back equal, then the bytes damaged (checksum right or wrong): refused or
//!     read, and what was read can be written and read again.
//!   - `matrix-client-damaged`: the same text with bytes damaged: refused or
//!     applied, never a trap or a leak. Read as an error answer and a page too.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const matrix_json = @import("matrix-json");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");
const client = @import("client.zig");
const snapshot_test = @import("snapshot_test.zig");

const driver = testkit.fuzz.driver;
const Allocator = std.mem.Allocator;

const me = "@me:e";
const room_id = "!r:e";
const users = [_][]const u8{ me, "@a:e", "@b:e", "@c:e" };
/// Every second one reads like the one before.
const names = [_][]const u8{ "Al", "a l", "Bo", "\\u200bBO", "", "x@y" };
const same = [_]?u8{ 0, 0, 1, 1, null, 2 };
const memberships = [_][]const u8{ "join", "invite", "leave", "ban", "knock" };

const Model = struct {
    membership: [users.len]?usize = @splat(null),
    name: [users.len]usize = @splat(0),
    encrypted: bool = false,
    title: usize = 0,
    in: rooms.Membership = .left,
    known: bool = false,

    fn clear(m: *Model) void {
        m.membership = @splat(null);
        m.title = 0;
    }

    fn present(m: Model, i: usize) bool {
        return if (m.membership[i]) |k| k < 2 else false;
    }
};

const Out = std.ArrayList(u8);

fn event(src: anytype, a: Allocator, out: *Out, m: *Model, preview: bool, counts: bool) !void {
    if (out.items[out.items.len - 1] != '[') try out.append(a, ',');
    switch (src.valueRangeAtMost(u8, 0, 5)) {
        0 => {
            const t = src.index(3);
            try out.print(a, "{{\"type\":\"m.room.name\",\"state_key\":\"\",\"content\":{{\"name\":\"{s}\"}}}}", .{([_][]const u8{ "", "One", "Two" })[t]});
            if (counts) m.title = t;
        },
        1 => {
            try out.appendSlice(a, "{\"type\":\"m.room.encryption\",\"state_key\":\"\",\"content\":{\"algorithm\":\"m\"}}");
            if (counts and !preview) m.encrypted = true;
        },
        2 => try out.appendSlice(a, "{\"type\":\"m.room.message\",\"event_id\":\"$e\",\"content\":{\"body\":\"hi\"}}"),
        else => {
            const u = src.index(users.len);
            const k = src.index(memberships.len);
            const n = src.index(names.len);
            try out.print(a, "{{\"type\":\"m.room.member\",\"state_key\":\"{s}\",\"content\":{{\"membership\":\"{s}\",\"displayname\":\"{s}\"}}}}", .{ users[u], memberships[k], names[n] });
            if (counts) {
                m.membership[u] = k;
                m.name[u] = n;
            }
        },
    }
}

fn events(src: anytype, a: Allocator, out: *Out, m: *Model, preview: bool, counts: bool) !void {
    try out.appendSlice(a, "{\"events\":[");
    for (0..src.index(5)) |_| try event(src, a, out, m, preview, counts);
    try out.appendSlice(a, "]}");
}

fn response(src: anytype, a: Allocator, out: *Out, m: *Model) !void {
    const in: rooms.Membership = switch (src.valueRangeAtMost(u8, 0, 7)) {
        0 => .invited,
        1 => .knocked,
        2 => .left,
        else => .joined,
    };
    const preview = in == .invited or in == .knocked;
    if (preview or m.in == .invited or m.in == .knocked) m.clear();
    m.in = in;
    m.known = true;
    const key: []const u8, const state: []const u8 = switch (in) {
        .invited => .{ "invite", "invite_state" },
        .knocked => .{ "knock", "knock_state" },
        .left => .{ "leave", "state" },
        .joined => .{ "join", "state" },
    };
    try out.print(a, "{{\"next_batch\":\"n\",\"rooms\":{{\"{s}\":{{\"" ++ room_id ++ "\":{{", .{key});
    const after = !preview and src.value(bool);
    try out.print(a, "\"{s}\":", .{if (after) "state_after" else state});
    try events(src, a, out, m, preview, true);
    if (!preview) {
        // With `state_after` the timeline says nothing about the state.
        try out.appendSlice(a, ",\"timeline\":");
        try events(src, a, out, m, false, !after);
        if (after) driver.hit("state-after");
    }
    try out.appendSlice(a, "}}}}");
}

fn check(s: *const rooms.Rooms, m: Model) !void {
    const r = s.get(room_id).?;
    try testing.expectEqual(m.in, r.membership);
    try testing.expectEqual(m.encrypted, r.encryption != null);
    try testing.expectEqualStrings(([_][]const u8{ "", "One", "Two" })[m.title], r.name orelse "");
    var known: usize = 0;
    for (users, 0..) |user, i| {
        const k = m.membership[i] orelse continue;
        known += 1;
        try testing.expectEqualStrings(memberships[k], @tagName(r.members.get(user).?.membership));
        var buf: [64]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try r.writeMemberName(&w, user);
        const id = same[m.name[i]] orelse {
            try testing.expectEqualStrings(user, w.buffered());
            continue;
        };
        var clash = id == 2;
        for (0..users.len) |j| if (j != i and m.present(j) and same[m.name[j]] == id) {
            clash = true;
        };
        try testing.expectEqual(clash, std.mem.endsWith(u8, w.buffered(), ")"));
        if (clash) driver.hit("name-with-id") else driver.hit("name-alone");
    }
    try testing.expectEqual(known, r.members.count());
    var buf: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try r.writeName(&w, me);
    try testing.expect(w.buffered().len != 0);
}

fn fuzzRooms(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var s: rooms.Rooms = try .init(gpa, me);
    defer s.deinit();
    var m: Model = .{};
    for (0..src.valueRangeAtMost(u8, 1, 5)) |_| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var text: Out = .empty;
        try response(src, a, &text, &m);
        const r = try sync.parse(a, try matrix_json.parse(a, text.items, .{}));
        try testing.expectEqual(0, r.skipped);
        try s.apply(r);
        if (src.value(bool)) {
            try s.apply(r);
            driver.hit("twice");
        }
        try check(&s, m);
    }
}

fn fuzzSnapshot(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var s: rooms.Rooms = try .init(gpa, me);
    defer s.deinit();
    var m: Model = .{};
    for (0..src.valueRangeAtMost(u8, 1, 4)) |_| {
        var arena: std.heap.ArenaAllocator = .init(gpa);
        defer arena.deinit();
        const a = arena.allocator();
        var text: Out = .empty;
        try response(src, a, &text, &m);
        try s.apply(try sync.parse(a, try matrix_json.parse(a, text.items, .{})));
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    try s.snapshot(&out.writer);
    var back = try rooms.Rooms.restore(gpa, me, out.written());
    defer back.deinit();
    try snapshot_test.expectSame(&s, &back);
    driver.hit("restored");

    // Damage the body.
    const body = try gpa.dupe(u8, out.written()[0 .. out.written().len - 4]);
    defer gpa.free(body);
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const at = src.index(body.len);
        body[at] = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => 0,
            1 => 0xff,
            2 => body[at] ^ (@as(u8, 1) << @intCast(src.index(8))),
            else => src.value(u8),
        };
    }
    const cut = if (src.value(bool)) body.len else src.index(body.len + 1);
    const checksummed = src.value(bool);
    const bytes = if (checksummed) try snapshot_test.seal(gpa, body[0..cut]) else try gpa.dupe(u8, body[0..cut]);
    defer gpa.free(bytes);
    var damaged = rooms.Rooms.restore(gpa, me, bytes) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {
            if (checksummed) driver.hit("refused-body") else driver.hit("refused-unsealed");
            return;
        },
    };
    defer damaged.deinit();
    driver.hit("accepted-damaged");
    var again: std.Io.Writer.Allocating = .init(gpa);
    defer again.deinit();
    try damaged.snapshot(&again.writer);
    var second = try rooms.Rooms.restore(gpa, me, again.written());
    defer second.deinit();
    try snapshot_test.expectSame(&damaged, &second);
}

fn fuzzDamaged(comptime S: type, src: *S, gpa: Allocator) anyerror!void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var text: Out = .empty;
    var m: Model = .{};
    try response(src, a, &text, &m);
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const c = if (src.value(bool)) "{}[],:\"\\0123456789aejs@!#$ \x00\xff"[src.index(28)] else src.value(u8);
        const at = src.index(text.items.len);
        if (src.value(bool)) text.items[at] = c else _ = text.orderedRemove(at);
    }
    try feed(gpa, text.items);
}

/// Anything the network may bring.
fn feed(gpa: Allocator, text: []const u8) !void {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    _ = try client.Refusal.parse(a, 400, text[0..@min(text.len, 4)], text);
    _ = client.wellKnownBase(a, text) catch {};
    const value = matrix_json.parse(a, text, .{ .duplicate_keys = .last }) catch return driver.hit("no-json");
    _ = sync.parsePage(a, value) catch {};
    const r = sync.parse(a, value) catch return driver.hit("refused");
    if (r.skipped != 0) driver.hit("skipped");
    driver.hit("applied");
    var s: rooms.Rooms = try .init(gpa, me);
    defer s.deinit();
    try s.apply(r);
    for (s.map.values()) |room| {
        var w: std.Io.Writer.Allocating = .init(gpa);
        defer w.deinit();
        try room.writeName(&w.writer, me);
    }
}

const harnesses = .{
    .{ fuzzRooms, "matrix-client-rooms" },
    .{ fuzzSnapshot, "matrix-client-snapshot" },
    .{ fuzzDamaged, "matrix-client-damaged" },
};

test "fuzz driver: MATRIX_CLIENT_FUZZ" {
    inline for (harnesses) |h| try driver.run(h[0], .{ .prefix = "MATRIX_CLIENT_FUZZ", .name = h[1], .scale = 1 });
}

test "fuzz harnesses: the first seeds pass in the suite" {
    inline for (harnesses) |h| for (0..1000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: driver.Rng = .{ .r = prng.random() };
        h[0](driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print(h[1] ++ " seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    };
}

const corpus = [_][]const u8{
    testkit.fuzz.seed("{\"next_batch\":\"n\",\"rooms\":{\"join\":{\"!r:e\":{\"timeline\":{\"events\":[]}}}}}"),
    testkit.fuzz.seed("{\"errcode\":\"M_UNKNOWN_TOKEN\",\"soft_logout\":true}"),
    testkit.fuzz.seed("{\"m.homeserver\":{\"base_url\":\"https://e\"}}"),
};

test "fuzz: raw text as any answer" {
    const Run = struct {
        fn one(_: void, s: *testing.Smith) !void {
            var buf: [300]u8 = undefined;
            try feed(testing.allocator, buf[0..s.slice(&buf)]);
        }
    };
    try testing.fuzz({}, Run.one, .{ .corpus = &corpus });
}
