// SPDX-License-Identifier: MIT

//! Replays `testdata/sdk_base.jsonl`: the same `/sync` responses fed to
//! matrix-sdk-base 0.20.0 (`tools/sdk-base`) and to `Rooms`, room by room. Each
//! line is `{"case": {id, own, syncs}, "sdk": {id, rooms}}`.
//!
//! Every difference is either listed in `differences` with the reason or fails,
//! and a listed one that no longer shows fails too. Who is right was decided
//! from specification v1.19 ("Calculating the display name for a user / for a
//! room"); SPEC.md § "Compared with matrix-sdk-base" has the reasons in prose.

const std = @import("std");
const matrix_json = @import("matrix-json");
const sync = @import("sync.zig");
const rooms = @import("rooms.zig");

const testing = std.testing;
const Value = std.json.Value;

fn str(v: ?Value) ?[]const u8 {
    const x = v orelse return null;
    return switch (x) {
        .string => |s| s,
        else => null,
    };
}

fn int(v: Value) u64 {
    return @intCast(v.integer);
}

fn optEql(a: ?[]const u8, b: ?[]const u8) bool {
    if (a == null or b == null) return a == null and b == null;
    return std.mem.eql(u8, a.?, b.?);
}

const reason = struct {
    const hero_names = "heroes are named with disambiguated names (spec: \"disambiguating them if required\"); the SDK uses the plain display name";
    const folding = "ours also folds case, white space and invisible characters; the spec compares the text, the SDK folds case only";
    const left = "the spec: unique among members who joined or are invited; a member who left with a name a present member has is not unique, the SDK says unique";
    const at = "a name with an @ in it always gets the user ID: it can pass for one (beyond the spec; the SDK does not)";
    const lookalike = "the SDK finds look-alike letters of other scripts (decancer); ours does not, it would need that table (backlog)";
    const encryption = "an m.room.encryption without an algorithm: ours is encrypted (a room never goes back to clear), the SDK ignores the event";
    const order = "heroes stay in the server's order; the SDK sorts them by name";
    const user_id = "a member without a display name shows as the user ID (spec step 2); the SDK shows the localpart";
    const invite = "joining drops what the invitation said, the response of the join is the whole state; the SDK keeps the invited room's name";
    const trim = "the name as the room gave it (spec: use the name given by that field); the SDK trims it";
    const alias = "the alias as given, with # and server (spec); the SDK shows the part between # and :";
    const counts = "a count the server leaves out of a response stays; the SDK sets it to 0";
};

const Known = struct { id: []const u8, aspect: []const u8, why: []const u8 };

/// Every way `Rooms` and matrix-sdk-base 0.20.0 differ on these cases.
const differences = [_]Known{
    .{ .id = "alias-only", .aspect = "display-text", .why = reason.alias },
    .{ .id = "ambiguous-case", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-invisible", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-same", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-three", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-with-invited", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-with-self", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-space", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-space", .aspect = "ambiguous", .why = reason.folding },
    .{ .id = "name-padded-member", .aspect = "ambiguous", .why = reason.folding },
    .{ .id = "name-padded-member", .aspect = "display-text", .why = reason.hero_names },
    .{ .id = "ambiguous-with-left", .aspect = "ambiguous", .why = reason.left },
    .{ .id = "name-with-at", .aspect = "ambiguous", .why = reason.at },
    .{ .id = "name-with-at", .aspect = "display-text", .why = reason.at },
    .{ .id = "name-lookalike", .aspect = "ambiguous", .why = reason.lookalike },
    .{ .id = "encrypted-unnamed-algorithm", .aspect = "encrypted", .why = reason.encryption },
    .{ .id = "heroes-unsorted", .aspect = "display-text", .why = reason.order },
    .{ .id = "hero-without-name", .aspect = "display-text", .why = reason.user_id },
    .{ .id = "name-none", .aspect = "display-text", .why = reason.user_id },
    .{ .id = "invited-then-joined", .aspect = "name", .why = reason.invite },
    .{ .id = "invited-then-joined", .aspect = "display-kind", .why = reason.invite },
    .{ .id = "invited-then-joined", .aspect = "display-text", .why = reason.invite },
    .{ .id = "name-padded", .aspect = "display-text", .why = reason.trim },
    .{ .id = "unread-partial", .aspect = "highlights", .why = reason.counts },
};

const Diff = struct { id: []const u8, aspect: []const u8, ours: []const u8, sdk: []const u8 };

const Run = struct {
    arena: std.mem.Allocator,
    id: []const u8 = "",
    diffs: std.ArrayList(Diff) = .empty,

    fn diff(r: *Run, aspect: []const u8, comptime fmt: []const u8, ours: anytype, sdk: anytype) !void {
        try r.diffs.append(r.arena, .{
            .id = r.id,
            .aspect = aspect,
            .ours = try std.fmt.allocPrint(r.arena, fmt, ours),
            .sdk = try std.fmt.allocPrint(r.arena, fmt, sdk),
        });
    }
};

fn compareRoom(run: *Run, own: []const u8, ours: *const rooms.Room, sdk: Value) !void {
    const o = sdk.object;
    const state = str(o.get("state")).?;
    const our_state: []const u8 = switch (ours.membership) {
        .joined => "Joined",
        .invited => "Invited",
        .knocked => "Knocked",
        .left => "Left",
    };
    if (!std.mem.eql(u8, state, our_state)) try run.diff("state", "{s}", .{our_state}, .{state});
    if (!optEql(ours.name, str(o.get("name")))) try run.diff("name", "{?s}", .{ours.name}, .{str(o.get("name"))});
    if (!optEql(ours.canonical_alias, str(o.get("alias")))) try run.diff("alias", "{?s}", .{ours.canonical_alias}, .{str(o.get("alias"))});
    const encrypted = o.get("encrypted").?.bool;
    if ((ours.encryption != null) != encrypted) try run.diff("encrypted", "{}", .{ours.encryption != null}, .{encrypted});
    if (ours.joined_count) |n| if (n != int(o.get("joined").?)) try run.diff("joined", "{d}", .{n}, .{int(o.get("joined").?)});
    if (ours.invited_count) |n| if (n != int(o.get("invited").?)) try run.diff("invited", "{d}", .{n}, .{int(o.get("invited").?)});
    if (ours.highlights != int(o.get("highlights").?)) try run.diff("highlights", "{d}", .{ours.highlights}, .{int(o.get("highlights").?)});
    if (ours.notifications != int(o.get("notifications").?)) try run.diff("notifications", "{d}", .{ours.notifications}, .{int(o.get("notifications").?)});

    // Members.
    const members = o.get("members").?.array.items;
    var seen: usize = 0;
    for (members) |m| {
        const user = str(m.object.get("user")).?;
        const mine = ours.members.get(user) orelse {
            try run.diff("member-missing", "{s}", .{"-"}, .{user});
            continue;
        };
        seen += 1;
        if (!std.mem.eql(u8, @tagName(mine.membership), str(m.object.get("membership")).?)) try run.diff("membership", "{s}: {s}", .{ user, @tagName(mine.membership) }, .{ user, str(m.object.get("membership")).? });
        if (!optEql(mine.display_name, str(m.object.get("display_name")))) try run.diff("member-name", "{s}: {?s}", .{ user, mine.display_name }, .{ user, str(m.object.get("display_name")) });
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try ours.writeMemberName(&w, user);
        const ambiguous = std.mem.endsWith(u8, w.buffered(), ")");
        if (ambiguous != m.object.get("ambiguous").?.bool) try run.diff("ambiguous", "{s}: {}", .{ user, ambiguous }, .{ user, m.object.get("ambiguous").?.bool });
    }
    if (ours.members.count() != seen) try run.diff("member-extra", "{d}", .{ours.members.count()}, .{seen});

    // The name to show. The SDK's wording differs (", and 3 others", "7 people",
    // each count including the user), so ours is put in its words from the parts.
    const dn = o.get("display_name").?.object;
    const text = str(dn.get("text")).?;
    const kind = str(dn.get("kind")).?;
    var nb: [5][]const u8 = undefined;
    const naming = ours.naming(own, &nb);
    var out: std.Io.Writer.Allocating = .init(run.arena);
    const our_kind: []const u8 = switch (naming) {
        .given => |t| blk: {
            try out.writer.writeAll(t);
            break :blk if (std.mem.eql(u8, kind, "aliased")) "aliased" else "named";
        },
        .members, .empty => |p| blk: {
            for (p.heroes, 0..) |h, i| {
                if (i != 0) try out.writer.writeAll(", ");
                try ours.writeMemberName(&out.writer, h);
            }
            const empty = naming == .empty;
            if (!empty and p.others != 0) {
                if (p.heroes.len != 0) try out.writer.writeAll(", and ");
                try out.writer.print("{d} {s}", .{ p.others + 1, if (p.heroes.len == 0) "people" else "others" });
            }
            break :blk if (!empty) "calculated" else if (p.heroes.len == 0) "empty" else "empty_was";
        },
    };
    if (!std.mem.eql(u8, kind, our_kind)) try run.diff("display-kind", "{s}", .{our_kind}, .{kind});
    if (!std.mem.eql(u8, text, out.written())) try run.diff("display-text", "{s}", .{out.written()}, .{text});
}

test "the same responses through matrix-sdk-base and Rooms" {
    var arena_state: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    var run: Run = .{ .arena = arena };
    var lines = std.mem.tokenizeScalar(u8, @embedFile("testdata/sdk_base.jsonl"), '\n');
    var n: usize = 0;
    while (lines.next()) |line| : (n += 1) {
        const v = try matrix_json.parse(arena, line, .{});
        const case = v.object.get("case").?.object;
        run.id = str(case.get("id")).?;
        const own = str(case.get("own")).?;
        var s: rooms.Rooms = try .init(testing.allocator, own);
        defer s.deinit();
        for (case.get("syncs").?.array.items) |response| {
            const parsed = try sync.parse(arena, response);
            try testing.expectEqual(0, parsed.skipped);
            try s.apply(parsed);
        }
        const sdk = v.object.get("sdk").?.object.get("rooms").?.array.items;
        if (s.map.count() != sdk.len) try run.diff("room-count", "{d}", .{s.map.count()}, .{sdk.len});
        for (sdk) |room| {
            const id = str(room.object.get("id")).?;
            const ours = s.get(id) orelse {
                try run.diff("room-missing", "{s}", .{"-"}, .{id});
                continue;
            };
            try compareRoom(&run, own, ours, room);
        }
    }
    try testing.expect(n >= 50);
    var used: [differences.len]bool = @splat(false);
    var unexplained: usize = 0;
    for (run.diffs.items) |d| {
        const at = for (differences, 0..) |k, i| {
            if (std.mem.eql(u8, k.id, d.id) and std.mem.eql(u8, k.aspect, d.aspect)) break i;
        } else {
            std.debug.print("DIFF {s} {s}: ours={s} sdk={s}\n", .{ d.id, d.aspect, d.ours, d.sdk });
            unexplained += 1;
            continue;
        };
        used[at] = true;
    }
    for (used, differences) |u, k| if (!u) {
        std.debug.print("no longer differs: {s} {s}\n", .{ k.id, k.aspect });
        unexplained += 1;
    };
    try testing.expectEqual(0, unexplained);
}
