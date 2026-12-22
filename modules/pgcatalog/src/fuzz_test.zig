// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses for pgcatalog's pure helpers
//! (`PGCATALOG_FUZZ=<runs>[,<seed>]`, testkit's driver). Functions that need
//! a live PostgreSQL (`describe`, `listTables`, `textRules`, ...) are not
//! here: their oracle is `tools/interop.zig`.
//!
//! `pgcatalog-typmod`: `typmodOf` against PostgreSQL's own encodings of
//! `atttypmod` (typmod.c / numeric.c / timestamp.c / varbit.c): a value
//! encoded from (precision, scale) / length / fractional digits decodes back,
//! a negative typmod and a type whose modifier means nothing give none, and
//! for any `i32` the result agrees with the arithmetic rule written here
//! (varchar: n + 4; numeric: ((p << 16) | (s & 0x7ff)) + 4 with an 11-bit
//! signed scale; interval: low 16 bits, 0xFFFF = only a range).
//! `pgcatalog-names`: `Name.parse` splits at the first dot and loses no
//! byte; `isSerialDefault` is "starts with `nextval(`".
//! `pgcatalog-sort`: `sortByReferences` on random foreign-key graphs (up to 9
//! tables, self references, keys to tables outside the input, double keys, two
//! schemas): the order holds every table once; every key that is not reported
//! goes from a parent to a child in it; the reported keys are all the keys of the
//! tables on a cycle (SQLAlchemy's rule; the tables that reach each other by a
//! reachability matrix written here), and without them the graph is acyclic; the
//! order is SQLAlchemy's level by level, by name within a level (written here
//! again); a shuffled input gives the same answer by name.
//! (The constraint-row grouping harness is in `root.zig`, next to the
//! private builder it drives.)

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const root = @import("root.zig");
const Table = root.Table;
pub const fuzz_driver = testkit.fuzz.driver;

/// Reach counters for one harness's labels.
pub fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        pub fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        pub fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

const TypmodMark = Marker(enum { encoded_numeric, encoded_length, encoded_interval, encoded_time, negative, unknown_type, random_typmod, numeric_negative_scale, interval_range_only });
const SortMark = Marker(enum { empty, cycle, self_ref, outside_ref, double_key, two_schemas, ordered_edge, shuffled });
const NameMark = Marker(enum { dotted, plain, empty_part, serial_prefix, serial_other, serial_null });

const names_with_length = [_][]const u8{ "varchar", "bpchar", "_varchar", "_bpchar" };
const names_numeric = [_][]const u8{ "numeric", "_numeric" };
const names_bits = [_][]const u8{ "bit", "varbit" };
const names_time = [_][]const u8{ "timestamp", "timestamptz", "time", "timetz" };
const names_none = [_][]const u8{ "text", "int4", "int8", "bool", "date", "uuid", "jsonb", "_text", "money", "" };

fn i32Of(v: i64) i32 {
    return @intCast(v);
}

/// What PostgreSQL's decoding says, written as plain arithmetic.
fn refTypmod(type_name: []const u8, typmod: i32) root.Typmod {
    if (typmod < 0) return .{};
    const t: i64 = typmod;
    for (names_with_length) |n| if (std.mem.eql(u8, n, type_name))
        return if (t >= 4) .{ .max_len = @intCast(t - 4) } else .{};
    for (names_numeric) |n| if (std.mem.eql(u8, n, type_name)) {
        if (t < 4) return .{};
        const v = t - 4;
        const p = @mod(@divFloor(v, 65536), 65536);
        const low = @mod(v, 2048);
        const s = if (low >= 1024) low - 2048 else low;
        return .{ .precision = @intCast(p), .scale = @intCast(s) };
    };
    for (names_bits) |n| if (std.mem.eql(u8, n, type_name)) return .{ .max_len = @intCast(t) };
    for (names_time) |n| if (std.mem.eql(u8, n, type_name)) return .{ .precision = @intCast(t) };
    if (std.mem.eql(u8, type_name, "interval")) {
        const low = @mod(t, 65536);
        return if (low == 0xffff) .{} else .{ .precision = @intCast(low) };
    }
    return .{};
}

pub fn fuzzTypmod(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // the type name: first draw is raw bytes (a corpus entry is a type name)
    var raw: [16]u8 = undefined;
    const raw_len = src.slice(&raw);
    const all_names = names_with_length ++ names_numeric ++ names_bits ++ names_time ++ names_none ++ [_][]const u8{"interval"};
    const type_name: []const u8 = if (src.index(4) == 0) raw[0..raw_len] else all_names[src.index(all_names.len)];

    switch (src.index(5)) {
        0 => {
            // numeric(p, s) as the server encodes it
            const p: u32 = src.valueRangeAtMost(u32, 1, 1000);
            const s: i32 = src.valueRangeAtMost(i32, -1000, 1000);
            const typmod = i32Of(((@as(i64, p) << 16) | (@as(i64, s) & 0x7ff)) + 4);
            const got = root.typmodOf(if (src.value(bool)) "numeric" else "_numeric", typmod);
            if (got.precision != p or got.scale != s or got.max_len != null) return error.NumericDecode;
            TypmodMark.mark(.encoded_numeric);
            if (s < 0) TypmodMark.mark(.numeric_negative_scale);
        },
        1 => {
            // varchar(n), char(n), bit(n)
            const n: u32 = src.valueRangeAtMost(u32, 1, 10485760);
            const a = root.typmodOf(names_with_length[src.index(names_with_length.len)], i32Of(@as(i64, n) + 4));
            if (a.max_len != n or a.precision != null or a.scale != null) return error.LengthDecode;
            const b = root.typmodOf(names_bits[src.index(names_bits.len)], @intCast(n));
            if (b.max_len != n or b.precision != null) return error.BitDecode;
            TypmodMark.mark(.encoded_length);
        },
        2 => {
            // interval [fields] (p): the field mask in the high bits
            const mask: u32 = src.valueRangeAtMost(u32, 0, 0x7fff);
            const range_only = src.index(3) == 0;
            const p: u32 = if (range_only) 0xffff else src.valueRangeAtMost(u32, 0, 6);
            const got = root.typmodOf("interval", @intCast((mask << 16) | p));
            if (range_only) {
                if (got.precision != null) return error.IntervalRangeGivesPrecision;
                TypmodMark.mark(.interval_range_only);
            } else if (got.precision != p) return error.IntervalDecode;
            TypmodMark.mark(.encoded_interval);
        },
        3 => {
            const p = src.valueRangeAtMost(u32, 0, 6);
            const got = root.typmodOf(names_time[src.index(names_time.len)], @intCast(p));
            if (got.precision != p or got.max_len != null) return error.TimeDecode;
            TypmodMark.mark(.encoded_time);
        },
        else => {
            const typmod: i32 = switch (src.index(4)) {
                0 => -1 - @as(i32, src.valueRangeAtMost(u16, 0, 5000)),
                1 => src.valueRangeAtMost(i32, 0, 70),
                else => src.value(i32),
            };
            const got = root.typmodOf(type_name, typmod);
            const want = refTypmod(type_name, typmod);
            if (!std.meta.eql(got, want)) return error.TypmodDisagrees;
            if (typmod < 0) {
                if (!std.meta.eql(got, root.Typmod{})) return error.NegativeTypmodGivesValue;
                TypmodMark.mark(.negative);
            } else TypmodMark.mark(.random_typmod);
            for (names_none) |n| if (std.mem.eql(u8, n, type_name)) {
                if (!std.meta.eql(got, root.Typmod{})) return error.UnknownTypeGivesValue;
                TypmodMark.mark(.unknown_type);
            };
        },
    }
}

pub fn fuzzNames(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var raw: [32]u8 = undefined;
    const raw_len = src.slice(&raw);
    var text_buf: [48]u8 = undefined;
    var text: []const u8 = raw[0..raw_len];
    if (src.index(3) == 0) {
        // dots and a few letters, so dotted names are common
        for (raw[0..raw_len], 0..) |c, i| text_buf[i] = ".ab_\"x."[c % 7];
        text = text_buf[0..raw_len];
    }
    const nm = root.Name.parse(text);
    if (std.mem.findScalar(u8, text, '.')) |dot| {
        const schema = nm.schema orelse return error.DottedNameWithoutSchema;
        if (std.mem.findScalar(u8, schema, '.') != null) return error.SchemaHasDot;
        if (schema.len + 1 + nm.name.len != text.len or !std.mem.eql(u8, schema, text[0..dot]) or !std.mem.eql(u8, nm.name, text[dot + 1 ..]))
            return error.NameLosesBytes;
        NameMark.mark(.dotted);
        if (schema.len == 0 or nm.name.len == 0) NameMark.mark(.empty_part);
    } else {
        if (nm.schema != null or !std.mem.eql(u8, nm.name, text)) return error.PlainNameChanged;
        NameMark.mark(.plain);
    }

    // isSerialDefault: exactly "starts with nextval("
    const prefix = "nextval(";
    var buf: [48]u8 = undefined;
    const choice = src.value(u64) % 4;
    const expr: ?[]const u8 = switch (choice) {
        0 => null,
        1 => blk: {
            @memcpy(buf[0..prefix.len], prefix);
            @memcpy(buf[prefix.len..][0..raw_len], raw[0..raw_len]);
            break :blk buf[0 .. prefix.len + raw_len];
        },
        2 => blk: {
            // the prefix with one bit flipped, or cut short
            @memcpy(buf[0..prefix.len], prefix);
            if (src.value(bool)) break :blk buf[0..src.index(prefix.len)];
            buf[src.index(prefix.len)] ^= @as(u8, 1) << @as(u3, @intCast(src.index(7)));
            break :blk buf[0..prefix.len];
        },
        else => raw[0..raw_len],
    };
    const want = if (expr) |e| e.len >= prefix.len and std.mem.eql(u8, e[0..prefix.len], prefix) else false;
    if (root.isSerialDefault(expr) != want) return error.SerialDefaultDisagrees;
    if (expr == null) NameMark.mark(.serial_null) else if (want) NameMark.mark(.serial_prefix) else NameMark.mark(.serial_other);
}

const max_tables = 9;
const max_keys = 3;

pub fn fuzzSort(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    // Full-range `value(u64)` reduced by hand, not a ranged draw (check-fuzz-reach R1).
    const n: usize = @intCast(src.value(u64) % (max_tables + 1));
    // key j of table i points to table `to[i][j]`; `n` is a table that is not in the input
    var to: [max_tables][max_keys]usize = undefined;
    var nkeys: [max_tables]usize = @splat(0);
    var schema_b: [max_tables]bool = undefined;
    var any_b = false;
    var any_a = false;
    for (0..n) |i| {
        schema_b[i] = src.index(4) == 0;
        if (schema_b[i]) any_b = true else any_a = true;
        nkeys[i] = src.index(max_keys + 1);
        for (0..nkeys[i]) |j| {
            const t = src.index(n + 1);
            to[i][j] = t;
            if (t == i) SortMark.mark(.self_ref);
            if (t == n) SortMark.mark(.outside_ref);
            if (j > 0 and to[i][j - 1] == t) SortMark.mark(.double_key);
        }
    }
    if (n == 0) SortMark.mark(.empty);
    if (any_a and any_b) SortMark.mark(.two_schemas);

    const tables = try arena.alloc(Table, n);
    for (tables, 0..) |*t, i| {
        const cons = try arena.alloc(root.Constraint, nkeys[i]);
        for (cons, 0..) |*c, j| {
            const target = to[i][j];
            c.* = .{
                .name = try arena.print("fk{d}", .{j}),
                .kind = .foreign_key,
                .columns = &.{},
                .references = .{
                    .schema = if (target < n and schema_b[target]) "b" else "a",
                    .table = if (target == n) "outside" else try arena.print("t{d}", .{target}),
                    .columns = &.{},
                    .on_update = .no_action,
                    .on_delete = .no_action,
                },
                .definition = "",
                .deferrable = false,
                .initially_deferred = false,
                .validated = true,
            };
        }
        t.* = .{ .schema = if (schema_b[i]) "b" else "a", .name = try arena.print("t{d}", .{i}), .kind = .table, .comment = null, .columns = &.{}, .constraints = cons };
    }

    const got = try root.sortByReferences(arena, tables);

    // the order holds every table once
    if (got.order.len != n) return error.OrderLength;
    var pos: [max_tables]usize = undefined;
    var seen: [max_tables]bool = @splat(false);
    for (got.order, 0..) |t, p| {
        if (t >= n or seen[t]) return error.OrderNotAPermutation;
        seen[t] = true;
        pos[t] = p;
    }

    // reachability by repeated relaxation, from the keys between two different tables of the input
    var reach: [max_tables][max_tables]bool = @splat(@splat(false));
    for (0..n) |i| for (0..nkeys[i]) |j| {
        const t = to[i][j];
        if (t < n and t != i) reach[t][i] = true; // parent -> child
    };
    for (0..n) |k| for (0..n) |a| for (0..n) |b| {
        if (reach[a][k] and reach[k][b]) reach[a][b] = true;
    };

    // reported keys: every key of every table that lies on a cycle (SQLAlchemy's rule), and no other
    var on_cycle: [max_tables]bool = @splat(false);
    for (0..n) |i| for (0..n) |t| {
        if (t != i and reach[t][i] and reach[i][t]) on_cycle[i] = true;
    };
    var want_reported: usize = 0;
    for (0..n) |i| {
        if (on_cycle[i]) want_reported += nkeys[i];
        for (0..nkeys[i]) |j| {
            const t = to[i][j];
            if (t >= n or t == i or on_cycle[i]) continue;
            // a key that is left: parent before child
            if (pos[t] >= pos[i]) return error.ParentAfterChild;
            SortMark.mark(.ordered_edge);
        }
    }
    if (got.cyclic.len != want_reported) return error.ReportedCount;
    var prev: ?root.KeyAt = null;
    for (got.cyclic) |k| {
        if (k.table >= n or k.constraint >= nkeys[k.table] or !on_cycle[k.table]) return error.ReportedKeyNotOnACycle;
        if (prev) |q| if (q.table > k.table or (q.table == k.table and q.constraint >= k.constraint)) return error.ReportedNotSorted;
        prev = k;
    }
    if (want_reported > 0) SortMark.mark(.cycle);

    // without the reported keys no cycle is left: a table with no unplaced parent always exists
    var gone: [max_tables]bool = @splat(false);
    for (0..n) |_| {
        var found: ?usize = null;
        for (0..n) |c| {
            if (gone[c]) continue;
            var free = true;
            if (!on_cycle[c]) for (0..nkeys[c]) |j| {
                if (to[c][j] < n and to[c][j] != c and !gone[to[c][j]]) free = false;
            };
            if (free) {
                found = c;
                break;
            }
        }
        const c = found orelse return error.CycleLeft;
        gone[c] = true;
    }

    // the order is SQLAlchemy's levels: all the tables whose kept parents are placed, together, by (schema, name)
    var placed: [max_tables]bool = @splat(false);
    var at: usize = 0;
    while (at < n) {
        var level: [max_tables]usize = undefined;
        var count: usize = 0;
        for (0..n) |c| {
            if (placed[c]) continue;
            var ready = true;
            if (!on_cycle[c]) for (0..nkeys[c]) |j| {
                const t = to[c][j];
                if (t < n and t != c and !placed[t]) ready = false;
            };
            if (ready) {
                level[count] = c;
                count += 1;
            }
        }
        if (count == 0) return error.NoReadyTable;
        std.mem.sort(usize, level[0..count], tables, nameLess);
        for (level[0..count]) |c| {
            if (got.order[at] != c) return error.NotTheLevelOrder;
            at += 1;
        }
        for (level[0..count]) |c| placed[c] = true;
    }

    // equal input gives equal output, and a shuffled input the same answer by name
    const again = try root.sortByReferences(arena, tables);
    if (!std.mem.eql(usize, again.order, got.order) or again.cyclic.len != got.cyclic.len) return error.NotDeterministic;
    const perm = try arena.alloc(usize, n); // perm[k] = the original index at shuffled place k
    for (perm, 0..) |*p, i| p.* = i;
    var k = n;
    while (k > 1) : (k -= 1) std.mem.swap(usize, &perm[k - 1], &perm[src.index(k)]);
    const shuffled = try arena.alloc(Table, n);
    for (shuffled, perm) |*t, o| t.* = tables[o];
    const sh = try root.sortByReferences(arena, shuffled);
    for (sh.order, got.order) |a, b| {
        if (!std.mem.eql(u8, shuffled[a].name, tables[b].name) or !std.mem.eql(u8, shuffled[a].schema, tables[b].schema)) return error.ShuffleChangesOrder;
    }
    if (sh.cyclic.len != got.cyclic.len) return error.ShuffleChangesReported;
    for (sh.cyclic) |c| {
        var hit = false;
        for (got.cyclic) |g| {
            if (c.constraint == g.constraint and std.mem.eql(u8, shuffled[c.table].name, tables[g.table].name)) hit = true;
        }
        if (!hit) return error.ShuffleChangesReportedKeys;
    }
    if (n > 1) SortMark.mark(.shuffled);
}

fn nameLess(tables: []const Table, a: usize, b: usize) bool {
    const x = tables[a];
    const y = tables[b];
    return switch (std.mem.order(u8, x.schema, y.schema)) {
        .lt => true,
        .gt => false,
        .eq => std.mem.order(u8, x.name, y.name) == .lt,
    };
}

fn fuzzSortSmith(_: void, smith: *testing.Smith) !void {
    try fuzzSort(testing.Smith, smith, testing.allocator);
}

fn fuzzTypmodSmith(_: void, smith: *testing.Smith) !void {
    try fuzzTypmod(testing.Smith, smith, testing.allocator);
}
fn fuzzNamesSmith(_: void, smith: *testing.Smith) !void {
    try fuzzNames(testing.Smith, smith, testing.allocator);
}

test "fuzz: type modifiers decode as the server encodes them" {
    try testing.fuzz({}, fuzzTypmodSmith, .{});
}

test "fuzz: names split at the first dot, serial defaults are the nextval prefix" {
    try testing.fuzz({}, fuzzNamesSmith, .{});
}

test "fuzz: tables in foreign-key order" {
    try testing.fuzz({}, fuzzSortSmith, .{});
}

test "fuzz driver: PGCATALOG_FUZZ (pure helpers)" {
    try fuzz_driver.runAll(.{
        .{ fuzzTypmod, .{ .prefix = "PGCATALOG_FUZZ", .name = "pgcatalog-typmod" } },
        .{ fuzzNames, .{ .prefix = "PGCATALOG_FUZZ", .name = "pgcatalog-names" } },
        .{ fuzzSort, .{ .prefix = "PGCATALOG_FUZZ", .name = "pgcatalog-sort" } },
    });
}

test "fuzz harness: typmod, 500 seeds, reaches every label" {
    try TypmodMark.reach(fuzzTypmod, "pgcatalog-typmod", 500);
}

test "fuzz harness: names, 500 seeds, reaches every label" {
    try NameMark.reach(fuzzNames, "pgcatalog-names", 500);
}

test "fuzz harness: sort, 500 seeds, reaches every label" {
    try SortMark.reach(fuzzSort, "pgcatalog-sort", 500);
}
