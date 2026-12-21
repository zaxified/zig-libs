// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness for the SQLSTATE lookups (`PGERRCODE_FUZZ=<runs>[,<seed>]`,
//! testkit's driver; harness name `pgerrcode-lookup`).
//!
//! Input: arbitrary bytes, or a table row with a few characters damaged, cut
//! or extended. Oracles are properties taken from the SPEC and errcodes.txt,
//! not from what the functions print:
//!   - `lookup(x)` is null unless `x` is five characters, and then its entry
//!     carries exactly `x`; for a code the table lists under two names it is
//!     the one with a PL/pgSQL name (the non-alias);
//!   - a code that is in the table is found, a code that is not is not (checked
//!     against a linear scan written here);
//!   - `name` is the entry's name; `classOf(x)` is null or has code ==
//!     `x[0..2]`, and exists for every code of the table;
//!   - `kindOf(x)` is the entry's kind, else by class: `00` success, `01` and
//!     `02` warning, anything else an error;
//!   - `byName(x)` is the first row whose name equals `x` ignoring ASCII case, and
//!     `isTransient(x)` holds exactly for Npgsql's 22 codes (listed again here);
//!   - `inClass(x, g)` holds exactly when `x` has five characters, `g` at
//!     least two, and their first two characters agree.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const root = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum { random_input, table_exact, table_damaged, alias_row, short_input, class_rule_miss, in_class_true, in_class_false, transient_true };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

pub fn fuzzLookup(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    // The first draw is the raw bytes (a corpus entry reaches the lookups).
    var raw: [12]u8 = undefined;
    const raw_len = src.slice(&raw);
    var buf: [12]u8 = undefined;
    var x: []const u8 = raw[0..raw_len];
    const mode = src.index(3);
    if (mode > 0) {
        const row = &root.code.all[src.index(root.code.all.len)];
        @memcpy(buf[0..5], &row.sqlstate);
        var n: usize = 5;
        if (row.alias) mark(.alias_row);
        if (mode == 2) {
            // damage: a few characters, a cut or an extension
            for (0..src.index(3)) |_| buf[src.index(n)] = raw[src.index(raw.len)];
            switch (src.index(3)) {
                0 => n = src.index(6),
                1 => {
                    @memset(buf[5..], 'X');
                    n = 5 + src.index(8);
                },
                else => {},
            }
            mark(.table_damaged);
        } else mark(.table_exact);
        x = buf[0..n];
    } else mark(.random_input);
    if (x.len != 5) mark(.short_input);

    try check(x, src);
}

fn refLookup(x: []const u8) ?*const root.Code {
    if (x.len != 5) return null;
    var alias: ?*const root.Code = null;
    for (&root.code.all) |*c| {
        if (!std.mem.eql(u8, &c.sqlstate, x)) continue;
        if (!c.alias) return c;
        if (alias == null) alias = c;
    }
    return alias;
}

fn check(x: []const u8, src: anytype) !void {
    const got = root.lookup(x);
    if (x.len != 5 and got != null) return error.LookupOfWrongLength;
    if (got) |c| {
        if (!std.mem.eql(u8, &c.sqlstate, x)) return error.LookupReturnedOtherCode;
        // an entry that has a PL/pgSQL name wins over its alias
        if (c.alias) for (root.code.all) |o| {
            if (!o.alias and std.mem.eql(u8, &o.sqlstate, x)) return error.AliasPreferredOverName;
        };
        if (root.classOf(x) == null) return error.CodeWithoutClass;
    }
    const want = refLookup(x);
    if ((got == null) != (want == null)) return error.LookupDisagreesWithScan;
    if (got) |g| if (g != want.?) return error.LookupPickedOtherRow;

    const nm = root.name(x);
    if ((nm == null) != (got == null)) return error.NameNullness;
    if (nm) |s| if (!std.mem.eql(u8, s, got.?.name)) return error.NameIsNotEntryName;

    if (root.classOf(x)) |k| {
        if (x.len < 2 or !std.mem.eql(u8, &k.code, x[0..2])) return error.ClassCodeMismatch;
    } else if (x.len >= 2) {
        // no class in the table: no code of the table starts with it
        for (root.code.all) |c| if (std.mem.eql(u8, c.sqlstate[0..2], x[0..2])) return error.ClassMissingForTableCode;
    }

    const kind = root.kindOf(x);
    if (got) |c| {
        if (kind != c.kind) return error.KindIsNotEntryKind;
    } else {
        const by_class: root.Kind = if (x.len >= 2 and x[0] == '0' and x[1] == '0') .success else if (x.len >= 2 and x[0] == '0' and (x[1] == '1' or x[1] == '2')) .warning else .err;
        if (kind != by_class) return error.KindByClassRule;
        if (by_class != .err) mark(.class_rule_miss);
    }

    // byName: x as a name, and the entry's own name (upper-cased) against a scan
    var first: ?*const root.Code = null;
    for (&root.code.all) |*c| {
        if (c.name.len == x.len and std.ascii.eqlIgnoreCase(c.name, x)) {
            first = c;
            break;
        }
    }
    if (root.byName(x) != first) return error.ByNameDisagreesWithScan;
    if (got) |c| {
        var up: [64]u8 = undefined;
        const n = std.ascii.upperString(&up, c.name);
        const want_row = for (&root.code.all) |*o| {
            if (std.mem.eql(u8, o.name, c.name)) break o;
        } else unreachable;
        if (root.byName(n) != want_row) return error.ByNameOfUpperCase;
    }
    // isTransient: Npgsql's list, written out again here as the oracle
    const npgsql = "40001 40P01 55P03 55006 55000 53000 53100 53200 53300 53400 57P01 57P02 57P03 57P05 58000 58030 08000 08001 08003 08004 08006 08007 ";
    const in_list = x.len == 5 and std.mem.find(u8, npgsql, x) != null and blk: {
        var it = std.mem.tokenizeScalar(u8, npgsql, ' ');
        while (it.next()) |t| if (std.mem.eql(u8, t, x)) break :blk true;
        break :blk false;
    };
    if (root.isTransient(x) != in_list) return error.IsTransientDisagrees;
    if (in_list) mark(.transient_true);

    // inClass against a generic code of the table, a random string, or x itself
    var gbuf: [4]u8 = undefined;
    const gl = src.slice(&gbuf);
    const g: []const u8 = switch (src.index(3)) {
        0 => &root.code.all[src.index(root.code.all.len)].sqlstate,
        1 => gbuf[0..gl],
        else => x,
    };
    const expect = x.len == 5 and g.len >= 2 and g[0] == x[0] and g[1] == x[1];
    if (root.inClass(x, g) != expect) return error.InClassDisagrees;
    if (expect) mark(.in_class_true) else mark(.in_class_false);
}

fn fuzzLookupSmith(_: void, smith: *testing.Smith) !void {
    try fuzzLookup(testing.Smith, smith, testing.allocator);
}

test "fuzz: SQLSTATE lookups agree with a scan of the table and the class rules" {
    try testing.fuzz({}, fuzzLookupSmith, .{});
}

test "fuzz driver: PGERRCODE_FUZZ" {
    try fuzz_driver.run(fuzzLookup, .{ .prefix = "PGERRCODE_FUZZ", .name = "pgerrcode-lookup" });
}

test "fuzz harness: 500 seeds reach every label" {
    counts = @splat(0);
    for (0..500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        try fuzzLookup(fuzz_driver.Rng, &rng, testing.allocator);
    }
    for (counts, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 500 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
