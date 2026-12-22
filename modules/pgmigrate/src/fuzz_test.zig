// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`PGMIGRATE_FUZZ=<runs>[,<seed>]`, testkit's driver; harness name
//! `pgmigrate-parse`).
//!
//! A file name and a text drawn from parts (a version of digits, possibly with leading zeros, a
//! sign or a value too large; a name of the allowed and some forbidden bytes; `.sql` or not; a
//! byte order mark; LF or CRLF line ends; blank lines, plain comments and `-- pgmigrate:` lines
//! before and after the first statement), handed to `Migration.parse`. The oracle is written
//! beside the parser, not from it: the expected outcome comes from how the file was built.
//! Properties:
//!   - a bad name is `BadFileName`, whatever the text says;
//!   - a good name with a word the module does not know in a directive before the first statement
//!     is `UnknownDirective`; the same word after a statement is a comment;
//!   - otherwise the version, the name and the two flags are what the parts say;
//!   - the checksum is the SHA-256 of the text without the byte order mark and with every CRLF
//!     as LF, hexadecimal;
//!   - no panic, no leak.
//!
//! Harness `pgmigrate-placeholders`: `replacePlaceholders` over a text built from parts (literal
//! pieces, uses of the values in any ASCII case, names without a value, a prefix with no suffix at
//! the end), with one of four prefix/suffix pairs and 0 to 4 values (names repeated in other case:
//! the last wins). The oracle builds the expected text while it builds the input: a replaced text
//! is the literals and the values, nothing else; the first unknown name (or the rest after an
//! unterminated prefix) is the error and its name; with no values the text comes back as it went
//! in, `${` and all.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const pgmigrate = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;
const Migration = pgmigrate.Migration;

const Label = enum { parsed, bad_name, bad_directive, flags, after_statement };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const name_ok = "abcdefghijklmnopqrstuvwxyz0123456789_";
const name_bad = "AZ -.'\"/\\\x00\xc3\xa9";

pub fn fuzzParse(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var file: std.ArrayList(u8) = .empty;
    defer file.deinit(gpa);

    // ---- the file name
    var good_name = true;
    var version: u64 = 0;
    // the digits: usually a number of 1..9 digits, sometimes with zeros before it, 0, or too large
    // Full-range `value(u64)` reduced by hand, not a ranged draw (check-fuzz-reach R1).
    const digits_kind: usize = @intCast(src.value(u64) % 8);
    var ndigits: usize = switch (digits_kind) {
        0 => 0,
        1 => 11 + src.index(15),
        else => 1 + src.index(9),
    };
    var lead_zeros: usize = 0;
    if (digits_kind == 2) lead_zeros = 1 + src.index(3);
    var vtext: std.ArrayList(u8) = .empty;
    defer vtext.deinit(gpa);
    if (digits_kind == 3) {
        try vtext.append(gpa, '0');
        ndigits = 0;
    }
    if (digits_kind == 5) {
        // the edge of the history's `integer`, and of 32 and 33 bits
        try vtext.appendSlice(gpa, ([_][]const u8{ "2147483646", "2147483647", "2147483648", "02147483647", "4294967295", "4294967296" })[src.index(6)]);
        ndigits = 0;
    }
    for (0..lead_zeros) |_| try vtext.append(gpa, '0');
    for (0..ndigits) |_| try vtext.append(gpa, '0' + @as(u8, @intCast(src.index(10))));
    if (digits_kind == 4 and vtext.items.len > 0) vtext.items[src.index(vtext.items.len)] = "+-x "[src.index(4)];
    try file.appendSlice(gpa, vtext.items);
    // oracle: version from the digits
    {
        var all_digits = vtext.items.len > 0;
        for (vtext.items) |ch| if (ch < '0' or ch > '9') {
            all_digits = false;
        };
        var big = false;
        var v: u128 = 0;
        if (all_digits) for (vtext.items) |ch| {
            v = v * 10 + (ch - '0');
            if (v > std.math.maxInt(i32)) big = true;
            if (big) v = std.math.maxInt(i32) + 1;
        };
        if (!all_digits or big or v == 0) good_name = false else version = @intCast(v);
    }
    try file.append(gpa, '_');
    // the name: 1..63 bytes, or 0 or 64..70 at times
    var nname: usize = 1 + src.index(20);
    switch (src.index(10)) {
        0 => nname = 0,
        1 => nname = 64 + src.index(7),
        2 => nname = 63,
        else => {},
    }
    const name_at = file.items.len;
    const damage_name = src.index(6) == 0;
    for (0..nname) |_| try file.append(gpa, name_ok[src.index(name_ok.len)]);
    if (damage_name and nname > 0) {
        file.items[name_at + src.index(nname)] = name_bad[src.index(name_bad.len)];
    }
    {
        const nm = file.items[name_at..];
        if (nm.len == 0 or nm.len > 63) good_name = false;
        for (nm) |ch| if (std.mem.findScalar(u8, name_ok, ch) == null) {
            good_name = false;
        };
    }
    const suffix: []const u8 = switch (src.index(12)) {
        0 => ".sq",
        1 => "",
        2 => ".SQL",
        3 => ".sql.sql",
        else => ".sql",
    };
    try file.appendSlice(gpa, suffix);
    if (!std.mem.eql(u8, suffix, ".sql")) good_name = false;
    // `.sql.sql` makes the name end in `.sql`, a forbidden byte: already false above

    // ---- the text
    var sql: std.ArrayList(u8) = .empty;
    defer sql.deinit(gpa);
    var model: std.ArrayList(u8) = .empty; // the text as the checksum sees it
    defer model.deinit(gpa);
    const bom = src.index(4) == 0;
    if (bom) try sql.appendSlice(gpa, "\xEF\xBB\xBF");
    const crlf = src.index(3) == 0;
    const eol: []const u8 = if (crlf) "\r\n" else "\n";

    var want_tx = true;
    var want_compat = false;
    var bad_directive = false;
    var seen_statement = false;
    var after_bad = false;
    var nlines = src.index(7);
    while (nlines > 0) : (nlines -= 1) {
        var line: std.ArrayList(u8) = .empty;
        defer line.deinit(gpa);
        const pad: []const u8 = ([_][]const u8{ "", " ", "\t", "  " })[src.index(4)];
        switch (src.index(9)) {
            0 => {}, // blank
            1 => {
                try line.appendSlice(gpa, pad);
                try line.appendSlice(gpa, "-- an ordinary comment");
            },
            2, 3, 4 => |k| {
                const word = ([_][]const u8{ "no-transaction", "compatible", "no-transaction" })[k - 2];
                const between: []const u8 = ([_][]const u8{ "", " ", "  ", "\t" })[src.index(4)];
                const dash_gap: []const u8 = ([_][]const u8{ "", " ", "   " })[src.index(3)];
                const tail: []const u8 = ([_][]const u8{ "", " ", "\t" })[src.index(3)];
                try line.appendSlice(gpa, pad);
                try line.appendSlice(gpa, "--");
                try line.appendSlice(gpa, dash_gap);
                try line.appendSlice(gpa, "pgmigrate:");
                try line.appendSlice(gpa, between);
                try line.appendSlice(gpa, word);
                try line.appendSlice(gpa, tail);
                if (!seen_statement and !bad_directive) {
                    if (k == 3) want_compat = true else want_tx = false;
                }
            },
            5 => {
                const bogus = ([_][]const u8{ "notransaction", "", "compatible yes", "No-Transaction", "x" })[src.index(5)];
                try line.appendSlice(gpa, "-- pgmigrate: ");
                try line.appendSlice(gpa, bogus);
                if (!seen_statement and !bad_directive) bad_directive = true;
                if (seen_statement) after_bad = true;
            },
            6 => try line.appendSlice(gpa, "-- pgmigratex: no-transaction"), // not a directive
            7 => {
                try line.appendSlice(gpa, pad);
                try line.appendSlice(gpa, ([_][]const u8{ "SELECT 1;", "CREATE TABLE a (id int)", "/* c */ SELECT 2" })[src.index(3)]);
                seen_statement = true;
            },
            else => {
                try line.appendSlice(gpa, "-pgmigrate: compatible"); // one dash: a statement
                seen_statement = true;
            },
        }
        try sql.appendSlice(gpa, line.items);
        try sql.appendSlice(gpa, eol);
        try model.appendSlice(gpa, line.items);
        try model.append(gpa, '\n');
    }
    // the last line has no end of line at times
    if (src.index(4) == 0 and sql.items.len > (if (bom) @as(usize, 3) else 0)) {
        sql.shrinkRetainingCapacity(sql.items.len - eol.len);
        model.shrinkRetainingCapacity(model.items.len - 1);
    }

    const got = Migration.parse(.{ .file = file.items, .sql = sql.items });
    if (!good_name) {
        if (got) |_| return error.BadNameAccepted else |e| if (e != error.BadFileName) return error.WrongErrorForBadName;
        mark(.bad_name);
        return;
    }
    if (bad_directive) {
        if (got) |_| return error.UnknownDirectiveAccepted else |e| if (e != error.UnknownDirective) return error.WrongErrorForDirective;
        mark(.bad_directive);
        return;
    }
    const m = got catch |e| return e;
    if (m.version != version) return error.VersionWrong;
    const at = std.mem.findScalar(u8, file.items, '_').?;
    if (!std.mem.eql(u8, m.name, file.items[at + 1 .. file.items.len - 4])) return error.NameWrong;
    if (m.transaction != want_tx) return error.TransactionFlagWrong;
    if (m.compatible != want_compat) return error.CompatibleFlagWrong;
    if (!std.mem.eql(u8, m.sql, sql.items)) return error.TextChanged;
    mark(.parsed);
    if (!want_tx or want_compat) mark(.flags);
    if (after_bad) mark(.after_statement);

    var h: std.crypto.hash.sha2.Sha256 = .init(.{});
    h.update(model.items);
    const want = std.fmt.bytesToHex(h.finalResult(), .lower);
    if (!std.mem.eql(u8, &m.checksum(), &want)) return error.ChecksumWrong;
}

fn fuzzParseSmith(_: void, smith: *testing.Smith) !void {
    try fuzzParse(testing.Smith, smith, testing.allocator);
}

test "fuzz: Migration.parse over drawn names and directives" {
    try testing.fuzz({}, fuzzParseSmith, .{});
}

test "fuzz driver: PGMIGRATE_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzParse, .{ .prefix = "PGMIGRATE_FUZZ", .name = "pgmigrate-parse" } },
        .{ fuzzPlaceholders, .{ .prefix = "PGMIGRATE_FUZZ", .name = "pgmigrate-placeholders" } },
    });
}

test "fuzz harness: 5000 seeds reach every label" {
    counts = @splat(0);
    for (0..5000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzParse(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 5000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}

// ---- placeholders ----------------------------------------------------------

const PLabel = enum { off, replaced, empty_value, unknown, unterminated, override, custom_pair, error_then_text };

var pcounts: [@typeInfo(PLabel).@"enum".field_names.len]usize = @splat(0);

fn pmark(comptime l: PLabel) void {
    pcounts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const Pair = struct { prefix: []const u8, suffix: []const u8, lit: []const u8 };
const pairs = [_]Pair{
    .{ .prefix = "${", .suffix = "}", .lit = "ab \n\r${}\xc3\xa9" },
    .{ .prefix = "{{", .suffix = "}}", .lit = "ab \n\r$@}\xc3\xa9" },
    .{ .prefix = "@@", .suffix = "@@", .lit = "ab \n\r${}\xc3\xa9" },
    .{ .prefix = "<", .suffix = ">", .lit = "ab \n\r${}@\xc3\xa9" },
};

const known_names = [_][]const u8{ "schema", "Empty", "a", "B_2", "wide" };
const known_values = [_][]const u8{ "app", "", "${schema}", "\xc3\xa9\xe2\x82\xac", "}", "$", "@@x@@", "a\r\nb", "\r" };
const unknown_names = [_][]const u8{ "zz", "", " x", "A b", "a${b", "schema ", "sch" };

fn caseOf(gpa: std.mem.Allocator, name: []const u8, how: usize) ![]u8 {
    const out = try gpa.dupe(u8, name);
    for (out) |*ch| ch.* = switch (how) {
        1 => std.ascii.toUpper(ch.*),
        2 => std.ascii.toLower(ch.*),
        else => ch.*,
    };
    return out;
}

pub fn fuzzPlaceholders(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    // Full-range `value(u64)` reduced by hand, not a ranged draw (check-fuzz-reach R1).
    const pair = pairs[@intCast(src.value(u64) % pairs.len)];
    const custom = !std.mem.eql(u8, pair.prefix, "${");

    // the values, in the order the caller gives them
    var entries: std.ArrayList(pgmigrate.Placeholder) = .empty;
    defer entries.deinit(gpa);
    var owned: std.ArrayList([]u8) = .empty;
    defer {
        for (owned.items) |o| gpa.free(o);
        owned.deinit(gpa);
    }
    var current: [known_names.len]?[]const u8 = @splat(null);
    const nvalues: usize = if (src.value(u64) % 8 == 0) 0 else 1 + @as(usize, @intCast(src.value(u64) % 4));
    var overridden = false;
    for (0..nvalues) |_| {
        const ni: usize = @intCast(src.value(u64) % known_names.len); // full-range draw (check-fuzz-reach R2)
        const value = known_values[src.index(known_values.len)];
        const name = try caseOf(gpa, known_names[ni], src.index(3));
        try owned.append(gpa, name);
        try entries.append(gpa, .{ .name = name, .value = value });
        if (current[ni] != null) overridden = true;
        current[ni] = value; // the last one wins
    }
    const p: pgmigrate.Placeholders = .{ .values = entries.items, .prefix = pair.prefix, .suffix = pair.suffix };

    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    var want: std.ArrayList(u8) = .empty;
    defer want.deinit(gpa);
    var want_unknown: ?[]const u8 = null;
    var used_empty = false;
    var saw_unterminated = false;
    var text_after_error = false;

    var nparts = src.index(9);
    while (nparts > 0) : (nparts -= 1) {
        const last = nparts == 1;
        switch (src.index(10)) {
            0, 1, 2, 3 => {
                // literal pieces; a `$` before a `{` would make a prefix of the default pair
                var n = src.index(5);
                while (n > 0) : (n -= 1) {
                    var ch = pair.lit[src.index(pair.lit.len)];
                    if (!custom and ch == '{' and text.items.len > 0 and text.items[text.items.len - 1] == '$') ch = 'a';
                    if (std.mem.eql(u8, pair.prefix, "{{") and ch == '{') ch = 'a';
                    try text.append(gpa, ch);
                    if (want_unknown != null) text_after_error = true else try want.append(gpa, ch);
                }
            },
            4, 5, 6 => {
                const ni: usize = @intCast(src.value(u64) % known_names.len); // full-range draw (check-fuzz-reach R2)
                const name = try caseOf(gpa, known_names[ni], src.index(3));
                defer gpa.free(name);
                try text.appendSlice(gpa, pair.prefix);
                try text.appendSlice(gpa, name);
                try text.appendSlice(gpa, pair.suffix);
                if (want_unknown != null) {
                    text_after_error = true;
                } else if (nvalues == 0) {
                    try want.appendSlice(gpa, pair.prefix);
                    try want.appendSlice(gpa, name);
                    try want.appendSlice(gpa, pair.suffix);
                } else if (current[ni]) |v| {
                    try want.appendSlice(gpa, v);
                    if (v.len == 0) used_empty = true;
                } else {
                    // the name as it is written, not as the table has it
                    const dup = try gpa.dupe(u8, name);
                    try owned.append(gpa, dup);
                    want_unknown = dup;
                }
            },
            7, 8 => {
                const un = unknown_names[src.index(unknown_names.len)];
                // a name that holds the pair's own characters is not for this pair
                if (std.mem.find(u8, un, pair.suffix) != null or (std.mem.eql(u8, un, "a${b") and custom)) continue;
                // a name that is one of the known ones, for a pair that has it
                try text.appendSlice(gpa, pair.prefix);
                try text.appendSlice(gpa, un);
                try text.appendSlice(gpa, pair.suffix);
                if (want_unknown != null) {
                    text_after_error = true;
                } else if (nvalues == 0) {
                    try want.appendSlice(gpa, pair.prefix);
                    try want.appendSlice(gpa, un);
                    try want.appendSlice(gpa, pair.suffix);
                } else {
                    want_unknown = un;
                }
            },
            else => {
                if (!last) continue;
                // a prefix with no suffix after it, at the end
                const rest = ([_][]const u8{ "", "abc", "sch", "schema" })[src.index(4)];
                try text.appendSlice(gpa, pair.prefix);
                try text.appendSlice(gpa, rest);
                saw_unterminated = true;
                if (want_unknown != null) {
                    text_after_error = true;
                } else if (nvalues == 0) {
                    try want.appendSlice(gpa, pair.prefix);
                    try want.appendSlice(gpa, rest);
                } else {
                    want_unknown = rest;
                }
            },
        }
    }

    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    var got_name: []const u8 = "<unset>";
    const res = pgmigrate.replacePlaceholders(&out.writer, text.items, p, &got_name);
    if (want_unknown) |name| {
        if (res) |_| return error.UnknownAccepted else |e| if (e != error.UnknownPlaceholder) return e;
        if (!std.mem.eql(u8, got_name, name)) return error.UnknownNameWrong;
        if (saw_unterminated and want_unknown != null and text_after_error == false) pmark(.unterminated) else pmark(.unknown);
        if (text_after_error) pmark(.error_then_text);
        return;
    }
    try res;
    if (!std.mem.eql(u8, out.written(), want.items)) return error.TextWrong;
    // a repeatable file's checksum: of the replaced text, without the CR of a CRLF (summed here from the oracle's text)
    {
        var norm: std.ArrayList(u8) = .empty;
        defer norm.deinit(gpa);
        for (want.items, 0..) |b, i| {
            if (b == '\r' and i + 1 < want.items.len and want.items[i + 1] == '\n') continue;
            try norm.append(gpa, b);
        }
        var h: std.crypto.hash.sha2.Sha256 = .init(.{});
        h.update(norm.items);
        const m: Migration = .{ .version = 0, .name = "r", .sql = text.items, .kind = .repeatable };
        const sum = try pgmigrate.repeatableChecksum(&m, &p);
        if (!std.mem.eql(u8, &sum, &std.fmt.bytesToHex(h.finalResult(), .lower))) return error.RepeatableChecksumWrong;
    }
    if (nvalues == 0) pmark(.off) else pmark(.replaced);
    if (used_empty) pmark(.empty_value);
    if (overridden) pmark(.override);
    if (custom) pmark(.custom_pair);
}

fn fuzzPlaceholdersSmith(_: void, smith: *testing.Smith) !void {
    try fuzzPlaceholders(testing.Smith, smith, testing.allocator);
}

test "fuzz: replacePlaceholders over drawn texts and values" {
    try testing.fuzz({}, fuzzPlaceholdersSmith, .{});
}

test "fuzz harness: 5000 seeds reach every placeholder label" {
    pcounts = @splat(0);
    for (0..5000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzPlaceholders(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (pcounts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 5000 seeds\n", .{@as(PLabel, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
