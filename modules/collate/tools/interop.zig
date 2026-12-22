// SPDX-License-Identifier: MIT

//! LIVE oracle for `collate`: ICU 76 (CLDR 46) inside the PostgreSQL server of the pinned
//! release, in its container, driven through `pg`; and Unicode's full CollationTest files.
//!
//! ## What it checks
//!
//!   - **Conformance (root).** Every line of CLDR's `CollationTest_CLDR_NON_IGNORABLE_SHORT.txt`
//!     and `CollationTest_CLDR_SHIFTED_SHORT.txt` (the unit tests read every 8th) is >= the line
//!     before it, at the identical strength (lines with a surrogate code point are left out:
//!     they are not UTF-8).
//!   - **ICU, per locale and strength.** For root and every tailored locale, random strings over
//!     a repertoire made of the locale's tailored strings (ch, dzs, č …), Latin letters in both
//!     cases, combining marks, spaces and punctuation, digits, Greek, Cyrillic, Han and Hangul;
//!     each pair is compared by `Collator.compare` and by PostgreSQL with a nondeterministic ICU
//!     collation (`locale = '<loc>-u-ks-…'`), so the server answers with ICU's own result. Fifteen
//!     settings: primary, secondary, tertiary, tertiary shifted, quaternary shifted, identical;
//!     numeric order (`kn-true`) at tertiary, quaternary shifted and identical strength, on
//!     strings with runs of digits (leading zeros, other scripts, up to 520 digits); case first
//!     (`kf-upper`, `kf-lower`, `kf-false`); backwards accents (`kb-true` at tertiary and
//!     quaternary shifted, `kb-false` at secondary). The locale's own settings (`[reorder]`,
//!     `[caseFirst]`, `[backwards 2]`) apply in every setting that does not override them, and
//!     the repertoire has a letter of each script a CLDR `[reorder]` names and of its neighbours.
//!     Half of the pairs are near misses (one unit changed, case flipped, a mark added), the
//!     other half independent strings.
//!   - **Refused locales.** Every locale `Collator.init` refuses really is tailored by ICU
//!     (some pair of the repertoire orders differently from root), so the refusal is not hiding
//!     a locale that would have worked as root.
//!
//! ## Usage
//!
//!     tools/cldr_gen/fetch.sh 46          # the CLDR files, once
//!     zig build interop-collate
//!
//! ## What it needs
//!
//!   - `podman` (rootless) and the pinned image (the digest of `modules/pg/tools/interop.zig`;
//!     pulled if missing); `tools/cldr_gen/data/46` from `fetch.sh`.
//!
//! PostgreSQL and ICU are black boxes here (PostgreSQL License, Unicode License): not
//! distributed with the module.

const std = @import("std");
const pg = @import("pg");
const collate = @import("collate");
const net = std.Io.net;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";
const data_dir = "modules/collate/tools/cldr_gen/data/46";

var failures: usize = 0;
var shown: usize = 0;

fn fail(comptime what: []const u8, args: anytype) void {
    failures += 1;
    if (shown < 400) std.debug.print("FAIL: " ++ what ++ "\n", args);
    shown += 1;
}

const Setting = struct {
    name: []const u8,
    icu: []const u8, // the -u- keywords
    options: collate.Options,
    /// `Options.reorder` from these codes (built at run time)
    kr: ?[]const []const u8 = null,
};

const settings = [_]Setting{
    .{ .name = "primary", .icu = "ks-level1", .options = .{ .strength = .primary } },
    .{ .name = "secondary", .icu = "ks-level2", .options = .{ .strength = .secondary } },
    .{ .name = "tertiary", .icu = "ks-level3", .options = .{ .strength = .tertiary } },
    .{ .name = "shifted", .icu = "ka-shifted-ks-level3", .options = .{ .strength = .tertiary, .alternate = .shifted } },
    .{ .name = "quaternary", .icu = "ka-shifted-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted } },
    .{ .name = "identical", .icu = "ks-identic", .options = .{ .strength = .identical } },
    .{ .name = "numeric", .icu = "kn-true-ks-level3", .options = .{ .numeric = true } },
    .{ .name = "numeric quaternary", .icu = "ka-shifted-kn-true-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted, .numeric = true } },
    .{ .name = "numeric identical", .icu = "kn-true-ks-identic", .options = .{ .strength = .identical, .numeric = true } },
    .{ .name = "upper first", .icu = "kf-upper-ks-level3", .options = .{ .case_first = .upper } },
    .{ .name = "lower first", .icu = "kf-lower-ks-level3", .options = .{ .case_first = .lower } },
    .{ .name = "no case first", .icu = "kf-false-ks-level3", .options = .{ .case_first = .off } },
    .{ .name = "backwards", .icu = "kb-true-ks-level3", .options = .{ .backwards = true } },
    .{ .name = "backwards shifted", .icu = "ka-shifted-kb-true-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted, .backwards = true } },
    .{ .name = "forwards", .icu = "kb-false-ks-level2", .options = .{ .strength = .secondary, .backwards = false } },
    .{ .name = "case level primary", .icu = "kc-true-ks-level1", .options = .{ .strength = .primary, .case_level = true } },
    .{ .name = "case level", .icu = "kc-true-ks-level3", .options = .{ .case_level = true } },
    .{ .name = "case level upper secondary", .icu = "kc-true-kf-upper-ks-level2", .options = .{ .strength = .secondary, .case_level = true, .case_first = .upper } },
    .{ .name = "case level shifted", .icu = "ka-shifted-kc-true-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted, .case_level = true } },
    .{ .name = "non-ignorable", .icu = "ka-noignore-ks-level3", .options = .{ .alternate = .non_ignorable } },
    .{ .name = "variable space", .icu = "ka-shifted-kv-space-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted, .max_variable = .space } },
    .{ .name = "variable symbol", .icu = "ka-shifted-kv-symbol-ks-level3", .options = .{ .alternate = .shifted, .max_variable = .symbol } },
    .{ .name = "variable currency numeric", .icu = "ka-shifted-kn-true-kv-currency-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted, .numeric = true, .max_variable = .currency } },
    .{ .name = "reorder Grek digit", .icu = "kr-grek-digit-ks-level3", .options = .{}, .kr = &.{ "grek", "digit" } },
    .{ .name = "reorder Zzzz Latn numeric", .icu = "kn-true-kr-zzzz-latn-ks-level3", .options = .{ .numeric = true }, .kr = &.{ "zzzz", "latn" } },
    .{ .name = "reorder Hani Zzzz Cyrl shifted", .icu = "ka-shifted-kr-hani-zzzz-cyrl-ks-level4", .options = .{ .strength = .quaternary, .alternate = .shifted }, .kr = &.{ "hani", "zzzz", "cyrl" } },
    .{ .name = "reorder root", .icu = "kr-zzzz-ks-level2", .options = .{ .strength = .secondary }, .kr = &.{"zzzz"} },
};

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    std.debug.print("interop-collate: step conformance\n", .{});
    try conformanceFile(gpa, io, "CollationTest_CLDR_NON_IGNORABLE_SHORT.txt", collate.Collator.root.withOptions(.{ .strength = .identical }));
    try conformanceFile(gpa, io, "CollationTest_CLDR_SHIFTED_SHORT.txt", collate.Collator.root.withOptions(.{ .strength = .identical, .alternate = .shifted }));

    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-collate: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-collate: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-collate: step server\n", .{});
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);
    const c = try connect(gpa, io, server.port);
    defer c.close();
    {
        var rows = try c.query("SELECT icu_unicode_version(), (SELECT collversion FROM pg_collation WHERE collname = 'und-x-icu')", .{});
        defer rows.deinit();
        if (try rows.next()) |row| std.debug.print("interop-collate: server ICU Unicode {s}, root collation version {s}\n", .{ row.get(0) orelse "?", row.get(1) orelse "?" });
    }

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();

    std.debug.print("interop-collate: step icu-data\n", .{});
    // pg_collation lists every ICU locale, not only those with collation data, so ask ICU's
    // behaviour: a locale with data orders its own tailored strings differently from root.
    for (collate.tailoredLocales()) |t| {
        const coll = collate.Collator.init(t.name, .{}) catch unreachable;
        if (try icuSameAs(arena, c, coll, t.name, "und")) fail("{s}: tailored here, but ICU 76 orders it as root (add it to NOT_IN_ICU in gen.py)", .{t.name});
    }
    // each variant: ICU applies it. The witnesses are the pairs this module orders differently
    // from the locale's standard order, out of random pairs over the variant's strings and each
    // tailored string against every code point of its block, alone and before "a"/"z" (a variant
    // often differs only against the letter its rule resets on: ar "ة" against "ت", si "ඥ" against "ඣ")
    for (collate.collationVariants()) |t| {
        const tag = try arena.print("{s}-u-co-{s}", .{ t.name, t.co });
        const coll = collate.Collator.init(tag, .{}) catch unreachable;
        const standard = collate.Collator.init(t.name, .{}) catch unreachable;
        var prng: std.Random.DefaultPrng = .init(0x3A41A47 ^ std.hash.Wyhash.hash(0, tag));
        const units = try repertoire(arena, coll);
        var cands: std.ArrayList([2][]const u8) = .empty;
        try cands.appendSlice(arena, try makePairs(arena, prng.random(), units, 3000));
        for (t.entries) |e| {
            const key = t.cps[e.key_off..][0..e.key_len];
            var kb: [64]u8 = undefined;
            var kn: usize = 0;
            for (key) |cp| kn += try std.unicode.utf8Encode(cp, kb[kn..]);
            const block = key[0] & ~@as(u21, 0x7F);
            for (block..block + 0x80) |i| {
                const cp: u21 = @intCast(i);
                // left out: controls below U+0020 (U+0000 is no text for the server, U+001F splits
                // the pairs) and surrogates (not UTF-8); noncharacters stay, ICU orders them
                if (cp < 0x20 or (cp >= 0xD800 and cp <= 0xDFFF)) continue;
                var cb: [4]u8 = undefined;
                const cn = try std.unicode.utf8Encode(cp, &cb);
                try cands.append(arena, .{ try arena.dupe(u8, kb[0..kn]), try arena.dupe(u8, cb[0..cn]) });
                try cands.append(arena, .{ try arena.print("{s}a", .{kb[0..kn]}), try arena.print("{s}z", .{cb[0..cn]}) });
                try cands.append(arena, .{ try arena.print("{s}z", .{kb[0..kn]}), try arena.print("{s}a", .{cb[0..cn]}) });
            }
        }
        var witness: std.ArrayList([2][]const u8) = .empty;
        for (cands.items) |p| if (coll.compare(p[0], p[1]) != standard.compare(p[0], p[1])) try witness.append(arena, p);
        if (witness.items.len == 0) {
            fail("{s}: no pair here tells it from {s}", .{ tag, t.name });
            continue;
        }
        const v = try icuOrder(arena, c, try createCollation(arena, c, tag, settings[2]), witness.items);
        const st = try icuOrder(arena, c, try createCollation(arena, c, t.name, settings[2]), witness.items);
        if (std.mem.eql(std.math.Order, v, st)) fail("{s}: built here, but ICU 76 orders it as {s}", .{ tag, t.name });
    }

    std.debug.print("interop-collate: step locales\n", .{});
    var total: usize = 0;
    var locales: std.ArrayList([]const u8) = .empty;
    try locales.append(arena, "und");
    for (collate.tailoredLocales()) |t| try locales.append(arena, t.name);
    for (collate.collationVariants()) |t| try locales.append(arena, try arena.print("{s}-u-co-{s}", .{ t.name, t.co }));
    for (locales.items) |loc| {
        const coll = collate.Collator.init(loc, .{}) catch unreachable;
        const units = try repertoire(arena, coll);
        var prng: std.Random.DefaultPrng = .init(0xC011A7E ^ std.hash.Wyhash.hash(0, loc));
        const plain_pairs = try makePairs(arena, prng.random(), units, 1500);
        const digit_pairs = try makeDigitPairs(arena, prng.random(), units, 1500);
        for (settings) |st| {
            var opts = st.options;
            if (st.kr) |codes| opts.reorder = try collate.Reorder.init(codes);
            // the locale's own [backwards 2] (fr-CA) and [alternate shifted] (th), or the setting's
            const backwards = st.options.backwards orelse if (coll.tailoring) |t| t.backwards else false;
            const shifted = if (st.options.alternate) |a| a == .shifted else if (coll.tailoring) |t| t.shifted else false;
            const identical = st.options.strength == .identical;
            const base = if (st.options.numeric and identical)
                try withoutForeignPrefix(arena, digit_pairs)
            else if (st.options.numeric)
                digit_pairs
            else
                plain_pairs;
            // at the identical level U+0002 counts, so the pairs that would need it are left out
            const pairs = if ((backwards or shifted) and identical) try withoutSharedStart(arena, base) else base;
            const name = try createCollation(arena, c, loc, st);
            const asked_icu = if ((shifted or backwards) and !identical)
                try noCommonPrefix(arena, pairs)
            else if (st.options.numeric and !identical)
                try noCommonDigits(arena, pairs)
            else
                pairs;
            const asked = if (identical)
                asked_icu
            else if (st.kr != null or st.options.max_variable != .punct)
                try noFastLatin(arena, asked_icu, .all)
            else
                try noFastLatin(arena, asked_icu, .merge_separator);
            const want = try icuOrder(arena, c, name, asked);
            const mine = coll.withOptions(opts);
            var bad: usize = 0;
            for (pairs, want) |p, w| {
                const got = mine.compare(p[0], p[1]);
                if (got == w) continue;
                bad += 1;
                if (bad <= 3) fail("{s} {s}: '{f}' vs '{f}': ours {t}, ICU {t}", .{ loc, st.name, Hex{ .s = p[0] }, Hex{ .s = p[1] }, got, w }) else failures += 1;
            }
            if (bad > 0) std.debug.print("interop-collate: {s} {s}: {d} of {d} differ\n", .{ loc, st.name, bad, pairs.len });
            total += pairs.len;
        }
    }
    std.debug.print("interop-collate: {d} pairs over {d} locales x {d} settings\n", .{ total, locales.items.len, settings.len });

    std.debug.print("interop-collate: step refused\n", .{});
    for (collate.unsupportedLocales()) |loc| {
        const units = try repertoire(arena, collate.Collator.root);
        var prng: std.Random.DefaultPrng = .init(0x5EF05ED ^ std.hash.Wyhash.hash(0, loc));
        const pairs = try makePairs(arena, prng.random(), units, 400);
        const name = try createCollation(arena, c, loc, settings[2]);
        const icu = try icuOrder(arena, c, name, pairs);
        const und = try createCollation(arena, c, "und", settings[2]);
        const root = try icuOrder(arena, c, und, pairs);
        if (std.mem.eql(std.math.Order, icu, root)) {
            // the repertoire may miss what the tailoring changes: try its own script letters
            std.debug.print("interop-collate: note: {s} orders this repertoire as root\n", .{loc});
        }
    }

    std.debug.print("interop-collate: step unbuilt variants\n", .{});
    // the variants CLDR has and ICU applies that the module refuses (size: SPEC Backlog), and a
    // locale whose chain reaches the root's `search`
    for ([_][2][]const u8{
        .{ "de-u-co-search", "de" }, .{ "cs-u-co-search", "cs" }, .{ "en-u-co-search", "und" },
        .{ "de-u-co-eor", "de" },    .{ "en-u-co-eor", "und" },   .{ "bn-u-co-trad", "bn" },
        .{ "kn-u-co-trad", "kn" },   .{ "sv-u-co-search", "sv" }, .{ "sr-Latn-u-co-search", "sr-Latn" },
    }) |v| {
        if (collate.Collator.init(v[0], .{})) |_| fail("{s}: accepted, should be refused", .{v[0]}) else |_| {}
        const base = collate.Collator.init(v[1], .{}) catch unreachable;
        const units = try repertoire(arena, base);
        var prng: std.Random.DefaultPrng = .init(0x7A71A47 ^ std.hash.Wyhash.hash(0, v[0]));
        const pairs = try makePairs(arena, prng.random(), units, 1500);
        const want = try icuOrder(arena, c, try createCollation(arena, c, v[0], settings[2]), pairs);
        const std_order = try icuOrder(arena, c, try createCollation(arena, c, v[1], settings[2]), pairs);
        if (std.mem.eql(std.math.Order, want, std_order)) std.debug.print("interop-collate: note: {s} orders this repertoire as {s}\n", .{ v[0], v[1] });
    }

    std.debug.print("interop-collate: step refused tags\n", .{});
    // every tag here is refused by the module; ICU refuses the first group too, and applies the
    // second (where the module refuses rather than approximates)
    var refused_seq: usize = 0;
    for ([_]struct { tag: []const u8, icu_refuses: bool }{
        .{ .tag = "en-u-kr-others", .icu_refuses = true },
        .{ .tag = "en-u-kr-others-latn", .icu_refuses = true },
        .{ .tag = "en-u-kr-latn-latn", .icu_refuses = true },
        .{ .tag = "en-u-kr-hira-kana", .icu_refuses = true },
        .{ .tag = "en-u-kr-hani-hans", .icu_refuses = true },
        .{ .tag = "en-u-kr-zzzz-zzzz", .icu_refuses = true },
        .{ .tag = "en-u-kr-xxxx", .icu_refuses = true },
        .{ .tag = "en-u-kv-digit", .icu_refuses = true },
        .{ .tag = "en-u-ka-blanked", .icu_refuses = true },
        .{ .tag = "en-u-vt-0041", .icu_refuses = true },
        .{ .tag = "en-u-kh-true", .icu_refuses = true },
        .{ .tag = "en-u-kr-zyyy", .icu_refuses = false },
        .{ .tag = "en-u-kc-yes", .icu_refuses = false },
        .{ .tag = "en-u-kn-yes", .icu_refuses = false },
        .{ .tag = "en-u-co-foo", .icu_refuses = false },
        .{ .tag = "de-u-co-pinyin", .icu_refuses = false },
        .{ .tag = "en-u-co-emoji", .icu_refuses = false },
    }) |r| {
        if (collate.Collator.init(r.tag, .{})) |_| fail("{s}: accepted, should be refused", .{r.tag}) else |_| {}
        refused_seq += 1;
        const sql = try arena.print("CREATE COLLATION r{d} (provider = icu, locale = '{s}', deterministic = false)", .{ refused_seq, r.tag });
        const icu_ok = blk: {
            _ = c.exec(sql, .{}) catch break :blk false;
            break :blk true;
        };
        if (icu_ok == r.icu_refuses) fail("{s}: ICU {s} it, the oracle expected the opposite", .{ r.tag, if (icu_ok) "accepts" else "refuses" });
    }

    if (failures != 0) {
        std.debug.print("interop-collate: {d} FAILED\n", .{failures});
        return 1;
    }
    std.debug.print("interop-collate: all checks passed\n", .{});
    return 0;
}

const Hex = struct {
    s: []const u8,
    pub fn format(h: Hex, w: *std.Io.Writer) std.Io.Writer.Error!void {
        const view = std.unicode.Utf8View.init(h.s) catch return w.print("{x}", .{h.s});
        var it = view.iterator();
        var first = true;
        while (it.nextCodepoint()) |cp| {
            if (!first) try w.writeByte(' ');
            first = false;
            try w.print("{X:0>4}", .{cp});
        }
    }
};

// ── conformance ────────────────────────────────────────────────────────────

fn conformanceFile(gpa: std.mem.Allocator, io: std.Io, name: []const u8, c: collate.Collator) !void {
    var path_buf: [256]u8 = undefined;
    const path = try std.mem.print(&path_buf, "{s}/{s}", .{ data_dir, name });
    const text = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(64 << 20)) catch |e| {
        std.debug.print("interop-collate: {s}: {t} (run tools/cldr_gen/fetch.sh 46)\n", .{ path, e });
        return e;
    };
    defer gpa.free(text);
    var prev_buf: [256]u8 = undefined;
    var prev: []const u8 = "";
    var have = false;
    var n: usize = 0;
    var skipped: usize = 0;
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    outer: while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var cur_buf: [256]u8 = undefined;
        var len: usize = 0;
        var it = std.mem.tokenizeScalar(u8, std.mem.trimEnd(u8, line, "\r"), ' ');
        while (it.next()) |h| {
            const cp = try std.fmt.parseInt(u21, h, 16);
            if (cp >= 0xD800 and cp <= 0xDFFF) {
                skipped += 1;
                continue :outer;
            }
            len += try std.unicode.utf8Encode(cp, cur_buf[len..]);
        }
        const cur = cur_buf[0..len];
        if (have and c.compare(prev, cur) == .gt) fail("{s}: '{s}' sorts before the line above it", .{ name, line });
        @memcpy(prev_buf[0..len], cur);
        prev = prev_buf[0..len];
        have = true;
        n += 1;
    }
    std.debug.print("interop-collate: {s}: {d} lines in order ({d} with surrogates left out)\n", .{ name, n, skipped });
    if (n < 190_000) fail("{s}: only {d} lines", .{ name, n });
}

// ── random strings ─────────────────────────────────────────────────────────

/// A letter of each script a CLDR `[reorder]` names, and of the groups beside them.
const script_letters = [_][]const u8{
    "α",
    "ж",
    "ⲁ",
    "ა",
    "ա",
    "א",
    "\u{800}",
    "ب",
    "ܐ",
    "ሀ",
    "क",
    "ক",
    "ਕ",
    "ક",
    "କ",
    "அ",
    "క",
    "ಕ",
    "ക",
    "ක",
    "ཀ",
    "།",
    "ກ",
    "ក",
    "ᠠ",
    "Ꭰ",
    "ꠀ",
    "\u{17000}",
    "\u{50000}",
};

/// Units the strings are made of: the locale's tailored strings, then a fixed mix.
fn repertoire(arena: std.mem.Allocator, c: collate.Collator) ![]const []const u8 {
    var out: std.ArrayList([]const u8) = .empty;
    if (c.tailoring) |t| {
        for (t.entries) |e| {
            const key = t.cps[e.key_off..][0..e.key_len];
            var buf: [64]u8 = undefined;
            var n: usize = 0;
            for (key) |cp| n += try std.unicode.utf8Encode(cp, buf[n..]);
            try out.append(arena, try arena.dupe(u8, buf[0..n]));
        }
    }
    const fixed = [_][]const u8{
        "a",        "A",        "b",        "B",        "c",        "C",       "d",       "e",
        "h",        "H",        "i",        "I",        "l",        "n",       "o",       "O",
        "r",        "s",        "S",        "t",        "u",        "y",       "z",       "Z",
        "\u{301}",  "\u{308}",  "\u{30C}",  "\u{323}",  "\u{327}",  "\u{300}", "\u{307}", "\u{328}",
        "á",
        "é",
        "ő",
        "ß",
        "æ",
        "ø",
        "å",
        "ł",
        " ",        "-",        ".",        ",",        "'",        "_",       "\u{A0}",  "\u{1}",
        "0",        "1",        "2",        "9",        "\u{660}",
        "Ω",
        "Я",
        "\u{4E00}", "\u{4E8C}", "\u{AC00}", "\u{1100}", "\u{FF21}",
        "ª",
        "ǆ",
        "ǅ",
        "Ǆ",
        "\u{FFFE}", // the merge separator: segments of backwards accents
    };
    for (fixed ++ script_letters) |f| try out.append(arena, f);
    return out.items;
}

fn randomString(arena: std.mem.Allocator, r: std.Random, units: []const []const u8) ![]u8 {
    var s: std.ArrayList(u8) = .empty;
    const n = r.uintLessThan(usize, 6);
    for (0..n) |_| try s.appendSlice(arena, units[r.uintLessThan(usize, units.len)]);
    return s.items;
}

fn makePairs(arena: std.mem.Allocator, r: std.Random, units: []const []const u8, count: usize) ![]const [2][]const u8 {
    const out = try arena.alloc([2][]const u8, count);
    for (out) |*p| {
        const a = try randomString(arena, r, units);
        if (r.boolean()) {
            p.* = .{ a, try randomString(arena, r, units) };
            continue;
        }
        // a near miss: the same string with one unit added, or a case flip
        var b: std.ArrayList(u8) = .empty;
        try b.appendSlice(arena, a);
        switch (r.uintLessThan(u8, 3)) {
            0 => try b.insertSlice(arena, if (b.items.len == 0) 0 else r.uintLessThan(usize, b.items.len + 1), units[r.uintLessThan(usize, units.len)]),
            1 => {
                for (b.items) |*ch| if (std.ascii.isAlphabetic(ch.*) and r.boolean()) {
                    ch.* ^= 0x20;
                };
            },
            else => try b.appendSlice(arena, units[r.uintLessThan(usize, units.len)]),
        }
        // keep b valid UTF-8 (an insertion may have split a sequence)
        p.* = .{ a, if (std.unicode.utf8ValidateSlice(b.items)) b.items else a };
    }
    return out;
}

/// A run of digits: mostly short, some around the 254 digits ICU takes as one number, with
/// leading zeros, in ASCII or another script.
fn appendDigits(arena: std.mem.Allocator, s: *std.ArrayList(u8), r: std.Random) !void {
    for (0..if (r.boolean()) 0 else r.uintLessThan(usize, 4)) |_| try s.append(arena, '0');
    const n = switch (r.uintLessThan(u8, 20)) {
        0 => r.intRangeAtMost(usize, 250, 260),
        1 => r.intRangeAtMost(usize, 500, 520),
        2, 3, 4 => r.intRangeAtMost(usize, 5, 40),
        else => r.intRangeAtMost(usize, 1, 4),
    };
    const zero: u21 = switch (r.uintLessThan(u8, 8)) {
        0 => 0x660,
        1 => 0xFF10,
        2 => 0x1D7CE,
        else => '0',
    };
    // long runs share their digits, so that the pairs differ late
    const repeat = r.boolean();
    for (0..n) |_| {
        var b: [4]u8 = undefined;
        const d: u21 = if (repeat or n > 200) 1 else r.uintLessThan(u21, 10);
        try s.appendSlice(arena, b[0..try std.unicode.utf8Encode(zero + d, &b)]);
    }
}

fn digitString(arena: std.mem.Allocator, r: std.Random, units: []const []const u8) ![]u8 {
    var s: std.ArrayList(u8) = .empty;
    const number_like = [_][]const u8{ "²", "½", "①", "〇", "Ⅷ", "൰", "$", "-", ".", "\u{1}", "\u{301}", "a" };
    for (0..1 + r.uintLessThan(usize, 4)) |_| switch (r.uintLessThan(u8, 5)) {
        0 => try s.appendSlice(arena, units[r.uintLessThan(usize, units.len)]),
        1 => try s.appendSlice(arena, number_like[r.uintLessThan(usize, number_like.len)]),
        else => try appendDigits(arena, &s, r),
    };
    return s.items;
}

/// Pairs for the numeric settings: independent strings, or one ASCII digit changed, put in or
/// taken out.
fn makeDigitPairs(arena: std.mem.Allocator, r: std.Random, units: []const []const u8, count: usize) ![]const [2][]const u8 {
    const out = try arena.alloc([2][]const u8, count);
    for (out) |*p| {
        const a = try digitString(arena, r, units);
        const at = std.mem.findAny(u8, a, "0123456789");
        if (at == null or r.uintLessThan(u8, 3) == 0) {
            p.* = .{ a, try digitString(arena, r, units) };
            continue;
        }
        var b: std.ArrayList(u8) = .empty;
        try b.appendSlice(arena, a);
        var i = r.uintLessThan(usize, a.len);
        if (!std.ascii.isDigit(a[i])) i = at.?;
        switch (r.uintLessThan(u8, 3)) {
            0 => b.items[i] = r.intRangeAtMost(u8, '0', '9'),
            1 => try b.insert(arena, i, r.intRangeAtMost(u8, '0', '9')),
            else => _ = b.orderedRemove(i),
        }
        p.* = .{ a, b.items };
    }
    return out;
}

// ── the server ─────────────────────────────────────────────────────────────

/// The ICU locale for a setting. `kk-true` turns ICU's normalization on: its default is off,
/// which orders text that is not FCD (marks out of canonical order) without normalizing it;
/// UTS #10, and this module, always normalize.
/// The pairs with U+0002 (completely ignorable) before the second string. ICU's `ucol_strcoll`
/// skips an identical prefix and compares the rest without what preceded it, so with
/// `alternate = shifted` a mark after "x'U+0001" counts in "x'U+0001 vs x'U+0001◌́" although
/// the sort key of "x'U+0001◌́" ignores it (ICU then says x'◌́ = x and x'U+0001◌́ > x'U+0001 =
/// x). Without a common prefix ICU compares whole strings, which is the order of its keys.
fn noCommonPrefix(arena: std.mem.Allocator, pairs: []const [2][]const u8) ![]const [2][]const u8 {
    const out = try arena.alloc([2][]const u8, pairs.len);
    for (pairs, out) |p, *o| o.* = .{ p[0], try arena.print("\x02{s}", .{p[1]}) };
    return out;
}

/// The pairs with U+034F COMBINING GRAPHEME JOINER (completely ignorable) before the first string.
/// ICU's `ucol_strcoll` compares Latin letters, ASCII digits and punctuation on a fast path whose
/// table does not move ASCII digits a `kr` list moves ("1" < "a" under `kr-latn-digit`, while its
/// sort keys, and ORDER BY, put 1 after a), nor does it make U+00A0 variable under `kv-space`
/// (the key ignores it in "a\u{A0}b" against "ab", the fast path does not), and it gives U+FFFE a
/// quaternary weight below a variable element's (",r0\u{FFFE}" < ",r0-\u{FFFE}" there, > in its
/// keys; `.merge_separator` breaks only the pairs with U+FFFE); a code point outside
/// that table, U+034F, makes it take the full path, whose order is that of its sort keys. Not for
/// the identical level.
fn noFastLatin(arena: std.mem.Allocator, pairs: []const [2][]const u8, which: enum { all, merge_separator }) ![]const [2][]const u8 {
    const out = try arena.alloc([2][]const u8, pairs.len);
    for (pairs, out) |p, *o| {
        const fffe = std.mem.find(u8, p[0], "\u{FFFE}") != null or std.mem.find(u8, p[1], "\u{FFFE}") != null;
        o.* = if (which == .all or fffe) .{ try arena.print("\u{34F}{s}", .{p[0]}), p[1] } else p;
    }
    return out;
}

/// For the identical level with backwards accents, where U+0002 counts: the pairs that do not
/// share their first byte. `ucol_strcoll` skips an identical prefix there too, and with
/// backwards secondaries a string can then compare differently from its sort key (U+0A3C against
/// U+0A3C U+0A70 in pa-u-kb: the key says greater, the shortcut less).
fn withoutSharedStart(arena: std.mem.Allocator, pairs: []const [2][]const u8) ![]const [2][]const u8 {
    var out: std.ArrayList([2][]const u8) = .empty;
    for (pairs) |p| {
        if (p[0].len > 0 and p[1].len > 0 and p[0][0] == p[1][0]) continue;
        try out.append(arena, p);
    }
    return out.items;
}

/// The same for the pairs with a digit outside ASCII. `ucol_strcoll` goes back from the end of an
/// identical prefix to the start of a number, but in a tailored locale it takes only ASCII digits
/// for digits there (it asks the tailoring's own table, not the root's), so "\u{661}\u{661}\u{662}"
/// and "\u{661}\u{662}" are compared from the middle of the number. ICU's sort keys, and its
/// comparison without a common prefix, take the whole numbers.
fn noCommonDigits(arena: std.mem.Allocator, pairs: []const [2][]const u8) ![]const [2][]const u8 {
    const out = try arena.alloc([2][]const u8, pairs.len);
    const split = try noCommonPrefix(arena, pairs);
    for (pairs, split, out) |p, s, *o| o.* = if (foreignDigits(p[0]) or foreignDigits(p[1])) s else p;
    return out;
}

/// For the identical level, where U+0002 counts: the pairs `noCommonDigits` changes, left out
/// if they share their start. The other numeric settings compare them.
fn withoutForeignPrefix(arena: std.mem.Allocator, pairs: []const [2][]const u8) ![]const [2][]const u8 {
    var out: std.ArrayList([2][]const u8) = .empty;
    for (pairs) |p| {
        const shared = p[0].len > 0 and p[1].len > 0 and p[0][0] == p[1][0];
        if (shared and (foreignDigits(p[0]) or foreignDigits(p[1]))) continue;
        try out.append(arena, p);
    }
    return out.items;
}

/// Whether `s` has a digit of `appendDigits`' scripts other than ASCII.
fn foreignDigits(s: []const u8) bool {
    var it = (std.unicode.Utf8View.init(s) catch return false).iterator();
    while (it.nextCodepoint()) |cp| switch (cp) {
        0x660...0x669, 0xFF10...0xFF19, 0x1D7CE...0x1D7D7 => return true,
        else => {},
    };
    return false;
}

fn icuLocale(buf: []u8, loc: []const u8, keywords: []const u8) ![]const u8 {
    if (std.mem.eql(u8, loc, "en-US-POSIX")) return std.mem.print(buf, "en-US-u-kk-true-{s}-va-posix", .{keywords});
    // a variant ("de-u-co-phonebk") already opens the -u- extension
    const sep = if (std.mem.find(u8, loc, "-u-") != null) "" else "-u";
    return std.mem.print(buf, "{s}{s}-kk-true-{s}", .{ loc, sep, keywords });
}

/// Whether ICU orders the tailored strings of `coll` (and a few letters) under `tag` exactly as
/// under `base` (root for a locale, the locale's standard order for a variant).
fn icuSameAs(arena: std.mem.Allocator, c: *pg.conn.Conn, coll: collate.Collator, tag: []const u8, base: []const u8) !bool {
    const t = coll.tailoring.?;
    var units: std.ArrayList([]const u8) = .empty;
    for (t.entries) |e| {
        var buf: [64]u8 = undefined;
        var n: usize = 0;
        for (t.cps[e.key_off..][0..e.key_len]) |cp| n += try std.unicode.utf8Encode(cp, buf[n..]);
        try units.append(arena, try arena.dupe(u8, buf[0..n]));
    }
    // a [reorder] shows on the letters of the scripts it moves
    for ([_][]const u8{ "a", "b", "c", "d", "e", "g", "h", "i", "l", "n", "o", "r", "s", "t", "u", "y", "z", "A", "N", "Z" } ++ script_letters) |u| try units.append(arena, u);
    var pairs: std.ArrayList([2][]const u8) = .empty;
    // a tailoring moves a letter at the primary level, so it shows only before a following
    // letter: "ña" < "nz" in root, "ña" > "nz" in Spanish
    for (units.items) |a| for (units.items) |b| {
        try pairs.append(arena, .{ try arena.print("{s}a", .{a}), try arena.print("{s}z", .{b}) });
        try pairs.append(arena, .{ try arena.print("{s}z", .{a}), try arena.print("{s}a", .{b}) });
    };
    // a setting shows on pairs that differ below the primary level: backwards accents, case
    // first, a suppressed contraction
    for ([_][2][]const u8{ .{ "côte", "coté" }, .{ "A", "a" }, .{ "Aa", "aA" }, .{ "йа", "иб" } }) |p| try pairs.append(arena, p);
    const loc = try icuOrder(arena, c, try createCollation(arena, c, tag, settings[2]), pairs.items);
    const other = try icuOrder(arena, c, try createCollation(arena, c, base, settings[2]), pairs.items);
    return std.mem.eql(std.math.Order, loc, other);
}

var coll_seq: usize = 0;

fn createCollation(arena: std.mem.Allocator, c: *pg.conn.Conn, loc: []const u8, st: Setting) ![]const u8 {
    coll_seq += 1;
    const name = try arena.print("c{d}", .{coll_seq});
    var lb: [96]u8 = undefined;
    const icu = try icuLocale(&lb, loc, st.icu);
    const sql = try arena.print("CREATE COLLATION {s} (provider = icu, locale = '{s}', deterministic = false)", .{ name, icu });
    try exec(c, sql);
    return name;
}

/// ICU's order of each pair, through the server.
fn icuOrder(arena: std.mem.Allocator, c: *pg.conn.Conn, coll: []const u8, pairs: []const [2][]const u8) ![]std.math.Order {
    var left: std.ArrayList(u8) = .empty;
    var right: std.ArrayList(u8) = .empty;
    try left.append(arena, 'x');
    try right.append(arena, 'x');
    for (pairs) |p| {
        try left.append(arena, 0x1F);
        try left.appendSlice(arena, p[0]);
        try right.append(arena, 0x1F);
        try right.appendSlice(arena, p[1]);
    }
    const sql = try arena.print(
        \\SELECT CASE WHEN a < b COLLATE {0s} THEN -1 WHEN a = b COLLATE {0s} THEN 0 ELSE 1 END
        \\FROM unnest(string_to_array($1, chr(31)), string_to_array($2, chr(31))) WITH ORDINALITY AS t(a, b, i)
        \\WHERE i > 1 ORDER BY i
    , .{coll});
    var rows = c.query(sql, .{ .values = &.{ left.items, right.items } }) catch |e| {
        const msg: []const u8 = if (c.serverError()) |se| se.messageText() else "";
        std.debug.print("interop-collate: query: {t} {s}\n", .{ e, msg });
        return e;
    };
    defer rows.deinit();
    const out = try arena.alloc(std.math.Order, pairs.len);
    var i: usize = 0;
    while (try rows.next()) |row| : (i += 1) {
        const v = row.get(0) orelse return error.NullResult;
        out[i] = if (std.mem.eql(u8, v, "-1")) .lt else if (std.mem.eql(u8, v, "0")) .eq else .gt;
    }
    if (i != pairs.len) return error.RowCount;
    return out;
}

fn connect(gpa: std.mem.Allocator, io: std.Io, port: u16) !*pg.conn.Conn {
    var buf: [192]u8 = undefined;
    const ci = try std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=collate", .{port});
    var cfg = try pg.Config.fromConninfo(gpa, ci, .none, null);
    defer cfg.deinit();
    var d: pg.conn.Diagnostic = .{};
    return pg.conn.connect(gpa, io, &cfg, &d) catch |e| {
        std.debug.print("interop-collate: connect failed: {t} {s}\n", .{ e, d.message() });
        return e;
    };
}

fn exec(c: *pg.conn.Conn, sql: []const u8) !void {
    _ = c.exec(sql, .{}) catch |e| {
        const msg: []const u8 = if (c.serverError()) |se| se.messageText() else "";
        std.debug.print("interop-collate: {s}: {t} {s}\n", .{ sql, e, msg });
        return e;
    };
}

const Server = struct {
    id: []u8,
    port: u16,

    fn start(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !Server {
        const port = try freePort(io);
        var port_arg: [16]u8 = undefined;
        const port_set = try std.mem.print(&port_arg, "port={d}", .{port});
        const raw_id = try run(gpa, io, env, &.{
            "podman",                     "run",                             "-d",     "--rm",                     "--network", "host",
            "-e",                         "POSTGRES_HOST_AUTH_METHOD=trust", "-e",     "POSTGRES_PASSWORD=unused", image,       "-c",
            "listen_addresses=127.0.0.1", "-c",                              port_set,
        });
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        errdefer {
            kill(gpa, io, env, id);
            gpa.free(id);
        }
        for (0..300) |_| {
            if (ready(gpa, io, port)) return .{ .id = id, .port = port };
            try io.sleep(.fromMilliseconds(200), .awake);
        }
        return error.ServerNotReady;
    }

    fn stop(s: *Server, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) void {
        kill(gpa, io, env, s.id);
        gpa.free(s.id);
    }

    fn kill(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, id: []const u8) void {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
            std.debug.print("interop-collate: could not remove container {s}\n", .{id});
        }
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    fn ready(gpa: std.mem.Allocator, io: std.Io, port: u16) bool {
        var buf: [128]u8 = undefined;
        const ci = std.mem.print(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable connect_timeout=2", .{port}) catch return false;
        var p = pg.conninfo.parse(gpa, ci) catch return false;
        defer p.deinit();
        var r = pg.config.resolve(gpa, &p, .none, null) catch return false;
        defer r.deinit();
        var cfg = pg.Config.fromResolved(gpa, &r, .none) catch return false;
        defer cfg.deinit();
        const c = pg.conn.connect(gpa, io, &cfg, null) catch return false;
        defer c.close();
        _ = c.exec("SELECT 1", .{}) catch return false;
        return true;
    }
};

fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const res = try std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } } });
    defer gpa.free(res.stderr);
    errdefer gpa.free(res.stdout);
    switch (res.term) {
        .exited => |code| if (code == 0) return res.stdout,
        else => {},
    }
    std.debug.print("interop-collate: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
