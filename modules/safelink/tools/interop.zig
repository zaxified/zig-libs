// SPDX-License-Identifier: MIT

//! Differential oracle: every URL `safelink` writes must parse in ada (the
//! WHATWG URL parser) and yield the same scheme, host and port.
//!
//! Takes the frozen table `src/testdata/ada_verdicts.tsv` that
//! `src/ada_oracle_test.zig` replays. Recipe: `tools/README.md`.
//!
//!     zig build interop-safelink -- --python <venv python> --wpt <urltestdata.json> [--out <table>]
//!
//! Inputs: the string literals of this module's own tests, the `input` and
//! `href` of every entry of WPT `urltestdata.json`, and generated cases
//! (schemes, IDNA, IPv4/IPv6 forms, percent escapes, ports, a seeded mix of
//! the fuzz harness's pieces). Each one is run as `web`, `email` and `phone`;
//! what `target` accepts goes to `tools/ada_check.py` (ada through the
//! `ada-url` package) and comes back as a verdict.

const std = @import("std");
const safelink = @import("safelink");

const table_path = "modules/safelink/src/testdata/ada_verdicts.tsv";
const ipv6_path = "modules/safelink/src/testdata/ada_ipv6.tsv";

const Row = struct {
    kind: safelink.Kind,
    input: []const u8,
    output: []const u8,
    ok: bool = false,
    protocol: []const u8 = "",
    host: []const u8 = "",
    port: []const u8 = "",
};

const Corpus = struct {
    arena: std.mem.Allocator,
    seen: std.StringHashMapUnmanaged(void) = .empty,
    list: std.ArrayList([]const u8) = .empty,

    fn add(c: *Corpus, s: []const u8) !void {
        if (s.len > 4096) return;
        const gop = try c.seen.getOrPut(c.arena, s);
        if (gop.found_existing) return;
        gop.key_ptr.* = try c.arena.dupe(u8, s);
        try c.list.append(c.arena, gop.key_ptr.*);
    }
};

fn addStringLiterals(c: *Corpus, io: std.Io, path: []const u8) !void {
    const src = try std.Io.Dir.cwd().readFileAllocOptions(io, path, c.arena, .limited(8 << 20), .@"1", 0);
    var tk = std.zig.Tokenizer.init(src);
    while (true) {
        const t = tk.next();
        switch (t.tag) {
            .eof => break,
            .string_literal => {
                const s = std.zig.string_literal.parseAlloc(c.arena, src[t.loc.start..t.loc.end]) catch continue;
                try c.add(s);
            },
            else => {},
        }
    }
}

fn addWpt(c: *Corpus, io: std.Io, path: []const u8) !usize {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, c.arena, .limited(16 << 20));
    const root = try std.json.parseFromSliceLeaky(std.json.Value, c.arena, text, .{});
    var n: usize = 0;
    for (root.array.items) |item| {
        if (item != .object) continue;
        for ([_][]const u8{ "input", "href" }) |key| {
            if (item.object.get(key)) |v| if (v == .string) {
                try c.add(v.string);
                n += 1;
            };
        }
    }
    return n;
}

const schemes = [_][]const u8{ "", "https://", "http://", "HTTPS://", "HtTp://", "//", "https:", "https:/", "https:///", "ftp://", "javascript:", "data:", "file://", "ws://", "mailto:", "tel:", "view-source:http://", "blob:https://", "\\\\" };
const hosts = [_][]const u8{
    "example.org",            "www.example.org",    "EXAMPLE.ORG",       "a.b.c.d.example.org", "example.org.",     "localhost",        "example.cz",             "xn--hky-ela4t.cz",
    "háčky.cz",
    "HÁČKY.CZ",
    "münchen.de",
    "faß.de",
    "FASS.de",
    "ß.de",
    "straße.example",
    "日本語.jp",
    "例え.テスト",
    "пример.рф",
    "ex\u{FF41}mple.org",     "example\u{3002}org", "e\u{0301}.fr",
    "ǆ.example",
    "a\u{200D}b.de",          "a\u{AD}b.de",        "xn--a.org",         "xn--.org",            "xn--n3h.org",      "-a.org",           "a-.org",                 "a--b.org",
    "a_b.org",                "1.2.3.4",            "01.2.3.4",          "0x7f.0.0.1",          "127.1",            "2130706433",       "1.2.3",                  "1.2.3.4.5",
    "256.1.1.1",              "999.999.999.999",    "0.0.0.0",           "255.255.255.255",     "192.168.0.1",      "[::1]",            "[::]",                   "[2001:db8::1]",
    "[2001:DB8:0:0:0:0:0:1]", "[::ffff:1.2.3.4]",   "[1:2:3:4:5:6:7:8]", "[1::]",               "[fe80::1%25eth0]", "[::1",             "::1]",                   "[]",
    "[1:2:3:4:5:6:7:8:9]",    "[12345::]",          "[g::]",             "example.org:80",      "example.org:443",  "example.org:8080", "example.org:0",          "example.org:65535",
    "example.org:65536",      "example.org:",       "example.org:-1",    "example.org:x",       "a.b",              "a.b1",             "abc.123",                "v1.2.3",
    "3.14",                   "10.5.2024",          "ex ample.org",      "exa%6Dple.org",       "%65xample.org",    "example.org%2f",   "ex.org\u{FF0F}evil.org", "example.org\u{FF03}x",
    "\u{FF21}.org",           "a.\u{2488}.org",     "x.\u{1F600}.org",   "a..b.org",            ".example.org",     "example..org",     "example.org..",          "..",
    "a",                      "com",                "co.uk",             "calc.exe",
};
const tails = [_][]const u8{ "", "/", "/p", "/p/q.html", "/a b", "/%41", "/%zz", "/%", "/\u{FF0F}", "/ä", "/..", "/./x", "?", "?q=1", "?q=a b", "?a=%", "#", "#frag", "#a b", "/p?q#f", "/\\x", "/'", "/\"", "/<>", "/%00", "\\p", ";x", "/;x", ":80/p" };

fn addGenerated(c: *Corpus) !void {
    for (schemes) |s| for (hosts) |h| for ([_][]const u8{ "", "/p?q=1#f" }) |t| {
        try c.add(try std.fmt.allocPrint(c.arena, "{s}{s}{s}", .{ s, h, t }));
    };
    for (hosts) |h| for (tails) |t| {
        try c.add(try std.fmt.allocPrint(c.arena, "https://{s}{s}", .{ h, t }));
        try c.add(try std.fmt.allocPrint(c.arena, "www.{s}{s}", .{ h, t }));
    };
    // ports
    for ([_][]const u8{ "", ":", ":0", ":1", ":80", ":443", ":8080", ":65535", ":65536", ":099", ":00080", ":+80", ":-1", ":8 0", ":\u{FF18}0", ":0x50", ":1e3" }) |p| {
        try c.add(try std.fmt.allocPrint(c.arena, "https://example.org{s}/", .{p}));
        try c.add(try std.fmt.allocPrint(c.arena, "http://example.org{s}/", .{p}));
        try c.add(try std.fmt.allocPrint(c.arena, "http://[::1]{s}/", .{p}));
    }
    // e-mail and phone
    for ([_][]const u8{ "a@example.org", "a+tag@example.org", "A.B@EXAMPLE.ORG", "a@münchen.de", "a@[::1]", "a@1.2.3.4", "a@b", "\"a b\"@example.org", "a b@example.org", "mailto:a@example.org", "mailto:a%40example.org", "mailto:a@example.org?cc=b@example.org", "a@example.org,b@example.org", "a@@example.org", "@example.org", "a@", "a%2Fb@example.org", "a%zz@example.org", "o'brien@example.org", "a@xn--hky-ela4t.cz", "ü@example.org", "a@ex_ample.org", "a@example.org." }) |s| try c.add(s);
    for ([_][]const u8{ "+420 123 456 789", "+44 (0)20 7946 0018", "tel:+420123456789", "tel:+1-202-555-0100", "+1.202.555.0100", "+1/202/555/0100", "123", "12", "+12", "+123", "+123456789012345678901", "+12345678901234567890", "00420123456789", "+420 123 456 78x", "tel:123;ext=4", "*21#", "(0)123", "+\u{FF14}\u{FF12}0123", "tel:%2B420123", "+420 123 456 789 ", "\u{A0}+420123456\u{A0}" }) |s| try c.add(s);
    // a seeded mix of the fuzz harness's pieces
    const pieces = [_][]const u8{ "example", ".org", ".cz", "x", "a", "www.", "@", ":", "/", "?", "#", "%", "%20", "%40", "%0a", "\\", "..", ".", "-", "_", "+", "&cc=", "8080", "65536", "0", "127.0.0.1", "1", "[::1]", "[", "]", "0x7f", "h\u{E1}\u{10D}ky", "\u{202E}", "\u{FF0F}", "\u{3002}", "\u{FF20}", "xn--", "xn--hky-ela4t", "\u{DF}", "{|}", "'", "\"", "(0)", "123", " 456", "+420", "~" };
    const starts = [_][]const u8{ "", "", "https://", "http://", "HTTPS://", "//", "https:", "-", " " };
    var prng = std.Random.DefaultPrng.init(0x5afe11c);
    const rnd = prng.random();
    for (0..6000) |_| {
        var buf: std.ArrayList(u8) = .empty;
        try buf.appendSlice(c.arena, starts[rnd.uintLessThan(usize, starts.len)]);
        switch (rnd.uintLessThan(u8, 3)) {
            0 => try buf.appendSlice(c.arena, "example.org"),
            1 => try buf.appendSlice(c.arena, "a@example.org"),
            else => {},
        }
        for (0..rnd.uintLessThan(usize, 7)) |_| try buf.appendSlice(c.arena, pieces[rnd.uintLessThan(usize, pieces.len)]);
        try c.add(buf.items);
    }
}

fn escape(arena: std.mem.Allocator, s: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    for (s) |ch| {
        if (ch == '\\' or ch < 0x21 or ch == 0x7f) {
            try out.print(arena, "\\x{x:0>2}", .{ch});
        } else try out.append(arena, ch);
    }
    return out.items;
}

fn askAda(arena: std.mem.Allocator, io: std.Io, python: []const u8, urls: []const u8, verdicts: []const u8) !bool {
    const res = std.process.run(arena, io, .{
        .argv = &.{ python, "-I", "modules/safelink/tools/ada_check.py", urls, verdicts },
        .timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } },
    }) catch |e| {
        std.debug.print("interop-safelink: could not run {s} ({t}); see tools/README.md for the venv\n", .{ python, e });
        return false;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("interop-safelink: ada_check.py failed:\n{s}\n", .{res.stderr});
        return false;
    }
    return true;
}

/// IPv6 literals, accepted and refused alike: safelink must take exactly
/// what ada takes (`src/ada_oracle_test.zig`, second table).
fn ipv6Probe(arena: std.mem.Allocator, io: std.Io, python: []const u8, out6: []const u8) !usize {
    const toks = [_][]const u8{ "1", "0", "a", "ffff", "0001", "12345", ":", ":", "::", "1.2.3.4", "1.2.3", "01.2.3.4", "255.255.255.255", "256.1.1.1", ".", "g", "1.2", "0.0.0.0" };
    var seen: std.StringArrayHashMapUnmanaged(void) = .empty;
    var prng = std.Random.DefaultPrng.init(0x1b6a11);
    const rnd = prng.random();
    // every group count with `::` at every place, with and without an IPv4 tail
    for (0..10) |groups| for (0..groups + 1) |at| for ([_]bool{ false, true }) |tail| for ([_]bool{ false, true }) |dc| {
        var b: std.ArrayList(u8) = .empty;
        for (0..groups) |g| {
            if (dc and g == at) try b.appendSlice(arena, ":");
            if (g > 0 or (dc and at == 0)) try b.append(arena, ':');
            try b.append(arena, '1');
        }
        if (dc and at == groups) try b.appendSlice(arena, "::");
        if (tail) try b.appendSlice(arena, if (b.items.len > 0 and b.items[b.items.len - 1] == ':') "1.2.3.4" else ":1.2.3.4");
        try seen.put(arena, b.items, {});
    };
    for (0..8000) |_| {
        var b: std.ArrayList(u8) = .empty;
        for (0..1 + rnd.uintLessThan(usize, 10)) |_| try b.appendSlice(arena, toks[rnd.uintLessThan(usize, toks.len)]);
        try seen.put(arena, b.items, {});
    }
    var urls: std.ArrayList(u8) = .empty;
    for (seen.keys()) |lit| try urls.print(arena, "http://[{s}]/\n", .{lit});
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ".zig-cache/sa-oracle/urls6.txt", .data = urls.items });
    if (!try askAda(arena, io, python, ".zig-cache/sa-oracle/urls6.txt", ".zig-cache/sa-oracle/verdicts6.tsv")) return error.AdaFailed;
    const vtext = try std.Io.Dir.cwd().readFileAlloc(io, ".zig-cache/sa-oracle/verdicts6.tsv", arena, .limited(64 << 20));
    var table: std.ArrayList(u8) = .empty;
    try table.print(arena, "# IPv6 literals: text between [ and ] TAB ada parsed http://[text]/ (1/0)\n", .{});
    var bad: usize = 0;
    var accepted: usize = 0;
    var lines = std.mem.splitScalar(u8, vtext, '\n');
    while (lines.next()) |line| {
        if (line.len == 0 or line[0] == '#') continue;
        var f = std.mem.splitScalar(u8, line, '\t');
        const url = f.next().?;
        const lit = url["http://[".len .. url.len - "]/".len];
        const ada_ok = std.mem.eql(u8, f.next().?, "1");
        const ours = (try safelink.target(arena, .web, url)) != null;
        accepted += @intFromBool(ada_ok);
        if (ours != ada_ok) {
            bad += 1;
            std.debug.print("IPV6 DISAGREE [{s}] ada={} safelink={}\n", .{ lit, ada_ok, ours });
        }
        try table.print(arena, "{s}\t{d}\n", .{ lit, @intFromBool(ada_ok) });
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = out6, .data = table.items });
    std.debug.print("interop-safelink: {d} IPv6 literals ({d} valid in ada) to {s}, {d} disagree\n", .{ seen.count(), accepted, out6, bad });
    return bad;
}

fn schemeOf(kind: safelink.Kind, output: []const u8) []const u8 {
    return switch (kind) {
        .email => "mailto:",
        .phone => "tel:",
        .web => if (std.mem.startsWith(u8, output, "https:")) "https:" else "http:",
    };
}

/// Same host: equal text, or two spellings of one IPv6 address (safelink keeps
/// the literal as typed, ada writes the canonical form).
fn sameHost(a: []const u8, b: []const u8) bool {
    if (std.mem.eql(u8, a, b)) return true;
    if (a.len < 2 or b.len < 2 or a[0] != '[' or b[0] != '[') return false;
    const x = std.Io.net.Ip6Address.parse(a[1 .. a.len - 1], 0) catch return false;
    const y = std.Io.net.Ip6Address.parse(b[1 .. b.len - 1], 0) catch return false;
    return std.mem.eql(u8, &x.bytes, &y.bytes);
}

/// The same judgement as `src/ada_oracle_test.zig`.
fn agrees(r: Row) bool {
    if (!r.ok) return false;
    if (!std.mem.eql(u8, r.protocol, schemeOf(r.kind, r.output))) return false;
    if (r.kind != .web) return true;
    const rest = r.output[std.mem.find(u8, r.output, "//").? + 2 ..];
    const auth = rest[0 .. std.mem.findAny(u8, rest, "/?#") orelse rest.len];
    const colon = std.mem.findScalarLast(u8, auth, ':');
    const closing = std.mem.findScalarLast(u8, auth, ']');
    const has_port = colon != null and (closing == null or colon.? > closing.?);
    const host = if (has_port) auth[0..colon.?] else auth;
    const port = if (has_port) auth[colon.? + 1 ..] else "";
    const default = if (std.mem.eql(u8, r.protocol, "https:")) "443" else "80";
    const want_port = if (std.mem.eql(u8, port, default)) "" else port;
    return sameHost(host, r.host) and std.mem.eql(u8, want_port, r.port);
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    var python: []const u8 = ".zig-cache/sa-venv/bin/python";
    var wpt: ?[]const u8 = null;
    var out_path: []const u8 = table_path;
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (i + 1 < args.len and std.mem.eql(u8, a, "--python")) {
            i += 1;
            python = args[i];
        } else if (i + 1 < args.len and std.mem.eql(u8, a, "--wpt")) {
            i += 1;
            wpt = args[i];
        } else if (i + 1 < args.len and std.mem.eql(u8, a, "--out")) {
            i += 1;
            out_path = args[i];
        } else {
            std.debug.print("usage: interop-safelink [--python <venv python>] [--wpt <urltestdata.json>] [--out <table>]\n", .{});
            return 2;
        }
    }

    var corpus: Corpus = .{ .arena = arena };
    try addStringLiterals(&corpus, io, "modules/safelink/src/root.zig");
    try addStringLiterals(&corpus, io, "modules/safelink/src/fuzz_test.zig");
    const own = corpus.list.items.len;
    var wpt_n: usize = 0;
    if (wpt) |p| wpt_n = try addWpt(&corpus, io, p);
    const after_wpt = corpus.list.items.len;
    try addGenerated(&corpus);
    std.debug.print("interop-safelink: {d} inputs ({d} own, {d} from {d} WPT fields, {d} generated)\n", .{ corpus.list.items.len, own, after_wpt - own, wpt_n, corpus.list.items.len - after_wpt });

    // run safelink; collect the distinct outputs for ada
    var rows: std.ArrayList(Row) = .empty;
    var urls: std.StringArrayHashMapUnmanaged(usize) = .empty;
    var refused: usize = 0;
    for (corpus.list.items) |input| {
        for ([_]safelink.Kind{ .web, .email, .phone }) |kind| {
            const out = (try safelink.target(arena, kind, input)) orelse {
                refused += 1;
                continue;
            };
            try rows.append(arena, .{ .kind = kind, .input = input, .output = out });
            try urls.put(arena, out, 0);
        }
    }
    std.debug.print("interop-safelink: {d} accepted, {d} refused, {d} distinct URLs\n", .{ rows.items.len, refused, urls.count() });

    try std.Io.Dir.cwd().createDirPath(io, ".zig-cache/sa-oracle");
    var url_text: std.ArrayList(u8) = .empty;
    for (urls.keys()) |u| {
        try url_text.appendSlice(arena, u);
        try url_text.append(arena, '\n');
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = ".zig-cache/sa-oracle/urls.txt", .data = url_text.items });
    if (!try askAda(arena, io, python, ".zig-cache/sa-oracle/urls.txt", ".zig-cache/sa-oracle/verdicts.tsv")) return 1;

    // verdicts
    const vtext = try std.Io.Dir.cwd().readFileAlloc(io, ".zig-cache/sa-oracle/verdicts.tsv", arena, .limited(64 << 20));
    var verdicts: std.StringHashMapUnmanaged([4][]const u8) = .empty;
    var oks: std.StringHashMapUnmanaged(bool) = .empty;
    var header: []const u8 = "";
    var lines = std.mem.splitScalar(u8, vtext, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (line[0] == '#') {
            header = line;
            continue;
        }
        var f = std.mem.splitScalar(u8, line, '\t');
        const url = f.next().?;
        const ok = std.mem.eql(u8, f.next().?, "1");
        try verdicts.put(arena, url, .{ f.next().?, f.next().?, f.next().?, "" });
        try oks.put(arena, url, ok);
    }

    var table: std.ArrayList(u8) = .empty;
    try table.print(arena, "{s}\n# kind TAB input (\\\\ and bytes <= 0x20 or 0x7f as \\xHH) TAB safelink output TAB ada parsed (1/0) TAB ada protocol TAB ada hostname TAB ada port\n", .{header});
    var disagree: usize = 0;
    for (rows.items) |*r| {
        const v = verdicts.get(r.output).?;
        r.ok = oks.get(r.output).?;
        r.protocol = v[0];
        r.host = v[1];
        r.port = v[2];
        const good = agrees(r.*);
        if (!good) {
            disagree += 1;
            std.debug.print("DISAGREE {t} input={s} output={s} ada ok={} protocol={s} host={s} port={s}\n", .{ r.kind, try escape(arena, r.input), r.output, r.ok, r.protocol, r.host, r.port });
        }
        try table.print(arena, "{t}\t{s}\t{s}\t{d}\t{s}\t{s}\t{s}\n", .{ r.kind, try escape(arena, r.input), r.output, @intFromBool(r.ok), r.protocol, r.host, r.port });
    }
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = out_path, .data = table.items });
    std.debug.print("interop-safelink: {d} rows written to {s}; {d} agree, {d} disagree ({s})\n", .{ rows.items.len, out_path, rows.items.len - disagree, disagree, header });
    const bad6 = try ipv6Probe(arena, io, python, ipv6_path);
    return if (disagree == 0 and bad6 == 0) 0 else 1;
}
