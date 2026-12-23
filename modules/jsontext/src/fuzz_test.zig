// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for jsontext (added 2026-11-08).
//!
//! `JSONTEXT_FUZZ=<runs>[,<first seed>]` runs the harness over seeds in the
//! ordinary test binary (testkit's driver: `_MS`, `_SEEDFILE`, `_INPUT` as
//! documented in `modules/testkit/src/fuzz_driver.zig`). Under `std.testing.fuzz`
//! the harness reads one `Smith.slice`.
//!
//! The oracle is independent of `root.zig`: the expected text for `.replace` /
//! `.escape_bytes` comes from a WHATWG-style decoder state machine written here
//! (not the table-driven `utf8Step`), the JSON check is `std.json`, and the
//! depth reference scans strings with an explicit end-finder instead of a state
//! flag.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const jsontext = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;
const Rng = fuzz_driver.Rng;

const max_in = 128;

// ── input draw ──────────────────────────────────────────────────────────────

const leads = [_]u8{ 0xC0, 0xC1, 0xC2, 0xDF, 0xE0, 0xE1, 0xEC, 0xED, 0xEE, 0xEF, 0xF0, 0xF1, 0xF3, 0xF4, 0xF5, 0xFF };
const specials = [_]u8{ '"', '\\', '<', '>', '&', 0x7F, '/', 0x00, 0x1F, 0x08, 0x0C, '\n' };
const scalars = [_]u21{ 0x80, 0x7FF, 0x800, 0xD7FF, 0xE000, 0xFFFD, 0xFFFF, 0x10000, 0x10FFFF, 0x2027, 0x2028, 0x2029, 0x202A, 0x20AC, 0x1F600 };

/// One harness input into `buf`; returns its length. Under `Smith` it is
/// `src.slice` (corpus seeds replay verbatim); under the driver's `Rng` it is
/// a concatenation of segments that hit the escape table, valid scalars,
/// ill-formed leads and truncated sequences.
fn drawInput(comptime S: type, src: *S, buf: []u8) usize {
    if (S != Rng) return src.slice(buf);
    var n: usize = 0;
    const segs = src.valueRangeAtMost(u8, 0, 24);
    for (0..segs) |_| {
        if (n + 8 > buf.len) break;
        switch (src.valueRangeAtMost(u8, 0, 7)) {
            0 => for (0..src.valueRangeAtMost(u8, 1, 6)) |_| {
                buf[n] = src.valueRangeAtMost(u8, 0x20, 0x7E);
                n += 1;
            },
            1 => {
                buf[n] = src.valueRangeAtMost(u8, 0x00, 0x1F);
                n += 1;
            },
            2 => {
                buf[n] = specials[src.index(specials.len)];
                n += 1;
            },
            3 => n += std.unicode.utf8Encode(scalars[src.index(scalars.len)], buf[n..]) catch unreachable,
            4 => {
                buf[n] = leads[src.index(leads.len)];
                n += 1;
            },
            5 => {
                buf[n] = src.valueRangeAtMost(u8, 0x80, 0xBF);
                n += 1;
            },
            6 => {
                // A valid scalar missing its last 1..3 bytes.
                var tmp: [4]u8 = undefined;
                const cp = scalars[src.index(scalars.len)];
                const full = std.unicode.utf8Encode(cp, &tmp) catch unreachable;
                const keep = full - src.valueRangeAtMost(u8, 1, @intCast(full - 1));
                @memcpy(buf[n..][0..keep], tmp[0..keep]);
                n += keep;
            },
            else => {
                buf[n] = src.value(u8);
                n += 1;
            },
        }
    }
    return n;
}

// ── references ──────────────────────────────────────────────────────────────

const Policy = enum { replace, escape_bytes };

/// One element of the input as a WHATWG-style decoder sees it: a well-formed
/// sequence (an ASCII byte or one scalar) or one maximal ill-formed subpart.
const Item = struct { bytes: []const u8, bad: bool };

/// WHATWG Encoding Standard UTF-8 decoder, as a byte-at-a-time state machine:
/// the input split into `Item`s (slices of `in`).
fn refItems(a: std.mem.Allocator, in: []const u8) ![]Item {
    var out: std.ArrayList(Item) = .empty;
    errdefer out.deinit(a);
    var needed: u8 = 0;
    var lower: u8 = 0x80;
    var upper: u8 = 0xBF;
    var start: usize = 0; // first byte of the sequence in progress
    var i: usize = 0;
    while (i < in.len) {
        const b = in[i];
        if (needed == 0) {
            start = i;
            switch (b) {
                0x00...0x7F => try out.append(a, .{ .bytes = in[i .. i + 1], .bad = false }),
                0xC2...0xDF => needed = 1,
                0xE0 => {
                    lower = 0xA0;
                    needed = 2;
                },
                0xE1...0xEC, 0xEE...0xEF => needed = 2,
                0xED => {
                    upper = 0x9F;
                    needed = 2;
                },
                0xF0 => {
                    lower = 0x90;
                    needed = 3;
                },
                0xF1...0xF3 => needed = 3,
                0xF4 => {
                    upper = 0x8F;
                    needed = 3;
                },
                else => try out.append(a, .{ .bytes = in[i .. i + 1], .bad = true }),
            }
            i += 1;
            continue;
        }
        if (b < lower or b > upper) {
            // The sequence in progress ends here; `b` is looked at again.
            try out.append(a, .{ .bytes = in[start..i], .bad = true });
            needed = 0;
            lower = 0x80;
            upper = 0xBF;
            continue;
        }
        lower = 0x80;
        upper = 0xBF;
        needed -= 1;
        i += 1;
        if (needed == 0) try out.append(a, .{ .bytes = in[start..i], .bad = false });
    }
    if (needed != 0) try out.append(a, .{ .bytes = in[start..], .bad = true });
    return out.toOwnedSlice(a);
}

/// The expected decoded text of `in`, as UTF-8, where an error is U+FFFD
/// (`.replace`) or one U+00XX per byte of the offending subpart (`.escape_bytes`).
fn refDecode(a: std.mem.Allocator, in: []const u8, comptime policy: Policy) ![]u8 {
    const items = try refItems(a, in);
    defer a.free(items);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    for (items) |it| {
        if (!it.bad) {
            try out.appendSlice(a, it.bytes);
            continue;
        }
        switch (policy) {
            .replace => try out.appendSlice(a, "\u{fffd}"),
            .escape_bytes => for (it.bytes) |b| {
                var tmp: [4]u8 = undefined;
                const n = std.unicode.utf8Encode(b, &tmp) catch unreachable;
                try out.appendSlice(a, tmp[0..n]);
            },
        }
    }
    return out.toOwnedSlice(a);
}

fn appendUnit(a: std.mem.Allocator, out: *std.ArrayList(u8), unit: u16) !void {
    var tmp: [6]u8 = undefined;
    _ = std.fmt.bufPrint(&tmp, "\\u{x:0>4}", .{unit}) catch unreachable;
    try out.appendSlice(a, &tmp);
}

const Modelled = struct { out: []u8, rejected: bool };

/// The exact bytes `writeString(in, opts)` must produce, written from the
/// documented option semantics over `refItems`, not from `root.zig`'s loop.
/// With `.reject` and an ill-formed sequence: everything before it, no closing
/// quote, `rejected` set.
fn modelWrite(a: std.mem.Allocator, items: []const Item, opts: jsontext.StringOptions) !Modelled {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(a);
    try out.append(a, '"');
    var any_bad = false;
    for (items) |it| any_bad = any_bad or it.bad;
    const all_high = opts.invalid_utf8 == .escape_all_high_if_invalid and any_bad;
    const verbatim_high = opts.invalid_utf8 == .verbatim;
    for (items) |it| {
        if (it.bad) {
            switch (opts.invalid_utf8) {
                .reject => return .{ .out = try out.toOwnedSlice(a), .rejected = true },
                .verbatim => try out.appendSlice(a, it.bytes),
                .replace => try out.appendSlice(a, if (opts.ascii_only) "\\ufffd" else "\u{fffd}"),
                .replace_per_byte => for (it.bytes) |_|
                    try out.appendSlice(a, if (opts.ascii_only) "\\ufffd" else "\u{fffd}"),
                .escape_bytes, .escape_all_high_if_invalid => for (it.bytes) |b| try appendUnit(a, &out, b),
            }
            continue;
        }
        if (it.bytes.len > 1) { // one well-formed scalar
            if (all_high) {
                for (it.bytes) |b| try appendUnit(a, &out, b);
            } else if (verbatim_high) {
                try out.appendSlice(a, it.bytes);
            } else if (opts.ascii_only) {
                const cp = std.unicode.utf8Decode(it.bytes) catch unreachable;
                if (cp >= 0x10000) {
                    try appendUnit(a, &out, @intCast(0xD800 + ((cp - 0x10000) >> 10)));
                    try appendUnit(a, &out, @intCast(0xDC00 + ((cp - 0x10000) & 0x3FF)));
                } else try appendUnit(a, &out, @intCast(cp));
            } else if (opts.html_safe and std.unicode.utf8Decode(it.bytes) catch unreachable == 0x2028) {
                try out.appendSlice(a, "\\u2028");
            } else if (opts.html_safe and std.unicode.utf8Decode(it.bytes) catch unreachable == 0x2029) {
                try out.appendSlice(a, "\\u2029");
            } else try out.appendSlice(a, it.bytes);
            continue;
        }
        const c = it.bytes[0];
        const extra = std.mem.findScalar(u8, opts.escape_chars, c) != null;
        switch (c) {
            '"' => try out.appendSlice(a, "\\\""),
            '\\' => try out.appendSlice(a, "\\\\"),
            0x08 => if (opts.short_escapes == .all) try out.appendSlice(a, "\\b") else try appendUnit(a, &out, c),
            0x09 => if (opts.short_escapes != .none) try out.appendSlice(a, "\\t") else try appendUnit(a, &out, c),
            0x0A => if (opts.short_escapes != .none) try out.appendSlice(a, "\\n") else try appendUnit(a, &out, c),
            0x0C => if (opts.short_escapes == .all) try out.appendSlice(a, "\\f") else try appendUnit(a, &out, c),
            0x0D => if (opts.short_escapes != .none) try out.appendSlice(a, "\\r") else try appendUnit(a, &out, c),
            else => if (c < 0x20 or extra or (c == 0x7F and opts.escape_del) or
                (opts.html_safe and (c == '<' or c == '>' or c == '&')))
                try appendUnit(a, &out, c)
            else
                try out.append(a, c),
        }
    }
    try out.append(a, '"');
    return .{ .out = try out.toOwnedSlice(a), .rejected = false };
}

/// Option sets whose exact output the model predicts: every `InvalidUtf8`
/// mode alone and with ASCII-only / HTML-safe (`.verbatim` refuses those),
/// then the control-character options over the default and `.reject` modes.
const model_configs = blk: {
    var list: []const jsontext.StringOptions = &.{};
    const modes = [_]jsontext.InvalidUtf8{ .replace, .escape_bytes, .reject, .replace_per_byte, .escape_all_high_if_invalid, .verbatim };
    for (modes) |m| for ([_]bool{ false, true }) |asc| for ([_]bool{ false, true }) |html| {
        if (m == .verbatim and (asc or html)) continue;
        list = list ++ [_]jsontext.StringOptions{.{ .invalid_utf8 = m, .ascii_only = asc, .html_safe = html }};
    };
    for ([_]jsontext.ShortEscapes{ .all, .tnr, .none }) |se| for ([_]bool{ false, true }) |del| for ([_][]const u8{ "", "<", "'/\x01\x0a" }) |ec| {
        if (se == .all and !del and ec.len == 0) continue; // the default, already listed
        list = list ++ [_]jsontext.StringOptions{.{ .short_escapes = se, .escape_del = del, .escape_chars = ec }};
        list = list ++ [_]jsontext.StringOptions{.{ .invalid_utf8 = .escape_bytes, .ascii_only = true, .html_safe = true, .short_escapes = se, .escape_del = del, .escape_chars = ec }};
    };
    break :blk list;
};

/// The largest nesting `depthWithin` must tolerate: strings are skipped by
/// finding their end, closers saturate at zero.
fn refMaxDepth(bytes: []const u8) usize {
    var depth: usize = 0;
    var max: usize = 0;
    var i: usize = 0;
    while (i < bytes.len) : (i += 1) {
        switch (bytes[i]) {
            '"' => {
                i += 1;
                while (i < bytes.len and bytes[i] != '"') i += if (bytes[i] == '\\') 2 else 1;
            },
            '[', '{' => {
                depth += 1;
                max = @max(max, depth);
            },
            ']', '}' => if (depth > 0) {
                depth -= 1;
            },
            else => {},
        }
    }
    return max;
}

// ── member limits against std.json ──────────────────────────────────────────

/// A JSON document built from `program` (each byte picks the next step), with
/// structural characters inside strings and keys.
fn drawDocument(program: []const u8, out: []u8) []const u8 {
    const strings = [_][]const u8{ "\"a\"", "\"b:{\"", "\"\\\":\"", "\"\\\\\"", "\"[,]}\"", "\"\\u003a\"" };
    var w: std.Io.Writer = .fixed(out);
    var open: [32]bool = undefined; // true: object
    var depth: usize = 0;
    var comma = false;
    for (program) |b| {
        if (w.end + 2 * open.len + 32 > out.len) break;
        const close = depth > 0 and b % 8 == 7;
        if (close) {
            depth -= 1;
            w.writeByte(if (open[depth]) '}' else ']') catch unreachable;
            comma = true;
            if (depth == 0) break;
            continue;
        }
        if (comma) w.writeByte(',') catch unreachable;
        if (depth > 0 and open[depth - 1]) {
            w.writeAll(strings[(b >> 4) % strings.len]) catch unreachable;
            w.writeByte(':') catch unreachable;
        }
        if (b % 8 < 3 and depth < open.len) {
            open[depth] = b % 8 < 2;
            w.writeByte(if (open[depth]) '{' else '[') catch unreachable;
            depth += 1;
            comma = false;
        } else {
            w.writeAll(if (b % 8 == 3) strings[(b >> 3) % strings.len] else "1") catch unreachable;
            comma = true;
            if (depth == 0) break;
        }
    }
    while (depth > 0) {
        depth -= 1;
        w.writeByte(if (open[depth]) '}' else ']') catch unreachable;
    }
    return w.buffered();
}

const Members = struct { max: usize = 0, work: u64 = 0, valid: bool = false };

/// What `std.json`'s tokens say: the members whose value begins, per object,
/// up to the first error. Every one of them is one insert into an `ObjectMap`.
fn refMembers(gpa: std.mem.Allocator, text: []const u8) !Members {
    const Frame = struct { object: bool, expect_key: bool = true, count: usize = 0 };
    var frames: std.ArrayList(Frame) = .empty;
    defer frames.deinit(gpa);
    var scanner = std.json.Scanner.initCompleteInput(gpa, text);
    defer scanner.deinit();
    var r: Members = .{};
    while (true) {
        const token = scanner.nextAllocMax(gpa, .alloc_always, text.len + 1) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return r,
        };
        switch (token) {
            .allocated_string, .allocated_number => |str| gpa.free(str),
            else => {},
        }
        const top: ?*Frame = if (frames.items.len > 0) &frames.items[frames.items.len - 1] else null;
        switch (token) {
            .end_of_document => break,
            .object_end, .array_end => {
                _ = frames.pop();
                continue;
            },
            else => {},
        }
        if (top) |f| if (f.object) {
            if (f.expect_key) {
                f.expect_key = false;
                continue;
            }
            f.expect_key = true;
            r.work += 2 * f.count + 1;
            f.count += 1;
            r.max = @max(r.max, f.count);
        };
        if (token == .object_begin or token == .array_begin)
            try frames.append(gpa, .{ .object = token == .object_begin });
    }
    r.valid = true;
    return r;
}

fn checkMembers(gpa: std.mem.Allocator, program: []const u8) !void {
    var out: [1024]u8 = undefined;
    const doc = drawDocument(program, &out);
    var damaged: [1024]u8 = undefined;
    @memcpy(damaged[0..doc.len], doc);
    if (doc.len > 0 and program.len > 2) damaged[@as(usize, program[0]) * 7 % doc.len] = "[]{}\"\\:,1 "[program[1] % 10];
    const none: jsontext.Limits = .{ .max_members = std.math.maxInt(usize), .max_probe_work = std.math.maxInt(u64) };
    for ([_][]const u8{ doc, damaged[0..doc.len], program }) |text| {
        const ref = try refMembers(gpa, text);
        if (ref.max >= 3) fuzz_driver.hit("members");
        var l = none;
        try jsontext.checkLimits(text, l);
        if (ref.max > 0) {
            // Whatever std inserts before it stops, the scan has counted.
            l.max_members = ref.max - 1;
            if (jsontext.checkLimits(text, l)) |_| return error.MembersUndercounted else |_| {}
            l = none;
            l.max_probe_work = ref.work - 1;
            if (jsontext.checkLimits(text, l)) |_| return error.WorkUndercounted else |_| {}
        }
        if (ref.valid) {
            // On well-formed text the count is exact.
            fuzz_driver.hit("valid-json");
            l = none;
            l.max_members = ref.max;
            l.max_probe_work = ref.work;
            jsontext.checkLimits(text, l) catch return error.MembersOvercounted;
        }
    }
}

// ── the harness ─────────────────────────────────────────────────────────────

fn fuzzOne(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var buf: [max_in]u8 = undefined;
    const n = drawInput(S, src, &buf);
    const in = buf[0..n];
    const valid = std.unicode.utf8ValidateSlice(in);
    if (valid) fuzz_driver.hit("valid") else fuzz_driver.hit("ill-formed");

    const want_replace = try refDecode(gpa, in, .replace);
    defer gpa.free(want_replace);
    const want_escape = try refDecode(gpa, in, .escape_bytes);
    defer gpa.free(want_escape);
    if (valid and !std.mem.eql(u8, want_replace, in)) return error.ReferenceDisagreesOnValidInput;

    inline for ([_]bool{ false, true }) |ascii| inline for ([_]bool{ false, true }) |html| inline for (.{ .replace, .escape_bytes, .reject }) |pol| {
        const opts: jsontext.StringOptions = .{ .ascii_only = ascii, .html_safe = html, .invalid_utf8 = pol };
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        const r = jsontext.writeString(&aw.writer, in, opts);
        if (pol == .reject and !valid) {
            fuzz_driver.hit("reject-error");
            try testing.expectError(error.InvalidUtf8, r);
        } else {
            try r;
            const out = aw.written();
            try checkLiteral(gpa, out, if (pol == .escape_bytes) want_escape else want_replace, ascii, html);
            // The writer failing at any size is an error, never a panic, and a
            // buffer of exactly the output's size is enough.
            const cap = if (src.value(bool)) out.len else out.len -| 1;
            var small: std.Io.Writer = .fixed(try gpa.alloc(u8, cap));
            defer gpa.free(small.buffer);
            if (jsontext.writeString(&small, in, opts)) |_| {
                if (cap < out.len) return error.ShortWriterAccepted;
                try testing.expectEqualStrings(out, small.buffered());
            } else |e| {
                if (cap >= out.len or e != error.WriteFailed) return error.ShortWriterWrongError;
                fuzz_driver.hit("short-writer");
            }
        }
    };

    // The exact bytes, option set by option set, against the model.
    const items = try refItems(gpa, in);
    defer gpa.free(items);
    inline for (model_configs) |opts| {
        const m = try modelWrite(gpa, items, opts);
        defer gpa.free(m.out);
        var aw: std.Io.Writer.Allocating = .init(gpa);
        defer aw.deinit();
        const r = jsontext.writeString(&aw.writer, in, opts);
        if (m.rejected) {
            fuzz_driver.hit("model-reject-partial");
            try testing.expectError(error.InvalidUtf8, r);
            if (!std.mem.eql(u8, aw.written(), m.out)) return error.RejectPartialDiffers;
        } else {
            try r;
            if (!std.mem.eql(u8, aw.written(), m.out)) {
                std.debug.print("opts {any}\nin  {any}\ngot {s}\nwant {s}\n", .{ opts, in, aw.written(), m.out });
                return error.ModelDiffers;
            }
            if (opts.invalid_utf8 == .escape_all_high_if_invalid and !valid) fuzz_driver.hit("model-all-high");
            if (opts.invalid_utf8 == .replace_per_byte and !valid) fuzz_driver.hit("model-per-byte");
            if (opts.escape_del and std.mem.findScalar(u8, in, 0x7F) != null) fuzz_driver.hit("model-del");
            if (opts.short_escapes != .all and std.mem.findAny(u8, in, "\x08\x0c") != null) fuzz_driver.hit("model-short");
            if (opts.escape_chars.len != 0 and std.mem.findAny(u8, in, opts.escape_chars) != null) fuzz_driver.hit("model-escape-chars");
        }
    }

    // depthWithin against the reference, on the raw bytes and on the same
    // bytes mapped onto a bracket/quote/escape alphabet.
    var mapped: [max_in]u8 = undefined;
    for (in, 0..) |b, i| mapped[i] = "[]{}\"\\xa"[b & 7];
    for ([_][]const u8{ in, mapped[0..n] }) |text| {
        const md = refMaxDepth(text);
        if (md >= 3) fuzz_driver.hit("deep");
        for (0..@min(md + 2, 40)) |m| {
            if (jsontext.depthWithin(text, m) != (md <= m)) return error.DepthDisagrees;
        }
        if (!jsontext.depthWithin(text, std.math.maxInt(usize))) return error.DepthRefusesAtMax;
    }

    try checkMembers(gpa, in);
}

/// `out` is a JSON string literal, ASCII / HTML-safe when asked, whose decoded
/// text is `want`.
fn checkLiteral(gpa: std.mem.Allocator, out: []const u8, want: []const u8, ascii: bool, html: bool) !void {
    for (out) |b| {
        if (b < 0x20) return error.RawControlInOutput;
        if (ascii and b >= 0x80) return error.NonAsciiInAsciiOutput;
        if (html and (b == '<' or b == '>' or b == '&')) return error.HtmlCharInOutput;
    }
    if (html and (std.mem.find(u8, out, "\xe2\x80\xa8") != null or std.mem.find(u8, out, "\xe2\x80\xa9") != null))
        return error.LineSeparatorInHtmlOutput;
    var parsed = std.json.parseFromSlice(std.json.Value, gpa, out, .{}) catch return error.OutputIsNotJson;
    defer parsed.deinit();
    const got = switch (parsed.value) {
        .string => |s| s,
        else => return error.OutputIsNotAString,
    };
    if (!std.mem.eql(u8, got, want)) {
        std.debug.print("decoded {any}\nwanted  {any}\n", .{ got, want });
        return error.DecodedTextDiffers;
    }
}

fn fuzzSmith(_: void, s: *testing.Smith) !void {
    return fuzzOne(testing.Smith, s, testing.allocator);
}

const corpus = [_][]const u8{
    testkit.fuzz.seed("plain"),
    testkit.fuzz.seed("a\"b\\c<d>&e\x7f\x00\x1f"),
    testkit.fuzz.seed("\xe2\x82\xac\xf0\x9f\x98\x80\xe2\x80\xa8\xe2\x80\xa9"),
    testkit.fuzz.seed("\xe2\x82\xf0\x9f\x98\xed\xa0\x80\xc0\xaf\xf4\x90\x80\x80\xff"),
    testkit.fuzz.seed("{\"a\":[\"\\\"[[\",{\"b\":[]}]}"),
};

test "fuzz: every option combination yields a literal that decodes to the reference text" {
    try testing.fuzz({}, fuzzSmith, .{ .corpus = &corpus });
}

test "fuzz driver: JSONTEXT_FUZZ" {
    try fuzz_driver.run(fuzzOne, .{ .prefix = "JSONTEXT_FUZZ", .name = "jsontext-string-depth" });
}

test "fuzz harness: 4000 seeds in the suite pass, and the draw reaches both halves of the input space" {
    fuzz_driver.resetReach();
    var valid_n: usize = 0;
    var ill_n: usize = 0;
    var deep_n: usize = 0;
    var many_escapes: usize = 0;
    for (0..4000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: Rng = .{ .r = prng.random() };
        fuzzOne(Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("jsontext fuzz seed {d}: {t}\n", .{ seed, err });
            return err;
        };
        // The same draw again, to classify it (`hit` has no reader outside the driver).
        var prng2 = std.Random.DefaultPrng.init(seed);
        var rng2: Rng = .{ .r = prng2.random() };
        var buf: [max_in]u8 = undefined;
        const in = buf[0..drawInput(Rng, &rng2, &buf)];
        if (std.unicode.utf8ValidateSlice(in)) valid_n += 1 else ill_n += 1;
        var mapped: [max_in]u8 = undefined;
        for (in, 0..) |b, i| mapped[i] = "[]{}\"\\xa"[b & 7];
        if (refMaxDepth(mapped[0..in.len]) >= 3) deep_n += 1;
        if (std.mem.countScalar(u8, mapped[0..in.len], '"') + std.mem.countScalar(u8, mapped[0..in.len], '\\') >= 2) many_escapes += 1;
    }
    try testing.expect(valid_n > 200 and ill_n > 1000);
    try testing.expect(deep_n > 400 and many_escapes > 1000);
}
