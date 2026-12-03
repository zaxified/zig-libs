// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for pgtypes (P3.g, 2026-12-02).
//!
//! Inputs are the server's own values and receive inputs recorded by
//! `tools/interop.zig` (`testdata/values.tsv`, `testdata/recv.tsv`), with
//! their type OIDs and the recorded registry of user types, damaged (0-3
//! octets changed, half of the time where the structure is, maybe cut short)
//! or not. Each harness is generic over its source of choices (`S`).
//!
//! - `pgtypes-binary`: `decode(binary)` of a damaged value. Oracles: what is
//!   accepted re-encodes to bytes that decode again and re-encode to the
//!   same bytes (the server's receive leaves its own send form alone); its
//!   text, where the text is the server's (`textIsServers`), reads back and
//!   formats to the same text; and that text read back encodes to the same
//!   binary (the two formats agree), except where the text cannot carry the
//!   value (an anonymous record's or anyarray's element types).
//! - `pgtypes-text`: `decode(text)` of a damaged server text. Oracles: what
//!   is accepted formats to a text that reads back to the same text, and
//!   (where the text is the server's) encodes to binary that decodes and
//!   formats to that text again.
//! - `pgtypes-map`: an accepted value through `map.as` into Zig types and
//!   through `bind`/`bindFor`. Oracle: no panic, no leak; `column` into a
//!   scalar or calendar parts (its direct paths) gives what `as` gives over a
//!   decode, value or error; a binary parameter
//!   `bind` writes decodes as its type to the value's own encoding. A caller
//!   codec (`RawHook`, binary) gets a column's bytes exactly as they came,
//!   a decoded value as its own encoding, and writes its bytes as the
//!   parameter unchanged.
//!
//! Driver: `PGTYPES_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver;
//! `_ONLY` selects a harness by name, `_MS`, `_SEEDFILE`, `_INPUT` as
//! documented there).

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const decimal = @import("decimal");
const datefmt = @import("datefmt");
const pgtypes = @import("root.zig");
const replay = @import("replay_test.zig");
const Value = pgtypes.Value;
const oid = pgtypes.oid;

const Writer = std.Io.Writer;

/// One recorded value: its type, the server's text (null for a receive
/// input the server refused) and binary bytes.
const Sample = struct { t: u32, text: ?[]const u8, bin: []const u8 };

/// Both transcripts, decoded from hex once.
const Corpus = struct {
    arena: std.heap.ArenaAllocator,
    samples: []const Sample,
    /// The samples of a type without a codec (their text passes through).
    passed: []const Sample,

    var cached: ?Corpus = null;

    fn get() *const Corpus {
        if (cached == null) cached = load() catch @panic("pgtypes fuzz: cannot read the transcripts");
        return &cached.?;
    }

    fn load() !Corpus {
        // The corpus lives for the process (the harness runs per seed).
        var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator); // global-alloc-ok: test-only corpus, decoded once per process
        const a = arena.allocator();
        var list: std.ArrayList(Sample) = .empty;
        for ([_][]const u8{ replay.values_tsv, replay.recv_tsv }, 0..) |tsv, which| {
            var lines = std.mem.splitScalar(u8, tsv, '\n');
            while (lines.next()) |line| {
                if (line.len == 0) continue;
                var f = std.mem.splitScalar(u8, line, '\t');
                const t = try std.fmt.parseInt(u32, f.next().?, 10);
                const first = try unhex(a, f.next().?);
                const second = f.next().?;
                if (which == 0) {
                    try list.append(a, .{ .t = t, .text = first, .bin = try unhex(a, second) });
                } else {
                    const text = if (std.mem.eql(u8, second, "-")) null else try unhex(a, second);
                    try list.append(a, .{ .t = t, .text = text, .bin = first });
                }
            }
        }
        var passed: std.ArrayList(Sample) = .empty;
        for (list.items) |s| if (!pgtypes.supports(s.t)) try passed.append(a, s);
        return .{ .arena = arena, .samples = list.items, .passed = passed.items };
    }

    fn unhex(a: std.mem.Allocator, h: []const u8) ![]u8 {
        const out = try a.alloc(u8, h.len / 2);
        _ = try std.fmt.hexToBytes(out, h);
        return out;
    }
};

/// `template` into `buf` with 0-3 octets damaged (half of them within the
/// first 24 bytes, where headers are) and maybe truncated.
fn damage(src: anytype, buf: []u8, template: []const u8) usize {
    var n = @min(template.len, buf.len);
    @memcpy(buf[0..n], template[0..n]);
    if (src.valueRangeAtMost(u8, 0, 3) == 0) return n; // the genuine bytes
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        if (n == 0) break;
        const at = if (src.value(bool)) src.index(@min(n, 24)) else src.index(n);
        buf[at] = switch (src.valueRangeAtMost(u8, 0, 3)) {
            0 => buf[at] +% 1,
            1 => buf[at] -% 1,
            else => src.value(u8),
        };
    }
    if (src.valueRangeAtMost(u8, 0, 4) == 0) n = src.index(n + 1);
    return n;
}

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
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

fn encoded(a: std.mem.Allocator, v: Value) ![]const u8 {
    var w: Writer.Allocating = .init(a);
    try pgtypes.encodeBinary(&w.writer, v);
    return w.written();
}

fn formatted(a: std.mem.Allocator, v: Value) ![]const u8 {
    var w: Writer.Allocating = .init(a);
    try pgtypes.formatText(&w.writer, v);
    return w.written();
}

/// The text cannot carry what the binary does: an anonymous record's field
/// types, anyarray's element type (and arrays of anonymous records).
fn textLosesTypes(t: u32) bool {
    return t == oid.record or t == oid._record or t == oid.anyarray or t == oid.anycompatiblearray;
}

/// A value only the server's binary input takes, whose text its text input
/// refuses (observed; SPEC.md): a snapshot with a transaction equal to
/// xmax, and a
/// finite interval whose time part is the smallest i64 (its text overflows
/// on the way back). Inside an array, record or range as well.
fn binaryOnly(v: Value) bool {
    return switch (v) {
        .snapshot => |x| for (x.xip) |i| {
            if (i == x.xmax) break true;
        } else false,
        .interval => |x| x.micros == std.math.minInt(i64) and !x.eql(pgtypes.time.Interval.neg_infinity),
        // A box whose corners are equal prints as a point, which text input
        // makes a point of.
        .cube => |x| !x.point and x.coords.len % 2 == 0 and blk: {
            const d = x.coords.len / 2;
            for (x.coords[0..d], x.coords[d..]) |p, q| if (p != q) break :blk false;
            break :blk true;
        },
        // Binary input keeps a repeated word and takes position 0; text
        // input joins the one and refuses the other.
        .tsvector => |x| for (x.lexemes, 0..) |lx, i| {
            if (i > 0 and std.mem.eql(u8, x.lexemes[i - 1].word, lx.word)) break true;
            if (lx.positions.len > 0 and lx.positions[0].pos == 0) break true;
        } else false,
        // Text input takes an operand of 2046 bytes, not 2047, and at most
        // 32 operators pending (a long run of `!`; 30 here, to be safe).
        .tsquery => |x| blk: {
            var run: usize = 0;
            for (x.items) |it| switch (it) {
                .operand => |o| {
                    if (o.word.len > pgtypes.textsearch.max_query_word) break :blk true;
                    run = 0;
                },
                .operator => |o| if (o.op == .not) {
                    run += 1;
                    if (run >= 30) break :blk true;
                } else {
                    run = 0;
                },
            };
            break :blk false;
        },
        .array => |x| for (x.items) |it| {
            if (it) |e| if (binaryOnly(e)) break true;
        } else false,
        .record => |x| for (x.fields) |f| {
            if (f.value) |e| if (binaryOnly(e)) break true;
        } else false,
        .range => |x| (if (x.lower) |b| binaryOnly(b.*) else false) or (if (x.upper) |b| binaryOnly(b.*) else false),
        .multirange => |x| for (x.ranges) |r| {
            if (binaryOnly(.{ .range = r })) break true;
        } else false,
        else => false,
    };
}

fn fail(comptime fmt: []const u8, args: anytype) error{FuzzOracle} {
    std.debug.print("pgtypes fuzz: " ++ fmt ++ "\n", args);
    return error.FuzzOracle;
}

/// Checks the text oracle on `v` (read from either format as type `t`):
/// its text reads back to the same text, and that value encodes to binary
/// that reads and formats the same.
fn checkText(a: std.mem.Allocator, reg: *const pgtypes.Registry, t: u32, v: Value) !void {
    if (!reg.textIsServers(t) or binaryOnly(v)) return;
    const s = try formatted(a, v);
    const v2 = reg.decode(a, t, .text, s) catch |e| return fail("oid {d}: its own text {s} refused: {t}", .{ t, s, e });
    const s2 = try formatted(a, v2);
    if (!std.mem.eql(u8, s, s2)) return fail("oid {d}: text {s} reads back as {s}", .{ t, s, s2 });
    if (textLosesTypes(t)) return;
    const b = try encoded(a, v2);
    const v3 = reg.decode(a, t, .binary, b) catch |e| return fail("oid {d}: binary of text {s} refused: {t}", .{ t, s, e });
    const s3 = try formatted(a, v3);
    if (!std.mem.eql(u8, s, s3)) return fail("oid {d}: text {s} through binary reads as {s}", .{ t, s, s3 });
}

// ── pgtypes-binary ──────────────────────────────────────────────────────────

const BinaryLabel = enum { accepted, refused, genuine_accepted, user_type, container, text_checked };
const BinaryMark = Marker(BinaryLabel);

fn fuzzBinary(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const corpus = Corpus.get();
    const s = corpus.samples[src.index(corpus.samples.len)];
    var reg = try replay.loadRegistryIn(gpa);
    defer reg.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: [4096]u8 = undefined;
    const n = damage(src, &buf, s.bin);
    const v = reg.decode(a, s.t, .binary, buf[0..n]) catch {
        BinaryMark.mark(.refused);
        return;
    };
    BinaryMark.mark(.accepted);
    if (n == s.bin.len and std.mem.eql(u8, buf[0..n], s.bin)) BinaryMark.mark(.genuine_accepted);
    if (reg.get(s.t) != null) BinaryMark.mark(.user_type);
    switch (v) {
        .array, .range, .multirange, .record => BinaryMark.mark(.container),
        else => {},
    }
    const b1 = try encoded(a, v);
    const v2 = reg.decode(a, s.t, .binary, b1) catch |e| return fail("oid {d}: re-encoded {x} (from {x}) refused: {t}", .{ s.t, b1, buf[0..n], e });
    const b2 = try encoded(a, v2);
    if (!std.mem.eql(u8, b1, b2)) return fail("oid {d}: {x} re-encodes as {x}, then {x}", .{ s.t, buf[0..n], b1, b2 });
    if (reg.textIsServers(s.t)) BinaryMark.mark(.text_checked);
    try checkText(a, &reg, s.t, v);
}

// ── pgtypes-text ────────────────────────────────────────────────────────────

const TextLabel = enum { accepted, refused, passed_through, text_checked };
const TextMark = Marker(TextLabel);

fn fuzzText(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const corpus = Corpus.get();
    // One in eight from the few samples whose text passes through.
    const from = if (src.valueRangeAtMost(u8, 0, 7) == 0) corpus.passed else corpus.samples;
    const s = from[src.index(from.len)];
    const text = s.text orelse return;
    var reg = try replay.loadRegistryIn(gpa);
    defer reg.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: [4096]u8 = undefined;
    const n = damage(src, &buf, text);
    const v = reg.decode(a, s.t, .text, buf[0..n]) catch {
        TextMark.mark(.refused);
        return;
    };
    TextMark.mark(.accepted);
    if (!reg.supports(s.t)) {
        // Passed through: the text itself; an array of such formats to a
        // text that reads back the same (its quoting may change).
        TextMark.mark(.passed_through);
        const out = try formatted(a, v);
        if (v == .text) {
            if (!std.mem.eql(u8, out, buf[0..n])) return fail("oid {d}: passed-through {s} formats as {s}", .{ s.t, buf[0..n], out });
            return;
        }
        const v2 = reg.decode(a, s.t, .text, out) catch |e| return fail("oid {d}: its own text {s} refused: {t}", .{ s.t, out, e });
        const out2 = try formatted(a, v2);
        if (!std.mem.eql(u8, out, out2)) return fail("oid {d}: text {s} reads back as {s}", .{ s.t, out, out2 });
        return;
    }
    if (reg.textIsServers(s.t)) TextMark.mark(.text_checked);
    try checkText(a, &reg, s.t, v);
}

// ── pgtypes-map ─────────────────────────────────────────────────────────────

const MapLabel = enum { as_ok, as_refused, bound_binary, bound_text, bound_for, hook_value, hook_text, column_ok, column_refused };
const MapMark = Marker(MapLabel);

fn tryAs(comptime F: type, a: std.mem.Allocator, reg: *const pgtypes.Registry, v: ?Value) void {
    if (pgtypes.as(F, a, reg, v)) |_| MapMark.mark(.as_ok) else |_| MapMark.mark(.as_refused);
}

/// A caller codec that keeps what it is given: the type, format and bytes.
const RawHook = struct {
    type: u32,
    format: pgtypes.Format,
    bytes: []const u8,
    pub const pg_binary = true;

    pub fn pgDecode(_: std.mem.Allocator, type_oid: u32, format: pgtypes.Format, bytes: []const u8) pgtypes.map.ScanError!RawHook {
        return .{ .type = type_oid, .format = format, .bytes = bytes };
    }

    pub fn pgEncode(self: RawHook, w: *std.Io.Writer, _: u32, format: pgtypes.Format) pgtypes.map.EncodeError!void {
        if (format != self.format) return error.TypeMismatch;
        try w.writeAll(self.bytes);
    }
};

fn sameValue(comptime F: type, x: F, y: F) bool {
    return switch (@typeInfo(F)) {
        .optional => |o| if (x) |xv| (if (y) |yv| sameValue(o.child, xv, yv) else false) else y == null,
        .float => (std.math.isNan(x) and std.math.isNan(y)) or x == y,
        else => std.meta.eql(x, y),
    };
}

/// `column`'s direct paths (scalars decoded into the field, calendar parts
/// filled in place) give what `as` gives over a decode: the value or the error.
fn sameColumn(comptime F: type, a: std.mem.Allocator, reg: *const pgtypes.Registry, t: u32, bytes: []const u8) !void {
    const direct = pgtypes.map.column(F, a, reg, t, .binary, bytes);
    const general: pgtypes.map.ScanError!F = if (reg.decode(a, t, .binary, bytes)) |v| pgtypes.as(F, a, reg, v) else |e| e;
    if (general) |g| {
        const d = direct catch |e| return fail("oid {d}: column({s}) refused ({t}), as gives a value", .{ t, @typeName(F), e });
        if (!sameValue(F, d, g)) return fail("oid {d}: column({s}) differs from as", .{ t, @typeName(F) });
        MapMark.mark(.column_ok);
    } else |e| {
        if (direct) |_| return fail("oid {d}: column({s}) gives a value, as refuses ({t})", .{ t, @typeName(F), e }) else |de| if (de != e)
            return fail("oid {d}: column({s}) refuses with {t}, as with {t}", .{ t, @typeName(F), de, e });
        MapMark.mark(.column_refused);
    }
}

fn fuzzMap(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    const corpus = Corpus.get();
    const s = corpus.samples[src.index(corpus.samples.len)];
    var reg = try replay.loadRegistryIn(gpa);
    defer reg.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var buf: [4096]u8 = undefined;
    const n = damage(src, &buf, s.bin);
    // A caller codec takes the column's bytes as they came, whatever they are.
    const raw = try pgtypes.map.column(RawHook, a, &reg, s.t, .binary, buf[0..n]);
    if (raw.format != .binary or !std.mem.eql(u8, raw.bytes, buf[0..n])) return fail("oid {d}: a caller codec got other bytes", .{s.t});
    switch (src.valueRangeAtMost(u8, 0, 7)) {
        0 => try sameColumn(i16, a, &reg, s.t, buf[0..n]),
        1 => try sameColumn(?i64, a, &reg, s.t, buf[0..n]),
        2 => try sameColumn(u32, a, &reg, s.t, buf[0..n]),
        3 => try sameColumn(f32, a, &reg, s.t, buf[0..n]),
        4 => try sameColumn(?f64, a, &reg, s.t, buf[0..n]),
        5 => try sameColumn(bool, a, &reg, s.t, buf[0..n]),
        6 => try sameColumn(f16, a, &reg, s.t, buf[0..n]),
        else => try sameColumn(?datefmt.DateParts, a, &reg, s.t, buf[0..n]),
    }
    const v = reg.decode(a, s.t, .binary, buf[0..n]) catch return;
    // A decoded value: as its own encoding (a passed-through text as text).
    if (pgtypes.as(?RawHook, a, &reg, v)) |h| {
        const want: []const u8 = if (v == .text) v.text else try encoded(a, v);
        if (h.?.format != (if (v == .text) pgtypes.Format.text else .binary) or !std.mem.eql(u8, h.?.bytes, want))
            return fail("oid {d}: a caller codec got {x}, not {x}", .{ s.t, h.?.bytes, want });
        if (v == .text) MapMark.mark(.hook_text) else MapMark.mark(.hook_value);
    } else |e| return fail("oid {d}: as(RawHook) refused: {t}", .{ s.t, e });
    // Array items and record fields through the same codec.
    if (src.valueRangeAtMost(u8, 0, 1) == 0) tryAs([]const ?RawHook, a, &reg, v) else tryAs(struct { a: ?RawHook, b: ?RawHook = null }, a, &reg, v);
    // The codec's bytes go as the parameter, unchanged, under the sample's type.
    var hb = try pgtypes.bindFor(gpa, &.{s.t}, .{raw});
    defer hb.deinit(gpa);
    if (hb.formats[0] != .binary or !std.mem.eql(u8, hb.values[0].?, raw.bytes)) return fail("oid {d}: a caller codec's parameter changed", .{s.t});
    const maybe: ?Value = if (src.valueRangeAtMost(u8, 0, 7) == 0) null else v;
    switch (src.valueRangeAtMost(u8, 0, 11)) {
        0 => tryAs(i16, a, &reg, maybe),
        1 => tryAs(?i64, a, &reg, maybe),
        2 => tryAs(u32, a, &reg, maybe),
        3 => tryAs(f32, a, &reg, maybe),
        4 => tryAs(?f64, a, &reg, maybe),
        5 => tryAs([]const u8, a, &reg, maybe),
        6 => tryAs(?decimal.Decimal, a, &reg, maybe),
        7 => tryAs(datefmt.DateParts, a, &reg, maybe),
        8 => tryAs([]const ?i32, a, &reg, maybe),
        9 => tryAs(struct { a: ?i32, b: ?[]const u8 }, a, &reg, maybe),
        10 => tryAs([16]u8, a, &reg, maybe),
        else => tryAs(Value, a, &reg, maybe),
    }
    // bind: the value as a parameter of its own type.
    var bound = try pgtypes.bind(gpa, .{v});
    defer bound.deinit(gpa);
    if (binaryOnly(v)) return;
    if (bound.formats[0] == .binary) {
        MapMark.mark(.bound_binary);
        const back = reg.decode(a, bound.types[0], .binary, bound.values[0].?) catch |e|
            return fail("oid {d}: bound as {d}, refused: {t}", .{ s.t, bound.types[0], e });
        const want = try encoded(a, v);
        const got = try encoded(a, back);
        if (!std.mem.eql(u8, want, got)) return fail("oid {d}: bound {x}, reads back as {x}", .{ s.t, want, got });
    } else MapMark.mark(.bound_text);
    // bindFor: the value converted to a parameter of the sample's type.
    if (pgtypes.bindFor(gpa, &.{s.t}, .{v})) |b| {
        var bf = b;
        defer bf.deinit(gpa);
        MapMark.mark(.bound_for);
        if (bf.formats[0] == .binary) _ = reg.decode(a, s.t, .binary, bf.values[0].?) catch |e|
            return fail("oid {d}: bindFor wrote bytes its type refuses: {t}", .{ s.t, e });
    } else |_| {}
}

// ── driver ──────────────────────────────────────────────────────────────────

test "fuzz driver: PGTYPES_FUZZ (binary)" {
    try fuzz_driver.run(fuzzBinary, .{ .prefix = "PGTYPES_FUZZ", .name = "pgtypes-binary" });
}

test "fuzz driver: PGTYPES_FUZZ (text)" {
    try fuzz_driver.run(fuzzText, .{ .prefix = "PGTYPES_FUZZ", .name = "pgtypes-text" });
}

test "fuzz driver: PGTYPES_FUZZ (map)" {
    try fuzz_driver.run(fuzzMap, .{ .prefix = "PGTYPES_FUZZ", .name = "pgtypes-map" });
}

test "fuzz harness: binary, 600 seeds, reaches every outcome" {
    try BinaryMark.reach(fuzzBinary, "pgtypes-binary", 600);
}

test "fuzz harness: text, 600 seeds, reaches every outcome" {
    try TextMark.reach(fuzzText, "pgtypes-text", 600);
}

test "fuzz harness: map, 600 seeds, reaches every outcome" {
    try MapMark.reach(fuzzMap, "pgtypes-map", 600);
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: binary, text and map never panic" {
    try testing.fuzz({}, smith(fuzzBinary), .{});
    try testing.fuzz({}, smith(fuzzText), .{});
    try testing.fuzz({}, smith(fuzzMap), .{});
}
