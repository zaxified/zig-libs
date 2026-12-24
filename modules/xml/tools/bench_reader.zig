// SPDX-License-Identifier: MIT
//
// Hand-run instrument: throughput of `xml.Reader` against libexpat (MIT, the
// installed library, called through its public C API) and against `xml.parse`.
//
// Two documents, generated in memory: `sheet`, a worksheet of 100 000 rows with
// 20 cells (8.2 million tags of 0 to 3 attributes, 86 MB); `prose`, long texts
// with some references and non-ASCII letters. Every side gets it in 64 KiB pieces and
// counts elements, attributes and text bytes, which must agree. expat runs
// with namespace processing, like the reader. Best and median of 9 passes,
// after one warm-up; the reader's allocator is `smp_allocator`.
//
//   zig build-exe -O ReleaseFast -lc -lexpat --dep xml -Mmain=modules/xml/tools/bench_reader.zig \
//       --dep keyedhash -Mxml=modules/xml/src/root.zig -Mkeyedhash=modules/keyedhash/src/root.zig --cache-dir <scratch>/zc -femit-bin=<scratch>/bench_reader
//   <scratch>/bench_reader

const std = @import("std");
const xml = @import("xml");

const Parser = opaque {};
extern fn XML_ParserCreateNS(encoding: ?[*:0]const u8, separator: u8) ?*Parser;
extern fn XML_ParserFree(p: *Parser) void;
extern fn XML_SetUserData(p: *Parser, data: ?*anyopaque) void;
extern fn XML_SetElementHandler(
    p: *Parser,
    start: *const fn (?*anyopaque, [*:0]const u8, [*:null]const ?[*:0]const u8) callconv(.c) void,
    end: *const fn (?*anyopaque, [*:0]const u8) callconv(.c) void,
) void;
extern fn XML_SetCharacterDataHandler(p: *Parser, f: *const fn (?*anyopaque, [*]const u8, c_int) callconv(.c) void) void;
extern fn XML_Parse(p: *Parser, s: [*]const u8, len: c_int, final: c_int) c_int;
extern fn XML_ExpatVersion() [*:0]const u8;

const Counts = struct {
    elements: usize = 0,
    attributes: usize = 0,
    text: usize = 0,

    fn start(data: ?*anyopaque, _: [*:0]const u8, attrs: [*:null]const ?[*:0]const u8) callconv(.c) void {
        const c: *Counts = @ptrCast(@alignCast(data.?));
        c.elements += 1;
        c.attributes += std.mem.len(attrs) / 2;
    }
    fn end(_: ?*anyopaque, _: [*:0]const u8) callconv(.c) void {}
    fn chars(data: ?*anyopaque, _: [*]const u8, len: c_int) callconv(.c) void {
        const c: *Counts = @ptrCast(@alignCast(data.?));
        c.text += @intCast(len);
    }
};

const chunk = 1 << 16;

fn expat(doc: []const u8) !Counts {
    var c: Counts = .{};
    const p = XML_ParserCreateNS(null, '\n') orelse return error.OutOfMemory;
    defer XML_ParserFree(p);
    XML_SetUserData(p, &c);
    XML_SetElementHandler(p, Counts.start, Counts.end);
    XML_SetCharacterDataHandler(p, Counts.chars);
    var rest = doc;
    while (rest.len > 0) {
        const n = @min(rest.len, chunk);
        if (XML_Parse(p, rest.ptr, @intCast(n), @intFromBool(n == rest.len)) != 1) return error.ExpatRefused;
        rest = rest[n..];
    }
    return c;
}

fn reader(doc: []const u8) !Counts {
    var c: Counts = .{};
    var input: std.Io.Reader = .fixed(doc);
    var r: xml.Reader = .init(std.heap.smp_allocator, &input, .{ .buffer_size = chunk });
    defer r.deinit();
    while (true) switch (try r.next()) {
        .element_start => |e| {
            c.elements += 1;
            c.attributes += e.attributes.len;
        },
        .text => |p| c.text += p.bytes.len,
        .end_of_document => return c,
        else => {},
    };
}

fn tree(doc: []const u8) !Counts {
    var d = try xml.parse(std.heap.smp_allocator, doc, .{ .max_elements = std.math.maxInt(usize) });
    defer d.deinit();
    return .{};
}

fn measure(io: std.Io, name: []const u8, comptime f: fn ([]const u8) anyerror!Counts, doc: []const u8, tags: usize) !Counts {
    var ns: [9]u64 = undefined;
    var c = try f(doc);
    for (&ns) |*t| {
        const t0 = std.Io.Clock.awake.now(io);
        c = try f(doc);
        t.* = @intCast(t0.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
    }
    std.mem.sort(u64, &ns, {}, std.sort.asc(u64));
    const mb: f64 = @floatFromInt(doc.len);
    std.debug.print("  {s: <12} best {d: >6.1} MB/s  median {d: >6.1} MB/s  {d: >5.1} ns/tag  spread {d:.1} %\n", .{
        name,
        mb * 1000 / @as(f64, @floatFromInt(ns[0])),
        mb * 1000 / @as(f64, @floatFromInt(ns[4])),
        @as(f64, @floatFromInt(ns[4])) / @as(f64, @floatFromInt(tags)),
        100 * @as(f64, @floatFromInt(ns[8] - ns[0])) / @as(f64, @floatFromInt(ns[0])),
    });
    return c;
}

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    std.debug.print("{s}\n", .{XML_ExpatVersion()});
    var doc: std.Io.Writer.Allocating = .init(gpa);
    defer doc.deinit();
    const w = &doc.writer;
    for ([_][]const u8{ "sheet", "prose" }) |kind| {
        doc.clearRetainingCapacity();
        if (kind[0] == 's') {
            try w.writeAll("<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\n<worksheet " ++
                "xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>");
            for (1..100_001) |i| {
                try w.print("<row r=\"{d}\">", .{i});
                for ("ABCDEFGHIJKLMNOPQRST", 0..) |col, k|
                    try w.print("<c r=\"{c}{d}\" s=\"3\" t=\"s\"><v>{d}</v></c>", .{ col, i, (i * 7 + k) % 1000 });
                try w.writeAll("</row>");
            }
            try w.writeAll("</sheetData></worksheet>");
        } else {
            try w.writeAll("<doc>");
            for (0..20_000) |_| {
                try w.writeAll("<p class=\"body\">");
                for (0..8) |_| try w.writeAll("The quick brown fox jumps over the lazy dog, twice a day; " ++
                    "p\u{159}\u{ed}li\u{161} \u{17e}lu\u{165}ou\u{10d}k\u{fd} k\u{16f}\u{148} &amp; other animals.\n");
                try w.writeAll("</p>");
            }
            try w.writeAll("</doc>");
        }
        const s = doc.written();
        std.debug.print("{s}: {d:.1} MB\n", .{ kind, @as(f64, @floatFromInt(s.len)) / 1e6 });
        const tags = std.mem.countScalar(u8, s, '<');
        const a = try measure(init.io, "libexpat", expat, s, tags);
        const b = try measure(init.io, "xml.Reader", reader, s, tags);
        _ = try measure(init.io, "xml.parse", tree, s, tags);
        if (!std.meta.eql(a, b)) return error.CountsDiffer;
        std.debug.print("  {d} elements, {d} attributes\n", .{ b.elements, b.attributes });
    }
}
