// SPDX-License-Identifier: MIT

//! Offline interop against the QPACK interop corpus
//! (https://github.com/qpackers/qifs, MIT) and a foreign decoder
//! (https://github.com/litespeedtech/ls-qpack `bin/interop-decode`, MIT), in
//! the format of the QUIC working group's "QPACK Offline Interop" page:
//! blocks of `stream id (u64 BE), length (u32 BE), octets`, stream 0 being the
//! encoder stream.
//!
//! THIS IS A PROGRAM, NOT A TEST. It needs the corpus and, for the second half,
//! a built ls-qpack (see `tools/README.md`). Run from the repository root:
//!
//!   zig build interop-qpack -- --qifs DIR [--decoder PATH] [--scratch DIR]
//!
//! Part 1 decodes every file under `DIR/encoded/qpack-05/` that another
//! encoder wrote (every table size, blocked-stream limit and acknowledgment
//! mode) and compares the fields with `DIR/qifs/<name>.qif`. Part 2 encodes
//! every QIF with this module's encoder, decodes it with this module's decoder
//! and, when `--decoder` is given, with the foreign one. Both parts print the
//! octets sent beside the raw field octets (compression ratio).

const std = @import("std");
const qpack = @import("qpack");

const Allocator = std.mem.Allocator;
const Io = std.Io;

const capacities = [_]u64{ 0, 256, 512, 4096 };
const blocked_limits = [_]u64{ 0, 100 };

const Pair = struct { name: []const u8, value: []const u8 };
const Section = []const Pair;

var failures: usize = 0;

fn fail(comptime fmt: []const u8, args: anytype) void {
    failures += 1;
    if (failures <= 20) std.debug.print("MISMATCH " ++ fmt ++ "\n", args);
}

/// The sections of a QIF file: `name<TAB>value` lines, blank lines between
/// sections, `#` comments. With `# stream N` comments (as ls-qpack writes)
/// sections are returned in stream order.
fn parseQif(arena: Allocator, text: []const u8) ![]Section {
    var sections: std.ArrayList(struct { id: u64, pairs: []const Pair }) = .empty;
    var pairs: std.ArrayList(Pair) = .empty;
    var id: ?u64 = null;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len == 0) {
            if (pairs.items.len != 0 or id != null) {
                try sections.append(arena, .{ .id = id orelse sections.items.len + 1, .pairs = try pairs.toOwnedSlice(arena) });
                id = null;
            }
            continue;
        }
        if (line[0] == '#') {
            if (std.mem.startsWith(u8, line, "# stream ")) id = try std.fmt.parseInt(u64, line[9..], 10);
            continue;
        }
        const tab = std.mem.findScalar(u8, line, '\t') orelse return error.BadQif;
        try pairs.append(arena, .{ .name = line[0..tab], .value = line[tab + 1 ..] });
    }
    if (pairs.items.len != 0 or id != null) try sections.append(arena, .{ .id = id orelse sections.items.len + 1, .pairs = pairs.items });
    std.mem.sort(@TypeOf(sections.items[0]), sections.items, {}, struct {
        fn less(_: void, a: @TypeOf(sections.items[0]), b: @TypeOf(sections.items[0])) bool {
            return a.id < b.id;
        }
    }.less);
    const out = try arena.alloc(Section, sections.items.len);
    for (sections.items, out) |s, *o| o.* = s.pairs;
    return out;
}

fn rawSize(sections: []const Section) usize {
    var n: usize = 0;
    for (sections) |s| for (s) |p| {
        n += p.name.len + p.value.len;
    };
    return n;
}

fn compare(label: []const u8, want: []const Section, got: []const Section) void {
    if (want.len != got.len) return fail("{s}: {d} sections, expected {d}", .{ label, got.len, want.len });
    for (want, got, 0..) |w, g, i| {
        if (w.len != g.len) return fail("{s}: section {d} has {d} fields, expected {d}", .{ label, i + 1, g.len, w.len });
        for (w, g) |a, b| {
            if (!std.mem.eql(u8, a.name, b.name) or !std.mem.eql(u8, a.value, b.value))
                return fail("{s}: section {d}: {s}={s} came back as {s}={s}", .{ label, i + 1, a.name, a.value, b.name, b.value });
        }
    }
}

/// Decode an interop file with this module's decoder.
fn decodeFile(arena: Allocator, gpa: Allocator, data: []const u8, capacity: u64, blocked: u64, sections: []?Section) !void {
    var d: qpack.Decoder = .init(gpa, .{
        .max_table_capacity = @intCast(capacity),
        .max_blocked_streams = @intCast(blocked),
        .max_field_section_size = 1 << 24,
        .max_blocked_bytes = 1 << 24,
    });
    defer d.deinit();
    // The corpus predates the zero initial capacity: the table starts at the
    // maximum, so set it.
    if (capacity != 0) {
        var tmp: [16]u8 = undefined;
        var n: usize = 0;
        var v = capacity;
        if (v < 31) {
            tmp[0] = 0x20 | @as(u8, @intCast(v));
            n = 1;
        } else {
            tmp[0] = 0x3f;
            v -= 31;
            n = 1;
            while (v >= 128) : (n += 1) {
                tmp[n] = @as(u8, @intCast(v & 127)) | 128;
                v >>= 7;
            }
            tmp[n] = @intCast(v);
            n += 1;
        }
        try d.feedEncoderStream(tmp[0..n]);
    }
    var out: std.ArrayList(u8) = .empty;
    defer out.deinit(gpa);
    var at: usize = 0;
    while (at + 12 <= data.len) {
        const stream = std.mem.readInt(u64, data[at..][0..8], .big);
        const len = std.mem.readInt(u32, data[at + 8 ..][0..4], .big);
        at += 12;
        if (len > data.len - at) return error.Truncated;
        const block = data[at..][0..len];
        at += len;
        if (stream == 0) {
            try d.feedEncoderStream(block);
            while (try d.nextUnblocked()) |u| {
                var list = try u.result;
                defer list.deinit(gpa);
                try store(arena, sections, u.stream_id, list);
            }
        } else switch (try d.decodeSection(@intCast(stream), block)) {
            .fields => |l| {
                var list = l;
                defer list.deinit(gpa);
                try store(arena, sections, stream, list);
            },
            .blocked => {},
        }
        out.clearRetainingCapacity();
        try d.writeDecoderStream(&out);
    }
    if (d.blockedCount() != 0) return error.StillBlocked;
}

fn store(arena: Allocator, sections: []?Section, stream: u64, list: qpack.HeaderList) !void {
    if (stream == 0 or stream > sections.len) return error.BadStream;
    const pairs = try arena.alloc(Pair, list.fields.len);
    for (list.fields, pairs) |f, *p| p.* = .{ .name = try arena.dupe(u8, f.name), .value = try arena.dupe(u8, f.value) };
    sections[@intCast(stream - 1)] = pairs;
}

fn complete(arena: Allocator, sections: []const ?Section) ![]Section {
    const out = try arena.alloc(Section, sections.len);
    for (sections, out) |s, *o| o.* = s orelse return error.MissingSection;
    return out;
}

fn appendBlock(gpa: Allocator, file: *std.ArrayList(u8), stream: u64, data: []const u8) !void {
    var head: [12]u8 = undefined;
    std.mem.writeInt(u64, head[0..8], stream, .big);
    std.mem.writeInt(u32, head[8..], @intCast(data.len), .big);
    try file.appendSlice(gpa, &head);
    try file.appendSlice(gpa, data);
}

/// Encode `sections` with this module; returns the file and the octets sent
/// (encoder stream and sections, block headers excluded).
fn encodeFile(gpa: Allocator, sections: []const Section, capacity: u64, blocked: u64, immediate_ack: bool, file: *std.ArrayList(u8)) !usize {
    var e: qpack.Encoder = .init(gpa, .{
        .policy = if (blocked == 0) .dynamic_no_blocking else .dynamic_blocking,
        .max_table_capacity = 1 << 20,
    });
    defer e.deinit();
    var d: qpack.Decoder = .init(gpa, .{
        .max_table_capacity = @intCast(capacity),
        .max_blocked_streams = @intCast(blocked),
        .max_field_section_size = 1 << 24,
        .max_blocked_bytes = 1 << 24,
    });
    defer d.deinit();
    var ins: std.ArrayList(u8) = .empty;
    defer ins.deinit(gpa);
    var sec: std.ArrayList(u8) = .empty;
    defer sec.deinit(gpa);
    var back: std.ArrayList(u8) = .empty;
    defer back.deinit(gpa);
    var fields: std.ArrayList(qpack.Field) = .empty;
    defer fields.deinit(gpa);
    var sent: usize = 0;
    try e.setPeerSettings(.{ .max_table_capacity = capacity, .max_blocked_streams = blocked }, &ins);
    for (sections, 1..) |s, stream| {
        fields.clearRetainingCapacity();
        for (s) |p| try fields.append(gpa, .{ .name = p.name, .value = p.value });
        sec.clearRetainingCapacity();
        try e.encodeSection(@intCast(stream), fields.items, &sec, &ins);
        // ls-qpack's interop-decode delays each encoder stream block past the
        // next section, so that sections block, but only in a file that begins
        // with a section.
        const late = blocked != 0 and file.items.len == 0;
        if (!late and ins.items.len != 0) try appendBlock(gpa, file, 0, ins.items);
        try appendBlock(gpa, file, stream, sec.items);
        if (late and ins.items.len != 0) try appendBlock(gpa, file, 0, ins.items);
        sent += ins.items.len + sec.items.len;
        if (immediate_ack) {
            try d.feedEncoderStream(ins.items);
            var list = (try d.decodeSection(@intCast(stream), sec.items)).fields;
            list.deinit(gpa);
            back.clearRetainingCapacity();
            try d.writeDecoderStream(&back);
            try e.feedDecoderStream(back.items);
        }
        ins.clearRetainingCapacity();
    }
    return sent;
}

fn payload(data: []const u8) usize {
    var n: usize = 0;
    var at: usize = 0;
    while (at + 12 <= data.len) {
        const len = std.mem.readInt(u32, data[at + 8 ..][0..4], .big);
        at += 12 + len;
        n += len;
    }
    return n;
}

const Total = struct {
    files: usize = 0,
    bad: usize = 0,
    sent: usize = 0,
    raw: usize = 0,

    fn add(t: *Total, sent: usize, raw: usize) void {
        t.files += 1;
        t.sent += sent;
        t.raw += raw;
    }
};

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    var qifs_dir: ?[]const u8 = null;
    var decoder: ?[]const u8 = null;
    var scratch: []const u8 = ".zig-cache/interop-qpack";
    var args = init.minimal.args.iterate();
    _ = args.skip();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--qifs")) {
            qifs_dir = args.next() orelse return usage();
        } else if (std.mem.eql(u8, a, "--decoder")) {
            decoder = args.next() orelse return usage();
        } else if (std.mem.eql(u8, a, "--scratch")) {
            scratch = args.next() orelse return usage();
        } else return usage();
    }
    const root_path = qifs_dir orelse return usage();

    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const keep = arena_state.allocator();
    var work: std.heap.ArenaAllocator = .init(gpa);
    defer work.deinit();

    const cwd = Io.Dir.cwd();
    var corpus = try cwd.openDir(io, root_path, .{});
    defer corpus.close(io);

    // The QIF files.
    var names: std.ArrayList([]const u8) = .empty;
    var qifs: std.StringHashMapUnmanaged([]const Section) = .empty;
    {
        var dir = try corpus.openDir(io, "qifs", .{ .iterate = true });
        defer dir.close(io);
        var it = dir.iterate();
        while (try it.next(io)) |e| {
            if (!std.mem.endsWith(u8, e.name, ".qif")) continue;
            const name = try keep.dupe(u8, e.name[0 .. e.name.len - 4]);
            const text = try dir.readFileAlloc(io, e.name, keep, .limited(1 << 26));
            try qifs.put(keep, name, try parseQif(keep, text));
            try names.append(keep, name);
        }
    }

    // Part 1: what other encoders wrote.
    var totals: std.StringHashMapUnmanaged(Total) = .empty;
    var all: Total = .{};
    {
        var enc_dir = try corpus.openDir(io, "encoded/qpack-05", .{ .iterate = true });
        defer enc_dir.close(io);
        var encoders = enc_dir.iterate();
        while (try encoders.next(io)) |enc| {
            if (enc.kind != .directory) continue;
            var dir = try enc_dir.openDir(io, enc.name, .{ .iterate = true });
            defer dir.close(io);
            var it = dir.iterate();
            while (try it.next(io)) |file| {
                const at = std.mem.find(u8, file.name, ".out.") orelse continue;
                const want = qifs.get(file.name[0..at]) orelse continue;
                var parts = std.mem.splitScalar(u8, file.name[at + 5 ..], '.');
                const capacity = try std.fmt.parseInt(u64, parts.next() orelse continue, 10);
                const blocked = try std.fmt.parseInt(u64, parts.next() orelse continue, 10);
                const ack = try std.fmt.parseInt(u64, parts.next() orelse continue, 10);
                _ = work.reset(.retain_capacity);
                const arena = work.allocator();
                const data = try dir.readFileAlloc(io, file.name, arena, .limited(1 << 26));
                const sections = try arena.alloc(?Section, want.len);
                @memset(sections, null);
                const label = try arena.print("{s}/{s}", .{ enc.name, file.name });
                const key = try keep.print("{s} t={d} b={d} ack={d}", .{ enc.name, capacity, blocked, ack });
                const gop = try totals.getOrPut(keep, key);
                if (!gop.found_existing) gop.value_ptr.* = .{};
                all.files += 1;
                decodeFile(arena, gpa, data, capacity, blocked, sections) catch |err| {
                    gop.value_ptr.bad += 1;
                    all.bad += 1;
                    fail("{s}: {t}", .{ label, err });
                    continue;
                };
                const got = complete(arena, sections) catch |err| {
                    gop.value_ptr.bad += 1;
                    all.bad += 1;
                    fail("{s}: {t}", .{ label, err });
                    continue;
                };
                const before = failures;
                compare(label, want, got);
                if (failures != before) {
                    gop.value_ptr.bad += 1;
                    all.bad += 1;
                }
                gop.value_ptr.add(payload(data), rawSize(want));
            }
        }
    }
    std.debug.print("part 1: {d} files of other encoders, {d} failed\n", .{ all.files, all.bad });
    var keys: std.ArrayList([]const u8) = .empty;
    var kit = totals.keyIterator();
    while (kit.next()) |k| try keys.append(keep, k.*);
    std.mem.sort([]const u8, keys.items, {}, struct {
        fn less(_: void, a: []const u8, b: []const u8) bool {
            return std.mem.order(u8, a, b) == .lt;
        }
    }.less);
    for (keys.items) |k| {
        const t = totals.get(k).?;
        std.debug.print("  {s}: files {d}, failed {d}, ratio {d:.3}\n", .{ k, t.files, t.bad, ratio(t) });
    }

    // Part 2: our encoder.
    try cwd.createDirPath(io, scratch);
    var ours: std.StringHashMapUnmanaged(Total) = .empty;
    var ours_keys: std.ArrayList([]const u8) = .empty;
    var foreign_files: usize = 0;
    var file: std.ArrayList(u8) = .empty;
    defer file.deinit(gpa);
    for (names.items) |name| {
        const want = qifs.get(name).?;
        for (capacities) |capacity| for (blocked_limits) |blocked| for ([_]bool{ false, true }) |ack| {
            _ = work.reset(.retain_capacity);
            const arena = work.allocator();
            file.clearRetainingCapacity();
            const label = try arena.print("ours/{s}.out.{d}.{d}.{d}", .{ name, capacity, blocked, @intFromBool(ack) });
            const sent = encodeFile(gpa, want, capacity, blocked, ack, &file) catch |err| {
                fail("{s}: encode: {t}", .{ label, err });
                continue;
            };
            const key = try keep.print("t={d} b={d} ack={d}", .{ capacity, blocked, @intFromBool(ack) });
            const gop = try ours.getOrPut(keep, key);
            if (!gop.found_existing) {
                gop.value_ptr.* = .{};
                try ours_keys.append(keep, key);
            }
            gop.value_ptr.add(sent, rawSize(want));
            const sections = try arena.alloc(?Section, want.len);
            @memset(sections, null);
            decodeFile(arena, gpa, file.items, capacity, blocked, sections) catch |err| {
                fail("{s}: {t}", .{ label, err });
                continue;
            };
            compare(label, want, try complete(arena, sections));
            if (decoder) |bin| {
                const enc_path = try arena.print("{s}/enc.bin", .{scratch});
                const out_path = try arena.print("{s}/out.qif", .{scratch});
                try cwd.writeFile(io, .{ .sub_path = enc_path, .data = file.items });
                const argv = [_][]const u8{
                    bin,  "-i",                                enc_path, "-o",                               out_path,
                    "-t", try arena.print("{d}", .{capacity}), "-s",     try arena.print("{d}", .{blocked}),
                };
                var child = try std.process.spawn(io, .{ .argv = &argv, .stdin = .close, .stdout = .ignore, .stderr = .ignore });
                const term = try child.wait(io);
                foreign_files += 1;
                if (term != .exited or term.exited != 0) {
                    fail("{s}: foreign decoder refused it", .{label});
                    continue;
                }
                const text = try cwd.readFileAlloc(io, out_path, arena, .limited(1 << 26));
                compare(label, want, try parseQif(arena, text));
            }
        };
    }
    std.debug.print("part 2: our encoder, decoded by us and {d} times by the foreign decoder\n", .{foreign_files});
    for (ours_keys.items) |k| {
        const t = ours.get(k).?;
        std.debug.print("  ours {s}: ratio {d:.3}\n", .{ k, ratio(t) });
    }
    // A run that compared nothing has proved nothing.
    if (all.files == 0) fail("no encoded file of another encoder found", .{});
    if (ours_keys.items.len == 0) fail("no qif file found", .{});
    if (decoder != null and foreign_files == 0) fail("the foreign decoder read nothing", .{});
    std.debug.print("failures: {d}\n", .{failures});
    return if (failures == 0) 0 else 1;
}

fn ratio(t: Total) f64 {
    if (t.raw == 0) return 0;
    return @as(f64, @floatFromInt(t.sent)) / @as(f64, @floatFromInt(t.raw));
}

fn usage() u8 {
    std.debug.print("usage: interop-qpack --qifs DIR [--decoder PATH] [--scratch DIR]\n", .{});
    return 2;
}
