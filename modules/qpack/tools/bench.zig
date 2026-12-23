// SPDX-License-Identifier: MIT

//! `zig build bench-qpack` — this module's encoder and decoder against
//! ls-qpack (https://github.com/litespeedtech/ls-qpack, MIT) over request and
//! response field sections of the QPACK interop corpus
//! (https://github.com/qpackers/qifs, MIT). Neither is vendored:
//!
//!   LSQPACK_DIR=<ls-qpack checkout> QIFS_DIR=<qifs checkout> \
//!       zig build bench-qpack
//!
//! One op is a whole connection: a fresh encoder or decoder and every section
//! of the set. `static` rows use no dynamic table. `dyn` rows use a 4096-octet
//! table, 100 blocked streams, and acknowledge every section that references
//! the table at once. Decode rows run both decoders over the octets this
//! module's encoder wrote. ls-qpack is compiled from source with
//! `-O3 -march=native`. The octets each encoder sends are printed beside the
//! times: the two make different insertion choices.

const std = @import("std");
const bench = @import("benchkit");
const Work = bench.Work(Op);
const qpack = @import("qpack");

const Allocator = std.mem.Allocator;
const bench_name = "bench-qpack";
const work_dir = ".zig-cache/bench-qpack";
const capacity = 4096;
const blocked = 100;

const Op = enum {
    enc_static_req,
    enc_static_resp,
    enc_dyn_req,
    enc_dyn_resp,
    dec_static_req,
    dec_static_resp,
    dec_dyn_req,
    dec_dyn_resp,
};

const Set = struct {
    sections: []const []const qpack.Field,
    /// The offline-interop blocks of this module's encoder, without and with
    /// the dynamic table.
    static: []const u8,
    dyn: []const u8,
};

const Ctx = struct {
    gpa: Allocator,
    sets: [2]Set,
    ins: std.ArrayList(u8) = .empty,
    sec: std.ArrayList(u8) = .empty,
    back: std.ArrayList(u8) = .empty,
    /// Octets the last encode op sent.
    sent: usize = 0,
    op: Op = undefined,
};

fn appendBlock(gpa: Allocator, file: *std.ArrayList(u8), stream: u64, data: []const u8) !void {
    var head: [12]u8 = undefined;
    std.mem.writeInt(u64, head[0..8], stream, .big);
    std.mem.writeInt(u32, head[8..], @intCast(data.len), .big);
    try file.appendSlice(gpa, &head);
    try file.appendSlice(gpa, data);
}

/// A Section Acknowledgment (RFC 9204 4.4.1).
fn acknowledgment(buf: *[12]u8, stream: u64) []const u8 {
    if (stream < 127) {
        buf[0] = 0x80 | @as(u8, @intCast(stream));
        return buf[0..1];
    }
    buf[0] = 0xff;
    var v = stream - 127;
    var n: usize = 1;
    while (v >= 128) : (n += 1) {
        buf[n] = 0x80 | @as(u8, @truncate(v));
        v >>= 7;
    }
    buf[n] = @intCast(v);
    return buf[0 .. n + 1];
}

/// One encoder over all `sections`; returns the fields encoded. With `file`,
/// also records the blocks.
fn encode(x: *Ctx, sections: []const []const qpack.Field, table: u64, file: ?*std.ArrayList(u8)) !usize {
    var e: qpack.Encoder = .init(x.gpa, .{
        .policy = if (table == 0) .static_only else .dynamic_blocking,
        .max_table_capacity = capacity,
    });
    defer e.deinit();
    x.ins.clearRetainingCapacity();
    try e.setPeerSettings(.{ .max_table_capacity = table, .max_blocked_streams = if (table == 0) 0 else blocked }, &x.ins);
    var sent: usize = 0;
    var fields: usize = 0;
    for (sections, 1..) |s, stream| {
        x.sec.clearRetainingCapacity();
        try e.encodeSection(@intCast(stream), s, &x.sec, &x.ins);
        // The first round also carries what the settings wrote.
        sent += x.ins.items.len + x.sec.items.len;
        fields += s.len;
        if (file) |f| {
            if (x.ins.items.len != 0) try appendBlock(x.gpa, f, 0, x.ins.items);
            try appendBlock(x.gpa, f, stream, x.sec.items);
        }
        x.ins.clearRetainingCapacity();
        if (x.sec.items[0] != 0) {
            var buf: [12]u8 = undefined;
            try e.feedDecoderStream(acknowledgment(&buf, stream));
        }
        std.mem.doNotOptimizeAway(x.sec.items.ptr);
    }
    x.sent = sent;
    return fields;
}

/// One decoder over `blocks`; returns the octets of names and values.
fn decode(x: *Ctx, blocks: []const u8, table: u32) !usize {
    var d: qpack.Decoder = .init(x.gpa, .{ .max_table_capacity = table, .max_blocked_streams = blocked });
    defer d.deinit();
    var at: usize = 0;
    var produced: usize = 0;
    while (at + 12 <= blocks.len) {
        const stream = std.mem.readInt(u64, blocks[at..][0..8], .big);
        const len = std.mem.readInt(u32, blocks[at + 8 ..][0..4], .big);
        at += 12;
        const block = blocks[at..][0..len];
        at += len;
        if (stream == 0) {
            try d.feedEncoderStream(block);
            continue;
        }
        var list = switch (try d.decodeSection(@intCast(stream), block)) {
            .fields => |l| l,
            .blocked => return error.UnexpectedBlocked,
        };
        defer list.deinit(x.gpa);
        for (list.fields) |f| produced += f.name.len + f.value.len;
        std.mem.doNotOptimizeAway(list.fields.ptr);
        x.back.clearRetainingCapacity();
        try d.writeDecoderStream(&x.back);
    }
    return produced;
}

fn run(x: *Ctx) !usize {
    return switch (x.op) {
        .enc_static_req => encode(x, x.sets[0].sections, 0, null),
        .enc_static_resp => encode(x, x.sets[1].sections, 0, null),
        .enc_dyn_req => encode(x, x.sets[0].sections, capacity, null),
        .enc_dyn_resp => encode(x, x.sets[1].sections, capacity, null),
        .dec_static_req => decode(x, x.sets[0].static, 0),
        .dec_static_resp => decode(x, x.sets[1].static, 0),
        .dec_dyn_req => decode(x, x.sets[0].dyn, capacity),
        .dec_dyn_resp => decode(x, x.sets[1].dyn, capacity),
    };
}

fn once(x: *Ctx) usize {
    return run(x) catch |e| std.debug.panic("{s}: {t}", .{ bench_name, e });
}

/// The sections of a QIF file: `name<TAB>value` lines, a blank line after each
/// section, `#` comments. Also writes the binary form the C side reads.
fn load(arena: Allocator, text: []const u8, bin: *std.ArrayList(u8)) ![]const []const qpack.Field {
    var sections: std.ArrayList([]const qpack.Field) = .empty;
    var fields: std.ArrayList(qpack.Field) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (line.len != 0 and line[0] == '#') continue;
        if (line.len != 0) {
            const tab = std.mem.findScalar(u8, line, '\t') orelse return error.BadQif;
            try fields.append(arena, .{ .name = line[0..tab], .value = line[tab + 1 ..] });
            continue;
        }
        if (fields.items.len == 0) continue;
        var word: [4]u8 = undefined;
        std.mem.writeInt(u32, &word, @intCast(fields.items.len), .little);
        try bin.appendSlice(arena, &word);
        for (fields.items) |f| {
            std.mem.writeInt(u16, word[0..2], @intCast(f.name.len), .little);
            std.mem.writeInt(u16, word[2..4], @intCast(f.value.len), .little);
            try bin.appendSlice(arena, &word);
            try bin.appendSlice(arena, f.name);
            try bin.appendSlice(arena, f.value);
        }
        try sections.append(arena, try fields.toOwnedSlice(arena));
    }
    return sections.items;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    const lsqpack = init.environ_map.get("LSQPACK_DIR");
    const qifs = init.environ_map.get("QIFS_DIR");
    if (lsqpack == null or qifs == null) {
        std.debug.print("{s}: set LSQPACK_DIR (ls-qpack checkout) and QIFS_DIR (qifs checkout)\n", .{bench_name});
        return 2;
    }
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var ctx: Ctx = .{ .gpa = std.heap.smp_allocator, .sets = undefined };
    const names = [2][]const u8{ "req", "resp" };
    for (&ctx.sets, names) |*set, name| {
        const path = try arena.print("{s}/qifs/fb-{s}.qif", .{ qifs.?, name });
        const text = try cwd.readFileAlloc(io, path, arena, .limited(1 << 26));
        var bin: std.ArrayList(u8) = .empty;
        set.sections = try load(arena, text, &bin);
        try dir.writeFile(io, .{ .sub_path = try arena.print("{s}.bin", .{name}), .data = bin.items });
        for ([_]u32{ 0, capacity }) |table| {
            var file: std.ArrayList(u8) = .empty;
            defer file.deinit(ctx.gpa);
            _ = try encode(&ctx, set.sections, table, &file);
            const blocks = try arena.dupe(u8, file.items);
            if (table == 0) set.static = blocks else set.dyn = blocks;
            try dir.writeFile(io, .{ .sub_path = try arena.print("{s}.{d}.enc", .{ name, table }), .data = blocks });
        }
    }

    const src = "modules/qpack/tools/c_bench/foreign_bench.c";
    const c_exe = try bench.buildForeign(arena, io, bench_name, &.{ "zig", "cc" }, abs, src, &.{
        try arena.print("{s}/lsqpack.c", .{lsqpack.?}),
        try arena.print("{s}/deps/xxhash/xxhash.c", .{lsqpack.?}),
        try arena.print("-I{s}", .{lsqpack.?}),
        try arena.print("-I{s}/deps/xxhash", .{lsqpack.?}),
        "-DNDEBUG",
    });
    try bench.foreignOnce(arena, io, bench_name, c_exe, abs, "interop");

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    const ref_sizes = try dir.readFileAlloc(io, "ref_sizes.txt", arena, .limited(1 << 12));
    var ref_lines = std.mem.tokenizeScalar(u8, ref_sizes, '\n');
    for ([_]Op{ .enc_static_req, .enc_static_resp, .enc_dyn_req, .enc_dyn_resp }, 0..) |op, i| {
        ctx.op = op;
        _ = try run(&ctx);
        const line = ref_lines.next() orelse return error.BadForeignOutput;
        const space = std.mem.findScalar(u8, line, ' ') orelse return error.BadForeignOutput;
        const theirs = try std.fmt.parseInt(usize, line[space + 1 ..], 10);
        var raw: usize = 0;
        for (ctx.sets[i % 2].sections) |s| for (s) |f| {
            raw += f.name.len + f.value.len;
        };
        try w.print("octets {t}: ours {d}, ls-qpack {d}, names+values {d} (ratio {d:.3} / {d:.3})\n", .{
            op,
            ctx.sent,
            theirs,
            raw,
            @as(f64, @floatFromInt(ctx.sent)) / @as(f64, @floatFromInt(raw)),
            @as(f64, @floatFromInt(theirs)) / @as(f64, @floatFromInt(raw)),
        });
    }

    var ws: std.ArrayList(Work) = .empty;
    inline for (@typeInfo(Op).@"enum".field_names, @typeInfo(Op).@"enum".field_values) |f_name, f_value| {
        try ws.append(arena, .{ .name = f_name, .op = @fromBackingInt(@intCast(f_value)), .ref = f_name });
    }
    const s = try bench.drive(io, arena, .{ .name = bench_name, .exes = &.{c_exe}, .abs = abs, .filters = filters, .rounds = rounds }, &ctx, once, ws.items, w);
    try w.print("reference: {s}\nours/ls-qpack: worst {d:.3}, best {d:.3}\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    try w.flush();
    return 0;
}
