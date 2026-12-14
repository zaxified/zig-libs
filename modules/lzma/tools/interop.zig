// SPDX-License-Identifier: MIT

//! Differential oracle against liblzma 5.8.1 (built from the pinned XZ Utils
//! clone by `build-oracle.sh`, driven as a black box through `c_oracle/lzref.c`),
//! against the `xz` command-line program installed on the machine, and against
//! Python's `lzma` module (liblzma as shipped).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build interop-lzma` runs it,
//! `zig build check-interop` only compiles it. From the repository root:
//!
//!   zig build interop-lzma                 # live comparison, all shapes
//!   zig build interop-lzma -- --capture    # ... and rewrite src/testdata/
//!   zig build interop-lzma -- --quick      # fewer presets / shapes / mutants
//!   zig build interop-lzma -- --decoder    # the decoder checks only
//!
//! What it checks, per input shape (`lzma.interop_corpus`):
//!   1. decoder: our decoder returns the input from streams made by liblzma
//!      (xz with every check type, .lzma, raw LZMA1 with and without the end
//!      marker, raw LZMA2), by the `xz` program (multi-block, threaded) and by
//!      Python's `lzma` (FORMAT_XZ, FORMAT_ALONE, FORMAT_RAW);
//!   2. stream structure: concatenated streams, stream padding, trailing
//!      bytes, truncations: liblzma's verdict equals ours;
//!   3. mutated streams (bit flips, cuts, overwrites) of xz / .lzma / raw LZMA2:
//!      liblzma's verdict and output equal ours;
//!   4. encoder: our compressed bytes equal liblzma's, byte for byte, and
//!      Python and `xz -d` read our streams.
//! `--capture` freezes (4) as SHA-256 digests plus small reference streams
//! into `src/testdata/`, which `src/golden_test.zig` replays offline.
//!
//! Needs `cc` and `git` (first run, to build the oracle), `python3` and `xz`.
//! Missing references are failures, not skips.

const std = @import("std");
const lzma = @import("lzma");
const corpus = lzma.interop_corpus;

const scratch_root = ".zig-cache/lzma-interop";
/// Shards run at once (2026-11-11): the checks are liblzma and our coder doing real
/// work, single-threaded, ~300 s in one process; independent units split by index.
/// CPU-bound, so one per CPU, at most 8 (each peaks at ~0.7 GB with its oracle).
const max_shards = 8;
const lzref = ".zig-cache/lzma-oracle/lzref";
const testdata = "modules/lzma/src/testdata";

/// The dictionary sizes of liblzma's presets 0..9.
const preset_dict = [10]u32{ 256 << 10, 1 << 20, 2 << 20, 4 << 20, 4 << 20, 8 << 20, 8 << 20, 16 << 20, 32 << 20, 64 << 20 };

const Ctx = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    dir: std.Io.Dir,
    failures: usize = 0,
    checks: usize = 0,
    quick: bool = false,
    goldens: ?*std.ArrayList(Golden) = null,
    feature_goldens: ?*FeatureGoldens = null,
    /// This process's scratch directory and the reference programs' file paths in it.
    scratch: []const u8,
    paths: Paths,
    shard: usize = 0,
    nshards: usize = 1,
    unit: usize = 0,

    const Paths = struct { in: []const u8, ref: []const u8, vin: []const u8, vout: []const u8, pyin: []const u8, pyout: []const u8, xzin: []const u8 };

    /// Whether the next unit of work is this shard's. Every caller asks once per
    /// unit, in the same order in every shard, so the shards cover each unit once.
    fn mine(c: *Ctx) bool {
        const k = c.unit;
        c.unit += 1;
        return k % c.nshards == c.shard;
    }

    fn fail(c: *Ctx, comptime fmt: []const u8, args: anytype) void {
        c.failures += 1;
        std.debug.print("FAIL " ++ fmt ++ "\n", args);
    }

    fn exec(c: *Ctx, argv: []const []const u8) !std.process.RunResult {
        return std.process.run(c.gpa, c.io, .{ .argv = argv, .stdout_limit = .limited(1 << 26) }) catch |e| {
            std.debug.print("could not run {s} ({s})\n", .{ argv[0], @errorName(e) });
            return error.NoReference;
        };
    }

    fn put(c: *Ctx, name: []const u8, data: []const u8) !void {
        try c.dir.writeFile(c.io, .{ .sub_path = name, .data = data });
    }

    fn get(c: *Ctx, name: []const u8) ![]u8 {
        return c.dir.readFileAlloc(c.io, name, c.gpa, .unlimited);
    }

    fn okExit(r: std.process.RunResult) bool {
        return switch (r.term) {
            .exited => |code| code == 0,
            else => false,
        };
    }

    /// Run, require exit 0, free the captured output.
    fn run(c: *Ctx, argv: []const []const u8) !void {
        const r = try c.exec(argv);
        defer c.gpa.free(r.stdout);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) {
            std.debug.print("{s} failed: {s}\n", .{ argv[0], r.stderr });
            return error.ReferenceFailed;
        }
    }

    /// liblzma's compression of `plain`. `fmt` is xz | alone | raw1 | raw2.
    fn refEnc(c: *Ctx, plain: []const u8, fmt: []const u8, spec: []const u8, check: []const u8) ![]u8 {
        try c.put("in.bin", plain);
        try c.run(&.{ lzref, "enc", fmt, spec, check, c.paths.in, c.paths.ref });
        return c.get("ref.out");
    }

    /// liblzma's verdict on a stream, and its output when it accepts.
    const Verdict = struct { ok: bool, len: usize, out: []u8 };
    fn refDec(c: *Ctx, fmt: []const u8, stream: []const u8) !Verdict {
        try c.put("v.in", stream);
        const r = try c.exec(&.{ lzref, "dec", fmt, c.paths.vin, c.paths.vout });
        defer c.gpa.free(r.stdout);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) return error.ReferenceFailed;
        var it = std.mem.tokenizeAny(u8, r.stdout, " \n");
        const status = it.next() orelse return error.ReferenceFailed;
        const out = try c.get("v.out");
        if (std.mem.eql(u8, status, "OK")) return .{ .ok = true, .len = out.len, .out = out };
        return .{ .ok = false, .len = out.len, .out = out };
    }

    fn refDecRaw1(c: *Ctx, props: [5]u8, size: i64, eopm: bool, stream: []const u8) !Verdict {
        try c.put("v.in", stream);
        const hex = std.fmt.bytesToHex(props, .lower);
        var sb: [24]u8 = undefined;
        const r = try c.exec(&.{ lzref, "raw1", &hex, try std.mem.print(&sb, "{d}", .{size}), if (eopm) "1" else "0", c.paths.vin, c.paths.vout });
        defer c.gpa.free(r.stdout);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) return error.ReferenceFailed;
        const out = try c.get("v.out");
        return .{ .ok = std.mem.startsWith(u8, r.stdout, "OK"), .len = out.len, .out = out };
    }

    /// Python: `import lzma; <expr>` over input `d`, result written out.
    fn py(c: *Ctx, plain: []const u8, code: []const u8, extra: []const []const u8) !?[]u8 {
        try c.put("py.in", plain);
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(c.gpa);
        try argv.appendSlice(c.gpa, &.{ "python3", "-I", "-c", code, c.paths.pyin, c.paths.pyout });
        try argv.appendSlice(c.gpa, extra);
        const r = try c.exec(argv.items);
        defer c.gpa.free(r.stdout);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) return null;
        return try c.get("py.out");
    }

    /// What `lzref enc2` printed: the marks of the flushes, then OK or the status liblzma refused with.
    const Enc2 = struct {
        stream: []u8 = &.{},
        marks: []lzma.interop_features.Mark = &.{},
        err: ?[]u8 = null,

        fn deinit(e: Enc2, gpa: std.mem.Allocator) void {
            gpa.free(e.stream);
            gpa.free(e.marks);
            if (e.err) |x| gpa.free(x);
        }
    };

    /// liblzma's compression with filters, a preset dictionary and flushes.
    /// `filters` is `lzref`'s spelling ("-", "delta@4,riscv@1000"), `cuts` the
    /// offsets of the flushes.
    fn refEnc2(c: *Ctx, plain: []const u8, fmt: []const u8, spec: []const u8, check: []const u8, filters: []const u8, dict: ?[]const u8, cuts: []const u32) !Enc2 {
        try c.put("in.bin", plain);
        var dict_path: []const u8 = "-";
        var dpb: [128]u8 = undefined;
        if (dict) |d| {
            try c.put("dict.bin", d);
            dict_path = try std.mem.print(&dpb, "{s}/dict.bin", .{c.scratch});
        }
        var cs: std.Io.Writer.Allocating = .init(c.gpa);
        defer cs.deinit();
        for (cuts, 0..) |k, i| try cs.writer.print("{s}{d}", .{ if (i == 0) "" else ",", k });
        if (cuts.len == 0) try cs.writer.writeAll("-");
        const r = try c.exec(&.{ lzref, "enc2", fmt, spec, check, filters, dict_path, cs.written(), c.paths.in, c.paths.ref });
        defer c.gpa.free(r.stdout);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) {
            std.debug.print("lzref enc2 failed: {s}\n", .{r.stderr});
            return error.ReferenceFailed;
        }
        var marks: std.ArrayList(lzma.interop_features.Mark) = .empty;
        errdefer marks.deinit(c.gpa);
        var out: Enc2 = .{};
        errdefer out.deinit(c.gpa);
        var lines = std.mem.tokenizeScalar(u8, r.stdout, '\n');
        while (lines.next()) |line| {
            var it = std.mem.tokenizeScalar(u8, line, ' ');
            const word = it.next() orelse continue;
            if (std.mem.eql(u8, word, "MARK")) {
                const cut = try std.fmt.parseInt(u32, it.next() orelse return error.ReferenceFailed, 10);
                const len = try std.fmt.parseInt(u32, it.next() orelse return error.ReferenceFailed, 10);
                try marks.append(c.gpa, .{ .cut = cut, .out_len = len });
            } else if (std.mem.eql(u8, word, "ERR")) {
                out.err = try c.gpa.dupe(u8, it.next() orelse "?");
            } else if (!std.mem.eql(u8, word, "OK")) return error.ReferenceFailed;
        }
        out.marks = try marks.toOwnedSlice(c.gpa);
        if (out.err == null) out.stream = try c.get("ref.out");
        return out;
    }

    /// liblzma's raw decoder with a preset dictionary.
    fn refDec2(c: *Ctx, fmt: []const u8, spec: []const u8, size: i64, eopm: bool, dict: ?[]const u8, stream: []const u8) !Verdict {
        try c.put("v.in", stream);
        var dict_path: []const u8 = "-";
        var dpb: [128]u8 = undefined;
        if (dict) |d| {
            try c.put("dict.bin", d);
            dict_path = try std.mem.print(&dpb, "{s}/dict.bin", .{c.scratch});
        }
        var sb: [24]u8 = undefined;
        const r = try c.exec(&.{ lzref, "dec2", fmt, spec, try std.mem.print(&sb, "{d}", .{size}), if (eopm) "1" else "0", dict_path, c.paths.vin, c.paths.vout });
        defer c.gpa.free(r.stdout);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) return error.ReferenceFailed;
        const out = try c.get("v.out");
        return .{ .ok = std.mem.startsWith(u8, r.stdout, "OK"), .len = out.len, .out = out };
    }

    /// `lzma_bcj_riscv_encode` / `_decode` over a whole buffer.
    fn refBcj(c: *Ctx, mode: []const u8, start: u32, data: []const u8) ![]u8 {
        try c.put("in.bin", data);
        var sb: [16]u8 = undefined;
        try c.run(&.{ lzref, "bcj", mode, try std.mem.print(&sb, "{d}", .{start}), c.paths.in, c.paths.ref });
        return c.get("ref.out");
    }

    fn xzCli(c: *Ctx, plain: []const u8, args: []const []const u8) ![]u8 {
        try c.put("xz.in", plain);
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(c.gpa);
        try argv.appendSlice(c.gpa, &.{ "xz", "-c", "-k" });
        try argv.appendSlice(c.gpa, args);
        try argv.append(c.gpa, c.paths.xzin);
        const r = try c.exec(argv.items);
        defer c.gpa.free(r.stderr);
        if (!okExit(r)) {
            c.gpa.free(r.stdout);
            return error.ReferenceFailed;
        }
        return r.stdout;
    }
};

fn sha256Hex(data: []const u8) [64]u8 {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &h, .{});
    return std.fmt.bytesToHex(h, .lower);
}

fn presetsFor(len: usize, quick: bool) []const []const u8 {
    if (quick) return &.{ "1", "6" };
    if (len > 2_000_000) return &.{ "1", "6e" };
    return &.{ "0", "1", "3", "6", "9", "6e", "9e" };
}

const checks = [_][]const u8{ "crc64", "crc32", "none", "sha256" };

const dec_opts: lzma.DecodeOptions = .{ .max_dict = 256 << 20 };

fn expectSame(c: *Ctx, what: []const u8, shape: []const u8, got: anyerror![]u8, plain: []const u8) void {
    c.checks += 1;
    const g = got catch |e| {
        c.fail("{s} {s}: {s}", .{ what, shape, @errorName(e) });
        return;
    };
    defer c.gpa.free(g);
    if (!std.mem.eql(u8, g, plain)) c.fail("{s} {s}: wrong output ({d} bytes, want {d})", .{ what, shape, g.len, plain.len });
}

fn decodeFromLiblzma(c: *Ctx) !void {
    var n: usize = 0;
    for (corpus.shapes) |shape| {
        if (c.quick and shape.len > 1_500_000) continue;
        const plain = try corpus.generate(c.gpa, shape);
        defer c.gpa.free(plain);
        for (presetsFor(shape.len, c.quick)) |spec| {
            const preset = spec[0] - '0';
            const check = checks[n % checks.len];
            n += 1;
            if (!c.mine()) continue;
            const xz = try c.refEnc(plain, "xz", spec, check);
            defer c.gpa.free(xz);
            expectSame(c, "xz", shape.name, lzma.decompress(c.gpa, xz, .xz, dec_opts), plain);

            const alone = try c.refEnc(plain, "alone", spec, "");
            defer c.gpa.free(alone);
            expectSame(c, "alone", shape.name, lzma.decompress(c.gpa, alone, .lzma_alone, dec_opts), plain);

            // The .lzma payload is raw LZMA1 with an end marker; the header
            // carries the properties.
            const props = try lzma.Lzma1Props.fromBytes(alone[0..5]);
            expectSame(c, "raw1", shape.name, lzma.decompress(c.gpa, alone[13..], .{ .lzma1 = .{ .props = props } }, dec_opts), plain);
            // With the size given, the end marker is still accepted ...
            expectSame(c, "raw1+size", shape.name, lzma.decompress(c.gpa, alone[13..], .{ .lzma1 = .{ .props = props, .uncompressed_size = plain.len } }, dec_opts), plain);
            // ... unless the caller says it must not be there.
            c.checks += 1;
            if (lzma.decompress(c.gpa, alone[13..], .{ .lzma1 = .{ .props = props, .uncompressed_size = plain.len, .allow_eopm = false } }, dec_opts)) |o| {
                c.gpa.free(o);
                c.fail("raw1 {s}: end marker accepted with allow_eopm = false", .{shape.name});
            } else |_| {}

            const raw2 = try c.refEnc(plain, "raw2", spec, "");
            defer c.gpa.free(raw2);
            expectSame(c, "raw2", shape.name, lzma.decompress(c.gpa, raw2, .{ .lzma2 = .{ .dict_size = preset_dict[preset] } }, dec_opts), plain);
        }
    }
}

fn decodeFromPython(c: *Ctx) !void {
    const names = [_][]const u8{ "text-small", "text-150k", "random-70k", "records-400k", "far-100k", "empty", "one", "mixed-200k", "zeros-2m" };
    const xz_code = "import lzma,sys\nd=open(sys.argv[1],'rb').read()\nopen(sys.argv[2],'wb').write(lzma.compress(d,format=lzma.FORMAT_XZ,check=int(sys.argv[3]),preset=int(sys.argv[4])))";
    const alone_code = "import lzma,sys\nd=open(sys.argv[1],'rb').read()\nopen(sys.argv[2],'wb').write(lzma.compress(d,format=lzma.FORMAT_ALONE,preset=int(sys.argv[3])))";
    const raw2_code = "import lzma,sys\nd=open(sys.argv[1],'rb').read()\nf=[{'id':lzma.FILTER_LZMA2,'preset':int(sys.argv[3])}]\nopen(sys.argv[2],'wb').write(lzma.compress(d,format=lzma.FORMAT_RAW,filters=f))";
    const raw1_code = "import lzma,sys\nd=open(sys.argv[1],'rb').read()\nf=[{'id':lzma.FILTER_LZMA1,'preset':int(sys.argv[3]),'dict_size':int(sys.argv[4]),'lc':int(sys.argv[5]),'lp':int(sys.argv[6]),'pb':int(sys.argv[7])}]\nopen(sys.argv[2],'wb').write(lzma.compress(d,format=lzma.FORMAT_RAW,filters=f))";
    const check_ids = [_][]const u8{ "0", "1", "4", "10" }; // none, crc32, crc64, sha256
    for (names) |name| {
        const shape = corpus.find(name).?;
        if (c.quick and shape.len > 500_000) continue;
        if (!c.mine()) continue;
        const plain = try corpus.generate(c.gpa, shape);
        defer c.gpa.free(plain);
        for (check_ids, 0..) |chk, i| {
            const presets = [_][]const u8{ "0", "6", "9", "3" };
            const preset = presets[i];
            const z = (try c.py(plain, xz_code, &.{ chk, preset })) orelse return error.ReferenceFailed;
            defer c.gpa.free(z);
            expectSame(c, "python xz", name, lzma.decompress(c.gpa, z, .xz, dec_opts), plain);
        }
        {
            const z = (try c.py(plain, alone_code, &.{"5"})) orelse return error.ReferenceFailed;
            defer c.gpa.free(z);
            expectSame(c, "python alone", name, lzma.decompress(c.gpa, z, .lzma_alone, dec_opts), plain);
        }
        {
            const z = (try c.py(plain, raw2_code, &.{"4"})) orelse return error.ReferenceFailed;
            defer c.gpa.free(z);
            expectSame(c, "python raw lzma2", name, lzma.decompress(c.gpa, z, .{ .lzma2 = .{ .dict_size = preset_dict[4] } }, dec_opts), plain);
        }
        // Raw LZMA1 with unusual lc/lp/pb (what 7-Zip and ZIP writers produce).
        for ([_][3]u8{ .{ 3, 0, 2 }, .{ 0, 0, 0 }, .{ 0, 4, 4 }, .{ 4, 0, 0 }, .{ 1, 3, 1 } }) |p| {
            var b: [3][4]u8 = undefined;
            const z = (try c.py(plain, raw1_code, &.{
                "4",
                "1048576",
                try std.mem.print(&b[0], "{d}", .{p[0]}),
                try std.mem.print(&b[1], "{d}", .{p[1]}),
                try std.mem.print(&b[2], "{d}", .{p[2]}),
            })) orelse return error.ReferenceFailed;
            defer c.gpa.free(z);
            const props: lzma.Lzma1Props = .{ .lc = p[0], .lp = p[1], .pb = p[2], .dict_size = 1 << 20 };
            // liblzma's raw LZMA1 encoder writes the end marker, so the stream is
            // good with or without the size, and truncation is refused.
            expectSame(c, "python raw lzma1", name, lzma.decompress(c.gpa, z, .{ .lzma1 = .{ .props = props, .uncompressed_size = plain.len } }, dec_opts), plain);
            expectSame(c, "python raw lzma1 (no size)", name, lzma.decompress(c.gpa, z, .{ .lzma1 = .{ .props = props } }, dec_opts), plain);
            c.checks += 1;
            if (lzma.decompress(c.gpa, z[0 .. z.len - 1], .{ .lzma1 = .{ .props = props } }, dec_opts)) |o| {
                c.gpa.free(o);
                c.fail("python raw lzma1 {s}: truncated stream accepted", .{name});
            } else |_| {}
        }
    }
}

fn decodeFromXzProgram(c: *Ctx) !void {
    for ([_][]const u8{ "text-1m", "mixed-200k", "records-400k", "random-300k" }) |name| {
        if (!c.mine()) continue;
        const plain = try corpus.generate(c.gpa, corpus.find(name).?);
        defer c.gpa.free(plain);
        const variants = [_][]const []const u8{
            &.{"--block-size=65536"},
            &.{ "-T2", "--block-size=100000", "-3" },
            &.{ "--check=sha256", "--block-size=300000" },
            &.{ "--check=none", "-0" },
            &.{ "--check=crc32", "--lzma2=preset=4,lc=0,lp=2,pb=0" },
            &.{"--lzma2=preset=6,dict=4096,nice=16,mf=hc3,mode=fast"},
            &.{"--lzma2=dict=1MiB,lc=4,lp=0,pb=4,mf=bt2"},
        };
        for (variants, 0..) |args, i| {
            const z = c.xzCli(plain, args) catch |e| {
                c.fail("xz program refused variant {d} ({s})", .{ i, @errorName(e) });
                continue;
            };
            defer c.gpa.free(z);
            var what: [32]u8 = undefined;
            expectSame(c, try std.mem.print(&what, "xz program v{d}", .{i}), name, lzma.decompress(c.gpa, z, .xz, dec_opts), plain);
        }
    }
}

fn verdictAgrees(c: *Ctx, what: []const u8, ours: anyerror![]u8, v: Ctx.Verdict, tolerated: *usize) bool {
    c.checks += 1;
    if (ours) |out| {
        defer c.gpa.free(out);
        if (!v.ok) {
            c.fail("{s}: we accept ({d} bytes), liblzma refuses", .{ what, out.len });
            return false;
        }
        if (!std.mem.eql(u8, out, v.out)) {
            c.fail("{s}: output differs from liblzma's ({d} vs {d} bytes)", .{ what, out.len, v.len });
            return false;
        }
        return true;
    } else |e| {
        if (v.ok) {
            switch (e) {
                // Deliberate refusals liblzma does not make.
                error.UnsupportedFilter, error.UnsupportedCheck, error.DictTooLarge => {
                    tolerated.* += 1;
                    return true;
                },
                else => {
                    c.fail("{s}: we refuse ({s}), liblzma accepts {d} bytes", .{ what, @errorName(e), v.len });
                    return false;
                },
            }
        }
        return true;
    }
}

fn structureChecks(c: *Ctx) !void {
    if (!c.mine()) return;
    const plain = try corpus.generate(c.gpa, corpus.find("text-small").?);
    defer c.gpa.free(plain);
    const za = try c.refEnc(plain, "xz", "6", "crc64");
    defer c.gpa.free(za);
    const zb = try c.refEnc(plain[0..1000], "xz", "1", "crc32");
    defer c.gpa.free(zb);
    const ze = try c.refEnc("", "xz", "6", "none");
    defer c.gpa.free(ze);
    const pad4 = &[_]u8{ 0, 0, 0, 0 };
    const parts = [_][]const []const u8{
        &.{ za, zb },
        &.{ za, pad4, zb },
        &.{ za, pad4, pad4, zb },
        &.{ za, &.{ 0, 0 }, zb },
        &.{ za, &.{ 0, 0, 0 }, zb },
        &.{ za, ze, za },
        &.{ za, pad4 },
        &.{ za, &.{ 0, 0, 0 } },
        &.{ za, "junk" },
        &.{ za, pad4, "junk" },
        &.{ za, za[0..5] },
        &.{ za, za[0..12] },
        &.{ za, za[0 .. za.len - 1] },
        &.{za[0 .. za.len - 1]},
        &.{za[0 .. za.len - 12]},
        &.{za[0..12]},
        &.{za[0..11]},
        &.{za},
        &.{ze},
        &.{""},
        &.{"\xfd7zXZ"},
    };
    var tol: usize = 0;
    for (parts, 0..) |ps, i| {
        const joined = try std.mem.concat(c.gpa, u8, ps);
        defer c.gpa.free(joined);
        const v = try c.refDec("xz", joined);
        defer c.gpa.free(v.out);
        var w: [48]u8 = undefined;
        _ = verdictAgrees(c, try std.mem.print(&w, "xz structure case {d}", .{i}), lzma.decompress(c.gpa, joined, .xz, dec_opts), v, &tol);
    }
    // .lzma: trailing bytes and truncation.
    const al = try c.refEnc(plain, "alone", "6", "");
    defer c.gpa.free(al);
    const aparts = [_][]const []const u8{ &.{al}, &.{ al, "x" }, &.{al[0 .. al.len - 1]}, &.{al[0..13]}, &.{al[0..12]}, &.{ al, al } };
    for (aparts, 0..) |ps, i| {
        const joined = try std.mem.concat(c.gpa, u8, ps);
        defer c.gpa.free(joined);
        const v = try c.refDec("alone", joined);
        defer c.gpa.free(v.out);
        var w: [48]u8 = undefined;
        var o = dec_opts;
        o.ignore_trailing_garbage = true; // liblzma ignores what follows a .lzma stream
        _ = verdictAgrees(c, try std.mem.print(&w, "alone structure case {d}", .{i}), lzma.decompress(c.gpa, joined, .lzma_alone, o), v, &tol);
    }
    c.checks += 1;
    {
        const joined = try std.mem.concat(c.gpa, u8, &.{ al, "x" });
        defer c.gpa.free(joined);
        if (lzma.decompress(c.gpa, joined, .lzma_alone, dec_opts)) |o| {
            c.gpa.free(o);
            c.fail("alone: trailing byte accepted by default", .{});
        } else |e| if (e != error.TrailingData) c.fail("alone: trailing byte gave {s}", .{@errorName(e)});
    }
}

const Golden = struct { shape: []const u8, spec: []const u8, fmt: []const u8, check: []const u8, len: usize, sha: [64]u8, stream: ?[]u8 };

/// One comparison: our bytes for (shape, spec, format) against liblzma's.
fn parity(c: *Ctx, shape: []const u8, plain: []const u8, fmt: []const u8, spec: []const u8, check: []const u8, keep: bool) !void {
    const want = try c.refEnc(plain, fmt, spec, check);
    defer c.gpa.free(want);
    const o = try lzma.interop_spec.parse(spec);
    const got = try lzma.compress(c.gpa, plain, lzma.interop_spec.formatOf(fmt), .{ .lzma = o, .check = lzma.interop_spec.checkOf(check) });
    defer c.gpa.free(got);
    c.checks += 1;
    if (!std.mem.eql(u8, want, got)) {
        const at = std.mem.indexOfDiff(u8, want, got) orelse @min(want.len, got.len);
        c.fail("encoder {s} {s} spec {s}: {d} bytes vs liblzma's {d}, first difference at {d}", .{ shape, fmt, spec, got.len, want.len, at });
        return;
    }
    if (keep) if (c.goldens) |g| {
        try g.append(c.gpa, .{
            .shape = shape,
            .spec = spec,
            .fmt = fmt,
            .check = check,
            .len = got.len,
            .sha = sha256Hex(got),
            .stream = if (plain.len <= 10_000 and std.mem.eql(u8, fmt, "xz") and (std.mem.eql(u8, spec, "1") or std.mem.eql(u8, spec, "6"))) try c.gpa.dupe(u8, got) else null,
        });
    };
}

fn encoderParity(c: *Ctx) !void {
    const presets_all = [_][]const u8{ "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "3e", "6e", "9e" };
    const presets_small = [_][]const u8{ "0", "1", "3", "4", "6", "6e" };
    const golden_presets = [_][]const u8{ "0", "1", "3" };
    const golden_small = [_][]const u8{ "6", "6e" };
    const custom = [_][]const u8{
        "6,dict=4096",            "6,dict=65536",       "5,lc=0,lp=2,pb=0",   "5,lc=4,lp=0,pb=4",
        "4,mf=bt3",               "4,mf=bt2",           "4,mf=hc3,mode=fast", "2,mf=hc4,nice=8",
        "3,mode=normal,nice=273", "6,nice=273,depth=3", "1,mf=bt4,mode=fast", "5,dict=200000,nice=32",
    };
    for (corpus.shapes) |shape| {
        if (c.quick and shape.len > 1_500_000) continue;
        const plain = try corpus.generate(c.gpa, shape);
        defer c.gpa.free(plain);
        const big = shape.len > 1_500_000;
        const list: []const []const u8 = if (big) &.{ "1", "6" } else if (shape.len > 200_000) &presets_small else &presets_all;
        for (list, 0..) |spec, i| {
            const check = checks[(i + shape.len) % checks.len];
            if (!c.mine()) continue;
            const golden = shape.len <= 200_000 and (inList(&golden_presets, spec) or (shape.len <= 20_000 and inList(&golden_small, spec)) or (shape.len <= 5000 and std.mem.eql(u8, spec, "9")));
            try parity(c, shape.name, plain, "xz", spec, check, golden);
            if (i % 3 == 0) try parity(c, shape.name, plain, "alone", spec, "", golden and shape.len <= 20_000 and (std.mem.eql(u8, spec, "1") or std.mem.eql(u8, spec, "6")));
            if (i % 4 == 1) try parity(c, shape.name, plain, "raw2", spec, "", golden and shape.len <= 20_000 and (std.mem.eql(u8, spec, "1") or std.mem.eql(u8, spec, "6")));
            if (i % 5 == 2) try parity(c, shape.name, plain, "raw1", spec, "", golden and shape.len <= 20_000 and (std.mem.eql(u8, spec, "1") or std.mem.eql(u8, spec, "6")));
        }
        if (!big and shape.len <= 500_000) {
            for (custom) |spec| if (c.mine()) try parity(c, shape.name, plain, "xz", spec, "crc64", shape.len <= 20_000);
        }
    }
}

/// Code-like bytes: random with branch opcodes planted for every converter.
fn branchy(gpa: std.mem.Allocator, n: usize) ![]u8 {
    const out = try gpa.alloc(u8, n);
    var prng = std.Random.DefaultPrng.init(0xb7c);
    const r = prng.random();
    r.bytes(out);
    var i: usize = 0;
    while (i + 8 < n) : (i += 4 + r.uintLessThan(usize, 24)) {
        switch (r.uintLessThan(u8, 8)) {
            0 => out[i] = 0xE8,
            1 => out[i + 3] = 0xEB,
            2 => {
                out[i] = 0x48;
                out[i + 3] = 1;
            },
            3 => out[i + 3] = 0x94,
            4 => {
                out[i] = 0x40;
                out[i + 1] &= 0x3F;
            },
            5 => {
                out[i + 1] = 0xF0 | (out[i + 1] & 7);
                out[i + 3] = 0xF8 | (out[i + 3] & 7);
            },
            6 => {
                out[i + 3] = 0x90;
                out[i] = 0x10 | (out[i] & 0x1F);
                out[i + 5] = 0x0A | (out[i + 5] & 0xF0);
            },
            else => out[i] = 0xE9,
        }
        if (r.boolean()) {
            out[i + 4] = 0;
            out[i + 2] = 0xFF;
        }
    }
    return out;
}

/// BCJ / delta chains, multi-block output and `-T` against the `xz` program:
/// its bytes must equal ours, and ours must decode them.
fn filterAndBlockParity(c: *Ctx) !void {
    const Case = struct {
        args: []const []const u8,
        preset: u4,
        filters: []const lzma.Filter = &.{},
        block_size: u64 = 0,
        threads: u32 = 1,
        shape: []const u8 = "branchy",
    };
    const cases = [_]Case{
        .{ .args = &.{ "-T1", "--x86", "--lzma2=preset=3" }, .preset = 3, .filters = &.{.{ .x86 = .{} }} },
        .{ .args = &.{ "-T1", "--x86=start=4096", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .x86 = .{ .start_offset = 4096 } }} },
        .{ .args = &.{ "-T1", "--arm", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .arm = .{} }} },
        .{ .args = &.{ "-T1", "--armthumb", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .armthumb = .{} }} },
        .{ .args = &.{ "-T1", "--arm64", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .arm64 = .{} }} },
        .{ .args = &.{ "-T1", "--arm64=start=64", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .arm64 = .{ .start_offset = 64 } }} },
        .{ .args = &.{ "-T1", "--powerpc", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .powerpc = .{} }} },
        .{ .args = &.{ "-T1", "--ia64", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .ia64 = .{} }} },
        .{ .args = &.{ "-T1", "--sparc", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .sparc = .{} }} },
        .{ .args = &.{ "-T1", "--delta=dist=4", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .delta = 4 }}, .shape = "records-400k" },
        .{ .args = &.{ "-T1", "--delta=dist=256", "--lzma2=preset=1" }, .preset = 1, .filters = &.{.{ .delta = 256 }} },
        .{ .args = &.{ "-T1", "--delta=dist=3", "--x86", "--lzma2=preset=2" }, .preset = 2, .filters = &.{ .{ .delta = 3 }, .{ .x86 = .{} } } },
        .{ .args = &.{ "-T1", "--arm64", "--delta=dist=2", "--sparc", "--lzma2=preset=1" }, .preset = 1, .filters = &.{ .{ .arm64 = .{} }, .{ .delta = 2 }, .{ .sparc = .{} } } },
        .{ .args = &.{ "-T1", "--lzma2=preset=1", "--block-size=100000" }, .preset = 1, .block_size = 100000, .shape = "text-150k" },
        .{ .args = &.{ "-T1", "--lzma2=preset=3", "--block-size=65536", "--check=sha256" }, .preset = 3, .block_size = 65536, .shape = "mixed-200k" },
        .{ .args = &.{ "-T1", "--x86", "--lzma2=preset=1", "--block-size=50000" }, .preset = 1, .filters = &.{.{ .x86 = .{} }}, .block_size = 50000 },
        .{ .args = &.{ "-T2", "--lzma2=preset=1", "--block-size=77777" }, .preset = 1, .block_size = 77777, .threads = 2, .shape = "records-400k" },
        .{ .args = &.{ "-T3", "--lzma2=preset=1,dict=64KiB" }, .preset = 1, .threads = 3, .shape = "mixed-3m" },
        .{ .args = &.{ "-T2", "-1" }, .preset = 1, .threads = 2, .shape = "mixed-3m" },
    };
    for (cases, 0..) |cs, i| {
        if (!c.mine()) continue;
        const plain = if (std.mem.eql(u8, cs.shape, "branchy")) try branchy(c.gpa, 300_000) else try corpus.generate(c.gpa, corpus.find(cs.shape).?);
        defer c.gpa.free(plain);
        const want = c.xzCli(plain, cs.args) catch |e| {
            c.fail("xz program refused filter case {d} ({s})", .{ i, @errorName(e) });
            continue;
        };
        defer c.gpa.free(want);
        c.checks += 2;
        var o: lzma.EncodeOptions = .{ .lzma = lzma.preset(cs.preset, false), .filters = cs.filters, .block_size = cs.block_size, .threads = cs.threads };
        if (cs.args.len > 1 and std.mem.indexOf(u8, cs.args[1], "dict=64KiB") != null) o.lzma.dict_size = 65536;
        if (std.mem.indexOf(u8, cs.args[cs.args.len - 1], "sha256") != null) o.check = .sha256;
        const got = try lzma.compress(c.gpa, plain, .xz, o);
        defer c.gpa.free(got);
        if (!std.mem.eql(u8, want, got)) {
            const at = std.mem.indexOfDiff(u8, want, got) orelse @min(want.len, got.len);
            c.put("got.xz", got) catch {};
            c.put("want.xz", want) catch {};
            c.fail("filter case {d} {s}: {d} bytes vs xz's {d}, first difference at {d}", .{ i, cs.shape, got.len, want.len, at });
        }
        var what: [32]u8 = undefined;
        expectSame(c, try std.mem.print(&what, "xz filter case {d}", .{i}), cs.shape, lzma.decompress(c.gpa, want, .xz, dec_opts), plain);
    }
}

// ── RISC-V filter, preset dictionaries, sync-flush ──────────────────────

const ft = lzma.interop_features;

const RvGolden = struct { name: []const u8, len: usize, sha: [64]u8, enc_sha: [64]u8, dec_sha: [64]u8, stream: ?[]u8 };
const PrGolden = struct { name: []const u8, len: usize, sha: [64]u8, stream: ?[]u8 };
const FlGolden = struct { name: []const u8, refused: bool, len: usize, sha: [64]u8, marks: []ft.Mark, stream: ?[]u8 };

const FeatureGoldens = struct {
    riscv: std.ArrayList(RvGolden) = .empty,
    preset: std.ArrayList(PrGolden) = .empty,
    flush: std.ArrayList(FlGolden) = .empty,

    fn deinit(g: *FeatureGoldens, gpa: std.mem.Allocator) void {
        for (g.riscv.items) |x| if (x.stream) |s| gpa.free(s);
        for (g.preset.items) |x| if (x.stream) |s| gpa.free(s);
        for (g.flush.items) |x| {
            gpa.free(x.marks);
            if (x.stream) |s| gpa.free(s);
        }
        g.riscv.deinit(gpa);
        g.preset.deinit(gpa);
        g.flush.deinit(gpa);
    }
};

/// The longest stream a golden file embeds whole.
const embed_max = 3000;

fn keepStream(gpa: std.mem.Allocator, s: []const u8) !?[]u8 {
    return if (s.len <= embed_max) try gpa.dupe(u8, s) else null;
}

/// Our filter over a whole buffer in one go (liblzma's `lzma_bcj_riscv_*` does
/// one call too): the converted bytes plus the unconverted tail.
fn oursRiscv(gpa: std.mem.Allocator, data: []const u8, start: u32, encode: bool) ![]u8 {
    const Chain = lzma.interop_filters.Chain;
    const ch = try gpa.create(Chain);
    defer gpa.destroy(ch);
    ch.init(&.{.{ .riscv = .{ .start_offset = start } }}, encode);
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    var at: usize = 0;
    while (at < data.len) {
        const m = @min(data.len - at, lzma.interop_filters.chunk);
        @memcpy(ch.input()[0..m], data[at..][0..m]);
        at += m;
        try out.appendSlice(gpa, ch.feed(m, false));
    }
    try out.appendSlice(gpa, ch.feed(0, true));
    return out.toOwnedSlice(gpa);
}

fn riscvChecks(c: *Ctx) !void {
    for (ft.riscv_cases) |cs| {
        if (!c.mine()) continue;
        const plain = try ft.riscvInput(c.gpa, cs);
        defer c.gpa.free(plain);
        var fb: [32]u8 = undefined;
        const fspec = try std.mem.print(&fb, "riscv@{d}", .{cs.start});
        const o = try lzma.interop_spec.parse(cs.spec);

        // 1. The converter itself, both directions, on this input.
        var shas: [2][64]u8 = undefined;
        for ([_][]const u8{ "enc", "dec" }, 0..) |mode, k| {
            const want = try c.refBcj(mode, cs.start, plain);
            defer c.gpa.free(want);
            const got = try oursRiscv(c.gpa, plain, cs.start, k == 0);
            defer c.gpa.free(got);
            c.checks += 1;
            if (!std.mem.eql(u8, want, got)) {
                c.fail("riscv {s} {s}: {d} bytes, first difference at {d}", .{ cs.name, mode, got.len, std.mem.indexOfDiff(u8, want, got) orelse 0 });
            }
            shas[k] = sha256Hex(want);
        }

        // 2. In an .xz stream: our bytes are liblzma's, each reads the other's.
        const ref = try c.refEnc2(plain, "xz", cs.spec, "crc64", fspec, null, &.{});
        defer ref.deinit(c.gpa);
        if (ref.err != null) {
            c.fail("riscv {s}: liblzma refused ({s})", .{ cs.name, ref.err.? });
            continue;
        }
        const filt: [1]lzma.Filter = .{.{ .riscv = .{ .start_offset = cs.start } }};
        const got = try lzma.compress(c.gpa, plain, .xz, .{ .lzma = o, .filters = &filt });
        defer c.gpa.free(got);
        c.checks += 1;
        if (!std.mem.eql(u8, ref.stream, got)) {
            c.fail("riscv {s}: stream {d} bytes vs liblzma's {d}, first difference at {d}", .{ cs.name, got.len, ref.stream.len, std.mem.indexOfDiff(u8, ref.stream, got) orelse 0 });
            continue;
        }
        expectSame(c, "riscv decode of liblzma's stream", cs.name, lzma.decompress(c.gpa, ref.stream, .xz, dec_opts), plain);
        const back = try c.refDec("xz", got);
        defer c.gpa.free(back.out);
        c.checks += 1;
        if (!back.ok or !std.mem.eql(u8, back.out, plain)) c.fail("riscv {s}: liblzma does not read our stream", .{cs.name});

        // 3. The xz program (5.8.3 here) writes the same bytes for a plain preset.
        if (cs.spec.len == 1 and std.ascii.isDigit(cs.spec[0])) {
            var ab: [2][40]u8 = undefined;
            const f_arg = try std.mem.print(&ab[0], "--riscv=start={d}", .{cs.start});
            const p_arg = try std.mem.print(&ab[1], "--lzma2=preset={s}", .{cs.spec});
            if (c.xzCli(plain, &.{ "-T1", "--check=crc64", f_arg, p_arg })) |xzz| {
                defer c.gpa.free(xzz);
                c.checks += 1;
                if (!std.mem.eql(u8, xzz, got)) c.fail("riscv {s}: xz program wrote {d} bytes, we {d}", .{ cs.name, xzz.len, got.len });
            } else |e| c.fail("riscv {s}: xz program refused ({s})", .{ cs.name, @errorName(e) });
        }

        if (c.feature_goldens) |g| try g.riscv.append(c.gpa, .{
            .name = cs.name,
            .len = got.len,
            .sha = sha256Hex(got),
            .enc_sha = shas[0],
            .dec_sha = shas[1],
            .stream = try keepStream(c.gpa, got),
        });
    }

    // Chains: RISC-V with delta and with another converter, in either order.
    const chains = [_]struct { spec: []const u8, filters: []const lzma.Filter }{
        .{ .spec = "delta@4,riscv@8", .filters = &.{ .{ .delta = 4 }, .{ .riscv = .{ .start_offset = 8 } } } },
        .{ .spec = "riscv,delta@2", .filters = &.{ .{ .riscv = .{} }, .{ .delta = 2 } } },
        .{ .spec = "arm64,riscv@2,x86", .filters = &.{ .{ .arm64 = .{} }, .{ .riscv = .{ .start_offset = 2 } }, .{ .x86 = .{} } } },
    };
    for (chains) |ch| {
        if (!c.mine()) continue;
        const plain = try ft.riscvInput(c.gpa, .{ .name = "chain", .kind = .code, .len = 30_000, .seed = 77 });
        defer c.gpa.free(plain);
        const ref = try c.refEnc2(plain, "xz", "1", "crc32", ch.spec, null, &.{});
        defer ref.deinit(c.gpa);
        const got = try lzma.compress(c.gpa, plain, .xz, .{ .lzma = lzma.preset(1, false), .filters = ch.filters, .check = .crc32 });
        defer c.gpa.free(got);
        c.checks += 1;
        if (ref.err != null or !std.mem.eql(u8, ref.stream, got)) c.fail("riscv chain {s}: differs from liblzma's", .{ch.spec});
        expectSame(c, "riscv chain decode", ch.spec, lzma.decompress(c.gpa, ref.stream, .xz, dec_opts), plain);
    }
}

fn dictSlice(d: []const u8, how: usize) []const u8 {
    return switch (how) {
        0 => &.{},
        1 => d[@min(1, d.len)..],
        2 => d[0 .. d.len / 2],
        else => d,
    };
}

fn presetChecks(c: *Ctx) !void {
    for (ft.preset_cases) |cs| {
        if (!c.mine()) continue;
        const pd = try ft.presetInput(c.gpa, cs);
        defer pd.deinit(c.gpa);
        const en = ft.presetEncode(cs);
        const raw1 = en.format == .lzma1;
        const size: i64 = if (en.end_marker) -1 else cs.data_len;
        var o = try lzma.interop_spec.parse(cs.spec);
        const ref = try c.refEnc2(pd.data, cs.format, cs.spec, "-", "-", pd.dict, &.{});
        defer ref.deinit(c.gpa);
        if (ref.err != null) {
            c.fail("preset {s}: liblzma refused ({s})", .{ cs.name, ref.err.? });
            continue;
        }
        const plain_ref = try c.refEnc2(pd.data, cs.format, cs.spec, "-", "-", null, &.{});
        defer plain_ref.deinit(c.gpa);
        o.preset_dict = pd.dict;
        const got = try lzma.compress(c.gpa, pd.data, en.format, .{ .lzma = o, .end_marker = en.end_marker });
        defer c.gpa.free(got);
        c.checks += 1;
        if (!std.mem.eql(u8, ref.stream, got)) {
            c.fail("preset {s}: {d} bytes vs liblzma's {d}, first difference at {d}", .{ cs.name, got.len, ref.stream.len, std.mem.indexOfDiff(u8, ref.stream, got) orelse 0 });
            continue;
        }
        // The dictionary does something here (else the case proves little).
        if (pd.dict.len >= 100 and pd.data.len >= 1000 and std.mem.eql(u8, cs.dict_shape, cs.data_shape) and std.mem.eql(u8, ref.stream, plain_ref.stream)) {
            c.fail("preset {s}: the stream is the same without the dictionary", .{cs.name});
        }

        const fmt_ours = ft.presetDecode(cs, o);
        // Our decoder reads liblzma's stream with the dictionary, and liblzma ours.
        var dopts = dec_opts;
        dopts.preset_dict = pd.dict;
        expectSame(c, "preset decode of liblzma's stream", cs.name, lzma.decompress(c.gpa, ref.stream, fmt_ours, dopts), pd.data);
        const back = try c.refDec2(if (raw1) "raw1" else "raw2", cs.spec, size, raw1 and en.end_marker, pd.dict, got);
        defer c.gpa.free(back.out);
        c.checks += 1;
        if (!back.ok or !std.mem.eql(u8, back.out, pd.data)) c.fail("preset {s}: liblzma does not read our stream", .{cs.name});

        // A wrong dictionary: the verdict and the output are liblzma's, whatever they are.
        var tol: usize = 0;
        for (0..4) |how| {
            const wrong = dictSlice(pd.dict, how);
            var wo = dec_opts;
            wo.preset_dict = wrong;
            const v = try c.refDec2(if (raw1) "raw1" else "raw2", cs.spec, size, raw1 and en.end_marker, if (wrong.len == 0) null else wrong, ref.stream);
            defer c.gpa.free(v.out);
            var w: [64]u8 = undefined;
            _ = verdictAgrees(c, try std.mem.print(&w, "preset {s} decoded with dictionary variant {d}", .{ cs.name, how }), lzma.decompress(c.gpa, ref.stream, fmt_ours, wo), v, &tol);
        }

        if (c.feature_goldens) |g| try g.preset.append(c.gpa, .{ .name = cs.name, .len = got.len, .sha = sha256Hex(got), .stream = try keepStream(c.gpa, got) });
    }
}

/// What our decoder produces from a truncated stream, and why it stopped.
fn decodePrefix(c: *Ctx, z: []const u8, fmt: lzma.Format) !struct { out: []u8, err: ?anyerror } {
    var in: std.Io.Reader = .fixed(z);
    var out: std.Io.Writer.Allocating = .init(c.gpa);
    errdefer out.deinit();
    var err: ?anyerror = null;
    _ = lzma.decompressStream(c.gpa, &in, &out.writer, fmt, dec_opts) catch |e| {
        err = e;
    };
    return .{ .out = try out.toOwnedSlice(), .err = err };
}

fn flushChecks(c: *Ctx) !void {
    const py_xz = "import lzma,sys\nd=open(sys.argv[1],'rb').read()\no=lzma.LZMADecompressor(format=lzma.FORMAT_XZ)\nopen(sys.argv[2],'wb').write(o.decompress(d))";
    const py_raw = "import lzma,sys\nd=open(sys.argv[1],'rb').read()\no=lzma.LZMADecompressor(format=lzma.FORMAT_RAW,filters=[{'id':lzma.FILTER_LZMA2,'dict_size':int(sys.argv[3])}])\nopen(sys.argv[2],'wb').write(o.decompress(d))";
    for (ft.flush_cases) |cs| {
        if (!c.mine()) continue;
        const data = try ft.flushInput(c.gpa, cs);
        defer c.gpa.free(data);
        const o = try lzma.interop_spec.parse(cs.spec);
        const ref = try c.refEnc2(data, cs.format, cs.spec, "crc64", cs.filters, null, cs.cuts);
        defer ref.deinit(c.gpa);
        const ours = try ft.runFlushCase(c.gpa, cs, data);
        defer ours.deinit(c.gpa);
        c.checks += 1;
        if (!cs.ok) {
            // liblzma's options error, ours the typed error.
            if (ref.err == null or !(std.mem.eql(u8, ref.err.?, "OPTIONS_ERROR") or std.mem.eql(u8, ref.err.?, "PROG_ERROR")) or !ours.refused)
                c.fail("flush {s}: liblzma {s}, we {s}", .{ cs.name, ref.err orelse "accepted", if (ours.refused) "refuse" else "accept" });
            if (c.feature_goldens) |g| try g.flush.append(c.gpa, .{ .name = cs.name, .refused = true, .len = 0, .sha = sha256Hex(""), .marks = try c.gpa.alloc(ft.Mark, 0), .stream = null });
            continue;
        }
        if (ref.err != null or ours.refused) {
            c.fail("flush {s}: liblzma {s}, we {s}", .{ cs.name, ref.err orelse "accepted", if (ours.refused) "refuse" else "accept" });
            continue;
        }
        const same_marks = ref.marks.len == ours.marks.len and for (ref.marks, ours.marks) |a, b| {
            if (a.cut != b.cut or a.out_len != b.out_len) break false;
        } else true;
        if (!same_marks) {
            c.fail("flush {s}: output sizes after the flushes differ", .{cs.name});
            for (ref.marks, 0..) |a, i| std.debug.print("   cut {d}: liblzma {d}, ours {d}\n", .{ a.cut, a.out_len, if (i < ours.marks.len) ours.marks[i].out_len else 0 });
            continue;
        }
        if (!std.mem.eql(u8, ref.stream, ours.stream)) {
            c.fail("flush {s}: stream {d} bytes vs liblzma's {d}, first difference at {d}", .{ cs.name, ours.stream.len, ref.stream.len, std.mem.indexOfDiff(u8, ref.stream, ours.stream) orelse 0 });
            continue;
        }
        // Everything written before a flush decodes from the output so far:
        // ours, liblzma's and Python's decoders give exactly the input up to
        // the cut and then want more.
        const is_xz = std.mem.eql(u8, cs.format, "xz");
        const plain_chain = std.mem.eql(u8, cs.filters, "-");
        const fmt: lzma.Format = if (is_xz) .xz else .{ .lzma2 = .{ .dict_size = o.dict_size } };
        if (is_xz or plain_chain) {
            for (ours.marks, 0..) |m, i| {
                const prefix = ours.stream[0..m.out_len];
                const want = data[0..m.cut];
                const p = try decodePrefix(c, prefix, fmt);
                defer c.gpa.free(p.out);
                c.checks += 1;
                if (!std.mem.eql(u8, p.out, want) or p.err == null or p.err.? != error.TruncatedInput)
                    c.fail("flush {s} cut {d}: our decoder gave {d} bytes (want {d}), stopped with {s}", .{ cs.name, m.cut, p.out.len, want.len, if (p.err) |e| @errorName(e) else "nothing" });
                if (i % 3 == 0 or i + 1 == ours.marks.len) {
                    const v = if (is_xz) try c.refDec("xz", prefix) else try c.refDec2("raw2", cs.spec, -1, false, null, prefix);
                    defer c.gpa.free(v.out);
                    c.checks += 1;
                    if (!std.mem.eql(u8, v.out, want)) c.fail("flush {s} cut {d}: liblzma decoded {d} bytes of the prefix, want {d}", .{ cs.name, m.cut, v.out.len, want.len });
                    var db: [12]u8 = undefined;
                    const pyout = if (is_xz) try c.py(prefix, py_xz, &.{}) else try c.py(prefix, py_raw, &.{try std.mem.print(&db, "{d}", .{o.dict_size})});
                    c.checks += 1;
                    if (pyout) |po| {
                        defer c.gpa.free(po);
                        if (!std.mem.eql(u8, po, want)) c.fail("flush {s} cut {d}: Python decoded {d} bytes of the prefix, want {d}", .{ cs.name, m.cut, po.len, want.len });
                    } else c.fail("flush {s} cut {d}: Python failed on the prefix", .{ cs.name, m.cut });
                }
            }
        }
        // The whole stream reads back.
        if (is_xz or plain_chain) expectSame(c, "flush stream decode", cs.name, lzma.decompress(c.gpa, ours.stream, fmt, dec_opts), data);
        if (c.feature_goldens) |g| try g.flush.append(c.gpa, .{
            .name = cs.name,
            .refused = false,
            .len = ours.stream.len,
            .sha = sha256Hex(ours.stream),
            .marks = try c.gpa.dupe(ft.Mark, ours.marks),
            .stream = try keepStream(c.gpa, ours.stream),
        });
    }
}

fn refusalChecks(c: *Ctx) !void {
    if (!c.mine()) return;
    // A preset dictionary has no place in .xz or .lzma, on either side.
    var o = lzma.preset(1, false);
    o.preset_dict = "some history";
    for ([_]lzma.EncodeFormat{ .xz, .lzma_alone }) |f| {
        c.checks += 1;
        if (lzma.compress(c.gpa, "abc", f, .{ .lzma = o })) |z| {
            c.gpa.free(z);
            c.fail("preset dictionary accepted by the {s} encoder", .{@tagName(f)});
        } else |e| if (e != error.PresetDictUnsupported) c.fail("preset dictionary in {s}: {s}", .{ @tagName(f), @errorName(e) });
    }
    const z = try c.refEnc("abc", "xz", "1", "crc32");
    defer c.gpa.free(z);
    c.checks += 1;
    if (lzma.decompress(c.gpa, z, .xz, .{ .preset_dict = "x" })) |out| {
        c.gpa.free(out);
        c.fail("preset dictionary accepted by the .xz decoder", .{});
    } else |e| if (e != error.PresetDictUnsupported) c.fail("preset dictionary in the .xz decoder: {s}", .{@errorName(e)});
}

fn writeFeatureGoldens(c: *Ctx, g: *const FeatureGoldens) !void {
    var out: std.Io.Writer.Allocating = .init(c.gpa);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll(
        \\// SPDX-License-Identifier: MIT
        \\//
        \\// GENERATED by `zig build interop-lzma -- --capture` (tools/interop.zig).
        \\// liblzma 5.8.1's output for the cases of `features.zig`: the RISC-V
        \\// filter (a stream, and the bare converter in both directions), preset
        \\// dictionaries and sync-flush; SHA-256 and length, and the stream itself
        \\// when it is short.
        \\
        \\pub const Mark = struct { cut: u32, out_len: u32 };
        \\
        \\pub const Riscv = struct {
        \\    name: []const u8,
        \\    len: usize,
        \\    sha256: []const u8,
        \\    /// `lzma_bcj_riscv_encode` / `_decode` over the whole input, SHA-256 of the buffer.
        \\    enc_sha256: []const u8,
        \\    dec_sha256: []const u8,
        \\    stream: ?[]const u8 = null,
        \\};
        \\
        \\pub const Preset = struct {
        \\    name: []const u8,
        \\    len: usize,
        \\    sha256: []const u8,
        \\    stream: ?[]const u8 = null,
        \\};
        \\
        \\pub const Flush = struct {
        \\    name: []const u8,
        \\    /// liblzma answered with its options error.
        \\    refused: bool,
        \\    len: usize,
        \\    sha256: []const u8,
        \\    marks: []const Mark,
        \\    stream: ?[]const u8 = null,
        \\};
        \\
        \\
    );
    try w.writeAll("pub const riscv = [_]Riscv{\n");
    for (g.riscv.items) |x| {
        try w.print("    .{{ .name = \"{s}\", .len = {d}, .sha256 = \"{s}\", .enc_sha256 = \"{s}\", .dec_sha256 = \"{s}\"", .{ x.name, x.len, x.sha, x.enc_sha, x.dec_sha });
        if (x.stream != null) try w.print(", .stream = @embedFile(\"ref/feat-riscv-{s}.bin\")", .{x.name});
        try w.writeAll(" },\n");
    }
    try w.writeAll("};\n\npub const preset = [_]Preset{\n");
    for (g.preset.items) |x| {
        try w.print("    .{{ .name = \"{s}\", .len = {d}, .sha256 = \"{s}\"", .{ x.name, x.len, x.sha });
        if (x.stream != null) try w.print(", .stream = @embedFile(\"ref/feat-preset-{s}.bin\")", .{x.name});
        try w.writeAll(" },\n");
    }
    try w.writeAll("};\n\npub const flush = [_]Flush{\n");
    for (g.flush.items) |x| {
        try w.print("    .{{ .name = \"{s}\", .refused = {}, .len = {d}, .sha256 = \"{s}\", .marks = &.{{", .{ x.name, x.refused, x.len, x.sha });
        for (x.marks, 0..) |m, i| try w.print("{s}.{{ .cut = {d}, .out_len = {d} }}", .{ if (i == 0) " " else ", ", m.cut, m.out_len });
        try w.writeAll(if (x.marks.len == 0) "}" else " }");
        if (x.stream != null) try w.print(", .stream = @embedFile(\"ref/feat-flush-{s}.bin\")", .{x.name});
        try w.writeAll(" },\n");
    }
    try w.writeAll("};\n");
    var d = try std.Io.Dir.cwd().openDir(c.io, testdata, .{});
    defer d.close(c.io);
    try d.writeFile(c.io, .{ .sub_path = "features.zig", .data = out.written() });
    inline for (.{ .{ "riscv", g.riscv.items }, .{ "preset", g.preset.items }, .{ "flush", g.flush.items } }) |kv| {
        for (kv[1]) |x| if (x.stream) |s| {
            var nb: [160]u8 = undefined;
            try d.writeFile(c.io, .{ .sub_path = try std.mem.print(&nb, "ref/feat-{s}-{s}.bin", .{ kv[0], x.name }), .data = s });
        };
    }
    std.debug.print("wrote {d} riscv, {d} preset, {d} flush goldens\n", .{ g.riscv.items.len, g.preset.items.len, g.flush.items.len });
}

fn inList(list: []const []const u8, x: []const u8) bool {
    for (list) |l| if (std.mem.eql(u8, l, x)) return true;
    return false;
}

fn writeGoldens(c: *Ctx, goldens: []const Golden) !void {
    var out: std.Io.Writer.Allocating = .init(c.gpa);
    defer out.deinit();
    const w = &out.writer;
    try w.writeAll(
        \\// SPDX-License-Identifier: MIT
        \\//
        \\// GENERATED by `zig build interop-lzma -- --capture` (tools/interop.zig).
        \\// liblzma 5.8.1's output for the shapes of `shapes.zig`: SHA-256 and
        \\// length of the whole stream, and the stream itself for the small ones.
        \\
        \\pub const Golden = struct {
        \\    shape: []const u8,
        \\    /// The option string of `spec.zig`.
        \\    spec: []const u8,
        \\    /// xz | alone | raw1 | raw2
        \\    format: []const u8,
        \\    check: []const u8,
        \\    len: usize,
        \\    sha256: []const u8,
        \\    stream: ?[]const u8 = null,
        \\};
        \\
        \\pub const goldens = [_]Golden{
        \\
    );
    for (goldens) |g| {
        try w.print("    .{{ .shape = \"{s}\", .spec = \"{s}\", .format = \"{s}\", .check = \"{s}\", .len = {d}, .sha256 = \"{s}\"", .{ g.shape, g.spec, g.fmt, g.check, g.len, g.sha });
        if (g.stream != null) try w.print(", .stream = @embedFile(\"ref/{s}-{s}.xz\")", .{ g.shape, g.spec });
        try w.writeAll(" },\n");
    }
    try w.writeAll("};\n");
    try std.Io.Dir.cwd().createDirPath(c.io, testdata ++ "/ref");
    var d = try std.Io.Dir.cwd().openDir(c.io, testdata, .{});
    defer d.close(c.io);
    try d.writeFile(c.io, .{ .sub_path = "goldens.zig", .data = out.written() });
    for (goldens) |g| if (g.stream) |s| {
        var nb: [128]u8 = undefined;
        const name = try std.mem.print(&nb, "ref/{s}-{s}.xz", .{ g.shape, g.spec });
        try d.writeFile(c.io, .{ .sub_path = name, .data = s });
    };
    std.debug.print("wrote {d} goldens\n", .{goldens.len});
}

fn mutantChecks(c: *Ctx) !void {
    const names = [_][]const u8{ "text-9999", "random-small", "runs-5", "all-bytes", "mixed-small" };
    const per: usize = if (c.quick) 40 else 400;
    var tol: usize = 0;
    var agree_ok: usize = 0;
    var agree_err: usize = 0;
    const bases = [_]struct { fmt: []const u8, spec: []const u8, check: []const u8 }{
        .{ .fmt = "xz", .spec = "6", .check = "none" },
        .{ .fmt = "xz", .spec = "1", .check = "crc64" },
        .{ .fmt = "alone", .spec = "6", .check = "" },
    };
    for (names) |name| {
        var shape = corpus.find(name) orelse corpus.Shape{ .name = "mixed-small", .kind = .mixed, .len = 20_000, .param = 3000 };
        if (std.mem.eql(u8, name, "text-9999")) shape = .{ .name = name, .kind = .text, .len = 9999 };
        shape.len = @min(shape.len, 20_000);
        const plain = try corpus.generate(c.gpa, shape);
        defer c.gpa.free(plain);
        for (bases) |b| {
            // Its own generator per unit, so a shard draws the same mutants for it
            // whichever other units it skips.
            const seed = 0x1a2b +% c.unit;
            if (!c.mine()) continue;
            var prng: std.Random.DefaultPrng = .init(seed);
            const rnd = prng.random();
            const base = try c.refEnc(plain, b.fmt, b.spec, b.check);
            defer c.gpa.free(base);
            for (0..per) |_| {
                const m = try c.gpa.dupe(u8, base);
                defer c.gpa.free(m);
                var cut: usize = m.len;
                switch (rnd.uintLessThan(u8, 6)) {
                    0 => m[rnd.uintLessThan(usize, m.len)] ^= @as(u8, 1) << rnd.int(u3),
                    1 => cut = rnd.uintLessThan(usize, m.len),
                    2 => m[rnd.uintLessThan(usize, m.len)] = rnd.int(u8),
                    3 => for (0..1 + rnd.uintLessThan(u8, 4)) |_| {
                        m[rnd.uintLessThan(usize, m.len)] ^= @as(u8, 1) << rnd.int(u3);
                    },
                    4 => {
                        // Inside the first bytes of the payload, where the
                        // headers and the first symbols live.
                        const at = rnd.uintLessThan(usize, @min(m.len, 40));
                        m[at] ^= @as(u8, 1) << rnd.int(u3);
                    },
                    else => @memset(m[rnd.uintLessThan(usize, m.len)..][0..1], 0xff),
                }
                const s = m[0..cut];
                const fmt: lzma.Format = if (std.mem.eql(u8, b.fmt, "xz")) .xz else .lzma_alone;
                const v = try c.refDec(b.fmt, s);
                defer c.gpa.free(v.out);
                const before = c.failures;
                _ = verdictAgrees(c, name, lzma.decompress(c.gpa, s, fmt, dec_opts), v, &tol);
                if (c.failures != before) {
                    try c.put("mutant.bin", s);
                    std.debug.print("  (mutant of {s} {s}, saved as {s}/mutant.bin)\n", .{ name, b.fmt, c.scratch });
                } else if (v.ok) agree_ok += 1 else agree_err += 1;
            }
        }
    }
    std.debug.print("mutants: {d} agreed on acceptance, {d} on refusal, {d} tolerated (we refuse a feature liblzma has)\n", .{ agree_ok, agree_err, tol });
}

pub fn main(init: std.process.Init.Minimal) !u8 {
    var da: std.heap.DebugAllocator(.{}) = .init;
    defer if (da.deinit() == .leak) @panic("leak");
    const gpa = da.allocator();
    var threaded: std.Io.Threaded = .init(gpa, .{ .environ = init.environ });
    defer threaded.deinit();
    const io = threaded.io();

    var capture = false;
    var quick = false;
    var decoder_only = false;
    var encoder_only = false;
    var filters_only = false;
    var features_only = false;
    var shard: ?usize = null;
    var nshards: usize = @min(max_shards, std.Thread.getCpuCount() catch 1);
    var pass: std.ArrayList([]const u8) = .empty;
    defer pass.deinit(gpa);
    var args = init.args.iterate();
    const self_exe = args.next() orelse return 2;
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else if (std.mem.eql(u8, a, "--quick")) quick = true else if (std.mem.eql(u8, a, "--decoder")) decoder_only = true else if (std.mem.eql(u8, a, "--encoder")) encoder_only = true else if (std.mem.eql(u8, a, "--filters")) filters_only = true else if (std.mem.eql(u8, a, "--features")) features_only = true else if (std.mem.eql(u8, a, "--shard")) {
            // internal: `--shard K/N`, what the parent below passes its children
            const v = args.next() orelse return 2;
            const slash = std.mem.indexOfScalar(u8, v, '/') orelse return 2;
            shard = std.fmt.parseInt(usize, v[0..slash], 10) catch return 2;
            nshards = std.fmt.parseInt(usize, v[slash + 1 ..], 10) catch return 2;
            if (nshards == 0 or shard.? >= nshards) return 2;
            continue;
        } else {
            std.debug.print("usage: interop-lzma [--capture] [--quick] [--decoder] [--encoder] [--filters] [--features]\n", .{});
            return 2;
        }
        try pass.append(gpa, a);
    }

    if (std.Io.Dir.cwd().access(io, lzref, .{})) {} else |_| {
        std.debug.print("building the liblzma oracle ...\n", .{});
        const r = std.process.run(gpa, io, .{ .argv = &.{ "bash", "modules/lzma/tools/build-oracle.sh" } }) catch return error.NoReference;
        defer gpa.free(r.stdout);
        defer gpa.free(r.stderr);
        if (!r.term.success()) {
            std.debug.print("build-oracle.sh failed: {s}\n", .{r.stderr});
            return error.ReferenceFailed;
        }
    }

    // The parent: run the shards at once and add their counts up. `--capture`
    // stays in one process, because it writes the goldens in order.
    if (shard == null and !capture and nshards > 1) return runShards(gpa, io, self_exe, pass.items, nshards);

    var sb: [64]u8 = undefined;
    const scratch = if (shard) |k| try std.mem.print(&sb, "{s}/shard-{d}", .{ scratch_root, k }) else scratch_root;
    var dir = try std.Io.Dir.cwd().createDirPathOpen(io, scratch, .{});
    defer dir.close(io);
    var pb: [7][96]u8 = undefined;
    const paths: Ctx.Paths = .{
        .in = try std.mem.print(&pb[0], "{s}/in.bin", .{scratch}),
        .ref = try std.mem.print(&pb[1], "{s}/ref.out", .{scratch}),
        .vin = try std.mem.print(&pb[2], "{s}/v.in", .{scratch}),
        .vout = try std.mem.print(&pb[3], "{s}/v.out", .{scratch}),
        .pyin = try std.mem.print(&pb[4], "{s}/py.in", .{scratch}),
        .pyout = try std.mem.print(&pb[5], "{s}/py.out", .{scratch}),
        .xzin = try std.mem.print(&pb[6], "{s}/xz.in", .{scratch}),
    };
    var c: Ctx = .{ .gpa = gpa, .io = io, .dir = dir, .quick = quick, .scratch = scratch, .paths = paths, .shard = shard orelse 0, .nshards = if (shard != null) nshards else 1 };

    var goldens: std.ArrayList(Golden) = .empty;
    defer {
        for (goldens.items) |g| if (g.stream) |st| gpa.free(st);
        goldens.deinit(gpa);
    }
    var fgold: FeatureGoldens = .{};
    defer fgold.deinit(gpa);
    if (capture) {
        c.goldens = &goldens;
        c.feature_goldens = &fgold;
    }
    if (!encoder_only and !filters_only and !features_only) {
        try decodeFromLiblzma(&c);
        try decodeFromPython(&c);
        try decodeFromXzProgram(&c);
        try structureChecks(&c);
        try mutantChecks(&c);
    }
    if (!decoder_only and !filters_only and !features_only) try encoderParity(&c);
    if ((!decoder_only or filters_only) and !features_only) try filterAndBlockParity(&c);
    const run_features = features_only or (!decoder_only and !encoder_only and !filters_only);
    if (run_features) {
        try riscvChecks(&c);
        try presetChecks(&c);
        try flushChecks(&c);
        try refusalChecks(&c);
    }

    if (shard != null) {
        var rb: [48]u8 = undefined;
        try dir.writeFile(io, .{ .sub_path = "result", .data = try std.mem.print(&rb, "{d} {d}\n", .{ c.checks, c.failures }) });
        return if (c.failures != 0) 1 else 0;
    }
    std.debug.print("{d} checks, {d} failures\n", .{ c.checks, c.failures });
    if (c.failures != 0) return 1;
    if (capture) {
        if (!features_only) try writeGoldens(&c, goldens.items);
        if (run_features) try writeFeatureGoldens(&c, &fgold);
    }
    return 0;
}

/// Starts `n` copies of this program with `--shard k/n`, waits for all of them,
/// and sums the counts each wrote to its scratch directory. Any shard that did
/// not finish cleanly, or wrote no count, fails the run.
fn runShards(gpa: std.mem.Allocator, io: std.Io, self_exe: []const u8, pass: []const []const u8, n: usize) !u8 {
    const children = try gpa.alloc(?std.process.Child, n);
    defer gpa.free(children);
    var bufs = try gpa.alloc([24]u8, n);
    defer gpa.free(bufs);
    for (0..n) |k| {
        var argv: std.ArrayList([]const u8) = .empty;
        defer argv.deinit(gpa);
        try argv.append(gpa, self_exe);
        try argv.appendSlice(gpa, pass);
        try argv.appendSlice(gpa, &.{ "--shard", try std.mem.print(&bufs[k], "{d}/{d}", .{ k, n }) });
        // A stale count from an earlier run must not stand in for this one.
        var pbuf: [96]u8 = undefined;
        std.Io.Dir.cwd().deleteFile(io, try std.mem.print(&pbuf, "{s}/shard-{d}/result", .{ scratch_root, k })) catch {};
        children[k] = std.process.spawn(io, .{ .argv = argv.items }) catch |e| blk: {
            std.debug.print("could not start shard {d} ({s})\n", .{ k, @errorName(e) });
            break :blk null;
        };
    }
    var checks_sum: usize = 0;
    var failures_sum: usize = 0;
    var broken: usize = 0;
    for (children, 0..) |*ch, k| {
        const term = if (ch.*) |*child| child.wait(io) catch null else null;
        if (term == null or !(term.?.success() or (term.? == .exited and term.?.exited == 1))) {
            std.debug.print("shard {d}/{d} did not finish ({any})\n", .{ k, n, term });
            broken += 1;
            continue;
        }
        var pbuf: [96]u8 = undefined;
        const res = std.Io.Dir.cwd().readFileAlloc(io, try std.mem.print(&pbuf, "{s}/shard-{d}/result", .{ scratch_root, k }), gpa, .limited(64)) catch {
            std.debug.print("shard {d}/{d} wrote no count\n", .{ k, n });
            broken += 1;
            continue;
        };
        defer gpa.free(res);
        var it = std.mem.tokenizeAny(u8, res, " \n");
        checks_sum += std.fmt.parseInt(usize, it.next() orelse "x", 10) catch {
            broken += 1;
            continue;
        };
        failures_sum += std.fmt.parseInt(usize, it.next() orelse "x", 10) catch {
            broken += 1;
            continue;
        };
    }
    std.debug.print("{d} checks, {d} failures ({d} shards)\n", .{ checks_sum, failures_sum, n });
    if (broken != 0) {
        std.debug.print("{d} shard(s) broken\n", .{broken});
        return 1;
    }
    return if (failures_sum != 0) 1 else 0;
}
