// SPDX-License-Identifier: MIT

//! C2SP x509-limbo (https://github.com/C2SP/x509-limbo) against `verifyChain`:
//! the `--limbo PATH` mode of `interop.zig`, with Go's verdict beside every
//! difference. Needs no network, only `go` and the suite's `limbo.json`, which
//! is 40 MB and therefore not committed:
//!
//!   curl -fLo .zig-cache/limbo.json \
//!     https://raw.githubusercontent.com/C2SP/x509-limbo/<commit>/limbo.json
//!   zig build interop-x509 -- --limbo .zig-cache/limbo.json [--write]
//!
//! Exit 1 when a case comes out other than the suite expects and is not in
//! `src/data/limbo/deviations.tsv` (id, reason), or is there without need.
//! `--write` freezes the small cases into `src/data/limbo/corpus.bin`, which
//! `limbo_test.zig` replays in `test-x509`. The suite in use: commit
//! 815c1fbd1e84768bfb7d4b830f358a3e234a0901 (9810 cases, 2026-12-28), sha256 of
//! limbo.json 5251fb2c621b3d3e46fb2ed618ee4a93097751479eb2d234306d487d99fac540.

const std = @import("std");
const x509 = @import("x509");
const bench = @import("benchkit");
const interop = @import("interop.zig");
const Allocator = std.mem.Allocator;

const data_dir = "modules/x509/src/data/limbo/";

/// The cases `--write` commits: all but the generated bettertls matrix, the
/// chains of real sites and those over 30 KB, plus the bettertls cases that
/// found the missing backtracking over a refused path.
fn frozen(c: Case) bool {
    if (std.mem.startsWith(u8, c.id, "online::")) return false;
    if (std.mem.startsWith(u8, c.id, "bettertls::")) {
        for ([_][]const u8{ "50", "51", "56", "57" }) |n| {
            if (std.mem.startsWith(u8, c.id, "bettertls::pathbuilding::tc") and std.mem.eql(u8, c.id["bettertls::pathbuilding::tc".len..], n)) return true;
        }
        return false;
    }
    var size: usize = 0;
    for ([_][]const []const u8{ c.roots, c.chain, c.crls }) |l| {
        for (l) |d| size += d.len;
    }
    return size <= 30_000;
}

fn writeCorpus(io: std.Io, arena: Allocator, cases: []const Case) !usize {
    var out: std.Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    var n: u32 = 0;
    for (cases) |c| n += @intFromBool(frozen(c));
    try w.writeAll("X509LMB\x01");
    try w.writeInt(u32, n, .little);
    for (cases) |c| if (frozen(c)) {
        try w.writeByte(@intCast(c.id.len));
        try w.writeAll(c.id);
        try w.writeByte(@intFromBool(c.accept));
        try w.writeByte(@intFromBool(c.client));
        try w.writeInt(i64, c.time, .little);
        const host = c.host orelse "";
        try w.writeByte(@intCast(host.len));
        try w.writeAll(host);
        try w.writeInt(u16, if (c.max_intermediates) |m| @intCast(m) else 0xffff, .little);
        for ([_][]const []const u8{ c.roots, c.chain, c.crls }) |l| {
            try w.writeByte(@intCast(l.len));
            for (l) |d| {
                try w.writeInt(u32, @intCast(d.len), .little);
                try w.writeAll(d);
            }
        }
    };
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = data_dir ++ "corpus.bin", .data = out.written() });
    return n;
}

/// The wall clock of a case without `validation_time`: fixed, so that a run is
/// repeatable (2026-12-28; the suite's undated certificates run to 2969).
const t_default: i64 = 1798416000;

const PeerName = struct { kind: []const u8, value: []const u8 };

const TestCase = struct {
    id: []const u8,
    features: []const []const u8 = &.{},
    validation_kind: []const u8,
    trusted_certs: []const []const u8,
    untrusted_intermediates: []const []const u8,
    peer_certificate: []const u8,
    validation_time: ?[]const u8 = null,
    extended_key_usage: []const []const u8 = &.{},
    expected_result: []const u8,
    expected_peer_name: ?PeerName = null,
    max_chain_depth: ?u32 = null,
    crls: []const []const u8 = &.{},
};

const Suite = struct { version: u32, testcases: []const TestCase };

/// One case in the form `verifyChain` takes.
pub const Case = struct {
    id: []const u8,
    accept: bool,
    time: i64,
    host: ?[]const u8,
    client: bool,
    /// `null`: the module's default.
    max_intermediates: ?u32,
    roots: []const []const u8,
    /// Leaf first.
    chain: []const []const u8,
    crls: []const []const u8,
};

fn pemToDer(a: Allocator, pem: []const u8) ![]const u8 {
    const begin = std.mem.find(u8, pem, "-----BEGIN ") orelse return error.BadPem;
    const body = begin + (std.mem.findScalar(u8, pem[begin..], '\n') orelse return error.BadPem);
    const end = std.mem.findPos(u8, pem, body, "-----END ") orelse return error.BadPem;
    const dec = std.base64.standard.decoderWithIgnore("\r\n");
    const out = try a.alloc(u8, dec.calcSizeUpperBound(end - body));
    return out[0..try dec.decode(out, pem[body..end])];
}

fn ders(a: Allocator, pems: []const []const u8) ![]const []const u8 {
    const out = try a.alloc([]const u8, pems.len);
    for (pems, out) |p, *o| o.* = try pemToDer(a, p);
    return out;
}

/// `YYYY-MM-DDTHH:MM:SS[.fff]+00:00` or `…Z`; the fraction is dropped (`now_sec` is whole seconds).
fn parseTime(s: []const u8) !i64 {
    if (s.len < 20) return error.BadTime;
    if (!std.mem.endsWith(u8, s, "+00:00") and s[s.len - 1] != 'Z') return error.BadTime;
    const y = try std.fmt.parseInt(i64, s[0..4], 10);
    const m = try std.fmt.parseInt(i64, s[5..7], 10);
    const d = try std.fmt.parseInt(i64, s[8..10], 10);
    // Days from civil, March-based years.
    const yy = if (m <= 2) y - 1 else y;
    const mm = if (m <= 2) m + 9 else m - 3;
    const days = 365 * yy + @divFloor(yy, 4) - @divFloor(yy, 100) + @divFloor(yy, 400) + @divFloor(153 * mm + 2, 5) + d - 1 - 719468;
    return days * 86400 + try std.fmt.parseInt(i64, s[11..13], 10) * 3600 +
        try std.fmt.parseInt(i64, s[14..16], 10) * 60 + try std.fmt.parseInt(i64, s[17..19], 10);
}

fn convert(a: Allocator, t: TestCase) !Case {
    const chain = try a.alloc([]const u8, 1 + t.untrusted_intermediates.len);
    chain[0] = try pemToDer(a, t.peer_certificate);
    for (t.untrusted_intermediates, chain[1..]) |p, *o| o.* = try pemToDer(a, p);
    return .{
        .id = t.id,
        .accept = std.mem.eql(u8, t.expected_result, "SUCCESS"),
        .time = if (t.validation_time) |s| try parseTime(s) else t_default,
        // An RFC 822 peer name has no counterpart in `expected_host`.
        .host = if (t.expected_peer_name) |p| (if (std.mem.eql(u8, p.kind, "RFC822")) null else p.value) else null,
        .client = std.mem.eql(u8, t.validation_kind, "CLIENT"),
        .max_intermediates = t.max_chain_depth,
        .roots = try ders(a, t.trusted_certs),
        .chain = chain,
        .crls = try ders(a, t.crls),
    };
}

/// null = accepted.
fn judge(gpa: Allocator, c: Case) ?[]const u8 {
    var opts: x509.Options = .{
        .now_sec = c.time,
        .expected_host = c.host,
        .usages_any_of = if (c.client) &.{.client_auth} else &.{.server_auth},
    };
    if (c.max_intermediates) |n| opts.max_intermediates = n;
    // The suite gives a CRL for the leaf's issuer only.
    if (c.crls.len != 0) opts.revocation = .{ .crls = c.crls, .scope = .leaf_only };
    _ = x509.verifyChain(gpa, c.chain, c.roots, opts) catch |e| return @errorName(e);
    return null;
}

/// Go's verdict per case, through `go_oracle`. A case with CRLs or a depth
/// limit has no counterpart there: null.
fn goVerdicts(arena: Allocator, io: std.Io, env: *const std.process.Environ.Map, cases: []const Case) ![]const ?interop.GoResult {
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, interop.work_dir);
    const abs = try cwd.realPathFileAlloc(io, interop.work_dir, arena);
    const exe = try bench.goBuild(arena, io, "interop-x509", env, .{ .exe = "go", .dir = interop.go_dir, .abs = abs, .out = "x509_oracle" });
    var input: std.Io.Writer.Allocating = .init(arena);
    for (cases) |c| if (goCanJudge(c)) try interop.writeGoCase(&input.writer, .{
        .id = c.id,
        .family = "limbo",
        .roots = c.roots,
        .inters = c.chain[1..],
        .leaf = c.chain[0],
        .time = c.time,
        .dns_name = c.host,
        .usages = if (c.client) 2 else 1,
    });
    const file = try std.fmt.allocPrint(arena, "{s}/limbo.jsonl", .{abs});
    try cwd.writeFile(io, .{ .sub_path = file, .data = input.written() });
    const judged = try std.process.run(arena, io, .{ .argv = &.{ exe, file }, .stdout_limit = .limited(1 << 26) });
    if (judged.term != .exited or judged.term.exited != 0) {
        std.debug.print("limbo: the Go side failed:\n{s}\n", .{judged.stderr});
        return error.GoFailed;
    }
    const out = try arena.alloc(?interop.GoResult, cases.len);
    var lines = std.mem.splitScalar(u8, judged.stdout, '\n');
    for (cases, out) |c, *o| {
        o.* = null;
        if (!goCanJudge(c)) continue;
        o.* = try std.json.parseFromSliceLeaky(interop.GoResult, arena, lines.next() orelse return error.GoStopped, .{ .ignore_unknown_fields = true });
        if (!std.mem.eql(u8, o.*.?.id, c.id)) return error.GoOutOfStep;
    }
    return out;
}

fn goCanJudge(c: Case) bool {
    return c.crls.len == 0 and c.max_intermediates == null;
}

const Judged = struct { err: ?[]const u8 = null, ns: i96 = 0 };

fn judgeSome(gpa: Allocator, io: std.Io, cases: []const Case, out: []Judged, next: *std.atomic.Value(usize)) void {
    while (true) {
        const i = next.fetchAdd(1, .monotonic);
        if (i >= cases.len) return;
        const t0 = std.Io.Clock.awake.now(io);
        out[i].err = judge(gpa, cases[i]);
        out[i].ns = t0.durationTo(std.Io.Clock.awake.now(io)).nanoseconds;
    }
}

pub fn run(gpa: Allocator, arena: Allocator, io: std.Io, env: *const std.process.Environ.Map, path: []const u8, write: bool) !u8 {
    const text = try std.Io.Dir.cwd().readFileAlloc(io, path, arena, .limited(1 << 28));
    const suite = try std.json.parseFromSliceLeaky(Suite, arena, text, .{ .ignore_unknown_fields = true });
    const cases = try arena.alloc(Case, suite.testcases.len);
    for (suite.testcases, cases) |t, *c| c.* = try convert(arena, t);

    var listed: std.StringArrayHashMapUnmanaged([]const u8) = .empty;
    const table = try std.Io.Dir.cwd().readFileAlloc(io, data_dir ++ "deviations.tsv", arena, .limited(1 << 20));
    var rows = std.mem.tokenizeScalar(u8, table, '\n');
    while (rows.next()) |row| {
        const tab = std.mem.findScalar(u8, row, '\t') orelse return error.BadDeviations;
        try listed.put(arena, row[0..tab], row[tab + 1 ..]);
    }

    const judged = try arena.alloc(Judged, cases.len);
    var next: std.atomic.Value(usize) = .init(0);
    var threads: [8]std.Thread = undefined;
    const n_threads = @min(threads.len, std.Thread.getCpuCount() catch 1);
    for (threads[0..n_threads]) |*t| t.* = try std.Thread.spawn(.{}, judgeSome, .{ gpa, io, cases, judged, &next });
    for (threads[0..n_threads]) |t| t.join();
    const go = try goVerdicts(arena, io, env, cases);

    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    var n: [2][2]usize = @splat(@splat(0));
    var slowest: struct { ns: i96 = 0, id: []const u8 = "" } = .{};
    var surprises: usize = 0;
    for (cases, judged, go) |c, j, g| {
        if (j.ns > slowest.ns) slowest = .{ .ns = j.ns, .id = c.id };
        const ok = j.err == null;
        n[@intFromBool(c.accept)][@intFromBool(ok)] += 1;
        const reason: ?[]const u8 = if (listed.fetchSwapRemove(c.id)) |kv| kv.value else null;
        const known = reason != null;
        if ((ok != c.accept) == known) {
            // A row that claims to do as Go does is held to it.
            if (reason == null or !std.ascii.endsWithIgnoreCase(reason.?, "as Go")) continue;
            if (g) |r| if (r.ok == ok) continue;
            surprises += 1;
            try w.print("SURPRISE listed \"as Go\", and Go does not\t{s}\tgo: {s}\n", .{ c.id, if (g) |r| (if (r.ok) "ok" else r.msg) else "not asked" });
            continue;
        }
        surprises += 1;
        try w.print("SURPRISE {s}\t{s}\t{s}\tgo {s}: {s}\n", .{
            if (known) "listed, but as the suite expects" else if (ok) "accepted" else "rejected",
            c.id,
            j.err orelse "-",
            if (g) |r| (if (r.ok) "ok" else "reject") else "n/a",
            if (g) |r| r.msg else "",
        });
    }
    for (listed.keys()) |id| {
        surprises += 1;
        try w.print("SURPRISE listed, but not in the suite\t{s}\n", .{id});
    }
    try w.print("limbo: {d} cases; reject ok {d}, false accept {d}, accept ok {d}, false reject {d}; {d} surprise(s); slowest {d} us {s}\n", .{
        cases.len, n[0][0], n[0][1], n[1][1], n[1][0], surprises, @divTrunc(slowest.ns, 1000), slowest.id,
    });
    if (write and surprises == 0) try w.print("wrote " ++ data_dir ++ "corpus.bin: {d} cases\n", .{try writeCorpus(io, arena, cases)});
    try w.flush();
    return @intFromBool(surprises != 0);
}
