// SPDX-License-Identifier: MIT

//! Comparative benchmark: `http` (the HTTP/1.1 server codec) against Go 1.26.0
//! `net/http` (the reference), the program behind the `**Performance:**` line
//! of the maturity card (CONVENTIONS.md §9, kept instrument kind 3).
//!
//! THIS IS A PROGRAM, NOT A TEST. `zig build bench-http` runs it (always
//! ReleaseFast); `zig build check-interop` compiles it. Needs go 1.26.0 (stdlib
//! only, `GOPROXY=off`). Run from the repository root.
//!
//! What it measures: a connection's worth of keep-alive requests, bytes in and
//! bytes out, no sockets. Ours `http.Server.serveStream` over a handler; Go's
//! `bufio.Reader` + `http.ReadRequest` in a loop + a handler writing the status
//! line, headers and body into a per-request buffer (the real Go server adds
//! the Date header, `Content-Length` bookkeeping and a socket write on top, so
//! the Go side is the lighter one here -- the ratio errs against us). One op =
//! 16 requests on one stream, the last `Connection: close`. Workloads, each
//! with the same handler on both sides:
//!   get      browser-like GET (10 headers, ~600 B head): read User-Agent, set
//!            3 headers, 200-byte JSON body
//!   post     POST with a 1 KiB `Content-Length` body, read to the end, "ok"
//!   chunked  POST with a chunked body (3 x 500 B), read to the end, "ok"
//!   large    GET answered with 64 KiB (`Content-Length` set, 16 x 4 KiB writes)
//!   headers  GET with 40 request headers (a proxied request): look one up
//! Result count = per request 200 + request-body bytes read + response-body
//! bytes written + the length of the header looked up, accumulated by the
//! handlers themselves; before any timing each side checks that one op gave
//! exactly 16 `HTTP/1.1 200` responses. Each side times the same way (double
//! the batch until it takes over 100 ms, best of five); the sides alternate for
//! BENCH_ROUNDS (default 3) rounds, each keeping its best. Ratios are ours/Go
//! by wall time; the verdict is the WORST ratio. Arguments filter workloads.
//!
//! The fastest in the field (since 2026-10-25): `tools/rust_fast_bench`,
//! hyper 1.11.0's HTTP/1.1 server connection (pinned by its Cargo.lock, built
//! `--offline`, so the crates must already be in cargo's cache) serving the
//! same `<workload>.wire` over an in-memory stream with the same handlers and
//! count; it writes `Date` and `Content-Length` itself, so it is the heavier
//! side there. The `/fast` column is ours / min(Go, hyper). `BENCH_FAST=0`
//! skips it.
//!
//! **HTTP/2** (since 2026-12-23): `zig build bench-http -- h2` times our own
//! server alone, without a reference, for a comparison of two revisions: build
//! both, run them in turn (row names behind `h2` choose among them). One op is one connection served from memory by
//! `h2_server.serve` without a dispatcher; the numbers are per request:
//!   h2-get    64 GETs in 8 rounds of 8 streams, handler and head as `get`
//!   h2-post   64 POSTs with a 1 KiB body in one DATA frame, 8 rounds of 8
//!   h2-large  16 GETs answered with 64 KiB each, one after another
//!   h2-get-w, h2-large-w  the same two with a dispatcher: one thread that
//!             runs the handlers beside the one that reads
//!   -p, -s behind a name: with `priorities`, and the client says nothing of
//!             them, or says `u=3` with each request
//!   h2-push   `Detached.push` of 64 octets on 8 open streams (per push)
//!   h2-download  our client instead: 64 GETs one after another, each answered
//!             with 60 000 octets in four DATA frames (`h2_client.Session`)

const std = @import("std");
const bench = @import("benchkit");
const http = @import("http");

const bench_name = "bench-http";
const work_dir = ".zig-cache/bench-http";
const go_dir = "modules/http/tools/go_bench";
const ref_short = "Go";
const ref_card = "Go 1.26.0 net/http";

const net_base: ?[]const u8 = null;
const info_only = [_][]const u8{};
const names = [_][]const u8{ "get", "post", "chunked", "large", "headers" };
const n_req = 16;
const fast_rs_manifest = "modules/http/tools/rust_fast_bench/Cargo.toml";
const fast_rs_exe = "modules/http/tools/rust_fast_bench/target/release/http_fast_bench";

const Data = struct {
    wires: [names.len][]u8,
    out: []u8,
};

var total: u64 = 0;
const json_body = "{\"id\":42,\"name\":\"example\",\"tags\":[\"a\",\"b\",\"c\"],\"active\":true,\"score\":3.14159,\"description\":\"A short JSON document returned by the benchmark handler so that the response has a body of a realistic size.\",\"n\":1}                    ";
const block = @as([4096]u8, @splat('x'));

fn hGet(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const ua: []const u8 = req.header("User-Agent") orelse "";
    total += ua.len;
    try rw.setHeader("Content-Type", "application/json");
    try rw.setHeader("X-Request-Cost", "12");
    try rw.setHeader("Cache-Control", "no-store");
    try rw.writeAll(json_body[0..200]);
    total += 200 + 200;
}

fn hPost(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    total += req.reader().discardRemaining() catch 0;
    try rw.writeAll("ok");
    total += 200 + 2;
}

fn hLarge(_: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.setHeader("Content-Length", "65536");
    for (0..16) |_| try rw.writeAll(&block);
    total += 200 + 65536;
}

fn hHeaders(req: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    const tid: []const u8 = req.header("X-Trace-Id") orelse "";
    total += tid.len;
    try rw.writeAll("ok");
    total += 200 + 2;
}

fn once(d: *const Data, w: usize) u64 {
    total = 0;
    var head_buf: [8192]u8 = undefined;
    var request_body_buf: [4096]u8 = undefined;
    var response_body_buf: [8192]u8 = undefined;
    var chunk_buf: [512]u8 = undefined;
    var in: std.Io.Reader = .fixed(d.wires[w]);
    var out: std.Io.Writer = .fixed(d.out);
    http.Server.serveStream(.{
        .handler = switch (w) {
            0 => hGet,
            1, 2 => hPost,
            3 => hLarge,
            else => hHeaders,
        },
        .server_name = null,
    }, &in, &out, .{
        .head = &head_buf,
        .request_body = &request_body_buf,
        .response_body = &response_body_buf,
        .chunk = &chunk_buf,
    });
    return total;
}

fn setup(arena: std.mem.Allocator, io: std.Io, dir: std.Io.Dir) !Data {
    var d: Data = undefined;
    d.out = try arena.alloc(u8, 16 * (65536 + 1024));
    for (names, 0..) |name, wi| {
        var all: std.Io.Writer.Allocating = .init(arena);
        const w = &all.writer;
        for (0..n_req) |i| {
            const conn: []const u8 = if (i == n_req - 1) "close" else "keep-alive";
            switch (wi) {
                0 => try w.print(
                    "GET /api/items/{d}?expand=owner&fields=id,name HTTP/1.1\r\n" ++
                        "Host: api.example.com\r\n" ++
                        "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36\r\n" ++
                        "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8\r\n" ++
                        "Accept-Language: cs,en-US;q=0.9,en;q=0.8\r\n" ++
                        "Accept-Encoding: gzip, deflate, br\r\n" ++
                        "Cookie: sid=3f9a8c1d2b7e4a6f90c1d2e3f4a5b6c7; theme=dark; lang=cs; consent=yes\r\n" ++
                        "Referer: https://api.example.com/dashboard\r\n" ++
                        "Cache-Control: max-age=0\r\n" ++
                        "Upgrade-Insecure-Requests: 1\r\n" ++
                        "Connection: {s}\r\n\r\n",
                    .{ i, conn },
                ),
                1 => {
                    try w.print("POST /api/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nContent-Length: 1024\r\nConnection: {s}\r\n\r\n", .{conn});
                    try w.splatByteAll('{', 1024);
                },
                2 => {
                    try w.print("POST /api/items HTTP/1.1\r\nHost: api.example.com\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: {s}\r\n\r\n", .{conn});
                    for (0..3) |_| {
                        try w.writeAll("1f4\r\n");
                        try w.splatByteAll('{', 500);
                        try w.writeAll("\r\n");
                    }
                    try w.writeAll("0\r\n\r\n");
                },
                3 => try w.print("GET /big HTTP/1.1\r\nHost: api.example.com\r\nConnection: {s}\r\n\r\n", .{conn}),
                else => {
                    try w.print("GET /proxy/{d} HTTP/1.1\r\nHost: api.example.com\r\n", .{i});
                    for (0..38) |h| try w.print("X-Header-{d:0>2}: value-{d:0>2}-abcdefghijklmnop\r\n", .{ h, h });
                    try w.print("X-Trace-Id: abcdef0123456789\r\nConnection: {s}\r\n\r\n", .{conn});
                },
            }
        }
        d.wires[wi] = try arena.dupe(u8, all.written());
        try dir.writeFile(io, .{ .sub_path = try arena.print("{s}.wire", .{name}), .data = d.wires[wi] });
    }
    // Each workload must give exactly 16 responses on our side too.
    for (names, 0..) |_, wi| {
        var in: std.Io.Reader = .fixed(d.wires[wi]);
        var out: std.Io.Writer = .fixed(d.out);
        var hb: [8192]u8 = undefined;
        var rb: [4096]u8 = undefined;
        var sb: [8192]u8 = undefined;
        var cb: [512]u8 = undefined;
        http.Server.serveStream(.{ .handler = switch (wi) {
            0 => hGet,
            1, 2 => hPost,
            3 => hLarge,
            else => hHeaders,
        }, .server_name = null }, &in, &out, .{ .head = &hb, .request_body = &rb, .response_body = &sb, .chunk = &cb });
        const n = std.mem.count(u8, out.buffered(), "HTTP/1.1 200 ");
        if (n != n_req) {
            std.debug.print("{s}: workload {s}: expected {d} responses, got {d}\n", .{ bench_name, names[wi], n_req, n });
            return error.BadWorkload;
        }
    }
    return d;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const cwd = std.Io.Dir.cwd();
    try cwd.createDirPath(io, work_dir);
    var dir = try cwd.openDir(io, work_dir, .{});
    defer dir.close(io);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const args = try init.minimal.args.toSlice(arena);
    const filters = if (args.len > 1) args[1..] else &[_][:0]const u8{};
    if (filters.len != 0 and std.mem.eql(u8, filters[0], "h2")) return h2Rows(init, filters[1..]);
    const rounds: usize = if (init.environ_map.get("BENCH_ROUNDS")) |r| try std.fmt.parseInt(usize, r, 10) else 3;

    var d: Data = try setup(arena, io, dir);

    const exe = try bench.goBuild(arena, io, bench_name, init.environ_map, .{ .exe = "go", .dir = go_dir, .abs = abs });
    const use_fast = if (init.environ_map.get("BENCH_FAST")) |v| !std.mem.eql(u8, v, "0") else true;
    if (use_fast) try rustBuild(arena, io);
    var buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &buf);
    const w = &stdout.interface;
    try w.print("{s:<22} {s:>11} {s:>11} {s:>8} {s:>8} {s:>7} {s:>7}  count\n", .{ "workload", "ours ns", ref_short ++ " ns", "gross", "net", "spr us", "spr ref" });
    if (use_fast) try w.print("{s:<22} {s:>11} {s:>8} {s:>7}  (hyper)\n", .{ "", "hyper ns", "/fast", "spr" });
    try w.flush();
    var worst: f64 = 0;
    var worst_fast: f64 = 0;
    var best: f64 = std.math.inf(f64);
    var max_spread: f64 = 0;
    var mismatch = false;
    var base_ours: f64 = 0;
    var base_ref: f64 = 0;
    for (names, 0..) |name, wi| {
        if (filters.len > 0) {
            var hit = false;
            for (filters) |f| hit = hit or std.mem.find(u8, name, f) != null;
            if (!hit) continue;
        }
        var ours: bench.Side = .{};
        var go: bench.Side = .{};
        var rs: bench.Side = .{};
        const rs_name = try arena.print("rs.{s}", .{name});
        for (0..rounds) |_| {
            go.add(try bench.foreign(arena, io, bench_name, exe, abs, name, null));
            if (use_fast) rs.add(try bench.foreign(arena, io, bench_name, fast_rs_exe, abs, rs_name, null));
            ours.add(bench.timeIt(io, .{ .fd = null }, once, .{ &d, wi }, true));
        }
        const gross = ours.best_ns / go.best_ns;
        // `net_base` (a workload name): the cost of the HTTP stacks both sides
        // carry is that workload; the module's own ratio is what is left over.
        var net: f64 = std.math.nan(f64);
        const in_net = std.mem.startsWith(u8, name, if (@hasDecl(@This(), "net_prefix")) @field(@This(), "net_prefix") else "");
        if (net_base) |nb| {
            if (std.mem.eql(u8, nb, name)) {
                base_ours = ours.best_ns;
                base_ref = go.best_ns;
            } else if (in_net and base_ref != 0 and go.best_ns > base_ref) {
                net = (ours.best_ns - base_ours) / (go.best_ns - base_ref);
            }
        }
        const ratio = if (net_base != null and !std.math.isNan(net)) net else gross;
        const info = for (info_only) |n| {
            if (std.mem.eql(u8, n, name)) break true;
        } else false;
        if (!info) {
            worst = @max(worst, ratio);
            best = @min(best, ratio);
        }
        max_spread = @max(max_spread, @max(ours.spread(false), go.spread(false)));
        const same = ours.count == go.count;
        mismatch = mismatch or !same;
        try w.print("{s:<22} {d:>11.0} {d:>11.0} {d:>8.3} {d:>8.3} {d:>6.1}% {d:>6.1}%  {d}{s}\n", .{ name, ours.best_ns, go.best_ns, gross, net, 100 * ours.spread(false), 100 * go.spread(false), ours.count, if (same and !info) "" else if (same) "  (info only, not in the verdict)" else " ≠ " ++ ref_short });
        if (use_fast) {
            const fast = ours.best_ns / @min(go.best_ns, rs.best_ns);
            if (!info) worst_fast = @max(worst_fast, fast);
            max_spread = @max(max_spread, rs.spread(false));
            const rs_same = rs.count == ours.count;
            mismatch = mismatch or !rs_same;
            try w.print("{s:<22} {d:>11.0} {d:>8.3} {d:>6.1}%{s}\n", .{ "", rs.best_ns, fast, 100 * rs.spread(false), if (rs_same) "" else " ≠ hyper" });
        }
        try w.flush();
    }
    try w.print("rounds: {d}; ratios by wall time{s}; largest spread {d:.1}%{s}\n", .{ rounds, if (net_base != null) " (verdict = net of the " ++ net_base.? ++ " workload)" else "", 100 * max_spread, if (max_spread > 0.05) " (OVER 5 %: noisy run, repeat)" else "" });
    if (mismatch) {
        try w.writeAll(bench_name ++ ": FAILED -- a result count differs from the reference's; the timing means nothing until it agrees\n");
        try w.flush();
        return 1;
    }
    try w.print("\nworst ours/{s} = {d:.2} (best {d:.2})\n", .{ ref_short, worst, best });
    if (use_fast) try w.print("worst ours/min(Go, hyper) = {d:.2}\n", .{worst_fast});
    if (filters.len == 0) {
        if (use_fast)
            try w.print("card: **Performance:** ref {d:.2}–{d:.2}× {s} · fastest {d:.2}× hyper 1.11.0 (measured <today>)\n", .{ best, worst, ref_card, worst_fast })
        else
            try w.print("card: **Performance:** ref {d:.2}–{d:.2}× {s} · fastest ? (measured <today>)\n", .{ best, worst, ref_card });
    }
    try w.flush();
    return 0;
}

const H2Row = struct { name: []const u8, handler: http.Server.Handler, streams: usize, together: usize, body: usize = 0, ops: usize, worker: bool = false, priorities: bool = false, said: bool = false };
const h2_rows = [_]H2Row{
    .{ .name = "h2-get", .handler = hGet, .streams = 64, .together = 8, .ops = 64 },
    .{ .name = "h2-post", .handler = hPost, .streams = 64, .together = 8, .body = 1024, .ops = 64 },
    .{ .name = "h2-large", .handler = hLarge, .streams = 16, .together = 1, .ops = 16 },
    .{ .name = "h2-get-w", .handler = hGet, .streams = 64, .together = 8, .ops = 64, .worker = true },
    .{ .name = "h2-large-w", .handler = hLarge, .streams = 16, .together = 1, .ops = 16, .worker = true },
    .{ .name = "h2-get-p", .handler = hGet, .streams = 64, .together = 8, .ops = 64, .priorities = true },
    .{ .name = "h2-get-w-p", .handler = hGet, .streams = 64, .together = 8, .ops = 64, .worker = true, .priorities = true },
    .{ .name = "h2-get-w-s", .handler = hGet, .streams = 64, .together = 8, .ops = 64, .worker = true, .priorities = true, .said = true },
    .{ .name = "h2-large-w-p", .handler = hLarge, .streams = 16, .together = 1, .ops = 16, .worker = true, .priorities = true },
    .{ .name = "h2-large-w-s", .handler = hLarge, .streams = 16, .together = 1, .ops = 16, .worker = true, .priorities = true, .said = true },
    .{ .name = "h2-push", .handler = hDetach, .streams = 8, .together = 8, .ops = 8 * h2_pushes },
};
const h2_pushes = 1000;

/// Client octets, handed out up to the next cut: what one read gives.
const Rounds = struct {
    octets: []const u8,
    cuts: []const usize,
    at: usize = 0,
    round: usize = 0,
    reader: std.Io.Reader,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const x: *Rounds = @alignCast(@fieldParentPtr("reader", r));
        if (x.at == x.octets.len) return error.EndOfStream;
        const n = try w.write(limit.sliceConst(x.octets[x.at..x.cuts[x.round]]));
        x.at += n;
        if (x.at == x.cuts[x.round]) x.round += 1;
        return n;
    }
};

const H2Data = struct { gpa: std.mem.Allocator, octets: [h2_rows.len][]const u8, cuts: [h2_rows.len][]const usize, out: []u8, in: []u8, down: []const u8 = "", down_cuts: []const usize = &.{} };

fn hDetach(_: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.writeAll("ok");
    try rw.flush();
    rw.detach();
    total += 200 + 2;
}

fn h2Push(_: ?*anyopaque, d: http.h2_server.Detached) http.h2_server.IdleVerdict {
    for (0..h2_pushes) |_| for (0..8) |i| {
        d.push(@intCast(2 * i + 1), block[0..64]) catch return .close;
        total += 64;
    };
    d.flush() catch {};
    return .close;
}

/// The dispatcher of the `-w` rows. `total` stays right with one thread.
const Worker = struct {
    io: std.Io,
    mutex: std.Io.Mutex = .init,
    more: std.Io.Condition = .init,
    tasks: [64]http.mux.Task = undefined,
    head: usize = 0,
    tail: usize = 0,

    fn spawn(ctx: ?*anyopaque, task: http.mux.Task) bool {
        const x: *Worker = @ptrCast(@alignCast(ctx.?));
        x.mutex.lockUncancelable(x.io);
        defer x.mutex.unlock(x.io);
        if (x.head - x.tail == x.tasks.len) return false;
        x.tasks[x.head % x.tasks.len] = task;
        x.head += 1;
        x.more.signal(x.io);
        return true;
    }

    /// Until the process ends.
    fn run(x: *Worker) void {
        while (true) {
            x.mutex.lockUncancelable(x.io);
            while (x.head == x.tail) x.more.waitUncancelable(x.io, &x.mutex);
            const task = x.tasks[x.tail % x.tasks.len];
            x.tail += 1;
            x.mutex.unlock(x.io);
            task.func(task.ctx);
        }
    }
};
var worker: Worker = undefined;

fn h2Once(d: *const H2Data, i: usize) u64 {
    total = 0;
    var x: Rounds = .{
        .octets = d.octets[i],
        .cuts = d.cuts[i],
        .reader = .{ .vtable = &.{ .stream = Rounds.stream }, .buffer = d.in, .seek = 0, .end = 0 },
    };
    var out: std.Io.Writer = .fixed(d.out);
    http.h2_server.serve(d.gpa, .{
        .handler = h2_rows[i].handler,
        .on_detached_idle = h2Push,
        .priorities = h2_rows[i].priorities,
        .dispatcher = if (h2_rows[i].worker) .{ .ctx = &worker, .spawn = Worker.spawn } else null,
    }, &x.reader, &out);
    // With a worker the number of credit frames is the scheduler's.
    return if (h2_rows[i].worker) total else total + out.end;
}

/// h2-download: our client fetches `download_count` bodies of `download_len`
/// octets one after another, each answered in one read of the connection.
const download_count = 64;
const download_len = 60_000;

fn h2Download(d: *const H2Data) u64 {
    return h2DownloadAll(d) catch |err| std.debug.panic("h2-download: {t}", .{err});
}

fn h2DownloadAll(d: *const H2Data) !u64 {
    var x: Rounds = .{
        .octets = d.down,
        .cuts = d.down_cuts,
        .reader = .{ .vtable = &.{ .stream = Rounds.stream }, .buffer = d.in, .seek = 0, .end = 0 },
    };
    var out: std.Io.Writer = .fixed(d.out);
    var s: http.h2_client.Session = try .init(d.gpa, &x.reader, &out, .{});
    defer s.deinit();
    var sum: u64 = 0;
    var buf: [16 << 10]u8 = undefined;
    for (0..download_count) |_| {
        const id = try s.request(.get, "/api/export", .{ .authority = "api.example.com" });
        sum += (try s.awaitHead(id)).status;
        while (true) {
            const n = try s.readBody(id, &buf);
            if (n == 0) break;
            sum += n;
        }
        s.release(id);
    }
    if (sum != download_count * (download_len + 200)) return error.WrongBody;
    return sum;
}

/// What the server sends for `h2Download`.
fn h2DownloadWire(arena: std.mem.Allocator, d: *H2Data) !void {
    const h2 = http.h2;
    var octets: std.ArrayList(u8) = .empty;
    var cuts: std.ArrayList(usize) = .empty;
    var enc: http.hpack.Encoder = .init(arena, .{});
    const body = try arena.alloc(u8, download_len);
    @memset(body, 'd');
    try h2.encodeSettings(arena, &octets, .{});
    for (0..download_count) |n| {
        const id: u31 = @intCast(2 * n + 1);
        var head: std.ArrayList(u8) = .empty;
        try enc.encodeBlock(&.{
            .{ .name = ":status", .value = "200" },
            .{ .name = "content-type", .value = "application/octet-stream" },
            .{ .name = "content-length", .value = std.fmt.comptimePrint("{d}", .{download_len}) },
            .{ .name = "server", .value = "origin" },
        }, &head);
        try h2.encodeHeaders(arena, &octets, id, head.items, .{});
        var at: usize = 0;
        while (at < body.len) {
            const len = @min(16_384, body.len - at);
            at += len;
            try h2.encodeData(arena, &octets, id, body[0..len], .{ .end_stream = at == body.len });
        }
        try cuts.append(arena, octets.items.len);
    }
    d.down = octets.items;
    d.down_cuts = cuts.items;
}

fn h2Wanted(filters: anytype, name: []const u8) bool {
    for (filters) |f| if (std.mem.eql(u8, f, name)) return true;
    return filters.len == 0;
}

fn h2Rows(init: std.process.Init, filters: anytype) !u8 {
    const arena = init.arena.allocator();
    const h2 = http.h2;
    worker = .{ .io = init.io };
    (try std.Thread.spawn(.{}, Worker.run, .{&worker})).detach();
    var d: H2Data = .{ .gpa = std.heap.smp_allocator, .octets = undefined, .cuts = undefined, .out = try arena.alloc(u8, 4 << 20), .in = try arena.alloc(u8, 64 << 10) };
    for (h2_rows, 0..) |row, i| {
        var octets: std.ArrayList(u8) = .empty;
        var cuts: std.ArrayList(usize) = .empty;
        var enc: http.hpack.Encoder = .init(arena, .{});
        try octets.appendSlice(arena, h2.preface);
        try h2.encodeSettings(arena, &octets, .{ .initial_window_size = 1 << 24 });
        try h2.encodeWindowUpdate(arena, &octets, 0, 1 << 24);
        for (0..row.streams) |n| {
            const id: u31 = @intCast(2 * n + 1);
            var head: std.ArrayList(u8) = .empty;
            try enc.encodeBlock(&.{
                .{ .name = ":method", .value = if (row.body == 0) "GET" else "POST" },
                .{ .name = ":scheme", .value = "https" },
                .{ .name = ":authority", .value = "api.example.com" },
                .{ .name = ":path", .value = try arena.print("/api/items/{d}?expand=owner&fields=id,name", .{n}) },
                .{ .name = "user-agent", .value = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36" },
                .{ .name = "accept", .value = "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" },
                .{ .name = "accept-language", .value = "cs,en-US;q=0.9,en;q=0.8" },
                .{ .name = "cookie", .value = "sid=3f9a8c1d2b7e4a6f90c1d2e3f4a5b6c7; theme=dark; lang=cs; consent=yes" },
                if (row.said) .{ .name = "priority", .value = "u=3" } else .{ .name = "cache-control", .value = "max-age=0" },
            }, &head);
            try h2.encodeHeaders(arena, &octets, id, head.items, .{ .end_stream = row.body == 0 });
            if (row.body != 0) try h2.encodeData(arena, &octets, id, block[0..row.body], .{ .end_stream = true });
            if ((n + 1) % row.together == 0) try cuts.append(arena, octets.items.len);
        }
        d.octets[i] = octets.items;
        d.cuts[i] = cuts.items;
    }
    try h2DownloadWire(arena, &d);
    var buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &buf);
    if (h2Wanted(filters, "h2-download")) {
        var side: bench.Side = .{};
        for (0..3) |_| side.add(bench.timeIt(init.io, .{ .fd = null }, h2Download, .{&d}, true));
        try stdout.interface.print("{s:<12} {d:>9.1} ns  spread {d:.1}%  count {d}\n", .{ "h2-download", side.best_ns / download_count, 100 * side.spread(false), side.count });
        try stdout.interface.flush();
    }
    for (h2_rows, 0..) |row, i| {
        if (!h2Wanted(filters, row.name)) continue;
        var side: bench.Side = .{};
        for (0..3) |_| side.add(bench.timeIt(init.io, .{ .fd = null }, h2Once, .{ &d, i }, true));
        try stdout.interface.print("{s:<12} {d:>9.1} ns  spread {d:.1}%  count {d}\n", .{ row.name, side.best_ns / @as(f64, @floatFromInt(row.ops)), 100 * side.spread(false), side.count });
        try stdout.interface.flush();
    }
    return 0;
}

/// `cargo build --release --offline` of tools/rust_fast_bench.
fn rustBuild(arena: std.mem.Allocator, io: std.Io) !void {
    std.debug.print("{s}: building the Rust side ...\n", .{bench_name});
    const res = std.process.run(arena, io, .{
        .argv = &.{ "cargo", "build", "--release", "--offline", "--quiet", "--manifest-path", fast_rs_manifest },
    }) catch |e| {
        std.debug.print("{s}: could not run cargo ({t}) -- BENCH_FAST=0 skips this side\n", .{ bench_name, e });
        return error.CargoBuildFailed;
    };
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("{s}: cargo build failed:\n{s}\n", .{ bench_name, res.stderr });
        return error.CargoBuildFailed;
    }
}
