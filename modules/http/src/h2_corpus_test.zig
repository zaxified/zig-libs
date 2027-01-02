// SPDX-License-Identifier: MIT

//! Octet corpus of the HTTP/2 server: some thousands of generated sessions run
//! through `h2_server.serve`, and everything the peer and the hooks could see
//! is held to a hash recorded earlier (`expected`). It pins what the ordinary
//! tests only sample: which octets go out, in which order, and at which point
//! of the conversation they had been flushed.
//!
//! A session's trace holds, in order: how many octets were out each time the
//! server read (`R`) and flushed (`F`), what the handler saw of the request,
//! every `on_error` and `on_conn_state` call, what `Detached` answered, and at
//! the end all octets sent. The hash of a group covers its traces.
//!
//! An ordinary test run takes every `stride`-th session. With
//! `HTTP_H2_CORPUS=<dir>` all of them run, and each group is written to
//! `<dir>/<group>.txt`, one readable trace per session. **When a change is
//! meant to alter the wire,** do that before and after, read the diff, then
//! copy what the failure texts of both kinds of run say into `expected`.
//!
//! **The record says what the server does, not what it should.** A defect it
//! shows stays in it until the fix, which changes the hashes on purpose.
//!
//! **Order.** Without a dispatcher the engine is one task and the order is
//! fixed. With one, two harnesses fix it: `Coroutines` runs the connection and
//! its handlers as coroutines through `Dispatcher.io` (one runs, and hands over
//! only where it waits), so waits for credit and for the body are covered; on
//! the thread path (no `io`) one handler runs at a time and the reader holds
//! the next segment back until it has finished, which leaves out what depends
//! on a race there: a wait of the handler, GOAWAY and the end of the
//! connection while a handler runs. Those have their own tests in
//! `h2_server.zig`, by outcome.

const std = @import("std");
const testkit = @import("testkit");
const http = @import("root.zig");
const h2 = @import("h2.zig");
const hpack = @import("hpack.zig");
const gzip = @import("gzip.zig");
const h2_server = @import("h2_server.zig");
const Server = @import("Server.zig");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const testing = std.testing;
const F = hpack.Field;

/// Recorded on the server as it was before its protocol-neutral part moved to
/// `mux.zig` (2026-12-23). Changed since on purpose, the same day: the server's
/// own answer to HEAD ends with its head, a 1xx a handler sets is a 500, and a
/// closed stream gets no second RST_STREAM; and a response may stay open while its
/// request arrives, which changes the sessions with such a `detach` and no other.
/// Then of those sessions: 192 without the hook end that response, 2 report it when
/// a stream error took it, 1 resets it for a body longer than its `content-length`.
/// 2026-12-25: 108 sessions of `trailers`, all with a trailer section that is
/// malformed (a pseudo-header, a name or value of §8.2.1), reset that request;
/// 30 of `bodies`, streamed uploads, tell held credit of the connection as soon
/// as unread octets leave the peer no more room than that; 246 of `length` and
/// 160 of `random`, all with a streamed body that is not as long as declared,
/// reset that request, where the handler ran into a failed read or did not look.
/// Then, with handlers beside the reading: 530 sessions of `bodies`, `limits`, `random`,
/// `resets` and `ends` flush once or a few times less, because frames staged in one
/// section of the lock leave together. Not an octet differs. (`malformed`, whole, was
/// not up to date.) `threads` does not record its flushes any more.
/// Then 30 sessions of `length` and 1 of `random`: a streamed body that turns out not to
/// be as long as declared is read as far as it came before the read fails. In 3 of them
/// that is as far as the limit of the body, which the handler is then told.
/// Then 54 sessions of `bodies` with streamed uploads: the window of the connection is
/// given back as octets arrive, not as the handler reads. Only WINDOW_UPDATE frames of
/// stream 0 differ, in their place or how much they give by then.
/// Then 1829 sessions without a dispatcher whose handler flushes or detaches: what it
/// wrote is out at that point, not when the server next reads. Not an octet differs, nor
/// what is out at any read; only `F` lines do, in `malformed` (2), `bodies` (585),
/// `trailers` (48), `coding` (54), `resets` (8), `ends` (2), `detached` (960) and
/// `random` (170).
/// Then the sessions of `malformed` with the path `/w#f`: a fragment is malformed, they are
/// reset before the handler.
/// Then 228 sessions, all with a handler that calls `commitHead`, `/commit` or a CONNECT, in
/// `status` (116), `malformed` (6), `limits` (6), `random` (95) and `threads` (5): the head is out
/// at once. In 59 of them the response has no body, and ends with an empty DATA frame, where its
/// HEADERS had END_STREAM. The others differ in their flushes only.
/// Then 72 sessions of `coding`, all compressed and flushed on the way: what was written is in a
/// DATA frame at the flush, with an empty block of the encoder's behind it, not at the end.
/// 2027-01-01: 150 sessions of `length`, all with a `content-length` over the limit of the body
/// (1001 and 2^64 - 1 against 1000): the request is answered 413 at its head and its stream is
/// then reset with NO_ERROR. Before, 105 of them reset it for a body shorter than declared, 27
/// answered from a handler that did not read, and 18 answered 413 when the octets came, 12 of
/// those with a GOAWAY that no session has now.
/// Then the cap on the streams of a connection and the streams above a GOAWAY of ours: 5
/// sessions of `limits`, 395 of `resets` and 101 of `random`, all with
/// `max_streams_per_connection = 5` but 3 of `random`, where a handler or a shutdown said the
/// GOAWAY. With handlers beside the reading the cap is said when it is reached: in 395 sessions
/// it was never said, in the others later. Requests still arriving at the cap are served, where
/// the connection ended at once; a GOAWAY said before the cap is not said again at it (4); streams
/// above the GOAWAY are refused.
/// Then the same after every batch of frames and not only between two handlers, so without a
/// dispatcher too: 4 sessions of `limits`, 18 of `ends`, 486 of `detached`, 197 of `resets` and
/// 269 of `random`, each with a GOAWAY(NO_ERROR) at the cap or for a shutdown. It comes before
/// the responses of the handlers that still run (or in one write with them), where it came after
/// them or never; the streams up to its last one are answered with the same frames, later ones
/// are refused, where a handler that read its body had let them in.
/// Then 163 sessions of `detached` and 3 of `random`, without a dispatcher, after a GOAWAY of either
/// side: the connection ends when the idle hook closes the last response left open, where it read
/// once more. What that read had brought is not answered: a PING, a stream above our GOAWAY, and
/// in 8 a request the client sent after its own GOAWAY.
/// Then 4 sessions of `resets`, all with `max_unproductive_frames = 6`: DATA in flight for a stream
/// the server reset is no flood within that stream's window, so the request behind it is served
/// where the connection ended with GOAWAY(ENHANCE_YOUR_CALM).
/// Then 26 sessions of `ends` and 6 of `random`, with handlers beside the reading and a GOAWAY of the
/// client: when the last stream ends while the connection waits for the client, ours is said there too
/// (2027-01-02). One GOAWAY(NO_ERROR) more at the end, with its flush, and nothing else.
/// Then what `on_error` hears, in every group but `status` and `detached`: a refused request has
/// a name, those the server had refused in silence are told, and so is a broken stream or
/// connection; a handler that fails for it is not told beside it. Only `on_error` lines differ:
/// with those left out every trace is the old one.
/// Then 110 sessions of `resets` and 12 of `ends` without a dispatcher: after a violation of the
/// connection it is not read again. One read, the same GOAWAY a second time and a second report
/// of it are gone, and nothing else.
const expected = [_]struct { group: []const u8, sessions: u32, all: u64, part: u64 }{
    .{ .group = "status", .sessions = 348, .all = 0x734b6ec7cb9ae14f, .part = 0x633946a3002062e9 },
    .{ .group = "malformed", .sessions = 756, .all = 0x69582c1eb8ba29df, .part = 0xf887b5835eb558d9 },
    .{ .group = "length", .sessions = 1275, .all = 0xeeddcc6d5cdb2179, .part = 0xe17c68e2605fbff0 },
    .{ .group = "bodies", .sessions = 4230, .all = 0x87646068579cd52c, .part = 0x5519328191a7633e },
    .{ .group = "trailers", .sessions = 972, .all = 0xe3b235eeca751367, .part = 0x8e5119a59c565c59 },
    .{ .group = "coding", .sessions = 3696, .all = 0xecd5bad58592beae, .part = 0x70017c6d7ed2a91b },
    .{ .group = "resets", .sessions = 2304, .all = 0x98b4feaf85d08225, .part = 0xadcf0cbd1054cda4 },
    .{ .group = "ends", .sessions = 444, .all = 0x345b958e2bab9184, .part = 0xc349804fc5b704fb },
    .{ .group = "limits", .sessions = 852, .all = 0x49ac14553eff3258, .part = 0x2caa62d5a03aa7de },
    .{ .group = "detached", .sessions = 2112, .all = 0xfc0cd39f1a8871c2, .part = 0x00fdefd9e97c5800 },
    .{ .group = "random", .sessions = 3000, .all = 0x45f67b0898a8ecf9, .part = 0xb4ba138344c44555 },
    .{ .group = "threads", .sessions = 400, .all = 0xcb06ef8ae31ff3e2, .part = 0x38edff6ec0ce52a8 },
};

// ── the client's side ───────────────────────────────────────────────────────

/// Client octets and where they are cut into segments: the server gets one
/// segment per read. Frames are encoded without a connection's state, so that
/// anything can be sent, in any order.
const Wire = struct {
    a: Allocator,
    enc: hpack.Encoder,
    buf: std.ArrayList(u8) = .empty,
    cuts: std.ArrayList(usize) = .empty,
    next: u31 = 1,
    /// Every frame is a segment of its own.
    cut_each: bool = true,

    fn init(a: Allocator, settings: h2.Settings) !Wire {
        var w: Wire = .{ .a = a, .enc = .init(a, .{ .max_table_size = hpack.default_max_table_size, .huffman = .auto }) };
        try w.buf.appendSlice(a, h2.preface);
        try h2.encodeSettings(a, &w.buf, settings);
        try w.cut();
        return w;
    }
    fn cut(w: *Wire) !void {
        if (w.cuts.items.len == 0 or w.cuts.last().? != w.buf.items.len) try w.cuts.append(w.a, w.buf.items.len);
    }
    fn done(w: *Wire) !void {
        if (w.cut_each) try w.cut();
    }
    fn open(w: *Wire, fields: []const F, end: bool) !u31 {
        const id = w.next;
        w.next += 2;
        try w.head(id, fields, end);
        return id;
    }
    fn head(w: *Wire, id: u31, fields: []const F, end: bool) !void {
        var block: std.ArrayList(u8) = .empty;
        try w.enc.encodeBlock(fields, &block);
        try h2.encodeHeaders(w.a, &w.buf, id, block.items, .{ .end_stream = end });
        try w.done();
    }
    fn data(w: *Wire, id: u31, bytes: []const u8, end: bool) !void {
        var rest = bytes;
        while (rest.len > h2.default_max_frame_size) : (rest = rest[h2.default_max_frame_size..]) {
            try h2.encodeData(w.a, &w.buf, id, rest[0..h2.default_max_frame_size], .{});
            try w.done();
        }
        try h2.encodeData(w.a, &w.buf, id, rest, .{ .end_stream = end });
        try w.done();
    }
    fn rst(w: *Wire, id: u31, code: h2.ErrorCode) !void {
        try h2.encodeRstStream(w.a, &w.buf, id, code);
        try w.done();
    }
    fn credit(w: *Wire, id: u31, n: u31) !void {
        try h2.encodeWindowUpdate(w.a, &w.buf, id, n);
        try w.done();
    }
    fn ping(w: *Wire) !void {
        try h2.encodePing(w.a, &w.buf, .{ 1, 2, 3, 4, 5, 6, 7, 8 }, false);
        try w.done();
    }
    fn goaway(w: *Wire) !void {
        try h2.encodeGoaway(w.a, &w.buf, 0, .no_error, "");
        try w.done();
    }
};

fn request(a: Allocator, method: []const u8, path: []const u8, extra: []const F) ![]F {
    const base = [_]F{
        .{ .name = ":method", .value = method },
        .{ .name = ":scheme", .value = "http" },
        .{ .name = ":path", .value = path },
        .{ .name = ":authority", .value = "corpus.test" },
    };
    return std.mem.concat(a, F, &.{ &base, extra });
}

fn pattern(a: Allocator, n: usize) ![]u8 {
    const b = try a.alloc(u8, n);
    for (b, 0..) |*c, i| c.* = @intCast('a' + i % 23);
    return b;
}

// ── one session ─────────────────────────────────────────────────────────────

const Mode = union(enum) { inline_task, coroutines: u32, threads };

const Setup = struct {
    opts: h2_server.Options = .{ .handler = Case.handler },
    mode: Mode = .inline_task,
    /// `Options.draining` is set when the server reads this segment.
    drain_at: ?usize = null,
    /// Ends the octets early (a client that goes away in the middle).
    stop_at: ?usize = null,
    hook: Hook = .{},

    const Hook = struct { on: bool = false, pushes: u32 = 2, size: usize = 9, then: enum { close, leave, end_connection } = .close };
};

const Case = struct {
    gpa: Allocator,
    trace: std.ArrayList(u8) = .empty,
    out: std.ArrayList(u8) = .empty,
    marked: usize = 0,
    segs: []const u8,
    cuts: []const usize,
    seg: usize = 0,
    off: usize = 0,
    setup: Setup,
    draining: std.atomic.Value(bool) = .init(false),
    detached: std.ArrayList(u62) = .empty,
    hook_calls: u32 = 0,
    co: ?*Coroutines = null,
    threads: ?*Threads = null,
    reader: Reader,
    writer: Writer,

    fn note(c: *Case, comptime fmt: []const u8, args: anytype) void {
        c.trace.print(c.gpa, fmt ++ "\n", args) catch @panic("corpus: out of memory");
    }

    // ── what the server reads and writes ──
    fn readFn(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const c: *Case = @alignCast(@fieldParentPtr("reader", r));
        if (c.off == 0) {
            if (c.co) |co| co.settle();
            if (c.threads) |t| t.settle();
            c.note("R{d}", .{c.out.items.len});
            if (c.setup.drain_at == c.seg) c.draining.store(true, .monotonic);
        }
        while (c.seg < c.cuts.len) {
            const from = if (c.seg == 0) 0 else c.cuts[c.seg - 1];
            const to = @min(c.cuts[c.seg], c.setup.stop_at orelse std.math.maxInt(usize));
            if (from + c.off < to) {
                const n = try w.write(limit.sliceConst(c.segs[from + c.off .. to]));
                c.off += n;
                if (from + c.off == to) {
                    c.seg += 1;
                    c.off = 0;
                }
                return n;
            }
            c.seg += 1;
            c.off = 0;
        }
        return error.EndOfStream;
    }
    fn drainFn(w: *Writer, data: []const []const u8, splat: usize) Writer.Error!usize {
        const c: *Case = @alignCast(@fieldParentPtr("writer", w));
        c.put(w.buffered());
        w.end = 0;
        var n: usize = 0;
        for (data, 0..) |d, i| for (0..if (i == data.len - 1) splat else 1) |_| {
            c.put(d);
            n += d.len;
        };
        return n;
    }
    fn put(c: *Case, bytes: []const u8) void {
        c.out.appendSlice(c.gpa, bytes) catch @panic("corpus: out of memory");
    }
    fn flushFn(w: *Writer) Writer.Error!void {
        const c: *Case = @alignCast(@fieldParentPtr("writer", w));
        try Writer.defaultFlush(w);
        if (c.out.items.len == c.marked) return;
        c.marked = c.out.items.len;
        // On threads it is their race whether two small sections of the lock
        // leave in one flush or in two. What is out at each read is not.
        if (c.threads == null) c.note("F{d}", .{c.marked});
    }

    // ── hooks ──
    fn onError(ctx: ?*anyopaque, kind: Server.ErrorKind, err: ?anyerror, status: u16, _: ?std.Io.net.IpAddress) void {
        const c: *Case = @ptrCast(@alignCast(ctx.?));
        c.note("on_error {t} {s} {d}", .{ kind, if (err) |e| @errorName(e) else "-", status });
    }
    fn onState(ctx: ?*anyopaque, _: ?std.Io.net.IpAddress, state: Server.ConnState) void {
        const c: *Case = @ptrCast(@alignCast(ctx.?));
        c.note("state {t}", .{state});
    }
    fn incremental(_: ?*anyopaque, p: h2_server.RequestPreview) bool {
        return std.mem.startsWith(u8, p.path(), "/i/");
    }
    fn onIdle(ctx: ?*anyopaque, d: h2_server.Detached) h2_server.IdleVerdict {
        const c: *Case = @ptrCast(@alignCast(ctx.?));
        const hook = c.setup.hook;
        c.note("idle n={d}", .{d.count()});
        while (d.takeClosed()) |id| c.note("closed {d}", .{id});
        const bytes = pattern(c.gpa, hook.size) catch @panic("corpus: out of memory");
        defer c.gpa.free(bytes);
        for (c.detached.items) |id| {
            const room = d.writable(id);
            const r: []const u8 = if (d.push(id, bytes)) |_| "ok" else |e| @errorName(e);
            c.note("push {d} room={d} {s}", .{ id, room, r });
        }
        c.hook_calls += 1;
        if (c.hook_calls >= hook.pushes) switch (hook.then) {
            .close => {
                for (c.detached.items) |id| d.close(id);
                c.detached.clearRetainingCapacity();
            },
            .leave => {},
            .end_connection => return .close,
        };
        d.flush() catch c.note("flush failed", .{});
        return .proceed;
    }

    // ── the handler: `/<what>?<args>`, `/i/<what>` with the body as it lands ──
    fn arg(q: []const u8, name: []const u8) ?usize {
        var it = std.mem.splitScalar(u8, q, '&');
        while (it.next()) |kv| {
            const eq = std.mem.findScalar(u8, kv, '=') orelse continue;
            if (std.mem.eql(u8, kv[0..eq], name)) return std.fmt.parseInt(usize, kv[eq + 1 ..], 10) catch null;
        }
        return null;
    }
    fn write(c: *Case, rw: *Server.ResponseWriter, n: usize, piece: usize, flush: bool) !void {
        const bytes = try pattern(c.gpa, n);
        defer c.gpa.free(bytes);
        var i: usize = 0;
        while (i < n) : (i += piece) {
            try rw.writeAll(bytes[i..@min(n, i + piece)]);
            if (flush) try rw.flush();
        }
    }
    fn handler(req: *Server.Request, rw: *Server.ResponseWriter) anyerror!void {
        const c: *Case = @ptrCast(@alignCast(req.context.?));
        c.note("request {s} {t} target={s} path={s} query={s} host={s} cl={?d} sid={?d} {t} tls={} early={} index={d}", .{
            req.method_token,        req.method,    req.target,   req.path,   req.query,      req.head.host orelse "-",
            req.head.content_length, req.stream_id, req.protocol, req.is_tls, req.early_data, req.connRequestIndex(),
        });
        var it = req.iterateHeaders();
        while (it.next()) |h| c.note("  {s}: {s}", .{ h.name, h.value });
        const q = req.query;
        const what = if (std.mem.startsWith(u8, req.path, "/i/")) req.path[2..] else req.path;
        const n = arg(q, "n") orelse 0;
        const piece = arg(q, "p") orelse @max(n, 1);
        const flush = arg(q, "f") != null;
        if (arg(q, "c")) |code| rw.setStatus(@intCast(code));
        if (arg(q, "t") != null) try rw.setHeader("Content-Type", "text/plain");
        if (arg(q, "h") != null) {
            try rw.setHeader("X-Mixed-Case", "Value");
            try rw.setHeader("Keep-Alive", "timeout=5");
            try rw.setHeader("Set-Cookie", "a=1");
            try rw.setHeader("Set-Cookie", "b=2");
            try rw.setHeader("ETag", "\"v1\"");
        }
        if (arg(q, "cl")) |cl| {
            var b: [20]u8 = undefined;
            try rw.setHeader("Content-Length", try std.mem.print(&b, "{d}", .{cl}));
        }
        if (req.method == .connect or std.mem.eql(u8, what, "/echo")) {
            if (req.method == .connect) try rw.commitHead();
            var buf: [700]u8 = undefined;
            while (true) {
                var w: Writer = .fixed(&buf);
                const got = req.reader().stream(&w, .limited(buf.len)) catch |e| switch (e) {
                    error.EndOfStream => break,
                    else => return e,
                };
                if (got == 0) continue;
                try rw.writeAll(w.buffered());
                if (flush or req.method == .connect) try rw.flush();
            }
        } else if (std.mem.eql(u8, what, "/count")) {
            var total: usize = 0;
            while (true) total += req.reader().discard(.limited(1000)) catch |e| switch (e) {
                error.EndOfStream => break,
                else => {
                    c.note("body failed after {d} over={}", .{ total, req.bodyOverCap() });
                    return e;
                },
            };
            var tr = req.iterateTrailers();
            while (tr.next()) |h| c.note("  trailer {s}: {s}", .{ h.name, h.value });
            try rw.writer().print("{d}", .{total});
        } else if (std.mem.eql(u8, what, "/part")) {
            var buf: [64]u8 = undefined;
            var w: Writer = .fixed(&buf);
            const got = req.reader().stream(&w, .limited(@max(1, @min(n, 64)))) catch 0;
            try rw.writer().print("took {d}", .{got});
        } else if (std.mem.eql(u8, what, "/w")) {
            try c.write(rw, n, piece, flush);
        } else if (std.mem.eql(u8, what, "/commit")) {
            try rw.commitHead();
            try c.write(rw, n, piece, flush);
        } else if (std.mem.eql(u8, what, "/tr")) {
            try rw.declareTrailers(&.{ "X-Sum", "X-Rows" });
            try c.write(rw, n, piece, flush);
            try rw.setTrailer("X-Sum", "abc");
            if (arg(q, "one") == null) try rw.setTrailer("X-Rows", "3");
        } else if (std.mem.eql(u8, what, "/fail")) {
            try c.write(rw, n, piece, flush);
            return error.Boom;
        } else if (std.mem.eql(u8, what, "/close")) {
            try rw.setHeader("Connection", "close");
            try c.write(rw, n, piece, flush);
        } else if (std.mem.eql(u8, what, "/detach")) {
            try c.write(rw, n, piece, true);
            rw.detach();
            try c.detached.append(c.gpa, @intCast(req.stream_id.?));
        } else {
            rw.setStatus(404);
            try rw.writeAll("not found\n");
        }
    }
};

const stride = 7;

/// The sessions of one group.
const Group = struct {
    name: []const u8,
    /// Sessions generated, run or not.
    count: u32 = 0,
    hash: std.crypto.hash.sha2.Sha256 = .init(.{}),
    dump: ?*Writer = null,

    fn run(g: *Group, w: *const Wire, setup: Setup, comptime name: []const u8, args: anytype) !void {
        defer g.count += 1;
        if (g.dump == null and g.count % stride != 0) return;
        const gpa = testing.allocator;
        var in_buf: [70_000]u8 = undefined;
        var out_buf: [4096]u8 = undefined;
        var c: Case = .{
            .gpa = gpa,
            .segs = w.buf.items,
            .cuts = w.cuts.items,
            .setup = setup,
            .reader = .{ .vtable = &.{ .stream = Case.readFn }, .buffer = &in_buf, .seek = 0, .end = 0 },
            .writer = .{ .vtable = &.{ .drain = Case.drainFn, .flush = Case.flushFn }, .buffer = &out_buf },
        };
        defer {
            c.trace.deinit(gpa);
            c.out.deinit(gpa);
            c.detached.deinit(gpa);
        }
        var opts = setup.opts;
        opts.context = &c;
        opts.stream_request = Case.incremental;
        opts.on_error = Case.onError;
        opts.on_error_ctx = &c;
        opts.on_conn_state = Case.onState;
        opts.on_conn_state_ctx = &c;
        opts.draining = &c.draining;
        if (setup.hook.on) {
            opts.on_detached_idle = Case.onIdle;
            opts.on_detached_idle_ctx = &c;
        }
        switch (setup.mode) {
            .inline_task => h2_server.serve(gpa, opts, &c.reader, &c.writer),
            .coroutines => |n| {
                var co: Coroutines = undefined;
                co.init(gpa);
                defer co.deinit();
                c.co = &co;
                opts.dispatcher = .{ .ctx = &co, .spawn = Coroutines.spawn, .io = co.io(), .max_concurrent_handlers = n };
                h2_server.serve(gpa, opts, &c.reader, &c.writer);
                co.settle();
            },
            .threads => {
                var t: Threads = .{ .gpa = gpa };
                defer t.list.deinit(gpa);
                c.threads = &t;
                opts.dispatcher = .{ .ctx = &t, .spawn = Threads.spawn, .max_concurrent_handlers = 1 };
                h2_server.serve(gpa, opts, &c.reader, &c.writer);
                t.settle();
                t.join();
            },
        }
        g.hash.update(c.trace.items);
        g.hash.update(c.out.items);
        if (g.dump) |d| {
            try d.print("== {s} " ++ name ++ "\n{s}", .{g.name} ++ args ++ .{c.trace.items});
            try dumpFrames(d, c.out.items);
        }
    }

    fn dumpFrames(d: *Writer, octets: []const u8) !void {
        const names = [_][]const u8{ "DATA", "HEADERS", "PRIORITY", "RST_STREAM", "SETTINGS", "PUSH_PROMISE", "PING", "GOAWAY", "WINDOW_UPDATE", "CONTINUATION" };
        var dec: hpack.Decoder = .init(testing.allocator, .{});
        defer dec.deinit();
        var rest = octets;
        while (rest.len >= h2.frame_header_len) {
            const h = h2.FrameHeader.decode(rest[0..h2.frame_header_len]);
            const payload = rest[h2.frame_header_len..@min(rest.len, h2.frame_header_len + h.length)];
            try d.print("> {d} {s} {x} {d}", .{ h.stream_id, names[rest[3]], h.flags, h.length });
            if (rest[3] == 1) {
                var list = try dec.decodeBlock(payload);
                defer list.deinit(testing.allocator);
                for (list.fields) |f| try d.print(" [{s}: {s}]", .{ f.name, f.value });
            }
            try d.print(" {x}\n", .{payload});
            rest = rest[h2.frame_header_len + payload.len ..];
        }
        if (rest.len != 0) try d.print("> cut {x}\n", .{rest});
    }
};

fn check(comptime name: []const u8, comptime generate: fn (*Group, Allocator) anyerror!void) !void {
    const io = testing.io;
    var g: Group = .{ .name = name };
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    if (testkit.getEnv("HTTP_H2_CORPUS")) |path| {
        var dir = try std.Io.Dir.cwd().openDir(io, path, .{});
        defer dir.close(io);
        var file = try dir.createFile(io, name ++ ".txt", .{});
        defer file.close(io);
        var buf: [4096]u8 = undefined;
        var fw = file.writer(io, &buf);
        g.dump = &fw.interface;
        try generate(&g, arena.allocator());
        try fw.interface.flush();
    } else try generate(&g, arena.allocator());
    var digest: [32]u8 = undefined;
    g.hash.final(&digest);
    const hash = std.mem.readInt(u64, digest[0..8], .big);
    const kind = if (g.dump != null) "all" else "part";
    for (expected) |e| if (std.mem.eql(u8, e.group, name)) {
        if (e.sessions == g.count and hash == if (g.dump != null) e.all else e.part) return;
        std.debug.print("\nh2 corpus: `{s}` differs from the record; now .sessions = {d}, .{s} = 0x{x:0>16}\n", .{ name, g.count, kind, hash });
        return error.OctetsChanged;
    };
    return error.NoSuchGroup;
}

// ── dispatchers with a fixed order ──────────────────────────────────────────

/// Handlers on threads of their own, one at a time (`max_concurrent_handlers`
/// is 1): the reader waits for all of them before it hands out a segment.
const Threads = struct {
    gpa: Allocator,
    list: std.ArrayList(std.Thread) = .empty,
    running: std.atomic.Value(u32) = .init(0),

    fn spawn(ctx: ?*anyopaque, task: h2_server.Task) bool {
        const t: *Threads = @ptrCast(@alignCast(ctx.?));
        _ = t.running.fetchAdd(1, .acq_rel);
        // Under the session's lock, as every `spawn` is.
        const th = std.Thread.spawn(.{}, run, .{ t, task }) catch @panic("corpus: no thread");
        t.list.append(t.gpa, th) catch @panic("corpus: out of memory");
        return true;
    }
    fn run(t: *Threads, task: h2_server.Task) void {
        task.func(task.ctx);
        _ = t.running.fetchSub(1, .acq_rel);
    }
    fn settle(t: *Threads) void {
        while (t.running.load(.acquire) != 0) std.Thread.yield() catch {};
    }
    fn join(t: *Threads) void {
        for (t.list.items) |th| th.join();
    }
};

/// The connection and its handlers as coroutines (threads of which one runs).
/// A coroutine hands over only in a futex wait; the connection also when it
/// reads: then every handler runs until it waits or ends. So the order is a
/// function of the session alone.
pub const Coroutines = struct {
    gpa: Allocator,
    threaded: std.Io.Threaded,
    vtable: std.Io.VTable,
    main: Co,
    list: std.ArrayList(*Co),
    cur: *Co,

    /// The overrides get `Threaded`'s userdata. One session runs at a time.
    var active: ?*Coroutines = null;

    const Co = struct {
        s: *Coroutines,
        go: std.Io.Semaphore = .{},
        parked: ?*const u32 = null,
        done: bool = false,
        task: h2_server.Task = undefined,
        thread: std.Thread = undefined,
    };

    pub fn init(s: *Coroutines, gpa: Allocator) void {
        s.* = .{ .gpa = gpa, .threaded = .init(gpa, .{}), .vtable = undefined, .main = .{ .s = s }, .list = .empty, .cur = &s.main };
        s.vtable = s.threaded.io().vtable.*;
        s.vtable.futexWait = futexWait;
        s.vtable.futexWaitUncancelable = futexWaitUncancelable;
        s.vtable.futexWake = futexWake;
        std.debug.assert(active == null);
        active = s;
    }
    pub fn deinit(s: *Coroutines) void {
        for (s.list.items) |co| {
            co.thread.join();
            s.gpa.destroy(co);
        }
        s.list.deinit(s.gpa);
        active = null;
        s.threaded.deinit();
    }
    pub fn io(s: *Coroutines) std.Io {
        return .{ .userdata = s.threaded.io().userdata, .vtable = &s.vtable };
    }
    pub fn spawn(ctx: ?*anyopaque, task: h2_server.Task) bool {
        const s: *Coroutines = @ptrCast(@alignCast(ctx.?));
        const co = s.gpa.create(Co) catch @panic("corpus: out of memory");
        co.* = .{ .s = s, .task = task };
        s.list.append(s.gpa, co) catch @panic("corpus: out of memory");
        co.thread = std.Thread.spawn(.{}, run, .{co}) catch @panic("corpus: no thread");
        return true;
    }
    fn run(co: *Co) void {
        const inner = co.s.threaded.io();
        co.go.waitUncancelable(inner);
        co.task.func(co.task.ctx);
        co.done = true;
        const next = co.s.runnable() orelse co.s.connection();
        co.s.cur = next;
        next.go.post(inner);
    }
    fn runnable(s: *Coroutines) ?*Co {
        for (s.list.items) |co| if (!co.done and co.parked == null) return co;
        return null;
    }
    fn connection(s: *Coroutines) *Co {
        if (s.main.parked != null) @panic("corpus: every task waits");
        return &s.main;
    }
    fn hand(s: *Coroutines, next: *Co) void {
        const me = s.cur;
        if (next == me) return;
        s.cur = next;
        next.go.post(s.threaded.io());
        me.go.waitUncancelable(s.threaded.io());
    }
    /// The connection waits for its peer: every handler goes as far as it can.
    pub fn settle(s: *Coroutines) void {
        // A handler of an inline pump never reads here: only the connection does.
        std.debug.assert(s.cur == &s.main);
        while (s.runnable()) |co| s.hand(co);
    }
    fn wait(ptr: *const u32, want: u32) void {
        const s = active.?;
        if (@atomicLoad(u32, ptr, .acquire) != want) return;
        const me = s.cur;
        me.parked = ptr;
        while (me.parked != null) s.hand(s.runnable() orelse s.connection());
    }
    fn futexWait(_: ?*anyopaque, ptr: *const u32, want: u32, _: std.Io.Timeout) std.Io.Cancelable!void {
        wait(ptr, want);
    }
    fn futexWaitUncancelable(_: ?*anyopaque, ptr: *const u32, want: u32) void {
        wait(ptr, want);
    }
    fn futexWake(_: ?*anyopaque, ptr: *const u32, max: u32) void {
        const s = active.?;
        var left = max;
        for (s.list.items) |co| if (left != 0 and co.parked == ptr) {
            co.parked = null;
            left -= 1;
        };
        if (left != 0 and s.main.parked == ptr) s.main.parked = null;
    }
};

// ── options a server may run with ───────────────────────────────────────────

fn clock(_: ?*anyopaque) i64 {
    return 784_111_777;
}
const own_headers = [_]http.Header{
    .{ .name = "X-Content-Type-Options", .value = "nosniff" },
    .{ .name = "Server", .value = "managed, skipped" },
    .{ .name = "Strict-Transport-Security", .value = "max-age=1" },
};
const own_alt_svc = [_]http.Header{.{ .name = "Alt-Svc", .value = "clear" }};
var gzip_scratch: gzip.Scratch = undefined;

/// 0 is the default of every option.
fn preset(i: usize) h2_server.Options {
    var o: h2_server.Options = .{ .handler = Case.handler };
    switch (i) {
        0 => {},
        1 => {
            o.now = .{ .epochSeconds = clock };
            o.server_name = "corpus";
            o.error_headers = &own_headers;
            o.alt_svc = "h3=\":443\"; ma=60";
            o.peer = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 7 }, .port = 4321 } };
            o.is_tls = true;
        },
        2 => {
            o.compression = .{ .min_size = 1 };
            o.gzip_scratch = &gzip_scratch;
            o.response_buffer_size = 64;
        },
        3 => o.max_decompressed_request_bytes = 4096,
        4 => {
            o.max_decompressed_request_bytes = 100;
            o.verify_inbound_trailer = true;
        },
        5 => {
            o.max_body_bytes = 1000;
            o.response_buffer_size = 16;
        },
        6 => {
            o.response_buffer_size = 1;
            o.server_name = "bad\r\nname";
            o.alt_svc = "";
            o.error_headers = &own_alt_svc;
        },
        7 => {
            o.allow_connect = true;
            o.alt_svc = "h3=\":443\"";
            o.error_headers = &own_alt_svc;
            o.max_body_bytes = null;
        },
        8 => {
            o.limits = .{ .max_concurrent_streams = 2, .max_streams_per_connection = 5, .max_reset_streams = 3, .max_unproductive_frames = 6 };
        },
        else => {
            o.limits = .{ .max_concurrent_streams = 2, .evict_idle_streams_on_capacity = true, .max_header_block = 600, .max_continuation_frames = 2 };
            o.max_header_bytes = 1000;
        },
    }
    return o;
}
const presets = 10;

/// Every way to run a session whose order is fixed in both.
const both = [_]Mode{ .inline_task, .{ .coroutines = 1 }, .{ .coroutines = 3 } };

// ── the groups ──────────────────────────────────────────────────────────────

fn genStatus(g: *Group, a: Allocator) !void {
    const codes = [_]u16{ 100, 101, 103, 199, 200, 201, 204, 205, 206, 226, 301, 304, 307, 400, 401, 404, 412, 413, 416, 421, 425, 429, 451, 500, 501, 503, 599, 600, 999 };
    for (codes) |code| for ([_]usize{ 0, 1, 2, 6 }) |p| for (both) |mode| {
        var w: Wire = try .init(a, .{});
        for ([_][]const u8{ "GET", "HEAD", "POST", "OPTIONS" }) |m| for ([_]usize{ 0, 1, 5000 }) |n| {
            _ = try w.open(try request(a, m, try a.print("/w?c={d}&n={d}&t=1&h=1", .{ code, n }), &.{}), true);
        };
        _ = try w.open(try request(a, "GET", try a.print("/w?c={d}&n=10&cl=10", .{code}), &.{}), true);
        _ = try w.open(try request(a, "GET", try a.print("/w?c={d}&n=10&cl=11", .{code}), &.{}), true);
        _ = try w.open(try request(a, "GET", try a.print("/w?c={d}&n=10&cl=9", .{code}), &.{}), true);
        _ = try w.open(try request(a, "HEAD", try a.print("/w?c={d}&cl=77", .{code}), &.{}), true);
        _ = try w.open(try request(a, "GET", try a.print("/commit?c={d}&n=3", .{code}), &.{}), true);
        _ = try w.open(try request(a, "GET", try a.print("/tr?c={d}&n=3", .{code}), &.{}), true);
        _ = try w.open(try request(a, "HEAD", try a.print("/tr?c={d}&n=3", .{code}), &.{}), true);
        try g.run(&w, .{ .opts = preset(p), .mode = mode }, "code={d} preset={d} {t}", .{ code, p, mode });
    };
}

const bad_heads = blk: {
    const m: F = .{ .name = ":method", .value = "GET" };
    const s: F = .{ .name = ":scheme", .value = "http" };
    const p: F = .{ .name = ":path", .value = "/w?n=1" };
    const h: F = .{ .name = ":authority", .value = "t" };
    const c: F = .{ .name = ":method", .value = "CONNECT" };
    const x: F = .{ .name = "x", .value = "y" };
    const list = [_][]const F{
        &.{},                                                                                       &.{x},                                                                                  &.{ s, p, h },
        &.{ m, p, h },                                                                              &.{ m, s, h },                                                                          &.{ m, s, p },
        &.{ m, m, s, p, h },                                                                        &.{ m, s, p, p, h },                                                                    &.{ m, s, s, p, h },
        &.{ m, s, p, h, h },                                                                        &.{ m, s, x, p, h },                                                                    &.{ x, m, s, p, h },
        &.{ c, h },                                                                                 &.{ c, s, h },                                                                          &.{ c, p, h },
        &.{c},                                                                                      &.{ c, h, x },                                                                          &.{ h, p, s, m },
        &.{ m, s, p, h, .{ .name = ":status", .value = "200" } },                                   &.{ m, s, p, h, .{ .name = ":protocol", .value = "websocket" } },                       &.{ m, s, p, h, .{ .name = ":", .value = "" } },
        &.{ m, s, p, h, .{ .name = "", .value = "v" } },                                            &.{ m, s, p, .{ .name = "host", .value = "t" } },                                       &.{ m, s, p, h, .{ .name = "host", .value = "T" } },
        &.{ m, s, p, h, .{ .name = "host", .value = "other" } },                                    &.{ m, s, p, h, .{ .name = "host", .value = "t" }, .{ .name = "host", .value = "t" } }, &.{ m, s, p, .{ .name = "host", .value = "a" }, .{ .name = "host", .value = "b" } },
        &.{ m, s, p, .{ .name = "host", .value = "a b" } },                                         &.{ m, s, p, .{ .name = "host", .value = "" } },                                        &.{ m, s, p, .{ .name = ":authority", .value = "" } },
        &.{ m, s, p, .{ .name = ":authority", .value = "a@b" } },                                   &.{ m, s, p, .{ .name = ":authority", .value = "a\r\nx: y" } },                         &.{ m, s, p, .{ .name = ":authority", .value = "[::1]:80" } },
        &.{ .{ .name = ":method", .value = "" }, s, p, h },                                         &.{ .{ .name = ":method", .value = "PURGE" }, s, p, h },                                &.{ .{ .name = ":method", .value = "get" }, s, p, h },
        &.{ .{ .name = ":method", .value = "GE T" }, s, p, h },                                     &.{ m, .{ .name = ":scheme", .value = "" }, p, h },                                     &.{ m, .{ .name = ":scheme", .value = "https" }, p, h },
        &.{ m, .{ .name = ":scheme", .value = "a:b" }, p, h },                                      &.{ m, s, .{ .name = ":path", .value = "" }, h },                                       &.{ m, s, .{ .name = ":path", .value = "*" }, h },
        &.{ .{ .name = ":method", .value = "OPTIONS" }, s, .{ .name = ":path", .value = "*" }, h }, &.{ m, s, .{ .name = ":path", .value = "w" }, h },                                      &.{ m, s, .{ .name = ":path", .value = "http://t/w" }, h },
        &.{ m, s, .{ .name = ":path", .value = "/w ?n=1" }, h },                                    &.{ m, s, .{ .name = ":path", .value = "/w\r\n?n=1" }, h },                             &.{ m, s, .{ .name = ":path", .value = "/a/../w?n=2" }, h },
        &.{ m, s, .{ .name = ":path", .value = "/../../w?n=2" }, h },                               &.{ m, s, .{ .name = ":path", .value = "/./w/?n=2" }, h },                              &.{ m, s, .{ .name = ":path", .value = "/w%00" }, h },
        &.{ m, s, .{ .name = ":path", .value = "/w%2e%2e/x" }, h },                                 &.{ m, s, .{ .name = ":path", .value = "/w?" }, h },                                    &.{ m, s, .{ .name = ":path", .value = "/w?n=1?n=2" }, h },
        &.{ m, s, .{ .name = ":path", .value = "/w#f" }, h },                                       &.{ m, s, .{ .name = ":path", .value = "/\xc3\xa9" }, h },                              &.{ m, s, p, h, .{ .name = "te", .value = "trailers" } },
        &.{ m, s, p, h, .{ .name = "te", .value = "gzip" } },                                       &.{ m, s, p, h, .{ .name = "te", .value = "" } },                                       &.{ m, s, p, h, .{ .name = "connection", .value = "close" } },
        &.{ m, s, p, h, .{ .name = "transfer-encoding", .value = "chunked" } },                     &.{ m, s, p, h, .{ .name = "keep-alive", .value = "1" } },                              &.{ m, s, p, h, .{ .name = "proxy-connection", .value = "x" } },
        &.{ m, s, p, h, .{ .name = "upgrade", .value = "h2c" } },                                   &.{ m, s, p, h, .{ .name = "X-Upper", .value = "v" } },                                 &.{ m, s, p, h, .{ .name = "x y", .value = "v" } },
        &.{ m, s, p, h, .{ .name = "x:y", .value = "v" } },                                         &.{ m, s, p, h, .{ .name = "x", .value = "a\nb" } },                                    &.{ m, s, p, h, .{ .name = "x", .value = "a\rb" } },
        &.{ m, s, p, h, .{ .name = "x", .value = "a\x00b" } },                                      &.{ m, s, p, h, .{ .name = "x", .value = "a\x7fb" } },                                  &.{ m, s, p, h, .{ .name = "x", .value = " a" } },
        &.{ m, s, p, h, .{ .name = "x", .value = "a\t" } },                                         &.{ m, s, p, h, .{ .name = "x", .value = "a \xc3\xa9 b" } },                            &.{ m, s, p, h, .{ .name = "x", .value = "" } },
        &.{ m, s, p, h, .{ .name = "expect", .value = "100-continue" } },                           &.{ m, s, p, h, .{ .name = "early-data", .value = "1" } },                              &.{ m, s, p, h, .{ .name = "cookie", .value = "a=1" }, .{ .name = "cookie", .value = "b=2" } },
    };
    break :blk list;
};

fn genMalformed(g: *Group, a: Allocator) !void {
    const long = try a.alloc(u8, 9000);
    @memset(long, 'p');
    long[0] = '/';
    for ([_]usize{ 0, 1, 7 }) |p| for (both) |mode| {
        for (bad_heads, 0..) |fields, i| {
            var w: Wire = try .init(a, .{});
            // Alone, with a body behind it, and with a healthy one after it.
            _ = try w.open(fields, true);
            const id = try w.open(fields, false);
            try w.data(id, "body", true);
            _ = try w.open(try request(a, "GET", "/w?n=2", &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "head={d} preset={d} {t}", .{ i, p, mode });
        }
        for ([_]usize{ 4096, 8000, 8191, 8192, 8193, 9000 }) |n| {
            var w: Wire = try .init(a, .{});
            _ = try w.open(try request(a, "GET", long[0..n], &.{}), true);
            _ = try w.open(try request(a, "GET", try a.print("/a/..{s}", .{long[0 .. n - 5]}), &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "path={d} preset={d} {t}", .{ n, p, mode });
        }
    };
}

fn genLength(g: *Group, a: Allocator) !void {
    const lengths = [_][]const []const u8{ &.{}, &.{"0"}, &.{"5"}, &.{"05"}, &.{"+5"}, &.{"5_0"}, &.{""}, &.{"5,5"}, &.{ "5", "5" }, &.{ "5", "6" }, &.{ "5", "05" }, &.{"6"}, &.{"18446744073709551615"}, &.{"18446744073709551616"}, &.{"-1"}, &.{"1000"}, &.{"1001"} };
    for (lengths, 0..) |list, li| for ([_]usize{ 0, 5, 6, 1000, 1001 }) |n| for ([_][]const u8{ "/count", "/i/count", "/w?n=1", "/i/w?n=1", "/i/part?n=3" }) |path| for (both) |mode| {
        var extra: std.ArrayList(F) = .empty;
        for (list) |v| try extra.append(a, .{ .name = "content-length", .value = v });
        var w: Wire = try .init(a, .{});
        const head = try request(a, "POST", path, extra.items);
        // The body in one frame, in frames of 3, and an END_STREAM of its own.
        const body = try pattern(a, n);
        const one = try w.open(head, n == 0);
        if (n != 0) try w.data(one, body, true);
        const many = try w.open(head, false);
        var i: usize = 0;
        while (i < @min(n, 30)) : (i += 3) try w.data(many, body[i..@min(n, i + 3)], false);
        if (n > 30) try w.data(many, body[30..], false);
        try w.data(many, "", true);
        try g.run(&w, .{ .opts = preset(5), .mode = mode }, "list={d} n={d} {s} {t}", .{ li, n, path, mode });
    };
}

fn genBodies(g: *Group, a: Allocator) !void {
    // Response sizes around the buffer, against windows that split them.
    for ([_]usize{ 0, 1, 2, 5, 6 }) |p| for ([_]u32{ 0, 1, 13, 100, 65_535, 1 << 20 }) |window| for ([_]usize{ 0, 1, 15, 16, 17, 64, 65, 4095, 4096, 4097, 9000, 70_000 }) |n| for ([_][]const u8{ "", "&p=7&f=1", "&p=1000", "&p=1500&f=1&cl=" }) |how| for (both) |mode| {
        if (n > 4097 and (window < 100 or std.mem.startsWith(u8, how, "&p=7"))) continue;
        var w: Wire = try .init(a, .{ .initial_window_size = window });
        const cl = if (std.mem.endsWith(u8, how, "cl=")) try a.print("{d}", .{n}) else "";
        const id = try w.open(try request(a, "GET", try a.print("/w?n={d}{s}{s}", .{ n, how, cl }), &.{}), true);
        _ = try w.open(try request(a, "GET", "/w?n=3", &.{}), true);
        if (window < 65_535) {
            try w.credit(id, 1);
            try w.credit(id, 50);
            try w.credit(id, 100_000);
            try w.credit(id + 2, 2);
            try w.credit(id + 2, 9);
        }
        try w.credit(0, 100_000);
        try g.run(&w, .{ .opts = preset(p), .mode = mode }, "preset={d} window={d} n={d}{s} {t}", .{ p, window, n, how, mode });
    };
    // Uploads: how the credit comes back, both surfaces, two at once.
    for ([_]usize{ 0, 5, 7 }) |p| for ([_]usize{ 10, 700, 20_000, 40_000, 60_000 }) |n| for ([_][]const u8{ "/count", "/i/count", "/i/echo", "/i/echo?f=1", "/echo", "/i/w?n=5", "/i/fail?n=5", "/i/part?n=9" }) |path| for (both) |mode| {
        var w: Wire = try .init(a, .{});
        const body = try pattern(a, n);
        const x = try w.open(try request(a, "POST", path, &.{}), false);
        const y = try w.open(try request(a, "POST", path, &.{}), false);
        try w.data(x, body[0 .. n / 2], false);
        try w.data(y, body[0 .. n / 3], false);
        try w.ping();
        try w.data(x, body[n / 2 ..], true);
        try w.credit(0, 60_000);
        try w.data(y, body[0..1], false);
        try w.data(y, "", true);
        _ = try w.open(try request(a, "GET", "/w?n=3", &.{}), true);
        try g.run(&w, .{ .opts = preset(p), .mode = mode }, "upload preset={d} n={d} {s} {t}", .{ p, n, path, mode });
    };
}

fn genTrailers(g: *Group, a: Allocator) !void {
    const lists = [_][]const F{
        &.{},
        &.{.{ .name = "x-sum", .value = "1" }},
        &.{ .{ .name = "x-sum", .value = "1" }, .{ .name = "x-rows", .value = "" } },
        &.{.{ .name = ":path", .value = "/admin" }},
        &.{ .{ .name = "x-sum", .value = "1" }, .{ .name = ":method", .value = "PUT" } },
        &.{.{ .name = "X-Sum", .value = "1" }},
        &.{.{ .name = "", .value = "1" }},
        &.{.{ .name = "x-sum", .value = "a\r\nb: c" }},
        &.{.{ .name = "x-sum", .value = " 1" }},
        &.{.{ .name = "content-length", .value = "3" }},
    };
    for (lists, 0..) |list, li| for ([_][]const u8{ "/count", "/i/count", "/i/w?n=1", "/tr?n=4", "/i/tr?n=4" }) |path| for ([_]usize{ 0, 6 }) |n| for (both) |mode| {
        var w: Wire = try .init(a, .{});
        const id = try w.open(try request(a, "POST", path, &.{}), false);
        if (n != 0) try w.data(id, (try pattern(a, n)), false);
        try w.head(id, list, true);
        const again = try w.open(try request(a, "POST", path, &.{}), false);
        try w.head(again, list, false); // a second HEADERS without END_STREAM
        try w.head(again, list, true);
        _ = try w.open(try request(a, "GET", "/w?n=3", &.{}), true);
        try g.run(&w, .{ .opts = preset(1), .mode = mode }, "in list={d} {s} n={d} {t}", .{ li, path, n, mode });
    };
    for ([_]usize{ 0, 1, 2, 5 }) |p| for ([_]usize{ 0, 1, 16, 17, 4096, 4097, 20_000 }) |n| for ([_][]const u8{ "", "&one=1", "&p=900&f=1", "&t=1" }) |how| for ([_]u32{ 0, 65_535 }) |window| for (both) |mode| {
        var w: Wire = try .init(a, .{ .initial_window_size = window });
        for ([_][]const u8{ "GET", "HEAD" }) |m| _ = try w.open(try request(a, m, try a.print("/tr?n={d}{s}", .{ n, how }), &.{.{ .name = "accept-encoding", .value = "gzip" }}), true);
        try w.credit(1, 5);
        try w.credit(1, 50_000);
        try w.credit(3, 50_000);
        try g.run(&w, .{ .opts = preset(p), .mode = mode }, "out preset={d} n={d}{s} window={d} {t}", .{ p, n, how, window, mode });
    };
}

fn gzipped(a: Allocator, plain: []const u8) ![]u8 {
    var aw: Writer.Allocating = try .initCapacity(a, 64);
    const member = try gzip_scratch.begin(&aw.writer, 6);
    try member.writeAll(plain);
    try gzip_scratch.finish();
    return aw.written();
}

fn genCoding(g: *Group, a: Allocator) !void {
    for ([_]?[]const u8{ null, "gzip", "gzip;q=0", "*", "identity", "br, gzip;q=0.5", "deflate", "gzip, gzip", "" }) |ae| for ([_]usize{ 0, 1, 63, 64, 65, 3000, 30_000 }) |n| for ([_][]const u8{ "&t=1", "", "&t=1&p=500&f=1", "&t=1&h=1", "&t=1&c=206", "&t=1&c=304" }) |how| for ([_][]const u8{ "GET", "HEAD" }) |m| for (both) |mode| {
        var w: Wire = try .init(a, .{});
        const extra: []const F = if (ae) |v| &.{.{ .name = "accept-encoding", .value = v }} else &.{};
        _ = try w.open(try request(a, m, try a.print("/w?n={d}{s}", .{ n, how }), extra), true);
        _ = try w.open(try request(a, m, try a.print("/w?n={d}{s}&cl={d}", .{ n, how, n }), extra), true);
        try g.run(&w, .{ .opts = preset(2), .mode = mode }, "out ae={s} n={d}{s} {s} {t}", .{ ae orelse "-", n, how, m, mode });
    };
    for ([_]usize{ 0, 3, 4 }) |p| for ([_]usize{ 0, 50, 100, 101, 4096, 4097, 20_000 }) |n| for ([_][]const []const u8{ &.{"gzip"}, &.{"x-gzip"}, &.{"GZIP"}, &.{"identity"}, &.{"br"}, &.{ "gzip", "gzip" }, &.{ "identity", "gzip" }, &.{"gzip, gzip"}, &.{""} }, 0..) |codings, ci| for ([_][]const u8{ "/count", "/i/count", "/i/echo", "/i/w?n=2" }) |path| {
        const packed_body = try gzipped(a, try pattern(a, n));
        for ([_]enum { whole, short, bad_check, trailing, empty }{ .whole, .short, .bad_check, .trailing, .empty }) |damage| {
            if (ci > 1 and damage != .whole) continue;
            const mode = both[(n + ci + @backingInt(damage)) % both.len];
            var body = try a.dupe(u8, packed_body);
            switch (damage) {
                .whole => {},
                .short => body = body[0 .. body.len - 9],
                .bad_check => body[body.len - 8] ^= 1,
                .trailing => body = try std.mem.concat(a, u8, &.{ body, "junk" }),
                .empty => body = body[0..0],
            }
            var extra: std.ArrayList(F) = .empty;
            for (codings) |v| try extra.append(a, .{ .name = "content-encoding", .value = v });
            var w: Wire = try .init(a, .{});
            const id = try w.open(try request(a, "POST", path, extra.items), false);
            try w.data(id, body[0 .. body.len / 2], false);
            try w.data(id, body[body.len / 2 ..], true);
            _ = try w.open(try request(a, "GET", "/w?n=3", &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "in preset={d} n={d} coding={d} {s} {t} {t}", .{ p, n, ci, path, damage, mode });
        }
    };
}

/// A conversation with an upload, a download that waits for credit, an echo
/// and a small answer; `extra` is put in front of frame `at`.
fn conversation(a: Allocator, at: usize, comptime extra: fn (*Wire, u31) anyerror!void, id: u31, frames: *usize) !Wire {
    var w: Wire = try .init(a, .{ .initial_window_size = 100 });
    const body = try pattern(a, 3000);
    var k: usize = 0;
    while (true) : (k += 1) {
        if (k == at) try extra(&w, id);
        switch (k) {
            0 => _ = try w.open(try request(a, "POST", "/i/count", &.{}), false),
            1 => _ = try w.open(try request(a, "GET", "/w?n=5000&p=600", &.{}), true),
            2 => try w.data(1, body[0..1000], false),
            3 => _ = try w.open(try request(a, "POST", "/i/echo?f=1", &.{}), false),
            4 => try w.credit(3, 2000),
            5 => try w.data(5, body[0..80], false),
            6 => _ = try w.open(try request(a, "POST", "/count", &.{}), false),
            7 => try w.data(7, body, false),
            8 => try w.data(5, body[0..50], false),
            9 => try w.credit(3, 4000),
            10 => try w.data(1, body[1000..], true),
            11 => try w.credit(5, 4000),
            12 => try w.data(7, "x", true),
            13 => try w.data(5, "", true),
            14 => _ = try w.open(try request(a, "GET", "/w?n=20", &.{}), true),
            else => break,
        }
    }
    frames.* = k;
    return w;
}

fn genResets(g: *Group, a: Allocator) !void {
    const E = struct {
        fn rst(w: *Wire, id: u31) !void {
            try w.rst(id, .cancel);
        }
        fn overrun(w: *Wire, id: u31) !void {
            // More credit than a window may hold: an error of that stream.
            try w.credit(id, h2.max_window_size);
        }
        fn trailersEarly(w: *Wire, id: u31) !void {
            try w.head(id, &.{.{ .name = "x-t", .value = "1" }}, true);
        }
        fn dataAgain(w: *Wire, id: u31) !void {
            try w.data(id, "more", false);
        }
    };
    var frames: usize = 1;
    var at: usize = 0;
    while (at <= frames) : (at += 1) for ([_]u31{ 1, 3, 5, 7 }) |id| for (both) |mode| for ([_]usize{ 0, 6, 8 }) |p| {
        const w = try conversation(a, at, E.rst, id, &frames);
        try g.run(&w, .{ .opts = preset(p), .mode = mode }, "rst at={d} id={d} preset={d} {t}", .{ at, id, p, mode });
        const o = try conversation(a, at, E.overrun, id, &frames);
        try g.run(&o, .{ .opts = preset(p), .mode = mode }, "overrun at={d} id={d} preset={d} {t}", .{ at, id, p, mode });
        const t = try conversation(a, at, E.trailersEarly, id, &frames);
        try g.run(&t, .{ .opts = preset(p), .mode = mode }, "head at={d} id={d} preset={d} {t}", .{ at, id, p, mode });
        const d = try conversation(a, at, E.dataAgain, id, &frames);
        try g.run(&d, .{ .opts = preset(p), .mode = mode }, "data at={d} id={d} preset={d} {t}", .{ at, id, p, mode });
    };
}

fn genEnds(g: *Group, a: Allocator) !void {
    const E = struct {
        fn nothing(_: *Wire, _: u31) !void {}
        fn goaway(w: *Wire, _: u31) !void {
            try w.goaway();
        }
        fn close(w: *Wire, _: u31) !void {
            _ = try w.open(try request(w.a, "GET", "/close?n=9", &.{}), true);
        }
        fn fail(w: *Wire, _: u31) !void {
            _ = try w.open(try request(w.a, "GET", "/fail?n=9", &.{}), true);
            _ = try w.open(try request(w.a, "GET", "/fail?n=9000", &.{}), true);
            _ = try w.open(try request(w.a, "GET", "/fail?n=9&f=1", &.{}), true);
        }
        fn junk(w: *Wire, _: u31) !void {
            try w.buf.appendSlice(w.a, "\x00\x00\x04\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00"); // WINDOW_UPDATE of 0
            try w.done();
        }
        fn settings(w: *Wire, _: u31) !void {
            try h2.encodeSettings(w.a, &w.buf, .{ .initial_window_size = 10, .max_frame_size = 20_000 });
            try w.done();
        }
    };
    var frames: usize = 1;
    var at: usize = 0;
    while (at <= frames) : (at += 1) for (both) |mode| {
        inline for (.{ "goaway", "close", "fail", "junk", "settings" }) |what| {
            const w = try conversation(a, at, @field(E, what), 0, &frames);
            try g.run(&w, .{ .opts = preset(at % 2), .mode = mode }, what ++ " at={d} {t}", .{ at, mode });
        }
        const w = try conversation(a, 99, E.nothing, 0, &frames);
        try g.run(&w, .{ .mode = mode, .drain_at = at }, "drain at={d} {t}", .{ at, mode });
        // The client goes away: between two frames, and in the middle of one.
        const cut = w.cuts.items[@min(at, w.cuts.items.len - 1)];
        try g.run(&w, .{ .mode = mode, .stop_at = cut }, "stop at={d} {t}", .{ at, mode });
        try g.run(&w, .{ .mode = mode, .stop_at = cut + 5 }, "stop in={d} {t}", .{ at, mode });
        try g.run(&w, .{ .mode = mode, .stop_at = cut, .drain_at = at + 1 }, "drain and stop at={d} {t}", .{ at, mode });
    };
    for ([_][]const u8{ "", "GET / HTTP/1.1\r\n\r\n", h2.preface, h2.preface ++ "garbage that is no frame" }, 0..) |octets, i| for (both) |mode| {
        var w: Wire = .{ .a = a, .enc = .init(a, .{}) };
        try w.buf.appendSlice(a, octets);
        try w.cut();
        try g.run(&w, .{ .mode = mode }, "opening={d} {t}", .{ i, mode });
    };
}

fn genLimits(g: *Group, a: Allocator) !void {
    for (0..presets) |p| for (both) |mode| {
        // More streams than allowed, some of them without a body.
        for ([_]usize{ 1, 2, 3, 6 }) |n| {
            var w: Wire = try .init(a, .{});
            for (0..n) |i| _ = try w.open(try request(a, "POST", "/count", &.{}), i % 4 == 3);
            for (0..n) |i| try w.data(@intCast(2 * i + 1), "abc", true);
            _ = try w.open(try request(a, "GET", "/w?n=1", &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "open preset={d} n={d} {t}", .{ p, n, mode });
        }
        // Resets, before and after the request was whole.
        for ([_]bool{ true, false }) |end| {
            var w: Wire = try .init(a, .{});
            for (0..8) |_| try w.rst(try w.open(try request(a, "GET", "/w?n=1", &.{}), end), .cancel);
            w.cut_each = false;
            for (0..110) |_| try w.rst(try w.open(try request(a, "GET", "/w?n=1", &.{}), end), .cancel);
            try w.cut();
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "rapid preset={d} end={} {t}", .{ p, end, mode });
        }
        // Frames that make no progress.
        {
            var w: Wire = try .init(a, .{});
            for (0..20) |_| try w.ping();
            _ = try w.open(try request(a, "GET", "/w?n=1", &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "ping preset={d} {t}", .{ p, mode });
        }
        // A head in many CONTINUATION frames, and a big one.
        for ([_]usize{ 1, 3, 40 }) |parts| for ([_]usize{ 10, 900, 20_000 }) |size| {
            var w: Wire = try .init(a, .{});
            var block: std.ArrayList(u8) = .empty;
            try w.enc.encodeBlock(try request(a, "GET", "/w?n=1", &.{.{ .name = "x-long", .value = try pattern(a, size) }}), &block);
            const step = @min(block.items.len / parts + 1, 16_000);
            try h2.encodeHeaders(a, &w.buf, 1, block.items[0..@min(step, block.items.len)], .{ .end_stream = true, .end_headers = step >= block.items.len });
            try w.cut();
            var i = step;
            while (i < block.items.len) : (i += step) {
                try h2.encodeContinuation(a, &w.buf, 1, block.items[i..@min(i + step, block.items.len)], i + step >= block.items.len);
                try w.cut();
            }
            w.next = 3;
            _ = try w.open(try request(a, "GET", "/w?n=1", &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "head preset={d} parts={d} size={d} {t}", .{ p, parts, size, mode });
        };
        // Bodies over the cap, alone and together.
        for ([_]usize{ 600, 1000, 1001, 2100 }) |n| for ([_][]const u8{ "/count", "/i/count", "/w?n=2" }) |path| {
            var w: Wire = try .init(a, .{});
            const x = try w.open(try request(a, "POST", path, &.{}), false);
            const y = try w.open(try request(a, "POST", path, &.{}), false);
            try w.data(x, (try pattern(a, n))[0 .. n / 2], false);
            try w.data(y, try pattern(a, n), false);
            try w.data(x, (try pattern(a, n))[n / 2 ..], true);
            try w.data(y, "", true);
            _ = try w.open(try request(a, "GET", "/w?n=1", &.{}), true);
            try g.run(&w, .{ .opts = preset(p), .mode = mode }, "cap preset={d} n={d} {s} {t}", .{ p, n, path, mode });
        };
    };
    // CONNECT, allowed and not.
    for ([_]usize{ 0, 7 }) |p| for (both) |mode| for ([_]u16{ 200, 403 }) |code| {
        var w: Wire = try .init(a, .{});
        const id = try w.open(&.{ .{ .name = ":method", .value = "CONNECT" }, .{ .name = ":authority", .value = "db.test:5432" }, .{ .name = "x-code", .value = if (code == 200) "200" else "403" } }, false);
        for ([_][]const u8{ "one", "two", "three" }) |s| try w.data(id, s, false);
        try w.data(id, "", true);
        try g.run(&w, .{ .opts = preset(p), .mode = mode }, "connect preset={d} {d} {t}", .{ p, code, mode });
    };
}

fn genDetached(g: *Group, a: Allocator) !void {
    const hooks = [_]Setup.Hook{
        .{},                                                   .{ .on = true },
        .{ .on = true, .pushes = 1, .size = 0 },               .{ .on = true, .pushes = 5 },
        .{ .on = true, .pushes = 3, .size = 50 },              .{ .on = true, .pushes = 2, .then = .leave },
        .{ .on = true, .pushes = 2, .then = .end_connection }, .{ .on = true, .pushes = 2, .size = 3000 },
    };
    for (hooks, 0..) |hook, hi| for ([_]u32{ 0, 13, 70, 65_535 }) |window| for ([_]usize{ 0, 1, 13, 5000 }) |n| for (0..6) |what| for ([_]Mode{ .inline_task, .{ .coroutines = 2 } }) |mode| {
        if (n > window) continue;
        var w: Wire = try .init(a, .{ .initial_window_size = window });
        const id = try w.open(try request(a, "GET", try a.print("/detach?n={d}", .{n}), &.{}), true);
        const open = try w.open(try request(a, "POST", "/i/detach?n=1", &.{}), false);
        _ = try w.open(try request(a, "GET", "/w?n=2", &.{}), true);
        switch (what) {
            0 => {},
            1 => try w.rst(id, .cancel),
            2 => try w.goaway(),
            3 => {
                try w.credit(id, 20);
                try w.credit(id, 4000);
            },
            4 => try w.rst(open, .cancel),
            else => _ = try w.open(try request(a, "GET", "/close", &.{}), true),
        }
        try w.ping();
        _ = try w.open(try request(a, "GET", "/w?n=2", &.{}), true);
        try w.ping();
        for ([_]?usize{ null, 3 }) |drain| try g.run(&w, .{ .mode = mode, .hook = hook, .drain_at = drain }, "hook={d} window={d} n={d} what={d} drain={?d} {t}", .{ hi, window, n, what, drain, mode });
    };
}

/// A random session; the choices come from `r` alone.
fn randomWire(a: Allocator, r: std.Random, calm: bool) !Wire {
    var w: Wire = try .init(a, .{ .initial_window_size = if (calm) 1 << 20 else ([_]u32{ 0, 7, 300, 65_535, 1 << 18 })[r.uintLessThan(usize, 5)] });
    w.cut_each = false;
    const paths = [_][]const u8{ "/count", "/i/count", "/echo", "/i/echo", "/i/echo?f=1", "/w?n=0", "/w?n=30&h=1", "/w?n=5000&t=1", "/w?n=9000&p=700&f=1", "/tr?n=20", "/tr?n=6000&p=999", "/i/tr?n=3", "/fail?n=3", "/fail?n=8000", "/i/part?n=20", "/i/w?n=4", "/w?n=10&cl=12", "/commit?n=5", "/none", "/w?c=204", "/w?c=304&cl=9", "/i/detach?n=4", "/detach?n=9", "/close?n=2" };
    const methods = [_][]const u8{ "GET", "POST", "POST", "PUT", "HEAD", "OPTIONS", "PURGE" };
    const headers = [_]F{
        .{ .name = "accept-encoding", .value = "gzip" },  .{ .name = "content-length", .value = "12" },
        .{ .name = "content-encoding", .value = "gzip" }, .{ .name = "host", .value = "corpus.test" },
        .{ .name = "host", .value = "x.test" },           .{ .name = "te", .value = "trailers" },
        .{ .name = "cookie", .value = "k=v" },            .{ .name = "authorization", .value = "Basic Zm9v" },
        .{ .name = "x-bad", .value = "a\r\nb" },          .{ .name = "connection", .value = "x" },
        .{ .name = "user-agent", .value = "corpus/1" },   .{ .name = "user-agent", .value = "corpus/1" },
    };
    const steps = r.intRangeAtMost(usize, 3, 24);
    // Streams the client may still send on.
    var open: std.ArrayList(u31) = .empty;
    for (0..steps) |_| {
        // Mostly a stream that can take the frame, now and then any.
        const any = w.next > 1 and (open.items.len == 0 or (!calm and r.uintLessThan(u32, 16) == 0));
        const at = if (open.items.len != 0) r.uintLessThan(usize, open.items.len) else 0;
        const id: u31 = if (any) 2 * r.uintLessThan(u31, w.next / 2) + 1 else if (open.items.len != 0) open.items[at] else 1;
        const known = w.next > 1 and (!any or (!calm and r.uintLessThan(u32, 8) == 0));
        switch (r.uintLessThan(u32, 20)) {
            0...6 => {
                var extra: std.ArrayList(F) = .empty;
                for (0..r.uintLessThan(usize, 3)) |_| {
                    const f = headers[r.uintLessThan(usize, headers.len)];
                    if (!calm or !std.mem.eql(u8, f.name, "x-bad")) try extra.append(a, f);
                }
                const count = if (calm) paths.len - 4 else paths.len;
                var path = paths[r.uintLessThan(usize, count)];
                if (calm and std.mem.startsWith(u8, path, "/i/")) path = path[2..];
                const end = r.boolean();
                const new = try w.open(try request(a, methods[r.uintLessThan(usize, methods.len)], path, extra.items), end);
                if (!end) try open.append(a, new);
            },
            7...12 => if (known) {
                const end = r.boolean();
                try w.data(id, try pattern(a, switch (r.uintLessThan(u32, 5)) {
                    0 => 0,
                    1 => 12,
                    2 => 700,
                    3 => 6,
                    else => r.uintLessThan(usize, 5000),
                }), end);
                if (end and !any) _ = open.swapRemove(at);
            },
            13 => if (known) {
                try w.head(id, &.{.{ .name = "x-sum", .value = "1" }}, true);
                if (!any) _ = open.swapRemove(at);
            },
            14, 15 => try w.credit(if (known and r.boolean()) id else 0, r.intRangeAtMost(u31, 1, 9000)),
            16 => if (known and !calm) {
                try w.rst(id, .cancel);
                if (!any) _ = open.swapRemove(at);
            },
            17 => try w.ping(),
            18 => if (known and !calm and r.uintLessThan(u32, 4) == 0) try w.goaway(),
            else => try h2.encodePriority(a, &w.buf, id, .{ .dependency = 0, .exclusive = false, .weight = 3 }),
        }
        if (r.uintLessThan(u32, 3) != 0) try w.cut();
        if (!calm and w.buf.items.len > w.cuts.last().? + 2 and r.uintLessThan(u32, 4) == 0)
            try w.cuts.append(a, w.cuts.last().? + 1 + r.uintLessThan(usize, w.buf.items.len - w.cuts.last().? - 1));
    }
    try w.cut();
    return w;
}

fn genRandom(g: *Group, a: Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    for (0..3000) |seed| {
        _ = arena.reset(.retain_capacity);
        var prng: std.Random.DefaultPrng = .init(seed);
        const r = prng.random();
        const w = try randomWire(arena.allocator(), r, false);
        const p = r.uintLessThan(usize, presets);
        const mode: Mode = if (r.boolean()) .inline_task else .{ .coroutines = r.intRangeAtMost(u32, 1, 4) };
        const hook: Setup.Hook = .{ .on = r.boolean(), .pushes = r.intRangeAtMost(u32, 1, 3), .size = r.uintLessThan(usize, 40) };
        const drain: ?usize = if (r.uintLessThan(u32, 8) == 0) r.uintLessThan(usize, w.cuts.items.len) else null;
        try g.run(&w, .{ .opts = preset(p), .mode = mode, .hook = hook, .drain_at = drain }, "seed={d} preset={d} drain={?d} {t}", .{ seed, p, drain, mode });
    }
}

fn genThreads(g: *Group, a: Allocator) !void {
    var arena: std.heap.ArenaAllocator = .init(a);
    defer arena.deinit();
    for (0..400) |seed| {
        _ = arena.reset(.retain_capacity);
        var prng: std.Random.DefaultPrng = .init(seed);
        const w = try randomWire(arena.allocator(), prng.random(), true);
        const p = prng.random().uintLessThan(usize, 5); // no limit that ends a connection
        try g.run(&w, .{ .opts = preset(p), .mode = .threads }, "seed={d} preset={d}", .{ seed, p });
    }
}

test "h2 corpus: every class of status, with and without a body, GET and HEAD" {
    try check("status", genStatus);
}
test "h2 corpus: malformed and unusual request heads" {
    try check("malformed", genMalformed);
}
test "h2 corpus: content-length against the body" {
    try check("length", genLength);
}
test "h2 corpus: response and request bodies against the windows" {
    try check("bodies", genBodies);
}
test "h2 corpus: trailers both ways" {
    try check("trailers", genTrailers);
}
test "h2 corpus: compressed responses and requests" {
    try check("coding", genCoding);
}
test "h2 corpus: a reset or a stream error at every point" {
    try check("resets", genResets);
}
test "h2 corpus: GOAWAY, drain, close, failure and end of input at every point" {
    try check("ends", genEnds);
}
test "h2 corpus: limits hit" {
    try check("limits", genLimits);
}
test "h2 corpus: detached streams" {
    try check("detached", genDetached);
}
test "h2 corpus: random sessions" {
    try check("random", genRandom);
}
test "h2 corpus: handlers on threads, one at a time" {
    try check("threads", genThreads);
}
