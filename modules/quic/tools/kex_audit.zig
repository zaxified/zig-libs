// SPDX-License-Identifier: MIT

//! Audit probe (2026-12-28): one handshake, each side on a thread of its own, joined by memory.
//!
//!     kex_audit <certs dir> <tcp|quic> <full|resumed|early> <p256|rsa2048|ed25519> <x25519|hybrid|default> <128|256> [seconds]
//!
//! Prints per side: handshakes measured, ns and user cycles a handshake (median of batches of 64),
//! heap allocations and octets asked for. Only the side's own calls are inside the meter. `KEX_PROFILE=1` leaves the
//! meter out (for `perf record`, by thread name); waiting is then all in `waitTurn`.
//!
//! `rust_kex/` and `c_kex/` are the same loop over rustls / quinn-proto and OpenSSL.

const std = @import("std");
const bench = @import("benchkit");
const fastmem = @import("fastmem");
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const tlsresume = @import("tlsresume");
const Client = tlsclient.Client;
const linux = std.os.linux;

comptime {
    fastmem.exportSymbols();
}

const host = "bench.example.test";
const batch = 64;
const Mode = enum { full, resumed, early };

var profile = false;

/// Counts what is asked of the heap.
const Counting = struct {
    child: std.mem.Allocator,
    count: u64 = 0,
    octets: u64 = 0,
    live: u64 = 0,
    peak: u64 = 0,

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn grow(c: *Counting, n: usize) void {
        c.live += n;
        c.octets += n;
        c.peak = @max(c.peak, c.live);
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        c.count += 1;
        c.grow(len);
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(m, a, len, ra)) return false;
        if (len > m.len) c.grow(len - m.len) else c.live -= m.len - len;
        return true;
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawRemap(m, a, len, ra) orelse return null;
        if (len > m.len) c.grow(len - m.len) else c.live -= m.len - len;
        return p;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.live -= m.len;
        c.child.rawFree(m, a, ra);
    }
};

const Meter = struct {
    cyc: bench.Cycles,
    ns: u64 = 0,
    cycles: u64 = 0,
    t0: u64 = 0,
    c0: u64 = 0,
    ops: usize = 0,
    rows: std.ArrayList([2]f64) = .empty,

    fn now() u64 {
        var ts: linux.timespec = undefined;
        _ = linux.clock_gettime(.MONOTONIC, &ts);
        return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
    }
    fn start(m: *Meter) void {
        if (profile) return;
        m.c0 = m.cyc.read();
        m.t0 = now();
    }
    fn stop(m: *Meter) void {
        if (profile) return;
        const t = now();
        m.cycles += m.cyc.read() - m.c0;
        m.ns += t - m.t0;
    }
    fn next(m: *Meter) void {
        m.ops += 1;
        if (m.ops % batch != 0) return;
        m.rows.append(std.heap.page_allocator, .{ @as(f64, @floatFromInt(m.ns)) / batch, @as(f64, @floatFromInt(m.cycles)) / batch }) catch @panic("OOM");
        m.ns = 0;
        m.cycles = 0;
    }
    fn median(m: *Meter, comptime i: usize) f64 {
        const lessThan = struct {
            fn f(_: void, a: [2]f64, b: [2]f64) bool {
                return a[i] < b[i];
            }
        }.f;
        std.mem.sort([2]f64, m.rows.items, {}, lessThan);
        return m.rows.items[m.rows.items.len / 2][i];
    }
};

/// The wire: octets of one flight each way, whose turn it is.
const Link = struct {
    turn: std.atomic.Value(u32) = .init(0),
    stop: bool = false,
    /// The handshake is over: the server drops its side.
    over: bool = false,
    now: u64 = 1,
    len: [2]usize = .{ 0, 0 },
    buf: [2][64 << 10]u8 = undefined,
    /// QUIC: ends of the datagrams in `buf`.
    ends: [2][64]usize = undefined,
    count: [2]usize = .{ 0, 0 },

    noinline fn waitTurn(l: *Link, me: u32) void {
        while (l.turn.load(.acquire) != me) std.atomic.spinLoopHint();
    }
    fn give(l: *Link, me: u32) void {
        l.turn.store(1 - me, .release);
    }
    fn exchange(l: *Link, me: u32) void {
        l.give(me);
        l.waitTurn(me);
    }
};

const World = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    is_quic: bool,
    mode: Mode,
    seconds: u64,
    key: tlsserver.CertKeyPair,
    ck: tlsserver.CertifiedKey,
    bundle: std.crypto.Certificate.Bundle = .empty,
    lock: std.Io.RwLock = .init,
    csprng: std.Random.DefaultCsprng,
    client_csprng: std.Random.DefaultCsprng,
    ring: tlsresume.stek.DefaultRing,
    stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing),
    tickets: tlsserver.Tickets,
    strikes: tlsresume.replay.StrikeRegister,
    early: tlsserver.server.EarlyData,
    sessions: [4]Client.ClientSession = undefined,
    cache: Client.SessionCache,
    config: quic.connection.Config,
    quic_mode: tlsserver.server.Quic,
    server_tls: tlsserver.Config,
    server_groups: []const u16,
    client_groups: []const std.crypto.tls.NamedGroup,
    client_shares: []const std.crypto.tls.NamedGroup,
    entropy: [Client.Options.entropy_len]u8 = undefined,
    link: Link = .{},
    meters: [2]Meter,
    heaps: [2]Counting,
    now: std.Io.Timestamp,
};

fn clock(_: ?*anyopaque) i64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.REALTIME, &ts);
    return ts.sec * 1000 + @divTrunc(ts.nsec, 1_000_000);
}

fn pin(name: [:0]const u8, cpu: usize) void {
    _ = linux.prctl(15, @intFromPtr(name.ptr), 0, 0, 0);
    var set: linux.cpu_set_t = @splat(0);
    set[0] = @as(usize, 1) << @intCast(cpu);
    linux.sched_setaffinity(0, &set) catch {};
}

fn warm(w: *World, i: usize, since: u64) bool {
    return w.meters[i].ops % batch == 0 and Meter.now() - since > w.seconds * std.time.ns_per_s;
}

// ---- TLS over TCP ----

fn tcpServer(w: *World) void {
    pin("kx-server", 0);
    const m = &w.meters[1];
    m.cyc = .open();
    const l = &w.link;
    const gpa = w.gpa;
    const joiner = gpa.alloc(u8, tlsserver.inbound.Joiner.bufferLen(tlsserver.inbound.default_max_message)) catch @panic("OOM");
    const out = gpa.alloc(u8, tlsserver.server.minOutputLen(&w.server_tls, &w.ck) + tlsserver.server.full_record_output_len) catch @panic("OOM");
    var s: tlsserver.Server = undefined;
    while (true) {
        l.waitTurn(1);
        if (l.stop) return;
        m.start();
        s = .init(&w.server_tls, joiner, out);
        while (!l.over) {
            var at: usize = 0;
            l.len[1] = 0;
            while (true) {
                const r = s.feed(l.buf[0][at..l.len[0]]) catch |e| std.debug.panic("server: {t}", .{e});
                at += r.consumed;
                const o = s.pendingOutput();
                @memcpy(l.buf[1][l.len[1]..][0..o.len], o);
                l.len[1] += o.len;
                s.discardOutput(o.len);
                if (r.event == .need_more) break;
            }
            m.stop();
            l.exchange(1);
            m.start();
        }
        if (!s.isConnected()) @panic("server not connected");
        if (m.ops > batch and s.isResumed() != (w.mode != .full)) @panic("server: resumption");
        s.deinit();
        m.stop();
        l.over = false;
        l.give(1);
        m.next();
    }
}

const Pipe = struct {
    reader: std.Io.Reader,
    writer: *std.Io.Writer,
    w: *World,

    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const p: *Pipe = @fieldParentPtr("reader", r);
        const l = &p.w.link;
        const m = &p.w.meters[0];
        if (p.writer.end != 0) {
            m.stop();
            l.len[0] = p.writer.end;
            p.writer.end = 0;
            l.exchange(0);
            m.start();
        } else return error.EndOfStream;
        if (l.len[1] == 0) return error.EndOfStream;
        const dst = w.writableSliceGreedy(1) catch return error.WriteFailed;
        const n = l.len[1];
        if (@min(dst.len, limit.minInt(n)) < n) @panic("reader buffer");
        @memcpy(dst[0..n], l.buf[1][0..n]);
        w.advance(n);
        return n;
    }
};

fn tcpClient(w: *World) void {
    pin("kx-client", 1);
    const m = &w.meters[0];
    m.cyc = .open();
    const l = &w.link;
    const gpa = w.gpa;
    const in_buf = gpa.alloc(u8, Client.min_buffer_len) catch @panic("OOM");
    const tls_in = gpa.alloc(u8, Client.min_buffer_len) catch @panic("OOM");
    const tls_out = gpa.alloc(u8, Client.min_buffer_len) catch @panic("OOM");
    const since = Meter.now();
    var c: Client = undefined;
    while (!warm(w, 0, since)) {
        m.start();
        w.client_csprng.fill(&w.entropy);
        var writer: std.Io.Writer = .fixed(&l.buf[0]);
        var pipe: Pipe = .{ .reader = .{ .vtable = &.{ .stream = Pipe.stream }, .buffer = in_buf, .seek = 0, .end = 0 }, .writer = &writer, .w = w };
        Client.initInto(&c, &pipe.reader, &writer, .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = w.gpa, .io = w.io, .lock = &w.lock, .bundle = &w.bundle } },
            .read_buffer = tls_in,
            .write_buffer = tls_out,
            .entropy = &w.entropy,
            .realtime_now = std.Io.Clock.real.now(w.io),
            .min_version = .tls_1_3,
            .groups = w.client_groups,
            .key_share_groups = w.client_shares,
            .session_cache = &w.cache,
        }) catch |e| std.debug.panic("client: {t}", .{e});
        // The Finished goes out, the ticket comes in.
        var b: [1]u8 = undefined;
        _ = c.reader.readSliceShort(&b) catch {};
        std.crypto.secureZero(u8, std.mem.asBytes(&c));
        m.stop();
        if (w.mode == .full) w.cache.deinit();
        l.over = true;
        l.exchange(0);
        m.next();
    }
    l.stop = true;
    l.give(0);
}

// ---- QUIC ----

const addresses = [2]quic.Address{ .{ .ip4 = .loopback(50_000) }, .{ .ip4 = .loopback(443) } };
const step_ns = 100_000;

/// Take what came, answer; whether anything was sent.
fn quicTurn(w: *World, c: *quic.Connection, me: usize) bool {
    const l = &w.link;
    var at: usize = 0;
    for (l.ends[1 - me][0..l.count[1 - me]]) |end| {
        c.receive(l.now, .{ .local = addresses[me], .remote = addresses[1 - me], .bytes = l.buf[1 - me][at..end] });
        at = end;
    }
    if (c.nextTimeout()) |t| if (t <= l.now) c.handleTimeout(l.now);
    while (c.notice()) |_| {}
    while (c.event()) |e| switch (e) {
        .closed => |x| std.debug.panic("side {d} closed: {any}", .{ me, x }),
        .stream_opened => |dir| while (c.acceptStream(dir) catch @panic("accept")) |id| {
            const r = c.peek(id) catch continue;
            c.consume(id, r.bytes.len);
        },
        else => {},
    };
    l.len[me] = 0;
    l.count[me] = 0;
    while (c.transmit(l.now, l.buf[me][l.len[me]..][0 .. 16 * 1452], 16)) |t| {
        var o: usize = 0;
        while (o < t.len) {
            o = @min(t.len, o + t.segment_size);
            l.ends[me][l.count[me]] = l.len[me] + o;
            l.count[me] += 1;
        }
        l.len[me] += t.len;
    }
    return l.count[me] != 0;
}

fn quicServer(w: *World) void {
    pin("kx-server", 0);
    const m = &w.meters[1];
    m.cyc = .open();
    const l = &w.link;
    var pool: quic.pool.Pool = .init(w.heaps[1].allocator(), .{});
    var c: quic.Connection = undefined;
    var seed: [32]u8 = undefined;
    while (true) {
        l.waitTurn(1);
        if (l.stop) return;
        m.start();
        w.csprng.fill(&seed);
        c.init(.{
            .now = l.now,
            .config = &w.config,
            .tls = .{ .server = &w.server_tls },
            .pool = &pool,
            .seed = &seed,
            .local = addresses[1],
            .remote = addresses[0],
            .local_cid = quic.Cid.init("server01") catch unreachable,
            .remote_cid = quic.Cid.init("client01") catch unreachable,
            .original_dcid = quic.Cid.init("original") catch unreachable,
        }) catch @panic("init");
        while (!l.over) {
            _ = quicTurn(w, &c, 1);
            m.stop();
            l.exchange(1);
            m.start();
        }
        if (c.state != .confirmed) @panic("server not confirmed");
        if (m.ops > batch and w.mode == .early and c.early != .accepted) @panic("server: no 0-RTT");
        c.deinit();
        m.stop();
        l.over = false;
        l.give(1);
        m.next();
    }
}

fn quicClient(w: *World) void {
    pin("kx-client", 1);
    const m = &w.meters[0];
    m.cyc = .open();
    const l = &w.link;
    var pool: quic.pool.Pool = .init(w.heaps[0].allocator(), .{});
    var c: quic.Connection = undefined;
    var seed: [32]u8 = undefined;
    const since = Meter.now();
    while (!warm(w, 0, since)) {
        m.start();
        w.client_csprng.fill(&w.entropy);
        w.client_csprng.fill(&seed);
        const options: tlsclient.quic.Options = .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = w.gpa, .io = w.io, .lock = &w.lock, .bundle = &w.bundle } },
            .alpn_protocols = &.{"b"},
            .groups = w.client_groups,
            .key_share_groups = w.client_shares,
            .transport_parameters = "",
            .realtime_now = std.Io.Clock.real.now(w.io),
            .entropy = &w.entropy,
            .session_cache = &w.cache,
            .early_data = w.mode == .early,
        };
        c.init(.{
            .now = l.now,
            .config = &w.config,
            .tls = .{ .client = &options },
            .pool = &pool,
            .seed = &seed,
            .local = addresses[0],
            .remote = addresses[1],
            .local_cid = quic.Cid.init("client01") catch unreachable,
            .original_dcid = quic.Cid.init("original") catch unreachable,
        }) catch @panic("init");
        l.count[1] = 0;
        if (w.mode == .early and m.ops > 0) {
            const id = c.openStream(.bidi) catch @panic("open");
            if ((c.write(id, "GET / 0-RTT") catch @panic("write")) == 0) @panic("write 0");
            c.finish(id) catch @panic("finish");
        }
        for (0..20) |_| {
            const sent = quicTurn(w, &c, 0);
            if (!sent and c.state == .confirmed and l.count[1] == 0) break;
            m.stop();
            l.exchange(0);
            m.start();
            l.now += step_ns;
        } else @panic("no handshake");
        if (m.ops > batch and w.mode == .early and c.early != .accepted) @panic("client: no 0-RTT");
        c.deinit();
        m.stop();
        if (w.mode == .full) w.cache.deinit();
        l.over = true;
        l.exchange(0);
        m.next();
    }
    l.stop = true;
    l.give(0);
}

fn serverMain(w: *World) void {
    if (w.is_quic) quicServer(w) else tcpServer(w);
}

fn clientMain(w: *World) void {
    if (w.is_quic) quicClient(w) else tcpClient(w);
}

/// `KEX_KEEP=1`: smp_allocator that keeps the last freed block over 32 KiB of a thread, the blocks that go to
/// mmap and back otherwise: what a pool of connections would save.
const Keep = struct {
    threadlocal var kept: ?[]u8 = null;
    const vtable: std.mem.Allocator.VTable = .{ .alloc = alloc, .resize = resize, .remap = remap, .free = free };
    const child = std.heap.smp_allocator;

    fn alloc(_: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        if (kept) |k| if (k.len == len) {
            kept = null;
            return k.ptr;
        };
        return child.rawAlloc(len, a, ra);
    }
    fn resize(_: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) bool {
        return child.rawResize(m, a, n, ra);
    }
    fn remap(_: *anyopaque, m: []u8, a: std.mem.Alignment, n: usize, ra: usize) ?[*]u8 {
        return child.rawRemap(m, a, n, ra);
    }
    fn free(_: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        if (m.len > 32 * 1024 and kept == null) kept = m else child.rawFree(m, a, ra);
    }
};

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    if (args.len < 7) return error.Usage;
    profile = init.environ_map.get("KEX_PROFILE") != null;
    var dir = try std.Io.Dir.cwd().openDir(io, args[1], .{});
    defer dir.close(io);
    const cert = args[4];
    const w = try std.heap.page_allocator.create(World);
    const gpa = std.heap.smp_allocator;
    const now = std.Io.Clock.real.now(io);
    w.* = .{
        .io = io,
        .gpa = gpa,
        .is_quic = std.mem.eql(u8, args[2], "quic"),
        .mode = std.meta.stringToEnum(Mode, args[3]) orelse return error.Usage,
        .seconds = if (args.len > 7) try std.fmt.parseInt(u64, args[7], 10) else 1,
        .key = undefined,
        .ck = undefined,
        .csprng = undefined,
        .client_csprng = undefined,
        .ring = .init(),
        .stek = undefined,
        .tickets = undefined,
        .strikes = .init(gpa, 1 << 20, 121 * 1000),
        .early = undefined,
        .cache = undefined,
        .config = .{ .handshake = .{ .server_message = if (init.environ_map.get("KEX_IN")) |n| try std.fmt.parseInt(u32, n, 10) else (quic.connection.Config{}).handshake.server_message } },
        .quic_mode = undefined,
        .server_tls = undefined,
        .server_groups = &tlsserver.server.default_groups,
        .client_groups = &Client.default_groups,
        .client_shares = &Client.default_key_share_groups,
        .meters = @splat(.{ .cyc = undefined }),
        .heaps = @splat(.{ .child = if (init.environ_map.get("KEX_KEEP") != null) .{ .ptr = undefined, .vtable = &Keep.vtable } else gpa }),
        .now = now,
    };
    if (w.mode == .early and !w.is_quic) return error.NoEarlyDataOverTcp;
    const limit: std.Io.Limit = .limited(1 << 20);
    try w.key.fromPem(gpa, try dir.readFileAlloc(io, try arena.print("{s}-chain.pem", .{cert}), arena, limit), try dir.readFileAlloc(io, try arena.print("{s}-leaf.key", .{cert}), arena, limit));
    w.ck = w.key.certifiedKey();
    try w.bundle.addCertsFromFilePath(gpa, io, now, dir, try arena.print("{s}-root.pem", .{cert}));
    var secret: [32]u8 = undefined;
    try io.randomSecure(&secret);
    w.csprng = .init(secret);
    try io.randomSecure(&secret);
    w.client_csprng = .init(secret);
    w.ring.rotate(1, &secret, @divTrunc(clock(null), 1000));
    w.stek = .{ .ring = &w.ring };
    w.tickets = .{ .ticketer = w.stek.ticketer(), .clock = .{ .now_ms = clock }, .count = 1 };
    w.early = .{ .max_size = 0xffffffff, .replay = tlsserver.server.strikeRegisterGuard(&w.strikes) };
    w.cache = .init(&w.sessions, null);
    w.quic_mode = .{ .transport_parameters = "", .accept_early = w.config.acceptEarly() };
    if (std.mem.eql(u8, args[5], "x25519")) {
        w.client_groups = &.{.x25519};
        w.client_shares = &.{.x25519};
    } else if (std.mem.eql(u8, args[5], "hybrid")) {
        // What Chrome and Firefox send: the hybrid and X25519.
        w.client_groups = &.{ .x25519_ml_kem768, .x25519 };
        w.client_shares = &.{ .x25519_ml_kem768, .x25519 };
    }
    w.server_tls = .{
        .certificate = .{ .fixed = &w.ck },
        .cipher_suites = if (std.mem.eql(u8, args[6], "128")) &.{.aes_128_gcm_sha256} else &.{.aes_256_gcm_sha384},
        .alpn_protocols = if (w.is_quic) &.{"b"} else &.{},
        .random = w.csprng.random(),
        .quic = if (w.is_quic) &w.quic_mode else null,
        .tickets = &w.tickets,
        .early_data = if (w.mode == .early) &w.early else null,
    };
    try w.server_tls.check();
    const server = try std.Thread.spawn(.{}, serverMain, .{w});
    const client = try std.Thread.spawn(.{}, clientMain, .{w});
    client.join();
    server.join();
    if (profile) {
        std.debug.print("ops {d}\n", .{w.meters[0].ops});
        return 0;
    }
    var buf: [1024]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(io, &buf);
    for ([_][]const u8{ "client", "server" }, &w.meters, &w.heaps) |side, *m, h| {
        const n: f64 = @floatFromInt(m.ops);
        try out.interface.print("zig\t{s}\t{s}\t{s}\t{s}\t{s}\t{s}\t{d}\t{d:.0}\t{d:.0}\t{d:.1}\t{d:.0}\n", .{
            args[2],                              args[3],                               args[4], args[5], args[6], side, m.ops, m.median(0), m.median(1),
            @as(f64, @floatFromInt(h.count)) / n, @as(f64, @floatFromInt(h.octets)) / n,
        });
    }
    try out.interface.print("sizes\tServer {d}\tClient {d}\tConnection {d}\n", .{ @sizeOf(tlsserver.Server), @sizeOf(Client), @sizeOf(quic.Connection) });
    try out.interface.flush();
    return 0;
}
