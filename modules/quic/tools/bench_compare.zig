// SPDX-License-Identifier: MIT

//! The `cmp_*` rows of `zig build bench-quic`: `quic` with `quic-crypto` beside
//! ngtcp2 over AWS-LC, the reference (`/ref`), and quinn-proto with rustls
//! (aws-lc-rs), the second implementation in the field (`alt`; `/fast` is ours
//! over the faster of the two). `tools/peers.sh` builds both (`c_bench/`,
//! `rust_bench/`); without ngtcp2 these rows are skipped, without quinn-proto
//! they have no `alt`.
//!
//! All sides: two connections in one thread joined by a buffer, no sockets,
//! time an argument. A turn lets the server, then the client, send all it may
//! (batches of 16 datagrams), hands each datagram to the peer, then moves the
//! clock 100 us and fires what is due. TLS_AES_128_GCM_SHA256, X25519, the
//! ECDSA P-256 test certificate of `tlsserver`, verified by the client, no
//! resumption, no tickets; stream window 1 MiB and connection window 4 MiB,
//! fixed; 100 bidirectional streams; CUBIC with pacing; an ACK for every second
//! ack-eliciting packet, max_ack_delay 25 ms, QUIC version 1. Plaintext is
//! copied in by the write on every side and read in place.
//!
//! Workloads, an operation and its `count`: `cmp_bulk` one unidirectional
//! stream of 16 MiB (octets); `cmp_req1k`, `cmp_req64k` 1000 requests of 100
//! octets, a stream each, 8 at a time, with answers of 1 KiB or 64 KiB (answer
//! octets); the suffix is the datagram size. `cmp_handshake` two connections
//! from nothing to quiet, and dropped (1). A connection is used again from one
//! operation to the next.
//!
//! Work one side does and the other does not:
//!   - quinn-proto takes a datagram through its `Endpoint` (lookup by
//!     connection ID, and a copy into a `BytesMut`, as quinn's own driver
//!     makes); ours calls `Connection.receive` on the buffer itself.
//!   - quinn-proto issues spare connection IDs (NEW_CONNECTION_ID) and reset
//!     tokens; ours does so only under an endpoint, which is not here.
//!   - ours finds a datagram size above 1200 by probing the path (RFC 8899);
//!     quinn-proto is told the size and its search is off.
//!   - quinn-proto's windows are fixed; ours are set equal to their limits.
//!   - rustls draws from aws-lc's generator; ours from a seeded one.
//!
//! The same between ours and ngtcp2:
//!   - ngtcp2 keeps no copy of what is sent: the program holds each stream's
//!     ring of the stream window, copies into it (the `write` of the others)
//!     and frees it on acknowledgement; it also picks the streams of each
//!     datagram (in the order of its table).
//!   - ngtcp2 is told the datagram size (no probing, no shaping); it issues
//!     spare connection IDs and reset tokens; it has no endpoint here, the
//!     program makes the server from the first datagram.
//!   - ngtcp2 paces a burst of at most its send quantum a turn
//!     (`update_pkt_tx_time`), tests ECN, and draws from AWS-LC's generator.
//!   - AEAD and header protection are AWS-LC's there as on the quinn side.

const std = @import("std");
const bench = @import("benchkit");
const quic = @import("quic");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");

const ngtcp2_exe = ".interop-peers/quic/ngtcp2_bench";
const quinn_exe = ".interop-peers/quic/target/release/quic-rust-bench";

const stream_window = 1 << 20;
const conn_window = 4 << 20;
const batch = 16;
const step_ns = 100_000;
const bulk_octets = 16 << 20;
const request_count = 1000;
const request_octets = 100;
const at_once = 8;
const chunk: [64 << 10]u8 = @splat(0x5a);

const Kind = enum { bulk, req1k, req64k, handshake };
const Op = struct {
    kind: Kind,
    mtu: u16,

    fn answer(op: Op) usize {
        return if (op.kind == .req1k) 1 << 10 else 64 << 10;
    }
};

const names = [_]struct { [:0]const u8, Op }{
    .{ "cmp_bulk_1200", .{ .kind = .bulk, .mtu = 1200 } },
    .{ "cmp_req1k_1200", .{ .kind = .req1k, .mtu = 1200 } },
    .{ "cmp_req64k_1200", .{ .kind = .req64k, .mtu = 1200 } },
    .{ "cmp_bulk_1452", .{ .kind = .bulk, .mtu = 1452 } },
    .{ "cmp_req1k_1452", .{ .kind = .req1k, .mtu = 1452 } },
    .{ "cmp_req64k_1452", .{ .kind = .req64k, .mtu = 1452 } },
    .{ "cmp_handshake", .{ .kind = .handshake, .mtu = 1200 } },
};

/// What both connections of a pair point at.
const Shared = struct {
    chain: [1][]const u8,
    p256: std.crypto.sign.ecdsa.EcdsaP256Sha256.SecretKey,
    certificate: tlsserver.CertifiedKey,
    csprng: std.Random.DefaultCsprng,
    server_tls: tlsserver.Config,
    entropy: [tlsclient.Client.Options.entropy_len]u8,
    client_tls: tlsclient.quic.Options,

    const quic_mode: tlsserver.server.Quic = .{ .transport_parameters = "" };

    fn create(gpa: std.mem.Allocator) !*Shared {
        const s = try gpa.create(Shared);
        s.chain = .{&tlsserver.test_fixtures.p256_cert};
        s.p256 = try .fromBytes(tlsserver.test_fixtures.p256_scalar);
        s.certificate = .{ .chain = &s.chain, .key = .{ .ecdsa_p256 = &s.p256 } };
        s.csprng = .init(@splat(7));
        s.server_tls = .{ .certificate = .{ .fixed = &s.certificate }, .alpn_protocols = &.{"b"}, .random = s.csprng.random(), .quic = &quic_mode };
        s.entropy = @splat(9);
        s.client_tls = .{
            .host = .{ .explicit = "localhost" },
            .ca = .self_signed,
            .alpn_protocols = &.{"b"},
            .groups = &.{.x25519},
            .key_share_groups = &.{.x25519},
            .transport_parameters = "",
            .realtime_now = .{ .nanoseconds = 1_797_984_000 * std.time.ns_per_s },
            .entropy = &s.entropy,
        };
        return s;
    }
};

/// Live heap octets.
const Counting = struct {
    child: std.mem.Allocator,
    live: usize = 0,

    fn allocator(c: *Counting) std.mem.Allocator {
        return .{ .ptr = c, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }
    fn alloc(ctx: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawAlloc(len, a, ra) orelse return null;
        c.live += len;
        return p;
    }
    fn resize(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) bool {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        if (!c.child.rawResize(m, a, len, ra)) return false;
        c.live = c.live - m.len + len;
        return true;
    }
    fn remap(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        const p = c.child.rawRemap(m, a, len, ra) orelse return null;
        c.live = c.live - m.len + len;
        return p;
    }
    fn free(ctx: *anyopaque, m: []u8, a: std.mem.Alignment, ra: usize) void {
        const c: *Counting = @ptrCast(@alignCast(ctx));
        c.live -= m.len;
        c.child.rawFree(m, a, ra);
    }
};

const Slot = struct { id: quic.StreamId, got: usize = 0, left: usize = 0 };
const Table = struct {
    slots: [at_once]Slot = undefined,
    len: usize = 0,

    fn add(t: *Table, id: quic.StreamId) void {
        t.slots[t.len] = .{ .id = id };
        t.len += 1;
    }
    fn find(t: *Table, id: quic.StreamId) ?usize {
        for (t.slots[0..t.len], 0..) |s, i| if (s.id == id) return i;
        return null;
    }
    fn remove(t: *Table, i: usize) void {
        t.len -= 1;
        t.slots[i] = t.slots[t.len];
    }
};

const Pair = struct {
    ends: [2]quic.Connection,
    pools: [2]quic.pool.Pool,
    config: quic.connection.Config,
    now: u64,
    datagrams: u64,
    buf: [batch * 1452]u8,

    const addresses = [2]quic.Address{ .{ .ip4 = .loopback(50_000) }, .{ .ip4 = .loopback(443) } };

    fn setup(p: *Pair, mtu: u16, allocators: [2]std.mem.Allocator) void {
        p.config = .{
            .max_datagram = mtu,
            .streams = .{
                .max_data = conn_window,
                .max_data_window = conn_window,
                .stream_data_bidi_local = stream_window,
                .stream_data_bidi_remote = stream_window,
                .stream_data_uni = stream_window,
                .max_stream_window = stream_window,
                .max_streams_bidi = 100,
                .max_streams_uni = 3,
                .send_stream_cap = stream_window,
                .send_conn_cap = conn_window,
            },
        };
        p.now = 1;
        p.datagrams = 0;
        for (&p.pools, allocators) |*pool, a| pool.* = .init(a, .{});
    }

    /// Handshake, until both are confirmed and neither has anything to send.
    fn connect(p: *Pair, s: *Shared) void {
        const ids = [3]quic.Cid{ quic.Cid.init("client01") catch unreachable, quic.Cid.init("server01") catch unreachable, quic.Cid.init("original") catch unreachable };
        const seed: [32]u8 = @splat(3);
        for (&p.ends, 0..) |*c, i| c.init(.{
            .now = p.now,
            .config = &p.config,
            .tls = if (i == 0) .{ .client = &s.client_tls } else .{ .server = &s.server_tls },
            .pool = &p.pools[i],
            .seed = &seed,
            .local = addresses[i],
            .remote = addresses[1 - i],
            .local_cid = ids[i],
            .remote_cid = if (i == 0) .{} else ids[0],
            .original_dcid = ids[2],
        }) catch @panic("init");
        for (0..20) |_| {
            const before = p.datagrams;
            p.turn();
            for (&p.ends) |*c| while (c.event()) |e| {
                if (e == .closed) @panic("closed");
            };
            if (p.ends[0].state == .confirmed and p.ends[1].state == .confirmed and p.datagrams == before) return;
        }
        @panic("no handshake");
    }

    fn turn(p: *Pair) void {
        for ([_]usize{ 1, 0 }) |i| {
            while (p.ends[i].transmit(p.now, &p.buf, batch)) |t| {
                var at: usize = 0;
                while (at < t.len) : (at += t.segment_size) {
                    p.ends[1 - i].receive(p.now, .{ .local = t.remote, .remote = t.local, .ecn = t.ecn, .bytes = p.buf[at..@min(t.len, at + t.segment_size)] });
                    p.datagrams += 1;
                }
            }
        }
        p.now += step_ns;
        for (&p.ends) |*c| {
            if (c.nextTimeout()) |t| if (t <= p.now) c.handleTimeout(p.now);
            while (c.notice()) |_| {}
        }
    }

    fn drain(p: *Pair, i: usize) void {
        while (p.ends[i].event()) |_| {}
    }

    /// Read what there is.
    fn read(c: *quic.Connection, id: quic.StreamId) struct { usize, bool } {
        var sum: usize = 0;
        while (true) {
            const r = c.peek(id) catch return .{ sum, false };
            const n = r.bytes.len;
            const fin = r.fin;
            if (n == 0 and !fin) return .{ sum, false };
            std.mem.doNotOptimizeAway(r.bytes.ptr);
            c.consume(id, n);
            sum += n;
            if (fin) return .{ sum, true };
        }
    }

    /// Write at most `left` octets; what is still left. Finishes at 0.
    fn write(c: *quic.Connection, id: quic.StreamId, left_in: usize) usize {
        var left = left_in;
        while (left > 0) {
            const n = c.write(id, chunk[0..@min(left, chunk.len)]) catch @panic("write");
            if (n == 0) return left;
            left -= n;
        }
        c.finish(id) catch @panic("finish");
        return 0;
    }

    fn bulk(p: *Pair) u64 {
        const id = while (true) {
            if (p.ends[0].openStream(.uni)) |id| break id else |_| {}
            p.turn();
            p.drain(0);
            p.drain(1);
        };
        var left: usize = bulk_octets;
        var got: usize = 0;
        while (true) {
            if (left > 0) left = write(&p.ends[0], id, left);
            p.turn();
            p.drain(0);
            const server = &p.ends[1];
            while (server.event()) |e| switch (e) {
                .stream_opened => |dir| while (server.acceptStream(dir) catch @panic("accept")) |_| {},
                else => {},
            };
            const n, const fin = read(server, id);
            got += n;
            if (fin) {
                if (got != bulk_octets) @panic("short");
                return got;
            }
        }
    }

    fn serve(c: *quic.Connection, table: *Table, id: quic.StreamId, answer: usize) void {
        const i = table.find(id) orelse return;
        const slot = &table.slots[i];
        if (slot.left != 0) return;
        const n, const fin = read(c, id);
        slot.got += n;
        if (!fin) return;
        if (slot.got != request_octets) @panic("request");
        slot.left = write(c, id, answer);
        if (slot.left == 0) table.remove(i);
    }

    fn requests(p: *Pair, answer: usize) u64 {
        var client: Table = .{};
        var server: Table = .{};
        var opened: usize = 0;
        var done: usize = 0;
        var got: usize = 0;
        const c = &p.ends[0];
        const s = &p.ends[1];
        while (done < request_count) {
            while (client.len < at_once and opened < request_count) {
                const id = c.openStream(.bidi) catch break;
                if ((c.write(id, chunk[0..request_octets]) catch @panic("write")) != request_octets) @panic("short");
                c.finish(id) catch @panic("finish");
                client.add(id);
                opened += 1;
            }
            p.turn();
            while (s.event()) |e| switch (e) {
                .stream_opened => while (s.acceptStream(.bidi) catch @panic("accept")) |id| {
                    server.add(id);
                    serve(s, &server, id, answer);
                },
                .readable => |id| serve(s, &server, id, answer),
                .writable => |id| if (server.find(id)) |i| if (server.slots[i].left != 0) {
                    server.slots[i].left = write(s, id, server.slots[i].left);
                    if (server.slots[i].left == 0) server.remove(i);
                },
                else => {},
            };
            p.turn();
            while (c.event()) |e| switch (e) {
                .readable => |id| if (client.find(id)) |i| {
                    const n, const fin = read(c, id);
                    client.slots[i].got += n;
                    if (fin) {
                        if (client.slots[i].got != answer) @panic("answer");
                        got += answer;
                        done += 1;
                        client.remove(i);
                    }
                },
                else => {},
            };
        }
        return got;
    }

    fn deinit(p: *Pair) void {
        for (&p.ends) |*c| c.deinit();
        for (&p.pools) |*pool| pool.deinit();
    }
};

const Ctx = struct {
    op: Op = undefined,
    shared: *Shared,
    pairs: [names.len]?*Pair = @splat(null),

    fn index(op: Op) usize {
        for (names, 0..) |n, i| if (n[1].kind == op.kind and n[1].mtu == op.mtu) return i;
        unreachable;
    }

    fn operate(p: *Pair, s: *Shared, op: Op) u64 {
        return switch (op.kind) {
            .bulk => p.bulk(),
            .req1k, .req64k => p.requests(op.answer()),
            .handshake => {
                p.connect(s);
                for (&p.ends) |*c| c.deinit();
                return 1;
            },
        };
    }
};

fn once(ctx: *Ctx) u64 {
    return Ctx.operate(ctx.pairs[Ctx.index(ctx.op)].?, ctx.shared, ctx.op);
}

/// A warmed pair for one workload.
fn prepare(gpa: std.mem.Allocator, s: *Shared, op: Op) !*Pair {
    const p = try gpa.create(Pair);
    p.setup(op.mtu, @splat(gpa));
    if (op.kind == .handshake) return p;
    p.connect(s);
    for (0..2) |_| _ = Ctx.operate(p, s, op);
    if (p.ends[0].max_datagram != op.mtu and op.kind == .bulk) return error.PathMtuNotFound;
    return p;
}

/// Ours: datagrams per operation and the heap of an idle connection, then the
/// other side's own lines.
fn stat(io: std.Io, arena: std.mem.Allocator, gpa: std.mem.Allocator, ctx: *Ctx, w: *std.Io.Writer) !void {
    try w.writeAll("\nstat (name, ours): datagrams per operation; datagram size of client and server\n");
    for (names, ctx.pairs) |n, pair| {
        const p = pair orelse continue;
        if (n[1].kind == .handshake) p.datagrams = 0;
        const before = p.datagrams;
        _ = Ctx.operate(p, ctx.shared, n[1]);
        try w.print("{s}\t{d}", .{ n[0], p.datagrams - before });
        if (n[1].kind != .handshake) try w.print("\t{d}\t{d}", .{ p.ends[0].max_datagram, p.ends[1].max_datagram });
        try w.writeAll("\n");
    }

    var count: [2]Counting = @splat(.{ .child = gpa });
    const p = try gpa.create(Pair);
    defer gpa.destroy(p);
    p.setup(1200, .{ count[0].allocator(), count[1].allocator() });
    p.connect(ctx.shared);
    const c = &p.ends[0];
    const s = &p.ends[1];
    const id = try c.openStream(.bidi);
    _ = try c.write(id, chunk[0..request_octets]);
    try c.finish(id);
    var table: Table = .{};
    var got: usize = 0;
    var fin = false;
    while (!fin) {
        p.turn();
        while (s.event()) |e| switch (e) {
            .stream_opened => while (try s.acceptStream(.bidi)) |x| {
                table.add(x);
                Pair.serve(s, &table, x, 100_000);
            },
            .readable => |x| Pair.serve(s, &table, x, 100_000),
            else => {},
        };
        p.drain(0);
        const n, const f = Pair.read(c, id);
        got += n;
        fin = f;
    }
    if (got != 100_000) return error.Gate;
    for (0..200) |_| p.turn();
    p.now += 5 * std.time.ns_per_s;
    for (0..20) |_| {
        p.turn();
        p.drain(0);
        p.drain(1);
    }
    for ([_][]const u8{ "client", "server" }, 0..) |label, i| {
        const pool = &p.pools[i];
        var free = @as(usize, pool.free_count) * pool.chunk_size;
        for (&pool.small) |*l| free += l.count * l.size;
        try w.print("idle_{s}\t{d}\t(+ {d} of free chunks its pool keeps)\n", .{ label, @sizeOf(quic.Connection) + count[i].live - free, free });
    }
    try w.print("struct_connection\t{d}\n", .{@sizeOf(quic.Connection)});
    p.deinit();

    try foreignStat(io, arena, ngtcp2_exe, "name, datagrams, count; ngtcp2", w);
    if (exists(io, quinn_exe)) try foreignStat(io, arena, quinn_exe, "name, quinn-proto", w);
}

fn foreignStat(io: std.Io, arena: std.mem.Allocator, program: []const u8, title: []const u8, w: *std.Io.Writer) !void {
    const res = try std.process.run(arena, io, .{ .argv = &.{ program, ".", "stat" }, .timeout = .{ .duration = .{ .raw = .fromSeconds(60), .clock = .awake } } });
    if (res.term != .exited or res.term.exited != 0) {
        std.debug.print("bench-quic: stat of {s} failed:\n{s}\n", .{ program, res.stderr });
        return error.ForeignFailed;
    }
    try w.print("stat ({s})\n{s}", .{ title, res.stdout });
}

fn exists(io: std.Io, path: []const u8) bool {
    std.Io.Dir.cwd().access(io, path, .{}) catch return false;
    return true;
}

/// The `cmp_*` rows that `filters` select. `BENCH_STAT=1` adds `stat`.
pub fn run(io: std.Io, arena: std.mem.Allocator, gpa: std.mem.Allocator, filters: []const [:0]const u8, rounds: usize, with_stat: bool, w: *std.Io.Writer) !void {
    var any = false;
    for (names) |n| any = any or bench.selected(n[0], filters);
    if (!any) return;
    if (!exists(io, ngtcp2_exe)) {
        try w.print("cmp_*: skipped, {s} is not built (run modules/quic/tools/peers.sh)\n", .{ngtcp2_exe});
        return;
    }
    const with_quinn = exists(io, quinn_exe);
    if (!with_quinn) try w.print("cmp_*: no alt side, {s} is not built (run modules/quic/tools/peers.sh)\n", .{quinn_exe});
    var ctx: Ctx = .{ .shared = try Shared.create(arena) };
    const Work = bench.Work(Op);
    var works: [names.len]Work = undefined;
    for (names, 0..) |n, i| {
        works[i] = .{ .name = n[0], .op = n[1], .ref = n[0], .alt = if (with_quinn) n[0] else null, .alt_exe = 1 };
        if (bench.selected(n[0], filters)) ctx.pairs[i] = try prepare(gpa, ctx.shared, n[1]);
    }
    const s = try bench.drive(io, arena, .{ .name = "bench-quic", .exes = &.{ ngtcp2_exe, quinn_exe }, .abs = ".", .filters = filters, .rounds = rounds }, &ctx, once, &works, w);
    try w.print("reference: {s}\nworst ours/ngtcp2 = {d:.3} (best {d:.3})\n", .{ std.mem.trimEnd(u8, s.banner, "\n"), s.worst_ref, s.best_ref });
    if (s.worst_fast) |fast| try w.print("alt: {s}\nworst ours/fastest = {d:.3}\n", .{ std.mem.trimEnd(u8, s.alt_banner, "\n"), fast });
    if (with_stat) try stat(io, arena, gpa, &ctx, w);
    try w.flush();
}
