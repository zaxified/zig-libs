// SPDX-License-Identifier: MIT

//! Extreme options and arguments (no-panic sweep): each ends in an error or in
//! an ordinary outcome, never in an overflow, an assert or a run that does not end.

const std = @import("std");
const sched = @import("sched.zig");
const netmod = @import("net.zig");

const Io = std.Io;
const net = std.Io.net;
const Sim = sched.Sim;
const Host = sched.Host;
const testing = std.testing;

const ns_per_ms = std.time.ns_per_ms;
const ns_per_s = std.time.ns_per_s;
const top = std.math.maxInt(u64);

fn newSim(sim: *Sim, o: sched.Options) void {
    var opts = o;
    if (opts.stack_size == 4 * 1024 * 1024) opts.stack_size = 512 * 1024;
    sim.init(testing.allocator, opts);
}

fn addr4(h: *const Host, port: u16) net.IpAddress {
    return .{ .ip4 = .{ .bytes = h.ip4, .port = port } };
}

fn countDatagrams(io: Io, port: u16, seen: *usize) !void {
    const sock = try net.IpAddress.bind(&.{ .ip4 = .unspecified(port) }, io, .{ .mode = .dgram });
    defer sock.close(io);
    var buf: [16]u8 = undefined;
    while (true) {
        _ = try sock.receive(io, &buf);
        seen.* += 1;
    }
}

fn sendOne(io: Io, to: net.IpAddress) !void {
    try io.sleep(.fromMilliseconds(1), .awake);
    const sock = try net.IpAddress.bind(&.{ .ip4 = .unspecified(0) }, io, .{ .mode = .dgram });
    defer sock.close(io);
    try sock.send(io, &to, "x");
}

test "panic sweep: the longest latency, jitter, reorder and armed delay" {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 1, .net = .{ .loopback_latency_ns = top } });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    const c = try sim.addHost(.{});
    const slow: netmod.LinkConfig = .{ .latency_ns = top, .jitter_ns = top, .reorder_permille = 1000, .reorder_ns = top, .dup_permille = 1000 };
    try sim.link(a, b, slow);
    try sim.link(b, c, slow);
    sim.net.armDelay(a.id, b.id, top);
    sim.net.armDelay(a.id, b.id, top);
    var far: usize = 0;
    var self: usize = 0;
    try c.spawn(countDatagrams, .{ c.io(), 9, &far });
    try a.spawn(countDatagrams, .{ a.io(), 9, &self });
    try a.spawn(sendOne, .{ a.io(), addr4(c, 9) });
    try a.spawn(sendOne, .{ a.io(), addr4(a, 9) });
    try testing.expectEqual(sched.Outcome.time_limit, sim.runFor(ns_per_s).outcome);
    try testing.expectEqual(@as(usize, 0), far);
    try testing.expectEqual(@as(usize, 0), self);
    try testing.expectEqual(@as(usize, 0), a.failures);
}

const Stream = struct {
    connect_err: ?anyerror = null,
    written: usize = 0,
    write_err: ?anyerror = null,
    got: usize = 0,
};

fn serve(io: Io, port: u16, out: *Stream) !void {
    var server = try net.IpAddress.listen(&.{ .ip4 = .unspecified(port) }, io, .{});
    defer server.deinit(io);
    const s = try server.accept(io);
    defer s.close(io);
    var rbuf: [64]u8 = undefined;
    var r = s.reader(io, &rbuf);
    while (true) {
        _ = r.interface.takeByte() catch return;
        out.got += 1;
    }
}

/// Connects (after 1 ms), lets the test break the link, then writes `len` bytes.
fn client(io: Io, sim: *Sim, a: *Host, b: *Host, then: ?netmod.LinkConfig, len: usize, out: *Stream) !void {
    try io.sleep(.fromMilliseconds(1), .awake);
    const to = addr4(b, 80);
    const s = net.IpAddress.connect(&to, io, .{ .mode = .stream }) catch |e| {
        out.connect_err = e;
        return;
    };
    defer s.close(io);
    if (then) |cfg| try sim.link(a, b, cfg);
    var wbuf: [64]u8 = undefined;
    var w = s.writer(io, &wbuf);
    for (0..len) |_| {
        w.interface.writeByte('y') catch break;
        out.written += 1;
    }
    w.interface.flush() catch {
        out.write_err = w.err;
    };
}

fn streamRun(o: netmod.NetOptions, cfg: netmod.LinkConfig, then: ?netmod.LinkConfig, out: *Stream) !sched.RunResult {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 3, .net = o });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, cfg);
    try b.spawn(serve, .{ b.io(), 80, out });
    try a.spawn(client, .{ a.io(), &sim, a, b, then, 100, out });
    return sim.runFor(1000 * ns_per_s);
}

test "panic sweep: a segment size of zero still moves the bytes" {
    var out: Stream = .{};
    _ = try streamRun(.{ .tcp_mss = 0 }, .{}, null, &out);
    try testing.expectEqual(@as(usize, 100), out.got);
}

test "panic sweep: retransmission intervals of zero end at the timeouts" {
    const zero: netmod.NetOptions = .{ .tcp_rto_min_ns = 0, .tcp_rto_max_ns = 0, .tcp_syn_timeout_ns = 2 * ns_per_s, .tcp_user_timeout_ns = ns_per_s };
    var lost: Stream = .{};
    _ = try streamRun(zero, .{ .loss_permille = 1000 }, null, &lost);
    try testing.expectEqual(@as(?anyerror, error.Timeout), lost.connect_err);
    var cut: Stream = .{};
    const r = try streamRun(zero, .{}, .{ .loss_permille = 1000 }, &cut);
    try testing.expect(r.outcome != .step_limit);
    try testing.expectEqual(@as(usize, 0), cut.got);
}

test "panic sweep: a connection that never gives up on a dead link still ends" {
    var out: Stream = .{};
    _ = try streamRun(.{ .tcp_user_timeout_ns = top, .tcp_rto_min_ns = 1, .tcp_rto_max_ns = 1 }, .{}, .{ .loss_permille = 1000 }, &out);
    try testing.expectEqual(@as(usize, 0), out.got);
}

test "panic sweep: the longest timeouts and retransmission intervals" {
    const long: netmod.NetOptions = .{ .tcp_rto_min_ns = top, .tcp_rto_max_ns = top, .tcp_syn_timeout_ns = top, .tcp_user_timeout_ns = top };
    var lost: Stream = .{};
    _ = try streamRun(long, .{ .loss_permille = 1000 }, null, &lost);
    try testing.expectEqual(@as(?anyerror, null), lost.connect_err); // still trying
    var cut: Stream = .{};
    _ = try streamRun(long, .{}, .{ .loss_permille = 1000 }, &cut);
    try testing.expectEqual(@as(usize, 0), cut.got);
    var down: Stream = .{};
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 4, .net = long });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{ .latency_ns = 5 * ns_per_ms });
    try b.spawn(serve, .{ b.io(), 80, &down });
    try a.spawn(client, .{ a.io(), &sim, a, b, null, 100, &down });
    // The link goes down with segments queued: the back-off saturates.
    try sim.scheduleFault(12 * ns_per_ms, .{ .link_down = .{ .from = a.id, .to = b.id } });
    _ = sim.runFor(1000 * ns_per_s);
    try testing.expectEqual(@as(usize, 0), down.got);
}

fn hugeOffset(io: Io, out: *?anyerror, seek: *?anyerror, stream: *?anyerror) !void {
    const f = try Io.Dir.cwd().createFile(io, "f", .{ .read = true });
    defer f.close(io);
    f.writePositionalAll(io, "abcd", top - 1) catch |e| {
        out.* = e;
    };
    try io.vtable.fileSeekTo(io.userdata, f, top - 1);
    io.vtable.fileSeekBy(io.userdata, f, 2) catch |e| {
        seek.* = e;
    };
    f.writeStreamingAll(io, "abcd") catch |e| {
        stream.* = e;
    };
}

test "panic sweep: a write past the end of the offset space, a seek past it" {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 5 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    var write_err: ?anyerror = null;
    var seek_err: ?anyerror = null;
    var stream_err: ?anyerror = null;
    try h.spawn(hugeOffset, .{ h.io(), &write_err, &seek_err, &stream_err });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 0), h.failures);
    try testing.expectEqual(@as(?anyerror, error.FileTooBig), write_err);
    try testing.expectEqual(@as(?anyerror, error.Unseekable), seek_err);
    try testing.expectEqual(@as(?anyerror, error.FileTooBig), stream_err);
}

fn stampServe(io: Io, sim: *Sim, port: u16, at: *u64) !void {
    var server = try net.IpAddress.listen(&.{ .ip4 = .unspecified(port) }, io, .{});
    defer server.deinit(io);
    const s = try server.accept(io);
    defer s.close(io);
    var rbuf: [64]u8 = undefined;
    var r = s.reader(io, &rbuf);
    _ = r.interface.takeByte() catch return;
    at.* = sim.now;
}

fn dropOne(io: Io, sim: *Sim, a: *Host, b: *Host, sent: *u64) !void {
    try io.sleep(.fromMilliseconds(1), .awake);
    const to = addr4(b, 80);
    const s = try net.IpAddress.connect(&to, io, .{ .mode = .stream });
    defer s.close(io);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    sim.net.armDrop(a.id, b.id);
    sent.* = sim.now;
    try w.interface.writeByte('y');
    try w.interface.flush();
    try io.sleep(.fromMilliseconds(100), .awake);
}

test "panic sweep: a retransmission interval of zero still takes time" {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 9, .net = .{ .tcp_rto_min_ns = 0, .tcp_rto_max_ns = 0 } });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{ .latency_ns = 2 * ns_per_ms });
    var sent: u64 = 0;
    var got: u64 = 0;
    try b.spawn(stampServe, .{ b.io(), &sim, 80, &got });
    try a.spawn(dropOne, .{ a.io(), &sim, a, b, &sent });
    _ = sim.runFor(ns_per_s);
    // one lost copy, so the replacement interval, then the link
    try testing.expectEqual(@as(u64, 3 * ns_per_ms), got - sent);
}

test "panic sweep: the longest latency is still a route" {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 10 });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{ .latency_ns = top });
    var seen: usize = 0;
    try b.spawn(countDatagrams, .{ b.io(), 9, &seen });
    try a.spawn(sendOne, .{ a.io(), addr4(b, 9) });
    _ = sim.run();
    try testing.expectEqual(@as(usize, 1), seen);
}

/// Connects just short of the end of virtual time, then writes closer to it.
fn atTheEnd(io: Io, sim: *Sim, b: *Host, written: *bool) !void {
    try io.sleep(.fromNanoseconds(top - 500 * ns_per_ms), .awake);
    const to = addr4(b, 80);
    const s = try net.IpAddress.connect(&to, io, .{ .mode = .stream });
    defer s.close(io);
    try io.sleep(.fromNanoseconds(top - sim.now - ns_per_ms), .awake);
    var wbuf: [8]u8 = undefined;
    var w = s.writer(io, &wbuf);
    try w.interface.writeByte('y');
    try w.interface.flush();
    written.* = true;
}

test "panic sweep: a handshake and a segment at the end of virtual time" {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 11 });
    defer sim.deinit();
    const a = try sim.addHost(.{});
    const b = try sim.addHost(.{});
    try sim.link(a, b, .{ .latency_ns = 5 * ns_per_ms });
    var out: Stream = .{};
    var written = false;
    try b.spawn(serve, .{ b.io(), 80, &out });
    try a.spawn(atTheEnd, .{ a.io(), &sim, b, &written });
    _ = sim.run();
    try testing.expect(written);
}

test "panic sweep: more than 256 hosts in a partition, a name longer than any DNS name" {
    var sim: Sim = undefined;
    newSim(&sim, .{ .seed = 6 });
    defer sim.deinit();
    var hosts: [300]*Host = undefined;
    for (&hosts) |*h| h.* = try sim.addHost(.{});
    try sim.link(hosts[0], hosts[299], .{});
    const id = try sim.partition(hosts[0..299]);
    var seen: usize = 0;
    try hosts[299].spawn(countDatagrams, .{ hosts[299].io(), 9, &seen });
    try hosts[0].spawn(sendOne, .{ hosts[0].io(), addr4(hosts[299], 9) });
    _ = sim.runFor(ns_per_s);
    try testing.expectEqual(@as(usize, 0), seen);
    sim.heal(id);
    try hosts[0].spawn(sendOne, .{ hosts[0].io(), addr4(hosts[299], 9) });
    _ = sim.runFor(ns_per_s);
    try testing.expectEqual(@as(usize, 1), seen);

    const long: [254]u8 = @splat('n');
    const fits = try sim.addHost(.{ .name = long[0..253] });
    const over = try sim.addHost(.{ .name = &long });
    try testing.expectEqual(@as(?*Host, fits), sim.hostByName(long[0..253]));
    try testing.expectEqual(@as(?*Host, null), sim.hostByName(&long));
    try testing.expectEqual(@as(u8, 0), over.name_len);
}

fn nothing() void {}

test "panic sweep: clock jumps add up to the limit; stacks of no size and of every byte" {
    var sim: Sim = undefined;
    sim.init(testing.allocator, .{ .seed = 7, .stack_size = 0 });
    defer sim.deinit();
    const h = try sim.addHost(.{});
    for (0..2) |_| sim.applyFault(.{ .clock_jump = .{ .host = h.id, .delta_ns = std.math.maxInt(i64) } });
    try testing.expectEqual(sim.opts.epoch_ns + std.math.maxInt(i64), h.clockNs(.real));
    try h.spawn(nothing, .{});
    try testing.expectEqual(sched.Outcome.quiescent, sim.run().outcome);

    var none: Sim = undefined;
    none.init(testing.allocator, .{ .seed = 8, .stack_size = std.math.maxInt(usize) });
    defer none.deinit();
    const g = try none.addHost(.{});
    try testing.expectError(error.OutOfMemory, g.spawn(nothing, .{}));
}
