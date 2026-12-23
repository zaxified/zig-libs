// SPDX-License-Identifier: MIT

//! Loopback throughput and CPU cost of `udpio` in four modes, the program
//! behind the figures on the maturity card (CONVENTIONS.md §9 kind 3). The
//! other side is `rust_bench/` (quinn-udp), which prints the same line.
//!
//! THIS IS A PROGRAM, NOT A TEST. A sender thread pushes 1200-octet datagrams
//! over 127.0.0.1 to a receiver thread; each prints its thread CPU time.
//!   plain     one `sendmsg` per datagram, receive in batches
//!   sendmmsg  54 datagrams per `sendmmsg` (GSO off), receive in batches
//!   gso       54 datagrams per `sendmsg` with `UDP_SEGMENT`, receive one by one
//!   gsogro    the same, received coalesced (`UDP_GRO`)
//! Loopback drops what the receiver is too slow for, so both the sent and the
//! received volume are printed; CPU is per GB of each side's own volume.
//!
//! Run: `zig build install-bench-udpio`, then
//! `zig-out/bench/bench-udpio [mode…]` (default: all four). For the comparison,
//! `cargo build --release --manifest-path modules/udpio/tools/rust_bench/Cargo.toml`
//! and run both binaries alternately on the same pinned cores, three rounds.

const std = @import("std");
const linux = std.os.linux;
const udpio = @import("udpio");

const segment = 1200;
const per_send = 54;
const total_sends = 30_000; // 30 000 * 54 * 1200 = 1.94 GB

const Mode = enum { plain, sendmmsg, gso, gsogro };

const Receiver = struct {
    socket: udpio.Socket,
    datagrams: [64]udpio.Datagram = undefined,
    controls: [64]udpio.Batch.Control = undefined,
    buffer: [64 * 65536]u8 = undefined,
    octets: u64 = 0,
    count: u64 = 0,
    cpu_ns: u64 = 0,
    done: std.atomic.Value(bool) = .init(false),
};

fn threadCpu() u64 {
    var ts: linux.timespec = undefined;
    _ = linux.clock_gettime(.THREAD_CPUTIME_ID, &ts);
    return @as(u64, @intCast(ts.sec)) * std.time.ns_per_s + @as(u64, @intCast(ts.nsec));
}

fn receiveLoop(io: std.Io, r: *Receiver, slot: usize) !void {
    const start = threadCpu();
    const batch: udpio.Batch = .init(&r.datagrams, &r.controls, r.buffer[0 .. 64 * slot]);
    outer: while (true) {
        for (try r.socket.receive(io, batch, .none)) |*d| {
            if (d.data.len == 1) break :outer;
            var it = d.segments();
            while (it.next()) |s| {
                r.count += 1;
                r.octets += s.len;
            }
        }
    }
    r.cpu_ns = threadCpu() - start;
    r.done.store(true, .release);
}

fn run(io: std.Io, gpa: std.mem.Allocator, out: *std.Io.Writer, mode: Mode) !void {
    const loopback: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const r = try gpa.create(Receiver);
    defer gpa.destroy(r);
    r.* = .{ .socket = try udpio.Socket.bind(io, loopback, .{ .gro = mode == .gsogro, .recv_buffer = 4 << 20 }) };
    defer r.socket.close(io);
    var tx = try udpio.Socket.bind(io, loopback, .{ .gso = mode != .sendmmsg, .send_buffer = 4 << 20 });
    defer tx.close(io);
    const to = r.socket.address();
    var data: [per_send * segment]u8 = @splat(0x61);

    const thread = try std.Thread.spawn(.{}, receiveLoop, .{ io, r, @as(usize, if (mode == .gsogro) 65536 else 2048) });
    const t0 = std.Io.Clock.awake.now(io);
    const cpu0 = threadCpu();
    if (mode == .plain) {
        for (0..total_sends * per_send) |_| try tx.send(io, .{ .to = &to, .data = data[0..segment] });
    } else {
        for (0..total_sends) |_| try tx.send(io, .{ .to = &to, .data = &data, .segment_size = segment });
    }
    const send_cpu = threadCpu() - cpu0;
    const wall: u64 = @intCast(t0.durationTo(std.Io.Clock.awake.now(io)).toNanoseconds());
    while (!r.done.load(.acquire)) {
        try tx.send(io, .{ .to = &to, .data = "e" });
        try io.sleep(.fromMilliseconds(1), .awake);
    }
    thread.join();
    if ((mode == .gso or mode == .gsogro) and !tx.gso) return error.GsoWasRefused;

    const sent: f64 = @floatFromInt(@as(u64, total_sends) * per_send * segment);
    const received: f64 = @floatFromInt(r.octets);
    const secs = @as(f64, @floatFromInt(wall)) / 1e9;
    try out.print("udpio {t} sent_GB={d:.3} recv_GB={d:.3} recv_Mdgram_s={d:.3} send_cpu_s_per_GB={d:.4} recv_cpu_s_per_GB={d:.4}\n", .{
        mode,
        sent / 1e9,
        received / 1e9,
        @as(f64, @floatFromInt(r.count)) / secs / 1e6,
        @as(f64, @floatFromInt(send_cpu)) / 1e9 / (sent / 1e9),
        @as(f64, @floatFromInt(r.cpu_ns)) / 1e9 / (received / 1e9),
    });
    try out.flush();
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var buffer: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    if (args.len > 1) {
        for (args[1..]) |a| try run(io, init.gpa, &stdout.interface, std.meta.stringToEnum(Mode, a) orelse return error.UnknownMode);
    } else for (std.enums.values(Mode)) |m| try run(io, init.gpa, &stdout.interface, m);
}
