// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) over the whole way of a key: `receive`, `transmit`,
//! `handleTimeout`, `notice` and `event` through a handshake, data and key updates, and `KeyRing` on
//! its own. After each call no secret and no key schedule of either end may be found below the caller.
//! ReleaseFast only; the skip is at run time, so the body is type-checked in every mode.

const std = @import("std");
const testing = std.testing;
const sp = @import("testkit").stackprobe;
const quic_crypto = @import("quic-crypto");
const keys = @import("keys.zig");
const packet = @import("packet.zig");
const burn = @import("burn.zig");
const connection = @import("connection.zig");
const real = @import("sim/real.zig");
const duo = @import("sim/duo.zig");

/// Each call is made once: it cannot be repeated on a connection.
const P = sp.Probe(.{ .window = 768 * 1024, .repeats = 1 });
const Pkeys = sp.Probe(.{ .window = 128 * 1024, .min_burn = burn.mask_burn });

const Images = struct { before: [2]quic_crypto.Keys, hs: [2]quic_crypto.Keys, write: quic_crypto.Keys, read: quic_crypto.Keys, odd: quic_crypto.PacketKey, secrets: [2][48]u8 };

// What the probed calls work on; never moved.
var c: *connection.Connection = undefined;
var now: u64 = 0;
var out: [65536]u8 = undefined;
var sent: ?connection.Transmit = null;
var dgram: []u8 = &.{};
var saved: Images = undefined;

fn callReceive() void {
    c.receive(now, .{ .local = c.path.local, .remote = c.path.remote, .bytes = dgram });
}
fn callTransmit() void {
    sent = c.transmit(now, &out, 8);
}
fn callTimeout() void {
    c.handleTimeout(now);
}
fn callEvents() void {
    while (c.notice()) |_| {}
    while (c.event()) |_| {}
}
fn callDeinit() void {
    c.deinit();
}

/// Zeros where a key is not there yet. `KeyRing` leaves those fields undefined, so they hold what was
/// in that memory before, addresses and public data among it. Taken for needles, those octets were
/// found again on the stack, in some runs and builds only (2026-12-25).
fn blank(k: *keys.KeyRing) void {
    if (!k.has(.write, .application)) {
        @memset(std.mem.asBytes(&k.write), 0);
        @memset(&k.write_secret, 0);
    }
    if (!k.has(.read, .application)) {
        @memset(std.mem.asBytes(&k.read), 0);
        @memset(std.mem.asBytes(&k.read_odd), 0);
        @memset(&k.read_secret, 0);
    }
    const b = k.before orelse return;
    for ([_]keys.Direction{ .read, .write }) |dir| {
        if (!k.has(dir, .initial)) @memset(std.mem.asBytes(&b.initial[@backingInt(dir)]), 0);
        if (!k.has(dir, .handshake)) @memset(std.mem.asBytes(&b.handshake[@backingInt(dir)]), 0);
    }
    if (!k.has(.read, .early) and !k.has(.write, .early)) @memset(std.mem.asBytes(&b.early), 0);
}

fn probe(comptime label: []const u8, comptime f: fn () void, before: ?*anyopaque) !void {
    const k = &c.keys;
    blank(k);
    saved = undefined;
    @memset(std.mem.asBytes(&saved), 0);
    if (k.before) |b| {
        saved.before = b.initial;
        saved.hs = b.handshake;
    }
    saved.write = k.write;
    saved.read = k.read;
    saved.odd = k.read_odd;
    saved.secrets = .{ k.write_secret, k.read_secret };
    // The block of the early keys is in memory that is never given back, and wiped when it goes.
    const early: []const u8 = if (before) |b| @as([*]const u8, @ptrCast(b))[0..@sizeOf(@TypeOf(k.before.?.*))] else "";
    // As they are after the call, and as they were before it. What is not there yet or wiped already is all
    // zeros, no needle: `blind_ok` keeps that from being told at each call.
    _ = P.run(label, f, .{}, &.{
        std.mem.asBytes(&saved),      early,           std.mem.asBytes(&k.write), std.mem.asBytes(&k.read),
        std.mem.asBytes(&k.read_odd), &k.write_secret, &k.read_secret,
    }, .{ .burn = false, .residue = false, .blind_ok = true }) catch |err| {
        std.debug.print("STACKPROBE {s}: {t}\n", .{ label, err });
        return err;
    };
}

test "STACKPROBE: no key and no traffic secret below the caller of a connection" {
    try sp.skipUnlessOptimized();
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const gpa = arena.allocator();
    const w: *real.World = try .create(gpa);
    const d = try gpa.create(duo.Duo);
    for ([_]bool{ false, true }) |early| {
        const setup: real.Setup = .{ .world = w, .sessions = early, .tickets = early, .early = early, .client_auth = !early };
        if (early) {
            try d.init(gpa, .{ .seed = 9, .client = setup });
            try d.connect();
            w.now_ms += 1000;
        }
        try d.init(gpa, .{ .client = setup });
        const blocks = [2]?*anyopaque{ d.client().keys.before, d.server().keys.before };
        const id = if (early) try d.client().openStream(.bidi) else null;
        if (id) |x| _ = try d.client().write(x, "early");
        for (0..70) |round| {
            for (&d.ends, 0..) |*e, side| {
                c = e.c;
                now = d.now;
                try probe("Connection.transmit", callTransmit, blocks[side]);
                if (sent) |t| {
                    var at: usize = 0;
                    while (at < t.len) : (at += t.segment_size) {
                        c = d.ends[side ^ 1].c;
                        dgram = try gpa.dupe(u8, out[at..@min(t.len, at + t.segment_size)]);
                        try probe("Connection.receive", callReceive, blocks[side ^ 1]);
                        while (c.cidRequest()) |r| if (r == .wanted) break;
                        try probe("Connection.event", callEvents, blocks[side ^ 1]);
                    }
                }
            }
            if (round == 12 or round == 40) d.client().updateKeys();
            d.now += 40 * duo.ms;
            if (round > 12) d.client().ping_owed = true;
            for (&d.ends, 0..) |*e, side| if (e.c.nextTimeout()) |t| if (t <= d.now) {
                c = e.c;
                now = d.now;
                try probe("Connection.handleTimeout", callTimeout, blocks[side]);
            };
        }
        try testing.expectEqual(connection.State.confirmed, d.client().state);
        for (&d.ends) |*e| try testing.expectEqual(@as(u64, 2), e.c.stats.key_updates);
        for (&d.ends) |*e| {
            c = e.c;
            try probe("Connection.deinit", callDeinit, null);
        }
    }
}

var ring: keys.KeyRing = undefined;
var secret: [48]u8 = undefined;
var one: [300]u8 = undefined;
var one_len: usize = 0;
var one_head: packet.Written = undefined;

fn callInstall(dir: keys.Direction, suite: quic_crypto.Suite) void {
    ring.install(dir, .application, suite, secret[0..suite.secretLength()]) catch unreachable; // the right length
}
fn callUpdate() void {
    ring.updateWrite();
}
fn callSeal() void {
    one_len = ring.seal(.application, &one, one_head, 200, 7) catch 0;
}
fn callOpen() void {
    _ = ring.open(.application, one[0..one_len], one_head.pn_offset, null) catch {};
}
fn callInitial() void {
    ring.installInitial(.client, "12345678") catch unreachable; // the block is there
}

test "STACKPROBE: a key ring leaves nothing below its burns" {
    try sp.skipUnlessOptimized();
    std.crypto.hash.sha2.Sha384.hash("quic key ring probe secret", &secret, .{});
    for ([_]quic_crypto.Suite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }) |suite| {
        ring = .init(testing.allocator, .v1);
        defer ring.deinit();
        const all = [_][]const u8{ &secret, std.mem.asBytes(&ring.write), std.mem.asBytes(&ring.read), std.mem.asBytes(&ring.read_odd), &ring.write_secret, &ring.read_secret };
        // Both before the first probe: a secret that is all zeros is no needle, and the probe says so.
        for ([_]keys.Direction{ .read, .write }) |dir| callInstall(dir, suite);
        for ([_]keys.Direction{ .read, .write }) |dir| _ = try Pkeys.run("KeyRing.install", callInstall, .{ dir, suite }, &all, .{});
        one_head = try packet.writeShort(&one, .{ .dcid = "a cid", .pn = 7, .pn_len = 2 });
        @memset(one[one_head.len..][0..200], 0);
        // In place, so each call works on what the one before left; the stack does not care.
        _ = try Pkeys.run("KeyRing.seal", callSeal, .{}, &all, .{});
        _ = try Pkeys.run("KeyRing.open", callOpen, .{}, &all, .{});
        _ = try Pkeys.run("KeyRing.updateWrite", callUpdate, .{}, &all, .{});
        try ring.installInitial(.client, "12345678");
        _ = try Pkeys.run("KeyRing.installInitial", callInitial, .{}, &.{std.mem.asBytes(&ring.before.?.initial)}, .{});
    }
}
