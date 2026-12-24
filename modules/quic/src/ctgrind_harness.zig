// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening line. Run it through
//! `../../../scripts/checks/ctgrind.sh quic`; `zig build check-ctgrind` only compiles it.
//!
//! The secrets are the 1-RTT traffic secrets and all that comes from them. Those of the handshake are
//! `tlsserver`'s and `tlsclient`'s to prove, Initial keys are no secret.
//!
//!  * `keys` — `KeyRing` for each suite: `install` from a tainted secret in both directions, `seal`,
//!    `open` of the packet, of one with a flipped tag bit, and of one under the next key, with the key
//!    updates of both ends and `tick`.
//!  * `path` — two whole connections. After a handshake without taint both 1-RTT traffic secrets are
//!    installed again, tainted, then a stream goes one way and its ACKs back, with a key update and a forged
//!    packet among them: `receive`, `transmit`, `handleTimeout`, `notice` and `event` whole.
//!
//! What a key was used on is not secret to the endpoint. `KeyRing.open` says so to memcheck for the
//! unmasked header and the payload of a packet that authenticated, or every branch of the frame
//! parser would count. The harness says so for a datagram: it is on the wire.
//!
//! The propagation witness: every packet is printed as `ctgrind_result={x}` while it is still
//! tainted; the formatter is not constant-time.

const std = @import("std");
const builtin = @import("builtin");
const quic_crypto = @import("quic-crypto");
const keys = @import("keys.zig");
const packet = @import("packet.zig");
const duo = @import("sim/duo.zig");
const real = @import("sim/real.zig");
const memcheck = std.valgrind.memcheck;

const Target = enum { keys, path };
var taint = false;

fn hide(bytes: []u8) void {
    if (taint) memcheck.makeMemUndefined(bytes);
}

fn wire(bytes: []const u8) void {
    std.debug.print("ctgrind_result={x}\n", .{bytes});
    memcheck.makeMemDefined(bytes);
}

fn oneSuite(gpa: std.mem.Allocator, suite: quic_crypto.Suite) !void {
    var secret: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash("quic ctgrind traffic secret", &secret, .{});
    hide(&secret);
    const own = secret[0..suite.secretLength()];
    var a: keys.KeyRing = .init(gpa, .v1);
    defer a.deinit();
    var b: keys.KeyRing = .init(gpa, .v1);
    defer b.deinit();
    for ([_]keys.Direction{ .read, .write }) |dir| {
        try a.install(dir, .application, suite, own);
        try b.install(dir, .application, suite, own);
    }
    var pn: u62 = 0;
    // A packet, the same spoiled, then across a key update of `a`.
    for (0..3) |i| {
        if (i == 2) a.updateWrite();
        for ([_]bool{ true, false }) |spoil| {
            var buf: [200]u8 = undefined;
            const head = try packet.writeShort(&buf, .{ .dcid = "a cid", .pn = pn, .pn_len = 2, .key_phase = a.write_phase != 0 });
            @memset(buf[head.len..][0..100], 0);
            const n = try a.seal(.application, &buf, head, 100, pn);
            wire(buf[0..n]);
            if (spoil) buf[n - 1] ^= 1;
            if (b.open(.application, buf[0..n], head.pn_offset, if (pn == 0) null else pn - 1)) |o| {
                if (spoil) return error.ForgeryAccepted;
                if (b.follow(&o, 1000) == .violation) return error.Violation;
            } else |_| if (!spoil) return error.Refused;
            pn += 1;
        }
    }
    b.tick(1000);
}

var memory: [32 << 20]u8 = undefined;

fn path() !void {
    var fixed: std.heap.FixedBufferAllocator = .init(&memory);
    const gpa = fixed.allocator();
    const w: *real.World = try .create(gpa);
    const d = try gpa.create(duo.Duo);
    try d.init(gpa, .{ .client = .{ .world = w } });
    try d.connect();
    // The same keys once more, from the same secrets, tainted: so what of a key is no secret, the
    // suite's tag, stays clear.
    for (&d.ends, [2]usize{ 1, 0 }) |*e, other| {
        const k = &e.c.keys;
        var secret = k.write_secret;
        hide(&secret);
        const own = secret[0..k.suite.secretLength()];
        try k.install(.write, .application, k.suite, own);
        try d.ends[other].c.keys.install(.read, .application, k.suite, own);
    }
    const id = try d.client().openStream(.bidi);
    var sent: usize = 0;
    var got: usize = 0;
    for (0..60) |round| {
        if (sent < 20_000) sent += try d.client().write(id, &@as([500]u8, @splat('x')));
        if (round == 20) d.client().updateKeys();
        for ([_]u1{ 0, 1 }) |from| {
            _ = try d.send(from);
            for (d.queue[from ^ 1].items, 0..) |x, i| {
                wire(x.bytes);
                if (i == 0 and round % 8 == 3) x.bytes[x.bytes.len - 1] ^= 1;
            }
            try d.deliver(from ^ 1);
        }
        d.now += 30 * duo.ms;
        for (&d.ends) |*e| {
            if (e.c.nextTimeout()) |t| if (t <= d.now) e.c.handleTimeout(d.now);
            while (e.c.notice()) |_| {}
            while (e.c.event()) |_| {}
        }
        while (try d.server().acceptStream(.bidi)) |_| {}
        const r = d.server().peek(id) catch continue;
        got += r.bytes.len;
        d.server().consume(id, r.bytes.len);
    }
    if (got < 10_000 or d.client().stats.key_updates == 0 or d.client().isOver() or d.server().isOver()) return error.NothingHappened;
    d.client().close(0, "");
    _ = try d.send(0);
    wire(d.queue[1].items[0].bytes);
    try d.deliver(1);
    d.deinit();
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse return error.UnknownTarget;
    taint = std.mem.eql(u8, it.next() orelse return error.MissingTaint, "yes");
    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});
    switch (target) {
        .keys => {
            var fixed: std.heap.FixedBufferAllocator = .init(&memory);
            for ([_]quic_crypto.Suite{ .aes_128_gcm_sha256, .aes_256_gcm_sha384, .chacha20_poly1305_sha256 }) |suite| try oneSuite(fixed.allocator(), suite);
        },
        .path => try path(),
    }
}
