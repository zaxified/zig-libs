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
//!  * `endpoint` — an endpoint under tainted keys of its caller for tokens and stateless resets: a reset, a
//!    Retry, the client's answer to it, the same with a spoiled token, and both kinds of token and the
//!    reset token by themselves, under the key in use and the one before.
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
const town = @import("sim/town.zig");
const endpoint_mod = @import("endpoint.zig");
const token = @import("token.zig");
const types = @import("types.zig");
const memcheck = std.valgrind.memcheck;

const Target = enum { keys, path, endpoint };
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

var own_keys: [3]token.Key = undefined;

fn endpoint() !void {
    for (&own_keys, 0..) |*k, i| std.crypto.hash.sha2.Sha256.hash(&.{ 'k', @intCast(i) }, k, .{});
    hide(std.mem.asBytes(&own_keys));
    const cid: types.Cid = .{ .len = 8, .buf = @splat('c') };
    const from: types.Address = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 99 } };
    var tag: [16]u8 = undefined;
    token.reset(&tag, &own_keys[2], cid.slice());
    wire(&tag);
    for ([_]token.Keys{ .{ .now = &own_keys[0] }, .{ .now = &own_keys[1], .before = &own_keys[0] }, .{ .now = &own_keys[1] } }, 0..) |k, i| {
        var retry: [token.retry_len]u8 = undefined;
        token.sealRetry(&retry, &own_keys[0], &@splat(3), &from, &cid, &cid, 1000);
        wire(&retry);
        const a = token.verify(&retry, k, &from, &cid, 1001);
        var new: [token.new_token_len]u8 = undefined;
        token.sealNewToken(&new, &own_keys[0], &@splat(3), &from, 1000, 0);
        wire(&new);
        const b = token.verify(&new, k, &from, &cid, 1001);
        if ((a == .retry) != (i < 2) or (b == .new_token) != (i < 2)) return error.WrongVerdict;
    }

    var fixed: std.heap.FixedBufferAllocator = .init(&memory);
    const gpa = fixed.allocator();
    const w: *real.World = try .create(gpa);
    const t = try gpa.create(town.Town);
    try t.init(gpa, w, .{ .server = .{ .connection = undefined, .server = true, .max_connections = 4, .unix_at_zero = 0, .keys = .{ .token = &own_keys[0], .token_before = &own_keys[1], .reset = &own_keys[2] } } });
    const e = t.server().e;
    var reply: [endpoint_mod.max_reply]u8 = undefined;
    var x: [1500]u8 = @splat(0x41);
    const client = t.hosts[1].address;
    var b: endpoint_mod.Batch = .{ .local = t.hosts[0].address, .remote = client, .bytes = x[0..100] };
    var o = e.receive(t.now, &b, &reply).?.reply;
    wire(reply[0..o.len]);
    _ = try t.connect(0, .{});
    const c = t.hosts[1].workers[0].e.get(t.hosts[1].workers[0].apps[0].handle).?;
    var len = c.transmit(t.now, &x, 1).?.len;
    b = .{ .local = t.hosts[0].address, .remote = client, .bytes = x[0..len] };
    o = e.retry(t.now, e.receive(t.now, &b, &reply).?.incoming, &reply).?;
    wire(reply[0..o.len]);
    c.receive(t.now, .{ .local = client, .remote = t.hosts[0].address, .bytes = reply[0..o.len] });
    len = c.transmit(t.now, &x, 1).?.len;
    var again = x;
    b = .{ .local = t.hosts[0].address, .remote = client, .bytes = x[0..len] };
    const id = e.receive(t.now, &b, &reply).?.incoming;
    if (e.incoming(id).?.validated != .retry) return error.NotValidated;
    e.ignore(id);
    const p = (try packet.parse(again[0..len], .{ .short_dcid_len = 8 })).initial;
    again[@intFromPtr(p.token.ptr) - @intFromPtr(&again) + 60] ^= 1;
    b = .{ .local = t.hosts[0].address, .remote = client, .bytes = again[0..len] };
    if (e.receive(t.now, &b, &reply).? != .reply or e.stats().bad_tokens != 1) return error.ForgeryAccepted;
    t.deinit();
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
        .endpoint => try endpoint(),
    }
}
