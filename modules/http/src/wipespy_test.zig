// SPDX-License-Identifier: MIT

//! The wipe of `tls_listener.Session.joiner` in `destroy` (2026-11-28 delta
//! audit), observed with `testkit.WipeSpy`: it only sees the bytes in an optimized
//! build, because `Allocator.free` poisons a block in Debug and ReleaseSafe, so
//! the test skips there. (The `seed` in `create` is covered by the stack burn
//! that `stackprobe_test.zig` probes.)

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const tlsserver = @import("tlsserver");
const Server = @import("Server.zig");

const WipeSpy = testkit.WipeSpy;

fn withConfig(comptime body: fn (cfg: *const tlsserver.Config, io: std.Io) anyerror!void) !void {
    if (comptime !Server.tls_enabled) return error.SkipZigTest;
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const kv = comptime tlsserver.testKeyVector("p256-pkcs8");
    var pair: tlsserver.keys.CertKeyPair = undefined;
    try tlsserver.keys.CertKeyPair.fromPem(&pair, gpa, kv.cert_pem, kv.key_pem);
    defer pair.deinit(gpa);
    const ck = pair.certifiedKey();
    const cfg: tlsserver.Config = .{ .certificate = .{ .fixed = &ck }, .random = undefined };
    try body(&cfg, threaded.io());
}

fn joinerBody(cfg: *const tlsserver.Config, io: std.Io) anyerror!void {
    var spy: WipeSpy = .{ .child = testing.allocator };
    const s = try Server.tls_listener.Session.create(spy.allocator(), io, .{ .config = cfg });
    // A handshake would fill the joiner with message bytes; fill it by hand.
    @memset(s.joiner, 0xAB);
    spy.watch_len = s.joiner.len; // the one block `destroy` wipes
    s.destroy();
    errdefer std.debug.print("WIPESPY joiner: {d} zero frees, {d} dirty frees\n", .{ spy.zero_frees, spy.dirty_frees });
    try testing.expectEqual(@as(usize, 1), spy.frees()); // no other block of this length
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

test "WIPESPY Session.destroy: the TLS message joiner is zero when it is freed" {
    try testkit.wipespy.optimizedOnly();
    try withConfig(joinerBody);
}

fn csprngBody(cfg: *const tlsserver.Config, io: std.Io) anyerror!void {
    var spy: WipeSpy = .{ .child = testing.allocator };
    const s = try Server.tls_listener.Session.create(spy.allocator(), io, .{ .config = cfg });
    // 32 octets of the CSPRNG's state: still in the freed Session block
    // unless `destroy` wiped it.
    var needle: [32]u8 = undefined;
    @memcpy(&needle, std.mem.asBytes(&s.csprng.state)[0..32]);
    spy.watch_len = @sizeOf(Server.tls_listener.Session);
    spy.needle = &needle;
    s.destroy();
    errdefer std.debug.print("WIPESPY csprng: {d} zero frees, {d} dirty frees\n", .{ spy.zero_frees, spy.dirty_frees });
    try testing.expectEqual(@as(usize, 1), spy.frees());
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

test "WIPESPY Session.destroy: the connection CSPRNG's state is gone from the freed Session" {
    try testkit.wipespy.optimizedOnly();
    try withConfig(csprngBody);
}
