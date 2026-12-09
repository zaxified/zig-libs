// SPDX-License-Identifier: MIT

//! Heap wipes before `free`, observed (2026-11-25 delta mutants 22-24, 69, 87,
//! 105, 108). `Allocator.free` poisons a block in Debug and ReleaseSafe, so a
//! missing `secureZero` right before it is invisible there; these tests hand the
//! group a `testkit.WipeSpy` and read each block at the moment it is freed.
//! ReleaseFast/ReleaseSmall only (`optimizedOnly`).
//!
//! | test | wipe | mutants |
//! |---|---|---|
//! | `EpochTree.deinit` (3 tests) | node array / application ratchet / handshake ratchet | 22 / 23 / 24 |
//! | sent-private record | `freeSentPrivate`'s `authenticated_content` | 69 |
//! | application data | `ApplicationMessage.deinit` | 87 |
//! | epoch history | the history array when it grows / at `deinit` | 105, 108 |

const std = @import("std");
const testing = std.testing;
const mls = @import("root.zig");
const testkit = @import("testkit");

const WipeSpy = testkit.WipeSpy;
const S = mls.suite.default;
const G = mls.group.Group(S);

fn report(what: []const u8, spy: *const WipeSpy) void {
    std.debug.print("WIPESPY {s}: {d} zero frees, {d} dirty frees, {d} allocs\n", .{ what, spy.zero_frees, spy.dirty_frees, spy.allocs });
}

const Client = struct {
    sig: S.Sig.KeyPair,
    init_kp: S.Kem.KeyPair,
    enc_kp: S.Kem.KeyPair,
    kp_msg: []u8,
    kp: mls.keypackage.KeyPackage,

    fn init(arena: std.mem.Allocator, name: []const u8, seed: u8) !Client {
        const sig = try S.Sig.KeyPair.generateDeterministic(@splat(seed));
        const init_kp = S.Kem.KeyPair.generateDeterministic(@splat(seed +% 64));
        const enc_kp = S.Kem.KeyPair.generateDeterministic(@splat(seed +% 128));
        const kp = try mls.keypackage.create(S, arena, .{
            .signature_key_pair = &sig,
            .init_key = init_kp.public_key,
            .encryption_key = enc_kp.public_key,
            .credential = .{ .basic = name },
            .capabilities = .{
                .versions = &.{1},
                .cipher_suites = &.{1},
                .extensions = &.{},
                .proposals = &.{},
                .credentials = &.{1},
            },
            .lifetime = .{ .not_before = 0, .not_after = std.math.maxInt(u64) },
        });
        const msg: mls.framing.MLSMessage = .{ .key_package = kp };
        return .{ .sig = sig, .init_kp = init_kp, .enc_kp = enc_kp, .kp_msg = try msg.encodeAlloc(arena), .kp = kp };
    }

    fn create(self: *const Client, gpa: std.mem.Allocator, io: std.Io, out: *G) !void {
        try G.create(gpa, .{
            .io = io,
            .group_id = "wipespy-group",
            .key_package_msg = self.kp_msg,
            .encryption_priv = &self.enc_kp.secret_key,
        }, out);
    }

    fn join(self: *const Client, gpa: std.mem.Allocator, welcome_msg: []const u8, out: *G) !void {
        try G.fromWelcome(gpa, .{
            .welcome_msg = welcome_msg,
            .key_package_msg = self.kp_msg,
            .init_priv = &self.init_kp.secret_key,
            .encryption_priv = &self.enc_kp.secret_key,
        }, out);
    }
};

/// One tree, one leaf's ratchets derived and the application one stepped to
/// generation 3 (so its window holds skipped keys); `variant` picks what the spy
/// looks at when `deinit` frees: 0 the node array (non-zero check, by length),
/// 1 / 2 the application / handshake ratchet secret as a needle.
fn epochTreeVariant(variant: usize) !WipeSpy {
    var spy: WipeSpy = .{ .child = testing.allocator };
    if (variant == 0) spy.watch_len = 7 * @sizeOf(?[S.Nh]u8); // node_width(4) nodes
    const a = spy.allocator();
    const root_secret: [S.Nh]u8 = @splat(0x5a);
    var tree = try G.SecretTree.init(a, &root_secret, 4, 8);
    const app = try tree.ratchet(0, .application);
    const hs = try tree.ratchet(0, .handshake);
    var kn: mls.secrettree.KeyNonce(S) = undefined;
    try app.get(2, &kn);
    std.crypto.secureZero(u8, std.mem.asBytes(&kn));
    try hs.get(1, &kn);
    std.crypto.secureZero(u8, std.mem.asBytes(&kn));
    const app_secret = app.ratchet.secret;
    const hs_secret = hs.ratchet.secret;
    if (variant == 1) spy.needle = &app_secret;
    if (variant == 2) spy.needle = &hs_secret;
    tree.deinit();
    return spy;
}

fn expectEpochTreeWiped(variant: usize, name: []const u8) !void {
    try testkit.wipespy.optimizedOnly();
    const spy = try epochTreeVariant(variant);
    errdefer report(name, &spy);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
    // Something was seen: the node array (watched by length), or every block of
    // the tree for a needle.
    try testing.expect(spy.zero_frees >= 1);
}

test "WIPESPY EpochTree.deinit: the node array is wiped before it is freed (mutant 22)" {
    try expectEpochTreeWiped(0, "nodes");
}

test "WIPESPY EpochTree.deinit: a leaf's application ratchet secret is wiped before it is freed (mutant 23)" {
    try expectEpochTreeWiped(1, "application ratchet");
}

test "WIPESPY EpochTree.deinit: a leaf's handshake ratchet secret is wiped before it is freed (mutant 24)" {
    try expectEpochTreeWiped(2, "handshake ratchet");
}

test "WIPESPY sent-private record: the AuthenticatedContent a member kept is zero when freed (mutant 69)" {
    try testkit.wipespy.optimizedOnly();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const alice = try Client.init(aa, "alice", 1);
    const bob = try Client.init(aa, "bob", 2);

    var spy: WipeSpy = .{ .child = testing.allocator };
    const ga = spy.allocator();
    var a: G = undefined;
    try alice.create(ga, io, &a);
    var b: G = undefined;
    {
        const c = try a.createCommit(ga, .{ .io = io, .signature_key_pair = &alice.sig, .proposals = &.{.{ .by_value = .{ .add = bob.kp } }} });
        defer c.deinit(ga);
        try bob.join(ga, c.welcome.?, &b);
    }
    defer b.deinit();
    const prop = try a.createProposal(ga, .{
        .signature_key_pair = &alice.sig,
        .proposal = .{ .remove = 1 },
        .framing = .{ .private_message = .{ .io = io } },
    });
    ga.free(prop);
    try testing.expectEqual(@as(usize, 1), a.sent_private.items.len);
    // From here on every block that holds the record's plaintext is a leak.
    const needle = try testing.allocator.dupe(u8, a.sent_private.items[0].authenticated_content);
    defer testing.allocator.free(needle);
    spy.needle = needle;
    spy.zero_frees = 0;
    spy.dirty_frees = 0;
    a.deinit();
    errdefer report("sent-private", &spy);
    try testing.expect(spy.zero_frees > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

test "WIPESPY application data: ApplicationMessage.deinit zeroes the plaintext before it is freed (mutant 87)" {
    try testkit.wipespy.optimizedOnly();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const alice = try Client.init(aa, "alice", 1);
    const bob = try Client.init(aa, "bob", 2);
    const gpa = testing.allocator;

    var a: G = undefined;
    try alice.create(gpa, io, &a);
    defer a.deinit();
    var b: G = undefined;
    {
        const c = try a.createCommit(gpa, .{ .io = io, .signature_key_pair = &alice.sig, .proposals = &.{.{ .by_value = .{ .add = bob.kp } }} });
        defer c.deinit(gpa);
        try bob.join(gpa, c.welcome.?, &b);
    }
    defer b.deinit();

    const payload = "wipespy application payload 0123456789";
    const msg = try a.protectApplication(gpa, .{ .io = io, .signature_key_pair = &alice.sig, .data = payload });
    defer gpa.free(msg);
    var spy: WipeSpy = .{ .child = gpa, .needle = payload };
    const got = try b.unprotectApplication(spy.allocator(), msg);
    try testing.expectEqualStrings(payload, got.data);
    got.deinit(spy.allocator());
    errdefer report("application data", &spy);
    // `unprotectApplication`'s own scratch is freed through the same spy, so
    // the count is of the blocks that ever held the payload, all zero.
    try testing.expect(spy.zero_frees > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

test "WIPESPY epoch history: a grown-out history array and the final one are zero when freed (mutants 105, 108)" {
    try testkit.wipespy.optimizedOnly();
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var arena = std.heap.ArenaAllocator.init(testing.allocator);
    defer arena.deinit();
    const aa = arena.allocator();
    const alice = try Client.init(aa, "alice", 1);

    var spy: WipeSpy = .{ .child = testing.allocator };
    const ga = spy.allocator();
    var a: G = undefined;
    try alice.create(ga, io, &a);
    const first = a.resumption_history.items[0].secret; // epoch 0's resumption secret, kept for the whole session
    var first_ptr = a.resumption_history.items.ptr;
    var moved: usize = 0;
    // Empty Commits (path updates) until the history array has been replaced
    // at least twice, so the `old_history` branch runs with a real block.
    for (0..40) |_| {
        const c = try a.createCommit(ga, .{ .io = io, .signature_key_pair = &alice.sig });
        c.deinit(ga);
        if (a.resumption_history.items.ptr != first_ptr) {
            moved += 1;
            first_ptr = a.resumption_history.items.ptr;
        }
        if (moved >= 2) break;
    }
    try testing.expect(moved >= 2);
    spy.needle = &first;
    spy.zero_frees = 0;
    spy.dirty_frees = 0;
    // One more epoch: the superseded array is released if the history moved,
    // and `deinit` releases the final one.
    for (0..40) |_| {
        const before = a.resumption_history.items.ptr;
        const c = try a.createCommit(ga, .{ .io = io, .signature_key_pair = &alice.sig });
        c.deinit(ga);
        if (a.resumption_history.items.ptr != before) break;
    }
    a.deinit();
    errdefer report("epoch history", &spy);
    try testing.expect(spy.zero_frees >= 2);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}
