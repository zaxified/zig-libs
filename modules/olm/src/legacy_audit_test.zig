// SPDX-License-Identifier: MIT
//! Tests that close the delta mutation audit of the pickle importers (wave 15): the
//! validation arms of `legacy.zig` (one test per refusal, on the REAL fixtures with one
//! field edited), the imported state itself (chain order, sorted skipped keys, root key,
//! expanded signing key), and the wipes of the importers' heap buffers (a `WipeSpy`,
//! optimized builds only: `Allocator.free` poisons a block first in safe builds).
//!
//! Every expected value is the fixture's own (`testdata/{libolm,vodozemac}`), never what
//! the importer returned.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const account_mod = @import("account.zig");
const session_mod = @import("session.zig");
const legacy = @import("legacy.zig");
const pickle_env = @import("pickle_env.zig");

const a = testing.allocator;
const J = std.json;
const Allocator = std.mem.Allocator;
const Account = account_mod.Account;
const Session = session_mod.Session;

const SF = struct { json: J.Value = .null, enc: []const u8 = "", pickle: []const u8 = "", session_id: []const u8 = "" };
const AF = struct { json: J.Value = .null, enc: []const u8 = "", pickle: []const u8 = "" };
const VFx = struct {
    key: []const u8,
    accounts: struct { alice: AF, bob: AF },
    sessions: struct { alice_active_nochain: SF, bob_inactive: SF, alice_skipped: SF, bob_active_two_chains: SF, alice_inactive_two_chains: SF },
};
const LFx = struct {
    passphrase: []const u8,
    alice_account: AF,
    bob_account: AF,
    sessions: struct { alice_sent_prekeys: SF, bob_inbound_only: SF, alice_with_skipped: SF, bob_two_chains: SF, alice_two_chains: SF },
};

fn vfx() !J.Parsed(VFx) {
    return J.parseFromSlice(VFx, a, @embedFile("testdata/vodozemac/pickles/fixtures.json"), .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
}
fn lfx() !J.Parsed(LFx) {
    return J.parseFromSlice(LFx, a, @embedFile("testdata/libolm/fixtures.json"), .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
}
fn render(v: J.Value) ![]u8 {
    return J.Stringify.valueAlloc(a, v, .{});
}
fn kids(v: *J.Value, key: []const u8) *J.Value {
    return v.object.getPtr(key).?;
}
fn drop(v: *J.Value, key: []const u8) !void {
    try testing.expect(v.object.orderedRemove(key));
}
fn keyValue(ar: Allocator, k: [32]u8) !J.Value {
    var arr = J.Array.init(ar);
    for (k) |b| try arr.append(.{ .integer = b });
    return .{ .array = arr };
}
fn valueKey(v: J.Value) [32]u8 {
    var k: [32]u8 = undefined;
    for (&k, v.array.items) |*b, e| b.* = @intCast(e.integer);
    return k;
}
fn replaced(text: []const u8, from: []const u8, to: []const u8) ![]u8 {
    try testing.expect(std.mem.find(u8, text, from) != null);
    return std.mem.replaceOwned(u8, a, text, from, to);
}
fn ioOf(th: *std.Io.Threaded) std.Io {
    return th.io();
}

// ── vodozemac account JSON ──────────────────────────────────────────────

fn bobAccount(comptime edit: anytype) ![]u8 {
    var p = try vfx();
    defer p.deinit();
    try edit(&p.value.accounts.bob.json, p.arena.allocator());
    return render(p.value.accounts.bob.json);
}

fn expectAccountRefused(text: []const u8) !void {
    var acc: Account = undefined;
    try testing.expectError(error.InvalidPickle, legacy.accountFromJson(a, text, &acc));
}

fn expectAccountOk(text: []const u8) !Account {
    var acc: Account = undefined;
    try legacy.accountFromJson(a, text, &acc);
    return acc;
}

const noEdit = struct {
    fn f(_: *J.Value, _: Allocator) !void {}
}.f;

test "audit: JSON account refuses `-0` as a byte and `+0` / `-0` as an id (serde reads no sign)" {
    const t1 = try bobAccount(struct {
        fn f(r: *J.Value, _: Allocator) !void {
            kids(r, "diffie_hellman_key").array.items[0] = .{ .number_string = "-0" };
        }
    }.f);
    defer a.free(t1);
    try expectAccountRefused(t1);
    const base = try bobAccount(noEdit);
    defer a.free(base);
    const t2 = try replaced(base, "\"private_keys\":{\"0\":", "\"private_keys\":{\"+0\":");
    defer a.free(t2);
    try expectAccountRefused(t2);
    const t3 = try replaced(base, "\"private_keys\":{\"0\":", "\"private_keys\":{\"-0\":");
    defer a.free(t3);
    try expectAccountRefused(t3);
}

test "audit: JSON account: a key array of 33 bytes is refused" {
    const t = try bobAccount(struct {
        fn f(r: *J.Value, _: Allocator) !void {
            try kids(r, "diffie_hellman_key").array.append(.{ .integer = 0 });
        }
    }.f);
    defer a.free(t);
    try expectAccountRefused(t);
}

test "audit: JSON account: `key_id` is an alias of `next_key_id` (serde) and gives the same account" {
    const base = try bobAccount(noEdit);
    defer a.free(base);
    const aliased = try replaced(base, "\"next_key_id\"", "\"key_id\"");
    defer a.free(aliased);
    var x = try expectAccountOk(base);
    defer x.deinit(a);
    var y = try expectAccountOk(aliased);
    defer y.deinit(a);
    try testing.expectEqual(x.next_key_id, y.next_key_id);
    try testing.expectEqual(x.one_time_keys.items.len, y.one_time_keys.items.len);
}

test "audit: JSON account: id bounds, duplicates and unpublished keys without a secret" {
    const base = try bobAccount(noEdit); // next_key_id 5, ids 0..4, unpublished 3 and 4
    defer a.free(base);
    // next_key_id == the largest id: refused; one above it: accepted.
    const eq = try replaced(base, "\"next_key_id\":5", "\"next_key_id\":4");
    defer a.free(eq);
    try expectAccountRefused(eq);
    const eq_ok = try replaced(base, "\"next_key_id\":5", "\"next_key_id\":6");
    defer a.free(eq_ok);
    var ok = try expectAccountOk(eq_ok);
    ok.deinit(a);
    // The same id twice (different secrets).
    const dup_id = try replaced(base, ",\"1\":[", ",\"0\":[");
    defer a.free(dup_id);
    try expectAccountRefused(dup_id);
    // The same secret under two ids (equal public keys).
    const dup_pub = try bobAccount(struct {
        fn f(r: *J.Value, _: Allocator) !void {
            const priv = kids(kids(r, "one_time_keys"), "private_keys");
            kids(priv, "1").* = kids(priv, "0").*;
        }
    }.f);
    defer a.free(dup_pub);
    try expectAccountRefused(dup_pub);
    // An unpublished public key with no private key behind it.
    const orphan = try bobAccount(struct {
        fn f(r: *J.Value, ar: Allocator) !void {
            try kids(kids(r, "one_time_keys"), "public_keys").object.put(ar, "77", try keyValue(ar, @splat(1)));
        }
    }.f);
    defer a.free(orphan);
    try expectAccountRefused(orphan);
}

test "audit: JSON account: fallback ids against the next fallback id; a fallback missing a field" {
    const base = try bobAccount(noEdit); // fallback id 1, previous id 0, key_id 2
    defer a.free(base);
    const eq = try replaced(base, "\"key_id\":2", "\"key_id\":1");
    defer a.free(eq);
    try expectAccountRefused(eq);
    const ok = try replaced(base, "\"key_id\":2", "\"key_id\":3");
    defer a.free(ok);
    var acc = try expectAccountOk(ok);
    acc.deinit(a);
    const nopub = try bobAccount(struct {
        fn f(r: *J.Value, _: Allocator) !void {
            try drop(kids(kids(r, "fallback_keys"), "fallback_key"), "published");
        }
    }.f);
    defer a.free(nopub);
    try expectAccountRefused(nopub);
}

test "audit: JSON account: every structure must carry all its fields" {
    const t = try bobAccount(struct {
        fn f(r: *J.Value, _: Allocator) !void {
            try drop(kids(r, "one_time_keys"), "public_keys");
        }
    }.f);
    defer a.free(t);
    try expectAccountRefused(t);
}

test "audit: JSON account: more than eight one-time keys (the list grows), each secret intact" {
    const t = try bobAccount(struct {
        fn f(r: *J.Value, ar: Allocator) !void {
            const ot = kids(r, "one_time_keys");
            kids(ot, "next_key_id").* = .{ .integer = 100 };
            const priv = kids(ot, "private_keys");
            var i: u8 = 0;
            while (i < 9) : (i += 1) {
                var nm: [3]u8 = undefined;
                const name = try ar.dupe(u8, std.fmt.bufPrint(&nm, "{d}", .{10 + i}) catch unreachable);
                try priv.object.put(ar, name, try keyValue(ar, @splat(0xA0 + i)));
            }
        }
    }.f);
    defer a.free(t);
    var acc = try expectAccountOk(t);
    defer acc.deinit(a);
    try testing.expectEqual(@as(usize, 14), acc.one_time_keys.items.len);
    var i: u8 = 0;
    while (i < 9) : (i += 1) {
        const want: [32]u8 = @splat(0xA0 + i);
        const k = acc.one_time_keys.items[5 + i];
        try testing.expectEqual(@as(u64, 10 + i), k.id);
        try testing.expectEqualSlices(u8, &want, &k.secret);
    }
}

// ── vodozemac session JSON ──────────────────────────────────────────────

const SName = enum { alice_active_nochain, bob_inactive, alice_skipped, bob_active_two_chains, alice_inactive_two_chains };

fn snap(p: *J.Parsed(VFx), n: SName) *SF {
    return switch (n) {
        .alice_active_nochain => &p.value.sessions.alice_active_nochain,
        .bob_inactive => &p.value.sessions.bob_inactive,
        .alice_skipped => &p.value.sessions.alice_skipped,
        .bob_active_two_chains => &p.value.sessions.bob_active_two_chains,
        .alice_inactive_two_chains => &p.value.sessions.alice_inactive_two_chains,
    };
}

fn sessText(n: SName, comptime edit: anytype) ![]u8 {
    var p = try vfx();
    defer p.deinit();
    const s = snap(&p, n);
    try edit(&s.json, p.arena.allocator());
    return render(s.json);
}

fn expectSessionRefused(text: []const u8) !void {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    var s: Session = undefined;
    try testing.expectError(error.InvalidPickle, legacy.sessionFromJson(a, th.io(), text, &s));
}

fn importSession(text: []const u8) !Session {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    var s: Session = undefined;
    try legacy.sessionFromJson(a, th.io(), text, &s);
    return s;
}

fn chainsOf(j: *J.Value) *J.Array {
    return &kids(kids(j, "receiving_chains"), "inner").array;
}

test "audit: JSON session: the imported state is the fixture's (root key, chains oldest first, skipped keys ascending)" {
    var p = try vfx();
    defer p.deinit();
    // Active: the root key is the active ratchet's.
    {
        const j = &snap(&p, .alice_active_nochain).json;
        const want = valueKey(kids(kids(kids(j, "sending_ratchet"), "active_ratchet"), "root_key").*);
        const text = try render(j.*);
        defer a.free(text);
        var s = try importSession(text);
        defer s.deinit(a);
        try testing.expectEqualSlices(u8, &want, &s.ratchet.rk);
    }
    // Two chains stay in the JSON's order.
    {
        const j = &snap(&p, .alice_inactive_two_chains).json;
        const text = try render(j.*);
        defer a.free(text);
        var s = try importSession(text);
        defer s.deinit(a);
        const ch = chainsOf(j).items;
        try testing.expectEqual(ch.len, s.ratchet.chain_count);
        for (ch, 0..) |c, i| {
            try testing.expectEqualSlices(u8, &valueKey(kids(@constCast(&c), "ratchet_key").*), &s.ratchet.chains[i].dh);
            try testing.expectEqualSlices(u8, &valueKey(kids(kids(@constCast(&c), "hkdf_ratchet"), "key").*), &s.ratchet.chains[i].ck);
        }
    }
    // Skipped keys given in descending order come out ascending.
    {
        const j = &snap(&p, .alice_skipped).json;
        const inner = &kids(kids(&chainsOf(j).items[0], "skipped_message_keys"), "inner").array;
        std.mem.reverse(J.Value, inner.items);
        const text = try render(j.*);
        defer a.free(text);
        var s = try importSession(text);
        defer s.deinit(a);
        const c = &s.ratchet.chains[0];
        try testing.expectEqual(@as(u32, 3), c.nkeys);
        try testing.expectEqual(@as(u32, 1), c.keys[0].n);
        try testing.expectEqual(@as(u32, 2), c.keys[1].n);
        try testing.expectEqual(@as(u32, 3), c.keys[2].n);
    }
}

test "audit: JSON session: missing fields, a field from the other ratchet kind, missing config key are refused" {
    const Edit = struct {
        fn dropSessionKey(r: *J.Value, _: Allocator) !void {
            try drop(kids(r, "session_keys"), "one_time_key");
        }
        fn dropChains(r: *J.Value, _: Allocator) !void {
            try drop(r, "receiving_chains");
        }
        fn dropRoot(r: *J.Value, _: Allocator) !void {
            try drop(kids(kids(r, "sending_ratchet"), "active_ratchet"), "root_key");
        }
        fn dropSymIndex(r: *J.Value, _: Allocator) !void {
            try drop(kids(kids(r, "sending_ratchet"), "symmetric_key_ratchet"), "index");
        }
        fn dropSym(r: *J.Value, _: Allocator) !void {
            try drop(kids(r, "sending_ratchet"), "symmetric_key_ratchet");
        }
        fn activeWithRemote(r: *J.Value, ar: Allocator) !void {
            try kids(r, "sending_ratchet").object.put(ar, "ratchet_key", try keyValue(ar, @splat(3)));
        }
        fn dropRemoteRoot(r: *J.Value, _: Allocator) !void {
            try drop(kids(r, "sending_ratchet"), "root_key");
        }
        fn inactiveWithActive(r: *J.Value, ar: Allocator) !void {
            var o = J.ObjectMap.empty;
            try o.put(ar, "ratchet_key", try keyValue(ar, @splat(1)));
            try o.put(ar, "root_key", try keyValue(ar, @splat(2)));
            try kids(r, "sending_ratchet").object.put(ar, "active_ratchet", .{ .object = o });
        }
        fn dropHkdfIndex(r: *J.Value, _: Allocator) !void {
            try drop(kids(&chainsOf(r).items[0], "hkdf_ratchet"), "index");
        }
        fn dropSkippedKeys(r: *J.Value, _: Allocator) !void {
            try drop(&chainsOf(r).items[0], "skipped_message_keys");
        }
        fn dropChainKey(r: *J.Value, _: Allocator) !void {
            try drop(&chainsOf(r).items[0], "ratchet_key");
        }
        fn dropSkippedIndex(r: *J.Value, _: Allocator) !void {
            try drop(&kids(kids(&chainsOf(r).items[0], "skipped_message_keys"), "inner").array.items[0], "index");
        }
        fn dropVersion(r: *J.Value, ar: Allocator) !void {
            var o = J.ObjectMap.empty;
            try o.put(ar, "vXrsion", .{ .string = "V1" });
            kids(r, "config").* = .{ .object = o };
        }
    };
    const cases = .{
        .{ SName.alice_active_nochain, Edit.dropSessionKey },
        .{ SName.alice_skipped, Edit.dropChains },
        .{ SName.alice_active_nochain, Edit.dropRoot },
        .{ SName.alice_active_nochain, Edit.dropSymIndex },
        .{ SName.alice_active_nochain, Edit.dropSym },
        .{ SName.alice_active_nochain, Edit.activeWithRemote },
        .{ SName.alice_skipped, Edit.dropRemoteRoot },
        .{ SName.alice_skipped, Edit.inactiveWithActive },
        .{ SName.bob_inactive, Edit.dropHkdfIndex },
        .{ SName.alice_skipped, Edit.dropChainKey },
        .{ SName.bob_inactive, Edit.dropSkippedKeys },
        .{ SName.alice_skipped, Edit.dropSkippedIndex },
        .{ SName.alice_skipped, Edit.dropVersion },
    };
    inline for (cases) |c| {
        const t = try sessText(c[0], c[1]);
        defer a.free(t);
        try expectSessionRefused(t);
    }
}

test "audit: JSON session: counters and indices at their limits" {
    const text = struct {
        fn atMax(n: SName, comptime which: enum { ns, chain_n, key_idx, chain_n_over, ns_over, key_over }) ![]u8 {
            return switch (which) {
                .ns => sessText(n, struct {
                    fn f(r: *J.Value, _: Allocator) !void {
                        kids(kids(kids(r, "sending_ratchet"), "symmetric_key_ratchet"), "index").* = .{ .integer = std.math.maxInt(u32) };
                    }
                }.f),
                .ns_over => sessText(n, struct {
                    fn f(r: *J.Value, _: Allocator) !void {
                        kids(kids(kids(r, "sending_ratchet"), "symmetric_key_ratchet"), "index").* = .{ .number_string = "4294967296" };
                    }
                }.f),
                .chain_n => sessText(n, struct {
                    fn f(r: *J.Value, _: Allocator) !void {
                        kids(kids(&chainsOf(r).items[0], "hkdf_ratchet"), "index").* = .{ .integer = std.math.maxInt(u32) };
                    }
                }.f),
                .chain_n_over => sessText(n, struct {
                    fn f(r: *J.Value, _: Allocator) !void {
                        kids(kids(&chainsOf(r).items[0], "hkdf_ratchet"), "index").* = .{ .number_string = "4294967296" };
                    }
                }.f),
                .key_idx => sessText(n, struct {
                    fn f(r: *J.Value, _: Allocator) !void {
                        // chain index 5: a skipped key AT the chain index is not a skipped key.
                        kids(&kids(kids(&chainsOf(r).items[0], "skipped_message_keys"), "inner").array.items[0], "index").* = .{ .integer = 5 };
                    }
                }.f),
                .key_over => sessText(n, struct {
                    fn f(r: *J.Value, _: Allocator) !void {
                        kids(&kids(kids(&chainsOf(r).items[0], "skipped_message_keys"), "inner").array.items[0], "index").* = .{ .number_string = "4294967296" };
                    }
                }.f),
            };
        }
    };
    inline for (.{ .{ SName.alice_active_nochain, .ns }, .{ SName.alice_active_nochain, .ns_over }, .{ SName.alice_skipped, .chain_n }, .{ SName.bob_inactive, .chain_n_over }, .{ SName.alice_skipped, .key_idx }, .{ SName.alice_skipped, .key_over } }) |c| {
        const t = try text.atMax(c[0], c[1]);
        defer a.free(t);
        try expectSessionRefused(t);
    }
}

test "audit: JSON session: duplicate chains, duplicate skipped indices, an inactive session with no chain or a foreign remote key" {
    const Edit = struct {
        fn dupChain(r: *J.Value, _: Allocator) !void {
            const ch = chainsOf(r);
            try ch.append(ch.items[0]); // same ratchet key twice
        }
        fn dupIndex(r: *J.Value, _: Allocator) !void {
            const inner = &kids(kids(&chainsOf(r).items[0], "skipped_message_keys"), "inner").array;
            inner.items[1] = inner.items[0];
        }
        fn noChains(r: *J.Value, _: Allocator) !void {
            chainsOf(r).clearRetainingCapacity();
        }
        fn foreignRemote(r: *J.Value, ar: Allocator) !void {
            kids(kids(r, "sending_ratchet"), "ratchet_key").* = try keyValue(ar, @splat(9));
        }
    };
    inline for (.{ .{ SName.alice_skipped, Edit.dupChain }, .{ SName.alice_skipped, Edit.dupIndex }, .{ SName.bob_inactive, Edit.noChains }, .{ SName.bob_inactive, Edit.foreignRemote } }) |c| {
        const t = try sessText(c[0], c[1]);
        defer a.free(t);
        try expectSessionRefused(t);
    }
}

test "audit: JSON session: five chains and forty skipped keys are accepted, six and forty-one refused" {
    const Chains = struct {
        fn make(comptime n: usize) type {
            return struct {
                fn f(r: *J.Value, ar: Allocator) !void {
                    const ch = chainsOf(r);
                    const last = ch.items[ch.items.len - 1];
                    ch.clearRetainingCapacity();
                    for (0..n - 1) |i| {
                        var c = try cloneValue(ar, last);
                        kids(&c, "ratchet_key").array.items[0] = .{ .integer = @intCast(i + 1) };
                        try ch.append(c);
                    }
                    try ch.append(last); // the newest chain's key is the inactive session's remote key
                }
            };
        }
    };
    const t5 = try sessText(.alice_skipped, Chains.make(5).f);
    defer a.free(t5);
    var s5 = try importSession(t5);
    s5.deinit(a);
    const t6 = try sessText(.alice_skipped, Chains.make(6).f);
    defer a.free(t6);
    try expectSessionRefused(t6);

    const Keys = struct {
        fn make(comptime n: usize) type {
            return struct {
                fn f(r: *J.Value, ar: Allocator) !void {
                    const c = &chainsOf(r).items[0];
                    kids(kids(c, "hkdf_ratchet"), "index").* = .{ .integer = 1000 };
                    const inner = &kids(kids(c, "skipped_message_keys"), "inner").array;
                    const proto = inner.items[0];
                    inner.clearRetainingCapacity();
                    for (0..n) |i| {
                        var e = try cloneValue(ar, proto);
                        kids(&e, "index").* = .{ .integer = @intCast(i) };
                        try inner.append(e);
                    }
                }
            };
        }
    };
    const k40 = try sessText(.alice_skipped, Keys.make(40).f);
    defer a.free(k40);
    var s40 = try importSession(k40);
    defer s40.deinit(a);
    try testing.expectEqual(@as(u32, 40), s40.ratchet.chains[0].nkeys);
    const k41 = try sessText(.alice_skipped, Keys.make(41).f);
    defer a.free(k41);
    try expectSessionRefused(k41);
}

fn cloneValue(ar: Allocator, v: J.Value) !J.Value {
    return switch (v) {
        .object => |o| blk: {
            var n = J.ObjectMap.empty;
            var it = o.iterator();
            while (it.next()) |e| try n.put(ar, e.key_ptr.*, try cloneValue(ar, e.value_ptr.*));
            break :blk .{ .object = n };
        },
        .array => |arr| blk: {
            var n = J.Array.init(ar);
            for (arr.items) |e| try n.append(try cloneValue(ar, e));
            break :blk .{ .array = n };
        },
        else => v,
    };
}

// ── libolm account plaintext ────────────────────────────────────────────

fn libolmPlain(text: []const u8, pass: []const u8) ![]u8 {
    return pickle_env.open(a, text, pass);
}

const otk_at = 168;
const otk_len = 4 + 1 + 32 + 32;

fn fbStart(plain: []const u8) usize {
    return otk_at + std.mem.readInt(u32, plain[164..168], .big) * otk_len;
}

fn expectLibolmAccountRefused(plain: []const u8) !void {
    var acc: Account = undefined;
    try testing.expectError(error.InvalidPickle, legacy.accountFromLibolmPlain(a, plain, &acc));
}

test "audit: libolm account: ids against the stored next id, duplicates, fallback ids, wrong public keys" {
    var p = try lfx();
    defer p.deinit();
    const base = try libolmPlain(p.value.bob_account.pickle, p.value.passphrase);
    defer a.free(base);
    const n_otk = std.mem.readInt(u32, base[164..168], .big);
    try testing.expect(n_otk >= 2);
    const fb = fbStart(base);
    try testing.expectEqual(@as(u8, 2), base[fb]);
    const next_at = fb + 1 + 2 * otk_len;
    const max_id = blk: {
        var m: u32 = 0;
        for (0..n_otk) |i| m = @max(m, std.mem.readInt(u32, base[otk_at + i * otk_len ..][0..4], .big));
        break :blk m;
    };
    var plain = try a.dupe(u8, base);
    defer a.free(plain);
    // next_id == the largest id: accepted (libolm stores the last id handed out); one below: refused.
    std.mem.writeInt(u32, plain[next_at..][0..4], max_id, .big);
    var ok: Account = undefined;
    try legacy.accountFromLibolmPlain(a, plain, &ok);
    ok.deinit(a);
    std.mem.writeInt(u32, plain[next_at..][0..4], max_id - 1, .big);
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    // The same id on two entries.
    @memcpy(plain[otk_at + otk_len ..][0..4], plain[otk_at..][0..4]);
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    // The same key (public and secret) under two ids.
    @memcpy(plain[otk_at + otk_len + 5 ..][0..64], plain[otk_at + 5 ..][0..64]);
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    // The previous fallback key's id is the next fallback id (the current id + 1).
    const fb0_id = std.mem.readInt(u32, plain[fb + 1 ..][0..4], .big);
    std.mem.writeInt(u32, plain[fb + 1 + otk_len ..][0..4], fb0_id + 1, .big);
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    // Three fallback keys declared.
    plain[fb] = 3;
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    // A stored public key that is not the secret's: a one-time key, a fallback key, the Ed25519 key.
    plain[otk_at + 5] ^= 1;
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    plain[fb + 1 + 5] ^= 1;
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    plain[4] ^= 1;
    try expectLibolmAccountRefused(plain);
    @memcpy(plain, base);
    plain[100] ^= 1; // the Curve25519 public key
    try expectLibolmAccountRefused(plain);
}

test "audit: libolm account: the expanded signing key's public half is the Ed25519 key" {
    var p = try lfx();
    defer p.deinit();
    var acc: Account = undefined;
    try legacy.accountFromLibolm(a, p.value.bob_account.pickle, p.value.passphrase, &acc);
    defer acc.deinit(a);
    try testing.expect(acc.expanded != null);
    try testing.expectEqualSlices(u8, &acc.signing.public_key.bytes, acc.signing.secret_key.bytes[32..64]);
}

test "audit: Account.deinit zeroes the expanded signing key (read back where `= undefined` stores nothing)" {
    try testkit.wipespy.optimizedOnly();
    var p = try lfx();
    defer p.deinit();
    var acc: Account = undefined;
    try legacy.accountFromLibolm(a, p.value.bob_account.pickle, p.value.passphrase, &acc);
    try testing.expect(!std.mem.allEqual(u8, &acc.expanded.?.a, 0));
    const ea: *volatile [32]u8 = &acc.expanded.?.a;
    const ep: *volatile [32]u8 = &acc.expanded.?.prefix;
    acc.deinit(a);
    var za: u8 = 0;
    var zp: u8 = 0;
    for (0..32) |i| {
        za |= ea[i];
        zp |= ep[i];
    }
    try testing.expectEqual(@as(u8, 0), za);
    try testing.expectEqual(@as(u8, 0), zp);
}

// ── libolm session plaintext ────────────────────────────────────────────

const Send = [100]u8;
const Recv = [68]u8;
const Mk = [68]u8;
const Parts = struct {
    head: [133]u8,
    send: std.ArrayList(Send) = .empty,
    recv: std.ArrayList(Recv) = .empty,
    mk: std.ArrayList(Mk) = .empty,

    fn parse(plain: []const u8) !Parts {
        var s: Parts = .{ .head = plain[0..133].* };
        errdefer s.deinit();
        var p: usize = 133;
        const ns = std.mem.readInt(u32, plain[p..][0..4], .big);
        p += 4;
        for (0..ns) |_| {
            try s.send.append(a, plain[p..][0..100].*);
            p += 100;
        }
        const nr = std.mem.readInt(u32, plain[p..][0..4], .big);
        p += 4;
        for (0..nr) |_| {
            try s.recv.append(a, plain[p..][0..68].*);
            p += 68;
        }
        const nm = std.mem.readInt(u32, plain[p..][0..4], .big);
        p += 4;
        for (0..nm) |_| {
            try s.mk.append(a, plain[p..][0..68].*);
            p += 68;
        }
        try testing.expectEqual(plain.len, p);
        return s;
    }
    fn deinit(s: *Parts) void {
        s.send.deinit(a);
        s.recv.deinit(a);
        s.mk.deinit(a);
    }
    fn join(s: *const Parts) ![]u8 {
        var out: std.ArrayList(u8) = .empty;
        errdefer out.deinit(a);
        try out.appendSlice(a, &s.head);
        inline for (.{ s.send.items, s.recv.items, s.mk.items }) |items| {
            var n: [4]u8 = undefined;
            std.mem.writeInt(u32, &n, @intCast(items.len), .big);
            try out.appendSlice(a, &n);
            for (items) |*e| try out.appendSlice(a, e);
        }
        return out.toOwnedSlice(a);
    }
};

fn expectLibolmSessionRefused(s: *const Parts) !void {
    const plain = try s.join();
    defer a.free(plain);
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    var out: Session = undefined;
    try testing.expectError(error.InvalidPickle, legacy.sessionFromLibolmPlain(a, th.io(), plain, &out));
}

fn libolmSessionOk(s: *const Parts) !Session {
    const plain = try s.join();
    defer a.free(plain);
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    var out: Session = undefined;
    try legacy.sessionFromLibolmPlain(a, th.io(), plain, &out);
    return out;
}

fn sessParts(p: *J.Parsed(LFx), which: enum { sent, skipped, two }) !Parts {
    const text = switch (which) {
        .sent => p.value.sessions.alice_sent_prekeys.pickle,
        .skipped => p.value.sessions.alice_with_skipped.pickle,
        .two => p.value.sessions.bob_two_chains.pickle,
    };
    const plain = try libolmPlain(text, p.value.passphrase);
    defer a.free(plain);
    return Parts.parse(plain);
}

test "audit: libolm session: chains oldest first, skipped keys ascending, the root key" {
    var p = try lfx();
    defer p.deinit();
    var two = try sessParts(&p, .two);
    defer two.deinit();
    try testing.expect(two.recv.items.len >= 2);
    var s = try libolmSessionOk(&two);
    defer s.deinit(a);
    const nr = two.recv.items.len;
    try testing.expectEqual(nr, s.ratchet.chain_count);
    for (0..nr) |i| {
        // libolm lists newest first.
        try testing.expectEqualSlices(u8, two.recv.items[nr - 1 - i][0..32], &s.ratchet.chains[i].dh);
        try testing.expectEqualSlices(u8, two.recv.items[nr - 1 - i][32..64], &s.ratchet.chains[i].ck);
    }
    // An active session keeps its root key as stored (an inactive one derives the next from it).
    var sent = try sessParts(&p, .sent);
    defer sent.deinit();
    var act = try libolmSessionOk(&sent);
    defer act.deinit(a);
    try testing.expectEqualSlices(u8, sent.head[101..133], &act.ratchet.rk);
    // Skipped keys, stored descending, are kept ascending.
    var sk = try sessParts(&p, .skipped);
    defer sk.deinit();
    try testing.expect(sk.mk.items.len >= 2);
    std.mem.sort(Mk, sk.mk.items, {}, struct {
        fn gt(_: void, x: Mk, y: Mk) bool {
            return std.mem.readInt(u32, x[64..68], .big) > std.mem.readInt(u32, y[64..68], .big);
        }
    }.gt);
    var s2 = try libolmSessionOk(&sk);
    defer s2.deinit(a);
    var total: usize = 0;
    for (s2.ratchet.chains[0..s2.ratchet.chain_count]) |*c| {
        var prev: ?u32 = null;
        for (c.keys[0..c.nkeys]) |k| {
            if (prev) |q| try testing.expect(k.n > q);
            prev = k.n;
        }
        total += c.nkeys;
    }
    try testing.expectEqual(sk.mk.items.len, total);
}

test "audit: libolm session: structural refusals" {
    var p = try lfx();
    defer p.deinit();
    // Two sending chains.
    var sent = try sessParts(&p, .sent);
    defer sent.deinit();
    try testing.expectEqual(@as(usize, 1), sent.send.items.len);
    try sent.send.append(a, sent.send.items[0]);
    try expectLibolmSessionRefused(&sent);
    _ = sent.send.pop();
    // The sending ratchet's public key is not its secret's.
    sent.send.items[0][0] ^= 1;
    try expectLibolmSessionRefused(&sent);
    sent.send.items[0][0] ^= 1;
    // A sending counter at u32 max.
    std.mem.writeInt(u32, sent.send.items[0][96..100], std.math.maxInt(u32), .big);
    try expectLibolmSessionRefused(&sent);
    std.mem.writeInt(u32, sent.send.items[0][96..100], std.math.maxInt(u32) - 1, .big);
    var ok = try libolmSessionOk(&sent);
    ok.deinit(a);
    // received_message must be 0 or 1.
    sent.head[4] = 2;
    try expectLibolmSessionRefused(&sent);
    sent.head[4] = 1;
    // Neither a sending nor a receiving chain: nothing to answer.
    var none = try sessParts(&p, .two);
    defer none.deinit();
    none.send.clearRetainingCapacity();
    none.recv.clearRetainingCapacity();
    none.mk.clearRetainingCapacity();
    try expectLibolmSessionRefused(&none);
}

test "audit: libolm session: chain counts, counters and skipped key limits" {
    var p = try lfx();
    defer p.deinit();
    var s = try sessParts(&p, .two);
    defer s.deinit();
    const proto = s.recv.items[0];
    s.recv.clearRetainingCapacity();
    s.mk.clearRetainingCapacity();
    // Five distinct chains: accepted; six: refused.
    for (0..5) |i| {
        var c = proto;
        c[0] = @intCast(i + 1);
        try s.recv.append(a, c);
    }
    var five = try libolmSessionOk(&s);
    five.deinit(a);
    var c6 = proto;
    c6[0] = 99;
    try s.recv.append(a, c6);
    try expectLibolmSessionRefused(&s);
    _ = s.recv.pop();
    // Two chains with the same ratchet key.
    s.recv.items[1] = s.recv.items[0];
    try expectLibolmSessionRefused(&s);
    s.recv.items[1][0] ^= 0x55;
    // A chain counter at u32 max.
    std.mem.writeInt(u32, s.recv.items[0][64..68], std.math.maxInt(u32), .big);
    try expectLibolmSessionRefused(&s);
    std.mem.writeInt(u32, s.recv.items[0][64..68], 5000, .big);
    // Forty skipped keys on one chain: accepted; forty-one: refused.
    for (0..40) |i| {
        var m: Mk = undefined;
        @memcpy(m[0..32], s.recv.items[0][0..32]);
        @memset(m[32..64], @intCast(i + 1));
        std.mem.writeInt(u32, m[64..68], @intCast(i), .big);
        try s.mk.append(a, m);
    }
    var k40 = try libolmSessionOk(&s);
    var kept: u32 = 0;
    for (k40.ratchet.chains[0..k40.ratchet.chain_count]) |c| kept += c.nkeys;
    try testing.expectEqual(@as(u32, 40), kept);
    k40.deinit(a);
    var m41 = s.mk.items[0];
    std.mem.writeInt(u32, m41[64..68], 40, .big);
    try s.mk.append(a, m41);
    try expectLibolmSessionRefused(&s);
    _ = s.mk.pop();
    // A skipped key AT the chain counter, and one index twice.
    std.mem.writeInt(u32, s.mk.items[0][64..68], 5000, .big);
    try expectLibolmSessionRefused(&s);
    std.mem.writeInt(u32, s.mk.items[0][64..68], 0, .big);
    s.mk.items[1] = s.mk.items[0];
    try expectLibolmSessionRefused(&s);
}

test "audit: libolm session: a vector count is at most u16 max (65535 skipped keys of a gone chain are dropped, 65536 refused)" {
    var p = try lfx();
    defer p.deinit();
    var s = try sessParts(&p, .two);
    defer s.deinit();
    s.recv.shrinkRetainingCapacity(1);
    s.mk.clearRetainingCapacity();
    var m: Mk = undefined;
    @memset(&m, 0xEE); // a ratchet key no chain has: dropped, as vodozemac does
    try s.mk.appendNTimes(a, m, 65535);
    var ok = try libolmSessionOk(&s);
    ok.deinit(a);
    try s.mk.append(a, m);
    try expectLibolmSessionRefused(&s);
}

// ── the importers wipe what they decrypt ────────────────────────────────

fn spyImportAccountText(needle: []const u8, text: []const u8, pass: []const u8, which: enum { libolm, vodozemac }) !void {
    var spy: testkit.wipespy.WipeSpy = .{ .child = a, .needle = needle };
    var acc: Account = undefined;
    switch (which) {
        .libolm => try legacy.accountFromLibolm(spy.allocator(), text, pass, &acc),
        .vodozemac => try legacy.accountFromVodozemac(spy.allocator(), text, pass[0..32], &acc),
    }
    acc.deinit(spy.allocator());
    try testing.expect(spy.frees() > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

fn spyImportSessionText(needle: []const u8, text: []const u8, pass: []const u8, which: enum { libolm, vodozemac }) !void {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    var spy: testkit.wipespy.WipeSpy = .{ .child = a, .needle = needle };
    var s: Session = undefined;
    switch (which) {
        .libolm => try legacy.sessionFromLibolm(spy.allocator(), th.io(), text, pass, &s),
        .vodozemac => try legacy.sessionFromVodozemac(spy.allocator(), th.io(), text, pass[0..32], &s),
    }
    s.deinit(spy.allocator());
    try testing.expect(spy.frees() > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}

/// The decimal text serde writes for a key array, as it stands in the JSON plaintext.
fn jsonArrayNeedle(plain: []const u8, key: []const u8) ![]const u8 {
    const at = std.mem.find(u8, plain, key) orelse return error.NeedleNotFound;
    const from = at + key.len;
    const to = std.mem.findScalarPos(u8, plain, from, ']') orelse return error.NeedleNotFound;
    return plain[from .. to + 1];
}

test "audit: wipes: libolm account import leaves no secret in a freed block" {
    try testkit.wipespy.optimizedOnly();
    var p = try lfx();
    defer p.deinit();
    const plain = try libolmPlain(p.value.bob_account.pickle, p.value.passphrase);
    defer a.free(plain);
    const fb = fbStart(plain);
    // Identity secret, the Ed25519 expanded secret, a one-time secret, a fallback secret.
    for ([_][]const u8{ plain[132..164], plain[36..68], plain[otk_at + 37 ..][0..32], plain[fb + 1 + 37 ..][0..32] }) |needle| {
        try spyImportAccountText(needle, p.value.bob_account.pickle, p.value.passphrase, .libolm);
    }
}

test "audit: wipes: libolm session import leaves no secret in a freed block" {
    try testkit.wipespy.optimizedOnly();
    var p = try lfx();
    defer p.deinit();
    const plain = try libolmPlain(p.value.sessions.alice_with_skipped.pickle, p.value.passphrase);
    defer a.free(plain);
    for ([_][]const u8{ plain[101..133], plain[133 + 4 + 32 ..][0..32] }) |needle| {
        try spyImportSessionText(needle, p.value.sessions.alice_with_skipped.pickle, p.value.passphrase, .libolm);
    }
}

test "audit: wipes: vodozemac account and session import leave no secret in a freed block" {
    try testkit.wipespy.optimizedOnly();
    var p = try vfx();
    defer p.deinit();
    var key: [32]u8 = undefined;
    _ = try @import("b64ct").standard_no_pad.decode(&key, p.value.key);
    const aplain = try pickle_env.open(a, p.value.accounts.bob.enc, &key);
    defer a.free(aplain);
    try spyImportAccountText(try jsonArrayNeedle(aplain, "\"diffie_hellman_key\":"), p.value.accounts.bob.enc, &key, .vodozemac);
    const splain = try pickle_env.open(a, p.value.sessions.bob_active_two_chains.enc, &key);
    defer a.free(splain);
    try spyImportSessionText(try jsonArrayNeedle(splain, "\"root_key\":"), p.value.sessions.bob_active_two_chains.enc, &key, .vodozemac);
    // The decoded spec (binary) is wiped before it is freed as well.
    const root = valueKey(kids(kids(kids(&p.value.sessions.bob_active_two_chains.json, "sending_ratchet"), "active_ratchet"), "root_key").*);
    try spyImportSessionText(&root, p.value.sessions.bob_active_two_chains.enc, &key, .vodozemac);
}

test "audit: wipes: JSON account import wipes its one-time key list, also the buffer it outgrew" {
    try testkit.wipespy.optimizedOnly();
    const text = try bobAccount(struct {
        fn f(r: *J.Value, ar: Allocator) !void {
            const ot = kids(r, "one_time_keys");
            kids(ot, "next_key_id").* = .{ .integer = 100 };
            const priv = kids(ot, "private_keys");
            var i: u8 = 0;
            while (i < 9) : (i += 1) {
                var nm: [3]u8 = undefined;
                const name = try ar.dupe(u8, std.fmt.bufPrint(&nm, "{d}", .{10 + i}) catch unreachable);
                try priv.object.put(ar, name, try keyValue(ar, @splat(0xA0 + i)));
            }
        }
    }.f);
    defer a.free(text);
    // A secret that sits in the first eight slots (the buffer the ninth key outgrows).
    const needle: [32]u8 = @splat(0xA0);
    var spy: testkit.wipespy.WipeSpy = .{ .child = a, .needle = &needle };
    var acc: Account = undefined;
    try legacy.accountFromJson(spy.allocator(), text, &acc);
    acc.deinit(spy.allocator());
    try testing.expect(spy.frees() > 0);
    try testing.expectEqual(@as(usize, 0), spy.dirty_frees);
}
