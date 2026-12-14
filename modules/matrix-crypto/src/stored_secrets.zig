// SPDX-License-Identifier: MIT

//! Test only: where the secrets stand in a record of the store. Used by the
//! constant-time harness, which taints them, and by the stack probe, which looks
//! for them.

const std = @import("std");
const megolm = @import("megolm");
const olm = @import("olm");
const record = @import("record.zig");
const store = @import("store.zig");
const verification = @import("verification.zig");

/// Calls `found(ctx, at, len)` for every secret in the value `v`.
pub fn each(table: store.Table, key: []const u8, v: []const u8, ctx: anytype, comptime found: fn (@TypeOf(ctx), usize, usize) void) void {
    const All = struct {
        fn places(c: @TypeOf(ctx), base: usize, in: []const u8, secret: []const u8) void {
            var from: usize = 0;
            while (std.mem.findPos(u8, in, from, secret)) |at| : (from = at + secret.len) found(c, base + at, secret.len);
            if (from == 0) @panic("the secret is not in the record");
        }
    };
    if (table == .meta and std.mem.startsWith(u8, key, "cross_signing")) {
        // Version, then three optional seeds.
        var at: usize = 1;
        for (0..3) |_| {
            const here = v[at] == 1;
            at += 1;
            if (!here) continue;
            found(ctx, at, 32);
            at += 32;
        }
        return;
    }
    if (table == .meta and std.mem.startsWith(u8, key, "backup_new")) return found(ctx, 1, v.len - 1);
    // Version, key; an empty sender is the expectation of one.
    if (table == .key_bundles) return if ((store.part(key, 1) catch unreachable).len != 0) found(ctx, 1, 32);
    if (table == .secrets) return found(ctx, 0, v.len);
    if (table == .verifications) {
        var heap: [1 << 13]u8 = undefined;
        var fixed: std.heap.FixedBufferAllocator = .init(&heap);
        const r = record.decode(verification.Record, fixed.allocator(), v) catch unreachable;
        if (r.ephemeral) |*e| All.places(ctx, 0, v, &e.secret);
        if (r.shared) |*x| All.places(ctx, 0, v, &x.prk);
        if (r.code_secret) |*x| All.places(ctx, 0, v, x);
        return;
    }
    switch (table) {
        .outbound, .inbound, .olm_sessions => {},
        else => return,
    }
    // Every record of the three starts: version, length of the pickle, pickle.
    const pickle = v[5..][0..std.mem.readInt(u32, v[1..5], .little)];
    switch (table) {
        .outbound => {
            var s: megolm.OutboundSession = undefined;
            megolm.OutboundSession.fromPickle(pickle, &s) catch unreachable;
            All.places(ctx, 5, pickle, &s.ratchet.data);
            All.places(ctx, 5, pickle, &s.signing_key.secret_key.seed());
        },
        .inbound => {
            var s: megolm.InboundGroupSession = undefined;
            megolm.InboundGroupSession.fromPickle(pickle, &s) catch unreachable;
            All.places(ctx, 5, pickle, &s.initial_ratchet.data);
            All.places(ctx, 5, pickle, &s.latest_ratchet.data);
        },
        else => {
            var heap: [1 << 14]u8 = undefined;
            var fixed: std.heap.FixedBufferAllocator = .init(&heap);
            var s: olm.Session = undefined;
            olm.Session.fromBytes(fixed.allocator(), pickle, &s) catch unreachable;
            const r = &s.ratchet;
            All.places(ctx, 5, pickle, &r.dhs.secret_key);
            All.places(ctx, 5, pickle, &r.rk);
            if (r.cks) |*c| All.places(ctx, 5, pickle, c);
            if (r.ckr) |*c| All.places(ctx, 5, pickle, c);
        },
    }
}
