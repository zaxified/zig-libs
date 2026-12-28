// SPDX-License-Identifier: MIT

//! tlsresume.replay — ticket-age obfuscation/freshness (RFC 8446 §4.2.11.1)
//! and anti-replay (RFC 8446 §8, §8.1/§8.2).
//!
//! **`obfuscateAge`/`deobfuscateAge`/`withinFreshnessWindow` are REAL** —
//! pure `wrapping` arithmetic and a comparison, no key material and no
//! crypto judgment call, so (unlike `psk.zig`) they are implemented here
//! rather than left for the crypto-implementation pass. Byte-exact against
//! an RFC 8448 §4 vector (see tests).
//!
//! **`StrikeRegister` is REAL.** RFC 8446 §8 gives three non-exclusive
//! anti-replay strategies for accepting 0-RTT (or, per §8.2 more broadly,
//! any single-use PSK): (1) single-use tickets — track a strike register of
//! already-seen ticket identifiers/PSK binders and reject a repeat; (2)
//! client-hello recording — record enough of the full ClientHello to detect
//! an exact replay within a window; (3) freshness checks alone (§4.2.11.1)
//! as a best-effort, weaker mitigation. This module implements shape (1):
//! a bounded single-use strike register with the following fail-SAFE
//! policy (all failure modes reject resumption, which merely forces a full
//! handshake — never a false accept):
//!
//! - An identifier seen within the last `window_ms` is a replay: reject.
//! - An identifier whose record has aged past `window_ms` is treated as
//!   fresh again (its slot is reusable) — safe only while `window_ms` is at
//!   least twice the freshness window (`select.selectPsk` caps it so): a
//!   replayed ClientHello carries the ORIGINAL `obfuscated_ticket_age`, so
//!   its reported age falls ever further behind the server-measured age,
//!   and `withinFreshnessWindow` refuses it after at most twice its window.
//! - Memory is hard-bounded at `capacity` entries (RFC 8446 §8 warns that
//!   anti-replay state must not itself become a DoS vector): when full,
//!   expired entries are evicted; if none are expired, the NEW identifier
//!   is rejected (fail-closed) rather than evicting a live entry (which
//!   would re-open the replay window for that live ticket).

const std = @import("std");

/// RFC 8446 §4.2.11.1: `obfuscated_ticket_age = (age_ms + ticket_age_add)
/// mod 2^32`, computed as a client preparing `PskIdentity.obfuscated_ticket_age`.
/// `age_ms` is milliseconds since the ticket was issued; wraparound is the
/// point (RFC 8446 deliberately specifies `mod 2^32`, i.e. Zig's `+%`), not
/// an error condition.
pub fn obfuscateAge(age_ms: u32, ticket_age_add: u32) u32 {
    return age_ms +% ticket_age_add;
}

/// The server-side inverse: recovers `age_ms` from a received
/// `obfuscated_ticket_age` and the `ticket_age_add` this server itself
/// stamped into the ticket at issuance time (RFC 8446 §4.2.11.1).
pub fn deobfuscateAge(obfuscated_ticket_age: u32, ticket_age_add: u32) u32 {
    return obfuscated_ticket_age -% ticket_age_add;
}

/// RFC 8446 §4.2.11.1: the server SHOULD reject 0-RTT if the client's
/// reported age deviates from the server's own measured elapsed time by
/// more than a small window (this bounds replay-via-slow-network-retry, not
/// just clock skew — a large positive deviation means the ticket has aged
/// past what a live client's clock could produce). `window_ms` is the
/// caller's configured tolerance (e.g. a few RTTs); this function makes no
/// clock calls (`actual_age_ms` is caller-measured, per this repo's
/// no-wall-clock-inside-a-module convention — see `dtls.flight`'s
/// caller-clocked timer for the same pattern).
pub fn withinFreshnessWindow(client_reported_age_ms: u32, actual_age_ms: u32, window_ms: u32) bool {
    const diff = if (client_reported_age_ms > actual_age_ms)
        client_reported_age_ms - actual_age_ms
    else
        actual_age_ms - client_reported_age_ms;
    return diff <= window_ms;
}

pub const StrikeRegisterError = error{OutOfMemory};

/// A bounded, single-use strike register (RFC 8446 §8.1's "single-use
/// tickets" anti-replay strategy): `checkAndMark` records a ticket/PSK-binder
/// identifier the first time it is seen and rejects any repeat within
/// `window_ms`. Bounded by `capacity` so a flood of distinct identifiers
/// cannot grow this unboundedly (RFC 8446 §8 warns servers must not let
/// anti-replay state become a DoS vector itself) — see the module doc
/// comment for the full accept/reject/eviction policy and why every failure
/// mode is fail-safe (rejects resumption, never falsely accepts).
/// Memory is about `capacity` times the identifier length: the register
/// keeps its own copy of each one, so a caller marking untrusted ids bounds
/// their length (`selectPsk` marks a ticket, at most 64 KiB, and only after
/// its binder verified).
pub const StrikeRegister = struct {
    allocator: std.mem.Allocator,
    capacity: usize,
    /// How long a seen identifier stays "hot" (rejected as a replay). An
    /// entry may age out only once freshness refuses its replay: a
    /// ClientHello accepted with `|reported - elapsed| <= W` passes
    /// freshness again for up to 2W, so this must be at least twice the
    /// freshness window. `select.selectPsk` enforces it (it applies at most
    /// `select.strikeFreshnessCap(window_ms)` = half, also when given no
    /// window); a caller of `withinFreshnessWindow` on its own must keep it.
    window_ms: i64,
    /// Seen identifiers (keys are owned copies, freed on eviction/deinit)
    /// -> the `now_ms` at which each was first seen.
    seen: std.StringHashMapUnmanaged(i64) = .empty,
    /// Entries removed from `seen` since it was last rehashed.
    removed: usize = 0,

    pub fn init(allocator: std.mem.Allocator, capacity: usize, window_ms: i64) StrikeRegister {
        return .{ .allocator = allocator, .capacity = capacity, .window_ms = window_ms };
    }

    pub fn deinit(self: *StrikeRegister) void {
        var it = self.seen.keyIterator();
        while (it.next()) |key| self.allocator.free(key.*);
        self.seen.deinit(self.allocator);
        self.* = undefined;
    }

    /// Returns `true` if `ticket_id` has NOT been seen before within the
    /// freshness window (accept — and the identifier is now marked seen),
    /// `false` if this is a replay (reject) or if the register is full of
    /// still-live entries (fail-closed; the engine falls back to a full
    /// handshake). `now_ms` is the caller's clock reading, monotone
    /// non-decreasing across calls. A new identifier on a full register
    /// scans and evicts the expired entries first: O(capacity) per call
    /// while full of live ones (only verified binders reach it through
    /// `selectPsk`; size the capacity to the early-data rate per window).
    pub fn checkAndMark(self: *StrikeRegister, ticket_id: []const u8, now_ms: i64) StrikeRegisterError!bool {
        if (self.seen.getPtr(ticket_id)) |first_seen_ms| {
            if (@as(i128, now_ms) - first_seen_ms.* <= self.window_ms) return false; // replay
            // Aged out: the freshness check upstream already rejects a
            // ClientHello this old, so re-arming the slot is safe.
            first_seen_ms.* = now_ms;
            return true;
        }

        if (self.seen.count() >= self.capacity) {
            try self.evictExpired(now_ms);
            // Still full of live entries -> fail-closed: reject the NEW
            // identifier rather than evict a live one (which would re-open
            // the replay window for a ticket already accepted once).
            if (self.seen.count() >= self.capacity) return false;
        }

        const owned = try self.allocator.dupe(u8, ticket_id);
        errdefer self.allocator.free(owned);
        try self.seen.put(self.allocator, owned, now_ms);
        return true;
    }

    fn evictExpired(self: *StrikeRegister, now_ms: i64) StrikeRegisterError!void {
        // Collect-then-remove: mutating the map invalidates its iterators.
        // Bounded by `capacity`, so this scratch list is bounded too.
        var expired: std.ArrayList([]const u8) = .empty;
        defer expired.deinit(self.allocator);
        var it = self.seen.iterator();
        while (it.next()) |entry| {
            if (@as(i128, now_ms) - entry.value_ptr.* > self.window_ms) {
                try expired.append(self.allocator, entry.key_ptr.*);
            }
        }
        for (expired.items) |key| {
            const removed = self.seen.fetchRemove(key).?;
            self.allocator.free(removed.key);
        }
        // std's map leaves a tombstone where an entry was removed and never
        // rehashes by itself, so after enough turnover a miss walks the whole
        // table. Rehash in place once an eighth of the capacity was removed:
        // the sweep above already walks everything, so this adds work of the
        // same order, and only on some of the sweeps.
        self.removed += expired.items.len;
        if (self.removed > self.seen.capacity() / 8) {
            self.seen.rehash(std.hash_map.StringContext{});
            self.removed = 0;
        }
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

// RFC 8448 §4 "Resumed 0-RTT Handshake": the resumed ClientHello's
// pre_shared_key extension carries obfuscated_ticket_age = 0xfad6aacb,
// against a ticket_age_add of 0xfad6aac5 (from the §3 NewSessionTicket —
// see ticket.zig's decode test against the same trace). Fetched from
// https://www.rfc-editor.org/rfc/rfc8448 §3/§4.
const rfc8448_ticket_age_add: u32 = 0xfad6aac5;
const rfc8448_obfuscated_ticket_age: u32 = 0xfad6aacb;
// (obfuscated - ticket_age_add) mod 2^32 = 6 — RFC 8448's synthetic trace
// has essentially no elapsed time between issuance and resumption.
const rfc8448_age_ms: u32 = 6;

test "RFC 8448 §3/§4: obfuscateAge/deobfuscateAge round-trip the real vector" {
    try testing.expectEqual(rfc8448_obfuscated_ticket_age, obfuscateAge(rfc8448_age_ms, rfc8448_ticket_age_add));
    try testing.expectEqual(rfc8448_age_ms, deobfuscateAge(rfc8448_obfuscated_ticket_age, rfc8448_ticket_age_add));
}

test "obfuscateAge: wraps mod 2^32 rather than overflowing (RFC 8446 §4.2.11.1)" {
    const age: u32 = 0xFFFF_FFFF;
    const add: u32 = 2;
    try testing.expectEqual(@as(u32, 1), obfuscateAge(age, add));
    try testing.expectEqual(age, deobfuscateAge(1, add));
}

test "withinFreshnessWindow: accepts small deviation, rejects large, either direction" {
    try testing.expect(withinFreshnessWindow(1000, 1010, 50));
    try testing.expect(withinFreshnessWindow(1010, 1000, 50));
    try testing.expect(!withinFreshnessWindow(1000, 2000, 50));
    try testing.expect(withinFreshnessWindow(500, 500, 0)); // exact match, zero window
}

test "StrikeRegister: rejects a replayed identifier, accepts distinct ones" {
    var reg = StrikeRegister.init(testing.allocator, 8, 10_000);
    defer reg.deinit();

    try testing.expect(try reg.checkAndMark("ticket-a", 0)); // first sight: accept
    try testing.expect(!try reg.checkAndMark("ticket-a", 5)); // replay: reject
    try testing.expect(try reg.checkAndMark("ticket-b", 10)); // distinct: accept
    try testing.expect(!try reg.checkAndMark("ticket-b", 15)); // and single-use too
    try testing.expect(!try reg.checkAndMark("ticket-a", 9_999)); // still hot at window edge
}

test "StrikeRegister: capacity is honored — full of live entries fail-closes on new ids" {
    var reg = StrikeRegister.init(testing.allocator, 2, 10_000);
    defer reg.deinit();

    try testing.expect(try reg.checkAndMark("ticket-a", 0));
    try testing.expect(try reg.checkAndMark("ticket-b", 1));
    // Full, nothing expired: a NEW id is rejected (fail-closed), and the
    // live entries keep their replay protection.
    try testing.expect(!try reg.checkAndMark("ticket-c", 2));
    try testing.expect(!try reg.checkAndMark("ticket-a", 3));
    try testing.expectEqual(@as(usize, 2), reg.seen.count());
}

test "StrikeRegister: expired entries are evicted, memory stays bounded" {
    var reg = StrikeRegister.init(testing.allocator, 2, 1_000);
    defer reg.deinit();

    try testing.expect(try reg.checkAndMark("ticket-a", 0));
    try testing.expect(try reg.checkAndMark("ticket-b", 100));
    // Past the window: a & b are stale; the full register evicts them to
    // admit c instead of rejecting or growing.
    try testing.expect(try reg.checkAndMark("ticket-c", 2_000));
    try testing.expect(reg.seen.count() <= 2);
    // A stale id re-presented after its record aged out is accepted again
    // (safe: withinFreshnessWindow rejects such a ClientHello upstream) and
    // is single-use from its new first-seen time.
    try testing.expect(try reg.checkAndMark("ticket-a", 2_100));
    try testing.expect(!try reg.checkAndMark("ticket-a", 2_200));
    try testing.expect(reg.seen.count() <= 2);
}

// ── audit 2026-10-04: tests asked for by mutation survivors ──────────────────

test "StrikeRegister: the window is inclusive, a re-armed slot starts a new window, eviction keeps live entries" {
    // `checkAndMark` doc: a repeat "within `window_ms`" is a replay — at
    // exactly `window_ms` it still is. A slot that aged out and was accepted
    // again is live again from THAT acceptance (else its replay would pass).
    // And eviction may only drop entries `checkAndMark` itself no longer
    // treats as live (age > window): dropping one at age == window would
    // re-open its replay window.
    var reg = StrikeRegister.init(testing.allocator, 4, 10);
    defer reg.deinit();
    try testing.expect(try reg.checkAndMark("a", 0));
    try testing.expect(!(try reg.checkAndMark("a", 10)));
    try testing.expect(try reg.checkAndMark("a", 11)); // aged out: re-armed at 11
    try testing.expect(!(try reg.checkAndMark("a", 15))); // replay of the 11 acceptance

    var one = StrikeRegister.init(testing.allocator, 1, 10);
    defer one.deinit();
    try testing.expect(try one.checkAndMark("x", 0));
    try testing.expect(!(try one.checkAndMark("y", 10))); // "x" still live at age 10: full
    try testing.expect(try one.checkAndMark("y", 11)); // "x" evictable at age 11
}

test "StrikeRegister: extreme clock values compare without overflow (panic sweep 2026-10-28)" {
    var reg = StrikeRegister.init(testing.allocator, 1, 10_000);
    defer reg.deinit();
    try testing.expect(try reg.checkAndMark("a", std.math.minInt(i64)));
    try testing.expect(try reg.checkAndMark("b", std.math.maxInt(i64))); // full: "a" evicted
    try testing.expect(!try reg.checkAndMark("b", std.math.minInt(i64))); // stepped back: still hot
    try testing.expect(!try reg.checkAndMark("a", std.math.maxInt(i64) - 20_000)); // full of live "b"
}

/// Slots a lookup of an absent key walks: std's map probes linearly until a
/// slot that was never used, and a removed one does not count as that.
fn missProbes(reg: *const StrikeRegister, id: []const u8) usize {
    const cap = reg.seen.capacity();
    var i: usize = @intCast(std.hash_map.hashString(id) & (cap - 1));
    var n: usize = 0;
    while (n < cap and !reg.seen.metadata.?[i].isFree()) : (n += 1) i = (i + 1) & (cap - 1);
    return n;
}

test "StrikeRegister: a long turnover leaves a miss short to probe, and every live id still a replay" {
    // One entry expires for each new one, so the register stays at capacity
    // while its contents turn over 100 times.
    var reg = StrikeRegister.init(testing.allocator, 100, 99);
    defer reg.deinit();
    var buf: [16]u8 = undefined;
    for (0..10_000) |i| {
        const id = try std.mem.print(&buf, "id{d}", .{i});
        try testing.expect(try reg.checkAndMark(id, @intCast(i)));
    }
    for (10_000 - 100..10_000) |i| {
        const id = try std.mem.print(&buf, "id{d}", .{i});
        try testing.expect(!try reg.checkAndMark(id, 9_999));
    }
    var most: usize = 0;
    for (0..2000) |i| most = @max(most, missProbes(&reg, try std.mem.print(&buf, "absent{d}", .{i})));
    try testing.expect(most < reg.seen.capacity() / 2);
}

test "sweep: a strike register under any instant, window, identifier and failing allocation" {
    for (0..300) |seed| {
        errdefer std.debug.print("strike sweep seed {d}\n", .{seed});
        var prng: std.Random.DefaultPrng = .init(seed);
        const r = prng.random();
        var failing: testing.FailingAllocator = .init(testing.allocator, .{});
        const ends = [_]i64{ std.math.minInt(i64), -1, 0, 1, 99, std.math.maxInt(i64) };
        var reg: StrikeRegister = .init(failing.allocator(), ([_]usize{ 0, 1, 2, 64, std.math.maxInt(usize) })[r.uintLessThan(usize, 5)], ends[r.uintLessThan(usize, ends.len)]);
        defer reg.deinit();
        var buf: [300]u8 = undefined;
        for (0..500) |i| {
            if (r.uintLessThan(u8, 20) == 0) failing.fail_index = failing.alloc_index + r.uintLessThan(usize, 3);
            if (r.uintLessThan(u8, 20) == 0) failing.fail_index = std.math.maxInt(usize);
            @memset(&buf, 0);
            std.mem.writeInt(u32, buf[0..4], if (r.boolean()) r.uintLessThan(u32, 8) else @intCast(i), .little);
            const id = buf[0..([_]usize{ 0, 4, 32, 300 })[r.uintLessThan(usize, 4)]];
            const now = if (r.uintLessThan(u8, 8) == 0) ends[r.uintLessThan(usize, ends.len)] else @as(i64, @intCast(i));
            // A failed call records nothing and loses nothing.
            const before = reg.seen.count();
            _ = reg.checkAndMark(id, now) catch {
                try testing.expect(reg.seen.count() <= before);
                continue;
            };
            try testing.expect(reg.seen.count() <= reg.capacity);
        }
    }
}
