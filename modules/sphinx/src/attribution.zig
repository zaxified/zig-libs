// SPDX-License-Identifier: MIT
//! BOLT#4 `option_attribution_data`: per-hop hold times and truncated HMACs that travel with a return packet
//! (`update_fail_htlc`) or with a success (`update_fulfill_htlc`), so that the origin learns how long each hop held the
//! HTLC and up to which hop the data is authentic (BOLT#4 "Returning Errors", "Successful Payments").
//!
//! Layout (BOLT#2 `attribution_data`, 920 bytes): `htlc_hold_times` (20 × u32 big endian, units of 100 ms; index 0 is the
//! node that handled the message last) followed by `truncated_hmacs` (210 × 4 bytes). The HMAC area is rows: row `j`
//! belongs to the node `j` hops downstream of the node that handled the message last and holds `20 - j` entries,
//! `hmac_j_{19-j} ... hmac_j_0` in this order; `hmac_x_y` is the HMAC node `x` added assuming that the failing (or
//! final) node is `y` hops further downstream. So entry `hmac_j_k` sits at index `19 - j - k` of row `j`; for a fixed `y`
//! all of the HMACs a node covers (`hmac_j_{y-j}`) sit at index `19 - y` of their rows.
//!
//! Each node: shifts the data (hold times one place right, every row one row down with its leftmost entry dropped; an
//! all-zero block when it received none, which is also what the failing node starts from), puts its hold time at index 0,
//! computes its 20 HMACs
//!
//!     hmac_0_y = HMAC-SHA256(um, covered ‖ hold_times[0 .. y+1] ‖ hmac_1_{y-1} ‖ hmac_2_{y-2} ‖ ... ‖ hmac_y_0)[0..4]
//!
//! (`covered` is the return packet as the node received it, before its `ammag` pass; in the success case the
//! `fulfillment_payload` as received, empty for the final node and when there is none) and XORs the whole block with the
//! ChaCha20 stream of its `ammagext` key. The origin peels one layer per hop and verifies hop `i` of an `n`-hop route
//! as `hmac_0_{n-1-i}` (see `Verifier`).
//!
//! Reference: BOLT#4 text and the test vectors of `04-onion-routing.md` (`failure_vectors.zig`'s sibling
//! `attribution_vectors.zig`); not compared against LDK or lnd.

const std = @import("std");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const timing_safe = std.crypto.timing_safe;
const keyderive = @import("keyderive.zig");
const burn = @import("burn.zig");

/// The longest route attribution can describe (BOLT#4: "the maximum supported number of hops in a route (20)").
pub const max_hops = 20;
pub const hold_time_len = 4;
pub const hmac_len = 4;
/// `20 + 19 + ... + 1`.
pub const hmac_count = 210;
const hold_area = max_hops * hold_time_len;
/// Size of `attribution_data` on the wire.
pub const len = hold_area + hmac_count * hmac_len;
pub const Data = [len]u8;

const burn_len = 8 * 1024;

fn rowStart(j: usize) usize {
    return hold_area + hmac_len * (max_hops * j - (j * j - j) / 2);
}

/// Offset of `hmac_j_k` (`j + k <= 19`).
fn slot(j: usize, k: usize) usize {
    return rowStart(j) + hmac_len * (max_hops - 1 - j - k);
}

fn applyAmmagext(data: *Data, shared_secret: *const [32]u8) void {
    var key: [32]u8 = undefined;
    keyderive.generateKey(&key, .ammagext, shared_secret);
    var stream: Data = undefined;
    keyderive.generateCipherStream(&key, &stream);
    for (data, stream) |*b, s| b.* ^= s;
    std.crypto.secureZero(u8, &key);
    std.crypto.secureZero(u8, &stream);
}

/// `hmac_0_y` of the node whose HMAC prefix state (`um` key, `covered` absorbed) is `base`.
fn mac(base: HmacSha256, data: *const Data, y: usize) [hmac_len]u8 {
    var h = base;
    h.update(data[0 .. hold_time_len * (y + 1)]);
    for (1..y + 1) |j| h.update(data[slot(j, y - j)..][0..hmac_len]);
    var full: [HmacSha256.mac_length]u8 = undefined;
    h.final(&full);
    return full[0..hmac_len].*;
}

/// The node's own step, in place: shift (or start from zeros when `present` is false), set `hold_time`, add its 20 HMACs
/// over `covered`, obfuscate. For the failing node (and for the final node of a success) call it with `present = false`.
/// `covered` is the return packet as received from downstream before this node's `ammag` pass (the failing node: the raw
/// packet it built); a success: the `fulfillment_payload` as received, empty for the final node.
pub fn update(data: *Data, present: bool, covered: []const u8, shared_secret: *const [32]u8, hold_time: u32) void {
    burn.run(burn_len, void, updateBody, .{ data, present, covered, shared_secret, hold_time });
}

/// `update(data, false, ...)`: the failing node's (or the final node's) attribution data.
pub fn initialize(data: *Data, covered: []const u8, shared_secret: *const [32]u8, hold_time: u32) void {
    update(data, false, covered, shared_secret, hold_time);
}

fn updateBody(data: *Data, present: bool, covered: []const u8, shared_secret: *const [32]u8, hold_time: u32) void {
    if (present) shiftDown(data) else @memset(data, 0);
    std.mem.writeInt(u32, data[0..4], hold_time, .big);
    var um: [32]u8 = undefined;
    keyderive.generateKey(&um, .um, shared_secret);
    var base = HmacSha256.init(&um);
    base.update(covered);
    var macs: [max_hops][hmac_len]u8 = undefined;
    for (&macs, 0..) |*m, y| m.* = mac(base, data, y);
    for (macs, 0..) |m, y| @memcpy(data[slot(0, y)..][0..hmac_len], &m);
    std.crypto.secureZero(u8, &um);
    std.crypto.secureZero(u8, std.mem.asBytes(&base));
    applyAmmagext(data, shared_secret);
}

/// Hold times one place right, every row one row down without its leftmost entry; row 0 and hold time 0 zeroed.
fn shiftDown(data: *Data) void {
    const old = data.*;
    @memcpy(data[hold_time_len..hold_area], old[0 .. hold_area - hold_time_len]);
    @memset(data[0..hold_time_len], 0);
    @memset(data[rowStart(0)..rowStart(1)], 0);
    for (0..max_hops - 1) |j| {
        const n = hmac_len * (max_hops - 1 - j);
        @memcpy(data[rowStart(j + 1)..][0..n], old[rowStart(j) + hmac_len ..][0..n]);
    }
}

/// The inverse of `shiftDown` as far as it is invertible: what the next hop's output looked like, with the entries the
/// shift dropped zeroed.
fn shiftUp(data: *Data) void {
    const old = data.*;
    @memcpy(data[0 .. hold_area - hold_time_len], old[hold_time_len..hold_area]);
    @memset(data[hold_area - hold_time_len .. hold_area], 0);
    for (0..max_hops) |j| {
        @memset(data[rowStart(j)..][0..hmac_len], 0);
        if (j + 1 < max_hops) {
            const n = hmac_len * (max_hops - 1 - j);
            @memcpy(data[rowStart(j) + hmac_len ..][0..n], old[rowStart(j + 1)..][0..n]);
        }
    }
}

/// What the origin knows after walking the hops.
pub const Report = struct {
    /// The first `verified` hops of the route (0 = the hop after the sender) have an authentic hold time: their HMACs
    /// verified, each over everything downstream of it that the data can describe. The next hop is the first one that
    /// is not covered: it dropped or altered the data, did not support `option_attribution_data` (BOLT#4: "the origin
    /// node will still have attribution data up to the first node downstream without support"), or did not receive
    /// any. When tampering is the cause, blame goes to the pair (`verified - 1`, `verified`): the origin cannot tell which
    /// of the two altered the data.
    verified: usize,
    /// Every hop of the route (at most 20) verified.
    complete: bool,
    /// Reported hold times in units of 100 ms; entries from `verified` on are zero.
    hold_times: [max_hops]u32,
};

/// The origin's walk over the hops, one `step` per hop in route order.
///
/// Position: hop `i` of a route of `n` hops (counted to 20) is checked as `hmac_0_{n-1-i}`, the HMAC it would have added if the
/// last hop were the failing (or final) node. A hop computes every position over the data it received, so this check
/// holds for a failing node earlier in the route as well, and covers the most data (all hold times and HMACs below it
/// that can exist). A position cannot be searched for: `hmac_0_0` verifies at every hop.
pub const Verifier = struct {
    data: Data,
    route_len: usize,
    hop: usize = 0,
    verified: usize = 0,
    stopped: bool = false,
    hold_times: [max_hops]u32 = @splat(0),

    /// `data` is the attribution data as received (copied); `route_len` the number of hops of the route
    /// (hops from 20 on cannot carry attribution).
    pub fn init(data: *const Data, route_len: usize) Verifier {
        return .{ .data = data.*, .route_len = route_len };
    }

    /// Hop `hop` (the next one): peel its `ammagext` layer and verify its HMAC. `covered` is the return packet after
    /// this hop's `ammag` layer was peeled (success: the `fulfillment_payload` likewise; empty for the final hop of the
    /// route). After the first failing hop, further steps do nothing.
    pub fn step(self: *Verifier, covered: []const u8, shared_secret: *const [32]u8) void {
        burn.run(burn_len, void, stepBody, .{ self, covered, shared_secret });
    }

    fn hops(self: *const Verifier) usize {
        return @min(self.route_len, max_hops);
    }

    fn stepBody(self: *Verifier, covered: []const u8, shared_secret: *const [32]u8) void {
        defer self.hop += 1;
        if (self.stopped or self.hop >= self.hops()) return;
        applyAmmagext(&self.data, shared_secret);
        var um: [32]u8 = undefined;
        keyderive.generateKey(&um, .um, shared_secret);
        var base = HmacSha256.init(&um);
        base.update(covered);
        const y = self.hops() - 1 - self.hop;
        const m = mac(base, &self.data, y);
        const ok = timing_safe.eql([hmac_len]u8, m, self.data[slot(0, y)..][0..hmac_len].*);
        std.crypto.secureZero(u8, &um);
        std.crypto.secureZero(u8, std.mem.asBytes(&base));
        if (!ok) {
            self.stopped = true;
            return;
        }
        self.hold_times[self.hop] = std.mem.readInt(u32, self.data[0..4], .big);
        self.verified += 1;
        shiftUp(&self.data);
    }

    pub fn report(self: *const Verifier) Report {
        return .{ .verified = self.verified, .complete = self.verified == self.hops(), .hold_times = self.hold_times };
    }
};

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

test "layout: row offsets cover the 210 HMACs exactly" {
    try testing.expectEqual(@as(usize, 920), len);
    try testing.expectEqual(@as(usize, 80), rowStart(0));
    try testing.expectEqual(@as(usize, 80 + 80), rowStart(1));
    try testing.expectEqual(@as(usize, len), rowStart(20));
    // hmac_0_19 is the first entry, hmac_19_0 the last
    try testing.expectEqual(@as(usize, 80), slot(0, 19));
    try testing.expectEqual(@as(usize, len - 4), slot(19, 0));
    // all entries of one `y` sit at the same index of their rows
    for (1..8) |j| try testing.expectEqual(slot(0, 7) - rowStart(0), slot(j, 7 - j) - rowStart(j));
}

test "shiftUp undoes shiftDown except for the dropped entries" {
    var d: Data = undefined;
    for (&d, 0..) |*b, i| b.* = @truncate(i *% 7 +% 1);
    const orig = d;
    shiftDown(&d);
    shiftUp(&d);
    try testing.expectEqualSlices(u8, orig[0 .. hold_area - 4], d[0 .. hold_area - 4]);
    for (0..max_hops) |j| {
        const n = hmac_len * (max_hops - 1 - j);
        // row j of the result is [zero] ++ old row j's entries 1..; the old entry 0 is not recoverable but shiftUp(shiftDown) keeps 1..
        try testing.expectEqualSlices(u8, orig[rowStart(j) + 4 ..][0..n], d[rowStart(j) + 4 ..][0..n]);
    }
}
