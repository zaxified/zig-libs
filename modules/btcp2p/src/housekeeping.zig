// SPDX-License-Identifier: MIT
//! `ping`/`pong`, `addr`/`getaddr`, and `reject` -- connection
//! housekeeping that isn't the handshake or block/tx relay.
//!
//! Scope decisions (checked against the current wiki, not assumed --
//! see also SPEC.md):
//!
//! - **`ping`/`pong`** implemented in their *modern* (BIP31, protocol
//!   >= 60001) form only: an 8-byte `nonce` each way. The pre-BIP31
//!   `ping` (zero-length payload, no `pong` reply at all) predates every
//!   protocol version any peer on the network negotiates today; a
//!   zero-length legacy `ping` is trivially representable as an empty
//!   byte slice if a caller ever needs it, so it isn't given its own
//!   type here.
//! - **`addr`** implemented; **`addrv2`** (BIP155, the wider address
//!   format for Tor v3 / I2P / CJDNS peers) is a distinct, larger
//!   surface deliberately deferred -- see SPEC.md.
//! - **`reject`** (BIP61) implemented for completeness/legacy-peer
//!   interop, but flagged: Bitcoin Core deprecated it in v0.18.0,
//!   disabled it by default in v0.19, and removed it entirely in v0.20.0
//!   (2020, github.com/bitcoin/bitcoin PR #15437) over the fingerprinting/
//!   bandwidth concerns BIP61 itself documents. No mainline peer on the
//!   network today sends this message; a caller of this module should
//!   not expect one back.
//! - **`mempool`**, **`sendheaders`**, **`feefilter`**, **`sendcmpct`**
//!   live in `relay.zig` since 2026-09-30; `cmpctblock`/`getblocktxn`/
//!   `blocktxn` (the rest of BIP152 compact blocks),
//!   `filterload`/`filteradd`/`filterclear`/`merkleblock` (BIP37 bloom
//!   filters), and `checkorder`/`submitorder`/`reply` (IP Transactions,
//!   "deprecated... no longer used" per the wiki itself) are all out of
//!   scope -- not requested, and each is either its own protocol
//!   extension (BIP37/BIP152) or long-dead. **`alert`** is deliberately
//!   never implemented: the alert system was retired after a signature
//!   forgery in its trust model was found, and Bitcoin Core burned the
//!   signing key -- there is nothing left to verify against, and no
//!   modern peer sends or honors it.

const std = @import("std");
const Allocator = std.mem.Allocator;
const message = @import("message.zig");
const Reader = message.Reader;
const Writer = message.Writer;
const net_addr = @import("net_addr.zig");
const TimedNetAddr = net_addr.TimedNetAddr;

pub const DecodeError = message.ReadError || message.CompactSizeError;

// ── ping / pong ──────────────────────────────────────────────────────────

pub const Ping = struct { nonce: u64 };
pub const Pong = struct { nonce: u64 };

pub fn decodePing(bytes: []const u8) message.ReadError!Ping {
    var r: Reader = .{ .bytes = bytes };
    return .{ .nonce = try r.u64le() };
}

pub fn serializePing(allocator: Allocator, p: Ping) Allocator.Error![]u8 {
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putU64le(allocator, p.nonce);
    return w.toOwned(allocator);
}

pub fn decodePong(bytes: []const u8) message.ReadError!Pong {
    var r: Reader = .{ .bytes = bytes };
    return .{ .nonce = try r.u64le() };
}

pub fn serializePong(allocator: Allocator, p: Pong) Allocator.Error![]u8 {
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putU64le(allocator, p.nonce);
    return w.toOwned(allocator);
}

// ── addr / getaddr ───────────────────────────────────────────────────────

/// "Number of address entries (max: 1000)" -- the wiki's own stated cap.
pub const MAX_ADDR_ENTRIES: u64 = 1000;

pub const Addr = struct {
    entries: []TimedNetAddr,

    pub fn deinit(self: *Addr, allocator: Allocator) void {
        allocator.free(self.entries);
        self.* = .{ .entries = &.{} };
    }
};

pub fn decodeAddr(allocator: Allocator, bytes: []const u8) (DecodeError || Allocator.Error || error{TooManyItems})!Addr {
    var r: Reader = .{ .bytes = bytes };
    const count = try r.compactSize();
    if (count > MAX_ADDR_ENTRIES) return error.TooManyItems;
    const min_entry_len = 4 + 8 + 16 + 2; // time + services + ip + port = 30
    if (count > r.remaining() / min_entry_len) return error.TooManyItems;

    var entries: std.ArrayList(TimedNetAddr) = .empty;
    errdefer entries.deinit(allocator);
    var i: u64 = 0;
    while (i < count) : (i += 1) try entries.append(allocator, try TimedNetAddr.decode(&r));
    return .{ .entries = try entries.toOwnedSlice(allocator) };
}

/// Writes every entry given. A list over `MAX_ADDR_ENTRIES` serializes, and a peer refuses the message,
/// as this module's `decodeAddr` does; split a longer list before sending.
pub fn serializeAddr(allocator: Allocator, a: Addr) Allocator.Error![]u8 {
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putCompactSize(allocator, a.entries.len);
    for (a.entries) |e| try e.encode(&w, allocator);
    return w.toOwned(allocator);
}

// ── reject (BIP61 -- deprecated, see module doc comment) ────────────────

pub const RejectCode = enum(u8) {
    malformed = 0x01,
    invalid = 0x10,
    obsolete = 0x11,
    duplicate = 0x12,
    nonstandard = 0x40,
    dust = 0x41,
    insufficientfee = 0x42,
    checkpoint = 0x43,
    _, // any other byte is opaque -- do not fail-closed on an unrecognized ccode
};

pub const Reject = struct {
    /// Name of the rejected message type (`var_str`), e.g. `"tx"`.
    message: []const u8,
    ccode: RejectCode,
    /// Human-readable reason (`var_str`).
    reason: []const u8,
    /// "Optional extra data" -- typically the TXID or block hash of the
    /// rejected object when present, but the wiki gives no length prefix
    /// for it (`0+ char`): treated as "the rest of the payload".
    data: []const u8,

    pub fn deinit(_: *Reject, _: Allocator) void {}
};

pub fn decodeReject(bytes: []const u8) DecodeError!Reject {
    var r: Reader = .{ .bytes = bytes };
    const msg = try r.varBytes();
    const ccode: RejectCode = @fromBackingInt(@intCast(try r.byte()));
    const reason = try r.varBytes();
    const data = r.rest();
    return .{ .message = msg, .ccode = ccode, .reason = reason, .data = data };
}

pub fn serializeReject(allocator: Allocator, rej: Reject) Allocator.Error![]u8 {
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putVarBytes(allocator, rej.message);
    try w.putU8(allocator, @backingInt(rej.ccode));
    try w.putVarBytes(allocator, rej.reason);
    try w.putBytes(allocator, rej.data);
    return w.toOwned(allocator);
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

/// `testkit.fuzz`, for the corpora at the bottom of this file. A corpus entry
/// is not the frame: `Smith.slice` reads a little-endian `u32` length first,
/// so a raw frame would arrive minus its own first four octets.
/// `testkit/src/fuzz.zig` carries the other two hazards.
const testkit = @import("testkit");
const seed = testkit.fuzz.seed;
const seedHex = testkit.fuzz.seedHex;

test "Ping/Pong: round-trip" {
    const allocator = testing.allocator;
    const ping_bytes = try serializePing(allocator, .{ .nonce = 0x0102030405060708 });
    defer allocator.free(ping_bytes);
    try testing.expectEqualSlices(u8, &.{ 0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01 }, ping_bytes);
    const ping = try decodePing(ping_bytes);
    try testing.expectEqual(@as(u64, 0x0102030405060708), ping.nonce);

    const pong_bytes = try serializePong(allocator, .{ .nonce = 42 });
    defer allocator.free(pong_bytes);
    const pong = try decodePong(pong_bytes);
    try testing.expectEqual(@as(u64, 42), pong.nonce);
}

test "hostile: decodePing on fewer than 8 bytes fails closed" {
    try testing.expectError(error.Truncated, decodePing(&.{ 1, 2, 3 }));
}

// ── externally anchored: wiki's "Hexdump example of addr message" ───────

/// The wiki's "Hexdump example of addr message". Container-level so the fuzz
/// corpus below seeds the SAME octets this test anchors, rather than a
/// re-transcription of them.
const wiki_addr_payload = [_]u8{
    0x01, // 1 address in this message
    0xe2, 0x15, 0x10, 0x4d, // time
    0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // services
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0xff, 0xff, 0x0a, 0x00, 0x00, 0x01,
    0x20, 0x8d, // port
};

test "external: Addr decodes the wiki's own worked example byte-exact" {
    const payload = wiki_addr_payload;
    const allocator = testing.allocator;
    var addr = try decodeAddr(allocator, &payload);
    defer addr.deinit(allocator);
    try testing.expectEqual(@as(usize, 1), addr.entries.len);
    try testing.expectEqual(@as(u32, 0x4d1015e2), addr.entries[0].time);
    try testing.expectEqual(@as(u16, 8333), addr.entries[0].addr.port);

    const reser = try serializeAddr(allocator, addr);
    defer allocator.free(reser);
    try testing.expectEqualSlices(u8, &payload, reser);
}

test "hostile: Addr rejects a count over MAX_ADDR_ENTRIES" {
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putCompactSize(allocator, MAX_ADDR_ENTRIES + 1);
    try testing.expectError(error.TooManyItems, decodeAddr(allocator, w.list.items));
}

test "hostile: Addr rejects a count over MAX_ADDR_ENTRIES even with genuinely enough bytes behind it (isolates the wiki's own cap from the separate insufficient-bytes guard)" {
    // The previous test's count (MAX_ADDR_ENTRIES + 1) has NO bytes behind
    // it at all, so it can't tell whether MAX_ADDR_ENTRIES's own ceiling
    // check (line above) or the separate "not enough bytes for this many
    // entries" guard is what actually rejected it — removing the
    // MAX_ADDR_ENTRIES check entirely still passed every existing test.
    // This test supplies REAL, fully-decodable entries past the cap so
    // only the explicit ceiling can catch it.
    const allocator = testing.allocator;
    const over_cap = MAX_ADDR_ENTRIES + 1;
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putCompactSize(allocator, over_cap);
    const one_entry: TimedNetAddr = .{ .time = 0, .addr = .{ .services = 0, .ip = @splat(0), .port = 0 } };
    var i: u64 = 0;
    while (i < over_cap) : (i += 1) try one_entry.encode(&w, allocator);
    try testing.expectError(error.TooManyItems, decodeAddr(allocator, w.list.items));
}

test "Addr: exactly MAX_ADDR_ENTRIES minimal 30-octet entries decode" {
    // Mutation run 2026-10-05: the cap's edge (`>` vs `>=`) was unpinned.
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putCompactSize(allocator, MAX_ADDR_ENTRIES);
    const one_entry: TimedNetAddr = .{ .time = 0, .addr = .{ .services = 0, .ip = @splat(0), .port = 0 } };
    var i: u64 = 0;
    while (i < MAX_ADDR_ENTRIES) : (i += 1) try one_entry.encode(&w, allocator);
    var addr = try decodeAddr(allocator, w.list.items);
    defer addr.deinit(allocator);
    try testing.expectEqual(@as(usize, MAX_ADDR_ENTRIES), addr.entries.len);
}

test "hostile: Addr rejects a huge count with insufficient bytes behind it" {
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putCompactSize(allocator, 900); // under MAX_ADDR_ENTRIES, but nothing follows
    try testing.expectError(error.TooManyItems, decodeAddr(allocator, w.list.items));
}

test "Reject: round-trip, matches the wiki's documented CCodes" {
    const allocator = testing.allocator;
    const txid: [32]u8 = @splat(0xcd);
    const rej: Reject = .{ .message = "tx", .ccode = .dust, .reason = "output below dust threshold", .data = &txid };
    const bytes = try serializeReject(allocator, rej);
    defer allocator.free(bytes);

    var decoded = try decodeReject(bytes);
    defer decoded.deinit(allocator);
    try testing.expectEqualStrings("tx", decoded.message);
    try testing.expectEqual(RejectCode.dust, decoded.ccode);
    try testing.expectEqualStrings("output below dust threshold", decoded.reason);
    try testing.expectEqualSlices(u8, &(@as([32]u8, @splat(0xcd))), decoded.data);
}

test "Reject: an unrecognized ccode byte is opaque, not rejected" {
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    try w.putVarBytes(allocator, "block");
    try w.putU8(allocator, 0x99); // not one of the documented CCodes
    try w.putVarBytes(allocator, "unknown");
    var rej = try decodeReject(w.list.items);
    defer rej.deinit(allocator);
    try testing.expectEqual(@as(u8, 0x99), @backingInt(rej.ccode));
}

test "hostile: decodeAddr/decodeReject never panic on truncated buffers" {
    try testing.expectError(error.Truncated, decodeReject(&.{}));
    const allocator = testing.allocator;
    // count=1 with 0 bytes remaining: the fail-fast remaining-bytes bound
    // (not a per-field Truncated) is what actually catches this -- see
    // module doc comment.
    try testing.expectError(error.TooManyItems, decodeAddr(allocator, &.{0x01}));
}

/// One `addr` entry: the wiki payload above with its count octet removed.
const wiki_addr_entry = wiki_addr_payload[1..].*;

/// `addr` payloads, in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// Both of `decodeAddr`'s independent count guards -- the wiki's own
/// `MAX_ADDR_ENTRIES` ceiling and the remaining-bytes bound -- and the two
/// shapes that get past them.
const addr_seeds = [_][]const u8{
    seed(&wiki_addr_payload), // the wiki's single-entry addr message
    seed(&([_]u8{0x02} ++ wiki_addr_entry ++ wiki_addr_entry)), // the same entry twice
    seedHex("00"), // count 0: an empty address list is legal
    seedHex("01"), // TooManyItems: 1 entry claimed, 0 octets behind it
    seedHex("fde903"), // TooManyItems: 1001, one over MAX_ADDR_ENTRIES
    seedHex("fd8403"), // TooManyItems: 900, under the cap but with nothing behind it
    seedHex("fd"), // a CompactSize prefix with no octets behind it
};

const fz = @import("fuzz_test.zig");
const AddrMark = fz.Marker(enum { ok, refused });

test "fuzz: decodeAddr never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzAddrSmith, .{ .corpus = &addr_seeds });
}

test "fuzz driver: BTCP2P_FUZZ (addr)" {
    try fz.fuzz_driver.run(fuzzAddr, .{ .prefix = "BTCP2P_FUZZ", .name = "btcp-addr" });
}

test "fuzz harness: addr, 500 seeds, reaches every outcome" {
    try AddrMark.reach(fuzzAddr, "btcp-addr", 500);
}

fn fuzzAddrSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzAddr(std.testing.Smith, smith, testing.allocator);
}

fn fuzzAddr(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const entries: []const []const u8 = &addr_seeds;
    const allocator = gpa;
    var buf: [512]u8 = undefined;
    // ⚠ One `src.slice` call, never `src.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and `decodeAddr` saw `buf[0..0]` every
    // single time, with the seed sitting unread in `buf`.
    const len: usize = fz.drawInput(S, src, &buf, entries);
    var a = decodeAddr(allocator, buf[0..len]) catch {
        AddrMark.mark(.refused);
        return;
    };
    AddrMark.mark(.ok);
    defer a.deinit(allocator);
}

test "corpus: every addr seed reaches the decoder, and the accepted count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. Two
    // things it holds that no other test does: a seed longer than the harness's
    // buffer reads back EMPTY (`Smith.slice` falls back to the range minimum),
    // which is silent everywhere else; and a corpus where nothing is accepted
    // is a corpus that only exercises the refusal path. Acceptance is not
    // reach, so this pins the number rather than asserting it is > 0.
    const allocator = testing.allocator;
    var nonempty: usize = 0;
    var accepted: usize = 0;
    for (addr_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (decodeAddr(allocator, buf[0..len])) |a| {
            accepted += 1;
            var addr = a;
            addr.deinit(allocator);
        } else |_| {}
    }
    try testing.expectEqual(addr_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 7 seeds non-empty and 0 accepted before the
    // draw was fixed, 7 of 7 non-empty and 3 accepted after.
    try testing.expectEqual(@as(usize, 3), accepted);
}

/// `reject` payloads, in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// `reject` is two `var_str`s around an opaque ccode octet with "the rest of
/// the payload" behind them, so the interesting cases are the length prefixes:
/// both empty, both populated, and each one claiming more than follows.
const reject_seeds = [_][]const u8{
    seed("\x02tx\x41\x1boutput below dust threshold" ++ (strRepeat("\xcd", 32))), // the round-trip test's reject, data = a txid
    seed("\x02tx\x41\x1boutput below dust threshold"), // the same with no trailing data
    seed("\x05block\x99\x07unknown"), // an undocumented ccode, kept opaque rather than refused
    seedHex("000000"), // both var_strs empty, ccode 0
    seedHex("00"), // Truncated: an empty message and no ccode octet
    seedHex("0000"), // Truncated: no reason var_str
    seedHex("027478"), // Truncated: message "tx", then nothing
    seedHex("fd0001"), // Truncated: a message claiming 256 octets
};

const RejectMark = fz.Marker(enum { ok, refused });

test "fuzz: decodeReject never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzRejectSmith, .{ .corpus = &reject_seeds });
}

test "fuzz driver: BTCP2P_FUZZ (reject)" {
    try fz.fuzz_driver.run(fuzzReject, .{ .prefix = "BTCP2P_FUZZ", .name = "btcp-reject" });
}

test "fuzz harness: reject, 500 seeds, reaches every outcome" {
    try RejectMark.reach(fuzzReject, "btcp-reject", 500);
}

fn fuzzRejectSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzReject(std.testing.Smith, smith, testing.allocator);
}

fn fuzzReject(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    const entries: []const []const u8 = &reject_seeds;
    var buf: [256]u8 = undefined;
    // ⚠ Same defect as `fuzzAddr` above: `len` was 0 for every seed.
    const len: usize = fz.drawInput(S, src, &buf, entries);
    _ = decodeReject(buf[0..len]) catch {
        RejectMark.mark(.refused);
        return;
    };
    RejectMark.mark(.ok);
}

test "corpus: every reject seed reaches the decoder, and the accepted count is pinned" {
    // ⭐ See `fuzzAddr`'s guard above for what this measures and why the count
    // is pinned rather than asserted positive.
    var nonempty: usize = 0;
    var accepted: usize = 0;
    for (reject_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [256]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        if (decodeReject(buf[0..len])) |_| {
            accepted += 1;
        } else |_| {}
    }
    try testing.expectEqual(reject_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 8 seeds non-empty and 0 accepted before the
    // draw was fixed, 8 of 8 non-empty and 4 accepted after.
    try testing.expectEqual(@as(usize, 4), accepted);
}

/// Comptime string repetition; replaces the `**` operator removed in Zig 0.17.
inline fn strRepeat(comptime s: []const u8, comptime n: usize) *const [s.len * n:0]u8 {
    // One @splat + @bitCast, not a loop: a comptime loop writing into an
    // array var costs O(n^2) in Sema (40 000 bytes: 8.7 s; http's test
    // binary spent ~5 min in Sema on these, 2026-10-24).
    const rep_result = comptime blk: {
        const unit: [s.len]u8 = s[0..s.len].*;
        const grid: [n][s.len]u8 = @splat(unit);
        const flat: [s.len * n]u8 = @bitCast(grid);
        break :blk (flat ++ [_:0]u8{})[0 .. s.len * n :0].*;
    };
    return &rep_result;
}

// Mutation run 2026-12-15: an addr entry is 30 octets (4 + 8 + 16 + 2). A divisor
// of 29 let a count one over what the bytes hold past the bound, to fail later
// with Truncated instead of TooManyItems.
test "hostile: Addr count one over what the remaining 59 octets can hold is TooManyItems" {
    const a = testing.allocator;
    const wire = [_]u8{2} ++ @as([59]u8, @splat(0));
    try testing.expectError(error.TooManyItems, decodeAddr(a, &wire));
}
