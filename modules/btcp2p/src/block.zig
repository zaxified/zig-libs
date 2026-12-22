// SPDX-License-Identifier: MIT
//! `tx` and `block` -- the two payload messages that carry consensus
//! data. Both reuse `bitcointx` directly rather than reimplementing
//! transaction serialization:
//!
//! - **`tx`**'s payload IS `bitcointx`'s wire format exactly -- a `tx`
//!   message's payload is one transaction, so this module re-exports
//!   `bitcointx.deserialize`/`bitcointx.serialize` at the root (see
//!   `root.zig`) with no wrapper code at all.
//! - **`block`**'s payload is a `block_header` (this module's own type --
//!   `bitcointx` never had one, see `block_header.zig`'s doc comment)
//!   followed by a CompactSize transaction count and that many
//!   back-to-back transactions. `bitcointx.deserializePartial` was built
//!   with exactly this in mind: its own doc comment says "so a caller
//!   can decode several transactions packed back-to-back, e.g. from a
//!   `getdata`/block payload" -- `decodeBlock` below is that caller.
//!
//! ## Hostile-input handling
//!
//! `decodeBlock`'s transaction-count loop inherits its safety from
//! `bitcointx.deserializePartial` itself: each loop iteration only
//! appends a `Transaction` to the result *after* a full, successful
//! parse of one -- so a hostile huge `txn_count` can never by itself
//! force a large allocation (the loop's very first iteration fails
//! closed with `bitcointx`'s own `error.Truncated`/`error.TooManyItems`
//! once real bytes run out, exactly as `tx.zig`'s own doc comment
//! describes for a single transaction). A cheap remaining-bytes bound
//! (defense-in-depth, not the actual safety net) is still checked before
//! the loop runs, using the smallest possible legacy transaction's size
//! as the per-item floor.

const std = @import("std");
const Allocator = std.mem.Allocator;
const bitcointx = @import("bitcointx");
const message = @import("message.zig");
const Reader = message.Reader;
const Writer = message.Writer;
const block_header = @import("block_header.zig");
const BlockHeader = block_header.BlockHeader;

pub const DecodeError = message.ReadError || message.CompactSizeError || bitcointx.tx.DeserializeError || error{TooManyItems};

/// The smallest possible wire-valid transaction: 4-byte version + a
/// 1-byte vin count (minimally 1 -- `bitcointx`'s own doc comment: a
/// legacy 0-vin count is indistinguishable from the segwit marker) + one
/// minimal input (32-byte prevout hash + 4-byte index + 1-byte empty
/// scriptSig length + 4-byte sequence = 41) + a 1-byte vout count + one
/// minimal output (8-byte value + 1-byte empty scriptPubKey length = 9)
/// + a 4-byte locktime = 4+1+41+1+9+4 = 60 bytes.
const MIN_TX_LEN = 60;

pub const Block = struct {
    header: BlockHeader,
    txns: []bitcointx.Transaction,

    pub fn deinit(self: *Block, allocator: Allocator) void {
        for (self.txns) |*t| t.deinit(allocator);
        allocator.free(self.txns);
        self.* = .{ .header = self.header, .txns = &.{} };
    }
};

pub fn decodeBlock(allocator: Allocator, bytes: []const u8) DecodeError!Block {
    var r: Reader = .{ .bytes = bytes };
    const header = try BlockHeader.decode(&r);
    const count = try r.compactSize();
    if (count > r.remaining() / MIN_TX_LEN) return error.TooManyItems;

    var txns: std.ArrayList(bitcointx.Transaction) = .empty;
    errdefer {
        for (txns.items) |*t| t.deinit(allocator);
        txns.deinit(allocator);
    }
    var i: u64 = 0;
    while (i < count) : (i += 1) {
        const res = try bitcointx.deserializePartial(allocator, r.rest());
        r.pos += res.consumed;
        txns.append(allocator, res.tx) catch |e| {
            var t = res.tx;
            t.deinit(allocator);
            return e;
        };
    }
    return .{ .header = header, .txns = try txns.toOwnedSlice(allocator) };
}

/// `error.WitnessCountMismatch` when a hand-built `txns` entry declares
/// `has_witness` without one witness stack per input (`bitcointx.serialize`).
pub fn serializeBlock(allocator: Allocator, blk: Block) bitcointx.SerializeError![]u8 {
    var w: Writer = .{};
    defer w.deinit(allocator);
    try blk.header.encode(&w, allocator);
    try w.putCompactSize(allocator, blk.txns.len);
    for (blk.txns) |t| {
        const tx_bytes = try bitcointx.serialize(allocator, t);
        defer allocator.free(tx_bytes);
        try w.putBytes(allocator, tx_bytes);
    }
    return w.toOwned(allocator);
}

// ── tests ────────────────────────────────────────────────────────────────

const testing = std.testing;

/// `testkit.fuzz`, for the corpus at the bottom of this file. A corpus entry
/// is not the frame: `Smith.slice` reads a little-endian `u32` length first,
/// so a raw frame would arrive minus its own first four octets.
/// `testkit/src/fuzz.zig` carries the other two hazards.
const testkit = @import("testkit");
const seed = testkit.fuzz.seed;
const seedHex = testkit.fuzz.seedHex;

// ── externally anchored: the genesis block's full raw bytes
// (en.bitcoin.it/wiki/Genesis_block "Raw block data", fetched directly)
// -- exercises decodeBlock's header + coinbase-tx reuse of bitcointx
// end to end against a real, published block. ───────────────────────────

/// The genesis block's 285 published octets. Container-level so the fuzz
/// corpus below seeds the SAME bytes this test anchors — and because this is
/// the ONLY complete, valid `block` payload anywhere in the module: without
/// it the harness's corpus could not contain a single accepted block.
const genesis_raw = [_]u8{
    0x01, 0x00, 0x00, 0x00, // version
} ++ (@as([32]u8, @splat(0))) // prev_block
++ [_]u8{
    0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2, 0x7a, 0xc7, 0x2c, 0x3e,
    0x67, 0x76, 0x8f, 0x61, 0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32,
    0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e, 0x5e, 0x4a, // merkle_root
    0x29, 0xab, 0x5f, 0x49, // timestamp
    0xff, 0xff, 0x00, 0x1d, // bits
    0x1d, 0xac, 0x2b, 0x7c, // nonce
    0x01, // 1 transaction
    // -- coinbase transaction --
    0x01, 0x00, 0x00, 0x00, // tx version
    0x01, // 1 input
} ++ (@as([32]u8, @splat(0))) // null prevout hash
++ [_]u8{ 0xff, 0xff, 0xff, 0xff } // prevout index
++ [_]u8{0x4d} // scriptSig length = 77
++ [_]u8{
    0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04, 0x45, 0x54, 0x68, 0x65, 0x20, 0x54, 0x69, 0x6d, 0x65,
    0x73, 0x20, 0x30, 0x33, 0x2f, 0x4a, 0x61, 0x6e, 0x2f, 0x32, 0x30, 0x30, 0x39, 0x20, 0x43, 0x68,
    0x61, 0x6e, 0x63, 0x65, 0x6c, 0x6c, 0x6f, 0x72, 0x20, 0x6f, 0x6e, 0x20, 0x62, 0x72, 0x69, 0x6e,
    0x6b, 0x20, 0x6f, 0x66, 0x20, 0x73, 0x65, 0x63, 0x6f, 0x6e, 0x64, 0x20, 0x62, 0x61, 0x69, 0x6c,
    0x6f, 0x75, 0x74, 0x20, 0x66, 0x6f, 0x72, 0x20, 0x62, 0x61, 0x6e, 0x6b, 0x73,
} // scriptSig ("The Times 03/Jan/2009 Chancellor on brink of second bailout for banks")
++ [_]u8{ 0xff, 0xff, 0xff, 0xff } // sequence
++ [_]u8{0x01} // 1 output
++ [_]u8{ 0x00, 0xf2, 0x05, 0x2a, 0x01, 0x00, 0x00, 0x00 } // value = 50 BTC
++ [_]u8{0x43} // pk_script length = 67
++ [_]u8{
    0x41, 0x04, 0x67, 0x8a, 0xfd, 0xb0, 0xfe, 0x55, 0x48, 0x27, 0x19, 0x67, 0xf1, 0xa6, 0x71, 0x30,
    0xb7, 0x10, 0x5c, 0xd6, 0xa8, 0x28, 0xe0, 0x39, 0x09, 0xa6, 0x79, 0x62, 0xe0, 0xea, 0x1f, 0x61,
    0xde, 0xb6, 0x49, 0xf6, 0xbc, 0x3f, 0x4c, 0xef, 0x38, 0xc4, 0xf3, 0x55, 0x04, 0xe5, 0x1e, 0xc1,
    0x12, 0xde, 0x5c, 0x38, 0x4d, 0xf7, 0xba, 0x0b, 0x8d, 0x57, 0x8a, 0x4c, 0x70, 0x2b, 0x6b, 0xf1,
    0x1d, 0x5f, 0xac,
} // pk_script
++ [_]u8{ 0x00, 0x00, 0x00, 0x00 }; // lock_time

test "external: genesis block decodes byte-exact against the wiki's published raw hex" {
    const raw = genesis_raw;
    const allocator = testing.allocator;
    var blk = try decodeBlock(allocator, &raw);
    defer blk.deinit(allocator);

    try testing.expectEqual(@as(i32, 1), blk.header.version);
    try testing.expectEqual(@as(usize, 1), blk.txns.len);
    try testing.expectEqual(@as(i64, 50 * 100_000_000), blk.txns[0].vout[0].value);
    try testing.expect(std.mem.find(u8, blk.txns[0].vin[0].script_sig, "The Times 03/Jan/2009") != null);

    const reser = try serializeBlock(allocator, blk);
    defer allocator.free(reser);
    try testing.expectEqualSlices(u8, &raw, reser);
}

test "hostile: decodeBlock rejects a txn_count with insufficient bytes behind it (no OOM)" {
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    const header: BlockHeader = .{ .version = 1, .prev_block = @splat(0), .merkle_root = @splat(0), .timestamp = 0, .bits = 0, .nonce = 0 };
    try header.encode(&w, allocator);
    try w.putCompactSize(allocator, 0xffffffff); // hostile huge count, nothing follows
    try testing.expectError(error.TooManyItems, decodeBlock(allocator, w.list.items));
}

test "decodeBlock accepts a block whose one transaction is exactly MIN_TX_LEN octets" {
    // Mutation run 2026-10-05: raising MIN_TX_LEN by one refused this valid
    // block (count 1 > 60 / 61) and no test noticed.
    const allocator = testing.allocator;
    var w: Writer = .{};
    defer w.deinit(allocator);
    const header: BlockHeader = .{ .version = 1, .prev_block = @splat(0), .merkle_root = @splat(0), .timestamp = 0, .bits = 0, .nonce = 0 };
    try header.encode(&w, allocator);
    try w.putCompactSize(allocator, 1);
    const before = w.list.items.len;
    try w.putU32le(allocator, 1); // version
    try w.putU8(allocator, 1); // one input
    try w.putBytes(allocator, &(@as([36]u8, @splat(0)))); // prevout
    try w.putU8(allocator, 0); // empty scriptSig
    try w.putU32le(allocator, 0xffffffff); // sequence
    try w.putU8(allocator, 1); // one output
    try w.putU64le(allocator, 0); // value
    try w.putU8(allocator, 0); // empty scriptPubKey
    try w.putU32le(allocator, 0); // locktime
    try testing.expectEqual(@as(usize, MIN_TX_LEN), w.list.items.len - before);
    var blk = try decodeBlock(allocator, w.list.items);
    defer blk.deinit(allocator);
    try testing.expectEqual(@as(usize, 1), blk.txns.len);
}

test "hostile: decodeBlock on a truncated header fails closed" {
    const allocator = testing.allocator;
    try testing.expectError(error.Truncated, decodeBlock(allocator, &@as([40]u8, @splat(0))));
}

/// `block` payloads, in the format `Smith.slice` reads (see `testkit.fuzz`).
///
/// A `block` is an 80-octet header, a CompactSize transaction count, and that
/// many complete `bitcointx` transactions back to back — a shape uniform
/// random octets reach the second transaction of essentially never. The
/// genesis block is the module's only complete one, so it carries the whole
/// positive half by itself; the rest pin the count guard and the header cut.
const decode_seeds = [_][]const u8{
    seed(&genesis_raw), // the published genesis block: header + its coinbase tx
    seedHex(strRepeat("00", 80) ++ "00"), // a header with txn_count = 0: a legal empty block
    seedHex(strRepeat("00", 80) ++ "feffffffff"), // TooManyItems: the hostile test's 0xffffffff count
    seedHex(strRepeat("00", 80) ++ "01"), // TooManyItems: 1 transaction claimed, 0 octets behind it
    seedHex(strRepeat("00", 80) ++ "01" ++ strRepeat("41", 100)), // one claimed tx over 100 junk octets
    seedHex(strRepeat("00", 40)), // Truncated: the hostile test's cut-off header
    // The two knobs drawn AFTER the byte draw, one `u64` word each: `1`
    // enables the bias, then the CompactSize octet the bias writes.
    // ⛔ Measured 2026-09-08 over the six seeds above: `smith.value(bool)`
    // returned `true` **0 times** — `Smith.slice` leaves the seed exhausted
    // and an exhausted draw is the weight minimum — so the bias this harness
    // documents at length had still never been applied to a single octet.
    // The first seed is the genesis block with its `01` transaction count
    // replaced by a multi-octet `0xfd` prefix: it is refused as it stands and
    // ACCEPTED once the bias rewrites offset 80, which is the only way the
    // corpus can show the branch does something.
    biasedSeed(&genesis_bad_count, &.{ 1, 1 }),
    biasedSeed(&(@as([80]u8, @splat(0)) ++ [_]u8{0xff}), &.{ 1, 0 }), // bias to a legal empty block
    biasedSeed(&(@as([80]u8, @splat(0)) ++ [_]u8{0x00}), &.{ 0, 0 }), // the knob explicitly OFF
};

/// The genesis block with its transaction count (the octet right after the
/// 80-octet header) replaced by `0xfd` — the two-octet CompactSize prefix,
/// which truncates immediately. `fuzzDecodeBlock`'s bias is the only thing
/// that can turn it back into a decodable block.
const genesis_bad_count = blk: {
    var b = genesis_raw;
    b[block_header.HEADER_LEN] = 0xfd;
    break :blk b;
};

/// `seed` plus a tail of `u64` words for the knobs `fuzzDecodeBlock` draws
/// after the byte draw. Without the tail those draws return their range
/// minimum on every replay, which for `value(bool)` is `false`.
fn biasedSeed(comptime frame: []const u8, comptime words: []const u64) []const u8 {
    return &struct {
        const tail = wblk: {
            var w: [words.len * 8]u8 = undefined;
            for (words, 0..) |x, i| std.mem.writeInt(u64, w[i * 8 ..][0..8], x, .little);
            break :wblk w;
        };
        const bytes = std.mem.toBytes(@as(u32, frame.len)) ++ frame[0..frame.len].* ++ tail;
    }.bytes;
}

const fz = @import("fuzz_test.zig");
const BlockMark = fz.Marker(enum { ok, refused });

test "fuzz: decodeBlock never panics on arbitrary bytes" {
    try testing.fuzz({}, fuzzDecodeBlockSmith, .{ .corpus = &decode_seeds });
}

test "fuzz driver: BTCP2P_FUZZ (block)" {
    try fz.fuzz_driver.run(fuzzDecodeBlock, .{ .prefix = "BTCP2P_FUZZ", .name = "btcp-block" });
}

test "fuzz harness: block, 500 seeds, reaches every outcome" {
    try BlockMark.reach(fuzzDecodeBlock, "btcp-block", 500);
}

fn fuzzDecodeBlockSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecodeBlock(std.testing.Smith, smith, testing.allocator);
}

fn fuzzDecodeBlock(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const entries: []const []const u8 = &decode_seeds;
    const allocator = gpa;
    var buf: [512]u8 = undefined;
    // ⚠ One `src.slice` call, never `src.bytes` followed by a ranged
    // length. `bytes` takes `@min(buf.len, in.len)` octets and the ranged draw
    // then finds fewer than the eight it needs and returns the range MINIMUM,
    // so `len` was 0 for every seed and `decodeBlock` saw `buf[0..0]` every
    // single time, with the seed sitting unread in `buf`.
    const len: usize = fz.drawInput(S, src, &buf, entries);

    // Bias the octet right after the 80-octet header (the txn_count
    // CompactSize) toward small counts -- otherwise a uniformly random octet
    // there is >50% a multi-octet 0xfd/0xfe/0xff CompactSize prefix that almost
    // always truncates immediately, rarely reaching the per-tx
    // `deserializePartial` loop.
    // ⚠ Two things were wrong here and both were invisible: the guard tested
    // `buf.len` (a compile-time 512, so always true) where it meant the DRAWN
    // length, and the comment claimed the bias applied "half the time" when in
    // fact `value(bool)` came after a `bytes` call that had already eaten the
    // input, so it was the weight minimum -- false -- on every execution. The
    // bias had never once been applied. It is now bounded by `len`, so it can
    // only ever rewrite an octet the decoder will actually read.
    if (len > block_header.HEADER_LEN and src.value(bool)) {
        buf[block_header.HEADER_LEN] = src.valueRangeAtMost(u8, 0, 3);
    }

    var blk = decodeBlock(allocator, buf[0..len]) catch {
        BlockMark.mark(.refused);
        return;
    };
    BlockMark.mark(.ok);
    defer blk.deinit(allocator);
}

test "corpus: every block seed reaches the decoder, and the accepted count is pinned" {
    // ⭐ The measurement, executable rather than written in a comment. Two
    // things it holds that no other test does: a seed longer than the harness's
    // buffer reads back EMPTY (`Smith.slice` falls back to the range minimum),
    // which is silent everywhere else; and a corpus where nothing is accepted
    // is a corpus that only exercises the refusal path. Acceptance is not
    // reach, so this pins the number rather than asserting it is > 0.
    const allocator = testing.allocator;
    var nonempty: usize = 0;
    var accepted: usize = 0;
    var txns: usize = 0;
    var biased: usize = 0;
    for (decode_seeds) |sd| {
        var smith: std.testing.Smith = .{ .in = sd };
        var buf: [512]u8 = undefined;
        const len: usize = smith.slice(&buf);
        if (len != 0) nonempty += 1;
        // The same two knobs the harness draws, in the same order.
        if (len > block_header.HEADER_LEN and smith.value(bool)) {
            buf[block_header.HEADER_LEN] = smith.valueRangeAtMost(u8, 0, 3);
            biased += 1;
        }
        if (decodeBlock(allocator, buf[0..len])) |b| {
            accepted += 1;
            var blk = b;
            txns += blk.txns.len;
            blk.deinit(allocator);
        } else |_| {}
    }
    try testing.expectEqual(decode_seeds.len, nonempty);
    // Measured 2026-09-07: 0 of 6 seeds non-empty and 0 accepted before the
    // draw was fixed, 6 of 6 non-empty and 2 accepted after.
    // Measured 2026-09-08: the bias knob fired on 0 of those 6. It now fires
    // on 2 of 9, and `txns` is the number that says the bias did something —
    // `genesis_bad_count` only reaches a transaction because offset 80 was
    // rewritten. `accepted` alone cannot see that: an empty block is legal.
    try testing.expectEqual(@as(usize, 2), biased);
    try testing.expectEqual(@as(usize, 5), accepted);
    try testing.expectEqual(@as(usize, 2), txns);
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

// Mutation run 2026-12-15: a block of two DIFFERENT transactions (the existing tests
// have one), and the 60-octet divisor one octet short.
test "decodeBlock reads consecutive transactions; a count one over the bytes is TooManyItems" {
    const allocator = testing.allocator;
    const header: BlockHeader = .{ .version = 1, .prev_block = @splat(0), .merkle_root = @splat(0), .timestamp = 0, .bits = 0, .nonce = 0 };
    var w: Writer = .{};
    defer w.deinit(allocator);
    try header.encode(&w, allocator);
    try w.putCompactSize(allocator, 2);
    for ([_]u32{ 1, 2 }) |version| {
        try w.putU32le(allocator, version);
        try w.putU8(allocator, 1); // one input
        try w.putBytes(allocator, &(@as([36]u8, @splat(0)))); // prevout
        try w.putU8(allocator, 0); // empty scriptSig
        try w.putU32le(allocator, 0xffffffff); // sequence
        try w.putU8(allocator, 1); // one output
        try w.putU64le(allocator, 0); // value
        try w.putU8(allocator, 0); // empty scriptPubKey
        try w.putU32le(allocator, 0); // locktime
    }
    var blk = try decodeBlock(allocator, w.list.items);
    defer blk.deinit(allocator);
    try testing.expectEqual(@as(i32, 1), blk.txns[0].version);
    try testing.expectEqual(@as(i32, 2), blk.txns[1].version);
    // One transaction needs MIN_TX_LEN = 60 octets, 59 follow.
    var w2: Writer = .{};
    defer w2.deinit(allocator);
    try header.encode(&w2, allocator);
    try w2.putCompactSize(allocator, 1);
    try w2.putBytes(allocator, &(@as([59]u8, @splat(0))));
    try testing.expectError(error.TooManyItems, decodeBlock(allocator, w2.list.items));
}
