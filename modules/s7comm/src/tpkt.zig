// SPDX-License-Identifier: MIT

//! TPKT (RFC 1006 §6) — the four-octet shim that carries an ISO transport
//! service over TCP.
//!
//! ```text
//! 0        1        2        3        4
//! +--------+--------+--------+--------+
//! |version |reserved|      length     |   length counts THIS header too
//! +--------+--------+--------+--------+
//! ```
//!
//! Two facts are worth stating loudly because both are common bugs:
//!
//! * **`length` is the length of the whole packet**, header included — not of
//!   the payload. A decoder that treats it as a payload length desynchronises
//!   the stream by four octets and then never recovers.
//! * A TPKT is the *only* framing S7 has. TCP delivers no message boundaries,
//!   so everything above this file depends on `Framer` splitting the stream
//!   correctly; a single mis-framed packet corrupts every packet after it.

const std = @import("std");

/// RFC 1006 fixes the version octet at 3.
pub const version: u8 = 3;
/// Octets in the TPKT header.
pub const header_len: usize = 4;
/// A packet must carry at least a COTP header length octet, so the smallest
/// legal `length` is the header plus one octet.
pub const min_length: usize = header_len + 1;
/// The length field is 16 bits, so this is the hard ceiling. Real S7 peers
/// negotiate far smaller PDUs (240/480/960) — see `s7.Setup`.
pub const max_length: usize = 65535;

pub const Error = error{
    /// Fewer octets than the four-octet header.
    ShortPacket,
    /// Version octet is not 3.
    BadVersion,
    /// The reserved octet is not zero.
    ReservedNotZero,
    /// `length` is below the header size (a self-inconsistent packet).
    LengthTooSmall,
    /// `length` announces more octets than the caller supplied.
    TruncatedPacket,
    /// The caller's payload does not fit a 16-bit length.
    PayloadTooLong,
    /// The caller's output buffer is too small.
    BufferTooSmall,
};

/// A decoded TPKT: the payload plus how many octets the whole packet occupied.
/// `total_len` is what a stream reader must consume, and is *not* the same as
/// `payload.len`.
pub const Packet = struct {
    payload: []const u8,
    total_len: usize,
};

/// Builds the four header octets for a payload of `payload_len`.
pub fn header(payload_len: usize) Error![header_len]u8 {
    if (payload_len == 0) return error.LengthTooSmall;
    const total = payload_len + header_len;
    if (total > max_length) return error.PayloadTooLong;
    return .{
        version,
        0,
        @intCast((total >> 8) & 0xFF),
        @intCast(total & 0xFF),
    };
}

/// Writes header + payload into `out` and returns the written slice.
pub fn encode(payload: []const u8, out: []u8) Error![]u8 {
    const h = try header(payload.len);
    if (out.len < header_len + payload.len) return error.BufferTooSmall;
    @memcpy(out[0..header_len], &h);
    @memcpy(out[header_len..][0..payload.len], payload);
    return out[0 .. header_len + payload.len];
}

/// Reads one TPKT from the front of `bytes`. Trailing octets are ignored —
/// `total_len` says where the next packet begins.
pub fn decode(bytes: []const u8) Error!Packet {
    if (bytes.len < header_len) return error.ShortPacket;
    if (bytes[0] != version) return error.BadVersion;
    if (bytes[1] != 0) return error.ReservedNotZero;
    const total: usize = (@as(usize, bytes[2]) << 8) | bytes[3];
    if (total < min_length) return error.LengthTooSmall;
    if (bytes.len < total) return error.TruncatedPacket;
    return .{ .payload = bytes[header_len..total], .total_len = total };
}

/// Peeks the announced total length without requiring the whole packet to be
/// present. Used by the stream framer and by socket adapters that want to read
/// exactly one packet.
pub fn peekLength(bytes: []const u8) Error!usize {
    if (bytes.len < header_len) return error.ShortPacket;
    if (bytes[0] != version) return error.BadVersion;
    if (bytes[1] != 0) return error.ReservedNotZero;
    const total: usize = (@as(usize, bytes[2]) << 8) | bytes[3];
    if (total < min_length) return error.LengthTooSmall;
    return total;
}

/// Splits a TCP byte stream into TPKTs. The caller supplies the storage, so
/// the ceiling on a single packet is explicit and there is no allocation.
///
/// `feed` appends, `next` yields whole packets until the buffer holds only a
/// partial one. Storage is compacted on `feed`, never grown.
pub const Framer = struct {
    buf: []u8,
    len: usize = 0,
    pos: usize = 0,

    pub fn init(storage: []u8) Framer {
        return .{ .buf = storage };
    }

    /// Octets held but not yet yielded.
    pub fn pending(self: *const Framer) usize {
        return self.len - self.pos;
    }

    pub fn reset(self: *Framer) void {
        self.len = 0;
        self.pos = 0;
    }

    pub fn feed(self: *Framer, bytes: []const u8) error{Overflow}!void {
        // F10: compact only when appending would otherwise overflow, not on
        // every call. Compacting unconditionally whenever `pos > 0` made
        // assembling one packet fed a few octets at a time cost O(pending)
        // work PER `feed` call -- O(pending^2) overall for the whole packet
        // (measured: 555x slower feeding 1 octet at a time vs the whole
        // packet at once, ~32 MB moved to assemble one 8 KB packet). Most
        // `feed` calls have room to just append; a `pos > 0` from an
        // already-yielded packet only needs to be reclaimed once space
        // actually runs out.
        if (self.len + bytes.len > self.buf.len) {
            if (self.pos > 0) {
                std.mem.copyForwards(u8, self.buf[0..self.pending()], self.buf[self.pos..self.len]);
                self.len -= self.pos;
                self.pos = 0;
            }
            if (self.len + bytes.len > self.buf.len) return error.Overflow;
        }
        @memcpy(self.buf[self.len..][0..bytes.len], bytes);
        self.len += bytes.len;
    }

    /// The next whole packet, or null when more octets are needed. The
    /// returned payload points into the framer's storage and is invalidated by
    /// the next `feed`.
    pub fn next(self: *Framer) Error!?Packet {
        const avail = self.buf[self.pos..self.len];
        if (avail.len < header_len) return null;
        const total = try peekLength(avail);
        if (total > self.buf.len) return error.PayloadTooLong;
        if (avail.len < total) return null;
        const pkt = try decode(avail);
        self.pos += pkt.total_len;
        return pkt;
    }
};

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

test "header counts itself" {
    // 19 payload octets -> total 23 = 0x0017.
    const h = try header(19);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x03, 0x00, 0x00, 0x17 }, &h);
}

test "header refuses a total one past the 16-bit length field" {
    _ = try header(max_length - header_len);
    try testing.expectError(error.PayloadTooLong, header(max_length - header_len + 1));
}

test "round trip" {
    const payload = [_]u8{ 0x02, 0xF0, 0x80, 0x32, 0x01 };
    var buf: [64]u8 = undefined;
    const frame = try encode(&payload, &buf);
    try testing.expectEqualSlices(u8, &[_]u8{ 0x03, 0x00, 0x00, 0x09 }, frame[0..4]);
    const pkt = try decode(frame);
    try testing.expectEqualSlices(u8, &payload, pkt.payload);
    try testing.expectEqual(@as(usize, 9), pkt.total_len);
}

test "decode rejects malformed headers" {
    try testing.expectError(error.ShortPacket, decode(&[_]u8{ 0x03, 0x00, 0x00 }));
    try testing.expectError(error.BadVersion, decode(&[_]u8{ 0x04, 0x00, 0x00, 0x05, 0x00 }));
    try testing.expectError(error.ReservedNotZero, decode(&[_]u8{ 0x03, 0x01, 0x00, 0x05, 0x00 }));
    try testing.expectError(error.LengthTooSmall, decode(&[_]u8{ 0x03, 0x00, 0x00, 0x04 }));
    try testing.expectError(error.LengthTooSmall, decode(&[_]u8{ 0x03, 0x00, 0x00, 0x00 }));
    // Length says 6 octets; 5 are present.
    try testing.expectError(error.TruncatedPacket, decode(&[_]u8{ 0x03, 0x00, 0x00, 0x06, 0x00 }));
    // Length says 32 octets; only 5 are present.
    try testing.expectError(error.TruncatedPacket, decode(&[_]u8{ 0x03, 0x00, 0x00, 0x20, 0x00 }));
}

test "a length that disagrees with the payload never reads past the buffer" {
    // Announced 0x0100 (256) with 8 octets present.
    var bytes = [_]u8{ 0x03, 0x00, 0x01, 0x00, 0xAA, 0xBB, 0xCC, 0xDD };
    try testing.expectError(error.TruncatedPacket, decode(&bytes));
    // The other direction: more octets than announced is fine, the surplus is
    // the next packet and total_len says so.
    bytes[2] = 0x00;
    bytes[3] = 0x06;
    const pkt = try decode(&bytes);
    try testing.expectEqual(@as(usize, 6), pkt.total_len);
    try testing.expectEqualSlices(u8, &[_]u8{ 0xAA, 0xBB }, pkt.payload);
}

test "encode refuses an empty payload and a too-small buffer" {
    var buf: [4]u8 = undefined;
    try testing.expectError(error.LengthTooSmall, encode(&[_]u8{}, &buf));
    try testing.expectError(error.BufferTooSmall, encode(&[_]u8{ 1, 2 }, &buf));
}

test "framer reassembles split packets and yields several per feed" {
    var storage: [256]u8 = undefined;
    var f = Framer.init(&storage);
    const a = [_]u8{ 0x03, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x80 };
    const b = [_]u8{ 0x03, 0x00, 0x00, 0x06, 0x01, 0xE0 };

    try f.feed(a[0..2]);
    try testing.expect((try f.next()) == null);
    try f.feed(a[2..5]);
    try testing.expect((try f.next()) == null);
    try f.feed(a[5..]);
    const first = (try f.next()).?;
    try testing.expectEqualSlices(u8, a[4..], first.payload);
    try testing.expect((try f.next()) == null);

    var both: [13]u8 = undefined;
    @memcpy(both[0..7], &a);
    @memcpy(both[7..13], &b);
    try f.feed(&both);
    try testing.expectEqualSlices(u8, a[4..], (try f.next()).?.payload);
    try testing.expectEqualSlices(u8, b[4..], (try f.next()).?.payload);
    try testing.expect((try f.next()) == null);
    try testing.expectEqual(@as(usize, 0), f.pending());
}

test "F10: feed does not recompact the buffer once a consumed packet's space isn't needed yet" {
    // The audit's finding: `feed` unconditionally shifted the whole pending
    // tail down to offset 0 whenever `pos > 0`, on EVERY call -- so
    // assembling one packet fed one octet at a time cost O(pending) work
    // PER OCTET instead of amortized O(1) (measured: 555x for a 1-octet feed
    // vs an 8000-octet one, ~32 MB moved for one 8 KB packet). The fix defers
    // that copy until it is actually needed to make room for the next
    // append. Observable without timing: once a packet has been consumed
    // (`pos > 0`) but the buffer still has free space at the end, one more
    // small `feed` must NOT touch `pos` at all.
    var storage: [256]u8 = undefined;
    var f = Framer.init(&storage);
    const a = [_]u8{ 0x03, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x80 };
    const b = [_]u8{ 0x03, 0x00, 0x00, 0x06, 0x01, 0xE0 };
    try f.feed(&a);
    _ = (try f.next()).?;
    const pos_after_consume = f.pos;
    try testing.expect(pos_after_consume > 0);

    // One octet of the NEXT packet. Plenty of room left (256 - 7 octets
    // used); a lazily-compacting `feed` leaves `pos` exactly where it was
    // instead of shifting the (empty) pending tail down for no reason.
    try f.feed(b[0..1]);
    try testing.expectEqual(pos_after_consume, f.pos);

    // Positive control: feeding the rest and decoding still works correctly
    // -- laziness must not leak stale octets or desync the stream.
    try f.feed(b[1..]);
    try testing.expectEqualSlices(u8, b[4..], (try f.next()).?.payload);
}

test "framer refuses a packet larger than its storage instead of blocking forever" {
    var storage: [16]u8 = undefined;
    var f = Framer.init(&storage);
    try f.feed(&[_]u8{ 0x03, 0x00, 0x10, 0x00 }); // announces 4096
    try testing.expectError(error.PayloadTooLong, f.next());
}

test "framer refuses a feed its storage cannot hold, and waits for a packet one octet short" {
    var storage: [8]u8 = undefined;
    var f = Framer.init(&storage);
    try testing.expectError(error.Overflow, f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x09, 1, 2, 3, 4, 5 }));
    try f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x07, 0x02, 0xF0 });
    try testing.expect((try f.next()) == null);
    try f.feed(&[_]u8{0x80});
    try testing.expectEqualSlices(u8, &[_]u8{ 0x02, 0xF0, 0x80 }, (try f.next()).?.payload);
}

test "encode into a buffer of exactly the frame size succeeds, one octet short fails" {
    const payload = [_]u8{ 0xAA, 0xBB, 0xCC };
    var exact: [7]u8 = undefined;
    const frame = try encode(&payload, &exact);
    try testing.expectEqual(@as(usize, 7), frame.len);
    var short: [6]u8 = undefined;
    try testing.expectError(error.BufferTooSmall, encode(&payload, &short));
}

test "the smallest legal packet (total 5, one payload octet) decodes and peeks" {
    const p = [_]u8{ 0x03, 0x00, 0x00, 0x05, 0x77 };
    const pkt = try decode(&p);
    try testing.expectEqual(@as(usize, 5), pkt.total_len);
    try testing.expectEqualSlices(u8, &[_]u8{0x77}, pkt.payload);
    try testing.expectEqual(@as(usize, 5), try peekLength(&p));
}

test "peekLength applies the same header checks as decode, without needing the payload" {
    try testing.expectError(error.ShortPacket, peekLength(&[_]u8{ 0x03, 0x00, 0x00 }));
    try testing.expectError(error.BadVersion, peekLength(&[_]u8{ 0x04, 0x00, 0x00, 0x09 }));
    try testing.expectError(error.ReservedNotZero, peekLength(&[_]u8{ 0x03, 0x01, 0x00, 0x09 }));
    try testing.expectError(error.LengthTooSmall, peekLength(&[_]u8{ 0x03, 0x00, 0x00, 0x04 }));
    try testing.expectEqual(@as(usize, 9), try peekLength(&[_]u8{ 0x03, 0x00, 0x00, 0x09 }));
    // The announced length is a 16-bit big-endian number.
    try testing.expectEqual(@as(usize, 0x0102), try peekLength(&[_]u8{ 0x03, 0x00, 0x01, 0x02 }));
}

test "framer: reset forgets everything, a feed that exactly fills the storage is accepted" {
    var storage: [8]u8 = undefined;
    var f = Framer.init(&storage);
    try f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x08, 1, 2, 3, 4 }); // fills all 8 octets
    try testing.expectEqual(@as(usize, 8), f.pending());
    // A packet whose total equals the storage size is accepted, not refused.
    const pkt = (try f.next()).?;
    try testing.expectEqualSlices(u8, &[_]u8{ 1, 2, 3, 4 }, pkt.payload);
    try f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x08, 9, 9 });
    try testing.expectEqual(@as(usize, 6), f.pending());
    f.reset();
    try testing.expectEqual(@as(usize, 0), f.pending());
    try testing.expect((try f.next()) == null);
}

test "framer compacts consumed octets only when it must, and keeps the pending ones intact" {
    var storage: [12]u8 = undefined;
    var f = Framer.init(&storage);
    // First packet: total 6 (payload 2). Then 3 octets of a second packet (total 7).
    try f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x06, 0xA1, 0xA2, 0x03, 0x00, 0x00, 0x07, 0xB1 });
    const first = (try f.next()).?;
    try testing.expectEqualSlices(u8, &[_]u8{ 0xA1, 0xA2 }, first.payload);
    try testing.expectEqual(@as(usize, 5), f.pending());
    // 11 + 2 > 12: the 6 consumed octets must be reclaimed for this feed to fit.
    try f.feed(&[_]u8{ 0xB2, 0xB3 });
    try testing.expectEqual(@as(usize, 7), f.pending());
    const second = (try f.next()).?;
    try testing.expectEqualSlices(u8, &[_]u8{ 0xB1, 0xB2, 0xB3 }, second.payload);
    try testing.expectEqual(@as(usize, 0), f.pending());
    // After the compaction the write position is right: one more whole packet fits.
    try f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x05, 0xC1 });
    try testing.expectEqualSlices(u8, &[_]u8{0xC1}, (try f.next()).?.payload);
}

test "framer: reset after consumed packets clears the read position, a feed may fill the storage after compaction" {
    var storage: [12]u8 = undefined;
    var f = Framer.init(&storage);
    try f.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x06, 0xA1, 0xA2, 0x03, 0x00, 0x00, 0x07, 0xB1 });
    _ = (try f.next()).?;
    // 5 octets pending after the first packet; 11 + 7 > 12 forces compaction, and 5 + 7 = 12 fits exactly.
    try f.feed(&[_]u8{ 0xB2, 0xB3, 1, 2, 3, 4, 5 });
    try testing.expectEqual(@as(usize, 12), f.pending());
    var g = Framer.init(&storage);
    try g.feed(&[_]u8{ 0x03, 0x00, 0x00, 0x06, 0xA1, 0xA2 });
    _ = (try g.next()).?;
    g.reset();
    try testing.expectEqual(@as(usize, 0), g.pending());
    var twelve: [12]u8 = @splat(0);
    try g.feed(&twelve);
    try testing.expectEqual(@as(usize, 12), g.pending());
}

test "framer surfaces a bad version rather than resynchronising" {
    var storage: [64]u8 = undefined;
    var f = Framer.init(&storage);
    try f.feed(&[_]u8{ 0x00, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x80 });
    try testing.expectError(error.BadVersion, f.next());
}

/// The corpus-entry format `Smith.slice` reads: a little-endian u32 length,
/// then the frame. Was a local copy in every file that needed it -- 33 across 12
/// modules in three shapes -- each with its own note about the same trap (the
/// array has to be container-level or the returned slice dangles with the RIGHT
/// length and garbage behind it). It lives in `testkit.fuzz` now, with tests
/// that drive the real `std.testing.Smith` over what it produces.
const fuzzSeed = @import("testkit").fuzz.seedHex;
const fz = @import("fuzz_test.zig");

/// Real TPKT packets: a COTP-DT carrying an S7 header, a full Read Var job, and
/// every rejection `decode` has an error for.
const tpkt_seeds = [_][]const u8{
    fuzzSeed("0300000702f080"), // COTP-DT, empty S7 payload
    fuzzSeed("0300000902f0803201"), // the first two S7 octets
    fuzzSeed("0300001f02f080320100000001000e00000401120a10010000000184000200"), // a Read Var job
    fuzzSeed("03000100aabbccdd"), // declares 256 octets, delivers 8
    fuzzSeed("0300000702f08032"), // one octet past the declared length
    fuzzSeed("030000"), // shorter than the header
    fuzzSeed("0400000500"), // version is not 3
    fuzzSeed("0301000500"), // the reserved octet is not zero
    fuzzSeed("03000004"), // length below the header
    fuzzSeed("03000000"), // length zero
    fuzzSeed("0300002000"), // length past the end
};

test "fuzz: tpkt decode never panics" {
    try std.testing.fuzz({}, fuzzDecodeSmith, .{ .corpus = &tpkt_seeds });
}

const fuzzDecodeMark = fz.Marker(enum { ran, nonempty });

fn fuzzDecodeSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzDecode(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzDecode(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var buf: [512]u8 = undefined;
    // ⚠ One `smith.slice` call, never `bytes` followed by a ranged length.
    // `Smith.bytes` consumes the whole remaining seed, and the ranged draw then
    // finds fewer than eight octets left and returns the range MINIMUM — so the
    // length was 0 for every seed and this harness only ever saw the empty
    // input. Measured over the corpus above: **0 of 11
    // non-empty and 0 decoded before, 11 of 11 non-empty and 4 decoded after.**
    const len: usize = fz.drawInput(S, src, &buf, &tpkt_seeds);
    fuzzDecodeMark.mark(.ran);
    if (len != 0) fuzzDecodeMark.mark(.nonempty);
    const pkt = decode(buf[0..len]) catch return;
    try testing.expect(pkt.total_len <= len);
    try testing.expectEqual(pkt.total_len, pkt.payload.len + header_len);
    var round: [512]u8 = undefined;
    const again = try encode(pkt.payload, &round);
    try testing.expectEqualSlices(u8, buf[0..pkt.total_len], again);
}

test "fuzz driver: S7COMM_FUZZ (fuzzDecode)" {
    try fz.fuzz_driver.run(fuzzDecode, .{ .prefix = "S7COMM_FUZZ", .name = "s7comm-tpkt-decode" });
}

test "fuzz harness: fuzzDecode, 400 seeds, reaches every outcome" {
    try fuzzDecodeMark.reach(fuzzDecode, "s7comm-tpkt-decode", 400);
}

/// Streams for the framer: two whole packets back to back, a packet split so
/// the 64-octet feed chunk lands inside the header, and a stream that never
/// completes its declared length.
const framer_seeds = [_][]const u8{
    fuzzSeed("0300000702f0800300000702f080"), // two complete packets
    fuzzSeed("0300001f02f080320100000001000e00000401120a100100000001840002000300000702f080"),
    fuzzSeed("03000100aabbccdd"), // declares 256 and stops
    fuzzSeed("03"), // one octet, then end of stream
    fuzzSeed("04000005000300000702f080"), // a bad version ahead of a good packet
};

test "fuzz: framer never panics or hangs" {
    try std.testing.fuzz({}, fuzzFramerSmith, .{ .corpus = &framer_seeds });
}

const fuzzFramerMark = fz.Marker(enum { ran, nonempty });

fn fuzzFramerSmith(_: void, smith: *std.testing.Smith) !void {
    try fuzzFramer(std.testing.Smith, smith, std.testing.allocator);
}

fn fuzzFramer(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var input: [512]u8 = undefined;
    // ⚠ Same defect as `fuzzDecode` above, and NOT flagged by
    // `check-fuzz-reach`: the gate's R2 rule looks for the drawn buffer being
    // sliced directly by the ranged length, and here `len` reaches the buffer
    // one level down, through `input[off..][0..chunk]`. The collapse was
    // identical — `len` was 0, the `while (off < len)` loop never ran, and this
    // harness fed the framer nothing at all. Measured over the
    // corpus above: **0 of 5 seeds fed the framer a single octet, and 0 packets
    // came out, before; 5 of 5 fed, 4 packets out, after.**
    const len: usize = fz.drawInput(S, src, &input, &framer_seeds);
    fuzzFramerMark.mark(.ran);
    if (len != 0) fuzzFramerMark.mark(.nonempty);
    var storage: [1024]u8 = undefined;
    var f = Framer.init(&storage);
    var off: usize = 0;
    while (off < len) {
        const chunk = @min(len - off, @as(usize, 64));
        f.feed(input[off..][0..chunk]) catch return;
        off += chunk;
        var guard: usize = 0;
        while (true) {
            guard += 1;
            // A framer that yields without consuming would spin forever.
            try testing.expect(guard <= storage.len);
            const got = f.next() catch return;
            if (got == null) break;
        }
    }
}

test "fuzz driver: S7COMM_FUZZ (fuzzFramer)" {
    try fz.fuzz_driver.run(fuzzFramer, .{ .prefix = "S7COMM_FUZZ", .name = "s7comm-tpkt-framer" });
}

test "fuzz harness: fuzzFramer, 400 seeds, reaches every outcome" {
    try fuzzFramerMark.reach(fuzzFramer, "s7comm-tpkt-framer", 400);
}
