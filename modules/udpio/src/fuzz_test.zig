// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver (`UDPIO_FUZZ=<runs>[,<first seed>]`) over the pure
//! parts, which are also the no-panic surface: `decodeControl` on arbitrary and
//! on structured octets (against a model that reads the list the octets were
//! built from), `encodeControl`, `decodeQueued`, `Segments` and `Batch.init`;
//! and over loopback sockets (`bind`, `adopt`, `wrap`, every send, receive and
//! queue call with any message and any room).

const std = @import("std");
const testing = std.testing;
const linux = std.os.linux;
const testkit = @import("testkit");
const fuzz_driver = testkit.fuzz.driver;
const root = @import("root.zig");
const IpAddress = std.Io.net.IpAddress;

const header_len = @sizeOf(linux.cmsghdr);

pub const Label = enum { raw, malformed, structured, local_v4, local_v6, ecn, gro, drops, truncated_tail, encoded, refused, segments_many, queued, adopted, adopt_refused, sent, send_failed, many, received, taken };
var reach: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    reach[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const kinds = [_]struct { level: i32, kind: i32, len: u8 }{
    .{ .level = linux.SOL.IP, .kind = linux.IP.PKTINFO, .len = 12 },
    .{ .level = linux.SOL.IP, .kind = linux.IP.TOS, .len = 1 },
    .{ .level = linux.SOL.IPV6, .kind = linux.IPV6.PKTINFO, .len = 20 },
    .{ .level = linux.SOL.IPV6, .kind = linux.IPV6.TCLASS, .len = 4 },
    .{ .level = linux.IPPROTO.UDP, .kind = linux.UDP.GRO, .len = 4 },
    .{ .level = linux.SOL.SOCKET, .kind = linux.SO.RXQ_OVFL, .len = 4 },
    .{ .level = 77, .kind = 5, .len = 6 },
};

/// Arbitrary octets: an answer, and the same one for the same octets.
pub fn rawHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var bytes: [256]u8 = undefined;
    const n = src.slice(&bytes);
    const shift = src.valueRangeAtMost(u8, 0, 7);
    var shifted: [264]u8 = undefined;
    @memcpy(shifted[shift..][0..n], bytes[0..n]);
    const a = root.decodeControl(bytes[0..n]);
    const b = root.decodeControl(shifted[shift..][0..n]);
    try testing.expectEqualDeep(root.decodeError(bytes[0..n]), root.decodeError(shifted[shift..][0..n]));
    mark(.raw);
    try testing.expectEqualDeep(root.decodeQueued(bytes[0..n]), root.decodeQueued(shifted[shift..][0..n]));
    if (a.malformed) mark(.malformed);
    if (!std.meta.eql(a, b)) return error.AlignmentChangedTheAnswer;
    queuedOctets(S, src);
}

/// Error-queue lists with lying lengths and arbitrary contents: `decodeQueued`
/// answers or declines, never more.
fn queuedOctets(comptime S: type, src: *S) void {
    const queued_kinds = [_]struct { level: i32, kind: i32 }{
        .{ .level = linux.SOL.IP, .kind = linux.IP.RECVERR },
        .{ .level = linux.SOL.IPV6, .kind = linux.IPV6.RECVERR },
        .{ .level = linux.SOL.SOCKET, .kind = linux.SO.TIMESTAMPING_OLD },
    };
    var bytes: [320]u8 = undefined;
    for (&bytes) |*x| x.* = src.value(u8);
    var at: usize = 0;
    for (0..src.valueRangeAtMost(u8, 1, 4)) |_| {
        if (at + header_len > bytes.len) break;
        const k = queued_kinds[src.valueRangeAtMost(u8, 0, queued_kinds.len - 1)];
        const data_len = src.valueRangeAtMost(u16, 0, 80);
        const claimed: usize = switch (src.valueRangeAtMost(u8, 0, 9)) {
            0 => src.value(usize),
            1 => src.valueRangeAtMost(u8, 0, header_len),
            else => header_len + data_len,
        };
        std.mem.writeInt(usize, bytes[at..][0..@sizeOf(usize)], claimed, .native);
        std.mem.writeInt(i32, bytes[at + @sizeOf(usize) ..][0..4], k.level, .native);
        std.mem.writeInt(i32, bytes[at + @sizeOf(usize) + 4 ..][0..4], k.kind, .native);
        // `ee_origin`: the transmit timestamps' own, sometimes.
        if (at + header_len + 4 < bytes.len and src.valueRangeAtMost(u8, 0, 1) == 0) bytes[at + header_len + 4] = 4;
        at += std.mem.alignForward(usize, header_len + data_len, linux.cmsg_align);
    }
    const end = src.valueRangeAtMost(u16, 0, @intCast(@min(at, bytes.len)));
    if (root.decodeQueued(bytes[0..end]) != null) mark(.queued);
}

/// Messages from a list, the last one possibly cut: the decoder must answer
/// what the list says.
pub fn structuredHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var bytes: [512]u8 = @splat(0);
    var at: usize = 0;
    var want: root.Meta = .{};
    var v6_seen = false;
    const count = src.valueRangeAtMost(u8, 0, 6);
    // Where each message ends, and the model before it: a cut tail takes the
    // model back.
    var cut_want = want;
    var cut_v6 = false;
    var cut_at: usize = 0;
    var cut_len: usize = 0;
    for (0..count) |_| {
        const k = kinds[src.valueRangeAtMost(u8, 0, kinds.len - 1)];
        const data_len: usize = if (src.valueRangeAtMost(u8, 0, 4) == 0) src.valueRangeAtMost(u8, 0, k.len) else k.len;
        var data: [24]u8 = @splat(0);
        for (data[0..data_len]) |*d| d.* = src.value(u8);
        // Small values too: a GRO size has to be in range sometimes.
        if (k.level == linux.IPPROTO.UDP and data_len == 4 and data[0] & 1 == 0) {
            std.mem.writeInt(u32, data[0..4], src.valueRangeAtMost(u32, 0, 70_000), .native);
        }
        cut_want = want;
        cut_v6 = v6_seen;
        cut_at = at;
        const len = header_len + data_len;
        cut_len = len;
        std.mem.writeInt(usize, bytes[at..][0..@sizeOf(usize)], len, .native);
        std.mem.writeInt(i32, bytes[at + @sizeOf(usize) ..][0..4], k.level, .native);
        std.mem.writeInt(i32, bytes[at + @sizeOf(usize) + 4 ..][0..4], k.kind, .native);
        @memcpy(bytes[at + header_len ..][0..data_len], data[0..data_len]);
        at += std.mem.alignForward(usize, len, linux.cmsg_align);

        if (k.level == linux.SOL.IP and k.kind == linux.IP.PKTINFO and data_len >= 12 and !v6_seen) {
            want.ifindex = std.mem.readInt(u32, data[0..4], .native);
            want.local = .{ .ip4 = .{ .bytes = data[8..12].*, .port = 0 } };
        } else if (k.level == linux.SOL.IPV6 and k.kind == linux.IPV6.PKTINFO and data_len >= 20) {
            v6_seen = true;
            want.ifindex = std.mem.readInt(u32, data[16..20], .native);
            want.local = .{ .ip6 = .{ .bytes = data[0..16].*, .port = 0 } };
        } else if (k.level == linux.SOL.IP and k.kind == linux.IP.TOS and data_len >= 1) {
            want.ecn = @fromBackingInt(@intCast(data[0] % 4));
        } else if (k.level == linux.SOL.IPV6 and k.kind == linux.IPV6.TCLASS and data_len >= 4) {
            want.ecn = @fromBackingInt(@intCast(std.mem.readInt(u32, data[0..4], .native) % 4));
        } else if (k.level == linux.IPPROTO.UDP) {
            var size: u32 = 0;
            if (data_len >= 4) size = std.mem.readInt(u32, data[0..4], .native) else if (data_len >= 2) size = std.mem.readInt(u16, data[0..2], .native);
            if (size < 65536) want.segment_size = @intCast(size);
        } else if (k.level == linux.SOL.SOCKET and data_len >= 4) {
            want.drops = std.mem.readInt(u32, data[0..4], .native);
        }
    }
    var end = at;
    if (count != 0 and src.valueRangeAtMost(u8, 0, 3) == 0) {
        end = cut_at + src.valueRangeAtMost(u16, 0, @intCast(cut_len - 1));
        want = cut_want;
        // A whole header left that claims more than there is.
        want.malformed = end - cut_at >= header_len;
        mark(.truncated_tail);
    }
    const got = root.decodeControl(bytes[0..end]);
    mark(.structured);
    if (got.local) |l| switch (l) {
        .ip4 => mark(.local_v4),
        .ip6 => mark(.local_v6),
    };
    if (got.ecn != null) mark(.ecn);
    if (got.segment_size != 0) mark(.gro);
    if (got.drops != null) mark(.drops);
    if (!std.meta.eql(got, want)) return error.DecodeDiffersFromModel;
}

fn drawAddress(comptime S: type, src: *S) IpAddress {
    switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => return .{ .ip4 = .{ .bytes = .{ src.value(u8), 2, 3, src.value(u8) }, .port = src.value(u16) } },
        1 => {
            var b: [16]u8 = @splat(0);
            b[10] = 0xff;
            b[11] = 0xff;
            b[12] = src.value(u8);
            return .{ .ip6 = .{ .bytes = b, .port = src.value(u16) } };
        },
        else => {
            var b: [16]u8 = undefined;
            for (&b) |*x| x.* = src.value(u8);
            return .{ .ip6 = .{ .bytes = b, .port = src.value(u16) } };
        },
    }
}

/// `encodeControl` over any `Outgoing`, read back by the decoder; `Segments`
/// and `Batch.init` over any sizes.
pub fn encodeHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    _ = gpa;
    var data: [600]u8 = undefined;
    const len = src.valueRangeAtMost(u16, 0, data.len);
    const to = drawAddress(S, src);
    const m: root.Outgoing = .{
        .to = &to,
        .data = data[0..len],
        .segment_size = src.valueRangeAtMost(u16, 0, 700),
        .source = if (src.valueRangeAtMost(u8, 0, 1) == 0) null else drawAddress(S, src),
        .ifindex = if (src.valueRangeAtMost(u8, 0, 1) == 0) 0 else src.value(u32),
        .ecn = @fromBackingInt(@intCast(src.valueRangeAtMost(u8, 0, 3))),
    };
    var out: root.SendControl align(linux.cmsg_align) = undefined;
    if (root.encodeControl(&out, m)) |got| {
        mark(.encoded);
        const back = root.decodeControl(got);
        if (back.malformed) return error.EncodedMalformed;
        if ((back.ecn orelse .not_ect) != m.ecn) return error.EcnLost;
        if (back.ifindex != m.ifindex) return error.InterfaceLost;
    } else |_| mark(.refused);

    var d: root.Datagram = .{ .from = to, .data = data[0..len], .meta = .{ .segment_size = m.segment_size }, .truncated = false, .control_truncated = false };
    var it = d.segments();
    var total: usize = 0;
    var n: usize = 0;
    while (it.next()) |s| : (n += 1) {
        if (s.ptr != data[total..].ptr) return error.SegmentsNotConsecutive;
        if (m.segment_size != 0 and s.len > m.segment_size) return error.SegmentTooLong;
        total += s.len;
    }
    if (total != len) return error.SegmentsLoseData;
    const want = if (m.segment_size == 0 or len == 0) 1 else std.math.divCeil(usize, len, m.segment_size) catch unreachable;
    if (n != want) return error.SegmentCount;
    if (n > 1) mark(.segments_many);

    var slots: [70]root.Datagram = undefined;
    var controls: [70]root.Batch.Control = undefined;
    const ns = src.valueRangeAtMost(u8, 0, 70);
    const nc = src.valueRangeAtMost(u8, 0, 70);
    const batch = root.Batch.init(slots[0..ns], controls[0..nc], data[0..len]);
    if (batch.datagrams.len != @min(ns, nc, root.batch_max)) return error.BatchLength;
    if (batch.controls.len != batch.datagrams.len) return error.BatchLength;
}

/// A descriptor of the caller's in one of the states `adopt` can meet; null when
/// this kernel cannot make it.
fn drawDescriptor(comptime S: type, src: *S) ?linux.fd_t {
    const kind = src.valueRangeAtMost(u8, 0, 6);
    if (kind == 6) return -1;
    const family: u32 = if (kind == 1) linux.AF.INET6 else if (kind == 2) linux.AF.UNIX else linux.AF.INET;
    const type_: u32 = if (kind == 3) linux.SOCK.STREAM else linux.SOCK.DGRAM;
    const nonblock: u32 = if (src.valueRangeAtMost(u8, 0, 1) == 0) 0 else linux.SOCK.NONBLOCK;
    const rc = linux.socket(family, type_ | linux.SOCK.CLOEXEC | nonblock, 0);
    if (linux.errno(rc) != .SUCCESS) return null;
    const fd: linux.fd_t = @intCast(rc);
    if (kind != 4 and family != linux.AF.UNIX) {
        var a: root.SockAddr = undefined;
        const len = a.set(if (family == linux.AF.INET6) .{ .ip6 = .loopback(0) } else .{ .ip4 = .loopback(0) });
        _ = linux.bind(fd, &a.any, len);
        if (kind == 5) {
            var peer_len: linux.socklen_t = @sizeOf(root.SockAddr);
            _ = linux.getsockname(fd, &a.any, &peer_len);
            _ = linux.connect(fd, &a.any, peer_len);
        }
    }
    return fd;
}

fn drawOptions(comptime S: type, src: *S) root.Options {
    var opts: root.Options = .{};
    const bits = src.value(u16);
    opts.pktinfo = bits & 1 != 0;
    opts.ecn = bits & 2 != 0;
    opts.gro = bits & 4 != 0;
    opts.gso = bits & 8 != 0;
    opts.timestamps = bits & 16 != 0;
    opts.recv_errors = bits & 32 != 0;
    opts.tx_timestamps = bits & 64 != 0;
    opts.rx_hardware_timestamps = bits & 128 != 0;
    opts.drop_counter = bits & 256 != 0;
    opts.reuse_port = bits & 512 != 0;
    if (bits & 1024 != 0) opts.ip6_only = bits & 2048 != 0;
    if (bits & 4096 != 0) opts.dont_fragment = .off;
    if (bits & 8192 != 0) opts.recv_buffer = src.value(u31);
    if (bits & 16384 != 0) opts.send_buffer = src.value(u31);
    return opts;
}

/// One message to `sink` (loopback), or to port 0, or with a source or an
/// interface that does not go with it.
fn drawMessage(comptime S: type, src: *S, data: []const u8, to: *const IpAddress) root.Outgoing {
    const size: u16 = switch (src.valueRangeAtMost(u8, 0, 5)) {
        0, 1 => 0,
        2 => src.valueRangeAtMost(u16, 1, 8),
        3 => 1232,
        4 => std.math.maxInt(u16),
        else => src.value(u16),
    };
    // Small segments make one datagram each: keep those messages short.
    const most: usize = if (size != 0 and size < 64) 600 else data.len;
    const len: usize = if (src.valueRangeAtMost(u8, 0, 3) == 0) src.valueRangeAtMost(u32, 0, @intCast(most)) else src.valueRangeAtMost(u32, 0, @intCast(@min(most, 3000)));
    var m: root.Outgoing = .{
        .to = to,
        .data = data[0..len],
        .segment_size = size,
        .ecn = @fromBackingInt(@intCast(src.valueRangeAtMost(u8, 0, 3))),
        .dscp = .{ .ip4 = @truncate(src.value(u8)), .ip6 = @truncate(src.value(u8)) },
    };
    if (src.valueRangeAtMost(u8, 0, 5) == 0) m.source = switch (src.valueRangeAtMost(u8, 0, 2)) {
        0 => .{ .ip4 = .loopback(src.value(u16)) },
        1 => .{ .ip6 = .loopback(src.value(u16)) },
        else => .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 0 } },
    };
    if (src.valueRangeAtMost(u8, 0, 5) == 0) m.ifindex = if (src.valueRangeAtMost(u8, 0, 1) == 0) 1 else src.value(u32);
    if (src.valueRangeAtMost(u8, 0, 5) == 0) m.tx_timestamp = .{
        .id = if (src.valueRangeAtMost(u8, 0, 1) == 0) null else src.value(u32),
        .hardware = src.valueRangeAtMost(u8, 0, 1) == 0,
    };
    return m;
}

/// `bind`, `adopt` and `wrap` in the states a caller can bring, then every send,
/// receive and queue call with any message and any room. An error is an answer;
/// only a panic (or a count beyond what was given) is a finding.
pub fn socketHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const io = testing.io;
    const opts = drawOptions(S, src);
    var fd_owned: ?linux.fd_t = null;
    defer if (fd_owned) |fd| {
        _ = linux.close(fd);
    };
    var s: root.Socket = undefined;
    var bound = false;
    defer if (bound) s.close(io);
    if (src.valueRangeAtMost(u8, 0, 1) == 0) {
        const fd = drawDescriptor(S, src) orelse return;
        if (fd >= 0) fd_owned = fd;
        s = root.Socket.adopt(fd, opts) catch {
            mark(.adopt_refused);
            return;
        };
        mark(.adopted);
    } else {
        const any: IpAddress = if (src.valueRangeAtMost(u8, 0, 1) == 0) .{ .ip4 = .loopback(0) } else .{ .ip6 = .loopback(0) };
        s = root.Socket.bind(io, any, opts) catch return;
        bound = true;
    }
    // Without system calls the descriptor has to be a blocking one.
    if (bound and !opts.recv_errors and !opts.tx_timestamps and src.valueRangeAtMost(u8, 0, 7) == 0)
        s = .wrap(s.net, .{ .syscalls = false });

    var to = s.address();
    var nowhere = to;
    nowhere.setPort(0);
    var other: IpAddress = if (to == .ip4) .{ .ip6 = .loopback(9) } else .{ .ip4 = .loopback(9) };

    const data = try gpa.alloc(u8, 70_000);
    defer gpa.free(data);
    @memset(data, 0x5a);
    const space = try gpa.alloc(u8, 4096);
    defer gpa.free(space);
    var messages: [70]root.Outgoing = undefined;
    var queued: [12]root.Queued = undefined;
    var reports: [12]root.QueuedError = undefined;
    var slots: [70]root.Datagram = undefined;
    var controls: [70]root.Batch.Control = undefined;

    for (0..src.valueRangeAtMost(u8, 1, 8)) |_| {
        const target: *const IpAddress = switch (src.valueRangeAtMost(u8, 0, 9)) {
            0 => &nowhere,
            1 => &other,
            else => &to,
        };
        switch (src.valueRangeAtMost(u8, 0, 7)) {
            0 => {
                const m = drawMessage(S, src, data, target);
                if (s.send(io, m)) mark(.sent) else |_| mark(.send_failed);
            },
            1 => {
                const m = drawMessage(S, src, data, target);
                if (s.trySend(m)) |n| {
                    if (n > m.data.len) return error.SentMoreThanGiven;
                } else |_| {}
            },
            2, 3 => {
                const count = src.valueRangeAtMost(u8, 0, if (src.valueRangeAtMost(u8, 0, 7) == 0) 70 else 4);
                for (messages[0..count]) |*m| m.* = drawMessage(S, src, data[0..3000], if (src.valueRangeAtMost(u8, 0, 7) == 0) &other else target);
                const r = if (src.valueRangeAtMost(u8, 0, 1) == 0) s.sendMany(io, messages[0..count]) else s.trySendMany(messages[0..count]);
                mark(.many);
                if (r.count > count) return error.SentMoreThanGiven;
                if (r.part != 0 and (r.count >= count or r.part > messages[r.count].data.len)) return error.PartOutOfRange;
            },
            4 => {
                const b: root.Batch = .{
                    .datagrams = slots[0..src.valueRangeAtMost(u8, 0, 70)],
                    .controls = controls[0..src.valueRangeAtMost(u8, 0, 70)],
                    .buffer = space[0..src.valueRangeAtMost(u16, 0, 4096)],
                };
                if (s.tryReceive(b)) |got| {
                    if (got.len != 0) mark(.received);
                    for (got) |d| {
                        var it = d.segments();
                        while (it.next()) |_| {}
                    }
                } else |_| {}
            },
            5 => {
                const b: root.Batch = .{
                    .datagrams = slots[0..src.valueRangeAtMost(u8, 0, 4)],
                    .controls = controls[0..4],
                    .buffer = space[0..src.valueRangeAtMost(u16, 0, 4096)],
                };
                const ns: i96 = @as(i64, src.valueRangeAtMost(u32, 0, 200_000)) - 100_000;
                _ = s.receive(io, b, .{ .duration = .{ .clock = .awake, .raw = .fromNanoseconds(ns) } }) catch {};
            },
            6 => if (s.takeQueued(queued[0..src.valueRangeAtMost(u8, 0, 12)])) |got| {
                if (got.len != 0) mark(.taken);
            } else |_| {},
            else => _ = s.takeErrors(reports[0..src.valueRangeAtMost(u8, 0, 12)]) catch {},
        }
    }
}

/// `zig build --fuzz` over the decoder. One `slice` draw: the corpus entry is
/// the control octets themselves.
fn fuzzDecodeControl(_: void, smith: *std.testing.Smith) !void {
    var bytes: [256]u8 = undefined;
    const n = smith.slice(&bytes);
    const a = root.decodeControl(bytes[0..n]);
    var shifted: [257]u8 = undefined;
    @memcpy(shifted[1..][0..n], bytes[0..n]);
    try testing.expectEqualDeep(a, root.decodeControl(shifted[1..][0..n]));
    try testing.expectEqualDeep(root.decodeError(bytes[0..n]), root.decodeError(shifted[1..][0..n]));
}

/// A header claiming the whole entry (`IP_TOS`, ECN 3), and one claiming more
/// (little-endian 64-bit layout; elsewhere they are just octets).
const corpus = [_][]const u8{
    testkit.fuzz.seed(&.{ 17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3 }),
    testkit.fuzz.seed(&.{ 99, 0, 0, 0, 0, 0, 0, 0, 17, 0, 0, 0, 104, 0, 0, 0, 176, 4, 0, 0 }),
};

test "fuzz: decodeControl takes any octets at any alignment" {
    try testing.fuzz({}, fuzzDecodeControl, .{ .corpus = &corpus });
}

test "fuzz driver: UDPIO_FUZZ (raw)" {
    try fuzz_driver.run(rawHarness, .{ .prefix = "UDPIO_FUZZ", .name = "udpio-raw" });
}

test "fuzz driver: UDPIO_FUZZ (structured)" {
    try fuzz_driver.run(structuredHarness, .{ .prefix = "UDPIO_FUZZ", .name = "udpio-structured" });
}

test "fuzz driver: UDPIO_FUZZ (encode)" {
    try fuzz_driver.run(encodeHarness, .{ .prefix = "UDPIO_FUZZ", .name = "udpio-encode" });
}

test "fuzz driver: UDPIO_FUZZ (socket)" {
    try fuzz_driver.run(socketHarness, .{ .prefix = "UDPIO_FUZZ", .name = "udpio-socket" });
}

test "fuzz harness: 600 seeds in every test run, and they get everywhere" {
    reach = @splat(0);
    for (0..600) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        rawHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("udpio raw seed {d}: {t}\n", .{ seed, err });
            return err;
        };
        structuredHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("udpio structured seed {d}: {t}\n", .{ seed, err });
            return err;
        };
        encodeHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("udpio encode seed {d}: {t}\n", .{ seed, err });
            return err;
        };
        // A panic has to name its seed too.
        errdefer std.debug.print("udpio socket seed {d}\n", .{seed});
        var own = std.Random.DefaultPrng.init(seed);
        var socket_rng: fuzz_driver.Rng = .{ .r = own.random() };
        try socketHarness(fuzz_driver.Rng, &socket_rng, testing.allocator);
    }
    for (reach, 0..) |n, i| if (n == 0) {
        std.debug.print("reach: label {t} never hit in 600 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
