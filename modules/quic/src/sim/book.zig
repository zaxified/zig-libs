// SPDX-License-Identifier: MIT

//! What a server got from each address and sent there, counted on the wire by the tests themselves. The server's own
//! counters are not asked, and neither is what it takes for proved.

const std = @import("std");
const api = @import("api.zig");

pub const Error = error{
    /// More went to an address that has proved nothing than its factor allows.
    Amplification,
};

/// The IP and UDP headers around each datagram. Behind a socket for both families IPv4 is `::ffff:a.b.c.d`, and travels as IPv4.
pub fn headers(a: *const api.Address) u64 {
    return switch (a.*) {
        .ip4 => 28,
        .ip6 => |x| if (std.mem.allEqual(u8, x.bytes[0..10], 0) and std.mem.allEqual(u8, x.bytes[10..12], 0xff)) 28 else 48,
    };
}

/// One address.
pub const Page = struct {
    addr: api.Address,
    in: u64 = 0,
    out: u64 = 0,
    /// Datagrams.
    in_count: u64 = 0,
    out_count: u64 = 0,
    /// Something of the server's arrived there, at its client.
    heard: bool = false,
    /// The number of the newest datagram in the air at that moment (`Town.seq`).
    heard_at: u64 = 0,
    /// A datagram that left there after that has arrived, or one that this client sent after that from elsewhere: an answer proves
    /// the address its question went to, whatever way it comes (RFC 9000 §8.2.3). Before it nobody can know that anybody is there.
    proved: bool = false,

    pub fn hears(p: *Page, at: u64) void {
        if (!p.heard) p.heard_at = at;
        p.heard = true;
    }

    pub fn received(p: *Page, len: usize) void {
        p.in += len;
        p.in_count += 1;
    }

    pub fn sent(p: *Page, len: usize) void {
        if (p.proved) return;
        p.out += len;
        p.out_count += 1;
    }

    /// `factor` is that of the server. With 3 the rule is that of RFC 9000 §8.1, of payloads; below it headers count.
    pub fn check(p: *const Page, factor: u8) Error!void {
        if (p.proved) return;
        const in, const out = p.sums(factor);
        if (out > factor * in) return error.Amplification;
    }

    /// What came and what went, as the limit counts it.
    pub fn sums(p: *const Page, factor: u8) [2]u64 {
        const h: u64 = if (factor == 3) 0 else headers(&p.addr);
        return .{ p.in + p.in_count * h, p.out + p.out_count * h };
    }

    pub fn print(p: *const Page) void {
        std.debug.print("{f}: {d} octets in {d} datagrams came, {d} in {d} went\n", .{ p.addr, p.in, p.in_count, p.out, p.out_count });
    }
};

pub const Book = struct {
    gpa: std.mem.Allocator,
    factor: u8,
    pages: std.ArrayList(Page) = .empty,
    /// Datagrams that went to addresses that had proved nothing.
    watched: u64 = 0,

    pub fn deinit(b: *Book) void {
        b.pages.deinit(b.gpa);
    }

    pub fn page(b: *Book, a: *const api.Address) error{OutOfMemory}!*Page {
        for (b.pages.items) |*p| if (p.addr.eql(a)) return p;
        try b.pages.append(b.gpa, .{ .addr = a.* });
        return &b.pages.items[b.pages.items.len - 1];
    }

    pub fn sent(b: *Book, to: *const api.Address, len: usize) (error{OutOfMemory} || Error)!void {
        const p = try b.page(to);
        b.watched += @intFromBool(!p.proved);
        p.sent(len);
        return p.check(b.factor);
    }
};

test "book: as many octets in more datagrams are more with a factor of 1, and with 3 they are not" {
    var p: Page = .{ .addr = api.address(1, 1) };
    p.received(100);
    p.sent(50);
    try p.check(1);
    p.sent(50);
    try std.testing.expectError(error.Amplification, p.check(1));
    try p.check(3);
    p.sent(200);
    try p.check(3);
    p.sent(1);
    try std.testing.expectError(error.Amplification, p.check(3));
    // Once it has proved itself nothing is counted any more.
    p.proved = true;
    p.sent(1 << 20);
    try p.check(1);
    try std.testing.expectEqual(@as(u64, 301), p.out);
}

test "book: headers are those of the family that is on the wire" {
    var six: api.Address = .{ .ip6 = .{ .bytes = @splat(0), .port = 1 } };
    try std.testing.expectEqual(@as(u64, 48), headers(&six));
    six.ip6.bytes[10] = 0xff;
    try std.testing.expectEqual(@as(u64, 48), headers(&six));
    var p: Page = .{ .addr = six };
    p.received(100);
    p.sent(26);
    p.sent(26);
    try p.check(1);
    p.sent(0);
    try std.testing.expectError(error.Amplification, p.check(1));
    six.ip6.bytes[11] = 0xff;
    try std.testing.expectEqual(@as(u64, 28), headers(&six));
}
