// SPDX-License-Identifier: MIT

//! What a server got from each address and sent there, counted on the wire by the tests themselves. The server's own
//! counters are not asked, and neither is what it takes for proved.

const std = @import("std");
const api = @import("api.zig");

pub const Error = error{
    /// More went to an address that has proved nothing than its factor allows.
    Amplification,
};

/// The IP and UDP headers around each datagram.
fn headers(a: *const api.Address) u64 {
    return switch (a.*) {
        .ip4 => 28,
        .ip6 => 48,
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
    /// A datagram that left there after that has arrived. Before it nobody can know that anybody is there.
    proved: bool = false,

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
        const h: u64 = if (factor == 3) 0 else headers(&p.addr);
        if (p.out + p.out_count * h <= factor * (p.in + p.in_count * h)) return;
        return error.Amplification;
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
