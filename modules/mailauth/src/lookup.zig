// SPDX-License-Identifier: MIT

//! The caller's way to the DNS, one for all of this module and for `dkim`.

const std = @import("std");
const dkim = @import("dkim");
const netaddr = @import("netaddr");
const names = @import("names.zig");

pub const RecordType = enum { txt, a, aaaa, mx, ptr };

/// What a lookup found out about a name.
pub const Answer = enum {
    /// The name has records of the type asked for; each was given to the `Records`.
    records,
    /// NXDOMAIN.
    no_such_name,
    /// The name exists and has no record of this type.
    no_data,
    /// A failure that may pass: SERVFAIL, REFUSED, a timeout.
    temporary_failure,
};

/// Asks the DNS for the records of type `kind` at `name`, gives each one to `out` (following a
/// CNAME is the lookup's work), and says how it ended. `name` has no trailing dot, labels of 1
/// to 63 bytes, 253 in all, and only printable ASCII (a space is possible) without `\`; part of it may come from the
/// message, so quote it if it goes anywhere but into a DNS packet.
pub const Lookup = struct {
    context: ?*anyopaque = null,
    lookupFn: *const fn (context: ?*anyopaque, name: []const u8, kind: RecordType, out: *Records) Answer,

    pub fn ask(l: Lookup, name: []const u8, kind: RecordType, out: *Records) Answer {
        const answer = l.lookupFn(l.context, name, kind, out);
        return if (answer == .records and out.count == 0) .no_data else answer;
    }

    /// The same DNS for the `dkim` module. The result keeps the pointer. No TXT record, several
    /// of them (undefined in RFC 6376 §3.6.2.2) and one over the limit are all `none`.
    pub fn forDkim(l: *const Lookup) dkim.Lookup {
        return .{ .context = @constCast(l), .lookupFn = dkimTxt };
    }

    fn dkimTxt(context: ?*anyopaque, name: []const u8, buf: []u8) dkim.Answer {
        const l: *const Lookup = @ptrCast(@alignCast(context.?));
        var records: Records = .{ .want = .{ .text = .{ .buf = buf } } };
        switch (l.ask(name, .txt, &records)) {
            .records => {},
            .no_such_name, .no_data => return .none,
            .temporary_failure => return .temporary_failure,
        }
        const text = &records.want.text;
        if (text.matches != 1 or text.too_large) return .none;
        return .{ .record = text.value() };
    }
};

pub const max_names = 10;

/// Takes the records of an answer. It keeps only what the question needs, whatever the size of
/// the answer. A record of a type that was not asked for is ignored.
pub const Records = struct {
    want: Want,
    /// Records of the type asked for, kept or not.
    count: usize = 0,

    pub const Want = union(enum) {
        text: Text,
        address: Address,
        names: Names,
    };

    pub const Text = struct {
        buf: []u8,
        len: usize = 0,
        /// Whether a record is of the kind looked for, from its first bytes.
        keep: *const fn (head: []const u8) bool = any,
        matches: usize = 0,
        /// The first match did not fit into `buf`.
        too_large: bool = false,

        pub fn value(t: *const Text) []const u8 {
            return t.buf[0..t.len];
        }

        fn any(_: []const u8) bool {
            return true;
        }
    };

    pub const Address = struct {
        ip: netaddr.Ip,
        /// Leading bits that must agree.
        bits: u8,
        matched: bool = false,
    };

    /// The first `max_names` host names, those that cannot be asked for left out.
    pub const Names = struct {
        buf: [max_names][names.max_len]u8 = undefined,
        lens: [max_names]u8 = undefined,
        len: usize = 0,

        pub fn get(n: *const Names, i: usize) []const u8 {
            return n.buf[i][0..n.lens[i]];
        }
    };

    /// One TXT record, its character strings in order. They are joined with nothing between.
    pub fn txt(r: *Records, strings: []const []const u8) void {
        if (r.want != .text) return;
        const t = &r.want.text;
        r.count += 1;
        var head: [64]u8 = undefined;
        var n: usize = 0;
        for (strings) |s| {
            const take = @min(s.len, head.len - n);
            @memcpy(head[n..][0..take], s[0..take]);
            n += take;
        }
        if (!t.keep(head[0..n])) return;
        t.matches += 1;
        if (t.matches > 1) return;
        for (strings) |s| {
            if (s.len > t.buf.len - t.len) {
                t.too_large = true;
                return;
            }
            @memcpy(t.buf[t.len..][0..s.len], s);
            t.len += s.len;
        }
    }

    /// One A record.
    pub fn ip4(r: *Records, bytes: [4]u8) void {
        if (r.want == .address and r.want.address.ip == .v4) r.address(.{ .v4 = bytes });
    }

    /// One AAAA record.
    pub fn ip6(r: *Records, bytes: [16]u8) void {
        if (r.want == .address and r.want.address.ip == .v6) r.address(.{ .v6 = bytes });
    }

    fn address(r: *Records, ip: netaddr.Ip) void {
        r.count += 1;
        const w = &r.want.address;
        if (sameNetwork(w.ip, ip, w.bits)) w.matched = true;
    }

    /// One MX record. The order of preference does not matter here.
    pub fn mx(r: *Records, preference: u16, host: []const u8) void {
        _ = preference;
        r.addName(host);
    }

    /// One PTR record.
    pub fn ptr(r: *Records, host: []const u8) void {
        r.addName(host);
    }

    fn addName(r: *Records, host: []const u8) void {
        if (r.want != .names) return;
        const n = &r.want.names;
        r.count += 1;
        if (r.count > max_names) return;
        const name = names.withoutRoot(host);
        if (!names.canAsk(name)) return;
        @memcpy(n.buf[n.len][0..name.len], name);
        n.lens[n.len] = @intCast(name.len);
        n.len += 1;
    }
};

/// The first `bits` bits of two addresses of one family agree.
pub fn sameNetwork(a: netaddr.Ip, b: netaddr.Ip, bits: u8) bool {
    if (std.meta.activeTag(a) != std.meta.activeTag(b)) return false;
    const x = a.asSlice();
    const y = b.asSlice();
    std.debug.assert(bits <= x.len * 8);
    const whole = bits / 8;
    if (!std.mem.eql(u8, x[0..whole], y[0..whole])) return false;
    const rest: u3 = @intCast(bits % 8);
    if (rest == 0) return true;
    const mask = @as(u8, 0xff) << @intCast(@as(u4, 8) - rest);
    return (x[whole] ^ y[whole]) & mask == 0;
}

const testing = std.testing;

test "sameNetwork" {
    const a: netaddr.Ip = .{ .v4 = .{ 192, 0, 2, 129 } };
    try testing.expect(sameNetwork(a, .{ .v4 = .{ 192, 0, 2, 129 } }, 32));
    try testing.expect(!sameNetwork(a, .{ .v4 = .{ 192, 0, 2, 128 } }, 32));
    try testing.expect(sameNetwork(a, .{ .v4 = .{ 192, 0, 2, 128 } }, 31));
    try testing.expect(sameNetwork(a, .{ .v4 = .{ 192, 0, 2, 255 } }, 25));
    try testing.expect(!sameNetwork(a, .{ .v4 = .{ 192, 0, 2, 127 } }, 25));
    try testing.expect(sameNetwork(a, .{ .v4 = .{ 1, 2, 3, 4 } }, 0));
    try testing.expect(!sameNetwork(a, .{ .v6 = @splat(0) }, 0));
}

test "records: only what was asked for is counted and kept" {
    var buf: [8]u8 = undefined;
    var t: Records = .{ .want = .{ .text = .{ .buf = &buf } } };
    t.ip4(.{ 1, 2, 3, 4 });
    t.mx(1, "a.example");
    try testing.expectEqual(@as(usize, 0), t.count);
    t.txt(&.{ "abc", "", "defgh" });
    try testing.expectEqualStrings("abcdefgh", t.want.text.value());
    try testing.expect(!t.want.text.too_large);
    t.txt(&.{"x"});
    try testing.expectEqual(@as(usize, 2), t.want.text.matches);

    var big: Records = .{ .want = .{ .text = .{ .buf = &buf } } };
    big.txt(&.{ "abc", "defghi" });
    try testing.expect(big.want.text.too_large);

    var n: Records = .{ .want = .{ .names = .{} } };
    for (0..12) |_| n.ptr("A.example.");
    n.txt(&.{"x"});
    try testing.expectEqual(@as(usize, 12), n.count);
    try testing.expectEqual(@as(usize, 10), n.want.names.len);
    try testing.expectEqualStrings("A.example", n.want.names.get(9));
    var bad: Records = .{ .want = .{ .names = .{} } };
    bad.mx(0, ".");
    bad.mx(0, "a\nb.example");
    try testing.expectEqual(@as(usize, 2), bad.count);
    try testing.expectEqual(@as(usize, 0), bad.want.names.len);

    var v6: Records = .{ .want = .{ .address = .{ .ip = .{ .v6 = @splat(1) }, .bits = 128 } } };
    v6.ip4(.{ 1, 1, 1, 1 });
    try testing.expectEqual(@as(usize, 0), v6.count);
    v6.ip6(@splat(1));
    try testing.expect(v6.want.address.matched);
}

fn twoRecords(_: ?*anyopaque, name: []const u8, _: RecordType, out: *Records) Answer {
    if (std.mem.eql(u8, name, "down")) return .temporary_failure;
    if (std.mem.eql(u8, name, "none")) return .no_such_name;
    if (std.mem.eql(u8, name, "empty")) return .records;
    out.txt(&.{ "v=DKIM1;", " p=" });
    if (std.mem.eql(u8, name, "two")) out.txt(&.{"other"});
    return .records;
}

test "the same lookup answers dkim" {
    const l: Lookup = .{ .lookupFn = twoRecords };
    const d = l.forDkim();
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("v=DKIM1; p=", d.lookupFn(d.context, "one", &buf).record);
    try testing.expect(d.lookupFn(d.context, "two", &buf) == .none);
    try testing.expect(d.lookupFn(d.context, "none", &buf) == .none);
    try testing.expect(d.lookupFn(d.context, "empty", &buf) == .none);
    try testing.expect(d.lookupFn(d.context, "down", &buf) == .temporary_failure);
    try testing.expect(d.lookupFn(d.context, "one", buf[0..4]) == .none);
}
