// SPDX-License-Identifier: MIT

//! The Secret Service over a bus that answers from a script: every answer is
//! written in advance, what the client sent is read back message by message.

const std = @import("std");
const dbus = @import("dbus.zig");
const secretstore = @import("root.zig");
const testing = std.testing;
const gpa = testing.allocator;
const service = secretstore.service;
const id: secretstore.Id = .{ .service = "Billing", .account = "novak@db" };

const Peer = struct {
    out: std.ArrayList(u8) = .empty,
    endian: std.lang.Endian = .little,

    fn init() !Peer {
        var p: Peer = .{};
        try p.out.appendSlice(gpa, "OK 1234deadbeef\r\n");
        try p.reply(1, "s", &.{.{ .s = ":1.7" }});
        return p;
    }

    fn deinit(p: *Peer) void {
        p.out.deinit(gpa);
    }

    const Value = union(enum) { s: []const u8, g: []const u8, ay: []const u8, b: bool, paths: []const []const u8, pad8 };

    fn int(p: *Peer, list: *std.ArrayList(u8), v: u32) !void {
        while (list.items.len % 4 != 0) try list.append(gpa, 0);
        var x: [4]u8 = undefined;
        std.mem.writeInt(u32, &x, v, p.endian);
        try list.appendSlice(gpa, &x);
    }

    fn text(p: *Peer, list: *std.ArrayList(u8), s: []const u8) !void {
        try p.int(list, @intCast(s.len));
        try list.appendSlice(gpa, s);
        try list.append(gpa, 0);
    }

    /// Written here, not with `Body`: a mistake in one would hide in both.
    fn message(p: *Peer, kind: u8, reply_to: u32, named: []const [2][]const u8, sig: []const u8, values: []const Value) !void {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(gpa);
        for (values) |v| switch (v) {
            .s => |x| try p.text(&body, x),
            .g => |x| {
                try body.append(gpa, @intCast(x.len));
                try body.appendSlice(gpa, x);
                try body.append(gpa, 0);
            },
            .ay => |x| {
                try p.int(&body, @intCast(x.len));
                try body.appendSlice(gpa, x);
            },
            .b => |x| try p.int(&body, @intFromBool(x)),
            .pad8 => while (body.items.len % 8 != 0) try body.append(gpa, 0),
            .paths => |list| {
                try p.int(&body, 0);
                const at = body.items.len;
                for (list) |x| try p.text(&body, x);
                std.mem.writeInt(u32, body.items[at - 4 ..][0..4], @intCast(body.items.len - at), p.endian);
            },
        };
        var head: std.ArrayList(u8) = .empty;
        defer head.deinit(gpa);
        try head.appendSlice(gpa, &.{ if (p.endian == .little) 'l' else 'B', kind, 0, 1 });
        try p.int(&head, @intCast(body.items.len));
        try p.int(&head, 900);
        try p.int(&head, 0);
        if (reply_to != 0) {
            try head.appendSlice(gpa, &.{ 5, 1, 'u', 0 });
            try p.int(&head, reply_to);
        }
        for (named) |f| {
            while (head.items.len % 8 != 0) try head.append(gpa, 0);
            try head.appendSlice(gpa, &.{ f[0][0], 1, if (f[0][0] == 1) 'o' else 's', 0 });
            try p.text(&head, f[1]);
        }
        if (sig.len > 0) {
            while (head.items.len % 8 != 0) try head.append(gpa, 0);
            try head.appendSlice(gpa, &.{ 8, 1, 'g', 0, @intCast(sig.len) });
            try head.appendSlice(gpa, sig);
            try head.append(gpa, 0);
        }
        std.mem.writeInt(u32, head.items[12..16], @intCast(head.items.len - 16), p.endian);
        while (head.items.len % 8 != 0) try head.append(gpa, 0);
        try p.out.appendSlice(gpa, head.items);
        try p.out.appendSlice(gpa, body.items);
    }

    fn reply(p: *Peer, to: u32, sig: []const u8, values: []const Value) !void {
        try p.message(2, to, &.{}, sig, values);
    }

    fn refuse(p: *Peer, to: u32, why: []const u8) !void {
        try p.message(3, to, &.{.{ "\x04", why }}, "s", &.{.{ .s = "no" }});
    }

    fn completed(p: *Peer, path: []const u8, dismissed: bool) !void {
        try p.message(4, 0, &.{ .{ "\x01", path }, .{ "\x02", "org.freedesktop.Secret.Prompt" }, .{ "\x03", "Completed" } }, "bv", &.{ .{ .b = dismissed }, .{ .g = "s" }, .{ .s = "" } });
    }

    fn session(p: *Peer, to: u32) !void {
        try p.reply(to, "vo", &.{ .{ .g = "s" }, .{ .s = "" }, .{ .s = "/s/1" } });
    }

    fn found(p: *Peer, to: u32, open: []const []const u8, locked: []const []const u8) !void {
        try p.reply(to, "aoao", &.{ .{ .paths = open }, .{ .paths = locked } });
    }

    fn secretIs(p: *Peer, to: u32, secret: []const u8) !void {
        try p.reply(to, "(oayays)", &.{ .{ .s = "/s/1" }, .{ .ay = "" }, .{ .ay = secret }, .{ .s = "text/plain" } });
    }
};

/// A client on the script; `sent` is what it wrote.
const Client = struct {
    r: std.Io.Reader,
    sent: std.Io.Writer.Allocating,
    bus: dbus.Bus,

    fn init(c: *Client, p: *const Peer) !void {
        c.r = .fixed(p.out.items);
        c.sent = .init(gpa);
        errdefer c.sent.deinit();
        c.bus = try .open(gpa, &c.r, &c.sent.writer, 1000);
    }

    fn deinit(c: *Client) void {
        c.sent.deinit();
    }

    fn expectMembers(c: *Client, want: []const []const u8) !void {
        const text = c.sent.written();
        var at = std.mem.find(u8, text, "BEGIN\r\n").? + 7;
        for (want) |w| {
            if (at >= text.len) return error.TooFewCalls;
            const body_len = std.mem.readInt(u32, text[at + 4 ..][0..4], .little);
            const fields_len = std.mem.readInt(u32, text[at + 12 ..][0..4], .little);
            const all = std.mem.alignForward(usize, 16 + fields_len, 8) + body_len;
            // field 3 (member), type s
            const needle = std.mem.find(u8, text[at..][0..all], "\x03\x01s\x00").? + 4;
            const n = std.mem.readInt(u32, text[at + needle ..][0..4], .little);
            try testing.expectEqualStrings(w, text[at + needle + 4 ..][0..n]);
            at += all;
        }
        try testing.expectEqual(text.len, at);
    }
};

test "dbus: the address of the session bus" {
    var buf: [108]u8 = undefined;
    const path = dbus.socketPath;
    try testing.expectEqualStrings("/run/user/1000/bus", path(&buf, "unix:path=/run/user/1000/bus").?);
    try testing.expectEqualStrings("/run/a b", path(&buf, "unix:guid=12,path=/run/a%20b").?);
    try testing.expectEqualStrings("\x00/tmp/dbus-x", path(&buf, "unix:abstract=/tmp/dbus-x,guid=1").?);
    try testing.expectEqualStrings("/b", path(&buf, "tcp:host=a,port=1;unix:path=/b").?);
    for ([_][]const u8{ "", "disabled:", "unix:", "unix:path=", "unix:path=/a%2", "unix:path=/a%zz", "unix:tmpdir=/tmp", "unix:path=/%" }) |bad| {
        try testing.expectEqual(null, path(&buf, bad));
    }
    var small: [4]u8 = undefined;
    try testing.expectEqual(null, path(&small, "unix:path=/long"));
    try testing.expectEqual(null, path(&small, "unix:abstract=/long"));
}

test "dbus: the handshake, and a bus that does not let in" {
    var p = try Peer.init();
    defer p.deinit();
    var c: Client = undefined;
    try c.init(&p);
    defer c.deinit();
    // the user id in hex of its decimal digits (D-Bus Specification, § "EXTERNAL")
    try testing.expectStringStartsWith(c.sent.written(), "\x00AUTH EXTERNAL 31303030\r\nBEGIN\r\n");
    try c.expectMembers(&.{"Hello"});

    for ([_][]const u8{ "REJECTED EXTERNAL\r\n", "", "OK" }) |answer| {
        var r: std.Io.Reader = .fixed(answer);
        var sent: std.Io.Writer.Allocating = .init(gpa);
        defer sent.deinit();
        try testing.expectError(error.BusFailed, dbus.Bus.open(gpa, &r, &sent.writer, 0));
    }
}

test "get: an open item, one that is not there, a locked one" {
    for ([_]std.lang.Endian{ .little, .big }) |endian| {
        var p = try Peer.init();
        defer p.deinit();
        p.endian = endian;
        // (a signal and somebody's late answer between are dropped)
        try p.completed("/other", false);
        try p.reply(77, "", &.{});
        try p.session(2);
        try p.found(3, &.{ "/c/1", "/c/2" }, &.{});
        try p.secretIs(4, "hunter\x00\xff2");
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        const secret = (try service.getFrom(&c.bus, true, gpa, id)).?;
        defer secretstore.free(gpa, secret);
        try testing.expectEqualStrings("hunter\x00\xff2", secret);
        try c.expectMembers(&.{ "Hello", "OpenSession", "SearchItems", "GetSecret" });
    }
    {
        var p = try Peer.init();
        defer p.deinit();
        try p.session(2);
        try p.found(3, &.{}, &.{});
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectEqual(null, try service.getFrom(&c.bus, true, gpa, id));
    }
    for ([_]enum { opened, dismissed, quiet, refused }{ .opened, .dismissed, .quiet, .refused }) |how| {
        var p = try Peer.init();
        defer p.deinit();
        try p.session(2);
        try p.found(3, &.{}, &.{"/c/9"});
        try p.reply(4, "aoo", &.{ .{ .paths = &.{} }, .{ .s = "/p/1" } });
        try p.reply(5, "", &.{}); // AddMatch
        if (how == .refused) {
            try p.refuse(6, "org.freedesktop.DBus.Error.Failed");
        } else {
            try p.completed("/p/2", true); // another's window
            try p.completed("/p/1", how == .dismissed); // before the answer to Prompt
            try p.reply(6, "", &.{});
        }
        try p.secretIs(7, "x");
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        const got = service.getFrom(&c.bus, how != .quiet, gpa, id);
        switch (how) {
            .opened => {
                const secret = (try got).?;
                defer secretstore.free(gpa, secret);
                try testing.expectEqualStrings("x", secret);
                try c.expectMembers(&.{ "Hello", "OpenSession", "SearchItems", "Unlock", "AddMatch", "Prompt", "GetSecret" });
            },
            .dismissed => try testing.expectError(error.Dismissed, got),
            .quiet => {
                try testing.expectError(error.Locked, got);
                try c.expectMembers(&.{ "Hello", "OpenSession", "SearchItems", "Unlock" });
            },
            .refused => {
                try testing.expectError(error.Refused, got);
                try testing.expectEqualStrings("org.freedesktop.DBus.Error.Failed", c.bus.refusal());
            },
        }
    }
}

test "put: into the default collection, in place of the old one" {
    var p = try Peer.init();
    defer p.deinit();
    try p.session(2);
    try p.reply(3, "aoo", &.{ .{ .paths = &.{"/org/freedesktop/secrets/collection/login"} }, .{ .s = "/" } });
    try p.reply(4, "oo", &.{ .{ .s = "/c/5" }, .{ .s = "/" } });
    var c: Client = undefined;
    try c.init(&p);
    defer c.deinit();
    try service.putInto(&c.bus, false, id, "Billing: novak", "s3cret");
    try c.expectMembers(&.{ "Hello", "OpenSession", "Unlock", "CreateItem" });
    const sent = c.sent.written();
    // the last message's body, read as a{sv}(oayays)b
    const at = std.mem.findLast(u8, sent, "Item.Label").? - "org.freedesktop.Secret.".len - 12; // (two lengths and the padding)
    var k: dbus.Cursor = .{ .data = sent[at..] };
    const end = try k.array(8);
    try testing.expectEqualStrings("org.freedesktop.Secret.Item.Label", try k.string());
    try testing.expectEqualStrings("s", try k.signature());
    try testing.expectEqualStrings("Billing: novak", try k.string());
    try k.pad(8);
    try testing.expectEqualStrings("org.freedesktop.Secret.Item.Attributes", try k.string());
    try testing.expectEqualStrings("a{ss}", try k.signature());
    try testing.expectEqual(end, try k.array(8));
    for ([_][]const u8{ "service", "Billing", "account", "novak@db" }, 0..) |want, i| {
        if (i % 2 == 0) try k.pad(8);
        try testing.expectEqualStrings(want, try k.string());
    }
    try testing.expectEqual(end, k.at);
    try k.pad(8);
    try testing.expectEqualStrings("/s/1", try k.string());
    try testing.expectEqualStrings("", try k.bytes());
    try testing.expectEqualStrings("s3cret", try k.bytes());
    try testing.expectEqualStrings("text/plain; charset=utf8", try k.string());
    try testing.expect(try k.boolean());
    try testing.expect(k.done());
}

test "delete: what is there, what is not" {
    for ([_]bool{ true, false }) |there| {
        var p = try Peer.init();
        defer p.deinit();
        if (there) try p.found(2, &.{"/c/1"}, &.{}) else try p.found(2, &.{}, &.{});
        try p.reply(3, "o", &.{.{ .s = "/" }});
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectEqual(there, try service.deleteFrom(&c.bus, false, id));
        try c.expectMembers(if (there) &.{ "Hello", "SearchItems", "Delete" } else &.{ "Hello", "SearchItems" });
    }
}

test "answers that are cut short, too long or not D-Bus" {
    // every prefix and every changed byte of a good conversation: an error or
    // an answer, never a crash, never a leak
    var p = try Peer.init();
    defer p.deinit();
    try p.session(2);
    try p.found(3, &.{"/c/1"}, &.{"/c/2"});
    try p.secretIs(4, "hunter2");
    const good = p.out.items;
    for (0..good.len) |n| {
        var cut: Peer = .{ .out = .fromOwnedSlice(try gpa.dupe(u8, good[0..n])) };
        defer cut.deinit();
        try testing.expect(std.meta.isError(talk(&cut)));
    }
    for (0..good.len) |at| for ([_]u8{ 0, 1, 0x7f, 0x80, 0xff, 'B' }) |v| {
        var bad: Peer = .{ .out = .fromOwnedSlice(try gpa.dupe(u8, good)) };
        defer bad.deinit();
        bad.out.items[at] = v;
        talk(&bad) catch {};
    };
}

fn talk(p: *const Peer) !void {
    var c: Client = undefined;
    try c.init(p);
    defer c.deinit();
    const secret = (try service.getFrom(&c.bus, false, gpa, id)) orelse return;
    secretstore.free(gpa, secret);
}

test "the limits of a secret, and no store at all" {
    const store: secretstore.Store = .{ .gpa = gpa, .io = testing.io, .bus = "disabled:" };
    try testing.expectError(error.BadSecret, store.put(id, "l", ""));
    try testing.expectError(error.BadSecret, store.put(id, "l", &@as([secretstore.max_secret + 1]u8, @splat('x'))));
    if (@import("builtin").os.tag != .linux) return; // (Windows has a store: not touched here)
    try testing.expectError(error.Unavailable, store.get(gpa, id));
    try testing.expectError(error.Unavailable, store.put(id, "l", "x"));
    try testing.expectError(error.Unavailable, store.delete(id));
    const gone: secretstore.Store = .{ .gpa = gpa, .io = testing.io, .bus = "unix:path=/nonexistent/bus" };
    try testing.expectError(error.Unavailable, gone.get(gpa, id));
}
