// SPDX-License-Identifier: MIT

//! The Secret Service over a bus that answers from a script: every answer is
//! written in advance, what the client sent is read back message by message.

const std = @import("std");
const dbus = @import("dbus.zig");
const secretstore = @import("root.zig");
const builtin = @import("builtin");
const testing = std.testing;
const testkit = @import("testkit");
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

    /// `ReadAlias`: the collection's path, `/` for none.
    fn alias(p: *Peer, to: u32, path: []const u8) !void {
        try p.reply(to, "o", &.{.{ .s = path }});
    }

    /// `Collection.SearchItems`.
    fn hits(p: *Peer, to: u32, items: []const []const u8) !void {
        try p.reply(to, "ao", &.{.{ .paths = items }});
    }

    /// `Unlock` of one item that needs no window.
    fn opened(p: *Peer, to: u32, item: []const u8) !void {
        try p.reply(to, "aoo", &.{ .{ .paths = &.{item} }, .{ .s = "/" } });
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
        try c.initWith(p, gpa);
    }

    /// The bus allocates from `a`.
    fn initWith(c: *Client, p: *const Peer, a: std.mem.Allocator) !void {
        c.r = .fixed(p.out.items);
        c.sent = .init(gpa);
        errdefer c.sent.deinit();
        c.bus = try .open(a, &c.r, &c.sent.writer, 1000);
    }

    /// The body of the `n`th message the client sent (0: Hello); alignment counts from its start.
    fn bodyOf(c: *Client, n: usize) !dbus.Cursor {
        const text = c.sent.written();
        var at = std.mem.find(u8, text, "BEGIN\r\n").? + 7;
        var i: usize = 0;
        while (at < text.len) : (i += 1) {
            const body_len = std.mem.readInt(u32, text[at + 4 ..][0..4], .little);
            const fields_len = std.mem.readInt(u32, text[at + 12 ..][0..4], .little);
            const head = std.mem.alignForward(usize, 16 + fields_len, 8);
            if (i == n) return .{ .data = text[at + head ..][0..body_len] };
            at += head + body_len;
        }
        return error.TooFewCalls;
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
        try p.alias(3, "/c/default");
        try p.hits(4, &.{ "/c/1", "/c/2" });
        try p.opened(5, "/c/1");
        try p.secretIs(6, "hunter\x00\xff2");
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        const secret = (try service.getFrom(&c.bus, true, gpa, id)).?;
        defer secretstore.free(gpa, secret);
        try testing.expectEqualStrings("hunter\x00\xff2", secret);
        try c.expectMembers(&.{ "Hello", "OpenSession", "ReadAlias", "SearchItems", "Unlock", "GetSecret" });
    }
    {
        var p = try Peer.init();
        defer p.deinit();
        try p.session(2);
        try p.alias(3, "/c/default");
        try p.hits(4, &.{});
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectEqual(null, try service.getFrom(&c.bus, true, gpa, id));
    }
    for ([_]enum { opened, dismissed, quiet, refused }{ .opened, .dismissed, .quiet, .refused }) |how| {
        var p = try Peer.init();
        defer p.deinit();
        try p.session(2);
        try p.alias(3, "/c/default");
        try p.hits(4, &.{"/c/9"});
        try p.reply(5, "aoo", &.{ .{ .paths = &.{} }, .{ .s = "/p/1" } });
        try p.reply(6, "", &.{}); // AddMatch
        if (how == .refused) {
            try p.refuse(7, "org.freedesktop.DBus.Error.Failed");
        } else {
            try p.completed("/p/2", true); // another's window
            try p.completed("/p/1", how == .dismissed); // before the answer to Prompt
            try p.reply(7, "", &.{});
        }
        try p.secretIs(8, "x");
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        const got = service.getFrom(&c.bus, how != .quiet, gpa, id);
        switch (how) {
            .opened => {
                const secret = (try got).?;
                defer secretstore.free(gpa, secret);
                try testing.expectEqualStrings("x", secret);
                try c.expectMembers(&.{ "Hello", "OpenSession", "ReadAlias", "SearchItems", "Unlock", "AddMatch", "Prompt", "GetSecret" });
            },
            .dismissed => try testing.expectError(error.Dismissed, got),
            .quiet => {
                try testing.expectError(error.Locked, got);
                try c.expectMembers(&.{ "Hello", "OpenSession", "ReadAlias", "SearchItems", "Unlock" });
            },
            .refused => {
                try testing.expectError(error.Refused, got);
                try testing.expectEqualStrings("org.freedesktop.DBus.Error.Failed", c.bus.refusal());
            },
        }
    }
}

test "get and delete: only the default collection is searched, with `session` as the fallback" {
    // (an item of the same id in another collection is never asked for: the service is not
    // asked to search them all, `Service.SearchItems` is not called)
    for ([_]struct { default: []const u8, session: ?[]const u8, searched: []const u8 }{
        .{ .default = "/c/login", .session = null, .searched = "/c/login" },
        .{ .default = "/", .session = "/c/session", .searched = "/c/session" },
        .{ .default = "/c/login", .session = "/c/session", .searched = "/c/login" },
    }) |case| {
        var p = try Peer.init();
        defer p.deinit();
        try p.alias(2, case.default);
        var n: u32 = 3;
        if (case.session) |s| {
            if (std.mem.eql(u8, case.default, "/")) {
                try p.alias(n, s);
                n += 1;
            }
        }
        try p.hits(n, &.{});
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expect(!(try service.deleteFrom(&c.bus, false, id)));
        const sent = c.sent.written();
        try testing.expect(std.mem.find(u8, sent, case.searched) != null);
        try testing.expect(std.mem.find(u8, sent, "SearchItems") != null);
        try testing.expect(std.mem.find(u8, sent, "org.freedesktop.Secret.Collection") != null);
        // ReadAlias(s) is called once or twice, with the aliases in this order; SearchItems takes a{ss}
        try testing.expect(std.mem.find(u8, sent, "\x08\x01g\x00\x01s\x00") != null);
        try testing.expect(std.mem.find(u8, sent, "\x08\x01g\x00\x05a{ss}\x00") != null);
        var k = try c.bodyOf(1);
        try testing.expectEqualStrings("default", try k.string());
        if (std.mem.eql(u8, case.default, "/")) {
            k = try c.bodyOf(2);
            try testing.expectEqualStrings("session", try k.string());
        }
        if (case.session == null) try testing.expectEqual(@as(?usize, null), std.mem.find(u8, sent, "session"));
    }
    // no default and no session collection: nothing is found, and nothing is searched
    for ([_]bool{ true, false }) |get| {
        var p = try Peer.init();
        defer p.deinit();
        if (get) try p.session(2);
        try p.alias(if (get) 3 else 2, "/");
        try p.alias(if (get) 4 else 3, "/");
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        if (get) {
            try testing.expectEqual(null, try service.getFrom(&c.bus, false, gpa, id));
            try c.expectMembers(&.{ "Hello", "OpenSession", "ReadAlias", "ReadAlias" });
        } else {
            try testing.expect(!(try service.deleteFrom(&c.bus, false, id)));
            try c.expectMembers(&.{ "Hello", "ReadAlias", "ReadAlias" });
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
        try p.alias(2, "/c/default");
        if (there) {
            try p.hits(3, &.{"/c/1"});
            try p.opened(4, "/c/1");
        } else try p.hits(3, &.{});
        try p.reply(5, "o", &.{.{ .s = "/" }});
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectEqual(there, try service.deleteFrom(&c.bus, false, id));
        try c.expectMembers(if (there) &.{ "Hello", "ReadAlias", "SearchItems", "Unlock", "Delete" } else &.{ "Hello", "ReadAlias", "SearchItems" });
    }
}

test "answers that are cut short, too long or not D-Bus" {
    // every prefix and every changed byte of a good conversation: an error or
    // an answer, never a crash, never a leak
    var p = try Peer.init();
    defer p.deinit();
    try p.session(2);
    try p.alias(3, "/c/default");
    try p.hits(4, &.{ "/c/1", "/c/2" });
    try p.opened(5, "/c/1");
    try p.secretIs(6, "hunter2");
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

// ---- the review's kill tests (mutation run 2026-12-21) ---------------------------------------

/// An allocator that counts the frees of memory that still holds `secret_text`: a secret left behind.
const Spy = struct {
    secret_text: []const u8,
    leaked: usize = 0,

    fn allocator(s: *Spy) std.mem.Allocator {
        return .{ .ptr = s, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn alloc(_: *anyopaque, len: usize, a: std.mem.Alignment, ra: usize) ?[*]u8 {
        return gpa.rawAlloc(len, a, ra);
    }

    // (never in place: a grown buffer is a new one, freed through `free`)
    fn resize(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) bool {
        return false;
    }

    fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
        return null;
    }

    fn free(ctx: *anyopaque, memory: []u8, a: std.mem.Alignment, ra: usize) void {
        const s: *Spy = @ptrCast(@alignCast(ctx));
        if (std.mem.find(u8, memory, s.secret_text) != null) s.leaked += 1;
        gpa.rawFree(memory, a, ra);
    }
};

const secret_text = "hunter2-needle-0123";

/// `Allocator.free` overwrites what it frees with 0xaa in a safe build, before any allocator
/// sees it: a wipe cannot be told from none there. The tests that look at freed memory run
/// where that does not happen (ReleaseFast, ReleaseSmall).
fn freedBytesVisible() !void {
    if (std.debug.runtime_safety) return error.SkipZigTest;
}

test "a secret is wiped before its memory goes back (free, Body)" {
    try freedBytesVisible();
    var spy: Spy = .{ .secret_text = secret_text };
    const a = spy.allocator();
    // the spy does see a secret that is left behind
    const bare = try a.dupe(u8, "x" ++ secret_text ++ "y");
    a.free(bare);
    try testing.expectEqual(1, spy.leaked);
    spy.leaked = 0;

    const kept = try a.dupe(u8, "x" ++ secret_text ++ "y");
    secretstore.free(a, kept);
    try testing.expectEqual(0, spy.leaked);

    var body: dbus.Body = .{ .gpa = a };
    try body.reserve(64);
    try body.bytes(secret_text);
    body.deinit();
    try testing.expectEqual(0, spy.leaked);
}

test "an answer with a secret in it is wiped when it is let go" {
    try freedBytesVisible();
    var spy: Spy = .{ .secret_text = secret_text };
    var p = try Peer.init();
    defer p.deinit();
    try p.secretIs(2, secret_text);
    var c: Client = undefined;
    try c.initWith(&p, spy.allocator());
    defer c.deinit();
    var m = try c.bus.call(.{ .destination = "a.b", .path = "/a", .interface = "a.b", .member = "GetSecret" });
    try testing.expect(std.mem.find(u8, m.data, secret_text) != null);
    m.deinit(spy.allocator());
    try testing.expectEqual(0, spy.leaked);
}

test "a message that cannot be read is wiped before it is freed" {
    try freedBytesVisible();
    var spy: Spy = .{ .secret_text = secret_text };
    var p = try Peer.init();
    defer p.deinit();
    // a method return whose only header field has a type that is not known, then the secret
    var sizes: [12]u8 = undefined;
    std.mem.writeInt(u32, sizes[0..4], secret_text.len, .little);
    std.mem.writeInt(u32, sizes[4..8], 900, .little);
    std.mem.writeInt(u32, sizes[8..12], 4, .little);
    try p.out.appendSlice(gpa, &.{ 'l', 2, 0, 1 });
    try p.out.appendSlice(gpa, &sizes);
    try p.out.appendSlice(gpa, &.{ 1, 1, 'x', 0, 0, 0, 0, 0 });
    try p.out.appendSlice(gpa, secret_text);
    var c: Client = undefined;
    try c.initWith(&p, spy.allocator());
    defer c.deinit();
    try testing.expectError(error.BadMessage, c.bus.call(.{ .destination = "a.b", .path = "/a", .interface = "a.b", .member = "M" }));
    try testing.expectEqual(0, spy.leaked);
}

test "put: the body is sized in advance, so that no growth leaves a copy of the secret" {
    try freedBytesVisible();
    var buf: [900]u8 = @splat(0xA5);
    var spy: Spy = .{ .secret_text = buf[0..8] };
    for (8..buf.len) |n| {
        var p = try Peer.init();
        defer p.deinit();
        try p.session(2);
        try p.reply(3, "aoo", &.{ .{ .paths = &.{} }, .{ .s = "/" } });
        try p.reply(4, "oo", &.{ .{ .s = "/c/5" }, .{ .s = "/" } });
        var c: Client = undefined;
        try c.initWith(&p, spy.allocator());
        defer c.deinit();
        try service.putInto(&c.bus, false, id, "label", buf[0..n]);
        try testing.expectEqual(0, spy.leaked);
    }
}

/// `a{ss}` of `service` and `account`, exactly as long as it says (D-Bus: dict entries 8-aligned).
fn expectAttributes(k: *dbus.Cursor, service_name: []const u8, account: []const u8) !void {
    const end = try k.array(8);
    for ([_][]const u8{ "service", service_name, "account", account }, 0..) |want, i| {
        if (i % 2 == 0) try k.pad(8);
        try testing.expectEqualStrings(want, try k.string());
    }
    try testing.expectEqual(end, k.at);
}

test "get: the bodies of the calls" {
    // a locked item, asked for its unlock: Hello, OpenSession, ReadAlias, SearchItems, Unlock, AddMatch, Prompt, GetSecret
    const other: secretstore.Id = .{ .service = "abc", .account = "novak@db" };
    var p = try Peer.init();
    defer p.deinit();
    try p.session(2);
    try p.alias(3, "/c/default");
    try p.hits(4, &.{"/c/9"});
    try p.reply(5, "aoo", &.{ .{ .paths = &.{} }, .{ .s = "/p/1" } });
    try p.reply(6, "", &.{});
    try p.completed("/p/1", false);
    try p.reply(7, "", &.{});
    try p.secretIs(8, "x");
    var c: Client = undefined;
    try c.init(&p);
    defer c.deinit();
    const secret = (try service.getFrom(&c.bus, true, gpa, other)).?;
    secretstore.free(gpa, secret);

    // OpenSession(algorithm "plain", input v "s" "")
    var k = try c.bodyOf(1);
    try testing.expectEqualStrings("plain", try k.string());
    try testing.expectEqualStrings("s", try k.signature());
    try testing.expectEqualStrings("", try k.string());
    try testing.expect(k.done());
    // ReadAlias(s)
    k = try c.bodyOf(2);
    try testing.expectEqualStrings("default", try k.string());
    try testing.expect(k.done());
    // Collection.SearchItems(a{ss}), sent to the path ReadAlias answered
    try testing.expect(std.mem.find(u8, c.sent.written(), "/c/default\x00") != null);
    k = try c.bodyOf(3);
    try expectAttributes(&k, "abc", "novak@db");
    try testing.expect(k.done());
    // Unlock(ao)
    k = try c.bodyOf(4);
    const end = try k.array(4);
    try testing.expectEqualStrings("/c/9", try k.string());
    try testing.expectEqual(end, k.at);
    try testing.expect(k.done());
    // AddMatch(s), then Prompt(s window-id)
    k = try c.bodyOf(5);
    try testing.expectEqualStrings("type='signal',sender='org.freedesktop.secrets',interface='org.freedesktop.Secret.Prompt',member='Completed'", try k.string());
    try testing.expect(k.done());
    k = try c.bodyOf(6);
    try testing.expectEqualStrings("", try k.string());
    try testing.expect(k.done());
    // GetSecret(o session)
    k = try c.bodyOf(7);
    try testing.expectEqualStrings("/s/1", try k.string());
    try testing.expect(k.done());
}

test "put: a label longer than a message is refused before the bus is asked" {
    const label = try gpa.alloc(u8, dbus.max_message + 1);
    defer gpa.free(label);
    @memset(label, 'l');
    var p = try Peer.init();
    defer p.deinit();
    var c: Client = undefined;
    try c.init(&p);
    defer c.deinit();
    // The peer has no answer to give: asking it would be `BusFailed`.
    try testing.expectError(error.MessageTooLarge, service.putInto(&c.bus, false, id, label, "s3cret"));
}

test "put: the body, for every length of the label" {
    // the dict entries are 8-aligned wherever the label ends
    const label = "abcdefghijklmnop";
    for (0..label.len) |n| {
        var p = try Peer.init();
        defer p.deinit();
        try p.session(2);
        try p.reply(3, "aoo", &.{ .{ .paths = &.{} }, .{ .s = "/" } });
        try p.reply(4, "oo", &.{ .{ .s = "/c/5" }, .{ .s = "/" } });
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try service.putInto(&c.bus, false, id, label[0..n], "s3cret");
        try c.expectMembers(&.{ "Hello", "OpenSession", "Unlock", "CreateItem" });

        // Unlock(ao): the default collection
        var k = try c.bodyOf(2);
        const unlock_end = try k.array(4);
        try testing.expectEqualStrings("/org/freedesktop/secrets/aliases/default", try k.string());
        try testing.expectEqual(unlock_end, k.at);
        try testing.expect(k.done());

        // CreateItem(a{sv} (oayays) b)
        k = try c.bodyOf(3);
        const props_end = try k.array(8);
        try k.pad(8);
        try testing.expectEqualStrings("org.freedesktop.Secret.Item.Label", try k.string());
        try testing.expectEqualStrings("s", try k.signature());
        try testing.expectEqualStrings(label[0..n], try k.string());
        try k.pad(8);
        try testing.expectEqualStrings("org.freedesktop.Secret.Item.Attributes", try k.string());
        try testing.expectEqualStrings("a{ss}", try k.signature());
        try expectAttributes(&k, "Billing", "novak@db");
        try testing.expectEqual(props_end, k.at);
        try k.pad(8);
        try testing.expectEqualStrings("/s/1", try k.string());
        try testing.expectEqualStrings("", try k.bytes());
        try testing.expectEqualStrings("s3cret", try k.bytes());
        try testing.expectEqualStrings("text/plain; charset=utf8", try k.string());
        try testing.expect(try k.boolean());
        try testing.expect(k.done());
    }
}

test "put and delete: a prompt in the answer is shown, or the store is Locked" {
    for ([_]enum { quiet, dismissed, done }{ .quiet, .dismissed, .done }) |how| {
        {
            var p = try Peer.init();
            defer p.deinit();
            try p.session(2);
            try p.reply(3, "aoo", &.{ .{ .paths = &.{} }, .{ .s = "/" } });
            try p.reply(4, "oo", &.{ .{ .s = "/c/5" }, .{ .s = "/p/1" } });
            try p.reply(5, "", &.{}); // AddMatch
            try p.completed("/p/1", how == .dismissed);
            try p.reply(6, "", &.{}); // Prompt
            var c: Client = undefined;
            try c.init(&p);
            defer c.deinit();
            const got = service.putInto(&c.bus, how != .quiet, id, "l", "s3cret");
            switch (how) {
                .quiet => try testing.expectError(error.Locked, got),
                .dismissed => try testing.expectError(error.Dismissed, got),
                .done => try got,
            }
        }
        {
            var p = try Peer.init();
            defer p.deinit();
            try p.alias(2, "/c/default");
            try p.hits(3, &.{"/c/1"});
            try p.opened(4, "/c/1");
            try p.reply(5, "o", &.{.{ .s = "/p/1" }}); // Delete
            try p.reply(6, "", &.{}); // AddMatch
            try p.completed("/p/1", how == .dismissed);
            try p.reply(7, "", &.{}); // Prompt
            var c: Client = undefined;
            try c.init(&p);
            defer c.deinit();
            const got = service.deleteFrom(&c.bus, how != .quiet, id);
            switch (how) {
                .quiet => try testing.expectError(error.Locked, got),
                .dismissed => try testing.expectError(error.Dismissed, got),
                .done => try testing.expect(try got),
            }
        }
    }
}

test "a call the service refuses: Refused, and why (as far as it fits)" {
    {
        const why = "org.freedesktop.DBus.Error.ServiceUnknown";
        var p = try Peer.init();
        defer p.deinit();
        try p.refuse(2, why);
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectError(error.Refused, service.getFrom(&c.bus, false, gpa, id));
        try testing.expectEqualStrings(why, c.bus.refusal());
    }
    {
        // a name longer than the 255 bytes the protocol allows is cut, not trusted
        const long: [300]u8 = @splat('E');
        var p = try Peer.init();
        defer p.deinit();
        try p.refuse(2, &long);
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectError(error.Refused, service.getFrom(&c.bus, false, gpa, id));
        try testing.expectEqualStrings(long[0..255], c.bus.refusal());
    }
}

test "answers at the limit are read, one byte more is too large" {
    // the header alone: the body or the fields are promised, and then the stream ends
    const cases = [_]struct { u32, u32, anyerror }{
        .{ dbus.max_message, 0, error.BusFailed },
        .{ dbus.max_message + 1, 0, error.MessageTooLarge },
        .{ 0, dbus.max_message, error.BusFailed },
        .{ 0, dbus.max_message + 1, error.MessageTooLarge },
    };
    for (cases) |case| {
        var p = try Peer.init();
        defer p.deinit();
        var head: [16]u8 = @splat(0);
        head[0..4].* = .{ 'l', 2, 0, 1 };
        std.mem.writeInt(u32, head[4..8], case[0], .little);
        std.mem.writeInt(u32, head[8..12], 900, .little);
        std.mem.writeInt(u32, head[12..16], case[1], .little);
        try p.out.appendSlice(gpa, &head);
        var c: Client = undefined;
        try c.init(&p);
        defer c.deinit();
        try testing.expectError(case[2], c.bus.call(.{ .destination = "a.b", .path = "/a", .interface = "a.b", .member = "M" }));
    }
}

test "an answer's header: the sender, the signature, what it answers" {
    var p = try Peer.init();
    defer p.deinit();
    try p.message(2, 2, &.{.{ "\x07", ":1.42" }}, "s", &.{.{ .s = "x" }});
    var c: Client = undefined;
    try c.init(&p);
    defer c.deinit();
    var m = try c.bus.call(.{ .destination = "a.b", .path = "/a", .interface = "a.b", .member = "M" });
    defer m.deinit(gpa);
    try testing.expectEqualStrings(":1.42", m.sender);
    try testing.expectEqualStrings("s", m.signature);
    try testing.expectEqual(2, m.reply_serial);
    try testing.expectEqualStrings("x", try m.body.string());
}

test "dbus: a boolean is 0 or 1 (D-Bus Specification, BOOLEAN)" {
    for ([_]struct { u32, ?bool }{ .{ 0, false }, .{ 1, true }, .{ 2, null }, .{ 0x01000000, null }, .{ 0xffffffff, null } }) |case| {
        var le: [4]u8 = undefined;
        std.mem.writeInt(u32, &le, case[0], .little);
        var k: dbus.Cursor = .{ .data = &le };
        if (case[1]) |want| {
            try testing.expectEqual(want, try k.boolean());
        } else {
            try testing.expectError(error.BadMessage, k.boolean());
        }
    }
}

test "dbus: only a Unix address is a socket" {
    var buf: [108]u8 = undefined;
    const path = dbus.socketPath;
    try testing.expectEqual(null, path(&buf, "tcp:path=/x"));
    try testing.expectEqual(null, path(&buf, "tcp:abstract=/x"));
    try testing.expectEqualStrings("/b", path(&buf, "tcp:path=/x,host=a;unix:path=/b").?);
    // a key that is not the first one of a non-Unix address names no socket either
    try testing.expectEqual(null, path(&buf, "tcp:host=a,path=/x"));
    try testing.expectEqual(null, path(&buf, "tcp:host=a,abstract=/x"));
    try testing.expectEqualStrings("/b", path(&buf, "tcp:host=a,path=/x;unix:path=/b").?);
}

/// Reads what the client flushed, and only gives answers when it has flushed what they answer.
const Wire = struct {
    sunk: std.ArrayList(u8) = .empty,
    writer: std.Io.Writer,
    wbuf: [4096]u8 = undefined,
    reader: std.Io.Reader,
    rbuf: [4096]u8 = undefined,
    chunks: [2][]const u8,
    next: usize = 0,

    fn start(w: *Wire, chunks: [2][]const u8) void {
        w.* = .{
            .writer = .{ .vtable = &.{ .drain = drain }, .buffer = &w.wbuf, .end = 0 },
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &w.rbuf, .seek = 0, .end = 0 },
            .chunks = chunks,
        };
    }

    fn drain(wr: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const w: *Wire = @alignCast(@fieldParentPtr("writer", wr));
        w.sunk.appendSlice(gpa, wr.buffer[0..wr.end]) catch return error.WriteFailed;
        wr.end = 0;
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| {
            w.sunk.appendSlice(gpa, d) catch return error.WriteFailed;
            n += d.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            w.sunk.appendSlice(gpa, last) catch return error.WriteFailed;
            n += last.len;
        }
        return n;
    }

    /// Chunk 0 answers the AUTH line, chunk 1 the Hello call.
    fn ready(w: *const Wire, i: usize) bool {
        const s = w.sunk.items;
        if (i == 0) return std.mem.startsWith(u8, s, "\x00AUTH EXTERNAL ") and std.mem.endsWith(u8, s, "\r\n");
        const at = (std.mem.find(u8, s, "BEGIN\r\n") orelse return false) + 7;
        if (s.len < at + 16) return false;
        const body_len = std.mem.readInt(u32, s[at + 4 ..][0..4], .little);
        const fields_len = std.mem.readInt(u32, s[at + 12 ..][0..4], .little);
        return s.len >= at + std.mem.alignForward(usize, 16 + fields_len, 8) + body_len;
    }

    fn stream(r: *std.Io.Reader, wr: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const w: *Wire = @alignCast(@fieldParentPtr("reader", r));
        if (w.next >= w.chunks.len) return error.EndOfStream;
        if (!w.ready(w.next)) return error.ReadFailed;
        const part = limit.sliceConst(w.chunks[w.next]);
        w.next += 1;
        try wr.writeAll(part);
        return part.len;
    }
};

test "dbus: what is asked is flushed before its answer is waited for" {
    var p = try Peer.init();
    defer p.deinit();
    const ok = "OK 1234deadbeef\r\n";
    try testing.expectEqualStrings(ok, p.out.items[0..ok.len]);
    var w: Wire = undefined;
    w.start(.{ p.out.items[0..ok.len], p.out.items[ok.len..] });
    defer w.sunk.deinit(gpa);
    const bus = try dbus.Bus.open(gpa, &w.reader, &w.writer, 1000);
    _ = bus;
    try testing.expectEqual(2, w.next);
}

fn doOp(s: secretstore.Store, op: usize) anyerror!void {
    switch (op) {
        0 => if (try s.get(gpa, id)) |got| secretstore.free(gpa, got),
        1 => try s.put(id, "l", "secret"),
        else => _ = try s.delete(id),
    }
}

test "a bus that hangs up or answers badly: Unavailable or StoreFailed, and the link is closed" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const ts = @import("testsock.zig");
    var p = try Peer.init();
    defer p.deinit();
    try p.out.appendSlice(gpa, "xxxxxxxxxxxxxxxx"); // not a D-Bus message
    {
        // the bus hangs up after the AUTH line
        var nb: [96]u8 = undefined;
        const name = try ts.uniqueName(&nb, "hangup");
        var f: ts.Fake = undefined;
        try f.start(name, "");
        var ab: [128]u8 = undefined;
        const address = try std.mem.print(&ab, "unix:abstract={s}", .{name[1..]});
        const err = doOp(.{ .gpa = gpa, .io = testing.io, .bus = address, .prompt = false }, 0);
        _ = f.finish();
        try testing.expectError(error.Unavailable, err);
    }
    // get, put, delete: the answer to the first call is not D-Bus; the client must close its end
    for (0..3) |op| {
        var nb: [96]u8 = undefined;
        var tb: [8]u8 = undefined;
        const name = try ts.uniqueName(&nb, try std.mem.print(&tb, "op{d}", .{op}));
        var f: ts.Fake = undefined;
        try f.start(name, p.out.items);
        var ab: [128]u8 = undefined;
        const address = try std.mem.print(&ab, "unix:abstract={s}", .{name[1..]});
        const err = doOp(.{ .gpa = gpa, .io = testing.io, .bus = address, .prompt = false }, op);
        const hung_up = f.finish();
        try testing.expectError(error.StoreFailed, err);
        try testing.expect(hung_up);
    }
}

test "the limits are inclusive: the longest secret and id go on to the store" {
    if (builtin.os.tag != .linux) return error.SkipZigTest; // (Windows has a store: not touched here)
    const store: secretstore.Store = .{ .gpa = gpa, .io = testing.io, .bus = "unix:path=/nonexistent/bus" };
    const secret: [secretstore.max_secret]u8 = @splat('x');
    try testing.expectError(error.Unavailable, store.put(id, "l", &secret));
    const longest: [secretstore.max_id]u8 = @splat('a');
    for ([_]secretstore.Id{
        .{ .service = &longest, .account = "a" },
        .{ .service = "a", .account = &longest },
    }) |long| {
        try testing.expectError(error.Unavailable, store.get(gpa, long));
        try testing.expectError(error.Unavailable, store.put(long, "l", "x"));
        try testing.expectError(error.Unavailable, store.delete(long));
    }
}

// ---- Memory: the store for a caller's tests ---------------------------------------------------

test "Memory: put, get, replace, delete" {
    var mem: secretstore.Memory = .init(gpa);
    defer mem.deinit();
    const store = mem.store(testing.io);
    try testing.expectEqual(null, try store.get(gpa, id));
    try testing.expectEqual(false, try store.delete(id));
    try store.put(id, "label", "one");
    const a = (try store.get(gpa, id)).?;
    defer secretstore.free(gpa, a);
    try testing.expectEqualStrings("one", a);
    try store.put(id, "other label", "second, longer");
    const b = (try store.get(gpa, id)).?;
    defer secretstore.free(gpa, b);
    try testing.expectEqualStrings("second, longer", b);
    try testing.expectEqualStrings("one", a); // a result is the caller's own copy
    try testing.expectEqual(1, mem.count());
    try testing.expectEqual(true, try store.delete(id));
    try testing.expectEqual(0, mem.count());
    try testing.expectEqual(null, try store.get(gpa, id));
    try testing.expectEqual(false, try store.delete(id));
}

test "Memory: two ids never meet, whatever they hold" {
    var mem: secretstore.Memory = .init(gpa);
    defer mem.deinit();
    const store = mem.store(testing.io);
    // the same bytes split at another place, and a swapped pair
    const ids = [_]secretstore.Id{
        .{ .service = "a", .account = "b:c" },
        .{ .service = "a:b", .account = "c" },
        .{ .service = "ab", .account = "c" },
        .{ .service = "c", .account = "ab" },
        .{ .service = "a", .account = "bc" },
    };
    for (ids, 0..) |x, i| try store.put(x, "l", &.{@as(u8, 'A') + @as(u8, @intCast(i))});
    try testing.expectEqual(ids.len, mem.count());
    for (ids, 0..) |x, i| {
        const s = (try store.get(gpa, x)).?;
        defer secretstore.free(gpa, s);
        try testing.expectEqualSlices(u8, &.{@as(u8, 'A') + @as(u8, @intCast(i))}, s);
    }
    try testing.expectEqual(true, try store.delete(ids[1]));
    try testing.expectEqual(ids.len - 1, mem.count());
    for ([_]usize{ 0, 2, 3, 4 }) |i| {
        const s = (try store.get(gpa, ids[i])).?;
        secretstore.free(gpa, s);
    }
    try testing.expectEqual(null, try store.get(gpa, ids[1]));
}

test "Memory: the limits and errors of the real stores" {
    var mem: secretstore.Memory = .init(gpa);
    defer mem.deinit();
    const store = mem.store(testing.io);
    const long: [secretstore.max_id + 1]u8 = @splat('a');
    for ([_]secretstore.Id{
        .{ .service = "", .account = "a" },
        .{ .service = "a", .account = "" },
        .{ .service = "a\x00", .account = "b" },
        .{ .service = "a", .account = "b\x00c" },
        .{ .service = &long, .account = "a" },
        .{ .service = "a", .account = &long },
    }) |bad| {
        try testing.expectError(error.BadId, store.get(gpa, bad));
        try testing.expectError(error.BadId, store.put(bad, "l", "x"));
        try testing.expectError(error.BadId, store.delete(bad));
    }
    const big: [secretstore.max_secret + 1]u8 = @splat('p');
    try testing.expectError(error.BadSecret, store.put(id, "l", ""));
    try testing.expectError(error.BadSecret, store.put(id, "l", &big));
    try testing.expectEqual(0, mem.count());
    // the longest secret and id are kept
    try store.put(.{ .service = long[0..secretstore.max_id], .account = long[0..secretstore.max_id] }, "l", big[0..secretstore.max_secret]);
    const s = (try store.get(gpa, .{ .service = long[0..secretstore.max_id], .account = long[0..secretstore.max_id] })).?;
    defer secretstore.free(gpa, s);
    try testing.expectEqual(secretstore.max_secret, s.len);
}

test "Memory.fail: a program can test what it does without a store" {
    var mem: secretstore.Memory = .init(gpa);
    defer mem.deinit();
    const store = mem.store(testing.io);
    try store.put(id, "l", "kept");
    for ([_]secretstore.Error{ error.Unavailable, error.Locked, error.Dismissed, error.StoreFailed }) |e| {
        mem.fail = e;
        try testing.expectError(e, store.get(gpa, id));
        try testing.expectError(e, store.put(id, "l", "x"));
        try testing.expectError(e, store.delete(id));
        // the checks of the arguments come first, as with a real store
        try testing.expectError(error.BadSecret, store.put(id, "l", ""));
        try testing.expectError(error.BadId, store.get(gpa, .{ .service = "", .account = "a" }));
    }
    mem.fail = null;
    const s = (try store.get(gpa, id)).?; // nothing was changed meanwhile
    defer secretstore.free(gpa, s);
    try testing.expectEqualStrings("kept", s);
}

test "Memory: a failing allocator leaves no leak and no half-made entry" {
    const run = struct {
        fn f(a: std.mem.Allocator) !void {
            var mem: secretstore.Memory = .init(a);
            defer mem.deinit();
            const store = mem.store(testing.io);
            try store.put(id, "l", "first");
            try store.put(id, "l", "second");
            try store.put(.{ .service = "x", .account = "y" }, "l", "other");
            const s = (try store.get(a, id)).?;
            secretstore.free(a, s);
            _ = try store.delete(id);
        }
    }.f;
    try testing.checkAllAllocationFailures(gpa, run, .{});
}

test "Memory: concurrent callers" {
    var mem: secretstore.Memory = .init(gpa);
    defer mem.deinit();
    const store = mem.store(testing.io);
    const work = struct {
        fn f(st: secretstore.Store, n: u8) void {
            const own: secretstore.Id = .{ .service = "T", .account = &.{'a' + n} };
            for (0..200) |_| {
                st.put(own, "l", &.{n + 1}) catch @panic("put");
                const s = (st.get(gpa, own) catch @panic("get")) orelse @panic("lost");
                secretstore.free(gpa, s);
            }
        }
    }.f;
    var threads: [4]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, work, .{ store, @as(u8, @intCast(i)) });
    for (threads) |t| t.join();
    try testing.expectEqual(4, mem.count());
}

test "Memory: what is replaced, deleted or dropped is wiped" {
    try freedBytesVisible();
    var spy: Spy = .{ .secret_text = secret_text };
    var mem: secretstore.Memory = .init(spy.allocator());
    const store = mem.store(testing.io);
    // the secret of the first put is overwritten by a longer one
    try store.put(id, "l", "x" ++ secret_text ++ "y");
    try store.put(id, "l", "replaced");
    try testing.expectEqual(0, spy.leaked);
    try store.put(id, "l", "x" ++ secret_text ++ "y");
    try testing.expectEqual(true, try store.delete(id));
    try testing.expectEqual(0, spy.leaked);
    try store.put(id, "l", "x" ++ secret_text ++ "y");
    mem.deinit();
    try testing.expectEqual(0, spy.leaked);
}

test "a cursor built past its end is a bad message" {
    var c: dbus.Cursor = .{ .data = "ab", .at = 3 };
    try testing.expectError(error.BadMessage, c.take(0));
    try testing.expectError(error.BadMessage, c.take(1));
    try testing.expectError(error.BadMessage, c.int());
}

test "the serial number wraps to 1, not to 0" {
    var w_buf: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&w_buf);
    var bus: dbus.Bus = undefined;
    bus.gpa = gpa;
    bus.w = &w;
    bus.serial = std.math.maxInt(u32);
    try testing.expectEqual(@as(u32, 1), try bus.ask(.{ .destination = "d", .path = "/p", .interface = "i", .member = "m" }));
}

test "a canceled call fails as the bus does, and the cancel stays pending" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var path_buf: [std.Io.net.UnixAddress.max_len]u8 = undefined;
    const path = try std.mem.print(&path_buf, ".zig-cache/tmp/{s}/bus", .{&tmp.sub_path});
    // Listens and never answers: the handshake waits in its read.
    var server = try (try std.Io.net.UnixAddress.init(path)).listen(testing.io, .{});
    defer server.deinit(testing.io);
    var bus_buf: [256]u8 = undefined;
    const bus = try std.mem.print(&bus_buf, "unix:path={s}", .{path});

    const Body = struct {
        fn get(on: std.Io, address: []const u8) !void {
            const store: secretstore.Store = .{ .gpa = gpa, .io = on, .bus = address };
            try testing.expectError(error.Unavailable, store.get(gpa, id));
        }
    };
    const Connect = testkit.cancel.At("netConnectUnix");
    try Connect.arrivesAt(0, false, Body.get, .{ Connect.io(), bus });
    // The handshake: its write, then its read.
    const Talk = testkit.cancel.At("operate");
    try Talk.arrivesAt(0, false, Body.get, .{ Talk.io(), bus });
    try Talk.arrivesAt(1, false, Body.get, .{ Talk.io(), bus });
}
