// SPDX-License-Identifier: MIT

//! Deterministic fuzz harness (`SECRETSTORE_FUZZ=<runs>[,<seed>]`, testkit's driver; harness name
//! `secretstore-receive`).
//!
//! One good conversation with a fake bus (AUTH, Hello, OpenSession, ReadAlias, SearchItems, Unlock, GetSecret),
//! written here with its own small encoder (not with `Body`: a mistake in one would hide in
//! both), then damaged: cut short, bytes changed, bytes appended, or left as it is. The bus
//! reads it through `service.getFrom`, which goes through `Bus.receive` for every answer.
//! Properties:
//!   - no panic, no leak (the allocator passed in is the one the bus uses);
//!   - the untouched conversation gives the secret;
//!   - a conversation that ends early is an error;
//!   - when only the bytes of the secret itself change, the answer is still a secret of the same length.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const dbus = @import("dbus.zig");
const secretstore = @import("root.zig");
const fuzz_driver = testkit.fuzz.driver;

const id: secretstore.Id = .{ .service = "Billing", .account = "novak@db" };
const secret = "hunter2-secret";

const Label = enum { intact, cut, refused, accepted };

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

const Value = union(enum) { s: []const u8, g: []const u8, ay: []const u8, paths: []const []const u8 };

const Writer = struct {
    gpa: std.mem.Allocator,
    out: std.ArrayList(u8) = .empty,

    fn int(w: *Writer, list: *std.ArrayList(u8), v: u32) !void {
        while (list.items.len % 4 != 0) try list.append(w.gpa, 0);
        var x: [4]u8 = undefined;
        std.mem.writeInt(u32, &x, v, .little);
        try list.appendSlice(w.gpa, &x);
    }

    fn text(w: *Writer, list: *std.ArrayList(u8), s: []const u8) !void {
        try w.int(list, @intCast(s.len));
        try list.appendSlice(w.gpa, s);
        try list.append(w.gpa, 0);
    }

    /// A method return to call `reply_to`, little endian.
    fn reply(w: *Writer, reply_to: u32, sig: []const u8, values: []const Value) !void {
        var body: std.ArrayList(u8) = .empty;
        defer body.deinit(w.gpa);
        for (values) |v| switch (v) {
            .s => |x| try w.text(&body, x),
            .g => |x| {
                try body.append(w.gpa, @intCast(x.len));
                try body.appendSlice(w.gpa, x);
                try body.append(w.gpa, 0);
            },
            .ay => |x| {
                try w.int(&body, @intCast(x.len));
                try body.appendSlice(w.gpa, x);
            },
            .paths => |list| {
                try w.int(&body, 0);
                const at = body.items.len;
                for (list) |x| try w.text(&body, x);
                std.mem.writeInt(u32, body.items[at - 4 ..][0..4], @intCast(body.items.len - at), .little);
            },
        };
        var head: std.ArrayList(u8) = .empty;
        defer head.deinit(w.gpa);
        try head.appendSlice(w.gpa, &.{ 'l', 2, 0, 1 });
        try w.int(&head, @intCast(body.items.len));
        try w.int(&head, 900);
        try w.int(&head, 0);
        try head.appendSlice(w.gpa, &.{ 5, 1, 'u', 0 });
        try w.int(&head, reply_to);
        if (sig.len > 0) {
            while (head.items.len % 8 != 0) try head.append(w.gpa, 0);
            try head.appendSlice(w.gpa, &.{ 8, 1, 'g', 0, @intCast(sig.len) });
            try head.appendSlice(w.gpa, sig);
            try head.append(w.gpa, 0);
        }
        std.mem.writeInt(u32, head.items[12..16], @intCast(head.items.len - 16), .little);
        while (head.items.len % 8 != 0) try head.append(w.gpa, 0);
        try w.out.appendSlice(w.gpa, head.items);
        try w.out.appendSlice(w.gpa, body.items);
    }
};

fn conversation(w: *Writer) !void {
    try w.out.appendSlice(w.gpa, "OK 1234deadbeef\r\n");
    try w.reply(1, "s", &.{.{ .s = ":1.7" }});
    try w.reply(2, "vo", &.{ .{ .g = "s" }, .{ .s = "" }, .{ .s = "/s/1" } });
    try w.reply(3, "o", &.{.{ .s = "/c" }}); // ReadAlias
    try w.reply(4, "ao", &.{.{ .paths = &.{"/c/1"} }}); // Collection.SearchItems
    try w.reply(5, "aoo", &.{ .{ .paths = &.{"/c/1"} }, .{ .s = "/" } }); // Unlock
    try w.reply(6, "(oayays)", &.{ .{ .s = "/s/1" }, .{ .ay = "" }, .{ .ay = secret }, .{ .s = "text/plain" } });
}

/// What `getFrom` makes of `data`.
fn talk(gpa: std.mem.Allocator, data: []const u8) !?[]u8 {
    var r: std.Io.Reader = .fixed(data);
    var sent: std.Io.Writer.Allocating = .init(gpa);
    defer sent.deinit();
    var bus = try dbus.Bus.open(gpa, &r, &sent.writer, 1000);
    return try secretstore.service.getFrom(&bus, false, gpa, id);
}

pub fn fuzzReceive(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var w: Writer = .{ .gpa = gpa };
    defer w.out.deinit(gpa);
    try conversation(&w);
    const good = w.out.items;
    const at_secret = std.mem.find(u8, good, secret).?;

    var bytes: std.ArrayList(u8) = .empty;
    defer bytes.deinit(gpa);
    try bytes.appendSlice(gpa, good);
    var only_secret = true;
    var cut = false;
    var damaged = false;
    switch (src.index(5)) {
        0 => {},
        1 => {
            // ends early: every prefix is a conversation that stops
            bytes.shrinkRetainingCapacity(src.index(good.len));
            cut = true;
        },
        2 => {
            for (0..1 + src.index(3)) |_| {
                const at = src.index(good.len);
                const v: u8 = switch (src.index(5)) {
                    0 => 0,
                    1 => 0xff,
                    2 => 0x80,
                    3 => 'B',
                    else => @intCast(src.index(256)),
                };
                if (bytes.items[at] != v) damaged = true;
                bytes.items[at] = v;
                if (at < at_secret or at >= at_secret + secret.len) only_secret = false;
            }
        },
        3 => {
            // inside the secret only
            const at = at_secret + src.index(secret.len);
            bytes.items[at] ^= @intCast(1 + src.index(255));
            damaged = true;
        },
        else => {
            // bytes after the last answer are never read
            for (0..1 + src.index(8)) |_| try bytes.append(gpa, @intCast(src.index(256)));
        },
    }

    const got = talk(gpa, bytes.items) catch |err| {
        if (!damaged and !cut) return err;
        if (cut) mark(.cut) else mark(.refused);
        if (damaged and only_secret) return error.SecretBytesRefused;
        return;
    };
    if (got) |s| {
        defer secretstore.free(gpa, s);
        if (cut) return error.ShortConversationAccepted;
        if (only_secret) {
            if (s.len != secret.len) return error.SecretLengthChanged;
        }
        if (!damaged) {
            if (!std.mem.eql(u8, s, secret)) return error.SecretChanged;
            mark(.intact);
        } else mark(.accepted);
    } else {
        if (!damaged) return error.SecretLost;
        if (only_secret) return error.SecretLost;
        mark(.accepted);
    }
}

fn fuzzReceiveSmith(_: void, smith: *testing.Smith) !void {
    try fuzzReceive(testing.Smith, smith, testing.allocator);
}

test "fuzz: Bus.receive over a damaged conversation" {
    try testing.fuzz({}, fuzzReceiveSmith, .{});
}

test "fuzz driver: SECRETSTORE_FUZZ" {
    try fuzz_driver.runAll(.{.{ fuzzReceive, .{ .prefix = "SECRETSTORE_FUZZ", .name = "secretstore-receive" } }});
}

test "fuzz harness: 2000 seeds reach every label" {
    counts = @splat(0);
    for (0..2000) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        fuzzReceive(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit in 2000 seeds\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        return error.HarnessDoesNotReach;
    };
}
