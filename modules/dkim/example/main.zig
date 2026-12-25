// SPDX-License-Identifier: MIT

//! Sign a message with an Ed25519 key and verify it, with the key record held in memory in
//! place of the DNS.

const std = @import("std");
const dkim = @import("dkim");
const Ed25519 = std.crypto.sign.Ed25519;

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

const Zone = struct {
    record: []const u8,

    fn lookup(context: ?*anyopaque, name: []const u8, _: []u8) dkim.Answer {
        const zone: *const Zone = @ptrCast(@alignCast(context.?));
        if (!std.mem.eql(u8, name, "s2026._domainkey.example.com")) return .none;
        return .{ .record = zone.record };
    }
};

const message =
    "From: Joe <joe@example.com>\r\n" ++
    "To: Suzie <suzie@example.net>\r\n" ++
    "Subject: Is dinner ready?\r\n" ++
    "\r\n" ++
    "We lost the game.\r\n";

pub fn main() !void {
    var da: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (da.deinit() != 0) @panic("leak");
    const gpa = da.allocator();

    // A real key comes from io.randomSecure.
    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(1));
    var b64: [44]u8 = undefined;
    var record_buf: [128]u8 = undefined;
    var zone: Zone = .{ .record = try std.mem.print(&record_buf, "v=DKIM1; k=ed25519; p={s}", .{
        std.base64.standard.Encoder.encode(&b64, &pair.public_key.toBytes()),
    }) };
    const now = 1_800_000_000;

    var signature = try dkim.sign(gpa, message, .{
        .domain = "example.com",
        .selector = "s2026",
        .key = .{ .ed25519 = &pair },
        .expires_after = 3600,
    }, now);
    defer signature.deinit();

    // As it arrives: in pieces.
    var verifier: dkim.Verifier = .init(gpa, .{});
    defer verifier.deinit();
    try verifier.update(signature.field);
    try verifier.update(message[0..20]);
    try verifier.update(message[20..]);
    var verdicts = try verifier.finish(.{ .context = &zone, .lookupFn = Zone.lookup }, now);
    defer verdicts.deinit();

    must(verdicts.results.len == 1, @src());
    must(verdicts.results[0].status == .pass, @src());
    must(std.mem.eql(u8, verdicts.results[0].domain, "example.com"), @src());
    std.debug.print("dkim={t} d={s} s={s}\n", .{ verdicts.results[0].status, verdicts.results[0].domain, verdicts.results[0].selector });
}
