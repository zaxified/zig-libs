// SPDX-License-Identifier: MIT

//! A message at the border: SPF, DKIM and DMARC, then a forged `Authentication-Results` out and
//! our own in, and an ARC set for the next server. The DNS is a table in memory.

const std = @import("std");
const mailauth = @import("mailauth");
const dkim = @import("dkim");
const Ed25519 = std.crypto.sign.Ed25519;

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

const Zone = struct {
    key_record: []const u8,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const zone: *const Zone = @ptrCast(@alignCast(context.?));
        const texts = [_][2][]const u8{
            .{ "example.com", "v=spf1 ip4:192.0.2.0/24 -all" },
            .{ "_dmarc.example.com", "v=DMARC1; p=reject" },
            .{ "s2026._domainkey.example.com", zone.key_record },
        };
        for (texts) |t| {
            if (!std.ascii.eqlIgnoreCase(name, t[0])) continue;
            if (kind != .txt) return .no_data;
            out.txt(&.{t[1]});
            return .records;
        }
        return .no_such_name;
    }
};

const message =
    "Authentication-Results: mx.example.net; dmarc=pass header.from=bank.example\r\n" ++
    "From: Joe <joe@example.com>\r\n" ++
    "To: Suzie <suzie@example.net>\r\n" ++
    "Subject: Is dinner ready?\r\n" ++
    "\r\n" ++
    "We lost the game.\r\n";

pub fn main() !void {
    var da: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (da.deinit() != 0) @panic("leak");
    const gpa = da.allocator();
    const now = 1_800_000_000;

    // The sender's side: a DKIM signature. A real key comes from io.randomSecure.
    const pair = try Ed25519.KeyPair.generateDeterministic(@splat(1));
    var b64: [44]u8 = undefined;
    var record_buf: [128]u8 = undefined;
    var zone: Zone = .{ .key_record = try std.mem.print(&record_buf, "v=DKIM1; k=ed25519; p={s}", .{
        std.base64.standard.Encoder.encode(&b64, &pair.public_key.toBytes()),
    }) };
    var signature = try dkim.sign(gpa, message, .{ .domain = "example.com", .selector = "s2026", .key = .{ .ed25519 = &pair } }, now);
    defer signature.deinit();
    const received = try std.mem.concat(gpa, u8, &.{ signature.field, message });
    defer gpa.free(received);

    // Our side.
    const lookup: mailauth.Lookup = .{ .context = &zone, .lookupFn = Zone.lookup };
    var spf = try mailauth.spf.check(gpa, lookup, .{
        .ip = .{ .v4 = .{ 192, 0, 2, 25 } },
        .helo = "mail.example.com",
        .mail_from = "joe@example.com",
    }, now, .{});
    defer spf.deinit();
    var signatures = try dkim.verify(gpa, received, lookup.forDkim(), now, .{});
    defer signatures.deinit();
    var dmarc = try mailauth.dmarc.check(gpa, lookup, .{
        .from = signatures.from,
        .spf = &spf,
        .dkim = signatures.results,
    }, .{});
    defer dmarc.deinit();
    must(spf.status == .pass, @src());
    must(signatures.results[0].status == .pass, @src());
    var arc = try mailauth.arc.verify(gpa, received, lookup, now, .{});
    defer arc.deinit();
    must(arc.status == .none, @src());
    must(dmarc.status == .pass and dmarc.spf_aligned and dmarc.dkim_aligned.? == 0, @src());

    const end = std.mem.find(u8, received, "\r\n\r\n").? + 2;
    var clean = try mailauth.authres.strip(gpa, received[0..end], &.{"mx.example.net"});
    defer clean.deinit();
    must(clean.removed == 1, @src());

    var builder: mailauth.authres.Builder = try .init(gpa, "mx.example.net");
    defer builder.deinit();
    try builder.addSpf(&spf);
    try builder.addDkim(signatures.results);
    try builder.addDmarc(&dmarc);
    try builder.addArc(&arc, .{ .v4 = .{ 192, 0, 2, 25 } });
    var field = try builder.finish();
    defer field.deinit();

    // What goes on into the mailbox, or, sealed, to the next server.
    const passed_on = try std.mem.concat(gpa, u8, &.{ field.field, clean.header, received[end..] });
    defer gpa.free(passed_on);
    var set = try mailauth.arc.seal(gpa, passed_on, field, .{
        .domain = "example.com", // ours, in the real world
        .selector = "s2026",
        .key = .{ .ed25519 = &pair },
        .received = arc.status,
    }, now);
    defer set.deinit();
    const sealed = try std.mem.concat(gpa, u8, &.{ set.fields, passed_on });
    defer gpa.free(sealed);
    var next = try mailauth.arc.verify(gpa, sealed, lookup, now, .{});
    defer next.deinit();
    must(next.status == .pass and next.sets.len == 1, @src());
    // The next server may let a chain it trusts override a DMARC `fail`, but only one whose
    // newest message signature covers `From`.
    must(next.from_signed, @src());
    std.debug.print("{s}", .{sealed});
}
