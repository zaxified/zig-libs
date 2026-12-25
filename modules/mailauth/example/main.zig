// SPDX-License-Identifier: MIT

//! SPF for a client and the address it gives in MAIL FROM. The DNS is a table in memory.

const std = @import("std");
const mailauth = @import("mailauth");

fn must(ok: bool, src: std.builtin.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

fn lookup(_: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
    if (!std.ascii.eqlIgnoreCase(name, "example.com")) return .no_such_name;
    if (kind != .txt) return .no_data;
    out.txt(&.{"v=spf1 ip4:192.0.2.0/24 -all"});
    return .records;
}

pub fn main() !void {
    var da: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (da.deinit() != 0) @panic("leak");
    for ([_]u8{ 2, 3 }) |net| {
        var spf = try mailauth.spf.check(da.allocator(), .{ .lookupFn = lookup }, .{
            .ip = .{ .v4 = .{ 192, 0, net, 25 } },
            .helo = "mail.example.com",
            .mail_from = "joe@example.com",
        }, 1_800_000_000, .{});
        defer spf.deinit();
        must((spf.status == .pass) == (net == 2), @src());
        std.debug.print("192.0.{d}.25: spf={t} by {s}\n", .{ net, spf.status, spf.term });
    }
}
