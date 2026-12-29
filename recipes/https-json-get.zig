// SPDX-License-Identifier: MIT

//! HTTPS GET of a JSON document and one value out of it, chosen by JSONPath.
//!
//! Shows: `http.Client` (certificate and host name are verified against the
//! system's CA store, redirects from https to http are refused), `jsonshape`
//! as an RFC 9535 JSONPath engine with its depth and size limits.
//!
//! Run: `./zig-out/bin/https-json-get https://ziglang.org/download/index.json '$.master.version'`
//! A string is printed as it is, anything else as JSON. Exit code 1: no value
//! there, or the fetch failed; 2: bad usage.
//!
//! Limits:
//! - The whole document is held in memory, at most 16 MiB.
//! - At most 30 s up to the response head; after it the fetch fails when 30 s
//!   pass with no data (no bound on the total time of a slow body).
//! - `jsonshape.parseDocument`'s defaults also refuse an object of more than
//!   1000 members, nesting over 512 and a duplicate key.
//! - Only the first match is printed.
//! - A status other than 2xx is an error; no retry, no authentication.
//! - A string value is written byte for byte, terminal escape sequences
//!   included: do not show an untrusted server's strings on a terminal.

const std = @import("std");
const http = @import("http");
const jsonshape = @import("jsonshape");

pub fn main(init: std.process.Init) !void {
    const gpa = init.gpa;
    const io = init.io;
    const arena = init.arena.allocator();

    const args = try init.minimal.args.toSlice(arena);
    if (args.len != 3 or !std.mem.startsWith(u8, args[1], "https://")) {
        std.log.err("usage: https-json-get <https-url> <jsonpath>", .{});
        std.process.exit(2);
    }

    // A bad path is reported before anything is fetched.
    var diag: jsonshape.Diagnostic = .{};
    const path = jsonshape.compile(arena, args[2], &diag) catch |err| {
        std.log.err("bad path at byte {d}: {t}", .{ diag.offset, err });
        std.process.exit(2);
    };

    // The head is bounded by default, the body is not: a server that sends
    // its head and then nothing would hold the program for ever.
    var client = http.Client.init(io, gpa, .{ .body_read_timeout_ms = 30_000 });
    defer client.deinit();
    const body = client.getAlloc(gpa, args[1], 16 << 20) catch |err| {
        std.log.err("fetch failed: {t}", .{err});
        std.process.exit(1);
    };
    defer gpa.free(body);

    const doc = try jsonshape.parseDocument(arena, body, .{});
    const value = try jsonshape.queryFirst(arena, doc, path, .{}) orelse {
        std.log.err("no value at that path", .{});
        std.process.exit(1);
    };

    var buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writer(io, &buf);
    switch (value) {
        .string => |s| try out.interface.writeAll(s),
        else => try std.json.Stringify.value(value, .{}, &out.interface),
    }
    try out.interface.writeAll("\n");
    try out.interface.flush();
}
