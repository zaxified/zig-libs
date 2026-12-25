// SPDX-License-Identifier: MIT

//! h3spec 0.1.15 (BSD-3, https://github.com/kazu-yamamoto/h3spec) against `http3.Server` over UDP on the loopback
//! address: each case is a client that breaks one MUST of RFC 9000, 9001, 9114 or 9204 and wants the server to close
//! with the right error. The binary is a release asset for Linux on x86-64; this program runs nothing else whose
//! SHA-256 is not the one below. It needs `openssl`:
//!
//!     mkdir -p .zig-cache/h3spec
//!     curl -sSL -o .zig-cache/h3spec/h3spec \
//!         https://github.com/kazu-yamamoto/h3spec/releases/download/v0.1.15/h3spec-linux-x86_64
//!     chmod +x .zig-cache/h3spec/h3spec
//!     zig build interop-h3spec [-- h3spec arguments, e.g. --match QPACK]
//!
//! Prints what h3spec prints. Exit 0 when every case passed or is in `known` below, 1 otherwise.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const tlsserver = @import("tlsserver");
const tlsresume = @import("tlsresume");
const Io = std.Io;

const dir = ".zig-cache/h3spec";
const binary = dir ++ "/h3spec";
const sha256 = "c3c5f497153f4ba81f82023791ba7f9a4bc46d4141211e614196f141c5996830";

/// Cases that fail today, each with why. A part of the case's description as h3spec prints it.
const known = [_]struct { case: []const u8, why: []const u8 }{};

fn site(_: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.writeAll("hello\n");
}

var clock_io: Io = undefined;

fn milliseconds(_: ?*anyopaque) i64 {
    return Io.Clock.real.now(clock_io).toMilliseconds();
}

fn pinned(io: Io, arena: std.mem.Allocator) !bool {
    const data = Io.Dir.cwd().readFileAlloc(io, binary, arena, .limited(1 << 27)) catch |err| {
        std.debug.print("{s}: {t} (the head of this program says how to get it)\n", .{ binary, err });
        return false;
    };
    var sum: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(data, &sum, .{});
    if (std.mem.eql(u8, &std.fmt.bytesToHex(sum, .lower), sha256)) return true;
    std.debug.print("{s} is not h3spec 0.1.15: SHA-256 {s}\n", .{ binary, std.fmt.bytesToHex(sum, .lower) });
    return false;
}

pub fn main(init: std.process.Init) !u8 {
    const io = init.io;
    const gpa = init.gpa;
    clock_io = io;
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    try Io.Dir.cwd().createDirPath(io, dir);
    if (!try pinned(io, arena)) return 1;

    const made = try std.process.run(arena, io, .{ .argv = &.{
        "openssl", "req",              "-x509", "-newkey",       "ec",      "-pkeyopt",                     "ec_paramgen_curve:prime256v1", "-nodes",
        "-days",   "2",                "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-keyout",                      dir ++ "/key.pem",
        "-out",    dir ++ "/cert.pem",
    } });
    if (made.term != .exited or made.term.exited != 0) {
        std.debug.print("openssl made no certificate: {s}\n", .{made.stderr});
        return 1;
    }
    var pair: tlsserver.CertKeyPair = undefined;
    try pair.fromPem(
        gpa,
        try Io.Dir.cwd().readFileAlloc(io, dir ++ "/cert.pem", arena, .limited(1 << 20)),
        try Io.Dir.cwd().readFileAlloc(io, dir ++ "/key.pem", arena, .limited(1 << 20)),
    );
    defer pair.deinit(gpa);
    const certificate = pair.certifiedKey();
    // Tickets, so that the case that sends CRYPTO in 0-RTT can be asked.
    var secret: [32]u8 = undefined;
    try io.randomSecure(&secret);
    var ring: tlsresume.stek.DefaultRing = .init();
    ring.rotate(1, &secret, Io.Clock.real.now(io).toSeconds());
    const stek: tlsserver.StekTicketer(tlsresume.stek.DefaultRing) = .{ .ring = &ring };
    const tickets: tlsserver.Tickets = .{ .ticketer = stek.ticketer(), .clock = .{ .now_ms = milliseconds } };
    const tls: tlsserver.Config = .{
        .certificate = .{ .fixed = &certificate },
        .alpn_protocols = &.{ "h2", "http/1.1" },
        .random = undefined, // the server brings its own
        .tickets = &tickets,
    };

    var server: http3.Server = undefined;
    try server.init(gpa, io, .{
        .http = .{ .handler = site },
        .tls = &tls,
        .address = .{ .ip4 = .loopback(0) },
        .workers = 2,
        .early_data = .{},
    });
    defer server.deinit();
    try server.start();

    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ binary, "127.0.0.1", try arena.print("{d}", .{server.address().getPort()}), "--no-validate" });
    try argv.appendSlice(arena, args[1..]);
    const r = try std.process.run(arena, io, .{
        .argv = argv.items,
        // 83 cases of at most 2 s each, and then some.
        .timeout = .{ .duration = .{ .raw = .fromSeconds(240), .clock = .awake } },
    });
    server.stop(.{});
    try server.wait();
    std.debug.print("{s}{s}", .{ r.stdout, r.stderr });

    // hspec numbers its failures under "Failures:": "  1) QUIC servers MUST ..." after the line with the place.
    var unknown: usize = 0;
    var failed: usize = 0;
    var lines = std.mem.splitScalar(u8, r.stdout, '\n');
    while (lines.next()) |line| {
        const text = std.mem.trimStart(u8, line, " ");
        const paren = std.mem.find(u8, text, ") ") orelse continue;
        _ = std.fmt.parseInt(u16, text[0..paren], 10) catch continue;
        failed += 1;
        const what = text[paren + 2 ..];
        for (known) |k| {
            if (std.mem.find(u8, what, k.case) != null) {
                std.debug.print("known: {s} ({s})\n", .{ what, k.why });
                break;
            }
        } else {
            std.debug.print("FAIL: {s}\n", .{what});
            unknown += 1;
        }
    }
    const summed = std.mem.find(u8, r.stdout, " example") != null;
    std.debug.print("{d} failed, {d} of them not known\n", .{ failed, unknown });
    // No summary line, or a bad end without a named failure, is not a pass.
    const ended_well = r.term == .exited and (r.term.exited == 0 or failed != 0);
    return @intFromBool(!summed or !ended_well or unknown != 0);
}
