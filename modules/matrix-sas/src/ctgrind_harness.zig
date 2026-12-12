// SPDX-License-Identifier: MIT

//! ctgrind_harness — constant-time evidence for matrix-sas, driven by
//! `scripts/checks/ctgrind.sh`; run by hand as `xeddsa`'s harness documents.
//!
//! - **`exchange`** — `Ephemeral.establishAsAccepter` with the ephemeral secret
//!   tainted: std's X25519 ladder, HKDF-Extract, and this module's "already
//!   used" compare.
//! - **`macs`** — with HKDF's key tainted: `shortString`, `macContent` and
//!   `verifyMacContent` of the event it made. The module declares the MACs it
//!   sends and the verdict public, nothing else.
//!
//! Public, not tainted: both public keys, the names, the event content.

const std = @import("std");
const builtin = @import("builtin");
const sas = @import("root.zig");

const memcheck = std.valgrind.memcheck;

fn deterministic32(comptime label: []const u8) [32]u8 {
    var out: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash("ctgrind-" ++ label, &out, .{});
    return out;
}

/// Marks `bytes` undefined when `taint`, then forces a load and a store of every
/// byte, so that no defined copy from before can reach the code under test.
fn secret(taint: bool, bytes: []u8) void {
    if (taint) memcheck.makeMemUndefined(bytes);
    for (bytes) |*b| {
        const v: *volatile u8 = b;
        v.* = v.*;
    }
}

/// The result, still tainted: the witness that the taint got through, and the
/// value the expected table pins.
fn show(comptime name: []const u8, bytes: []const u8) void {
    std.debug.print(name ++ "={x}\n", .{bytes});
}

const Target = enum { exchange, macs };

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next();
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse return error.UnknownTarget;
    const taint = std.mem.eql(u8, it.next() orelse return error.MissingTaint, "yes");
    std.debug.print("valgrind_support={}\n", .{builtin.valgrind_support});

    var ours: sas.Ephemeral = .{ .secret = deterministic32("sas-ours"), .public = undefined };
    ours.public = std.crypto.dh.X25519.recoverPublicKey(ours.secret);
    const their_public = std.crypto.dh.X25519.recoverPublicKey(deterministic32("sas-theirs"));
    var established: sas.Established = undefined;
    switch (target) {
        .exchange => {
            secret(taint, &ours.secret);
            try ours.establishAsAccepter(&their_public, &established);
            show("prk", &established.prk);
        },
        .macs => {
            try ours.establishAsAccepter(&their_public, &established);
            secret(taint, &established.prk);
            var flow: sas.Flow = .{
                .starter = .{ .user_id = "@alice:example.org", .device_id = "ALICE" },
                .accepter = .{ .user_id = "@bob:example.org", .device_id = "BOB" },
                .transaction_id = "ctgrind",
                .we_are = .starter,
            };
            show("ctgrind_result", &established.shortString(&flow).bytes);
            var buf: [16384]u8 = undefined;
            var fixed: std.heap.FixedBufferAllocator = .init(&buf);
            const keys = [_]sas.Key{.{ .id = "ed25519:ALICE", .public = @splat(7) }};
            const content = try established.macContent(fixed.allocator(), &flow, &keys);
            flow.we_are = .accepter;
            var verified: [1]bool = undefined;
            try established.verifyMacContent(fixed.allocator(), &flow, content, &keys, &verified);
            std.debug.print("verified={}\n", .{verified[0]});
        },
    }
}
