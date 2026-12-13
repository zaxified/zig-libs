// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `sign.zig`'s ECDSA paths.
//! Run it through `../../../scripts/checks/ctgrind.sh dnssec`, which builds
//! every mode/taint combination and prints the control table.
//!
//! - `sign`: `signRrset` with the private scalar of a P-256 and a P-384 key tainted.
//! - `pair`: `ecdsaPairFromScalar` on both curves with the scalar tainted.
//!
//! The harness holds those two calls and nothing else, on purpose. With std's curves in their place the field
//! addition (`cmovznzU64`) of every window jumps on a bit of the secret point, but only in a program that
//! multiplies nothing but the base point by std's `mul`: any other multiplication in the same program gets the
//! compiler to emit a generic copy without the jump, and the row would read clean. Do not add a verification, an
//! ECDH or a std key generation here.
//!
//! What is counted in-file are verdicts (is the scalar in range, is r or s zero). Every result is printed in hex,
//! which is not constant-time: that is the propagation witness.

const std = @import("std");
const dns = @import("dns");
const sign = @import("sign.zig");

const Target = enum { sign, pair };
const Taint = enum { yes, no };

const Es256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Es384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;

fn record(last: u8) dns.Record {
    return .{ .name = "www.example.org", .ty = .a, .class = .in, .ttl = 300, .data = .{ .a = .{ 192, 0, 2, last } } };
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse return error.UnknownTaint;

    inline for (.{ Es256, Es384 }, .{ "ecdsa_p256", "ecdsa_p384" }) |E, field| {
        var d: [E.SecretKey.encoded_length]u8 = @splat(0x21);
        if (target == .pair and taint == .yes) std.valgrind.memcheck.makeMemUndefined(&d);
        var kp: E.KeyPair = undefined;
        try sign.ecdsaPairFromScalar(E, &kp, &d);
        switch (target) {
            .pair => std.debug.print("{s} ctgrind_result={x} {x}\n", .{ field, kp.public_key.toUncompressedSec1(), kp.secret_key.bytes }),
            .sign => {
                if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(&kp.secret_key.bytes);
                var buf: [1 << 16]u8 = undefined;
                var fba: std.heap.FixedBufferAllocator = .init(&buf);
                const rrset = [_]dns.Record{ record(2), record(1) };
                const out = try sign.signRrset(fba.allocator(), &rrset, "www.example.org", @unionInit(sign.SigningKey, field, &kp), .{
                    .signer_name = "example.org",
                    .key_tag = 7,
                    .inception = 1_000_000,
                    .expiration = 2_000_000,
                });
                std.debug.print("{s} ctgrind_result={x} {x}\n", .{ field, out, kp.secret_key.bytes });
            },
        }
    }
}
