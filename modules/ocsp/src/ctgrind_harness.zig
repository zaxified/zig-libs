// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for the responder's P-384 key.
//! Run it through `../../../scripts/checks/ctgrind.sh ocsp`, which builds
//! every mode/taint combination and prints the control table.
//!
//! - `sign`: `createResponse` with the private scalar of the P-384 key tainted.
//! - `pair`: `p384PairFromScalar` with the scalar tainted.
//!
//! The harness holds those two calls and nothing else, on purpose. With std's
//! curve in their place the field addition (`cmovznzU64`) of every window
//! jumps on a bit of the secret point, but only in a program that multiplies
//! nothing but the base point by std's `mul`: any other multiplication in the
//! same program gets the compiler to emit a generic copy without the jump, and
//! the row would read clean. Do not add a verification or a std key
//! generation here.
//!
//! What is counted in-file of `sign` is the public signature's DER (is the
//! leading octet zero, is the top bit set, its length). Every result is printed
//! in hex, which is not constant-time: that is the propagation witness.

const std = @import("std");
const ocsp = @import("root.zig");

const Target = enum { sign, pair };
const Taint = enum { yes, no };

const ca384 = @embedFile("testdata/responder/ca384.der");
const ca384_key = @embedFile("testdata/responder/ca384.key.bin");
const produced: i64 = 1795305600;

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse return error.UnknownTaint;

    var d: [48]u8 = ca384_key[0..48].*;
    if (target == .pair and taint == .yes) std.valgrind.memcheck.makeMemUndefined(&d);
    var kp: std.crypto.sign.ecdsa.EcdsaP384Sha384.KeyPair = undefined;
    try ocsp.p384PairFromScalar(&kp, &d);
    if (target == .pair) {
        std.debug.print("ctgrind_result={x} {x}\n", .{ kp.public_key.toUncompressedSec1(), kp.secret_key.bytes });
        return;
    }
    if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(&kp.secret_key.bytes);
    var buf: [1 << 16]u8 = undefined;
    var fba: std.heap.FixedBufferAllocator = .init(&buf);
    const entry: ocsp.ResponseEntry = .{
        .issuer_cert_der = ca384,
        .serial = &.{ 0x30, 0x02 },
        .status = .good,
        .this_update_unix = produced,
        .next_update_unix = produced + 7 * 86400,
        .hash = .sha256,
    };
    const out = try ocsp.createResponse(fba.allocator(), &.{entry}, .{ .ecdsa_p384 = &kp }, .{ .responder_cert_der = ca384, .produced_at_unix = produced });
    std.debug.print("ctgrind_result={x} {x}\n", .{ out, kp.secret_key.bytes });
}
