// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening line.
//! Run it through `../../../scripts/checks/ctgrind.sh sasl`, which builds
//! every mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-sasl`: memcheck's context count is
//! valgrind's own output. `zig build check-ctgrind` only compiles it.
//!
//! ## What this measures
//!
//!  * `client` — `scram.Client` over RFC 7677's exchange (SHA-256) and a
//!    SHA-1 and a SHA-512 one with the password tainted: PBKDF2, the keys,
//!    the proof (declassified where it goes on the wire), then
//!    `verifyServerFinal` against the genuine signature and a forged one
//!    (its verdict, the call's public answer, declassified before the
//!    branch); `StoredCredentials.derive` + `format` (the keys declassified
//!    where they leave as text).
//!  * `server` — `scram.Server` with the stored credentials tainted (StoredKey
//!    and ServerKey, password-equivalent to a server), a genuine and a forged
//!    proof: the proof check and the server signature.
//!  * `saslprep` — an all-ASCII password tainted through `.stored`, `.query`
//!    and `.postgresql` (the class is the call's path choice, declassified).
//!  * `simple` — the password through PLAIN and LOGIN, the token through
//!    OAUTHBEARER and XOAUTH2 (one validity verdict per check is expected).
//!
//! ## The propagation witness
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the hex
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is zero.

const std = @import("std");
const builtin = @import("builtin");
const sasl = @import("root.zig");
const scram = sasl.scram;

const Target = enum { client, server, saslprep, simple };
const Taint = enum { yes, no };

fn taint(buf: []u8, t: Taint) void {
    if (t == .yes) std.valgrind.memcheck.makeMemUndefined(buf);
}

/// A runtime copy of `s`, tainted on request.
fn secret(buf: []u8, s: []const u8, t: Taint) []u8 {
    for (buf[0..s.len], s) |*o, c| {
        const v: *const volatile u8 = &c;
        o.* = v.*;
    }
    taint(buf[0..s.len], t);
    return buf[0..s.len];
}

const rfc_nonce = "rOprNGfwEbeRWgbNEkqO";
const rfc_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
const rfc_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse
        return error.UnknownTarget;
    const t = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse
        return error.UnknownTaint;
    std.debug.print("valgrind_support={} target={t}\n", .{ builtin.valgrind_support, target });
    var pw_buf: [64]u8 = undefined;
    var out: [1024]u8 = undefined;

    switch (target) {
        .client => {
            for ([_]scram.Hash{ .sha256, .sha1, .sha512 }) |h| {
                for ([_]bool{ true, false }) |genuine| {
                    var c = try scram.Client.init(.{ .hash = h, .user = "user", .nonce = rfc_nonce });
                    defer c.deinit();
                    const fin = try c.clientFinal(rfc_first, secret(&pw_buf, "pencil", t), .{}, &out);
                    std.debug.print("ctgrind_result={x}\n", .{fin});
                    // The expected server signature, still tainted: the witness.
                    std.debug.print("ctgrind_result={x}\n", .{c.server_signature[0..h.digestLength()]});
                    const forged = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
                    const ok: u8 = if (c.verifyServerFinal(if (genuine and h == .sha256) rfc_final else forged)) |_| 1 else |_| 0;
                    std.debug.print("ctgrind_result={x}\n", .{&[2]u8{ ok, ok ^ 1 }});
                }
                const salt: [16]u8 = @splat(0x5a);
                var sc = try scram.StoredCredentials.derive(h, secret(&pw_buf, "pencil", t), &salt, 4096);
                defer sc.wipe();
                std.debug.print("ctgrind_result={x}\n", .{try sc.format(&out)});
            }
        },
        .server => {
            // The credentials for "pencil", derived untainted, then tainted.
            const salt: [16]u8 = @splat(0x5a);
            var creds = try scram.StoredCredentials.derive(.sha256, "pencil", &salt, 4096);
            defer creds.wipe();
            taint(&creds.stored_key, t);
            taint(&creds.server_key, t);
            for ([_]bool{ true, false }) |genuine| {
                var c = try scram.Client.init(.{ .user = "user", .nonce = rfc_nonce });
                defer c.deinit();
                var s = try scram.Server.init(.{ .nonce = "srv-nonce" });
                defer s.deinit();
                var b1: [256]u8 = undefined;
                _ = try s.readClientFirst(try c.clientFirst(&b1));
                var b2: [256]u8 = undefined;
                const sf = try s.serverFirst(&creds, &b2);
                var b3: [256]u8 = undefined;
                const cf = try c.clientFinal(sf, if (genuine) "pencil" else "wrong", .{}, &b3);
                const outcome = try s.serverFinal(cf, &out);
                std.debug.print("ctgrind_result={x}\n", .{outcome.message});
                const a: u8 = @intFromBool(outcome.authenticated);
                std.debug.print("ctgrind_result={x}\n", .{&[2]u8{ a, a ^ 1 }});
            }
            // The witness: the tainted key itself reaches the formatter.
            std.debug.print("ctgrind_result={x}\n", .{creds.serverKey()});
        },
        .saslprep => {
            const gpa = std.heap.page_allocator; // global-alloc-ok: a one-shot harness process
            for ([_]sasl.saslprep.Profile{ .stored, .query, .postgresql }) |p| {
                const prepared = try sasl.saslprep.prepare(gpa, secret(&pw_buf, "correct horse battery staple!", t), p);
                std.debug.print("ctgrind_result={x}\n", .{prepared});
                sasl.saslprep.free(gpa, prepared);
            }
        },
        .simple => {
            for ([_]usize{ 30, 29, 28 }) |n| {
                const pw = secret(&pw_buf, "correct horse battery staple!!", t)[0..n];
                var w: std.Io.Writer = .fixed(&out);
                try sasl.plain.response(&w, "", "alice@example.com", pw);
                std.debug.print("ctgrind_result={x}\n", .{w.buffered()});
                var l = try sasl.login.Client.init("alice", pw);
                _ = try l.next();
                std.debug.print("ctgrind_result={x}\n", .{try l.next()});
                const tok = secret(&pw_buf, "ya29.vF9dft4qmTc2Nvb3RlckBhdHRh", t)[0..n];
                w = .fixed(&out);
                try sasl.oauthbearer.initialResponse(&w, .{ .authzid = "alice", .token = tok });
                std.debug.print("ctgrind_result={x}\n", .{w.buffered()});
                w = .fixed(&out);
                try sasl.xoauth2.initialResponse(&w, "alice", tok);
                std.debug.print("ctgrind_result={x}\n", .{w.buffered()});
            }
        },
    }
}
