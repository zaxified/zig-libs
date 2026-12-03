// SPDX-License-Identifier: MIT

//! ctgrind_harness — the constant-time evidence for `SPEC.md`'s Hardening line.
//! Run it through `../../../scripts/checks/ctgrind.sh pg`, which builds every
//! mode/taint combination and prints the control table.
//!
//! Not wired into `zig build test-pg`: memcheck's context count is valgrind's
//! own output. `zig build check-ctgrind` only compiles it.
//!
//! ## What this measures
//!
//! The client's secret is the password, and what is derived from it. The
//! server's messages are public, replayed from the PostgreSQL 19.0 sessions
//! in `testdata/`:
//!
//!  * `scram` — `scram.Client` (over `sasl.scram.Client` since 2026-12-03)
//!    on the recorded SCRAM-SHA-256 exchange with
//!    the password tainted: PBKDF2, the client and server keys, the proof
//!    (declassified where it goes on the wire, before base64), then
//!    `verifyServerFinal` against the server's real signature and a forged
//!    one (the compare is `timing_safe.eql`; its verdict, the call's public
//!    answer, is declassified before the branch).
//!  * `md5` — the startup machine answering the recorded
//!    AuthenticationMD5Password with the password tainted: md5(password ++
//!    user), its hex (password-equivalent: no table), the outer digest; and
//!    `md5Secret`, the stored form (P2.4b).
//!  * `scram` also builds a stored secret (`buildSecret`, P2.4b): PBKDF2 and
//!    the keys tainted, the keys declassified before their base64.
//!
//! ## The propagation witness
//!
//! Every result is printed as `ctgrind_result={x}` over its bytes; the
//! formatter is not constant-time, so the total is non-zero while the in-file
//! count is zero.

const std = @import("std");
const builtin = @import("builtin");
const scram = @import("scram.zig");
const startup = @import("startup.zig");
const frame = @import("frame.zig");
const wire = @import("wire.zig");

const Target = enum { scram, md5 };
const Taint = enum { yes, no };

const scram_session = @embedFile("testdata/session_scram.bin");
const md5_session = @embedFile("testdata/session_md5.bin");

/// The session's authentication messages' data, in order.
fn authData(session: []const u8, out: *[4][]const u8) []const []const u8 {
    var n: usize = 0;
    var rest = session;
    while (rest.len > 0 and n < out.len) {
        const m = switch (frame.next(rest, frame.max_payload_len) catch break) {
            .need => break,
            .message => |m| m,
        };
        rest = rest[m.consumed..];
        if (m.msg.tag != 'R') continue;
        out[n] = m.msg.payload;
        n += 1;
    }
    return out[0..n];
}

/// A runtime copy of the password, tainted on request.
fn password(buf: []u8, taint: Taint) []u8 {
    const pw = "pw-zig-libs";
    for (buf[0..pw.len], pw) |*o, c| {
        const v: *const volatile u8 = &c;
        o.* = v.*;
    }
    if (taint == .yes) std.valgrind.memcheck.makeMemUndefined(buf[0..pw.len]);
    return buf[0..pw.len];
}

pub fn main(init: std.process.Init.Minimal) !void {
    var it = init.args.iterate();
    _ = it.next(); // argv[0]
    const target = std.meta.stringToEnum(Target, it.next() orelse return error.MissingTarget) orelse
        return error.UnknownTarget;
    const taint = std.meta.stringToEnum(Taint, it.next() orelse return error.MissingTaint) orelse
        return error.UnknownTaint;
    std.debug.print("valgrind_support={} target={t}\n", .{ builtin.valgrind_support, target });
    var pw_buf: [32]u8 = undefined;

    switch (target) {
        .scram => {
            var data_buf: [4][]const u8 = undefined;
            const data = authData(scram_session, &data_buf);
            // SASL (10), SASLContinue (11), SASLFinal (12), Ok.
            const server_first = data[1][4..];
            const server_final = data[2][4..];
            const nonce = server_first[2..][0..scram.nonce_len];
            for ([_]bool{ true, false }) |genuine| {
                var c = try scram.Client.init("", nonce);
                defer c.deinit();
                var first: [256]u8 = undefined;
                _ = try c.clientFirst(&first);
                var out: [512]u8 = undefined;
                const final = try c.clientFinal(server_first, password(&pw_buf, taint), .{}, &out);
                std.debug.print("ctgrind_result={x}\n", .{final});
                // The expected server signature: derived from the password,
                // still tainted (the propagation witness; the proof above is
                // declassified where it goes on the wire).
                std.debug.print("ctgrind_result={x}\n", .{c.inner.server_signature[0..32]});
                const forged = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
                const verdict: u8 = if (c.verifyServerFinal(if (genuine) server_final else forged)) |_| 1 else |_| 0;
                std.debug.print("ctgrind_result={x}\n", .{&[4]u8{ verdict, verdict, verdict ^ 1, verdict ^ 1 }});
            }
            // The secret PQencryptPasswordConn builds (P2.4b): PBKDF2 and
            // the keys with the password tainted; the keys declassified
            // where they go to the server, before base64.
            const salt: [scram.secret_salt_len]u8 = @splat(0x5a);
            var secret_buf: [scram.max_secret_len]u8 = undefined;
            const secret = try scram.buildSecret(&secret_buf, password(&pw_buf, taint), &salt, 4096);
            std.debug.print("ctgrind_result={x}\n", .{secret});
        },
        .md5 => {
            var data_buf: [4][]const u8 = undefined;
            const data = authData(md5_session, &data_buf);
            const params = [_]wire.StartupParam{ .{ .name = "user", .value = "postgres" }, .{ .name = "database", .value = "postgres" } };
            var s = startup.Startup.init(std.heap.page_allocator, .{ .params = &params, .password = password(&pw_buf, taint) }); // global-alloc-ok: a one-shot harness process
            defer s.deinit();
            var buf: [256]u8 = undefined;
            var w: std.Io.Writer = .fixed(&buf);
            try s.begin(&w);
            w = .fixed(&buf);
            const msg = try wire.decode(.{ .tag = 'R', .payload = data[0] });
            _ = try s.handle(msg, &w);
            std.debug.print("ctgrind_result={x}\n", .{w.buffered()});
            // The stored MD5 secret (P2.4b): md5(password ++ user), its hex
            // through no table.
            var md5_secret: [35]u8 = undefined;
            startup.md5Secret(&md5_secret, password(&pw_buf, taint), "postgres");
            std.debug.print("ctgrind_result={x}\n", .{&md5_secret});
            // The witness: the password itself, still tainted (the response
            // above is declassified where it goes on the wire).
            std.debug.print("ctgrind_result={x}\n", .{s.options.password.?});
        },
    }
}
