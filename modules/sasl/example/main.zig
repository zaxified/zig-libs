// SPDX-License-Identifier: MIT

//! What a caller does with `sasl`: both sides of a SCRAM-SHA-256 exchange in
//! one process (the client with a SASLprep-prepared password, the server
//! with stored credentials kept as RFC 5803 text), a wrong password and an
//! unknown user answered alike, and PLAIN both ways. The messages are the
//! raw SASL payloads a protocol would frame and carry.
//!
//!   zig build run-example-sasl

const std = @import("std");
const sasl = @import("sasl");

const scram = sasl.scram;

/// One SCRAM exchange; true when both sides agree the client is `user`.
fn exchange(io: std.Io, out: *std.Io.Writer, stored: *const scram.StoredCredentials, user: []const u8, password: []const u8) !bool {
    var raw: [scram.nonce_raw_len]u8 = undefined;
    var cn: [scram.nonce_len]u8 = undefined;
    try io.randomSecure(&raw);
    var c = try scram.Client.init(.{ .user = user, .nonce = scram.nonceFromRandom(&raw, &cn) });
    defer c.deinit();
    var sn: [scram.nonce_len]u8 = undefined;
    try io.randomSecure(&raw);
    var s = try scram.Server.init(.{ .nonce = scram.nonceFromRandom(&raw, &sn) });
    defer s.deinit();

    var b1: [scram.max_message_len]u8 = undefined;
    var b2: [scram.max_message_len]u8 = undefined;
    var b3: [scram.max_message_len]u8 = undefined;
    var b4: [scram.max_message_len]u8 = undefined;
    const client_first = try c.clientFirst(&b1);
    const id = try s.readClientFirst(client_first);
    // The server looks the user up; an unknown one gets fake credentials,
    // so its answer reads exactly like a wrong password's.
    const fake = scram.StoredCredentials.fake(.sha256, "server secret", id.user, 4096);
    const creds = if (std.mem.eql(u8, id.user, "alice")) stored else &fake;
    const server_first = try s.serverFirst(creds, &b2);
    const client_final = try c.clientFinal(server_first, password, .{}, &b3);
    const outcome = try s.serverFinal(client_final, &b4);
    try out.print("  {s} → {s}: server says {s}", .{ c.mechanism(), user, outcome.message });
    if (outcome.failure) |f| try out.print(" ({t})", .{f});
    try out.writeAll("\n");
    if (!outcome.authenticated) return false;
    try c.verifyServerFinal(outcome.message);
    return c.verified();
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const gpa = init.gpa;
    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(io, &out_buf);
    const out = &stdout.interface;
    defer out.flush() catch {};

    // The server stores salt, count, StoredKey and ServerKey — never the
    // password — derived from the prepared password (SASLprep maps the
    // non-ASCII space to a plain one).
    const password = try sasl.saslprep.prepare(gpa, "correct\u{00A0}horse", .stored);
    defer sasl.saslprep.free(gpa, password);
    var salt: [16]u8 = undefined;
    try io.randomSecure(&salt);
    var stored = try scram.StoredCredentials.derive(.sha256, password, &salt, 4096);
    defer stored.wipe();
    var text_buf: [512]u8 = undefined;
    const text = try stored.format(&text_buf);
    try out.print("stored: {s}\n", .{text});
    var back = try scram.StoredCredentials.parse(text);
    defer back.wipe();

    try out.writeAll("SCRAM-SHA-256:\n");
    const ok = try exchange(io, out, &back, "alice", password);
    const wrong = try exchange(io, out, &back, "alice", "wrong");
    const nobody = try exchange(io, out, &back, "mallory", password);
    try out.print("  right password {}, wrong password {}, unknown user {}\n", .{ ok, wrong, nobody });
    if (!ok or wrong or nobody) return error.UnexpectedOutcome;

    // PLAIN: `authzid NUL authcid NUL passwd`, read back by a server.
    var pb: [256]u8 = undefined;
    var w: std.Io.Writer = .fixed(&pb);
    try sasl.plain.response(&w, "", "alice", "secret");
    const m = try sasl.plain.parse(w.buffered());
    try out.print("PLAIN: authcid {s}, password of {d} bytes, authzid '{s}'\n", .{ m.authcid, m.passwd.len, m.authzid });
}
