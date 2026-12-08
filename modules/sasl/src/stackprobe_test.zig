// SPDX-License-Identifier: MIT

//! Dead-stack probe (`testkit.stackprobe`) for the burned SCRAM entry points:
//! the client's proof (`clientFinal`, `clientFinalWith` with both keys), the
//! server's proof check (`serverFinal`) and `StoredCredentials.derive`, each
//! for SHA-1, SHA-256 and SHA-512 (SHA-512's PBKDF2 and HMAC frames are the
//! deepest, and size `derive_burn`). The needles are the password and the
//! keys it gives. ReleaseFast only (`skipUnlessOptimized`, a runtime skip).

const std = @import("std");
const scram = @import("root.zig").scram;
const sp = @import("testkit").stackprobe;

const P = sp.Probe(.{});

/// Long and varied enough to make 16-byte needles (8 distinct bytes each).
const password = "correct horse battery staple, 1729 #";
const salt = "QSXCR+Q6sek8bf92";
const iterations = 4096;
const cnonce = "fyko+d2lbbFgONRv9qkxdawL";
const snonce = "3rfcNHYJY1ZVvWVs7j";

var out_buf: [1024]u8 = undefined;
var creds_out: scram.StoredCredentials = undefined;

fn serverFirstText(buf: []u8) ![]const u8 {
    var w: std.Io.Writer = .fixed(buf);
    var salt_b64: [64]u8 = undefined;
    try w.print("r={s}{s},s={s},i={d}", .{ cnonce, snonce, std.base64.standard.Encoder.encode(&salt_b64, salt), iterations });
    return w.buffered();
}

/// One whole client exchange, as a protocol drives it: the Client lives in
/// this frame, inside the probed region, and is wiped by `deinit`.
fn clientExchange(hash: scram.Hash, cred: *const scram.Client.Credential, server_first: []const u8) !void {
    var c = try scram.Client.init(.{ .hash = hash, .user = "user", .nonce = cnonce });
    defer c.deinit();
    _ = try c.clientFirst(&out_buf);
    _ = try c.clientFinalWith(server_first, cred.*, .{}, &out_buf);
}

/// One whole server exchange over the client's precomputed messages.
fn serverExchange(hash: scram.Hash, creds: *const scram.StoredCredentials, client_first: []const u8, client_final: []const u8) !bool {
    var s = try scram.Server.init(.{ .hash = hash, .nonce = snonce });
    defer s.deinit();
    _ = try s.readClientFirst(client_first);
    _ = try s.serverFirst(creds, &out_buf);
    const o = try s.serverFinal(client_final, &out_buf);
    return o.authenticated;
}

/// RFC 5802's ClientKey, from std directly (not through the module).
fn clientKeyOf(comptime Mac: type, out: []u8) !void {
    var salted: [Mac.mac_length]u8 = undefined;
    defer std.crypto.secureZero(u8, &salted);
    try std.crypto.pwhash.pbkdf2(&salted, password, salt, iterations, Mac);
    Mac.create(out[0..Mac.mac_length], "Client Key", &salted);
}

fn deriveInto(hash: scram.Hash) !void {
    creds_out = try scram.StoredCredentials.derive(hash, password, salt, iterations);
}

/// The server's secret for unknown users: 32 varied bytes.
const server_secret = "\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\xcc\xdd\xee\xf0\x0f" ++
    "\x1e\x2d\x3c\x4b\x5a\x69\x78\x87\x96\xa5\xb4\xc3\xd2\xe1\x01\x10";

fn fakeInto(hash: scram.Hash) !void {
    creds_out = scram.StoredCredentials.fake(hash, server_secret, "ghost", iterations);
}

fn parseRefused(text: []const u8) !void {
    if (scram.StoredCredentials.parse(text)) |_| return error.Accepted else |_| {}
}

test "STACKPROBE: no password or key residue after the SCRAM client, server and derive" {
    try sp.skipUnlessOptimized();
    var sf_buf: [256]u8 = undefined;
    const server_first = try serverFirstText(&sf_buf);
    for ([_]scram.Hash{ .sha1, .sha256, .sha512 }) |h| {
        const n = h.digestLength();
        var creds = try scram.StoredCredentials.derive(h, password, salt, iterations);
        defer creds.wipe();
        const secrets = &[_][]const u8{ password, creds.stored_key[0..n], creds.server_key[0..n] };

        // ClientKey, computed outside the probe: a secret of its own, and
        // with the proof (public) it gives ClientSignature, which is one too.
        var client_key: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &client_key);
        const hmac = std.crypto.auth.hmac;
        switch (h) {
            .sha1 => try clientKeyOf(hmac.HmacSha1, client_key[0..n]),
            .sha256 => try clientKeyOf(hmac.sha2.HmacSha256, client_key[0..n]),
            .sha512 => try clientKeyOf(hmac.sha2.HmacSha512, client_key[0..n]),
        }
        var client_sig: [64]u8 = undefined;
        defer std.crypto.secureZero(u8, &client_sig);
        {
            var c0 = try scram.Client.init(.{ .hash = h, .user = "user", .nonce = cnonce });
            defer c0.deinit();
            var b0: [512]u8 = undefined;
            _ = try c0.clientFirst(&b0);
            const fin = try c0.clientFinal(server_first, password, .{}, &b0);
            const p_at = std.mem.lastIndexOf(u8, fin, ",p=").?;
            var proof: [64]u8 = undefined;
            try std.base64.standard.Decoder.decode(proof[0..n], fin[p_at + 3 ..]);
            for (client_sig[0..n], proof[0..n], client_key[0..n]) |*s, p, k| s.* = p ^ k;
        }

        // The client from the password.
        const pw: scram.Client.Credential = .{ .password = password };
        const pw_secrets = &[_][]const u8{ password, creds.stored_key[0..n], creds.server_key[0..n], client_key[0..n], client_sig[0..n] };
        _ = try P.run("Client.clientFinal (password)", clientExchange, .{ h, &pw, server_first }, pw_secrets, .{});

        // The client from its keys (SCRAM pass-through).
        const keys: scram.Client.Credential = .{ .client_key = client_key[0..n], .server_key = creds.server_key[0..n] };
        const key_secrets = &[_][]const u8{ client_key[0..n], creds.stored_key[0..n], creds.server_key[0..n], client_sig[0..n] };
        _ = try P.run("Client.clientFinalWith (keys)", clientExchange, .{ h, &keys, server_first }, key_secrets, .{});

        // The server: the client's messages computed first, outside.
        var cf_buf: [256]u8 = undefined;
        var fin_buf: [512]u8 = undefined;
        var c = try scram.Client.init(.{ .hash = h, .user = "user", .nonce = cnonce });
        defer c.deinit();
        const client_first = try c.clientFirst(&cf_buf);
        var srv = try scram.Server.init(.{ .hash = h, .nonce = snonce });
        defer srv.deinit();
        _ = try srv.readClientFirst(client_first);
        const sf = try srv.serverFirst(&creds, &out_buf);
        try std.testing.expectEqualStrings(server_first, sf);
        const client_final = try c.clientFinal(sf, password, .{}, &fin_buf);
        try std.testing.expect(try serverExchange(h, &creds, client_first, client_final));
        _ = try P.run("Server.serverFinal", serverExchange, .{ h, &creds, client_first, client_final }, secrets, .{});

        // derive: its result is the caller's by value (a static here), so
        // only the password is a needle.
        _ = try P.run("StoredCredentials.derive", deriveInto, .{h}, &[_][]const u8{password}, .{});
        creds_out.wipe();

        // fake: the server's secret and the HMAC's outer pad keyed with it
        // (std's Hmac keeps `key ^ 0x5c`); its keys are the caller's result; the body runs under `derive_burn`.
        var opad: [server_secret.len]u8 = undefined;
        for (&opad, server_secret) |*o, k| o.* = k ^ 0x5c;
        _ = try P.run("StoredCredentials.fake", fakeInto, .{h}, &[_][]const u8{ server_secret, &opad }, .{});
        creds_out.wipe();

        // parse, refused after the StoredKey was decoded: that key is not
        // returned, so none of it may stay behind.
        var text_buf: [scram.StoredCredentials.max_text_len]u8 = undefined;
        const text = try creds.format(&text_buf);
        var bad: [scram.StoredCredentials.max_text_len]u8 = undefined;
        const cut = std.mem.lastIndexOfScalar(u8, text, ':').?;
        const bad_text = try std.fmt.bufPrint(&bad, "{s}:!{s}", .{ text[0..cut], text[cut + 2 ..] });
        _ = try P.run("StoredCredentials.parse (refused)", parseRefused, .{bad_text}, &[_][]const u8{creds.stored_key[0..n]}, .{ .burn = false, .residue = false });
    }
}
