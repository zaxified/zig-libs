// SPDX-License-Identifier: MIT

//! SCRAM: the RFCs' example exchanges, the client against hostile servers,
//! the server against hostile clients, channel binding both ways, stored
//! credentials, and tls-server-end-point over every signature algorithm.

const std = @import("std");
const scram = @import("scram.zig");
const testing = std.testing;
const b64 = std.base64.standard;
const Sha256 = std.crypto.hash.sha2.Sha256;

const Client = scram.Client;
const Server = scram.Server;
const StoredCredentials = scram.StoredCredentials;

// RFC 5802 §5 (SCRAM-SHA-1) and RFC 7677 §3 (SCRAM-SHA-256): user "user",
// password "pencil".
const Vector = struct {
    hash: scram.Hash,
    nonce: []const u8,
    server_nonce: []const u8,
    salt_b64: []const u8,
    client_first: []const u8,
    server_first: []const u8,
    client_final: []const u8,
    server_final: []const u8,
};

const rfc5802: Vector = .{
    .hash = .sha1,
    .nonce = "fyko+d2lbbFgONRv9qkxdawL",
    .server_nonce = "3rfcNHYJY1ZVvWVs7j",
    .salt_b64 = "QSXCR+Q6sek8bf92",
    .client_first = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL",
    .server_first = "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096",
    .client_final = "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=v0X8v3Bz2T0CJGbJQyF0X+HI4Ts=",
    .server_final = "v=rmF9pqV8S7suAoZWja4dJRkFsKQ=",
};

const rfc7677: Vector = .{
    .hash = .sha256,
    .nonce = "rOprNGfwEbeRWgbNEkqO",
    .server_nonce = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
    .salt_b64 = "W22ZaJ0SNY7soEsUEjb6gQ==",
    .client_first = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO",
    .server_first = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
    .client_final = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=",
    .server_final = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=",
};

fn credsOf(v: Vector, password: []const u8) !StoredCredentials {
    var salt: [32]u8 = undefined;
    const n = try b64.Decoder.calcSizeForSlice(v.salt_b64);
    try b64.Decoder.decode(salt[0..n], v.salt_b64);
    return StoredCredentials.derive(v.hash, password, salt[0..n], 4096);
}

test "the RFC example exchanges, message for message, as the client" {
    for ([_]Vector{ rfc5802, rfc7677 }) |v| {
        var c = try Client.init(.{ .hash = v.hash, .user = "user", .nonce = v.nonce });
        defer c.deinit();
        var buf: [256]u8 = undefined;
        try testing.expectEqualStrings(v.client_first, try c.clientFirst(&buf));
        try testing.expectEqualStrings(v.client_final, try c.clientFinal(v.server_first, "pencil", .{}, &buf));
        try c.verifyServerFinal(v.server_final);
        try testing.expect(c.verified());
        try testing.expectEqualStrings(v.hash.mechanism(false), c.mechanism());
    }
}

test "the RFC example exchanges, message for message, as the server" {
    for ([_]Vector{ rfc5802, rfc7677 }) |v| {
        var s = try Server.init(.{ .hash = v.hash, .nonce = v.server_nonce });
        defer s.deinit();
        const who = try s.readClientFirst(v.client_first);
        try testing.expectEqualStrings("user", who.user);
        try testing.expectEqualStrings("", who.authzid);
        const creds = try credsOf(v, "pencil");
        var buf: [256]u8 = undefined;
        try testing.expectEqualStrings(v.server_first, try s.serverFirst(&creds, &buf));
        const out = try s.serverFinal(v.client_final, &buf);
        try testing.expect(out.authenticated);
        try testing.expectEqualStrings(v.server_final, out.message);
    }
}

/// One whole exchange between our client and our server.
fn exchange(hash: scram.Hash, client_pw: []const u8, server_pw: []const u8, cb: scram.Binding, server_opts: scram.ServerOptions) !struct { scram.ServerOutcome, ?anyerror } {
    var c = try Client.init(.{ .hash = hash, .user = "u,=x", .authzid = "admin", .nonce = "clientNONCE", .binding = cb });
    defer c.deinit();
    var opts = server_opts;
    opts.hash = hash;
    var s = try Server.init(opts);
    defer s.deinit();
    var b1: [512]u8 = undefined;
    var b2: [512]u8 = undefined;
    var b3: [512]u8 = undefined;
    const who = try s.readClientFirst(try c.clientFirst(&b1));
    try testing.expectEqualStrings("u,=x", who.user);
    try testing.expectEqualStrings("admin", who.authzid);
    const creds = try StoredCredentials.derive(hash, server_pw, "salt-salt-salt!!", 4096);
    const sf = try s.serverFirst(&creds, &b2);
    const cf = try c.clientFinal(sf, client_pw, .{}, &b3);
    var b4: [512]u8 = undefined;
    const out = try s.serverFinal(cf, &b4);
    const verdict: ?anyerror = if (c.verifyServerFinal(out.message)) null else |e| e;
    return .{ out, verdict };
}

test "our client and our server agree, for every hash, bound and unbound" {
    const ep: [32]u8 = @splat(0x42);
    const exp: [scram.tls_exporter_len]u8 = @splat(0x17);
    inline for ([_]scram.Hash{ .sha1, .sha256, .sha512 }) |h| {
        {
            const out, const v = try exchange(h, "pencil", "pencil", .none, .{ .nonce = "srv" });
            try testing.expect(out.authenticated);
            try testing.expect(v == null);
        }
        for ([_]scram.ChannelBinding{
            .{ .type = .tls_server_end_point, .data = &ep },
            .{ .type = .tls_exporter, .data = &exp },
            .{ .type = .tls_unique, .data = ep[0..12] },
        }) |cb| {
            const out, const v = try exchange(h, "pencil", "pencil", .{ .bound = cb }, .{ .nonce = "srv", .plus = true, .channel_binding = cb });
            try testing.expect(out.authenticated);
            try testing.expect(v == null);
        }
        {
            // A wrong password: the server says invalid-proof, the client reads the rejection.
            const out, const v = try exchange(h, "pencil", "other", .none, .{ .nonce = "srv" });
            try testing.expect(!out.authenticated);
            try testing.expectEqual(scram.ServerError.invalid_proof, out.failure.?);
            try testing.expectEqualStrings("e=invalid-proof", out.message);
            try testing.expectEqual(@as(?anyerror, error.ServerRejected), v);
        }
    }
}

test "channel binding: a different channel on each side is caught by the server" {
    const mine: [32]u8 = @splat(0x42);
    const theirs: [32]u8 = @splat(0x43);
    const out, const v = try exchange(.sha256, "pencil", "pencil", .{ .bound = .{ .type = .tls_server_end_point, .data = &theirs } }, .{
        .nonce = "srv",
        .plus = true,
        .channel_binding = .{ .type = .tls_server_end_point, .data = &mine },
    });
    try testing.expect(!out.authenticated);
    try testing.expectEqual(scram.ServerError.channel_bindings_dont_match, out.failure.?);
    try testing.expectEqual(@as(?anyerror, error.ServerRejected), v);
}

test "channel binding: the flag must agree with the mechanism and with the channel (no downgrade)" {
    const ep: [32]u8 = @splat(0x42);
    const cb: scram.ChannelBinding = .{ .type = .tls_server_end_point, .data = &ep };
    const Case = struct { first: []const u8, opts: scram.ServerOptions, err: scram.Error };
    for ([_]Case{
        // -PLUS chosen, but the client says it does not bind.
        .{ .first = "n,,n=u,r=x", .opts = .{ .nonce = "s", .plus = true, .channel_binding = cb }, .err = error.ChannelBindingMismatch },
        .{ .first = "y,,n=u,r=x", .opts = .{ .nonce = "s", .plus = true, .channel_binding = cb }, .err = error.ChannelBindingMismatch },
        // A binding asked for under a plain mechanism.
        .{ .first = "p=tls-server-end-point,,n=u,r=x", .opts = .{ .nonce = "s", .channel_binding = cb }, .err = error.ChannelBindingMismatch },
        // "y" (I could bind, the server cannot) while this server offered -PLUS: a downgrade.
        .{ .first = "y,,n=u,r=x", .opts = .{ .nonce = "s", .channel_binding = cb, .offered_plus = true }, .err = error.ChannelBindingDowngrade },
        // A type this channel does not give, an unknown type (no channel at
        // all is refused by `Server.init`, below).
        .{ .first = "p=tls-exporter,,n=u,r=x", .opts = .{ .nonce = "s", .plus = true, .channel_binding = cb }, .err = error.UnsupportedChannelBindingType },
        .{ .first = "p=tls-bogus,,n=u,r=x", .opts = .{ .nonce = "s", .plus = true, .channel_binding = cb }, .err = error.UnsupportedChannelBindingType },
        // Malformed GS2 headers and bare messages.
        .{ .first = "q,,n=u,r=x", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,b=x,n=u,r=x", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,,n=u", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,,r=x,n=u", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,,n=u=2D,r=x", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,,n=u,r=a b", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,,n=u,r=", .opts = .{ .nonce = "s" }, .err = error.MalformedMessage },
        .{ .first = "n,,m=ext,n=u,r=x", .opts = .{ .nonce = "s" }, .err = error.ExtensionsNotSupported },
    }) |case| {
        var s = try Server.init(case.opts);
        try testing.expectError(case.err, s.readClientFirst(case.first));
        // And the server is done with that exchange.
        try testing.expectError(error.InvalidState, s.readClientFirst("n,,n=u,r=x"));
    }
    // "y" where the server offered no -PLUS: fine.
    var s = try Server.init(.{ .nonce = "s", .channel_binding = cb });
    _ = try s.readClientFirst("y,,n=u,r=x");
    // Offering or running -PLUS with no channel data is refused at set-up
    // (it would leave a "y" from a downgraded client unnoticed).
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = "s", .offered_plus = true }));
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = "s", .plus = true }));
    // Extensions after the nonce are ignored.
    var e = try Server.init(.{ .nonce = "s" });
    _ = try e.readClientFirst("n,,n=u,r=x,x=1");
}

test "the client's GS2 header and c= for n, y and every p= type" {
    var first: [700]u8 = undefined;
    const hash: [32]u8 = @splat(0xab);
    const cases = [_]struct { b: scram.Binding, first: []const u8, c: []const u8, bound: bool }{
        .{ .b = .none, .first = "n,,n=,r=nonce", .c = "c=biws,", .bound = false },
        .{ .b = .client_supports, .first = "y,,n=,r=nonce", .c = "c=eSws,", .bound = false },
        // base64("p=tls-server-end-point,," ++ 32 x 0xab)
        .{ .b = .{ .bound = .{ .type = .tls_server_end_point, .data = &hash } }, .first = "p=tls-server-end-point,,n=,r=nonce", .c = "c=cD10bHMtc2VydmVyLWVuZC1wb2ludCwsq6urq6urq6urq6urq6urq6urq6urq6urq6urq6urq6s=,", .bound = true },
        .{ .b = .{ .bound = .{ .type = .tls_exporter, .data = &hash } }, .first = "p=tls-exporter,,n=,r=nonce", .c = "c=cD10bHMtZXhwb3J0ZXIsLKurq6urq6urq6urq6urq6urq6urq6urq6urq6urq6ur,", .bound = true },
    };
    for (cases) |case| {
        var c = try Client.init(.{ .nonce = "nonce", .binding = case.b });
        defer c.deinit();
        try testing.expectEqualStrings(case.first, try c.clientFirst(&first));
        try testing.expectEqual(case.bound, c.channelBound());
        try testing.expectEqualStrings(scram.Hash.sha256.mechanism(case.bound), c.mechanism());
        var out: [512]u8 = undefined;
        const final = try c.clientFinal("r=nonceSERVER,s=c2FsdA==,i=4096", "pw", .{}, &out);
        try testing.expect(std.mem.startsWith(u8, final, case.c));
    }
    // Empty binding data never means "no binding"; over 64 bytes is refused.
    try testing.expectError(error.InvalidArgument, Client.init(.{ .nonce = "nonce", .binding = .{ .bound = .{ .type = .tls_server_end_point, .data = "" } } }));
    const big: [65]u8 = @splat(1);
    try testing.expectError(error.InvalidArgument, Client.init(.{ .nonce = "nonce", .binding = .{ .bound = .{ .type = .tls_exporter, .data = &big } } }));
    // With an authzid: "n,a=adm=2Cin,".
    var c = try Client.init(.{ .nonce = "n", .authzid = "adm,in" });
    try testing.expectEqualStrings("n,a=adm=2Cin,n=,r=n", try c.clientFirst(&first));
}

test "the client nonce: printable ASCII without a comma (RFC 5802 §5.1), at most 128 characters" {
    const longest: [128]u8 = @splat('n');
    _ = try Client.init(.{ .nonce = &longest });
    const too_long: [129]u8 = @splat('n');
    try testing.expectError(error.InvalidArgument, Client.init(.{ .nonce = &too_long }));
    _ = try Client.init(.{ .nonce = "!~" });
    for ([_][]const u8{ "", "a b", "a\x7f", "a,b" }) |bad|
        try testing.expectError(error.InvalidArgument, Client.init(.{ .nonce = bad }));
    var raw: [scram.nonce_raw_len]u8 = undefined;
    for (&raw, 0..) |*b, i| b.* = @truncate(i * 37);
    var out: [scram.nonce_len]u8 = undefined;
    const n = scram.nonceFromRandom(&raw, &out);
    try testing.expectEqual(@as(usize, 24), n.len);
    _ = try Client.init(.{ .nonce = n });
}

test "client: a server nonce with no part of the server's is taken (RFC 5802 s-nonce is optional)" {
    // xdg-go/scram and libpq accept it too; the client's own nonce is still fresh.
    var buf: [512]u8 = undefined;
    var c = try Client.init(.{ .user = "user", .nonce = rfc7677.nonce });
    defer c.deinit();
    const fin = try c.clientFinal("r=" ++ rfc7677.nonce ++ ",s=c2FsdA==,i=4096", "pencil", .{}, &buf);
    try testing.expect(std.mem.startsWith(u8, fin, "c=biws,r=" ++ rfc7677.nonce ++ ",p="));
}

test "client: a hostile or malformed server-first is refused before any key work" {
    var buf: [512]u8 = undefined;
    const v = rfc7677;
    const Case = struct { msg: []const u8, err: scram.Error, limits: scram.Limits = .{} };
    for ([_]Case{
        .{ .msg = "garbage", .err = error.MalformedMessage },
        .{ .msg = "m=x,r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096", .err = error.ExtensionsNotSupported },
        // The server's nonce must start with ours.
        .{ .msg = "r=XOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096", .err = error.NonceMismatch },
        .{ .msg = "r=rOpr,s=c2FsdA==,i=4096", .err = error.NonceMismatch },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqO x,s=c2FsdA==,i=4096", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqO\x7f,s=c2FsdA==,i=4096", .err = error.MalformedMessage },
        // The salt: base64, not empty.
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=,i=4096", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=***,i=4096", .err = error.MalformedMessage },
        // The count: a positive number without sign or leading zero, within the limits.
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=+4096", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=-1", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=04096", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=0", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4095", .err = error.IterationCountRefused },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=1000001", .err = error.IterationCountRefused },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=99999999999999999999", .err = error.IterationCountRefused },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=3", .err = error.IterationCountRefused, .limits = .{ .min_iterations = 1, .max_iterations = 2 } },
        // An attribute is "<letter>=<value>"; an extension with nothing in it is malformed.
        .{ .msg = "rrOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096,", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096,x=", .err = error.MalformedMessage },
        // libpq's policy refuses any extension.
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096,x=1", .err = error.MalformedMessage, .limits = .{ .extensions = .refuse } },
    }) |case| {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        try testing.expectError(case.err, c.clientFinal(case.msg, "pencil", case.limits, &buf));
        // A failed exchange cannot be continued, not even with the real message.
        try testing.expectError(error.InvalidState, c.clientFinal(v.server_first, "pencil", .{}, &buf));
    }
    // An extension is ignored by default, and the lower bound of 1 is allowed.
    var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
    _ = try c.clientFinal("r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=1,x=1", "pencil", .{ .min_iterations = 1 }, &buf);
    var d = try Client.init(.{ .user = "user", .nonce = v.nonce });
    _ = try d.clientFinal("r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=1000000", "pencil", .{ .max_iterations = 1_000_000, .min_iterations = 1_000_000 }, &buf);
}

test "client: the server's verdict — e=, a forged or malformed v=, extensions after it" {
    var buf: [256]u8 = undefined;
    const v = rfc7677;
    {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        _ = try c.clientFinal(v.server_first, "pencil", .{}, &buf);
        try testing.expectError(error.ServerRejected, c.verifyServerFinal("e=invalid-proof"));
        try testing.expectEqualStrings("invalid-proof", c.serverError());
        try testing.expect(!c.verified());
    }
    for ([_]struct { msg: []const u8, err: scram.Error }{
        .{ .msg = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", .err = error.ServerSignatureMismatch },
        .{ .msg = "v=AAAA", .err = error.MalformedMessage }, // 3 bytes
        .{ .msg = "v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", .err = error.MalformedMessage }, // 33 bytes
        .{ .msg = "", .err = error.MalformedMessage },
        .{ .msg = "x=1", .err = error.MalformedMessage },
    }) |case| {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        _ = try c.clientFinal(v.server_first, "pencil", .{}, &buf);
        try testing.expectError(case.err, c.verifyServerFinal(case.msg));
        // The server's real signature is no second chance.
        try testing.expectError(error.InvalidState, c.verifyServerFinal(v.server_final));
    }
    {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        _ = try c.clientFinal(v.server_first, "pencil", .{}, &buf);
        try c.verifyServerFinal(v.server_final ++ ",x=1");
    }
    {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        _ = try c.clientFinal(v.server_first, "pencil", .{ .extensions = .refuse }, &buf);
        try testing.expectError(error.MalformedMessage, c.verifyServerFinal(v.server_final ++ ",x=1"));
    }
    // Out of order.
    var c = try Client.init(.{ .nonce = "n" });
    try testing.expectError(error.InvalidState, c.verifyServerFinal(v.server_final));
}

test "server: a hostile client-final — nonce, binding, proof, shape" {
    const v = rfc7677;
    const creds = try credsOf(v, "pencil");
    const Case = struct { msg: []const u8, failure: ?scram.ServerError = null, err: ?scram.Error = null };
    for ([_]Case{
        .{ .msg = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", .failure = .invalid_proof },
        .{ .msg = "c=biws,r=rOprNGfwEbeRWgbNEkqO,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=", .failure = .other_error },
        .{ .msg = "c=eSws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=", .failure = .channel_bindings_dont_match },
        .{ .msg = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0", .err = error.MalformedMessage },
        .{ .msg = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=AAAA", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,c=biws,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=", .err = error.MalformedMessage },
        .{ .msg = "c=***,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=", .err = error.MalformedMessage },
    }) |case| {
        var s = try Server.init(.{ .nonce = v.server_nonce });
        _ = try s.readClientFirst(v.client_first);
        var buf: [256]u8 = undefined;
        _ = try s.serverFirst(&creds, &buf);
        if (case.err) |e| {
            try testing.expectError(e, s.serverFinal(case.msg, &buf));
        } else {
            const out = try s.serverFinal(case.msg, &buf);
            try testing.expect(!out.authenticated);
            try testing.expectEqual(case.failure.?, out.failure.?);
            // Never the expected signature or key in what goes back.
            try testing.expect(std.mem.startsWith(u8, out.message, "e="));
        }
        try testing.expectError(error.InvalidState, s.serverFinal(v.client_final, &buf));
    }
    // An extension before the proof is part of the signed message and accepted.
    var s = try Server.init(.{ .nonce = "S" });
    var c = try Client.init(.{ .nonce = "C" });
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    _ = try s.readClientFirst(try c.clientFirst(&b1));
    const cr = try StoredCredentials.derive(.sha256, "pw", "saltsalt", 4096);
    const sf = try s.serverFirst(&cr, &b2);
    const cf = try c.clientFinal(sf, "pw", .{}, &b1);
    const p_at = std.mem.lastIndexOf(u8, cf, ",p=").?;
    var with_ext: [300]u8 = undefined;
    const msg = try std.fmt.bufPrint(&with_ext, "{s},x=1{s}", .{ cf[0..p_at], cf[p_at..] });
    // The proof was made over the message without "x=1", so it no longer verifies.
    const out = try s.serverFinal(msg, &b2);
    try testing.expectEqual(scram.ServerError.invalid_proof, out.failure.?);
}

test "server: an unknown user's fake credentials fail exactly like a wrong password" {
    const secret = "the server's own constant secret";
    const a1 = StoredCredentials.fake(.sha256, secret, "ghost", 4096);
    const a2 = StoredCredentials.fake(.sha256, secret, "ghost", 4096);
    const b = StoredCredentials.fake(.sha256, secret, "other", 4096);
    // The same salt every time for the same name, another for another name.
    try testing.expectEqualSlices(u8, a1.salt(), a2.salt());
    try testing.expect(!std.mem.eql(u8, a1.salt(), b.salt()));
    try testing.expectEqual(@as(usize, 16), a1.salt().len);
    var s = try Server.init(.{ .nonce = "S" });
    var c = try Client.init(.{ .user = "ghost", .nonce = "C" });
    var b1: [256]u8 = undefined;
    var b2: [256]u8 = undefined;
    const who = try s.readClientFirst(try c.clientFirst(&b1));
    try testing.expectEqualStrings("ghost", who.user);
    const sf = try s.serverFirst(&a1, &b2);
    const cf = try c.clientFinal(sf, "anything", .{}, &b1);
    const out = try s.serverFinal(cf, &b2);
    try testing.expectEqual(scram.ServerError.invalid_proof, out.failure.?);
    try testing.expectEqualStrings("e=invalid-proof", out.message);
}

test "server: out of order, credentials of another hash, bad options" {
    var s = try Server.init(.{ .nonce = "S" });
    var buf: [256]u8 = undefined;
    const cr = try StoredCredentials.derive(.sha1, "pw", "saltsalt", 4096);
    try testing.expectError(error.InvalidState, s.serverFirst(&cr, &buf));
    try testing.expectError(error.InvalidState, s.serverFinal("c=biws", &buf));
    _ = try s.readClientFirst("n,,n=u,r=x");
    try testing.expectError(error.InvalidArgument, s.serverFirst(&cr, &buf));
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = "" }));
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = "a,b" }));
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = "S", .channel_binding = .{ .type = .tls_exporter, .data = "" } }));
    try testing.expectEqual(scram.ServerError.server_does_support_channel_binding, scram.ServerError.of(error.ChannelBindingDowngrade));
    try testing.expectEqualStrings("server-does-support-channel-binding", scram.ServerError.server_does_support_channel_binding.text());
}

test "stored credentials: RFC 7677's keys in RFC 5803's text, and back" {
    const creds = try credsOf(rfc7677, "pencil");
    var out: [StoredCredentials.max_text_len]u8 = undefined;
    const text = try creds.format(&out);
    try testing.expectEqualStrings("SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=", text);
    const back = try StoredCredentials.parse(text);
    try testing.expectEqual(scram.Hash.sha256, back.hash);
    try testing.expectEqual(@as(u32, 4096), back.iterations);
    try testing.expectEqualSlices(u8, creds.salt(), back.salt());
    try testing.expectEqualSlices(u8, creds.storedKey(), back.storedKey());
    try testing.expectEqualSlices(u8, creds.serverKey(), back.serverKey());
    // SHA-1 and SHA-512 round-trip too, with the longest salt.
    const salt: [scram.max_salt_len]u8 = @splat(9);
    inline for ([_]scram.Hash{ .sha1, .sha512 }) |h| {
        const c = try StoredCredentials.derive(h, "pw", &salt, 1);
        const t = try c.format(&out);
        try testing.expect(std.mem.startsWith(u8, t, comptime h.mechanism(false) ++ "$1:"));
        const p = try StoredCredentials.parse(t);
        try testing.expectEqualSlices(u8, c.storedKey(), p.storedKey());
    }
    for ([_][]const u8{
        "",
        "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==",
        "SCRAM-SHA-256-PLUS$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=",
        "SCRAM-SHA-256$04096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=",
        "SCRAM-SHA-256$4096:$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=",
        "SCRAM-SHA-1$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=",
        "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=",
        "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:wfPLwcE6nTWhTAmQ7tl2KeoiWGPlZqQxSrmfPwDl2dU=$x",
    }) |bad| try testing.expectError(error.MalformedMessage, StoredCredentials.parse(bad));
    try testing.expectError(error.InvalidArgument, StoredCredentials.derive(.sha256, "pw", "", 4096));
    try testing.expectError(error.InvalidArgument, StoredCredentials.derive(.sha256, "pw", "s", 0));
}

test "stored credentials: the count is part of the key" {
    const a = try StoredCredentials.derive(.sha256, "pencil", "saltsalt", 1);
    const b = try StoredCredentials.derive(.sha256, "pencil", "saltsalt", 2);
    try testing.expect(!std.mem.eql(u8, a.storedKey(), b.storedKey()));
}

// ── tls-server-end-point ────────────────────────────────────────────────────

const max_cb = scram.max_cb_data_len;
const tlsServerEndPoint = scram.tlsServerEndPoint;

test "tlsServerEndPoint: RSASSA-PSS hashes with the hash in its parameters" {
    const der = @embedFile("testdata/server_pss.der");
    var out: [max_cb]u8 = undefined;
    // Signed RSASSA-PSS with SHA-384.
    var want: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(der, &want, .{});
    try testing.expectEqualSlices(u8, &want, try tlsServerEndPoint(der, &out));
    // The outer AlgorithmIdentifier's hash and MGF1 hash switched to SHA-256.
    const sha384_oid = "\x60\x86\x48\x01\x65\x03\x04\x02\x02";
    var patched: [2048]u8 = undefined;
    @memcpy(patched[0..der.len], der);
    const second = std.mem.lastIndexOf(u8, der, sha384_oid).?;
    const first = std.mem.lastIndexOf(u8, der[0..second], sha384_oid).?;
    patched[first + sha384_oid.len - 1] = 0x01;
    patched[second + sha384_oid.len - 1] = 0x01;
    var want256: [32]u8 = undefined;
    Sha256.hash(patched[0..der.len], &want256, .{});
    try testing.expectEqualSlices(u8, &want256, try tlsServerEndPoint(patched[0..der.len], &out));
    // The same two places naming SHA-224 and SHA-512.
    var want224: [28]u8 = undefined;
    patched[first + sha384_oid.len - 1] = 0x04;
    patched[second + sha384_oid.len - 1] = 0x04;
    std.crypto.hash.sha2.Sha224.hash(patched[0..der.len], &want224, .{});
    try testing.expectEqualSlices(u8, &want224, try tlsServerEndPoint(patched[0..der.len], &out));
    var want512: [64]u8 = undefined;
    patched[first + sha384_oid.len - 1] = 0x03;
    patched[second + sha384_oid.len - 1] = 0x03;
    std.crypto.hash.sha2.Sha512.hash(patched[0..der.len], &want512, .{});
    try testing.expectEqualSlices(u8, &want512, try tlsServerEndPoint(patched[0..der.len], &out));
    // Default parameters (an empty SEQUENCE, or none): SHA-1, so SHA-256.
    const pss_oid = "\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
    for ([_][]const u8{ "\x30\x14\x30\x00\x30\x0d" ++ pss_oid ++ "\x30\x00\x03\x01\x00", "\x30\x12\x30\x00\x30\x0b" ++ pss_oid ++ "\x03\x01\x00" }) |tiny| {
        Sha256.hash(tiny, &want256, .{});
        try testing.expectEqualSlices(u8, &want256, try tlsServerEndPoint(tiny, &out));
    }
    // Parameters naming a hash nobody knows: no binding.
    patched[first + sha384_oid.len - 1] = 0x7f;
    patched[second + sha384_oid.len - 1] = 0x7f;
    try testing.expectError(error.UnsupportedSignatureAlgorithm, tlsServerEndPoint(patched[0..der.len], &out));
}

test "tlsServerEndPoint: DSA with SHA-224 / SHA-256 hashes with that hash; Ed25519 has no binding" {
    var out: [max_cb]u8 = undefined;
    // Certificate { tbs: SEQUENCE {}, AlgorithmIdentifier { oid }, BIT STRING }.
    const dsa_sha224 = "\x30\x12\x30\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x01\x03\x01\x00";
    const dsa_sha256 = "\x30\x12\x30\x00\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03\x02\x03\x01\x00";
    var want224: [28]u8 = undefined;
    std.crypto.hash.sha2.Sha224.hash(dsa_sha224, &want224, .{});
    try testing.expectEqualSlices(u8, &want224, try tlsServerEndPoint(dsa_sha224, &out));
    var want256: [32]u8 = undefined;
    Sha256.hash(dsa_sha256, &want256, .{});
    try testing.expectEqualSlices(u8, &want256, try tlsServerEndPoint(dsa_sha256, &out));
    // Ed25519 (1.3.101.112) names no hash: RFC 5929 §4.1 leaves it undefined.
    const ed25519 = "\x30\x0c\x30\x00\x30\x05\x06\x03\x2b\x65\x70\x03\x01\x00";
    try testing.expectError(error.UnsupportedSignatureAlgorithm, tlsServerEndPoint(ed25519, &out));
}

test "tlsServerEndPoint: a real ECDSA certificate; truncations and junk never panic" {
    const pem = @embedFile("testdata/server.pem");
    const begin = std.mem.indexOf(u8, pem, "-----\n").? + 6;
    const end = std.mem.indexOf(u8, pem, "\n-----END").?;
    var clean: [4096]u8 = undefined;
    var n: usize = 0;
    for (pem[begin..end]) |ch| if (ch != '\n') {
        clean[n] = ch;
        n += 1;
    };
    var buf: [2048]u8 = undefined;
    const len = try b64.Decoder.calcSizeForSlice(clean[0..n]);
    try b64.Decoder.decode(buf[0..len], clean[0..n]);
    const cert = buf[0..len];
    var out: [max_cb]u8 = undefined;
    var want: [32]u8 = undefined;
    Sha256.hash(cert, &want, .{});
    try testing.expectEqualSlices(u8, &want, try tlsServerEndPoint(cert, &out));
    // The algorithm OID swapped in place: ecdsa-with-SHA384 hashes with SHA-384.
    const ecdsa_sha256 = "\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    const at = std.mem.lastIndexOf(u8, cert, ecdsa_sha256).?;
    var patched: [2048]u8 = undefined;
    @memcpy(patched[0..cert.len], cert);
    patched[at + ecdsa_sha256.len - 1] = 0x03;
    var want384: [48]u8 = undefined;
    std.crypto.hash.sha2.Sha384.hash(patched[0..cert.len], &want384, .{});
    try testing.expectEqualSlices(u8, &want384, try tlsServerEndPoint(patched[0..cert.len], &out));
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(cert[0 .. cert.len - 1], &out));
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint("\x30\x00", &out));
    for (0..cert.len) |k| _ = tlsServerEndPoint(cert[0..k], &out) catch {};
    var prng: std.Random.DefaultPrng = .init(5);
    var junk: [64]u8 = undefined;
    for (0..5000) |_| {
        prng.random().bytes(&junk);
        junk[0] = 0x30;
        _ = tlsServerEndPoint(junk[0..prng.random().uintAtMost(usize, junk.len)], &out) catch {};
    }
}

/// An X.509 certificate with the given signature algorithm OID content bytes and
/// nothing else of substance: SEQUENCE { SEQUENCE {}, SEQUENCE { OID }, BIT STRING }.
fn syntheticCert(buf: []u8, oid: []const u8) []const u8 {
    const alg_len = 2 + oid.len;
    const content = 2 + (2 + alg_len) + 3;
    const parts = [_][]const u8{ &.{ 0x30, @intCast(content) }, "\x30\x00", &.{ 0x30, @intCast(alg_len), 0x06, @intCast(oid.len) }, oid, "\x03\x01\x00" };
    var n: usize = 0;
    for (parts) |p| {
        @memcpy(buf[n..][0..p.len], p);
        n += p.len;
    }
    return buf[0..n];
}

test "tlsServerEndPoint: every signature algorithm maps to its hash (RFC 5929 §4.1; MD5, SHA-1 and DSA-SHA1 use SHA-256)" {
    const sha2 = std.crypto.hash.sha2;
    const rows = [_]struct { oid: []const u8, hash_len: usize }{
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x04", .hash_len = 32 }, // md5WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x05", .hash_len = 32 }, // sha1WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x01", .hash_len = 32 }, // ecdsa-with-SHA1
        .{ .oid = "\x2a\x86\x48\xce\x38\x04\x03", .hash_len = 32 }, // dsa-with-sha1
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0e", .hash_len = 28 }, // sha224WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x01", .hash_len = 28 }, // ecdsa-with-SHA224
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b", .hash_len = 32 }, // sha256WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x02", .hash_len = 32 }, // ecdsa-with-SHA256
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0c", .hash_len = 48 }, // sha384WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x03", .hash_len = 48 }, // ecdsa-with-SHA384
        .{ .oid = "\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0d", .hash_len = 64 }, // sha512WithRSAEncryption
        .{ .oid = "\x2a\x86\x48\xce\x3d\x04\x03\x04", .hash_len = 64 }, // ecdsa-with-SHA512
    };
    for (rows) |row| {
        var cert_buf: [64]u8 = undefined;
        const cert = syntheticCert(&cert_buf, row.oid);
        var want: [64]u8 = undefined;
        switch (row.hash_len) {
            28 => sha2.Sha224.hash(cert, want[0..28], .{}),
            32 => sha2.Sha256.hash(cert, want[0..32], .{}),
            48 => sha2.Sha384.hash(cert, want[0..48], .{}),
            64 => sha2.Sha512.hash(cert, want[0..64], .{}),
            else => unreachable,
        }
        var out: [max_cb]u8 = undefined;
        try testing.expectEqualSlices(u8, want[0..row.hash_len], try tlsServerEndPoint(cert, &out));
    }
    // Ed25519 (1.3.101.112) has no single hash.
    var cert_buf: [64]u8 = undefined;
    var out: [max_cb]u8 = undefined;
    try testing.expectError(error.UnsupportedSignatureAlgorithm, tlsServerEndPoint(syntheticCert(&cert_buf, "\x2b\x65\x70"), &out));
}

test "tlsServerEndPoint refuses a certificate whose outer structure is not DER" {
    var out: [max_cb]u8 = undefined;
    const ecdsa_sha256 = "\x2a\x86\x48\xce\x3d\x04\x03\x02";
    var buf: [64]u8 = undefined;
    const good = syntheticCert(&buf, ecdsa_sha256);
    _ = try tlsServerEndPoint(good, &out);
    var work: [64]u8 = undefined;
    // Layout: 30 LL | 30 00 | 30 0A 06 08 <8 bytes> | 03 01 00.
    const alg_at = 4;
    const oid_at = 6;
    const edits = [_]struct { at: usize, byte: u8 }{
        .{ .at = 0, .byte = 0x31 }, // the certificate is not a SEQUENCE
        .{ .at = alg_at, .byte = 0x31 }, // the algorithm is not a SEQUENCE
        .{ .at = oid_at, .byte = 0x07 }, // not an OBJECT IDENTIFIER
        .{ .at = alg_at + 1, .byte = 5 }, // the OID reaches past its SEQUENCE
    };
    for (edits) |e| {
        @memcpy(work[0..good.len], good);
        work[e.at] = e.byte;
        try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0..good.len], &out));
    }
    @memcpy(work[0..good.len], good);
    work[good.len] = 0; // bytes after the certificate
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0 .. good.len + 1], &out));
    // BER's indefinite length and more than four length octets are not DER.
    for ([_][]const u8{ "\x06\x80", "\x06\x85\x00\x00\x00\x00\x00" }) |oid_tlv| {
        const content = 2 + (2 + oid_tlv.len) + 3;
        const hdr = [_]u8{ 0x30, @intCast(content), 0x30, 0x00, 0x30, @intCast(oid_tlv.len) };
        @memcpy(work[0..hdr.len], &hdr);
        @memcpy(work[hdr.len..][0..oid_tlv.len], oid_tlv);
        @memcpy(work[hdr.len + oid_tlv.len ..][0..3], "\x03\x01\x00");
        try testing.expectError(error.MalformedCertificate, tlsServerEndPoint(work[0 .. hdr.len + oid_tlv.len + 3], &out));
    }
    // A signatureValue must follow the algorithm.
    const alg = "\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b";
    try testing.expectError(error.MalformedCertificate, tlsServerEndPoint("\x30\x0f" ++ "\x30\x00" ++ alg, &out));
    try testing.expectEqual(@as(usize, 32), (try tlsServerEndPoint("\x30\x13" ++ "\x30\x00" ++ alg ++ "\x03\x02\x00\x00", &out)).len);
}

test "tlsServerEndPoint: a certificate over 16 MiB carries its length in four octets" {
    const tbs_content: usize = 1 << 24;
    const alg = "\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02"; // ecdsa-with-SHA256
    const sig = "\x03\x01\x00";
    const content = (6 + tbs_content) + alg.len + sig.len;
    const cert = try testing.allocator.alloc(u8, 6 + content);
    defer testing.allocator.free(cert);
    @memset(cert, 0);
    cert[0] = 0x30;
    cert[1] = 0x84;
    std.mem.writeInt(u32, cert[2..6], @intCast(content), .big);
    cert[6] = 0x30;
    cert[7] = 0x84;
    std.mem.writeInt(u32, cert[8..12], @intCast(tbs_content), .big);
    @memcpy(cert[12 + tbs_content ..][0..alg.len], alg);
    @memcpy(cert[12 + tbs_content + alg.len ..][0..sig.len], sig);
    var want: [32]u8 = undefined;
    Sha256.hash(cert, &want, .{});
    var out: [max_cb]u8 = undefined;
    try testing.expectEqualSlices(u8, &want, try tlsServerEndPoint(cert, &out));
}

test "channel-binding type names, both ways" {
    inline for (@typeInfo(scram.CbType).@"enum".field_names) |f| {
        const t = @field(scram.CbType, f);
        try testing.expectEqual(t, scram.CbType.fromName(t.name()).?);
    }
    try testing.expectEqualStrings("tls-server-end-point", scram.CbType.tls_server_end_point.name());
    try testing.expectEqualStrings("tls-exporter", scram.CbType.tls_exporter.name());
    try testing.expectEqualStrings("tls-unique", scram.CbType.tls_unique.name());
    try testing.expect(scram.CbType.fromName("TLS-UNIQUE") == null);
}

test "clientFinalWith: ClientKey and ServerKey in place of the password give the RFC exchange" {
    const H1 = std.crypto.auth.hmac.HmacSha1;
    const H256 = std.crypto.auth.hmac.sha2.HmacSha256;
    inline for (.{ .{ rfc5802, H1 }, .{ rfc7677, H256 } }) |pair| {
        const v = pair[0];
        const Mac = pair[1];
        // RFC 5802 §3, re-derived here with std: SaltedPassword, then the keys.
        var salt: [32]u8 = undefined;
        const sn = try b64.Decoder.calcSizeForSlice(v.salt_b64);
        try b64.Decoder.decode(salt[0..sn], v.salt_b64);
        var salted: [Mac.mac_length]u8 = undefined;
        try std.crypto.pwhash.pbkdf2(&salted, "pencil", salt[0..sn], 4096, Mac);
        var ck: [Mac.mac_length]u8 = undefined;
        var sk: [Mac.mac_length]u8 = undefined;
        Mac.create(&ck, "Client Key", &salted);
        Mac.create(&sk, "Server Key", &salted);

        // Both keys, no password: the same messages as with the password.
        {
            var c = try Client.init(.{ .hash = v.hash, .user = "user", .nonce = v.nonce });
            defer c.deinit();
            var buf: [256]u8 = undefined;
            _ = try c.clientFirst(&buf);
            try testing.expectEqualStrings(v.client_final, try c.clientFinalWith(v.server_first, .{ .client_key = &ck, .server_key = &sk }, .{}, &buf));
            try c.verifyServerFinal(v.server_final);
            try testing.expect(c.verified());
        }
        // The server key with the password: the proof from the password.
        {
            var c = try Client.init(.{ .hash = v.hash, .user = "user", .nonce = v.nonce });
            defer c.deinit();
            var buf: [256]u8 = undefined;
            _ = try c.clientFirst(&buf);
            try testing.expectEqualStrings(v.client_final, try c.clientFinalWith(v.server_first, .{ .password = "pencil", .server_key = &sk }, .{}, &buf));
            try c.verifyServerFinal(v.server_final);
        }
        // A wrong ServerKey: the genuine server's signature does not verify.
        {
            var bad = sk;
            bad[0] ^= 1;
            var c = try Client.init(.{ .hash = v.hash, .user = "user", .nonce = v.nonce });
            defer c.deinit();
            var buf: [256]u8 = undefined;
            _ = try c.clientFirst(&buf);
            _ = try c.clientFinalWith(v.server_first, .{ .client_key = &ck, .server_key = &bad }, .{}, &buf);
            try testing.expectError(error.ServerSignatureMismatch, c.verifyServerFinal(v.server_final));
        }
        // Refused before anything: a ClientKey alone (nothing checks the
        // server), a key of the wrong length; the client may still go on.
        {
            var c = try Client.init(.{ .hash = v.hash, .user = "user", .nonce = v.nonce });
            defer c.deinit();
            var buf: [256]u8 = undefined;
            _ = try c.clientFirst(&buf);
            try testing.expectError(error.InvalidArgument, c.clientFinalWith(v.server_first, .{ .client_key = &ck }, .{}, &buf));
            try testing.expectError(error.InvalidArgument, c.clientFinalWith(v.server_first, .{ .client_key = ck[1..], .server_key = &sk }, .{}, &buf));
            try testing.expectError(error.InvalidArgument, c.clientFinalWith(v.server_first, .{ .password = "pencil", .server_key = sk[1..] }, .{}, &buf));
            try testing.expectEqualStrings(v.client_final, try c.clientFinalWith(v.server_first, .{ .password = "pencil" }, .{}, &buf));
        }
    }
}

// ── limits, state after a failure, message shapes (mutation audit 2026-12-03) ──
// Expected values come from SPEC § "Limits and refusals", RFC 5802 §7 and the
// declared contracts of the API, never from what the code returns.

const filler: [5000]u8 = @splat('a');

test "limits: the GS2 header is at most 512 bytes with the escaped authzid, on the client and on the server" {
    var out: [2048]u8 = undefined;
    // "n,a=" ++ authzid ++ "," is 512 bytes for a 507-character authzid.
    const c = try Client.init(.{ .nonce = "n", .authzid = filler[0..507] });
    try testing.expectEqual(@as(usize, 512 + "n=,r=n".len), (try c.clientFirst(&out)).len);
    try testing.expectError(error.InvalidArgument, Client.init(.{ .nonce = "n", .authzid = filler[0..508] }));
    var msg: [1200]u8 = undefined;
    var s = try Server.init(.{ .nonce = "s" });
    const who = try s.readClientFirst(try std.fmt.bufPrint(&msg, "n,a={s},n=u,r=x", .{filler[0..507]}));
    try testing.expectEqual(@as(usize, 507), who.authzid.len);
    for ([_]usize{ 508, 600 }) |n| {
        var t = try Server.init(.{ .nonce = "s" });
        try testing.expectError(error.MalformedMessage, t.readClientFirst(try std.fmt.bufPrint(&msg, "n,a={s},n=u,r=x", .{filler[0..n]})));
    }
}

test "limits: the client-first-message-bare is at most 1 KiB, a nonce 128 characters, binding data 64 bytes, a salt 256 bytes" {
    var msg: [1200]u8 = undefined;
    // "n=u,r=x,x=" ++ padding: 1024 bytes are taken, 1025 are not.
    for ([_]struct { pad: usize, ok: bool }{ .{ .pad = 1014, .ok = true }, .{ .pad = 1015, .ok = false } }) |case| {
        var s = try Server.init(.{ .nonce = "s" });
        const m = try std.fmt.bufPrint(&msg, "n,,n=u,r=x,x={s}", .{filler[0..case.pad]});
        if (case.ok) _ = try s.readClientFirst(m) else try testing.expectError(error.MalformedMessage, s.readClientFirst(m));
    }
    // The client nonce 128 characters next to a server nonce of 128, 129 is malformed.
    for ([_]struct { n: usize, ok: bool }{ .{ .n = 128, .ok = true }, .{ .n = 129, .ok = false } }) |case| {
        var s = try Server.init(.{ .nonce = filler[0..128] });
        const m = try std.fmt.bufPrint(&msg, "n,,n=u,r={s}", .{filler[0..case.n]});
        if (case.ok) _ = try s.readClientFirst(m) else try testing.expectError(error.MalformedMessage, s.readClientFirst(m));
    }
    // Server.init: the server's nonce 1..128 characters, binding data 1..64 bytes.
    _ = try Server.init(.{ .nonce = filler[0..128] });
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = filler[0..129] }));
    _ = try Server.init(.{ .nonce = "s", .channel_binding = .{ .type = .tls_exporter, .data = filler[0..64] } });
    try testing.expectError(error.InvalidArgument, Server.init(.{ .nonce = "s", .channel_binding = .{ .type = .tls_exporter, .data = filler[0..65] } }));
    // A salt: 1..256 bytes.
    _ = try StoredCredentials.derive(.sha256, "pw", filler[0..256], 1);
    try testing.expectError(error.InvalidArgument, StoredCredentials.derive(.sha256, "pw", filler[0..257], 1));
}

test "limits: a message of 4096 bytes is taken, 4097 is malformed (server-first, server-final, client-final)" {
    const v = rfc7677;
    var buf: [8192]u8 = undefined;
    var m: [4200]u8 = undefined;
    const Case = struct { total: usize, ok: bool };
    const cases = [_]Case{ .{ .total = max_message_len, .ok = true }, .{ .total = max_message_len + 1, .ok = false } };
    for (cases) |case| {
        // server-first "r=n" ++ padding ++ ",s=c2FsdA==,i=4096"
        const tail = ",s=c2FsdA==,i=4096";
        const sf = try std.fmt.bufPrint(&m, "r=n{s}{s}", .{ filler[0 .. case.total - 3 - tail.len], tail });
        var c = try Client.init(.{ .nonce = "n" });
        if (case.ok) _ = try c.clientFinal(sf, "pw", .{}, &buf) else try testing.expectError(error.MalformedMessage, c.clientFinal(sf, "pw", .{}, &buf));
    }
    for (cases) |case| {
        // server-final: the signature, then an ignored extension of any length
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        _ = try c.clientFinal(v.server_first, "pencil", .{}, &buf);
        const sfin = try std.fmt.bufPrint(&m, "{s},x={s}", .{ v.server_final, filler[0 .. case.total - v.server_final.len - 3] });
        if (case.ok) try c.verifyServerFinal(sfin) else try testing.expectError(error.MalformedMessage, c.verifyServerFinal(sfin));
    }
    const creds = try credsOf(v, "pencil");
    const p_at = std.mem.lastIndexOf(u8, v.client_final, ",p=").?;
    for (cases) |case| {
        // client-final: an extension before the proof (the proof then fails: an outcome, not an error)
        var s = try Server.init(.{ .nonce = v.server_nonce });
        _ = try s.readClientFirst(v.client_first);
        _ = try s.serverFirst(&creds, &buf);
        const cf = try std.fmt.bufPrint(&m, "{s},x={s}{s}", .{ v.client_final[0..p_at], filler[0 .. case.total - v.client_final.len - 3], v.client_final[p_at..] });
        try testing.expectEqual(case.total, cf.len);
        var out: [64]u8 = undefined;
        if (case.ok) {
            const res = try s.serverFinal(cf, &out);
            try testing.expectEqual(scram.ServerError.invalid_proof, res.failure.?);
        } else try testing.expectError(error.MalformedMessage, s.serverFinal(cf, &out));
    }
}

const max_message_len = scram.max_message_len;

test "clientFirst: out of exactly the message's size is enough, one byte less is NoSpaceLeft and can be retried" {
    const c = try Client.init(.{ .user = "user", .nonce = "nonce" });
    const want = "n,,n=user,r=nonce";
    var out: [64]u8 = undefined;
    try testing.expectEqualStrings(want, try c.clientFirst(out[0..want.len]));
    try testing.expectError(error.NoSpaceLeft, c.clientFirst(out[0 .. want.len - 1]));
    try testing.expectEqualStrings(want, try c.clientFirst(&out));
}

test "serverFirst: a too small out ends the exchange; exactly enough is enough" {
    const cr = try StoredCredentials.derive(.sha256, "pw", "saltsalt", 4096);
    var big: [256]u8 = undefined;
    var s = try Server.init(.{ .nonce = "S" });
    _ = try s.readClientFirst("n,,n=u,r=x");
    const full = try s.serverFirst(&cr, &big);
    const n = full.len;
    var s2 = try Server.init(.{ .nonce = "S" });
    _ = try s2.readClientFirst("n,,n=u,r=x");
    try testing.expectError(error.NoSpaceLeft, s2.serverFirst(&cr, big[0 .. n - 1]));
    // From serverFirst the exchange is then over: a retry is InvalidState.
    try testing.expectError(error.InvalidState, s2.serverFirst(&cr, &big));
    var s3 = try Server.init(.{ .nonce = "S" });
    _ = try s3.readClientFirst("n,,n=u,r=x");
    try testing.expectEqual(n, (try s3.serverFirst(&cr, big[0..n])).len);
}

test "server: client-first shapes that are not RFC 5802's are malformed" {
    for ([_][]const u8{
        "nx,,n=u,r=x", // the flag is exactly n, y or p=<type>
        "yz,,n=u,r=x",
        "n,bxyz,n=u,r=x", // an authzid is a=<name>
        "n,,n=u\x00v,r=x", // saslname has no NUL
        "n,a=u\x00v,n=u,r=x",
        "n,,n=u=2,r=x", // a truncated "=2C" / "=3D"
        "n,,n=u=,r=x",
        "n,,n=u=2D,r=x",
    }) |m| {
        var s = try Server.init(.{ .nonce = "s" });
        try testing.expectError(error.MalformedMessage, s.readClientFirst(m));
    }
    // "=2C" and "=3D" at the very end of a name decode.
    var s = try Server.init(.{ .nonce = "s" });
    const who = try s.readClientFirst("n,a=x=3D,n=u=2C,r=x");
    try testing.expectEqualStrings("u,", who.user);
    try testing.expectEqualStrings("x=", who.authzid);
}

test "server: a hostile client-final — empty or short extension, a binding shorter than the header, a nonce with more" {
    const v = rfc7677;
    const creds = try credsOf(v, "pencil");
    const proof = "p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const full_nonce = "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    const Case = struct { msg: []const u8, failure: ?scram.ServerError = null, err: ?scram.Error = null };
    for ([_]Case{
        // An attribute is "<letter>=<value>": an empty or too short one is malformed.
        .{ .msg = "c=biws," ++ full_nonce ++ ",zz," ++ proof, .err = error.MalformedMessage },
        .{ .msg = "c=biws," ++ full_nonce ++ ",1=x," ++ proof, .err = error.MalformedMessage },
        .{ .msg = "c=biws," ++ full_nonce ++ ",," ++ proof, .err = error.MalformedMessage },
        // p= is the last attribute and comes once (RFC 5802 §7; PostgreSQL
        // refuses anything else): a second one is not an extension.
        .{ .msg = "c=biws," ++ full_nonce ++ ",p=AAAA," ++ proof, .err = error.MalformedMessage },
        .{ .msg = "c=biws," ++ full_nonce ++ ",x=y,p=AAAA," ++ proof, .err = error.MalformedMessage },
        // c= is "n" (one byte) where the header "n,," is three: no match.
        .{ .msg = "c=bg==," ++ full_nonce ++ "," ++ proof, .failure = .channel_bindings_dont_match },
        // The server's nonce is exact: more after it is not this exchange's.
        .{ .msg = "c=biws," ++ full_nonce ++ "X," ++ proof, .failure = .other_error },
    }) |case| {
        var s = try Server.init(.{ .nonce = v.server_nonce });
        _ = try s.readClientFirst(v.client_first);
        var buf: [256]u8 = undefined;
        _ = try s.serverFirst(&creds, &buf);
        if (case.err) |e| {
            try testing.expectError(e, s.serverFinal(case.msg, &buf));
        } else {
            const out = try s.serverFinal(case.msg, &buf);
            try testing.expect(!out.authenticated);
            try testing.expectEqual(case.failure.?, out.failure.?);
        }
    }
    // An outcome that does not fit in out is NoSpaceLeft, and the exchange is over.
    var s = try Server.init(.{ .nonce = v.server_nonce });
    _ = try s.readClientFirst(v.client_first);
    var buf: [256]u8 = undefined;
    _ = try s.serverFirst(&creds, &buf);
    try testing.expectError(error.NoSpaceLeft, s.serverFinal("c=biws," ++ full_nonce ++ ",p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", buf[0..3]));
    try testing.expectError(error.InvalidState, s.serverFinal(v.client_final, &buf));
}

test "client: server-first attributes are <letter>=<value>; a count has digits only; a salt is at most 256 bytes" {
    var buf: [512]u8 = undefined;
    const v = rfc7677;
    const Case = struct { msg: []const u8, err: scram.Error };
    for ([_]Case{
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096,1=x", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096,xy=1", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=40/6", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=40:6", .err = error.MalformedMessage },
        .{ .msg = "r=rOprNGfwEbeRWgbNEkqOx,s=c2FsdA==,i=4096a", .err = error.MalformedMessage },
    }) |case| {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        try testing.expectError(case.err, c.clientFinal(case.msg, "pencil", .{}, &buf));
    }
    // 256 salt bytes are taken, 257 are not.
    const raw: [257]u8 = @splat(7);
    var salt_b64: [b64.Encoder.calcSize(257)]u8 = undefined;
    var m: [800]u8 = undefined;
    for ([_]struct { n: usize, ok: bool }{ .{ .n = 256, .ok = true }, .{ .n = 257, .ok = false } }) |case| {
        const enc = b64.Encoder.encode(&salt_b64, raw[0..case.n]);
        const sf = try std.fmt.bufPrint(&m, "r=rOprNGfwEbeRWgbNEkqOx,s={s},i=4096", .{enc});
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        if (case.ok) _ = try c.clientFinal(sf, "pencil", .{}, &buf) else try testing.expectError(error.MalformedMessage, c.clientFinal(sf, "pencil", .{}, &buf));
    }
}

test "client: the server's e= is kept up to 64 bytes; a signature differing in its last byte is no signature" {
    var buf: [256]u8 = undefined;
    const v = rfc7677;
    {
        var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
        _ = try c.clientFinal(v.server_first, "pencil", .{}, &buf);
        var m: [128]u8 = undefined;
        const msg = try std.fmt.bufPrint(&m, "e={s}", .{filler[0..100]});
        try testing.expectError(error.ServerRejected, c.verifyServerFinal(msg));
        try testing.expectEqualStrings(filler[0..64], c.serverError());
    }
    // RFC 7677's v= with its last decoded byte changed.
    var sig: [32]u8 = undefined;
    try b64.Decoder.decode(&sig, v.server_final[2..]);
    sig[31] ^= 1;
    var enc: [44]u8 = undefined;
    var m: [64]u8 = undefined;
    const msg = try std.fmt.bufPrint(&m, "v={s}", .{b64.Encoder.encode(&enc, &sig)});
    var c = try Client.init(.{ .user = "user", .nonce = v.nonce });
    _ = try c.clientFinal(v.server_first, "pencil", .{}, &buf);
    try testing.expectError(error.ServerSignatureMismatch, c.verifyServerFinal(msg));
}

test "stored credentials: fake keys are per user and per secret, stored and server keys differ; text needs room; a wiped key is zero" {
    const a = StoredCredentials.fake(.sha256, "secret one", "ghost", 4096);
    const a2 = StoredCredentials.fake(.sha256, "secret one", "ghost", 4096);
    const b = StoredCredentials.fake(.sha256, "secret one", "other", 4096);
    const c = StoredCredentials.fake(.sha256, "secret two", "ghost", 4096);
    try testing.expectEqualSlices(u8, a.storedKey(), a2.storedKey());
    try testing.expectEqualSlices(u8, a.serverKey(), a2.serverKey());
    for ([_]StoredCredentials{ b, c }) |other| {
        try testing.expect(!std.mem.eql(u8, a.storedKey(), other.storedKey()));
        try testing.expect(!std.mem.eql(u8, a.serverKey(), other.serverKey()));
        try testing.expect(!std.mem.eql(u8, a.salt(), other.salt()));
    }
    try testing.expect(!std.mem.eql(u8, a.storedKey(), a.serverKey()));

    const creds = try credsOf(rfc7677, "pencil");
    var text_buf: [StoredCredentials.max_text_len]u8 = undefined;
    const text = try creds.format(&text_buf);
    var small: [StoredCredentials.max_text_len]u8 = undefined;
    try testing.expectEqualStrings(text, try creds.format(small[0..text.len]));
    try testing.expectError(error.NoSpaceLeft, creds.format(small[0 .. text.len - 1]));

    // A server key of another length than the hash's is malformed.
    const head = "SCRAM-SHA-256$4096:W22ZaJ0SNY7soEsUEjb6gQ==$WG5d8oPm3OtcPnkdi4Uo7BkeZkBFzpcXkuLmtbsT4qY=:";
    const key33: [33]u8 = @splat(5);
    const key31: [31]u8 = @splat(5);
    var enc: [b64.Encoder.calcSize(33)]u8 = undefined;
    var m: [200]u8 = undefined;
    try testing.expectError(error.MalformedMessage, StoredCredentials.parse(try std.fmt.bufPrint(&m, "{s}{s}", .{ head, b64.Encoder.encode(&enc, &key33) })));
    try testing.expectError(error.MalformedMessage, StoredCredentials.parse(try std.fmt.bufPrint(&m, "{s}{s}", .{ head, b64.Encoder.encode(&enc, &key31) })));

    var w = creds;
    w.wipe();
    try testing.expect(std.mem.allEqual(u8, &w.stored_key, 0));
    try testing.expect(std.mem.allEqual(u8, &w.server_key, 0));
}

test "ServerError: RFC 5802 §7's e= values, and the mapping from this module's errors" {
    const E = scram.ServerError;
    for ([_]struct { e: E, text: []const u8 }{
        .{ .e = .invalid_encoding, .text = "invalid-encoding" },
        .{ .e = .extensions_not_supported, .text = "extensions-not-supported" },
        .{ .e = .invalid_proof, .text = "invalid-proof" },
        .{ .e = .channel_bindings_dont_match, .text = "channel-bindings-dont-match" },
        .{ .e = .server_does_support_channel_binding, .text = "server-does-support-channel-binding" },
        .{ .e = .channel_binding_not_supported, .text = "channel-binding-not-supported" },
        .{ .e = .unsupported_channel_binding_type, .text = "unsupported-channel-binding-type" },
        .{ .e = .unknown_user, .text = "unknown-user" },
        .{ .e = .invalid_username_encoding, .text = "invalid-username-encoding" },
        .{ .e = .no_resources, .text = "no-resources" },
        .{ .e = .other_error, .text = "other-error" },
    }) |row| try testing.expectEqualStrings(row.text, row.e.text());
    try testing.expectEqual(E.extensions_not_supported, E.of(error.ExtensionsNotSupported));
    try testing.expectEqual(E.channel_bindings_dont_match, E.of(error.ChannelBindingMismatch));
    try testing.expectEqual(E.unsupported_channel_binding_type, E.of(error.UnsupportedChannelBindingType));
    try testing.expectEqual(E.invalid_encoding, E.of(error.MalformedMessage));
    try testing.expectEqual(E.other_error, E.of(error.InvalidState));
}

test "channel-binding type names are exact" {
    try testing.expect(scram.CbType.fromName("tls-uniquex") == null);
    try testing.expect(scram.CbType.fromName("tls-exporter-") == null);
    try testing.expect(scram.CbType.fromName("tls-server-end-pointx") == null);
    try testing.expect(scram.CbType.fromName("") == null);
}
