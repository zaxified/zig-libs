// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for sasl (2026-12-03).
//!
//! Two harnesses, each generic over its source of choices (`S`):
//! - `sasl-scram`: this module's client against its server (a random hash,
//!   user, password, salt, count and channel binding), with one of the four
//!   messages damaged on the way, or replaced by arbitrary bytes. Oracle: an
//!   untouched exchange authenticates on both sides; a changed client
//!   message never authenticates at the server, a changed server message
//!   never verifies at the client.
//! - `sasl-text`: RFC 5803 stored credentials, PLAIN, EXTERNAL, ANONYMOUS,
//!   OAUTHBEARER (initial response and error result), XOAUTH2 and SASLprep
//!   over damaged genuine inputs and arbitrary bytes. Oracles: what a reader
//!   accepts, its writer gives back byte for byte (stored credentials:
//!   format(parse(t)) parses to the same keys); SASLprep's `.postgresql`
//!   profile never fails, and a `.stored` answer is `.query`'s too.
//!
//! Driver: `SASL_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY`
//! selects a harness by name, `_MS`, `_SEEDFILE`, `_INPUT` as documented
//! there).

const std = @import("std");
const testing = std.testing;
const fuzz_driver = @import("testkit").fuzz.driver;
const scram = @import("scram.zig");
const saslprep = @import("saslprep.zig");
const simple = @import("simple.zig");
const oauth = @import("oauth.zig");

const Writer = std.Io.Writer;

/// `template` into `buf` with 1-3 octets damaged (half of them within `hot`,
/// where the structure that matters is) and maybe truncated.
fn damage(src: anytype, buf: []u8, template: []const u8, hot: []const [2]usize) usize {
    var n = @min(template.len, buf.len);
    @memcpy(buf[0..n], template[0..n]);
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        if (n == 0) break;
        var at = src.index(n);
        if (hot.len != 0 and src.value(bool)) {
            const h = hot[src.index(hot.len)];
            if (h[1] > h[0] and h[0] < n) at = h[0] + src.index(@min(h[1], n) - h[0]);
        }
        buf[at] = switch (src.valueRangeAtMost(u8, 0, 4)) {
            0 => buf[at] +% 1,
            1 => buf[at] -% 1,
            2 => ",=\x00\x01 "[src.index(5)],
            else => src.value(u8),
        };
    }
    if (src.valueRangeAtMost(u8, 0, 4) == 0) n = src.index(n + 1);
    return n;
}

/// The spans of each `x=` attribute's value in an RFC 5802 message.
fn attrSpans(msg: []const u8, out: *[8][2]usize) []const [2]usize {
    var k: usize = 0;
    var start: usize = 0;
    for (msg, 0..) |c, i| {
        if (c == ',' or i + 1 == msg.len) {
            const end = if (c == ',') i else i + 1;
            if (k < out.len) {
                out[k] = .{ start, end };
                k += 1;
            }
            start = i + 1;
        }
    }
    return out[0..k];
}

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

// ── sasl-scram ───────────────────────────────────────────────────────────────

const ScramLabel = enum {
    genuine,
    client_first_changed,
    server_first_changed,
    client_final_changed,
    server_final_changed,
    arbitrary,
    refused_early,
};
const ScramMark = Marker(ScramLabel);

fn text(src: anytype, buf: []u8, set: []const u8, min: usize, max: usize) []u8 {
    const n: usize = src.valueRangeAtMost(u16, @intCast(min), @intCast(@min(max, buf.len)));
    for (buf[0..n]) |*c| c.* = set[src.index(set.len)];
    return buf[0..n];
}

const name_set = "abcxyz09,= ._-";
const nonce_set = "!#$%&'()*+-./09:;<=>?@AZ[]^_`az{|}~";

fn fuzzScram(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    _ = gpa;
    const hash = ([_]scram.Hash{ .sha1, .sha256, .sha512 })[src.index(3)];
    var ubuf: [24]u8 = undefined;
    const user = text(src, &ubuf, name_set, 0, 24);
    var pbuf: [24]u8 = undefined;
    const pw = text(src, &pbuf, nonce_set, 1, 24);
    var salt: [32]u8 = undefined;
    const salt_len = @as(usize, src.valueRangeAtMost(u16, 1, 32));
    src.bytes(salt[0..salt_len]);
    const iter = src.valueRangeAtMost(u32, 1, 3);
    var cn: [32]u8 = undefined;
    const cnonce = text(src, &cn, nonce_set, 1, 32);
    var sn: [32]u8 = undefined;
    const snonce = text(src, &sn, nonce_set, 1, 32);
    var cb_data: [64]u8 = undefined;
    const cb_len = @as(usize, src.valueRangeAtMost(u16, 1, 64));
    src.bytes(cb_data[0..cb_len]);
    const cb: scram.ChannelBinding = .{ .type = ([_]scram.CbType{ .tls_unique, .tls_server_end_point, .tls_exporter })[src.index(3)], .data = cb_data[0..cb_len] };
    const mode = src.valueRangeAtMost(u8, 0, 2); // none, y, bound
    const binding: scram.Binding = switch (mode) {
        0 => .none,
        1 => .client_supports,
        else => .{ .bound = cb },
    };
    const limits: scram.Limits = .{ .min_iterations = 1 };

    // Which message is touched: 0 none, 1-4 damaged, 5-8 arbitrary bytes.
    const which = src.valueRangeAtMost(u8, 0, 8);
    var dbuf: [5000]u8 = undefined;

    var c = try scram.Client.init(.{ .hash = hash, .user = user, .nonce = cnonce, .binding = binding });
    defer c.deinit();
    var s = try scram.Server.init(.{ .hash = hash, .plus = mode == 2, .nonce = snonce, .channel_binding = if (mode == 2) cb else null, .offered_plus = mode == 2 });
    defer s.deinit();

    var changed = false;
    var b1: [4096]u8 = undefined;
    var m = try c.clientFirst(&b1);
    if (which == 1 or which == 5) {
        const genuine = m;
        m = touch(src, &dbuf, genuine, which > 4);
        changed = !std.mem.eql(u8, m, genuine);
    }
    const ident = s.readClientFirst(m) catch {
        if (!changed) return error.GenuineRefused;
        ScramMark.mark(.refused_early);
        return;
    };
    var creds = if (std.mem.eql(u8, ident.user, user))
        try scram.StoredCredentials.derive(hash, pw, salt[0..salt_len], iter)
    else
        scram.StoredCredentials.fake(hash, "fuzz", ident.user, iter);
    defer creds.wipe();
    var b2: [4096]u8 = undefined;
    const sf_genuine = try s.serverFirst(&creds, &b2);
    var sf = sf_genuine;
    var server_changed = false;
    if (which == 2 or which == 6) {
        sf = touch(src, &dbuf, sf_genuine, which > 4);
        server_changed = !std.mem.eql(u8, sf, sf_genuine);
    }
    var b3: [4096]u8 = undefined;
    const cfin_genuine = c.clientFinal(sf, pw, limits, &b3) catch {
        if (!changed and !server_changed) return error.GenuineRefused;
        ScramMark.mark(.refused_early);
        return;
    };
    var cfin = cfin_genuine;
    if (which == 3 or which == 7) {
        cfin = touch(src, &dbuf, cfin_genuine, which > 4);
        changed = changed or !std.mem.eql(u8, cfin, cfin_genuine);
    }
    var b4: [4096]u8 = undefined;
    const outcome = s.serverFinal(cfin, &b4) catch {
        if (!changed and !server_changed) return error.GenuineRefused;
        ScramMark.mark(.refused_early);
        return;
    };
    if (outcome.authenticated and changed) return error.ServerAcceptedChangedClient;
    if (!outcome.authenticated and !changed and !server_changed) return error.GenuineRefused;
    var sfin = outcome.message;
    if (which == 4 or which == 8) {
        const t = touch(src, &dbuf, outcome.message, which > 4);
        server_changed = server_changed or !std.mem.eql(u8, t, outcome.message);
        sfin = t;
    }
    const verified = if (c.verifyServerFinal(sfin)) |_| true else |_| false;
    if (verified and server_changed) return error.ClientVerifiedChangedServer;
    if (verified and !outcome.authenticated) return error.ClientVerifiedRefusal;
    if (!changed and !server_changed) {
        if (!verified) return error.GenuineRefused;
        ScramMark.mark(.genuine); // untouched, or a damage that changed nothing
        return;
    }
    if (which > 4) ScramMark.mark(.arbitrary) else switch (which) {
        1 => ScramMark.mark(.client_first_changed),
        2 => ScramMark.mark(.server_first_changed),
        3 => ScramMark.mark(.client_final_changed),
        else => ScramMark.mark(.server_final_changed),
    }
}

/// A damaged copy of `msg` (its attribute values are the hot spans), or
/// arbitrary bytes, in `buf`.
fn touch(src: anytype, buf: []u8, msg: []const u8, arbitrary: bool) []const u8 {
    if (arbitrary) {
        const n = @as(usize, src.valueRangeAtMost(u16, 0, 300));
        src.bytes(buf[0..n]);
        return buf[0..n];
    }
    var spans: [8][2]usize = undefined;
    const hot = attrSpans(msg, &spans);
    return buf[0..damage(src, buf, msg, hot)];
}

// ── sasl-text ────────────────────────────────────────────────────────────────

const TextLabel = enum {
    stored_ok,
    stored_bad,
    plain_ok,
    plain_bad,
    external_ok,
    anonymous_ok,
    anonymous_bad,
    oauthbearer_ok,
    oauthbearer_bad,
    error_result_ok,
    error_result_bad,
    xoauth2_ok,
    xoauth2_bad,
    prep_ok,
    prep_refused,
};
const TextMark = Marker(TextLabel);

const prep_pieces = [_][]const u8{ "a", "Z", " ", "\u{00AD}", "\u{00A0}", "\u{200B}", "\u{2168}", "\u{FB01}", "\u{0627}", "1", "\u{05D0}", "\u{0221}", "\x07", "\x00", "\xff", "\xc3", "\u{E000}", "\u{FEFF}", "\u{0301}", "e" };

fn fuzzText(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var raw: [600]u8 = undefined;
    var buf: [600]u8 = undefined;
    var out: [2048]u8 = undefined;
    switch (src.valueRangeAtMost(u8, 0, 6)) {
        0 => {
            // RFC 5803 stored credentials: a genuine text, damaged.
            const hash = ([_]scram.Hash{ .sha1, .sha256, .sha512 })[src.index(3)];
            var salt: [32]u8 = undefined;
            const sl = @as(usize, src.valueRangeAtMost(u16, 1, 32));
            src.bytes(salt[0..sl]);
            const iter = src.valueRangeAtMost(u32, 1, 3);
            var sc = try scram.StoredCredentials.derive(hash, "pencil", salt[0..sl], iter);
            const genuine = try sc.format(&out);
            const t = pick(src, &buf, genuine, &raw);
            if (scram.StoredCredentials.parse(t)) |p| {
                var again: [scram.StoredCredentials.max_text_len]u8 = undefined;
                const f = try p.format(&again);
                const q = try scram.StoredCredentials.parse(f);
                if (q.hash != p.hash or q.iterations != p.iterations or !std.mem.eql(u8, q.salt(), p.salt()) or
                    !std.mem.eql(u8, q.storedKey(), p.storedKey()) or !std.mem.eql(u8, q.serverKey(), p.serverKey()))
                    return error.StoredRoundTrip;
                TextMark.mark(.stored_ok);
            } else |_| {
                if (std.mem.eql(u8, t, genuine)) return error.GenuineRefused;
                TextMark.mark(.stored_bad);
            }
        },
        1 => {
            const genuine = "admin\x00tim\x00tanstaaf\u{00e9}";
            const t = pick(src, &buf, genuine, &raw);
            if (simple.plain.parse(t)) |p| {
                var w: Writer = .fixed(&out);
                try simple.plain.response(&w, p.authzid, p.authcid, p.passwd);
                if (!std.mem.eql(u8, w.buffered(), t)) return error.PlainRoundTrip;
                TextMark.mark(.plain_ok);
            } else |_| {
                if (std.mem.eql(u8, t, genuine)) return error.GenuineRefused;
                TextMark.mark(.plain_bad);
            }
            if (simple.external.parse(t)) |e| {
                var w: Writer = .fixed(&out);
                try simple.external.response(&w, e);
                if (!std.mem.eql(u8, w.buffered(), t)) return error.ExternalRoundTrip;
                TextMark.mark(.external_ok);
            } else |_| {}
            if (simple.anonymous.parse(t)) |a| {
                var w: Writer = .fixed(&out);
                try simple.anonymous.response(&w, a);
                TextMark.mark(.anonymous_ok);
            } else |_| TextMark.mark(.anonymous_bad);
        },
        2 => {
            const genuine = "n,a=us=2Cer,\x01host=server.example.com\x01port=143\x01auth=Bearer vF9dft4qmTc2Nvb3RlckBhbHRhdmlzdGEuY29tCg==\x01\x01";
            const t = pick(src, &buf, genuine, &raw);
            if (oauth.oauthbearer.parse(t)) |_| {
                TextMark.mark(.oauthbearer_ok);
            } else |_| {
                if (std.mem.eql(u8, t, genuine)) return error.GenuineRefused;
                TextMark.mark(.oauthbearer_bad);
            }
        },
        3 => {
            const genuine = "{\"status\":\"invalid_token\",\"scope\":\"openid email\",\"openid-configuration\":\"https://example.com/.well-known/openid-configuration\",\"x\":[1,{\"y\":null}]}";
            const t = pick(src, &buf, genuine, &raw);
            if (oauth.oauthbearer.parseErrorResult(gpa, t)) |r| {
                var rr = r;
                rr.deinit(gpa);
                TextMark.mark(.error_result_ok);
            } else |e| {
                if (e == error.OutOfMemory) return e;
                if (std.mem.eql(u8, t, genuine)) return error.GenuineRefused;
                TextMark.mark(.error_result_bad);
            }
        },
        4 => {
            const genuine = "user=someuser@example.com\x01auth=Bearer ya29.vF9dft4qmTc2Nvb3RlckBhdHRhdmlzdGEuY29tCg\x01\x01";
            const t = pick(src, &buf, genuine, &raw);
            if (oauth.xoauth2.parse(t)) |p| {
                var w: Writer = .fixed(&out);
                try oauth.xoauth2.initialResponse(&w, p.user, p.token);
                if (!std.mem.eql(u8, w.buffered(), t)) return error.Xoauth2RoundTrip;
                TextMark.mark(.xoauth2_ok);
            } else |_| {
                if (std.mem.eql(u8, t, genuine)) return error.GenuineRefused;
                TextMark.mark(.xoauth2_bad);
            }
        },
        else => {
            // SASLprep: pieces of the tables' interesting ranges, or bytes.
            var n: usize = 0;
            if (src.valueRangeAtMost(u8, 0, 3) == 0) {
                n = @as(usize, src.valueRangeAtMost(u16, 0, 40));
                src.bytes(buf[0..n]);
            } else for (0..src.valueRangeAtMost(u8, 0, 10)) |_| {
                const p = prep_pieces[src.index(prep_pieces.len)];
                @memcpy(buf[n..][0..p.len], p);
                n += p.len;
            }
            const t = buf[0..n];
            const pg = try saslprep.prepare(gpa, t, .postgresql);
            saslprep.free(gpa, pg);
            const none = try saslprep.prepare(gpa, t, .none);
            defer saslprep.free(gpa, none);
            if (!std.mem.eql(u8, none, t)) return error.NoneChanged;
            if (saslprep.prepare(gpa, t, .stored)) |st| {
                defer saslprep.free(gpa, st);
                const q = saslprep.prepare(gpa, t, .query) catch return error.StoredButNotQuery;
                defer saslprep.free(gpa, q);
                if (!std.mem.eql(u8, st, q)) return error.StoredQueryDiffer;
                // Prepared output is its own SASLprep.
                const again = try saslprep.prepare(gpa, st, .stored);
                defer saslprep.free(gpa, again);
                if (!std.mem.eql(u8, again, st)) return error.NotIdempotent;
                TextMark.mark(.prep_ok);
            } else |e| {
                if (e == error.OutOfMemory) return e;
                TextMark.mark(.prep_refused);
            }
        },
    }
}

/// The genuine text, a damaged copy, or arbitrary bytes.
fn pick(src: anytype, buf: []u8, genuine: []const u8, raw: []u8) []const u8 {
    switch (src.valueRangeAtMost(u8, 0, 7)) {
        0 => return genuine,
        1 => {
            const n: usize = src.valueRangeAtMost(u16, 0, @intCast(raw.len));
            src.bytes(raw[0..n]);
            return raw[0..n];
        },
        else => {
            var spans: [8][2]usize = undefined;
            return buf[0..damage(src, buf, genuine, attrSpans(genuine, &spans))];
        },
    }
}

// ── the tests ────────────────────────────────────────────────────────────────

test "fuzz driver: SASL_FUZZ (scram)" {
    try fuzz_driver.run(fuzzScram, .{ .prefix = "SASL_FUZZ", .name = "sasl-scram" });
}

test "fuzz driver: SASL_FUZZ (text)" {
    try fuzz_driver.run(fuzzText, .{ .prefix = "SASL_FUZZ", .name = "sasl-text" });
}

test "fuzz harness: scram, 600 seeds, reaches every outcome" {
    try ScramMark.reach(fuzzScram, "sasl-scram", 600);
}

test "fuzz harness: text, 1500 seeds, reaches every outcome" {
    try TextMark.reach(fuzzText, "sasl-text", 1500);
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: scram and text never panic" {
    try testing.fuzz({}, smith(fuzzScram), .{});
    try testing.fuzz({}, smith(fuzzText), .{});
}
