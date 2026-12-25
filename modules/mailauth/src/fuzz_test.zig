// SPDX-License-Identifier: MIT

//! Deterministic fuzz harnesses (`MAILAUTH_FUZZ=<runs>[,<seed>]`, testkit's driver; harness names
//! `mailauth-spf`, `mailauth-dmarc`, `mailauth-authres` and `mailauth-arc`).
//!
//! `mailauth-spf`: a made-up zone of SPF records from random pieces that include and redirect to
//! each other, a client that says anything. The number of questions stays under `max_queries`,
//! every name asked for is one a question can be made of, and an explanation is clean text.
//!
//! `mailauth-dmarc`: a zone of policy records, `From` fields and signatures from pieces. The
//! questions stay under `max_queries`; a pass always rests on a domain that shares the last
//! label with the author domain.
//!
//! `mailauth-authres`: a field from pieces. What `parse` accepts and the builder takes comes back
//! the same from `parse`; what `parse` reads as ours, `claim` calls ours.
//!
//! `mailauth-arc`: a message sealed by one to three servers. It passes with a field added that is
//! not signed, and does not when a byte of an ARC field is changed or an ARC field is added; sealing
//! what came out of that gives a chain with the status that went in.

const std = @import("std");
const testing = std.testing;
const testkit = @import("testkit");
const dkim = @import("dkim");
const mailauth = @import("root.zig");
const names = @import("names.zig");
const fuzz_driver = testkit.fuzz.driver;

const Label = enum {
    spf_decided,
    spf_syntax,
    spf_terms,
    spf_voids,
    spf_mx_hosts,
    spf_temporary,
    spf_none,
    spf_explained,
    dmarc_pass,
    dmarc_fail,
    dmarc_none,
    dmarc_no_author,
    dmarc_temporary,
    dmarc_bad_policy,
    field_read,
    field_refused,
    field_rebuilt,
    field_ours,
    arc_pass,
    arc_changed,
    arc_added,
    arc_unreadable,
    arc_sealed_broken,
    arc_never_extended,
};

var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

fn mark(comptime l: Label) void {
    counts[@backingInt(l)] += 1;
    fuzz_driver.hit(@tagName(l));
}

fn pieces(comptime S: type, src: *S, w: *std.Io.Writer, comptime list: []const []const u8, max: usize) void {
    for (0..src.index(max)) |_| w.writeAll(list[src.index(list.len)]) catch return;
}

/// Answers from a list of records, or at random but always the same for a question.
const Zone = struct {
    seed: u64,
    /// Texts of the names `n0.example` …, by the digit; null where there is none.
    texts: []const []const u8,
    prefix: []const u8,
    questions: usize = 0,
    bad_name: bool = false,

    fn lookup(context: ?*anyopaque, name: []const u8, kind: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        const z: *Zone = @ptrCast(@alignCast(context.?));
        z.questions += 1;
        if (!names.canAsk(name)) z.bad_name = true;
        const h = std.hash.Wyhash.hash(z.seed +% @backingInt(kind), name);
        if (h % 32 == 0) return .temporary_failure;
        if (kind == .txt) {
            if (std.mem.startsWith(u8, name, z.prefix) and name.len > z.prefix.len) {
                const i = name[z.prefix.len] -% '0';
                if (i < z.texts.len and z.texts[i].len > 0) {
                    out.txt(&.{ z.texts[i][0 .. z.texts[i].len / 2], z.texts[i][z.texts[i].len / 2 ..] });
                    if (h % 16 == 1) out.txt(&.{z.texts[i]});
                    return .records;
                }
            }
            return if (h % 2 == 0) .no_such_name else .no_data;
        }
        const n: usize = @intCast((h >> 8) % 13);
        if (n == 0) return if (h % 2 == 0) .no_such_name else .no_data;
        for (0..n) |i| {
            const byte: u8 = @truncate((h >> 16) +% i);
            const host = [_]u8{ 'n', '0' + byte % 10 } ++ ".example";
            switch (kind) {
                .a => out.ip4(.{ 192, 0, 2, byte % 16 }),
                .aaaa => out.ip6(@as([15]u8, @splat(0x20)) ++ [_]u8{byte % 16}),
                .mx => out.mx(byte, if (byte == 7) "bad\x00name" else host),
                .ptr => out.ptr(host),
                .txt => unreachable, // above
            }
        }
        return .records;
    }
};

const spf_pieces = [_][]const u8{
    " a",             " mx",            " ptr",                                " all",     " -all", " ~all", " ?a",    " include:n1.example", " include:n2.example", " redirect=n3.example",
    " exists:",       ":n4.example",    "/24",                                 "//64",     "/0",    "//129", " ip4:",  "192.0.2.0",           " ip6:",               "2020::",
    " exp=",          "n5.example",     "%{s}",                                "%{l1r-}",  "%{d2}", "%{ir}", "%{p}",   "%{H}",                "%{v}",                "%{c}",
    "%%",             "%_",             "%",                                   ".example", ".",     "x",     " moo=1", " ",                   "\x00",                " a:%{l}.example",
    " mx:n6.example", " -include:%{d}", " exists:%{L}%{S}%{S}%{S}.%{ir}.%{o}",
};

const from_pieces = [_][]const u8{ "a", "@", "n0.example", "n1.example", ".", "%", "\r\n", " ", "\"", "\xff", "-", "+", "postmaster", "=", "/", "a.b.c.d.e.f.g.h.i.j.k.l.m.n.o.p.q.r.s.t.u.v.w.x.y.z" };

pub fn fuzzSpf(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [7][512]u8 = undefined;
    var texts: [7][]const u8 = undefined;
    for (&raw, &texts, 0..) |*buf, *t, i| {
        var w: std.Io.Writer = .fixed(buf);
        if (i == 5) {
            pieces(S, src, &w, &.{ "see ", "%{s}", "%{c}", "%{r}", "%{t}", "%{L}", "%{p}", "%", "\n", "x" }, 8);
        } else if (i == 0 or src.index(4) != 0) {
            w.writeAll("v=spf1") catch {};
            // most records are sound, or no evaluation gets far
            if (src.index(4) == 0) pieces(S, src, &w, &spf_pieces, 12) else pieces(S, src, &w, spf_pieces[0..10] ++ spf_pieces[39..], 9);
            if (src.index(3) == 0) w.writeAll(" -all exp=n5.example") catch {};
        }
        t.* = w.buffered();
    }
    var from_buf: [512]u8 = undefined;
    var from: std.Io.Writer = .fixed(&from_buf);
    pieces(S, src, &from, &from_pieces, 5);
    if (src.index(3) != 0) from.writeAll("@n0.example") catch {};
    var zone: Zone = .{ .seed = src.index(1 << 30), .texts = &texts, .prefix = "n" };
    const last: u8 = @intCast(src.index(16));
    var r = try mailauth.spf.check(gpa, .{ .context = &zone, .lookupFn = Zone.lookup }, .{
        .ip = if (src.index(3) == 0) .{ .v6 = @as([15]u8, @splat(0x20)) ++ [_]u8{last} } else .{ .v4 = .{ 192, 0, 2, last } },
        .helo = "n6.example",
        .mail_from = from.buffered(),
    }, 1_800_000_000, .{});
    defer r.deinit();
    if (zone.bad_name) return error.AskedForBadName;
    if (zone.questions > mailauth.spf.max_queries) return error.TooManyQuestions;
    var trace = try mailauth.authres.receivedSpf(gpa, &r, .{ .ip = .{ .v4 = .{ 192, 0, 2, last } }, .helo = texts[5], .mail_from = from.buffered() }, "mx.example");
    defer trace.deinit();
    var lines = std.mem.splitSequence(u8, trace.field, "\r\n");
    while (lines.next()) |line| {
        if (line.len > 998) return error.LongLine;
        for (line) |c| if ((c < 0x20 and c != '\t') or c > 0x7e) return error.DirtyField;
    }
    if (r.dns_terms > mailauth.spf.max_dns_terms or r.void_lookups > 2) return error.LimitPassed;
    if (r.explanation) |text| {
        if (r.status != .fail or text.len == 0 or text.len > 512) return error.BadExplanation;
        for (text) |c| if (c < 0x20 or c > 0x7e) return error.BadExplanation;
        mark(.spf_explained);
    }
    const temporary = r.status == .temperror;
    if (temporary != (r.reason == .dns_failure)) return error.BadStatus;
    switch (r.reason) {
        .matched, .no_match => mark(.spf_decided),
        .syntax_error => mark(.spf_syntax),
        .too_many_dns_terms => mark(.spf_terms),
        .too_many_void_lookups => mark(.spf_voids),
        .too_many_mx_hosts => mark(.spf_mx_hosts),
        .dns_failure => mark(.spf_temporary),
        .malformed_domain, .no_record => mark(.spf_none),
        .multiple_records, .record_too_large, .include_without_record, .redirect_without_record => {},
    }
}

const dmarc_pieces = [_][]const u8{
    " p=reject;", " p=none;", " sp=quarantine;", " np=reject;", " np=none;", " psd=y;", " psd=n;", " psd=u;",                  " t=y;", " adkim=s;",
    " aspf=s;",   ";",        " p=x;",           " sp=;",       "=",         " rua=",   "a",       " rua=mailto:a@b.example;", "\x80",  " pct=1;",
};

const domains = [_][]const u8{ "0.1.2.3.example", "1.2.3.example", "2.3.example", "3.example", "4.3.example", "5.4.3.example", "example", "other.test", "9.8.7.6.5.4.3.2.1.0.3.example", "3.EXAMPLE" };

pub fn fuzzDmarc(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var raw: [6][256]u8 = undefined;
    var texts: [6][]const u8 = undefined;
    for (&raw, &texts) |*buf, *t| {
        var w: std.Io.Writer = .fixed(buf);
        if (src.index(2) == 0) {
            w.writeAll("v=DMARC1;") catch {};
            if (src.index(4) != 0) w.writeAll(" p=quarantine;") catch {};
            pieces(S, src, &w, &dmarc_pieces, 5);
        }
        t.* = w.buffered();
    }
    var from_buf: [512]u8 = undefined;
    var from: std.Io.Writer = .fixed(&from_buf);
    if (src.index(4) == 0) {
        pieces(S, src, &from, &.{ "a@", "3.example", "<", ">", ",", ":", ";", "\"", "(", ")", " ", "\\", "\r\n ", "[1.2.3.4]", "\xc3\xa9", ".", "x" }, 12);
    } else from.print(" \"x\" <a@{s}>", .{domains[src.index(domains.len)]}) catch {};
    var results: [12]dkim.Result = undefined;
    for (&results) |*d| d.* = .{
        .status = if (src.index(4) == 0) .permfail else .pass,
        .reason = .none,
        .header_index = 0,
        .domain = domains[src.index(domains.len)],
        .testing = src.index(4) == 0,
    };
    const by_spf: mailauth.spf.Result = .{ .status = if (src.index(2) == 0) .pass else .fail, .reason = .matched, .identity = .mail_from, .domain = domains[src.index(domains.len)], .arena = undefined };
    const signatures = results[0..src.index(results.len + 1)];
    var zone: Zone = .{ .seed = src.index(1 << 30), .texts = &texts, .prefix = "_dmarc." };
    var r = try mailauth.dmarc.check(gpa, .{ .context = &zone, .lookupFn = Zone.lookup }, .{
        .from = from.buffered(),
        .spf = &by_spf,
        .dkim = signatures,
    }, .{});
    defer r.deinit();
    if (zone.bad_name) return error.AskedForBadName;
    if (zone.questions > mailauth.dmarc.max_queries) return error.TooManyQuestions;
    if (r.status != .fail and r.disposition != .none) return error.PolicyWithoutFailure;
    if (@backingInt(r.disposition) > @backingInt(r.policy)) return error.StricterThanPublished;
    if ((r.status == .pass) != (r.spf_aligned or r.dkim_aligned != null)) return error.BadStatus;
    if (r.record != null and !names.isWithin(r.author_domain, r.policy_domain)) return error.ForeignPolicy;
    const last = if (r.author_domain.len > 0) names.lastLabels(r.author_domain, 1) else "";
    if (r.spf_aligned and (by_spf.status != .pass or !names.isWithin(by_spf.domain, last))) return error.ForgedPass;
    if (r.dkim_aligned) |i| {
        if (signatures[i].status != .pass or !names.isWithin(signatures[i].domain, last)) return error.ForgedPass;
        if (signatures[i].testing != r.dkim_testing) return error.BadTesting;
    }
    switch (r.status) {
        .pass => mark(.dmarc_pass),
        .fail => mark(.dmarc_fail),
        .none => mark(.dmarc_none),
        .temperror => mark(.dmarc_temporary),
        .permerror => if (r.reason == .invalid_policy) mark(.dmarc_bad_policy) else mark(.dmarc_no_author),
    }
}

const field_pieces = [_][]const u8{
    "mx.example", ";",                          " ",                 "\r\n ",                   "=",             "/", "1", "2", "spf", "dkim", "pass", "none", "reason", "smtp", ".", "mailfrom", "\"", "\"a\\\"b\"", "(", ")", "(x)", "\\", "@", "\x00", "\xc3\xa9", "\n", "a@b.example",
    "; spf=pass", " smtp.mailfrom=a@b.example", " header.b=\"x y\"", " reason=\"; dkim=pass\"", "; dkim/1=fail",
};

pub fn fuzzAuthres(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const authres = mailauth.authres;
    var raw: [512]u8 = undefined;
    var w: std.Io.Writer = .fixed(&raw);
    if (src.index(3) != 0) {
        w.writeAll(([_][]const u8{ "mx.example", "other.example", "\"MX.example\" 1", "(mx.example)x.example" })[src.index(4)]) catch {};
        pieces(S, src, &w, field_pieces[field_pieces.len - 5 ..] ++ field_pieces[10..13], 6);
        if (src.index(2) == 0) pieces(S, src, &w, &field_pieces, 3);
    } else pieces(S, src, &w, &field_pieces, 14);
    const text = w.buffered();
    const claim = authres.claim(text, &.{"mx.example."});
    var p = authres.parse(gpa, text) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return mark(.field_refused),
    };
    defer p.deinit();
    mark(.field_read);
    // ours: our name, or an id that a reader may cut short (no token, no quoted string)
    const ours = names.eql(p.authserv_id, "mx.example");
    if (ours and claim != .ours) return error.ClaimDiffers;
    if (!ours and claim == .ours and std.mem.findAny(u8, p.authserv_id, "()<>@,;:\\\"/[]?=") == null) return error.ClaimDiffers;
    if (claim == .ours) mark(.field_ours);

    var b = authres.Builder.init(gpa, p.authserv_id) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidAuthservId => return,
    };
    defer b.deinit();
    for (p.entries) |e| b.add(e) catch |err| switch (err) {
        error.OutOfMemory => return err,
        error.InvalidEntry => return,
    };
    var f = try b.finish();
    defer f.deinit();
    for (f.field, 0..) |c, i| {
        const line_break = (c == '\r' and f.field[i + 1] == '\n') or (c == '\n' and f.field[i - 1] == '\r');
        const folded = i + 2 >= f.field.len or c != '\n' or f.field[i + 1] == '\t';
        if ((c < 0x20 and c != '\t' and !line_break) or c > 0x7e or !folded) return error.DirtyField;
    }
    var q = try authres.parse(gpa, f.value());
    defer q.deinit();
    if (!std.mem.eql(u8, p.authserv_id, q.authserv_id) or p.entries.len != q.entries.len) return error.RoundTrip;
    for (p.entries, q.entries) |x, y| {
        if (!std.mem.eql(u8, x.method, y.method) or !std.mem.eql(u8, x.result, y.result) or x.version != y.version) return error.RoundTrip;
        if (!std.mem.eql(u8, x.reason orelse "", y.reason orelse "") or x.properties.len != y.properties.len) return error.RoundTrip;
        for (x.properties, y.properties) |m, n| {
            if (!std.mem.eql(u8, m.type, n.type) or !std.mem.eql(u8, m.name, n.name) or !std.mem.eql(u8, m.value, n.value)) return error.RoundTrip;
        }
    }
    mark(.field_rebuilt);
}

const ArcKeys = struct {
    fn lookup(_: ?*anyopaque, name: []const u8, _: mailauth.RecordType, out: *mailauth.Records) mailauth.Answer {
        if (!std.ascii.eqlIgnoreCase(name, "s._domainkey.a.example")) return .no_such_name;
        const key = pair() catch return .temporary_failure;
        var b64: [44]u8 = undefined;
        out.txt(&.{ "v=DKIM1; k=ed25519; p=", std.base64.standard.Encoder.encode(&b64, &key.public_key.toBytes()) });
        return .records;
    }

    fn pair() !std.crypto.sign.Ed25519.KeyPair {
        return .generateDeterministic(@splat(9));
    }
};

fn sealed(gpa: std.mem.Allocator, message: []const u8, received: mailauth.arc.Status) ![]u8 {
    var b: mailauth.authres.Builder = try .init(gpa, "a.example");
    defer b.deinit();
    var f = try b.finish();
    defer f.deinit();
    const key = try ArcKeys.pair();
    var s = try mailauth.arc.seal(gpa, message, f, .{ .domain = "a.example", .selector = "s", .key = .{ .ed25519 = &key }, .received = received }, 1_800_000_000);
    defer s.deinit();
    return std.mem.concat(gpa, u8, &.{ s.fields, message });
}

pub fn fuzzArc(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    const arc = mailauth.arc;
    var message = try std.mem.concat(gpa, u8, &.{"From: a@a.example\r\nSubject: x\r\n\r\nbody\r\n"});
    defer gpa.free(message);
    var hops = 1 + src.index(3);
    var chain: usize = 0;
    while (hops > 0) : (hops -= 1) {
        const next = try sealed(gpa, message, if (chain == 0) .none else .pass);
        chain = next.len - (message.len - chain);
        gpa.free(message);
        message = next;
    }
    const what = src.index(3);
    switch (what) {
        0 => {
            const i = src.index(chain);
            message[i] ^= @as(u8, 1) << @intCast(src.index(3)); // no change of case
        },
        else => {
            var raw: [128]u8 = undefined;
            var w: std.Io.Writer = .fixed(&raw);
            if (what == 1) {
                w.writeAll(([_][]const u8{ "ARC-Seal", "arc-message-signature ", "ARC-Authentication-Results" })[src.index(3)]) catch {};
                w.writeAll(([_][]const u8{ ": i=1", ": i=2", ": i=3", ": i=4", ": i=" })[src.index(5)]) catch {};
                if (src.index(2) == 0) w.writeAll("; cv=fail") catch {} else pieces(S, src, &w, &.{ "1", "0", ";", " ", "=", "a=rsa-sha256", "; cv=pass", "; cv=fail", "\r\n ", "x", "; b=AAAA" }, 8);
                w.writeAll("\r\n") catch {};
            } else w.writeAll("X-Seen: yes\r\n") catch {};
            const next = try std.mem.concat(gpa, u8, &.{ w.buffered(), message });
            gpa.free(message);
            message = next;
        },
    }
    const lookup: mailauth.Lookup = .{ .lookupFn = ArcKeys.lookup };
    var r = arc.verify(gpa, message, lookup, 1_800_000_000, .{}) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => return mark(.arc_unreadable),
    };
    defer r.deinit();
    if ((r.status == .pass) != (what == 2)) return error.WrongStatus;
    switch (what) {
        0 => mark(.arc_changed),
        1 => mark(.arc_added),
        else => mark(.arc_pass),
    }
    const again = sealed(gpa, message, r.status) catch |err| switch (err) {
        error.AlreadyFailed => return if (r.reason == .failed_before) mark(.arc_never_extended) else error.WrongRefusal,
        else => return err,
    };
    defer gpa.free(again);
    var after = try arc.verify(gpa, again, lookup, 1_800_000_000, .{});
    defer after.deinit();
    if (after.status != r.status) return error.StatusChanged;
    if (r.status == .fail) {
        if (after.reason != .failed_before) return error.BrokenChainNotMarked;
        mark(.arc_sealed_broken);
    }
}

fn fuzzSpfSmith(_: void, smith: *testing.Smith) !void {
    try fuzzSpf(testing.Smith, smith, testing.allocator);
}

fn fuzzDmarcSmith(_: void, smith: *testing.Smith) !void {
    try fuzzDmarc(testing.Smith, smith, testing.allocator);
}

fn fuzzAuthresSmith(_: void, smith: *testing.Smith) !void {
    try fuzzAuthres(testing.Smith, smith, testing.allocator);
}

fn fuzzArcSmith(_: void, smith: *testing.Smith) !void {
    try fuzzArc(testing.Smith, smith, testing.allocator);
}

test "fuzz: SPF" {
    try testing.fuzz({}, fuzzSpfSmith, .{});
}

test "fuzz: DMARC" {
    try testing.fuzz({}, fuzzDmarcSmith, .{});
}

test "fuzz: Authentication-Results" {
    try testing.fuzz({}, fuzzAuthresSmith, .{});
}

test "fuzz: ARC" {
    try testing.fuzz({}, fuzzArcSmith, .{});
}

test "fuzz driver: MAILAUTH_FUZZ" {
    try fuzz_driver.runAll(.{
        .{ fuzzSpf, .{ .prefix = "MAILAUTH_FUZZ", .name = "mailauth-spf" } },
        .{ fuzzDmarc, .{ .prefix = "MAILAUTH_FUZZ", .name = "mailauth-dmarc" } },
        .{ fuzzAuthres, .{ .prefix = "MAILAUTH_FUZZ", .name = "mailauth-authres" } },
        .{ fuzzArc, .{ .prefix = "MAILAUTH_FUZZ", .name = "mailauth-arc" } },
    });
}

test "fuzz harness: 1500 seeds reach every label" {
    counts = @splat(0);
    // ARC signs and verifies several times for one input: 200 of them
    for (0..1500) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        inline for (.{ fuzzSpf, fuzzDmarc, fuzzAuthres, fuzzArc }) |f| if (f != fuzzArc or seed < 200) f(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    var missing = false;
    for (counts, 0..) |c, i| if (c == 0) {
        std.debug.print("reach: label {t} never hit\n", .{@as(Label, @fromBackingInt(@intCast(i)))});
        missing = true;
    };
    if (missing) return error.HarnessDoesNotReach;
}
