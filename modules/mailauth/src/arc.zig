// SPDX-License-Identifier: MIT

//! ARC, the Authenticated Received Chain (RFC 8617): each server that handles a message on its way
//! adds what it found out about it, and seals that together with what the ones before it said.

const std = @import("std");
const dkim = @import("dkim");
const authres = @import("authres.zig");
const Lookup = @import("lookup.zig").Lookup;
const names = @import("names.zig");
const Parser = @import("address.zig").Parser;

const Allocator = std.mem.Allocator;
const Sha256 = std.crypto.hash.sha2.Sha256;
const Field = dkim.parts.header.Field;
const tags = dkim.parts.tags;
const canon = dkim.parts.canon;
const digest_len = Sha256.digest_length;

/// Sets of one message (§4.2.1).
pub const max_sets = 50;
/// DNS questions of one validation at the most: the keys of the seals and of one message signature.
pub const max_queries = max_sets + 1;

pub const Options = struct {
    /// The header section: every field with its CRLF.
    max_header_bytes: usize = 256 * 1024,
    max_header_fields: usize = 1000,
    /// Longest key record taken.
    max_key_record: usize = 4096,
};

/// The Chain Validation Status (§4.4).
pub const Status = enum { none, pass, fail };

pub const Reason = enum {
    /// Every check passed: `pass`.
    valid,
    /// The message has no ARC field: `none`.
    no_chain,
    /// The newest seal says that the chain was broken before.
    failed_before,
    /// An ARC field cannot be read, or its instance is not 1 to `max_sets`.
    syntax_error,
    /// Two fields of one name and instance.
    duplicate_field,
    /// A set lacks one of its three fields, or there is a gap in the instances.
    incomplete_set,
    /// `cv=` is not `none` in the first seal, or not `pass` in a later one.
    wrong_chain_status,
    /// The newest `ARC-Message-Signature` does not verify; `Result.key_reason` says why.
    message_signature,
    /// The seal of `Result.instance` does not verify; `Result.key_reason` says why.
    seal,
};

/// What one server added. Nothing in it can be relied on unless the chain is `pass`, and then
/// only as far as you trust `domain`: anybody can seal anything in their own name.
pub const Set = struct {
    instance: u32,
    /// `d=` and `s=` of the seal.
    domain: []const u8,
    selector: []const u8,
    /// What the server found: the value of an `Authentication-Results` field, for `authres.parse`.
    results: []const u8,
};

/// The strings belong to the result.
pub const Result = struct {
    status: Status,
    reason: Reason,
    /// The newest `ARC-Message-Signature` of a `pass` covers `From`: its `h=` names it at least
    /// once and no `From` field is left over. A chain can pass without (RFC 8617 §4.1.2 and the
    /// test suite), and then `From` may have been written by anybody since: never let such a
    /// chain override a DMARC `fail`.
    from_signed: bool = false,
    /// The set `reason` speaks of; 0 when it is none in particular.
    instance: u32 = 0,
    /// For `message_signature` and `seal`. A DNS failure (`key_unavailable`) is a failed chain as
    /// well (§5.2.1); a server that has not accepted the message yet can answer 4xx instead.
    key_reason: dkim.Reason = .none,
    /// The first set first; empty unless the chain is `pass`.
    sets: []const Set = &.{},
    arena: std.heap.ArenaAllocator,

    pub fn deinit(r: *Result) void {
        r.arena.deinit();
    }
};

const Kind = enum { results, message_signature, seal };

fn kindOf(f: Field) ?Kind {
    if (f.is(results_name)) return .results;
    if (f.is(dkim.Format.arc_message.fieldName())) return .message_signature;
    if (f.is(seal_name)) return .seal;
    return null;
}

const results_name = "ARC-Authentication-Results";
const seal_name = "ARC-Seal";

const Seal = struct {
    status: Status,
    algorithm: dkim.Algorithm,
    domain: []const u8,
    selector: []const u8,
    signature: []const u8,
    /// Range of the value of `b=` in the field.
    b_start: usize,
    b_end: usize,
};

/// The ARC fields of a header section, by instance.
const Chain = struct {
    fields: []const Field,
    index: [max_sets][3]?usize = @splat(@splat(null)),
    /// The highest instance.
    len: u32 = 0,
    /// The first thing that is wrong with the fields.
    problem: ?struct { reason: Reason, instance: u32 = 0 } = null,

    fn collect(fields: []const Field) Chain {
        var c: Chain = .{ .fields = fields };
        for (fields, 0..) |f, i| {
            const kind = kindOf(f) orelse continue;
            const n = instanceOf(f, kind) orelse {
                c.note(.syntax_error, 0);
                continue;
            };
            const slot = &c.index[n - 1][@backingInt(kind)];
            if (slot.* != null) c.note(.duplicate_field, n) else slot.* = i;
            c.len = @max(c.len, n);
        }
        for (c.index[0..c.len], 1..) |set, n| for (set) |i| {
            if (i == null) c.note(.incomplete_set, @intCast(n));
        };
        return c;
    }

    fn note(c: *Chain, reason: Reason, instance: u32) void {
        if (c.problem == null) c.problem = .{ .reason = reason, .instance = instance };
    }

    fn field(c: *const Chain, n: u32, kind: Kind) ?Field {
        return c.fields[c.index[n - 1][@backingInt(kind)] orelse return null];
    }

    /// The newest seal is there and says `cv=fail`.
    fn failedBefore(c: *const Chain) bool {
        if (c.len == 0) return false;
        const f = c.field(c.len, .seal) orelse return false;
        var list: tags.List = .{};
        tags.parse(&list, f.value()) catch return false;
        const cv = list.get("cv") orelse return false;
        return names.eql(cv.value, "fail");
    }
};

fn instanceOf(f: Field, kind: Kind) ?u32 {
    if (kind != .results) {
        var list: tags.List = .{};
        tags.parse(&list, f.value()) catch return null;
        const value = (list.get("i") orelse return null).value;
        const at = tags.instanceAt(value) orelse return null;
        return if (at.end == value.len) instanceNumber(at.n) else null;
    }
    var p: Parser = .{ .s = f.value() };
    return readInstance(&p) catch null;
}

fn instanceNumber(n: u8) ?u32 {
    return if (n >= 1 and n <= max_sets) n else null;
}

/// `i=<n>;` at the start of `ARC-Authentication-Results`.
fn readInstance(p: *Parser) error{Syntax}!u32 {
    try p.skip();
    if (p.peek() != 'i') return error.Syntax; // `%s"i"`, RFC 8617 §4.2.1
    p.i += 1;
    try p.skip();
    if (p.peek() != '=') return error.Syntax;
    p.i += 1;
    const at = tags.instanceAt(p.s[p.i..]) orelse return error.Syntax;
    p.i += at.end;
    if (p.peek() != ';') return error.Syntax;
    p.i += 1;
    return instanceNumber(at.n) orelse error.Syntax;
}

/// Reads an `ARC-Seal` (§4.1.3); null when it is not one.
fn readSeal(a: Allocator, f: Field) Allocator.Error!?Seal {
    var list: tags.List = .{};
    tags.parse(&list, f.value()) catch return null;
    if (list.get("h") != null) return null;
    const b = list.get("b") orelse return null;
    const cv = list.get("cv") orelse return null;
    if (list.get("t")) |t| {
        if (t.value.len == 0 or t.value.len > 12) return null;
        for (t.value) |c| if (!std.ascii.isDigit(c)) return null;
    }
    const buf = try a.alloc(u8, b.value.len / 4 * 3 + 3);
    const signature = tags.base64Decode(b.value, buf) catch return null;
    const algorithm = (list.get("a") orelse return null).value;
    const domain = (list.get("d") orelse return null).value;
    const selector = (list.get("s") orelse return null).value;
    if (signature.len == 0 or !tags.isDomainName(domain) or !tags.isDomainName(selector)) return null;
    var lower: [8]u8 = undefined;
    if (cv.value.len > lower.len) return null;
    return .{
        .status = std.meta.stringToEnum(Status, std.ascii.lowerString(&lower, cv.value)) orelse return null,
        .algorithm = for ([_]dkim.Algorithm{ .rsa_sha256, .ed25519_sha256 }) |x| {
            if (names.eql(algorithm, x.name())) break x;
        } else return null,
        .domain = try a.dupe(u8, domain),
        .selector = try a.dupe(u8, selector),
        .signature = signature,
        .b_start = f.colon + 1 + b.raw_start,
        .b_end = f.colon + 1 + b.raw_end,
    };
}

/// Appends the canonical fields of the sets `first` to `last` (§5.1.1).
fn appendSets(out: *std.ArrayList(u8), gpa: Allocator, chain: *const Chain, first: u32, last: u32) Allocator.Error!void {
    var n = first;
    while (n <= last) : (n += 1) {
        for ([_]Kind{ .results, .message_signature, .seal }) |kind|
            try canon.appendHeader(out, gpa, .relaxed, chain.field(n, kind).?.raw);
    }
}

/// What seal `n` signs when the sets before it do not count: its own set, the seal without the
/// value of `b=` and without the last CRLF.
fn appendOwnSet(out: *std.ArrayList(u8), gpa: Allocator, chain: *const Chain, n: u32, s: *const Seal) Allocator.Error!void {
    try canon.appendHeader(out, gpa, .relaxed, chain.field(n, .results).?.raw);
    try canon.appendHeader(out, gpa, .relaxed, chain.field(n, .message_signature).?.raw);
    const raw = chain.field(n, .seal).?.raw;
    const unsigned = try std.mem.concat(gpa, u8, &.{ raw[0..s.b_start], raw[s.b_end..] });
    defer gpa.free(unsigned);
    try canon.appendHeader(out, gpa, .relaxed, unsigned);
    out.shrinkRetainingCapacity(out.items.len - 2);
}

// ── validation ──────────────────────────────────────────────────────────────

/// Validates the chain of a message given in pieces of any size, the header section first (§5.2).
/// The body is not stored. The optional search for the oldest signature that still verifies is not
/// made.
pub const Verifier = struct {
    gpa: Allocator,
    options: Options,
    inner: dkim.Verifier,

    pub const Error = dkim.MessageError || Allocator.Error;

    pub fn init(gpa: Allocator, options: Options) Verifier {
        var inner: dkim.Verifier = .init(gpa, .{
            .max_header_bytes = options.max_header_bytes,
            .max_header_fields = options.max_header_fields,
            .max_key_record = options.max_key_record,
        });
        inner.format = .arc_message;
        return .{ .gpa = gpa, .options = options, .inner = inner };
    }

    pub fn deinit(v: *Verifier) void {
        v.inner.deinit();
        v.* = undefined;
    }

    /// The next piece of the message. After an error only `deinit` is allowed.
    pub fn update(v: *Verifier, bytes: []const u8) Error!void {
        try v.inner.update(bytes);
    }

    /// The end of the message. `now` is seconds since 1970. Call once; `deinit` is still due.
    pub fn finish(v: *Verifier, lookup: Lookup, now: u64) Error!Result {
        var message = try v.inner.finish(lookup.forDkim(), now);
        defer message.deinit();
        var arena: std.heap.ArenaAllocator = .init(v.gpa);
        errdefer arena.deinit();
        var r: Result = .{ .status = .fail, .reason = .valid, .arena = undefined };
        try v.evaluate(arena.allocator(), &lookup, message.results, &r);
        if (r.reason == .valid) {
            var listed: usize = 0;
            for (message.results[0].signed_headers) |name| listed += @intFromBool(names.eql(name, "from"));
            r.from_signed = listed > 0 and message.from_fields <= listed;
        }
        r.status = switch (r.reason) {
            .valid => .pass,
            .no_chain => .none,
            else => .fail,
        };
        r.arena = arena;
        return r;
    }

    fn evaluate(v: *Verifier, a: Allocator, lookup: *const Lookup, message: []const dkim.Result, r: *Result) Allocator.Error!void {
        const chain: Chain = .collect(v.inner.head.fields.items);
        if (chain.failedBefore()) {
            r.reason = .failed_before;
            r.instance = chain.len;
            return;
        }
        if (chain.problem) |p| {
            r.reason = p.reason;
            r.instance = p.instance;
            return;
        }
        if (chain.len == 0) {
            r.reason = .no_chain;
            return;
        }
        const seals = try a.alloc(Seal, chain.len);
        for (seals, 1..) |*s, n| {
            r.instance = @intCast(n);
            s.* = try readSeal(a, chain.field(r.instance, .seal).?) orelse {
                r.reason = .syntax_error;
                return;
            };
            if (s.status != if (n == 1) Status.none else .pass) {
                r.reason = .wrong_chain_status;
                return;
            }
        }
        const newest = chain.index[chain.len - 1][@backingInt(Kind.message_signature)].?;
        const by: dkim.Reason = if (message.len != 1 or message[0].header_index != newest) .syntax_error else message[0].reason;
        if (by != .none) {
            r.reason = .message_signature;
            r.key_reason = by;
            return;
        }

        const digests = try a.alloc([digest_len]u8, chain.len);
        var hash: Sha256 = .init(.{});
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(v.gpa);
        for (seals, digests, 1..) |*s, *digest, i| {
            const n: u32 = @intCast(i);
            data.clearRetainingCapacity();
            try appendOwnSet(&data, v.gpa, &chain, n, s);
            var here = hash;
            here.update(data.items);
            here.final(digest);
            data.clearRetainingCapacity();
            try appendSets(&data, v.gpa, &chain, n, n);
            hash.update(data.items);
        }
        const key_buf = try a.alloc(u8, v.options.max_key_record);
        while (r.instance > 0) : (r.instance -= 1) {
            const s = &seals[r.instance - 1];
            const checked = try dkim.checkDigest(a, lookup.forDkim(), .{
                .algorithm = s.algorithm,
                .domain = s.domain,
                .selector = s.selector,
            }, &digests[r.instance - 1], s.signature, key_buf);
            if (checked.reason != .none) {
                r.reason = .seal;
                r.key_reason = checked.reason;
                return;
            }
        }
        const sets = try a.alloc(Set, chain.len);
        for (sets, seals, 1..) |*set, *s, n| {
            var p: Parser = .{ .s = chain.field(@intCast(n), .results).?.value() };
            _ = readInstance(&p) catch unreachable; // read before by `collect`
            set.* = .{
                .instance = @intCast(n),
                .domain = s.domain,
                .selector = s.selector,
                .results = try a.dupe(u8, tags.trimFws(p.s[p.i..])),
            };
        }
        r.sets = sets;
    }
};

/// `Verifier` for a message held whole.
pub fn verify(gpa: Allocator, message: []const u8, lookup: Lookup, now: u64, options: Options) Verifier.Error!Result {
    var v: Verifier = .init(gpa, options);
    defer v.deinit();
    try v.update(message);
    return v.finish(lookup, now);
}

// ── sealing ─────────────────────────────────────────────────────────────────

/// The names signed when the caller does not say: those of `dkim` and the DKIM signatures.
pub const default_signed_headers = dkim.default_signed_headers ++ [_][]const u8{"DKIM-Signature"};

pub const SealOptions = struct {
    /// `d=` and `s=` of the message signature and of the seal.
    domain: []const u8,
    selector: []const u8,
    key: dkim.Key,
    /// `Result.status` of the message as it came in.
    received: Status,
    /// Fields of these names are signed. `Authentication-Results` and the fields of ARC may not be
    /// among them (§4.1.2).
    headers: []const []const u8 = &default_signed_headers,
    max_header_bytes: usize = 256 * 1024,
    max_header_fields: usize = 1000,
};

pub const SealError = dkim.FinishError || error{
    /// The newest seal of the message says `cv=fail`: nothing is added to such a chain (§5.1).
    AlreadyFailed,
    /// The ARC fields of the message are not what `SealOptions.received` says.
    ChainMismatch,
    /// The message has `max_sets` sets.
    TooManySets,
};

/// The three fields of a new set. They go above the message as they are.
pub const Sealed = struct {
    /// `ARC-Seal`, `ARC-Message-Signature` and `ARC-Authentication-Results`, each with its CRLF.
    fields: []u8,
    instance: u32,
    gpa: Allocator,

    pub fn deinit(s: *Sealed) void {
        s.gpa.free(s.fields);
        s.* = undefined;
    }
};

/// Seals a message given in pieces of any size, in the form it will be sent on in, with the ARC
/// fields it came with (§5.1). Do it last: whatever is changed afterwards breaks the set.
pub const Sealer = struct {
    gpa: Allocator,
    received: Status,
    signer: dkim.Signer,

    pub fn init(gpa: Allocator, options: SealOptions) dkim.InitError!Sealer {
        for (options.headers) |name| {
            for ([_][]const u8{ authres.Field.name, results_name, seal_name, dkim.Format.arc_message.fieldName() }) |bad|
                if (names.eql(name, bad)) return error.InvalidHeaderName;
        }
        var signer: dkim.Signer = try .init(gpa, .{
            .domain = options.domain,
            .selector = options.selector,
            .key = options.key,
            .headers = options.headers,
            .max_header_bytes = options.max_header_bytes,
            .max_header_fields = options.max_header_fields,
        });
        signer.format = .arc_message;
        return .{ .gpa = gpa, .received = options.received, .signer = signer };
    }

    pub fn deinit(s: *Sealer) void {
        s.signer.deinit();
        s.* = undefined;
    }

    /// The next piece of the message. After an error only `deinit` is allowed.
    pub fn update(s: *Sealer, bytes: []const u8) (dkim.MessageError || Allocator.Error)!void {
        try s.signer.update(bytes);
    }

    /// The end of the message. `results` is what this server found out about the message as it came
    /// in, ARC included (`authres.Builder.addArc`). `now` is seconds since 1970. Call once; `deinit` is
    /// still due.
    pub fn finish(s: *Sealer, results: authres.Field, now: u64) SealError!Sealed {
        const gpa = s.gpa;
        const o = &s.signer.options;
        if (!s.signer.head.done) try s.signer.head.end(gpa, .{ .max_bytes = o.max_header_bytes, .max_fields = o.max_header_fields });
        const chain: Chain = .collect(s.signer.head.fields.items);
        if (chain.failedBefore()) return error.AlreadyFailed;
        const sound = chain.problem == null;
        const fits = switch (s.received) {
            .none => sound and chain.len == 0,
            .pass => sound and chain.len > 0,
            .fail => !sound or chain.len > 0,
        };
        if (!fits) return error.ChainMismatch;
        if (chain.len == max_sets) return error.TooManySets;
        const n = chain.len + 1;

        var signature = blk: {
            s.signer.instance = n;
            break :blk try s.signer.finish(now);
        };
        defer signature.deinit();
        const assessment = try gpa.print("{s}: i={d}; {s}\r\n", .{ results_name, n, tags.trimFws(results.value()) });
        defer gpa.free(assessment);

        var out: dkim.parts.Folder = .{ .gpa = gpa };
        defer out.text.deinit(gpa);
        var digits: [20]u8 = undefined;
        const algorithm: dkim.Algorithm = switch (o.key) {
            .rsa => .rsa_sha256,
            .ed25519 => .ed25519_sha256,
        };
        try out.put(&.{ seal_name, ":" });
        try out.word(&.{ "i=", std.mem.print(&digits, "{d}", .{n}) catch unreachable, ";" }); // 2 digits
        try out.word(&.{ "a=", algorithm.name(), ";" });
        try out.word(&.{ "t=", std.mem.print(&digits, "{d}", .{now}) catch unreachable, ";" }); // 20 at most
        try out.word(&.{ "cv=", @tagName(s.received), ";" });
        try out.word(&.{ "d=", o.domain, ";" });
        try out.word(&.{ "s=", o.selector, ";" });
        try out.word(&.{"b="});

        // §5.1.1, or §5.1.2 for a broken chain: this set alone.
        var data: std.ArrayList(u8) = .empty;
        defer data.deinit(gpa);
        if (s.received == .pass) try appendSets(&data, gpa, &chain, 1, chain.len);
        try canon.appendHeader(&data, gpa, .relaxed, assessment);
        try canon.appendHeader(&data, gpa, .relaxed, signature.field);
        try canon.appendHeader(&data, gpa, .relaxed, out.text.items);
        var raw: [dkim.max_signature_len]u8 = undefined;
        const value = try dkim.signData(o.key, data.items[0 .. data.items.len - 2], &raw);
        var encoded: [std.base64.standard.Encoder.calcSize(dkim.max_signature_len)]u8 = undefined;
        try out.fill(std.base64.standard.Encoder.encode(&encoded, value));
        return .{
            .fields = try std.mem.concat(gpa, u8, &.{ out.text.items, "\r\n", signature.field, assessment }),
            .instance = n,
            .gpa = gpa,
        };
    }
};

/// `Sealer` for a message held whole.
pub fn seal(gpa: Allocator, message: []const u8, results: authres.Field, options: SealOptions, now: u64) (dkim.InitError || SealError)!Sealed {
    var s: Sealer = try .init(gpa, options);
    defer s.deinit();
    try s.update(message);
    return s.finish(results, now);
}

test "a seal with cv=fail covers its own set alone: the suite's own" {
    const gpa = std.testing.allocator;
    const Case = struct { name: []const u8, message: []const u8, cv: ?[]const u8 };
    const Scenario = struct { description: []const u8, keys: []const struct { name: []const u8, text: []const u8 }, tests: []const Case };
    const parsed = try std.json.parseFromSlice([]const Scenario, gpa, @embedFile("testdata/arc_suite.json"), .{});
    defer parsed.deinit();
    const Record = struct {
        fn ask(context: ?*anyopaque, _: []const u8, _: []u8) dkim.Answer {
            const text: *const []const u8 = @ptrCast(@alignCast(context.?));
            return .{ .record = text.* };
        }
    };
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var seen: usize = 0;
    for (parsed.value) |s| for (s.tests) |t| {
        if (!std.mem.endsWith(u8, t.name, "_base_fail")) continue;
        seen += 1;
        var head: dkim.parts.header.Head = .{};
        defer head.deinit(gpa);
        const message = try std.mem.replaceOwned(u8, a, t.message, "\n", "\r\n");
        _ = try head.feed(gpa, .{ .max_bytes = 1 << 20, .max_fields = 100 }, message);
        const chain: Chain = .collect(head.fields.items);
        const newest = (try readSeal(a, chain.field(chain.len, .seal).?)).?;
        try std.testing.expectEqual(Status.fail, newest.status);
        var data: std.ArrayList(u8) = .empty;
        try appendOwnSet(&data, a, &chain, chain.len, &newest);
        var digest: [digest_len]u8 = undefined;
        Sha256.hash(data.items, &digest, .{});
        var key_buf: [4096]u8 = undefined;
        var text = s.keys[0].text;
        const checked = try dkim.checkDigest(a, .{ .context = @ptrCast(&text), .lookupFn = Record.ask }, .{
            .algorithm = newest.algorithm,
            .domain = newest.domain,
            .selector = newest.selector,
        }, &digest, newest.signature, &key_buf);
        try std.testing.expectEqual(dkim.Reason.none, checked.reason);
    };
    try std.testing.expectEqual(@as(usize, 2), seen);
}
