// SPDX-License-Identifier: MIT

//! DMARC (RFC 9989): is the domain in `From` one that SPF or DKIM vouches for, and what does its
//! owner ask for when it is not? The organizational domain comes from the DNS tree walk.

const std = @import("std");
const dkim = @import("dkim");
const lookup_impl = @import("lookup.zig");
const names = @import("names.zig");
const spf = @import("spf.zig");
const address = @import("address.zig");

const Allocator = std.mem.Allocator;
const Lookup = lookup_impl.Lookup;
const Records = lookup_impl.Records;

pub const AuthorError = address.Error;
pub const authorDomain = address.authorDomain;
pub const authorDomainIdna = address.authorDomainIdna;

/// Questions of one tree walk (§4.10).
pub const max_walk_queries = 8;
/// Signatures below the organizational domain for which a walk is made; one that names the author
/// domain itself needs none.
pub const max_dkim_walks = 8;
/// DNS questions of one check at the most: the walks of the author domain, of the SPF domain and
/// of the signatures, and whether the author domain exists.
pub const max_queries = max_walk_queries * (2 + max_dkim_walks) + 1;

pub const Policy = enum {
    none,
    quarantine,
    reject,

    /// The policy one level below, what `t=y` asks for.
    fn relaxed(p: Policy) Policy {
        return switch (p) {
            .none, .quarantine => .none,
            .reject => .quarantine,
        };
    }
};

pub const Alignment = enum { relaxed, strict };

/// A DMARC policy record (§4.7). The strings point into the text it was read from.
pub const Record = struct {
    /// `p=`; null when absent or not a policy. An absent one is read as `none` (§4.7).
    policy: ?Policy = null,
    /// `p=` is there and is not a policy.
    invalid_policy: bool = false,
    /// `sp=`, for subdomains that exist, and without `np=` for the others too.
    subdomain_policy: ?Policy = null,
    /// `np=`, for subdomains that do not exist.
    nonexistent_policy: ?Policy = null,
    /// `sp=` or `np=` is there and is not a policy.
    invalid_subdomain_policy: bool = false,
    /// `adkim=`
    dkim_alignment: Alignment = .relaxed,
    /// `aspf=`
    spf_alignment: Alignment = .relaxed,
    /// `psd=`: true for a public suffix, false for an organizational domain, null when unsaid.
    public_suffix: ?bool = null,
    /// `t=y`: the owner asks that the policy be applied one level lower.
    testing: bool = false,
    /// `rua=`, `ruf=` and `fo=` as they are. Any printable character may be in them.
    aggregate_reports: []const u8 = "",
    failure_reports: []const u8 = "",
    failure_options: []const u8 = "",

    /// Null when `text` is not a DMARC record: it must start with `v=DMARC1`. What is wrong
    /// after that is passed over (§4.8), and so are unknown tags, the `pct`, `rf` and `ri` of
    /// RFC 7489 among them. Of a repeated tag the first counts.
    pub fn parse(text: []const u8) ?Record {
        if (!isDmarc(text)) return null;
        var r: Record = .{};
        var seen: std.enums.EnumSet(Tag) = .empty;
        var it = std.mem.splitScalar(u8, text, ';');
        _ = it.first();
        while (it.next()) |part| {
            const eq = std.mem.findScalar(u8, part, '=') orelse continue;
            const name = std.mem.trim(u8, part[0..eq], " \t");
            const value = std.mem.trim(u8, part[eq + 1 ..], " \t");
            var lower: [5]u8 = undefined;
            if (name.len > lower.len) continue;
            const tag = std.meta.stringToEnum(Tag, std.ascii.lowerString(&lower, name)) orelse continue;
            if (seen.contains(tag)) continue;
            seen.insert(tag);
            for (value) |c| {
                if (c >= 0x20 and c <= 0x7e) continue;
                switch (tag) {
                    .p => r.invalid_policy = true,
                    .sp, .np => r.invalid_subdomain_policy = true,
                    else => {},
                }
                break;
            } else {
                switch (tag) {
                    .p => {
                        r.policy = word(Policy, value);
                        if (r.policy == null) r.invalid_policy = true;
                    },
                    .sp => {
                        r.subdomain_policy = word(Policy, value);
                        if (r.subdomain_policy == null) r.invalid_subdomain_policy = true;
                    },
                    .np => {
                        r.nonexistent_policy = word(Policy, value);
                        if (r.nonexistent_policy == null) r.invalid_subdomain_policy = true;
                    },
                    .adkim => r.dkim_alignment = alignment(value),
                    .aspf => r.spf_alignment = alignment(value),
                    .psd => r.public_suffix = if (names.eql(value, "y")) true else if (names.eql(value, "n")) false else null,
                    .t => r.testing = names.eql(value, "y"),
                    .rua => r.aggregate_reports = value,
                    .ruf => r.failure_reports = value,
                    .fo => r.failure_options = value,
                }
            }
        }
        return r;
    }

    const Tag = enum { p, sp, np, adkim, aspf, psd, t, rua, ruf, fo };

    fn word(comptime T: type, value: []const u8) ?T {
        var buf: [16]u8 = undefined;
        if (value.len > buf.len) return null;
        return std.meta.stringToEnum(T, std.ascii.lowerString(&buf, value));
    }

    fn alignment(value: []const u8) Alignment {
        return if (names.eql(value, "s")) .strict else .relaxed;
    }

    /// `rua=` has at least one address a report could go to.
    fn hasReportAddress(r: *const Record) bool {
        var it = std.mem.splitScalar(u8, r.aggregate_reports, ',');
        while (it.next()) |item| if (isReportUri(std.mem.trim(u8, item, " \t"))) return true;
        return false;
    }

    fn isReportUri(uri: []const u8) bool {
        const colon = std.mem.findScalar(u8, uri, ':') orelse return false;
        if (colon == 0 or !std.ascii.isAlphabetic(uri[0])) return false;
        for (uri[0..colon]) |c| if (!std.ascii.isAlphanumeric(c) and c != '+' and c != '-' and c != '.') return false;
        const rest = uri[colon + 1 ..];
        for (rest) |c| if (std.mem.findScalar(u8, " \"<>\\^`{|}", c) != null) return false;
        if (!names.eql(uri[0..colon], "mailto")) return rest.len > 0;
        const at = std.mem.findScalar(u8, rest, '@') orelse return false;
        return at > 0 and at + 1 < rest.len;
    }
};

/// The version tag. It must be first, and its value is case-sensitive.
fn isDmarc(text: []const u8) bool {
    var i: usize = 0;
    if (text.len == 0 or std.ascii.toLower(text[0]) != 'v') return false;
    i = skipWsp(text, 1);
    if (i == text.len or text[i] != '=') return false;
    i = skipWsp(text, i + 1);
    if (!std.mem.startsWith(u8, text[i..], "DMARC1")) return false;
    i = skipWsp(text, i + 6);
    return i == text.len or text[i] == ';';
}

fn skipWsp(text: []const u8, start: usize) usize {
    var i = start;
    while (i < text.len and (text[i] == ' ' or text[i] == '\t')) i += 1;
    return i;
}

pub const Input = struct {
    /// The value of the `From` field when the message has exactly one, else null: what
    /// `dkim.Verification.from` holds.
    from: ?[]const u8 = null,
    /// The author domain, when the caller has taken it out of the field itself, for example to
    /// make an A-label of it; `from` is then not looked at.
    author_domain: ?[]const u8 = null,
    /// The check of the MAIL FROM address (with an empty one the HELO name stands for it). Not
    /// the result of a HELO check made in addition: DMARC does not count it (§4.4.2).
    spf: ?*const spf.Result = null,
    dkim: []const dkim.Result = &.{},
};

pub const Options = struct {
    /// Longest policy record taken; a longer one counts as none.
    max_record_bytes: usize = 4096,
    /// Internationalized mail (RFC 8616 §6): U-labels in the `From` domain, or in
    /// `Input.author_domain`, are turned into A-labels. Null refuses them
    /// (`from_non_ascii_domain`, `from_invalid_domain`).
    idna: ?dkim.ToAscii = null,
};

pub const Status = enum {
    /// DMARC does not apply: no policy record.
    none,
    pass,
    fail,
    /// A DNS failure that may pass, and nothing that aligned without the missing answer.
    temperror,
    /// No single author domain, or a record without a usable policy: DMARC does not apply. With
    /// a `from_*` reason or `no_single_from` the sender has chosen this: do not deliver it as if
    /// DMARC had no opinion (§11.5).
    permerror,
};

pub const Reason = enum {
    /// An identifier is aligned: `pass`.
    aligned,
    /// None is: `fail`.
    not_aligned,
    no_record,
    /// No `From` field or more than one (`Input.from` is null).
    no_single_from,
    /// The `From` field is not an address list; see `AuthorError`.
    from_syntax,
    from_without_address,
    from_several_domains,
    from_invalid_domain,
    from_non_ascii_domain,
    /// `p=`, `sp=` or `np=` is there and is wrong, and no `rua=` makes up for it (§4.10.1).
    invalid_policy,
    /// The lookup failed for now.
    dns_failure,
};

/// The strings belong to the result.
pub const Result = struct {
    status: Status,
    reason: Reason,
    author_domain: []const u8 = "",
    /// Where the policy record was found: the author domain, its organizational domain or the
    /// public suffix above that.
    policy_domain: []const u8 = "",
    record: ?Record = null,
    /// What the owner publishes for this author domain (`p=`, `sp=` or `np=`), before `t=`.
    policy: Policy = .none,
    /// What the owner asks for this message: `none` unless it failed, one level lower with
    /// `t=y`. A request: a receiver MUST NOT reject for `p=reject` alone and, with no other
    /// knowledge, MUST treat such mail as `quarantine` (§7.4).
    disposition: Policy = .none,
    spf_aligned: bool = false,
    /// The aligned signature, an index into `Input.dkim`. One whose key is not in test mode is
    /// preferred.
    dkim_aligned: ?usize = null,
    /// The key of that signature has `t=y`. RFC 6376 §3.6.1 asks to treat its messages as
    /// unsigned; RFC 9989 does not speak of it, and a pass that rests on it is a pass here.
    dkim_testing: bool = false,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(r: *Result) void {
        r.arena.deinit();
    }
};

/// Evaluates DMARC for one message. Caller owns the result.
pub fn check(gpa: Allocator, lookup: Lookup, input: Input, options: Options) Allocator.Error!Result {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    var e: Evaluator = .{ .a = arena.allocator(), .lookup = lookup, .options = options };
    var r: Result = .{ .status = .permerror, .reason = .no_single_from, .arena = undefined };
    e.run(input, &r) catch |err| switch (err) {
        error.OutOfMemory => return error.OutOfMemory,
        error.TemporaryFailure => {
            r.status = .temperror;
            r.reason = .dns_failure;
        },
    };
    r.arena = arena;
    return r;
}

const Found = struct { domain: []const u8, record: *const Record };

/// The records of one tree walk, from the longest name to the shortest.
const Walk = struct {
    items: [max_walk_queries]Found = undefined,
    len: usize = 0,
    start: []const u8,

    /// §4.10.2.
    fn organizationalDomain(w: *const Walk) []const u8 {
        for (w.items[0..w.len]) |f| {
            const suffix = f.record.public_suffix orelse continue;
            if (!suffix) return f.domain;
            if (f.domain.len != w.start.len) return names.lastLabels(w.start, names.labelCount(f.domain) + 1);
        }
        return if (w.len > 0) w.items[w.len - 1].domain else w.start;
    }
};

const Evaluator = struct {
    a: Allocator,
    lookup: Lookup,
    options: Options,
    /// Every name asked for, with what was there; a failure too, so that it is not asked again.
    cache: std.ArrayList(struct { domain: []const u8, record: ?*const Record, failed: bool = false }) = .empty,
    /// Walks made for identifiers: one for SPF, `max_dkim_walks` for signatures.
    identifier_walks: usize = 0,

    const Error = Allocator.Error || error{TemporaryFailure};

    fn run(e: *Evaluator, input: Input, r: *Result) Error!void {
        const author = e.authorOf(input, &r.reason) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.NoAuthor => return,
        };
        r.author_domain = author;

        // §4.10.1: the author domain, its organizational domain, the public suffix.
        var organization: ?[]const u8 = null;
        var found: ?Found = if (try e.recordAt(author)) |record| .{ .domain = author, .record = record } else null;
        if (found == null) {
            const walk = try e.treeWalk(author);
            organization = walk.organizationalDomain();
            for (walk.items[0..walk.len]) |f| {
                if (f.domain.len == organization.?.len) found = f;
            }
            if (found == null and walk.len > 0) {
                const last = walk.items[walk.len - 1];
                if (last.record.public_suffix == true) found = last;
            }
        }
        const at = found orelse {
            r.status = .none;
            r.reason = .no_record;
            return;
        };
        const record = at.record;
        r.record = record.*;
        r.policy_domain = at.domain;
        const usable = !record.invalid_policy and !record.invalid_subdomain_policy;
        if (!usable and !record.hasReportAddress()) {
            r.reason = .invalid_policy;
            return;
        }

        // Alignment. A walk is made only where it can change the answer.
        var failed = false;
        if (input.spf) |s| if (s.status == .pass) {
            r.spf_aligned = e.aligned(s.domain, author, record.spf_alignment, &organization) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.TemporaryFailure => blk: {
                    failed = true;
                    break :blk false;
                },
            };
        };
        for (input.dkim, 0..) |d, i| {
            if (d.status != .pass or (r.dkim_aligned != null and (d.testing or !r.dkim_testing))) continue;
            const signer = if (d.domain_ascii.len > 0) d.domain_ascii else d.domain;
            const ok = e.aligned(signer, author, record.dkim_alignment, &organization) catch |err| switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.TemporaryFailure => {
                    failed = true;
                    continue;
                },
            };
            if (!ok) continue;
            r.dkim_aligned = i;
            r.dkim_testing = d.testing;
        }
        const passed = r.spf_aligned or r.dkim_aligned != null;

        if (usable) {
            const own = record.policy orelse .none;
            r.policy = own;
            if (at.domain.len != author.len) {
                const existing = record.subdomain_policy orelse own;
                r.policy = existing;
                if (record.nonexistent_policy) |np| if (np != existing) {
                    const there = e.exists(author) catch |err| if (passed) true else return err;
                    if (!there) r.policy = np;
                };
            }
        }
        if (passed) {
            r.status = .pass;
            r.reason = .aligned;
        } else if (failed) {
            return error.TemporaryFailure;
        } else {
            r.status = .fail;
            r.reason = .not_aligned;
            r.disposition = if (record.testing) r.policy.relaxed() else r.policy;
        }
    }

    fn authorOf(e: *Evaluator, input: Input, reason: *Reason) (Allocator.Error || error{NoAuthor})![]const u8 {
        if (input.author_domain) |given| {
            var d = names.withoutRoot(given);
            if (e.options.idna) |convert| {
                for (d) |c| {
                    if (c < 0x80) continue;
                    if (std.unicode.utf8ValidateSlice(d)) d = names.withoutRoot(convert(e.a, d) catch |err| switch (err) {
                        error.OutOfMemory => return error.OutOfMemory,
                        error.InvalidDomain => d,
                    });
                    break;
                }
            }
            if (names.isDomain(d)) return e.a.dupe(u8, d);
            reason.* = .from_invalid_domain;
            return error.NoAuthor;
        }
        const from = input.from orelse {
            reason.* = .no_single_from;
            return error.NoAuthor;
        };
        var buf: [names.max_len]u8 = undefined;
        const read = if (e.options.idna) |convert|
            address.authorDomainIdna(e.a, from, &buf, convert)
        else
            @as((AuthorError || Allocator.Error)![]const u8, address.authorDomain(from, &buf));
        const d = read catch |err| {
            reason.* = switch (err) {
                error.OutOfMemory => return error.OutOfMemory,
                error.Syntax => .from_syntax,
                error.NoAddress => .from_without_address,
                error.SeveralDomains => .from_several_domains,
                error.InvalidDomain => .from_invalid_domain,
                error.NonAsciiDomain => .from_non_ascii_domain,
            };
            return error.NoAuthor;
        };
        return e.a.dupe(u8, d);
    }

    /// The one policy record at `domain`.
    fn recordAt(e: *Evaluator, domain: []const u8) Error!?*const Record {
        for (e.cache.items) |c| if (names.eql(c.domain, domain)) {
            return if (c.failed) error.TemporaryFailure else c.record;
        };
        const record: ?*const Record = blk: {
            const name = try e.a.print("_dmarc.{s}", .{domain});
            if (!names.canAsk(name)) break :blk null; // too long to be there
            const buf = try e.a.alloc(u8, e.options.max_record_bytes);
            var records: Records = .{ .want = .{ .text = .{ .buf = buf, .keep = isDmarc } } };
            switch (e.lookup.ask(name, .txt, &records)) {
                .records => {},
                .no_such_name, .no_data => break :blk null,
                .temporary_failure => {
                    try e.cache.append(e.a, .{ .domain = domain, .record = null, .failed = true });
                    return error.TemporaryFailure;
                },
            }
            const text = &records.want.text;
            if (text.matches != 1 or text.too_large) break :blk null;
            const parsed = Record.parse(text.value()) orelse break :blk null;
            const kept = try e.a.create(Record);
            kept.* = parsed;
            break :blk kept;
        };
        try e.cache.append(e.a, .{ .domain = domain, .record = record });
        return record;
    }

    /// §4.10. `start` stays referenced.
    fn treeWalk(e: *Evaluator, start: []const u8) Error!Walk {
        var w: Walk = .{ .start = start };
        var domain = start;
        while (true) {
            if (try e.recordAt(domain)) |record| {
                w.items[w.len] = .{ .domain = domain, .record = record };
                w.len += 1;
                if (record.public_suffix != null) return w;
            }
            const labels = names.labelCount(domain);
            if (labels == 1) return w;
            domain = names.lastLabels(domain, @min(labels - 1, max_walk_queries - 1));
        }
    }

    fn aligned(e: *Evaluator, identifier: []const u8, author_domain: []const u8, mode: Alignment, organization: *?[]const u8) Error!bool {
        if (names.eql(identifier, author_domain)) return true;
        if (mode == .strict) return false;
        // The organizational domain of a name is that name or one above it: two names without a
        // common last label cannot share one.
        if (!names.eql(names.lastLabels(identifier, 1), names.lastLabels(author_domain, 1))) return false;
        if (organization.* == null) organization.* = (try e.treeWalk(author_domain)).organizationalDomain();
        if (!names.isWithin(identifier, organization.*.?)) return false;
        if (e.identifier_walks == max_dkim_walks + 1) return false;
        e.identifier_walks += 1;
        const walk = try e.treeWalk(try e.a.dupe(u8, identifier));
        return names.eql(walk.organizationalDomain(), organization.*.?);
    }

    /// §3.2.13: a name does not exist when a question for it is answered with NXDOMAIN.
    fn exists(e: *Evaluator, domain: []const u8) error{TemporaryFailure}!bool {
        var out: Records = .{ .want = .{ .address = .{ .ip = .ipv4_unspecified, .bits = 0 } } };
        return switch (e.lookup.ask(domain, .a, &out)) {
            .records, .no_data => true,
            .no_such_name => false,
            .temporary_failure => error.TemporaryFailure,
        };
    }
};
