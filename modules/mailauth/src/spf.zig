// SPDX-License-Identifier: MIT

//! SPF, the Sender Policy Framework (RFC 7208): may this address send mail for this domain?

const std = @import("std");
const netaddr = @import("netaddr");
const dkim = @import("dkim");
const lookup_impl = @import("lookup.zig");
const names = @import("names.zig");
const macro = @import("spf_macro.zig");

const Allocator = std.mem.Allocator;
const Lookup = lookup_impl.Lookup;
const Records = lookup_impl.Records;

/// Terms of a check that ask the DNS, over `include` and `redirect` together (§4.6.4).
pub const max_dns_terms = 10;
/// Host names of one `mx`; more are a `permerror`.
pub const max_mx_hosts = lookup_impl.max_names;
/// Names of the client's address that `ptr` and `%{p}` look at; more are ignored.
pub const max_ptr_names = lookup_impl.max_names;
/// DNS questions of one check at the most: the first record, ten `mx` terms with ten hosts each,
/// the names of the address with their ten addresses, the explanation.
pub const max_queries = 1 + max_dns_terms * (1 + max_mx_hosts) + (1 + max_ptr_names) + 1;
/// Bytes of the HELO name and of the local part that the macros see; the rest is cut, as in every
/// macro value. The length of neither changes the verdict: only the domain decides `none`.
pub const max_identity = macro.max_value;

/// What the SMTP client said and where it came from.
pub const Query = struct {
    /// An IPv4-mapped IPv6 address counts as the IPv4 address.
    ip: netaddr.Ip,
    /// The name given in HELO or EHLO.
    helo: []const u8,
    /// The address of MAIL FROM without `<` and `>`. Empty (a bounce, or a check of the HELO
    /// name): `postmaster@<helo>` is checked.
    mail_from: []const u8 = "",
};

pub const Options = struct {
    /// Terms whose own question may come back empty (§4.6.4).
    max_void_lookups: u32 = 2,
    /// Longest SPF record taken.
    max_record_bytes: usize = 8192,
    /// The name of this host, for `%{r}` in an explanation.
    receiver: []const u8 = "unknown",
    /// Fetch the explanation (`exp=`) of a `fail`.
    explain: bool = true,
    /// Longest explanation taken, before and after expansion; a longer one is dropped.
    max_explanation_bytes: usize = 512,
    /// Internationalized mail (RFC 8616 §4): a MAIL FROM domain with U-labels is checked under
    /// its A-labels. Null answers `none` for it. The HELO name is A-labels by the RFC.
    idna: ?dkim.ToAscii = null,
};

pub const Status = enum {
    /// No statement: no SPF record, or no usable domain.
    none,
    /// The domain says it says nothing.
    neutral,
    pass,
    fail,
    softfail,
    /// A DNS failure that may pass.
    temperror,
    /// The published records cannot be evaluated.
    permerror,
};

pub const Reason = enum {
    /// The mechanism in `Result.term` matched.
    matched,
    /// No mechanism matched and there is no `redirect`: `neutral`.
    no_match,
    /// The domain is not a name of two or more labels that mail domains may have.
    malformed_domain,
    no_record,
    /// Several SPF records at one name.
    multiple_records,
    record_too_large,
    /// `Result.term` is what could not be read.
    syntax_error,
    /// The name of an `include` has no SPF record or is not a name.
    include_without_record,
    /// The same for `redirect`.
    redirect_without_record,
    /// More than `max_dns_terms`.
    too_many_dns_terms,
    /// More than `max_mx_hosts` in one `mx`.
    too_many_mx_hosts,
    /// More than `Options.max_void_lookups`.
    too_many_void_lookups,
    /// The lookup failed for now: `temperror`.
    dns_failure,
};

pub const Identity = enum { helo, mail_from };

/// The strings belong to the result.
pub const Result = struct {
    status: Status,
    reason: Reason,
    /// Which name was checked.
    identity: Identity,
    /// The domain checked. When `reason` is `malformed_domain`, this is what the client said,
    /// with any byte in it.
    domain: []const u8,
    /// The term that decided, or the one that could not be evaluated. From the DNS of a stranger;
    /// with `syntax_error` it may hold any byte.
    term: []const u8 = "",
    /// Where that term stands: `domain`, or the target of an `include` or `redirect`.
    term_domain: []const u8 = "",
    /// The domain's own words about a `fail`: 1 to `Options.max_explanation_bytes` characters
    /// from space to `~`. Say whose words they are when passing them on (§6.2).
    explanation: ?[]const u8 = null,
    /// Terms counted against `max_dns_terms`.
    dns_terms: u32 = 0,
    /// Terms counted against `Options.max_void_lookups`.
    void_lookups: u32 = 0,
    arena: std.heap.ArenaAllocator,

    pub fn deinit(r: *Result) void {
        r.arena.deinit();
    }
};

/// Evaluates the SPF policy of the domain of `query`. `now` is seconds since 1970, for `%{t}`.
/// Caller owns the result.
pub fn check(gpa: Allocator, lookup: Lookup, query: Query, now: u64, options: Options) Allocator.Error!Result {
    var arena: std.heap.ArenaAllocator = .init(gpa);
    errdefer arena.deinit();
    const a = arena.allocator();

    const identity: Identity = if (query.mail_from.len == 0) .helo else .mail_from;
    const helo = names.withoutRoot(query.helo);
    var local: []const u8 = "postmaster";
    var domain = helo;
    if (identity == .mail_from) {
        domain = query.mail_from;
        if (std.mem.findScalarLast(u8, query.mail_from, '@')) |at| {
            domain = query.mail_from[at + 1 ..];
            if (at > 0) local = query.mail_from[0..at];
        }
        domain = names.withoutRoot(domain);
        if (options.idna) |convert| {
            for (domain) |c| {
                if (c < 0x80) continue;
                if (!std.unicode.utf8ValidateSlice(domain)) break;
                domain = convert(a, domain) catch |err| switch (err) {
                    error.OutOfMemory => return error.OutOfMemory,
                    error.InvalidDomain => domain,
                };
                domain = names.withoutRoot(domain);
                break;
            }
        }
    }
    var e: Evaluator = .{
        .a = a,
        .lookup = lookup,
        .options = options,
        .ip = query.ip.unmap(),
        // The client chooses both, and `expand` reads no further.
        .helo = try a.dupe(u8, helo[0..@min(helo.len, max_identity)]),
        .local = try a.dupe(u8, local[0..@min(local.len, max_identity)]),
        .sender_domain = try a.dupe(u8, domain),
        .now = now,
        .local_not_ascii = for (local) |c| {
            if (c >= 0x80) break true;
        } else false,
    };
    var result: Result = .{
        .status = .none,
        .reason = .malformed_domain,
        .identity = identity,
        .domain = e.sender_domain,
        .arena = undefined,
    };
    if (names.isDomain(domain) and names.labelCount(domain) > 1) {
        result.status = e.checkHost(e.sender_domain, .top) catch |err| switch (err) {
            error.Stop => e.stopped,
            error.OutOfMemory => return error.OutOfMemory,
        };
        result.reason = e.reason;
        result.term = e.term;
        result.term_domain = e.term_domain;
        result.dns_terms = e.dns_terms;
        result.void_lookups = e.void_lookups;
        if (result.status == .fail and options.explain) result.explanation = try e.explain();
    }
    result.arena = arena;
    return result;
}

const Kind = enum { all, include, a, mx, ptr, ip4, ip6, exists };

const Mechanism = struct {
    kind: Kind,
    qualifier: Status,
    text: []const u8,
    /// The domain-spec; null for the current domain.
    spec: ?[]const u8 = null,
    network: netaddr.Ip = .ipv4_unspecified,
    bits4: u8 = 32,
    bits6: u8 = 128,
};

const Policy = struct {
    mechanisms: []const Mechanism,
    redirect: ?[]const u8,
    redirect_text: []const u8,
    explanation: ?[]const u8,

    /// The terms of a record after its version. On `error.Syntax` `bad` is the term.
    fn parse(a: Allocator, text: []const u8, bad: *[]const u8) (Allocator.Error || error{Syntax})!Policy {
        var list: std.ArrayList(Mechanism) = .empty;
        var p: Policy = .{ .mechanisms = &.{}, .redirect = null, .redirect_text = "", .explanation = null };
        var it = std.mem.tokenizeScalar(u8, text, ' ');
        while (it.next()) |term| {
            bad.* = term;
            const name_len = for (term, 0..) |c, i| {
                if (!std.ascii.isAlphanumeric(c) and c != '-' and c != '_' and c != '.') break i;
            } else term.len;
            if (name_len < term.len and term[name_len] == '=' and std.ascii.isAlphabetic(term[0])) {
                const name = term[0..name_len];
                const value = term[name_len + 1 ..];
                if (names.eql(name, "redirect")) {
                    if (p.redirect != null or !macro.isDomainSpec(value)) return error.Syntax;
                    p.redirect = value;
                    p.redirect_text = term;
                } else if (names.eql(name, "exp")) {
                    if (p.explanation != null or !macro.isDomainSpec(value)) return error.Syntax;
                    p.explanation = value;
                } else if (!macro.isMacroString(value, .domain)) return error.Syntax;
                continue;
            }
            try list.append(a, mechanism(term) orelse return error.Syntax);
        }
        p.mechanisms = list.items;
        for (p.mechanisms) |m| {
            if (m.kind == .all) p.redirect = null; // §5.1, wherever the two stand
        }
        return p;
    }

    fn mechanism(term: []const u8) ?Mechanism {
        var rest = term;
        const qualifier: Status = switch (rest[0]) {
            '-' => .fail,
            '~' => .softfail,
            '?' => .neutral,
            else => .pass,
        };
        if (std.mem.findScalar(u8, "+-~?", rest[0]) != null) rest = rest[1..];
        const end = std.mem.findAny(u8, rest, ":/") orelse rest.len;
        const kind: Kind = inline for (@typeInfo(Kind).@"enum".field_names) |f| {
            if (names.eql(rest[0..end], f)) break @field(Kind, f);
        } else return null;
        var m: Mechanism = .{ .kind = kind, .qualifier = qualifier, .text = term };
        var arg = rest[end..];
        switch (kind) {
            .all => return if (arg.len == 0) m else null,
            .ip4 => {
                if (!cutLength(&arg, "/", 32, &m.bits4)) return null;
                if (arg.len == 0 or arg[0] != ':') return null;
                m.network = .{ .v4 = netaddr.parseIp4(arg[1..]) orelse return null };
                return m;
            },
            .ip6 => {
                if (!cutLength(&arg, "/", 128, &m.bits6)) return null;
                if (arg.len == 0 or arg[0] != ':') return null;
                m.network = .{ .v6 = netaddr.parseIp6(arg[1..]) orelse return null };
                return m;
            },
            .a, .mx => {
                if (!cutLength(&arg, "//", 128, &m.bits6)) return null;
                if (!cutLength(&arg, "/", 32, &m.bits4)) return null;
            },
            .include, .exists => if (arg.len == 0) return null,
            .ptr => {},
        }
        if (arg.len == 0) return m;
        if (arg[0] != ':' or !macro.isDomainSpec(arg[1..])) return null;
        m.spec = arg[1..];
        return m;
    }

    /// Takes `<mark><digits>` off the end of `arg` when it is there; false when the number has a
    /// leading zero or is over `max`.
    fn cutLength(arg: *[]const u8, mark: []const u8, max: u8, bits: *u8) bool {
        const s = arg.*;
        var i = s.len;
        while (i > 0 and std.ascii.isDigit(s[i - 1])) i -= 1;
        const digits = s[i..];
        if (digits.len == 0 or !std.mem.endsWith(u8, s[0..i], mark)) return true;
        if (digits.len > 3 or (digits.len > 1 and digits[0] == '0')) return false;
        const n = std.fmt.parseInt(u16, digits, 10) catch return false;
        if (n > max) return false;
        bits.* = @intCast(n);
        arg.* = s[0 .. i - mark.len];
        return true;
    }
};

const Evaluator = struct {
    a: Allocator,
    lookup: Lookup,
    options: Options,
    ip: netaddr.Ip,
    helo: []const u8,
    local: []const u8,
    sender_domain: []const u8,
    now: u64,
    /// A UTF-8 local part is no DNS label: a term that would use it matches nothing
    /// (RFC 8616 §4).
    local_not_ascii: bool,

    dns_terms: u32 = 0,
    void_lookups: u32 = 0,
    /// The names of `ip` whose addresses include it (§5.5); null until asked for.
    validated: ?[]const []const u8 = null,
    /// The question for those names came back empty: a void lookup for each `ptr` term.
    no_reverse: bool = false,

    stopped: Status = .permerror,
    reason: Reason = .no_match,
    term: []const u8 = "",
    term_domain: []const u8 = "",
    /// The `exp=` that belongs to the verdict and the domain it stands at.
    explanation: ?[]const u8 = null,
    explanation_domain: []const u8 = "",

    const Error = Allocator.Error || error{Stop};
    const How = enum { top, include, redirect };

    fn stop(e: *Evaluator, reason: Reason) error{Stop} {
        e.reason = reason;
        e.stopped = if (reason == .dns_failure) .temperror else .permerror;
        return error.Stop;
    }

    fn noRecord(e: *Evaluator, how: How, reason: Reason) Error!Status {
        switch (how) {
            .top => {
                e.reason = reason;
                return .none;
            },
            .include => return e.stop(.include_without_record),
            .redirect => return e.stop(.redirect_without_record),
        }
    }

    /// check_host() of §4. An error ends the whole evaluation, as `include` passes both of its
    /// error results on. Every call but the first is paid for by a DNS term, so the recursion is
    /// at most `max_dns_terms` deep.
    fn checkHost(e: *Evaluator, start: []const u8, start_how: How) Error!Status {
        var domain = start;
        var how = start_how;
        while (true) {
            if (!names.canAsk(domain) or names.labelCount(domain) < 2) return e.noRecord(how, .malformed_domain);
            const policy = try e.fetch(domain) orelse return e.noRecord(how, .no_record);
            for (policy.mechanisms) |*m| {
                e.term = m.text;
                e.term_domain = domain;
                if (!try e.matches(m, domain)) continue;
                e.reason = .matched;
                if (m.kind != .include) {
                    // else the term inside the include is the one that says more
                    e.term = m.text;
                    e.term_domain = domain;
                }
                e.explanation = policy.explanation;
                e.explanation_domain = domain;
                return m.qualifier;
            }
            const redirect = if (policy.redirect) |spec| if (e.local_not_ascii and macro.usesLocalPart(spec)) null else spec else null;
            const spec = redirect orelse {
                e.reason = .no_match;
                e.term = "";
                e.term_domain = "";
                return .neutral;
            };
            e.term = policy.redirect_text;
            e.term_domain = domain;
            try e.countTerm();
            domain = try e.target(spec, domain);
            how = .redirect;
        }
    }

    fn isSpf(head: []const u8) bool {
        return head.len >= 6 and names.eql(head[0..6], "v=spf1") and (head.len == 6 or head[6] == ' ');
    }

    /// The policy at `domain`; null when there is none.
    fn fetch(e: *Evaluator, domain: []const u8) Error!?Policy {
        const buf = try e.a.alloc(u8, e.options.max_record_bytes);
        var records: Records = .{ .want = .{ .text = .{ .buf = buf, .keep = isSpf } } };
        switch (e.lookup.ask(domain, .txt, &records)) {
            .records => {},
            .no_such_name, .no_data => return null,
            .temporary_failure => return e.stop(.dns_failure),
        }
        const text = &records.want.text;
        if (text.matches == 0) return null;
        if (text.matches > 1) return e.stop(.multiple_records);
        if (text.too_large) return e.stop(.record_too_large);
        var bad: []const u8 = "";
        return Policy.parse(e.a, text.value()[6..], &bad) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Syntax => {
                e.term = bad;
                e.term_domain = domain;
                return e.stop(.syntax_error);
            },
        };
    }

    fn countTerm(e: *Evaluator) error{Stop}!void {
        if (e.dns_terms == max_dns_terms) return e.stop(.too_many_dns_terms);
        e.dns_terms += 1;
    }

    /// The question a term itself asks. True when there are records.
    fn askTerm(e: *Evaluator, name: []const u8, kind: lookup_impl.RecordType, out: *Records) error{Stop}!bool {
        switch (e.lookup.ask(name, kind, out)) {
            .records => return true,
            .temporary_failure => return e.stop(.dns_failure),
            .no_such_name, .no_data => {},
        }
        try e.countVoid();
        return false;
    }

    fn countVoid(e: *Evaluator) error{Stop}!void {
        if (e.void_lookups >= e.options.max_void_lookups) return e.stop(.too_many_void_lookups);
        e.void_lookups += 1;
    }

    fn addressKind(e: *const Evaluator) lookup_impl.RecordType {
        return if (e.ip == .v4) .a else .aaaa;
    }

    fn matches(e: *Evaluator, m: *const Mechanism, domain: []const u8) Error!bool {
        const bits = if (e.ip == .v4) m.bits4 else m.bits6;
        switch (m.kind) {
            .all => return true,
            .ip4, .ip6 => return std.meta.activeTag(m.network) == std.meta.activeTag(e.ip) and lookup_impl.sameNetwork(e.ip, m.network, bits),
            else => {},
        }
        try e.countTerm();
        if (e.local_not_ascii) {
            if (m.spec) |spec| if (macro.usesLocalPart(spec)) return false;
        }
        const name = if (m.spec) |spec| try e.target(spec, domain) else domain;
        if (m.kind == .include) return try e.checkHost(name, .include) == .pass;
        // A name that no question can be made of (§4.8 leaves it open): nothing is there.
        if (!names.canAsk(name)) return false;
        switch (m.kind) {
            .a => {
                var out: Records = .{ .want = .{ .address = .{ .ip = e.ip, .bits = bits } } };
                return try e.askTerm(name, e.addressKind(), &out) and out.want.address.matched;
            },
            .exists => {
                var out: Records = .{ .want = .{ .address = .{ .ip = .ipv4_unspecified, .bits = 0 } } };
                return e.askTerm(name, .a, &out);
            },
            .mx => {
                var hosts: Records = .{ .want = .{ .names = .{} } };
                if (!try e.askTerm(name, .mx, &hosts)) return false;
                if (hosts.count > max_mx_hosts) return e.stop(.too_many_mx_hosts);
                for (0..hosts.want.names.len) |i| {
                    var out: Records = .{ .want = .{ .address = .{ .ip = e.ip, .bits = bits } } };
                    const answer = e.lookup.ask(hosts.want.names.get(i), e.addressKind(), &out);
                    if (answer == .temporary_failure) return e.stop(.dns_failure);
                    if (answer == .records and out.want.address.matched) return true;
                }
                return false;
            },
            .ptr => {
                var empty = false;
                const list = try e.validatedNames(&empty);
                if (empty) try e.countVoid();
                for (list) |n| if (names.isWithin(n, name)) return true;
                return false;
            },
            .all, .ip4, .ip6, .include => unreachable, // done above
        }
    }

    /// The host names of the client's address that lead back to it. The reverse zone is not the
    /// checked domain's, so a failure in it is no name, not a `temperror` (§5.5).
    fn validatedNames(e: *Evaluator, empty: *bool) Allocator.Error![]const []const u8 {
        if (e.validated) |v| {
            empty.* = e.no_reverse;
            return v;
        }
        var buf: [80]u8 = undefined;
        var hosts: Records = .{ .want = .{ .names = .{} } };
        var list: std.ArrayList([]const u8) = .empty;
        switch (e.lookup.ask(e.reverseName(&buf), .ptr, &hosts)) {
            .records => for (0..hosts.want.names.len) |i| {
                const host = hosts.want.names.get(i);
                var out: Records = .{ .want = .{ .address = .{ .ip = e.ip, .bits = e.ip.bitLen() } } };
                if (e.lookup.ask(host, e.addressKind(), &out) == .records and out.want.address.matched)
                    try list.append(e.a, try e.a.dupe(u8, host));
            },
            .no_such_name, .no_data => e.no_reverse = true,
            .temporary_failure => {},
        }
        e.validated = list.items;
        empty.* = e.no_reverse;
        return list.items;
    }

    fn reverseName(e: *const Evaluator, buf: *[80]u8) []const u8 {
        var out: macro.Out = .{ .buf = buf, .kind = .explanation };
        var text: [63]u8 = undefined;
        macro.expand(&out, .{ .letter = .i, .reverse = true }, e.dotted(&text));
        for (if (e.ip == .v4) ".in-addr.arpa" else ".ip6.arpa") |c| out.put(c);
        return buf[0..out.len];
    }

    /// The value of `%{i}`: a dotted quad, or the 32 nibbles.
    fn dotted(e: *const Evaluator, buf: *[63]u8) []const u8 {
        switch (e.ip) {
            .v4 => |b| return std.mem.print(buf, "{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] }) catch unreachable, // 15 at most
            .v6 => |b| {
                const hex = "0123456789ABCDEF"; // as in the test suite; DNS does not care
                for (b, 0..) |byte, i| {
                    buf[i * 4] = hex[byte >> 4];
                    buf[i * 4 + 1] = '.';
                    buf[i * 4 + 2] = hex[byte & 15];
                    if (i < 15) buf[i * 4 + 3] = '.';
                }
                return buf;
            },
        }
    }

    /// The name a domain-spec stands for; may be one no question can be made of.
    fn target(e: *Evaluator, spec: []const u8, domain: []const u8) Error![]const u8 {
        var buf: [1024]u8 = undefined;
        var out: macro.Out = .{ .buf = &buf, .kind = .domain };
        try e.expandAll(&out, spec, domain);
        return e.a.dupe(u8, out.name());
    }

    /// `text` has passed the grammar.
    fn expandAll(e: *Evaluator, out: *macro.Out, text: []const u8, domain: []const u8) Error!void {
        var it: macro.Iterator = .{ .text = text, .kind = out.kind };
        while (it.next() catch unreachable) |token| switch (token) {
            .literal => |c| out.put(c),
            .fixed => |s| for (s) |c| out.put(c),
            .macro => |m| {
                // `%{s}`: both parts come from one identity, or the local part is "postmaster"
                var buf: [max_identity + 1 + names.max_len]u8 = undefined;
                var ip_buf: [63]u8 = undefined;
                const value: []const u8 = switch (m.letter) {
                    .s => std.mem.print(&buf, "{s}@{s}", .{ e.local, e.sender_domain }) catch unreachable,
                    .l => e.local,
                    .o => e.sender_domain,
                    .d => domain,
                    .i => e.dotted(&ip_buf),
                    .p => try e.clientName(domain, out.kind == .domain),
                    .h => e.helo,
                    .v => if (e.ip == .v4) "in-addr" else "ip6",
                    .c => netaddr.formatIp(e.ip, buf[0..netaddr.max_ip_text_len]),
                    .r => e.options.receiver,
                    .t => std.mem.print(&buf, "{d}", .{e.now}) catch unreachable,
                };
                macro.expand(out, m, value);
            },
        };
    }

    /// The value of `%{p}`. The questions it causes count as one term when they are asked for a
    /// mechanism; an explanation comes after the verdict and cannot change it.
    fn clientName(e: *Evaluator, domain: []const u8, counted: bool) Error![]const u8 {
        if (counted and e.validated == null) try e.countTerm();
        var empty = false;
        const list = try e.validatedNames(&empty);
        for (list) |n| if (names.eql(n, domain)) return n;
        for (list) |n| if (names.isWithin(n, domain)) return n;
        return if (list.len > 0) list[0] else "unknown";
    }

    /// The text of `exp=` (§6.2). Whatever is wrong with it, there is none.
    fn explain(e: *Evaluator) Allocator.Error!?[]const u8 {
        const spec = e.explanation orelse return null;
        const domain = e.explanation_domain;
        const name = e.target(spec, domain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Stop => return null, // %{p} over the limit
        };
        if (!names.canAsk(name)) return null;
        const buf = try e.a.alloc(u8, e.options.max_explanation_bytes);
        var records: Records = .{ .want = .{ .text = .{ .buf = buf } } };
        if (e.lookup.ask(name, .txt, &records) != .records) return null;
        const text = &records.want.text;
        if (text.matches != 1 or text.too_large or !macro.isMacroString(text.value(), .explanation)) return null;
        var out: macro.Out = .{ .buf = try e.a.alloc(u8, e.options.max_explanation_bytes), .kind = .explanation };
        e.expandAll(&out, text.value(), domain) catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.Stop => return null,
        };
        if (out.overflow or out.len == 0) return null;
        // The macros bring in what the client said.
        for (out.buf[0..out.len]) |c| if (c < 0x20 or c > 0x7e) return null;
        return out.buf[0..out.len];
    }
};
