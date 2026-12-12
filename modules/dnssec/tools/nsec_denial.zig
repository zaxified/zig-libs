// SPDX-License-Identifier: MIT

//! `dnssec.nsec.proveDenial` against two foreign implementations. A zone is signed by `ldns-signzone` (plain NSEC,
//! ECDSAP256SHA256, BSD-3-Clause, a black box) and served to libunbound (`unbound-host -v`, an `auth-zone`, a network
//! namespace without interfaces). For each query the zone answers one of: the name exists, a wildcard answers,
//! NODATA (also at an empty non-terminal and under a wildcard), NXDOMAIN (in every gap position, below a leaf, below an
//! empty non-terminal), or, for a DS query at an unsigned delegation, the proof of the insecure delegation. libunbound
//! validates the answer (it must be `(secure)`) and says which of those it is; `nsec.proveDenial` gets the NSEC RRs
//! of the very response libunbound validated (`unbound-host -d` prints it) and has to give the matching verdict. Both
//! are compared with the verdict expected from RFC 4035 §3.1.3, §5.4 and RFC 4034 §4. One answer of Unbound's own
//! `auth-zone` is incomplete (the wildcard cover below an empty non-terminal is missing): its validator says BOGUS, and
//! so must `proveDenial` on that response, while on the whole NSEC chain the same query is a proper NXDOMAIN.
//!
//! The responses and the verdicts are also written (machine format, `C owner next t1,t2,...` per NSEC RR of the whole
//! chain, then `Q qname qtype want unbound-kind` followed by one `N owner next t1,t2,...` per NSEC RR of that response) to `.zig-cache/interop-dnssec/nsec-denial/frozen.txt`; the committed copy is
//! `src/testdata/nsec_ldns.txt`, which `src/nsec_oracle_test.zig` replays without any foreign tool.
//!
//! Called from `interop.zig`; skipped (not a failure) when `ldns-signzone`, `ldns-keygen`, `unbound-host` or `unshare`
//! is missing.

const std = @import("std");
const dnssec = @import("dnssec");

const work_dir = ".zig-cache/interop-dnssec/nsec-denial";
const nsec = dnssec.nsec;

const zone_text =
    \\$TTL 3600
    \\lab. IN SOA ns.lab. admin.lab. 1 3600 900 604800 3600
    \\lab. IN NS ns.lab.
    \\ns.lab. IN A 192.0.2.1
    \\www.lab. IN A 192.0.2.2
    \\mail.lab. IN MX 10 www.lab.
    \\*.wild.lab. IN A 192.0.2.3
    \\x.y.lab. IN A 192.0.2.4
    \\del.lab. IN NS ns.del.lab.
    \\ns.del.lab. IN A 192.0.2.9
    \\
;

/// What the zone answers.
const Want = enum {
    /// The name exists with the type: no denial (`proveDenial` is `.bogus`: there is nothing to deny).
    exact,
    /// A wildcard synthesizes the answer.
    wildcard,
    nodata,
    nxdomain,
    /// A DS query at an unsigned delegation: NODATA, and `proveDenial` says `.insecure`.
    ds_insecure,
    /// The response lacks a needed cover: libunbound says bogus, `proveDenial` on that response too (and NXDOMAIN on the
    /// whole chain).
    incomplete,
};

const Query = struct { qname: []const u8, qtype: []const u8, tnum: u16, want: Want };

const queries = [_]Query{
    // The name exists.
    .{ .qname = "www.lab", .qtype = "A", .tnum = 1, .want = .exact },
    .{ .qname = "mail.lab", .qtype = "MX", .tnum = 15, .want = .exact },
    // NODATA at an existing name (own NSEC: the bitmap lacks the type), the apex and an empty non-terminal included.
    .{ .qname = "www.lab", .qtype = "MX", .tnum = 15, .want = .nodata },
    .{ .qname = "lab", .qtype = "TXT", .tnum = 16, .want = .nodata },
    .{ .qname = "WwW.LaB", .qtype = "TXT", .tnum = 16, .want = .nodata },
    .{ .qname = "y.lab", .qtype = "A", .tnum = 1, .want = .nodata },
    .{ .qname = "wild.lab", .qtype = "A", .tnum = 1, .want = .nodata },
    // Wildcard: an answer, and the wildcard's own NODATA.
    .{ .qname = "foo.wild.lab", .qtype = "A", .tnum = 1, .want = .wildcard },
    .{ .qname = "a.b.wild.lab", .qtype = "A", .tnum = 1, .want = .wildcard },
    .{ .qname = "foo.wild.lab", .qtype = "MX", .tnum = 15, .want = .nodata },
    // NXDOMAIN in each gap: before the first name after the apex, between names, after the last (wrap to the apex).
    .{ .qname = "aaa.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    .{ .qname = "dzz.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    .{ .qname = "nope.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    .{ .qname = "zzz.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    // NXDOMAIN below a leaf, below an empty non-terminal (closest encloser y.lab), next to the wildcard owner.
    .{ .qname = "a.www.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    .{ .qname = "q.y.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    .{ .qname = "z.y.lab", .qtype = "A", .tnum = 1, .want = .incomplete },
    .{ .qname = "a.x.y.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    .{ .qname = "other.lab", .qtype = "A", .tnum = 1, .want = .nxdomain },
    // The unsigned delegation: its DS query is a (secure) NODATA that proves the child insecure.
    .{ .qname = "del.lab", .qtype = "DS", .tnum = 43, .want = .ds_insecure },
    // A DS query at a name that is no delegation is a plain NODATA.
    .{ .qname = "www.lab", .qtype = "DS", .tnum = 43, .want = .nodata },
};

const type_numbers = [_]struct { name: []const u8, n: u16 }{
    .{ .name = "A", .n = 1 },
    .{ .name = "NS", .n = 2 },
    .{ .name = "CNAME", .n = 5 },
    .{ .name = "SOA", .n = 6 },
    .{ .name = "MX", .n = 15 },
    .{ .name = "TXT", .n = 16 },
    .{ .name = "AAAA", .n = 28 },
    .{ .name = "DS", .n = 43 },
    .{ .name = "RRSIG", .n = 46 },
    .{ .name = "NSEC", .n = 47 },
    .{ .name = "DNSKEY", .n = 48 },
};

fn typeNumber(name: []const u8) !u16 {
    for (type_numbers) |t| if (std.mem.eql(u8, t.name, name)) return t.n;
    return error.UnknownType;
}

const Kind = enum { positive, nxdomain, nodata, bogus, other };

fn kindOfUnbound(out: []const u8) Kind {
    if (std.mem.find(u8, out, "BOGUS") != null) return .bogus;
    if (std.mem.find(u8, out, "(secure)") == null) return .other;
    if (std.mem.find(u8, out, "NXDOMAIN") != null) return .nxdomain;
    if (std.mem.find(u8, out, " has no ") != null) return .nodata;
    if (std.mem.find(u8, out, " has address ") != null or std.mem.find(u8, out, "mail is handled by") != null) return .positive;
    return .other;
}

fn nameWire(arena: std.mem.Allocator, name: []const u8) ![]u8 {
    var buf: [dnssec.wire.max_canonical_wire_len]u8 = undefined;
    return arena.dupe(u8, try dnssec.wire.encodeCanonicalName(name, &buf));
}

/// The NSEC RDATA: next name and the Type Bit Map (types below 256, one window).
fn nsecRdata(arena: std.mem.Allocator, next: []const u8, types: []const u16) ![]u8 {
    var bits: [32]u8 = @splat(0);
    var top: usize = 0;
    for (types) |t| {
        bits[t / 8] |= @as(u8, 0x80) >> @intCast(t % 8);
        top = @max(top, t / 8 + 1);
    }
    const bm = try arena.alloc(u8, 2 + top);
    bm[0] = 0;
    bm[1] = @intCast(top);
    @memcpy(bm[2..], bits[0..top]);
    return std.mem.concat(arena, u8, &.{ try nameWire(arena, next), bm });
}

const Parsed = struct { owner: []const u8, next: []const u8, types: []const u16 };

/// The NSEC lines of `ldns-signzone` output (`owner ttl IN NSEC next TYPE...`).
fn parseNsecLines(arena: std.mem.Allocator, text: []const u8) ![]Parsed {
    var out: std.ArrayList(Parsed) = .empty;
    var lines = std.mem.splitScalar(u8, text, '\n');
    while (lines.next()) |line| {
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const owner = it.next() orelse continue;
        _ = it.next() orelse continue; // ttl
        _ = it.next() orelse continue; // IN
        const ty = it.next() orelse continue;
        if (!std.mem.eql(u8, ty, "NSEC")) continue;
        const next = it.next() orelse return error.BadNsecLine;
        var types: std.ArrayList(u16) = .empty;
        while (it.next()) |t| try types.append(arena, try typeNumber(t));
        try out.append(arena, .{
            .owner = try arena.dupe(u8, std.mem.trimEnd(u8, owner, ".")),
            .next = try arena.dupe(u8, std.mem.trimEnd(u8, next, ".")),
            .types = types.items,
        });
    }
    return out.items;
}

/// The NSEC RRs of the last response libunbound took from its auth-zone for `qname` / `qtype` (the one it validated),
/// from the `-d` log. Responses to other questions (qname minimisation, the DNSKEY and trust-anchor probes) are skipped.
fn responseNsecs(arena: std.mem.Allocator, log: []const u8, qname: []const u8, qtype: []const u8) ![]Parsed {
    const marker = "msg from auth zone";
    const question = try arena.print("QUESTION SECTION:\n{s}.\tIN\t{s}\n", .{ qname, qtype });
    var from: usize = 0;
    var best: ?[]const u8 = null;
    while (std.mem.find(u8, log[from..], marker)) |i| {
        const at = from + i;
        // The message ends at the next log line (they start with `[`).
        const end = if (std.mem.find(u8, log[at..], "\n[")) |j| at + j else log.len;
        const block = log[at..end];
        if (std.ascii.findIgnoreCase(block, question) != null) best = block;
        from = end;
    }
    const parsed = try parseNsecLines(arena, best orelse return &.{});
    // Unbound's auth-zone writes a wildcard-covering NSEC with its owner expanded to the query name, although the owner
    // of an NSEC is not subject to wildcard expansion (RFC 4035 §3.1.3.3). The RRSIG's Labels field tells the true owner
    // (RFC 4034 §3.1.3): more labels in the owner than in Labels means `*.` followed by the last Labels labels.
    var lines = std.mem.splitScalar(u8, best.?, '\n');
    while (lines.next()) |line| {
        var it = std.mem.tokenizeAny(u8, line, " \t");
        const owner = it.next() orelse continue;
        _ = it.next() orelse continue;
        _ = it.next() orelse continue;
        if (!std.mem.eql(u8, it.next() orelse continue, "RRSIG")) continue;
        if (!std.mem.eql(u8, it.next() orelse continue, "NSEC")) continue;
        _ = it.next() orelse continue; // algorithm
        const labels = try std.fmt.parseInt(usize, it.next() orelse continue, 10);
        const owner_text = std.mem.trimEnd(u8, owner, ".");
        if (std.mem.count(u8, owner_text, ".") + 1 <= labels) continue;
        var tail = owner_text;
        var drop = std.mem.count(u8, owner_text, ".") + 1 - labels;
        while (drop > 0) : (drop -= 1) tail = tail[(std.mem.findScalar(u8, tail, '.') orelse break) + 1 ..];
        for (parsed) |*p| {
            if (std.ascii.eqlIgnoreCase(p.owner, owner_text)) p.owner = try arena.print("*.{s}", .{tail});
        }
    }
    return parsed;
}

/// Returns the number of disagreements; prints and returns 0 when a tool is not installed.
pub fn run(arena: std.mem.Allocator, io: std.Io) !usize {
    const cwd = std.Io.Dir.cwd();
    for ([_][]const []const u8{ &.{ "unbound-host", "-h" }, &.{ "unshare", "--help" }, &.{ "ldns-keygen", "-h" }, &.{ "ldns-signzone", "-h" } }) |probe| {
        _ = std.process.run(arena, io, .{ .argv = probe }) catch {
            std.debug.print("interop-dnssec: {s} not found, NSEC denial against ldns/unbound skipped\n", .{probe[0]});
            return 0;
        };
    }
    try cwd.createDirPath(io, work_dir);
    try cwd.writeFile(io, .{ .sub_path = work_dir ++ "/lab.zone", .data = zone_text });
    const keygen = try std.process.run(arena, io, .{ .argv = &.{ "ldns-keygen", "-a", "ECDSAP256SHA256", "-b", "256", "lab." }, .cwd = .{ .path = work_dir } });
    if (keygen.term != .exited or keygen.term.exited != 0) return error.KeygenFailed;
    const key = std.mem.trim(u8, keygen.stdout, " \r\n");
    const sign = try std.process.run(arena, io, .{ .argv = &.{ "ldns-signzone", "-o", "lab.", "-f", "lab.signed", "lab.zone", key }, .cwd = .{ .path = work_dir } });
    if (sign.term != .exited or sign.term.exited != 0) return error.SignFailed;
    const signed = try std.Io.Dir.cwd().readFileAlloc(io, work_dir ++ "/lab.signed", arena, .limited(1 << 20));
    const key_text = try std.Io.Dir.cwd().readFileAlloc(io, try arena.print("{s}/{s}.key", .{ work_dir, key }), arena, .limited(1 << 16));
    // The anchor: the DNSKEY line without its ldns comment.
    const anchor = std.mem.trim(u8, key_text[0 .. std.mem.findScalar(u8, key_text, ';') orelse key_text.len], " \t\r\n");

    const parsed = try parseNsecLines(arena, signed);
    var records: std.ArrayList(nsec.NsecRecord) = .empty;
    for (parsed) |p| {
        try records.append(arena, .{ .owner = p.owner, .rdata = try dnssec.rdata.parseNsec(arena, try nsecRdata(arena, p.next, p.types)) });
    }
    if (records.items.len == 0) return error.NoNsec;

    const conf = "server:\n  verbosity: 0\nauth-zone:\n  name: \"lab.\"\n  zonefile: \"" ++ work_dir ++ "/lab.signed\"\n  for-upstream: yes\n  for-downstream: no\n  fallback-enabled: no\n";
    try cwd.writeFile(io, .{ .sub_path = work_dir ++ "/unbound.conf", .data = conf });

    var frozen: std.ArrayList(u8) = .empty;
    // The whole NSEC chain first (`C` lines), then one `Q` block per query.
    for (parsed) |p| {
        try frozen.print(arena, "C {s} {s} ", .{ p.owner, p.next });
        for (p.types, 0..) |t, i| try frozen.print(arena, "{s}{d}", .{ if (i == 0) "" else ",", t });
        try frozen.append(arena, '\n');
    }

    var failures: usize = 0;
    var counts: [6]usize = @splat(0);
    for (queries) |q| {
        const res = try std.process.run(arena, io, .{ .argv = &.{ "unshare", "-rn", "unbound-host", "-C", work_dir ++ "/unbound.conf", "-y", anchor, "-v", "-d", "-d", "-d", "-d", "-t", q.qtype, q.qname } });
        const theirs = kindOfUnbound(res.stdout);
        const resp = try responseNsecs(arena, res.stderr, q.qname, q.qtype);
        var resp_records: std.ArrayList(nsec.NsecRecord) = .empty;
        for (resp) |p| try resp_records.append(arena, .{ .owner = p.owner, .rdata = try dnssec.rdata.parseNsec(arena, try nsecRdata(arena, p.next, p.types)) });
        const verdict = nsec.proveDenial(q.qname, q.tnum, .{ .records = resp_records.items });
        const whole = nsec.proveDenial(q.qname, q.tnum, .{ .records = records.items });

        const want_unbound: Kind = switch (q.want) {
            .exact, .wildcard => .positive,
            .nodata, .ds_insecure => .nodata,
            .nxdomain => .nxdomain,
            .incomplete => .bogus,
        };
        const want_ours: nsec.DenialResult = switch (q.want) {
            .exact, .incomplete => .bogus,
            .wildcard => .wildcard_answer,
            .nodata => .no_data,
            .nxdomain => .name_error,
            .ds_insecure => .insecure,
        };
        // On the whole chain every denial is complete: the incomplete response is a proper NXDOMAIN there.
        const want_whole: nsec.DenialResult = if (q.want == .incomplete) .name_error else want_ours;
        counts[@backingInt(q.want)] += 1;
        const ok = theirs == want_unbound and verdict == want_ours and whole == want_whole;
        std.debug.print("interop-dnssec: nsec denial {s} {s}: unbound {s}, proveDenial {s} ({d} NSEC in the response; whole chain {s}), expected {s} -> {s}\n", .{ q.qname, q.qtype, @tagName(theirs), @tagName(verdict), resp.len, @tagName(whole), @tagName(q.want), if (ok) "ok" else "DISAGREE" });
        if (!ok) {
            failures += 1;
            std.debug.print("{s}{s}\n", .{ res.stdout, res.stderr });
        }
        try frozen.print(arena, "Q {s} {d} {s} {s}\n", .{ q.qname, q.tnum, @tagName(q.want), @tagName(theirs) });
        for (resp) |p| {
            try frozen.print(arena, "N {s} {s} ", .{ p.owner, p.next });
            for (p.types, 0..) |t, i| try frozen.print(arena, "{s}{d}", .{ if (i == 0) "" else ",", t });
            try frozen.append(arena, '\n');
        }
    }
    try cwd.writeFile(io, .{ .sub_path = work_dir ++ "/frozen.txt", .data = frozen.items });
    std.debug.print("interop-dnssec: nsec denial: {d} queries, {d} disagreements (exact {d}, wildcard {d}, nodata {d}, nxdomain {d}, ds_insecure {d}, incomplete {d})\n", .{ queries.len, failures, counts[0], counts[1], counts[2], counts[3], counts[4], counts[5] });
    return failures;
}
