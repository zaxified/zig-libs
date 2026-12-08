// SPDX-License-Identifier: MIT

//! LIVE differential oracle for `ldap`: OpenLDAP 2.6.10 as Debian packages it
//! (`slapd`, the server, and `ldapsearch` over libldap, the client library
//! libpq's LDAP lookup calls), inside a container built from
//! `tools/slapd.Containerfile`. A PROGRAM, not a test:
//!
//!     zig build interop-ldap                 # re-take, fail if the committed transcripts differ
//!     zig build interop-ldap -- --capture    # ...and rewrite them
//!     zig build interop-ldap -- --cases N --seed S   # more generated filters (live checks only)
//!
//! Three parts, each a comparison with the foreign implementation:
//!
//!   requests  The same search (filter, scope, size limit, typesOnly,
//!             attributes) and the same binds and unbind are made by
//!             `ldapsearch` and by this module (derefAliases too). `ldapsearch` talks to a
//!             recording server here (`Recorder`), which answers every bind
//!             and search with success; its request and ours, both brought to
//!             minimal-length BER by `normalize` (written here, not the
//!             module's reader), must be equal. A filter libldap refuses (no
//!             SearchRequest arrives) must be refused by `ldap.filterSize`
//!             too, and the other way round -- except the classes in
//!             `Divergence`, which are counted and printed, not failed.
//!   results   Every search both accept is run against `slapd` by
//!             `ldapsearch` (its LDIF read back by `Ldif`) and by this
//!             module's `Client`: the entries (DN, attribute types and values
//!             in the server's order), the continuation references, the
//!             result code, matchedDN, diagnostic and the referral URLs of a
//!             referral result must be equal. Binds:
//!             anonymous, good password, wrong password, unknown DN, a
//!             malformed DN -- the same result code from both.
//!   session   One scripted session of this module's client against `slapd`;
//!             every byte the server sent is the transcript
//!             `src/testdata/slapd_session.bin` that `src/slapd_replay_test.zig`
//!             replays with no server. Beside it `src/testdata/libldap_requests.txt`
//!             holds libldap's request bytes for the fixed filter cases, which
//!             the same test compares with this module's encoder.
//!
//! The directory (`seed.ldif`) and the filter cases are generated here from
//! fixed seeds; `--cases` adds generated filters to the live checks only.
//!
//! ## What it needs
//!
//!   - `podman` (rootless), and the image, built once (Debian's signed
//!     packages from the snapshot of the pinned base image; nothing is
//!     compiled) -- this program builds it when it is missing:
//!
//!         podman build -t localhost/zig-libs-ldap-slapd:13.7-20261027-sasl \
//!             -f modules/ldap/tools/slapd.Containerfile modules/ldap/tools
//!
//!   The container runs with `--network host` on 127.0.0.1 ports chosen here;
//!   OpenLDAP is a black box (OpenLDAP Public License), nothing of it is
//!   distributed with the module, and nothing it printed is copied except
//!   the transcripts, which are protocol bytes and request encodings.

const std = @import("std");
const ldap = @import("ldap");

const Alloc = std.mem.Allocator;
const net = std.Io.net;

const image = "localhost/zig-libs-ldap-slapd:13.7-20261027-sasl";
const containerfile = "modules/ldap/tools/slapd.Containerfile";
const containerdir = "modules/ldap/tools";
/// `slapd -VV` must say this: an image from another snapshot is refused.
const slapd_version = "slapd 2.6.10+dfsg-1";
const work_dir = ".zig-cache/ldap-interop";
const session_path = "modules/ldap/src/testdata/slapd_session.bin";
const requests_path = "modules/ldap/src/testdata/libldap_requests.txt";
const peer_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } };

const suffix = "dc=example,dc=org";
const people = "ou=people," ++ suffix;
const aliases = "ou=aliases," ++ suffix;
const admin_dn = "cn=admin," ++ suffix;
const admin_pw = "secret";
/// The server's own size limit (`sizelimit` in slapd.conf), below the number
/// of people, so a subtree search without a client limit ends in
/// sizeLimitExceeded from the server.
const server_size_limit = 40;
const n_people = 48;

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    var capture = false;
    var extra_cases: usize = 300;
    var seed: u64 = 1;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) {
            capture = true;
        } else if (std.mem.eql(u8, a, "--cases")) {
            extra_cases = std.fmt.parseInt(usize, args.next() orelse return usage(), 10) catch return usage();
        } else if (std.mem.eql(u8, a, "--seed")) {
            seed = std.fmt.parseInt(u64, args.next() orelse return usage(), 10) catch return usage();
        } else return usage();
    }

    std.debug.print("interop-ldap: step preflight\n", .{});
    const pv = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-ldap: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(pv);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-ldap: building {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "build", "-q", "-t", image, "-f", containerfile, containerdir }));
    }
    {
        const v = try run(gpa, io, env, &.{ "podman", "run", "--rm", "--network", "none", image, "sh", "-c", "slapd -VV 2>&1; ldapsearch -VV 2>&1" });
        defer gpa.free(v);
        if (std.mem.find(u8, v, slapd_version) == null or std.mem.find(u8, v, "ldapsearch 2.6.10+dfsg-1") == null) {
            std.debug.print("interop-ldap: the image is not OpenLDAP {s}:\n{s}\n", .{ slapd_version, v });
            return 1;
        }
    }

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    // ── cases ─────────────────────────────────────────────────────────────
    var cases: std.ArrayList(Case) = .empty;
    try fixedCases(a, &cases);
    const n_fixed = cases.items.len;
    {
        var prng = std.Random.DefaultPrng.init(seed);
        for (0..extra_cases) |_| try cases.append(a, try genCase(a, prng.random()));
    }
    // ldapsearch takes its first operand as the filter only if it starts with
    // `(` or holds a `=` (else it is the first attribute): such a case never
    // reaches libldap and is left out, counted.
    var n_cli: usize = 0;
    {
        var k: usize = 0;
        for (cases.items) |c| {
            if (c.filter.len > 0 and (c.filter[0] == '(' or std.mem.findScalar(u8, c.filter, '=') != null)) {
                cases.items[k] = c;
                k += 1;
            } else n_cli += 1;
        }
        cases.items.len = k;
    }
    std.debug.print("interop-ldap: {d} cases ({d} fixed, {d} generated, seed {d})\n", .{ cases.items.len, n_fixed, cases.items.len - n_fixed, seed });

    // ── files for the container ─────────────────────────────────────────────
    try std.Io.Dir.cwd().createDirPath(io, work_dir);
    const slapd_port = try freePort(io);
    var rec = try Recorder.start(io);
    defer rec.stop(io);
    try writeFile(io, work_dir ++ "/slapd.conf", try slapdConf(a));
    try writeFile(io, work_dir ++ "/seed.ldif", try seedLdif(a));
    try writeFile(io, work_dir ++ "/sasl-slapd.conf", sasl_conf);
    try writeFile(io, work_dir ++ "/requests.sh", try searchScript(a, cases.items, rec.port(), false));
    try writeFile(io, work_dir ++ "/results.sh", try searchScript(a, cases.items, slapd_port, true));
    try writeFile(io, work_dir ++ "/binds.sh", try bindScript(a, slapd_port, rec.port()));
    const work_abs = try std.Io.Dir.cwd().realPathFileAlloc(io, work_dir, a);
    const mount = try std.fmt.allocPrint(a, "{s}:/cfg:ro", .{work_abs});

    std.debug.print("interop-ldap: step slapd on 127.0.0.1:{d}\n", .{slapd_port});
    const start = try std.fmt.allocPrint(a, "mkdir -p /tmp/db /etc/sasl2 /etc/ldap/sasl2 && cp /cfg/sasl-slapd.conf /etc/sasl2/slapd.conf && cp /cfg/sasl-slapd.conf /etc/ldap/sasl2/slapd.conf && slapadd -q -f /cfg/slapd.conf -l /cfg/seed.ldif && exec slapd -f /cfg/slapd.conf -h ldap://127.0.0.1:{d}/ -d 0", .{slapd_port});
    const raw_id = try run(a, io, env, &.{ "podman", "run", "-d", "--rm", "--network", "host", "--security-opt", "label=disable", "-v", mount, image, "sh", "-c", start });
    const id = std.mem.trim(u8, raw_id, " \n");
    defer kill(gpa, io, env, id);
    try waitReady(io, slapd_port);

    var failures: usize = 0;
    var div: [std.enums.values(Divergence).len]usize = @splat(0);

    // ── requests: libldap through the recorder ─────────────────────────────
    std.debug.print("interop-ldap: step requests (ldapsearch -> recorder)\n", .{});
    rec.reset();
    gpa.free(try run(gpa, io, env, &.{ "podman", "exec", id, "sh", "/cfg/requests.sh" }));
    const theirs = rec.sessions.items;
    if (theirs.len != cases.items.len) {
        std.debug.print("interop-ldap: {d} ldapsearch connections recorded for {d} cases\n", .{ theirs.len, cases.items.len });
        return 1;
    }
    var table: std.Io.Writer.Allocating = .init(a);
    for (cases.items, theirs, 0..) |c, s, i| {
        const ours_ok = if (ldap.filterSize(c.filter)) |_| true else |_| false;
        const their_req = s.search;
        if (i < n_fixed) try tableLine(&table.writer, c, their_req);
        if (their_req == null and !ours_ok) continue;
        if (their_req == null or !ours_ok) {
            if (classify(c.filter, ours_ok)) |d| {
                div[@backingInt(d)] += 1;
                c.verdict.* = .diverged;
                continue;
            }
            std.debug.print("REQUEST #{d} filter {f}: libldap {s}, ours {s}\n", .{ i, std.zig.fmtString(c.filter), if (their_req == null) "refuses" else "accepts", if (ours_ok) "accepts" else "refuses" });
            failures += 1;
            c.verdict.* = .diverged;
            continue;
        }
        var ow: std.Io.Writer.Allocating = .init(a);
        try ldap.wire.writeSearchRequest(&ow.writer, s.search_id, c.request());
        if (!try sameBer(a, ow.written(), their_req.?)) {
            std.debug.print("REQUEST #{d} filter {f}:\n  libldap {x}\n  ours    {x}\n", .{ i, std.zig.fmtString(c.filter), their_req.?, ow.written() });
            failures += 1;
        }
        if (!try sameBer(a, s.bind, try bindBytes(a, 1, "", ""))) {
            std.debug.print("REQUEST #{d}: anonymous bind differs: libldap {x}\n", .{ i, s.bind });
            failures += 1;
        }
        if (s.unbind) |u| if (!try sameBer(a, u, try unbindBytes(a, s.search_id + 1))) {
            std.debug.print("REQUEST #{d}: unbind differs: libldap {x}\n", .{ i, u });
            failures += 1;
        };
        c.verdict.* = .both_accept;
    }

    // ── results: the same searches against slapd ────────────────────────────
    std.debug.print("interop-ldap: step results (ldapsearch vs Client against slapd)\n", .{});
    const ldif_all = try run(a, io, env, &.{ "podman", "exec", id, "sh", "/cfg/results.sh" });
    var ldif_parts = std.mem.splitSequence(u8, ldif_all, "\n=== case\n");
    _ = ldif_parts.next(); // before the first marker
    var compared: usize = 0;
    for (cases.items, 0..) |c, i| {
        const part = ldif_parts.next() orelse {
            std.debug.print("interop-ldap: ldapsearch output ends before case {d}\n", .{i});
            return 1;
        };
        if (c.verdict.* != .both_accept) continue;
        const want = Ldif.parse(a, part) catch |e| {
            std.debug.print("RESULT #{d}: ldapsearch output unreadable ({s}):\n{s}\n", .{ i, @errorName(e), part });
            failures += 1;
            continue;
        };
        var conn = try Conn.open(io, slapd_port);
        defer conn.close(io);
        var cl = ldap.Client.init(&conn.reader.interface, &conn.writer.interface);
        const b = try cl.bindSimple(gpa, "", "");
        if (b.code != .success) return error.AnonymousBindRefused;
        var got = try cl.search(gpa, c.request());
        defer got.deinit();
        if (!sameResult(i, c, got, want)) failures += 1;
        compared += 1;
    }

    // ── binds ───────────────────────────────────────────────────────────────
    std.debug.print("interop-ldap: step binds\n", .{});
    rec.reset();
    const bind_out = try run(a, io, env, &.{ "podman", "exec", id, "sh", "/cfg/binds.sh" });
    var bind_lines = std.mem.tokenizeScalar(u8, bind_out, '\n');
    for (bind_cases, 0..) |bc, i| {
        const line = bind_lines.next() orelse return error.BindOutputShort;
        const their_code = try std.fmt.parseInt(u32, std.mem.trim(u8, line, " "), 10);
        var conn = try Conn.open(io, slapd_port);
        defer conn.close(io);
        var cl = ldap.Client.init(&conn.reader.interface, &conn.writer.interface);
        const r = try cl.bindSimple(gpa, bc.dn, bc.pw);
        // ldapsearch's exit status is the bind's result code (0 = the search
        // after it ran too).
        if (@backingInt(r.code) != their_code) {
            std.debug.print("BIND {s}: libldap {d}, ours {d} ({s})\n", .{ bc.label, their_code, @backingInt(r.code), r.code.name() });
            failures += 1;
        }
        // The bind request bytes, from the recorder run of the same script.
        if (i < rec.sessions.items.len) {
            const s = rec.sessions.items[i];
            if (!try sameBer(a, s.bind, try bindBytes(a, 1, bc.dn, bc.pw))) {
                std.debug.print("BIND {s}: request differs: libldap {x}\n", .{ bc.label, s.bind });
                failures += 1;
            }
        } else {
            std.debug.print("BIND {s}: no request recorded\n", .{bc.label});
            failures += 1;
        }
    }

    // ── session transcript ──────────────────────────────────────────────────
    std.debug.print("interop-ldap: step session\n", .{});
    const transcript = try scriptedSession(a, io, slapd_port);
    failures += try settle(gpa, io, capture, session_path, transcript);
    failures += try settle(gpa, io, capture, requests_path, table.written());

    // ── paging, writes, extended operations, StartTLS, SASL ─────────────────
    std.debug.print("interop-ldap: step ext (controls, writes, extended, StartTLS, SASL)\n", .{});
    var ck: Chk = .{};
    try extChecks(gpa, a, io, env, id, slapd_port, &ck);
    failures += ck.failures;

    std.debug.print("interop-ldap: {d} ext checks against slapd/libldap tools\n", .{ck.n});
    std.debug.print("interop-ldap: {d} cases ({d} more not a filter to ldapsearch's command line), {d} result comparisons, {d} binds; divergences (documented):", .{ cases.items.len, n_cli, compared, bind_cases.len });
    for (std.enums.values(Divergence), 0..) |d, k| std.debug.print(" x_{s}={d}", .{ @tagName(d), div[k] });
    std.debug.print("\ninterop-ldap: {s} ({d} failure(s))\n", .{ if (failures == 0) "OK" else "FAILED", failures });
    return if (failures == 0) 0 else 1;
}

fn usage() u8 {
    std.debug.print("interop-ldap: arguments: [--capture] [--cases N] [--seed S]\n", .{});
    return 2;
}

// ── cases ────────────────────────────────────────────────────────────────────

const Verdict = enum { pending, both_accept, diverged };

const Case = struct {
    filter: []const u8,
    scope: ldap.Scope = .whole_subtree,
    base: []const u8 = suffix,
    size_limit: u31 = 0,
    types_only: bool = false,
    deref: ldap.DerefAliases = .never,
    attrs: []const []const u8 = &.{},
    verdict: *Verdict,

    fn request(c: Case) ldap.SearchRequest {
        return .{ .base = c.base, .scope = c.scope, .filter = c.filter, .attributes = c.attrs, .size_limit = c.size_limit, .types_only = c.types_only, .deref_aliases = c.deref };
    }
};

fn mk(a: Alloc, c: Case) !Case {
    var x = c;
    x.verdict = try a.create(Verdict);
    x.verdict.* = .pending;
    return x;
}

/// The cases whose libldap encodings are committed (`libldap_requests.txt`):
/// every filter type, escapes, the scopes, limits and attribute selections,
/// the error results (noSuchObject, referral) and the reference.
fn fixedCases(a: Alloc, out: *std.ArrayList(Case)) !void {
    const u: *Verdict = undefined;
    const filters = [_][]const u8{
        "(objectClass=*)",
        "(uid=alice)",
        "(uid=user07)",
        "(cn=User 0*)",
        "(cn=*7)",
        "(cn=U*er*0*)",
        "(mail=*@example.org)",
        "(employeeNumber>=1030)",
        "(employeeNumber<=1005)",
        "(sn~=Novak)",
        "(&(objectClass=inetOrgPerson)(uid=user1*))",
        "(|(uid=alice)(uid=bob)(uid=nobody))",
        "(!(uid=user*))",
        "(&(|(uid=user01)(uid=user02))(!(cn=*2)))",
        "(description=\\28a\\2ab\\29\\5c)",
        "(description=*\\2a*)",
        "(description=\\c5\\be*)",
        "(description=\xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd k\xc5\xaf\xc5\x88)",
        "(cn:caseExactMatch:=User 03)",
        "(cn:2.5.13.2:=user 03)",
        "(:dn:2.5.13.5:=people)",
        "(ou:dn:=people)",
        "(cn;lang-en=*)",
        "(2.5.4.3=Alice Novak)",
        "(CN=alice novak)",
        "(uid=\\75ser01)",
        "(uid=\\55SER01)",
        "(member=uid=alice,ou=people,dc=example,dc=org)",
        "(objectClass=referral)",
        // refused, by both or by one (the Divergence classes)
        "uid=alice",
        "(uid=alice",
        "(uid=al(ice)",
        "(uid=al\\zice)",
        "(uid=al\\4)",
        "()",
        "(&)",
        "(|)",
        "( uid=alice)",
        "(uid=alice) ",
        "(&(uid=alice) (cn=x))",
        "(cn=a**b)",
        "(cn>=a*)",
        "(:=x)",
        "(=x)",
    };
    for (filters) |f| try out.append(a, try mk(a, .{ .filter = f, .verdict = u }));
    const more = [_]Case{
        .{ .filter = "(objectClass=*)", .scope = .base_object, .verdict = u },
        .{ .filter = "(objectClass=*)", .scope = .single_level, .verdict = u },
        .{ .filter = "(objectClass=*)", .scope = .single_level, .base = people, .size_limit = 5, .verdict = u },
        .{ .filter = "(uid=user1*)", .base = people, .types_only = true, .verdict = u },
        .{ .filter = "(uid=user2*)", .base = people, .attrs = &.{ "cn", "mail" }, .verdict = u },
        .{ .filter = "(uid=user3*)", .base = people, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(uid=alice)", .base = people, .attrs = &.{ "*", "jpegPhoto" }, .verdict = u },
        .{ .filter = "(uid=alice)", .base = people, .attrs = &.{"nonexistentAttr"}, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "ou=nowhere,ou=people," ++ suffix, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "ou=deeper,ou=remote," ++ suffix, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "not a dn", .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "", .scope = .base_object, .attrs = &.{ "namingContexts", "supportedLDAPVersion" }, .verdict = u },
        // derefAliases: an alias below the base, an alias as the base, a
        // subtree alias, a dangling one (`aliases` holds the aliases)
        .{ .filter = "(objectClass=*)", .base = aliases, .scope = .single_level, .deref = .never, .attrs = &.{ "cn", "uid" }, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = aliases, .scope = .single_level, .deref = .in_searching, .attrs = &.{ "cn", "uid" }, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = aliases, .scope = .single_level, .deref = .finding_base_obj, .attrs = &.{ "cn", "uid" }, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = aliases, .scope = .single_level, .deref = .always, .attrs = &.{ "cn", "uid" }, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "cn=a-people," ++ aliases, .scope = .base_object, .deref = .never, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "cn=a-people," ++ aliases, .scope = .base_object, .deref = .in_searching, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "cn=a-people," ++ aliases, .scope = .base_object, .deref = .finding_base_obj, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "cn=a-people," ++ aliases, .scope = .base_object, .deref = .always, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(uid=alice)", .base = "cn=a-people," ++ aliases, .scope = .single_level, .deref = .finding_base_obj, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(uid=alice)", .base = "cn=a-people," ++ aliases, .scope = .single_level, .deref = .never, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "cn=a-broken," ++ aliases, .scope = .base_object, .deref = .always, .verdict = u },
        .{ .filter = "(objectClass=*)", .base = "cn=a-broken," ++ aliases, .scope = .base_object, .deref = .never, .attrs = &.{"1.1"}, .verdict = u },
        .{ .filter = "(uid=alice)", .base = suffix, .scope = .whole_subtree, .deref = .always, .attrs = &.{"1.1"}, .verdict = u },
    };
    for (more) |c| try out.append(a, try mk(a, c));
}

const attr_pool = [_][]const u8{ "uid", "cn", "sn", "mail", "description", "objectClass", "ou", "telephoneNumber", "employeeNumber", "CN", "2.5.4.4", "cn;lang-en", "member" };
const value_pool = [_][]const u8{ "alice", "bob", "user01", "user1", "User 0", "Novak", "example.org", "inetOrgPerson", "people", "1020", "+420", "\xc5\xbelu", "(a*b)\\", "uid=alice,ou=people,dc=example,dc=org", "x", "" };
const rule_pool = [_][]const u8{ "caseExactMatch", "caseIgnoreMatch", "2.5.13.2", "2.5.13.5", "caseIgnoreSubstringsMatch", "integerMatch" };

fn genCase(a: Alloc, r: std.Random) !Case {
    var w: std.Io.Writer.Allocating = .init(a);
    try genFilter(&w.writer, r, 0);
    var f: []const u8 = w.written();
    if (r.uintLessThan(u8, 10) == 0) f = try damage(a, r, f);
    var c = try mk(a, .{ .filter = f, .verdict = undefined });
    c.scope = r.enumValue(ldap.Scope);
    if (r.boolean()) c.base = people;
    if (r.uintLessThan(u8, 4) == 0) c.size_limit = r.uintLessThan(u31, 8);
    c.types_only = r.uintLessThan(u8, 8) == 0;
    if (r.uintLessThan(u8, 4) == 0) c.deref = r.enumValue(ldap.DerefAliases);
    if (r.uintLessThan(u8, 3) == 0) {
        const n = 1 + r.uintLessThan(usize, 3);
        const at = try a.alloc([]const u8, n);
        for (at) |*x| x.* = attr_pool[r.uintLessThan(usize, attr_pool.len)];
        c.attrs = at;
    }
    return c;
}

fn genFilter(w: *std.Io.Writer, r: std.Random, depth: usize) !void {
    const k = if (depth < 3) r.uintLessThan(u8, 10) else 3 + r.uintLessThan(u8, 7);
    try w.writeByte('(');
    switch (k) {
        0, 1 => {
            try w.writeByte(if (k == 0) '&' else '|');
            for (0..1 + r.uintLessThan(usize, 3)) |_| try genFilter(w, r, depth + 1);
        },
        2 => {
            try w.writeByte('!');
            try genFilter(w, r, depth + 1);
        },
        3 => {
            try w.writeAll(attr_pool[r.uintLessThan(usize, attr_pool.len)]);
            try w.writeAll("=*");
        },
        4 => {
            try w.writeAll(attr_pool[r.uintLessThan(usize, attr_pool.len)]);
            try w.writeByte('=');
            const pieces = 1 + r.uintLessThan(usize, 3);
            if (r.boolean()) try w.writeByte('*');
            for (0..pieces) |i| {
                try genValue(w, r, true);
                if (i + 1 < pieces) try w.writeByte('*');
            }
            if (r.boolean()) try w.writeByte('*');
        },
        5 => {
            if (r.uintLessThan(u8, 3) != 0) try w.writeAll(attr_pool[r.uintLessThan(usize, attr_pool.len)]);
            if (r.boolean()) try w.writeAll(":dn");
            if (r.boolean()) {
                try w.writeByte(':');
                try w.writeAll(rule_pool[r.uintLessThan(usize, rule_pool.len)]);
            }
            try w.writeAll(":=");
            try genValue(w, r, false);
        },
        else => {
            try w.writeAll(attr_pool[r.uintLessThan(usize, attr_pool.len)]);
            try w.writeAll(switch (r.uintLessThan(u8, 4)) {
                0 => ">=",
                1 => "<=",
                2 => "~=",
                else => "=",
            });
            try genValue(w, r, false);
        },
    }
    try w.writeByte(')');
}

/// A value from the directory's own data (so searches match), or random
/// bytes; the bytes RFC 4515 forbids raw are escaped, others sometimes.
/// Never a raw NUL, CR or LF: the cases go to ldapsearch one per line.
fn genValue(w: *std.Io.Writer, r: std.Random, nonempty: bool) !void {
    var buf: [24]u8 = undefined;
    var v: []const u8 = value_pool[r.uintLessThan(usize, value_pool.len)];
    if (r.uintLessThan(u8, 4) == 0) {
        const n = r.uintLessThan(usize, buf.len);
        for (buf[0..n]) |*b| b.* = r.int(u8);
        v = buf[0..n];
    }
    if (nonempty and v.len == 0) v = "x";
    for (v) |b| {
        const must = b == 0 or b == '(' or b == ')' or b == '*' or b == '\\' or b == '\n' or b == '\r';
        if (must or r.uintLessThan(u8, 12) == 0) {
            const hex = if (r.boolean()) "0123456789abcdef" else "0123456789ABCDEF";
            try w.writeAll(&.{ '\\', hex[b >> 4], hex[b & 15] });
        } else try w.writeByte(b);
    }
}

fn damage(a: Alloc, r: std.Random, f: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    try out.appendSlice(a, f);
    const at = r.uintLessThan(usize, out.items.len + 1);
    switch (r.uintLessThan(u8, 3)) {
        0 => if (at < out.items.len) {
            _ = out.orderedRemove(at);
        },
        1 => try out.insert(a, at, "()*\\ =&|!:<>~"[r.uintLessThan(usize, 13)]),
        else => if (at < out.items.len) {
            out.items[at] = "()*\\ =&|!:"[r.uintLessThan(usize, 10)];
        },
    }
    // Still one line for ldapsearch.
    for (out.items) |*b| if (b.* == '\n' or b.* == '\r' or b.* == 0) {
        b.* = ' ';
    };
    return out.items;
}

/// Where libldap and this module knowingly disagree on a filter's
/// acceptance (SPEC.md § Anchoring); counted, not failed.
const Divergence = enum {
    /// RFC 4526 absolute true/false `(&)` / `(|)`: libldap encodes them,
    /// this module refuses them (SPEC: strict RFC 4515).
    absolute,
    /// Whitespace libldap skips around and between items; RFC 4515 has
    /// none, and this module refuses it.
    whitespace,
    /// An empty `any` piece (`a**b`): libldap refuses it, this module
    /// skips the empty piece (SPEC tolerance).
    empty_any,
    /// A filter without its outer parentheses (`uid=alice`): libldap adds
    /// them, RFC 4515 requires them and this module refuses.
    unparenthesized,
    /// LDAPv2's escapes (RFC 2254 / RFC 1960: `\*`, `\(`, `\)`, `\\`, a
    /// backslash before the character itself): libldap still reads them,
    /// RFC 4515 has only `\XX` and this module refuses them (as go-ldap does).
    v2_escape,
};

fn classify(f: []const u8, ours_ok: bool) ?Divergence {
    if (!ours_ok and (std.mem.find(u8, f, "(&)") != null or std.mem.find(u8, f, "(|)") != null)) return .absolute;
    if (!ours_ok and std.mem.findAny(u8, f, " \t") != null) {
        // Only when the filter with the whitespace outside values removed is
        // one we accept.
        if (stripItemSpace(f)) |s| if (ldap.filterSize(s.slice())) |_| return .whitespace else |_| {};
    }
    if (ours_ok and std.mem.find(u8, f, "**") != null) return .empty_any;
    if (!ours_ok and std.mem.findScalar(u8, f, '\\') != null and f.len * 3 <= 4096) {
        // Rewrite every `\c` for c in `()*\` as `\XX`; accepted then = v2.
        var buf: [4096]u8 = undefined;
        var n: usize = 0;
        var k: usize = 0;
        var any = false;
        while (k < f.len) : (k += 1) {
            if (f[k] == '\\' and k + 1 < f.len and std.mem.findScalar(u8, "()*\\", f[k + 1]) != null) {
                const hex = "0123456789abcdef";
                buf[n..][0..3].* = .{ '\\', hex[f[k + 1] >> 4], hex[f[k + 1] & 15] };
                n += 3;
                k += 1;
                any = true;
            } else if (f[k] == '\\' and k + 2 < f.len) {
                buf[n..][0..3].* = f[k..][0..3].*;
                n += 3;
                k += 2;
            } else {
                buf[n] = f[k];
                n += 1;
            }
        }
        if (any) if (ldap.filterSize(buf[0..n])) |_| return .v2_escape else |_| {};
    }
    if (!ours_ok and f.len > 0 and f[0] != '(' and f.len + 2 <= 4096) {
        var buf: [4096]u8 = undefined;
        buf[0] = '(';
        @memcpy(buf[1..][0..f.len], f);
        buf[f.len + 1] = ')';
        if (ldap.filterSize(buf[0 .. f.len + 2])) |_| return .unparenthesized else |_| {}
    }
    return null;
}

const Stripped = struct {
    buf: [4096]u8 = undefined,
    len: usize = 0,
    fn slice(s: *const Stripped) []const u8 {
        return s.buf[0..s.len];
    }
};

/// Removes spaces next to `(` and `)` and before an operator's item, the
/// places libldap tolerates them.
fn stripItemSpace(f: []const u8) ?Stripped {
    var s: Stripped = .{};
    if (f.len > s.buf.len) return null;
    for (f, 0..) |b, i| {
        if (b == ' ' or b == '\t') {
            const prev = if (s.len == 0) '(' else s.buf[s.len - 1];
            const next = if (i + 1 < f.len) f[i + 1] else ')';
            if (prev == '(' or prev == ')' or prev == '&' or prev == '|' or prev == '!' or next == '(' or next == ')') continue;
        }
        s.buf[s.len] = b;
        s.len += 1;
    }
    return s;
}

// ── binds ────────────────────────────────────────────────────────────────────

const BindCase = struct { label: []const u8, dn: []const u8, pw: []const u8 };
const bind_cases = [_]BindCase{
    .{ .label = "anonymous", .dn = "", .pw = "" },
    .{ .label = "alice", .dn = "uid=alice," ++ people, .pw = "wonderland" },
    .{ .label = "alice-wrong", .dn = "uid=alice," ++ people, .pw = "wonderlant" },
    .{ .label = "admin", .dn = admin_dn, .pw = admin_pw },
    .{ .label = "unknown-dn", .dn = "uid=nobody," ++ people, .pw = "x" },
    .{ .label = "bad-dn", .dn = "not a dn", .pw = "x" },
    .{ .label = "no-password-attr", .dn = "uid=user01," ++ people, .pw = "x" },
    .{ .label = "utf8-password", .dn = "uid=bob," ++ people, .pw = "p\xc5\x99\xc3\xadli\xc5\xa1" },
};

fn bindScript(a: Alloc, slapd_port: u16, rec_port: u16) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    // Against slapd: the exit status (the bind's result code).
    for (bind_cases) |bc| {
        try w.writer.print("ldapsearch -x -H ldap://127.0.0.1:{d} {s} -b '' -s base '(objectClass=*)' 1.1 >/dev/null 2>&1; echo $?\n", .{ slapd_port, try bindArgs(a, bc) });
    }
    // Against the recorder: the request bytes.
    for (bind_cases) |bc| {
        try w.writer.print("ldapsearch -x -H ldap://127.0.0.1:{d} {s} -b '' -s base '(objectClass=*)' 1.1 >/dev/null 2>&1\n", .{ rec_port, try bindArgs(a, bc) });
    }
    return w.written();
}

fn bindArgs(a: Alloc, bc: BindCase) ![]const u8 {
    if (bc.dn.len == 0) return "";
    return std.fmt.allocPrint(a, "-D {s} -w {s}", .{ try shq(a, bc.dn), try shq(a, bc.pw) });
}

fn shq(a: Alloc, s: []const u8) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try w.writer.writeByte('\'');
    for (s) |b| if (b == '\'') try w.writer.writeAll("'\\''") else try w.writer.writeByte(b);
    try w.writer.writeByte('\'');
    return w.written();
}

fn searchScript(a: Alloc, cases: []const Case, port: u16, results: bool) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    for (cases) |c| {
        if (results) try w.writer.writeAll("printf '\\n=== case\\n'\n");
        try w.writer.print("ldapsearch -x -H ldap://127.0.0.1:{d} -o ldif_wrap=no -b {s} -s {s}", .{ port, try shq(a, c.base), switch (c.scope) {
            .base_object => "base",
            .single_level => "one",
            .whole_subtree => "sub",
        } });
        if (c.size_limit != 0) try w.writer.print(" -z {d}", .{c.size_limit});
        if (c.types_only) try w.writer.writeAll(" -A");
        if (c.deref != .never) try w.writer.print(" -a {s}", .{switch (c.deref) {
            .never => unreachable,
            .in_searching => "search",
            .finding_base_obj => "find",
            .always => "always",
        }});
        try w.writer.print(" -- {s}", .{try shq(a, c.filter)});
        for (c.attrs) |at| try w.writer.print(" {s}", .{try shq(a, at)});
        try w.writer.writeAll(if (results) " 2>/dev/null\n" else " >/dev/null 2>&1\n");
    }
    // The exit status of the last ldapsearch must not fail the script.
    try w.writer.writeAll("true\n");
    return w.written();
}

// ── the recorder: what libldap sends ─────────────────────────────────────────

const Session = struct {
    bind: []const u8,
    search: ?[]const u8,
    search_id: i32,
    unbind: ?[]const u8,
};

/// Accepts ldapsearch's connections one after another; answers a bind with
/// success and a search with an empty SearchResultDone (success); records
/// the first bind, search and unbind of each connection. Its replies are
/// written here by hand (RFC 4511 §4.2.2, §4.5.2), not with the module.
const Recorder = struct {
    server: net.Server,
    task: ?std.Io.Future(void) = null,
    sessions: std.ArrayList(Session) = .empty,
    arena: std.heap.ArenaAllocator,

    fn start(io: std.Io) !*Recorder {
        const r = try std.heap.page_allocator.create(Recorder);
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        r.* = .{ .server = try addr.listen(io, .{ .reuse_address = true }), .arena = .init(std.heap.page_allocator) };
        r.task = try io.concurrent(serve, .{ r, io });
        return r;
    }
    fn stop(r: *Recorder, io: std.Io) void {
        if (r.task) |*t| t.cancel(io);
        r.server.deinit(io);
        r.arena.deinit();
        std.heap.page_allocator.destroy(r);
    }
    fn reset(r: *Recorder) void {
        r.sessions = .empty;
    }
    fn port(r: *const Recorder) u16 {
        return r.server.socket.address.getPort();
    }
    fn serve(r: *Recorder, io: std.Io) void {
        while (true) {
            const conn = r.server.accept(io) catch return;
            const s = r.session(io, conn) catch Session{ .bind = "", .search = null, .search_id = 0, .unbind = null };
            conn.close(io);
            r.sessions.append(r.arena.allocator(), s) catch return;
        }
    }
    fn session(r: *Recorder, io: std.Io, conn: net.Stream) !Session {
        const a = r.arena.allocator();
        var rb: [1 << 16]u8 = undefined;
        var wb: [1 << 12]u8 = undefined;
        var rd = conn.reader(io, &rb);
        var wr = conn.writer(io, &wb);
        var s: Session = .{ .bind = "", .search = null, .search_id = 0, .unbind = null };
        while (true) {
            const m = readMessage(a, &rd.interface) catch return s;
            const id_op = idAndOp(m) orelse return s;
            switch (id_op.op) {
                0x60 => {
                    if (s.bind.len == 0) s.bind = m;
                    try writeReply(&wr.interface, id_op.id_bytes, 0x61);
                },
                0x63 => {
                    if (s.search == null) {
                        s.search = m;
                        s.search_id = id_op.id;
                    }
                    try writeReply(&wr.interface, id_op.id_bytes, 0x65);
                },
                0x42 => {
                    s.unbind = m;
                    return s;
                },
                else => return s,
            }
        }
    }
};

fn readMessage(a: Alloc, r: *std.Io.Reader) ![]u8 {
    var hdr: [10]u8 = undefined;
    hdr[0] = try r.takeByte();
    hdr[1] = try r.takeByte();
    var n: usize = 2;
    var len: usize = hdr[1];
    if (hdr[1] & 0x80 != 0) {
        const k = hdr[1] & 0x7f;
        if (k == 0 or k > 4) return error.Malformed;
        len = 0;
        for (0..k) |_| {
            const b = try r.takeByte();
            hdr[n] = b;
            n += 1;
            len = (len << 8) | b;
        }
    }
    if (len > 1 << 20) return error.Malformed;
    const out = try a.alloc(u8, n + len);
    @memcpy(out[0..n], hdr[0..n]);
    try r.readSliceAll(out[n..]);
    return out;
}

const IdOp = struct { id: i32, id_bytes: []const u8, op: u8 };

fn idAndOp(m: []const u8) ?IdOp {
    var i: usize = 0;
    const outer = tlv(m, &i) catch return null;
    var j: usize = 0;
    const id_t = tlv(outer.content, &j) catch return null;
    if (id_t.tag != 0x02 or id_t.content.len == 0 or id_t.content.len > 4) return null;
    var id: i32 = 0;
    for (id_t.content) |b| id = (id << 8) | b;
    if (j >= outer.content.len) return null;
    return .{ .id = id, .id_bytes = id_t.content, .op = outer.content[j] };
}

/// LDAPMessage { id, [APPLICATION op] LDAPResult { success, "", "" } }.
fn writeReply(w: *std.Io.Writer, id: []const u8, op: u8) !void {
    try w.writeAll(&.{ 0x30, @intCast(2 + id.len + 9), 0x02, @intCast(id.len) });
    try w.writeAll(id);
    try w.writeAll(&.{ op, 7, 0x0a, 1, 0, 0x04, 0, 0x04, 0 });
    try w.flush();
}

// ── BER, written here (not the module's reader) ──────────────────────────────

const Tlv = struct { tag: u8, content: []const u8 };

fn tlv(b: []const u8, i: *usize) !Tlv {
    if (i.* + 2 > b.len) return error.Malformed;
    const tag = b[i.*];
    if (tag & 0x1f == 0x1f) return error.Malformed; // multi-byte tags: none in LDAP
    var len: usize = b[i.* + 1];
    i.* += 2;
    if (len & 0x80 != 0) {
        const k = len & 0x7f;
        if (k == 0 or k > 4 or i.* + k > b.len) return error.Malformed;
        len = 0;
        for (b[i.*..][0..k]) |x| len = (len << 8) | x;
        i.* += k;
    }
    if (len > b.len - i.*) return error.Malformed;
    const c = b[i.*..][0..len];
    i.* += len;
    return .{ .tag = tag, .content = c };
}

/// Re-encodes BER with minimal definite lengths, recursing into constructed
/// values: two encodings of the same value compare equal whatever length
/// forms their writers chose.
fn normalize(a: Alloc, out: *std.ArrayList(u8), b: []const u8) !void {
    var i: usize = 0;
    while (i < b.len) {
        const t = try tlv(b, &i);
        var inner: std.ArrayList(u8) = .empty;
        if (t.tag & 0x20 != 0) try normalize(a, &inner, t.content) else try inner.appendSlice(a, t.content);
        try out.append(a, t.tag);
        const n = inner.items.len;
        if (n < 0x80) {
            try out.append(a, @intCast(n));
        } else {
            var lb: [4]u8 = undefined;
            std.mem.writeInt(u32, &lb, @intCast(n), .big);
            var k: usize = 0;
            while (lb[k] == 0) k += 1;
            try out.append(a, @intCast(0x80 | (4 - k)));
            try out.appendSlice(a, lb[k..]);
        }
        try out.appendSlice(a, inner.items);
    }
}

fn sameBer(a: Alloc, x: []const u8, y: []const u8) !bool {
    var nx: std.ArrayList(u8) = .empty;
    var ny: std.ArrayList(u8) = .empty;
    normalize(a, &nx, x) catch return false;
    normalize(a, &ny, y) catch return false;
    return std.mem.eql(u8, nx.items, ny.items);
}

fn bindBytes(a: Alloc, id: i32, dn: []const u8, pw: []const u8) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try ldap.wire.writeBindRequest(&w.writer, id, dn, pw);
    return w.written();
}

fn unbindBytes(a: Alloc, id: i32) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try ldap.wire.writeUnbindRequest(&w.writer, id);
    return w.written();
}

// ── results: ldapsearch's LDIF ───────────────────────────────────────────────

const Ldif = struct {
    entries: []const LEntry,
    refs: []const []const u8,
    code: u32,
    matched: []const u8,
    text: []const u8,
    /// The `ref:` lines of the result section: the URLs of a referral result.
    result_refs: []const []const u8,

    const LEntry = struct { dn: []const u8, attrs: []const LAttr };
    const LAttr = struct { type: []const u8, value: []const u8 };

    /// ldapsearch's default output: `# ...` comments, `dn:` starts an
    /// entry, `type: value` / `type:: base64`, a `# search reference`
    /// block of `ref:` lines, and `# search result` with `result: N text`,
    /// `matchedDN:`, `text:` (and `ref:` for a referral result).
    fn parse(a: Alloc, out: []const u8) !Ldif {
        var entries: std.ArrayList(LEntry) = .empty;
        var attrs: std.ArrayList(LAttr) = .empty;
        var refs: std.ArrayList([]const u8) = .empty;
        var cur_dn: ?[]const u8 = null;
        var section: enum { none, entry, reference, result } = .none;
        var res: Ldif = .{ .entries = &.{}, .refs = &.{}, .code = 999, .matched = "", .text = "", .result_refs = &.{} };
        var result_refs: std.ArrayList([]const u8) = .empty;
        var lines = std.mem.splitScalar(u8, out, '\n');
        while (lines.next()) |line| {
            if (line.len == 0) {
                if (cur_dn) |dn| try entries.append(a, .{ .dn = dn, .attrs = try attrs.toOwnedSlice(a) });
                cur_dn = null;
                section = .none;
                continue;
            }
            if (line[0] == '#') {
                if (std.mem.eql(u8, line, "# search reference")) section = .reference;
                if (std.mem.eql(u8, line, "# search result")) section = .result;
                continue;
            }
            const colon = std.mem.findScalar(u8, line, ':') orelse return error.Unreadable;
            const key = line[0..colon];
            const value = try ldifValue(a, line[colon + 1 ..]);
            switch (section) {
                .none, .entry => {
                    if (std.mem.eql(u8, key, "dn")) {
                        cur_dn = value;
                        section = .entry;
                    } else if (section == .entry) {
                        try attrs.append(a, .{ .type = key, .value = value });
                    } else return error.Unreadable;
                },
                .reference => if (std.mem.eql(u8, key, "ref")) try refs.append(a, value),
                .result => {
                    if (std.mem.eql(u8, key, "result")) {
                        const sp = std.mem.findScalar(u8, value, ' ') orelse value.len;
                        res.code = try std.fmt.parseInt(u32, value[0..sp], 10);
                    } else if (std.mem.eql(u8, key, "matchedDN")) {
                        res.matched = value;
                    } else if (std.mem.eql(u8, key, "text")) {
                        res.text = value;
                    } else if (std.mem.eql(u8, key, "ref")) {
                        try result_refs.append(a, value);
                    }
                },
            }
        }
        if (cur_dn) |dn| try entries.append(a, .{ .dn = dn, .attrs = try attrs.toOwnedSlice(a) });
        if (res.code == 999) return error.NoResult;
        res.entries = entries.items;
        res.refs = refs.items;
        res.result_refs = result_refs.items;
        return res;
    }

    fn ldifValue(a: Alloc, rest: []const u8) ![]const u8 {
        if (rest.len > 0 and rest[0] == ':') {
            const text = std.mem.trim(u8, rest[1..], " ");
            const d = std.base64.standard.Decoder;
            const out = try a.alloc(u8, try d.calcSizeForSlice(text));
            try d.decode(out, text);
            return out;
        }
        return if (rest.len > 0 and rest[0] == ' ') rest[1..] else rest;
    }
};

fn sameResult(i: usize, c: Case, got: ldap.SearchResult, want: Ldif) bool {
    var ok = true;
    if (@backingInt(got.done.code) != want.code) {
        std.debug.print("RESULT #{d} {f}: code ldapsearch {d}, ours {d}\n", .{ i, std.zig.fmtString(c.filter), want.code, @backingInt(got.done.code) });
        ok = false;
    }
    if (!std.mem.eql(u8, got.done.matched_dn, want.matched)) {
        std.debug.print("RESULT #{d}: matchedDN ldapsearch \"{s}\", ours \"{s}\"\n", .{ i, want.matched, got.done.matched_dn });
        ok = false;
    }
    if (!std.mem.eql(u8, got.done.diagnostic, want.text)) {
        std.debug.print("RESULT #{d}: text ldapsearch \"{s}\", ours \"{s}\"\n", .{ i, want.text, got.done.diagnostic });
        ok = false;
    }
    // A referral RESULT's URLs (`ref:` lines of ldapsearch's result section),
    // then the continuation references: both must agree.
    if (got.done.referrals.len != want.result_refs.len) {
        std.debug.print("RESULT #{d}: {d} referral URLs from ldapsearch, {d} ours\n", .{ i, want.result_refs.len, got.done.referrals.len });
        ok = false;
    } else for (got.done.referrals, want.result_refs) |g, w| if (!std.mem.eql(u8, g, w)) {
        std.debug.print("RESULT #{d}: referral URL ldapsearch {s}, ours {s}\n", .{ i, w, g });
        ok = false;
    };
    if (got.references.len != want.refs.len) {
        std.debug.print("RESULT #{d}: {d} references from ldapsearch, {d} ours\n", .{ i, want.refs.len, got.references.len });
        ok = false;
    } else for (got.references, want.refs) |g, w| if (!std.mem.eql(u8, g, w)) {
        std.debug.print("RESULT #{d}: reference ldapsearch {s}, ours {s}\n", .{ i, w, g });
        ok = false;
    };
    if (got.entries.len != want.entries.len) {
        std.debug.print("RESULT #{d} {f}: {d} entries from ldapsearch, {d} ours\n", .{ i, std.zig.fmtString(c.filter), want.entries.len, got.entries.len });
        return false;
    }
    for (got.entries, want.entries) |g, w| {
        if (!std.mem.eql(u8, g.dn, w.dn)) {
            std.debug.print("RESULT #{d}: entry ldapsearch {s}, ours {s}\n", .{ i, w.dn, g.dn });
            ok = false;
            continue;
        }
        // Flatten ours to (type, value) pairs in order; a typesOnly
        // attribute (no values) is a line `type:` with an empty value in
        // ldapsearch's output... and no line at all for an attribute
        // with values in a typesOnly search? It prints `type:` once per type.
        var k: usize = 0;
        for (g.attributes) |at| {
            if (at.values.len == 0) {
                if (k >= w.attrs.len or !std.mem.eql(u8, w.attrs[k].type, at.type) or w.attrs[k].value.len != 0) {
                    std.debug.print("RESULT #{d} {s}: typesOnly attribute {s} not as ldapsearch has it\n", .{ i, g.dn, at.type });
                    ok = false;
                }
                k += 1;
                continue;
            }
            for (at.values) |v| {
                if (k >= w.attrs.len or !std.mem.eql(u8, w.attrs[k].type, at.type) or !std.mem.eql(u8, w.attrs[k].value, v)) {
                    std.debug.print("RESULT #{d} {s}: attribute {s}: {f} not as ldapsearch has it\n", .{ i, g.dn, at.type, std.zig.fmtString(v) });
                    ok = false;
                }
                k += 1;
            }
        }
        if (k != w.attrs.len) {
            std.debug.print("RESULT #{d} {s}: ldapsearch has {d} attribute values, ours {d}\n", .{ i, g.dn, w.attrs.len, k });
            ok = false;
        }
    }
    return ok;
}

// ── the session transcript ───────────────────────────────────────────────────

/// A reader that keeps a copy of every byte the server sent.
const Tee = struct {
    inner: *std.Io.Reader,
    log: std.ArrayList(u8) = .empty,
    a: Alloc,
    iface: std.Io.Reader,

    fn init(a: Alloc, inner: *std.Io.Reader, buf: []u8) Tee {
        return .{ .inner = inner, .a = a, .iface = .{ .vtable = &.{ .stream = stream }, .buffer = buf, .seek = 0, .end = 0 } };
    }
    fn stream(r: *std.Io.Reader, w: *std.Io.Writer, limit: std.Io.Limit) std.Io.Reader.StreamError!usize {
        const t: *Tee = @alignCast(@fieldParentPtr("iface", r));
        const dest = limit.slice(try w.writableSliceGreedy(1));
        const avail = t.inner.peekGreedy(1) catch |e| return e;
        const n = @min(avail.len, dest.len);
        @memcpy(dest[0..n], avail[0..n]);
        t.inner.toss(n);
        t.log.appendSlice(t.a, dest[0..n]) catch return error.ReadFailed;
        w.advance(n);
        return n;
    }
};

/// The session `src/slapd_replay_test.zig` replays, call for call: change
/// one and the other together (`--capture`).
fn scriptedSession(a: Alloc, io: std.Io, port: u16) ![]const u8 {
    var conn = try Conn.open(io, port);
    defer conn.close(io);
    var tbuf: [1 << 12]u8 = undefined;
    var tee = Tee.init(a, &conn.reader.interface, &tbuf);
    var cl = ldap.Client.init(&tee.iface, &conn.writer.interface);
    const gpa = a;
    _ = try cl.bindSimple(gpa, "uid=alice," ++ people, "wonderlant"); // 1: invalidCredentials
    _ = try cl.bindSimple(gpa, "", ""); // 2: anonymous
    _ = try cl.bindSimple(gpa, "uid=alice," ++ people, "wonderland"); // 3: success
    const searches = [_]ldap.SearchRequest{
        // 4: alice, every user attribute (UTF-8 and binary values)
        .{ .base = people, .scope = .single_level, .filter = "(uid=alice)", .attributes = &.{ "*", "jpegPhoto" } },
        // 5: the whole tree, server size limit, the continuation reference
        .{ .base = suffix, .scope = .whole_subtree, .filter = "(|(objectClass=organizationalUnit)(objectClass=referral)(uid=user0*))" },
        // 6: client size limit
        .{ .base = people, .scope = .single_level, .filter = "(uid=user*)", .attributes = &.{"uid"}, .size_limit = 3 },
        // 7: typesOnly
        .{ .base = people, .scope = .single_level, .filter = "(uid=bob)", .types_only = true },
        // 8: noSuchObject with matchedDN
        .{ .base = "ou=nowhere," ++ people, .scope = .base_object },
        // 9: the base below a referral object
        .{ .base = "ou=deeper,ou=remote," ++ suffix, .scope = .base_object },
        // 10: no attributes (1.1), a filter with escapes and extensible match
        .{ .base = suffix, .scope = .whole_subtree, .filter = "(&(description=\\28a\\2ab\\29\\5c)(cn:caseExactMatch:=Carol \\2a))", .attributes = &.{"1.1"} },
        // 11: past the server's size limit
        .{ .base = people, .scope = .single_level, .filter = "(objectClass=inetOrgPerson)", .attributes = &.{"uid"} },
        // 12, 13: the aliases themselves, then followed
        .{ .base = aliases, .scope = .single_level, .attributes = &.{ "cn", "aliasedObjectName" } },
        .{ .base = aliases, .scope = .single_level, .attributes = &.{ "cn", "uid", "ou" }, .deref_aliases = .always },
        // 14, 15: an alias as the base: followed only when finding the base
        .{ .base = "cn=a-people," ++ aliases, .scope = .base_object, .attributes = &.{"1.1"}, .deref_aliases = .finding_base_obj },
        .{ .base = "cn=a-people," ++ aliases, .scope = .single_level, .filter = "(uid=alice)", .attributes = &.{"1.1"}, .deref_aliases = .in_searching },
        // 16: a dangling alias, followed
        .{ .base = "cn=a-broken," ++ aliases, .scope = .base_object, .deref_aliases = .always },
    };
    for (searches) |s| {
        var r = try cl.search(gpa, s);
        r.deinit();
    }
    try cl.unbind();
    return tee.log.items;
}

/// Compares `data` with the committed file, or writes it under `--capture`.
fn settle(gpa: Alloc, io: std.Io, capture: bool, path: []const u8, data: []const u8) !usize {
    if (capture) {
        try writeFile(io, path, data);
        std.debug.print("interop-ldap: wrote {s} ({d} bytes)\n", .{ path, data.len });
        return 0;
    }
    const committed = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(16 << 20)) catch |e| {
        std.debug.print("interop-ldap: {s}: {s} (run with --capture)\n", .{ path, @errorName(e) });
        return 1;
    };
    defer gpa.free(committed);
    if (std.mem.eql(u8, committed, data)) return 0;
    const live = try std.fmt.allocPrint(gpa, work_dir ++ "/{s}", .{std.fs.path.basename(path)});
    defer gpa.free(live);
    try writeFile(io, live, data);
    std.debug.print("interop-ldap: {s} differs from the live run (written to {s})\n", .{ path, live });
    return 1;
}

/// One line per fixed case: the case, then libldap's SearchRequest as sent
/// (hex), or `refused`.
fn tableLine(w: *std.Io.Writer, c: Case, theirs: ?[]const u8) !void {
    try w.print("{x}\t{s}\t{x}\t{d}\t{d}\t{d}\t", .{ c.filter, @tagName(c.scope), c.base, c.size_limit, @intFromBool(c.types_only), @backingInt(c.deref) });
    for (c.attrs, 0..) |at, k| {
        if (k != 0) try w.writeByte(',');
        try w.print("{x}", .{at});
    }
    if (theirs) |t| try w.print("\t{x}\n", .{t}) else try w.writeAll("\trefused\n");
}

// ── the directory ────────────────────────────────────────────────────────────

/// Cyrus SASL's configuration for the application `slapd`: the passwords
/// are read from the directory itself (the `slapd` auxprop plugin: a
/// plaintext `userPassword` of a user the program adds), which is what lets SCRAM work; the `sasldb`
/// plugin stores no SCRAM secret (measured with this image).
const sasl_conf =
    \\pwcheck_method: auxprop
    \\auxprop_plugin: slapd
    \\mech_list: PLAIN SCRAM-SHA-256 SCRAM-SHA-1
    \\
;

fn slapdConf(a: Alloc) ![]const u8 {
    return std.fmt.allocPrint(a,
        \\include /etc/ldap/schema/core.schema
        \\include /etc/ldap/schema/cosine.schema
        \\include /etc/ldap/schema/inetorgperson.schema
        \\modulepath /usr/lib/ldap
        \\moduleload back_mdb
        \\pidfile /tmp/slapd.pid
        \\sizelimit {d}
        \\sasl-secprops none
        \\authz-regexp uid=([^,]*),cn=[^,]*,cn=[^,]*,cn=auth uid=$1,{s}
        \\authz-regexp uid=([^,]*),cn=[^,]*,cn=auth uid=$1,{s}
        \\database mdb
        \\suffix "{s}"
        \\rootdn "{s}"
        \\rootpw {s}
        \\directory /tmp/db
        \\maxsize 10485760
        \\access to attrs=userPassword by anonymous auth by * none
        \\access to * by * read
        \\
    , .{ server_size_limit, people, people, suffix, admin_dn, admin_pw });
}

fn b64(a: Alloc, v: []const u8) ![]const u8 {
    const e = std.base64.standard.Encoder;
    const out = try a.alloc(u8, e.calcSize(v.len));
    return e.encode(out, v);
}

/// A fixed directory: the base, `ou=people` with alice, bob, carol and
/// `n_people` numbered users (more than the server's size limit), a group,
/// `ou=remote`, a referral object with two URLs, and `ou=aliases`, three
/// aliases (to a user, to `ou=people`, to nothing).
fn seedLdif(a: Alloc) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    const o = &w.writer;
    try o.print(
        \\dn: {s}
        \\objectClass: dcObject
        \\objectClass: organization
        \\o: Example
        \\dc: example
        \\
        \\dn: {s}
        \\objectClass: organizationalUnit
        \\ou: people
        \\
        \\dn: uid=alice,{s}
        \\objectClass: inetOrgPerson
        \\uid: alice
        \\cn: Alice Novak
        \\cn;lang-en: Alice Novak
        \\sn: Novak
        \\mail: alice@example.org
        \\mail: a.novak@example.org
        \\userPassword: wonderland
        \\employeeNumber: 1000
        \\description:: {s}
        \\jpegPhoto:: {s}
        \\
        \\dn: uid=bob,{s}
        \\objectClass: inetOrgPerson
        \\uid: bob
        \\cn: Bob Dvorak
        \\sn: Dvorak
        \\userPassword:: {s}
        \\telephoneNumber: +420 123 456 789
        \\
        \\dn: uid=carol,{s}
        \\objectClass: inetOrgPerson
        \\uid: carol
        \\cn: Carol *
        \\sn: Star
        \\description:: {s}
        \\
        \\dn: cn=staff,{s}
        \\objectClass: groupOfNames
        \\cn: staff
        \\member: uid=alice,{s}
        \\member: uid=bob,{s}
        \\
        \\dn: ou=remote,{s}
        \\objectClass: referral
        \\objectClass: extensibleObject
        \\ou: remote
        \\ref: ldap://remote.example/ou=remote,{s}
        \\ref: ldaps://other.example/ou=remote,{s}??one
        \\
        \\dn: {s}
        \\objectClass: organizationalUnit
        \\ou: aliases
        \\
        \\dn: cn=a-alice,{s}
        \\objectClass: alias
        \\objectClass: extensibleObject
        \\cn: a-alice
        \\aliasedObjectName: uid=alice,{s}
        \\
        \\dn: cn=a-people,{s}
        \\objectClass: alias
        \\objectClass: extensibleObject
        \\cn: a-people
        \\aliasedObjectName: {s}
        \\
        \\dn: cn=a-broken,{s}
        \\objectClass: alias
        \\objectClass: extensibleObject
        \\cn: a-broken
        \\aliasedObjectName: uid=nobody,{s}
        \\
        \\
    , .{
        suffix,                                                            people,
        people,                                                            try b64(a, "\xc5\xbelu\xc5\xa5ou\xc4\x8dk\xc3\xbd k\xc5\xaf\xc5\x88"),
        try b64(a, "\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x00(\x00)*\\\n"), people,
        try b64(a, "p\xc5\x99\xc3\xadli\xc5\xa1"),                         people,
        try b64(a, "(a*b)\\"),                                             people,
        people,                                                            people,
        suffix,                                                            suffix,
        suffix,                                                            aliases,
        aliases,                                                           people,
        aliases,                                                           people,
        aliases,                                                           people,
    });
    for (1..n_people + 1) |i| {
        try o.print(
            \\dn: uid=user{d:0>2},{s}
            \\objectClass: inetOrgPerson
            \\uid: user{d:0>2}
            \\cn: User {d:0>2}
            \\sn: Number{d}
            \\mail: user{d:0>2}@example.org
            \\employeeNumber: {d}
            \\
            \\
        , .{ i, people, i, i, i, i, 1000 + i });
    }
    return w.written();
}

// ── operations beyond search: controls, writes, extended, StartTLS, SASL ─────

/// Counts the checks of the `ext` step and the ones that failed.
const Chk = struct {
    n: usize = 0,
    failures: usize = 0,

    fn expect(c: *Chk, ok: bool, comptime fmt: []const u8, args: anytype) void {
        c.n += 1;
        if (!ok) {
            std.debug.print("EXT " ++ fmt ++ "\n", args);
            c.failures += 1;
        }
    }

    fn code(c: *Chk, what: []const u8, got: ldap.ResultCode, want: ldap.ResultCode) void {
        c.expect(got == want, "{s}: slapd answered {t} ({d}), expected {t}", .{ what, got, @backingInt(got), want });
    }
};

fn lessDn(_: void, x: []const u8, y: []const u8) bool {
    return std.mem.lessThan(u8, x, y);
}

/// `sh -c script` inside the container, its stdout (failure of the last command is not an error).
fn execSh(a: Alloc, io: std.Io, env: *const std.process.Environ.Map, id: []const u8, script: []const u8) ![]u8 {
    return run(a, io, env, &.{ "podman", "exec", id, "sh", "-c", script });
}

fn countLines(text: []const u8, prefix: []const u8) usize {
    var n: usize = 0;
    var it = std.mem.splitScalar(u8, text, '\n');
    while (it.next()) |l| if (std.mem.startsWith(u8, l, prefix)) {
        n += 1;
    };
    return n;
}

const LiveConn = struct {
    conn: *Conn,
    cl: ldap.Client,

    fn open(io: std.Io, port: u16) !*LiveConn {
        const s = try std.heap.page_allocator.create(LiveConn);
        s.conn = try Conn.open(io, port);
        s.cl = ldap.Client.init(&s.conn.reader.interface, &s.conn.writer.interface);
        return s;
    }
    fn close(s: *LiveConn, io: std.Io) void {
        s.conn.close(io);
        std.heap.page_allocator.destroy(s);
    }
};

fn entryValues(gpa: Alloc, cl: *ldap.Client, dn: []const u8, attr: []const u8, out: *std.ArrayList([]const u8), a: Alloc) !ldap.ResultCode {
    var r = try cl.search(gpa, .{ .base = dn, .scope = .base_object, .attributes = &.{attr} });
    defer r.deinit();
    if (r.done.code != .success) return r.done.code;
    if (r.entries.len != 1) return .other;
    if (r.entries[0].values(attr)) |vs| for (vs) |v| try out.append(a, try a.dupe(u8, v));
    return .success;
}

fn extChecks(gpa: Alloc, a: Alloc, io: std.Io, env: *const std.process.Environ.Map, id: []const u8, port: u16, ck: *Chk) !void {
    const url = try std.fmt.allocPrint(a, "ldap://127.0.0.1:{d}", .{port});
    const alice_dn = "uid=alice," ++ people;
    const zed = "uid=zed," ++ people;
    const zed2 = "uid=zed2," ++ people;
    const zed_moved = "uid=zed2," ++ aliases;

    var s = try LiveConn.open(io, port);
    defer s.close(io);
    const cl = &s.cl;
    ck.code("admin bind", (try cl.bindSimple(gpa, admin_dn, admin_pw)).code, .success);

    // ── Simple Paged Results over the 51 people: 6 pages of 10 ──────────────
    {
        const req: ldap.SearchRequest = .{ .base = people, .scope = .single_level, .filter = "(objectClass=inetOrgPerson)", .attributes = &.{"uid"} };
        var full = try cl.search(gpa, req);
        defer full.deinit();
        ck.code("unpaged search", full.done.code, .success);
        ck.expect(full.entries.len == n_people + 3, "unpaged: {d} entries", .{full.entries.len});

        var dns: std.ArrayList([]const u8) = .empty;
        var cookie: []const u8 = "";
        var pages: usize = 0;
        while (true) {
            const pc = try ldap.controls.paged.control(a, 10, cookie, true);
            var r = try cl.search(gpa, .{ .base = req.base, .scope = req.scope, .filter = req.filter, .attributes = req.attributes, .controls = &.{pc} });
            defer r.deinit();
            ck.code("page", r.done.code, .success);
            ck.expect(r.entries.len <= 10, "a page of {d} entries", .{r.entries.len});
            for (r.entries) |e| try dns.append(a, try a.dupe(u8, e.dn));
            pages += 1;
            const v = (try ldap.controls.paged.fromResponse(r.controls)) orelse {
                ck.expect(false, "page {d} came without the paging control", .{pages});
                break;
            };
            cookie = try a.dupe(u8, v.cookie);
            if (cookie.len == 0 or pages > 20) break;
        }
        ck.expect(pages == 6, "{d} pages, expected 6", .{pages});
        ck.expect(dns.items.len == full.entries.len, "pages hold {d} entries, one search {d}", .{ dns.items.len, full.entries.len });

        var paged = try cl.searchPaged(gpa, req, 10);
        defer paged.deinit();
        ck.code("searchPaged", paged.done.code, .success);
        const want = try a.alloc([]const u8, full.entries.len);
        for (want, full.entries) |*w, e| w.* = e.dn;
        const got = try a.alloc([]const u8, paged.entries.len);
        for (got, paged.entries) |*w, e| w.* = e.dn;
        ck.expect(got.len == want.len, "searchPaged {d} entries, plain search {d}", .{ got.len, want.len });
        const same_order = got.len == want.len and for (got, want) |x, y| {
            if (!std.mem.eql(u8, x, y)) break false;
        } else true;
        std.mem.sort([]const u8, got, {}, lessDn);
        std.mem.sort([]const u8, want, {}, lessDn);
        if (got.len == want.len) for (got, want) |x, y| ck.expect(std.mem.eql(u8, x, y), "searchPaged DN {s} vs plain {s}", .{ x, y });
        std.debug.print("interop-ldap: ext: paged search order {s} the plain search's\n", .{if (same_order) "equals" else "differs from"});

        // libldap as the second oracle: the same DN count, plain and paged.
        const lo = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapsearch -x -LLL -H {s} -D '{s}' -w {s} -b '{s}' -s one '(objectClass=inetOrgPerson)' 1.1 | grep -c '^dn:'; " ++
            "ldapsearch -x -LLL -H {s} -D '{s}' -w {s} -E pr=10/noprompt -b '{s}' -s one '(objectClass=inetOrgPerson)' 1.1 | grep -c '^dn:'", .{ url, admin_dn, admin_pw, people, url, admin_dn, admin_pw, people }));
        var it = std.mem.tokenizeScalar(u8, lo, '\n');
        const c1 = std.fmt.parseInt(usize, it.next() orelse "x", 10) catch 0;
        const c2 = std.fmt.parseInt(usize, it.next() orelse "x", 10) catch 0;
        ck.expect(c1 == full.entries.len and c2 == full.entries.len, "ldapsearch counts {d} / {d} (paged), ours {d}", .{ c1, c2, full.entries.len });
    }

    // ── Add, Compare, Modify, read back, ModifyDN, Delete ───────────────────
    const zed_attrs = [_]ldap.Attribute{
        .{ .type = "objectClass", .values = &.{"inetOrgPerson"} },
        .{ .type = "uid", .values = &.{"zed"} },
        .{ .type = "cn", .values = &.{"Zed Test"} },
        .{ .type = "sn", .values = &.{"Test"} },
        .{ .type = "mail", .values = &.{"zed@example.org"} },
        .{ .type = "userPassword", .values = &.{"zedpw"} },
    };
    ck.code("add", (try cl.add(gpa, .{ .dn = zed, .attributes = &zed_attrs })).code, .success);
    ck.code("add again", (try cl.add(gpa, .{ .dn = zed, .attributes = &zed_attrs })).code, .entry_already_exists);
    ck.code("add without sn", (try cl.add(gpa, .{ .dn = "uid=zed3," ++ people, .attributes = zed_attrs[0..3] })).code, .object_class_violation);
    {
        const r = try cl.add(gpa, .{ .dn = "uid=q,ou=nowhere," ++ people, .attributes = &zed_attrs });
        ck.code("add below a missing parent", r.code, .no_such_object);
        ck.expect(std.mem.eql(u8, r.matched_dn, people), "matchedDN {s}, expected {s}", .{ r.matched_dn, people });
    }
    ck.code("compare true", (try cl.compare(gpa, .{ .dn = zed, .attribute = "cn", .value = "Zed Test" })).code, .compare_true);
    ck.code("compare false", (try cl.compare(gpa, .{ .dn = zed, .attribute = "cn", .value = "Zed Tesx" })).code, .compare_false);
    ck.code("compare undefined attribute", (try cl.compare(gpa, .{ .dn = zed, .attribute = "noSuchAttr", .value = "x" })).code, .undefined_attribute_type);
    ck.code("compare missing entry", (try cl.compare(gpa, .{ .dn = "uid=ghost," ++ people, .attribute = "cn", .value = "x" })).code, .no_such_object);
    {
        // ldapcompare as the second oracle for the two answers.
        const lo = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapcompare -x -H {s} -D '{s}' -w {s} '{s}' 'cn:Zed Test'; ldapcompare -x -H {s} -D '{s}' -w {s} '{s}' 'cn:Zed Tesx'; true", .{ url, admin_dn, admin_pw, zed, url, admin_dn, admin_pw, zed }));
        var it = std.mem.tokenizeScalar(u8, lo, '\n');
        const t1 = it.next() orelse "";
        const t2 = it.next() orelse "";
        ck.expect(std.mem.eql(u8, t1, "TRUE") and std.mem.eql(u8, t2, "FALSE"), "ldapcompare says '{s}' / '{s}'", .{ t1, t2 });
    }

    ck.code("modify", (try cl.modify(gpa, .{ .dn = zed, .changes = &.{
        .{ .operation = .add, .modification = .{ .type = "mail", .values = &.{"zed2@example.org"} } },
        .{ .operation = .replace, .modification = .{ .type = "sn", .values = &.{"Tester"} } },
        .{ .operation = .delete, .modification = .{ .type = "mail", .values = &.{"zed@example.org"} } },
    } })).code, .success);
    {
        var sn: std.ArrayList([]const u8) = .empty;
        var mail: std.ArrayList([]const u8) = .empty;
        ck.code("read back sn", try entryValues(gpa, cl, zed, "sn", &sn, a), .success);
        ck.code("read back mail", try entryValues(gpa, cl, zed, "mail", &mail, a), .success);
        ck.expect(sn.items.len == 1 and std.mem.eql(u8, sn.items[0], "Tester"), "sn after replace: {d} values", .{sn.items.len});
        ck.expect(mail.items.len == 1 and std.mem.eql(u8, mail.items[0], "zed2@example.org"), "mail after add+delete: {d} values", .{mail.items.len});
        const lo = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapsearch -x -LLL -H {s} -D '{s}' -w {s} -b '{s}' -s base sn mail", .{ url, admin_dn, admin_pw, zed }));
        ck.expect(std.mem.find(u8, lo, "sn: Tester") != null and std.mem.find(u8, lo, "mail: zed2@example.org") != null and std.mem.find(u8, lo, "mail: zed@example.org") == null, "ldapsearch reads back:\n{s}", .{lo});
    }
    ck.code("modify: delete a missing attribute", (try cl.modify(gpa, .{ .dn = zed, .changes = &.{
        .{ .operation = .delete, .modification = .{ .type = "telephoneNumber", .values = &.{} } },
    } })).code, .no_such_attribute);
    ck.code("modify: undefined attribute", (try cl.modify(gpa, .{ .dn = zed, .changes = &.{
        .{ .operation = .add, .modification = .{ .type = "noSuchAttr", .values = &.{"x"} } },
    } })).code, .undefined_attribute_type);
    ck.code("modify: duplicate value", (try cl.modify(gpa, .{ .dn = zed, .changes = &.{
        .{ .operation = .add, .modification = .{ .type = "mail", .values = &.{"zed2@example.org"} } },
    } })).code, .attribute_or_value_exists);
    ck.code("modify: missing entry", (try cl.modify(gpa, .{ .dn = "uid=ghost," ++ people, .changes = &.{
        .{ .operation = .replace, .modification = .{ .type = "sn", .values = &.{"x"} } },
    } })).code, .no_such_object);

    ck.code("modifyDN rename", (try cl.modifyDn(gpa, .{ .dn = zed, .new_rdn = "uid=zed2", .delete_old_rdn = true })).code, .success);
    {
        var uid: std.ArrayList([]const u8) = .empty;
        ck.code("old name gone", try entryValues(gpa, cl, zed, "uid", &uid, a), .no_such_object);
        ck.code("new name present", try entryValues(gpa, cl, zed2, "uid", &uid, a), .success);
        ck.expect(uid.items.len == 1 and std.mem.eql(u8, uid.items[0], "zed2"), "uid after the rename (old RDN value deleted): {d} values", .{uid.items.len});
    }
    ck.code("modifyDN missing entry", (try cl.modifyDn(gpa, .{ .dn = zed, .new_rdn = "uid=zed9" })).code, .no_such_object);
    ck.code("modifyDN move", (try cl.modifyDn(gpa, .{ .dn = zed2, .new_rdn = "uid=zed2", .delete_old_rdn = false, .new_superior = aliases })).code, .success);
    {
        var uid: std.ArrayList([]const u8) = .empty;
        ck.code("moved entry present", try entryValues(gpa, cl, zed_moved, "uid", &uid, a), .success);
        ck.code("moved from", try entryValues(gpa, cl, zed2, "uid", &uid, a), .no_such_object);
    }
    ck.code("delete a non-leaf", (try cl.delete(gpa, .{ .dn = aliases })).code, .not_allowed_on_non_leaf);
    ck.code("delete", (try cl.delete(gpa, .{ .dn = zed_moved })).code, .success);
    ck.code("delete again", (try cl.delete(gpa, .{ .dn = zed_moved })).code, .no_such_object);
    {
        var uid: std.ArrayList([]const u8) = .empty;
        ck.code("deleted entry gone", try entryValues(gpa, cl, zed_moved, "uid", &uid, a), .no_such_object);
    }

    // ── WhoAmI, anonymous and bound ─────────────────────────────────────────
    {
        const anon = try LiveConn.open(io, port);
        defer anon.close(io);
        ck.code("anonymous bind", (try anon.cl.bindSimple(gpa, "", "")).code, .success);
        var who = try anon.cl.whoAmI(gpa);
        defer who.deinit();
        ck.code("whoami (anonymous)", who.response.result.code, .success);
        ck.expect(who.authz_id.len == 0, "anonymous authzId '{s}'", .{who.authz_id});

        const al = try LiveConn.open(io, port);
        defer al.close(io);
        ck.code("alice bind", (try al.cl.bindSimple(gpa, alice_dn, "wonderland")).code, .success);
        var who2 = try al.cl.whoAmI(gpa);
        defer who2.deinit();
        ck.code("whoami (alice)", who2.response.result.code, .success);
        ck.expect(std.mem.eql(u8, who2.authz_id, "dn:" ++ alice_dn), "alice authzId '{s}'", .{who2.authz_id});

        const lo = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapwhoami -x -H {s}; ldapwhoami -x -H {s} -D '{s}' -w wonderland", .{ url, url, alice_dn }));
        var it = std.mem.tokenizeScalar(u8, lo, '\n');
        const w1 = it.next() orelse "";
        const w2 = it.next() orelse "";
        ck.expect(std.mem.eql(u8, w1, "anonymous"), "ldapwhoami (anonymous) says '{s}'", .{w1});
        ck.expect(std.mem.eql(u8, w2, who2.authz_id), "ldapwhoami (alice) says '{s}', ours '{s}'", .{ w2, who2.authz_id });

        // ── Password Modify (RFC 3062; slapd has it built in) ───────────────
        var pm = try cl.passwordModify(gpa, .{ .user_identity = alice_dn, .new_password = "newpass" });
        ck.code("passwd modify", pm.response.result.code, .success);
        ck.expect(pm.generated_password == null, "a password generated though one was given", .{});
        pm.deinit();
        const a2 = try LiveConn.open(io, port);
        defer a2.close(io);
        ck.code("bind with the new password", (try a2.cl.bindSimple(gpa, alice_dn, "newpass")).code, .success);
        ck.code("bind with the old password", (try a2.cl.bindSimple(gpa, alice_dn, "wonderland")).code, .invalid_credentials);
        var pg = try cl.passwordModify(gpa, .{ .user_identity = alice_dn });
        defer pg.deinit();
        ck.code("passwd modify (generate)", pg.response.result.code, .success);
        if (pg.generated_password) |g| {
            ck.expect(g.len > 0, "empty generated password", .{});
            ck.code("bind with the generated password", (try a2.cl.bindSimple(gpa, alice_dn, g)).code, .success);
            // The user may not write her own userPassword here (the ACL): slapd's
            // Password Modify answers unwillingToPerform, not insufficientAccess.
            var self = try a2.cl.passwordModify(gpa, .{ .old_password = g, .new_password = "x" });
            defer self.deinit();
            ck.code("passwd modify by the user (ACL)", self.response.result.code, .unwilling_to_perform);
        } else ck.expect(false, "no generated password in the response", .{});
    }

    // ── StartTLS: this slapd has no certificate, so it refuses (the handshake itself is the caller's) ──────────
    {
        const t = try LiveConn.open(io, port);
        defer t.close(io);
        const r = try t.cl.startTls(gpa);
        ck.expect(!r.isSuccess(), "slapd without TLS answered StartTLS with success", .{});
        // slapd answers protocolError (not unavailable) when it has no TLS context.
        ck.code("StartTLS without TLS configured", r.code, .protocol_error);
        std.debug.print("interop-ldap: ext: StartTLS without TLS configured: {t} '{s}'\n", .{ r.code, r.diagnostic });
        // The connection is still plain LDAP and usable.
        var who = try t.cl.whoAmI(gpa);
        defer who.deinit();
        ck.code("whoami after a refused StartTLS", who.response.result.code, .success);
    }

    // ── SASL bind: slapd offers nothing over plain TCP without a mechanism set up ─
    {
        const t = try LiveConn.open(io, port);
        defer t.close(io);
        var r1 = try t.cl.bindSasl(gpa, .{ .mechanism = "NO-SUCH-MECH" });
        defer r1.deinit(gpa);
        ck.code("SASL unknown mechanism", r1.result.code, .auth_method_not_supported);
        // EXTERNAL on a connection of its own: slapd keeps a SASL context per connection.
        const t2 = try LiveConn.open(io, port);
        defer t2.close(io);
        const r2 = try t2.cl.bindExternal(gpa, "");
        ck.expect(!r2.isSuccess(), "EXTERNAL over plain TCP succeeded", .{});
        std.debug.print("interop-ldap: ext: SASL EXTERNAL over plain TCP: {t} '{s}'\n", .{ r2.code, r2.diagnostic });
        var who = try t.cl.whoAmI(gpa);
        defer who.deinit();
        ck.code("whoami after refused SASL binds", who.response.result.code, .success);
    }

    // ── SASL PLAIN and SCRAM against Cyrus SASL, and the filter-value escaper ─
    try saslChecks(gpa, a, io, env, id, port, url, ck);
    try escapeChecks(gpa, a, io, env, id, port, url, ck);
}

/// The SASL user's DN as slapd reports it for a SASL bind: the `authz-regexp` rules in
/// `slapdConf` map `uid=<name>,cn=<mech>,cn=auth` onto the entry.
const sasl_user = "sam";
const sasl_pw = "sam-pass-1";
const sasl_dn = "uid=" ++ sasl_user ++ "," ++ people;
const sasl_whoami = "dn:" ++ sasl_dn;

fn saslChecks(gpa: Alloc, a: Alloc, io: std.Io, env: *const std.process.Environ.Map, id: []const u8, port: u16, url: []const u8, ck: *Chk) !void {
    // A user whose userPassword is stored in the clear (the password the SCRAM
    // secrets are derived from; Password Modify above hashed alice's). Added
    // here, after every check that counts the people.
    {
        const t = try LiveConn.open(io, port);
        defer t.close(io);
        ck.code("admin bind for the SASL user", (try t.cl.bindSimple(gpa, admin_dn, admin_pw)).code, .success);
        const attrs = [_]ldap.Attribute{
            .{ .type = "objectClass", .values = &.{"inetOrgPerson"} },
            .{ .type = "uid", .values = &.{sasl_user} },
            .{ .type = "cn", .values = &.{"Sam Sasl"} },
            .{ .type = "sn", .values = &.{"Sasl"} },
            .{ .type = "userPassword", .values = &.{sasl_pw} },
        };
        ck.code("add the SASL user", (try t.cl.add(gpa, .{ .dn = sasl_dn, .attributes = &attrs })).code, .success);
    }

    // ldapwhoami (libldap + Cyrus SASL client) as the second oracle: the same
    // identity, and the refusal of a wrong password, for each mechanism.
    for ([_][]const u8{ "PLAIN", "SCRAM-SHA-256", "SCRAM-SHA-1" }) |mech| {
        const good = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapwhoami -H {s} -O none -Y {s} -U {s} -w {s} -N 2>&1; true", .{ url, mech, sasl_user, sasl_pw }));
        ck.expect(std.mem.find(u8, good, sasl_whoami) != null, "ldapwhoami -Y {s} did not give {s}: {s}", .{ mech, sasl_whoami, good });
        const bad = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapwhoami -H {s} -O none -Y {s} -U {s} -w nope -N 2>&1; true", .{ url, mech, sasl_user }));
        ck.expect(std.mem.find(u8, bad, "Invalid credentials (49)") != null, "ldapwhoami -Y {s} with a wrong password: {s}", .{ mech, bad });
        // An unknown user: slapd answers "other" (80) with the SASL layer's text, to libldap and to us alike.
        const nobody = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapwhoami -H {s} -O none -Y {s} -U nobody -w x -N 2>&1; true", .{ url, mech }));
        ck.expect(std.mem.find(u8, nobody, "(80)") != null, "ldapwhoami -Y {s} with an unknown user: {s}", .{ mech, nobody });
    }

    // PLAIN: one step, then WhoAmI on the same connection.
    {
        const t = try LiveConn.open(io, port);
        defer t.close(io);
        const r = try t.cl.bindPlain(gpa, "", sasl_user, sasl_pw);
        ck.code("SASL PLAIN, right password", r.code, .success);
        var who = try t.cl.whoAmI(gpa);
        defer who.deinit();
        ck.expect(std.mem.eql(u8, who.authz_id, sasl_whoami), "whoami after PLAIN: '{s}'", .{who.authz_id});
    }
    {
        const t = try LiveConn.open(io, port);
        defer t.close(io);
        ck.code("SASL PLAIN, wrong password", (try t.cl.bindPlain(gpa, "", sasl_user, "nope")).code, .invalid_credentials);
        ck.code("SASL PLAIN, unknown user", (try t.cl.bindPlain(gpa, "", "nobody", "x")).code, .other);
    }

    // SCRAM: the server signature is verified inside bindScram, so a success is
    // a mutual authentication against Cyrus SASL's implementation.
    for ([_]struct { hash: @TypeOf(@as(ldap.Client.ScramOptions, undefined).hash), name: []const u8 }{
        .{ .hash = .sha256, .name = "SCRAM-SHA-256" },
        .{ .hash = .sha1, .name = "SCRAM-SHA-1" },
    }) |m| {
        var raw: [18]u8 = undefined;
        io.random(&raw);
        var nonce: [24]u8 = undefined;
        _ = std.base64.standard.Encoder.encode(&nonce, &raw);
        {
            const t = try LiveConn.open(io, port);
            defer t.close(io);
            const r = t.cl.bindScram(gpa, .{ .hash = m.hash, .user = sasl_user, .password = sasl_pw, .nonce = &nonce }) catch |e| {
                ck.expect(false, "{s}, right password: {t}", .{ m.name, e });
                continue;
            };
            ck.code(m.name, r.code, .success);
            var who = try t.cl.whoAmI(gpa);
            defer who.deinit();
            ck.expect(std.mem.eql(u8, who.authz_id, sasl_whoami), "whoami after {s}: '{s}'", .{ m.name, who.authz_id });
        }
        {
            const t = try LiveConn.open(io, port);
            defer t.close(io);
            if (t.cl.bindScram(gpa, .{ .hash = m.hash, .user = sasl_user, .password = "nope", .nonce = &nonce })) |r| {
                ck.code(try std.fmt.allocPrint(a, "{s}, wrong password", .{m.name}), r.code, .invalid_credentials);
            } else |e| ck.expect(false, "{s}, wrong password: {t}", .{ m.name, e });
        }
        {
            const t = try LiveConn.open(io, port);
            defer t.close(io);
            if (t.cl.bindScram(gpa, .{ .hash = m.hash, .user = "nobody", .password = "x", .nonce = &nonce })) |r| {
                ck.code(try std.fmt.allocPrint(a, "{s}, unknown user", .{m.name}), r.code, .other);
            } else |e| ck.expect(false, "{s}, unknown user: {t}", .{ m.name, e });
        }
    }
    std.debug.print("interop-ldap: ext: SASL PLAIN, SCRAM-SHA-256 and SCRAM-SHA-1 binds against Cyrus SASL checked\n", .{});
}

/// A value with `(`, `*`, `)` and `\` (carol's description) escaped by the
/// library finds exactly her entry, through `Client` and through ldapsearch.
fn escapeChecks(gpa: Alloc, a: Alloc, io: std.Io, env: *const std.process.Environ.Map, id: []const u8, port: u16, url: []const u8, ck: *Chk) !void {
    const raw = "(a*b)\\";
    const esc = try ldap.allocEscapedFilterValue(a, raw);
    ck.expect(std.mem.eql(u8, esc, "\\28a\\2ab\\29\\5c"), "escaped value is {s}", .{esc});
    const filter = try std.fmt.allocPrint(a, "(description={s})", .{esc});
    const t = try LiveConn.open(io, port);
    defer t.close(io);
    var r = try t.cl.search(gpa, .{ .base = people, .scope = .single_level, .filter = filter, .attributes = &.{"uid"} });
    defer r.deinit();
    ck.code("escaped-value search", r.done.code, .success);
    ck.expect(r.entries.len == 1 and std.mem.eql(u8, r.entries[0].dn, "uid=carol," ++ people), "escaped-value search found {d} entries", .{r.entries.len});
    const lo = try execSh(a, io, env, id, try std.fmt.allocPrint(a, "ldapsearch -x -LLL -H {s} -b '{s}' -s one '{s}' 1.1 | grep -c '^dn:'; true", .{ url, people, filter }));
    ck.expect(std.mem.eql(u8, std.mem.trim(u8, lo, " \n"), "1"), "ldapsearch with the escaped filter found {s} entries", .{std.mem.trim(u8, lo, " \n")});
}

// ── plumbing ─────────────────────────────────────────────────────────────────

const Conn = struct {
    stream: net.Stream,
    rbuf: [1 << 16]u8 = undefined,
    wbuf: [1 << 12]u8 = undefined,
    reader: net.Stream.Reader = undefined,
    writer: net.Stream.Writer = undefined,

    fn open(io: std.Io, port: u16) !*Conn {
        const c = try std.heap.page_allocator.create(Conn);
        const addr = try net.IpAddress.parse("127.0.0.1", port);
        c.* = .{ .stream = try addr.connect(io, .{ .mode = .stream }) };
        c.reader = c.stream.reader(io, &c.rbuf);
        c.writer = c.stream.writer(io, &c.wbuf);
        return c;
    }
    fn close(c: *Conn, io: std.Io) void {
        c.stream.close(io);
        std.heap.page_allocator.destroy(c);
    }
};

fn waitReady(io: std.Io, port: u16) !void {
    for (0..100) |_| {
        if (Conn.open(io, port)) |c| {
            defer c.close(io);
            var cl = ldap.Client.init(&c.reader.interface, &c.writer.interface);
            if (cl.bindSimple(std.heap.page_allocator, "", "")) |r| {
                if (r.code == .success) return;
            } else |_| {}
        } else |_| {}
        try io.sleep(.fromMilliseconds(100), .awake);
    }
    return error.SlapdNotReady;
}

fn freePort(io: std.Io) !u16 {
    const ip = try net.IpAddress.parse("127.0.0.1", 0);
    var l = try ip.listen(io, .{ .reuse_address = true });
    defer l.deinit(io);
    return l.socket.address.getPort();
}

fn writeFile(io: std.Io, path: []const u8, data: []const u8) !void {
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data });
}

fn kill(gpa: Alloc, io: std.Io, env: *const std.process.Environ.Map, id: []const u8) void {
    if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-ldap: could not remove container {s}\n", .{id});
    }
}

fn run(gpa: Alloc, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const r = std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = peer_timeout }) catch |e| {
        std.debug.print("`{s} {s}`: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", @errorName(e) });
        return e;
    };
    defer gpa.free(r.stderr);
    switch (r.term) {
        .exited => |code| if (code == 0) return r.stdout,
        else => {},
    }
    std.debug.print("`{s} {s}` failed: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", r.stderr });
    gpa.free(r.stdout);
    return error.PeerCommandFailed;
}
