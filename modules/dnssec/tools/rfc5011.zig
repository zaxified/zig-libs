// SPDX-License-Identifier: MIT

//! `dnssec.rollover` (RFC 5011) against NLnet Labs' Unbound (BSD-3-Clause, a black box). Unbound runs in a container
//! (`unbound5011.Containerfile`) as an RFC 5011 tracker of the zone `lab.`, which it serves itself from an `auth-zone`
//! file this tool writes and signs (`dnssec.sign`, Ed25519). The timeline is real time, shrunk by Unbound's own
//! knobs instead of a fake clock: DNSKEY TTL `ttl` (Unbound probes every TTL/2), `add-holddown` = `del-holddown` =
//! `hold_down` seconds, `permit-small-holddown: yes`, `keep-missing: 0` (a missing key is kept forever).
//!
//! After every Unbound probe (`;;last_queried` in its autotrust file advances) the tracker observes the DNSKEY RRset
//! that probe saw, at the probe's time, and the two states of every key are compared (`;;state=`), and so is the time
//! a key entered its state (`;;lastchange=` against `TrackedKey.since`). The zone changes only right after a probe
//! (reload, cache flush), so each probe sees exactly one zone version.
//!
//! The steps cover RFC 5011 §2: a new key's add hold-down, an interrupted add (the hold-down restarts), a valid key
//! going missing and coming back, a revocation without a self-signature (ignored), a self-signed revocation and its
//! remove hold-down, a key revoked while still pending, and that key published again unrevoked.
//!
//! Run from `interop.zig`; skipped (not a failure) when `podman` or the image is missing. Build the image once:
//!
//!   podman build -t localhost/zig-libs-unbound5011:20261203 \
//!       -f modules/dnssec/tools/unbound5011.Containerfile modules/dnssec/tools

const std = @import("std");
const dnssec = @import("dnssec");
const dns = @import("dns");

const rdata = dnssec.rdata;
const rollover = dnssec.rollover;
const Ed25519 = std.crypto.sign.Ed25519;

const work_dir = ".zig-cache/interop-dnssec/rfc5011";
const image = "localhost/zig-libs-unbound5011:20261203";
const container = "zig-libs-dnssec-rfc5011";
/// DNSKEY TTL; Unbound's probe interval is half of it.
const ttl: u32 = 10;
const hold_down: u32 = 20;
const zone = "lab";

/// One DNSKEY of the zone: key `k` (index into `keys`), with the REVOKE bit or without.
const Pub = struct { k: u8, revoked: bool = false };

const Step = struct {
    what: []const u8,
    publish: []const Pub,
    /// The DNSKEY RRset is signed by each of these (each must be published as given).
    signers: []const Pub,
    /// Unbound probes to watch before the next step.
    probes: u8,
};

const steps = [_]Step{
    .{ .what = "anchor K0 alone", .publish = &.{.{ .k = 0 }}, .signers = &.{.{ .k = 0 }}, .probes = 2 },
    .{ .what = "K1 published (add hold-down)", .publish = &.{ .{ .k = 0 }, .{ .k = 1 } }, .signers = &.{.{ .k = 0 }}, .probes = 7 },
    .{ .what = "K2 published", .publish = &.{ .{ .k = 0 }, .{ .k = 1 }, .{ .k = 2 } }, .signers = &.{.{ .k = 0 }}, .probes = 2 },
    .{ .what = "K2 withdrawn while pending", .publish = &.{ .{ .k = 0 }, .{ .k = 1 } }, .signers = &.{.{ .k = 0 }}, .probes = 1 },
    .{ .what = "K2 back (hold-down restarts)", .publish = &.{ .{ .k = 0 }, .{ .k = 1 }, .{ .k = 2 } }, .signers = &.{.{ .k = 0 }}, .probes = 2 },
    .{ .what = "K2 withdrawn again", .publish = &.{ .{ .k = 0 }, .{ .k = 1 } }, .signers = &.{.{ .k = 0 }}, .probes = 1 },
    .{ .what = "valid K1 missing", .publish = &.{.{ .k = 0 }}, .signers = &.{.{ .k = 0 }}, .probes = 2 },
    .{ .what = "K1 back", .publish = &.{ .{ .k = 0 }, .{ .k = 1 } }, .signers = &.{.{ .k = 0 }}, .probes = 1 },
    .{ .what = "K0 revoked, not self-signed", .publish = &.{ .{ .k = 0, .revoked = true }, .{ .k = 1 } }, .signers = &.{.{ .k = 1 }}, .probes = 2 },
    .{ .what = "K0 revoked, self-signed (remove hold-down)", .publish = &.{ .{ .k = 0, .revoked = true }, .{ .k = 1 } }, .signers = &.{ .{ .k = 0, .revoked = true }, .{ .k = 1 } }, .probes = 7 },
    .{ .what = "K2 published", .publish = &.{ .{ .k = 1 }, .{ .k = 2 } }, .signers = &.{.{ .k = 1 }}, .probes = 1 },
    .{ .what = "K2 revoked while pending, self-signed", .publish = &.{ .{ .k = 1 }, .{ .k = 2, .revoked = true } }, .signers = &.{ .{ .k = 1 }, .{ .k = 2, .revoked = true } }, .probes = 2 },
    .{ .what = "K2 published again unrevoked", .publish = &.{ .{ .k = 1 }, .{ .k = 2 } }, .signers = &.{.{ .k = 1 }}, .probes = 2 },
};

const n_keys = 3;

const Keys = struct {
    kp: [n_keys]Ed25519.KeyPair,
    pk: [n_keys][32]u8,

    fn dnskey(self: *const Keys, arena: std.mem.Allocator, p: Pub) ![]u8 {
        const flags: u16 = 0x0101 | (if (p.revoked) rollover.flag_revoke else 0);
        return dnssec.sign.encodeDnskey(arena, flags, rdata.algorithm.ed25519, &self.pk[p.k]);
    }
};

fn nameWire(arena: std.mem.Allocator, name: []const u8) ![]u8 {
    var buf: [dnssec.wire.max_canonical_wire_len]u8 = undefined;
    return arena.dupe(u8, try dnssec.wire.encodeCanonicalName(name, &buf));
}

fn records(arena: std.mem.Allocator, owner: []const u8, ty: u16, raws: []const []const u8) ![]dns.Record {
    const recs = try arena.alloc(dns.Record, raws.len);
    for (raws, recs) |raw, *r| {
        const data: @FieldType(dns.Record, "data") = if (ty == 1) .{ .a = raw[0..4].* } else .{ .unknown = raw };
        r.* = .{ .name = owner, .ty = @fromBackingInt(@intCast(ty)), .class = .in, .ttl = ttl, .data = data };
    }
    return recs;
}

/// One RRset into the zone text, with an RRSIG by each of `signers`.
fn put(arena: std.mem.Allocator, text: *std.ArrayList(u8), keys: *const Keys, owner: []const u8, ty: []const u8, ty_code: u16, raws: []const []const u8, signers: []const Pub, now: u32) !void {
    const recs = try records(arena, owner, ty_code, raws);
    for (raws) |raw| try text.print(arena, "{s}. {d} IN {s} \\# {d} {x}\n", .{ owner, ttl, ty, raw.len, raw });
    for (signers) |s| {
        const dk = try keys.dnskey(arena, s);
        const sig = try dnssec.sign.signRrset(arena, recs, owner, .{ .ed25519 = &keys.kp[s.k] }, .{
            .signer_name = zone,
            .key_tag = rdata.keyTag(dk, rdata.algorithm.ed25519),
            .inception = now - 3600,
            .expiration = now + 30 * 86400,
        });
        try text.print(arena, "{s}. {d} IN RRSIG \\# {d} {x}\n", .{ owner, ttl, sig.len, sig });
    }
}

fn zoneText(arena: std.mem.Allocator, keys: *const Keys, step: Step, now: u32) ![]const u8 {
    var text: std.ArrayList(u8) = .empty;
    // Everything but the DNSKEY RRset is signed by the first signer that is not revoked.
    const zsk: []const Pub = for (step.signers, 0..) |s, i| {
        if (!s.revoked) break step.signers[i .. i + 1];
    } else unreachable;
    var soa: std.ArrayList(u8) = .empty;
    try soa.appendSlice(arena, try nameWire(arena, "ns.lab"));
    try soa.appendSlice(arena, try nameWire(arena, "hostmaster.lab"));
    for ([_]u32{ 1, 3600, 600, 86400, ttl }) |v| {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try soa.appendSlice(arena, &b);
    }
    try put(arena, &text, keys, zone, "SOA", 6, &.{soa.items}, zsk, now);
    try put(arena, &text, keys, zone, "NS", 2, &.{try nameWire(arena, "ns.lab")}, zsk, now);
    try put(arena, &text, keys, "ns.lab", "A", 1, &.{&.{ 127, 0, 0, 1 }}, zsk, now);
    const dks = try arena.alloc([]const u8, step.publish.len);
    for (step.publish, dks) |p, *d| d.* = try keys.dnskey(arena, p);
    try put(arena, &text, keys, zone, "DNSKEY", 48, dks, step.signers, now);
    return text.items;
}

/// What the tracker is handed for a step: every published key, `self_signed` when the RRset carries a signature by
/// that very DNSKEY (revoked flag included).
fn observed(arena: std.mem.Allocator, keys: *const Keys, step: Step) ![]rollover.Observed {
    const out = try arena.alloc(rollover.Observed, step.publish.len);
    for (step.publish, out) |p, *o| {
        var self_signed = false;
        for (step.signers) |s| self_signed = self_signed or (s.k == p.k and s.revoked == p.revoked);
        o.* = .{ .algorithm = rdata.algorithm.ed25519, .public_key = &keys.pk[p.k], .revoked = p.revoked, .self_signed = self_signed };
    }
    return out;
}

/// The caller's side of RFC 5011: the RRset is used only when a signer that is not revoked is a trust anchor.
fn validated(tracker: *const rollover.Tracker, keys: *const Keys, step: Step) bool {
    for (step.signers) |s| {
        if (!s.revoked and tracker.isTrusted(rdata.algorithm.ed25519, &keys.pk[s.k])) return true;
    }
    return false;
}

const Theirs = struct { state: ?rollover.State, lastchange: u32 };

const AnchorFile = struct {
    last_queried: ?u32 = null,
    query_failed: u32 = 0,
    keys: [n_keys]Theirs = @splat(.{ .state = null, .lastchange = 0 }),
};

fn headerValue(line: []const u8, name: []const u8) ?u32 {
    if (!std.mem.startsWith(u8, line, name)) return null;
    var it = std.mem.tokenizeAny(u8, line[name.len..], " ;");
    return std.fmt.parseInt(u32, it.next() orelse return null, 10) catch null;
}

fn fieldAfter(line: []const u8, name: []const u8) ?u32 {
    const at = std.mem.find(u8, line, name) orelse return null;
    var end = at + name.len;
    while (end < line.len and std.ascii.isDigit(line[end])) end += 1;
    return std.fmt.parseInt(u32, line[at + name.len .. end], 10) catch null;
}

/// Unbound's autotrust file: the probe header and, per key, `;;state=N` (0 START, 1 ADDPEND, 2 VALID, 3 MISSING,
/// 4 REVOKED, 5 REMOVED; START and REMOVED map to "not tracked") and `;;lastchange=`.
fn parseAnchorFile(arena: std.mem.Allocator, text: []const u8, keys: *const Keys) !AnchorFile {
    var out: AnchorFile = .{};
    var b64: [n_keys][]const u8 = undefined;
    for (&b64, keys.pk) |*b, pk| b.* = try arena.dupe(u8, std.base64.standard.Encoder.encode(try arena.alloc(u8, 44), &pk));
    var lines = std.mem.tokenizeScalar(u8, text, '\n');
    while (lines.next()) |line| {
        if (headerValue(line, ";;last_queried:")) |v| out.last_queried = v;
        if (headerValue(line, ";;query_failed:")) |v| out.query_failed = v;
        if (line[0] == ';' or std.mem.find(u8, line, "DNSKEY") == null) continue;
        const state = fieldAfter(line, ";;state=") orelse continue;
        for (b64, 0..) |b, i| {
            if (std.mem.find(u8, line, b) == null) continue;
            out.keys[i] = .{
                .state = switch (state) {
                    1 => .add_pend,
                    2 => .valid,
                    3 => .missing,
                    4 => .revoked,
                    else => null,
                },
                .lastchange = fieldAfter(line, ";;lastchange=") orelse 0,
            };
        }
    }
    return out;
}

fn podman(arena: std.mem.Allocator, io: std.Io, argv: []const []const u8) !std.process.RunResult {
    const full = try std.mem.concat(arena, []const u8, &.{ &.{"podman"}, argv });
    return std.process.run(arena, io, .{ .argv = full });
}

fn ok(r: std.process.RunResult) bool {
    return r.term == .exited and r.term.exited == 0;
}

/// Returns the number of disagreements; prints and returns 0 when podman or the image is missing.
pub fn run(gpa: std.mem.Allocator, io: std.Io) !usize {
    var arena_state: std.heap.ArenaAllocator = .init(gpa);
    defer arena_state.deinit();
    const arena = arena_state.allocator();
    const cwd = std.Io.Dir.cwd();

    const have = podman(arena, io, &.{ "image", "exists", image }) catch {
        std.debug.print("interop-dnssec: podman not found, rfc5011 against unbound skipped\n", .{});
        return 0;
    };
    if (!ok(have)) {
        std.debug.print("interop-dnssec: image {s} missing, rfc5011 against unbound skipped (build: see tools/rfc5011.zig)\n", .{image});
        return 0;
    }

    var keys: Keys = undefined;
    for (&keys.kp, &keys.pk, 0..) |*kp, *pk, i| {
        kp.* = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(@intCast(0x50 + i))));
        pk.* = kp.public_key.toBytes();
    }

    try cwd.createDirPath(io, work_dir);
    const abs = try cwd.realPathFileAlloc(io, work_dir, arena);
    const anchor_path = try arena.print("{s}/anchor.key", .{work_dir});
    const zone_path = try arena.print("{s}/lab.zone", .{work_dir});
    const start: u32 = @intCast(std.Io.Clock.real.now(io).toSeconds());
    try cwd.writeFile(io, .{ .sub_path = zone_path, .data = try zoneText(arena, &keys, steps[0], start) });
    try cwd.writeFile(io, .{ .sub_path = anchor_path, .data = try arena.print("lab. {d} IN DNSKEY 257 3 15 {s}\n", .{
        ttl, std.base64.standard.Encoder.encode(try arena.alloc(u8, 44), &keys.pk[0]),
    }) });
    try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}/unbound.conf", .{work_dir}), .data = try arena.print(
        \\server:
        \\  interface: 127.0.0.1
        \\  port: 5353
        \\  username: ""
        \\  chroot: ""
        \\  directory: "/w"
        \\  pidfile: ""
        \\  use-syslog: no
        \\  logfile: "/w/unbound.log"
        \\  verbosity: 1
        \\  do-not-query-localhost: no
        \\  auto-trust-anchor-file: "/w/anchor.key"
        \\  add-holddown: {d}
        \\  del-holddown: {d}
        \\  keep-missing: 0
        \\  permit-small-holddown: yes
        \\auth-zone:
        \\  name: "lab."
        \\  zonefile: "/w/lab.zone"
        \\  for-upstream: yes
        \\  for-downstream: no
        \\remote-control:
        \\  control-enable: yes
        \\  control-use-cert: no
        \\  control-interface: /w/control.sock
        \\
    , .{ hold_down, hold_down }) });

    _ = podman(arena, io, &.{ "rm", "-f", "-t", "0", container }) catch {};
    const started = try podman(arena, io, &.{ "run", "-d", "--rm", "--name", container, "--network", "none", "-v", try arena.print("{s}:/w:Z", .{abs}), image, "unbound", "-d", "-c", "/w/unbound.conf" });
    if (!ok(started)) {
        std.debug.print("interop-dnssec: rfc5011: unbound did not start: {s}\n", .{started.stderr});
        return 1;
    }
    defer _ = podman(arena, io, &.{ "rm", "-f", "-t", "0", container }) catch {};

    var tracker = rollover.Tracker.init(gpa, .{ .add_hold_down = hold_down, .remove_hold_down = hold_down });
    defer tracker.deinit();
    try tracker.restore(rdata.algorithm.ed25519, &keys.pk[0], .valid, 0);

    var failures: usize = 0;
    var last: u32 = 0;
    for (steps, 0..) |step, si| {
        for (0..step.probes) |pi| {
            // Wait for the next probe: at most three probe intervals.
            const theirs = wait: {
                var waited: u32 = 0;
                while (waited < 3 * (ttl / 2) * 10) : (waited += 1) {
                    try io.sleep(.fromMilliseconds(100), .awake);
                    const text = cwd.readFileAlloc(io, anchor_path, arena, .limited(1 << 16)) catch continue;
                    const af = try parseAnchorFile(arena, text, &keys);
                    if (af.last_queried) |q| if (q > last) break :wait af;
                }
                std.debug.print("interop-dnssec: rfc5011: no unbound probe within {d} s at step '{s}'\n", .{ 3 * (ttl / 2), step.what });
                return failures + 1;
            };
            const now = theirs.last_queried.?;
            last = now;
            if (theirs.query_failed != 0) {
                std.debug.print("interop-dnssec: rfc5011: step '{s}': unbound's probe failed (query_failed {d})\n", .{ step.what, theirs.query_failed });
                failures += 1;
            }
            if (validated(&tracker, &keys, step)) try tracker.observe(now, try observed(arena, &keys, step));

            var agree = true;
            var line: std.ArrayList(u8) = .empty;
            for (0..n_keys) |i| {
                const mine = tracker.stateOf(rdata.algorithm.ed25519, &keys.pk[i]);
                const t = theirs.keys[i];
                var since_ok = true;
                for (tracker.keys.items) |tk| {
                    if (std.mem.eql(u8, tk.public_key, &keys.pk[i]) and tk.since != 0 and t.state != null) since_ok = tk.since == t.lastchange;
                }
                const same = mine == t.state and since_ok;
                agree = agree and same;
                try line.print(arena, " K{d} {s}/{s}{s}", .{ i, if (mine) |m| @tagName(m) else "-", if (t.state) |s| @tagName(s) else "-", if (same) "" else if (!since_ok) " (SINCE DIFFERS)" else " (DIFFERS)" });
            }
            std.debug.print("interop-dnssec: rfc5011 [{d}.{d}] {s} @+{d}s (ours/unbound):{s} -> {s}\n", .{ si + 1, pi + 1, step.what, now - start, line.items, if (agree) "ok" else "DISAGREE" });
            if (!agree) failures += 1;
        }
        if (si + 1 < steps.len) {
            // The next zone version, in place before the next probe.
            const now: u32 = @intCast(std.Io.Clock.real.now(io).toSeconds());
            try cwd.writeFile(io, .{ .sub_path = zone_path, .data = try zoneText(arena, &keys, steps[si + 1], now) });
            for ([_][]const []const u8{
                &.{ "exec", container, "unbound-control", "-c", "/w/unbound.conf", "auth_zone_reload", "lab." },
                &.{ "exec", container, "unbound-control", "-c", "/w/unbound.conf", "flush_zone", "lab." },
            }) |argv| {
                const r = try podman(arena, io, argv);
                if (!ok(r)) {
                    std.debug.print("interop-dnssec: rfc5011: {s} failed: {s}{s}\n", .{ argv[3 + 3], r.stdout, r.stderr });
                    return failures + 1;
                }
            }
        }
    }
    return failures;
}
