// SPDX-License-Identifier: MIT

//! `dnssec.walk` against a foreign validating resolver. A signed hierarchy built with `dnssec.sign` (root, `lab`,
//! `example.lab`, Ed25519; an unsigned delegation `insecure.lab`) is served two ways: as `auth-zone` files to NLnet
//! Labs' libunbound (`unbound-host -v`, BSD-3-Clause, a black box, network namespace without interfaces so nothing is
//! asked of the real DNS), and as RRsets to `walk.validateRrset` through a `Fetcher`. For each scenario (secure,
//! insecure delegation, an altered A record, a DS made from another key) the two verdicts must agree.
//! The same hierarchy with NSEC3 below the root (`Nsec3Cfg`: with and without Opt-Out, any iteration count; a wildcard,
//! NODATA and NXDOMAIN answers, whose denial is `nsec3.proveDenial` over the NSEC3 RRsets that verify under the zone's
//! keys, since the walker authenticates present RRsets only), tampered NSEC3 records, and a root KSK rollover across the
//! hierarchy (`RootCfg`: old / new / both anchors, old / new / both signatures over the root DNSKEY RRset; the RFC 5011
//! state machine itself is `rfc5011.zig`). Positive and tampered answers.
//! Called from `interop.zig`; skipped (not a failure) when `unbound-host` or `unshare` is missing.

const std = @import("std");
const dnssec = @import("dnssec");
const dns = @import("dns");
const base32 = @import("base32");

const work_dir = ".zig-cache/interop-dnssec";
const Ed25519 = std.crypto.sign.Ed25519;
const rdata = dnssec.rdata;

// The RRSIG window of every signature (unbound reads the clock, `now` below sits inside it).
const inception: u32 = 1_700_000_000;
const expiration: u32 = 2_000_000_000;
const now: u32 = 1_795_000_000;

const Zone = struct {
    name: []const u8,
    kp: Ed25519.KeyPair,
    dnskey: []const u8,
    tag: u16,
    text: std.ArrayList(u8) = .empty,
};

const Verdict = enum { secure, insecure, bogus };
/// What the answer is (only meaningful when the verdict is secure).
const Kind = enum { answer, nxdomain, nodata, none };

const Resp = struct { owner: []const u8, ty: u16, sets: std.ArrayList(dnssec.walk.Rrset) = .empty };
const N3Zone = struct { apex: []const u8, sets: std.ArrayList(dnssec.walk.Rrset) = .empty };

const World = struct {
    arena: std.mem.Allocator,
    /// `owner`, `ty` -> the RRsets of the response the walker asks for (a DS query answered by NSEC lives under type 43).
    resps: std.ArrayList(Resp) = .empty,
    /// The NSEC3 RRsets of each NSEC3 zone. A DS query without a stored answer gets those of the nearest enclosing
    /// NSEC3 zone: the whole chain is a superset of the closest-encloser proof a server would send.
    n3: std.ArrayList(N3Zone) = .empty,
    /// The next `put` signs these RDATA instead of the published ones (a record altered after signing).
    sign_raws: ?[]const []const u8 = null,
    /// The next `put` signs with this RRSIG Labels value (a wildcard owner).
    sign_labels: ?u8 = null,

    fn reg(w: *World, owner: []const u8, ty: u16, set: dnssec.walk.Rrset) !void {
        for (w.resps.items) |*r| {
            if (r.ty == ty and std.ascii.eqlIgnoreCase(r.owner, owner)) return r.sets.append(w.arena, set);
        }
        var r: Resp = .{ .owner = owner, .ty = ty };
        try r.sets.append(w.arena, set);
        try w.resps.append(w.arena, r);
    }

    fn n3Zone(w: *World, apex: []const u8) !*N3Zone {
        for (w.n3.items) |*z| if (std.mem.eql(u8, z.apex, apex)) return z;
        try w.n3.append(w.arena, .{ .apex = apex });
        return &w.n3.items[w.n3.items.len - 1];
    }

    fn fetch(ctx: *anyopaque, name: []const u8, ty: u16) dnssec.walk.FetchError![]const dnssec.walk.Rrset {
        const w: *World = @ptrCast(@alignCast(ctx));
        for (w.resps.items) |*r| {
            if (r.ty == ty and std.ascii.eqlIgnoreCase(r.owner, name)) return r.sets.items;
        }
        if (ty == rdata.rr_type.ds) {
            var best: ?*N3Zone = null;
            for (w.n3.items) |*z| {
                const below = name.len > z.apex.len and std.ascii.endsWithIgnoreCase(name, z.apex) and name[name.len - z.apex.len - 1] == '.';
                if (below and (best == null or z.apex.len > best.?.apex.len)) best = z;
            }
            if (best) |z| return z.sets.items;
        }
        return &.{};
    }
};

fn nameWire(arena: std.mem.Allocator, name: []const u8) ![]u8 {
    var buf: [dnssec.wire.max_canonical_wire_len]u8 = undefined;
    return arena.dupe(u8, try dnssec.wire.encodeCanonicalName(name, &buf));
}

fn bitmap(arena: std.mem.Allocator, types: []const u16) ![]u8 {
    var bits: [32]u8 = @splat(0);
    var top: usize = 0;
    for (types) |t| {
        bits[t / 8] |= @as(u8, 0x80) >> @intCast(t % 8);
        top = @max(top, t / 8 + 1);
    }
    const out = try arena.alloc(u8, 2 + top);
    out[0] = 0;
    out[1] = @intCast(top);
    @memcpy(out[2..], bits[0..top]);
    return out;
}

fn nsecRdata(arena: std.mem.Allocator, next: []const u8, types: []const u16) ![]u8 {
    return std.mem.concat(arena, u8, &.{ try nameWire(arena, next), try bitmap(arena, types) });
}

fn soaRdata(arena: std.mem.Allocator, zone: []const u8) ![]u8 {
    var soa: std.ArrayList(u8) = .empty;
    try soa.appendSlice(arena, try nameWire(arena, try nameOf(arena, "ns", zone)));
    try soa.appendSlice(arena, try nameWire(arena, try nameOf(arena, "hostmaster", zone)));
    for ([_]u32{ 2026010101, 7200, 3600, 1209600, 3600 }) |v| {
        var b: [4]u8 = undefined;
        std.mem.writeInt(u32, &b, v, .big);
        try soa.appendSlice(arena, &b);
    }
    return soa.items;
}

/// `label` under `zone` ("" is the root).
fn nameOf(arena: std.mem.Allocator, label: []const u8, zone: []const u8) ![]const u8 {
    return if (zone.len == 0) label else arena.print("{s}.{s}", .{ label, zone });
}

fn typeName(ty: u16) []const u8 {
    return switch (ty) {
        1 => "A",
        2 => "NS",
        6 => "SOA",
        43 => "DS",
        46 => "RRSIG",
        47 => "NSEC",
        48 => "DNSKEY",
        50 => "NSEC3",
        51 => "NSEC3PARAM",
        else => unreachable,
    };
}

fn presentOwner(arena: std.mem.Allocator, owner: []const u8) ![]const u8 {
    return if (owner.len == 0) arena.dupe(u8, ".") else arena.print("{s}.", .{owner});
}

fn records(arena: std.mem.Allocator, owner: []const u8, ty: u16, raws: []const []const u8) ![]dns.Record {
    const recs = try arena.alloc(dns.Record, raws.len);
    for (raws, recs) |raw, *r| {
        const data: @FieldType(dns.Record, "data") = if (ty == 1) .{ .a = raw[0..4].* } else .{ .unknown = raw };
        r.* = .{ .name = owner, .ty = @fromBackingInt(@intCast(ty)), .class = .in, .ttl = 3600, .data = data };
    }
    return recs;
}

/// One RRset into the zone text: its records and the RRSIG of each of `signers` (none: unsigned). Returns the RRset as
/// the walker sees it; registering it as an answer is the caller's.
fn put(w: *World, z: *Zone, owner: []const u8, ty: u16, raws: []const []const u8, signers: []const *const Zone) !dnssec.walk.Rrset {
    const arena = w.arena;
    const recs = try records(arena, owner, ty, raws);
    const owner_text = try presentOwner(arena, owner);
    for (raws) |raw| try z.text.print(arena, "{s} 3600 IN {s} \\# {d} {x}\n", .{ owner_text, typeName(ty), raw.len, raw });
    var sigs: std.ArrayList([]const u8) = .empty;
    for (signers) |s| {
        const signed = if (w.sign_raws) |sr| try records(arena, owner, ty, sr) else recs;
        const sig = try dnssec.sign.signRrset(arena, signed, owner, .{ .ed25519 = &s.kp }, .{
            .signer_name = s.name,
            .key_tag = s.tag,
            .inception = inception,
            .expiration = expiration,
            .labels = w.sign_labels,
        });
        try z.text.print(arena, "{s} 3600 IN RRSIG \\# {d} {x}\n", .{ owner_text, sig.len, sig });
        try sigs.append(arena, sig);
    }
    w.sign_raws = null;
    w.sign_labels = null;
    return .{ .records = recs, .rrsigs = sigs.items };
}

/// `put` and register as the answer to `owner` / `answer_ty` (default: its own type).
fn putReg(w: *World, z: *Zone, owner: []const u8, ty: u16, raws: []const []const u8, signers: []const *const Zone, answer_ty: ?u16) !void {
    try w.reg(owner, answer_ty orelse ty, try put(w, z, owner, ty, raws, signers));
}

fn newZone(arena: std.mem.Allocator, name: []const u8, seed: u8) !Zone {
    const kp = try Ed25519.KeyPair.generateDeterministic(@as([32]u8, @splat(seed)));
    const dk = try dnssec.sign.encodeDnskey(arena, 0x0101, rdata.algorithm.ed25519, &kp.public_key.toBytes());
    return .{ .name = name, .kp = kp, .dnskey = dk, .tag = rdata.keyTag(dk, rdata.algorithm.ed25519) };
}

// ── NSEC3 ───────────────────────────────────────────────────────────────────

const Nsec3Cfg = struct {
    iterations: u16 = 2,
    optout: bool = false,
    salt: []const u8 = "\xab\xcd",
};

/// What is done to the NSEC3 chain of the zone that holds `tamper_name`.
const Tamper = enum {
    none,
    /// The NSEC3 record that matches the name is published with another Type Bit Map than it was signed with.
    bitmap,
    /// The NSEC3 record that covers the name (which has none of its own) is left out of the zone and of the answers.
    drop_cover,
};

const Entry = struct { name: []const u8, types: []const u16, unsigned_cut: bool = false };

fn nsec3Hash(arena: std.mem.Allocator, name: []const u8, cfg: Nsec3Cfg) ![20]u8 {
    return dnssec.nsec3.iteratedHash(try nameWire(arena, name), cfg.salt, cfg.iterations);
}

fn nsec3Rdata(arena: std.mem.Allocator, cfg: Nsec3Cfg, next: []const u8, types: []const u16) ![]u8 {
    var head: [5]u8 = .{ 1, @intFromBool(cfg.optout), 0, 0, @intCast(cfg.salt.len) };
    std.mem.writeInt(u16, head[2..4], cfg.iterations, .big);
    return std.mem.concat(arena, u8, &.{ &head, cfg.salt, &[_]u8{@intCast(next.len)}, next, try bitmap(arena, types) });
}

/// The NSEC3PARAM and the NSEC3 chain of `z` over `entries` (an Opt-Out chain leaves out the unsigned delegations),
/// each RRset signed by `z`; the RRsets are recorded for the walker.
fn nsec3Chain(w: *World, z: *Zone, cfg: Nsec3Cfg, entries: []const Entry, tamper: Tamper, tamper_name: []const u8) !void {
    const a = w.arena;
    const store = try w.n3Zone(z.name);
    var param: [5]u8 = .{ 1, 0, 0, 0, @intCast(cfg.salt.len) };
    std.mem.writeInt(u16, param[2..4], cfg.iterations, .big);
    const param_rdata = try std.mem.concat(a, u8, &.{ &param, cfg.salt });
    try putReg(w, z, z.name, rdata.rr_type.nsec3param, &.{param_rdata}, &.{z}, null);

    const Item = struct { hash: [20]u8, types: []const u16 };
    var items: std.ArrayList(Item) = .empty;
    for (entries) |e| {
        if (cfg.optout and e.unsigned_cut) continue;
        try items.append(a, .{ .hash = try nsec3Hash(a, e.name, cfg), .types = e.types });
    }
    std.mem.sort(Item, items.items, {}, struct {
        fn lt(_: void, x: Item, y: Item) bool {
            return std.mem.lessThan(u8, &x.hash, &y.hash);
        }
    }.lt);

    // The record that covers the tampered name: the last hash below its own (or the last of the chain, wrapping).
    var drop: ?usize = null;
    if (tamper == .drop_cover) {
        const h = try nsec3Hash(a, tamper_name, cfg);
        var i: usize = items.items.len - 1;
        for (items.items, 0..) |it, k| {
            if (std.mem.lessThan(u8, &it.hash, &h)) i = k;
        }
        drop = i;
    }
    const tamper_hash = if (tamper == .bitmap) try nsec3Hash(a, tamper_name, cfg) else undefined;

    for (items.items, 0..) |it, i| {
        if (drop != null and drop.? == i) continue;
        const next = items.items[(i + 1) % items.items.len].hash;
        var label_buf: [32]u8 = undefined;
        const label = try base32.encode(&label_buf, &it.hash, .{ .alphabet = .hex, .pad = false });
        const owner = try a.print("{s}.{s}", .{ label, z.name });
        const real = try nsec3Rdata(a, cfg, &next, it.types);
        if (tamper == .bitmap and std.mem.eql(u8, &it.hash, &tamper_hash)) {
            // Published with MX added, signed without.
            w.sign_raws = &.{real};
            var more: std.ArrayList(u16) = .empty;
            try more.appendSlice(a, it.types);
            try more.append(a, 15);
            const set = try put(w, z, owner, rdata.rr_type.nsec3, &.{try nsec3Rdata(a, cfg, &next, more.items)}, &.{z});
            try store.sets.append(a, set);
        } else {
            try store.sets.append(a, try put(w, z, owner, rdata.rr_type.nsec3, &.{real}, &.{z}));
        }
    }
}

// ── scenarios ───────────────────────────────────────────────────────────────

/// Root keys as bit sets: bit 0 is the old KSK (K0), bit 1 the new one (K1).
const RootCfg = struct {
    /// Trust anchors handed to both validators.
    anchors: u2 = 1,
    /// Keys in the root DNSKEY RRset.
    published: u2 = 1,
    /// Keys that sign the root DNSKEY RRset.
    dnskey_signed_by: u2 = 1,
    /// Keys that sign the other root RRsets (DS of `lab`, NSEC).
    others_signed_by: u2 = 1,
};

const Scenario = struct {
    name: []const u8,
    qname: []const u8,
    qtype: []const u8 = "A",
    tnum: u16 = 1,
    want: Verdict,
    /// For a secure verdict: what the answer is.
    kind: Kind = .answer,
    alter_a: bool = false,
    wrong_ds: bool = false,
    /// The A record of www carries no RRSIG (a stripped signature).
    strip_sig: bool = false,
    /// An extra `up.example.lab` A record inside the child zone, signed by its PARENT zone `lab`.
    parent_signed: bool = false,
    root: RootCfg = .{},
    /// NSEC3 below the root (`lab` and `example.lab`) instead of NSEC.
    nsec3: ?Nsec3Cfg = null,
    tamper: Tamper = .none,
    tamper_name: []const u8 = "",
    /// A NODATA / NXDOMAIN / wildcard answer: the zone (apex) whose NSEC3 records prove it.
    denial_zone: ?[]const u8 = null,
    /// Unbound's `val-nsec3-keysize-iterations` cap (`null`: its default, 150 for these keys).
    unbound_max_iter: ?u16 = null,
    /// A measured policy difference (RFC 9276 §3.2 lets a validator treat any iteration count as insecure): the
    /// verdict libunbound gives instead of `want`.
    unbound_differs: ?Verdict = null,
};

const plain: Nsec3Cfg = .{};
const optout: Nsec3Cfg = .{ .optout = true };

const scenarios = [_]Scenario{
    // NSEC chain (the first hierarchy).
    .{ .name = "secure", .qname = "www.example.lab", .want = .secure },
    .{ .name = "insecure delegation", .qname = "www.insecure.lab", .want = .insecure, .kind = .none },
    .{ .name = "altered A record", .qname = "www.example.lab", .want = .bogus, .alter_a = true, .kind = .none },
    .{ .name = "DS of another key", .qname = "www.example.lab", .want = .bogus, .wrong_ds = true, .kind = .none },

    // Root KSK rollover across the hierarchy. K0 = old, K1 = new.
    .{ .name = "rollover: old anchor, old key alone", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 1, .published = 1, .dnskey_signed_by = 1, .others_signed_by = 1 } },
    .{ .name = "rollover: old anchor, new key pre-published, old signs the DNSKEY set", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 1, .published = 3, .dnskey_signed_by = 1, .others_signed_by = 2 } },
    .{ .name = "rollover: old anchor, both sign the DNSKEY set", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 1, .published = 3, .dnskey_signed_by = 3, .others_signed_by = 2 } },
    .{ .name = "rollover: old anchor only, root already on the new key", .qname = "www.example.lab", .want = .bogus, .kind = .none, .root = .{ .anchors = 1, .published = 2, .dnskey_signed_by = 2, .others_signed_by = 2 } },
    .{ .name = "rollover: old anchor, only the new key signs the DNSKEY set", .qname = "www.example.lab", .want = .bogus, .kind = .none, .root = .{ .anchors = 1, .published = 3, .dnskey_signed_by = 2, .others_signed_by = 2 } },
    .{ .name = "rollover: new anchor, both keys published, both sign", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 2, .published = 3, .dnskey_signed_by = 3, .others_signed_by = 2 } },
    .{ .name = "rollover: new anchor, only the old key signs the DNSKEY set", .qname = "www.example.lab", .want = .bogus, .kind = .none, .root = .{ .anchors = 2, .published = 3, .dnskey_signed_by = 1, .others_signed_by = 1 } },
    .{ .name = "rollover: both anchors, root on the new key", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 3, .published = 2, .dnskey_signed_by = 2, .others_signed_by = 2 } },
    .{ .name = "rollover: both anchors, root still on the old key", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 3, .published = 1, .dnskey_signed_by = 1, .others_signed_by = 1 } },
    .{ .name = "rollover: both anchors, DNSKEY set signed by an unpublished key", .qname = "www.example.lab", .want = .bogus, .kind = .none, .unbound_differs = .secure, .root = .{ .anchors = 3, .published = 2, .dnskey_signed_by = 1, .others_signed_by = 2 } },
    .{ .name = "rollover: new anchor, the other root RRsets signed by the retired key", .qname = "www.example.lab", .want = .secure, .root = .{ .anchors = 2, .published = 3, .dnskey_signed_by = 2, .others_signed_by = 1 } },
    .{ .name = "rollover: old key retired from the set, its signature on the DS", .qname = "www.example.lab", .want = .bogus, .kind = .none, .root = .{ .anchors = 2, .published = 2, .dnskey_signed_by = 2, .others_signed_by = 1 } },

    // NSEC3 without Opt-Out.
    .{ .name = "NSEC3: secure", .qname = "www.example.lab", .want = .secure, .nsec3 = plain },
    .{ .name = "NSEC3: insecure delegation (matching NSEC3, NS without DS)", .qname = "www.insecure.lab", .want = .insecure, .kind = .none, .nsec3 = plain },
    .{ .name = "NSEC3: NODATA", .qname = "www.example.lab", .qtype = "MX", .tnum = 15, .want = .secure, .kind = .nodata, .nsec3 = plain, .denial_zone = "example.lab" },
    .{ .name = "NSEC3: NXDOMAIN", .qname = "a.www.example.lab", .want = .secure, .kind = .nxdomain, .nsec3 = plain, .denial_zone = "example.lab" },
    .{ .name = "NSEC3: NXDOMAIN in the parent zone", .qname = "nope.lab", .want = .secure, .kind = .nxdomain, .nsec3 = plain, .denial_zone = "lab" },
    .{ .name = "NSEC3: wildcard answer", .qname = "foo.example.lab", .want = .secure, .nsec3 = plain, .denial_zone = "example.lab" },
    .{ .name = "NSEC3: wildcard NODATA", .qname = "foo.example.lab", .qtype = "MX", .tnum = 15, .want = .secure, .kind = .nodata, .nsec3 = plain, .denial_zone = "example.lab" },
    .{ .name = "NSEC3: altered A record", .qname = "www.example.lab", .want = .bogus, .kind = .none, .nsec3 = plain, .alter_a = true },
    .{ .name = "NSEC3: NODATA with a Type Bit Map altered after signing", .qname = "www.example.lab", .qtype = "MX", .tnum = 15, .want = .bogus, .kind = .none, .nsec3 = plain, .denial_zone = "example.lab", .tamper = .bitmap, .tamper_name = "www.example.lab" },
    .{ .name = "NSEC3: NXDOMAIN with the covering NSEC3 left out", .qname = "a.www.example.lab", .want = .bogus, .kind = .none, .nsec3 = plain, .denial_zone = "example.lab", .tamper = .drop_cover, .tamper_name = "a.www.example.lab" },
    .{ .name = "NSEC3: insecure delegation with its NSEC3 bitmap altered", .qname = "www.insecure.lab", .want = .bogus, .kind = .none, .nsec3 = plain, .tamper = .bitmap, .tamper_name = "insecure.lab" },

    // NSEC3 with Opt-Out.
    .{ .name = "NSEC3 Opt-Out: secure", .qname = "www.example.lab", .want = .secure, .nsec3 = optout },
    .{ .name = "NSEC3 Opt-Out: insecure delegation under the Opt-Out cover", .qname = "www.insecure.lab", .want = .insecure, .kind = .none, .nsec3 = optout },
    .{ .name = "NSEC3 Opt-Out: NODATA", .qname = "www.example.lab", .qtype = "MX", .tnum = 15, .want = .secure, .kind = .nodata, .nsec3 = optout, .denial_zone = "example.lab" },
    .{ .name = "NSEC3 Opt-Out: NXDOMAIN", .qname = "a.www.example.lab", .want = .insecure, .kind = .none, .nsec3 = optout, .denial_zone = "example.lab" },
    .{ .name = "NSEC3 Opt-Out: NXDOMAIN in the parent zone", .qname = "nope.lab", .want = .insecure, .kind = .none, .nsec3 = optout, .denial_zone = "lab" },
    .{ .name = "NSEC3 Opt-Out: wildcard answer (RFC 5155 §9.2: the next closer name is under an Opt-Out cover)", .qname = "foo.example.lab", .want = .insecure, .kind = .none, .nsec3 = optout, .denial_zone = "example.lab" },
    .{ .name = "NSEC3 Opt-Out: wildcard NODATA", .qname = "foo.example.lab", .qtype = "MX", .tnum = 15, .want = .insecure, .kind = .none, .nsec3 = optout, .denial_zone = "example.lab" },
    .{ .name = "NSEC3 Opt-Out: altered A record", .qname = "www.example.lab", .want = .bogus, .kind = .none, .nsec3 = optout, .alter_a = true },

    // NSEC3 iteration counts, on an NXDOMAIN proof (the one use of NSEC3 that libunbound shares with the walker for a
    // name inside a signed zone). RFC 9276 §3.2: a validator may treat any count above its own limit as insecure;
    // Appendix A: 100 is interoperable. Unbound's default limit for these keys is 150 (`val-nsec3-keysize-iterations`),
    // ours is 100 (`nsec3.max_nsec3_iterations`): the 101..150 band is a policy difference, measured here, and the rest
    // runs with Unbound's limit set to 100.
    iterNx(0, .secure, null),
    iterNx(100, .secure, null),
    iterNx(101, .insecure, null),
    iterNx(101, .insecure, .secure),
    iterNx(150, .insecure, .secure),
    iterNx(151, .insecure, null),
    iterNx(500, .insecure, null),
    iterNx(2501, .insecure, null),
    // A positive answer in a zone whose NSEC3 count is over the limit is secure: the RRSIG names the zone, and no NSEC3 is
    // read (RFC 9276 §3.2 is about processing NSEC3 records). An unsigned one still needs the proof label by label.
    .{ .name = "NSEC3: 200 iterations, positive answer", .qname = "www.example.lab", .want = .secure, .nsec3 = .{ .iterations = 200 } },
    .{ .name = "NSEC3: 200 iterations, signature stripped from the answer", .qname = "www.example.lab", .want = .insecure, .kind = .none, .nsec3 = .{ .iterations = 200 }, .strip_sig = true },
    .{ .name = "signature stripped from the answer", .qname = "www.example.lab", .want = .bogus, .kind = .none, .strip_sig = true },
    .{ .name = "NSEC3: signature stripped from the answer", .qname = "www.example.lab", .want = .bogus, .kind = .none, .nsec3 = plain, .strip_sig = true },
    .{ .name = "answer inside a child zone signed by the parent zone (above a real cut)", .qname = "up.example.lab", .want = .secure, .parent_signed = true },
};

fn iterNx(comptime n: u16, comptime want: Verdict, comptime differs: ?Verdict) Scenario {
    return .{
        .name = std.fmt.comptimePrint("NSEC3: {d} iterations, NXDOMAIN{s}", .{ n, if (differs != null) " (Unbound's default limit differs)" else "" }),
        .qname = "a.www.example.lab",
        .want = want,
        .kind = if (want == .secure) .nxdomain else .none,
        .nsec3 = .{ .iterations = n },
        .denial_zone = "example.lab",
        .unbound_max_iter = if (differs == null) 100 else null,
        .unbound_differs = differs,
    };
}

/// The zones of one scenario: root (K0 `rz0`, K1 `rz1`), `lab`, `example.lab`, and the unsigned `insecure.lab`.
const Zones = struct { rz0: Zone, rz1: Zone, tz: Zone, ez: Zone, iz: Zone };

fn signerList(w: *World, z: *const Zones, bits: u2) ![]const *const Zone {
    var list: std.ArrayList(*const Zone) = .empty;
    if (bits & 1 != 0) try list.append(w.arena, &z.rz0);
    if (bits & 2 != 0) try list.append(w.arena, &z.rz1);
    return list.items;
}

fn build(w: *World, sc: Scenario, z: *Zones) !void {
    const a = w.arena;
    const ns_a = [_][]const u8{&.{ 192, 0, 2, 53 }};
    const other = try newZone(a, "example.lab", 9);
    const rz = &z.rz0;
    const tz = &z.tz;
    const ez = &z.ez;
    const dnskey_signers = try signerList(w, z, sc.root.dnskey_signed_by);
    const root_signers = try signerList(w, z, sc.root.others_signed_by);
    const tz_s: []const *const Zone = &.{tz};
    const ez_s: []const *const Zone = &.{ez};

    // root: apex, ns, the cut to lab. The DNSKEY RRset holds the published keys; the other RRsets are signed as asked.
    var root_keys: std.ArrayList([]const u8) = .empty;
    if (sc.root.published & 1 != 0) try root_keys.append(a, z.rz0.dnskey);
    if (sc.root.published & 2 != 0) try root_keys.append(a, z.rz1.dnskey);
    try putReg(w, rz, "", 6, &.{try soaRdata(a, "")}, root_signers, null);
    try putReg(w, rz, "", 2, &.{try nameWire(a, "ns")}, root_signers, null);
    try putReg(w, rz, "", 48, root_keys.items, dnskey_signers, null);
    try putReg(w, rz, "ns", 1, &ns_a, root_signers, null);
    try putReg(w, rz, "lab", 2, &.{try nameWire(a, "ns.lab")}, &.{}, null);
    try putReg(w, rz, "lab", 43, &.{try dnssec.sign.encodeDs(a, "lab", tz.dnskey, rdata.Ds.digest_sha256)}, root_signers, null);
    try putReg(w, rz, "", 47, &.{try nsecRdata(a, "ns", &.{ 2, 6, 46, 47, 48 })}, root_signers, null);
    try putReg(w, rz, "ns", 47, &.{try nsecRdata(a, "lab", &.{ 1, 46, 47 })}, root_signers, null);
    try putReg(w, rz, "lab", 47, &.{try nsecRdata(a, "", &.{ 2, 43, 46, 47 })}, root_signers, null);

    // lab: apex, ns, the cut to example.lab (signed), the cut to insecure.lab (unsigned).
    try putReg(w, tz, "lab", 6, &.{try soaRdata(a, "lab")}, tz_s, null);
    try putReg(w, tz, "lab", 2, &.{try nameWire(a, "ns.lab")}, tz_s, null);
    try putReg(w, tz, "lab", 48, &.{tz.dnskey}, tz_s, null);
    try putReg(w, tz, "ns.lab", 1, &ns_a, tz_s, null);
    try putReg(w, tz, "example.lab", 2, &.{try nameWire(a, "ns.example.lab")}, &.{}, null);
    const ex_ds = try dnssec.sign.encodeDs(a, "example.lab", if (sc.wrong_ds) other.dnskey else ez.dnskey, rdata.Ds.digest_sha256);
    try putReg(w, tz, "example.lab", 43, &.{ex_ds}, tz_s, null);
    try putReg(w, tz, "insecure.lab", 2, &.{try nameWire(a, "ns.insecure.lab")}, &.{}, null);

    // example.lab: apex, ns, www (and a wildcard under NSEC3).
    try putReg(w, ez, "example.lab", 6, &.{try soaRdata(a, "example.lab")}, ez_s, null);
    try putReg(w, ez, "example.lab", 2, &.{try nameWire(a, "ns.example.lab")}, ez_s, null);
    try putReg(w, ez, "example.lab", 48, &.{ez.dnskey}, ez_s, null);
    try putReg(w, ez, "ns.example.lab", 1, &ns_a, ez_s, null);
    const www_a: []const u8 = if (sc.alter_a) &.{ 192, 0, 2, 66 } else &.{ 192, 0, 2, 1 };
    if (sc.alter_a) w.sign_raws = &.{&.{ 192, 0, 2, 1 }};
    try putReg(w, ez, "www.example.lab", 1, &.{www_a}, if (sc.strip_sig) &.{} else ez_s, null);
    if (sc.parent_signed) try putReg(w, ez, "up.example.lab", 1, &.{www_a}, tz_s, null);

    if (sc.nsec3) |cfg| {
        const t_name = sc.tamper_name;
        const in_lab = std.ascii.endsWithIgnoreCase(t_name, "insecure.lab") or std.ascii.eqlIgnoreCase(t_name, "nope.lab");
        // The wildcard and its expansion: `foo.example.lab` is the same RRset with another owner (RFC 4035 §5.3.3).
        const wild = [_][]const u8{&.{ 192, 0, 2, 3 }};
        w.sign_labels = 2;
        const wild_set = try put(w, ez, "*.example.lab", 1, &wild, ez_s);
        try w.reg("foo.example.lab", 1, .{ .records = try records(a, "foo.example.lab", 1, &wild), .rrsigs = wild_set.rrsigs });
        try nsec3Chain(w, tz, cfg, &.{
            .{ .name = "lab", .types = &.{ 2, 6, 46, 48, 51 } },
            .{ .name = "ns.lab", .types = &.{ 1, 46 } },
            .{ .name = "example.lab", .types = &.{ 2, 43, 46 } },
            .{ .name = "insecure.lab", .types = &.{2}, .unsigned_cut = true },
        }, if (in_lab) sc.tamper else .none, t_name);
        try nsec3Chain(w, ez, cfg, &.{
            .{ .name = "example.lab", .types = &.{ 2, 6, 46, 48, 51 } },
            .{ .name = "ns.example.lab", .types = &.{ 1, 46 } },
            .{ .name = "www.example.lab", .types = &.{ 1, 46 } },
            .{ .name = "*.example.lab", .types = &.{ 1, 46 } },
        }, if (in_lab) .none else sc.tamper, t_name);
    } else {
        try putReg(w, tz, "lab", 47, &.{try nsecRdata(a, "example.lab", &.{ 2, 6, 46, 47, 48 })}, tz_s, null);
        try putReg(w, tz, "example.lab", 47, &.{try nsecRdata(a, "insecure.lab", &.{ 2, 43, 46, 47 })}, tz_s, null);
        // insecure.lab: a delegation without DS: its NSEC, signed by the parent, answers the DS query.
        try putReg(w, tz, "insecure.lab", 47, &.{try nsecRdata(a, "ns.lab", &.{ 2, 46, 47 })}, tz_s, 43);
        try putReg(w, tz, "ns.lab", 47, &.{try nsecRdata(a, "lab", &.{ 1, 46, 47 })}, tz_s, null);
        try putReg(w, ez, "example.lab", 47, &.{try nsecRdata(a, "ns.example.lab", &.{ 2, 6, 46, 47, 48 })}, ez_s, null);
        try putReg(w, ez, "ns.example.lab", 47, &.{try nsecRdata(a, "www.example.lab", &.{ 1, 46, 47 })}, ez_s, null);
        // www's NSEC answers the DS query for www (not a cut).
        try putReg(w, ez, "www.example.lab", 47, &.{try nsecRdata(a, "example.lab", &.{ 1, 46, 47 })}, ez_s, 43);
    }

    // The unsigned zone below the cut.
    var tmp: World = .{ .arena = a };
    const iz = &z.iz;
    _ = try put(&tmp, iz, "insecure.lab", 6, &.{try soaRdata(a, "insecure.lab")}, &.{});
    _ = try put(&tmp, iz, "insecure.lab", 2, &.{try nameWire(a, "ns.insecure.lab")}, &.{});
    _ = try put(&tmp, iz, "ns.insecure.lab", 1, &ns_a, &.{});
    _ = try put(&tmp, iz, "www.insecure.lab", 1, &.{&.{ 192, 0, 2, 9 }}, &.{});
    try w.reg("www.insecure.lab", 1, .{ .records = try records(a, "www.insecure.lab", 1, &.{&.{ 192, 0, 2, 9 }}) });
}

fn verdictOfUnbound(out: []const u8) ?Verdict {
    if (std.mem.find(u8, out, "(secure)") != null) return .secure;
    if (std.mem.find(u8, out, "(insecure)") != null) return .insecure;
    if (std.mem.find(u8, out, "BOGUS") != null or std.mem.find(u8, out, "validation failure") != null or std.mem.find(u8, out, "SERVFAIL") != null) return .bogus;
    return null;
}

fn kindOfUnbound(out: []const u8) Kind {
    if (std.mem.find(u8, out, "NXDOMAIN") != null) return .nxdomain;
    if (std.mem.find(u8, out, " has no ") != null) return .nodata;
    if (std.mem.find(u8, out, " has address ") != null) return .answer;
    return .none;
}

const Mine = struct { verdict: Verdict, kind: Kind };

fn mapWalk(r: dnssec.ValidationResult) Verdict {
    return switch (r) {
        .secure => .secure,
        .insecure => .insecure,
        else => .bogus,
    };
}

/// The NSEC3 records of the zone `apex` whose RRset verifies under `key` (raw DNSKEY RDATA of the zone).
fn verifiedNsec3(w: *World, apex: []const u8, key: []const u8) ![]dnssec.nsec3.Nsec3Record {
    const a = w.arena;
    var out: std.ArrayList(dnssec.nsec3.Nsec3Record) = .empty;
    const dk = try rdata.parseDnskey(key);
    for ((try w.n3Zone(apex)).sets.items) |set| {
        var ok = false;
        for (set.rrsigs) |raw_sig| {
            const sig = try rdata.parseRrsig(a, raw_sig);
            const res = try dnssec.validate(a, set.records, sig, set.records[0].name, dk, .{ .dnskey_rdata = key }, .{ .now = now });
            if (res == .secure) ok = true;
        }
        if (!ok) continue;
        for (set.records) |r| {
            const parsed = try rdata.parseNsec3(r.data.unknown);
            const dot = std.mem.findScalar(u8, r.name, '.') orelse r.name.len;
            try out.append(a, .{ .owner_hash_label = r.name[0..dot], .rdata = parsed });
        }
    }
    return out.items;
}

fn mine(w: *World, sc: Scenario, z: *Zones, anchors: []const dnssec.chain.TrustAnchor) !Mine {
    const fetcher: dnssec.walk.Fetcher = .{ .context = w, .fetchFn = World.fetch };
    const opts: dnssec.walk.Options = .{ .now = now };
    const denial = sc.denial_zone orelse {
        const r = mapWalk(try dnssec.walk.validateRrset(w.arena, fetcher, anchors, sc.qname, sc.tnum, opts));
        return .{ .verdict = r, .kind = if (r == .secure) .answer else .none };
    };
    // The chain down to the zone's DNSKEY RRset first; then the NSEC3 proof over the records that verify under it.
    const zone_key = if (std.mem.eql(u8, denial, "lab")) z.tz.dnskey else z.ez.dnskey;
    const chain_v = mapWalk(try dnssec.walk.validateRrset(w.arena, fetcher, anchors, denial, rdata.rr_type.dnskey, opts));
    if (chain_v != .secure) return .{ .verdict = chain_v, .kind = .none };
    const set = try verifiedNsec3(w, denial, zone_key);
    if (set.len == 0) return .{ .verdict = .bogus, .kind = .none };
    const p = set[0].rdata;
    const r = dnssec.nsec3.proveDenial(sc.qname, sc.tnum, .{ .records = set }, p.salt, p.iterations);
    return switch (r) {
        .name_error => .{ .verdict = .secure, .kind = .nxdomain },
        .no_data => .{ .verdict = .secure, .kind = .nodata },
        // A wildcard answer: the expanded RRset itself must verify as well.
        .wildcard_answer => .{
            .verdict = mapWalk(try dnssec.walk.validateRrset(w.arena, fetcher, anchors, sc.qname, sc.tnum, opts)),
            .kind = .answer,
        },
        .insecure => .{ .verdict = .insecure, .kind = .none },
        .bogus => .{ .verdict = .bogus, .kind = .none },
    };
}

/// Returns the number of disagreements; prints and returns 0 when unbound-host is not installed.
pub fn run(arena: std.mem.Allocator, io: std.Io) !usize {
    const cwd = std.Io.Dir.cwd();
    for ([_][]const []const u8{ &.{ "unbound-host", "-h" }, &.{ "unshare", "--help" } }) |probe| {
        _ = std.process.run(arena, io, .{ .argv = probe }) catch {
            std.debug.print("interop-dnssec: {s} not found, walk against unbound skipped\n", .{probe[0]});
            return 0;
        };
    }
    var failures: usize = 0;
    var by_verdict: [3]usize = @splat(0);
    for (scenarios) |sc| {
        var world: World = .{ .arena = arena };
        var zones: Zones = .{
            .rz0 = try newZone(arena, "", 1),
            .rz1 = try newZone(arena, "", 11),
            .tz = try newZone(arena, "lab", 2),
            .ez = try newZone(arena, "example.lab", 3),
            .iz = try newZone(arena, "insecure.lab", 5),
        };
        try build(&world, sc, &zones);

        const dir = try arena.print("{s}/walk", .{work_dir});
        try cwd.createDirPath(io, dir);
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}/root.zone", .{dir}), .data = zones.rz0.text.items });
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}/test.zone", .{dir}), .data = zones.tz.text.items });
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}/example.zone", .{dir}), .data = zones.ez.text.items });
        try cwd.writeFile(io, .{ .sub_path = try arena.print("{s}/insecure.zone", .{dir}), .data = zones.iz.text.items });
        var conf: std.ArrayList(u8) = .empty;
        try conf.appendSlice(arena, "server:\n  verbosity: 0\n");
        if (sc.unbound_max_iter) |m| try conf.print(arena, "  val-nsec3-keysize-iterations: \"1024 {d} 2048 {d} 4096 {d}\"\n", .{ m, m, m });
        for ([_][2][]const u8{ .{ ".", "root.zone" }, .{ "lab.", "test.zone" }, .{ "example.lab.", "example.zone" }, .{ "insecure.lab.", "insecure.zone" } }) |zf| {
            try conf.print(arena, "auth-zone:\n  name: \"{s}\"\n  zonefile: \"{s}/{s}\"\n  for-upstream: yes\n  for-downstream: no\n  fallback-enabled: no\n", .{ zf[0], dir, zf[1] });
        }
        const conf_path = try arena.print("{s}/unbound.conf", .{dir});
        try cwd.writeFile(io, .{ .sub_path = conf_path, .data = conf.items });

        // The trust anchors: each key of `root.anchors`, as DNSKEY text for Unbound and as pinned keys for the walker.
        var argv: std.ArrayList([]const u8) = .empty;
        try argv.appendSlice(arena, &.{ "unshare", "-rn", "unbound-host", "-C", conf_path });
        var anchors: std.ArrayList(dnssec.chain.TrustAnchor) = .empty;
        for ([_]*const Zone{ &zones.rz0, &zones.rz1 }, 0..) |rk, bit| {
            if (sc.root.anchors >> @intCast(bit) & 1 == 0) continue;
            const b64 = std.base64.standard.Encoder.encode(try arena.alloc(u8, 44), &rk.kp.public_key.toBytes());
            try argv.appendSlice(arena, &.{ "-y", try arena.print(". DNSKEY 257 3 15 {s}", .{b64}) });
            try anchors.append(arena, .{ .dnskey_rdata = rk.dnskey });
        }
        try argv.appendSlice(arena, &.{ "-v", "-t", sc.qtype, sc.qname });
        const res = try std.process.run(arena, io, .{ .argv = argv.items });
        const theirs = verdictOfUnbound(res.stdout) orelse verdictOfUnbound(res.stderr);
        const their_kind = kindOfUnbound(res.stdout);

        const m = try mine(&world, sc, &zones, anchors.items);
        const want_theirs = sc.unbound_differs orelse sc.want;
        const kind_ok = sc.want != .secure or (m.kind == sc.kind and their_kind == sc.kind);
        const agree = theirs != null and theirs.? == want_theirs and m.verdict == sc.want and kind_ok;
        by_verdict[@backingInt(sc.want)] += 1;
        std.debug.print("interop-dnssec: walk vs unbound, {s}: walk {s}/{s}, unbound {s}/{s}, expected {s}/{s}{s} -> {s}\n", .{
            sc.name,
            @tagName(m.verdict),
            @tagName(m.kind),
            if (theirs) |t| @tagName(t) else "no verdict",
            @tagName(their_kind),
            @tagName(sc.want),
            @tagName(sc.kind),
            if (sc.unbound_differs != null) " (policy difference)" else "",
            if (agree) "ok" else "DISAGREE",
        });
        if (!agree) {
            failures += 1;
            std.debug.print("{s}{s}\n", .{ res.stdout, res.stderr });
        }
    }
    std.debug.print("interop-dnssec: walk vs unbound: {d} scenarios, {d} disagreements (expected secure {d}, insecure {d}, bogus {d})\n", .{ scenarios.len, failures, by_verdict[0], by_verdict[1], by_verdict[2] });
    return failures;
}
