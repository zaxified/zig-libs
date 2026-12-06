// SPDX-License-Identifier: MIT

//! `share_refresh` against the pinned upstream crate `cggmp24-key-refresh`, in both
//! directions (threshold_ecdsa `tools/cggmp24/README.md` § "P-B: share refresh").
//!
//! * Crate → Zig: `testdata/share_refresh.json` is written by `cggmp24-oracle
//!   refresh-fixtures` (`--features refresh`), never by hand. For (n, t) = (3, 2) and
//!   (5, 3), the Zig trusted dealer rebuilds the crate's input key shares and aux info from
//!   the same HashRng stream. Then every party is a Zig party on that party's crate stream,
//!   fed the crate's messages: its own messages, x*_i, X* and rid must be the crate's byte
//!   for byte. Tampered messages must be blamed on their sender. The crate's own signature
//!   with the refreshed shares must verify. The Zig refreshed shares sign with `sim` under
//!   the unchanged key, and old shares do not sign with new ones.
//! * Zig → crate: "share_refresh zig-only run" runs both shapes with Zig parties only, on
//!   other streams. With `CGGMP24_ZIG_TRANSCRIPT=<dir>` it writes `zig_refresh_<shape>.json`
//!   (crate serde) for `cggmp24-oracle refresh-reverse`. That mode replays every party with
//!   the crate against the Zig peers, checks tampered copies and signs with the Zig shares.

const std = @import("std");
const aux_info = @import("aux_info.zig");
const common = @import("common.zig");
const encode = @import("encode.zig");
const hashrng = @import("hashrng.zig");
const interop = @import("interop.zig");
const protocol = @import("protocol.zig");
const signing = @import("signing.zig");
const spof = @import("spof.zig");
const Sim = @import("sim.zig").Sim;
const testkit = @import("testkit");
const sr = @import("share_refresh.zig");
const Encoder = encode.Encoder;
const Int = @import("num.zig").Int;
const Value = std.json.Value;
const Writer = std.Io.Writer;
const testing = std.testing;
const CoreKeyShare = protocol.CoreKeyShare;
const AuxInfo = protocol.AuxInfo;

const json_bytes = @embedFile("testdata/share_refresh.json");
const message = "zig-libs threshold_ecdsa / cggmp24 interop v1";
const max_n = 5;

// ── fixture access ───────────────────────────────────────────────────────────────────

fn get(v: Value, keys: []const []const u8) Value {
    var cur = v;
    for (keys) |k| cur = cur.object.get(k) orelse std.debug.panic("share_refresh.json: missing key {s}", .{k});
    return cur;
}

fn at(v: Value, k: usize) Value {
    return v.array.items[k];
}

fn hexFixed(comptime n: usize, s: []const u8) [n]u8 {
    var out: [n]u8 = undefined;
    if (s.len != 2 * n) std.debug.panic("share_refresh.json: {d} hex digits, want {d}", .{ s.len, 2 * n });
    _ = std.fmt.hexToBytes(&out, s) catch @panic("share_refresh.json: bad hex");
    return out;
}

fn fixed(comptime n: usize, v: Value) [n]u8 {
    return hexFixed(n, v.string);
}

fn num(v: Value, k: []const u8) u16 {
    return @intCast(get(v, &.{k}).integer);
}

const StrSeed = struct {
    s: []const u8,
    pub fn encode(self: *const StrSeed, e: Encoder) void {
        e.leaf(self.s);
    }
};

/// `rand_hash::HashRng<Sha256, &str>` over `seed`, as a `std.Random`.
const Stream = struct {
    seed: StrSeed,
    g: hashrng.HashRng,

    fn init(self: *Stream, s: []const u8) std.Random {
        self.seed = .{ .s = s };
        self.g = hashrng.HashRng.init(.of(StrSeed, &self.seed));
        return std.Random.init(&self.g, hashrng.HashRng.fill);
    }
};

/// The crate's dealt key shares and aux info, rebuilt by the Zig dealer on the same stream.
const Dealt = struct {
    shares: [max_n]CoreKeyShare = undefined,
    aux: [max_n]AuxInfo = undefined,
    n: usize = 0,

    fn deinit(d: *Dealt) void {
        for (d.shares[0..d.n]) |*s| s.deinit();
        for (d.aux[0..d.n]) |*a| a.deinit();
    }
};

fn deal(alloc: std.mem.Allocator, root: Value, shape: Value, out: *Dealt) !void {
    const n = num(shape, "n");
    var pr: [max_n]aux_info.Primes = undefined;
    for (pr[0..n], 0..) |*p, j| {
        const v = at(get(root, &.{"primes"}), j);
        p.* = .{
            .p = try Int.fromHex(get(v, &.{"p"}).string),
            .q = try Int.fromHex(get(v, &.{"q"}).string),
            .hat_p = try Int.fromHex(get(v, &.{"hat_p"}).string),
            .hat_q = try Int.fromHex(get(v, &.{"hat_q"}).string),
        };
    }
    defer for (pr[0..n]) |*p| p.wipe();
    var st: Stream = undefined;
    const dealer: spof.TrustedDealer = .{ .n = n, .t = num(shape, "t") };
    try dealer.generateKeyShares(alloc, pr[0..n], st.init(get(shape, &.{"dealer_seed_str"}).string), out.shares[0..n], out.aux[0..n]);
    out.n = n;
    // the crate's input shares
    const input = get(shape, &.{"input"});
    for (out.shares[0..n], 0..) |*s, i| {
        try testing.expectEqualSlices(u8, &fixed(33, get(input, &.{"shared_public_key"})), &s.shared_public_key);
        try testing.expectEqualSlices(u8, &fixed(32, at(get(input, &.{"x"}), i)), &s.x);
        for (s.public_shares, 0..) |*p, k| try testing.expectEqualSlices(u8, &fixed(33, at(get(input, &.{"public_shares"}), k)), p);
    }
}

/// Every message of one crate run (`messages` in the fixture).
const Msgs = struct {
    n: usize,
    t: usize,
    r1: [max_n]sr.Round1 = undefined,
    ec: [max_n]sr.Echo = undefined,
    rid: [max_n][32]u8 = undefined,
    decommit: [max_n][32]u8 = undefined,
    s: [max_n][max_n][33]u8 = undefined,
    y: [max_n][max_n][33]u8 = undefined,
    a: [max_n][max_n][33]u8 = undefined,
    proofs: [max_n][max_n][32]u8 = undefined,
    /// uni[from][to] = c sent by `from` to `to`.
    uni: [max_n][max_n][32]u8 = undefined,

    fn load(shape: Value) Msgs {
        const m = get(shape, &.{"messages"});
        var r: Msgs = .{ .n = num(shape, "n"), .t = num(shape, "t") };
        for (0..r.n) |j| {
            r.r1[j] = .{ .commitment = fixed(32, at(get(m, &.{"round1"}), j)) };
            r.ec[j] = .{ .hash = fixed(32, at(get(m, &.{"echo"}), j)) };
            const d = at(get(m, &.{"round2"}), j);
            r.rid[j] = fixed(32, get(d, &.{"rid"}));
            r.decommit[j] = fixed(32, get(d, &.{"decommit"}));
            for (0..r.t - 1) |k| {
                r.s[j][k] = fixed(33, at(get(d, &.{"s_points"}), k));
                r.a[j][k] = fixed(33, at(get(d, &.{"sch_commits"}), k));
                r.proofs[j][k] = fixed(32, at(at(get(m, &.{"round3_broadcast"}), j), k));
            }
            for (0..r.n - 1) |k| r.y[j][k] = fixed(33, at(get(d, &.{"y_points"}), k));
            for (0..r.n) |k| {
                if (k != j) r.uni[j][k] = fixed(32, at(at(get(m, &.{"round3_unicast"}), j), k));
            }
        }
        return r;
    }

    fn round2(m: *const Msgs, j: usize) sr.Round2 {
        return .{ .rid = m.rid[j], .s_points = m.s[j][0 .. m.t - 1], .y_points = m.y[j][0 .. m.n - 1], .sch_commits = m.a[j][0 .. m.t - 1], .decommit = m.decommit[j] };
    }

    fn broadcast(m: *const Msgs, j: usize) sr.Round3Broadcast {
        return .{ .sch_proofs = m.proofs[j][0 .. m.t - 1] };
    }
};

/// A message changed in transit (or a party that sends a short list).
const Tamper = union(enum) {
    none,
    short_s_points: usize,
    short_proofs: usize,
};

/// Party `p`'s view over `m` (its own slots are ignored): echo, round 2, round 3 (own
/// proofs and unicasts into `proofs` / `unis`), finish.
fn drive(p: *sr.Party, m: *const Msgs, tamper: Tamper, proofs: *[max_n][32]u8, unis: *[max_n]sr.Round3Unicast, out: *CoreKeyShare) sr.Error![32]u8 {
    const n = m.n;
    _ = try p.echo(m.r1[0..n]);
    _ = try p.round2(m.ec[0..n]);
    var d: [max_n]sr.Round2 = undefined;
    for (d[0..n], 0..) |*x, j| x.* = m.round2(j);
    if (tamper == .short_s_points) d[tamper.short_s_points].s_points.len -= 1;
    try p.round3(d[0..n], proofs[0 .. m.t - 1], unis[0..n]);
    var b: [max_n]sr.Round3Broadcast = undefined;
    for (b[0..n], 0..) |*x, j| x.* = m.broadcast(j);
    if (tamper == .short_proofs) b[tamper.short_proofs].sch_proofs.len -= 1;
    var u: [max_n]sr.Round3Unicast = undefined;
    for (u[0..n], 0..) |*x, j| x.* = .{ .c = m.uni[j][p.i] };
    return p.finish(b[0..n], u[0..n], out);
}

fn initParty(alloc: std.mem.Allocator, shape: Value, share: *const CoreKeyShare, st: *Stream, p: *sr.Party) !void {
    const seed = at(get(shape, &.{"party_seed_strs"}), share.i).string;
    try sr.Party.init(alloc, share, get(shape, &.{"execution_id"}).string, st.init(seed), p);
}

/// Party i's whole view, byte for byte against the crate.
fn viewExact(alloc: std.mem.Allocator, shape: Value, m: *const Msgs, share: *const CoreKeyShare, out: *CoreKeyShare) !void {
    const i = share.i;
    var st: Stream = undefined;
    var p: sr.Party = undefined;
    try initParty(alloc, shape, share, &st, &p);
    defer p.deinit();
    try testing.expectEqual(@as(u16, @intCast(m.n)), p.n);
    try testing.expectEqualSlices(u8, &m.r1[i].commitment, &p.round1().commitment);
    var proofs: [max_n][32]u8 = undefined;
    var unis: [max_n]sr.Round3Unicast = undefined;
    const rid = try drive(&p, m, .none, &proofs, &unis, out);
    try testing.expectEqualSlices(u8, &m.ec[i].hash, &p.echo_hash);
    // own decommitment = the crate's (rid_i, S, Y, A, u_i)
    const own = m.round2(i);
    try testing.expectEqualSlices(u8, &own.rid, &p.own.rid);
    try testing.expectEqualSlices(u8, &own.decommit, &p.own.decommit);
    for (own.s_points, p.own.s_points) |x, y| try testing.expectEqualSlices(u8, &x, &y);
    for (own.y_points, p.own.y_points) |x, y| try testing.expectEqualSlices(u8, &x, &y);
    for (own.sch_commits, p.own.sch_commits) |x, y| try testing.expectEqualSlices(u8, &x, &y);
    for (0..m.t - 1) |k| try testing.expectEqualSlices(u8, &m.proofs[i][k], &proofs[k]);
    for (0..m.n) |j| {
        if (j != i) try testing.expectEqualSlices(u8, &m.uni[i][j], &unis[j].c);
    }
    const o = at(get(shape, &.{"outputs"}), i);
    try testing.expectEqualSlices(u8, &fixed(32, get(o, &.{"rid"})), &rid);
    try testing.expectEqualSlices(u8, &fixed(32, get(o, &.{"x_star"})), &out.x);
    for (out.public_shares, 0..) |*x, k| try testing.expectEqualSlices(u8, &fixed(33, at(get(o, &.{"public_shares"}), k)), x);
    try testing.expectEqualSlices(u8, &share.shared_public_key, &out.shared_public_key);
    try testing.expectEqual(share.t, out.t);
    try testing.expectEqual(share.i, out.i);
    try testing.expect(!std.mem.eql(u8, &share.x, &out.x));
    try testing.expectEqual(sr.Stage.done, p.stage);
}

/// Party i's view over a tampered copy: the expected error, blaming `culprit` only.
fn viewBlame(alloc: std.mem.Allocator, shape: Value, m: *const Msgs, tamper: Tamper, share: *const CoreKeyShare, culprit: usize, want: sr.Error) !void {
    var st: Stream = undefined;
    var p: sr.Party = undefined;
    try initParty(alloc, shape, share, &st, &p);
    defer p.deinit();
    var proofs: [max_n][32]u8 = undefined;
    var unis: [max_n]sr.Round3Unicast = undefined;
    var out: CoreKeyShare = undefined;
    if (drive(&p, m, tamper, &proofs, &unis, &out)) |_| {
        out.deinit();
        return error.TestUnexpectedResult;
    } else |e| try testing.expectEqual(want, e);
    try testing.expectEqual(protocol.bit(culprit), p.blame);
    // an abort is final: secrets wiped, no step can be retried
    try testing.expectEqual(sr.Stage.failed, p.stage);
    try testing.expect(std.mem.allEqual(u8, &p.x, 0));
    try testing.expect(std.mem.allEqual(u8, std.mem.sliceAsBytes(p.coefs), 0));
    try testing.expectError(error.WrongStage, p.finish(&.{}, &.{}, &out));
}

fn scalarPlusOne(s: *const [32]u8) [32]u8 {
    var one: [32]u8 = @splat(0);
    one[31] = 1;
    const a = protocol.Fq.fromBytes(s.*, .big) catch @panic("non-canonical");
    return a.add(protocol.Fq.fromBytes(one, .big) catch unreachable).toBytes(.big);
}

fn sharesSecretKey(shares: []const CoreKeyShare) ![32]u8 {
    var ptrs: [max_n]*const CoreKeyShare = undefined;
    for (shares, 0..) |*s, k| ptrs[k] = s;
    var sk: [32]u8 = undefined;
    try spof.reconstructSecretKey(ptrs[0..shares.len], &sk);
    return sk;
}

test "share_refresh: crate → Zig, every party's view byte-exact, blame, signing with the refreshed shares (n3t2, n5t3)" {
    const alloc = testing.allocator;
    const parsed = try std.json.parseFromSlice(Value, alloc, json_bytes, .{});
    defer parsed.deinit();
    const root = parsed.value;
    try testing.expectEqualStrings(sr.upstream_rev, get(root, &.{ "upstream", "rev" }).string);
    for (get(root, &.{"shapes"}).array.items) |shape| {
        const n = num(shape, "n");
        var dealt: Dealt = .{};
        try deal(alloc, root, shape, &dealt);
        defer dealt.deinit();
        const m = Msgs.load(shape);

        var new: [max_n]CoreKeyShare = undefined;
        var done: usize = 0;
        defer for (new[0..done]) |*s| s.deinit();
        for (0..n) |i| {
            try viewExact(alloc, shape, &m, &dealt.shares[i], &new[i]);
            done += 1;
        }
        // the key is unchanged; old and new shares are of different generations
        try testing.expectEqualSlices(u8, &(try sharesSecretKey(dealt.shares[0..n])), &(try sharesSecretKey(new[0..n])));
        const mixed = [_]*const CoreKeyShare{ &dealt.shares[0], &new[1], &new[2] };
        var sk: [32]u8 = undefined;
        try testing.expectError(error.DifferentKeyShares, spof.reconstructSecretKey(&mixed, &sk));

        // blame, in the view of the last party, culprit = party 1
        const viewer = &dealt.shares[n - 1];
        const culprit: usize = 1;
        {
            var x = m;
            x.ec[culprit].hash[0] ^= 1;
            try viewBlame(alloc, shape, &x, .none, viewer, culprit, error.Round1NotReliable);
        }
        {
            var x = m;
            x.decommit[culprit][31] ^= 1;
            try viewBlame(alloc, shape, &x, .none, viewer, culprit, error.InvalidDecommitment);
        }
        {
            var x = m;
            x.y[culprit][0][1] ^= 1; // Y_{1,0}: off the curve or another point, either way refused
            try viewBlame(alloc, shape, &x, .none, viewer, culprit, error.InvalidDecommitment);
        }
        try viewBlame(alloc, shape, &m, .{ .short_s_points = culprit }, viewer, culprit, error.InvalidDecommitment);
        {
            var x = m;
            x.uni[culprit][n - 1] = scalarPlusOne(&x.uni[culprit][n - 1]);
            try viewBlame(alloc, shape, &x, .none, viewer, culprit, error.InvalidMaskedShare);
        }
        {
            var x = m;
            x.uni[culprit][n - 1] = @splat(0xff); // ≥ q: not a canonical scalar
            try viewBlame(alloc, shape, &x, .none, viewer, culprit, error.InvalidMaskedShare);
        }
        {
            var x = m;
            x.proofs[culprit][m.t - 2] = scalarPlusOne(&x.proofs[culprit][m.t - 2]);
            try viewBlame(alloc, shape, &x, .none, viewer, culprit, error.InvalidSchnorrProof);
        }
        try viewBlame(alloc, shape, &m, .{ .short_proofs = culprit }, viewer, culprit, error.InvalidSchnorrProof);

        // the crate signed with its refreshed shares: the signature verifies under the key
        const cs = get(shape, &.{ "crate_signing", "signature" });
        const sig: signing.Signature = .{ .r = fixed(32, get(cs, &.{"r"})), .s = fixed(32, get(cs, &.{"s"})) };
        const data: signing.AnyDataToSign = .{ .data = signing.DataToSign.digest(message) };
        try testing.expect(signing.verify(&dealt.shares[0].shared_public_key, data, &sig));

        // the Zig refreshed shares sign with `sim` (aux info unchanged), n3t2 only: Paillier
        // work of a signing run is the expensive part of this test
        if (n == 3) {
            var prng = std.Random.DefaultPrng.init(0x5f5e_7e5f);
            var sim: Sim = .{ .allocator = alloc, .random = prng.random() };
            const signers = [_]u16{ 2, 0 };
            const got = try sim.sign("zig-libs dkg share_refresh test: sign after refresh", &signers, new[0..n], dealt.aux[0..n], data, .{});
            try testing.expect(signing.verify(&dealt.shares[0].shared_public_key, data, &got));
            // signer 2 refreshed, signer 0 not: the run fails
            var mix: [3]CoreKeyShare = .{ dealt.shares[0], new[1], new[2] };
            if (sim.sign("zig-libs dkg share_refresh test: old with new", &signers, &mix, dealt.aux[0..n], data, .{})) |_| {
                return error.TestUnexpectedResult;
            } else |_| try testing.expect(sim.failure != null);
        }
    }
}

test "share_refresh: refusals before any work" {
    const alloc = testing.allocator;
    const parsed = try std.json.parseFromSlice(Value, alloc, json_bytes, .{});
    defer parsed.deinit();
    const shape = at(get(parsed.value, &.{"shapes"}), 0);
    // a dealt share without aux (the refresh needs none)
    var shares: [3]CoreKeyShare = undefined;
    var st: Stream = undefined;
    const dealer: spof.TrustedDealer = .{ .n = 3, .t = 2 };
    try dealer.generateCoreShares(alloc, st.init("zig-libs dkg share_refresh test: core"), &shares);
    defer for (&shares) |*s| s.deinit();
    var p: sr.Party = undefined;
    var bad = shares[0];
    bad.x[31] ^= 1; // x·G ≠ X_0
    try testing.expectError(error.InvalidKeyShare, sr.Party.init(alloc, &bad, "sid", st.init("a"), &p));
    try testing.expectError(error.InvalidInput, sr.Party.init(alloc, &shares[0], &(@as([257]u8, @splat('x'))), st.init("a"), &p));
    try initParty(alloc, shape, &shares[0], &st, &p);
    defer p.deinit();
    try testing.expectError(error.WrongStage, p.round2(&.{}));
    try testing.expectError(error.InvalidInput, p.echo(&.{}));
    var out: CoreKeyShare = undefined;
    try testing.expectError(error.WrongStage, p.finish(&.{}, &.{}, &out));
}

// ── crate serde JSON (the wire format of the upstream crate) ──────────────────────────

const Json = struct {
    w: *Writer,

    fn hex(j: Json, b: []const u8) !void {
        const digits = "0123456789abcdef";
        for (b) |x| {
            try j.w.writeByte(digits[x >> 4]);
            try j.w.writeByte(digits[x & 15]);
        }
    }

    fn hexStr(j: Json, b: []const u8) !void {
        try j.w.writeByte('"');
        try j.hex(b);
        try j.w.writeByte('"');
    }

    /// generic-ec `Point` (human-readable serde): uncompressed SEC1, the identity as "00".
    fn point(j: Json, p: *const [33]u8) !void {
        try j.w.writeAll("{\"curve\":\"secp256k1\",\"point\":\"");
        const q = protocol.point(p) catch unreachable;
        if (common.isIdentity(q)) try j.w.writeAll("00") else try j.hex(&q.toUncompressedSec1());
        try j.w.writeAll("\"}");
    }

    fn points(j: Json, ps: []const [33]u8) !void {
        try j.w.writeByte('[');
        for (ps, 0..) |*p, k| {
            if (k > 0) try j.w.writeByte(',');
            try j.point(p);
        }
        try j.w.writeByte(']');
    }

    fn scalar(j: Json, s: *const [32]u8) !void {
        try j.w.writeAll("{\"curve\":\"secp256k1\",\"scalar\":\"");
        try j.hex(s);
        try j.w.writeAll("\"}");
    }

    // The crate's `threshold::Msg` enum, externally tagged; HexOrBin fields as hex strings.

    fn round1(j: Json, m: *const sr.Round1) !void {
        try j.w.writeAll("{\"Round1\":{\"commitment\":");
        try j.hexStr(&m.commitment);
        try j.w.writeAll("}}");
    }

    fn echo(j: Json, m: *const sr.Echo) !void {
        try j.w.writeAll("{\"ReliabilityCheck\":{\"hash\":");
        try j.hexStr(&m.hash);
        try j.w.writeAll("}}");
    }

    fn round2(j: Json, m: *const sr.Round2) !void {
        try j.w.writeAll("{\"Round2\":{\"rid\":");
        try j.hexStr(&m.rid);
        try j.w.writeAll(",\"s_points\":");
        try j.points(m.s_points);
        try j.w.writeAll(",\"y_points\":");
        try j.points(m.y_points);
        try j.w.writeAll(",\"sch_commits\":");
        try j.points(m.sch_commits);
        try j.w.writeAll(",\"decommit\":");
        try j.hexStr(&m.decommit);
        try j.w.writeAll("}}");
    }

    fn round3b(j: Json, m: *const sr.Round3Broadcast) !void {
        try j.w.writeAll("{\"Round3Broadcast\":{\"sch_proofs\":[");
        for (m.sch_proofs, 0..) |*s, k| {
            if (k > 0) try j.w.writeByte(',');
            try j.scalar(s);
        }
        try j.w.writeAll("]}}");
    }

    fn round3u(j: Json, m: *const sr.Round3Unicast) !void {
        try j.w.writeAll("{\"Round3Unicast\":{\"c\":");
        try j.scalar(&m.c);
        try j.w.writeAll("}}");
    }
};

fn jsonEql(a: Value, b: Value) bool {
    switch (a) {
        .object => |o| {
            if (b != .object or b.object.count() != o.count()) return false;
            var it = o.iterator();
            while (it.next()) |e| {
                const other = b.object.get(e.key_ptr.*) orelse return false;
                if (!jsonEql(e.value_ptr.*, other)) return false;
            }
            return true;
        },
        .array => |x| {
            if (b != .array or b.array.items.len != x.items.len) return false;
            for (x.items, b.array.items) |p, q| if (!jsonEql(p, q)) return false;
            return true;
        },
        .string => |s| return b == .string and std.mem.eql(u8, s, b.string),
        .integer => |x| return b == .integer and x == b.integer,
        .bool => |x| return b == .bool and x == b.bool,
        .null => return b == .null,
        else => return false,
    }
}

/// One transcript entry of the crate's run, rewritten by the Zig writer from `m`.
fn writeEntry(j: Json, m: *const Msgs, from: usize, to: ?usize, variant: []const u8) !void {
    if (std.mem.eql(u8, variant, "Round1")) {
        try j.round1(&m.r1[from]);
    } else if (std.mem.eql(u8, variant, "ReliabilityCheck")) {
        try j.echo(&m.ec[from]);
    } else if (std.mem.eql(u8, variant, "Round2")) {
        try j.round2(&m.round2(from));
    } else if (std.mem.eql(u8, variant, "Round3Broadcast")) {
        try j.round3b(&m.broadcast(from));
    } else if (std.mem.eql(u8, variant, "Round3Unicast")) {
        try j.round3u(&.{ .c = m.uni[from][to.?] });
    } else return error.UnknownVariant;
}

test "share_refresh: the Zig writer reproduces the crate's serde JSON of every message" {
    const alloc = testing.allocator;
    const parsed = try std.json.parseFromSlice(Value, alloc, json_bytes, .{});
    defer parsed.deinit();
    for (get(parsed.value, &.{"shapes"}).array.items) |shape| {
        const m = Msgs.load(shape);
        for (get(shape, &.{"transcript"}).array.items) |r| {
            const from: usize = @intCast(get(r, &.{"from"}).integer);
            const to: ?usize = if (get(r, &.{"to"}) == .integer) @intCast(get(r, &.{"to"}).integer) else null;
            const msg = get(r, &.{"msg"});
            var it = msg.object.iterator();
            const variant = it.next().?.key_ptr.*;
            var aw: Writer.Allocating = .init(alloc);
            defer aw.deinit();
            try writeEntry(.{ .w = &aw.writer }, &m, from, to, variant);
            const mine = try std.json.parseFromSlice(Value, alloc, aw.written(), .{});
            defer mine.deinit();
            try testing.expect(jsonEql(mine.value, msg));
        }
    }
}

// ── Zig → crate ──────────────────────────────────────────────────────────────────────

/// All `n` parties of a refresh in lockstep, recording every message in crate serde.
fn zigRun(alloc: std.mem.Allocator, shape: Value, shares: []const CoreKeyShare, sid: []const u8, seeds: []const []const u8, rec: *Writer, out: []CoreKeyShare, rids: [][32]u8) !void {
    const n = shares.len;
    const t: usize = shares[0].t;
    _ = shape;
    var st: [max_n]Stream = undefined;
    var parties: [max_n]sr.Party = undefined;
    var inited: usize = 0;
    defer for (parties[0..inited]) |*p| p.deinit();
    for (parties[0..n], 0..) |*p, i| {
        try sr.Party.init(alloc, &shares[i], sid, st[i].init(seeds[i]), p);
        inited += 1;
    }
    var seq: usize = 0;
    const R = struct {
        fn entry(w: *Writer, s: *usize, from: usize, to: ?usize) !Json {
            if (s.* > 0) try w.writeByte(',');
            try w.print("{{\"seq\":{d},\"from\":{d},\"to\":", .{ s.*, from });
            if (to) |x| try w.print("{d}", .{x}) else try w.writeAll("\"all\"");
            try w.writeAll(",\"msg\":");
            s.* += 1;
            return .{ .w = w };
        }
    };
    var r1: [max_n]sr.Round1 = undefined;
    for (parties[0..n], r1[0..n], 0..) |*p, *m, i| {
        m.* = p.round1();
        try (try R.entry(rec, &seq, i, null)).round1(m);
        try rec.writeByte('}');
    }
    var ec: [max_n]sr.Echo = undefined;
    for (parties[0..n], ec[0..n], 0..) |*p, *m, i| {
        m.* = try p.echo(r1[0..n]);
        try (try R.entry(rec, &seq, i, null)).echo(m);
        try rec.writeByte('}');
    }
    var d: [max_n]sr.Round2 = undefined;
    for (parties[0..n], d[0..n], 0..) |*p, *m, i| {
        m.* = try p.round2(ec[0..n]);
        try (try R.entry(rec, &seq, i, null)).round2(m);
        try rec.writeByte('}');
    }
    var proofs: [max_n][max_n][32]u8 = undefined;
    var unis: [max_n][max_n]sr.Round3Unicast = undefined;
    for (parties[0..n], 0..) |*p, i| {
        try p.round3(d[0..n], proofs[i][0 .. t - 1], unis[i][0..n]);
        try (try R.entry(rec, &seq, i, null)).round3b(&.{ .sch_proofs = proofs[i][0 .. t - 1] });
        try rec.writeByte('}');
        for (0..n) |j| {
            if (j == i) continue;
            try (try R.entry(rec, &seq, i, j)).round3u(&unis[i][j]);
            try rec.writeByte('}');
        }
    }
    var done: usize = 0;
    errdefer for (out[0..done]) |*o| o.deinit();
    for (parties[0..n], 0..) |*p, i| {
        var b: [max_n]sr.Round3Broadcast = undefined;
        var u: [max_n]sr.Round3Unicast = undefined;
        for (0..n) |j| {
            b[j] = .{ .sch_proofs = proofs[j][0 .. t - 1] };
            u[j] = unis[j][i];
        }
        rids[i] = try p.finish(b[0..n], u[0..n], &out[i]);
        done += 1;
    }
}

test "share_refresh zig-only run: n3t2, n5t3 (crate serde transcripts for the oracle's refresh-reverse mode)" {
    const alloc = testing.allocator;
    const parsed = try std.json.parseFromSlice(Value, alloc, json_bytes, .{});
    defer parsed.deinit();
    const root = parsed.value;
    var dir: ?std.Io.Dir = null;
    defer if (dir) |x| x.close(testing.io);
    if (testkit.getEnv("CGGMP24_ZIG_TRANSCRIPT")) |path| dir = try std.Io.Dir.cwd().openDir(testing.io, path, .{});

    for (get(root, &.{"shapes"}).array.items) |shape| {
        const n = num(shape, "n");
        const t = num(shape, "t");
        const name = get(shape, &.{"name"}).string;
        var dealt: Dealt = .{};
        try deal(alloc, root, shape, &dealt);
        defer dealt.deinit();

        var sid_buf: [64]u8 = undefined;
        const sid = try std.mem.print(&sid_buf, "zig-libs dkg share_refresh zig run: {s}", .{name});
        var seed_buf: [max_n][64]u8 = undefined;
        var seeds: [max_n][]const u8 = undefined;
        for (0..n) |i| seeds[i] = try std.mem.print(&seed_buf[i], "zig-libs dkg share_refresh zig run: {s} party {d}", .{ name, i });

        var aw: Writer.Allocating = .init(alloc);
        defer aw.deinit();
        const w = &aw.writer;
        try w.print("{{\"generator\":\"modules/threshold_ecdsa src/share_refresh_test.zig\",\"upstream_rev\":\"{s}\",\"n\":{d},\"t\":{d},\"execution_id\":\"{s}\",\"dealer_seed_str\":\"{s}\",\"party_seed_strs\":[", .{ sr.upstream_rev, n, t, sid, get(shape, &.{"dealer_seed_str"}).string });
        for (seeds[0..n], 0..) |s, i| {
            if (i > 0) try w.writeByte(',');
            try w.print("\"{s}\"", .{s});
        }
        try w.writeAll("],\"input_shared_public_key\":");
        try (Json{ .w = w }).hexStr(&dealt.shares[0].shared_public_key);
        try w.writeAll(",\"transcript\":[");
        var new: [max_n]CoreKeyShare = undefined;
        var rids: [max_n][32]u8 = undefined;
        try zigRun(alloc, shape, dealt.shares[0..n], sid, seeds[0..n], w, new[0..n], rids[0..n]);
        defer for (new[0..n]) |*s| s.deinit();
        try w.writeAll("],\"outputs\":[");
        for (new[0..n], 0..) |*s, i| {
            if (i > 0) try w.writeByte(',');
            try interop.writeSecret(w, s);
        }
        try w.writeAll("],\"rids\":[");
        for (rids[0..n], 0..) |*r, i| {
            if (i > 0) try w.writeByte(',');
            try (Json{ .w = w }).hexStr(r);
        }
        try w.writeAll("]}");

        // every party agrees; the key is unchanged; every share changed
        for (new[0..n], rids[0..n], 0..) |*s, *r, i| {
            try testing.expectEqualSlices(u8, &rids[0], r);
            try testing.expectEqualSlices(u8, &dealt.shares[i].shared_public_key, &s.shared_public_key);
            for (s.public_shares, new[0].public_shares) |x, y| try testing.expectEqualSlices(u8, &x, &y);
            try testing.expect(!std.mem.eql(u8, &dealt.shares[i].x, &s.x));
            try s.validate();
        }
        try testing.expectEqualSlices(u8, &(try sharesSecretKey(dealt.shares[0..n])), &(try sharesSecretKey(new[0..n])));
        // t of the new shares are enough, as before
        try testing.expectEqualSlices(u8, &(try sharesSecretKey(dealt.shares[0..n])), &(try sharesSecretKey(new[n - t .. n])));

        const data = aw.written();
        const check = try std.json.parseFromSlice(Value, alloc, data, .{});
        check.deinit();
        if (dir) |x| {
            var name_buf: [64]u8 = undefined;
            try x.writeFile(testing.io, .{ .sub_path = try std.mem.print(&name_buf, "zig_refresh_{s}.json", .{name}), .data = data });
        }
    }
}
