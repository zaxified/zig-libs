// SPDX-License-Identifier: MIT
//! Differential tests against python-twomemo 2.1.0 (`tools/twomemo`, see its README).
//!
//! Default: REPLAY the committed fixtures in `testdata/twomemo/<scenario>/`. Each scenario is a
//! conversation of five stages, twomemo on one side and this module on the other:
//!
//!   a  (twomemo = Alice, Zig = Bob)    0_zig 1_voz 2_zig 3_voz 4_zig
//!   b  (Zig = Alice, twomemo = Bob)    0_voz 1_zig 2_voz 3_zig 4_voz
//!   c  (twomemo = Alice, Zig = Bob)    0_zig 1_voz 2_zig 3_voz          skipped-key eviction
//!   d  (Zig = Alice, twomemo = Bob)    0_voz 1_zig 2_voz 3_zig          skipped-key eviction (live only)
//!
//! Alice's first three messages are key exchanges delivered out of order (the LAST sent arrives first
//! and builds the session); Bob answers with an empty OMEMO message and two payload messages
//! (delivered reordered); Alice then sends three plain messages, Bob one more. The Zig side of a
//! replay takes the state it committed (device, session) and decrypts what twomemo made: known-answer
//! tests with fixed keys. The Zig-made messages in the fixtures were accepted by twomemo when they were
//! generated.
//!
//! c and d: after a confirmed session the sender makes 1801 messages of one sending chain and keeps
//! eight. The receiver gets k=900 (900 keys skipped), k=1800 (899 more: 1799 > 1000 stored, so the 799
//! oldest, k 0..798, are evicted FIFO), then k=0 and 798 (must be REFUSED), 799, 899, 901, 1799 (must
//! be accepted: the 1000 newest) and k=900 again (consumed: refused). The refusals are in the fixture
//! (`fail`, parallel to `order`). c replays by default (Zig receiver against twomemo's messages); d
//! (twomemo receiver, Zig sender) needs the live run: its fixtures would only be Zig's own output.
//!
//! LIVE (`OMEMO_INTEROP_LIVE=<abs path of tools/twomemo>`, after `setup.sh`): runs both scenarios end
//! to end, spawning `stage.sh` for twomemo's stages. It writes its exchange into
//! `OMEMO_INTEROP_OUT` (absolute; default `.zig-cache/omemo-live` of the repo), never into the source
//! tree: to refresh the committed fixtures, point `OMEMO_INTEROP_OUT` at `src/testdata/twomemo`.
//! Needs `--fresh` with `scripts/modtest`.

const std = @import("std");
const testing = std.testing;
const omemo = @import("root.zig");

const Device = omemo.Device;
const Session = omemo.Session;
const payload = omemo.payload;
const a = testing.allocator;
const b64 = std.base64.standard;

const JMsg = struct { kex: bool, key: []const u8, payload: ?[]const u8 = null, pt: ?[]const u8 = null };
const JKey = struct { id: u32, key: []const u8 };
const JBundle = struct { ik: []const u8, spk: JKey, spks: []const u8, prekeys: []const JKey };
const Doc = struct {
    /// parallel to `order`: the delivery must be refused (an evicted or consumed skipped key)
    fail: ?[]const bool = null,
    bundle: ?JBundle = null,
    alice_ik: ?[]const u8 = null,
    pk_id: ?u32 = null,
    msgs: []const JMsg = &.{},
    order: []const usize = &.{},
    state: ?[]const u8 = null,
};

const Env = struct {
    io: std.Io,
    scn: []const u8,
    /// live: the fixture directory (read and written); null: replay the embedded copies
    dir: ?[]const u8,
};

fn embedded(comptime scn: []const u8, comptime file: []const u8) []const u8 {
    return @embedFile("testdata/twomemo/" ++ scn ++ "/" ++ file);
}

fn rawFixture(env: Env, file: []const u8) ![]u8 {
    if (env.dir) |d| {
        const path = try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ d, env.scn, file });
        defer a.free(path);
        return std.Io.Dir.cwd().readFileAlloc(env.io, path, a, .limited(1 << 22));
    }
    inline for (.{ "a", "b", "c" }) |s| {
        if (std.mem.eql(u8, s, env.scn)) {
            const names = comptime switch (s[0]) {
                'a' => .{ "0_zig", "1_voz", "2_zig", "3_voz", "4_zig" },
                'b' => .{ "0_voz", "1_zig", "2_voz", "3_zig", "4_voz" },
                else => .{ "0_zig", "1_voz", "2_zig", "3_voz" },
            };
            inline for (names) |f| {
                if (std.mem.eql(u8, f ++ ".json", file)) return a.dupe(u8, embedded(s, f ++ ".json"));
            }
        }
    }
    return error.NoSuchFixture;
}

fn load(env: Env, file: []const u8) !std.json.Parsed(Doc) {
    const raw = try rawFixture(env, file);
    defer a.free(raw);
    return std.json.parseFromSlice(Doc, a, raw, .{ .ignore_unknown_fields = true, .allocate = .alloc_always });
}

fn store(env: Env, file: []const u8, doc: Doc) !void {
    const text = try std.json.Stringify.valueAlloc(a, doc, .{ .whitespace = .indent_2, .emit_null_optional_fields = false });
    defer a.free(text);
    const path = try std.fmt.allocPrint(a, "{s}/{s}/{s}", .{ env.dir.?, env.scn, file });
    defer a.free(path);
    const full = try std.mem.concat(a, u8, &.{ text, "\n" });
    defer a.free(full);
    try std.Io.Dir.cwd().writeFile(env.io, .{ .sub_path = path, .data = full });
}

fn enc64(bytes: []const u8) ![]u8 {
    const out = try a.alloc(u8, b64.Encoder.calcSize(bytes.len));
    return @constCast(b64.Encoder.encode(out, bytes));
}

fn dec64(text: []const u8) ![]u8 {
    const out = try a.alloc(u8, try b64.Decoder.calcSizeForSlice(text));
    errdefer a.free(out);
    try b64.Decoder.decode(out, text);
    return out;
}

fn dec64Key(text: []const u8) ![32]u8 {
    const raw = try dec64(text);
    defer a.free(raw);
    if (raw.len != 32) return error.BadKey;
    return raw[0..32].*;
}

// ── state blob: device ‖ optional session, base64 in the fixture ─────────

fn packState(dev: *const Device, sess: ?*const Session) ![]u8 {
    const db = try dev.toBytes(a);
    defer {
        std.crypto.secureZero(u8, db);
        a.free(db);
    }
    const ls = if (sess) |s| s.encodedLength() else 0;
    const buf = try a.alloc(u8, 4 + db.len + 1 + ls);
    defer {
        std.crypto.secureZero(u8, buf);
        a.free(buf);
    }
    std.mem.writeInt(u32, buf[0..4], @intCast(db.len), .little);
    @memcpy(buf[4..][0..db.len], db);
    buf[4 + db.len] = @intFromBool(sess != null);
    if (sess) |s| _ = try s.toBytes(buf[5 + db.len ..][0..ls]);
    return enc64(buf);
}

const Restored = struct {
    dev: Device,
    sess: ?Session,
    fn deinit(r: *Restored) void {
        r.dev.deinit(a);
        if (r.sess) |*s| s.deinit(a);
    }
};

fn unpackState(text: []const u8) !Restored {
    const raw = try dec64(text);
    defer {
        std.crypto.secureZero(u8, raw);
        a.free(raw);
    }
    const ld = std.mem.readInt(u32, raw[0..4], .little);
    var r: Restored = .{ .dev = undefined, .sess = null };
    try Device.fromBytes(a, raw[4..][0..ld], &r.dev);
    errdefer r.dev.deinit(a);
    if (raw[4 + ld] == 1) {
        var s: Session = undefined;
        try Session.fromBytes(a, raw[5 + ld ..], &s);
        r.sess = s;
    }
    return r;
}

// ── messages ─────────────────────────────────────────────────────────────

fn freeMsgs(ms: []const JMsg) void {
    for (ms) |m| {
        a.free(m.key);
        if (m.payload) |p| a.free(p);
    }
    a.free(ms);
}

/// Encrypt `text` (null: an empty OMEMO message) for the peer device.
fn sendMsg(sess: *Session, io: std.Io, text: ?[]const u8) !JMsg {
    var km_buf: [payload.key_material_length]u8 = undefined;
    var km: []const u8 = &payload.empty_key_material;
    var pl: ?[]u8 = null;
    if (text) |t| {
        const e = try payload.encrypt(a, io, t);
        km_buf = e.key_material.toBytes();
        km = &km_buf;
        pl = try enc64(e.ciphertext);
        a.free(e.ciphertext);
    }
    errdefer if (pl) |p| a.free(p);
    const m = try sess.encrypt(a, km);
    defer a.free(m.bytes);
    return .{ .kex = m.key_exchange, .key = try enc64(m.bytes), .payload = pl, .pt = text };
}

fn sendAll(sess: *Session, io: std.Io, texts: []const ?[]const u8, want_kex: bool) ![]JMsg {
    const out = try a.alloc(JMsg, texts.len);
    var n: usize = 0;
    errdefer {
        for (out[0..n]) |m| {
            a.free(m.key);
            if (m.payload) |p| a.free(p);
        }
        a.free(out);
    }
    for (texts) |t| {
        out[n] = try sendMsg(sess, io, t);
        try testing.expectEqual(want_kex, out[n].kex);
        n += 1;
    }
    return out;
}

/// Deliver one message; `sess` is the session so far (null: none yet; a key exchange then builds it).
fn recvMsg(dev: *Device, sess: *?Session, io: std.Io, m: JMsg) !void {
    const key = try dec64(m.key);
    defer a.free(key);
    var pt: []u8 = undefined;
    if (m.kex) {
        if (sess.*) |*s| {
            if (s.matchesKeyExchange(key)) {
                pt = try s.decryptKeyExchange(a, key, io);
            } else {
                var fresh: Session = undefined;
                pt = try Session.initPassive(dev, a, key, io, &fresh);
                s.deinit(a);
                s.* = fresh;
            }
        } else {
            var fresh: Session = undefined;
            pt = try Session.initPassive(dev, a, key, io, &fresh);
            sess.* = fresh;
        }
    } else {
        pt = try sess.*.?.decrypt(a, key, io);
    }
    defer a.free(pt);
    switch (try payload.parseKeyMaterial(pt)) {
        .empty => {
            try testing.expect(m.payload == null and m.pt == null);
        },
        .key_material => |km| {
            const ct = try dec64(m.payload.?);
            defer a.free(ct);
            const plain = try payload.decrypt(a, &km, ct);
            defer a.free(plain);
            try testing.expectEqualStrings(m.pt.?, plain);
        },
    }
}

/// Deliver `doc.order`; `doc.fail[i]` says the i-th delivery must be refused by the ratchet.
fn recvExpect(dev: *Device, sess: *?Session, io: std.Io, doc: Doc) !void {
    const fail = doc.fail.?;
    try testing.expectEqual(doc.order.len, fail.len);
    for (doc.order, fail) |i, must_fail| {
        if (recvMsg(dev, sess, io, doc.msgs[i])) |_| {
            if (must_fail) {
                std.debug.print("msgs[{d}] was accepted but its key must have been evicted\n", .{i});
                return error.EvictedKeyAccepted;
            }
        } else |e| {
            // An evicted or consumed key is the ratchet's MessageKeyNotAvailable;
            // any other error (a parse or authentication failure) is not an eviction.
            if (!must_fail or e != error.MessageKeyNotAvailable) {
                std.debug.print("msgs[{d}] refused unexpectedly: {s}\n", .{ i, @errorName(e) });
                return e;
            }
        }
    }
}

fn recvAll(dev: *Device, sess: *?Session, io: std.Io, doc: Doc) !void {
    for (doc.order) |i| try recvMsg(dev, sess, io, doc.msgs[i]);
}

// ── stages ───────────────────────────────────────────────────────────────

/// A: Zig = Bob makes his device and bundle (30 prekeys). Written: 0_zig.
fn stageA0(env: Env) !void {
    var dev: Device = undefined;
    Device.init(env.io, 1_700_000_000, &dev);
    defer dev.deinit(a);
    try dev.generatePreKeys(a, env.io, 30);
    var b = try dev.bundle(a);
    defer b.deinit(a);
    const ik = try enc64(&b.identity_key);
    defer a.free(ik);
    const spk = try enc64(&b.signed_prekey);
    defer a.free(spk);
    const spks = try enc64(&b.signed_prekey_signature);
    defer a.free(spks);
    const keys = try a.alloc(JKey, b.prekeys.len);
    defer {
        for (keys) |k| a.free(k.key);
        a.free(keys);
    }
    for (b.prekeys, keys) |pk, *k| k.* = .{ .id = pk.id, .key = try enc64(&pk.key) };
    const state = try packState(&dev, null);
    defer a.free(state);
    try store(env, "0_zig.json", .{
        .bundle = .{ .ik = ik, .spk = .{ .id = b.signed_prekey_id, .key = spk }, .spks = spks, .prekeys = keys },
        .state = state,
    });
}

/// A: Bob builds the session from twomemo's key exchanges (the last sent arrives first), decrypts the
/// rest and answers. Reads 0_zig, 1_voz; writes 2_zig.
fn stageA2(env: Env, write: bool) !void {
    const z0 = try load(env, "0_zig.json");
    defer z0.deinit();
    const v1 = try load(env, "1_voz.json");
    defer v1.deinit();
    var st = try unpackState(z0.value.state.?);
    defer st.deinit();
    const visible = st.dev.visiblePreKeyCount();
    try testing.expect(v1.value.msgs[v1.value.order[0]].kex);
    var sess: ?Session = null;
    defer if (sess) |*s| s.deinit(a);
    try recvAll(&st.dev, &sess, env.io, v1.value);
    const alice_ik = try dec64Key(v1.value.alice_ik.?);
    try testing.expectEqualSlices(u8, &alice_ik, &sess.?.exchange.ik);
    try testing.expectEqual(v1.value.pk_id.?, sess.?.exchange.pk_id);
    try testing.expectEqual(visible - 1, st.dev.visiblePreKeyCount());
    try testing.expect(st.dev.preKeyById(v1.value.pk_id.?) != null); // hidden, not deleted
    if (!write) return;
    const replies = try sendAll(&sess.?, env.io, &.{ null, "kappa: zig reply one", "lambda: zig reply two" }, false);
    defer freeMsgs(replies);
    const state = try packState(&st.dev, &sess.?);
    defer a.free(state);
    try store(env, "2_zig.json", .{ .msgs = replies, .order = &.{ 1, 0, 2 }, .state = state });
}

/// A: reads 2_zig (state), 3_voz; decrypts twomemo's round (out of order), sends the final message.
fn stageA4(env: Env, write: bool) !void {
    const z2 = try load(env, "2_zig.json");
    defer z2.deinit();
    const v3 = try load(env, "3_voz.json");
    defer v3.deinit();
    var st = try unpackState(z2.value.state.?);
    defer st.deinit();
    var sess: ?Session = st.sess;
    st.sess = null;
    defer if (sess) |*s| s.deinit(a);
    try recvAll(&st.dev, &sess, env.io, v3.value);
    if (!write) return;
    const fin = try sendAll(&sess.?, env.io, &.{"mu: zig final"}, false);
    defer freeMsgs(fin);
    const state = try packState(&st.dev, &sess.?);
    defer a.free(state);
    try store(env, "4_zig.json", .{ .msgs = fin, .order = &.{0}, .state = state });
}

/// C: reads 2_zig (state), 3_voz: twomemo's 1801-message flood, delivered with the evictions.
fn stageC4(env: Env) !void {
    const z2 = try load(env, "2_zig.json");
    defer z2.deinit();
    const v3 = try load(env, "3_voz.json");
    defer v3.deinit();
    var st = try unpackState(z2.value.state.?);
    defer st.deinit();
    var sess: ?Session = st.sess;
    st.sess = null;
    defer if (sess) |*s| s.deinit(a);
    try recvExpect(&st.dev, &sess, env.io, v3.value);
    // the 1000 stored keys: 799..899 and 901..1799 were taken, k=900 was consumed by its own delivery
}

/// The messages kept from the flood, the delivery order and the refusals: see the file comment.
const evict_last: usize = 1800;
const evict_sel = [_]usize{ 900, 1800, 0, 798, 799, 899, 901, 1799 };
const evict_order = [_]usize{ 0, 1, 2, 3, 4, 5, 6, 7, 0 };
const evict_fail = [_]bool{ false, false, true, true, false, false, false, false, true };

/// D: reads 1_zig (state), 2_voz; Zig Alice (confirmed) sends 1801 messages, keeps eight. Writes 3_zig.
fn stageD3(env: Env) !void {
    const z1 = try load(env, "1_zig.json");
    defer z1.deinit();
    const v2 = try load(env, "2_voz.json");
    defer v2.deinit();
    var st = try unpackState(z1.value.state.?);
    defer st.deinit();
    var sess: ?Session = st.sess;
    st.sess = null;
    defer if (sess) |*s| s.deinit(a);
    try recvAll(&st.dev, &sess, env.io, v2.value);
    try testing.expect(sess.?.confirmed);
    var texts: [evict_sel.len][16]u8 = undefined;
    var kept: [evict_sel.len]?JMsg = @splat(null);
    defer for (kept) |mo| if (mo) |m| {
        a.free(m.key);
        if (m.payload) |p| a.free(p);
    };
    for (0..evict_last + 1) |k| {
        var buf: [16]u8 = undefined;
        const text = try std.fmt.bufPrint(&buf, "k{d}", .{k});
        var m = try sendMsg(&sess.?, env.io, text);
        const slot: ?usize = for (evict_sel, 0..) |want, idx| {
            if (want == k) break idx;
        } else null;
        if (slot) |idx| {
            @memcpy(texts[idx][0..text.len], text);
            m.pt = texts[idx][0..text.len];
            kept[idx] = m;
        } else {
            a.free(m.key);
            if (m.payload) |p| a.free(p);
        }
    }
    var msgs: [evict_sel.len]JMsg = undefined;
    for (&msgs, kept) |*out, mo| out.* = mo.?;
    const state = try packState(&st.dev, &sess.?);
    defer a.free(state);
    try store(env, "3_zig.json", .{ .msgs = &msgs, .order = &evict_order, .fail = &evict_fail, .state = state });
}

/// B: Zig = Alice builds a session to twomemo Bob's bundle and sends three key exchanges.
fn stageB1(env: Env) !void {
    const v0 = try load(env, "0_voz.json");
    defer v0.deinit();
    const jb = v0.value.bundle.?;
    var dev: Device = undefined;
    Device.init(env.io, 1_700_000_000, &dev);
    defer dev.deinit(a);
    const prekeys = try a.alloc(omemo.device.PublicPreKey, jb.prekeys.len);
    defer a.free(prekeys);
    for (jb.prekeys, prekeys) |j, *p| p.* = .{ .id = j.id, .key = try dec64Key(j.key) };
    var bundle: omemo.Bundle = .{
        .identity_key = try dec64Key(jb.ik),
        .signed_prekey_id = jb.spk.id,
        .signed_prekey = try dec64Key(jb.spk.key),
        .signed_prekey_signature = (try dec64Sig(jb.spks)),
        .prekeys = prekeys,
    };
    try testing.expect(bundle.verify()); // twomemo's signature, checked by us
    try testing.expect(bundle.hasEnoughPreKeys());
    const peer = try bundle.pick(env.io);
    var sess: Session = undefined;
    try Session.initActive(&dev, &peer, env.io, &sess);
    defer sess.deinit(a);
    const msgs = try sendAll(&sess, env.io, &.{ "alpha: zig first key exchange", "beta: second", "gamma: third" }, true);
    defer freeMsgs(msgs);
    const ik = try enc64(&dev.identityKey());
    defer a.free(ik);
    const state = try packState(&dev, &sess);
    defer a.free(state);
    try store(env, "1_zig.json", .{ .alice_ik = ik, .pk_id = peer.prekey_id, .msgs = msgs, .order = &.{ 2, 0, 1 }, .state = state });
}

fn dec64Sig(text: []const u8) ![64]u8 {
    const raw = try dec64(text);
    defer a.free(raw);
    if (raw.len != 64) return error.BadSignature;
    return raw[0..64].*;
}

/// B: reads 1_zig (state), 2_voz; decrypts twomemo Bob's answers (empty first, reordered), sends three plain messages.
fn stageB3(env: Env, write: bool) !void {
    const z1 = try load(env, "1_zig.json");
    defer z1.deinit();
    const v2 = try load(env, "2_voz.json");
    defer v2.deinit();
    var st = try unpackState(z1.value.state.?);
    defer st.deinit();
    var sess: ?Session = st.sess;
    st.sess = null;
    defer if (sess) |*s| s.deinit(a);
    try testing.expect(!sess.?.confirmed);
    try recvAll(&st.dev, &sess, env.io, v2.value);
    try testing.expect(sess.?.confirmed);
    if (!write) return;
    const msgs = try sendAll(&sess.?, env.io, &.{ "delta: zig, now plain", "epsilon", "zeta" }, false);
    defer freeMsgs(msgs);
    const state = try packState(&st.dev, &sess.?);
    defer a.free(state);
    try store(env, "3_zig.json", .{ .msgs = msgs, .order = &.{ 2, 0, 1 }, .state = state });
}

/// B: reads 3_zig (state), 4_voz; decrypts twomemo's final message.
fn stageB5(env: Env) !void {
    const z3 = try load(env, "3_zig.json");
    defer z3.deinit();
    const v4 = try load(env, "4_voz.json");
    defer v4.deinit();
    var st = try unpackState(z3.value.state.?);
    defer st.deinit();
    var sess: ?Session = st.sess;
    st.sess = null;
    defer if (sess) |*s| s.deinit(a);
    try recvAll(&st.dev, &sess, env.io, v4.value);
}

fn replay(scn: []const u8) !void {
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const env: Env = .{ .io = th.io(), .scn = scn, .dir = null };
    if (scn[0] == 'a') {
        try stageA2(env, false);
        try stageA4(env, false);
    } else if (scn[0] == 'c') {
        try stageA2(env, false);
        try stageC4(env);
    } else {
        try stageB3(env, false);
        try stageB5(env);
    }
}

test "replay: twomemo Alice -> Zig Bob (key exchanges out of order, empty answer, payloads)" {
    try replay("a");
}
test "replay: Zig Alice -> twomemo Bob" {
    try replay("b");
}
test "replay: skipped-key eviction past 1000 stored keys (twomemo flood -> Zig Bob)" {
    try replay("c");
}

fn harness(env: Env, live_root: []const u8, stage: []const u8) !void {
    const script = try std.fmt.allocPrint(a, "{s}/stage.sh", .{live_root});
    defer a.free(script);
    const r = try std.process.run(a, env.io, .{ .argv = &.{ "bash", script, stage, env.scn, env.dir.? } });
    defer a.free(r.stdout);
    defer a.free(r.stderr);
    if (r.term != .exited or r.term.exited != 0) {
        std.debug.print("harness {s} {s} failed:\n{s}\n{s}\n", .{ stage, env.scn, r.stdout, r.stderr });
        return error.HarnessFailed;
    }
}

test "live: all scenarios against the twomemo harness (OMEMO_INTEROP_LIVE)" {
    const root = std.testing.environ.getPosix("OMEMO_INTEROP_LIVE") orelse return error.SkipZigTest;
    var th = std.Io.Threaded.init(a, .{});
    defer th.deinit();
    const dir = if (std.testing.environ.getPosix("OMEMO_INTEROP_OUT")) |o|
        try a.dupe(u8, o)
    else
        try std.fmt.allocPrint(a, "{s}/../../../../.zig-cache/omemo-live", .{root});
    defer a.free(dir);
    inline for (.{ "a", "b", "c", "d" }) |scn| {
        const sub_dir = try std.fmt.allocPrint(a, "{s}/" ++ scn, .{dir});
        defer a.free(sub_dir);
        try std.Io.Dir.cwd().createDirPath(th.io(), sub_dir);
    }
    {
        const env: Env = .{ .io = th.io(), .scn = "a", .dir = dir };
        try stageA0(env);
        try harness(env, root, "a1");
        try stageA2(env, true);
        try harness(env, root, "a3");
        try stageA4(env, true);
        try harness(env, root, "a5");
    }
    {
        const env: Env = .{ .io = th.io(), .scn = "b", .dir = dir };
        try harness(env, root, "b0");
        try stageB1(env);
        try harness(env, root, "b2");
        try stageB3(env, true);
        try harness(env, root, "b4");
        try stageB5(env);
    }
    {
        // c: the flood is twomemo's; Zig Bob must evict the same keys
        const env: Env = .{ .io = th.io(), .scn = "c", .dir = dir };
        try stageA0(env);
        try harness(env, root, "c1");
        try stageA2(env, true);
        try harness(env, root, "c3");
        try stageC4(env);
    }
    {
        // d: the flood is Zig's; twomemo Bob must evict the same keys
        const env: Env = .{ .io = th.io(), .scn = "d", .dir = dir };
        try harness(env, root, "d0");
        try stageB1(env);
        try harness(env, root, "d2");
        try stageD3(env);
        try harness(env, root, "d4");
    }
}
