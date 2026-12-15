// SPDX-License-Identifier: MIT
//! Tests that pin behaviour a mutation run (2026-12-15) showed nothing else
//! observed. Expected values come from ISO/IEC 10589 §7.3 (the flooding and
//! comparison rules), RFC 7987 (lifetime floor), RFC 5304 §2 and the doc
//! comments of the public API — never from what the code printed.

const std = @import("std");
const isis = @import("isis");
const store = @import("store.zig");
const generate = @import("generate.zig");

const testing = std.testing;
const Lsdb = store.Lsdb;
const LspId = store.LspId;
const Config = store.Config;

const sys_a: [6]u8 = .{ 0, 0, 0, 0, 0, 0xA };
const sys_b: [6]u8 = .{ 0, 0, 0, 0, 0, 0xB };

fn idOf(sys: [6]u8, pn: u8, num: u8) LspId {
    return .{ sys[0], sys[1], sys[2], sys[3], sys[4], sys[5], pn, num };
}

/// An LSP with a valid ISO 10589 §7.3.11 checksum.
fn lsp(buf: []u8, sys: [6]u8, num: u8, seq: u32, life: u16) []const u8 {
    var b = isis.pdu.LspBuilder.init(buf, .{
        .remaining_lifetime = life,
        .lsp_id = idOf(sys, 0, num),
        .sequence_number = seq,
        .flags = .{ .partition_repair = false, .attached = 0, .overload = false, .is_type = 1 },
    }) catch unreachable;
    return b.finishStamped();
}

fn drained(it: Lsdb.FlagIterator) bool {
    var i = it;
    return i.next() == null;
}

fn cfg(interfaces: u8, capacity: usize) Config {
    return .{ .local_system_id = sys_a, .interface_count = interfaces, .capacity = capacity };
}

fn ent(id: LspId, seq: u32, life: u16, cs: u16) isis.tlvs.LspEntry {
    return .{ .remaining_lifetime = life, .lsp_id = id, .sequence_number = seq, .checksum = cs };
}

const full_start: LspId = @splat(0);
const full_end: LspId = @splat(0xFF);

/// A decoded CSNP over `[start, end]` listing `entries`; `junk` appends an
/// LSP-Entries TLV whose value is 17 octets (one whole record and a stray octet).
fn csnpOver(buf: []u8, start: LspId, end: LspId, entries: []const isis.tlvs.LspEntry, junk: bool) isis.Csnp {
    var cb = isis.pdu.CsnpBuilder.init(buf, .{
        .source_id = .{ 0, 0, 0, 0, 0, 0xB, 0 },
        .start_lsp_id = start,
        .end_lsp_id = end,
    }) catch unreachable;
    if (entries.len != 0) isis.tlvs.addLspEntries(&cb.tlvs, entries) catch unreachable;
    if (junk) {
        const raw: [17]u8 = @splat(0);
        cb.tlvs.addTlv(isis.tlvs.code.lsp_entries, &raw) catch unreachable;
    }
    return isis.Csnp.decode(cb.finish()) catch unreachable;
}

fn csnp(buf: []u8, entries: []const isis.tlvs.LspEntry) isis.Csnp {
    return csnpOver(buf, full_start, full_end, entries, false);
}

// ── §7.3.16.1 comparison against an aged stored copy ─────────────────────────

test "a stored copy whose lifetime has run out compares as a purge, not as the lifetime it arrived with" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const w = lsp(&buf, sys_b, 0, 5, 100);
    _ = try db.insert(w, 0, 0);
    // 200 time units later (no tick): the stored copy has 0 life left. An
    // identical live copy differs in the zero/non-zero lifetime test of
    // §7.3.16.1 a), has an equal sequence number and an equal checksum, so
    // none of b)-d) makes it newer: it is older.
    try testing.expectEqual(@as(u16, 0), db.get(idOf(sys_b, 0, 0), 200).?.remaining_lifetime);
    const r = try db.insert(w, 0, 200);
    try testing.expectEqual(store.Ordering.older, r.ordering);
    try testing.expect(!r.stored);
}

test "summarise reports the lifetime aged to now" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(lsp(&buf, sys_b, 0, 5, 1000), 0, 0);
    var out: [4]isis.tlvs.LspEntry = undefined;
    const n = db.summarise(&out, full_start, full_end, 250);
    try testing.expectEqual(@as(usize, 1), n);
    try testing.expectEqual(@as(u16, 750), out[0].remaining_lifetime);
}

// ── flag queues ──────────────────────────────────────────────────────────────

test "a circuit past the ones ever flagged reads as empty" {
    var db = Lsdb.init(testing.allocator, cfg(3, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    // Arrival on circuit 2: SRM goes to 0 and 1 only, so the SRM queue list
    // holds exactly two circuits while the store has three.
    _ = try db.insert(lsp(&buf, sys_b, 0, 1, 1000), 2, 0);
    const s = db.interfacesWithSrm();
    try testing.expect(s.isSet(0) and s.isSet(1) and !s.isSet(2));
    try testing.expect(drained(db.srmIterator(2)));
    try testing.expect(drained(db.srmIterator(3)));
}

test "queue membership follows the receive matrix: SSN cleared on a newer copy, clearSsn, ssnIterator" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const id = idOf(sys_b, 0, 0);
    _ = try db.insert(lsp(&buf, sys_b, 0, 1, 1000), 0, 0);
    try testing.expect(db.ssnSet(id).?.isSet(0));
    // A newer copy from circuit 1 supersedes every earlier flag: SRM on 0
    // (flood it on), SSN on 1 only (acknowledge it there).
    _ = try db.insert(lsp(&buf, sys_b, 0, 2, 1000), 1, 1);
    const ssn = db.ssnSet(id).?;
    try testing.expect(!ssn.isSet(0) and ssn.isSet(1));
    const srm = db.srmSet(id).?;
    try testing.expect(srm.isSet(0) and !srm.isSet(1));
    var it = db.ssnIterator(1);
    try testing.expectEqualSlices(u8, &id, &it.next().?.lsp_id);
    try testing.expect(it.next() == null);
    try testing.expect(drained(db.ssnIterator(0)));
    db.clearSsn(id, 1);
    try testing.expect(!db.ssnSet(id).?.isSet(1));
    try testing.expect(drained(db.ssnIterator(1)));
    // Unknown LSP-ID: no set at all.
    const unknown = idOf(sys_b, 0, 9);
    try testing.expect(db.ssnSet(unknown) == null);
    try testing.expect(db.srmSet(unknown) == null);
    try testing.expect(!db.srmIsSet(unknown, 0));
}

test "a circuit number at or past interface_count is not a circuit" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var cbuf: [128]u8 = undefined;
    const id = idOf(sys_b, 0, 1);
    _ = try db.insert(lsp(&buf, sys_b, 1, 1, 1000), null, 0);
    db.clearSrm(id, 0);
    db.clearSrm(id, 1);
    // A CSNP that omits the LSP, arriving on circuit number 2 == interface_count.
    db.reconcileCsnp(csnp(&cbuf, &.{}), 2, 0);
    try testing.expect(!db.srmIsSet(id, 2));
    const s = db.interfacesWithSrm();
    try testing.expect(!s.isSet(0) and !s.isSet(1) and !s.isSet(2));
}

test "purge entry floods on every circuit and no other" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(lsp(&buf, sys_b, 0, 1, 10), null, 0);
    const rep = db.tick(20);
    try testing.expectEqual(@as(usize, 1), rep.entered_purge);
    const id = idOf(sys_b, 0, 0);
    try testing.expect(db.srmIsSet(id, 0) and db.srmIsSet(id, 1));
    try testing.expect(drained(db.srmIterator(2)));
}

// ── own-LSP rule (§7.3.16.1) ─────────────────────────────────────────────────

test "own LSP: a stale peer copy is not stored; a challenge clears SSN everywhere; an unheld id is refused" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const id = idOf(sys_a, 0, 0);
    const own = lsp(&buf, sys_a, 0, 5, 1000);
    _ = try db.insert(own, null, 0);

    var buf2: [128]u8 = undefined;
    const stale = try db.insert(lsp(&buf2, sys_a, 0, 3, 1000), 0, 1);
    try testing.expectEqual(store.Ordering.older, stale.ordering);
    try testing.expect(!stale.stored);
    try testing.expectEqual(@as(u32, 5), db.get(id, 1).?.sequence_number);

    // An identical copy from circuit 0 is acknowledged there (P2P).
    const same = try db.insert(own, 0, 1);
    try testing.expectEqual(store.Ordering.same, same.ordering);
    try testing.expect(!same.stored);
    try testing.expect(db.ssnSet(id).?.isSet(0));

    // A higher sequence number from circuit 1 is a challenge: flood ours on
    // every circuit and drop any pending acknowledgement.
    const ch = try db.insert(lsp(&buf2, sys_a, 0, 9, 1000), 1, 2);
    try testing.expectEqual(store.Ordering.newer, ch.ordering);
    try testing.expect(!ch.stored);
    try testing.expectEqual(@as(?u32, 9), ch.self_challenge);
    const ssn = db.ssnSet(id).?;
    try testing.expect(!ssn.isSet(0) and !ssn.isSet(1));
    const srm = db.srmSet(id).?;
    try testing.expect(srm.isSet(0) and srm.isSet(1));

    // An own-system LSP-ID we hold nothing for is refused and reported.
    const none = try db.insert(lsp(&buf2, sys_a, 7, 4, 1000), 1, 2);
    try testing.expectEqual(store.Ordering.newer, none.ordering);
    try testing.expect(!none.stored);
    try testing.expectEqual(@as(?u32, 4), none.self_challenge);
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "sequence exhaustion is a rule about our own LSPs only" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const r = try db.insert(lsp(&buf, sys_b, 0, store.max_sequence_number, 1000), null, 0);
    try testing.expect(r.stored);
    try testing.expectError(error.SequenceExhausted, db.insert(lsp(&buf, sys_a, 0, store.max_sequence_number, 1000), null, 0));
    try testing.expectEqual(@as(usize, 1), db.count());
}

test "a purge for an LSP we do not hold is ignored and compares as the same" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const r = try db.insert(lsp(&buf, sys_b, 0, 3, 0), 0, 0);
    try testing.expectEqual(store.Ordering.same, r.ordering);
    try testing.expect(!r.stored);
    try testing.expectEqual(@as(usize, 0), db.count());
}

// ── lifetime floor (RFC 7987) and lifetime replacement ───────────────────────

test "lifetime floor: raised for a live peer LSP, not for a local one, not for a purge" {
    var c = cfg(2, 8);
    c.lifetime_floor = 600;
    var db = Lsdb.init(testing.allocator, c);
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const peer = idOf(sys_b, 0, 0);
    _ = try db.insert(lsp(&buf, sys_b, 0, 1, 400), 0, 0);
    try testing.expectEqual(@as(u16, 600), db.get(peer, 0).?.remaining_lifetime);
    const stored = try isis.Lsp.decode(db.get(peer, 0).?.bytes);
    try testing.expectEqual(@as(u16, 600), stored.remaining_lifetime);

    // Local origination (no arrival circuit): taken as it is.
    const local = idOf(sys_b, 0, 1);
    _ = try db.insert(lsp(&buf, sys_b, 1, 1, 400), null, 0);
    try testing.expectEqual(@as(u16, 400), db.get(local, 0).?.remaining_lifetime);

    // A purge from a circuit keeps Remaining Lifetime 0 in the retained header.
    _ = try db.insert(lsp(&buf, sys_b, 0, 2, 0), 0, 1);
    const p = db.get(peer, 1).?;
    try testing.expect(p.is_purge);
    try testing.expectEqual(@as(u16, 0), (try isis.Lsp.decode(p.bytes)).remaining_lifetime);
}

test "a newer copy replaces the lifetime the entry ages from" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    const id = idOf(sys_b, 0, 0);
    _ = try db.insert(lsp(&buf, sys_b, 0, 1, 1000), 0, 0);
    _ = try db.insert(lsp(&buf, sys_b, 0, 2, 400), 0, 10);
    try testing.expectEqual(@as(?u16, 400), db.remainingLifetime(id, 10));
    try testing.expectEqual(@as(?u16, 390), db.remainingLifetime(id, 20));
}

// ── LSPDBOverload recovery (§7.3.19) ─────────────────────────────────────────

/// Capacity 2, `ZeroAgeLifetime` 0 (an expired LSP enters the purge hold and
/// leaves in the same tick), recovery 100. `refill_fails`: whether the store is
/// pushed past capacity again (an insert refused) or only filled (`tick` sees
/// it full) between the two ticks that matter.
fn overloadScenario(refill_fails: bool) !void {
    var c = cfg(1, 2);
    c.zero_age_lifetime = 0;
    c.overload_recovery = 100;
    var db = Lsdb.init(testing.allocator, c);
    defer db.deinit();
    var buf: [128]u8 = undefined;
    _ = try db.insert(lsp(&buf, sys_b, 1, 1, 5000), 0, 0);
    _ = try db.insert(lsp(&buf, sys_b, 2, 1, 50), 0, 0);
    try testing.expectError(error.DatabaseFull, db.insert(lsp(&buf, sys_b, 3, 1, 5000), 0, 0));
    try testing.expect(db.isOverloaded());
    // The short LSP expires and leaves: below capacity, recovery starts (160).
    _ = db.tick(60);
    try testing.expectEqual(@as(usize, 1), db.count());
    try testing.expect(db.isOverloaded());
    // Full again.
    _ = try db.insert(lsp(&buf, sys_b, 4, 1, 200), 0, 61);
    if (refill_fails) {
        try testing.expectError(error.DatabaseFull, db.insert(lsp(&buf, sys_b, 5, 1, 5000), 0, 62));
    } else {
        const r = db.tick(100);
        try testing.expect(!r.overload_cleared and db.isOverloaded());
    }
    // The second LSP expires (261) and leaves: below capacity again. Recovery
    // restarts from here (300 + 100), it does not resume the old 160.
    const r1 = db.tick(300);
    try testing.expect(!r1.overload_cleared);
    try testing.expect(db.isOverloaded());
    const r2 = db.tick(399);
    try testing.expect(!r2.overload_cleared and db.isOverloaded());
    const r3 = db.tick(400);
    try testing.expect(r3.overload_cleared);
    try testing.expect(!db.isOverloaded());
}

test "overload recovery restarts after the store was full again (seen by tick)" {
    try overloadScenario(false);
}

test "overload recovery restarts after a further insert was refused" {
    try overloadScenario(true);
}

// ── request placeholders ─────────────────────────────────────────────────────

test "a request placeholder is zeroed, survives tick until request_timeout, then expires" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var cbuf: [256]u8 = undefined;
    const y = idOf(sys_b, 0, 3);
    db.reconcileCsnp(csnp(&cbuf, &.{ent(y, 5, 800, 0x1111)}), 1, 100);
    const v = db.get(y, 100).?;
    try testing.expect(v.is_request);
    try testing.expectEqual(@as(u32, 0), v.sequence_number);
    try testing.expectEqual(@as(u16, 0), v.checksum);
    try testing.expectEqual(@as(u16, 0), v.remaining_lifetime);
    try testing.expect(db.ssnSet(y).?.isSet(1));

    // Before the timeout (60) the placeholder is neither purged nor dropped.
    const r1 = db.tick(110);
    try testing.expectEqual(@as(usize, 0), r1.entered_purge);
    try testing.expect(db.get(y, 110).?.is_request);
    try testing.expect(!db.get(y, 110).?.is_purge);
    const r2 = db.tick(159);
    try testing.expectEqual(@as(usize, 0), r2.requests_expired);
    try testing.expect(db.get(y, 159) != null);
    const r3 = db.tick(160);
    try testing.expectEqual(@as(usize, 1), r3.requests_expired);
    try testing.expect(db.get(y, 160) == null);
}

test "an all-zero SNP entry for an unknown LSP is ignored; any non-zero field makes it a request" {
    var db = Lsdb.init(testing.allocator, cfg(2, 16));
    defer db.deinit();
    var cbuf: [256]u8 = undefined;
    const e1 = idOf(sys_b, 0, 11);
    const e2 = idOf(sys_b, 0, 12);
    const e3 = idOf(sys_b, 0, 13);
    const e4 = idOf(sys_b, 0, 14);
    db.reconcileCsnp(csnp(&cbuf, &.{
        ent(e1, 0, 0, 0),
        ent(e2, 1, 0, 0),
        ent(e3, 0, 7, 0),
        ent(e4, 0, 0, 0x1234),
    }), 1, 0);
    try testing.expect(db.get(e1, 0) == null);
    try testing.expect(db.get(e2, 0).?.is_request);
    try testing.expect(db.get(e3, 0).?.is_request);
    try testing.expect(db.get(e4, 0).?.is_request);
}

test "the request budget is at least one placeholder, and no more" {
    var db = Lsdb.init(testing.allocator, cfg(2, 3));
    defer db.deinit();
    var cbuf: [256]u8 = undefined;
    const a = idOf(sys_b, 0, 1);
    const b = idOf(sys_b, 0, 2);
    // capacity 3 / 4 is 0, the budget is max(1, 0) = 1.
    db.reconcileCsnp(csnp(&cbuf, &.{ ent(a, 1, 800, 1), ent(b, 1, 800, 2) }), 1, 0);
    try testing.expect(db.get(a, 0).?.is_request);
    try testing.expect(db.get(b, 0) == null);
}

test "a listed placeholder is requested again, even when the neighbour lists it as zeroes" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var cbuf: [256]u8 = undefined;
    const y = idOf(sys_b, 0, 3);
    db.reconcileCsnp(csnp(&cbuf, &.{ent(y, 5, 800, 0x1111)}), 1, 0);
    db.clearSsn(y, 1);
    try testing.expect(!db.ssnSet(y).?.isSet(1));
    db.reconcileCsnp(csnp(&cbuf, &.{ent(y, 0, 0, 0)}), 1, 1);
    try testing.expect(db.ssnSet(y).?.isSet(1));
}

// ── CSNP reconciliation ──────────────────────────────────────────────────────

test "CSNP: our LSP older than theirs floods, equal stops flooding" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var cbuf: [256]u8 = undefined;
    const own = idOf(sys_a, 0, 0);
    const peer = idOf(sys_b, 0, 0);
    _ = try db.insert(lsp(&buf, sys_a, 0, 5, 1000), null, 0);
    _ = try db.insert(lsp(&buf, sys_b, 0, 2, 1000), null, 0);
    db.clearSrm(own, 1);
    // They list our LSP at sequence 3: ours is newer, flood it to them.
    db.reconcileCsnp(csnp(&cbuf, &.{ent(own, 3, 800, 0x1)}), 1, 1);
    try testing.expect(db.srmIsSet(own, 1));
    // They list the peer's LSP as exactly what we hold: nothing to flood.
    try testing.expect(db.srmIsSet(peer, 1));
    const pv = db.get(peer, 1).?;
    db.reconcileCsnp(csnp(&cbuf, &.{ent(peer, pv.sequence_number, pv.remaining_lifetime, pv.checksum)}), 1, 1);
    try testing.expect(!db.srmIsSet(peer, 1));
}

test "CSNP completeness covers the range only and is skipped for a malformed entry list" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var cbuf: [256]u8 = undefined;
    const inside = idOf(sys_b, 0, 1);
    const outside = idOf(sys_b, 0, 9);
    _ = try db.insert(lsp(&buf, sys_b, 1, 1, 1000), null, 0);
    _ = try db.insert(lsp(&buf, sys_b, 9, 1, 1000), null, 0);
    db.clearSrm(inside, 1);
    db.clearSrm(outside, 1);

    // A malformed LSP-Entries TLV: no completeness inference at all.
    db.reconcileCsnp(csnpOver(&cbuf, idOf(sys_b, 0, 0), idOf(sys_b, 0, 5), &.{}, true), 1, 1);
    try testing.expect(!db.srmIsSet(inside, 1) and !db.srmIsSet(outside, 1));

    // A clean CSNP of [b.0, b.5] that lists nothing: only what is inside.
    db.reconcileCsnp(csnpOver(&cbuf, idOf(sys_b, 0, 0), idOf(sys_b, 0, 5), &.{}, false), 1, 1);
    try testing.expect(db.srmIsSet(inside, 1));
    try testing.expect(!db.srmIsSet(outside, 1));
}

test "CSNP completeness uses this CSNP's listing, not an earlier one's" {
    var db = Lsdb.init(testing.allocator, cfg(2, 8));
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var cbuf: [256]u8 = undefined;
    const id = idOf(sys_b, 0, 1);
    _ = try db.insert(lsp(&buf, sys_b, 1, 1, 1000), null, 0);
    const v = db.get(id, 0).?;
    db.reconcileCsnp(csnp(&cbuf, &.{ent(id, v.sequence_number, v.remaining_lifetime, v.checksum)}), 1, 0);
    try testing.expect(!db.srmIsSet(id, 1));
    // The neighbour's next CSNP no longer lists it: it lost it, flood again.
    db.reconcileCsnp(csnp(&cbuf, &.{}), 1, 1);
    try testing.expect(db.srmIsSet(id, 1));
}

// ── generation ───────────────────────────────────────────────────────────────

fn newDb() Lsdb {
    return Lsdb.init(testing.allocator, cfg(2, 64));
}

const nb_b: generate.Neighbour = .{ .id = .{ 0, 0, 0, 0, 0, 0xB, 0 } };
const nb_c: generate.Neighbour = .{ .id = .{ 0, 0, 0, 0, 0, 0xC, 0 } };

test "generated flags: attached and level" {
    var db = newDb();
    defer db.deinit();
    var scratch: [generate.default_buffer_size]u8 = undefined;
    _ = try generate.generate(&db, .{ .attached = true, .is_l2 = true }, 0, &scratch);
    const v = db.get(idOf(sys_a, 0, 0), 0).?;
    try testing.expectEqual(@as(@TypeOf(v.flags.attached), 1), v.flags.attached);
    try testing.expectEqual(@as(@TypeOf(v.flags.is_type), 3), v.flags.is_type);

    var db2 = newDb();
    defer db2.deinit();
    _ = try generate.generate(&db2, .{}, 0, &scratch);
    const w = db2.get(idOf(sys_a, 0, 0), 0).?;
    try testing.expectEqual(@as(@TypeOf(w.flags.attached), 0), w.flags.attached);
    try testing.expectEqual(@as(@TypeOf(w.flags.is_type), 1), w.flags.is_type);
}

test "unchanged-skip: removed neighbour, changed metric, changed TLV code, changed TLV value each regenerate" {
    var db = newDb();
    defer db.deinit();
    var scratch: [generate.default_buffer_size]u8 = undefined;
    const two = [_]generate.Neighbour{ nb_b, nb_c };
    _ = try generate.generate(&db, .{ .neighbours = &two }, 0, &scratch);
    // Shrinking the neighbour list is a change.
    const one = [_]generate.Neighbour{nb_b};
    var r = try generate.generate(&db, .{ .neighbours = &one }, 1, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    try testing.expectEqual(@as(u32, 2), db.get(idOf(sys_a, 0, 0), 1).?.sequence_number);
    // Same neighbour, other metric: same TLV code, other value.
    const slow = [_]generate.Neighbour{.{ .id = nb_b.id, .metric = 99 }};
    r = try generate.generate(&db, .{ .neighbours = &slow }, 2, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    // Raw TLVs are emitted after the neighbours, and a change of code alone
    // (same value) or of value alone (same code) is a change.
    const t1 = [_]isis.RawTlv{.{ .code = 250, .value = "x" }};
    r = try generate.generate(&db, .{ .neighbours = &slow, .tlvs = &t1 }, 3, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    {
        const lspv = try isis.Lsp.decode(db.get(idOf(sys_a, 0, 0), 3).?.bytes);
        var it = lspv.tlvIterator();
        _ = (try it.next()).?;
        const t = (try it.next()).?;
        try testing.expectEqual(@as(u8, 250), t.code);
        try testing.expectEqualStrings("x", t.value);
    }
    const t2 = [_]isis.RawTlv{.{ .code = 251, .value = "x" }};
    r = try generate.generate(&db, .{ .neighbours = &slow, .tlvs = &t2 }, 4, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    const t3 = [_]isis.RawTlv{.{ .code = 251, .value = "y" }};
    r = try generate.generate(&db, .{ .neighbours = &slow, .tlvs = &t3 }, 5, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    // And the identical content is not.
    r = try generate.generate(&db, .{ .neighbours = &slow, .tlvs = &t3 }, 6, &scratch);
    try testing.expectEqual(@as(u16, 0), r.written);
}

test "a purged fragment is regenerated even when the content equals what the purge carries" {
    var db = newDb();
    defer db.deinit();
    var scratch: [generate.default_buffer_size]u8 = undefined;
    // A pseudonode LSP with no neighbours has no TLVs: it is byte-for-byte the
    // content of its own purge header.
    var r = try generate.generate(&db, .{ .pseudonode = 1 }, 0, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    try testing.expectEqual(@as(u16, 1), try generate.purgeFragments(&db, 1, false, 0, 1, &scratch));
    try testing.expect(db.get(idOf(sys_a, 1, 0), 1).?.is_purge);
    r = try generate.generate(&db, .{ .pseudonode = 1 }, 2, &scratch);
    try testing.expectEqual(@as(u16, 1), r.written);
    const v = db.get(idOf(sys_a, 1, 0), 2).?;
    try testing.expect(!v.is_purge);
    try testing.expectEqual(@as(u32, 3), v.sequence_number);
}

test "256 fragments are the limit: the 257th is TooManyFragments" {
    var c = cfg(1, 300);
    c.interface_count = 1;
    var db = Lsdb.init(testing.allocator, c);
    defer db.deinit();
    const neighbours = try testing.allocator.alloc(generate.Neighbour, 10_000);
    defer testing.allocator.free(neighbours);
    @memset(neighbours, nb_b);
    const scratch = try testing.allocator.alloc(u8, generate.min_buffer_size);
    defer testing.allocator.free(scratch);
    // 13 octets per neighbour, at most 37 in a 512-octet fragment: 10 000
    // neighbours need more than the 256 fragments the LSP-ID can number.
    try testing.expectError(error.TooManyFragments, generate.generate(&db, .{
        .neighbours = neighbours,
        .buffer_size = generate.min_buffer_size,
    }, 0, scratch));
    try testing.expectEqual(@as(usize, 256), db.count());
}

test "purging: fragment 255 included, purge above a neighbour's claim, level flag, sequence ceiling, minimum buffer" {
    var db = newDb();
    defer db.deinit();
    var buf: [128]u8 = undefined;
    var scratch: [generate.default_buffer_size]u8 = undefined;
    // Own fragment 255 and fragment 0 (challenged at 7 by a neighbour).
    _ = try db.insert(lsp(&buf, sys_a, 255, 1, 1000), null, 0);
    _ = try db.insert(lsp(&buf, sys_a, 0, 3, 1000), null, 0);
    const ch = try db.insert(lsp(&buf, sys_a, 0, 7, 1000), 0, 1);
    try testing.expectEqual(@as(?u32, 7), ch.self_challenge);
    try testing.expectEqual(@as(u16, 2), try generate.purgeFragments(&db, 0, true, 0, 2, &scratch));
    const f255 = db.get(idOf(sys_a, 0, 255), 2).?;
    try testing.expect(f255.is_purge);
    try testing.expectEqual(@as(u32, 2), f255.sequence_number);
    const f0 = db.get(idOf(sys_a, 0, 0), 2).?;
    try testing.expect(f0.is_purge);
    try testing.expectEqual(@as(u32, 8), f0.sequence_number);
    // The purge is of the level it is purged for (L2 here).
    try testing.expect(f0.flags.is_type == 3);

    // At the top of the sequence space nothing can be purged ...
    try testing.expectError(error.SequenceExhausted, generate.purgeAt(&db, idOf(sys_a, 0, 5), false, store.max_sequence_number, 3, &scratch));
    // ... and a scratch buffer of exactly the minimum is enough.
    try generate.purgeAt(&db, idOf(sys_a, 0, 5), false, 0, 3, scratch[0..generate.min_buffer_size]);
    try testing.expectError(error.BufferTooSmall, generate.purgeAt(&db, idOf(sys_a, 0, 5), false, 0, 3, scratch[0 .. generate.min_buffer_size - 1]));
}
