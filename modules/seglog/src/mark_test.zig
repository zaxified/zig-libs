// SPDX-License-Identifier: MIT

//! The clean-close mark (`TAIL`): a writer's `close` syncs the newest segment
//! and records "the bytes below this offset were checked", so the next `open`
//! walks only what lies past it. These tests hold it to its contract:
//! a clean close skips the walk; every way the mark can be wrong (absent,
//! torn, bit-flipped, for another segment, past the file's end, naming a last
//! record that is not there) falls back to the full walk and the same
//! answers; a crash anywhere around the mark's write loses nothing that was
//! acknowledged; and what the mark skips is still checked when it is stale.

const std = @import("std");
const seglog = @import("root.zig");
const Log = seglog.Log;
const SimStorage = seglog.SimStorage;
const CrashMode = seglog.CrashMode;
const testing = std.testing;
const gpa = testing.allocator;

const seg1 = "seg-00000000000000000001.log";
const seg2 = "seg-00000000000000000002.log";

fn payloadOf(buf: *[40]u8, i: usize) []const u8 {
    return std.mem.print(buf, "record-{d:0>5}-{s}", .{ i, "xxxxxxxxxxxxxxxxxxxx"[0 .. i % 21] }) catch unreachable;
}

const opts: seglog.Options = .{ .create = true, .index_interval = 64 };

/// Append records `from..to` (payloads by index), each at ts = i.
fn fill(log: *Log, from: usize, to: usize) !void {
    var b: [40]u8 = undefined;
    for (from..to) |i| _ = try log.appendAt(@intCast(i), payloadOf(&b, i));
}

/// Every record 0..n in order, LSN i + 1 (no compaction, one LSN run), the
/// log verifies clean, and `seek` / `seekTime` find each one.
fn expectRecords(log: *Log, n: usize) !void {
    var it = log.iterator(null);
    defer it.deinit();
    var b: [40]u8 = undefined;
    var i: usize = 0;
    while (try it.next()) |r| : (i += 1) {
        try testing.expectEqual(@as(u64, i + 1), r.lsn);
        try testing.expectEqual(@as(i64, @intCast(i)), r.ts);
        try testing.expectEqualStrings(payloadOf(&b, i), r.payload);
    }
    try testing.expectEqual(n, i);
    var rep = try log.verify(gpa);
    defer rep.deinit(gpa);
    try testing.expect(rep.clean());
    for (0..n) |k| {
        const pos = (try log.seek(k + 1)).?;
        try testing.expectEqual(@as(u64, k + 1), pos.lsn);
        const pt = (try log.seekTime(@intCast(k))).?;
        try testing.expectEqual(@as(u64, k + 1), pt.lsn);
    }
}

/// A log with one segment holding `n` records, closed cleanly.
fn written(sim: *SimStorage, n: usize) !void {
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try log.rotate(1);
    try fill(&log, 0, n);
}

test "a clean close writes the mark, and the next open walks nothing" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 300);
    try testing.expect(sim.fileContent("TAIL") != null);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    const st = log.stats();
    try testing.expect(st.open_mark_used);
    try testing.expectEqual(@as(u64, 0), st.open_walked_bytes);
    try testing.expectEqual(@as(u64, 0), st.bytes_cut_on_open);
    try expectRecords(&log, 300);
    // And it appends from where the mark said, then does it again.
    try fill(&log, 300, 310);
    try expectRecords(&log, 310);
}

test "no mark, no walk skipped: a log written without one opens as before and gets one on its next close" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 200);
    try sim.storage().delete("TAIL");
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        const st = log.stats();
        try testing.expect(!st.open_mark_used);
        try testing.expectEqual(@as(u64, sim.fileContent(seg1).?.len - seglog.segment_header_len), st.open_walked_bytes);
        try expectRecords(&log, 200);
    }
    try testing.expect(sim.fileContent("TAIL") != null);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(log.stats().open_mark_used);
    try expectRecords(&log, 200);
}

test "an unclean close after a clean one: only what was appended since is walked and checked" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 100);
    const len_marked = sim.fileContent(seg1).?.len;
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        try fill(&log, 100, 150);
        // The process dies here: no sync of a mark, nothing more.
        sim.crash_mode = .keep_unsynced;
        sim.ops_until_crash = 0;
        log.close();
        sim.reboot();
    }
    const len_now = sim.fileContent(seg1).?.len;
    try testing.expect(len_now > len_marked);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    const st = log.stats();
    try testing.expect(st.open_mark_used);
    try testing.expectEqual(@as(u64, len_now - len_marked), st.open_walked_bytes);
    try expectRecords(&log, 150);
}

test "records appended after a mark and torn are cut by the walk past it" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 100);
    const good = sim.fileContent(seg1).?.len;
    try sim.appendDurable(seg1, "\x01\x02\x03\x04\x05");
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(log.stats().open_mark_used);
    try testing.expectEqual(@as(u64, 5), log.bytesCutOnOpen());
    try testing.expectEqual(good, sim.fileContent(seg1).?.len);
    try expectRecords(&log, 100);
}

test "a damaged or truncated mark is ignored, whichever byte it is" {
    var base = SimStorage.init(gpa);
    defer base.deinit();
    // Every variant of the mark reads and seeks every record, so a Debug run
    // keeps the segment short (still over ten index entries).
    const records: usize = if (@import("builtin").mode != .debug or testing.environ.getPosix("SEGLOG_FUZZ") != null) 120 else 30;
    try written(&base, records);
    const mark = try gpa.dupe(u8, base.fileContent("TAIL").?);
    defer gpa.free(mark);
    const seg = try gpa.dupe(u8, base.fileContent(seg1).?);
    defer gpa.free(seg);
    // A flip anywhere, and every shorter prefix.
    var variant: usize = 0;
    while (variant < mark.len * 2) : (variant += 1) {
        var sim = SimStorage.init(gpa);
        defer sim.deinit();
        try sim.installFile(seg1, seg);
        // The manifest of `base`, copied: the log needs it to open.
        try sim.installFile("MANIFEST", base.fileContent("MANIFEST").?);
        if (variant < mark.len) {
            const m = try gpa.dupe(u8, mark);
            defer gpa.free(m);
            m[variant] ^= 0x40;
            try sim.installFile("TAIL", m);
        } else {
            try sim.installFile("TAIL", mark[0 .. variant - mark.len]);
        }
        var log = Log.open(gpa, sim.storage(), opts) catch |e| {
            std.debug.print("mark variant {d} failed to open: {t}\n", .{ variant, e });
            return e;
        };
        defer log.close();
        // A flip in a field the mark carries redundantly (the unused part of
        // the format) cannot exist: every byte is under the CRC.
        try testing.expect(!log.stats().open_mark_used);
        try testing.expectEqual(@as(u64, seg.len - seglog.segment_header_len), log.stats().open_walked_bytes);
        try expectRecords(&log, records);
    }
}

test "a mark that points past the end of its segment is ignored" {
    var base = SimStorage.init(gpa);
    defer base.deinit();
    try written(&base, 100);
    const long = try gpa.dupe(u8, base.fileContent(seg1).?);
    defer gpa.free(long);
    // The mark's verified end is the long file's size; the segment is now a
    // shorter one that ends at a record boundary (the first 40 records).
    var cut_log = SimStorage.init(gpa);
    defer cut_log.deinit();
    try written(&cut_log, 40);
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try sim.installFile(seg1, cut_log.fileContent(seg1).?);
    try sim.installFile("MANIFEST", cut_log.fileContent("MANIFEST").?);
    try sim.installFile("TAIL", base.fileContent("TAIL").?);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(!log.stats().open_mark_used);
    try expectRecords(&log, 40);
}

test "a mark of another segment is ignored" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 30);
    const old = try gpa.dupe(u8, sim.fileContent("TAIL").?);
    defer gpa.free(old);
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        try log.rotate(2);
        var b: [40]u8 = undefined;
        for (30..60) |i| _ = try log.appendAt(@intCast(i), payloadOf(&b, i));
    }
    // The close rewrote the mark for segment 2; put segment 1's back.
    try sim.installFile("TAIL", old);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(!log.stats().open_mark_used);
    try expectRecords(&log, 60);
}

test "a mark whose last record is not what it names is ignored, and the walk finds the damage" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 80);
    const len = sim.fileContent(seg1).?.len;
    // Flip a byte in the last record's payload: the mark names it by offset
    // and CRC.
    sim.flipByte(seg1, len - 3);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(!log.stats().open_mark_used);
    try testing.expect(log.bytesCutOnOpen() > 0);
    try expectRecords(&log, 79);
}

test "a mark for an empty segment, and for a segment with only a seal-less header" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        try log.rotate(1);
    }
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        try testing.expect(log.stats().open_mark_used);
        try testing.expectEqual(@as(?u64, 1), log.activeSegment());
        try fill(&log, 0, 5);
    }
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(log.stats().open_mark_used);
    try expectRecords(&log, 5);
}

test "truncateAfter removes the mark, and the cut segment is walked" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 50);
    var log = try Log.open(gpa, sim.storage(), opts);
    try testing.expect(log.stats().open_mark_used);
    try log.truncateAfter(20);
    try testing.expect(sim.fileContent("TAIL") == null);
    log.close();
    var again = try Log.open(gpa, sim.storage(), opts);
    defer again.close();
    try testing.expect(again.stats().open_mark_used);
    try expectRecords(&again, 20);
}

test "a mark with compaction in the log's other segments, and a compacted newest after truncateAfter, stay correct" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        try log.rotate(1);
        var b: [40]u8 = undefined;
        for (0..30) |i| _ = try log.appendAt(@intCast(i), payloadOf(&b, i));
        try log.rotate(2);
        for (30..60) |i| _ = try log.appendAt(@intCast(i), payloadOf(&b, i));
        _ = try log.compact(1, {}, keepEven);
        // Cut back into the compacted segment: it becomes the newest again.
        try log.truncateAfter(25);
    }
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(log.stats().open_mark_used);
    var it = log.iterator(null);
    defer it.deinit();
    var n: usize = 0;
    var prev: u64 = 0;
    while (try it.next()) |r| : (n += 1) {
        try testing.expect(r.lsn > prev);
        prev = r.lsn;
    }
    try testing.expect(n > 0 and n < 25);
    // Records 2, 4, .. 24 survive: the next LSN is past the last one seen (25), not
    // past the record count (base + 12), whether or not a mark was read.
    try testing.expectEqual(@as(u64, 25), log.nextLsn());
    var rep = try log.verify(gpa);
    defer rep.deinit(gpa);
    try testing.expect(rep.clean());
}

fn keepEven(_: void, r: seglog.Record) bool {
    return r.lsn % 2 == 0;
}

test "a crash at every side effect of a close (and of the recovering open) loses nothing acknowledged" {
    const n_before = 40;
    const n_after = 25;
    // How many side effects a close of a session that appended `n_after`
    // records after a clean close takes.
    var close_ops: usize = 0;
    {
        var sim = SimStorage.init(gpa);
        defer sim.deinit();
        try written(&sim, n_before);
        var log = try Log.open(gpa, sim.storage(), opts);
        try fill(&log, n_before, n_before + n_after);
        const before = sim.ops_seen;
        log.close();
        close_ops = sim.ops_seen - before;
    }
    try testing.expect(close_ops >= 2);
    var used_mark: usize = 0;
    var ignored_mark: usize = 0;
    for ([_]CrashMode{ .lose_unsynced, .keep_unsynced, .torn_tail }) |mode| {
        for ([_]u64{ 0, 128 }) |prealloc| {
            for (0..close_ops + 1) |point| {
                var second: usize = 0;
                while (true) : (second += 1) {
                    var sim = SimStorage.init(gpa);
                    defer sim.deinit();
                    var o = opts;
                    o.preallocate = prealloc;
                    {
                        var log = try Log.open(gpa, sim.storage(), o);
                        defer log.close();
                        try log.rotate(1);
                        try fill(&log, 0, n_before);
                    }
                    {
                        var log = try Log.open(gpa, sim.storage(), o);
                        try fill(&log, n_before, n_before + n_after);
                        sim.crash_mode = mode;
                        sim.ops_until_crash = point;
                        log.close();
                        sim.reboot();
                    }
                    // A second crash inside the recovering open, at its `second` side effect.
                    sim.crash_mode = mode;
                    sim.ops_until_crash = second;
                    const recovered = if (Log.open(gpa, sim.storage(), o)) |l| blk: {
                        var lg = l;
                        lg.close();
                        break :blk true;
                    } else |e| switch (e) {
                        error.Crashed => false,
                        else => return e,
                    };
                    sim.reboot();
                    var log = try Log.open(gpa, sim.storage(), o);
                    defer log.close();
                    if (log.stats().open_mark_used) used_mark += 1 else ignored_mark += 1;
                    expectRecords(&log, n_before + n_after) catch |e| {
                        std.debug.print("mark crash sweep FAILED: mode={t} prealloc={d} point={d} second={d}\n", .{ mode, prealloc, point, second });
                        return e;
                    };
                    if (recovered) break;
                }
            }
        }
    }
    // Teeth: some crashes left a mark that was used, and some left none (or a
    // torn one) that was ignored.
    try testing.expect(used_mark > 0);
    try testing.expect(ignored_mark > 0);
}

// ── a mark that passes its CRC but is wrong ─────────────────────────────────
//
// The CRC covers every byte of the mark, so a flipped byte never reaches the
// field checks; these forge a mark whose fields lie and whose CRC is right.

const tail_len_fixed = 76;

/// A log of `n` records closed cleanly, its mark edited by `edit` (given the
/// mark's bytes and the segment's size) and re-sealed with a correct CRC; then
/// opened: the mark must be ignored, and the records all there.
fn forgedMarkIgnored(n: usize, junk: usize, edit: *const fn ([]u8, u64) void) !void {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, n);
    if (junk != 0) try sim.appendDurable(seg1, "\x00\x01\x02\x03\x04\x05\x06\x07"[0..junk]);
    const size: u64 = sim.fileContent(seg1).?.len;
    const m = try gpa.dupe(u8, sim.fileContent("TAIL").?);
    defer gpa.free(m);
    edit(m, size);
    std.mem.writeInt(u32, m[m.len - 4 ..][0..4], @import("crc32c").hash(m[0 .. m.len - 4]), .little);
    try sim.installFile("TAIL", m);
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(!log.stats().open_mark_used);
    try expectRecords(&log, n);
}

fn setU32(m: []u8, at: usize, v: u32) void {
    std.mem.writeInt(u32, m[at..][0..4], v, .little);
}
fn setU64(m: []u8, at: usize, v: u64) void {
    std.mem.writeInt(u64, m[at..][0..8], v, .little);
}
fn getU64(m: []u8, at: usize) u64 {
    return std.mem.readInt(u64, m[at..][0..8], .little);
}

const Forge = struct {
    fn version(m: []u8, _: u64) void {
        setU32(m, 4, 2);
    }
    fn otherId(m: []u8, _: u64) void {
        setU64(m, 8, 2);
    }
    fn otherBase(m: []u8, _: u64) void {
        setU64(m, 16, 2);
    }
    fn compactedFlag(m: []u8, _: u64) void {
        setU32(m, 68, 1);
    }
    fn unknownFlag(m: []u8, _: u64) void {
        setU32(m, 68, 2);
    }
    fn pastEof(m: []u8, size: u64) void {
        setU64(m, 24, size + 1);
    }
    fn longerThanLast(m: []u8, _: u64) void {
        // The verified end 3 bytes past the last record's end (junk lies there).
        setU64(m, 24, getU64(m, 24) + 3);
    }
    fn storedCrc(m: []u8, _: u64) void {
        m[40] ^= 1;
    }
    fn countOff(m: []u8, _: u64) void {
        setU64(m, 44, getU64(m, 44) + 1);
    }
    fn indexPastEnd(m: []u8, _: u64) void {
        const n = std.mem.readInt(u32, m[72..76], .little);
        std.debug.assert(n > 0);
        // The last entry names an offset at the verified end: outside the verified bytes.
        setU64(m, tail_len_fixed + (n - 1) * 24 + 8, getU64(m, 24));
    }
    fn zeroLastOff(m: []u8, _: u64) void {
        setU64(m, 32, 0);
    }
    fn magic(m: []u8, _: u64) void {
        m[0] ^= 1;
    }
    /// The entry count the header claims is not the number of entries the file holds.
    fn entryCountOff(m: []u8, _: u64) void {
        setU32(m, 72, std.mem.readInt(u32, m[72..76], .little) + 1);
    }
    /// "No record yet" (count 0, verified end at the header) but a last-record offset.
    fn emptyWithLastOff(m: []u8, _: u64) void {
        setU64(m, 32, 100);
    }
    fn entryBelowHeader(m: []u8, _: u64) void {
        setU64(m, tail_len_fixed + 8, 8);
    }
    fn entryLsnNotRising(m: []u8, _: u64) void {
        setU64(m, tail_len_fixed + 24, getU64(m, tail_len_fixed));
    }
    fn entryOffsetNotRising(m: []u8, _: u64) void {
        setU64(m, tail_len_fixed + 24 + 8, getU64(m, tail_len_fixed + 8));
    }
    fn entryMaxBeforeFalls(m: []u8, _: u64) void {
        setU64(m, tail_len_fixed + 16, std.math.maxInt(i64));
    }
    /// "No record yet" with the verified end far past the header.
    fn emptyButNot(m: []u8, _: u64) void {
        setU64(m, 32, 0);
        setU64(m, 44, 0);
    }
};

test "a mark with a right CRC and a wrong field is ignored, whichever field" {
    try forgedMarkIgnored(120, 0, &Forge.version);
    try forgedMarkIgnored(120, 0, &Forge.otherId);
    try forgedMarkIgnored(120, 0, &Forge.otherBase);
    try forgedMarkIgnored(120, 0, &Forge.compactedFlag);
    try forgedMarkIgnored(120, 0, &Forge.unknownFlag);
    try forgedMarkIgnored(120, 0, &Forge.pastEof);
    try forgedMarkIgnored(120, 8, &Forge.longerThanLast);
    try forgedMarkIgnored(120, 0, &Forge.storedCrc);
    try forgedMarkIgnored(120, 0, &Forge.countOff);
    try forgedMarkIgnored(120, 0, &Forge.indexPastEnd);
    try forgedMarkIgnored(120, 0, &Forge.zeroLastOff);
    try forgedMarkIgnored(120, 0, &Forge.emptyButNot);
    try forgedMarkIgnored(120, 0, &Forge.magic);
    try forgedMarkIgnored(120, 0, &Forge.entryCountOff);
    try forgedMarkIgnored(0, 0, &Forge.emptyWithLastOff);
    // The sparse index must be the ordered, in-segment list `.idx` holds: offsets inside
    // the verified bytes, LSN and offset strictly rising, the timestamp bound never falling.
    try forgedMarkIgnored(120, 0, &Forge.entryBelowHeader);
    try forgedMarkIgnored(120, 0, &Forge.entryLsnNotRising);
    try forgedMarkIgnored(120, 0, &Forge.entryOffsetNotRising);
    try forgedMarkIgnored(120, 0, &Forge.entryMaxBeforeFalls);
}

test "a clean reopen keeps the mark: open, close with nothing appended, open again uses it" {
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    try written(&sim, 100);
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        try testing.expect(log.stats().open_mark_used);
    }
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expect(log.stats().open_mark_used);
    try testing.expectEqual(@as(u64, 0), log.stats().open_walked_bytes);
    try expectRecords(&log, 100);
}

test "a deferred-sync close, a crash that keeps the mark and punches holes in the data: no mark vouches for bytes that were not synced" {
    var vouched: usize = 0;
    for ([_]u64{ 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 }) |seed| {
        for (0..8) |point| {
            var sim = SimStorage.init(gpa);
            defer sim.deinit();
            const o: seglog.Options = .{ .create = true, .index_interval = 64, .sync = .manual };
            {
                var log = try Log.open(gpa, sim.storage(), o);
                defer log.close();
                try log.rotate(1);
                try fill(&log, 0, 30);
                try log.sync();
            }
            {
                var log = try Log.open(gpa, sim.storage(), o);
                try fill(&log, 30, 60); // 30 appends, none synced
                sim.crash_mode = .reorder_unsynced;
                sim.reorder_seed = seed;
                sim.ops_until_crash = point;
                log.close(); // syncs, then writes the mark
                if (!sim.crashed) {
                    // The close got through: the power goes right after it.
                    // The name of the mark is made durable (something else did a
                    // directory sync), its content was never synced.
                    sim.ops_until_crash = 1;
                    try sim.storage().syncDir();
                    if (Log.open(gpa, sim.storage(), o)) |l| {
                        var again = l;
                        again.close();
                        return error.DidNotCrash;
                    } else |e| try testing.expectEqual(error.Crashed, e);
                }
                sim.reboot();
            }
            var log = try Log.open(gpa, sim.storage(), o);
            defer log.close();
            if (log.stats().open_mark_used) vouched += 1;
            // Whatever survived is a clean prefix: no hole, nothing past one.
            var it = log.iterator(null);
            defer it.deinit();
            var k: u64 = 0;
            while (try it.next()) |r| : (k += 1) try testing.expectEqual(k + 1, r.lsn);
            if (k < 30) std.debug.print("only {} records survived (seed {}, crash point {})\n", .{ k, seed, point });
            try testing.expect(k >= 30);
            var rep = try log.verify(gpa);
            defer rep.deinit(gpa);
            try testing.expect(rep.clean());
        }
    }
    try testing.expect(vouched > 0);
}

test "a compacted segment that is the newest and sealed goes on after the LSN range its seal names" {
    // The state a crash inside `truncateAfter` leaves (the later segments out of the
    // manifest, the segment not yet cut): a compacted segment, sealed, newest.
    var sim = SimStorage.init(gpa);
    defer sim.deinit();
    {
        var log = try Log.open(gpa, sim.storage(), opts);
        defer log.close();
        try log.rotate(1);
        var b: [40]u8 = undefined;
        for (0..5) |i| _ = try log.appendAt(@intCast(i), payloadOf(&b, i)); // LSNs 1-5
        try log.rotate(2);
        _ = try log.appendAt(5, "six"); // LSN 6
        _ = try log.compact(1, {}, dropLast); // LSN 5 goes: the segment's records end at 4, its seal says 5
    }
    // Segment 1 alone in a new manifest.
    try sim.installFile("MANIFEST", "");
    try Log.rebuildManifest(gpa, sim.storage(), &.{1});
    try sim.storage().delete("TAIL");
    var log = try Log.open(gpa, sim.storage(), opts);
    defer log.close();
    try testing.expectEqual(@as(?u64, null), log.activeSegment());
    try testing.expectEqual(@as(u64, 6), log.nextLsn());
    try log.rotate(3);
    try testing.expectEqual(@as(u64, 6), (try log.append("again")).lsn);
}

fn dropLast(_: void, r: seglog.Record) bool {
    return r.lsn != 5;
}
