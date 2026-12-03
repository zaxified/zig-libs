// SPDX-License-Identifier: MIT

//! Deterministic fuzz driver for pgrepl (2026-12-03).
//!
//! Two harnesses, each generic over its source of choices (`S`):
//! - `pgrepl-pgoutput`: a run of pgoutput messages through one `Decoder` and
//!   one `RelationCache` — messages of the live server's recording
//!   (`testdata/pgoutput.bin`) as they are, damaged, cut short, with a byte
//!   added, or arbitrary bytes. Oracles: a recorded message decoded in the
//!   stream state it was recorded in gives the same kind; an error leaves the
//!   state as it was; a message one byte longer than an accepted one is
//!   refused, and so is every strict prefix of it (but for Stream Abort's
//!   two forms); decoding is deterministic; everything an accepted message
//!   hands out (columns, values, truncated relations) can be walked, and the
//!   relation cache keeps what it was given.
//! - `pgrepl-stream`: `stream.parse` over damaged XLogData / keepalive and
//!   arbitrary bytes (accepted exactly when the length and the tag say so),
//!   the standby status and hot standby feedback encodings read back field by
//!   field, and `Lsn` text both ways.
//! - `pgrepl-commands`: a timeline history file (`HistoryIterator`) and a
//!   base backup's stream messages (`parseBackupMessage`), genuine shapes
//!   damaged or arbitrary bytes. Oracles: accepted history entries increase
//!   and, written back as lines, read back the same; a stream message is
//!   accepted exactly when its tag and length say so, its fields where the
//!   format puts them.
//!
//! Driver: `PGREPL_FUZZ=<runs>[,<first seed>]` (testkit's fuzz driver; `_ONLY`
//! selects a harness by name, `_MS`, `_SEEDFILE`, `_INPUT` as documented
//! there).

const std = @import("std");
const testing = std.testing;
const fuzz_driver = @import("testkit").fuzz.driver;
const pgoutput = @import("pgoutput.zig");
const stream = @import("stream.zig");
const Lsn = @import("lsn.zig").Lsn;
const commands = @import("commands.zig");

const recording = @embedFile("testdata/pgoutput.bin");

/// A recorded message and the decoder's stream state when it came.
const Recorded = struct { msg: []const u8, in_stream: bool, kind: std.meta.Tag(pgoutput.Message) };

const corpus: []const Recorded = blk: {
    @setEvalBranchQuota(10_000_000);
    var list: []const Recorded = &.{};
    var rest: []const u8 = recording;
    var in_stream = false;
    while (rest.len != 0) {
        const len = std.mem.readInt(u32, rest[0..4], .big);
        const msg = rest[4..][0..len];
        rest = rest[4 + len ..];
        const tag = msg[0];
        const kind: std.meta.Tag(pgoutput.Message) = switch (tag) {
            'B' => .begin,
            'C' => .commit,
            'O' => .origin,
            'R' => .relation,
            'Y' => .type,
            'I' => .insert,
            'U' => .update,
            'D' => .delete,
            'T' => .truncate,
            'M' => .message,
            'S' => .stream_start,
            'E' => .stream_stop,
            'c' => .stream_commit,
            'A' => .stream_abort,
            'b' => .begin_prepare,
            'P' => .prepare,
            'K' => .commit_prepared,
            'r' => .rollback_prepared,
            'p' => .stream_prepare,
            else => @compileError("unknown recorded message"),
        };
        list = list ++ [_]Recorded{.{ .msg = msg, .in_stream = in_stream, .kind = kind }};
        if (tag == 'S') in_stream = true;
        if (tag == 'E') in_stream = false;
    }
    break :blk list;
};

fn Marker(comptime Label: type) type {
    return struct {
        var counts: [@typeInfo(Label).@"enum".field_names.len]usize = @splat(0);

        fn mark(comptime l: Label) void {
            counts[@backingInt(l)] += 1;
            fuzz_driver.hit(@tagName(l));
        }

        fn reach(comptime harness: anytype, comptime name: []const u8, seeds: usize) !void {
            counts = @splat(0);
            for (0..seeds) |seed| {
                var prng = std.Random.DefaultPrng.init(seed);
                var rng: fuzz_driver.Rng = .{ .r = prng.random() };
                harness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
                    std.debug.print(name ++ " seed {d}: {t}\n", .{ seed, err });
                    return err;
                };
            }
            for (counts, 0..) |n, i| if (n == 0) {
                std.debug.print("reach: " ++ name ++ " label {t} never hit in {d} seeds\n", .{ @as(Label, @fromBackingInt(@intCast(i))), seeds });
                return error.HarnessDoesNotReach;
            };
        }
    };
}

/// `template` into `buf` with 1-3 octets changed (often a length or count
/// byte: the first 16 after the tag hold most of them).
fn damage(src: anytype, buf: []u8, template: []const u8) []u8 {
    const n = @min(template.len, buf.len);
    if (template.ptr != buf.ptr) @memcpy(buf[0..n], template[0..n]);
    if (n == 0) return buf[0..0];
    for (0..src.valueRangeAtMost(u8, 1, 3)) |_| {
        const at = if (src.value(bool)) src.index(@min(n, 24)) else src.index(n);
        buf[at] = switch (src.valueRangeAtMost(u8, 0, 5)) {
            0 => buf[at] +% 1,
            1 => buf[at] -% 1,
            2 => 0,
            3 => 0xff,
            4 => "BCORYIUDTMSEcAbPKrpntuNKO"[src.index(25)],
            else => src.value(u8),
        };
    }
    return buf[0..n];
}

// ── pgrepl-pgoutput ─────────────────────────────────────────────────────────

const OutLabel = enum {
    recorded_ok,
    damaged_ok,
    damaged_refused,
    arbitrary_refused,
    cut_refused,
    longer_refused,
    out_of_order,
    relation_cached,
    row_walked,
};
const OutMark = Marker(OutLabel);

/// Every slice an accepted message hands out, walked to its end.
fn walk(m: pgoutput.Message) void {
    switch (m) {
        .relation => |r| {
            var it = r.columns();
            var k: usize = 0;
            while (it.next()) |c| : (k += 1) std.mem.doNotOptimizeAway(c.name.len);
            std.debug.assert(k == r.ncolumns);
        },
        .insert => |i| walkTuple(i.new),
        .update => |u| {
            if (u.old) |o| walkTuple(o);
            std.debug.assert((u.old == null) == (u.old_kind == null));
            walkTuple(u.new);
        },
        .delete => |d| walkTuple(d.old),
        .truncate => |t| {
            for (0..t.nrelations) |i| std.mem.doNotOptimizeAway(t.relation(i).?);
            std.debug.assert(t.relation(t.nrelations) == null);
        },
        else => {},
    }
}

fn walkTuple(t: pgoutput.Tuple) void {
    var it = t.values();
    var k: usize = 0;
    while (it.next()) |v| : (k += 1) switch (v) {
        .text, .binary => |b| std.mem.doNotOptimizeAway(b.len),
        .null, .unchanged_toast => {},
    };
    std.debug.assert(k == t.ncolumns);
    OutMark.mark(.row_walked);
}

fn fuzzPgoutput(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var dec: pgoutput.Decoder = .{ .in_stream = src.value(bool) };
    var cache: pgoutput.RelationCache = .init(gpa);
    defer cache.deinit();
    var buf: [2048]u8 = undefined;
    var longer: [2049]u8 = undefined;

    for (0..src.valueRangeAtMost(u8, 1, 8)) |_| {
        const rec = corpus[src.index(corpus.len)];
        const how = src.valueRangeAtMost(u8, 0, 9);
        if (how == 0) dec.in_stream = rec.in_stream; // as recorded: must decode
        const msg: []const u8 = switch (how) {
            0, 1 => rec.msg,
            2 => blk: {
                const n: usize = src.valueRangeAtMost(u16, 0, 64);
                src.bytes(buf[0..n]);
                break :blk buf[0..n];
            },
            3 => rec.msg[0..src.index(rec.msg.len)],
            else => damage(src, &buf, rec.msg),
        };
        const before = dec;
        const res = dec.decode(msg);
        const m = res catch |err| {
            if (dec.in_stream != before.in_stream) return error.StateChangedOnError;
            if (how == 0) return error.RecordedRefused;
            if (err == error.StreamOutOfOrder) OutMark.mark(.out_of_order);
            switch (how) {
                2 => OutMark.mark(.arbitrary_refused),
                3 => OutMark.mark(.cut_refused),
                else => OutMark.mark(.damaged_refused),
            }
            continue;
        };
        if (how == 3) {
            // A strict prefix of a recorded message: only a short Stream Abort
            // (the form without the parallel fields) can be a message itself.
            if (!(msg.len == 9 and msg[0] == 'A')) return error.PrefixAccepted;
        }
        if (how == 0 and std.meta.activeTag(m) != rec.kind) return error.RecordedKindChanged;
        switch (how) {
            0 => OutMark.mark(.recorded_ok),
            4...9 => OutMark.mark(.damaged_ok),
            else => {},
        }
        walk(m);

        // The same bytes from the same state: the same kind.
        var again = before;
        const m2 = again.decode(msg) catch return error.NotDeterministic;
        if (std.meta.activeTag(m2) != std.meta.activeTag(m) or again.in_stream != dec.in_stream) return error.NotDeterministic;
        // One byte more is left over.
        if (msg.len < longer.len) {
            @memcpy(longer[0..msg.len], msg);
            longer[msg.len] = src.value(u8);
            var d3 = before;
            if (d3.decode(longer[0 .. msg.len + 1])) |_| {
                return error.LongerAccepted;
            } else |_| OutMark.mark(.longer_refused);
        }
        // Every strict prefix is short of something.
        for (0..msg.len) |k| {
            var d4 = before;
            if (d4.decode(msg[0..k])) |pm| {
                if (!(m == .stream_abort and k == 9 and pm == .stream_abort)) return error.PrefixAccepted;
            } else |_| {}
        }

        if (m == .relation) {
            const r = m.relation;
            cache.put(&r) catch |e| return e;
            const e = cache.get(r.oid) orelse return error.CacheLost;
            if (e.columns.len != r.ncolumns or !std.mem.eql(u8, e.name, r.name) or !std.mem.eql(u8, e.namespace, r.namespace))
                return error.CacheDiffers;
            var it = r.columns();
            for (e.columns) |c| {
                const want = it.next().?;
                if (!std.mem.eql(u8, c.name, want.name) or c.type_oid != want.type_oid or c.key != want.key) return error.CacheDiffers;
            }
            OutMark.mark(.relation_cached);
        }
    }
}

// ── pgrepl-stream ───────────────────────────────────────────────────────────

const StreamLabel = enum {
    xlog_ok,
    keepalive_ok,
    refused,
    status_round_trip,
    feedback_round_trip,
    lsn_round_trip,
    lsn_text_refused,
};
const StreamMark = Marker(StreamLabel);

fn rd(comptime T: type, b: []const u8, at: usize) T {
    return std.mem.readInt(T, b[at..][0..@sizeOf(T)], .big);
}

fn fuzzStream(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    _ = gpa;
    var buf: [96]u8 = undefined;
    switch (src.valueRangeAtMost(u8, 0, 4)) {
        0, 1 => {
            // A server message: genuine shapes damaged, or bytes.
            var n: usize = undefined;
            if (src.value(bool)) {
                n = src.valueRangeAtMost(u16, 0, buf.len);
                src.bytes(buf[0..n]);
            } else {
                const keep = src.value(bool);
                n = if (keep) 18 else 25 + src.valueRangeAtMost(u16, 0, 40);
                src.bytes(buf[0..n]);
                buf[0] = if (keep) 'k' else 'w';
                if (keep) buf[17] = src.valueRangeAtMost(u8, 0, 1);
                if (src.value(bool)) n = damage(src, &buf, buf[0..n]).len;
                if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
            }
            const msg = buf[0..n];
            const want_ok = n >= 1 and ((msg[0] == 'w' and n >= 25) or (msg[0] == 'k' and n == 18));
            if (stream.parse(msg)) |m| {
                if (!want_ok) return error.AcceptedBadMessage;
                switch (m) {
                    .xlog_data => |x| {
                        if (x.data.len != n - 25 or x.wal_start.toInt() != rd(u64, msg, 1) or x.server_time != rd(i64, msg, 17))
                            return error.FieldsWrong;
                        StreamMark.mark(.xlog_ok);
                    },
                    .keepalive => |k| {
                        if (k.server_wal_end.toInt() != rd(u64, msg, 1) or k.reply_requested != (msg[17] != 0))
                            return error.FieldsWrong;
                        StreamMark.mark(.keepalive_ok);
                    },
                }
            } else |_| {
                if (want_ok) return error.RefusedGoodMessage;
                StreamMark.mark(.refused);
            }
        },
        2 => {
            const st: stream.StandbyStatus = .{
                .write = .fromInt(src.value(u64)),
                .flush = .fromInt(src.value(u64)),
                .apply = .fromInt(src.value(u64)),
                .client_time = src.value(i64),
                .reply_requested = src.value(bool),
            };
            var w: std.Io.Writer = .fixed(&buf);
            try st.encode(&w);
            const b = w.buffered();
            if (b.len != stream.StandbyStatus.len or b[0] != 'r' or rd(u64, b, 1) != st.write.toInt() or
                rd(u64, b, 9) != st.flush.toInt() or rd(u64, b, 17) != st.apply.toInt() or
                rd(i64, b, 25) != st.client_time or b[33] != @intFromBool(st.reply_requested))
                return error.StatusEncoding;
            StreamMark.mark(.status_round_trip);
        },
        3 => {
            const hf: stream.HotStandbyFeedback = .{
                .client_time = src.value(i64),
                .xmin = src.value(u32),
                .xmin_epoch = src.value(u32),
                .catalog_xmin = src.value(u32),
                .catalog_xmin_epoch = src.value(u32),
            };
            var w: std.Io.Writer = .fixed(&buf);
            try hf.encode(&w);
            const b = w.buffered();
            if (b.len != stream.HotStandbyFeedback.len or b[0] != 'h' or rd(i64, b, 1) != hf.client_time or
                rd(u32, b, 9) != hf.xmin or rd(u32, b, 13) != hf.xmin_epoch or
                rd(u32, b, 17) != hf.catalog_xmin or rd(u32, b, 21) != hf.catalog_xmin_epoch)
                return error.FeedbackEncoding;
            StreamMark.mark(.feedback_round_trip);
        },
        else => {
            // Lsn: a value to text and back; arbitrary text either refused or
            // read to a value that prints and reads back the same.
            const v = src.value(u64);
            var tb: [Lsn.max_text_len]u8 = undefined;
            const t = std.fmt.bufPrint(&tb, "{f}", .{Lsn.fromInt(v)}) catch return error.LsnTextTooLong;
            if ((Lsn.parse(t) catch return error.LsnOwnTextRefused).toInt() != v) return error.LsnRoundTrip;
            const set = "0123456789abcdefABCDEFg/ -+";
            const n: usize = src.valueRangeAtMost(u8, 0, 20);
            for (buf[0..n]) |*c| c.* = set[src.index(set.len)];
            if (Lsn.parse(buf[0..n])) |l| {
                const t2 = std.fmt.bufPrint(&tb, "{f}", .{l}) catch return error.LsnTextTooLong;
                if ((Lsn.parse(t2) catch return error.LsnOwnTextRefused).toInt() != l.toInt()) return error.LsnRoundTrip;
                StreamMark.mark(.lsn_round_trip);
            } else |_| StreamMark.mark(.lsn_text_refused);
        },
    }
}

// ── pgrepl-commands ─────────────────────────────────────────────────────────

const CmdLabel = enum {
    history_entry,
    history_end,
    history_refused,
    backup_archive,
    backup_manifest,
    backup_data,
    backup_progress,
    backup_refused,
};
const CmdMark = Marker(CmdLabel);

fn fuzzCommands(comptime S: type, src: *S, gpa: std.mem.Allocator) !void {
    var buf: [256]u8 = undefined;
    if (src.value(bool)) {
        // A history file: lines of genuine shape (some out of order or
        // damaged), comments, blank lines; or bytes from the file's alphabet.
        var w: std.Io.Writer = .fixed(&buf);
        if (src.value(bool)) {
            var tli: u32 = src.valueRangeAtMost(u32, 0, 3);
            for (0..src.valueRangeAtMost(u8, 0, 5)) |_| {
                switch (src.valueRangeAtMost(u8, 0, 7)) {
                    0 => w.writeAll("# comment\n") catch break,
                    1 => w.writeAll(if (src.value(bool)) "\n" else "  \t\r\n") catch break,
                    else => {
                        tli +%= src.valueRangeAtMost(u32, 0, 3);
                        w.print("{d}\t{f}", .{ tli, Lsn.fromInt(src.value(u64)) }) catch break;
                        if (src.value(bool)) w.writeAll("\tno recovery target") catch break;
                        w.writeAll(if (src.value(bool)) "\n" else "\r\n") catch break;
                    },
                }
            }
            if (src.value(bool)) _ = damage(src, buf[0..w.end], buf[0..w.end]);
        } else {
            const set = "0123456789ABCDEFabcdef/\t\n\r# x";
            for (0..src.valueRangeAtMost(u8, 0, 80)) |_| w.writeByte(set[src.index(set.len)]) catch break;
        }
        const text = buf[0..w.end];
        var it: commands.HistoryIterator = .{ .rest = text };
        var again: std.Io.Writer.Allocating = .init(gpa);
        defer again.deinit();
        var entries: std.ArrayList(commands.HistoryEntry) = .empty;
        defer entries.deinit(gpa);
        var last: u32 = 0;
        while (true) {
            const e = it.next() catch {
                CmdMark.mark(.history_refused);
                break;
            } orelse {
                CmdMark.mark(.history_end);
                break;
            };
            if (e.timeline <= last) return error.HistoryNotIncreasing;
            if (std.mem.indexOfAny(u8, e.reason, "\n") != null) return error.HistoryReasonSpansLines;
            last = e.timeline;
            try entries.append(gpa, e);
            CmdMark.mark(.history_entry);
            try again.writer.print("{d}\t{f}", .{ e.timeline, e.switchpoint });
            if (e.reason.len > 0) try again.writer.print("\t{s}", .{e.reason});
            try again.writer.writeAll("\n");
        }
        // What was read, written back as lines, reads back the same.
        var it2: commands.HistoryIterator = .{ .rest = again.written() };
        for (entries.items) |e| {
            const e2 = (it2.next() catch return error.HistoryRewriteRefused) orelse return error.HistoryRewriteShort;
            const reason = std.mem.trimEnd(u8, e.reason, "\r");
            if (e2.timeline != e.timeline or e2.switchpoint != e.switchpoint or !std.mem.eql(u8, e2.reason, reason))
                return error.HistoryRewriteDiffers;
        }
        if ((it2.next() catch return error.HistoryRewriteRefused) != null) return error.HistoryRewriteLong;
    } else {
        // A backup stream message.
        var n: usize = undefined;
        if (src.value(bool)) {
            n = src.valueRangeAtMost(u16, 0, 40);
            src.bytes(buf[0..n]);
            if (n > 0 and src.value(bool)) buf[0] = "nmdpx"[src.index(5)];
        } else {
            var w: std.Io.Writer = .fixed(&buf);
            switch (src.valueRangeAtMost(u8, 0, 3)) {
                0 => try w.print("n{s}.tar\x00{s}\x00", .{ if (src.value(bool)) "base" else "16400", if (src.value(bool)) "" else "/ts/x" }),
                1 => try w.writeAll("m"),
                2 => {
                    try w.writeByte('d');
                    for (0..src.valueRangeAtMost(u8, 0, 20)) |_| try w.writeByte(src.value(u8));
                },
                else => {
                    try w.writeByte('p');
                    try w.writeInt(u64, src.value(u64) >> @intCast(src.valueRangeAtMost(u8, 0, 1)), .big);
                },
            }
            n = w.end;
            if (src.value(bool)) n = damage(src, &buf, buf[0..n]).len;
            if (src.valueRangeAtMost(u8, 0, 3) == 0) n = src.index(n + 1);
        }
        const d = buf[0..n];
        const want_ok = n >= 1 and switch (d[0]) {
            'n' => std.mem.count(u8, d[1..], "\x00") == 2 and d[n - 1] == 0,
            'm' => n == 1,
            'd' => true,
            'p' => n == 9 and d[1] < 0x80,
            else => false,
        };
        if (commands.parseBackupMessage(d)) |m| {
            if (!want_ok) return error.AcceptedBadMessage;
            switch (m) {
                .archive => |a| {
                    if (a.name.len + a.tablespace.len + 3 != n or !std.mem.eql(u8, a.name, d[1..][0..a.name.len]))
                        return error.FieldsWrong;
                    CmdMark.mark(.backup_archive);
                },
                .manifest => CmdMark.mark(.backup_manifest),
                .data => |x| {
                    if (x.ptr != d[1..].ptr or x.len != n - 1) return error.FieldsWrong;
                    CmdMark.mark(.backup_data);
                },
                .progress => |p| {
                    if (p != rd(u64, d, 1)) return error.FieldsWrong;
                    CmdMark.mark(.backup_progress);
                },
            }
        } else |_| {
            if (want_ok) return error.RefusedGoodMessage;
            CmdMark.mark(.backup_refused);
        }
    }
}

// ── the tests ────────────────────────────────────────────────────────────────

test "fuzz driver: PGREPL_FUZZ (pgoutput)" {
    try fuzz_driver.run(fuzzPgoutput, .{ .prefix = "PGREPL_FUZZ", .name = "pgrepl-pgoutput" });
}

test "fuzz driver: PGREPL_FUZZ (stream)" {
    try fuzz_driver.run(fuzzStream, .{ .prefix = "PGREPL_FUZZ", .name = "pgrepl-stream" });
}

test "fuzz driver: PGREPL_FUZZ (commands)" {
    try fuzz_driver.run(fuzzCommands, .{ .prefix = "PGREPL_FUZZ", .name = "pgrepl-commands" });
}

test "fuzz harness: commands, 400 seeds, reaches every outcome" {
    try CmdMark.reach(fuzzCommands, "pgrepl-commands", 400);
}

test "fuzz harness: pgoutput, 400 seeds, reaches every outcome" {
    try OutMark.reach(fuzzPgoutput, "pgrepl-pgoutput", 400);
}

test "fuzz harness: stream, 400 seeds, reaches every outcome" {
    try StreamMark.reach(fuzzStream, "pgrepl-stream", 400);
}

fn smith(comptime harness: anytype) fn (void, *std.testing.Smith) anyerror!void {
    return struct {
        fn f(_: void, sm: *std.testing.Smith) anyerror!void {
            try harness(std.testing.Smith, sm, testing.allocator);
        }
    }.f;
}

test "fuzz: pgoutput and stream never panic" {
    try testing.fuzz({}, smith(fuzzPgoutput), .{});
    try testing.fuzz({}, smith(fuzzStream), .{});
    try testing.fuzz({}, smith(fuzzCommands), .{});
}
