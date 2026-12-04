// SPDX-License-Identifier: MIT

//! LIVE oracle for `pgrepl`: the PostgreSQL server of the pinned release, in
//! its container, with `wal_level=logical`, driven through `pg`.
//!
//! ## What it checks
//!
//!   - **Commands.** IDENTIFY_SYSTEM against `pg_control_system()` and
//!     `pg_control_checkpoint()`; CREATE_REPLICATION_SLOT (logical, two-phase;
//!     physical, reserving WAL) against `pg_replication_slots`;
//!     READ_REPLICATION_SLOT; DROP_REPLICATION_SLOT.
//!   - **pgoutput.** A scripted workload — inserts, updates (key unchanged,
//!     key changed, an unchanged TOAST value), deletes, REPLICA IDENTITY
//!     FULL, TRUNCATE … RESTART IDENTITY CASCADE, an enum column (Type),
//!     transactional and non-transactional messages, a replication origin,
//!     PREPARE / COMMIT PREPARED / ROLLBACK PREPARED, and two transactions
//!     large enough to be streamed (one committed, one rolled back) — decoded
//!     from two slots (`streaming = on` and `parallel`). The decoded stream,
//!     written as one line per message without positions, must equal the
//!     transcript below, written from the workload's meaning (not captured).
//!     Every Begin's final LSN must equal its Commit's, every Begin's xid the
//!     transaction's `pg_current_xact_id()`.
//!   - **Base backup.** BASE_BACKUP with progress, a fast checkpoint, a
//!     SHA256 manifest and a rate limit: one `base.tar` that ends as a tar
//!     ends, progress increasing, the manifest naming the start LSN; with
//!     `target = blackhole` only the archive announced and progress; an
//!     incremental backup after UPLOAD_MANIFEST of the first one's manifest
//!     (`summarize_wal = on`); an unknown compression refused.
//!   - **Timeline history.** A second cluster in the container, started as
//!     a standby and promoted: TIMELINE_HISTORY 2 equals its
//!     `pg_wal/00000002.history`; timeline 1 has none.
//!   - **Typed values.** Every column value of every insert and update
//!     decodes with its column's type (`typed`).
//!   - **Bounded waits.** `CopyBoth.poll` runs out on an idle physical
//!     stream, which then still delivers new WAL.
//!   - **Status updates.** The flush position sent in a standby status update
//!     must become the slot's `confirmed_flush_lsn`; on a physical stream,
//!     `pg_stat_replication.flush_lsn`, and a hot standby feedback's xmin its
//!     `backend_xmin`.
//!
//! `--capture` writes the `parallel` slot's messages (each CopyData message
//! with a 4-byte length; inserts into `big` past the first 3 of each
//! transaction left out) to `src/testdata/pgoutput.bin`, which
//! `src/replay_test.zig` decodes with no server.
//!
//! ## Usage
//!
//!     zig build interop-pgrepl                 # check against the live server
//!     zig build interop-pgrepl -- --capture    # ...and rewrite the recording
//!
//! ## What it needs
//!
//!   - `podman` (rootless) and the pinned image (the digest of
//!     `modules/pg/tools/interop.zig`; pulled if missing).
//!
//! PostgreSQL is a black box here (PostgreSQL License): not distributed with
//! the module; only the observed messages are recorded.

const std = @import("std");
const pg = @import("pg");
const pgrepl = @import("pgrepl");
const net = std.Io.net;
const Lsn = pgrepl.Lsn;
const pgoutput = pgrepl.pgoutput;

const image = "docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e";
const record_file = "modules/pgrepl/src/testdata/pgoutput.bin";

const setup_sql = [_][]const u8{
    "CREATE TYPE mood AS ENUM ('sad', 'ok')",
    "CREATE TABLE t1 (id int PRIMARY KEY, txt text, m mood)",
    "CREATE TABLE tfull (id int, v text)",
    "ALTER TABLE tfull REPLICA IDENTITY FULL",
    "CREATE TABLE toasty (id int PRIMARY KEY, small int, big text)",
    "ALTER TABLE toasty ALTER big SET STORAGE EXTERNAL",
    "CREATE TABLE t2 (id serial PRIMARY KEY)",
    "CREATE TABLE t3 (id int REFERENCES t2)",
    "CREATE TABLE big (id int, pad text)",
    "CREATE PUBLICATION pub FOR ALL TABLES",
    "SELECT pg_replication_origin_create('node_x')",
};

/// One transaction of the workload (`tx`: run between BEGIN and COMMIT with
/// its xid taken; else each statement on its own).
const Step = struct { sql: []const []const u8, tx: bool = true, end: []const u8 = "COMMIT" };

const big_rows = 400;

const workload = [_]Step{
    .{ .sql = &.{"INSERT INTO t1 VALUES (1, 'a', 'ok'), (2, NULL, NULL)"} },
    .{ .sql = &.{"UPDATE t1 SET txt = 'b' WHERE id = 1"} },
    .{ .sql = &.{"UPDATE t1 SET id = 10 WHERE id = 2"} },
    .{ .sql = &.{"DELETE FROM t1 WHERE id = 10"} },
    .{ .sql = &.{ "INSERT INTO tfull VALUES (1, 'x')", "UPDATE tfull SET v = 'y'", "DELETE FROM tfull" } },
    .{ .sql = &.{"INSERT INTO toasty VALUES (1, 0, repeat('x', 10000))"} },
    .{ .sql = &.{"UPDATE toasty SET small = 1"} },
    .{ .sql = &.{ "INSERT INTO t2 DEFAULT VALUES", "INSERT INTO t3 VALUES (1)" } },
    .{ .sql = &.{"TRUNCATE t2 RESTART IDENTITY CASCADE"} },
    .{ .sql = &.{"SELECT pg_logical_emit_message(false, 'pfx', 'nontx')"}, .tx = false },
    .{ .sql = &.{ "SELECT pg_logical_emit_message(true, 'pfx', 'tx')", "INSERT INTO t1 VALUES (3, 'c', 'sad')" } },
    .{ .sql = &.{"SELECT pg_replication_origin_session_setup('node_x')"}, .tx = false },
    .{ .sql = &.{ "SELECT pg_replication_origin_xact_setup('0/1', now())", "INSERT INTO t1 VALUES (4, 'd', 'ok')" } },
    .{ .sql = &.{"SELECT pg_replication_origin_session_reset()"}, .tx = false },
    .{ .sql = &.{"INSERT INTO t1 VALUES (5, 'e', 'ok')"}, .end = "PREPARE TRANSACTION 'g1'" },
    .{ .sql = &.{"COMMIT PREPARED 'g1'"}, .tx = false },
    .{ .sql = &.{"INSERT INTO t1 VALUES (6, 'f', 'ok')"}, .end = "PREPARE TRANSACTION 'g2'" },
    .{ .sql = &.{"ROLLBACK PREPARED 'g2'"}, .tx = false },
    .{ .sql = &.{"INSERT INTO big SELECT g, repeat('p', 200) FROM generate_series(1, 400) g"} },
    .{ .sql = &.{"SELECT pg_logical_emit_message(false, 'end', '')"}, .tx = false },
};

/// The decoded stream, one line per message, written from the workload's
/// meaning. `{abort}` is the abort's form: `lsn` with `streaming =
/// parallel`, `-` otherwise. Values longer than 32 bytes print as `<N bytes>`.
///
/// Two places where the server sends more than the workload names, both
/// documented behaviour: TRUNCATE … RESTART IDENTITY gives the tables new
/// storage, the relation cache entry is invalidated, and pgoutput describes
/// them again (Relation) before the Truncate. And a transaction already
/// known to be aborted when it is decoded is not streamed at all (since
/// PostgreSQL 16 the reorder buffer drops it), so the streamed abort is made
/// live (`{live}`): the large transaction is begun while the slot streams,
/// rolled back once a segment of it has arrived, and a `live` message marks
/// the end. A slot read after another one's live phase also sees that
/// phase's marker (and nothing of its aborted transaction).
const expected =
    \\begin
    \\type public.mood
    \\relation public.t1 d id:int4:key txt:text m:public.mood
    \\insert t1 '1' 'a' 'ok'
    \\insert t1 '2' NULL NULL
    \\commit
    \\begin
    \\update t1 new '1' 'b' 'ok'
    \\commit
    \\begin
    \\update t1 key '2' NULL NULL new '10' NULL NULL
    \\commit
    \\begin
    \\delete t1 key '10' NULL NULL
    \\commit
    \\begin
    \\relation public.tfull f id:int4:key v:text:key
    \\insert tfull '1' 'x'
    \\update tfull full '1' 'x' new '1' 'y'
    \\delete tfull full '1' 'y'
    \\commit
    \\begin
    \\relation public.toasty d id:int4:key small:int4 big:text
    \\insert toasty '1' '0' <10000 bytes>
    \\commit
    \\begin
    \\update toasty new '1' '1' TOAST
    \\commit
    \\begin
    \\relation public.t2 d id:int4:key
    \\insert t2 '1'
    \\relation public.t3 d id:int4
    \\insert t3 '1'
    \\commit
    \\begin
    \\relation public.t2 d id:int4:key
    \\relation public.t3 d id:int4
    \\truncate cascade restart public.t2 public.t3
    \\commit
    \\message nontx pfx 'nontx'
    \\begin
    \\message tx pfx 'tx'
    \\insert t1 '3' 'c' 'sad'
    \\commit
    \\begin
    \\origin node_x
    \\insert t1 '4' 'd' 'ok'
    \\commit
    \\begin_prepare g1
    \\insert t1 '5' 'e' 'ok'
    \\prepare g1
    \\commit_prepared g1
    \\begin_prepare g2
    \\insert t1 '6' 'f' 'ok'
    \\prepare g2
    \\rollback_prepared g2
    \\stream
    \\relation public.big d id:int4 pad:text
    \\stream_commit big=400
    \\message nontx end ''
    \\{live}stream
    \\relation public.big d id:int4 pad:text
    \\stream_abort {abort}
    \\message nontx live '{slot}'
    \\
;

const Recorder = struct {
    out: ?*std.Io.Writer,
    big_in_tx: usize = 0,

    fn add(r: *Recorder, msg: []const u8, decoded: ?pgoutput.Message) !void {
        const w = r.out orelse return;
        if (decoded) |m| switch (m) {
            .insert => |ins| if (ins.xid != null) {
                r.big_in_tx += 1;
                if (r.big_in_tx > 3) return;
            },
            .stream_commit, .stream_abort => r.big_in_tx = 0,
            else => {},
        };
        var len: [4]u8 = undefined;
        std.mem.writeInt(u32, &len, @intCast(msg.len), .big);
        try w.writeAll(&len);
        try w.writeAll(msg);
    }
};

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;

    var capture = false;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else {
            std.debug.print("interop-pgrepl: unknown argument {s} (--capture)\n", .{a});
            return 2;
        }
    }
    const podman_version = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-pgrepl: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(podman_version);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-pgrepl: pulling {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "pull", "-q", image }));
    }

    std.debug.print("interop-pgrepl: step server\n", .{});
    var server = try Server.start(gpa, io, env);
    defer server.stop(gpa, io, env);

    const c = try connect(gpa, io, server.port, "");
    defer c.close();
    const rc = try connect(gpa, io, server.port, "replication=database");
    defer rc.close();

    var bad: usize = 0;

    std.debug.print("interop-pgrepl: step commands\n", .{});
    {
        const sys = try pgrepl.identifySystem(rc);
        const sysid = try one(gpa, c, "SELECT system_identifier FROM pg_control_system()");
        defer gpa.free(sysid);
        const tli = try one(gpa, c, "SELECT timeline_id FROM pg_control_checkpoint()");
        defer gpa.free(tli);
        bad += check(sys.system_id == try std.fmt.parseInt(u64, sysid, 10), "IDENTIFY_SYSTEM systemid", .{});
        bad += check(sys.timeline == try std.fmt.parseInt(u32, tli, 10), "IDENTIFY_SYSTEM timeline", .{});
        bad += check(sys.db_name != null and std.mem.eql(u8, sys.db_name.?.slice(), "postgres"), "IDENTIFY_SYSTEM dbname", .{});
        bad += check(sys.xlog_pos != .invalid, "IDENTIFY_SYSTEM xlogpos", .{});
    }
    for (setup_sql) |sql| _ = try exec(c, sql);
    // `Lsn`'s text is the server's `pg_lsn` output.
    for ([_]u64{ 0, 0x10, 0x2000028, 0x16_B374D848, 1 << 32, std.math.maxInt(u64) }) |v| {
        var q: [96]u8 = undefined;
        const l = Lsn.fromInt(v);
        const t = try one(gpa, c, try std.fmt.bufPrint(&q, "SELECT pg_lsn '{f}'", .{l}));
        defer gpa.free(t);
        var mine: [Lsn.max_text_len]u8 = undefined;
        bad += check(std.mem.eql(u8, t, try std.fmt.bufPrint(&mine, "{f}", .{l})), "pg_lsn output {s} = Lsn {f}", .{ t, l });
    }

    // Two logical slots over the same WAL, one physical one.
    var slot_points: [2]Lsn = undefined;
    for ([_][]const u8{ "s_on", "s_par" }, 0..) |name, i| {
        const slot = try pgrepl.createReplicationSlot(rc, name, .{ .kind = .{ .logical = .{ .two_phase = true, .snapshot = .nothing } } });
        slot_points[i] = slot.consistent_point;
        bad += check(std.mem.eql(u8, slot.name.slice(), name), "CREATE_REPLICATION_SLOT name", .{});
        bad += check(slot.snapshot_name == null, "CREATE_REPLICATION_SLOT no snapshot with NOTHING", .{});
        bad += check(slot.output_plugin != null and std.mem.eql(u8, slot.output_plugin.?.slice(), "pgoutput"), "CREATE_REPLICATION_SLOT plugin", .{});
        var q: [160]u8 = undefined;
        const lsn_text = try one(gpa, c, try std.fmt.bufPrint(&q, "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = '{s}' AND two_phase", .{name}));
        defer gpa.free(lsn_text);
        bad += check((try Lsn.parse(lsn_text)) == slot.consistent_point, "slot {s}: consistent point {f} = confirmed_flush_lsn {s}", .{ name, slot.consistent_point, lsn_text });
    }
    // ALTER_REPLICATION_SLOT (pglogrepl has no call for it): both options, then each alone,
    // read back from pg_replication_slots.
    {
        _ = try pgrepl.createReplicationSlot(rc, "s_alt", .{ .kind = .{ .logical = .{ .snapshot = .nothing } } });
        const steps = [_]struct { opts: pgrepl.commands.AlterOptions, want: []const u8 }{
            .{ .opts = .{ .failover = true, .two_phase = true }, .want = "true|true" },
            .{ .opts = .{ .failover = false }, .want = "false|true" },
            .{ .opts = .{ .two_phase = false }, .want = "false|false" },
        };
        for (steps) |s| {
            try pgrepl.alterReplicationSlot(rc, "s_alt", s.opts);
            const got = try one(gpa, c, "SELECT failover::text || '|' || two_phase::text FROM pg_replication_slots WHERE slot_name = 's_alt'");
            defer gpa.free(got);
            bad += check(std.mem.eql(u8, got, s.want), "ALTER_REPLICATION_SLOT: failover|two_phase {s}, want {s}", .{ got, s.want });
        }
        try pgrepl.dropReplicationSlot(rc, "s_alt", false);
    }
    {
        const prc = try connect(gpa, io, server.port, "replication=true");
        defer prc.close();
        const phys = try pgrepl.createReplicationSlot(prc, "s_phys", .{ .kind = .{ .physical = .{ .reserve_wal = true } } });
        bad += check(phys.output_plugin == null, "physical slot: no plugin", .{});
        const info = (try pgrepl.readReplicationSlot(prc, "s_phys")).?;
        const restart = try one(gpa, c, "SELECT restart_lsn FROM pg_replication_slots WHERE slot_name = 's_phys'");
        defer gpa.free(restart);
        bad += check(info.physical and info.restart_lsn != null and info.restart_lsn.? == try Lsn.parse(restart), "READ_REPLICATION_SLOT restart_lsn = {s}", .{restart});
        bad += check(try pgrepl.readReplicationSlot(prc, "no_such_slot") == null, "READ_REPLICATION_SLOT of a missing slot", .{});
        bad += try physicalStep(gpa, io, c, prc);
        std.debug.print("interop-pgrepl: step base backup\n", .{});
        bad += try backupStep(gpa, c, prc);
        try pgrepl.dropReplicationSlot(prc, "s_phys", false);
        const left = try one(gpa, c, "SELECT count(*) FROM pg_replication_slots WHERE slot_name = 's_phys'");
        defer gpa.free(left);
        bad += check(std.mem.eql(u8, left, "0"), "DROP_REPLICATION_SLOT", .{});
    }

    std.debug.print("interop-pgrepl: step workload\n", .{});
    var xids: std.ArrayList(u32) = .empty;
    defer xids.deinit(gpa);
    for (workload) |s| {
        if (s.tx) {
            _ = try exec(c, "BEGIN");
            const x = try one(gpa, c, "SELECT pg_current_xact_id()");
            defer gpa.free(x);
            try xids.append(gpa, @truncate(try std.fmt.parseInt(u64, x, 10)));
        }
        for (s.sql) |sql| _ = try exec(c, sql);
        if (s.tx) _ = try exec(c, s.end);
    }

    var rec: std.Io.Writer.Allocating = .init(gpa);
    defer rec.deinit();
    for ([_]struct { slot: []const u8, streaming: pgoutput.Options.Streaming }{ .{ .slot = "s_on", .streaming = .on }, .{ .slot = "s_par", .streaming = .parallel } }, 0..) |s, i| {
        std.debug.print("interop-pgrepl: step decode {s}\n", .{s.slot});
        var recorder: Recorder = .{ .out = if (s.streaming == .parallel) &rec.writer else null };
        // One logical stream per connection: a second START_REPLICATION on
        // the same one ends at once (observed, PostgreSQL 19.0).
        const src = try connect(gpa, io, server.port, "replication=database");
        defer src.close();
        bad += try decodeStep(gpa, io, c, src, s.slot, slot_points[i], s.streaming, xids.items, &recorder);
    }

    std.debug.print("interop-pgrepl: step timeline history\n", .{});
    bad += try timelineStep(gpa, io, env, &server);

    if (capture) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = record_file, .data = rec.written() });
        std.debug.print("interop-pgrepl: wrote {s} ({d} bytes)\n", .{ record_file, rec.written().len });
    }
    if (bad != 0) {
        std.debug.print("interop-pgrepl: FAIL ({d})\n", .{bad});
        return 1;
    }
    std.debug.print("interop-pgrepl: ok\n", .{});
    return 0;
}

fn decodeStep(
    gpa: std.mem.Allocator,
    io: std.Io,
    c: *pg.conn.Conn,
    rc: *pg.conn.Conn,
    slot: []const u8,
    start: Lsn,
    streaming: pgoutput.Options.Streaming,
    xids: []const u32,
    recorder: *Recorder,
) !usize {
    var bad: usize = 0;
    var ol: pgoutput.Options.List = .{};
    const opts = try (pgoutput.Options{ .publication_names = &.{"pub"}, .messages = true, .streaming = streaming, .two_phase = true }).list(&ol);
    var cb = try pgrepl.startReplication(rc, .{ .logical = .{ .slot = slot, .start = start, .plugin_options = opts } });
    defer cb.deinit();

    var dec: pgoutput.Decoder = .{};
    var rels: pgoutput.RelationCache = .init(gpa);
    defer rels.deinit();
    var types: std.AutoHashMapUnmanaged(u32, []u8) = .empty;
    defer {
        var it = types.valueIterator();
        while (it.next()) |v| gpa.free(v.*);
        types.deinit(gpa);
    }
    var out: std.Io.Writer.Allocating = .init(gpa);
    defer out.deinit();
    const w = &out.writer;

    var begin_lsn: ?Lsn = null;
    var next_xid: usize = 0;
    var stream_big: usize = 0;
    var last_end: Lsn = .invalid;
    var keepalives: usize = 0;
    var live: enum { before, begun, aborted } = .before;
    var typed_n: usize = 0;
    loop: while (try cb.next()) |raw| {
        switch (try pgrepl.stream.parse(raw)) {
            .keepalive => |k| {
                keepalives += 1;
                if (k.reply_requested) try sendStatus(&cb, io, last_end);
            },
            .xlog_data => |x| {
                const m = dec.decode(x.data) catch |e| {
                    std.debug.print("FAIL: decode {t} of {x}\n", .{ e, x.data });
                    bad += 1;
                    try recorder.add(x.data, null);
                    continue;
                };
                try recorder.add(x.data, m);
                switch (m) {
                    .begin => |b| {
                        try w.writeAll("begin\n");
                        begin_lsn = b.final_lsn;
                        bad += xidCheck(xids, &next_xid, b.xid);
                    },
                    .commit => |cm| {
                        try w.writeAll("commit\n");
                        bad += check(begin_lsn != null and begin_lsn.? == cm.commit_lsn, "Begin final_lsn = Commit commit_lsn", .{});
                        bad += check(cm.end_lsn.toInt() > cm.commit_lsn.toInt(), "Commit end_lsn after commit_lsn", .{});
                        last_end = cm.end_lsn;
                    },
                    .origin => |o| try w.print("origin {s}\n", .{o.name}),
                    .type => |t| {
                        try w.print("type {s}.{s}\n", .{ t.namespace, t.name });
                        const gop = try types.getOrPut(gpa, t.oid);
                        if (gop.found_existing) gpa.free(gop.value_ptr.*);
                        gop.value_ptr.* = try std.fmt.allocPrint(gpa, "{s}.{s}", .{ t.namespace, t.name });
                    },
                    .relation => |r| {
                        try rels.put(&r);
                        try w.print("relation {s}.{s} {c}", .{ r.namespace, r.name, @backingInt(r.replica_identity) });
                        var it = r.columns();
                        while (it.next()) |col| {
                            try w.print(" {s}:", .{col.name});
                            switch (col.type_oid) {
                                23 => try w.writeAll("int4"),
                                25 => try w.writeAll("text"),
                                else => if (types.get(col.type_oid)) |n| try w.writeAll(n) else try w.print("{d}", .{col.type_oid}),
                            }
                            if (col.key) try w.writeAll(":key");
                        }
                        try w.writeAll("\n");
                    },
                    .insert => |ins| {
                        const e = rels.get(ins.relation).?;
                        if (ins.xid != null and std.mem.eql(u8, e.name, "big")) {
                            stream_big += 1;
                            continue :loop;
                        }
                        try w.print("insert {s}", .{e.name});
                        try tuple(w, ins.new);
                        bad += typedCheck(gpa, e, ins.new, &typed_n);
                        try w.writeAll("\n");
                    },
                    .update => |u| {
                        try w.print("update {s}", .{rels.get(u.relation).?.name});
                        bad += typedCheck(gpa, rels.get(u.relation).?, u.new, &typed_n);
                        if (u.old) |o| {
                            try w.writeAll(if (u.old_kind.? == .key) " key" else " full");
                            try tuple(w, o);
                        }
                        try w.writeAll(" new");
                        try tuple(w, u.new);
                        try w.writeAll("\n");
                    },
                    .delete => |d| {
                        try w.print("delete {s} {s}", .{ rels.get(d.relation).?.name, if (d.old_kind == .key) "key" else "full" });
                        try tuple(w, d.old);
                        try w.writeAll("\n");
                    },
                    .truncate => |t| {
                        try w.print("truncate{s}{s}", .{ if (t.cascade) " cascade" else "", if (t.restart_identity) " restart" else "" });
                        var names: std.ArrayList([]const u8) = .empty;
                        defer names.deinit(gpa);
                        for (0..t.nrelations) |i| {
                            const e = rels.get(t.relation(i) orelse return error.MalformedMessage) orelse return error.UnknownRelation;
                            try names.append(gpa, e.name);
                        }
                        std.mem.sort([]const u8, names.items, {}, lessThan);
                        for (names.items) |n| try w.print(" public.{s}", .{n});
                        try w.writeAll("\n");
                    },
                    .message => |msg| {
                        try w.print("message {s} {s} '{s}'\n", .{ if (msg.transactional) "tx" else "nontx", msg.prefix, msg.content });
                        if (!msg.transactional and std.mem.eql(u8, msg.prefix, "end")) {
                            // The live abort: a large transaction begun now,
                            // rolled back once a segment of it streamed.
                            try exec(c, "BEGIN");
                            try exec(c, "INSERT INTO big SELECT g, repeat('r', 200) FROM generate_series(1, 400) g");
                            live = .begun;
                        }
                        if (!msg.transactional and std.mem.eql(u8, msg.prefix, "live") and std.mem.eql(u8, msg.content, slot)) {
                            last_end = msg.lsn;
                            break :loop;
                        }
                    },
                    .stream_start => |st| if (st.first_segment) {
                        try w.writeAll("stream\n");
                        stream_big = 0;
                    },
                    .stream_stop => if (live == .begun) {
                        try exec(c, "ROLLBACK");
                        var mb: [96]u8 = undefined;
                        try exec(c, try std.fmt.bufPrint(&mb, "SELECT pg_logical_emit_message(false, 'live', '{s}')", .{slot}));
                        live = .aborted;
                    },
                    .stream_commit => try w.print("stream_commit big={d}\n", .{stream_big}),
                    .stream_abort => |a| try w.print("stream_abort {s}\n", .{if (a.abort_lsn != null) "lsn" else "-"}),
                    .begin_prepare => |bp| {
                        try w.print("begin_prepare {s}\n", .{bp.gid});
                        bad += xidCheck(xids, &next_xid, bp.xid);
                    },
                    .prepare => |p| try w.print("prepare {s}\n", .{p.gid}),
                    .commit_prepared => |cp| {
                        try w.print("commit_prepared {s}\n", .{cp.gid});
                        last_end = cp.end_lsn;
                    },
                    .rollback_prepared => |rp| try w.print("rollback_prepared {s}\n", .{rp.gid}),
                    .stream_prepare => |p| try w.print("stream_prepare {s}\n", .{p.gid}),
                }
            },
        }
    }

    if (out.written().len == 0) {
        const r = cb.finish();
        std.debug.print("FAIL: {s}: the stream ended at once: {any} {f}\n", .{ slot, r, serverMessage(rc) });
        return bad + 1;
    }
    const w1 = try std.mem.replaceOwned(u8, gpa, expected, "{abort}", if (streaming == .parallel) "lsn" else "-");
    defer gpa.free(w1);
    const w2 = try std.mem.replaceOwned(u8, gpa, w1, "{slot}", slot);
    defer gpa.free(w2);
    const want = try std.mem.replaceOwned(u8, gpa, w2, "{live}", if (std.mem.eql(u8, slot, "s_par")) "message nontx live 's_on'\n" else "");
    defer gpa.free(want);
    if (!std.mem.eql(u8, out.written(), want)) {
        std.debug.print("FAIL: {s}: decoded stream differs (.zig-cache/pgrepl-{s}.want / .got)\n", .{ slot, slot });
        var nb: [64]u8 = undefined;
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&nb, ".zig-cache/pgrepl-{s}.want", .{slot}), .data = want });
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = try std.fmt.bufPrint(&nb, ".zig-cache/pgrepl-{s}.got", .{slot}), .data = out.written() });
        bad += 1;
    }

    // The flush position sent becomes the slot's confirmed position.
    try sendStatus(&cb, io, last_end);
    var q: [160]u8 = undefined;
    const sql = try std.fmt.bufPrint(&q, "SELECT confirmed_flush_lsn FROM pg_replication_slots WHERE slot_name = '{s}'", .{slot});
    var seen: Lsn = .invalid;
    for (0..100) |_| {
        const t = try one(gpa, c, sql);
        defer gpa.free(t);
        seen = try Lsn.parse(t);
        if (seen == last_end) break;
        try io.sleep(.fromMilliseconds(50), .awake);
    }
    bad += check(seen == last_end, "{s}: confirmed_flush_lsn {f} = flush sent {f}", .{ slot, seen, last_end });
    bad += check(typed_n > 20, "{s}: typed values decoded ({d})", .{ slot, typed_n });
    _ = try cb.finish();
    std.debug.print("interop-pgrepl: {s}: {d} keepalives\n", .{ slot, keepalives });
    return bad;
}

fn physicalStep(gpa: std.mem.Allocator, io: std.Io, c: *pg.conn.Conn, prc: *pg.conn.Conn) !usize {
    var bad: usize = 0;
    const sys = try pgrepl.identifySystem(prc);
    bad += check(sys.db_name == null, "IDENTIFY_SYSTEM on a physical connection: no dbname", .{});
    var cb = try pgrepl.startReplication(prc, .{ .physical = .{ .slot = "s_phys", .start = sys.xlog_pos, .timeline = sys.timeline } });
    defer cb.deinit();
    _ = try exec(c, "CREATE TABLE wal_maker (x int)");
    var end: Lsn = .invalid;
    while (try cb.next()) |raw| switch (try pgrepl.stream.parse(raw)) {
        .xlog_data => |x| {
            bad += check(x.wal_start.toInt() >= sys.xlog_pos.toInt(), "physical XLogData starts at or after the requested position", .{});
            end = x.wal_start.add(x.data.len);
            break;
        },
        .keepalive => {},
    };
    // A bounded wait that runs out leaves the stream going: what the server
    // sends after it still arrives.
    var idle = false;
    for (0..1000) |_| {
        if (!try cb.poll(.fromMilliseconds(300))) {
            idle = true;
            break;
        }
        _ = try cb.next();
    }
    bad += check(idle, "physical: poll ran out on an idle stream", .{});
    _ = try exec(c, "CREATE TABLE wal_maker2 (x int)");
    bad += check(try cb.poll(.fromSeconds(10)), "physical: poll sees WAL after running out", .{});
    switch (try pgrepl.stream.parse((try cb.next()).?)) {
        .xlog_data => |x| end = x.wal_start.add(x.data.len),
        .keepalive => {},
    }
    const xmin_text = try one(gpa, c, "SELECT pg_current_xact_id()::text::bigint - 1");
    defer gpa.free(xmin_text);
    const xmin: u32 = @truncate(try std.fmt.parseInt(u64, xmin_text, 10));
    try pgrepl.stream.send(&cb, pgrepl.stream.StandbyStatus{ .write = end, .flush = end, .apply = .invalid, .client_time = pgrepl.stream.now(io) });
    try pgrepl.stream.send(&cb, pgrepl.stream.HotStandbyFeedback{ .client_time = pgrepl.stream.now(io), .xmin = xmin });
    var flush_ok = false;
    var xmin_ok = false;
    var stat_buf: [192]u8 = undefined;
    const stat_sql = try std.fmt.bufPrint(&stat_buf, "SELECT coalesce(flush_lsn::text, '') || ' ' || coalesce(backend_xmin::text, '') || ' ' || state FROM pg_stat_replication WHERE pid = {d}", .{prc.backend_pid.?});
    for (0..100) |_| {
        const f = try one(gpa, c, stat_sql);
        defer gpa.free(f);
        var it = std.mem.splitScalar(u8, f, ' ');
        const fl = it.next().?;
        const bx = it.next() orelse "";
        flush_ok = fl.len != 0 and (Lsn.parse(fl) catch Lsn.invalid) == end;
        // With a slot the walsender holds the xmin on the slot, not itself.
        const sx = try one(gpa, c, "SELECT coalesce(xmin::text, '') FROM pg_replication_slots WHERE slot_name = 's_phys'");
        defer gpa.free(sx);
        var buf: [16]u8 = undefined;
        const want = try std.fmt.bufPrint(&buf, "{d}", .{xmin});
        xmin_ok = std.mem.eql(u8, bx, want) or std.mem.eql(u8, sx, want);
        if (flush_ok and xmin_ok) break;
        try io.sleep(.fromMilliseconds(50), .awake);
    }
    {
        const f = try one(gpa, c, stat_sql);
        defer gpa.free(f);
        const sx = try one(gpa, c, "SELECT coalesce(xmin::text, '-') FROM pg_replication_slots WHERE slot_name = 's_phys'");
        defer gpa.free(sx);
        if (!flush_ok or !xmin_ok) std.debug.print("physical: pg_stat_replication: {s}; slot xmin {s}; sent flush {f} xmin {d}\n", .{ f, sx, end, xmin });
    }
    bad += check(flush_ok, "physical: pg_stat_replication.flush_lsn = {f}", .{end});
    bad += check(xmin_ok, "physical: hot standby feedback xmin {d} held", .{xmin});
    _ = try cb.finish();
    return bad;
}

/// Every value of `t` decodes with its column's type (`typed`); an int4
/// column reads as an i64 too.
fn typedCheck(gpa: std.mem.Allocator, e: *const pgoutput.RelationCache.Entry, t: pgoutput.Tuple, n: *usize) usize {
    var arena = std.heap.ArenaAllocator.init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var bad: usize = 0;
    var it = t.values();
    var i: usize = 0;
    while (it.next()) |v| : (i += 1) {
        const col = e.columns[i];
        const d = pgrepl.typed.decode(a, null, col.type_oid, v) catch |err| {
            std.debug.print("FAIL: typed {s}.{s} (type {d}): {t}\n", .{ e.name, col.name, col.type_oid, err });
            bad += 1;
            continue;
        };
        n.* += 1;
        if (col.type_oid == 23 and d == .value) {
            const x = pgrepl.typed.scan(i64, a, null, col.type_oid, v) catch 0;
            bad += check(x == d.value.int4, "typed scan of {s}.{s}", .{ e.name, col.name });
        }
    }
    return bad;
}

fn backupStep(gpa: std.mem.Allocator, c: *pg.conn.Conn, prc: *pg.conn.Conn) !usize {
    var bad: usize = 0;
    const sys = try pgrepl.identifySystem(prc);
    var manifest: std.ArrayList(u8) = .empty;
    defer manifest.deinit(gpa);
    {
        var b = pgrepl.baseBackup(prc, .{ .label = "pgrepl's", .progress = true, .checkpoint = .fast, .manifest = .yes, .manifest_checksums = "SHA256", .max_rate = 1048576, .wait = false }) catch |e| {
            std.debug.print("FAIL: BASE_BACKUP: {t} {s}\n", .{ e, pg.libpq.errorMessage(prc) });
            return bad + 1;
        };
        defer b.deinit();
        bad += check(b.start.timeline == sys.timeline, "BASE_BACKUP start timeline", .{});
        bad += check(b.tablespaces.len == 1 and b.tablespaces[0].oid == null and b.tablespaces[0].location == null, "BASE_BACKUP: the main directory only", .{});
        bad += check(b.tablespaces.len == 1 and b.tablespaces[0].size_kb != null and b.tablespaces[0].size_kb.? > 0, "BASE_BACKUP: its size with PROGRESS", .{});
        var archives: usize = 0;
        var tar_bytes: u64 = 0;
        var in_manifest = false;
        var progress: u64 = 0;
        var progress_ok = true;
        var tail: [1024]u8 = @splat(0xff);
        while (try b.next()) |m| switch (m) {
            .archive => |a| {
                archives += 1;
                bad += check(std.mem.eql(u8, a.name, "base.tar") and a.tablespace.len == 0, "BASE_BACKUP archive base.tar ({s})", .{a.name});
            },
            .manifest => in_manifest = true,
            .data => |d| if (in_manifest) try manifest.appendSlice(gpa, d) else {
                tar_bytes += d.len;
                // The last 1024 bytes: a tar's end is two zero blocks.
                if (d.len >= tail.len) @memcpy(&tail, d[d.len - tail.len ..]) else {
                    std.mem.copyForwards(u8, &tail, tail[d.len..]);
                    @memcpy(tail[tail.len - d.len ..], d);
                }
            },
            .progress => |p| {
                progress_ok = progress_ok and p >= progress;
                progress = p;
            },
        };
        bad += check(archives == 1, "BASE_BACKUP: one archive ({d})", .{archives});
        bad += check(tar_bytes > 0 and tar_bytes % 512 == 0 and std.mem.allEqual(u8, &tail, 0), "BASE_BACKUP: a whole tar ({d} bytes)", .{tar_bytes});
        bad += check(progress_ok and progress > 0, "BASE_BACKUP: progress increasing ({d})", .{progress});
        bad += check(b.end != null and b.end.?.lsn.toInt() >= b.start.lsn.toInt(), "BASE_BACKUP: end after start", .{});
        // The manifest names the backup's WAL range.
        var sb: [64]u8 = undefined;
        const start_text = try std.fmt.bufPrint(&sb, "\"Start-LSN\": \"{f}\"", .{b.start.lsn});
        bad += check(std.mem.indexOf(u8, manifest.items, "\"PostgreSQL-Backup-Manifest-Version\"") != null and
            std.mem.indexOf(u8, manifest.items, start_text) != null and
            std.mem.indexOf(u8, manifest.items, "\"Checksum-Algorithm\": \"SHA256\"") != null, "BASE_BACKUP: the manifest ({d} bytes) names {s}", .{ manifest.items.len, start_text });
        const label = try one(gpa, c, "SELECT count(*) FROM pg_stat_progress_basebackup");
        defer gpa.free(label);
        bad += check(std.mem.eql(u8, label, "0"), "BASE_BACKUP: over on the server", .{});
    }
    {
        // Incremental against the first backup's manifest: the server
        // takes the manifest and sends a backup whose own manifest is
        // another (needs `summarize_wal`).
        try pgrepl.uploadManifest(prc, manifest.items);
        var b = pgrepl.baseBackup(prc, .{ .incremental = true, .checkpoint = .fast, .manifest = .yes }) catch |e| {
            std.debug.print("FAIL: BASE_BACKUP INCREMENTAL: {t} {s}\n", .{ e, pg.libpq.errorMessage(prc) });
            return bad + 1;
        };
        defer b.deinit();
        var incremental_files = false;
        var in_manifest = false;
        var m2: std.ArrayList(u8) = .empty;
        defer m2.deinit(gpa);
        while (try b.next()) |m| switch (m) {
            .manifest => in_manifest = true,
            .data => |d| if (in_manifest) try m2.appendSlice(gpa, d) else {
                // A tar header naming an incremental file (`INCREMENTAL.`).
                if (std.mem.indexOf(u8, d, "INCREMENTAL.") != null) incremental_files = true;
            },
            else => {},
        };
        bad += check(incremental_files, "BASE_BACKUP INCREMENTAL: incremental files in the archive", .{});
        bad += check(m2.items.len > 0 and !std.mem.eql(u8, m2.items, manifest.items), "BASE_BACKUP INCREMENTAL: its own manifest", .{});
    }
    {
        // Elsewhere than the client: the archives announced, progress
        // reported, no data (observed, PostgreSQL 19.0).
        var b = try pgrepl.baseBackup(prc, .{ .target = "blackhole", .checkpoint = .fast, .progress = true });
        defer b.deinit();
        var archives: usize = 0;
        while (try b.next()) |m| switch (m) {
            .archive => archives += 1,
            .progress => {},
            else => bad += check(false, "BASE_BACKUP blackhole: {t}", .{m}),
        };
        bad += check(archives == 1, "BASE_BACKUP blackhole: one archive announced ({d})", .{archives});
        bad += check(b.end != null, "BASE_BACKUP blackhole: end", .{});
    }
    // A refusal: its text, the connection usable.
    bad += check(if (pgrepl.baseBackup(prc, .{ .compression = "no-such-method" })) |_| false else |e| e == error.ServerError, "BASE_BACKUP with an unknown compression refused", .{});
    bad += check(std.mem.indexOf(u8, pg.libpq.errorMessage(prc), "no-such-method") != null, "BASE_BACKUP refusal text: {s}", .{pg.libpq.errorMessage(prc)});
    _ = try pgrepl.identifySystem(prc);
    return bad;
}

/// A second cluster in the container, started as a standby and promoted:
/// timeline 2, with its history file.
fn timelineStep(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, server: *const Server) !usize {
    var bad: usize = 0;
    const port = try Server.freePort(io);
    var sh: [512]u8 = undefined;
    const script = try std.fmt.bufPrint(&sh,
        \\set -e
        \\initdb -D /tmp/s2 -A trust >/dev/null 2>&1
        \\touch /tmp/s2/standby.signal
        \\pg_ctl -D /tmp/s2 -o "-c listen_addresses=127.0.0.1 -c port={d}" -w -l /tmp/s2.log start >/dev/null
        \\psql -h 127.0.0.1 -p {d} -U postgres -Atc "SELECT pg_promote()"
    , .{ port, port });
    gpa.free(try run(gpa, io, env, &.{ "podman", "exec", "-u", "postgres", server.id, "sh", "-c", script }));
    const prc = try connect(gpa, io, port, "replication=true");
    defer prc.close();
    const sys = try pgrepl.identifySystem(prc);
    bad += check(sys.timeline == 2, "promoted cluster on timeline 2 ({d})", .{sys.timeline});
    var h = try pgrepl.timelineHistory(prc, 2);
    defer h.deinit();
    bad += check(std.mem.eql(u8, h.name.slice(), "00000002.history"), "TIMELINE_HISTORY name {s}", .{h.name.slice()});
    const file = try run(gpa, io, env, &.{ "podman", "exec", "-u", "postgres", server.id, "cat", "/tmp/s2/pg_wal/00000002.history" });
    defer gpa.free(file);
    bad += check(std.mem.eql(u8, h.content, file), "TIMELINE_HISTORY content = the file ({d} / {d} bytes)", .{ h.content.len, file.len });
    var it = h.entries();
    const e1 = (try it.next()) orelse return bad + check(false, "TIMELINE_HISTORY: no entry", .{});
    bad += check(e1.timeline == 1 and e1.switchpoint != .invalid and e1.switchpoint.toInt() <= sys.xlog_pos.toInt(), "TIMELINE_HISTORY entry: 1 ended at {f}", .{e1.switchpoint});
    bad += check(try it.next() == null, "TIMELINE_HISTORY: one entry", .{});
    // The first timeline has no history file.
    bad += check(if (pgrepl.timelineHistory(prc, 1)) |_| false else |e| e == error.ServerError, "TIMELINE_HISTORY 1 refused", .{});
    _ = try pgrepl.identifySystem(prc);
    return bad;
}

fn sendStatus(cb: *pg.conn.CopyBoth, io: std.Io, at: Lsn) !void {
    try pgrepl.stream.send(cb, pgrepl.stream.StandbyStatus{ .write = at, .flush = at, .apply = at, .client_time = pgrepl.stream.now(io) });
}

fn xidCheck(xids: []const u32, next: *usize, got: u32) usize {
    // Streamed transactions announce their xid in Stream Start; Begin and
    // Begin Prepare come in workload order.
    while (next.* < xids.len) {
        const want = xids[next.*];
        next.* += 1;
        if (want == got) return 0;
    }
    std.debug.print("FAIL: xid {d} is no workload transaction's (in order)\n", .{got});
    return 1;
}

fn tuple(w: *std.Io.Writer, t: pgoutput.Tuple) !void {
    var it = t.values();
    while (it.next()) |v| switch (v) {
        .null => try w.writeAll(" NULL"),
        .unchanged_toast => try w.writeAll(" TOAST"),
        .text => |s| if (s.len > 32) try w.print(" <{d} bytes>", .{s.len}) else try w.print(" '{s}'", .{s}),
        .binary => |s| try w.print(" b<{d}>", .{s.len}),
    };
}

fn lessThan(_: void, a: []const u8, b: []const u8) bool {
    return std.mem.order(u8, a, b) == .lt;
}

fn serverMessage(c: *pg.conn.Conn) std.fmt.Alt(*pg.conn.Conn, writeServerMessage) {
    return .{ .data = c };
}

fn writeServerMessage(c: *pg.conn.Conn, w: *std.Io.Writer) std.Io.Writer.Error!void {
    if (c.serverError()) |se| try w.print(" ({s})", .{se.messageText()});
}

fn check(ok: bool, comptime what: []const u8, args: anytype) usize {
    if (ok) return 0;
    std.debug.print("FAIL: " ++ what ++ "\n", args);
    return 1;
}

fn connect(gpa: std.mem.Allocator, io: std.Io, port: u16, extra: []const u8) !*pg.conn.Conn {
    var buf: [192]u8 = undefined;
    const ci = try std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable application_name=pgrepl {s}", .{ port, extra });
    var p = try pg.conninfo.parse(gpa, ci);
    defer p.deinit();
    var r = try pg.config.resolve(gpa, &p, .none, null);
    defer r.deinit();
    var cfg = try pg.Config.fromResolved(gpa, &r, .none);
    defer cfg.deinit();
    var d: pg.conn.Diagnostic = .{};
    return pg.conn.connect(gpa, io, &cfg, &d) catch |e| {
        std.debug.print("interop-pgrepl: connect ({s}) failed: {t} {s}\n", .{ extra, e, d.message() });
        return e;
    };
}

fn exec(c: *pg.conn.Conn, sql: []const u8) !void {
    var res = try c.simpleQuery(sql, .{});
    defer res.deinit();
    while (res.next() catch |e| {
        std.debug.print("interop-pgrepl: {s}: {t}\n", .{ sql, e });
        return e;
    }) |rows| while (try rows.next()) |_| {};
}

/// The first column of the first row, owned.
fn one(gpa: std.mem.Allocator, c: *pg.conn.Conn, sql: []const u8) ![]u8 {
    var rows = try c.query(sql, .{});
    defer rows.deinit();
    const row = (try rows.next()) orelse return error.NoRow;
    const v = try gpa.dupe(u8, row.get(0) orelse "");
    while (try rows.next()) |_| {}
    return v;
}

// ── server ─────────────────────────────────────────────────────────────────

const Server = struct {
    id: []u8,
    port: u16,

    fn start(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) !Server {
        const port = try freePort(io);
        var port_arg: [16]u8 = undefined;
        const port_set = try std.fmt.bufPrint(&port_arg, "port={d}", .{port});
        const raw_id = try run(gpa, io, env, &.{
            "podman",                         "run",                             "-d",                           "--rm",                     "--network",         "host",
            "-e",                             "POSTGRES_HOST_AUTH_METHOD=trust", "-e",                           "POSTGRES_PASSWORD=unused", image,               "-c",
            "listen_addresses=127.0.0.1",     "-c",                              port_set,                       "-c",                       "wal_level=logical", "-c",
            "logical_decoding_work_mem=64kB", "-c",                              "max_prepared_transactions=10", "-c",                       "summarize_wal=on",
        });
        defer gpa.free(raw_id);
        const id = try gpa.dupe(u8, std.mem.trim(u8, raw_id, " \n"));
        errdefer {
            kill(gpa, io, env, id);
            gpa.free(id);
        }
        for (0..300) |_| {
            if (ready(gpa, io, port)) return .{ .id = id, .port = port };
            try io.sleep(.fromMilliseconds(200), .awake);
        }
        return error.ServerNotReady;
    }

    fn stop(s: *Server, gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map) void {
        kill(gpa, io, env, s.id);
        gpa.free(s.id);
    }

    fn kill(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, id: []const u8) void {
        if (run(gpa, io, env, &.{ "podman", "rm", "-f", "-v", "-t", "0", id })) |o| gpa.free(o) else |_| {
            std.debug.print("interop-pgrepl: could not remove container {s}\n", .{id});
        }
    }

    fn freePort(io: std.Io) !u16 {
        const ip = try net.IpAddress.parse("127.0.0.1", 0);
        var l = try ip.listen(io, .{ .reuse_address = true });
        defer l.deinit(io);
        return l.socket.address.getPort();
    }

    fn ready(gpa: std.mem.Allocator, io: std.Io, port: u16) bool {
        var buf: [128]u8 = undefined;
        const ci = std.fmt.bufPrint(&buf, "host=127.0.0.1 port={d} user=postgres dbname=postgres sslmode=disable connect_timeout=2", .{port}) catch return false;
        var p = pg.conninfo.parse(gpa, ci) catch return false;
        defer p.deinit();
        var r = pg.config.resolve(gpa, &p, .none, null) catch return false;
        defer r.deinit();
        var cfg = pg.Config.fromResolved(gpa, &r, .none) catch return false;
        defer cfg.deinit();
        const c = pg.conn.connect(gpa, io, &cfg, null) catch return false;
        defer c.close();
        _ = c.exec("SELECT 1", .{}) catch return false;
        return true;
    }
};

fn run(gpa: std.mem.Allocator, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const res = try std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = .{ .duration = .{ .raw = .fromSeconds(300), .clock = .awake } } });
    defer gpa.free(res.stderr);
    errdefer gpa.free(res.stdout);
    switch (res.term) {
        .exited => |code| if (code == 0) return res.stdout,
        else => {},
    }
    std.debug.print("interop-pgrepl: {s} failed: {s}\n", .{ argv[0], res.stderr });
    return error.CommandFailed;
}
