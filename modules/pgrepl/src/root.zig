// SPDX-License-Identifier: MIT

//! pgrepl — PostgreSQL streaming replication over `pg`: the replication
//! commands, the stream's own messages and the `pgoutput` logical decoding
//! format. The shape follows pglogrepl (Go); the protocol is PostgreSQL's
//! documented one ("Streaming Replication Protocol", "Logical Replication
//! Message Formats").
//!
//!     var c = try pg.conn.connect(gpa, io, &cfg, &diag); // cfg.replication = "database"
//!     const sys = try pgrepl.identifySystem(c);
//!     _ = try pgrepl.createReplicationSlot(c, "s1", .{ .kind = .{ .logical = .{} }, .temporary = true });
//!     var ol: pgrepl.pgoutput.Options.List = .{};
//!     const opts = try (pgrepl.pgoutput.Options{ .publication_names = &.{"pub"} }).list(&ol);
//!     var cb = try pgrepl.startReplication(c, .{ .logical = .{ .slot = "s1", .start = sys.xlog_pos, .plugin_options = opts } });
//!     defer cb.deinit();
//!     var dec: pgrepl.pgoutput.Decoder = .{};
//!     while (try cb.next()) |msg| switch (try pgrepl.stream.parse(msg)) {
//!         .xlog_data => |x| switch (try dec.decode(x.data)) {
//!             .insert => |ins| …,
//!             else => {},
//!         },
//!         .keepalive => |k| if (k.reply_requested) try pgrepl.stream.send(&cb, pgrepl.stream.StandbyStatus{
//!             .write = k.server_wal_end, .flush = applied, .apply = applied,
//!             .client_time = pgrepl.stream.now(io),
//!         }),
//!     };

const std = @import("std");

pub const meta = .{
    .doc = "PostgreSQL streaming replication over `pg`: replication slots, START_REPLICATION, TIMELINE_HISTORY and BASE_BACKUP, XLogData/keepalive/standby status messages, and the pgoutput logical decoding format (protocol 1–4, streaming and two-phase); pglogrepl's shape",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "pglogrepl (Go) for the API; PostgreSQL 19.0's documented replication protocol and pgoutput message formats, checked live against the server",
    .deps = .{ "pg", "pgtypes" }, // pg: the replication connection, its simple queries and the COPY streams; pgtypes: column values as typed values
};

pub const Lsn = @import("lsn.zig").Lsn;
pub const stream = @import("stream.zig");
pub const pgoutput = @import("pgoutput.zig");
pub const commands = @import("commands.zig");
/// Column values as typed values, through `pgtypes`.
pub const typed = @import("typed.zig");

pub const identifySystem = commands.identifySystem;
pub const createReplicationSlot = commands.createReplicationSlot;
pub const dropReplicationSlot = commands.dropReplicationSlot;
pub const readReplicationSlot = commands.readReplicationSlot;
pub const alterReplicationSlot = commands.alterReplicationSlot;
pub const startReplication = commands.startReplication;
pub const timelineHistory = commands.timelineHistory;
pub const baseBackup = commands.baseBackup;
pub const uploadManifest = commands.uploadManifest;

test {
    _ = @import("lsn.zig");
    _ = stream;
    _ = pgoutput;
    _ = commands;
    _ = typed;
    _ = @import("pgoutput_test.zig");
    _ = @import("replay_test.zig");
    _ = @import("fuzz_test.zig");
}
