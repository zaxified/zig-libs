# pgrepl

**PostgreSQL streaming replication over [`pg`](../pg):** the replication commands
(`IDENTIFY_SYSTEM`, `CREATE`/`DROP`/`READ`/`ALTER_REPLICATION_SLOT`, `START_REPLICATION`,
`TIMELINE_HISTORY`, `BASE_BACKUP`, `UPLOAD_MANIFEST`), the
stream's own messages (XLogData, primary keepalive, standby status, hot standby feedback), and
the `pgoutput` logical decoding format: protocol versions 1 to 4, streamed transactions
(`streaming = on` and `parallel`), two-phase commit, logical messages, origins.

- **Model after:** pglogrepl (Go) for the API; PostgreSQL 19.0's documented "Streaming
  Replication Protocol" and "Logical Replication Message Formats", checked live against the
  server. libpq has no replication API beyond the connection itself.
  **Platform:** any. **Role:** client. **Concurrency:** reentrant (one stream per connection).
  **Deps:** `pg`, `pgtypes` (typed column values).
- **Status: in development** (a new module).

## Use

```zig
const pg = @import("pg");
const pgrepl = @import("pgrepl");

var cfg = try pg.Config.fromConninfo(gpa, "host=db user=repl dbname=app replication=database", .none, null);
defer cfg.deinit();
var diag: pg.conn.Diagnostic = .{};
const c = try pg.conn.connect(gpa, io, &cfg, &diag);
defer c.close();

const sys = try pgrepl.identifySystem(c);
_ = try pgrepl.createReplicationSlot(c, "s1", .{ .kind = .{ .logical = .{} }, .temporary = true });

var ol: pgrepl.pgoutput.Options.List = .{};
const opts = try (pgrepl.pgoutput.Options{ .publication_names = &.{"pub"} }).list(&ol);
var cb = try pgrepl.startReplication(c, .{ .logical = .{ .slot = "s1", .start = sys.xlog_pos, .plugin_options = opts } });
defer cb.deinit(); // CopyDone, then the command's end

var dec: pgrepl.pgoutput.Decoder = .{};
var rels: pgrepl.pgoutput.RelationCache = .init(gpa);
defer rels.deinit();
var applied: pgrepl.Lsn = .invalid;
var in_tx = false;
while (try cb.next()) |msg| switch (try pgrepl.stream.parse(msg)) {
    .xlog_data => |x| switch (try dec.decode(x.data)) {
        .begin => in_tx = true,
        .relation => |r| try rels.put(&r),
        .insert => |ins| {
            const rel = rels.get(ins.relation).?;
            var it = ins.new.values();
            var i: usize = 0;
            while (it.next()) |v| : (i += 1) {
                // The value with its column's type (an arena per change).
                const x = try pgrepl.typed.decode(arena, null, rel.columns[i].type_oid, v);
                _ = x; // .null, .unchanged_toast or .value (a pgtypes.Value)
            }
        },
        .commit => |cm| {
            // ... make the transaction durable, then:
            applied = cm.end_lsn;
            in_tx = false;
        },
        else => {},
    },
    .keepalive => |k| {
        // Between transactions everything sent is applied: say so, or the
        // slot stays put (and holds WAL) while the publication is idle.
        if (!in_tx and k.server_wal_end.order(applied) == .gt) applied = k.server_wal_end;
        if (k.reply_requested) try pgrepl.stream.send(&cb, pgrepl.stream.StandbyStatus{
            .write = k.server_wal_end, .flush = applied, .apply = applied,
            .client_time = pgrepl.stream.now(io),
        });
    },
};
```

## What it gives, and what it leaves to you

- Messages are decoded in place: no allocation, slices into the stream's buffer, valid until the
  next `cb.next()`. `RelationCache` is the one thing that copies (the relation descriptions a
  tuple needs, which the server sends once).
- Column values come as the server sent them: text (or binary with `binary = true`), `null`, or
  "unchanged TOAST". `typed.decode` / `typed.scan` turn one into a [`pgtypes`](../pgtypes) value
  or a Zig type with the column's type from the Relation message.
- Feedback is explicit: the caller sends `StandbyStatus` when it has made the data durable. The
  slot never advances past what was confirmed. Send one at least every
  `wal_receiver_status_interval` (10 s by default), not only when a keepalive asks: the server
  ends a silent connection at `wal_sender_timeout`. `cb.poll(time_left)` waits for the next
  message no longer than that and leaves the stream as it was when the time runs out
  (`cb.next()` alone blocks until the server sends something).
- A `Decoder` belongs to one stream: `reset()` it (or make a new one) for the next
  START_REPLICATION. `RelationCache.get`'s entry is valid until the next `put`.
- `pgoutput.Options.proto_version` left null asks for the lowest version the chosen options
  need, so a plain subscription works with any server from PostgreSQL 10 on.

A base backup, on a physical connection (`replication=true`):

```zig
var b = try pgrepl.baseBackup(c, .{ .label = "nightly", .checkpoint = .fast, .progress = true, .manifest = .yes });
defer b.deinit();
while (try b.next()) |m| switch (m) {
    .archive => |a| {}, // a new tar: a.name, a.tablespace ("" for the main directory)
    .data => |d| {}, // bytes of the current tar, or of the manifest after `.manifest`
    .manifest => {},
    .progress => |done| {},
};
// b.start, b.end: the WAL range the backup needs; b.tablespaces.
```

`timelineHistory(c, tli)` gives a timeline's history file and its switch points;
`uploadManifest(c, manifest)` before `baseBackup(c, .{ .incremental = true })` makes an
incremental backup (PostgreSQL 17+, `summarize_wal = on`).

See [SPEC.md](SPEC.md) for the protocol details, the server behaviours checked live and the
limits.

Provenance: original work of the zig-libs authors (MIT). The protocol and the message formats
come from PostgreSQL's documentation ("Streaming Replication Protocol", "Logical Replication
Message Formats", the base backup's stream and the history file as the server's documentation
and output show them); the API shape follows pglogrepl's public documentation. No code from either
was used. `src/testdata/pgoutput.bin` is PostgreSQL 19.0's output for our own workload, recorded
by `tools/interop.zig --capture`.
