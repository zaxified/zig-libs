# pgrepl

**PostgreSQL streaming replication over [`pg`](../pg):** the replication commands
(`IDENTIFY_SYSTEM`, `CREATE`/`DROP`/`READ`/`ALTER_REPLICATION_SLOT`, `START_REPLICATION`), the
stream's own messages (XLogData, primary keepalive, standby status, hot standby feedback), and
the `pgoutput` logical decoding format: protocol versions 1 to 4, streamed transactions
(`streaming = on` and `parallel`), two-phase commit, logical messages, origins.

- **Model after:** pglogrepl (Go) for the API; PostgreSQL 19.0's documented "Streaming
  Replication Protocol" and "Logical Replication Message Formats", checked live against the
  server. libpq has no replication API beyond the connection itself.
  **Platform:** any. **Role:** client. **Concurrency:** reentrant (one stream per connection).
  **Deps:** `pg`.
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
            while (it.next()) |v| switch (v) {
                .text => |t| _ = t, // the column's text form
                .null, .unchanged_toast, .binary => {},
            };
            _ = rel;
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
  "unchanged TOAST". Turning them into typed values is
  [`pgtypes`](../pgtypes)' job.
- Feedback is explicit: the caller sends `StandbyStatus` when it has made the data durable. The
  slot never advances past what was confirmed. Send one at least every
  `wal_receiver_status_interval` (10 s by default), not only when a keepalive asks: the server
  ends a silent connection at `wal_sender_timeout`. A real loop reads with a deadline for that
  (`cb.next()` blocks until the server sends something).
- A `Decoder` belongs to one stream: `reset()` it (or make a new one) for the next
  START_REPLICATION. `RelationCache.get`'s entry is valid until the next `put`.
- `pgoutput.Options.proto_version` left null asks for the lowest version the chosen options
  need, so a plain subscription works with any server from PostgreSQL 10 on.

See [SPEC.md](SPEC.md) for the protocol details, the server behaviours checked live and the
limits.

Provenance: original work of the zig-libs authors (MIT). The protocol and the message formats
come from PostgreSQL's documentation ("Streaming Replication Protocol", "Logical Replication
Message Formats"); the API shape follows pglogrepl's public documentation. No code from either
was used. `src/testdata/pgoutput.bin` is PostgreSQL 19.0's output for our own workload, recorded
by `tools/interop.zig --capture`.
