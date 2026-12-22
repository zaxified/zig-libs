# pgnotify

**PostgreSQL LISTEN that stays up, over [`pg`](../pg):** a connection of its own LISTENs on the
channels it is given and hands every NOTIFY to a handler; when the connection fails or the server
restarts it connects again after a growing pause, LISTENs again and tells the handler, so the
consumer can catch up on what it missed. Optional idle ticks give the handler the connection for
a small periodic query.

- **Model after:** jackc/pgxlisten (Go: a listener with a reconnect delay and a backlog handler
  run on every connect). libpq has none: a libpq program writes this loop itself around
  `PQconsumeInput`/`PQnotifies`.
  **Platform:** any. **Role:** client. **Concurrency:** threadsafe (`run` on one task, `stop`
  and `connected` from any). **Deps:** `pg`.
- **Status: in development** (a new module; its first consumer is a business UI that shows other
  users' changes live).

## Use

```zig
const pg = @import("pg");
const pgnotify = @import("pgnotify");

var cfg = try pg.Config.fromConninfo(gpa, "host=db user=app dbname=app", .none, null);
defer cfg.deinit();

const App = struct {
    fn onEvent(ctx: ?*anyopaque, ev: pgnotify.Event) anyerror!void {
        const app: *App = @ptrCast(@alignCast(ctx.?));
        switch (ev) {
            .connected => |c| try app.reload(c), // notifications sent while nobody listened are lost
            .notification => |n| app.queue(n.channel, n.payload),
            .idle => |c| try app.poll(c), // every `idle_interval`, on the same session
            .disconnected => |f| std.log.warn("listener: {t} {s}", .{ f.err, f.message }),
            .handler_error => |h| std.log.warn("handler failed in {t}: {t}", .{ h.during, h.err }), // only with .on_handler_error = .@"continue"
        }
    }
    // …
};

var l: pgnotify.Listener = .init(gpa, io, &cfg, .{ .channels = &.{ "orders", "stock" } }, .{ .ctx = &app, .call = App.onEvent });
const thread = try std.Thread.spawn(.{}, pgnotify.Listener.run, .{&l});
// …
l.stop(); // run returns within Options.poll
thread.join();
```

A consumer that polls from its own loop instead can compare `l.epoch()` with the value it kept from
before it last read the data: it grows with each session that connected and each notification lost to
a full queue (`Config.max_pending_notifications`; `notificationsDropped` counts those alone).

The handler runs on the listener's task, one event at a time; an error it returns from
`.connected`, `.notification` or `.idle` ends the session as a dropped connection would, and the
listener reconnects (the default, `Options.on_handler_error = .reconnect`). With
`.on_handler_error = .@"continue"` (pgxlisten's way) the session stays up and the error arrives as a
`.handler_error` event, so nothing is silent; the notification it failed on is not repeated.

**A notification can come twice.** The listener LISTENs first and signals `.connected` afterwards,
so a NOTIFY sent right after the `LISTEN`s ran is both in what a catch-up read in `.connected`
returns and delivered as a `.notification` that follows (pgxlisten's backlog handler has the same
property). Make the handling idempotent, or key it by what the payload names.

**A fresh config per attempt.** `Options.config_for_attempt = .{ .ctx = …, .call = fn (ctx, attempt) !pg.Config }`
is called before every attempt to connect (a rotated password, a token with a lifetime, the next host
of a failover list); an error it returns counts as a failed attempt. Without it the one config given
to `Listener.init` is used each time.

## Verify

```
scripts/modtest pgnotify           # the pause, failed connects, stop
zig build interop-pgnotify         # NOTIFY, reconnect after pg_terminate_backend, idle, stop — live
```

Provenance: original work of the zig-libs authors (MIT). The behaviour follows the public
documentation of jackc/pgxlisten and PostgreSQL's LISTEN/NOTIFY; no code from either was used,
so no `NOTICE` entry is required (root [`NOTICE`](../../NOTICE) §0).
