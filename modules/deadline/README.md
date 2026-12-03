# deadline

**A call given a deadline.** `std.Io.Threaded` cannot put a timeout on a connect or a
read, but it can cancel the task blocked in one. `deadline.run` starts the call on its
own concurrent task, parks the caller on a futex until the task publishes its result or
the deadline passes, and at the deadline cancels the task and joins it, so the call has
returned before `run` does.

```zig
const deadline = @import("deadline");

// 5 s for the whole reply; 0 would mean no bound (null).
const d = deadline.fromMillis(io, 5_000);
const n = deadline.run(io, d, readReply, .{ conn, &buf }) catch |err| switch (err) {
    error.Timeout => return error.ServerTooSlow,
    // The Io would not start a task, so nothing can bound the call:
    // run it unbounded on this task (or refuse, if that is the policy).
    error.ConcurrencyUnavailable => try readReply(conn, &buf),
    else => |e| return e,
};
```

- **Outcomes:** the call's own result when it finishes in time; `Timeout` at the
  deadline; `Canceled` when the caller's own task is canceled while it waits;
  `ConcurrencyUnavailable` when the `Io` grants no concurrent task (the call did not
  run). A success that lands while the task is being canceled is returned as a success:
  the call did its work (a request sent, a reply read). When it was the caller's own
  task that was canceled, the cancel is re-armed (`Io.recancel`), so the caller's next
  cancelation point still returns `error.Canceled`.
- **No deadline** (`null`): the call runs on the caller's task, no concurrency needed.
- **`fromMillis(io, ms)`**: a deadline on the `.awake` clock, or null for 0 (the "0 is
  no timeout" convention of `http`'s and `llmclient`'s options), clamped to 100 years.
- **Cost:** one task start and one futex wake per bounded call; nothing is allocated.

Used by `http`, `dns`, `llmclient`, `modbus`, `whois` and `pg`, which each carried a copy
of this before (`runBounded`, `bounded`).

**Status:** extract (from those six copies; `pg`'s was the model).
**Model-after:** Go `context.WithDeadline`, tokio `time::timeout`.

Provenance: clean-room over `std.Io`'s documented concurrency and cancelation API, no
third-party source ported or studied, so no `NOTICE` entry is required (root
[`NOTICE`](../../NOTICE) §0).
