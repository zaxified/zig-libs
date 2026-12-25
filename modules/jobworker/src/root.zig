// SPDX-License-Identifier: MIT

//! jobworker — the worker runtime over the durable queue `jobqueue`: handlers
//! by job type, N at once with caps for each partition and type, time limits
//! and cancel, cron entries, compaction, graceful shutdown.
//!
//!     var worker = try jobworker.Worker.init(gpa, io, &queue, .{
//!         .handlers = &.{.of("send_email", &mailer, Mailer.send)},
//!     });
//!     defer worker.deinit();
//!     _ = try worker.run(); // on this task, until worker.stop()
//!
//! **At-least-once.** A job is done when its handler succeeded AND the result
//! is in the store. A crash between the two, a time limit or a shutdown runs
//! the handler again, so it must be idempotent. In one process a job never
//! runs twice at the same time. A panic in a handler is not caught: it ends
//! the process, and the job counts as failed once at the next start.
//!
//! Two layers: `Engine` decides (no thread, no lock, injected clocks), `Worker`
//! runs what it decided on the caller's `std.Io`.

const std = @import("std");

pub const meta = .{
    .doc = "Worker runtime over `jobqueue`: handlers by job type on `std.Io` tasks, caps, time limits and cancel, cron entries with a rule for missed runs, compaction, graceful shutdown; at-least-once.",
    .platform_note = "posix (through jobqueue); an Io with concurrency",
    .targets = .{.linux64},
    .platform = .posix,
    .role = .server,
    .concurrency = .threadsafe,
    .model_after = "Asynq v0.26 (server, scheduler, recoverer); Sidekiq and River for what users expect",
    .deps = .{ "jobqueue", "kv", "tz" },
};

const engine = @import("engine.zig");
const schedule = @import("schedule.zig");
const when = @import("when.zig");
const worker = @import("worker.zig");

pub const Worker = worker.Worker;
pub const RunError = worker.RunError;

pub const Job = engine.Job;
pub const Handler = engine.Handler;
pub const Rate = engine.Rate;
pub const HandlerFn = engine.HandlerFn;
pub const Options = engine.Options;
pub const InitError = engine.InitError;
pub const Unknown = engine.Unknown;
pub const Order = engine.Order;
pub const PartitionLimit = engine.PartitionLimit;
pub const Compaction = engine.Compaction;
pub const Hooks = engine.Hooks;
pub const Event = engine.Event;
pub const Finished = engine.Finished;
pub const Outcome = engine.Outcome;
pub const Trouble = engine.Trouble;
pub const Report = engine.Report;
pub const Stats = engine.Stats;
pub const CancelResult = engine.CancelResult;
pub const unlimited = engine.unlimited;

pub const CronEntry = schedule.CronEntry;
pub const TimeZone = when.TimeZone;
pub const max_every_s = when.max_every_s;
pub const AddCronError = schedule.AddError;
pub const Missed = schedule.Missed;
pub const Overlap = schedule.Overlap;
pub const PayloadFn = schedule.PayloadFn;
pub const Fired = schedule.Fired;
pub const max_cron_entries = schedule.max_entries;
pub const max_cron_name_len = schedule.max_name_len;

/// For a caller with a loop of its own; `Worker` is one driver of it.
pub const Engine = engine.Engine;
pub const Step = engine.Step;
pub const Slot = engine.Slot;
pub const compact = engine.compact;

test {
    _ = engine;
    _ = schedule;
    _ = when;
    _ = @import("when_test.zig");
    _ = worker;
    _ = @import("engine_test.zig");
    _ = @import("schedule_test.zig");
    _ = @import("worker_test.zig");
    _ = @import("model_test.zig");
}
