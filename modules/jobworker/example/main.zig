// SPDX-License-Identifier: MIT

//! A small mail service on `jobworker`: two job types, one of them capped,
//! a failure that is retried and one that is not, a time limit, a nightly
//! report from the schedule that was missed while the service was down, and a
//! shutdown in the middle of a long job, which the next start takes up again.
//!
//! The queue lives in a simulated store and the clocks are moved by hand, so
//! the program is quick and always prints the same; a service would pass
//! `kv.FsStorage` and leave the clocks alone.
//!
//! This is an example in the gate sense: built against the published module by
//! `zig build check-examples`, and run under a leak-checking allocator.

const std = @import("std");
const jobworker = @import("jobworker");
const jobqueue = @import("jobqueue");
const kv = @import("kv");
const tz = @import("tz");

/// A check that survives every optimize mode.
fn must(ok: bool, src: std.lang.SourceLocation) void {
    if (!ok) std.debug.panic("example check failed at {s}:{d}", .{ src.file, src.line });
}

const s = std.time.ns_per_s;

const Clocks = struct {
    // 2023-11-14 22:13:20 UTC; atomic, for the worker reads them on its task.
    wall: std.atomic.Value(i64) = .init(1_700_000_000 * s),
    mono: std.atomic.Value(u64) = .init(0),

    fn wallNow(ctx: ?*anyopaque) i64 {
        const c: *Clocks = @ptrCast(@alignCast(ctx.?));
        return c.wall.load(.monotonic);
    }
    fn monoNow(ctx: ?*anyopaque) u64 {
        const c: *Clocks = @ptrCast(@alignCast(ctx.?));
        return c.mono.load(.monotonic);
    }
    fn advance(c: *Clocks, ns: u64) void {
        _ = c.wall.fetchAdd(@intCast(ns), .monotonic);
        _ = c.mono.fetchAdd(ns, .monotonic);
    }
    fn options(c: *Clocks) jobqueue.Options {
        return .{
            .wall_clock = .{ .ctx = c, .nowFn = wallNow },
            .mono_clock = .{ .ctx = c, .nowFn = monoNow },
        };
    }
};

/// What the handlers share. They run on several tasks at once.
const Service = struct {
    io: std.Io,
    sent: std.atomic.Value(u32) = .init(0),
    reports: std.atomic.Value(u32) = .init(0),
    imports_begun: std.Io.Semaphore = .{},
    /// Never given: the import takes "for ever".
    import_data: std.Io.Semaphore = .{},

    fn sendMail(self: *Service, job: *jobworker.Job) !void {
        // At-least-once: a real mailer would pass `job.id` on as the
        // idempotency key, so that a repeated send is recognised.
        if (std.mem.findScalar(u8, job.payload, '@') == null) return error.SkipRetry; // no retry mends it
        if (std.mem.startsWith(u8, job.payload, "slow-server") and job.attempt == 1) return error.ConnectionRefused;
        _ = self.sent.fetchAdd(1, .monotonic);
    }

    fn import(self: *Service, job: *jobworker.Job) !void {
        self.imports_begun.post(job.io);
        // Any blocking call of the `Io` is where a cancel arrives.
        try self.import_data.wait(job.io);
    }

    fn report(self: *Service, job: *jobworker.Job) !void {
        const due = try std.fmt.parseInt(i64, job.payload, 10);
        // 03:00 in Prague, which in November is 02:00 UTC.
        must(@mod(due, 24 * 3600 * s) == 2 * 3600 * s, @src());
        _ = self.reports.fetchAdd(1, .monotonic);
    }

    fn reportPayload(_: ?*anyopaque, due_ns: i64, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{d}", .{due_ns});
    }

    fn handlers(self: *Service) [3]jobworker.Handler {
        var import_handler: jobworker.Handler = .of("import", self, import);
        import_handler.max_running = 1;
        import_handler.timeout_ns = 3600 * s;
        return .{ .of("mail", self, sendMail), import_handler, .of("report", self, report) };
    }
};

/// Metrics: called on the task of `run`, one event after the other.
const Monitor = struct {
    io: std.Io,
    out: *std.Io.Writer,
    retried: std.Io.Semaphore = .{},
    done: std.Io.Semaphore = .{},
    dead: std.Io.Semaphore = .{},

    fn on(self: *Monitor, event: jobworker.Event) void {
        switch (event) {
            .finished => |f| switch (f.outcome) {
                .done => self.done.post(self.io),
                .retry => self.retried.post(self.io),
                .dead => self.dead.post(self.io),
                .returned => self.out.print("given back at shutdown: {s} (attempt {d} not counted)\n", .{ f.job.job_type, f.job.attempt }) catch {},
                else => {},
            },
            .cron => |c| self.out.print("schedule: {s} for due time {d}, {s}\n", .{
                c.name,
                @divTrunc(c.due_ns, s),
                if (c.dropped_from_ns != null) "earlier ones missed" else "none missed",
            }) catch {},
            .trouble => |t| self.out.print("trouble while {t}: {t}\n", .{ t.doing, t.err }) catch {},
            else => {},
        }
    }
};

pub fn main(init: std.process.Init) !void {
    var safe: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{});
    defer if (safe.deinit() != 0) @panic("leak");
    const gpa = safe.allocator();
    const io = init.io;
    var buf: [1024]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buf);
    const out = &stdout.interface;

    var store: kv.SimStorage = .init(gpa);
    defer store.deinit();
    var clocks: Clocks = .{};
    const nightly: jobworker.CronEntry = .{
        .name = "nightly-report",
        .expr = "0 3 * * *",
        .zone = .{ .named = tz.find("Europe/Prague").? },
        .job_type = "report",
        .payload_fn = Service.reportPayload,
        .missed = .one,
    };

    // The first day.
    {
        var queue: jobqueue.Queue = try .open(gpa, store.storage(), "jobs", clocks.options());
        defer queue.close();
        var service: Service = .{ .io = io };
        var monitor: Monitor = .{ .io = io, .out = out };
        var worker: jobworker.Worker = try .init(gpa, io, &queue, .{
            .handlers = &service.handlers(),
            .concurrency = 4,
            .cron = &.{nightly},
            .hooks = .of(&monitor, Monitor.on),
        });
        defer worker.deinit();
        var run = io.concurrent(jobworker.Worker.run, .{&worker}) catch |err| switch (err) {
            error.ConcurrencyUnavailable => {
                try out.writeAll("this Io has no second task: nothing to show\n");
                return out.flush();
            },
        };

        _ = try worker.enqueue("mail", "ann@example.org", .{});
        _ = try worker.enqueue("mail", "slow-server@example.org", .{});
        _ = try worker.enqueue("mail", "not an address", .{});
        // A failed attempt comes again after the queue's backoff.
        monitor.retried.waitUncancelable(io);
        monitor.dead.waitUncancelable(io);
        clocks.advance(2 * s);
        worker.poke();
        monitor.done.waitUncancelable(io);
        monitor.done.waitUncancelable(io);

        const job = try worker.enqueue("import", "", .{});
        // One key, one job: the second click on the button changes nothing.
        _ = try worker.enqueue("import", "", .{ .unique_key = "import" });
        if (worker.enqueue("import", "", .{ .unique_key = "import" })) |_| must(false, @src()) else |err| must(err == error.DuplicateJob, @src());
        service.imports_begun.waitUncancelable(io);
        worker.stopWithin(0);
        const report = try run.await(io);
        must(report.stuck == 0 and report.unsettled == 0, @src());
        must(queue.status(job) == .ready, @src());
        const stats = worker.stats();
        must(stats.done == 2 and stats.dead == 1 and service.sent.raw == 2, @src());
        try out.print("first day: {d} sent, {d} in the dead letters\n", .{ stats.done, stats.dead });
    }

    // Three days down. The report was due three times; one is enough.
    clocks.advance(3 * 24 * 3600 * s);
    {
        var queue: jobqueue.Queue = try .open(gpa, store.storage(), "jobs", clocks.options());
        defer queue.close();
        var service: Service = .{ .io = io };
        var monitor: Monitor = .{ .io = io, .out = out };
        var worker: jobworker.Worker = try .init(gpa, io, &queue, .{
            .handlers = &service.handlers(),
            .cron = &.{nightly},
            .hooks = .of(&monitor, Monitor.on),
        });
        defer worker.deinit();
        for (0..2) |_| service.import_data.post(io);
        var run = try io.concurrent(jobworker.Worker.run, .{&worker});
        for (0..3) |_| monitor.done.waitUncancelable(io); // both imports, the report
        worker.stop();
        _ = try run.await(io);
        must(service.reports.raw == 1, @src());
        must(queue.totalCount() == queue.deadLetterCount(), @src());
        try out.print("after three days: {d} report, both imports done\n", .{service.reports.raw});
    }
    try out.flush();
}
