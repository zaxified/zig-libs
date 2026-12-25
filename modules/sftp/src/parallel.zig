// SPDX-License-Identifier: MIT

//! `Server.serveParallel`: which requests may be served at the same time, and
//! the tasks that do it.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Io = std.Io;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const Request = wire.Request;
const server_zig = @import("server.zig");
const Server = server_zig.Server;

pub const Options = struct {
    /// Requests served at the same time, 1 at least: as many tasks, started
    /// when there is something for them to do. Each has a buffer of
    /// `Server.Options.max_read` and one of 32 KiB.
    workers: u8 = 8,
    /// Requests taken from the client and not done yet, 1 at least. When there
    /// are so many, nothing more is read. More than `max_requests` count as
    /// that many: every one that comes or ends is compared with all others.
    requests: u16 = 128,
    /// Octets of those requests, file data of WRITEs above all. One request is
    /// taken even when it alone is larger.
    held: u32 = 2 * 1024 * 1024,

    pub const max_requests = 1024;

    /// For this module.
    pub fn bounded(o: Options) Options {
        return .{ .workers = @max(1, o.workers), .requests = @min(o.requests, max_requests), .held = o.held };
    }
};

/// What a request touches, as far as the order of requests depends on it.
///
/// The draft (6.1): requests for the same file take effect in the order in
/// which they came, "as if" each had waited for the answer to the one before;
/// READs and WRITEs that do not overlap may go side by side. A READ in front of
/// a WRITE does overlap in this sense: what lies between the end of the file and
/// the WRITE is the end of the file before it, and zeros after it. Which file a path
/// leads to only the file system knows; before it is asked, and when it cannot
/// say (`FileSystem.VTable.fileIdAt`), it may be any.
pub const Mark = struct {
    /// Names something. Of these one is served at a time, so that each finds
    /// what those before it have made.
    path: bool = false,
    /// Needs a place in the table of handles; `closes` makes one free.
    opens: bool = false,
    closes: bool = false,
    /// A path whose file's size, data or attributes are asked for or set.
    looks: bool = false,
    /// A path whose file's size, data or attributes are set.
    sets: bool = false,
    /// With `looks`: the file.
    leads_to: union(enum) { any, none, id: u64 } = .any,
    file: ?Key = null,
    /// With `file`: about all of it, whatever its size, and about the handle.
    /// Never to be said with `first` and `last`: requests for no octet, and
    /// for the last one there is, have to be found too.
    whole: bool = false,
    /// With `file` and not `whole`: the octets, both included. A request for
    /// none counts as one for the first of them.
    first: u64 = 0,
    last: u64 = 0,
    /// With `file`: others for the same octets cannot go beside it.
    writes: bool = false,
    /// With `file`: size, data or attributes are not the same afterwards.
    changes: bool = false,

    /// Two handles of one file have the same key when the file system says so
    /// (`FileSystem.VTable.fileId`), else each is a file of its own.
    pub const Key = union(enum) { id: u64, handle: u32 };

    /// `slot` is what the handle of the request names, when it names anything.
    pub fn of(request: Request, slot: ?*const Server.Slot, index: u32) Mark {
        var m: Mark = .{};
        const key: ?Key = if (slot) |s| (if (s.key) |id| .{ .id = id } else .{ .handle = index }) else null;
        const file: ?Server.Slot.File = if (slot) |s| (if (s.what == .file) s.what.file else null) else null;
        const appends = if (file) |f| f.appends else false;
        switch (request) {
            .open => |q| m = .{ .path = true, .opens = true, .looks = q.flags.truncate, .sets = q.flags.truncate },
            .stat, .lstat => m = .{ .path = true, .looks = true },
            .setstat, .lsetstat => m = .{ .path = true, .looks = true, .sets = true },
            .opendir => m = .{ .path = true, .opens = true },
            .mkdir,
            .rmdir,
            .remove,
            .rename,
            .posix_rename,
            .hardlink,
            .symlink,
            .readlink,
            .realpath,
            .statvfs,
            // Not a path, but memory of the file system's.
            .users_groups_by_id,
            => m.path = true,
            // A file that was written to may be renamed next, and some file
            // systems do their work in `close`. One that was only read holds
            // up nobody, however long its last READ takes.
            .close => m = .{ .path = if (file) |f| f.writes else false, .closes = true, .file = key, .whole = true, .writes = true },
            .read => |q| m = .{ .file = key, .first = q.offset, .last = q.offset +| (q.len -| 1) },
            .write => |q| m = .{
                .file = key,
                .whole = appends,
                .first = q.offset,
                .last = q.offset +| (q.data.len -| 1),
                .writes = true,
                .changes = true,
            },
            .fstat, .fstatvfs, .fsync => m = .{ .file = key, .whole = true },
            .fsetstat => m = .{ .file = key, .whole = true, .writes = true, .changes = true },
            .readdir => m = .{ .file = key, .whole = true, .writes = true },
            .limits, .expand_path, .copy_data, .home_directory, .extended => {},
        }
        return m;
    }

    fn sameFile(a: Mark, b: Mark) bool {
        return std.meta.eql(a.file orelse return false, b.file orelse return false);
    }

    fn mayLeadTo(m: Mark, file: Key) bool {
        return switch (m.leads_to) {
            .any => true,
            .none => false,
            .id => |id| file != .id or file.id == id,
        };
    }

    /// The part of `mustWait` that an answer to `fileIdAt` may save.
    fn waitsForFile(later: Mark, earlier: Mark) bool {
        const file = earlier.file orelse return false;
        return (later.sets or (later.looks and earlier.changes)) and later.mayLeadTo(file);
    }

    /// Whether `later` has to wait until `earlier`, which came before it, is
    /// done.
    pub fn mustWait(later: Mark, earlier: Mark) bool {
        if (later.path and earlier.path) return true;
        if (later.waitsForFile(earlier)) return true;
        if (later.file) |file| {
            if ((earlier.sets or (earlier.looks and later.changes)) and earlier.mayLeadTo(file)) return true;
        }
        if (!later.sameFile(earlier)) return false;
        if (!later.writes and !earlier.writes) return false;
        if (later.whole or earlier.whole) return true;
        // Of a READ and a WRITE only a WRITE that ends in front of the READ
        // leaves it what it is.
        return (!earlier.writes or later.first <= earlier.last) and (!later.writes or earlier.first <= later.last);
    }
};

const Job = struct {
    /// The one that came after it.
    next: ?*Job = null,
    running: bool = false,
    id: u32,
    request: Request,
    /// What `request` borrows from.
    body: []u8,
    mark: Mark = .{},
    /// The handle in it was none when the request came. An OPEN before it may
    /// give out the same one meanwhile, but the client cannot have known.
    no_handle: bool = false,
    /// The file system has been asked where the path leads.
    asked: bool = false,
};

/// The two buffers an answer is put together in.
pub const Desk = struct {
    /// For the data of a READ.
    data: []u8,
    /// For everything else.
    names: []u8,

    pub fn init(gpa: Allocator, max_read: usize) Allocator.Error!Desk {
        const data = try gpa.alloc(u8, max_read);
        errdefer gpa.free(data);
        return .{ .data = data, .names = try gpa.alloc(u8, Server.names_len) };
    }

    pub fn deinit(d: Desk, gpa: Allocator) void {
        gpa.free(d.data);
        gpa.free(d.names);
    }
};

/// The tasks of one session and the requests they share.
///
/// Two locks, `out` before `mutex` and never the other way. Nothing waits for
/// the client or the file system while it holds `mutex`.
pub const Crew = struct {
    server: *Server,
    io: Io,
    writer: *Writer,
    options: Options,
    /// Who holds it writes one answer.
    out: Io.Mutex = .init,

    /// Over everything below and the server's table of handles.
    mutex: Io.Mutex = .init,
    /// For the workers: there may be something to do, or it is over.
    wanted: Io.Condition = .init,
    /// For the reading task: there may be room.
    room: Io.Condition = .init,

    /// In the order they came.
    first: ?*Job = null,
    last: ?*Job = null,
    count: usize = 0,
    waiting: usize = 0,
    held: usize = 0,

    hired: usize = 0,
    /// Workers that serve a request or write its answer.
    busy: usize = 0,
    /// Workers that wait for `wanted`.
    idle: usize = 0,
    /// Answers that somebody writes or is about to: the last one flushes.
    answers: usize = 0,

    /// Nothing more will come.
    over: bool = false,
    /// What ends the session at once.
    err: ?Server.ServeError = null,

    // ── the task that reads ─────────────────────────────────────────────────

    pub fn serve(k: *Crew, r: *Reader) Server.ServeError!void {
        var group: Io.Group = .init;
        const end = k.take(&group, r);
        k.mutex.lockUncancelable(k.io);
        k.over = true;
        // What came whole is served, as `serve` does. But not after a failed
        // read: it may be the answer to a cancelation of this task.
        if (end) |_| {} else |err| switch (err) {
            error.ReadFailed, error.WriteFailed, error.Canceled => k.fail(err),
            else => {},
        }
        const failed = k.err != null;
        k.wanted.broadcast(k.io);
        k.mutex.unlock(k.io);
        if (failed) group.cancel(k.io) else group.await(k.io) catch {
            // The workers were canceled too, and are gone.
            k.err = k.err orelse error.Canceled;
        };
        while (k.first) |job| {
            k.first = job.next;
            k.freeJob(job);
        }
        if (k.err) |err| {
            k.server.state = .broken;
            return err;
        }
        switch (try end) {
            .over => {},
            .alone => return k.server.serve(r, k.writer),
        }
    }

    const End = enum {
        /// The client has closed the stream.
        over,
        /// No task can be had: the caller's goes on by itself.
        alone,
    };

    fn take(k: *Crew, group: *Io.Group, r: *Reader) Server.ServeError!End {
        const s = k.server;
        while (true) {
            var bytes: []const u8 = r.buffered();
            const had = bytes.len;
            const got = k.next(group, &bytes);
            r.toss(had - bytes.len);
            switch (got catch |err| {
                s.state = .broken;
                return err;
            }) {
                .served => continue,
                .alone => return .alone,
                .used_up => {},
            }
            r.seek = 0;
            r.end = 0;
            r.fillMore() catch |err| switch (err) {
                error.EndOfStream => {
                    if (s.framer.midPacket()) return error.ConnectionClosed;
                    return .over;
                },
                error.ReadFailed => return error.ReadFailed,
            };
        }
    }

    fn next(k: *Crew, group: *Io.Group, bytes: *[]const u8) Server.ServeError!enum { used_up, served, alone } {
        const s = k.server;
        const body = try s.framer.next(s.gpa, bytes) orelse return .used_up;
        if (s.state == .greeting) {
            // There is no other task yet.
            try s.greet(body, k.writer);
            try k.writer.flush();
            return .served;
        }
        const job = try k.makeJob(body);
        k.mutex.lockUncancelable(k.io);
        defer k.mutex.unlock(k.io);
        k.enqueue(job) catch |err| {
            k.freeJob(job);
            return err;
        };
        if (k.waiting > k.hired - k.busy and k.hired < k.options.workers) k.hire(group) catch {
            if (k.hired == 0) {
                k.unlink(job);
                defer k.freeJob(job);
                // Nobody else is there, and the lock is not in the way.
                const response = try s.answer(s.desk, job.request, null);
                wire.writeResponse(k.writer, std.math.maxInt(u32), job.id, response) catch return error.WriteFailed;
                return .alone;
            }
            // Then with those there are.
            k.options.workers = @intCast(k.hired);
        };
        if (k.idle != 0) k.wanted.signal(k.io);
        return .served;
    }

    fn makeJob(k: *Crew, body: []const u8) (wire.ParseError || Allocator.Error)!*Job {
        const gpa = k.server.gpa;
        const copy = try gpa.dupe(u8, body);
        errdefer gpa.free(copy);
        const got = try wire.parseRequest(copy);
        const job = try gpa.create(Job);
        job.* = .{ .id = got.id, .request = got.request, .body = copy };
        return job;
    }

    fn freeJob(k: *Crew, job: *Job) void {
        k.server.gpa.free(job.body);
        k.server.gpa.destroy(job);
    }

    /// With `mutex`. Waits for room.
    fn enqueue(k: *Crew, job: *Job) Server.ServeError!void {
        const s = k.server;
        while (k.err == null and k.count != 0 and
            (k.count >= k.options.requests or k.held + job.body.len > k.options.held))
            try k.room.wait(k.io, &k.mutex);
        if (k.err) |err| return err;
        const handle = handleOf(job.request);
        const slot = if (handle) |h| s.find(h) else null;
        job.no_handle = handle != null and slot == null;
        job.mark = .of(job.request, slot, if (slot) |x| s.indexOf(x) else 0);
        if (k.last) |last| last.next = job else k.first = job;
        k.last = job;
        k.count += 1;
        k.waiting += 1;
        k.held += job.body.len;
    }

    fn hire(k: *Crew, group: *Io.Group) (Allocator.Error || Io.ConcurrentError)!void {
        const s = k.server;
        const own = k.hired != 0;
        const desk: Desk = if (own) try .init(s.gpa, s.desk.data.len) else s.desk;
        errdefer if (own) desk.deinit(s.gpa);
        try group.concurrent(k.io, work, .{ k, desk, own });
        k.hired += 1;
    }

    // ── the workers ─────────────────────────────────────────────────────────

    fn work(k: *Crew, desk: Desk, own: bool) void {
        defer if (own) desk.deinit(k.server.gpa);
        k.mutex.lockUncancelable(k.io);
        defer k.mutex.unlock(k.io);
        while (k.err == null) {
            const job = k.pick() orelse {
                if (k.over and k.waiting == 0) return;
                k.idle += 1;
                defer k.idle -= 1;
                k.wanted.wait(k.io, &k.mutex) catch return;
                continue;
            };
            job.running = true;
            k.waiting -= 1;
            k.busy += 1;
            defer k.busy -= 1;
            k.wakeAnother();
            if (k.mustAsk(job)) {
                job.asked = true;
                const leads_to = leads_to: {
                    k.mutex.unlock(k.io);
                    defer k.mutex.lockUncancelable(k.io);
                    break :leads_to k.ask(job.request);
                };
                job.mark.leads_to = leads_to catch |err| return k.fail(err);
                job.running = false;
                k.waiting += 1;
                continue;
            }
            const id = job.id;
            const answered = answered: {
                k.mutex.unlock(k.io);
                defer k.mutex.lockUncancelable(k.io);
                if (job.no_handle) break :answered Server.refusal(error.UnknownHandle);
                break :answered k.server.answer(desk, job.request, k);
            };
            // Nothing of the answer lies in the request.
            k.unlink(job);
            k.freeJob(job);
            k.room.signal(k.io);
            if (k.over and k.waiting == 0) k.wanted.broadcast(k.io) else k.wakeAnother();
            const response = answered catch |err| return k.fail(err);
            k.answers += 1;
            k.mutex.unlock(k.io);
            const sent = k.send(id, response);
            k.mutex.lockUncancelable(k.io);
            sent catch |err| return k.fail(err);
        }
    }

    /// Whether `job`, which `pick` has given, is held up only by not knowing
    /// where its path leads.
    fn mustAsk(k: *Crew, job: *const Job) bool {
        var at = k.first;
        while (at != job) : (at = at.?.next) if (job.mark.waitsForFile(at.?.mark)) return true;
        return false;
    }

    /// A cancelation comes only once: who keeps it to himself goes on for ever.
    fn ask(k: *Crew, request: Request) error{Canceled}!@FieldType(Mark, "leads_to") {
        const path, const follow = switch (request) {
            .open => |q| .{ q.path, true },
            .stat => |path| .{ path, true },
            .lstat => |path| .{ path, false },
            .setstat => |q| .{ q.path, true },
            .lsetstat => |q| .{ q.path, false },
            else => unreachable,
        };
        request.check() catch return .none; // it will be refused
        const fileIdAt = k.server.fs.vtable.fileIdAt.?;
        return if (fileIdAt(k.server.fs.context, path, follow)) |id| .{ .id = id } else |err| switch (err) {
            error.NoSuchFile => .none,
            error.Canceled => error.Canceled,
            else => .any,
        };
    }

    fn wakeAnother(k: *Crew) void {
        if (k.idle != 0 and k.pick() != null) k.wanted.signal(k.io);
    }

    /// The first request that need not wait for one before it. A file gets one
    /// more worker only while more are free than it has: a file that hangs
    /// must not take them all, however much of it is asked for.
    fn pick(k: *Crew) ?*Job {
        var at = k.first;
        const can_ask = k.server.fs.vtable.fileIdAt != null;
        const free = k.options.workers - @min(k.busy, k.options.workers);
        outer: while (at) |job| : (at = job.next) {
            if (job.running) continue;
            var same: usize = 0;
            var other = k.first;
            var before = true;
            while (other) |o| : (other = o.next) {
                if (o == job) {
                    before = false;
                    continue;
                }
                if (before and job.mark.mustWait(o.mark)) {
                    if (!can_ask or job.asked or (job.mark.path and o.mark.path) or !job.mark.waitsForFile(o.mark)) continue :outer;
                }
                if (before and job.mark.opens and o.mark.closes and k.server.vacant() == null) continue :outer;
                if (o.running and job.mark.sameFile(o.mark)) same += 1;
            }
            if (same < free or same == 0) return job;
        }
        return null;
    }

    fn unlink(k: *Crew, job: *Job) void {
        var before: ?*Job = null;
        var at = k.first;
        while (at != job) : (at = at.?.next) before = at;
        if (before) |b| b.next = job.next else k.first = job.next;
        if (k.last == job) k.last = before;
        k.count -= 1;
        k.held -= job.body.len;
        if (!job.running) k.waiting -= 1;
    }

    /// With `mutex`.
    fn fail(k: *Crew, err: Server.ServeError) void {
        if (k.err == null) k.err = err;
        k.wanted.broadcast(k.io);
        k.room.signal(k.io);
    }

    /// Without `mutex`.
    fn send(k: *Crew, id: u32, response: wire.Response) Writer.Error!void {
        k.out.lockUncancelable(k.io);
        defer k.out.unlock(k.io);
        {
            // Who waited here may find that the one before could not write.
            k.mutex.lockUncancelable(k.io);
            defer k.mutex.unlock(k.io);
            if (k.err != null) return;
        }
        wire.writeResponse(k.writer, std.math.maxInt(u32), id, response) catch return error.WriteFailed;
        k.mutex.lockUncancelable(k.io);
        k.answers -= 1;
        const last = k.answers == 0;
        k.mutex.unlock(k.io);
        if (last) try k.writer.flush();
    }
};

fn handleOf(request: Request) ?[]const u8 {
    return switch (request) {
        .close, .readdir, .fstat, .fsync, .fstatvfs => |h| h,
        .read => |q| q.handle,
        .write => |q| q.handle,
        .fsetstat => |q| q.handle,
        else => null,
    };
}
