// SPDX-License-Identifier: MIT

//! The server's side of an SFTP connection over a file system of the
//! caller's. `feed` does no I/O but what the file system does; `serve` is the
//! loop around it for a Reader and a Writer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const wire = @import("wire.zig");
const Framer = @import("framer.zig").Framer;
const FileSystem = @import("file_system.zig").FileSystem;
const parallel = @import("parallel.zig");
const Desk = parallel.Desk;
const Request = wire.Request;
const Response = wire.Response;

/// `feed` and `serve`: one owner, one request at a time. Answers go out in
/// the order of the requests, and a slow operation of the file system holds up
/// all behind it. A client may have as many requests under way as it likes;
/// they wait in the transport, not here. `serveParallel` serves several at the
/// same time.
///
/// **What a client can cost** is fixed at `init`: the table of handles, one
/// buffer for file data, one for names, and a packet of `max_packet` when one
/// comes in pieces. No length a client sends is allocated before it is
/// compared.
///
/// **What ends the session:** a packet that is too long, does not parse, or
/// is no request, and a greeting that is none. Everything else is refused
/// with a STATUS and the session goes on: a handle nobody gave out, a path
/// with a NUL, an operation the file system does not have.
pub const Server = struct {
    gpa: Allocator,
    fs: FileSystem,
    framer: Framer,
    state: State = .greeting,
    handles: []Slot,
    desk: Desk,

    const State = enum { greeting, ready, broken };

    /// An open file or directory. On the wire it is 8 octets, the place in
    /// the table and how many times the place was given out before. For this
    /// module.
    pub const Slot = struct {
        generation: u32 = 0,
        /// What `fileId` said.
        key: ?u64 = null,
        what: union(enum) {
            nothing,
            file: File,
            dir: Dir,
        } = .nothing,

        pub const File = struct { node: FileSystem.Node, reads: bool, writes: bool, appends: bool };
        const Dir = struct {
            node: FileSystem.Node,
            /// Did not fit in the last packet.
            waiting: ?wire.Entry = null,
            /// How the listing ended; told when all names before are out.
            end: ?FileSystem.Error = null,
        };
    };

    pub const Options = struct {
        /// The longest packet taken, its length field not counted. At least
        /// 34000; OpenSSH's bound is 256 KiB.
        max_packet: u32 = 256 * 1024,
        /// Files and directories open at one time, 1 to 65535.
        max_handles: u16 = 64,
        /// The most file data in the answer to one READ, 1 to 256 MiB.
        max_read: u32 = 255 * 1024,
    };

    /// Names in the answer to one READDIR.
    pub const max_names = 100;
    /// Octets of them. Every client takes a packet of 34000.
    pub const names_len = 32 * 1024;

    pub const InitError = Allocator.Error || error{InvalidOptions};

    pub fn init(gpa: Allocator, fs: FileSystem, options: Options) InitError!Server {
        if (options.max_packet < wire.min_peer_packet or options.max_packet > 1 << 28) return error.InvalidOptions;
        if (options.max_handles == 0) return error.InvalidOptions;
        if (options.max_read == 0 or options.max_read > 1 << 28) return error.InvalidOptions;
        const handles = try gpa.alloc(Slot, options.max_handles);
        errdefer gpa.free(handles);
        @memset(handles, .{});
        return .{
            .gpa = gpa,
            .fs = fs,
            .framer = .{ .max_packet = options.max_packet },
            .handles = handles,
            .desk = try .init(gpa, options.max_read),
        };
    }

    /// Closes what the client left open.
    pub fn deinit(s: *Server) void {
        for (s.handles) |*slot| s.closeSlot(slot, null) catch {};
        s.gpa.free(s.handles);
        s.desk.deinit(s.gpa);
        s.framer.deinit(s.gpa);
        s.* = undefined;
    }

    pub const ProtocolError = wire.ParseError || error{
        PacketTooLong,
        /// The client's version is under 3.
        UnsupportedVersion,
        /// An error ended this session before.
        SessionBroken,
    };
    pub const FeedError = ProtocolError || Allocator.Error || Writer.Error || error{
        /// From the file system.
        Canceled,
    };

    /// Serves one packet from the front of `bytes` and writes the answer.
    /// False: `bytes` is used up, and more is needed. After an error the
    /// session is over, but for `OutOfMemory`, after which the call may be
    /// repeated.
    pub fn feed(s: *Server, bytes: *[]const u8, w: *Writer) FeedError!bool {
        if (s.state == .broken) return error.SessionBroken;
        const body = (s.framer.next(s.gpa, bytes) catch |err| {
            if (err != error.OutOfMemory) s.state = .broken;
            return err;
        }) orelse return false;
        s.packet(body, w) catch |err| {
            s.state = .broken;
            return err;
        };
        return true;
    }

    fn packet(s: *Server, body: []const u8, w: *Writer) FeedError!void {
        if (s.state == .greeting) return s.greet(body, w);
        const got = try wire.parseRequest(body);
        const response = try s.answer(s.desk, got.request, null);
        wire.writeResponse(w, std.math.maxInt(u32), got.id, response) catch return error.WriteFailed;
    }

    /// For this module.
    pub fn greet(s: *Server, body: []const u8, w: *Writer) FeedError!void {
        const hello = try wire.parseInit(body);
        if (hello.version < wire.protocol_version) return error.UnsupportedVersion;
        var pairs: [16]wire.Pairs.Pair = undefined;
        var n: usize = 0;
        for (std.enums.values(wire.Extension)) |e| {
            if (!s.fs.supports(e)) continue;
            pairs[n] = .{ .name = e.wireName(), .data = e.wireVersion() };
            n += 1;
        }
        const extensions = wire.Pairs.encode(s.desk.names, pairs[0..n]) catch unreachable; // 32 KiB for ten names
        wire.writeVersion(w, std.math.maxInt(u32), .{ .extensions = extensions }) catch return error.WriteFailed;
        s.state = .ready;
    }

    pub const ServeError = FeedError || error{
        ReadFailed,
        /// The client went away in the middle of a packet.
        ConnectionClosed,
        /// The reader has no buffer. One octet is enough; 32 KiB and more
        /// save copying.
        UnbufferedReader,
    };

    /// Serves until the client closes the stream. The writer is flushed
    /// whenever there is nothing more to serve before a wait.
    pub fn serve(s: *Server, r: *Reader, w: *Writer) ServeError!void {
        if (r.buffer.len == 0) return error.UnbufferedReader;
        while (true) {
            var bytes: []const u8 = r.buffered();
            const had = bytes.len;
            const fed = s.feed(&bytes, w);
            r.toss(had - bytes.len);
            if (fed catch |err| {
                // What was answered before is still owed.
                w.flush() catch {};
                return err;
            }) continue;
            try w.flush();
            r.seek = 0;
            r.end = 0;
            r.fillMore() catch |err| switch (err) {
                error.EndOfStream => return if (s.framer.midPacket()) error.ConnectionClosed,
                error.ReadFailed => return error.ReadFailed,
            };
        }
    }

    /// `serve`, with several requests under way at the same time, for a client
    /// that has asked for more than one thing: a slow READ of one file does not
    /// hold up the others. What must not change places does not (`parallel`):
    /// requests for one file, and those that name something. Answers go out as
    /// they are ready.
    ///
    /// The file system has to allow it (`FileSystem.side_by_side`), `io` to
    /// have tasks (`std.Io.concurrent`), and the allocator of `init` to be
    /// good for several threads. Without the first or the second this is
    /// `serve`.
    ///
    /// `r` is used by the calling task and `w` by the others, one at a time:
    /// they must not share state. A client that does not take its answers
    /// holds this up as it does `serve`; canceling the calling task ends both.
    /// When this returns there is no task left and nothing under way. After a
    /// failed write that is when `r` gives something, or fails too.
    pub fn serveParallel(s: *Server, io: std.Io, r: *Reader, w: *Writer, options: parallel.Options) ServeError!void {
        if (r.buffer.len == 0) return error.UnbufferedReader;
        if (s.state == .broken) return error.SessionBroken;
        if (!s.fs.side_by_side) return s.serve(r, w);
        var crew: parallel.Crew = .{ .server = s, .io = io, .writer = w, .options = options };
        crew.options.workers = @max(1, options.workers);
        return crew.serve(r);
    }

    // ── the operations ──────────────────────────────────────────────────────

    const Refused = FileSystem.Error || Request.CheckError || error{ UnknownHandle, TooManyHandles, NotOpenForThis };

    /// For this module.
    pub fn refusal(err: Refused) Response {
        const code: wire.StatusCode, const message: []const u8 = switch (err) {
            error.Canceled => unreachable,
            error.EndOfFile => .{ .eof, "End of file" },
            error.NoSuchFile => .{ .no_such_file, "No such file" },
            error.PermissionDenied => .{ .permission_denied, "Permission denied" },
            error.UnsupportedOperation => .{ .op_unsupported, "Operation unsupported" },
            error.FileAlreadyExists => .{ .failure, "File already exists" },
            error.NoSpaceLeft => .{ .failure, "No space left" },
            error.RemoteFailure => .{ .failure, "Failure" },
            error.UnknownHandle, error.InvalidHandle => .{ .failure, "No such handle" },
            error.TooManyHandles => .{ .failure, "Too many open files" },
            error.NotOpenForThis => .{ .permission_denied, "Not opened for this" },
            error.InvalidPath => .{ .failure, "NUL in a path" },
            error.InvalidAttributes => .{ .failure, "Invalid attributes" },
        };
        return .{ .status = .{ .code = code, .message = message } };
    }

    const ok: Response = .{ .status = .{ .code = .ok, .message = "Success" } };
    const unsupported = error.UnsupportedOperation;

    /// Does what `request` says. The answer lies in `desk`. With a `crew`,
    /// which is not locked: others do the same at the same time. For this
    /// module.
    pub fn answer(s: *Server, desk: Desk, request: Request, crew: ?*parallel.Crew) error{Canceled}!Response {
        return s.run(desk, request, crew) catch |err| switch (err) {
            error.Canceled => return error.Canceled,
            else => |e| refusal(e),
        };
    }

    fn run(s: *Server, desk: Desk, request: Request, crew: ?*parallel.Crew) Refused!Response {
        try request.check();
        const v = s.fs.vtable;
        const c = s.fs.context;
        switch (request) {
            .open => |q| {
                const open = v.open orelse return unsupported;
                const slot = s.lockedVacant(crew) orelse return error.TooManyHandles;
                const writes = q.flags.write or q.flags.append;
                const node = try open(c, q.path, q.flags, q.attributes);
                // Neither is what some clients send for "to read".
                const file: Slot.File = .{ .node = node, .reads = q.flags.read or !writes, .writes = writes, .appends = q.flags.append };
                const key = if (v.fileId) |fileId| fileId(c, node) else null;
                lock(crew);
                defer unlock(crew);
                slot.what = .{ .file = file };
                slot.key = key;
                return s.handleOf(desk, slot);
            },
            .opendir => |path| {
                const openDir = v.openDir orelse return unsupported;
                const slot = s.lockedVacant(crew) orelse return error.TooManyHandles;
                // Not inside the literal: a `try` there leaves the slot half set.
                const node = try openDir(c, path);
                lock(crew);
                defer unlock(crew);
                slot.what = .{ .dir = .{ .node = node } };
                slot.key = null;
                return s.handleOf(desk, slot);
            },
            .close => |h| {
                try s.closeSlot(s.lockedFind(h, crew) orelse return error.UnknownHandle, crew);
            },
            .read => |q| {
                const file = try s.fileOf(q.handle, crew);
                const read = v.read orelse return unsupported;
                if (!file.reads) return error.NotOpenForThis;
                const buffer = desk.data[0..@min(q.len, desk.data.len)];
                if (buffer.len == 0) return .{ .data = "" };
                const n = try read(c, file.node, buffer, q.offset);
                if (n == 0) return error.EndOfFile;
                return .{ .data = buffer[0..n] };
            },
            .write => |q| {
                const file = try s.fileOf(q.handle, crew);
                const write = v.write orelse return unsupported;
                if (!file.writes) return error.NotOpenForThis;
                try write(c, file.node, q.data, q.offset);
            },
            .readdir => |h| return s.list(desk, h, crew),
            .fstat => |h| return .{ .attributes = try (v.fstat orelse return unsupported)(c, (try s.fileOf(h, crew)).node) },
            .fsetstat => |q| try (v.fsetstat orelse return unsupported)(c, (try s.fileOf(q.handle, crew)).node, q.attributes),
            .stat => |path| return .{ .attributes = try (v.stat orelse return unsupported)(c, path) },
            .lstat => |path| return .{ .attributes = try (v.lstat orelse return unsupported)(c, path) },
            .setstat => |q| try (v.setstat orelse return unsupported)(c, q.path, q.attributes),
            .lsetstat => |q| try (v.lsetstat orelse return unsupported)(c, q.path, q.attributes),
            .mkdir => |q| try (v.mkdir orelse return unsupported)(c, q.path, q.attributes),
            .rmdir => |path| try (v.rmdir orelse return unsupported)(c, path),
            .remove => |path| try (v.remove orelse return unsupported)(c, path),
            .rename => |q| try (v.rename orelse return unsupported)(c, q.old, q.new),
            .posix_rename => |q| try (v.posixRename orelse return unsupported)(c, q.old, q.new),
            .hardlink => |q| try (v.hardlink orelse return unsupported)(c, q.old, q.new),
            .symlink => |q| try (v.symlink orelse return unsupported)(c, q.target, q.link),
            .readlink => |path| return oneName(desk, try (v.readlink orelse return unsupported)(c, path)),
            .realpath => |path| return oneName(desk, try (v.realpath orelse return unsupported)(c, path)),
            .fsync => |h| try (v.fsync orelse return unsupported)(c, (try s.fileOf(h, crew)).node),
            .statvfs => |path| return volume(desk, try (v.statvfs orelse return unsupported)(c, path)),
            .fstatvfs => |h| return volume(desk, try (v.fstatvfs orelse return unsupported)(c, (try s.fileOf(h, crew)).node)),
            .users_groups_by_id => |q| {
                if (!s.fs.supports(.users_groups_by_id)) return unsupported;
                var w: Writer = .fixed(desk.names);
                try s.lookUp(&w, q.users, v.userName);
                try s.lookUp(&w, q.groups, v.groupName);
                return .{ .extended = w.buffered() };
            },
            .limits => {
                const limits: wire.Limits = .{
                    .max_packet = s.framer.max_packet,
                    .max_read = desk.data.len,
                    .max_write = s.framer.max_packet - 1024,
                    .max_open_handles = s.handles.len,
                };
                var w: Writer = .fixed(desk.names);
                limits.write(&w) catch unreachable; // 32 octets
                return .{ .extended = w.buffered() };
            },
            .expand_path, .copy_data, .home_directory, .extended => return unsupported,
        }
        return ok;
    }

    // Over the table and the numbers in it; over an open directory there is
    // nobody but the one who lists it.

    fn lock(crew: ?*parallel.Crew) void {
        if (crew) |k| k.mutex.lockUncancelable(k.io);
    }

    fn unlock(crew: ?*parallel.Crew) void {
        if (crew) |k| k.mutex.unlock(k.io);
    }

    /// Stays vacant until the caller takes it: nobody else opens meanwhile.
    fn lockedVacant(s: *Server, crew: ?*parallel.Crew) ?*Slot {
        lock(crew);
        defer unlock(crew);
        return s.vacant();
    }

    fn lockedFind(s: *Server, handle: []const u8, crew: ?*parallel.Crew) ?*Slot {
        lock(crew);
        defer unlock(crew);
        return s.find(handle);
    }

    /// For this module, as are `indexOf` and `find`.
    pub fn vacant(s: *Server) ?*Slot {
        for (s.handles) |*slot| if (slot.what == .nothing) return slot;
        return null;
    }

    pub fn indexOf(s: *const Server, slot: *const Slot) u32 {
        return @intCast((@intFromPtr(slot) - @intFromPtr(s.handles.ptr)) / @sizeOf(Slot));
    }

    fn handleOf(s: *const Server, desk: Desk, slot: *const Slot) Response {
        std.mem.writeInt(u32, desk.names[0..4], s.indexOf(slot), .big);
        std.mem.writeInt(u32, desk.names[4..8], slot.generation, .big);
        return .{ .handle = desk.names[0..8] };
    }

    pub fn find(s: *Server, handle: []const u8) ?*Slot {
        if (handle.len != 8) return null;
        const index = std.mem.readInt(u32, handle[0..4], .big);
        if (index >= s.handles.len) return null;
        const slot = &s.handles[index];
        if (slot.what == .nothing or slot.generation != std.mem.readInt(u32, handle[4..8], .big)) return null;
        return slot;
    }

    fn fileOf(s: *Server, handle: []const u8, crew: ?*parallel.Crew) error{UnknownHandle}!Slot.File {
        lock(crew);
        defer unlock(crew);
        const slot = s.find(handle) orelse return error.UnknownHandle;
        return if (slot.what == .file) slot.what.file else error.UnknownHandle;
    }

    /// The handle is gone even when closing fails.
    fn closeSlot(s: *Server, slot: *Slot, crew: ?*parallel.Crew) FileSystem.Error!void {
        const what = what: {
            lock(crew);
            defer unlock(crew);
            const what = slot.what;
            if (what == .nothing) return;
            slot.what = .nothing;
            slot.generation +%= 1;
            break :what what;
        };
        switch (what) {
            .nothing => {},
            .file => |file| if (s.fs.vtable.close) |close| try close(s.fs.context, file.node),
            .dir => |dir| if (s.fs.vtable.closeDir) |closeDir| try closeDir(s.fs.context, dir.node),
        }
    }

    fn list(s: *Server, desk: Desk, handle: []const u8, crew: ?*parallel.Crew) Refused!Response {
        const slot = s.lockedFind(handle, crew) orelse return error.UnknownHandle;
        if (slot.what != .dir) return error.UnknownHandle;
        const dir = &slot.what.dir;
        const next = s.fs.vtable.nextEntry orelse return unsupported;
        var w: Writer = .fixed(desk.names);
        var count: u32 = 0;
        while (count < max_names) : (count += 1) {
            const entry = dir.waiting orelse entry: {
                if (dir.end != null) break;
                const got = next(s.fs.context, dir.node) catch |err| {
                    if (err == error.Canceled) return err;
                    dir.end = err;
                    break;
                };
                break :entry got orelse {
                    dir.end = error.EndOfFile;
                    break;
                };
            };
            dir.waiting = null;
            const before = w.end;
            appendEntry(&w, entry) catch {
                w.end = before;
                // Alone in a packet and still too long: it is left out, and
                // the listing can go on behind it.
                if (count == 0) return error.RemoteFailure;
                dir.waiting = entry;
                break;
            };
        }
        if (count != 0) return .{ .names = .{ .count = count, .bytes = w.buffered() } };
        // An error is told once, and then the listing is over.
        defer dir.end = error.EndOfFile;
        return dir.end.?;
    }

    fn oneName(desk: Desk, name: []const u8) Refused!Response {
        var w: Writer = .fixed(desk.names);
        wire.Names.append(&w, .{ .name = name, .long_name = name }) catch return error.RemoteFailure;
        return .{ .names = .{ .count = 1, .bytes = w.buffered() } };
    }

    /// Writes a string that holds a name for each of `ids`. More than fit in
    /// `names` are refused, and not all of them looked up.
    fn lookUp(s: *Server, w: *Writer, ids: wire.IdList, nameOf: @FieldType(FileSystem.VTable, "userName")) Refused!void {
        const at = w.end;
        w.writeInt(u32, 0, .big) catch return error.RemoteFailure;
        for (0..ids.count()) |i| {
            const name = if (nameOf) |f| try f(s.fs.context, ids.at(i)) orelse "" else "";
            if (name.len > w.buffer.len) return error.RemoteFailure;
            w.writeInt(u32, @intCast(name.len), .big) catch return error.RemoteFailure;
            w.writeAll(name) catch return error.RemoteFailure;
        }
        std.mem.writeInt(u32, w.buffer[at..][0..4], @intCast(w.end - at - 4), .big);
    }

    fn volume(desk: Desk, v: wire.StatVfs) Response {
        var w: Writer = .fixed(desk.names);
        v.write(&w) catch unreachable; // 88 octets
        return .{ .extended = w.buffered() };
    }
};

fn appendEntry(w: *Writer, entry: wire.Entry) Writer.Error!void {
    if (entry.long_name.len != 0) return wire.Names.append(w, entry);
    var buf: [1024]u8 = undefined;
    var line: Writer = .fixed(&buf);
    var full = entry;
    if (writeLongName(&line, entry)) |_| {
        full.long_name = line.buffered();
    } else |_| {
        full.long_name = entry.name;
    }
    return wire.Names.append(w, full);
}

/// A line as `ls -l` prints it, which some clients show as it is. Owners are
/// numbers, or `?`; the date has no time, and is UTC.
pub fn writeLongName(w: *Writer, entry: wire.Entry) Writer.Error!void {
    const a = entry.attributes;
    try w.writeByte(switch (a.kind()) {
        .file, .unknown => '-',
        .directory => 'd',
        .symlink => 'l',
        .block_device => 'b',
        .character_device => 'c',
        .fifo => 'p',
        .socket => 's',
    });
    const mode = a.permissions orelse 0;
    for ("rwxrwxrwx", 0..) |letter, i| {
        const on = mode & (@as(u32, 0o400) >> @intCast(i)) != 0;
        const special = i % 3 == 2 and mode & (@as(u32, 0o4000) >> @intCast(i / 3)) != 0;
        const mark: u8 = if (i == 8) 't' else 's';
        try w.writeByte(if (special) (if (on) mark else mark - 32) else if (on) letter else '-');
    }
    if (a.owner) |owner|
        try w.print("    1 {d: <8} {d: <8}", .{ owner.uid, owner.gid })
    else
        try w.writeAll("    1 ?        ?       ");
    try w.print(" {d: >8} ", .{a.size orelse 0});
    const seconds: std.time.epoch.EpochSeconds = .{ .secs = if (a.times) |t| t.modify else 0 };
    const day = seconds.getEpochDay().calculateYearDay();
    const month_day = day.calculateMonthDay();
    const months = "JanFebMarAprMayJunJulAugSepOctNovDec";
    const month: usize = @backingInt(month_day.month) - 1;
    try w.print("{s} {d: >2}  {d} {s}", .{ months[month * 3 ..][0..3], @as(u8, month_day.day_index) + 1, day.year, entry.name });
}
