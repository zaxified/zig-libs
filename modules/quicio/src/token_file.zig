// SPDX-License-Identifier: MIT

//! The memory of used address tokens (`quic.endpoint.UsedTokens`) in a file that processes map: it outlives a
//! restart of the server, and the processes of one machine that open the same file have one memory.
//!
//! The file is a header of one cache line and the table's buckets after it, in the byte order and the layout
//! of the machine. Every process maps all of it, shared; an entry is one atomic word, so nothing else has to be
//! agreed between them.
//!
//! **Only for the time the machine is up.** What a process wrote is in the kernel's page cache from that moment
//! on, whatever becomes of the process, so a table of this boot is whole. After a restart of the machine the
//! file may lack what was written last (a crash, a power cut), and a token whose entry is gone would count as
//! new a second time. The header therefore names the boot it was written in (`/proc/sys/kernel/random/boot_id`),
//! and a file of another boot is emptied and gets a new `id`: the tokens given out before are of no memory
//! then, and their clients wait the round trip, as they do without a file. Where the boot cannot be told
//! (no `/proc`), `open` fails and the caller keeps its table in memory.
//!
//! **Whoever can write the file can make a used token new again.** It is made with mode 0600 and is not opened
//! through a symbolic link; keep it in a directory that only the server's user writes (`/run/<service>` is a
//! good place: a file system in memory, gone with the boot).

const std = @import("std");
const builtin = @import("builtin");
const linux = std.os.linux;
const Io = std.Io;
const quic = @import("quic");

const UsedTokens = quic.endpoint.UsedTokens;

pub const TokenFile = struct {
    /// What the endpoints get (`quic.endpoint.Config.used_tokens`, through `Options.endpoint`). Good until `close`.
    used: UsedTokens,
    /// False: the table was there, of this boot, and is taken up as it was. True: made or emptied by this `open`.
    fresh: bool,
    map: []align(std.heap.page_size_min) u8,

    pub const OpenError = error{
        /// The file, or its directory, does not let this process in, or the name is a symbolic link.
        AccessDenied,
        /// A file that is there and is no table of this layout: it is left as it is.
        NotATokenFile,
        /// Which boot this is cannot be told (`/proc/sys/kernel/random/boot_id`), so a table of before the last
        /// restart of the machine could not be told from one of now.
        BootUnknown,
        /// No descriptor, no memory to map, no room on the file system.
        SystemResources,
        EntropyUnavailable,
        Unexpected,
    };

    const magic: u64 = 0x7a6c_7574_6f6b_0001;
    const Header = extern struct {
        magic: u64,
        buckets: u64,
        boot: [16]u8,
        id: u32,
        rest: [28]u8 = @splat(0),
    };
    comptime {
        std.debug.assert(@sizeOf(Header) == 64 and @sizeOf(UsedTokens.Bucket) == 64);
    }

    /// Opens `name` in `dir`, or makes it, for a table that holds `tokens` of them (`UsedTokens.bucketsFor`).
    /// A table that is there, of this boot, is taken up **with the size it has**, whatever `tokens` says: the
    /// processes that have it mapped could not follow a change. For another size, remove the file while no
    /// server runs. Processes that open it at the same moment wait for each other.
    pub fn open(io: Io, dir: Io.Dir, name: [:0]const u8, tokens: usize) OpenError!TokenFile {
        return openAt(io, dir, name, tokens, "/proc/sys/kernel/random/boot_id");
    }

    fn openAt(io: Io, dir: Io.Dir, name: [:0]const u8, tokens: usize, boot_path: [:0]const u8) OpenError!TokenFile {
        const boot = bootId(boot_path) orelse return error.BootUnknown;
        const fd: linux.fd_t = while (true) {
            const rc = linux.openat(dir.handle, name, .{ .ACCMODE = .RDWR, .CREAT = true, .CLOEXEC = true, .NOFOLLOW = true }, 0o600);
            switch (linux.errno(rc)) {
                .SUCCESS => break @intCast(rc),
                .INTR => continue,
                .ACCES, .PERM, .LOOP, .ROFS => return error.AccessDenied,
                .ISDIR, .NOENT, .NOTDIR, .NAMETOOLONG, .NXIO, .NODEV, .TXTBSY => return error.NotATokenFile,
                .MFILE, .NFILE, .NOMEM, .NOSPC, .DQUOT => return error.SystemResources,
                else => return error.Unexpected,
            }
        };
        // The lock is given up by name (LOCK_UN): the mapping keeps the open file alive after the descriptor is
        // closed, and the lock with it.
        defer {
            _ = linux.flock(fd, 8);
            _ = linux.close(fd);
        }
        // LOCK_EX, which `std.os.linux` does not name.
        while (true) switch (linux.errno(linux.flock(fd, 2))) {
            .SUCCESS => break,
            .INTR => continue,
            .NOLCK => return error.SystemResources,
            else => return error.Unexpected,
        };

        const size: u64 = linux.lseek(fd, 0, linux.SEEK.END);
        if (linux.errno(size) != .SUCCESS) return error.NotATokenFile;
        var header: Header = undefined;
        var fresh = size == 0;
        if (!fresh) {
            // Not empty, so a header at least.
            if (size % 64 != 0) return error.NotATokenFile;
            if (!readAll(fd, std.mem.asBytes(&header))) return error.Unexpected;
            if (std.mem.allEqual(u8, std.mem.asBytes(&header), 0)) {
                // Made by an `open` that did not come to its end: nobody has it mapped.
                fresh = true;
            } else {
                const n = header.buckets;
                // The first bound keeps the product in 64 bits. A count or an id that no table has is told by
                // `adopt`, below.
                if (header.magic != magic or n > (size - @sizeOf(Header)) / 64 or size != @sizeOf(Header) + n * 64 or
                    header.id > std.math.maxInt(u24)) return error.NotATokenFile;
                // Of another boot: nobody of this one has it mapped, or the header would say this boot.
                if (!std.mem.eql(u8, &header.boot, &boot)) fresh = true;
            }
        }
        if (fresh) {
            var random: [4]u8 = undefined;
            io.randomSecure(&random) catch return error.EntropyUnavailable;
            const id: u24 = @truncate(std.mem.readInt(u32, &random, .little));
            header = .{ .magic = magic, .buckets = UsedTokens.bucketsFor(tokens), .boot = boot, .id = if (id == 0) 1 else id };
            // Empty first, so that every octet of the new length reads as zero, which is an empty table. The
            // header comes last: until it is there the file is one that was not finished.
            const length = std.math.cast(linux.off_t, @sizeOf(Header) + header.buckets * 64) orelse return error.SystemResources;
            for ([_]linux.off_t{ 0, length }) |to| switch (linux.errno(linux.ftruncate(fd, to))) {
                .SUCCESS => {},
                .NOSPC, .DQUOT, .FBIG => return error.SystemResources,
                .PERM, .ROFS => return error.AccessDenied,
                else => return error.Unexpected,
            };
        }

        const length: usize = std.math.cast(usize, @sizeOf(Header) + header.buckets * 64) orelse return error.SystemResources;
        const rc = linux.mmap(null, length, .{ .READ = true, .WRITE = true }, .{ .TYPE = .SHARED }, fd, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOMEM, .NFILE, .AGAIN => return error.SystemResources,
            .ACCES, .PERM => return error.AccessDenied,
            else => return error.Unexpected,
        }
        const map: []align(std.heap.page_size_min) u8 = @as([*]align(std.heap.page_size_min) u8, @ptrFromInt(rc))[0..length];
        errdefer _ = linux.munmap(map.ptr, map.len);
        if (fresh) @memcpy(map[0..@sizeOf(Header)], std.mem.asBytes(&header));
        const buckets: []UsedTokens.Bucket = @as([*]UsedTokens.Bucket, @ptrCast(@alignCast(map.ptr + @sizeOf(Header))))[0..@intCast(header.buckets)];
        return .{
            .used = UsedTokens.adopt(buckets, @intCast(header.id)) orelse return error.NotATokenFile,
            .fresh = fresh,
            .map = map,
        };
    }

    /// Lets go of the mapping; the file stays. No endpoint may use `used` any more.
    pub fn close(f: *TokenFile) void {
        _ = linux.munmap(f.map.ptr, f.map.len);
        f.* = undefined;
    }

    fn readAll(fd: linux.fd_t, into: []u8) bool {
        var at: usize = 0;
        while (at < into.len) {
            const rc = linux.pread(fd, into.ptr + at, into.len - at, @intCast(at));
            switch (linux.errno(rc)) {
                .SUCCESS => if (rc == 0) return false else {
                    at += rc;
                },
                .INTR => {},
                else => return false,
            }
        }
        return true;
    }

    /// The 128 bits the kernel drew when it came up, from their text (8-4-4-4-12 hexadecimal digits).
    fn bootId(path: [:0]const u8) ?[16]u8 {
        const rc = linux.open(path, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(rc) != .SUCCESS) return null;
        const fd: linux.fd_t = @intCast(rc);
        defer _ = linux.close(fd);
        var text: [36]u8 = undefined;
        if (!readAll(fd, &text)) return null;
        var out: [16]u8 = undefined;
        var n: usize = 0;
        var high: ?u8 = null;
        for (text) |ch| {
            if (ch == '-') continue;
            const digit = std.fmt.charToDigit(ch, 16) catch return null;
            if (high) |h| {
                if (n == out.len) return null;
                out[n] = h << 4 | digit;
                n += 1;
                high = null;
            } else high = digit;
        }
        if (n != out.len or high != null) return null;
        // All zero is what an unfinished header reads as.
        if (std.mem.allEqual(u8, &out, 0)) return null;
        return out;
    }
};

const testing = std.testing;

fn nonceOf(bucket: u64, mark: u64) [24]u8 {
    var n: [24]u8 = @splat(0);
    std.mem.writeInt(u64, n[0..8], bucket, .little);
    std.mem.writeInt(u64, n[8..16], mark, .little);
    return n;
}

/// A file with the text of a boot id, for a test that plays a restart of the machine.
fn writeBoot(dir: Io.Dir, name: []const u8, text: []const u8) !void {
    try dir.writeFile(testing.io, .{ .sub_path = name, .data = text });
}

fn pathOf(dir: Io.Dir, name: []const u8, buf: []u8) ![:0]const u8 {
    const n = try dir.realPathFile(testing.io, name, buf[0 .. buf.len - 1]);
    buf[n] = 0;
    return buf[0..n :0];
}

const boot_a = "0b5e3c1a-9d2f-4e6b-8a47-c1d2e3f4a5b6\n";
const boot_b = "17a9c0de-0000-4000-8000-00000000beef\n";

test "a token file: what one process used is used for the next that opens it, and for one that has it open at the same time" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeBoot(tmp.dir, "boot", boot_a);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const boot = try pathOf(tmp.dir, "boot", &path_buf);
    const day = 24 * 3600;
    const noon: i64 = 1_800_000_000;

    var first = try TokenFile.openAt(io, tmp.dir, "tokens", 100, boot);
    try testing.expect(first.fresh);
    try testing.expectEqual(UsedTokens.bucketsFor(100), first.used.buckets.len);
    try testing.expect(first.used.id != 0);
    try testing.expect(first.used.firstUse(&nonceOf(1, 7), noon + day, noon));

    // A second process beside it: the same table, the same id, whatever size it asks for.
    var beside = try TokenFile.openAt(io, tmp.dir, "tokens", 100_000, boot);
    try testing.expect(!beside.fresh);
    try testing.expectEqual(first.used.id, beside.used.id);
    try testing.expectEqual(first.used.buckets.len, beside.used.buckets.len);
    try testing.expect(beside.used.buckets.ptr != first.used.buckets.ptr);
    try testing.expect(!beside.used.firstUse(&nonceOf(1, 7), noon + day, noon));
    try testing.expect(beside.used.firstUse(&nonceOf(2, 8), noon + day, noon));
    try testing.expect(!first.used.firstUse(&nonceOf(2, 8), noon + day, noon));
    const id = first.used.id;
    beside.close();
    first.close();

    // Both are gone, and the server starts again.
    var again = try TokenFile.openAt(io, tmp.dir, "tokens", 100, boot);
    defer again.close();
    try testing.expect(!again.fresh);
    try testing.expectEqual(id, again.used.id);
    try testing.expect(!again.used.firstUse(&nonceOf(1, 7), noon + day, noon));
    try testing.expect(!again.used.firstUse(&nonceOf(2, 8), noon + day, noon));
    try testing.expect(again.used.firstUse(&nonceOf(3, 9), noon + day, noon));

    // Made for its owner alone.
    const stat = try tmp.dir.statFile(io, "tokens", .{});
    try testing.expectEqual(@as(u64, 64 + 64 * UsedTokens.bucketsFor(100)), stat.size);
    try testing.expectEqual(@as(std.posix.mode_t, 0o600), stat.permissions.toMode() & 0o777);
}

test "a token file of another boot is emptied and has another id, with the size that is asked for now" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeBoot(tmp.dir, "boot", boot_a);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const boot = try pathOf(tmp.dir, "boot", &path_buf);
    const day = 24 * 3600;
    const noon: i64 = 1_800_000_000;

    var first = try TokenFile.openAt(io, tmp.dir, "tokens", 100, boot);
    try testing.expect(first.used.firstUse(&nonceOf(1, 7), noon + day, noon));
    const id = first.used.id;
    first.close();

    // The machine came up again.
    try writeBoot(tmp.dir, "boot", boot_b);
    var second = try TokenFile.openAt(io, tmp.dir, "tokens", 1000, boot);
    try testing.expect(second.fresh);
    try testing.expectEqual(UsedTokens.bucketsFor(1000), second.used.buckets.len);
    // 24 bits drawn twice are the same once in sixteen million runs.
    try testing.expect(second.used.id != id);
    try testing.expect(second.used.firstUse(&nonceOf(1, 7), noon + day, noon));
    second.close();
    // And of this boot from now on.
    var third = try TokenFile.openAt(io, tmp.dir, "tokens", 100, boot);
    defer third.close();
    try testing.expect(!third.fresh);
    try testing.expectEqual(UsedTokens.bucketsFor(1000), third.used.buckets.len);
    try testing.expect(!third.used.firstUse(&nonceOf(1, 7), noon + day, noon));
}

test "a token file: what is no table is refused and left as it is; one that was not finished is made" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeBoot(tmp.dir, "boot", boot_a);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const boot = try pathOf(tmp.dir, "boot", &path_buf);

    // Somebody's file.
    const text = "listen = 443\n";
    try tmp.dir.writeFile(io, .{ .sub_path = "config", .data = text });
    try testing.expectError(error.NotATokenFile, TokenFile.openAt(io, tmp.dir, "config", 100, boot));
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings(text, try tmp.dir.readFile(io, "config", &buf));
    // A directory, and a name that is a link to a table.
    try tmp.dir.createDir(io, "dir", .default_dir);
    try testing.expectError(error.NotATokenFile, TokenFile.openAt(io, tmp.dir, "dir", 100, boot));
    var good = try TokenFile.openAt(io, tmp.dir, "tokens", 100, boot);
    good.close();
    try tmp.dir.symLink(io, "tokens", "link", .{});
    try testing.expectError(error.AccessDenied, TokenFile.openAt(io, tmp.dir, "link", 100, boot));

    // A table whose header was changed: the count, the id, the length.
    // `count`: the number of buckets the header names, with the file as long as that many are (or as it was).
    const Case = struct { at: usize = 63, value: u8 = 0, cut: usize = 0, count: ?u64 = null, as_long: bool = true };
    for ([_]Case{
        .{ .at = 0, .value = 0xff },
        .{ .at = 8, .value = 3 },
        .{ .at = 9, .value = 1 },
        .{ .at = 32, .value = 0 },
        .{ .at = 35, .value = 1 },
        .{ .cut = 64 },
        .{ .cut = 1 },
        // No power of two, none at all, and more than 64 bits can count the octets of: each with a length that fits.
        .{ .count = 3 },
        .{ .count = 0 },
        .{ .count = 1 << 58, .as_long = false },
        // A count that a table can have, and that is not this file's.
        .{ .count = 1, .as_long = false },
    }) |c| {
        errdefer std.debug.print("case {any}\n", .{c});
        var one = try TokenFile.openAt(io, tmp.dir, "broken", 16, boot);
        var whole = one.map.len;
        if (c.at == 32) @memset(one.map[32..36], 0) else one.map[c.at] = c.value;
        if (c.count) |n| {
            std.mem.writeInt(u64, one.map[8..16], n, builtin.cpu.arch.endian());
            if (c.as_long) whole = 64 + @as(usize, @intCast(n)) * 64;
        }
        one.close();
        if (c.cut != 0 or c.count != null) {
            var file = try tmp.dir.openFile(io, "broken", .{ .mode = .read_write });
            defer file.close(io);
            try file.setLength(io, whole - c.cut);
        }
        try testing.expectError(error.NotATokenFile, TokenFile.openAt(io, tmp.dir, "broken", 16, boot));
        try tmp.dir.deleteFile(io, "broken");
    }

    // The length is there and the header is not: an `open` that was cut off. Nobody has it mapped.
    {
        var file = try tmp.dir.createFile(io, "half", .{});
        defer file.close(io);
        try file.setLength(io, 64 + 64 * 4);
    }
    var half = try TokenFile.openAt(io, tmp.dir, "half", 100, boot);
    defer half.close();
    try testing.expect(half.fresh);
    try testing.expectEqual(UsedTokens.bucketsFor(100), half.used.buckets.len);

    // No boot to tell, or one that is no id: no file is made.
    try testing.expectError(error.BootUnknown, TokenFile.openAt(io, tmp.dir, "none", 100, "/nonexistent/boot_id"));
    for ([_][]const u8{ "", "0b5e3c1a-9d2f-4e6b-8a47-c1d2e3f4a5b", "0b5e3c1a-9d2f-4e6b-8a47-c1d2e3f4a5bg\n", "00000000-0000-0000-0000-000000000000\n" }) |bad| {
        try writeBoot(tmp.dir, "boot", bad);
        try testing.expectError(error.BootUnknown, TokenFile.openAt(io, tmp.dir, "none", 100, boot));
    }
    try testing.expectError(error.FileNotFound, tmp.dir.statFile(io, "none", .{}));
}

test "a token file opened by many threads at once is made once" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = testing.io;
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try writeBoot(tmp.dir, "boot", boot_a);
    var path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const boot = try pathOf(tmp.dir, "boot", &path_buf);
    const day = 24 * 3600;
    const noon: i64 = 1_800_000_000;

    const n = 8;
    const One = struct {
        file: ?TokenFile = null,
        first: bool = false,
        fn run(one: *@This(), dir: Io.Dir, boot_path: [:0]const u8, start: *std.atomic.Value(bool)) void {
            while (!start.load(.acquire)) std.atomic.spinLoopHint();
            one.file = TokenFile.openAt(testing.io, dir, "tokens", 64, boot_path) catch return;
            one.first = one.file.?.used.firstUse(&nonceOf(0, 1), noon + day, noon);
        }
    };
    var ones: [n]One = @splat(.{});
    var start: std.atomic.Value(bool) = .init(false);
    var threads: [n]std.Thread = undefined;
    for (&threads, &ones) |*t, *one| t.* = try std.Thread.spawn(.{}, One.run, .{ one, tmp.dir, boot, &start });
    start.store(true, .release);
    for (threads) |t| t.join();
    defer for (&ones) |*one| if (one.file) |*f| f.close();
    var made: usize = 0;
    var firsts: usize = 0;
    for (&ones) |*one| {
        const f = one.file orelse return error.TestUnexpectedResult;
        try testing.expectEqual(ones[0].file.?.used.id, f.used.id);
        made += @intFromBool(f.fresh);
        firsts += @intFromBool(one.first);
    }
    try testing.expectEqual(@as(usize, 1), made);
    try testing.expectEqual(@as(usize, 1), firsts);
    _ = io;
}
