// SPDX-License-Identifier: MIT

//! The packets of SFTP version 3 (draft-ietf-secsh-filexfer-02) and of
//! OpenSSH's extensions (its `PROTOCOL`, section 4), written and read in both
//! directions. Nothing here allocates or does I/O: what is parsed borrows from
//! the packet it was read from.
//!
//! A packet on the wire is `uint32 length`, `byte type`, payload. The parsers
//! take a packet *body*: the octets after the length.

const std = @import("std");
const Writer = std.Io.Writer;

/// The only version this module speaks: what OpenSSH and nearly everybody else
/// speaks.
pub const protocol_version: u32 = 3;

/// "The length of the handle string MUST NOT exceed 256 data bytes" (section 7).
pub const max_handle = 256;

/// "All servers SHOULD support packets of at least 34000 bytes" (section 3),
/// length field included.
pub const min_peer_packet: u32 = 34000;

/// The file data every server takes in one request (section 3).
pub const default_chunk: u32 = 32768;

pub const PacketType = enum(u8) {
    init = 1,
    version = 2,
    open = 3,
    close = 4,
    read = 5,
    write = 6,
    lstat = 7,
    fstat = 8,
    setstat = 9,
    fsetstat = 10,
    opendir = 11,
    readdir = 12,
    remove = 13,
    mkdir = 14,
    rmdir = 15,
    realpath = 16,
    stat = 17,
    rename = 18,
    readlink = 19,
    symlink = 20,
    status = 101,
    handle = 102,
    data = 103,
    name = 104,
    attrs = 105,
    extended = 200,
    extended_reply = 201,
    _,
};

/// SSH_FX_*. Version 3 defines 0 to 8; servers written for later drafts also
/// send the ones after them.
pub const StatusCode = enum(u32) {
    ok = 0,
    eof = 1,
    no_such_file = 2,
    permission_denied = 3,
    failure = 4,
    bad_message = 5,
    no_connection = 6,
    connection_lost = 7,
    op_unsupported = 8,
    invalid_handle = 9,
    no_such_path = 10,
    file_already_exists = 11,
    write_protect = 12,
    no_media = 13,
    no_space_on_filesystem = 14,
    quota_exceeded = 15,
    unknown_principal = 16,
    lock_conflict = 17,
    dir_not_empty = 18,
    not_a_directory = 19,
    invalid_filename = 20,
    link_loop = 21,
    cannot_delete = 22,
    invalid_parameter = 23,
    _,
};

pub const ParseError = error{
    /// The packet ends inside a field, has an empty body, or sets an attribute
    /// bit version 3 does not define ("a protocol error", section 5).
    MalformedPacket,
    /// The packet's type has no place in this direction.
    UnexpectedPacket,
};

// ── the pieces packets are made of ──────────────────────────────────────────

const Cursor = struct {
    rest: []const u8,

    fn int(c: *Cursor, comptime T: type) ParseError!T {
        const n = @sizeOf(T);
        if (c.rest.len < n) return error.MalformedPacket;
        defer c.rest = c.rest[n..];
        return std.mem.readInt(T, c.rest[0..n], .big);
    }

    fn string(c: *Cursor) ParseError![]const u8 {
        const n = try c.int(u32);
        if (n > c.rest.len) return error.MalformedPacket;
        defer c.rest = c.rest[n..];
        return c.rest[0..n];
    }

    fn handle(c: *Cursor) ParseError![]const u8 {
        const h = try c.string();
        if (h.len > max_handle) return error.MalformedPacket;
        return h;
    }

    fn attributes(c: *Cursor) ParseError!Attributes {
        const flags: Attributes.Flags = @bitCast(try c.int(u32));
        if (flags.undefined_bits != 0) return error.MalformedPacket;
        var a: Attributes = .{};
        if (flags.size) a.size = try c.int(u64);
        if (flags.uidgid) a.owner = .{ .uid = try c.int(u32), .gid = try c.int(u32) };
        if (flags.permissions) a.permissions = try c.int(u32);
        if (flags.acmodtime) a.times = .{ .access = try c.int(u32), .modify = try c.int(u32) };
        if (flags.extended) {
            const count = try c.int(u32);
            const start = c.rest;
            for (0..count) |_| {
                _ = try c.string();
                _ = try c.string();
            }
            a.extended = .{ .count = count, .bytes = start[0 .. start.len - c.rest.len] };
        }
        return a;
    }
};

fn writeInt(w: *Writer, comptime T: type, v: T) Writer.Error!void {
    try w.writeInt(T, v, .big);
}

/// The length is cut to 32 bits here: a packet holding a longer string is
/// refused by its total length before any of it is written.
fn writeString(w: *Writer, s: []const u8) Writer.Error!void {
    try writeInt(w, u32, @truncate(s.len));
    try w.writeAll(s);
}

/// Pairs of strings, as INIT, VERSION and extended attributes carry them.
pub const Pairs = struct {
    count: u32 = 0,
    /// `string name`, `string data`, `count` times.
    bytes: []const u8 = "",

    pub const Pair = struct { name: []const u8, data: []const u8 };

    pub const Iterator = struct {
        cursor: Cursor,

        pub fn next(it: *Iterator) ?Pair {
            if (it.cursor.rest.len == 0) return null;
            const name = it.cursor.string() catch return null;
            const data = it.cursor.string() catch return null;
            return .{ .name = name, .data = data };
        }
    };

    pub fn iterator(p: Pairs) Iterator {
        return .{ .cursor = .{ .rest = p.bytes } };
    }

    /// Lays `pairs` out in `buffer`, for `Attributes.extended` or a hello.
    pub fn encode(buffer: []u8, pairs: []const Pair) error{NoSpaceLeft}!Pairs {
        var w: Writer = .fixed(buffer);
        for (pairs) |p| {
            writeString(&w, p.name) catch return error.NoSpaceLeft;
            writeString(&w, p.data) catch return error.NoSpaceLeft;
        }
        return .{ .count = @intCast(pairs.len), .bytes = w.buffered() };
    }

    fn valid(p: Pairs) bool {
        var c: Cursor = .{ .rest = p.bytes };
        var n: u32 = 0;
        while (c.rest.len != 0) : (n += 1) {
            if (n == p.count) return false;
            _ = c.string() catch return false;
            _ = c.string() catch return false;
        }
        return n == p.count;
    }
};

/// ATTRS (section 5): in a request what to set, in an answer what the server
/// knows. `null` is "not there".
pub const Attributes = struct {
    size: ?u64 = null,
    owner: ?Owner = null,
    /// POSIX mode bits, the file's type (`S_IFMT`) among them in an answer.
    permissions: ?u32 = null,
    times: ?Times = null,
    extended: Pairs = .{},

    pub const Owner = struct { uid: u32, gid: u32 };
    /// Seconds since 1970, UTC. 32 bits: they end in 2106.
    pub const Times = struct { access: u32, modify: u32 };

    const Flags = packed struct(u32) {
        size: bool = false,
        uidgid: bool = false,
        permissions: bool = false,
        acmodtime: bool = false,
        undefined_bits: u27 = 0,
        extended: bool = false,
    };

    pub const Kind = enum { file, directory, symlink, block_device, character_device, fifo, socket, unknown };

    /// What the mode bits say the thing is; `.unknown` without them.
    pub fn kind(a: Attributes) Kind {
        return switch ((a.permissions orelse return .unknown) & 0o170000) {
            0o100000 => .file,
            0o040000 => .directory,
            0o120000 => .symlink,
            0o060000 => .block_device,
            0o020000 => .character_device,
            0o010000 => .fifo,
            0o140000 => .socket,
            else => .unknown,
        };
    }

    fn write(a: Attributes, w: *Writer) Writer.Error!void {
        const flags: Flags = .{
            .size = a.size != null,
            .uidgid = a.owner != null,
            .permissions = a.permissions != null,
            .acmodtime = a.times != null,
            .extended = a.extended.count != 0,
        };
        try writeInt(w, u32, @bitCast(flags));
        if (a.size) |v| try writeInt(w, u64, v);
        if (a.owner) |v| {
            try writeInt(w, u32, v.uid);
            try writeInt(w, u32, v.gid);
        }
        if (a.permissions) |v| try writeInt(w, u32, v);
        if (a.times) |v| {
            try writeInt(w, u32, v.access);
            try writeInt(w, u32, v.modify);
        }
        if (a.extended.count != 0) {
            try writeInt(w, u32, a.extended.count);
            try w.writeAll(a.extended.bytes);
        }
    }
};

/// SSH_FXF_*, how to open a file.
pub const OpenFlags = packed struct(u32) {
    read: bool = false,
    write: bool = false,
    /// Every write goes to the end, whatever its offset says.
    append: bool = false,
    create: bool = false,
    truncate: bool = false,
    /// Fail when the file exists.
    exclusive: bool = false,
    _: u26 = 0,
};

/// An open file or directory of the server, by value.
pub const Handle = struct {
    len: u16 = 0,
    bytes: [max_handle]u8 = undefined,

    pub fn from(octets: []const u8) error{InvalidHandle}!Handle {
        if (octets.len > max_handle) return error.InvalidHandle;
        var h: Handle = .{ .len = @intCast(octets.len) };
        @memcpy(h.bytes[0..octets.len], octets);
        return h;
    }

    pub fn slice(h: *const Handle) []const u8 {
        return h.bytes[0..@min(h.len, max_handle)];
    }
};

// ── extensions ──────────────────────────────────────────────────────────────

/// The extensions this module knows by name and version. "Clients MUST check
/// the version number before attempting to use the extension" (PROTOCOL 4.2).
pub const Extension = enum {
    posix_rename,
    statvfs,
    fstatvfs,
    hardlink,
    fsync,
    lsetstat,
    limits,
    expand_path,
    copy_data,
    home_directory,
    users_groups_by_id,

    pub fn wireName(e: Extension) []const u8 {
        return switch (e) {
            .posix_rename => "posix-rename@openssh.com",
            .statvfs => "statvfs@openssh.com",
            .fstatvfs => "fstatvfs@openssh.com",
            .hardlink => "hardlink@openssh.com",
            .fsync => "fsync@openssh.com",
            .lsetstat => "lsetstat@openssh.com",
            .limits => "limits@openssh.com",
            .expand_path => "expand-path@openssh.com",
            .copy_data => "copy-data",
            .home_directory => "home-directory",
            .users_groups_by_id => "users-groups-by-id@openssh.com",
        };
    }

    pub fn wireVersion(e: Extension) []const u8 {
        return switch (e) {
            .statvfs, .fstatvfs => "2",
            else => "1",
        };
    }

    /// The extension a pair of a hello announces, when it is one we know in
    /// the version we know.
    pub fn fromPair(p: Pairs.Pair) ?Extension {
        const e = fromName(p.name) orelse return null;
        return if (std.mem.eql(u8, p.data, e.wireVersion())) e else null;
    }

    fn fromName(name: []const u8) ?Extension {
        for (std.enums.values(Extension)) |e| {
            if (std.mem.eql(u8, name, e.wireName())) return e;
        }
        return null;
    }
};

/// What `limits@openssh.com` answers. 0 is "no limit of its own".
pub const Limits = struct {
    max_packet: u64 = 0,
    max_read: u64 = 0,
    max_write: u64 = 0,
    max_open_handles: u64 = 0,

    pub fn parse(payload: []const u8) ParseError!Limits {
        return parseInts(Limits, payload);
    }

    pub fn write(l: Limits, w: *Writer) Writer.Error!void {
        return writeInts(Limits, l, w);
    }
};

/// What `statvfs@openssh.com` and `fstatvfs@openssh.com` answer: POSIX
/// `struct statvfs`.
pub const StatVfs = struct {
    block_size: u64 = 0,
    /// The unit of the three block counts.
    fragment_size: u64 = 0,
    blocks: u64 = 0,
    blocks_free: u64 = 0,
    /// Free for a user without privileges.
    blocks_available: u64 = 0,
    files: u64 = 0,
    files_free: u64 = 0,
    files_available: u64 = 0,
    file_system_id: u64 = 0,
    flags: u64 = 0,
    name_max: u64 = 0,

    pub const flag_read_only: u64 = 1;
    pub const flag_no_suid: u64 = 2;

    /// Octets free for a user without privileges; saturates, the factors are
    /// the server's.
    pub fn bytesAvailable(s: StatVfs) u64 {
        return s.blocks_available *| s.fragment_size;
    }

    pub fn parse(payload: []const u8) ParseError!StatVfs {
        return parseInts(StatVfs, payload);
    }

    pub fn write(s: StatVfs, w: *Writer) Writer.Error!void {
        return writeInts(StatVfs, s, w);
    }
};

/// Numbers of users or groups, one behind the other.
pub const IdList = struct {
    bytes: []const u8 = "",

    pub fn encode(buf: []u8, ids: []const u32) error{NoSpaceLeft}!IdList {
        if (buf.len / 4 < ids.len) return error.NoSpaceLeft;
        for (ids, 0..) |id, i| std.mem.writeInt(u32, buf[i * 4 ..][0..4], id, .big);
        return .{ .bytes = buf[0 .. ids.len * 4] };
    }

    pub fn count(l: IdList) usize {
        return l.bytes.len / 4;
    }

    pub fn at(l: IdList, i: usize) u32 {
        return std.mem.readInt(u32, l.bytes[i * 4 ..][0..4], .big);
    }

    fn parse(bytes: []const u8) ParseError!IdList {
        return if (bytes.len % 4 == 0) .{ .bytes = bytes } else error.MalformedPacket;
    }
};

/// Strings one behind the other.
pub const NameList = struct {
    rest: []const u8 = "",

    pub fn next(l: *NameList) ?[]const u8 {
        var c: Cursor = .{ .rest = l.rest };
        const name = c.string() catch return null;
        l.rest = c.rest;
        return name;
    }

    pub fn count(l: NameList) usize {
        var it = l;
        var n: usize = 0;
        while (it.next()) |_| n += 1;
        return n;
    }

    fn parse(bytes: []const u8) ParseError!NameList {
        var c: Cursor = .{ .rest = bytes };
        while (c.rest.len != 0) _ = try c.string();
        return .{ .rest = bytes };
    }
};

/// What `users-groups-by-id@openssh.com` answers: a name for each number in
/// the order of the request, empty where there is none.
pub const UserGroupNames = struct {
    users: NameList,
    groups: NameList,

    pub fn parse(payload: []const u8) ParseError!UserGroupNames {
        var c: Cursor = .{ .rest = payload };
        return .{ .users = try .parse(try c.string()), .groups = try .parse(try c.string()) };
    }
};

/// The fields of `T` in their order, each a uint64.
fn parseInts(comptime T: type, payload: []const u8) ParseError!T {
    var c: Cursor = .{ .rest = payload };
    var v: T = .{};
    inline for (@typeInfo(T).@"struct".field_names) |name| @field(v, name) = try c.int(u64);
    return v;
}

fn writeInts(comptime T: type, v: T, w: *Writer) Writer.Error!void {
    inline for (@typeInfo(T).@"struct".field_names) |name| try writeInt(w, u64, @field(v, name));
}

// ── requests ────────────────────────────────────────────────────────────────

pub const Request = union(enum) {
    open: Open,
    close: []const u8,
    read: Read,
    write: Write,
    lstat: []const u8,
    fstat: []const u8,
    setstat: PathAttributes,
    fsetstat: HandleAttributes,
    opendir: []const u8,
    readdir: []const u8,
    remove: []const u8,
    mkdir: PathAttributes,
    rmdir: []const u8,
    realpath: []const u8,
    stat: []const u8,
    rename: TwoPaths,
    readlink: []const u8,
    symlink: Symlink,
    posix_rename: TwoPaths,
    statvfs: []const u8,
    /// Of an open file, by its handle.
    fstatvfs: []const u8,
    hardlink: TwoPaths,
    fsync: []const u8,
    lsetstat: PathAttributes,
    limits,
    expand_path: []const u8,
    copy_data: CopyData,
    /// The home directory of a user; an empty name is the one logged in.
    home_directory: []const u8,
    /// The names of users and groups by their numbers.
    users_groups_by_id: UserGroupIds,
    /// Any other extension: its name and what follows the name.
    extended: Extended,

    pub const Kind = std.meta.Tag(Request);

    pub const Open = struct { path: []const u8, flags: OpenFlags, attributes: Attributes = .{} };
    pub const Read = struct { handle: []const u8, offset: u64, len: u32 };
    pub const Write = struct { handle: []const u8, offset: u64, data: []const u8 };
    pub const PathAttributes = struct { path: []const u8, attributes: Attributes };
    pub const HandleAttributes = struct { handle: []const u8, attributes: Attributes };
    pub const TwoPaths = struct { old: []const u8, new: []const u8 };
    /// On the wire the target comes first: the draft wants it the other way
    /// round, OpenSSH has always had it so, and everybody follows OpenSSH
    /// (PROTOCOL 4.1).
    pub const Symlink = struct { target: []const u8, link: []const u8 };
    pub const CopyData = struct {
        from: []const u8,
        from_offset: u64,
        /// 0 is "until the end".
        len: u64,
        to: []const u8,
        to_offset: u64,
    };
    pub const UserGroupIds = struct { users: IdList = .{}, groups: IdList = .{} };
    pub const Extended = struct { name: []const u8, payload: []const u8 };

    pub fn extension(r: Request) ?Extension {
        return switch (r) {
            .posix_rename => .posix_rename,
            .statvfs => .statvfs,
            .fstatvfs => .fstatvfs,
            .hardlink => .hardlink,
            .fsync => .fsync,
            .lsetstat => .lsetstat,
            .limits => .limits,
            .expand_path => .expand_path,
            .copy_data => .copy_data,
            .home_directory => .home_directory,
            .users_groups_by_id => .users_groups_by_id,
            else => null,
        };
    }

    fn packetType(k: Kind) PacketType {
        return switch (k) {
            .open => .open,
            .close => .close,
            .read => .read,
            .write => .write,
            .lstat => .lstat,
            .fstat => .fstat,
            .setstat => .setstat,
            .fsetstat => .fsetstat,
            .opendir => .opendir,
            .readdir => .readdir,
            .remove => .remove,
            .mkdir => .mkdir,
            .rmdir => .rmdir,
            .realpath => .realpath,
            .stat => .stat,
            .rename => .rename,
            .readlink => .readlink,
            .symlink => .symlink,
            .posix_rename,
            .statvfs,
            .fstatvfs,
            .hardlink,
            .fsync,
            .lsetstat,
            .limits,
            .expand_path,
            .copy_data,
            .home_directory,
            .users_groups_by_id,
            .extended,
            => .extended,
        };
    }

    /// The answer a success brings. A failure is always a STATUS, and so is
    /// the success of some extension we do not know.
    pub fn answer(k: Kind) Response.Kind {
        return switch (k) {
            .open, .opendir => .handle,
            .read => .data,
            .readdir, .realpath, .readlink, .expand_path, .home_directory => .names,
            .stat, .lstat, .fstat => .attributes,
            .statvfs, .fstatvfs, .limits, .users_groups_by_id, .extended => .extended,
            .close,
            .write,
            .setstat,
            .fsetstat,
            .remove,
            .mkdir,
            .rmdir,
            .rename,
            .symlink,
            .posix_rename,
            .hardlink,
            .fsync,
            .lsetstat,
            .copy_data,
            => .status,
        };
    }

    fn payload(r: Request, w: *Writer) Writer.Error!void {
        if (r.extension()) |e| try writeString(w, e.wireName());
        switch (r) {
            .open => |o| {
                try writeString(w, o.path);
                try writeInt(w, u32, @bitCast(o.flags));
                try o.attributes.write(w);
            },
            .close, .lstat, .fstat, .opendir, .readdir, .remove, .rmdir, .realpath, .stat, .readlink => |s| try writeString(w, s),
            .statvfs, .fstatvfs, .fsync, .expand_path, .home_directory => |s| try writeString(w, s),
            .read => |q| {
                try writeString(w, q.handle);
                try writeInt(w, u64, q.offset);
                try writeInt(w, u32, q.len);
            },
            .write => |q| {
                try writeString(w, q.handle);
                try writeInt(w, u64, q.offset);
                try writeString(w, q.data);
            },
            .setstat, .mkdir, .lsetstat => |q| {
                try writeString(w, q.path);
                try q.attributes.write(w);
            },
            .fsetstat => |q| {
                try writeString(w, q.handle);
                try q.attributes.write(w);
            },
            .rename, .posix_rename, .hardlink => |q| {
                try writeString(w, q.old);
                try writeString(w, q.new);
            },
            .symlink => |q| {
                try writeString(w, q.target);
                try writeString(w, q.link);
            },
            .limits => {},
            .copy_data => |q| {
                try writeString(w, q.from);
                try writeInt(w, u64, q.from_offset);
                try writeInt(w, u64, q.len);
                try writeString(w, q.to);
                try writeInt(w, u64, q.to_offset);
            },
            .users_groups_by_id => |q| {
                try writeString(w, q.users.bytes);
                try writeString(w, q.groups.bytes);
            },
            .extended => |q| {
                try writeString(w, q.name);
                try w.writeAll(q.payload);
            },
        }
    }

    pub const CheckError = error{
        /// A path with a NUL. OpenSSH's server ends the session over one.
        InvalidPath,
        /// A handle over 256 octets.
        InvalidHandle,
        /// `Attributes.extended` does not hold as many pairs as it says, or an
        /// `IdList` ends within a number.
        InvalidAttributes,
    };

    /// Whether a server can take this at all.
    pub fn check(r: Request) CheckError!void {
        switch (r) {
            .open => |o| {
                try checkPath(o.path);
                try checkAttributes(o.attributes);
            },
            .lstat, .stat, .opendir, .remove, .rmdir, .realpath, .readlink => |p| try checkPath(p),
            .statvfs, .expand_path, .home_directory => |p| try checkPath(p),
            .close, .fstat, .readdir, .fstatvfs, .fsync => |h| try checkHandle(h),
            .read => |q| try checkHandle(q.handle),
            .write => |q| try checkHandle(q.handle),
            .setstat, .mkdir, .lsetstat => |q| {
                try checkPath(q.path);
                try checkAttributes(q.attributes);
            },
            .fsetstat => |q| {
                try checkHandle(q.handle);
                try checkAttributes(q.attributes);
            },
            .rename, .posix_rename, .hardlink => |q| {
                try checkPath(q.old);
                try checkPath(q.new);
            },
            .symlink => |q| {
                try checkPath(q.target);
                try checkPath(q.link);
            },
            .copy_data => |q| {
                try checkHandle(q.from);
                try checkHandle(q.to);
            },
            .users_groups_by_id => |q| {
                if (q.users.bytes.len % 4 != 0 or q.groups.bytes.len % 4 != 0) return error.InvalidAttributes;
            },
            .limits, .extended => {},
        }
    }

    fn checkPath(p: []const u8) CheckError!void {
        if (std.mem.findScalar(u8, p, 0) != null) return error.InvalidPath;
    }

    fn checkHandle(h: []const u8) CheckError!void {
        if (h.len > max_handle) return error.InvalidHandle;
    }

    fn checkAttributes(a: Attributes) CheckError!void {
        if (!a.extended.valid()) return error.InvalidAttributes;
    }
};

// ── answers ─────────────────────────────────────────────────────────────────

pub const Status = struct {
    code: StatusCode,
    /// UTF-8 by the draft, anything at all in practice.
    message: []const u8 = "",
    language: []const u8 = "",
};

/// The files of a NAME packet. Checked when it was parsed, so iterating cannot
/// fail.
pub const Names = struct {
    count: u32,
    bytes: []const u8,

    pub fn iterator(n: Names) NameIterator {
        return .{ .cursor = .{ .rest = n.bytes } };
    }

    /// Lays `entries` out in `buffer`, for an answer.
    pub fn encode(buffer: []u8, entries: []const Entry) error{NoSpaceLeft}!Names {
        var w: Writer = .fixed(buffer);
        for (entries) |e| append(&w, e) catch return error.NoSpaceLeft;
        return .{ .count = @intCast(entries.len), .bytes = w.buffered() };
    }

    /// One more entry of `bytes`.
    pub fn append(w: *Writer, e: Entry) Writer.Error!void {
        try writeString(w, e.name);
        try writeString(w, e.long_name);
        try e.attributes.write(w);
    }
};

pub const NameIterator = struct {
    cursor: Cursor,

    pub fn next(it: *NameIterator) ?Entry {
        if (it.cursor.rest.len == 0) return null;
        const name = it.cursor.string() catch return null;
        const long_name = it.cursor.string() catch return null;
        const attributes = it.cursor.attributes() catch return null;
        return .{ .name = name, .long_name = long_name, .attributes = attributes };
    }
};

/// One file of a listing. All three fields are what the server sent: a name
/// may be `../../.profile`. See `isPlain`.
pub const Entry = struct {
    name: []const u8,
    /// A line as `ls -l` prints it. For people, not for parsing.
    long_name: []const u8 = "",
    attributes: Attributes = .{},

    pub fn isPlain(e: Entry) bool {
        return isPlainName(e.name);
    }
};

/// Whether `name` is one component of a path and nothing more: not empty, not
/// `.` or `..`, without `/`, `\` and NUL. Ask before you join a name of the
/// server's to a local path. A server on POSIX may have an honest file with a
/// `\` in its name; it is refused here too, because on Windows it is a
/// separator. Windows has more names that are none (`CON`, `a:b`): there this
/// is not enough.
pub fn isPlainName(name: []const u8) bool {
    if (name.len == 0 or std.mem.eql(u8, name, ".") or std.mem.eql(u8, name, "..")) return false;
    return std.mem.findAny(u8, name, "/\\\x00") == null;
}

pub const Response = union(enum) {
    status: Status,
    handle: []const u8,
    data: []const u8,
    names: Names,
    attributes: Attributes,
    /// What follows the id of an EXTENDED_REPLY.
    extended: []const u8,

    pub const Kind = std.meta.Tag(Response);

    fn payload(r: Response, w: *Writer) Writer.Error!void {
        switch (r) {
            .status => |s| {
                try writeInt(w, u32, @backingInt(s.code));
                try writeString(w, s.message);
                try writeString(w, s.language);
            },
            .handle, .data => |s| try writeString(w, s),
            .names => |n| {
                try writeInt(w, u32, n.count);
                try w.writeAll(n.bytes);
            },
            .attributes => |a| try a.write(w),
            .extended => |p| try w.writeAll(p),
        }
    }

    fn packetType(k: Kind) PacketType {
        return switch (k) {
            .status => .status,
            .handle => .handle,
            .data => .data,
            .names => .name,
            .attributes => .attrs,
            .extended => .extended_reply,
        };
    }
};

/// INIT and VERSION.
pub const Hello = struct {
    version: u32 = protocol_version,
    extensions: Pairs = .{},
};

// ── whole packets ───────────────────────────────────────────────────────────

pub const WriteError = Writer.Error || error{
    /// The packet would be longer than `max_packet`. Nothing was written.
    PacketTooLarge,
};

/// Writes `packet` with its length in front. `max_packet` counts the length
/// field too, as the draft does.
fn writePacket(w: *Writer, max_packet: u32, comptime T: type, packet: T) WriteError!void {
    var scratch: [64]u8 = undefined;
    var counter: Writer.Discarding = .init(&scratch);
    packet.body(&counter.writer) catch return error.PacketTooLarge;
    const len = counter.fullCount();
    if (len > max_packet -| 4) return error.PacketTooLarge;
    try writeInt(w, u32, @intCast(len));
    try packet.body(w);
}

pub fn writeRequest(w: *Writer, max_packet: u32, id: u32, request: Request) WriteError!void {
    return writePacket(w, max_packet, Numbered(Request), .{ .id = id, .what = request });
}

pub fn writeResponse(w: *Writer, max_packet: u32, id: u32, response: Response) WriteError!void {
    return writePacket(w, max_packet, Numbered(Response), .{ .id = id, .what = response });
}

pub fn writeInit(w: *Writer, max_packet: u32, hello: Hello) WriteError!void {
    return writePacket(w, max_packet, Greeting, .{ .type = .init, .hello = hello });
}

pub fn writeVersion(w: *Writer, max_packet: u32, hello: Hello) WriteError!void {
    return writePacket(w, max_packet, Greeting, .{ .type = .version, .hello = hello });
}

fn Numbered(comptime T: type) type {
    return struct {
        id: u32,
        what: T,

        fn body(p: @This(), w: *Writer) Writer.Error!void {
            try w.writeByte(@backingInt(T.packetType(p.what)));
            try writeInt(w, u32, p.id);
            try p.what.payload(w);
        }
    };
}

const Greeting = struct {
    type: PacketType,
    hello: Hello,

    fn body(p: Greeting, w: *Writer) Writer.Error!void {
        try w.writeByte(@backingInt(p.type));
        try writeInt(w, u32, p.hello.version);
        try w.writeAll(p.hello.extensions.bytes);
    }
};

pub const NumberedRequest = struct { id: u32, request: Request };
pub const NumberedResponse = struct { id: u32, response: Response };

fn packetTypeOf(c: *Cursor) ParseError!PacketType {
    return @fromBackingInt(try c.int(u8));
}

/// Reads a request, for a server. Octets after the last field are ignored, as
/// OpenSSH does.
pub fn parseRequest(body: []const u8) ParseError!NumberedRequest {
    var c: Cursor = .{ .rest = body };
    const t = try packetTypeOf(&c);
    switch (t) {
        .open, .close, .read, .write, .lstat, .fstat, .setstat, .fsetstat, .opendir, .readdir => {},
        .remove, .mkdir, .rmdir, .realpath, .stat, .rename, .readlink, .symlink, .extended => {},
        else => return error.UnexpectedPacket,
    }
    const id = try c.int(u32);
    const request: Request = switch (t) {
        .open => .{ .open = .{
            .path = try c.string(),
            .flags = @bitCast(try c.int(u32)),
            .attributes = try c.attributes(),
        } },
        .close => .{ .close = try c.handle() },
        .read => .{ .read = .{ .handle = try c.handle(), .offset = try c.int(u64), .len = try c.int(u32) } },
        .write => .{ .write = .{ .handle = try c.handle(), .offset = try c.int(u64), .data = try c.string() } },
        .lstat => .{ .lstat = try c.string() },
        .fstat => .{ .fstat = try c.handle() },
        .setstat => .{ .setstat = try pathAttributes(&c) },
        .fsetstat => .{ .fsetstat = .{ .handle = try c.handle(), .attributes = try c.attributes() } },
        .opendir => .{ .opendir = try c.string() },
        .readdir => .{ .readdir = try c.handle() },
        .remove => .{ .remove = try c.string() },
        .mkdir => .{ .mkdir = try pathAttributes(&c) },
        .rmdir => .{ .rmdir = try c.string() },
        .realpath => .{ .realpath = try c.string() },
        .stat => .{ .stat = try c.string() },
        .rename => .{ .rename = try twoPaths(&c) },
        .readlink => .{ .readlink = try c.string() },
        .symlink => .{ .symlink = .{ .target = try c.string(), .link = try c.string() } },
        .extended => try parseExtended(&c),
        else => return error.UnexpectedPacket,
    };
    return .{ .id = id, .request = request };
}

fn parseExtended(c: *Cursor) ParseError!Request {
    const name = try c.string();
    const e = Extension.fromName(name) orelse return .{ .extended = .{ .name = name, .payload = c.rest } };
    return switch (e) {
        .posix_rename => .{ .posix_rename = try twoPaths(c) },
        .statvfs => .{ .statvfs = try c.string() },
        .fstatvfs => .{ .fstatvfs = try c.handle() },
        .hardlink => .{ .hardlink = try twoPaths(c) },
        .fsync => .{ .fsync = try c.handle() },
        .lsetstat => .{ .lsetstat = try pathAttributes(c) },
        .limits => .limits,
        .expand_path => .{ .expand_path = try c.string() },
        .copy_data => .{ .copy_data = .{
            .from = try c.handle(),
            .from_offset = try c.int(u64),
            .len = try c.int(u64),
            .to = try c.handle(),
            .to_offset = try c.int(u64),
        } },
        .home_directory => .{ .home_directory = try c.string() },
        .users_groups_by_id => .{ .users_groups_by_id = .{ .users = try .parse(try c.string()), .groups = try .parse(try c.string()) } },
    };
}

fn pathAttributes(c: *Cursor) ParseError!Request.PathAttributes {
    return .{ .path = try c.string(), .attributes = try c.attributes() };
}

fn twoPaths(c: *Cursor) ParseError!Request.TwoPaths {
    return .{ .old = try c.string(), .new = try c.string() };
}

/// Reads an answer, for a client. Octets after the last field are ignored, and
/// a STATUS may end after its code: old servers send no text.
pub fn parseResponse(body: []const u8) ParseError!NumberedResponse {
    var c: Cursor = .{ .rest = body };
    const t = try packetTypeOf(&c);
    switch (t) {
        .status, .handle, .data, .name, .attrs, .extended_reply => {},
        else => return error.UnexpectedPacket,
    }
    const id = try c.int(u32);
    const response: Response = switch (t) {
        .status => status: {
            const code: StatusCode = @fromBackingInt(try c.int(u32));
            if (c.rest.len == 0) break :status .{ .status = .{ .code = code } };
            const message = try c.string();
            if (c.rest.len == 0) break :status .{ .status = .{ .code = code, .message = message } };
            break :status .{ .status = .{ .code = code, .message = message, .language = try c.string() } };
        },
        .handle => .{ .handle = try c.handle() },
        .data => .{ .data = try c.string() },
        .name => names: {
            const count = try c.int(u32);
            const start = c.rest;
            for (0..count) |_| {
                _ = try c.string();
                _ = try c.string();
                _ = try c.attributes();
            }
            break :names .{ .names = .{ .count = count, .bytes = start[0 .. start.len - c.rest.len] } };
        },
        .attrs => .{ .attributes = try c.attributes() },
        .extended_reply => .{ .extended = c.rest },
        else => return error.UnexpectedPacket,
    };
    return .{ .id = id, .response = response };
}

/// Reads an INIT, for a server.
pub fn parseInit(body: []const u8) ParseError!Hello {
    return parseHello(body, .init);
}

/// Reads a VERSION, for a client.
pub fn parseVersion(body: []const u8) ParseError!Hello {
    return parseHello(body, .version);
}

fn parseHello(body: []const u8, want: PacketType) ParseError!Hello {
    var c: Cursor = .{ .rest = body };
    if (try packetTypeOf(&c) != want) return error.UnexpectedPacket;
    const version = try c.int(u32);
    const pairs = c.rest;
    var count: u32 = 0;
    while (c.rest.len != 0) : (count += 1) {
        _ = try c.string();
        _ = try c.string();
    }
    return .{ .version = version, .extensions = .{ .count = count, .bytes = pairs } };
}

// ── tests ───────────────────────────────────────────────────────────────────

const testing = std.testing;

fn expectWire(comptime hex: []const u8, id: u32, request: Request) !void {
    var want: [hex.len / 2]u8 = undefined;
    _ = try std.fmt.hexToBytes(&want, hex);
    var buf: [512]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try writeRequest(&w, buf.len, id, request);
    try testing.expectEqualSlices(u8, &want, w.buffered());
    const back = try parseRequest(w.buffered()[4..]);
    try testing.expectEqual(id, back.id);
    try testing.expectEqualDeep(request, back.request);
}

test "requests, octet for octet from the draft's field lists" {
    try expectWire("00000013" ++ "03" ++ "00000007" ++ "00000002" ++ "2f61" ++ "00000005" ++ "00000000", 7, .{
        .open = .{ .path = "/a", .flags = .{ .read = true, .append = true } },
    });
    try expectWire("00000017" ++ "05" ++ "00000001" ++ "00000002" ++ "6831" ++ "0000000100000002" ++ "00008000", 1, .{
        .read = .{ .handle = "h1", .offset = 0x1_0000_0002, .len = 32768 },
    });
    try expectWire("00000018" ++ "06" ++ "00000001" ++ "00000001" ++ "68" ++ "0000000000000003" ++ "00000002" ++ "7879", 1, .{
        .write = .{ .handle = "h", .offset = 3, .data = "xy" },
    });
    try expectWire("0000001a" ++ "0e" ++ "ffffffff" ++ "00000001" ++ "64" ++ "00000006" ++ "00000001" ++ "00000002" ++ "000001ed", 0xffffffff, .{
        .mkdir = .{ .path = "d", .attributes = .{ .owner = .{ .uid = 1, .gid = 2 }, .permissions = 0o755 } },
    });
}

test "SYMLINK carries the target first" {
    try expectWire("00000013" ++ "14" ++ "00000001" ++ "00000002" ++ "7467" ++ "00000004" ++ "6c696e6b", 1, .{
        .symlink = .{ .target = "tg", .link = "link" },
    });
}

test "extended requests carry their name and are read back by it" {
    try expectWire("0000001b" ++ "c8" ++ "00000002" ++ "00000012" ++ "6c696d697473406f70656e7373682e636f6d", 2, .limits);
    const cases = [_]Request{
        .{ .posix_rename = .{ .old = "a", .new = "b" } },
        .{ .hardlink = .{ .old = "a", .new = "b" } },
        .{ .statvfs = "/" },
        .{ .fstatvfs = "h" },
        .{ .fsync = "h" },
        .{ .lsetstat = .{ .path = "l", .attributes = .{ .times = .{ .access = 1, .modify = 2 } } } },
        .{ .expand_path = "~/x" },
        .{ .home_directory = "" },
        .{ .copy_data = .{ .from = "h", .from_offset = 1, .len = 2, .to = "i", .to_offset = 3 } },
        .{ .users_groups_by_id = .{ .users = .{ .bytes = "\x00\x00\x03\xe8\x00\x00\x00\x00" } } },
        .{ .extended = .{ .name = "vendor-id", .payload = "\x00\x01" } },
    };
    for (cases) |request| {
        var buf: [256]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try writeRequest(&w, buf.len, 9, request);
        try testing.expectEqual(@as(u8, 200), buf[4]);
        if (request.extension()) |e| {
            try testing.expectEqualStrings(e.wireName(), buf[13..][0..e.wireName().len]);
        }
        try testing.expectEqualDeep(request, (try parseRequest(w.buffered()[4..])).request);
    }
}

test "users-groups-by-id: numbers there, names back" {
    var buf: [8]u8 = undefined;
    const ids: IdList = try .encode(&buf, &.{ 1000, 0 });
    try testing.expectEqualStrings("\x00\x00\x03\xe8\x00\x00\x00\x00", ids.bytes);
    try testing.expectEqual(@as(u32, 1000), ids.at(0));
    try testing.expectError(error.NoSpaceLeft, IdList.encode(&buf, &.{ 1, 2, 3 }));
    var packet: [100]u8 = undefined;
    var w: Writer = .fixed(&packet);
    try testing.expectError(error.InvalidAttributes, (Request{ .users_groups_by_id = .{ .groups = .{ .bytes = "abc" } } }).check());
    try writeRequest(&w, packet.len, 1, .{ .users_groups_by_id = .{ .users = ids } });
    // One octet less of the numbers.
    const last = w.buffered();
    last[13 + "users-groups-by-id@openssh.com".len + 3] = 7;
    try testing.expectError(error.MalformedPacket, parseRequest(last[4..]));

    var names: UserGroupNames = try .parse("\x00\x00\x00\x0c" ++ "\x00\x00\x00\x04root\x00\x00\x00\x00" ++ "\x00\x00\x00\x00");
    try testing.expectEqual(@as(usize, 2), names.users.count());
    try testing.expectEqualStrings("root", names.users.next().?);
    try testing.expectEqualStrings("", names.users.next().?);
    try testing.expectEqual(null, names.users.next());
    try testing.expectEqual(@as(usize, 0), names.groups.count());
    for ([_][]const u8{ "", "\x00\x00\x00\x00", "\x00\x00\x00\x01x\x00\x00\x00\x00", "\x00\x00\x00\x05\x00\x00\x00\x02x\x00\x00\x00\x00" }) |bad|
        try testing.expectError(error.MalformedPacket, UserGroupNames.parse(bad));
}

test "every attribute survives the way there and back, each alone and all" {
    var pair_buf: [64]u8 = undefined;
    const pairs = try Pairs.encode(&pair_buf, &.{ .{ .name = "a@b", .data = "1" }, .{ .name = "c@d", .data = "" } });
    const cases = [_]Attributes{
        .{},
        .{ .size = std.math.maxInt(u64) },
        .{ .owner = .{ .uid = 1000, .gid = 1001 } },
        .{ .permissions = 0o100644 },
        .{ .times = .{ .access = 3, .modify = 4 } },
        .{ .extended = pairs },
        .{ .size = 5, .owner = .{ .uid = 6, .gid = 7 }, .permissions = 8, .times = .{ .access = 9, .modify = 10 }, .extended = pairs },
    };
    const pairs_size = 4 + (4 + 3) + (4 + 1) + (4 + 3) + 4;
    const sizes = [_]usize{ 4, 12, 12, 8, 12, 4 + pairs_size, 4 + 8 + 8 + 4 + 8 + pairs_size };
    for (cases, sizes) |a, size| {
        var buf: [128]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try writeResponse(&w, buf.len, 1, .{ .attributes = a });
        try testing.expectEqual(4 + 1 + 4 + size, w.buffered().len);
        try testing.expectEqualDeep(a, (try parseResponse(w.buffered()[4..])).response.attributes);
    }
    var it = pairs.iterator();
    try testing.expectEqualStrings("a@b", it.next().?.name);
    try testing.expectEqualStrings("", it.next().?.data);
    try testing.expectEqual(null, it.next());
}

test "an attribute bit version 3 does not have is refused" {
    // ATTRS, id 1, flags 0x10 (SSH_FILEXFER_ATTR_CREATETIME of later drafts).
    try testing.expectError(error.MalformedPacket, parseResponse("\x69\x00\x00\x00\x01\x00\x00\x00\x10"));
    _ = try parseResponse("\x69\x00\x00\x00\x01\x00\x00\x00\x00");
}

test "answers are read back; a listing of two" {
    var names_buf: [128]u8 = undefined;
    const entries = [_]Entry{
        .{ .name = "x", .long_name = "-rw x", .attributes = .{ .size = 1 } },
        .{ .name = "../y", .attributes = .{ .permissions = 0o040755 } },
    };
    const names = try Names.encode(&names_buf, &entries);
    const cases = [_]Response{
        .{ .status = .{ .code = .no_such_file, .message = "No such file", .language = "en" } },
        .{ .handle = "\x00\x00\x00\x01" },
        .{ .data = "" },
        .{ .names = names },
        .{ .extended = "raw" },
    };
    for (cases) |response| {
        var buf: [256]u8 = undefined;
        var w: Writer = .fixed(&buf);
        try writeResponse(&w, buf.len, 77, response);
        const back = try parseResponse(w.buffered()[4..]);
        try testing.expectEqual(@as(u32, 77), back.id);
        try testing.expectEqualDeep(response, back.response);
    }
    var it = names.iterator();
    try testing.expectEqualDeep(@as(?Entry, entries[0]), it.next());
    const second = it.next().?;
    try testing.expectEqual(.directory, second.attributes.kind());
    try testing.expect(!second.isPlain());
    try testing.expectEqual(null, it.next());
}

test "a STATUS may end after the code or after the text" {
    const short = try parseResponse("\x65\x00\x00\x00\x01\x00\x00\x00\x04");
    try testing.expectEqual(StatusCode.failure, short.response.status.code);
    const text = try parseResponse("\x65\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x01e");
    try testing.expectEqualStrings("e", text.response.status.message);
    try testing.expectError(error.MalformedPacket, parseResponse("\x65\x00\x00\x00\x01\x00\x00\x00\x04\x00\x00\x00\x02e"));
}

test "every prefix of a packet is malformed, and none is read past its end" {
    var names_buf: [128]u8 = undefined;
    const names = try Names.encode(&names_buf, &.{.{ .name = "abc", .long_name = "l", .attributes = .{ .size = 1, .permissions = 2 } }});
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try writeResponse(&w, buf.len, 1, .{ .names = names });
    for (0..w.buffered().len - 4) |n|
        try testing.expectError(error.MalformedPacket, parseResponse(buf[4..][0..n]));

    w = .fixed(&buf);
    try writeRequest(&w, buf.len, 1, .{ .copy_data = .{ .from = "h", .from_offset = 1, .len = 2, .to = "i", .to_offset = 3 } });
    for (0..w.buffered().len - 4) |n|
        try testing.expectError(error.MalformedPacket, parseRequest(buf[4..][0..n]));
}

test "a count that the packet cannot hold ends with the packet" {
    try testing.expectError(error.MalformedPacket, parseResponse("\x68\x00\x00\x00\x01\xff\xff\xff\xff"));
    try testing.expectError(error.MalformedPacket, parseResponse("\x69\x00\x00\x00\x01\x80\x00\x00\x00\xff\xff\xff\xff"));
}

test "a packet over the limit is refused before a single octet is written" {
    var buf: [64]u8 = undefined;
    var w: Writer = .fixed(&buf);
    const request: Request = .{ .stat = "0123456789" };
    // length 4, type 1, id 4, string 4 + 10
    try testing.expectError(error.PacketTooLarge, writeRequest(&w, 22, 1, request));
    try testing.expectEqual(@as(usize, 0), w.end);
    try writeRequest(&w, 23, 1, request);
    try testing.expectEqual(@as(usize, 23), w.end);
}

test "a request a server would choke on is found" {
    try testing.expectError(error.InvalidPath, (Request{ .stat = "a\x00b" }).check());
    try testing.expectError(error.InvalidPath, (Request{ .rename = .{ .old = "a", .new = "\x00" } }).check());
    try testing.expectError(error.InvalidPath, (Request{ .symlink = .{ .target = "a\x00", .link = "l" } }).check());
    try testing.expectError(error.InvalidHandle, (Request{ .close = &@as([257]u8, @splat('h')) }).check());
    try (Request{ .close = &@as([256]u8, @splat('h')) }).check();
    const more: Attributes = .{ .extended = .{ .count = 2, .bytes = "\x00\x00\x00\x00\x00\x00\x00\x00" } };
    try testing.expectError(error.InvalidAttributes, (Request{ .setstat = .{ .path = "a", .attributes = more } }).check());
    const less: Attributes = .{ .extended = .{ .count = 0, .bytes = "\x00\x00\x00\x00\x00\x00\x00\x00" } };
    try testing.expectError(error.InvalidAttributes, (Request{ .setstat = .{ .path = "a", .attributes = less } }).check());
    try (Request{ .setstat = .{ .path = "", .attributes = .{} } }).check();
}

test "hello: extensions, and the version each is known in" {
    var pair_buf: [256]u8 = undefined;
    const pairs = try Pairs.encode(&pair_buf, &.{
        .{ .name = "posix-rename@openssh.com", .data = "1" },
        .{ .name = "statvfs@openssh.com", .data = "1" },
        .{ .name = "fstatvfs@openssh.com", .data = "2" },
        .{ .name = "newline", .data = "\n" },
    });
    var buf: [256]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try writeVersion(&w, buf.len, .{ .extensions = pairs });
    const hello = try parseVersion(w.buffered()[4..]);
    try testing.expectEqual(@as(u32, 3), hello.version);
    try testing.expectEqual(@as(u32, 4), hello.extensions.count);
    var it = hello.extensions.iterator();
    try testing.expectEqual(@as(?Extension, .posix_rename), Extension.fromPair(it.next().?));
    try testing.expectEqual(@as(?Extension, null), Extension.fromPair(it.next().?));
    try testing.expectEqual(@as(?Extension, .fstatvfs), Extension.fromPair(it.next().?));
    try testing.expectEqual(@as(?Extension, null), Extension.fromPair(it.next().?));
    try testing.expectError(error.UnexpectedPacket, parseInit(w.buffered()[4..]));
    w = .fixed(&buf);
    try writeInit(&w, buf.len, .{});
    try testing.expectEqualSlices(u8, "\x00\x00\x00\x05\x01\x00\x00\x00\x03", w.buffered());
    try testing.expectEqual(@as(u32, 0), (try parseInit(w.buffered()[4..])).extensions.count);
    // Half a pair.
    try testing.expectError(error.MalformedPacket, parseVersion("\x02\x00\x00\x00\x03\x00\x00\x00\x01a"));
}

test "plain names" {
    for ([_][]const u8{ "a", ".profile", "...", "a b", "\xff" }) |n| try testing.expect(isPlainName(n));
    for ([_][]const u8{ "", ".", "..", "/", "a/b", "../a", "a\\b", "a\x00" }) |n| try testing.expect(!isPlainName(n));
}

test "statvfs and limits in the order PROTOCOL lists them" {
    var payload: [88]u8 = undefined;
    for (0..11) |i| std.mem.writeInt(u64, payload[i * 8 ..][0..8], i + 1, .big);
    const vfs = try StatVfs.parse(&payload);
    try testing.expectEqual(@as(u64, 2), vfs.fragment_size);
    try testing.expectEqual(@as(u64, 5), vfs.blocks_available);
    try testing.expectEqual(@as(u64, 10), vfs.bytesAvailable());
    try testing.expectEqual(@as(u64, 11), vfs.name_max);
    try testing.expectError(error.MalformedPacket, StatVfs.parse(payload[0..87]));
    const limits = try Limits.parse(payload[0..32]);
    try testing.expectEqualDeep(Limits{ .max_packet = 1, .max_read = 2, .max_write = 3, .max_open_handles = 4 }, limits);
    var buf: [88]u8 = undefined;
    var w: Writer = .fixed(&buf);
    try limits.write(&w);
    try testing.expectEqualSlices(u8, payload[0..32], w.buffered());
    w = .fixed(&buf);
    try vfs.write(&w);
    try testing.expectEqualSlices(u8, &payload, w.buffered());
}
