// SPDX-License-Identifier: MIT

//! What a `Server` serves: the caller's file system as a table of functions.

const std = @import("std");
const wire = @import("wire.zig");
const Attributes = wire.Attributes;
const RemoteError = @import("refusal.zig").RemoteError;

/// A context and its functions. **A function left null is an operation the
/// server does not have**: it answers SSH_FX_OP_UNSUPPORTED, and an extension
/// without its function is not announced.
///
/// Paths come as the client sent them, relative ones and `..` among them, but
/// without NUL. What they mean, and what they must not reach, is for the
/// functions to say; `DirectoryFs` is one answer. A client begins with
/// `realpath(".")` as a rule.
///
/// The functions are called one at a time, from `Server.feed`, and what they
/// return may lie in the file system until the next call.
pub const FileSystem = struct {
    context: *anyopaque,
    vtable: *const VTable,

    /// The refusals, by the names the client's side has for them. Version 3
    /// has no codes for `FileAlreadyExists` and `NoSpaceLeft`: they go out as
    /// SSH_FX_FAILURE with words.
    ///
    /// `Canceled` is no answer: it ends the session and comes out of `feed`.
    pub const Error = RemoteError || error{Canceled};

    /// Names an open file or directory to the file system: a pointer or an
    /// index, whatever it likes. The client never sees it.
    pub const Node = usize;

    pub const VTable = struct {
        open: ?*const fn (*anyopaque, path: []const u8, flags: wire.OpenFlags, attributes: Attributes) Error!Node = null,
        close: ?*const fn (*anyopaque, file: Node) Error!void = null,
        /// Fewer octets than `buffer` holds are a short read, none are the
        /// end of the file. `buffer` is never empty.
        read: ?*const fn (*anyopaque, file: Node, buffer: []u8, offset: u64) Error!usize = null,
        /// All of it or an error.
        write: ?*const fn (*anyopaque, file: Node, data: []const u8, offset: u64) Error!void = null,
        fstat: ?*const fn (*anyopaque, file: Node) Error!Attributes = null,
        fsetstat: ?*const fn (*anyopaque, file: Node, attributes: Attributes) Error!void = null,

        stat: ?*const fn (*anyopaque, path: []const u8) Error!Attributes = null,
        /// Of a link itself.
        lstat: ?*const fn (*anyopaque, path: []const u8) Error!Attributes = null,
        setstat: ?*const fn (*anyopaque, path: []const u8, attributes: Attributes) Error!void = null,

        openDir: ?*const fn (*anyopaque, path: []const u8) Error!Node = null,
        /// The next name, or null at the end. The entry has to stay until the
        /// next call for this directory: the server may keep it for the next
        /// packet. An empty `long_name` is filled in by the server.
        nextEntry: ?*const fn (*anyopaque, dir: Node) Error!?wire.Entry = null,
        closeDir: ?*const fn (*anyopaque, dir: Node) Error!void = null,

        mkdir: ?*const fn (*anyopaque, path: []const u8, attributes: Attributes) Error!void = null,
        rmdir: ?*const fn (*anyopaque, path: []const u8) Error!void = null,
        remove: ?*const fn (*anyopaque, path: []const u8) Error!void = null,
        /// Has to refuse when `new` exists.
        rename: ?*const fn (*anyopaque, old: []const u8, new: []const u8) Error!void = null,
        symlink: ?*const fn (*anyopaque, target: []const u8, link: []const u8) Error!void = null,
        readlink: ?*const fn (*anyopaque, path: []const u8) Error![]const u8 = null,
        realpath: ?*const fn (*anyopaque, path: []const u8) Error![]const u8 = null,

        // Extensions.

        posixRename: ?*const fn (*anyopaque, old: []const u8, new: []const u8) Error!void = null,
        hardlink: ?*const fn (*anyopaque, old: []const u8, new: []const u8) Error!void = null,
        fsync: ?*const fn (*anyopaque, file: Node) Error!void = null,
        lsetstat: ?*const fn (*anyopaque, path: []const u8, attributes: Attributes) Error!void = null,
        statvfs: ?*const fn (*anyopaque, path: []const u8) Error!wire.StatVfs = null,
        fstatvfs: ?*const fn (*anyopaque, file: Node) Error!wire.StatVfs = null,
        /// The names of the numbers in `Attributes.owner`; null when there is
        /// none. One of the two is enough to have the extension.
        userName: ?*const fn (*anyopaque, uid: u32) Error!?[]const u8 = null,
        groupName: ?*const fn (*anyopaque, gid: u32) Error!?[]const u8 = null,
    };

    /// Whether the server can do `e` with this file system. `limits` it can
    /// always: they are its own.
    pub fn supports(fs: FileSystem, e: wire.Extension) bool {
        const v = fs.vtable;
        return switch (e) {
            .limits => true,
            .posix_rename => v.posixRename != null,
            .hardlink => v.hardlink != null,
            .fsync => v.fsync != null,
            .lsetstat => v.lsetstat != null,
            .statvfs => v.statvfs != null,
            .fstatvfs => v.fstatvfs != null,
            .users_groups_by_id => v.userName != null or v.groupName != null,
            .expand_path, .copy_data, .home_directory => false,
        };
    }
};
