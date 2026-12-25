// SPDX-License-Identifier: MIT

//! SFTP version 3 (draft-ietf-secsh-filexfer-02), client and server, with
//! OpenSSH's extensions, over any byte stream.
//!
//! The client in three layers, each usable without the one above: `wire`, the
//! packets both ways; `Session`, requests and their answers without I/O, with
//! `Download` and `Upload` for whole files; `Client`, blocking calls over a
//! `std.Io.Reader` and a `std.Io.Writer`. The server: `Server` over a
//! `FileSystem` of the caller's, or over `DirectoryFs`, one confined
//! directory. `ChannelStream` makes reader and writer of an SSH channel.
//! For several tasks: `Connection`, `Server.serveParallel`, and
//! `SharedChannelStream` for the channel below them. See ../README.md.

pub const wire = @import("wire.zig");
pub const session = @import("session.zig");
pub const transfer = @import("transfer.zig");
pub const client = @import("client.zig");
pub const connection = @import("connection.zig");
pub const stream = @import("stream.zig");
pub const refusal = @import("refusal.zig");
pub const channel = @import("channel.zig");
const shared_channel = @import("shared_channel.zig");
pub const server = @import("server.zig");
pub const directory_fs = @import("directory_fs.zig");
const parallel = @import("parallel.zig");

pub const Client = client.Client;
pub const Connection = connection.Connection;
pub const File = client.File;
pub const Dir = client.Dir;
pub const Progress = client.Progress;
pub const TransferOptions = client.TransferOptions;
pub const TreeOptions = client.TreeOptions;
pub const Walker = client.Walker;
pub const FileReader = stream.FileReader;
pub const FileWriter = stream.FileWriter;
pub const StreamOptions = stream.Options;
pub const Refusal = refusal.Refusal;
pub const RemoteError = refusal.RemoteError;

pub const Session = session.Session;
pub const RequestId = session.RequestId;
pub const Download = transfer.Download;
pub const Upload = transfer.Upload;
pub const ChannelStream = channel.ChannelStream;
pub const SharedChannelStream = shared_channel.SharedChannelStream;

pub const Server = server.Server;
pub const ParallelOptions = parallel.Options;
pub const FileSystem = @import("file_system.zig").FileSystem;
pub const DirectoryFs = directory_fs.DirectoryFs;

pub const Attributes = wire.Attributes;
pub const Entry = wire.Entry;
pub const Extension = wire.Extension;
pub const Handle = wire.Handle;
pub const Limits = wire.Limits;
pub const NameList = wire.NameList;
pub const OpenFlags = wire.OpenFlags;
pub const Request = wire.Request;
pub const Response = wire.Response;
pub const StatVfs = wire.StatVfs;
pub const StatusCode = wire.StatusCode;
pub const isPlainName = wire.isPlainName;

pub const meta = .{
    .doc = "SFTP version 3 over any byte stream, with OpenSSH's extensions: a client with pipelined, resumable transfers, a server over the caller's file system or one confined directory; codec and sessions without I/O",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .both,
    .concurrency = .single_owner,
    .model_after = "github.com/pkg/sftp",
    .deps = .{},
};

test {
    _ = wire;
    _ = session;
    _ = transfer;
    _ = client;
    _ = connection;
    _ = @import("connection_test.zig");
    _ = stream;
    _ = refusal;
    _ = channel;
    _ = shared_channel;
    _ = @import("shared_channel_test.zig");
    _ = server;
    _ = directory_fs;
    _ = parallel;
    _ = @import("framer.zig");
    _ = @import("file_system.zig");
    _ = @import("server_test.zig");
    _ = @import("parallel_test.zig");
    _ = @import("test_server.zig");
    _ = @import("tree_test.zig");
    _ = @import("client_test.zig");
    _ = @import("stream_test.zig");
    _ = @import("replay_test.zig");
    _ = @import("fuzz_test.zig");
}
