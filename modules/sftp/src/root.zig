// SPDX-License-Identifier: MIT

//! SFTP version 3 (draft-ietf-secsh-filexfer-02) for clients, with OpenSSH's
//! extensions, over any byte stream.
//!
//! Three layers, each usable without the one above: `wire`, the packets both
//! ways; `Session`, requests and their answers without I/O, with `Download`
//! and `Upload` for whole files; `Client`, blocking calls over a
//! `std.Io.Reader` and a `std.Io.Writer`. `ChannelStream` makes the two of an
//! SSH channel. See ../README.md.

pub const wire = @import("wire.zig");
pub const session = @import("session.zig");
pub const transfer = @import("transfer.zig");
pub const client = @import("client.zig");
pub const refusal = @import("refusal.zig");
pub const channel = @import("channel.zig");

pub const Client = client.Client;
pub const File = client.File;
pub const Dir = client.Dir;
pub const Progress = client.Progress;
pub const TransferOptions = client.TransferOptions;
pub const Refusal = refusal.Refusal;
pub const RemoteError = refusal.RemoteError;

pub const Session = session.Session;
pub const RequestId = session.RequestId;
pub const Download = transfer.Download;
pub const Upload = transfer.Upload;
pub const ChannelStream = channel.ChannelStream;

pub const Attributes = wire.Attributes;
pub const Entry = wire.Entry;
pub const Extension = wire.Extension;
pub const Handle = wire.Handle;
pub const Limits = wire.Limits;
pub const OpenFlags = wire.OpenFlags;
pub const Request = wire.Request;
pub const Response = wire.Response;
pub const StatVfs = wire.StatVfs;
pub const StatusCode = wire.StatusCode;
pub const isPlainName = wire.isPlainName;

pub const meta = .{
    .doc = "SFTP version 3 client over any byte stream, with OpenSSH's extensions: files, directories, pipelined download and upload with resume; codec both ways and a session without I/O",
    .platform_note = "any",
    .targets = .{ .linux64, .linux32, .windows, .wasm32 },
    .platform = .any,
    .role = .client,
    .concurrency = .single_owner,
    .model_after = "github.com/pkg/sftp",
    .deps = .{},
};

test {
    _ = wire;
    _ = session;
    _ = transfer;
    _ = client;
    _ = refusal;
    _ = channel;
    _ = @import("test_server.zig");
    _ = @import("client_test.zig");
    _ = @import("replay_test.zig");
    _ = @import("fuzz_test.zig");
}
