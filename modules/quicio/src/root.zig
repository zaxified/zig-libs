// SPDX-License-Identifier: MIT

//! QUIC over UDP sockets: workers that share a port, each with its thread, its socket and its
//! `quic.Endpoint`, and an App of the caller that is asked when something happens. See README.md.

const group = @import("group.zig");
const worker = @import("worker.zig");

pub const Group = group.Group;
pub const Options = group.Options;
pub const StopOptions = group.StopOptions;
pub const Signers = group.Signers;
pub const InitError = group.InitError;
pub const InitSocketsError = group.InitSocketsError;
pub const NonQuic = worker.NonQuic;
pub const Move = worker.Move;
pub const Moved = worker.Moved;
pub const MoveError = worker.MoveError;
pub const StayError = worker.StayError;
/// The most that `Options.kept_sockets` may be.
pub const max_kept_sockets = worker.max_left;
pub const SendError = worker.SendError;
pub const RunError = worker.RunError;
pub const Decision = worker.Decision;
pub const Accept = worker.Accept;
pub const Turn = worker.Turn;
pub const Next = worker.Next;
pub const Wait = worker.Wait;
pub const Link = worker.Link;
pub const Stats = worker.Stats;
/// The memory of used address tokens in a file: `Options.endpoint.used_tokens` that outlives a restart.
pub const TokenFile = @import("token_file.zig").TokenFile;

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "QUIC over UDP sockets — runs `quic.Endpoint` on several threads that share a port: steering by connection ID, hand-over between workers, GSO, GRO and ECN, wake-ups from any thread, graceful stop",
    .platform_note = "Linux",
    .targets = .{.linux64},
    .platform = .linux,
    .role = .both,
    .concurrency = .threadsafe,
    .model_after = "quinn (Endpoint), quic-go (Transport)",
    .deps = .{ "quic", "udpio", "lockfree", "tlsclient", "tlsserver" },
};

test {
    _ = @import("signal.zig");
    _ = @import("handover.zig");
    _ = @import("signers.zig");
    _ = @import("token_file.zig");
    _ = group;
    _ = worker;
    _ = @import("arrive_test.zig");
    _ = @import("icmp_test.zig");
    _ = @import("echo_test.zig");
    _ = @import("group_test.zig");
    _ = @import("stop_test.zig");
    _ = @import("loop_test.zig");
    _ = @import("socket_test.zig");
    _ = @import("move_test.zig");
    _ = @import("two_sockets_test.zig");
    _ = @import("kept_sockets_test.zig");
    _ = @import("walk_test.zig");
    _ = @import("netns_test.zig");
    _ = @import("sweep_test.zig");
}
