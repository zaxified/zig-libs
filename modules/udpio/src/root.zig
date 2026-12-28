// SPDX-License-Identifier: MIT

//! udpio — the UDP socket a datagram protocol needs and `std.Io` does not offer:
//! `SO_REUSEPORT` before `bind`, the local address of every datagram, ECN, GSO
//! and GRO, batched receive, and steering of a reuseport group by a payload
//! octet. Linux.

const std = @import("std");
const control = @import("control.zig");
const socket = @import("socket.zig");
const steer = @import("steer.zig");

pub const meta = .{
    .doc = "batched UDP socket: reuseport, local address, ECN, GSO/GRO, connection-id steering",
    .platform_note = "linux; control-message codec is pure",
    .targets = .{.linux64},
    .platform = .linux,
    .role = .util,
    .concurrency = .single_owner,
    .model_after = "quinn-udp (Rust)",
    .deps = .{},
};

pub const Socket = socket.Socket;
pub const Options = socket.Options;
pub const WrapOptions = socket.WrapOptions;
pub const DontFragment = socket.DontFragment;
pub const Batch = socket.Batch;
pub const Datagram = socket.Datagram;
pub const Segments = socket.Segments;
pub const BindError = socket.BindError;
pub const AdoptError = socket.AdoptError;
pub const SendError = socket.SendError;
pub const TrySendError = socket.TrySendError;
pub const ReceiveError = socket.ReceiveError;
pub const TryReceiveError = socket.TryReceiveError;
pub const SteerError = socket.SteerError;
pub const TakeErrorsError = socket.TakeErrorsError;
pub const Sent = socket.Sent;
pub const batch_max = socket.batch_max;
pub const segments_max = socket.segments_max;
pub const payload_max = socket.payload_max;

pub const Outgoing = control.Outgoing;
pub const Dscp = control.Dscp;
pub const Meta = control.Meta;
pub const SockAddr = control.SockAddr;
pub const Ecn = control.Ecn;
pub const EncodeError = control.EncodeError;
pub const ReceiveControl = control.ReceiveControl;
pub const SendControl = control.SendControl;
pub const receive_control_len = control.receive_control_len;
pub const send_control_len = control.send_control_len;
pub const encodeControl = control.encodeControl;
pub const decodeControl = control.decodeControl;
pub const decodeError = control.decodeError;
pub const QueuedError = control.QueuedError;
pub const ErrorOrigin = control.ErrorOrigin;
pub const Queued = control.Queued;
pub const TxRequest = control.TxRequest;
pub const TxTimestamp = control.TxTimestamp;
pub const decodeQueued = control.decodeQueued;

pub const Steering = steer.Steering;
pub const Instruction = steer.Instruction;
pub const steeringProgram = steer.program;

test {
    _ = control;
    _ = socket;
    _ = steer;
    _ = @import("fuzz_test.zig");
}
