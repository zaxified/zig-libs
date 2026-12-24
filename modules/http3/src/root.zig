// SPDX-License-Identifier: MIT

//! http3 — HTTP/3 (RFC 9114). `transport` is the contract between HTTP/3 and whatever carries a QUIC
//! connection, with the check that a type meets it; `Session(T)` is HTTP/3 over it, for a server or
//! a client, without I/O and without a clock of its own.

pub const transport = @import("transport.zig");
/// HTTP/3 over a transport: `Session(T)`, its events, limits and errors.
pub const session = @import("session.zig");
pub const Session = session.Session;
pub const Limits = session.Limits;
/// The server side of a connection: `ServerConnection(T)`, the handlers of `http` over HTTP/3.
pub const server = @import("server.zig");
pub const ServerConnection = server.ServerConnection;
pub const error_code = @import("error_code.zig");

pub const meta = .{
    .doc = "HTTP/3 (RFC 9114): a session for server or client over any QUIC transport that meets a compile-time contract; no I/O.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both,
    .concurrency = .single_owner,
    .model_after = "nghttp3 (behaviour), h3 (a transport behind an interface)",
    .deps = .{ "quic", "qpack", "http" },
};

test {
    _ = transport;
    _ = @import("transport_test.zig");
    _ = session;
    _ = error_code;
    _ = server;
    _ = @import("server_test.zig");
    _ = @import("server_state_test.zig");
    _ = @import("server_scenarios_test.zig");
    _ = @import("server_bounds_test.zig");
    _ = @import("server_fuzz_test.zig");
    _ = @import("server_stress_test.zig");
    _ = @import("server_bench_test.zig");
    _ = @import("frame.zig");
    _ = @import("settings.zig");
    _ = @import("priority.zig");
    _ = @import("message.zig");
    _ = @import("streams_transport.zig");
    _ = @import("socket_model.zig");
    _ = @import("socket_model_test.zig");
    _ = @import("toy_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("session_test.zig");
    _ = @import("session_bound_test.zig");
    _ = @import("session_edge_test.zig");
    _ = @import("session_state_test.zig");
    _ = @import("session_fuzz_test.zig");
    _ = @import("session_bench_test.zig");
    _ = @import("session_vectors_test.zig");
}
