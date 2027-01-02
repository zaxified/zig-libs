// SPDX-License-Identifier: MIT

//! http3 — HTTP/3 (RFC 9114). `Client` carries the requests of `http.Client`. `Server` listens at a UDP port and runs
//! the handlers of `http`. Below them, without sockets: `ServerConnection(T)`, the handlers of one connection; `Session(T)`, the protocol for a server or a
//! client, without I/O and without a clock of its own; `transport`, the contract between HTTP/3 and whatever
//! carries a QUIC connection, with the check that a type meets it.

pub const transport = @import("transport.zig");
/// HTTP/3 over a transport: `Session(T)`, its events, limits and errors.
pub const session = @import("session.zig");
pub const Session = session.Session;
pub const Limits = session.Limits;
/// The server side of a connection: `ServerConnection(T)`, the handlers of `http` over HTTP/3.
pub const server = @import("server.zig");
pub const ServerConnection = server.ServerConnection;
pub const connectionOf = server.connectionOf;
/// A server with sockets and threads: `Server` listens at a UDP port and runs the handlers of `http` over HTTP/3.
pub const serve = @import("serve.zig");
pub const Server = serve.Server;
pub const Admission = serve.Admission;
pub const AddressCheck = serve.AddressCheck;
pub const altSvc = serve.altSvc;
pub const alt_svc_len = serve.alt_svc_len;
/// A client behind `http.Client`: `Client.roundTripper`, over HTTP/3 where the server has it and over TCP where not.
pub const client = @import("client.zig");
pub const Client = client.Client;
pub const MoveError = client.MoveError;
pub const Moved = client.Moved;
pub const error_code = @import("error_code.zig");
/// HTTP datagrams (RFC 9297), and the capsules that carry the same over the stream of a request.
pub const datagram = @import("datagram.zig");
pub const Datagrams = datagram.Datagrams;
/// What `Server.connectionInfo` answers: the figures of one QUIC connection.
pub const ConnectionInfo = @import("quic").connection.Info;
pub const capsule = @import("capsule.zig");

pub const meta = .{
    .doc = "HTTP/3 (RFC 9114): a client behind http.Client with TCP as the way back, a server for the handlers of http, and a session for either side over any QUIC transport that meets a compile-time contract.",
    .platform_note = "any; Client, Server: Linux",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both,
    .concurrency = .single_owner,
    .model_after = "nghttp3 (behaviour), h3 (a transport behind an interface)",
    .deps = .{ "quic", "qpack", "http", "quicio", "workerpool", "tlsserver", "tlsresume", "tlsclient", "deadline", "netaddr", "netlink" },
};

test {
    _ = transport;
    _ = @import("transport_test.zig");
    _ = session;
    _ = error_code;
    _ = datagram;
    _ = capsule;
    _ = server;
    _ = @import("server_test.zig");
    _ = @import("server_state_test.zig");
    _ = @import("refusals_test.zig");
    _ = @import("server_info_test.zig");
    _ = @import("server_scenarios_test.zig");
    _ = @import("server_clients_test.zig");
    _ = @import("server_bounds_test.zig");
    _ = @import("server_ceiling_test.zig");
    _ = @import("server_clock_test.zig");
    _ = @import("server_declared_test.zig");
    _ = @import("server_fuzz_test.zig");
    _ = @import("server_stress_test.zig");
    _ = @import("server_bench_test.zig");
    _ = serve;
    _ = @import("host_share.zig");
    _ = @import("serve_hosts_test.zig");
    _ = @import("serve_test.zig");
    _ = @import("serve_life_test.zig");
    _ = @import("serve_end_test.zig");
    _ = @import("serve_memory_test.zig");
    _ = @import("serve_memory_crowd_test.zig");
    _ = @import("serve_uni_test.zig");
    _ = @import("serve_storm_test.zig");
    _ = @import("serve_signers_test.zig");
    _ = @import("serve_loop_test.zig");
    _ = @import("serve_loop_life_test.zig");
    _ = client;
    _ = @import("carrier.zig");
    _ = @import("client_exchange.zig");
    _ = @import("client_addresses.zig");
    _ = @import("client_history.zig");
    _ = @import("https_records.zig");
    _ = @import("client_ask.zig");
    _ = @import("client_test.zig");
    _ = @import("client_life_test.zig");
    _ = @import("client_find_test.zig");
    _ = @import("client_datagram_test.zig");
    _ = @import("datagram_bounds_test.zig");
    _ = @import("client_dns_test.zig");
    _ = @import("client_race_test.zig");
    _ = @import("client_pool_test.zig");
    _ = @import("client_trailer_test.zig");
    _ = @import("client_uni_test.zig");
    _ = @import("client_info_test.zig");
    _ = @import("alt_svc.zig");
    _ = @import("frame.zig");
    _ = @import("blocks.zig");
    _ = @import("settings.zig");
    _ = @import("priority.zig");
    _ = @import("message.zig");
    _ = @import("message_model_test.zig");
    _ = @import("message_mux_test.zig");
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
