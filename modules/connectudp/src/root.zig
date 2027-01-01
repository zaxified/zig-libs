// SPDX-License-Identifier: MIT

//! UDP through an HTTP server (CONNECT-UDP, RFC 9298): a client asks a proxy for a tunnel to a host and a port with
//! one request, and from then on what it sends in HTTP Datagrams leaves the proxy as UDP, and what comes back from
//! there comes back to it. Over HTTP/3 the datagrams are QUIC's (RFC 9297), so nothing is delivered twice or made
//! to wait in order; over HTTP/2 and HTTP/1.1, and where one side has no datagrams, they go in capsules on the
//! request's stream.
//!
//! - `Proxy`: the server's side. `Proxy.serve` is called from a handler of `http.Server` or `http3.Server`; after
//!   `Proxy.start` a tunnel over HTTP/2 holds neither the handler nor a thread.
//! - `connect`: the client's side, through an `http.Client`; it gives a `Tunnel`.
//! - `Template`, `Target`: the URI Template that names the proxy, and where a tunnel goes.
//! - `Policy`, `isPublic`: who a proxy lets its clients reach. The default is the public Internet only.
//! - `frame`: the Context ID in front of each payload.

const std = @import("std");

pub const meta = .{
    .doc = "CONNECT-UDP (RFC 9298): UDP tunnels through an HTTP/3, HTTP/2 or HTTP/1.1 server, proxy and client; URI templates, target policy against SSRF",
    .platform_note = "linux (the proxy's socket); templates, targets and frames are pure",
    .targets = .{.linux64},
    .platform = .linux,
    .role = .both,
    .concurrency = .threadsafe, // a `Proxy` serves from any handler thread; a `Tunnel` has one reader and one writer
    .model_after = "quic-go/masque-go (Go)",
    .deps = .{ "http", "http3", "quic", "netaddr" },
};

pub const target = @import("target.zig");
pub const frame = @import("frame.zig");
pub const policy = @import("policy.zig");
pub const proxy = @import("proxy.zig");
pub const client = @import("client.zig");
const socket = @import("socket.zig");

pub const Proxy = proxy.Proxy;
pub const isRequest = proxy.isRequest;
pub const connect = client.connect;
pub const Tunnel = client.Tunnel;
pub const ConnectOptions = client.ConnectOptions;
pub const Target = target.Target;
pub const Host = target.Host;
pub const Template = target.Template;
pub const default_path = target.default_path;
pub const Policy = policy.Policy;
pub const isPublic = policy.isPublic;

/// The upgrade token and the `:protocol` of an extended CONNECT (RFC 9298 section 8.1).
pub const token = proxy.token;

test {
    _ = target;
    _ = frame;
    _ = policy;
    _ = socket;
    _ = proxy;
    _ = client;
    _ = @import("tunnel_test.zig");
    _ = @import("fuzz_test.zig");
}
