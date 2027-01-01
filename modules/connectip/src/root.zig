// SPDX-License-Identifier: MIT

//! IP through an HTTP server (CONNECT-IP, RFC 9484): a client asks a proxy for a tunnel with one request, the proxy
//! gives it an address and says where it routes to, and from then on whole IP packets go both ways in HTTP
//! Datagrams: a VPN whose outside is HTTPS. Over HTTP/3 the datagrams are QUIC's (RFC 9297), so no packet waits for
//! another; over HTTP/2 and HTTP/1.1, and where one side has no datagrams, they go in capsules on the request's
//! stream.
//!
//! - `Proxy`: the server's side. `Proxy.serve` is called from a handler of `http.Server` or `http3.Server`; one
//!   device (`Proxy.start`) is where the packets of all its tunnels go to and come from. A tunnel over HTTP/2 holds
//!   neither the handler nor a thread.
//! - `connect`: the client's side, through an `http.Client`; it gives a `Tunnel` that sends and receives packets.
//! - `Link`: a `Tunnel` on a device, both ways, until it ends.
//! - `Tun`, `Routing`: a TUN interface of Linux as the device, and the addresses and routes of a tunnel on it.
//! - `Device`: what the two ends need of a device, a descriptor that gives and takes whole packets.
//! - `Template`, `Scope`: the URI Template that names the proxy, and what a request limits its tunnel to.
//! - `capsule`: ADDRESS_ASSIGN, ADDRESS_REQUEST and ROUTE_ADVERTISEMENT. `packet`: the IP header, as far as a
//!   tunnel reads it.

const std = @import("std");

pub const meta = .{
    .doc = "CONNECT-IP (RFC 9484): IP tunnels (a VPN) through an HTTP/3, HTTP/2 or HTTP/1.1 server, proxy and client; address assignment, routes, source validation, TUN device with netlink setup",
    .platform_note = "linux (TUN, netlink, the descriptors of a device); capsules, templates and packet reading are pure",
    .targets = .{.linux64},
    .platform = .linux,
    .role = .both,
    .concurrency = .threadsafe, // a `Proxy` serves from any handler thread; a `Tunnel` has one reader and one writer
    .model_after = "quic-go/connect-ip-go (Go)",
    .deps = .{ "http", "http3", "quic", "netaddr", "netlink" },
};

pub const capsule = @import("capsule.zig");
pub const packet = @import("packet.zig");
pub const scope = @import("scope.zig");
pub const device = @import("device.zig");
pub const tun = @import("tun.zig");
pub const proxy = @import("proxy.zig");
pub const client = @import("client.zig");
pub const link = @import("link.zig");

pub const Proxy = proxy.Proxy;
pub const isRequest = proxy.isRequest;
pub const connect = client.connect;
pub const Tunnel = client.Tunnel;
pub const ConnectOptions = client.ConnectOptions;
pub const Link = link.Link;
pub const Device = device.Device;
pub const Tun = tun.Tun;
pub const Routing = tun.Routing;
pub const Template = scope.Template;
pub const Scope = scope.Scope;
pub const Target = scope.Target;
pub const default_path = scope.default_path;
pub const Address = capsule.Address;
pub const Route = capsule.Route;

/// The upgrade token and the `:protocol` of an extended CONNECT (RFC 9484 section 12.1).
pub const token = proxy.token;

test {
    _ = capsule;
    _ = packet;
    _ = scope;
    _ = device;
    _ = tun;
    _ = proxy;
    _ = client;
    _ = link;
    _ = @import("packets_test.zig");
    _ = @import("tunnel_test.zig");
    _ = @import("fuzz_test.zig");
}
