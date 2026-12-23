// SPDX-License-Identifier: MIT

//! http3 — HTTP/3 (RFC 9114). So far one part of it: `transport`, the contract between HTTP/3 and
//! whatever carries a QUIC connection, with the check that a type meets it.

pub const transport = @import("transport.zig");

pub const meta = .{
    .doc = "HTTP/3 (RFC 9114), in development: the contract a QUIC transport has to meet, checked at compile time; no HTTP yet.",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .both,
    .concurrency = .single_owner,
    .model_after = "nghttp3 (behaviour), h3 (a transport behind an interface)",
    .deps = .{"quic"},
};

test {
    _ = transport;
    _ = @import("transport_test.zig");
    _ = @import("streams_transport.zig");
    _ = @import("socket_model.zig");
    _ = @import("socket_model_test.zig");
    _ = @import("toy_test.zig");
    _ = @import("fuzz_test.zig");
}
