// SPDX-License-Identifier: MIT

//! `dns.Resolver` with `transport = .quic` against a DNS over QUIC server of another implementation: quic-go
//! (`tools/doq_peer`), which checks what RFC 9250 asks of a client and closes the connection otherwise. Reached as
//! `zig build interop-dns -- --doq-server PORT CERT.pem`; the plain `interop-dns` run never gets here, so it
//! still needs no peer.
//!
//!     (cd modules/dns/tools/doq_peer && GOFLAGS=-mod=mod go build -o "$OLDPWD/.zig-cache/interop-dns/doq_peer" .)
//!     .zig-cache/interop-dns/doq_peer -cert-out .zig-cache/interop-dns/doq.pem     # prints "port N", ends with its input
//!     zig build interop-dns -- --doq-server N .zig-cache/interop-dns/doq.pem
//!
//! The certificate is the peer's own, made at its start: it is read here and given as the one trust anchor
//! (`Options.tls_anchors`, with `tls_system_roots` off), so the chain and the name `localhost` are verified as
//! they are against a public server.

const std = @import("std");
const dns = @import("dns");
const netaddr = @import("netaddr");

const loopback: netaddr.Ip = .{ .v4 = .{ 127, 0, 0, 1 } };

const Ctx = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    port: u16,
    /// The peer's certificate, DER: the one trust anchor.
    anchors: [1][]const u8,
    bad: usize = 0,

    fn resolver(c: *Ctx, name: []const u8, reuse: bool) dns.Resolver {
        return dns.Resolver.init(c.io, c.gpa, .{
            .servers = &.{loopback},
            // Nothing listens there: a query that left as plain DNS would not come back.
            .port = 9,
            .doq_port = c.port,
            .transport = .quic,
            .tls_server_name = name,
            .tls_anchors = &c.anchors,
            .tls_system_roots = false,
            .dot_reuse = reuse,
            .timeout_ms = 3000,
            .attempts = 1,
            .use_hosts = false,
            .use_search = false,
        });
    }

    fn check(c: *Ctx, ok: bool, what: []const u8) void {
        std.debug.print("{s}: {s}\n", .{ if (ok) "ok" else "FAIL", what });
        if (!ok) c.bad += 1;
    }

    /// The address of the one A record at `name`, as a number; null with the reason printed.
    fn address(_: *Ctx, r: *dns.Resolver, name: []const u8) ?u32 {
        var msg = r.query(name, .a) catch |err| {
            std.debug.print("  {s}: {t}\n", .{ name, err });
            return null;
        };
        defer msg.deinit();
        if (msg.answers.len != 1) return null;
        const ip = dns.recordIp(msg.answers[0]) orelse return null;
        return switch (ip) {
            .v4 => |b| std.mem.readInt(u32, &b, .big),
            .v6 => null,
        };
    }
};

fn pemToDer(gpa: std.mem.Allocator, pem: []const u8) ![]u8 {
    const begin = "-----BEGIN CERTIFICATE-----";
    const from = (std.mem.find(u8, pem, begin) orelse return error.NoCertificate) + begin.len;
    const to = std.mem.findPos(u8, pem, from, "-----END") orelse return error.NoCertificate;
    var text: std.ArrayList(u8) = .empty;
    defer text.deinit(gpa);
    for (pem[from..to]) |ch| if (!std.ascii.isWhitespace(ch)) try text.append(gpa, ch);
    const decoder = std.base64.standard.Decoder;
    const out = try gpa.alloc(u8, try decoder.calcSizeForSlice(text.items));
    errdefer gpa.free(out);
    try decoder.decode(out, text.items);
    return out;
}

pub fn run(io: std.Io, gpa: std.mem.Allocator, port: u16, cert_path: []const u8) !u8 {
    const pem = std.Io.Dir.cwd().readFileAlloc(io, cert_path, gpa, .limited(1 << 16)) catch |err| {
        std.debug.print("cannot read {s}: {t}\n", .{ cert_path, err });
        return 2;
    };
    defer gpa.free(pem);
    const cert = try pemToDer(gpa, pem);
    defer gpa.free(cert);
    var c: Ctx = .{ .io = io, .gpa = gpa, .port = port, .anchors = .{cert} };
    const example: u32 = 0xc0000201; // 192.0.2.1

    {
        var r = c.resolver("localhost", false);
        defer r.deinit();
        const before = c.address(&r, "conns.example");
        c.check(c.address(&r, "example.com") == example, "an A query is answered through a verified connection");
        const after = c.address(&r, "conns.example");
        // This query's connection and the one before it.
        c.check(before != null and after != null and after.? == before.? + 2, "without dot_reuse every query has a connection of its own");

        var txt = r.query("big.example", .txt) catch |err| blk: {
            std.debug.print("  big.example: {t}\n", .{err});
            break :blk null;
        };
        defer if (txt) |*m| m.deinit();
        c.check(txt != null and txt.?.answers.len == 20, "a reply of several packets (20 TXT records, 5 kB) is taken whole");

        var found = r.lookupIp("example.com") catch |err| blk: {
            std.debug.print("  lookupIp: {t}\n", .{err});
            break :blk null;
        };
        defer if (found) |*l| l.deinit();
        c.check(found != null and found.?.items.len == 1, "lookupIp asks both families at once and has the one address");
    }
    {
        var r = c.resolver("localhost", true);
        defer r.deinit();
        const first = c.address(&r, "conns.example");
        _ = c.address(&r, "example.com");
        _ = c.address(&r, "example.org");
        const last = c.address(&r, "conns.example");
        c.check(first != null and last != null and first.? == last.?, "dot_reuse: four queries, each on a stream of its own, over one connection");

        r.options.edns_udp_size = 1232;
        r.options.edns_padding_block = 128;
        c.check(c.address(&r, "example.com") == example, "a padded query with an OPT record is answered");
    }
    {
        // What the peer says of the connection a query came over: 1 made with a ticket, 2 its 0-RTT data taken,
        // 4 this query read before the handshake was complete.
        var r = c.resolver("localhost", false);
        defer r.deinit();
        r.options.doq_resumption = true;
        const full = c.address(&r, "session.example");
        const resumed = c.address(&r, "session.example");
        c.check(full == 0 and resumed == 1, "doq_resumption: a full handshake, then a connection made with its ticket");
        r.options.doq_early_data = true;
        const early = c.address(&r, "session.example");
        c.check(early == 7, "doq_early_data: the query of a resumed connection is read from 0-RTT data");
        // The peer's next ticket comes behind the reply to an early query, and the connection was closed with
        // the reply: whether one is left is the peer's timing. A query that waits for its handshake leaves one.
        r.options.doq_early_data = false;
        const refill = c.address(&r, "session.example");
        c.check(refill == 0 or refill == 1, "a query after an early one is answered, with a ticket or without");
        r.options.doq_early_data = true;
        // An UPDATE does not go early, whatever the options say (RFC 9250 section 4.5); the peer takes one
        // question under any opcode.
        var packet: [64]u8 = undefined;
        const q = try dns.message.encodeQuery(&packet, "session.example", .a, .{ .id = 9 });
        packet[2] |= 5 << 3;
        const raw: ?[]u8 = r.exchange(loopback, q) catch |err| blk: {
            std.debug.print("  an UPDATE: {t}\n", .{err});
            break :blk null;
        };
        defer if (raw) |x| gpa.free(x);
        c.check(raw != null and raw.?.len >= 4 and std.mem.readInt(u32, raw.?[raw.?.len - 4 ..][0..4], .big) == 1, "a message that is no QUERY waits for the handshake of its resumed connection");
    }
    {
        var r = c.resolver("other.example", false);
        defer r.deinit();
        const got = r.query("example.com", .a);
        if (got) |m| {
            var msg = m;
            msg.deinit();
        } else |_| {}
        c.check(got == error.TlsFailed, "a certificate for another name is TlsFailed");
    }
    {
        // A message the peer does not take (two questions): it closes the connection with DOQ_PROTOCOL_ERROR.
        var r = c.resolver("localhost", false);
        defer r.deinit();
        var packet: [64]u8 = undefined;
        const q = try dns.message.encodeQuery(&packet, "example.com", .a, .{ .id = 7 });
        packet[5] = 2;
        const got = r.exchange(loopback, q);
        if (got) |raw| gpa.free(raw) else |_| {}
        c.check(got == error.NetworkFailed, "a connection the server closes with an error is NetworkFailed");
    }

    if (c.bad != 0) {
        std.debug.print("{d} check(s) failed\n", .{c.bad});
        return 1;
    }
    std.debug.print("DoQ against quic-go: all checks passed\n", .{});
    return 0;
}
