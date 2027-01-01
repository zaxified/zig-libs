// SPDX-License-Identifier: MIT

//! The client's side of CONNECT-IP (RFC 9484): one request through an `http.Client` to the proxy that a URI
//! Template names, and the tunnel it opens. Over HTTP/3 with datagrams on both sides an IP packet is one QUIC
//! datagram; otherwise it is a DATAGRAM capsule on the request's stream (RFC 9297 section 3.5), which arrives, and
//! in order.
//!
//! The stream is where the proxy says what the tunnel is: which addresses the client has (ADDRESS_ASSIGN) and where
//! it may send to (ROUTE_ADVERTISEMENT). `Tunnel.next` reads it. In a tunnel of capsules the packets come there
//! too; in one of QUIC datagrams they come beside it, from `Tunnel.receive`, and one task reads each.

const std = @import("std");
const http = @import("http");
const http3 = @import("http3");
const netaddr = @import("netaddr");
const quic = @import("quic");
const capsule = @import("capsule.zig");
const packet = @import("packet.zig");
const scope = @import("scope.zig");
const stream = http3.capsule;

const token = "connect-ip";

/// More fields than this in `ConnectOptions.headers` are `error.InvalidHeader`.
pub const max_headers = 16;

/// What a Context ID takes at the most in front of a packet that was received: give a buffer that much more
/// than the longest packet.
pub const max_prefix_len = 8;

pub const ConnectOptions = struct {
    /// More fields of the request, for instance `Authorization`.
    headers: []const http.Header = &.{},
    /// The HTTP/3 client whose round tripper `client` has: needed whenever the answer comes over HTTP/3
    /// (`error.Http3ClientNeeded` without it). With `datagrams` in its options the tunnel uses QUIC datagrams
    /// when the proxy takes them, and capsules on the stream otherwise. Null: a client that speaks HTTP/1.1 or
    /// HTTP/2, where capsules are the only way.
    http3: ?*const http3.Client = null,
    /// True lets the template be of the scheme "http": the request, its `Authorization` and every packet then
    /// go in the clear. RFC 9484 section 4 wants TLS or QUIC under a tunnel, or what protects as well: for a
    /// path that is protected otherwise, and for tests.
    cleartext: bool = false,
    /// `http.Client.RequestOptions.redirect_filter`: asked before the proxy is dialed.
    destination_filter: ?http.Client.RedirectFilter = null,
    /// Where to put the status of the answer, also of a refusal (`error.UnexpectedStatus`).
    status: ?*u16 = null,
};

pub const ConnectError = http.Client.Error || error{
    /// The template has no origin (`Template.parsePath`): there is nobody to ask.
    InvalidTemplate,
    /// The template is of the scheme "http", and `ConnectOptions.cleartext` does not allow it. Nothing was sent.
    NotEncrypted,
    /// The answer came over HTTP/3 and `ConnectOptions.http3` is null. Whether the two sides agreed on QUIC
    /// datagrams cannot be known without it, and a proxy that sends them would be heard by nobody. The tunnel
    /// that was opened is reset.
    Http3ClientNeeded,
    /// The proxy did not accept: any answer but a 101 or a 2xx that opens the tunnel. A redirect is not followed.
    /// An answer with such a status that is no tunnel by the rules is `error.MalformedResponse`: a 101 that
    /// does not switch to "connect-ip" (RFC 9484 section 4.3), or one that says it has content (RFC 9297
    /// section 3.2).
    UnexpectedStatus,
};

pub const SendError = error{
    /// Longer than an IP packet can be, or than `maxPacket` in a tunnel of QUIC datagrams.
    TooLarge,
    /// QUIC datagrams only: the queue of this tunnel is full. Drop it, as a network would, or try later.
    QueueFull,
    /// The tunnel is over.
    Closed,
    WriteFailed,
    OutOfMemory,
};

pub const SayError = error{
    /// A prefix with bits behind it or longer than its family, no entry where one is needed, or more of them than
    /// `capsule.max_addresses`.
    Invalid,
    /// The tunnel is over.
    WriteFailed,
};

pub const ReceiveError = error{
    /// The packet is longer than the buffer has room for. It is gone; the next call gives the next one.
    BufferTooSmall,
    /// The tunnel is over, and not by its end.
    Closed,
    Canceled,
    ReadFailed,
    /// The stream ended inside a capsule, or the proxy sent a capsule that breaks a rule of RFC 9484 section 4.7:
    /// `deinit`.
    Malformed,
    /// The proxy sent more addresses or routes than `capsule.max_assigned` and `capsule.max_routes`: what the
    /// tunnel is cannot be known any more. `deinit`.
    TooMany,
};

/// What the proxy's side of the stream gives (`Tunnel.next`).
pub const Event = union(enum) {
    /// An IP packet, in the buffer that was given. In a tunnel of QUIC datagrams one comes here only when the
    /// proxy put it on the stream, which ours does while it does not know yet that the client takes datagrams.
    packet: []u8,
    /// The addresses the client may send from are others now: `Tunnel.assigned`.
    assigned,
    /// Where the client may send to is other now: `Tunnel.routes`.
    routes,
    /// The proxy asks for addresses: `Tunnel.requested`. `Tunnel.assign` answers.
    requested,
};

/// A tunnel that `connect` opened. One task may send while another reads the stream, and in a tunnel of QUIC
/// datagrams a third may receive. What writes to the stream is one at a time, and the caller sees to it: `request`
/// and `assign` always, `send` in a tunnel of capsules (a `Link` holds a lock for the three). `deinit` it.
pub const Tunnel = struct {
    res: http.Client.Response,
    up: http.Client.Upgraded,
    /// The QUIC datagrams of the request, when both sides have them: `receiveBy` and `listen` of the handle are
    /// there for a wait with a time and for no wait at all, with `unwrap` for what they give. Null: the tunnel
    /// goes in capsules.
    datagrams: ?http3.Datagrams,
    assigned_buf: [capsule.max_assigned]capsule.Address = undefined,
    n_assigned: usize = 0,
    routes_buf: [capsule.max_routes]capsule.Route = undefined,
    n_routes: usize = 0,
    requested_buf: [capsule.max_addresses]capsule.Address = undefined,
    n_requested: usize = 0,
    /// The Request ID of the next entry of `request`: never 0, never twice (RFC 9484 section 4.7.2).
    next_request: u62 = 1,

    /// The addresses and prefixes the proxy assigned, as its last ADDRESS_ASSIGN has them; a refusal of a request
    /// is among them once, with its Request ID (`capsule.Address.isRefusal`). Valid until the next `next` or
    /// `receive` of a tunnel of capsules. For the task that reads the stream.
    pub fn assigned(t: *const Tunnel) []const capsule.Address {
        return t.assigned_buf[0..t.n_assigned];
    }

    /// Where the proxy routes to, as its last ROUTE_ADVERTISEMENT has it. As `assigned`.
    pub fn routes(t: *const Tunnel) []const capsule.Route {
        return t.routes_buf[0..t.n_routes];
    }

    /// What the proxy's last ADDRESS_REQUEST asked for. As `assigned`.
    pub fn requested(t: *const Tunnel) []const capsule.Address {
        return t.requested_buf[0..t.n_requested];
    }

    /// The longest packet `send` takes now. With QUIC datagrams it follows the path, and is a hint; IPv6 needs
    /// 1280 of it (RFC 9484 section 7.2).
    pub fn maxPacket(t: *const Tunnel) usize {
        const d = t.datagrams orelse return packet.max_len;
        return @min((d.maxSize() orelse 0) -| 1, packet.max_len);
    }

    /// One IP packet to the proxy, whole: from its version to the last octet of its payload. As a QUIC datagram
    /// it is copied, goes out when the connection has room, and may be lost; as a capsule it is written to the
    /// stream and flushed, and waits while the proxy takes no more. The proxy forwards it when its source is an
    /// address of `assigned` and its destination lies in `routes`.
    pub fn send(t: *Tunnel, ip: []const u8) SendError!void {
        if (ip.len > packet.max_len) return error.TooLarge;
        if (t.datagrams) |d| {
            // What a path usually carries goes through a buffer on the stack of whoever sends; the rare longer
            // one through a function of its own, so that its buffer of 64 KiB is nobody else's.
            if (ip.len > usual_packet) return sendLong(d, ip);
            var buf: [1 + usual_packet]u8 = undefined;
            return sendDatagram(d, wrap(&buf, ip));
        }
        const w = t.up.writer();
        var header: [stream.max_header_len]u8 = undefined;
        try w.writeAll(stream.writeHeader(&header, stream.datagram, @intCast(1 + ip.len)));
        try w.writeByte(0); // Context ID 0
        try w.writeAll(ip);
        t.up.flush() catch return error.WriteFailed;
    }

    const usual_packet = 1500;

    noinline fn sendLong(d: http3.Datagrams, ip: []const u8) SendError!void {
        var buf: [1 + packet.max_len]u8 = undefined;
        return sendDatagram(d, wrap(&buf, ip));
    }

    fn wrap(buf: []u8, ip: []const u8) []const u8 {
        buf[0] = 0; // Context ID 0
        @memcpy(buf[1..][0..ip.len], ip);
        return buf[0 .. 1 + ip.len];
    }

    fn sendDatagram(d: http3.Datagrams, datagram: []const u8) SendError!void {
        return d.send(datagram) catch |err| switch (err) {
            // The proxy's SETTINGS were there before the request could be sent.
            error.Unsupported, error.Closed => error.Closed,
            error.TooLarge => error.TooLarge,
            error.QueueFull => error.QueueFull,
            error.OutOfMemory => error.OutOfMemory,
        };
    }

    /// The next IP packet from the proxy, in `buf`; waits for one. Null: the proxy ended the tunnel. Give `buf`
    /// `max_prefix_len` octets more than the longest packet.
    ///
    /// In a tunnel of QUIC datagrams this reads the datagrams, and `next` on another task reads the stream. In
    /// a tunnel of capsules it reads the stream itself and keeps what the proxy says there about addresses and
    /// routes without telling: use `next` in its place to be told.
    pub fn receive(t: *Tunnel, buf: []u8) ReceiveError!?[]u8 {
        while (true) {
            if (t.datagrams) |d| {
                const datagram = (d.receive(buf) catch |err| return switch (err) {
                    error.BufferTooSmall => error.BufferTooSmall,
                    error.Closed => error.Closed,
                    error.Canceled => error.Canceled,
                }) orelse return null;
                return unwrapOwn(datagram) orelse continue;
            }
            switch ((try t.next(buf)) orelse return null) {
                .packet => |ip| return ip,
                .assigned, .routes, .requested => {},
            }
        }
    }

    /// The next thing on the proxy's side of the stream; waits for it. Null: the proxy ended the tunnel.
    /// Capsules of other types are skipped (RFC 9297 section 3.2). `buf` is for a packet, as in `receive`.
    pub fn next(t: *Tunnel, buf: []u8) ReceiveError!?Event {
        const r = t.up.reader();
        var value: [capsule.max_value_len]u8 = undefined;
        while (true) {
            const h = (stream.next(r) catch |err| return failure(err)) orelse return null;
            switch (h.type) {
                stream.datagram => {
                    if (h.len > buf.len) {
                        stream.skip(r, h.len) catch |err| return failure(err);
                        return error.BufferTooSmall;
                    }
                    const datagram = buf[0..@intCast(h.len)];
                    try readValue(r, datagram);
                    // RFC 9484 section 6: of a Context ID that nobody registered, dropped.
                    return .{ .packet = unwrapOwn(datagram) orelse continue };
                },
                capsule.address_assign, capsule.address_request, capsule.route_advertisement => {
                    // Longer than the longest that holds what is kept: it holds more.
                    if (h.len > value.len) return error.TooMany;
                    const bytes = value[0..@intCast(h.len)];
                    try readValue(r, bytes);
                    switch (h.type) {
                        capsule.address_assign => {
                            t.n_assigned = (try capsule.readAddresses(bytes, &t.assigned_buf)).len;
                            return .assigned;
                        },
                        capsule.address_request => {
                            t.n_requested = (try capsule.readRequest(bytes, &t.requested_buf)).len;
                            return .requested;
                        },
                        else => {
                            t.n_routes = (try capsule.readRoutes(bytes, &t.routes_buf)).len;
                            return .routes;
                        },
                    }
                },
                else => stream.skip(r, h.len) catch |err| return failure(err),
            }
        }
    }

    fn readValue(r: *std.Io.Reader, value: []u8) ReceiveError!void {
        r.readSliceAll(value) catch |err| return switch (err) {
            error.EndOfStream => error.Malformed,
            error.ReadFailed => error.ReadFailed,
        };
    }

    fn failure(err: stream.Error) ReceiveError {
        return switch (err) {
            error.Truncated => error.Malformed,
            error.ReadFailed => error.ReadFailed,
        };
    }

    /// Asks the proxy for addresses (ADDRESS_REQUEST): each entry a prefix that is wanted, or the unspecified
    /// address of a family for any of the length given ("0.0.0.0/32": any one IPv4 address). The answer is an
    /// ADDRESS_ASSIGN (`Event.assigned`), in which each entry is found by its Request ID: the IDs of this call
    /// are returned, the first of them, and count up from there. A proxy that assigns by itself needs no request.
    pub fn request(t: *Tunnel, wanted: []const netaddr.Prefix) SayError!u62 {
        if (wanted.len == 0 or wanted.len > capsule.max_addresses) return error.Invalid;
        var list: [capsule.max_addresses]capsule.Address = undefined;
        const first = t.next_request;
        for (wanted, 0..) |prefix, i| list[i] = .{ .request_id = first + @as(u62, @intCast(i)), .prefix = prefix };
        try t.sayAddresses(capsule.address_request, list[0..wanted.len]);
        t.next_request += @intCast(wanted.len);
        return first;
    }

    /// Tells the proxy which addresses it may send from (ADDRESS_ASSIGN): the whole list, which replaces the one
    /// before. The answer to `Event.requested`, with a `capsule.Address.refusal` for what is not granted; and
    /// what a client that has a network behind it says unasked.
    pub fn assign(t: *Tunnel, list: []const capsule.Address) SayError!void {
        if (list.len > capsule.max_addresses) return error.Invalid;
        return t.sayAddresses(capsule.address_assign, list);
    }

    fn sayAddresses(t: *Tunnel, kind: u62, list: []const capsule.Address) SayError!void {
        var value: [capsule.max_addresses * 26]u8 = undefined;
        const bytes = capsule.writeAddresses(&value, list) catch |err| switch (err) {
            error.Invalid => return error.Invalid,
            error.NoSpaceLeft => unreachable, // the longest entries of the most there may be
        };
        try capsule.write(t.up.writer(), kind, bytes);
        t.up.flush() catch return error.WriteFailed;
    }

    /// Ends in good order: tells the proxy that nothing more comes and waits for its end, `timeout_ms` at the
    /// longest (`http.Client.Upgraded.finish`). True when it came. Not while another task sends or reads.
    pub fn finish(t: *Tunnel, timeout_ms: u32) bool {
        return t.up.finish(timeout_ms);
    }

    /// Resets the stream unless `finish` ended it; over HTTP/1.1 closes the connection.
    pub fn deinit(t: *Tunnel) void {
        t.res.deinit();
        t.* = undefined;
    }
};

/// The IP packet in an HTTP Datagram of a tunnel (RFC 9484 section 6): what stands behind Context ID 0. Null for
/// another Context ID and for a datagram without a whole one: to be dropped. For what `Tunnel.datagrams` gives
/// to a listener.
pub fn unwrap(datagram: []const u8) ?[]const u8 {
    const id = quic.varint.read(datagram) catch return null;
    if (id.value != 0) return null;
    return datagram[id.len..];
}

fn unwrapOwn(datagram: []u8) ?[]u8 {
    const ip = unwrap(datagram) orelse return null;
    return datagram[datagram.len - ip.len ..];
}

/// Asks the proxy of `template` for a tunnel limited to `to` (`.{}`: to nothing). The template is one with an
/// origin (`Template.parse`): the request goes to its expansion, as an upgrade to "connect-ip" in the form the
/// connection's HTTP version has (RFC 9484 sections 4.2 and 4.4), with `Capsule-Protocol: ?1`. The client's own
/// options hold as for any request. RFC 9484 section 4 asks for TLS or QUIC under it: the template is an `https`
/// one, unless `ConnectOptions.cleartext` says otherwise.
pub fn connect(client: *http.Client, template: scope.Template, to: scope.Scope, options: ConnectOptions) ConnectError!Tunnel {
    if (template.path_at == 0) return error.InvalidTemplate;
    if (!template.encrypted() and !options.cleartext) return error.NotEncrypted;
    if (options.headers.len > max_headers) return error.InvalidHeader;
    var fields: [max_headers + 1]http.Header = undefined;
    @memcpy(fields[0..options.headers.len], options.headers);
    fields[options.headers.len] = .{ .name = stream.header_name, .value = stream.header_value };
    // The longest name of a host with every octet encoded, and the template around it.
    var url_buf: [4096]u8 = undefined;
    const url = template.expand(&url_buf, to) catch return error.InvalidTemplate;

    var res = try client.request(.get, url, .{
        .headers = fields[0 .. options.headers.len + 1],
        .follow_redirects = false,
        .redirect_filter = options.destination_filter,
        .upgrade = .{ .protocol = token },
    });
    errdefer res.deinit();
    if (options.status) |s| s.* = res.status;
    const up = res.upgraded() orelse return error.UnexpectedStatus;
    // RFC 9297 section 3.2: these three never open a tunnel of capsules.
    if (res.status == 204 or res.status == 205 or res.status == 206) return error.UnexpectedStatus;
    // The same section: nor does an answer that says it has content.
    for ([_][]const u8{ "content-length", "content-type", "transfer-encoding" }) |field| {
        if (res.header(field) != null) return error.MalformedResponse;
    }
    // RFC 9484 section 4.3: a 101 switches to this protocol and to no other, or the attempt has failed.
    if (res.status == 101) {
        const upgrade = res.header("upgrade") orelse return error.MalformedResponse;
        const connection = res.header("connection") orelse return error.MalformedResponse;
        if (!std.ascii.eqlIgnoreCase(upgrade, token)) return error.MalformedResponse;
        if (!http.h1.tokenListContains(connection, "upgrade")) return error.MalformedResponse;
    }
    // Only the HTTP/3 client knows whether this request has QUIC datagrams: its own options offered them to the
    // proxy or did not, and a proxy that was offered them sends packets that way.
    if (res.proto() == .http3 and options.http3 == null) return error.Http3ClientNeeded;
    const d: ?http3.Datagrams = if (options.http3) |h| h.datagrams(&res) else null;
    // A handle that can send nothing: the proxy takes no QUIC datagrams.
    const usable = if (d) |handle| handle.maxSize() != null else false;
    return .{ .res = res, .up = up, .datagrams = if (usable) d else null };
}

const testing = std.testing;

test "the packet of a datagram stands behind Context ID 0, however long that is written" {
    try testing.expectEqualSlices(u8, &.{ 0x45, 1, 2 }, unwrap(&.{ 0, 0x45, 1, 2 }).?);
    try testing.expectEqualSlices(u8, &.{0x45}, unwrap(&.{ 0x40, 0x00, 0x45 }).?);
    try testing.expectEqualSlices(u8, &.{0x60}, unwrap(&.{ 0xc0, 0, 0, 0, 0, 0, 0, 0, 0x60 }).?);
    // An empty payload is one; another Context ID, and no whole one, are none.
    try testing.expectEqual(0, unwrap(&.{0}).?.len);
    try testing.expectEqual(null, unwrap(&.{ 2, 0x45 }));
    try testing.expectEqual(null, unwrap(&.{0x40}));
    try testing.expectEqual(null, unwrap(&.{}));
    // The same place in octets that may be changed.
    var own = [_]u8{ 0x40, 0x00, 0x45, 7 };
    const ip = unwrapOwn(&own).?;
    try testing.expectEqual(&own[2], &ip[0]);
    try testing.expectEqual(2, ip.len);
}
