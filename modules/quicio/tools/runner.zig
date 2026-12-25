// SPDX-License-Identifier: MIT

//! The endpoint of the QUIC interop runner (github.com/quic-interop/quic-interop-runner): what
//! `run_endpoint.sh` starts in the image of `tools/runner/`. Everything comes from the environment:
//! ROLE, TESTCASE and REQUESTS, files in /www, to /downloads, the certificate in /certs. Exit 127: a
//! test case this endpoint does not know.

const std = @import("std");
const Io = std.Io;
const Allocator = std.mem.Allocator;
const quic = @import("quic");
const quicio = @import("quicio");
const tlsserver = @import("tlsserver");
const tlsclient = @import("tlsclient");
const keycodec = @import("keycodec");
const hq = @import("hq.zig");
const P256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

pub fn key_file(comptime dir: []const u8) []const u8 {
    return dir ++ "/keys/key.pem";
}

pub fn certificate_file(comptime dir: []const u8) []const u8 {
    return dir ++ "/keys/cert.pem";
}

/// A chain and its P-256 key, as the runner makes them.
pub const Certificate = struct {
    chain: std.ArrayList([]const u8),
    secret: P256.SecretKey,
    key: tlsserver.CertifiedKey,

    /// In place.
    pub fn load(c: *Certificate, arena: Allocator, io: Io, chain_file: []const u8, secret_file: []const u8) !void {
        const text = try Io.Dir.cwd().readFileAlloc(io, chain_file, arena, .limited(1 << 20));
        c.chain = .empty;
        var it: keycodec.pem.Iterator = .init(text);
        while (try it.next()) |b| {
            if (!std.mem.eql(u8, b.label, "CERTIFICATE")) continue;
            try c.chain.append(arena, try b.decode(try arena.alloc(u8, b.decodedLenBound())));
        }
        if (c.chain.items.len == 0) return error.NoCertificate;
        const secret = try Io.Dir.cwd().readFileAlloc(io, secret_file, arena, .limited(1 << 16));
        const k = try keycodec.parsePrivateKeyPem(secret, try arena.alloc(u8, secret.len));
        if (k.algorithm != .ec_p256) return error.UnsupportedKey;
        var scalar: [32]u8 = undefined;
        try k.scalarInto(&scalar);
        c.secret = try .fromBytes(scalar);
        c.key = .{ .chain = c.chain.items, .key = .{ .ecdsa_p256 = &c.secret } };
    }
};

const Test = enum { handshake, transfer, longrtt, chacha20, multiplexing, retry, resumption, zerortt, keyupdate, blackhole, multiconnect, handshakeloss, transferloss, handshakecorruption, transfercorruption, ipv6, ecn, goodput, crosstraffic, amplificationlimit };

pub fn main(init: std.process.Init) !u8 {
    const env = init.environ_map;
    const what = std.meta.stringToEnum(Test, env.get("TESTCASE") orelse "") orelse {
        std.debug.print("unsupported test case\n", .{});
        return 127;
    };
    const role = env.get("ROLE") orelse "";
    if (std.mem.eql(u8, role, "server")) return server(init, what);
    if (std.mem.eql(u8, role, "client")) return client(init, what);
    std.debug.print("ROLE is neither server nor client\n", .{});
    return 1;
}

/// Where to listen, for runs without the runner: its port is 443 on every address.
fn listenAt(env: *const std.process.Environ.Map) !quic.Address {
    const text = env.get("LISTEN") orelse "[::]:443";
    return Io.net.IpAddress.parseLiteral(text);
}

fn server(init: std.process.Init, what: Test) !u8 {
    const arena = init.arena.allocator();
    const io = init.io;
    var files: std.ArrayList(hq.File) = .empty;
    const www = init.environ_map.get("WWW") orelse "/www";
    var d = try Io.Dir.cwd().openDir(io, www, .{ .iterate = true });
    defer d.close(io);
    var it = d.iterate();
    while (try it.next(io)) |e| if (e.kind == .file) {
        try files.append(arena, .{ .name = try arena.dupe(u8, e.name), .bytes = try d.readFileAlloc(io, e.name, arena, .limited(1 << 31)) });
    };
    const certs = init.environ_map.get("CERTS") orelse "/certs";
    var certificate: Certificate = undefined;
    try certificate.load(arena, io, try arena.print("{s}/cert.pem", .{certs}), try arena.print("{s}/priv.key", .{certs}));
    const config: quic.connection.Config = .{ .handshake_timeout_ms = 60_000 };
    var shared: hq.Shared = undefined;
    try shared.init(init.gpa, io);
    defer shared.deinit();
    var tally: hq.Tally = .{};
    var apps: [4]hq.Server = undefined;
    for (&apps) |*a| try a.init(init.gpa, io, .{
        .files = files.items,
        .tally = &tally,
        .shared = &shared,
        .certificate = &certificate.key,
        .config = &config,
        .retry = what == .retry,
        .chacha20 = what == .chacha20,
    });
    var g: quicio.Group(hq.Server) = undefined;
    try g.init(init.gpa, io, &apps, .{
        .address = try listenAt(init.environ_map),
        .ip6_only = false,
        .endpoint = .{ .connection = &config, .server = true, .max_connections = 1000, .unix_at_zero = 0 },
    });
    defer g.deinit();
    try g.start();
    std.debug.print("listening, {d} files\n", .{files.items.len});
    // The runner ends the container.
    try g.wait();
    return 0;
}

fn client(init: std.process.Init, what: Test) !u8 {
    const arena = init.arena.allocator();
    const io = init.io;
    const downloads = init.environ_map.get("DOWNLOADS") orelse "/downloads";
    var names: std.ArrayList([]const u8) = .empty;
    var authority: []const u8 = "";
    var urls = std.mem.tokenizeScalar(u8, init.environ_map.get("REQUESTS") orelse "", ' ');
    while (urls.next()) |url| {
        const rest = std.mem.cutPrefix(u8, url, "https://") orelse return error.InvalidRequest;
        const at = std.mem.findScalar(u8, rest, '/') orelse return error.InvalidRequest;
        authority = rest[0..at];
        try names.append(arena, rest[at + 1 ..]);
    }
    if (names.items.len == 0) return error.InvalidRequest;
    const remote, const host = try resolve(io, authority);
    const config: quic.connection.Config = .{ .handshake_timeout_ms = 60_000 };
    var storage: [4]tlsclient.Client.ClientSession = undefined;
    var cache: tlsclient.Client.SessionCache = .init(&storage, null);
    defer cache.deinit();
    const again = what == .resumption or what == .zerortt;
    const tls: tlsclient.quic.Options = .{
        .host = .{ .explicit = host },
        // The runner's certificates are signed by one it makes for each run.
        .ca = .no_verification,
        .alpn_protocols = &.{hq.alpn},
        .transport_parameters = "",
        .session_cache = if (again) &cache else null,
        .early_data = what == .zerortt,
        .realtime_now = undefined,
        .entropy = undefined,
    };
    var apps = [_]hq.ClientApp{.{ .gpa = init.gpa }};
    var g: hq.Client = undefined;
    const any: quic.Address = switch (remote) {
        .ip4 => .{ .ip4 = .unspecified(0) },
        .ip6 => .{ .ip6 = .unspecified(0) },
    };
    try g.init(init.gpa, io, &apps, .{ .address = any, .endpoint = .{ .connection = &config, .server = false, .max_connections = 64, .unix_at_zero = 0 } });
    defer g.deinit();
    try g.start();
    // One request, then the rest over the session it left; or a connection for each.
    var left: []const []const u8 = names.items;
    var first = true;
    while (left.len != 0) : (first = false) {
        const n = switch (what) {
            .resumption, .zerortt => if (first) 1 else left.len,
            .multiconnect, .handshakeloss, .handshakecorruption => 1,
            else => left.len,
        };
        const got = try arena.alloc(std.ArrayList(u8), n);
        @memset(got, .empty);
        defer for (got) |*x| x.deinit(init.gpa);
        var f: hq.Fetch = .{ .remote = remote, .tls = &tls, .config = &config, .names = left[0..n], .got = got, .update_at = if (what == .keyupdate) 1 else 0 };
        if (!g.post(0, &f.task)) return error.Unexpected;
        while (f.state.load(.acquire) == .waiting) try io.sleep(.fromMilliseconds(1), .awake);
        if (f.state.load(.acquire) != .fetched) {
            std.debug.print("closed: {any}\n", .{f.closed});
            return 1;
        }
        if (again and first) try io.sleep(.fromMilliseconds(200), .awake);
        f.leave.store(true, .release);
        f.link.wake();
        while (f.state.load(.acquire) == .fetched) try io.sleep(.fromMilliseconds(1), .awake);
        for (got, left[0..n]) |*x, name| try Io.Dir.cwd().writeFile(io, .{ .sub_path = try arena.print("{s}/{s}", .{ downloads, name }), .data = x.items });
        left = left[n..];
    }
    return 0;
}

fn resolve(io: Io, authority: []const u8) !struct { quic.Address, []const u8 } {
    if (Io.net.IpAddress.parseLiteral(authority)) |a| return .{ a, "localhost" } else |_| {}
    const colon = std.mem.findScalarLast(u8, authority, ':');
    const host = authority[0 .. colon orelse authority.len];
    const port: u16 = if (colon) |c| try std.fmt.parseInt(u16, authority[c + 1 ..], 10) else 443;
    const name: Io.net.HostName = try .init(host);
    var buffer: [16]Io.net.HostName.LookupResult = undefined;
    var found: Io.Queue(Io.net.HostName.LookupResult) = .init(&buffer);
    try name.lookup(io, &found, .{ .port = port });
    while (found.getOne(io)) |r| switch (r) {
        .address => |x| return .{ x, host },
        .canonical_name => {},
    } else |_| return error.NoAddressReturned;
}
