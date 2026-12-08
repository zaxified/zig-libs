// SPDX-License-Identifier: MIT

//! Dead-stack probe for the secret-touching entry points of the security layer
//! (`testkit.stackprobe`): residue below each burn, and the channel keys / RSA
//! private key / password as needles in any frame. ReleaseFast only
//! (`skipUnlessOptimized`, a runtime skip, so the body is type-checked in every
//! mode). The live client path (`SecureChannel.open`, `Session.create` /
//! `activate` / `readAttribute` / `close`, `SecureChannel.close`) is probed in
//! a live test against `server_interop.Driver` over a loopback socket, with the
//! client's `Subscription` methods (create / modify / setPublishingMode /
//! publish / delete). The server side (`Connection.tick`, which runs every
//! service handler) is probed in the last test with the roles swapped: the
//! driver's serve loop runs on the probed thread and the client on a thread of
//! its own.

const std = @import("std");
const security = @import("security.zig");
const encoding = @import("encoding.zig");
const sp = @import("testkit").stackprobe;
const builtin = @import("builtin");
const transport = @import("transport.zig");
const root = @import("root.zig");
const burn = @import("burn.zig");
const server_interop = @import("server_interop.zig");

const P = sp.Probe(.{ .window = 512 * 1024 }); // must exceed rsa_burn (256 KiB) plus the burn top
const gpa = std.heap.page_allocator; // global-alloc-ok: leaks the probed calls' result slices on purpose; file-scope fixtures outlive the test block

var prng: std.Random.DefaultCsprng = undefined;
var client: security.ClientCredentials = undefined;
var server: security.ClientCredentials = undefined;
var generated: security.ClientCredentials = undefined;
var keys: security.ChannelKeys = undefined;
var key32: [32]u8 = undefined;
var iv16: [16]u8 = undefined;
var seed_out: [80]u8 = undefined;
var cbc: [64]u8 = undefined;
var sym_body: [48]u8 = undefined;
var sealed: []u8 = &.{};
var password = "correct horse battery staple".*;
var nonce: [32]u8 = undefined;
var token_blob: []u8 = &.{};
var opn_buf: [1024]u8 = undefined;
var opn_len: usize = 0;
var opn_enc_offset: usize = 0;
var opn_wire: []u8 = &.{};

fn fill(out: []u8, label: []const u8) void {
    var h: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(label, &h, .{});
    for (out, 0..) |*b, i| b.* = h[i % 32] ^ @as(u8, @truncate(i / 32));
}

fn setup() !void {
    prng = std.Random.DefaultCsprng.init(@as([32]u8, @splat(0x42)));
    const opts = security.ClientCredentials.GenerateSelfSignedOptions{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "opcua-probe-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
    };
    try security.ClientCredentials.generateSelfSigned(gpa, prng.random(), opts, &client);
    var sopts = opts;
    sopts.modulus_bits = 1280;
    sopts.common_name = "opcua-probe-server";
    try security.ClientCredentials.generateSelfSigned(gpa, prng.random(), sopts, &server);
    fill(&nonce, "opcua probe server nonce");
    var cn: [32]u8 = undefined;
    fill(&cn, "opcua probe client nonce");
    keys = security.deriveKeys(&cn, &nonce, .basic256sha256);
    fill(&key32, "opcua probe aes key");
    fill(&iv16, "opcua probe iv");
    fill(&cbc, "opcua probe plaintext");
    fill(&sym_body, "opcua probe body");
    std.mem.writeInt(u32, sym_body[0..4], 7, .little);
    token_blob = try security.encryptUserTokenSecret(gpa, .basic256sha256, &password, &nonce, server.public_key, prng.random());
    sealed = try security.symmetricSealChunk(gpa, "MSG", 'F', &sym_body, .sign_and_encrypt, &keys, .client_to_server);

    // A plausible OPN body: ChannelId + real asymmetric header + SequenceHeader + payload.
    var w: std.Io.Writer = .fixed(&opn_buf);
    var e = encoding.Encoder.init(&w);
    try w.writeInt(u32, 0, .little);
    try security.encodeAsymmetricAlgorithmSecurityHeader(&e, .{
        .security_policy_uri = security.SecurityPolicy.basic256sha256.uri(),
        .sender_certificate = client.certificate_der,
        .receiver_certificate_thumbprint = &security.certificateThumbprint(server.certificate_der),
    });
    opn_enc_offset = w.buffered().len;
    try w.writeInt(u32, 1, .little);
    try w.writeInt(u32, 1, .little);
    try w.writeAll("opn-request-payload-bytes");
    opn_len = w.buffered().len;
    opn_wire = try security.sealAsymmetricMessage(gpa, .basic256sha256, prng.random(), "OPN", opn_buf[0..opn_len], opn_enc_offset, &client, server.certificate_der);
}

fn keyNeedles() [3][]const u8 {
    return .{ std.mem.asBytes(&keys), &key32, &iv16 };
}

test "STACKPROBE: no channel key, RSA key or password residue after any entry point" {
    try sp.skipUnlessOptimized();
    try setup();
    const kn = keyNeedles();
    const kb = &[_][]const u8{ kn[0], kn[1], kn[2] };

    _ = try P.run("pSha256", security.pSha256, .{ &nonce, &key32, &seed_out }, &[_][]const u8{ &nonce, &key32, &seed_out }, .{});
    _ = try P.run("aes256CbcEncrypt", security.aes256CbcEncrypt, .{ &key32, &iv16, &cbc }, kb, .{});
    _ = try P.run("aes256CbcDecrypt", security.aes256CbcDecrypt, .{ &key32, &iv16, &cbc }, kb, .{});
    _ = try P.run("symmetricSealChunk", security.symmetricSealChunk, .{ gpa, "MSG", 'F', &sym_body, .sign_and_encrypt, &keys, .client_to_server }, kb, .{});
    _ = try P.run("symmetricSignAndEncrypt", security.symmetricSignAndEncrypt, .{ gpa, "MSG", &sym_body, .sign, &keys, .client_to_server }, kb, .{});
    _ = try P.run("symmetricDecryptAndVerify", security.symmetricDecryptAndVerify, .{ gpa, sealed[0..8], sealed[8..], .sign_and_encrypt, &keys, .client_to_server }, kb, .{});

    const rsa_sk = std.mem.asBytes(&server.private_key);
    _ = try P.run("encryptUserTokenSecret", security.encryptUserTokenSecret, .{ gpa, .basic256sha256, &password, &nonce, server.public_key, prng.random() }, &[_][]const u8{&password}, .{});
    _ = try P.run("decryptUserTokenSecret", security.decryptUserTokenSecret, .{ gpa, .basic256sha256, token_blob, &server.private_key, &nonce }, &[_][]const u8{ rsa_sk, &password }, .{});
    _ = try P.run("sealAsymmetricMessage", security.sealAsymmetricMessage, .{ gpa, .basic256sha256, prng.random(), "OPN", opn_buf[0..opn_len], opn_enc_offset, &client, server.certificate_der }, &[_][]const u8{std.mem.asBytes(&client.private_key)}, .{});
    _ = try P.run("openAsymmetricMessage", security.openAsymmetricMessage, .{ gpa, .basic256sha256, opn_wire[0..8], opn_wire[8..], &server.private_key, client.certificate_der }, &[_][]const u8{rsa_sk}, .{});

    const opts = security.ClientCredentials.GenerateSelfSignedOptions{
        .modulus_bits = 1024,
        .insecure_allow_key_length_outside_policy = true,
        .common_name = "opcua-probe-generated",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
    };
    _ = try P.run("ClientCredentials.generateSelfSigned", security.ClientCredentials.generateSelfSigned, .{ gpa, prng.random(), opts, &generated }, &[_][]const u8{std.mem.asBytes(&generated.private_key)}, .{});
}

var key16: [16]u8 = undefined;
var asym_ct: []u8 = &.{};

fn asymDecW(ct: []const u8) !void {
    const pt = try security.asymmetricDecrypt(gpa, .basic256sha256, ct, &server.private_key);
    gpa.free(pt);
}
fn asymSignW(msg: []const u8) !void {
    const sig = try security.asymmetricSign(gpa, .basic256sha256, msg, &client.private_key, prng.random());
    gpa.free(sig);
}

// Coverage sweep 2026-11-26: the asymmetric primitives on their own and the
// AES-128-CBC pair (Aes128_Sha256_RsaOaep), which the probe above reaches only
// inside the message-level calls or not at all.
test "STACKPROBE: asymmetricDecrypt / asymmetricSign / aes128CbcEncrypt / aes128CbcDecrypt leave no key on the dead stack" {
    try sp.skipUnlessOptimized();
    try setup();
    fill(&key16, "opcua probe aes128 key");
    const kb = &[_][]const u8{ &key16, &iv16 };
    _ = try P.run("aes128CbcEncrypt", security.aes128CbcEncrypt, .{ &key16, &iv16, &cbc }, kb, .{});
    _ = try P.run("aes128CbcDecrypt", security.aes128CbcDecrypt, .{ &key16, &iv16, &cbc }, kb, .{});

    asym_ct = try security.asymmetricEncrypt(gpa, .basic256sha256, &password, server.public_key, prng.random());
    _ = try P.run("asymmetricDecrypt", asymDecW, .{@as([]const u8, asym_ct)}, &.{ std.mem.asBytes(&server.private_key), &password }, .{});
    _ = try P.run("asymmetricSign", asymSignW, .{@as([]const u8, "opcua probe message")}, &.{std.mem.asBytes(&client.private_key)}, .{});
}

// ── the live client path over a loopback socket ─────────────────────────────

const Live = sp.Probe(.{ .window = 512 * 1024, .repeats = 1 }); // one connection per call: no repeats
const live_port: u16 = 4842; // the interop tests use 4840/4841
const live_url = "opc.tcp://localhost:4842";

var live_read_buf: [64 * 1024]u8 = undefined;
var live_write_buf: [64 * 1024]u8 = undefined;
var live_stream: std.Io.net.Stream = undefined;
var live_reader: std.Io.net.Stream.Reader = undefined;
var live_writer: std.Io.net.Stream.Writer = undefined;
var live_conn: transport.Connection = undefined;
var live_channel: root.SecureChannel = undefined;
var live_session: root.Session = undefined;

const LiveStop = struct {
    var flag: std.atomic.Value(bool) = .init(false);
    fn call(ctx: *anyopaque) bool {
        _ = ctx;
        return flag.load(.acquire);
    }
    fn serveThread(d: *server_interop.Driver) void {
        var dummy: u8 = 0;
        d.serve(.{
            .deadline_ms = 120_000,
            .vary_value = false,
            .stop_when = .{ .ctx = &dummy, .call = call, .every_ms = 20 },
        }) catch {};
    }
};

fn liveDial(io: std.Io, host: []const u8) !void {
    const addr = try std.Io.net.IpAddress.parse(host, live_port);
    var attempt: usize = 0;
    while (true) : (attempt += 1) {
        if (addr.connect(io, .{ .mode = .stream })) |s| {
            live_stream = s;
            break;
        } else |err| if (attempt >= 40) return err;
        server_interop.sleepMs(50);
    }
    live_reader = live_stream.reader(io, &live_read_buf);
    live_writer = live_stream.writer(io, &live_write_buf);
    live_conn = transport.Connection.init(&live_reader.interface, &live_writer.interface);
    _ = try live_conn.hello(.{
        .protocol_version = 0,
        .receive_buffer_size = 65536,
        .send_buffer_size = 65536,
        .max_message_size = 0,
        .max_chunk_count = 0,
        .endpoint_url = live_url,
    });
}

var live_key_img: [@sizeOf(security.ChannelKeys)]u8 = undefined;

/// `SecureChannel.open`, then the derived keys copied into static storage so
/// they are a needle (the channel itself also holds the client's RSA key).
fn openW(conn: *transport.Connection, opts: root.SecureChannel.OpenOptions, out: *root.SecureChannel) !void {
    try root.SecureChannel.open(conn, gpa, opts, out);
    live_key_img = std.mem.asBytes(&out.io.security.?.keys.?).*;
}

fn createSessionW(ch: *root.SecureChannel, out: *root.Session) !void {
    out.* = try root.Session.create(ch, gpa, .{
        .client_description = .{
            .application_uri = "urn:zig-libs:opcua:probe-client",
            .product_uri = "urn:zig-libs:opcua",
            .application_name = .{ .locale = "en", .text = "probe client" },
            .application_type = .client,
            .gateway_server_uri = null,
            .discovery_profile_uri = null,
            .discovery_urls = null,
        },
        .endpoint_url = live_url,
    });
}

var live_sub: root.Subscription = undefined;

/// Short intervals: `publish` long-polls until the keep-alive
/// (`max_keep_alive_count` x the publishing interval) when nothing changes.
const sub_opts: root.Subscription.CreateOptions = .{
    .requested_publishing_interval_ms = 50,
    .requested_max_keep_alive_count = 3,
};

fn subCreateW(s: *root.Session, out: *root.Subscription) !void {
    out.* = try root.Subscription.create(s, gpa, sub_opts);
}

fn subModifyW(sub: *root.Subscription) !void {
    try sub.modify(.{
        .requested_publishing_interval_ms = 60,
        .requested_lifetime_count = 1000,
        .requested_max_keep_alive_count = 3,
    });
}

fn subPublishW(sub: *root.Subscription) !void {
    const r = try sub.publish(.{ .timeout_hint_ms = 10_000 });
    root.freePublishResult(gpa, r);
}

fn readW(s: *root.Session) !void {
    const dv = try s.readAttribute(server_interop.answer_node, @import("services.zig").attribute_id.value);
    std.mem.doNotOptimizeAway(&dv);
}

test "STACKPROBE: live Basic256Sha256 SignAndEncrypt client path leaves no channel key on the dead stack" {
    try sp.skipUnlessOptimized();
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try setup();

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var driver: server_interop.Driver = undefined;
    driver.initWith(gpa, io, .{ .secure = true, .port = live_port, .endpoint_url = live_url }) catch return error.SkipZigTest;
    defer driver.deinit();
    LiveStop.flag.store(false, .release);
    const thread = std.Thread.spawn(.{}, LiveStop.serveThread, .{&driver}) catch return error.SkipZigTest;
    defer thread.join();
    defer LiveStop.flag.store(true, .release);

    liveDial(io, driver.bound_host) catch return error.SkipZigTest;
    defer live_stream.close(io);

    // 2048 bits: the server driver enforces the policy's key-length band on the client certificate.
    var live_client: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(gpa, prng.random(), .{
        .modulus_bits = 2048,
        .common_name = "opcua-probe-live-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
        .application_uri = "urn:zig-libs:opcua:probe-client",
    }, &live_client);
    const sec: security.SecurityContext = .{
        .policy = .basic256sha256,
        .mode = .sign_and_encrypt,
        .credentials = &live_client,
        .server_certificate = driver.creds.?.certificate_der,
        .random = prng.random(),
    };
    // Needles: the derived channel keys and, on `open` (the only call that sees the credentials), the client's RSA
    // private key.
    const chan: []const u8 = &live_key_img;

    _ = try Live.run("SecureChannel.open", openW, .{ &live_conn, .{ .security = sec }, &live_channel }, &[_][]const u8{ chan, std.mem.asBytes(&live_client.private_key) }, .{});
    _ = try Live.run("Session.create", createSessionW, .{ &live_channel, &live_session }, &[_][]const u8{chan}, .{});
    _ = try Live.run("Session.activate", root.Session.activate, .{ &live_session, null }, &[_][]const u8{chan}, .{});
    _ = try Live.run("Session.readAttribute", readW, .{&live_session}, &[_][]const u8{chan}, .{});
    _ = try Live.run("Subscription.create", subCreateW, .{ &live_session, &live_sub }, &[_][]const u8{chan}, .{});
    _ = try Live.run("Subscription.modify", subModifyW, .{&live_sub}, &[_][]const u8{chan}, .{});
    _ = try Live.run("Subscription.setPublishingMode", root.Subscription.setPublishingMode, .{ &live_sub, true }, &[_][]const u8{chan}, .{});
    _ = try Live.run("Subscription.publish", subPublishW, .{&live_sub}, &[_][]const u8{chan}, .{});
    _ = try Live.run("Subscription.delete", root.Subscription.delete, .{&live_sub}, &[_][]const u8{chan}, .{});
    live_sub.deinit();
    _ = try Live.run("Session.close", root.Session.close, .{ &live_session, true }, &[_][]const u8{chan}, .{});
    _ = try Live.run("SecureChannel.close", root.SecureChannel.close, .{&live_channel}, &[_][]const u8{chan}, .{});
}

// ── the server side: `Connection.tick` on the probed thread ─────────────────

const server_port: u16 = 4843;
const server_url = "opc.tcp://localhost:4843";

const ServerSide = struct {
    var done: std.atomic.Value(bool) = .init(false);
    var client_err: ?anyerror = null;
    var key_img: [@sizeOf(security.ChannelKeys)]u8 = undefined;

    fn stop(ctx: *anyopaque) bool {
        _ = ctx;
        return done.load(.acquire);
    }

    /// The probed call: the driver's serve loop, which drives
    /// `server.Connection.tick` (every service handler) until the client
    /// thread has run its whole session and closed.
    fn serveW(d: *server_interop.Driver) !void {
        var dummy: u8 = 0;
        try d.serve(.{
            .deadline_ms = 120_000,
            .vary_value = false,
            .stop_when = .{ .ctx = &dummy, .call = stop, .every_ms = 20 },
        });
    }

    fn clientThread(io: std.Io, host: []const u8, creds: *security.ClientCredentials, server_cert: []const u8) void {
        defer done.store(true, .release);
        clientRun(io, host, creds, server_cert) catch |err| {
            client_err = err;
        };
    }

    fn clientRun(io: std.Io, host: []const u8, creds: *security.ClientCredentials, server_cert: []const u8) !void {
        const addr = try std.Io.net.IpAddress.parse(host, server_port);
        var attempt: usize = 0;
        const stream = while (true) : (attempt += 1) {
            if (addr.connect(io, .{ .mode = .stream })) |st| break st else |err| if (attempt >= 40) return err;
            server_interop.sleepMs(50);
        };
        defer stream.close(io);
        var rbuf: [64 * 1024]u8 = undefined;
        var wbuf: [64 * 1024]u8 = undefined;
        var reader = stream.reader(io, &rbuf);
        var writer = stream.writer(io, &wbuf);
        var conn = transport.Connection.init(&reader.interface, &writer.interface);
        _ = try conn.hello(.{
            .protocol_version = 0,
            .receive_buffer_size = 65536,
            .send_buffer_size = 65536,
            .max_message_size = 0,
            .max_chunk_count = 0,
            .endpoint_url = server_url,
        });
        var channel: root.SecureChannel = undefined;
        try root.SecureChannel.open(&conn, gpa, .{ .security = .{
            .policy = .basic256sha256,
            .mode = .sign_and_encrypt,
            .credentials = creds,
            .server_certificate = server_cert,
            .random = prng.random(),
        } }, &channel);
        key_img = std.mem.asBytes(&channel.io.security.?.keys.?).*;
        var session: root.Session = undefined;
        try createSessionW(&channel, &session);
        try session.activate(null);
        try readW(&session);
        var sub: root.Subscription = undefined;
        try subCreateW(&session, &sub);
        try subModifyW(&sub);
        try sub.setPublishingMode(true);
        try subPublishW(&sub);
        try sub.delete();
        sub.deinit();
        try session.close(true);
        try channel.close();
    }
};

test "STACKPROBE: server-side Connection.tick leaves no channel key or server RSA key on the dead stack" {
    try sp.skipUnlessOptimized();
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    try setup();

    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var driver: server_interop.Driver = undefined;
    driver.initWith(gpa, io, .{ .secure = true, .port = server_port, .endpoint_url = server_url }) catch return error.SkipZigTest;
    defer driver.deinit();

    var client_creds: security.ClientCredentials = undefined;
    try security.ClientCredentials.generateSelfSigned(gpa, prng.random(), .{
        .modulus_bits = 2048,
        .common_name = "opcua-probe-server-side-client",
        .not_before = "260101000000Z",
        .not_after = "270101000000Z",
        .application_uri = "urn:zig-libs:opcua:probe-client",
    }, &client_creds);

    ServerSide.done.store(false, .release);
    ServerSide.client_err = null;
    @memset(&ServerSide.key_img, 0);
    const thread = std.Thread.spawn(.{}, ServerSide.clientThread, .{ io, driver.bound_host, &client_creds, driver.creds.?.certificate_der }) catch return error.SkipZigTest;
    defer thread.join();
    defer ServerSide.done.store(true, .release); // an early return must not leave the client waiting

    // Needles: the channel keys (the server derives the same `ChannelKeys`;
    // filled by the client thread before it signals done, read after
    // `serveW` returns) and the server's RSA private key (OPN, user tokens).
    _ = try Live.run("server.Connection.tick (whole session)", ServerSide.serveW, .{&driver}, &[_][]const u8{ &ServerSide.key_img, std.mem.asBytes(&driver.creds.?.private_key) }, .{});
    if (ServerSide.client_err) |err| return err;
}
