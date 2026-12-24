// SPDX-License-Identifier: MIT

//! The QUIC cases of `interop.zig`: `tlsclient.QuicClient` against Go's
//! `tls.QUICServer` (`tools/go_quic_server`), handshake octets in frames over
//! the server's stdin and stdout. For every connection the traffic secrets of
//! each level, both sides' transport parameters, ALPN, resumption, the fate
//! of 0-RTT and an exporter value must agree.
//!
//! The client is deterministic (fixed entropy and clock), so a connection can
//! be replayed from the server's octets alone: `--quic-capture` writes every
//! case to `src/quic_vectors.zig`, which `src/quic_test.zig` replays octet
//! for octet without Go.

const std = @import("std");
const tlsclient = @import("tlsclient");
const Client = tlsclient.Client;
const quic = tlsclient.quic;

const go_dir = "modules/tlsclient/tools/go_quic_server";
const testdata = "modules/tlsclient/src/testdata/";
const vectors_path = "modules/tlsclient/src/quic_vectors.zig";

const host = "good.example.test";
/// 2026-12-23, inside the test certificates' validity.
const clock_s: i64 = 1_797_984_000;
const client_tp = "\x01\x04\x80\x00\x75\x30zig-libs client";
const server_tp = "\x04\x04\x80\x10\x00\x00go server";
const ekm_label = "EXPORTER-zl-quic-interop";
const ech_private: [32]u8 = @splat(3);
const ech_public_name = "public.example";

/// What a connection must come to.
const Want = struct { resumed: bool = false, retry: bool = false, early: ?bool = null, certs: usize = 0 };

const Row = struct {
    name: []const u8,
    why: []const u8,
    /// `go_quic_server`'s, besides certificate and parameters.
    args: []const []const u8 = &.{},
    client_cert: bool = false,
    early: bool = false,
    ech: bool = false,
    want: []const Want,
};

const rows = [_]Row{
    .{ .name = "quic-full", .why = "a full handshake, X25519MLKEM768", .want = &.{.{}} },
    .{ .name = "quic-retry", .why = "HelloRetryRequest: the server wants P-256", .args = &.{ "-groups", "P-256" }, .want = &.{.{ .retry = true }} },
    .{ .name = "quic-client-cert", .why = "a client certificate, P-256", .args = &.{ "-client-ca", testdata ++ "client-ca.pem" }, .client_cert = true, .want = &.{.{ .certs = 1 }} },
    .{ .name = "quic-resume", .why = "a ticket without 0-RTT, resumed though 0-RTT was asked for", .args = &.{"-tickets"}, .early = true, .want = &.{ .{}, .{ .resumed = true } } },
    .{ .name = "quic-early", .why = "0-RTT accepted, twice (each connection brings the next ticket)", .args = &.{ "-tickets", "-early" }, .early = true, .want = &.{ .{}, .{ .resumed = true, .early = true }, .{ .resumed = true, .early = true } } },
    .{ .name = "quic-early-refused", .why = "resumed, 0-RTT refused", .args = &.{ "-tickets", "-early", "-refuse-early" }, .early = true, .want = &.{ .{}, .{ .resumed = true, .early = false } } },
    .{ .name = "quic-early-retry", .why = "HelloRetryRequest after a 0-RTT offer", .args = &.{ "-tickets", "-early", "-second-groups", "P-256" }, .early = true, .want = &.{ .{}, .{ .resumed = true, .retry = true, .early = false } } },
    .{ .name = "quic-sha384", .why = "TLS_AES_256_GCM_SHA384: a full handshake, then resumed with 0-RTT", .args = &.{ "-tickets", "-early", "-suite", "4866" }, .early = true, .want = &.{ .{}, .{ .resumed = true, .early = true } } },
    .{ .name = "quic-chacha20", .why = "TLS_CHACHA20_POLY1305_SHA256", .args = &.{ "-suite", "4867" }, .want = &.{.{}} },
    .{ .name = "quic-ech", .why = "Encrypted Client Hello accepted, resumed with it", .args = &.{"-tickets"}, .ech = true, .want = &.{ .{}, .{ .resumed = true } } },
};

const frame_idle = 0xfc;
const frame_report = 0xfe;
const frame_next = 0xff;

/// A client's secrets in the order `secret_names` names them.
const Secrets = [5]?[]const u8;
const secret_names = [5][]const u8{ "early_write", "hs_read", "hs_write", "app_read", "app_write" };

/// One connection as recorded: `log` is frames in the order they went, the
/// level octet with 0x80 for the client's.
const Recorded = struct {
    entropy: [Client.Options.entropy_len]u8,
    log: []const u8,
    secrets: Secrets,
    exporter: [32]u8,
    want: Want,
};

pub const Tally = struct { cases: usize = 0, surprises: usize = 0 };

fn sendFrame(w: *std.Io.Writer, kind: u8, data: []const u8) !void {
    try w.writeByte(kind);
    try w.writeInt(u32, @intCast(data.len), .big);
    try w.writeAll(data);
}

fn logFrame(arena: std.mem.Allocator, log: *std.ArrayList(u8), kind: u8, data: []const u8) !void {
    var h: [5]u8 = undefined;
    h[0] = kind;
    std.mem.writeInt(u32, h[1..5], @intCast(data.len), .big);
    try log.appendSlice(arena, &h);
    try log.appendSlice(arena, data);
}

fn note(arena: std.mem.Allocator, slot: *?[]const u8, s: ?[]const u8) !void {
    if (slot.* == null) if (s) |x| {
        slot.* = try arena.dupe(u8, x);
    };
}

fn echConfig(arena: std.mem.Allocator) ![]const u8 {
    const public = std.crypto.dh.X25519.recoverPublicKey(ech_private);
    const contents = try std.mem.concat(arena, u8, &.{ "\x09\x00\x20\x00\x20", &public, "\x00\x04\x00\x01\x00\x01\x00", &.{ech_public_name.len}, ech_public_name, "\x00\x00" });
    return std.mem.concat(arena, u8, &.{ "\xfe\x0d\x00", &.{@intCast(contents.len)}, contents });
}

/// `row` against `exe`; what the server saw is checked on the way.
fn runRow(io: std.Io, arena: std.mem.Allocator, exe: []const u8, row: *const Row) ![]Recorded {
    var argv: std.ArrayList([]const u8) = .empty;
    try argv.appendSlice(arena, &.{ exe, "-cert", ".zig-cache/interop-tlsclient/quic-chain.pem", "-key", testdata ++ "leaf.key.pem", "-tp", std.fmt.comptimePrint("{x}", .{server_tp}) });
    try argv.appendSlice(arena, row.args);
    const config = try echConfig(arena);
    if (row.ech) try argv.appendSlice(arena, &.{ "-ech-config", try arena.print("{x}", .{config}), "-ech-key", std.fmt.comptimePrint("{x}", .{&ech_private}) });
    var child = try std.process.spawn(io, .{ .argv = argv.items, .stdin = .pipe, .stdout = .pipe, .stderr = .inherit });
    defer child.kill(io);
    var in_buf: [4096]u8 = undefined;
    var out_buf: [64 * 1024]u8 = undefined;
    var to = child.stdin.?.writer(io, &in_buf);
    var from = child.stdout.?.reader(io, &out_buf);

    const cwd = std.Io.Dir.cwd();
    var bundle: std.crypto.Certificate.Bundle = .empty;
    try bundle.addCertsFromFilePath(arena, io, std.Io.Clock.real.now(io), cwd, testdata ++ "root.pem");
    var lock: std.Io.RwLock = .init;
    var pair: tlsclient.ClientKeyPair = undefined;
    try pair.fromPem(arena, try cwd.readFileAlloc(io, testdata ++ "client-p256.pem", arena, .limited(1 << 16)), try cwd.readFileAlloc(io, testdata ++ "client-p256.key.der", arena, .limited(1 << 16)), null);
    var storage: [1]Client.ClientSession = undefined;
    var cache: Client.SessionCache = .init(&storage, null);
    const ech_list = try std.mem.concat(arena, u8, &.{ &.{ 0, @intCast(config.len) }, config });

    var done: std.ArrayList(Recorded) = .empty;
    for (row.want, 0..) |want, i| {
        var rec: Recorded = .{ .entropy = undefined, .log = "", .secrets = @splat(null), .exporter = undefined, .want = want };
        var h: [64]u8 = undefined;
        for (0..rec.entropy.len / 48) |k| {
            std.crypto.hash.sha2.Sha512.hash(try arena.print("{s} {d} {d}", .{ row.name, i, k }), &h, .{});
            rec.entropy[48 * k ..][0..48].* = h[0..48].*;
        }
        var options: quic.Options = .{
            .host = .{ .explicit = host },
            .ca = .{ .bundle = .{ .gpa = arena, .io = io, .lock = &lock, .bundle = &bundle } },
            .alpn_protocols = &.{"h3"},
            .transport_parameters = client_tp,
            .client_auth = if (row.client_cert) pair.clientAuth() else null,
            .session_cache = &cache,
            .early_data = row.early,
            .ech_config_list = if (row.ech) ech_list else null,
            .realtime_now = .{ .nanoseconds = @as(i96, clock_s) * std.time.ns_per_s },
            .entropy = &rec.entropy,
        };
        const c = try arena.create(quic.QuicClient);
        try c.initInto(&options, .{ .in = try arena.alloc(u8, quic.default_input_len), .out = try arena.alloc(u8, quic.QuicClient.outputLen(&options)) });
        defer c.deinit();
        var log: std.ArrayList(u8) = .empty;
        // The server's report, checked when the connection stands.
        var theirs: Secrets = @splat(null);
        var peer_tp = false;
        var report: []const u8 = "";
        // Its first turn says nothing.
        while (true) {
            // The server's turn.
            while (true) {
                const kind = try from.interface.takeByte();
                const data = try from.interface.readAlloc(arena, try from.interface.takeInt(u32, .big));
                if (kind == frame_idle) break;
                if (kind == frame_report) {
                    var it = std.mem.tokenizeScalar(u8, data, ' ');
                    const what = it.next().?;
                    if (std.mem.eql(u8, what, "secret")) {
                        const dir = it.next().?;
                        const level = it.next().?[0] - '0';
                        const suite = try std.fmt.parseInt(u16, it.next().?, 16);
                        if (level == 3 and suite != @backingInt(c.cipherSuite().?)) return error.Suite;
                        const bytes = try arena.alloc(u8, it.peek().?.len / 2);
                        _ = try std.fmt.hexToBytes(bytes, it.next().?);
                        const slot: usize = switch (level) {
                            1 => 0,
                            2 => if (dir[0] == 'w') 1 else 2,
                            3 => if (dir[0] == 'w') 3 else 4,
                            else => return error.BadReport,
                        };
                        theirs[slot] = bytes;
                    } else if (std.mem.eql(u8, what, "peer_tp")) {
                        peer_tp = std.mem.eql(u8, it.next().?, std.fmt.comptimePrint("{x}", .{client_tp}));
                    } else if (std.mem.eql(u8, what, "done")) {
                        report = data;
                    } else {
                        std.debug.print("{s}: Go: {s}\n", .{ row.name, data });
                        return error.ServerRefused;
                    }
                    continue;
                }
                try logFrame(arena, &log, kind, data);
                _ = c.feed(@fromBackingInt(@intCast(kind)), data) catch |e| {
                    std.debug.print("{s}: connection {d}: {t} at level {d}\n", .{ row.name, i, e, kind });
                    return e;
                };
                try note(arena, &rec.secrets[1], c.secret(.read, .handshake));
                try note(arena, &rec.secrets[2], c.secret(.write, .handshake));
                try note(arena, &rec.secrets[3], c.secret(.read, .application));
                try note(arena, &rec.secrets[4], c.secret(.write, .application));
            }
            // Ours.
            try note(arena, &rec.secrets[0], c.secret(.write, .early));
            var said = false;
            while (c.output()) |o| {
                try logFrame(arena, &log, 0x80 | @as(u8, @backingInt(o.level)), o.data);
                try sendFrame(&to.interface, @backingInt(o.level), o.data);
                c.discardOutput(o.data.len);
                said = true;
            }
            if (!said) break;
            try to.interface.flush();
        }
        try sendFrame(&to.interface, frame_next, "");
        try to.interface.flush();

        rec.log = log.items;
        try c.exportKeyingMaterial(ekm_label, "context", &rec.exporter);
        const line = try arena.print("done h3 {} {} {d} {x}", .{ want.resumed, want.retry, want.certs, &rec.exporter });
        if (!std.mem.eql(u8, line, report)) {
            std.debug.print("{s}: connection {d}: the server says \"{s}\", wanted \"{s}\"\n", .{ row.name, i, report, line });
            return error.Disagree;
        }
        if (!peer_tp or !std.mem.eql(u8, c.peerTransportParameters().?, server_tp)) return error.TransportParameters;
        if (c.didResume() != want.resumed or !std.meta.eql(c.earlyDataAccepted(), want.early)) return error.Disagree;
        for (secret_names, 0..) |name, k| {
            // The server has the early secret only when it takes 0-RTT.
            const needed = k != 0 or (want.early orelse false);
            if (!needed and theirs[k] == null) continue;
            if (theirs[k] == null or rec.secrets[k] == null or !std.mem.eql(u8, theirs[k].?, rec.secrets[k].?)) {
                std.debug.print("{s}: connection {d}: {s} differs\n", .{ row.name, i, name });
                return error.Secrets;
            }
        }
        try done.append(arena, rec);
    }
    return done.items;
}

fn writeHex(w: *std.Io.Writer, bytes: []const u8) !void {
    var i: usize = 0;
    while (i < bytes.len) : (i += 64) {
        const part = bytes[i..@min(i + 64, bytes.len)];
        try w.print("{s}\"{x}\"{s}\n", .{ if (i == 0) " " else "                    ", part, if (i + 64 < bytes.len) " ++" else "," });
    }
}

fn writeVectors(io: std.Io, arena: std.mem.Allocator, go: []const u8, done: []const []Recorded) !void {
    var out: std.Io.Writer.Allocating = .init(arena);
    const w = &out.writer;
    const config = try echConfig(arena);
    try w.print(
        \\// SPDX-License-Identifier: MIT
        \\
        \\//! Connections of `QuicClient` to Go's `tls.QUICServer`, written by
        \\//! `zig build interop-tlsclient -- --quic-capture` ({s}). Not edited by hand.
        \\
        \\pub const Conn = struct {{
        \\    /// `quic.Options.entropy`, hex, as everything below.
        \\    entropy: []const u8,
        \\    /// Frames in the order they went: the level (with 0x80 the client's),
        \\    /// a 4-octet length, the CRYPTO octets.
        \\    log: []const u8,
        \\    early_write: ?[]const u8 = null,
        \\    hs_read: []const u8,
        \\    hs_write: []const u8,
        \\    app_read: []const u8,
        \\    app_write: []const u8,
        \\    exporter: []const u8,
        \\    resumed: bool = false,
        \\    early: ?bool = null,
        \\}};
        \\
        \\pub const Case = struct {{
        \\    name: []const u8,
        \\    client_cert: bool = false,
        \\    early_data: bool = false,
        \\    ech: bool = false,
        \\    conns: []const Conn,
        \\}};
        \\
        \\pub const clock_s = {d};
        \\pub const exporter_label = "{s}";
        \\pub const client_tp = "{x}";
        \\pub const server_tp = "{x}";
        \\/// The client's ECHConfigList, for the `ech` cases.
        \\pub const ech_list = "00{x}{x}";
        \\
        \\pub const cases = [_]Case{{
        \\
    , .{ go, clock_s, ekm_label, client_tp, server_tp, &[1]u8{@intCast(config.len)}, config });
    for (rows, done) |row, conns| {
        try w.print("    // {s}\n    .{{\n        .name = \"{s}\",\n", .{ row.why, row.name });
        inline for (.{ .{ "client_cert", row.client_cert }, .{ "early_data", row.early }, .{ "ech", row.ech } }) |f| if (f[1]) try w.print("        .{s} = true,\n", .{f[0]});
        try w.writeAll("        .conns = &.{\n");
        for (conns) |r| {
            try w.writeAll("            .{\n                .entropy =");
            try writeHex(w, &r.entropy);
            try w.writeAll("                .log =");
            try writeHex(w, r.log);
            for (secret_names, r.secrets) |name, s| if (s) |x| try w.print("                .{s} = \"{x}\",\n", .{ name, x });
            try w.print("                .exporter = \"{x}\",\n", .{&r.exporter});
            if (r.want.resumed) try w.writeAll("                .resumed = true,\n");
            if (r.want.early) |e| try w.print("                .early = {},\n", .{e});
            try w.writeAll("            },\n");
        }
        try w.writeAll("        },\n    },\n");
    }
    try w.writeAll("};\n");
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = vectors_path, .data = out.written() });
}

/// Builds the server and runs the rows a filter names (all without filters).
/// `abs` is the work directory; `go` the toolchain the environment selects.
pub fn run(io: std.Io, arena: std.mem.Allocator, env_map: *const std.process.Environ.Map, abs: []const u8, go: []const u8, filters: []const [:0]const u8, capture: bool, w: *std.Io.Writer) !Tally {
    var tally: Tally = .{};
    const exe = try arena.print("{s}/go_quic_server", .{abs});
    const build = try std.process.run(arena, io, .{ .argv = &.{ "go", "build", "-o", exe, "." }, .environ_map = env_map, .cwd = .{ .path = go_dir } });
    if (build.term != .exited or build.term.exited != 0) {
        std.debug.print("interop-tlsclient: go build of the QUIC server failed:\n{s}\n", .{build.stderr});
        return .{ .cases = 1, .surprises = 1 };
    }
    // The leaf with its intermediate, as a server sends them.
    const cwd = std.Io.Dir.cwd();
    const chain = try std.mem.concat(arena, u8, &.{
        try cwd.readFileAlloc(io, testdata ++ "leaf.pem", arena, .limited(1 << 16)),
        try cwd.readFileAlloc(io, testdata ++ "inter.pem", arena, .limited(1 << 16)),
    });
    try cwd.writeFile(io, .{ .sub_path = ".zig-cache/interop-tlsclient/quic-chain.pem", .data = chain });
    var done: std.ArrayList([]Recorded) = .empty;
    for (&rows) |*row| {
        if (filters.len != 0) {
            var hit = false;
            for (filters) |f| hit = hit or std.mem.find(u8, row.name, f) != null;
            if (!hit) continue;
        }
        tally.cases += 1;
        const r = runRow(io, arena, exe, row) catch |e| {
            tally.surprises += 1;
            try w.print("SURPRISE {s} ({s}): {t}\n", .{ row.name, row.why, e });
            continue;
        };
        try done.append(arena, r);
    }
    if (capture and tally.surprises == 0 and done.items.len == rows.len) {
        try writeVectors(io, arena, go, done.items);
        try w.print("wrote {s}\n", .{vectors_path});
    }
    return tally;
}
