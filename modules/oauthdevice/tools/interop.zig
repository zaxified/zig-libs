// SPDX-License-Identifier: MIT

//! LIVE differential oracle for `oauthdevice`: libpq's built-in OAuth device
//! flow (`libpq-oauth` 19.0, the module's reference, over libcurl), driven by
//! `psql` in a container built from `tools/libpq-oauth.Containerfile`. A
//! PROGRAM, not a test:
//!
//!     zig build interop-oauthdevice                # re-take, fail if the committed transcript differs
//!     zig build interop-oauthdevice -- --capture   # ...and rewrite it
//!
//! Each case is a provider's behaviour (`cases`): its discovery document,
//! its answer to the device authorization request, its answers to the token
//! polls. Both clients run the whole flow against the same stand-in provider
//! (`Provider`, an HTTP/1.1 server written here, plain http on 127.0.0.1 --
//! `PGOAUTHDEBUG=UNSAFE` for libpq, `allow_http` for this module):
//!
//!   - libpq: `psql` connects to a stand-in PostgreSQL server (`PgFake`)
//!     that offers OAUTHBEARER, hands out the discovery URI on the first
//!     connection and records the bearer token of the second;
//!   - this module: `oauthdevice.token` with the same issuer, discovery URI,
//!     client id, secret and scope.
//!
//! Compared: every request the provider received (method, path,
//! Authorization, Content-Type, the body byte for byte), the prompt (libpq's
//! text on psql's stderr against `Prompt.write`), and the outcome -- the same
//! token, or libpq's error message equal to `Diagnostic.message()`. The
//! transcript of libpq's side for every case is
//! `src/testdata/libpq_flows.txt` -- the case's inputs, each request libpq
//! sent with the provider's answer (`<- status TAB content-type TAB body`), its
//! prompt and its outcome -- which `src/libpq_replay_test.zig` replays
//! against this module with no container and no waiting.
//!
//! ## What it needs
//!
//!   - `podman` (rootless) and the image, built once (PGDG's `libpq-oauth`
//!     package at the version of the pinned image's `libpq5`; nothing is
//!     compiled) -- this program builds it when it is missing:
//!
//!         podman build -t localhost/zig-libs-libpq-oauth:19.0-2 \
//!             -f modules/oauthdevice/tools/libpq-oauth.Containerfile modules/oauthdevice/tools
//!
//!   The container runs `psql` with `--network host`; libpq and libcurl are
//!   black boxes (PostgreSQL License, curl licence), nothing of them is
//!   distributed with the module, and nothing they printed is copied except
//!   the transcript (requests, prompt, outcome).

const std = @import("std");
const oauthdevice = @import("oauthdevice");
const http = @import("http");

const Alloc = std.mem.Allocator;
const net = std.Io.net;

const image = "localhost/zig-libs-libpq-oauth:19.0-2";
const containerfile = "modules/oauthdevice/tools/libpq-oauth.Containerfile";
const containerdir = "modules/oauthdevice/tools";
const want_version = "libpq-oauth:amd64 19.0-2.pgdg13+1";
const transcript_path = "modules/oauthdevice/src/testdata/libpq_flows.txt";
const work_dir = ".zig-cache/oauthdevice-interop";
const peer_timeout: std.Io.Timeout = .{ .duration = .{ .raw = .fromSeconds(120), .clock = .awake } };

// ── the cases ────────────────────────────────────────────────────────────────

/// One answer of the provider. `{base}` in a body is replaced by the
/// provider's `http://127.0.0.1:<port>`.
const Answer = struct {
    status: u16 = 200,
    ctype: ?[]const u8 = "application/json",
    body: []const u8,
};

pub const Case = struct {
    name: []const u8,
    discovery: Answer = .{ .body = disc_ok },
    device: Answer = .{ .body = dev_ok },
    /// Token answers in order; the last one repeats.
    polls: []const Answer = &.{.{ .body = tok_ok }},
    secret: ?[]const u8 = null,
    /// `oauth_scope` given to libpq (and to this module); null = the
    /// server's scope (`db openid`), as libpq takes it.
    scope: ?[]const u8 = null,
};

const disc_ok =
    \\{"issuer":"{base}","token_endpoint":"{base}/token","device_authorization_endpoint":"{base}/device","grant_types_supported":["authorization_code","urn:ietf:params:oauth:grant-type:device_code"]}
;
const dev_ok =
    \\{"device_code":"dc-1","user_code":"ABCD-EFGH","verification_uri":"{base}/activate","expires_in":600,"interval":1}
;
const tok_ok =
    \\{"access_token":"tok-1","token_type":"Bearer","expires_in":3600}
;
const pending = Answer{ .status = 400, .body = "{\"error\":\"authorization_pending\"}" };

fn rep(comptime c: u8, comptime n: usize) *const [n]u8 {
    comptime {
        const b: [n]u8 = @splat(c);
        return &b;
    }
}
const deep = "{\"x\":" ++ rep('[', 15) ++ rep(']', 15) ++ ",\"access_token\":\"tok-deep\",\"token_type\":\"Bearer\"}";
const too_deep = "{\"x\":" ++ rep('[', 16) ++ rep(']', 16) ++ ",\"access_token\":\"tok-deep\",\"token_type\":\"Bearer\"}";

pub const cases = [_]Case{
    .{ .name = "pending-twice-then-token", .polls = &.{ pending, pending, .{ .body = tok_ok } } },
    .{ .name = "token-at-once" },
    .{ .name = "slow-down", .polls = &.{ .{ .status = 400, .body = "{\"error\":\"slow_down\"}" }, .{ .body = tok_ok } } },
    .{ .name = "access-denied-described", .polls = &.{.{ .status = 400, .body = "{\"error\":\"access_denied\",\"error_description\":\"the user said no\"}" }} },
    .{ .name = "access-denied-bare", .polls = &.{.{ .status = 400, .body = "{\"error\":\"access_denied\"}" }} },
    .{ .name = "expired-token", .polls = &.{ pending, .{ .status = 400, .body = "{\"error\":\"expired_token\",\"error_description\":\"too slow\"}" } } },
    .{ .name = "401-no-secret", .polls = &.{.{ .status = 401, .body = "{\"error\":\"invalid_client\"}" }} },
    .{ .name = "401-with-secret", .secret = "s3cr:t/&+ x", .polls = &.{.{ .status = 401, .body = "{\"error\":\"invalid_client\"}" }} },
    .{ .name = "secret-basic", .secret = "s3cr:t/&+ x" },
    .{ .name = "scope-given", .scope = "openid email" },
    .{ .name = "issuer-mismatch", .discovery = .{ .body = "{\"issuer\":\"{base}/other\",\"token_endpoint\":\"{base}/token\",\"device_authorization_endpoint\":\"{base}/device\"}" } },
    .{ .name = "no-device-endpoint", .discovery = .{ .body = "{\"issuer\":\"{base}\",\"token_endpoint\":\"{base}/token\"}" } },
    .{ .name = "discovery-404", .discovery = .{ .status = 404, .body = "{}" } },
    .{ .name = "discovery-html", .discovery = .{ .ctype = "text/html", .body = disc_ok } },
    .{ .name = "discovery-no-ctype", .discovery = .{ .ctype = null, .body = disc_ok } },
    .{ .name = "discovery-duplicate", .discovery = .{ .body = "{\"issuer\":\"{base}\",\"issuer\":\"{base}\",\"token_endpoint\":\"{base}/token\",\"device_authorization_endpoint\":\"{base}/device\"}" } },
    .{ .name = "discovery-wrong-type", .discovery = .{ .body = "{\"issuer\":\"{base}\",\"token_endpoint\":7,\"device_authorization_endpoint\":\"{base}/device\"}" } },
    .{ .name = "discovery-not-object", .discovery = .{ .body = "[1]" } },
    .{ .name = "discovery-not-json", .discovery = .{ .body = "{\"issuer\":" } },
    .{ .name = "grant-types-without-device", .discovery = .{ .body = "{\"issuer\":\"{base}\",\"token_endpoint\":\"{base}/token\",\"device_authorization_endpoint\":\"{base}/device\",\"grant_types_supported\":[\"authorization_code\"]}" } },
    .{ .name = "device-refused", .device = .{ .status = 400, .body = "{\"error\":\"invalid_scope\",\"error_description\":\"no such scope\"}" } },
    .{ .name = "device-401", .device = .{ .status = 401, .body = "{\"error\":\"invalid_client\"}" } },
    .{ .name = "device-500", .device = .{ .status = 500, .body = "{}" } },
    .{ .name = "device-no-user-code", .device = .{ .body = "{\"device_code\":\"dc-1\",\"verification_uri\":\"{base}/activate\",\"expires_in\":600,\"interval\":1}" } },
    .{ .name = "device-verification-url", .device = .{ .body = "{\"device_code\":\"dc-1\",\"user_code\":\"U-1\",\"verification_url\":\"{base}/act\",\"expires_in\":600,\"interval\":1}" } },
    .{ .name = "device-no-verification", .device = .{ .body = "{\"device_code\":\"dc-1\",\"user_code\":\"U-1\",\"expires_in\":600,\"interval\":1}" } },
    .{ .name = "device-complete-uri", .device = .{ .body = "{\"device_code\":\"dc-1\",\"user_code\":\"U-1\",\"verification_uri\":\"{base}/act\",\"verification_uri_complete\":\"{base}/act?c=U-1\",\"expires_in\":600,\"interval\":1}" } },
    .{ .name = "device-interval-fraction", .device = .{ .body = "{\"device_code\":\"dc-1\",\"user_code\":\"U-1\",\"verification_uri\":\"{base}/act\",\"expires_in\":1.9,\"interval\":0.4}" }, .polls = &.{ pending, .{ .body = tok_ok } } },
    .{ .name = "device-interval-string", .device = .{ .body = "{\"device_code\":\"dc-1\",\"user_code\":\"U-1\",\"verification_uri\":\"{base}/act\",\"expires_in\":600,\"interval\":\"1\"}" } },
    .{ .name = "device-escapes", .device = .{ .body = "{\"note\":\"a\\\"b\\\\c\\/d\\u00e9\",\"device_code\":\"dc\\/1\",\"user_code\":\"A\\u0042C\",\"verification_uri\":\"{base}\\/act\",\"expires_in\":600,\"interval\":1}" } },
    .{ .name = "token-500", .polls = &.{.{ .status = 500, .body = "{}" }} },
    .{ .name = "token-no-type", .polls = &.{.{ .body = "{\"access_token\":\"tok-1\"}" }} },
    .{ .name = "token-ctype-charset", .polls = &.{.{ .ctype = "application/json; charset=utf-8", .body = tok_ok }} },
    .{ .name = "token-ctype-case", .polls = &.{.{ .ctype = "Application/JSON", .body = tok_ok }} },
    .{ .name = "token-ctype-jsonp", .polls = &.{.{ .ctype = "application/jsonp", .body = tok_ok }} },
    .{ .name = "token-nested-16", .polls = &.{.{ .body = deep }} },
    .{ .name = "token-nested-17", .polls = &.{.{ .body = too_deep }} },
    .{ .name = "token-error-unknown", .polls = &.{.{ .status = 400, .body = "{\"error\":\"invalid_grant\",\"error_uri\":\"{base}/e\"}" }} },
    .{ .name = "token-error-not-json", .polls = &.{.{ .status = 400, .body = "oops" }} },
};

pub fn main(init: std.process.Init) !u8 {
    const gpa = init.gpa;
    const io = init.io;
    const env = init.environ_map;
    var capture = false;
    var only: ?[]const u8 = null;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |a| {
        if (std.mem.eql(u8, a, "--capture")) capture = true else if (std.mem.eql(u8, a, "--only")) {
            only = args.next() orelse return usage();
        } else return usage();
    }

    std.debug.print("interop-oauthdevice: step preflight\n", .{});
    const pv = run(gpa, io, env, &.{ "podman", "--version" }) catch {
        std.debug.print("interop-oauthdevice: podman is required (see the header of tools/interop.zig)\n", .{});
        return 2;
    };
    gpa.free(pv);
    if (run(gpa, io, env, &.{ "podman", "image", "exists", image })) |o| gpa.free(o) else |_| {
        std.debug.print("interop-oauthdevice: building {s}\n", .{image});
        gpa.free(try run(gpa, io, env, &.{ "podman", "build", "-q", "-t", image, "-f", containerfile, containerdir }));
    }
    {
        const v = try run(gpa, io, env, &.{ "podman", "run", "--rm", "--network", "none", "--entrypoint", "dpkg", image, "-l", "libpq-oauth" });
        defer gpa.free(v);
        if (std.mem.find(u8, v, "19.0-2.pgdg13+1") == null) {
            std.debug.print("interop-oauthdevice: the image's libpq-oauth is not 19.0-2.pgdg13+1:\n{s}\n", .{v});
            return 1;
        }
    }

    var arena_state = std.heap.ArenaAllocator.init(gpa);
    defer arena_state.deinit();
    const a = arena_state.allocator();

    var provider = try Provider.start(io);
    defer provider.stop(io);
    var pgfake = try PgFake.start(io, provider.port());
    defer pgfake.stop(io);

    var transcript: std.Io.Writer.Allocating = .init(a);
    var failures: usize = 0;
    var ran: usize = 0;
    for (&cases) |*c| {
        if (only) |o| if (!std.mem.eql(u8, o, c.name)) continue;
        ran += 1;
        std.debug.print("interop-oauthdevice: case {s}\n", .{c.name});

        // libpq.
        provider.reset(c);
        pgfake.reset();
        const conninfo = try std.fmt.allocPrint(a, "host=127.0.0.1 port={d} user=u dbname=d sslmode=disable gssencmode=disable oauth_issuer={s} oauth_client_id=cid-1{s}{s}{s}{s}", .{
            pgfake.port(),                                         provider.base(),
            if (c.secret != null) " oauth_client_secret=" else "", if (c.secret) |s| try connQuote(a, s) else "",
            if (c.scope != null) " oauth_scope=" else "",          if (c.scope) |s| try connQuote(a, s) else "",
        });
        const r = try std.process.run(a, io, .{
            .argv = &.{ "podman", "run", "--rm", "--network", "host", "-e", "PGOAUTHDEBUG=UNSAFE", "-e", "PGCONNECT_TIMEOUT=60", "--entrypoint", "psql", image, "-X", "-w", conninfo, "-c", "\\q" },
            .environ_map = env,
            .timeout = peer_timeout,
        });
        const libpq: Outcome = .{
            .requests = try a.dupe(u8, provider.record()),
            .prompt = try promptLine(a, r.stderr),
            .result = if (pgfake.token()) |t| try std.fmt.allocPrint(a, "token {s}", .{t}) else try libpqError(a, r.stderr),
        };

        // This module.
        provider.reset(c);
        const ours = try runOurs(a, io, c, provider.base());

        try transcript.writer.print("case {s}\ninput secret={s} scope={s}\n", .{ c.name, c.secret orelse "-", c.scope orelse "db openid" });
        try libpq.write(&transcript.writer);
        const same_flow = std.mem.eql(u8, libpq.requests, ours.requests) and std.mem.eql(u8, libpq.prompt, ours.prompt);
        if (same_flow and jsonSyntaxText(libpq.result, ours.result)) {
            x_json_syntax_text += 1;
            continue;
        }
        if (!same_flow or !std.mem.eql(u8, libpq.result, ours.result)) {
            failures += 1;
            std.debug.print("DIFF {s}\n--- libpq\n", .{c.name});
            var ew: std.Io.Writer.Allocating = .init(a);
            try libpq.write(&ew.writer);
            std.debug.print("{s}--- ours\n", .{ew.written()});
            ew = .init(a);
            try ours.write(&ew.writer);
            std.debug.print("{s}--- psql stderr\n{s}\n", .{ ew.written(), r.stderr });
        }
    }
    if (only == null) failures += try settle(gpa, io, capture, transcript_path, transcript.written());
    std.debug.print("interop-oauthdevice: {d} cases; divergences (documented): x_json_syntax_text={d}; {s} ({d} failure(s))\n", .{ ran, x_json_syntax_text, if (failures == 0) "OK" else "FAILED", failures });
    return if (failures == 0) 0 else 1;
}

var x_json_syntax_text: usize = 0;

/// The one documented difference (SPEC.md § Anchoring): for text that is not
/// JSON, libpq prints its JSON lexer's message (`The input string ended
/// unexpectedly.`, `Token "oops" is invalid.`, ...), this module says `the
/// response is not JSON` -- the same refusal at the same step, the same
/// context before the colon.
fn jsonSyntaxText(theirs: []const u8, ours: []const u8) bool {
    const tail = ": the response is not JSON";
    if (!std.mem.startsWith(u8, theirs, "error ") or !std.mem.endsWith(u8, ours, tail)) return false;
    const ctx = ours[0 .. ours.len - tail.len + 2]; // "error <context>: "
    return std.mem.startsWith(u8, theirs, ctx) and !std.mem.eql(u8, theirs, ours);
}

fn usage() u8 {
    std.debug.print("interop-oauthdevice: arguments: [--capture] [--only <case>]\n", .{});
    return 2;
}

/// What a client did in one case. `requests`' lines use the provider's port;
/// the transcript replaces `http://127.0.0.1:<port>` with `{base}`.
const Outcome = struct {
    requests: []const u8,
    prompt: []const u8,
    result: []const u8,

    fn write(o: Outcome, w: *std.Io.Writer) !void {
        try w.writeAll(o.requests);
        try w.print("prompt {s}\nresult {s}\n", .{ o.prompt, o.result });
    }
};

fn connQuote(a: Alloc, s: []const u8) ![]const u8 {
    var w: std.Io.Writer.Allocating = .init(a);
    try w.writer.writeByte('\'');
    for (s) |b| {
        if (b == '\'' or b == '\\') try w.writer.writeByte('\\');
        try w.writer.writeByte(b);
    }
    try w.writer.writeByte('\'');
    return w.written();
}

/// libpq's prompt on stderr ("Visit … and enter the code: …"), or `-`.
fn promptLine(a: Alloc, stderr: []const u8) ![]const u8 {
    var it = std.mem.splitScalar(u8, stderr, '\n');
    while (it.next()) |l| if (std.mem.startsWith(u8, l, "Visit ")) return a.dupe(u8, l);
    return "-";
}

/// psql's `psql: error: connection to server at "127.0.0.1", port N failed: <msg>`
/// → `error <msg>` (the message to its end, newlines kept as `\n`).
fn libpqError(a: Alloc, stderr: []const u8) ![]const u8 {
    const key = " failed: ";
    const at = std.mem.find(u8, stderr, key) orelse return std.fmt.allocPrint(a, "error ?? {f}", .{std.zig.fmtString(stderr)});
    const msg = std.mem.trimEnd(u8, stderr[at + key.len ..], "\n");
    return std.fmt.allocPrint(a, "error {f}", .{std.zig.fmtString(msg)});
}

const OurPrompt = struct {
    a: Alloc,
    line: []const u8 = "-",
    fn show(ctx: ?*anyopaque, p: oauthdevice.Prompt) error{Declined}!void {
        const self: *OurPrompt = @ptrCast(@alignCast(ctx.?));
        var w: std.Io.Writer.Allocating = .init(self.a);
        p.write(&w.writer) catch return error.Declined;
        self.line = std.mem.trimEnd(u8, w.written(), "\n");
    }
};

fn runOurs(a: Alloc, io: std.Io, c: *const Case, base: []const u8) !Outcome {
    var client = http.Client.init(io, a, .{});
    defer client.deinit();
    var pr: OurPrompt = .{ .a = a };
    var diag: oauthdevice.Diagnostic = .{};
    const scope = c.scope orelse "db openid";
    const result: []const u8 = if (oauthdevice.token(&client, a, .{
        .issuer = base,
        .discovery_uri = try std.fmt.allocPrint(a, "{s}/.well-known/openid-configuration", .{base}),
        .client_id = "cid-1",
        .client_secret = c.secret,
        .scope = scope,
        .prompt = .{ .ctx = &pr, .show = OurPrompt.show },
        .allow_http = true,
        .io = io,
    }, &diag)) |t| try std.fmt.allocPrint(a, "token {s}", .{t}) else |e| switch (e) {
        error.OutOfMemory, error.Canceled => return e,
        else => try std.fmt.allocPrint(a, "error {f}", .{std.zig.fmtString(diag.message())}),
    };
    return .{ .requests = try a.dupe(u8, current_provider.?.record()), .prompt = pr.line, .result = result };
}

var current_provider: ?*Provider = null;

// ── the provider ─────────────────────────────────────────────────────────────

/// HTTP/1.1, one request per connection (`Connection: close`), answers from
/// the current case; records each request as text lines. Written here, not
/// with the `http` module this module uses.
const Provider = struct {
    server: net.Server,
    task: ?std.Io.Future(void) = null,
    case: ?*const Case = null,
    polls: usize = 0,
    log: std.ArrayList(u8) = .empty,
    arena: std.heap.ArenaAllocator,
    base_buf: [64]u8 = undefined,
    base_len: usize = 0,
    mu: std.Io.Mutex = .init,

    fn start(io: std.Io) !*Provider {
        const p = try std.heap.page_allocator.create(Provider);
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        p.* = .{ .server = try addr.listen(io, .{ .reuse_address = true }), .arena = .init(std.heap.page_allocator) };
        p.base_len = (try std.fmt.bufPrint(&p.base_buf, "http://127.0.0.1:{d}", .{p.port()})).len;
        p.task = try io.concurrent(serve, .{ p, io });
        current_provider = p;
        return p;
    }
    fn stop(p: *Provider, io: std.Io) void {
        if (p.task) |*t| t.cancel(io);
        p.server.deinit(io);
        p.arena.deinit();
        std.heap.page_allocator.destroy(p);
    }
    fn port(p: *const Provider) u16 {
        return p.server.socket.address.getPort();
    }
    fn base(p: *const Provider) []const u8 {
        return p.base_buf[0..p.base_len];
    }
    fn reset(p: *Provider, c: *const Case) void {
        p.case = c;
        p.polls = 0;
        p.log = .empty;
    }
    fn record(p: *const Provider) []const u8 {
        return p.log.items;
    }
    fn serve(p: *Provider, io: std.Io) void {
        while (true) {
            const conn = p.server.accept(io) catch return;
            p.handle(io, conn) catch {};
            conn.close(io);
        }
    }
    fn handle(p: *Provider, io: std.Io, conn: net.Stream) !void {
        const a = p.arena.allocator();
        var rb: [1 << 16]u8 = undefined;
        var wb: [1 << 12]u8 = undefined;
        var rd = conn.reader(io, &rb);
        var wr = conn.writer(io, &wb);
        const in = &rd.interface;
        const line = std.mem.trimEnd(u8, try in.takeDelimiterInclusive('\n'), "\r\n");
        var parts = std.mem.splitScalar(u8, line, ' ');
        const method = try a.dupe(u8, parts.first());
        const target = try a.dupe(u8, parts.next() orelse return error.BadRequest);
        var auth: []const u8 = "-";
        var ctype: []const u8 = "-";
        var length: usize = 0;
        while (true) {
            const h = std.mem.trimEnd(u8, try in.takeDelimiterInclusive('\n'), "\r\n");
            if (h.len == 0) break;
            const colon = std.mem.findScalar(u8, h, ':') orelse continue;
            const name = h[0..colon];
            const value = std.mem.trim(u8, h[colon + 1 ..], " \t");
            if (std.ascii.eqlIgnoreCase(name, "authorization")) auth = try a.dupe(u8, value);
            if (std.ascii.eqlIgnoreCase(name, "content-type")) ctype = try a.dupe(u8, value);
            if (std.ascii.eqlIgnoreCase(name, "content-length")) length = try std.fmt.parseInt(usize, value, 10);
        }
        const body = try a.dupe(u8, try in.take(length));
        try p.log.print(a, "{s} {s} auth={s} ctype={s} body={s}\n", .{ method, target, auth, ctype, body });

        const c = p.case orelse return error.NoCase;
        const ans: Answer = if (std.mem.eql(u8, target, "/.well-known/openid-configuration"))
            c.discovery
        else if (std.mem.eql(u8, target, "/device"))
            c.device
        else if (std.mem.eql(u8, target, "/token")) blk: {
            const k = @min(p.polls, c.polls.len - 1);
            p.polls += 1;
            break :blk c.polls[k];
        } else .{ .status = 404, .body = "{}" };
        const out_body = try std.mem.replaceOwned(u8, a, ans.body, "{base}", p.base());
        try p.log.print(a, "<- {d}\t{s}\t{s}\n", .{ ans.status, ans.ctype orelse "-", out_body });
        const w = &wr.interface;
        try w.print("HTTP/1.1 {d} X\r\n", .{ans.status});
        if (ans.ctype) |ct| try w.print("Content-Type: {s}\r\n", .{ct});
        try w.print("Content-Length: {d}\r\nConnection: close\r\n\r\n", .{out_body.len});
        try w.writeAll(out_body);
        try w.flush();
    }
};

// ── the stand-in PostgreSQL server for libpq ─────────────────────────────────

/// Offers OAUTHBEARER. A connection without a token gets the discovery
/// error result naming the provider (RFC 7628 §3.2.2), then FATAL; one with
/// `auth=Bearer <t>` records `t` and gets AuthenticationOk + ReadyForQuery,
/// after which psql's `\q` terminates. Protocol messages written here by hand
/// (PostgreSQL protocol 3.0, SASL authentication).
const PgFake = struct {
    server: net.Server,
    task: ?std.Io.Future(void) = null,
    provider_port: u16,
    tok_buf: [256]u8 = undefined,
    tok_len: ?usize = null,

    fn start(io: std.Io, provider_port: u16) !*PgFake {
        const p = try std.heap.page_allocator.create(PgFake);
        const addr = try net.IpAddress.parse("127.0.0.1", 0);
        p.* = .{ .server = try addr.listen(io, .{ .reuse_address = true }), .provider_port = provider_port };
        p.task = try io.concurrent(serve, .{ p, io });
        return p;
    }
    fn stop(p: *PgFake, io: std.Io) void {
        if (p.task) |*t| t.cancel(io);
        p.server.deinit(io);
        std.heap.page_allocator.destroy(p);
    }
    fn port(p: *const PgFake) u16 {
        return p.server.socket.address.getPort();
    }
    fn reset(p: *PgFake) void {
        p.tok_len = null;
    }
    fn token(p: *const PgFake) ?[]const u8 {
        return if (p.tok_len) |n| p.tok_buf[0..n] else null;
    }
    fn serve(p: *PgFake, io: std.Io) void {
        while (true) {
            const conn = p.server.accept(io) catch return;
            p.handle(io, conn) catch {};
            conn.close(io);
        }
    }
    fn message(w: *std.Io.Writer, tag: u8, body: []const u8) !void {
        try w.writeByte(tag);
        try w.writeInt(u32, @intCast(body.len + 4), .big);
        try w.writeAll(body);
    }
    fn sasl(w: *std.Io.Writer, code: u32, data: []const u8) !void {
        var b: [1024]u8 = undefined;
        std.mem.writeInt(u32, b[0..4], code, .big);
        @memcpy(b[4..][0..data.len], data);
        try message(w, 'R', b[0 .. 4 + data.len]);
    }
    fn handle(p: *PgFake, io: std.Io, conn: net.Stream) !void {
        var rb: [8192]u8 = undefined;
        var wb: [4096]u8 = undefined;
        var r = conn.reader(io, &rb);
        var wr = conn.writer(io, &wb);
        const in = &r.interface;
        const out = &wr.interface;
        while (true) {
            const len = try in.takeInt(u32, .big);
            if (len < 8 or len > 10000) return error.BadStartup;
            const body = try in.take(len - 4);
            const code = std.mem.readInt(u32, body[0..4], .big);
            if (code == 80877103 or code == 80877104) { // SSLRequest, GSSENCRequest
                try out.writeByte('N');
                try out.flush();
                continue;
            }
            break;
        }
        try sasl(out, 10, "OAUTHBEARER\x00\x00");
        try out.flush();
        var discovery_sent = false;
        while (true) {
            const tag = try in.takeByte();
            const len = try in.takeInt(u32, .big);
            if (len < 4 or len > 10000) return error.BadMessage;
            const body = try in.take(len - 4);
            if (tag != 'p') return;
            if (discovery_sent) {
                try message(out, 'E', "SFATAL\x00VFATAL\x00C28000\x00MOAuth bearer authentication failed\x00\x00");
                try out.flush();
                return;
            }
            const key = "auth=Bearer ";
            if (std.mem.find(u8, body, key)) |at| {
                const rest = body[at + key.len ..];
                const end = std.mem.findScalar(u8, rest, 0x01) orelse rest.len;
                const n = @min(end, p.tok_buf.len);
                @memcpy(p.tok_buf[0..n], rest[0..n]);
                p.tok_len = n;
                try sasl(out, 12, ""); // SASLFinal, no data
                try sasl(out, 0, ""); // AuthenticationOk
                try message(out, 'S', "client_encoding\x00UTF8\x00");
                try message(out, 'S', "server_version\x0019.0\x00");
                try message(out, 'K', "\x00\x00\x00\x07\x01\x02\x03\x04");
                try message(out, 'Z', "I");
                try out.flush();
                _ = in.takeByte() catch {}; // Terminate, or the close
                return;
            }
            var jb: [256]u8 = undefined;
            const json = try std.fmt.bufPrint(&jb, "{{\"status\":\"invalid_token\",\"scope\":\"db openid\",\"openid-configuration\":\"http://127.0.0.1:{d}/.well-known/openid-configuration\"}}", .{p.provider_port});
            try sasl(out, 11, json);
            try out.flush();
            discovery_sent = true;
        }
    }
};

// ── plumbing ─────────────────────────────────────────────────────────────────

/// The transcript keeps `{base}` for the provider's address, so it does not
/// depend on the port.
fn settle(gpa: Alloc, io: std.Io, capture: bool, path: []const u8, data_port: []const u8) !usize {
    const base = current_provider.?.base();
    const data = try std.mem.replaceOwned(u8, gpa, data_port, base, "{base}");
    defer gpa.free(data);
    if (capture) {
        try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = path, .data = data });
        std.debug.print("interop-oauthdevice: wrote {s} ({d} bytes)\n", .{ path, data.len });
        return 0;
    }
    const committed = std.Io.Dir.cwd().readFileAlloc(io, path, gpa, .limited(16 << 20)) catch |e| {
        std.debug.print("interop-oauthdevice: {s}: {s} (run with --capture)\n", .{ path, @errorName(e) });
        return 1;
    };
    defer gpa.free(committed);
    if (std.mem.eql(u8, committed, data)) return 0;
    try std.Io.Dir.cwd().createDirPath(io, work_dir);
    try std.Io.Dir.cwd().writeFile(io, .{ .sub_path = work_dir ++ "/libpq_flows.txt", .data = data });
    std.debug.print("interop-oauthdevice: {s} differs from the live run (written to " ++ work_dir ++ "/libpq_flows.txt)\n", .{path});
    return 1;
}

fn run(gpa: Alloc, io: std.Io, env: *const std.process.Environ.Map, argv: []const []const u8) ![]u8 {
    const r = std.process.run(gpa, io, .{ .argv = argv, .environ_map = env, .timeout = peer_timeout }) catch |e| {
        std.debug.print("`{s} {s}`: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", @errorName(e) });
        return e;
    };
    defer gpa.free(r.stderr);
    switch (r.term) {
        .exited => |code| if (code == 0) return r.stdout,
        else => {},
    }
    std.debug.print("`{s} {s}` failed: {s}\n", .{ argv[0], if (argv.len > 1) argv[1] else "", r.stderr });
    gpa.free(r.stdout);
    return error.PeerCommandFailed;
}
