// SPDX-License-Identifier: MIT

//! Logins through the OAuth 2.0 API of a real server on this machine: the pages
//! are the server's, and `tools/browser.py` is the person who fills them in.
//!
//! THIS IS A PROGRAM, NOT A TEST. `tools/tuwunel.sh` and `tools/mas.sh` start a
//! server for it.
//!
//!   zig build interop-matrix-client -- <http://127.0.0.1:port> \
//!       <seconds an access token lives> <path of tools/browser.py>
//!
//! The server has the account `alice` with the password `pw-alice-long`.

const std = @import("std");
const matrix_client = @import("matrix-client");

const api = matrix_client.api;
const client = matrix_client.client;
const oauth = matrix_client.oauth;
const testing = std.testing;
const Client = client.Client;
const Refusal = client.Refusal;

const Live = struct {
    io: std.Io,
    gpa: std.mem.Allocator,
    browser_path: []const u8,
    /// Nothing in it is freed: the program is short.
    a: std.mem.Allocator,
    c: Client,
    m: oauth.Metadata,
    refusal: Refusal = .{ .status = 0 },
    stored: u32 = 0,
    /// For the prompt of the device grant.
    answer: enum { allow, deny } = .allow,
    prompted: u32 = 0,

    /// What the server said, for whoever reads the failure.
    fn tell(l: *const Live) void {
        std.debug.print("last refusal: {d} {s} {s}\n", .{ l.refusal.status, l.refusal.errcode, l.refusal.message });
    }

    fn store(ctx: ?*anyopaque, _: client.Session) void {
        const l: *Live = @ptrCast(@alignCast(ctx.?));
        l.stored += 1;
    }

    /// Where the user's browser ends up.
    fn browser(l: *Live, url: []const u8, more: []const []const u8) ![]const u8 {
        const argv = try std.mem.concat(l.a, []const u8, &.{ &.{ "python3", l.browser_path, url, "alice", "pw-alice-long" }, more });
        const r = try std.process.run(l.a, l.io, .{ .argv = argv });
        if (r.term != .exited or r.term.exited != 0) {
            std.debug.print("browser: {s}\n", .{r.stderr});
            return error.BrowserFailed;
        }
        return std.mem.trim(u8, r.stdout, "\n");
    }

    fn show(ctx: ?*anyopaque, p: oauth.Prompt) error{Declined}!void {
        const l: *Live = @ptrCast(@alignCast(ctx.?));
        l.prompted += 1;
        // Without the address that has the code in it the user types the code.
        const code = std.mem.concat(l.a, u8, &.{ "code=", p.user_code }) catch return error.Declined;
        const more = [_][]const u8{ code, "deny" };
        const end = l.browser(p.verification_uri_complete orelse p.verification_uri, more[0..if (l.answer == .deny) 2 else 1]) catch return error.Declined;
        if (!std.mem.eql(u8, end, "done")) return error.Declined;
    }

    fn whoami(l: *Live) !std.json.ObjectMap {
        var req = try api.whoami(l.gpa);
        defer req.deinit(l.gpa);
        return (try l.c.call(l.a, &req, &l.refusal)).object;
    }

    fn codeLogin(l: *Live, redirect: []const u8, kind: oauth.ApplicationType, registered: []const u8, device_id: ?[]const u8) !void {
        const a = l.a;
        const id = try l.c.registerOAuth(a, &l.m, .{ .client_uri = "https://example.com/", .client_name = "interop", .application_type = kind, .redirect_uris = &.{registered} }, &l.refusal);
        var login: oauth.Authorization = try .init(l.io, l.gpa, &l.m, .{ .client_id = id, .redirect_uri = redirect, .device_id = device_id });
        defer login.deinit();
        const callback = try l.browser(login.url, &.{});
        errdefer std.debug.print("the browser ended at {s}\n", .{callback});
        try testing.expect(std.mem.startsWith(u8, callback, redirect));
        // Not the answer to another login.
        var other: oauth.Authorization = try .init(l.io, l.gpa, &l.m, .{ .client_id = id, .redirect_uri = redirect });
        defer other.deinit();
        try testing.expectError(error.StateMismatch, l.c.finishOAuth(a, &other, callback, &l.refusal));
        // The answer, but not the verifier: the server has to notice.
        other.state = login.state;
        if (device_id == null) {
            try testing.expectError(error.Refused, l.c.finishOAuth(a, &other, callback, &l.refusal));
            try testing.expect(l.refusal.is("invalid_grant"));
            return;
        }
        try l.c.finishOAuth(a, &login, callback, &l.refusal);
        const s = (try l.c.session()).?;
        defer l.c.freeSession(s);
        try testing.expectEqualStrings("@alice:localhost", s.user_id);
        try testing.expectEqualStrings(device_id.?, s.device_id);
        try testing.expectEqualStrings(id, s.client_id.?);
        try testing.expect(s.refresh_token != null);
        // A code is good for one exchange. What became of the session of the
        // first one is the server's choice (RFC 6749 §4.1.2).
    }

    /// The logout, and proof of it: the refresh token is not good afterwards. The
    /// access token may be for a moment: Synapse remembers what MAS said of it.
    fn logout(l: *Live) !void {
        const a = l.a;
        var s = (try l.c.session()).?;
        defer l.c.freeSession(s);
        try l.c.logout(a, &l.refusal);
        try testing.expectEqual(null, try l.c.session());
        const good = s.access_token;
        s.access_token = "nonsense";
        defer s.access_token = good;
        try l.c.restore(s);
        try testing.expectError(error.LoggedOut, l.whoami());
        try testing.expect(l.refusal.is("invalid_grant"));
    }
};

pub fn main(init: std.process.Init) !u8 {
    const a = init.arena.allocator();
    const args = try init.minimal.args.toSlice(a);
    if (args.len != 4) {
        std.debug.print("usage: interop-matrix-client <http://127.0.0.1:port> <token life in seconds> <browser.py>; see tools/tuwunel.sh\n", .{});
        return 2;
    }
    var l: Live = .{ .io = init.io, .gpa = init.gpa, .a = a, .browser_path = args[3], .c = undefined, .m = undefined };
    l.c = try .init(l.io, l.gpa, args[1], .{ .allow_plain_http = true, .on_tokens = .{ .ctx = &l, .store = Live.store } });
    defer l.c.deinit();
    errdefer l.tell();
    l.m = (try l.c.oauthMetadata(a, &l.refusal)).?;
    try codeGrant(&l, try std.fmt.parseInt(u16, args[2], 10));
    try deviceGrant(&l);
    std.debug.print("interop-matrix-client: all done\n", .{});
    return 0;
}

/// The authorization code grant: to this machine, and to a web page.
fn codeGrant(l: *Live, token_life: u16) !void {
    l.stored = 0;
    try l.codeLogin("http://127.0.0.1:1/callback", .native, "http://127.0.0.1/callback", null);
    try testing.expectEqual(null, try l.c.session());
    try l.codeLogin("http://127.0.0.1:1/callback", .native, "http://127.0.0.1/callback", "OAUTHLOCAL");
    try l.logout();
    try l.codeLogin("https://app.example.com/callback", .web, "https://app.example.com/callback", "OAUTHWEBPAGE");

    // The token runs out; the next request renews it and goes through.
    try testing.expectEqual(2, l.stored);
    const before = (try l.c.session()).?;
    defer l.c.freeSession(before);
    try l.io.sleep(.fromSeconds(token_life + 2), .awake);
    const who = try l.whoami();
    try testing.expectEqualStrings("OAUTHWEBPAGE", who.get("device_id").?.string);
    try testing.expectEqual(3, l.stored);
    const after = (try l.c.session()).?;
    defer l.c.freeSession(after);
    try testing.expect(!std.mem.eql(u8, before.access_token, after.access_token));
    try testing.expect(!std.mem.eql(u8, before.refresh_token.?, after.refresh_token.?));
    try l.logout();
}

/// The device grant: denied and allowed.
fn deviceGrant(l: *Live) !void {
    const a = l.a;
    const id = try l.c.registerOAuth(a, &l.m, .{ .client_uri = "https://example.com/", .client_name = "interop", .redirect_uris = &.{"http://127.0.0.1/callback"}, .device_grant = true }, &l.refusal);
    const prompt: oauth.PromptHook = .{ .ctx = l, .show = Live.show };
    l.answer = .deny;
    try testing.expectError(error.Refused, l.c.loginDevice(a, &l.m, .{ .client_id = id, .prompt = prompt }, &l.refusal));
    try testing.expectEqualStrings("access_denied", l.refusal.errcode);
    try testing.expectEqual(null, try l.c.session());
    l.answer = .allow;
    try l.c.loginDevice(a, &l.m, .{ .client_id = id, .prompt = prompt }, &l.refusal);
    try testing.expectEqual(2, l.prompted);
    const s = (try l.c.session()).?;
    defer l.c.freeSession(s);
    const who = try l.whoami();
    try testing.expectEqualStrings("@alice:localhost", who.get("user_id").?.string);
    try testing.expectEqualStrings(s.device_id, who.get("device_id").?.string);
    try l.logout();
}
