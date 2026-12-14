// SPDX-License-Identifier: MIT

//! Logins through the OAuth 2.0 API of a real server on this machine. Runs only
//! with
//!
//!     MATRIX_CLIENT_OAUTH=http://127.0.0.1:<port>   the homeserver
//!     MATRIX_CLIENT_OAUTH_TTL=<seconds an access token lives>
//!     MATRIX_CLIENT_BROWSER=<path of tools/browser.py>
//!
//! where the account `alice` exists with the password `pw-alice-long`
//! (`tools/tuwunel.sh`, `tools/mas.sh`).

const std = @import("std");
const api = @import("api.zig");
const client = @import("client.zig");
const oauth = @import("oauth.zig");

const testing = std.testing;
const Client = client.Client;
const Refusal = client.Refusal;

const Live = struct {
    browser_path: []const u8,
    arena: std.heap.ArenaAllocator,
    c: Client,
    m: oauth.Metadata,
    refusal: Refusal = .{ .status = 0 },
    stored: u32 = 0,
    /// For the prompt of the device grant.
    answer: enum { allow, deny } = .allow,
    prompted: u32 = 0,

    fn init(l: *Live) !void {
        const base = testing.environ.getPosix("MATRIX_CLIENT_OAUTH") orelse return error.SkipZigTest;
        const browser_path = testing.environ.getPosix("MATRIX_CLIENT_BROWSER") orelse return error.SkipZigTest;
        l.* = .{ .browser_path = browser_path, .arena = .init(testing.allocator), .c = undefined, .m = undefined };
        errdefer l.arena.deinit();
        l.c = try .init(testing.io, testing.allocator, base, .{ .allow_plain_http = true, .on_tokens = .{ .ctx = l, .store = store } });
        errdefer l.c.deinit();
        l.m = (try l.c.oauthMetadata(l.arena.allocator(), &l.refusal)).?;
    }

    /// What the server said, for whoever reads the failure.
    fn tell(l: *const Live) void {
        std.debug.print("last refusal: {d} {s} {s}\n", .{ l.refusal.status, l.refusal.errcode, l.refusal.message });
    }

    fn deinit(l: *Live) void {
        l.c.deinit();
        l.arena.deinit();
    }

    fn store(ctx: ?*anyopaque, _: client.Session) void {
        const l: *Live = @ptrCast(@alignCast(ctx.?));
        l.stored += 1;
    }

    /// Where the user's browser ends up.
    fn browser(l: *Live, url: []const u8, more: []const []const u8) ![]const u8 {
        const argv = try std.mem.concat(l.arena.allocator(), []const u8, &.{ &.{ "python3", l.browser_path, url, "alice", "pw-alice-long" }, more });
        const r = try std.process.run(l.arena.allocator(), testing.io, .{ .argv = argv });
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
        const code = std.mem.concat(l.arena.allocator(), u8, &.{ "code=", p.user_code }) catch return error.Declined;
        const more = [_][]const u8{ code, "deny" };
        const end = l.browser(p.verification_uri_complete orelse p.verification_uri, more[0..if (l.answer == .deny) 2 else 1]) catch return error.Declined;
        if (!std.mem.eql(u8, end, "done")) return error.Declined;
    }

    fn whoami(l: *Live) !std.json.ObjectMap {
        var req = try api.whoami(testing.allocator);
        defer req.deinit(testing.allocator);
        return (try l.c.call(l.arena.allocator(), &req, &l.refusal)).object;
    }

    fn codeLogin(l: *Live, redirect: []const u8, kind: oauth.ApplicationType, registered: []const u8, device_id: ?[]const u8) !void {
        const a = l.arena.allocator();
        const id = try l.c.registerOAuth(a, &l.m, .{ .client_uri = "https://example.com/", .client_name = "interop", .application_type = kind, .redirect_uris = &.{registered} }, &l.refusal);
        var login: oauth.Authorization = try .init(testing.io, testing.allocator, &l.m, .{ .client_id = id, .redirect_uri = redirect, .device_id = device_id });
        defer login.deinit();
        const callback = try l.browser(login.url, &.{});
        errdefer std.debug.print("the browser ended at {s}\n", .{callback});
        try testing.expect(std.mem.startsWith(u8, callback, redirect));
        // Not the answer to another login.
        var other: oauth.Authorization = try .init(testing.io, testing.allocator, &l.m, .{ .client_id = id, .redirect_uri = redirect });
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
        const a = l.arena.allocator();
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

test "the authorization code grant on a server: to this machine, and to a web page" {
    var l: Live = undefined;
    try l.init();
    defer l.deinit();
    errdefer l.tell();
    try l.codeLogin("http://127.0.0.1:1/callback", .native, "http://127.0.0.1/callback", null);
    try testing.expectEqual(null, try l.c.session());
    try l.codeLogin("http://127.0.0.1:1/callback", .native, "http://127.0.0.1/callback", "OAUTHLOCAL");
    try l.logout();
    try l.codeLogin("https://app.example.com/callback", .web, "https://app.example.com/callback", "OAUTHWEBPAGE");

    // The token runs out; the next request renews it and goes through.
    try testing.expectEqual(2, l.stored);
    const before = (try l.c.session()).?;
    defer l.c.freeSession(before);
    const ttl = try std.fmt.parseInt(u16, testing.environ.getPosix("MATRIX_CLIENT_OAUTH_TTL").?, 10);
    try testing.io.sleep(.fromSeconds(ttl + 2), .awake);
    const who = try l.whoami();
    try testing.expectEqualStrings("OAUTHWEBPAGE", who.get("device_id").?.string);
    try testing.expectEqual(3, l.stored);
    const after = (try l.c.session()).?;
    defer l.c.freeSession(after);
    try testing.expect(!std.mem.eql(u8, before.access_token, after.access_token));
    try testing.expect(!std.mem.eql(u8, before.refresh_token.?, after.refresh_token.?));
    try l.logout();
}

test "the device grant on a server: allowed and denied" {
    var l: Live = undefined;
    try l.init();
    defer l.deinit();
    errdefer l.tell();
    const a = l.arena.allocator();
    const id = try l.c.registerOAuth(a, &l.m, .{ .client_uri = "https://example.com/", .client_name = "interop", .redirect_uris = &.{"http://127.0.0.1/callback"}, .device_grant = true }, &l.refusal);
    const prompt: oauth.PromptHook = .{ .ctx = &l, .show = Live.show };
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
