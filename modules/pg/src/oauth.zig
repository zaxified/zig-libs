// SPDX-License-Identifier: MIT

//! OAuth bearer authentication (SASL OAUTHBEARER, RFC 7628), as libpq 18+
//! speaks it: the issuer the caller trusts (`oauth_issuer`), the server's
//! discovery answer checked against it (RFC 8414's well-known URIs; a
//! different issuer is refused, against mix-up attacks), and the token from
//! the caller's hook (`Config.oauth_token`). libpq's built-in device flow
//! (an HTTP client) is not here: the hook is how a token arrives.
//!
//! The exchange: without a token, the first connection sends an empty
//! `auth=` (discovery); the server answers with an error result naming its
//! discovery document and scope; the hook is asked for a token, and the
//! same host is connected to again with `auth=Bearer <token>`.

const std = @import("std");
const sasl = @import("sasl");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;

pub const mechanism = sasl.oauthbearer.name;

pub const Error = error{
    /// The server asked for OAuth and `oauth_issuer` / `oauth_client_id`
    /// are not both set.
    OAuthNotConfigured,
    /// A discovery URI that is not https, has a query or fragment, is not
    /// a supported .well-known URI, or puts it in the middle of the path.
    OAuthDiscoveryUriInvalid,
    /// The server's discovery document belongs to another issuer than
    /// `oauth_issuer`, or moved between attempts.
    OAuthIssuerMismatch,
    /// The server's error result is not a JSON object of string fields
    /// (or not UTF-8, or has a NUL).
    OAuthErrorResultInvalid,
    /// The server rejected the token with a status other than
    /// invalid_token, or sent no status.
    OAuthTokenRejected,
    /// The server needs OAuth and sent no discovery document.
    OAuthNoDiscovery,
    /// No token: no hook, or the hook had none.
    OAuthNoToken,
    /// SASLFinal, or more data after an error: OAUTHBEARER has none.
    OAuthUnexpectedData,
    /// The hook's token is empty or holds a byte outside VCHAR (it could
    /// forge the message's `\x01` separators).
    OAuthTokenInvalid,
};

/// What the token hook is asked.
pub const TokenRequest = struct {
    /// The issuer identifier (from `oauth_issuer`).
    issuer: []const u8,
    /// The discovery document's URI (the server's, or `oauth_issuer`
    /// itself when it is one).
    discovery_uri: []const u8,
    /// The scope to ask for: `oauth_scope`, else the server's (may be null).
    scope: ?[]const u8,
    client_id: []const u8,
    client_secret: ?[]const u8,
    /// `oauth_ca_file`: the CA bundle to trust for the flow's HTTPS
    /// requests, null for the system's (libpq's built-in flow's meaning).
    ca_file: ?[]const u8 = null,
};

/// Gives a bearer token (libpq's PQAUTHDATA_OAUTH_BEARER_TOKEN hook):
/// allocated with `gpa`, wiped and freed by the module; null when there is
/// none (the connection then fails with `OAuthNoToken`).
pub const TokenHook = struct {
    ctx: ?*anyopaque = null,
    token: *const fn (ctx: ?*anyopaque, gpa: Allocator, req: TokenRequest) Allocator.Error!?[]u8,
};

/// Kept across a connect's attempts (libpq keeps these in the PGconn): the
/// issuer, what discovery found, the token.
pub const Session = struct {
    gpa: Allocator,
    issuer: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    client_secret: ?[]const u8 = null,
    ca_file: ?[]const u8 = null,
    hook: ?TokenHook = null,
    /// Owned from here on.
    issuer_id: ?[]u8 = null,
    discovery_uri: ?[]u8 = null,
    scope: ?[]u8 = null,
    token: ?[]u8 = null,

    pub fn deinit(s: *Session) void {
        for ([_]?[]u8{ s.issuer_id, s.discovery_uri, s.scope }) |p| if (p) |x| s.gpa.free(x);
        if (s.token) |t| {
            std.crypto.secureZero(u8, t);
            s.gpa.free(t);
        }
        s.* = .{ .gpa = s.gpa };
    }

    /// libpq's setup_oauth_parameters: the issuer and client id are
    /// required; an issuer that is a well-known URI is its own discovery
    /// document.
    pub fn prepare(s: *Session) (Error || Allocator.Error)!void {
        if (s.issuer_id != null) return;
        const issuer = s.issuer orelse return error.OAuthNotConfigured;
        if (s.client_id == null) return error.OAuthNotConfigured;
        if (std.mem.indexOf(u8, issuer, "/.well-known/") != null) {
            s.issuer_id = try issuerFromWellKnown(s.gpa, issuer);
            s.discovery_uri = try s.gpa.dupe(u8, issuer);
        } else s.issuer_id = try s.gpa.dupe(u8, issuer);
    }

    /// Asks the hook for a token (the discovery URI must be known).
    // secret-api-ok: forwards the client_secret slice to the caller's token hook and stores the returned token on the heap (wiped on replacement and in `deinit`); no computation here.
    pub fn requestToken(s: *Session) (Error || Allocator.Error)!void {
        const hook = s.hook orelse return error.OAuthNoToken;
        const t = try hook.token(hook.ctx, s.gpa, .{
            .issuer = s.issuer_id.?,
            .discovery_uri = s.discovery_uri orelse return error.OAuthNoDiscovery,
            .scope = s.scope,
            .client_id = s.client_id.?,
            .client_secret = s.client_secret,
            .ca_file = s.ca_file,
        }) orelse return error.OAuthNoToken;
        if (s.token) |old| {
            std.crypto.secureZero(u8, old);
            s.gpa.free(old);
        }
        s.token = t;
    }

    /// The server's error result (RFC 7628 §3.2.2) after our initial
    /// response: its discovery document and scope kept (the document must
    /// be the issuer's, and the same as before), its status checked.
    pub fn takeError(s: *Session, msg: []const u8) (Error || Allocator.Error)!void {
        var r = try parseErrorResult(s.gpa, msg);
        defer r.deinit(s.gpa);
        if (r.discovery_uri) |uri| {
            const issuer = try issuerFromWellKnown(s.gpa, uri);
            defer s.gpa.free(issuer);
            if (!std.mem.eql(u8, issuer, s.issuer_id.?)) return error.OAuthIssuerMismatch;
            if (s.discovery_uri) |prev| {
                if (!std.mem.eql(u8, prev, uri)) return error.OAuthIssuerMismatch;
            } else {
                s.discovery_uri = r.discovery_uri;
                r.discovery_uri = null;
            }
        }
        if (r.scope) |sc| if (s.scope == null) {
            s.scope = sc;
            r.scope = null;
        };
        const status = r.status orelse return error.OAuthTokenRejected;
        if (!std.mem.eql(u8, status, "invalid_token")) return error.OAuthTokenRejected;
    }
};

/// The client's initial response: `n,,\x01auth=Bearer <token>\x01\x01`, or
/// with an empty `auth=` to ask for discovery (`sasl.oauthbearer`).
pub fn initialResponse(w: *Writer, token: ?[]const u8) (Error || Writer.Error)!void {
    sasl.oauthbearer.initialResponse(w, .{ .token = token }) catch |e| return switch (e) {
        error.InvalidCredential => error.OAuthTokenInvalid,
        error.WriteFailed => error.WriteFailed,
        error.MalformedMessage, error.InvalidErrorResult => unreachable,
    };
}

/// The answer to the server's error result (RFC 7628 §3.2.3).
pub const error_reply = sasl.oauthbearer.error_ack;

pub const ErrorResult = sasl.oauthbearer.ErrorResult;

/// The error result's three fields, as libpq reads it (`sasl.oauthbearer`).
pub fn parseErrorResult(gpa: Allocator, msg: []const u8) (Error || Allocator.Error)!ErrorResult {
    return sasl.oauthbearer.parseErrorResult(gpa, msg) catch |e| switch (e) {
        error.OutOfMemory => error.OutOfMemory,
        error.InvalidErrorResult => error.OAuthErrorResultInvalid,
        error.InvalidCredential, error.MalformedMessage => unreachable,
    };
}

/// The issuer identifier of a discovery document's URI (RFC 8414 §3.1;
/// OpenID Connect Discovery's suffix form too): https only, no query or
/// fragment, `/.well-known/openid-configuration` or
/// `/.well-known/oauth-authorization-server` as a whole path segment, at
/// the start of the path or at its end. Owned by the caller.
pub fn issuerFromWellKnown(gpa: Allocator, uri: []const u8) (Error || Allocator.Error)![]u8 {
    const https = "https://";
    if (uri.len < https.len or !std.ascii.eqlIgnoreCase(uri[0..https.len], https)) return error.OAuthDiscoveryUriInvalid;
    const authority = https.len;
    if (std.mem.indexOfAny(u8, uri[authority..], "?#") != null) return error.OAuthDiscoveryUriInvalid;
    const prefix = "/.well-known/";
    const wk_start = std.mem.indexOfPos(u8, uri, authority, prefix) orelse return error.OAuthDiscoveryUriInvalid;
    var wk_end = wk_start + prefix.len;
    const suffixes = [_][]const u8{ "openid-configuration", "oauth-authorization-server" };
    const suffix = for (suffixes) |sfx| {
        if (std.mem.startsWith(u8, uri[wk_end..], sfx)) break sfx;
    } else return error.OAuthDiscoveryUriInvalid;
    wk_end += suffix.len;
    if (wk_end < uri.len and uri[wk_end] != '/') return error.OAuthDiscoveryUriInvalid;
    if (wk_end < uri.len) {
        // Not at the end: then at the start of the path.
        const path_start = std.mem.indexOfScalarPos(u8, uri, authority, '/').?;
        if (wk_start != path_start) return error.OAuthDiscoveryUriInvalid;
    }
    return std.mem.concat(gpa, u8, &.{ uri[0..wk_start], uri[wk_end..] });
}

const testing = std.testing;

test "issuer identifiers from well-known URIs (RFC 8414 and the OIDC suffix form)" {
    const ok = [_][2][]const u8{
        .{ "https://example.com/.well-known/openid-configuration", "https://example.com" },
        .{ "https://example.com/.well-known/oauth-authorization-server/tenant", "https://example.com/tenant" },
        .{ "https://example.com/tenant/.well-known/openid-configuration", "https://example.com/tenant" },
        .{ "HTTPS://example.com/.well-known/openid-configuration", "HTTPS://example.com" },
    };
    for (ok) |t| {
        const got = try issuerFromWellKnown(testing.allocator, t[0]);
        defer testing.allocator.free(got);
        try testing.expectEqualStrings(t[1], got);
    }
    for ([_][]const u8{
        "http://example.com/.well-known/openid-configuration",
        "https://example.com/.well-known/openid-configuration?x=1",
        "https://example.com/.well-known/openid-configuration#f",
        "https://example.com/openid-configuration",
        "https://example.com/.well-known/openid-configuration-bad",
        "https://example.com/.well-known/other",
        "https://example.com/a/.well-known/openid-configuration/b",
    }) |bad| try testing.expectError(error.OAuthDiscoveryUriInvalid, issuerFromWellKnown(testing.allocator, bad));
}

test "the server's error result: the three string fields, nothing else trusted" {
    var r = try parseErrorResult(testing.allocator,
        \\{"status":"invalid_token","scope":"openid db","openid-configuration":"https://ex.com/.well-known/openid-configuration","extra":{"status":"x"},"n":1}
    );
    defer r.deinit(testing.allocator);
    try testing.expectEqualStrings("invalid_token", r.status.?);
    try testing.expectEqualStrings("openid db", r.scope.?);
    try testing.expectEqualStrings("https://ex.com/.well-known/openid-configuration", r.discovery_uri.?);
    for ([_][]const u8{
        "[]",
        "\"x\"",
        "{\"status\":1}",
        "{\"status\":[\"a\"]}",
        "{\"status\":\"a\",\"status\":\"b\"}",
        "{\"status\":\"a\"",
        "{\"s\":\"\xff\"}",
        "{\"status\":\"a\x00\"}",
        "{\"a\":[[[[[[[[1]]]]]]]]}",
    }) |bad| try testing.expectError(error.OAuthErrorResultInvalid, parseErrorResult(testing.allocator, bad));
}

test "initial responses: discovery and bearer" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    try initialResponse(&aw.writer, null);
    try testing.expectEqualStrings("n,,\x01auth=\x01\x01", aw.written());
    aw.clearRetainingCapacity();
    try initialResponse(&aw.writer, "tok");
    try testing.expectEqualStrings("n,,\x01auth=Bearer tok\x01\x01", aw.written());
}

test "error result: nesting up to eight containers deep is read, a ninth is refused" {
    // The object and seven arrays: eight open containers, and the key after them is still read.
    var r = try parseErrorResult(testing.allocator, "{\"a\":[[[[[[[1]]]]]]],\"status\":\"s\"}");
    defer r.deinit(testing.allocator);
    try testing.expectEqualStrings("s", r.status.?);
}

test "error result: fields after a nested value or a scalar of any kind are still read" {
    const Case = struct { json: []const u8, status: []const u8 };
    for ([_]Case{
        .{ .json = "{\"extra\":{\"x\":\"y\"},\"status\":\"s1\"}", .status = "s1" },
        .{ .json = "{\"extra\":[1,{\"x\":[]}],\"status\":\"s2\"}", .status = "s2" },
        .{ .json = "{\"n\":1,\"status\":\"s3\"}", .status = "s3" },
        .{ .json = "{\"a\":true,\"status\":\"s4\"}", .status = "s4" },
        .{ .json = "{\"a\":false,\"b\":null,\"status\":\"s5\"}", .status = "s5" },
    }) |c| {
        var r = try parseErrorResult(testing.allocator, c.json);
        defer r.deinit(testing.allocator);
        try testing.expectEqualStrings(c.status, r.status.?);
    }
}

test "error result: a wanted field that is true, false or null is refused" {
    for ([_][]const u8{
        "{\"status\":true}",
        "{\"scope\":false}",
        "{\"openid-configuration\":null}",
    }) |bad| try testing.expectError(error.OAuthErrorResultInvalid, parseErrorResult(testing.allocator, bad));
}

test "discovery URIs with a query or fragment are refused even where the rest is valid" {
    for ([_][]const u8{
        "https://example.com/.well-known/openid-configuration/t?x=1",
        "https://example.com/.well-known/openid-configuration/t#f",
    }) |bad| try testing.expectError(error.OAuthDiscoveryUriInvalid, issuerFromWellKnown(testing.allocator, bad));
    try testing.expectError(error.OAuthDiscoveryUriInvalid, issuerFromWellKnown(testing.allocator, "https://"));
}

const TestHook = struct {
    calls: usize = 0,
    issuer: ?[]const u8 = null,
    discovery_uri: ?[]const u8 = null,
    client_id: ?[]const u8 = null,
    client_secret: ?[]const u8 = null,
    ca_file: ?[]const u8 = null,

    fn hook(h: *TestHook) TokenHook {
        return .{ .ctx = h, .token = give };
    }

    fn give(ctx: ?*anyopaque, gpa: Allocator, req: TokenRequest) Allocator.Error!?[]u8 {
        const h: *TestHook = @ptrCast(@alignCast(ctx.?));
        h.calls += 1;
        h.issuer = req.issuer;
        h.discovery_uri = req.discovery_uri;
        h.client_id = req.client_id;
        h.client_secret = req.client_secret;
        h.ca_file = req.ca_file;
        return try gpa.dupe(u8, if (h.calls == 1) "first" else "second");
    }
};

test "the token hook is asked with the issuer, the discovery document, the client id and secret; a new token replaces the old one" {
    var th: TestHook = .{};
    var s: Session = .{
        .gpa = testing.allocator,
        .issuer = "https://ex.com/.well-known/openid-configuration",
        .client_id = "cid",
        .client_secret = "sec",
        .ca_file = "/etc/ca.pem",
        .hook = th.hook(),
    };
    defer s.deinit();
    try s.prepare();
    try s.requestToken();
    try testing.expectEqualStrings("https://ex.com", th.issuer.?);
    try testing.expectEqualStrings("https://ex.com/.well-known/openid-configuration", th.discovery_uri.?);
    try testing.expectEqualStrings("cid", th.client_id.?);
    try testing.expectEqualStrings("sec", th.client_secret.?);
    try testing.expectEqualStrings("/etc/ca.pem", th.ca_file.?);
    try testing.expectEqualStrings("first", s.token.?);
    // The first token is freed (the testing allocator reports it otherwise).
    try s.requestToken();
    try testing.expectEqualStrings("second", s.token.?);
    try testing.expectEqual(@as(usize, 2), th.calls);
}

test "deinit forgets everything the session held" {
    var th: TestHook = .{};
    var s: Session = .{
        .gpa = testing.allocator,
        .issuer = "https://ex.com/.well-known/openid-configuration",
        .client_id = "cid",
        .hook = th.hook(),
    };
    try s.prepare();
    try s.requestToken();
    s.deinit();
    try testing.expect(s.issuer == null and s.client_id == null and s.hook == null);
    try testing.expect(s.issuer_id == null and s.discovery_uri == null and s.scope == null and s.token == null);
}

test "the discovery document may repeat but not change between attempts (same issuer, other URI is refused)" {
    var s: Session = .{ .gpa = testing.allocator, .issuer = "https://ex.com", .client_id = "cid" };
    defer s.deinit();
    try s.prepare();
    const first = "{\"status\":\"invalid_token\",\"openid-configuration\":\"https://ex.com/.well-known/openid-configuration\"}";
    try s.takeError(first);
    try testing.expectEqualStrings("https://ex.com/.well-known/openid-configuration", s.discovery_uri.?);
    // The same document again.
    try s.takeError(first);
    // The same issuer through its other well-known URI.
    try testing.expectError(error.OAuthIssuerMismatch, s.takeError(
        "{\"status\":\"invalid_token\",\"openid-configuration\":\"https://ex.com/.well-known/oauth-authorization-server\"}",
    ));
    // The document stays the first one.
    try testing.expectEqualStrings("https://ex.com/.well-known/openid-configuration", s.discovery_uri.?);
}

test "mutation 2026-12-03: initialResponse maps a forged token to OAuthTokenInvalid and a full writer to WriteFailed" {
    var aw: Writer.Allocating = .init(testing.allocator);
    defer aw.deinit();
    // A \x01 would forge the message's separators; empty is no token either.
    try testing.expectError(error.OAuthTokenInvalid, initialResponse(&aw.writer, "a\x01b"));
    try testing.expectError(error.OAuthTokenInvalid, initialResponse(&aw.writer, ""));
    // A writer too small for the message: the write fails, the token is fine.
    var tiny: [4]u8 = undefined;
    var w: Writer = .fixed(&tiny);
    try testing.expectError(error.WriteFailed, initialResponse(&w, "tok"));
}
