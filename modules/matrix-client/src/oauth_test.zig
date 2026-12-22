// SPDX-License-Identifier: MIT

//! The OAuth 2.0 login. Expected values: the examples of the specification
//! (client-server API v1.19, "OAuth 2.0 API"), RFC 7636 appendix B, and what
//! tuwunel 2.1.0 and the Matrix Authentication Service (MAS) 1.31.0 answered on
//! 2026-12-14 (`tools/tuwunel.sh`, `tools/mas.sh`).

const std = @import("std");
const http = @import("http");
const matrix_json = @import("matrix-json");
const api = @import("api.zig");
const client = @import("client.zig");
const oauth = @import("oauth.zig");

const testing = std.testing;
const Allocator = std.mem.Allocator;
const Client = client.Client;
const Refusal = client.Refusal;
const Authorization = oauth.Authorization;

// ── the server ──────────────────────────────────────────────────────────────

/// The specification's example of `GET /auth_metadata`.
const metadata_example =
    \\{
    \\  "issuer": "https://account.example.com/",
    \\  "authorization_endpoint": "https://account.example.com/oauth2/auth",
    \\  "token_endpoint": "https://account.example.com/oauth2/token",
    \\  "registration_endpoint": "https://account.example.com/oauth2/clients/register",
    \\  "device_authorization_endpoint": "https://account.example.com/oauth2/device",
    \\  "revocation_endpoint": "https://account.example.com/oauth2/revoke",
    \\  "response_types_supported": ["code"],
    \\  "grant_types_supported": ["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:device_code"],
    \\  "response_modes_supported": ["query", "fragment"],
    \\  "code_challenge_methods_supported": ["S256"],
    \\  "account_management_uri": "https://account.example.com/manage",
    \\  "account_management_actions_supported": [
    \\    "org.matrix.profile",
    \\    "org.matrix.devices_list",
    \\    "org.matrix.device_view",
    \\    "org.matrix.device_delete",
    \\    "org.matrix.account_deactivate",
    \\    "org.matrix.cross_signing_reset"
    \\  ]
    \\}
;

const tuwunel_metadata =
    \\{"issuer":"http://127.0.0.1:18108/","authorization_endpoint":"http://127.0.0.1:18108/_tuwunel/oidc/authorize","token_endpoint":"http://127.0.0.1:18108/_tuwunel/oidc/token","device_authorization_endpoint":"http://127.0.0.1:18108/_tuwunel/oidc/device_authorization","registration_endpoint":"http://127.0.0.1:18108/_tuwunel/oidc/registration","revocation_endpoint":"http://127.0.0.1:18108/_tuwunel/oidc/revoke","jwks_uri":"http://127.0.0.1:18108/_tuwunel/oidc/jwks","userinfo_endpoint":"http://127.0.0.1:18108/_tuwunel/oidc/userinfo","account_management_uri":"http://127.0.0.1:18108/_tuwunel/oidc/account","account_management_actions_supported":["org.matrix.profile","org.matrix.devices_list","org.matrix.device_view","org.matrix.device_delete","org.matrix.account_deactivate","org.matrix.cross_signing_reset","org.matrix.sessions_list","org.matrix.session_view","org.matrix.session_end"],"response_types_supported":["code"],"response_modes_supported":["query","fragment"],"grant_types_supported":["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:device_code"],"code_challenge_methods_supported":["S256"],"token_endpoint_auth_methods_supported":["none","client_secret_basic","client_secret_post"],"scopes_supported":["openid","urn:matrix:client:api:*","urn:matrix:org.matrix.msc2967.client:api:*","urn:matrix:client:device:*","urn:matrix:org.matrix.msc2967.client:device:*"],"subject_types_supported":["public"],"id_token_signing_alg_values_supported":["ES256"],"prompt_values_supported":["create"],"claim_types_supported":["normal"],"claims_supported":["iss","sub","aud","exp","iat","nonce"]}
;

/// Synapse 1.167.0 passes on what MAS 1.31.0 says (`tools/mas.sh`, 2026-12-14).
const mas_metadata =
    \\{"account_management_uri":"http://127.0.0.1:18009/account/","issuer":"http://127.0.0.1:18009/","authorization_endpoint":"http://127.0.0.1:18009/authorize","token_endpoint":"http://127.0.0.1:18009/oauth2/token","jwks_uri":"http://127.0.0.1:18009/oauth2/keys.json","registration_endpoint":"http://127.0.0.1:18009/oauth2/registration","scopes_supported":["openid","email"],"response_types_supported":["code","id_token","code id_token"],"response_modes_supported":["form_post","query","fragment"],"grant_types_supported":["authorization_code","refresh_token","client_credentials","urn:ietf:params:oauth:grant-type:device_code"],"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","client_secret_jwt","private_key_jwt","none"],"token_endpoint_auth_signing_alg_values_supported":["HS256","HS384","HS512","RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES256K"],"revocation_endpoint":"http://127.0.0.1:18009/oauth2/revoke","revocation_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","client_secret_jwt","private_key_jwt","none"],"revocation_endpoint_auth_signing_alg_values_supported":["HS256","HS384","HS512","RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES256K"],"introspection_endpoint":"http://127.0.0.1:18009/oauth2/introspect","introspection_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","client_secret_jwt","private_key_jwt","none"],"introspection_endpoint_auth_signing_alg_values_supported":["HS256","HS384","HS512","RS256","RS384","RS512","PS256","PS384","PS512","ES256","ES384","ES256K"],"code_challenge_methods_supported":["plain","S256"],"userinfo_endpoint":"http://127.0.0.1:18009/oauth2/userinfo","subject_types_supported":["public"],"id_token_signing_alg_values_supported":["RS256","RS384","RS512","ES256","ES384","PS256","PS384","PS512","ES256K"],"userinfo_signing_alg_values_supported":["RS256","RS384","RS512","ES256","ES384","PS256","PS384","PS512","ES256K"],"display_values_supported":["page"],"claim_types_supported":["normal"],"claims_supported":["iss","sub","aud","iat","exp","nonce","auth_time","at_hash","c_hash"],"claims_parameter_supported":false,"request_parameter_supported":false,"request_uri_parameter_supported":false,"prompt_values_supported":["login"],"device_authorization_endpoint":"http://127.0.0.1:18009/oauth2/device","org.matrix.matrix-authentication-service.graphql_endpoint":"http://127.0.0.1:18009/graphql","account_management_actions_supported":["org.matrix.profile","org.matrix.devices_list","org.matrix.device_view","org.matrix.device_delete","org.matrix.cross_signing_reset","org.matrix.sessions_list","org.matrix.session_view","org.matrix.session_end"],"org.matrix.msc4198.login_hint_types_supported":["mxid"]}
;

fn metadata(arena: Allocator, text: []const u8, allow_plain_http: bool) !oauth.Metadata {
    return oauth.Metadata.parse(arena, try matrix_json.parse(arena, text, .{}), allow_plain_http);
}

/// `metadata_example` with `from` replaced, which has to be in it.
fn changed(arena: Allocator, from: []const u8, to: []const u8) !oauth.Metadata {
    try testing.expect(std.mem.find(u8, metadata_example, from) != null);
    return metadata(arena, try std.mem.replaceOwned(u8, arena, metadata_example, from, to), false);
}

test "the metadata of the specification's example and of tuwunel" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try metadata(a, metadata_example, false);
    try testing.expectEqualStrings("https://account.example.com/", m.issuer);
    try testing.expectEqualStrings("https://account.example.com/oauth2/auth", m.authorization_endpoint);
    try testing.expectEqualStrings("https://account.example.com/oauth2/token", m.token_endpoint);
    try testing.expectEqualStrings("https://account.example.com/oauth2/revoke", m.revocation_endpoint);
    try testing.expectEqualStrings("https://account.example.com/oauth2/clients/register", m.registration_endpoint);
    try testing.expectEqualStrings("https://account.example.com/oauth2/device", m.device_authorization_endpoint.?);
    try testing.expectEqualStrings("https://account.example.com/manage", m.account_management_uri.?);
    try testing.expectEqual(6, m.account_management_actions.len);
    try testing.expectEqualStrings("org.matrix.cross_signing_reset", m.account_management_actions[5]);
    try testing.expect(!m.can_create_account and !m.names_issuer);

    const t = try metadata(a, tuwunel_metadata, true);
    try testing.expectEqualStrings("http://127.0.0.1:18108/_tuwunel/oidc/device_authorization", t.device_authorization_endpoint.?);
    try testing.expect(t.can_create_account and !t.names_issuer);
    try testing.expectEqual(9, t.account_management_actions.len);
    try testing.expectError(error.MalformedAnswer, metadata(a, tuwunel_metadata, false));

    const s = try metadata(a, mas_metadata, true);
    try testing.expectEqualStrings("http://127.0.0.1:18009/oauth2/device", s.device_authorization_endpoint.?);
    // Its `prompt_values_supported` does not have `create`.
    try testing.expect(!s.can_create_account and !s.names_issuer);
}

test "metadata without something the specification requires" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    for ([_][2][]const u8{
        .{ "\"issuer\"", "\"x\"" },
        .{ "\"authorization_endpoint\"", "\"x\"" },
        .{ "\"token_endpoint\"", "\"x\"" },
        .{ "\"registration_endpoint\"", "\"x\"" },
        .{ "\"revocation_endpoint\"", "\"x\"" },
        .{ "\"response_types_supported\"", "\"x\"" },
        .{ "\"grant_types_supported\"", "\"x\"" },
        .{ "\"response_modes_supported\"", "\"x\"" },
        .{ "\"code_challenge_methods_supported\"", "\"x\"" },
        // There, but without the value.
        .{ "[\"code\"]", "[\"id_token\"]" },
        .{ "\"authorization_code\"", "\"implicit\"" },
        .{ "\"refresh_token\"", "\"implicit\"" },
        .{ "\"query\"", "\"form_post\"" },
        .{ "\"fragment\"", "\"form_post\"" },
        .{ "\"S256\"", "\"plain\"" },
        // Or of another type.
        .{ "[\"S256\"]", "\"S256\"" },
        .{ "[\"S256\"]", "[\"S256\", 1]" },
        .{ "[\"code\"]", "{\"code\": 1}" },
        .{ "\"https://account.example.com/oauth2/token\"", "1" },
        // Not an address a request may go to.
        .{ "https://account.example.com/oauth2/token", "http://account.example.com/oauth2/token" },
        .{ "https://account.example.com/oauth2/token", "/oauth2/token" },
        .{ "https://account.example.com/oauth2/token", "ftp://account.example.com/" },
        .{ "https://account.example.com/oauth2/token", "https://account.example.com/#t" },
        .{ "https://account.example.com/oauth2/token", "https://me:pw@account.example.com/" },
        .{ "https://account.example.com/oauth2/token", "https://account.example.com/a b" },
        .{ "https://account.example.com/oauth2/token", "" },
        .{ "https://account.example.com/oauth2/auth", "https://account.example.com/\\u001b[2J" },
        .{ "https://account.example.com/oauth2/auth", "https://account.example.com/`id`" },
        .{ "https://account.example.com/oauth2/auth", "javascript:alert(1)" },
        // RFC 8414 §2: no query in an issuer.
        .{ "\"https://account.example.com/\"", "\"https://account.example.com/?a\"" },
        // What is optional is still checked when it is there.
        .{ "https://account.example.com/oauth2/device", "http://account.example.com/oauth2/device" },
        .{ "https://account.example.com/manage", "file:///etc/passwd" },
        .{ "\"org.matrix.profile\"", "1" },
    }) |change| {
        errdefer std.debug.print("{s} -> {s}\n", .{ change[0], change[1] });
        try testing.expectError(error.MalformedAnswer, changed(a, change[0], change[1]));
    }
    for ([_][]const u8{ "[]", "null", "\"x\"", "{}" }) |text| try testing.expectError(error.MalformedAnswer, metadata(a, text, true));

    // Optional, and left out.
    try testing.expectEqual(null, (try changed(a, "\"device_authorization_endpoint\"", "\"x\"")).device_authorization_endpoint);
    // The endpoint without the grant.
    try testing.expectEqual(null, (try changed(a, oauth.device_grant, "x")).device_authorization_endpoint);
    try testing.expectEqual(null, (try changed(a, "\"account_management_uri\"", "\"x\"")).account_management_uri);
    try testing.expectEqual(0, (try changed(a, "\"account_management_actions_supported\"", "\"x\"")).account_management_actions.len);
    const flag = "\"authorization_response_iss_parameter_supported\": ";
    try testing.expect((try changed(a, "\"issuer\"", flag ++ "true, \"issuer\"")).names_issuer);
    try testing.expect(!(try changed(a, "\"issuer\"", flag ++ "false, \"issuer\"")).names_issuer);
}

test "the address of the account management" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    var m = try metadata(a, metadata_example, false);
    try testing.expectEqualStrings("https://account.example.com/manage", try m.accountUrl(a, null, null));
    // The specification's parameters `action` and `device_id`.
    try testing.expectEqualStrings("https://account.example.com/manage?action=org.matrix.device_view&device_id=AB%2FC%26D", try m.accountUrl(a, "org.matrix.device_view", "AB/C&D"));
    try testing.expectEqualStrings("https://account.example.com/manage?action=org.matrix.profile", try m.accountUrl(a, "org.matrix.profile", null));
    try testing.expectError(error.NotOffered, m.accountUrl(a, "org.matrix.session_end", null));
    m.account_management_uri = "https://account.example.com/?page=manage";
    try testing.expectEqualStrings("https://account.example.com/?page=manage&action=org.matrix.profile", try m.accountUrl(a, "org.matrix.profile", null));
    m.account_management_uri = null;
    try testing.expectError(error.NotOffered, m.accountUrl(a, null, null));
}

// ── the client ──────────────────────────────────────────────────────────────

const spec_client: oauth.Registration = .{
    .client_name = "My App",
    .client_uri = "https://example.com/",
    .logo_uri = "https://example.com/logo.png",
    .tos_uri = "https://example.com/tos.html",
    .policy_uri = "https://example.com/policy.html",
    .translations = &.{
        .{ .field = .client_name, .language = "fr", .text = "Mon application" },
        .{ .field = .tos_uri, .language = "fr", .text = "https://example.com/fr/tos.html" },
        .{ .field = .policy_uri, .language = "fr", .text = "https://example.com/fr/policy.html" },
    },
    .redirect_uris = &.{"https://app.example.com/callback"},
    .application_type = .web,
};

test "the specification's example of a registration" {
    // Without the token exchange grant, which is there to show that a server
    // ignores what it does not know.
    const example =
        \\{
        \\  "client_name": "My App",
        \\  "client_name#fr": "Mon application",
        \\  "client_uri": "https://example.com/",
        \\  "logo_uri": "https://example.com/logo.png",
        \\  "tos_uri": "https://example.com/tos.html",
        \\  "tos_uri#fr": "https://example.com/fr/tos.html",
        \\  "policy_uri": "https://example.com/policy.html",
        \\  "policy_uri#fr": "https://example.com/fr/policy.html",
        \\  "redirect_uris": ["https://app.example.com/callback"],
        \\  "token_endpoint_auth_method": "none",
        \\  "response_types": ["code"],
        \\  "grant_types": ["authorization_code", "refresh_token"],
        \\  "application_type": "web"
        \\}
    ;
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();
    try expectSameObject(try matrix_json.parse(a, example, .{}), try matrix_json.parse(a, try spec_client.json(a), .{}));

    // The device grant alone needs no redirect.
    const device: oauth.Registration = .{ .client_uri = "https://example.com/", .device_grant = true };
    try expectSameObject(
        try matrix_json.parse(a, "{\"client_uri\":\"https://example.com/\",\"grant_types\":[\"refresh_token\",\"urn:ietf:params:oauth:grant-type:device_code\"],\"token_endpoint_auth_method\":\"none\",\"application_type\":\"native\"}", .{}),
        try matrix_json.parse(a, try device.json(a), .{}),
    );
}

fn expectSameObject(want: std.json.Value, got: std.json.Value) !void {
    try testing.expectEqual(want.object.count(), got.object.count());
    for (want.object.keys(), want.object.values()) |key, value| {
        const other = got.object.get(key) orelse return error.TestExpectedEqual;
        if (value == .string) {
            try testing.expectEqualStrings(value.string, other.string);
        } else {
            try testing.expectEqual(value.array.items.len, other.array.items.len);
            for (value.array.items, other.array.items) |x, y| try testing.expectEqualStrings(x.string, y.string);
        }
    }
}

test "a registration the server would have to refuse" {
    const gpa = testing.allocator;
    const set = struct {
        fn f(comptime name: []const u8, value: anytype) oauth.Registration {
            var r = spec_client;
            @field(r, name) = value;
            return r;
        }
    }.f;
    const Bad = []const oauth.Translation;
    for ([_]oauth.Registration{
        set("client_uri", "http://example.com/"),
        set("client_uri", "https://me@example.com/"),
        set("client_uri", "example.com"),
        set("client_uri", "https://example.org/"), // the others are elsewhere now
        set("logo_uri", "http://example.com/logo.png"),
        set("logo_uri", "https://notexample.com/logo.png"),
        set("tos_uri", "https://me:pw@example.com/tos.html"),
        set("tos_uri", "https://example.com.evil.net/tos.html"),
        set("policy_uri", "https://example.org/policy.html"),
        set("policy_uri", "https://example.com/a\"b"),
        set("client_name", "\xff"),
        set("redirect_uris", &[_][]const u8{}),
        set("redirect_uris", &[_][]const u8{ "https://example.com/callback", "http://localhost/" }),
        set("translations", @as(Bad, &.{.{ .field = .client_name, .language = "", .text = "x" }})),
        set("translations", @as(Bad, &.{.{ .field = .client_name, .language = "f\"r", .text = "x" }})),
        set("translations", @as(Bad, &.{.{ .field = .client_name, .language = "fr", .text = "\xff" }})),
        set("translations", @as(Bad, &.{.{ .field = .logo_uri, .language = "fr", .text = "https://example.org/" }})),
    }) |r| try testing.expectError(error.InvalidArgument, r.json(gpa));
}

test "the specification's examples of redirect URIs" {
    const check = oauth.checkRedirectUri;
    const bad = error.InvalidArgument;
    for ([_][]const u8{
        "https://example.com/callback",
        "https://app.example.com/callback",
        "https://example.com:5173/?query=value",
    }) |uri| {
        try check("https://example.com/", .web, uri);
        try check("https://example.com/", .native, uri);
    }
    for ([_][]const u8{
        "https://example.com/callback#fragment",
        "http://example.com/callback",
        "http://localhost/",
    }) |uri| try testing.expectError(bad, check("https://example.com/", .web, uri));

    for ([_][]const u8{
        "com.example.app:/callback",
        "com.example:/",
        "com.example:callback",
        "http://localhost/callback",
        "http://127.0.0.1/callback",
        "http://[::1]/callback",
    }) |uri| {
        try check("https://example.com/", .native, uri);
        try testing.expectError(bad, check("https://example.com/", .web, uri));
    }
    for ([_][]const u8{
        "example:/callback",
        "com.example.app://callback",
        "https://localhost/callback",
        "http://localhost:1234/callback",
        // Not among the specification's.
        "http://example.com/callback",
        "http://127.0.0.2/callback",
        "http://localhost.example.com/callback",
        "http://[::1]:80/callback",
        "http://[::1]",
        "com.examples:/callback",
        "com.exam:/callback",
        "com:/callback",
        "com.example",
        "com.example/x:y",
        "com.example.a(b:/callback",
        "com.example:/call back",
        "com.example:/#f",
        "",
        ":",
    }) |uri| {
        errdefer std.debug.print("{s}\n", .{uri});
        if (std.mem.eql(u8, uri, "http://[::1]")) {
            try check("https://example.com/", .native, uri);
            continue;
        }
        try testing.expectError(bad, check("https://example.com/", .native, uri));
    }
    try check("https://example.com/", .native, "COM.Example:/callback");
    try testing.expectError(bad, check("http://example.com/", .native, "com.example:/callback"));
}

// ── the URL and the redirect ────────────────────────────────────────────────

/// An `Io` that gives known randomness: RFC 7636 appendix B's octets to whoever
/// wants 32, and counts sleeps instead of sleeping.
const Known = struct {
    var draws: u32 = 0;
    var slept_s: i64 = 0;
    var fail_at: u32 = std.math.maxInt(u32);
    var vtable: std.Io.VTable = undefined;

    const octets = [32]u8{ 116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212, 37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121 };

    fn io() std.Io {
        draws = 0;
        slept_s = 0;
        fail_at = std.math.maxInt(u32);
        vtable = testing.io.vtable.*;
        vtable.randomSecure = random;
        vtable.sleep = sleep;
        return .{ .userdata = testing.io.userdata, .vtable = &vtable };
    }

    fn random(_: ?*anyopaque, out: []u8) std.Io.RandomSecureError!void {
        defer draws += 1;
        if (draws == fail_at) return error.EntropyUnavailable;
        // The first draw is `state`, the second the verifier.
        if (out.len == 32) {
            @memcpy(out, &octets);
            if (draws == 0) @memset(out, 0);
        } else for (out, 0..) |*b, i| {
            b.* = @intCast(i);
        }
    }

    fn sleep(_: ?*anyopaque, t: std.Io.Timeout) std.Io.Cancelable!void {
        slept_s += t.duration.raw.toSeconds();
    }
};

const rfc_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const rfc_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const known_state: [43]u8 = @splat('A');

test "the authorization URL, with the verifier and the challenge of RFC 7636 appendix B" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    var m = try metadata(arena.allocator(), metadata_example, false);
    var a: Authorization = try .init(Known.io(), testing.allocator, &m, .{ .client_id = "s6BhdRkqt3", .redirect_uri = "https://app.example.com/oauth2-callback", .device_id = "AAABBBCCCDDD" });
    defer a.deinit();
    try testing.expectEqualStrings(rfc_verifier, &a.verifier);
    try testing.expectEqualStrings(&known_state, &a.state);
    // The parameters of the specification's table, in its order.
    try testing.expectEqualStrings("https://account.example.com/oauth2/auth?response_type=code&client_id=s6BhdRkqt3" ++
        "&redirect_uri=https%3A%2F%2Fapp.example.com%2Foauth2-callback" ++
        "&scope=urn%3Amatrix%3Aclient%3Aapi%3A%2A%20urn%3Amatrix%3Aclient%3Adevice%3AAAABBBCCCDDD" ++
        "&state=" ++ known_state ++ "&response_mode=fragment&code_challenge=" ++ rfc_challenge ++ "&code_challenge_method=S256", a.url);
    try testing.expectEqualStrings("AAABBBCCCDDD", a.device_id);

    // A new device; a redirect to this machine, which needs the query.
    m.can_create_account = true;
    m.authorization_endpoint = "https://account.example.com/?auth";
    var b: Authorization = try .init(Known.io(), testing.allocator, &m, .{ .client_id = "a b", .redirect_uri = "http://127.0.0.1:1234/cb", .create_account = true });
    defer b.deinit();
    try testing.expectEqualStrings("ABCDEFGHJKLM", b.device_id);
    try testing.expectEqualStrings("https://account.example.com/?auth&response_type=code&client_id=a%20b", b.url[0.."https://account.example.com/?auth&response_type=code&client_id=a%20b".len]);
    try testing.expect(std.mem.find(u8, b.url, "&response_mode=query&") != null);
    try testing.expect(std.mem.endsWith(u8, b.url, "&prompt=create"));
}

test "a login that cannot begin" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const m = try metadata(arena.allocator(), metadata_example, false);
    const good: Authorization.Options = .{ .client_id = "c", .redirect_uri = "http://localhost:1234/cb" };
    try testing.expectError(error.NotOffered, Authorization.init(testing.io, gpa, &m, .{ .client_id = "c", .redirect_uri = good.redirect_uri, .create_account = true }));
    for ([_]Authorization.Options{
        .{ .client_id = "", .redirect_uri = good.redirect_uri },
        .{ .client_id = "a\nb", .redirect_uri = good.redirect_uri },
        .{ .client_id = "c", .redirect_uri = "" },
        .{ .client_id = "c", .redirect_uri = "http://localhost/#x" },
        .{ .client_id = "c", .redirect_uri = "http://example.com/cb" },
        .{ .client_id = "c", .redirect_uri = "https://example.com/cb", .response_mode = .query },
        .{ .client_id = "c", .redirect_uri = good.redirect_uri, .device_id = "" },
        .{ .client_id = "c", .redirect_uri = good.redirect_uri, .device_id = "A urn:matrix:client:device:B" },
        .{ .client_id = "c", .redirect_uri = good.redirect_uri, .device_id = "A\"" },
    }) |o| try testing.expectError(error.InvalidArgument, Authorization.init(testing.io, gpa, &m, o));
    for (0..3) |n| {
        const io = Known.io();
        Known.fail_at = @intCast(n);
        try testing.expectError(error.EntropyUnavailable, Authorization.init(io, gpa, &m, good));
    }
    // Not the same twice.
    var a: Authorization = try .init(testing.io, gpa, &m, good);
    defer a.deinit();
    var b: Authorization = try .init(testing.io, gpa, &m, good);
    defer b.deinit();
    try testing.expect(!std.mem.eql(u8, &a.state, &b.state));
    try testing.expect(!std.mem.eql(u8, &a.verifier, &b.verifier));
    try testing.expect(!std.mem.eql(u8, &a.state, &a.verifier));
    try testing.expect(!std.mem.eql(u8, a.device_id, b.device_id));
}

test "what comes back by the redirect" {
    const gpa = testing.allocator;
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var web: Authorization = try .init(Known.io(), gpa, &m, .{ .client_id = "c", .redirect_uri = "https://app.example.com/oauth2-callback" });
    defer web.deinit();
    var local: Authorization = try .init(Known.io(), gpa, &m, .{ .client_id = "c", .redirect_uri = "http://127.0.0.1:1/callback" });
    defer local.deinit();
    const state = "state=" ++ known_state;
    var refusal: Refusal = undefined;

    // The specification's examples, with this login's `state`.
    const front = "https://app.example.com/oauth2-callback#";
    {
        const got = try web.code(gpa, a, front ++ state ++ "&code=iuB7Eiz9heengah1joh2ioy9ahChuP6R", &refusal);
        defer gpa.free(got);
        try testing.expectEqualStrings("iuB7Eiz9heengah1joh2ioy9ahChuP6R", got);
    }
    try testing.expectError(error.StateMismatch, web.code(gpa, a, front ++ "state=ewubooN9weezeewah9fol4oothohroh3&code=iuB7Eiz9heengah1joh2ioy9ahChuP6R", &refusal));
    try testing.expectError(error.Refused, web.code(gpa, a, front ++ state ++ "&error=access_denied&error_description=The+resource+owner+or+authorization+server+denied+the+request.&error_uri=https%3A%2F%2Ferrors.example.com%2F", &refusal));
    try testing.expectEqual(0, refusal.status);
    try testing.expectEqualStrings("access_denied", refusal.errcode);
    try testing.expectEqualStrings("The resource owner or authorization server denied the request.", refusal.message);

    // The target of the browser's request, as a program on this machine reads it.
    for ([_][]const u8{ "/callback?code=a%2Fb&" ++ state, "http://127.0.0.1:1/callback?x=1&" ++ state ++ "&code=a%2Fb#", "/?code=a%2Fb&" ++ state ++ "#code=c" }) |callback| {
        const got = try local.code(gpa, a, callback, &refusal);
        defer gpa.free(got);
        try testing.expectEqualStrings("a/b", got);
    }

    const Case = struct { *const Authorization, []const u8, anyerror };
    for ([_]Case{
        // In the other half of the URI: not where it was asked for.
        .{ &web, "https://app.example.com/oauth2-callback?" ++ state ++ "&code=x", error.StateMismatch },
        .{ &local, "/callback#" ++ state ++ "&code=x", error.StateMismatch },
        .{ &local, "/favicon.ico", error.StateMismatch },
        .{ &local, "", error.StateMismatch },
        .{ &local, "/callback?code=x", error.StateMismatch },
        .{ &local, "/callback?state=&code=x", error.StateMismatch },
        .{ &local, "/callback?" ++ state ++ "A&code=x", error.StateMismatch },
        .{ &local, "/callback?state=" ++ @as([42]u8, @splat('A')) ++ "B&code=x", error.StateMismatch },
        .{ &local, "/callback?state=" ++ @as([42]u8, @splat('A')) ++ "&code=x", error.StateMismatch },
        // Whoever does not know the state cannot end the login either.
        .{ &local, "/callback?state=x&error=access_denied", error.StateMismatch },
        .{ &local, "/callback?error=access_denied", error.StateMismatch },
        .{ &local, "/callback?" ++ state, error.MalformedAnswer },
        .{ &local, "/callback?" ++ state ++ "&code=", error.MalformedAnswer },
        .{ &local, "/callback?" ++ state ++ "&code=x&code=y", error.MalformedAnswer },
        .{ &local, "/callback?" ++ state ++ "&" ++ state ++ "&code=y", error.MalformedAnswer },
        .{ &local, "/callback?" ++ state ++ "&error=", error.MalformedAnswer },
        .{ &local, "/callback?" ++ state ++ "&error=a%1Bb", error.MalformedAnswer },
        // RFC 9207: another server's answer.
        .{ &local, "/callback?" ++ state ++ "&code=x&iss=https%3A%2F%2Faccount.example.com", error.MalformedAnswer },
        .{ &local, "/callback?" ++ state ++ "&error=access_denied&iss=https%3A%2F%2Fevil.example", error.MalformedAnswer },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case[1]});
        try testing.expectError(case[2], case[0].code(gpa, a, case[1], &refusal));
    }
    // A description that would reach a terminal as more than text is left out.
    try testing.expectError(error.Refused, local.code(gpa, a, "/callback?" ++ state ++ "&error=server_error&error_description=%1B[2J", &refusal));
    try testing.expectEqualStrings("server_error", refusal.errcode);
    try testing.expectEqualStrings("", refusal.message);

    // The issuer, when the server says that it names it.
    local.names_issuer = true;
    try testing.expectError(error.MalformedAnswer, local.code(gpa, a, "/callback?" ++ state ++ "&code=x", &refusal));
    gpa.free(try local.code(gpa, a, "/callback?" ++ state ++ "&code=x&iss=https%3A%2F%2Faccount.example.com%2F", &refusal));
    local.names_issuer = false;

    const filler = try a.alloc(u8, Authorization.max_callback);
    @memset(filler, 'x');
    const head = "/callback?" ++ state ++ "&code=";
    @memcpy(filler[0..head.len], head);
    gpa.free(try local.code(gpa, a, filler, &refusal));
    const longer = try std.mem.concat(a, u8, &.{ filler, "x" });
    try testing.expectError(error.StateMismatch, local.code(gpa, a, longer, &refusal));
}

// ── the requests ────────────────────────────────────────────────────────────

const json_type: []const http.Header = &.{.{ .name = "Content-Type", .value = "application/json" }};

const Step = struct {
    method: http.Method = .get,
    url: []const u8,
    token: ?[]const u8 = null,
    /// The whole body of a form, or of JSON when it begins with `{`.
    body: ?[]const u8 = null,
    status: u16 = 200,
    headers: []const http.Header = json_type,
    answer: []const u8 = "{}",
    /// No answer at all.
    fails: bool = false,
    /// The caller's cancelation arrives in this request.
    cancels: bool = false,
};

const hs = "https://hs.example.org/_matrix/client/";
const issuer = "https://account.example.com/oauth2/";
const metadata_step: Step = .{ .url = hs ++ "v1/auth_metadata", .answer = metadata_example };

fn post(comptime path: []const u8, body: []const u8, status: u16, answer: []const u8) Step {
    return .{ .method = .post, .url = issuer ++ path, .body = body, .status = status, .answer = answer };
}

fn whoamiStep(token: []const u8, status: u16, answer: []const u8) Step {
    return .{ .url = hs ++ "v3/account/whoami", .token = token, .status = status, .answer = answer };
}

const Rig = struct {
    steps: []const Step,
    next: usize = 0,
    failure: ?anyerror = null,
    c: Client,
    arena: std.heap.ArenaAllocator,
    refusal: Refusal,
    stored: usize,

    fn init(r: *Rig, steps: []const Step, stored: ?client.Session) !void {
        return r.initWith(testing.allocator, Known.io(), steps, stored);
    }

    fn initWith(r: *Rig, gpa: Allocator, io: std.Io, steps: []const Step, stored: ?client.Session) !void {
        r.* = .{ .steps = steps, .c = undefined, .arena = .init(testing.allocator), .refusal = undefined, .stored = 0 };
        r.c = try .init(io, gpa, "https://hs.example.org", .{
            .http = .{ .round_tripper = .{ .ctx = r, .round_trip = roundTrip } },
            .on_tokens = .{ .ctx = r, .store = store },
        });
        errdefer r.c.deinit();
        if (stored) |s| try r.c.restore(s);
    }

    fn deinit(r: *Rig) void {
        r.c.deinit();
        r.arena.deinit();
    }

    fn store(ctx: ?*anyopaque, s: client.Session) void {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        r.stored += 1;
        if (s.client_id == null) r.failure = r.failure orelse error.TestUnexpectedResult;
    }

    fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
        const r: *Rig = @ptrCast(@alignCast(ctx.?));
        r.check(req) catch |err| {
            r.failure = r.failure orelse err;
            return error.Intercepted;
        };
        const step = r.steps[r.next];
        r.next += 1;
        if (step.fails) return error.ConnectFailed;
        if (step.cancels) return error.Canceled;
        return c.synthetic(.{ .status = step.status, .headers = step.headers, .body = step.answer });
    }

    fn check(r: *Rig, req: http.Client.RoundTripRequest) !void {
        if (r.next == r.steps.len) return error.UnexpectedRequest;
        const step = r.steps[r.next];
        try testing.expectEqual(step.method, req.method);
        var buf: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.print("{t}://{s}{s}", .{ req.url.scheme, req.url.host, req.url.path });
        if (req.url.query.len != 0) try w.print("?{s}", .{req.url.query});
        try testing.expectEqualStrings(step.url, w.buffered());
        var token: ?[]const u8 = null;
        var body_type: ?[]const u8 = null;
        for (req.headers) |h| {
            if (std.mem.eql(u8, h.name, "Authorization")) token = h.value;
            if (std.mem.eql(u8, h.name, "Content-Type")) body_type = h.value;
        }
        if (step.token) |t| {
            try testing.expectEqualStrings("Bearer ", token.?[0..7]);
            try testing.expectEqualStrings(t, token.?[7..]);
        } else try testing.expectEqual(null, token);
        if (step.body) |body| {
            try testing.expectEqualStrings(body, req.body.?);
            try testing.expectEqualStrings(if (body[0] == '{') "application/json" else "application/x-www-form-urlencoded", body_type.?);
        } else try testing.expectEqual(null, req.body);
    }

    fn done(r: *Rig) !void {
        if (r.failure) |err| return err;
        try testing.expectEqual(r.steps.len, r.next);
    }

    fn whoami(r: *Rig) !void {
        var req = try api.whoami(testing.allocator);
        defer req.deinit(testing.allocator);
        _ = try r.c.call(r.arena.allocator(), &req, &r.refusal);
    }

    fn expectTokens(r: *Rig, access: []const u8, refresh: ?[]const u8) !void {
        const s = (try r.c.session()).?;
        defer r.c.freeSession(s);
        try testing.expectEqualStrings("@alice:localhost", s.user_id);
        try testing.expectEqualStrings("AAABBBCCCDDD", s.device_id);
        try testing.expectEqualStrings(access, s.access_token);
        if (refresh) |t| try testing.expectEqualStrings(t, s.refresh_token.?) else try testing.expectEqual(null, s.refresh_token);
        try testing.expectEqualStrings("s6BhdRkqt3", s.client_id.?);
    }

    fn authorization(r: *Rig, m: *const oauth.Metadata) !Authorization {
        return .init(r.c.io, testing.allocator, m, .{ .client_id = "s6BhdRkqt3", .redirect_uri = "https://app.example.com/oauth2-callback", .device_id = "AAABBBCCCDDD" });
    }
};

const callback_example = "https://app.example.com/oauth2-callback#state=" ++ known_state ++ "&code=iuB7Eiz9heengah1joh2ioy9ahChuP6R";
/// The specification's sample request, in RFC 6749 §4.1.3's encoding.
const exchange_body = "grant_type=authorization_code&code=iuB7Eiz9heengah1joh2ioy9ahChuP6R&redirect_uri=https%3A%2F%2Fapp.example.com%2Foauth2-callback&client_id=s6BhdRkqt3&code_verifier=" ++ rfc_verifier;
/// Its sample response.
const token_example = "{\"access_token\":\"2YotnFZFEjr1zCsicMWpAA\",\"token_type\":\"Bearer\",\"expires_in\":299,\"refresh_token\":\"tGz3JOkF0XG5Qx2TlKWIA\",\"scope\":\"urn:matrix:client:api:* urn:matrix:client:device:AAABBBCCCDDD\"}";
const alice = "{\"user_id\":\"@alice:localhost\",\"device_id\":\"AAABBBCCCDDD\"}";
const exchanged = [_]Step{
    post("token", exchange_body, 200, token_example),
    whoamiStep("2YotnFZFEjr1zCsicMWpAA", 200, alice),
};
const revoke_example = "token=tGz3JOkF0XG5Qx2TlKWIA&token_type_hint=refresh_token&client_id=s6BhdRkqt3";

const session: client.Session = .{ .user_id = "@alice:localhost", .device_id = "AAABBBCCCDDD", .access_token = "A1", .refresh_token = "R/1", .client_id = "s6BhdRkqt3" };
const renew_body = "grant_type=refresh_token&refresh_token=R%2F1&client_id=s6BhdRkqt3";
const tuwunel_expired = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"soft_logout\":true,\"error\":\"M_UNKNOWN_TOKEN: Expired access token.\"}";
const tuwunel_unknown = "{\"errcode\":\"M_UNKNOWN_TOKEN\",\"error\":\"M_UNKNOWN_TOKEN: Unknown access token.\"}";
const tuwunel_renewed = "{\"access_token\":\"a4tgC5nrUxzgArPjOrklUa32C0FZXQ8y\",\"expires_in\":5,\"refresh_token\":\"refresh_4Yq8r62TfyNzGm96zFc295uebZ9gz05Y\",\"token_type\":\"Bearer\"}";
const tuwunel_bad_refresh = "{\"error\":\"invalid_grant\",\"error_description\":\"M_FORBIDDEN: Invalid refresh token\"}";

test "a session from the registration to the logout" {
    const registration = comptime blk: {
        break :blk "{\"client_uri\":\"https://example.com/\",\"redirect_uris\":[\"https://app.example.com/oauth2-callback\"],\"response_types\":[\"code\"],\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"token_endpoint_auth_method\":\"none\",\"application_type\":\"web\"}";
    };
    const steps = [_]Step{
        metadata_step,
        // The specification's answer.
        post("clients/register", registration, 201, "{\"client_id\":\"s6BhdRkqt3\",\"client_uri\":\"https://example.com/\",\"token_endpoint_auth_method\":\"none\",\"response_types\":[\"code\"],\"grant_types\":[\"authorization_code\",\"refresh_token\"],\"application_type\":\"web\"}"),
    } ++ exchanged ++ [_]Step{
        whoamiStep("2YotnFZFEjr1zCsicMWpAA", 401, tuwunel_expired),
        metadata_step,
        post("token", "grant_type=refresh_token&refresh_token=tGz3JOkF0XG5Qx2TlKWIA&client_id=s6BhdRkqt3", 200, tuwunel_renewed),
        whoamiStep("a4tgC5nrUxzgArPjOrklUa32C0FZXQ8y", 200, alice),
        metadata_step,
        // An empty answer, as from tuwunel.
        post("revoke", "token=refresh_4Yq8r62TfyNzGm96zFc295uebZ9gz05Y&token_type_hint=refresh_token&client_id=s6BhdRkqt3", 200, ""),
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = (try r.c.oauthMetadata(a, &r.refusal)).?;
    const id = try r.c.registerOAuth(a, &m, .{ .client_uri = "https://example.com/", .application_type = .web, .redirect_uris = &.{"https://app.example.com/oauth2-callback"} }, &r.refusal);
    try testing.expectEqualStrings("s6BhdRkqt3", id);
    var login = try r.authorization(&m);
    defer login.deinit();
    // Somebody else's redirect changes nothing.
    try testing.expectError(error.StateMismatch, r.c.finishOAuth(a, &login, "/?code=x&state=y", &r.refusal));
    try r.c.finishOAuth(a, &login, callback_example, &r.refusal);
    try r.expectTokens("2YotnFZFEjr1zCsicMWpAA", "tGz3JOkF0XG5Qx2TlKWIA");
    try testing.expectEqual(1, r.stored);
    try r.whoami();
    try r.expectTokens("a4tgC5nrUxzgArPjOrklUa32C0FZXQ8y", "refresh_4Yq8r62TfyNzGm96zFc295uebZ9gz05Y");
    try testing.expectEqual(2, r.stored);
    try r.c.logout(a, &r.refusal);
    try testing.expectEqual(null, try r.c.session());
    try r.done();
}

test "a server without the OAuth 2.0 API, and one that does not answer" {
    const steps = [_]Step{
        // The specification's answer, the same with another status, and a server
        // older than the endpoint.
        .{ .url = metadata_step.url, .status = 404, .answer = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"Legacy authentication is in use on this homeserver.\"}" },
        .{ .url = metadata_step.url, .status = 400, .answer = "{\"errcode\":\"M_UNRECOGNIZED\",\"error\":\"x\"}" },
        .{ .url = metadata_step.url, .status = 404, .answer = "<html>" },
        .{ .url = metadata_step.url, .status = 502, .answer = "<html>" },
        .{ .url = metadata_step.url, .status = 201, .answer = metadata_example },
        .{ .url = metadata_step.url, .status = 302, .headers = &.{.{ .name = "Location", .value = "https://evil.example/" }} },
        .{ .url = metadata_step.url, .answer = "{" },
        .{ .url = metadata_step.url, .answer = "{\"issuer\":\"a\"," ++ metadata_example[1..] },
        .{ .url = metadata_step.url, .answer = "{\"deep\":" ++ @as([16]u8, @splat('[')) ++ @as([16]u8, @splat(']')) ++ "," ++ metadata_example[1..] },
        .{ .url = metadata_step.url, .answer = "{\"deep\":" ++ @as([15]u8, @splat('[')) ++ @as([15]u8, @splat(']')) ++ "," ++ metadata_example[1..] },
        .{ .url = metadata_step.url, .answer = comptime &@as([256 * 1024 + 1]u8, @splat(' ')) },
        .{ .url = metadata_step.url, .fails = true },
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    for (0..3) |_| try testing.expectEqual(null, try r.c.oauthMetadata(a, &r.refusal));
    for ([_]u16{ 502, 201, 302 }) |status| {
        try testing.expectError(error.Refused, r.c.oauthMetadata(a, &r.refusal));
        try testing.expectEqual(status, r.refusal.status);
    }
    for (0..3) |_| try testing.expectError(error.MalformedAnswer, r.c.oauthMetadata(a, &r.refusal));
    try testing.expect(try r.c.oauthMetadata(a, &r.refusal) != null);
    try testing.expectError(error.AnswerTooBig, r.c.oauthMetadata(a, &r.refusal));
    try testing.expectError(error.ConnectFailed, r.c.oauthMetadata(a, &r.refusal));
    try r.done();
}

test "a refused registration" {
    const body = "{\"client_uri\":\"https://example.com/\",\"grant_types\":[\"refresh_token\",\"urn:ietf:params:oauth:grant-type:device_code\"],\"token_endpoint_auth_method\":\"none\",\"application_type\":\"native\"}";
    const steps = [_]Step{
        // From tuwunel.
        post("clients/register", body, 400, "{\"error\":\"invalid_client_metadata\",\"error_description\":\"client_uri must be an https URL with a host and no userinfo\"}"),
        .{ .method = .post, .url = issuer ++ "clients/register", .body = body, .status = 307, .headers = &.{.{ .name = "Location", .value = "https://evil.example/" }} },
        post("clients/register", body, 201, "{\"client_id\":\"\"}"),
        post("clients/register", body, 201, "{\"client_id\":\"a\\u0000\"}"),
        post("clients/register", body, 201, "{\"client_id\":1}"),
        post("clients/register", body, 201, "[]"),
        // Seen from servers, though the RFC wants 201.
        post("clients/register", body, 200, "{\"client_id\":\"x\"}"),
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    const me: oauth.Registration = .{ .client_uri = "https://example.com/", .device_grant = true };
    try testing.expectError(error.Refused, r.c.registerOAuth(a, &m, me, &r.refusal));
    try testing.expectEqual(400, r.refusal.status);
    try testing.expect(r.refusal.is("invalid_client_metadata"));
    try testing.expectEqualStrings("client_uri must be an https URL with a host and no userinfo", r.refusal.message);
    try testing.expectError(error.Refused, r.c.registerOAuth(a, &m, me, &r.refusal));
    for (0..4) |_| try testing.expectError(error.MalformedAnswer, r.c.registerOAuth(a, &m, me, &r.refusal));
    try testing.expectEqualStrings("x", try r.c.registerOAuth(a, &m, me, &r.refusal));
    try r.done();
}

test "tokens that cannot be kept" {
    const tokens = exchanged[0];
    const revoked = post("revoke", revoke_example, 200, "");
    const Case = struct { steps: []const Step, err: anyerror };
    const bad = struct {
        fn f(comptime from: []const u8, comptime to: []const u8) Step {
            @setEvalBranchQuota(100_000);
            const at = comptime std.mem.find(u8, token_example, from).?;
            return post("token", exchange_body, 200, token_example[0..at] ++ to ++ token_example[at + from.len ..]);
        }
    }.f;
    for ([_]Case{
        // From tuwunel: a code twice, or of another login.
        .{ .steps = &.{post("token", exchange_body, 400, "{\"error\":\"invalid_grant\",\"error_description\":\"M_FORBIDDEN: Invalid or expired authorization code\"}")}, .err = error.Refused },
        .{ .steps = &.{.{ .method = .post, .url = issuer ++ "token", .body = exchange_body, .status = 307, .headers = &.{.{ .name = "Location", .value = issuer ++ "token2" }} }}, .err = error.Refused },
        .{ .steps = &.{.{ .method = .post, .url = issuer ++ "token", .body = exchange_body, .fails = true }}, .err = error.ConnectFailed },
        .{ .steps = &.{bad("\"Bearer\"", "\"mac\"")}, .err = error.MalformedAnswer },
        .{ .steps = &.{bad("token_type", "tokentype")}, .err = error.MalformedAnswer },
        .{ .steps = &.{bad("access_token", "accesstoken")}, .err = error.MalformedAnswer },
        .{ .steps = &.{post("token", exchange_body, 200, "[]")}, .err = error.MalformedAnswer },
        .{ .steps = &.{post("token", exchange_body, 200, "{\"access_token\":\"x\"," ++ token_example[1..])}, .err = error.MalformedAnswer },
        // Nothing that could be sent in a header; the server is told all the same.
        .{ .steps = &.{ bad("2YotnFZFEjr1zCsicMWpAA", "a\\r\\nX: y"), revoked }, .err = error.MalformedAnswer },
        // Another device than the one asked for, or none, or no user.
        .{ .steps = &.{ tokens, whoamiStep("2YotnFZFEjr1zCsicMWpAA", 200, "{\"user_id\":\"@alice:localhost\",\"device_id\":\"OTHER\"}"), revoked }, .err = error.MalformedAnswer },
        .{ .steps = &.{ tokens, whoamiStep("2YotnFZFEjr1zCsicMWpAA", 200, "{\"user_id\":\"@alice:localhost\"}"), revoked }, .err = error.MalformedAnswer },
        .{ .steps = &.{ tokens, whoamiStep("2YotnFZFEjr1zCsicMWpAA", 200, "{\"device_id\":\"AAABBBCCCDDD\"}"), revoked }, .err = error.MalformedAnswer },
        .{ .steps = &.{ tokens, whoamiStep("2YotnFZFEjr1zCsicMWpAA", 200, "{\"user_id\":\"alice\",\"device_id\":\"AAABBBCCCDDD\"}"), revoked }, .err = error.MalformedAnswer },
        .{ .steps = &.{ tokens, whoamiStep("2YotnFZFEjr1zCsicMWpAA", 200, "[]"), revoked }, .err = error.MalformedAnswer },
        // The first error is the one to tell, whatever becomes of the revocation.
        .{ .steps = &.{ tokens, whoamiStep("2YotnFZFEjr1zCsicMWpAA", 403, "{\"errcode\":\"M_USER_DEACTIVATED\",\"error\":\"x\"}"), post("revoke", revoke_example, 500, "{\"error\":\"server_error\"}") }, .err = error.Refused },
    }) |case| {
        errdefer std.debug.print("{s}\n", .{case.steps[0].answer});
        var r: Rig = undefined;
        // What is there already stays.
        try r.init(case.steps, session);
        defer r.deinit();
        const a = r.arena.allocator();
        const m = try metadata(a, metadata_example, false);
        var login = try r.authorization(&m);
        defer login.deinit();
        try testing.expectError(case.err, r.c.finishOAuth(a, &login, callback_example, &r.refusal));
        try r.done();
        try r.expectTokens("A1", "R/1");
        try testing.expectEqual(0, r.stored);
        if (case.steps.len == 3 and case.err == error.Refused) try testing.expect(r.refusal.is("M_USER_DEACTIVATED"));
    }
}

test "a login canceled before the user is known revokes nothing (decision 2026-12-15)" {
    // The cancelation reaches the `whoami` that follows the exchange of the code:
    // the tokens are not revoked, because a request after a delivered cancel
    // would run uncanceled. Mutant 692 of the 2026-12-15 audit.
    const steps = [_]Step{
        exchanged[0],
        .{ .url = hs ++ "v3/account/whoami", .token = "2YotnFZFEjr1zCsicMWpAA", .cancels = true },
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var login = try r.authorization(&m);
    defer login.deinit();
    try testing.expectError(error.Canceled, r.c.finishOAuth(a, &login, callback_example, &r.refusal));
    // `done` fails on a request beyond the script (the revocation), and on one not made.
    try r.done();
    try r.expectTokens("A1", "R/1");
    try testing.expectEqual(0, r.stored);
}

test "tokens in other words" {
    // RFC 6749 §5.1: the type in any case, and everything else is optional.
    const steps = [_]Step{
        post("token", exchange_body, 200, "{\"access_token\":\"A1\",\"token_type\":\"bearer\"}"),
        whoamiStep("A1", 200, alice),
        whoamiStep("A1", 401, tuwunel_unknown),
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var login = try r.authorization(&m);
    defer login.deinit();
    try r.c.finishOAuth(a, &login, callback_example, &r.refusal);
    try r.expectTokens("A1", null);
    // Nothing to renew with.
    try testing.expectError(error.LoggedOut, r.whoami());
    try r.done();
}

test "ways for an OAuth session to end" {
    const expired = whoamiStep("A1", 401, tuwunel_expired);
    const unknown = whoamiStep("A1", 401, tuwunel_unknown);
    const renewal = post("token", renew_body, 400, tuwunel_bad_refresh);
    const Case = struct { steps: []const Step, err: anyerror, kept: bool };
    for ([_]Case{
        // Whether the device is still there is what the access token's refusal says.
        .{ .steps = &.{ expired, metadata_step, renewal }, .err = error.SoftLogout, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, renewal }, .err = error.LoggedOut, .kept = false },
        // The endpoint is gone, moved or in trouble: that says nothing of the token.
        .{ .steps = &.{ unknown, .{ .url = metadata_step.url, .status = 404, .answer = "{\"errcode\":\"M_UNRECOGNIZED\"}" } }, .err = error.Refused, .kept = true },
        .{ .steps = &.{ unknown, .{ .url = metadata_step.url, .status = 403, .answer = "{\"errcode\":\"M_FORBIDDEN\"}" } }, .err = error.Refused, .kept = true },
        .{ .steps = &.{ unknown, .{ .url = metadata_step.url, .answer = "{}" } }, .err = error.MalformedAnswer, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, post("token", renew_body, 429, "{\"error\":\"slow_down\"}") }, .err = error.Refused, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, post("token", renew_body, 400, "<html>") }, .err = error.Refused, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, post("token", renew_body, 503, "{\"error\":\"temporarily_unavailable\"}") }, .err = error.Refused, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, .{ .method = .post, .url = issuer ++ "token", .body = renew_body, .status = 308, .headers = &.{.{ .name = "Location", .value = "https://evil.example/" }} } }, .err = error.Refused, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, post("token", renew_body, 200, "{}") }, .err = error.MalformedAnswer, .kept = true },
        .{ .steps = &.{ unknown, metadata_step, post("token", renew_body, 200, "{\"access_token\":\"a b\",\"token_type\":\"Bearer\"}") }, .err = error.MalformedAnswer, .kept = true },
    }) |case| {
        var r: Rig = undefined;
        try r.init(case.steps, session);
        defer r.deinit();
        try testing.expectError(case.err, r.whoami());
        try r.done();
        if (case.kept) try r.expectTokens("A1", "R/1") else try testing.expectEqual(null, try r.c.session());
        try testing.expectEqual(0, r.stored);
    }
}

test "a server that keeps the refresh token" {
    const steps = [_]Step{
        whoamiStep("A1", 401, tuwunel_expired),
        metadata_step,
        post("token", renew_body, 200, "{\"access_token\":\"A2\",\"token_type\":\"Bearer\"}"),
        whoamiStep("A2", 200, alice),
    };
    var r: Rig = undefined;
    try r.init(&steps, session);
    defer r.deinit();
    try r.whoami();
    try r.expectTokens("A2", "R/1");
    try r.done();
}

test "a logout that the server does not confirm" {
    const body = "token=R%2F1&token_type_hint=refresh_token&client_id=s6BhdRkqt3";
    const Case = struct { steps: []const Step, err: anyerror };
    for ([_]Case{
        .{ .steps = &.{ metadata_step, post("revoke", body, 401, "{\"error\":\"invalid_client\"}") }, .err = error.Refused },
        .{ .steps = &.{ metadata_step, post("revoke", body, 503, "") }, .err = error.Refused },
        .{ .steps = &.{ metadata_step, .{ .method = .post, .url = issuer ++ "revoke", .body = body, .status = 307, .headers = &.{.{ .name = "Location", .value = "https://evil.example/" }} } }, .err = error.Refused },
        .{ .steps = &.{ metadata_step, .{ .method = .post, .url = issuer ++ "revoke", .body = body, .fails = true } }, .err = error.ConnectFailed },
        .{ .steps = &.{.{ .url = metadata_step.url, .status = 404 }}, .err = error.Refused },
    }) |case| {
        var r: Rig = undefined;
        try r.init(case.steps, session);
        defer r.deinit();
        try testing.expectError(case.err, r.c.logout(r.arena.allocator(), &r.refusal));
        try r.expectTokens("A1", "R/1");
        try r.done();
    }
    // Only an access token to revoke: the specification's example has one.
    const steps = [_]Step{ metadata_step, post("revoke", "token=mat_ooreiPhei2wequu9fohkai3AeBaec9oo&token_type_hint=access_token&client_id=s6BhdRkqt3", 200, "") };
    var alone = session;
    alone.access_token = "mat_ooreiPhei2wequu9fohkai3AeBaec9oo";
    alone.refresh_token = null;
    var r: Rig = undefined;
    try r.init(&steps, alone);
    defer r.deinit();
    try r.c.logout(r.arena.allocator(), &r.refusal);
    try testing.expectEqual(null, try r.c.session());
    try r.done();
    // A stored `client_id` is checked like the rest.
    for ([_][]const u8{ "", "a\n" }) |id| {
        alone.client_id = id;
        try testing.expectError(error.InvalidArgument, r.c.restore(alone));
    }
}

// ── the device grant ────────────────────────────────────────────────────────

const Screen = struct {
    uri: [128]u8 = undefined,
    uri_len: usize = 0,
    code: [64]u8 = undefined,
    code_len: usize = 0,
    complete: bool = false,
    shown: u32 = 0,
    declines: bool = false,

    fn hook(s: *Screen) oauth.PromptHook {
        return .{ .ctx = s, .show = show };
    }

    fn show(ctx: ?*anyopaque, p: oauth.Prompt) error{Declined}!void {
        const s: *Screen = @ptrCast(@alignCast(ctx.?));
        s.shown += 1;
        s.uri_len = p.verification_uri.len;
        @memcpy(s.uri[0..s.uri_len], p.verification_uri);
        s.code_len = p.user_code.len;
        @memcpy(s.code[0..s.code_len], p.user_code);
        s.complete = p.verification_uri_complete != null;
        if (s.declines) return error.Declined;
    }
};

const device_request = "scope=urn%3Amatrix%3Aclient%3Aapi%3A%2A+urn%3Amatrix%3Aclient%3Adevice%3AAAABBBCCCDDD&client_id=s6BhdRkqt3";
/// tuwunel's, at another address.
const device_answer = "{\"device_code\":\"nq59yHVCEexxMau1KBw3KV5lNBT3WXas4JzuvBaLkmwHISW67zo1ltlNwhgd2mpS\",\"expires_in\":1800,\"interval\":5,\"user_code\":\"QMZJF-HCKGT\",\"verification_uri\":\"https://account.example.com/device\",\"verification_uri_complete\":\"https://account.example.com/device?user_code=QMZJF-HCKGT\"}";
const poll_body = "device_code=nq59yHVCEexxMau1KBw3KV5lNBT3WXas4JzuvBaLkmwHISW67zo1ltlNwhgd2mpS&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&client_id=s6BhdRkqt3";
const asked = post("device", device_request, 200, device_answer);
const pending = post("token", poll_body, 400, "{\"error\":\"authorization_pending\",\"error_description\":\"The user has not yet completed authorization\"}");
/// MAS answers with another status than RFC 8628 §3.5 has it.
const mas_pending = post("token", poll_body, 403, "{\"error\":\"authorization_pending\",\"error_description\":\"The authorization request is still pending\"}");
/// tuwunel's.
const granted = post("token", poll_body, 200, "{\"access_token\":\"IiF1yq4QvhOdS9e2jxFiM22PzznFkATo\",\"expires_in\":5,\"refresh_token\":\"refresh_FL9uV6mEKuEAp1Tkxtg0wqt7PVpsQKX2\",\"scope\":\"urn:matrix:client:api:* urn:matrix:client:device:AAABBBCCCDDD\",\"token_type\":\"Bearer\"}");

test "a login with the device grant" {
    const steps = [_]Step{ asked, pending, mas_pending, granted, whoamiStep("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", 200, alice) };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var screen: Screen = .{};
    try r.c.loginDevice(a, &m, .{ .client_id = "s6BhdRkqt3", .device_id = "AAABBBCCCDDD", .prompt = screen.hook() }, &r.refusal);
    try r.expectTokens("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", "refresh_FL9uV6mEKuEAp1Tkxtg0wqt7PVpsQKX2");
    try testing.expectEqual(1, r.stored);
    try testing.expectEqual(1, screen.shown);
    try testing.expectEqualStrings("https://account.example.com/device", screen.uri[0..screen.uri_len]);
    try testing.expectEqualStrings("QMZJF-HCKGT", screen.code[0..screen.code_len]);
    try testing.expect(screen.complete);
    try testing.expectEqual(10, Known.slept_s);
    try r.done();
}

/// The token endpoint cannot be reached.
const poll_fails: Step = .{ .method = .post, .url = issuer ++ "token", .body = poll_body, .fails = true };

test "a login with the device grant survives a poll that fails on the wire (RFC 8628 section 3.5)" {
    // Interval 5: the first failure waits 5*2 = 10 s, the second 5*4 = 20 s, then the grant.
    const steps = [_]Step{ asked, poll_fails, poll_fails, granted, whoamiStep("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", 200, alice) };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var screen: Screen = .{};
    try r.c.loginDevice(a, &m, .{ .client_id = "s6BhdRkqt3", .device_id = "AAABBBCCCDDD", .prompt = screen.hook() }, &r.refusal);
    try r.expectTokens("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", "refresh_FL9uV6mEKuEAp1Tkxtg0wqt7PVpsQKX2");
    try testing.expectEqual(1, screen.shown);
    try testing.expectEqual(30, Known.slept_s);
    try r.done();
}

test "a device grant that does not end in a session" {
    const Case = struct { steps: []const Step, err: anyerror, code: []const u8 = "", status: ?u16 = null, declines: bool = false, shown: u32 = 1 };
    const bad_prompt = struct {
        fn f(comptime from: []const u8, comptime to: []const u8) Step {
            @setEvalBranchQuota(100_000);
            const at = comptime std.mem.find(u8, device_answer, from).?;
            return post("device", device_request, 200, device_answer[0..at] ++ to ++ device_answer[at + from.len ..]);
        }
    }.f;
    for ([_]Case{
        .{ .steps = &.{ asked, pending, post("token", poll_body, 400, "{\"error\":\"access_denied\",\"error_description\":\"The authorization request was denied\"}") }, .err = error.Refused, .code = "access_denied", .status = 400 },
        .{ .steps = &.{ asked, pending, post("token", poll_body, 400, "{\"error\":\"expired_token\"}") }, .err = error.Refused, .code = "expired_token", .status = 400 },
        .{ .steps = &.{post("device", device_request, 401, "{\"error\":\"invalid_client\"}")}, .err = error.Refused, .code = "invalid_client", .status = 401, .shown = 0 },
        .{ .steps = &.{post("device", device_request, 503, "{}")}, .err = error.Refused, .status = 503, .shown = 0 },
        .{ .steps = &.{.{ .method = .post, .url = issuer ++ "device", .body = device_request, .status = 307, .headers = &.{.{ .name = "Location", .value = "https://evil.example/" }} }}, .err = error.Refused, .status = 307, .shown = 0 },
        // A token endpoint that never answers: every poll is retried with a doubling wait (10 s
        // from interval 5, at most 60 s) until the next one would come at or after expires_in
        // (1800 s: 31 waits, 1750 s slept), then the device code is expired. Never prompted.
        .{ .steps = &([_]Step{asked} ++ @as([32]Step, @splat(poll_fails))), .err = error.Refused, .code = "expired_token", .status = 0, .shown = 0 },
        .{ .steps = &.{post("device", device_request, 200, "[]")}, .err = error.MalformedAnswer, .shown = 0 },
        .{ .steps = &.{ asked, pending }, .err = error.PromptDeclined, .declines = true },
        // What would be shown to the user is the server's text.
        .{ .steps = &.{ bad_prompt("https://account.example.com/device\"", "javascript:alert(1)\""), pending }, .err = error.MalformedAnswer, .shown = 0 },
        .{ .steps = &.{ bad_prompt("https://account.example.com/device\"", "http://account.example.com/device\""), pending }, .err = error.MalformedAnswer, .shown = 0 },
        .{ .steps = &.{ bad_prompt("QMZJF-HCKGT", "\\u001b[2J"), pending }, .err = error.MalformedAnswer, .shown = 0 },
        .{ .steps = &.{ asked, post("token", poll_body, 200, "{\"access_token\":\"x\",\"token_type\":\"mac\"}") }, .err = error.MalformedAnswer },
    }) |case| {
        var r: Rig = undefined;
        try r.init(case.steps, null);
        defer r.deinit();
        const a = r.arena.allocator();
        const m = try metadata(a, metadata_example, false);
        var screen: Screen = .{ .declines = case.declines };
        try testing.expectError(case.err, r.c.loginDevice(a, &m, .{ .client_id = "s6BhdRkqt3", .device_id = "AAABBBCCCDDD", .prompt = screen.hook() }, &r.refusal));
        try r.done();
        // It says something when a request was refused or failed.
        if (case.err != error.MalformedAnswer) try testing.expectEqualStrings(case.code, r.refusal.errcode);
        if (case.status) |status| try testing.expectEqual(status, r.refusal.status);
        try testing.expectEqual(case.shown, screen.shown);
        try testing.expectEqual(null, try r.c.session());
    }
    // The address with the code in it is only a convenience.
    const steps = [_]Step{ bad_prompt("https://account.example.com/device?", "tel:"), pending, post("token", poll_body, 400, "{\"error\":\"expired_token\"}") };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    var m = try metadata(a, metadata_example, false);
    var screen: Screen = .{};
    const d: Client.DeviceLogin = .{ .client_id = "s6BhdRkqt3", .device_id = "AAABBBCCCDDD", .prompt = screen.hook() };
    try testing.expectError(error.Refused, r.c.loginDevice(a, &m, d, &r.refusal));
    try testing.expectEqual(1, screen.shown);
    try testing.expect(!screen.complete);
    try r.done();

    // Not sent at all.
    var other = d;
    other.client_id = "";
    try testing.expectError(error.InvalidArgument, r.c.loginDevice(a, &m, other, &r.refusal));
    other = d;
    other.device_id = "a b";
    try testing.expectError(error.InvalidArgument, r.c.loginDevice(a, &m, other, &r.refusal));
    m.device_authorization_endpoint = null;
    try testing.expectError(error.NotOffered, r.c.loginDevice(a, &m, d, &r.refusal));
    try r.done();
}

test "an OAuth endpoint that goes silent is given up, also by the device grant" {
    // `oauthdevice` reads its answers with the limit of the HTTP client alone.
    for ([_][3]u32{ .{ 0, 7_000, 7_000 }, .{ 500, 7_000, 500 } }) |case| {
        var c: Client = try .init(testing.io, testing.allocator, "https://example.org", .{ .body_timeout_ms = case[1], .http = .{ .body_read_timeout_ms = case[0] } });
        defer c.deinit();
        try testing.expectEqual(case[2], c.http_client.options.body_read_timeout_ms);
    }
}

// ── the session in use ──────────────────────────────────────────────────────

test "several tasks, one renewal of an OAuth session" {
    const Server = struct {
        renewals: std.atomic.Value(u32) = .init(0),
        wrong: std.atomic.Value(u32) = .init(0),

        fn roundTrip(ctx: ?*anyopaque, c: *http.Client, req: http.Client.RoundTripRequest) http.Client.Error!http.Client.Response {
            const s: *@This() = @ptrCast(@alignCast(ctx.?));
            if (std.mem.endsWith(u8, req.url.path, "/auth_metadata")) return c.synthetic(.{ .body = metadata_example });
            if (std.mem.endsWith(u8, req.url.path, "/token")) {
                if (s.renewals.fetchAdd(1, .monotonic) != 0) _ = s.wrong.fetchAdd(1, .monotonic);
                return c.synthetic(.{ .body = "{\"access_token\":\"A2\",\"refresh_token\":\"R2\",\"token_type\":\"Bearer\"}" });
            }
            for (req.headers) |h| if (std.mem.eql(u8, h.value, "Bearer A2")) return c.synthetic(.{ .body = "{}" });
            return c.synthetic(.{ .status = 401, .body = tuwunel_expired });
        }

        fn task(c: *Client, wrong: *std.atomic.Value(u32)) void {
            var arena: std.heap.ArenaAllocator = .init(testing.allocator);
            defer arena.deinit();
            var refusal: Refusal = undefined;
            for (0..20) |_| {
                var req = api.whoami(testing.allocator) catch return;
                defer req.deinit(testing.allocator);
                _ = c.call(arena.allocator(), &req, &refusal) catch {
                    _ = wrong.fetchAdd(1, .monotonic);
                };
            }
        }
    };
    var server: Server = .{};
    var c: Client = try .init(testing.io, testing.allocator, "https://hs.example.org", .{ .http = .{ .round_tripper = .{ .ctx = &server, .round_trip = Server.roundTrip } } });
    defer c.deinit();
    try c.restore(session);
    var group: std.Io.Group = .init;
    for (0..4) |_| group.async(testing.io, Server.task, .{ &c, &server.wrong });
    try group.await(testing.io);
    try testing.expectEqual(0, server.wrong.load(.monotonic));
    try testing.expectEqual(1, server.renewals.load(.monotonic));
}

/// Two logins, a renewal and a logout with everything allocated from `gpa`.
fn wholeSession(gpa: Allocator) !void {
    const steps = [_]Step{metadata_step} ++ [_]Step{post("clients/register", "{\"client_uri\":\"https://example.com/\",\"grant_types\":[\"refresh_token\",\"urn:ietf:params:oauth:grant-type:device_code\"],\"token_endpoint_auth_method\":\"none\",\"application_type\":\"native\"}", 201, "{\"client_id\":\"s6BhdRkqt3\"}")} ++
        exchanged ++ [_]Step{ asked, pending, granted, whoamiStep("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", 200, alice) } ++ [_]Step{
        whoamiStep("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", 401, tuwunel_expired),
        metadata_step,
        post("token", "grant_type=refresh_token&refresh_token=refresh_FL9uV6mEKuEAp1Tkxtg0wqt7PVpsQKX2&client_id=s6BhdRkqt3", 200, tuwunel_renewed),
        whoamiStep("a4tgC5nrUxzgArPjOrklUa32C0FZXQ8y", 200, alice),
        metadata_step,
        post("revoke", "token=refresh_4Yq8r62TfyNzGm96zFc295uebZ9gz05Y&token_type_hint=refresh_token&client_id=s6BhdRkqt3", 200, ""),
    };
    var r: Rig = undefined;
    try r.initWith(gpa, Known.io(), &steps, null);
    defer r.deinit();
    var arena: std.heap.ArenaAllocator = .init(gpa);
    defer arena.deinit();
    const a = arena.allocator();
    const m = (try r.c.oauthMetadata(a, &r.refusal)).?;
    const id = try r.c.registerOAuth(a, &m, .{ .client_uri = "https://example.com/", .device_grant = true }, &r.refusal);
    {
        var login: Authorization = try .init(r.c.io, gpa, &m, .{ .client_id = id, .redirect_uri = "https://app.example.com/oauth2-callback", .device_id = "AAABBBCCCDDD" });
        defer login.deinit();
        var refusal: Refusal = undefined;
        if (login.code(gpa, a, "/x#state=" ++ known_state ++ "&error=access_denied&error_description=no", &refusal)) |_| unreachable else |err| if (err != error.Refused) return err;
        try r.c.finishOAuth(a, &login, callback_example, &r.refusal);
    }
    var screen: Screen = .{};
    try r.c.loginDevice(a, &m, .{ .client_id = id, .device_id = "AAABBBCCCDDD", .prompt = screen.hook() }, &r.refusal);
    {
        const s = (try r.c.session()).?;
        defer r.c.freeSession(s);
        var req = try api.whoami(gpa);
        defer req.deinit(gpa);
        _ = try r.c.call(a, &req, &r.refusal);
    }
    try r.c.logout(a, &r.refusal);
    try testing.expectEqual(null, try r.c.session());
    try r.done();
}

test "an OAuth session runs out of memory at every allocation and leaks nothing" {
    try testing.checkAllAllocationFailures(testing.allocator, wholeSession, .{});
}

test "no code, verifier or token is left in freed memory" {
    // Checks every block on its way back. Where `Allocator.free` fills a block
    // itself (Debug, ReleaseSafe), only what an arena gives back is seen as it
    // was: the lane that judges the rest is ReleaseFast.
    const Watch = struct {
        var found: ?[]const u8 = null;
        var frees: usize = 0;
        const secrets = [_][]const u8{ rfc_verifier, &known_state, "iuB7Eiz9heengah1joh2ioy9ahChuP6R", "2YotnFZFEjr1zCsicMWpAA", "tGz3JOkF0XG5Qx2TlKWIA", "nq59yHVCEexxMau1KBw3KV5lNBT3WXas4JzuvBaLkmwHISW67zo1ltlNwhgd2mpS", "IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", "refresh_FL9uV6mEKuEAp1Tkxtg0wqt7PVpsQKX2", "a4tgC5nrUxzgArPjOrklUa32C0FZXQ8y", "refresh_4Yq8r62TfyNzGm96zFc295uebZ9gz05Y" };

        fn look(memory: []const u8) void {
            frees += 1;
            for (secrets) |s| if (std.mem.find(u8, memory, s) != null) {
                found = s;
            };
        }
        fn alloc(_: *anyopaque, n: usize, al: std.mem.Alignment, ra: usize) ?[*]u8 {
            return testing.allocator.rawAlloc(n, al, ra);
        }
        fn resize(_: *anyopaque, m: []u8, al: std.mem.Alignment, n: usize, ra: usize) bool {
            if (n < m.len) look(m[n..]);
            return testing.allocator.rawResize(m, al, n, ra);
        }
        fn remap(_: *anyopaque, _: []u8, _: std.mem.Alignment, _: usize, _: usize) ?[*]u8 {
            return null;
        }
        fn free(_: *anyopaque, m: []u8, al: std.mem.Alignment, ra: usize) void {
            look(m);
            testing.allocator.rawFree(m, al, ra);
        }
    };
    Watch.found = null;
    try wholeSession(.{ .ptr = undefined, .vtable = &.{ .alloc = Watch.alloc, .resize = Watch.resize, .remap = Watch.remap, .free = Watch.free } });
    try testing.expect(Watch.frees > 50);
    if (Watch.found) |s| {
        std.debug.print("left behind: {s}\n", .{s});
        return error.TestUnexpectedResult;
    }
}

// ── closed by the mutation run of 2026-12-15 ────────────────────────────────

test "a client ID is the characters %x20-7E (RFC 6749 appendix A.1)" {
    try testing.expect(oauth.isClientId("a ~"));
    try testing.expect(oauth.isClientId("s6BhdRkqt3"));
    try testing.expect(!oauth.isClientId(""));
    try testing.expect(!oauth.isClientId("a\x1fb"));
    try testing.expect(!oauth.isClientId("a\x7fb"));
    try testing.expect(!oauth.isClientId("caf\xc3\xa9"));
}

test "a new device ID takes the low five bits of each random byte from 32 letters and digits" {
    const Fixed = struct {
        var vtable: std.Io.VTable = undefined;
        fn random(_: ?*anyopaque, out: []u8) std.Io.RandomSecureError!void {
            const bytes = [_]u8{ 16, 17, 31, 0, 255, 224, 48, 94, 127, 128, 200, 7 };
            @memcpy(out, bytes[0..out.len]);
        }
    };
    Fixed.vtable = testing.io.vtable.*;
    Fixed.vtable.randomSecure = Fixed.random;
    const io: std.Io = .{ .userdata = testing.io.userdata, .vtable = &Fixed.vtable };
    // The alphabet is ABCDEFGHJKLMNPQRSTUVWXYZ23456789 (no I, O, 0, 1): 16 is S, 17 T,
    // 31 and 255 and 127 are 9, 0 and 224 and 128 are A, 48 is S, 94 is 8, 200 is J, 7 is H.
    const id = try oauth.newDeviceId(io);
    try testing.expectEqualStrings("ST9A9AS89AJH", &id);
}

test "a language tag of a translation has letters, digits and hyphens (RFC 7591 section 2.2)" {
    const gpa = testing.allocator;
    var r = spec_client;
    r.translations = &.{.{ .field = .client_name, .language = "en-GB", .text = "My app" }};
    const body = try r.json(gpa);
    defer gpa.free(body);
    try testing.expect(std.mem.find(u8, body, "\"client_name#en-GB\":\"My app\"") != null);
    r.translations = &.{.{ .field = .client_name, .language = "en_GB", .text = "x" }};
    try testing.expectError(error.InvalidArgument, r.json(gpa));
}

test "the HTTP client of a Client wipes its buffers, whatever its options say" {
    var c: Client = try .init(testing.io, testing.allocator, "https://example.org", .{ .http = .{ .wipe_buffers = false } });
    defer c.deinit();
    try testing.expect(c.http_client.options.wipe_buffers);
}

test "every login, also by OAuth, is another epoch" {
    var r: Rig = undefined;
    try r.init(&exchanged, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var login = try r.authorization(&m);
    defer login.deinit();
    const before = r.c.epoch;
    try r.c.finishOAuth(a, &login, callback_example, &r.refusal);
    try testing.expectEqual(before + 1, r.c.epoch);
    try r.done();
}

test "an answer that is no JSON is not a server without OAuth, whatever the refusal says before" {
    const steps = [_]Step{.{ .url = metadata_step.url, .answer = "not json" }};
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    r.refusal = .{ .status = 404, .errcode = "M_UNRECOGNIZED" };
    try testing.expectError(error.MalformedAnswer, r.c.oauthMetadata(r.arena.allocator(), &r.refusal));
    try r.done();
}

test "a client that does not allow plain http takes no plain http address from a server" {
    {
        const steps = [_]Step{.{ .url = metadata_step.url, .answer = tuwunel_metadata }};
        var r: Rig = undefined;
        try r.init(&steps, null);
        defer r.deinit();
        try testing.expectError(error.MalformedAnswer, r.c.oauthMetadata(r.arena.allocator(), &r.refusal));
        try r.done();
    }
    {
        // Metadata that somebody else checked less strictly: nothing is sent to it.
        var r: Rig = undefined;
        try r.init(&.{}, null);
        defer r.deinit();
        const a = r.arena.allocator();
        const m = try metadata(a, tuwunel_metadata, true);
        var screen: Screen = .{};
        try testing.expectError(error.MalformedAnswer, r.c.loginDevice(a, &m, .{ .client_id = "s6BhdRkqt3", .device_id = "AAABBBCCCDDD", .prompt = screen.hook() }, &r.refusal));
        try testing.expectEqual(0, screen.shown);
        try r.done();
    }
}

test "a login by the device grant without a device ID makes one, and asks for it" {
    // `Known.io` hands out the random bytes 0, 1, 2, …: the letters at those places.
    const id = "ABCDEFGHJKLM";
    const request = "scope=urn%3Amatrix%3Aclient%3Aapi%3A%2A+urn%3Amatrix%3Aclient%3Adevice%3A" ++ id ++ "&client_id=s6BhdRkqt3";
    const whoami_new = "{\"user_id\":\"@alice:localhost\",\"device_id\":\"" ++ id ++ "\"}";
    const steps = [_]Step{ post("device", request, 200, device_answer), granted, whoamiStep("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", 200, whoami_new) };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var screen: Screen = .{};
    try r.c.loginDevice(a, &m, .{ .client_id = "s6BhdRkqt3", .prompt = screen.hook() }, &r.refusal);
    const s = (try r.c.session()).?;
    defer r.c.freeSession(s);
    try testing.expectEqualStrings(id, s.device_id);
    try r.done();
}

test "tokens of a device login that cannot be kept are revoked at the revocation endpoint" {
    const other = "{\"user_id\":\"@alice:localhost\",\"device_id\":\"OTHER\"}";
    const steps = [_]Step{
        asked,
        granted,
        whoamiStep("IiF1yq4QvhOdS9e2jxFiM22PzznFkATo", 200, other),
        post("revoke", "token=refresh_FL9uV6mEKuEAp1Tkxtg0wqt7PVpsQKX2&token_type_hint=refresh_token&client_id=s6BhdRkqt3", 200, ""),
    };
    var r: Rig = undefined;
    try r.init(&steps, null);
    defer r.deinit();
    const a = r.arena.allocator();
    const m = try metadata(a, metadata_example, false);
    var screen: Screen = .{};
    try testing.expectError(error.MalformedAnswer, r.c.loginDevice(a, &m, .{ .client_id = "s6BhdRkqt3", .device_id = "AAABBBCCCDDD", .prompt = screen.hook() }, &r.refusal));
    try testing.expectEqual(null, try r.c.session());
    try r.done();
}
