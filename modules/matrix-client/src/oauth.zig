// SPDX-License-Identifier: MIT

//! Login through the OAuth 2.0 API (client-server API v1.19, "OAuth 2.0 API")
//! as data: what the server offers, what a client says about itself, the URL
//! the user opens and the redirect that comes back. Nothing is sent here; the
//! requests are `Client.oauthMetadata`, `registerOAuth`, `finishOAuth` and
//! `loginDevice`.
//!
//! Opening a browser and receiving the redirect are the application's.

const std = @import("std");
const http = @import("http");
const oauthdevice = @import("oauthdevice");
const Refusal = @import("client.zig").Refusal;

const Allocator = std.mem.Allocator;
const Value = std.json.Value;

/// What the user is asked to do in the device authorization grant.
pub const Prompt = oauthdevice.Prompt;
pub const PromptHook = oauthdevice.PromptHook;

pub const device_grant = "urn:ietf:params:oauth:grant-type:device_code";
const api_scope = "urn:matrix:client:api:*";
const device_scope = "urn:matrix:client:device:";

/// `NotOffered`: the server's metadata says that it does not do that.
pub const ArgumentError = error{ InvalidArgument, NotOffered };

// ── the server ──────────────────────────────────────────────────────────────

/// `GET /_matrix/client/v1/auth_metadata`, checked. Its text is the answer's.
pub const Metadata = struct {
    issuer: []const u8,
    authorization_endpoint: []const u8,
    token_endpoint: []const u8,
    revocation_endpoint: []const u8,
    registration_endpoint: []const u8,
    /// Null when the server does not do the device authorization grant: it has
    /// to name the endpoint and the grant.
    device_authorization_endpoint: ?[]const u8 = null,
    /// Where the user manages the account; open it in a browser (`accountUrl`).
    account_management_uri: ?[]const u8 = null,
    /// `org.matrix.profile`, `org.matrix.device_delete`, …
    account_management_actions: []const []const u8 = &.{},
    /// `Authorization.Options.create_account` works.
    can_create_account: bool = false,
    /// The redirect back names the issuer (RFC 9207).
    names_issuer: bool = false,

    /// Everything the specification requires has to be there: the endpoints, all
    /// `https://` (or `http://` with `allow_plain_http`), the response type
    /// `code`, the grants `authorization_code` and `refresh_token`, the response
    /// modes `query` and `fragment`, and PKCE with `S256`.
    pub fn parse(arena: Allocator, value: Value, allow_plain_http: bool) (Allocator.Error || error{MalformedAnswer})!Metadata {
        if (value != .object) return error.MalformedAnswer;
        const o = value.object;
        const issuer = try endpoint(o, "issuer", allow_plain_http) orelse return error.MalformedAnswer;
        if (std.mem.findScalar(u8, issuer, '?') != null) return error.MalformedAnswer;
        inline for (.{
            .{ "response_types_supported", .{"code"} },
            .{ "grant_types_supported", .{ "authorization_code", "refresh_token" } },
            .{ "response_modes_supported", .{ "query", "fragment" } },
            .{ "code_challenge_methods_supported", .{"S256"} },
        }) |required| inline for (required[1]) |name| {
            if (!try lists(o, required[0], name)) return error.MalformedAnswer;
        };
        const device = try endpoint(o, "device_authorization_endpoint", allow_plain_http);
        var actions: std.ArrayList([]const u8) = .empty;
        if (try strings(o, "account_management_actions_supported")) |items| {
            try actions.ensureTotalCapacityPrecise(arena, items.len);
            for (items) |item| actions.appendAssumeCapacity(item.string);
        }
        return .{
            .issuer = issuer,
            .authorization_endpoint = try endpoint(o, "authorization_endpoint", allow_plain_http) orelse return error.MalformedAnswer,
            .token_endpoint = try endpoint(o, "token_endpoint", allow_plain_http) orelse return error.MalformedAnswer,
            .revocation_endpoint = try endpoint(o, "revocation_endpoint", allow_plain_http) orelse return error.MalformedAnswer,
            .registration_endpoint = try endpoint(o, "registration_endpoint", allow_plain_http) orelse return error.MalformedAnswer,
            .device_authorization_endpoint = if (try lists(o, "grant_types_supported", device_grant)) device else null,
            .account_management_uri = try endpoint(o, "account_management_uri", allow_plain_http),
            .account_management_actions = actions.items,
            .can_create_account = try lists(o, "prompt_values_supported", "create"),
            .names_issuer = if (o.get("authorization_response_iss_parameter_supported")) |v| v == .bool and v.bool else false,
        };
    }

    /// The URL of the account management page for one of the server's
    /// `account_management_actions`, or the page itself. `device_id` is the device
    /// the action is about.
    pub fn accountUrl(m: *const Metadata, gpa: Allocator, action: ?[]const u8, device_id: ?[]const u8) (Allocator.Error || error{NotOffered})![]u8 {
        const uri = m.account_management_uri orelse return error.NotOffered;
        const wanted = action orelse return gpa.dupe(u8, uri);
        for (m.account_management_actions) |offered| {
            if (std.mem.eql(u8, offered, wanted)) break;
        } else return error.NotOffered;
        const pairs = [_]http.form.Pair{ .{ .name = "action", .value = wanted }, .{ .name = "device_id", .value = device_id orelse "" } };
        return url(gpa, uri, pairs[0..if (device_id == null) 1 else 2]);
    }
};

fn endpoint(o: std.json.ObjectMap, name: []const u8, allow_plain_http: bool) error{MalformedAnswer}!?[]const u8 {
    const v = o.get(name) orelse return null;
    if (v != .string or !isEndpoint(v.string, allow_plain_http)) return error.MalformedAnswer;
    return v.string;
}

/// An `http(s)` URL that can be requested, or opened by a browser.
fn isEndpoint(text: []const u8, allow_plain_http: bool) bool {
    if (!isUri(text) or std.mem.findScalar(u8, text, '#') != null) return false;
    const u = http.Url.parse(text) catch return false;
    return u.scheme == .https or allow_plain_http;
}

/// Null when absent.
fn strings(o: std.json.ObjectMap, name: []const u8) error{MalformedAnswer}!?[]const Value {
    const v = o.get(name) orelse return null;
    if (v != .array) return error.MalformedAnswer;
    for (v.array.items) |item| if (item != .string) return error.MalformedAnswer;
    return v.array.items;
}

fn lists(o: std.json.ObjectMap, name: []const u8, wanted: []const u8) error{MalformedAnswer}!bool {
    for (try strings(o, name) orelse return false) |item| if (std.mem.eql(u8, item.string, wanted)) return true;
    return false;
}

/// Only characters a URI may have (RFC 3986 §2): what comes from a server ends
/// up in a terminal and in the command line of a browser.
fn isUri(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| switch (ch) {
        'a'...'z', 'A'...'Z', '0'...'9', '-', '.', '_', '~', ':', '/', '?', '#', '[', ']', '@', '!', '$', '&', '\'', '(', ')', '*', '+', ',', ';', '=', '%' => {},
        else => return false,
    };
    return true;
}

// ── the client ──────────────────────────────────────────────────────────────

/// What a client says about itself when it registers (`Client.registerOAuth`).
/// `refresh_token` is always among the grants, and the client has no secret
/// (`token_endpoint_auth_method` `none`).
pub const Registration = struct {
    /// A web page about the client, `https://`. All other addresses have to be on
    /// its host or a subdomain.
    client_uri: []const u8,
    /// Shown to the user when asked to let the client in.
    client_name: ?[]const u8 = null,
    logo_uri: ?[]const u8 = null,
    tos_uri: ?[]const u8 = null,
    policy_uri: ?[]const u8 = null,
    translations: []const Translation = &.{},
    application_type: ApplicationType = .native,
    /// For the authorization code grant: where the browser may be sent back to
    /// (`checkRedirectUri`). On a loopback address without the port. Give one for
    /// the device grant alone too: the specification does not ask for it, but
    /// tuwunel 2.1.0 refuses a registration without this grant.
    redirect_uris: []const []const u8 = &.{},
    /// For the device authorization grant.
    device_grant: bool = false,

    /// The JSON body of the registration. `InvalidArgument`: what the specification
    /// tells a server to refuse, or no grant to use.
    pub fn json(r: Registration, gpa: Allocator) (Allocator.Error || error{InvalidArgument})![]u8 {
        if (r.redirect_uris.len == 0 and !r.device_grant) return error.InvalidArgument;
        const host = try clientHost(r.client_uri);
        for ([_]?[]const u8{ r.logo_uri, r.tos_uri, r.policy_uri }) |uri| if (uri) |u| try checkBased(host, u);
        for (r.redirect_uris) |uri| try checkRedirectUri(r.client_uri, r.application_type, uri);
        for (r.translations) |t| {
            if (t.field != .client_name) try checkBased(host, t.text) else if (!std.unicode.utf8ValidateSlice(t.text)) return error.InvalidArgument;
            if (t.language.len == 0) return error.InvalidArgument;
            for (t.language) |ch| if (!std.ascii.isAlphanumeric(ch) and ch != '-') return error.InvalidArgument;
        }
        if (r.client_name) |n| if (!std.unicode.utf8ValidateSlice(n)) return error.InvalidArgument;
        var out: std.Io.Writer.Allocating = .init(gpa);
        defer out.deinit();
        r.write(&out.writer) catch return error.OutOfMemory;
        return out.toOwnedSlice();
    }

    fn write(r: Registration, w: *std.Io.Writer) std.Io.Writer.Error!void {
        var s: std.json.Stringify = .{ .writer = w };
        try s.beginObject();
        inline for (.{ "client_name", "client_uri", "logo_uri", "tos_uri", "policy_uri" }) |name| {
            if (@as(?[]const u8, @field(r, name))) |text| {
                try s.objectField(name);
                try s.write(text);
            }
        }
        for (r.translations) |t| {
            try s.beginObjectFieldRaw();
            try w.print("\"{t}#{s}\"", .{ t.field, t.language });
            s.endObjectFieldRaw();
            try s.write(t.text);
        }
        if (r.redirect_uris.len != 0) {
            try s.objectField("redirect_uris");
            try s.write(r.redirect_uris);
            try s.objectField("response_types");
            try s.write([_][]const u8{"code"});
        }
        try s.objectField("grant_types");
        try s.beginArray();
        if (r.redirect_uris.len != 0) try s.write("authorization_code");
        try s.write("refresh_token");
        if (r.device_grant) try s.write(device_grant);
        try s.endArray();
        try s.objectField("token_endpoint_auth_method");
        try s.write("none");
        try s.objectField("application_type");
        try s.write(r.application_type);
        try s.endObject();
    }
};

pub const ApplicationType = enum { native, web };

/// A value of `Registration` in another language (RFC 7591 §2.2).
pub const Translation = struct {
    field: enum { client_name, logo_uri, tos_uri, policy_uri },
    /// `fr`, `en-GB`.
    language: []const u8,
    text: []const u8,
};

/// "Redirect URI validation": a `web` client has `https://` addresses on the
/// host of its `client_uri` or below it. A `native` one has those too, and
/// `http://` on a loopback address without a port, and a scheme that begins with
/// the host backwards (`com.example.app:/callback`, with no `//`). None has a
/// fragment.
pub fn checkRedirectUri(client_uri: []const u8, kind: ApplicationType, uri: []const u8) error{InvalidArgument}!void {
    const host = try clientHost(client_uri);
    if (!isUri(uri) or std.mem.findScalar(u8, uri, '#') != null) return error.InvalidArgument;
    if (std.ascii.startsWithIgnoreCase(uri, "https:")) return checkBased(host, uri);
    if (kind == .web) return error.InvalidArgument;
    if (std.ascii.startsWithIgnoreCase(uri, "http:")) {
        if (!isLoopback(uri, false)) return error.InvalidArgument;
        return;
    }
    const scheme_end = std.mem.findAny(u8, uri, ":/?") orelse return error.InvalidArgument;
    if (uri[scheme_end] != ':' or std.mem.startsWith(u8, uri[scheme_end + 1 ..], "//")) return error.InvalidArgument;
    for (uri[0..scheme_end]) |ch| if (!std.ascii.isAlphanumeric(ch) and std.mem.findScalar(u8, "+-.", ch) == null) return error.InvalidArgument;
    // The labels of the host from the last to the first, then the end or more.
    var rest = uri[0..scheme_end];
    var labels = std.mem.splitBackwardsScalar(u8, host, '.');
    while (labels.next()) |label| {
        if (!std.ascii.startsWithIgnoreCase(rest, label)) return error.InvalidArgument;
        rest = rest[label.len..];
        if (rest.len == 0) break;
        if (rest[0] != '.') return error.InvalidArgument;
        rest = rest[1..];
    }
    if (labels.next() != null) return error.InvalidArgument;
}

/// `http://` to this machine; a port only with `port`.
fn isLoopback(uri: []const u8, port: bool) bool {
    if (!std.ascii.startsWithIgnoreCase(uri, "http://")) return false;
    const u = http.Url.parse(uri) catch return false;
    for ([_][]const u8{ "localhost", "127.0.0.1", "::1" }) |host| if (std.ascii.eqlIgnoreCase(u.host, host)) {
        const authority = uri["http://".len..];
        const brackets: usize = if (host[0] == ':') 2 else 0;
        return port or (std.mem.findAny(u8, authority, "/?") orelse authority.len) == host.len + brackets;
    };
    return false;
}

fn clientHost(client_uri: []const u8) error{InvalidArgument}![]const u8 {
    if (!isUri(client_uri)) return error.InvalidArgument;
    const u = http.Url.parse(client_uri) catch return error.InvalidArgument;
    if (u.scheme != .https) return error.InvalidArgument;
    return u.host;
}

/// `https://` on `host` or a subdomain.
fn checkBased(host: []const u8, uri: []const u8) error{InvalidArgument}!void {
    const own = try clientHost(uri);
    if (!std.ascii.endsWithIgnoreCase(own, host)) return error.InvalidArgument;
    if (own.len != host.len and own[own.len - host.len - 1] != '.') return error.InvalidArgument;
}

// ── the login ───────────────────────────────────────────────────────────────

pub const ResponseMode = enum { fragment, query };

pub const device_id_length = 12;

/// A device ID for a new device: with OAuth 2.0 the client chooses it. 60 random
/// bits in letters and digits that are not mistaken for each other.
pub fn newDeviceId(io: std.Io) std.Io.RandomSecureError![device_id_length]u8 {
    var out: [device_id_length]u8 = undefined;
    try io.randomSecure(&out);
    for (&out) |*ch| ch.* = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[ch.* & 31];
    return out;
}

/// The scope a login asks for: the whole API and one device.
pub fn scope(gpa: Allocator, device_id: []const u8) (Allocator.Error || error{InvalidArgument})![]u8 {
    if (device_id.len == 0) return error.InvalidArgument;
    // RFC 6749 §3.3; a space would begin another scope.
    for (device_id) |ch| switch (ch) {
        0x21, 0x23...0x5b, 0x5d...0x7e => {},
        else => return error.InvalidArgument,
    };
    return std.mem.concat(gpa, u8, &.{ api_scope ++ " " ++ device_scope, device_id });
}

/// One login with the authorization code grant, from the URL the user opens
/// until the redirect comes back (`Client.finishOAuth`). Holds secrets; `deinit`
/// wipes them.
pub const Authorization = struct {
    gpa: Allocator,
    /// For the user's browser. It holds `state`: do not log it.
    url: []const u8,
    /// The device this login makes, or takes up again.
    device_id: []const u8,
    client_id: []const u8,
    redirect_uri: []const u8,
    response_mode: ResponseMode,
    issuer: []const u8,
    names_issuer: bool,
    token_endpoint: []const u8,
    revocation_endpoint: []const u8,
    state: [secret_length]u8,
    /// PKCE's `code_verifier` (RFC 7636 §4.1).
    verifier: [secret_length]u8,

    /// Base64url of 32 random octets, as RFC 7636 §4.1 recommends.
    const secret_length = 43;

    pub const Options = struct {
        /// From `Client.registerOAuth`.
        client_id: []const u8,
        /// One of those registered; on a loopback address with the port the
        /// application listens on.
        redirect_uri: []const u8,
        /// Where the answer stands in the redirect. Null: `fragment` for an
        /// `https://` redirect, which must not have another, so that the web server
        /// behind it does not see the code; `query` for any other, because a
        /// browser does not send a fragment to a program that listens.
        response_mode: ?ResponseMode = null,
        /// The device to log in again as (after a soft logout); null makes a new one.
        device_id: ?[]const u8 = null,
        /// Show the page for a new account (`Metadata.can_create_account`).
        create_account: bool = false,
    };

    pub const InitError = Allocator.Error || std.Io.RandomSecureError || ArgumentError;

    pub fn init(io: std.Io, gpa: Allocator, m: *const Metadata, o: Options) InitError!Authorization {
        if (o.create_account and !m.can_create_account) return error.NotOffered;
        if (!isClientId(o.client_id)) return error.InvalidArgument;
        if (!isUri(o.redirect_uri) or std.mem.findScalar(u8, o.redirect_uri, '#') != null) return error.InvalidArgument;
        const web = std.ascii.startsWithIgnoreCase(o.redirect_uri, "https:");
        // The code must not cross a network in clear.
        if (std.ascii.startsWithIgnoreCase(o.redirect_uri, "http:") and !isLoopback(o.redirect_uri, true)) return error.InvalidArgument;
        const mode = o.response_mode orelse if (web) ResponseMode.fragment else .query;
        if (web and mode != .fragment) return error.InvalidArgument;

        var a: Authorization = undefined;
        errdefer a.wipe();
        try randomText(io, &a.state);
        try randomText(io, &a.verifier);
        var challenge_digest: [32]u8 = undefined;
        std.crypto.hash.sha2.Sha256.hash(&a.verifier, &challenge_digest, .{});
        var challenge: [secret_length]u8 = undefined;
        _ = std.base64.url_safe_no_pad.Encoder.encode(&challenge, &challenge_digest);

        const new_device = if (o.device_id == null) try newDeviceId(io) else undefined;
        const device_id = o.device_id orelse &new_device;
        const wanted = try scope(gpa, device_id);
        defer gpa.free(wanted);
        const pairs = [_]http.form.Pair{
            .{ .name = "response_type", .value = "code" },
            .{ .name = "client_id", .value = o.client_id },
            .{ .name = "redirect_uri", .value = o.redirect_uri },
            .{ .name = "scope", .value = wanted },
            .{ .name = "state", .value = &a.state },
            .{ .name = "response_mode", .value = @tagName(mode) },
            .{ .name = "code_challenge", .value = &challenge },
            .{ .name = "code_challenge_method", .value = "S256" },
            .{ .name = "prompt", .value = "create" },
        };
        // All strings in one block, the URL first: one to wipe and to free.
        const full = try url(gpa, m.authorization_endpoint, pairs[0 .. pairs.len - @intFromBool(!o.create_account)]);
        defer {
            std.crypto.secureZero(u8, full);
            gpa.free(full);
        }
        const parts = [_][]const u8{ full, device_id, o.client_id, o.redirect_uri, m.issuer, m.token_endpoint, m.revocation_endpoint };
        const block = try std.mem.concat(gpa, u8, &parts);
        var own: [parts.len][]const u8 = undefined;
        var at: usize = 0;
        for (parts, &own) |part, *copy| {
            copy.* = block[at..][0..part.len];
            at += part.len;
        }
        a.gpa = gpa;
        a.url, a.device_id, a.client_id, a.redirect_uri, a.issuer, a.token_endpoint, a.revocation_endpoint = own;
        a.response_mode = mode;
        a.names_issuer = m.names_issuer;
        return a;
    }

    pub fn deinit(a: *Authorization) void {
        const size = a.url.len + a.device_id.len + a.client_id.len + a.redirect_uri.len + a.issuer.len + a.token_endpoint.len + a.revocation_endpoint.len;
        const block = @constCast(a.url.ptr)[0..size];
        std.crypto.secureZero(u8, block);
        a.gpa.free(block);
        a.wipe();
        a.* = undefined;
    }

    fn wipe(a: *Authorization) void {
        std.crypto.secureZero(u8, &a.state);
        std.crypto.secureZero(u8, &a.verifier);
    }

    pub const CallbackError = Allocator.Error || error{
        /// Not the answer to this login: somebody else made the redirect, or the
        /// browser asked for something else. Drop it and wait on; this login is
        /// still good.
        StateMismatch,
        /// The user or the server said no: `Refusal.errcode` is the OAuth 2.0 error
        /// code (`access_denied`), `Refusal.status` 0.
        Refused,
        MalformedAnswer,
    };

    /// The longest redirect read; a code is some dozen characters.
    pub const max_callback = 16 * 1024;

    /// The code in the redirect the browser was sent to: the whole URI, or the
    /// target of the request line. Wipe it, then free it with `gpa`. `Client.finishOAuth`
    /// does all of it.
    pub fn code(a: *const Authorization, gpa: Allocator, arena: Allocator, callback: []const u8, refusal: *Refusal) CallbackError![]u8 {
        if (callback.len > max_callback) return error.StateMismatch;
        const hash = std.mem.findScalar(u8, callback, '#');
        const before = callback[0 .. hash orelse callback.len];
        const part = switch (a.response_mode) {
            .fragment => callback[(hash orelse return error.StateMismatch) + 1 ..],
            .query => before[(std.mem.findScalar(u8, before, '?') orelse return error.StateMismatch) + 1 ..],
        };
        // Decoded in place.
        const copy = try gpa.dupe(u8, part);
        defer {
            std.crypto.secureZero(u8, copy);
            gpa.free(copy);
        }
        var found: struct { state: ?[]const u8 = null, code: ?[]const u8 = null, @"error": ?[]const u8 = null, error_description: ?[]const u8 = null, iss: ?[]const u8 = null } = .{};
        var twice = false;
        var it = http.body.urlencoded(copy);
        while (it.next()) |pair| inline for (@typeInfo(@TypeOf(found)).@"struct".field_names) |name| {
            if (std.mem.eql(u8, pair.name, name)) {
                if (@field(found, name) != null) twice = true;
                @field(found, name) = pair.value;
            }
        };
        // First of all: nothing in it counts unless it answers this login.
        const state = found.state orelse return error.StateMismatch;
        if (state.len != secret_length or !std.crypto.timing_safe.eql([secret_length]u8, state[0..secret_length].*, a.state)) return error.StateMismatch;
        if (twice) return error.MalformedAnswer;
        if (found.iss) |iss| {
            if (!std.mem.eql(u8, iss, a.issuer)) return error.MalformedAnswer;
        } else if (a.names_issuer) return error.MalformedAnswer;
        if (found.@"error") |errcode| {
            if (errcode.len == 0 or !isOAuthText(errcode)) return error.MalformedAnswer;
            const message = found.error_description orelse "";
            refusal.* = .{
                .status = 0,
                .errcode = try arena.dupe(u8, errcode),
                .message = if (isOAuthText(message)) try arena.dupe(u8, message) else "",
            };
            return error.Refused;
        }
        const got = found.code orelse return error.MalformedAnswer;
        if (got.len == 0) return error.MalformedAnswer;
        return gpa.dupe(u8, got);
    }
};

/// RFC 6749 §5.2's characters of `error` and `error_description`.
fn isOAuthText(text: []const u8) bool {
    for (text) |ch| switch (ch) {
        0x20, 0x21, 0x23...0x5b, 0x5d...0x7e => {},
        else => return false,
    };
    return true;
}

/// RFC 6749 §A.1.
pub fn isClientId(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |ch| if (ch < 0x20 or ch > 0x7e) return false;
    return true;
}

fn randomText(io: std.Io, out: *[43]u8) std.Io.RandomSecureError!void {
    var octets: [32]u8 = undefined;
    defer std.crypto.secureZero(u8, &octets);
    try io.randomSecure(&octets);
    _ = std.base64.url_safe_no_pad.Encoder.encode(out, &octets);
}

// ── encoding ────────────────────────────────────────────────────────────────

/// `pairs` behind `base`, which may have a query already.
fn url(gpa: Allocator, base: []const u8, pairs: []const http.form.Pair) Allocator.Error![]u8 {
    const separator: []const u8 = if (std.mem.findScalar(u8, base, '?') == null) "?" else "&";
    return form(gpa, &.{ base, separator }, pairs);
}

/// `application/x-www-form-urlencoded`, with a space as `%20`, which every
/// reader of a query understands. Measured first and allocated once, so that no
/// shorter copy of a secret is left behind by a growing buffer.
pub fn form(gpa: Allocator, before: []const []const u8, pairs: []const http.form.Pair) Allocator.Error![]u8 {
    var none: [0]u8 = .{};
    var counter: std.Io.Writer.Discarding = .init(&none);
    writeForm(&counter.writer, before, pairs) catch unreachable; // it cannot fail
    const out = try gpa.alloc(u8, @intCast(counter.fullCount()));
    var w: std.Io.Writer = .fixed(out);
    writeForm(&w, before, pairs) catch unreachable; // counted above
    return out;
}

fn writeForm(w: *std.Io.Writer, before: []const []const u8, pairs: []const http.form.Pair) std.Io.Writer.Error!void {
    for (before) |text| try w.writeAll(text);
    for (pairs, 0..) |pair, i| {
        if (i != 0) try w.writeByte('&');
        try w.writeAll(pair.name);
        try w.writeByte('=');
        try http.form.escapeComponent(w, pair.value);
    }
}

/// The prompt of the device grant on its way to the application: addresses
/// that are not `http(s)` or a code that would not print are the server's fault.
pub const CheckedPrompt = struct {
    inner: PromptHook,
    allow_plain_http: bool,
    malformed: bool = false,

    pub fn hook(p: *CheckedPrompt) PromptHook {
        return .{ .ctx = p, .show = show };
    }

    fn show(ctx: ?*anyopaque, prompt: Prompt) error{Declined}!void {
        const p: *CheckedPrompt = @ptrCast(@alignCast(ctx.?));
        if (!isEndpoint(prompt.verification_uri, p.allow_plain_http) or !isClientId(prompt.user_code)) {
            p.malformed = true;
            return error.Declined;
        }
        var checked = prompt;
        // Only a convenience: without it the user types the code.
        if (prompt.verification_uri_complete) |complete| if (!isEndpoint(complete, p.allow_plain_http)) {
            checked.verification_uri_complete = null;
        };
        return p.inner.show(p.inner.ctx, checked);
    }
};
