// SPDX-License-Identifier: MIT

//! ldap — a minimal LDAPv3 client core (RFC 4511): simple bind (anonymous
//! included), search, unbind, over a connection the caller provides.
//!
//! Transport-agnostic: the caller connects (TCP, a unix socket, a pipe in a
//! test), applies its own timeouts and hands over a `*std.Io.Reader` and a
//! `*std.Io.Writer`. Controls, paged search, the write operations, extended
//! operations (StartTLS as a transport hook, Password Modify, WhoAmI) and SASL
//! binds are here; referral chasing is not. The TLS handshake is the caller's.
//!
//! One request is in flight at a time; a `Client` is not thread-safe. After an
//! error (anything but a returned non-success `ResultCode`, which is a value)
//! the byte stream may be out of step: close the connection.
//!
//! Written from RFC 4511 (protocol), RFC 4515 (string filters) and ITU-T
//! X.690 (BER); see `NOTICE`.

const std = @import("std");
const sasl = @import("sasl");

pub const meta = .{
    .doc = "Minimal LDAPv3 client core (RFC 4511): simple bind, search, unbind over a caller-supplied reader/writer; BER and RFC 4515 filters included",
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    .concurrency = .reentrant,
    .model_after = "RFC 4511 / RFC 4515 / X.690 (written from the specifications)",
    .deps = .{ "asn1ber", "sasl" },
};

pub const ber = @import("ber.zig");
pub const wire = @import("wire.zig");
/// LDAP URLs (RFC 4516), libldap's `ldap_url_parse`.
pub const url = @import("url.zig");

const types = @import("types.zig");
const filter_mod = @import("filter.zig");
const controls_mod = @import("controls.zig");

/// Controls (RFC 4511 §4.1.11) and Simple Paged Results (RFC 2696).
pub const controls = controls_mod;
pub const Control = controls_mod.Control;

pub const Scope = types.Scope;
pub const ResultCode = types.ResultCode;
pub const LdapResult = types.LdapResult;
pub const Attribute = types.Attribute;
pub const Entry = types.Entry;
pub const SearchRequest = types.SearchRequest;
pub const DerefAliases = types.DerefAliases;
pub const ChangeOp = types.ChangeOp;
pub const Change = types.Change;
pub const AddRequest = types.AddRequest;
pub const ModifyRequest = types.ModifyRequest;
pub const DeleteRequest = types.DeleteRequest;
pub const ModifyDnRequest = types.ModifyDnRequest;
pub const CompareRequest = types.CompareRequest;
pub const ExtendedRequest = types.ExtendedRequest;
pub const SaslBindRequest = types.SaslBindRequest;

pub const FilterError = filter_mod.FilterError;
pub const max_filter_depth = filter_mod.max_depth;
pub const writeFilter = filter_mod.writeFilter;
pub const filterSize = filter_mod.filterSize;
pub const escapeFilterValue = filter_mod.escapeFilterValue;
pub const escapedFilterValueSize = filter_mod.escapedFilterValueSize;
pub const allocEscapedFilterValue = filter_mod.allocEscapedFilterValue;

/// Failures of a `Client` call. A server's refusal (`invalid_credentials`,
/// `no_such_object`, …) is not one of them: it comes back as a value.
pub const Error = error{
    /// The search filter is not a valid RFC 4515 string (nothing was sent).
    InvalidFilter,
    /// The server sent something that is not a well-formed or expected message.
    ProtocolViolation,
    /// A response larger than `Client.max_message_size`.
    MessageTooLarge,
    /// A search's entries and references past `Client.max_result_size`.
    ResultTooLarge,
    /// `searchPaged` with a page size of 0 (RFC 2696 §2: a size of 0 in a
    /// request abandons a paged search).
    InvalidPageSize,
    /// `bindSimple` with a name and an empty password: an "unauthenticated"
    /// bind (RFC 4513 §5.1.2), which some servers answer with success
    /// without checking anything. Refused before sending, as go-ldap's
    /// ErrEmptyPassword.
    EmptyPassword,
    /// The stream ended, a read or write failed, or the server sent a Notice
    /// of Disconnection.
    ConnectionLost,
    OutOfMemory,
};

/// Failures of `Client.bindPlain` / `Client.bindScram`: `Error` plus the two the
/// SASL helpers add. Kept apart from `Error` so a switch over the other calls'
/// errors does not grow with them.
pub const SaslError = Error || error{
    /// A credential SASL refuses before anything is sent: a NUL in a PLAIN
    /// name or password, an empty user or password, a password SASLprep
    /// prohibits, a bad SCRAM nonce.
    InvalidCredential,
    /// A SCRAM exchange the server answered with `success` but whose
    /// server signature (`v=`) was missing or wrong: the server did not
    /// prove it knows the password (RFC 5802 §5.1, mutual authentication).
    ServerNotAuthenticated,
};

pub const default_max_message_size = 16 * 1024 * 1024;
pub const default_max_result_size = 64 * 1024 * 1024;

/// What `search` returns. Everything in it lives in `arena`.
pub const SearchResult = struct {
    arena: std.heap.ArenaAllocator,
    entries: []Entry,
    /// SearchResultReference URIs (continuation references), all of them: LDAP
    /// URLs of other servers holding a part of the searched subtree (RFC 4511
    /// §4.5.3). The client does not follow them. The referral URLs of a
    /// `referral` result are in `done.referrals`.
    references: []const []const u8,
    /// The SearchResultDone. A non-success code (`size_limit_exceeded`,
    /// `no_such_object`, `referral`, …) is reported here, with the entries
    /// received so far still in `entries`.
    done: LdapResult,
    /// The controls of the SearchResultDone (RFC 4511 §4.1.11); for a
    /// `searchPaged` result those of the last page.
    controls: []const Control = &.{},

    pub fn deinit(r: *SearchResult) void {
        r.arena.deinit();
        r.* = undefined;
    }
};

/// What `Client.extended` returns. Everything in it lives in `arena`.
pub const ExtendedResponse = struct {
    arena: std.heap.ArenaAllocator,
    /// The LDAPResult, referral URLs included.
    result: LdapResult,
    /// `responseName`, if the server sent one.
    name: ?[]const u8,
    /// `responseValue`, if the server sent one (BER or text, per the operation).
    value: ?[]const u8,
    controls: []const Control,

    pub fn deinit(r: *ExtendedResponse) void {
        r.arena.deinit();
        r.* = undefined;
    }
};

/// What `Client.bindSasl` returns.
pub const SaslBindResult = struct {
    /// `success` ends the exchange; `sasl_bind_in_progress` asks for another
    /// step; anything else is the server's refusal. Strings in the client's
    /// buffers (as for `bindSimple`).
    result: LdapResult,
    /// `serverSaslCreds`: the server's challenge or final message, owned by
    /// the caller's allocator (`deinit`).
    server_creds: ?[]u8,

    pub fn deinit(r: *SaslBindResult, gpa: std.mem.Allocator) void {
        if (r.server_creds) |s| gpa.free(s);
        r.* = undefined;
    }
};

/// What `Client.passwordModify` returns (RFC 3062).
pub const PasswordModifyResult = struct {
    response: ExtendedResponse,
    /// The password the server generated (asked by sending no new password),
    /// borrowed from `response`.
    generated_password: ?[]const u8,

    pub fn deinit(r: *PasswordModifyResult) void {
        r.response.deinit();
    }
};

/// What `Client.whoAmI` returns (RFC 4532).
pub const WhoAmIResult = struct {
    response: ExtendedResponse,
    /// The authorization identity (`dn:cn=…` or `u:…`), empty for an anonymous
    /// connection; borrowed from `response`.
    authz_id: []const u8,

    pub fn deinit(r: *WhoAmIResult) void {
        r.response.deinit();
    }
};

/// The fields of `Client.passwordModify`'s request; all optional (RFC 3062 §2).
pub const PasswordModifyRequest = struct {
    /// The entry whose password changes (empty: the bound user).
    user_identity: ?[]const u8 = null,
    old_password: ?[]const u8 = null,
    /// Null asks the server to generate one.
    new_password: ?[]const u8 = null,
};

pub const Client = struct {
    reader: *std.Io.Reader,
    writer: *std.Io.Writer,
    /// Largest LDAPMessage (content octets) accepted from the server.
    max_message_size: usize = default_max_message_size,
    /// Most memory one `search` result may take (its arena), checked after
    /// each entry or reference: `SearchRequest.size_limit` is the server's
    /// to enforce, and a server that ignores it would otherwise be read to
    /// the end.
    max_result_size: usize = default_max_result_size,
    next_id: i32 = 1,
    dn_buf: [256]u8 = undefined,
    diag_buf: [256]u8 = undefined,

    pub fn init(reader: *std.Io.Reader, writer: *std.Io.Writer) Client {
        return .{ .reader = reader, .writer = writer };
    }

    /// Simple bind (RFC 4513 §5.1). `name` and `password` both empty is an
    /// anonymous bind. A non-empty name with an empty password is the
    /// "unauthenticated" mechanism (§5.1.2), which a server may answer with
    /// success without authenticating anyone: refused with
    /// `error.EmptyPassword`, nothing sent. The password goes in clear:
    /// use a connection the caller has protected (TLS) for anything but an
    /// anonymous bind.
    ///
    /// The returned strings are copied into the client (truncated to 256 bytes
    /// each) and stay valid until the next call on this `Client`; the call
    /// itself does not allocate for the result. `gpa` is only used for the
    /// response buffer.
    // secret-api-ok: the password is a caller-owned slice written to the connection writer; no stack copy, no computation (the writer's own buffer is the caller's stream).
    pub fn bindSimple(c: *Client, gpa: std.mem.Allocator, name: []const u8, password: []const u8) Error!LdapResult {
        if (name.len != 0 and password.len == 0) return error.EmptyPassword;
        const id = c.takeId();
        wire.writeBindRequest(c.writer, id, name, password) catch return error.ConnectionLost;
        c.writer.flush() catch return error.ConnectionLost;
        return c.awaitResult(gpa, id, wire.op.bind_response);
    }

    /// One step of a SASL bind (RFC 4513 §5.2, RFC 4422 §4). The mechanism's
    /// messages are the caller's: a one-step mechanism (EXTERNAL, PLAIN) is
    /// one call; a challenge-response one (SCRAM, DIGEST-MD5) is a loop that
    /// calls again, with the same `mechanism` and the next `credentials`
    /// computed from `server_creds`, while `result.code` is
    /// `sasl_bind_in_progress`. The final answer's `server_creds` (SCRAM's
    /// server signature) must be checked by the caller before it trusts the
    /// server. Credentials of a password mechanism go in clear unless the
    /// connection is protected (StartTLS / LDAPS).
    pub fn bindSasl(c: *Client, gpa: std.mem.Allocator, req: SaslBindRequest) Error!SaslBindResult {
        const id = try c.sendWrite(wire.writeBindSaslRequest, req);
        while (true) {
            const buf = try c.readMessage(gpa);
            defer gpa.free(buf);
            const msg = try wire.parseContent(buf);
            if (msg.id == 0) {
                try handleUnsolicited(msg);
                continue;
            }
            if (msg.id != id) continue;
            if (msg.op != wire.op.bind_response) return error.ProtocolViolation;
            const parts = try wire.decodeBindResponse(msg.body);
            const creds: ?[]u8 = if (parts.server_creds) |s| try gpa.dupe(u8, s) else null;
            const res = parts.result;
            const dn_n = @min(res.matched_dn.len, c.dn_buf.len);
            const diag_n = @min(res.diagnostic.len, c.diag_buf.len);
            @memcpy(c.dn_buf[0..dn_n], res.matched_dn[0..dn_n]);
            @memcpy(c.diag_buf[0..diag_n], res.diagnostic[0..diag_n]);
            return .{
                .result = .{ .code = res.code, .matched_dn = c.dn_buf[0..dn_n], .diagnostic = c.diag_buf[0..diag_n] },
                .server_creds = creds,
            };
        }
    }

    /// SASL EXTERNAL (RFC 4422 App. A, RFC 4513 §5.2): the identity comes
    /// from the connection (a TLS client certificate); `authzid` is the
    /// identity to act as, empty for none (an empty credentials string is
    /// sent, as go-ldap does).
    pub fn bindExternal(c: *Client, gpa: std.mem.Allocator, authzid: []const u8) Error!LdapResult {
        var r = try c.bindSasl(gpa, .{ .mechanism = "EXTERNAL", .credentials = authzid });
        defer r.deinit(gpa);
        return r.result;
    }

    /// SASL PLAIN bind (RFC 4616): `authzid NUL user NUL password` in one
    /// step. The password crosses the wire as it is, so use it only over TLS
    /// (`startTls` or LDAPS). The credentials buffer is wiped before it is
    /// freed. A server's refusal comes back as the value.
    // secret-api-ok: the password is a caller-owned slice; the only copy is the heap credentials buffer, wiped before free; no stack copy.
    pub fn bindPlain(c: *Client, gpa: std.mem.Allocator, authzid: []const u8, user: []const u8, password: []const u8) SaslError!LdapResult {
        const len = sasl.plain.responseLen(authzid, user, password);
        const buf = try gpa.alloc(u8, len);
        defer {
            std.crypto.secureZero(u8, buf);
            gpa.free(buf);
        }
        var w: std.Io.Writer = .fixed(buf);
        sasl.plain.response(&w, authzid, user, password) catch |e| switch (e) {
            error.WriteFailed => unreachable, // sized by responseLen
            else => return error.InvalidCredential,
        };
        var r = try c.bindSasl(gpa, .{ .mechanism = sasl.plain.name, .credentials = buf });
        defer r.deinit(gpa);
        return r.result;
    }

    pub const ScramOptions = struct {
        hash: sasl.scram.Hash = .sha256,
        /// The user name as the server stores it (escaped here as RFC 5802
        /// requires).
        user: []const u8,
        /// The password; prepared here with SASLprep (RFC 5802 §2.2, the
        /// `query` profile, as the client side of RFC 4013).
        password: []const u8,
        authzid: []const u8 = "",
        /// The client nonce: `sasl.scram.nonceFromRandom` over fresh random
        /// bytes from the caller's `Io` (this module does no I/O of its own).
        nonce: []const u8,
    };

    /// SASL SCRAM bind (RFC 5802 over RFC 4513 §5.2): client-first, the
    /// server's challenge, client-final with the proof, then the server's
    /// signature, which is verified: a `success` whose `v=` does not match
    /// is `error.ServerNotAuthenticated` (the server did not prove it knows
    /// the password), never a success. The server-final may come with the
    /// `success` result (RFC 4513 allows additional data with success) or in
    /// a further `saslBindInProgress` step, which is then closed with an
    /// empty response. A refusal at any step comes back as the value.
    pub fn bindScram(c: *Client, gpa: std.mem.Allocator, opts: ScramOptions) SaslError!LdapResult {
        var sc = sasl.scram.Client.init(.{ .hash = opts.hash, .user = opts.user, .authzid = opts.authzid, .nonce = opts.nonce }) catch
            return error.InvalidCredential;
        defer sc.deinit();
        const mech = sc.mechanism();
        var out: [sasl.scram.max_message_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &out);

        const first = sc.clientFirst(&out) catch return error.InvalidCredential;
        var r1 = try c.bindSasl(gpa, .{ .mechanism = mech, .credentials = first });
        defer r1.deinit(gpa);
        switch (r1.result.code) {
            .sasl_bind_in_progress => {},
            // before the server has sent a signature: anyone can say so
            .success => return error.ServerNotAuthenticated,
            else => return r1.result,
        }
        const server_first = r1.server_creds orelse return error.ProtocolViolation;

        const prepared = sasl.saslprep.prepare(gpa, opts.password, .query) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return error.InvalidCredential,
        };
        defer {
            std.crypto.secureZero(u8, prepared);
            gpa.free(prepared);
        }
        const final = sc.clientFinal(server_first, prepared, .{}, &out) catch return error.ProtocolViolation;
        var r2 = try c.bindSasl(gpa, .{ .mechanism = mech, .credentials = final });
        defer r2.deinit(gpa);
        switch (r2.result.code) {
            .success => {
                const server_final = r2.server_creds orelse return error.ServerNotAuthenticated;
                sc.verifyServerFinal(server_final) catch return error.ServerNotAuthenticated;
                return r2.result;
            },
            .sasl_bind_in_progress => {
                const server_final = r2.server_creds orelse return error.ProtocolViolation;
                sc.verifyServerFinal(server_final) catch return error.ServerNotAuthenticated;
                var r3 = try c.bindSasl(gpa, .{ .mechanism = mech, .credentials = "" });
                defer r3.deinit(gpa);
                return r3.result;
            },
            else => return r2.result,
        }
    }

    /// Reads messages until the one with `id`, which must be the response `op`,
    /// and returns its LDAPResult copied into the client's buffers (valid until
    /// the next call; text truncated to 256 bytes). Other ids are skipped.
    fn awaitResult(c: *Client, gpa: std.mem.Allocator, id: i32, op: u8) Error!LdapResult {
        while (true) {
            const buf = try c.readMessage(gpa);
            defer gpa.free(buf);
            const msg = try wire.parseContent(buf);
            if (msg.id == 0) {
                try handleUnsolicited(msg);
                continue;
            }
            if (msg.id != id) continue;
            if (msg.op != op) return error.ProtocolViolation;
            const res = try wire.decodeResult(msg.body);
            const dn_n = @min(res.matched_dn.len, c.dn_buf.len);
            const diag_n = @min(res.diagnostic.len, c.diag_buf.len);
            @memcpy(c.dn_buf[0..dn_n], res.matched_dn[0..dn_n]);
            @memcpy(c.diag_buf[0..diag_n], res.diagnostic[0..diag_n]);
            return .{ .code = res.code, .matched_dn = c.dn_buf[0..dn_n], .diagnostic = c.diag_buf[0..diag_n] };
        }
    }

    fn sendWrite(c: *Client, comptime writeFn: anytype, req: anytype) Error!i32 {
        const id = c.takeId();
        writeFn(c.writer, id, req) catch return error.ConnectionLost;
        c.writer.flush() catch return error.ConnectionLost;
        return id;
    }

    /// AddRequest (RFC 4511 §4.7). The result (here and for every operation
    /// below) is a value like a bind's: check `code`, or `LdapResult.check`;
    /// its strings live in the client until the next call.
    pub fn add(c: *Client, gpa: std.mem.Allocator, req: AddRequest) Error!LdapResult {
        const id = try c.sendWrite(wire.writeAddRequest, req);
        return c.awaitResult(gpa, id, wire.op.add_response);
    }

    /// ModifyRequest (§4.6).
    pub fn modify(c: *Client, gpa: std.mem.Allocator, req: ModifyRequest) Error!LdapResult {
        const id = try c.sendWrite(wire.writeModifyRequest, req);
        return c.awaitResult(gpa, id, wire.op.modify_response);
    }

    /// DelRequest (§4.8).
    pub fn delete(c: *Client, gpa: std.mem.Allocator, req: DeleteRequest) Error!LdapResult {
        const id = try c.sendWrite(wire.writeDeleteRequest, req);
        return c.awaitResult(gpa, id, wire.op.delete_response);
    }

    /// ModifyDNRequest (§4.9): rename and/or move an entry.
    pub fn modifyDn(c: *Client, gpa: std.mem.Allocator, req: ModifyDnRequest) Error!LdapResult {
        const id = try c.sendWrite(wire.writeModifyDnRequest, req);
        return c.awaitResult(gpa, id, wire.op.modify_dn_response);
    }

    /// CompareRequest (§4.10). The answer is the code: `compare_true` or
    /// `compare_false` (neither is a failure); anything else is an error result.
    pub fn compare(c: *Client, gpa: std.mem.Allocator, req: CompareRequest) Error!LdapResult {
        const id = try c.sendWrite(wire.writeCompareRequest, req);
        return c.awaitResult(gpa, id, wire.op.compare_response);
    }

    /// Any ExtendedRequest (§4.12). The response owns its memory.
    pub fn extended(c: *Client, gpa: std.mem.Allocator, req: ExtendedRequest) Error!ExtendedResponse {
        const id = try c.sendWrite(wire.writeExtendedRequest, req);
        var arena = std.heap.ArenaAllocator.init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        while (true) {
            const buf = try c.readMessage(gpa);
            defer gpa.free(buf);
            const msg = try wire.parseContent(buf);
            if (msg.id == 0) {
                try handleUnsolicited(msg);
                continue;
            }
            if (msg.id != id) continue;
            if (msg.op != wire.op.extended_response) return error.ProtocolViolation;
            const parts = try wire.decodeExtendedAlloc(a, msg.body);
            const ctls = if (msg.controls) |cc| try controls_mod.decode(a, cc) else &.{};
            return .{ .arena = arena, .result = parts.result, .name = parts.name, .value = parts.value, .controls = ctls };
        }
    }

    /// StartTLS (RFC 4511 §4.14): sends the Start TLS extended request and
    /// returns the server's result. The module does no I/O of its own, so the
    /// upgrade is the caller's: on `success` run the TLS handshake over the
    /// connection (for instance with `tlsclient`), then hand the client the
    /// TLS stream's reader and writer with `setTransport`; every later message
    /// goes through TLS. On any other code (`protocol_error`, `unavailable`,
    /// `operations_error`, ...) the connection is still plain LDAP and usable.
    ///
    /// A server that sends bytes after a successful StartTLS answer, before
    /// the handshake, is attacking the upgrade (plaintext injection):
    /// buffered unread bytes in `reader` after the answer are a
    /// `ProtocolViolation`. LDAPS (ldaps://, port 636) needs nothing here:
    /// the caller starts TLS before the first message and passes the TLS
    /// stream to `init`. The wrapper's own `Reader`/`Writer` must not buffer
    /// more than the plain ones did across the switch: use fresh ones.
    pub fn startTls(c: *Client, gpa: std.mem.Allocator) Error!LdapResult {
        const id = try c.sendWrite(wire.writeExtendedRequest, ExtendedRequest{ .name = wire.start_tls_oid });
        const res = try c.awaitResult(gpa, id, wire.op.extended_response);
        if (res.isSuccess() and c.reader.bufferedLen() != 0) return error.ProtocolViolation;
        return res;
    }

    /// Replaces the connection's reader and writer, after the caller has
    /// upgraded the transport (see `startTls`). Ids and limits carry on.
    pub fn setTransport(c: *Client, reader: *std.Io.Reader, writer: *std.Io.Writer) void {
        c.reader = reader;
        c.writer = writer;
    }

    /// Password Modify (RFC 3062). The passwords go in clear: use a protected
    /// connection (StartTLS / LDAPS). The request value buffer is wiped after
    /// sending; the caller's writer buffer is not (as for `bindSimple`).
    pub fn passwordModify(c: *Client, gpa: std.mem.Allocator, req: PasswordModifyRequest) Error!PasswordModifyResult {
        const n = wire.passwordModifyValueSize(req.user_identity, req.old_password, req.new_password);
        const value = try gpa.alloc(u8, n);
        defer {
            std.crypto.secureZero(u8, value);
            gpa.free(value);
        }
        var w = std.Io.Writer.fixed(value);
        wire.writePasswordModifyValue(&w, req.user_identity, req.old_password, req.new_password) catch unreachable; // sized above
        var resp = try c.extended(gpa, .{ .name = wire.password_modify_oid, .value = value });
        errdefer resp.deinit();
        var generated: ?[]const u8 = null;
        if (resp.result.isSuccess()) {
            if (resp.value) |v| generated = try wire.decodePasswordModifyResponse(v);
        }
        return .{ .response = resp, .generated_password = generated };
    }

    /// "Who am I?" (RFC 4532).
    pub fn whoAmI(c: *Client, gpa: std.mem.Allocator) Error!WhoAmIResult {
        var resp = try c.extended(gpa, .{ .name = wire.who_am_i_oid });
        errdefer resp.deinit();
        const id: []const u8 = if (resp.result.isSuccess()) (resp.value orelse "") else "";
        return .{ .response = resp, .authz_id = id };
    }

    /// Runs a search and collects every entry and reference up to the
    /// SearchResultDone. The result owns its memory (`SearchResult.deinit`).
    /// `req.controls` are sent with the request; the done's controls come back
    /// in `SearchResult.controls`.
    pub fn search(c: *Client, gpa: std.mem.Allocator, req: SearchRequest) Error!SearchResult {
        var arena = std.heap.ArenaAllocator.init(gpa);
        errdefer arena.deinit();
        var entries: std.ArrayList(Entry) = .empty;
        var refs: std.ArrayList([]const u8) = .empty;
        const d = try c.searchInto(gpa, &arena, &entries, &refs, req);
        return .{ .arena = arena, .entries = entries.items, .references = refs.items, .done = d.done, .controls = d.controls };
    }

    /// A search over several pages of `page_size` entries (RFC 2696; go-ldap's
    /// `SearchWithPaging`): sends the Simple Paged Results control, follows the
    /// server's cookie until it is empty and returns every entry and reference
    /// of all pages in one result. `done` and `controls` are the last page's.
    /// A non-success `done` ends the loop and is returned as it is (the entries
    /// so far stay); so does a response without the paging control (a server
    /// that does not page, or a request control that disabled it). The
    /// result is bounded by `max_result_size` as a whole. `req.controls` are
    /// sent with every page.
    pub fn searchPaged(c: *Client, gpa: std.mem.Allocator, req: SearchRequest, page_size: u31) Error!SearchResult {
        if (page_size == 0) return error.InvalidPageSize;
        var arena = std.heap.ArenaAllocator.init(gpa);
        errdefer arena.deinit();
        const a = arena.allocator();
        var entries: std.ArrayList(Entry) = .empty;
        var refs: std.ArrayList([]const u8) = .empty;
        var cookie: []const u8 = "";
        while (true) {
            const ctls = try a.alloc(Control, req.controls.len + 1);
            @memcpy(ctls[0..req.controls.len], req.controls);
            ctls[req.controls.len] = try controls_mod.paged.control(a, page_size, cookie, false);
            var page_req = req;
            page_req.controls = ctls;
            const d = try c.searchInto(gpa, &arena, &entries, &refs, page_req);
            const next: ?[]const u8 = if (d.done.code != .success) null else blk: {
                const v = (try controls_mod.paged.fromResponse(d.controls)) orelse break :blk null;
                break :blk if (v.cookie.len == 0) null else v.cookie;
            };
            cookie = next orelse return .{
                .arena = arena,
                .entries = entries.items,
                .references = refs.items,
                .done = d.done,
                .controls = d.controls,
            };
        }
    }

    const SearchEnd = struct { done: LdapResult, controls: []const Control };

    /// One search, appending to `entries` and `refs` (memory in `arena`).
    fn searchInto(
        c: *Client,
        gpa: std.mem.Allocator,
        arena: *std.heap.ArenaAllocator,
        entries: *std.ArrayList(Entry),
        refs: *std.ArrayList([]const u8),
        req: SearchRequest,
    ) Error!SearchEnd {
        const id = c.takeId();
        wire.writeSearchRequest(c.writer, id, req) catch |e| switch (e) {
            error.InvalidFilter => return error.InvalidFilter,
            error.WriteFailed => return error.ConnectionLost,
        };
        c.writer.flush() catch return error.ConnectionLost;

        const a = arena.allocator();
        while (true) {
            const buf = try c.readMessage(gpa);
            defer gpa.free(buf);
            const msg = try wire.parseContent(buf);
            if (msg.id == 0) {
                try handleUnsolicited(msg);
                continue;
            }
            if (msg.id != id) continue;
            switch (msg.op) {
                wire.op.search_entry => {
                    try entries.append(a, try wire.decodeEntry(a, msg.body));
                    if (arena.queryCapacity() > c.max_result_size) return error.ResultTooLarge;
                },
                wire.op.search_reference => {
                    const uris = try wire.decodeReference(a, msg.body);
                    try refs.appendSlice(a, uris);
                    if (arena.queryCapacity() > c.max_result_size) return error.ResultTooLarge;
                },
                wire.op.search_done => {
                    const done = try wire.decodeResultAlloc(a, msg.body);
                    const ctls = if (msg.controls) |cc| try controls_mod.decode(a, cc) else &.{};
                    if (arena.queryCapacity() > c.max_result_size) return error.ResultTooLarge;
                    return .{ .done = done, .controls = ctls };
                },
                else => return error.ProtocolViolation,
            }
        }
    }

    /// Sends an UnbindRequest. The server closes the connection without a
    /// response; closing is up to the caller.
    pub fn unbind(c: *Client) Error!void {
        const id = c.takeId();
        wire.writeUnbindRequest(c.writer, id) catch return error.ConnectionLost;
        c.writer.flush() catch return error.ConnectionLost;
    }

    fn takeId(c: *Client) i32 {
        const id = c.next_id;
        c.next_id = if (id == std.math.maxInt(i32)) 1 else id + 1;
        return id;
    }

    /// Reads one LDAPMessage and returns its content octets (the outer
    /// SEQUENCE header is consumed). Caller frees.
    fn readMessage(c: *Client, gpa: std.mem.Allocator) Error![]u8 {
        const r = c.reader;
        const t = r.takeByte() catch return error.ConnectionLost;
        if (t != ber.tag.sequence) return error.ProtocolViolation;
        const first = r.takeByte() catch return error.ConnectionLost;
        var len: u64 = first;
        if (first >= 0x80) {
            const n = first & 0x7f;
            if (n == 0 or n > 8) return error.ProtocolViolation; // indefinite / absurd
            len = 0;
            for (0..n) |_| {
                const b = r.takeByte() catch return error.ConnectionLost;
                len = (len << 8) | b;
            }
        }
        if (len > c.max_message_size) return error.MessageTooLarge;
        const buf = try gpa.alloc(u8, @intCast(len));
        errdefer gpa.free(buf);
        r.readSliceAll(buf) catch return error.ConnectionLost;
        return buf;
    }
};

/// A message with id 0 is unsolicited (RFC 4511 §4.4). The Notice of
/// Disconnection ends the session; other notifications are skipped.
fn handleUnsolicited(msg: wire.Message) Error!void {
    if (msg.op != wire.op.extended_response) return;
    if (try wire.isNoticeOfDisconnection(msg.body)) return error.ConnectionLost;
}

test {
    _ = @import("tests.zig");
    _ = @import("url.zig");
    _ = @import("controls.zig");
    _ = @import("controls_test.zig");
    _ = @import("write_test.zig");
    _ = @import("sasl_bind_test.zig");
    _ = @import("fuzz_test.zig");
    _ = @import("slapd_replay_test.zig");
    _ = @import("mutation_test.zig");
}
