// SPDX-License-Identifier: MIT

//! Kerberos / GSS-API through a provider the caller supplies (`Config.gss`): this
//! module has no Kerberos of its own and links no libgssapi, so a consumer that
//! needs it brings the implementation (its own binding of MIT krb5 or Heimdal, or
//! SSPI on Windows) — pgx's `RegisterGSSProvider` shape. The module drives the
//! protocol around it, as libpq does: the GSSResponse / AuthenticationGSSContinue
//! token exchange for GSS (and SSPI) authentication, and, with `gssencmode`, the
//! GSSENCRequest and the wrapped transport (`gssenc.zig`).
//!
//! The target name is libpq's: `<krbsrvname>@<host>` (a host-based service name,
//! GSS_C_NT_HOSTBASED_SERVICE), with mutual authentication asked for, and
//! credential delegation when `gssdelegation=1`.

const std = @import("std");
const Allocator = std.mem.Allocator;

pub const Error = Allocator.Error || error{
    /// The provider failed (no credentials, the KDC refused, a token did not
    /// verify); the provider's own diagnostics are its to report.
    GssFailed,
};

/// What a security context is established for.
pub const Target = struct {
    /// `<krbsrvname>@<host>`.
    service_host: []const u8,
    /// `gssdelegation=1`: delegate the client's credentials to the server.
    delegate: bool = false,
    /// The context will protect a GSSENCRequest transport (`gssencmode`):
    /// confidentiality and integrity are needed, not only authentication.
    encryption: bool = false,
};

/// One step of establishing a context.
pub const Step = struct {
    /// The token for the server (owned by the caller, freed with the `gpa`
    /// passed in); empty when there is none to send.
    token: []u8 = &.{},
    /// The context is established (gss_init_sec_context gave GSS_S_COMPLETE,
    /// the server authenticated too: mutual authentication).
    complete: bool,
};

/// An established or establishing security context (gss_ctx_id_t).
pub const Context = struct {
    ptr: *anyopaque,
    vtable: *const VTable,

    pub const VTable = struct {
        /// The next token for the server, given the server's last one
        /// (null for the first step).
        step: *const fn (ptr: *anyopaque, gpa: Allocator, server_token: ?[]const u8) Error!Step,
        /// gss_wrap with confidentiality (gssencmode): the token for `plain`,
        /// owned by the caller.
        wrap: *const fn (ptr: *anyopaque, gpa: Allocator, plain: []const u8) Error![]u8,
        /// gss_unwrap: the plaintext of a token, owned by the caller; a token
        /// that does not verify, or that was not sealed, is `GssFailed`.
        unwrap: *const fn (ptr: *anyopaque, gpa: Allocator, token: []const u8) Error![]u8,
        /// gss_wrap_size_limit: the largest plaintext whose token is at most
        /// `max_token` bytes.
        max_plain: *const fn (ptr: *anyopaque, max_token: usize) usize,
        /// gss_delete_sec_context: frees the context.
        deinit: *const fn (ptr: *anyopaque) void,
    };

    pub fn step(c: Context, gpa: Allocator, server_token: ?[]const u8) Error!Step {
        return c.vtable.step(c.ptr, gpa, server_token);
    }

    pub fn wrap(c: Context, gpa: Allocator, plain: []const u8) Error![]u8 {
        return c.vtable.wrap(c.ptr, gpa, plain);
    }

    pub fn unwrap(c: Context, gpa: Allocator, token: []const u8) Error![]u8 {
        return c.vtable.unwrap(c.ptr, gpa, token);
    }

    pub fn maxPlain(c: Context, max_token: usize) usize {
        return c.vtable.max_plain(c.ptr, max_token);
    }

    pub fn deinit(c: Context) void {
        c.vtable.deinit(c.ptr);
    }
};

/// The caller's GSS-API (`Config.gss`).
pub const Provider = struct {
    ctx: ?*anyopaque = null,
    /// Credentials at hand (libpq's pg_GSS_have_cred_cache): with
    /// `gssencmode=prefer` encryption is tried only then.
    has_credentials: *const fn (ctx: ?*anyopaque) bool,
    /// A new context for `target`.
    start: *const fn (ctx: ?*anyopaque, gpa: Allocator, target: Target) Error!Context,
};

/// libpq's target name, `<service>@<host>`, into `buf`.
pub fn targetName(buf: []u8, service: []const u8, host: []const u8) error{NoSpaceLeft}![]const u8 {
    return std.fmt.bufPrint(buf, "{s}@{s}", .{ service, host });
}

test "targetName: service@host, as libpq builds it" {
    var buf: [64]u8 = undefined;
    try std.testing.expectEqualStrings("postgres@db.example.com", try targetName(&buf, "postgres", "db.example.com"));
    var tiny: [4]u8 = undefined;
    try std.testing.expectError(error.NoSpaceLeft, targetName(&tiny, "postgres", "h"));
}
