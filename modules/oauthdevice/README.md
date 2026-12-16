# oauthdevice

The OAuth 2.0 Device Authorization Grant (RFC 8628), client side: how a
command-line program gets a bearer token from an OAuth provider without a
browser of its own. It discovers the issuer's endpoints, asks for a device
code, shows the user where to enter it, and polls the token endpoint until the
user has approved. A poll that fails on the network is retried with an
exponential backoff (RFC 8628 §3.5, at most 60 s) until the device code expires.

- **Model after:** libpq's built-in OAuth flow (`libpq-oauth`, PostgreSQL
  18/19) — every check is libpq's: the discovery document's `issuer` must equal
  the one configured (RFC 9207), endpoints must be HTTPS, no redirects, answers
  are `application/json` of at most 256 KiB with no duplicate fields, a missing
  `interval` is 5 s and `slow_down` adds 5 s, the user is prompted once the
  first token request has answered.
- **Why a module of its own:** it needs an HTTPS client (`http`); `pg`, its
  first consumer, should not carry one for everybody. libpq ships its flow as a
  separate library for the same reason.

## Use

```zig
const od = @import("oauthdevice");

var client = http.Client.init(io, gpa, .{}); // its CA bundle verifies the provider
defer client.deinit();
const token = try od.token(&client, gpa, .{
    .issuer = "https://issuer.example",
    .discovery_uri = "https://issuer.example/.well-known/openid-configuration",
    .client_id = "my-app",
    .scope = "openid",
    .prompt = .{ .ctx = null, .show = showToUser }, // e.g. od.Prompt.write to stderr
    .io = io,
}, &diag);
defer {
    std.crypto.secureZero(u8, token);
    gpa.free(token);
}
```

### With `pg`

`pg`'s `Config.oauth_token` hook asks for a token with the issuer, the
discovery URI, the client and the scope; this module answers it:

```zig
const Flow = struct {
    client: *http.Client,
    io: std.Io,
    fn token(ctx: ?*anyopaque, gpa: std.mem.Allocator, req: pg.oauth.TokenRequest) std.mem.Allocator.Error!?[]u8 {
        const f: *Flow = @ptrCast(@alignCast(ctx.?));
        return od.token(f.client, gpa, .{
            .issuer = req.issuer,
            .discovery_uri = req.discovery_uri,
            .client_id = req.client_id,
            .client_secret = req.client_secret,
            .scope = req.scope,
            .prompt = .{ .show = showToUser },
            .io = f.io,
        }, null) catch |e| switch (e) {
            error.OutOfMemory => return error.OutOfMemory,
            else => return null, // the connection fails with OAuthNoToken
        };
    }
};
cfg.oauth_token = .{ .ctx = &flow, .token = Flow.token };
```

## Verify

```
scripts/modtest oauthdevice
```

Provenance: original work of the zig-libs authors (MIT). The behaviour follows
RFC 8628, RFC 6749, OpenID Connect Discovery 1.0 and libpq's `libpq-oauth`
(PostgreSQL License), read as a reference only; no code was copied.
`tools/interop.zig` runs libpq 19.0's own flow (PGDG's `libpq-oauth` package,
in a container; nothing of it is distributed) against a stand-in provider, and
`src/testdata/libpq_flows.txt` keeps what it observed: the requests, the
provider's answers, the prompt and the outcome of each case.
