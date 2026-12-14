# matrix-client

The client side of the [Matrix](https://spec.matrix.org/) client-server API:
**log in** and keep the session alive, **sync**, know the **rooms** (state,
members, names), **send**. Part of the `matrix-*` family.

It does **not encrypt**. `Room.encryption` tells when a room needs it; a message
sent there with this module alone goes out in clear.

Status: gap. Model-after:
[matrix-rust-sdk](https://github.com/matrix-org/matrix-rust-sdk) and the
specification, v1.19.

```zig
const matrix_client = @import("matrix-client");
```

## Log in

```zig
const base = try matrix_client.discover(&http_client, arena, "example.org");
var client: matrix_client.Client = try .init(io, gpa, base, .{ .on_tokens = .{ .store = storeTokens } });
defer client.deinit();

var refusal: matrix_client.Refusal = undefined;
client.login(arena, .{ .user = "alice", .secret = .{ .password = password } }, &refusal) catch |err| switch (err) {
    error.Refused => std.log.err("{s}: {s}", .{ refusal.errcode, refusal.message }),
    else => return err,
};
```

Next time, `client.restore(session)` instead of a login. Access tokens expire;
the client renews them by itself and hands the new ones to `on_tokens`, **which
has to store them**: the old refresh token is dead from then on.

Two errors end a session: `error.SoftLogout` (log in again with the same
`device_id`) and `error.LoggedOut` (the device is gone, and so are its keys).

### With OAuth 2.0

Many servers (matrix.org among them) take no password: the user logs in on the
server's own page. Ask first, and register the client at every login:

```zig
const oauth = matrix_client.oauth;
const m = try client.oauthMetadata(arena, &refusal) orelse return passwordLogin();
const id = try client.registerOAuth(arena, &m, .{
    .client_uri = "https://example.com/", // a page about your program
    .client_name = "My App",
    .redirect_uris = &.{"http://127.0.0.1/callback"},
    .device_grant = true,
}, &refusal);
```

A program without a browser of its own shows an address and a code, and waits:

```zig
try client.loginDevice(arena, &m, .{ .client_id = id, .prompt = .{ .show = showAddressAndCode } }, &refusal);
```

One with a browser opens `login.url` and gives back what the browser asks of its
port (the request's target is enough) or the URI it was called with:

```zig
var login: oauth.Authorization = try .init(io, gpa, &m, .{
    .client_id = id,
    .redirect_uri = "http://127.0.0.1:43210/callback", // the port you listen on
});
defer login.deinit();
openBrowser(login.url);
while (true) {
    client.finishOAuth(arena, &login, nextRequestTarget(), &refusal) catch |err| switch (err) {
        error.StateMismatch => continue, // not the answer to this login
        else => return err,
    };
    break;
}
```

After that nothing is different: the client renews the tokens, `logout` revokes
them. Store `Session.client_id` with the rest, or the session cannot be renewed.
`refusal.errcode` is `access_denied` when the user said no and `expired_token`
when nobody answered. The user manages the account and its devices at
`m.accountUrl(…)`, not through the API.

## Follow the rooms

```zig
var rooms: matrix_client.Rooms = try .init(gpa, user_id);
defer rooms.deinit();

while (true) {
    const news = try client.syncOnce(arena, .{ .since = rooms.next_batch }, &refusal);
    try rooms.apply(news);
    for (news.joined) |update| {
        const room = rooms.get(update.room_id).?;
        for (update.timeline.events) |event| { … }
    }
}
```

`syncOnce` waits at the server for up to 30 s. `update.timeline.limited` says
that messages are missing; `api.messages` gets them, from
`update.timeline.prev_batch`.

Show people with `room.writeMemberName`, not with the display name they chose:
it adds the user ID when two members use one name, also in another case or with
invisible characters. Names may hold control characters, which a terminal
program has to filter.

After a restart, `Rooms.restore(gpa, user_id, bytes)` reads what `rooms.snapshot(writer)`
wrote, `next_batch` included, so the first sync is an increment. Without a
snapshot start with an empty `Rooms`: a stored `next_batch` alone would leave out
what was known before, such as encryption. The bytes are checked, not trusted:
a damaged file is `error.Corrupt`; write it atomically (temporary file, rename).

## Everything else

`api.zig` makes the requests (rooms, state, redactions, receipts, typing, account
data, to-device messages) and `client.call` sends them:

```zig
var req = try matrix_client.api.invite(gpa, room_id, "@bob:example.org");
defer req.deinit(gpa);
_ = try client.call(arena, &req, &refusal);
```

Some requests (new cross-signing keys, the deletion of a device) ask for the
password again, or, after an OAuth 2.0 login, send the user to a page (the stage
`m.oauth`, its `url` in `params`): the call is `error.Refused` with status 401, and `refusal.answer`
holds the `session` and `flows` of User-Interactive Authentication. Send the
request again with a member `auth` in its body:
`{"type":"m.login.password","session":…,"identifier":{"type":"m.id.user","user":…},"password":…}`,
or `{"session":…}` alone once the user has said yes on that page.

`api`, `sync` and `rooms` do no I/O, so they work with another HTTP client too.
One `Client` may be used from several tasks; `Rooms` belongs to one.

A failed connection is not retried: repeat a `sendEvent` with the **same**
transaction ID and the event is made once.

Media (authenticated, v1.11 paths): `client.download` and `thumbnail` stream to
your writer with a size limit that holds while streaming and a stall limit
(`Options.media_stall_ms`, 60 s of silence is `error.Timeout`); `upload` streams from a
reader of known length. The token goes only to the homeserver, also across a
307/308 to a CDN. The file name the server suggests is reported, never used as a
path (`media.zig`).

## Not provided

Encryption, registration of accounts, sliding sync, a store on
disk. See [SPEC.md](SPEC.md).

## Verification

`scripts/modtest matrix-client`; `tools/tuwunel.sh` runs two accounts and the
OAuth 2.0 logins against a real homeserver on this machine, `tools/mas.sh` the
logins against Synapse with the Matrix Authentication Service.

Provenance: clean-room from the Matrix specification (Apache-2.0 text). Test
data: the answers in `src/client_test.zig` are observed from a third-party binary
run as a black-box oracle (tuwunel 2.1.0), those in `src/oauth_test.zig` from
tuwunel 2.1.0 and MAS 1.31.0 (AGPL-3.0, source not read) in the same way, and from
the examples of the specification; matrix-rust-sdk (Apache-2.0) was read for the
OAuth 2.0 login. The scripts in `tools/` are our own.
