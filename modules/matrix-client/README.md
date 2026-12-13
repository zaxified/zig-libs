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
password again: the call is `error.Refused` with status 401, and `refusal.answer`
holds the `session` and `flows` of User-Interactive Authentication. Send the
request again with a member `auth` in its body:
`{"type":"m.login.password","session":…,"identifier":{"type":"m.id.user","user":…},"password":…}`.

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

Encryption, OAuth 2.0 login, registration, sliding sync, a store on
disk. See [SPEC.md](SPEC.md).

## Verification

`scripts/modtest matrix-client`; `tools/tuwunel.sh` runs two accounts against a
real homeserver on this machine.

Provenance: clean-room from the Matrix specification (Apache-2.0 text). Test
data: the answers in `src/client_test.zig` are observed from a third-party binary
run as a black-box oracle (tuwunel 2.1.0); `tools/tuwunel.sh` is our own tooling.
