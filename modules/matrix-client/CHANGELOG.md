# `matrix-client` — changelog

Newest first. See the root [`CHANGELOG.md`](../../CHANGELOG.md) for which
release tag each entry shipped in, and `CONVENTIONS.md` §8 for the policy.

## Unreleased

- **2026-12-23** — **BREAKING:** an answer over `Options.max_object_members` or the work budget is the new `error.TooManyMembers` (was `error.MalformedAnswer`): the same request gets the same answer, so raise the limit instead of repeating it. Raising it now lets one object of that size through (before, the budget stopped at 20 000 members).
- **2026-12-23** — **SECURITY, BEHAVIOURAL:** an answer with an object of more than `Options.max_object_members` (new, default 10 000) members, or a sum of members² over `jsontext`'s budget, is `error.MalformedAnswer`: keys chosen to collide (by the server or through it) cost the square of their number in `std.json`'s maps.
- **2026-12-23** — **SECURITY, fix:** room state, members, display names and rooms were kept in tables with `std`'s fixed hash, so state keys, user IDs or names chosen to collide (by any member, or the server) made a sync cost the square of their number. They are keyed SipHash now (`keyedhash`, new dependency). `Room.members`, `Room.names`, `Rooms.map` and `Room.state` change their types; `get`, `contains`, `count`, `keys`, `values` and `iterator` read as before. **BREAKING** only for code that names those types or writes to them.
- **2026-12-15** — **NO CONSUMER-VISIBLE CHANGE:** the OAuth 2.0 logins against a real server moved from the test suite to
  `tools/interop.zig` (`zig build interop-matrix-client`), because they run a foreign program, the browser of the test.
- **2026-12-14** — **New:** `rooms.Room.inviter`, who invited the user, also after a restart. An application needs it to
  take the room keys an inviter shares (`matrix-crypto`, `expectKeyBundle`). Snapshots are version 2 now;
  those of version 1 are still read, without the inviter.
- **2026-12-14** — `Client.loginDevice` works with the Matrix Authentication Service, which answers the polls of the device grant with 403. The OAuth 2.0 login is tested against tuwunel 2.1.0 and against Synapse with that service (`tools/tuwunel.sh`, `tools/mas.sh`); `MATRIX_CLIENT_FUZZ_ONLY` runs the harness it names (it ran nothing when an earlier one was left out).
- **2026-12-14** — **New: login through the OAuth 2.0 API** of v1.19 (`oauth`): `Client.oauthMetadata`, `registerOAuth`, `oauth.Authorization` with `finishOAuth` (authorization code with PKCE) and `loginDevice` (device authorization grant, through `oauthdevice`). Such a session has `Session.client_id` (new field, null by default; store it with the rest): an expired token is renewed at the server's token endpoint under the same single-renewal rule, and `logout` revokes the tokens. `Refusal.parseOAuth` reads the endpoints' errors into `errcode` and `message`. `Client.init` sets `http`'s `body_read_timeout_ms` to `body_timeout_ms` when the caller left it off. Sessions of `login` are unchanged. New dependency: `oauthdevice`.
- **2026-12-14** — The HTTP client under a `Client` runs with `http.Client.Options.wipe_buffers`: the access token, the password of a login and the tokens in its answer are zeroed in the connection's buffers when the exchange ends, not only in this module's own copies.
- **2026-12-13** — **New:** `Refusal.answer`, the whole of an error answer. An application needs its `session` and `flows` to
  answer a server that asks for User-Interactive Authentication (new cross-signing keys, the deletion of a device).
- **2026-12-13** — **Delta mutation of the no-panic-sweep code: 76/77 killed, 1 equivalent, 0 open**; tests for `Budget` resize/remap, the rate-limit wait boundary and non-429 `retry_after_ms`, non-200 2xx answers, repeated keys, value depth and `number_string`, and the login between `logout`'s epoch read and its request. No code change.
- **2026-12-13** — **BEHAVIOURAL, not breaking:** `Options.media_stall_ms` (60 s, 0 = off): a `download` or `thumbnail`
  body that stays silent for that long ends with `error.Timeout` (it waited without a limit); a slow body that keeps
  moving is not cut off. Uses `http`'s `body_read_timeout_ms`; the `zig-libs request: http` marker is gone.
- **2026-12-13** — No-panic sweep. **BEHAVIOURAL, not breaking:** `Options.max_answer_memory` (512 MiB) bounds what the parse of one answer holds (bytes requested, none counted back; `error.AnswerTooBig` beyond it). std's JSON tree takes up to 93x the text of a hostile answer and an ordinary `/sync` counts about 17.5x its text, so the default passes about 29 MiB of one and `max_response` is not reachable with it: raise the limit to about 18x the text wanted, or filter; an error answer is read up to 64 KiB only; `logout` ends only the session it
  started with (a login made by another task meanwhile stays); `api.sendEvent`, `sendState`, `createRoom`,
  `setAccountData`, `createFilter`, `sendToDevice` give `error.InvalidArgument` for a `Value` with text that is
  not UTF-8, a non-finite float, a `number_string` that is no JSON number, or nesting past `api.max_value_depth`
  (it was written as an array of numbers, `nan`, or broken JSON); `Event.text` of a hand-built event with no
  object content is null.
- **2026-12-12** — BEHAVIOURAL: a refusal to a media download that comes from a host the token was never sent to
  (after a cross-origin redirect) is returned as `error.Refused` as it is: no token renewal, no logout, no wait for
  its `Retry-After`. A redirect target may be 8 KiB (was 2 KiB).
- **2026-12-12** — Authenticated media: `Client.download`, `thumbnail`, `upload`, `uploadLimit` (streamed to a writer
  with a size limit / from a reader of known length), `api.download/thumbnail/upload/mediaConfig`, and `media`
  (content type, disposition and a safe file name). New errors: `TooLarge`, `SourceTooShort`, `SourceFailed`.
- **2026-12-12** — **BEHAVIOURAL, not breaking:** `sync.Unread` counts are `u64`: 0 when the server leaves one out, or
  the whole `unread_notifications`; `Room.highlights` and `notifications` take them at every response, as
  matrix-sdk-base does (a count that stayed could keep a badge for good).
- **2026-12-12** — **BEHAVIOURAL, not breaking:** `Room.naming`: a room nobody else is in, when the
  server named no heroes, takes those who left or were banned as heroes ("Empty room (was Alice)").
- **2026-12-12** — `Rooms.snapshot` and `Rooms.restore` (`RestoreError`): the rooms and the
  sync token to bytes and back, versioned, checksummed, bounded against damaged input.
- **2026-12-12** — New module: the Matrix client-server API without encryption.
  Login and token renewal, `/sync`, room state with display names, sending.
