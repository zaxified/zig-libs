# matrix-json

The JSON layer a [Matrix](https://spec.matrix.org/) client needs under its
encryption and its API: **canonical JSON** (the byte form signatures are
computed over), **signed JSON** (device keys, cross-signing keys, backups), and
the **identifier grammar** (users, rooms, events, aliases, servers, media, keys).
The first module of the `matrix-*` family; `olm` and `megolm` are its
neighbours for the message encryption itself.

Status: gap. Model-after: [ruma](https://github.com/ruma/ruma) (the types under
matrix-rust-sdk) and the specification's appendices, v1.19.

```zig
const matrix_json = @import("matrix-json");
```

## Sign and verify

```zig
var object = try matrix_json.parse(arena, text, .{});

// `account` is an `olm.Account`; anything with the same `sign` method works.
try matrix_json.sign(arena, &object, "@alice:example.org", "ed25519:JLAFKJWSCS", &account);

// The key comes from where you established trust in it, not from `object`.
try matrix_json.verify(gpa, object, "@alice:example.org", "ed25519:JLAFKJWSCS", &public_key);
```

No private key enters the module. `signing.signedBytes` gives the bytes to sign
when the signer does not fit the `sign(message, *[64]u8)` shape, and
`signing.addSignature` puts a finished signature in its place. Verification is
the strict one vodozemac uses for every Matrix signature.

## Canonical JSON

```zig
const value = try matrix_json.parse(arena, "{\"b\": 1e2, \"a\": \"\\u65e5\"}", .{});
const bytes = try matrix_json.canonical.toOwnedSlice(gpa, value, .{});
// {"a":"日","b":100}
```

`parse` returns a `std.json.Value`, but keeps numbers exact, refuses duplicate
keys (`.duplicate_keys = .last` accepts them as serde_json does) and bounds the
nesting. A number that has no canonical form (`1.5`) is an error only when it is
written, so it may sit in `unsigned`.

## Identifiers

```zig
const user = try matrix_json.UserId.parse("@alice:example.org:8448");
// user.localpart == "alice", user.server == "example.org:8448"
const uri = try matrix_json.MxcUri.parse("mxc://example.org/SEsfnsuifSDFSSEF");
// uri.server, uri.media_id: safe to place in a request path
```

Views into your text, nothing is allocated. Historical user IDs are accepted;
`UserId.isConforming` tells whether one follows today's grammar.

## Links

```zig
const link = try matrix_json.uri.parseUri(arena, "matrix:roomid/r:example.org/e/ev?via=a.org&action=join");
// link.entity.event.room.id.raw == "!r:example.org", link.via[0].host == "a.org", link.action.? == .join
var w: std.Io.Writer.Allocating = .init(gpa);
try matrix_json.uri.writeMatrixTo(&w.writer, .{ .entity = link.entity, .via = link.via });
// https://matrix.to/#/!r:example.org/$ev?via=a.org
```

`parseUri` and `parseMatrixTo` put the percent-decoded parts in the allocator you give them (an arena) and check every identifier; `writeUri` and `writeMatrixTo` encode them again.

## Not provided

Event hashing, event signing and redaction (homeserver work). See [SPEC.md](SPEC.md).

## Verification

`scripts/modtest matrix-json`. The specification's vectors, and ruma's verdict on
619 cases and on 890 link cases (`tools/ruma/`).

DATA: `src/testdata/ruma.jsonl` and `src/testdata/matrix_uri.jsonl` are the output of our own program linked against
ruma (MIT) over inputs our own generator made; no ruma code or data is copied.

Provenance: clean-room from the Matrix specification (Apache-2.0 text; the test
vectors in the tests are its published examples). ruma (MIT) was read as the
design reference for behaviour and run as an oracle; no code was ported.
