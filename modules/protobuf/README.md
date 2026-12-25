# protobuf

Protocol Buffers (proto3), encode and decode: the **wire format** and the canonical **JSON
mapping**, with the schema derived at compile time from ordinary Zig structs. There is **no `.proto` compiler and no generated code**:
a message is a plain struct that declares `pub const pb_fields` (it must be `pub`: Zig 0.17's
`@hasDecl` ignores private declarations, so a private `pb_fields` is not a message), and the codec is specialised
from `@typeInfo`. Untrusted input is the design centre — every length-delimited field's declared
length is validated against the bytes actually present before it can size an allocation or bound
a loop, and embedded-message nesting is capped.

- **Model after:** [protocolbuffers/protobuf](https://github.com/protocolbuffers/protobuf) (the
  C++/Python reference implementation) and the published
  [encoding specification](https://protobuf.dev/programming-guides/encoding/). Verified live
  against the Python `protobuf` package, byte-for-byte, in both directions.
- **Platform:** any (pure logic, no I/O). **Role:** codec. **Concurrency:** reentrant (no shared
  state).
- **Deps:** none (std only).

Provenance: the protobuf encoding specification is a public specification (merger doctrine —
CONVENTIONS.md §5); clean-room, no third-party source ported. The Python `protobuf` package is
run as a black-box test oracle only. Test data: the message and the JSON cases of protobuf's
official conformance suite are BSD-3-Clause, see [NOTICE](NOTICE), which has to travel with this
module.
`tools/reference.py` is this repo's own script (`SPDX-License-Identifier:
MIT`) that drives that oracle; it reproduces none of the `protobuf` package.

## Declaring a message

```zig
const protobuf = @import("protobuf");

const Address = struct {
    city: []const u8 = "",
    zip: u32 = 0,
    pub const pb_fields = .{
        .city = protobuf.Field{ .number = 1, .kind = .string },
        .zip  = protobuf.Field{ .number = 2, .kind = .uint32 },
    };
};

const Person = struct {
    name:   []const u8 = "",            // implicit presence
    id:     i32 = 0,
    score:  ?f64 = null,                // explicit presence ("optional")
    tags:   []const []const u8 = &.{},  // repeated
    scores: []const i32 = &.{},         // repeated, packed by default
    home:   ?Address = null,            // singular submessage
    unknown: protobuf.Unknown = .empty, // keep what we do not understand

    pub const pb_fields = .{
        .name   = protobuf.Field{ .number = 1, .kind = .string },
        .id     = protobuf.Field{ .number = 2, .kind = .int32 },
        .score  = protobuf.Field{ .number = 3, .kind = .double },
        .tags   = protobuf.Field{ .number = 4, .kind = .string },
        .scores = protobuf.Field{ .number = 5, .kind = .sint32 },
        .home   = protobuf.Field{ .number = 6, .kind = .message },
    };
};
```

**The descriptor names only the proto type; the Zig type carries the cardinality.**

| Zig field type | proto3 meaning |
|---|---|
| `T` | singular, *implicit* presence — omitted from the wire when it equals the type default |
| `?T` | singular, *explicit* presence (`optional`) — transmitted whenever non-null, zero or not |
| `[]const T` | `repeated` — packed by default for scalars, per proto3 |
| `?*const T` | singular submessage, boxed — the shape a self-recursive message needs |
| `protobuf.Unknown` | not a field: the sink for fields this build does not know (see below) |

`kind` covers every proto3 scalar: `.int32` `.int64` `.uint32` `.uint64` `.sint32` `.sint64`
`.bool` `.@"enum"` `.fixed32` `.fixed64` `.sfixed32` `.sfixed64` `.float` `.double` `.string`
`.bytes` `.message`. Each fixes the Zig element type (`.sint64` wants `i64`, `.fixed32` wants
`u32`, …); a mismatch is a compile error naming the field, as are a duplicate field number, a
number in the reserved 19000–19999 range, a field with no `pb_fields` entry, and a field with no
default value.

Enums must be declared `enum(i32)`, and should be **non-exhaustive** — proto3 enums are open, and
only `enum(i32) { …, _ }` can hold a value a newer peer invented:

```zig
const Color = enum(i32) { unspecified = 0, red = 1, green = 2, _ };
```

Repeated scalars are packed by default. `.{ .number = 5, .kind = .int32, .packed_encoding = false }`
opts a field out; the *decoder* always accepts both forms regardless, as the spec requires.

## Encoding

```zig
// Allocating: exactly-sized, caller owns it.
const bytes = try protobuf.encodeAlloc(gpa, person, .{});
defer gpa.free(bytes);

// Non-allocating: size first, then write into your own buffer.
const n = try protobuf.encodedSize(person, .{});      // also the gRPC frame length
var buf: [512]u8 = undefined;
const written = try protobuf.encodeInto(&buf, person, .{}); // error.NoSpaceLeft if short
```

`EncodeOptions` carries `max_depth` (default 64): a boxed self-recursive value can be arbitrarily
deep at run time, so the encoder is bounded too and returns `error.DepthExceeded` rather than
running out of stack.

## Decoding

```zig
var decoded = try protobuf.decode(Person, gpa, input, .{});
defer decoded.deinit();     // one arena owns every slice inside decoded.value
const name = decoded.value.name;
```

`DecodeOptions`:

| Option | Default | Effect |
|---|---|---|
| `max_depth` | 64 | Embedded-message nesting cap. `error.DepthExceeded` past it. |
| `copy_strings` | `true` | Copy `string`/`bytes` into the arena. Set `false` for a zero-copy decode whose slices alias `input` — then `input` must outlive the value and stay unmodified. |
| `reject_unknown_fields` | `false` | `error.UnknownField` instead of preserving/dropping. For a receiver that must not forward what it cannot check. |
| `max_arena_bytes` | 64 MiB | Total bytes the decode arena may be granted (`default_max_arena_bytes`); past it the decode fails with `error.OutOfMemory`. Bounds the memory a small hostile message can cost (SPEC, threat 5). |

Errors: `Truncated` (a declared length or a value ran past the end of the input),
`VarintOverflow` (a varint longer than 10 bytes, or one whose value will not fit a `u64`),
`FieldNumberZero`, `FieldNumberOutOfRange` (field number above `2^29-1`), `UnsupportedWireType`
(groups — wire types 3/4 — and the two unassigned ones), `NonMinimalTag` (a tag varint encoded
with extra continuation bytes — no conforming encoder emits one), `DepthExceeded`,
`InvalidUtf8` (a `string` field that is not valid UTF-8), `InvalidEnumValue`, `UnknownField`,
`OutOfMemory`.

## Unknown fields

Declare one field of type `protobuf.Unknown` and every field the schema does not describe is
captured **verbatim** — tag bytes and payload exactly as they arrived — and re-emitted on encode.
That is what lets an old build proxy a new peer's message without destroying it. Without the sink,
unknown fields are decoded and dropped.

```zig
var partial = try protobuf.decode(OldSchema, gpa, from_new_peer, .{});
defer partial.deinit();
const forwarded = try protobuf.encodeAlloc(gpa, partial.value, .{}); // still carries the rest
```

## `oneof`, `map`, well-known types

```zig
const Labels = protobuf.MapEntry(.string, []const u8, .int32, i32); // map<string, int32>

const Req = struct {
    labels: []const Labels = &.{},        // a map: kind = .message on []const MapEntry(..)
    target: ?Target = null,               // a oneof: ?U, U a union(enum) with its own pb_fields
    when: ?protobuf.wkt.Timestamp = null, // well-known types are ordinary messages
    pub const pb_fields = .{
        .labels = protobuf.Field{ .number = 1, .kind = .message },
        .target = protobuf.oneof,
        .when = protobuf.Field{ .number = 4, .kind = .message },
    };
    const Target = union(enum) {
        id: u64,
        name: []const u8,
        pub const pb_fields = .{
            .id = protobuf.Field{ .number = 2, .kind = .uint64 },
            .name = protobuf.Field{ .number = 3, .kind = .string },
        };
    };
};
```

- **`oneof`**: the set member is always written (explicit presence, even `0` or `""`); on decode
  the last member on the wire wins, and a message member that appears again while still set is
  merged into itself — a different member in between starts it afresh (the reference's rule).
- **`map<K, V>`** (`MapEntry(key_kind, K, value_kind, V)`): key and value are always written;
  on decode a repeated key keeps its first position and takes its last value; an entry missing its
  key or value reads as the default. Entries are encoded in slice order — `protobuf.sortMap(E,
  entries)` gives the reference's deterministic (key-sorted) order.
- **`protobuf.wkt`**: `Timestamp` (`fromUnixNanos`, `toUnixNanos`, `isValid`), `Duration`
  (`fromNanos`, `toNanos`, `isValid`), `Empty`, the nine wrappers, `FieldMask`, `Any` (`pack`,
  `unpack`, `is`, `typeName`), and `Struct` / `Value` / `ListValue` / `NullValue`.

## JSON

`protobuf.json` reads and writes the same messages in the canonical proto3 JSON mapping
([ProtoJSON](https://protobuf.dev/programming-guides/json/)): what gRPC-gateway, `grpcurl` and
every REST face of a protobuf service speak.

```zig
const json = protobuf.json;

const Color = enum(i32) {
    unspecified = 0,
    red = 1,
    _,
    // Optional: the names of the `.proto` file. Without it a tag is its own name.
    pub const pb_enum_names = .{ .unspecified = "COLOR_UNSPECIFIED", .red = "COLOR_RED" };
};
const Car = struct {
    color: Color = .unspecified,
    top_speed: i32 = 0, // "topSpeed"; a parser takes "top_speed" too
    id: i64 = 0,
    built: ?protobuf.wkt.Timestamp = null,
    pub const pb_fields = .{
        .color = protobuf.Field{ .number = 1, .kind = .@"enum" },
        .top_speed = protobuf.Field{ .number = 2, .kind = .int32 },
        .id = protobuf.Field{ .number = 3, .kind = .int64, .json_name = "ID" }, // optional too
        .built = protobuf.Field{ .number = 4, .kind = .message },
    };
};

const text = try json.encodeAlloc(gpa, Car{ .color = .red, .id = 7, .built = .{ .seconds = 0 } }, .{});
defer gpa.free(text); // {"color":"COLOR_RED","ID":"7","built":"1970-01-01T00:00:00Z"}

var car = try json.decode(Car, gpa, text, .{});
defer car.deinit();
```

`json.encode(w, gpa, value, options)` writes to a `std.Io.Writer`. The text goes out as it is made:
**after an error the writer holds a document cut in the middle.** `encodeAlloc` gives all or nothing.

| `json.EncodeOptions` | Default | Effect |
|---|---|---|
| `unset` | `.omit` | `.default_values`: also write fields without presence that hold their default (`0`, `""`, `[]`, `{}`); `.unpopulated`: the same and `null` for an unset message. |
| `use_proto_names` | `false` | `top_speed` instead of `topSpeed`. |
| `use_enum_numbers` | `false` | `1` instead of `"COLOR_RED"`. |
| `indent` | `""` | One level of indentation; empty: one line without spaces. |
| `any_types` | none | The types an `Any` may hold (below). |
| `max_depth`, `max_arena_bytes` | 64, 64 MiB | As for the wire format. |

| `json.DecodeOptions` | Default | Effect |
|---|---|---|
| `ignore_unknown` | `false` | Skip members and enum names the schema does not have. Off, they are errors, as the specification asks. |
| `diagnostics` | none | Receives the byte offset and the field where a decode failed. |
| `copy_strings`, `max_depth`, `max_arena_bytes`, `any_types` | `true`, 64, 64 MiB, none | As for the wire format; as above. |

The types of `protobuf.wkt` have their special forms (`"1.5s"`, `"a,b.cD"`, bare scalars for the
wrappers, plain JSON for `Struct`/`Value`/`ListValue`). An `Any` is `{"@type": …}` and needs to know
its type:

```zig
const types = [_]json.AnyType{ .of("acme.Car", Car) } ++ json.wkt_any_types;
const text = try json.encodeAlloc(gpa, any, .{ .any_types = &types });
```

`json.fieldName(Car, "top_speed")` is the JSON name at compile time. Two fields with one JSON name
are a compile error, raised only for a message that is used with JSON. SPEC.md *JSON mapping* has the
rules in full and every point where this differs from protobuf-go.

## Text format

`protobuf.text` reads and writes the same messages in the
[text format](https://protobuf.dev/reference/protobuf/textformat-spec/) ("textproto"): configuration files, test data,
debugging output.

```zig
const text = protobuf.text;

const Config = struct {
    name: []const u8 = "",
    listen: ?struct {
        port: u32 = 0,
        pub const pb_fields = .{ .port = protobuf.Field{ .number = 1, .kind = .uint32 } };
    } = null,
    tags: []const []const u8 = &.{},
    pub const pb_fields = .{
        .name = protobuf.Field{ .number = 1, .kind = .string },
        .listen = protobuf.Field{ .number = 2, .kind = .message },
        .tags = protobuf.Field{ .number = 3, .kind = .string },
    };
};

var parsed = try text.decode(Config, gpa,
    \\# the listener
    \\name: "edge"
    \\listen { port: 8080 }
    \\tags: ["a", "b"]
, .{});
defer parsed.deinit();

const out = try text.encodeAlloc(gpa, parsed.value, .{});
defer gpa.free(out);
// name: "edge"
// listen {
//   port: 8080
// }
// tags: "a"
// tags: "b"
```

`text.encode(w, gpa, value, options)` writes to a `std.Io.Writer`. After an error the writer holds a cut document, and a
text message has no closing mark that would give that away: use `encodeAlloc` where it matters. The output is stable,
the same bytes for the same value (protobuf-go adds random spaces).

| `text.EncodeOptions` | Default | Effect |
|---|---|---|
| `indent` | `"  "` | One field a line; empty: everything on one line, `a: 1 b { c: 2 }`. |
| `use_enum_numbers` | `false` | `1` instead of `red`. |
| `print_unknown_fields` | `false` | Also write the `Unknown` sink, by field number. For people: a reader refuses numbers. |
| `ascii` | `false` | Escape the non-ASCII bytes of strings too (`bytes` are always escaped). |
| `any_types` | none | `Any` values of these types are written expanded, others as `type_url` and `value`. |
| `max_depth`, `max_arena_bytes` | 64, 64 MiB | As for the wire format. |

| `text.DecodeOptions` | Default | Effect |
|---|---|---|
| `ignore_unknown` | `false` | Skip fields (names, numbers, extensions) and enum names the schema does not have. Off, they are errors. |
| `diagnostics` | none | Receives offset, line, column and field where a decode failed. |
| `copy_strings`, `max_depth`, `max_arena_bytes`, `any_types` | `true`, 64, 64 MiB, none | As for the wire format; as above. |

Fields go by their `.proto` names, which are the Zig names. Enum values go by `pb_enum_names` or the tag, or by number. A
message may declare `pub const pb_reserved_names = .{"old_field"};` and a reader skips those. The well-known types are
ordinary messages (`at { seconds: 1 }`); only `Any` has a form of its own, `[type.googleapis.com/acme.Car] { … }`,
and `text.AnyType.of("acme.Car", Car)` makes it known. Extensions, groups and reading a field by number are not
supported. SPEC.md *Text format* has the rules and every difference from the references.

## Verify

```bash
zig build test-protobuf --summary all      # none of the tests is skipped
```

**The suite is hermetic.** It needs no python3, no subprocess and no network, and it has no skip
path — every test runs on every machine, including CI.

The anchor is still the **Python `protobuf` package** (Google's own implementation), but it is now
consulted by a separate program rather than from inside the suite:

```bash
zig build interop-protobuf                 # live, needs `pip install protobuf`
zig build interop-protobuf -- --capture    # re-freeze the fixtures from it
```

`tools/interop.zig` builds descriptors at run time from `descriptor_pb2` + `descriptor_pool` +
`message_factory` (no `.proto` file, no `protoc`), compares our bytes with the reference's byte for
byte, decodes the reference's bytes with ours, and hands the reference shapes it would never emit
itself. `--capture` writes what it observed into two committed fixtures — `src/testdata/golden_bytes.zig`
(the reference's encoder output for the canonical cases) and `src/testdata/interop_vectors.zig` (the
reference's parser verdict on the non-canonical byte strings) — and `golden_test.zig` +
`interop_replay_test.zig` replay both. `zig build check-interop` compiles the program without
running it, so it cannot rot unnoticed.

`tools/gen_core_vectors.py` freezes the reference's bytes and parse verdicts for
`oneof`, `map` and the well-known types into `src/testdata/core_vectors.zig` (replayed by
`core_test.zig`). `fuzz_test.zig` is a deterministic fuzz driver (`PROTOBUF_FUZZ=<runs>[,<seed>]`,
testkit) over random maps/oneofs/`Struct` documents damaged at tags, lengths and duplicated
fields: no crash, hang or leak, intact input round-trips byte for byte, every accepted input is a
fixed point after one re-encode, no decoded map keeps a duplicate key. 300 seeds run in every
test run.

## Not provided

Groups (wire types 3/4, removed in proto3), proto2 extensions and `required`, descriptors/reflection,
streaming decode, and `.proto`-to-Zig code generation (a separate project, by decision) are refused. See
SPEC.md *What is deliberately not done* and *Backlog / deferred* for why each, and for the threat model.
