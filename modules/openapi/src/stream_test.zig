// SPDX-License-Identifier: MIT

//! Tests for `RouteExtra.response_streams` (3.2's `itemSchema`). The two
//! documents under `testdata/` are written by hand, and
//! `tools/oas_schema_check.py` holds them to the OpenAPI Initiative's own JSON
//! Schemas of 3.1 and 3.2.

const std = @import("std");
const router = @import("router");
const oa = @import("root.zig");

const testing = std.testing;

const events_doc: router.RouteDoc = .{ .responses = &.{
    .{ .status = 200, .description = "Live events" },
    .{ .status = 503, .description = "Busy" },
} };
const log_doc: router.RouteDoc = .{ .responses = &.{.{
    .status = 200,
    .description = "The log",
    .schema = "{\"type\":\"array\",\"items\":{\"$ref\":\"#/components/schemas/Entry\"}}",
}} };
const routes = [_]router.Route{
    .{ .method = .get, .pattern = "/events", .doc = &events_doc },
    .{ .method = .get, .pattern = "/log", .doc = &log_doc },
    .{ .method = .get, .pattern = "/any" },
};

const extras = [_]oa.RouteExtra{
    .{ .method = .get, .pattern = "/events", .response_streams = &.{.{ .content = .{ .event_stream = &.{
        .{},
        .{
            .name = "tick",
            .description = "Once a second",
            .data_schema = "{ \"type\": \"object\", \"properties\": { \"n\": { \"type\": \"integer\" } }, \"required\": [\"n\"] }",
        },
        .{ .name = "entry", .data_schema = oa.schemaRef("Entry") },
    } } }} },
    .{ .method = .get, .pattern = "/log", .response_streams = &.{
        .{ .content = .{ .ndjson = oa.schemaRef("Entry") } },
        .{ .content = .{ .jsonl = oa.schemaRef("Entry") } },
        .{ .content = .{ .json_seq = "{\"type\":\"integer\"}" } },
    } },
    .{ .method = .get, .pattern = "/any", .response_streams = &.{.{ .content = .{ .event_stream = &.{} } }} },
};

fn info(version: oa.OpenApiVersion) oa.Info {
    return .{
        .title = "T",
        .version = "1",
        .openapi_version = version,
        .schemas = &.{.{ .name = "Entry", .schema = "{\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}}}" }},
        .route_extras = &extras,
    };
}

test "response_streams: a 3.2 document describes the items of every kind of stream" {
    const json = try oa.Generator.buildRoutes(testing.allocator, &routes, info(.@"3.2"));
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(std.mem.trimEnd(u8, @embedFile("testdata/oas32_streams.json"), "\n"), json);
}

test "response_streams: a 3.1 document names the media type and has no itemSchema" {
    const json = try oa.Generator.buildRoutes(testing.allocator, &routes, info(.@"3.1"));
    defer testing.allocator.free(json);
    try testing.expectEqualStrings(std.mem.trimEnd(u8, @embedFile("testdata/oas31_streams.json"), "\n"), json);
}

fn buildOne(version: oa.OpenApiVersion, doc: ?*const router.RouteDoc, extra: oa.RouteExtra) oa.BuildError![]u8 {
    return oa.Generator.buildRoutes(
        testing.allocator,
        &.{.{ .method = .get, .pattern = "/s", .doc = doc }},
        .{ .title = "T", .version = "1", .openapi_version = version, .route_extras = &.{extra} },
    );
}

test "response_streams: each refusal is its own error, the same in 3.1 and 3.2" {
    const S = oa.ResponseStream;
    const json_doc: router.RouteDoc = .{ .responses = &.{.{ .status = 200, .description = "d", .schema = "{}", .media_type = "Application/JSONL" }} };
    const params_doc: router.RouteDoc = .{ .responses = &.{.{ .status = 200, .description = "d", .schema = "{}", .media_type = "text/event-stream ; charset=utf-8" }} };
    const bare_doc: router.RouteDoc = .{ .responses = &.{.{ .status = 201, .description = "d" }} };
    const Case = struct {
        want: oa.BuildError,
        doc: ?*const router.RouteDoc = null,
        streams: []const S,
    };
    const cases = [_]Case{
        .{ .want = error.InvalidStreamEvent, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .name = "" }} } }} },
        .{ .want = error.InvalidStreamEvent, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .name = "a\nb" }} } }} },
        .{ .want = error.InvalidStreamEvent, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .name = "a\r" }} } }} },
        .{ .want = error.InvalidStreamEvent, .streams = &.{.{ .content = .{ .event_stream = &.{ .{ .name = "a" }, .{}, .{ .name = "a" } } } }} },
        .{ .want = error.InvalidResponseSchema, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .data_schema = "5" }} } }} },
        .{ .want = error.InvalidResponseSchema, .streams = &.{.{ .content = .{ .ndjson = "{" } }} },
        .{ .want = error.InvalidResponseSchema, .streams = &.{.{ .content = .{ .jsonl = "[]" } }} },
        .{ .want = error.InvalidResponseSchema, .streams = &.{.{ .content = .{ .json_seq = "null" } }} },
        // One media type twice for a status: two streams, or a stream and the
        // response's own schema (media types compare without case).
        .{ .want = error.DuplicateResponseContent, .streams = &.{ .{ .content = .{ .jsonl = "{}" } }, .{ .content = .{ .ndjson = "{}" } }, .{ .content = .{ .jsonl = "true" } } } },
        .{ .want = error.DuplicateResponseContent, .doc = &json_doc, .streams = &.{.{ .content = .{ .jsonl = "{}" } }} },
        .{ .want = error.DuplicateResponseContent, .doc = &params_doc, .streams = &.{.{ .content = .{ .event_stream = &.{} } }} },
        // A status the route does not document, with and without responses.
        .{ .want = error.UnknownRouteExtra, .doc = &bare_doc, .streams = &.{.{ .content = .{ .jsonl = "{}" } }} },
        .{ .want = error.UnknownRouteExtra, .streams = &.{.{ .status = 201, .content = .{ .jsonl = "{}" } }} },
        .{ .want = error.InvalidUtf8, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .name = "\xff" }} } }} },
        .{ .want = error.InvalidUtf8, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .description = "\xff" }} } }} },
        .{ .want = error.InvalidUtf8, .streams = &.{.{ .content = .{ .event_stream = &.{.{ .data_schema = "{\"a\":\"\xff\"}" }} } }} },
        .{ .want = error.InvalidUtf8, .streams = &.{.{ .content = .{ .ndjson = "{\"a\":\"\xff\"}" } }} },
    };
    var wrong: usize = 0;
    for (cases, 0..) |c, i| for ([_]oa.OpenApiVersion{ .@"3.1", .@"3.2" }) |version| {
        if (buildOne(version, c.doc, .{ .method = .get, .pattern = "/s", .response_streams = c.streams })) |json| {
            testing.allocator.free(json);
            std.debug.print("case {d}, {t}: accepted, expected {t}\n", .{ i, version, c.want });
        } else |err| {
            if (err == c.want) continue;
            std.debug.print("case {d}, {t}: {t}, expected {t}\n", .{ i, version, err, c.want });
        }
        wrong += 1;
    };
    try testing.expectEqual(@as(usize, 0), wrong);
}

fn returnedExtras() []const oa.RouteExtra {
    return &.{.{ .method = .get, .pattern = "/s", .response_streams = &.{.{ .content = .{ .ndjson = oa.schemaRef("Entry") } }} }};
}

test "schemaRef: known at compile time, so a table that holds it is a constant wherever it is written" {
    const ref = oa.schemaRef("Entry");
    comptime std.debug.assert(ref.len != 0);
    const given = returnedExtras();
    const again = returnedExtras();
    try testing.expectEqual(given.ptr, again.ptr);
    try testing.expectEqualStrings(ref, given[0].response_streams[0].content.ndjson);
}

test "response_streams: one kind for two statuses, beside a response whose media type names it without a schema" {
    const doc: router.RouteDoc = .{ .responses = &.{
        .{ .status = 200, .description = "d", .media_type = "application/jsonl" },
        .{ .status = 206, .description = "p" },
    } };
    const json = try buildOne(.@"3.2", &doc, .{ .method = .get, .pattern = "/s", .response_streams = &.{
        .{ .status = 206, .content = .{ .jsonl = "false" } },
        .{ .content = .{ .jsonl = "true" } },
    } });
    defer testing.allocator.free(json);
    try testing.expect(std.mem.endsWith(u8, json,
        \\"responses":{"200":{"description":"d","content":{"application/jsonl":{"itemSchema":true}}},"206":{"description":"p","content":{"application/jsonl":{"itemSchema":false}}}}}}}}
    ));
}

test "response_streams: a $ref inside an item is resolved against the document" {
    try testing.expectError(error.DanglingRef, buildOne(.@"3.2", null, .{
        .method = .get,
        .pattern = "/s",
        .response_streams = &.{.{ .content = .{ .event_stream = &.{.{ .data_schema = oa.schemaRef("Nope") }} } }},
    }));
}
