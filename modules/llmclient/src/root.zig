// SPDX-License-Identifier: MIT

//! llmclient — an Anthropic Messages API client over the sibling `http`
//! module: request/response types (`MessageRequest`, `Message`,
//! `StreamEvent`), a buffered `Client.create`, a Server-Sent-Events
//! `Client.stream`, and the `sse_parse` line-accumulator that makes the
//! streaming half possible (there is no client-side SSE consumer
//! anywhere else in this repo — `http.sse` only writes the server side).
//!
//! ```zig
//! const llmclient = @import("llmclient");
//!
//! var transport = http.Client.init(io, gpa, .{});
//! var client = llmclient.Client.init(&transport, api_key);
//!
//! var parsed = try client.create(gpa, .{
//!     .max_tokens = 1024,
//!     .messages = &.{llmclient.MessageParam.user(&.{llmclient.textBlock("Hello, Claude")})},
//! });
//! defer parsed.deinit();
//! // parsed.value: llmclient.Message
//!
//! // Streaming:
//! var it = try client.stream(gpa, .{ .max_tokens = 1024, .messages = &.{...} });
//! defer it.deinit();
//! while (try it.next()) |event| {
//!     switch (event) {
//!         .content_block_delta => |d| switch (d.delta) {
//!             .text_delta => |t| std.debug.print("{s}", .{t.text}),
//!             else => {},
//!         },
//!         else => {},
//!     }
//! }
//! ```
//!
//! **Anthropic only.** The Messages API, the Message Batches API
//! (`Client.createBatch`, `batchResults`, ...) and the Files API
//! (`Client.uploadFile`, ...) are in; see SPEC.md *What is deliberately not
//! done* (OpenAI-compatible variant, retries/backoff, prompt-caching tooling).
//! Image/document content blocks, the `system` block-array form,
//! `anthropic-beta` headers (`Client.betas`) and `Client.countTokens` are
//! in.

const std = @import("std");

pub const meta = .{
    // The module catalog's one-line entry. This IS the source of truth:
    // README.md's table is rendered from it by `zig build gen-catalog`.
    .doc = "Anthropic Messages API client (buffered + streaming SSE) over `http` — no third-party SDK",
    // The catalog's Platform cell. Prose, because it carries nuance the
    // `platform` enum below cannot -- "any (packer: linux)", "amd64 asm +
    // portable fallback". Rendered by `gen-catalog` alongside `doc`.
    .platform_note = "any",
    .targets = .{.linux64},
    .platform = .any,
    .role = .client,
    .concurrency = .single_owner,
    .model_after = "Anthropic Messages API (greenfield; WHATWG SSE grammar for the streaming half)",
    .deps = .{ "jsontext", "http", "deadline" }, // deadline: read_timeout_ms on the body and stream reads
};

const types = @import("types.zig");
const response = @import("response.zig");

/// The Anthropic Messages API client (`create` / `stream`).
pub const Client = @import("Client.zig");

/// The reusable client-side SSE line-accumulator `Client.stream` is built
/// on — exposed for reuse (see the README DEFER note about eventually
/// upstreaming this as `http.sse.ClientReader`).
pub const sse_parse = @import("sse_parse.zig");

// ── request-side vocabulary (types.zig) ─────────────────────────────────────

pub const Role = types.Role;
pub const CacheControl = types.CacheControl;
pub const ContentBlockParam = types.ContentBlockParam;
pub const MessageParam = types.MessageParam;
pub const Tool = types.Tool;
pub const ToolChoice = types.ToolChoice;
pub const ThinkingConfig = types.ThinkingConfig;
pub const MessageRequest = types.MessageRequest;
pub const CountTokensRequest = types.CountTokensRequest;
pub const ImageMediaType = types.ImageMediaType;
pub const ImageSource = types.ImageSource;
pub const DocumentSource = types.DocumentSource;
pub const CitationsConfig = types.CitationsConfig;
pub const SystemBlock = types.SystemBlock;
pub const stringifyRequestAlloc = types.stringifyAlloc;
pub const stringifyCountTokensAlloc = types.stringifyCountTokensAlloc;
pub const StringifyError = types.StringifyError;
pub const max_json_depth = types.max_json_depth;
pub const max_block_depth = types.max_block_depth;

pub const imageBlock = types.imageBlock;
pub const imageUrlBlock = types.imageUrlBlock;
pub const pdfBlock = types.pdfBlock;
pub const pdfUrlBlock = types.pdfUrlBlock;
pub const textDocumentBlock = types.textDocumentBlock;
pub const systemBlock = types.systemBlock;
pub const systemBlockCached = types.systemBlockCached;
pub const textBlock = types.textBlock;
pub const textBlockCached = types.textBlockCached;
pub const thinkingBlock = types.thinkingBlock;
pub const toolUseBlock = types.toolUseBlock;
pub const toolResultBlock = types.toolResultBlock;
pub const toolErrorBlock = types.toolErrorBlock;

// ── response-side vocabulary (response.zig) ─────────────────────────────────

pub const Usage = response.Usage;
pub const StopReason = response.StopReason;
pub const StopDetails = response.StopDetails;
pub const ContentBlock = response.ContentBlock;
pub const ContentBlockStart = response.ContentBlockStart;
pub const Delta = response.Delta;
pub const MessageDelta = response.MessageDelta;
pub const ErrorDetail = response.ErrorDetail;
pub const Message = response.Message;
pub const StreamEvent = response.StreamEvent;
pub const parseMessage = response.parseMessage;
pub const parseStreamEvent = response.parseStreamEvent;
pub const TokenCount = response.TokenCount;
pub const parseTokenCount = response.parseTokenCount;

// ── batches and files (batch.zig, files.zig) ────────────────────────────────

pub const batch = @import("batch.zig");
pub const files = @import("files.zig");
pub const BatchRequest = types.BatchRequest;
pub const stringifyBatchAlloc = types.stringifyBatchAlloc;
pub const imageFileBlock = types.imageFileBlock;
pub const documentFileBlock = types.documentFileBlock;
pub const toolResultBlocks = types.toolResultBlocks;

// ── tests (dark aggregator: force test discovery across all files) ─────────

test {
    _ = types;
    _ = response;
    _ = batch;
    _ = files;
    _ = sse_parse;
    _ = Client;
}
