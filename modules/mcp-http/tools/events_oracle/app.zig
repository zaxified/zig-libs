// SPDX-License-Identifier: MIT

//! What `drive.mjs` subscribes to: a checked type with a durable history, an
//! emit-fed type filtered by a mirrored argument, and the tools that make
//! things happen. `tools/interop.zig --events` serves it.

const std = @import("std");
const mcp = @import("mcp");
const events = mcp.events;

pub const App = struct {
    server: *mcp.Server,
    events: *events.Events,
    sink: mcp.PushSink,
    /// `counter.changed`: its history is 1..counter, its cursor the number.
    counter: u32 = 0,
    streams_opened: u32 = 0,
    dropped: bool = false,

    pub fn register(app: *App) !void {
        try app.events.addType(.{
            .name = "counter.changed",
            .description = "Fires each time the counter changes",
            .payload_schema = "{\"type\":\"object\",\"properties\":{\"value\":{\"type\":\"integer\"}},\"required\":[\"value\"]}",
            .check = counterCheck,
            .ctx = app,
        });
        try app.events.addType(.{
            .name = "ticket.updated",
            .title = "Ticket updated",
            .description = "Fires when a ticket in a queue changes",
            .input_schema = "{\"type\":\"object\",\"properties\":{\"queue\":{\"type\":\"string\",\"x-mcp-header\":\"Queue\"}}}",
            .select = ticketSelect,
            .authorize = ticketAuthorize,
            .on_subscribe = ticketSubscribe,
            .ctx = app,
        });
        const any = "{\"type\":\"object\"}";
        for ([_]mcp.Tool{
            .{ .name = "increment", .description = "d", .input_schema = any, .handler = increment, .ctx = app },
            .{ .name = "ticket", .description = "d", .input_schema = any, .handler = ticket, .ctx = app },
            .{ .name = "revoke", .description = "d", .input_schema = any, .handler = revoke, .ctx = app },
            .{ .name = "drop", .description = "d", .input_schema = any, .handler = drop, .ctx = app },
            .{ .name = "stats", .description = "d", .input_schema = any, .handler = stats, .ctx = app },
        }) |t| try app.server.addTool(t);
    }

    fn of(ctx: ?*anyopaque) *App {
        return @ptrCast(@alignCast(ctx.?));
    }

    fn counterCheck(ctx: ?*anyopaque, c: *events.Check) bool {
        const app = of(ctx);
        var at = app.counter;
        if (c.cursor) |text| {
            at = std.fmt.parseInt(u32, text, 10) catch {
                c.truncated = true;
                c.next = c.arena.print("{d}", .{app.counter}) catch return false;
                return true;
            };
            while (at < app.counter and c.events.items.len < c.max_events) {
                at += 1;
                c.add(.{
                    .id = c.arena.print("counter-{d}", .{at}) catch return false,
                    .data = c.arena.print("{{\"value\":{d}}}", .{at}) catch return false,
                }) catch return false;
            }
        }
        c.has_more = at < app.counter;
        c.next = c.arena.print("{d}", .{at}) catch return false;
        return true;
    }

    fn ticketSelect(_: ?*anyopaque, _: std.mem.Allocator, sub: *const events.Subscriber, ev: *events.Event) bool {
        const queue = sub.arguments.object.get("queue") orelse return true;
        return std.mem.eql(u8, queue.string, ev.key);
    }

    fn ticketAuthorize(_: ?*anyopaque, sub: *const events.Subscriber) ?mcp.ProtocolError {
        const queue = sub.arguments.object.get("queue") orelse return null;
        return if (std.mem.eql(u8, queue.string, "secret")) events.forbidden("not your queue") else null;
    }

    fn ticketSubscribe(ctx: ?*anyopaque, sub: *const events.Subscriber) ?mcp.ProtocolError {
        if (sub.mode == .push) of(ctx).streams_opened += 1;
        return null;
    }

    fn increment(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        of(ctx).counter += 1;
        call.write("ok");
        return false;
    }

    /// `{queue, id}`. A tool handler runs under the server's lock already.
    fn ticket(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        const app = of(ctx);
        const queue = call.arg([]const u8, "queue");
        const id = call.arg([]const u8, "id");
        if (queue != .value or id != .value) return call.fail("queue and id");
        const data = std.json.Stringify.valueAlloc(call.arena, .{ .ticketId = id.value, .queue = queue.value }, .{}) catch return call.fail("memory");
        const n = app.events.emit(app.sink, "ticket.updated", .{ .data = data, .key = queue.value }) catch |e| return call.fail(@errorName(e));
        call.print("{d}", .{n});
        return false;
    }

    fn revoke(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        const app = of(ctx);
        const n = app.events.terminate(app.sink, "ticket.updated", events.forbidden("access revoked"), null) catch return call.fail("memory");
        call.print("{d}", .{n});
        return false;
    }

    fn drop(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        const app = of(ctx);
        app.dropped = app.events.removeType(app.sink, "ticket.updated", .removed);
        call.print("{d}", .{app.server.notifyEventsListChanged(app.sink)});
        return false;
    }

    fn stats(ctx: ?*anyopaque, call: *mcp.ToolCall) bool {
        const app = of(ctx);
        call.print("{{\"opened\":{d},\"open\":{d}}}", .{ app.streams_opened, app.events.subscriptionCount() });
        return false;
    }
};
