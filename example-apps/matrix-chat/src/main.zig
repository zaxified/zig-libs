//! matrix-chat: a Matrix client for the terminal, with end-to-end encryption.
//!
//! One task owns everything (`run`). Two others only bring it events: one reads
//! the keyboard, one waits at the server for the next `/sync`.

const std = @import("std");
const http = @import("http");
const matrix_client = @import("matrix-client");
const matrix_crypto = @import("matrix-crypto");
const matrix_json = @import("matrix-json");
const tz = @import("tz");
const wipealloc = @import("wipealloc");
const App = @import("app.zig").App;
const term = @import("term.zig");
const Store = @import("store.zig").Store;
const Stored = @import("store.zig").Session;

const Allocator = std.mem.Allocator;
const Clean = term.Clean;

pub const std_options: std.Options = .{ .log_level = .err };
pub const panic = std.debug.FullPanic(onPanic);

fn onPanic(message: []const u8, address: ?usize) noreturn {
    term.restore();
    std.debug.defaultPanic(message, address);
}

const usage =
    \\usage: matrix-chat [--dir DIR] [--server URL] [--user @name:server] [--name DEVICE] [--password] [--strict]
    \\
    \\  --dir DIR       where the keys and the session are kept, one directory for
    \\                  one account (default: ~/.local/share/matrix-chat)
    \\  --server URL    the homeserver, when its name does not lead there
    \\  --user ID       who logs in; otherwise the program asks
    \\  --name DEVICE   what your other devices call this one
    \\  --password      log in with the password also where the server offers a
    \\                  login in the browser
    \\  --strict        send only to devices that their owner has signed
    \\
;

const Options = struct {
    dir: ?[]const u8 = null,
    server: ?[]const u8 = null,
    user: ?[]const u8 = null,
    name: []const u8 = "matrix-chat",
    password: bool = false,
    strict: bool = false,
};

/// Members are loaded when a message is written to the room; presence and
/// typing are not shown.
const filter =
    \\{"presence":{"not_types":["*"]},"room":{"ephemeral":{"not_types":["*"]},"state":{"lazy_load_members":true},"timeline":{"limit":50}}}
;

// ── events ──────────────────────────────────────────────────────────────────

const Happening = union(enum) {
    /// What was typed, owned.
    keys: []u8,
    /// Nothing more will be typed.
    end_of_input,
    sync: *Answer,
};

const Answer = struct {
    arena: std.heap.ArenaAllocator,
    refusal: matrix_client.Refusal = .{ .status = 0 },
    result: matrix_client.client.Error!matrix_client.sync.Response,
};

/// What the syncing task does next.
const Ask = struct {
    /// Owned.
    since: ?[]const u8,
    /// Wait before it, after a failure.
    pause_s: u16 = 0,
    /// How long the server may wait.
    timeout_ms: u32 = 30_000,
};

const Happenings = std.Io.Queue(Happening);
const Asks = std.Io.Queue(Ask);

/// Since when the owner is at work on one thing, by `awake`; 0: it waits for events.
var busy_since: std.atomic.Value(i64) = .init(0);

fn awake(io: std.Io) i64 {
    return std.Io.Clock.awake.now(io).toMilliseconds();
}

fn readKeys(gpa: Allocator, io: std.Io, queue: *Happenings, tty: bool) void {
    var buf: [4096]u8 = undefined;
    var r = std.Io.File.stdin().readerStreaming(io, &buf);
    while (true) {
        const bytes = r.interface.peekGreedy(1) catch break;
        // Ctrl-C while the program waits for a server that says nothing. The
        // store is in order at every moment, so this may come at any.
        const since = busy_since.load(.acquire);
        if (tty and since != 0 and std.mem.findScalar(u8, bytes, 0x03) != null and awake(io) - since > 2000) {
            term.restore();
            std.debug.print("\r\n", .{});
            std.process.exit(130);
        }
        const copy = gpa.dupe(u8, bytes) catch break;
        std.crypto.secureZero(u8, bytes); // it may be a password
        r.interface.tossBuffered();
        queue.putOne(io, .{ .keys = copy }) catch return;
    }
    queue.putOne(io, .end_of_input) catch {};
}

fn syncForever(gpa: Allocator, io: std.Io, client: *matrix_client.Client, asks: *Asks, queue: *Happenings) void {
    while (true) {
        const ask = asks.getOne(io) catch return;
        defer if (ask.since) |s| gpa.free(s);
        if (ask.pause_s != 0) std.Io.sleep(io, .fromSeconds(ask.pause_s), .awake) catch return;
        const answer = gpa.create(Answer) catch @panic("out of memory");
        answer.* = .{ .arena = .init(gpa), .result = undefined };
        answer.result = client.syncOnce(answer.arena.allocator(), .{
            .since = ask.since,
            .timeout_ms = ask.timeout_ms,
            .filter = filter,
        }, &answer.refusal);
        queue.putOne(io, .{ .sync = answer }) catch return;
    }
}

// ── start ───────────────────────────────────────────────────────────────────

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    const arena = init.arena.allocator();
    const options = parseArgs(try init.minimal.args.toSlice(arena)) catch {
        std.debug.print("{s}", .{usage});
        std.process.exit(2);
    } orelse {
        try std.Io.File.stdout().writeStreamingAll(io, usage);
        return;
    };
    // The store holds keys as they are: whatever it creates, also in a directory
    // that was there before, is for this user only.
    _ = std.os.linux.syscall1(.umask, 0o077);
    // Passwords, tokens and keys pass through nearly all of it.
    var wiping: wipealloc.WipingAllocator = .init(init.gpa);
    var out_buf: [4096]u8 = undefined;
    var out = std.Io.File.stdout().writerStreaming(io, &out_buf);
    var screen: term.Screen = .{
        .gpa = wiping.allocator(),
        .out = &out.interface,
        .tty = (std.Io.File.stdin().isTty(io) catch false) and (std.Io.File.stdout().isTty(io) catch false),
    };
    if (screen.tty) try term.take();
    const status: u8 = if (run(wiping.allocator(), io, init.environ_map, options, &screen)) |_| 0 else |err| blk: {
        if (err != error.Said) screen.print("* Cannot go on: {t}", .{err}) catch {};
        break :blk 1;
    };
    if (screen.tty) out.interface.writeAll("\r\x1b[K") catch {};
    out.interface.flush() catch {};
    term.restore();
    // The two other tasks are waiting, for a key and for the server.
    std.process.exit(status);
}

fn parseArgs(args: []const [:0]const u8) !?Options {
    var o: Options = .{};
    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const name = args[i];
        if (std.mem.eql(u8, name, "--help") or std.mem.eql(u8, name, "-h")) return null;
        if (std.mem.eql(u8, name, "--strict")) {
            o.strict = true;
            continue;
        }
        if (std.mem.eql(u8, name, "--password")) {
            o.password = true;
            continue;
        }
        i += 1;
        if (i == args.len or args[i].len == 0) return error.Usage;
        inline for (.{ "dir", "server", "user", "name" }) |field| {
            if (std.mem.eql(u8, name, "--" ++ field)) {
                @field(o, field) = args[i];
                break;
            }
        } else return error.Usage;
    }
    return o;
}

const Env = std.process.Environ.Map;

fn directory(a: Allocator, env: *const Env, o: Options) ![]const u8 {
    if (o.dir) |d| return d;
    // The specification says to ignore a relative path here.
    if (env.get("XDG_DATA_HOME")) |d| if (std.mem.startsWith(u8, d, "/")) return a.print("{s}/matrix-chat", .{d});
    return a.print("{s}/.local/share/matrix-chat", .{env.get("HOME") orelse return error.NoHomeDirectory});
}

fn localZone(a: Allocator, io: std.Io, env: *const Env) ?*const tz.Zone {
    if (env.get("TZ")) |name| return tz.find(std.mem.trimStart(u8, name, ":"));
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const n = std.Io.Dir.cwd().readLink(io, "/etc/localtime", &buf) catch return null;
    _, const name = std.mem.cut(u8, buf[0..n], "/zoneinfo/") orelse return null;
    return tz.find(a.dupe(u8, name) catch return null);
}

/// Questions before there is an account to work with.
const Prompter = struct {
    screen: *term.Screen,
    queue: *Happenings,
    io: std.Io,

    fn ask(p: Prompter, a: Allocator, question: []const u8, hidden: bool) ![]u8 {
        p.screen.prompt = question;
        p.screen.hidden = hidden;
        defer {
            p.screen.prompt = "> ";
            p.screen.hidden = false;
            if (hidden) p.screen.wipeDone();
        }
        while (true) {
            if (try p.screen.next()) |input| switch (input) {
                .quit => return error.Said,
                .line => |l| {
                    const answer = try a.dupe(u8, if (hidden) l else std.mem.trim(u8, l, " "));
                    if (answer.len == 0) continue;
                    if (p.screen.tty) {
                        if (!hidden) try p.screen.out.print("\r{s}{f}", .{ question, Clean{ .text = answer } });
                        try p.screen.out.writeByte('\n');
                    }
                    return answer;
                },
            };
            try p.screen.draw();
            switch (try p.queue.getOne(p.io)) {
                .keys => |bytes| {
                    defer p.screen.gpa.free(bytes);
                    try p.screen.feed(bytes);
                },
                .end_of_input => return error.Said,
                .sync => unreachable, // not started yet
            }
        }
    }
};

/// Where the client puts new tokens. It calls from the task that needed them.
const TokenSaver = struct {
    store: *Store,
    server: []const u8,
    /// The old tokens are used up, so without the new ones the next start would
    /// find a session that is gone.
    failed: std.atomic.Value(bool) = .init(false),

    fn save(ctx: ?*anyopaque, s: matrix_client.Session) void {
        const t: *TokenSaver = @ptrCast(@alignCast(ctx));
        t.write(s) catch t.failed.store(true, .release);
    }

    fn write(t: *TokenSaver, s: matrix_client.Session) !void {
        try t.store.saveSession(.{
            .server = t.server,
            .user = s.user_id,
            .device = s.device_id,
            .access_token = s.access_token,
            .refresh_token = s.refresh_token,
            .client_id = s.client_id,
        });
    }
};

/// What the two other tasks use. They are at work to the last moment, so all of
/// it lives as long as the process: `run` may return, and nothing here is freed.
const shared = struct {
    var arena: std.heap.ArenaAllocator = undefined;
    var happening_buf: [16]Happening = undefined;
    var happenings: Happenings = undefined;
    var ask_buf: [1]Ask = undefined;
    var asks: Asks = undefined;
    var store: Store = undefined;
    var saver: TokenSaver = undefined;
    var client: matrix_client.Client = undefined;
};

fn run(gpa: Allocator, io: std.Io, env: *const Env, o: Options, screen: *term.Screen) !void {
    shared.arena = .init(gpa);
    const arena = shared.arena.allocator();
    const store = &shared.store;
    const client = &shared.client;

    const dir = try directory(arena, env, o);
    store.open(gpa, io, dir) catch |err| {
        if (err == error.Locked)
            try screen.print("* Another matrix-chat is running on {f}", .{Clean{ .text = dir }})
        else
            try screen.print("* {f}: {t}", .{ Clean{ .text = dir }, err });
        return error.Said;
    };

    shared.happenings = .init(&shared.happening_buf);
    _ = try io.concurrent(readKeys, .{ gpa, io, &shared.happenings, screen.tty });

    const prompter: Prompter = .{ .screen = screen, .queue = &shared.happenings, .io = io };
    const stored = try store.loadSession(arena);
    if (stored) |s| if (o.user) |u| if (!std.mem.eql(u8, u, s.user)) {
        try screen.print("* {f} belongs to {f}. Use another --dir for another account.", .{ Clean{ .text = dir }, Clean{ .text = s.user } });
        return error.Said;
    };
    const user = if (stored) |s| s.user else o.user orelse try prompter.ask(arena, "Matrix ID (@name:server): ", false);
    const id = matrix_json.UserId.parse(user) catch {
        try screen.print("* That is not a Matrix ID; one looks like @name:example.org", .{});
        return error.Said;
    };
    const saver = &shared.saver;
    saver.* = .{
        .store = store,
        .server = o.server orelse if (stored) |s| s.server else blk: {
            var finder: http.Client = .init(io, gpa, .{});
            defer finder.deinit();
            break :blk matrix_client.discover(&finder, arena, id.server) catch |err| {
                if (err == error.Canceled or err == error.OutOfMemory) return err;
                try screen.print("* The server of {f} cannot be found ({t}). Give its address with --server https://...", .{ Clean{ .text = user }, err });
                return error.Said;
            };
        },
    };
    client.* = matrix_client.Client.init(io, gpa, saver.server, .{
        .allow_plain_http = onThisMachine(saver.server),
        .on_tokens = .{ .ctx = saver, .store = TokenSaver.save },
    }) catch |err| {
        try screen.print("* {f}: {s}", .{ Clean{ .text = saver.server }, switch (err) {
            error.InsecureBaseUrl => "a server elsewhere has to be https://",
            else => "not the address of a server",
        } });
        return error.Said;
    };

    var password: ?[]u8 = null;
    if (stored != null and stored.?.access_token.len != 0) {
        const s = stored.?;
        try client.restore(.{ .user_id = s.user, .device_id = s.device, .access_token = s.access_token, .refresh_token = s.refresh_token, .client_id = s.client_id });
    } else password = try login(gpa, arena, client, store, saver, prompter, user, stored, o);

    const session = (try client.session()).?;
    var machine: matrix_crypto.Machine = undefined;
    try machine.open(gpa, io, std.Io.Clock.real.now(io).toMilliseconds(), store.crypto(), .{ .user = session.user_id, .device = session.device_id });

    var app: App = .{
        .gpa = gpa,
        .io = io,
        .screen = screen,
        .store = store,
        .client = client,
        .machine = &machine,
        .rooms = if (try store.loadRooms(arena)) |bytes|
            try .restore(gpa, session.user_id, bytes)
        else
            try .init(gpa, session.user_id),
        .user = session.user_id,
        .device = session.device_id,
        .strict = o.strict,
        .zone = localZone(arena, io, env),
        .password = password,
    };
    try screen.print("* {f}, device {f}. /help shows the commands.", .{ Clean{ .text = app.user }, Clean{ .text = app.device } });
    loop(&app, &shared.happenings, saver) catch |err| {
        switch (err) {
            error.LoggedOut => {
                // Keys of a device that is gone must not be used again.
                machine.deinit();
                try store.clear();
                try screen.print("* The server has ended this session. Its keys are deleted here; start again to log in as a new device.", .{});
            },
            error.SoftLogout => {
                try store.saveSession(.{ .server = saver.server, .user = app.user, .device = app.device, .access_token = "", .client_id = session.client_id });
                try screen.print("* The server wants you to log in again. Start again to do it; nothing is lost.", .{});
            },
            else => return err,
        }
        return error.Said;
    };
}

fn onThisMachine(base: []const u8) bool {
    const url = http.Url.parse(base) catch return false;
    for ([_][]const u8{ "localhost", "127.0.0.1", "::1", "[::1]" }) |h| if (std.mem.eql(u8, url.host, h)) return true;
    return false;
}

/// In the browser where the server does that, otherwise with the password. Returns
/// the password, which is asked for once more when the keys of a new account are published.
fn login(
    gpa: Allocator,
    arena: Allocator,
    client: *matrix_client.Client,
    store: *Store,
    saver: *TokenSaver,
    prompter: Prompter,
    user: []const u8,
    stored: ?Stored,
    o: Options,
) !?[]u8 { // owned by `gpa`
    const screen = prompter.screen;
    const device = if (stored) |s| s.device else null;
    var refusal: matrix_client.Refusal = .{ .status = 0 };
    var password: ?[]u8 = null;
    errdefer if (password) |p| gpa.free(p);
    {
        // Whoever gets the password should at least speak Matrix.
        var request = try matrix_client.api.versions(gpa);
        defer request.deinit(gpa);
        _ = client.call(arena, &request, &refusal) catch |err| {
            try screen.print("* {f} does not answer as a Matrix server ({t})", .{ Clean{ .text = client.base_url }, err });
            return error.Said;
        };
    }
    const metadata = if (o.password) null else client.oauthMetadata(arena, &refusal) catch |err| {
        try screen.print("* {f} says in a wrong way how to log in ({t}). Try --password.", .{ Clean{ .text = client.base_url }, err });
        return error.Said;
    };
    if (metadata != null and metadata.?.device_authorization_endpoint != null) {
        try loginInBrowser(arena, client, &metadata.?, store, screen, user, stored, o.name);
    } else for (0..3) |_| {
        password = try prompter.ask(gpa, "Password: ", true);
        client.login(arena, .{
            .user = user,
            .secret = .{ .password = password.? },
            .device_id = device,
            .device_name = o.name,
        }, &refusal) catch |err| {
            if (err != error.Refused) {
                try screen.print("* The login failed: {t}", .{err});
                return error.Said;
            }
            try screen.print("* {f} ({f})", .{ Clean{ .text = refusal.message }, Clean{ .text = refusal.errcode } });
            if (refusal.is("M_FORBIDDEN")) {
                gpa.free(password.?);
                password = null;
                continue;
            }
            return error.Said;
        };
        break;
    } else return error.Said;
    const s = (try client.session()).?;
    defer client.freeSession(s);
    if (device) |d| if (!std.mem.eql(u8, d, s.device_id)) {
        // The server did not give the old device back: its keys are of no use.
        try store.clear();
    };
    // The hook did it already, unless it failed or `clear` took it away.
    try saver.write(s);
    return password;
}

/// The user opens an address in any browser, also on another machine, and says yes
/// there (the device authorization grant). This program never sees the password.
fn loginInBrowser(
    arena: Allocator,
    client: *matrix_client.Client,
    metadata: *const matrix_client.oauth.Metadata,
    store: *Store,
    screen: *term.Screen,
    user: []const u8,
    stored: ?Stored,
    name: []const u8,
) !void {
    var refusal: matrix_client.Refusal = .{ .status = 0 };
    // It can take as long as the user takes: Ctrl-C has to work (`readKeys`).
    busy_since.store(awake(client.io), .release);
    defer busy_since.store(0, .release);

    // The server may have forgotten who we were before: then we say it again.
    var known = if (stored) |s| s.client_id else null;
    while (true) {
        const id = known orelse client.registerOAuth(arena, metadata, .{
            .client_uri = "https://github.com/zaxified/zig-libs",
            .client_name = "matrix-chat",
            .application_type = .native,
            // Not used here, but some servers register nobody without one.
            .redirect_uris = &.{"http://127.0.0.1/callback"},
            .device_grant = true,
        }, &refusal) catch |err| return notIn(screen, err, &refusal);
        client.loginDevice(arena, metadata, .{
            .client_id = id,
            .device_id = if (stored) |s| s.device else null,
            .prompt = .{ .ctx = screen, .show = showPrompt },
        }, &refusal) catch |err| {
            if (known != null and err == error.Refused and (refusal.is("invalid_client") or refusal.is("unauthorized_client"))) {
                known = null;
                continue;
            }
            return notIn(screen, err, &refusal);
        };
        break;
    }

    const s = (try client.session()).?;
    defer client.freeSession(s);
    if (!std.ascii.eqlIgnoreCase(s.user_id, user)) {
        // The keys kept here belong to the other account, and so may the next start.
        try screen.print("* The browser let in {f}, not {f}. Log out there first, or give that account with --user.", .{ Clean{ .text = s.user_id }, Clean{ .text = user } });
        client.logout(arena, &refusal) catch |err| try screen.print("* The new session could not be ended ({t}): end it in the browser.", .{err});
        if (stored) |old| try store.saveSession(old) else try store.clear();
        return error.Said;
    }
    if (stored != null) return;
    // The name is a nicety: without it the others see the name of the program.
    var request: matrix_client.api.Request = .{
        .method = .put,
        .target = try client.gpa.print("/_matrix/client/v3/devices/{s}", .{s.device_id}),
    };
    defer request.deinit(client.gpa);
    request.body = try std.json.Stringify.valueAlloc(client.gpa, .{ .display_name = name }, .{});
    _ = client.call(arena, &request, &refusal) catch |err| switch (err) {
        error.Canceled, error.OutOfMemory => return err,
        else => {},
    };
}

fn showPrompt(ctx: ?*anyopaque, p: matrix_client.oauth.Prompt) error{Declined}!void {
    const screen: *term.Screen = @ptrCast(@alignCast(ctx.?));
    const uri: Clean = .{ .text = p.verification_uri_complete orelse p.verification_uri };
    const code: Clean = .{ .text = p.user_code };
    (if (p.verification_uri_complete != null)
        screen.print("* To log in, open this address in a browser, here or on another machine. It shows the code {f}; Ctrl-C gives up.\n    {f}", .{ code, uri })
    else
        screen.print("* To log in, open this address in a browser, here or on another machine, and type the code {f}; Ctrl-C gives up.\n    {f}", .{ code, uri })) catch return error.Declined;
}

fn notIn(screen: *term.Screen, err: anyerror, refusal: *const matrix_client.Refusal) !void {
    if (err == error.Canceled or err == error.OutOfMemory) return err;
    if (err != error.Refused)
        try screen.print("* The login failed: {t}", .{err})
    else if (refusal.is("access_denied"))
        try screen.print("* The login was refused in the browser.", .{})
    else if (refusal.is("expired_token"))
        try screen.print("* Nobody answered in the browser in time. Start again to log in.", .{})
    else
        try screen.print("* {f} ({f})", .{ Clean{ .text = refusal.message }, Clean{ .text = refusal.errcode } });
    return error.Said;
}

// ── the loop ────────────────────────────────────────────────────────────────

fn loop(app: *App, happenings: *Happenings, saver: *TokenSaver) !void {
    const asks = &shared.asks;
    asks.* = .init(&shared.ask_buf);
    {
        busy_since.store(awake(app.io), .release);
        var arena: std.heap.ArenaAllocator = .init(app.gpa);
        defer arena.deinit();
        app.start(arena.allocator()) catch |err| try app.complain("start", err);
    }
    _ = try app.io.concurrent(syncForever, .{ app.gpa, app.io, app.client, asks, happenings });
    try askNext(app, asks, .{ .since = null, .timeout_ms = 0 });

    var failures: u8 = 0;
    var end_of_input = false;
    while (!app.quit) {
        if (saver.failed.load(.acquire)) return error.StoreFailed;
        var arena: std.heap.ArenaAllocator = .init(app.gpa);
        defer arena.deinit();
        const a = arena.allocator();
        // A line at a time: what it starts may ask for a password.
        if (try app.screen.next()) |input| {
            busy_since.store(awake(app.io), .release);
            switch (input) {
                .quit => return,
                .line => |text| app.typed(a, text) catch |err| try app.complain("Not done", err),
            }
            app.screen.wipeDone();
            try app.screen.draw();
            continue;
        }
        if (end_of_input) return;
        if (app.screen.line.items.len == 0) try app.askForApproval();
        try app.screen.draw();
        busy_since.store(0, .release);
        const happening = try happenings.getOne(app.io);
        busy_since.store(awake(app.io), .release);
        switch (happening) {
            .keys => |bytes| {
                defer app.gpa.free(bytes);
                try app.screen.feed(bytes);
            },
            .end_of_input => end_of_input = true,
            .sync => |answer| {
                defer {
                    answer.arena.deinit();
                    app.gpa.destroy(answer);
                }
                if (answer.result) |*response| {
                    if (failures > 1) try app.say("Connected again.", .{});
                    failures = 0;
                    // What fails in here fails for one event or one request; the
                    // response is stored, and the next one goes on from it.
                    var pause_s: u16 = 0;
                    app.synced(a, response) catch |err| {
                        try app.complain("news from the server", err);
                        pause_s = 5; // the same may come again
                    };
                    try askNext(app, asks, .{ .since = null, .pause_s = pause_s });
                } else |err| {
                    if (App.fatal(err)) return err;
                    failures +|= 1;
                    // One lost connection is nothing to talk about.
                    if (failures == 2) try app.say("No connection to the server ({t}). Trying again.", .{err});
                    try askNext(app, asks, .{ .since = null, .pause_s = @min(@as(u16, 1) << @min(failures, 6), 60) });
                }
            },
        }
    }
}

fn askNext(app: *App, asks: *Asks, ask: Ask) !void {
    var full = ask;
    // Where the encryption machine stands: what it has not stored has to come again.
    if (app.machine.nextBatch()) |since| full.since = try app.gpa.dupe(u8, since);
    try asks.putOne(app.io, full);
}

test {
    _ = term;
    _ = @import("store.zig");
    _ = @import("app.zig");
}

test "arguments" {
    const o = (try parseArgs(&.{ "matrix-chat", "--dir", "d", "--strict", "--password", "--user", "@a:b" })).?;
    try std.testing.expectEqualStrings("d", o.dir.?);
    try std.testing.expectEqualStrings("@a:b", o.user.?);
    try std.testing.expect(o.strict and o.password);
    try std.testing.expectEqual(null, try parseArgs(&.{ "matrix-chat", "--help" }));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "matrix-chat", "--dir" }));
    try std.testing.expectError(error.Usage, parseArgs(&.{ "matrix-chat", "--nonsense", "x" }));
}

test "plain http only to this machine" {
    try std.testing.expect(onThisMachine("http://127.0.0.1:8008"));
    try std.testing.expect(onThisMachine("http://localhost"));
    try std.testing.expect(!onThisMachine("http://127.0.0.1.example.org"));
    try std.testing.expect(!onThisMachine("http://example.org"));
}
