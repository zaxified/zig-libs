// SPDX-License-Identifier: MIT

//! The connections of a client, for one thread: which exchange goes on which connection, when one is made and
//! when it ends. It knows neither sockets nor who else has threads: `E` makes connections and moves their octets.
//!
//! `E` declares `Carrier`, a transport as `transport.zig` wants it, `Link` with `wake(*const Link) void`, which
//! has `drive` called for that connection, `connect(*E, *Place, Address) ConnectError!void`, which fills in
//! `Place.carrier` and `Place.link`, `now(*E) u64`, and `roundTrip(*E, *const Place) ?u64`: the smoothed round
//! trip of that connection's path in nanoseconds, if one was measured.
//!
//! One connection for each `Route.key`. Of several addresses the first that is up wins, and the attempts at the others end:
//! the next one is tried after a quarter of a second, or at once when one has failed. In which order: `client_addresses.zig`.
//! Beside a connection that has had no stream for those who wait for `Settings.more_after`, one more is made at
//! its address, up to `Settings.per_route` of them: all of them take requests from then on.

const std = @import("std");
const addresses = @import("client_addresses.zig");
const datagram = @import("datagram.zig");
const session = @import("session.zig");
const transport = @import("transport.zig");
const code = @import("error_code.zig");
const exchange = @import("client_exchange.zig");

const Io = std.Io;
const Allocator = std.mem.Allocator;
const Exchange = exchange.Exchange;
const Error = exchange.Error;
const Address = exchange.Address;
const ms = std.time.ns_per_ms;

/// Connections in a row that took no request before the requests that wait are given up.
const max_fruitless = 3;
/// Interim responses to one request, as `http.Client` takes them.
const max_interim_heads = 8;
/// Turns of one connection before the others are looked at.
const max_rounds = 16;

pub const ConnectError = error{ TooMany, Unreachable, EntropyUnavailable, OutOfMemory, Closing };

pub const Settings = struct {
    /// Connections at once.
    connections: u32,
    /// How long one stays that has nothing to do.
    idle: u64,
    /// Between two addresses of one name (RFC 8305 section 5). An address that fails before that makes room for
    /// the next at once.
    stagger: u64 = 250 * ms,
    /// Connections for one `Route.key` that take requests at once (RFC 9114 section 3.3 asks for 1), and how long
    /// requests have to wait for a stream of those that stand before one more is made.
    per_route: u8 = 1,
    more_after: u64 = 100 * ms,
    limits: session.Limits,
};

/// What happened since the start. The pool's thread writes, any may read.
pub const Counts = struct {
    open: std.atomic.Value(u64) = .init(0),
    opened: std.atomic.Value(u64) = .init(0),
    resumed: std.atomic.Value(u64) = .init(0),
    early: std.atomic.Value(u64) = .init(0),
    /// Came up beside one that had no stream free, and took requests.
    beside: std.atomic.Value(u64) = .init(0),

    fn add(c: *std.atomic.Value(u64)) void {
        _ = c.fetchAdd(1, .monotonic);
    }
};

/// What `drive` wants: another turn, or to sleep until something happens or it is that time, or to be rid of it.
pub const Turn = union(enum) { again, wait: ?u64, done };

pub fn Pool(comptime E: type) type {
    transport.assertTransport(E.Carrier);
    return struct {
        const Self = @This();
        const H3 = session.Session(E.Carrier);

        gpa: Allocator,
        engine: *E,
        settings: Settings,
        mailbox: exchange.Mailbox,
        origins: std.ArrayList(*Origin) = .empty,
        places: std.ArrayList(*Place) = .empty,
        /// Some origin waits for a connection of another one to end.
        stalled: bool = false,
        counts: Counts = .{},
        /// What a connection for `route` has shown, each once for a connection.
        sign_ctx: *anyopaque,
        sign: *const fn (ctx: *anyopaque, route: *const exchange.Route, what: exchange.Sign) void,

        const Origin = struct {
            route: exchange.Route,
            waiting: std.ArrayList(*Exchange) = .empty,
            /// The connection that takes requests, and how many do beside it (`Place.beside`).
            current: ?*Place = null,
            beside: u8 = 0,
            /// Since when requests have waited for a stream with none of those connections having one.
            starved_since: ?u64 = null,
            /// One that was to come beside the others did not come up. None is tried until another one is `current`.
            no_more: bool = false,
            /// Connections being made, and all there are.
            dialing: u8 = 0,
            places: u32 = 0,
            /// Who was asked for addresses.
            asked: ?*Exchange = null,
            addresses: [exchange.max_addresses]Address = undefined,
            count: u8 = 0,
            at: u8 = 0,
            /// The first address is on trial: it gets no ticket.
            trial: bool = false,
            next_dial: ?u64 = null,
            stalled: bool = false,
            /// Connections in a row that took no request, or ended without an answer to any.
            fruitless: u8 = 0,
            last_error: Error = error.ConnectFailed,
        };

        /// One connection.
        pub const Place = struct {
            // `E.connect` fills these in.
            carrier: E.Carrier = undefined,
            link: E.Link = undefined,

            origin: *Origin,
            address: Address,
            /// If `E` keeps them: the address this machine sent from when the connection began, or after its last move,
            /// and through what; and that the machine had no way to the server when it was last asked. The pool
            /// does not look at them.
            from: ?addresses.Way = null,
            cut: bool = false,
            /// It neither spends a ticket nor takes one.
            no_ticket: bool = false,
            h3: H3,
            streams: std.ArrayList(*Exchange) = .empty,
            up: bool = false,
            /// It takes no more requests.
            retired: bool = false,
            /// Retired by `stayed`: how it ends is no word about its address.
            left_behind: bool = false,
            /// The server's limit is reached.
            full: bool = false,
            /// Begun beside a connection that had no stream free, at that one's address (`more`).
            extra: bool = false,
            /// It is up and takes requests beside `Origin.current`.
            beside: bool = false,
            /// The end was our wish.
            finished: bool = false,
            served: bool = false,
            /// Some request had an answer.
            answered: bool = false,
            idle_since: u64,
            cause: ?transport.Closed = null,
            sent_code: ?u62 = null,
        };

        pub fn init(gpa: Allocator, io: Io, engine: *E, settings: Settings, nudge: *const fn (*anyopaque) void, nudge_ctx: *anyopaque, sign: *const fn (*anyopaque, *const exchange.Route, exchange.Sign) void, sign_ctx: *anyopaque) Self {
            return .{
                .gpa = gpa,
                .engine = engine,
                .settings = settings,
                .mailbox = .{ .io = io, .ctx = nudge_ctx, .nudge = nudge },
                .sign = sign,
                .sign_ctx = sign_ctx,
            };
        }

        /// When no connection is left and none will come: whoever still waits is told, and nobody comes any more.
        pub fn finish(p: *Self) void {
            std.debug.assert(p.places.items.len == 0);
            var next = p.mailbox.takeAll(true);
            while (next) |x| {
                next = x.next;
                if (!x.took() or x.origin != null) continue;
                giveBack(x, error.ConnectionClosed);
            }
            while (p.origins.items.len != 0) {
                const o = p.origins.items[p.origins.items.len - 1];
                p.giveUp(o, error.ConnectionClosed);
                p.tidy(o);
            }
            p.origins.deinit(p.gpa);
            p.places.deinit(p.gpa);
            // Empty, not undefined: a task that was posted before the worker left may still look at them.
            p.origins = .empty;
            p.places = .empty;
        }

        fn giveBack(x: *Exchange, err: Error) void {
            x.acquire();
            x.fail(err);
            x.release();
            x.letGo();
        }

        // ── what callers want ───────────────────────────────────────────────

        /// Somebody put exchanges into the mailbox.
        pub fn look(p: *Self) void {
            var next = p.mailbox.takeAll(false);
            while (next) |x| {
                next = x.next;
                if (!x.took()) continue;
                if (x.place) |at| {
                    const pl: *Place = @ptrCast(@alignCast(at));
                    x.dirty = true;
                    pl.link.wake();
                } else if (x.origin) |at| {
                    p.waiterSaid(@ptrCast(@alignCast(at)), x);
                } else {
                    x.acquire();
                    const quit = x.quit;
                    x.release();
                    // Its caller has left before anybody saw it, and says nothing more: it must not be asked for
                    // addresses, which all others would wait for. One that leaves from here on is in the mailbox again.
                    if (quit) x.letGo() else p.admit(x) catch |err| giveBack(x, err);
                }
            }
        }

        fn admit(p: *Self, x: *Exchange) Allocator.Error!void {
            const o = for (p.origins.items) |o| {
                if (std.mem.eql(u8, o.route.key, x.route.key)) break o;
            } else blk: {
                try p.origins.ensureUnusedCapacity(p.gpa, 1);
                const o = try p.gpa.create(Origin);
                errdefer p.gpa.destroy(o);
                o.* = .{ .route = x.route };
                o.route.key = try p.gpa.dupe(u8, x.route.key);
                p.origins.appendAssumeCapacity(o);
                break :blk o;
            };
            defer p.tidy(o);
            try o.waiting.append(p.gpa, x);
            x.origin = o;
            if (o.dialing != 0) tell(o, .dialing);
            if (o.current != null) tell(o, .connected);
            p.pump(o);
        }

        /// One that waits has an answer, or has had enough.
        fn waiterSaid(p: *Self, o: *Origin, x: *Exchange) void {
            defer p.tidy(o);
            x.acquire();
            const quit = x.quit;
            const answered = o.asked == x and x.resolved;
            const err = x.lookup_error;
            const count = x.address_count;
            const trial = x.trial;
            if (answered) {
                x.resolved = false;
                @memcpy(o.addresses[0..count], x.addresses[0..count]);
            }
            x.release();
            if (quit) p.remove(o, x);
            if (o.asked == x and (answered or quit)) {
                o.asked = null;
                if (answered) {
                    if (err) |e| return p.giveUp(o, e);
                    o.count = count;
                    o.at = 0;
                    o.trial = trial;
                }
            }
            p.pump(o);
        }

        fn remove(p: *Self, o: *Origin, x: *Exchange) void {
            const i = std.mem.findScalar(*Exchange, o.waiting.items, x) orelse return;
            _ = o.waiting.orderedRemove(i);
            x.origin = null;
            x.letGo();
            // No connection has a turn for this, so nobody else sees that the wait for a stream is over.
            if (o.waiting.items.len == 0) o.starved_since = null;
            // Its attempts may be in the way of somebody who found no place before.
            if (!p.stalled or p.needed(o)) return;
            for (p.origins.items) |other| if (other.stalled and p.needed(other)) return p.stall(other);
        }

        fn tell(o: *Origin, stage: exchange.Stage) void {
            for (o.waiting.items) |x| {
                x.acquire();
                defer x.release();
                if (@backingInt(x.stage) >= @backingInt(stage)) continue;
                x.stage = stage;
                x.ring();
            }
        }

        /// Everybody who waits there is told `err`, and what is known of its addresses is forgotten.
        fn giveUp(p: *Self, o: *Origin, err: Error) void {
            _ = p;
            o.count = 0;
            o.at = 0;
            o.asked = null;
            o.next_dial = null;
            o.last_error = error.ConnectFailed;
            while (o.waiting.pop()) |x| {
                x.origin = null;
                giveBack(x, err);
            }
        }

        fn tidy(p: *Self, o: *Origin) void {
            if (o.waiting.items.len != 0 or o.places != 0) return;
            const i = std.mem.findScalar(*Origin, p.origins.items, o) orelse return;
            _ = p.origins.swapRemove(i);
            o.waiting.deinit(p.gpa);
            p.gpa.free(o.route.key);
            p.gpa.destroy(o);
        }

        // ── connections ─────────────────────────────────────────────────────

        /// Sees to it that somebody serves who waits. Requests are sent in `drive` alone.
        fn pump(p: *Self, o: *Origin) void {
            if (o.waiting.items.len == 0) return;
            if (o.current) |pl| {
                pl.link.wake();
                if (o.beside != 0) for (p.places.items) |other| if (other.beside and other.origin == o) other.link.wake();
                return;
            }
            if (o.dialing == 0) return p.dial(o);
            // One of them may take early data.
            for (p.places.items) |pl| if (pl.origin == o and !pl.up) pl.link.wake();
        }

        /// The next address. All of them have their turn, also when who asked has left meanwhile: he is over TCP by now,
        /// and only a connection that comes up says that HTTP/3 may be used again.
        fn dial(p: *Self, o: *Origin) void {
            o.next_dial = null;
            while (true) {
                if (o.count == 0) return ask(o);
                if (o.at == o.count) {
                    if (o.dialing == 0) p.giveUp(o, o.last_error);
                    return;
                }
                const full = p.places.items.len >= p.settings.connections;
                // For nobody, nothing is taken from others, nor a place for which somebody waits.
                if ((full or p.stalled) and !p.needed(o)) return p.giveUp(o, o.last_error);
                if (full) return p.stall(o);
                const at = o.at;
                p.connect(o, &o.addresses[at], false) catch |err| switch (err) {
                    error.Unreachable => {
                        o.at += 1;
                        o.last_error = error.ConnectFailed;
                        continue;
                    },
                    // More than were counted here: those that are closed and still answer their server.
                    error.TooMany => return p.giveUp(o, error.ConnectFailed),
                    error.Closing => return p.giveUp(o, error.ConnectionClosed),
                    error.OutOfMemory => return p.giveUp(o, error.OutOfMemory),
                    error.EntropyUnavailable => return p.giveUp(o, error.EntropyUnavailable),
                };
                o.at += 1;
                if (o.at < o.count) o.next_dial = p.engine.now() +| p.settings.stagger;
                tell(o, .dialing);
                return;
            }
        }

        fn connect(p: *Self, o: *Origin, address: *const Address, extra: bool) ConnectError!void {
            try p.places.ensureUnusedCapacity(p.gpa, 1);
            const pl = try p.gpa.create(Place);
            errdefer p.gpa.destroy(pl);
            pl.* = .{
                .origin = o,
                .address = address.*,
                // An address that answers is not on trial.
                .no_ticket = !extra and o.trial and o.at == 0,
                .extra = extra,
                .h3 = .init(p.gpa, .client, p.settings.limits),
                .idle_since = p.engine.now(),
            };
            errdefer pl.h3.deinit();
            try p.engine.connect(pl, address.*);
            p.places.appendAssumeCapacity(pl);
            o.places += 1;
            o.dialing += 1;
            pl.link.wake();
        }

        /// The first one that waits looks up the name: that blocks, and this thread must not.
        fn ask(o: *Origin) void {
            if (o.asked != null or o.waiting.items.len == 0) return;
            const x = o.waiting.items[0];
            o.asked = x;
            x.acquire();
            defer x.release();
            x.resolved = false;
            x.wants_addresses = true;
            x.ring();
        }

        /// There are as many as may be. The one that was idle for longest goes, or else the oldest attempt for which nobody
        /// waits any more; when it has gone it is `o`'s turn.
        fn stall(p: *Self, o: *Origin) void {
            o.stalled = true;
            p.stalled = true;
            tell(o, .held);
            var oldest: ?*Place = null;
            for (p.places.items) |pl| {
                if (!pl.up or pl.streams.items.len != 0 or pl.origin.waiting.items.len != 0) continue;
                // One is on its way.
                if (pl.retired) return;
                if (oldest == null or pl.idle_since < oldest.?.idle_since) oldest = pl;
            }
            if (oldest == null) for (p.places.items) |pl| {
                if (pl.up) continue;
                if (pl.retired) return;
                if (p.needed(pl.origin)) continue;
                if (oldest == null or pl.idle_since < oldest.?.idle_since) oldest = pl;
            };
            // Else its own attempt at an address that does not answer is in the way of the next one.
            if (oldest == null) for (p.places.items) |pl| if (pl.origin == o and !pl.up) {
                oldest = pl;
                break;
            };
            if (oldest) |pl| {
                p.leave(pl, error.ConnectionClosed);
                pl.link.wake();
            }
        }

        /// `pl` takes no more requests, for whatever reason: the server's GOAWAY, its limit of streams at the end of
        /// our patience, a session that takes nothing, its loss, room for another one. Every end of a connection that
        /// was up comes through here, the first time it is known, and nothing else takes it from those who wait. They
        /// get the next one, under the clocks a new connection has, or `err` if this was one too many in a row that
        /// took nothing. A connection that never came up had nobody behind it: `gone` tries the next address.
        fn leave(p: *Self, pl: *Place, err: Error) void {
            pl.retired = true;
            const o = pl.origin;
            const left = p.standDown(pl);
            // Of one that was not up, or came second, or left before, or served beside another.
            if (left == .as_before) return;
            // What became of the requests it took is not known yet: `gone` says that.
            if (!pl.served) {
                if (o.waiting.items.len != 0) p.sign(p.sign_ctx, &o.route, .{ .useless = pl.address });
                p.inVain(o, err);
            }
            if (left == .nobody) p.handOn(o);
        }

        /// `pl` takes no more requests. If it was `Origin.current`, one that served beside it is that now, and
        /// those who wait have a connection as before; `.nobody`: there was none.
        fn standDown(p: *Self, pl: *Place) enum { as_before, another, nobody } {
            const o = pl.origin;
            if (pl.beside) {
                pl.beside = false;
                o.beside -= 1;
                return .as_before;
            }
            if (o.current != pl) return .as_before;
            o.current = null;
            if (o.beside == 0) return .nobody;
            for (p.places.items) |other| if (other.beside and other.origin == o) {
                other.beside = false;
                o.beside -= 1;
                o.current = other;
                other.link.wake();
                break;
            };
            return .another;
        }

        /// One more connection to where the one is that takes requests, which is up and has no stream free, as
        /// the others for `o`. It takes no place from anybody: where there are as many connections as may be
        /// (and so too while somebody is held for one), none is made.
        fn more(p: *Self, o: *Origin) void {
            if (p.places.items.len >= p.settings.connections) return;
            // The wait that asked for this one is over: the next one is asked for by a wait of its own.
            o.starved_since = null;
            // Not again in the next turn, and the next: what was in the way of this one is in the way of those.
            p.connect(o, &o.current.?.address, true) catch {
                o.no_more = true;
            };
        }

        /// When one more connection is due for `o`: requests have waited for a stream since `starved_since`, and
        /// no connection that takes requests had one for them. Null: none is due, now or later. Asked at the end
        /// of every turn of a connection of `o`, and what it says is the same for all of them.
        fn moreAt(p: *Self, o: *Origin, now: u64) ?u64 {
            const starved = blk: {
                const pl = o.current orelse break :blk false;
                // A server that has taken no request at all takes none on another connection either.
                if (o.waiting.items.len == 0 or !pl.full or !pl.served or o.dialing != 0 or o.no_more) break :blk false;
                if (@as(u32, o.beside) + 1 >= p.settings.per_route) break :blk false;
                if (o.beside != 0) for (p.places.items) |other| {
                    if (other.beside and other.origin == o and !other.full) break :blk false;
                };
                break :blk true;
            };
            if (!starved) {
                o.starved_since = null;
                return null;
            }
            if (o.starved_since == null) o.starved_since = now;
            return o.starved_since.? +| p.settings.more_after;
        }

        /// What the path of `pl` takes for a round trip, for whoever times the next connection by it.
        fn pace(p: *Self, pl: *const Place) void {
            // On a network that may be gone.
            if (pl.left_behind) return;
            const ns = p.engine.roundTrip(pl) orelse return;
            p.sign(p.sign_ctx, &pl.origin.route, .{ .round_trip = .{ .address = pl.address, .ns = ns } });
        }

        /// Those who wait for `o` have no connection that takes requests any more: they get the next one.
        fn handOn(p: *Self, o: *Origin) void {
            for (o.waiting.items) |x| {
                x.acquire();
                defer x.release();
                if (x.stage != .connected) continue;
                x.stage = if (o.dialing != 0) .dialing else .queued;
                x.ring();
            }
            p.pump(o);
        }

        /// The client sends from elsewhere now (`Client.move`), and `pl` could not come along: it is where it was, on a
        /// network that may be gone, where a request would wait until the connection counts as lost. So it takes no
        /// more requests. Those it has go on, and it ends with the last of them, or when `E` closes it (its server
        /// gives no sign of life). It still counts as one of `Settings.connections` until then. One that
        /// was not up yet ends at once, and its address is tried again from where the client sends now, with those
        /// behind it. It has done nothing wrong: nothing is said against its address, now or when it ends, and
        /// nobody's patience is used up. That holds for one that took no more requests already (the server's
        /// GOAWAY, one that came second): it ends as it would have, and its loss on the network it was left on is
        /// no word about the server. One whose end is decided is what it was.
        pub fn stayed(p: *Self, pl: *Place) void {
            if (pl.cause != null) return;
            pl.left_behind = true;
            if (pl.retired) return;
            const o = pl.origin;
            pl.retired = true;
            pl.link.wake();
            if (pl.up) {
                if (p.standDown(pl) == .nobody) p.handOn(o);
                return;
            }
            // What went early waits again. `gone` dials when the attempt has ended: from this address on.
            p.takeBack(pl, .cancel);
            var at: u8 = 0;
            while (at < o.count and !o.addresses[at].eql(&pl.address)) at += 1;
            if (at < o.at) o.at = at;
        }

        /// One more connection that was of no use to those who wait. The last one in a row ends their wait.
        fn inVain(p: *Self, o: *Origin, err: Error) void {
            o.fruitless = if (o.waiting.items.len == 0) 0 else o.fruitless + 1;
            if (o.fruitless < max_fruitless) return;
            o.fruitless = 0;
            p.giveUp(o, err);
        }

        /// Somebody there has no connection that is up: he waits, or went early with one that is still being made.
        fn needed(p: *const Self, o: *const Origin) bool {
            if (o.waiting.items.len != 0) return true;
            for (p.places.items) |pl| if (pl.origin == o and !pl.up and pl.streams.items.len != 0) return true;
            return false;
        }

        /// The server is who it should be.
        pub fn connected(p: *Self, pl: *Place, resumed: bool, early: bool) void {
            const o = pl.origin;
            pl.up = true;
            pl.full = false;
            pl.idle_since = p.engine.now();
            o.dialing -= 1;
            Counts.add(&p.counts.opened);
            Counts.add(&p.counts.open);
            if (resumed) Counts.add(&p.counts.resumed);
            if (early) Counts.add(&p.counts.early);
            // It may have been given up in the moment in which it came up (`stall`).
            if (o.current == null and !pl.retired) {
                o.current = pl;
                // The next connection asks for the addresses anew.
                o.count = 0;
                o.at = 0;
                o.next_dial = null;
                o.last_error = error.ConnectFailed;
                o.no_more = false;
                o.starved_since = null;
                // The others were slower (RFC 8305 section 5). They end at their next turn, and nobody is told of it: that
                // an address is slow, or that nobody is there, is no word about the server.
                for (p.places.items) |other| if (other.origin == o and !other.up) {
                    p.takeBack(other, .cancel);
                    other.retired = true;
                    other.link.wake();
                };
                tell(o, .connected);
            } else if (pl.extra and !pl.retired) {
                // Whoever waits has had a connection all the time, and has one more now.
                pl.beside = true;
                o.beside += 1;
                Counts.add(&p.counts.beside);
            } else {
                // Its end was decided in the moment in which it came up.
                pl.retired = true;
            }
            // Else they are taken back in a moment, by `early_data_rejected`.
            if (early) for (pl.streams.items) |x| {
                x.acquire();
                x.stage = .sent;
                x.ring();
                x.release();
            };
            // After `tell`: who gave up before that has said by now that it does not work.
            p.sign(p.sign_ctx, &o.route, .{ .up = if (o.current == pl) pl.address else null });
            if (o.current == pl or pl.beside) p.pace(pl);
            // It serves those who went early with it, and is no way for the others.
            if (o.current == null) p.pump(o);
        }

        /// The connection is no more. The last call for it.
        pub fn gone(p: *Self, pl: *Place) void {
            const o = pl.origin;
            const err = endOf(pl);
            // They went early, and the next address may do, or another way than HTTP/3.
            if (!pl.up) p.takeBack(pl, .leave);
            for (pl.streams.items) |x| {
                x.place = null;
                x.acquire();
                x.cut = true;
                x.release();
                giveBack(x, err);
            }
            pl.streams.deinit(p.gpa);
            pl.h3.deinit();
            o.places -= 1;
            if (std.mem.findScalar(*Place, p.places.items, pl)) |i| _ = p.places.swapRemove(i);
            if (!pl.up) {
                // Where one came up beside which this one was to serve, somebody is there.
                if (pl.extra) o.no_more = true else if (!pl.retired) p.sign(p.sign_ctx, &o.route, .{ .useless = pl.address });
                o.dialing -= 1;
                // Somebody who is not who he should be says more than another address where nobody is. When another one is
                // up, neither is a reason for what comes later.
                if (o.current == null and o.last_error != error.TlsFailed) o.last_error = err;
            } else {
                _ = p.counts.open.fetchSub(1, .monotonic);
                // Whoever waits behind another connection that is up has nothing to do with this one. Nor is it the
                // address that failed when the network under a connection went away.
                if (pl.served and !pl.answered and !pl.left_behind) {
                    p.sign(p.sign_ctx, &o.route, .{ .useless = pl.address });
                    // Nor whoever has one that served beside this one.
                    if ((o.current == null or o.current == pl) and o.beside == 0) p.inVain(o, err);
                }
                p.leave(pl, err);
            }
            const was_up = pl.up;
            p.gpa.destroy(pl);
            // The next address at once, whoever else is still being tried.
            if (!was_up and o.current == null) p.dial(o) else p.pump(o);
            p.tidy(o);
            if (p.stalled) p.unstall();
        }

        fn unstall(p: *Self) void {
            p.stalled = false;
            var i = p.origins.items.len;
            while (i > 0) {
                i -= 1;
                if (i >= p.origins.items.len) continue;
                const o = p.origins.items[i];
                if (!o.stalled) continue;
                o.stalled = false;
                p.pump(o);
                p.tidy(o);
            }
        }

        fn endOf(pl: *const Place) Error {
            // The session found something in what the server said that HTTP/3 does not allow.
            if (pl.sent_code) |c| if (c != code.no_error and pl.up) return error.MalformedResponse;
            return switch (pl.cause orelse .unknown) {
                // An alert of TLS (RFC 9001 section 4.8).
                .transport => |c| if (c >= 0x100 and c <= 0x1ff) error.TlsFailed else if (pl.up) error.ConnectionClosed else error.ConnectFailed,
                .lost => if (pl.up) error.ConnectionClosed else error.Timeout,
                // Nobody waited for anything: the network said that nobody is there.
                .local, .application, .unknown, .refused => if (pl.up) error.ConnectionClosed else error.ConnectFailed,
            };
        }

        // ── one turn of a connection ────────────────────────────────────────

        pub fn drive(p: *Self, pl: *Place, now: u64) Turn {
            const o = pl.origin;
            if (!pl.up) if (o.next_dial) |at| if (now >= at) {
                o.next_dial = null;
                if (o.current == null) p.dial(o);
            };
            for (0..max_rounds) |_| {
                var any = p.listen(pl, now);
                if (pl.cause != null) {
                    if (pl.up) p.salvage(pl, now);
                    // With more to go by than when it came up.
                    if (pl.answered) p.pace(pl);
                    return .done;
                }
                any = p.fill(pl, now) or any;
                var i = pl.streams.items.len;
                while (i > 0) {
                    i -= 1;
                    const x = pl.streams.items[i];
                    if (!x.dirty) continue;
                    x.dirty = false;
                    any = p.step(pl, x, now) or any;
                }
                if (any) continue;
                const over = if (pl.up)
                    pl.streams.items.len == 0 and (pl.retired or now >= pl.idle_since +| p.settings.idle)
                else
                    pl.retired;
                if (over and !pl.finished) {
                    p.leave(pl, error.ConnectionClosed);
                    pl.finished = true;
                    pl.h3.close(&pl.carrier, code.no_error);
                    continue;
                }
                var at = pl.h3.nextDeadline(now);
                if (pl.up and pl.streams.items.len == 0) at = @min(at orelse std.math.maxInt(u64), pl.idle_since +| p.settings.idle);
                if (!pl.up) if (o.next_dial) |t| {
                    at = @min(at orelse t, t);
                };
                // Whichever connection of the place has its turn when the time has come.
                if (p.moreAt(o, now)) |t| {
                    if (now >= t) p.more(o) else at = @min(at orelse t, t);
                }
                return .{ .wait = at };
            }
            return .again;
        }

        fn listen(p: *Self, pl: *Place, now: u64) bool {
            var any = false;
            while (pl.carrier.event()) |e| {
                any = true;
                pl.h3.handle(&pl.carrier, e, now);
            }
            while (pl.h3.next(&pl.carrier, now)) |e| {
                any = true;
                p.took(pl, e);
            }
            return any;
        }

        /// Sends the requests that wait, as many as may go.
        fn fill(p: *Self, pl: *Place, now: u64) bool {
            const o = pl.origin;
            // Also no early ones while another connection is up.
            if (pl.retired or pl.full or (o.current != pl and !pl.beside and (pl.up or o.current != null))) return false;
            const early = pl.carrier.earlyData();
            if (!pl.up and !early) return false;
            var any = false;
            var i: usize = 0;
            while (i < o.waiting.items.len) {
                const x = o.waiting.items[i];
                x.acquire();
                if (x.quit) {
                    x.release();
                    if (o.asked == x) o.asked = null;
                    p.remove(o, x);
                    continue;
                }
                if (!pl.up and !x.early_ok) {
                    x.release();
                    i += 1;
                    continue;
                }
                // The server's SETTINGS decide (RFC 9220 section 3). They are on their way: `.settings` comes round here.
                const offered = !x.tunnel or (pl.h3.offersConnect() orelse {
                    x.release();
                    i += 1;
                    continue;
                });
                const err: ?Error = blk: {
                    if (!offered) {
                        x.no_tunnel = true;
                        break :blk error.UnsupportedHttpVersion;
                    }
                    pl.streams.ensureUnusedCapacity(p.gpa, 1) catch break :blk error.OutOfMemory;
                    x.id = pl.h3.request(&pl.carrier, x.fields, !x.has_body, now) catch |err| switch (err) {
                        error.StreamLimit => {
                            pl.full = true;
                            x.release();
                            return any;
                        },
                        error.GoingAway, error.Closed => {
                            x.release();
                            p.leave(pl, error.ConnectionClosed);
                            return true;
                        },
                        error.InvalidMessage => break :blk error.InvalidHeader,
                        error.FieldSectionTooLarge => break :blk error.HeadTooLarge,
                        error.OutOfMemory => break :blk error.OutOfMemory,
                    };
                    break :blk null;
                };
                any = true;
                if (o.asked == x) o.asked = null;
                _ = o.waiting.orderedRemove(i);
                x.origin = null;
                if (err) |e| {
                    x.fail(e);
                    x.release();
                    x.letGo();
                    continue;
                }
                // An early one waits on, with everything a caller can do who waits.
                if (pl.up) x.stage = .sent;
                x.was_early = early;
                x.wants_addresses = false;
                x.ring();
                x.release();
                x.place = pl;
                x.up_done = !x.has_body;
                x.dirty = x.has_body;
                pl.streams.appendAssumeCapacity(x);
                pl.served = true;
            }
            return any;
        }

        fn find(pl: *Place, id: transport.StreamId) ?*Exchange {
            for (pl.streams.items) |x| if (x.id == id) return x;
            return null;
        }

        /// Nothing more comes and nothing more goes.
        fn detach(p: *Self, pl: *Place, x: *Exchange) void {
            // `salvage` does it for all of them.
            if (pl.cause != null) return;
            const i = std.mem.findScalar(*Exchange, pl.streams.items, x) orelse return;
            _ = pl.streams.swapRemove(i);
            if (pl.streams.items.len == 0) {
                pl.idle_since = p.engine.now();
                // Somebody else waits for its place.
                if (p.stalled and pl.origin.waiting.items.len == 0) p.leave(pl, error.ConnectionClosed);
            }
            x.place = null;
            x.letGo();
        }

        fn abort(p: *Self, pl: *Place, x: *Exchange, err: Error) void {
            pl.h3.abort(&pl.carrier, x.id, code.request_cancelled);
            x.acquire();
            x.fail(err);
            x.release();
            p.detach(pl, x);
        }

        fn took(p: *Self, pl: *Place, event: H3.Event) void {
            switch (event) {
                .settings, .delivered, .head_too_large => {},
                .datagram => |d| if (find(pl, d.id)) |x| {
                    x.acquire();
                    defer x.release();
                    if (x.datagrams) |o| {
                        if (x.datagrams_listener) |l| l.call(l.ctx, d.payload) else {
                            x.datagrams_in.pushDropping(p.gpa, o, d.payload, 0);
                            x.ring();
                        }
                    }
                },
                .can_request => pl.full = false,
                .goaway => p.leave(pl, error.ConnectionClosed),
                .early_data_rejected => p.takeBack(pl, .leave),
                .closed => |c| {
                    pl.cause = c.cause;
                    pl.sent_code = c.code;
                },
                .head => |h| p.answer(pl, h.id, h.fields),
                .body => |id| if (find(pl, id)) |x| {
                    x.body_ready = true;
                    x.dirty = true;
                },
                .writable => |id| if (find(pl, id)) |x| {
                    x.dirty = true;
                },
                .trailers => |t| {
                    var fields = t.fields;
                    const x = find(pl, t.id) orelse return fields.deinit(p.gpa);
                    x.acquire();
                    defer x.release();
                    if (x.trailers == null) x.trailers = fields else fields.deinit(p.gpa);
                },
                .end => |id| if (find(pl, id)) |x| {
                    x.acquire();
                    if (x.failure == null) x.down_end = true;
                    x.ring();
                    x.release();
                    x.ended = true;
                    if (x.up_done) p.detach(pl, x);
                },
                .stopped => |s| if (find(pl, s.id)) |x| {
                    x.acquire();
                    x.up_closed = true;
                    x.ring();
                    x.release();
                    x.up_done = true;
                    if (x.ended) p.detach(pl, x);
                },
                .read_abandoned => |s| if (find(pl, s.id)) |x| p.abort(pl, x, error.ReadFailed),
                .reset, .failed => |s| if (find(pl, s.id)) |x| {
                    // Cut by the end of the connection. `.closed` comes next, and says why.
                    if (event == .failed and s.code == code.request_cancelled and pl.h3.closed != null) return;
                    x.acquire();
                    if (s.code == code.request_rejected) x.unprocessed = true;
                    x.fail(switch (s.code) {
                        code.message_error => error.MalformedResponse,
                        code.excessive_load => if (x.head == null) error.HeadTooLarge else error.StreamReset,
                        else => error.StreamReset,
                    });
                    x.release();
                    if (!x.up_done) pl.h3.abort(&pl.carrier, x.id, code.request_cancelled);
                    p.detach(pl, x);
                },
            }
        }

        fn answer(p: *Self, pl: *Place, id: transport.StreamId, list: exchange.HeaderList) void {
            var fields = list;
            const x = find(pl, id) orelse return fields.deinit(p.gpa);
            // The session has checked it: three digits, in front.
            const status = std.fmt.parseInt(u16, fields.fields[0].value, 10) catch unreachable;
            if (status < 200) {
                x.interim_heads += 1;
                if (x.interim_heads <= max_interim_heads and x.wants_interims) {
                    x.acquire();
                    defer x.release();
                    if (x.interims.append(p.gpa, fields)) {
                        x.ring();
                        return;
                    } else |_| {}
                }
                fields.deinit(p.gpa);
                if (x.interim_heads > max_interim_heads) return p.abort(pl, x, error.MalformedResponse);
                if (x.wants_interims) p.abort(pl, x, error.OutOfMemory);
                return;
            }
            var length: u64 = x.buffer;
            // The 2xx of a tunnel has none that counts (RFC 9110 section 9.3.6), and what comes of it is not known.
            if (!x.tunnel) for (fields.fields) |f| if (std.mem.eql(u8, f.name, "content-length")) {
                length = @min(length, std.fmt.parseInt(u64, f.value, 10) catch length);
            };
            const buf = p.gpa.alloc(u8, @intCast(@max(length, 1))) catch {
                fields.deinit(p.gpa);
                return p.abort(pl, x, error.OutOfMemory);
            };
            if (!pl.answered) {
                pl.answered = true;
                pl.origin.fruitless = 0;
                // Before the caller has it: a 421 is his to judge, and that word is the last.
                p.sign(p.sign_ctx, &pl.origin.route, .answered);
            }
            const most = if (x.datagrams != null) pl.h3.maxDatagramSize(&pl.carrier, id) else null;
            x.acquire();
            defer x.release();
            x.datagram_max = most;
            x.down.buf = buf;
            x.status = status;
            x.head = fields;
            x.ring();
        }

        /// Early requests of a connection that is of no use for them: the server did not take early data, or the
        /// connection is not up and will not be, or not in time. They wait as if nothing had been sent; nothing with a body
        /// goes early. Their callers never stopped waiting (`Stage`). `.cancel`: the connection lives on, and its streams.
        fn takeBack(p: *Self, pl: *Place, streams: enum { cancel, leave }) void {
            const o = pl.origin;
            while (pl.streams.pop()) |x| {
                if (streams == .cancel) pl.h3.abort(&pl.carrier, x.id, code.request_cancelled);
                x.place = null;
                x.acquire();
                const quit = x.quit;
                x.release();
                // Nobody would answer for it.
                if (quit) {
                    x.letGo();
                    continue;
                }
                o.waiting.insert(p.gpa, 0, x) catch {
                    giveBack(x, error.OutOfMemory);
                    continue;
                };
                x.origin = o;
                x.acquire();
                x.early_ok = false;
                x.was_early = false;
                // Down from `sent`, so the caller has to look: he may have clocks again.
                if (pl.up) {
                    x.stage = if (o.current != null) .connected else if (o.dialing != 0) .dialing else .queued;
                    x.ring();
                }
                x.release();
            }
            pl.served = false;
            pl.full = false;
        }

        /// Moves octets of one exchange both ways, as many as go. True: something has moved.
        fn step(p: *Self, pl: *Place, x: *Exchange, now: u64) bool {
            const q = &pl.carrier;
            var any = false;
            x.acquire();
            if (x.quit) {
                x.release();
                pl.h3.abort(q, x.id, code.request_cancelled);
                p.detach(pl, x);
                return true;
            }
            // In front of what ends the request: nothing may follow that.
            if (x.datagrams != null) {
                x.datagram_max = pl.h3.maxDatagramSize(q, x.id);
                while (x.datagrams_out.take()) |item| {
                    pl.h3.sendDatagram(q, x.id, item) catch |err| if (err == error.QueueFull) {
                        x.datagrams_out.putBack(p.gpa, item);
                        // Looked at again in the next turn.
                        x.dirty = true;
                        break;
                    };
                    datagram.Queue.free(p.gpa, item);
                    if (x.datagrams_full) {
                        x.datagrams_full = false;
                        x.ring();
                    }
                }
            }
            while (!x.up_done) {
                const part = x.up.readable();
                const last = x.up_end and part.len == x.up.len;
                if (part.len == 0 and !last) break;
                // A frame that was announced is owed, and is not cut: what lies there only grows.
                const n = pl.h3.sendData(q, x.id, part, last, now) catch |err| switch (err) {
                    error.OutOfMemory => {
                        x.release();
                        p.abort(pl, x, error.OutOfMemory);
                        return true;
                    },
                    else => {
                        // `.stopped` or the end of the connection says the rest.
                        x.up_closed = true;
                        x.up_done = true;
                        x.ring();
                        any = true;
                        break;
                    },
                };
                x.up.consume(n);
                if (n != 0) {
                    any = true;
                    x.ring();
                }
                if (n < part.len) break;
                if (last) {
                    any = true;
                    x.up_done = true;
                }
            }
            while (x.body_ready) {
                const room = x.down.writable();
                if (room.len == 0) {
                    x.down_blocked = true;
                    break;
                }
                const n = pl.h3.readBody(q, x.id, room, now) catch 0;
                // It may have an end to report also when it gave nothing.
                any = true;
                if (n == 0) {
                    x.body_ready = false;
                    break;
                }
                x.down.produce(n);
                x.ring();
            }
            const over = x.up_done and x.ended;
            x.release();
            if (over) p.detach(pl, x);
            return any;
        }

        /// The connection is over. Answers that came with its end are there to be read, but not for long: they go
        /// behind what their callers have. No more than the windows can have come.
        fn salvage(p: *Self, pl: *Place, now: u64) void {
            for (pl.streams.items) |x| {
                x.acquire();
                x.settling = true;
                x.release();
            }
            var again = true;
            while (again) {
                again = false;
                for (pl.streams.items) |x| {
                    if (!x.body_ready) continue;
                    x.body_ready = false;
                    again = true;
                    while (true) {
                        x.spill.ensureUnusedCapacity(p.gpa, 16 << 10) catch {
                            x.acquire();
                            x.fail(error.OutOfMemory);
                            x.release();
                            break;
                        };
                        const n = pl.h3.readBody(&pl.carrier, x.id, x.spill.unusedCapacitySlice(), now) catch 0;
                        if (n == 0) break;
                        x.spill.items.len += n;
                    }
                }
                _ = p.listen(pl, now);
            }
            const err = endOf(pl);
            while (pl.streams.pop()) |x| {
                x.place = null;
                x.acquire();
                x.barren = !pl.answered;
                x.cut = true;
                x.rest = x.spill;
                x.spill = .empty;
                x.settling = false;
                x.fail(err);
                x.ring();
                x.release();
                x.letGo();
            }
        }
    };
}
