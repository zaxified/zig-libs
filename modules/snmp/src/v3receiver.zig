// SPDX-License-Identifier: MIT

//! SNMPv3 / USM notification receiver: authenticated (and encrypted)
//! SNMPv2-Trap and InformRequest, sans-I/O. A datagram goes in; the decoded
//! notification, and the bytes to send back (the Response of an Inform, or a
//! Report), come out. `receiver.parseTrap` stays the v1/v2c entry point.
//!
//! **Which engine is authoritative** (RFC 3414 §2.2.3, RFC 3412 §7.2):
//!   * a message naming OUR `engine_id` (an Inform): keys localized to it,
//!     time window against the caller's boots/time, Reports for discovery and
//!     time synchronisation;
//!   * a message naming any other engine id: a Trap, whose SENDER is
//!     authoritative. Keys are localized to that id (and, after the digest
//!     verified, cached in the caller's `EngineSlot` array together with the
//!     sender's clock; our own localized keys are cached there too). Only an SNMPv2-Trap is delivered; an Inform or a
//!     discovery probe that sets reportableFlag is answered with
//!     `usmStatsUnknownEngineIDs` carrying our own id.
//!
//! **Order** (RFC 3414 §3.2): engine id, user, security level, digest
//! (constant time), time window, decryption, PDU type. Nothing of a message
//! that failed any step reaches the event.
//!
//! **Cost of a hostile flood.** The expensive part of USM is turning a password
//! into `Ku` (1 MiB of hashing); `ReceiverUser.init` does it once. Localizing
//! `Ku` to an engine id is one short hash, and a cache slot is written only
//! after the digest verified, so made-up engine ids cost one hash and one HMAC
//! per datagram and leave no state. The Cisco (Reeder) AES-192/256 extension
//! costs another 1 MiB per engine, and runs only for authentic messages.
//!
//! **Security level.** A message must arrive at exactly the level its user is
//! configured with: lower is refused as well as higher.
//!
//! **Replay.** A trap sender is judged by the RFC 3414 non-authoritative rule
//! (§3.2 step 7b). The slot keeps the newest time received from it and OUR
//! clock at that moment; the notion of the sender's time is that time plus the
//! seconds elapsed here (§2.3), taken from the `LocalClock` of the calls. A
//! message newer than the latest received one is taken and moves the notion to
//! it (so a sender whose clock runs slow does no harm); anything else must be
//! at most 150 s behind the notion. After a change of our boots the elapsed
//! time is taken as at least our new `time`; our clock stepping back counts as
//! nothing elapsed.
//!
//! What this still accepts, as the RFC does: a repeat inside the ±150 s window
//! (an Inform is acknowledged again); a captured trap that was suppressed on
//! the way and is newer than everything received, whenever it comes, and it
//! takes the notion back to its own time, so messages at most 150 s behind it
//! are accepted again; and any old capture as the first message of an engine
//! (after a start, a `flush` or a cache eviction), which `Received.first_contact`
//! marks. A trap whose effect must not be repeated needs its own check in the
//! application.
//!
//! **Reports** are built only for messages that set reportableFlag; each is
//! shorter than `max_report_len`. A receiver facing an untrusted network
//! should rate-limit sending them; the socket is the caller's.

const std = @import("std");
const ber = @import("ber.zig");
const oid = @import("oid.zig");
const message = @import("message.zig");
const v3 = @import("v3.zig");
const usm = @import("usm.zig");
const priv = @import("priv.zig");
const timewin = @import("timewin.zig");
const report = @import("report.zig");
const receiver = @import("receiver.zig");
const v3client = @import("v3client.zig");

const Oid = oid.Oid;
const SecurityLevel = v3client.SecurityLevel;
const min_engine_id_len = v3client.min_engine_id_len;
const max_engine_id_len = v3client.max_engine_id_len;
const max_message_len = v3client.max_message_len;

/// Upper bound of a Report this receiver builds (ids and user name are each at
/// most 32 octets).
pub const max_report_len = 256;

/// A user's secret: the password, or the key already localized to one engine.
pub const Secret = union(enum) {
    password: []const u8,
    /// Requires `ReceiverUser.Spec.engine_id`. The privacy key may be given at
    /// its full length (AES-192/256 already extended).
    localized_key: []const u8,
};

pub const UserError = usm.KeyDerivationError || error{
    /// The user name exceeds 32 octets.
    BadUserName,
    /// `engine_id` is not 5..32 octets.
    BadEngineId,
    /// The level needs a secret that was left empty.
    MissingCredentials,
    /// A localized key without an `engine_id`, or of the wrong length.
    BadLocalizedKey,
};

/// One entry of the receiver's user table (RFC 3414 usmUserTable). Holds
/// password-derived keys, not the passwords; call `wipe` when done with it.
pub const ReceiverUser = struct {
    /// Borrowed; must outlive the receiver.
    name: []const u8,
    level: SecurityLevel,
    auth_protocol: usm.AuthProtocol,
    priv_protocol: priv.PrivProtocol,
    engine_id_buf: [max_engine_id_len]u8,
    /// 0 = any engine.
    engine_id_len: u8,
    /// `Ku`, or the localized key when `auth_localized`.
    auth_key: [usm.max_key_len]u8,
    auth_len: u8,
    auth_localized: bool,
    priv_key: [usm.max_key_len]u8,
    priv_len: u8,
    priv_localized: bool,

    pub const Spec = struct {
        name: []const u8,
        level: SecurityLevel = .no_auth_no_priv,
        auth_protocol: usm.AuthProtocol = .hmac_sha1,
        auth: Secret = .{ .password = "" },
        priv_protocol: priv.PrivProtocol = .aes128_cfb,
        priv: Secret = .{ .password = "" },
        /// Accept this user only from this engine id. For a Trap that is the
        /// sender's id, for an Inform the receiver's own. Null accepts any
        /// engine whose message the keys authenticate.
        engine_id: ?[]const u8 = null,
    };

    /// Fill `u` from `spec`. A password is turned into `Ku` here (1 MiB of
    /// hashing each); nothing keeps the password.
    // secret-api-ok: `spec` holds slices (a by-value copy copies pointers only); passwords are hashed by the burned `usm.passwordToUserKey`, and a localized key is copied straight from the caller's slice into `u`, never through a local.
    pub fn init(u: *ReceiverUser, spec: Spec) UserError!void {
        if (spec.name.len > v3client.max_user_name_len) return error.BadUserName;
        u.* = .{
            .name = spec.name,
            .level = spec.level,
            .auth_protocol = spec.auth_protocol,
            .priv_protocol = spec.priv_protocol,
            .engine_id_buf = @splat(0),
            .engine_id_len = 0,
            .auth_key = @splat(0),
            .auth_len = 0,
            .auth_localized = false,
            .priv_key = @splat(0),
            .priv_len = 0,
            .priv_localized = false,
        };
        errdefer u.wipe();
        if (spec.engine_id) |id| {
            if (id.len < min_engine_id_len or id.len > max_engine_id_len) return error.BadEngineId;
            @memcpy(u.engine_id_buf[0..id.len], id);
            u.engine_id_len = @intCast(id.len);
        }
        if (spec.level.hasAuth()) switch (spec.auth) {
            .password => |p| {
                if (p.len == 0) return error.MissingCredentials;
                const k = try usm.passwordToUserKey(spec.auth_protocol, p, &u.auth_key);
                u.auth_len = @intCast(k.len);
            },
            .localized_key => |k| {
                if (spec.engine_id == null or k.len != spec.auth_protocol.keyLen()) return error.BadLocalizedKey;
                @memcpy(u.auth_key[0..k.len], k);
                u.auth_len = @intCast(k.len);
                u.auth_localized = true;
            },
        };
        if (spec.level.hasPriv()) switch (spec.priv) {
            .password => |p| {
                if (p.len == 0) return error.MissingCredentials;
                // RFC 3414 §2.6: the privacy password is hashed with the AUTH protocol.
                const k = try usm.passwordToUserKey(spec.auth_protocol, p, &u.priv_key);
                u.priv_len = @intCast(k.len);
            },
            .localized_key => |k| {
                if (spec.engine_id == null or k.len < spec.priv_protocol.keyLen() or k.len > usm.max_key_len)
                    return error.BadLocalizedKey;
                @memcpy(u.priv_key[0..k.len], k);
                u.priv_len = @intCast(k.len);
                u.priv_localized = true;
            },
        };
    }

    pub fn wipe(u: *ReceiverUser) void {
        std.crypto.secureZero(u8, &u.auth_key);
        std.crypto.secureZero(u8, &u.priv_key);
        u.auth_len = 0;
        u.priv_len = 0;
    }

    fn engineId(u: *const ReceiverUser) []const u8 {
        return u.engine_id_buf[0..u.engine_id_len];
    }

    /// Localize the auth key to `engine_id` into `out`; returns its length.
    fn authKeyFor(u: *const ReceiverUser, engine_id: []const u8, out: *[usm.max_key_len]u8) usize {
        if (u.auth_localized) {
            @memcpy(out[0..u.auth_len], u.auth_key[0..u.auth_len]);
            return u.auth_len;
        }
        return usm.localizeKey(u.auth_protocol, u.auth_key[0..u.auth_len], engine_id, out).len;
    }

    /// Localize (and, for AES-192/256, extend) the privacy key into `out`.
    fn privKeyFor(u: *const ReceiverUser, engine_id: []const u8, out: *[usm.max_key_len]u8) usm.ExtendError!usize {
        if (u.priv_localized) {
            @memcpy(out[0..u.priv_len], u.priv_key[0..u.priv_len]);
            return u.priv_len;
        }
        const k = usm.localizeKey(u.auth_protocol, u.priv_key[0..u.priv_len], engine_id, out);
        const how = u.priv_protocol.extension() orelse return k.len;
        return (try usm.extendLocalizedKey(u.auth_protocol, how, engine_id, out, k.len, u.priv_protocol.keyLen())).len;
    }
};

/// What the receiver remembers of one authoritative engine and user: the
/// localized keys and, for a trap sender, its clock (an authenticated inform
/// takes a slot too, for our own engine id). The caller owns the array (its length bounds the memory);
/// the least recently used slot is evicted. Start with `.empty`.
pub const EngineSlot = struct {
    /// Last use; 0 = free.
    stamp: u64,
    user: usize,
    id_buf: [max_engine_id_len]u8,
    id_len: u8,
    /// The newest boots/time received from a trap sender.
    clock: timewin.EngineTimeState,
    /// Our clock when `clock` was taken.
    latched_at: LocalClock,
    auth_key: [usm.max_key_len]u8,
    auth_len: u8,
    priv_key: [usm.max_key_len]u8,
    /// 0 = not derived yet (or a user without privacy).
    priv_len: u8,

    pub const empty: EngineSlot = .{
        .stamp = 0,
        .user = 0,
        .id_buf = @splat(0),
        .id_len = 0,
        .clock = .{ .engine_boots = 0, .engine_time = 0, .latest_received_engine_time = 0 },
        .latched_at = .{ .boots = 0, .time = 0 },
        .auth_key = @splat(0),
        .auth_len = 0,
        .priv_key = @splat(0),
        .priv_len = 0,
    };

    pub fn wipe(s: *EngineSlot) void {
        std.crypto.secureZero(u8, &s.auth_key);
        std.crypto.secureZero(u8, &s.priv_key);
        s.* = .empty;
    }
};

/// Our engine's `snmpEngineBoots` and `snmpEngineTime` at the moment of a call.
/// The caller keeps them (RFC 3414 §2.2.2: boots persisted and incremented at
/// every restart).
pub const LocalClock = struct {
    boots: u32,
    time: u32,

    /// Seconds from `then` to this clock, never more than what is known: after
    /// a restart the `time` since it, and 0 when the clock stepped back.
    fn secondsSince(now: LocalClock, then: LocalClock) u32 {
        if (now.boots > then.boots) return now.time;
        if (now.boots < then.boots) return 0;
        return now.time -| then.time;
    }
};

/// Why a message produced no notification.
pub const Reason = enum {
    unknown_engine_id,
    unknown_user,
    unsupported_sec_level,
    wrong_digest,
    not_in_time_window,
    decryption_error,
    /// Authentic, but not an SNMPv2-Trap or InformRequest. No Report.
    not_a_notification,

    fn statsArc(r: Reason) ?u32 {
        return switch (r) {
            .unsupported_sec_level => 1,
            .not_in_time_window => 2,
            .unknown_user => 3,
            .unknown_engine_id => 4,
            .wrong_digest => 5,
            .decryption_error => 6,
            .not_a_notification => null,
        };
    }
};

pub const Kind = enum { trap, inform };

/// A notification that passed every check. Slices borrow the datagram or the
/// receiver's buffers and are valid until the next `receive`.
pub const Received = struct {
    kind: Kind,
    user_name: []const u8,
    level: SecurityLevel,
    /// The authoritative engine id: the sender's for a trap, ours for an inform.
    engine_id: []const u8,
    context_engine_id: []const u8,
    context_name: []const u8,
    msg_id: i32,
    request_id: i32,
    /// The first two are conventionally `sysUpTime.0` and `snmpTrapOID.0`.
    varbinds: message.VarBindList,
    /// Trap: the sender's clock was not known before this message (first from
    /// this engine for this user, or after eviction, or `noAuthNoPriv`), so it
    /// may be a replay of an old capture. Always false for an inform.
    first_contact: bool,
    /// The Response to send back to an inform; null for a trap, or when the
    /// Response would exceed the sender's msgMaxSize.
    reply: ?[]const u8,

    pub fn sysUpTime(r: Received) ?u32 {
        return receiver.sysUpTimeOf(r.varbinds);
    }

    pub fn snmpTrapOid(r: Received) ?Oid {
        return receiver.snmpTrapOidOf(r.varbinds);
    }
};

pub const Rejected = struct {
    reason: Reason,
    /// The Report to send back, when the message asked for one.
    reply: ?[]const u8,
};

pub const Result = union(enum) {
    notification: Received,
    rejected: Rejected,
};

pub const InitError = error{
    /// `engine_id` is not 5..32 octets.
    BadEngineId,
    /// `cache` is empty.
    NoEngineCache,
    /// A user has `authPriv` and `salt_seed` is null (its informs could not be
    /// answered).
    SaltSeedRequired,
};

pub const ReceiveError = v3.DecodeError || usm.DecodeError || error{
    /// The datagram is longer than `v3client.max_message_len`.
    MessageTooLarge,
};

/// About 256 KiB (four message buffers) and returned by value: keep it in
/// static or heap storage where stacks are small. One task at a time.
pub const V3Receiver = struct {
    users: []const ReceiverUser,
    cache: []EngineSlot,
    engine_id_buf: [max_engine_id_len]u8,
    engine_id_len: u8,
    salt_source: priv.SaltSource,
    tick: u64 = 0,
    /// usmStats counters, by their object number 1..6 (index 0 unused).
    stats: [7]u32 = @splat(0),
    plain_buf: [max_message_len]u8 = undefined,
    scoped_buf: [max_message_len]u8 = undefined,
    cipher_buf: [max_message_len]u8 = undefined,
    reply_buf: [max_message_len]u8 = undefined,

    pub const Options = struct {
        /// The user table; borrowed. Call `flush` after changing it (cached
        /// keys are found by the user's position).
        /// The first entry whose name and engine id fit is the user: put an
        /// entry bound to an engine before one of the same name for any engine.
        users: []const ReceiverUser,
        /// Memory for trap senders; borrowed, at least one slot.
        cache: []EngineSlot,
        /// Our own snmpEngineID (5..32 octets), for informs and Reports.
        engine_id: []const u8,
        /// Starting value of the privacy-salt counter, see `v3client.SaltSeed`.
        salt_seed: ?v3client.SaltSeed = null,
    };

    pub fn init(options: Options) InitError!V3Receiver {
        const id = options.engine_id;
        if (id.len < min_engine_id_len or id.len > max_engine_id_len) return error.BadEngineId;
        if (options.cache.len == 0) return error.NoEngineCache;
        for (options.users) |*u| {
            if (u.level.hasPriv() and options.salt_seed == null) return error.SaltSeedRequired;
        }
        for (options.cache) |*s| s.* = .empty;
        var rx: V3Receiver = .{
            .users = options.users,
            .cache = options.cache,
            .engine_id_buf = @splat(0),
            .engine_id_len = @intCast(id.len),
            .salt_source = priv.SaltSource.counter(if (options.salt_seed) |s| switch (s) {
                .csprng, .fixed_for_test => |v| v,
            } else 0),
        };
        @memcpy(rx.engine_id_buf[0..id.len], id);
        return rx;
    }

    pub fn engineId(rx: *const V3Receiver) []const u8 {
        return rx.engine_id_buf[0..rx.engine_id_len];
    }

    /// Forget every trap sender (wipes the cached keys).
    pub fn flush(rx: *V3Receiver) void {
        for (rx.cache) |*s| s.wipe();
    }

    /// Facts of the message being processed, needed to build a Report.
    const Ctx = struct {
        msg_id: i32,
        reportable: bool,
        foreign: bool,
        user_name: []const u8,
        request_id: i32,
        clock: LocalClock,
    };

    /// Process one datagram. Malformed bytes are a typed error and nothing
    /// else; an intelligible message that fails a check is `.rejected`.
    pub fn receive(rx: *V3Receiver, datagram: []const u8, clock: LocalClock) ReceiveError!Result {
        if (datagram.len > max_message_len) return error.MessageTooLarge;
        const m = try v3.decode(datagram);
        const params = try usm.parse(m.security_parameters);

        const engine_id = params.engine_id;
        const own = std.mem.eql(u8, engine_id, rx.engineId());
        var ctx: Ctx = .{
            .msg_id = m.header.msg_id,
            .reportable = m.header.flags.reportable,
            .foreign = !own,
            .user_name = params.user_name,
            .request_id = switch (m.data) {
                .plaintext => |s| requestIdOf(s.pdu),
                .encrypted => 0,
            },
            .clock = clock,
        };
        if (engine_id.len < min_engine_id_len or engine_id.len > max_engine_id_len)
            return rx.reject(&ctx, .unknown_engine_id, null);

        const user_index = for (rx.users, 0..) |*u, i| {
            if (!std.mem.eql(u8, u.name, params.user_name)) continue;
            if (u.engine_id_len != 0 and !std.mem.eql(u8, u.engineId(), engine_id)) continue;
            break i;
        } else return rx.reject(&ctx, .unknown_user, null);
        const user = &rx.users[user_index];

        const level: SecurityLevel = if (m.header.flags.priv)
            .auth_priv
        else if (m.header.flags.auth)
            .auth_no_priv
        else
            .no_auth_no_priv;
        if (level != user.level) return rx.reject(&ctx, .unsupported_sec_level, null);

        const slot: ?*EngineSlot = if (!level.hasAuth()) null else rx.lookup(engine_id, user_index);

        var auth_key: [usm.max_key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &auth_key);
        var auth_len: usize = 0;
        var clock_state: timewin.EngineTimeState = undefined;
        var latched_at = clock;
        if (level.hasAuth()) {
            if (slot) |s| {
                auth_len = s.auth_len;
                @memcpy(auth_key[0..auth_len], s.auth_key[0..auth_len]);
            } else auth_len = user.authKeyFor(engine_id, &auth_key);
            usm.verify(user.auth_protocol, auth_key[0..auth_len], datagram, params) catch
                return rx.reject(&ctx, .wrong_digest, null);

            // The time window, on a copy: it is latched only for this
            // authenticated message.
            if (own) {
                clock_state = .init(clock.boots, clock.time);
                timewin.checkTimeWindow(.authoritative, &clock_state, params.engine_boots, params.engine_time) catch
                    return rx.reject(&ctx, .not_in_time_window, .{ .protocol = user.auth_protocol, .key = auth_key[0..auth_len] });
            } else {
                clock_state = if (slot) |s| s.clock else .init(params.engine_boots, params.engine_time);
                if (slot) |s| timewin.advance(&clock_state, clock.secondsSince(s.latched_at));
                timewin.checkTimeWindow(.non_authoritative, &clock_state, params.engine_boots, params.engine_time) catch
                    return rx.reject(&ctx, .not_in_time_window, null);
                // Not newer than what we had: the estimate is not stored, the
                // slot keeps its time and the moment it was taken.
                if (slot) |s| if (clock_state.engine_boots == s.clock.engine_boots and
                    clock_state.latest_received_engine_time == s.clock.latest_received_engine_time)
                {
                    clock_state = s.clock;
                    latched_at = s.latched_at;
                };
            }
        }

        // Authentic: remember the sender (never for noAuthNoPriv).
        var cached: ?*EngineSlot = slot;
        if (level.hasAuth()) {
            const s = slot orelse rx.evict(engine_id, user_index, auth_key[0..auth_len]);
            // Our own clock is the caller's; the slot's is for trap senders.
            s.clock = clock_state;
            s.latched_at = latched_at;
            rx.tick += 1;
            s.stamp = rx.tick;
            cached = s;
        }

        var priv_key: [usm.max_key_len]u8 = undefined;
        defer std.crypto.secureZero(u8, &priv_key);
        var priv_len: usize = 0;
        const scoped: v3.ScopedPdu = switch (m.data) {
            .plaintext => |s| s,
            .encrypted => |bytes| d: {
                if (cached) |s| if (s.priv_len != 0) {
                    priv_len = s.priv_len;
                    @memcpy(priv_key[0..priv_len], s.priv_key[0..priv_len]);
                };
                if (priv_len == 0) {
                    priv_len = user.privKeyFor(engine_id, &priv_key) catch
                        return rx.reject(&ctx, .decryption_error, null);
                    if (cached) |s| {
                        @memcpy(s.priv_key[0..priv_len], priv_key[0..priv_len]);
                        s.priv_len = @intCast(priv_len);
                    }
                }
                break :d priv.decryptScopedPdu(
                    user.priv_protocol,
                    priv_key[0..priv_len],
                    params.engine_boots,
                    params.engine_time,
                    params.priv_params,
                    bytes,
                    &rx.plain_buf,
                ) catch return rx.reject(&ctx, .decryption_error, null);
            },
        };
        ctx.request_id = requestIdOf(scoped.pdu);

        const kind: Kind, const body: message.BasicPdu = switch (scoped.pdu) {
            .trap_v2 => |b| .{ .trap, b },
            .inform_request => |b| .{ .inform, b },
            // A foreign engine asking anything else wants our id.
            else => return rx.reject(&ctx, if (!own and ctx.reportable) .unknown_engine_id else .not_a_notification, null),
        };
        // We are not authoritative for an inform naming someone else.
        if (kind == .inform and !own) return rx.reject(&ctx, .unknown_engine_id, null);

        const reply: ?[]const u8 = if (kind == .inform)
            rx.buildResponse(.{
                .user = user,
                .level = level,
                .msg_id = m.header.msg_id,
                .msg_max_size = m.header.msg_max_size,
                .clock = clock,
                .context_engine_id = scoped.context_engine_id,
                .context_name = scoped.context_name,
                .body = body,
                .auth_key = auth_key[0..auth_len],
                .priv_key = priv_key[0..priv_len],
            })
        else
            null;

        return .{ .notification = .{
            .kind = kind,
            .user_name = params.user_name,
            .level = level,
            .engine_id = engine_id,
            .context_engine_id = scoped.context_engine_id,
            .context_name = scoped.context_name,
            .msg_id = m.header.msg_id,
            .request_id = body.request_id,
            .varbinds = body.varbinds,
            .first_contact = !own and slot == null,
            .reply = reply,
        } };
    }

    fn requestIdOf(pdu: message.Pdu) i32 {
        return switch (pdu) {
            .trap_v1 => 0,
            inline else => |b| b.request_id,
        };
    }

    fn lookup(rx: *V3Receiver, engine_id: []const u8, user_index: usize) ?*EngineSlot {
        for (rx.cache) |*s| {
            if (s.stamp != 0 and s.user == user_index and std.mem.eql(u8, s.id_buf[0..s.id_len], engine_id)) return s;
        }
        return null;
    }

    /// Take the least recently used slot (a free one first) for a new sender.
    fn evict(rx: *V3Receiver, engine_id: []const u8, user_index: usize, auth_key: []const u8) *EngineSlot {
        var victim = &rx.cache[0];
        for (rx.cache[1..]) |*s| {
            if (s.stamp < victim.stamp) victim = s;
        }
        victim.wipe();
        victim.user = user_index;
        victim.id_len = @intCast(engine_id.len);
        @memcpy(victim.id_buf[0..engine_id.len], engine_id);
        victim.auth_len = @intCast(auth_key.len);
        @memcpy(victim.auth_key[0..auth_key.len], auth_key);
        return victim;
    }

    const Signer = struct {
        protocol: usm.AuthProtocol,
        key: []const u8,
    };

    /// Count the failure and, if the sender asked, build the Report. A sender
    /// that named an engine which is not ours and wants a Report learns our id
    /// (RFC 3414 §3.2 step 3 comes before every other check).
    fn reject(rx: *V3Receiver, ctx: *const Ctx, found: Reason, signer: ?Signer) Result {
        const reason: Reason = if (ctx.foreign and ctx.reportable and found != .not_a_notification) .unknown_engine_id else found;
        const arc = reason.statsArc() orelse return .{ .rejected = .{ .reason = reason, .reply = null } };
        rx.stats[arc] +%= 1;
        const reply: ?[]const u8 = if (ctx.reportable)
            rx.buildReport(ctx, arc, if (reason == .not_in_time_window) signer else null)
        else
            null;
        return .{ .rejected = .{ .reason = reason, .reply = reply } };
    }

    fn buildReport(rx: *V3Receiver, ctx: *const Ctx, arc: u32, signer: ?Signer) ?[]const u8 {
        const name = Oid.fromSlice(&(report.usm_stats_prefix ++ [_]u32{ arc, 0 })) catch return null;
        const vbs = [_]message.VarBind{.{ .name = name, .value = .{ .counter32 = rx.stats[arc] } }};
        const zeros: [usm.max_digest_len]u8 = @splat(0);
        var sp_buf: [160]u8 = undefined;
        const sp = usm.encode(&sp_buf, .{
            .engine_id = rx.engineId(),
            .engine_boots = ctx.clock.boots,
            .engine_time = ctx.clock.time,
            .user_name = ctx.user_name[0..@min(ctx.user_name.len, v3client.max_user_name_len)],
            .auth_params = if (signer) |s| zeros[0..s.protocol.digestLen()] else &.{},
            .priv_params = &.{},
        }) catch return null;
        const wire = v3.encode(rx.reply_buf[0..max_report_len], .{
            .msg_id = ctx.msg_id,
            .msg_max_size = max_message_len,
            .flags = .{ .auth = signer != null },
            .security_parameters = sp,
            .context_engine_id = rx.engineId(),
            .pdu = .{ .type = .report, .request_id = ctx.request_id, .varbinds = &vbs },
        }) catch return null;
        const out = rx.reply_buf[max_report_len - wire.len .. max_report_len];
        if (signer) |s| sign(out, s) catch return null;
        return out;
    }

    fn sign(out: []u8, signer: Signer) !void {
        const sent = try v3.decode(out);
        const params = try usm.parse(sent.security_parameters);
        const off = usm.authOffsetFor(signer.protocol, out, params) orelse return error.BadAuthParams;
        try usm.sign(signer.protocol, signer.key, out, off);
    }

    const ResponseParams = struct {
        user: *const ReceiverUser,
        level: SecurityLevel,
        msg_id: i32,
        msg_max_size: i32,
        clock: LocalClock,
        context_engine_id: []const u8,
        context_name: []const u8,
        body: message.BasicPdu,
        auth_key: []const u8,
        priv_key: []const u8,
    };

    /// The Response of RFC 3416 §4.2.7 (same request-id and variable-bindings,
    /// no error) at the inform's security level, with our engine authoritative.
    /// Null when it cannot be built or is too large for the sender.
    fn buildResponse(rx: *V3Receiver, p: ResponseParams) ?[]const u8 {
        var e = ber.Encoder.init(&rx.scoped_buf);
        encodeScopedResponse(&e, p) catch return null;
        const scoped = e.encoded();

        const zeros: [usm.max_digest_len]u8 = @splat(0);
        const auth: []const u8 = if (p.level.hasAuth()) zeros[0..p.user.auth_protocol.digestLen()] else &.{};
        var data = scoped;
        var salt: [8]u8 = undefined;
        var salt_slice: []const u8 = &.{};
        if (p.level.hasPriv()) {
            const enc = priv.encrypt(p.user.priv_protocol, p.priv_key, p.clock.boots, p.clock.time, &rx.salt_source, scoped, &rx.cipher_buf) catch return null;
            data = enc.ciphertext;
            salt = enc.salt;
            salt_slice = &salt;
        }
        var sp_buf: [160]u8 = undefined;
        const sp = usm.encode(&sp_buf, .{
            .engine_id = rx.engineId(),
            .engine_boots = p.clock.boots,
            .engine_time = p.clock.time,
            .user_name = p.user.name,
            .auth_params = auth,
            .priv_params = salt_slice,
        }) catch return null;

        var w = ber.Encoder.init(&rx.reply_buf);
        encodeResponseMessage(&w, p, sp, data) catch return null;
        const len = w.encoded().len;
        if (len > p.msg_max_size) return null;
        const out = rx.reply_buf[rx.reply_buf.len - len ..];
        if (p.level.hasAuth()) sign(out, .{ .protocol = p.user.auth_protocol, .key = p.auth_key }) catch return null;
        return out;
    }

    fn encodeScopedResponse(e: *ber.Encoder, p: ResponseParams) message.EncodeError!void {
        const list = e.len();
        try e.prependBytes(p.body.varbinds.bytes);
        try e.wrap(ber.tag.sequence, list);
        try e.prependInteger(ber.tag.integer, 0);
        try e.prependInteger(ber.tag.integer, 0);
        try e.prependInteger(ber.tag.integer, p.body.request_id);
        try e.wrap(@backingInt(message.PduType.response), list);
        try e.prependTlv(ber.tag.octet_string, p.context_name);
        try e.prependTlv(ber.tag.octet_string, p.context_engine_id);
        try e.wrap(ber.tag.sequence, 0);
    }

    fn encodeResponseMessage(e: *ber.Encoder, p: ResponseParams, sp: []const u8, data: []const u8) message.EncodeError!void {
        // msgData: the encryptedPDU OCTET STRING, or the ScopedPDU as it is.
        if (p.level.hasPriv()) try e.prependTlv(ber.tag.octet_string, data) else try e.prependBytes(data);
        try v3.prependEnvelope(e, p.msg_id, max_message_len, .{ .auth = p.level.hasAuth(), .priv = p.level.hasPriv() }, v3.security_model_usm, sp);
    }
};

test {
    _ = @import("v3receiver_test.zig");
}
