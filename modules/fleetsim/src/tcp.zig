// SPDX-License-Identifier: MIT

//! The **only** part of this module that knows what a socket is.
//!
//! The fleet core is pure: a harness feeds it bytes and reads bytes back. That
//! is what makes it deterministic and what makes 1000 nodes affordable. But a
//! simulator nobody can point a real master at is a toy, so this file binds a
//! node to a real listener: bytes off the socket go in through
//! `Fleet.submitStream`, simulated time advances from the monotonic clock, and
//! whatever the fleet puts in `outbound()` for that node goes back out.
//!
//! Deliberately small and still deliberately single-threaded. Two shapes:
//!
//!  - `serveTcp` / `serveUdp` — one node, one peer at a time. The smallest
//!    thing that can be pointed at a real master.
//!  - `serveTcpMulti` — several listeners and several peers at once, over one
//!    `poll(2)` readiness loop. Still one thread, still no per-node thread,
//!    still not one clock read inside the fleet: the loop reads the monotonic
//!    clock exactly where the single-peer version does, at the top, and hands
//!    the fleet an injected `Time`. Concurrency here is a *readiness set*, not
//!    a thread pool — which is the only way to add it without moving I/O into
//!    the core.

const std = @import("std");
const clock_lib = @import("clock");
const fleet_mod = @import("fleet.zig");
const node_mod = @import("node.zig");

// Skip diagnostics are opt-in: `zig build test` must be silent on
// success (any stderr triggers the build runner's `failed command:`
// line even when the step succeeded), while the skip *count* still
// shows up in the summary regardless. Set ZIG_LIBS_VERBOSE_SKIP to any
// non-empty value to see the reasons. (std.posix.getenv doesn't exist
// in 0.16 — std.testing.environ + Environ.getPosix is the repo's
// existing env-read pattern for tests, see netconf's `envVar`.)
const testkit = @import("testkit");
const verboseSkip = testkit.verboseSkip;

const Fleet = fleet_mod.Fleet;
const NodeId = node_mod.NodeId;
const Time = node_mod.Time;

pub const Options = struct {
    /// How long a read may block before the fleet is advanced anyway, so
    /// unsolicited traffic and protocol timers still happen on an idle link.
    idle_ms: u32 = 200,
    /// Stop after this much real time. Zero means "until the peer closes".
    run_ms: u64 = 0,
    /// Stop once this many inbound frames have been served. Zero means "no
    /// limit". Useful in tests, which want to end deterministically.
    max_frames: usize = 0,
    read_buf: usize = 8192,
    /// How many peers to serve one after another. A master that reconnects per
    /// operation (and a port scanner that connects and hangs up) both need more
    /// than one.
    max_sessions: usize = 1,
};

pub const Report = struct {
    connected: bool = false,
    bytes_in: usize = 0,
    bytes_out: usize = 0,
    frames_in: usize = 0,
    frames_out: usize = 0,
    /// Peers served (always 1 for `serveTcpOn`).
    sessions: usize = 0,
    /// Real milliseconds the session lasted.
    duration_ms: u64 = 0,
};

pub const Error = error{
    BindFailed,
    NoPeer,
    /// A blocking wait was canceled through the `std.Io` cancellation
    /// protocol (`Future.cancel`) — the bind/listen that opens the socket, an
    /// accept/read-readiness poll, or a UDP `receiveTimeout`/`send`. Surfaced instead of an ordinary idle round
    /// (or a silently truncated flush) so a caller shutting a session down
    /// can tell its own cancellation from "nothing arrived yet".
    Canceled,
} || fleet_mod.Error;

/// Monotonic milliseconds. The one place real time enters this module.
pub fn nowMs() u64 {
    return clock_lib.monotonicNs() / std.time.ns_per_ms;
}

/// `Io.checkCancel` acknowledges the request and reports it exactly once;
/// the answer has to be converted into an error right here, not asked for
/// again.
fn checkCanceled(io: std.Io) error{Canceled}!void {
    io.checkCancel() catch return error.Canceled;
}

/// `IpAddress.ListenError` and `BindError` both end in `Io.Cancelable`: a
/// cancel that lands before the socket exists is reported by the bind/listen
/// call itself (its `Syscall.start`). All three entry points used to rename it
/// `BindFailed`, telling a caller that canceled a session on its way up that
/// the port was unavailable. Measured: full-gate attempt 5,
/// `serveUdp` -> `expected error.Canceled, found error.BindFailed`.
fn bindFailure(err: anyerror) error{ Canceled, BindFailed } {
    return if (err == error.Canceled) error.Canceled else error.BindFailed;
}

/// Distinguish a canceled wait from a genuine read/write failure using the
/// concrete `Stream.Reader`/`Stream.Writer`'s out-of-band `err` field —
/// `Io.Reader.Error`/`Io.Writer.Error` are exactly `{ReadFailed, EndOfStream}`
/// / `{WriteFailed}` and cannot carry `Canceled` themselves.
fn readCanceled(reader: *const std.Io.net.Stream.Reader) bool {
    return if (reader.err) |e| e == error.Canceled else false;
}

fn writeCanceled(writer: *const std.Io.net.Stream.Writer) bool {
    return if (writer.err) |e| e == error.Canceled else false;
}

/// The TCP data-transfer read, shared by `serveTcpOn` and `serveTcpMulti`.
/// Unlike `readable`'s raw `poll`, this is a genuine blocking `std.Io` call
/// (`Io.Reader.readVec` reaches the network only once its own buffer is
/// exhausted, at `net.zig`'s `readVec` → `io.vtable.netRead`), so it *is* a
/// real cancellation point and needs the `err`-field recovery, not a
/// `checkCancel` call. `0` means "stop the session" either way — end of
/// stream or an ordinary failure — matching this file's existing convention;
/// only a cancel gets a different exit, so the caller can tell it apart from
/// the peer just going away.
fn readData(reader: *std.Io.net.Stream.Reader, vec: [][]u8) error{Canceled}!usize {
    return reader.interface.readVec(vec) catch |e| switch (e) {
        error.EndOfStream => 0,
        error.ReadFailed => if (readCanceled(reader)) return error.Canceled else 0,
    };
}

/// The TCP data-transfer write, shared by `flush` and `writeTo`. `true` on
/// success; `false` on an ordinary failure, preserving each caller's existing
/// "stop and keep what was already sent" behavior; `error.Canceled` when the
/// wait was canceled, which must not be mistaken for either.
fn writeAllChecked(writer: *std.Io.net.Stream.Writer, bytes: []const u8) error{Canceled}!bool {
    writer.interface.writeAll(bytes) catch {
        if (writeCanceled(writer)) return error.Canceled;
        return false;
    };
    return true;
}

/// True when the fd has something to read, false when the wait elapsed with
/// nothing there.
///
/// `std.posix.poll` is not a `std.Io` cancellation point: it retries on
/// `EINTR`, and a thread parked in it is never signalled by `Threaded` at
/// all, so the wait runs to its full `ms` regardless of a pending
/// `Future.cancel` — which would otherwise come back as an ordinary "nothing
/// yet" round, leaving a caller that canceled a session polling a peer it has
/// already abandoned. `checkCanceled` recovers it on both exit paths: a poll
/// that fails outright still defers to the real read for the failure itself
/// (unchanged from before), but not before a cancel gets its turn.
/// `poll(2)` takes a SIGNED millisecond timeout, and a negative one means
/// "block forever". A bare `@intCast` from the `u32` these options carry
/// therefore panics above 2^31 ms (~24.8 days) in Debug and ReleaseSafe, and
/// in ReleaseFast silently becomes an infinite wait -- from an option value a
/// caller may set to "run for a month" without doing anything wrong. Measured
/// `readable(io, fd, 3_000_000_000)` -> `panic: integer does not
/// fit in destination type`. Saturating is the honest answer; a 24-day poll
/// round is already indistinguishable from forever.
fn pollTimeout(ms: u32) i32 {
    return @intCast(@min(ms, @as(u32, std.math.maxInt(i32))));
}

fn readable(io: std.Io, handle: std.posix.fd_t, ms: u32) error{Canceled}!bool {
    var fds = [_]std.posix.pollfd{.{ .fd = handle, .events = std.posix.POLL.IN, .revents = 0 }};
    const n = std.posix.poll(&fds, pollTimeout(ms)) catch {
        try checkCanceled(io);
        return true;
    };
    if (n != 0) return true;
    try checkCanceled(io);
    return false;
}

/// Bind `address`, accept one TCP peer, and drive `node` from it until the peer
/// closes or a limit in `opts` is reached.
///
/// The caller owns `gpa` (used only for the read buffer) and the fleet. Nothing
/// else in this module allocates while a session is running.
pub fn serveTcp(
    gpa: std.mem.Allocator,
    io: std.Io,
    fleet: *Fleet,
    node: NodeId,
    address: std.Io.net.IpAddress,
    opts: Options,
) !Report {
    var listener = address.listen(io, .{ .reuse_address = true }) catch |e| return bindFailure(e);
    defer listener.socket.close(io);

    var total = Report{};
    const start = nowMs();
    var session: usize = 0;
    while (session < @max(opts.max_sessions, 1)) : (session += 1) {
        const elapsed = nowMs() - start;
        if (opts.run_ms != 0 and elapsed >= opts.run_ms) break;
        // Bound the accept too, or a `run_ms` budget means nothing: `accept(2)`
        // blocks forever on a quiet listener.
        if (opts.run_ms != 0) {
            const budget: u32 = @intCast(@min(opts.run_ms - elapsed, @as(u64, std.math.maxInt(u32))));
            if (!try readable(io, listener.socket.handle, budget)) {
                if (total.connected) break;
                return error.NoPeer;
            }
        }
        const one = serveTcpOn(gpa, io, fleet, node, &listener, opts) catch |e| switch (e) {
            error.NoPeer => if (total.connected) break else return e,
            else => return e,
        };
        total.connected = total.connected or one.connected;
        total.bytes_in += one.bytes_in;
        total.bytes_out += one.bytes_out;
        total.frames_in += one.frames_in;
        total.frames_out += one.frames_out;
        total.sessions += 1;
    }
    total.duration_ms = nowMs() - start;
    return total;
}

/// Same, on a listener the caller already owns (so a test can print the port it
/// actually got before a peer connects).
pub fn serveTcpOn(
    gpa: std.mem.Allocator,
    io: std.Io,
    fleet: *Fleet,
    node: NodeId,
    listener: anytype,
    opts: Options,
) !Report {
    var report = Report{};
    // `AcceptError` ends in `Io.Cancelable`, so folding it into `NoPeer` throws
    // a cancelation away -- and `serveTcp` turns `NoPeer` into a normal
    // `Report` once a session has connected, so a caller that cancelled a
    // shutdown was handed success. `Threaded.checkCancel` reports `.canceling`
    // only once, so nothing recovers it on a later round either.
    const stream = listener.accept(io) catch |e| switch (e) {
        error.Canceled => return error.Canceled,
        else => return error.NoPeer,
    };
    defer stream.close(io);
    report.connected = true;
    report.sessions = 1;
    fleet.origin_seq += 1;
    const session = fleet.origin_seq;

    const buf = try gpa.alloc(u8, opts.read_buf);
    defer gpa.free(buf);
    const rbuf = try gpa.alloc(u8, opts.read_buf);
    defer gpa.free(rbuf);
    const wbuf = try gpa.alloc(u8, opts.read_buf);
    defer gpa.free(wbuf);

    // Pairing a Reader and a Writer on the same stream is safe: each keeps its
    // own copy of the two-word `Stream` and its own buffer. The `Stream.Reader`
    // "stops writes reaching the wire" hazard noted in
    // `modules/bacnet/src/sc_interop.zig` does not reproduce — the regression
    // test at the end of this file pins it.
    var reader = stream.reader(io, rbuf);
    var writer = stream.writer(io, wbuf);
    const r = &reader.interface;

    const start = nowMs();
    // A carry buffer for a frame split across two reads.
    var carry: usize = 0;

    while (true) {
        const real = nowMs();
        const t: Time = real - start;
        if (opts.run_ms != 0 and t >= opts.run_ms) break;
        if (opts.max_frames != 0 and report.frames_in >= opts.max_frames) break;

        if (r.bufferedLen() == 0 and !try readable(io, stream.socket.handle, opts.idle_ms)) {
            // Idle: still advance so timers and unsolicited traffic fire.
            _ = try fleet.advance(t);
            _ = try flush(fleet, node, session, &writer, &report);
            continue;
        }

        // `readVec`, not `readSliceShort`: the latter keeps reading until the
        // destination is FULL, which on a request/response protocol means
        // waiting for 8 KiB that the master will never send. One underlying
        // read is exactly what a framed stream wants.
        var vec: [1][]u8 = .{buf[carry..]};
        const n = try readData(&reader, &vec);
        if (n == 0) break; // peer closed, or a genuine failure
        report.bytes_in += n;
        const have = carry + n;

        fleet.origin = session;
        defer fleet.origin = 0;
        const consumed = fleet.submitStream(node, buf[0..have], t) catch |e| switch (e) {
            // Something longer than the fleet carries: drop what was read.
            error.FrameTooLarge => have,
            else => return e,
        };
        report.frames_in += 1;
        carry = have - consumed;
        if (carry != 0) {
            if (carry >= buf.len) {
                carry = 0; // a frame bigger than the read buffer: resynchronise
            } else {
                std.mem.copyForwards(u8, buf[0..carry], buf[consumed..have]);
            }
        }

        _ = try fleet.advance(t);
        _ = try flush(fleet, node, session, &writer, &report);
    }

    // One last drain so a reply produced on the way out is not lost.
    _ = try fleet.advance(nowMs() - start);
    _ = try flush(fleet, node, session, &writer, &report);
    report.duration_ms = nowMs() - start;
    return report;
}

/// Takes the concrete `Stream.Writer`, not the abstract `Io.Writer` interface
/// it embeds, so a failed `writeAll`/`flush` can be checked against its
/// out-of-band `err` field — `Io.Writer.Error` cannot carry `Canceled`.
fn flush(fleet: *Fleet, node: NodeId, session: u64, writer: *std.Io.net.Stream.Writer, report: *Report) !bool {
    var any = false;
    for (fleet.outbound(), fleet.out_origin.items) |f, origin| {
        if (f.node != node) continue;
        // A delayed reply to an earlier session's master is not this one's.
        if (origin != 0 and origin != session) continue;
        const bytes = fleet.frameBytes(f);
        if (!try writeAllChecked(writer, bytes)) return any;
        report.bytes_out += bytes.len;
        report.frames_out += 1;
        any = true;
    }
    if (any) writer.interface.flush() catch {
        if (writeCanceled(writer)) return error.Canceled;
        return any;
    };
    return any;
}

// ── several listeners, several peers, one loop ──────────────────────────────

/// One listening socket and the node behind it.
pub const Binding = struct {
    node: NodeId,
    address: std.Io.net.IpAddress,
};

pub const MultiOptions = struct {
    /// How long the readiness loop may block with nothing to do, so the fleet
    /// still advances (and its timers still fire) on a quiet link.
    idle_ms: u32 = 200,
    /// Stop after this much real time. Zero means "until every peer has hung
    /// up and at least one had connected".
    run_ms: u64 = 0,
    /// Stop once this many inbound reads have been served across all peers.
    max_frames: usize = 0,
    /// Buffer size per direction and peer. 0 ends a session at its first read.
    read_buf: usize = 8192,
    /// How many peers may be connected **at the same time**. Beyond this, a
    /// new connection is accepted and immediately closed rather than left
    /// hanging in the backlog pretending to be served.
    /// Keep it below the process's descriptor limit: above it `poll` fails on
    /// every round and the loop spins.
    max_peers: usize = 8,
};

pub const MultiReport = struct {
    /// Peers accepted over the whole run.
    peers_accepted: usize = 0,
    /// The most peers that were connected simultaneously — the number that
    /// makes "multi-peer" a claim rather than a hope.
    peak_concurrent: usize = 0,
    /// Peers refused because `max_peers` was already reached.
    peers_refused: usize = 0,
    bytes_in: usize = 0,
    bytes_out: usize = 0,
    frames_in: usize = 0,
    frames_out: usize = 0,
    duration_ms: u64 = 0,
};

const Peer = struct {
    active: bool = false,
    /// This connection's `Fleet.origin` number, never reused.
    origin: u64 = 0,
    /// Index into `bindings`, which is what maps a peer back to its node.
    binding: usize = 0,
    stream: std.Io.net.Stream = undefined,
    reader: std.Io.net.Stream.Reader = undefined,
    writer: std.Io.net.Stream.Writer = undefined,
    /// Frame-assembly buffer: bytes of a frame split across two reads.
    buf: []u8 = &.{},
    carry: usize = 0,
    /// This peer's index in `fds` for the round in progress, or `null` when it
    /// is not in the readiness set.
    ///
    /// ⚠ Load-bearing, and the reason it exists is a defect. `fds` is built
    /// from the peers active BEFORE the accept pass; a peer accepted during
    /// that pass is active by the time the read loop runs but has no entry.
    /// The read loop used to walk the peers with a running cursor into `fds`,
    /// so from the first newly-accepted peer onward every peer read someone
    /// else's `revents` -- or, for the last one, an entry never written this
    /// round, which on the first round is the allocator's fill pattern
    /// (`0xaaaa`, whose bit 3 is `POLL.ERR`). The gate then opened and the
    /// loop entered a BLOCKING read on a peer that had sent nothing.
    /// Measured before the fix: one peer that connects, stays silent and does
    /// not hang up held a `run_ms = 700` loop for 3120 ms -- it was released
    /// by the peer's disconnect, not by its own deadline, so a peer that never
    /// disconnects wedges the single thread every other master shares.
    poll_i: ?usize = null,
};

/// Bind every address in `bindings` and service all of them, and every peer on
/// them, concurrently from one thread.
///
/// The loop is: wait for readiness on the listeners and every connected peer →
/// accept what is new → read what is ready and `submitStream` it → `advance`
/// the fleet once → write `outbound()` to the peers.
///
/// A reply (whatever a node's `deliver` returned) goes to the connection whose
/// frame caused it, also when several masters spoke in the same round and also
/// when a delayed or slow link lets it leave many rounds later. When that
/// connection has closed, the reply is dropped. A frame a `tick` produced
/// (unsolicited reports, but also a protocol's deferred continuation of an
/// answer) has no asker: it goes to the peer that most recently sent something
/// to that listener, and to every peer on it when nobody has yet or that peer
/// has left. A frame the caller itself `submit`ted is treated the same way.
///
/// Everything is allocated once, before the loop: `max_peers` slots, three
/// buffers each. Nothing in the steady state allocates.
pub fn serveTcpMulti(
    gpa: std.mem.Allocator,
    io: std.Io,
    fleet: *Fleet,
    bindings: []const Binding,
    opts: MultiOptions,
) !MultiReport {
    if (bindings.len == 0) return error.NoPeer;
    for (bindings) |b| if (b.node >= fleet.nodeCount()) return error.UnknownNode;
    const max_peers = @max(opts.max_peers, 1);

    const listeners = try gpa.alloc(std.Io.net.Server, bindings.len);
    defer gpa.free(listeners);
    // One `defer` over `listeners[0..bound]`, evaluated at scope exit: a
    // half-built array must not close handles it never opened, and it must not
    // close the ones it did open twice (an `errdefer` *plus* a `defer` over the
    // whole array does exactly that, and a double close aborts).
    var bound: usize = 0;
    defer for (listeners[0..bound]) |*l| l.socket.close(io);
    while (bound < bindings.len) : (bound += 1) {
        listeners[bound] = bindings[bound].address.listen(io, .{ .reuse_address = true }) catch |e|
            return bindFailure(e);
    }

    const peers = try gpa.alloc(Peer, max_peers);
    defer gpa.free(peers);
    @memset(peers, .{});
    // Peers are closed on the normal exit path below, but the cancellation
    // campaign added early returns (`try readData`, `try flushMulti`) that
    // never reach it, and there was no `defer`. Measured: cancelling a loop
    // with one connected master leaked exactly one descriptor, so a supervisor
    // that cancels and restarts on a schedule walks into EMFILE. Registered
    // AFTER `gpa.free(peers)` so it runs BEFORE it; the normal path
    // deactivates every peer first, so nothing is closed twice.
    defer for (peers) |*p| {
        if (p.active) p.stream.close(io);
    };

    // One block for every peer's three buffers, so the steady state never
    // touches the allocator.
    const block_len = std.math.mul(usize, max_peers, std.math.mul(usize, 3, opts.read_buf) catch return error.OutOfMemory) catch return error.OutOfMemory;
    const block = try gpa.alloc(u8, block_len);
    defer gpa.free(block);

    // Which peer last spoke for each binding: where a `tick`'s frames go.
    const last_peer = try gpa.alloc(?usize, bindings.len);
    defer gpa.free(last_peer);
    @memset(last_peer, null);

    const fds = try gpa.alloc(std.posix.pollfd, bindings.len + max_peers);
    defer gpa.free(fds);

    var report = MultiReport{};
    const start = nowMs();
    var live: usize = 0;
    var ever_connected = false;

    while (true) {
        const real = nowMs();
        const t: Time = real - start;
        if (opts.run_ms != 0 and t >= opts.run_ms) break;
        if (opts.max_frames != 0 and report.frames_in >= opts.max_frames) break;
        if (opts.run_ms == 0 and ever_connected and live == 0) break;

        // Build the readiness set: every listener that could still take a peer,
        // plus every connected peer. A peer whose reader already holds decoded
        // bytes is "ready" without asking the kernel.
        var n_fds: usize = 0;
        var buffered = false;
        if (live < max_peers) {
            for (listeners) |*l| {
                fds[n_fds] = .{ .fd = l.socket.handle, .events = std.posix.POLL.IN, .revents = 0 };
                n_fds += 1;
            }
        }
        const listener_fds = n_fds;
        for (peers) |*p| {
            p.poll_i = null;
            if (!p.active) continue;
            if (p.reader.interface.bufferedLen() != 0) buffered = true;
            p.poll_i = n_fds;
            fds[n_fds] = .{ .fd = p.stream.socket.handle, .events = std.posix.POLL.IN, .revents = 0 };
            n_fds += 1;
        }

        var timeout: u32 = opts.idle_ms;
        if (opts.run_ms != 0) {
            const left = opts.run_ms - t;
            timeout = @intCast(@min(@as(u64, opts.idle_ms), left));
        }
        if (buffered) timeout = 0;
        // Same hazard as `readable` above, for a set of descriptors instead
        // of one: `poll` is not a cancellation point, so a canceled wait
        // would otherwise run to its full `timeout` and come back
        // indistinguishable from an ordinary empty round — on the timed-out
        // path (`ready == 0`) as much as on the "poll itself failed" path
        // (folded into `ready == 0` here too, since neither carries a peer to
        // blame). `checkCanceled` recovers it before the loop treats either
        // as "nothing to do this round".
        const ready = std.posix.poll(fds[0..n_fds], pollTimeout(timeout)) catch 0;
        if (ready == 0) try checkCanceled(io);

        if (ready != 0 and listener_fds != 0) {
            for (fds[0..listener_fds], 0..) |fd, i| {
                if (fd.revents & std.posix.POLL.IN == 0) continue;
                const stream = listeners[i].accept(io) catch |e| switch (e) {
                    // `catch continue` on an `AcceptError` discards a
                    // cancelation permanently -- see `serveTcpOn` above.
                    error.Canceled => return error.Canceled,
                    else => continue,
                };
                const slot = freeSlot(peers) orelse {
                    // Accepted and closed on purpose: an unserviceable
                    // connection left in the backlog looks like a hang to the
                    // master, which is a worse lie than a refusal.
                    stream.close(io);
                    report.peers_refused += 1;
                    continue;
                };
                const base = slot * 3 * opts.read_buf;
                fleet.origin_seq += 1;
                peers[slot] = .{
                    .active = true,
                    .origin = fleet.origin_seq,
                    .binding = i,
                    .stream = stream,
                    .buf = block[base..][0..opts.read_buf],
                    .carry = 0,
                };
                // Paired Reader+Writer on one stream is safe; see the note in
                // `serveTcpOn` and the regression test at the end of this file.
                peers[slot].reader = stream.reader(io, block[base + opts.read_buf ..][0..opts.read_buf]);
                peers[slot].writer = stream.writer(io, block[base + 2 * opts.read_buf ..][0..opts.read_buf]);
                live += 1;
                ever_connected = true;
                report.peers_accepted += 1;
                report.peak_concurrent = @max(report.peak_concurrent, live);
            }
        }

        // Read from every peer that has something, in slot order — which keeps
        // the order frames reach the fleet a function of the readiness set and
        // the slot assignment, not of thread scheduling.
        for (peers, 0..) |*p, slot| {
            if (!p.active) continue;
            // A peer with no entry this round was accepted after the set was
            // built: it has not been polled, so it is not ready. Waiting one
            // round costs nothing; guessing costs a blocking read.
            const revents: i16 = if (p.poll_i) |i| fds[i].revents else 0;
            const has_buffered = p.reader.interface.bufferedLen() != 0;
            if (!has_buffered and revents & (std.posix.POLL.IN | std.posix.POLL.HUP | std.posix.POLL.ERR) == 0) continue;

            var vec: [1][]u8 = .{p.buf[p.carry..]};
            const n = try readData(&p.reader, &vec);
            if (n == 0) {
                closePeer(io, peers, slot, last_peer);
                live -= 1;
                continue;
            }
            report.bytes_in += n;
            report.frames_in += 1;
            const have = p.carry + n;
            fleet.origin = p.origin;
            defer fleet.origin = 0;
            const consumed = fleet.submitStream(bindings[p.binding].node, p.buf[0..have], t) catch |e| switch (e) {
                // As in `serveTcpOn`. Keeping the bytes would submit the
                // frames before the long one a second time.
                error.FrameTooLarge => have,
                else => return e,
            };
            p.carry = have - consumed;
            if (p.carry != 0) {
                if (p.carry >= p.buf.len) {
                    p.carry = 0; // a frame larger than the buffer: resynchronise
                } else {
                    std.mem.copyForwards(u8, p.buf[0..p.carry], p.buf[consumed..have]);
                }
            }
            last_peer[p.binding] = slot;
        }

        _ = try fleet.advance(t);
        try flushMulti(fleet, bindings, peers, last_peer, &report);
    }

    // One last drain, then hang up on everyone still connected.
    _ = try fleet.advance(nowMs() - start);
    try flushMulti(fleet, bindings, peers, last_peer, &report);
    for (peers, 0..) |*p, slot| {
        if (p.active) closePeer(io, peers, slot, last_peer);
    }
    report.duration_ms = nowMs() - start;
    if (!ever_connected) return error.NoPeer;
    return report;
}

fn freeSlot(peers: []Peer) ?usize {
    for (peers, 0..) |p, i| {
        if (!p.active) return i;
    }
    return null;
}

fn closePeer(io: std.Io, peers: []Peer, slot: usize, last_peer: []?usize) void {
    peers[slot].stream.close(io);
    peers[slot].active = false;
    // A reply must never be routed to a slot that has been reused by a
    // different master.
    for (last_peer) |*lp| {
        if (lp.* == slot) lp.* = null;
    }
}

fn flushMulti(
    fleet: *Fleet,
    bindings: []const Binding,
    peers: []Peer,
    last_peer: []const ?usize,
    report: *MultiReport,
) !void {
    for (fleet.outbound(), fleet.out_origin.items) |f, origin| {
        const bytes = fleet.frameBytes(f);
        if (origin != 0) {
            // A reply: to the connection that asked, and to nobody else when
            // that one has gone.
            for (peers) |*p| {
                if (!p.active or p.origin != origin) continue;
                try writeTo(p, bytes, report);
                break;
            }
            continue;
        }
        const b = bindingOf(bindings, f.node) orelse continue;
        if (last_peer[b]) |slot| {
            if (peers[slot].active and peers[slot].binding == b) {
                try writeTo(&peers[slot], bytes, report);
                continue;
            }
        }
        // Nobody has asked anything of this listener: tell everyone on it.
        for (peers) |*p| {
            if (p.active and p.binding == b) try writeTo(p, bytes, report);
        }
    }
    for (peers) |*p| {
        if (p.active) p.writer.interface.flush() catch {
            if (writeCanceled(&p.writer)) return error.Canceled;
        };
    }
}

/// A failed write is otherwise silently dropped here — an unsolicited-traffic
/// fan-out to several peers must not let one dead peer stop the others — but
/// a cancel is not "this peer is dead", so it still has to reach the caller.
fn writeTo(p: *Peer, bytes: []const u8, report: *MultiReport) error{Canceled}!void {
    if (!try writeAllChecked(&p.writer, bytes)) return;
    report.bytes_out += bytes.len;
    report.frames_out += 1;
}

fn bindingOf(bindings: []const Binding, node: NodeId) ?usize {
    for (bindings, 0..) |b, i| {
        if (b.node == node) return i;
    }
    return null;
}

/// One source address `serveUdp` has heard from, under its `Fleet.origin` number.
const Asker = struct { origin: u64 = 0, address: std.Io.net.IpAddress = undefined };

/// Bind a UDP socket and drive a datagram node (BACnet/IP) from it. Each
/// datagram is one frame. A reply goes to the address whose datagram caused it,
/// also when a delayed link lets others speak first; frames a `tick` produced
/// go to whoever sent the last datagram, which is what a device does when it
/// cannot broadcast onto the requester's subnet.
///
/// The last `inflight_capacity` distinct source addresses are remembered; a
/// reply to one that has been pushed out by that many newer ones is dropped.
pub fn serveUdp(
    gpa: std.mem.Allocator,
    io: std.Io,
    fleet: *Fleet,
    node: NodeId,
    address: std.Io.net.IpAddress,
    opts: Options,
) !Report {
    var report = Report{};
    var socket = address.bind(io, .{ .mode = .dgram, .allow_broadcast = true }) catch |e|
        return bindFailure(e);
    defer socket.close(io);
    report.connected = true;

    const buf = try gpa.alloc(u8, opts.read_buf);
    defer gpa.free(buf);

    // As many as there can be requests in flight.
    const askers = try gpa.alloc(Asker, @max(fleet.opts.inflight_capacity, 1));
    defer gpa.free(askers);
    @memset(askers, .{});
    var next_asker: usize = 0;

    const start = nowMs();
    var last_peer: ?std.Io.net.IpAddress = null;
    while (true) {
        const t: Time = nowMs() - start;
        if (opts.run_ms != 0 and t >= opts.run_ms) break;
        if (opts.max_frames != 0 and report.frames_in >= opts.max_frames) break;

        const msg = socket.receiveTimeout(io, buf, .{ .duration = .{
            .raw = .fromNanoseconds(@as(i96, opts.idle_ms) * 1_000_000),
            .clock = .awake,
        } }) catch |e| switch (e) {
            // An idle link is the normal state of a BACnet device between
            // transactions; advance anyway so its timers fire.
            error.Timeout => {
                _ = try fleet.advance(t);
                try flushUdp(fleet, node, io, &socket, askers, last_peer, &report);
                continue;
            },
            // Unlike the stream transports, `Socket.ReceiveTimeoutError`
            // already carries `Io.Cancelable` intact — there is no
            // out-of-band field to consult, so the only defect possible here
            // is throwing the variant away. Propagate it instead of letting
            // it fall into the catch-all below, where a canceled wait would
            // otherwise come back as an ordinary (if premature) end of
            // session.
            error.Canceled => return error.Canceled,
            else => break,
        };
        if (msg.data.len == 0) continue;
        last_peer = msg.from;
        report.bytes_in += msg.data.len;
        report.frames_in += 1;
        const origin = for (askers) |a| {
            if (a.origin != 0 and a.address.eql(&msg.from)) break a.origin;
        } else new: {
            fleet.origin_seq += 1;
            askers[next_asker] = .{ .origin = fleet.origin_seq, .address = msg.from };
            next_asker = (next_asker + 1) % askers.len;
            break :new fleet.origin_seq;
        };
        fleet.origin = origin;
        defer fleet.origin = 0;
        fleet.submit(node, msg.data, t) catch |e| switch (e) {
            error.FrameTooLarge => continue, // not the fleet's to carry
            else => return e,
        };
        _ = try fleet.advance(t);
        try flushUdp(fleet, node, io, &socket, askers, last_peer, &report);
    }
    report.duration_ms = nowMs() - start;
    return report;
}

fn flushUdp(
    fleet: *Fleet,
    node: NodeId,
    io: std.Io,
    socket: *std.Io.net.Socket,
    askers: []const Asker,
    last_peer: ?std.Io.net.IpAddress,
    report: *Report,
) !void {
    for (fleet.outbound(), fleet.out_origin.items) |f, origin| {
        if (f.node != node) continue;
        const dest = if (origin == 0) last_peer orelse continue else for (askers) |a| {
            if (a.origin == origin) break a.address;
        } else continue;
        const bytes = fleet.frameBytes(f);
        // `Socket.SendError` carries `Io.Cancelable` intact too; the same
        // reasoning as the receive side above applies — a canceled send must
        // not come back looking like an ordinary lost datagram.
        socket.send(io, &dest, bytes) catch |e| switch (e) {
            error.Canceled => return error.Canceled,
            else => continue,
        };
        report.bytes_out += bytes.len;
        report.frames_out += 1;
    }
}

// ── tests ───────────────────────────────────────────────────────────────────
//
// The single-peer bindings are exercised by the live tests in `root.zig`, which
// need a real master. The multi-peer loop can be proved without one: two
// in-process clients, on two sockets, driving two different nodes of the same
// fleet at the same time. The clients are threads because a *client* is allowed
// to be — the server side is still one thread with no per-node thread, which is
// the property under test.

const testing = std.testing;
const modbus = @import("modbus");

/// Is the caller asserting that this host CAN open a loopback socket?
///
/// Every test in this file gives up with `error.SkipZigTest` when a
/// bind/connect/accept on 127.0.0.1 fails, and a skip reports PASS. That is
/// the right default -- a sandbox with no usable loopback should not fail a
/// build -- but it means this module's entire real-socket surface, the four
/// cancellation guards included, can vanish into a green run whose summary
/// line looks identical. `root.zig` already carries exactly this mechanism
/// for the third-party live tests (`FLEETSIM_EXPECT_LIVE`), and it stops at
/// that file. `FLEETSIM_EXPECT_TCP=1` is the sibling for this one: set it
/// where loopback is expected to work, and a skip becomes a failure that
/// names itself. `ZIGLIBS_NETNS` (see `testkit.loopbackGuaranteed`) does the
/// same without the variable: inside `netns-run` loopback is guaranteed.
fn expectTcp() bool {
    const v = testkit.getEnv("FLEETSIM_EXPECT_TCP") orelse return false;
    return v.len > 0 and !std.mem.eql(u8, v, "0");
}

/// The gate every loopback-dependent test in this file gives up through.
fn socketSkip(what: []const u8) anyerror {
    if (expectTcp() or testkit.loopbackGuaranteed()) {
        std.debug.print("FLEETSIM_EXPECT_TCP is set but {s}\n", .{what});
        return error.TcpTestDidNotRun;
    }
    if (verboseSkip()) std.debug.print("SKIPPED: {s}\n", .{what});
    return error.SkipZigTest;
}

// ── CueIo: cancel and connect on EVENTS, never after a sleep or on a fixed port
//
// Full-gate attempt 5 (every module lane in parallel) failed
// `serveUdp: a canceled receive wait …` with `expected error.Canceled, found
// error.BindFailed`. The test canceled after a fixed 100 ms sleep; under that
// load the task had not bound its socket yet, the bind's own `Syscall.start`
// reported the pending cancel, and `serveUdp` renamed it (`bindFailure` above
// is the module half of the fix). Removing the sleep reproduces it every time.
// The sleep was also the weaker half of every other cancellation test here: a
// cancel that lands before the step a test names hits an earlier step, and a
// test that then passes, passes by that route.
//
// The ports the socket tests used to share were derived from the pid: a
// collision with a parallel run was unlikely, not impossible, and nothing kept
// them off other modules' fixed ports in the same range (iec61850's 15684 was
// the first of the three for pid % 10000 == 171).
//
// So every test below binds port 0 and learns the port from the listen the
// code under test performed, through this double: a real `std.Io` whose slots
// all delegate, with an observable event on the few a test waits for. The cues
// are statics because a slot receives the inner `Threaded` userdata, not this
// struct; the test runner runs one test at a time.
const CueIo = struct {
    vtable: std.Io.VTable,
    userdata: ?*anyopaque,

    var inner_vtable: *const std.Io.VTable = undefined;
    /// Hold `netBindIp`/`netListenIp` in a cancelation wait instead of binding,
    /// asking exactly where the real call's `Syscall.start` would.
    var stall_bind: bool = false;
    /// After this many successful listens, wait for `go` before returning: a
    /// test connects to the learnt port(s) before the loop's first round.
    var hold_after_listens: u32 = 0;
    var go: std.atomic.Value(u32) = .init(0);

    var bind_entered: std.atomic.Value(u32) = .init(0);
    var listens: std.atomic.Value(u32) = .init(0);
    var ports: [2]std.atomic.Value(u32) = .{ .init(0), .init(0) };
    var accept_entered: std.atomic.Value(u32) = .init(0);
    var accepted: std.atomic.Value(u32) = .init(0);
    var read_entered: std.atomic.Value(u32) = .init(0);
    var receive_entered: std.atomic.Value(u32) = .init(0);

    const Mode = struct {
        stall_bind: bool = false,
        hold_after_listens: u32 = 0,
    };

    fn init(inner: std.Io, mode: Mode) CueIo {
        inner_vtable = inner.vtable;
        stall_bind = mode.stall_bind;
        hold_after_listens = mode.hold_after_listens;
        const cues = [_]*std.atomic.Value(u32){ &go, &bind_entered, &listens, &ports[0], &ports[1], &accept_entered, &accepted, &read_entered, &receive_entered };
        for (cues) |c| c.store(0, .release);
        var vt = inner.vtable.*;
        vt.netBindIp = netBindIp;
        vt.netListenIp = netListenIp;
        vt.netAccept = netAccept;
        vt.operate = operate; // 0.17: socket reads are `Operation.net_read` through `vtable.operate`
        vt.batchAwaitConcurrent = batchAwaitConcurrent;
        return .{ .vtable = vt, .userdata = inner.userdata };
    }

    fn io(self: *const CueIo) std.Io {
        return .{ .userdata = self.userdata, .vtable = &self.vtable };
    }

    /// The port the `i`-th listen of the current test got.
    fn port(i: usize) u16 {
        return @intCast(ports[i].load(.acquire));
    }

    fn holdInCancelWait(userdata: ?*anyopaque) std.Io.Cancelable {
        bind_entered.store(1, .release);
        while (true) {
            inner_vtable.checkCancel(userdata) catch |e| return e;
            sleepMs(1);
        }
    }

    fn netBindIp(userdata: ?*anyopaque, address: *const std.Io.net.IpAddress, options: std.Io.net.IpAddress.BindOptions) std.Io.net.IpAddress.BindError!std.Io.net.Socket {
        if (stall_bind) return holdInCancelWait(userdata);
        return inner_vtable.netBindIp(userdata, address, options);
    }

    fn netListenIp(userdata: ?*anyopaque, address: *const std.Io.net.IpAddress, options: std.Io.net.IpAddress.ListenOptions) std.Io.net.IpAddress.ListenError!std.Io.net.Socket {
        if (stall_bind) return holdInCancelWait(userdata);
        const s = try inner_vtable.netListenIp(userdata, address, options);
        const n = listens.load(.acquire);
        // The port first, then the count a test waits on.
        if (n < ports.len) ports[n].store(s.address.getPort(), .release);
        listens.store(n + 1, .release);
        if (hold_after_listens != 0 and n + 1 == hold_after_listens) {
            while (go.load(.acquire) == 0) {
                inner_vtable.checkCancel(userdata) catch |e| {
                    inner_vtable.netClose(userdata, (&s)[0..1]);
                    return e;
                };
                sleepMs(1);
            }
        }
        return s;
    }

    fn netAccept(userdata: ?*anyopaque, server: std.Io.net.Socket.Handle, options: std.Io.net.Server.AcceptOptions) std.Io.net.Server.AcceptError!std.Io.net.Socket {
        accept_entered.store(1, .release);
        const s = try inner_vtable.netAccept(userdata, server, options);
        _ = accepted.fetchAdd(1, .monotonic);
        return s;
    }

    fn operate(userdata: ?*anyopaque, op: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        if (op == .net_read) _ = read_entered.fetchAdd(1, .monotonic);
        return inner_vtable.operate(userdata, op);
    }

    /// `Socket.receiveTimeout` is `io.operateTimeout`, which waits here.
    fn batchAwaitConcurrent(userdata: ?*anyopaque, batch: *std.Io.Batch, timeout: std.Io.Timeout) std.Io.Batch.AwaitConcurrentError!void {
        receive_entered.store(1, .release);
        return inner_vtable.batchAwaitConcurrent(userdata, batch, timeout);
    }
};

/// Only a watchdog, never the synchronization: it turns a task that never
/// reaches the cued step into a RED instead of a hang, well inside the gate's
/// 3-minute per-test limit.
const cue_watchdog_ms = 60_000;

fn awaitCue(flag: *const std.atomic.Value(u32), at_least: u32) bool {
    const start = nowMs();
    while (flag.load(.acquire) < at_least) {
        if (nowMs() - start > cue_watchdog_ms) return false;
        sleepMs(1);
    }
    return true;
}

fn cancelQuietly(io: std.Io, fut: anytype) void {
    if (fut.cancel(io)) |_| {} else |_| {}
}

/// Cancel `fut` and demand `error.Canceled` -- after checking that the cue was
/// really reached, since a cancel that raced ahead of it tests another step.
fn expectCanceledAt(io: std.Io, fut: anytype, reached: bool, what: []const u8) !void {
    CueIo.go.store(1, .release);
    const res = fut.cancel(io);
    if (!reached) {
        std.debug.print("{s}: the task never reached the cued step\n", .{what});
        return error.TestUnexpectedResult;
    }
    if (res) |_| {
        std.debug.print("{s}: expected error.Canceled, found a finished result\n", .{what});
        return error.TestExpectedError;
    } else |e| {
        if (e != error.Canceled) {
            std.debug.print("{s}: expected error.Canceled, found error.{t}\n", .{ what, e });
            return error.TestUnexpectedError;
        }
    }
}

/// The task never reached its listen within the watchdog: release it and say
/// why, skipping only when the environment genuinely could not bind.
fn neverListened(io: std.Io, fut: anytype, what: []const u8) anyerror {
    CueIo.go.store(1, .release);
    if (fut.cancel(io)) |_| {} else |e| {
        if (e == error.BindFailed) return socketSkip(what);
    }
    std.debug.print("{s}: the loop never reached listen\n", .{what});
    return error.TestUnexpectedResult;
}

const ClientResult = struct {
    port: u16,
    /// Bytes to send, once per round.
    request: []const u8,
    rounds: usize,
    replies: usize = 0,
    connected: bool = false,
    /// Set once the client has connected, so the other client can be made to
    /// overlap with it rather than merely follow it.
    ready: std.atomic.Value(bool) = .init(false),
    /// Cleared by the main thread when both clients may finish.
    hold: *std.atomic.Value(bool) = undefined,
};

fn sleepMs(ms: u64) void {
    var req: std.posix.timespec = .{
        .sec = @intCast(ms / 1000),
        .nsec = @intCast((ms % 1000) * 1_000_000),
    };
    var rem: std.posix.timespec = undefined;
    while (std.posix.errno(std.posix.system.nanosleep(&req, &rem)) == .INTR) req = rem;
}

/// True when `handle` has something to read within the watchdog. The scripted
/// clients ask before every read, so a reply that never comes ends as a failed
/// expectation and not as a hang.
fn awaitReply(handle: std.posix.fd_t) bool {
    var fds = [_]std.posix.pollfd{.{ .fd = handle, .events = std.posix.POLL.IN, .revents = 0 }};
    return (std.posix.poll(&fds, reply_watchdog_ms) catch 0) != 0;
}

const reply_watchdog_ms = 20_000;

fn testClient(r: *ClientResult) void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = std.Io.net.IpAddress.parse("127.0.0.1", r.port) catch return;

    // The server may not have called listen(2) yet.
    var stream: std.Io.net.Stream = undefined;
    var tries: usize = 0;
    while (true) : (tries += 1) {
        stream = addr.connect(io, .{ .mode = .stream }) catch {
            if (tries > 200) return;
            sleepMs(10);
            continue;
        };
        break;
    }
    defer stream.close(io);
    r.connected = true;
    r.ready.store(true, .release);

    var rbuf: [1024]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var writer = stream.writer(io, &wbuf);

    for (0..r.rounds) |_| {
        writer.interface.writeAll(r.request) catch break;
        writer.interface.flush() catch break;
        var got: [512]u8 = undefined;
        var vec: [1][]u8 = .{&got};
        if (reader.interface.bufferedLen() == 0 and !awaitReply(stream.socket.handle)) break;
        const n = reader.interface.readVec(&vec) catch break;
        if (n == 0) break;
        r.replies += 1;
    }
    // Stay connected until the other client has also been served, so the two
    // really overlap on the server's readiness set.
    while (r.hold.load(.acquire)) sleepMs(5);
}

test "serveTcpMulti: two masters, two nodes, one thread, at the same time" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{ .seed = 21, .max_frame_len = 512, .outbox_bytes = 1 << 16 });
    defer f.deinit();

    const adapters = @import("adapters.zig");
    var holdings_a = [_]u16{ 11, 22, 33, 44 };
    var slave_a = adapters.Modbus.init(
        .{ .unit_id = 1, .framing = .tcp },
        .{ .holding_registers = .{ .base = 0, .values = &holdings_a } },
    );
    const node_a = try f.addNode(.{ .node = slave_a.node(), .tag = 1 });

    var holdings_b = [_]u16{ 55, 66, 77, 88 };
    var slave_b = adapters.Modbus.init(
        .{ .unit_id = 2, .framing = .tcp },
        .{ .holding_registers = .{ .base = 0, .values = &holdings_b } },
    );
    const node_b = try f.addNode(.{ .node = slave_b.node(), .tag = 2 });

    var req_a: [12]u8 = undefined;
    var req_b: [12]u8 = undefined;
    const ra = try modbus.tcp.encodeAdu(&req_a, 0x0001, 1, &.{ 0x03, 0, 0, 0, 4 });
    const rb = try modbus.tcp.encodeAdu(&req_b, 0x0002, 2, &.{ 0x03, 0, 0, 0, 4 });

    // Port 0 for both listeners, learnt from the listens themselves. The loop
    // is held between its last listen and its first round, so both masters'
    // connects land in the kernel backlog first: no retry, and no port range
    // shared with a parallel run (see `CueIo`).
    var cue: CueIo = .init(io, .{ .hold_after_listens = 2 });
    const bindings = [_]Binding{
        .{ .node = node_a, .address = .{ .ip4 = .loopback(0) } },
        .{ .node = node_b, .address = .{ .ip4 = .loopback(0) } },
    };
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &f, &bindings, MultiOptions{
        .idle_ms = 20,
        .run_ms = 4000,
        .max_peers = 4,
    } });
    if (!awaitCue(&CueIo.listens, 2)) return neverListened(io, &fut, "serveTcpMulti cannot bind 127.0.0.1");

    var hold: std.atomic.Value(bool) = .init(true);
    var ca = ClientResult{ .port = CueIo.port(0), .request = ra, .rounds = 4, .hold = &hold };
    var cb = ClientResult{ .port = CueIo.port(1), .request = rb, .rounds = 4, .hold = &hold };
    const ta = std.Thread.spawn(.{}, testClient, .{&ca}) catch |e| {
        CueIo.go.store(1, .release);
        cancelQuietly(io, &fut);
        return e;
    };
    const tb = std.Thread.spawn(.{}, testClient, .{&cb}) catch |e| {
        hold.store(false, .release);
        CueIo.go.store(1, .release);
        cancelQuietly(io, &fut);
        ta.join();
        return e;
    };
    CueIo.go.store(1, .release);
    const result = fut.await(io);
    hold.store(false, .release);
    ta.join();
    tb.join();
    const report = result catch |e| switch (e) {
        // ⚠ `BindFailed` only. `NoPeer` used to skip here too, and that
        // is a SERVER verdict, not an environment one: the client threads
        // above did connect. Measured -- inverting `readable`'s readiness
        // predicate (`n != 0` -> `n == 0`), i.e. breaking the central
        // readiness decision, made this test print "cannot bind" and count
        // GREEN. A broken server reported as an unavailable port is the
        // skip-as-pass shape with a plausible cover story.
        error.BindFailed => return socketSkip("serveTcpMulti cannot bind 127.0.0.1"),
        else => return e,
    };

    // Both masters were connected at the same time, on the same thread …
    try testing.expectEqual(@as(usize, 2), report.peers_accepted);
    try testing.expectEqual(@as(usize, 2), report.peak_concurrent);
    // … and each got its own node's registers back, not the other's.
    try testing.expectEqual(@as(usize, 4), ca.replies);
    try testing.expectEqual(@as(usize, 4), cb.replies);
    try testing.expect(f.stats(node_a).replied >= 4);
    try testing.expect(f.stats(node_b).replied >= 4);
    try testing.expectEqual(@as(usize, 0), report.peers_refused);
}

test "serveTcpMulti: an unbindable address is a typed error, not a hang" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var f = try Fleet.init(gpa, .{ .seed = 1 });
    defer f.deinit();
    var idle: Gate = .{}; // never spoken to; the binding must name a node
    _ = try f.addNode(.{ .node = idle.node() });
    // Port 1 on a non-local address: bind must fail rather than block.
    const bindings = [_]Binding{
        .{ .node = 0, .address = try std.Io.net.IpAddress.parse("192.0.2.1", 1) },
    };
    try testing.expectError(
        error.BindFailed,
        serveTcpMulti(gpa, io, &f, &bindings, .{ .run_ms = 100 }),
    );
    try testing.expectError(
        error.NoPeer,
        serveTcpMulti(gpa, io, &f, &.{}, .{ .run_ms = 100 }),
    );
}

// ── regression: the paired Stream.Reader / Stream.Writer over a real socket ──
//
// Both `serveTcpOn` and `serveTcpMulti` pair a `std.Io.net.Stream.Reader` and a
// `std.Io.net.Stream.Writer` on the **same** stream. A prior report — see
// `modules/bacnet/src/sc_interop.zig` — claimed that creating a `Stream.Reader`
// stops subsequent writes through the paired `Stream.Writer` from reaching the
// wire under `std.Io.Threaded`. That claim does **not** reproduce: reader and
// writer each hold their own copy of the two-word `Stream` and their own
// buffer, neither touches the fd's flags, and both `netRead`/`netWrite` are
// plain `readv`/`sendmsg`. The paired pattern is sound.
//
// The `serveTcpMulti` test above already drives two paired reader/writers to
// completion without an env gate. This one pins the single-peer `serveTcp` loop
// the same way: a real master (a client thread) writes a request, the serve
// loop reads it and writes the reply, four times over. It proves the serve
// loop's write path reaches the client after its read path has consumed a
// request — the exact write → read → write shape the report worried about.
test "serveTcp: one master round-trips over a real socket (no env gate)" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{ .seed = 9, .max_frame_len = 512, .outbox_bytes = 1 << 16 });
    defer f.deinit();

    const adapters = @import("adapters.zig");
    var holdings = [_]u16{ 100, 200, 300, 400 };
    var slave = adapters.Modbus.init(
        .{ .unit_id = 1, .framing = .tcp },
        .{ .holding_registers = .{ .base = 0, .values = &holdings } },
    );
    const node = try f.addNode(.{ .node = slave.node(), .tag = 1 });

    var req: [12]u8 = undefined;
    const request = try modbus.tcp.encodeAdu(&req, 0x0001, 1, &.{ 0x03, 0, 0, 0, 4 });

    // Port 0, learnt from `serveTcp`'s own listen; the master connects into the
    // backlog while `CueIo` holds the loop before its first accept.
    var cue: CueIo = .init(io, .{ .hold_after_listens = 1 });
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var fut = try io.concurrent(serveTcp, .{ gpa, cue.io(), &f, node, addr, Options{
        .idle_ms = 20,
        .run_ms = 4000,
        .max_frames = 4,
    } });
    if (!awaitCue(&CueIo.listens, 1)) return neverListened(io, &fut, "serveTcp cannot bind 127.0.0.1");

    var hold: std.atomic.Value(bool) = .init(true);
    var c = ClientResult{ .port = CueIo.port(0), .request = request, .rounds = 4, .hold = &hold };
    const th = std.Thread.spawn(.{}, testClient, .{&c}) catch |e| {
        CueIo.go.store(1, .release);
        cancelQuietly(io, &fut);
        return e;
    };
    CueIo.go.store(1, .release);
    const result = fut.await(io);
    hold.store(false, .release);
    th.join();
    const report = result catch |e| switch (e) {
        // `BindFailed` only -- see the note on the sibling test above.
        error.BindFailed => return socketSkip("serveTcp cannot bind 127.0.0.1"),
        else => return e,
    };

    // The master connected, all four requests were read, and all four replies
    // were written back and received — write → read → write, four times.
    try testing.expect(report.connected);
    try testing.expectEqual(@as(usize, 4), c.replies);
    try testing.expect(report.frames_out >= 4);
    try testing.expect(report.bytes_in > 0);
    try testing.expect(f.stats(node).replied >= 4);
}

// ── cancellation ───────────────────────────────────────────────────────────
//
// `Future.cancel` unblocks a thread parked in a real `std.Io` call, but
// `readable`'s (and `serveTcpMulti`'s) wait is a raw `std.posix.poll`, which
// is outside `std.Io` entirely: it retries on `EINTR`, and a thread inside it
// is never signalled by `Threaded` at all, so the wait ran to its full
// timeout regardless — and used to come back as an ordinary idle round rather
// than `error.Canceled`. Both tests below use a small `idle_ms` because the
// canceled wait still costs its full timeout before `checkCanceled` gets a
// turn (`fut.cancel` waits for the task to actually return).

/// `io.concurrent` builds an `ArgsTuple` from the callee's signature at
/// comptime, which cannot be done for `serveTcpOn`'s `listener: anytype` —
/// this gives it a concrete one.
fn serveTcpOnConcrete(
    gpa: std.mem.Allocator,
    io: std.Io,
    fleet: *Fleet,
    node: NodeId,
    listener: *std.Io.net.Server,
    opts: Options,
) !Report {
    return serveTcpOn(gpa, io, fleet, node, listener, opts);
}

test "serveTcpOn: a canceled idle-read wait surfaces Canceled, not an idle round" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{ .seed = 77 });
    defer f.deinit();

    const adapters = @import("adapters.zig");
    var holdings = @as([4]u16, @splat(0));
    var slave = adapters.Modbus.init(
        .{ .unit_id = 1, .framing = .tcp },
        .{ .holding_registers = .{ .base = 0, .values = &holdings } },
    );
    const node = try f.addNode(.{ .node = slave.node(), .tag = 1 });

    // Port 0: an ephemeral port cannot collide with a parallel test run.
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch return socketSkip("loopback listen failed");
    defer listener.socket.close(io);

    // A peer that connects and then says nothing. TCP `connect` succeeds as
    // soon as the SYN is queued in the kernel backlog, before `accept` is
    // ever called, so `serveTcpOn`'s own accept (a real `std.Io` call)
    // returns immediately and the loop parks in the idle-read wait under
    // test.
    var client = listener.socket.address.connect(io, .{ .mode = .stream }) catch return socketSkip("loopback connect failed");
    defer client.close(io);

    // `run_ms` is a safety net only: the cancel below always arrives well
    // inside it. It exists so that if cancellation recovery were ever broken
    // again, this test would fail fast instead of hanging the suite — the
    // loop is otherwise unbounded (`Options.run_ms` defaults to 0, "forever").
    var cue: CueIo = .init(io, .{});
    var fut = try io.concurrent(serveTcpOnConcrete, .{ gpa, cue.io(), &f, node, &listener, Options{ .idle_ms = 600, .run_ms = 3000 } });
    // Cancel once the accept has RETURNED: earlier, the cancel lands in the
    // accept and the test passes by that route, not the idle-read wait's.
    try expectCanceledAt(io, &fut, awaitCue(&CueIo.accepted, 1), "serveTcpOn idle read");
}

test "serveTcpMulti: a canceled readiness wait surfaces Canceled, not an idle round" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{ .seed = 88 });
    defer f.deinit();

    var idle: Gate = .{}; // never spoken to; the binding must name a node
    _ = try f.addNode(.{ .node = idle.node() });
    // No peer ever connects, so the loop sits polling the listener fd alone
    // — the many-descriptor path `serveTcpOn` doesn't exercise.
    const bindings = [_]Binding{
        .{ .node = 0, .address = .{ .ip4 = .loopback(0) } },
    };

    // See the `run_ms` note in the `serveTcpOn` test above: a safety net, not
    // part of the path under test.
    var cue: CueIo = .init(io, .{});
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &f, &bindings, MultiOptions{ .idle_ms = 600, .run_ms = 3000 } });
    // Cancel once the listen has returned. Earlier, the cancel landed in the
    // listen itself, came back as `BindFailed`, and this test SKIPPED it.
    try expectCanceledAt(io, &fut, awaitCue(&CueIo.listens, 1), "serveTcpMulti readiness wait");
}

test "serveUdp: a canceled receive wait surfaces Canceled, not an idle round" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{ .seed = 99 });
    defer f.deinit();

    // Nothing ever sends to this port, and no node needs to be registered:
    // `flushUdp` returns before touching `fleet`/`node` at all while
    // `last_peer` is still null, so a plain `0` stands in for the node id.
    // Port 0: an ephemeral port cannot collide with a parallel test run.
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };

    // `run_ms` is a safety net only, same reasoning as the TCP cancellation
    // tests above: the loop is otherwise unbounded, and a broken cancel path
    // must fail fast rather than hang the suite.
    var cue: CueIo = .init(io, .{});
    var fut = try io.concurrent(serveUdp, .{ gpa, cue.io(), &f, @as(NodeId, 0), addr, Options{ .idle_ms = 600, .run_ms = 3000 } });
    // Cancel once the loop is inside its receive wait, not after a sleep: a
    // cancel that lands earlier hits the bind (full-gate attempt 5).
    try expectCanceledAt(io, &fut, awaitCue(&CueIo.receive_entered, 1), "serveUdp receive");
}

test "serveUdp, serveTcp, serveTcpMulti: a cancel inside bind/listen surfaces Canceled, not BindFailed" {
    // Full-gate attempt 5 as a deterministic test: `CueIo` holds the bind or
    // listen in a cancelation wait, where its `Syscall.start` asks, so the
    // cancel lands there every time rather than when a loaded machine says.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{ .seed = 98 });
    defer f.deinit();
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var idle: Gate = .{}; // never spoken to; the binding must name a node
    _ = try f.addNode(.{ .node = idle.node() });
    const bindings = [_]Binding{.{ .node = 0, .address = addr }};
    const opts: Options = .{ .idle_ms = 50, .run_ms = 3000 };
    {
        var cue: CueIo = .init(io, .{ .stall_bind = true });
        var fut = try io.concurrent(serveUdp, .{ gpa, cue.io(), &f, @as(NodeId, 0), addr, opts });
        try expectCanceledAt(io, &fut, awaitCue(&CueIo.bind_entered, 1), "serveUdp bind");
    }
    {
        var cue: CueIo = .init(io, .{ .stall_bind = true });
        var fut = try io.concurrent(serveTcp, .{ gpa, cue.io(), &f, @as(NodeId, 0), addr, opts });
        try expectCanceledAt(io, &fut, awaitCue(&CueIo.bind_entered, 1), "serveTcp listen");
    }
    {
        var cue: CueIo = .init(io, .{ .stall_bind = true });
        var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &f, &bindings, MultiOptions{ .idle_ms = 50, .run_ms = 3000 } });
        try expectCanceledAt(io, &fut, awaitCue(&CueIo.bind_entered, 1), "serveTcpMulti listen");
    }
}

// ── the TCP data-transfer read/write fold ───────────────────────────────────
//
// `readable`'s raw `poll` is not the only place a cancel could be lost.
// `serveTcpOn`/`serveTcpMulti` only ever call into `Io.Reader.readVec` once
// `readable` (or a peer already known to be readable) says there is
// something there, but `readVec` itself reaches the network — a genuine
// `std.Io` call, and a real cancellation point distinct from the poll gate in
// front of it — whenever more is asked for than is already buffered, which is
// always true here (`buf[carry..]` spans the whole remaining read buffer).
// `readData`, the helper both loops now share, is what recovers the reason
// from `reader.err`; this drives it directly against a silent peer, the same
// probe shape as the poll-based tests above but parked in the read itself.

fn readOnce(reader: *std.Io.net.Stream.Reader, buf: []u8) error{Canceled}!usize {
    var vec: [1][]u8 = .{buf};
    return readData(reader, &vec);
}

test "readData: a canceled blocking read surfaces Canceled, not 0" {
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // Port 0: an ephemeral port cannot collide with a parallel test run.
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch return socketSkip("loopback listen failed");
    defer listener.socket.close(io);

    // Loopback `connect` succeeds as soon as the SYN is queued in the kernel
    // backlog, so a plain sequential connect-then-accept is enough here —
    // unlike the `serveTcpOn` cancellation test above, nothing under test
    // runs between the two.
    var client = listener.socket.address.connect(io, .{ .mode = .stream }) catch return socketSkip("loopback connect failed");
    defer client.close(io);
    var accepted = listener.accept(io) catch return socketSkip("loopback accept failed");
    defer accepted.close(io);

    var cue: CueIo = .init(io, .{});
    var rbuf: [64]u8 = undefined;
    var reader = accepted.reader(cue.io(), &rbuf);
    var buf: [64]u8 = undefined;

    // Nothing is ever written to `accepted`, and the reader's own buffer
    // starts empty, so the read genuinely parks in `io.vtable.netRead` -- and
    // the cancel waits until the read has entered it.
    var fut = try io.concurrent(readOnce, .{ &reader, &buf });
    try expectCanceledAt(io, &fut, awaitCue(&CueIo.read_entered, 1), "readData");
}

// ── audit: the real-socket surface, held by nothing ─────────────

// The silent peer both tests below need is a plain connect from the test
// thread into the backlog of a listen `CueIo` holds -- no thread, no port
// guess, and nothing that can lose a race to `listen`.

test "serveTcpMulti: one silent peer must not hold the loop past its own deadline" {
    // The readiness set `fds` is built from the peers active BEFORE the accept
    // pass. A peer accepted DURING that pass is active by the time the read
    // loop runs but has no entry, and the loop used to index `fds` with a
    // running cursor -- so it read a stale entry (on the first round, the
    // allocator's 0xaaaa fill, whose bit 3 is POLL.ERR), opened the gate, and
    // entered a BLOCKING read on a peer that had sent nothing.
    //
    // Measured before the fix: run_ms = 700, actual 3120 ms -- the loop was
    // released by the peer's disconnect, not by its own deadline. A peer that
    // never disconnects wedges the single thread every other master shares.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adapters = @import("adapters.zig");
    var holdings = [_]u16{ 1, 2, 3, 4 };
    var slave = adapters.Modbus.init(
        .{ .unit_id = 1, .framing = .tcp },
        .{ .holding_registers = .{ .base = 0, .values = &holdings } },
    );
    var f = try Fleet.init(gpa, .{});
    defer f.deinit();
    const node = try f.addNode(.{ .node = slave.node(), .tag = 1 });

    // The peer used to be a thread dialling a pid-derived port with no retry:
    // one that lost the race to `listen` was refused, and the test passed with
    // no silent peer ever accepted. The wall-clock bound (1500 ms against
    // run_ms = 600) was a second race of its own on a loaded machine.
    var cue: CueIo = .init(io, .{ .hold_after_listens = 1 });
    const bindings = [_]Binding{
        .{ .node = node, .address = .{ .ip4 = .loopback(0) } },
    };
    const Run = struct {
        fn go(io2: std.Io, gpa2: std.mem.Allocator, f2: *Fleet, b: []const Binding, done: *std.atomic.Value(u32)) !MultiReport {
            defer done.store(1, .release);
            return serveTcpMulti(gpa2, io2, f2, b, .{ .run_ms = 2000, .idle_ms = 50 });
        }
    };
    var done: std.atomic.Value(u32) = .init(0);
    var fut = try io.concurrent(Run.go, .{ cue.io(), gpa, &f, bindings[0..], &done });
    if (!awaitCue(&CueIo.listens, 1)) return neverListened(io, &fut, "cannot bind 127.0.0.1");

    const peer_addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(CueIo.port(0)) };
    var peer = peer_addr.connect(io, .{ .mode = .stream }) catch |e| {
        CueIo.go.store(1, .release);
        cancelQuietly(io, &fut);
        return e;
    };
    CueIo.go.store(1, .release);

    // The loop must come back by its own `run_ms` while the peer is still
    // connected. If it does not, closing the peer is what releases it -- which
    // is the defect, so it is reported rather than waited out.
    const on_its_own = awaitCue(&done, 1);
    peer.close(io);
    const report = try fut.await(io);
    if (!on_its_own) {
        std.debug.print("serveTcpMulti outlived run_ms=2000 until its silent peer hung up\n", .{});
        return error.DeadlineIgnored;
    }
    // Not vacuous: the silent peer really was in the readiness set.
    try testing.expectEqual(@as(usize, 1), report.peers_accepted);
}

test "serveTcpOn: a canceled accept surfaces Canceled, not NoPeer" {
    // `AcceptError` ends in `Io.Cancelable`, and `catch return error.NoPeer`
    // threw that away. `serveTcp` then turns `NoPeer` into a normal `Report`
    // once a session has connected, so a caller that canceled a shutdown was
    // handed success -- and `Threaded.checkCancel` reports `.canceling` only
    // once, so no later round recovers it either.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    var f = try Fleet.init(gpa, .{});
    defer f.deinit();

    // Port 0: an ephemeral port cannot collide with a parallel test run.
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch return socketSkip("loopback listen failed");
    defer listener.socket.close(io);

    const Run = struct {
        fn go(io2: std.Io, gpa2: std.mem.Allocator, f2: *Fleet, l: *std.Io.net.Server) !Report {
            return serveTcpOn(gpa2, io2, f2, 0, l, .{ .run_ms = 5000, .idle_ms = 50 });
        }
    };
    // Nobody ever connects. Cancel once the task is inside `accept`, not after
    // a sleep a loaded machine can outlast.
    var cue: CueIo = .init(io, .{});
    var fut = try io.concurrent(Run.go, .{ cue.io(), gpa, &f, &listener });
    try expectCanceledAt(io, &fut, awaitCue(&CueIo.accept_entered, 1), "serveTcpOn accept");
}

/// How many descriptors this process holds. Used to catch a leak that no
/// allocator can see: `std.testing.allocator` is clean across a canceled
/// `serveTcpMulti` because every `gpa.free` is a `defer` -- it was only the
/// accepted sockets that were left open.
fn openFdCount() usize {
    var n: usize = 0;
    var fd: i32 = 0;
    while (fd < 4096) : (fd += 1) {
        if (std.posix.errno(std.posix.system.fcntl(fd, std.posix.F.GETFD, @as(usize, 0))) == .SUCCESS) n += 1;
    }
    return n;
}

test "serveTcpMulti: a canceled loop closes the peers it accepted" {
    // Peers were closed only on the normal exit path. The cancellation
    // campaign added early returns (`try readData`, `try flushMulti`) that
    // skip it, and there was no `defer` -- measured: cancelling with one
    // connected master leaked exactly one descriptor, so a supervisor that
    // cancels and restarts on a schedule walks into EMFILE.
    const gpa = testing.allocator;
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    const adapters = @import("adapters.zig");
    var holdings = [_]u16{ 1, 2, 3, 4 };
    var slave = adapters.Modbus.init(
        .{ .unit_id = 1, .framing = .tcp },
        .{ .holding_registers = .{ .base = 0, .values = &holdings } },
    );
    var f = try Fleet.init(gpa, .{});
    defer f.deinit();
    const node = try f.addNode(.{ .node = slave.node(), .tag = 1 });

    var cue: CueIo = .init(io, .{ .hold_after_listens = 1 });
    const bindings = [_]Binding{
        .{ .node = node, .address = .{ .ip4 = .loopback(0) } },
    };

    const Run = struct {
        fn go(
            io2: std.Io,
            gpa2: std.mem.Allocator,
            f2: *Fleet,
            b: []const Binding,
        ) !MultiReport {
            return serveTcpMulti(gpa2, io2, f2, b, .{ .run_ms = 5000, .idle_ms = 30 });
        }
    };

    const before = openFdCount();
    var fut = try io.concurrent(Run.go, .{ cue.io(), gpa, &f, bindings[0..] });
    if (!awaitCue(&CueIo.listens, 1)) return neverListened(io, &fut, "cannot bind 127.0.0.1");

    // A master that connects and says nothing, queued before the loop's first
    // round. The cancel waits until the loop HOLDS the accepted descriptor --
    // the one a missing `defer` leaks. It used to be a sleep, and a cancel that
    // beat the accept was skipped as "the cancel raced the loop's own exit".
    const peer_addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(CueIo.port(0)) };
    var peer = peer_addr.connect(io, .{ .mode = .stream }) catch |e| {
        CueIo.go.store(1, .release);
        cancelQuietly(io, &fut);
        return e;
    };
    CueIo.go.store(1, .release);
    const verdict = expectCanceledAt(io, &fut, awaitCue(&CueIo.accepted, 1), "serveTcpMulti canceled with a peer");
    peer.close(io);
    try verdict;

    const after = openFdCount();
    if (after > before) {
        std.debug.print(
            "canceled serveTcpMulti leaked {d} descriptor(s) ({d} -> {d})\n",
            .{ after - before, before, after },
        );
        return error.DescriptorLeak;
    }
}

test "a run_ms past 2^31 ms saturates the poll timeout instead of panicking" {
    // `poll(2)`'s timeout is signed and negative means "forever", so the bare
    // `@intCast` these two call sites used panicked in Debug/ReleaseSafe and
    // became an infinite wait in ReleaseFast — reachable from an ordinary
    // "run for a month" option value, with no misuse on the caller's part.
    try testing.expectEqual(@as(i32, 0), pollTimeout(0));
    try testing.expectEqual(@as(i32, 200), pollTimeout(200));
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), pollTimeout(std.math.maxInt(i32)));
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), pollTimeout(std.math.maxInt(i32) + 1));
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), pollTimeout(3_000_000_000));
    try testing.expectEqual(@as(i32, std.math.maxInt(i32)), pollTimeout(std.math.maxInt(u32)));
}

// ── whole-module mutation audit ──────────────────────────────────
//
// Report counters, session limits, split-frame carry, the idle round and the
// multi-peer routing, each pinned by exact numbers over a real loopback
// socket. A scripted client sends fixed byte runs with fixed gaps, then reads
// until it has seen `want_bytes` of replies (or the server hangs up).

const ScriptStep = struct { bytes: []const u8, gap_ms: u64 = 0 };

const Script = struct {
    port: u16 = 0,
    steps: []const ScriptStep = &.{},
    want_bytes: usize = 0,
    linger_ms: u64 = 0,
    /// Connected but silent for this long before the first step.
    start_delay_ms: u64 = 0,
    got: usize = 0,
    connected: bool = false,
    ready: std.atomic.Value(bool) = .init(false),
    /// When set, the client stays connected until the main thread clears it.
    hold: ?*std.atomic.Value(bool) = null,
    /// The transaction id the first reply carried.
    txid: u16 = 0,
    /// When set, a served client stays connected until `everybody` have been.
    served: ?*std.atomic.Value(u32) = null,
    everybody: u32 = 0,
};

fn scriptClient(r: *Script) void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr = std.Io.net.IpAddress.parse("127.0.0.1", r.port) catch return;
    var stream: std.Io.net.Stream = undefined;
    var tries: usize = 0;
    while (true) : (tries += 1) {
        stream = addr.connect(io, .{ .mode = .stream }) catch {
            if (tries > 200) return;
            sleepMs(10);
            continue;
        };
        break;
    }
    defer stream.close(io);
    r.connected = true;
    r.ready.store(true, .release);
    if (r.start_delay_ms != 0) sleepMs(r.start_delay_ms);

    var rbuf: [1024]u8 = undefined;
    var wbuf: [1024]u8 = undefined;
    var reader = stream.reader(io, &rbuf);
    var writer = stream.writer(io, &wbuf);
    for (r.steps) |st| {
        writer.interface.writeAll(st.bytes) catch break;
        writer.interface.flush() catch break;
        if (st.gap_ms != 0) sleepMs(st.gap_ms);
    }
    while (r.got < r.want_bytes) {
        var got: [512]u8 = undefined;
        var vec: [1][]u8 = .{&got};
        if (reader.interface.bufferedLen() == 0 and !awaitReply(stream.socket.handle)) break;
        const n = reader.interface.readVec(&vec) catch break;
        if (n == 0) break;
        if (r.got == 0 and n >= 2) r.txid = std.mem.readInt(u16, got[0..2], .big);
        r.got += n;
    }
    if (r.served) |count| {
        _ = count.fetchAdd(1, .acq_rel);
        const start = nowMs();
        while (count.load(.acquire) < r.everybody and nowMs() - start < cue_watchdog_ms) sleepMs(1);
    }
    if (r.linger_ms != 0) sleepMs(r.linger_ms);
    if (r.hold) |h| while (h.load(.acquire)) sleepMs(5);
}

fn awaitReady(r: *const Script) bool {
    const start = nowMs();
    while (!r.ready.load(.acquire)) {
        if (nowMs() - start > cue_watchdog_ms) return false;
        sleepMs(1);
    }
    return true;
}

/// One Modbus-TCP read of four holding registers: 12 bytes out, 17 bytes back.
const req_len = 12;
const rep_len = 17;

fn readReq(buf: *[req_len]u8, txid: u16) []const u8 {
    return modbus.tcp.encodeAdu(buf, txid, 1, &.{ 0x03, 0, 0, 0, 4 }) catch unreachable;
}

const Rig = struct {
    holdings: [4]u16 = .{ 1, 2, 3, 4 },
    slave: @import("adapters.zig").Modbus = undefined,
    f: Fleet,
    node: NodeId = 0,

    fn init(self: *Rig, gpa: std.mem.Allocator) !void {
        self.holdings = .{ 1, 2, 3, 4 };
        self.slave = @import("adapters.zig").Modbus.init(
            .{ .unit_id = 1, .framing = .tcp },
            .{ .holding_registers = .{ .base = 0, .values = &self.holdings } },
        );
        self.f = try Fleet.init(gpa, .{ .max_frame_len = 512, .outbox_bytes = 1 << 16 });
        self.node = try self.f.addNode(.{ .node = self.slave.node(), .tag = 1 });
    }

    fn deinit(self: *Rig) void {
        self.f.deinit();
    }
};

/// Start `scripts` against a listener the test owns and serve them with `serveTcpOn`.
fn serveOnWith(gpa: std.mem.Allocator, f: *Fleet, node: NodeId, opts: Options, scripts: []Script) !Report {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch return socketSkip("loopback listen failed");
    defer listener.socket.close(io);
    const port = listener.socket.address.getPort();
    var threads: [4]?std.Thread = @splat(null);
    for (scripts, 0..) |*s, i| {
        s.port = port;
        threads[i] = try std.Thread.spawn(.{}, scriptClient, .{s});
    }
    const res = serveTcpOn(gpa, io, f, node, &listener, opts);
    for (threads) |t| if (t) |th| th.join();
    return res;
}

test "serveTcpOn: the report counts exactly what crossed the wire; a split frame is reassembled" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    const r2 = readReq(&b2, 2);
    // request 1 and the first 5 bytes of request 2 in one write, the rest later
    var first: [req_len + 5]u8 = undefined;
    @memcpy(first[0..req_len], r1);
    @memcpy(first[req_len..], r2[0..5]);
    var scripts = [_]Script{.{
        .steps = &.{ .{ .bytes = &first, .gap_ms = 60 }, .{ .bytes = r2[5..] } },
        .want_bytes = 2 * rep_len,
        .linger_ms = 50,
    }};
    const rep = try serveOnWith(gpa, &rig.f, rig.node, .{ .idle_ms = 20 }, &scripts);
    try testing.expect(rep.connected);
    try testing.expectEqual(@as(usize, 1), rep.sessions);
    try testing.expectEqual(@as(usize, 2 * req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 2 * rep_len), rep.bytes_out);
    try testing.expectEqual(@as(usize, 2), rep.frames_out);
    try testing.expectEqual(@as(usize, 2 * rep_len), scripts[0].got);
    // The session lasted at least the client's own gap and linger.
    try testing.expect(rep.duration_ms >= 100);
}

test "serveTcpOn: a frame bigger than the read buffer is dropped and the session carries on" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    var scripts = [_]Script{.{ .steps = &.{.{ .bytes = r1, .gap_ms = 60 }}, .linger_ms = 40 }};
    const rep = try serveOnWith(gpa, &rig.f, rig.node, .{ .idle_ms = 20, .read_buf = 8 }, &scripts);
    // 8 bytes fill the buffer with no complete frame in it (dropped), then the last 4 are read: two reads.
    try testing.expectEqual(@as(usize, req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 0), rep.frames_out);
}

test "serveTcpOn: an idle round still advances the fleet, so unsolicited traffic goes out" {
    const gpa = testing.allocator;
    const Ticker = struct {
        fn deliverFn(_: *anyopaque, _: []const u8, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
            return null;
        }
        fn tickFn(_: *anyopaque, out: []u8, _: Time) node_mod.NodeError!?[]const u8 {
            @memcpy(out[0..4], "TICK");
            return out[0..4];
        }
    };
    var dummy: u8 = 0;
    var f = try Fleet.init(gpa, .{});
    defer f.deinit();
    const id = try f.addNode(.{
        .node = .{ .ctx = &dummy, .vtable = &.{ .deliver = Ticker.deliverFn, .tick = Ticker.tickFn } },
        .tick_period_ms = 30,
    });
    var scripts = [_]Script{.{ .want_bytes = 4 }};
    const rep = try serveOnWith(gpa, &f, id, .{ .idle_ms = 20 }, &scripts);
    try testing.expect(scripts[0].got >= 4);
    try testing.expectEqual(@as(usize, 0), rep.bytes_in);
    try testing.expect(rep.frames_out >= 1);
    try testing.expect(rep.bytes_out >= 4);
}

/// Run `serveTcp` under `CueIo`, with every script queued in the backlog (in order) before the first accept.
fn runServeTcp(gpa: std.mem.Allocator, f: *Fleet, node: NodeId, opts: Options, scripts: []Script) !Report {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cue: CueIo = .init(io, .{ .hold_after_listens = 1 });
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var fut = try io.concurrent(serveTcp, .{ gpa, cue.io(), f, node, addr, opts });
    if (!awaitCue(&CueIo.listens, 1)) return neverListened(io, &fut, "serveTcp cannot bind 127.0.0.1");
    var threads: [4]?std.Thread = @splat(null);
    for (scripts, 0..) |*s, i| {
        s.port = CueIo.port(0);
        threads[i] = std.Thread.spawn(.{}, scriptClient, .{s}) catch |e| {
            CueIo.go.store(1, .release);
            cancelQuietly(io, &fut);
            for (threads) |t| if (t) |th| th.join();
            return e;
        };
        if (!awaitReady(s)) {
            CueIo.go.store(1, .release);
            cancelQuietly(io, &fut);
            for (threads) |t| if (t) |th| th.join();
            return error.TestUnexpectedResult;
        }
    }
    CueIo.go.store(1, .release);
    const res = fut.await(io);
    for (threads) |t| if (t) |th| th.join();
    return res catch |e| switch (e) {
        error.BindFailed => socketSkip("serveTcp cannot bind 127.0.0.1"),
        else => e,
    };
}

test "serveTcp: max_sessions peers are served one after another, the next one is not" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    const r2 = readReq(&b2, 2);
    const two = [_]ScriptStep{ .{ .bytes = r1, .gap_ms = 30 }, .{ .bytes = r2 } };
    var scripts = [_]Script{
        .{ .steps = &two, .want_bytes = 2 * rep_len, .linger_ms = 30 },
        .{ .steps = &.{.{ .bytes = r1 }}, .want_bytes = rep_len },
        .{ .steps = &.{.{ .bytes = r2 }}, .want_bytes = rep_len }, // never served
    };
    const rep = try runServeTcp(gpa, &rig.f, rig.node, .{ .idle_ms = 20, .max_sessions = 2 }, &scripts);
    try testing.expect(rep.connected);
    try testing.expectEqual(@as(usize, 2), rep.sessions);
    try testing.expectEqual(@as(usize, 3 * req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 3), rep.frames_in);
    try testing.expectEqual(@as(usize, 3 * rep_len), rep.bytes_out);
    try testing.expectEqual(@as(usize, 3), rep.frames_out);
    try testing.expect(rep.duration_ms >= 30);
    try testing.expectEqual(@as(usize, 2 * rep_len), scripts[0].got);
    try testing.expectEqual(@as(usize, rep_len), scripts[1].got);
    try testing.expectEqual(@as(usize, 0), scripts[2].got);
}

test "serveTcp: when run_ms runs out after a session, the report is returned, not NoPeer" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var scripts = [_]Script{.{ .steps = &.{.{ .bytes = readReq(&b1, 1) }}, .want_bytes = rep_len }};
    const rep = try runServeTcp(gpa, &rig.f, rig.node, .{ .idle_ms = 20, .max_sessions = 3, .run_ms = 700 }, &scripts);
    try testing.expectEqual(@as(usize, 1), rep.sessions);
    try testing.expect(rep.connected);
    try testing.expectEqual(@as(usize, rep_len), scripts[0].got);
}

/// `serveTcpMulti` under `CueIo` with one listener per binding; scripts[i] goes to listener `port_of[i]`.
fn runServeMulti(gpa: std.mem.Allocator, f: *Fleet, bindings: []const Binding, opts: MultiOptions, scripts: []Script, port_of: []const usize) !MultiReport {
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cue: CueIo = .init(io, .{ .hold_after_listens = @intCast(bindings.len) });
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), f, bindings, opts });
    if (!awaitCue(&CueIo.listens, @intCast(bindings.len))) return neverListened(io, &fut, "serveTcpMulti cannot bind 127.0.0.1");
    const threads = try gpa.alloc(?std.Thread, scripts.len);
    defer gpa.free(threads);
    @memset(threads, null);
    for (scripts, 0..) |*s, i| {
        s.port = CueIo.port(port_of[i]);
        threads[i] = std.Thread.spawn(.{}, scriptClient, .{s}) catch |e| {
            CueIo.go.store(1, .release);
            cancelQuietly(io, &fut);
            for (threads) |t| if (t) |th| th.join();
            return e;
        };
        if (!awaitReady(s)) {
            CueIo.go.store(1, .release);
            cancelQuietly(io, &fut);
            for (threads) |t| if (t) |th| th.join();
            return error.TestUnexpectedResult;
        }
    }
    CueIo.go.store(1, .release);
    const res = fut.await(io);
    for (threads) |t| if (t) |th| th.join();
    return res catch |e| switch (e) {
        error.BindFailed => socketSkip("serveTcpMulti cannot bind 127.0.0.1"),
        else => e,
    };
}

test "serveTcpMulti: exact counters, replies go to the asker only, and the run ends when every peer has left" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    const r2 = readReq(&b2, 2);
    const two = [_]ScriptStep{ .{ .bytes = r1, .gap_ms = 80 }, .{ .bytes = r2 } };
    var scripts = [_]Script{
        .{ .steps = &two, .want_bytes = 2 * rep_len, .linger_ms = 40 },
        .{ .steps = &two, .want_bytes = 2 * rep_len, .linger_ms = 40, .start_delay_ms = 40 },
    };
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    // run_ms = 0: the loop ends by itself once both peers have hung up.
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .max_peers = 2 }, &scripts, &.{ 0, 0 });
    try testing.expectEqual(@as(usize, 2), rep.peers_accepted);
    try testing.expectEqual(@as(usize, 0), rep.peers_refused);
    try testing.expectEqual(@as(usize, 4 * req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 4), rep.frames_in);
    // one reply per request, each to the peer that asked: not fanned out to both
    try testing.expectEqual(@as(usize, 4 * rep_len), rep.bytes_out);
    try testing.expectEqual(@as(usize, 4), rep.frames_out);
    try testing.expectEqual(@as(usize, 2 * rep_len), scripts[0].got);
    try testing.expectEqual(@as(usize, 2 * rep_len), scripts[1].got);
    try testing.expect(rep.duration_ms >= 40);
}

test "serveTcpMulti: a hundred masters at one fleet, all connected at once, each answered, none refused" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    const masters = 100;
    var reqs: [masters][req_len]u8 = undefined;
    var steps: [masters][1]ScriptStep = undefined;
    var scripts: [masters]Script = undefined;
    var served: std.atomic.Value(u32) = .init(0);
    for (&scripts, &steps, &reqs, 0..) |*sc, *st, *rq, i| {
        st.* = .{.{ .bytes = readReq(rq, @intCast(i + 1)) }};
        // All ask at once, and nobody leaves before all have been answered.
        sc.* = .{ .steps = st, .want_bytes = rep_len, .served = &served, .everybody = masters };
    }
    var ports: [masters]usize = @splat(0);
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .max_peers = masters }, &scripts, &ports);
    try testing.expectEqual(@as(usize, masters), rep.peers_accepted);
    try testing.expectEqual(@as(usize, 0), rep.peers_refused);
    try testing.expectEqual(@as(usize, masters), rep.peak_concurrent);
    try testing.expectEqual(@as(usize, masters), rep.frames_in);
    try testing.expectEqual(@as(usize, masters * req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, masters), rep.frames_out);
    try testing.expectEqual(@as(usize, masters * rep_len), rep.bytes_out);
    for (scripts, 0..) |sc, i| {
        try testing.expectEqual(@as(usize, rep_len), sc.got);
        try testing.expectEqual(@as(u16, @intCast(i + 1)), sc.txid);
    }
}

test "serveTcpMulti: a connection beyond max_peers is refused when it is accepted, not before" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var rig2: Rig = undefined;
    try rig2.init(gpa);
    defer rig2.deinit();
    // Two listeners ready in the same round, one slot: the first is served, the second is refused.
    var b1: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    var scripts = [_]Script{
        .{ .steps = &.{.{ .bytes = r1 }}, .want_bytes = rep_len, .linger_ms = 30 },
        .{ .steps = &.{.{ .bytes = r1 }}, .want_bytes = rep_len },
    };
    const f = &rig.f;
    const n2 = try f.addNode(.{ .node = rig2.slave.node(), .tag = 2 });
    const bindings = [_]Binding{
        .{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } },
        .{ .node = n2, .address = .{ .ip4 = .loopback(0) } },
    };
    const rep = try runServeMulti(gpa, f, &bindings, .{ .idle_ms = 20, .max_peers = 1 }, &scripts, &.{ 0, 1 });
    try testing.expectEqual(@as(usize, 1), rep.peers_accepted);
    try testing.expectEqual(@as(usize, 1), rep.peers_refused);
    try testing.expectEqual(@as(usize, 1), rep.peak_concurrent);
    try testing.expectEqual(@as(usize, rep_len), scripts[0].got);
    try testing.expectEqual(@as(usize, 0), scripts[1].got);
}

test "serveTcpMulti: while every slot is taken the listener is not polled, so a waiting peer is served later, not refused" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    // A holds the only slot for a while; B connects meanwhile and waits in the backlog.
    var scripts = [_]Script{
        .{ .steps = &.{.{ .bytes = r1 }}, .want_bytes = rep_len, .linger_ms = 250 },
        .{ .steps = &.{.{ .bytes = r1 }}, .want_bytes = rep_len },
    };
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .max_peers = 1, .run_ms = 1500 }, &scripts, &.{ 0, 0 });
    try testing.expectEqual(@as(usize, 0), rep.peers_refused);
    try testing.expectEqual(@as(usize, 2), rep.peers_accepted);
    try testing.expectEqual(@as(usize, rep_len), scripts[1].got); // served once A had left
    try testing.expectEqual(@as(usize, 1), rep.peak_concurrent);
}

const TickerNode = struct {
    fn deliverFn(_: *anyopaque, _: []const u8, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
        return null;
    }
    fn tickFn(_: *anyopaque, out: []u8, _: Time) node_mod.NodeError!?[]const u8 {
        @memcpy(out[0..4], "TICK");
        return out[0..4];
    }
};

test "serveTcpOn: max_frames stops after exactly that many reads" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    var b3: [req_len]u8 = undefined;
    const steps = [_]ScriptStep{
        .{ .bytes = readReq(&b1, 1), .gap_ms = 40 },
        .{ .bytes = readReq(&b2, 2), .gap_ms = 60 },
        .{ .bytes = readReq(&b3, 3) },
    };
    var scripts = [_]Script{.{ .steps = &steps, .want_bytes = 2 * rep_len }};
    const rep = try serveOnWith(gpa, &rig.f, rig.node, .{ .idle_ms = 20, .max_frames = 2 }, &scripts);
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 2 * req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_out);
}

test "serveTcpOn: another node's unsolicited frames are not written to this peer" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var dummy: u8 = 0;
    _ = try rig.f.addNode(.{
        .node = .{ .ctx = &dummy, .vtable = &.{ .deliver = TickerNode.deliverFn, .tick = TickerNode.tickFn } },
        .tick_period_ms = 30,
    });
    var b1: [req_len]u8 = undefined;
    var scripts = [_]Script{.{ .steps = &.{.{ .bytes = readReq(&b1, 1) }}, .want_bytes = rep_len, .linger_ms = 200 }};
    const rep = try serveOnWith(gpa, &rig.f, rig.node, .{ .idle_ms = 20 }, &scripts);
    try testing.expectEqual(@as(usize, 1), rep.frames_out);
    try testing.expectEqual(@as(usize, rep_len), rep.bytes_out);
    try testing.expectEqual(@as(usize, rep_len), scripts[0].got);
}

const UdpClient = struct {
    port: u16,
    requests: []const []const u8,
    replies: usize = 0,
    reply_bytes: usize = 0,
};

fn udpClient(c: *UdpClient) void {
    var threaded = std.Io.Threaded.init(testing.allocator, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var sock = (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch return;
    defer sock.close(io);
    const dest: std.Io.net.IpAddress = .{ .ip4 = .loopback(c.port) };
    var buf: [256]u8 = undefined;
    for (c.requests) |req| {
        // The server may not have bound yet: resend until a reply comes.
        var tries: usize = 0;
        while (tries < 300) : (tries += 1) {
            sock.send(io, &dest, req) catch return;
            const msg = sock.receiveTimeout(io, &buf, .{ .duration = .{
                .raw = .fromNanoseconds(@as(i96, 100) * 1_000_000),
                .clock = .awake,
            } }) catch {
                // An ICMP refusal returns at once while the server is not bound yet: do not burn the tries.
                sleepMs(10);
                continue;
            };
            c.replies += 1;
            c.reply_bytes += msg.data.len;
            // A zero-length datagram, once the server is certainly bound: it is not a frame.
            if (c.replies == 1) sock.send(io, &dest, &.{}) catch {};
            break;
        }
        if (tries >= 300) {
            // Gave up: feed the server enough datagrams to end its run, so the test fails instead of hanging.
            for (0..4) |_| sock.send(io, &dest, req) catch {};
            return;
        }
    }
}

test "serveUdp: the report counts datagrams and bytes both ways, and replies go back to the sender" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();

    // A free port: bind port 0, read it back, close.
    var probe = (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch return socketSkip("loopback udp bind failed");
    const port = probe.address.getPort();
    probe.close(io);

    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    const reqs = [_][]const u8{ readReq(&b1, 1), readReq(&b2, 2) };
    var c = UdpClient{ .port = port, .requests = &reqs };
    const th = try std.Thread.spawn(.{}, udpClient, .{&c});
    const rep = serveUdp(gpa, io, &rig.f, rig.node, .{ .ip4 = .loopback(port) }, .{
        .idle_ms = 20,
        .max_frames = 2, // run_ms stays 0: the run ends by itself after two datagrams
    }) catch |e| {
        th.join();
        return switch (e) {
            error.BindFailed => socketSkip("serveUdp cannot bind 127.0.0.1"),
            else => e,
        };
    };
    th.join();
    try testing.expect(rep.connected);
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 2 * req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_out);
    try testing.expectEqual(@as(usize, 2 * rep_len), rep.bytes_out);
    try testing.expectEqual(@as(usize, 2), c.replies);
    try testing.expectEqual(@as(usize, 2 * rep_len), c.reply_bytes);
}

test "serveUdp: another node's frames are not sent to this peer" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var dummy: u8 = 0;
    _ = try rig.f.addNode(.{
        .node = .{ .ctx = &dummy, .vtable = &.{ .deliver = TickerNode.deliverFn, .tick = TickerNode.tickFn } },
        .tick_period_ms = 10,
    });
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var probe = (std.Io.net.IpAddress{ .ip4 = .loopback(0) }).bind(io, .{ .mode = .dgram }) catch return socketSkip("loopback udp bind failed");
    const port = probe.address.getPort();
    probe.close(io);
    var b1: [req_len]u8 = undefined;
    const reqs = [_][]const u8{readReq(&b1, 1)};
    var c = UdpClient{ .port = port, .requests = &reqs };
    const th = try std.Thread.spawn(.{}, udpClient, .{&c});
    const rep = serveUdp(gpa, io, &rig.f, rig.node, .{ .ip4 = .loopback(port) }, .{
        .idle_ms = 20,
        .run_ms = 600,
    }) catch |e| {
        th.join();
        return switch (e) {
            error.BindFailed => socketSkip("serveUdp cannot bind 127.0.0.1"),
            else => e,
        };
    };
    th.join();
    // The ticker emits every 10 ms for 600 ms; none of it is this node's.
    try testing.expectEqual(@as(usize, 1), rep.frames_out);
    try testing.expectEqual(@as(usize, rep_len), rep.bytes_out);
    try testing.expect(rep.duration_ms >= 500);
}

test "serveTcpMulti: a frame bigger than the read buffer is dropped and the peer stays served" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var scripts = [_]Script{.{ .steps = &.{.{ .bytes = readReq(&b1, 1), .gap_ms = 60 }}, .linger_ms = 40 }};
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .read_buf = 8, .max_peers = 1 }, &scripts, &.{0});
    try testing.expectEqual(@as(usize, req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 0), rep.frames_out);
}

test "serveTcpMulti: max_frames stops after exactly that many reads" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    var b3: [req_len]u8 = undefined;
    const steps = [_]ScriptStep{
        .{ .bytes = readReq(&b1, 1), .gap_ms = 40 },
        .{ .bytes = readReq(&b2, 2), .gap_ms = 60 },
        .{ .bytes = readReq(&b3, 3) },
    };
    var scripts = [_]Script{.{ .steps = &steps, .want_bytes = 2 * rep_len }};
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .max_frames = 2, .run_ms = 3000 }, &scripts, &.{0});
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_out);
}

test "serveTcpMulti: nobody connecting is NoPeer, and run_ms bounds the wait even with a long idle_ms" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    const t0 = nowMs();
    const res = serveTcpMulti(gpa, io, &rig.f, &bindings, .{ .idle_ms = 3000, .run_ms = 300 });
    if (res) |_| return error.TestUnexpectedResult else |e| {
        if (e == error.BindFailed) return socketSkip("serveTcpMulti cannot bind 127.0.0.1");
        try testing.expectEqual(error.NoPeer, e);
    }
    try testing.expect(nowMs() - t0 < 2500); // not the 3000 ms idle round
}

test "serveTcpMulti: unsolicited traffic reaches the peers of its own listener only" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var dummy: u8 = 0;
    const ticker = try rig.f.addNode(.{
        .node = .{ .ctx = &dummy, .vtable = &.{ .deliver = TickerNode.deliverFn, .tick = TickerNode.tickFn } },
        .tick_period_ms = 30,
    });
    const bindings = [_]Binding{
        .{ .node = ticker, .address = .{ .ip4 = .loopback(0) } },
        .{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } },
    };
    var scripts = [_]Script{
        .{ .want_bytes = 4 }, // on the ticker's listener
        .{ .want_bytes = 4 }, // on the Modbus listener: must never see a TICK; ends when the server hangs up
    };
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .max_peers = 3, .run_ms = 700 }, &scripts, &.{ 0, 1 });
    try testing.expect(scripts[0].got >= 4);
    try testing.expectEqual(@as(usize, 0), scripts[1].got);
    try testing.expectEqual(@as(usize, 2), rep.peers_accepted);
}

test "serveTcpMulti: a frame split across two reads is reassembled" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var b1: [req_len]u8 = undefined;
    const r1 = readReq(&b1, 1);
    const steps = [_]ScriptStep{ .{ .bytes = r1[0..5], .gap_ms = 80 }, .{ .bytes = r1[5..] } };
    var scripts = [_]Script{.{ .steps = &steps, .want_bytes = rep_len }};
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    const rep = try runServeMulti(gpa, &rig.f, &bindings, .{ .idle_ms = 20, .max_peers = 1, .run_ms = 1500 }, &scripts, &.{0});
    try testing.expectEqual(@as(usize, rep_len), scripts[0].got);
    try testing.expectEqual(@as(usize, req_len), rep.bytes_in);
    try testing.expectEqual(@as(usize, 2), rep.frames_in);
    try testing.expectEqual(@as(usize, 1), rep.frames_out);
}

// ── who gets the reply ──────────────────────────────────────────────────────

/// A node whose `deliver` holds the serving thread until the test lets it go.
/// What the test writes to other peers meanwhile is waiting, all of it, when
/// the next poll round starts.
const Gate = struct {
    entered: std.atomic.Value(u32) = .init(0),
    open: std.atomic.Value(u32) = .init(0),

    fn node(self: *Gate) node_mod.Node {
        return .{ .ctx = self, .vtable = &.{ .deliver = deliverFn } };
    }

    fn deliverFn(ctx: *anyopaque, _: []const u8, _: []u8, _: Time) node_mod.NodeError!?[]const u8 {
        const self: *Gate = @ptrCast(@alignCast(ctx));
        self.entered.store(1, .release);
        _ = awaitCue(&self.open, 1);
        return null;
    }
};

fn dial(io: std.Io, port: u16) !std.Io.net.Stream {
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(port) };
    return addr.connect(io, .{ .mode = .stream });
}

fn say(io: std.Io, stream: std.Io.net.Stream, bytes: []const u8) !void {
    var buf: [256]u8 = undefined;
    var w = stream.writer(io, &buf);
    try w.interface.writeAll(bytes);
    try w.interface.flush();
}

/// The next reply on `stream` must be the one to request `txid`.
fn expectReply(stream: std.Io.net.Stream, txid: u16) !void {
    var got: [rep_len]u8 = undefined;
    var have: usize = 0;
    while (have < got.len) {
        if (!awaitReply(stream.socket.handle)) return error.TestExpectedReply;
        const n = try std.posix.read(stream.socket.handle, got[have..]);
        if (n == 0) return error.TestExpectedReply;
        have += n;
    }
    try testing.expectEqual(txid, std.mem.readInt(u16, got[0..2], .big));
}

fn twoWaitingMasters(link: fleet_mod.LinkFaults) !void {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    try rig.f.addFault(.{ .at_ms = 0, .node = rig.node, .kind = .{ .link = link } });
    var gate: Gate = .{};
    const gate_node = try rig.f.addNode(.{ .node = gate.node() });
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cue: CueIo = .init(io, .{});
    const bindings = [_]Binding{
        .{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } },
        .{ .node = gate_node, .address = .{ .ip4 = .loopback(0) } },
    };
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &rig.f, &bindings, MultiOptions{ .idle_ms = 20, .run_ms = 90_000, .max_peers = 3 } });
    defer cancelQuietly(io, &fut);
    defer gate.open.store(1, .release);
    if (!awaitCue(&CueIo.listens, 2)) return socketSkip("serveTcpMulti cannot bind 127.0.0.1");

    const a = try dial(io, CueIo.port(0));
    defer a.close(io);
    const b = try dial(io, CueIo.port(0));
    defer b.close(io);
    const g = try dial(io, CueIo.port(1));
    defer g.close(io);
    try testing.expect(awaitCue(&CueIo.accepted, 3));
    try say(io, g, "hold");
    try testing.expect(awaitCue(&gate.entered, 1));
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    try say(io, a, readReq(&b1, 1));
    try say(io, b, readReq(&b2, 2));
    gate.open.store(1, .release);
    try expectReply(a, 1);
    try expectReply(b, 2);
}

test "serveTcpMulti: two masters waiting in the same round each get their own reply" {
    try twoWaitingMasters(.{});
}

test "serveTcpMulti: a delayed link still answers each of two waiting masters" {
    try twoWaitingMasters(.{ .delay_ms = 60 });
}

test "serveTcpMulti: a duplicated frame is answered twice, both times to its asker" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    try rig.f.addFault(.{ .at_ms = 0, .node = rig.node, .kind = .{ .link = .{ .dup_permille = 1000, .delay_ms = 30 } } });
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cue: CueIo = .init(io, .{});
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &rig.f, &bindings, MultiOptions{ .idle_ms = 20, .run_ms = 90_000 } });
    defer cancelQuietly(io, &fut);
    if (!awaitCue(&CueIo.listens, 1)) return socketSkip("serveTcpMulti cannot bind 127.0.0.1");
    const a = try dial(io, CueIo.port(0));
    defer a.close(io);
    const b = try dial(io, CueIo.port(0));
    defer b.close(io);
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    try say(io, a, readReq(&b1, 1));
    try say(io, b, readReq(&b2, 2));
    // Duplicated on the way in and again on the way out: four of each.
    for (0..4) |_| try expectReply(a, 1);
    for (0..4) |_| try expectReply(b, 2);
}

test "serveTcpMulti: a reply for a master that has left goes to nobody" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    try rig.f.addFault(.{ .at_ms = 0, .node = rig.node, .kind = .{ .link = .{ .delay_ms = 150 } } });
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cue: CueIo = .init(io, .{});
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &rig.f, &bindings, MultiOptions{ .idle_ms = 20, .run_ms = 90_000 } });
    defer cancelQuietly(io, &fut);
    if (!awaitCue(&CueIo.listens, 1)) return socketSkip("serveTcpMulti cannot bind 127.0.0.1");
    const b = try dial(io, CueIo.port(0));
    defer b.close(io);
    const a = try dial(io, CueIo.port(0));
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    {
        defer a.close(io);
        try testing.expect(awaitCue(&CueIo.accepted, 2));
        try say(io, a, readReq(&b1, 1));
    }
    try say(io, b, readReq(&b2, 2));
    try expectReply(b, 2);
}

fn twoSessions(gpa: std.mem.Allocator, io: std.Io, f: *Fleet, node: NodeId, listener: *std.Io.net.Server) !void {
    for (0..2) |_| _ = try serveTcpOn(gpa, io, f, node, listener, .{ .idle_ms = 20, .run_ms = 90_000 });
}

test "serveTcpOn: a delayed reply to the previous session's master is not given to the next one" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    try rig.f.addFault(.{ .at_ms = 0, .node = rig.node, .kind = .{ .link = .{ .delay_ms = 150 } } });
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch return socketSkip("loopback listen failed");
    defer listener.socket.close(io);
    const port = listener.socket.address.getPort();
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    // Both are in the backlog, in this order, before the server starts.
    const a = try dial(io, port);
    {
        defer a.close(io);
        try say(io, a, readReq(&b1, 1));
    }
    const b = try dial(io, port);
    var fut = blk: {
        errdefer b.close(io);
        try say(io, b, readReq(&b2, 2));
        break :blk try io.concurrent(twoSessions, .{ gpa, io, &rig.f, rig.node, &listener });
    };
    defer cancelQuietly(io, &fut);
    defer b.close(io); // runs first: the hang-up ends the second session
    try expectReply(b, 2);
}

test "serveUdp: a delayed link still answers each sender, not the one that spoke last" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    try rig.f.addFault(.{ .at_ms = 0, .node = rig.node, .kind = .{ .link = .{ .delay_ms = 100 } } });
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var probe = any.bind(io, .{ .mode = .dgram }) catch return socketSkip("loopback udp bind failed");
    const dest: std.Io.net.IpAddress = .{ .ip4 = .loopback(probe.address.getPort()) };
    probe.close(io);
    var cue: CueIo = .init(io, .{});
    var fut = try io.concurrent(serveUdp, .{ gpa, cue.io(), &rig.f, rig.node, dest, Options{ .idle_ms = 20, .run_ms = 90_000 } });
    defer cancelQuietly(io, &fut);
    // Waiting in a receive means bound.
    if (!awaitCue(&CueIo.receive_entered, 1)) return socketSkip("serveUdp cannot bind 127.0.0.1");

    var a = try any.bind(io, .{ .mode = .dgram });
    defer a.close(io);
    var b = try any.bind(io, .{ .mode = .dgram });
    defer b.close(io);
    var b1: [req_len]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    var b3: [req_len]u8 = undefined;
    try a.send(io, &dest, readReq(&b1, 1));
    try b.send(io, &dest, readReq(&b2, 2));
    try a.send(io, &dest, readReq(&b3, 3));
    for ([_]struct { s: *std.Io.net.Socket, txid: u16 }{ .{ .s = &a, .txid = 1 }, .{ .s = &b, .txid = 2 }, .{ .s = &a, .txid = 3 } }) |want| {
        if (!awaitReply(want.s.handle)) return error.TestExpectedReply;
        var buf: [64]u8 = undefined;
        const msg = try want.s.receive(io, &buf);
        try testing.expectEqual(@as(usize, rep_len), msg.data.len);
        try testing.expectEqual(want.txid, std.mem.readInt(u16, msg.data[0..2], .big));
    }
}

/// One request with junk longer than the fleet's frame glued behind it.
fn oversized(buf: *[req_len + 600]u8, txid: u16) []const u8 {
    @memset(buf, 0xFF);
    _ = readReq(buf[0..req_len], txid);
    return buf;
}

test "serveTcpOn: a frame longer than the fleet carries does not end the session" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var listener = addr.listen(io, .{ .reuse_address = true }) catch return socketSkip("loopback listen failed");
    defer listener.socket.close(io);
    const a = try dial(io, listener.socket.address.getPort());
    var fut = blk: {
        errdefer a.close(io);
        break :blk try io.concurrent(serveTcpOnConcrete, .{ gpa, io, &rig.f, rig.node, &listener, Options{ .idle_ms = 20, .run_ms = 90_000 } });
    };
    defer cancelQuietly(io, &fut);
    defer a.close(io);
    var long: [req_len + 600]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    try say(io, a, oversized(&long, 1));
    try expectReply(a, 1);
    try say(io, a, readReq(&b2, 2));
    try expectReply(a, 2);
}

test "serveTcpMulti: a frame longer than the fleet carries does not repeat the one before it" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    var cue: CueIo = .init(io, .{});
    const bindings = [_]Binding{.{ .node = rig.node, .address = .{ .ip4 = .loopback(0) } }};
    var fut = try io.concurrent(serveTcpMulti, .{ gpa, cue.io(), &rig.f, &bindings, MultiOptions{ .idle_ms = 20, .run_ms = 90_000 } });
    defer cancelQuietly(io, &fut);
    if (!awaitCue(&CueIo.listens, 1)) return socketSkip("serveTcpMulti cannot bind 127.0.0.1");
    const a = try dial(io, CueIo.port(0));
    defer a.close(io);
    var long: [req_len + 600]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    try say(io, a, oversized(&long, 1));
    try expectReply(a, 1);
    try say(io, a, readReq(&b2, 2));
    try expectReply(a, 2);
}

test "serveUdp: a datagram longer than the fleet carries does not end the server" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const any: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    var probe = any.bind(io, .{ .mode = .dgram }) catch return socketSkip("loopback udp bind failed");
    const dest: std.Io.net.IpAddress = .{ .ip4 = .loopback(probe.address.getPort()) };
    probe.close(io);
    var cue: CueIo = .init(io, .{});
    var fut = try io.concurrent(serveUdp, .{ gpa, cue.io(), &rig.f, rig.node, dest, Options{ .idle_ms = 20, .run_ms = 90_000 } });
    defer cancelQuietly(io, &fut);
    if (!awaitCue(&CueIo.receive_entered, 1)) return socketSkip("serveUdp cannot bind 127.0.0.1");
    var a = try any.bind(io, .{ .mode = .dgram });
    defer a.close(io);
    var long: [req_len + 600]u8 = undefined;
    var b2: [req_len]u8 = undefined;
    try a.send(io, &dest, oversized(&long, 1));
    try a.send(io, &dest, readReq(&b2, 2));
    if (!awaitReply(a.handle)) return error.TestExpectedReply;
    var buf: [64]u8 = undefined;
    const msg = try a.receive(io, &buf);
    try testing.expectEqual(@as(u16, 2), std.mem.readInt(u16, msg.data[0..2], .big));
}

test "serveTcpMulti: a binding for no node and buffers that do not fit are errors" {
    const gpa = testing.allocator;
    var rig: Rig = undefined;
    try rig.init(gpa);
    defer rig.deinit();
    var threaded = std.Io.Threaded.init(gpa, .{});
    defer threaded.deinit();
    const io = threaded.io();
    const addr: std.Io.net.IpAddress = .{ .ip4 = .loopback(0) };
    const none = [_]Binding{.{ .node = 1, .address = addr }};
    try testing.expectError(error.UnknownNode, serveTcpMulti(gpa, io, &rig.f, &none, .{ .run_ms = 50 }));
    const one = [_]Binding{.{ .node = rig.node, .address = addr }};
    for ([_]usize{ std.math.maxInt(usize) / 2, std.math.maxInt(usize) / 16 }) |read_buf| {
        const res = serveTcpMulti(gpa, io, &rig.f, &one, .{ .run_ms = 50, .max_peers = 64, .read_buf = read_buf });
        if (res) |_| return error.TestUnexpectedResult else |e| switch (e) {
            error.BindFailed => return socketSkip("serveTcpMulti cannot bind 127.0.0.1"),
            else => try testing.expectEqual(@as(anyerror, error.OutOfMemory), e),
        }
    }
}
