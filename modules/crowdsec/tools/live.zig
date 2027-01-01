// SPDX-License-Identifier: MIT

//! live-crowdsec -- the module against a real CrowdSec daemon in a container.
//!
//! THIS IS A PROGRAM, NOT A TEST, and it needs the internet: the container installs CrowdSec's own nginx parser and HTTP
//! scenarios from its hub when it starts. Nothing is sent to CrowdSec's central API (`DISABLE_ONLINE_API`), so no blocklist
//! comes either; every address is of the documentation ranges. It needs `podman` and the ports 18080 and 18081.
//!
//!   zig build live-crowdsec        # from the repository root; exit 1 on any surprise; about a minute
//!
//! What it shows, each with the daemon's own tool as the other side:
//! - verdicts: added, deleted, a range, a captcha, and the longer of two bans deleted;
//! - what was refused, in `cscli metrics show bouncers`;
//! - alerts: one the profile makes a ban of, one with a ban of its own, one that is noted only;
//! - log lines of `accesslog`, through its queue, `Events` and the parser of `00-zig-libs-message.yaml`, until CrowdSec's
//!   scenario bans the address in them.

const std = @import("std");
const accesslog = @import("accesslog");
const crowdsec = @import("crowdsec");
const http = @import("http");
const netaddr = @import("netaddr");

const image = "docker.io/crowdsecurity/crowdsec:latest";
const name = "zig-libs-crowdsec-live";
const tools = "modules/crowdsec/tools/";
const log_key = "live-run-key";

const Live = struct {
    gpa: std.mem.Allocator,
    arena: std.mem.Allocator,
    io: std.Io,
    failures: u32 = 0,

    fn run(l: *Live, argv: []const []const u8) ![]const u8 {
        const res = try std.process.run(l.arena, l.io, .{ .argv = argv, .timeout = .{ .duration = .{ .raw = .fromSeconds(120), .clock = .awake } } });
        if (res.term == .exited and res.term.exited == 0) return res.stdout;
        std.debug.print("live-crowdsec: {s} {s} failed: {s}\n", .{ argv[0], argv[1], res.stderr });
        return error.CommandFailed;
    }

    fn cscli(l: *Live, args: []const []const u8) ![]const u8 {
        return l.run(try std.mem.concat(l.arena, []const u8, &.{ &.{ "podman", "exec", name, "cscli" }, args }));
    }

    fn check(l: *Live, what: []const u8, ok: bool) void {
        std.debug.print("{s} {s}\n", .{ if (ok) "ok  " else "FAIL", what });
        if (!ok) l.failures += 1;
    }

    fn sleep(l: *Live, ms: i64) !void {
        try l.io.sleep(.fromMilliseconds(ms), .awake);
    }
};

fn ip(text: []const u8) netaddr.Ip {
    return netaddr.parseIp(text).?;
}

pub fn main(init: std.process.Init) !u8 {
    var l: Live = .{ .gpa = init.gpa, .arena = init.arena.allocator(), .io = init.io };
    _ = std.process.run(l.arena, l.io, .{ .argv = &.{ "podman", "rm", "-f", "-i", name } }) catch {};
    _ = try l.run(&.{
        "podman",   "create",
        "--name",   name,
        "--memory", "1g",
        "-e",       "DISABLE_ONLINE_API=true",
        "-e",       "CROWDSEC_BYPASS_DB_VOLUME_CHECK=true",
        "-e",       "COLLECTIONS=crowdsecurity/nginx crowdsecurity/base-http-scenarios",
        "-p",       "127.0.0.1:18080:8080",
        "-p",       "127.0.0.1:18081:8081",
        image,
    });
    defer _ = std.process.run(l.arena, l.io, .{ .argv = &.{ "podman", "rm", "-f", "-i", name } }) catch {};
    _ = try l.run(&.{ "podman", "start", name });
    try waitReady(&l);
    const cwd = std.Io.Dir.cwd();
    const shipped = try cwd.readFileAlloc(l.io, tools ++ "acquis-http.yaml", l.arena, .limited(4096));
    const open = try std.mem.replaceOwned(u8, l.arena, shipped, "127.0.0.1:8081", "0.0.0.0:8081");
    const ours = ".zig-cache/live-crowdsec-http.yaml";
    try cwd.writeFile(l.io, .{ .sub_path = ours, .data = try std.mem.replaceOwned(u8, l.arena, open, "CHANGE ME", log_key) });
    defer cwd.deleteFile(l.io, ours) catch {};
    _ = try l.run(&.{ "podman", "cp", ours, name ++ ":/etc/crowdsec/acquis.d/http.yaml" });
    _ = try l.run(&.{ "podman", "cp", tools ++ "00-zig-libs-message.yaml", name ++ ":/etc/crowdsec/parsers/s00-raw/00-zig-libs-message.yaml" });
    _ = try l.run(&.{ "podman", "restart", name });
    try waitReady(&l);

    const key = std.mem.trim(u8, try l.cscli(&.{ "bouncers", "add", "live", "-o", "raw" }), " \r\n");
    _ = try l.cscli(&.{ "machines", "add", "live", "--password", "live-run-password", "-f", "/dev/null" });

    var client: http.Client = .init(l.io, l.gpa, .{});
    defer client.deinit();
    const url = "http://127.0.0.1:18080";
    var b: crowdsec.Bouncer = undefined;
    try b.init(l.gpa, l.io, &client, .{ .url = url, .api_key = key, .component = "zig-libs-live", .version = "0.1" });
    defer b.deinit();

    try verdicts(&l, &b);
    try metrics(&l, &b);
    try signals(&l, &b, &client, url);
    try events(&l, &b, &client);

    var wrong: crowdsec.Bouncer = undefined;
    try wrong.init(l.gpa, l.io, &client, .{ .url = url, .api_key = "not-a-key" });
    defer wrong.deinit();
    l.check("a key it does not know is Denied", if (wrong.pull()) |_| false else |err| err == error.Denied);

    std.debug.print("{s}\n", .{if (l.failures == 0) "live-crowdsec: all as expected" else "live-crowdsec: FAILED"});
    return @intFromBool(l.failures != 0);
}

fn waitReady(l: *Live) !void {
    for (0..120) |_| {
        const res = try std.process.run(l.arena, l.io, .{ .argv = &.{ "podman", "exec", name, "cscli", "lapi", "status" } });
        if (res.term == .exited and res.term.exited == 0) return;
        try l.sleep(500);
    }
    std.debug.print("live-crowdsec: the daemon does not come up; see podman logs {s}\n", .{name});
    return error.NotReady;
}

fn verdicts(l: *Live, b: *crowdsec.Bouncer) !void {
    const first = try b.pull();
    l.check("an empty daemon: everything was asked for, nothing came", first.all and first.new == 0);
    _ = try l.cscli(&.{ "decisions", "add", "--ip", "192.0.2.10", "--duration", "4h" });
    _ = try l.cscli(&.{ "decisions", "add", "--range", "2001:db8:1::/48", "--duration", "1h" });
    _ = try l.cscli(&.{ "decisions", "add", "--ip", "192.0.2.11", "--type", "captcha" });
    _ = try l.cscli(&.{ "decisions", "add", "--ip", "192.0.2.20", "--duration", "1h" });
    _ = try l.cscli(&.{ "decisions", "add", "--ip", "192.0.2.20", "--duration", "2h" });
    _ = try l.cscli(&.{ "decisions", "add", "--ip", "192.0.2.12", "--duration", "5s" });
    const second = try b.pull();
    l.check("what is new came, six of them", !second.all and second.new == 6 and second.passed == 0);
    l.check("an address", b.refuses(ip("192.0.2.10")));
    l.check("an address in a range", b.refuses(ip("2001:db8:1:2::3")));
    l.check("one beside the range is free", !b.refuses(ip("2001:db8:2::3")));
    l.check("a captcha", b.find(ip("192.0.2.11")).?.kind == .captcha);
    const long = b.find(ip("192.0.2.20")).?;
    l.check("of two bans the longer one", long.left_ms > 3600_000);
    _ = try l.cscli(&.{ "decisions", "delete", "--id", try l.arena.print("{d}", .{long.id}) });
    _ = try l.cscli(&.{ "decisions", "delete", "--ip", "192.0.2.10" });
    _ = try b.pull();
    l.check("the longer one was let go, the shorter one holds", if (b.find(ip("192.0.2.20"))) |v| v.id != long.id and v.left_ms <= 3600_000 else false);
    l.check("one that was let go is free", !b.refuses(ip("192.0.2.10")));
    try l.sleep(5000);
    l.check("one that ended is free without a question", b.find(ip("192.0.2.12")) == null);
}

fn metrics(l: *Live, b: *crowdsec.Bouncer) !void {
    for (0..40) |_| _ = b.refuses(ip("192.0.2.20"));
    try b.sendMetrics();
    const said = try l.cscli(&.{ "metrics", "show", "bouncers", "-o", "json" });
    const refused = try l.arena.print("\"request\":{d}", .{b.stats().refused});
    const flat = try std.mem.replaceOwned(u8, l.arena, said, " ", "");
    l.check("cscli metrics show bouncers has what was refused", std.mem.find(u8, flat, refused) != null and std.mem.find(u8, flat, "active_decisions") != null);
    const list = try l.cscli(&.{ "bouncers", "list", "-o", "json" });
    l.check("cscli bouncers list has the component's name", std.mem.find(u8, list, "zig-libs-live") != null);
}

fn signals(l: *Live, b: *crowdsec.Bouncer, client: *http.Client, url: []const u8) !void {
    var s: crowdsec.Signals = undefined;
    try s.init(l.gpa, l.io, client, .{ .url = url, .machine_id = "live", .password = "live-run-password", .bouncer = b });
    defer s.deinit();
    const one: crowdsec.Signal = .{ .address = ip("203.0.113.7"), .proof = .connected, .scenario = "zig-libs/slow-handshake", .message = "live run", .events = 12 };
    var own = one;
    own.address = ip("2001:db8::7");
    own.ban_s = 90;
    var noted = one;
    noted.address = ip("203.0.113.8");
    noted.remediation = false;
    l.check("three are taken note of", s.report(one) == .queued and s.report(own) == .queued and s.report(noted) == .queued);
    try s.flush();
    l.check("three were sent", s.stats().sent == 3 and s.stats().pending == 0);
    try l.sleep(1000);
    _ = try b.pull();
    l.check("the profile made a ban of 4 hours", if (b.find(one.address)) |v| v.kind == .ban and v.left_ms > 3 * 3600_000 and std.mem.eql(u8, b.decisions.originName(v.origin), "crowdsec") else false);
    l.check("the ban that went with the alert", if (b.find(own.address)) |v| v.left_ms <= 90_000 and std.mem.eql(u8, b.decisions.originName(v.origin), "zig-libs") else false);
    l.check("what is noted only is no ban", b.find(noted.address) == null);
    l.check("one that is banned is not reported again", s.report(one) == .known);
    const list = try l.cscli(&.{ "alerts", "list", "-o", "json" });
    l.check("cscli alerts list has all three", std.mem.count(u8, list, "zig-libs/slow-handshake") >= 3 and std.mem.find(u8, list, "203.0.113.8") != null);
}

fn events(l: *Live, b: *crowdsec.Bouncer, client: *http.Client) !void {
    var e: crowdsec.Events = undefined;
    try e.init(l.gpa, client, .{ .url = "http://127.0.0.1:18081/logs", .header = .{ .name = "X-Log-Key", .value = log_key } });
    defer e.deinit();
    const wall = std.Io.Clock.real.now(l.io);
    {
        var sink: accesslog.AsyncSink = undefined;
        try sink.init(l.gpa, l.io, e.writer(), .{ .format = .combined });
        defer sink.deinit();
        for (0..40) |i| _ = sink.logEntry(.{
            .timestamp_ns = @intCast(wall.nanoseconds),
            .time_formatted = try timeOf(l.arena, wall.toSeconds()),
            .remote_addr = "192.0.2.50",
            .method = "GET",
            .target = try l.arena.print("/missing-{d}.php?\"q\"", .{i}),
            .protocol = if (i % 2 == 0) "HTTP/3.0" else "HTTP/2.0",
            .status = 404,
            .response_bytes = 12,
            .user_agent = "probe \"quoted\" \\ agent",
        });
    }
    l.check("forty lines were taken", e.stats().sent == 40 and e.stats().lost == 0);
    const banned = for (0..20) |_| {
        try l.sleep(1000);
        _ = try b.pull();
        if (b.find(ip("192.0.2.50")) != null) break true;
    } else false;
    l.check("CrowdSec's own scenario banned the address in them", banned);
    // Where they were lost: not read, not parsed, or not poured into a scenario.
    if (!banned) std.debug.print("{s}\n", .{try l.cscli(&.{ "metrics", "show", "acquisition", "parsers", "scenarios" })});
}

/// "01/Jan/2027:09:42:23 +0000"
fn timeOf(arena: std.mem.Allocator, seconds: i64) ![]const u8 {
    const s: std.time.epoch.EpochSeconds = .{ .secs = @intCast(seconds) };
    const day = s.getEpochDay().calculateYearDay();
    const month = day.calculateMonthDay();
    const t = s.getDaySeconds();
    const names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    return arena.print("{d:0>2}/{s}/{d}:{d:0>2}:{d:0>2}:{d:0>2} +0000", .{
        month.day_index + 1, names[month.month.numeric() - 1], day.year,
        t.getHoursIntoDay(), t.getMinutesIntoHour(),           t.getSecondsIntoMinute(),
    });
}
