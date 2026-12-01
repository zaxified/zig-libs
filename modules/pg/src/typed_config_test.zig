// SPDX-License-Identifier: MIT

//! `Config` (the typed configuration): every field `fromConninfo` fills,
//! what an empty value means, and that `clone` owns what it copies.

const std = @import("std");
const Config = @import("Config.zig");
const config = @import("config.zig");
const startup = @import("startup.zig");
const wire = @import("wire.zig");

const testing = std.testing;
const Kind = config.Host.Kind;

const every_field = "host=h1 hostaddr=192.0.2.1 port=5433 user=u dbname=db password=pw application_name=app " ++
    "options=-cx=1 client_encoding=UTF8 replication=database requirepeer=postgres " ++
    "sslmode=require sslcertmode=disable ssl_min_protocol_version=TLSv1.2 ssl_max_protocol_version=TLSv1.3 " ++
    "sslrootcert=/r sslcrl=/c sslcrldir=/cd sslcert=/cert sslkey=/key sslpassword=kp sslkeylogfile=/kl " ++
    "min_protocol_version=3.2 max_protocol_version=3.2 load_balance_hosts=random " ++
    "channel_binding=require require_auth=scram-sha-256 gssencmode=prefer";

fn expectEveryField(cfg: *const Config) !void {
    try testing.expectEqual(@as(usize, 1), cfg.hosts.len);
    try testing.expectEqualStrings("h1", cfg.hosts[0].host.?);
    try testing.expectEqualStrings("192.0.2.1", cfg.hosts[0].hostaddr.?);
    try testing.expectEqual(Config.Host.Port{ .number = 5433 }, cfg.hosts[0].port);
    try testing.expectEqual(Kind.address, cfg.hosts[0].kind());
    try testing.expectEqualStrings("u", cfg.user);
    try testing.expectEqualStrings("db", cfg.database.?);
    try testing.expectEqualStrings("pw", cfg.password.?);
    try testing.expectEqualStrings("app", cfg.application_name.?);
    try testing.expectEqualStrings("-cx=1", cfg.options.?);
    try testing.expectEqualStrings("UTF8", cfg.client_encoding.?);
    try testing.expectEqualStrings("database", cfg.replication.?);
    try testing.expectEqualStrings("postgres", cfg.require_peer.?);
    try testing.expectEqual(wire.ProtocolVersion.v3_2, cfg.min_protocol);
    try testing.expectEqual(wire.ProtocolVersion.v3_2, cfg.max_protocol);
    try testing.expectEqual(config.LoadBalanceHosts.random, cfg.load_balance_hosts);
    try testing.expectEqual(config.ChannelBinding.require, cfg.channel_binding);
    try testing.expectEqual(config.GssEncMode.prefer, cfg.gss_enc_mode);
    try testing.expect(!std.meta.eql(startup.Methods.full, cfg.allowed_auth));
    try testing.expectEqual(config.SslMode.require, cfg.tls.mode);
    try testing.expectEqual(config.SslCertMode.disable, cfg.tls.cert_mode);
    try testing.expect(cfg.tls.sni);
    try testing.expectEqual(std.crypto.tls.ProtocolVersion.tls_1_2, cfg.tls.min_version.?);
    try testing.expectEqual(std.crypto.tls.ProtocolVersion.tls_1_3, cfg.tls.max_version.?);
    try testing.expectEqualStrings("/r", cfg.tls.root_cert.?);
    try testing.expectEqualStrings("/c", cfg.tls.crl.?);
    try testing.expectEqualStrings("/cd", cfg.tls.crl_dir.?);
    try testing.expectEqualStrings("/cert", cfg.tls.cert.?);
    try testing.expectEqualStrings("/key", cfg.tls.key.?);
    try testing.expectEqualStrings("kp", cfg.tls.key_password.?);
    try testing.expectEqualStrings("/kl", cfg.tls.key_log_file.?);
    try testing.expectEqual(@as(usize, 1), cfg.startup_params.len);
    try testing.expectEqualStrings("geqo", cfg.startup_params[0].name);
    try testing.expectEqualStrings("off", cfg.startup_params[0].value);
}

test "fromConninfo fills every field from its keyword" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGGEQO", "off" } } };
    var cfg = try Config.fromConninfo(testing.allocator, every_field, sc.environment("t"), null);
    defer cfg.deinit();
    try expectEveryField(&cfg);
}

test "clone owns every string: the source freed, the copy reads the same" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGGEQO", "off" } } };
    var src = try Config.fromConninfo(testing.allocator, every_field, sc.environment("t"), null);
    var copy = try src.clone(testing.allocator);
    defer copy.deinit();
    src.deinit();
    try expectEveryField(&copy);
}

test "an empty value is no value, as libpq reads it; SNI unless sslsni is not 1" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    var cfg = try Config.fromConninfo(testing.allocator, "host=h user=u options='' client_encoding='' replication='' " ++
        "requirepeer='' sslrootcert='' sslcrl='' sslcrldir='' sslcert='' sslkey='' sslpassword='' sslkeylogfile='' " ++
        "sslsni=''", sc.environment("t"), null);
    defer cfg.deinit();
    inline for (.{ "options", "client_encoding", "replication", "require_peer" }) |f| {
        try testing.expectEqual(@as(?[]const u8, null), @field(cfg, f));
    }
    inline for (.{ "root_cert", "crl", "crl_dir", "cert", "key", "key_password", "key_log_file" }) |f| {
        try testing.expectEqual(@as(?[]const u8, null), @field(cfg.tls, f));
    }
    try testing.expect(!cfg.tls.sni);

    var dflt = try Config.fromConninfo(testing.allocator, "host=h user=u dbname=''", sc.environment("t"), null);
    defer dflt.deinit();
    try testing.expect(dflt.tls.sni);
    // An empty dbname is the default: the user name.
    try testing.expectEqualStrings("u", dflt.database.?);
}

test "Host.kind and name: an empty hostaddr or host counts as none" {
    try testing.expectEqual(Kind.name, (Config.Host{ .host = "h", .hostaddr = "" }).kind());
    try testing.expectEqual(Kind.name, (Config.Host{}).kind());
    try testing.expectEqual(Kind.name, (Config.Host{ .host = "" }).kind());
    try testing.expectEqual(Kind.unix_socket, (Config.Host{ .host = "/run" }).kind());
    try testing.expectEqualStrings("localhost", (Config.Host{ .host = "" }).name());
    try testing.expectEqualStrings("localhost", (Config.Host{}).name());
    try testing.expectEqualStrings("h", (Config.Host{ .host = "h" }).name());
}

test "passwordFor: the host's own, else the configuration's, else none" {
    const hosts = [_]Config.Host{ .{ .host = "a", .password = "pa" }, .{ .host = "b" } };
    const cfg: Config = .{ .hosts = &hosts, .password = "pc" };
    try testing.expectEqualStrings("pa", cfg.passwordFor(0));
    try testing.expectEqualStrings("pc", cfg.passwordFor(1));
    try testing.expectEqualStrings("pc", cfg.passwordFor(2));
    const bare: Config = .{ .hosts = &hosts };
    try testing.expectEqualStrings("", bare.passwordFor(1));
}

test "TLS version names in any case, as libpq compares them" {
    var sc: config.Scripted = .{ .vars = &.{.{ "HOME", "/home/t" }} };
    const V = std.crypto.tls.ProtocolVersion;
    const cases = [_]struct { []const u8, V }{
        .{ "tlsv1.3", .tls_1_3 }, .{ "tlsv1.2", .tls_1_2 }, .{ "tlsv1.1", .tls_1_1 }, .{ "tlsv1", .tls_1_0 },
    };
    for (cases) |cs| {
        var buf: [96]u8 = undefined;
        const text = try std.fmt.bufPrint(&buf, "host=h user=u ssl_min_protocol_version={s}", .{cs[0]});
        var cfg = try Config.fromConninfo(testing.allocator, text, sc.environment("t"), null);
        defer cfg.deinit();
        try testing.expectEqual(cs[1], cfg.tls.min_version.?);
    }
}

test "a host's password from the password file is the host's" {
    var sc: config.Scripted = .{ .vars = &.{ .{ "HOME", "/home/t" }, .{ "PGPASSFILE", "/p" } }, .files = &.{.{ "/p", "h:*:*:*:hpw\n" }} };
    var cfg = try Config.fromConninfo(testing.allocator, "host=h user=u", sc.environment("t"), null);
    defer cfg.deinit();
    try testing.expectEqualStrings("hpw", cfg.hosts[0].password.?);
    try testing.expectEqualStrings("hpw", cfg.passwordFor(0));
}

test "clone copies hosts' passwords and the startup parameters' names and values" {
    const name = try testing.allocator.dupe(u8, "geqo");
    const value = try testing.allocator.dupe(u8, "off");
    const params = [_]wire.StartupParam{.{ .name = name, .value = value }};
    const hosts = [_]Config.Host{.{ .host = "h", .password = "hpw" }};
    const cfg: Config = .{ .hosts = &hosts, .user = "u", .startup_params = &params };
    var copy = try cfg.clone(testing.allocator);
    defer copy.deinit();
    @memset(name, '#');
    @memset(value, '#');
    testing.allocator.free(name);
    testing.allocator.free(value);
    try testing.expectEqualStrings("hpw", copy.hosts[0].password.?);
    try testing.expectEqualStrings("geqo", copy.startup_params[0].name);
    try testing.expectEqualStrings("off", copy.startup_params[0].value);
}

test "clone of a large configuration leaves nothing behind when memory runs out" {
    var hosts: [8]Config.Host = undefined;
    var names: [8][3000]u8 = undefined;
    for (&hosts, &names) |*h, *n| {
        @memset(n, 'h');
        h.* = .{ .host = n, .password = n[0..100] };
    }
    const cfg: Config = .{ .hosts = &hosts, .user = "u", .options = names[0][0..2000] };
    try testing.checkAllAllocationFailures(testing.allocator, struct {
        fn run(a: std.mem.Allocator, c: *const Config) !void {
            var copy = try c.clone(a);
            copy.deinit();
        }
    }.run, .{&cfg});
}
