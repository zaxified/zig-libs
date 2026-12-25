// SPDX-License-Identifier: MIT

//! A client-side cookie jar: what a user agent keeps from `Set-Cookie` and
//! sends back in `Cookie` (RFC 6265 §5.2 parsing, §5.3 storage, §5.4
//! retrieval), with RFC 6265bis's two Secure rules (a `Secure` cookie only
//! from an `https://` response, and a plain response cannot shadow a secure
//! cookie) and its `__Secure-` / `__Host-` (§4.1.3) and `__Http-` /
//! `__Host-Http-` (layered cookies draft) name prefixes. Plug it into `http.Client` with `jar.cookieJar()`.
//!
//! **Which domains a response may set cookies for** is the Public Suffix
//! List's call (`Options.psl`): `bank.co.uk` must not set one for `co.uk`.
//! Without a list the jar is fail-closed: every `Domain` attribute counts as
//! a public suffix, so a cookie is kept host-only when `Domain` names the
//! responding host itself and dropped otherwise. (Go's jar without a list
//! does the opposite -- any server can set cookies for any domain.)
//!
//! Held to Go's `net/http/cookiejar` by `go_jar_oracle.zig`.

const std = @import("std");
const http = @import("http");
const datefmt = @import("datefmt");
const PublicSuffixList = @import("psl.zig").PublicSuffixList;

pub const Options = struct {
    /// The list that decides which `Domain` attributes are allowed. null =
    /// host-only cookies only (see the file doc). Borrowed: must outlive
    /// the jar.
    psl: ?*const PublicSuffixList = null,
    /// Beyond this many cookies the least recently used are evicted
    /// (RFC 6265 §6.1 asks for at least 3000).
    max_cookies: usize = 3000,
    /// Per cookie domain (§6.1: at least 50).
    max_per_domain: usize = 50,
};

/// RFC 6265bis §5.6: a name plus value longer than this is ignored.
pub const max_name_value_bytes = 4096;
/// RFC 6265bis §5.6: an attribute value longer than this is ignored.
pub const max_attribute_bytes = 1024;

/// One `Set-Cookie` field value, parsed (§5.2). Slices borrow the input.
pub const SetCookie = struct {
    name: []const u8,
    value: []const u8,
    /// Expires, as Unix seconds.
    expires: ?i64 = null,
    /// Max-Age in seconds; zero or negative means "expire now".
    max_age: ?i64 = null,
    /// Without its leading dot; never empty (an empty one is ignored).
    domain: ?[]const u8 = null,
    /// Only a value that starts with `/`; anything else is ignored.
    path: ?[]const u8 = null,
    secure: bool = false,
    http_only: bool = false,
    same_site: ?SameSite = null,
    /// The CHIPS `Partitioned` attribute, reported as sent. The jar itself
    /// has one top-level context (like Go's `cookiejar`), so it stores a
    /// partitioned cookie as any other.
    partitioned: bool = false,

    pub const SameSite = enum { strict, lax, none };

    /// Parse one field value; null when the cookie is to be ignored (no `=`
    /// in the name-value pair, an empty name, a control byte, or name plus
    /// value over 4096 bytes). Unknown and malformed attributes are skipped;
    /// the last of each kind wins.
    pub fn parse(field: []const u8) ?SetCookie {
        const nv_end = std.mem.findScalar(u8, field, ';') orelse field.len;
        const nv = field[0..nv_end];
        const eq = std.mem.findScalar(u8, nv, '=') orelse return null;
        var sc: SetCookie = .{
            .name = std.mem.trim(u8, nv[0..eq], wsp),
            .value = std.mem.trim(u8, nv[eq + 1 ..], wsp),
        };
        if (sc.name.len == 0) return null;
        if (hasControl(sc.name) or hasControl(sc.value)) return null;
        if (sc.name.len + sc.value.len > max_name_value_bytes) return null;

        var attrs = std.mem.splitScalar(u8, field[nv_end..], ';');
        _ = attrs.next(); // the (empty) part before the first `;`
        while (attrs.next()) |av| {
            const a_eq = std.mem.findScalar(u8, av, '=');
            const name = std.mem.trim(u8, av[0 .. a_eq orelse av.len], wsp);
            const value = if (a_eq) |e| std.mem.trim(u8, av[e + 1 ..], wsp) else "";
            if (value.len > max_attribute_bytes) continue;
            if (std.ascii.eqlIgnoreCase(name, "expires")) {
                if (parseCookieDate(value)) |t| sc.expires = t;
            } else if (std.ascii.eqlIgnoreCase(name, "max-age")) {
                if (parseMaxAge(value)) |v| sc.max_age = v;
            } else if (std.ascii.eqlIgnoreCase(name, "domain")) {
                // §5.2.3: an empty value SHOULD make the UA ignore the attribute.
                const d = if (value.len != 0 and value[0] == '.') value[1..] else value;
                if (d.len != 0) sc.domain = d;
            } else if (std.ascii.eqlIgnoreCase(name, "path")) {
                sc.path = if (value.len != 0 and value[0] == '/') value else null;
            } else if (std.ascii.eqlIgnoreCase(name, "secure")) {
                sc.secure = true;
            } else if (std.ascii.eqlIgnoreCase(name, "httponly")) {
                sc.http_only = true;
            } else if (std.ascii.eqlIgnoreCase(name, "partitioned")) {
                sc.partitioned = true;
            } else if (std.ascii.eqlIgnoreCase(name, "samesite")) {
                sc.same_site = if (std.ascii.eqlIgnoreCase(value, "strict")) .strict else if (std.ascii.eqlIgnoreCase(value, "lax")) .lax else if (std.ascii.eqlIgnoreCase(value, "none")) .none else null;
            }
        }
        return sc;
    }
};

const wsp = " \t";

fn startsWithIgnoreCase(s: []const u8, prefix: []const u8) bool {
    return s.len >= prefix.len and std.ascii.eqlIgnoreCase(s[0..prefix.len], prefix);
}

/// RFC 6265bis §5.6: CTL other than HTAB makes the cookie ignored.
fn hasControl(s: []const u8) bool {
    for (s) |c| if ((c < 0x20 and c != '\t') or c == 0x7f) return true;
    return false;
}

/// `-? 1*DIGIT`, saturating; null for anything else (§5.2.2).
fn parseMaxAge(v: []const u8) ?i64 {
    const neg = v.len != 0 and v[0] == '-';
    const digits = if (neg) v[1..] else v;
    if (digits.len == 0) return null;
    var n: i64 = 0;
    for (digits) |c| {
        if (c < '0' or c > '9') return null;
        n = std.math.mul(i64, n, 10) catch std.math.maxInt(i64);
        n = std.math.add(i64, n, c - '0') catch std.math.maxInt(i64);
    }
    return if (neg) -n else n;
}

// ── §5.1.1 cookie-date ───────────────────────────────────────────────────

fn isDelimiter(c: u8) bool {
    return c == 0x09 or (c >= 0x20 and c <= 0x2f) or (c >= 0x3b and c <= 0x40) or
        (c >= 0x5b and c <= 0x60) or (c >= 0x7b and c <= 0x7e);
}

/// `n` leading digits (min..max of them) and then a non-digit or the end.
fn leadingDigits(tok: []const u8, min: usize, max: usize) ?u32 {
    var i: usize = 0;
    var v: u32 = 0;
    while (i < tok.len and std.ascii.isDigit(tok[i])) : (i += 1) {
        if (i == max) return null;
        v = v * 10 + (tok[i] - '0');
    }
    if (i < min) return null;
    return v;
}

/// The cookie-date algorithm: tokens in any order, the first that fits
/// each of time, day, month and year is taken. Unix seconds, or null when
/// a part is missing or the date does not exist.
pub fn parseCookieDate(s: []const u8) ?i64 {
    var time: ?[3]u32 = null;
    var day: ?u32 = null;
    var month: ?u32 = null;
    var year: ?u32 = null;
    var i: usize = 0;
    while (i < s.len) {
        while (i < s.len and isDelimiter(s[i])) i += 1;
        const start = i;
        while (i < s.len and !isDelimiter(s[i])) i += 1;
        const tok = s[start..i];
        if (tok.len == 0) continue;
        if (time == null) if (parseTime(tok)) |t| {
            time = t;
            continue;
        };
        if (day == null) if (leadingDigits(tok, 1, 2)) |d| {
            day = d;
            continue;
        };
        if (month == null) if (monthOf(tok)) |m| {
            month = m;
            continue;
        };
        if (year == null) if (leadingDigits(tok, 2, 4)) |y| {
            year = y;
            continue;
        };
    }
    var y = year orelse return null;
    if (y >= 70 and y <= 99) y += 1900 else if (y <= 69) y += 2000;
    const t = time orelse return null;
    const d = day orelse return null;
    const m = month orelse return null;
    if (d < 1 or d > 31 or y < 1601 or t[0] > 23 or t[1] > 59 or t[2] > 59) return null;
    if (y > 9999) return null; // `leadingDigits(tok, 2, 4)`: never, but keep the cast honest
    const yi: i32 = @intCast(y);
    if (d > datefmt.daysInMonth(yi, m)) return null;
    return datefmt.ymdToEpochDay(yi, m, d) * std.time.s_per_day + @as(i64, t[0]) * 3600 + @as(i64, t[1]) * 60 + t[2];
}

/// `1*2DIGIT ":" 1*2DIGIT ":" 1*2DIGIT ( non-digit *OCTET )`.
fn parseTime(tok: []const u8) ?[3]u32 {
    var out: [3]u32 = undefined;
    var rest = tok;
    for (&out, 0..) |*part, n| {
        var i: usize = 0;
        var v: u32 = 0;
        while (i < rest.len and std.ascii.isDigit(rest[i])) : (i += 1) {
            if (i == 2) return null;
            v = v * 10 + (rest[i] - '0');
        }
        if (i == 0) return null;
        part.* = v;
        rest = rest[i..];
        if (n < 2) {
            if (rest.len == 0 or rest[0] != ':') return null;
            rest = rest[1..];
        }
    }
    return out;
}

fn monthOf(tok: []const u8) ?u32 {
    if (tok.len < 3) return null;
    const names = [_][]const u8{ "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec" };
    for (names, 1..) |n, m| if (std.ascii.eqlIgnoreCase(tok[0..3], n)) return @intCast(m);
    return null;
}

// ── the jar ──────────────────────────────────────────────────────────────

const Entry = struct {
    /// name, value, domain and path, in one allocation.
    buf: []u8,
    name: []const u8,
    value: []const u8,
    domain: []const u8,
    path: []const u8,
    /// Unix seconds; null = a session cookie.
    expiry: ?i64,
    host_only: bool,
    secure: bool,
    http_only: bool,
    /// Insertion order (kept across a replacement): the retrieval tie-break.
    created: u64,
    /// Last time it was sent or set: the eviction order.
    used: u64,

    fn expired(e: *const Entry, now: i64) bool {
        return if (e.expiry) |x| x <= now else false;
    }
};

pub const Jar = struct {
    gpa: std.mem.Allocator,
    io: std.Io,
    options: Options,
    mutex: std.atomic.Mutex = .unlocked,
    entries: std.ArrayList(Entry) = .empty,
    clock: u64 = 0,

    pub fn init(gpa: std.mem.Allocator, io: std.Io, options: Options) Jar {
        return .{ .gpa = gpa, .io = io, .options = options };
    }

    pub fn deinit(j: *Jar) void {
        for (j.entries.items) |e| j.gpa.free(e.buf);
        j.entries.deinit(j.gpa);
    }

    fn lock(j: *Jar) void {
        while (!j.mutex.tryLock()) std.atomic.spinLoopHint();
    }

    /// Cookies held, expired ones included until a lookup drops them.
    pub fn count(j: *Jar) usize {
        j.lock();
        defer j.mutex.unlock();
        return j.entries.items.len;
    }

    /// Store what one `Set-Cookie` field value received from `url` says, at
    /// `now` (Unix seconds). A cookie the rules refuse is dropped silently,
    /// as a browser drops it.
    pub fn setCookieAt(j: *Jar, url: http.Url, field: []const u8, now: i64) error{OutOfMemory}!void {
        const sc = SetCookie.parse(field) orelse return;
        _ = try j.storeParsed(url, sc, now);
    }

    /// `setCookieAt` after parsing: true when a cookie was stored (false: it was
    /// refused, or an expired one only deleted its predecessor).
    fn storeParsed(j: *Jar, url: http.Url, sc: SetCookie, now: i64) error{OutOfMemory}!bool {
        var host_buf: [256]u8 = undefined;
        const host = lowerInto(&host_buf, url.host) orelse return false;
        const secure_origin = url.scheme == .https;
        // 6265bis §5.7 step 12: Secure only from a secure origin.
        if (sc.secure and !secure_origin) return false;

        // §5.3 steps 5-6: the domain.
        var dom_buf: [256]u8 = undefined;
        var domain = host;
        var host_only = true;
        if (sc.domain) |raw| {
            const d = lowerInto(&dom_buf, raw) orelse return false;
            // A Domain with a trailing dot is dropped (audit 2026-10-23, MED):
            // the PSL lookup reads `co.uk.` as no public suffix -- its last
            // label is empty -- so `http://bank.co.uk./` could set a cookie
            // for every `*.co.uk.` host. Only a fully qualified host ends in a
            // dot, and it still gets its host-only cookies.
            if (d.len != 0 and d[d.len - 1] == '.') return false;
            const is_ip = isIp(host);
            const public = if (is_ip) false else if (j.options.psl) |list| list.isPublicSuffix(d) else true;
            if (is_ip or public) {
                // An IP or a public suffix may only name the host itself,
                // and then the cookie is host-only.
                if (!std.mem.eql(u8, d, host)) return false;
            } else {
                if (!domainMatch(host, d)) return false;
                domain = d;
                host_only = false;
            }
        }
        // §5.3 step 7.
        const path = sc.path orelse defaultPath(url.path);
        // The Path attribute is capped at `max_attribute_bytes`; a default
        // path from a longer request URL is refused too, so no stored cookie
        // costs more than the caps say (no-panic sweep 2026-10-28, C-3).
        if (path.len > max_attribute_bytes) return false;
        // 6265bis §4.1.3 / §5.7 and the layered cookies draft: the cookie name
        // prefixes. `__Secure-` needs the Secure flag; `__Host-` needs Secure,
        // host-only, and an explicit `Path=/` attribute; `__Http-` needs Secure
        // and HttpOnly; `__Host-Http-` needs both of the last two. Matched without regard to case as browsers do
        // and as `SetCookie.check` does (the draft text says case-sensitive;
        // refusing more is the safe direction).
        if (startsWithIgnoreCase(sc.name, "__Secure-") and !sc.secure) return false;
        if ((startsWithIgnoreCase(sc.name, "__Http-") or startsWithIgnoreCase(sc.name, "__Host-Http-")) and
            !(sc.secure and sc.http_only)) return false;
        if (startsWithIgnoreCase(sc.name, "__Host-")) {
            const explicit_root = if (sc.path) |sp| std.mem.eql(u8, sp, "/") else false;
            if (!sc.secure or !host_only or !explicit_root) return false;
        }
        // §5.3 step 3: Max-Age wins over Expires.
        const expiry: ?i64 = if (sc.max_age) |ma|
            (if (ma <= 0) std.math.minInt(i64) else std.math.add(i64, now, ma) catch std.math.maxInt(i64))
        else
            sc.expires;

        j.lock();
        defer j.mutex.unlock();
        // 6265bis §5.7 step 13: a plain origin cannot shadow a secure cookie.
        // An expired cookie shadows nothing: it is gone, only not purged yet
        // (audit 2026-10-23).
        if (!secure_origin) for (j.entries.items) |*e| {
            if (e.secure and !e.expired(now) and std.mem.eql(u8, e.name, sc.name) and
                (domainMatch(e.domain, domain) or domainMatch(domain, e.domain)) and
                pathMatch(path, e.path)) return false;
        };
        // §5.3 step 11: same name, domain, host-only-ness and path replace.
        var created = j.tick();
        var i: usize = 0;
        while (i < j.entries.items.len) {
            const e = &j.entries.items[i];
            if (std.mem.eql(u8, e.name, sc.name) and std.mem.eql(u8, e.domain, domain) and
                e.host_only == host_only and std.mem.eql(u8, e.path, path))
            {
                created = e.created;
                j.gpa.free(e.buf);
                _ = j.entries.orderedRemove(i);
                continue;
            }
            i += 1;
        }
        // An expiry in the past only deletes. (`evict` below would drop such
        // a cookie anyway; this spares the allocation. Mutation 2026-10-05:
        // removing it is an equivalent mutant.)
        if (expiry) |x| if (x <= now) return false;

        const buf = try j.gpa.alloc(u8, sc.name.len + sc.value.len + domain.len + path.len);
        errdefer j.gpa.free(buf);
        var off: usize = 0;
        const parts = [_][]const u8{ sc.name, sc.value, domain, path };
        var slices: [4][]const u8 = undefined;
        for (parts, &slices) |p, *s| {
            @memcpy(buf[off..][0..p.len], p);
            s.* = buf[off..][0..p.len];
            off += p.len;
        }
        try j.entries.append(j.gpa, .{
            .buf = buf,
            .name = slices[0],
            .value = slices[1],
            .domain = slices[2],
            .path = slices[3],
            .expiry = expiry,
            .host_only = host_only,
            .secure = sc.secure,
            .http_only = sc.http_only,
            .created = created,
            .used = j.tick(),
        });
        j.evict(slices[2], now);
        return true;
    }

    fn tick(j: *Jar) u64 {
        j.clock += 1;
        return j.clock;
    }

    /// Drop every expired cookie in one pass (a compaction: `orderedRemove`
    /// per entry was O(n^2) with a raised `max_cookies`; no-panic sweep
    /// 2026-10-28, C-5). Order of the rest is kept.
    fn purgeExpired(j: *Jar, now: i64) void {
        var w: usize = 0;
        for (j.entries.items) |e| {
            if (e.expired(now)) {
                j.gpa.free(e.buf);
            } else {
                j.entries.items[w] = e;
                w += 1;
            }
        }
        j.entries.items.len = w;
    }

    /// §6.1 limits: expired cookies first, then the least recently used --
    /// within the domain that grew, then across the jar.
    fn evict(j: *Jar, domain: []const u8, now: i64) void {
        j.purgeExpired(now);
        while (true) {
            var n: usize = 0;
            var lru: ?usize = null;
            for (j.entries.items, 0..) |e, k| if (std.mem.eql(u8, e.domain, domain)) {
                n += 1;
                if (lru == null or e.used < j.entries.items[lru.?].used) lru = k;
            };
            if (n <= j.options.max_per_domain) break;
            j.gpa.free(j.entries.items[lru.?].buf);
            _ = j.entries.orderedRemove(lru.?);
        }
        while (j.entries.items.len > j.options.max_cookies) {
            var lru: usize = 0;
            for (j.entries.items, 0..) |e, k| if (e.used < j.entries.items[lru].used) {
                lru = k;
            };
            j.gpa.free(j.entries.items[lru].buf);
            _ = j.entries.orderedRemove(lru);
        }
    }

    /// Write the `Cookie` value for a request to `url` at `now` (§5.4):
    /// `prefix` first, then `name=value` pairs joined by `; `, longest path
    /// first, then oldest first. Nothing at all -- not even `prefix` -- when
    /// no cookie applies; the return says which.
    pub fn writeCookiesAt(j: *Jar, url: http.Url, now: i64, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
        var host_buf: [256]u8 = undefined;
        const host = lowerInto(&host_buf, url.host) orelse return false;
        const secure_ok = url.scheme == .https;

        j.lock();
        var locked = true;
        defer if (locked) j.mutex.unlock();
        // Drop the expired first: removing while picking would shift the
        // indices already picked.
        j.purgeExpired(now);
        var picked_buf: [256]u32 = undefined;
        var picked: std.ArrayList(u32) = .initBuffer(&picked_buf);
        var worst: ?usize = null;
        const entries = j.entries.items;
        for (entries, 0..) |*e, k| {
            const domain_ok = if (e.host_only) std.mem.eql(u8, host, e.domain) else domainMatch(host, e.domain);
            if (domain_ok and pathMatch(url.path, e.path) and (secure_ok or !e.secure)) {
                picked.appendBounded(@intCast(k)) catch {
                    // Full: keep the 256 that §5.4 sends first (longest path,
                    // then oldest), not the first 256 stored (no-panic sweep
                    // 2026-10-28, C-4). The last in order makes room if the
                    // new one sorts before it; its index is cached and found
                    // again only after a replacement (not once per match).
                    if (worst == null) {
                        var w_i: usize = 0;
                        for (picked.items, 0..) |pk, n| {
                            if (sendsBefore(entries, picked.items[w_i], pk)) w_i = n;
                        }
                        worst = w_i;
                    }
                    if (sendsBefore(entries, @intCast(k), picked.items[worst.?])) {
                        picked.items[worst.?] = @intCast(k);
                        worst = null;
                    }
                };
            }
        }
        if (picked.items.len == 0) return false;
        std.sort.pdq(u32, picked.items, @as([]const Entry, entries), sendsBefore);
        // Render under the lock, write after it: the caller's writer may block
        // (a socket) and every other thread spins on the lock meanwhile. A stack
        // buffer holds a usual header; a larger one takes a heap copy; only if
        // that allocation fails is the writer called with the lock held.
        var len: usize = prefix.len;
        for (picked.items, 0..) |k, n| {
            if (n > 0) len += 2;
            len += entries[k].name.len + 1 + entries[k].value.len;
        }
        var stack: [2048]u8 = undefined;
        const heap: ?[]u8 = if (len > stack.len) j.gpa.alloc(u8, len) catch null else null;
        defer if (heap) |h| j.gpa.free(h);
        if (len <= stack.len or heap != null) {
            var fixed: std.Io.Writer = .fixed(heap orelse &stack);
            fixed.writeAll(prefix) catch unreachable;
            for (picked.items, 0..) |k, n| {
                if (n > 0) fixed.writeAll("; ") catch unreachable;
                fixed.print("{s}={s}", .{ entries[k].name, entries[k].value }) catch unreachable;
                entries[k].used = j.tick();
            }
            locked = false;
            j.mutex.unlock();
            try w.writeAll(fixed.buffered());
            return true;
        }
        try w.writeAll(prefix);
        for (picked.items, 0..) |k, n| {
            if (n > 0) try w.writeAll("; ");
            try w.print("{s}={s}", .{ entries[k].name, entries[k].value });
            entries[k].used = j.tick();
        }
        return true;
    }

    /// The first line of a file `saveNetscapeAt` writes, and the one curl,
    /// wget and Python's `MozillaCookieJar` write.
    pub const netscape_header = "# Netscape HTTP Cookie File\n";

    /// Write the cookies that outlive the session (not session cookies, not
    /// expired ones) as a Netscape `cookies.txt`: one line per cookie, seven
    /// tab-separated fields -- domain (with a leading dot for a domain cookie),
    /// `TRUE`/`FALSE` for "applies to subdomains", path, `TRUE`/`FALSE` for
    /// Secure, expiry in Unix seconds, name, value -- in the order they were
    /// first stored; an `HttpOnly` cookie's line starts `#HttpOnly_` (curl's
    /// convention, read by Python 3.10+ and browsers' export tools). A cookie
    /// whose name or value holds a tab (the format cannot say it) is left out.
    /// The text is built under the lock and written after it.
    pub fn saveNetscapeAt(j: *Jar, w: *std.Io.Writer, now: i64) (std.Io.Writer.Error || error{OutOfMemory})!void {
        var out: std.Io.Writer.Allocating = .init(j.gpa);
        defer out.deinit();
        {
            j.lock();
            defer j.mutex.unlock();
            j.purgeExpired(now);
            try out.writer.writeAll(netscape_header);
            // Creation order, so a file written twice is the same file.
            const order = try j.gpa.alloc(u32, j.entries.items.len);
            defer j.gpa.free(order);
            for (order, 0..) |*o, k| o.* = @intCast(k);
            std.sort.pdq(u32, order, @as([]const Entry, j.entries.items), createdBefore);
            for (order) |k| {
                const e = &j.entries.items[k];
                const expiry = e.expiry orelse continue;
                if (std.mem.findScalar(u8, e.name, '\t') != null or std.mem.findScalar(u8, e.value, '\t') != null) continue;
                if (e.http_only) try out.writer.writeAll("#HttpOnly_");
                try out.writer.print("{s}{s}\t{s}\t{s}\t{s}\t{d}\t{s}\t{s}\n", .{
                    if (e.host_only) "" else ".",
                    e.domain,
                    if (e.host_only) "FALSE" else "TRUE",
                    e.path,
                    if (e.secure) "TRUE" else "FALSE",
                    expiry,
                    e.name,
                    e.value,
                });
            }
        }
        try w.writeAll(out.written());
    }

    /// `saveNetscapeAt` on the jar's clock.
    pub fn saveNetscape(j: *Jar, w: *std.Io.Writer) (std.Io.Writer.Error || error{OutOfMemory})!void {
        return j.saveNetscapeAt(w, j.clockNow());
    }

    /// Read a Netscape `cookies.txt` (see `saveNetscapeAt`; a file from curl,
    /// wget or a browser extension works) into the jar and return how many
    /// cookies it kept. Blank lines and `#` comments are skipped, as is a line
    /// that does not have seven tab-separated fields, a cookie already expired
    /// at `now`, and anything the jar would refuse from a `Set-Cookie` of the
    /// same host: the file is not trusted more than the network is (the cookie
    /// is stored as if that host had set it, so a public suffix keeps it
    /// host-only, a `__Host-` name must be a secure host-only cookie for `/`, a `__Http-` name needs a `#HttpOnly_` line, ...). Expiry 0 makes a session cookie, as in
    /// curl and Python. Cookies of the file replace jar cookies of the same
    /// name, domain and path.
    pub fn loadNetscapeAt(j: *Jar, text: []const u8, now: i64) error{OutOfMemory}!usize {
        var kept: usize = 0;
        var lines = std.mem.splitScalar(u8, text, '\n');
        while (lines.next()) |raw| {
            var line = std.mem.trimEnd(u8, raw, "\r");
            var http_only = false;
            if (std.mem.startsWith(u8, line, "#HttpOnly_")) {
                http_only = true;
                line = line["#HttpOnly_".len..];
            }
            if (line.len == 0 or line[0] == '#') continue;
            var f = std.mem.splitScalar(u8, line, '\t');
            const dom_raw = f.next() orelse continue;
            const subs = f.next() orelse continue;
            const path = f.next() orelse continue;
            const secure = f.next() orelse continue;
            const expiry_text = f.next() orelse continue;
            const name = f.next() orelse continue;
            const value = f.next() orelse continue;
            if (f.next() != null) continue; // more than seven fields
            const domain = if (dom_raw.len != 0 and dom_raw[0] == '.') dom_raw[1..] else dom_raw;
            if (domain.len == 0 or path.len == 0 or path[0] != '/' or name.len == 0) continue;
            const expiry = std.fmt.parseInt(i64, expiry_text, 10) catch continue;
            // What `SetCookie.parse` and the Cookie header could not carry.
            if (hasControl(name) or hasControl(value) or hasControl(domain) or hasControl(path)) continue;
            if (std.mem.findAny(u8, name, "=;") != null or std.mem.findScalar(u8, value, ';') != null) continue;
            if (std.mem.trim(u8, name, wsp).len != name.len or std.mem.trim(u8, value, wsp).len != value.len) continue;
            if (name.len + value.len > max_name_value_bytes or path.len > max_attribute_bytes or domain.len > max_attribute_bytes) continue;
            const is_secure = std.ascii.eqlIgnoreCase(secure, "TRUE");
            const url: http.Url = .{
                .scheme = if (is_secure) .https else .http,
                .host = domain,
                .port = if (is_secure) 443 else 80,
                .path = "/",
                .query = "",
            };
            const sc: SetCookie = .{
                .name = name,
                .value = value,
                .expires = if (expiry > 0) expiry else null,
                .domain = if (std.ascii.eqlIgnoreCase(subs, "TRUE")) domain else null,
                .path = path,
                .secure = is_secure,
                .http_only = http_only,
            };
            if (try j.storeParsed(url, sc, now)) kept += 1;
        }
        return kept;
    }

    /// `loadNetscapeAt` on the jar's clock.
    pub fn loadNetscape(j: *Jar, text: []const u8) error{OutOfMemory}!usize {
        return j.loadNetscapeAt(text, j.clockNow());
    }

    fn createdBefore(es: []const Entry, a: u32, b: u32) bool {
        return es[a].created < es[b].created;
    }

    /// §5.4 step 2 order: longer path first, then earlier creation.
    fn sendsBefore(es: []const Entry, a: u32, b: u32) bool {
        if (es[a].path.len != es[b].path.len) return es[a].path.len > es[b].path.len;
        return es[a].created < es[b].created;
    }

    fn clockNow(j: *Jar) i64 {
        const ts = std.Io.Clock.real.now(j.io);
        return @intCast(@divFloor(ts.nanoseconds, std.time.ns_per_s));
    }

    /// The `http.Client.CookieJar` view of this jar, on the jar's clock.
    pub fn cookieJar(j: *Jar) http.Client.CookieJar {
        return .{ .ctx = j, .write_cookies = clientWrite, .store = clientStore };
    }

    fn clientWrite(ctx: *anyopaque, url: http.Url, w: *std.Io.Writer, prefix: []const u8) std.Io.Writer.Error!bool {
        const j: *Jar = @ptrCast(@alignCast(ctx));
        return j.writeCookiesAt(url, j.clockNow(), w, prefix);
    }

    fn clientStore(ctx: *anyopaque, url: http.Url, head: *const http.h1.ResponseHead) void {
        const j: *Jar = @ptrCast(@alignCast(ctx));
        const now_s = j.clockNow();
        var it = head.iterate();
        while (it.next()) |h| {
            if (!std.ascii.eqlIgnoreCase(h.name, "set-cookie")) continue;
            // Out of memory loses that cookie, as an over-full jar would.
            j.setCookieAt(url, h.value, now_s) catch {};
        }
    }
};

fn lowerInto(buf: *[256]u8, s: []const u8) ?[]const u8 {
    if (s.len > buf.len) return null;
    for (s, 0..) |c, i| buf[i] = std.ascii.toLower(c);
    return buf[0..s.len];
}

fn isIp(host: []const u8) bool {
    if (std.mem.findScalar(u8, host, ':') != null) return true;
    var dots: usize = 0;
    for (host) |c| {
        if (c == '.') dots += 1 else if (!std.ascii.isDigit(c)) return false;
    }
    return dots == 3;
}

/// §5.1.3: identical, or `domain` a dot-separated suffix of a host name.
fn domainMatch(host: []const u8, domain: []const u8) bool {
    if (std.mem.eql(u8, host, domain)) return true;
    if (isIp(host)) return false;
    return host.len > domain.len and std.mem.endsWith(u8, host, domain) and host[host.len - domain.len - 1] == '.';
}

/// §5.1.4.
fn pathMatch(req: []const u8, cookie: []const u8) bool {
    if (std.mem.eql(u8, req, cookie)) return true;
    if (!std.mem.startsWith(u8, req, cookie)) return false;
    return cookie[cookie.len - 1] == '/' or req[cookie.len] == '/';
}

/// §5.1.4 default-path: the request path up to, not including, its last
/// `/` -- or `/`.
fn defaultPath(uri_path: []const u8) []const u8 {
    if (uri_path.len == 0 or uri_path[0] != '/') return "/";
    const last = std.mem.findScalarLast(u8, uri_path, '/').?;
    return if (last == 0) "/" else uri_path[0..last];
}

// ── tests ──────────────────────────────────────────────────────────────────

const testing = std.testing;

fn u(text: []const u8) http.Url {
    return http.Url.parse(text) catch unreachable;
}

const t0: i64 = 1_800_000_000; // 2027-01-15

fn header(j: *Jar, url_text: []const u8, now_s: i64) ![]const u8 {
    const S = struct {
        var buf: [1024]u8 = undefined;
    };
    var w: std.Io.Writer = .fixed(&S.buf);
    _ = try j.writeCookiesAt(u(url_text), now_s, &w, "");
    return w.buffered();
}

test "SetCookie.parse: name-value, attributes, last one wins, refusals" {
    const sc = SetCookie.parse(" sid = a b ; Path=/x; path=/y ;DOMAIN=.Example.COM; Max-Age=60; Secure; HttpOnly; SameSite=lax; Unknown=1").?;
    try testing.expectEqualStrings("sid", sc.name);
    try testing.expectEqualStrings("a b", sc.value);
    try testing.expectEqualStrings("/y", sc.path.?);
    try testing.expectEqualStrings("Example.COM", sc.domain.?);
    try testing.expectEqual(@as(?i64, 60), sc.max_age);
    try testing.expect(sc.secure and sc.http_only and sc.same_site.? == .lax);
    try testing.expect(!sc.partitioned);
    try testing.expect(SetCookie.parse("a=1; Secure; PARTITIONED=x").?.partitioned);
    // Ignored attributes: empty Domain, a Path not starting with `/`, a bad Max-Age.
    const ig = SetCookie.parse("a=1; Domain=; Path=rel; Max-Age=1x; Max-Age=-5").?;
    try testing.expect(ig.domain == null and ig.path == null);
    try testing.expectEqual(@as(?i64, -5), ig.max_age);
    // Ignored cookies.
    for ([_][]const u8{ "noequals", "=v", " =v", "a=b\x01c", "a\x7f=b", "" }) |bad| try testing.expect(SetCookie.parse(bad) == null);
    // Name plus value (the `=` not counted): 4096 is kept, 4097 is not.
    var big: [max_name_value_bytes + 2]u8 = @splat('v');
    big[0] = 'n';
    big[1] = '=';
    try testing.expect(SetCookie.parse(&big) == null);
    try testing.expect(SetCookie.parse(big[0 .. max_name_value_bytes + 1]) != null);
    // An over-long attribute value is dropped, the cookie kept.
    var attr: [16 + max_attribute_bytes + 1]u8 = @splat('/');
    @memcpy(attr[0..16], "a=1; Path=/aaaaa");
    try testing.expect(SetCookie.parse(&attr).?.path == null);
}

test "parseCookieDate: RFC 6265 §5.1.1 forms, two-digit years, impossible dates" {
    const want: i64 = 784111777; // Sun, 06 Nov 1994 08:49:37 GMT
    for ([_][]const u8{
        "Sun, 06 Nov 1994 08:49:37 GMT",
        "Sunday, 06-Nov-94 08:49:37 GMT",
        "Sun Nov  6 08:49:37 1994",
        "06 nov 1994 08:49:37",
        "08:49:37 1994 november 6",
        "Sun, 06-Nov-1994 08:49:37 GMT",
    }) |s| try testing.expectEqual(@as(?i64, want), parseCookieDate(s));
    try testing.expectEqual(@as(?i64, 0), parseCookieDate("Thu, 01 Jan 1970 00:00:00 GMT"));
    try testing.expectEqual(parseCookieDate("1 Jan 2069 00:00:00").?, parseCookieDate("1 Jan 69 00:00:00").?);
    for ([_][]const u8{
        "Sun, 31 Feb 1994 08:49:37 GMT", // no such day
        "Sun, 06 Nov 1600 08:49:37 GMT", // year < 1601
        "Sun, 06 Nov 1994 24:00:00 GMT",
        "Sun, 06 Nov 1994 08:60:00 GMT",
        "Sun, 06 Nov 1994", // no time
        "06 1994 08:49:37", // no month
        "",
    }) |s| try testing.expectEqual(@as(?i64, null), parseCookieDate(s));
}

test "store and send: host-only, Domain, Path default and match, order" {
    var list = try PublicSuffixList.parse(testing.allocator, "com\n");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try j.setCookieAt(u("http://www.example.com/a/b/page"), "host=1", t0);
    try j.setCookieAt(u("http://www.example.com/a/b/page"), "dom=2; Domain=example.com; Path=/", t0);
    try j.setCookieAt(u("http://www.example.com/a/b/page"), "deep=3; Path=/a/b", t0);
    // Default path = /a/b (up to the last `/`): sent below it, not above.
    // `host` and `deep` have equally long paths, so the older goes first.
    try testing.expectEqualStrings("host=1; deep=3; dom=2", try header(&j, "http://www.example.com/a/b/x", t0));
    try testing.expectEqualStrings("dom=2", try header(&j, "http://www.example.com/a", t0));
    try testing.expectEqualStrings("dom=2", try header(&j, "http://other.example.com/a/b/x", t0));
    try testing.expectEqualStrings("", try header(&j, "http://example.org/", t0));
    // `/a/bc` is not under `/a/b`.
    try testing.expectEqualStrings("dom=2", try header(&j, "http://www.example.com/a/bc", t0));
}

test "PSL: a public suffix Domain is refused unless it is the host, then host-only" {
    var list = try PublicSuffixList.parse(testing.allocator, "uk\nco.uk\n");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try j.setCookieAt(u("http://bank.co.uk/"), "evil=1; Domain=co.uk", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try j.setCookieAt(u("http://co.uk/"), "self=1; Domain=co.uk", t0);
    try testing.expectEqualStrings("self=1", try header(&j, "http://co.uk/", t0));
    try testing.expectEqualStrings("", try header(&j, "http://bank.co.uk/", t0)); // host-only
    try j.setCookieAt(u("http://www.bank.co.uk/"), "ok=1; Domain=bank.co.uk", t0);
    try testing.expectEqualStrings("ok=1", try header(&j, "http://bank.co.uk/", t0));
    // A Domain the host is not under.
    try j.setCookieAt(u("http://bank.co.uk/"), "x=1; Domain=other.co.uk", t0);
    try testing.expectEqualStrings("", try header(&j, "http://other.co.uk/", t0));
}

test "PSL: a trailing-dot Domain is dropped, so a fully qualified host cannot reach its public suffix" {
    // audit 2026-10-23 (MED): `co.uk.` passed the PSL check (empty last
    // label) and `bank.co.uk.` set a cookie every `*.co.uk.` host received.
    var list = try PublicSuffixList.parse(testing.allocator, "uk\nco.uk\n");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try j.setCookieAt(u("http://bank.co.uk./"), "evil=1; Domain=co.uk.", t0);
    try j.setCookieAt(u("http://bank.co.uk./"), "evil2=1; Domain=bank.co.uk.", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try testing.expectEqualStrings("", try header(&j, "http://victim.co.uk./", t0));
    // The fully qualified host still keeps its host-only cookies.
    try j.setCookieAt(u("http://bank.co.uk./"), "own=1", t0);
    try testing.expectEqualStrings("own=1", try header(&j, "http://bank.co.uk./", t0));
}

test "an expired Secure cookie no longer shadows a plain-origin store" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("https://example.com/"), "s=1; Secure; Max-Age=1", t0);
    try j.setCookieAt(u("http://example.com/"), "s=2", t0 + 10);
    try testing.expectEqualStrings("s=2", try header(&j, "http://example.com/", t0 + 10));
}

test "no list: every Domain counts as a public suffix (fail-closed)" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://www.example.com/"), "a=1; Domain=example.com", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try j.setCookieAt(u("http://www.example.com/"), "b=1; Domain=WWW.example.com", t0);
    try testing.expectEqualStrings("b=1", try header(&j, "http://www.example.com/", t0));
    try testing.expectEqualStrings("", try header(&j, "http://x.www.example.com/", t0));
}

test "IP hosts: Domain only as the IP itself, then host-only" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://192.0.2.1/"), "a=1; Domain=192.0.2.1", t0);
    try j.setCookieAt(u("http://192.0.2.1/"), "b=1; Domain=0.2.1", t0);
    try testing.expectEqualStrings("a=1", try header(&j, "http://192.0.2.1/", t0));
    try testing.expectEqualStrings("", try header(&j, "http://9.192.0.2.1/", t0));
}

test "expiry: Max-Age over Expires, past dates delete, sessions stay" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    const url = "http://h.test/";
    try j.setCookieAt(u(url), "ma=1; Max-Age=10; Expires=Thu, 01 Jan 1970 00:00:00 GMT", t0);
    try j.setCookieAt(u(url), "ex=1; Expires=Fri, 01 Jan 2100 00:00:00 GMT", t0);
    try j.setCookieAt(u(url), "sess=1", t0);
    try testing.expectEqualStrings("ma=1; ex=1; sess=1", try header(&j, url, t0));
    try testing.expectEqualStrings("ex=1; sess=1", try header(&j, url, t0 + 10)); // expiry is exclusive
    try j.setCookieAt(u(url), "ex=gone; Max-Age=0", t0 + 11);
    try j.setCookieAt(u(url), "sess=gone; Expires=Thu, 01 Jan 1970 00:00:00 GMT", t0 + 11);
    try testing.expectEqualStrings("", try header(&j, url, t0 + 11));
    try testing.expectEqual(@as(usize, 0), j.count());
}

test "replacement keeps the creation time; name, domain and path all must match" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    const url = "http://h.test/";
    try j.setCookieAt(u(url), "a=1", t0);
    try j.setCookieAt(u(url), "b=1", t0);
    try j.setCookieAt(u(url), "a=2", t0); // replaces, stays first
    try j.setCookieAt(u(url), "a=3; Path=/x", t0); // a different cookie
    try testing.expectEqualStrings("a=2; b=1", try header(&j, url, t0));
    try testing.expectEqualStrings("a=3; a=2; b=1", try header(&j, "http://h.test/x", t0));
}

test "Secure: only from https, only sent over https, not shadowed from http" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://h.test/"), "s=plain; Secure", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try j.setCookieAt(u("https://h.test/"), "s=1; Secure", t0);
    try testing.expectEqualStrings("", try header(&j, "http://h.test/", t0));
    try testing.expectEqualStrings("s=1", try header(&j, "https://h.test/", t0));
    try j.setCookieAt(u("http://h.test/"), "s=shadow", t0);
    try j.setCookieAt(u("http://h.test/"), "s=deeper; Path=/a", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    try j.setCookieAt(u("https://h.test/"), "s=fine; Path=/b", t0); // a secure origin may
    try testing.expectEqual(@as(usize, 2), j.count());
    // ... and may replace the secure one with a plain one.
    try j.setCookieAt(u("https://h.test/"), "s=plain", t0);
    try testing.expectEqualStrings("s=plain", try header(&j, "http://h.test/", t0));
}

test "limits: per domain and overall, least recently used out first" {
    var j = Jar.init(testing.allocator, undefined, .{ .max_per_domain = 3, .max_cookies = 4 });
    defer j.deinit();
    try j.setCookieAt(u("http://a.test/"), "a1=1", t0);
    try j.setCookieAt(u("http://a.test/"), "a2=1", t0);
    try j.setCookieAt(u("http://a.test/"), "a3=1", t0);
    _ = try header(&j, "http://a.test/", t0); // all three used now; a1 used first
    try j.setCookieAt(u("http://a.test/"), "a4=1", t0);
    try testing.expectEqualStrings("a2=1; a3=1; a4=1", try header(&j, "http://a.test/", t0));
    try j.setCookieAt(u("http://b.test/"), "b1=1", t0);
    try j.setCookieAt(u("http://b.test/"), "b2=1", t0);
    try testing.expectEqual(@as(usize, 4), j.count());
    try testing.expectEqualStrings("b1=1; b2=1", try header(&j, "http://b.test/", t0));
}

test "domainMatch, pathMatch, defaultPath" {
    try testing.expect(domainMatch("a.example.com", "example.com"));
    try testing.expect(!domainMatch("aexample.com", "example.com"));
    try testing.expect(!domainMatch("192.0.2.1", "0.2.1")); // an IP host matches only itself
    try testing.expect(domainMatch("192.0.2.1", "192.0.2.1"));
    try testing.expect(pathMatch("/a/b", "/a"));
    try testing.expect(pathMatch("/a/b", "/a/"));
    try testing.expect(!pathMatch("/ab", "/a"));
    try testing.expectEqualStrings("/", defaultPath("/"));
    try testing.expectEqualStrings("/", defaultPath("/page"));
    try testing.expectEqualStrings("/a/b", defaultPath("/a/b/page"));
    try testing.expectEqualStrings("/a/b", defaultPath("/a/b/"));
}

// ── audit 2026-10-23: tests asked for by mutation survivors ──────────────────

test "a default path longer than max_attribute_bytes is refused, as a long Path attribute is ignored" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    // "http://h.test" ++ "/" ++ n×'a' ++ "/x": the default path is "/" ++ n×'a'.
    const prefix = "http://h.test/";
    var ok: [prefix.len + (max_attribute_bytes - 1) + 2]u8 = @splat('a');
    @memcpy(ok[0..prefix.len], prefix);
    @memcpy(ok[ok.len - 2 ..], "/x");
    try j.setCookieAt(u(&ok), "k=1", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    var long: [prefix.len + max_attribute_bytes + 2]u8 = @splat('a');
    @memcpy(long[0..prefix.len], prefix);
    @memcpy(long[long.len - 2 ..], "/x");
    try j.setCookieAt(u(&long), "k=2", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
}

test "SetCookie.parse: size boundaries, TAB, saturating Max-Age" {
    // An attribute value: 1024 bytes are kept, 1025 are ignored.
    var p1024: [10 + 1024]u8 = @splat('/');
    @memcpy(p1024[0..10], "a=1; Path=");
    try testing.expectEqual(@as(usize, 1024), SetCookie.parse(&p1024).?.path.?.len);
    var p1025: [10 + 1025]u8 = @splat('/');
    @memcpy(p1025[0..10], "a=1; Path=");
    try testing.expect(SetCookie.parse(&p1025).?.path == null);
    // TAB is the one control byte a value may hold (6265bis §5.6); other CTLs refuse.
    try testing.expectEqualStrings("b\tc", SetCookie.parse("a=b\tc").?.value);
    try testing.expect(SetCookie.parse("a=b\x1fc") == null);
    // Max-Age saturates instead of overflowing, in both directions.
    const max = std.math.maxInt(i64);
    try testing.expectEqual(@as(?i64, max), SetCookie.parse("a=1; Max-Age=99999999999999999999").?.max_age);
    try testing.expectEqual(@as(?i64, -max), SetCookie.parse("a=1; Max-Age=-99999999999999999999").?.max_age);
    try testing.expectEqual(@as(?i64, max), SetCookie.parse("a=1; Max-Age=9223372036854775807").?.max_age);
    try testing.expectEqual(@as(?i64, 0), SetCookie.parse("a=1; Max-Age=0").?.max_age);
}

test "parseCookieDate: year 99, impossible fields and malformed time/day tokens" {
    const want = parseCookieDate("Sun, 06 Nov 1999 08:49:37 GMT").?;
    try testing.expectEqual(@as(?i64, want), parseCookieDate("Sunday, 06-Nov-99 08:49:37 GMT"));
    try testing.expectEqual(@as(?i64, 784111777), parseCookieDate("06@Nov@1994 08:49:37")); // `@` delimits
    for ([_][]const u8{
        "0 Nov 1994 08:49:37", // day 0
        "06 Nov 1994 08:49:60", // §5.1.1 step 5: > 59 fails
        "06 Nov 1994 08:49:007", // a time component has at most 2 digits
        "06 Nov 1994 008:49:37",
        "006 Nov 1994 08:49:37", // a day has at most 2 digits
        "31 Apr 1994 08:49:37",
        "29 Feb 2023 08:49:37",
        "06 Nov 1994 08:49", // not a time
    }) |s| try testing.expectEqual(@as(?i64, null), parseCookieDate(s));
    // The last day of a month exists.
    for ([_][]const u8{ "31 Jan 2030 00:00:00", "30 Apr 2030 00:00:00", "29 Feb 2024 00:00:00", "28 Feb 2023 00:00:00", "31 Dec 2030 23:59:59" }) |s|
        try testing.expect(parseCookieDate(s) != null);
}

test "Secure shadowing: a plain origin below a secure domain cookie, other paths allowed" {
    var list = try PublicSuffixList.parse(testing.allocator, "com\n");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    // A secure Domain cookie for example.com ...
    try j.setCookieAt(u("https://example.com/"), "s=1; Secure; Domain=example.com", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    // ... cannot be shadowed from a plain sub-domain (6265bis §5.7 step 13,
    // the new cookie's domain is *below* the secure one) ...
    try j.setCookieAt(u("http://a.example.com/"), "s=evil", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    // ... nor from a plain parent of a secure host-only cookie.
    try j.setCookieAt(u("https://b.example.com/"), "t=1; Secure", t0);
    try j.setCookieAt(u("http://example.com/"), "t=evil; Domain=example.com", t0);
    try testing.expectEqual(@as(usize, 2), j.count());
    // A path the secure cookie does not cover is not shadowed: allowed.
    try j.setCookieAt(u("https://example.com/a"), "p=1; Secure; Path=/a", t0);
    try j.setCookieAt(u("http://example.com/b"), "p=2; Path=/b", t0);
    try testing.expectEqual(@as(usize, 4), j.count());
    try j.setCookieAt(u("http://example.com/a/x"), "p=3; Path=/a/x", t0); // under /a: refused
    try testing.expectEqual(@as(usize, 4), j.count());
}

test "a host-only and a Domain cookie of the same name, domain and path are two cookies" {
    var list = try PublicSuffixList.parse(testing.allocator, "com\n");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try j.setCookieAt(u("http://example.com/"), "a=1", t0);
    try j.setCookieAt(u("http://example.com/"), "a=2; Domain=example.com", t0);
    try testing.expectEqual(@as(usize, 2), j.count());
    try testing.expectEqualStrings("a=1; a=2", try header(&j, "http://example.com/", t0));
    try testing.expectEqualStrings("a=2", try header(&j, "http://www.example.com/", t0));
}

test "expired cookies leave on the next store, and do not count against the limits" {
    var j = Jar.init(testing.allocator, undefined, .{ .max_per_domain = 2 });
    defer j.deinit();
    const url = "http://h.test/";
    try j.setCookieAt(u(url), "live=1", t0);
    try j.setCookieAt(u(url), "short=1; Max-Age=5", t0);
    try j.setCookieAt(u(url), "new=1", t0 + 10); // `short` is gone by now
    try testing.expectEqual(@as(usize, 2), j.count());
    try testing.expectEqualStrings("live=1; new=1", try header(&j, url, t0 + 10));
}

test "sending a cookie makes it recently used" {
    var j = Jar.init(testing.allocator, undefined, .{ .max_per_domain = 3 });
    defer j.deinit();
    try j.setCookieAt(u("http://a.test/"), "a1=1; Path=/only", t0);
    try j.setCookieAt(u("http://a.test/"), "a2=1; Path=/z", t0);
    try j.setCookieAt(u("http://a.test/"), "a3=1; Path=/z", t0);
    try testing.expectEqualStrings("a1=1", try header(&j, "http://a.test/only/x", t0)); // only a1 is sent
    try j.setCookieAt(u("http://a.test/"), "a4=1; Path=/z", t0); // a2 is the least recently used
    try testing.expectEqualStrings("a1=1", try header(&j, "http://a.test/only/x", t0));
    try testing.expectEqualStrings("a3=1; a4=1", try header(&j, "http://a.test/z", t0));
}

test "isIp: a dotted quad is an IP, a five-part numeric host is not" {
    // Pins the dot count (mutation 2026-10-23: `dots >= 3` survived).
    try testing.expect(isIp("1.2.3.4"));
    try testing.expect(!isIp("1.2.3.4.5"));
    try testing.expect(!isIp("1.2.3"));
}

test "IPv6 hosts are IPs: no Domain suffix match, even on a v4-mapped tail" {
    var list = try PublicSuffixList.parse(testing.allocator, "");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try j.setCookieAt(u("http://[::ffff:1.2.3.4]/"), "a=1; Domain=3.4", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try j.setCookieAt(u("http://[::ffff:1.2.3.4]/"), "b=1", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
}

// ── fuzz: arbitrary Set-Cookie fields from several origins, then requests ──

const fuzz_driver = @import("testkit").fuzz.driver;
const fz = @import("fuzz_test.zig");

const fz_urls = [_][]const u8{
    "http://www.example.test/",
    "https://www.example.test/a/b",
    "http://example.test/x/y",
    "https://a.www.example.test/a",
    "http://192.0.2.1/",
    "https://test/",
};

/// Pieces a `Set-Cookie` field is made of; the harness strings them
/// together with arbitrary bytes in between.
const fz_pieces = [_][]const u8{
    "a=1",                                     "b=2",                                     "a=",                          "=x",
    "; Domain=example.test",                   "; Domain=.www.example.test",              "; Domain=test",               "; Domain=192.0.2.1",
    "; Path=/",                                "; Path=/a",                               "; Path=rel",                  "; Secure",
    "; HttpOnly",                              "; Max-Age=0",                             "; Max-Age=60",                "; Max-Age=-1",
    "; Expires=Thu, 01 Jan 1970 00:00:00 GMT", "; Expires=Fri, 01 Jan 2100 00:00:00 GMT", "; Expires=31 Feb 2030 1:2:3", "\"q v\"",
    " ",                                       ";",                                       "=",                           "\x01",
};

fn jarHarness(comptime S: type, src: *S, gpa: std.mem.Allocator) anyerror!void {
    var list = try PublicSuffixList.parse(gpa, "test\n");
    defer list.deinit();
    var j = Jar.init(gpa, undefined, .{ .psl = &list, .max_cookies = 8, .max_per_domain = 4 });
    defer j.deinit();

    var field_buf: [256]u8 = undefined;
    const fields = src.valueRangeAtMost(u8, 1, 8);
    for (0..fields) |_| {
        var len: usize = 0;
        const pieces = src.valueRangeAtMost(u8, 1, 6);
        for (0..pieces) |_| {
            const piece = if (src.valueRangeAtMost(u8, 0, 7) == 0) blk: {
                var one: [1]u8 = undefined;
                one[0] = src.value(u8);
                break :blk one[0..];
            } else fz_pieces[src.index(fz_pieces.len)];
            if (len + piece.len > field_buf.len) break;
            @memcpy(field_buf[len..][0..piece.len], piece);
            len += piece.len;
        }
        const url = http.Url.parse(fz_urls[src.index(fz_urls.len)]) catch unreachable;
        try j.setCookieAt(url, field_buf[0..len], t0);
    }

    // What the jar keeps obeys its rules, whatever arrived.
    if (j.entries.items.len > 8) return error.OverMaxCookies;
    for (j.entries.items) |e| {
        if (e.name.len == 0 or hasControl(e.name) or hasControl(e.value)) return error.BadStoredName;
        if (e.name.len + e.value.len > max_name_value_bytes) return error.OverSize;
        if (e.path.len == 0 or e.path[0] != '/') return error.BadPath;
        if (e.expired(t0)) return error.KeptExpired;
        for (e.domain) |c| if (std.ascii.isUpper(c)) return error.DomainNotLowercase;
        if (!e.host_only) {
            if (list.isPublicSuffix(e.domain)) return error.PublicSuffixDomain;
            fz.mark(.domain_cookie);
        }
        if (e.secure) fz.mark(.secure_cookie);
    }
    if (j.entries.items.len != 0) fz.mark(.stored);

    // What a request carries: only cookies the jar holds for that URL, and
    // never a Secure one over http.
    for (fz_urls) |text| {
        const url = http.Url.parse(text) catch unreachable;
        var out: [4096]u8 = undefined;
        var w: std.Io.Writer = .fixed(&out);
        if (!try j.writeCookiesAt(url, t0, &w, "")) continue;
        fz.mark(.sent);
        var pairs = std.mem.splitSequence(u8, w.buffered(), "; ");
        while (pairs.next()) |pair| {
            const held = for (j.entries.items) |e| {
                if (pair.len == e.name.len + 1 + e.value.len and std.mem.startsWith(u8, pair, e.name) and
                    pair[e.name.len] == '=' and std.mem.endsWith(u8, pair, e.value))
                {
                    if (url.scheme == .https or !e.secure) break true;
                }
            } else false;
            if (!held) return error.SentUnheldCookie;
        }
    }
}

test "fuzz driver: the jar keeps only what its rules allow (COOKIES_FUZZ)" {
    try fuzz_driver.run(jarHarness, .{ .prefix = "COOKIES_FUZZ", .name = "jar" });
}

test "fuzz: the jar keeps only what its rules allow (coverage-guided exploration)" {
    try testing.fuzz({}, struct {
        fn one(_: void, smith: *std.testing.Smith) !void {
            // Bytes first, one `slice` draw; the harness's choices read from them.
            var buf: [2048]u8 = undefined;
            const n = smith.slice(&buf);
            var src: fz.ScriptSource = .{ .cur = .{ .bytes = buf[0..n] } };
            try jarHarness(fz.ScriptSource, &src, testing.allocator);
        }
    }.one, .{});
}

test "fuzz harness: 400 seeds of the jar in every test run, and they get everywhere" {
    fz.resetReach();
    for (0..400) |seed| {
        var prng = std.Random.DefaultPrng.init(seed);
        var rng: fuzz_driver.Rng = .{ .r = prng.random() };
        jarHarness(fuzz_driver.Rng, &rng, testing.allocator) catch |err| {
            std.debug.print("cookies jar seed {d}: {t}\n", .{ seed, err });
            return err;
        };
    }
    try fz.expectReached(&.{ .domain_cookie, .secure_cookie, .stored, .sent });
}

// ── mutation run 2026-11-07: pins the survivors of the whole-module run ──

test "SetCookie.parse: '=' in the value, attribute-named cookies, an invalid Path resets, SameSite values, junk Max-Age" {
    const eq = SetCookie.parse("a=b=c").?;
    try testing.expectEqualStrings("a", eq.name);
    try testing.expectEqualStrings("b=c", eq.value);
    // The name-value pair is never read as an attribute.
    try testing.expect(!SetCookie.parse("secure=1").?.secure);
    try testing.expect(SetCookie.parse("path=/zzz; x=1").?.path == null);
    // §5.2.4: a Path that is empty or not absolute puts the default path
    // back, even after a valid one.
    try testing.expect(SetCookie.parse("a=1; Path=/x; Path=rel").?.path == null);
    try testing.expectEqualStrings("/x", SetCookie.parse("a=1; Path=rel; Path=/x").?.path.?);
    for ([_]struct { []const u8, ?SetCookie.SameSite }{
        .{ "a=1; SameSite=Strict", .strict },
        .{ "a=1; SameSite=LAX", .lax },
        .{ "a=1; samesite=None", .none },
        .{ "a=1; SameSite=bogus", null },
        .{ "a=1; SameSite=", null },
        .{ "a=1; SameSite=Strict; SameSite=bogus", null },
    }) |c| try testing.expectEqual(c[1], SetCookie.parse(c[0]).?.same_site);
    // Max-Age: `-? 1*DIGIT` only.
    for ([_][]const u8{ "a=1; Max-Age=", "a=1; Max-Age=-", "a=1; Max-Age=1/", "a=1; Max-Age=1:", "a=1; Max-Age=/", "a=1; Max-Age=:", "a=1; Max-Age=+5", "a=1; Max-Age= " }) |f|
        try testing.expectEqual(@as(?i64, null), SetCookie.parse(f).?.max_age);
    try testing.expectEqual(@as(?i64, 0), SetCookie.parse("a=1; Max-Age=0").?.max_age);
    try testing.expectEqual(@as(?i64, 9), SetCookie.parse("a=1; Max-Age=9").?.max_age);
}

test "parseCookieDate: the delimiter set byte by byte, first token wins, odd tokens" {
    const want: i64 = 784111777; // Sun, 06 Nov 1994 08:49:37 GMT
    var buf: [40]u8 = undefined;
    for (0..256) |b| {
        const c: u8 = @intCast(b);
        const s = std.fmt.bufPrint(&buf, "06{c}Nov{c}1994{c}08:49:37", .{ c, c, c }) catch unreachable;
        // RFC 6265 §5.1.1 `delimiter`.
        const delim = c == 0x09 or (c >= 0x20 and c <= 0x2f) or (c >= 0x3b and c <= 0x40) or
            (c >= 0x5b and c <= 0x60) or (c >= 0x7b and c <= 0x7e);
        try testing.expectEqual(if (delim) @as(?i64, want) else null, parseCookieDate(s));
    }
    // The first token that fits each of time, day, month and year is taken.
    // (A later token only counts for a part still missing, so the extras
    // come after the part they would replace.)
    try testing.expectEqual(@as(?i64, want), parseCookieDate("08:49:37 06 Nov 1994 09:00:00"));
    try testing.expectEqual(@as(?i64, want), parseCookieDate("06 Nov 1994 07 08:49:37"));
    try testing.expectEqual(@as(?i64, want), parseCookieDate("Nov Dec 06 1994 08:49:37"));
    try testing.expectEqual(@as(?i64, want), parseCookieDate("06 Nov 1994 1995 08:49:37"));
    // Tokens that are none of them are ignored, short ones included.
    try testing.expectEqual(@as(?i64, want), parseCookieDate("Z 06 Nov 1994 08:49:37"));
    try testing.expectEqual(@as(?i64, want), parseCookieDate("No 06 Nov 1994 08:49:37"));
    // A year is 2 to 4 digits; the missing parts are not made up.
    for ([_][]const u8{
        "06 Nov 4 08:49:37", // 1 digit
        "06 Nov 01994 08:49:37", // 5 digits
        "06 Nov 08:49:37", // no year
        "06 Nov 100 08:49:37", // 3 digits: not 2-digit, not >= 1601
        "06 Nov 1994 :49:37", // a time part needs a digit
        "06 Nov 1994 08x49x37", // and a colon
    }) |s| try testing.expectEqual(@as(?i64, null), parseCookieDate(s));
    // Single-digit time parts, and the first year of the algorithm.
    try testing.expectEqual(@as(?i64, want - 40 * 60 - 30), parseCookieDate("6 Nov 1994 8:9:7"));
    try testing.expectEqual(@as(?i64, -11644473600), parseCookieDate("01 Jan 1601 00:00:00"));
}

test "Max-Age edges: one second lives one second, a huge one never expires, an overflowing past one still deletes" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://a.test/"), "a=1; Max-Age=1", t0);
    try testing.expectEqualStrings("a=1", try header(&j, "http://a.test/", t0));
    try testing.expectEqualStrings("", try header(&j, "http://a.test/", t0 + 1));
    // now + Max-Age overflows: the cookie is kept for good, not dropped.
    try j.setCookieAt(u("http://a.test/"), "b=1; Max-Age=9223372036854775807", t0);
    try testing.expectEqualStrings("b=1", try header(&j, "http://a.test/", t0 + 1_000_000_000_000));
    // A past Max-Age whose sum underflows still deletes.
    var k = Jar.init(testing.allocator, undefined, .{});
    defer k.deinit();
    try k.setCookieAt(u("http://a.test/"), "c=1; Max-Age=-9000000000000000000", -4_000_000_000_000_000_000);
    try testing.expectEqual(@as(usize, 0), k.count());
}

test "the same name on two hosts: a plain origin does not shadow, nor replace, another host's cookie" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("https://x.test/"), "a=1; Secure", t0);
    try j.setCookieAt(u("http://y.test/"), "a=2", t0);
    try testing.expectEqual(@as(usize, 2), j.count());
    try testing.expectEqualStrings("a=1", try header(&j, "https://x.test/", t0));
    try testing.expectEqualStrings("a=2", try header(&j, "http://y.test/", t0));
}

test "an IP host: Domain naming the IP is stored host-only, so a later plain cookie replaces it" {
    // With a list: the IP is not a public suffix, and still never a Domain cookie.
    var list = try PublicSuffixList.parse(testing.allocator, "");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try j.setCookieAt(u("http://1.2.3.4/"), "a=1; Domain=1.2.3.4", t0);
    try j.setCookieAt(u("http://1.2.3.4/"), "a=2", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    try testing.expectEqualStrings("a=2", try header(&j, "http://1.2.3.4/", t0));
}

const LockProbe = struct {
    w: std.Io.Writer,
    jar: *Jar,
    calls: usize = 0,
    bytes: usize = 0,

    fn init(jar: *Jar) LockProbe {
        return .{ .jar = jar, .w = .{ .buffer = &.{}, .vtable = &.{ .drain = drain } } };
    }

    // A lock held here would spin `count` forever.
    fn drain(w: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *LockProbe = @fieldParentPtr("w", w);
        self.calls += 1;
        _ = self.jar.count();
        var n: usize = 0;
        for (data[0 .. data.len - 1]) |d| n += d.len;
        n += data[data.len - 1].len * splat;
        self.bytes += n;
        return n;
    }
};

test "writeCookiesAt: the caller's writer runs after the lock is released, short header or long" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://a.test/"), "a=1", t0);
    var p = LockProbe.init(&j);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &p.w, "Cookie: "));
    try testing.expectEqual(@as(usize, "Cookie: a=1".len), p.bytes);
    try testing.expect(p.calls > 0);

    // Over the 2 KiB stack buffer: a heap copy.
    const big: [1500]u8 = @splat('v');
    try j.setCookieAt(u("http://a.test/"), "b=" ++ &big, t0);
    try j.setCookieAt(u("http://a.test/"), "c=" ++ &big, t0);
    var p2 = LockProbe.init(&j);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &p2.w, ""));
    try testing.expectEqual(@as(usize, 3 + 2 + 1502 + 2 + 1502), p2.bytes);
}

test "writeCookiesAt: a long header still goes out when the copy cannot be allocated" {
    var fa = testing.FailingAllocator.init(testing.allocator, .{});
    var j = Jar.init(fa.allocator(), undefined, .{});
    defer j.deinit();
    const big: [1500]u8 = @splat('v');
    try j.setCookieAt(u("http://a.test/"), "b=" ++ &big, t0);
    try j.setCookieAt(u("http://a.test/"), "c=" ++ &big, t0);
    fa.fail_index = fa.alloc_index;
    var out: [4096]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &w, ""));
    try testing.expectEqualStrings("b=" ++ &big ++ "; c=" ++ &big, w.buffered());
}

test "Netscape cookies.txt: what is saved is what loads back, session and expired cookies stay out" {
    var list = try PublicSuffixList.parse(testing.allocator, "");
    defer list.deinit();
    var a = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer a.deinit();
    try a.setCookieAt(u("https://www.a.test/x/y"), "dom=1; Domain=a.test; Path=/; Max-Age=1000; Secure", t0);
    try a.setCookieAt(u("http://www.a.test/"), "host=2; Max-Age=500; HttpOnly", t0);
    try a.setCookieAt(u("http://www.a.test/"), "sess=3", t0);
    try a.setCookieAt(u("http://www.a.test/"), "gone=4; Max-Age=10", t0);
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try a.saveNetscapeAt(&w, t0 + 100);
    const want = Jar.netscape_header ++
        "#HttpOnly_www.a.test\tFALSE\t/\tFALSE\t1800000500\thost\t2\n";
    try testing.expect(std.mem.startsWith(u8, w.buffered(), Jar.netscape_header));
    // `dom` came first, so it is the first line; `sess` and `gone` are absent.
    try testing.expectEqualStrings(Jar.netscape_header ++
        ".a.test\tTRUE\t/\tTRUE\t1800001000\tdom\t1\n" ++
        "#HttpOnly_www.a.test\tFALSE\t/\tFALSE\t1800000500\thost\t2\n", w.buffered());
    _ = want;

    var b = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer b.deinit();
    try testing.expectEqual(@as(usize, 2), try b.loadNetscapeAt(w.buffered(), t0 + 100));
    try testing.expectEqualStrings("dom=1; host=2", try header(&b, "https://www.a.test/", t0 + 100));
    // A domain cookie reaches the sibling host, the host-only one does not; Secure stays Secure.
    try testing.expectEqualStrings("dom=1", try header(&b, "https://other.a.test/", t0 + 100));
    try testing.expect(!try b.writeCookiesAt(u("http://other.a.test/"), t0 + 100, &w, ""));
    // Saved again, the same file.
    var buf2: [1024]u8 = undefined;
    var w2: std.Io.Writer = .fixed(&buf2);
    try b.saveNetscapeAt(&w2, t0 + 100);
    try testing.expectEqualStrings(w.buffered(), w2.buffered());
    // After the first expiry, one is gone.
    var buf3: [1024]u8 = undefined;
    var w3: std.Io.Writer = .fixed(&buf3);
    try b.saveNetscapeAt(&w3, t0 + 600);
    try testing.expectEqualStrings(Jar.netscape_header ++ ".a.test\tTRUE\t/\tTRUE\t1800001000\tdom\t1\n", w3.buffered());
}

test "Netscape cookies.txt: curl's lines load, anything the jar would refuse from the network is skipped" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    const text =
        "# Netscape HTTP Cookie File\r\n" ++
        "# a comment\r\n" ++
        "\r\n" ++
        "example.org\tFALSE\t/\tFALSE\t1900000000\tgood\tvalue with space\r\n" ++
        "#HttpOnly_example.org\tFALSE\t/a\tFALSE\t0\tsession\tx\r\n" ++
        ".example.org\tTRUE\t/\tFALSE\t1900000000\tdomain\tkept for the host\r\n" ++
        "example.org\tFALSE\t/\tFALSE\t1000\told\texpired\r\n" ++
        "example.org\tFALSE\t/\tFALSE\t1900000000\t__Host-x\tinsecure host prefix\r\n" ++
        "example.org\tFALSE\t/\tFALSE\tnotanumber\tbad\tx\r\n" ++
        "example.org\tFALSE\tnotapath\tFALSE\t1900000000\tbad\tx\r\n" ++
        "example.org\tFALSE\t/\tFALSE\t1900000000\ta;b\tx\r\n" ++
        "example.org\tFALSE\t/\tFALSE\t1900000000\tshort\n" ++
        "example.org\tFALSE\t/\tTRUE\t1900000000\tsec\tonly https\n";
    try testing.expectEqual(@as(usize, 4), try j.loadNetscapeAt(text, t0));
    try testing.expectEqualStrings("good=value with space; domain=kept for the host", try header(&j, "http://example.org/", t0));
    // The session cookie is for /a only; the Secure one needs https.
    try testing.expectEqualStrings("session=x; good=value with space; domain=kept for the host", try header(&j, "http://example.org/a/b", t0));
    try testing.expectEqualStrings("good=value with space; domain=kept for the host; sec=only https", try header(&j, "https://example.org/", t0));
}

fn loadOne(j: *Jar, comptime fmt: []const u8, args: anytype) !usize {
    const text = try std.fmt.allocPrint(testing.allocator, fmt, args);
    defer testing.allocator.free(text);
    return j.loadNetscapeAt(text, t0);
}

test "Netscape cookies.txt save: the first-stored order survives a replacement, a tab in a name or value leaves the cookie out (delta audit 2026-12-04)" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://a.test/"), "a=1; Max-Age=1000", t0);
    try j.setCookieAt(u("http://a.test/"), "b=2; Max-Age=1000", t0);
    // A replacement is appended again but keeps the old creation time: `a` still comes first.
    try j.setCookieAt(u("http://a.test/"), "a=3; Max-Age=1000", t0);
    try j.setCookieAt(u("http://a.test/"), "t\tn=4; Max-Age=1000", t0);
    try j.setCookieAt(u("http://a.test/"), "tv=5\t6; Max-Age=1000", t0);
    try testing.expectEqual(@as(usize, 4), j.count());
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try j.saveNetscapeAt(&w, t0);
    try testing.expectEqualStrings(Jar.netscape_header ++
        "a.test\tFALSE\t/\tFALSE\t1800001000\ta\t3\n" ++
        "a.test\tFALSE\t/\tFALSE\t1800001000\tb\t2\n", w.buffered());
}

test "Netscape cookies.txt load: every malformed or unsafe line is skipped, each by its own rule (delta audit 2026-12-04)" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    const ok = "\tFALSE\t/\tFALSE\t1900000000\tx\tv";
    // A commented-out cookie, eight fields, an empty domain / path / name.
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "#example.org" ++ ok, .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org" ++ ok ++ "\textra", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "" ++ ok, .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, ".\tFALSE\t/\tFALSE\t1900000000\tx\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t\tFALSE\t1900000000\tx\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\t\tv", .{}));
    // A control byte in the name, the value, the domain, the path.
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\ta\x01b\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\tx\tv\x01", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "ex\x01.org\tFALSE\t/\tFALSE\t1900000000\tx\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\x01\tFALSE\t1900000000\tx\tv", .{}));
    // `=` in the name, `;` in the value, a name or value with a blank at the edge.
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\ta=b\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\tx\tv;w", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\t a\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\tx\tv ", .{}));
    // Name and value over the 4096-byte cap together, though each is within it.
    const big_name = try testing.allocator.alloc(u8, 3000);
    defer testing.allocator.free(big_name);
    @memset(big_name, 'n');
    const big_value = try testing.allocator.alloc(u8, 1500);
    defer testing.allocator.free(big_value);
    @memset(big_value, 'v');
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\t{s}\t{s}", .{ big_name, big_value }));
    // A 300-byte host is too long for the jar's lowercase buffer (256): refused, though under the 1 KiB attribute cap.
    const long_host = try testing.allocator.alloc(u8, 300);
    defer testing.allocator.free(long_host);
    @memset(long_host, 'h');
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "{s}.org\tFALSE\t/\tFALSE\t1900000000\tx\tv", .{long_host}));
    // The jar's own cookie rules: a domain with a trailing dot, `__Secure-` without Secure.
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, ".example.org.\tTRUE\t/\tFALSE\t1900000000\tx\tv", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\t__Secure-x\tv", .{}));
    try testing.expectEqual(@as(usize, 0), j.count());
    // A plain http line may not replace or shadow a Secure cookie of the same name.
    try testing.expectEqual(@as(usize, 1), try loadOne(&j, "example.org\tFALSE\t/\tTRUE\t1900000000\tdup\tsecure", .{}));
    try testing.expectEqual(@as(usize, 0), try loadOne(&j, "example.org\tFALSE\t/\tFALSE\t1900000000\tdup\tplain", .{}));
    try testing.expectEqualStrings("dup=secure", try header(&j, "https://example.org/", t0));
}

test "Netscape cookies.txt load: TRUE and FALSE are read without regard to case (delta audit 2026-12-04)" {
    var list = try PublicSuffixList.parse(testing.allocator, "");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    try testing.expectEqual(@as(usize, 1), try loadOne(&j, ".example.org\ttrue\t/\ttrue\t1900000000\tx\tv", .{}));
    // Secure: not over http; domain cookie: reaches the sibling host.
    try testing.expectEqualStrings("", try header(&j, "http://www.example.org/", t0));
    try testing.expectEqualStrings("x=v", try header(&j, "https://www.example.org/", t0));
}

test "writeCookiesAt: a header of exactly 2048 and 2049 bytes, around the stack buffer (delta audit 2026-12-04)" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    const v: [2047]u8 = @splat('v');
    try j.setCookieAt(u("http://a.test/"), "a=" ++ &v, t0);
    // 2049 bytes is the first that needs the heap copy; the writer must still run without the lock.
    var p = LockProbe.init(&j);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &p.w, ""));
    try testing.expectEqual(@as(usize, 2049), p.bytes);
    var out: [4096]u8 = undefined;
    for ([_]usize{ 2047, 2046 }) |vlen| {
        var w: std.Io.Writer = .fixed(&out);
        try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &w, ""));
        try testing.expectEqual(vlen + 2, w.buffered().len);
        // Shorten by one for the second round: replace the cookie.
        var field: [2100]u8 = undefined;
        try j.setCookieAt(u("http://a.test/"), try std.fmt.bufPrint(&field, "a={s}", .{v[0 .. vlen - 1]}), t0);
    }
}

test "writeCookiesAt: the prefix, and nothing at all when no cookie applies" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    try j.setCookieAt(u("http://a.test/"), "a=1", t0);
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &w, "Cookie: "));
    try testing.expectEqualStrings("Cookie: a=1", w.buffered());
    var w2: std.Io.Writer = .fixed(&buf);
    try testing.expect(!try j.writeCookiesAt(u("http://b.test/"), t0, &w2, "Cookie: "));
    try testing.expectEqual(@as(usize, 0), w2.buffered().len);
}

test "writeCookiesAt: with more than 256 matches the 256 first in section 5.4 order are sent, not the first stored" {
    var j = Jar.init(testing.allocator, undefined, .{ .max_cookies = 1000, .max_per_domain = 1000 });
    defer j.deinit();
    var line: [64]u8 = undefined;
    // 260 root-path cookies stored first (oldest), then 5 deeper ones.
    for (0..260) |n| try j.setCookieAt(u("http://a.test/"), try std.fmt.bufPrint(&line, "r{d:0>3}=1; Path=/", .{n}), t0);
    for (0..5) |n| try j.setCookieAt(u("http://a.test/"), try std.fmt.bufPrint(&line, "d{d}=1; Path=/deep/x", .{n}), t0);
    // Stored last, longest path of all, yet it must make the cut.
    try j.setCookieAt(u("http://a.test/"), "z=1; Path=/deep/x/y", t0);
    var buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/deep/x/y/z"), t0, &w, ""));
    const out = w.buffered();
    try testing.expectEqual(@as(usize, 255), std.mem.count(u8, out, "; "));
    try testing.expect(std.mem.startsWith(u8, out, "z=1; d0=1; d1=1; d2=1; d3=1; d4=1; r000=1; r001=1; "));
    // The 250 oldest root cookies make it, the 10 youngest do not.
    try testing.expect(std.mem.endsWith(u8, out, "; r249=1"));
    try testing.expect(std.mem.indexOf(u8, out, "r250") == null);
    try testing.expect(std.mem.indexOf(u8, out, "r259") == null);
}

test "writeCookiesAt: a match later in storage that sorts earlier than the last picked replaces only that one" {
    var j = Jar.init(testing.allocator, undefined, .{ .max_cookies = 1000, .max_per_domain = 1000 });
    defer j.deinit();
    var line: [64]u8 = undefined;
    for (0..256) |n| try j.setCookieAt(u("http://a.test/"), try std.fmt.bufPrint(&line, "r{d:0>3}=1; Path=/", .{n}), t0);
    // One more root cookie, younger than all 256: loses.
    try j.setCookieAt(u("http://a.test/"), "late=1; Path=/", t0);
    var buf: [8192]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0, &w, ""));
    try testing.expect(std.mem.indexOf(u8, w.buffered(), "late") == null);
    try testing.expect(std.mem.endsWith(u8, w.buffered(), "; r255=1"));
}

test "expired cookies are purged in one pass: the survivors keep their order and nothing leaks" {
    var j = Jar.init(testing.allocator, undefined, .{ .max_cookies = 1000, .max_per_domain = 1000 });
    defer j.deinit();
    var line: [64]u8 = undefined;
    for (0..40) |n| {
        const life: u32 = if (n % 3 == 0) 10 else 1000;
        try j.setCookieAt(u("http://a.test/"), try std.fmt.bufPrint(&line, "c{d:0>2}=1; Max-Age={d}", .{ n, life }), t0);
    }
    try testing.expectEqual(@as(usize, 40), j.count());
    var buf: [1024]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(try j.writeCookiesAt(u("http://a.test/"), t0 + 100, &w, ""));
    try testing.expectEqual(@as(usize, 26), j.count());
    try testing.expect(std.mem.startsWith(u8, w.buffered(), "c01=1; c02=1; c04=1; c05=1; "));
    try testing.expect(std.mem.endsWith(u8, w.buffered(), "; c37=1; c38=1"));
    // Everything expired: the jar empties and a request has no Cookie header.
    var w2: std.Io.Writer = .fixed(&buf);
    try testing.expect(!try j.writeCookiesAt(u("http://a.test/"), t0 + 5000, &w2, ""));
    try testing.expectEqual(@as(usize, 0), j.count());
}

test "cookieJar: Set-Cookie lines are stored whatever their case, other headers are not, and the clock is in seconds" {
    var j = Jar.init(testing.allocator, std.testing.io, .{});
    defer j.deinit();
    const secs = j.clockNow();
    try testing.expect(secs > 1_700_000_000 and secs < 4_000_000_000);
    const cj = j.cookieJar();
    const head = try http.h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nset-COOKIE: a=1; Max-Age=3600\r\nX-Other: b=2\r\nSet-Cookie: c=3; Max-Age=3600\r\n\r\n");
    cj.store(cj.ctx, u("http://h.test/"), &head);
    try testing.expectEqual(@as(usize, 2), j.count());
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(try cj.write_cookies(cj.ctx, u("http://h.test/"), &w, "Cookie: "));
    try testing.expectEqualStrings("Cookie: a=1; c=3", w.buffered());
}

test "lowerInto takes 256 bytes and not 257; defaultPath of a relative or empty path; domainMatch needs a real suffix; pinned limits" {
    var buf: [256]u8 = undefined;
    var s: [257]u8 = @splat('A');
    try testing.expectEqual(@as(usize, 256), lowerInto(&buf, s[0..256]).?.len);
    try testing.expect(lowerInto(&buf, &s) == null);
    try testing.expectEqualStrings("/", defaultPath(""));
    try testing.expectEqualStrings("/", defaultPath("rel/x"));
    try testing.expectEqualStrings("/", defaultPath("/"));
    // The byte before the would-be suffix is a dot, the suffix is not one.
    try testing.expect(!domainMatch("x.yyyyyy", "zzzzzz"));
    try testing.expect(!domainMatch("a.example.com", "xxxxxxxxxxx"));
    try testing.expectEqual(@as(usize, 4096), max_name_value_bytes);
    try testing.expectEqual(@as(usize, 1024), max_attribute_bytes);
    try testing.expectEqual(@as(usize, 3000), (Options{}).max_cookies);
    try testing.expectEqual(@as(usize, 50), (Options{}).max_per_domain);
}

test "SetCookie.parse: tabs around names and values are trimmed; an empty Domain is ignored" {
    const sc = SetCookie.parse("a\t=\tb\t;\tSecure\t; Path\t=\t/x\t").?;
    try testing.expectEqualStrings("a", sc.name);
    try testing.expectEqualStrings("b", sc.value);
    try testing.expect(sc.secure);
    try testing.expectEqualStrings("/x", sc.path.?);
    try testing.expect(SetCookie.parse("a=b; Domain=").?.domain == null);
    try testing.expect(SetCookie.parse("a=b; Domain=.").?.domain == null);
    try testing.expect(SetCookie.parse("a=b; Path=").?.path == null);
}

test "parseCookieDate: every month name is read, in either case" {
    const names = [_][]const u8{ "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    for (names, 1..) |nm, m| {
        var buf: [32]u8 = undefined;
        const want = datefmt.ymdToEpochDay(2001, @intCast(m), 1) * std.time.s_per_day;
        const s = try std.fmt.bufPrint(&buf, "1 {s} 2001 00:00:00", .{nm});
        try testing.expectEqual(want, parseCookieDate(s).?);
        var low: [32]u8 = undefined;
        try testing.expectEqual(want, parseCookieDate(std.ascii.lowerString(&low, s)).?);
    }
}

test "setCookieAt: a host longer than 256 bytes stores nothing and sends nothing" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    var buf: [320]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "http://{s}/", .{&@as([300]u8, @splat('a'))});
    try j.setCookieAt(u(text), "a=1", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    var out: [32]u8 = undefined;
    var w: std.Io.Writer = .fixed(&out);
    try testing.expect(!try j.writeCookiesAt(u(text), t0, &w, "Cookie: "));
}

test "cookieJar: write_cookies reads the jar's clock, store stamps the expiry with it" {
    var j = Jar.init(testing.allocator, std.testing.io, .{});
    defer j.deinit();
    const cj = j.cookieJar();
    // Stored at a fixed time in 2001 with a 100 s life: long expired by the jar's own clock.
    try j.setCookieAt(u("http://h.test/"), "old=1; Max-Age=100", 1_000_000_000);
    try testing.expectEqual(@as(usize, 1), j.count());
    var buf: [64]u8 = undefined;
    var w: std.Io.Writer = .fixed(&buf);
    try testing.expect(!try cj.write_cookies(cj.ctx, u("http://h.test/"), &w, "Cookie: "));
    try testing.expectEqual(@as(usize, 0), j.count());
    const before = j.clockNow();
    const head = try http.h1.ResponseHead.parse("HTTP/1.1 200 OK\r\nSet-Cookie: n=1; Max-Age=1000\r\n\r\n");
    cj.store(cj.ctx, u("http://h.test/"), &head);
    const after = j.clockNow();
    try testing.expectEqual(@as(usize, 1), j.count());
    const exp = j.entries.items[0].expiry.?;
    try testing.expect(exp >= before + 1000 and exp <= after + 1000);
}

test "name prefixes (layered cookies): __Http- needs Secure + HttpOnly, __Host-Http- the __Host- rules too" {
    var j = Jar.init(testing.allocator, undefined, .{});
    defer j.deinit();
    const url = "https://www.example.com/";
    try j.setCookieAt(u(url), "__Http-a=1; Secure", t0); // no HttpOnly
    try j.setCookieAt(u(url), "__Http-a=1; HttpOnly", t0); // no Secure
    try j.setCookieAt(u(url), "__hTTP-a=1; Secure", t0);
    try j.setCookieAt(u(url), "__Host-Http-h=1; Secure; Path=/", t0); // no HttpOnly
    try j.setCookieAt(u(url), "__Host-Http-h=1; HttpOnly; Path=/", t0); // no Secure
    try j.setCookieAt(u(url), "__Host-Http-h=1; Secure; HttpOnly", t0); // no Path
    try j.setCookieAt(u(url), "__Host-Http-h=1; Secure; HttpOnly; Path=/app", t0);
    try j.setCookieAt(u(url), "__host-http-h=1; Secure; Path=/", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try j.setCookieAt(u(url), "__Http-a=1; Secure; HttpOnly; Path=/app", t0); // any Path for __Http-
    try testing.expectEqual(@as(usize, 1), j.count());
    try j.setCookieAt(u(url), "__Host-Http-h=1; Secure; HttpOnly; Path=/", t0);
    try testing.expectEqual(@as(usize, 2), j.count());
}

test "name prefixes (6265bis 4.1.3): __Secure- needs Secure, __Host- needs Secure + host-only + explicit Path=/" {
    var list = try PublicSuffixList.parse(testing.allocator, "com\n");
    defer list.deinit();
    var j = Jar.init(testing.allocator, undefined, .{ .psl = &list });
    defer j.deinit();
    const url = "https://www.example.com/";
    // __Secure-: refused without Secure (an https origin does not help).
    try j.setCookieAt(u(url), "__Secure-=1", t0); // the bare prefix is still a prefix
    try j.setCookieAt(u(url), "__Host-=1; Path=/", t0);
    try j.setCookieAt(u(url), "__Secure-a=1", t0);
    try testing.expectEqual(@as(usize, 0), j.count());
    try j.setCookieAt(u(url), "__Secure-a=1; Secure", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    // Case-insensitive, as browsers and `SetCookie.check` do; and a Domain
    // cookie is fine for __Secure-.
    try j.setCookieAt(u(url), "__SECURE-b=1", t0);
    try j.setCookieAt(u(url), "__secure-c=1; Domain=example.com", t0);
    try testing.expectEqual(@as(usize, 1), j.count());
    try j.setCookieAt(u(url), "__secure-c=1; Domain=example.com; Secure", t0);
    try testing.expectEqual(@as(usize, 2), j.count());
    // __Host-: every one of the three conditions is needed.
    try j.setCookieAt(u(url), "__Host-h=1; Path=/", t0); // no Secure
    try j.setCookieAt(u(url), "__Host-h=1; Secure; Path=/; Domain=example.com", t0); // not host-only
    try j.setCookieAt(u(url), "__Host-h=1; Secure; Path=/app", t0); // wrong path
    try j.setCookieAt(u(url), "__Host-h=1; Secure", t0); // no Path attribute
    try j.setCookieAt(u(url), "__Host-h=1; Secure; Path=rel", t0); // invalid Path = absent
    try j.setCookieAt(u(url), "__HOST-h=1; Secure; Path=/app", t0);
    try testing.expectEqual(@as(usize, 2), j.count());
    try j.setCookieAt(u(url), "__Host-h=1; Secure; Path=/", t0);
    try testing.expectEqual(@as(usize, 3), j.count());
    // Any Domain the list lets through makes the cookie a domain cookie, the
    // host's own name included.
    try j.setCookieAt(u(url), "__Host-i=1; Secure; Path=/; Domain=www.example.com", t0);
    try testing.expectEqual(@as(usize, 3), j.count());
    // A refused prefixed Set-Cookie does not even delete (the cookie is ignored).
    try j.setCookieAt(u(url), "__Host-h=; Path=/app; Max-Age=0", t0);
    try testing.expectEqualStrings("__Secure-a=1; __secure-c=1; __Host-h=1", try header(&j, url, t0));
    // A name that merely contains the prefix later is ordinary.
    try j.setCookieAt(u(url), "x__Host-h=1", t0);
    try j.setCookieAt(u(url), "_Host-h=1", t0);
    try testing.expectEqual(@as(usize, 5), j.count());
}
