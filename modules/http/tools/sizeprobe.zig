// SPDX-License-Identifier: MIT
//! Size probe for the `small` lane (CONVENTIONS §4.2): a minimal plaintext
//! server — `Server.init`, `bind` and a `serve` that the run never reaches —
//! the shape of the network-monitor consumer whose repin added `http-tls`.
//! Built at ReleaseSmall under `-Dprofile=default` and `-Dprofile=small` by
//! `scripts/checks/small-sizes.sh`; the size difference is held to its floor
//! in `scripts/checks/small-size-expected.tsv`. `serve` sits behind a branch
//! on the pid so the accept loop (and, by default, the TLS listener behind
//! it) is compiled without ever running.
const std = @import("std");
const http = @import("http");

fn handle(_: *http.Server.Request, rw: *http.Server.ResponseWriter) anyerror!void {
    try rw.writeAll("ok");
}

pub fn main(init: std.process.Init) void {
    const pid: u32 = @bitCast(std.os.linux.getpid());
    var s = http.Server.init(init.io, init.gpa, .{ .handler = handle, .addr = "127.0.0.1", .port = 0 });
    defer s.deinit();
    s.bind() catch std.os.linux.exit(2);
    if (pid == 0) s.serve() catch std.os.linux.exit(3);
    std.os.linux.exit(0);
}
