// SPDX-License-Identifier: MIT
//! `bpf_iter` programs: attach one (`BPF_LINK_CREATE` with `BPF_TRACE_ITER`
//! and a `bpf_iter_link_info`), turn the link into a readable file
//! (`BPF_ITER_CREATE`), and read it.
//!
//! An iterator program is an ordinary `BPF_PROG_TYPE_TRACING` program of
//! attach type `BPF_TRACE_ITER` whose target is `bpf_iter_<name>`
//! (`tracing.TargetKind.iter`; load it with `tracing.loadTracing`). It does not
//! run when something happens: it runs once per object (task, map element,
//! cgroup, TCP socket …) while a process `read(2)`s the iterator fd, and
//! writes text or binary records with `bpf_seq_printf` / `bpf_seq_write`.
//!
//! ```text
//!   prog_fd ──attachIter(prog_fd, target)──▶ link  ──create()──▶ Iter fd ──read()──▶ records
//!                                   (BPF_LINK_CREATE)   (BPF_ITER_CREATE)
//!   link fd ──bpflink obj pin (BPF_OBJ_PIN)──▶ bpffs path: `cat` triggers a run
//! ```
//!
//! Attaching is explicit, as everywhere in this module: nothing here picks a
//! target from a section name (libbpf's `bpf_program__attach` does).
//!
//! ## What the kernel reads
//!
//! * `BPF_LINK_CREATE`: `prog_fd`, `target_fd = 0`, `flags = 0` (both are
//!   refused by the kernel for iterators), `iter_info` (pointer) and
//!   `iter_info_len`. Iterators with no parameter (`task`, `tcp`, `netlink`,
//!   `ipv6_route` …) take `iter_info = NULL, iter_info_len = 0`; the others
//!   take a `union bpf_iter_link_info` (16 bytes, `LinkInfo`) whose member
//!   depends on the target.
//! * `BPF_ITER_CREATE`: `{ link_fd, flags = 0 }`.
//!
//! `Target` has one variant per parameter the header names, and makes the
//! combinations the header forbids unrepresentable: the cgroup walk starts at
//! "at most one of `cgroup_fd` and `cgroup_id`", and the task selectors
//! (`tid`, `pid`, `pid_fd`) are one choice, not three fields to leave zero.
//!
//! ## What is checked, and what is not
//!
//! The bytes of both attrs and of `LinkInfo` are pinned to `<linux/bpf.h>`
//! (`tools/uapi_layout.c`) and to what libbpf's `bpf_link_create` and
//! `bpf_iter_create` put on the wire (read with `strace`, see SPEC). The
//! `LIVE:` test ran as root in the Debian 13 VM (`scripts/vm/run.sh ebpf
//! debian`): load, attach, create and read of an `iter/task` program with no
//! parameter. **Not yet run live:** the targets with a parameter (map, cgroup,
//! task selectors) and a program that writes records.

const std = @import("std");
const builtin = @import("builtin");
const testkit = @import("testkit");

const bpflink = @import("bpflink.zig");
const tracing = @import("tracing.zig");

const linux = std.os.linux;
const BPF = linux.BPF;

/// `enum bpf_cgroup_iter_order`.
pub const CgroupOrder = enum(u32) {
    /// `BPF_CGROUP_ITER_ORDER_UNSPEC`.
    unspec = 0,
    /// Only the starting cgroup.
    self_only = 1,
    descendants_pre = 2,
    descendants_post = 3,
    /// From the starting cgroup up to the root.
    ancestors_up = 4,
    /// The immediate children, not the starting cgroup itself.
    children = 5,
};

/// Where a cgroup iterator starts.
pub const CgroupStart = union(enum) {
    /// The default cgroup v2 root (both header fields zero). For a cgroup v1
    /// hierarchy the header says to pass a `fd` explicitly.
    root,
    /// An open directory of the cgroup filesystem. Must be above 0: the
    /// kernel ABI reads 0 as "not given" and would walk the default root, so
    /// `buildLinkInfo` refuses it (`dup` the fd if it happens to be 0).
    fd: i32,
    /// A cgroup id (the inode number of its cgroupfs directory). Must be
    /// non-zero: 0 means "not given" in the ABI, `buildLinkInfo` refuses it.
    id: u64,
};

/// Which tasks a task iterator (`iter/task`, `iter/task_file`, `iter/task_vma`)
/// walks.
pub const TaskSelect = union(enum) {
    /// Every task of the system.
    all,
    /// One thread. Must be non-zero: 0 means "not given" in the ABI (every
    /// task), `buildLinkInfo` refuses it.
    tid: u32,
    /// Every thread of one process. Non-zero, as `tid`.
    pid: u32,
    /// Like `pid`, by a pidfd. Must be above 0 (fd 0 reads as "not given";
    /// `dup` it first), `buildLinkInfo` refuses 0.
    pid_fd: i32,
};

/// The parameter of an iterator, by target.
pub const Target = union(enum) {
    /// An iterator that takes none.
    none,
    /// `iter/bpf_map_elem` and `iter/sockmap`: the map to walk. fd 0 is
    /// refused (the ABI cannot tell it from "not given"; `dup` the fd).
    map: i32,
    /// `iter/cgroup`.
    cgroup: struct { order: CgroupOrder, start: CgroupStart = .root },
    /// The task iterators.
    task: TaskSelect,
};

/// `union bpf_iter_link_info`: 16 bytes, one member per target family.
pub const LinkInfo = extern union {
    map: extern struct { map_fd: u32 },
    cgroup: extern struct { order: u32, cgroup_fd: u32, cgroup_id: u64 },
    task: extern struct { tid: u32, pid: u32, pid_fd: u32 },
    raw: [16]u8,
};

pub const BuildError = error{
    /// An fd below zero, or a 0 the ABI would read as "not given" and so
    /// widen the walk (fd 0, id 0, tid 0, pid 0).
    InvalidTarget,
};

/// The `union bpf_iter_link_info` of `target`, or null for an iterator that
/// takes none (the attr then carries a null pointer and length 0).
pub fn buildLinkInfo(target: Target) BuildError!?LinkInfo {
    var info: LinkInfo = .{ .raw = @splat(0) };
    switch (target) {
        .none => return null,
        .map => |fd| {
            if (fd <= 0) return error.InvalidTarget;
            info.map.map_fd = @intCast(fd);
        },
        .cgroup => |c| {
            info.cgroup.order = @backingInt(c.order);
            switch (c.start) {
                .root => {},
                .fd => |fd| {
                    if (fd <= 0) return error.InvalidTarget;
                    info.cgroup.cgroup_fd = @intCast(fd);
                },
                .id => |id| {
                    if (id == 0) return error.InvalidTarget;
                    info.cgroup.cgroup_id = id;
                },
            }
        },
        .task => |t| switch (t) {
            .all => {},
            .tid => |v| {
                if (v == 0) return error.InvalidTarget;
                info.task.tid = v;
            },
            .pid => |v| {
                if (v == 0) return error.InvalidTarget;
                info.task.pid = v;
            },
            .pid_fd => |fd| {
                if (fd <= 0) return error.InvalidTarget;
                info.task.pid_fd = @intCast(fd);
            },
        },
    }
    return info;
}

/// Size of the `iter_info` the attr carries when there is one.
pub const link_info_len: u32 = @sizeOf(LinkInfo);

/// The `bpf_attr.link_create` an iterator attach sends, given where the
/// `LinkInfo` lives (`info_addr`, 0 for none). Pure, for the golden test.
pub fn buildAttachAttr(prog_fd: linux.fd_t, info_addr: u64) bpflink.CreateAttr {
    return bpflink.buildCreateAttr(prog_fd, 0, .trace_iter, .{
        .extra = .{ .iter = .{
            .info = info_addr,
            .info_len = if (info_addr == 0) 0 else link_info_len,
        } },
    });
}

pub const AttachError = bpflink.LinkError || BuildError;

/// Attach the iterator program `prog_fd` (loaded with attach type
/// `BPF_TRACE_ITER`) with `target`'s parameter. The returned link is the
/// handle for `create` and for pinning; closing it detaches.
pub fn attachIter(prog_fd: linux.fd_t, target: Target) AttachError!bpflink.LinkHandle {
    if (comptime builtin.os.tag != .linux)
        @compileError("ebpf.iter is Linux-only (bpf() raw syscall)");
    var info = try buildLinkInfo(target);
    const addr: u64 = if (info) |*i| @intFromPtr(i) else 0;
    return bpflink.linkCreate(prog_fd, 0, .trace_iter, .{
        .extra = buildAttachAttr(prog_fd, addr).extra,
    });
}

/// `struct { __u32 link_fd; __u32 flags; } iter_create`.
pub const IterCreateAttr = extern struct {
    link_fd: u32,
    flags: u32 = 0,
};

pub fn buildIterCreateAttr(link_fd: linux.fd_t) IterCreateAttr {
    return .{ .link_fd = @bitCast(link_fd) };
}

pub const ReadError = error{
    /// The iterator fd was opened non-blocking and has nothing yet.
    WouldBlock,
    Unexpected,
};

/// A readable iterator: every `read` runs the program over the next objects
/// and returns what it wrote with `bpf_seq_*`; 0 is the end. The fd is
/// independent of the link it was made from, but the iteration it stands for
/// is the link's: a second `create` starts a second, separate walk.
pub const Iter = struct {
    fd: linux.fd_t,

    /// Read up to `buf.len` bytes (`read(2)`; an interrupted call is retried).
    /// 0 means the walk is over.
    pub fn read(self: Iter, buf: []u8) ReadError!usize {
        while (true) {
            const rc = linux.read(self.fd, buf.ptr, buf.len);
            switch (linux.errno(rc)) {
                .SUCCESS => return rc,
                .INTR => continue,
                .AGAIN => return error.WouldBlock,
                else => return error.Unexpected,
            }
        }
    }

    /// Read to the end into one allocation; `error.StreamTooLong` past
    /// `max_bytes` (an iterator over a big table can write megabytes).
    pub fn readAll(self: Iter, gpa: std.mem.Allocator, max_bytes: usize) (ReadError || error{ OutOfMemory, StreamTooLong })![]u8 {
        var list: std.ArrayList(u8) = .empty;
        errdefer list.deinit(gpa);
        var chunk: [4096]u8 = undefined;
        while (true) {
            const n = try self.read(&chunk);
            if (n == 0) break;
            if (n > max_bytes - list.items.len) return error.StreamTooLong;
            try list.appendSlice(gpa, chunk[0..n]);
        }
        return list.toOwnedSlice(gpa);
    }

    pub fn close(self: *Iter) void {
        if (self.fd >= 0) _ = linux.close(self.fd);
        self.fd = -1;
    }
};

/// `bpf(BPF_ITER_CREATE)` on the link of `attachIter`.
pub fn create(link: bpflink.LinkHandle) bpflink.LinkError!Iter {
    if (comptime builtin.os.tag != .linux)
        @compileError("ebpf.iter is Linux-only (bpf() raw syscall)");
    var attr: BPF.Attr = std.mem.zeroes(BPF.Attr);
    const req = buildIterCreateAttr(link.fd);
    attr.iter_create = .{ .link_fd = @bitCast(req.link_fd), .flags = req.flags };
    const rc = linux.bpf(.iter_create, &attr, @sizeOf(IterCreateAttr));
    switch (linux.errno(rc)) {
        .SUCCESS => return .{ .fd = @intCast(rc) },
        else => |e| return bpflink.errnoToLinkError(e),
    }
}

// ── tests ────────────────────────────────────────────────────────────────────

const testing = std.testing;

test "LinkInfo and the attrs match <linux/bpf.h> (tools/uapi_layout.c)" {
    // `gcc tools/uapi_layout.c` on <linux/bpf.h> of Linux 7.0 prints these.
    try testing.expectEqual(@as(usize, 16), @sizeOf(LinkInfo));
    try testing.expectEqual(@as(usize, 0), @offsetOf(@FieldType(LinkInfo, "map"), "map_fd"));
    try testing.expectEqual(@as(usize, 0), @offsetOf(@FieldType(LinkInfo, "cgroup"), "order"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(@FieldType(LinkInfo, "cgroup"), "cgroup_fd"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(@FieldType(LinkInfo, "cgroup"), "cgroup_id"));
    try testing.expectEqual(@as(usize, 0), @offsetOf(@FieldType(LinkInfo, "task"), "tid"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(@FieldType(LinkInfo, "task"), "pid"));
    try testing.expectEqual(@as(usize, 8), @offsetOf(@FieldType(LinkInfo, "task"), "pid_fd"));
    // bpf_attr.link_create: target_fd 4, flags 12, iter_info 16, iter_info_len 24.
    try testing.expectEqual(@as(usize, 4), @offsetOf(bpflink.CreateAttr, "target"));
    try testing.expectEqual(@as(usize, 12), @offsetOf(bpflink.CreateAttr, "flags"));
    try testing.expectEqual(@as(usize, 16), @offsetOf(bpflink.CreateAttr, "extra") + @offsetOf(@FieldType(bpflink.CreateExtra, "iter"), "info"));
    try testing.expectEqual(@as(usize, 24), @offsetOf(bpflink.CreateAttr, "extra") + @offsetOf(@FieldType(bpflink.CreateExtra, "iter"), "info_len"));
    // bpf_attr.iter_create: link_fd 0, flags 4.
    try testing.expectEqual(@as(usize, 0), @offsetOf(IterCreateAttr, "link_fd"));
    try testing.expectEqual(@as(usize, 4), @offsetOf(IterCreateAttr, "flags"));
    try testing.expectEqual(@as(usize, 8), @sizeOf(IterCreateAttr));
    try testing.expectEqual(@sizeOf(BPF.IterCreateAttr), @sizeOf(IterCreateAttr));
    // Enum values: BPF_TRACE_ITER 28, BPF_ITER_CREATE 33, the six cgroup orders 0..5.
    try testing.expectEqual(@as(u32, 28), @backingInt(BPF.AttachType.trace_iter));
    try testing.expectEqual(@as(u32, 33), @backingInt(BPF.Cmd.iter_create));
    inline for (.{ .{ CgroupOrder.unspec, 0 }, .{ CgroupOrder.self_only, 1 }, .{ CgroupOrder.descendants_pre, 2 }, .{ CgroupOrder.descendants_post, 3 }, .{ CgroupOrder.ancestors_up, 4 }, .{ CgroupOrder.children, 5 } }) |c|
        try testing.expectEqual(@as(u32, c[1]), @backingInt(c[0]));
}

fn bytesOf(v: anytype) []const u8 {
    return std.mem.asBytes(v);
}

test "golden: the BPF_LINK_CREATE attr of an iterator attach" {
    // What libbpf's `bpf_link_create(prog_fd, 0, BPF_TRACE_ITER, opts)` sent, read with
    // `strace -f -e trace=bpf -x` (libbpf 1.6.3, Linux 7.0): prog_fd, target_fd=0,
    // attach_type=BPF_TRACE_ITER, flags=0, iter_info=<pointer>, iter_info_len=<len>.
    // The same values here, little-endian, with a made-up pointer.
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const a = buildAttachAttr(0x11, 0x1000);
    const want = [_]u8{
        0x11, 0, 0, 0, // prog_fd
        0, 0, 0, 0, // target_fd
        28, 0, 0, 0, // attach_type = BPF_TRACE_ITER
        0, 0, 0, 0, // flags
        0x00, 0x10, 0, 0, 0, 0, 0, 0, // iter_info
        16, 0, 0, 0, // iter_info_len
        0, 0, 0, 0, // padding, zero rather than whatever the stack held
    };
    try testing.expectEqualSlices(u8, &want, bytesOf(&a));
    // No parameter: a null pointer and length 0 (libbpf: iter_info=NULL, iter_info_len=0).
    const none = buildAttachAttr(0x11, 0);
    try testing.expectEqual(@as(u64, 0), none.extra.iter.info);
    try testing.expectEqual(@as(u32, 0), none.extra.iter.info_len);
    try testing.expectEqualSlices(u8, want[0..16], bytesOf(&none)[0..16]);
    try testing.expect(std.mem.allEqual(u8, bytesOf(&none)[16..], 0));
}

test "golden: the BPF_ITER_CREATE attr" {
    // libbpf's `bpf_iter_create(link_fd)`: `iter_create={link_fd=3, flags=0}`, 8 bytes.
    if (builtin.cpu.arch.endian() != .little) return error.SkipZigTest;
    const a = buildIterCreateAttr(3);
    try testing.expectEqualSlices(u8, &.{ 3, 0, 0, 0, 0, 0, 0, 0 }, bytesOf(&a));
}

test "buildLinkInfo: one member per target, the rest zero" {
    try testing.expect((try buildLinkInfo(.none)) == null);

    const m = (try buildLinkInfo(.{ .map = 7 })).?;
    try testing.expectEqual(@as(u32, 7), m.map.map_fd);
    try testing.expect(std.mem.allEqual(u8, m.raw[4..], 0));

    const c1 = (try buildLinkInfo(.{ .cgroup = .{ .order = .descendants_pre, .start = .{ .fd = 9 } } })).?;
    try testing.expectEqual(@as(u32, 2), c1.cgroup.order);
    try testing.expectEqual(@as(u32, 9), c1.cgroup.cgroup_fd);
    try testing.expectEqual(@as(u64, 0), c1.cgroup.cgroup_id);

    const c2 = (try buildLinkInfo(.{ .cgroup = .{ .order = .children, .start = .{ .id = 0x1122334455667788 } } })).?;
    try testing.expectEqual(@as(u32, 5), c2.cgroup.order);
    try testing.expectEqual(@as(u32, 0), c2.cgroup.cgroup_fd);
    try testing.expectEqual(@as(u64, 0x1122334455667788), c2.cgroup.cgroup_id);

    const c3 = (try buildLinkInfo(.{ .cgroup = .{ .order = .self_only } })).?;
    try testing.expect(std.mem.allEqual(u8, c3.raw[4..], 0));
    try testing.expectEqual(@as(u32, 1), c3.cgroup.order);

    const t1 = (try buildLinkInfo(.{ .task = .{ .pid = 1234 } })).?;
    try testing.expectEqual(@as(u32, 0), t1.task.tid);
    try testing.expectEqual(@as(u32, 1234), t1.task.pid);
    try testing.expectEqual(@as(u32, 0), t1.task.pid_fd);
    const t2 = (try buildLinkInfo(.{ .task = .{ .tid = 55 } })).?;
    try testing.expectEqual(@as(u32, 55), t2.task.tid);
    try testing.expectEqual(@as(u32, 0), t2.task.pid);
    const t3 = (try buildLinkInfo(.{ .task = .{ .pid_fd = 12 } })).?;
    try testing.expectEqual(@as(u32, 12), t3.task.pid_fd);
    try testing.expectEqual(@as(u32, 0), t3.task.pid);
    const t4 = (try buildLinkInfo(.{ .task = .all })).?;
    try testing.expect(std.mem.allEqual(u8, &t4.raw, 0));

    // An fd below zero would become a huge u32 the kernel reads as another fd.
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .map = -1 }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .cgroup = .{ .order = .self_only, .start = .{ .fd = -3 } } }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .task = .{ .pid_fd = -1 } }));
    // Zero reads as "not given" in the ABI: each of these would widen the walk.
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .map = 0 }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .cgroup = .{ .order = .self_only, .start = .{ .fd = 0 } } }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .cgroup = .{ .order = .self_only, .start = .{ .id = 0 } } }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .task = .{ .tid = 0 } }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .task = .{ .pid = 0 } }));
    try testing.expectError(error.InvalidTarget, buildLinkInfo(.{ .task = .{ .pid_fd = 0 } }));
}

test "Iter.read: bytes, end of stream, and an interrupted-free error path" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var fds: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })));
    var rd: Iter = .{ .fd = fds[0] };
    defer rd.close();
    const msg = "task 1 init\ntask 2 kthreadd\n";
    try testing.expectEqual(msg.len, linux.write(fds[1], msg.ptr, msg.len));
    _ = linux.close(fds[1]);
    const got = try rd.readAll(testing.allocator, 1024);
    defer testing.allocator.free(got);
    try testing.expectEqualStrings(msg, got);
    // The same bytes under a smaller cap are refused, not truncated.
    var fds2: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds2, .{ .CLOEXEC = true })));
    var rd2: Iter = .{ .fd = fds2[0] };
    defer rd2.close();
    try testing.expectEqual(msg.len, linux.write(fds2[1], msg.ptr, msg.len));
    _ = linux.close(fds2[1]);
    try testing.expectError(error.StreamTooLong, rd2.readAll(testing.allocator, msg.len - 1));
    // A closed fd is an error, not a hang or an empty read.
    var dead: Iter = .{ .fd = 987654 };
    var b: [4]u8 = undefined;
    try testing.expectError(error.Unexpected, dead.read(&b));
}

test "LIVE: load, attach, create and read a task iterator" {
    // Needs CAP_BPF + CAP_PERFMON and a kernel with BTF; skips without them. The program is
    // `iter/task` doing nothing (`r0 = 0; exit`), so the read must end at once with 0 bytes:
    // the point is that load, attach, create and read all succeed on a kernel. Passes as root in
    // the VM lane (`scripts/vm/run.sh ebpf debian`); skips on the unprivileged development machine.
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    if (linux.geteuid() != 0) return testkit.skip("LIVE ebpf iter test: needs CAP_BPF (uid {d})", .{linux.geteuid()});
    const gpa = testing.allocator;
    const insns = [_]BPF.Insn{ BPF.Insn.mov(.r0, 0), BPF.Insn.exit() };
    var log: [8192]u8 = undefined;
    var loaded = tracing.loadTracing(gpa, .iter, "task", &insns, .{ .log = &log }) catch |e|
        return testkit.skip("LIVE ebpf iter test: loading iter/task refused ({s}): {s}", .{ @errorName(e), std.mem.sliceTo(&log, 0) });
    defer loaded.close();
    var link = attachIter(loaded.fd, .none) catch |e|
        return testkit.skip("LIVE ebpf iter test: BPF_LINK_CREATE refused ({s})", .{@errorName(e)});
    defer link.detach();
    const info = try link.info();
    try testing.expectEqual(bpflink.LinkType.iter, info.linkType());
    var it = try create(link);
    defer it.close();
    var buf: [256]u8 = undefined;
    try testing.expectEqual(@as(usize, 0), try it.read(&buf));
}

test "Iter.read: an empty non-blocking descriptor is WouldBlock (EAGAIN), not a failure" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var fds: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true, .NONBLOCK = true })));
    var rd: Iter = .{ .fd = fds[0] };
    defer rd.close();
    defer _ = linux.close(fds[1]);
    var b: [4]u8 = undefined;
    try testing.expectError(error.WouldBlock, rd.read(&b));
}

test "Iter.readAll: max_bytes is a limit on the whole stream, and a stream of exactly max_bytes fits" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // 5000 bytes arrive as two reads of the 4096-byte chunk: the second one is what crosses 4500.
    var data: [5000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i);
    const caps = [_]struct { max: usize, ok: bool }{ .{ .max = 5000, .ok = true }, .{ .max = 4999, .ok = false }, .{ .max = 4500, .ok = false } };
    for (caps) |c| {
        var fds: [2]i32 = undefined;
        try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })));
        var rd: Iter = .{ .fd = fds[0] };
        defer rd.close();
        try testing.expectEqual(data.len, linux.write(fds[1], &data, data.len));
        _ = linux.close(fds[1]);
        if (c.ok) {
            const got = try rd.readAll(testing.allocator, c.max);
            defer testing.allocator.free(got);
            try testing.expectEqualSlices(u8, &data, got);
        } else {
            try testing.expectError(error.StreamTooLong, rd.readAll(testing.allocator, c.max));
        }
    }
}

test "Iter.close: the descriptor is released, and a second close cannot touch a reused number" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    var fds: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&fds, .{ .CLOEXEC = true })));
    defer _ = linux.close(fds[1]);
    var it: Iter = .{ .fd = fds[0] };
    const old = fds[0];
    it.close();
    try testing.expect(linux.errno(linux.fcntl(old, linux.F.GETFD, 0)) != .SUCCESS);
    // The kernel hands out the lowest free number: the next descriptor reuses `old`.
    var again: [2]i32 = undefined;
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.pipe2(&again, .{ .CLOEXEC = true })));
    defer _ = linux.close(again[0]);
    defer _ = linux.close(again[1]);
    if (again[0] != old) return error.SkipZigTest; // another thread took the number
    it.close();
    try testing.expectEqual(linux.E.SUCCESS, linux.errno(linux.fcntl(old, linux.F.GETFD, 0)));
}

test "create: a descriptor that is no link is a mapped error, never a descriptor" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // Unprivileged the kernel says EPERM (bpf() disabled for the caller) and the call is
    // `PermissionDenied`; with the capability it says EBADF, `InvalidTarget`.
    const r = create(.{ .fd = -1, .attach_type = .trace_iter });
    if (r) |*it| {
        var x = it.*;
        x.close();
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.PermissionDenied, error.InvalidTarget => {},
        else => return err,
    }
}

test "attachIter: a descriptor that is no program is a mapped error, never a link" {
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    // EPERM unprivileged (`PermissionDenied`), EBADF with the capability (`InvalidTarget`).
    if (attachIter(-1, .none)) |*l| {
        var x = l.*;
        x.detach();
        return error.TestUnexpectedResult;
    } else |err| switch (err) {
        error.PermissionDenied, error.InvalidTarget => {},
        else => return err,
    }
}
