// SPDX-License-Identifier: MIT
//! seccomp user notification — the supervisor side (`SECCOMP_RET_USER_NOTIF`,
//! Linux 5.0+; `seccomp_unotify(2)`).
//!
//! A filter whose action is `Action.user_notif` suspends the calling thread (the
//! *target*) inside the syscall and hands it to whoever holds the notification
//! file descriptor (the *supervisor*), which receives the request, looks at it
//! and answers: a value, an errno, a descriptor injected into the target, or
//! "let it run". The listener comes from `seccomp.installListener`; the
//! supervisor is usually another process, so the descriptor has to travel
//! (`sendFd`/`recvFd`, or `Notifier.takeFrom`, see below).
//!
//! UAPI constants and struct layouts are `linux/seccomp.h`, the behaviour is
//! the man page; libseccomp's source (LGPL) was not read.
//!
//! ## The rules this API enforces or documents
//!
//! 1. **Re-validate after reading the target's memory.** A pointer argument
//!    names memory of a process that may die, be killed or be interrupted at
//!    any moment, and a pid can be reused. `Notifier.readTarget` opens
//!    `/proc/<pid>/mem`, THEN checks `idValid` (the descriptor now pins the
//!    process the notification belongs to), reads, and checks `idValid` again
//!    before it returns the bytes. A check made before the open proves nothing.
//!    It still does not prove the *contents* stable: another thread of the
//!    target can rewrite the memory after the read (rule 2).
//! 2. **`Reply.unsafe_continue` is not a security decision.** It makes the
//!    kernel run the syscall as the target issued it, with arguments the target
//!    can change after the supervisor looked (time of check to time of use).
//!    It is for supervisors that only observe or that fill in what the call
//!    would do anyway; to decide on a path or an address, emulate the call
//!    (`Reply.value` / `Reply.errno` / `addFd`) with the copy you checked.
//! 3. **The supervisor can disappear.** When the last descriptor of the
//!    listener closes (or the supervisor is killed), the pending and every
//!    later notified call of the target returns `-ENOSYS`.
//! 4. **The target can disappear or be interrupted** while it waits: killed
//!    (SIGKILL), or hit by a signal whose handler is not restarted (the call
//!    returns `EINTR`). The id is then invalid: `idValid` is false and
//!    `respond`/`addFd` fail with `error.TargetGone`. A supervisor treats that
//!    as "nothing to do", never as a fault. `ListenerOptions.killable_recv`
//!    rules the interruption out from `recv` on; death stays possible.
//! 5. **Answer once.** A second `respond` for one id fails
//!    (`error.AlreadyAnswered`, or `TargetGone` once the target has left).
//! 6. **The supervisor must not run under the filter it supervises**: a
//!    notified call of the supervisor itself would wait for the supervisor. Fork
//!    it before the filter is installed, or let it use only syscalls the filter
//!    allows.
//! 7. **Handing the listener over.** A filter that notifies on `sendmsg` — a
//!    default action of `user_notif` does — suspends a target that then tries
//!    to pass its own listener descriptor with `sendFd`: nobody can answer yet.
//!    Two ways out: allow `sendmsg` in the filter (a rule before the default),
//!    or let the supervisor take the descriptor itself with `Notifier.takeFrom`
//!    (`pidfd_open` + `pidfd_getfd`, needs ptrace-attach permission over the
//!    target: same uid and Yama `ptrace_scope` 0, or the target a descendant
//!    with 1) and `findListenerFd` to name it.
//!
//! Buffers: the kernel's `struct seccomp_notif`/`_resp` sizes are asked
//! (`SECCOMP_GET_NOTIF_SIZES`) and the ioctl numbers built from them; a kernel
//! whose structs grew is served from a zeroed 512-byte buffer, one whose
//! structs are smaller than the ones read here, or larger than 512 bytes, is
//! refused (`error.SizeMismatch`) before any filter is installed.

const std = @import("std");
const linux = std.os.linux;

/// The kernel's `struct seccomp_notif_sizes` (`SECCOMP_GET_NOTIF_SIZES`).
pub const Sizes = linux.SECCOMP.notif_sizes;

/// Room for the kernel's structs, which may grow (zeroed, as the kernel
/// demands of the receive buffer).
pub const buf_cap = 512;

/// `SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV` (Linux 5.19): once the supervisor
/// has received the notification, only a fatal signal ends the target's wait.
pub const FILTER_FLAG_WAIT_KILLABLE_RECV: u32 = 1 << 5;

/// `SECCOMP_GET_NOTIF_SIZES`: the sizes this kernel uses, or null on a kernel
/// without user notification (before 5.0).
pub fn kernelSizes() ?Sizes {
    var s: Sizes = undefined;
    const rc = linux.syscall3(.seccomp, linux.SECCOMP.GET_NOTIF_SIZES, 0, @intFromPtr(&s));
    if (linux.errno(rc) != .SUCCESS) return null;
    return s;
}

pub const SizeError = error{
    /// No `SECCOMP_GET_NOTIF_SIZES`: the kernel is older than 5.0.
    Unsupported,
    /// The kernel's notification or response struct is smaller than what this
    /// module reads, or any of them does not fit `buf_cap`.
    SizeMismatch,
};

/// `kernelSizes`, accepted only when the structs can be served (see the
/// module comment). Larger-than-ours is fine.
pub fn checkedSizes() SizeError!Sizes {
    return validateSizes(kernelSizes() orelse return error.Unsupported);
}

/// The size policy of `checkedSizes` on given sizes (pure, so it is testable
/// for kernels this host is not): at least what is read here, at most
/// `buf_cap`.
pub fn validateSizes(s: Sizes) SizeError!Sizes {
    if (s.notif < @sizeOf(linux.SECCOMP.notif) or s.notif_resp < @sizeOf(linux.SECCOMP.notif_resp) or
        s.data < @sizeOf(linux.SECCOMP.data)) return error.SizeMismatch;
    if (s.notif > buf_cap or s.notif_resp > buf_cap) return error.SizeMismatch;
    return s;
}

/// The ioctl number `_IOWR('!', nr, <size bytes>)`: the kernel names RECV
/// (`nr` 0) and SEND (1) after the size of ITS structs, so the number follows
/// what `kernelSizes` reported, not what this module was compiled against.
pub fn ioctlNumber(nr: u8, size: u16) u32 {
    const proto: linux.IOCTL.Request = @bitCast(linux.IOCTL.IOWR('!', 0, u8));
    return @bitCast(linux.IOCTL.Request{ .nr = nr, .io_type = '!', .size = @intCast(size), .dir = proto.dir });
}

/// One notification: the target's syscall as the kernel saw it.
pub const Request = struct {
    /// Unique per notification; every other call names it.
    id: u64,
    /// The target's thread id in the supervisor's pid namespace (0 when the
    /// target is outside it).
    pid: u32,
    flags: u32,
    /// The syscall number (`seccomp_data.nr`).
    nr: i32,
    /// `AUDIT_ARCH_*` of the call's ABI.
    arch: u32,
    instruction_pointer: u64,
    args: [6]u64,
};

/// What the target's syscall is made to do.
pub const Reply = union(enum) {
    /// The syscall returns this value (success).
    value: i64,
    /// The syscall fails with this errno, `1..4095`.
    errno: u16,
    /// Run the syscall as issued. NOT a security decision, see rule 2 of the
    /// module comment: the target can change its arguments after the supervisor
    /// looked.
    unsafe_continue,
};

pub const RecvError = error{
    /// The notification vanished before it could be received (the target died
    /// or was interrupted, or a second supervisor thread took it).
    TargetGone,
    /// A signal interrupted the wait: call again.
    Interrupted,
    Failed,
};

pub const RespondError = error{
    /// The id is not (or no longer) a waiting notification: the target died, was
    /// interrupted, or has already left.
    TargetGone,
    /// This id has been answered already.
    AlreadyAnswered,
    /// `Reply.errno` outside `1..4095`, or a reply the kernel refuses.
    InvalidReply,
    Failed,
};

pub const AddFdError = error{
    TargetGone,
    /// A signal interrupted `addFd` with `send`: the descriptor may have been
    /// added already; the id says whether the target still waits.
    Interrupted,
    /// `srcfd` (or the listener) is not an open descriptor.
    BadDescriptor,
    InvalidArgument,
    /// The target has no descriptor left (`EMFILE`).
    TooManyFiles,
    /// Linux before 5.9.
    Unsupported,
    Failed,
};

pub const AddFdOptions = struct {
    /// Install at exactly this descriptor number in the target (`SETFD`,
    /// replacing what is there). `null`: the lowest free one.
    newfd: ?u32 = null,
    /// Close-on-exec in the target (the default; a descriptor the target
    /// should keep over `exec` needs `false`).
    cloexec: bool = true,
    /// `SEND` (Linux 5.14): add the descriptor AND answer with its number as
    /// the syscall's return value, in one step the target cannot interleave
    /// with.
    send: bool = false,
};

pub const WaitError = error{ Interrupted, Failed };
pub const Readiness = enum {
    /// A notification is waiting: `recv` will not block.
    notification,
    timeout,
    /// No process holds a filter of this listener any more.
    hangup,
};

pub const ReadError = error{
    /// The target left before or during the read (checked before the first byte
    /// is trusted and again after the last).
    TargetGone,
    /// The address is not readable memory of the target.
    BadAddress,
    /// `/proc/<pid>/mem` could not be opened (no permission, no /proc, a pid
    /// outside this namespace).
    OpenFailed,
};

/// The listener descriptor of one filter. `fd` is the kernel's notification
/// file descriptor; several supervisor threads may `recv` on it at once (each
/// notification goes to one of them).
pub const Notifier = struct {
    fd: i32,
    sizes: Sizes,

    /// Wrap a listener descriptor (from `installListener`, `recvFd` or
    /// `takeFrom`). Asks the kernel for its struct sizes.
    pub fn fromFd(fd: i32) SizeError!Notifier {
        return .{ .fd = fd, .sizes = try checkedSizes() };
    }

    pub fn close(self: *Notifier) void {
        _ = linux.close(self.fd);
        self.fd = -1;
    }

    /// Wait for a notification, at most `timeout_ms` (negative: forever).
    pub fn wait(self: *const Notifier, timeout_ms: i32) WaitError!Readiness {
        var p = [1]linux.pollfd{.{ .fd = self.fd, .events = linux.POLL.IN, .revents = 0 }};
        const rc = linux.poll(&p, 1, timeout_ms);
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .INTR => return error.Interrupted,
            else => return error.Failed,
        }
        if (rc == 0) return .timeout;
        if (p[0].revents & linux.POLL.IN != 0) return .notification;
        return .hangup;
    }

    /// Receive the next notification (`SECCOMP_IOCTL_NOTIF_RECV`), blocking
    /// until there is one. `error.Interrupted` (EINTR) is not a failure: the
    /// caller calls again.
    pub fn recv(self: *const Notifier) RecvError!Request {
        var raw: [buf_cap]u8 align(8) = @splat(0);
        const rc = linux.ioctl(self.fd, ioctlNumber(0, self.sizes.notif), @intFromPtr(&raw));
        switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOENT => return error.TargetGone,
            .INTR => return error.Interrupted,
            else => return error.Failed,
        }
        const n = std.mem.bytesToValue(linux.SECCOMP.notif, raw[0..@sizeOf(linux.SECCOMP.notif)]);
        return .{
            .id = n.id,
            .pid = n.pid,
            .flags = n.flags,
            .nr = n.data.nr,
            .arch = n.data.arch,
            .instruction_pointer = n.data.instruction_pointer,
            .args = .{ n.data.arg0, n.data.arg1, n.data.arg2, n.data.arg3, n.data.arg4, n.data.arg5 },
        };
    }

    /// Answer notification `id` (`SECCOMP_IOCTL_NOTIF_SEND`).
    pub fn respond(self: *const Notifier, id: u64, reply: Reply) RespondError!void {
        var resp: linux.SECCOMP.notif_resp = .{ .id = id, .val = 0, .@"error" = 0, .flags = 0 };
        switch (reply) {
            .value => |v| resp.val = v,
            .errno => |e| {
                if (e == 0 or e > 4095) return error.InvalidReply;
                resp.@"error" = -@as(i32, e);
            },
            .unsafe_continue => resp.flags = linux.SECCOMP.USER_NOTIF_FLAG_CONTINUE,
        }
        var raw: [buf_cap]u8 align(8) = @splat(0);
        @memcpy(raw[0..@sizeOf(linux.SECCOMP.notif_resp)], std.mem.asBytes(&resp));
        const rc = linux.ioctl(self.fd, ioctlNumber(1, self.sizes.notif_resp), @intFromPtr(&raw));
        return switch (linux.errno(rc)) {
            .SUCCESS => {},
            .NOENT => error.TargetGone,
            .INPROGRESS => error.AlreadyAnswered,
            .INVAL => error.InvalidReply,
            else => error.Failed,
        };
    }

    /// Is `id` still a waiting notification (`SECCOMP_IOCTL_NOTIF_ID_VALID`)?
    /// Any failure reads as "no": the safe direction.
    pub fn idValid(self: *const Notifier, id: u64) bool {
        var v = id;
        return linux.errno(linux.ioctl(self.fd, linux.SECCOMP.IOCTL_NOTIF.ID_VALID, @intFromPtr(&v))) == .SUCCESS;
    }

    /// Install a descriptor of the supervisor into the target
    /// (`SECCOMP_IOCTL_NOTIF_ADDFD`): the kernel duplicates `srcfd` into the
    /// target's table. Returns the descriptor number in the TARGET. With
    /// `options.send` the same step answers the syscall with that number.
    pub fn addFd(self: *const Notifier, id: u64, srcfd: i32, options: AddFdOptions) AddFdError!i32 {
        if (srcfd < 0) return error.BadDescriptor;
        var req: linux.SECCOMP.notif_addfd = .{
            .id = id,
            .flags = (if (options.newfd != null) @as(u32, linux.SECCOMP.ADDFD_FLAG.SETFD) else 0) |
                (if (options.send) @as(u32, linux.SECCOMP.ADDFD_FLAG.SEND) else 0),
            .srcfd = @intCast(srcfd),
            .newfd = options.newfd orelse 0,
            .newfd_flags = if (options.cloexec) @as(u32, @bitCast(linux.O{ .CLOEXEC = true })) else 0,
        };
        const rc = linux.ioctl(self.fd, linux.SECCOMP.IOCTL_NOTIF.ADDFD, @intFromPtr(&req));
        return switch (linux.errno(rc)) {
            .SUCCESS => @intCast(rc),
            .NOENT => error.TargetGone,
            .INTR => error.Interrupted,
            .BADF => error.BadDescriptor,
            .INVAL => error.InvalidArgument,
            .MFILE => error.TooManyFiles,
            .NOTTY => error.Unsupported,
            else => error.Failed,
        };
    }

    /// Read up to `buf.len` bytes of the target's memory at `addr` for the
    /// notification `req`: the order of rule 1. Returns how many bytes were
    /// read (a partial read is reported, never padded; the rest of `buf` is
    /// untouched). Nothing past `buf` is ever read. When the target is gone
    /// before or after the read the bytes are wiped and `error.TargetGone`
    /// returned, so a caller that ignored the error cannot use them.
    pub fn readTarget(self: *const Notifier, req: *const Request, addr: u64, buf: []u8) ReadError!usize {
        return self.readTargetWith(req, addr, buf, .{});
    }

    /// Test seam of `readTarget`: `hooks` run between its steps, so a test can
    /// make the target vanish at the exact moment each check has to catch.
    pub const ReadHooks = struct {
        ctx: ?*anyopaque = null,
        /// After `/proc/<pid>/mem` is open, before the first `idValid`.
        after_open: ?*const fn (?*anyopaque) void = null,
        /// After the last byte is read, before the second `idValid`.
        after_read: ?*const fn (?*anyopaque) void = null,
    };

    pub fn readTargetWith(self: *const Notifier, req: *const Request, addr: u64, buf: []u8, hooks: ReadHooks) ReadError!usize {
        if (addr > std.math.maxInt(i64)) return error.BadAddress;
        var path: [40]u8 = undefined;
        const p = std.fmt.bufPrintSentinel(&path, "/proc/{d}/mem", .{req.pid}, 0) catch return error.OpenFailed;
        const ofd = linux.open(p, .{ .ACCMODE = .RDONLY, .CLOEXEC = true }, 0);
        if (linux.errno(ofd) != .SUCCESS) return error.OpenFailed;
        const fd: i32 = @intCast(ofd);
        defer _ = linux.close(fd);
        if (hooks.after_open) |h| h(hooks.ctx);
        // The descriptor pins the process; only now does the id say that it is
        // the one the notification belongs to.
        if (!self.idValid(req.id)) return error.TargetGone;
        var got: usize = 0;
        while (got < buf.len) {
            const dst = buf[got..]; // never asks for more than the room left
            const rc = linux.pread(fd, dst.ptr, dst.len, @intCast(addr + got));
            switch (linux.errno(rc)) {
                .SUCCESS => {},
                .INTR => continue,
                else => {
                    // A target that died mid-read and an unmapped address both
                    // fail here; the id tells them apart.
                    if (!self.idValid(req.id)) {
                        @memset(buf[0..got], 0);
                        return error.TargetGone;
                    }
                    if (got == 0) return error.BadAddress;
                    break; // partial: the bytes before the hole are good
                },
            }
            if (rc == 0) break;
            got += rc;
        }
        if (hooks.after_read) |h| h(hooks.ctx);
        if (!self.idValid(req.id)) {
            @memset(buf[0..got], 0);
            return error.TargetGone;
        }
        return got;
    }

    /// Take the listener descriptor `target_fd` out of process `pid`
    /// (`pidfd_open` + `pidfd_getfd`, Linux 5.6): the supervisor needs no
    /// cooperation from a target that is already suspended in a notified call
    /// (rule 7). Needs ptrace-attach permission over `pid`.
    pub fn takeFrom(pid: i32, target_fd: i32) (SizeError || error{TakeFailed})!Notifier {
        const pr = linux.pidfd_open(pid, 0);
        if (linux.errno(pr) != .SUCCESS) return error.TakeFailed;
        const pidfd: i32 = @intCast(pr);
        defer _ = linux.close(pidfd);
        const gr = linux.pidfd_getfd(pidfd, target_fd, 0);
        if (linux.errno(gr) != .SUCCESS) return error.TakeFailed;
        const fd: i32 = @intCast(gr);
        return fromFd(fd) catch |e| {
            _ = linux.close(fd);
            return e;
        };
    }

    /// The number of a seccomp listener descriptor in process `pid`, found by
    /// reading `/proc/<pid>/fd/N` links (`anon_inode:seccomp notify`) for N below
    /// `limit`; the lowest one. Null when there is none.
    pub fn findListenerFd(pid: i32, limit: u32) ?i32 {
        var n: u32 = 0;
        while (n < limit) : (n += 1) {
            var path: [48]u8 = undefined;
            const p = std.fmt.bufPrintSentinel(&path, "/proc/{d}/fd/{d}", .{ pid, n }, 0) catch return null;
            var link: [40]u8 = undefined;
            const rc = linux.readlink(p, &link, link.len);
            if (linux.errno(rc) != .SUCCESS) continue;
            if (std.mem.eql(u8, link[0..rc], "anon_inode:seccomp notify")) return @intCast(n);
        }
        return null;
    }
};

// ── passing a descriptor over a UNIX socket (SCM_RIGHTS) ─────────────────────

const cmsg_len = 16 + 4; // CMSG_LEN(sizeof(int)) on 64-bit Linux
const cmsg_space = 24; // CMSG_SPACE(sizeof(int))

pub const PassError = error{ SendFailed, RecvFailed, NoDescriptor };

/// Send descriptor `fd` over the connected UNIX socket `sock` (one byte of
/// payload and an `SCM_RIGHTS` control message). The receiver gets its own
/// copy; the sender keeps `fd` and should close it when it is not needed (the
/// listener lives until the last copy is closed, rule 3).
pub fn sendFd(sock: i32, fd: i32) PassError!void {
    var byte: [1]u8 = .{0};
    var iov = [1]std.posix.iovec_const{.{ .base = &byte, .len = 1 }};
    var ctl: [cmsg_space]u8 align(8) = @splat(0);
    std.mem.writeInt(usize, ctl[0..8], cmsg_len, .little);
    std.mem.writeInt(i32, ctl[8..12], linux.SOL.SOCKET, .little);
    std.mem.writeInt(i32, ctl[12..16], linux.SCM.RIGHTS, .little);
    std.mem.writeInt(i32, ctl[16..20], fd, .little);
    const msg: linux.msghdr_const = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &ctl,
        .controllen = cmsg_space,
        .flags = 0,
    };
    while (true) {
        const rc = linux.sendmsg(sock, &msg, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => return,
            .INTR => continue,
            else => return error.SendFailed,
        }
    }
}

/// Receive a descriptor sent by `sendFd` (close-on-exec). The new descriptor
/// number is the caller's to close. A message that carries anything but exactly
/// one descriptor is `error.NoDescriptor`, and what it carried is closed: the
/// sender may be the confined process and must not be able to fill the
/// supervisor's descriptor table.
pub fn recvFd(sock: i32) PassError!i32 {
    var byte: [1]u8 = undefined;
    var iov = [1]std.posix.iovec{.{ .base = &byte, .len = 1 }};
    var ctl: [cmsg_space]u8 align(8) = @splat(0);
    var msg: linux.msghdr = .{
        .name = null,
        .namelen = 0,
        .iov = &iov,
        .iovlen = 1,
        .control = &ctl,
        .controllen = cmsg_space,
        .flags = 0,
    };
    const MSG_CMSG_CLOEXEC: u32 = 0x4000_0000;
    while (true) {
        const rc = linux.recvmsg(sock, &msg, MSG_CMSG_CLOEXEC);
        switch (linux.errno(rc)) {
            .SUCCESS => if (rc == 0) return error.RecvFailed,
            .INTR => continue,
            else => return error.RecvFailed,
        }
        break;
    }
    if (msg.controllen < cmsg_len) return error.NoDescriptor;
    const len = std.mem.readInt(usize, ctl[0..8], .little);
    const level = std.mem.readInt(i32, ctl[8..12], .little);
    const typ = std.mem.readInt(i32, ctl[12..16], .little);
    if (level != linux.SOL.SOCKET or typ != linux.SCM.RIGHTS) return error.NoDescriptor;
    if (len != cmsg_len) {
        // The buffer has room for a second descriptor; the kernel dropped the rest.
        var at: usize = 16;
        while (at + 4 <= @min(len, cmsg_space)) : (at += 4)
            _ = linux.close(std.mem.readInt(i32, ctl[at..][0..4], .little));
        return error.NoDescriptor;
    }
    return std.mem.readInt(i32, ctl[16..20], .little);
}
