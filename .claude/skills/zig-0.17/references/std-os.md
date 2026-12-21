# std.os - OS-Specific APIs Reference (0.17.1; the 0.16 changes below still hold)

Thin wrappers around OS-specific APIs. `std.os` itself shrank a lot in 0.16 — it is now just a namespace of six platform submodules, nothing else at its own top level. Converts errno-style error codes to Zig errors, provides slice-accepting APIs alongside null-terminated ones, and offers cross-platform abstractions for POSIX systems (via `std.posix`).

## Table of Contents
- [Module Structure](#module-structure)
- [Platform Submodules](#platform-submodules)
- [Linux-Specific APIs](#linux-specific-apis)
- [Windows-Specific APIs](#windows-specific-apis)
- [WASI-Specific APIs](#wasi-specific-apis)
- [io_uring (Linux)](#io_uring-linux)
- [Common Functions](#common-functions)
- [Common Patterns](#common-patterns)

## Module Structure

```zig
std.os.linux      // Linux syscalls and constants
std.os.windows    // Windows NT APIs
std.os.wasi       // WebAssembly System Interface
std.os.plan9      // Plan 9 system calls
std.os.uefi       // UEFI firmware interface
std.os.emscripten // Emscripten runtime
```

**0.16 change:** that's the whole namespace now — there is no `std.os.freebsd` (FreeBSD, like macOS, goes through `std.c` instead of its own `std.os` submodule) and no bare `std.os.environ`/`std.os.argv`. Environment and argv access moved to `std.process`:

```zig
std.process.Environ  // environment access (was std.os.environ)
std.process.Args     // command-line argument access (was std.os.argv)
```

**Note**: For most use cases, prefer `std.posix` (cross-platform POSIX-like APIs) or `std.fs`/`std.process` (high-level abstractions). Use `std.os` when you need direct OS-specific functionality.

## Platform Submodules

### When to Use Each Level

```zig
// High-level (recommended for most code)
const file = try std.Io.Dir.cwd().openFile(io, "data.txt", .{});

// POSIX-level (cross-platform low-level) — 0.16: std.posix.open is gone, use openat with AT.FDCWD
const fd = try std.posix.openat(std.posix.AT.FDCWD, "data.txt", .{}, 0);

// OS-specific (platform-specific features)
const result = std.os.linux.syscall3(.read, @as(usize, @intCast(fd)), @intFromPtr(buf.ptr), buf.len);
```

## Linux-Specific APIs

### Direct Syscalls

```zig
const linux = std.os.linux;

// Raw syscall interface
const result = linux.syscall3(.write, fd, @intFromPtr(buf.ptr), buf.len);
if (linux.errno(result) != .SUCCESS) {  // was linux.E.init in 0.15.x, renamed errno in 0.16
    // handle error
}

// Common syscalls with typed wrappers
_ = linux.dup(old_fd);
_ = linux.dup2(old_fd, new_fd);
_ = linux.fork();
_ = linux.execve(path, argv, envp);
_ = linux.chdir(path);
_ = linux.chroot(path);
```

### Memory Mapping

```zig
const linux = std.os.linux;

// mmap with typed flags
const addr = linux.mmap(
    null,
    length,
    .{ .READ = true, .WRITE = true }, // linux.PROT is a packed struct of flags
    .{ .TYPE = .PRIVATE, .ANONYMOUS = true },
    -1,
    0,
);
if (linux.errno(addr) != .SUCCESS) {
    // handle error (raw syscalls return -errno in a usize)
}

// Remap
_ = linux.mremap(old_addr, old_size, new_size, .{ .MAYMOVE = true }, null);

// Unmap
_ = linux.munmap(addr, length);
```

### File Operations

```zig
const linux = std.os.linux;

// Open flags (architecture-specific packed struct)
const flags: linux.O = .{
    .ACCMODE = .RDWR,
    .CREAT = true,
    .TRUNC = true,
    .CLOEXEC = true,
};

// fallocate - preallocate file space
_ = linux.fallocate(fd, 0, 0, size);

// utimensat - set file timestamps
_ = linux.utimensat(dirfd, path, &times, 0);
```

### Futex (Fast Userspace Mutex)

```zig
const linux = std.os.linux;

// Wait on futex
_ = linux.futex(
    &futex_word,
    .{ .op = .WAIT, .PRIVATE = true },
    expected_value,
    .{ .timeout = &timeout },
    null,
    0,
);

// Wake waiters
_ = linux.futex(
    &futex_word,
    .{ .op = .WAKE, .PRIVATE = true },
    num_to_wake,
    .{ .val2 = 0 },
    null,
    0,
);
```

### Signals

```zig
const linux = std.os.linux;

// Signal handling
var act: linux.Sigaction = .{
    .handler = .{ .handler = signal_handler },
    .mask = linux.sigemptyset(),
    .flags = 0,
};
_ = linux.sigaction(linux.SIG.INT, &act, null);

// Kill process
_ = linux.kill(pid, linux.SIG.TERM);
```

### Epoll

```zig
const linux = std.os.linux;

// The raw wrappers take u32 flags/ops and return the raw syscall result (usize):
// check it with linux.errno(), never std.posix.errno(): that one reports SUCCESS once libc is linked.
const epfd_rc = linux.epoll_create1(linux.EPOLL.CLOEXEC);
if (linux.errno(epfd_rc) != .SUCCESS) return error.EpollCreateFailed;
const epfd: i32 = @intCast(epfd_rc);
defer _ = linux.close(epfd);

// Add file descriptor
var event: linux.epoll_event = .{
    .events = linux.EPOLL.IN | linux.EPOLL.ET,
    .data = .{ .fd = client_fd },
};
if (linux.errno(linux.epoll_ctl(epfd, linux.EPOLL.CTL_ADD, client_fd, &event)) != .SUCCESS)
    return error.EpollCtlFailed;

// Wait for events: epoll_wait(epfd, events_ptr, maxevents, timeout_ms)
var events: [64]linux.epoll_event = undefined;
const rc = linux.epoll_wait(epfd, &events, events.len, -1);
if (linux.errno(rc) != .SUCCESS) return error.EpollWaitFailed; // EINTR etc. land here
for (events[0..rc]) |ev| {
    _ = ev; // handle event
}
```

### getauxval

```zig
const linux = std.os.linux;

// Get auxiliary vector values (set by kernel at process start)
const page_size = linux.getauxval(std.elf.AT.PAGESZ);
const entry_point = linux.getauxval(std.elf.AT.ENTRY);
const platform = linux.getauxval(std.elf.AT.PLATFORM);
```

## Windows-Specific APIs

### File Operations

```zig
const windows = std.os.windows;

// 0.17: std.os.windows no longer has OpenFile. Open files through the
// cross-platform Io API (it uses the NT calls from windows.ntdll internally):
const file = try std.Io.Dir.cwd().openFile(io, path, .{});
defer file.close(io);

// Raw handles you obtained elsewhere are closed with:
//   windows.CloseHandle(handle);
```

### Process Information

```zig
const windows = std.os.windows;

// Current process/thread
const process = windows.GetCurrentProcess();
const pid = windows.GetCurrentProcessId();
const thread = windows.GetCurrentThread();
const tid = windows.GetCurrentThreadId();

// Last error
const err = windows.GetLastError();
```

### Pipes

```zig
const windows = std.os.windows;

// 0.17: std.os.windows has no CreatePipe wrapper. Child-process pipes are
// created for you by std.process.spawn (stdio = .pipe). For a raw pipe,
// declare the kernel32 extern yourself (Windows only):
extern "kernel32" fn CreatePipe(
    hReadPipe: *windows.HANDLE,
    hWritePipe: *windows.HANDLE,
    lpPipeAttributes: ?*windows.SECURITY_ATTRIBUTES,
    nSize: windows.DWORD,
) callconv(.winapi) windows.BOOL;

var read_handle: windows.HANDLE = undefined;
var write_handle: windows.HANDLE = undefined;
var sa: windows.SECURITY_ATTRIBUTES = .{
    .nLength = @sizeOf(windows.SECURITY_ATTRIBUTES),
    .lpSecurityDescriptor = null,
    .bInheritHandle = .TRUE,
};

if (CreatePipe(&read_handle, &write_handle, &sa, 0) == .FALSE) {
    return windows.unexpectedError(windows.GetLastError());
}
```

### Submodules

```zig
windows.kernel32   // kernel32.dll functions
windows.ntdll      // ntdll.dll functions (NT native API)
windows.ws2_32     // Winsock 2 networking
windows.crypt32    // Cryptographic functions
windows.nls        // National Language Support
```

## WASI-Specific APIs

### File Descriptors

```zig
const wasi = std.os.wasi;

// Read/write
var nread: usize = undefined;
switch (wasi.fd_read(fd, &iovs, iovs.len, &nread)) {
    .SUCCESS => {},
    .BADF => return error.BadFileDescriptor,
    else => |e| return unexpectedErrno(e),
}

// Seek
var new_offset: wasi.filesize_t = undefined;
_ = wasi.fd_seek(fd, offset, .SET, &new_offset);

// Sync
_ = wasi.fd_sync(fd);
_ = wasi.fd_datasync(fd);
```

### Path Operations

```zig
const wasi = std.os.wasi;

// Create directory
_ = wasi.path_create_directory(dirfd, path.ptr, path.len);

// Open file
var result_fd: wasi.fd_t = undefined;
_ = wasi.path_open(
    dirfd,
    .{ .SYMLINK_FOLLOW = true },
    path.ptr,
    path.len,
    .{ .CREAT = true },
    rights_base,
    rights_inheriting,
    .{},
    &result_fd,
);

// Symlinks
_ = wasi.path_symlink(old_path.ptr, old_path.len, dirfd, new_path.ptr, new_path.len);
_ = wasi.path_readlink(dirfd, path.ptr, path.len, buf.ptr, buf.len, &bufused);
```

### Clock

```zig
const wasi = std.os.wasi;

var timestamp: wasi.timestamp_t = undefined;
switch (wasi.clock_time_get(.MONOTONIC, 1, &timestamp)) {
    .SUCCESS => {},
    else => |e| return error.ClockGetFailed,
}
```

### Environment and Arguments

```zig
const wasi = std.os.wasi;

// Arguments
var argc: usize = undefined;
var argv_buf_size: usize = undefined;
_ = wasi.args_sizes_get(&argc, &argv_buf_size);

// Environment
var environ_count: usize = undefined;
var environ_buf_size: usize = undefined;
_ = wasi.environ_sizes_get(&environ_count, &environ_buf_size);
```

### Random

```zig
const wasi = std.os.wasi;

var buf: [32]u8 = undefined;
switch (wasi.random_get(&buf, buf.len)) {
    .SUCCESS => {},
    else => return error.RandomFailed,
}
```

## io_uring (Linux)

High-performance async I/O for Linux 5.4+.

### Basic Setup

```zig
const IoUring = std.os.linux.IoUring;

// Initialize with 256 entries
var ring = try IoUring.init(256, 0);
defer ring.deinit();

// With custom parameters
var params = std.mem.zeroInit(std.os.linux.io_uring_params, .{
    .flags = std.os.linux.IORING_SETUP_SQPOLL,  // kernel-side submission
    .sq_thread_idle = 2000,  // ms before SQ thread sleeps
});
var ring = try IoUring.init_params(256, &params);
```

### Submitting Operations

```zig
// Get submission queue entry
const sqe = try ring.get_sqe();

// Prepare read operation
sqe.prep_read(fd, buffer, offset);
sqe.user_data = my_context;  // identify this request in completion

// Or write
sqe.prep_write(fd, data, offset);

// Submit to kernel
const submitted = try ring.submit();
```

### Waiting for Completions

```zig
// Submit and wait for at least 1 completion
_ = try ring.submit_and_wait(1);

// Process completions
while (ring.cq_ready() > 0) {
    // copy_cqe returns a copy and advances the CQ ring itself:
    // do NOT also call cq_advance()/cqe_seen() for it.
    const cqe = try ring.copy_cqe();

    const user_data = cqe.user_data;
    const result = cqe.res;  // bytes transferred or -errno

    switch (cqe.err()) {  // decodes a negative res into linux.E
        .SUCCESS => {},
        else => |e| {
            _ = e; // handle error
        },
    }
    _ = user_data;
    _ = result;
}
```

### Common Operations

```zig
// File I/O
sqe.prep_read(fd, buf, offset);
sqe.prep_write(fd, data, offset);
sqe.prep_readv(fd, iovecs, offset);
sqe.prep_writev(fd, iovecs, offset);

// Fixed buffers (pre-registered, zero-copy)
sqe.prep_read_fixed(fd, buf, offset, buf_index);
sqe.prep_write_fixed(fd, data, offset, buf_index);

// Network
sqe.prep_accept(listen_fd, &client_addr, &addr_len, 0);
sqe.prep_connect(fd, &addr, addr_len);
sqe.prep_recv(fd, buf, 0);
sqe.prep_send(fd, data, 0);

// Timeouts
sqe.prep_timeout(&timespec, 0, 0);
sqe.prep_link_timeout(&timespec, 0);  // timeout linked op

// File operations
sqe.prep_openat(dirfd, path, flags, mode);
sqe.prep_close(fd);
sqe.prep_statx(dirfd, path, flags, mask, &statx);

// Misc
sqe.prep_nop();  // no-op (for benchmarking)
sqe.prep_cancel(user_data, 0);  // cancel pending request
```

### Linked Operations

```zig
// Chain operations: second runs only if first succeeds
const sqe1 = try ring.get_sqe();
sqe1.prep_write(fd, header, 0);
sqe1.flags |= std.os.linux.IOSQE_IO_LINK;

const sqe2 = try ring.get_sqe();
sqe2.prep_write(fd, body, header.len);

_ = try ring.submit();
```

### Buffer Registration

```zig
// Register buffers for zero-copy I/O
var buffers: [16][4096]u8 = undefined;
var iovecs: [16]std.posix.iovec = undefined;
for (&iovecs, &buffers) |*iov, *buf| {
    iov.* = .{ .base = buf, .len = buf.len };
}

try ring.register_buffers(&iovecs);
defer ring.unregister_buffers() catch {};

// Use registered buffer
const sqe = try ring.get_sqe();
sqe.prep_read_fixed(fd, &iovecs[0], 0, 0);  // takes *posix.iovec; buf_index = 0
```

### File Descriptor Registration

```zig
// Register FDs for faster access
var fds = [_]std.posix.fd_t{ fd1, fd2, fd3 };
try ring.register_files(&fds);
defer ring.unregister_files() catch {};

// Use with IOSQE_FIXED_FILE flag
const sqe = try ring.get_sqe();
sqe.prep_read(0, buf, 0);  // fd index, not actual fd
sqe.flags |= std.os.linux.IOSQE_FIXED_FILE;
```

## Common Functions

### getFdPath → File.realPath (0.16)

**Removed in 0.16:** `std.os.getFdPath`/`std.os.isGetFdPathSupportedOnTarget` are gone. The replacement is `std.Io.File.realPath(io, buffer)`, which returns the length written and simply fails with `error.OperationUnsupported` at runtime instead of requiring a comptime support check:

```zig
var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
const file: std.Io.File = ...;
const len = try file.realPath(io, &buf);
std.debug.print("Path: {s}\n", .{buf[0..len]});
```

**Supported**: Linux, macOS, FreeBSD, Windows, Solaris/illumos, DragonFly (6.0+), NetBSD (10.0+)

### accessW (Windows) → Dir.access (0.16)

**Removed in 0.16:** `std.os.accessW` (raw WTF-16LE path) is gone. Use the cross-platform `std.Io.Dir.access`, which accepts a WTF-8 path and handles the WTF-16 conversion internally on Windows:

```zig
std.Io.Dir.cwd().access(io, "C:\\file.txt", .{}) catch |err| switch (err) {
    error.FileNotFound => {},
    error.AccessDenied => {},
    else => return err,
};
```

### WASI stat functions → File.stat / Dir.statFile (0.16)

**Removed in 0.16:** `std.os.fstat_wasi`/`std.os.fstatat_wasi` are gone with no direct WASI-specific replacement — use the ordinary cross-platform stat API, which also works on WASI:

```zig
// stat by fd
const stat = try file.stat(io);  // std.Io.File.stat

// stat by path, relative to a dir
const stat2 = try dir.statFile(io, path, .{});  // std.Io.Dir.statFile

stat.size;   // file size
stat.kind;   // .file, .directory, .sym_link, etc.
stat.atime;  // Io.Timestamp - access time
stat.mtime;  // Io.Timestamp - modification time
stat.ctime;  // Io.Timestamp - status change time
```

## Common Patterns

### Platform-Specific Code

```zig
const builtin = @import("builtin");

fn platformSpecific() !void {
    switch (builtin.target.os.tag) {
        .linux => {
            const linux = std.os.linux;
            // Linux-specific code
        },
        .windows => {
            const windows = std.os.windows;
            // Windows-specific code
        },
        .wasi => {
            const wasi = std.os.wasi;
            // WASI-specific code
        },
        else => @compileError("Unsupported OS"),
    }
}
```

### io_uring Event Loop

```zig
fn eventLoop(ring: *std.os.linux.IoUring) !void {
    while (running) {
        // Submit pending and wait for completions
        _ = try ring.submit_and_wait(1);

        // Process all available completions
        while (ring.cq_ready() > 0) {
            const cqe = try ring.copy_cqe(); // advances the CQ ring itself

            const ctx = @as(*Context, @ptrFromInt(cqe.user_data));
            try ctx.handle_completion(cqe.res);
        }
    }
}
```

### Handling Syscall Errors

```zig
const linux = std.os.linux;

fn readSyscall(fd: i32, buf: []u8) !usize {
    const result = linux.syscall3(.read, @intCast(fd), @intFromPtr(buf.ptr), buf.len);

    switch (linux.errno(result)) {  // was E.init, renamed errno in 0.16
        .SUCCESS => return result,
        .INTR => return error.Interrupted,
        .AGAIN => return error.WouldBlock,
        .BADF => return error.BadFileDescriptor,
        .FAULT => return error.BadAddress,
        .INVAL => return error.InvalidArgument,
        .IO => return error.InputOutput,
        .ISDIR => return error.IsDir,
        else => |e| return std.posix.unexpectedErrno(e),
    }
}
```

### Windows Error Handling

```zig
const windows = std.os.windows;

fn windowsOperation() !void {
    const result = windows.kernel32.SomeFunction(...);
    if (result == .FALSE) { // result: windows.BOOL (an enum; compare to .FALSE, never to TRUE)
        switch (windows.GetLastError()) { // windows.Win32Error: tags have no ERROR_ prefix
            .FILE_NOT_FOUND => return error.FileNotFound,
            .ACCESS_DENIED => return error.AccessDenied,
            else => |e| return windows.unexpectedError(e),
        }
    }
}
```

### Cross-Platform File Descriptor Path

```zig
fn getFilePath(io: std.Io, file: std.Io.File, allocator: Allocator) ![]u8 {
    // 0.16: no comptime support check needed — File.realPath fails with error.OperationUnsupported
    var buf: [std.Io.Dir.max_path_bytes]u8 = undefined;
    const len = try file.realPath(io, &buf);
    return try allocator.dupe(u8, buf[0..len]);
}
```
