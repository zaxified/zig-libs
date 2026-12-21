# Zig changes from 0.14 to 0.16 (all still hold in 0.17.1)

WRONG/CORRECT pairs for code that comes from before 0.17. The short form is in [SKILL.md](../SKILL.md); the 0.17 changes are
in [changes-0.17.md](changes-0.17.md).

## Critical: Removed Features (0.15.x)

### `usingnamespace` - REMOVED
```zig
// WRONG - compile error
pub usingnamespace @import("other.zig");

// CORRECT - explicit re-export
const other = @import("other.zig");
pub const foo = other.foo;
```

### `async`/`await` - REMOVED
Keywords removed from the language. Concurrency goes through the `std.Io` interface instead
(`io.async`, `io.concurrent`, `Io.Group`, `Io.Select`).

### `std.BoundedArray` - REMOVED
Use `std.ArrayList` with `initBuffer`:
```zig
var buffer: [8]i32 = undefined;
var stack = std.ArrayList(i32).initBuffer(&buffer);
```

### `std.RingBuffer`, `std.fifo.LinearFifo` - REMOVED
Use `std.Io.Reader`/`std.Io.Writer` ring buffers instead.

### `std.io.SeekableStream`, `std.io.BitReader`, `std.io.BitWriter` - REMOVED

### `std.fmt.Formatter` - REMOVED
Replaced by `std.fmt.Alt`.

### Undefined Behavior Restrictions (0.15.x)
Arithmetic on `undefined` is now **illegal**. Only operators that can never trigger Illegal Behavior permit `undefined` as operand.
```zig
// WRONG - illegal behavior: arithmetic on an undefined value (a compile error when the
// operand is comptime-known, a runtime safety panic or garbage otherwise)
var n: usize = undefined;
while (condition) : (n += 1) {}

// CORRECT - explicit initialization required
var n: usize = 0;
while (condition) : (n += 1) {}

// OK - space reservation (no arithmetic)
var buffer: [256]u8 = undefined;
```

## Critical: Networking Removed — `std.net` → `std.Io.net` (0.16)

`std.net` is **completely removed** in 0.16. Replaced by `std.Io.net`, which requires an `Io` instance.

### Accept Loop
```zig
// WRONG (0.15) — std.net removed
const addr = std.net.Address.parseIp4(host, port) catch unreachable;
var server = addr.listen(.{ .reuse_address = true }) catch unreachable;
const conn = server.accept() catch continue;
defer conn.stream.close();

// CORRECT (0.16) — std.Io.net with Io instance
const addr = try std.Io.net.IpAddress.parse(host, port);
var server = try addr.listen(io, .{ .reuse_address = true });
const stream = try server.accept(io); // returns Stream directly, no .stream wrapper
defer stream.close(io);               // close() now takes io
```

### Io Runtime Setup
```zig
// In an executable, take the Io (and gpa) from main:
pub fn main(init: std.process.Init) !void {
    const io = init.io;
    _ = io;
}
// Elsewhere (a library test harness, a C entry point) create one and thread it through:
// init takes (gpa, options). Without `.environ = init.minimal.environ` in the options,
// child processes started through this Io get an EMPTY environment; in main use init.io.
var threaded: std.Io.Threaded = .init(gpa, .{});
defer threaded.deinit();
const io = threaded.io();
```

### Reading and Writing a Stream
```zig
// Buffered reader/writer over the stream, like files; flush the writer.
var rbuf: [1024]u8 = undefined;
var wbuf: [1024]u8 = undefined;
var reader = stream.reader(io, &rbuf);
var writer = stream.writer(io, &wbuf);
const line = try reader.interface.takeDelimiterExclusive('\n');
try writer.interface.print("echo:{s}\n", .{line});
try writer.interface.flush();

// The raw handle moved: stream.handle → stream.socket.handle
```

### Removed Convenience Functions
```zig
// Connecting: parse an address and connect through Io
const target = try std.Io.net.IpAddress.parse("127.0.0.1", port);
const conn = try target.connect(io, .{ .mode = .stream });
defer conn.close(io);

// std.net.has_unix_sockets → std.Io.net.has_unix_sockets; Unix sockets: std.Io.net.UnixAddress
// std.posix.close/write/connect/socket are gone. Without an Io and already linking libc
// (`.link_libc = true`), std.c.close/write/socket/connect are the fallback.
```

See **[std.net reference](std-net.md)** for the std.net → std.Io.net migration and stream I/O.

## Critical: Time APIs Removed (0.16)

`std.time.timestamp()`, `milliTimestamp()`, `microTimestamp()`, `nanoTimestamp()`,
`std.time.Instant` and `std.time.Timer` are **removed**. Clocks are read through the `Io`:

```zig
// WRONG (0.16) — removed
const secs = std.time.timestamp();
const ms = std.time.milliTimestamp();

// CORRECT — std.Io.Clock
const secs = std.Io.Clock.real.now(io).toSeconds();       // wall clock
const ms = std.Io.Clock.real.now(io).toMilliseconds();
const t0 = std.Io.Clock.awake.now(io);                     // monotonic, for timing
const elapsed = t0.durationTo(std.Io.Clock.awake.now(io)); // Io.Duration
```

`std.time.ns_per_s` and the other unit constants are **still present**. Without an `Io` and
already linking libc, `std.c.clock_gettime(.REALTIME, &ts)` is the fallback (`ts.nsec` is
signed: `@divTrunc`, not `/`). See [std.time reference](std-time.md).

## Critical: Thread Primitives Removed (0.16)

`std.Thread.Mutex`, `std.Thread.Mutex.Recursive`, `std.Thread.Condition`, `std.Thread.RwLock`, `std.Thread.Semaphore`, `std.Thread.Futex`, `std.Thread.Pool`, `std.Thread.WaitGroup`, `std.Thread.ResetEvent`, and `std.Thread.sleep` are **all removed**.

**First choice — you have an `Io` instance:** use `std.Io.Mutex` / `std.Io.Condition` / `std.Io.RwLock` / `std.Io.Semaphore` (each method takes `io: Io`), `io.futexWait`/`io.futexWake` for raw futex ops, and `io.sleep(duration, clock)` instead of `Thread.sleep`.

```zig
// WRONG (0.16)
var mutex: std.Thread.Mutex = .{};
mutex.lock();

// CORRECT — std.Io.Mutex, needs an `io: Io`
var mutex: std.Io.Mutex = .init;
try mutex.lock(io);
defer mutex.unlock(io);
```

**Library code with no `Io` available, on Linux:** build a tiny lock on the raw futex syscall (`std.os.linux.futex`), not libc:

```zig
const FutexLock = struct {
    state: std.atomic.Value(u32) = .init(0), // 0 = unlocked, 1 = locked

    pub fn lock(l: *FutexLock) void {
        while (l.state.swap(1, .acquire) != 0) {
            _ = std.os.linux.futex_4arg(&l.state.raw, .{ .cmd = .WAIT, .private = true }, 1, null);
        }
    }

    pub fn unlock(l: *FutexLock) void {
        l.state.store(0, .release);
        _ = std.os.linux.futex_3arg(&l.state.raw, .{ .cmd = .WAKE, .private = true }, 1);
    }
};
```

**Last resort — code that already links libc, needs to run on non-Linux too:** the POSIX pthread shim:

```zig
const PthreadMutex = struct {
    inner: std.c.pthread_mutex_t = std.c.PTHREAD_MUTEX_INITIALIZER,
    pub fn lock(m: *@This()) void { _ = std.c.pthread_mutex_lock(&m.inner); }
    pub fn unlock(m: *@This()) void { _ = std.c.pthread_mutex_unlock(&m.inner); }
    pub fn tryLock(m: *@This()) bool {
        return @backingInt(std.c.pthread_mutex_trylock(&m.inner)) == 0;
    }
};

// std.Thread.sleep → nanosleep (no Io, already linking libc)
fn threadSleep(ns: u64) void {
    const ts = std.c.timespec{
        .sec = @intCast(ns / std.time.ns_per_s),
        .nsec = @intCast(ns % std.time.ns_per_s),
    };
    _ = std.c.nanosleep(&ts, null);
}
```

`std.Thread.spawn` — **unchanged**.

See **[std.Thread reference](std-thread.md)** for complete threading documentation including PthreadCondition.

## Critical: Debug Stderr Changed (0.16)

```zig
// WRONG (0.16) — lockStderrWriter removed
const stderr = std.debug.lockStderrWriter();
defer std.debug.unlockStderr();
try stderr.print("msg\n", .{});

// CORRECT — lockStderr with buffer
var buf: [4096]u8 = undefined;
const held = std.debug.lockStderr(&buf);
defer std.debug.unlockStderr();
try held.file_writer.interface.print("msg\n", .{});
try held.file_writer.interface.flush();
```

## Critical: `std.crypto.random` Removed (0.16)

```zig
// WRONG (0.16) — removed
std.crypto.random.bytes(&nonce);

// CORRECT — through the Io (portable)
try io.randomSecure(&nonce);
```

For the full `std.Random` interface seed `std.Random.DefaultCsprng` from `io.randomSecure`
once. Library code with no `Io` on Linux can call the syscall, but must check it — a failed
or short call leaves the key bytes undefined:

```zig
fn getrandomChecked(buf: []u8) !void {
    const linux = std.os.linux;
    var filled: usize = 0;
    while (filled < buf.len) {
        const rc = linux.getrandom(buf[filled..].ptr, buf.len - filled, 0);
        switch (linux.errno(rc)) {
            .SUCCESS => filled += rc,
            .INTR => continue,
            else => return error.GetRandomFailed,
        }
    }
}
```

`std.posix.getrandom` does not exist. See [std.crypto reference](std-crypto.md).

## Critical: No Shadowing of File-Level Declarations

A local constant **cannot share a name** with any declaration of the enclosing file or container. It bites most
often with `extern` functions, whose names cannot be changed:
```zig
extern "c" fn socket(...) c_int;

fn myConnect() !void {
    // WRONG — "local constant shadows declaration of socket"
    const socket = blk: { ... };

    // CORRECT — use different name
    const sock_fd = blk: { ... };
}
```

## Critical: I/O API Rewrite ("Writergate")

The entire `std.io` API changed. New `std.Io.Writer` and `std.Io.Reader` are **non-generic** with buffer in the interface.

### Writing
```zig
// WRONG - old API
const stdout = std.io.getStdOut().writer();
try stdout.print("Hello\n", .{});

// CORRECT - new API: provide buffer, access .interface, flush
// `io` comes from an `Io` implementation (e.g. create `var threaded: std.Io.Threaded = .init(gpa, .{})` and `threaded.io()` as in the Io section above; in an executable use `init.io`, a bare `.init(gpa, .{})` starts children with an empty environment)
var buf: [4096]u8 = undefined;
var stdout_writer = std.Io.File.stdout().writer(io, &buf);
const stdout = &stdout_writer.interface;
try stdout.print("Hello\n", .{});
try stdout.flush();  // REQUIRED!
```

**Note (0.16):** `std.fs.File` is gone — file handles are `std.Io.File` now, and `.reader()`/`.writer()` take an `io: Io` argument (`file.writer(io, &buf)`), because the actual read/write syscalls go through the `Io` implementation.

### Reading
```zig
// Reading from file
var buf: [4096]u8 = undefined;
var file_reader = file.reader(io, &buf);
const r = &file_reader.interface;

// Read line by line (takeDelimiter returns null at EOF)
while (try r.takeDelimiter('\n')) |line| {
    // process line (doesn't include '\n')
}

// Read binary data
const header = try r.takeStruct(Header, .little);
const value = try r.takeInt(u32, .big);
```

### Fixed Buffer Writer (no file)
```zig
var buf: [256]u8 = undefined;
var w: std.Io.Writer = .fixed(&buf);
try w.print("Hello {s}", .{"world"});
const result = w.buffered();  // "Hello world"
```

### Fixed Reader (from slice)
```zig
var r: std.Io.Reader = .fixed("hello\nworld");
const line = (try r.takeDelimiter('\n')).?;  // "hello" (returns null at EOF)
```

**Removed:** `BufferedWriter`, `CountingWriter`, `std.io.bufferedWriter()`

**Deprecated:** `GenericWriter`, `GenericReader`, `AnyWriter`, `AnyReader`, `FixedBufferStream`

**New:** `std.Io.Writer`, `std.Io.Reader` - non-generic, buffer in interface

**Replacements:**
- `CountingWriter` -> `std.Io.Writer.Discarding` (has `.fullCount()`)
- `BufferedWriter` -> buffer provided to `.writer(&buf)` call
- Allocating output -> `std.Io.Writer.Allocating`

### `std.io.fixedBufferStream` Removed (0.16)
```zig
// WRONG (0.16) — std.io (lowercase) removed entirely
var buf: [512]u8 = undefined;
var stream = std.io.fixedBufferStream(&buf);
try std.fmt.format(stream.writer(), "{d}", .{value});
const result = stream.getWritten();

// CORRECT — format straight into the buffer (0.17: std.mem.print; std.fmt.bufPrint is deprecated)
var buf: [512]u8 = undefined;
const result = try std.mem.print(&buf, "{d}", .{value});
```

### Vtable Writer Type Changed (0.16)
```zig
// WRONG — *std.io.Writer (lowercase)
fn drain(w: *std.io.Writer) error{WriteFailed}!usize { ... }

// CORRECT — *std.Io.Writer (capital)
fn drain(w: *std.Io.Writer) error{WriteFailed}!usize { ... }
```

## Critical: Build System (0.15.x)

`root_source_file` is REMOVED from `addExecutable`/`addLibrary`/`addTest`. Use `root_module`:

```zig
// WRONG - removed field
b.addExecutable(.{
    .name = "app",
    .root_source_file = b.path("src/main.zig"),  // ERROR
    .target = target,
});

// CORRECT
b.addExecutable(.{
    .name = "app",
    .root_module = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
    }),
});
```

**Module imports changed:**
```zig
// WRONG (old API)
exe.addModule("helper", helper_mod);

// CORRECT
exe.root_module.addImport("helper", helper_mod);
```

**Libraries: `addSharedLibrary` → `addLibrary` with `.linkage`:**
```zig
// WRONG - removed function
const lib = b.addSharedLibrary(.{ .name = "mylib", ... });

// CORRECT - unified addLibrary with linkage field
const lib = b.addLibrary(.{
    .name = "mylib",
    .linkage = .dynamic,  // or .static (default)
    .root_module = b.createModule(.{
        .root_source_file = b.path("src/lib.zig"),
        .target = target,
        .optimize = optimize,
    }),
});
```

**Adding dependency modules:**
```zig
const dep = b.dependency("lib", .{ .target = target, .optimize = optimize });
exe.root_module.addImport("lib", dep.module("lib"));
```

### `Compile.*` Methods Moved to `Module.*` (0.16)

In 0.16, methods like `addIncludePath`, `addLibraryPath`, `linkSystemLibrary`, `addCSourceFile` moved from the `Compile` step to the module:
```zig
// WRONG (0.16) — methods no longer on Compile
lib.addIncludePath(.{ .cwd_relative = path });
lib.linkSystemLibrary("foo");
lib.addCSourceFile(.{ .file = b.path("shim.c"), .flags = &.{} });

// CORRECT — use root_module
lib.root_module.addIncludePath(b.graph.cwdRelativePath(path)); // 0.17: .cwd_relative is deprecated
lib.root_module.linkSystemLibrary("foo", .{});  // note: now takes options struct
lib.root_module.addCSourceFile(.{ .file = b.path("shim.c"), .flags = &.{} });
```

**Common misleading error:** `no field or member function named 'addIncludePath' in 'Build.Step.Compile'`. The note about `.*` is wrong — the fix is `lib.root_module.addIncludePath(...)`.

See **[std.Build reference](std-build.md)** for complete build system documentation.

## Critical: Container Initialization

**Never use `.{}` for containers.** Use `.empty` or `.init`:

```zig
// WRONG - deprecated
var list: std.ArrayList(u32) = .{};

// CORRECT - use .empty for empty collections
var list: std.ArrayList(u32) = .empty;
var map: std.AutoHashMapUnmanaged(u32, u32) = .empty;

// CORRECT - use .init for stateful types
var safe: std.heap.SafeAllocator = .init(std.heap.page_allocator, .{}); // 0.17; was DebugAllocator
var arena: std.heap.ArenaAllocator = .init(std.heap.page_allocator);
```

### ArrayList: Unmanaged by Default
`std.ArrayList` is **unmanaged** — no allocator field, pass the allocator to every method that
allocates or frees. The managed variant `std.array_list.Managed` is deprecated in 0.17.
```zig
var list: std.ArrayList(u32) = .empty;
defer list.deinit(allocator);
try list.append(allocator, 42);
```

### HashMap: Managed vs Unmanaged
Same pattern applies — unmanaged variants require allocator per operation:
```zig
// Unmanaged (no internal allocator)
var map: std.StringHashMapUnmanaged(u32) = .empty;
try map.put(allocator, "key", 42);
map.deinit(allocator);

// Managed (stores allocator internally)
var map = std.StringHashMap(u32).init(allocator);
try map.put("key", 42);
map.deinit();
```

### ArrayList Empty Init
Neither `.{}` nor a hand-written field literal initializes an `ArrayList`: 0.17 added a
`pointer_stability` field without a default.
```zig
// WRONG — .{} (no defaults) and a field literal (0.17: missing pointer_stability)
._list = .{},
._list = .{ .items = &.{}, .capacity = 0 },

// CORRECT
._list = .empty,
```

### Naming Changes
- **`std.ArrayListUnmanaged` -> `std.ArrayList`** (Unmanaged is now default, old name deprecated)
- **`std.heap.GeneralPurposeAllocator` / `DebugAllocator` -> `std.heap.SafeAllocator`** (0.17;
  `DebugAllocator` is deprecated). In `main(init: std.process.Init)` use `init.gpa`: a `SafeAllocator` in Debug/ReleaseSafe
  (and in ReleaseFast/Small when single-threaded without libc); otherwise `c_allocator` when
  linking libc, `wasm_allocator` on wasm, `smp_allocator` elsewhere (`std/start.zig`).
  `init.io` is an `Io.Threaded` that `start.zig` builds on that same `gpa`
  (`.init(gpa, .{ .argv0 = .init(.{ .vector = args }), .environ = .{ .block = environ } })`), so a program
  that replaces `init.gpa` (to leave `smp_allocator`) keeps every allocation inside `Io` on the
  old one. Replace both: build your own `std.Io.Threaded` on the new allocator, pass
  `.argv0 = .init(.{ .vector = init.minimal.args.vector })` and
  `.environ = init.minimal.environ`; without `.environ` the `Io` starts children with an empty
  environment. A soak run in one project: `smp_allocator` +5.4 MB/min, only `init.gpa` swapped
  +0.7 MB/min, `init.gpa` and `init.io` swapped flat (not re-run for this skill; the
  `start.zig` lines are read from the source).
- **`SafeAllocator` over `std.heap.page_allocator` can serve as the GPA of a long-running
  daemon, not only for tests; measure RSS on your own workload first.** Its header says "Given
  the backing allocator does not reuse memory, this does not reuse memory either"; that is a
  statement about the *backing*: `free` hands memory back to the backing (`SafeAllocator.zig`
  `free`, `rawFree` calls), and `page_allocator` returns pages to the OS. Measured in a
  migration (host build, ReleaseSafe, 200 000 MQTT connect/publish/leave cycles): RSS flat at
  28.2-28.3 MB for `SafeAllocator` and for the old `DebugAllocator`, while an `ArenaAllocator`
  negative control grew 9.3 kB per cycle; not re-run for this skill. **Caveat:** small
  allocations live in linearly filled 8 KiB buckets (`SafeAllocator.zig` `bucket_size_log2`)
  and a bucket goes back to the backing only when every allocation in it is freed; slots inside
  a bucket are not reused. One long-lived small object pins its whole bucket, so a daemon that
  mixes long-lived small objects with per-request garbage can grow where the MQTT churn stayed
  flat (probe on 0.17.0, 200 000 x 64 B with 1 in 64 kept alive, 195 KiB live: RSS 748 ->
  14988 KiB in ReleaseSafe, 4596 -> 29716 KiB in Debug).

### Linked Lists: Generic Parameter Removed
```zig
// WRONG - old API
const Node = std.DoublyLinkedList(MyData).Node;

// CORRECT - non-generic, use @fieldParentPtr
const MyNode = struct {
    node: std.DoublyLinkedList.Node,
    data: MyData,
};
// Access: const my_node = @fieldParentPtr("node", node_ptr);
```

### Process API: Term is Tagged Union
```zig
// WRONG - direct field access removed
if (result.term.Exited != 0) {}

// CORRECT - pattern match
switch (result.term) {
    .exited => |code| if (code != 0) { /* handle */ },
    else => {},
}
```

## Critical: Format Strings (0.15.x)

`{f}` required to call format methods:
```zig
// WRONG - ambiguous error
std.debug.print("{}", .{std.zig.fmtId("x")});

// CORRECT
std.debug.print("{f}", .{std.zig.fmtId("x")});
```

Format method signature changed:
```zig
// OLD - wrong
pub fn format(self: @This(), comptime fmt: []const u8, opts: std.fmt.FormatOptions, writer: anytype) !void

// NEW - correct
pub fn format(self: @This(), writer: *std.Io.Writer) std.Io.Writer.Error!void
```

## Breaking Changes (0.14.0+)

### `@branchHint` replaces `@setCold`
```zig
// WRONG
@setCold(true);

// CORRECT
@branchHint(.cold);  // Must be first statement in block
```

### `@export` takes pointer
```zig
// WRONG
@export(foo, .{ .name = "bar" });

// CORRECT
@export(&foo, .{ .name = "bar" });
```

### Inline asm clobbers are typed
```zig
// WRONG
: "rcx", "r11"

// CORRECT
: .{ .rcx = true, .r11 = true }
```

### `@fence` - REMOVED
Use stronger atomic orderings or RMW operations instead.

### `@typeInfo` fields now lowercase
```zig
// WRONG - old PascalCase (compile error)
if (@typeInfo(T) == .Struct) { ... }
if (@typeInfo(T) == .Slice) { ... }
if (@typeInfo(T) == .Int) { ... }

// CORRECT - lowercase, keywords escaped with @""
if (@typeInfo(T) == .@"struct") { ... }
if (@typeInfo(T) == .@"enum") { ... }
if (@typeInfo(T) == .@"union") { ... }
if (@typeInfo(T) == .@"opaque") { ... }
if (@typeInfo(T) == .slice) { ... }
if (@typeInfo(T) == .int) { ... }
if (@typeInfo(T) == .bool) { ... }
if (@typeInfo(T) == .pointer) { ... }

// Accessing fields (0.17: struct-of-arrays, see changes-0.17.md):
const names = @typeInfo(T).@"struct".field_names;
const types = @typeInfo(T).@"struct".field_types;
const tag_type = @typeInfo(T).@"enum".tag_type;
```

## Decl Literals (0.14.0+)

`.identifier` syntax works for declarations:
```zig
const S = struct {
    x: u32,
    const default: S = .{ .x = 0 };
    fn init(v: u32) S { return .{ .x = v }; }
};

const a: S = .default;      // S.default
const b: S = .init(42);     // S.init(42)
const c: S = try .init(1);  // works with try
```

## Labeled Switch (0.14.0+)

State machines use `continue :label`:
```zig
state: switch (initial) {
    .idle => continue :state .running,
    .running => if (done) break :state result else continue :state .running,
    .failed => return error.Failed,
}
```

## Non-exhaustive Enum Switch (0.15.x)

Can mix explicit tags with `_` and `else`:
```zig
switch (value) {
    .a, .b => {},
    else => {},  // other named tags
    _ => {},     // unnamed integer values
}
```

## Critical: HTTP API Reworked (0.15.x)

HTTP client/server completely restructured — depends only on I/O streams, not networking:
```zig
// Server now takes Reader/Writer interfaces, not connection directly
var recv_buffer: [4000]u8 = undefined;
var send_buffer: [4000]u8 = undefined;
var conn_reader = stream.reader(io, &recv_buffer); // stream = try server.accept(io)
var conn_writer = stream.writer(io, &send_buffer);
var server = std.http.Server.init(
    &conn_reader.interface,
    &conn_writer.interface,
);
```
**Note:** the HTTP client API still changes between Zig releases. For stability-critical code, pin the Zig version (`minimum_zig_version` in `build.zig.zon`) and wrap the client behind your own small interface.
