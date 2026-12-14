"""overlay.py <zig std dir> <out std dir>: the four std files the lane changes."""
import os
import sys

src, out = sys.argv[1:]


def patch(name, edits):
    s = open(f"{src}/{name}").read()
    for a, b in edits:
        assert s.count(a) == 1, (name, a, s.count(a))
        s = s.replace(a, b)
    # Never through a link: the other files of the overlay ARE links, into the installed Zig.
    if os.path.lexists(f"{out}/{name}"):
        os.remove(f"{out}/{name}")
    open(f"{out}/{name}", "x").write(s)


ROOT = '@hasDecl(@import("root"), "testing_io")'
patch("testing.zig", [(
    'pub const io = if (builtin.is_test) io_instance.io() else @compileError("not testing");',
    f'pub const io = if (builtin.is_test) (if ({ROOT}) @import("root").testing_io else io_instance.io()) else @compileError("not testing");',
)])
# An instance a test makes with Threaded.init() answers with the same Io.
patch("Io/Threaded.zig", [
    ("\ndisable_memory_mapping: bool,\n", "\ndisable_memory_mapping: bool,\nlane_io: bool = false,\n"),
    ("        t.have_signal_handler = true;\n    }\n\n    return t;",
     "        t.have_signal_handler = true;\n    }\n\n    t.lane_io = true;\n    return t;"),
    ("pub fn io(t: *Threaded) Io {\n",
     f'pub fn io(t: *Threaded) Io {{\n    if ({ROOT}) if (!@inComptime() and t.lane_io) return @import("root").testing_io;\n'),
])
# Counts the atomic.Mutexes this thread holds (iocheck.zig asks at every Io call). The counter is
# reached through noinline functions only: a task can wake up on another thread, and an inlined
# access would go on using the address it computed for the old one.
patch("atomic.zig", [
    ("pub const Mutex = enum(u8) {\n", """threadlocal var lane_held: u32 = 0;
pub noinline fn laneHeld() u32 {
    return lane_held;
}
noinline fn laneTake() void {
    lane_held += 1;
}
noinline fn laneDrop() void {
    lane_held -|= 1;
}
pub const Mutex = enum(u8) {
"""),
    ("        return @cmpxchgStrong(Mutex, m, .unlocked, .locked, .acquire, .monotonic) == null;\n",
     "        const got = @cmpxchgStrong(Mutex, m, .unlocked, .locked, .acquire, .monotonic) == null;\n        if (got and !@inComptime()) laneTake();\n        return got;\n"),
    ("        @atomicStore(Mutex, m, .unlocked, .release);\n",
     "        if (!@inComptime()) laneDrop();\n        @atomicStore(Mutex, m, .unlocked, .release);\n"),
])
# A test that joins an OS thread from a task would stop the executor it runs on, and with it the
# I/O of every task that executor submitted. Wait through the Io instead.
patch("Thread.zig", [
    ("pub fn join(self: Thread) void {\n    return self.impl.join();\n}\n",
     f"pub fn join(self: Thread) void {{\n    if ({ROOT}) return @import(\"root\").laneJoin(self.impl.handle);\n    return self.impl.join();\n}}\n"),
    ("                return callFn(f, args_ptr.*);\n",
     f"                if ({ROOT}) return @import(\"root\").laneThread(callFn, f, args_ptr.*);\n                return callFn(f, args_ptr.*);\n"),
])
