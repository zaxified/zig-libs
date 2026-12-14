# io-lane: the test suites on a second `std.Io`

The modules take an `std.Io` from the caller, but the suites only ever ran on `std.Io.Threaded`,
where a task is a thread. This lane runs the same tests on
[zio](https://github.com/lalinsky/zio) (MIT): stackful coroutines on several OS threads, with work
stealing. A task there shares its thread with others and can wake up on another one, which is what
a consumer on an event-loop `Io` gets.

Run by hand, for a module that takes an `Io` and a lock; not part of any CI lane (zio is fetched,
pinned, into `.zig-cache/io-lane`, and is never a dependency of a module).

```sh
scripts/io-lane/lane.sh setup
scripts/io-lane/lane.sh build mqtt && scripts/io-lane/lane.sh run mqtt
scripts/io-lane/lane.sh stacks mqtt "part of a test name"
```

| File | What |
|---|---|
| `lane.sh` | the commands above |
| `runner.zig` | test runner: one process per test with a time limit (`LANE_MS`, 20 s), verdicts `ok`, `skip`, `fail`, `leak`, `crash`, `hang`. `LANE_TASK=1` runs the test inside a task that can migrate (`run` does both modes), `LANE_THREADS=1` makes the body of every `std.Thread` a task, `LANE_EXECUTORS` (4), `LANE_TESTS` / `LANE_SKIP` select by substring |
| `overlay.py` | four std files with small changes: `std.testing.io` and every `std.Io.Threaded.init(...)` instance answer with zio, `std.Thread.join` waits through the `Io` and a thread's body goes through the runner, `std.atomic.Mutex` counts what the thread holds |
| `iocheck.zig` | in front of every `Io` function that may suspend: reports `HELD` with a stack when the thread holds a `std.atomic.Mutex` |
| `report.py` | condenses the two kinds of output |

## Reading the result

- **`HELD`: a spinlock held across a call that may suspend.** A defect unless the module documents
  that the code runs on its own OS threads: the next task that wants the lock spins on the thread the
  holder needs to get it back. The rule: decide under the lock, call the `Io` (or the transport, or a
  callback) after the unlock, or use `std.Io.Mutex`.
- **`hang`, `fail`, `crash`** are the module's only after the test's own assumptions are excluded.
  Known ones, none of them a defect:
  - the test spins (`while (!flag) spinLoopHint()`, a fake `Io` that polls `checkCancel`) on as many
    tasks as there are executors (`pgpool`'s deinit race, also with `LANE_THREADS=0`; `ramcache`, `kv`'s reader
    threads and `accesslog`'s F4 only without it);
  - the test forks and uses the `Io` in the child (`syslog`'s sweep, `kv`'s two lock tests,
    `ramcache`'s GQ-SH-1);
  - `workerpool`, `writebehind`, `grpc`'s `Router.pool` test: the pool knows its own threads by a `threadlocal`, right for real threads
    and wrong once their bodies are tasks ("called from a job of the same pool"). Run them with `LANE_THREADS=0`;
  - the test is long under zio (`workerpool`'s 30 000 rounds of pause: 28 s; `threshold_ecdsa`'s protocol runs): raise `LANE_MS`;
  - the test holds the lock on purpose to see the others wait (`ratelimit`, `clock`);
  - the test detaches a thread and returns while it still runs (`probe`'s "the std path ignores the same
    budget"): zio's teardown asserts;
  - it compares `std.Thread.getCurrentId()` before and after a call (`http`'s interceptors, `shardstore`'s
    single-thread stores, `ramcache`'s `getOrLoad`, whose docs state the limit), or relies on
    `.concurrent_limit` of `Threaded`;
  - the test calls `poll(2)` in a `std.Thread` (`mqtt`'s STRESS test): with the thread's body run as a
    task (`LANE_THREADS=1`, the default of `run`) it blocks an executor. `LANE_THREADS=0` keeps it a thread;
  - raw blocking system calls in a task stop its executor and the I/O submitted there. `http`'s
    `Hold` and `PeerWatch` do it by design (`modules/http/src/held.zig`), so do the held GET, held listen and
    cancelled-call tests of `mcp-http`, which is built on them;
  - the same for `procrun`: `run` waits for the child in a raw `waitid`, so with its killer or its sibling
    runs as tasks the tests of deadlines and of `Cancel` fail at random. Run it with `LANE_THREADS=0`;
  - "Race groups are not supported in blocking mode" (with `LANE_THREADS=0`): zio refuses a wait with a
    time limit on a thread it did not start.
  - a file time outside the years 1678 to 2262 (`blobstore`'s BS-1): zio's own conversion overflows.
- `threadlocal` state that lives across a suspension belongs to the thread, not to the task
  (`requestid.current()`, `tracecontext.current()`: one thread per request; use `fromCtx(ctx)`, which travels with the request).

## Found so far

| Date | Module | What |
|---|---|---|
| 2026-12-14 | `mqtt` | `Broker.takeover` closed the old connection's transport under the registry spinlock: deadlock when the close suspended |
| 2026-12-14 | `http` | `shutdownGraceful` closed a connection accepted a moment ago, with its first request on the way; only the thread start-up time had hidden it |
| 2026-12-14 | `syslog` | `TcpEmitter` waited for a full socket with an empty `net_write`, a wait only on `Io.Threaded`: on io_uring the send span and its deadline never came |
| 2026-12-14 | `procrun` | five raw Linux syscall results read with `std.posix.errno`, which is wrong once libc is linked (this lane links it for zio): the recycled-pid guard never fired, and the PATH search under an rlimit took the first directory whatever it held. `scripts/checks/check-raw-errno.py` now refuses the pattern |
| 2026-12-14 | `procrun` | `Handle.ack` was documented for another thread while `wait` runs; the last `ack` could reach the handle `wait` had just freed. It now goes through a `retain`ed copy (contract and the test that did it) |
| 2026-12-14 | `mcp-http`, `jwt` | documentation: the example for the caller's `Lock` used a mutex std no longer has, and did not say that the lock is held across I/O (a spinlock there is the `mqtt` defect again); now `std.Io.Mutex` |
