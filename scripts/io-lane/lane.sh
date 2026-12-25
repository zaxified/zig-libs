#!/usr/bin/env bash
# The test suites on a second `std.Io` (zio). See README.md here.
#
#   lane.sh setup                      zio at its pin, std overlay, runner, into .zig-cache/io-lane
#   lane.sh build <m>...               test binary of each module
#   lane.sh run <m>...                 each binary in both modes; the bad tests and the held locks
#   lane.sh stacks <m> <test> [secs]   every thread's stack after <secs> (default 8) of one test
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
zio_url=https://github.com/lalinsky/zio
zio_tag=v0.20.1
zio_pin=c0a6b5877c9bbc71d2d2c0b3374ce7fa61a4ec12
here=scripts/io-lane
out=$PWD/.zig-cache/io-lane

link() { # link <dir> <out> <skip>...: symlink every entry but the skipped ones
  local from=$1 to=$2 e
  shift 2
  mkdir -p "$to"
  for e in "$from"/*; do
    case " $* " in *" $(basename "$e") "*) ;; *) ln -sfn "$e" "$to/$(basename "$e")" ;; esac
  done
}

setup() {
  local zig lib
  # Ask the compiler: `zig` on PATH may be a wrapper that lives somewhere else.
  zig=$(dirname "$(zig env | sed -n 's/^ *\.lib_dir = "\(.*\)",$/\1/p')") lib=$out/lib
  if [ ! -d "$out/src" ]; then git clone -q --depth 1 --branch "$zio_tag" "$zio_url" "$out/src"; fi
  if [ "$(git -C "$out/src" rev-parse HEAD)" != "$zio_pin" ]; then
    echo "io-lane: $out/src is not at the pin $zio_pin" >&2
    exit 1
  fi
  mkdir -p "$out/zio" "$out/bin"
  link "$zig/lib" "$lib" std
  link "$zig/lib/std" "$lib/std" testing.zig atomic.zig Thread.zig Io
  link "$zig/lib/std/Io" "$lib/std/Io" Threaded.zig
  python3 "$here/overlay.py" "$zig/lib/std" "$lib/std"
  cp -r "$out/src/src/." "$out/zio/"
  cp "$here/runner.zig" "$here/iocheck.zig" "$out/"
  # What zio's build.zig would generate.
  cat > "$out/zio/zio_build_options.zig" <<'EOF'
pub const backend: ?[]const u8 = null;
pub const scheduling: []const u8 = "work_stealing";
pub const resolve_beneath_mode: []const u8 = "strict";
pub const no_hacks = false;
pub const scheduler_metrics = false;
pub const debug_cancel = true;
EOF
  sed -i 's/@import("zio_build_options")/@import("zio_build_options.zig")/' "$out/zio/options.zig"
}

# zio needs libc and the module builds do not link it: let `zig build` print the compile
# command and run that with -lc. Where the module links libc itself the build succeeds (and its
# run step runs no test: LANE_TESTS).
build() {
  local m log cmd
  for m in "$@"; do
    log=$out/bin/$m.build.log
    rm -f "$out/bin/$m"
    if ZIG_LIB_DIR=$out/lib LANE_TESTS=no-such-test zig build "test-$m" -Doptimize=safe \
      -Dtest-runner=.zig-cache/io-lane/runner.zig --cache-dir "$out/cache" > "$log" 2>&1; then
      cp "$(ls -t "$out"/cache/o/*/"$m" | head -1)" "$out/bin/$m"
    elif cmd=$(grep -m1 '^failed command: .* test ' "$log" | sed 's/^failed command: //; s/ --listen=-//') &&
      eval "$cmd -lc --test-no-exec -femit-bin=$out/bin/$m" > "$log" 2>&1; then :; else
      echo "$m: build failed, see $log"
      grep -m5 error "$log" || true
      continue
    fi
    echo "$m built"
  done
}

run() {
  local m t log
  for m in "$@"; do
    [ -x "$out/bin/$m" ] || continue
    for t in 0 1; do
      log=$out/bin/$m.t$t.log
      LANE_THREADS=${LANE_THREADS:-1} LANE_TASK=$t setsid -w timeout -s KILL "${LANE_LIMIT:-900}" "$out/bin/$m" < /dev/null > "$log" 2>&1 || true
      echo "$m task=$t $(grep -a '^LANE' "$log" || echo 'KILLED by LANE_LIMIT')"
      grep -a '^BAD' "$log" | sort | uniq -c || true
      python3 "$here/report.py" held "$log"
    done
  done
}

stacks() {
  LANE_THREADS=${LANE_THREADS:-1} LANE_MS=100000 LANE_TESTS=$2 timeout -s INT "${3:-8}" gdb -batch -nx -ex 'set follow-fork-mode child' \
    -ex 'set pagination off' -ex 'set debuginfod enabled off' -ex 'handle SIGPIPE nostop noprint' -ex run \
    -ex 'thread apply all bt 14' -ex kill "$out/bin/$1" < /dev/null > "$out/bin/$1.stacks" 2>&1 || true
  python3 "$here/report.py" stacks "$out/bin/$1.stacks"
}

case ${1:-} in
setup | build | run | stacks) "$@" ;;
*) sed -n '2,8p' "${BASH_SOURCE[0]}" >&2; exit 2 ;;
esac
