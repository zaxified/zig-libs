#!/usr/bin/env bash
# Run the command and check that it does what the real `zstd` does.
#
#   ./smoke.sh            # after ./init.sh, or after `zig build`
#
# Always: round trips at several levels, thread counts and window sizes,
# several files at once, --test, --list, and the verdicts on bad input
# (an existing output without -f, an unknown suffix, trailing garbage, a
# truncated frame); -r, --filelist, --output-dir-*, --patch-from, --zstd=,
# a trained dictionary, -b without a file, --adapt, and what 1.6.0 added or
# changed (--patch-apply, size suffixes, output through links, colliding
# names, process substitution). When a `zstd` of version 1.6.0 is on PATH (or
# named in ZSTD_REF), also the
# claim this app is built on: the same frames, byte for byte, and the same
# messages as that command, for the same options.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

BIN="$(pwd)/zig-out/bin/zstd"
[ -x "$BIN" ] || { echo "smoke: $BIN is not built — run ./init.sh first" >&2; exit 2; }

WORK="$(mktemp -d)"
cleanup() {
    find "$WORK" -mindepth 1 -delete 2>/dev/null || true
    rmdir "$WORK" 2>/dev/null || true
}
trap cleanup EXIT
cd "$WORK"

fail() { echo "smoke: FAILED — $1" >&2; exit 1; }
checks=0
ok() { checks=$((checks + 1)); }

# Inputs: text-like (repetitive with variation) and incompressible.
awk 'BEGIN { srand(7); for (i = 0; i < 12000; i++) printf "line %d: the frame of the block %d, window %x\n", i, int(rand()*500), int(rand()*65536) }' > text
head -c 300000 /dev/urandom > noise
head -c 131072 text > exact128k
: > empty

# ---------------------------------------------------------------- round trips
for f in text noise exact128k empty; do
    for opt in -1 -3 -19 --fast=4 "-3 -T2" "-3 --single-thread" "-6 --long" "-3 --no-check"; do
        # shellcheck disable=SC2086
        "$BIN" -q -c $opt "$f" > z
        "$BIN" -q -d -c z | cmp -s - "$f" || fail "round trip of $f with $opt"
        ok
    done
done

# several files, then --test and --list over them
cp text a; cp noise b
"$BIN" -q a b || fail "compressing two files"
[ -f a.zst ] && [ -f b.zst ] || fail "a.zst/b.zst not written"
"$BIN" -q -t a.zst b.zst || fail "--test of good frames"
"$BIN" -l a.zst b.zst | head -1 | grep -q '^Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename$' || fail "--list header"
rm a b
"$BIN" -q -d a.zst b.zst || fail "decompressing two files"
cmp -s a text && cmp -s b noise || fail "two files back"
ok; ok; ok; ok

# ------------------------------------------------------------ bad input verdicts
if "$BIN" -q a 2>/dev/null; then fail "overwrote a.zst without -f"; fi
"$BIN" -q -f a || fail "-f did not overwrite"
if "$BIN" -q -d text 2>/dev/null; then fail "decompressed a file with an unknown suffix"; fi
{ cat a.zst; printf 'junk'; } > trail.zst
if "$BIN" -q -d -c trail.zst > /dev/null 2>&1; then fail "accepted trailing garbage"; fi
head -c 1000 a.zst > trunc.zst
if "$BIN" -q -t trunc.zst 2>/dev/null; then fail "a truncated frame tested good"; fi
ok; ok; ok; ok; ok

# ------------------------------------------------------------------ benchmark
"$BIN" -q -i0 -b3 text | grep -q '^-3 ' || fail "-b printed no result line"
"$BIN" -i0 -b2 -d a.zst 2>/dev/null | tr '\r' '\n' | grep -q '^ 0#$' || fail "-b -d (decode only) did not finish"
"$BIN" -q -i0 -b1 -B100K | grep -q 'Lorem ipsum' || fail "-b without a file (lorem ipsum)"
ok; ok; ok

# ------------------------------------------------- directories and file lists
mkdir -p tree/sub; cp text tree/t; cp noise tree/sub/n
"$BIN" -q -r tree --output-dir-mirror mirror || fail "-r --output-dir-mirror"
[ -f mirror/tree/t.zst ] && [ -f mirror/tree/sub/n.zst ] || fail "mirrored files not written"
mkdir flat; "$BIN" -q -d -r mirror --output-dir-flat flat || fail "-d -r --output-dir-flat"
cmp -s flat/t text && cmp -s flat/n noise || fail "flat files back"
printf 'tree/t\ntree/sub/n\n' > list
"$BIN" -q -c --filelist list > listed.zst || fail "--filelist"
"$BIN" -q -d -c listed.zst | cmp -s - <(cat text noise) || fail "--filelist round trip"
ok; ok; ok; ok

# ------------------------------------------- --patch-from, --zstd=, --train
{ head -c 200000 text; printf 'CHANGED'; tail -c +200001 text; } > text2
"$BIN" -q --patch-from=text text2 -o p.zst || fail "--patch-from"
"$BIN" -q -d --patch-from=text p.zst -o p.back && cmp -s p.back text2 || fail "--patch-from round trip"
[ "$(stat -c %s p.zst)" -lt 2000 ] || fail "--patch-from made no small patch"
"$BIN" -q -c --zstd=wlog=18,clog=15,hlog=16,slog=4,mml=5,tlen=32,strat=5 text > zp.zst || fail "--zstd="
"$BIN" -q -d -c zp.zst | cmp -s - text || fail "--zstd= round trip"
"$BIN" --show-default-cparams -c text 2>&1 >/dev/null | grep -q 'strategy      : ZSTD_dfast (2)' || fail "--show-default-cparams"
mkdir samples; (cd samples && split -l 60 ../text s)
"$BIN" -q --train -r samples -o dict --maxdict=8K -T1 || fail "--train"
"$BIN" -q -D dict -c samples/saa > sd.zst && "$BIN" -q -d -D dict -c sd.zst | cmp -s - samples/saa || fail "trained dictionary round trip"
ok; ok; ok; ok; ok; ok; ok
# --adapt: the level moves with the I/O, the frame still decodes; workers only
for i in $(seq 20); do cat text; done > big
"$BIN" -q -c --adapt -T2 -B1M big | "$BIN" -q -d -c | cmp -s - big || fail "--adapt round trip"
if "$BIN" -q -c --adapt --single-thread text > /dev/null 2>&1; then fail "--adapt accepted with --single-thread"; fi
ok; ok

# --------------------------------------------------------------- since 1.6.0
"$BIN" -q -c --jobsize=1M -T2 big | "$BIN" -q -d -c | cmp -s - big || fail "--jobsize"
"$BIN" -q -i0 -b1 --split=64K text | grep -q '^-1 ' || fail "--split"
"$BIN" -q -d --memory=1G -c p.zst --patch-from=text | cmp -s - text2 || fail "a G suffix"
"$BIN" -q --patch-apply=text p.zst -o pa.back && cmp -s pa.back text2 || fail "--patch-apply"
: > nothing
"$BIN" -q --patch-from=nothing text -o pe.zst && "$BIN" -q --patch-apply=nothing pe.zst -o pe.back && cmp -s pe.back text || fail "an empty --patch-from file"
ok; ok; ok; ok; ok
# output never goes through a link to a file that is not there yet
ln -s "$WORK/planted" dangling.zst
if "$BIN" -q text -o dangling.zst < /dev/null 2>/dev/null; then fail "wrote over a dangling link without -f"; fi
[ ! -e planted ] || fail "created the target of a dangling link"
"$BIN" -q -f text -o dangling.zst || fail "-f over a dangling link"
[ ! -e planted ] && [ -f dangling.zst ] && [ ! -L dangling.zst ] || fail "-f did not replace the link itself"
ok; ok
# two inputs, one output name: refused before anything is written
mkdir c1 c2 cout; cp text c1/x; cp noise c2/x
if "$BIN" -q --output-dir-flat cout c1/x c2/x 2>/dev/null; then fail "colliding names accepted"; fi
[ -z "$(ls cout)" ] || fail "colliding names wrote something"
cp a.zst c1/y.tar.zst; cp a.zst c2/y.tzst
if "$BIN" -q -d --output-dir-flat cout c1/y.tar.zst c2/y.tzst 2>/dev/null; then fail "colliding decompressed names accepted"; fi
[ -z "$(ls cout)" ] || fail "colliding decompressed names wrote something"
ok; ok
# process substitution and pipes
"$BIN" -q -c <(cat text) | "$BIN" -q -d -c | cmp -s - text || fail "a process substitution as input"
"$BIN" -q -c --filelist <(printf 'tree/t\n') | "$BIN" -q -d -c | cmp -s - text || fail "--filelist from a pipe"
printf '\x50\x2a\x4d\x18\x01\x00' > short.zst
if "$BIN" -l short.zst > /dev/null 2>&1; then fail "--list of an incomplete skippable frame"; fi
ok; ok; ok

# ------------------------------------- Ctrl-C and files changed during a run
# The command is held inside a run by a pipe this script has not finished
# writing (or has not opened for reading), so nothing here depends on timing.
awaited() { for _ in $(seq 200); do eval "$1" && return 0; sleep 0.05; done; fail "waited in vain: $1"; }
head -c 100000 text > part
# incompressible, and past one 128 KiB read: the real command opens its output
# only once a read of that size has come back
"$BIN" -q -c noise > whole.zst; head -c 200000 whole.zst > cut.zst

# $1 command, $2 directory, $3 pipe, $4 file fed to it, $5 expression true once
# the run is inside, $6 what to do then, rest: arguments. Job control, so that
# SIGINT is not ignored in the background.
held() {
    local bin="$1" dir="$2" pipe="$3" feed="$4" ready="$5" meanwhile="$6"
    shift 6
    (
        cd "$dir"
        set -m
        "$bin" "$@" > stdout 2> stderr < /dev/null & pid=$!
        exec 7> "$pipe"
        cat "$feed" >&7
        awaited "$ready"
        eval "$meanwhile"
        exec 7>&-
        rc=0; wait "$pid" 2>/dev/null || rc=$?
        echo "rc=$rc" > rc
    ) 2>/dev/null
}
listing() { (cd "$1" && find . -mindepth 1 ! -name stderr -printf '%p %y\n' | sort && cat rc); }

# Ctrl-C: $1 name, $2 pipe, $3 file fed, $4 output to wait for, rest: arguments
interrupted() {
    local name="$1" pipe="$2" feed="$3" out="$4"
    shift 4
    mkdir "int-$name"; mkfifo "int-$name/$pipe"; cp text "int-$name/first"
    held "$BIN" "int-$name" "$pipe" "$WORK/$feed" "[ -e $out ]" 'sleep 0.2; kill -INT $pid' "$@"
}
interrupted c in "part" in.zst -q in
[ "$(cat int-c/rc)" = rc=2 ] && [ ! -e int-c/in.zst ] || fail "Ctrl-C left a partial compressed file"
interrupted o in "part" out -q in -o out
[ "$(cat int-o/rc)" = rc=2 ] && [ ! -e int-o/out ] || fail "Ctrl-C left a partial -o file"
interrupted d in.zst cut.zst in -q -d in.zst
[ "$(cat int-d/rc)" = rc=2 ] && [ ! -e int-d/in ] || fail "Ctrl-C left a partial decompressed file"
interrupted m in "part" in.zst -q first in
[ "$(cat int-m/rc)" = rc=2 ] && [ -f int-m/first.zst ] && [ -f int-m/first ] && [ ! -e int-m/in.zst ] || fail "Ctrl-C with several inputs"
interrupted s in "part" all -q -f first in -o all
[ -f int-s/all ] || fail "Ctrl-C removed a shared output"
interrupted p in "part" stdout -q -c in
[ -f int-p/stdout ] || fail "Ctrl-C with stdout"
ok; ok; ok; ok; ok; ok

# the output's directory moved away, another or a link put in its place
# $1 name, $2 how the place is taken, $3 pipe, $4 file fed, rest: arguments
moved() {
    local name="$1" swap="$2" pipe="$3" feed="$4"
    shift 4
    mkdir -p "mv-$name/d" "mv-$name/other"; mkfifo "mv-$name/$pipe"; echo decoy > "mv-$name/other/out"
    held "$BIN" "mv-$name" "$pipe" "$WORK/$feed" '[ -e d/out ]' "mv d moved; $swap" "$@"
}
moved dir 'mkdir d; cp other/out d/out' in part -q in -o d/out
[ "$(cat mv-dir/rc)" = rc=0 ] && "$BIN" -q -d -c mv-dir/moved/out | cmp -s - part && [ "$(cat mv-dir/d/out)" = decoy ] || fail "a moved output directory"
moved link 'ln -s other d' in part -q in -o d/out
[ "$(cat mv-link/rc)" = rc=0 ] && "$BIN" -q -d -c mv-link/moved/out | cmp -s - part && [ "$(cat mv-link/other/out)" = decoy ] || fail "a link in place of the output directory"
moved fail 'mkdir d; cp other/out d/out' in.zst cut.zst -q -d in.zst -o d/out
[ "$(cat mv-fail/rc)" = rc=1 ] && [ ! -e mv-fail/moved/out ] && [ "$(cat mv-fail/d/out)" = decoy ] || fail "a failed run removed the wrong file"
ok; ok; ok

# --rm, the source replaced while the run waits for the output pipe's reader
replaced() { # $1 command, $2 directory
    mkdir "$2"; cp text "$2/src"; mkfifo "$2/pipe"
    (
        cd "$2"
        "$1" -q --rm src -o pipe 2> stderr < /dev/null & pid=$!
        awaited "ls -l /proc/$pid/fd 2>/dev/null | grep -q '/$2/src\$'"
        echo replacement > new; mv new src
        cat pipe > got
        rc=0; wait "$pid" || rc=$?
        echo "rc=$rc" > rc
    )
}
replaced "$BIN" rm-ours
[ "$(cat rm-ours/src)" = replacement ] && "$BIN" -q -d -c rm-ours/got | cmp -s - text || fail "--rm removed a replaced source"
ok

# ------------------------------------------------ parity with the real command
REF="${ZSTD_REF:-$(command -v zstd || true)}"
if [ -n "$REF" ] && [ "$(readlink -f "$REF")" != "$(readlink -f "$BIN")" ] && [ "$("$REF" -qV 2>/dev/null)" = "1.6.0" ]; then
    for f in text noise exact128k empty; do
        for opt in -1 -3 -9 -19 --fast=4 "-3 -T2" "-3 --single-thread" "-6 --long" "-3 --no-check" "-3 --rsyncable" "-3 -B600K" "-3 --no-content-size"; do
            # shellcheck disable=SC2086
            "$REF" -q -c $opt "$f" > r.zst
            # shellcheck disable=SC2086
            "$BIN" -q -c $opt "$f" > o.zst
            cmp -s r.zst o.zst || fail "frame differs from zstd 1.6.0 for $f $opt"
            ok
        done
        "$REF" -q -c -3 < "$f" > r.zst
        "$BIN" -q -c -3 < "$f" > o.zst
        cmp -s r.zst o.zst || fail "frame from stdin differs from zstd 1.6.0 for $f"
        ok
    done
    # messages: the same text on stderr, and the same exit code
    same() {
        local want got rw rg
        # shellcheck disable=SC2086
        want="$(cd ref && eval "$1" 2>&1 >/dev/null </dev/null; echo "rc=$?")" || true
        # shellcheck disable=SC2086
        got="$(cd ours && eval "${1//\$REF/\$BIN}" 2>&1 >/dev/null </dev/null; echo "rc=$?")" || true
        [ "$want" = "$got" ] || { printf 'want:\n%s\ngot:\n%s\n' "$want" "$got" >&2; fail "messages differ for: $1"; }
        ok
    }
    for d in ref ours; do mkdir "$d"; cp text "$d/t"; "$REF" -q -19 text -o "$d/t19.zst"; cp text "$d/plain.zst"; done
    same '"$REF" t'
    same '"$REF" t'                       # already exists, not overwritten
    same '"$REF" -d t19.zst -o back'
    same '"$REF" -d plain.zst -o back2'  # not a zstd frame
    same '"$REF" nosuch'
    same '"$REF" --bogus'
    same '"$REF" -t t19.zst'
    (cd ref && "$REF" -l t19.zst plain.zst > ../list.ref 2>&1 || true)
    (cd ours && "$BIN" -l t19.zst plain.zst > ../list.ours 2>&1 || true)
    cmp -s list.ref list.ours || { diff list.ref list.ours >&2 || true; fail "--list output differs"; }
    ok
    # -b: the same sizes and ratios (the speeds are measurements)
    cols() { awk '/^-/ { print $1, $2, $3, $NF }'; }
    "$REF" -q -i0 -b1 -e3 -B64K text | cols > bench.ref
    "$BIN" -q -i0 -b1 -e3 -B64K text | cols > bench.ours
    [ -s bench.ref ] && cmp -s bench.ref bench.ours || { diff bench.ref bench.ours >&2 || true; fail "-b sizes differ from zstd 1.6.0"; }
    ok
    # the stage-2 options: patches, parameters, dictionaries, directories
    "$REF" -q --patch-from=text text2 -o p.ref; "$BIN" -q -f --patch-from=text text2 -o p.ours
    cmp -s p.ref p.ours || fail "--patch-from frame differs from zstd 1.6.0"
    "$REF" -q -c --zstd=wlog=18,strat=4,ovlog=3 -T2 text > r.zst; "$BIN" -q -c --zstd=wlog=18,strat=4,ovlog=3 -T2 text > o.zst
    cmp -s r.zst o.zst || fail "--zstd= frame differs from zstd 1.6.0"
    "$REF" -q --train-cover=d=8,steps=4 -r samples -o dict.ref --maxdict=8K -T1; "$BIN" -q --train-cover=d=8,steps=4 -r samples -o dict.ours --maxdict=8K -T1
    cmp -s dict.ref dict.ours || fail "trained dictionary differs from zstd 1.6.0"
    "$REF" -q -c -r tree > r.zst; "$BIN" -q -c -r tree > o.zst
    cmp -s r.zst o.zst || fail "-r -c output differs from zstd 1.6.0"
    for d in ref ours; do cp -r samples "$d/"; done
    same '"$REF" --show-default-cparams -19 -c t'
    same '"$REF" --train -r samples -o d --maxdict=8K -T1'
    same '"$REF" --zstd=strat=10 t -o x'
    same '"$REF" --patch-from=t -D t t19.zst'
    same '"$REF" --adapt --single-thread t'
    same '"$REF" --adapt=min=5,max=3 t'
    # --adapt held at one level: the frame no longer depends on timing
    "$REF" -q -c --adapt=min=5,max=5 -T2 big > r.zst; "$BIN" -q -c --adapt=min=5,max=5 -T2 big > o.zst
    cmp -s r.zst o.zst || fail "--adapt=min=5,max=5 frame differs from zstd 1.6.0"
    for p in "" -P50; do
        # shellcheck disable=SC2086
        "$REF" -q -i0 -b1 -B100K $p | cols > syn.ref
        # shellcheck disable=SC2086
        "$BIN" -q -i0 -b1 -B100K $p | cols > syn.ours
        [ -s syn.ref ] && cmp -s syn.ref syn.ours || { diff syn.ref syn.ours >&2 || true; fail "-b $p (synthetic) sizes differ from zstd 1.6.0"; }
    done
    # the progress counter's numbers (ZSTD_getFrameProgression), every
    # update shown at -vvvv, single-threaded for determinism
    prog() { "$1" -vvvv --progress --single-thread -c text 2>&1 >/dev/null | tr '\r' '\n' | grep 'Buffered:'; }
    [ "$(prog "$REF")" = "$(prog "$BIN")" ] || fail "progress numbers differ from zstd 1.6.0"
    ok; ok; ok; ok; ok; ok; ok; ok
    # 1.6.0: long-distance frames, --jobsize, an empty patch source
    for opt in "-3 --long=27" "-19 --long" "-6 -T2 --jobsize=1M"; do
        # shellcheck disable=SC2086
        "$REF" -q -c $opt big > r.zst; "$BIN" -q -c $opt big > o.zst
        cmp -s r.zst o.zst || fail "frame differs from zstd 1.6.0 for big $opt"
        ok
    done
    "$REF" -q -c --patch-from=nothing text > r.zst; "$BIN" -q -c --patch-from=nothing text > o.zst
    cmp -s r.zst o.zst || fail "--patch-from of an empty file differs from zstd 1.6.0"
    # the help, less what this port does not have (the other formats are a
    # build option of the real command too) and the line naming the author
    help() { "$1" -H | grep -Ev -e '^\*\*\*|--trace|--train-legacy|--format=(gzip|xz|lzma|lz4) '; }
    diff <(help "$REF") <(help "$BIN") >&2 || fail "-H differs from zstd 1.6.0"
    ok; ok
    for d in ref ours; do
        mkdir -p "$d/c1" "$d/c2" "$d/od"; cp text "$d/c1/x"; cp noise "$d/c2/x"
        cp "$d/t19.zst" "$d/c1/y.tar.zst"; cp "$d/t19.zst" "$d/c2/y.tzst"
        ln -s planted "$d/dangling"
    done
    same '"$REF" -T2 -d t19.zst -o w1'
    same '"$REF" --threads=0 -d t19.zst -o w2'
    same '"$REF" -T1 -d t19.zst -o w3'
    same 'ZSTD_NBTHREADS=abc "$REF" t -o e1'
    same 'ZSTD_NBTHREADS=0 "$REF" -v --single-thread t -o e2 2>&1 | grep -c Note'
    same '"$REF" --jobsize=1M --single-thread t -o j1'
    same '"$REF" --jobsize=12q t'
    same '"$REF" --adapt=min=3,max=99 -T2 t -o ad1'
    same '"$REF" --adapt=min=3000000000 t'
    same '"$REF" -20 t -o l20'
    same '"$REF" --output-dir-flat od c1/x c2/x'
    same '"$REF" -d --output-dir-flat od c1/y.tar.zst c2/y.tzst'
    same '"$REF" -d t19.zst -o dangling'
    same '"$REF" -d -f t19.zst -o dangling'
    same '"$REF" <(cat t)'
    for d in ref ours; do [ ! -e "$d/planted" ] || fail "$d: wrote through a dangling link"; done
    (cd ref && "$REF" -l ../short.zst > ../list.ref 2>&1; echo "rc=$?" >> ../list.ref) || true
    (cd ours && "$BIN" -l ../short.zst > ../list.ours 2>&1; echo "rc=$?" >> ../list.ours) || true
    cmp -s list.ref list.ours || { diff list.ref list.ours >&2 || true; fail "--list of a short skippable frame differs"; }
    # -b: 1 thread by default, and the thread count said when above 1
    "$REF" -i0 -b1 -T2 text 2>&1 | tr '\r' '\n' | grep -c 'using 2 threads' > t.ref
    "$BIN" -i0 -b1 -T2 text 2>&1 | tr '\r' '\n' | grep -c 'using 2 threads' > t.ours
    cmp -s t.ref t.ours || fail "-b -T2 message differs"
    "$REF" -q -i0 -b1 --split=64K text | cols > bench.ref; "$BIN" -q -i0 -b1 --split=64K text | cols > bench.ours
    [ -s bench.ref ] && cmp -s bench.ref bench.ours || fail "-b --split sizes differ from zstd 1.6.0"
    ok; ok; ok
    # Ctrl-C and the changed files, the same scenarios with the real command
    ours="$BIN"; BIN="$REF"
    mkdir real; cp part cut.zst text real/
    (
        cd real
        WORK="$PWD"
        interrupted c in part in.zst -q in
        interrupted o in part out -q in -o out
        interrupted d in.zst cut.zst in -q -d in.zst
        interrupted m in part in.zst -q first in
        interrupted s in part all -q -f first in -o all
        interrupted p in part stdout -q -c in
        moved dir 'mkdir d; cp other/out d/out' in part -q in -o d/out
        moved link 'ln -s other d' in part -q in -o d/out
        moved fail 'mkdir d; cp other/out d/out' in.zst cut.zst -q -d in.zst -o d/out
        replaced "$REF" rm-ours
    )
    BIN="$ours"
    for d in int-c int-o int-d int-m int-s int-p mv-dir mv-link mv-fail rm-ours; do
        cmp -s <(listing "real/$d") <(listing "$d") || { diff <(listing "real/$d") <(listing "$d") >&2 || true; fail "$d: files or exit code differ from zstd 1.6.0"; }
        ok
    done
    for d in mv-fail rm-ours; do
        diff "real/$d/stderr" "$d/stderr" >&2 || fail "$d: messages differ from zstd 1.6.0"
        ok
    done
    echo "smoke: parity with $REF (1.6.0) checked"
else
    echo "smoke: no zstd 1.6.0 on PATH — parity with the real command NOT checked (round trips and verdicts only)"
fi

echo "smoke: OK ($checks checks)"
