#!/usr/bin/env bash
# Build every example-apps/ project — against this working tree, or through the
# pin the way a person who downloads the directory does.
#
# THE RULE, in one place, because three files used to state it three ways:
#
#   An app's source is written against THIS TREE. Its manifest pins the last
#   dated tag, and that pin exists for the downloader, not for us: a tag is the
#   only ref carrying the all-lanes-green claim, so it is the only thing worth
#   handing a stranger. Cutting a tag rewrites the pin and commits that rewrite
#   INSIDE the tag, so a copy taken from tag T is built against T. A tag from the
#   scheduled run keeps that commit under the tag alone, so on `main` the pins and
#   the READMEs stay at the last tag cut by hand: consistent with each other, which
#   is all the check below asks, and old, which nothing here minds.
#
# Two modes, and they answer different questions:
#
#   (default)  `zig build --fork=../..` — substitute this working tree for the
#              pinned dependency. Answers: did this commit break a published API
#              that a real consumer reaches through the package manager? Cheap,
#              no network, runs on every CI run.
#
#   --pinned   build from the manifest as written: fetch by URL and hash, and
#              compile the exported package. Answers: does the artifact the
#              customer actually downloads build? This is the only check that
#              goes through `.paths`, so it is the only one that can notice the
#              package omitting a file the apps need, or the manifests' hash
#              not being the package's (`check-package` covers LICENSE, NOTICE
#              and the apps' entries by name and nothing else).
#
#              FAIL-CLOSED: refuses to run unless every pinned tag resolves to
#              HEAD. That is true on a tag ref and nowhere else. Off a tag it
#              would silently become a two-version skew check — a comparison we
#              deliberately do not make, because for a standardised protocol the
#              live interop tests against a foreign implementation dominate it,
#              and for anything else our own previous version is a weak oracle.
#
#   scripts/check-apps.sh            # every app, against the tree
#   scripts/check-apps.sh ssh-demo   # just one
#   scripts/check-apps.sh --run      # build, then RUN each app's smoke.sh
#   scripts/check-apps.sh --pinned   # every app, through its pin (tag refs only)
#   scripts/check-apps.sh --run --stamps -Dcpu=x86_64_v3+aes+pclmul
#                                    # only apps with no green stamp; `-D…` go to every build
#
# ⭐ `--stamps` (2026-09-18): an app runs only when it has no green stamp at its
# current fingerprint -- its own files, the fingerprints of the zig-libs modules
# its build.zig imports (each already folds in its dependencies and the build
# machinery), and this script. Same file and format as scripts/test.sh's module
# stamps (`ZIGLIBS_STAMPS`, default `.stamps.local.tsv`), lane `apps` or
# `apps-run` plus the zig arguments and the host. Every check above the builds
# still covers every app. Not with `--pinned`, which is a tag's question.
#
# ⭐ `--run` is the difference between "it compiles" and "it works". The gate
# over `modules/<m>/example/` used to only compile too, and the day it started
# running them, one pass found 22 that did not work. These are whole programs
# with sockets and key files, so the same gap is wider here, not narrower.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$REPO_ROOT"

PINNED=0
RUN=0
STAMPS=0
ARGS=()
ZARGS=()
for a in "$@"; do
    case "$a" in
        --pinned) PINNED=1 ;;
        --run) RUN=1 ;;
        --stamps) STAMPS=1 ;;
        -D*) ZARGS+=("$a") ;;
        -*) echo "check-apps: unknown option '$a'" >&2; exit 2 ;;
        *) ARGS+=("$a") ;;
    esac
done

mapfile -t DECLARED < <(zig build app-list 2>/dev/null)
if [ ${#DECLARED[@]} -eq 0 ]; then
    echo "check-apps: 'zig build app-list' named no apps — refusing to pass vacuously" >&2
    exit 2
fi

# Declaration vs tree, both ways: an app nobody declared is never built, and a
# declaration whose directory is gone is a claim about nothing.
fail=0
for a in "${DECLARED[@]}"; do
    [ -d "example-apps/$a" ] || { echo "check-apps: build.zig declares app '$a' but example-apps/$a does not exist" >&2; fail=1; }
done
for d in example-apps/*/; do
    [ -d "$d" ] || continue
    n="$(basename "$d")"
    found=0
    for a in "${DECLARED[@]}"; do [ "$a" = "$n" ] && found=1; done
    [ $found -eq 1 ] || { echo "check-apps: example-apps/$n exists but build.zig's example_apps does not list it — it would never be built" >&2; fail=1; }
done
[ $fail -eq 0 ] || exit 1

# The collection's own README carries the catalogue of apps, and it is the first
# page anyone reads. It is hand-written, so it drifts in the direction that
# matters: an app nobody listed is an app nobody finds. `http-service` was
# missing from it for its whole first day, and every other check here was green.
for d in example-apps/*/; do
    [ -d "$d" ] || continue
    n="$(basename "$d")"
    grep -q "]($n/)" example-apps/README.md || {
        echo "check-apps: example-apps/README.md's table does not link example-apps/$n/ — an app nobody lists is an app nobody finds" >&2
        fail=1
    }
done
[ $fail -eq 0 ] || exit 1

# Every app ships a `smoke.sh` that runs it. Required unconditionally, not just
# under `--run`: an app whose only proof is that it compiles is exactly the
# state this directory was in before, and a missing script would otherwise be
# discovered as "nothing ran" — which reads identical to "everything passed".
for d in example-apps/*/; do
    [ -d "$d" ] || continue
    n="$(basename "$d")"
    if [ ! -f "$d/smoke.sh" ]; then
        echo "check-apps: example-apps/$n has no smoke.sh — an app that is only compiled is not an app that works" >&2
        fail=1
    elif [ ! -x "$d/smoke.sh" ]; then
        echo "check-apps: example-apps/$n/smoke.sh is not executable" >&2
        fail=1
    fi
done
[ $fail -eq 0 ] || exit 1

# The app README tells a newcomer how to download that one directory, so it
# spells the tag out in a URL -- a second place the same fact lives. Keep the
# two from drifting: every dated tag the README names must be the tag its own
# manifest pins. Cutting a tag rewrites both together (scripts/lib/tag-lib.sh).
for d in example-apps/*/; do
    [ -d "$d" ] || continue
    n="$(basename "$d")"
    [ -f "$d/README.md" ] || { echo "check-apps: example-apps/$n has no README.md -- the download instructions are the point of the directory" >&2; fail=1; continue; }
    pin="$(sed -n 's|.*zig-libs#\([0-9][-0-9.]*\)".*|\1|p' "$d/build.zig.zon" | head -1)"
    [ -n "$pin" ] || continue   # pinned to a commit or a branch, not a tag
    # Match the tag only where the README uses it AS a tag — after `tags/`,
    # `zig-libs-`, or `-b `. A bare `grep` for any date also caught prose like
    # "publishes 2026-08-24 19:35:15 UTC", which is an illustrative timestamp,
    # not a pin, and would have gone red the first time the pin advanced past
    # that date. The `(\.[0-9]+)?` also lets it read a same-day `.N` tag, which
    # the old pattern truncated.
    while read -r found; do
        [ "$found" = "$pin" ] && continue
        echo "check-apps: example-apps/$n/README.md names tag '$found' but build.zig.zon pins '$pin'" >&2
        fail=1
    done < <(grep -oE '(tags/|zig-libs-|-b )20[0-9]{2}-[0-9]{2}-[0-9]{2}(\.[0-9]+)?' "$d/README.md" | sed -E 's#^(tags/|zig-libs-|-b )##' | sort -u)
done
[ $fail -eq 0 ] || exit 1

WANT=("${ARGS[@]}")
[ ${#WANT[@]} -eq 0 ] && WANT=("${DECLARED[@]}")

# --pinned only says something where the pin and the commit under test are the
# same content. Prove that here rather than trusting the caller's ref: a guard
# over our own build must be fail-closed, or the first thing it does when the
# assumption breaks is pass.
if [ "$PINNED" = 1 ]; then
    head_sha="$(git rev-parse HEAD)"
    for n in "${WANT[@]}"; do
        z="example-apps/$n/build.zig.zon"
        pin="$(sed -n 's|.*zig-libs#\([0-9][-0-9.]*\)".*|\1|p' "$z" | head -1)"
        if [ -z "$pin" ]; then
            echo "check-apps: --pinned: example-apps/$n does not pin a dated tag — nothing to verify against" >&2
            exit 2
        fi
        pin_sha="$(git rev-parse -q --verify "refs/tags/$pin^{commit}" 2>/dev/null || true)"
        if [ -z "$pin_sha" ]; then
            echo "check-apps: --pinned: tag '$pin' (pinned by $n) does not exist here — fetch tags, or you are not on a tag ref" >&2
            exit 2
        fi
        if [ "$pin_sha" != "$head_sha" ]; then
            echo "check-apps: --pinned: $n pins '$pin' = $pin_sha, but HEAD is $head_sha." >&2
            echo "            This mode is for a TAG REF, where the pin and the commit under test" >&2
            echo "            are the same content and the build therefore says something about" >&2
            echo "            THIS commit's package export. Anywhere else it compares two" >&2
            echo "            versions, which is a check this repository deliberately does not" >&2
            echo "            make. Refusing rather than reporting on the wrong question." >&2
            exit 2
        fi
    done
fi

# ── stamps ─────────────────────────────────────────────────────────────────
STAMPS_FILE="${ZIGLIBS_STAMPS:-.stamps.local.tsv}"
STAMPS_KEEP=8
APP_FPS=""   # `app<TAB>fingerprint`, taken BEFORE anything is built
if [ "$STAMPS" = 1 ]; then
    if [ "$PINNED" = 1 ]; then
        echo "check-apps: --stamps with --pinned: a tag's question is asked in full, refusing" >&2
        exit 2
    fi
    source "$SCRIPT_DIR/lib/stamps-key.sh"
    lane="apps$([ "$RUN" = 1 ] && echo -run)${ZARGS[*]:+ ${ZARGS[*]}} $(uname -m) $(host_key "${ZARGS[@]}")"
    fp_tsv="$(zig build module-fingerprints)" || { echo "check-apps: 'zig build module-fingerprints' failed -- refusing to guess what is proven" >&2; exit 1; }
    harness="$(sha256sum "$SCRIPT_DIR/check-apps.sh" | cut -c1-64)"
    for n in "${WANT[@]}"; do
        [ -d "example-apps/$n" ] || { echo "check-apps: no such app '$n'" >&2; exit 2; }
        mods="$(grep -o 'zig_libs\.module("[^"]*")' "example-apps/$n/build.zig" | sed 's/.*("\(.*\)")/\1/' | LC_ALL=C sort -u)"
        [ -n "$mods" ] || { echo "check-apps: example-apps/$n/build.zig imports no zig_libs module -- cannot fingerprint it" >&2; exit 1; }
        fp="$(
            git ls-files -z --cached --others --exclude-standard "example-apps/$n" | LC_ALL=C sort -z | xargs -0 sha256sum
            for m in $mods; do
                mfp="$(awk -F'\t' -v m="$m" '$1 == m { print $2 }' <<< "$fp_tsv")"
                [ -n "$mfp" ] || { echo "check-apps: $n imports '$m', which has no fingerprint" >&2; exit 1; }
                printf 'module %s %s\n' "$m" "$mfp"
            done
            printf 'harness %s\n' "$harness"
        )" || exit 1
        APP_FPS="$APP_FPS$n	$(printf '%s' "$fp" | sha256sum | cut -c1-32)
"
    done
    todo=()
    for n in "${WANT[@]}"; do
        fp="$(awk -F'\t' -v n="$n" '$1 == n { print $2 }' <<< "$APP_FPS")"
        if [ "${ZIGLIBS_IGNORE_STAMPS:-0}" != 1 ] && [ -f "$STAMPS_FILE" ] &&
            awk -F'\t' -v n="$n" -v l="$lane" -v f="$fp" '$1 == n && $2 == l && $3 == f { found = 1 } END { exit !found }' "$STAMPS_FILE"; then
            continue
        fi
        todo+=("$n")
    done
    echo "check-apps: ${#todo[@]} of ${#WANT[@]} app(s) have no green stamp for '$lane'${todo[*]:+: ${todo[*]}}"
    WANT=("${todo[@]}")
fi

# Records every app of WANT green in the lane, from the fingerprints taken
# before the builds. Same shape as test.sh's stamps_record: newest STAMPS_KEEP
# fingerprints per (app, lane).
stamps_record_apps() {
    [ "$STAMPS" = 1 ] && [ ${#WANT[@]} -gt 0 ] || return 0
    local now tmp
    now="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    tmp="$(mktemp "${STAMPS_FILE}.XXXXXX")"
    {
        [ -f "$STAMPS_FILE" ] && cat "$STAMPS_FILE"
        printf '%s' "$APP_FPS" | awk -F'\t' -v OFS='\t' -v want=" ${WANT[*]} " -v lane="$lane" -v now="$now" \
            'index(want, " " $1 " ") { print $1, lane, $2, now }'
    } | LC_ALL=C sort -t$'\t' -k1,1 -k2,2 -k4,4r |
        awk -F'\t' -v keep="$STAMPS_KEEP" '{ k = $1 FS $2; if (seen[k FS $3]++) next; if (++c[k] > keep) next; print }' |
        LC_ALL=C sort > "$tmp"
    mv "$tmp" "$STAMPS_FILE"
    echo "check-apps: ${#WANT[@]} app(s) recorded green for '$lane' in $STAMPS_FILE"
}

for n in "${WANT[@]}"; do
    [ -d "example-apps/$n" ] || { echo "check-apps: no such app '$n'" >&2; exit 2; }
done
if [ "$PINNED" = 1 ]; then
    for n in "${WANT[@]}"; do
        echo "check-apps: building $n through its pin (fetch by URL + hash)"
        ( cd "example-apps/$n" && "$SCRIPT_DIR/lib/capped" zig build ) || {
            echo "check-apps: $n FAILED to build through its pin." >&2
            echo "            The pin resolves to this very commit, so the source is not what" >&2
            echo "            broke — the package export is. Suspect build.zig.zon's .paths" >&2
            echo "            omitting something the apps import, or the pinned hash no longer" >&2
            echo "            matching the tag's tree. This is the path a downloader takes, so" >&2
            echo "            red here means a stranger cannot build what we published." >&2
            exit 1
        }
    done
else
    # In parallel on CI: run 41580389678 built 5 apps one after another in 5.4
    # min on a 4-CPU runner, and the push lane's limit is 5 min for everything.
    # One at a time elsewhere, because a developer's machine has a shared memory
    # budget. Every app finishes before the verdict, so a red one hides no other.
    APP_JOBS="${ZIGLIBS_APP_JOBS:-$([ -n "${CI:-}" ] && echo 4 || echo 1)}"
    APP_LOGS="$(mktemp -d)"
    for n in "${WANT[@]}"; do
        while [ "$(jobs -rp | wc -l)" -ge "$APP_JOBS" ]; do wait -n || true; done
        echo "check-apps: building $n against the working tree"
        (
            rc=0
            ( cd "example-apps/$n" && "$SCRIPT_DIR/lib/capped" zig build --fork=../.. ${ZARGS[@]+"${ZARGS[@]}"} ) \
                > "$APP_LOGS/$n.log" 2>&1 || rc=$?
            echo "$rc" > "$APP_LOGS/$n.rc"
        ) &
    done
    wait
    APP_FAILED=0
    for n in "${WANT[@]}"; do
        cat "$APP_LOGS/$n.log"
        [ "$(cat "$APP_LOGS/$n.rc" 2>/dev/null)" = 0 ] && continue
        APP_FAILED=1
        echo "check-apps: $n FAILED to build against this commit." >&2
        echo "            This build used --fork, i.e. THIS working tree, not the tag the app" >&2
        echo "            pins — and the app's source is written against the tree, so the pin" >&2
        echo "            is not what failed. What broke is a published API this commit" >&2
        echo "            changed, and a consumer would meet it one release later." >&2
    done
    for f in "$APP_LOGS"/*; do [ -e "$f" ] && rm -- "$f"; done
    rmdir "$APP_LOGS"
    [ "$APP_FAILED" = 0 ] || exit 1
fi
if [ "$PINNED" = 1 ]; then
    echo "check-apps: ${#WANT[@]} app(s) built through their pins"
else
    echo "check-apps: ${#WANT[@]} app(s) built against the working tree"
fi

# ── running them ──────────────────────────────────────────────────────────
#
# Deliberately AFTER every build: a red smoke test on app one should not hide
# a compile error in app three, and the builds are the cheaper half.
#
# Not combined with `--pinned`, which is about the package export rather than
# about behaviour — the binaries are the same content on a tag ref, so running
# them twice would buy nothing.
#
# ⭐ TWICE, in ReleaseSafe and then in ReleaseFast, because the difference
# between them is a defect class this repository has already shipped: a
# `std.debug.assert` is COMPILED OUT of ReleaseFast, so a fail-open guard is
# invisible in every safe-mode run and only lets the bad thing through in the
# mode a consumer is most likely to build. That is not hypothetical here — a
# public `reset` guarded that way put two headers on the wire. The module lanes
# test three optimize modes; until now the apps tested one.
if [ "$RUN" = 1 ]; then
    for n in "${WANT[@]}"; do
        for mode in ReleaseSafe ReleaseFast; do
            # ReleaseSafe is what the app's own build.zig prefers, so the first
            # pass reuses the binary the build stage already produced.
            if [ "$mode" != ReleaseSafe ]; then
                echo "check-apps: rebuilding $n as $mode"
                ( cd "example-apps/$n" && "$SCRIPT_DIR/lib/capped" zig build --fork=../.. ${ZARGS[@]+"${ZARGS[@]}"} "-Doptimize=$mode" ) || {
                    echo "check-apps: $n FAILED to build as $mode." >&2
                    exit 1
                }
            fi
            echo "check-apps: running example-apps/$n/smoke.sh ($mode)"
            # Capped like the builds: a smoke test RUNS the app, and an app
            # that allocates without bound is the same OOM as a runaway
            # compile — the kernel picks its victim by size, so the process
            # that dies is the editor, not this one.
            if ! ( cd "example-apps/$n" && "$SCRIPT_DIR/lib/capped" ./smoke.sh ); then
                echo "check-apps: $n's smoke test FAILED in $mode — the app builds but does not work." >&2
                exit 1
            fi
        done
        # Leave the tree as it was found: the last build above is ReleaseFast,
        # and a developer who runs this then runs the binary by hand should get
        # the mode the app's own build.zig chooses. Non-fatal (the gate has
        # already passed), but SAY SO if it fails rather than silently leaving
        # the tree in ReleaseFast.
        ( cd "example-apps/$n" && "$SCRIPT_DIR/lib/capped" zig build --fork=../.. ${ZARGS[@]+"${ZARGS[@]}"} >/dev/null ) \
            || echo "check-apps: warning: could not restore example-apps/$n to its default build mode (tree left in ReleaseFast)" >&2
    done
    echo "check-apps: ${#WANT[@]} app(s) ran their smoke tests in ReleaseSafe and ReleaseFast"
fi
stamps_record_apps
