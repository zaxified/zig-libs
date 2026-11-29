#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
#
# libpq-bump.sh <new-tag> — move `pg`'s libpq pin to another PostgreSQL release
# (a minor release such as REL_19_1, or a major such as REL_20_0), as far as a
# machine can:
#
#   0. pull `postgres:<version>` and refuse, before changing anything, an image
#      whose libpq5 is not that version (PGDG ships the newest libpq everywhere),
#   1. fetch the tag into tools/pg-upstream/ (gitignored, outside modules/:
#      check-copyleft walks module dirs; a sparse, blobless clone of the
#      libpq-relevant paths only),
#   2. print the upstream commits that touched those paths since the current
#      pin, and the release notes' "Libpq" section, for review (printed, never
#      copied into the repository),
#   3. append each commit to src/libpq_sync.zig as `.open`,
#   4. record the image's multi-architecture index digest in
#      tools/interop.zig and scripts/lib/ci-environment.sh,
#   5. rewrite the pin (`libpq_version`, `libpq_tag`, `libpq_commit`) in
#      src/root.zig,
#   6. regenerate the reference tables (`zig build interop-pg -- --capture`).
#
# What stays for a person or an agent afterwards, and is gated:
#   - every `.open` entry in src/libpq_sync.zig is resolved (`ported` or
#     `not_applicable` with a reason) — "no upstream commit is left open";
#   - src/coverage.zig names every new export and connection option the new
#     tables show, and drops the removed ones — the two coverage tests;
#   - `scripts/modtest pg` and `zig build interop-pg` are green.
#
# Run from the repository root, through the shared budget:
#     hw run --name pg-bump -- modules/pg/tools/libpq-bump.sh REL_19_1
set -euo pipefail

new_tag="${1:?usage: libpq-bump.sh <new-tag, e.g. REL_19_1>}"
[[ "$new_tag" =~ ^REL_([0-9]+)_([0-9]+)$ ]] || { echo "libpq-bump: tag must look like REL_<major>_<minor>" >&2; exit 2; }
major="${BASH_REMATCH[1]}"; minor="${BASH_REMATCH[2]}"
new_version="$major.$minor"

mod=modules/pg
root="$mod/src/root.zig"
sync="$mod/src/libpq_sync.zig"
interop="$mod/tools/interop.zig"
cienv=scripts/lib/ci-environment.sh
up=tools/pg-upstream
[[ -f "$root" ]] || { echo "libpq-bump: run from the repository root" >&2; exit 2; }

old_tag="$(sed -n 's/^pub const libpq_tag = "\(REL_[0-9_]*\)";$/\1/p' "$root")"
[[ -n "$old_tag" ]] || { echo "libpq-bump: no libpq_tag in $root" >&2; exit 1; }
[[ "$old_tag" != "$new_tag" ]] || { echo "libpq-bump: already pinned to $new_tag" >&2; exit 1; }

# The paths libpq is built from, plus the release notes.
paths=(src/interfaces/libpq src/interfaces/libpq-oauth src/include/libpq src/common src/include/common src/include/mb src/include/postgres_ext.h)

echo "── 0. image postgres:$new_version"
podman pull -q "docker.io/library/postgres:$new_version" >/dev/null
# The official images take libpq5 from PGDG, which ships the NEWEST major for
# every server version (postgres:18.7 carried libpq 19.0 on 2026-11-29). The
# oracle observes the image's libpq, so it must be the new pin, or nothing
# below may change.
image_libpq="$(podman run --rm --network none --entrypoint dpkg-query "docker.io/library/postgres:$new_version" -W -f '${Version}' libpq5)"
if [[ "${image_libpq%%-*}" != "$new_version" ]]; then
    echo "libpq-bump: postgres:$new_version carries libpq5 $image_libpq, not $new_version — no image of that libpq to observe; nothing was changed" >&2
    exit 1
fi
echo "── 1. upstream $old_tag → $new_tag"
if [[ ! -d "$up/.git" ]]; then
    git init -q "$up"
    git -C "$up" remote add origin https://github.com/postgres/postgres.git
fi
# Shallow and blobless: the old tag's commit, then the new tag's history down to
# what the old tag already contains. Enough for `old..new -- paths`.
git -C "$up" fetch -q --filter=blob:none --depth=1 origin "refs/tags/$old_tag:refs/tags/$old_tag"
git -C "$up" fetch -q --filter=blob:none --shallow-exclude="$old_tag" origin "refs/tags/$new_tag:refs/tags/$new_tag"
git -C "$up" sparse-checkout set --no-cone "${paths[@]/#//}" "/doc/src/sgml/release-$major.sgml"
git -C "$up" checkout -q --detach "$new_tag"
new_commit="$(git -C "$up" rev-parse "$new_tag^{commit}")"

echo "── 2. commits touching libpq's paths (review each; resolve it in $sync)"
mapfile -t commits < <(git -C "$up" log --format='%H' "$old_tag..$new_tag" -- "${paths[@]}")
git -C "$up" log --format='   %h %ad %s' --date=short "$old_tag..$new_tag" -- "${paths[@]}"
echo "   (${#commits[@]} commits)"
notes="$up/doc/src/sgml/release-$major.sgml"
if [[ -f "$notes" ]]; then
    echo "── release notes, Libpq section ($notes)"
    awk '/<sect3 id="release-'"$major"'-libpq">/,/<\/sect3>/' "$notes" | sed -e 's/<[^>]*>//g' -e '/^[[:space:]]*$/d' | head -200
fi

echo "── 3. append ${#commits[@]} open entries to $sync"
if [[ ${#commits[@]} -gt 0 ]]; then
    tmp="$(mktemp)"
    {
        for c in "${commits[@]}"; do
            grep -q "\"$c\"" "$sync" && continue
            printf '    .{ .tag = "%s", .commit = "%s", .disposition = .open },\n' "$new_tag" "$c"
        done
    } >"$tmp"
    awk -v add="$tmp" '
        /^    \/\/ tools\/libpq-bump.sh appends here\.$/ { print; while ((getline l < add) > 0) print l; next }
        { print }' "$sync" >"$sync.new" && mv "$sync.new" "$sync"
    rm -f "$tmp"
fi

echo "── 4. image digest"
platform_digest="$(podman image inspect "docker.io/library/postgres:$new_version" --format '{{.Digest}}')"
index_digest="$(podman image inspect "docker.io/library/postgres:$new_version" --format '{{range .RepoDigests}}{{println .}}{{end}}' \
    | sed -n 's/^docker.io\/library\/postgres@//p' | grep -v -x "$platform_digest" | head -1)"
[[ "$index_digest" == sha256:* ]] || { echo "libpq-bump: could not find the index digest of postgres:$new_version" >&2; exit 1; }
old_digest="$(sed -n 's/^const image = "docker.io\/library\/postgres@\(sha256:[0-9a-f]*\)";$/\1/p' "$interop")"
[[ -n "$old_digest" ]] || { echo "libpq-bump: no image digest in $interop" >&2; exit 1; }
sed -i "s/$old_digest/$index_digest/g" "$interop" "$cienv"
echo "   index $index_digest (libpq5 $image_libpq)"

echo "── 5. pin"
sed -i -e "s/^pub const libpq_version = \"[0-9.]*\";/pub const libpq_version = \"$new_version\";/" \
       -e "s/^pub const libpq_tag = \"REL_[0-9_]*\";/pub const libpq_tag = \"$new_tag\";/" \
       -e "s/^pub const libpq_commit = \"[0-9a-f]*\";/pub const libpq_commit = \"$new_commit\";/" "$root"
grep -n '^pub const libpq_' "$root"

echo "── 6. reference tables"
zig build interop-pg -- --capture

cat <<EOF
── done by the machine. Still to do (each is a red gate until done):
   - resolve the open entries in $sync (git -C $up show <commit>)
   - reconcile $mod/src/coverage.zig with the new $mod/src/gen/ tables (git diff $mod/src/gen/)
   - update the version named in README.md, SPEC.md, NOTICE and meta.model_after
   - scripts/modtest pg; zig build interop-pg
EOF
