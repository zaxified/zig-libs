# SPDX-License-Identifier: MIT
#
# The foreign peer of `tools/interop.zig`: libpq's built-in OAuth device flow
# (`libpq-oauth`, PostgreSQL 19.0 as PGDG packages it) driven by `psql`, in
# the same pinned postgres image `pg` uses. Nothing is compiled: the package
# comes from the PGDG archive the image is configured for, at the version of
# the image's own `libpq5`. Build once (needs the network):
#
#   podman build -t localhost/zig-libs-libpq-oauth:19.0-2 \
#       -f modules/oauthdevice/tools/libpq-oauth.Containerfile modules/oauthdevice/tools
#
# `tools/interop.zig` checks the installed version, so an image built from
# another one is refused, not silently used.
FROM docker.io/library/postgres@sha256:4ea94de574c17f0372722806c949757050fbb1cd7648410fe45d6bba275cc00e
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends libpq-oauth=19.0-2.pgdg13+1 \
 && rm -rf /var/lib/apt/lists/*
