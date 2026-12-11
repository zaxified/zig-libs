# SPDX-License-Identifier: MIT
#
# The foreign peer of `tools/rfc5011.zig`: NLnet Labs' Unbound daemon (BSD-3-Clause, a black box) with
# `unbound-control`, run as an RFC 5011 trust-anchor tracker over a zone it serves itself (`auth-zone`).
# Debian's signed archive, frozen at snapshot 2026-12-03 (the same snapshot as the ssh and ldap images).
# libfaketime is installed for a run under an accelerated clock; the default lane does not need it
# (Unbound's own `add-holddown` / `del-holddown` / `permit-small-holddown` shrink the timeline instead).
# Build once (needs the network):
#
#   podman build -t localhost/zig-libs-unbound5011:20261203 \
#       -f modules/dnssec/tools/unbound5011.Containerfile modules/dnssec/tools
FROM docker.io/library/debian@sha256:dd324f2b5d8d63278a0ab2831193c0b2d192bc4d7f7a1879408fc51300546cdb
RUN printf '%s\n' \
      'Types: deb' \
      'URIs: http://snapshot.debian.org/archive/debian/20261203T000000Z' \
      'Suites: stable stable-updates' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' \
      '' \
      'Types: deb' \
      'URIs: http://snapshot.debian.org/archive/debian-security/20261203T000000Z' \
      'Suites: stable-security' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' \
      > /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      unbound faketime ldnsutils \
 && rm -rf /var/lib/apt/lists/*
