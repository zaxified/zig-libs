# SPDX-License-Identifier: MIT
#
# The KDC of `tools/interop.zig`'s Kerberos / GSS step: MIT krb5's `krb5kdc`,
# `kdb5_util`, `kadmin.local` and `kinit`, as Debian packages them. Nothing is
# compiled: the packages come from Debian's signed archive, frozen at the
# snapshot of the pinned base image (the same one as the LDAP fixture), so a
# rebuild gives the same versions. Build once (needs the network):
#
#   podman build -t localhost/zig-libs-pg-krb5-kdc:20261027 \
#       -f modules/pg/tools/krb5-kdc.Containerfile modules/pg/tools
#
# `tools/interop.zig` builds it when it is missing and checks `kinit --version`.
FROM docker.io/library/debian@sha256:dd324f2b5d8d63278a0ab2831193c0b2d192bc4d7f7a1879408fc51300546cdb
RUN printf '%s\n' \
      'Types: deb' \
      'URIs: http://snapshot.debian.org/archive/debian/20261027T000000Z' \
      'Suites: stable' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' \
      > /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends krb5-kdc krb5-admin-server krb5-user \
 && rm -rf /var/lib/apt/lists/* /var/lib/krb5kdc/*
