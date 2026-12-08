# SPDX-License-Identifier: MIT
#
# The foreign peer of `tools/interop.zig`: OpenLDAP's `slapd` (the server)
# and `ldapsearch` (libldap, the client libpq's LDAP lookup calls), as Debian
# packages them. Nothing is compiled: the packages come from Debian's
# signed archive, frozen at the snapshot of the pinned base image, so a
# rebuild gives the same versions. Build once (needs the network):
#
#   podman build -t localhost/zig-libs-ldap-slapd:13.7-20261027-sasl \
#       -f modules/ldap/tools/slapd.Containerfile modules/ldap/tools
#
# sasl2-bin (saslpasswd2) and the Cyrus SASL plugins (PLAIN, SCRAM-*) and sasldb
# are there for the SASL bind rows; the program writes the SASL configuration.
#
# `tools/interop.zig` checks `slapd -VV` against the version it pins, so an
# image built from another snapshot is refused, not silently used.
FROM docker.io/library/debian@sha256:dd324f2b5d8d63278a0ab2831193c0b2d192bc4d7f7a1879408fc51300546cdb
RUN printf '%s\n' \
      'Types: deb' \
      'URIs: http://snapshot.debian.org/archive/debian/20261027T000000Z' \
      'Suites: stable' \
      'Components: main' \
      'Signed-By: /usr/share/keyrings/debian-archive-keyring.pgp' \
      > /etc/apt/sources.list.d/debian.sources \
 && apt-get -o Acquire::Check-Valid-Until=false update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends slapd ldap-utils sasl2-bin libsasl2-modules libsasl2-modules-db \
 && rm -rf /var/lib/apt/lists/* /etc/ldap/slapd.d/* /var/lib/ldap/*
