# SPDX-License-Identifier: MIT
#
# The foreign peer of `tools/interop.zig`'s OpenSSH lane: `sshd`, `ssh` and
# `ssh-keygen` built from OpenSSH portable at a PINNED commit, for the
# algorithms no packaged OpenSSH has yet (`ssh-mldsa44-ed25519`, portable
# 27eaaf0e0 / 8e964781e, 2026-09-02). Build tools and libraries come from
# Debian's signed archive (and its security suite: the base image already
# carries security updates the release snapshot would downgrade), frozen at
# snapshot 2026-12-03;
# the source is GitHub's archive of the pinned commit, checked against its
# SHA-256 before anything is unpacked. Build once (needs the network):
#
#   podman build -t localhost/zig-libs-openssh:7eb0ba1cb \
#       -f modules/ssh/tools/openssh.Containerfile modules/ssh/tools
#
# `tools/interop.zig` builds it when missing and checks `ssh -V` against the
# version it pins. Configure options relied on (configure.ac at the pinned
# commit, `autoreconf` per its README): `--prefix`, `--sysconfdir`,
# `--with-mantype=man` (no nroff needed), `--with-privsep-path` (default
# /var/empty, created here) and the default privsep user `sshd` (created
# here); OpenSSL (libssl-dev) for the RSA/ECDSA/AES-GCM half of the menu.
# ML-DSA-44 and ML-KEM-768 are OpenSSH's bundled libcrux code
# (`libcrux-mlkem-mldsa.c`), enabled by `defines.h` USE_MLDSA whenever the
# compiler takes C99 declarations after code (gcc does).
FROM docker.io/library/debian@sha256:dd324f2b5d8d63278a0ab2831193c0b2d192bc4d7f7a1879408fc51300546cdb
ARG OPENSSH_COMMIT=7eb0ba1cbe23449ea2c52d8117f214a571b3af0c
ARG OPENSSH_SHA256=acac7b790d9403191bb8cc7292a2387909d57023bd06ed98fe90daa08857fd6d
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
      ca-certificates curl gcc make autoconf automake libc6-dev zlib1g-dev libssl-dev \
 && rm -rf /var/lib/apt/lists/*
RUN curl -fsSL -o /tmp/src.tar.gz \
      "https://github.com/openssh/openssh-portable/archive/${OPENSSH_COMMIT}.tar.gz" \
 && echo "${OPENSSH_SHA256}  /tmp/src.tar.gz" | sha256sum -c - \
 && mkdir /src && tar -xzf /tmp/src.tar.gz -C /src --strip-components=1 \
 && cd /src && autoreconf -i \
 && ./configure --prefix=/opt/openssh --sysconfdir=/opt/openssh/etc \
      --with-privsep-path=/var/empty --with-mantype=man \
 && make -j"$(nproc)" \
 && make install-nokeys \
 && mkdir -p /var/empty && chmod 755 /var/empty \
 && useradd -r -d /var/empty -s /usr/sbin/nologin sshd \
 && cd / && rm -rf /src /tmp/src.tar.gz
ENV PATH=/opt/openssh/bin:/opt/openssh/sbin:$PATH
