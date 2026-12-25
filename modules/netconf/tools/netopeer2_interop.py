#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""NETCONF over TLS, SSH and Call Home against netopeer2 (libnetconf2).

Starts netopeer2 2.1.49 (image docker.io/sysrepo/sysrepo-netopeer2) with keys
and certificates made for this run, merged into its configuration (its default
SSH endpoint stays): a TLS listener that requires our client certificate, a
persistent TLS call home and an SSH call home to the module's listener. Then
runs the module's tests with the variables that enable the live ones. Needs
podman, the image and openssl, else it says SKIP. Run from the repository root:

    python3 -I modules/netconf/tools/netopeer2_interop.py

Ports are published on 127.0.0.1 only; the container's calls reach the host's
127.0.0.1 through pasta. The container is removed at the end, the image stays.
"""
import base64
import hashlib
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import time

IMAGE = "docker.io/sysrepo/sysrepo-netopeer2:latest"
NAME = "zig-netconf-netopeer2-%d" % os.getpid()
NETCONF_NS = "urn:ietf:params:xml:ns:yang:ietf-netconf-server"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def openssl(*args):
    return subprocess.run(("openssl",) + args, check=True, capture_output=True).stdout


def b64(data):
    return base64.b64encode(data).decode()


def ec_key(path):
    openssl("genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256", "-out", path)


def make_keys(d):
    p = lambda n: os.path.join(d, n)
    for n in ("ca", "server", "client", "ssh"):
        ec_key(p(n + ".key"))
    openssl("req", "-x509", "-new", "-key", p("ca.key"), "-sha256", "-days", "2", "-subj", "/CN=interop CA",
            "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-out", p("ca.crt"))
    for n, dns, usage in (("server", "device1.example", "serverAuth"), ("client", "manager.example", "clientAuth")):
        with open(p(n + ".ext"), "w") as f:
            f.write("subjectAltName=DNS:%s\nextendedKeyUsage=%s\nbasicConstraints=CA:FALSE\n"
                    "keyUsage=critical,digitalSignature\n" % (dns, usage))
        openssl("req", "-new", "-key", p(n + ".key"), "-subj", "/CN=" + dns, "-out", p(n + ".csr"))
        openssl("x509", "-req", "-in", p(n + ".csr"), "-CA", p("ca.crt"), "-CAkey", p("ca.key"), "-CAcreateserial",
                "-sha256", "-days", "2", "-extfile", p(n + ".ext"), "-out", p(n + ".crt"))


def ssh_fingerprint(d):
    """SHA-256 of the ecdsa-sha2-nistp256 public key blob (RFC 5656 3.1)."""
    spki = openssl("pkey", "-in", os.path.join(d, "ssh.key"), "-pubout", "-outform", "DER")
    point = spki[-65:]
    blob = b"".join(struct.pack(">I", len(x)) + x for x in (b"ecdsa-sha2-nistp256", b"nistp256", point))
    return hashlib.sha256(blob).hexdigest()


def configuration(d, call_tls, call_ssh):
    path = lambda n: os.path.join(d, n)
    cert = {n: openssl("x509", "-in", path(n + ".crt"), "-outform", "DER") for n in ("ca", "server", "client")}

    def key(name, key_name, certificate=""):
        return ("<asymmetric-key><name>%s</name><algorithm>secp256r1</algorithm><public-key>%s</public-key>"
                "<private-key>%s</private-key>%s</asymmetric-key>") % (
            name, b64(openssl("pkey", "-in", path(key_name), "-pubout", "-outform", "DER")),
            b64(openssl("ec", "-in", path(key_name), "-outform", "DER")), certificate)

    keystore = '<keystore xmlns="urn:ietf:params:xml:ns:yang:ietf-keystore"><asymmetric-keys>%s%s</asymmetric-keys></keystore>' % (
        key("serverkey", "server.key", "<certificates><certificate><name>servercert</name><cert>%s</cert></certificate></certificates>" % b64(cert["server"])),
        key("sshch", "ssh.key"))
    truststore = """<truststore xmlns="urn:ietf:params:xml:ns:yang:ietf-truststore">
<certificates><name>cacerts</name><certificate><name>ca</name><cert>%s</cert></certificate></certificates>
<certificates><name>clientcerts</name><certificate><name>client</name><cert>%s</cert></certificate></certificates>
</truststore>""" % (b64(cert["ca"]), b64(cert["client"]))

    digest = hashlib.sha256(cert["ca"]).hexdigest()
    ca_fingerprint = "04:" + ":".join(digest[i:i + 2] for i in range(0, 64, 2))
    tls = """<tls-server-parameters>
<server-identity><keystore-reference><asymmetric-key>serverkey</asymmetric-key><certificate>servercert</certificate></keystore-reference></server-identity>
<client-authentication><required/><ca-certs>cacerts</ca-certs><client-certs>clientcerts</client-certs>
<cert-maps><cert-to-name><id>1</id><fingerprint>%s</fingerprint>
<map-type xmlns:x="urn:ietf:params:xml:ns:yang:ietf-x509-cert-to-name">x:specified</map-type><name>root</name>
</cert-to-name></cert-maps></client-authentication></tls-server-parameters>""" % ca_fingerprint
    ssh = """<ssh-server-parameters><server-identity><host-key><name>ch</name><public-key>
<keystore-reference>sshch</keystore-reference></public-key></host-key></server-identity>
<client-authentication><supported-authentication-methods><passsword/></supported-authentication-methods>
</client-authentication></ssh-server-parameters>"""

    def call_home(name, port, kind, params):
        return ("<netconf-client><name>%s</name><endpoints><endpoint><name>e</name><%s><tcp-client-parameters>"
                "<remote-address>127.0.0.1</remote-address><remote-port>%d</remote-port></tcp-client-parameters>"
                "%s</%s></endpoint></endpoints><connection-type><persistent/></connection-type></netconf-client>") % (
            name, kind, port, params, kind)

    server = """<netconf-server xmlns="%s">
<listen><endpoint><name>tls</name><tls><tcp-server-parameters><local-address>0.0.0.0</local-address>
<local-port>6513</local-port></tcp-server-parameters>%s</tls></endpoint></listen>
<call-home>%s%s</call-home></netconf-server>""" % (
        NETCONF_NS, tls, call_home("tls", call_tls, "tls", tls), call_home("ssh", call_ssh, "ssh", ssh))
    return (("ietf-keystore", keystore), ("ietf-truststore", truststore), ("ietf-netconf-server", server))


def skip(why):
    print("SKIP: " + why)
    return 0


def main():
    for tool in ("podman", "openssl"):
        if not shutil.which(tool):
            return skip(tool + " is not installed")
    if subprocess.run(["podman", "image", "exists", IMAGE]).returncode != 0:
        return skip("image %s is not present (podman pull it)" % IMAGE)
    d = os.path.join(os.getcwd(), ".zig-cache", "netconf-netopeer2")
    os.makedirs(d, exist_ok=True)
    make_keys(d)
    tls_port, ssh_port, call_tls, call_ssh = [free_port() for _ in range(4)]
    password = secrets.token_hex(12)
    script = []
    for module, xml in configuration(d, call_tls, call_ssh):
        with open(os.path.join(d, module + ".xml"), "w") as f:
            f.write(xml)
        for store in ("startup", "running"):
            script.append("sysrepocfg --edit=/c/%s.xml -d %s -m %s -f xml -v2" % (module, store, module))
    script.append('echo "root:$PEER_PASSWORD" | chpasswd')
    script.append("exec netopeer2-server -d -v2")
    log_path = os.path.join(d, "netopeer2.log")
    with open(log_path, "wb") as log:
        server = subprocess.Popen(
            ["podman", "run", "--rm", "--name", NAME,
             "--network=pasta:-T,%d,-T,%d" % (call_tls, call_ssh),
             "-p", "127.0.0.1:%d:6513" % tls_port, "-p", "127.0.0.1:%d:830" % ssh_port,
             "-e", "PEER_PASSWORD=" + password, "-v", d + ":/c:ro,Z", IMAGE, "sh", "-c", "set -e; " + "; ".join(script)],
            stdout=log, stderr=subprocess.STDOUT)
    rc = 1
    try:
        deadline = time.time() + 40
        while True:
            text = open(log_path, errors="replace").read()
            if "Listening on 0.0.0.0:6513" in text:
                break
            if server.poll() is not None or time.time() > deadline:
                print(text[-4000:])
                print("netopeer2 did not start listening")
                return 1
            time.sleep(0.2)
        env = dict(os.environ, NETCONF_PEER_DIR=d, NETCONF_PEER_TLS_PORT=str(tls_port),
                   NETCONF_PEER_TLS_CALLHOME_PORT=str(call_tls), NETCONF_PEER_SSH_CALLHOME_PORT=str(call_ssh),
                   NETCONF_PEER_SSH_FINGERPRINT=ssh_fingerprint(d), NETCONF_TEST_PASSWORD=password,
                   NETCONF_TEST_SERVER="127.0.0.1:%d" % ssh_port, NETCONF_TEST_USER="root")
        # Not scripts/modtest: it runs this module's tests in a network
        # namespace of their own, where the server cannot be reached.
        rc = subprocess.run(["zig", "build", "test-netconf", "-Dfresh-run", "--summary", "all"],
                            env=env, timeout=200).returncode
    finally:
        subprocess.run(["podman", "rm", "-f", "-i", NAME], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        server.wait()
    print("netopeer2 interop:", "ok" if rc == 0 else "FAIL")
    return rc


if __name__ == "__main__":
    sys.exit(main())
