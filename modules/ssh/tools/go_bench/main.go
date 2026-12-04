// SPDX-License-Identifier: MIT

// The reference side of modules/ssh/tools/bench.zig: golang.org/x/crypto/ssh
// (BSD-3-Clause, run as a black box) as client AND server in one process over
// TCP loopback, with the keys the Zig side wrote (host.seed, user.seed in the
// work directory) and the same algorithms. Output per workload:
// "<name>\t<ns/op>\t0\t<count>"; stderr names the library and Go version.
//
//	go_bench <work dir> go.hs_curve25519|go.hs_mlkem|go.bulk_aesgcm|go.bulk_chacha
//	go_bench <work dir> interop:<port>   log into the Zig server, check the payload
package main

import (
	"bytes"
	"crypto/ed25519"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

const bulkLen = 4 << 20
const userName = "bench"

var bulk = func() []byte {
	b := make([]byte, bulkLen)
	for i := range b {
		b[i] = byte(i * 131)
	}
	return b
}()

func seedKey(dir, name string) ed25519.PrivateKey {
	seed, err := os.ReadFile(filepath.Join(dir, name))
	must(err)
	return ed25519.NewKeyFromSeed(seed)
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func bench(name string, f func() int) {
	n := 1
	for {
		t := time.Now()
		for i := 0; i < n; i++ {
			f()
		}
		if time.Since(t) > 100*time.Millisecond {
			break
		}
		n *= 2
	}
	best := time.Duration(1 << 62)
	count := 0
	for k := 0; k < 5; k++ {
		t := time.Now()
		for i := 0; i < n; i++ {
			count = f()
		}
		if d := time.Since(t); d < best {
			best = d
		}
	}
	fmt.Printf("%s\t%.1f\t0\t%d\n", name, float64(best.Nanoseconds())/float64(n), count)
}

// serve: one connection, publickey auth for the user key, then every
// session's exec answered with the bulk payload (32 KiB writes).
func serve(nc net.Conn, cfg *ssh.ServerConfig) {
	defer nc.Close()
	_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "")
			continue
		}
		ch, creqs, err := nch.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer ch.Close()
			for r := range creqs {
				if r.Type != "exec" {
					r.Reply(false, nil)
					continue
				}
				r.Reply(true, nil)
				for off := 0; off < len(bulk); off += 32 << 10 {
					ch.Write(bulk[off : off+32<<10])
				}
				ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
				return
			}
		}()
	}
}

func clientConfig(user ssh.Signer, kex, cipher string) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:              userName,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(user)},
		HostKeyCallback:   ssh.InsecureIgnoreHostKey(),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
		Config:            ssh.Config{KeyExchanges: []string{kex}, Ciphers: []string{cipher}},
	}
}

func dial(addr string, cfg *ssh.ClientConfig) *ssh.Client {
	c, err := ssh.Dial("tcp", addr, cfg)
	must(err)
	return c
}

func execBulk(c *ssh.Client) int {
	s, err := c.NewSession()
	must(err)
	defer s.Close()
	out, err := s.Output("bulk")
	must(err)
	return len(out)
}

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: go_bench <work dir> <workload>")
		os.Exit(2)
	}
	dir, w := os.Args[1], os.Args[2]
	ver := "golang.org/x/crypto ?"
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, d := range bi.Deps {
			if d.Path == "golang.org/x/crypto" {
				ver = "golang.org/x/crypto/ssh " + d.Version
			}
		}
		ver += ", " + bi.GoVersion
	}
	fmt.Fprintln(os.Stderr, ver)

	userSigner, err := ssh.NewSignerFromKey(seedKey(dir, "user.seed"))
	must(err)
	userBlob := userSigner.PublicKey().Marshal()

	if port, ok := strings.CutPrefix(w, "interop:"); ok {
		c := dial("127.0.0.1:"+port, clientConfig(userSigner, ssh.KeyExchangeCurve25519, ssh.CipherAES128GCM))
		defer c.Close()
		s, err := c.NewSession()
		must(err)
		out, err := s.Output("bulk")
		must(err)
		if !bytes.Equal(out, bulk) {
			must(fmt.Errorf("the Zig server's bulk payload differs (%d bytes)", len(out)))
		}
		return
	}

	hostSigner, err := ssh.NewSignerFromKey(seedKey(dir, "host.seed"))
	must(err)
	scfg := &ssh.ServerConfig{
		PublicKeyCallback: func(md ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if md.User() == userName && bytes.Equal(key.Marshal(), userBlob) {
				return nil, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	scfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	go func() {
		for {
			nc, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(nc, scfg)
		}
	}()
	addr := ln.Addr().String()

	handshake := func(kex string) func() int {
		cfg := clientConfig(userSigner, kex, ssh.CipherAES128GCM)
		return func() int {
			dial(addr, cfg).Close()
			return 1
		}
	}
	switch w {
	case "go.hs_curve25519":
		bench(w, handshake(ssh.KeyExchangeCurve25519))
	case "go.hs_mlkem":
		bench(w, handshake(ssh.KeyExchangeMLKEM768X25519))
	case "go.bulk_aesgcm", "go.bulk_chacha":
		cipher := ssh.CipherAES128GCM
		if w == "go.bulk_chacha" {
			cipher = ssh.CipherChaCha20Poly1305
		}
		c := dial(addr, clientConfig(userSigner, ssh.KeyExchangeCurve25519, cipher))
		defer c.Close()
		if n := execBulk(c); n != bulkLen {
			must(fmt.Errorf("bulk: %d bytes", n))
		}
		bench(w, func() int { return execBulk(c) })
	default:
		fmt.Fprintln(os.Stderr, "unknown workload", w)
		os.Exit(2)
	}
}
