// SPDX-License-Identifier: MIT

// A keyboard-interactive SSH server on golang.org/x/crypto/ssh (BSD-3-Clause,
// run as a black box) -- the foreign peer for the ssh module's RFC 4256
// client test. Two challenge rounds: "Password: " (no echo), then
// "Token: " (echo), with fixed answers; on success an "exec" request is
// answered with "kbd-ok user=<user> cmd=<command>" and exit status 0.
//
// With "partial <SHA256 fingerprint>" the same dialogue becomes the SECOND
// step: the first is publickey with exactly that key, answered with
// PartialSuccessError (RFC 4252 §5.1 partial success) whose Next enables
// only keyboard-interactive.
//
// With "legacy <kex> <cipher> <mac>" the server allows exactly those (Go's
// InsecureAlgorithms opt-in) and signs with an RSA host key as "ssh-rsa"
// (SHA-1): the peer for the module's legacy algorithm opt-ins.
//
// With "gssapi" the server takes only gssapi-with-mic through a mock
// GSSAPIServer (no Kerberos: the client token "c1" is answered "s1" and the
// context is complete for "alice@EXAMPLE.COM"; MIC = SHA-256("mock-mic" ||
// field)), AllowLogin admitting that name as "alice". With "gssclient" the
// program is instead a CLIENT of 127.0.0.1:<port> that logs in as "alice"
// through the mirror-image mock GSSAPIClient, runs "whoami" and prints its
// output.
//
//	go run . <port> [partial <fingerprint> | legacy <kex> <cipher> <mac> | gssapi | gssclient]    prints "READY" once listening; serves one connection
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

// mockMIC is the mock mechanism's MIC (shared with tools/interop.zig).
func mockMIC(field []byte) []byte {
	h := sha256.New()
	h.Write([]byte("mock-mic"))
	h.Write(field)
	return h.Sum(nil)
}

type mockGSSServer struct{}

func (mockGSSServer) AcceptSecContext(token []byte) ([]byte, string, bool, error) {
	if string(token) != "c1" {
		return nil, "", false, errors.New("mock: unexpected token")
	}
	return []byte("s1"), "alice@EXAMPLE.COM", false, nil
}
func (mockGSSServer) VerifyMIC(field, mic []byte) error {
	if string(mockMIC(field)) != string(mic) {
		return errors.New("mock: bad MIC")
	}
	return nil
}
func (mockGSSServer) DeleteSecContext() error { return nil }

type mockGSSClient struct{ target string }

func (c *mockGSSClient) InitSecContext(target string, token []byte, _ bool) ([]byte, bool, error) {
	c.target = target
	if token == nil {
		return []byte("c1"), true, nil
	}
	if string(token) == "s1" {
		return nil, false, nil
	}
	return nil, false, errors.New("mock: unexpected token")
}
func (*mockGSSClient) GetMIC(field []byte) ([]byte, error) { return mockMIC(field), nil }
func (*mockGSSClient) DeleteSecContext() error             { return nil }

func gssClient(port string) {
	mc := &mockGSSClient{}
	cfg := &ssh.ClientConfig{
		User:            "alice",
		Auth:            []ssh.AuthMethod{ssh.GSSAPIWithMICAuthMethod(mc, "srv.example.com")},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}
	c, err := ssh.Dial("tcp", "127.0.0.1:"+port, cfg)
	must(err)
	sess, err := c.NewSession()
	must(err)
	out, err := sess.Output("whoami")
	must(err)
	fmt.Printf("%s target=%s\n", out, mc.target)
	c.Close()
}

func main() {
	if len(os.Args) == 3 && os.Args[2] == "gssclient" {
		gssClient(os.Args[1])
		return
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)
	signer, err := ssh.NewSignerFromKey(priv)
	must(err)
	kbd := func(md ssh.ConnMetadata, client ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
		a, err := client("", "round one", []string{"Password: "}, []bool{false})
		if err != nil || len(a) != 1 || a[0] != "correct horse" {
			return nil, fmt.Errorf("wrong password")
		}
		b, err := client("second factor", "round two", []string{"Token: "}, []bool{true})
		if err != nil || len(b) != 1 || b[0] != "123456" {
			return nil, fmt.Errorf("wrong token")
		}
		return nil, nil
	}
	cfg := &ssh.ServerConfig{KeyboardInteractiveCallback: kbd}
	if len(os.Args) == 4 && os.Args[2] == "partial" {
		want := os.Args[3]
		cfg.KeyboardInteractiveCallback = nil
		cfg.PublicKeyCallback = func(md ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if ssh.FingerprintSHA256(key) != want {
				return nil, fmt.Errorf("unknown key")
			}
			return nil, &ssh.PartialSuccessError{Next: ssh.ServerAuthCallbacks{KeyboardInteractiveCallback: kbd}}
		}
	}
	if len(os.Args) == 3 && os.Args[2] == "gssapi" {
		cfg.KeyboardInteractiveCallback = nil
		cfg.GSSAPIWithMICConfig = &ssh.GSSAPIWithMICConfig{
			AllowLogin: func(conn ssh.ConnMetadata, srcName string) (*ssh.Permissions, error) {
				if srcName != "alice@EXAMPLE.COM" || conn.User() != "alice" {
					return nil, fmt.Errorf("mock: %s may not log in as %s", srcName, conn.User())
				}
				return nil, nil
			},
			Server: mockGSSServer{},
		}
	}
	if len(os.Args) == 6 && os.Args[2] == "legacy" {
		rk, err := rsa.GenerateKey(rand.Reader, 2048)
		must(err)
		rs, err := ssh.NewSignerFromKey(rk)
		must(err)
		signer, err = ssh.NewSignerWithAlgorithms(rs.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSA})
		must(err)
		cfg.KeyExchanges = []string{os.Args[3]}
		cfg.Ciphers = []string{os.Args[4]}
		cfg.MACs = []string{os.Args[5]}
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:"+os.Args[1])
	must(err)
	fmt.Println("READY")
	nc, err := ln.Accept()
	must(err)
	conn, chans, reqs, err := ssh.NewServerConn(nc, cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "handshake:", err)
		os.Exit(0) // a refused login is a legitimate outcome of the test
	}
	go ssh.DiscardRequests(reqs)
	for nch := range chans {
		if nch.ChannelType() != "session" {
			nch.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, creqs, err := nch.Accept()
		must(err)
		for req := range creqs {
			if req.Type != "exec" {
				req.Reply(false, nil)
				continue
			}
			cmd := string(req.Payload[4:])
			req.Reply(true, nil)
			fmt.Fprintf(ch, "kbd-ok user=%s cmd=%s", conn.User(), cmd)
			status := make([]byte, 4)
			binary.BigEndian.PutUint32(status, 0)
			ch.SendRequest("exit-status", false, status)
			ch.Close()
			conn.Close()
			return
		}
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
