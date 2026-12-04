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
//	go run . <port> [partial <fingerprint> | legacy <kex> <cipher> <mac>]    prints "READY" once listening; serves one connection
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"fmt"
	"net"
	"os"

	"golang.org/x/crypto/ssh"
)

func main() {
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
