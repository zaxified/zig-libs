// SPDX-License-Identifier: MIT

// Differential oracle for modules/sasl: xdg-go/scram v1.4.0 (the module's
// survey reference for SCRAM) and xdg-go/stringprep, driven through their
// public API only on in-memory strings. No file, network, environment or
// process access.
//
// Protocol: one request per line on stdin, one answer per line on stdout.
// Every string argument is hex (so names, passwords and messages may hold
// any byte); "-" is the empty string.
//
//	SC <id> <hash> <user> <pw> <salt> <iter> <cb> <cbtype> <cbdata> <nonce>
//	    a server conversation for one user whose credentials derive from
//	    <pw> (SASLprep'd, as NewClient does), <salt> and <iter>; <cb> is
//	    none | opt (PLUS offered) | req (PLUS required). Answer: OK | E <msg>
//	CC <id> <hash> <user> <pw> <authzid> <nonce> <minit> <cb> <cbtype> <cbdata> <prep>
//	    a client conversation; <cb> is none | adv (flag y) | bind; <prep> is
//	    1 (NewClient, SASLprep) or 0 (NewClientUnprepped). Answer: the
//	    client-first as for ST.
//	ST <id> <msg>
//	    one Step of the conversation <id>. Answer:
//	    R <done> <valid> <msg> | E <done> <valid> <errtext>
//	SP <s>      SASLprep.Prepare        -> R <prepared> | E <errtext>
//	SK <hash> <pw> <salt> <iter>
//	    stored credentials (pw SASLprep'd) -> R <storedkey> <serverkey> | E <errtext>
//	X <id>      forget conversation <id> -> OK
//
// <hash> is sha1 | sha256 | sha512; <cbtype> is a channel-binding type name
// (tls-unique, tls-server-end-point, tls-exporter) or "-".
package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/xdg-go/scram"
	"github.com/xdg-go/stringprep"
)

type stepper interface {
	Step(string) (string, error)
	Done() bool
	Valid() bool
}

var convs = map[string]stepper{}

func unhex(s string) (string, error) {
	if s == "-" {
		return "", nil
	}
	b, err := hex.DecodeString(s)
	return string(b), err
}

func enc(s string) string {
	if s == "" {
		return "-"
	}
	return hex.EncodeToString([]byte(s))
}

func hashOf(name string) (scram.HashGeneratorFcn, error) {
	switch name {
	case "sha1":
		return scram.SHA1, nil
	case "sha256":
		return scram.SHA256, nil
	case "sha512":
		return scram.SHA512, nil
	}
	return nil, fmt.Errorf("unknown hash %q", name)
}

// binding takes the data already decoded.
func binding(cbtype, data string) (scram.ChannelBinding, error) {
	if cbtype == "-" {
		return scram.ChannelBinding{}, nil
	}
	return scram.ChannelBinding{Type: scram.ChannelBindingType(cbtype), Data: []byte(data)}, nil
}

func fixedNonce(n string) scram.NonceGeneratorFcn {
	return func() string { return n }
}

// args decodes the fields at the given positions from hex in place.
func args(f []string, hexIdx ...int) error {
	for _, i := range hexIdx {
		v, err := unhex(f[i])
		if err != nil {
			return err
		}
		f[i] = v
	}
	return nil
}

func step(id, msg string) string {
	c, ok := convs[id]
	if !ok {
		return "E 1 0 " + enc("no such conversation")
	}
	out, err := c.Step(msg)
	b := func(v bool) string {
		if v {
			return "1"
		}
		return "0"
	}
	if err != nil {
		// A server's error message (e=...) comes back as the response too.
		if out != "" {
			return "E " + b(c.Done()) + " " + b(c.Valid()) + " " + enc(err.Error()+"\x00"+out)
		}
		return "E " + b(c.Done()) + " " + b(c.Valid()) + " " + enc(err.Error())
	}
	return "R " + b(c.Done()) + " " + b(c.Valid()) + " " + enc(out)
}

func handle(line string) string {
	f := strings.Fields(line)
	if len(f) == 0 {
		return "E empty"
	}
	switch f[0] {
	case "SC":
		if len(f) != 11 {
			return "E arity"
		}
		if err := args(f, 3, 4, 5, 9, 10); err != nil {
			return "E " + enc(err.Error())
		}
		h, err := hashOf(f[2])
		if err != nil {
			return "E " + enc(err.Error())
		}
		iter, err := strconv.Atoi(f[6])
		if err != nil {
			return "E " + enc(err.Error())
		}
		user := f[3]
		cl, err := h.NewClient(user, f[4], "")
		if err != nil {
			return "E " + enc(err.Error())
		}
		creds, err := cl.WithMinIterations(1).GetStoredCredentialsWithError(scram.KeyFactors{Salt: f[5], Iters: iter})
		if err != nil {
			return "E " + enc(err.Error())
		}
		lookup := func(name string) (scram.StoredCredentials, error) {
			if name != user {
				return scram.StoredCredentials{}, errors.New("unknown user")
			}
			return creds, nil
		}
		srv, err := h.NewServer(lookup)
		if err != nil {
			return "E " + enc(err.Error())
		}
		srv = srv.WithNonceGenerator(fixedNonce(f[10]))
		cb, err := binding(f[8], f[9])
		if err != nil {
			return "E " + enc(err.Error())
		}
		switch f[7] {
		case "none":
			convs[f[1]] = srv.NewConversation()
		case "opt":
			convs[f[1]] = srv.NewConversationWithChannelBinding(cb)
		case "req":
			convs[f[1]] = srv.NewConversationWithChannelBindingRequired(cb)
		default:
			return "E " + enc("bad cb mode")
		}
		return "OK"
	case "CC":
		if len(f) != 12 {
			return "E arity"
		}
		if err := args(f, 3, 4, 5, 10); err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		h, err := hashOf(f[2])
		if err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		minit, err := strconv.Atoi(f[7])
		if err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		var cl *scram.Client
		if f[11] == "1" {
			cl, err = h.NewClient(f[3], f[4], f[5])
		} else {
			cl, err = h.NewClientUnprepped(f[3], f[4], f[5])
		}
		if err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		nonce, err := unhex(f[6])
		if err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		cl = cl.WithNonceGenerator(fixedNonce(nonce)).WithMinIterations(minit)
		cb, err := binding(f[9], f[10])
		if err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		switch f[8] {
		case "none":
			convs[f[1]] = cl.NewConversation()
		case "adv":
			convs[f[1]] = cl.NewConversationAdvertisingChannelBinding()
		case "bind":
			convs[f[1]] = cl.NewConversationWithChannelBinding(cb)
		default:
			return "E 1 0 " + enc("bad cb mode")
		}
		return step(f[1], "")
	case "ST":
		if len(f) != 3 {
			return "E 1 0 " + enc("arity")
		}
		msg, err := unhex(f[2])
		if err != nil {
			return "E 1 0 " + enc(err.Error())
		}
		return step(f[1], msg)
	case "SP":
		if len(f) != 2 {
			return "E arity"
		}
		s, err := unhex(f[1])
		if err != nil {
			return "E " + enc(err.Error())
		}
		p, err := stringprep.SASLprep.Prepare(s)
		if err != nil {
			return "E " + enc(err.Error())
		}
		return "R " + enc(p)
	case "SK":
		if len(f) != 5 {
			return "E arity"
		}
		if err := args(f, 2, 3); err != nil {
			return "E " + enc(err.Error())
		}
		h, err := hashOf(f[1])
		if err != nil {
			return "E " + enc(err.Error())
		}
		iter, err := strconv.Atoi(f[4])
		if err != nil {
			return "E " + enc(err.Error())
		}
		cl, err := h.NewClient("u", f[2], "")
		if err != nil {
			return "E " + enc(err.Error())
		}
		creds, err := cl.WithMinIterations(1).GetStoredCredentialsWithError(scram.KeyFactors{Salt: f[3], Iters: iter})
		if err != nil {
			return "E " + enc(err.Error())
		}
		return "R " + hex.EncodeToString(creds.StoredKey) + " " + hex.EncodeToString(creds.ServerKey)
	case "X":
		if len(f) != 2 {
			return "E arity"
		}
		delete(convs, f[1])
		return "OK"
	}
	return "E " + enc("unknown command")
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 1<<20), 1<<20)
	out := bufio.NewWriter(os.Stdout)
	defer out.Flush()
	for in.Scan() {
		fmt.Fprintln(out, handle(in.Text()))
		out.Flush()
	}
}
