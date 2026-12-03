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
//	SQ <s>      SASLprep's query profile (RFC 3454 §7: unassigned code points
//	            are allowed): stringprep's public SASLprep Profile without
//	            Table A.1 among its prohibited sets -> R <prepared> | E <errtext>
//	X <id>      forget conversation or client <id> -> OK
//
// The simple mechanisms, from emersion/go-sasl (public API only):
//
//	GC <id> <mech> <arg>...
//	    a client: PLAIN <identity> <user> <pw>, LOGIN <user> <pw>,
//	    EXTERNAL <identity>, ANONYMOUS <trace>, OAUTHBEARER <user> <token>
//	    <host> <port> (hex of the decimal port, "-" for none). Answer: its
//	    Start(): R <ir> (hex) | N (no initial response) | E <errtext>
//	GN <id> <challenge>
//	    the client's Next(challenge) -> R <response> | E <errtext>
//	GS <mech> <msg>
//	    a fresh server (an authenticator that accepts everything and notes
//	    what it was given) fed <msg> as its initial response. Answer:
//	    R <done> <called> <field>... | E <errtext>; <called> says whether the
//	    authenticator ran; the fields are PLAIN identity user pw, EXTERNAL
//	    identity, ANONYMOUS trace, OAUTHBEARER user token host port, then
//	    the server's challenge.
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
	"reflect"
	"strconv"
	"strings"

	sasl "github.com/emersion/go-sasl"
	"github.com/xdg-go/scram"
	"github.com/xdg-go/stringprep"
)

type stepper interface {
	Step(string) (string, error)
	Done() bool
	Valid() bool
}

var convs = map[string]stepper{}
var clients = map[string]sasl.Client{}

// queryProfile is SASLprep without the unassigned-code-point prohibition
// (Table A.1): RFC 3454 §7 for queries, RFC 4013 §2.5.
var queryProfile = func() stringprep.Profile {
	p := stringprep.SASLprep
	p.Prohibits = nil
	dropped := 0
	for _, set := range stringprep.SASLprep.Prohibits {
		if reflect.DeepEqual(set, stringprep.TableA1) {
			dropped++
			continue
		}
		p.Prohibits = append(p.Prohibits, set)
	}
	if dropped != 1 {
		panic("SASLprep's prohibited sets do not hold Table A.1 exactly once")
	}
	return p
}()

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

// goClient starts one of go-sasl's clients: GC <id> <mech> <arg>...
func goClient(f []string) string {
	if len(f) < 3 {
		return "E arity"
	}
	a := append([]string(nil), f[3:]...)
	idx := make([]int, len(a))
	for i := range idx {
		idx[i] = i
	}
	if err := args(a, idx...); err != nil {
		return "E " + enc(err.Error())
	}
	var c sasl.Client
	switch {
	case f[2] == "PLAIN" && len(a) == 3:
		c = sasl.NewPlainClient(a[0], a[1], a[2])
	case f[2] == "LOGIN" && len(a) == 2:
		c = sasl.NewLoginClient(a[0], a[1])
	case f[2] == "EXTERNAL" && len(a) == 1:
		c = sasl.NewExternalClient(a[0])
	case f[2] == "ANONYMOUS" && len(a) == 1:
		c = sasl.NewAnonymousClient(a[0])
	case f[2] == "OAUTHBEARER" && len(a) == 4:
		port := 0
		if a[3] != "" {
			var err error
			if port, err = strconv.Atoi(a[3]); err != nil {
				return "E " + enc(err.Error())
			}
		}
		c = sasl.NewOAuthBearerClient(&sasl.OAuthBearerOptions{Username: a[0], Token: a[1], Host: a[2], Port: port})
	default:
		return "E " + enc("bad mechanism or arity")
	}
	_, ir, err := c.Start()
	if err != nil {
		return "E " + enc(err.Error())
	}
	clients[f[1]] = c
	if ir == nil {
		return "N"
	}
	return "R " + enc(string(ir))
}

// goServer feeds one initial response to a fresh go-sasl server whose
// authenticator accepts everything and notes its arguments.
func goServer(f []string) string {
	if len(f) != 3 {
		return "E arity"
	}
	msg, err := unhex(f[2])
	if err != nil {
		return "E " + enc(err.Error())
	}
	var got []string
	var srv sasl.Server
	switch f[1] {
	case "PLAIN":
		srv = sasl.NewPlainServer(func(id, user, pw string) error {
			got = []string{id, user, pw}
			return nil
		})
	case "EXTERNAL":
		srv = sasl.NewExternalServer(func(id string) error {
			got = []string{id}
			return nil
		})
	case "ANONYMOUS":
		srv = sasl.NewAnonymousServer(func(trace string) error {
			got = []string{trace}
			return nil
		})
	case "OAUTHBEARER":
		srv = sasl.NewOAuthBearerServer(func(o sasl.OAuthBearerOptions) *sasl.OAuthBearerError {
			got = []string{o.Username, o.Token, o.Host, strconv.Itoa(o.Port)}
			return nil
		})
	default:
		return "E " + enc("unknown mechanism")
	}
	ch, done, err := srv.Next([]byte(msg))
	if err != nil {
		return "E " + enc(err.Error())
	}
	b := "0"
	if done {
		b = "1"
	}
	called := "0"
	if got != nil {
		called = "1"
	}
	out := "R " + b + " " + called
	for _, g := range got {
		out += " " + enc(g)
	}
	return out + " " + enc(string(ch))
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
	case "SQ":
		if len(f) != 2 {
			return "E arity"
		}
		s, err := unhex(f[1])
		if err != nil {
			return "E " + enc(err.Error())
		}
		p, err := queryProfile.Prepare(s)
		if err != nil {
			return "E " + enc(err.Error())
		}
		return "R " + enc(p)
	case "GC":
		return goClient(f)
	case "GN":
		if len(f) != 3 {
			return "E arity"
		}
		c, ok := clients[f[1]]
		if !ok {
			return "E " + enc("no such client")
		}
		ch, err := unhex(f[2])
		if err != nil {
			return "E " + enc(err.Error())
		}
		out, err := c.Next([]byte(ch))
		if err != nil {
			return "E " + enc(err.Error())
		}
		return "R " + enc(string(out))
	case "GS":
		return goServer(f)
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
		delete(clients, f[1])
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
