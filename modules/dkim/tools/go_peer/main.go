// SPDX-License-Identifier: MIT

// The go-msgauth side of `zig build interop-dkim`, with the commands of peer.py:
//
//	go_peer verify RECORD < MESSAGE
//	go_peer sign ALG HDR BODY KEY LENGTH < MESSAGE
package main

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/emersion/go-msgauth/dkim"
)

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func main() {
	message, err := io.ReadAll(os.Stdin)
	must(err)
	switch os.Args[1] {
	case "verify":
		record, err := os.ReadFile(os.Args[2])
		must(err)
		lookup := func(string) ([]string, error) { return []string{strings.TrimSpace(string(record))}, nil }
		results, err := dkim.VerifyWithOptions(bytes.NewReader(message), &dkim.VerifyOptions{LookupTXT: lookup})
		must(err)
		for _, r := range results {
			if r.Err == nil {
				fmt.Println("True")
			} else {
				fmt.Println("False")
				fmt.Fprintln(os.Stderr, r.Err)
			}
		}
	case "sign":
		keyText, err := os.ReadFile(os.Args[5])
		must(err)
		var signer crypto.Signer
		if strings.HasPrefix(os.Args[2], "rsa") {
			block, _ := pem.Decode(keyText)
			signer, err = x509.ParsePKCS1PrivateKey(block.Bytes)
			must(err)
		} else {
			seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(keyText)))
			must(err)
			signer = ed25519.NewKeyFromSeed(seed)
		}
		must(dkim.Sign(os.Stdout, bytes.NewReader(message), &dkim.SignOptions{
			Domain:                 "example.com",
			Selector:               "sel",
			Signer:                 signer,
			HeaderCanonicalization: dkim.Canonicalization(os.Args[3]),
			BodyCanonicalization:   dkim.Canonicalization(os.Args[4]),
		}))
	default:
		os.Exit(2)
	}
}
