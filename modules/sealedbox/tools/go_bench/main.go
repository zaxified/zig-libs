// SPDX-License-Identifier: MIT
//
// Go side of `zig build bench-sealedbox -- --vs=go` (modules/sealedbox/tools/bench.zig):
// times golang.org/x/crypto/nacl/box SealAnonymous / OpenAnonymous (the same
// construction and wire format as libsodium's crypto_box_seal) over the key pair
// and messages the Zig program writes into the directory given as the only
// argument, and seals one 64-byte message for the Zig side to open (the interop
// check, written to go_sealed64.bin). One line per workload on stdout: name,
// ns/op, the output length; the banner goes to stderr. Timing matches the other
// sides: double the batch until it takes over 100 ms, then keep the best of five.
// SealAnonymous draws a fresh ephemeral key from crypto/rand per call, as
// libsodium's and ours do.
package main

import (
	"crypto/rand"
	"fmt"
	"os"
	"runtime"
	"time"

	"golang.org/x/crypto/nacl/box"
)

const overhead = 48

var sink int

func die(msg string, err error) {
	fmt.Fprintln(os.Stderr, msg, err)
	os.Exit(1)
}

func slurp(dir, name string, want int) []byte {
	b, err := os.ReadFile(dir + "/" + name)
	if err != nil || len(b) != want {
		die(name, err)
	}
	return b
}

func bench(name string, open bool, pk, sk *[32]byte, msg []byte) {
	out := make([]byte, 0, len(msg)+overhead+8)
	sealed, err := box.SealAnonymous(nil, msg, pk, rand.Reader)
	if err != nil {
		die("seal", err)
	}
	op := func() int {
		if open {
			pt, ok := box.OpenAnonymous(out[:0], sealed, pk, sk)
			if !ok {
				die(name+" failed", nil)
			}
			return len(pt)
		}
		ct, err := box.SealAnonymous(out[:0], msg, pk, rand.Reader)
		if err != nil {
			die(name+" failed", err)
		}
		return len(ct)
	}
	n := 1
	for {
		t := time.Now()
		for i := 0; i < n; i++ {
			sink += op()
		}
		if time.Since(t) > 100*time.Millisecond {
			break
		}
		n *= 2
	}
	best, count := 1e300, 0
	for k := 0; k < 5; k++ {
		t := time.Now()
		for i := 0; i < n; i++ {
			count = op()
		}
		if d := float64(time.Since(t).Nanoseconds()); d < best {
			best = d
		}
	}
	fmt.Printf("%s\t%.1f\t%d\n", name, best/float64(n), count)
}

func main() {
	if len(os.Args) != 2 {
		die("usage: go_bench <work dir>", nil)
	}
	dir := os.Args[1]
	fmt.Fprintf(os.Stderr, "Go %s, golang.org/x/crypto nacl/box SealAnonymous\n", runtime.Version())
	var pk, sk [32]byte
	copy(pk[:], slurp(dir, "pk.bin", 32))
	copy(sk[:], slurp(dir, "sk.bin", 32))
	m64 := slurp(dir, "msg64.bin", 64)
	m64k := slurp(dir, "msg64k.bin", 65536)
	sealed, err := box.SealAnonymous(nil, m64, &pk, rand.Reader)
	if err != nil {
		die("seal", err)
	}
	if err := os.WriteFile(dir+"/go_sealed64.bin", sealed, 0o644); err != nil {
		die("write", err)
	}
	bench("seal_64", false, &pk, &sk, m64)
	bench("seal_64k", false, &pk, &sk, m64k)
	bench("open_64", true, &pk, &sk, m64)
	bench("open_64k", true, &pk, &sk, m64k)
}
