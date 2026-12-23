// SPDX-License-Identifier: MIT

// Command go_vectors writes src/testdata/coder_vectors.txt: Huffman strings
// encoded and decoded (or refused) by golang.org/x/net/http2/hpack (BSD-3),
// which shares no code with this module, and prefix integers derived from the
// RFC 7541 5.1 pseudocode (re-derived, not an outside anchor).
//
// Run from modules/qpack/tools/go_vectors:  go run . > ../../src/testdata/coder_vectors.txt
//
// Lines: `H <plain hex> <coded hex>` (encode and decode both ways),
// `D <coded hex> <plain hex>` (decodes to), `X <coded hex>` (refused),
// `I <prefix bits> <value> <octets hex>`.
package main

import (
	"encoding/hex"
	"fmt"
	"math/rand"

	"golang.org/x/net/http2/hpack"
)

func coded(plain string) []byte { return hpack.AppendHuffmanString(nil, plain) }

func enc(plain string) {
	fmt.Printf("H %s %s\n", hex.EncodeToString([]byte(plain)), hex.EncodeToString(coded(plain)))
}

func dec(in []byte) {
	s, err := hpack.HuffmanDecodeToString(in)
	if err != nil {
		fmt.Printf("X %s\n", hex.EncodeToString(in))
		return
	}
	fmt.Printf("D %s %s\n", hex.EncodeToString(in), hex.EncodeToString([]byte(s)))
}

func prefixInt(prefix uint, v uint64) {
	max := uint64(1)<<prefix - 1
	var out []byte
	if v < max {
		out = []byte{byte(v)}
	} else {
		out = []byte{byte(max)}
		r := v - max
		for r >= 128 {
			out = append(out, byte(r%128+128))
			r /= 128
		}
		out = append(out, byte(r))
	}
	fmt.Printf("I %d %d %s\n", prefix, v, hex.EncodeToString(out))
}

func main() {
	for i := 0; i < 256; i++ {
		enc(string([]byte{byte(i)}))
	}
	// Every padding length: repeat short codes until each remainder shows.
	for n := 1; n <= 16; n++ {
		s := make([]byte, n)
		for i := range s {
			s[i] = 'a' // 5 bits
		}
		enc(string(s))
	}
	rng := rand.New(rand.NewSource(9204))
	for n := 0; n < 40; n++ {
		s := make([]byte, 1+rng.Intn(40))
		rng.Read(s)
		enc(string(s))
	}
	// Refusals and near misses: EOS, padding of 8 bits and more, zero padding.
	for _, h := range []string{
		"ff", "ffff", "ffffffff", "ffffffffff", "00", "06", "07", "0f", "1f", "3f", "7f", "fe",
		"07ff", "ffc7", "fffffff8", "fffffffc", "ffffffef", "0800", "87", "f8", "ffffea",
	} {
		b, _ := hex.DecodeString(h)
		dec(b)
	}
	for n := 0; n < 200; n++ {
		b := make([]byte, 1+rng.Intn(6))
		rng.Read(b)
		dec(b)
		dec(append(coded("ab"), b...))
	}
	max := uint64(1)<<62 - 1
	for p := uint(1); p <= 8; p++ {
		m := uint64(1)<<p - 1
		for _, v := range []uint64{0, 1, m - 1, m, m + 1, m + 127, m + 128, m + 16383, m + 16384, 1337, 1 << 32, max - 1, max} {
			prefixInt(p, v)
		}
	}
}
