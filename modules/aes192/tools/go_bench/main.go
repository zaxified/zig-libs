// SPDX-License-Identifier: MIT
//
// Go side of `zig build bench-aes192 -- --vs=go` (modules/aes192/tools/bench.zig):
// Go's standard-library crypto/aes (+ crypto/cipher CBC and CTR) on the same key,
// IV and message as the other sides. Standard library only, no module downloads.
//
//	go_bench <work dir> <workload>   name \t ns/op \t user cycles/op \t count
//	go_bench <work dir> interop      writes go_{ecb,cbc,ctr}.bin
//
// Workloads as in c_bench/foreign_bench.c. Go has no ECB mode: ecb_* loops
// Block.Encrypt/Decrypt over the 16-byte blocks, which is what a Go program
// does. key_enc / key_dec are both aes.NewCipher(key) (one call builds the
// encryption and the decryption schedule, and allocates the cipher). Timing and
// counter as in rust_bench (user-mode cycles through perf_event_open on a locked
// OS thread).
package main

import (
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

const banner = "Go crypto/aes + crypto/cipher (AES-192, %s)"
const length = 16384

var sink int

func perfOpen() *os.File {
	var attr [16]uint64
	attr[0] = 128 << 32
	attr[5] = (1 << 5) | (1 << 6)
	fd, _, e := syscall.Syscall6(298, uintptr(unsafe.Pointer(&attr[0])), 0, ^uintptr(0), ^uintptr(0), 0, 0)
	if e != 0 {
		return nil
	}
	return os.NewFile(fd, "perf")
}

func cycles(f *os.File) uint64 {
	if f == nil {
		return 0
	}
	var b [8]byte
	if _, err := f.Read(b[:]); err != nil {
		return 0
	}
	return *(*uint64)(unsafe.Pointer(&b[0]))
}

// bench doubles the batch until it takes over 100 ms, keeps the best of five.
func bench(name string, f func() int) {
	cyc := perfOpen()
	n := 1
	for {
		t := time.Now()
		for i := 0; i < n; i++ {
			sink += f()
		}
		if time.Since(t) > 100*time.Millisecond {
			break
		}
		n *= 2
	}
	best, bestc, count := 1e300, 1e300, 0
	_ = count
	for r := 0; r < 5; r++ {
		c0 := cycles(cyc)
		t := time.Now()
		for i := 0; i < n; i++ {
			count = f()
		}
		d := float64(time.Since(t).Nanoseconds())
		c := float64(cycles(cyc) - c0)
		if d < best {
			best = d
		}
		if c < bestc {
			bestc = c
		}
	}
	cc := 0.0
	if cyc != nil {
		cc = bestc / float64(n)
	}
	fmt.Printf("%s\t%.1f\t%.1f\t%d\n", name, best/float64(n), cc, count)
}

func die(msg string, err error) {
	fmt.Fprintln(os.Stderr, msg, err)
	os.Exit(1)
}

func slurp(dir, name string) []byte {
	b, err := os.ReadFile(dir + "/" + name)
	if err != nil {
		die(name, err)
	}
	return b
}

func ecbEnc(b cipher.Block, out, msg []byte) {
	for i := 0; i < len(msg); i += 16 {
		b.Encrypt(out[i:i+16], msg[i:i+16])
	}
}

func ecbDec(b cipher.Block, out, msg []byte) {
	for i := 0; i < len(msg); i += 16 {
		b.Decrypt(out[i:i+16], msg[i:i+16])
	}
}

func main() {
	runtime.LockOSThread()
	if len(os.Args) != 3 {
		die("usage: go_bench <work dir> <workload>", nil)
	}
	dir, w := os.Args[1], os.Args[2]
	fmt.Fprintf(os.Stderr, banner+"\n", runtime.Version())
	key := slurp(dir, "key24.bin")
	iv := slurp(dir, "iv.bin")
	msg := slurp(dir, "msg16384.bin")
	out := make([]byte, length)
	blk, err := aes.NewCipher(key)
	if err != nil {
		die("NewCipher", err)
	}
	cbc := func() int { cipher.NewCBCEncrypter(blk, iv).CryptBlocks(out, msg); return length }
	ctr := func() int { cipher.NewCTR(blk, iv).XORKeyStream(out, msg); return length }
	switch w {
	case "interop":
		ecbEnc(blk, out, msg)
		os.WriteFile(dir+"/go_ecb.bin", out, 0o644)
		cbc()
		os.WriteFile(dir+"/go_cbc.bin", out, 0o644)
		ctr()
		os.WriteFile(dir+"/go_ctr.bin", out, 0o644)
	case "ecb_enc_16384":
		bench(w, func() int { ecbEnc(blk, out, msg); return length })
	case "ecb_dec_16384":
		bench(w, func() int { ecbDec(blk, out, msg); return length })
	case "cbc_enc_16384":
		bench(w, cbc)
	case "ctr_16384":
		bench(w, ctr)
	case "key_enc", "key_dec":
		bench(w, func() int {
			c, _ := aes.NewCipher(key)
			sink += int(uintptr(unsafe.Pointer(&c)) & 1)
			return 0
		})
	default:
		die("unknown workload "+w, nil)
	}
}
