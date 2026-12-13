// SPDX-License-Identifier: MIT
//
// Recipe for the expected values in src/workqueue.zig: drives client-go's public
// workqueue API (k8s.io/client-go v0.37.0) through the scripted sequences the tests
// replay and prints what it does. Run: cd tools/workqueue-probe && go run .
// (needs client-go in the module cache or a network). Only the public API is
// called; no client-go source is copied here or into the module.

package main

import (
	"fmt"
	"time"

	"k8s.io/client-go/util/workqueue"
)

func get(q workqueue.TypedInterface[string]) string {
	if q.Len() == 0 {
		return "<empty>"
	}
	it, sd := q.Get()
	if sd {
		return "<shutdown>"
	}
	return it
}

func main() {
	q := workqueue.NewTyped[string]()
	q.Add("a"); q.Add("b"); q.Add("a"); q.Add("c"); q.Add("b")
	fmt.Println("S1 len", q.Len())
	for i := 0; i < 4; i++ { fmt.Println("S1 get", get(q)) }
	for _, k := range []string{"a", "b", "c"} { q.Done(k) }
	fmt.Println("S1 after done len", q.Len())
	q.Add("x")
	x := get(q)
	q.Add("x"); q.Add("y"); q.Add("x")
	fmt.Println("S2 len while processing", q.Len())
	fmt.Println("S2 get", get(q))
	q.Done(x)
	fmt.Println("S2 len after done", q.Len())
	fmt.Println("S2 get", get(q), get(q))
	q.Done("y"); q.Done("x")
	fmt.Println("S3 len", q.Len())
	q.Add("p"); q.Add("q")
	p := get(q)
	q.Add("p"); q.Add("r")
	q.Done(p)
	fmt.Println("S4", get(q), get(q), get(q), get(q))
	q.Done("q"); q.Done("r"); q.Done("p")
	q.Add("s1"); q.Add("s2")
	q.ShutDown()
	q.Add("s3")
	fmt.Println("S5 len", q.Len(), q.ShuttingDown())
	a, sd := q.Get(); fmt.Println("S5", a, sd)
	b, sd2 := q.Get(); fmt.Println("S5", b, sd2)
	c, sd3 := q.Get(); fmt.Printf("S5 %q %v\n", c, sd3)

	rl := workqueue.NewTypedItemExponentialFailureRateLimiter[string](5*time.Millisecond, 1000*time.Millisecond)
	for i := 0; i < 6; i++ { fmt.Println("RL when", rl.When("k"), rl.NumRequeues("k")) }
	rl.Forget("k")
	fmt.Println("RL after forget", rl.When("k"), rl.NumRequeues("k"))
	rl2 := workqueue.NewTypedItemExponentialFailureRateLimiter[string](time.Second, 8*time.Second)
	for i := 0; i < 6; i++ { fmt.Print(rl2.When("z"), " ") }
	fmt.Println()
	dq := workqueue.NewTypedDelayingQueue[string]()
	dq.AddAfter("late", 120*time.Millisecond)
	dq.AddAfter("early", 30*time.Millisecond)
	dq.AddAfter("mid", 70*time.Millisecond)
	dq.AddAfter("now", 0)
	time.Sleep(200 * time.Millisecond)
	fmt.Print("D1 ")
	for dq.Len() > 0 { it, _ := dq.Get(); fmt.Print(it, " "); dq.Done(it) }
	fmt.Println()
	dq.AddAfter("w", 150*time.Millisecond)
	dq.AddAfter("w", 30*time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	fmt.Println("D2 len at 80ms (earlier wins)", dq.Len())
	it, _ := dq.Get(); dq.Done(it)
	time.Sleep(150 * time.Millisecond)
	fmt.Println("D2 len after 230ms (no second fire)", dq.Len())
	dq.AddAfter("v", 30*time.Millisecond)
	dq.AddAfter("v", 150*time.Millisecond)
	time.Sleep(80 * time.Millisecond)
	fmt.Println("D3 len at 80ms", dq.Len())
	it, _ = dq.Get(); dq.Done(it)
	time.Sleep(150 * time.Millisecond)
	fmt.Println("D3 len after 230ms", dq.Len())
	dq.AddAfter("u", 60*time.Millisecond)
	dq.Add("u")
	it, _ = dq.Get(); dq.Done(it)
	time.Sleep(100 * time.Millisecond)
	fmt.Println("D4 len after delayed fire (item processed before)", dq.Len())
	dq.ShutDown()
}
