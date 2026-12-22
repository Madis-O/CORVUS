//main.go  CORVUS central entry point
// Reads a folder of k8s yaml, builds the attack graph and prints every way in plus what to fix first.

package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/k8s"
	"github.com/Madis-O/CORVUS/live"
	"github.com/Madis-O/CORVUS/sink"
)

func main() {
	log.SetFlags(0)
	log.SetPrefix("corvus: ")

	asking := len(os.Args) == 5 && os.Args[3] == "--ask"
	if len(os.Args) != 3 && !asking || os.Args[1] != "run" {
		log.Fatal("usage: corvus run <folder with k8s yaml> [--ask <kubectl context>]")
	}
	c, err := k8s.Load(os.Args[2])
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range c.Notes() {
		log.Print("heads up, ", n)
	}

	// nothing exposed is not the same as safe, so dont pretend it is
	entries := c.Exposed()
	if len(entries) == 0 {
		log.Fatalf("%d pods but none behind a NodePort, LoadBalancer or Ingress, no idea where to start", len(c.Pods))
	}

	g := hops.Build(c)
	if asking {
		checked, no, err := live.Check(os.Args[4], g)
		if err != nil {
			log.Fatal(err)
		}
		for _, a := range no {
			log.Printf("yaml says %s, real cluster says no. dropped", a)
		}
		g = checked
	}
	var starts []string
	for _, p := range entries {
		if path := g.Path(p.ID(), hops.Crown); path != nil {
			starts = append(starts, p.ID())
			sink.Card(os.Stdout, len(starts), path)
		}
	}
	if len(starts) > 0 {
		fixes, left := g.Cut(starts, hops.Crown)
		sink.Fix(os.Stdout, fixes, left, len(starts))
	}
	fmt.Printf("%d exposed, %d with a way to %s\n", len(entries), len(starts), hops.Crown)
}
