//main.go  CORVUS central entry point
// Menu or flags in, then it builds the attack graph and prints every way in plus what to fix first.

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/k8s"
	"github.com/Madis-O/CORVUS/live"
	"github.com/Madis-O/CORVUS/sink"
	"github.com/Madis-O/CORVUS/ui"
)

// set at build: go build -ldflags "-X main.version=0.1.0"
var version = "dev"

func main() {
	log.SetFlags(0)
	log.SetPrefix(ui.LogPrefix() + "corvus: ")

	saved, err := loadSettings()
	if err != nil {
		log.Fatal(err)
	}
	fs := flag.NewFlagSet("corvus", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	context := fs.String("ask", "", "")
	theme := fs.String("theme", saved.Theme, "")
	showVersion := fs.Bool("version", false, "")
	words, err := parse(fs, os.Args[1:])
	if errors.Is(err, flag.ErrHelp) {
		fmt.Print(help)
		return
	}
	if err != nil {
		usage(err.Error())
	}
	if err := ui.SetTheme(*theme); err != nil {
		usage(err.Error())
	}
	if *showVersion {
		fmt.Println("corvus", version)
		return
	}

	asked := false
	fs.Visit(func(f *flag.Flag) { asked = asked || f.Name == "ask" })
	switch {
	case asked && *context == "":
		usage("--ask needs the name of a cluster")
	case len(words) == 2 && words[0] == "run":
		run(words[1], *context)
	case len(words) == 0 && !asked && ui.Interactive():
		ui.Banner(version, "find · ask · fix  |  "+shortDir("."))
		dir, context, err := menu()
		if err != nil {
			log.Fatal(err)
		}
		if dir != "" {
			run(dir, context)
		}
	default:
		usage("tell me what to scan, like: corvus run ./infra")
	}
}

// go stops at the first word thats not a flag, this lets you put them anywhere
func parse(fs *flag.FlagSet, args []string) (words []string, err error) {
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		if fs.NArg() == 0 {
			return words, nil
		}
		words = append(words, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func usage(why string) {
	log.Print(why)
	fmt.Fprint(os.Stderr, "\n", help)
	os.Exit(2)
}

func run(dir, context string) {
	c, err := k8s.Load(dir)
	if err != nil {
		log.Fatal(err)
	}
	for _, n := range c.Notes() {
		log.Print("heads up, ", ui.Clean(n))
	}

	// nothing exposed is not the same as safe, so dont pretend it is
	entries := c.Exposed()
	if len(entries) == 0 {
		log.Fatalf("%d pods but none behind a NodePort, LoadBalancer or Ingress, no idea where to start", len(c.Pods))
	}

	var g graph.Graph
	var down map[string]bool
	var tokens []live.TokenCheck
	if context == "" {
		g = hops.Build(c)
	} else {
		g, down, tokens = ask(c, context)
	}

	var starts []string
	var chains [][]graph.Edge
	var blasts []sink.Blast
	for _, p := range entries {
		blasts = append(blasts, sink.Blast{From: p.ID(), Reach: g.Reach(p.ID())})
		if path := g.Path(p.ID(), hops.Crown); path != nil {
			starts = append(starts, p.ID())
			chains = append(chains, path)
		}
	}
	// shortest first, thats the easiest one for an attacker
	slices.SortStableFunc(chains, func(a, b []graph.Edge) int { return len(a) - len(b) })
	for i, path := range chains {
		sink.Card(os.Stdout, i+1, path, down)
	}
	sink.Blasts(os.Stdout, blasts, hops.Crown)
	if len(chains) > 0 {
		fixes, left := g.Cut(starts, hops.Crown)
		sink.Fix(os.Stdout, fixes, left, len(chains))
		sink.Revoke(os.Stdout, chains)
		sink.Watch(os.Stdout, chains)
	}
	sink.Check(os.Stdout, tokens)
	sink.Summary(os.Stdout, len(entries), len(chains), hops.Crown)
}

func ask(c *k8s.Cluster, context string) (graph.Graph, map[string]bool, []live.TokenCheck) {
	ui.Busy("asking %s ...", ui.Clean(context))
	pods, err := live.Pods(context)
	if err != nil {
		ui.ClearBusy()
		log.Fatal(err)
	}
	// before the map gets built, a token thats still there is still a way in
	tokens := pods.Tokens(c)
	checked, no, err := live.Check(context, hops.Build(c))
	ui.ClearBusy()
	if err != nil {
		log.Fatal(err)
	}
	for _, a := range no {
		log.Print(ui.Clean(fmt.Sprintf("yaml says %s, real cluster says no. dropped", a)))
	}
	return checked, pods.Down(c), tokens
}
