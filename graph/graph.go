//graph.go  The attack graph
// Dots and arrows. An arrow means "if you own this, you can get that". Finds the shortest way.

package graph

import (
	"slices"

	"github.com/Madis-O/CORVUS/k8s"
)

type Edge struct {
	From, To   string
	How, Why   string
	Fix        []string // any one of these kills the arrow, empty = nothing sane
	Src        string   // the thing in your yaml that makes this possible
	Look       string   // what you see in the audit log when someone does this
	Blind      bool     // audit log cant see it, Look says what can
	Noise      []string // when an alert on this is worth it, and when it just spams you
	Revoke     []string // a key that keeps working after the fix. which one first, then what to do
	Ask        k8s.Ask  // what a real cluster can confirm, empty = not about rights
	Asked      bool     // and it said yes
	Probe      string   // namespace that would have to accept a privileged pod, empty = no need
	Proven     bool     // confirmed directly by live K8s apiserver (SAR + dry-run + live pod state)
	Confidence string   // "PROVEN" (live K8s API), "LIKELY" (image layer scan / AWS IAM simulator), or "" (unverified)
	Proof      string   // exact read-only verification evidence
}

type Graph map[string][]Edge

func (g Graph) Add(edges ...Edge) {
	for _, e := range edges {
		g[e.From] = append(g[e.From], e)
	}
}

// plain BFS, nil = no way there
func (g Graph) Path(from, to string) []Edge {
	came := map[string]Edge{}
	queue := []string{from}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		if at == to {
			var path []Edge
			for at != from {
				path = append(path, came[at])
				at = came[at].From
			}
			slices.Reverse(path)
			return path
		}
		for _, e := range g[at] {
			if _, seen := came[e.To]; !seen && e.To != from {
				came[e.To] = e
				queue = append(queue, e.To)
			}
		}
	}
	return nil
}
