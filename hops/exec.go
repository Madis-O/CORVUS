//exec.go  Account -> pod
// Allowed to exec means a shell in someone elses pod.

package hops

import (
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func exec(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, g := range c.Grants(sa, "create", "", "pods/exec") {
			for _, p := range c.Pods {
				if name, ok := named(g.Names, p.Name); ok && (g.NS == "" || g.NS == p.NS) {
					out = append(out, graph.Edge{From: sa.ID(), To: p.ID(), How: "exec",
						Why: "pods/exec from " + g.Via, Fix: "take pods/exec away from " + g.Via, Look: "pods/exec in " + p.NS + " by " + sa.User(),
						Ask: k8s.Ask{SA: sa, Verb: "create", Resource: "pods", Sub: "exec", NS: p.NS, Name: name}})
				}
			}
		}
	}
	return out
}

// a deployment called web makes pods called web-abc123, so the start has to count too
func named(names []string, pod string) (string, bool) {
	if len(names) == 0 {
		return "", true
	}
	i := slices.IndexFunc(names, func(n string) bool {
		return n == pod || strings.HasPrefix(n, pod+"-")
	})
	if i < 0 {
		return "", false
	}
	return names[i], true
}
