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
				if (g.NS == "" || g.NS == p.NS) && named(g.Names, p.Name) {
					out = append(out, graph.Edge{From: sa.ID(), To: p.ID(), How: "exec",
						Why: "pods/exec from " + g.Via, Fix: "take pods/exec away from " + g.Via})
				}
			}
		}
	}
	return out
}

// a deployment called web makes pods called web-abc123, so the start has to count too
func named(names []string, pod string) bool {
	return len(names) == 0 || slices.ContainsFunc(names, func(n string) bool {
		return n == pod || strings.HasPrefix(n, pod+"-")
	})
}
