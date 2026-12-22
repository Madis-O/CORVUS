//runpod.go  Account -> every account next to it
// If you can make pods you pick which account they run as. k8s never asks if thats ok.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func runPod(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, g := range c.Grants(sa, "create", "", "pods") {
			// create with resourceNames never matches, a new pod has no name yet when k8s checks
			if len(g.Names) > 0 {
				continue
			}
			for _, to := range c.SAs() {
				if to != sa && (g.NS == "" || g.NS == to.NS) {
					out = append(out, graph.Edge{From: sa.ID(), To: to.ID(), How: "runpod",
						Why: "create pods from " + g.Via, Fix: "take create pods away from " + g.Via, Look: "new pod in " + to.NS + " by " + sa.User(),
						Ask: k8s.Ask{SA: sa, Verb: "create", Resource: "pods", NS: to.NS}})
				}
			}
		}
	}
	return out
}
