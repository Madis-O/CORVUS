//admin.go  Account -> game over
// Everything on everything, cluster wide. Doesnt have to be called cluster-admin to be it.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func admin(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, g := range c.Grants(sa, "*", "*", "*") {
			if g.NS == "" && len(g.Names) == 0 {
				out = append(out, graph.Edge{From: sa.ID(), To: Crown, How: "admin",
					Why: "* on * from " + g.Via, Fix: "take * on * away from " + g.Via + ", give it only what it needs", Look: "anything its app never does, by " + sa.User(),
					Ask: k8s.Ask{SA: sa, Verb: "*", Group: "*", Resource: "*"}})
			}
		}
	}
	return out
}
