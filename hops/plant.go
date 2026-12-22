//plant.go  Account -> any account next to it, with an empty secret
// Make a token secret with someone elses name on it and k8s fills in their key. Then you just read it.

package hops

import (
	"cmp"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func plant(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, mk := range can(c, sa, "", "secrets", "create") {
			for _, rd := range can(c, sa, "", "secrets", "get", "list", "watch") {
				// both sides have to meet in a namespace, and you need to be able to read a name you made up
				if len(mk.Names) > 0 || len(rd.Names) > 0 || mk.NS != "" && rd.NS != "" && mk.NS != rd.NS {
					continue
				}
				both := mk.Grant
				both.NS = cmp.Or(mk.NS, rd.NS)
				for _, to := range others(c, sa, both) {
					out = append(out, graph.Edge{From: sa.ID(), To: to.ID(), How: "plant", Src: mk.Via,
						Why:  "create and read secrets from " + mk.Via + ", k8s puts any accounts token in one",
						Fix:  fixes(away(mk.Grant, "create secrets"), away(rd.Grant, "reading secrets")),
						Look: "create secrets in " + to.NS + " by " + sa.User(),
						Ask:  k8s.Ask{SA: sa, Verb: "create", Resource: "secrets", NS: to.NS}})
				}
			}
		}
	}
	return out
}
