//secret.go  Account -> whoever left a token in a secret
// Read the secret, take the token, now you are them. No shell needed.

package hops

import (
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func secret(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		// list and watch hand you the whole secret too, not just the names
		for _, verb := range []string{"get", "list", "watch"} {
			for _, g := range c.Grants(sa, verb, "", "secrets") {
				for _, s := range c.Tokens {
					if s.SA != sa && (g.NS == "" || g.NS == s.SA.NS) && (len(g.Names) == 0 || slices.Contains(g.Names, s.Name)) {
						out = append(out, graph.Edge{From: sa.ID(), To: s.SA.ID(), How: "secret",
							Why: verb + " secrets from " + g.Via + ", token is in " + s.Name,
							Fix: "take reading secrets away from " + g.Via, Look: verb + " secrets in " + s.SA.NS + " by " + sa.User(),
							Ask: k8s.Ask{SA: sa, Verb: verb, Resource: "secrets", NS: s.SA.NS, Name: s.Name},
							Revoke: []string{
								"secret/" + s.SA.NS + "/" + s.Name + ", key to " + s.SA.ID(),
								"delete it and take it out of your yaml, apply the same one again and the old copy works again",
								"replacing pods doesnt kill it, this key isnt tied to a pod",
								"then check everything " + s.SA.User() + " did in the audit log",
							}})
					}
				}
			}
		}
	}
	return out
}
