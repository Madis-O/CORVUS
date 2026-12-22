//secret.go  Account -> whoever left a token in a secret
// Read the secret, take the token, now you are them. No shell needed.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func secret(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		// list and watch hand you the whole secret too, not just the names
		for _, r := range can(c, sa, "", "secrets", "get", "list", "watch") {
			fix := away(r.Grant, "reading secrets")
			for _, s := range c.Tokens {
				if s.SA == sa || !r.In(s.SA.NS) || !r.Covers(s.Name) {
					continue
				}
				out = append(out, graph.Edge{From: sa.ID(), To: s.SA.ID(), How: "secret", Src: r.Via,
					Why: r.Verb + " secrets from " + r.Via + ", token is in " + s.Name,
					Fix: []string{fix, "delete " + s.ID()}, Look: r.Verb + " secrets in " + s.SA.NS + " by " + sa.User(),
					Ask: k8s.Ask{SA: sa, Verb: r.Verb, Resource: "secrets", NS: s.SA.NS, Name: s.Name},
					Revoke: []string{
						s.ID() + ", key to " + s.SA.ID(),
						"delete it and take it out of your yaml, apply the same one again and the old copy works again",
						"replacing pods doesnt kill it, this key isnt tied to a pod",
						"then check everything " + s.SA.User() + " did in the audit log",
					}})
			}
			// passwords and api keys count too. one namespace isnt a crown, but it is part of what falls
			if len(r.Names) == 0 {
				to := "secrets/" + r.NS
				if r.NS == "" {
					to = allSecrets
				}
				out = append(out, graph.Edge{From: sa.ID(), To: to, How: "secret", Src: r.Via,
					Why: r.Verb + " secrets from " + r.Via + ", all of them", Fix: []string{fix},
					Look: r.Verb + " secrets by " + sa.User(),
					Ask:  k8s.Ask{SA: sa, Verb: r.Verb, Resource: "secrets", NS: r.NS}})
			}
		}
	}
	return out
}
