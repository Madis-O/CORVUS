//impersonate.go  Account -> whoever it says it is
// k8s has a real "pretend to be someone else" right. With the groups one you can be system:masters, thats god mode.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func impersonate(c *k8s.Cluster) []graph.Edge {
	out := toAccounts(c, "impersonate", "impersonate", "serviceaccounts", k8s.Ask{Verb: "impersonate", Resource: "serviceaccounts"})
	for _, sa := range c.SAs() {
		for _, g := range can(c, sa, "", "groups", "impersonate") {
			// a group never goes alone, you need a user or an account to go with it
			withUser := len(can(c, sa, "", "users", "impersonate"))+len(can(c, sa, "", "serviceaccounts", "impersonate")) > 0
			if g.NS != "" || !g.Covers("system:masters") || !withUser {
				continue
			}
			out = append(out, graph.Edge{From: sa.ID(), To: Crown, How: "impersonate", Src: g.Via,
				Why: "impersonate groups from " + g.Via + ", system:masters skips every check", Fix: []string{away(g.Grant, "impersonate groups")},
				Look: "anything with impersonatedUser set, by " + sa.User(),
				Ask:  k8s.Ask{SA: sa, Verb: "impersonate", Resource: "groups", Name: "system:masters"}})
		}
	}
	return out
}
