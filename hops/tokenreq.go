//tokenreq.go  Account -> any account it can mint a token for
// Just ask the api for a fresh key. No pod, no secret, nothing left lying around.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func tokenReq(c *k8s.Cluster) []graph.Edge {
	return toAccounts(c, "tokenreq", "create", "serviceaccounts/token", k8s.Ask{Verb: "create", Resource: "serviceaccounts", Sub: "token"})
}

func toAccounts(c *k8s.Cluster, how, verb, resource string, ask k8s.Ask) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, r := range can(c, sa, "", resource, verb) {
			for _, to := range others(c, sa, r.Grant) {
				if !r.Covers(to.Name) {
					continue
				}
				ask.SA, ask.NS, ask.Name = sa, to.NS, to.Name
				out = append(out, graph.Edge{From: sa.ID(), To: to.ID(), How: how, Src: r.Via,
					Why: verb + " " + resource + " from " + r.Via, Fix: []string{away(r.Grant, verb+" "+resource)},
					Look: verb + " " + resource + " " + to.NS + "/" + to.Name + " by " + sa.User(), Ask: ask})
			}
		}
	}
	return out
}
