//token.go  Pod -> its account
// Own the pod, read the token file, now you are that service account.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func token(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, p := range c.Pods {
		if c.TokenMounted(p) {
			why, fix := "token is mounted in the pod", "stop mounting the token in "+p.ID()
			if p.Stale {
				why = "yaml says no token, but the running pod still has it"
				fix = "apply your yaml and replace the running " + p.ID() + ", the old one keeps its token"
			}
			out = append(out, graph.Edge{From: p.ID(), To: p.SA.ID(), How: "token",
				Why: why, Fix: fix,
				Look: "reading a file inside the pod, needs something on the node like Falco", Blind: true,
				Noise: []string{
					"app never talks to k8s -> any read is weird, look at every hit",
					"app needs its token -> leave the app itself out of the rule, or you drown in false positives",
				}})
		}
	}
	return out
}
