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
			out = append(out, graph.Edge{From: p.ID(), To: p.SA.ID(), How: "token",
				Why: "token is mounted in the pod", Fix: "stop mounting the token in " + p.ID(),
				Look: "reading a file inside the pod, needs something on the node like Falco", Blind: true,
				Noise: []string{
					"app never talks to k8s -> any read is weird, look at every hit",
					"app needs its token -> leave the app itself out of the rule, or you drown in false positives",
				}})
		}
	}
	return out
}
