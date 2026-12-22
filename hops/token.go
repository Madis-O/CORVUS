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
		if !c.TokenMounted(p) {
			continue
		}
		why, fix := "token is mounted in the pod", "stop mounting the token in "+p.ID()
		switch {
		case p.Stale:
			why = "yaml says no token, but the running pod still has it"
			fix = "apply your yaml and replace the running " + p.ID() + ", the old one keeps its token"
		case p.OwnToken && p.Automount != nil && !*p.Automount:
			why = "automount is off, but it mounts a token itself with a projected volume"
			fix = "take the projected token volume out of " + p.ID()
		}
		out = append(out, graph.Edge{From: p.ID(), To: p.SA.ID(), How: "token", Src: p.ID(),
			Why: why, Fix: []string{fix},
			Look: "reading a file inside the pod, needs something on the node like Falco", Blind: true,
			Noise: []string{
				"app never talks to k8s -> any read is weird, look at every hit",
				"app needs its token -> leave the app itself out of the rule, or you drown in false positives",
			}})
	}
	return out
}
