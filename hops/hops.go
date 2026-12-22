//hops.go  List of tricks
// One attacker trick = one file in here. Write it, add it to all, done.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

const Crown = "cluster-admin"

var all = []func(*k8s.Cluster) []graph.Edge{token, exec, runPod, secret, escape, admin}

func Build(c *k8s.Cluster) graph.Graph {
	g := graph.Graph{}
	for _, hop := range all {
		g.Add(hop(c)...)
	}
	return g
}
