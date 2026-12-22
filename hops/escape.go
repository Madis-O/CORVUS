//escape.go  Pod -> node
// Privileged, a bad capability or a folder from the node. The walls to the machine are down.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

const onNode = "happens on the node itself, needs something on the node like Falco"

func escape(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, p := range c.Pods {
		if !c.Escapes(p) {
			continue
		}
		for _, h := range p.Holes {
			for _, id := range nodeIDs(p) {
				out = append(out, graph.Edge{From: p.ID(), To: id, How: "escape", Src: p.ID(),
					Why: h.Why, Fix: []string{h.Fix}, Look: onNode, Blind: true})
			}
		}
	}
	return out
}

func nodeIDs(p k8s.Pod) []string {
	if len(p.Nodes) == 0 {
		return []string{anyNode}
	}
	var out []string
	for _, n := range p.Nodes {
		out = append(out, "node/"+n)
	}
	return out
}
