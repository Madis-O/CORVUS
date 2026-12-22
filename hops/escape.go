//escape.go  Privileged pod -> node -> other pods on that node
// A privileged container drops the walls to the machine, so every pod sharing that node is exposed.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func escape(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	seenNode := map[string]bool{}
	for _, p := range c.Pods {
		if !p.Privileged {
			continue
		}
		nodeID := "node/any"
		if p.Node != "" {
			nodeID = "node/" + p.Node
		}
		out = append(out, graph.Edge{
			From: p.ID(), To: nodeID, How: "escape",
			Why:  "container runs privileged, walls to the node are down",
			Fix:  "turn off privileged in " + p.ID(),
			Look: "happens on the node itself, needs something on the node like Falco", Blind: true,
		})
		if seenNode[nodeID] {
			continue
		}
		seenNode[nodeID] = true
		for _, q := range c.Pods {
			if p.Node != "" && q.Node != "" && p.Node != q.Node {
				continue
			}
			why := "could land on the same node, node can read its pods"
			if p.Node != "" && p.Node == q.Node {
				why = "same node (" + p.Node + "), node can read its pods"
			}
			out = append(out, graph.Edge{From: nodeID, To: q.ID(), How: "node", Why: why,
				Look: "happens on the node itself, needs something on the node like Falco", Blind: true})
		}
	}
	return out
}
