//node.go  Node -> the pods on it
// Root on the machine reads the token of every pod that runs there.

package hops

import (
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func node(c *k8s.Cluster) []graph.Edge {
	ids := []string{anyNode} // a pod you start yourself can go anywhere
	for _, p := range c.Pods {
		if c.Escapes(p) {
			ids = append(ids, nodeIDs(p)...)
		}
	}
	slices.Sort(ids)
	var out []graph.Edge
	for _, id := range slices.Compact(ids) {
		for _, q := range c.Pods {
			why := "could land on the same node, node can read its pods"
			switch {
			case id != anyNode && slices.Contains(nodeIDs(q), id):
				why = "same node, node can read its pods"
			case id != anyNode && len(q.Nodes) > 0:
				continue
			}
			out = append(out, graph.Edge{From: id, To: q.ID(), How: "node", Why: why, Src: q.ID(), Look: onNode, Blind: true})
		}
	}
	return out
}
