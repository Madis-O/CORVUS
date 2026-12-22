//nodeproxy.go  Account -> straight to the kubelet
// nodes/proxy talks to the node behind the back of the k8s api. Monitoring tools get this all the time, just get is enough.

package hops

import (
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func nodeProxy(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, r := range can(c, sa, "", "nodes/proxy", "get", "create") {
			if r.NS != "" {
				continue // nodes dont live in a namespace, so a rolebinding does nothing here
			}
			name := ""
			if len(r.Names) > 0 {
				name = r.Names[0]
			}
			for _, p := range c.Pods {
				if len(p.Nodes) > 0 && !slices.ContainsFunc(p.Nodes, r.Covers) {
					continue
				}
				out = append(out, graph.Edge{From: sa.ID(), To: p.ID(), How: "nodeproxy", Src: r.Via,
					Why: r.Verb + " nodes/proxy from " + r.Via + ", thats a shell in any pod on the node", Fix: []string{away(r.Grant, "nodes/proxy")},
					Look: "goes to the kubelet directly, needs something on the node like Falco", Blind: true,
					Ask: k8s.Ask{SA: sa, Verb: r.Verb, Resource: "nodes", Sub: "proxy", Name: name}})
			}
		}
	}
	return out
}
