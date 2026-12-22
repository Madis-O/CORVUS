//bind.go  Account -> gives itself a bigger role
// Making bindings isnt enough, k8s only lets you hand out what you already have. Unless you also got the bind verb.

package hops

import (
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func bind(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, b := range can(c, sa, rbac, "clusterroles", "bind") {
			role, ok := bindsAdmin(c, b.Grant)
			if !ok {
				continue
			}
			fix := away(b.Grant, "bind clusterroles")
			for _, r := range can(c, sa, rbac, "clusterrolebindings", "create") {
				if b.NS == "" && r.NS == "" && len(r.Names) == 0 {
					out = append(out, graph.Edge{From: sa.ID(), To: Crown, How: "bind", Src: b.Via,
						Why: "bind from " + b.Via + ", so it can give itself " + role, Fix: fixes(fix, away(r.Grant, "create clusterrolebindings")),
						Look: "create clusterrolebindings by " + sa.User(),
						Ask:  k8s.Ask{SA: sa, Verb: "bind", Group: rbac, Resource: "clusterroles", Name: role}})
				}
			}
			for _, r := range can(c, sa, rbac, "rolebindings", "create") {
				if len(r.Names) > 0 {
					continue
				}
				for _, to := range others(c, sa, r.Grant) {
					if b.In(to.NS) {
						out = append(out, graph.Edge{From: sa.ID(), To: to.ID(), How: "bind", Src: b.Via,
							Why: "bind from " + b.Via + ", so it can make itself admin of " + to.NS, Fix: fixes(fix, away(r.Grant, "create rolebindings")),
							Look: "create rolebindings in " + to.NS + " by " + sa.User(),
							Ask:  k8s.Ask{SA: sa, Verb: "bind", Group: rbac, Resource: "clusterroles", NS: to.NS, Name: role}})
					}
				}
			}
		}
	}
	return out
}

func bindsAdmin(c *k8s.Cluster, g k8s.Grant) (string, bool) {
	if g.Covers(Crown) {
		return Crown, true
	}
	i := slices.IndexFunc(g.Names, func(n string) bool { return c.AllOn("/" + n) })
	if i < 0 {
		return "", false
	}
	return g.Names[i], true
}
