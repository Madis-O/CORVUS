//escalate.go  Account -> rewrites the role it already has
// Normally k8s stops you from putting more in a role than you have. The escalate verb turns that off.

package hops

import (
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func escalate(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, b := range c.BoundTo(sa) {
			ns, name, _ := strings.Cut(b.Role, "/")
			res := "roles"
			if ns == "" {
				res = "clusterroles"
			}
			reaches := func(r right) bool { return r.In(ns) && r.Covers(name) }
			esc, edit := can(c, sa, rbac, res, "escalate"), can(c, sa, rbac, res, "patch", "update")
			i, j := slices.IndexFunc(esc, reaches), slices.IndexFunc(edit, reaches)
			if i < 0 || j < 0 {
				continue
			}
			e := graph.Edge{From: sa.ID(), To: Crown, How: "escalate", Src: esc[i].Via,
				Why:  "escalate from " + esc[i].Via + ", so it can put anything in its own role " + name,
				Fix:  fixes(away(esc[i].Grant, "escalate "+res), away(edit[j].Grant, edit[j].Verb+" "+res)),
				Look: edit[j].Verb + " " + res + " " + name + " by " + sa.User(),
				Ask:  k8s.Ask{SA: sa, Verb: "escalate", Group: rbac, Resource: res, NS: ns, Name: name}}
			if b.NS == "" {
				out = append(out, e)
				continue
			}
			for _, to := range others(c, sa, k8s.Grant{NS: b.NS}) {
				e.To = to.ID()
				out = append(out, e)
			}
		}
	}
	return out
}
