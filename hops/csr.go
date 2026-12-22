//csr.go  Account -> signs its own passport
// Ask for a client certificate and approve it yourself. k8s refuses system:masters in there, but any other name goes.

package hops

import (
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func csr(c *k8s.Cluster) []graph.Edge {
	const group, res = "certificates.k8s.io", "certificatesigningrequests"
	wide := func(r right) bool { return r.NS == "" }
	signs := func(r right) bool {
		return wide(r) && (r.Covers("kubernetes.io/kube-apiserver-client") || slices.Contains(r.Names, "kubernetes.io/*"))
	}
	var out []graph.Edge
	for _, sa := range c.SAs() {
		ask, yes := can(c, sa, group, res, "create"), can(c, sa, group, res+"/approval", "update", "patch")
		i, j := slices.IndexFunc(ask, wide), slices.IndexFunc(yes, wide)
		if i < 0 || j < 0 || !slices.ContainsFunc(can(c, sa, group, "signers", "approve"), signs) {
			continue
		}
		out = append(out, graph.Edge{From: sa.ID(), To: Crown, How: "csr", Src: yes[j].Via,
			Why:  "can ask for a certificate and approve it itself, so it can be any user",
			Fix:  fixes(away(yes[j].Grant, "approving certificates"), away(ask[i].Grant, "create "+res)),
			Look: yes[j].Verb + " " + res + "/approval by " + sa.User(),
			Ask:  k8s.Ask{SA: sa, Verb: yes[j].Verb, Group: group, Resource: res, Sub: "approval"}})
	}
	return out
}
