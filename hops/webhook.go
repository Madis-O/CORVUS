//webhook.go  Account -> every new pod
// A mutating webhook gets to rewrite everything before it gets created. Put your container in someone elses pod.

package hops

import (
	"slices"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func webhook(c *k8s.Cluster) []graph.Edge {
	const group, res = "admissionregistration.k8s.io", "mutatingwebhookconfigurations"
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, r := range can(c, sa, group, res, "create", "patch", "update") {
			// changing one only works if there is one
			i := slices.IndexFunc(c.Mutators, r.Covers)
			if r.NS != "" || r.Verb == "create" && len(r.Names) > 0 || r.Verb != "create" && i < 0 {
				continue
			}
			ask := k8s.Ask{SA: sa, Verb: r.Verb, Group: group, Resource: res}
			if r.Verb != "create" {
				ask.Name = c.Mutators[i]
			}
			for _, to := range others(c, sa, r.Grant) {
				out = append(out, graph.Edge{From: sa.ID(), To: to.ID(), How: "webhook", Src: r.Via,
					Why: r.Verb + " " + res + " from " + r.Via + ", so it can rewrite any new pod", Fix: []string{away(r.Grant, r.Verb+" "+res)},
					Look: r.Verb + " " + res + " by " + sa.User(), Ask: ask})
			}
		}
	}
	return out
}
