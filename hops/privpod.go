//privpod.go  Account -> node, by bringing your own privileged pod
// The badge is fine, but nobody at the door looks at what you bring in. Pod security on the namespace is that second guard.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func privPod(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, s := range starters(c, sa) {
			ns, fix := s.NS, []string{away(s.Grant, s.say())}
			if ns == "" {
				var open bool
				if ns, open = c.OpenNS(); !open {
					continue
				}
			} else {
				fix = append(fix, "label namespace "+ns+" with pod-security.kubernetes.io/enforce=baseline")
			}
			if c.Guarded(ns) {
				continue
			}
			ask := s.ask
			ask.NS = ns
			out = append(out, graph.Edge{From: sa.ID(), To: anyNode, How: "privpod", Src: s.Via,
				Why: s.say() + " from " + s.Via + ", and " + ns + " doesnt refuse a privileged one", Fix: fix,
				Look: s.say() + " in " + ns + " with privileged on, by " + sa.User(), Ask: ask, Probe: ns})
		}
	}
	return out
}
