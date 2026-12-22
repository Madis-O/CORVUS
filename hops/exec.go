//exec.go  Account -> pod
// Allowed to exec means a shell in someone elses pod.

package hops

import (
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func exec(c *k8s.Cluster) []graph.Edge {
	verbs := []string{"create"}
	if c.Minor > 0 && c.Minor < 35 {
		verbs = append(verbs, "get") // before 1.35 a websocket got you in with just get
	}
	return intoPods(c, "exec", "pods/exec", verbs...)
}

// one pod per arrow, for everything that ends up inside a running pod
func intoPods(c *k8s.Cluster, how, resource string, verbs ...string) []graph.Edge {
	res, sub, _ := strings.Cut(resource, "/")
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, r := range can(c, sa, "", resource, verbs...) {
			look := r.Verb + " " + resource
			if sub == "exec" {
				look = "get or create " + resource // kubectl uses a websocket now and that gets logged as get
			}
			for _, p := range c.Pods {
				if name, ok := named(r.Names, p.Name); ok && r.In(p.NS) {
					out = append(out, graph.Edge{From: sa.ID(), To: p.ID(), How: how, Src: r.Via,
						Why: r.Verb + " " + resource + " from " + r.Via, Fix: []string{away(r.Grant, r.Verb+" "+resource)},
						Look: look + " in " + p.NS + " by " + sa.User(),
						Ask:  k8s.Ask{SA: sa, Verb: r.Verb, Resource: res, Sub: sub, NS: p.NS, Name: name}})
				}
			}
		}
	}
	return out
}

// a deployment called web makes pods called web-abc123, so the start has to count too
func named(names []string, pod string) (string, bool) {
	if len(names) == 0 {
		return "", true
	}
	i := slices.IndexFunc(names, func(n string) bool {
		return n == pod || strings.HasPrefix(n, pod+"-")
	})
	if i < 0 {
		return "", false
	}
	return names[i], true
}
