//hops.go  List of tricks
// One attacker trick = one file in here. Write it, add it to all, done.

package hops

import (
	"fmt"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

var all = []func(*k8s.Cluster) []graph.Edge{
	admin, token, exec, ephemeral, podPatch, runPod, privPod, secret, plant, tokenReq,
	impersonate, bind, escalate, csr, webhook, nodeProxy, escape, node, cloud, imds, awsIAM,
}

func Build(c *k8s.Cluster) graph.Graph {
	g := graph.Graph{}
	for _, hop := range all {
		for _, e := range hop(c) {
			if e.From != e.To {
				g.Add(e)
			}
		}
	}
	return g
}

const rbac = "rbac.authorization.k8s.io"

type right struct {
	k8s.Grant
	Verb string
}

// any of these verbs will do. same binding twice only counts once
func can(c *k8s.Cluster, sa k8s.SA, group, resource string, verbs ...string) []right {
	var out []right
	seen := map[string]bool{}
	for _, v := range verbs {
		for _, g := range c.Grants(sa, v, group, resource) {
			key := fmt.Sprint(g.NS, g.Names, g.Via)
			if !seen[key] {
				seen[key] = true
				out = append(out, right{g, v})
			}
		}
	}
	return out
}

// you cant take one right out of a role k8s ships itself, so then the whole role has to go
func away(g k8s.Grant, what string) string {
	switch {
	case g.All:
		return "take * on * away from " + g.Via + ", give it only what it needs"
	case g.Role == "/edit" || g.Role == "/admin":
		return "swap " + strings.TrimPrefix(g.Role, "/") + " for a smaller role in " + g.Via
	}
	return "take " + what + " away from " + g.Via
}

// when it takes two rights, losing one of em is enough
func fixes(a, b string) []string {
	if a == b {
		return []string{a}
	}
	return []string{a, b}
}

func others(c *k8s.Cluster, sa k8s.SA, g k8s.Grant) []k8s.SA {
	var out []k8s.SA
	for _, to := range c.SAs() {
		if to != sa && g.In(to.NS) {
			out = append(out, to)
		}
	}
	return out
}
