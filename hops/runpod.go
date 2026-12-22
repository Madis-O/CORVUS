//runpod.go  Account -> every account next to it
// If you can make pods you pick which account they run as. k8s never asks if thats ok.
// A deployment or a job counts too, k8s makes the pod for you then.

package hops

import (
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

var makers = []struct{ group, plural, kind string }{
	{"", "pods", "Pod"},
	{"apps", "deployments", "Deployment"},
	{"apps", "daemonsets", "DaemonSet"},
	{"apps", "statefulsets", "StatefulSet"},
	{"apps", "replicasets", "ReplicaSet"},
	{"batch", "jobs", "Job"},
	{"batch", "cronjobs", "CronJob"},
	{"", "replicationcontrollers", "ReplicationController"},
}

// one binding that lets you start pods, with everything it lets you do it with
type starter struct {
	k8s.Grant
	what []string
	how  string
	ask  k8s.Ask
}

func (s starter) say() string { return strings.Join(s.what, ", ") }

func starters(c *k8s.Cluster, sa k8s.SA) []*starter {
	var out []*starter
	add := func(r right, plural, how string, ask k8s.Ask) {
		what := r.Verb + " " + plural
		for _, s := range out {
			if s.Via == r.Via && s.NS == r.NS {
				s.what = append(s.what, what)
				return
			}
		}
		out = append(out, &starter{r.Grant, []string{what}, how, ask})
	}
	for _, m := range makers {
		how := "workload"
		if m.plural == "pods" {
			how = "runpod"
		}
		creates := map[string]bool{}
		for _, r := range can(c, sa, m.group, m.plural, "create") {
			// create with resourceNames never matches, a new thing has no name yet when k8s checks
			if len(r.Names) == 0 {
				creates[r.Via] = true
				add(r, m.plural, how, k8s.Ask{SA: sa, Verb: "create", Group: m.group, Resource: m.plural})
			}
		}
		if m.plural == "pods" {
			continue // the account of a running pod cant be changed, thats podpatch
		}
		for _, r := range can(c, sa, m.group, m.plural, "patch", "update") {
			if creates[r.Via] {
				continue
			}
			// only works where there is one to change
			done := map[string]bool{}
			for _, p := range c.Pods {
				if p.Kind == m.kind && r.In(p.NS) && r.Covers(p.Name) && !done[p.NS] {
					done[p.NS] = true
					here := r
					here.NS = p.NS
					add(here, m.plural, how, k8s.Ask{SA: sa, Verb: r.Verb, Group: m.group, Resource: m.plural, Name: p.Name})
				}
			}
		}
	}
	return out
}

func runPod(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, sa := range c.SAs() {
		for _, s := range starters(c, sa) {
			for _, to := range others(c, sa, s.Grant) {
				ask := s.ask
				ask.NS = to.NS
				out = append(out, graph.Edge{From: sa.ID(), To: to.ID(), How: s.how, Src: s.Via,
					Why: s.say() + " from " + s.Via, Fix: []string{away(s.Grant, s.say())},
					Look: s.say() + " in " + to.NS + " by " + sa.User(), Ask: ask})
			}
		}
	}
	return out
}
