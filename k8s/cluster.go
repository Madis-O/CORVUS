//cluster.go  What CORVUS knows about a cluster
// Pods, accounts, services and who is allowed what. Just the parts an attacker cares about.

package k8s

import (
	"cmp"
	"slices"
)

type Cluster struct {
	Pods     []Pod
	Services []Service
	Roles    map[string][]Rule // "ns/name", cluster roles are "/name"
	Bindings []Binding

	automount map[SA]*bool
}

type SA struct{ NS, Name string }

func (s SA) ID() string { return "sa/" + s.NS + "/" + s.Name }

type Pod struct {
	NS, Name  string
	SA        SA
	Labels    map[string]string
	Automount *bool
}

func (p Pod) ID() string { return "pod/" + p.NS + "/" + p.Name }

type Service struct {
	NS, Name, Type string
	Selector       map[string]string
}

func (s Service) picks(p Pod) bool {
	if s.NS != p.NS || len(s.Selector) == 0 {
		return false
	}
	for k, v := range s.Selector {
		if got, ok := p.Labels[k]; !ok || got != v {
			return false
		}
	}
	return true
}

// pods the outside can reach. no ingress yet
func (c *Cluster) Exposed() []Pod {
	var out []Pod
	for _, p := range c.Pods {
		if slices.ContainsFunc(c.Services, func(s Service) bool {
			return (s.Type == "NodePort" || s.Type == "LoadBalancer") && s.picks(p)
		}) {
			out = append(out, p)
		}
	}
	return out
}

// pod setting beats the account setting, and k8s mounts it when nobody says anything
func (c *Cluster) TokenMounted(p Pod) bool {
	if p.Automount != nil {
		return *p.Automount
	}
	if a := c.automount[p.SA]; a != nil {
		return *a
	}
	return true
}

func (c *Cluster) SAs() []SA {
	seen := map[SA]bool{}
	for s := range c.automount {
		seen[s] = true
	}
	for _, p := range c.Pods {
		seen[p.SA] = true
	}
	out := make([]SA, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b SA) int {
		return cmp.Or(cmp.Compare(a.NS, b.NS), cmp.Compare(a.Name, b.Name))
	})
	return out
}
