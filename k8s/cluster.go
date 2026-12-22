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
	Ingress  []Ingress
	Tokens   []TokenSecret
	Roles    map[string][]Rule // "ns/name", cluster roles are "/name"
	Bindings []Binding

	automount map[SA]*bool
}

type SA struct{ NS, Name string }

func (s SA) ID() string { return "sa/" + s.NS + "/" + s.Name }

// how k8s itself writes it, in rbac and in the audit log
func (s SA) User() string { return "system:serviceaccount:" + s.NS + ":" + s.Name }

type Pod struct {
	NS, Name   string
	SA         SA
	Labels     map[string]string
	Automount  *bool
	Privileged bool
	Node       string
	Stale      bool // yaml says no token, the running one still has it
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

// a secret with an accounts token in it. same namespace as the account, k8s forces that
type TokenSecret struct {
	Name string
	SA   SA
}

type Ingress struct {
	NS       string
	Services []string // names it sends traffic to, always in its own namespace
}

func (c *Cluster) public(s Service) bool {
	return s.Type == "NodePort" || s.Type == "LoadBalancer" ||
		slices.ContainsFunc(c.Ingress, func(i Ingress) bool {
			return i.NS == s.NS && slices.Contains(i.Services, s.Name)
		})
}

// pods the outside can reach
func (c *Cluster) Exposed() []Pod {
	var out []Pod
	for _, p := range c.Pods {
		if slices.ContainsFunc(c.Services, func(s Service) bool {
			return c.public(s) && s.picks(p)
		}) {
			out = append(out, p)
		}
	}
	return out
}

// pod setting beats the account setting, and k8s mounts it when nobody says anything
func (c *Cluster) TokenMounted(p Pod) bool {
	if p.Stale {
		return true
	}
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
