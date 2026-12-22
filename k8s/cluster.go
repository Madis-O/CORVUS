//cluster.go  What CORVUS knows about a cluster
// Pods, accounts, services and who is allowed what. Just the parts an attacker cares about.

package k8s

import (
	"cmp"
	"slices"

	"github.com/Madis-O/CORVUS/cloud"
)

type Cluster struct {
	Pods     []Pod
	Services []Service
	Routes   []Route
	NetPols  []NetworkPolicy
	Tokens   []TokenSecret
	Roles    map[string][]Rule // "ns/name", cluster roles are "/name"
	Bindings []Binding
	Clouds   map[SA]string     // account -> the cloud role it can become
	AWS      *cloud.IAM        // optional AWS IAM roles & policies loaded from .tf / .json
	Level    map[string]string // namespace -> pod security level it enforces
	Policies []string          // admission rules CORVUS cant read
	Mutators []string          // webhooks that rewrite what gets created
	Where    map[string]string // id -> file:line
	Minor    int               // k8s 1.x, 0 = assume a new one

	file       string // the one its reading right now
	automount  map[SA]*bool
	labels     map[string]map[string]string   // cluster role -> its labels
	aggregates map[string][]map[string]string // cluster role -> picks up roles with these labels
}

type SA struct{ NS, Name string }

func (s SA) ID() string { return "sa/" + s.NS + "/" + s.Name }

// how k8s itself writes it, in rbac and in the audit log
func (s SA) User() string { return "system:serviceaccount:" + s.NS + ":" + s.Name }

// a secret with an accounts token in it. same namespace as the account, k8s forces that
type TokenSecret struct {
	Name string
	SA   SA
}

func (t TokenSecret) ID() string { return "secret/" + t.SA.NS + "/" + t.Name }

// pod setting beats the account setting, and k8s mounts it when nobody says anything
func (c *Cluster) TokenMounted(p Pod) bool {
	if p.Stale || p.OwnToken {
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

// baseline and restricted both refuse privileged, host paths and the rest of the bad stuff
func (c *Cluster) Guarded(ns string) bool {
	return c.Level[ns] == "baseline" || c.Level[ns] == "restricted"
}

// can this pod really get out. one thats already running doesnt care what the namespace says now
func (c *Cluster) Escapes(p Pod) bool { return len(p.Holes) > 0 && (p.Running || !c.Guarded(p.NS)) }

// a namespace where nobody stops a privileged pod. these two are in every cluster, yaml or not
func (c *Cluster) OpenNS() (string, bool) {
	names := []string{"default", "kube-system"}
	for _, sa := range c.SAs() {
		names = append(names, sa.NS)
	}
	for _, ns := range names {
		if !c.Guarded(ns) {
			return ns, true
		}
	}
	return "", false
}
