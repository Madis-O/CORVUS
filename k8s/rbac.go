//rbac.go  Who can do what
// Answers "can this account do X, and where" the same way the k8s api would.

package k8s

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

type Rule struct {
	Groups    []string `yaml:"apiGroups"`
	Resources []string `yaml:"resources"`
	Verbs     []string `yaml:"verbs"`
	Names     []string `yaml:"resourceNames"`
}

type Subject struct{ Kind, Name, Namespace string }

type Binding struct {
	NS, Name string // no NS = whole cluster
	Role     string // key in Cluster.Roles
	Subjects []Subject
}

type Grant struct {
	NS    string   // empty = everywhere
	Names []string // empty = all of them
	Via   string
	Role  string
	All   bool // its everything on everything, not just this
}

// every cluster has these, but nobody has em in their yaml. copied from a real 1.37 cluster, only the parts the hops look at
func builtin() map[string][]Rule {
	core, all := []string{""}, []string{"*"}
	write := []string{"create", "patch", "update"}
	edit := []Rule{
		{Groups: core, Resources: []string{"pods", "pods/exec", "secrets", "serviceaccounts", "replicationcontrollers"}, Verbs: write},
		{Groups: core, Resources: []string{"pods/exec", "secrets"}, Verbs: []string{"get", "list", "watch"}},
		{Groups: core, Resources: []string{"serviceaccounts"}, Verbs: []string{"impersonate"}},
		{Groups: core, Resources: []string{"serviceaccounts/token"}, Verbs: []string{"create"}},
		{Groups: []string{"apps"}, Resources: []string{"daemonsets", "deployments", "replicasets", "statefulsets"}, Verbs: write},
		{Groups: []string{"batch"}, Resources: []string{"cronjobs", "jobs"}, Verbs: write},
	}
	admin := append(slices.Clone(edit), Rule{Groups: []string{rbacGroup}, Resources: []string{"roles", "rolebindings"}, Verbs: write})
	return map[string][]Rule{
		"/cluster-admin": {{Groups: all, Resources: all, Verbs: all}},
		"/admin":         admin,
		"/edit":          edit,
		"/view":          nil,
	}
}

const rbacGroup = "rbac.authorization.k8s.io"

// some cluster roles just collect the rules of others by label. twice, cause a collector can collect a collector
func (c *Cluster) aggregate() {
	const std = rbacGroup + "/aggregate-to-"
	yes := func(names ...string) (out []map[string]string) {
		for _, n := range names {
			out = append(out, map[string]string{std + n: "true"})
		}
		return out
	}
	pick := map[string][]map[string]string{"/view": yes("view"), "/edit": yes("edit", "view"), "/admin": yes("admin", "edit", "view")}
	own := maps.Clone(c.Roles)
	for key, sel := range c.aggregates {
		pick[key], own[key] = sel, nil // k8s throws away whatever rules it had itself
	}
	for range 2 {
		for key, sel := range pick {
			rules := slices.Clone(own[key])
			for _, other := range slices.Sorted(maps.Keys(c.labels)) {
				if other != key && slices.ContainsFunc(sel, func(want map[string]string) bool { return len(want) > 0 && HasAll(c.labels[other], want) }) {
					rules = append(rules, c.Roles[other]...)
				}
			}
			c.Roles[key] = rules
		}
	}
}

func HasAll(got, want map[string]string) bool {
	for k, v := range want {
		if x, ok := got[k]; !ok || x != v {
			return false
		}
	}
	return true
}

// everything on everything
func (r Rule) all() bool {
	return has(r.Verbs, "*") && has(r.Groups, "*") && slices.Contains(r.Resources, "*") && len(r.Names) == 0
}

// all the places this account may do this. a binding thats already full admin only shows up when you ask for "*",
// otherwise one admin account draws a thousand arrows nobody needs
func (c *Cluster) Grants(sa SA, verb, group, resource string) []Grant {
	var out []Grant
	for _, b := range c.BoundTo(sa) {
		rules := c.Roles[b.Role]
		if verb != "*" && b.NS == "" && slices.ContainsFunc(rules, Rule.all) {
			continue
		}
		for _, r := range rules {
			if has(r.Verbs, verb) && has(r.Groups, group) && hasResource(r.Resources, resource) {
				out = append(out, Grant{NS: b.NS, Names: r.Names, Via: b.String(), Role: b.Role, All: r.all()})
			}
		}
	}
	return out
}

func (c *Cluster) BoundTo(sa SA) []Binding {
	var out []Binding
	for _, b := range c.Bindings {
		if slices.ContainsFunc(b.Subjects, func(s Subject) bool { return s.is(sa) }) {
			out = append(out, b)
		}
	}
	return out
}

// is this role everything on everything
func (c *Cluster) AllOn(role string) bool { return slices.ContainsFunc(c.Roles[role], Rule.all) }

func (g Grant) In(ns string) bool { return g.NS == "" || g.NS == ns }

func (g Grant) Covers(name string) bool { return len(g.Names) == 0 || slices.Contains(g.Names, name) }

func (b Binding) String() string {
	if b.NS == "" {
		return "clusterrolebinding/" + b.Name
	}
	return "rolebinding/" + b.NS + "/" + b.Name
}

func (s Subject) is(sa SA) bool {
	switch s.Kind {
	case "ServiceAccount":
		return s.Namespace == sa.NS && s.Name == sa.Name
	case "User":
		return s.Name == sa.User()
	case "Group":
		return s.Name == "system:authenticated" || s.Name == "system:serviceaccounts" ||
			s.Name == "system:serviceaccounts:"+sa.NS
	}
	return false
}

func has(list []string, want string) bool {
	return slices.Contains(list, "*") || slices.Contains(list, want)
}

// "*/exec" is a thing, "pods/*" isnt
func hasResource(list []string, want string) bool {
	_, sub, ok := strings.Cut(want, "/")
	return has(list, want) || ok && slices.Contains(list, "*/"+sub)
}

// stuff that could hide a chain, or make one up
func (c *Cluster) Notes() []string {
	var out []string
	for _, b := range c.Bindings {
		if _, ok := c.Roles[b.Role]; !ok {
			out = append(out, fmt.Sprintf("%s points at role %s and thats not in the yaml, skipped", b, b.Role))
		}
		for _, s := range b.Subjects {
			if s.Kind == "Group" && s.Name == "system:unauthenticated" || s.Kind == "User" && s.Name == "system:anonymous" {
				if !slices.Contains(publicRoles, b.Role) {
					out = append(out, fmt.Sprintf("%s gives %s to people without any login", b, strings.TrimPrefix(b.Role, "/")))
				}
			}
		}
	}
	for _, p := range c.Pods {
		if len(p.Holes) > 0 && !c.Escapes(p) {
			out = append(out, fmt.Sprintf("%s %s, but %s enforces %s so k8s wont start it", p.ID(), p.Holes[0].Why, p.NS, c.Level[p.NS]))
		}
	}
	if len(c.Policies) > 0 {
		out = append(out, fmt.Sprintf("found %s, CORVUS cant read those rules. --ask tries them for real with a dry run", strings.Join(c.Policies, ", ")))
	}
	return out
}

// k8s opens these to everybody itself, nothing in there
var publicRoles = []string{"/system:public-info-viewer", "/system:discovery", "/system:basic-user", "/system:service-account-issuer-discovery"}
