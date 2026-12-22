//rbac.go  Who can do what
// Answers "can this account do X, and where" the same way the k8s api would.

package k8s

import (
	"fmt"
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
}

// every cluster has these, but nobody has em in their yaml. only the parts the hops look at
func builtin() map[string][]Rule {
	edit := []Rule{
		{Groups: []string{""}, Resources: []string{"pods", "pods/exec"}, Verbs: []string{"create"}},
		{Groups: []string{""}, Resources: []string{"secrets"}, Verbs: []string{"get", "list", "watch"}},
	}
	all := []string{"*"}
	return map[string][]Rule{
		"/cluster-admin": {{Groups: all, Resources: all, Verbs: all}},
		"/admin":         edit,
		"/edit":          edit,
		"/view":          nil,
	}
}

func (c *Cluster) Grants(sa SA, verb, group, resource string) []Grant {
	var out []Grant
	for _, b := range c.Bindings {
		if !slices.ContainsFunc(b.Subjects, func(s Subject) bool { return s.is(sa) }) {
			continue
		}
		for _, r := range c.Roles[b.Role] {
			if has(r.Verbs, verb) && has(r.Groups, group) && hasResource(r.Resources, resource) {
				out = append(out, Grant{NS: b.NS, Names: r.Names, Via: b.String()})
			}
		}
	}
	return out
}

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
		return s.Name == "system:serviceaccount:"+sa.NS+":"+sa.Name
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

// a binding to a role we cant see could be hiding a chain
func (c *Cluster) Notes() []string {
	var out []string
	for _, b := range c.Bindings {
		if _, ok := c.Roles[b.Role]; !ok {
			out = append(out, fmt.Sprintf("%s points at role %s and thats not in the yaml, skipped", b, b.Role))
		}
	}
	return out
}
