//rules.go  Turns the chains into alerts
// Blind spots become Falco rules, the rest becomes an audit policy. Only for what CORVUS found, not 400 rules you dont need.

package rules

import (
	"fmt"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/scan"
)

type falcoRule struct {
	Rule      string   `yaml:"rule"`
	Desc      string   `yaml:"desc"`
	Condition string   `yaml:"condition"`
	Output    string   `yaml:"output"`
	Priority  string   `yaml:"priority"`
	Tags      []string `yaml:"tags"`
}

func edges(chains []scan.Chain) []graph.Edge {
	var out []graph.Edge
	for _, c := range chains {
		out = append(out, c.Path...)
	}
	return out
}

func Falco(chains []scan.Chain) ([]byte, error) {
	const opens = "evt.type in (open, openat, openat2) and evt.is_open_read=true"
	var out []falcoRule
	add := func(what, why, cond, id, prio string, e graph.Edge) {
		ns, pod, ok := podOf(id)
		if !ok {
			return
		}
		r := falcoRule{Rule: "CORVUS " + what + " " + ns + "/" + pod, Desc: why, Priority: prio, Tags: []string{"corvus", hops.Mitre[e.How]},
			Condition: fmt.Sprintf("%s and k8s.ns.name = %q and k8s.pod.name startswith %q", cond, ns, pod),
			Output:    what + " (proc=%proc.cmdline file=%fd.name pod=%k8s.pod.name ns=%k8s.ns.name image=%container.image.repository)"}
		if !slices.ContainsFunc(out, func(x falcoRule) bool { return x.Rule == r.Rule }) {
			out = append(out, r)
		}
	}
	for _, e := range edges(chains) {
		switch e.How {
		case "token":
			add("token read", "Someone read the k8s token in this pod. If your app needs it, add: and not proc.name = your-app",
				opens+" and fd.name contains /secrets/kubernetes.io/serviceaccount and fd.name endswith /token", e.From, "WARNING", e)
		case "escape":
			add("touching the node", "This pod can get to the node, and something in it just tried",
				"evt.type in (mount, setns, init_module, finit_module, open_by_handle_at, ptrace)", e.From, "CRITICAL", e)
			add("reading other pods tokens", "This pod is reading files of other pods on the node",
				opens+" and fd.name contains /var/lib/kubelet/pods", e.From, "CRITICAL", e)
		case "imds":
			add("cloud metadata request", "This pod reached for the node's cloud metadata IP (169.254.169.254)",
				"evt.type = connect and fd.sip = 169.254.169.254", e.From, "CRITICAL", e)
		}
	}
	if len(out) == 0 {
		return []byte("#falco.yaml  Nothing to add\n# No blind spots Falco can help with here.\n[]\n"), nil
	}
	raw, err := yaml.Marshal(out)
	return append([]byte("#falco.yaml  The hops your audit log cant see\n# Made by corvus rules. Try em on a test cluster first and see how noisy they get.\n\n"), raw...), err
}

func podOf(id string) (ns, pod string, ok bool) {
	p := strings.Split(id, "/")
	if len(p) != 3 || p[0] != "pod" {
		return "", "", false
	}
	return p[1], p[2], true
}

type resources struct {
	Group string   `yaml:"group"`
	Names []string `yaml:"resources"`
}

type auditRule struct {
	Level     string      `yaml:"level"`
	Users     []string    `yaml:"users,omitempty,flow"`
	Verbs     []string    `yaml:"verbs,omitempty,flow"`
	Resources []resources `yaml:"resources,omitempty"`
	Spaces    []string    `yaml:"namespaces,omitempty,flow"`
}

func Audit(chains []scan.Chain) ([]byte, error) {
	var out []auditRule
	seen := map[string]bool{}
	for _, e := range edges(chains) {
		a := e.Ask
		if e.Blind || a.Verb == "" {
			continue
		}
		r := auditRule{Level: "Request", Users: []string{a.SA.User()}}
		if a.Resource == "secrets" || a.Sub == "token" {
			r.Level = "Metadata" // the body has the key in it, you dont want that in a log
		}
		if a.Verb == "*" {
			r.Level = "Metadata" // everything it does, secrets too
		} else {
			res := a.Resource
			if a.Sub != "" {
				res += "/" + a.Sub
			}
			r.Verbs, r.Resources = []string{a.Verb}, []resources{{a.Group, []string{res}}}
			if a.Sub == "exec" {
				r.Verbs = []string{"get", "create"} // needs the create right, but kubectl shows up as get
			}
			if a.Verb == "impersonate" || a.Verb == "bind" || a.Verb == "escalate" {
				r = auditRule{Level: "Metadata", Users: r.Users} // those verbs never show up themselves, what comes after does
			} else if a.NS != "" {
				r.Spaces = []string{a.NS}
			}
		}
		if key := fmt.Sprint(r); !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	// the wide ones go last, or they eat the specific ones
	slices.SortStableFunc(out, func(a, b auditRule) int { return len(b.Resources) - len(a.Resources) })
	out = append(out, auditRule{Level: "Metadata"})
	raw, err := yaml.Marshal(map[string]any{"apiVersion": "audit.k8s.io/v1", "kind": "Policy", "omitStages": []string{"RequestReceived"}, "rules": out})
	return append([]byte("#audit-policy.yaml  So the hops you can see really end up in the log\n# Made by corvus rules. First match wins, the last rule keeps the rest at who did what.\n\n"), raw...), err
}
