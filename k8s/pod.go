//pod.go  What a pod drags along
// Its account, its token, and every hole in the wall between it and the node.

package k8s

import (
	"slices"
)

type Pod struct {
	Kind, NS, Name string // Kind is what made it, Deployment and so on
	SA             SA
	Labels         map[string]string
	Automount      *bool
	Holes          []Hole   // ways out to the node
	HostPort       bool     // reachable on the nodes own ip
	Nodes          []string // empty = could be anywhere
	Stale          bool     // yaml says no token, the running one still has it
}

func (p Pod) ID() string { return "pod/" + p.NS + "/" + p.Name }

type Hole struct{ Why, Fix string }

type security struct {
	Privileged bool
}

type container struct {
	Security security `yaml:"securityContext"`
	Ports    []struct {
		Container int `yaml:"containerPort"`
		Host      int `yaml:"hostPort"`
	}
}

type podSpec struct {
	SA          string `yaml:"serviceAccountName"`
	OldSA       string `yaml:"serviceAccount"` // old name for the same thing, k8s still takes it
	Automount   *bool  `yaml:"automountServiceAccountToken"`
	NodeName    string `yaml:"nodeName"`
	HostNetwork bool   `yaml:"hostNetwork"`
	Containers  []container
	Init        []container `yaml:"initContainers"`
	Ephemeral   []container `yaml:"ephemeralContainers"`
}

func (s podSpec) all() []container { return slices.Concat(s.Containers, s.Init, s.Ephemeral) }

func (s podSpec) account() string {
	switch {
	case s.SA != "":
		return s.SA
	case s.OldSA != "":
		return s.OldSA
	}
	return "default"
}

func (s podSpec) hostPort() bool {
	for _, c := range s.all() {
		for _, p := range c.Ports {
			if p.Host != 0 || s.HostNetwork && p.Container != 0 {
				return true
			}
		}
	}
	return false
}

func (s podSpec) holes(id string) []Hole {
	var out []Hole
	add := func(h Hole) {
		if !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	for _, c := range s.all() {
		if c.Security.Privileged {
			add(Hole{"container runs privileged, walls to the node are down", "turn off privileged in " + id})
		}
	}
	return out
}
