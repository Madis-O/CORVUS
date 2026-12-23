//pod.go  What a pod drags along
// Its account, its token, and every hole in the wall between it and the node.

package k8s

import (
	"path"
	"slices"
	"strings"
)

type Pod struct {
	Kind, NS, Name string // Kind is what made it, Deployment and so on
	SA             SA
	Labels         map[string]string
	Automount      *bool
	OwnToken       bool     // mounts a token itself, automount off doesnt stop that one
	Holes          []Hole   // ways out to the node
	HostPort       bool     // reachable on the nodes own ip
	HostNetwork    bool     // shares the nodes network stack, skips NetworkPolicies and IMDSv2 hop limit
	Images         []string // container images in the pod spec
	Nodes          []string // empty = could be anywhere
	Running        bool     // came from a real cluster
	Stale          bool     // yaml says no token, the running one still has it

	full string // the real name when its a copy
}

func (p Pod) ID() string { return "pod/" + p.NS + "/" + p.Name }

type Hole struct{ Why, Fix string }

type security struct {
	Privileged bool
	User       *int64                       `yaml:"runAsUser"`
	NonRoot    *bool                        `yaml:"runAsNonRoot"`
	Groups     []int64                      `yaml:"supplementalGroups"`
	Caps       struct{ Add, Drop []string } `yaml:"capabilities"`
}

type container struct {
	Image    string
	Security security `yaml:"securityContext"`
	Ports    []struct {
		Container int `yaml:"containerPort"`
		Host      int `yaml:"hostPort"`
	}
	Mounts []struct {
		Name     string
		Path     string `yaml:"mountPath"`
		ReadOnly bool   `yaml:"readOnly"`
	} `yaml:"volumeMounts"`
}

type volume struct {
	Name      string
	HostPath  *struct{ Path string } `yaml:"hostPath"`
	Projected struct {
		Sources []struct {
			Token *struct{ Audience string } `yaml:"serviceAccountToken"`
		}
	}
}

type podSpec struct {
	SA          string   `yaml:"serviceAccountName"`
	OldSA       string   `yaml:"serviceAccount"` // old name for the same thing, k8s still takes it
	Automount   *bool    `yaml:"automountServiceAccountToken"`
	NodeName    string   `yaml:"nodeName"`
	HostPID     bool     `yaml:"hostPID"`
	HostNetwork bool     `yaml:"hostNetwork"`
	HostUsers   *bool    `yaml:"hostUsers"`
	Security    security `yaml:"securityContext"`
	Containers  []container
	Init        []container `yaml:"initContainers"`
	Ephemeral   []container `yaml:"ephemeralContainers"`
	Volumes     []volume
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

// a token volume with its own audience is for vault and friends, the k8s api refuses that one
func (s podSpec) ownToken() bool {
	for _, v := range s.Volumes {
		for _, src := range v.Projected.Sources {
			if src.Token != nil && src.Token.Audience == "" && s.mounted(v.Name) {
				return true
			}
		}
	}
	return false
}

func (s podSpec) mounted(vol string) bool {
	for _, c := range s.all() {
		for _, m := range c.Mounts {
			if m.Name == vol {
				return true
			}
		}
	}
	return false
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

func (s podSpec) images() []string {
	var out []string
	for _, c := range s.Containers {
		if c.Image != "" && !slices.Contains(out, c.Image) {
			out = append(out, c.Image)
		}
	}
	return out
}

// caps that get you onto the node on their own
var badCaps = []string{"ALL", "SYS_ADMIN", "SYS_MODULE", "SYS_RAWIO", "DAC_READ_SEARCH"}

func (s podSpec) holes(id string) []Hole {
	// own user namespace = root in here is nobody out there
	if s.HostUsers != nil && !*s.HostUsers {
		return nil
	}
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
		if s.nobody(c) {
			continue // not root, so the caps and most host files dont do anything for you
		}
		for _, raw := range c.Security.Caps.Add {
			if BadCap(raw, s.HostPID) {
				name := strings.TrimPrefix(strings.ToUpper(raw), "CAP_")
				add(Hole{"container has " + name + ", thats enough to get to the node", "drop " + name + " in " + id})
			}
		}
		for _, m := range c.Mounts {
			for _, v := range s.Volumes {
				if v.Name == m.Name && v.HostPath != nil && BadHostPath(v.HostPath.Path, m.ReadOnly) {
					add(Hole{"mounts " + v.HostPath.Path + " from the node", "take the hostPath " + v.HostPath.Path + " out of " + id})
				}
			}
		}
	}
	return out
}

// container setting beats the pod setting. extra groups could still open a socket, so then its not nobody
func (s podSpec) nobody(c container) bool {
	user, nonRoot := s.Security.User, s.Security.NonRoot
	if c.Security.User != nil {
		user = c.Security.User
	}
	if c.Security.NonRoot != nil {
		nonRoot = c.Security.NonRoot
	}
	if len(s.Security.Groups) > 0 {
		return false
	}
	return user != nil && *user != 0 || user == nil && nonRoot != nil && *nonRoot
}

// BadCap reports whether adding raw capability lets a root container escape to the node.
func BadCap(raw string, hostPID bool) bool {
	name := strings.TrimPrefix(strings.ToUpper(raw), "CAP_")
	return slices.Contains(badCaps, name) || (name == "SYS_PTRACE" && hostPID)
}

// BadHostPath reports whether mounting host path p (read-only or read-write) lets a root container escape or steal tokens.
func BadHostPath(p string, readOnly bool) bool {
	if p == "" {
		return false
	}
	p = path.Clean(p)
	// talking to the container runtime works fine on a read only mount
	if strings.HasSuffix(p, "docker.sock") || strings.HasSuffix(p, "containerd.sock") || strings.HasSuffix(p, "crio.sock") {
		return true
	}
	// reading these is already enough, thats where the tokens of the other pods are
	for _, dir := range []string{"/var/lib/kubelet", "/etc/kubernetes"} {
		if dir == p || strings.HasPrefix(dir, strings.TrimSuffix(p, "/")+"/") || strings.HasPrefix(p, "/var/lib/kubelet/pods") {
			return true
		}
	}
	if readOnly {
		return p == "/run" || p == "/var/run" // the sockets live in there
	}
	// and writing to these means the node runs your stuff
	for _, dir := range []string{"/etc", "/root", "/proc", "/run", "/var/run", "/usr", "/bin", "/sbin", "/opt", "/var/spool/cron"} {
		if p == dir {
			return true
		}
	}
	return p == "/etc/cron.d" || p == "/etc/systemd" || p == "/root/.ssh"
}
