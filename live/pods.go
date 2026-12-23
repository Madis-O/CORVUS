//pods.go  Whats really running
// Looks which pods from the yaml are up, and if the ones without a token really have none.
// Down doesnt kill a chain, it only gets a note.

package live

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Madis-O/CORVUS/k8s"
)

// where k8s puts the token when it mounts one
const tokenDir = "/var/run/secrets/kubernetes.io/serviceaccount"

type PodList struct{ Items []livePod }

type liveSec struct {
	Privileged bool
	RunAsUser  *int64                 `json:"runAsUser"`
	NonRoot    *bool                  `json:"runAsNonRoot"`
	Groups     []int64                `json:"supplementalGroups"`
	Caps       struct{ Add []string } `json:"capabilities"`
}

type liveContainer struct {
	Image           string
	SecurityContext liveSec `json:"securityContext"`
	VolumeMounts    []struct {
		Name      string
		MountPath string
		ReadOnly  bool
	}
}

type livePod struct {
	Metadata struct {
		Name, Namespace string
		Labels          map[string]string
	}
	Spec struct {
		ServiceAccountName string
		NodeName           string
		HostNetwork        bool
		HostPID            bool
		HostUsers          *bool
		SecurityContext    liveSec `json:"securityContext"`
		Containers         []liveContainer
		InitContainers     []liveContainer
		Volumes            []struct {
			Name     string
			HostPath *struct{ Path string }
		}
	}
	Status struct {
		Phase             string
		ContainerStatuses []struct {
			State struct{ Running *struct{} }
		}
	}
}

// a pod that should run without a token, and what the cluster says about that
type TokenCheck struct {
	Pod          string
	Found, Still bool
}

func Pods(context string) (PodList, error) {
	out, err := kubectl(context, nil, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return PodList{}, err
	}
	return readPods(out)
}

func readPods(raw []byte) (PodList, error) {
	var live PodList
	if err := json.Unmarshal(raw, &live); err != nil {
		return live, fmt.Errorf("cant read the pod list: %w", err)
	}
	return live, nil
}

// ids of the pods that are not up right now
func (l PodList) Down(c *k8s.Cluster) map[string]bool {
	out := map[string]bool{}
	for _, p := range c.Pods {
		out[p.ID()] = !l.up(p)
	}
	return out
}

// a pod keeps its token until it gets replaced, no matter what the yaml says.
// the ones that still have it get marked Stale in c, so their chain comes back
func (l PodList) Tokens(c *k8s.Cluster) []TokenCheck {
	var out []TokenCheck
	for n := range c.Pods {
		p := &c.Pods[n]
		if c.TokenMounted(*p) {
			continue
		}
		check := TokenCheck{Pod: p.ID()}
		for _, i := range l.Items {
			if !i.is(*p) || i.Status.Phase == "Succeeded" || i.Status.Phase == "Failed" {
				continue
			}
			check.Found = true
			if i.hasToken() {
				check.Still = true
				p.Stale = true
				p.SA.Name = i.Spec.ServiceAccountName // its the running ones token, so its account counts
				break
			}
		}
		out = append(out, check)
	}
	return out
}

func (i livePod) hasToken() bool {
	for _, c := range i.Spec.Containers {
		for _, m := range c.VolumeMounts {
			if strings.TrimSuffix(m.MountPath, "/") == tokenDir {
				return true
			}
		}
	}
	return false
}

// a deployment called web makes web-abc123, labels make sure its not web-admin-abc123
func (i livePod) is(p k8s.Pod) bool {
	m := i.Metadata
	return m.Namespace == p.NS && (m.Name == p.Name || strings.HasPrefix(m.Name, p.Name+"-")) && k8s.HasAll(m.Labels, p.Labels)
}

func (l PodList) up(p k8s.Pod) bool {
	for _, i := range l.Items {
		if !i.is(p) {
			continue
		}
		// k8s calls a crashing pod Running too, so look at the containers instead
		for _, s := range i.Status.ContainerStatuses {
			if s.State.Running != nil {
				return true
			}
		}
	}
	return false
}

// LivePodInfo returns live running pods matching p (running container, mounted token, images, nodes, hostNetwork, escape spec).
type LivePodInfo struct {
	Found       bool
	Running     bool
	HasToken    bool
	HostNetwork bool
	HasEscape   bool
	Nodes       []string
	Images      []string
}

func (l PodList) Info(p k8s.Pod) LivePodInfo {
	var info LivePodInfo
	seenNode := map[string]bool{}
	seenImg := map[string]bool{}
	for _, i := range l.Items {
		if !i.is(p) || i.Status.Phase == "Succeeded" || i.Status.Phase == "Failed" {
			continue
		}
		info.Found = true
		running := false
		for _, s := range i.Status.ContainerStatuses {
			if s.State.Running != nil {
				running = true
				break
			}
		}
		if running {
			info.Running = true
		}
		if i.hasToken() {
			info.HasToken = true
		}
		if i.Spec.HostNetwork {
			info.HostNetwork = true
		}
		if i.hasEscape() {
			info.HasEscape = true
		}
		if i.Spec.NodeName != "" && !seenNode[i.Spec.NodeName] {
			seenNode[i.Spec.NodeName] = true
			info.Nodes = append(info.Nodes, i.Spec.NodeName)
		}
		for _, ctr := range i.Spec.Containers {
			if ctr.Image != "" && !seenImg[ctr.Image] {
				seenImg[ctr.Image] = true
				info.Images = append(info.Images, ctr.Image)
			}
		}
	}
	return info
}

func (i livePod) nobody(c liveContainer) bool {
	if len(i.Spec.SecurityContext.Groups) > 0 {
		return false
	}
	user, nonRoot := i.Spec.SecurityContext.RunAsUser, i.Spec.SecurityContext.NonRoot
	if c.SecurityContext.RunAsUser != nil {
		user = c.SecurityContext.RunAsUser
	}
	if c.SecurityContext.NonRoot != nil {
		nonRoot = c.SecurityContext.NonRoot
	}
	return (user != nil && *user != 0) || (user == nil && nonRoot != nil && *nonRoot)
}

func (i livePod) hasEscape() bool {
	if i.Spec.HostUsers != nil && !*i.Spec.HostUsers {
		return false
	}
	hostPaths := map[string]string{}
	for _, v := range i.Spec.Volumes {
		if v.HostPath != nil && v.HostPath.Path != "" {
			hostPaths[v.Name] = v.HostPath.Path
		}
	}
	all := make([]liveContainer, 0, len(i.Spec.Containers)+len(i.Spec.InitContainers))
	all = append(all, i.Spec.Containers...)
	all = append(all, i.Spec.InitContainers...)
	for _, c := range all {
		if c.SecurityContext.Privileged {
			return true
		}
		if i.nobody(c) {
			continue
		}
		for _, capName := range c.SecurityContext.Caps.Add {
			if k8s.BadCap(capName, i.Spec.HostPID) {
				return true
			}
		}
		for _, m := range c.VolumeMounts {
			if hp, ok := hostPaths[m.Name]; ok && k8s.BadHostPath(hp, m.ReadOnly) {
				return true
			}
		}
	}
	return false
}
