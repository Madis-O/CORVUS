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

type podList struct{ Items []livePod }

type livePod struct {
	Metadata struct {
		Name, Namespace string
		Labels          map[string]string
	}
	Spec struct {
		ServiceAccountName string
		Containers         []struct {
			VolumeMounts []struct{ MountPath string }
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

func Pods(context string) (podList, error) {
	out, err := kubectl(context, nil, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return podList{}, err
	}
	return readPods(out)
}

func readPods(raw []byte) (podList, error) {
	var live podList
	if err := json.Unmarshal(raw, &live); err != nil {
		return live, fmt.Errorf("cant read the pod list: %w", err)
	}
	return live, nil
}

// ids of the pods that are not up right now
func (l podList) Down(c *k8s.Cluster) map[string]bool {
	out := map[string]bool{}
	for _, p := range c.Pods {
		out[p.ID()] = !l.up(p)
	}
	return out
}

// a pod keeps its token until it gets replaced, no matter what the yaml says.
// the ones that still have it get marked Stale in c, so their chain comes back
func (l podList) Tokens(c *k8s.Cluster) []TokenCheck {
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
	return m.Namespace == p.NS && (m.Name == p.Name || strings.HasPrefix(m.Name, p.Name+"-")) && hasAll(m.Labels, p.Labels)
}

func (l podList) up(p k8s.Pod) bool {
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

func hasAll(got, want map[string]string) bool {
	for k, v := range want {
		if x, ok := got[k]; !ok || x != v {
			return false
		}
	}
	return true
}
