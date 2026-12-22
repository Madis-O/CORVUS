//pods.go  Whats really running
// Looks which pods from the yaml are up on the cluster. Down doesnt kill a chain, it only gets a note.

package live

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Madis-O/CORVUS/k8s"
)

type podList struct {
	Items []struct {
		Metadata struct {
			Name, Namespace string
			Labels          map[string]string
		}
		Status struct {
			ContainerStatuses []struct {
				State struct{ Running *struct{} }
			}
		}
	}
}

// ids of the pods that are not up right now
func Down(context string, c *k8s.Cluster) (map[string]bool, error) {
	out, err := kubectl(context, nil, "get", "pods", "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	return down(out, c)
}

func down(raw []byte, c *k8s.Cluster) (map[string]bool, error) {
	var live podList
	if err := json.Unmarshal(raw, &live); err != nil {
		return nil, fmt.Errorf("cant read the pod list: %w", err)
	}
	out := map[string]bool{}
	for _, p := range c.Pods {
		out[p.ID()] = !live.up(p)
	}
	return out, nil
}

func (l podList) up(p k8s.Pod) bool {
	for _, i := range l.Items {
		m := i.Metadata
		// a deployment called web makes web-abc123, labels make sure its not web-admin-abc123
		if m.Namespace != p.NS || m.Name != p.Name && !strings.HasPrefix(m.Name, p.Name+"-") || !hasAll(m.Labels, p.Labels) {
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
