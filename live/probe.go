//probe.go  Would the cluster take a privileged pod
// A dry run goes through every admission rule there is and then throws the pod away. Nothing gets made.

package live

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
)

// drops the arrows that need a privileged pod where the cluster says no. says what it dropped and what it couldnt check
func Probe(context string, g graph.Graph) (graph.Graph, []string) {
	return probe(g, func(ns string) error {
		_, err := kubectl(context, privileged(ns), "create", "--dry-run=server", "-f", "-")
		return err
	})
}

func probe(g graph.Graph, try func(ns string) error) (graph.Graph, []string) {
	var spaces, says []string
	for _, edges := range g {
		for _, e := range edges {
			if e.Probe != "" && !slices.Contains(spaces, e.Probe) {
				spaces = append(spaces, e.Probe)
			}
		}
	}
	slices.Sort(spaces)
	refused := map[string]bool{}
	for _, ns := range spaces {
		err := try(ns)
		switch {
		case err == nil:
		case denied(err.Error()):
			refused[ns] = true
			says = append(says, "tried a privileged pod in "+ns+" (dry run), the cluster refuses it. dropped")
		default:
			says = append(says, "couldnt try a privileged pod in "+ns+", so that one stays a maybe. "+firstLine(err.Error()))
		}
	}
	out := graph.Graph{}
	for _, edges := range g {
		for _, e := range edges {
			if !refused[e.Probe] {
				out.Add(e)
			}
		}
	}
	return out, says
}

// "you cant do that" (rbac, says something about you) is not the same as "that pod is not allowed"
func denied(msg string) bool {
	return strings.Contains(msg, "violates PodSecurity") || strings.Contains(msg, "denied the request") ||
		strings.Contains(msg, "ValidatingAdmissionPolicy")
}

func firstLine(s string) string {
	line, _, _ := strings.Cut(strings.TrimSpace(s), "\n")
	return line
}

func privileged(ns string) []byte {
	raw, _ := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": "corvus-dry-run", "namespace": ns},
		"spec": map[string]any{"containers": []any{map[string]any{
			"name": "x", "image": "registry.k8s.io/pause:3.10", "securityContext": map[string]any{"privileged": true},
		}}},
	})
	return raw
}
