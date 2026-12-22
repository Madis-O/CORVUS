//imds.go  Pod -> cloud node metadata (169.254.169.254)
// hostNetwork puts a pod on the node's own stack, skipping IMDSv2 hop-limit=1 and every CNI NetworkPolicy.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func imds(c *k8s.Cluster) []graph.Edge {
	var out []graph.Edge
	for _, p := range c.Pods {
		if !p.HostNetwork {
			continue
		}
		if !p.Running && c.Guarded(p.NS) {
			continue
		}
		fix := []string{"turn off hostNetwork in " + p.ID()}
		if !p.Running {
			fix = append(fix, "set pod-security.kubernetes.io/enforce: baseline on ns/"+p.NS)
		}
		out = append(out, graph.Edge{
			From:  p.ID(),
			To:    "cloud/node-imds",
			How:   "imds",
			Src:   p.ID(),
			Why:   "hostNetwork skips IMDSv2 hop limit and NetworkPolicies, pod can ask 169.254.169.254 for node cloud creds",
			Fix:   fix,
			Look:  "outbound request to 169.254.169.254 (cloud metadata), not in audit log, needs Falco or Tetragon on the node",
			Blind: true,
		})
	}
	return out
}
