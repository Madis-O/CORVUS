//cloud.go  Pod -> aws, google or azure
// Some accounts are tied to a cloud role. Own the pod and you walk right out of the cluster.

package hops

import (
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func cloud(c *k8s.Cluster) []graph.Edge {
	const look = "login to the cloud role, thats in the logs of your cloud (CloudTrail and friends)"
	var out []graph.Edge
	for _, p := range c.Pods {
		role := c.Clouds[p.SA]
		// azure only does it when the pod asks for it
		if role == "" || strings.HasPrefix(role, "azure ") && p.Labels["azure.workload.identity/use"] != "true" {
			continue
		}
		out = append(out, graph.Edge{From: p.ID(), To: resolveAWSNode(c, role), How: "cloud", Src: p.SA.ID(),
			Why: p.SA.ID() + " is tied to " + role, Fix: []string{"give " + p.ID() + " an account without the cloud role"},
			Look: look, Blind: true})
	}
	// a normal token doesnt work at the cloud, you need a pod or a token made for it
	roles := map[string]string{}
	for sa, role := range c.Clouds {
		roles[sa.ID()] = role
	}
	for _, e := range append(runPod(c), tokenReq(c)...) {
		if role := roles[e.To]; role != "" {
			e.Why += ", and " + e.To + " is tied to " + role
			e.To = resolveAWSNode(c, role)
			out = append(out, e)
		}
	}
	return out
}
