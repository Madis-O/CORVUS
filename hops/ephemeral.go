//ephemeral.go  Account -> pod, with your own tools
// kubectl debug drops an extra container in a running pod. Works on images without a shell too.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func ephemeral(c *k8s.Cluster) []graph.Edge {
	return intoPods(c, "ephemeral", "pods/ephemeralcontainers", "patch", "update")
}
