//podpatch.go  Account -> pod, by swapping the image
// You cant change much on a running pod, but the image you can. Same pod, same account, your code.

package hops

import (
	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func podPatch(c *k8s.Cluster) []graph.Edge {
	return intoPods(c, "podpatch", "pods", "patch", "update")
}
