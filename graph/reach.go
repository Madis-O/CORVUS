//reach.go  The blast radius
// Everything you can get to from one dot, not just the shortest way to the crown.

package graph

import "slices"

func (g Graph) Reach(from string) []string {
	seen := map[string]bool{from: true}
	var out []string
	for queue := []string{from}; len(queue) > 0; queue = queue[1:] {
		for _, e := range g[queue[0]] {
			if !seen[e.To] {
				seen[e.To] = true
				out = append(out, e.To)
				queue = append(queue, e.To)
			}
		}
	}
	slices.Sort(out)
	return out
}
