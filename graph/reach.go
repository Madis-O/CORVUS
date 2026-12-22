//reach.go  The blast radius
// Everything you can get to from one dot, not just the shortest way to the crown.

package graph

// closest first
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
	return out
}

// only the part of the map you can get to, no point in asking about the rest
func (g Graph) Around(starts []string) Graph {
	out := Graph{}
	for _, s := range starts {
		for _, at := range append(g.Reach(s), s) {
			if edges := g[at]; len(edges) > 0 {
				out[at] = edges
			}
		}
	}
	return out
}
