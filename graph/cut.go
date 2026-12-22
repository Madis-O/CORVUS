//cut.go  What to fix first
// Takes one fix off the map, searches again, and counts who still gets through. Fewest left wins.

package graph

import "slices"

func (g Graph) without(fix string) Graph {
	out := Graph{}
	for from, edges := range g {
		for _, e := range edges {
			if e.Fix != fix {
				out[from] = append(out[from], e)
			}
		}
	}
	return out
}

func (g Graph) open(starts []string, to string) int {
	n := 0
	for _, s := range starts {
		if g.Path(s, to) != nil {
			n++
		}
	}
	return n
}

// all the best single fixes, and how many starts still get through after any one of them.
// no fixes back = no single fix closes anything
func (g Graph) Cut(starts []string, to string) (fixes []string, left int) {
	left = g.open(starts, to)
	tried := map[string]bool{"": true} // no Fix on the arrow = nothing you can really do there
	for _, s := range starts {
		for _, e := range g.Path(s, to) {
			if tried[e.Fix] {
				continue
			}
			tried[e.Fix] = true
			n := g.without(e.Fix).open(starts, to)
			if n < left {
				fixes, left = []string{e.Fix}, n
			} else if n == left && len(fixes) > 0 {
				fixes = append(fixes, e.Fix)
			}
		}
	}
	slices.Sort(fixes)
	return fixes, left
}
