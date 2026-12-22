//cut.go  What to fix first
// Takes fixes off the map, searches again, and counts who still gets through. No fix counts if there is a way around it.

package graph

import "slices"

// Worst picks the worst thing out of everything you can reach, empty = nothing bad in there.
// closing the way to admin while the node is still open is not a fix, so this gets asked again after every cut
type Worst func(reach []string) string

func (g Graph) without(fixes ...string) Graph {
	out := Graph{}
	for from, edges := range g {
		for _, e := range edges {
			if !slices.ContainsFunc(e.Fix, func(f string) bool { return slices.Contains(fixes, f) }) {
				out[from] = append(out[from], e)
			}
		}
	}
	return out
}

// the starts that still get somewhere bad
func (g Graph) open(starts []string, worst Worst) []string {
	var out []string
	for _, s := range starts {
		if worst(g.Reach(s)) != "" {
			out = append(out, s)
		}
	}
	return out
}

// how often each fix is on a path right now
func (g Graph) candidates(starts []string, worst Worst) map[string]int {
	out := map[string]int{}
	for _, s := range starts {
		onPath := map[string]bool{}
		for _, e := range g.Path(s, worst(g.Reach(s))) {
			for _, f := range e.Fix {
				onPath[f] = true
			}
		}
		for f := range onPath {
			out[f]++
		}
	}
	return out
}

// every fix that closes everything on its own. empty = you need more than one, thats what Plan is for
func (g Graph) Single(starts []string, worst Worst) []string {
	starts = g.open(starts, worst)
	var out []string
	for f, n := range g.candidates(starts, worst) {
		if n == len(starts) && len(g.without(f).open(starts, worst)) == 0 {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return out
}

// a set of fixes that closes as much as it can, and who still gets through after all of them.
// picks the one that closes the most every round, then throws out what turned out to be useless
func (g Graph) Plan(starts []string, worst Worst) (fixes, left []string) {
	left = g.open(starts, worst)
	for {
		now := g.without(fixes...)
		best, bestOpen, bestSeen := "", 0, 0
		for f, seen := range now.candidates(left, worst) {
			open := len(now.without(f).open(left, worst))
			if best == "" || open < bestOpen || open == bestOpen && (seen > bestSeen || seen == bestSeen && f < best) {
				best, bestOpen, bestSeen = f, open, seen
			}
		}
		if best == "" {
			break // done, or only arrows nobody can fix
		}
		fixes = append(fixes, best)
		left = g.without(fixes...).open(starts, worst)
	}
	for i := 0; i < len(fixes); {
		less := slices.Delete(slices.Clone(fixes), i, i+1)
		if len(g.without(less...).open(starts, worst)) == len(left) {
			fixes = less
			continue
		}
		i++
	}
	return fixes, left
}
