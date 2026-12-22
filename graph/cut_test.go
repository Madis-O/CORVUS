//cut_test.go  Is the fix a real fix
// A cut only counts if there is no other way around it.

package graph

import (
	"slices"
	"testing"
)

func TestCut(t *testing.T) {
	worst := func(reach []string) string {
		for _, bad := range []string{"admin", "node"} {
			if slices.Contains(reach, bad) {
				return bad
			}
		}
		return ""
	}
	arrow := func(from, to string, fix ...string) Edge { return Edge{From: from, To: to, Fix: fix} }
	for name, tc := range map[string]struct {
		edges  []Edge
		single []string
		plan   int // how many fixes it takes
		left   int
	}{
		"all go through runner": {[]Edge{arrow("a", "runner", "1"), arrow("b", "runner", "2"), arrow("runner", "admin", "3")}, []string{"3"}, 1, 0},
		"exec has a way around": {[]Edge{arrow("a", "runner", "exec"), arrow("a", "runner", "runpod"), arrow("runner", "admin", "3")}, []string{"3"}, 1, 0},
		"any of them works":     {[]Edge{arrow("a", "x", "1"), arrow("x", "admin", "2")}, []string{"1", "2"}, 1, 0},
		"two fixes, one arrow":  {[]Edge{arrow("a", "admin", "1", "2")}, []string{"1", "2"}, 1, 0},
		"two doors":             {[]Edge{arrow("a", "admin", "1"), arrow("b", "admin", "2")}, nil, 2, 0},
		"one door, two ways":    {[]Edge{arrow("a", "admin", "1"), arrow("a", "admin", "2")}, nil, 2, 0},
		"same fix, two arrows":  {[]Edge{arrow("a", "admin", "1"), arrow("b", "admin", "1")}, []string{"1"}, 1, 0},
		"arrow you cant fix":    {[]Edge{arrow("a", "admin")}, nil, 0, 1},
		"admin gone, node open": {[]Edge{arrow("a", "x", "1"), arrow("x", "admin", "2"), arrow("x", "node", "3")}, []string{"1"}, 1, 0},
		"one of em is stuck":    {[]Edge{arrow("a", "admin"), arrow("b", "admin", "1")}, nil, 1, 1},
	} {
		g := Graph{}
		g.Add(tc.edges...)
		var starts []string
		for _, s := range []string{"a", "b"} {
			if len(g[s]) > 0 {
				starts = append(starts, s)
			}
		}
		if got := g.Single(starts, worst); !slices.Equal(got, tc.single) {
			t.Errorf("%s: want %v, got %v", name, tc.single, got)
		}
		if fixes, left := g.Plan(starts, worst); len(fixes) != tc.plan || len(left) != tc.left {
			t.Errorf("%s: want %d fixes with %d left, got %v with %v", name, tc.plan, tc.left, fixes, left)
		}
	}
}
