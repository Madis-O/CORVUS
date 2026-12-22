//cut_test.go  Is the fix a real fix
// A cut only counts if there is no other way around it.

package graph

import (
	"slices"
	"testing"
)

func TestCut(t *testing.T) {
	arrow := func(from, to, fix string) Edge { return Edge{From: from, To: to, Fix: fix} }
	for name, tc := range map[string]struct {
		edges []Edge
		fixes []string
		left  int
	}{
		"all go through runner": {[]Edge{arrow("a", "runner", "1"), arrow("b", "runner", "2"), arrow("runner", "admin", "3")}, []string{"3"}, 0},
		"exec has a way around": {[]Edge{arrow("a", "runner", "exec"), arrow("a", "runner", "runpod"), arrow("runner", "admin", "3")}, []string{"3"}, 0},
		"any of them works":     {[]Edge{arrow("a", "x", "1"), arrow("x", "admin", "2")}, []string{"1", "2"}, 0},
		"only gets one of two":  {[]Edge{arrow("a", "admin", "1"), arrow("b", "admin", "2")}, []string{"1", "2"}, 1},
		"one fix isnt enough":   {[]Edge{arrow("a", "admin", "1"), arrow("a", "admin", "2")}, nil, 1},
		"same fix, two arrows":  {[]Edge{arrow("a", "admin", "1"), arrow("b", "admin", "1")}, []string{"1"}, 0},
		"arrow you cant fix":    {[]Edge{arrow("a", "admin", "")}, nil, 1},
	} {
		g := Graph{}
		g.Add(tc.edges...)
		var starts []string
		for _, s := range []string{"a", "b"} {
			if len(g[s]) > 0 {
				starts = append(starts, s)
			}
		}
		fixes, left := g.Cut(starts, "admin")
		if !slices.Equal(fixes, tc.fixes) || left != tc.left {
			t.Errorf("%s: want %v with %d left, got %v with %d", name, tc.fixes, tc.left, fixes, left)
		}
	}
}
