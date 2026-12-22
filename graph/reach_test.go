//reach_test.go  How far does it go
// Side paths count, loops dont hang it, and it never counts itself.

package graph

import (
	"slices"
	"testing"
)

func TestReach(t *testing.T) {
	g := Graph{}
	g.Add(Edge{From: "a", To: "b"}, Edge{From: "a", To: "side"}, Edge{From: "b", To: "c"}, Edge{From: "c", To: "a"}, Edge{From: "x", To: "y"})
	if got := g.Reach("a"); !slices.Equal(got, []string{"b", "c", "side"}) {
		t.Errorf("got %v", got)
	}
	if got := g.Reach("y"); len(got) != 0 {
		t.Errorf("y goes nowhere, got %v", got)
	}
}
