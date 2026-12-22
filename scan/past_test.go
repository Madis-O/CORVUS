//past_test.go  New, old, or just a longer way around
// Giving someone direct admin has to show up, even if they could already get there the long way.

package scan

import (
	"testing"

	"github.com/Madis-O/CORVUS/graph"
)

func TestKnown(t *testing.T) {
	way := func(hops ...string) Chain {
		c, at := Chain{}, "web"
		for _, to := range hops {
			c.Path = append(c.Path, graph.Edge{From: at, To: to, How: "x"})
			at = to
		}
		return c
	}
	old := []Past{way("sa", "runner", "admin").Past()}
	for name, tc := range map[string]struct {
		now   Chain
		known bool
	}{
		"the same":             {way("sa", "runner", "admin"), true},
		"shorter now":          {way("sa", "admin"), false},
		"same length, new way": {way("sa", "other", "admin"), false},
		"short one got closed": {way("sa", "a", "b", "admin"), true},
		"somewhere else":       {way("sa", "runner", "node"), false},
	} {
		if got := tc.now.Known(old); got != tc.known {
			t.Errorf("%s: want known=%v", name, tc.known)
		}
	}
}
