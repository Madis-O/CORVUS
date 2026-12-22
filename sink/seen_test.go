//seen_test.go  Early, late and never
// Late has to be called late, thats the whole point.

package sink

import (
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
)

func TestSeen(t *testing.T) {
	for name, tc := range map[string]struct {
		blind []bool
		want  string
		late  bool
	}{
		"only the safe":  {[]bool{true, true, true, false}, "1 of 4 hops, first one at hop 4", true},
		"second room":    {[]bool{true, false, true, false}, "2 of 4 hops, first one at hop 2", false},
		"front door":     {[]bool{false, false}, "2 of 2 hops, first one at hop 1", false},
		"all blind":      {[]bool{true, true}, "sees nothing", true},
		"just the crown": {[]bool{false}, "1 of 1 hop, first one at hop 1", true},
	} {
		var path []graph.Edge
		for _, b := range tc.blind {
			path = append(path, graph.Edge{Blind: b})
		}
		got, late := seen(path)
		if !strings.Contains(got, tc.want) || late != tc.late {
			t.Errorf("%s: want %q late=%v, got %q late=%v", name, tc.want, tc.late, got, late)
		}
	}
}
