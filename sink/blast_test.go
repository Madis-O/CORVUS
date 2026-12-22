//blast_test.go  Says how bad it is
// Everything, something big, a bit, or just itself.

package sink

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/scan"
)

func TestBlasts(t *testing.T) {
	for want, b := range map[string]scan.Blast{
		"everything":          {From: "x", Worst: "cluster-admin", Reach: []string{"cluster-admin"}},
		"node/any and 1 more": {From: "x", Worst: "node/any", Reach: []string{"a", "node/any"}},
		"4, 5 and 2 more":     {From: "x", Reach: []string{"1", "2", "3", "4", "5", "6", "7"}},
		"only itself":         {From: "x"},
	} {
		var w bytes.Buffer
		Blasts(&w, []scan.Blast{b})
		if !strings.Contains(w.String(), want) {
			t.Errorf("want %q, got %q", want, w.String())
		}
	}
}
