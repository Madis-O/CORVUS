//watch_test.go  Only an alert where its dark
// First hop blind = alert, plus when its noisy. First hop already in the log = nothing to add.

package sink

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
)

func TestWatch(t *testing.T) {
	dark := []graph.Edge{{From: "pod/a/shop", Blind: true, Look: "x", Noise: []string{"spams you"}}, {From: "sa/a/shop"}}
	lit := []graph.Edge{{From: "pod/a/blog"}, {From: "sa/a/blog", Blind: true}}

	var b bytes.Buffer
	Watch(&b, [][]graph.Edge{dark, lit})
	if !strings.Contains(b.String(), "pod/a/shop, x") || !strings.Contains(b.String(), "spams you") || strings.Contains(b.String(), "blog") {
		t.Errorf("only shop needs an alert, got %q", b.String())
	}
	b.Reset()
	Watch(&b, [][]graph.Edge{lit})
	if b.Len() != 0 {
		t.Errorf("should be quiet, got %q", b.String())
	}
}
