//revoke_test.go  Every key once
// Two chains over the same key = one line. No keys = quiet.

package sink

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/scan"
)

func TestRevoke(t *testing.T) {
	key := graph.Edge{Revoke: []string{"secret/a/boss", "delete it"}}
	var b bytes.Buffer
	Revoke(&b, []scan.Chain{{Path: []graph.Edge{{}, key}}, {Path: []graph.Edge{key}}})
	if got := b.String(); strings.Count(got, "secret/a/boss") != 1 || !strings.Contains(got, "delete it") {
		t.Errorf("want the key once, got %q", got)
	}
	b.Reset()
	Revoke(&b, []scan.Chain{{Path: []graph.Edge{{}}}})
	if b.Len() != 0 {
		t.Errorf("should be quiet, got %q", b.String())
	}
}
