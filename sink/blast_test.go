//blast_test.go  Biggest one on top
// The crown beats any number of small stuff.

package sink

import (
	"bytes"
	"strings"
	"testing"
)

func TestBlasts(t *testing.T) {
	var b bytes.Buffer
	Blasts(&b, []Blast{
		{From: "alone"},
		{From: "wide", Reach: []string{"1", "2", "3", "4", "5", "6", "7"}},
		{From: "boss", Reach: []string{"crown"}},
	}, "crown")
	got := b.String()
	boss, wide, alone := strings.Index(got, "boss"), strings.Index(got, "wide"), strings.Index(got, "alone")
	if boss < 0 || boss > wide || wide > alone {
		t.Errorf("want boss, wide, alone, got %q", got)
	}
	for _, want := range []string{"everything", "4, 5 and 2 more", "only itself"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in %q", want, got)
		}
	}
}
