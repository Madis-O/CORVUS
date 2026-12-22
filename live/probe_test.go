//probe_test.go  Refused, fine, or no idea
// "that pod is not allowed" and "you are not allowed" are two different things.

package live

import (
	"errors"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
)

func TestProbe(t *testing.T) {
	g := graph.Graph{}
	for _, ns := range []string{"open", "guarded", "custom", "noidea"} {
		g.Add(graph.Edge{From: ns, To: "node/any", Probe: ns})
	}
	g.Add(graph.Edge{From: "other", To: "x"})
	got, says := probe(g, func(ns string) error {
		return map[string]error{
			"guarded": errors.New(`pods "x" is forbidden: violates PodSecurity "baseline:latest": privileged`),
			"custom":  errors.New(`admission webhook "x.kyverno.svc" denied the request`),
			"noidea":  errors.New(`pods is forbidden: User "jane" cannot create resource "pods"`),
		}[ns]
	})
	for from, want := range map[string]int{"open": 1, "guarded": 0, "custom": 0, "noidea": 1, "other": 1} {
		if len(got[from]) != want {
			t.Errorf("%s: want %d arrows, got %d", from, want, len(got[from]))
		}
	}
	if len(says) != 3 {
		t.Errorf("want 3 lines about it, got %v", says)
	}
}
