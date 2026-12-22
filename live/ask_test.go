//ask_test.go  What happens with a yes, a no and garbage
// Fake cluster, so this runs anywhere.

package live

import (
	"bytes"
	"errors"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func arrow(from, to, verb string) graph.Edge {
	e := graph.Edge{From: from, To: to, How: verb}
	if verb != "token" {
		e.Ask = k8s.Ask{SA: k8s.SA{NS: "a", Name: from}, Verb: verb, Resource: "pods"}
	}
	return e
}

func TestNoTakesTheArrowOff(t *testing.T) {
	g := graph.Graph{}
	g.Add(arrow("web", "x", "token"), arrow("x", "admin", "exec"), arrow("x", "y", "runpod"), arrow("y", "admin", "patch"))

	// cluster says no to exec only, so the long way around has to show up
	got, no, err := check(g, func(in []byte) ([]byte, error) {
		var out []byte
		for _, q := range bytes.Split(bytes.TrimSpace(in), []byte("\n")) {
			if bytes.Contains(q, []byte(`"verb":"exec"`)) {
				out = append(out, "false\n"...)
			} else {
				out = append(out, "true\n"...)
			}
		}
		return out, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(no) != 1 || no[0].Verb != "exec" {
		t.Errorf("want one no for exec, got %v", no)
	}
	path := got.Path("web", "admin")
	if len(path) != 3 {
		t.Fatalf("want the 3 hop way around, got %v", path)
	}
	if path[0].Asked || !path[1].Asked || !path[2].Asked {
		t.Errorf("token cant be asked, the other two should be: %v", path)
	}
}

func TestWeirdAnswersStopIt(t *testing.T) {
	g := graph.Graph{}
	g.Add(arrow("x", "admin", "exec"))
	for name, answer := range map[string]string{"nothing": "", "too many": "true\ntrue\n", "garbage": "maybe\n"} {
		if _, _, err := check(g, func([]byte) ([]byte, error) { return []byte(answer), nil }); err == nil {
			t.Errorf("%s: should have stopped", name)
		}
	}
	if _, _, err := check(g, func([]byte) ([]byte, error) { return nil, errors.New("no cluster") }); err == nil {
		t.Error("dead cluster should have stopped it")
	}
}
