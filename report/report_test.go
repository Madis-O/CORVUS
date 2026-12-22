//report_test.go  Every format, and knowing whats new
// Weird names cant break out of the html or the markdown.

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/scan"
)

func TestFormats(t *testing.T) {
	const evil = "pod/a/<script>|x"
	r := &scan.Result{Where: map[string]string{"src": "my infra/x.yaml:7"},
		Blasts: []scan.Blast{{From: evil, Worst: "cluster-admin", Reach: []string{"cluster-admin"}}},
		Chains: []scan.Chain{{Door: "door", Path: []graph.Edge{{From: evil, To: "cluster-admin", How: "admin", Src: "src", Look: "x"}}}}}
	dir := t.TempDir()
	read := func(name string) string {
		if err := Write(filepath.Join(dir, name), From(r, "test")); err != nil {
			t.Fatal(err)
		}
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		return string(raw)
	}
	if got := read("r.html"); strings.Contains(got, "<script>") {
		t.Error("html runs whatever is in the yaml")
	}
	if got := read("r.md"); strings.Contains(got, "<script>") || !strings.Contains(got, `\|x`) {
		t.Error("markdown table breaks on a weird name")
	}
	if got := read("r.sarif"); !json.Valid([]byte(got)) || !strings.Contains(got, `"uri": "my%20infra/x.yaml"`) || !strings.Contains(got, `"startLine": 7`) {
		t.Error("sarif doesnt point at the line")
	}
	read("old.json")
	if err := Compare(r, filepath.Join(dir, "old.json")); err != nil || r.New() != 0 {
		t.Errorf("nothing changed, got %d new, %v", r.New(), err)
	}
	r.Chains[0].Path[0].To = "node/any"
	if err := Compare(r, filepath.Join(dir, "old.json")); err != nil || r.New() != 1 {
		t.Errorf("want 1 new, got %d, %v", r.New(), err)
	}
	if Compare(r, filepath.Join(dir, "r.sarif")) == nil {
		t.Error("thats not a corvus report, should have stopped")
	}
	if Write(filepath.Join(dir, "r.pdf"), From(r, "")) == nil {
		t.Error("cant make a pdf, should have said so")
	}
}
