//corpus_test.go  Is it right, not just loud
// Every file in corpus/ says what CORVUS should find. bad has one real chain, fine looks scary but isnt.

package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/hops"
)

var (
	want   = regexp.MustCompile(`(?m)^#want: (.*?)\r?$`)
	oldK8s = regexp.MustCompile(`(?m)^#k8s: 34`)
)

func TestCorpus(t *testing.T) {
	files, _ := filepath.Glob("../corpus/*/*.yaml")
	if len(files) == 0 {
		t.Fatal("where did the corpus go")
	}
	covered := map[string]bool{}
	for _, f := range files {
		t.Run(filepath.Base(f), func(t *testing.T) {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			o := Options{Dir: f}
			if oldK8s.Match(raw) {
				o.Minor = 34
			}
			r, err := Run(o)
			if err != nil {
				t.Fatal(err)
			}
			got := "nothing"
			for _, c := range r.Chains {
				var how []string
				for _, e := range c.Path {
					how = append(how, e.How)
					covered[e.How] = true
					if e.Look == "" || !e.Blind && !strings.Contains(e.Look, "system:serviceaccount:") {
						t.Errorf("%s doesnt say what to look for or who, %q", e.How, e.Look)
					}
				}
				got = strings.Join(how, " ") + " > " + c.Goal().To
			}
			if m := want.FindSubmatch(raw); m == nil || got != string(m[1]) {
				t.Errorf("want %q, got %q", m[1], got)
			}
			if len(r.Chains) > 0 && r.Left > 0 {
				t.Errorf("found a chain but no way to close it")
			}
		})
	}
	for how := range hops.Mitre {
		if !covered[how] {
			t.Errorf("no file in the corpus uses %s", how)
		}
	}
}
