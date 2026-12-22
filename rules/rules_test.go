//rules_test.go  Do the rules catch what they should
// A key never ends up in the log, exec gets caught both ways, and the wide rule doesnt eat the rest.

package rules

import (
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Madis-O/CORVUS/scan"
)

func chains(t *testing.T, dir string) []scan.Chain {
	t.Helper()
	r, err := scan.Run(scan.Options{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	return r.Chains
}

func TestAudit(t *testing.T) {
	raw, err := Audit(chains(t, "../lab/choke"))
	if err != nil {
		t.Fatal(err)
	}
	var p struct{ Rules []auditRule }
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	wide, exec := false, false
	for _, r := range p.Rules {
		if len(r.Resources) == 0 {
			wide = true
			continue
		}
		if wide {
			t.Errorf("%v comes after a rule that already catches everything", r)
		}
		switch r.Resources[0].Names[0] {
		case "secrets":
			if r.Level != "Metadata" {
				t.Errorf("secrets on %s, that puts the key in the log", r.Level)
			}
		case "pods/exec":
			exec = slices.Contains(r.Verbs, "get") && slices.Contains(r.Verbs, "create")
		}
	}
	if !exec {
		t.Error("exec has to be there as get and as create")
	}
}

func TestFalco(t *testing.T) {
	raw, err := Falco(chains(t, "../lab/priv-pod"))
	if err != nil {
		t.Fatal(err)
	}
	var rules []falcoRule
	if err := yaml.Unmarshal(raw, &rules); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, r := range rules {
		names = append(names, r.Rule)
	}
	if got := strings.Join(names, "|"); got != "CORVUS touching the node web/website|CORVUS reading other pods tokens web/website|CORVUS token read ci/runner" {
		t.Errorf("got %s", got)
	}
}
