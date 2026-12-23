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

func TestTetragon(t *testing.T) {
	raw, err := Tetragon(chains(t, "../lab/priv-pod"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"cilium.io/v1alpha1", "TracingPolicyNamespaced", "corvus-node-escape-website", "corvus-token-read-runner", "sys_setns", "security_file_open"} {
		if !strings.Contains(s, want) {
			t.Errorf("tetragon yaml misses %q:\n%s", want, s)
		}
	}
	imdsRaw, err := Tetragon(chains(t, "../corpus/bad/imds-hostnetwork.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(imdsRaw), "169.254.169.254") {
		t.Errorf("tetragon yaml misses IMDS kprobe:\n%s", string(imdsRaw))
	}
}

func TestVerifyAudit(t *testing.T) {
	ch := chains(t, "../lab/ci-leak")
	// real k3s logs kubectl exec as verb "get" on pods/exec
	const log = `
{"stage":"RequestReceived","verb":"get","user":{"username":"system:serviceaccount:web:public-api"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"ci","name":"runner"}}
{"stage":"ResponseStarted","verb":"get","user":{"username":"system:serviceaccount:web:public-api"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"ci","name":"runner"}}
`
	rep, err := VerifyAudit(ch, strings.NewReader(log))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Observable != 2 || rep.Seen != 1 || rep.Missed != 1 || rep.Blind != 2 {
		t.Errorf("want observable=2 seen=1 missed=1 blind=2, got %+v", rep)
	}

	// Wrong apiGroup, empty objectRef.name, or unrelated prefix (runner2) must NOT match pods/exec on ci/runner
	const badLog = `
{"stage":"ResponseComplete","verb":"get","user":{"username":"system:serviceaccount:web:public-api"},"objectRef":{"apiGroup":"custom.io","resource":"pods","subresource":"exec","namespace":"ci","name":"runner"}}
{"stage":"ResponseComplete","verb":"get","user":{"username":"system:serviceaccount:web:public-api"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"ci","name":""}}
{"stage":"ResponseComplete","verb":"get","user":{"username":"system:serviceaccount:web:public-api"},"objectRef":{"resource":"pods","subresource":"exec","namespace":"ci","name":"runner2"}}
`
	repBad, err := VerifyAudit(ch, strings.NewReader(badLog))
	if err != nil {
		t.Fatal(err)
	}
	if repBad.Seen != 0 {
		t.Errorf("mismatched apiGroup/name/prefix should not count as SEEN, got %+v", repBad)
	}
}
