//patch_test.go  Make sure generated hardening yaml actually parses and targets the right namespaces

package patch

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/Madis-O/CORVUS/scan"
)

func TestGenerateGuardrails(t *testing.T) {
	r, err := scan.Run(scan.Options{Dir: "../lab/priv-pod"})
	if err != nil {
		t.Fatal(err)
	}
	b := Generate(r)
	s := string(b.Guardrails)
	for _, want := range []string{"ValidatingAdmissionPolicy", "corvus-block-node-escapes", "pod-security.kubernetes.io/enforce: baseline", "name: web"} {
		if !strings.Contains(s, want) {
			t.Errorf("guardrails misses %q:\n%s", want, s)
		}
	}
	// every YAML document in guardrails must parse cleanly
	dec := yaml.NewDecoder(bytes.NewReader(b.Guardrails))
	docs := 0
	for {
		var node yaml.Node
		err := dec.Decode(&node)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("invalid yaml in guardrails: %v\n%s", err, s)
		}
		docs++
	}
	if docs < 2 {
		t.Errorf("expected at least 2 yaml docs, got %d", docs)
	}
	if !strings.Contains(string(b.Commands), "kubectl label namespace web") {
		t.Errorf("commands misses PSA label command:\n%s", string(b.Commands))
	}
}

func TestGenerateIMDSNetPol(t *testing.T) {
	r, err := scan.Run(scan.Options{Dir: "../corpus/bad/imds-hostnetwork.yaml"})
	if err != nil {
		t.Fatal(err)
	}
	b := Generate(r)
	if !strings.Contains(string(b.Guardrails), "169.254.169.254/32") {
		t.Errorf("expected IMDS NetworkPolicy in guardrails:\n%s", string(b.Guardrails))
	}
}
