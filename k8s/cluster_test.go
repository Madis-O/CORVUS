//cluster_test.go  Which pods are public
// Miss a door and CORVUS says youre safe when youre not, so every kind of door gets checked here.

package k8s

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func exposed(t *testing.T, dir string) []string {
	t.Helper()
	c, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, p := range c.Exposed() {
		out = append(out, p.Pod.ID())
	}
	return out
}

func TestFrontDoor(t *testing.T) {
	want := []string{"pod/web/blog", "pod/web/shop"}
	if got := exposed(t, filepath.Join("..", "lab", "front-door")); !slices.Equal(got, want) {
		t.Errorf("want %v, got %v", want, got)
	}
}

// same service name in ns b, but the ingress lives in a. b has to stay private
func TestIngressStaysInItsNamespace(t *testing.T) {
	const y = `
{kind: Pod, metadata: {name: x, namespace: a, labels: {app: x}}}
---
{kind: Service, metadata: {name: x, namespace: a}, spec: {selector: {app: x}}}
---
{kind: Pod, metadata: {name: x, namespace: b, labels: {app: x}}}
---
{kind: Service, metadata: {name: x, namespace: b}, spec: {selector: {app: x}}}
---
{kind: Ingress, metadata: {name: i, namespace: a}, spec: {defaultBackend: {service: {name: x}}}}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := exposed(t, dir); !slices.Equal(got, []string{"pod/a/x"}) {
		t.Errorf("only a should be public, got %v", got)
	}
}
