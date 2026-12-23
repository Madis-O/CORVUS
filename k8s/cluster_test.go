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

func TestEmptyYAMLDocsDoNotPanic(t *testing.T) {
	const y = `
# rendered by helm
---
---
# comment-only doc
---
apiVersion: v1
kind: Pod
metadata: {name: web, namespace: app, labels: {app: web}}
spec:
  containers: [{name: web, image: nginx}]
---
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "helm.yaml"), []byte(y), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := Load(dir)
	if err != nil {
		t.Fatalf("empty docs caused error: %v", err)
	}
	if len(c.Pods) != 1 {
		t.Fatalf("want 1 pod, got %d", len(c.Pods))
	}
}

func TestPodSameHandlesNilAutomount(t *testing.T) {
	yes := true
	a := Pod{SA: SA{NS: "app", Name: "web"}}
	b := Pod{SA: SA{NS: "app", Name: "web"}, Automount: &yes}
	if a.same(b) || b.same(a) {
		t.Error("nil vs non-nil Automount should not be equal")
	}
	if !a.same(Pod{SA: SA{NS: "app", Name: "web"}}) {
		t.Error("two nil Automount pods with same fields should match")
	}
}
