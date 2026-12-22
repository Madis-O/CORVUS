//read_test.go  Reading a cluster without taking the secrets with it
// Fake kubectl. Passwords have to be gone, labels have to stay, and not being allowed to look has to be loud.

package live

import (
	"errors"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/k8s"
)

const podsJSON = `{"items": [
	{"kind": "Pod", "metadata": {"name": "web-7d9f-aaa", "namespace": "a", "labels": {"app": "web", "env": "prod", "pod-template-hash": "7d9f"}, "ownerReferences": [{"kind": "ReplicaSet", "name": "web-7d9f"}],
		"annotations": {"note": "hunter2"}},
	 "spec": {"nodeName": "n1", "serviceAccountName": "web", "containers": [{"name": "c", "env": [{"name": "PW", "value": "hunter2"}], "args": ["--pw=hunter2"], "volumeMounts": [{"name": "t", "mountPath": "/x"}]}],
		"volumes": [{"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]}, "status": {"phase": "Running"}},
	{"kind": "Pod", "metadata": {"name": "web-7d9f-bbb", "namespace": "a", "labels": {"app": "web", "env": "prod", "pod-template-hash": "7d9f"}, "ownerReferences": [{"kind": "ReplicaSet", "name": "web-7d9f"}]},
	 "spec": {"nodeName": "n2", "serviceAccountName": "web", "containers": [{"name": "c", "volumeMounts": [{"name": "t", "mountPath": "/x"}]}],
		"volumes": [{"name": "t", "projected": {"sources": [{"serviceAccountToken": {"path": "token"}}]}}]}, "status": {"phase": "Running"}},
	{"kind": "Pod", "metadata": {"name": "web-5c5c-ccc", "namespace": "a", "labels": {"app": "web", "env": "prod", "pod-template-hash": "5c5c"}, "ownerReferences": [{"kind": "ReplicaSet", "name": "web-5c5c"}]},
	 "spec": {"nodeName": "n1", "serviceAccountName": "web", "containers": [{"name": "c"}]}, "status": {"phase": "Running"}},
	{"kind": "Pod", "metadata": {"name": "done", "namespace": "a"}, "spec": {"containers": [{"name": "c"}]}, "status": {"phase": "Succeeded"}}
]}`

func fake(args ...string) ([]byte, error) {
	switch {
	case args[0] == "version":
		return []byte(`{"serverVersion": {"minor": "34+"}}`), nil
	case args[1] == "secrets":
		return []byte("a\tboss-token\tboss\n"), nil
	case args[1] == "pods":
		return []byte(podsJSON), nil
	case strings.Contains(args[1], "gateway"):
		return nil, errors.New(`error: the server doesn't have a resource type "httproutes"`)
	case strings.HasPrefix(args[1], "ingresses"):
		return nil, errors.New("forbidden")
	case args[1] == "services":
		return []byte(`{"items": [{"kind": "Service", "metadata": {"name": "web", "namespace": "a"}, "spec": {"type": "NodePort", "selector": {"app": "web", "env": "prod"}}}]}`), nil
	}
	return []byte(`{"items": []}`), nil
}

func TestRead(t *testing.T) {
	raw, notes, err := read(fake)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hunter2") {
		t.Error("theres a password in the snapshot")
	}
	if len(notes) != 1 || !strings.Contains(notes[0], "ingresses") {
		t.Errorf("only the ingresses were off limits, got %v", notes)
	}
	c, err := k8s.Read(raw, "x")
	if err != nil {
		t.Fatal(err)
	}
	if c.Minor != 34 || len(c.Tokens) != 1 || c.Tokens[0].ID() != "secret/a/boss-token" {
		t.Errorf("got 1.%d and %v", c.Minor, c.Tokens)
	}
	// two the same, one that already got the fix, one that is done
	if len(c.Pods) != 2 || c.Pods[0].ID() != "pod/a/web" || len(c.Pods[0].Nodes) != 2 || c.Pods[1].ID() != "pod/a/web-5c5c-ccc" {
		t.Fatalf("got %+v", c.Pods)
	}
	if !c.TokenMounted(c.Pods[0]) || c.TokenMounted(c.Pods[1]) {
		t.Error("only the old copies have a token")
	}
	if len(c.Exposed()) != 2 {
		t.Error("label env got lost, the service cant find its pods")
	}
}

func TestReadStopsWithoutTheImportantStuff(t *testing.T) {
	_, _, err := read(func(args ...string) ([]byte, error) {
		if args[1] == "clusterrolebindings.rbac.authorization.k8s.io" {
			return nil, errors.New("forbidden")
		}
		return fake(args...)
	})
	if err == nil {
		t.Error("half a map is worse than no map")
	}
}
