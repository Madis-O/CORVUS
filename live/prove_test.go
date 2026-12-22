//prove_test.go  Zero-mutation live verification tests
// Checks that real apiserver denials drop false positives, and full verification marks every hop Proven.

package live

import (
	"errors"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func TestProveAllGreen(t *testing.T) {
	c, err := k8s.Load("../lab/ci-leak")
	if err != nil {
		t.Fatal(err)
	}
	pods, err := readPods([]byte(`{"items": [
		{"metadata":{"name":"public-api","namespace":"web","labels":{"app":"public-api"}},
		 "spec":{"serviceAccountName":"public-api","nodeName":"n1","containers":[{"volumeMounts":[{"mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}]},
		 "status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
		{"metadata":{"name":"runner","namespace":"ci","labels":{"app":"runner"}},
		 "spec":{"serviceAccountName":"runner","nodeName":"n1","containers":[{"volumeMounts":[{"mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}]},
		 "status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	g := graph.Graph{}
	g.Add(
		graph.Edge{From: "pod/web/public-api", To: "sa/web/public-api", How: "token"},
		graph.Edge{From: "sa/web/public-api", To: "pod/ci/runner", How: "exec", Asked: true},
		graph.Edge{From: "pod/ci/runner", To: "sa/ci/runner", How: "token"},
		graph.Edge{From: "sa/ci/runner", To: "cluster-admin", How: "admin", Asked: true},
	)

	got, notes, err := prove(c, g, pods, nil, false, func(string, []byte) error { return nil }, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Errorf("unexpected drop notes: %v", notes)
	}
	path := got.Path("pod/web/public-api", "cluster-admin")
	if len(path) != 4 {
		t.Fatalf("want 4-hop proven path, got %d", len(path))
	}
	for _, e := range path {
		if !e.Proven || e.Proof == "" {
			t.Errorf("hop %s should be proven with evidence, got %+v", e.How, e)
		}
	}
}

func TestProveDropsBlockedEdges(t *testing.T) {
	c, err := k8s.Load("../lab/priv-pod")
	if err != nil {
		t.Fatal(err)
	}
	// pods actually landed on DIFFERENT live nodes (n1 vs n2) -> node hop must be dropped!
	pods, err := readPods([]byte(`{"items": [
		{"metadata":{"name":"website","namespace":"web","labels":{"app":"website"}},
		 "spec":{"serviceAccountName":"website","nodeName":"n1","containers":[{"securityContext":{"privileged":true}}]},
		 "status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
		{"metadata":{"name":"runner","namespace":"ci","labels":{"app":"runner"}},
		 "spec":{"serviceAccountName":"runner","nodeName":"n2","containers":[{"volumeMounts":[{"mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}]},
		 "status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}
	]}`))
	if err != nil {
		t.Fatal(err)
	}

	g := graph.Graph{}
	g.Add(
		graph.Edge{From: "pod/web/website", To: "node/worker-1", How: "escape"},
		graph.Edge{From: "node/worker-1", To: "pod/ci/runner", How: "node"},
		graph.Edge{From: "pod/ci/runner", To: "sa/ci/runner", How: "token"},
		graph.Edge{From: "sa/ci/runner", To: "cluster-admin", How: "admin", Asked: true},
		graph.Edge{From: "sa/web/website", To: "node/any", How: "privpod", Probe: "ci", Ask: k8s.Ask{SA: k8s.SA{NS: "web", Name: "website"}, NS: "ci"}},
	)

	got, notes, err := prove(c, g, pods, nil, false, func(string, []byte) error {
		return errors.New(`pods "corvus-dry-run" is forbidden: violates PodSecurity "baseline:latest": privileged`)
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got.Path("pod/web/website", "cluster-admin") != nil {
		t.Error("pods are on different live nodes, chain should have been dropped")
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "live placement") || !strings.Contains(joined, "PodSecurity") {
		t.Errorf("expected placement and PodSecurity block notes, got:\n%s", joined)
	}
}
