//prove_test.go  Read-only verification tests (PROVEN vs LIKELY vs BLOCKED)
// Tests live K8s API proof, distroless image blocking, shell image -> LIKELY, and AWS trust + simulator -> LIKELY or BLOCKED.

package live

import (
	"errors"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

func TestProveShellImageSetsLikelyAndDistrolessBlocks(t *testing.T) {
	c, err := k8s.Load("../lab/ci-leak")
	if err != nil {
		t.Fatal(err)
	}
	makePods := func(runnerImage string) PodList {
		p, err := readPods([]byte(`{"items": [
			{"metadata":{"name":"public-api","namespace":"web","labels":{"app":"public-api"}},
			 "spec":{"serviceAccountName":"public-api","nodeName":"n1","containers":[{"image":"nginx:1.27","volumeMounts":[{"mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}]},
			 "status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}},
			{"metadata":{"name":"runner","namespace":"ci","labels":{"app":"runner"}},
			 "spec":{"serviceAccountName":"runner","nodeName":"n1","containers":[{"image":"` + runnerImage + `","volumeMounts":[{"mountPath":"/var/run/secrets/kubernetes.io/serviceaccount"}]}]},
			 "status":{"phase":"Running","containerStatuses":[{"state":{"running":{}}}]}}
		]}`))
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	makeGraph := func() graph.Graph {
		g := graph.Graph{}
		g.Add(
			graph.Edge{From: "pod/web/public-api", To: "sa/web/public-api", How: "token"},
			graph.Edge{From: "sa/web/public-api", To: "pod/ci/runner", How: "exec", Asked: true},
			graph.Edge{From: "pod/ci/runner", To: "sa/ci/runner", How: "token"},
			graph.Edge{From: "sa/ci/runner", To: "cluster-admin", How: "admin", Asked: true},
		)
		return g
	}

	// 1. Target image has /bin/sh -> exec hop must be LIKELY (NOT PROVEN!), rest PROVEN
	hooks := proveHooks{
		dryRun: func(string, []byte) error { return nil },
		image: func(img string) ShellResult {
			return ShellResult{Image: img, Checked: true, Found: true, Path: "/bin/sh"}
		},
	}
	got, notes, err := proveWith(c, makeGraph(), makePods("alpine:3.21"), nil, false, hooks, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(notes) != 0 {
		t.Errorf("unexpected drop notes: %v", notes)
	}
	path := got.Path("pod/web/public-api", "cluster-admin")
	if len(path) != 4 {
		t.Fatalf("want 4 hops, got %d", len(path))
	}
	if path[0].Confidence != "PROVEN" || path[1].Confidence != "LIKELY" || path[2].Confidence != "PROVEN" || path[3].Confidence != "PROVEN" {
		t.Errorf("want PROVEN/LIKELY/PROVEN/PROVEN, got %s/%s/%s/%s",
			path[0].Confidence, path[1].Confidence, path[2].Confidence, path[3].Confidence)
	}

	// 2. Target image is distroless (no shell) -> exec hop must be BLOCKED & dropped!
	hooksDistroless := proveHooks{
		dryRun: func(string, []byte) error { return nil },
		image:  func(img string) ShellResult { return ShellResult{Image: img, Checked: true, Found: false} },
	}
	got2, notes2, err := proveWith(c, makeGraph(), makePods("gcr.io/distroless/static:nonroot"), nil, false, hooksDistroless, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got2.Path("pod/web/public-api", "cluster-admin") != nil {
		t.Error("distroless image has no shell, exec chain must be dropped")
	}
	if !strings.Contains(strings.Join(notes2, "\n"), "no shell binary") {
		t.Errorf("expected distroless block note, got %v", notes2)
	}
}

func TestProveAWSIAMSimulatorAndTrust(t *testing.T) {
	c, err := k8s.Load("../lab/irsa-admin")
	if err != nil {
		t.Fatal(err)
	}
	g := graph.Graph{}
	g.Add(
		graph.Edge{From: "pod/web/api", To: "cloud/aws arn:aws:iam::123456789012:role/ci-deploy", How: "cloud", Src: "sa/web/api"},
		graph.Edge{From: "cloud/aws arn:aws:iam::123456789012:role/ci-deploy", To: "cloud-admin", How: "aws-privesc", Why: "iam:PassRole + Lambda create/invoke"},
	)

	// 1. Trust allows + simulator allows -> both hops LIKELY (never PROVEN!)
	hooksOK := proveHooks{
		awsTrust: func(arn, sa string) TrustResult {
			return TrustResult{Checked: true, Allowed: true, Reason: "trust allows " + sa}
		},
		awsSim: func(arn string, acts []string, res string) SimResult {
			return SimResult{Checked: true, Allowed: true, Reason: "AWS IAM simulator: allowed"}
		},
	}
	got, _, err := proveWith(c, g, PodList{}, nil, false, hooksOK, nil)
	if err != nil {
		t.Fatal(err)
	}
	path := got.Path("pod/web/api", "cloud-admin")
	if len(path) != 2 || path[0].Confidence != "LIKELY" || path[1].Confidence != "LIKELY" {
		t.Fatalf("expected 2 LIKELY hops, got %+v", path)
	}

	// 2. Trust rejects SA -> cloud hop BLOCKED & dropped
	hooksNoTrust := proveHooks{
		awsTrust: func(arn, sa string) TrustResult {
			return TrustResult{Checked: true, Allowed: false, Reason: "sub mismatch"}
		},
		awsSim: hooksOK.awsSim,
	}
	got2, notes2, _ := proveWith(c, g, PodList{}, nil, false, hooksNoTrust, nil)
	if got2.Path("pod/web/api", "cloud-admin") != nil {
		t.Error("mismatched trust policy must drop cloud chain")
	}
	if !strings.Contains(strings.Join(notes2, "\n"), "AWS trust policy") {
		t.Errorf("expected AWS trust block note, got %v", notes2)
	}

	// 3. Trust allows, simulator explicitDeny -> aws-privesc BLOCKED & dropped
	hooksDeny := proveHooks{
		awsTrust: hooksOK.awsTrust,
		awsSim: func(arn string, acts []string, res string) SimResult {
			return SimResult{Checked: true, Allowed: false, Reason: "AWS IAM simulator: explicitDeny on iam:PassRole"}
		},
	}
	got3, notes3, _ := proveWith(c, g, PodList{}, nil, false, hooksDeny, nil)
	if got3.Path("pod/web/api", "cloud-admin") != nil {
		t.Error("simulator explicitDeny must drop aws-privesc hop")
	}
	if !strings.Contains(strings.Join(notes3, "\n"), "AWS IAM simulator") {
		t.Errorf("expected AWS simulator block note, got %v", notes3)
	}

	// 4. Self-scoped iam:AttachRolePolicy must pass the role ARN as resource, not "*"
	selfRole := "arn:aws:iam::123456789012:role/self-admin"
	var gotRes string
	gSelf := graph.Graph{}
	gSelf.Add(graph.Edge{From: "cloud/aws " + selfRole, To: "cloud-admin", How: "aws-privesc", Why: "iam:AttachRolePolicy via inline (can attach AdministratorAccess to itself)"})
	hooksSelf := proveHooks{
		awsSim: func(arn string, acts []string, res string) SimResult {
			gotRes = res
			return SimResult{Checked: true, Allowed: true, Reason: "allowed"}
		},
	}
	_, _, _ = proveWith(c, gSelf, PodList{}, nil, false, hooksSelf, nil)
	if gotRes != selfRole {
		t.Errorf("expected self-scoped resource %q, got %q", selfRole, gotRes)
	}
}

func TestProveDropsDifferentNodesAndPodSecurity(t *testing.T) {
	c, err := k8s.Load("../lab/priv-pod")
	if err != nil {
		t.Fatal(err)
	}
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

	var seenManifest []byte
	hooks := proveHooks{
		dryRun: func(_ string, manifest []byte) error {
			seenManifest = manifest
			return errors.New(`pods "corvus-dry-run" is forbidden: violates PodSecurity "baseline:latest": privileged`)
		},
	}
	got, notes, err := proveWith(c, g, pods, nil, false, hooks, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(string(seenManifest), "{") || !strings.Contains(string(seenManifest), `"kind":"Pod"`) {
		t.Errorf("privpod dry-run sent malformed manifest (double-marshaled?): %s", string(seenManifest))
	}
	if got.Path("pod/web/website", "cluster-admin") != nil {
		t.Error("pods are on different live nodes, chain should have been dropped")
	}
	joined := strings.Join(notes, "\n")
	if !strings.Contains(joined, "live placement") || !strings.Contains(joined, "PodSecurity") {
		t.Errorf("expected placement and PodSecurity block notes, got:\n%s", joined)
	}
}
