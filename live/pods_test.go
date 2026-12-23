//pods_test.go  Up, down, crashing, gone
// Fake pod list, real shapes.

package live

import (
	"slices"
	"testing"

	"github.com/Madis-O/CORVUS/k8s"
)

func TestDown(t *testing.T) {
	const list = `{"items": [
		{"metadata": {"name": "web-7d9f-x2x", "namespace": "a", "labels": {"app": "web", "hash": "1"}}, "status": {"phase": "Running", "containerStatuses": [{"state": {"running": {"startedAt": "x"}}}]}},
		{"metadata": {"name": "crash", "namespace": "a"}, "status": {"phase": "Running", "containerStatuses": [{"state": {"waiting": {"reason": "CrashLoopBackOff"}}}]}},
		{"metadata": {"name": "pending", "namespace": "a"}, "status": {"phase": "Pending"}},
		{"metadata": {"name": "api-admin-1", "namespace": "a", "labels": {"app": "api-admin"}}, "status": {"containerStatuses": [{"state": {"running": {}}}]}},
		{"metadata": {"name": "other", "namespace": "b"}, "status": {"containerStatuses": [{"state": {"running": {}}}]}}
	]}`
	pod := func(name string, labels map[string]string) k8s.Pod {
		return k8s.Pod{NS: "a", Name: name, Labels: labels}
	}
	c := &k8s.Cluster{Pods: []k8s.Pod{
		pod("web", map[string]string{"app": "web"}), pod("crash", nil), pod("pending", nil),
		pod("api", map[string]string{"app": "api"}), pod("other", nil), pod("gone", nil),
	}}
	l, err := readPods([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	got := l.Down(c)
	for name, want := range map[string]bool{"web": false, "crash": true, "pending": true, "api": true, "other": true, "gone": true} {
		if got["pod/a/"+name] != want {
			t.Errorf("%s: want down=%v", name, want)
		}
	}
	if _, err := readPods([]byte("nope")); err == nil {
		t.Error("garbage should have stopped it")
	}
}

func TestTokens(t *testing.T) {
	const has = `"containers": [{"volumeMounts": [{"mountPath": "/data"}, {"mountPath": "/var/run/secrets/kubernetes.io/serviceaccount"}]}]`
	const list = `{"items": [
		{"metadata": {"name": "old", "namespace": "a"}, "spec": {"serviceAccountName": "boss", ` + has + `}},
		{"metadata": {"name": "fixed", "namespace": "a"}, "spec": {"containers": [{"volumeMounts": [{"mountPath": "/data"}]}]}},
		{"metadata": {"name": "half-1", "namespace": "a"}, "spec": {"containers": [{}]}},
		{"metadata": {"name": "half-2", "namespace": "a"}, "spec": {` + has + `}},
		{"metadata": {"name": "done", "namespace": "a"}, "spec": {` + has + `}, "status": {"phase": "Succeeded"}},
		{"metadata": {"name": "normal", "namespace": "a"}, "spec": {` + has + `}}
	]}`
	off := false
	c := &k8s.Cluster{Pods: []k8s.Pod{{NS: "a", Name: "normal"}}}
	for _, name := range []string{"old", "fixed", "half", "done", "gone"} {
		c.Pods = append(c.Pods, k8s.Pod{NS: "a", Name: name, Automount: &off})
	}
	l, err := readPods([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	want := []TokenCheck{{"pod/a/old", true, true}, {"pod/a/fixed", true, false}, {"pod/a/half", true, true},
		{"pod/a/done", false, false}, {"pod/a/gone", false, false}}
	if got := l.Tokens(c); !slices.Equal(got, want) {
		t.Errorf("want %v, got %v", want, got)
	}
	if old := c.Pods[1]; !c.TokenMounted(old) || old.SA.Name != "boss" {
		t.Errorf("old still has bosses token, got %+v", old)
	}
	if c.TokenMounted(c.Pods[2]) {
		t.Error("fixed is really fixed")
	}
}

func TestLivePodHasEscapeMatchesStaticRules(t *testing.T) {
	const list = `{"items": [
		{"metadata":{"name":"harmless-cap","namespace":"a"},
		 "spec":{"containers":[{"securityContext":{"capabilities":{"add":["NET_BIND_SERVICE"]}}}]}},
		{"metadata":{"name":"harmless-hostpath","namespace":"a"},
		 "spec":{"volumes":[{"name":"logs","hostPath":{"path":"/var/log"}}],
		         "containers":[{"volumeMounts":[{"name":"logs","mountPath":"/logs"}]}]}},
		{"metadata":{"name":"nonroot-cap","namespace":"a"},
		 "spec":{"containers":[{"securityContext":{"runAsNonRoot":true,"capabilities":{"add":["SYS_ADMIN"]}}}]}},
		{"metadata":{"name":"real-docker-sock","namespace":"a"},
		 "spec":{"volumes":[{"name":"dock","hostPath":{"path":"/var/run/docker.sock"}}],
		         "containers":[{"volumeMounts":[{"name":"dock","mountPath":"/var/run/docker.sock","readOnly":true}]}]}},
		{"metadata":{"name":"real-sys-admin","namespace":"a"},
		 "spec":{"containers":[{"securityContext":{"capabilities":{"add":["SYS_ADMIN"]}}}]}}
	]}`
	l, err := readPods([]byte(list))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]bool{
		"harmless-cap":      false,
		"harmless-hostpath": false,
		"nonroot-cap":       false,
		"real-docker-sock":  true,
		"real-sys-admin":    true,
	}
	for name, exp := range want {
		info := l.Info(k8s.Pod{NS: "a", Name: name})
		if info.HasEscape != exp {
			t.Errorf("%s: want HasEscape=%v, got %v", name, exp, info.HasEscape)
		}
	}
}
