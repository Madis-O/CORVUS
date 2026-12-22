//pods_test.go  Up, down, crashing, gone
// Fake pod list, real shapes.

package live

import (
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
	got, err := down([]byte(list), c)
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"web": false, "crash": true, "pending": true, "api": true, "other": true, "gone": true} {
		if got["pod/a/"+name] != want {
			t.Errorf("%s: want down=%v", name, want)
		}
	}
	if _, err := down([]byte("nope"), c); err == nil {
		t.Error("garbage should have stopped it")
	}
}
