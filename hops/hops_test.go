//hops_test.go  Does it find the chain, and does it shut up when there is none
// The labs, plus small clusters where one tiny thing decides if the hop is real.

package hops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Madis-O/CORVUS/k8s"
)

func chain(t *testing.T, dir string) string {
	t.Helper()
	c, err := k8s.Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	entries := c.Exposed()
	if len(entries) != 1 {
		t.Fatalf("want 1 exposed pod, got %d", len(entries))
	}
	var how []string
	for _, e := range Build(c).Path(entries[0].ID(), Crown) {
		how = append(how, e.How)
	}
	return strings.Join(how, " ")
}

func TestLabs(t *testing.T) {
	for lab, want := range map[string]string{
		"ci-leak":   "token exec token admin",
		"ci-locked": "",
		"old-token": "token secret admin",
		"priv-pod":  "escape node token admin",
	} {
		if got := chain(t, filepath.Join("..", "lab", lab)); got != want {
			t.Errorf("%s: want %q, got %q", lab, want, got)
		}
	}
}

// web is exposed, boss is cluster-admin, both in ns a. each case adds one thing
const base = `
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {serviceAccountName: web}}
---
{kind: Service, metadata: {name: web, namespace: a}, spec: {type: LoadBalancer, selector: {app: web}}}
---
{kind: Deployment, metadata: {name: boss, namespace: a}, spec: {template: {spec: {serviceAccountName: boss}}}}
---
{kind: ClusterRoleBinding, metadata: {name: boss}, roleRef: {kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: boss, namespace: a}]}
---
`

const bindWeb = `
---
{kind: RoleBinding, metadata: {name: b, namespace: a}, roleRef: {kind: Role, name: r}, subjects: [{kind: ServiceAccount, name: web, namespace: a}]}
`

const bossToken = `
---
{kind: Secret, type: kubernetes.io/service-account-token, metadata: {name: boss-token, namespace: a, annotations: {kubernetes.io/service-account.name: boss}}}
`

func role(ns, rule string) string {
	return "{kind: Role, metadata: {name: r, namespace: " + ns + "}, rules: [" + rule + "]}" + bindWeb
}

func TestSmallStuff(t *testing.T) {
	const execRule = `{apiGroups: [""], resources: [pods/exec], verbs: [create]}`
	for name, tc := range map[string]struct{ yaml, want string }{
		"no rights":             {"", ""},
		"exec":                  {role("a", execRule), "token exec token admin"},
		"star exec":             {role("a", `{apiGroups: ["*"], resources: ["*/exec"], verbs: ["*"]}`), "token exec token admin"},
		"role in another ns":    {role("b", execRule), ""},
		"wrong api group":       {role("a", `{apiGroups: [apps], resources: [pods/exec], verbs: [create]}`), ""},
		"exec only on itself":   {role("a", `{apiGroups: [""], resources: [pods/exec], verbs: [create], resourceNames: [web]}`), ""},
		"exec on boss pod":      {role("a", `{apiGroups: [""], resources: [pods/exec], verbs: [create], resourceNames: [boss-7d9f-x2x]}`), "token exec token admin"},
		"make pods":             {role("a", `{apiGroups: [""], resources: [pods], verbs: [create]}`), "token runpod admin"},
		"make pods with a name": {role("a", `{apiGroups: [""], resources: [pods], verbs: [create], resourceNames: [x]}`), ""},
		"list secrets":          {role("a", `{apiGroups: [""], resources: [secrets], verbs: [list]}`) + bossToken, "token secret admin"},
		"secret by name":        {role("a", `{apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [boss-token]}`) + bossToken, "token secret admin"},
		"some other secret":     {role("a", `{apiGroups: [""], resources: [secrets], verbs: [get], resourceNames: [tls]}`) + bossToken, ""},
		"no token in there":     {role("a", `{apiGroups: [""], resources: [secrets], verbs: [get]}`) + "---\n{kind: Secret, type: Opaque, metadata: {name: db, namespace: a}}", ""},
		"only make secrets":     {role("a", `{apiGroups: [""], resources: [secrets], verbs: [create]}`) + bossToken, ""},
		"star but one ns only":  {role("b", `{apiGroups: ["*"], resources: ["*"], verbs: ["*"]}`), ""},
		"builtin edit":          {strings.Replace(bindWeb, "kind: Role, name: r", "kind: ClusterRole, name: edit", 1), "token runpod admin"},
		"whole ns by group":     {strings.Replace(role("a", execRule), "kind: ServiceAccount, name: web, namespace: a", "kind: Group, name: 'system:serviceaccounts:a'", 1), "token exec token admin"},
		"account token off": {role("a", execRule) +
			"---\n{kind: ServiceAccount, metadata: {name: web, namespace: a}, automountServiceAccountToken: false}", ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(base+tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := chain(t, dir); got != tc.want {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

func TestEscape(t *testing.T) {
	const common = `
{kind: Service, metadata: {name: web, namespace: a}, spec: {type: NodePort, selector: {app: web}}}
---
{kind: ClusterRoleBinding, metadata: {name: boss}, roleRef: {kind: ClusterRole, name: cluster-admin}, subjects: [{kind: ServiceAccount, name: boss, namespace: a}]}
---
`
	for name, tc := range map[string]struct{ yaml, want string }{
		"same node": {`
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {nodeName: n1, containers: [{name: c, securityContext: {privileged: true}}]}}
---
{kind: Pod, metadata: {name: boss, namespace: a}, spec: {nodeName: n1, serviceAccountName: boss}}
`, "escape node token admin"},
		"different nodes": {`
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {nodeName: n1, containers: [{name: c, securityContext: {privileged: true}}]}}
---
{kind: Pod, metadata: {name: boss, namespace: a}, spec: {nodeName: n2, serviceAccountName: boss}}
`, ""},
		"unscheduled can share": {`
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {containers: [{name: c, securityContext: {privileged: true}}]}}
---
{kind: Deployment, metadata: {name: boss, namespace: a}, spec: {template: {spec: {serviceAccountName: boss}}}}
`, "escape node token admin"},
		"privileged init container": {`
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {initContainers: [{name: init, securityContext: {privileged: true}}], containers: [{name: c}]}}
---
{kind: Pod, metadata: {name: boss, namespace: a}, spec: {serviceAccountName: boss}}
`, "escape node token admin"},
		"boss token off": {`
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {nodeName: n1, containers: [{name: c, securityContext: {privileged: true}}]}}
---
{kind: Pod, metadata: {name: boss, namespace: a}, spec: {nodeName: n1, serviceAccountName: boss, automountServiceAccountToken: false}}
`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte(common+tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := chain(t, dir); got != tc.want {
				t.Errorf("want %q, got %q", tc.want, got)
			}
		})
	}
}

// a hop that cant tell you what to look for is only half done
func TestEveryHopSaysWhatToLookFor(t *testing.T) {
	seen := map[string]bool{}
	for _, lab := range []string{"choke", "priv-pod"} {
		c, err := k8s.Load(filepath.Join("..", "lab", lab))
		if err != nil {
			t.Fatal(err)
		}
		for _, edges := range Build(c) {
			for _, e := range edges {
				seen[e.How] = true
				if e.Look == "" {
					t.Errorf("%s: nothing to look for", e.How)
				}
				if !e.Blind && !strings.Contains(e.Look, "system:serviceaccount:") {
					t.Errorf("%s: doesnt say who, %q", e.How, e.Look)
				}
			}
		}
	}
	if len(seen) != len(all)+1 { // escape makes two kinds of arrows
		t.Errorf("labs dont cover every hop, only %v", seen)
	}
}
