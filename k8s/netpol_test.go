//netpol_test.go  NetworkPolicy ingress and egress checks
// Default-deny walls off a door, ipBlock opens it, except punches a hole out of 0.0.0.0/0, and hostNetwork skips all of it.

package k8s

import (
	"testing"
)

func loadYAML(t *testing.T, y string) *Cluster {
	t.Helper()
	c, err := Read([]byte(y), "test.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestNetPolIngress(t *testing.T) {
	const podSvc = `
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {containers: [{name: c}]}}
---
{kind: Service, metadata: {name: web, namespace: a}, spec: {type: LoadBalancer, selector: {app: web}}}
---
`
	for name, tc := range map[string]struct {
		extra   string
		exposed int
		blocked int
	}{
		"default deny blocks door": {
			`{kind: NetworkPolicy, metadata: {name: deny, namespace: a}, spec: {podSelector: {}, policyTypes: [Ingress]}}`,
			0, 1,
		},
		"podSelector only blocks external": {
			`{kind: NetworkPolicy, metadata: {name: int, namespace: a}, spec: {podSelector: {matchLabels: {app: web}}, ingress: [{from: [{podSelector: {matchLabels: {app: other}}}]}]}}`,
			0, 1,
		},
		"ipBlock allows external": {
			`{kind: NetworkPolicy, metadata: {name: pub, namespace: a}, spec: {podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 0.0.0.0/0}}]}]}}`,
			1, 0,
		},
		"empty ingress rule allows all": {
			`{kind: NetworkPolicy, metadata: {name: open, namespace: a}, spec: {podSelector: {}, ingress: [{}]}}`,
			1, 0,
		},
		"egress-only policy does not block ingress": {
			`{kind: NetworkPolicy, metadata: {name: eg, namespace: a}, spec: {podSelector: {}, policyTypes: [Egress]}}`,
			1, 0,
		},
		"different namespace policy does not apply": {
			`{kind: NetworkPolicy, metadata: {name: other, namespace: b}, spec: {podSelector: {}, policyTypes: [Ingress]}}`,
			1, 0,
		},
		"private RFC1918 ipBlock does not expose to internet": {
			`{kind: NetworkPolicy, metadata: {name: rfc1918, namespace: a}, spec: {podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 10.0.0.0/8}}]}]}}`,
			0, 1,
		},
		"public /24 ipBlock allows external": {
			`{kind: NetworkPolicy, metadata: {name: corp, namespace: a}, spec: {podSelector: {}, ingress: [{from: [{ipBlock: {cidr: 198.51.100.0/24}}]}]}}`,
			1, 0,
		},
		"matchExpressions for different pod does not block web": {
			`{kind: NetworkPolicy, metadata: {name: db-only, namespace: a}, spec: {podSelector: {matchExpressions: [{key: app, operator: In, values: [db]}]}, policyTypes: [Ingress]}}`,
			1, 0,
		},
		"matchExpressions matching web blocks web": {
			`{kind: NetworkPolicy, metadata: {name: web-only, namespace: a}, spec: {podSelector: {matchExpressions: [{key: app, operator: In, values: [web]}]}, policyTypes: [Ingress]}}`,
			0, 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := loadYAML(t, podSvc+tc.extra)
			if got := len(c.Exposed()); got != tc.exposed {
				t.Errorf("exposed: want %d, got %d", tc.exposed, got)
			}
			if got := len(c.BlockedDoors()); got != tc.blocked {
				t.Errorf("blocked: want %d, got %d", tc.blocked, got)
			}
		})
	}
}

func TestNetPolHostNetworkBypass(t *testing.T) {
	const y = `
{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {hostNetwork: true, containers: [{name: c, ports: [{containerPort: 80}]}]}}
---
{kind: NetworkPolicy, metadata: {name: deny-all, namespace: a}, spec: {podSelector: {}, policyTypes: [Ingress, Egress]}}
`
	c := loadYAML(t, y)
	if len(c.Exposed()) != 1 {
		t.Fatalf("hostNetwork skips NetworkPolicy, should still be exposed")
	}
	if !c.EgressAllowsIP(c.Pods[0], "169.254.169.254") {
		t.Error("hostNetwork skips egress NetworkPolicy, should still reach IMDS")
	}
}

func TestNetPolEgressIMDS(t *testing.T) {
	const pod = `{kind: Pod, metadata: {name: web, namespace: a, labels: {app: web}}, spec: {containers: [{name: c}]}}` + "\n---\n"
	for name, tc := range map[string]struct {
		np   string
		want bool
	}{
		"no policy allows imds":      {"", true},
		"default deny blocks imds":   {`{kind: NetworkPolicy, metadata: {name: d, namespace: a}, spec: {podSelector: {}, policyTypes: [Egress]}}`, false},
		"except imds blocks it":      {`{kind: NetworkPolicy, metadata: {name: d, namespace: a}, spec: {podSelector: {}, egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.169.254/32]}}]}]}}`, false},
		"0.0.0.0/0 allows imds":      {`{kind: NetworkPolicy, metadata: {name: d, namespace: a}, spec: {podSelector: {}, egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0}}]}]}}`, true},
		"except /16 blocks imds":     {`{kind: NetworkPolicy, metadata: {name: d, namespace: a}, spec: {podSelector: {}, egress: [{to: [{ipBlock: {cidr: 0.0.0.0/0, except: [169.254.0.0/16]}}]}]}}`, false},
		"ingress-only allows egress": {`{kind: NetworkPolicy, metadata: {name: d, namespace: a}, spec: {podSelector: {}, policyTypes: [Ingress]}}`, true},
	} {
		t.Run(name, func(t *testing.T) {
			c := loadYAML(t, pod+tc.np)
			if got := c.EgressAllowsIP(c.Pods[0], "169.254.169.254"); got != tc.want {
				t.Errorf("want %v, got %v", tc.want, got)
			}
		})
	}
}
