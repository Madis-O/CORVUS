//tetragon.go  Cilium Tetragon TracingPolicies for the blind spots
// Same idea as Falco, but runs in-kernel eBPF filtering via cilium.io/v1alpha1 TracingPolicyNamespaced.

package rules

import (
	"bytes"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Madis-O/CORVUS/scan"
)

type tetragonPolicy struct {
	APIVersion string       `yaml:"apiVersion"`
	Kind       string       `yaml:"kind"`
	Metadata   tetragonMeta `yaml:"metadata"`
	Spec       tetragonSpec `yaml:"spec"`
}

type tetragonMeta struct {
	Name        string            `yaml:"name"`
	Namespace   string            `yaml:"namespace,omitempty"`
	Labels      map[string]string `yaml:"labels,omitempty"`
	Annotations map[string]string `yaml:"annotations,omitempty"`
}

type tetragonSpec struct {
	KProbes []tetragonKProbe `yaml:"kprobes"`
}

type tetragonKProbe struct {
	Call      string        `yaml:"call"`
	Syscall   bool          `yaml:"syscall"`
	Args      []tetragonArg `yaml:"args,omitempty"`
	Selectors []tetragonSel `yaml:"selectors,omitempty"`
}

type tetragonArg struct {
	Index int    `yaml:"index"`
	Type  string `yaml:"type"`
}

type tetragonSel struct {
	MatchArgs []tetragonMatchArg `yaml:"matchArgs,omitempty"`
}

type tetragonMatchArg struct {
	Index    int      `yaml:"index"`
	Operator string   `yaml:"operator"`
	Values   []string `yaml:"values"`
}

func Tetragon(chains []scan.Chain) ([]byte, error) {
	var docs []tetragonPolicy
	byKey := map[string]int{}
	add := func(hop, ns, pod string, p tetragonPolicy) {
		// TracingPolicyNamespaced scopes to the whole namespace; merge duplicate probes per (ns, hop)
		// and record every affected pod in metadata.annotations so two pods dont install duplicate kprobes.
		key := ns + "/" + hop
		if idx, exists := byKey[key]; exists {
			cur := docs[idx].Metadata.Annotations["corvus.nullsec.nl/pods"]
			parts := strings.Split(cur, ",")
			if !slices.Contains(parts, pod) {
				parts = append(parts, pod)
				slices.Sort(parts)
				docs[idx].Metadata.Annotations["corvus.nullsec.nl/pods"] = strings.Join(parts, ",")
			}
			return
		}
		if p.Metadata.Annotations == nil {
			p.Metadata.Annotations = map[string]string{}
		}
		p.Metadata.Annotations["corvus.nullsec.nl/pods"] = pod
		byKey[key] = len(docs)
		docs = append(docs, p)
	}

	for _, e := range edges(chains) {
		ns, pod, ok := podOf(e.From)
		if !ok {
			continue
		}
		slug := strings.ReplaceAll(pod, "_", "-")
		switch e.How {
		case "token":
			add("token", ns, pod, tetragonPolicy{
				APIVersion: "cilium.io/v1alpha1",
				Kind:       "TracingPolicyNamespaced",
				Metadata:   tetragonMeta{Name: "corvus-token-read-" + slug, Namespace: ns, Labels: map[string]string{"corvus.nullsec.nl/hop": "token"}},
				Spec: tetragonSpec{KProbes: []tetragonKProbe{{
					Call:    "security_file_open",
					Syscall: false,
					Args:    []tetragonArg{{Index: 0, Type: "file"}},
					Selectors: []tetragonSel{{MatchArgs: []tetragonMatchArg{{
						Index:    0,
						Operator: "Prefix",
						Values:   []string{"/var/run/secrets/kubernetes.io/serviceaccount", "/run/secrets/kubernetes.io/serviceaccount"},
					}}}},
				}}},
			})
		case "escape":
			add("escape", ns, pod, tetragonPolicy{
				APIVersion: "cilium.io/v1alpha1",
				Kind:       "TracingPolicyNamespaced",
				Metadata:   tetragonMeta{Name: "corvus-node-escape-" + slug, Namespace: ns, Labels: map[string]string{"corvus.nullsec.nl/hop": "escape"}},
				Spec: tetragonSpec{KProbes: []tetragonKProbe{
					{Call: "sys_setns", Syscall: true},
					{Call: "sys_mount", Syscall: true},
					{Call: "sys_ptrace", Syscall: true},
				}},
			})
		case "imds":
			add("imds", ns, pod, tetragonPolicy{
				APIVersion: "cilium.io/v1alpha1",
				Kind:       "TracingPolicyNamespaced",
				Metadata:   tetragonMeta{Name: "corvus-imds-egress-" + slug, Namespace: ns, Labels: map[string]string{"corvus.nullsec.nl/hop": "imds"}},
				Spec: tetragonSpec{KProbes: []tetragonKProbe{{
					Call:    "tcp_connect",
					Syscall: false,
					Args:    []tetragonArg{{Index: 0, Type: "sock"}},
					Selectors: []tetragonSel{{MatchArgs: []tetragonMatchArg{{
						Index:    0,
						Operator: "DAddr",
						Values:   []string{"169.254.169.254"},
					}}}},
				}}},
			})
		}
	}

	if len(docs) == 0 {
		return []byte("#tetragon.yaml  Nothing to add\n# No kernel blind spots Tetragon needs to watch here.\n"), nil
	}
	slices.SortFunc(docs, func(a, b tetragonPolicy) int {
		return strings.Compare(a.Metadata.Namespace+"/"+a.Metadata.Name, b.Metadata.Namespace+"/"+b.Metadata.Name)
	})
	var buf bytes.Buffer
	buf.WriteString("#tetragon.yaml  Cilium Tetragon eBPF TracingPolicies for audit blind spots\n# Made by corvus rules. Apply in a test cluster first to check noise before adding Sigkill.\n\n")
	for i, d := range docs {
		if i > 0 {
			buf.WriteString("---\n")
		}
		raw, err := yaml.Marshal(d)
		if err != nil {
			return nil, err
		}
		buf.Write(raw)
	}
	return buf.Bytes(), nil
}
