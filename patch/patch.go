//patch.go  Turns CORVUS fixes into ready-to-review hardening yaml and kubectl commands
// Emits native ValidatingAdmissionPolicy (CEL, k8s 1.30+), Pod Security Admission labels, IMDS egress NetworkPolicies, and targeted commands.

package patch

import (
	"bytes"
	"fmt"
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/scan"
)

type Bundle struct {
	Guardrails []byte   // ValidatingAdmissionPolicy (CEL) + PSA labels + NetworkPolicies yaml
	Commands   []byte   // reviewable shell commands for the exact minimal cut-set
	Fixes      []string // the minimal cut-set lines this bundle addresses
}

func Generate(r *scan.Result) Bundle {
	chosen := r.Single
	if len(chosen) == 0 {
		chosen = r.Plan
	}
	b := Bundle{Fixes: append([]string{}, chosen...)}

	psaNS := map[string]bool{}
	imdsNS := map[string]bool{}
	needCEL := false

	for _, ch := range r.Chains {
		for _, e := range ch.Path {
			switch e.How {
			case "escape", "privpod":
				needCEL = true
				if ns := nsOf(e.From); ns != "" {
					psaNS[ns] = true
				}
				if e.Probe != "" {
					psaNS[e.Probe] = true
				}
			case "imds":
				needCEL = true
				if ns := nsOf(e.From); ns != "" {
					psaNS[ns] = true
					imdsNS[ns] = true
				}
			}
		}
	}

	var y bytes.Buffer
	y.WriteString("#guardrails.yaml  Hardening patches from corvus patch\n# Review before applying. Built for the exact chains CORVUS found.\n")
	wroteDoc := false

	if needCEL {
		wroteDoc = true
		y.WriteString("\n" + celPolicyYAML)
	}

	nsList := sortedKeys(psaNS)
	for _, ns := range nsList {
		if wroteDoc {
			y.WriteString("\n---\n")
		}
		wroteDoc = true
		fmt.Fprintf(&y, `apiVersion: v1
kind: Namespace
metadata:
  name: %s
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/warn: restricted
`, ns)
	}

	for _, ns := range sortedKeys(imdsNS) {
		if wroteDoc {
			y.WriteString("\n---\n")
		}
		wroteDoc = true
		fmt.Fprintf(&y, `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: corvus-block-imds
  namespace: %s
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
            except:
              - 169.254.169.254/32
`, ns)
	}

	if !wroteDoc {
		y.WriteString("# No admission or NetworkPolicy yaml needed for these chains. Check commands.sh for the RBAC / token fixes.\n")
	}
	b.Guardrails = y.Bytes()

	var sh bytes.Buffer
	sh.WriteString("#!/usr/bin/env bash\n# commands.sh  Minimal cut-set actions from corvus patch\n# Every line below is commented out on purpose. Read it, check your app needs, then run.\n\n")
	if len(r.Single) > 0 {
		sh.WriteString("# Any ONE of the fixes below breaks all chains CORVUS found:\n\n")
	} else if len(r.Plan) > 0 {
		sh.WriteString("# Apply ALL fixes below to clear every chain CORVUS found:\n\n")
	}
	for _, f := range chosen {
		fmt.Fprintf(&sh, "# FIX: %s\n", f)
		if cmd := toKubectl(f, r); cmd != "" {
			fmt.Fprintf(&sh, "# %s\n\n", cmd)
		} else {
			sh.WriteString("# (edit the manifest directly, then re-run corvus run to confirm 0 chains)\n\n")
		}
	}
	if len(nsList) > 0 {
		sh.WriteString("# Enforce Pod Security Admission (baseline) on open namespaces:\n")
		for _, ns := range nsList {
			fmt.Fprintf(&sh, "# kubectl label namespace %s pod-security.kubernetes.io/enforce=baseline --overwrite\n", ns)
		}
	}
	b.Commands = sh.Bytes()
	return b
}

func toKubectl(fix string, r *scan.Result) string {
	where := r.Where
	switch {
	case strings.HasPrefix(fix, "stop mounting the token in pod/"):
		id := strings.TrimPrefix(fix, "stop mounting the token in ")
		ns, name := splitID(id)
		if ns != "" {
			loc := locNote(where[id])
			switch strings.ToLower(r.PodKind[id]) {
			case "deployment", "statefulset", "daemonset":
				kind := strings.ToLower(r.PodKind[id])
				return fmt.Sprintf("kubectl -n %s patch %s %s --type=merge -p '{\"spec\":{\"template\":{\"spec\":{\"automountServiceAccountToken\":false}}}}'%s", ns, kind, name, loc)
			}
			sa := r.PodSA[id]
			if sa == "" {
				sa = "default"
			}
			return fmt.Sprintf("kubectl -n %s patch sa %s -p '{\"automountServiceAccountToken\":false}'  # then recreate pod %s%s", ns, sa, name, loc)
		}
	case strings.HasPrefix(fix, "set pod-security.kubernetes.io/enforce: baseline on ns/"):
		ns := strings.TrimPrefix(fix, "set pod-security.kubernetes.io/enforce: baseline on ns/")
		return fmt.Sprintf("kubectl label namespace %s pod-security.kubernetes.io/enforce=baseline --overwrite", ns)
	case strings.Contains(fix, "clusterrolebinding/"):
		_, rest, _ := strings.Cut(fix, "clusterrolebinding/")
		name := strings.Fields(strings.TrimRight(rest, ","))[0]
		loc := locNote(where["clusterrolebinding/"+name])
		return fmt.Sprintf("kubectl edit clusterrolebinding %s%s", name, loc)
	case strings.Contains(fix, "rolebinding/"):
		_, rest, _ := strings.Cut(fix, "rolebinding/")
		id := strings.Fields(strings.TrimRight(rest, ","))[0]
		parts := strings.SplitN(id, "/", 2)
		if len(parts) == 2 {
			loc := locNote(where["rolebinding/"+id])
			return fmt.Sprintf("kubectl -n %s edit rolebinding %s%s", parts[0], parts[1], loc)
		}
	}
	return ""
}

func locNote(w string) string {
	if w == "" {
		return ""
	}
	return "  (" + w + ")"
}

func nsOf(id string) string {
	parts := strings.Split(id, "/")
	if len(parts) == 3 {
		return parts[1]
	}
	return ""
}

func splitID(id string) (ns, name string) {
	parts := strings.Split(id, "/")
	if len(parts) == 3 {
		return parts[1], parts[2]
	}
	return "", ""
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

const celPolicyYAML = `apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata:
  name: corvus-block-node-escapes
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - apiGroups: [""]
        apiVersions: ["v1"]
        operations: ["CREATE", "UPDATE"]
        resources: ["pods"]
  validations:
    - expression: "!object.spec.containers.exists(c, has(c.securityContext) && has(c.securityContext.privileged) && c.securityContext.privileged)"
      message: "CORVUS guardrail: privileged containers are forbidden"
    - expression: "!(has(object.spec.hostNetwork) && object.spec.hostNetwork)"
      message: "CORVUS guardrail: hostNetwork pods are forbidden"
    - expression: "!(has(object.spec.volumes) && object.spec.volumes.exists(v, has(v.hostPath) && (v.hostPath.path == '/' || v.hostPath.path.startsWith('/var/run') || v.hostPath.path.startsWith('/var/lib/kubelet') || v.hostPath.path.startsWith('/etc'))))"
      message: "CORVUS guardrail: dangerous hostPath mounts are forbidden"
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata:
  name: corvus-block-node-escapes-binding
spec:
  policyName: corvus-block-node-escapes
  validationActions: ["Deny"]
`
