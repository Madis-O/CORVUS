//prove.go  Zero-mutation chain verification against a real Kubernetes API server
// Proves every hop using official read-only APIs + SubjectAccessReview + server-side --dry-run=server admission checks.
// Never creates objects, never runs commands in pods, never reads secret values. Safe on staging and prod.

package live

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

type dryRunFunc func(asUser string, manifest []byte) error

// Prove verifies every edge in g against a real cluster without mutating anything.
// Blocked edges are dropped with exact apiserver reasons; verified edges get e.Proven=true and e.Proof.
func Prove(context string, c *k8s.Cluster, g graph.Graph, pods PodList) (graph.Graph, []string, error) {
	// 1. Authoritative RBAC check via SubjectAccessReview
	g, deniedSAR, err := Check(context, g)
	if err != nil {
		return nil, nil, err
	}
	var notes []string
	for _, a := range deniedSAR {
		notes = append(notes, fmt.Sprintf("BLOCKED (apiserver SAR): %s denied. dropped", a))
	}

	// 2. Live token-secret metadata (names only, never .data)
	liveSecrets := map[string]bool{}
	haveSecrets := false
	if items, err := tokenSecrets(func(args ...string) ([]byte, error) { return kubectl(context, nil, args...) }); err == nil {
		haveSecrets = true
		for _, it := range items {
			if m, ok := it.(map[string]any); ok {
				if md, ok := m["metadata"].(map[string]any); ok {
					liveSecrets[fmt.Sprintf("secret/%s/%s", md["namespace"], md["name"])] = true
				}
			}
		}
	}

	dryRun := func(asUser string, manifest []byte) error {
		args := []string{"create", "--dry-run=server", "-f", "-"}
		if asUser != "" {
			args = append(args, "--as="+asUser)
		}
		_, err := kubectl(context, manifest, args...)
		return err
	}

	return prove(c, g, pods, liveSecrets, haveSecrets, dryRun, notes)
}

func prove(c *k8s.Cluster, g graph.Graph, pods PodList, liveSecrets map[string]bool, haveSecrets bool, dryRun dryRunFunc, notes []string) (graph.Graph, []string, error) {
	podMap := map[string]k8s.Pod{}
	podInfo := map[string]LivePodInfo{}
	for _, p := range c.Pods {
		podMap[p.ID()] = p
		podInfo[p.ID()] = pods.Info(p)
	}

	// track which live nodes have a verified escaping pod
	nodeHosts := map[string][]string{} // nodeID -> live node names
	for _, edges := range g {
		for _, e := range edges {
			if e.How == "escape" {
				if pi, ok := podInfo[e.From]; ok && pi.Running && pi.HasEscape {
					nodeHosts[e.To] = append(nodeHosts[e.To], pi.Nodes...)
				}
			}
		}
	}

	dryCache := map[string]error{}
	runDry := func(key, asUser string, obj any) error {
		if err, seen := dryCache[key]; seen {
			return err
		}
		raw, _ := json.Marshal(obj)
		err := dryRun(asUser, raw)
		// if operator lacks impersonate permission, retry without --as so admission policies still get tested
		if err != nil && asUser != "" && strings.Contains(err.Error(), "cannot impersonate") {
			err = dryRun("", raw)
		}
		dryCache[key] = err
		return err
	}

	out := graph.Graph{}
	for _, edges := range g {
		for _, e := range edges {
			keep, note := verifyEdge(&e, podInfo, nodeHosts, liveSecrets, haveSecrets, runDry)
			if note != "" && !slices.Contains(notes, note) {
				notes = append(notes, note)
			}
			if keep {
				out.Add(e)
			}
		}
	}
	return out, notes, nil
}

func verifyEdge(
	e *graph.Edge,
	podInfo map[string]LivePodInfo,
	nodeHosts map[string][]string,
	liveSecrets map[string]bool,
	haveSecrets bool,
	runDry func(key, asUser string, obj any) error,
) (keep bool, note string) {
	switch e.How {
	case "token":
		pi, ok := podInfo[e.From]
		if !ok || !pi.Found {
			e.Proof = "pod not running on cluster (unverified)"
			return true, ""
		}
		if !pi.HasToken {
			return false, fmt.Sprintf("BLOCKED (live pod): %s has no mounted token volume. dropped", e.From)
		}
		if pi.Running {
			e.Proven = true
			e.Proof = "live pod running, token volume mounted"
		} else {
			e.Proof = "pod exists with token mounted, but container is not running"
		}
		return true, ""

	case "escape":
		pi, ok := podInfo[e.From]
		if !ok || !pi.Found {
			e.Proof = "pod not running on cluster (unverified)"
			return true, ""
		}
		if !pi.HasEscape {
			return false, fmt.Sprintf("BLOCKED (live pod): %s has no privileged/hostPath/cap escape spec. dropped", e.From)
		}
		if pi.Running {
			e.Proven = true
			where := "live node"
			if len(pi.Nodes) > 0 {
				where = "node/" + strings.Join(pi.Nodes, ",")
			}
			e.Proof = "live pod running on " + where + " with escape spec"
		} else {
			e.Proof = "pod exists with escape spec, container not running"
		}
		return true, ""

	case "node":
		pi, ok := podInfo[e.To]
		if !ok || !pi.Found {
			e.Proof = "target pod not running on cluster (unverified)"
			return true, ""
		}
		hosts := nodeHosts[e.From]
		if len(hosts) > 0 && len(pi.Nodes) > 0 {
			shared := intersect(hosts, pi.Nodes)
			if len(shared) == 0 {
				return false, fmt.Sprintf("BLOCKED (live placement): %s runs on %v, not on %v. dropped", e.To, pi.Nodes, hosts)
			}
			if pi.Running {
				e.Proven = true
				e.Proof = "both pods co-located on live node/" + shared[0]
			}
			return true, ""
		}
		if pi.Running {
			e.Proven = true
			e.Proof = "target pod running on matching node"
		}
		return true, ""

	case "imds":
		pi, ok := podInfo[e.From]
		if !ok || !pi.Found {
			e.Proof = "pod not running on cluster (unverified)"
			return true, ""
		}
		if !pi.HostNetwork {
			return false, fmt.Sprintf("BLOCKED (live pod): %s does not use hostNetwork. dropped", e.From)
		}
		if pi.Running {
			e.Proven = true
			e.Proof = "live pod running with hostNetwork=true (bypasses IMDSv2 hop-limit & NetworkPolicy)"
		}
		return true, ""

	case "secret":
		if haveSecrets && strings.HasPrefix(e.Src, "secret/") && !liveSecrets[e.Src] {
			return false, fmt.Sprintf("BLOCKED (live secret): %s does not exist on cluster. dropped", e.Src)
		}
		if e.Asked {
			e.Proven = true
			e.Proof = "apiserver SAR: allowed, secret metadata confirmed on cluster"
		}
		return true, ""

	case "privpod":
		ns := e.Probe
		if ns == "" {
			ns = e.Ask.NS
		}
		if ns == "" {
			ns = "default"
		}
		asUser := e.Ask.SA.User()
		err := runDry("privpod:"+asUser+":"+ns, asUser, privileged(ns))
		if err != nil {
			if isRejected(err.Error()) {
				return false, fmt.Sprintf("BLOCKED (apiserver dry-run): %s in %s refused (%s). dropped", e.How, ns, firstLine(err.Error()))
			}
			e.Proof = "dry-run inconclusive: " + firstLine(err.Error())
			return true, ""
		}
		e.Proven = true
		e.Proof = "apiserver dry-run=server (RBAC + admission): accepted"
		return true, ""

	case "runpod", "workload":
		ns := e.Ask.NS
		if ns == "" {
			ns = nsFromID(e.To)
		}
		if ns == "" {
			ns = "default"
		}
		saName := nameFromID(e.To)
		asUser := e.Ask.SA.User()
		err := runDry("runpod:"+asUser+":"+ns+":"+saName, asUser, plainPod(ns, saName))
		if err != nil {
			if isRejected(err.Error()) {
				return false, fmt.Sprintf("BLOCKED (apiserver dry-run): %s in %s refused (%s). dropped", e.How, ns, firstLine(err.Error()))
			}
			e.Proof = "dry-run inconclusive: " + firstLine(err.Error())
			return true, ""
		}
		e.Proven = true
		e.Proof = "apiserver dry-run=server (RBAC + admission): accepted"
		return true, ""

	case "exec", "ephemeral", "podpatch":
		if e.Asked {
			if pi, ok := podInfo[e.To]; ok && pi.Found && pi.Running {
				e.Proven = true
				e.Proof = "apiserver SAR: allowed, target pod is running"
			} else if ok && pi.Found {
				e.Proof = "apiserver SAR: allowed, target pod is not running right now"
			} else {
				e.Proven = true
				e.Proof = "apiserver SAR: allowed"
			}
		}
		return true, ""

	case "admin", "tokenreq", "impersonate", "bind", "escalate", "csr", "webhook", "nodeproxy", "plant":
		if e.Asked {
			e.Proven = true
			e.Proof = "apiserver SAR: allowed"
		}
		return true, ""

	default:
		// cloud / aws-* hops live outside the K8s API server
		e.Proof = "outside k8s api (static cloud policy)"
		return true, ""
	}
}

func isRejected(msg string) bool {
	return denied(msg) ||
		strings.Contains(msg, "is forbidden") ||
		strings.Contains(msg, "Forbidden") ||
		strings.Contains(msg, "admission webhook") ||
		strings.Contains(msg, "must have all the permissions")
}

func plainPod(ns, sa string) map[string]any {
	spec := map[string]any{
		"containers": []any{map[string]any{"name": "x", "image": "registry.k8s.io/pause:3.10"}},
	}
	if sa != "" {
		spec["serviceAccountName"] = sa
	}
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   map[string]any{"name": "corvus-dry-run", "namespace": ns},
		"spec":       spec,
	}
}

func intersect(a, b []string) []string {
	var out []string
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func nsFromID(id string) string {
	parts := strings.Split(id, "/")
	if len(parts) == 3 {
		return parts[1]
	}
	return ""
}

func nameFromID(id string) string {
	parts := strings.Split(id, "/")
	if len(parts) == 3 {
		return parts[2]
	}
	return ""
}
