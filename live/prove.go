//prove.go  Read-only chain verification against live K8s API, OCI image layers, and AWS IAM simulator
// Never executes commands in pods, never creates cluster objects, never reads secret values, never calls AWS as the SA.
// Confidence split:
//   PROVEN -> confirmed directly by the live Kubernetes API (RBAC SAR, admission dry-run=server, live pod/node/secret state)
//   LIKELY -> confirmed by static/simulation inspection (OCI image layer shell scan, AWS get-role trust + simulate-principal-policy)

package live

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

type (
	dryRunFunc   func(asUser string, manifest []byte) error
	imageFunc    func(image string) ShellResult
	awsTrustFunc func(roleARN, saUser string) TrustResult
	awsSimFunc   func(roleARN string, actions []string, resource string) SimResult
)

type proveHooks struct {
	dryRun   dryRunFunc
	image    imageFunc
	awsTrust awsTrustFunc
	awsSim   awsSimFunc
}

// Prove verifies every edge in g using read-only checks.
// Blocked edges are dropped with exact reasons; verified edges get Confidence="PROVEN" or "LIKELY" and Proof.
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

	hooks := proveHooks{
		dryRun: func(asUser string, manifest []byte) error {
			args := []string{"create", "--dry-run=server", "-f", "-"}
			if asUser != "" {
				args = append(args, "--as="+asUser)
			}
			_, err := kubectl(context, manifest, args...)
			return err
		},
		image:    InspectImageShell,
		awsTrust: CheckAWSTrust,
		awsSim:   SimulateAWS,
	}

	return proveWith(c, g, pods, liveSecrets, haveSecrets, hooks, notes)
}

func proveWith(c *k8s.Cluster, g graph.Graph, pods PodList, liveSecrets map[string]bool, haveSecrets bool, hooks proveHooks, notes []string) (graph.Graph, []string, error) {
	podMap := map[string]k8s.Pod{}
	podInfo := map[string]LivePodInfo{}
	for _, p := range c.Pods {
		podMap[p.ID()] = p
		podInfo[p.ID()] = pods.Info(p)
	}

	nodeHosts := map[string][]string{}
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
		var raw []byte
		if b, ok := obj.([]byte); ok {
			raw = b
		} else {
			raw, _ = json.Marshal(obj)
		}
		err := hooks.dryRun(asUser, raw)
		if err != nil && asUser != "" && strings.Contains(err.Error(), "cannot impersonate") {
			err = hooks.dryRun("", raw)
		}
		dryCache[key] = err
		return err
	}

	imgCache := map[string]ShellResult{}
	checkImg := func(img string) ShellResult {
		if res, seen := imgCache[img]; seen {
			return res
		}
		var res ShellResult
		if hooks.image != nil {
			res = hooks.image(img)
		}
		imgCache[img] = res
		return res
	}

	trustCache := map[string]TrustResult{}
	checkTrust := func(roleARN, saUser string) TrustResult {
		key := roleARN + "|" + saUser
		if res, seen := trustCache[key]; seen {
			return res
		}
		var res TrustResult
		if hooks.awsTrust != nil {
			res = hooks.awsTrust(roleARN, saUser)
		}
		trustCache[key] = res
		return res
	}

	simCache := map[string]SimResult{}
	checkSim := func(roleARN string, actions []string, resource string) SimResult {
		key := roleARN + "|" + strings.Join(actions, ",") + "|" + resource
		if res, seen := simCache[key]; seen {
			return res
		}
		var res SimResult
		if hooks.awsSim != nil {
			res = hooks.awsSim(roleARN, actions, resource)
		}
		simCache[key] = res
		return res
	}

	out := graph.Graph{}
	for _, edges := range g {
		for _, e := range edges {
			keep, note := verifyEdge(&e, podMap, podInfo, nodeHosts, liveSecrets, haveSecrets, runDry, checkImg, checkTrust, checkSim)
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

func markProven(e *graph.Edge, proof string) {
	e.Proven = true
	e.Confidence = "PROVEN"
	e.Proof = proof
}

func markLikely(e *graph.Edge, proof string) {
	e.Proven = false
	e.Confidence = "LIKELY"
	e.Proof = proof
}

func verifyEdge(
	e *graph.Edge,
	podMap map[string]k8s.Pod,
	podInfo map[string]LivePodInfo,
	nodeHosts map[string][]string,
	liveSecrets map[string]bool,
	haveSecrets bool,
	runDry func(key, asUser string, obj any) error,
	checkImg imageFunc,
	checkTrust awsTrustFunc,
	checkSim awsSimFunc,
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
			markProven(e, "live pod running, token volume mounted")
		} else {
			e.Proof = "pod exists with token mounted, container not running"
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
			where := "live node"
			if len(pi.Nodes) > 0 {
				where = "node/" + strings.Join(pi.Nodes, ",")
			}
			markProven(e, "live pod running on "+where+" with escape spec")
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
				markProven(e, "both pods co-located on live node/"+shared[0])
			}
			return true, ""
		}
		if pi.Running {
			markProven(e, "target pod running on matching node")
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
			markProven(e, "live pod running with hostNetwork=true (bypasses IMDSv2 hop-limit & NetworkPolicy)")
		}
		return true, ""

	case "secret":
		if haveSecrets && strings.HasPrefix(e.Src, "secret/") && !liveSecrets[e.Src] {
			return false, fmt.Sprintf("BLOCKED (live secret): %s does not exist on cluster. dropped", e.Src)
		}
		if e.Asked {
			markProven(e, "apiserver SAR: allowed, secret metadata confirmed on cluster")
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
		markProven(e, "apiserver dry-run=server (RBAC + admission): accepted")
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
		markProven(e, "apiserver dry-run=server (RBAC + admission): accepted")
		return true, ""

	case "exec":
		if !e.Asked {
			return true, ""
		}
		pi := podInfo[e.To]
		images := pi.Images
		if len(images) == 0 {
			if p, ok := podMap[e.To]; ok {
				images = p.Images
			}
		}
		if len(images) == 0 {
			e.Proof = "apiserver SAR: allowed, no container image found to inspect for shell"
			return true, ""
		}
		checkedAny := false
		allNoShell := true
		var foundImg, foundShell, lastErr string
		for _, img := range images {
			res := checkImg(img)
			if res.Checked {
				checkedAny = true
				if res.Found {
					allNoShell = false
					foundImg, foundShell = img, res.Path
					break
				}
			} else if res.Err != "" {
				allNoShell = false
				lastErr = res.Err
			}
		}
		if checkedAny && allNoShell {
			return false, fmt.Sprintf("BLOCKED (image scan): %s image %s has no shell binary (distroless/scratch). dropped", e.To, strings.Join(images, ", "))
		}
		if foundShell != "" {
			// Image layer scan is static inspection (runtime could differ), so cap at LIKELY.
			markLikely(e, fmt.Sprintf("apiserver SAR: allowed; image %s contains %s (layer scan)", foundImg, foundShell))
			return true, ""
		}
		e.Proof = "apiserver SAR: allowed; image layer scan unavailable (" + lastErr + ")"
		return true, ""

	case "ephemeral", "podpatch":
		if e.Asked {
			if pi, ok := podInfo[e.To]; ok && pi.Found && pi.Running {
				markProven(e, "apiserver SAR: allowed, target pod is running")
			} else if ok && pi.Found {
				e.Proof = "apiserver SAR: allowed, target pod is not running right now"
			} else {
				markProven(e, "apiserver SAR: allowed")
			}
		}
		return true, ""

	case "admin", "tokenreq", "impersonate", "bind", "escalate", "csr", "webhook", "nodeproxy", "plant":
		if e.Asked {
			markProven(e, "apiserver SAR: allowed")
		}
		return true, ""

	case "cloud":
		arn, ok := strings.CutPrefix(e.To, "cloud/aws ")
		if !ok {
			e.Proof = "non-AWS cloud role (outside k8s api)"
			return true, ""
		}
		saUser := saUserFromSrc(e.Src)
		if saUser == "" {
			e.Proof = "could not determine serviceaccount for AWS trust check"
			return true, ""
		}
		res := checkTrust(arn, saUser)
		if res.Checked {
			if !res.Allowed {
				return false, fmt.Sprintf("BLOCKED (AWS trust policy): %s cannot assume %s (%s). dropped", saUser, arn, res.Reason)
			}
			// Trust policy check via AWS metadata is simulation-level (SCPs/OIDC thumbprints not tested), so cap at LIKELY.
			markLikely(e, "AWS get-role: "+res.Reason)
			return true, ""
		}
		e.Proof = "AWS trust check skipped (" + res.Err + ")"
		return true, ""

	case "aws-admin", "aws-privesc", "aws-assume", "aws-secrets":
		arn, ok := strings.CutPrefix(e.From, "cloud/aws ")
		if !ok {
			return true, ""
		}
		actions, resource := awsActionsForEdge(e, arn)
		if len(actions) == 0 {
			return true, ""
		}
		res := checkSim(arn, actions, resource)
		if res.Checked {
			if !res.Allowed {
				return false, fmt.Sprintf("BLOCKED (AWS IAM simulator): %s -> %s refused (%s). dropped", arn, e.To, res.Reason)
			}
			// IAM Policy Simulator can miss org-level SCPs or runtime conditions, so cap at LIKELY.
			markLikely(e, res.Reason)
			return true, ""
		}
		e.Proof = "AWS IAM simulator skipped (" + res.Err + ")"
		return true, ""

	default:
		e.Proof = "outside k8s api (unverified)"
		return true, ""
	}
}

func saUserFromSrc(src string) string {
	parts := strings.Split(src, "/")
	if len(parts) == 3 && parts[0] == "sa" {
		return "system:serviceaccount:" + parts[1] + ":" + parts[2]
	}
	return ""
}

func awsActionsForEdge(e *graph.Edge, roleARN string) ([]string, string) {
	switch e.How {
	case "aws-admin":
		return []string{"iam:CreateUser", "sts:AssumeRole", "s3:GetObject"}, "*"
	case "aws-assume":
		target := strings.TrimPrefix(e.To, "cloud/aws ")
		return []string{"sts:AssumeRole"}, target
	case "aws-secrets":
		if strings.Contains(e.Why, "ssm:GetParameter") {
			return []string{"ssm:GetParameter"}, "*"
		}
		return []string{"secretsmanager:GetSecretValue"}, "*"
	case "aws-privesc":
		selfRes := "*"
		if roleARN != "" {
			selfRes = roleARN
		}
		for _, cand := range []struct {
			needle   string
			actions  []string
			resource string
		}{
			{"lambda:CreateFunction", []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, "*"},
			{"Lambda create/invoke", []string{"iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"}, "*"},
			{"ec2:RunInstances", []string{"iam:PassRole", "ec2:RunInstances"}, "*"},
			{"ECS RunTask", []string{"iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"}, "*"},
			{"glue:CreateDevEndpoint", []string{"iam:PassRole", "glue:CreateDevEndpoint"}, "*"},
			{"iam:AttachRolePolicy", []string{"iam:AttachRolePolicy"}, selfRes},
			{"iam:PutRolePolicy", []string{"iam:PutRolePolicy"}, selfRes},
			{"iam:CreatePolicyVersion", []string{"iam:CreatePolicyVersion"}, "*"},
			{"iam:SetDefaultPolicyVersion", []string{"iam:SetDefaultPolicyVersion"}, "*"},
			{"iam:UpdateAssumeRolePolicy", []string{"iam:UpdateAssumeRolePolicy"}, "*"},
		} {
			if strings.Contains(e.Why, cand.needle) {
				return cand.actions, cand.resource
			}
		}
		return []string{"iam:AttachRolePolicy"}, selfRes
	}
	return nil, "*"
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
