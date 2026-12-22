//ask.go  Checks the map against a real cluster
// Asks the api server about every arrow thats about rights. A no takes the arrow off. Only asks, changes nothing.

package live

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/k8s"
)

// you always have to name the cluster, so it never asks whatever kubectl happens to point at
func Check(context string, g graph.Graph) (graph.Graph, []k8s.Ask, error) {
	return check(g, func(in []byte) ([]byte, error) {
		cmd := exec.Command("kubectl", "--context", context, "create", "-f", "-",
			"-o", `jsonpath={.status.allowed}{"\n"}`)
		cmd.Stdin = bytes.NewReader(in)
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		out, err := cmd.Output()
		if err != nil {
			return nil, fmt.Errorf("kubectl: %w: %s", err, strings.TrimSpace(stderr.String()))
		}
		return out, nil
	})
}

func check(g graph.Graph, kubectl func([]byte) ([]byte, error)) (graph.Graph, []k8s.Ask, error) {
	var asks []k8s.Ask
	seen := map[k8s.Ask]bool{}
	for _, edges := range g {
		for _, e := range edges {
			if e.Ask != (k8s.Ask{}) && !seen[e.Ask] {
				seen[e.Ask] = true
				asks = append(asks, e.Ask)
			}
		}
	}
	if len(asks) == 0 {
		return g, nil, nil
	}

	var in bytes.Buffer
	enc := json.NewEncoder(&in)
	for _, a := range asks {
		if err := enc.Encode(review(a)); err != nil {
			return nil, nil, err
		}
	}
	out, err := kubectl(in.Bytes())
	if err != nil {
		return nil, nil, err
	}
	answers := strings.Fields(string(out))
	if len(answers) != len(asks) {
		return nil, nil, fmt.Errorf("asked %d things, got %d answers", len(asks), len(answers))
	}

	yes := map[k8s.Ask]bool{}
	var no []k8s.Ask
	for i, a := range asks {
		switch answers[i] {
		case "true":
			yes[a] = true
		case "false":
			no = append(no, a)
		default:
			return nil, nil, fmt.Errorf("%s? cluster said %q, no idea what that means", a, answers[i])
		}
	}

	checked := graph.Graph{}
	for _, edges := range g {
		for _, e := range edges {
			if e.Ask == (k8s.Ask{}) || yes[e.Ask] {
				e.Asked = yes[e.Ask]
				checked.Add(e)
			}
		}
	}
	return checked, no, nil
}

// same thing kubectl auth can-i does, but this way its one call for all of them. k8s doesnt store these
func review(a k8s.Ask) any {
	return map[string]any{
		"apiVersion": "authorization.k8s.io/v1",
		"kind":       "SubjectAccessReview",
		"spec": map[string]any{
			"user":   "system:serviceaccount:" + a.SA.NS + ":" + a.SA.Name,
			"groups": []string{"system:serviceaccounts", "system:serviceaccounts:" + a.SA.NS, "system:authenticated"},
			"resourceAttributes": map[string]string{
				"verb": a.Verb, "group": a.Group, "resource": a.Resource, "subresource": a.Sub,
				"namespace": a.NS, "name": a.Name,
			},
		},
	}
}
