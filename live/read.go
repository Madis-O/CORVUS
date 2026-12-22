//read.go  The whole cluster, straight from the source
// Yaml only knows what you wrote down. This also finds what someone clicked together at 3 AM. Only reads.

package live

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"

	"github.com/Madis-O/CORVUS/k8s"
)

var must = []string{"pods", "serviceaccounts", "services", "namespaces",
	"roles.rbac.authorization.k8s.io", "rolebindings.rbac.authorization.k8s.io",
	"clusterroles.rbac.authorization.k8s.io", "clusterrolebindings.rbac.authorization.k8s.io"}

// not every cluster has these
var maybe = []string{"ingresses.networking.k8s.io", "networkpolicies.networking.k8s.io",
	"httproutes.gateway.networking.k8s.io", "grpcroutes.gateway.networking.k8s.io", "tlsroutes.gateway.networking.k8s.io", "tcproutes.gateway.networking.k8s.io",
	"mutatingwebhookconfigurations.admissionregistration.k8s.io", "validatingwebhookconfigurations.admissionregistration.k8s.io",
	"validatingadmissionpolicies.admissionregistration.k8s.io", "clusterpolicies.kyverno.io", "constrainttemplates.templates.gatekeeper.sh"}

// everything CORVUS needs as one k8s list, plus what it wasnt allowed to see
func Read(context string) (raw []byte, notes []string, err error) {
	return read(func(args ...string) ([]byte, error) { return kubectl(context, nil, args...) })
}

func read(kubectl func(...string) ([]byte, error)) (raw []byte, notes []string, err error) {
	kinds := append(append([]string{}, must...), maybe...)
	lists, errs := make([][]any, len(kinds)), make([]error, len(kinds))
	var wg sync.WaitGroup
	for i, kind := range kinds {
		wg.Go(func() { lists[i], errs[i] = list(kubectl, kind) })
	}
	wg.Wait()

	items := []any{}
	for i, kind := range kinds {
		switch e := errs[i]; {
		case e == nil:
			items = append(items, lists[i]...)
		case i < len(must):
			return nil, nil, fmt.Errorf("cant read %s, and without that the map is a lie: %w", kind, e)
		case !strings.Contains(e.Error(), "the server doesn't have a resource type"):
			notes = append(notes, fmt.Sprintf("couldnt read %s, so chains through those are missing", kind))
		}
	}

	tokens, err := tokenSecrets(kubectl)
	if err != nil {
		notes = append(notes, "not allowed to look at secrets, so tokens lying around in there are missing")
	}
	items = append(items, tokens...)

	if minor, err := minor(kubectl); err == nil {
		items = append(items, map[string]any{"kind": "CorvusSnapshot", "minor": minor})
	} else {
		notes = append(notes, "couldnt get the k8s version, going with a new one")
	}
	raw, err = json.Marshal(map[string]any{"kind": "List", "items": items})
	return raw, notes, err
}

func list(kubectl func(...string) ([]byte, error), kind string) ([]any, error) {
	out, err := kubectl("get", kind, "-A", "-o", "json")
	if err != nil {
		return nil, err
	}
	var l struct{ Items []any }
	if err := json.Unmarshal(out, &l); err != nil {
		return nil, fmt.Errorf("cant read the list of %s: %w", kind, err)
	}
	for _, i := range l.Items {
		strip(i)
	}
	return l.Items, nil
}

// people put passwords in env and args, so those never make it into a snapshot
var private = []string{"env", "envFrom", "args", "command", "managedFields", "data", "caBundle",
	"livenessProbe", "readinessProbe", "startupProbe", "lifecycle", "containerStatuses", "initContainerStatuses"}

func strip(v any) {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range private {
			delete(v, k)
		}
		for k, x := range v {
			switch k {
			case "labels", "selector", "matchLabels": // a label can be called env too, leave those alone
			case "annotations":
				if notes, ok := x.(map[string]any); ok {
					maps.DeleteFunc(notes, func(name string, _ any) bool { return !slices.Contains(k8s.Annotations, name) })
				}
			default:
				strip(x)
			}
		}
	case []any:
		for _, x := range v {
			strip(x)
		}
	}
}

// kubectl only prints whose token it is, the token itself never gets to CORVUS
func tokenSecrets(kubectl func(...string) ([]byte, error)) ([]any, error) {
	const kind, who = "kubernetes.io/service-account-token", "kubernetes.io/service-account.name"
	out, err := kubectl("get", "secrets", "-A", "--field-selector", "type="+kind, "-o",
		`jsonpath={range .items[*]}{.metadata.namespace}{"\t"}{.metadata.name}{"\t"}{.metadata.annotations.kubernetes\.io/service-account\.name}{"\n"}{end}`)
	if err != nil {
		return nil, err
	}
	var items []any
	for line := range strings.Lines(string(out)) {
		f := strings.Split(strings.TrimRight(line, "\r\n"), "\t")
		if len(f) != 3 {
			return nil, fmt.Errorf("weird line in the secret list")
		}
		items = append(items, map[string]any{"kind": "Secret", "type": kind,
			"metadata": map[string]any{"namespace": f[0], "name": f[1], "annotations": map[string]any{who: f[2]}}})
	}
	return items, nil
}

// k8s 1.x of the real cluster
func Minor(context string) (int, error) {
	return minor(func(args ...string) ([]byte, error) { return kubectl(context, nil, args...) })
}

func minor(kubectl func(...string) ([]byte, error)) (int, error) {
	out, err := kubectl("version", "-o", "json")
	if err != nil {
		return 0, err
	}
	var v struct {
		Server struct{ Minor string } `json:"serverVersion"`
	}
	if err := json.Unmarshal(out, &v); err != nil {
		return 0, err
	}
	n := 0
	_, err = fmt.Sscanf(v.Server.Minor, "%d", &n) // some clouds say 34+
	return n, err
}
