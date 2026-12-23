//sarif.go  For the security tab on GitHub
// Every chain points at the line of yaml where it starts, and you can click through the hops.

package report

import (
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Madis-O/CORVUS/hops"
)

type obj = map[string]any

func sarif(w io.Writer, r Report) error {
	rules, results := []obj{}, []obj{}
	seen := map[string]bool{}
	for _, c := range r.Chains {
		id := "chain-to-" + strings.NewReplacer("/", "-", " ", "-").Replace(kind(c.To))
		level, score := "warning", "6.0"
		if hops.Rank(c.To) >= 4 {
			level, score = "error", "9.0"
		}
		if !seen[id] {
			seen[id] = true
			rules = append(rules, obj{"id": id, "shortDescription": obj{"text": "Attack path to " + kind(c.To)},
				"defaultConfiguration": obj{"level": level},
				"properties":           obj{"tags": []string{"security", "kubernetes"}, "security-severity": score}})
		}
		var flow []obj
		var steps []string
		for _, h := range c.Hops {
			steps = append(steps, h.Trick)
			loc := place(h.At, h.From)
			msg := h.Trick + ": " + h.From + " -> " + h.To + ". " + h.Why
			if h.Proof != "" {
				msg += " [" + strings.ToUpper(h.Confidence) + ": " + h.Proof + "]"
			}
			loc["message"] = obj{"text": msg}
			flow = append(flow, obj{"location": loc})
		}
		verdict := strings.ToUpper(c.Verdict)
		if verdict == "" {
			verdict = "MAYBE"
		}
		text := "[" + verdict + "] " + c.From + " -> " + c.To + " (" + strings.Join(steps, " -> ") + "). Reachable through " + c.Door + "."
		if len(c.Hops) > 0 && len(c.Hops[0].Fix) > 0 {
			text += " One way to stop it: " + c.Hops[0].Fix[0] + "."
		}
		results = append(results, obj{"ruleId": id, "level": level, "message": obj{"text": text},
			"locations":           []obj{place(firstAt(c), c.From)},
			"codeFlows":           []obj{{"threadFlows": []obj{{"locations": flow}}}},
			"partialFingerprints": obj{"corvusChain/v1": c.From + " -> " + c.To},
			"properties":          obj{"verdict": strings.ToLower(verdict)}})
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(obj{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
		"runs": []obj{{"tool": obj{"driver": obj{"name": "CORVUS", "version": r.Version,
			"informationUri": "https://github.com/Madis-O/CORVUS", "rules": rules}}, "results": results}},
	})
}

func kind(to string) string {
	head, _, _ := strings.Cut(to, "/")
	switch head {
	case "node":
		return "a node"
	case "cloud":
		return "a cloud role"
	}
	return to
}

func firstAt(c Chain) string {
	for _, h := range c.Hops {
		if h.At != "" {
			return h.At
		}
	}
	return ""
}

func place(at, id string) obj {
	out := obj{"logicalLocations": []obj{{"fullyQualifiedName": id}}}
	i := strings.LastIndex(at, ":")
	if i < 0 {
		return out // came from a live cluster, there is no file
	}
	line, _ := strconv.Atoi(at[i+1:])
	out["physicalLocation"] = obj{"artifactLocation": obj{"uri": uri(at[:i])}, "region": obj{"startLine": line}}
	return out
}

// github wants it relative to the repo
func uri(path string) string {
	if cwd, err := os.Getwd(); err == nil && filepath.IsAbs(path) {
		if rel, err := filepath.Rel(cwd, path); err == nil && !strings.HasPrefix(rel, "..") {
			path = rel
		}
	}
	return (&url.URL{Path: strings.TrimPrefix(filepath.ToSlash(path), "./")}).String()
}
