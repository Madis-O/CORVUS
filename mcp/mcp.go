//mcp.go  Lets your ai editor ask CORVUS
// Speaks mcp over stdin and stdout. Only reads yaml, never talks to a cluster and never writes anything.

package mcp

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"

	"github.com/Madis-O/CORVUS/patch"
	"github.com/Madis-O/CORVUS/report"
	"github.com/Madis-O/CORVUS/scan"
)

type request struct {
	ID     json.RawMessage `json:"id"`
	Method string          `json:"method"`
	Params struct {
		Version string `json:"protocolVersion"`
		Name    string `json:"name"`
		Args    args   `json:"arguments"`
	} `json:"params"`
}

type args struct {
	Path     string `json:"path"`
	From     string `json:"from"`
	Baseline string `json:"baseline"`
}

type obj = map[string]any

func text(desc string) obj { return obj{"type": "string", "description": desc} }

var tools = []obj{
	{
		"name":        "scan_manifests",
		"description": "Find attack paths in a folder of rendered Kubernetes yaml. Returns every chain with its hops, the blast radius per door, verified fixes and what the audit log would miss. Results are static, nothing gets attacked.",
		"inputSchema": obj{"type": "object", "required": []string{"path"}, "properties": obj{
			"path": text("Folder with yaml, or one file"),
			"from": text("Optional, start here instead of at the public pods. Like pod/web/shop or sa/ci/runner"),
		}},
		"annotations": obj{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		"name":        "new_chains",
		"description": "Same scan, but marks which chains are new compared to an older CORVUS json report. Use it to check an edit didnt open something.",
		"inputSchema": obj{"type": "object", "required": []string{"path", "baseline"}, "properties": obj{
			"path":     text("Folder with yaml, or one file"),
			"baseline": text("The older json report"),
		}},
		"annotations": obj{"readOnlyHint": true, "openWorldHint": false},
	},
	{
		"name":        "suggest_patches",
		"description": "Generate ready-to-review ValidatingAdmissionPolicy (CEL), Pod Security Admission, NetworkPolicy yaml and kubectl commands for the minimal fix set.",
		"inputSchema": obj{"type": "object", "required": []string{"path"}, "properties": obj{
			"path": text("Folder with yaml, or one file"),
			"from": text("Optional starting pod or service account"),
		}},
		"annotations": obj{"readOnlyHint": true, "openWorldHint": false},
	},
}

func Serve(in io.Reader, out io.Writer, version string) error {
	lines := bufio.NewScanner(in)
	lines.Buffer(nil, 4<<20)
	enc := json.NewEncoder(out)
	enc.SetEscapeHTML(false)
	for lines.Scan() {
		if len(lines.Bytes()) == 0 {
			continue
		}
		answer := obj{"jsonrpc": "2.0"}
		var q request
		if err := json.Unmarshal(lines.Bytes(), &q); err != nil {
			answer["id"], answer["error"] = nil, obj{"code": -32700, "message": "thats not json i can read"}
		} else if q.ID == nil {
			continue // a notification, nobody waits for an answer
		} else {
			answer["id"] = q.ID
			handle(q, version, answer)
		}
		if err := enc.Encode(answer); err != nil {
			return err
		}
	}
	return lines.Err()
}

func handle(q request, version string, answer obj) {
	switch q.Method {
	case "initialize":
		proto := q.Params.Version
		if proto == "" {
			proto = "2025-06-18"
		}
		answer["result"] = obj{"protocolVersion": proto, "capabilities": obj{"tools": obj{}}, "serverInfo": obj{"name": "corvus", "version": version}}
	case "ping":
		answer["result"] = obj{}
	case "tools/list":
		answer["result"] = obj{"tools": tools}
	case "tools/call":
		if q.Params.Name != "scan_manifests" && q.Params.Name != "new_chains" && q.Params.Name != "suggest_patches" {
			answer["error"] = obj{"code": -32602, "message": "no tool called " + q.Params.Name}
			return
		}
		r, err := call(q.Params.Name, q.Params.Args, version)
		if err != nil {
			answer["result"] = obj{"isError": true, "content": []obj{{"type": "text", "text": err.Error()}}}
			return
		}
		raw, _ := json.Marshal(r)
		answer["result"] = obj{"content": []obj{{"type": "text", "text": string(raw)}}, "structuredContent": r}
	default:
		answer["error"] = obj{"code": -32601, "message": "dont know " + q.Method}
	}
}

func call(tool string, a args, version string) (any, error) {
	if a.Path == "" {
		return nil, errors.New("path is missing")
	}
	r, err := scan.Run(scan.Options{Dir: a.Path, From: a.From})
	if err != nil {
		return nil, err
	}
	if tool == "suggest_patches" {
		b := patch.Generate(r)
		return obj{"fixes": b.Fixes, "guardrails_yaml": string(b.Guardrails), "commands_sh": string(b.Commands)}, nil
	}
	if tool == "new_chains" {
		if err := report.Compare(r, a.Baseline); err != nil {
			return nil, err
		}
	}
	return report.From(r, version), nil
}
