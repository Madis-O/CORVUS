//mcp_test.go  A short chat with an editor
// Answers every question once, says nothing to a notification, and survives garbage.

package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestServe(t *testing.T) {
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"scan_manifests","arguments":{"path":"../lab/ci-leak"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"scan_manifests","arguments":{"path":"nope"}}}`,
		`garbage`,
	}, "\n")
	var out bytes.Buffer
	if err := Serve(strings.NewReader(in), &out, "test"); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{`"protocolVersion":"2025-03-26"`, `"readOnlyHint":true`, `"to":"cluster-admin"`, `"isError":true`, `-32700`}
	if len(lines) != len(want) {
		t.Fatalf("want %d answers, got %d", len(want), len(lines))
	}
	for i, w := range want {
		if !json.Valid([]byte(lines[i])) || !strings.Contains(lines[i], w) {
			t.Errorf("answer %d misses %s: %.200s", i+1, w, lines[i])
		}
	}
}
