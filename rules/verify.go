//verify.go  Check a real k8s audit.jsonl log against CORVUS chains
// Tells you which observable hops actually showed up in your audit log and which ones your audit policy missed.

package rules

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Madis-O/CORVUS/graph"
	"github.com/Madis-O/CORVUS/scan"
)

type AuditEvent struct {
	Verb string `json:"verb"`
	User struct {
		Username string `json:"username"`
	} `json:"user"`
	ObjectRef struct {
		APIGroup    string `json:"apiGroup"`
		Resource    string `json:"resource"`
		Subresource string `json:"subresource"`
		Namespace   string `json:"namespace"`
		Name        string `json:"name"`
	} `json:"objectRef"`
	Stage string `json:"stage"`
}

type HopCheck struct {
	ChainIndex int
	HopIndex   int
	Edge       graph.Edge
	Status     string // "SEEN", "MISSED", "BLIND"
	Hits       int
}

type AuditReport struct {
	EventsRead int
	Observable int
	Seen       int
	Missed     int
	Blind      int
	Checks     []HopCheck
}

func VerifyAudit(chains []scan.Chain, r io.Reader) (AuditReport, error) {
	var events []AuditEvent
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		var ev AuditEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			continue // skip non-json log lines
		}
		if ev.Stage == "RequestReceived" {
			continue // wait for ResponseStarted / ResponseComplete
		}
		events = append(events, ev)
	}
	if err := sc.Err(); err != nil {
		return AuditReport{}, err
	}

	rep := AuditReport{EventsRead: len(events)}
	for ci, ch := range chains {
		for hi, e := range ch.Path {
			hc := HopCheck{ChainIndex: ci + 1, HopIndex: hi + 1, Edge: e}
			if e.Blind || e.Ask.Verb == "" {
				hc.Status = "BLIND"
				rep.Blind++
				rep.Checks = append(rep.Checks, hc)
				continue
			}
			rep.Observable++
			hits := countMatches(e, events)
			hc.Hits = hits
			if hits > 0 {
				hc.Status = "SEEN"
				rep.Seen++
			} else {
				hc.Status = "MISSED"
				rep.Missed++
			}
			rep.Checks = append(rep.Checks, hc)
		}
	}
	return rep, nil
}

func countMatches(e graph.Edge, events []AuditEvent) int {
	a := e.Ask
	wantUser := a.SA.User()
	hits := 0
	for _, ev := range events {
		if ev.User.Username != wantUser {
			continue
		}
		if a.NS != "" && ev.ObjectRef.Namespace != a.NS {
			continue
		}
		if a.Verb == "*" {
			hits++
			continue
		}
		if ev.ObjectRef.APIGroup != a.Group {
			continue
		}
		if ev.ObjectRef.Resource != a.Resource {
			continue
		}
		if a.Sub != "" && ev.ObjectRef.Subresource != a.Sub {
			continue
		}
		wantName := a.Name
		if wantName == "" && a.Resource == "pods" {
			if _, pod, ok := podOf(e.To); ok {
				wantName = pod
			}
		}
		if wantName != "" {
			if ev.ObjectRef.Name == "" {
				continue
			}
			if ev.ObjectRef.Name != wantName && !strings.HasPrefix(ev.ObjectRef.Name, wantName+"-") {
				continue
			}
		}
		// kubectl exec/attach/portforward shows up as get or create in real audit logs
		verbOK := ev.Verb == a.Verb || (a.Sub == "exec" && (ev.Verb == "get" || ev.Verb == "create"))
		if verbOK {
			hits++
		}
	}
	return hits
}

func (r AuditReport) Format(w io.Writer) {
	fmt.Fprintf(w, "audit events read: %d\n", r.EventsRead)
	for _, c := range r.Checks {
		tag := fmt.Sprintf("[%s]", c.Status)
		extra := ""
		if c.Status == "SEEN" {
			extra = fmt.Sprintf(" (%d event(s))", c.Hits)
		} else if c.Status == "BLIND" {
			extra = " (not in k8s audit log, needs Falco/Tetragon)"
		} else {
			extra = " (expected: " + c.Edge.Look + ")"
		}
		fmt.Fprintf(w, "  chain #%d hop %d  %-8s %-11s %s -> %s%s\n",
			c.ChainIndex, c.HopIndex, tag, c.Edge.How, c.Edge.From, c.Edge.To, extra)
	}
	fmt.Fprintf(w, "\ncoverage: %d/%d observable hops seen in audit log (%d missed, %d blind spots)\n",
		r.Seen, r.Observable, r.Missed, r.Blind)
}
