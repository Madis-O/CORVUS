//report.go  Same result, but for a file
// One shape for json, markdown, html, sarif and the mcp. Also remembers a run, so the next one can say whats new.

package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Madis-O/CORVUS/hops"
	"github.com/Madis-O/CORVUS/scan"
)

type Report struct {
	Tool    string   `json:"tool"`
	Version string   `json:"version"`
	Doors   int      `json:"doors"`
	Chains  []Chain  `json:"chains"`
	Blast   []Blast  `json:"blast"`
	Fix     Fix      `json:"fix"`
	Tokens  []Token  `json:"tokens,omitempty"`
	Notes   []string `json:"notes,omitempty"`
	Dropped []string `json:"dropped,omitempty"`
}

type Chain struct {
	Verdict string `json:"verdict"`
	From    string `json:"from"`
	To      string `json:"to"`
	Door    string `json:"door"`
	New     bool   `json:"new,omitempty"`
	Hops    []Hop  `json:"hops"`
}

type Hop struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Trick      string   `json:"trick"`
	Attack     string   `json:"attack"`
	Why        string   `json:"why"`
	At         string   `json:"at,omitempty"`
	Checked    bool     `json:"checked,omitempty"`    // a real cluster said yes
	Proven     bool     `json:"proven,omitempty"`     // confirmed directly by live K8s API
	Confidence string   `json:"confidence,omitempty"` // "proven" (live K8s API) or "likely" (image scan / AWS simulator)
	Proof      string   `json:"proof,omitempty"`
	Blind      bool     `json:"blind"`
	Look       string   `json:"look_for"`
	Fix        []string `json:"fix,omitempty"`
	Revoke     []string `json:"revoke,omitempty"`
}

type Blast struct {
	From  string   `json:"from"`
	Worst string   `json:"worst,omitempty"`
	Reach []string `json:"reach"`
}

type Fix struct {
	PickOne []string `json:"pick_one,omitempty"`
	DoAll   []string `json:"do_all,omitempty"`
	Left    int      `json:"chains_left"`
}

type Token struct {
	Pod   string `json:"pod"`
	Found bool   `json:"found"`
	Still bool   `json:"still_has_token"`
}

func From(r *scan.Result, version string) Report {
	out := Report{Tool: "corvus", Version: version, Doors: len(r.Blasts), Chains: []Chain{}, Blast: []Blast{},
		Fix: Fix{r.Single, r.Plan, r.Left}, Notes: r.Notes, Dropped: r.Dropped}
	for _, c := range r.Chains {
		goal := c.Goal()
		v := strings.ToLower(c.Verdict)
		if v == "" {
			v = "maybe"
		}
		ch := Chain{Verdict: v, From: goal.From, To: goal.To, Door: c.Door, New: c.New}
		for _, e := range c.Path {
			ch.Hops = append(ch.Hops, Hop{From: e.From, To: e.To, Trick: e.How, Attack: hops.Mitre[e.How], Why: e.Why, At: r.Where[e.Src],
				Checked: e.Asked, Proven: e.Proven, Confidence: strings.ToLower(e.Confidence), Proof: e.Proof, Blind: e.Blind, Look: e.Look, Fix: e.Fix, Revoke: e.Revoke})
		}
		out.Chains = append(out.Chains, ch)
	}
	for _, b := range r.Blasts {
		out.Blast = append(out.Blast, Blast{b.From, b.Worst, append([]string{}, b.Reach...)})
	}
	for _, t := range r.Tokens {
		out.Tokens = append(out.Tokens, Token{t.Pod, t.Found, t.Still})
	}
	return out
}

// the end of the name says what you get
func Write(path string, r Report) error {
	write := map[string]func(io.Writer, Report) error{".json": JSON, ".md": markdown, ".html": html, ".sarif": sarif}[strings.ToLower(filepath.Ext(path))]
	if write == nil {
		return fmt.Errorf("%s? i can make .json, .md, .html and .sarif", path)
	}
	if parent := filepath.Dir(path); parent != "" && parent != "." {
		if err := os.MkdirAll(parent, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	if err := write(f, r); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func JSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// Compare marks the chains that werent in an older json report
func Compare(r *scan.Result, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var old Report
	if err := json.Unmarshal(raw, &old); err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if old.Tool != "corvus" {
		return fmt.Errorf("%s isnt a corvus json report", path)
	}
	var past []scan.Past
	for _, c := range old.Chains {
		p := scan.Past{Goal: scan.Goal{From: c.From, To: c.To}, Hops: len(c.Hops)}
		var route []string
		for _, h := range c.Hops {
			route = append(route, h.Trick+" "+h.To)
		}
		p.Route = strings.Join(route, " > ")
		past = append(past, p)
	}
	for i := range r.Chains {
		r.Chains[i].New = !r.Chains[i].Known(past)
	}
	return nil
}
