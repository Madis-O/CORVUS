//markdown.go  For in a ticket or a pull request
// Short version on top, every hop below it.

package report

import (
	"fmt"
	"io"
	"strings"
)

func markdown(w io.Writer, r Report) error {
	var b strings.Builder
	proven, likely := 0, 0
	for _, c := range r.Chains {
		switch c.Verdict {
		case "proven":
			proven++
		case "likely":
			likely++
		}
	}
	if proven > 0 || likely > 0 {
		fmt.Fprintf(&b, "# CORVUS\n\n%d doors, %d chains (%d PROVEN by live K8s API, %d LIKELY by image scan / AWS simulator, zero mutations).\n", r.Doors, len(r.Chains), proven, likely)
	} else {
		fmt.Fprintf(&b, "# CORVUS\n\n%d doors, %d chains. Static scan (MAYBE) unless run with `corvus prove`.\n", r.Doors, len(r.Chains))
	}
	if len(r.Fix.PickOne) > 0 {
		b.WriteString("\n## Fix, pick one\n\n")
		list(&b, r.Fix.PickOne)
	}
	if len(r.Fix.DoAll) > 0 {
		b.WriteString("\n## Fix, do all of these\n\n")
		list(&b, r.Fix.DoAll)
	}
	if r.Fix.Left > 0 {
		fmt.Fprintf(&b, "\nStill %d chains left after that.\n", r.Fix.Left)
	}
	for i, c := range r.Chains {
		tag := ""
		if c.New {
			tag = " (new)"
		}
		verdict := strings.ToUpper(c.Verdict)
		if verdict == "" {
			verdict = "MAYBE"
		}
		fmt.Fprintf(&b, "\n## %d. [%s] %s -> %s%s\n\nGets in through %s.\n\n| hop | how | look for |\n|---|---|---|\n", i+1, verdict, md(c.From), md(c.To), tag, md(c.Door))
		for _, h := range c.Hops {
			look := md(h.Look)
			if h.Blind {
				look = "**blind spot**, " + look
			}
			how := fmt.Sprintf("`%s` %s, %s", h.Trick, h.Attack, md(h.Why))
			if h.Proof != "" {
				label := h.Confidence
				if label == "" {
					label = "check"
				}
				how += fmt.Sprintf(" (%s: %s)", label, md(h.Proof))
			}
			fmt.Fprintf(&b, "| %s -> %s | %s | %s |\n", md(h.From), md(h.To), how, look)
		}
	}
	if len(r.Notes)+len(r.Dropped) > 0 {
		b.WriteString("\n## Heads up\n\n")
		list(&b, r.Notes)
		list(&b, r.Dropped)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func list(b *strings.Builder, items []string) {
	for _, s := range items {
		b.WriteString("- " + md(s) + "\n")
	}
}

// names come from someones yaml, so dont let them write our markdown
func md(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	return strings.NewReplacer(`\`, `\\`, "|", `\|`, "<", "&lt;", "*", `\*`, "`", "'", "[", `\[`, "]", `\]`, "@", "&#64;").Replace(s)
}
