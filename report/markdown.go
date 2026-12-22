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
	fmt.Fprintf(&b, "# CORVUS\n\n%d doors, %d chains. Everything here is a MAYBE, nothing got attacked.\n", r.Doors, len(r.Chains))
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
		fmt.Fprintf(&b, "\n## %d. %s -> %s%s\n\nGets in through %s.\n\n| hop | how | look for |\n|---|---|---|\n", i+1, md(c.From), md(c.To), tag, md(c.Door))
		for _, h := range c.Hops {
			look := md(h.Look)
			if h.Blind {
				look = "**blind spot**, " + look
			}
			fmt.Fprintf(&b, "| %s -> %s | `%s` %s, %s | %s |\n", md(h.From), md(h.To), h.Trick, h.Attack, md(h.Why), look)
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
